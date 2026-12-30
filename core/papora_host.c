/*
 * Fork-friendly LKL host layer.
 *
 * The stock POSIX host runs every kernel thread on a pthread and the timer on
 * yet another one. fork() keeps only the calling thread, so the fork server
 * had to sit in front of lkl_start_kernel() and every test case paid for a
 * full kernel boot (about 80% of the run time) plus a kernel shutdown.
 *
 * Here kernel threads are coroutines (ucontext) on the one and only host
 * thread. LKL already runs one thread at a time and hands over with
 * sem_up(next); sem_down(self), so a semaphore that switches coroutines when
 * it would block is all the scheduling that is needed. With one host thread
 * the booted kernel is copied by fork() as a whole, and the fork server can
 * start after boot.
 *
 * Time is virtual: it advances a little on every clock read and jumps to the
 * next timer when every thread is blocked. Nothing ever sleeps for real, and
 * a test case behaves the same on a loaded and on an idle machine.
 *
 * The disk is a private copy-on-write mapping of the image file: block writes
 * stay in the child, so the next run starts from exactly what the fuzzer
 * wrote and a saved test case reproduces on its own.
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <ucontext.h>
#include <unistd.h>

#include <lkl.h>
#include <lkl_host.h>

#include "papora_host.h"

/* ------------------------------------------------------------------ threads */

#define GT_TLS_MAX 16
#define GT_STACK_SIZE (512UL << 10)
#define GT_GUARD 4096UL

struct lkl_sem {
  int count;
};

struct gt;
struct lkl_mutex {
  int recursive;
  int count;
  struct gt *owner;
};

struct gt {
  ucontext_t ctx;
  void (*fn)(void *);
  void *arg;
  void *stack; /* lowest usable address */
  size_t stack_size;
  int done, detached, joined, stack_freed;
  struct lkl_sem *wsem;
  struct lkl_mutex *wmutex;
  struct gt *wjoin;
  void *tls[GT_TLS_MAX];
  struct gt *next, *prev; /* circle of all threads */
};

static struct gt gt_main = {.next = &gt_main, .prev = &gt_main};
static struct gt gt_timer; /* identity of the "timer thread"; never scheduled */
static struct gt *cur = &gt_main;
static int in_timer;
static int forkable;

static void gt_die(const char *msg) {
  char buf[160];
  int n = snprintf(buf, sizeof(buf), "papora-host: %s\n", msg);
  if (lkl_host_ops.print) lkl_host_ops.print(buf, n);
  if (lkl_host_ops.panic) lkl_host_ops.panic();
  abort();
}

static int gt_runnable(struct gt *t) {
  if (t->done) return 0;
  if (t->wsem) return t->wsem->count > 0;
  if (t->wmutex) return t->wmutex->owner == NULL;
  if (t->wjoin) return t->wjoin->done;
  return 1;
}

/* Free what exited threads left behind. Never runs on the stack it frees. */
static void gt_reap(void) {
  struct gt *t = gt_main.next, *n;
  for (; t != &gt_main; t = n) {
    n = t->next;
    if (!t->done || t == cur) continue;
    if (!t->stack_freed) {
      munmap((char *)t->stack - GT_GUARD, t->stack_size + GT_GUARD);
      t->stack_freed = 1;
    }
    if (t->detached || t->joined) {
      t->prev->next = t->next;
      t->next->prev = t->prev;
      free(t);
    }
  }
}

static int timer_fire_next(void);

/* The current thread cannot go on: run something else until it can. */
static void gt_block(void) {
  if (in_timer) gt_die("timer callback would block");
  for (;;) {
    struct gt *t = cur->next;
    int found = 0;
    do {
      if (gt_runnable(t)) {
        found = 1;
        break;
      }
      t = t->next;
    } while (t != cur->next);
    if (!found) {
      /* everything is asleep: let time pass */
      if (!timer_fire_next()) gt_die("deadlock: every thread is blocked and no timer is armed");
      continue;
    }
    if (t == cur) return;
    struct gt *prev = cur;
    cur = t;
    swapcontext(&prev->ctx, &t->ctx);
    gt_reap();
    return;
  }
}

static struct lkl_sem *gt_sem_alloc(int count) {
  struct lkl_sem *s = malloc(sizeof(*s));
  if (s) s->count = count;
  return s;
}
static void gt_sem_free(struct lkl_sem *s) { free(s); }
static void gt_sem_up(struct lkl_sem *s) { s->count++; }
static void gt_sem_down(struct lkl_sem *s) {
  while (s->count <= 0) {
    cur->wsem = s;
    gt_block();
    cur->wsem = NULL;
  }
  s->count--;
}

static struct lkl_mutex *gt_mutex_alloc(int recursive) {
  struct lkl_mutex *m = calloc(1, sizeof(*m));
  if (m) m->recursive = recursive;
  return m;
}
static void gt_mutex_free(struct lkl_mutex *m) { free(m); }
static void gt_mutex_lock(struct lkl_mutex *m) {
  if (m->owner == cur) {
    if (!m->recursive) gt_die("non-recursive mutex locked twice");
    m->count++;
    return;
  }
  while (m->owner) {
    cur->wmutex = m;
    gt_block();
    cur->wmutex = NULL;
  }
  m->owner = cur;
  m->count = 1;
}
static void gt_mutex_unlock(struct lkl_mutex *m) {
  if (m->owner != cur) gt_die("mutex unlocked by another thread");
  if (--m->count == 0) m->owner = NULL;
}

static void gt_thread_exit(void) {
  if (cur == &gt_main) exit(0);
  cur->done = 1;
  gt_block(); /* never comes back: a finished thread is not runnable */
  gt_die("finished thread resumed");
}

static void gt_trampoline(void) {
  cur->fn(cur->arg);
  gt_thread_exit();
}

static lkl_thread_t gt_thread_create(void (*fn)(void *), void *arg) {
  struct gt *t = calloc(1, sizeof(*t));
  if (!t) return 0;
  char *map = mmap(NULL, GT_STACK_SIZE + GT_GUARD, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
  if (map == MAP_FAILED) {
    free(t);
    return 0;
  }
  mprotect(map, GT_GUARD, PROT_NONE);
  t->stack = map + GT_GUARD;
  t->stack_size = GT_STACK_SIZE;
  t->fn = fn;
  t->arg = arg;
  getcontext(&t->ctx);
  t->ctx.uc_stack.ss_sp = t->stack;
  t->ctx.uc_stack.ss_size = t->stack_size;
  t->ctx.uc_link = NULL;
  makecontext(&t->ctx, gt_trampoline, 0);
  /* append: threads start in creation order, like freshly started pthreads */
  t->prev = gt_main.prev;
  t->next = &gt_main;
  gt_main.prev->next = t;
  gt_main.prev = t;
  return (lkl_thread_t)t;
}

static void gt_thread_detach(void) { cur->detached = 1; }

static int gt_thread_join(lkl_thread_t tid) {
  struct gt *t = (struct gt *)tid;
  while (!t->done) {
    cur->wjoin = t;
    gt_block();
    cur->wjoin = NULL;
  }
  t->joined = 1;
  gt_reap();
  return 0;
}

static lkl_thread_t gt_thread_self(void) { return (lkl_thread_t)cur; }
static int gt_thread_equal(lkl_thread_t a, lkl_thread_t b) { return a == b; }

static void *gt_thread_stack(unsigned long *size) {
  if (!cur->stack) return NULL;
  if (size) *size = cur->stack_size;
  return cur->stack;
}

struct lkl_tls_key {
  int idx;
};
static struct lkl_tls_key gt_keys[GT_TLS_MAX];
static int gt_key_used[GT_TLS_MAX];

static struct lkl_tls_key *gt_tls_alloc(void (*destructor)(void *)) {
  for (int i = 0; i < GT_TLS_MAX; i++)
    if (!gt_key_used[i]) {
      gt_key_used[i] = 1;
      gt_keys[i].idx = i;
      return &gt_keys[i];
    }
  return NULL;
}
static void gt_tls_free(struct lkl_tls_key *key) { gt_key_used[key->idx] = 0; }
static int gt_tls_set(struct lkl_tls_key *key, void *data) {
  cur->tls[key->idx] = data;
  return 0;
}
static void *gt_tls_get(struct lkl_tls_key *key) { return cur->tls[key->idx]; }

/* --------------------------------------------------------------- time, timers */

#define VT_STEP 1000ULL /* ns added by every clock read */
#define VT_TIMERS 8

/* Fixed start (2023-11-14 22:13:20 UTC) so file timestamps are the same in every run. */
static unsigned long long vt = 1700000000ULL * 1000000000ULL;

static struct vtimer {
  void (*fn)(void);
  int used, armed;
  unsigned long long expiry;
} vtimers[VT_TIMERS];

static void timer_run(struct vtimer *t) {
  struct gt *save = cur;
  t->armed = 0;
  /* The callback raises the timer interrupt. It must look like another host
     thread, or LKL would run the handler inside whatever kernel code is
     reading the clock right now. */
  cur = &gt_timer;
  in_timer = 1;
  t->fn();
  in_timer = 0;
  cur = save;
}

static int timer_fire_next(void) {
  struct vtimer *best = NULL;
  for (int i = 0; i < VT_TIMERS; i++)
    if (vtimers[i].armed && (!best || vtimers[i].expiry < best->expiry)) best = &vtimers[i];
  if (!best) return 0;
  if (vt < best->expiry) vt = best->expiry;
  timer_run(best);
  return 1;
}

static unsigned long long gt_time(void) {
  vt += VT_STEP;
  if (!in_timer)
    for (int i = 0; i < VT_TIMERS; i++)
      if (vtimers[i].armed && vtimers[i].expiry <= vt) timer_run(&vtimers[i]);
  return vt;
}

static void *gt_timer_alloc(void (*fn)(void)) {
  for (int i = 0; i < VT_TIMERS; i++)
    if (!vtimers[i].used) {
      vtimers[i].used = 1;
      vtimers[i].armed = 0;
      vtimers[i].fn = fn;
      return &vtimers[i];
    }
  return NULL;
}
static int gt_timer_set_oneshot(void *timer, unsigned long ns) {
  struct vtimer *t = timer;
  t->expiry = vt + ns;
  t->armed = 1;
  return 0;
}
static void gt_timer_free(void *timer) {
  struct vtimer *t = timer;
  t->used = t->armed = 0;
}

void papora_host_install(void) {
  const char *e = getenv("PAPORA_PTHREAD_HOST");
  if (e && *e == '1') return;

  /* bounds of the initial stack, once (glibc reads /proc/self/maps for this) */
  pthread_attr_t attr;
  if (!pthread_getattr_np(pthread_self(), &attr)) {
    void *sp;
    size_t sz;
    if (!pthread_attr_getstack(&attr, &sp, &sz)) {
      gt_main.stack = sp;
      gt_main.stack_size = sz;
    }
    pthread_attr_destroy(&attr);
  }

  lkl_host_ops.sem_alloc = gt_sem_alloc;
  lkl_host_ops.sem_free = gt_sem_free;
  lkl_host_ops.sem_up = gt_sem_up;
  lkl_host_ops.sem_down = gt_sem_down;
  lkl_host_ops.mutex_alloc = gt_mutex_alloc;
  lkl_host_ops.mutex_free = gt_mutex_free;
  lkl_host_ops.mutex_lock = gt_mutex_lock;
  lkl_host_ops.mutex_unlock = gt_mutex_unlock;
  lkl_host_ops.thread_create = gt_thread_create;
  lkl_host_ops.thread_detach = gt_thread_detach;
  lkl_host_ops.thread_exit = gt_thread_exit;
  lkl_host_ops.thread_join = gt_thread_join;
  lkl_host_ops.thread_self = gt_thread_self;
  lkl_host_ops.thread_equal = gt_thread_equal;
  lkl_host_ops.thread_stack = gt_thread_stack;
  lkl_host_ops.tls_alloc = gt_tls_alloc;
  lkl_host_ops.tls_free = gt_tls_free;
  lkl_host_ops.tls_set = gt_tls_set;
  lkl_host_ops.tls_get = gt_tls_get;
  lkl_host_ops.time = gt_time;
  lkl_host_ops.timer_alloc = gt_timer_alloc;
  lkl_host_ops.timer_set_oneshot = gt_timer_set_oneshot;
  lkl_host_ops.timer_free = gt_timer_free;
  forkable = 1;
}

int papora_host_forkable(void) { return forkable; }

/* ----------------------------------------------------------------------- disk */

void papora_disk_refresh(void);
static int disk_fd = -1;
static unsigned char *disk_base;
static size_t disk_size;

static int md_get_capacity(struct lkl_disk disk, unsigned long long *res) {
  *res = disk_size;
  return 0;
}

static int md_request(struct lkl_disk disk, struct lkl_blk_req *req) {
  unsigned long long off = req->sector * 512ULL;
  switch (req->type) {
    case LKL_DEV_BLK_TYPE_READ:
    case LKL_DEV_BLK_TYPE_WRITE:
      for (int i = 0; i < req->count; i++) {
        size_t len = req->buf[i].iov_len;
        if (off > disk_size || len > disk_size - off) return LKL_DEV_BLK_STATUS_IOERR;
        if (req->type == LKL_DEV_BLK_TYPE_READ)
          memcpy(req->buf[i].iov_base, disk_base + off, len);
        else
          memcpy(disk_base + off, req->buf[i].iov_base, len);
        off += len;
      }
      return LKL_DEV_BLK_STATUS_OK;
    case LKL_DEV_BLK_TYPE_FLUSH:
    case LKL_DEV_BLK_TYPE_FLUSH_OUT:
      return LKL_DEV_BLK_STATUS_OK;
    default:
      return LKL_DEV_BLK_STATUS_UNSUP;
  }
}

static struct lkl_dev_blk_ops md_ops = {
    .get_capacity = md_get_capacity,
    .request = md_request,
};

int papora_disk_open(const char *path, struct lkl_disk *disk) {
  struct stat st;
  disk_fd = open(path, O_RDONLY | O_CLOEXEC);
  if (disk_fd < 0 || fstat(disk_fd, &st) < 0 || st.st_size <= 0) return -1;
  disk_size = st.st_size;
  disk_base = mmap(NULL, disk_size, PROT_READ | PROT_WRITE, MAP_PRIVATE, disk_fd, 0);
  if (disk_base == MAP_FAILED) return -1;
  memset(disk, 0, sizeof(*disk));
  disk->handle = disk_base;
  disk->ops = &md_ops;
  return 0;
}

/* Continue on another image of the same size (the reproducer boots and warms
   up on the seed, like a fuzzing run, and then switches to the test image). */
int papora_disk_switch(const char *path) {
  struct stat st;
  int fd = open(path, O_RDONLY | O_CLOEXEC);
  if (fd < 0 || fstat(fd, &st) < 0 || (size_t)st.st_size != disk_size) return -1;
  close(disk_fd);
  disk_fd = fd;
  papora_disk_refresh();
  return 0;
}

void papora_disk_refresh(void) {
  if (!disk_base) return;
  if (mmap(disk_base, disk_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_FIXED, disk_fd, 0) != disk_base) {
    perror("papora: image remap");
    _exit(1);
  }
}

/* ---------------------------------------------------------------------- mount */

static char md_dev[32], md_mnt[32];

long papora_mount_prepare(unsigned int disk_id, unsigned int part, char *mnt, unsigned int mnt_len) {
  uint32_t dev;
  long err = lkl_get_virtio_blkdev(disk_id, part, &dev);
  if (err < 0) return err;
  snprintf(md_dev, sizeof(md_dev), "/dev/%08x", dev);
  snprintf(md_mnt, sizeof(md_mnt), "/mnt/%08x", dev);
  if (mnt_len < sizeof(md_mnt)) return -LKL_ENOMEM;
  err = lkl_sys_mkdir("/dev", 0700);
  if (err < 0 && err != -LKL_EEXIST) return err;
  err = lkl_sys_mknod(md_dev, LKL_S_IFBLK | 0600, dev);
  if (err < 0) return err;
  err = lkl_sys_mkdir("/mnt", 0700);
  if (err < 0 && err != -LKL_EEXIST) return err;
  err = lkl_sys_mkdir(md_mnt, 0700);
  if (err < 0) return err;
  strcpy(mnt, md_mnt);
  return 0;
}

/* Let deferred kernel work finish and empty the block device's page cache.
   File releases and the final mntput are deferred work. Anything still cached
   or pending when the fork server starts would be inherited by every child,
   which would then read old blocks instead of its own image. Virtual time makes
   the sleeps free. */
void papora_settle(void) {
  struct __lkl__kernel_timespec ts = {.tv_sec = 1, .tv_nsec = 0};
  lkl_sys_nanosleep(&ts, NULL);
  long fd = lkl_sys_open(md_dev, LKL_O_RDONLY, 0);
  if (fd >= 0) {
    lkl_sys_ioctl(fd, LKL_BLKFLSBUF, 0);
    lkl_sys_close(fd);
  }
  lkl_sys_nanosleep(&ts, NULL);
}

long papora_mount(const char *fstype, int flags, const char *opts) {
  static char data[4096]; /* the kernel always copies a full page */
  memset(data, 0, sizeof(data));
  if (opts) strncpy(data, opts, sizeof(data) - 1);
  return lkl_sys_mount(md_dev, md_mnt, (char *)fstype, flags, data);
}

long papora_umount(void) { return lkl_umount_timeout(md_mnt, 0, 1000); }

/* Start the fork server on a booted kernel.
 *
 * Under a fuzzer the image is first mounted and unmounted once in the parent:
 * slab caches, workqueues and other first-use setup of the file system are then
 * paid once instead of by every child. Coverage is off at this point. The
 * warm-up is skipped for plain runs, where it would only mount twice, and with
 * PAPORA_NO_WARMUP=1.
 */
void papora_warmup(const char *fstype, const char *opts) {
  if (getenv("PAPORA_NO_WARMUP") || papora_mount(fstype, 0, opts)) return;
  long err = papora_umount();
  if (err) {
    fprintf(stderr, "papora: warm-up umount failed: %s\n", lkl_strerror(err));
    exit(1);
  }
}

void papora_fork_point(void (*start_forkserver)(void), const char *fstype, const char *opts) {
  if (!forkable) return; /* pthread host: the server was started before the boot */
  if (getenv("__AFL_SHM_ID")) papora_warmup(fstype, opts);
  papora_settle();
  start_forkserver();
  /* fork-server child, or a plain run: pick up the image of this test case */
  papora_disk_refresh();
}

/* ------------------------------------------------------------- shared settings */

const char *papora_mount_options(const char *fstype) {
  static const struct {
    const char *fs, *opts;
  } tab[] = {
      {"btrfs", "thread_pool=1"},
      {"gfs2", "acl"},
      {"reiserfs", "acl,user_xattr"},
      {"f2fs", "acl,user_xattr,background_gc=off,nodiscard,noflush_merge"},
      {"ext4", "errors=remount-ro"},
      {"ntfs3", "acl,force"},
      {"ntfs", "acl"},
  };
  for (size_t i = 0; i < sizeof(tab) / sizeof(tab[0]); i++)
    if (!strcmp(fstype, tab[i].fs)) return tab[i].opts;
  return NULL;
}

/* KASAN reports and WARNs must kill the run, or the fuzzer never sees them. */
const char *papora_cmdline(void) {
  static char buf[512];
  const char *extra = getenv("PAPORA_LKL_CMDLINE");
  snprintf(buf, sizeof(buf), "kasan.fault=panic panic_on_warn=1 %s", extra ? extra : "mem=128M");
  return buf;
}

void papora_finish(void) {
  fflush(NULL);
  _exit(0);
}
