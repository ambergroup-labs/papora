#ifndef _EXECUTOR_HPP
#define _EXECUTOR_HPP

#define new new_var
#include <lkl.h>
#undef new
#include <lkl_host.h>

long lkl_syscall_nr[] = {
	63, 	// read
	64, 	// write
	1024, 	// open
	57, 	// close
	1038, 	// newstat
	80, 	// newfstat
	1039, 	// newlstat
	-1, 	// poll
	62, 	// lseek
	222, 	// mmap
	226, 	// mprotect
	215, 	// munmap
	214, 	// brk
	134, 	// rt_sigaction
	135, 	// rt_sigprocmask
	139, 	// rt_sigreturn
	29, 	// ioctl
	67, 	// pread64
	68, 	// pwrite64
	65, 	// readv
	66, 	// writev
	1033, 	// access
	1040, 	// pipe
	-1, 	// select
	124, 	// sched_yield
	216, 	// mremap
	227, 	// msync
	232, 	// mincore
	233, 	// madvise
	194, 	// shmget
	196, 	// shmat
	195, 	// shmctl
	23, 	// dup
	1041, 	// dup2
	-1, 	// pause
	101, 	// nanosleep
	102, 	// getitimer
	-1, 	// alarm
	103, 	// setitimer
	172, 	// getpid
	71, 	// sendfile64
	198, 	// socket
	203, 	// connect
	202, 	// accept
	206, 	// sendto
	207, 	// recvfrom
	211, 	// sendmsg
	212, 	// recvmsg
	210, 	// shutdown
	200, 	// bind
	201, 	// listen
	204, 	// getsockname
	205, 	// getpeername
	199, 	// socketpair
	208, 	// setsockopt
	209, 	// getsockopt
	220, 	// clone
	-1, 	// fork
	-1, 	// vfork
	221, 	// execve
	93, 	// exit
	260, 	// wait4
	129, 	// kill
	160, 	// newuname
	190, 	// semget
	193, 	// semop
	191, 	// semctl
	197, 	// shmdt
	186, 	// msgget
	189, 	// msgsnd
	188, 	// msgrcv
	187, 	// msgctl
	25, 	// fcntl
	32, 	// flock
	82, 	// fsync
	83, 	// fdatasync
	45, 	// truncate
	46, 	// ftruncate
	-1, 	// getdents
	17, 	// getcwd
	49, 	// chdir
	50, 	// fchdir
	1034, 	// rename
	1030, 	// mkdir
	1031, 	// rmdir
	-1, 	// creat
	1025, 	// link
	1026, 	// unlink
	1036, 	// symlink
	1035, 	// readlink
	1028, 	// chmod
	52, 	// fchmod
	1029, 	// chown
	55, 	// fchown
	1032, 	// lchown
	166, 	// umask
	169, 	// gettimeofday
	163, 	// getrlimit
	165, 	// getrusage
	179, 	// sysinfo
	153, 	// times
	117, 	// ptrace
	174, 	// getuid
	116, 	// syslog
	176, 	// getgid
	146, 	// setuid
	144, 	// setgid
	175, 	// geteuid
	177, 	// getegid
	154, 	// setpgid
	173, 	// getppid
	-1, 	// getpgrp
	157, 	// setsid
	145, 	// setreuid
	143, 	// setregid
	158, 	// getgroups
	159, 	// setgroups
	147, 	// setresuid
	148, 	// getresuid
	149, 	// setresgid
	150, 	// getresgid
	155, 	// getpgid
	151, 	// setfsuid
	152, 	// setfsgid
	156, 	// getsid
	90, 	// capget
	91, 	// capset
	136, 	// rt_sigpending
	137, 	// rt_sigtimedwait
	138, 	// rt_sigqueueinfo
	133, 	// rt_sigsuspend
	132, 	// sigaltstack
	-1, 	// utime
	1027, 	// mknod
	-1, 	// obsolete
	92, 	// personality
	-1, 	// ustat
	43, 	// statfs
	44, 	// fstatfs
	-1, 	// sysfs
	141, 	// getpriority
	140, 	// setpriority
	118, 	// sched_setparam
	121, 	// sched_getparam
	119, 	// sched_setscheduler
	120, 	// sched_getscheduler
	125, 	// sched_get_priority_max
	126, 	// sched_get_priority_min
	127, 	// sched_rr_get_interval
	228, 	// mlock
	229, 	// munlock
	230, 	// mlockall
	231, 	// munlockall
	58, 	// vhangup
	-1, 	// modify_ldt
	41, 	// pivot_root
	-1, 	// sysctl
	167, 	// prctl
	-1, 	// arch_prctl
	171, 	// adjtimex
	164, 	// setrlimit
	51, 	// chroot
	81, 	// sync
	89, 	// acct
	170, 	// settimeofday
	40, 	// mount
	39, 	// umount
	224, 	// swapon
	225, 	// swapoff
	142, 	// reboot
	161, 	// sethostname
	162, 	// setdomainname
	-1, 	// iopl
	-1, 	// ioperm
	-1, 	// obsolete
	105, 	// init_module
	106, 	// delete_module
	-1, 	// obsolete
	-1, 	// obsolete
	60, 	// quotactl
	-1, 	// obsolete
	-1, 	// obsolete
	-1, 	// obsolete
	-1, 	// obsolete
	-1, 	// obsolete
	-1, 	// obsolete
	178, 	// gettid
	213, 	// readahead
	5, 	// setxattr
	6, 	// lsetxattr
	7, 	// fsetxattr
	8, 	// getxattr
	9, 	// lgetxattr
	10, 	// fgetxattr
	11, 	// listxattr
	12, 	// llistxattr
	13, 	// flistxattr
	14, 	// removexattr
	15, 	// lremovexattr
	16, 	// fremovexattr
	130, 	// tkill
	-1, 	// time
	98, 	// futex
	122, 	// sched_setaffinity
	123, 	// sched_getaffinity
	-1, 	// obsolete
	0, 	// io_setup
	1, 	// io_destroy
	4, 	// io_getevents
	2, 	// io_submit
	3, 	// io_cancel
	-1, 	// obsolete
	18, 	// lookup_dcookie
	1042, 	// epoll_create
	-1, 	// obsolete
	-1, 	// obsolete
	234, 	// remap_file_pages
	61, 	// getdents64
	96, 	// set_tid_address
	128, 	// restart_syscall
	192, 	// semtimedop
	223, 	// fadvise64
	107, 	// timer_create
	110, 	// timer_settime
	108, 	// timer_gettime
	109, 	// timer_getoverrun
	111, 	// timer_delete
	112, 	// clock_settime
	113, 	// clock_gettime
	114, 	// clock_getres
	115, 	// clock_nanosleep
	94, 	// exit_group
	-1, 	// epoll_wait
	21, 	// epoll_ctl
	131, 	// tgkill
	1037, 	// utimes
	-1, 	// obsolete
	235, 	// mbind
	237, 	// set_mempolicy
	236, 	// get_mempolicy
	180, 	// mq_open
	181, 	// mq_unlink
	182, 	// mq_timedsend
	183, 	// mq_timedreceive
	184, 	// mq_notify
	185, 	// mq_getsetattr
	104, 	// kexec_load
	95, 	// waitid
	217, 	// add_key
	218, 	// request_key
	219, 	// keyctl
	30, 	// ioprio_set
	31, 	// ioprio_get
	1043, 	// inotify_init
	27, 	// inotify_add_watch
	28, 	// inotify_rm_watch
	238, 	// migrate_pages
	56, 	// openat
	34, 	// mkdirat
	33, 	// mknodat
	54, 	// fchownat
	-1, 	// futimesat
	79, 	// newfstatat
	35, 	// unlinkat
	38, 	// renameat
	37, 	// linkat
	36, 	// symlinkat
	78, 	// readlinkat
	53, 	// fchmodat
	48, 	// faccessat
	72, 	// pselect6
	73, 	// ppoll
	97, 	// unshare
	99, 	// set_robust_list
	100, 	// get_robust_list
	76, 	// splice
	77, 	// tee
	84, 	// sync_file_range
	75, 	// vmsplice
	239, 	// move_pages
	88, 	// utimensat
	22, 	// epoll_pwait
	1045, 	// signalfd
	85, 	// timerfd_create
	1044, 	// eventfd
	47, 	// fallocate
	86, 	// timerfd_settime
	87, 	// timerfd_gettime
	242, 	// accept4
	74, 	// signalfd4
	19, 	// eventfd2
	20, 	// epoll_create1
	24, 	// dup3
	59, 	// pipe2
	26, 	// inotify_init1
	69, 	// preadv
	70, 	// pwritev
	240, 	// rt_tgsigqueueinfo
	241, 	// perf_event_open
	243, 	// recvmmsg
	262, 	// fanotify_init
	263, 	// fanotify_mark
	261, 	// prlimit64
	264, 	// name_to_handle_at
	265, 	// open_by_handle_at
	266, 	// clock_adjtime
	267, 	// syncfs
	269, 	// sendmmsg
	268, 	// setns
	168, 	// getcpu
	270, 	// process_vm_readv
	271, 	// process_vm_writev
	272, 	// kcmp
	273, 	// finit_module
	274, 	// sched_setattr
	275, 	// sched_getattr
	276, 	// renameat2
	277, 	// seccomp
	278, 	// getrandom
	279, 	// memfd_create
	-1, 	// kexec_file_load
	280, 	// bpf
	281, 	// execveat
	282, 	// userfaultfd
	283, 	// membarrier
	284, 	// mlock2
	285, 	// copy_file_range
	286, 	// preadv2
	287, 	// pwritev2
	288, 	// pkey_mprotect
	289, 	// pkey_alloc
	290, 	// pkey_free
	291 	// statx
};


/* PAPORA-7.4: programs carry x86_64 syscall numbers. LKL >= 6.x has no legacy
   path syscalls (open, mkdir, ...): go through the lkl_sys_* helpers, which map
   them to the *at variants. Everything else uses the generic number table. */
#include <sys/time.h>
/* case labels are x86_64 syscall numbers (the LKL headers hide the host's legacy __NR_*) */
static inline long papora_syscall(long nr, long *p) {
  switch (nr) {
    case 2 /* open */:     return lkl_sys_open((const char *)p[0], (int)p[1], (int)p[2]);
    case 4 /* stat */:     return lkl_sys_stat((const char *)p[0], (struct lkl_stat *)p[1]);
    case 6 /* lstat */:    return lkl_sys_lstat((const char *)p[0], (struct lkl_stat *)p[1]);
    case 21 /* access */:   return lkl_sys_access((const char *)p[0], (int)p[1]);
    case 90 /* chmod */:    return lkl_sys_chmod((const char *)p[0], (mode_t)p[1]);
    case 86 /* link */:     return lkl_sys_link((const char *)p[0], (const char *)p[1]);
    case 87 /* unlink */:   return lkl_sys_unlink((const char *)p[0]);
    case 88 /* symlink */:  return lkl_sys_symlink((const char *)p[0], (const char *)p[1]);
    case 89 /* readlink */: return lkl_sys_readlink((const char *)p[0], (char *)p[1], (size_t)p[2]);
    case 82 /* rename */:   return lkl_sys_rename((const char *)p[0], (const char *)p[1]);
    case 83 /* mkdir */:    return lkl_sys_mkdir((const char *)p[0], (mode_t)p[1]);
    case 84 /* rmdir */:    return lkl_sys_rmdir((const char *)p[0]);
    case 235 /* utimes */: {
      struct timeval *tv = (struct timeval *)p[0 + 1];
      struct __lkl__kernel_timespec ts[2];
      if (tv) {
        ts[0].tv_sec = tv[0].tv_sec; ts[0].tv_nsec = (long)tv[0].tv_usec * 1000;
        ts[1].tv_sec = tv[1].tv_sec; ts[1].tv_nsec = (long)tv[1].tv_usec * 1000;
      }
      return lkl_sys_utimensat(LKL_AT_FDCWD, (const char *)p[0], tv ? ts : NULL, 0);
    }
    default:
      if (nr < 0 || nr >= (long)(sizeof(lkl_syscall_nr) / sizeof(lkl_syscall_nr[0])) ||
          lkl_syscall_nr[nr] < 0 || lkl_syscall_nr[nr] >= 1024)
        return -LKL_ENOSYS;
      return lkl_syscall(lkl_syscall_nr[nr], p);
  }
}


/* PAPORA-7.4: kernel log ring + dump on fatal errors (written to $PAPORA_PANIC_DIR) */
#include <signal.h>
#include <fcntl.h>
#include <unistd.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#define PAPORA_RING (1 << 16)
static char papora_ring[PAPORA_RING];
static size_t papora_ring_len;
static int papora_verbose;
static void papora_print(const char *s, int len) {
  if (papora_verbose) { ssize_t r = write(1, s, len); (void)r; }
  if (len <= 0) return;
  if ((size_t)len > PAPORA_RING / 2) { s += len - PAPORA_RING / 2; len = PAPORA_RING / 2; }
  if (papora_ring_len + len > PAPORA_RING) {
    memmove(papora_ring, papora_ring + PAPORA_RING / 2, papora_ring_len - PAPORA_RING / 2);
    papora_ring_len -= PAPORA_RING / 2;
  }
  memcpy(papora_ring + papora_ring_len, s, len);
  papora_ring_len += len;
}
static void papora_dump(int sig) {
  const char *dir = getenv("PAPORA_PANIC_DIR");
  if (!dir || !papora_ring_len) return;
  /* signature: last 600 bytes, digits and hex ignored, so identical failures share a file */
  unsigned h = 5381; size_t from = papora_ring_len > 600 ? papora_ring_len - 600 : 0;
  for (size_t i = from; i < papora_ring_len; i++) {
    char c = papora_ring[i];
    if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || c == ' ' || c == 'x') continue;
    h = h * 33 + (unsigned char)c;
  }
  char path[512];
  snprintf(path, sizeof(path), "%s/sig%02d.%08x.log", dir, sig, h);
  int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0644);
  if (fd < 0) return;
  ssize_t r = write(fd, papora_ring, papora_ring_len); (void)r;
  close(fd);
}
static void papora_sig(int sig) { papora_dump(sig); signal(sig, SIG_DFL); raise(sig); }
static void papora_panic(void) { papora_dump(SIGABRT); signal(SIGABRT, SIG_DFL); abort(); }

/* Hang watchdog. A test case that runs into the afl-fuzz timeout is killed with
   SIGKILL and leaves nothing behind. With PAPORA_HANG_MS set, a real-time alarm
   fires first and records where the kernel is: the kernel log so far plus a
   frame-pointer backtrace, written to $PAPORA_PANIC_DIR/hang.<id>.log (one file
   per distinct call chain). The run is not stopped, so afl-fuzz still counts
   it as a hang. Resolve the addresses with utils/symbolize. */
#include <sys/time.h>
#include <ucontext.h>
extern char __executable_start;
static int papora_probe[2] = {-1, -1};
static long papora_hang_ms;
/* Writing to a pipe fails with EFAULT instead of faulting when the memory is
   not readable. */
static int papora_readable(const void *p) {
  char sink[16];
  if (papora_probe[1] < 0 || write(papora_probe[1], p, 16) != 16) return 0;
  ssize_t r = read(papora_probe[0], sink, 16); (void)r;
  return 1;
}
static void papora_hang(int, siginfo_t *, void *ucv) {
  unsigned long pc[24];
  int n = 0;
#if defined(__x86_64__)
  ucontext_t *uc = (ucontext_t *)ucv;
  pc[n++] = uc->uc_mcontext.gregs[REG_RIP];
  unsigned long *fp = (unsigned long *)uc->uc_mcontext.gregs[REG_RBP];
  while (n < 24 && fp && !((unsigned long)fp & 7) && papora_readable(fp)) {
    unsigned long ret = fp[1], *next = (unsigned long *)fp[0];
    if (!ret) break;
    pc[n++] = ret;
    if (next <= fp || (unsigned long)next - (unsigned long)fp > (1UL << 20)) break;
    fp = next;
  }
#endif
  /* addresses relative to the load base, so they do not depend on ASLR */
  unsigned long base = (unsigned long)&__executable_start;
  if (base == 0x400000) base = 0; /* not a PIE: addr2line wants them as they are */
  /* The handler may have interrupted papora_print(), so the text is built here
     and the log ring is only read. */
  char txt[1024];
  int len = snprintf(txt, sizeof(txt), "papora: hang watchdog after %ld ms, backtrace:\n", papora_hang_ms);
  unsigned h = 5381;
  for (int i = 0; i < n; i++) {
    len += snprintf(txt + len, sizeof(txt) - len, " #%02d 0x%lx\n", i, pc[i] - base);
    /* the innermost frames move around inside a loop: identify by the callers */
    if (i >= 2 && i < 8) h = h * 33 + (unsigned)(pc[i] - base);
  }
  ssize_t r;
  if (papora_verbose) { r = write(1, txt, len); (void)r; }
  const char *dir = getenv("PAPORA_PANIC_DIR");
  if (!dir) return;
  char path[512];
  snprintf(path, sizeof(path), "%s/hang.%08x.log", dir, h);
  int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0644);
  if (fd < 0) return;
  size_t ring = papora_ring_len <= PAPORA_RING ? papora_ring_len : PAPORA_RING;
  r = write(fd, papora_ring, ring); (void)r;
  r = write(fd, txt, len); (void)r;
  close(fd);
}
/* Call in the process that runs the test case, right before the mount. */
static inline void papora_watchdog_arm(void) {
  const char *ms = getenv("PAPORA_HANG_MS");
  papora_hang_ms = ms ? atol(ms) : 0;
  if (papora_hang_ms <= 0) return;
  if (pipe(papora_probe) < 0) return;
  struct sigaction sa;
  memset(&sa, 0, sizeof(sa));
  sa.sa_sigaction = papora_hang;
  sa.sa_flags = SA_SIGINFO | SA_RESTART;
  sigaction(SIGALRM, &sa, NULL);
  struct itimerval it;
  memset(&it, 0, sizeof(it));
  it.it_value.tv_sec = papora_hang_ms / 1000;
  it.it_value.tv_usec = (papora_hang_ms % 1000) * 1000;
  setitimer(ITIMER_REAL, &it, NULL);
}

static inline void papora_hook_lkl(int printk) {
  papora_verbose = printk;
  lkl_host_ops.print = papora_print;
  lkl_host_ops.panic = papora_panic;
  signal(SIGSEGV, papora_sig);
  signal(SIGBUS, papora_sig);
}

#endif
