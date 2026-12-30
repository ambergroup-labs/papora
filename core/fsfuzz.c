#define _GNU_SOURCE
#include <argp.h>
#include <dirent.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <libgen.h>
#include <lkl.h>
#include <lkl_host.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>
#include <errno.h>

#include "papora_host.h"

static const char doc_fsfuzz[] = "File system fuzzing program";
static const char args_doc_fsfuzz[] = "-t fstype -i fsimage";

static struct argp_option options[] = {
    {"enable-printk", 'p', 0, 0, "show Linux printks"},
    {"filesystem-type", 't', "string", 0, "select filesystem type - mandatory"},
    {"filesystem-image", 'i', "string", 0,
     "path to the filesystem image - mandatory"},
    {0},
};

static struct cl_args {
  int printk;
  int part;
  const char *fsimg_type;
  const char *fsimg_path;
} cla;

static error_t parse_opt(int key, char *arg, struct argp_state *state) {
  struct cl_args *cla = state->input;

  switch (key) {
    case 'p':
      cla->printk = 1;
      break;
    case 't':
      cla->fsimg_type = arg;
      break;
    case 'i':
      cla->fsimg_path = arg;
      break;
    default:
      return ARGP_ERR_UNKNOWN;
  }

  return 0;
}

static struct argp argp_fsfuzz = {
    .options = options,
    .parser = parse_opt,
    .args_doc = args_doc_fsfuzz,
    .doc = doc_fsfuzz,
};

static void activity(char *mpoint) {
  char *foo_bar_baz;
  char *foo_baz;
  char *xattr;
  char *hln;
  char *sln;
  int err;

  static int buf[8192];
  memset(buf, 0, sizeof(buf));

  err = asprintf(&foo_bar_baz, "%s/foo/bar/baz", mpoint);
  err = asprintf(&foo_baz, "%s/foo/baz", mpoint);
  err = asprintf(&xattr, "%s/foo/bar/xattr", mpoint);
  err = asprintf(&hln, "%s/foo/bar/hln", mpoint);
  err = asprintf(&sln, "%s/foo/bar/sln", mpoint);

  // opendir / readdir
  DIR *dir = (DIR *)lkl_opendir(mpoint, &err);
  if (dir) {
    lkl_readdir((struct lkl_dir *)dir);
    lkl_closedir((struct lkl_dir *)dir);
  }

  // open / mmap / read
  // mmap MAP_SHARED?
  int fd = lkl_sys_open(foo_bar_baz, LKL_O_RDONLY, 0);
  if (fd >= 0) {
    void *mem =
        lkl_sys_mmap(NULL, 4096, PROT_READ, MAP_PRIVATE | MAP_POPULATE, fd, 0);

    if (mem != MAP_FAILED) lkl_sys_munmap((unsigned long)mem, 4096);

    lkl_sys_read(fd, (char *)buf, 11);
    lkl_sys_read(fd, (char *)buf, sizeof(buf));
    lkl_sys_close(fd);
  }

  // open / write / read
  fd = lkl_sys_open(foo_bar_baz, O_RDWR | O_TRUNC, 0777);
  if (fd >= 0) {
    lkl_sys_write(fd, (char *)buf, 517);
    lkl_sys_write(fd, (char *)buf, sizeof(buf));
    lkl_sys_fdatasync(fd);
    lkl_sys_fsync(fd);

    lkl_sys_lseek(fd, 0, SEEK_SET);
    lkl_sys_read(fd, (char *)buf, sizeof(buf));
    lkl_sys_lseek(fd, 1234, SEEK_SET);
    lkl_sys_read(fd, (char *)buf, 517);
    lkl_sys_close(fd);
  }

  // open / lseek / write / fallocate
  fd = lkl_sys_open(foo_bar_baz, O_RDWR | O_TRUNC, 0777);
  if (fd >= 0) {
    lkl_sys_lseek(fd, 1024 - 33, SEEK_SET);
    lkl_sys_write(fd, (char *)buf, sizeof(buf));
    lkl_sys_lseek(fd, 1024 * 1024 + 67, SEEK_SET);
    lkl_sys_write(fd, (char *)buf, sizeof(buf));
    lkl_sys_lseek(fd, 1024 * 1024 * 1024 - 113, SEEK_SET);
    lkl_sys_write(fd, (char *)buf, sizeof(buf));

    lkl_sys_lseek(fd, 0, SEEK_SET);
    lkl_sys_write(fd, (char *)buf, sizeof(buf));

    lkl_sys_fallocate(fd, 0, 0, 123871237);
    lkl_sys_fallocate(fd, 0, -13123, 123);
    lkl_sys_fallocate(fd, 0, 234234, -45897);
    lkl_sys_fallocate(fd, FALLOC_FL_KEEP_SIZE | FALLOC_FL_PUNCH_HOLE, 0,
                      4243261);
    lkl_sys_fallocate(fd, FALLOC_FL_KEEP_SIZE | FALLOC_FL_PUNCH_HOLE, -95713,
                      38447);
    lkl_sys_fallocate(fd, FALLOC_FL_KEEP_SIZE | FALLOC_FL_PUNCH_HOLE, 18237,
                      -9173);

    lkl_sys_close(fd);
  }

  // rename
  lkl_sys_rename(foo_bar_baz, foo_baz);

  // stat
  struct lkl_stat stat;
  memset(&stat, 0, sizeof(stat));
  lkl_sys_stat(foo_baz, &stat);

  // chmod / chown
  lkl_sys_chmod(foo_baz, 0000);
  lkl_sys_chmod(foo_baz, 1777);
  lkl_sys_chmod(foo_baz, 3777);
  lkl_sys_chmod(foo_baz, 7777);
  lkl_sys_chown(foo_baz, 0, 0);
  lkl_sys_chown(foo_baz, 1, 1);

  // unlink
  lkl_sys_unlink(foo_bar_baz);
  lkl_sys_unlink(foo_baz);

  // mknod
  lkl_sys_mknod(foo_baz, 0777, LKL_MKDEV(0, 0));

  // xattr
  char buf2[113];
  memset(buf2, 0, sizeof(buf2));
  lkl_sys_listxattr(xattr, buf2, sizeof(buf2));
  lkl_sys_removexattr(xattr, "user.mime_type");
  lkl_sys_setxattr(xattr, "user.md5", buf2, sizeof(buf2), XATTR_CREATE);
  lkl_sys_setxattr(xattr, "user.md5", buf2, sizeof(buf2), XATTR_REPLACE);

  // link
  lkl_sys_readlink(sln, buf2, sizeof(buf2));
}

extern void __afl_manual_init(void **buffer, size_t *size);
extern uint32_t __afl_in_trace;

static void start_forkserver(void) { __afl_manual_init(NULL, NULL); }

/* Boot once, fork per test case: see combined.cpp. */
int main(int argc, char **argv) {
  struct lkl_disk disk;
  long ret;
  char mpoint[32];
  unsigned int disk_id;

  if (argp_parse(&argp_fsfuzz, argc, argv, 0, 0, &cla) < 0) return -1;

  if (!cla.fsimg_path || !cla.fsimg_type) {
    fprintf(stderr, "usage: -t fstype -i fsimage [-v]\n");
    return -1;
  }

  if (!cla.printk) lkl_host_ops.print = NULL;
  papora_host_install();

  const char *mount_options = papora_mount_options(cla.fsimg_type);

  if (!papora_host_forkable()) start_forkserver();

  if (papora_disk_open(cla.fsimg_path, &disk) < 0) {
    fprintf(stderr, "can't open fsimg %s: %s\n", cla.fsimg_path, strerror(errno));
    return -1;
  }

  lkl_init(&lkl_host_ops);

  ret = lkl_disk_add(&disk);
  if (ret < 0) {
    fprintf(stderr, "can't add disk: %s\n", lkl_strerror(ret));
    return -1;
  }
  disk_id = ret;

  lkl_start_kernel("%s", papora_cmdline());

  ret = papora_mount_prepare(disk_id, cla.part, mpoint, sizeof(mpoint));
  if (ret) {
    fprintf(stderr, "can't prepare the mount: %s\n", lkl_strerror(ret));
    return -1;
  }

  papora_fork_point(start_forkserver, cla.fsimg_type, mount_options);

  __afl_in_trace = 1;

  ret = papora_mount(cla.fsimg_type, 0, mount_options);
  if (ret) {
    fprintf(stderr, "can't mount disk: %s\n", lkl_strerror(ret));
    papora_finish();
  }

  activity(mpoint);

  papora_umount();

  __afl_in_trace = 0;

  papora_finish();
  return 0;
}
