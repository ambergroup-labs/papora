#include <argp.h>
#include <dirent.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <libgen.h>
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

#include <vector>

#include "Program.hpp"
#include "executor.hpp"
#include "papora_host.h"

static const char doc_executor[] = "File system fuzzing executor";
static const char args_doc_executor[] = "-t fstype -i fsimage -p program";

static struct argp_option options[] = {
    {"enable-printk", 'v', 0, 0, "show Linux printks"},
    {"filesystem-type", 't', "string", 0, "select filesystem type - mandatory"},
    {"filesystem-image", 'i', "string", 0,
     "path to the filesystem image - mandatory"},
    {"serialized-program", 'p', "string", 0, "serialized program - mandatory"},
    {0},
};

static struct cl_args {
  int printk;
  int part;
  const char *fsimg_type;
  const char *fsimg_path;
  const char *prog_path;
} cla;

static error_t parse_opt(int key, char *arg, struct argp_state *state) {
  struct cl_args *cla = (struct cl_args *)state->input;

  switch (key) {
    case 'v':
      cla->printk = 1;
      break;
    case 't':
      cla->fsimg_type = arg;
      break;
    case 'i':
      cla->fsimg_path = arg;
      break;
    case 'p':
      cla->prog_path = arg;
      break;
    default:
      return ARGP_ERR_UNKNOWN;
  }

  return 0;
}

static struct argp argp_executor = {
    .options = options,
    .parser = parse_opt,
    .args_doc = args_doc_executor,
    .doc = doc_executor,
};

static void exec_syscall(Program *prog, Syscall *syscall) {
  long params[6];
  long ret;
  int cnt = 0;

  for (Arg *arg : syscall->args) {
    if (!arg->is_variable)
      params[cnt] = arg->value;
    else {
      Variable *v = prog->variables[arg->index];
      if (v->is_pointer() && v->value == 0)
        v->value = static_cast<uint8_t *>(malloc(v->size));
      params[cnt] = reinterpret_cast<long>(v->value);
    }
    cnt++;
  }

  ret = papora_syscall(syscall->nr, params);
  if (syscall->ret_index != -1)
    prog->variables[syscall->ret_index]->value =
        reinterpret_cast<uint8_t *>(ret);

  // show_syscall(prog, syscall);
  // printf("ret: %ld\n", ret);
}

static void close_active_fds(Program *prog) {
  long params[6];

  for (int64_t fd_index : prog->active_fds) {
    params[0] = reinterpret_cast<long>(prog->variables[fd_index]->value);
    papora_syscall(SYS_close, params);
  }
}

extern "C" void __afl_manual_init(void **buffer, size_t *size);
extern uint32_t __afl_in_trace;

static void start_forkserver(void) {
  __afl_manual_init(NULL, NULL);
}

/*
 * Boot once, fork per test case.
 *
 * The kernel is booted and the device node and mount point are created before
 * the fork server starts, so a test case costs a fork, the mount, the program
 * and the umount. The child exits without halting the kernel.
 *
 * With PAPORA_PTHREAD_HOST=1 the stock pthread host is used; a booted kernel
 * does not survive fork() there, so the fork server starts before the boot as
 * it used to.
 */
int main(int argc, char **argv) {
  struct lkl_disk disk;
  long ret;
  char mpoint[32];
  unsigned int disk_id;

  if (argp_parse(&argp_executor, argc, argv, 0, 0, &cla) < 0) return -1;

  if (!cla.fsimg_path || !cla.fsimg_type || !cla.prog_path) {
    fprintf(stderr, "usage: -t fstype -i fsimage -p program [-v]\n");
    return -1;
  }

  papora_hook_lkl(cla.printk);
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
  papora_watchdog_arm();

  __afl_in_trace = 1;

  ret = papora_mount(cla.fsimg_type, 0, mount_options);
  if (ret) {
    fprintf(stderr, "can't mount disk: %s\n", lkl_strerror(ret));
    papora_finish();
  }

  ret = lkl_sys_chdir(mpoint);
  if (ret) {
    fprintf(stderr, "can't chdir to %s: %s\n", mpoint, lkl_strerror(ret));
    papora_umount();
    papora_finish();
  }

  Program *prog = Program::deserialize(cla.prog_path, true);
  for (Syscall *syscall : prog->syscalls) {
    exec_syscall(prog, syscall);
  }
  close_active_fds(prog);

  ret = lkl_sys_chdir("/");

  papora_umount();

  __afl_in_trace = 0;

  papora_finish();
  return 0;
}
