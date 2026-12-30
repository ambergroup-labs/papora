/* Fork-friendly LKL host layer for the papora executors. See papora_host.c. */
#ifndef _PAPORA_HOST_H
#define _PAPORA_HOST_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

struct lkl_disk;

/* Replace the thread, lock, clock and timer operations of lkl_host_ops with
   cooperative threads and a virtual clock. Call before lkl_init(). After this
   the whole kernel lives on one host thread, so a booted kernel survives
   fork(). Set PAPORA_PTHREAD_HOST=1 to keep the stock pthread host. */
void papora_host_install(void);

/* 1 when the cooperative host is in use (fork after boot is safe). */
int papora_host_forkable(void);

/* Memory disk backed by a private copy-on-write mapping of the image file.
   The kernel's writes never reach the file. Returns 0 or -1. */
int papora_disk_open(const char *path, struct lkl_disk *disk);

/* Drop every change the kernel made and map the file's current content
   again. Call in the fork-server child before mounting. */
void papora_disk_refresh(void);

/* Continue on another image file of the same size. Returns 0 or -1. */
int papora_disk_switch(const char *path);

/* Mount in two steps: prepare() creates the device node and mount point (do it
   before the fork server starts), mount() only issues mount(2). */
long papora_mount_prepare(unsigned int disk_id, unsigned int part, char *mnt, unsigned int mnt_len);
/* Finish deferred kernel work and drop cached blocks of the device. Call right
   before the fork server starts. */
void papora_settle(void);
long papora_mount(const char *fstype, int flags, const char *opts);
long papora_umount(void);

/* Mount and unmount once so that first-use setup is done (PAPORA_NO_WARMUP=1
   turns it off). */
void papora_warmup(const char *fstype, const char *opts);

/* Warm up, settle, start the fork server and load the image of the test case.
   No-op with the pthread host, where the server must start before the boot. */
void papora_fork_point(void (*start_forkserver)(void), const char *fstype, const char *opts);

/* Mount options and kernel command line used by every executor and by the
   reproducer, so that all of them see the same kernel behaviour. */
const char *papora_mount_options(const char *fstype);
const char *papora_cmdline(void);

/* End a run without shutting the kernel down (the process is thrown away). */
void papora_finish(void);

#ifdef __cplusplus
}
#endif
#endif
