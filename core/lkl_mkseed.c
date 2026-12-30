// Populate a freshly formatted image through LKL (never through the host kernel) and write the
// matching istat file for core/create_corpus.
// usage: lkl_mkseed <image> <fstype> <istat-out> [rich|links]
// Default: only what every file system can hold (directories and regular files).
// "rich" adds a symlink, a hard link and extended attributes; "links" the same without attributes.
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <lkl.h>
#include <lkl_host.h>

#define T_FILE 1
#define T_DIR 2
#define T_SYMLINK 3
#define T_HARDLINK 100   /* a file, as far as istat is concerned */
static struct { const char *path; int type; size_t size; const char *target, *xattr; } tree[] = {
  {".", T_DIR, 0},
  {"foo", T_DIR, 0},
  {"foo/bar", T_DIR, 0},
  {"foo/bar/afile", T_FILE, 9000},
  {"foo/bar/baz", T_FILE, 6},
  {"foo/bar/cfile", T_FILE, 70000},
  {"foo/bar/empty", T_FILE, 0},
  {"foo/bar/a_rather_long_file_name_that_needs_several_name_entries.txt", T_FILE, 100},
  {"foo/bar/\xc3\xa6\xc3\xb8\xc3\xa5", T_FILE, 0},
  {"foo/sub", T_DIR, 0},
  {"foo/sub/inner", T_FILE, 5000},
  /* "rich" only: */
  {"foo/sub/xfile", T_FILE, 300, NULL, "user.seed"},
  {"foo/sub/xdir", T_DIR, 0, NULL, "user.dirattr"},
  {"foo/sub/slink", T_SYMLINK, 0, "../bar/baz"},
  {"foo/sub/hlink", T_HARDLINK, 9000, "foo/bar/afile"},
};
#define N_RICH 4
static size_t N = sizeof(tree) / sizeof(tree[0]) - N_RICH;

static void w32(FILE *f, uint32_t v) { fwrite(&v, 4, 1, f); }

int main(int argc, char **argv) {
  struct lkl_disk disk;
  char mnt[32], path[512];
  static char buf[70000];
  if (argc > 4 && (!strcmp(argv[4], "rich") || !strcmp(argv[4], "links"))) N += N_RICH;
  if (argc > 4 && !strcmp(argv[4], "links"))
    for (size_t i = 0; i < N; i++) tree[i].xattr = NULL;
  if (argc < 4) { fprintf(stderr, "usage: %s image fstype istat-out\n", argv[0]); return 1; }
  disk.fd = open(argv[1], O_RDWR);
  if (disk.fd < 0) { perror(argv[1]); return 1; }
  disk.ops = NULL;
  lkl_host_ops.print = NULL;
  lkl_init(&lkl_host_ops);
  int id = lkl_disk_add(&disk);
  lkl_start_kernel("mem=64M");
  long r = lkl_mount_dev(id, 0, argv[2], 0, NULL, mnt, sizeof(mnt));
  if (r) { fprintf(stderr, "mount: %s\n", lkl_strerror(r)); return 1; }
  for (size_t i = 0; i < sizeof(buf); i++) buf[i] = "papora-seed "[i % 12];
  for (size_t i = 1; i < N; i++) {
    snprintf(path, sizeof(path), "%s/%s", mnt, tree[i].path);
    if (tree[i].type == T_DIR) {
      r = lkl_sys_mkdir(path, 0777);
    } else if (tree[i].type == T_SYMLINK) {
      r = lkl_sys_symlink(tree[i].target, path);
    } else if (tree[i].type == T_HARDLINK) {
      char from[512];
      snprintf(from, sizeof(from), "%s/%s", mnt, tree[i].target);
      r = lkl_sys_link(from, path);
    } else {
      r = lkl_sys_open(path, LKL_O_CREAT | LKL_O_RDWR, 0666);
      if (r >= 0) {
        long fd = r;
        r = lkl_sys_write(fd, buf, tree[i].size);
        lkl_sys_close(fd);
      }
    }
    if (r >= 0 && tree[i].xattr) r = lkl_sys_setxattr(path, tree[i].xattr, buf, 40, 0);
    if (r < 0) { fprintf(stderr, "%s: %s\n", tree[i].path, lkl_strerror(r)); return 1; }
  }
  lkl_sys_sync();
  r = lkl_sys_chdir("/");
  r = lkl_umount_dev(id, 0, 0, 1000);
  if (r) fprintf(stderr, "umount: %s\n", lkl_strerror(r));
  /* verify from a second mount that everything reached the disk */
  long r2 = -1;
  for (int t = 0; t < 100 && r2; t++) {   /* the final mntput is deferred: device stays busy briefly */
    struct __lkl__kernel_timespec ts = {0, 20 * 1000 * 1000};
    lkl_sys_nanosleep(&ts, NULL);
    r2 = lkl_mount_dev(id, 0, argv[2], LKL_MS_RDONLY, NULL, mnt, sizeof(mnt));
  }
  if (r2) { fprintf(stderr, "re-mount: %s\n", lkl_strerror(r2)); return 1; }
  for (size_t i = 1; i < N; i++) {
    struct lkl_stat st;
    snprintf(path, sizeof(path), "%s/%s", mnt, tree[i].path);
    if (tree[i].type == T_SYMLINK) {
      char to[64];
      long l = lkl_sys_readlink(path, to, sizeof(to));
      if (l == (long)strlen(tree[i].target) && !memcmp(to, tree[i].target, l)) continue;
      fprintf(stderr, "verify failed: %s\n", tree[i].path); return 1;
    }
    if (lkl_sys_stat(path, &st) < 0 || (tree[i].type != T_DIR && (size_t)st.st_size != tree[i].size) ||
        (tree[i].type == T_HARDLINK && st.st_nlink != 2) ||
        (tree[i].xattr && lkl_sys_getxattr(path, tree[i].xattr, buf, sizeof(buf)) != 40)) {
      fprintf(stderr, "verify failed: %s\n", tree[i].path); return 1;
    }
  }
  r2 = lkl_umount_dev(id, 0, 0, 1000);
  lkl_sys_halt();
  if (r || r2) return 1;

  FILE *f = fopen(argv[3], "wb");
  if (!f) { perror(argv[3]); return 1; }
  w32(f, N);
  for (size_t i = 0; i < N; i++) {
    w32(f, strlen(tree[i].path)); fwrite(tree[i].path, 1, strlen(tree[i].path), f);
    fputc(tree[i].type == T_HARDLINK ? T_FILE : tree[i].type, f);
    w32(f, tree[i].xattr ? 1 : 0);
    if (tree[i].xattr) { w32(f, strlen(tree[i].xattr)); fputs(tree[i].xattr, f); }
  }
  fclose(f);
  printf("seed populated: %zu objects\n", N);
  return 0;
}
