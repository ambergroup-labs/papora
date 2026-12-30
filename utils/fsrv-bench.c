// Fork-server benchmark for papora executors: speaks the AFL fork-server protocol without afl-fuzz.
// usage: fsrv-bench <runs> [-c <metadata-bytes> -o <offset>] -- <executor> <args...>
// FSRV_FLIP=<file>:<offset> inverts that byte of the file after half of the runs: the edge count of
// the last run must then differ from the first one, or the target is not reading the current image.
// Prints executions per second, how many runs ended in a signal, and how many distinct coverage
// maps were seen. With an unchanged input more than one map means the target is not deterministic.
#define _GNU_SOURCE
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/shm.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define MAP_SIZE (1 << 16)
#define FORKSRV_FD 198

static double now(void) {
  struct timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  return t.tv_sec + t.tv_nsec / 1e9;
}

static uint64_t hash_map(const uint8_t *m, int *edges) {
  uint64_t h = 1469598103934665603ULL;
  int n = 0;
  for (int i = 0; i < MAP_SIZE; i++) {
    if (m[i]) n++;
    h = (h ^ (m[i] ? 1 : 0)) * 1099511628211ULL; /* edge set, not hit counts */
  }
  *edges = n;
  return h;
}

int main(int argc, char **argv) {
  if (argc < 4 || strcmp(argv[2], "--")) {
    fprintf(stderr, "usage: %s <runs> -- <executor> <args...>\n", argv[0]);
    return 1;
  }
  int runs = atoi(argv[1]);
  int shm = shmget(IPC_PRIVATE, MAP_SIZE, IPC_CREAT | IPC_EXCL | 0600);
  uint8_t *map = shmat(shm, NULL, 0);
  char id[32];
  snprintf(id, sizeof(id), "%d", shm);
  setenv("__AFL_SHM_ID", id, 1);

  int ctl[2], st[2];
  if (pipe(ctl) || pipe(st)) return 1;
  double t0 = now();
  pid_t srv = fork();
  if (!srv) {
    dup2(ctl[0], FORKSRV_FD);
    dup2(st[1], FORKSRV_FD + 1);
    close(ctl[0]); close(ctl[1]); close(st[0]); close(st[1]);
    int nul = open("/dev/null", 2);
    if (!getenv("FSRV_VERBOSE")) { dup2(nul, 1); dup2(nul, 2); }
    execv(argv[3], argv + 3);
    perror("execv");
    _exit(1);
  }
  close(ctl[0]); close(st[1]);
  uint32_t v;
  if (read(st[0], &v, 4) != 4) { fprintf(stderr, "fork server did not start\n"); return 1; }
  double t1 = now();

  uint64_t seen[64]; int nseen = 0, crashes = 0, min_e = 1 << 30, max_e = 0, first_e = 0, last_e = 0;
  char *flip = getenv("FSRV_FLIP");
  for (int i = 0; i < runs; i++) {
    if (flip && i == runs / 2) {
      char path[512]; long off = 0; unsigned char b;
      snprintf(path, sizeof(path), "%s", flip);
      char *c = strrchr(path, ':');
      if (c) { *c = 0; off = atol(c + 1); }
      int fd = open(path, O_RDWR);
      if (fd < 0 || pread(fd, &b, 1, off) != 1) { perror("FSRV_FLIP"); return 1; }
      b = ~b;
      if (pwrite(fd, &b, 1, off) != 1) { perror("FSRV_FLIP"); return 1; }
      close(fd);
    }
    memset(map, 0, MAP_SIZE);
    v = 0;
    if (write(ctl[1], &v, 4) != 4) break;
    if (read(st[0], &v, 4) != 4) break; /* child pid */
    if (read(st[0], &v, 4) != 4) break; /* wait status */
    if (WIFSIGNALED(v)) crashes++;
    int e; uint64_t h = hash_map(map, &e);
    if (e < min_e) min_e = e;
    if (e > max_e) max_e = e;
    if (!i) first_e = e;
    last_e = e;
    int k = 0;
    while (k < nseen && seen[k] != h) k++;
    if (k == nseen && nseen < 64) seen[nseen++] = h;
  }
  double t2 = now();
  printf("startup %.0f ms, %d runs in %.2f s = %.1f exec/s (%.2f ms each), %d by signal, edges %d..%d, %d distinct map(s)\n",
         (t1 - t0) * 1e3, runs, t2 - t1, runs / (t2 - t1), (t2 - t1) * 1e3 / runs, crashes, min_e, max_e, nseen);
  if (flip) printf("flip: first run %d edges, last run %d edges -> %s\n", first_e, last_e, first_e != last_e ? "change seen" : "CHANGE NOT SEEN");
  kill(srv, SIGKILL);
  shmctl(shm, IPC_RMID, NULL);
  return 0;
}
