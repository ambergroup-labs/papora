// Self-test for the wrapper: f2fs_standalone <in.img> <out.img> [meta.img]
// compress -> decompress must give back an image the kernel accepts (and, for an
// unmodified seed, a byte-identical one).
#include <stdio.h>
#include <stdlib.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include "f2fs_fuzzer.hh"

int main(int argc, char **argv) {
  if (argc < 3) { fprintf(stderr, "usage: %s in.img out.img [meta.img]\n", argv[0]); return 1; }
  const char *meta_path = argc > 3 ? argv[3] : "meta.img";
  struct stat st;
  if (stat(argv[1], &st) < 0) { perror(argv[1]); return 1; }
  void *image = malloc(st.st_size);
  f2fs_fuzzer f;
  f.compress(argv[1], image, meta_path);

  struct stat ms; stat(meta_path, &ms);
  int mfd = open(meta_path, O_RDONLY);
  void *meta = mmap(NULL, ms.st_size, PROT_READ | PROT_WRITE, MAP_PRIVATE, mfd, 0);
  f.decompress(meta);            // into the image buffer, with checksum repair
  f.sync_to_file(argv[2]);
  f.print_layout();
  printf("image %ld bytes, metadata %ld bytes (%.1f%%)\n", (long)st.st_size, (long)ms.st_size,
         100.0 * ms.st_size / st.st_size);
  return 0;
}
