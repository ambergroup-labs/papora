#include "f2fs_fuzzer.hh"

static f2fs_fuzzer f2fs_fuzzer;

extern "C" void compress(const char *input_path, void *buffer, const char *meta_path) {
  f2fs_fuzzer.compress(input_path, buffer, meta_path);
}

extern "C" void decompress(const void *mem, void *out_ptr = NULL, size_t len = 0) {
  f2fs_fuzzer.decompress(mem, out_ptr, len);
}

extern "C" void sync_to_file(const char *path) { f2fs_fuzzer.sync_to_file(path); }

extern "C" void overwrite_to_file(const char *path, size_t off, size_t len) {
  f2fs_fuzzer.overwrite_to_file(path, off, len);
}
