#include "udf_fuzzer.hh"

static udf_fuzzer udf_fuzzer;

extern "C" void compress(const char *input_path, void *buffer, const char *meta_path) {
  udf_fuzzer.compress(input_path, buffer, meta_path);
}

extern "C" void decompress(const void *mem, void *out_ptr = NULL, size_t len = 0) {
  udf_fuzzer.decompress(mem, out_ptr, len);
}

extern "C" void sync_to_file(const char *path) { udf_fuzzer.sync_to_file(path); }

extern "C" void overwrite_to_file(const char *path, size_t off, size_t len) {
  udf_fuzzer.overwrite_to_file(path, off, len);
}
