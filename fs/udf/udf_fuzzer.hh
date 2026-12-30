#ifndef FS_FUZZ_UDF_FUZZER_HH
#define FS_FUZZ_UDF_FUZZER_HH

#include <stdint.h>
#include <string.h>
#include <vector>

#include "fsfuzzer.hh"

// Image wrapper for UDF (one session, block size 512..4096, one type 1 partition).
//
// Metadata records:
//   TAG  every block that starts with a valid descriptor tag: anchor, volume descriptors,
//        integrity descriptor, space bitmap, file set, file entries (with inline directories),
//        allocation extents
//   RAW  the rest of the space bitmap and directory data stored outside the file entry
// The reserve volume descriptors and the other anchors are left out: they stay intact, as the
// kernel's fallback. After mutation every TAG block gets its seed location and version, a CRC and a
// checksum, and the fields that decide "mount read-write" are restored.
class udf_fuzzer : public fsfuzzer {
 public:
  enum REC_TYPE { TYPE_TAG, TYPE_RAW };

  struct Meta_Rec {
    REC_TYPE rec_type;
    uint64_t offset_to_image;
    uint64_t offset_to_meta_file;
    uint64_t length;
  };

  udf_fuzzer() : fsfuzzer("udf"), cur_off(0) {}

  void compress(const char *in_path, void *buffer, const char *meta_path = NULL);
  void decompress(const void *meta_buffer, void *out_ptr = NULL, size_t len = 0,
                  bool checksum = true);

 private:
  bool valid_tag(const uint8_t *p);
  void fix_tag(uint8_t *p, const uint8_t *seed);
  void add_block(uint64_t block, REC_TYPE type);
  void add_dir_data(const uint8_t *fe);

  std::vector<Meta_Rec> metadata_rec;
  std::vector<bool> taken;
  std::vector<uint8_t> seed_meta;
  uint64_t cur_off;
  uint32_t block_size, part_start;
};

#endif
