#ifndef FS_FUZZ_HFSPLUS_FUZZER_HH
#define FS_FUZZ_HFSPLUS_FUZZER_HH

#include <stdint.h>
#include <string.h>
#include <vector>

#include "fsfuzzer.hh"

// Image wrapper for HFS+ (bare volume: no partition map, no HFS wrapper).
//
// Metadata records:
//   VH     volume header (offset 1024) and its backup (1024 bytes before the end)
//   ALLOC  allocation bitmap
//   TREE   every non-zero node of the extents, catalog and attributes B-trees
// HFS+ has no checksums. After mutation only the header fields that decide "mount at all" and
// "mount read-write" are restored; everything else is left to the fuzzer.
class hfsplus_fuzzer : public fsfuzzer {
 public:
  enum REC_TYPE { TYPE_VH, TYPE_ALLOC, TYPE_TREE };

  struct Meta_Rec {
    REC_TYPE rec_type;
    uint64_t offset_to_image;
    uint64_t offset_to_meta_file;
    uint64_t length;
  };

  hfsplus_fuzzer() : fsfuzzer("hfsplus"), cur_off(0) {}

  void compress(const char *in_path, void *buffer, const char *meta_path = NULL);
  void decompress(const void *meta_buffer, void *out_ptr = NULL, size_t len = 0,
                  bool checksum = true);

 private:
  void fix_header(uint8_t *vh);
  void save_meta_rec(uint64_t off, uint64_t len, REC_TYPE type);
  std::vector<uint64_t> fork_blocks(const uint8_t *fork);
  void add_tree(const uint8_t *fork);

  std::vector<Meta_Rec> metadata_rec;
  uint64_t cur_off;
  uint32_t block_size;
  uint8_t seed_sig[4];  // signature + version of the seed
};

#endif
