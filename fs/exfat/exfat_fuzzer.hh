#ifndef FS_FUZZ_EXFAT_FUZZER_HH
#define FS_FUZZ_EXFAT_FUZZER_HH

#include <stdint.h>
#include <string.h>
#include <set>
#include <vector>

#include "fsfuzzer.hh"

// Image wrapper for exFAT: tells the fuzzer which bytes of a seed image are metadata, and
// repairs the checksums the kernel insists on after those bytes were mutated.
//
// Metadata records:
//   BOOT  main boot region (12 sectors: boot sector, extended boot sectors, OEM, reserved, checksum)
//   FAT   the whole (first) FAT
//   SYS   allocation bitmap and up-case table clusters
//   DIR   every cluster of every directory (root included), contiguous clusters merged
class exfat_fuzzer : public fsfuzzer {
 public:
  enum REC_TYPE { TYPE_BOOT, TYPE_FAT, TYPE_SYS, TYPE_DIR };

  struct Meta_Rec {
    REC_TYPE rec_type;
    uint64_t offset_to_image;
    uint64_t offset_to_meta_file;
    uint64_t length;
  };

  exfat_fuzzer() : fsfuzzer("exfat"), cur_off(0) {}

  void compress(const char *in_path, void *buffer, const char *meta_path = NULL);
  void decompress(const void *meta_buffer, void *out_ptr = NULL, size_t len = 0,
                  bool checksum = true);

 private:
  void fix_checksum(Meta_Rec &rec, const void *meta_buffer);
  void save_meta_rec(uint64_t off, uint64_t len, REC_TYPE type);
  std::vector<uint32_t> chain(uint32_t first, uint64_t size, bool no_fat_chain);
  void add_clusters(const std::vector<uint32_t> &clusters, REC_TYPE type);
  void parse_dir(uint32_t first, uint64_t size, bool no_fat_chain, int depth);
  uint64_t cluster_off(uint32_t c) { return heap_off + (uint64_t)(c - 2) * cluster_size; }
  bool valid_cluster(uint32_t c) { return c >= 2 && c < cluster_count + 2; }

  std::vector<Meta_Rec> metadata_rec;
  std::set<uint32_t> seen;  // clusters already recorded (loops, shared clusters)
  uint64_t cur_off;

  uint32_t sector_size, cluster_size, cluster_count;
  uint64_t fat_off, fat_len, heap_off;
};

#endif
