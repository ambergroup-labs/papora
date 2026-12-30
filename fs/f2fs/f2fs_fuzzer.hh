#ifndef FS_FUZZ_F2FS_FUZZER_HH
#define FS_FUZZ_F2FS_FUZZER_HH

#include <stdint.h>
#include <string.h>
#include <set>
#include <vector>

#include "fsfuzzer.hh"

// Image wrapper for F2FS (4K blocks, single device).
//
// Metadata records, all found by parsing the seed itself (no dump.f2fs):
//   SB    blocks 0 and 1 (both superblock copies)
//   CP    both checkpoint packs, complete (header, payload, summaries, footer)
//   SIT   every non-zero block of the SIT area (both copies)
//   NAT   every non-zero block of the NAT area (both copies)
//   SSA   every non-zero summary block
//   NODE  every node block in the main area (inodes, direct/indirect, xattr nodes),
//         recognised by its node footer
//   DENT  dentry blocks of directories that are not inline
// Repairs after mutation: superblock magic, and the CRC of the four checkpoint blocks
// (header + footer of each pack). Everything else is the fuzzer's business.
class f2fs_fuzzer : public fsfuzzer {
 public:
  enum REC_TYPE { TYPE_SB, TYPE_CP, TYPE_CP_CRC, TYPE_SIT, TYPE_NAT, TYPE_SSA, TYPE_NODE, TYPE_DENT };

  struct Meta_Rec {
    REC_TYPE rec_type;
    uint64_t offset_to_image;
    uint64_t offset_to_meta_file;
    uint64_t length;
  };

  f2fs_fuzzer() : fsfuzzer("f2fs"), cur_off(0) {}

  void compress(const char *in_path, void *buffer, const char *meta_path = NULL);
  void decompress(const void *meta_buffer, void *out_ptr = NULL, size_t len = 0,
                  bool checksum = true);
  void print_layout();

 private:
  void fix_checksum(Meta_Rec &rec, const void *meta_buffer);
  void add_block(uint64_t blk, REC_TYPE type);
  void add_nonzero_area(uint64_t start_blk, uint64_t nblocks, REC_TYPE type);
  void add_cp_pack(uint64_t start_blk);
  void add_main();

  std::vector<Meta_Rec> metadata_rec;
  std::set<uint64_t> seen;  // blocks already recorded
  uint64_t cur_off;

  uint64_t total_blocks, blocks_per_seg;
  uint64_t cp_blkaddr, sit_blkaddr, nat_blkaddr, ssa_blkaddr, main_blkaddr;
  uint64_t seg_ckpt, seg_sit, seg_nat, seg_ssa, seg_main, max_nid;
};

#endif
