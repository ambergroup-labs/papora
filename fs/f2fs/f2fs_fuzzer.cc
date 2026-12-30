#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include "f2fs_fuzzer.hh"

#define U8P(p) ((uint8_t *)(p))
static inline uint16_t rd16(const uint8_t *p) { return p[0] | p[1] << 8; }
static inline uint32_t rd32(const uint8_t *p) { return rd16(p) | (uint32_t)rd16(p + 2) << 16; }
static inline void wr32(uint8_t *p, uint32_t v) { p[0] = v; p[1] = v >> 8; p[2] = v >> 16; p[3] = v >> 24; }

#define BLK 4096u
#define F2FS_SUPER_OFFSET 1024
#define F2FS_SUPER_MAGIC 0xF2F52010u
#define CP_CHKSUM_OFFSET (BLK - 4)
#define CP_MIN_CHKSUM_OFFSET 192            /* offsetof(struct f2fs_checkpoint, sit_nat_version_bitmap) */
#define NAT_ENTRY_PER_BLOCK 455
#define NODE_FOOTER_OFF (BLK - 24)          /* nid, ino, flag, cp_ver(8), next_blkaddr */
#define INODE_I_INLINE 3
#define INODE_I_ADDR 360
#define F2FS_INLINE_DENTRY 0x04
#define F2FS_INLINE_DATA 0x02
#define F2FS_EXTRA_ATTR 0x20
#define ADDRS_PER_INODE 923
#define S_IFMT 0170000
#define S_IFDIR 0040000

// crc32_le without pre/post inversion, as the kernel's f2fs_crc32()/f2fs_chksum()
static uint32_t f2fs_crc(uint32_t crc, const uint8_t *p, size_t len) {
  while (len--) {
    crc ^= *p++;
    for (int i = 0; i < 8; i++) crc = (crc >> 1) ^ ((crc & 1) ? 0xedb88320u : 0);
  }
  return crc;
}

void f2fs_fuzzer::add_block(uint64_t blk, REC_TYPE type) {
  if (blk >= total_blocks || (blk + 1) * BLK > image_size_ || seen.count(blk)) return;
  seen.insert(blk);
  // extend the previous record when it is the adjacent block of the same type
  if (!metadata_rec.empty()) {
    Meta_Rec &last = metadata_rec.back();
    if (last.rec_type == type && type != TYPE_CP_CRC &&
        last.offset_to_image + last.length == blk * BLK) {
      last.length += BLK;
      cur_off += BLK;
      return;
    }
  }
  Meta_Rec rec = {type, blk * BLK, cur_off, BLK};
  metadata_rec.push_back(rec);
  cur_off += BLK;
}

void f2fs_fuzzer::add_nonzero_area(uint64_t start_blk, uint64_t nblocks, REC_TYPE type) {
  static const uint8_t zero[BLK] = {0};
  for (uint64_t b = start_blk; b < start_blk + nblocks && (b + 1) * BLK <= image_size_; b++)
    if (memcmp(U8P(image_buffer_) + b * BLK, zero, BLK)) add_block(b, type);
}

// A checkpoint pack: header block, payload, orphan/summary blocks, footer block.
// Header and footer carry a CRC and get their own record type so it can be repaired.
void f2fs_fuzzer::add_cp_pack(uint64_t start_blk) {
  if ((start_blk + 1) * BLK > image_size_) return;
  const uint8_t *cp = U8P(image_buffer_) + start_blk * BLK;
  uint64_t n = rd32(cp + 136);  // cp_pack_total_block_count
  if (n < 2 || n > blocks_per_seg) n = 2;
  add_block(start_blk, TYPE_CP_CRC);
  for (uint64_t i = 1; i + 1 < n; i++) add_block(start_blk + i, TYPE_CP);
  add_block(start_blk + n - 1, TYPE_CP_CRC);
}

// Node blocks are found by their footer instead of by walking the NAT: that needs no
// knowledge of which NAT copy is current, and also catches nodes of the active logs.
void f2fs_fuzzer::add_main() {
  uint64_t end = main_blkaddr + seg_main * blocks_per_seg;
  if (end > total_blocks) end = total_blocks;
  for (uint64_t b = main_blkaddr; b < end && (b + 1) * BLK <= image_size_; b++) {
    const uint8_t *blk = U8P(image_buffer_) + b * BLK;
    uint32_t nid = rd32(blk + NODE_FOOTER_OFF), ino = rd32(blk + NODE_FOOTER_OFF + 4);
    if (!nid || !ino || nid >= max_nid || ino >= max_nid) continue;
    add_block(b, TYPE_NODE);
    if (nid != ino) continue;                                   // not an inode
    if ((rd16(blk) & S_IFMT) != S_IFDIR) continue;
    uint8_t inl = blk[INODE_I_INLINE];
    if (inl & (F2FS_INLINE_DENTRY | F2FS_INLINE_DATA)) continue;  // entries live in the inode
    uint32_t skip = (inl & F2FS_EXTRA_ATTR) ? rd16(blk + INODE_I_ADDR) / 4 : 0;
    for (uint32_t i = skip; i < ADDRS_PER_INODE && INODE_I_ADDR + i * 4 + 4 <= NODE_FOOTER_OFF; i++) {
      uint32_t addr = rd32(blk + INODE_I_ADDR + i * 4);
      if (addr >= main_blkaddr && addr < end) add_block(addr, TYPE_DENT);
    }
  }
}

void f2fs_fuzzer::compress(const char *in_path, void *buffer, const char *meta_path) {
  struct stat st;
  if (stat(in_path, &st) < 0) FATAL("[-] image %s compression failed.", in_path);
  image_size_ = st.st_size;
  image_buffer_ = buffer;

  int fd = open(in_path, O_RDONLY);
  if (fd < 0 || read(fd, image_buffer_, image_size_) != (ssize_t)image_size_)
    FATAL("[-] image %s compression failed.", in_path);
  close(fd);

  const uint8_t *sb = U8P(image_buffer_) + F2FS_SUPER_OFFSET;
  if (image_size_ < 2 * BLK || rd32(sb) != F2FS_SUPER_MAGIC)
    FATAL("[-] %s is not an F2FS image.", in_path);
  if (rd32(sb + 16) != 12) FATAL("[-] %s: only 4K blocks are supported.", in_path);

  blocks_per_seg = 1ull << rd32(sb + 20);
  total_blocks = image_size_ / BLK;
  seg_ckpt = rd32(sb + 52); seg_sit = rd32(sb + 56); seg_nat = rd32(sb + 60);
  seg_ssa = rd32(sb + 64); seg_main = rd32(sb + 68);
  cp_blkaddr = rd32(sb + 76); sit_blkaddr = rd32(sb + 80); nat_blkaddr = rd32(sb + 84);
  ssa_blkaddr = rd32(sb + 88); main_blkaddr = rd32(sb + 92);
  max_nid = (seg_nat / 2) * blocks_per_seg * NAT_ENTRY_PER_BLOCK;
  if (main_blkaddr >= total_blocks) FATAL("[-] %s: main area outside the image.", in_path);

  metadata_rec.clear();
  seen.clear();
  cur_off = 0;

  add_block(0, TYPE_SB);
  add_block(1, TYPE_SB);
  add_cp_pack(cp_blkaddr);
  add_cp_pack(cp_blkaddr + blocks_per_seg);
  add_nonzero_area(sit_blkaddr, seg_sit * blocks_per_seg, TYPE_SIT);
  add_nonzero_area(nat_blkaddr, seg_nat * blocks_per_seg, TYPE_NAT);
  add_nonzero_area(ssa_blkaddr, seg_ssa * blocks_per_seg, TYPE_SSA);
  add_main();

  if (meta_path) {
    int mfd = open(meta_path, O_CREAT | O_RDWR | O_TRUNC, 0666);
    if (mfd < 0) FATAL("[-] image %s compression failed.", in_path);
    for (auto &rec : metadata_rec)
      if (write(mfd, U8P(image_buffer_) + rec.offset_to_image, rec.length) != (ssize_t)rec.length)
        FATAL("[-] image %s compression failed.", in_path);
    close(mfd);
  }
}

void f2fs_fuzzer::fix_checksum(Meta_Rec &rec, const void *meta_buffer) {
  uint8_t *buf = U8P(meta_buffer) + rec.offset_to_meta_file;

  if (rec.rec_type == TYPE_SB) {
    // first superblock copy lives in block 0, second in block 1, both at +1024
    for (uint64_t off = 0; off + BLK <= rec.length; off += BLK)
      wr32(buf + off + F2FS_SUPER_OFFSET, F2FS_SUPER_MAGIC);
    return;
  }

  if (rec.rec_type == TYPE_CP_CRC) {
    // f2fs_checkpoint_chksum(): CRC of everything before the checksum field and, when the
    // field is not at the very end of the block, of everything after it too.
    uint32_t ofs = rd32(buf + 164);  // checksum_offset, as mutated
    if (ofs < CP_MIN_CHKSUM_OFFSET || ofs > CP_CHKSUM_OFFSET) return;  // kernel rejects it anyway
    uint32_t crc = f2fs_crc(F2FS_SUPER_MAGIC, buf, ofs);
    if (ofs < CP_CHKSUM_OFFSET) crc = f2fs_crc(crc, buf + ofs + 4, BLK - ofs - 4);
    wr32(buf + ofs, crc);
  }
}

void f2fs_fuzzer::decompress(const void *meta_buffer, void *out_ptr, size_t len, bool checksum) {
  void *ptr = out_ptr ? out_ptr : image_buffer_;
  for (auto &rec : metadata_rec) {
    if (checksum) fix_checksum(rec, meta_buffer);
    memcpy(U8P(ptr) + rec.offset_to_image, U8P(meta_buffer) + rec.offset_to_meta_file, rec.length);
  }
  // no msync(): the executor reads the mapping through the page cache (see fs/ntfs3)
}

void f2fs_fuzzer::print_layout() {
  static const char *names[] = {"SB", "CP", "CP+crc", "SIT", "NAT", "SSA", "NODE", "DENT"};
  uint64_t per_type[8] = {0};
  for (auto &rec : metadata_rec) per_type[rec.rec_type] += rec.length / BLK;
  for (int i = 0; i < 8; i++) printf("  %-7s %lu blocks\n", names[i], (unsigned long)per_type[i]);
}
