#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <algorithm>

#include "hfsplus_fuzzer.hh"

#define U8P(p) ((uint8_t *)(p))
static inline uint16_t rd16(const uint8_t *p) { return p[0] << 8 | p[1]; }
static inline uint32_t rd32(const uint8_t *p) { return (uint32_t)rd16(p) << 16 | rd16(p + 2); }
static inline void wr32(uint8_t *p, uint32_t v) { p[0] = v >> 24; p[1] = v >> 16; p[2] = v >> 8; p[3] = v; }

#define VH_OFFSET 1024
#define VH_SIZE 512
#define VH_ATTRIBUTES 4
#define VH_BLOCKSIZE 40
#define VH_FORK(i) (112 + 80 * (i))   /* 0 allocation, 1 extents, 2 catalog, 3 attributes */
#define NODE_DESC_SIZE 14             /* B-tree header record follows the node descriptor */
#define VOL_UNMNT (1u << 8)
#define VOL_JOURNALED (1u << 13)
#define VOL_SOFTLOCK (1u << 15)

void hfsplus_fuzzer::save_meta_rec(uint64_t off, uint64_t len, REC_TYPE type) {
  if (off >= image_size_) return;
  if (off + len > image_size_) len = image_size_ - off;
  if (type != TYPE_VH && !metadata_rec.empty()) {  // merge with an adjacent record
    Meta_Rec &p = metadata_rec.back();
    if (p.rec_type == type && p.offset_to_image + p.length == off) {
      p.length += len;
      cur_off += len;
      return;
    }
  }
  Meta_Rec rec = {type, off, cur_off, len};
  metadata_rec.push_back(rec);
  cur_off += len;
}

// Image offset of each allocation block of a special file. Only the 8 extents in the volume
// header are followed, which is all a freshly made seed uses.
std::vector<uint64_t> hfsplus_fuzzer::fork_blocks(const uint8_t *fork) {
  std::vector<uint64_t> out;
  uint32_t total = rd32(fork + 12);
  for (int i = 0; i < 8; i++) {
    uint32_t start = rd32(fork + 16 + 8 * i), count = rd32(fork + 20 + 8 * i);
    for (uint32_t b = 0; b < count && out.size() < total; b++) {
      uint64_t off = ((uint64_t)start + b) * block_size;
      if (off + block_size > image_size_) return out;
      out.push_back(off);
    }
  }
  return out;
}

void hfsplus_fuzzer::add_tree(const uint8_t *fork) {
  std::vector<uint64_t> blocks = fork_blocks(fork);
  if (blocks.empty()) return;
  const uint8_t *img = U8P(image_buffer_);
  uint32_t node_size = rd16(img + blocks[0] + NODE_DESC_SIZE + 18);
  if (node_size < 512 || (node_size & (node_size - 1))) FATAL("[-] bad B-tree node size %u", node_size);
  uint64_t size = (uint64_t)blocks.size() * block_size;
  uint32_t step = std::min(node_size, block_size);
  for (uint64_t n = 0; n + node_size <= size; n += node_size) {
    bool used = false;
    for (uint64_t o = n; o < n + node_size && !used; o += step) {
      const uint8_t *p = img + blocks[o / block_size] + o % block_size;
      used = std::any_of(p, p + step, [](uint8_t c) { return c != 0; });
    }
    if (!used) continue;
    for (uint64_t o = n; o < n + node_size; o += step)
      save_meta_rec(blocks[o / block_size] + o % block_size, step, TYPE_TREE);
  }
}

void hfsplus_fuzzer::compress(const char *in_path, void *buffer, const char *meta_path) {
  struct stat st;
  if (stat(in_path, &st) < 0) FATAL("[-] image %s compression failed.", in_path);
  image_size_ = st.st_size;
  image_buffer_ = buffer;

  int fd = open(in_path, O_RDONLY);
  if (fd < 0 || read(fd, image_buffer_, image_size_) != (ssize_t)image_size_)
    FATAL("[-] image %s compression failed.", in_path);
  close(fd);

  if (image_size_ < 64 * 1024) FATAL("[-] %s is too small.", in_path);
  const uint8_t *vh = U8P(image_buffer_) + VH_OFFSET;
  if (memcmp(vh, "H+", 2) && memcmp(vh, "HX", 2)) FATAL("[-] %s is not an HFS+ image.", in_path);
  memcpy(seed_sig, vh, 4);
  block_size = rd32(vh + VH_BLOCKSIZE);
  if (block_size < 512 || block_size > 65536 || (block_size & (block_size - 1)))
    FATAL("[-] %s: unsupported block size.", in_path);

  metadata_rec.clear();
  cur_off = 0;
  save_meta_rec(VH_OFFSET, VH_SIZE, TYPE_VH);
  for (uint64_t off : fork_blocks(vh + VH_FORK(0))) save_meta_rec(off, block_size, TYPE_ALLOC);
  for (int i = 1; i <= 3; i++) add_tree(vh + VH_FORK(i));
  save_meta_rec(image_size_ - 1024, VH_SIZE, TYPE_VH);

  if (meta_path) {
    int mfd = open(meta_path, O_CREAT | O_RDWR | O_TRUNC, 0666);
    if (mfd < 0) FATAL("[-] image %s compression failed.", in_path);
    for (auto &rec : metadata_rec)
      if (write(mfd, U8P(image_buffer_) + rec.offset_to_image, rec.length) != (ssize_t)rec.length)
        FATAL("[-] image %s compression failed.", in_path);
    close(mfd);
  }
}

void hfsplus_fuzzer::fix_header(uint8_t *vh) {
  memcpy(vh, seed_sig, 4);
  // Not cleanly unmounted, locked or journaled volumes are mounted read-only, which would turn
  // the write half of every program into EROFS.
  uint32_t attr = rd32(vh + VH_ATTRIBUTES);
  wr32(vh + VH_ATTRIBUTES, (attr | VOL_UNMNT) & ~(VOL_JOURNALED | VOL_SOFTLOCK));
}

void hfsplus_fuzzer::decompress(const void *meta_buffer, void *out_ptr, size_t len, bool checksum) {
  void *ptr = out_ptr ? out_ptr : image_buffer_;
  for (auto &rec : metadata_rec) {
    uint8_t *m = U8P(meta_buffer) + rec.offset_to_meta_file;
    if (checksum && rec.rec_type == TYPE_VH) fix_header(m);
    memcpy(U8P(ptr) + rec.offset_to_image, m, rec.length);
  }
  // no msync(): the executor reads the mapping through the page cache (see fs/ntfs3)
}
