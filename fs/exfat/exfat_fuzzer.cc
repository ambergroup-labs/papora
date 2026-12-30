#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include "exfat_fuzzer.hh"

#define U8P(p) ((uint8_t *)(p))
static inline uint16_t rd16(const uint8_t *p) { return p[0] | p[1] << 8; }
static inline uint32_t rd32(const uint8_t *p) { return rd16(p) | (uint32_t)rd16(p + 2) << 16; }
static inline uint64_t rd64(const uint8_t *p) { return rd32(p) | (uint64_t)rd32(p + 4) << 32; }
static inline void wr16(uint8_t *p, uint16_t v) { p[0] = v; p[1] = v >> 8; }
static inline void wr32(uint8_t *p, uint32_t v) { wr16(p, v); wr16(p + 2, v >> 16); }

#define BOOT_REGION_SECTORS 12      /* boot + 8 extended + OEM + reserved + checksum */
#define DENTRY_SIZE 32
#define ENTRY_BITMAP 0x81
#define ENTRY_UPCASE 0x82
#define ENTRY_FILE 0x85
#define ENTRY_STREAM 0xC0
#define ATTR_DIRECTORY 0x10
#define FLAG_NO_FAT_CHAIN 0x02
#define MAX_DIR_DEPTH 16

void exfat_fuzzer::save_meta_rec(uint64_t off, uint64_t len, REC_TYPE type) {
  if (off >= image_size_) return;
  if (off + len > image_size_) len = image_size_ - off;
  Meta_Rec rec = {type, off, cur_off, len};
  metadata_rec.push_back(rec);
  cur_off += len;
}

// Clusters of an object, following the FAT unless the stream is marked contiguous.
std::vector<uint32_t> exfat_fuzzer::chain(uint32_t first, uint64_t size, bool no_fat_chain) {
  std::vector<uint32_t> out;
  uint64_t want = size ? (size + cluster_size - 1) / cluster_size : (uint64_t)-1;
  uint32_t c = first;
  const uint8_t *fat = U8P(image_buffer_) + fat_off;
  while (valid_cluster(c) && out.size() < want && out.size() <= cluster_count) {
    out.push_back(c);
    if (no_fat_chain) {
      if (!size) break;
      c++;
    } else {
      if ((uint64_t)c * 4 + 4 > fat_len) break;
      c = rd32(fat + (uint64_t)c * 4);
    }
  }
  return out;
}

// Record clusters as metadata; runs of adjacent clusters become one record, so that a
// directory entry set crossing a cluster boundary can still be checksummed.
void exfat_fuzzer::add_clusters(const std::vector<uint32_t> &clusters, REC_TYPE type) {
  size_t i = 0;
  while (i < clusters.size()) {
    if (seen.count(clusters[i])) { i++; continue; }
    size_t j = i;
    seen.insert(clusters[i]);
    while (j + 1 < clusters.size() && clusters[j + 1] == clusters[j] + 1 && !seen.count(clusters[j + 1]))
      seen.insert(clusters[++j]);
    save_meta_rec(cluster_off(clusters[i]), (uint64_t)(j - i + 1) * cluster_size, type);
    i = j + 1;
  }
}

void exfat_fuzzer::parse_dir(uint32_t first, uint64_t size, bool no_fat_chain, int depth) {
  if (depth > MAX_DIR_DEPTH || !valid_cluster(first) || seen.count(first)) return;
  std::vector<uint32_t> clusters = chain(first, size, no_fat_chain);
  add_clusters(clusters, TYPE_DIR);

  for (uint32_t c : clusters) {
    const uint8_t *base = U8P(image_buffer_) + cluster_off(c);
    if (cluster_off(c) + cluster_size > image_size_) break;
    for (uint32_t off = 0; off + DENTRY_SIZE <= cluster_size; off += DENTRY_SIZE) {
      const uint8_t *e = base + off;
      if (e[0] == 0) return;  // end of directory
      if (e[0] == ENTRY_BITMAP || e[0] == ENTRY_UPCASE) {
        add_clusters(chain(rd32(e + 20), rd64(e + 24), false), TYPE_SYS);
      } else if (e[0] == ENTRY_FILE && off + 2 * DENTRY_SIZE <= cluster_size) {
        const uint8_t *s = e + DENTRY_SIZE;  // stream extension follows the file entry
        if (s[0] == ENTRY_STREAM && (rd16(e + 4) & ATTR_DIRECTORY))
          parse_dir(rd32(s + 20), rd64(s + 24), s[1] & FLAG_NO_FAT_CHAIN, depth + 1);
      }
    }
  }
}

void exfat_fuzzer::compress(const char *in_path, void *buffer, const char *meta_path) {
  struct stat st;
  if (stat(in_path, &st) < 0) FATAL("[-] image %s compression failed.", in_path);
  image_size_ = st.st_size;
  image_buffer_ = buffer;

  int fd = open(in_path, O_RDONLY);
  if (fd < 0 || read(fd, image_buffer_, image_size_) != (ssize_t)image_size_)
    FATAL("[-] image %s compression failed.", in_path);
  close(fd);

  const uint8_t *boot = U8P(image_buffer_);
  if (image_size_ < 512 * 24 || memcmp(boot + 3, "EXFAT   ", 8))
    FATAL("[-] %s is not an exFAT image.", in_path);
  if (boot[108] < 9 || boot[108] > 12 || boot[109] > 25 - boot[108])
    FATAL("[-] %s: unsupported sector/cluster size.", in_path);

  sector_size = 1u << boot[108];
  cluster_size = sector_size << boot[109];
  fat_off = (uint64_t)rd32(boot + 80) * sector_size;
  fat_len = (uint64_t)rd32(boot + 84) * sector_size;
  heap_off = (uint64_t)rd32(boot + 88) * sector_size;
  cluster_count = rd32(boot + 92);
  if (fat_off + fat_len > image_size_ || heap_off >= image_size_)
    FATAL("[-] %s: FAT or cluster heap outside the image.", in_path);

  metadata_rec.clear();
  seen.clear();
  cur_off = 0;

  save_meta_rec(0, (uint64_t)BOOT_REGION_SECTORS * sector_size, TYPE_BOOT);
  save_meta_rec(fat_off, fat_len, TYPE_FAT);
  parse_dir(rd32(boot + 96), 0, false, 0);  // root directory has no size: follow the FAT

  if (meta_path) {
    int mfd = open(meta_path, O_CREAT | O_RDWR | O_TRUNC, 0666);
    if (mfd < 0) FATAL("[-] image %s compression failed.", in_path);
    for (auto &rec : metadata_rec)
      if (write(mfd, U8P(image_buffer_) + rec.offset_to_image, rec.length) != (ssize_t)rec.length)
        FATAL("[-] image %s compression failed.", in_path);
    close(mfd);
  }
}

// Repairs done on the (mutated) metadata before it is written into the image.
// Everything else is left to the fuzzer on purpose.
void exfat_fuzzer::fix_checksum(Meta_Rec &rec, const void *meta_buffer) {
  uint8_t *buf = U8P(meta_buffer) + rec.offset_to_meta_file;

  if (rec.rec_type == TYPE_BOOT) {
    if (rec.length < (uint64_t)BOOT_REGION_SECTORS * sector_size) return;
    // 1. what the kernel checks before it looks at anything else
    memcpy(buf + 3, "EXFAT   ", 8);
    memset(buf + 11, 0, 53);                 // MustBeZero
    wr16(buf + 510, 0xAA55);                 // boot signature
    // 2. boot region checksum: sectors 0..10, skipping VolumeFlags and PercentInUse,
    //    repeated over the whole 12th sector
    uint32_t sum = 0;
    for (uint32_t i = 0; i < 11 * sector_size; i++) {
      if (i == 106 || i == 107 || i == 112) continue;
      sum = ((sum & 1) ? 0x80000000u : 0) + (sum >> 1) + buf[i];
    }
    for (uint32_t i = 0; i + 4 <= sector_size; i += 4) wr32(buf + 11 * sector_size + i, sum);
    return;
  }

  if (rec.rec_type == TYPE_DIR) {
    // SetChecksum of every file entry set that lies completely inside this record
    for (uint64_t off = 0; off + DENTRY_SIZE <= rec.length; off += DENTRY_SIZE) {
      uint8_t *e = buf + off;
      if (e[0] != ENTRY_FILE) continue;
      uint64_t set_len = ((uint64_t)e[1] + 1) * DENTRY_SIZE;
      if (off + set_len > rec.length) continue;
      uint16_t sum = 0;
      for (uint64_t i = 0; i < set_len; i++) {
        if (i == 2 || i == 3) continue;
        sum = ((sum & 1) ? 0x8000 : 0) + (sum >> 1) + e[i];
      }
      wr16(e + 2, sum);
      off += set_len - DENTRY_SIZE;
    }
  }
}

void exfat_fuzzer::decompress(const void *meta_buffer, void *out_ptr, size_t len, bool checksum) {
  void *ptr = out_ptr ? out_ptr : image_buffer_;
  for (auto &rec : metadata_rec) {
    if (checksum) fix_checksum(rec, meta_buffer);
    memcpy(U8P(ptr) + rec.offset_to_image, U8P(meta_buffer) + rec.offset_to_meta_file, rec.length);
  }
  // no msync(): the executor reads the mapping through the page cache (see fs/ntfs3)
}
