#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include "udf_fuzzer.hh"

#define U8P(p) ((uint8_t *)(p))
static inline uint16_t rd16(const uint8_t *p) { return p[0] | p[1] << 8; }
static inline uint32_t rd32(const uint8_t *p) { return rd16(p) | (uint32_t)rd16(p + 2) << 16; }
static inline void wr16(uint8_t *p, uint16_t v) { p[0] = v; p[1] = v >> 8; }
static inline void wr32(uint8_t *p, uint32_t v) { wr16(p, v); wr16(p + 2, v >> 16); }

// Offsets are from ECMA-167 / fs/udf/ecma_167.h.
#define TAG_SIZE 16
#define TAG_VERSION 2
#define TAG_CHECKSUM 4
#define TAG_CRC 8
#define TAG_CRC_LEN 10
#define TAG_LOCATION 12
enum { ID_AVDP = 2, ID_PD = 5, ID_LVD = 6, ID_LVID = 9, ID_FSD = 256, ID_FE = 261, ID_SBD = 264, ID_EFE = 266 };
#define AVDP_RESERVE 24          /* extent_ad: length, block */
#define PD_CONTENTS 24           /* regid, 32 bytes */
#define PD_CONTENTS_USE 56       /* partitionHeaderDesc: 5 short_ads */
#define PD_ACCESS_TYPE 184
#define PD_START 188
#define LVD_DOMAIN 216           /* regid, 32 bytes */
#define FSD_DOMAIN 416           /* regid, 32 bytes */
#define LVID_PARTS 72
#define LVID_SIZE 80
#define FILE_TYPE (16 + 11)      /* icbTag.fileType */
#define ICB_FLAGS (16 + 18)      /* icbTag.flags */
#define FILE_TYPE_DIR 4

static uint16_t crc_itu_t(const uint8_t *p, size_t n) {
  static uint16_t tab[256];
  if (!tab[1])
    for (int i = 0; i < 256; i++) {
      uint16_t c = i << 8;
      for (int k = 0; k < 8; k++) c = c & 0x8000 ? c << 1 ^ 0x1021 : c << 1;
      tab[i] = c;
    }
  uint16_t crc = 0;
  while (n--) crc = crc << 8 ^ tab[(crc >> 8 ^ *p++) & 0xff];
  return crc;
}

static uint8_t tag_checksum(const uint8_t *p) {
  uint8_t sum = 0;
  for (int i = 0; i < TAG_SIZE; i++)
    if (i != TAG_CHECKSUM) sum += p[i];
  return sum;
}

bool udf_fuzzer::valid_tag(const uint8_t *p) {
  uint16_t ver = rd16(p + TAG_VERSION), len = rd16(p + TAG_CRC_LEN);
  return rd16(p) && (ver == 2 || ver == 3) && len && len + TAG_SIZE <= (int)block_size &&
         tag_checksum(p) == p[TAG_CHECKSUM] && crc_itu_t(p + TAG_SIZE, len) == rd16(p + TAG_CRC);
}

void udf_fuzzer::add_block(uint64_t block, REC_TYPE type) {
  if (block >= taken.size() || taken[block]) return;
  taken[block] = true;
  Meta_Rec rec = {type, block * block_size, cur_off, block_size};
  metadata_rec.push_back(rec);
  cur_off += block_size;
}

// Directory entries that no longer fit into the file entry live in ordinary, untagged blocks.
void udf_fuzzer::add_dir_data(const uint8_t *fe) {
  uint32_t base = rd16(fe) == ID_EFE ? 216 : 176, ad = rd16(fe + ICB_FLAGS) & 7;
  uint32_t size = ad == 0 ? 8 : ad == 1 ? 16 : 0;
  if (!size) return;  // inline
  uint64_t off = (uint64_t)base + rd32(fe + base - 8), end = off + rd32(fe + base - 4);
  if (end > block_size) return;
  for (; off + size <= end; off += size) {
    uint32_t len = rd32(fe + off), pos = rd32(fe + off + 4);
    if (!len || len >> 30) continue;  // end, or not recorded
    for (uint32_t b = 0; b < (len + block_size - 1) / block_size && b < taken.size(); b++)
      add_block((uint64_t)part_start + pos + b, TYPE_RAW);
  }
}

void udf_fuzzer::compress(const char *in_path, void *buffer, const char *meta_path) {
  struct stat st;
  if (stat(in_path, &st) < 0) FATAL("[-] image %s compression failed.", in_path);
  image_size_ = st.st_size;
  image_buffer_ = buffer;

  int fd = open(in_path, O_RDONLY);
  if (fd < 0 || read(fd, image_buffer_, image_size_) != (ssize_t)image_size_)
    FATAL("[-] image %s compression failed.", in_path);
  close(fd);

  const uint8_t *img = U8P(image_buffer_), *avdp = NULL;
  for (block_size = 512; block_size <= 4096; block_size <<= 1) {
    avdp = img + 256 * block_size;
    if (257 * (uint64_t)block_size <= image_size_ && rd16(avdp) == ID_AVDP &&
        rd32(avdp + TAG_LOCATION) == 256 && valid_tag(avdp)) break;
  }
  if (block_size > 4096) FATAL("[-] %s is not a UDF image.", in_path);
  uint64_t blocks = image_size_ / block_size;
  uint32_t rsv = rd32(avdp + AVDP_RESERVE + 4), rsv_len = rd32(avdp + AVDP_RESERVE) / block_size;

  metadata_rec.clear();
  taken.assign(blocks, false);
  cur_off = 0;
  part_start = 0;
  for (uint64_t b = 0; b < blocks; b++)
    if (rd16(img + b * block_size) == ID_PD && valid_tag(img + b * block_size)) {
      part_start = rd32(img + b * block_size + PD_START);
      break;
    }
  if (!part_start) FATAL("[-] %s: no partition descriptor.", in_path);

  for (uint64_t b = 0; b < blocks; b++) {
    const uint8_t *p = img + b * block_size;
    uint16_t id = rd16(p);
    uint32_t loc = rd32(p + TAG_LOCATION);
    if (!valid_tag(p) || (loc != b && (uint64_t)loc + part_start != b)) continue;
    if ((b >= rsv && b < (uint64_t)rsv + rsv_len) || (id == ID_AVDP && b != 256)) continue;
    add_block(b, TYPE_TAG);
    if (id == ID_SBD)
      for (uint64_t k = 1; k * block_size < 24 + (uint64_t)rd32(p + 20) && k < blocks; k++)
        add_block(b + k, TYPE_RAW);
    if ((id == ID_FE || id == ID_EFE) && p[FILE_TYPE] == FILE_TYPE_DIR) add_dir_data(p);
  }
  seed_meta.clear();
  for (auto &rec : metadata_rec)
    seed_meta.insert(seed_meta.end(), img + rec.offset_to_image, img + rec.offset_to_image + rec.length);

  if (meta_path) {
    int mfd = open(meta_path, O_CREAT | O_RDWR | O_TRUNC, 0666);
    if (mfd < 0 || write(mfd, seed_meta.data(), seed_meta.size()) != (ssize_t)seed_meta.size())
      FATAL("[-] image %s compression failed.", in_path);
    close(mfd);
  }
}

void udf_fuzzer::fix_tag(uint8_t *p, const uint8_t *seed) {
  uint16_t id = rd16(seed);
  // Volume-level descriptors keep their type; file-level ones may turn into something else.
  if (id <= ID_LVID || id == ID_FSD) wr16(p, id);
  memcpy(p + TAG_VERSION, seed + TAG_VERSION, 2);
  memcpy(p + TAG_LOCATION, seed + TAG_LOCATION, 4);

  // Any of these makes the kernel refuse a read-write mount.
  if (id == ID_LVD) memcpy(p + LVD_DOMAIN, seed + LVD_DOMAIN, 32);
  if (id == ID_FSD) memcpy(p + FSD_DOMAIN, seed + FSD_DOMAIN, 32);
  if (id == ID_PD) {
    memcpy(p + PD_CONTENTS, seed + PD_CONTENTS, 32);
    memcpy(p + PD_ACCESS_TYPE, seed + PD_ACCESS_TYPE, 4);
    uint8_t *use = p + PD_CONTENTS_USE;  // exactly one of unallocated-space table / bitmap
    if (!rd32(use) == !rd32(use + 8)) memcpy(use, seed + PD_CONTENTS_USE, 16);
    wr32(use + 24, 0);                   // no freed-space table or bitmap
    wr32(use + 32, 0);
  }
  if (id == ID_LVID) {
    memcpy(p + LVID_PARTS, seed + LVID_PARTS, 8);  // numOfPartitions, lengthOfImpUse
    uint32_t rev = LVID_SIZE + 8 * rd32(seed + LVID_PARTS) + 40;  // min read / write revision
    if (rev + 4 <= block_size) memcpy(p + rev, seed + rev, 4);
  }

  if (rd16(p + TAG_CRC_LEN) + TAG_SIZE > (int)block_size) memcpy(p + TAG_CRC_LEN, seed + TAG_CRC_LEN, 2);
  wr16(p + TAG_CRC, crc_itu_t(p + TAG_SIZE, rd16(p + TAG_CRC_LEN)));
  p[TAG_CHECKSUM] = tag_checksum(p);
}

void udf_fuzzer::decompress(const void *meta_buffer, void *out_ptr, size_t len, bool checksum) {
  void *ptr = out_ptr ? out_ptr : image_buffer_;
  for (auto &rec : metadata_rec) {
    uint8_t *m = U8P(meta_buffer) + rec.offset_to_meta_file;
    if (checksum && rec.rec_type == TYPE_TAG) fix_tag(m, &seed_meta[rec.offset_to_meta_file]);
    memcpy(U8P(ptr) + rec.offset_to_image, m, rec.length);
  }
  // no msync(): the executor reads the mapping through the page cache (see fs/ntfs3)
}
