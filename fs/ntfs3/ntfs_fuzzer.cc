#include <map>
#include <set>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include "ntfs.hh"
#include "ntfs_fuzzer.hh"
#include "ntfs_utils.hh"
#include "utils.hh"
#include "wchar.h"
extern "C" {
#include "crc32c.h"
}

#define PtrAdd(x, y) ((uint8_t *)x + y)
#define U8P(x) (uint8_t *)(x)
#define U16P(x) (uint16_t *)(x)
void ntfs_fuzzer::ntfs_parse_mft_rec(RECORD_NUM idx) {
  // TODO: remove it for next new fuzz
  //return;
  FileRecordHeader *mft = (FileRecordHeader *)malloc(bytes_per_mft_rec);
  if (mft == NULL)
    FATAL("[-] malloc for mft record failed.");
  uint8_t *end = U8P(mft) + bytes_per_mft_rec;
  // skip parsing if AFL mutation cause OOB read for MFT records
  if (mft_offset + idx * bytes_per_mft_rec > image_size_ - bytes_per_mft_rec)
    return;

  // copy idx record from MFT
  memcpy(mft, U8P(image_buffer_) + mft_offset + idx * bytes_per_mft_rec,
         bytes_per_mft_rec);

  // save the record
  save_meta_rec(mft_offset + idx * bytes_per_mft_rec, bytes_per_mft_rec, 
    TYPE_MFT, idx);

  switch (idx) {
  // case range: GNU C extension
  case MFT_REC_MFT:
  case MFT_REC_LOG:
  case MFT_REC_BOOT:
  case MFT_REC_BADCLUST:
  case MFT_REC_UPCASE:
    // skip these data
    return;
  default:
    break;
  }

  // if (mft->magic != NTFS_FILE_SIGNATURE)	// AFL may mutate the record
  // content, skip sanity check here
  //  FATAL("[-] mft magic not match %x\n", mft->magic);
  LOGD("===== handle %d MFT record =====\n", idx);

  AttributeHeader *attr =
      (AttributeHeader *)(U8P(mft) +
      ((FileRecordHeader *)mft)->firstAttributeOffset);
  NonResidentAttributeHeader *data = NULL;
  while (U8P(attr) <= end - sizeof(AttributeHeader) &&
         attr->attributeType != ATTR_END) {
    ATTR_TYPE attr_type = (ATTR_TYPE)attr->attributeType;
    LOGD("attr %p, type %x, nonResident %d\n", attr, attr_type,
         attr->nonResident);
    if ((attr_type == ATTR_DATA || attr_type == ATTR_SECURE ||
         attr_type == ATTR_ALLOC || attr_type == ATTR_BITMAP) &&
        attr->nonResident)
      data = (NonResidentAttributeHeader *)attr;

    // move to next attr
    attr = (AttributeHeader *)(U8P(attr) + attr->length);
    if (data == NULL)
      continue;
    RunHeader *dataRun = (RunHeader *)(U8P(data) + data->dataRunsOffset);
    uint64_t clusterNumber = 0;

    // TODO: only deal with important MFT records

    // handle data run
    while (U8P(dataRun) - U8P(data) < data->length &&
           dataRun->lengthFieldBytes &&
           U8P(dataRun) + 1 + dataRun->lengthFieldBytes +
                   dataRun->offsetFieldBytes < end) {
      uint64_t length = 0, offset = 0;

      for (int i = 0; i < dataRun->lengthFieldBytes; i++) {
        length |= (uint64_t)((U8P(dataRun))[1 + i]) << (i * 8);
      }

      if (!length) {
	LOGD("dataRun for %d MFT record attr type %x has length 0!!\n", idx, attr_type);
	return;
      }

      for (int i = 0; i < dataRun->offsetFieldBytes; i++) {
        offset |= (uint64_t)((U8P(dataRun))[1 + dataRun->lengthFieldBytes + i])
                  << (i * 8);
      }

      /* offset is signed, if MSB is 1, then it's a negative number*/
      if (offset & ((uint64_t)1 << (dataRun->offsetFieldBytes * 8 - 1))) {
        for (int i = dataRun->offsetFieldBytes; i < 8; i++) {
          offset |= (uint64_t)0xFF << (i * 8);
        }
      }

      clusterNumber += offset;
      LOGD("data @ cluster %ld and length %ld\n", clusterNumber, length);
      // save each data run
      // here we assign REC_TYPE according to idx, e.g.,
      // MFT_REC_MFT ==> 0
      // MFT_REC_MIRR ==> 1
      // each datarun for different idx may store different information
      REC_TYPE rec_type = TYPE_ATTR;

      // sanity check for AFL mutation
      if ((clusterNumber + length) * bytes_per_cluster > image_size_)
        goto next_data_run;

      switch (idx) {
      case MFT_REC_MFT:
        if (attr_type == ATTR_DATA)
          rec_type = TYPE_MFT;
        break;
      }

      // save data runs
      save_meta_rec(clusterNumber * bytes_per_cluster,
                    length * bytes_per_cluster, rec_type, idx, attr_type);
    next_data_run:
      dataRun = (RunHeader *)(U8P(dataRun) + 1 + dataRun->lengthFieldBytes +
                              dataRun->offsetFieldBytes);
    }

    data = NULL;
  }
}

// ---------------------------------------------------------------------------
// Full parser: every in-use MFT record and the metadata its attributes point to
//
// The original parser above extracts MFT records 0-11 only, i.e. the system
// files. The records of ordinary files and directories, and the index blocks
// of every directory but the root, were never part of the test case, so they
// were never mutated. It also extracted all of $Secure:$SDS (88% of the test
// case for a small seed).
//
// This parser walks the $MFT data runs (the MFT may be fragmented), takes every
// record that is in use, and follows its non-resident attributes:
//   index allocation            -> index blocks, update sequence repaired
//   bitmap, attribute list, security descriptor, reparse point, EA, ...
//                               -> raw clusters, capped
//   unnamed/named data          -> only for system files whose data is
//                                  metadata ($MFTMirr, $LogFile head, $AttrDef,
//                                  $Bitmap, head of $Secure:$SDS)
// File contents are not metadata and stay out.
// ---------------------------------------------------------------------------

#define CAP_ATTR (64 * 1024)    // per non-resident metadata attribute
#define CAP_INDEX (256 * 1024)  // per directory index allocation
#define CAP_SDS (16 * 1024)     // head of $Secure:$SDS (the descriptors in use)
#define CAP_LOG (4 * 4096)      // $LogFile: two restart pages + two log pages
#define LOG_PAGE 4096

// Mark [off, off+len) as extracted. False if it is outside the image or any
// sector of it was extracted before (two attributes claiming the same clusters).
bool ntfs_fuzzer::claim(uint64_t off, uint64_t len) {
  if (!len || off > image_size_ || len > image_size_ - off) return false;
  uint64_t first = off / SECTOR_SIZE, last = (off + len - 1) / SECTOR_SIZE;
  for (uint64_t s = first; s <= last; s++)
    if (claimed[s]) return false;
  for (uint64_t s = first; s <= last; s++) claimed[s] = true;
  return true;
}

// Decode the run list of a non-resident attribute into (byte offset, byte
// length) extents on the image. Sparse runs are skipped. False if malformed.
bool ntfs_fuzzer::attr_runs(const uint8_t *rec_end,
                            const NonResidentAttributeHeader *attr,
                            std::vector<extent_t> &out) {
  const uint8_t *a = (const uint8_t *)attr;
  if (a + sizeof(NonResidentAttributeHeader) > rec_end) return false;
  const uint8_t *attr_end = a + attr->length;
  if (attr_end > rec_end || attr->dataRunsOffset >= attr->length) return false;
  const uint8_t *p = a + attr->dataRunsOffset;
  int64_t lcn = 0;

  while (p < attr_end && *p) {
    unsigned len_bytes = *p & 0xf, off_bytes = *p >> 4;
    if (!len_bytes || len_bytes > 8 || off_bytes > 8 ||
        p + 1 + len_bytes + off_bytes > attr_end)
      return false;
    uint64_t length = 0;
    for (unsigned i = 0; i < len_bytes; i++)
      length |= (uint64_t)p[1 + i] << (i * 8);
    if (off_bytes) {
      int64_t delta = 0;
      for (unsigned i = 0; i < off_bytes; i++)
        delta |= (int64_t)p[1 + len_bytes + i] << (i * 8);
      if (off_bytes < 8 && (delta & ((int64_t)1 << (off_bytes * 8 - 1))))
        delta |= ~(((int64_t)1 << (off_bytes * 8)) - 1);  // sign extend
      lcn += delta;
      if (lcn < 0 || !length ||
          (uint64_t)lcn > image_size_ / bytes_per_cluster ||
          length > image_size_ / bytes_per_cluster - (uint64_t)lcn)
        return false;
      out.push_back(extent_t((uint64_t)lcn * bytes_per_cluster,
                             length * bytes_per_cluster));
    }
    p += 1 + len_bytes + off_bytes;
  }
  return true;
}

// Add the first `cap` bytes of an attribute's clusters to the metadata, in
// whole multiples of `unit` so that blocks with an update sequence stay whole.
void ntfs_fuzzer::save_attr_extents(const std::vector<extent_t> &runs,
                                    uint64_t cap, uint64_t unit,
                                    REC_TYPE rec_type, RECORD_NUM mft_id,
                                    ATTR_TYPE attr_type) {
  uint64_t left = cap;
  for (auto &run : runs) {
    uint64_t len = run.second < left ? run.second : left;
    len -= len % unit;
    if (!len) break;
    if (claim(run.first, len))
      save_meta_rec(run.first, len, rec_type, mft_id, attr_type);
    left -= len;
  }
}

bool ntfs_fuzzer::ntfs_parse_all_records() {
  const uint8_t *img = U8P(image_buffer_);
  uint32_t rs = bytes_per_mft_rec;

  if (!rs || rs % SECTOR_SIZE || !bytes_per_cluster ||
      mft_offset > image_size_ || rs > image_size_ - mft_offset)
    return false;
  if (!bytes_per_index_rec || bytes_per_index_rec % SECTOR_SIZE)
    bytes_per_index_rec = 4096;

  // 1. where the MFT is: the unnamed $DATA of record 0
  std::vector<extent_t> mft_runs;
  {
    const uint8_t *r = img + mft_offset, *end = r + rs;
    const FileRecordHeader *h = (const FileRecordHeader *)r;
    if (h->magic != NTFS_FILE_SIGNATURE) return false;
    const uint8_t *a = r + h->firstAttributeOffset;
    while (a + sizeof(AttributeHeader) <= end) {
      const AttributeHeader *ah = (const AttributeHeader *)a;
      if (ah->attributeType == ATTR_END || ah->length < sizeof(AttributeHeader) ||
          a + ah->length > end)
        break;
      if (ah->attributeType == ATTR_DATA && ah->nonResident && !ah->nameLength) {
        if (!attr_runs(end, (const NonResidentAttributeHeader *)a, mft_runs))
          return false;
        break;
      }
      a += ah->length;
    }
  }
  if (mft_runs.empty() || mft_runs[0].first != mft_offset) return false;

  claimed.assign(image_size_ / SECTOR_SIZE + 1, false);
  claim(0, SECTOR_SIZE);  // boot sector, saved by ntfs_parse_boot_sector()

  // 2. every in-use record, then what its attributes point to
  uint32_t recno = 0;
  for (auto &run : mft_runs) {
    for (uint64_t off = run.first; off + rs <= run.first + run.second;
         off += rs, recno++) {
      const uint8_t *r = img + off, *end = r + rs;
      const FileRecordHeader *h = (const FileRecordHeader *)r;
      if (h->magic != NTFS_FILE_SIGNATURE || !(h->flags & 1)) continue;
      if (!claim(off, rs)) continue;
      RECORD_NUM id = (RECORD_NUM)recno;
      save_meta_rec(off, rs, TYPE_MFT, id);

      const uint8_t *a = r + h->firstAttributeOffset;
      while (a + sizeof(AttributeHeader) <= end) {
        const AttributeHeader *ah = (const AttributeHeader *)a;
        if (ah->attributeType == ATTR_END ||
            ah->length < sizeof(AttributeHeader) || a + ah->length > end)
          break;
        if (ah->nonResident) {
          ATTR_TYPE type = (ATTR_TYPE)ah->attributeType;
          uint64_t cap = 0, unit = SECTOR_SIZE;
          REC_TYPE rt = TYPE_ATTR;

          if (type == ATTR_ALLOC) {
            cap = CAP_INDEX, unit = bytes_per_index_rec, rt = TYPE_INDX;
          } else if (type == ATTR_DATA) {
            switch (recno) {
            case MFT_REC_MIRR:  // copies of the first MFT records
              cap = 16 * (uint64_t)rs, unit = rs, rt = TYPE_MFT;
              break;
            case MFT_REC_LOG:
              cap = CAP_LOG, unit = LOG_PAGE, rt = TYPE_LOG;
              break;
            case MFT_REC_ATTR:
            case MFT_REC_BITMAP:
              cap = CAP_ATTR;
              break;
            case MFT_REC_SECURE:
              cap = CAP_SDS;
              break;
            default:  // $MFT itself, $Boot, $BadClus, $UpCase, file contents
              break;
            }
          } else {
            cap = CAP_ATTR;
          }

          std::vector<extent_t> runs;
          if (cap && attr_runs(end, (const NonResidentAttributeHeader *)a, runs))
            save_attr_extents(runs, cap, unit, rt, id, type);
        }
        a += ah->length;
      }
    }
  }
  return true;
}

ntfs_fuzzer::ntfs_fuzzer() : fsfuzzer("ntfs") {
  cur_off = 0;
  memset(meta_rec, 0, sizeof(meta_rec));

  // LOGD("[+] sizeof(FileRecordHeader) = %zd\n", sizeof(FileRecordHeader));
  // deal with each records in MFT, 1 by 1, we don't have a better way to do it
  // C++ can't simply loop through enum when their values are specified, e.g.,
  // ONE = 1, THREE = 3, and so on
  // of course we can use switch case, but it's doesn't really have any
  // difference here
  for (int i = MFT_REC_MFT; i <= MFT_REC_RESERVED; i++) {
    meta_rec[i].handler = (HANDLER)&ntfs_fuzzer::ntfs_parse_mft_rec;
  }

  // skip MFT_REC_LOG / MFT_REC_BOOT / MFT_REC_BADCLUST
  //meta_rec[MFT_REC_LOG].handler = meta_rec[MFT_REC_BOOT].handler =
  //    meta_rec[MFT_REC_BADCLUST].handler = NULL;

  // skip MFT_REC_SECURE / MFT_REC_UPCASE
  //meta_rec[MFT_REC_SECURE].handler = meta_rec[MFT_REC_UPCASE].handler = NULL;

  // add MFT_REC_FREE / MFT_REC_USER
  // meta_rec[MFT_REC_FREE].handler = (HANDLER)&ntfs_fuzzer::ntfs_parse_mft_rec;
  // meta_rec[MFT_REC_USER].handler = (HANDLER)&ntfs_fuzzer::ntfs_parse_mft_rec;
}

void ntfs_fuzzer::fix_checksum(Meta_Rec &rec, const void *meta_buffer, size_t meta_len) {
  uint8_t *buf = U8P(meta_buffer) + rec.offset_to_meta_file;
  uint8_t *end = buf + rec.length;
  if (rec.rec_type == TYPE_BOOT) {
    BootSector *boot = (BootSector *)buf;
    // here we'll apply some sanity fixups
    // 1. name must be "NTFS    " (4 spaces)
    memcpy(boot->name, "NTFS    ", 8);
    // 2. boot->bytesPerSector should be multiple of 256 and >= 512
    boot->bytesPerSector &= ~(0xFFL);
    if (boot->bytesPerSector == 0)
      boot->bytesPerSector = 512;
    else
      for (int i = 15; i > 8; i--) {
        if (boot->bytesPerSector & (1 << i)) {
          boot->bytesPerSector = 1 << i;
          break;
        }
      }

    return;
  }

  if (rec.rec_type == TYPE_MFT) {
    #if 1
    // step1. fixup values
    // TODO: smarter way for fix-up values
    // the fuzzer will mutate the metadata, so there are chances that fix-up offset are modified
    // the offset value might be legit or not, and it affects the R/W, so here we leave it to the fuzzer
    
    uint8_t *tmp = buf;
    // last pos
    uint16_t *last = U16P(end - sizeof(uint16_t));
    uint32_t rec_num = rec.length / bytes_per_mft_rec;
    LOGD("we have %d MFT rec\n", rec_num);
    for (int i = 0; i < rec_num; i++) {
      FileRecordHeader *mft = (FileRecordHeader *)(tmp);
      uint16_t *fixup = U16P(tmp + mft->updateSequenceOffset);
      if (fixup > last) {
        LOGD("fixup out of bound: fixup: %p last: %p", fixup, last);
        return;
      }
      LOGD("[fixup] fix offset: %hd\n", mft->updateSequenceOffset);
      //if (mft->updateSequenceSize != 0) LOGD("[checksum] signature is %hx\n", *fixup);
      for (int j = 1; j <= bytes_per_mft_rec / bytes_per_sector; j++) {
        uint16_t *cur = U16P(tmp + bytes_per_sector * j - sizeof(uint16_t));
        //LOGD("cur: %hx, fixup: %hx\n", *cur, *(fixup + j));
        if (cur > last) {
          LOGD("fixup out of bound: cur: %p last: %p", cur, last);
          return;
        }
        // let fixup match
        *cur = *fixup;
      }
    
      tmp += bytes_per_mft_rec;
    }
    
    // step 2. deal with different MFT records
    #if 0
    FileRecordHeader *mft = (FileRecordHeader *)(buf);
    AttributeHeader *attr =
      (AttributeHeader *)(U8P(mft) + mft->firstAttributeOffset);
    switch (rec.mft_id) {
    case MFT_REC_UPCASE:
      while (U8P(attr) <= end - sizeof(NonResidentAttributeHeader) && attr->attributeType != ATTR_END) {
        if (attr->attributeType == ATTR_DATA && attr->nonResident) {
          NonResidentAttributeHeader *nr_attr = (NonResidentAttributeHeader *)attr;
          // the data size is fixed for MFT_REC_UPCASE
          // there is a sanity check for this in ntfs3
          nr_attr->attributeSize = 0x10000 * sizeof(short);
          return;
        }
        
      next_attr:
        attr = (AttributeHeader *)(U8P(attr) + attr->length);
      }
    
    default:
      break;
    }
    #endif
    
    return;
    #endif
  }

  if (rec.rec_type == TYPE_INDX || rec.rec_type == TYPE_LOG) {
    // Same multi-sector protection as MFT records: the last two bytes of every
    // sector must equal the update sequence number stored in the block. A log
    // page is only repaired while it still has a log signature, because the
    // page size is an assumption there.
    uint32_t unit = rec.rec_type == TYPE_INDX ? bytes_per_index_rec : LOG_PAGE;
    for (uint8_t *blk = buf; blk + unit <= end; blk += unit) {
      uint32_t magic = *(uint32_t *)blk;
      if (rec.rec_type == TYPE_LOG && magic != NTFS_RSTR_SIGNATURE &&
          magic != NTFS_RCRD_SIGNATURE)
        continue;
      uint16_t usa_off = *U16P(blk + 4);
      if ((uint32_t)usa_off + sizeof(uint16_t) > unit) continue;
      uint16_t usn = *U16P(blk + usa_off);
      for (uint32_t j = 1; j <= unit / bytes_per_sector; j++)
        *U16P(blk + bytes_per_sector * j - sizeof(uint16_t)) = usn;
    }
    return;
  }

  if (rec.rec_type == TYPE_ATTR) {
    switch(rec.mft_id) {
    // TODO: fixup values for ATTR_ALLOC
    case MFT_REC_ROOT:
      break;
    default:
      break;
    }

    return;
  }
}

uint64_t ntfs_fuzzer::logical_to_physical(uint64_t logical) {
  std::map<address_range, uint64_t>::iterator it =
      this->address_map.find({logical, 1});
  if (it == this->address_map.end()) {
    return -1;
  }
  return it->second + (logical - it->first.start);
}

void ntfs_fuzzer::ntfs_parse_boot_sector(BootSector *boot) {
  // Load boot sector
  memcpy(boot, U8P(image_buffer_), SECTOR_SIZE);
  this->boot = boot;

  // save boot sector
  save_meta_rec(0, SECTOR_SIZE, TYPE_BOOT);

  // though ntfs3 implementation will get it from boot sector
  // but only use it for sanity check, e.g., ntfs_init_from_boot()
  // rest code logic use hardcode SECTOR_SIZE (512), so we use it here
  //this->bytes_per_sector = boot->bytesPerSector;
  this->bytes_per_sector = SECTOR_SIZE;
  // sectors per cluster formula
  // 0 to 128 ==> 0-128 sectors
  // 244 to 255 ==>  2^(256-n) sectors
  // (but the ntfs3 implementation not follows)
  // we copy from linux ntfs3 implementation
  this->sectors_per_cluster = boot->sectorsPerCluster <= 0x80
                                  ? boot->sectorsPerCluster
                                  : (1u << (0 - boot->sectorsPerCluster));
  this->bytes_per_cluster = this->bytes_per_sector * this->sectors_per_cluster;
  this->bytes_per_mft_rec =
      boot->clustersPerFileRecord < 0
          ? 1 << (-boot->clustersPerFileRecord)
          : boot->clustersPerFileRecord * this->bytes_per_cluster;
  this->bytes_per_index_rec =
      boot->clustersPerIndexBlock < 0
          ? 1 << (-boot->clustersPerIndexBlock)
          : boot->clustersPerIndexBlock * this->bytes_per_cluster;
  this->mft_offset = boot->mftStart * this->bytes_per_cluster;
  // print_boot_sector(this);
}

void ntfs_fuzzer::compress(const char *in_path, void *buffer,
                           const char *meta_path) {
  bool generate_meta_image = meta_path != NULL;

  int in_image_fd = open(in_path, O_RDONLY);
  if (in_image_fd < 0) {
    FATAL("[-] image %s compression failed.", in_path);
  }

  struct stat st;
  if (fstat(in_image_fd, &st) != 0) {
    FATAL("[-] image %s compression failed.", in_path);
  }

  image_size_ = st.st_size;
  image_buffer_ = buffer;

  if (read(in_image_fd, image_buffer_, image_size_) != image_size_)
    FATAL("[-] image %s compression failed.", in_path);

  close(in_image_fd);

#if 1
  int meta_image_fd = -1;
  if (generate_meta_image) {
    meta_image_fd = open(meta_path, O_CREAT | O_RDWR | O_TRUNC, 0666);
    if (meta_image_fd < 0) {
      FATAL("[-] image %s compression failed.", in_path);
    }
  }
#endif

  BootSector *boot = (BootSector *)malloc(SECTOR_SIZE);
  ntfs_parse_boot_sector(boot);

  // Full parser by default. PAPORA_NTFS_PARSER=legacy selects the original
  // one (system records 0-11 only), which is needed to load test cases made
  // with it: the two produce different metadata layouts.
  const char *which = getenv("PAPORA_NTFS_PARSER");
  bool legacy = which && !strcmp(which, "legacy");
  if (!legacy && !ntfs_parse_all_records()) {
    fprintf(stderr, "[ntfs] cannot walk the MFT of %s, using the legacy parser\n", in_path);
    metadata_rec.resize(1);  // keep the boot sector
    cur_off = SECTOR_SIZE;
    legacy = true;
  }
  if (legacy) {
    // parse each meta data rec
    for (int i = 0; i < MFT_REC_LAST; i++) {
      if (meta_rec[i].handler != NULL) {
        // special syntax for calling class member function pointer
        (this->*(meta_rec[i].handler))(i);
      }
    }
  }

#if 1
  if (generate_meta_image) {
    if (!save_metadata(meta_image_fd))
      FATAL("[-] image %s compression failed.", in_path);
    close(meta_image_fd);
  }
#endif
  LOGD("compress done\n");
  // print_metadata();
}

void ntfs_fuzzer::decompress(const void *meta_buffer, void *out_ptr, size_t len,
                             bool checksum) {
  // if out_ptr is given, we are decompressing to it other than image_buffer_
  void *ptr = out_ptr ? out_ptr : image_buffer_;
  for (auto &rec : metadata_rec) {
    if (checksum)
      fix_checksum(rec, meta_buffer, len);
    memcpy(U8P(ptr) + rec.offset_to_image,
           U8P(meta_buffer) + rec.offset_to_meta_file, rec.length);
  }
  // No msync(): the executor maps the same file, so it sees these bytes through
  // the page cache at once. MS_SYNC forced a disk write on every execution
  // whenever the image was not on tmpfs.
}
