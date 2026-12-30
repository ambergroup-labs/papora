# Papora on Linux v7.4

The `lkl` submodule is an LKL tree based on Linux v7.4. Supported targets: ntfs3, ntfs, exfat, f2fs, hfsplus, udf.

Tested on Ubuntu 24.04 with gcc 13. clang, LLVM and python2 are no longer needed.

## Build and run

    git clone --recursive https://github.com/ambergroup-labs/papora && cd papora
    ./compile -t ntfs3                     # fuzzers/ntfs3-{fsfuzz,executor,combined,poc}
    make -C fs/ntfs3                       # image wrapper

In an existing clone, run `git submodule update --init` after pulling.

`./compile` cleans the kernel tree when the target changes, so give each target you fuzz at the same
time its own copy of the papora tree **and** of the kernel tree. Do not reuse an `input*` directory for
another target either: it holds metadata from the old seed image, and afl-fuzz crashes on it.

Seeds and afl-fuzz work as described in the top-level README. For the new targets, build the seed
with `core/lkl_mkseed`, which fills a freshly formatted image through LKL (no host mount, no FUSE)
and writes the istat file:

    mkdir -p images prog input output
    truncate -s 4M images/exfat.img && mkfs.exfat -c 4K images/exfat.img
    ./core/lkl_mkseed images/exfat.img exfat istat/exfat.istat
    ./core/create_corpus istat/exfat.istat prog
    make -C fs/exfat && fs/exfat/selftest.sh $PWD
    FST=exfat utils/fuzz.sh 4              # instances 0-3, one per CPU

| target | format the image with | `lkl_mkseed` mode |
|--------|-----------------------|-------------------|
| exfat | `truncate -s 4M`, `mkfs.exfat -c 4K` | |
| f2fs | `truncate -s 48M`, `mkfs.f2fs` (smallest size it accepts) | |
| hfsplus | `truncate -s 2M`, `mkfs.hfsplus -v seed` | `rich` (symlink, hard link, xattrs) |
| udf | `truncate -s 2M`, `mkudffs --media-type=hd --blocksize=512 --udfrev=2.01 --label=seed` | `links` (symlink, hard link) |

Environment variables:

* `PAPORA_LKL_CMDLINE`: kernel command line, e.g. `mem=64M stack_depot_disable=on` (~15% faster).
* `PAPORA_PANIC_DIR`: directory that receives the kernel log of runs that die, one file per distinct
  failure.
* `PAPORA_CRASH_IMGS`: how many crash/hang images each instance keeps (default 30).
* `PAPORA_KEEP_STATE=1`: `<fs>-poc` replays on the image given with `-g` instead of resetting it.

Papora only rewrites metadata blocks between runs, so other changes leak from run to run and a saved
testcase alone often does not reproduce. afl-fuzz therefore saves the pre-run image as `<crash>.img`:

    cp '<crash>.img' r.img
    PAPORA_KEEP_STATE=1 ./fuzzers/exfat-poc -t exfat -s fs/exfat/exfat_wrapper.so \
        -i images/exfat.img -g r.img -p '<crash>' -v

## LKL for v7.4

The submodule was made with `make-lkl-7.4.sh`; you only need the script to recreate or update that tree.
`make-lkl-7.4.sh <workdir>` (needs git, wget and patch) takes the LKL delta against vanilla v6.18 (arch/lkl, tools/lkl,
~40 core files), applies it to vanilla v7.4 and fixes the API drift:

| edit | what changed between 6.18 and 7.4 |
|------|-----------------------------------|
| e00 | rejected hunks redone: `kallsyms.c` data-section flag, `atomic64_t` typedef on 64-bit, `NR_CPUS` Kconfig symbol |
| e01 | `empty_zero_page`/`ZERO_PAGE` are generic now: provide `arch_setup_zero_pages()`; `free_area_init()` became `arch_zone_limits_init()` |
| e02 | `PAGE_SHIFT` comes from `CONFIG_PAGE_SHIFT` (`HAVE_PAGE_SIZE_4KB`, `<vdso/page.h>`) |
| e03 | `cpu_relax()` needs `<linux/irqflags.h>`; DMA ops `map_page` -> `map_phys`; `asm/ring_buffer.h` |
| e04 | `kallsyms-sysmap` must accept `ET_REL` (LKL links vmlinux with `ld -r`) |
| e05 | `lkl.h`/`lkl_host.h` need `<stddef.h>`/`<stdint.h>` |
| e06 | `alloc_pid()` refuses to fork when `child_reaper` is unset, which LKL does on purpose; thread bootstrap must not touch a freed task |
| e11 | no-MMU `vmalloc()` is `kmalloc()`: add `__GFP_NOWARN` so an oversized `kvmalloc()` fails quietly as it would succeed quietly with an MMU (false WARN in fs/ntfs `$AttrDef` load) |
| e10 | `show_stack()` walked into host frames and segfaulted on every `dump_stack()`/`WARN()`; now stops at the first non-kernel return address. Executors boot with `panic_on_warn=1` so WARNs are still reported |
| e09 | `vmap()`/`vunmap()` emulation for the no-MMU LKL kernel (they are `BUG()` there): ntfs3 and fs/ntfs need them for compressed files |
| e08 | KASAN stack instrumentation off for LKL: it reports bogus stack-out-of-bounds in the scheduler on LKL's host-thread stacks |
| e07 | new `CONFIG_LKL_TRACING` (default y) so fuzzing configs can drop trace-event registration (~20% of boot) |

## What changed in papora

* **Coverage**: clang 6 and the legacy LLVM pass cannot build a 7.x kernel. `ff-gcc` now only adds
  `-fsanitize-coverage=trace-pc` to objects of the target fs directory, and `kafl-llvm-rt.o.c`
  provides `__sanitizer_cov_trace_pc()`, which feeds the AFL edge map.
* **KASAN** is the generic kernel-wide KASAN of LKL, not per-directory. KASAN reports and kernel
  WARNs are fatal (`kasan.fault=panic panic_on_warn=1`); otherwise AFL would not see them.
* **Syscalls**: LKL no longer has the legacy path syscalls (open, mkdir, rename, ...).
  `papora_syscall()` routes them through the `lkl_sys_*` wrappers. Testcases keep their x86_64
  numbering, so old corpora still load.
* **Fixes**: `sync_fuzzers()` mapped imported testcases read-only although the image wrapper writes to
  them, so parallel instances crashed at their first sync; `UR(0)` divided by zero.

Known gaps: LKL is always `!SMP`, so races are out of scope.

## Dropping known warnings (`quiet/`)

Corrupted images trigger some kernel warnings constantly, and with `panic_on_warn=1` each one ends
the run early. These optional scripts remove such warnings from a **fuzzing** kernel. Confirm crashes
on an unmodified kernel.

    (cd lkl && python3 ../linux-7.4/quiet/f2fs_bug_on.py)
    python3 linux-7.4/quiet/hfsplus_bnode_warn.py lkl
    python3 linux-7.4/quiet/udf_known_warns.py lkl

## Image wrappers

### exFAT

Metadata = main boot region (12 sectors), the FAT, allocation bitmap, up-case table, and every
directory cluster (found by walking the tree from the root). After mutation it repairs the fs name,
MustBeZero, the boot signature, the boot-region checksum sector and the SetChecksum of each entry set.

Not covered: the backup boot region is not rewritten, entry sets that span non-adjacent clusters keep
a stale checksum, and symlink/xattr/hard-link programs simply fail on exFAT.

### F2FS

Metadata = both superblocks, both checkpoint packs, non-zero SIT/NAT/SSA blocks, every node block in
the main area and the dentry blocks of non-inline directories (~116 KB of the 48 MB seed). After
mutation it restores the superblock magic and recomputes the CRC of the four checkpoint header/footer
blocks. Compression, encryption and verity are off in the kernel config.

Not covered: inode checksums, the superblock checksum feature, and data blocks of regular files.

### HFS+

Metadata = volume header and its backup, allocation bitmap, and every
non-zero node of the extents, catalog and attributes B-trees (42 KB of the 2 MB seed). HFS+ has no
checksums. After mutation only signature, version and the unmounted/journaled/locked bits are
restored; those bits would otherwise make the kernel mount read-only.

Not covered: partition maps, volumes embedded in an HFS wrapper, HFSX (case-sensitive) seeds,
journaled volumes, special files whose extents overflow the volume header.

### UDF

Metadata = every block that starts with a valid descriptor tag, plus
directory data and space bitmap blocks outside the descriptors (14 KB of the 2 MB seed). The
reserve volume descriptors and spare anchors are left intact.

After mutation each tagged block gets its seed location and version back, a new CRC and checksum;
volume-level descriptors also keep their type. The domain identifiers, partition access type and
contents, partition header (one space map only) and integrity descriptor counts/revisions are
restored, because Linux refuses a read-write mount without them.

Not covered: sparable, virtual (VAT) and metadata partitions, space tables, strategy 4096 file
entries, multi-session media, block sizes other than 512 in the seed. Directory entry tags are not
repaired (Linux checks only their type and lengths).
