#!/bin/bash
# Wrapper self-test: corrupt what the wrapper promises to repair (superblock magic, a field covered
# by the checkpoint CRC in both packs), push the testcase through poc and check the kernel mounts it.
# usage: selftest.sh <papora-tree>
P=$1; W=$(mktemp -d); cd $W
$P/fs/f2fs/f2fs_standalone $P/images/f2fs.img out.img meta.img || exit 1
cmp $P/images/f2fs.img out.img && echo "round trip: identical"
python3 - "$P" <<'PY'
import os, sys, struct
P = sys.argv[1]
m = bytearray(open("meta.img", "rb").read())
m[1024:1028] = b"XXXX"; m[4096 + 1024:4096 + 1028] = b"YYYY"     # both superblock magics
# records are SB(2 blocks) then pack1: header, body..., footer, pack2: same. elapsed_time (offset 168)
# is covered by the CRC and harmless: change it in all four CRC blocks, identically per pack
n = struct.unpack_from("<I", m, 2 * 4096 + 136)[0]                 # cp_pack_total_block_count
for pack in (0, 1):
    base = 2 * 4096 + pack * n * 4096
    for blk in (base, base + (n - 1) * 4096):
        struct.pack_into("<Q", m, blk + 168, 0x1122334455667788 + pack)
prog = sorted(os.listdir(P + "/prog"))[0]
open("tc", "wb").write(bytes(m) + open(P + "/prog/" + prog, "rb").read())
print("corrupted: both sb magics, elapsed_time in 4 checkpoint blocks (pack size %d)" % n)
PY
$P/fuzzers/f2fs-poc -t f2fs -s $P/fs/f2fs/f2fs_wrapper.so -i $P/images/f2fs.img -g pm.img -p tc -v > log.txt 2>&1
echo "poc rc=$?"; grep -a -i -E "F2FS-fs|can't mount|all done" log.txt | cut -c1-140
fsck.f2fs pm.img 2>&1 | grep -c "Ok\.\." | sed 's/^/fsck Ok lines: /'; fsck.f2fs pm.img 2>&1 | grep -i -E "fail|invalid|wrong" | head -3
rm -rf $W
