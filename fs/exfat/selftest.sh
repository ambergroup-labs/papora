#!/bin/bash
# Wrapper self-test: corrupt things the wrapper promises to repair, push the testcase through poc
# (wrapper decompress + mount + run program in LKL) and check the kernel still mounts the image.
# usage: selftest.sh <papora-tree>
P=$1; W=$(mktemp -d); cd $W
$P/fs/exfat/exfat_standalone $P/images/exfat.img out.img meta.img || exit 1
cmp $P/images/exfat.img out.img && echo "round trip: identical"
python3 - "$P" <<'PY'
import os, sys
P = sys.argv[1]
m = bytearray(open("meta.img", "rb").read())
m[3:11] = b"XXXXXXXX"            # fs name                -> forced back
m[100] ^= 0xff                   # volume serial number   -> boot checksum must be recomputed
m[510:512] = b"\0\0"             # boot signature         -> forced back
# first real file entry set (0x85 followed by a 0xC0 stream entry): break its SetChecksum
i = 12 * 512
while not (m[i] == 0x85 and m[i + 32] == 0xC0 and i % 32 == 0): i += 32
m[i + 2] ^= 0x55; m[i + 3] ^= 0xaa
prog = sorted(os.listdir(P + "/prog"))[0]
open("tc", "wb").write(bytes(m) + open(P + "/prog/" + prog, "rb").read())
print("corrupted: fs name, serial, boot signature, SetChecksum of entry set at meta offset", i)
PY
$P/fuzzers/exfat-poc -t exfat -s $P/fs/exfat/exfat_wrapper.so -i $P/images/exfat.img -g pm.img -p tc -v > log.txt 2>&1
echo "poc rc=$?"; grep -a -i -E "exfat-fs|can't mount|all done" log.txt | cut -c1-140
fsck.exfat -n pm.img 2>&1 | tail -1
rm -rf $W
