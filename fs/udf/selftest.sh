#!/bin/bash
# Wrapper self-test: round trip, then corrupt every field the wrapper promises to repair and check
# that the kernel still mounts the image read-write.
# usage: selftest.sh <papora-tree>
P=$1; W=$(mktemp -d); cd $W
export PAPORA_LKL_CMDLINE="mem=64M stack_depot_disable=on"
$P/fs/udf/udf_standalone $P/images/udf.img out.img meta.img || exit 1
cmp $P/images/udf.img out.img && echo "round trip: identical"
python3 - "$P" <<'PY'
import collections, os, struct, sys
P = sys.argv[1]; B = 512
m = bytearray(open("meta.img", "rb").read()); n = collections.Counter()
for o in range(0, len(m), B):
    i, ver = struct.unpack_from("<HH", m, o)
    if ver not in (2, 3): n["raw"] += 1; continue
    n[i] += 1
    m[o+2:o+4] = b"\xff\xff"; m[o+4] ^= 0x55; m[o+8:o+10] = b"\xff\xff"; m[o+12:o+16] = b"\xff" * 4
    if i <= 9 or i == 256: m[o:o+2] = b"\x34\x12"
    if i == 6: m[o+216:o+248] = b"\xff" * 32
    if i == 256: m[o+416:o+448] = b"\xff" * 32
    if i == 5:
        m[o+24:o+56] = b"\xff" * 32; m[o+184:o+188] = bytes((1, 0, 0, 0)); m[o+56:o+96] = b"\1" * 40
    if i == 9: m[o+72:o+80] = b"\xff" * 8; m[o+80+8+40:o+80+8+44] = b"\xff" * 4
print("descriptors by tag:", dict(n))
for f, prog in (("tc", sorted(os.listdir(P + "/prog"))[0]),):
    open(f, "wb").write(bytes(m) + open(P + "/prog/" + prog, "rb").read())
PY
$P/fuzzers/udf-poc -t udf -s $P/fs/udf/udf_wrapper.so -i $P/images/udf.img -g pm.img -p tc -v > log.txt 2>&1
echo "poc rc=$?"; grep -a -i -E "UDF-fs|can't mount|mount|all done" log.txt | cut -c1-140 | head
udfinfo pm.img 2>&1 | grep -E "warning|error|integrity|numfiles|numdirs"
rm -rf $W
