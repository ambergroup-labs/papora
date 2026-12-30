#!/bin/bash
# Wrapper self-test: round trip, then corrupt the header fields the wrapper promises to repair and
# check that the kernel still mounts the image read-write.
# usage: selftest.sh <papora-tree>
P=$1; W=$(mktemp -d); cd $W
export PAPORA_LKL_CMDLINE="mem=64M stack_depot_disable=on"
$P/fs/hfsplus/hfsplus_standalone $P/images/hfsplus.img out.img meta.img || exit 1
cmp $P/images/hfsplus.img out.img && echo "round trip: identical"
python3 - "$P" <<'PY'
import os, sys
P = sys.argv[1]
m = bytearray(open("meta.img", "rb").read())
for vh in (0, len(m) - 512):         # main and backup volume header
    assert m[vh:vh+2] == b"H+", vh
    m[vh:vh+4] = b"\0\0\xff\xff"     # signature, version    -> restored
    m[vh+6] = 0xa0; m[vh+7] = 0      # journaled + locked, not cleanly unmounted -> restored
prog = sorted(os.listdir(P + "/prog"))[0]
open("tc", "wb").write(bytes(m) + open(P + "/prog/" + prog, "rb").read())
PY
$P/fuzzers/hfsplus-poc -t hfsplus -s $P/fs/hfsplus/hfsplus_wrapper.so -i $P/images/hfsplus.img -g pm.img -p tc -v > log.txt 2>&1
echo "poc rc=$?"; grep -a -i -E "hfsplus|hfs:|can't mount|all done" log.txt | cut -c1-140
grep -a -q "mounting read-only" log.txt && echo "FAIL: read-only mount" || echo "no read-only fallback"
fsck.hfsplus -fn pm.img 2>&1 | tail -2
rm -rf $W
