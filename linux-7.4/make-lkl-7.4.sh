#!/bin/bash
# Build an LKL (Linux Kernel Library) source tree for Linux v7.4.
#
# Upstream LKL (github.com/lkl/linux) is at v6.18. This takes its delta against vanilla v6.18
# (arch/lkl, tools/lkl and ~40 touched core files), applies it to vanilla v7.4 and then fixes the
# API drift with the edit scripts in lkl-edits/.
#
# usage: make-lkl-7.4.sh <workdir>     -> <workdir>/lkl-7.4
set -e
HERE=$(dirname "$(readlink -f "$0")"); W=${1:?workdir}; mkdir -p "$W"; cd "$W"
LKL_COMMIT=${LKL_COMMIT:-0c39b6fbf482c26421a8c5b5fa2a51e5a316110d}   # lkl/linux master used for the port
[ -d linux ] || { git init -q linux && git -C linux fetch -q --depth 1 https://github.com/lkl/linux.git $LKL_COMMIT && git -C linux checkout -q FETCH_HEAD; }
for v in 6.18 7.4; do
  [ -d linux-$v ] || { wget -q https://cdn.kernel.org/pub/linux/kernel/v${v%%.*}.x/linux-$v.tar.xz && tar xf linux-$v.tar.xz && rm linux-$v.tar.xz; }
done
diff -ruN -x .git linux-6.18 linux > lkl-core.patch || true
rm -rf lkl-7.4 && cp -a linux-7.4 lkl-7.4 && cd lkl-7.4
patch -p1 -s --no-backup-if-mismatch < ../lkl-core.patch > ../patch.log 2>&1 || true   # 7 hunks reject: redone/irrelevant, see e00
find . -name '*.rej' -delete
# take arch/lkl and tools/lkl verbatim (keeps file modes, which patch(1) drops)
rm -rf arch/lkl tools/lkl && cp -a ../linux/arch/lkl arch/lkl && cp -a ../linux/tools/lkl tools/lkl
for e in "$HERE"/lkl-edits/e[0-9][0-9]_*.py; do echo "== $(basename $e)"; python3 "$e"; done
cp "$HERE"/configs/papora_*_defconfig arch/lkl/configs/
echo "LKL v7.4 tree ready: $PWD   (sanity: make -C tools/lkl -j\$(nproc) kasan=yes && tools/lkl/tests/boot)"
