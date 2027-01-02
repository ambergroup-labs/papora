#!/bin/bash
# Launch N papora (combined image+syscall) instances, one per CPU.
# Instance i runs on CPU (i + CPU_OFF) % nproc.
# usage: [FST=<fs>] [CPU_OFF=<n>] [P=<papora tree>] [TMOUT=<ms>] [IMGDIR=<dir>] fuzz.sh [end=10] [start=0]
# The image every execution reads is rewritten for every test case: keep it in memory (IMGDIR,
# /dev/shm by default), not on a disk. TMOUT is the afl-fuzz timeout; a test case takes a few
# milliseconds and kernel time is virtual, so anything near a second is a real hang.
P=${P:-$(dirname "$(dirname "$(readlink -f "$0")")")}; cd "$P" || exit 1
N=${1:-10}; S=${2:-0}; FST=${FST:-ntfs3}
case $FST in exfat|f2fs|hfsplus|udf) WR=fs/$FST/${FST}_wrapper.so; IMG=images/$FST.img;; ntfs|ntfs3) WR=fs/ntfs3/ntfs_wrapper.so; IMG=images/ntfs.img;; *) echo "unknown fs $FST"; exit 1;; esac
[ "$FST" = f2fs ] && export PAPORA_CRASH_IMGS=40   # 48 MB images
case $FST in hfsplus|udf) export PAPORA_CRASH_IMGS=100;; esac   # 2 MB images
export AFL_SKIP_CRASHES=1 AFL_FAST_CAL=1 AFL_NO_UI=1 AFL_SKIP_CPUFREQ=1 AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 AFL_NO_AFFINITY=1
IMGDIR=${IMGDIR:-/dev/shm}; [ -d "$IMGDIR" ] && [ -w "$IMGDIR" ] || IMGDIR=images
TMOUT=${TMOUT:-1000}
# kernel logs of crashes and, shortly before the timeout, of hangs (utils/symbolize reads them)
export PAPORA_PANIC_DIR=${PAPORA_PANIC_DIR:-$PWD/panics} PAPORA_HANG_MS=${PAPORA_HANG_MS:-$((TMOUT * 8 / 10))}
mkdir -p "$PAPORA_PANIC_DIR"
mkdir -p output logs ./-   # "./-": afl writes <in_dir>/seed.meta even for in-place resume (-i -)
for i in $(seq $S $((N-1))); do
  pgrep -f "[-]S $FST-$i " >/dev/null && continue   # already running
  mkdir -p input$i; IN=input$i; [ -d output/$FST-$i/queue ] && IN=-
  nohup ./core/afl-image-syscall/afl-fuzz -b $FST-74-$i -s $WR -e $IMG \
    -S $FST-$i -y prog -i $IN -o output -m none -t $TMOUT+ -u $(((i + ${CPU_OFF:-0}) % $(nproc))) -g $IMGDIR/papora-$FST-mutate$i.img \
    -- ./fuzzers/$FST-combined -t $FST -p @@ -i $IMGDIR/papora-$FST-mutate$i.img > logs/fuzz$i.log 2>&1 &
  [ "$IN" = - ] && sleep 4   # resumed instances all use ./-/seed.meta for a moment: do not race
done
sleep 1; echo started
