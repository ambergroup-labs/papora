# LKL runs every kernel thread on a host thread stack and switches between them outside the kernel's
# control. KASAN stack instrumentation leaves stale redzones in the shadow of those stacks and then
# reports bogus "stack-out-of-bounds" in scheduler code (seen in ___task_rq_lock during boot, about once
# in a few thousand boots). Turn stack instrumentation off for LKL; heap/global checks are unaffected.
p="lib/Kconfig.kasan"; s=open(p).read()
old="\tdepends on !ARCH_DISABLE_KASAN_INLINE\n\tdefault y if CC_IS_GCC\n"
if "depends on !LKL\n\tdefault y if CC_IS_GCC" not in s:
    assert old in s
    s=s.replace(old,"\tdepends on !ARCH_DISABLE_KASAN_INLINE\n\tdepends on !LKL\n\tdefault y if CC_IS_GCC\n",1)
    open(p,"w").write(s)
