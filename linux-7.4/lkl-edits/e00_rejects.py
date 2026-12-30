# Hunks of the LKL core delta (6.18 -> lkl/linux master) that no longer apply to v7.4, redone by hand,
# plus a Kconfig symbol v7.4 expects every architecture to provide.
p="scripts/kallsyms.c"; s=open(p).read()
if "use_data_section;" not in s:
    s=s.replace("static int all_symbols;\n","static int all_symbols;\nstatic int use_data_section;\n",1); open(p,"w").write(s)
p="include/asm-generic/atomic64.h"; s=open(p).read()
if "#ifndef CONFIG_64BIT\ntypedef struct" not in s:
    s=s.replace("typedef struct {\n\ts64 __aligned(sizeof(s64)) counter;\n} atomic64_t;","#ifndef CONFIG_64BIT\ntypedef struct {\n\ts64 __aligned(sizeof(s64)) counter;\n} atomic64_t;\n#endif")
    open(p,"w").write(s)
p="arch/lkl/Kconfig"; s=open(p).read()
if "config NR_CPUS" not in s:
    s+="\nconfig NR_CPUS\n\tint\n\tdefault 1\n"; open(p,"w").write(s)
