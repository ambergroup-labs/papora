# Fuzzing speed: with TRACING selected, every boot spends ~20% of its time registering trace events.
# Make it optional (default on, as upstream LKL) so the papora configs can turn it off.
p="arch/lkl/Kconfig"; s=open(p).read()
if "LKL_TRACING" not in s:
    s=s.replace("\tselect TRACING\n","\tselect TRACING if LKL_TRACING\n",1)
    s=s.replace("config LKL_FUZZING\n",'''config LKL_TRACING
	bool "Build LKL with tracing support"
	default y

config LKL_FUZZING
''',1)
    open(p,"w").write(s)
