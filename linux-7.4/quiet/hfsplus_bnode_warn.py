# Fuzz tree only: drop the WARN_ON for "new node N already hashed" (known upstream, syzbot "WARNING in
# hfsplus_bnode_create"). With panic_on_warn=1 it ended 37 of the first 39 crashing runs. The pr_crit
# and the -EEXIST return stay.   usage: hfsplus_bnode_warn.py <kernel tree>
import sys
p = sys.argv[1] + "/fs/hfsplus/bnode.c"; s = open(p).read()
old = '\t\tpr_crit("new node %u already hashed?\\n", num);\n\t\tWARN_ON(1);\n'
if old in s: open(p, "w").write(s.replace(old, old.replace("\t\tWARN_ON(1);\n", ""), 1))
else: assert 'already hashed?\\n", num);\n\t\treturn' in s
print("quieted", p)
