#!/usr/bin/env python3
"""Fuzzing kernel only: drop five UDF WARN_ONs that corrupted images trigger all the time and that
syzbot has already reported (udf_updated_lvid, udf_truncate_extents, udf_setsize/udf_extend_file,
and the two extent-length checks in __udf_add_aext; its block-overflow check stays).
With panic_on_warn=1 they end every run early and hide whatever comes after them.
usage: udf_known_warns.py <kernel tree>"""
import sys
T = sys.argv[1] + "/fs/udf/"
def cut(f, old, new):
    s = open(T + f).read()
    if new in s and old not in s: return
    assert s.count(old) == 1, (f, s.count(old))
    open(T + f, "w").write(s.replace(old, new))
cut("udfdecl.h", """	WARN_ON_ONCE(((struct logicalVolIntegrityDesc *)
		     bh->b_data)->integrityType !=
		     cpu_to_le32(LVID_INTEGRITY_TYPE_OPEN));
""", "	/* papora: known WARN_ON_ONCE(integrityType != OPEN) dropped */\n")
cut("truncate.c", "		WARN_ON(byte_offset);\n", "		/* papora: known WARN_ON(byte_offset) dropped */\n")
cut("inode.c", """	WARN_ON_ONCE(within_last_ext &&
		     elen > ((loff_t)offset + 1) << inode->i_blkbits);
""", "	/* papora: known WARN_ON_ONCE(extents past EOF) dropped */\n")
cut("inode.c", """		WARN_ON(iinfo->i_lenAlloc !=
			epos->offset - udf_file_entry_alloc_offset(inode));
""", "		/* papora: known WARN_ON(i_lenAlloc mismatch) dropped */\n")
cut("inode.c", """		WARN_ON(le32_to_cpu(aed->lengthAllocDescs) !=
			epos->offset - sizeof(struct allocExtDesc));
""", "		/* papora: known WARN_ON(lengthAllocDescs mismatch) dropped */\n")
print("quieted", T)
