# Fuzzing-only, run in the LKL tree: f2fs_bug_on() is f2fs's "the image is inconsistent" assertion
# (WARN_ON + SBI_NEED_FSCK). With panic_on_warn every one of them ends the run, and corrupted images
# hit them constantly ("Bitmap was wrongly cleared" in update_sit_entry within minutes), so the
# fuzzer never gets past them. Keep the fsck flag, drop the WARN.
p="fs/f2fs/f2fs.h"; s=open(p).read()
old="		if (WARN_ON(condition))					\\\n			set_sbi_flag(sbi, SBI_NEED_FSCK);"
new="		if (unlikely(condition))				\\\n			set_sbi_flag(sbi, SBI_NEED_FSCK);"
if new not in s:
    assert old in s
    open(p,"w").write(s.replace(old,new,1))
