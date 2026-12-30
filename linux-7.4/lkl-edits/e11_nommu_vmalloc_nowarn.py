# On no-MMU, vmalloc() is kmalloc(), so a kvmalloc()/vmalloc() larger than KMALLOC_MAX_SIZE trips
# WARN_ON_ONCE_GFP() in ___kmalloc_large_node(). An MMU kernel serves the same request from vmalloc
# without complaint, so with panic_on_warn this was a false positive (fs/ntfs: kvzalloc of a 16 MB
# $AttrDef). Let it fail quietly with NULL instead.
p="mm/nommu.c"; s=open(p).read()
old="return kmalloc_noprof(size, (gfp_mask | __GFP_COMP) & ~__GFP_HIGHMEM);"
new="return kmalloc_noprof(size, (gfp_mask | __GFP_COMP | __GFP_NOWARN) & ~__GFP_HIGHMEM);"
if new not in s:
    assert old in s
    open(p,"w").write(s.replace(old,new,1))
