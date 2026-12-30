# LKL is a no-MMU kernel, where vmap()/vunmap() are BUG(). ntfs3 (compressed frames) and fs/ntfs
# (compression, WOF) call vmap(), so every compressed file ended in "BUG: failure at mm/nommu.c/vmap()".
# Emulate it for LKL:
#   * pages that happen to be physically contiguous: return their linear address (exact semantics)
#   * otherwise: a bounce buffer, filled from the pages at vmap() and copied back at vunmap().
#     Not a true alias - a caller that touches the pages directly while they are mapped sees stale
#     data until vunmap() - but good enough to exercise the code, and KASAN guards the buffer.
p="mm/nommu.c"; s=open(p).read()
if "lkl_vmap" not in s:
    old_vmap = '''void *vmap(struct page **pages, unsigned int count, unsigned long flags, pgprot_t prot)
{
	BUG();
	return NULL;
}'''
    old_vunmap = '''void vunmap(const void *addr)
{
	BUG();
}'''
    assert old_vmap in s and old_vunmap in s
    new = '''#ifdef CONFIG_LKL
struct lkl_vmap {
	struct list_head list;
	void *addr;
	struct page **pages;
	unsigned int count;
};
static LIST_HEAD(lkl_vmaps);
static DEFINE_SPINLOCK(lkl_vmap_lock);

void *vmap(struct page **pages, unsigned int count, unsigned long flags, pgprot_t prot)
{
	struct lkl_vmap *v;
	unsigned int i;

	if (!count)
		return NULL;
	for (i = 1; i < count; i++)
		if (page_to_pfn(pages[i]) != page_to_pfn(pages[0]) + i)
			break;
	if (i == count)
		return page_address(pages[0]);

	v = kmalloc(sizeof(*v), GFP_NOFS);
	if (!v)
		return NULL;
	v->pages = kmemdup(pages, count * sizeof(*pages), GFP_NOFS);
	v->addr = kvmalloc((size_t)count << PAGE_SHIFT, GFP_NOFS);
	if (!v->pages || !v->addr) {
		kfree(v->pages);
		kvfree(v->addr);
		kfree(v);
		return NULL;
	}
	v->count = count;
	for (i = 0; i < count; i++)
		memcpy(v->addr + ((size_t)i << PAGE_SHIFT), page_address(pages[i]), PAGE_SIZE);
	spin_lock(&lkl_vmap_lock);
	list_add(&v->list, &lkl_vmaps);
	spin_unlock(&lkl_vmap_lock);
	return v->addr;
}
#else
''' + old_vmap + '''
#endif'''
    s = s.replace(old_vmap, new, 1)
    s = s.replace(old_vunmap, '''#ifdef CONFIG_LKL
void vunmap(const void *addr)
{
	struct lkl_vmap *v, *found = NULL;
	unsigned int i;

	if (!addr)
		return;
	spin_lock(&lkl_vmap_lock);
	list_for_each_entry(v, &lkl_vmaps, list) {
		if (v->addr == addr) {
			found = v;
			list_del(&v->list);
			break;
		}
	}
	spin_unlock(&lkl_vmap_lock);
	if (!found)
		return;		/* contiguous pages: nothing was set up */
	for (i = 0; i < found->count; i++)
		memcpy(page_address(found->pages[i]), found->addr + ((size_t)i << PAGE_SHIFT), PAGE_SIZE);
	kvfree(found->addr);
	kfree(found->pages);
	kfree(found);
}
#else
''' + old_vunmap + '''
#endif''', 1)
    open(p,"w").write(s)
