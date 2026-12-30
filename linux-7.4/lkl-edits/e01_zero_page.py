import re
for p in ["arch/lkl/include/asm/pgtable.h","arch/lkl/include/asm/pgtable-mmu-3level.h"]:
    s=open(p).read()
    s=re.sub(r"extern void \*empty_zero_page;\n","",s)
    s=re.sub(r"#define ZERO_PAGE\(vaddr\)\s*\(?virt_to_page\(empty_zero_page\)\)?\n","",s)
    open(p,"w").write(s)
p="arch/lkl/mm/bootmem.c"; s=open(p).read()
if "arch_setup_zero_pages" not in s:
    s=s.replace("void *empty_zero_page;\n","")
    s=s.replace("\tempty_zero_page = memblock_alloc(PAGE_SIZE, PAGE_SIZE);\n\tmemset(empty_zero_page, 0, PAGE_SIZE);\n","")
    s+='''
/*
 * The kernel image is not part of the LKL memory map, so the generic
 * virt_to_page(empty_zero_page) cannot be used: allocate the zero page.
 */
void __init arch_setup_zero_pages(void)
{
	void *zp = memblock_alloc(PAGE_SIZE, PAGE_SIZE);

	memset(zp, 0, PAGE_SIZE);
	__zero_page = virt_to_page(zp);
}
'''
    open(p,"w").write(s)
