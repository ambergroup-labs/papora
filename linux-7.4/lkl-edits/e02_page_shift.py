import re
p="arch/lkl/Kconfig"; s=open(p).read()
if "HAVE_PAGE_SIZE_4KB" not in s:
    s=s.replace("\tselect HAVE_ARCH_KASAN\n","\tselect HAVE_ARCH_KASAN\n\tselect HAVE_PAGE_SIZE_4KB\n",1)
    open(p,"w").write(s)
p="arch/lkl/include/asm/page-nommu.h"; s=open(p).read()
s=s.replace('''#define PAGE_SHIFT	12
#ifdef __ASSEMBLY__
#define PAGE_SIZE	(1 << PAGE_SHIFT)
#else
#define PAGE_SIZE	(1UL << PAGE_SHIFT)
#endif
#define PAGE_MASK	(~(PAGE_SIZE-1))
''','#include <vdso/page.h>\n')
open(p,"w").write(s)
p="arch/lkl/include/asm/page-mmu.h"; s=open(p).read()
s=s.replace('''#define PAGE_SHIFT	12
#define PAGE_SIZE	(_AC(1, UL) << PAGE_SHIFT)
#define PAGE_MASK	(~(PAGE_SIZE-1))
''','#include <vdso/page.h>\n')
open(p,"w").write(s)
