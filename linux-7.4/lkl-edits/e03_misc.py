import re
# 1. zone limits: v7.4 calls arch_zone_limits_init() from the core free_area_init()
for p in ["arch/lkl/mm/bootmem.c","arch/lkl/mm/mmu_mem.c"]:
    s=open(p).read()
    s=re.sub(r"\n\tzones_max_pfn\[ZONE_NORMAL\] = max_low_pfn;\n\tfree_area_init\(zones_max_pfn\);\n","\n",s)
    s=re.sub(r"\tunsigned long zones_max_pfn\[MAX_NR_ZONES\] = \{[^}]*\};\n","",s)
    s=re.sub(r"\tunsigned long zones_max_pfn\[MAX_NR_ZONES\];\n","",s)
    open(p,"w").write(s)
p="arch/lkl/mm/bootmem.c"; s=open(p).read()
if "arch_zone_limits_init" not in s:
    s+='''
void __init arch_zone_limits_init(unsigned long *max_zone_pfns)
{
	max_zone_pfns[ZONE_NORMAL] = max_low_pfn;
}
'''
    open(p,"w").write(s)
# 2. cpu_relax() needs irqflags
p="arch/lkl/include/asm/processor.h"; s=open(p).read()
if "linux/irqflags.h" not in s:
    s=s.replace("#define _ASM_LKL_PROCESSOR_H\n","#define _ASM_LKL_PROCESSOR_H\n\n#include <linux/irqflags.h>\n",1); open(p,"w").write(s)
# 3. dma_map_ops: map_page/unmap_page became map_phys/unmap_phys
p="arch/lkl/drivers/pci.c"; s=open(p).read()
s=s.replace('''static dma_addr_t lkl_dma_map_page(struct device *dev, struct page *page,
				   unsigned long offset, size_t size,
				   enum dma_data_direction dir,
				   unsigned long attrs)
{
	dma_addr_t dma_handle = (dma_addr_t)lkl_ops->pci_ops->map_page(
		to_pci_dev(dev)->sysdata, page_to_virt(page) + offset, size);''','''static dma_addr_t lkl_dma_map_phys(struct device *dev, phys_addr_t phys,
				   size_t size, enum dma_data_direction dir,
				   unsigned long attrs)
{
	dma_addr_t dma_handle = (dma_addr_t)lkl_ops->pci_ops->map_page(
		to_pci_dev(dev)->sysdata, phys_to_virt(phys), size);''')
s=s.replace("static void lkl_dma_unmap_page(struct device *dev, dma_addr_t dma_addr,","static void lkl_dma_unmap_phys(struct device *dev, dma_addr_t dma_addr,")
s=s.replace('''sg_dma_address(sg) = (dma_addr_t)lkl_dma_map_page(
			dev, sg_page(sg), sg->offset, sg->length, dir, attrs);''','''sg_dma_address(sg) = (dma_addr_t)lkl_dma_map_phys(
			dev, sg_phys(sg), sg->length, dir, attrs);''')
s=s.replace("lkl_dma_unmap_page(dev, sg_dma_address(sg)","lkl_dma_unmap_phys(dev, sg_dma_address(sg)")
s=s.replace(".map_page = lkl_dma_map_page,",".map_phys = lkl_dma_map_phys,").replace(".unmap_page = lkl_dma_unmap_page,",".unmap_phys = lkl_dma_unmap_phys,")
open(p,"w").write(s)
# 4. new generic header
p="arch/lkl/include/asm/Kbuild"; s=open(p).read()
if "ring_buffer.h" not in s:
    s=s.replace("generic-y += resource.h\n","generic-y += resource.h\ngeneric-y += ring_buffer.h\n"); open(p,"w").write(s)
