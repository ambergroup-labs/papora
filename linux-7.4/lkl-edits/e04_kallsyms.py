# LKL links vmlinux with 'ld -r' (ET_REL); the v7.4 kallsyms ELF reader only accepted ET_EXEC/ET_DYN.
p="scripts/kallsyms-sysmap.c"; s=open(p).read()
s=s.replace("elf_open_ro(path, (1 << ET_EXEC) | (1 << ET_DYN), &map->elf)","elf_open_ro(path, (1 << ET_EXEC) | (1 << ET_DYN) | (1 << ET_REL), &map->elf)")
open(p,"w").write(s)
