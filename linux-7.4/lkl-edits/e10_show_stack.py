# LKL's frame-pointer show_stack() walks out of the kernel into host frames and follows whatever
# it finds there, so every dump_stack()/WARN() ended in a host SIGSEGV (seen as bogus sig 11
# "crashes": f2fs "access invalid blkaddr", the exfat iomap WARN). Stop at the first return address
# that is not kernel text, insist that frames move up the stack, and bound the walk.
p="arch/lkl/kernel/stacktrace.c"; s=open(p).read()
old='''	while (stack && stack - frame <= THREAD_SIZE) {
		addr = stack->return_address;
		printk("%s #%02d [<0x%016lx>] %pS\\n",
			loglvl, cnt++, addr, (void *)addr);
		if (stack == stack->next_frame)
			break;
		stack = stack->next_frame;
	}'''
new='''	while (stack && cnt < 64) {
		addr = stack->return_address;
		if (!__kernel_text_address(addr))
			break;	/* left the kernel: host frames are not ours to walk */
		printk("%s #%02d [<0x%016lx>] %pS\\n",
			loglvl, cnt++, addr, (void *)addr);
		if (stack->next_frame <= stack ||
		    (unsigned long)stack->next_frame - (unsigned long)stack > (1UL << 20))
			break;
		stack = stack->next_frame;
	}'''
if "left the kernel" not in s:
    assert old in s
    s=s.replace(old,new,1)
    if "<linux/kallsyms.h>" not in s: s=s.replace("#include <linux/kernel.h>","#include <linux/kernel.h>\n#include <linux/kallsyms.h>",1)
    open(p,"w").write(s)
