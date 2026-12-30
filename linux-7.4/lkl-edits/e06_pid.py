# v7.4 alloc_pid(): "PID 1 (init) must be created first" rejects forks when ns->child_reaper is NULL.
# LKL clears init_pid_ns.child_reaper once the host takes over the init task (lkl_run_init()).
p="kernel/pid.c"; s=open(p).read()
old="		if (!READ_ONCE(tmp->child_reaper) && nr != 1) {"
new="		if (!IS_ENABLED(CONFIG_LKL) &&\n		    !READ_ONCE(tmp->child_reaper) && nr != 1) {"
assert old in s or new in s
s=s.replace(old,new); open(p,"w").write(s)
# A thread whose task is freed before it ever ran (fork error path) must not run its function.
p="arch/lkl/kernel/threads.c"; s=open(p).read()
old="""	lkl_ops->sem_down(ti->sched_sem);
	kfree(tba);
	if (ti->prev_sched)"""
new="""	lkl_ops->sem_down(ti->sched_sem);
	kfree(tba);
	if (ti->dead)
		lkl_ops->thread_exit();
	if (ti->prev_sched)"""
if old in s: s=s.replace(old,new); open(p,"w").write(s)
