// 연습 4: task_struct 의 pid 와 부모의 tgid 를 CO-RE 로 읽는다
// vmlinux.h 를 어느 커널 것으로 쓰느냐에 따라 .o 에 박히는 위치가 달라진다
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

SEC("tp/syscalls/sys_enter_execve")
int show_pid(void *ctx)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	int pid = BPF_CORE_READ(task, pid);
	int ppid = BPF_CORE_READ(task, real_parent, tgid);

	bpf_printk("pid %d ppid %d", pid, ppid);
	return 0;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
