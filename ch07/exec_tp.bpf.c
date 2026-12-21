// 연습 4: 같은 tracepoint(sched_process_exec) 를 tp · tp_btf · raw_tp 로 읽는다
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

// tp: format 대로 정리한 서류. filename 은 __data_loc (위치 16비트 + 길이 16비트)
SEC("tp/sched/sched_process_exec")
int tp_exec(struct trace_event_raw_sched_process_exec *ctx)
{
	char file[32];
	unsigned off = ctx->__data_loc_filename & 0xFFFF;
	bpf_probe_read_str(file, sizeof(file), (void *)ctx + off);
	bpf_printk("tp: pid=%d old_pid=%d file=%s", ctx->pid, ctx->old_pid, file);
	return 0;
}

// tp_btf: TP_PROTO 인자 그대로. BTF 로 타입을 안다
SEC("tp_btf/sched_process_exec")
int BPF_PROG(tpbtf_exec, struct task_struct *p, pid_t old_pid, struct linux_binprm *bprm)
{
	bpf_printk("tp_btf: pid=%d old_pid=%d file=%s", p->pid, old_pid, bprm->filename);
	return 0;
}

// raw_tp: 같은 인자를 u64 로 받는다. 타입은 직접 바꾼다
SEC("raw_tp/sched_process_exec")
int raw_exec(struct bpf_raw_tracepoint_args *ctx)
{
	struct task_struct *p = (void *)ctx->args[0];
	struct linux_binprm *bprm = (void *)ctx->args[2];
	bpf_printk("raw_tp: pid=%d old_pid=%d file=%s", BPF_CORE_READ(p, pid), (int)ctx->args[1], BPF_CORE_READ(bprm, filename));
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
