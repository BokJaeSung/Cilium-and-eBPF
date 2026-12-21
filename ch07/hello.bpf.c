// 커널 쪽: 같은 execve 를 kprobe · fentry · tracepoint · tp_btf · raw_tp 로 모두 잡는다
// 책 예제(lizrice/learning-ebpf chapter7, Apache-2.0)를 커널 7.0 에 맞게 고쳤다
//   -DBOOK            : 책 그대로 do_execve 에 붙인다 (7.0 에는 do_execve 가 없다)
//   -DEXECVEAT        : do_execveat_common 에 붙인다 (7.0 에서는 .isra.0 으로만 남아 이름으로 못 붙는다)
//   기본              : security_bprm_check(bprm) 에 붙인다 — 내보낸(global) 함수라 이름이 그대로다
//   -DBOOK_TP_BTF_PID : 책의 tp_btf 예제에서 주석 처리된 ctx->pid 읽기를 살린다
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "hello.h"

const char kprobe_sys_msg[16] = "sys_execve";
const char kprobe_msg[16] = "do_execve";
const char fentry_msg[16] = "fentry_execve";
const char tp_msg[16] = "tp_execve";
const char tp_btf_exec_msg[16] = "tp_btf_exec";
const char raw_tp_exec_msg[16] = "raw_tp_exec";

struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __uint(key_size, sizeof(u32));
    __uint(value_size, sizeof(u32));
} output SEC(".maps");

#define FILL(msg) \
   bpf_probe_read_kernel(data.message, sizeof(data.message), msg); \
   data.pid = bpf_get_current_pid_tgid() >> 32; \
   data.uid = bpf_get_current_uid_gid() & 0xFFFFFFFF; \
   bpf_get_current_comm(data.command, sizeof(data.command))

SEC("ksyscall/execve")
int BPF_KPROBE_SYSCALL(kprobe_sys_execve, const char *pathname)
{
   struct data_t data = {};
   FILL(kprobe_sys_msg);
   bpf_probe_read_user_str(data.path, sizeof(data.path), pathname);   // 시스템 콜 입구: 유저 메모리
   bpf_perf_event_output(ctx, &output, BPF_F_CURRENT_CPU, &data, sizeof(data));
   return 0;
}

#if defined(BOOK)
SEC("kprobe/do_execve")
int BPF_KPROBE(kprobe_do_execve, struct filename *filename)
#elif defined(EXECVEAT)
SEC("kprobe/do_execveat_common")
int BPF_KPROBE(kprobe_do_execve, int fd, struct filename *filename)
#endif
#if defined(BOOK) || defined(EXECVEAT)
{
   struct data_t data = {};
   FILL(kprobe_msg);
   const char *name = BPF_CORE_READ(filename, name);   // 7.0: name 은 이름 없는 __filename_head 안
   bpf_probe_read_kernel_str(data.path, sizeof(data.path), name);
   bpf_perf_event_output(ctx, &output, BPF_F_CURRENT_CPU, &data, sizeof(data));
   return 0;
}
#else
SEC("kprobe/security_bprm_check")
int BPF_KPROBE(kprobe_do_execve, struct linux_binprm *bprm)
{
   struct data_t data = {};
   FILL(kprobe_msg);
   const char *name = BPF_CORE_READ(bprm, filename);   // kprobe: 헬퍼로 읽는다
   bpf_probe_read_kernel_str(data.path, sizeof(data.path), name);
   bpf_perf_event_output(ctx, &output, BPF_F_CURRENT_CPU, &data, sizeof(data));
   return 0;
}
#endif

#if defined(BOOK)
SEC("fentry/do_execve")
int BPF_PROG(fentry_execve, struct filename *filename)
#elif defined(EXECVEAT)
SEC("fentry/do_execveat_common")
int BPF_PROG(fentry_execve, int fd, struct filename *filename)
#endif
#if defined(BOOK) || defined(EXECVEAT)
{
   struct data_t data = {};
   FILL(fentry_msg);
   const char *name = BPF_CORE_READ(filename, name);
   bpf_probe_read_kernel_str(data.path, sizeof(data.path), name);
   bpf_perf_event_output(ctx, &output, BPF_F_CURRENT_CPU, &data, sizeof(data));
   return 0;
}
#else
SEC("fentry/security_bprm_check")
int BPF_PROG(fentry_execve, struct linux_binprm *bprm)
{
   struct data_t data = {};
   FILL(fentry_msg);
   bpf_probe_read_kernel_str(data.path, sizeof(data.path), bprm->filename);  // fentry: BTF 포인터라 바로 따라간다
   bpf_perf_event_output(ctx, &output, BPF_F_CURRENT_CPU, &data, sizeof(data));
   return 0;
}
#endif

// /sys/kernel/tracing/events/syscalls/sys_enter_execve/format 을 옮긴 구조체
struct my_syscalls_enter_execve {
   unsigned short common_type;
   unsigned char common_flags;
   unsigned char common_preempt_count;
   int common_pid;

   long syscall_nr;
   void *filename_ptr;
   long argv_ptr;
   long envp_ptr;
};

SEC("tp/syscalls/sys_enter_execve")
int tp_sys_enter_execve(struct my_syscalls_enter_execve *ctx)
{
   struct data_t data = {};
   FILL(tp_msg);
   long r1 = bpf_probe_read_user_str(data.path, sizeof(data.path), ctx->filename_ptr);
   long r2 = bpf_perf_event_output(ctx, &output, BPF_F_CURRENT_CPU, &data, sizeof(data));
   bpf_printk("tp_execve: read=%ld output=%ld nr=%ld", r1, r2, ctx->syscall_nr);
   return 0;
}

#ifdef BOOK_TP_BTF_PID
// 책: tp_btf 에 tp/ 용 구조체를 붙이고 ctx->pid 를 읽는다
SEC("tp_btf/sched_process_exec")
int tp_btf_exec(struct trace_event_raw_sched_process_exec *ctx)
{
   struct data_t data = {};
   FILL(tp_btf_exec_msg);
   data.uid = ctx->pid;
   bpf_perf_event_output(ctx, &output, BPF_F_CURRENT_CPU, &data, sizeof(data));
   return 0;
}
#else
// tp_btf 의 ctx 는 TP_PROTO 인자 (task, old_pid, bprm) 다
SEC("tp_btf/sched_process_exec")
int BPF_PROG(tp_btf_exec, struct task_struct *p, pid_t old_pid, struct linux_binprm *bprm)
{
   struct data_t data = {};
   FILL(tp_btf_exec_msg);
   bpf_probe_read_kernel_str(data.path, sizeof(data.path), bprm->filename);
   bpf_perf_event_output(ctx, &output, BPF_F_CURRENT_CPU, &data, sizeof(data));
   return 0;
}
#endif

SEC("raw_tp/sched_process_exec")
int raw_tp_exec(struct bpf_raw_tracepoint_args *ctx)
{
   struct data_t data = {};
   FILL(raw_tp_exec_msg);
   struct linux_binprm *bprm = (void *)ctx->args[2];  // 날것 인자: 직접 바꿔 써야 한다
   const char *fn = BPF_CORE_READ(bprm, filename);
   bpf_probe_read_kernel_str(data.path, sizeof(data.path), fn);
   bpf_perf_event_output(ctx, &output, BPF_F_CURRENT_CPU, &data, sizeof(data));
   return 0;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
