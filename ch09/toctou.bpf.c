// openat() 한 번을 세 자리에서 본다: 입구 · fd_install · 출구
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "GPL";
#define NR_openat 257

struct open_names { char enter[12]; char install[12]; char exit[12]; };
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, u32);
    __type(value, struct open_names);
} doing SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 64);
    __type(key, struct open_names);
    __type(value, u64);
} result SEC(".maps");

static __always_inline void file_name(char *dst, struct file *f)
{
    bpf_probe_read_kernel_str(dst, 12, BPF_CORE_READ(f, f_path.dentry, d_name.name));
}

SEC("tp_btf/sys_enter")
int BPF_PROG(at_enter, struct pt_regs *regs, long id)
{
    struct open_names n = {};
    char comm[16];
    u32 tid = bpf_get_current_pid_tgid();

    bpf_get_current_comm(comm, sizeof(comm));
    if (id != NR_openat || bpf_strncmp(comm, 5, "swap"))
        return 0;
    // 앱의 메모리를 읽는다. 앞의 "/t/" 세 글자는 건너뛴다
    bpf_probe_read_user_str(n.enter, sizeof(n.enter), (char *)PT_REGS_PARM2_CORE_SYSCALL(regs) + 3);
    bpf_map_update_elem(&doing, &tid, &n, BPF_ANY);
    return 0;
}

SEC("kprobe/fd_install")
int BPF_KPROBE(at_install, unsigned int fd, struct file *file)
{
    u32 tid = bpf_get_current_pid_tgid();
    struct open_names *n = bpf_map_lookup_elem(&doing, &tid);

    if (n)
        file_name(n->install, file);      // 커널이 연 진짜 파일
    return 0;
}

SEC("tp_btf/sys_exit")
int BPF_PROG(at_exit, struct pt_regs *regs, long ret)
{
    u32 tid = bpf_get_current_pid_tgid();
    struct open_names *n = bpf_map_lookup_elem(&doing, &tid);
    struct task_struct *task = bpf_get_current_task_btf();
    struct file **fds, *f = NULL;
    u64 one = 1, *c;

    if (!n)
        return 0;
    if (ret >= 0) {
        fds = BPF_CORE_READ(task, files, fdt, fd);
        bpf_probe_read_kernel(&f, sizeof(f), &fds[ret]);   // fd 표의 ret 번 칸
        file_name(n->exit, f);
        struct open_names k = *n;
        c = bpf_map_lookup_elem(&result, &k);
        if (c) __sync_fetch_and_add(c, 1);
        else bpf_map_update_elem(&result, &k, &one, BPF_ANY);
    }
    bpf_map_delete_elem(&doing, &tid);
    return 0;
}
