// reader 가 priv.txt 를 열면 커널 안에서 바로 종료 신호를 보낸다
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "GPL";

SEC("kprobe/fd_install")
int BPF_KPROBE(kill_reader, unsigned int fd, struct file *file)
{
    char comm[16], name[16] = {};

    bpf_get_current_comm(comm, sizeof(comm));
    bpf_probe_read_kernel_str(name, sizeof(name), BPF_CORE_READ(file, f_path.dentry, d_name.name));
    if (bpf_strncmp(comm, 7, "reader") == 0 && bpf_strncmp(name, 9, "priv.txt") == 0)
        bpf_send_signal(9);
    return 0;
}
