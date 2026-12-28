// reader 가 priv.txt 를 열면 알리기만 한다. 끄는 일은 watcher 가 한다
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "GPL";

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 65536);
} events SEC(".maps");

SEC("kprobe/fd_install")
int BPF_KPROBE(notify_reader, unsigned int fd, struct file *file)
{
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    char comm[16], name[16] = {};

    bpf_get_current_comm(comm, sizeof(comm));
    bpf_probe_read_kernel_str(name, sizeof(name), BPF_CORE_READ(file, f_path.dentry, d_name.name));
    if (bpf_strncmp(comm, 7, "reader") == 0 && bpf_strncmp(name, 9, "priv.txt") == 0)
        bpf_ringbuf_output(&events, &pid, sizeof(pid), 0);
    return 0;
}
