// 어느 cgroup 이 몇 번 시스템 콜을 불렀는지 적는다
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "GPL";

struct seen_key { u64 cgroup; u64 nr; };
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, struct seen_key);
    __type(value, u8);
} seen SEC(".maps");

SEC("tp_btf/sys_enter")
int BPF_PROG(record, struct pt_regs *regs, long id)
{
    struct seen_key k = { .cgroup = bpf_get_current_cgroup_id(), .nr = id };
    u8 one = 1;

    bpf_map_update_elem(&seen, &k, &one, BPF_ANY);
    return 0;
}
