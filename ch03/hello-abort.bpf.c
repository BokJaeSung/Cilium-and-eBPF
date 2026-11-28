#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

SEC("xdp")
int abort_all(struct xdp_md *ctx)
{
    return 0;                         // 0 = XDP_ABORTED — 성공이 아니라 패킷 버림
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
