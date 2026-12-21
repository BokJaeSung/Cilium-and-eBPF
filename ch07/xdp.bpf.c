// 연습 5: 한 인터페이스에 XDP 두 개
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

SEC("xdp") int xdp_one(struct xdp_md *ctx) { return XDP_PASS; }
SEC("xdp") int xdp_two(struct xdp_md *ctx) { return XDP_PASS; }

char LICENSE[] SEC("license") = "GPL";
