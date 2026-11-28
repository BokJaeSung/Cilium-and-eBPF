#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

int counter = 0;                      // 전역 변수 — 커널에서는 hello.bss 맵이 된다

SEC("xdp")                            // 오브젝트 파일의 xdp 섹션 = XDP 프로그램
int hello(struct xdp_md *ctx)
{
    bpf_printk("Hello World %d", counter);
    counter++;
    return XDP_PASS;                  // 2 — 패킷을 커널로 그대로 넘긴다
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
