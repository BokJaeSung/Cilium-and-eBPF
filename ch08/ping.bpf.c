// XDP: ping 을 알아보고(연습 1: 요청과 응답 구분) 통과시키거나 버린다
#include "parse.h"

static __always_inline struct icmphdr *seen(struct xdp_md *ctx)
{
	struct icmphdr *icmp = parse_icmp((void *)(long)ctx->data, (void *)(long)ctx->data_end);

	if (!icmp)
		return NULL;
	if (icmp->type == ICMP_ECHO)
		bpf_printk("xdp ping request");
	else if (icmp->type == ICMP_ECHOREPLY)
		bpf_printk("xdp ping reply");
	return icmp;
}

SEC("xdp") int ping_pass(struct xdp_md *ctx)
{
	seen(ctx);
	return XDP_PASS;
}

SEC("xdp") int ping_drop(struct xdp_md *ctx)
{
	return seen(ctx) ? XDP_DROP : XDP_PASS;
}

char LICENSE[] SEC("license") = "GPL";
