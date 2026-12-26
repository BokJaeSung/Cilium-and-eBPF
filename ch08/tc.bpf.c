// TC: ping 요청 버리기, 직접 답하기, 리턴 코드에 따른 다음 프로그램 실행
#include "parse.h"

#define TC_ACT_UNSPEC (-1)
#define TC_ACT_OK 0
#define TC_ACT_SHOT 2
#define ICMP_OFF (sizeof(struct ethhdr) + sizeof(struct iphdr))

static __always_inline struct icmphdr *ping_request(struct __sk_buff *skb)
{
	struct icmphdr *icmp = parse_icmp((void *)(long)skb->data, (void *)(long)skb->data_end);

	return icmp && icmp->type == ICMP_ECHO ? icmp : NULL;
}

SEC("tc") int tc_ping(struct __sk_buff *skb)
{
	if (!ping_request(skb))
		return TC_ACT_OK;
	bpf_printk("tc drop ping request");
	return TC_ACT_SHOT;
}

SEC("tc") int tc_ok(struct __sk_buff *skb) { return TC_ACT_OK; }
SEC("tc") int tc_unspec(struct __sk_buff *skb) { return TC_ACT_UNSPEC; }

SEC("tc") int tc_pingpong(struct __sk_buff *skb)
{
	struct icmphdr *icmp = ping_request(skb);
	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;
	struct ethhdr *eth = data;
	struct iphdr *iph = (void *)(eth + 1);
	__u8 mac[6], reply = ICMP_ECHOREPLY;
	__be32 ip;

	if (!icmp || (void *)(iph + 1) > data_end)
		return TC_ACT_OK;

	__builtin_memcpy(mac, eth->h_source, 6);
	__builtin_memcpy(eth->h_source, eth->h_dest, 6);
	__builtin_memcpy(eth->h_dest, mac, 6);
	// 출발지와 목적지를 맞바꾸면 합이 같아서 IP 체크섬은 그대로다
	ip = iph->saddr;
	iph->saddr = iph->daddr;
	iph->daddr = ip;

	// type 8 → 0. ICMP 체크섬은 바뀐 2바이트만큼 고친다
	bpf_l4_csum_replace(skb, ICMP_OFF + 2, bpf_htons(ICMP_ECHO << 8), bpf_htons(ICMP_ECHOREPLY << 8), 2);
	bpf_skb_store_bytes(skb, ICMP_OFF, &reply, 1, 0);

	bpf_clone_redirect(skb, skb->ifindex, 0);
	bpf_printk("tc answered ping");
	return TC_ACT_SHOT;
}

char LICENSE[] SEC("license") = "GPL";
