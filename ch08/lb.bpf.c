// XDP 로드밸런서. 기본은 패킷마다 백엔드를 새로 뽑고 IP 체크섬만 고친다
//   -DSTICKY    SYN 때 뽑은 백엔드를 map 에 적고 그 연결은 계속 같은 곳으로
//   -DTCP_CSUM  TCP 체크섬도 고친다 (IP 주소가 TCP 체크섬에 들어간다)
#include "parse.h"

#define NET 0xC0000200 /* 192.0.2.0 */
#define IP(x) bpf_htonl(NET | (x))
#define CLIENT 2
#define LB 10
#define BACKEND_A 11
#define BACKEND_B 12

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 1024);
	__type(key, __be16);
	__type(value, __u8);
} conns SEC(".maps");

static __always_inline __u16 fold(__u32 sum)
{
	sum = (sum & 0xffff) + (sum >> 16);
	sum = (sum & 0xffff) + (sum >> 16);
	return ~sum;
}

static __always_inline __u8 pick(struct tcphdr *tcp)
{
	__u8 be = bpf_get_prandom_u32() & 1 ? BACKEND_B : BACKEND_A;
#ifdef STICKY
	__be16 port = tcp->source;
	__u8 *old = bpf_map_lookup_elem(&conns, &port);

	if (old && !tcp->syn)
		return *old;
	bpf_map_update_elem(&conns, &port, &be, BPF_ANY);
#endif
	return be;
}

SEC("xdp") int xdp_lb(struct xdp_md *ctx)
{
	void *data = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;
	struct ethhdr *eth = data;
	struct iphdr *iph = parse_ip(data, data_end);
	struct tcphdr *tcp;
	__be32 old[2], new[2];
	__u8 to;

	if (!iph || iph->protocol != IPPROTO_TCP)
		return XDP_PASS;
	tcp = (void *)(iph + 1);
	if ((void *)(tcp + 1) > data_end)
		return XDP_ABORTED;

	to = iph->saddr == IP(CLIENT) ? pick(tcp) : CLIENT;

	old[0] = iph->saddr;
	old[1] = iph->daddr;
	new[0] = IP(LB);
	new[1] = IP((__u32)to);
	iph->saddr = new[0];
	iph->daddr = new[1];
	eth->h_source[5] = LB;
	eth->h_dest[5] = to;

	iph->check = 0;
	iph->check = fold(bpf_csum_diff(NULL, 0, (__be32 *)iph, sizeof(*iph), 0));
#ifdef TCP_CSUM
	tcp->check = fold(bpf_csum_diff(old, sizeof(old), new, sizeof(new), (__u16)~tcp->check));
#endif
	return XDP_TX;
}

char LICENSE[] SEC("license") = "GPL";
