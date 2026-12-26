// 이더넷 → IPv4 → 다음 헤더. 읽기 전에 data_end 와 비교한다
#pragma once
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define ETH_P_IP 0x0800
#define ICMP_ECHOREPLY 0
#define ICMP_ECHO 8

static __always_inline struct iphdr *parse_ip(void *data, void *data_end)
{
	struct ethhdr *eth = data;
	struct iphdr *iph = (void *)(eth + 1);

	if ((void *)(eth + 1) > data_end || eth->h_proto != bpf_htons(ETH_P_IP))
		return NULL;
	if ((void *)(iph + 1) > data_end || iph->ihl != 5)
		return NULL;
	return iph;
}

static __always_inline struct icmphdr *parse_icmp(void *data, void *data_end)
{
	struct iphdr *iph = parse_ip(data, data_end);
	struct icmphdr *icmp;

	if (!iph || iph->protocol != IPPROTO_ICMP)
		return NULL;
	icmp = (void *)(iph + 1);
	return (void *)(icmp + 1) > data_end ? NULL : icmp;
}
