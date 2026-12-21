// 부착 타입이 ctx 접근을 바꾼다: 같은 CGROUP_SOCK 프로그램이라도
//   cgroup/sock_create 에서는 아직 bind 전이라 src_port 를 못 읽고
//   cgroup/post_bind4  에서는 읽을 수 있다
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

#ifndef SECNAME
#define SECNAME "cgroup/post_bind4"
#endif

SEC(SECNAME)
int sock_port(struct bpf_sock *sk)
{
	if (sk->src_port == 4242)
		bpf_printk("port 4242");
	return 1;
}

char LICENSE[] SEC("license") = "GPL";
