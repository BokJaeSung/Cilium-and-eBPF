// OpenSSL 의 SSL_write · SSL_read 에 uprobe 를 붙여 암호화 전 · 복호화 후 내용을 본다
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, __u64);
	__type(value, __u64);
} bufs SEC(".maps");

static __always_inline void show(const char *what, const void *buf)
{
	char s[96];

	if (bpf_probe_read_user_str(s, sizeof(s), buf) > 0)
		bpf_printk("%s: %s", what, s);
}

SEC("uprobe/" LIBSSL ":SSL_write")
int BPF_UPROBE(ssl_write, void *ssl, const void *buf, int num)
{
	show("SSL_write entry", buf);
	return 0;
}

SEC("uprobe/" LIBSSL ":SSL_read")
int BPF_UPROBE(ssl_read_entry, void *ssl, void *buf, int num)
{
	__u64 id = bpf_get_current_pid_tgid(), p = (__u64)buf;

	bpf_map_update_elem(&bufs, &id, &p, BPF_ANY);
	return 0;
}

SEC("uretprobe/" LIBSSL ":SSL_read")
int BPF_URETPROBE(ssl_read_exit, int ret)
{
	__u64 id = bpf_get_current_pid_tgid();
	__u64 *p = bpf_map_lookup_elem(&bufs, &id);

	if (p && ret > 0)
		show("SSL_read exit", (void *)*p);
	bpf_map_delete_elem(&bufs, &id);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
