// 연습 3: 다른 커널 함수에 kprobe · kretprobe · fentry · fexit
// libbpf-bootstrap 의 do_unlinkat 예제는 7.0 에서 filename_unlinkat 으로 이름이 바뀌었다
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#ifndef FN
#define FN filename_unlinkat
#endif
#define S(x) #x
#define SEC_OF(kind, fn) kind "/" S(fn)

SEC(SEC_OF("kprobe", FN))
int BPF_KPROBE(kp_unlink, int dfd, struct filename *name)
{
	const char *n = BPF_CORE_READ(name, name);
	bpf_printk("kprobe: pid=%d name=%s", bpf_get_current_pid_tgid() >> 32, n);
	return 0;
}

SEC(SEC_OF("kretprobe", FN))
int BPF_KRETPROBE(krp_unlink, int ret)             // 리턴값만 받는다 (filename_unlinkat 은 int 를 돌려준다)
{
	bpf_printk("kretprobe: pid=%d ret=%d", bpf_get_current_pid_tgid() >> 32, ret);
	return 0;
}

SEC(SEC_OF("fentry", FN))
int BPF_PROG(fe_unlink, int dfd, struct filename *name)
{
	bpf_printk("fentry: pid=%d name=%s", bpf_get_current_pid_tgid() >> 32, name->name);  // BTF 포인터: 바로 읽는다
	return 0;
}

SEC(SEC_OF("fexit", FN))
int BPF_PROG(fx_unlink, int dfd, struct filename *name, int ret)   // 인자와 리턴값을 함께
{
	bpf_printk("fexit: pid=%d name=%s ret=%d", bpf_get_current_pid_tgid() >> 32, name->name, ret);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
