// 06장 검증기 실험: 기본은 통과하는 프로그램이고, -D 매크로 하나마다 규칙 하나를 어긴다
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#ifndef LICENSE_STR
#define LICENSE_STR "Dual BSD/GPL"
#endif
#ifndef HELLO_SEC
#define HELLO_SEC "ksyscall/execve"
#endif

char message[12] = "Hello World";   // 전역 변수 → .data 맵
int c = 0;                          // 전역 변수 → .bss 맵

struct msg_t {
	char message[12];
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 10240);
	__type(key, u32);
	__type(value, struct msg_t);
} my_config SEC(".maps");

struct data_t {
	int pid;
	int uid;
	int counter;
	char command[16];
	char message[12];
};

struct {
	__uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
	__uint(key_size, sizeof(u32));
	__uint(value_size, sizeof(u32));
} output SEC(".maps");

// ── kprobe 프로그램: 헬퍼, 인자, 라이선스, 배열, NULL ──
SEC(HELLO_SEC)
int hello(void *ctx)
{
	struct data_t data = {};
	struct msg_t *p;
	u32 uid;

	data.counter = c;
	c++;

	data.pid = bpf_get_current_pid_tgid() >> 32;
	uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
	data.uid = uid;

#ifdef KP_XDP_HELPER
	bpf_xdp_adjust_head(ctx, 0);                // XDP 전용 헬퍼를 kprobe 에서
#endif

#ifdef BAD_MAP_ARG
	p = bpf_map_lookup_elem(&data, &uid);       // 맵 자리에 스택 주소
#else
	p = bpf_map_lookup_elem(&my_config, &uid);
#endif

#ifdef NO_NULL_CHECK
	char z = p->message[0];                     // NULL 확인 없이 읽기
	bpf_printk("%c", z);
#endif

	if (p != 0)
		bpf_probe_read_kernel(&data.message, sizeof(data.message), p->message);
	else
		bpf_probe_read_kernel(&data.message, sizeof(data.message), message);

#ifdef ARRAY_OFF_BY_ONE
	if (c <= sizeof(message)) {                 // < 대신 <=
#else
	if (c < sizeof(message)) {
#endif
		char a = message[c];
		bpf_printk("%c", a);
	}

#ifdef STACK_OFF_BY_ONE
	if (c <= sizeof(data.message)) {            // 연습 1: 스택 배열에서 같은 실수
#else
	if (c < sizeof(data.message)) {
#endif
		char b = data.message[c];
		bpf_printk("%c", b);
	}

	bpf_get_current_comm(&data.command, sizeof(data.command));
	bpf_perf_event_output(ctx, &output, BPF_F_CURRENT_CPU, &data, sizeof(data));
	return 0;
}

// ── XDP 프로그램: 패킷 범위, 루프, 반환값, 닿지 않는 명령 ──
static long loop_body(u32 i, void *ctx)
{
	bpf_printk("Looping %d", i);
	return 0;
}

SEC("xdp")
int xdp_hello(struct xdp_md *ctx)
{
	void *data = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;

#ifdef PKT_END_MOVE
	data_end++;                                 // 끝 표시 옮기기
#endif

#ifdef PKT_READ
	struct ethhdr *eth = data;
#ifndef PKT_NO_CHECK
	if ((void *)(eth + 1) > data_end)           // 14바이트가 끝을 넘으면 읽지 않음
		return XDP_PASS;
#endif
	bpf_printk("proto %x", bpf_ntohs(eth->h_proto));
#endif

#ifdef XDP_PID
	bpf_printk("pid %d", bpf_get_current_pid_tgid() >> 32);
#endif
#ifdef XDP_UID
	bpf_printk("uid %d", bpf_get_current_uid_gid() & 0xFFFFFFFF);
#endif
#ifdef XDP_COMM
	char comm[16];
	bpf_get_current_comm(&comm, sizeof(comm));
	bpf_printk("comm %s", comm);
#endif
#ifdef XDP_TASK
	bpf_printk("task %lx", bpf_get_current_task());
#endif
#ifdef XDP_SIGNAL
	bpf_send_signal(9);                         // 추적 전용 헬퍼를 XDP 에서
#endif
#ifdef XDP_PRU
	char buf[8];
	bpf_probe_read_user(&buf, sizeof(buf), (void *)0x1000);
	bpf_printk("user %s", buf);
#endif

#ifdef LOOP_OK
#pragma clang loop unroll(disable)
	for (int i = 0; i < 10; i++)
		bpf_printk("Looping %d", i);
#endif
#ifdef LOOP_UNROLL
#pragma unroll
	for (int i = 0; i < 10; i++)
		bpf_printk("Looping %d", i);
#endif
#ifdef LOOP_BAD
#pragma clang loop unroll(disable)
	for (int i = 0; i < c; i++)                 // 연습 3: 상한이 없는 루프
		bpf_printk("Looping %d", i);
#endif
#ifdef LOOP_HELPER
	bpf_loop(c, loop_body, NULL, 0);            // 상한은 헬퍼가 지킴
#endif

#ifdef UNREACHABLE
	asm volatile("goto +1\n r0 = 0\n" ::: "r0"); // 아무 길로도 닿지 않는 명령
#endif

#ifndef NO_PRINTK
	bpf_printk("%lx", (long)data_end);
#endif
#ifndef NO_RETURN
	return XDP_PASS;
#endif
}

// ── tracepoint 프로그램: 컨텍스트 접근 (연습 4) ──
struct my_tp_ctx {
	unsigned short common_type;
	unsigned char common_flags;
	unsigned char common_preempt_count;
	int common_pid;
	int __syscall_nr;
	const char *filename;
};

SEC("tp/syscalls/sys_enter_execve")
int tp_hello(struct my_tp_ctx *ctx)
{
#ifdef CTX_COMMON
	bpf_printk("common_pid %d", ctx->common_pid);   // 공통 필드
#endif
	bpf_printk("filename %lx", (long)ctx->filename);  // 이 tracepoint 의 필드
	return 0;
}

char LICENSE[] SEC("license") = LICENSE_STR;
