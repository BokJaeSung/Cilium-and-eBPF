#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

// 인라인을 막아 바이트코드에 함수가 따로 남게 한다
static __attribute((noinline)) int get_opcode(struct bpf_raw_tracepoint_args *ctx)
{
    return ctx->args[1];              // sys_enter 의 두 번째 인자 = 시스템 콜 번호
}

SEC("raw_tp")
int hello(struct bpf_raw_tracepoint_args *ctx)
{
    int opcode = get_opcode(ctx);
    bpf_printk("Syscall: %d", opcode);
    return 0;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
