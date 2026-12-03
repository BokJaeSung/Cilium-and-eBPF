#!/usr/bin/python3
# 연습 5 — 맵의 key 를 UID 대신 시스템 콜 번호로 (연습 3 을 고친 것)
from time import sleep
from bcc import BPF
from bcc.syscall import syscall_name

program = r"""
BPF_HASH(sys_count, u32);

int hello(struct bpf_raw_tracepoint_args *ctx) {
    u32 nr = ctx->args[1];              // 시스템 콜 번호
    sys_count.increment(nr);
    return 0;
}
"""

b = BPF(text=program)
b.attach_raw_tracepoint(tp="sys_enter", fn_name="hello")
print("ready", flush=True)

while True:
    sleep(2)
    items = sorted(b["sys_count"].items(), key=lambda kv: -kv[1].value)
    rank = [(k.value, v.value) for k, v in items]
    top = rank[:10] + [x for x in rank[10:] if x[0] == 59]        # 많은 순 10개, 그리고 execve(59)
    for nr, n in top:
        print(f"{n:>8} {nr:>4} {syscall_name(nr).decode()}", flush=True)
    print("---", flush=True)
