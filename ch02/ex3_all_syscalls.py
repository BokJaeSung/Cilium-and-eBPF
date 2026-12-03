#!/usr/bin/python3
# 연습 3 — raw tracepoint sys_enter 에 붙여 UID 별로 모든 시스템 콜을 센다 (hello_map.py 를 고친 것)
from time import sleep
from bcc import BPF

program = r"""
BPF_HASH(sys_count);

int hello(struct bpf_raw_tracepoint_args *ctx) {
    u64 uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
    sys_count.increment(uid);
    return 0;
}
"""

b = BPF(text=program)
b.attach_raw_tracepoint(tp="sys_enter", fn_name="hello")      # execve 하나가 아니라 모든 시스템 콜의 입구
print("ready", flush=True)

while True:
    sleep(2)
    items = sorted(b["sys_count"].items(), key=lambda kv: kv[0].value)
    print("\t".join(f"ID {k.value}: {v.value}" for k, v in items), flush=True)
