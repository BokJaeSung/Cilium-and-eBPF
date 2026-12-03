#!/usr/bin/python3
# 연습 2 — 프로그램 세 개를 시스템 콜 세 개에 붙이고, 맵 하나를 함께 쓴다 (hello_map.py 를 고친 것)
from time import sleep
from bcc import BPF

program = r"""
struct count_t {
    u64 execve;
    u64 openat;
    u64 write;
};

BPF_HASH(counts, u32, struct count_t);          // UID → 세 시스템 콜의 횟수. 프로그램 셋이 함께 쓴다

static __always_inline struct count_t *my_count(void) {
    u32 uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
    struct count_t zero = {};
    return counts.lookup_or_try_init(&uid, &zero);
}

int hello_execve(void *ctx) {
    struct count_t *c = my_count();
    if (c) __sync_fetch_and_add(&c->execve, 1);
    return 0;
}

int hello_openat(void *ctx) {
    struct count_t *c = my_count();
    if (c) __sync_fetch_and_add(&c->openat, 1);
    return 0;
}

int hello_write(void *ctx) {
    struct count_t *c = my_count();
    if (c) __sync_fetch_and_add(&c->write, 1);
    return 0;
}
"""

b = BPF(text=program)
for name in ("execve", "openat", "write"):
    b.attach_kprobe(event=b.get_syscall_fnname(name), fn_name=f"hello_{name}")
print("ready", flush=True)

while True:
    sleep(2)
    for k, v in sorted(b["counts"].items(), key=lambda kv: kv[0].value):
        print(f"ID {k.value}: execve {v.execve}  openat {v.openat}  write {v.write}", flush=True)
    print("---", flush=True)
