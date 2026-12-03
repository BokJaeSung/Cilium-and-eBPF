#!/usr/bin/python3
# 연습 5 — kprobe 대신 raw tracepoint sys_enter. 붙이는 일은 BCC 가 한다
import ctypes as ct
from bcc import BPF

program = r"""
struct user_msg_t {
    char message[12];
};

BPF_HASH(config, u32, struct user_msg_t);
BPF_PERF_OUTPUT(output);

struct data_t {
    int  pid;
    int  uid;
    char command[16];
    char message[12];
};

RAW_TRACEPOINT_PROBE(sys_enter) {
    if (ctx->args[1] != 59)                 // 모든 시스템 콜이 지나가므로 execve(x86-64 59번)만
        return 0;

    struct data_t data = {};
    struct user_msg_t *p;
    char message[12] = "Hello World";

    data.pid = bpf_get_current_pid_tgid() >> 32;
    data.uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
    bpf_get_current_comm(&data.command, sizeof(data.command));

    p = config.lookup(&data.uid);
    if (p != 0) {
        bpf_probe_read_kernel(&data.message, sizeof(data.message), p->message);
    } else {
        bpf_probe_read_kernel(&data.message, sizeof(data.message), message);
    }

    output.perf_submit(ctx, &data, sizeof(data));
    return 0;
}
"""

b = BPF(text=program)

# UID 별 메시지 — 0 은 root, 1001 은 러너의 runner 사용자
b["config"][ct.c_uint(0)] = ct.create_string_buffer(b"Hey root!", 12)
b["config"][ct.c_uint(1001)] = ct.create_string_buffer(b"Hi runner!", 12)

def on_event(cpu, data, size):
    e = b["output"].event(data)
    print(f"{e.pid} {e.uid} {e.command.decode()} {e.message.decode()}", flush=True)

b["output"].open_perf_buffer(on_event)
print("ready", flush=True)
while True:
    b.perf_buffer_poll()
