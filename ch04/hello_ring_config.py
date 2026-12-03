#!/usr/bin/python3
# hello_config.py 의 perf 버퍼를 링 버퍼로 바꾼 것
import ctypes as ct
from bcc import BPF

program = r"""
struct user_msg_t {
    char message[12];
};

BPF_HASH(config, u32, struct user_msg_t);
BPF_RINGBUF_OUTPUT(output, 1);              // 1 페이지 = 4096 바이트

struct data_t {
    int  pid;
    int  uid;
    char command[16];
    char message[12];
};

int hello(void *ctx) {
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

    output.ringbuf_output(&data, sizeof(data), 0);
    return 0;
}
"""

b = BPF(text=program)
b.attach_kprobe(event=b.get_syscall_fnname("execve"), fn_name="hello")

# UID 별 메시지 — 0 은 root, 1001 은 러너의 runner 사용자
b["config"][ct.c_uint(0)] = ct.create_string_buffer(b"Hey root!", 12)
b["config"][ct.c_uint(1001)] = ct.create_string_buffer(b"Hi runner!", 12)

def on_event(ctx, data, size):
    e = b["output"].event(data)
    print(f"{e.pid} {e.uid} {e.command.decode()} {e.message.decode()}", flush=True)

b["output"].open_ring_buffer(on_event)
print("ready", flush=True)
while True:
    b.ring_buffer_poll()
