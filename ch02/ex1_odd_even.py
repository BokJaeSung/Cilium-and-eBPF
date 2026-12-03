#!/usr/bin/python3
# 연습 1 — PID 가 홀수인지 짝수인지에 따라 다른 메시지 (hello_perf.py 를 고친 것)
from bcc import BPF

program = r"""
BPF_PERF_OUTPUT(events);

struct event_t {
    int  pid;
    int  uid;
    char comm[16];
    char msg[12];
};

int hello(void *ctx) {
    struct event_t e = {};
    char odd[12]  = "Hello odd";
    char even[12] = "Hello even";

    e.pid = bpf_get_current_pid_tgid() >> 32;
    e.uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
    bpf_get_current_comm(&e.comm, sizeof(e.comm));

    if (e.pid % 2 == 0)                                       // 2 로 나눈 나머지가 0 이면 짝수
        bpf_probe_read_kernel(&e.msg, sizeof(e.msg), even);
    else
        bpf_probe_read_kernel(&e.msg, sizeof(e.msg), odd);

    events.perf_submit(ctx, &e, sizeof(e));
    return 0;
}
"""

b = BPF(text=program)
b.attach_kprobe(event=b.get_syscall_fnname("execve"), fn_name="hello")
print("ready", flush=True)

def on_event(cpu, data, size):
    e = b["events"].event(data)
    print(f"{e.pid} {e.uid} {e.comm.decode()} {e.msg.decode()}", flush=True)

b["events"].open_perf_buffer(on_event)
while True:
    b.perf_buffer_poll()
