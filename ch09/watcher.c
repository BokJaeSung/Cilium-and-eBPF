// 링 버퍼로 알림을 받아 유저 공간에서 kill 한다 (비동기)
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <signal.h>
#include <stdio.h>

static int on_event(void *ctx, void *data, size_t len) { kill(*(int *)data, SIGKILL); return 0; }

int main(int argc, char **argv)
{
    int fd = bpf_obj_get(argv[1]);
    struct ring_buffer *rb = fd < 0 ? NULL : ring_buffer__new(fd, on_event, NULL, NULL);
    if (!rb) { perror("ring_buffer"); return 1; }
    while (ring_buffer__poll(rb, -1) >= 0) ;
    return 0;
}
