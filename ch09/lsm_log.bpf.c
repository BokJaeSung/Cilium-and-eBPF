// 권한을 바꾸기 직전의 LSM 훅에서 파일 이름을 적는다
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "GPL";

SEC("lsm/path_chmod")
int BPF_PROG(chmod_log, const struct path *path, umode_t mode)
{
    // bpf_printk 는 %o 를 받지 않는다. 8진수 세 자리를 나눠 찍는다
    bpf_printk("chmod %s %d%d%d", path->dentry->d_name.name,
               (mode >> 6) & 7, (mode >> 3) & 7, mode & 7);
    return 0;
}
