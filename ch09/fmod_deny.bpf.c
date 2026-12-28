// secret.txt 의 권한을 바꾸지 못하게 막는다 (fmod_ret/security_path_chmod)
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "GPL";
#define EPERM 1

SEC("fmod_ret/security_path_chmod")
int BPF_PROG(fmod_deny, const struct path *path, umode_t mode, int ret)
{
    char name[32] = {};

    bpf_probe_read_kernel_str(name, sizeof(name), path->dentry->d_name.name);
    if (bpf_strncmp(name, 11, "secret.txt") == 0)   // 끝 표시까지 11바이트
        return -EPERM;
    return 0;
}
