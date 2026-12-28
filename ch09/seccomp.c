// seccomp 두 가지: strict 모드와 BPF 필터
#include <errno.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

static void try_socket(const char *when, const char *name, int family, int type)
{
    int fd = socket(family, type, 0);
    printf("%s socket(%s) → %s\n", when, name, fd < 0 ? strerror(errno) : "OK");
    if (fd >= 0) close(fd);
}

static int strict(void)
{
    prctl(PR_SET_SECCOMP, SECCOMP_MODE_STRICT);
    static const char ok[] = "write() 는 허용\n", no[] = "이 줄은 나오지 않는다\n";
    syscall(SYS_write, 1, ok, sizeof(ok) - 1);
    syscall(SYS_openat, AT_FDCWD, "/etc/hostname", O_RDONLY);   // 여기서 SIGKILL
    syscall(SYS_write, 1, no, sizeof(no) - 1);
    return 0;
}

static int filter(void)
{
    struct sock_filter rules[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_socket, 0, 3),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AF_PACKET, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog prog = { .len = sizeof(rules) / sizeof(rules[0]), .filter = rules };

    try_socket("전", "AF_INET", AF_INET, SOCK_STREAM);
    try_socket("전", "AF_PACKET", AF_PACKET, SOCK_RAW);
    prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog)) { perror("prctl"); return 1; }
    try_socket("후", "AF_INET", AF_INET, SOCK_STREAM);
    try_socket("후", "AF_PACKET", AF_PACKET, SOCK_RAW);
    fflush(stdout);
    execlp("grep", "grep", "Seccomp:", "/proc/self/status", NULL);   // exec 뒤에도 필터가 남는다
    return 1;
}

int main(int argc, char **argv)
{
    return argc > 1 && !strcmp(argv[1], "strict") ? strict() : filter();
}
