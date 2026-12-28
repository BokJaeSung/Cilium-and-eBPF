// ./jail <허용 번호 파일> <명령...> — 적힌 시스템 콜만 허용하고 명령을 실행한다
#include <errno.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <stdio.h>
#include <sys/prctl.h>
#include <unistd.h>

int main(int argc, char **argv)
{
    static struct sock_filter r[1024];
    int n = 0, nr;
    FILE *f = argc > 2 ? fopen(argv[1], "r") : NULL;
    if (!f) return 2;

    r[n++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr));
    while (n < 1000 && fscanf(f, "%d", &nr) == 1) {
        r[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, nr, 0, 1);
        r[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    }
    r[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM);
    fclose(f);

    struct sock_fprog prog = { .len = n, .filter = r };
    prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog)) { perror("prctl"); return 1; }
    execvp(argv[2], argv + 2);
    perror("execvp");
    return 1;
}
