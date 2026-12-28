// 비밀 파일을 읽어 빼내는 앱 흉내. 1단계: 읽어서 저장, 2단계: 0.05초 뒤 한 번 더
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>

int main(int argc, char **argv)
{
    char buf[64];
    int fd = open("/t/priv.txt", O_RDONLY);
    int n = read(fd, buf, sizeof(buf));
    int out = open(argv[1], O_WRONLY | O_CREAT | O_APPEND, 0600);

    if (n > 0) write(out, "step1\n", 6);
    usleep(50000);
    if (n > 0) write(out, "step2\n", 6);
    return 0;
}
