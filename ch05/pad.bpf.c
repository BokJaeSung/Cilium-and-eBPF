// 칸 사이 빈칸(패딩)을 BTF 로 확인하는 작은 프로그램
// clang -g -O2 -target bpf -c pad.bpf.c -o pad.bpf.o
struct something {
    char letter;                 // 1바이트
    unsigned long long number;   // 8바이트 → 8의 배수 위치로 밀린다
};

struct something sample;         // 전역 변수로 두어 BTF 에 타입이 남게 한다

__attribute__((section("xdp"), used))
int pad(void *ctx)
{
    return sample.letter ? 1 : 2;   // XDP_DROP : XDP_PASS
}

char LICENSE[] __attribute__((section("license"), used)) = "GPL";
