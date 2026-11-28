# ch03 — 컴파일부터 내리기까지

블로그 글: [Cilium & eBPF.03 From C Source to the Kernel](https://kukie.tech/posts/cilium-ebpf-03/)

글의 코드를 GitHub Actions 러너에서 clang과 bpftool로 돌린 기록이다.

- 워크플로: [`.github/workflows/ch03.yml`](../.github/workflows/ch03.yml)
- 실행 기록
  - [Actions run 46130760614](https://github.com/BokJaeSung/Cilium-and-eBPF/actions/runs/46130760614) — 글에 넣은 출력은 이 실행에서 가져왔다
  - [Actions run 46132074013](https://github.com/BokJaeSung/Cilium-and-eBPF/actions/runs/46132074013) — `bpf()` 시스템 콜 순서(strace)를 더한 최신 실행. 글 4.1 의 시퀀스 그림이 이 기록이다
  - 둘 다 Summary 에 판정 표와 대표 출력이 있고, 아티팩트 `ch03-*` 에 단계별 출력 원본이 있다 (90일 보관)
- 판정 스크립트: [`summarize.py`](summarize.py) — 14개 항목, 둘 다 전부 통과

## 실행 환경

```
arch:    x86_64
kernel:  7.0.0-1018-aws
os:      Ubuntu 24.04.5 LTS
clang:   Ubuntu clang version 18.1.3 (1ubuntu1)
libbpf:  1:1.3.0-2build2
bpftool: bpftool v7.5.0   (features: llvm, skeletons — 소스에서 빌드)
```

러너 커널은 실행마다 바뀔 수 있다(aws · azure). 그래도 결과는 같고, 기계어 크기만 조금 다르다(아래 참고).

## 파일

| 파일 | 내용 |
|---|---|
| `hello.bpf.c` | XDP Hello World — 전역 변수 `counter`, `bpf_printk`, `XDP_PASS` |
| `hello-func.bpf.c` | BPF to BPF 호출 — `noinline` 함수 `get_opcode` |
| `hello-abort.bpf.c` | 0(`XDP_ABORTED`)을 돌려주는 XDP |
| `Makefile` | `clang -target bpf -g -O2`, 그리고 `-g` 없는 `hello-nog.bpf.o` |
| `lab.sh` | 아래 순서를 한 번에 돌리고 단계마다 `out/<단계>.txt` 에 남긴다 |

## 실행 방법

```bash
sudo apt-get install -y clang llvm llvm-dev libbpf-dev libelf-dev zlib1g-dev libcap-dev strace

# bpftool 은 jited 출력을 보려고 LLVM 과 함께 소스에서 빌드한다
git clone --depth 1 --recurse-submodules --branch v7.5.0 https://github.com/libbpf/bpftool.git
make -C bpftool/src && sudo make -C bpftool/src install

make
sudo ./lab.sh
```

배포판 패키지의 bpftool 은 디스어셈블러 없이 빌드된 경우가 있어서, `prog dump jited` 가 `No libbfd support` 로 끝날 수 있다.

`lab.sh` 순서:

1. 컴파일, `file`, `llvm-objdump -h`, `llvm-objdump -S`
2. `strace -e trace=bpf` 로 `bpftool prog load` 한 번이 부르는 `bpf()` 시스템 콜 순서를 남긴다 (32번 중 23번은 기능 확인용 시험 호출)
3. `bpftool prog load hello.bpf.o /sys/fs/bpf/hello`, `prog list/show`
4. `prog dump xlated`, `prog dump jited`
5. veth 한 쌍(`veth0` ↔ 네임스페이스 `lab` 의 `veth1`)을 만들고 `veth0` 에 XDP 를 붙인다 — 러너의 바깥 인터페이스는 건드리지 않는다
6. `lab` 에서 ping 5번, 그동안 `trace_pipe` 를 읽는다
7. `map show/dump` — `hello.bss`, `hello.rodata`
8. `net detach`, `rm /sys/fs/bpf/hello`
9. `-g` 없이 컴파일한 것을 올려 맵 내용을 바이트로 본다
10. `hello-func.bpf.o` 의 xlated — `call pc+7`
11. 0 을 돌려주는 XDP 를 `veth0` 에 붙이고 ping — 붙어 있는 동안 100% 손실, 떼면 0%

## 글과 다를 수 있는 곳

- 프로그램·맵 id, 시각, 맵 주소는 실행마다 다르다. tag 는 바이트코드가 같으면 같다. `-g` 없이 컴파일해도 tag 는 같다.
- jited 기계어는 커널 빌드마다 다르다. 같은 바이트코드가 한 러너에서는 65바이트(`retq`), 다른 러너에서는 68바이트(`jmp` 로 반환)였다.
- trace_pipe 앞의 프로세스 이름은 그 순간 그 CPU 에서 돌던 프로세스라서 실행마다 다르다(`ping`, `kworker`, `<idle>`).
- 바깥 인터페이스 이름도 러너마다 다르다(`eth0`, `enp39s0`). 거기 붙어 있는 tc 프로그램 둘은 러너에 원래 있던 것이다.
