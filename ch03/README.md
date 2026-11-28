# ch03 — 컴파일부터 내리기까지

블로그 글: [Cilium & eBPF.03 From C Source to the Kernel](https://kukie.tech/posts/cilium-ebpf-03/)

글의 코드를 GitHub Actions 러너에서 clang과 bpftool로 실행한 기록입니다.

- 워크플로: [`.github/workflows/ch03.yml`](../.github/workflows/ch03.yml)
- 실행 기록: [Actions run 46130760614](https://github.com/BokJaeSung/Cilium-and-eBPF/actions/runs/46130760614) — Summary 에 판정 표와 대표 출력, 아티팩트 `ch03-*` 에 단계별 출력 원본 (90일 보관)
- 판정 스크립트: [`summarize.py`](summarize.py)

## 실행 환경

```
arch:    x86_64
kernel:  7.0.0-1018-aws
os:      Ubuntu 24.04.5 LTS
clang:   Ubuntu clang version 18.1.3 (1ubuntu1)
libbpf:  1:1.3.0-2build2
bpftool: bpftool v7.5.0   (features: llvm, skeletons — 소스에서 빌드)
```

## 파일

| 파일 | 내용 |
|---|---|
| `hello.bpf.c` | XDP Hello World — 전역 변수 `counter`, `bpf_printk`, `XDP_PASS` |
| `hello-func.bpf.c` | BPF to BPF 호출 — `noinline` 함수 `get_opcode` |
| `hello-abort.bpf.c` | 0(`XDP_ABORTED`)을 돌려주는 XDP |
| `Makefile` | `clang -target bpf -g -O2`, 그리고 `-g` 없는 `hello-nog.bpf.o` |
| `lab.sh` | 아래 순서를 한 번에 실행하고 단계마다 `out/<단계>.txt` 에 기록 |

## 실행 방법

```bash
sudo apt-get install -y clang llvm libbpf-dev
make
sudo ./lab.sh
```

`lab.sh` 순서:

1. 컴파일, `file`, `llvm-objdump -h`, `llvm-objdump -S`
2. `bpftool prog load hello.bpf.o /sys/fs/bpf/hello`, `prog list/show`
3. `prog dump xlated`, `prog dump jited`
4. veth 한 쌍(`veth0` ↔ 네임스페이스 `lab` 의 `veth1`)을 만들고 `veth0` 에 XDP 부착 — 러너의 바깥 인터페이스는 건드리지 않음
5. `lab` 에서 ping 5번, 그동안 `trace_pipe` 기록
6. `map show/dump` — `hello.bss`, `hello.rodata`
7. `net detach`, `rm /sys/fs/bpf/hello`
8. `-g` 없이 컴파일한 것을 올려 맵 내용을 바이트로 확인
9. `hello-func.bpf.o` 의 xlated — `call pc+7`
10. 0 을 돌려주는 XDP 를 `veth0` 에 붙이고 ping — 붙어 있는 동안 100% 손실

## 글과 다른 점이 생길 수 있는 곳

- 프로그램·맵 id, 시각, 맵 주소는 실행마다 다릅니다. tag 는 바이트코드가 같으면 같습니다.
- jited 기계어는 커널 빌드마다 다릅니다. 같은 바이트코드가 한 러너에서는 65바이트(`retq`), 다른 러너에서는 68바이트(`jmp` 로 반환)였습니다.
- trace_pipe 앞의 프로세스 이름은 그 순간 그 CPU 에서 돌던 프로세스라서 실행마다 다릅니다(`ping`, `kworker`, `<idle>`).
