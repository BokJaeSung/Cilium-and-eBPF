# ch03 — 컴파일부터 내리기까지

패킷이 들어올 때마다 실행되는 XDP 프로그램 하나를 컴파일하고, 커널에 올리고, 붙이고, 다시 내린다. BCC 가 대신 하던 일을 `clang` 과 `bpftool` 로 하나씩 나눠서 한다.

- 글: [Cilium & eBPF.03 From C Source to the Kernel](https://kukie.tech/posts/cilium-ebpf-03/)
- 워크플로: [`.github/workflows/ch03.yml`](../.github/workflows/ch03.yml)
- 실행 기록: [Actions run 47157707639](https://github.com/BokJaeSung/Cilium-and-eBPF/actions/runs/47157707639) — Summary 에 판정 표와 대표 출력, 아티팩트 `ch03-*` 에 단계별 출력 원본이 있다 (90일 보관)
- 판정 스크립트: [`summarize.py`](summarize.py) — 16개 항목 전부 통과

아래 출력은 모두 이 실행에서 옮겼다. 길거나 줄이 많은 것은 필요한 부분만 남겼다. 글에 넣은 출력은 [이전 실행](https://github.com/BokJaeSung/Cilium-and-eBPF/actions/runs/46130760614), 글 4.1 의 시퀀스 그림은 [strace 를 더한 실행](https://github.com/BokJaeSung/Cilium-and-eBPF/actions/runs/46132074013)의 것이라 번호가 다르다.

## 실행 환경

```
arch:    x86_64
kernel:  7.0.0-1018-aws
os:      Ubuntu 24.04.5 LTS
clang:   Ubuntu clang version 18.1.3 (1ubuntu1)
libbpf:  1:1.3.0-2build2
bcc:     0.29.1+ds-1ubuntu7
iproute2: ip utility, iproute2-6.1.0, libbpf 1.3.0
bpftool: bpftool v7.5.0
         features: llvm, skeletons
```

## 파일

| 파일 | 내용 |
|---|---|
| `hello.bpf.c` | 패킷마다 `Hello World` 와 숫자를 쓰고, 패킷은 통과시킨다 |
| `hello-func.bpf.c` | 프로그램 안에 함수를 하나 더 둔 것 |
| `hello-abort.bpf.c` | 0 을 돌려주는 XDP (연습 4) |
| `Makefile` | `clang -target bpf -g -O2`, 그리고 `-g` 없는 `hello-nog.bpf.o` |
| `lab.sh` | 아래 순서를 한 번에 돌리고 단계마다 `out/<단계>.txt` 에 남긴다 |

## 실행 방법

```bash
sudo apt-get install -y clang llvm llvm-dev libbpf-dev libelf-dev zlib1g-dev libcap-dev strace python3-bpfcc linux-headers-$(uname -r)

# bpftool 은 기계어를 보려고 LLVM 과 함께 소스에서 빌드한다
git clone --depth 1 --recurse-submodules --branch v7.5.0 https://github.com/libbpf/bpftool.git
make -C bpftool/src && sudo make -C bpftool/src install

make
sudo ./lab.sh
```

- 배포판 패키지의 bpftool 은 기계어를 보여 주는 기능 없이 빌드된 경우가 있다. 그때는 `prog dump jited` 가 `No libbfd support` 로 끝난다.
- XDP 는 러너의 진짜 네트워크 장치가 아니라, 따로 만든 가상 장치 `veth0` 에 붙인다. `veth0` 의 반대쪽 끝은 `lab` 이라는 네트워크 네임스페이스에 있고, 거기서 ping 을 보낸다.

## 1. 컴파일 — C 를 바이트코드로

해보는 것: `clang` 으로 컴파일한 `hello.bpf.o` 안에 무엇이 들어 있는지 본다.

결과:

<!-- term: img/objdump.svg | llvm-objdump -S hello.bpf.o | r\d+ = 0x2|exit$|call 0x6 -->
<img src="img/objdump.svg" alt="C 코드 한 줄마다 바이트코드가 나온 출력" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ llvm-objdump -S hello.bpf.o
hello.bpf.o:	file format elf64-bpf
Disassembly of section xdp:
0000000000000000 <hello>:
;     bpf_printk("Hello World %d", counter);
       0:	18 06 00 00 00 00 00 00 00 00 00 00 00 00 00 00	r6 = 0x0 ll
       2:	61 63 00 00 00 00 00 00	r3 = *(u32 *)(r6 + 0x0)
       3:	18 01 00 00 00 00 00 00 00 00 00 00 00 00 00 00	r1 = 0x0 ll
       5:	b7 02 00 00 0f 00 00 00	r2 = 0xf
       6:	85 00 00 00 06 00 00 00	call 0x6
;     counter++;
       7:	61 61 00 00 00 00 00 00	r1 = *(u32 *)(r6 + 0x0)
       8:	07 01 00 00 01 00 00 00	r1 += 0x1
       9:	63 16 00 00 00 00 00 00	*(u32 *)(r6 + 0x0) = r1
;     return XDP_PASS;
      10:	b7 00 00 00 02 00 00 00	r0 = 0x2
      11:	95 00 00 00 00 00 00 00	exit
```

</details>

알게 된 것:

- `;` 로 시작하는 줄이 C 코드이고, 그 아래가 바뀐 바이트코드다.
- 마지막 두 줄이 `return XDP_PASS` 다. `r0` 에 2를 넣고 끝낸다. `r0` 은 돌려줄 값을 두는 자리이고, 2 가 `XDP_PASS`(통과)다.
- `call 0x6` 은 커널의 6번 헬퍼 함수 `bpf_trace_printk` 를 부른다.

→ 글: [03편 3.4 바이트코드 읽기](https://kukie.tech/posts/cilium-ebpf-03/#34-바이트코드-읽기)

## 2. 로드 — 커널에 올리기

해보는 것: 컴파일한 파일을 커널에 올리고, 파일 하나(`/sys/fs/bpf/hello`)로 붙잡아 둔다. 이 파일이 핀이다.

결과:

<!-- term: img/load.svg | bpftool prog load · list | ^99(?=:)|map_ids 19,20|^hello$ -->
<img src="img/load.svg" alt="핀이 생기고 프로그램 99 번이 올라간 출력" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ bpftool prog load hello.bpf.o /sys/fs/bpf/hello
$ ls /sys/fs/bpf
hello

$ bpftool prog list name hello
99: xdp  name hello  tag 490c48c1179970a8  gpl
	loaded_at 2026-12-03T17:03:17+0000  uid 0
	xlated 96B  jited 65B  memlock 4096B  map_ids 19,20
	btf_id 118
```

</details>

알게 된 것:

- 커널이 프로그램에 99번이라는 번호(id)를 붙였다.
- `xlated 96B` 는 바이트코드의 크기, `jited 65B` 는 CPU 가 실행할 기계어의 크기다.
- `map_ids 19,20` 은 이 프로그램이 쓰는 맵 두 개다. 맵을 만든 적이 없는데 생긴 이유는 5절에 있다.
- 아직 어디에도 붙이지 않았으므로 실행되지 않는다.

→ 글: [03편 4.1 로드와 핀](https://kukie.tech/posts/cilium-ebpf-03/#41-로드와-핀), [4.2 프로그램 정보](https://kukie.tech/posts/cilium-ebpf-03/#42-프로그램-정보)

## 3. 커널 안의 코드 — 바이트코드와 기계어

해보는 것: 커널에 올라간 뒤의 바이트코드와, 거기서 만들어진 기계어를 본다.

결과: 검증기를 지난 바이트코드다.

<!-- term: img/xlated.svg | bpftool prog dump xlated name hello | map\[id:\d+\]|bpf_trace_printk(?=#) -->
<img src="img/xlated.svg" alt="맵 번호와 헬퍼 이름이 채워진 바이트코드" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ bpftool prog dump xlated name hello
int hello(struct xdp_md * ctx):
; bpf_printk("Hello World %d", counter);
   0: (18) r6 = map[id:19][0]+0
   2: (61) r3 = *(u32 *)(r6 +0)
   3: (18) r1 = map[id:20][0]+0
   5: (b7) r2 = 15
   6: (85) call bpf_trace_printk#-137776
; counter++;
   7: (61) r1 = *(u32 *)(r6 +0)
   8: (07) r1 += 1
   9: (63) *(u32 *)(r6 +0) = r1
; return XDP_PASS;
  10: (b7) r0 = 2
  11: (95) exit
```

</details>

CPU 가 실제로 실행하는 기계어다.

<!-- term: img/jited.svg | bpftool prog dump jited name hello | retq$|movl	\$2, %eax|movl +\$2, %eax -->
<img src="img/jited.svg" alt="같은 프로그램의 x86-64 기계어" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ bpftool prog dump jited name hello
int hello(struct xdp_md * ctx):
bpf_prog_490c48c1179970a8_hello:
; bpf_printk("Hello World %d", counter);
   0:	nopl	(%rax,%rax)
   5:	nopl	(%rax)
   8:	pushq	%rbp
   9:	movq	%rsp, %rbp
   c:	pushq	%rbx
   d:	movabsq	$-53699941474304, %rbx
  17:	movl	(%rbx), %edx
  1a:	movabsq	$-125430143149256, %rdi
  24:	movl	$15, %esi
  29:	callq	0xffffffffc809206c
; counter++;
  2e:	movl	(%rbx), %edi
  31:	addq	$1, %rdi
  35:	movl	%edi, (%rbx)
; return XDP_PASS;
  38:	movl	$2, %eax
  3d:	popq	%rbx
  3e:	leave
  3f:	retq
  40:	int3
```

</details>

알게 된 것:

- 1절에서 `r6 = 0x0` 이던 자리가 `map[id:19]` 로 채워졌다. 올라가면서 진짜 맵의 번호가 정해졌기 때문이다.
- 바이트코드 `r0 = 2` 는 기계어 `movl $2, %eax` 가 됐다. 한 줄이 거의 한 줄로 바뀐다.

→ 글: [03편 4.3 검증 뒤의 바이트코드](https://kukie.tech/posts/cilium-ebpf-03/#43-검증-뒤의-바이트코드), [4.4 JIT 기계어](https://kukie.tech/posts/cilium-ebpf-03/#44-jit-기계어)

## 4. 붙이고 실행하기

해보는 것: 프로그램을 `veth0` 에 붙이고 ping 을 다섯 번 보낸다.

결과:

<!-- term: img/attach.svg | bpftool net attach · trace_pipe | Hello World \d+|driver id 99 -->
<img src="img/attach.svg" alt="veth0 에 붙은 뒤 패킷마다 Hello World 숫자가 나온 출력" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ bpftool net attach xdp id 99 dev veth0
$ bpftool net list
xdp:
veth0(4) driver id 99

$ cat /sys/kernel/tracing/trace_pipe
   kworker/u16:3-118     [001] ..s5.   291.677822: bpf_trace_printk: Hello World 0
     kworker/0:3-124     [000] ..s5.   292.133876: bpf_trace_printk: Hello World 1
            ping-3333    [001] ..s5.   292.385276: bpf_trace_printk: Hello World 2
            ping-3333    [001] ..s5.   292.385303: bpf_trace_printk: Hello World 3
            ping-3333    [001] ..s5.   292.589803: bpf_trace_printk: Hello World 4
   kworker/u16:3-118     [000] ..s5.   292.709813: bpf_trace_printk: Hello World 5
   kworker/u16:3-118     [000] ..s5.   292.709840: bpf_trace_printk: Hello World 6
            ping-3333    [001] ..s5.   292.798110: bpf_trace_printk: Hello World 7
```

</details>

알게 된 것:

- 붙이자마자 패킷이 들어올 때마다 실행된다. 숫자는 `counter` 가 1씩 늘어난 값이다.
- 줄 앞의 이름(`ping`, `kworker`)은 그 순간 CPU 에서 돌고 있던 것의 이름이다. 패킷을 보낸 프로그램과 다를 수 있다.

→ 글: [03편 5.1 XDP Attach](https://kukie.tech/posts/cilium-ebpf-03/#51-xdp-attach), [5.2 패킷마다 실행](https://kukie.tech/posts/cilium-ebpf-03/#52-패킷마다-실행)

## 5. 전역 변수는 맵

해보는 것: `counter` 변수가 커널 어디에 있는지 찾는다.

결과:

<!-- term: img/maps.svg | bpftool map dump | "counter": 12 -->
<img src="img/maps.svg" alt="counter 는 hello.bss 맵에, 형식 문자열은 hello.rodata 맵에 있는 출력" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ bpftool map dump name hello.bss
[{
        "value": {
            ".bss": [{
                    "counter": 12
                }
            ]
        }
    }
]

$ bpftool map dump name hello.rodata
[{
        "value": {
            ".rodata": [{
                    "hello.____fmt": "Hello World %d"
                }
            ]
        }
    }
]
```

</details>

컴파일할 때 `-g` 를 빼면 같은 맵이 이렇게 보인다.

<!-- term: img/nog.svg | bpftool map dump — -g 없이 컴파일 | (?<=value: )[0-9a-f ]+$ -->
<img src="img/nog.svg" alt="이름 없이 바이트만 나온 맵" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ bpftool map dump id 72
key: 00 00 00 00  value: 00 00 00 00
Found 1 element

$ bpftool map dump id 73
key: 00 00 00 00  value: 48 65 6c 6c 6f 20 57 6f  72 6c 64 20 25 64 00
Found 1 element
```

</details>

알게 된 것:

- C 의 전역 변수는 커널에서 맵이 된다. 그래서 프로그램이 끝나도 `counter` 값이 남고, 밖에서 읽을 수 있다.
- 글자 `"Hello World %d"` 도 읽기 전용 맵(`.rodata`)에 들어간다. 2절의 맵 두 개가 이것이다.
- `-g` 는 자료형 정보(BTF)를 넣는 옵션이다. 없으면 `counter` 라는 이름을 알 수 없어 바이트만 나온다.

→ 글: [03편 5.3 전역 변수와 맵](https://kukie.tech/posts/cilium-ebpf-03/#53-전역-변수와-맵)

## 6. 떼고 내리기

해보는 것: 장치에서 떼고(detach), 커널에서 내린다(unload).

결과:

<!-- term: img/detach.svg | bpftool net detach · rm | ^99(?=:) -->
<img src="img/detach.svg" alt="떼도 프로그램은 남고, 핀을 지우면 사라지는 출력" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ bpftool net detach xdp dev veth0
$ bpftool prog show name hello
99: xdp  name hello  tag 490c48c1179970a8  gpl     # 뗐지만 아직 남아 있다

$ rm /sys/fs/bpf/hello
$ bpftool prog show name hello
# 아무것도 나오지 않는다
```

</details>

알게 된 것: 떼기와 내리기는 다른 일이다. 떼면 실행되지 않을 뿐 커널에 남아 있다. 붙잡고 있던 핀까지 지워야 사라진다.

→ 글: [03편 5.4 Detach와 Unload](https://kukie.tech/posts/cilium-ebpf-03/#54-detach와-unload)

## 7. 프로그램 안의 함수 호출

해보는 것: 함수를 하나 더 둔 `hello-func.bpf.c` 를 올리고, 함수가 어디에 있는지 본다.

결과:

<!-- term: img/func.svg | bpftool prog dump xlated name hello | call pc\+7|^int get_opcode -->
<img src="img/func.svg" alt="hello 안에서 call pc+7 로 get_opcode 를 부르는 바이트코드" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ bpftool prog dump xlated name hello
int hello(struct bpf_raw_tracepoint_args * ctx):
; int opcode = get_opcode(ctx);
   0: (85) call pc+7#bpf_prog_5cad2933ce89558f_get_opcode
; bpf_printk("Syscall: %d", opcode);
   1: (18) r1 = map[id:85][0]+0
   3: (b7) r2 = 12
   4: (bf) r3 = r0
   5: (85) call bpf_trace_printk#-137776
; return 0;
   6: (b7) r0 = 0
   7: (95) exit
int get_opcode(struct bpf_raw_tracepoint_args * ctx):
; return ctx->args[1];
   8: (79) r0 = *(u64 *)(r1 +8)
; return ctx->args[1];
   9: (95) exit
```

</details>

알게 된 것: `get_opcode` 는 같은 프로그램의 뒤쪽(8번 줄)에 들어 있다. `call pc+7` 은 "다음 줄에서 7칸 뒤로 가라"는 뜻이고, 함수가 끝나면 돌아온다.

→ 글: [03편 6 BPF to BPF Calls](https://kukie.tech/posts/cilium-ebpf-03/#6-bpf-to-bpf-calls--함수가-따로-남는-호출)

## 8. 연습

| 연습 | 확인하는 것 | 결과 |
|---|---|---|
| [1](#연습-1--ip-명령으로-붙이기) | `bpftool` 말고 `ip` 명령으로도 붙일 수 있는지 | 올리기와 붙이기를 한 번에 한다 |
| [2](#연습-2--bcc-로-올린-프로그램-들여다보기) | BCC 로 올린 프로그램도 `bpftool` 로 보이는지 | 똑같이 보인다 |
| [3](#연습-3--꼬리-호출-프로그램은-몇-개인지) | 꼬리 호출 예제의 프로그램이 몇 개로 보이는지 | 네 개가 따로 |
| [4](#연습-4--0-을-돌려주면) | XDP 가 0 을 돌려주면 패킷이 어떻게 되는지 | 모두 버려진다 |

### 연습 1 — ip 명령으로 붙이기

해보는 것: `bpftool` 대신, 네트워크 설정에 쓰는 `ip` 명령으로 XDP 프로그램을 붙였다가 뗀다.

결과: 붙인 뒤다.

<!-- term: img/ex1-on.svg | ip link set dev veth0 xdp obj … | prog/xdp id 273|^273(?=:) -->
<img src="img/ex1-on.svg" alt="veth0 에 프로그램 273 번이 붙은 출력" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ ip link set dev veth0 xdp obj hello.bpf.o sec xdp
$ ip link show dev veth0
4: veth0@if2: … mtu 1500 xdp …
    prog/xdp id 273 name hello tag 490c48c1179970a8 jited

$ bpftool prog list name hello
273: xdp  name hello  tag 490c48c1179970a8  gpl
```

</details>

뗀 뒤다.

<!-- term: img/ex1-off.svg | ip link set dev veth0 xdp off -->
<img src="img/ex1-off.svg" alt="떼자마자 프로그램도 사라진 출력" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ ip link set dev veth0 xdp off
$ ip link show dev veth0
4: veth0@if2: … mtu 1500 …

$ bpftool prog list name hello
# 아무것도 나오지 않는다
```

</details>

알게 된 것: `ip` 명령 한 줄이 올리기와 붙이기를 함께 한다. 대신 핀을 만들지 않으므로, 떼는 순간 붙잡는 것이 없어져 프로그램도 사라진다.

| | 올리기 | 붙이기 | 핀 | 떼면 |
|---|---|---|---|---|
| `bpftool` (2~6절) | `prog load` | `net attach` | O | 프로그램이 남는다 |
| `ip` (연습 1) | `ip link set … xdp obj …` 한 줄 | 왼쪽과 같은 줄 | X | 프로그램도 사라진다 |

→ 글: [03편 5.1 XDP Attach](https://kukie.tech/posts/cilium-ebpf-03/#51-xdp-attach)

### 연습 2 — BCC 로 올린 프로그램 들여다보기

해보는 것: [ch02 의 `hello_map.py`](../ch02/hello_map.py) 를 띄워 놓고, BCC 가 올린 프로그램을 `bpftool` 로 본다.

결과:

<!-- term: img/ex2-show.svg | bpftool prog show name hello | kprobe(?=  name)|pids python3\(\d+\) -->
<img src="img/ex2-show.svg" alt="kprobe 프로그램 295 번을 python3 가 갖고 있는 출력" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ bpftool prog show name hello
295: kprobe  name hello  tag 08b4624478dd79b6  gpl
	loaded_at 2026-12-03T17:03:35+0000  uid 0
	xlated 208B  jited 125B  memlock 4096B  map_ids 108
	btf_id 351
	pids python3(3416)
```

</details>

바이트코드의 앞부분이다.

<!-- term: img/ex2-xlated.svg | bpftool prog dump xlated name hello | call __htab_map_lookup_elem|call bpf_get_current_uid_gid -->
<img src="img/ex2-xlated.svg" alt="C 코드가 bpf_map_lookup_elem 호출로 바뀐 바이트코드" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ bpftool prog dump xlated name hello
int hello(void * ctx):
; u64 uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
   0: (85) call bpf_get_current_uid_gid#314320
; u64 uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
   1: (67) r0 <<= 32
   2: (77) r0 >>= 32
; u64 uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
   3: (7b) *(u64 *)(r10 -8) = r0
; u64 *p = bpf_map_lookup_elem((void *)bpf_pseudo_fd(1, -1), &uid);
   4: (18) r1 = map[id:108]
   6: (bf) r2 = r10
; 
   7: (07) r2 += -8
; u64 *p = bpf_map_lookup_elem((void *)bpf_pseudo_fd(1, -1), &uid);
   8: (85) call __htab_map_lookup_elem#381632
   9: (15) if r0 == 0x0 goto pc+1
  10: (07) r0 += 56
…
```

</details>

알게 된 것:

- BCC 로 올리든 `bpftool` 로 올리든 커널에는 같은 모양으로 들어간다. 종류만 `xdp` 가 아니라 `kprobe` 다.
- `pids python3` 는 이 프로그램을 파이썬이 붙잡고 있다는 뜻이다. 파이썬을 끄면 프로그램도 사라진다.
- 우리가 쓴 코드는 `exec_count.lookup(&uid)` 인데, 여기에는 `bpf_map_lookup_elem(…)` 으로 나온다. BCC 가 컴파일하기 전에 코드를 고쳐 쓴 흔적이다.

→ 글: [02편 3.2 해시 테이블 맵](https://kukie.tech/posts/cilium-ebpf-02/#32-해시-테이블-맵), [03편 4.3 검증 뒤의 바이트코드](https://kukie.tech/posts/cilium-ebpf-03/#43-검증-뒤의-바이트코드)

### 연습 3 — 꼬리 호출 프로그램은 몇 개인지

해보는 것: [ch02 의 `hello_tail.py`](../ch02/hello_tail.py) 를 띄워 놓고, 커널에 프로그램이 몇 개 올라갔는지 센다.

결과: 네 개가 따로 있다.

<!-- term: img/ex3-list.svg | bpftool prog list | (?<=name )\w+ -->
<img src="img/ex3-list.svg" alt="hello, ignore_nr, hello_exec, hello_timer 가 각각 316 부터 319 번" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
316: raw_tracepoint  name hello  gpl  xlated 160B
317: raw_tracepoint  name ignore_nr  gpl  xlated 16B
318: raw_tracepoint  name hello_exec  gpl  xlated 112B
319: raw_tracepoint  name hello_timer  gpl  xlated 336B
```

</details>

어느 시스템 콜이 어느 프로그램으로 넘어가는지는 맵에 적혀 있다.

<!-- term: img/ex3-map.svg | bpftool map dump name syscall — 시스템 콜 번호 → 프로그램 id | key  59   value 318 -->
<img src="img/ex3-map.svg" alt="21, 22, 25 는 317, 59 는 318, 222 부터 226 은 319" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
key  21   value 317
key  22   value 317
key  25   value 317
key  59   value 318
key 222   value 319
key 223   value 319
key 224   value 319
key 225   value 319
key 226   value 319
```

</details>

알게 된 것:

- 꼬리 호출로 넘어가는 프로그램은 저마다 따로 올라간 프로그램이다. 번호(id)도 따로 받는다.
- 7절의 함수 호출과 다르다. 그때는 `get_opcode` 가 `hello` 안에 들어 있어서 프로그램이 하나였다.
- 맵에서 59번의 값은 318, 곧 `hello_exec` 다. `execve` 가 일어나면 커널이 이 칸을 보고 넘어간다.

| | 프로그램 수 | 부른 뒤 |
|---|---|---|
| 함수 호출 (7절) | 1개 | 돌아온다 |
| 꼬리 호출 (연습 3) | 넘어가는 프로그램마다 1개 | 돌아오지 않는다 |

→ 글: [02편 4.3 꼬리 호출](https://kukie.tech/posts/cilium-ebpf-02/#43-꼬리-호출), [03편 6 BPF to BPF Calls](https://kukie.tech/posts/cilium-ebpf-03/#6-bpf-to-bpf-calls--함수가-따로-남는-호출)

### 연습 4 — 0 을 돌려주면

해보는 것: C 에서 0 은 보통 성공이다. XDP 에서도 그런지, 0 을 돌려주는 프로그램을 `veth0` 에 붙이고 ping 을 보낸다.

결과:

<!-- term: img/ex4.svg | hello-abort.bpf.o — ping 세 번 | \d+% packet loss -->
<img src="img/ex4.svg" alt="붙어 있는 동안 100% 손실, 떼면 0% 손실" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
# 붙인 동안
$ ip netns exec lab ping -c 3 -W 1 10.10.0.1
3 packets transmitted, 0 received, 100% packet loss, time 2043ms

# 뗀 뒤
$ ip netns exec lab ping -c 3 -W 1 10.10.0.1
3 packets transmitted, 3 received, 0% packet loss, time 2040ms
```

</details>

알게 된 것: XDP 에서 0 은 `XDP_ABORTED`, 곧 "처리 중단"이라서 패킷이 모두 버려진다. 진짜 네트워크 장치에 붙였다면 SSH 접속도 끊긴다. 그래서 가상 장치에서만 해본다.

→ 글: [03편 5.5 반환값과 패킷의 판정](https://kukie.tech/posts/cilium-ebpf-03/#55-반환값과-패킷의-판정)

## 실행마다 달라지는 값

- 프로그램과 맵의 id, 시각, 주소는 실행마다 다르다. tag 는 바이트코드가 같으면 같고, `-g` 없이 컴파일해도 같다.
- 기계어는 커널 빌드마다 다르다. 같은 바이트코드가 한 러너에서는 65바이트(`retq`), 다른 러너에서는 68바이트(`jmp` 로 반환)였다.
- trace_pipe 앞의 프로세스 이름도 실행마다 다르다(`ping`, `kworker`, `<idle>`).
