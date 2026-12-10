# ch05/libbpf — libbpf 와 CO-RE 로 만든 hello-buffer-config

04 의 BCC 예제 `hello-buffer-config` 를 C 와 libbpf 로 다시 만든다. 커널 쪽 `.bpf.c` 를 CO-RE 옵션으로 컴파일하고, `bpftool gen skeleton` 으로 만든 헤더로 사용자 쪽 프로그램을 빌드해 실행한다. 05 에서 미룬 연습 3~6 도 여기서 한다.

- 글: [Cilium & eBPF.06 CO-RE Programs with libbpf](https://kukie.tech/posts/cilium-ebpf-06/)
- 워크플로: [`.github/workflows/ch05-libbpf.yml`](../../.github/workflows/ch05-libbpf.yml)
- 실행 기록: [Actions run 48533105083](https://github.com/BokJaeSung/Cilium-and-eBPF/actions/runs/48533105083) — 커널 `7.0.0-1020-azure`
  - Summary 에 판정 표와 대표 출력, 아티팩트 `ch05-libbpf-*` 에 단계별 출력 원본이 있다 (90일 보관)
- 판정 스크립트: [`summarize.py`](summarize.py) — 13개 항목 전부 통과

아래 출력은 모두 이 실행에서 옮겼다. 긴 출력은 필요한 줄만 남기고 `…` 로 줄였다.

## 실행 환경

```
arch:    x86_64
kernel:  7.0.0-1020-azure
os:      Ubuntu 24.04.5 LTS
clang:   Ubuntu clang version 18.1.3 (1ubuntu1)
libbpf:  1:1.3.0-2build2
bpftool: bpftool v7.5.0
runner uid: 1001
```

## 파일

| 파일 | 내용 |
|---|---|
| `hello-buffer-config.bpf.c` | 커널 쪽 코드. `ksyscall/execve` 에 붙어 PID · UID · 명령 · 경로 · 메시지를 perf 버퍼로 보낸다 |
| `hello-buffer-config.h` | 두 쪽이 같이 쓰는 이벤트 구조체 `data_t` |
| `hello-buffer-config.c` | skeleton 으로 open · load · attach 하고 perf 버퍼를 읽는다. `-m` `-l` `-c` `-t` 옵션 |
| `find-map.c` | `/sys/fs/bpf/findme` 에 고정한 맵을 찾아 이름을 출력한다 |
| `core_pid.bpf.c` | `task->pid`, `task->real_parent->tgid` 를 CO-RE 로 읽는다. 연습 4 에 쓴다 |
| `manual-attach.c` | skeleton 없이 `.o` 를 열어 kprobe 를 직접 붙인다. 연습 6 에 쓴다 |
| `Makefile` | 손으로 빌드할 때 쓴다 (`make`) |
| `lab.sh` | 아래 순서를 한 번에 돌리고 단계마다 `out/<단계>.txt` 에 남긴다 |

## 실행 방법

```bash
sudo ./lab.sh      # clang, llvm, libbpf-dev, libelf-dev, zlib1g-dev, bpftool 이 필요하다
```

## 1. 컴파일 옵션

`-g` 로 BTF 를 만들고 `llvm-strip -g` 로 DWARF 만 지운다. `-O0` 으로 빌드하면 로드할 때 검증기가 거부하고, `__TARGET_ARCH_x86` 이 없으면 컴파일이 안 된다.

<!-- term: img/build.svg | -g 와 llvm-strip -g | \b(12936|6056)\b|^(14|0)$ -->
<img src="img/build.svg" alt="-g 와 llvm-strip -g" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ ls -l hello-buffer-config.bpf.o
-rw-r--r-- 1 root root 12936 Dec 10 11:13 hello-buffer-config.bpf.o
$ readelf -S hello-buffer-config.bpf.o | grep -cE '\.debug_'
14
$ llvm-strip -g hello-buffer-config.bpf.o
$ ls -l hello-buffer-config.bpf.o
-rw-r--r-- 1 root root 6056 Dec 10 11:13 hello-buffer-config.bpf.o
$ readelf -S hello-buffer-config.bpf.o | grep -cE '\.debug_'
0
```

</details>

<!-- term: img/o0.svg | -O0 으로 빌드한 .o 로드 | unknown opcode 8d -->
<img src="img/o0.svg" alt="-O0 으로 빌드한 .o 로드" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ clang -target bpf -D __TARGET_ARCH_x86 -O0 -g -c hello-buffer-config.bpf.c -o o0.o
$ bpftool prog load o0.o /sys/fs/bpf/o0
… BPF program load failed: Invalid argument
… -- BEGIN PROG LOAD LOG --
unknown opcode 8d
processed 0 insns (limit 1000000) max_states_per_insn 0 total_states 0 peak_states 0 mark_read 0
-- END PROG LOAD LOG --
… failed to load: -22
libbpf: failed to load object '/tmp/o0.o'
Error: failed to load object file
```

</details>

<!-- term: img/noarch.svg | __TARGET_ARCH 없이 컴파일 | Must specify a BPF target arch -->
<img src="img/noarch.svg" alt="__TARGET_ARCH 없이 컴파일" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ clang -target bpf -Wall -O2 -g -c hello-buffer-config.bpf.c -o noarch.o
hello-buffer-config.bpf.c:32:5: error: Must specify a BPF target arch via __TARGET_ARCH_xxx
```

</details>

알게 된 것:

- `-O0` 에서는 헬퍼 함수 포인터를 레지스터에 읽어 호출하는 `callx`(0x8d) 가 생기고, 검증기는 이 명령을 받지 않는다.
- `__TARGET_ARCH` 는 `pt_regs` 에서 인자를 꺼낼 레지스터 이름을 정한다. CO-RE 는 커널 버전 차이를 흡수하지만 CPU 종류마다는 따로 빌드한다.

→ 글: [06편 3. Compiling](https://kukie.tech/posts/cilium-ebpf-06/#3-compiling--co-re용-컴파일-옵션)

## 2. 맵 정의와 BTF

`__uint(max_entries, 10240)` 은 `int (*max_entries)[10240]` 이라는 타입이 되고, `.o` 의 BTF 에 배열 크기로 남는다.

<!-- term: img/mapbtf.svg | bpftool btf dump file — my_config 정의 | nr_elems=\d+|'max_entries' -->
<img src="img/mapbtf.svg" alt="bpftool btf dump file — my_config 정의" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ bpftool btf dump file hello-buffer-config.bpf.o
…
[8] ARRAY '(anon)' type_id=2 index_type_id=4 nr_elems=1
[10] ARRAY '(anon)' type_id=2 index_type_id=4 nr_elems=10240
…
[19] STRUCT '(anon)' size=32 vlen=4
	'type' type_id=7 bits_offset=0
	'max_entries' type_id=9 bits_offset=64
	'key' type_id=11 bits_offset=128
	'value' type_id=15 bits_offset=192
…
```

</details>

→ 글: [06편 2.2 맵 정의](https://kukie.tech/posts/cilium-ebpf-06/#22-맵-정의)

## 3. skeleton

<!-- term: img/skel.svg | hello-buffer-config.skel.h | \*(output|my_config|hello|data|kconfig);|message\[12\] -->
<img src="img/skel.svg" alt="hello-buffer-config.skel.h" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ bpftool gen skeleton hello-buffer-config.bpf.o > hello-buffer-config.skel.h
$ wc -l hello-buffer-config.skel.h
447 hello-buffer-config.skel.h
$ grep -A20 '^struct hello_buffer_config_bpf {' hello-buffer-config.skel.h
struct hello_buffer_config_bpf {
	struct bpf_object_skeleton *skeleton;
	struct bpf_object *obj;
	struct {
		struct bpf_map *output;
		struct bpf_map *my_config;
		struct bpf_map *data;
		struct bpf_map *kconfig;
	} maps;
	struct {
		struct bpf_program *hello;
	} progs;
	struct {
		struct bpf_link *hello;
	} links;
	struct hello_buffer_config_bpf__data {
		char message[12];
	} *data;
	struct hello_buffer_config_bpf__kconfig {
		_Bool LINUX_HAS_SYSCALL_WRAPPER;
	} *kconfig;
…
```

</details>

알게 된 것:

- `.bpf.c` 에 쓰지 않은 `data`, `kconfig` 맵이 있다. `data` 는 전역 변수 `message` 를 담고, `kconfig` 는 `BPF_KPROBE_SYSCALL` 이 쓰는 `LINUX_HAS_SYSCALL_WRAPPER` 를 담는다.

→ 글: [06편 5.1 skeleton](https://kukie.tech/posts/cilium-ebpf-06/#51-skeleton)

## 4. 실행 — .o 없이

`.o` 파일을 치운 뒤 실행 파일만으로 돌린다. skeleton 이 `.o` 바이트를 실행 파일 안에 넣었기 때문이다.

<!-- term: img/run.svg | 실행 파일만으로 실행 | No such file or directory|Hello World -->
<img src="img/run.svg" alt="실행 파일만으로 실행" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ ls hello-buffer-config.bpf.o
ls: cannot access 'hello-buffer-config.bpf.o': No such file or directory
$ sudo ./hello-buffer-config
ready
3567   0      bash             /usr/bin/true    Hello World
3569   1001   sudo             /usr/bin/id      Hello World

$ bpftool map show
…
37: perf_event_array  name output  flags 0x0
	key 4B  value 4B  max_entries 4  memlock 344B
38: hash  name my_config  flags 0x0
	key 4B  value 12B  max_entries 10240  memlock 1000640B
40: array  name hello_bu.data  flags 0x400
	key 4B  value 12B  max_entries 1  memlock 8192B
```

</details>

<!-- term: img/attach.svg | attach 뒤의 프로그램과 link | __x64_sys_execve -->
<img src="img/attach.svg" alt="attach 뒤의 프로그램과 link" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ bpftool prog show name hello
136: kprobe  name hello  tag bf680e236c9ec34c  gpl
	xlated 512B  jited 335B  memlock 4096B  map_ids 41,38,40,37
	pids hello-buffer-co(3557)
$ bpftool link show
…
5: perf_event  prog 136  
	kprobe ffffffffa904a730 __x64_sys_execve  
	bpf_cookie 0
	pids hello-buffer-co(3557)
```

</details>

→ 글: [06편 5.4 연결](https://kukie.tech/posts/cilium-ebpf-06/#54-연결), [5.5 perf 버퍼와 실행 결과](https://kukie.tech/posts/cilium-ebpf-06/#55-perf-버퍼와-실행-결과)

## 5. open 과 load 사이, load 뒤

`-m` 은 open 과 load 사이에, `-l` 은 attach 하고 3초 뒤에 `skel->data->message` 를 바꾼다.

<!-- term: img/open.svg | open 과 load 사이 · load 뒤 | Hi there!|Late! -->
<img src="img/open.svg" alt="open 과 load 사이 · load 뒤" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ sudo ./hello-buffer-config -m 'Hi there!'
open 뒤 load 전: message = "Hi there!"
3576   0      bash             /usr/bin/true    Hi there!

$ sudo ./hello-buffer-config -l 'Late!'
3587   0      bash             /usr/bin/true    Hello World
load 뒤: message = "Late!"
3589   0      bash             /usr/bin/whoami  Late!
```

</details>

알게 된 것:

- load 뒤에 바꾼 값도 다음 이벤트부터 반영된다. `.data` 맵은 사용자 쪽 메모리에 매핑되어 있고(커널 5.5 이상), `skel->data` 가 그 매핑을 가리킨다. 로드 뒤에 고정되는 것은 `.rodata` 뿐이다.

→ 글: [06편 5.2 open과 load](https://kukie.tech/posts/cilium-ebpf-06/#52-open과-load)

## 6. 고정한 맵 찾기

<!-- term: img/findmap.svg | 고정한 맵 찾기 | Name: findme|No FD -->
<img src="img/findmap.svg" alt="고정한 맵 찾기" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ bpftool map create /sys/fs/bpf/findme type array key 4 value 32 entries 4 name findme
$ ./find-map
Name: findme
$ rm /sys/fs/bpf/findme
$ ./find-map
No FD
```

</details>

→ 글: [06편 5.3 고정한 맵 찾기](https://kukie.tech/posts/cilium-ebpf-06/#53-고정한-맵-찾기)

## 7. 연습 3~6

| 연습 | 확인하는 것 | 결과 |
|---|---|---|
| 3 | `bpftool -d prog load` 의 재배치 로그 | CO-RE 재배치 3건, 모두 `pt_regs.di` 112 → 112 |
| 4 | 커널 5.4 의 `vmlinux.h` 로 빌드해 커널 7.0 에 로드 | `pid` 2240 → 2768 등 세 명령이 고쳐진다 |
| 5 | UID 별 메시지를 사용자 쪽에서 넣기 | root 는 `Hey root!`, 러너 계정은 `Hi runner!` |
| 6 | 섹션 이름 바꾸기, kprobe 직접 붙이기 | 모르는 이름은 로드 실패, `SEC("kprobe")` 는 직접 붙이면 동작 |

### 연습 3 — 재배치 로그

해보는 것: `bpftool -d` 로 `hello-buffer-config.bpf.o` 를 올리고 libbpf 의 로그에서 재배치 줄만 본다.

<!-- term: img/ex3.svg | bpftool -d prog load — 재배치 줄만 | against '\w+'|found 3 CO-RE relocations|struct pt_regs\.di -->
<img src="img/ex3.svg" alt="bpftool -d prog load — 재배치 줄만" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ bpftool -d prog load hello-buffer-config.bpf.o /sys/fs/bpf/hello 2> debug.txt
$ wc -l < debug.txt
334
$ grep -E 'CO-RE|relo #|patched' debug.txt
sec '.relksyscall/execve': relo #0: insn #1 against 'LINUX_HAS_SYSCALL_WRAPPER'
sec '.relksyscall/execve': relo #1: insn #41 against 'my_config'
sec '.relksyscall/execve': relo #2: insn #44 against 'message'
sec '.relksyscall/execve': relo #3: insn #77 against 'my_config'
sec '.relksyscall/execve': relo #4: insn #80 against 'message'
sec '.relksyscall/execve': relo #5: insn #91 against 'output'
sec 'ksyscall/execve': found 3 CO-RE relocations
CO-RE relocating [22] struct pt_regs: found target candidate [148138] struct pt_regs in [vmlinux]
… relo #0: <byte_off> [22] struct pt_regs.di (0:14 @ offset 112)
… relo #0: matching candidate #0 <byte_off> [148138] struct pt_regs.di (0:14 @ offset 112)
… relo #0: patched insn #5 (ALU/ALU64) imm 112 -> 112
… relo #1: <byte_off> [22] struct pt_regs.di (0:14 @ offset 112)
… relo #1: matching candidate #0 <byte_off> [148138] struct pt_regs.di (0:14 @ offset 112)
… relo #1: patched insn #6 (LDX/ST/STX) off 112 -> 112
… relo #2: <byte_off> [22] struct pt_regs.di (0:14 @ offset 112)
… relo #2: matching candidate #0 <byte_off> [148138] struct pt_regs.di (0:14 @ offset 112)
… relo #2: patched insn #48 (LDX/ST/STX) off 112 -> 112
```

</details>

결과: 맵 재배치 6건과 CO-RE 재배치 3건이 따로 나온다.

알게 된 것:

- `hello()` 는 커널 구조체를 직접 읽지 않지만, `BPF_KPROBE_SYSCALL` 이 `pt_regs` 를 두 번 거쳐 `pathname` 을 꺼내면서 CO-RE 재배치가 생겼다.
- 같은 커널에서 빌드하고 올렸으므로 `112 -> 112` 로 바뀌는 것이 없다.

→ 글: [06편 4.3 재배치 로그](https://kukie.tech/posts/cilium-ebpf-06/#43-재배치-로그)

### 연습 4 — 다른 커널의 vmlinux.h 로 빌드

해보는 것: BTFHub 에서 받은 커널 5.4 의 BTF 로 `vmlinux.h` 를 만들고, 그 헤더로 빌드한 `core_pid.bpf.o` 를 커널 7.0 러너에 올린다.

<!-- term: img/ex4.svg | 커널 5.4 헤더로 빌드 → 커널 7.0 에 로드 | imm \d+ -> \d+ -->
<img src="img/ex4.svg" alt="커널 5.4 헤더로 빌드 → 커널 7.0 에 로드" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ bpftool btf dump file 5.4.0-91-generic.btf format c > k54/vmlinux.h
$ cp core_pid.bpf.c k54/ && clang -target bpf -D __TARGET_ARCH_x86 -O2 -g \
    -c k54/core_pid.bpf.c -o core_pid.k54.o
$ bpftool -d prog load core_pid.k54.o /sys/fs/bpf/core_k54 2>&1 | grep -E 'relo #|patched'
… relo #0: <byte_off> [5] struct task_struct.pid (0:65 @ offset 2240)
… relo #0: matching candidate #0 <byte_off> [160054] struct task_struct.pid (0:90 @ offset 2768)
… relo #0: patched insn #2 (ALU/ALU64) imm 2240 -> 2768
… relo #1: <byte_off> [5] struct task_struct.real_parent (0:68 @ offset 2256)
… relo #1: matching candidate #0 <byte_off> [160054] struct task_struct.real_parent (0:93 @ offset 2784)
… relo #1: patched insn #9 (ALU/ALU64) imm 2256 -> 2784
… relo #2: <byte_off> [5] struct task_struct.tgid (0:66 @ offset 2244)
… relo #2: matching candidate #0 <byte_off> [160054] struct task_struct.tgid (0:91 @ offset 2772)
… relo #2: patched insn #17 (ALU/ALU64) imm 2244 -> 2772
```

</details>

결과: libbpf 가 세 명령의 숫자를 고쳤다. `pid` 2240 → 2768, `real_parent` 2256 → 2784, `tgid` 2244 → 2772.

알게 된 것:

- 접근 문자열의 필드 순번도 `0:65` → `0:90` 으로 다르다. 순번이나 위치로는 짝을 못 찾고 이름으로만 찾는다.
- 함정 하나: `#include "vmlinux.h"` 는 따옴표 include 라서 `-I` 보다 소스 파일 옆을 먼저 찾는다. 첫 실행은 두 빌드 모두 `./vmlinux.h`(7.0)를 써서 숫자가 안 바뀌었다. 소스를 헤더 폴더로 복사해 빌드했다.

→ 글: [06편 4.4 다른 커널의 헤더로 빌드](https://kukie.tech/posts/cilium-ebpf-06/#44-다른-커널의-헤더로-빌드)

### 연습 5 — UID 별 메시지

해보는 것: `-c` 옵션이 로드 뒤 `my_config` 맵에 UID 0 과 러너 계정(`SUDO_UID`)의 메시지를 넣는다.

<!-- term: img/ex5.svg | -c — UID 별 메시지 | Hey root!|Hi runner! -->
<img src="img/ex5.svg" alt="-c — UID 별 메시지" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ sudo ./hello-buffer-config -c
my_config[0] = "Hey root!" (err 0)
my_config[1001] = "Hi runner!" (err 0)
ready
3597   0      bash             /usr/bin/true    Hey root!
3599   1001   sudo             /usr/bin/id      Hi runner!

$ bpftool map dump name my_config
[{
        "key": 0,
        "value": {
            "message": "Hey root!"
        }
    },{
        "key": 1001,
        "value": {
            "message": "Hi runner!"
        }
    }
]
```

</details>

→ 글: [06편 5.5 perf 버퍼와 실행 결과](https://kukie.tech/posts/cilium-ebpf-06/#55-perf-버퍼와-실행-결과)

### 연습 6 — 섹션 이름

해보는 것: `SEC()` 이름을 `bokjaesung` 과 `kprobe` 로 바꿔 빌드한다. `kprobe` 는 연결 지점이 없으므로 `manual-attach.c` 가 `bpf_program__attach_kprobe()` 로 직접 붙인다.

<!-- term: img/wrong.svg | SEC("bokjaesung") 으로 빌드한 .o | failed to guess program type -->
<img src="img/wrong.svg" alt="SEC("bokjaesung") 으로 빌드한 .o" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ readelf -S wrong.bpf.o | grep bokjaesung
  [ 3] bokjaesung        PROGBITS         0000000000000000  00000040
  [ 4] .relbokjaesung    REL              0000000000000000  00001fe0
$ bpftool prog load wrong.bpf.o /sys/fs/bpf/wrong
libbpf: failed to guess program type from ELF section 'bokjaesung'
libbpf: supported section(type) names are: socket sk_reuseport/migrate sk_reuseport kprobe+ …
```

</details>

<!-- term: img/manual.svg | manual-attach — 직접 붙이기 | attached kprobe to __x64_sys_execve -->
<img src="img/manual.svg" alt="manual-attach — 직접 붙이기" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ clang … -DPROG_SEC='"kprobe"' -c hello-buffer-config.bpf.c -o hello-kprobe.bpf.o
$ sudo ./manual-attach hello-kprobe.bpf.o __x64_sys_execve
section "kprobe" → type kprobe
attached kprobe to __x64_sys_execve
ready
3622   0      bash             /usr/bin/true    Hello World
```

</details>

→ 글: [06편 2.3 섹션 이름과 hello()](https://kukie.tech/posts/cilium-ebpf-06/#23-섹션-이름과-hello), [5.4 연결](https://kukie.tech/posts/cilium-ebpf-06/#54-연결)

## 실행마다 달라지는 값

- 프로그램 · 맵 · BTF 의 id, PID, 커널 주소는 실행마다 다르다. 커널 BTF 안의 `task_struct` 번호도 러너 커널 빌드마다 다르다 (157510, 160054).
- `--` 줄과 러너 에이전트 프로세스의 link 는 줄였다. libbpf 로그 줄 앞의 `libbpf: prog '…': ` 는 `… ` 로 줄였다.
