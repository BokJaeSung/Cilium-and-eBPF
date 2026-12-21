# ch07 — 프로그램 타입과 부착 타입

같은 `execve()` 를 kprobe · fentry · tracepoint · BTF tracepoint · raw tracepoint 여섯 프로그램으로 잡고, 책의 연습 1~5 를 한다. 책 예제(`do_execve`)는 커널 7.0 에서 로드되지 않아, 깨지는 이유를 먼저 기록하고 고친 예제로 진행한다.

- 글: [Cilium & eBPF.08 Program Types and Attach Points](https://kukie.tech/posts/cilium-ebpf-08/)
- 워크플로: [`.github/workflows/ch07.yml`](../.github/workflows/ch07.yml)
- 실행 기록: [Actions run 50797861764](https://github.com/BokJaeSung/Cilium-and-eBPF/actions/runs/50797861764) — 커널 `7.0.0-1018-aws`
  - Summary 에 판정 표와 대표 출력, 아티팩트 `ch07-*` 에 단계별 출력 원본이 있다 (90일 보관)
- 판정 스크립트: [`summarize.py`](summarize.py) — 15개 항목 전부 통과

아래 출력은 모두 이 실행에서 옮겼다. 긴 출력은 필요한 줄만 남기고 `…` 로 줄였다.

## 실행 환경

```
arch:    x86_64
kernel:  7.0.0-1018-aws
os:      Ubuntu 24.04.5 LTS
clang:   Ubuntu clang version 18.1.3 (1ubuntu1)
libbpf:  1:1.3.0-2ubuntu0.1
bpftool: bpftool v7.5.0
runner uid: 1001
```

## 파일

| 파일 | 내용 |
|---|---|
| `hello.bpf.c` | 책 예제를 고친 여섯 프로그램. `-DBOOK` 은 책 그대로 `do_execve`, `-DEXECVEAT` 은 `do_execveat_common`, 기본은 `security_bprm_check` 에 붙는다. `-DBOOK_TP_BTF_PID` 는 책의 `tp_btf` 에서 주석 처리된 `ctx->pid` 읽기를 살린다 |
| `hello.c` | libbpf skeleton 로더. `./hello <프로그램 이름>` 이면 그 하나만 로드한다 (연습 2) |
| `unlink.bpf.c` | `filename_unlinkat` 에 kprobe · kretprobe · fentry · fexit (연습 3). `-DFN=do_unlinkat` 로 옛 이름을 시험한다 |
| `exec_tp.bpf.c` | `sched_process_exec` 를 tp · tp_btf · raw_tp 로 (연습 4) |
| `xdp.bpf.c` | 한 인터페이스에 붙일 XDP 두 개 (연습 5) |
| `sock.bpf.c` | 같은 코드를 `cgroup/sock_create` 와 `cgroup/post_bind4` 로 컴파일해 부착 타입에 따른 컨텍스트 접근 차이를 본다 |
| `lab.sh` | 단계마다 `out/<단계>.txt` 에 명령과 출력을 남긴다 |
| `summarize.py` | 판정 표를 만든다 |

## 실행 방법

```bash
sudo ./lab.sh      # clang, llvm, libbpf-dev, bpftool, strace 가 필요하다
```

커널 7.0 의 `vmlinux.h` 로 `struct filename` 을 쓰려면 `-fms-extensions` 가 필요하다 (1절).

```bash
bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h
clang -target bpf -D __TARGET_ARCH_x86 -O2 -g -fms-extensions -c hello.bpf.c -o hello.bpf.o
bpftool gen skeleton hello.bpf.o name hello_bpf > hello.skel.h
cc -O2 -o hello hello.c -lbpf -lelf -lz
sudo ./hello                       # 전부
sudo ./hello tp_sys_enter_execve   # 하나만
```

## 1. 책 예제가 7.0 에서 깨지는 이유

해보는 것: 책의 `hello.bpf.c` 를 그대로 빌드하고 실행한다. 그다음 `do_execve` 대신 `do_execveat_common` 에 붙여 본다.

<!-- term: img/book.svg | 책 예제 그대로 · 커널 7.0 | do_execve|no member named 'name'|__filename_head|isra|cannot be found -->
<img src="img/book.svg" alt="책 예제 그대로 · 커널 7.0" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ ./book
libbpf: prog 'fentry_execve': failed to find kernel BTF type ID of 'do_execve': -3
libbpf: prog 'fentry_execve': failed to prepare load attributes: -3
libbpf: prog 'fentry_execve': failed to load: -3
libbpf: failed to load object 'hello_bpf'
libbpf: failed to load BPF skeleton 'hello_bpf': -3
load failed: -3

$ clang … -DBOOK -c hello.bpf.c
error: no member named 'name' in 'struct filename'; did you mean 'iname'?
error: no member named 'name' in 'struct filename'; did you mean 'iname'?

$ grep -A3 '^struct filename {' vmlinux.h ; grep -A4 '^struct __filename_head {' vmlinux.h
struct filename {
	struct __filename_head;
	const char iname[168];
};
struct __filename_head {
	const char *name;
	int refcnt;
	struct audit_names *aname;
};

$ grep -wE 'do_execveat_common|do_execve|__x64_sys_execve' /proc/kallsyms
t do_execveat_common.isra.0.cold
t do_execveat_common.isra.0
T __x64_sys_execve

$ ./execveat kprobe_do_execve ; ./execveat fentry_execve
libbpf: prog 'kprobe_do_execve': failed to create kprobe 'do_execveat_common+0x0' perf event: No
    such file or directory
libbpf: prog 'kprobe_do_execve': failed to auto-attach: -2
attach failed: -2
libbpf: prog 'fentry_execve': BPF program load failed: No such file or directory
libbpf: prog 'fentry_execve': -- BEGIN PROG LOAD LOG --
The address of function do_execveat_common cannot be found
-- END PROG LOAD LOG --
libbpf: prog 'fentry_execve': failed to load: -2
```

</details>

알게 된 것:

- `do_execve()` 는 7.0 에서 없어졌다. `execve()` 는 `do_execveat_common()` 을 바로 부른다.
- `do_execveat_common()` 은 컴파일러가 인자 모양을 바꾼 `.isra.0` 으로만 남아, 이름으로는 kprobe 도 fentry 도 붙지 않는다.
- `struct filename` 의 `name` 은 이름 없는 `struct __filename_head` 안으로 옮겨졌다. clang 에 `-fms-extensions` 를 줘야 `filename->name` 이 컴파일된다.
- 그래서 고친 예제는 내보낸(`T`) 함수 `security_bprm_check(bprm)` 에 붙이고 `bprm->filename` 을 읽는다.

→ 글: [08편 3.2 kprobe와 kretprobe](https://kukie.tech/posts/cilium-ebpf-08/#32-kprobe와-kretprobe)

## 2. 같은 execve 를 여섯 타입으로

해보는 것: 고친 `hello` 를 실행하고 `/bin/true`, `/usr/bin/id` 를 실행한다. 붙은 모양을 `bpftool perf show` 와 `link show` 로 본다.

<!-- term: img/six.svg | hello 출력 · perf show · link show | fentry_execv|tracing|raw_tracepoint -->
<img src="img/six.svg" alt="hello 출력 · perf show · link show" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ sudo ./hello
ready
3503   0      bash             /bin/true        tp_execve
3503   0      bash             /bin/true        sys_execve
3503   0      bash             /bin/true        do_execve
3503   0      bash             /bin/true        fentry_execv/bin/true
3503   0      true             /bin/true        tp_btf_exec
3503   0      true             /bin/true        raw_tp_exec
3505   0      bash             /usr/bin/id      tp_execve
3505   0      bash             /usr/bin/id      sys_execve
3505   0      bash             /usr/bin/id      do_execve
3505   0      bash             /usr/bin/id      fentry_execv/usr/bin/id

$ sudo bpftool perf show
…  # 러너 에이전트의 프로그램 3개 생략
pid <hello> fd 13: prog_id 92  kprobe  func __x64_sys_execve  offset 0
pid <hello> fd 15: prog_id 94  kprobe  func security_bprm_check  offset 0
pid <hello> fd 18: prog_id 96  tracepoint  sys_enter_execve
pid <hello> fd 20: prog_id 97  raw_tracepoint  sched_process_exec
pid <hello> fd 21: prog_id 98  raw_tracepoint  sched_process_exec

$ sudo bpftool link show
…
4: perf_event  prog 92  
5: perf_event  prog 94  
6: tracing  prog 95  
7: perf_event  prog 96  
8: raw_tracepoint  prog 97  
9: raw_tracepoint  prog 98  
```

</details>

알게 된 것:

- kprobe · tracepoint 는 perf 이벤트로 붙어 `perf show` 에 나온다. fentry 와 `tp_btf` 는 `BPF_LINK_CREATE` 로 붙어 `link show` 에만 `tracing` 으로 나온다. raw tracepoint 는 perf 이벤트가 아니지만 `perf show` 에도 보인다.
- 시스템 콜 kprobe 는 아직 `bash` 일 때, `tp_btf` · `raw_tp`(`sched_process_exec`)는 실행이 끝나 `true` · `id` 가 된 뒤에 걸린다.
- `fentry_execv/bin/true` 처럼 붙어 나오는 것은 책 코드의 버그다. `"fentry_execve"`(13글자)를 `message[12]` 에 넣어 끝의 NUL 이 잘리고, `printf` 가 뒤의 `path` 까지 이어 읽는다.

→ 글: [08편 3.1 perf 이벤트](https://kukie.tech/posts/cilium-ebpf-08/#31-perf-이벤트)

## 3. 연습 1~5

### 연습 1 — strace 로 BPF_PROG_LOAD 보기

해보는 것: `strace -f -e trace=bpf` 로 `hello` 를 실행하고 `BPF_PROG_LOAD` 의 `prog_type` 을 프로그램마다 본다.

<!-- term: img/ex1.svg | strace -e trace=bpf ./hello | TRACING|TRACE_FENTRY|TRACE_RAW_TP -->
<img src="img/ex1.svg" alt="strace -e trace=bpf ./hello" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ sudo strace -f -e trace=bpf -o strace.txt ./hello
$ grep BPF_PROG_LOAD strace.txt   # prog_type · prog_name · expected_attach_type → fd
prog_type=BPF_PROG_TYPE_KPROBE prog_name="kprobe_sys_exec"
    expected_attach_type=BPF_CGROUP_INET_INGRESS -> 7
prog_type=BPF_PROG_TYPE_KPROBE prog_name="kprobe_do_execv"
    expected_attach_type=BPF_CGROUP_INET_INGRESS -> 8
prog_type=BPF_PROG_TYPE_TRACING prog_name="fentry_execve" expected_attach_type=BPF_TRACE_FENTRY -> 9
prog_type=BPF_PROG_TYPE_TRACEPOINT prog_name="tp_sys_enter_ex"
    expected_attach_type=BPF_CGROUP_INET_INGRESS -> 10
prog_type=BPF_PROG_TYPE_TRACING prog_name="tp_btf_exec" expected_attach_type=BPF_TRACE_RAW_TP -> 11
prog_type=BPF_PROG_TYPE_RAW_TRACEPOINT prog_name="raw_tp_exec"
    expected_attach_type=BPF_CGROUP_INET_INGRESS -> 12

$ grep -E 'LINK_CREATE|RAW_TRACEPOINT_OPEN' strace.txt
BPF_LINK_CREATE, {link_create={prog_fd=7, target_fd=13, attach_type=BPF_PERF_EVENT
BPF_LINK_CREATE, {link_create={prog_fd=8, target_fd=15, attach_type=BPF_PERF_EVENT
BPF_LINK_CREATE, {link_create={prog_fd=9, target_fd=0, attach_type=BPF_TRACE_FENTRY}
BPF_LINK_CREATE, {link_create={prog_fd=10, target_fd=18, attach_type=BPF_PERF_EVENT
BPF_LINK_CREATE, {link_create={prog_fd=11, target_fd=0, attach_type=BPF_TRACE_RAW_TP}
BPF_RAW_TRACEPOINT_OPEN, {raw_tracepoint={name="sched_process_exec", prog_fd=12}
```

</details>

알게 된 것:

- fentry 와 `tp_btf` 는 둘 다 `BPF_PROG_TYPE_TRACING` 이고 `expected_attach_type` 만 `BPF_TRACE_FENTRY` · `BPF_TRACE_RAW_TP` 로 다르다.
- 부착 타입이 필요 없는 타입은 0 번 값인 `BPF_CGROUP_INET_INGRESS` 가 그대로 찍힌다. 의미 없는 기본값이다.
- `prog_name` 은 15글자에서 잘린다(`kprobe_sys_exec`).
- raw tracepoint 만 `BPF_RAW_TRACEPOINT_OPEN` 으로 붙고, 나머지는 `BPF_LINK_CREATE` 로 붙는다. kprobe · tracepoint 의 `target_fd` 는 perf 이벤트 fd 다.

→ 글: [08편 2.4 로드할 때 정해지는 타입](https://kukie.tech/posts/cilium-ebpf-08/#24-로드할-때-정해지는-타입)

### 연습 2 — 하나만 로드하기

해보는 것: `hello.c` 에서 고른 프로그램 외에는 `bpf_program__set_autoload(prog, false)` 로 끄고 skeleton 으로 로드 · 부착한다.

<!-- term: img/ex2.svg | ./hello tp_sys_enter_execve | tp_sys_enter_execve -->
<img src="img/ex2.svg" alt="./hello tp_sys_enter_execve" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ sudo ./hello tp_sys_enter_execve &
$ sudo bpftool prog show | awk '{print $2, $4}' | grep exec
tracepoint tp_sys_enter_execve
```

</details>

알게 된 것:

- `hello.bpf.c` 를 고치지 않고 사용자 쪽에서 로드할 프로그램을 고를 수 있다. `hello_bpf__attach()` 는 autoload 가 꺼진 프로그램을 건너뛴다.

### 연습 3 — 다른 커널 함수에 kprobe · fentry

해보는 것: 파일 삭제 함수에 kprobe · kretprobe · fentry · fexit 를 붙이고, 있는 파일과 없는 파일을 지운다. libbpf-bootstrap 의 `do_unlinkat` 도 시험한다.

<!-- term: img/ex3.svg | filename_unlinkat · 있는 파일과 없는 파일 지우기 | ret=-2|failed -->
<img src="img/ex3.svg" alt="filename_unlinkat · 있는 파일과 없는 파일 지우기" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ sudo bpftool prog loadall unlink.bpf.o /sys/fs/bpf/ul autoattach
$ touch /tmp/kukie-a; rm /tmp/kukie-a; rm /tmp/kukie-none
$ sudo cat /sys/kernel/tracing/trace
rm-3639  kprobe: pid=3639 name=/tmp/kukie-a
rm-3639  fentry: pid=3639 name=/tmp/kukie-a
rm-3639  fexit: pid=3639 name=/tmp/kukie-a ret=0
rm-3639  kretprobe: pid=3639 ret=0
rm-3640  kprobe: pid=3640 name=/tmp/kukie-none
rm-3640  fentry: pid=3640 name=/tmp/kukie-none
rm-3640  fexit: pid=3640 name=/tmp/kukie-none ret=-2
rm-3640  kretprobe: pid=3640 ret=-2

$ clang … -DFN=do_unlinkat … && bpftool prog loadall unlink_old.bpf.o … autoattach
libbpf: prog 'fe_unlink': failed to prepare load attributes: -3
libbpf: prog 'fe_unlink': failed to load: -3
libbpf: failed to load object 'unlink_old.bpf.o'
Error: failed to load object file
```

</details>

알게 된 것:

- 7.0 에서 `do_unlinkat` 은 `filename_unlinkat` 으로 이름이 바뀌었다.
- fexit 는 이름과 리턴값을 한 줄에, kretprobe 는 리턴값만 찍는다.
- 처음에 리턴값을 `long` 으로 받았더니 -2 가 `4294967294` 로 찍혔다. 함수가 `int` 를 돌려줘서 위쪽 32비트가 0 이기 때문이다. 원형의 타입대로 `int` 로 받아야 한다.

→ 글: [08편 3.3 fentry와 fexit](https://kukie.tech/posts/cilium-ebpf-08/#33-fentry와-fexit)

### 연습 4 — 다른 tracepoint 를 세 타입으로

해보는 것: `sched_process_exec` 를 `tp/` · `tp_btf/` · `raw_tp/` 로 받는다. 책의 `tp_btf` 예제에서 주석 처리된 `ctx->pid` 도 살려 본다.

<!-- term: img/ex4.svg | sched_process_exec · tp · tp_btf · raw_tp | invalid bpf_context access|'pid' -->
<img src="img/ex4.svg" alt="sched_process_exec · tp · tp_btf · raw_tp" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ cat /sys/kernel/tracing/events/sched/sched_process_exec/format
…
field:unsigned short common_type; offset:0; size:2; signed:0;
field:unsigned char common_flags; offset:2; size:1; signed:0;
field:unsigned char common_preempt_count; offset:3; size:1; signed:0;
field:int common_pid; offset:4; size:4; signed:1;
field:__data_loc char[] filename; offset:8; size:4; signed:0;
field:pid_t pid; offset:12; size:4; signed:1;
field:pid_t old_pid; offset:16; size:4; signed:1;

$ /usr/bin/id; sudo cat /sys/kernel/tracing/trace
id-3673  tp: pid=3673 old_pid=3673 file=/usr/bin/id
id-3673  tp_btf: pid=3673 old_pid=3673 file=/usr/bin/id
id-3673  raw_tp: pid=3673 old_pid=3673 file=/usr/bin/id

$ # 책: SEC("tp_btf/…") + struct trace_event_raw_sched_process_exec *ctx 에서 ctx->pid
$ sudo bpftool -d prog loadall tpbtf_book.bpf.o /sys/fs/bpf/tpb
…
; data.uid = ctx->pid; @ hello.bpf.c:130
invalid bpf_context access off=12 size=4
load rc=255

$ bpftool btf dump file /sys/kernel/btf/vmlinux | grep -A4 "STRUCT
    'trace_event_raw_sched_process_exec'"
[162027] STRUCT 'trace_event_raw_sched_process_exec' size=20 vlen=5
	'ent' type_id=160042 bits_offset=0
	'__data_loc_filename' type_id=164068 bits_offset=64
	'pid' type_id=143151 bits_offset=96
	'old_pid' type_id=143151 bits_offset=128
```

</details>

알게 된 것:

- 세 타입 모두 같은 실행의 pid · 파일 이름을 본다. `tp/` 는 format 대로 정리한 기록(`__data_loc` 로 파일 이름 위치), `raw_tp/` 는 `u64` 인자, `tp_btf/` 는 BTF 타입이 붙은 인자다.
- 책의 `tp_btf` 에 `trace_event_raw_*` 구조체를 쓰면 `pid`(12바이트 위치)가 8바이트 인자 칸 경계와 맞지 않아 거부된다. 책의 주석은 정렬 문제라고 했지만, 원인은 `tp/` 용 구조체를 쓴 것이다.

→ 글: [08편 3.4 tracepoint](https://kukie.tech/posts/cilium-ebpf-08/#34-tracepoint)

### 연습 5 — 한 인터페이스에 XDP 두 개

해보는 것: veth0 에 XDP 를 하나 붙이고 하나를 더 붙인다. `overwrite` 로 교체도 해 본다.

<!-- term: img/ex5.svg | veth0 에 XDP 두 개 | already attached|busy|replaced -->
<img src="img/ex5.svg" alt="veth0 에 XDP 두 개" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ bpftool prog loadall xdp.bpf.o /sys/fs/bpf/xdp && ls /sys/fs/bpf/xdp
xdp_one
xdp_two
$ bpftool net attach xdp pinned /sys/fs/bpf/xdp/xdp_one dev veth0 && echo attached one
attached one
$ bpftool net attach xdp pinned /sys/fs/bpf/xdp/xdp_two dev veth0
libbpf: Kernel error message: XDP program already attached
Error: interface xdp attach failed: Device or resource busy
$ bpftool net show dev veth0
xdp:
veth0(5) driver id 242
$ ip link show dev veth0 | grep -oE 'xdp[a-z]*|prog/xdp id [0-9]+'
xdp
prog/xdp id 242
xdp
$ bpftool net attach xdp pinned /sys/fs/bpf/xdp/xdp_two dev veth0 overwrite && echo replaced
replaced
$ ip -d link show dev veth0 | grep -oE 'prog/xdp id [0-9]+ name [a-z_]+' | head -1
prog/xdp id 243 name xdp_two
$ ip link set dev veth0 xdp off && ip link show dev veth0 | grep -c 'prog/xdp'
0
```

</details>

알게 된 것:

- 두 번째는 `XDP program already attached` 로 거부된다. 교체하려면 `overwrite` 를 붙인다.
- veth 는 드라이버가 XDP 를 지원해서 `bpftool net show` 에 `driver`, `ip link` 에 `xdp` 로 나온다(`xdpgeneric` 이 아니다).

→ 글: [08편 4.2 XDP와 TC](https://kukie.tech/posts/cilium-ebpf-08/#42-xdp와-tc)

## 4. 부착 타입이 컨텍스트를 바꾼다

해보는 것: `sk->src_port` 를 읽는 같은 코드를 `cgroup/sock_create` 와 `cgroup/post_bind4` 로 컴파일해 로드한다.

<!-- term: img/atype.svg | 같은 코드 · 부착 타입만 다르게 | invalid bpf_context access|load rc=0 -->
<img src="img/atype.svg" alt="같은 코드 · 부착 타입만 다르게" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ sudo bpftool -d prog load sock_create.bpf.o /sys/fs/bpf/sc   # cgroup/sock_create
…
invalid bpf_context access off=44 size=4
load rc=255

$ sudo bpftool prog load sock_bind.bpf.o /sys/fs/bpf/sb      # cgroup/post_bind4
load rc=0
256: cgroup_sock  name sock_port  tag 98f3d3613ee0eb2d  gpl
```

</details>

알게 된 것:

- 둘 다 `BPF_PROG_TYPE_CGROUP_SOCK` 이지만, 소켓을 만드는 순간에는 포트가 없으므로 `src_port`(`struct bpf_sock` 의 44바이트 위치) 읽기를 검증기가 막는다.

→ 글: [08편 5 Attach Type](https://kukie.tech/posts/cilium-ebpf-08/#5-attach-type--같은-타입-안의-갈래)

## 5. 함께 기록한 것

### 타입별 헬퍼 수

```text
$ sudo bpftool feature probe kernel   # 타입마다 '- bpf_' 줄 수
kprobe 80
tracing 0
tracepoint 79
xdp 102
sched_cls 137
cgroup_skb 101
lsm 0
socket_filter 86
```

`tracing` · `lsm` 은 bpftool 이 `Could not determine which helpers are available` 로 표시해 0 이다.

### sys_enter_execve tracepoint 의 실행 횟수

```text
$ sudo sysctl -w kernel.bpf_stats_enabled=1
$ sudo bpftool prog show name kprobe_sys_execve
92: kprobe  name kprobe_sys_execve  tag 3ef11e0c9439e60e  gpl run_time_ns 101497 run_cnt 28
$ sudo bpftool prog show name tp_sys_enter_execve
96: tracepoint  name tp_sys_enter_execve  tag ed46f97786809c9a  gpl run_time_ns 76305 run_cnt 9
```

같은 실행 동안 `tp/syscalls/sys_enter_execve` 프로그램이 kprobe 보다 적게 불렸다. 불린 경우에는 파일 이름 읽기와 perf 출력이 모두 성공했고(`read=14 output=0`), `recursion_misses` 는 없었다. tracefs 로 같은 이벤트를 켜면 실행마다 기록된다. 7.0 의 `kernel/trace/trace_syscalls.c` 는 시스템 콜 이벤트에 유저 문자열을 함께 기록하고, `perf_syscall_enter()` 에서 그 단계가 eBPF 호출보다 앞에 있다. 원인이 이 단계인지는 확인하지 못했다.

## 실행마다 달라지는 값

- 프로그램 id, fd, PID, 커널 주소는 실행마다 다르다. 러너 커널도 실행마다 aws · azure 로 바뀐다.
- 러너 에이전트가 미리 붙여 둔 프로그램(`sd_*`, `enter_mmap`, `kprobe_ip_send_skb` 등)은 출력에서 뺐다.
