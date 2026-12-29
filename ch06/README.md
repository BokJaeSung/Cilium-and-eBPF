# ch06 — 검증기를 일부러 실패시키기

검증기 규칙을 하나씩 어긴 프로그램을 로드해 보고, 검증기가 남기는 로그로 이유를 확인한다. 실험 프로그램은 [`verifier.bpf.c`](verifier.bpf.c) 하나이고, `-D` 매크로 하나가 규칙 하나를 어긴다. 책의 연습 1~4 도 같은 파일로 한다.

- 글: [Cilium & eBPF.07 What the Verifier Checks](https://kukie.tech/posts/cilium-ebpf-07/)
- 워크플로: [`.github/workflows/ch06.yml`](../.github/workflows/ch06.yml)
- 실행 기록: [Actions run 49786241764](https://github.com/BokJaeSung/Cilium-and-eBPF/actions/runs/49786241764) — 커널 `7.0.0-1018-aws`
  - Summary 에 판정 표와 대표 출력, 아티팩트 `ch06-*` 에 실험마다 컴파일 · 로드 출력 원본(`v_<이름>.txt`)이 있다 (90일 보관)
- 판정 스크립트: [`summarize.py`](summarize.py) — 17개 항목 전부 통과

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
| `verifier.bpf.c` | 통과하는 기본 프로그램 셋(`hello` kprobe · `xdp_hello` · `tp_hello` tracepoint)과, 규칙을 하나씩 어기는 `-D` 매크로 |
| `lab.sh` | 실험마다 컴파일하고 `bpftool prog load` 로 올려 본 뒤 `out/v_<이름>.txt` 와 묶음별 `out/<묶음>.txt` 에 남긴다 |
| `summarize.py` | 통과해야 할 실험은 `load rc=0`, 거부돼야 할 실험은 `rc≠0` 인지 판정한다 |

| 매크로 | 어기는 규칙 | 결과 |
|---|---|---|
| (없음) | — | 통과 |
| `KP_XDP_HELPER` | kprobe 에서 XDP 전용 헬퍼 호출 | 거부 |
| `HELLO_SEC="xdp"` `XDP_PID` `XDP_UID` `XDP_COMM` `XDP_TASK` `XDP_PRU` `XDP_SIGNAL` | XDP 에서 추적용 헬퍼 호출 | 통과 (커널 7.0 · root) |
| `BAD_MAP_ARG` | 맵 자리에 스택 주소 | 거부 |
| `LICENSE_STR="Proprietary"` | GPL 아닌 라이선스로 GPL 헬퍼 | 거부 |
| `PKT_END_MOVE` | `data_end++` | 거부 |
| `PKT_READ PKT_NO_CHECK` / `PKT_READ` | 범위 확인 없이 / 확인하고 패킷 읽기 | 거부 / 통과 |
| `ARRAY_OFF_BY_ONE` / `STACK_OFF_BY_ONE` | 전역 / 지역 배열에 `<=` | 거부 |
| `NO_NULL_CHECK` | 맵 조회 결과를 확인 없이 읽기 | 거부 |
| `CTX_COMMON` | tracepoint 공통 필드 읽기 | 거부 |
| `LOOP_OK` / `LOOP_UNROLL` / `LOOP_BAD` / `LOOP_HELPER` | 상한 10 / 펼친 / 상한 없는 루프 / `bpf_loop` | 통과 / 통과 / 거부 / 통과 |
| `NO_RETURN NO_PRINTK` / `NO_RETURN` | 반환값 없음 / 헬퍼 뒤 반환값 없음 | 거부 / 통과 |
| `UNREACHABLE` | 닿지 않는 명령 | 거부 |

## 실행 방법

```bash
sudo ./lab.sh      # clang, llvm, libbpf-dev, bpftool 이 필요하다
```

한 가지만 해 보려면:

```bash
bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h
clang -target bpf -D __TARGET_ARCH_x86 -O2 -g -DARRAY_OFF_BY_ONE -c verifier.bpf.c -o v.o
sudo bpftool prog load v.o /sys/fs/bpf/v      # 실패하면 검증기 로그가 같이 나온다
sudo bpftool -d prog load v.o /sys/fs/bpf/v   # 통과해도 로그를 보려면 -d
```

## 1. 통과하는 프로그램의 로그

`bpftool -d` 로 올리면 통과한 프로그램의 검증기 로그도 볼 수 있다. `;` 뒤가 그 명령을 지난 뒤의 레지스터 기록이다.

<!-- term: img/base.svg | 통과한 hello() 의 검증기 로그 · 앞부분 | processed \d+ insns -->
<img src="img/base.svg" alt="통과한 hello() 의 검증기 로그 · 앞부분" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ sudo bpftool -d prog load v_base.o /sys/fs/bpf/v_base
…
0: R1=ctx() R10=fp0
; int hello(void *ctx) @ verifier.bpf.c:43
0: (bf) r6 = r1                       ; R1=ctx() R6=ctx()
; data.counter = c; @ verifier.bpf.c:49
1: (18) r7 = 0xffffd37301f86000       ; R7=map_value(map=v_base.bss,ks=4,vs=4)
3: (61) r1 = *(u32 *)(r7 +0)          ; R1=scalar(smin=0,smax=umax=0xffffffff,var_off=(0x0; 0xffffffff)…
; c++; @ verifier.bpf.c:50
4: (bf) r2 = r1                       ; R1=scalar(id=1,smin=0,smax=umax=0xffffffff,var_off=(0x0; 0xffff…
5: (07) r2 += 1                       ; R2=scalar(id=1+1,smin=umin=1,smax=umax=0x100000000,var_off=(0x0…
6: (63) *(u32 *)(r7 +0) = r2          ; R2=scalar(id=1+1,smin=umin=1,smax=umax=0x100000000,var_off=(0x0…
…
processed 85 insns (limit 1000000) max_states_per_insn 1 total_states 6 peak_states 6 mark_read 0
processed 6 insns (limit 1000000) max_states_per_insn 0 total_states 0 peak_states 0 mark_read 0
processed 6 insns (limit 1000000) max_states_per_insn 0 total_states 0 peak_states 0 mark_read 0
```

</details>

알게 된 것:

- 시작할 때 값이 있는 레지스터는 R1(`ctx()`)과 R10(`fp0`)뿐이다.
- 맵에서 읽은 전역 변수 `c` 는 범위 전체(`0 ~ 0xffffffff`)인 `scalar`, `c++` 는 1만큼 밀린 범위가 된다.
- `hello()` 는 8바이트 명령 76개 분량인데 걸음은 85번이다. 갈래마다 같은 명령을 다시 걷기 때문이다. 로드한 프로그램마다 `processed` 줄이 하나씩 나온다.

→ 글: [07편 2.1 레지스터 기록](https://kukie.tech/posts/cilium-ebpf-07/#21-레지스터-기록), [2.2 분기와 처리한 명령어 수](https://kukie.tech/posts/cilium-ebpf-07/#22-분기와-처리한-명령어-수)

## 2. 흐름 그래프

<!-- term: img/visual.svg | bpftool prog dump xlated … visual | fn_0_bb_\d+|^10$ -->
<img src="img/visual.svg" alt="bpftool prog dump xlated … visual" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ sudo bpftool prog dump xlated pinned /sys/fs/bpf/v_base visual > hello.dot
$ head -8 hello.dot
digraph "DOT graph for eBPF program" {
subgraph "cluster_0" {
        style="dashed";
        color="black";
        label="func_0 ()";
        fn_0_bb_0 [shape=Mdiamond,style=filled,label="ENTRY"];

        fn_0_bb_2 [shape=record,style=filled,label="{\
…
$ grep -cE '^\s+fn_0_bb_[0-9]+ \[' hello.dot
10
```

</details>

알게 된 것:

- ENTRY · EXIT 를 빼면 블록 8개, 갈림길 4곳이다. 소스의 if 는 셋인데, 첫 갈림길은 커널이 해시 맵 조회(`__htab_map_lookup_elem`)를 명령으로 펼치며 넣은 NULL 확인이다.
- 그래서 xlated 의 명령 번호는 검증기 로그 번호보다 조금씩 밀려 있다.

→ 글: [07편 2.4 CFG](https://kukie.tech/posts/cilium-ebpf-07/#24-cfg)

## 3. 헬퍼 호출

### 3.1 프로그램 종류

<!-- term: img/helper.svg | kprobe 에서 bpf_xdp_adjust_head() | cannot use helper -->
<img src="img/helper.svg" alt="kprobe 에서 bpf_xdp_adjust_head()" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ sudo bpftool prog load v_kp_xdp.o /sys/fs/bpf/v_kp_xdp
…
22: (bf) r1 = r6                      ; R1=ctx() R6=ctx()
23: (b7) r2 = 0                       ; R2=0
24: (85) call bpf_xdp_adjust_head#44
program of this type cannot use helper bpf_xdp_adjust_head#44
processed 24 insns (limit 1000000) max_states_per_insn 0 total_states 1 peak_states 1 mark_read 0
```

</details>

<!-- term: img/helper_xdp.svg | XDP 에서 추적용 헬퍼 | load rc=0 -->
<img src="img/helper_xdp.svg" alt="XDP 에서 추적용 헬퍼" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ grep -H 'load rc' out/v_xdp_*.txt
out/v_xdp_comm.txt:load rc=0
out/v_xdp_pid.txt:load rc=0
out/v_xdp_pru.txt:load rc=0
out/v_xdp_sec.txt:load rc=0
out/v_xdp_signal.txt:load rc=0
out/v_xdp_task.txt:load rc=0
out/v_xdp_uid.txt:load rc=0
```

</details>

알게 된 것:

- 책의 실험(kprobe 프로그램의 섹션을 `xdp` 로 바꾸면 `bpf_get_current_pid_tgid` 가 거부)은 커널 7.0 에서 재현되지 않는다. `bpf_get_current_pid_tgid()` 는 6.10 부터 모든 종류에서 쓸 수 있고, 현재 프로세스 · 메모리 헬퍼 상당수는 `CAP_PERFMON` 이 있으면 모든 종류에 열려 있다.
- 반대 방향인 XDP 전용 헬퍼는 여전히 kprobe 에서 거부한다. 메시지도 `unknown func` 이 아니라 `program of this type cannot use helper` 다.

→ 글: [07편 3.1 프로그램 종류](https://kukie.tech/posts/cilium-ebpf-07/#31-프로그램-종류)

### 3.2 인자 종류 · 3.3 라이선스

<!-- term: img/arg.svg | 맵 자리에 &data | expected=map_ptr|fp-40 -->
<img src="img/arg.svg" alt="맵 자리에 &data" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ sudo bpftool prog load v_bad_map_arg.o /sys/fs/bpf/v_bad_map_arg
…
23: (07) r1 += -40                    ; R1=fp-40
24: (bf) r2 = r10                     ; R2=fp0 R10=fp0
25: (07) r2 += -44                    ; R2=fp-44
; p = bpf_map_lookup_elem(&data, &uid);       // 맵 자리에 스택 주소 @ verifier.bpf.c:61
26: (85) call bpf_map_lookup_elem#1
R1 type=fp expected=map_ptr
processed 26 insns (limit 1000000) max_states_per_insn 0 total_states 1 peak_states 1 mark_read 0
```

</details>

<!-- term: img/license.svg | license = Proprietary | GPL-restricted -->
<img src="img/license.svg" alt="license = Proprietary" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ sudo bpftool prog load v_license.o /sys/fs/bpf/v_license
…
;  @ verifier.bpf.c:0
33: (b7) r2 = 12                      ; R2=12
34: (85) call bpf_probe_read_kernel#113
cannot call GPL-restricted function from non-GPL compatible program
processed 32 insns (limit 1000000) max_states_per_insn 0 total_states 2 peak_states 2 mark_read 0
```

</details>

알게 된 것:

- C 컴파일러는 `&data` 와 `&my_config` 를 둘 다 주소로 보고 통과시킨다. 검증기는 스택 주소(`fp`)와 맵(`map_ptr`)을 구분한다.
- `bpf_probe_read_kernel` 은 GPL 전용 헬퍼라, `license` 섹션이 GPL 호환이 아니면 그 `call` 에서 거부한다.

→ 글: [07편 3.2 인자 종류](https://kukie.tech/posts/cilium-ebpf-07/#32-인자-종류), [3.3 라이선스](https://kukie.tech/posts/cilium-ebpf-07/#33-라이선스)

## 4. 메모리 접근

### 4.1 패킷 범위

<!-- term: img/pkt.svg | 확인 없이 읽기 · 확인한 뒤 읽기 · data_end++ | outside of the packet|invalid access to packet|r=14|prohibited -->
<img src="img/pkt.svg" alt="확인 없이 읽기 · 확인한 뒤 읽기 · data_end++" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ sudo bpftool prog load v_pkt_nocheck.o /sys/fs/bpf/v_pkt_nocheck
…
1: (61) r6 = *(u32 *)(r1 +4)          ; R1=ctx() R6=pkt_end()
; bpf_printk("proto %x", bpf_ntohs(eth->h_proto)); @ verifier.bpf.c:122
2: (69) r3 = *(u16 *)(r2 +12)
invalid access to packet, off=12 size=2, R2(id=0,off=12,r=0)
R2 offset is outside of the packet
processed 3 insns (limit 1000000) max_states_per_insn 0 total_states 0 peak_states 0 mark_read 0

$ sudo bpftool -d prog load v_pkt_ok.o /sys/fs/bpf/v_pkt_ok
…
; if ((void *)(eth + 1) > data_end)           // 14바이트가 끝을 넘으면 읽지 않음 @ verifier.bpf.c:119
2: (bf) r2 = r1                       ; R1=pkt(r=0) R2=pkt(r=0)
3: (07) r2 += 14                      ; R2=pkt(off=14,r=0)
4: (2d) if r2 > r6 goto pc+11         ; R2=pkt(off=14,r=14) R6=pkt_end()
; bpf_printk("proto %x", bpf_ntohs(eth->h_proto)); @ verifier.bpf.c:122
5: (69) r3 = *(u16 *)(r1 +12)         ; R1=pkt(r=14) R3=scalar(smin=smin32=0,smax=umax=smax32=umax32=0x…

$ sudo bpftool prog load v_pkt_end.o /sys/fs/bpf/v_pkt_end
…
; data_end++;                                 // 끝 표시 옮기기 @ verifier.bpf.c:113
1: (07) r3 += 1
R3 pointer arithmetic on pkt_end prohibited
processed 2 insns (limit 1000000) max_states_per_insn 0 total_states 0 peak_states 0 mark_read 0
```

</details>

알게 된 것:

- `pkt` 의 `r` 은 `data_end` 와 비교해 확인한 바이트 수다. 처음 0 이고, `if (eth + 1 > data_end)` 의 거짓 갈래에서 14 가 된다.
- `data_end`(`pkt_end`)에는 계산을 못 한다. `data` 에 14 를 더하는 것은 된다.

→ 글: [07편 4.1 패킷 범위](https://kukie.tech/posts/cilium-ebpf-07/#41-패킷-범위)

### 4.2 배열 범위

<!-- term: img/array.svg | 전역 배열 · c <= sizeof(message) | invalid access to map value|max value is outside|umax32=12 -->
<img src="img/array.svg" alt="전역 배열 · c <= sizeof(message)" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ sudo bpftool prog load v_array.o /sys/fs/bpf/v_array
…
; if (c <= sizeof(message)) {                 // < 대신 <= @ verifier.bpf.c:77
35: (61) r1 = *(u32 *)(r7 +0)         ; R1=scalar(smin=0,smax=umax=0xffffffff,var_off=(0x0; 0xffffffff)…
36: (25) if r1 > 0xc goto pc+24       ; R1=scalar(smin=smin32=0,smax=umax=smax32=umax32=12,var_off=(0x0…
; char a = message[c]; @ verifier.bpf.c:81
37: (18) r2 = 0xffffd3730cb06000      ; R2=map_value(map=v_array.data,ks=4,vs=12)
39: (0f) r2 += r1                     ; R1=scalar(smin=smin32=0,smax=umax=smax32=umax32=12,var_off=(0x0…
40: (71) r3 = *(u8 *)(r2 +0)
invalid access to map value, value_size=12 off=12 size=1
R2 max value is outside of the allowed memory range
processed 37 insns (limit 1000000) max_states_per_insn 0 total_states 2 peak_states 2 mark_read 0
```

</details>

알게 된 것:

- `if r1 > 0xc` 를 지난 갈래의 `R1` 최댓값이 12 라서, 12바이트 맵 값의 12번 바이트를 읽을 수 있다고 보고 거부한다.
- 책의 출력은 `value_size=16` 인데, 여기서는 `message` 만 `.data` 에 있고 `c` 는 `.bss` 로 가서 `value_size=12` 다.

→ 글: [07편 4.2 배열 범위](https://kukie.tech/posts/cilium-ebpf-07/#42-배열-범위)

### 4.3 NULL 확인

<!-- term: img/null.svg | NULL 확인 없이 p->message[0] | invalid mem access|map_value_or_null -->
<img src="img/null.svg" alt="NULL 확인 없이 p->message[0]" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ sudo bpftool prog load v_null.o /sys/fs/bpf/v_null
…
24: (18) r1 = 0xffff8c2c76d65c00      ; R1=map_ptr(map=my_config,ks=4,vs=12)
26: (85) call bpf_map_lookup_elem#1   ; R0=map_value_or_null(id=3,map=my_config,ks=4,vs=12)
27: (bf) r7 = r0                      ; R0=map_value_or_null(id=3,map=my_config,ks=4,vs=12) R7=map_valu…
; char z = p->message[0];                     // NULL 확인 없이 읽기 @ verifier.bpf.c:67
28: (71) r3 = *(u8 *)(r7 +0)
R7 invalid mem access 'map_value_or_null'
processed 27 insns (limit 1000000) max_states_per_insn 0 total_states 1 peak_states 1 mark_read 0
```

</details>

알게 된 것:

- 맵 조회의 반환값은 `map_value_or_null` 이다. `if (p != 0)` 를 지난 갈래에서만 `map_value` 가 되어 읽을 수 있다.

→ 글: [07편 4.3 NULL 확인](https://kukie.tech/posts/cilium-ebpf-07/#43-null-확인)

## 5. 종료

### 5.1 반환값

<!-- term: img/ret.svg | return 없는 xdp_hello() | !read_ok|r0 = 0x0 -->
<img src="img/ret.svg" alt="return 없는 xdp_hello()" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ llvm-objdump -d v_noret.o
0000000000000000 <xdp_hello>:
       0:       exit

$ sudo bpftool prog load v_noret.o /sys/fs/bpf/v_noret
…
; } @ verifier.bpf.c:177
0: (95) exit
R0 !read_ok
processed 1 insns (limit 1000000) max_states_per_insn 0 total_states 0 peak_states 0 mark_read 0

$ llvm-objdump -d v_noret_printk.o     # bpf_printk 는 남기고 return 만 지움
       3:       r2 = 0xd
       4:       call 0x6
       5:       r0 = 0x0
       6:       exit
```

</details>

알게 된 것:

- 반환 없이 끝나는 함수는 `exit` 하나로 컴파일되고, 검증기는 아직 쓰지 않은 R0 을 읽을 수 없다고 거부한다.
- 책은 헬퍼를 부르면 R0 에 헬퍼 반환값이 남아 통과한다고 설명하는데, Clang 18 은 `r0 = 0` 을 직접 넣어 통과했다.

→ 글: [07편 5.3 반환값](https://kukie.tech/posts/cilium-ebpf-07/#53-반환값)

### 5.2 닿지 않는 명령

<!-- term: img/unreach.svg | goto +1 뒤의 명령 | unreachable insn -->
<img src="img/unreach.svg" alt="goto +1 뒤의 명령" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ sudo bpftool prog load v_unreach.o /sys/fs/bpf/v_unreach
…
unreachable insn 2
processed 0 insns (limit 1000000) max_states_per_insn 0 total_states 0 peak_states 0 mark_read 0
```

</details>

알게 된 것:

- 레지스터를 따라가기 전, 명령 흐름만 보는 단계에서 걸리므로 걸음 수가 0 이다.

→ 글: [07편 5.4 잘못된 명령과 도달할 수 없는 명령](https://kukie.tech/posts/cilium-ebpf-07/#54-잘못된-명령과-도달할-수-없는-명령)

## 6. 연습 1~4

### 연습 1 — 스택 배열에서 같은 실수

해보는 것: 4.2 의 `<=` 실수를 전역 배열 대신 지역 변수 `data.message` 에 한다(`STACK_OFF_BY_ONE`).

<!-- term: img/ex1.svg | 지역 배열 · c <= sizeof(data.message) | variable-offset read|umax32=12 -->
<img src="img/ex1.svg" alt="지역 배열 · c <= sizeof(data.message)" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ sudo bpftool prog load v_stack.o /sys/fs/bpf/v_stack
…
51: (bf) r2 = r10                     ; R2=fp0 R10=fp0
; char b = data.message[c]; @ verifier.bpf.c:90
52: (07) r2 += -40                    ; R2=fp-40
53: (0f) r2 += r1                     ; R1=scalar(smin=smin32=0,smax=umax=smax32=umax32=12,var_off=(0x0…
54: (71) r3 = *(u8 *)(r2 +28)
invalid variable-offset read from stack R2 var_off=(0x0; 0xf) off=-12 size=1
processed 49 insns (limit 1000000) max_states_per_insn 0 total_states 3 peak_states 3 mark_read 0
```

</details>

알게 된 것:

- 같은 원인인데 메시지가 다르다. 스택은 `fp-40 + c + 28` 로 읽으므로, `c` 가 12 면 `fp-12 + 12 = fp0` 이라 스택 밖이다.

→ 글: [07편 4.2 배열 범위](https://kukie.tech/posts/cilium-ebpf-07/#42-배열-범위)

### 연습 2 — 루프 변수를 담은 레지스터

해보는 것: `xdp_hello()` 에 상한 10 인 for 루프를 넣는다(`LOOP_OK`, 컴파일러가 펼치지 않게 `unroll(disable)`). 검증기 로그에서 루프 변수가 어느 레지스터인지 찾는다.

<!-- term: img/ex2.svg | for (int i = 0; i < 10; i++) | R7=\d+|processed 107 -->
<img src="img/ex2.svg" alt="for (int i = 0; i < 10; i++)" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ sudo bpftool -d prog load v_loop_ok.o /sys/fs/bpf/v_loop_ok
…
5: (bf) r3 = r7                       ; R3=0 R7=0
11: (15) if r1 == 0xa goto pc+1
12: (05) goto pc-11
5: (bf) r3 = r7                       ; R3=1 R7=1
11: (15) if r1 == 0xa goto pc+1
12: (05) goto pc-11
…
12: (05) goto pc-11
5: (bf) r3 = r7                       ; R3=9 R7=9
11: (15) if r1 == 0xa goto pc+1
…
processed 107 insns (limit 1000000) max_states_per_insn 1 total_states 4 peak_states 4 mark_read 0
```

</details>

알게 된 것:

- `bpf_printk` 의 세 번째 인자 R3 에 R7 을 넣으므로 R7 이 `i` 다. 같은 `5: r3 = r7` 이 R7=0 부터 9 까지 10번 나온다.
- 뒤로 가는 점프(`12: goto pc-11`)를 따라 루프를 한 바퀴씩 걸어서 걸음 수는 107 이다. `#pragma unroll` 로 펼치면 명령이 47개가 되고 뒤로 가는 점프가 없다.

→ 글: [07편 5.2 루프](https://kukie.tech/posts/cilium-ebpf-07/#52-루프)

### 연습 3 — 상한이 없는 루프

해보는 것: 상한을 전역 변수 `c` 로 바꾼다(`LOOP_BAD`). 같은 반복을 `bpf_loop(c, …)` 로도 써 본다(`LOOP_HELPER`).

<!-- term: img/ex3.svg | for (int i = 0; i < c; i++) | too large|processed 1000001|processed 20 -->
<img src="img/ex3.svg" alt="for (int i = 0; i < c; i++)" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ sudo bpftool prog load v_loop_bad.o /sys/fs/bpf/v_loop_bad
…
; for (int i = 0; i < c; i++)                 // 연습 3: 상한이 없는 루프 @ verifier.bpf.c:160
16: (67) r7 <<= 32                    ; R7=0x1458300000000
17: (0f) r7 += r9
BPF program is too large. Processed 1000001 insn
processed 1000001 insns (limit 1000000) max_states_per_insn 4 total_states 9808 peak_states 9808 mark_r…

$ sudo bpftool -d prog load v_loop_helper.o /sys/fs/bpf/v_loop_helper   # bpf_loop(c, …)
…
processed 20 insns (limit 1000000) max_states_per_insn 0 total_states 2 peak_states 3 mark_read 0
```

</details>

알게 된 것:

- `c` 는 맵에서 읽은 `scalar` 라 최댓값을 모르므로 검증기는 100만 걸음에서 멈춘다.
- `bpf_loop` 는 몸통 함수를 한 번만 검사하므로 같은 `c` 를 상한으로 써도 20걸음에 통과한다. 반복 횟수 제한은 헬퍼가 실행할 때 지킨다.

→ 글: [07편 5.2 루프](https://kukie.tech/posts/cilium-ebpf-07/#52-루프)

### 연습 4 — tracepoint 컨텍스트의 공통 필드

해보는 것: `sys_enter_execve` 컨텍스트를 공통 필드부터 직접 정의한 구조체로 받고, `common_pid` 를 읽는다(`CTX_COMMON`).

```c
struct my_tp_ctx {
	unsigned short common_type;          // 여기부터 common_pid 까지 공통 필드 8바이트
	unsigned char common_flags;
	unsigned char common_preempt_count;
	int common_pid;
	int __syscall_nr;                    // 여기부터 sys_enter_execve 필드
	const char *filename;
};
```

<!-- term: img/ex4.svg | tracepoint 공통 필드 common_pid | invalid bpf_context access -->
<img src="img/ex4.svg" alt="tracepoint 공통 필드 common_pid" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ sudo bpftool prog load v_ctx.o /sys/fs/bpf/v_ctx
…
0: (bf) r6 = r1                       ; R1=ctx() R6=ctx()
; bpf_printk("common_pid %d", ctx->common_pid);   // 공통 필드 @ verifier.bpf.c:193
1: (61) r3 = *(u32 *)(r6 +4)
invalid bpf_context access off=4 size=4
processed 2 insns (limit 1000000) max_states_per_insn 0 total_states 0 peak_states 0 mark_read 0
```

</details>

알게 된 것:

- tracepoint 는 앞 8바이트(공통 필드)를 읽을 수 없다. 같은 프로그램에서 16번 바이트의 `filename` 은 읽힌다(`r3 = *(u64 *)(r1 +16)`).
- 컨텍스트 검사는 if 가 필요 없다. 검증기가 오프셋(`off=4`)만 보고 프로그램 종류의 허용 범위와 비교한다.

→ 글: [07편 4.4 컨텍스트 필드](https://kukie.tech/posts/cilium-ebpf-07/#44-컨텍스트-필드)

## 실행마다 달라지는 값

- 커널 주소(`0xffff…`), 맵 id, PID 는 실행마다 다르다. 러너 커널도 실행마다 aws · azure 로 바뀐다.
- 거부 로그는 `-- END PROG LOAD LOG --` 직전의 몇 줄만 옮겼고, `mark_precise` 줄은 뺐다.
