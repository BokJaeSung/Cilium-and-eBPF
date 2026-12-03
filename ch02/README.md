# ch02 — Programs, Maps and Tail Calls

BCC 로 만든 작은 eBPF 프로그램 다섯 개를 실행하고, 조금씩 고쳐 보는 연습 다섯 개를 더한다.

- 글: [Cilium & eBPF.02 Programs, Maps and Tail Calls](https://kukie.tech/posts/cilium-ebpf-02/)
- 워크플로: [`.github/workflows/ch02.yml`](../.github/workflows/ch02.yml)
- 실행 기록: [Actions run 47157707595](https://github.com/BokJaeSung/Cilium-and-eBPF/actions/runs/47157707595) — Summary 에 판정 표와 대표 출력, 아티팩트 `ch02-*` 에 원본 출력이 있다 (90일 보관)
- 판정 스크립트: [`summarize.py`](summarize.py) — 14개 항목 전부 통과

아래 출력은 모두 이 실행에서 옮겼다. 길거나 줄이 많은 것은 필요한 부분만 남겼다. 글에 넣은 출력은 [이전 실행](https://github.com/BokJaeSung/Cilium-and-eBPF/actions/runs/44720001818)의 것이라 PID 와 시각이 다르다.

## 실행 환경

```
arch:   x86_64
kernel: 7.0.0-1020-azure
os:     Ubuntu 24.04.5 LTS
bcc:    0.29.1+ds-1ubuntu7
runner uid: 1001
tracefs: /sys/kernel/tracing / debugfs: (마운트 X)
```

x86-64 라서 글의 함수 이름(`__x64_sys_execve`)과 시스템 콜 번호(59, 222~226)가 그대로 맞는다. 러너에는 debugfs 가 없고 tracefs(`/sys/kernel/tracing`)만 있다.

## 파일

| 파일 | 내용 | 글 |
|---|---|---|
| `hello.py` | `execve` 마다 `Hello World!` 를 trace_pipe 에 쓴다 | 2.2~2.4 |
| `hello_map.py` | 사용자(UID)별로 `execve` 횟수를 센다 | 3.2 |
| `hello_ring.py` | 링 버퍼로 데이터를 보낸다 | 3.3 |
| `hello_perf.py` | perf 버퍼로 데이터를 보낸다 | 3.4 |
| `hello_tail.py` | 시스템 콜 번호에 따라 다른 프로그램으로 넘어간다 | 4.3 |
| `ex1_odd_even.py` ~ `ex5_per_syscall.py` | 연습 1~5 | — |
| `run.sh` | 실습 하나를 띄우고, 명령을 실행해 이벤트를 일으킨 뒤 끈다 | — |
| `tail_summary.sh` | 꼬리 호출 예제의 출력은 수십만 줄이라 요약만 남긴다 | — |

## 실행 방법

```bash
sudo apt-get install -y bpfcc-tools python3-bpfcc linux-headers-$(uname -r)
sudo ./run.sh hello.py 4        # <스크립트> <추가 대기 초>
```

`run.sh` 는 스크립트가 준비될 때까지 기다린 뒤, 아래 세 명령을 세 번 되풀이한다. 그래서 출력에도 같은 명령이 세 번씩 나온다. 결과는 `out/<스크립트>.txt` 에 남는다.

| 명령 | 일으키는 일 |
|---|---|
| `ls` | root(UID 0)가 프로그램 하나를 실행한다 |
| `sudo -u runner true` | runner(UID 1001)가 프로그램 하나를 실행한다 |
| `timeout 0.2 sleep 1` | 타이머를 만든다 |

## 1. hello.py — 첫 프로그램

해보는 것: 누군가 명령을 실행할 때마다(`execve`) `Hello World!` 를 한 줄 쓴다.

결과:

<!-- term: img/hello.svg | hello.py | Hello World!|__x64_sys_execve -->
<img src="img/hello.svg" alt="execve 마다 Hello World! 가 한 줄씩 나온 trace_pipe 출력" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
ready: b'__x64_sys_execve'
b'      <...>-2845    [002] ...31   227.596537: bpf_trace_printk: Hello World!'
b'      <...>-2846    [002] ...31   227.598306: bpf_trace_printk: Hello World!'
b'      <...>-2847    [002] ...31   227.599671: bpf_trace_printk: Hello World!'
b'      <...>-2848    [001] ...31   227.605866: bpf_trace_printk: Hello World!'
b'      <...>-2849    [002] ...31   227.607577: bpf_trace_printk: Hello World!'
b'      <...>-2850    [001] ...31   227.608900: bpf_trace_printk: Hello World!'
b'      <...>-2850    [001] ...31   227.608918: bpf_trace_printk: Hello World!'
b'      <...>-2850    [001] ...31   227.608920: bpf_trace_printk: Hello World!'
b'      <...>-2850    [001] ...31   227.608922: bpf_trace_printk: Hello World!'
```

</details>

알게 된 것:

- 명령을 실행하는 쪽은 아무것도 고치지 않았는데 전부 잡힌다.
- 이름 자리가 `<...>` 인 까닭은 trace_pipe 가 PID 만 적어 두고, 화면에 보여 줄 때 이름을 찾기 때문이다. 금방 끝난 명령은 그때 이미 없다.
- PID 2850 이 네 줄인 것은 `timeout` 때문이다. 3절에서 설명한다.

→ 글: [02편 2.3 실행 결과와 권한](https://kukie.tech/posts/cilium-ebpf-02/#23-실행-결과와-권한)

## 2. hello_map.py — 사용자별로 세기

해보는 것: 한 줄씩 쓰는 대신, 누가 몇 번 실행했는지 맵에 세어 둔다. 파이썬이 2초마다 맵을 읽는다.

결과:

<!-- term: img/map.svg | hello_map.py | ID 1001: \d+ -->
<img src="img/map.svg" alt="UID 0 은 25 에서 27 로 늘고 UID 1001 은 3 에 머무는 출력" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
ID 0: 25	ID 1001: 3
ID 0: 26	ID 1001: 3
ID 0: 26	ID 1001: 3
ID 0: 27	ID 1001: 3
```

</details>

알게 된 것:

- `ID 1001` 은 `sudo -u runner true` 를 세 번 실행했으므로 3 에서 멈춘다.
- `ID 0` 은 `ls`, `timeout` 처럼 root 로 실행한 나머지 명령이다.
- 맵은 읽어도 값이 남는다. 읽으면 사라지는 trace_pipe 와 다르다.

→ 글: [02편 3.2 해시 테이블 맵](https://kukie.tech/posts/cilium-ebpf-02/#32-해시-테이블-맵)

## 3. hello_perf.py — 데이터를 하나씩 보내기

해보는 것: 이벤트가 일어날 때마다 PID, UID, 명령 이름을 묶어 perf 버퍼로 보낸다.

결과:

<!-- term: img/perf.svg | hello_perf.py — pid · uid · command · message | 1001 sudo|timeout -->
<img src="img/perf.svg" alt="명령마다 pid, uid, 이름, Hello World 가 나온 출력" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
2917 0 bash Hello World
2918 0 bash Hello World
2919 0 bash Hello World
2920 1001 sudo Hello World
2921 0 bash Hello World
2922 0 timeout Hello World
2922 0 timeout Hello World
2922 0 timeout Hello World
2922 0 timeout Hello World
```

</details>

알게 된 것:

- 이름을 그 순간에 바로 읽어서 보내므로 `<...>` 가 없다.
- `ls` 를 실행했는데 `bash` 로 나온다. `execve` 의 입구에서는 아직 `ls` 로 바뀌기 전이라, 실행을 시킨 `bash` 의 이름이 보인다.
- `timeout` 이 네 줄인 것은 `sleep` 을 찾느라 폴더를 하나씩 시도하기 때문이다(`/usr/local/sbin`, `/usr/local/bin`, `/usr/sbin`, `/usr/bin`). 앞의 세 번은 파일이 없어 실패하지만, 실패한 `execve` 도 입구는 지나므로 잡힌다.

→ 글: [02편 3.4 perf 버퍼로 구조체 보내기](https://kukie.tech/posts/cilium-ebpf-02/#34-perf-버퍼로-구조체-보내기)

## 4. hello_ring.py — 링 버퍼로 바꾸기

해보는 것: 같은 데이터를 perf 버퍼 대신 링 버퍼로 보낸다.

결과:

<!-- term: img/ring.svg | hello_ring.py — pid · uid · command · message | Hello Ring -->
<img src="img/ring.svg" alt="명령마다 pid, uid, 이름, Hello Ring 이 나온 출력" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
2953 0 bash Hello Ring
2954 0 bash Hello Ring
2955 0 bash Hello Ring
2956 1001 sudo Hello Ring
2957 0 bash Hello Ring
2958 0 timeout Hello Ring
```

</details>

알게 된 것: 나오는 내용은 3절과 같다. 달라진 것은 안쪽이다. perf 버퍼는 CPU 마다 하나씩 있고, 링 버퍼는 모든 CPU 가 하나를 함께 쓴다.

→ 글: [02편 3.3 링 버퍼](https://kukie.tech/posts/cilium-ebpf-02/#33-링-버퍼)

## 5. hello_tail.py — 꼬리 호출

해보는 것: 모든 시스템 콜에 프로그램 하나를 붙이고, 시스템 콜 번호에 따라 다른 프로그램으로 넘긴다.

| 시스템 콜 | 넘어가는 프로그램 | 쓰는 글 |
|---|---|---|
| 59 `execve` | `hello_exec` | `Executing a program` |
| 222~226 타이머 | `hello_timer` | `Creating a timer`, `Deleting a timer`, `Some other timer operation` |
| 21, 22, 25 | `ignore_nr` | 없음 |
| 나머지 | 넘어가지 않음 | `Another syscall: 번호` |

결과: 넘어간 프로그램이 쓴 줄만 골랐다.

<!-- term: img/tail.svg | hello_tail.py — 다른 프로그램으로 넘어간 줄 | Executing a program|Creating a timer|Some other timer operation -->
<img src="img/tail.svg" alt="execve 는 Executing a program, 타이머는 Creating a timer 로 넘어간 출력" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
b'       bash-2985    [000] ...3.   259.041260: bpf_trace_printk: Executing a program'
b'         ls-2986    [000] ...3.   259.043190: bpf_trace_printk: Executing a program'
b'       true-2988    [001] ...3.   259.052345: bpf_trace_printk: Executing a program'
b'    timeout-2989    [000] ...3.   259.054230: bpf_trace_printk: Executing a program'
b'    timeout-2989    [000] ...3.   259.055114: bpf_trace_printk: Creating a timer'
b'    timeout-2989    [000] ...3.   259.055118: bpf_trace_printk: Some other timer operation'
b'      sleep-2990    [001] ...3.   259.055157: bpf_trace_printk: Executing a program'
```

</details>

전체 줄 수와, 가장 많이 나온 시스템 콜 번호다.

<!-- term: img/tail-count.svg | hello_tail.py — 요약 | 816260 Another syscall: 1|833316 python3 -->
<img src="img/tail-count.svg" alt="전체 858679 줄 중 816260 줄이 1번 write" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
total lines: 858679
--- Another syscall 상위 번호
 816260 Another syscall: 1
  19994 Another syscall: 0
   7559 Another syscall: 24
   1293 Another syscall: 202
--- 기록한 프로세스 상위
 833316 python3
   4911 (러너 에이전트)
   1727 sudo
```

</details>

알게 된 것:

- 다른 프로그램으로 넘어간 시스템 콜에는 `Another syscall` 이 함께 나오지 않는다. 꼬리 호출은 넘어가면 돌아오지 않는다.
- 85만 줄의 95% 가 1번 `write` 이고, 대부분 파이썬이 일으켰다. 파이썬이 한 줄을 화면에 쓰면 그것도 `write` 라서 한 줄이 더 생기고, 그 줄을 쓰면 또 한 줄이 생긴다.
- 실제로 쓸 때는 1번(`write`)과 0번(`read`)도 무시하거나, 자기 PID 를 걸러야 한다.

→ 글: [02편 4.3 꼬리 호출](https://kukie.tech/posts/cilium-ebpf-02/#43-꼬리-호출)

## 6. root 없이 실행

해보는 것: `sudo` 없이 `hello.py` 를 실행한다.

결과:

<!-- term: img/noroot.svg | python3 hello.py — sudo 없이 | Operation not permitted|Need super-user privileges -->
<img src="img/noroot.svg" alt="Operation not permitted 로 로드가 거부된 출력" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
bpf: Failed to load program: Operation not permitted
…
Exception: Need super-user privileges to run
```

</details>

알게 된 것: 컴파일은 되지만 커널에 올리는 단계에서 거부된다. root 로 실행하거나 `CAP_BPF` 와 `CAP_PERFMON` 권한이 있어야 한다.

→ 글: [02편 2.3 실행 결과와 권한](https://kukie.tech/posts/cilium-ebpf-02/#23-실행-결과와-권한)

## 7. 연습

위의 예제를 조금씩 고친다.

| 연습 | 고치는 예제 | 확인하는 것 | 결과 |
|---|---|---|---|
| [1](#연습-1--pid-가-홀수인지-짝수인지) | `hello_perf.py` | 조건에 따라 다른 메시지를 보낼 수 있는지 | 홀수 `odd`, 짝수 `even` |
| [2](#연습-2--프로그램-세-개가-맵-하나를-함께-쓰기) | `hello_map.py` | 프로그램 여러 개가 맵 하나를 같이 쓸 수 있는지 | 쓸 수 있다 |
| [3](#연습-3--모든-시스템-콜을-사용자별로-세기) | `hello_map.py` | `execve` 가 아니라 모든 시스템 콜을 세면 얼마나 되는지 | 몇 초에 수천 번 |
| [4](#연습-4--붙이는-일을-bcc-에-맡기기) | `hello_tail.py` | 붙이는 줄 없이도 실행되는지 | 똑같이 실행된다 |
| [5](#연습-5--시스템-콜마다-세기) | 연습 3 | 어떤 시스템 콜이 많이 불리는지 | `execve` 는 아주 적다 |

### 연습 1 — PID 가 홀수인지 짝수인지

해보는 것: 프로세스 번호(PID)가 홀수면 `Hello odd`, 짝수면 `Hello even` 을 보낸다.

고친 곳: 메시지를 두 개 두고, 2로 나눈 나머지로 고른다.

```c
if (e.pid % 2 == 0)                                       // 나머지가 0 이면 짝수
    bpf_probe_read_kernel(&e.msg, sizeof(e.msg), even);
else
    bpf_probe_read_kernel(&e.msg, sizeof(e.msg), odd);
```

결과:

<!-- term: img/ex1.svg | ex1_odd_even.py — pid · uid · command · message | Hello even -->
<img src="img/ex1.svg" alt="홀수 PID 는 Hello odd, 짝수 PID 는 Hello even" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
3041 0 bash Hello odd
3042 0 bash Hello even
3043 0 bash Hello odd
3044 1001 sudo Hello even
3045 0 bash Hello odd
3046 0 timeout Hello even
```

</details>

알게 된 것: 어떤 메시지를 보낼지 커널 안에서 정한다. 같은 방법으로, 필요 없는 이벤트는 커널에서 걸러 내고 보내지 않을 수도 있다.

→ 코드: [`ex1_odd_even.py`](ex1_odd_even.py)

### 연습 2 — 프로그램 세 개가 맵 하나를 함께 쓰기

해보는 것: `execve`(실행), `openat`(파일 열기), `write`(쓰기)에 프로그램을 하나씩 붙인다. 세 프로그램은 같은 맵에 횟수를 적는다.

고친 곳: 맵의 값이 숫자 하나에서 세 칸짜리 묶음으로 바뀌었고, 프로그램마다 자기 칸만 늘린다.

```c
struct count_t {
    u64 execve;     // hello_execve 가 늘린다
    u64 openat;     // hello_openat 이 늘린다
    u64 write;      // hello_write 가 늘린다
};
BPF_HASH(counts, u32, struct count_t);      // UID → 세 칸
```

결과: 사용자마다 한 줄이고, 한 줄 안의 숫자 세 개를 서로 다른 프로그램이 적었다.

<!-- term: img/ex2.svg | ex2_many_syscalls.py | (?<=ID 1001: )execve 3  openat 7  write 2 -->
<img src="img/ex2.svg" alt="UID 마다 execve, openat, write 횟수가 한 줄에 나온 출력" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
ID 0: execve 28  openat 1291  write 49
ID 102: execve 0  openat 0  write 9
ID 1001: execve 3  openat 7  write 2
```

</details>

알게 된 것:

- 맵은 프로그램 하나의 것이 아니다. 프로그램 여러 개가 같은 맵에 쓸 수 있다.
- 명령 하나를 실행해도 파일은 여러 번 열린다. 프로그램이 시작할 때 라이브러리 파일을 열기 때문이다. UID 1001 은 `execve` 가 3번인데 `openat` 은 7번이다.

→ 코드: [`ex2_many_syscalls.py`](ex2_many_syscalls.py)

### 연습 3 — 모든 시스템 콜을 사용자별로 세기

해보는 것: `execve` 하나가 아니라 모든 시스템 콜을 사용자별로 센다.

고친 곳: 붙이는 자리만 바꾸면 된다. `sys_enter` 는 어떤 시스템 콜이든 커널에 들어올 때 지나가는 곳이다.

```python
b.attach_raw_tracepoint(tp="sys_enter", fn_name="hello")
```

결과:

<!-- term: img/ex3.svg | ex3_all_syscalls.py | ID 1001: \d+ -->
<img src="img/ex3.svg" alt="UID 별 시스템 콜 수가 2초마다 크게 늘어나는 출력" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
ID 0: 7521   ID 102: 54   ID 109: 16   ID 989: 4   ID 1001: 1947
ID 0: 8522   ID 102: 54   ID 109: 32   ID 989: 4   ID 1001: 3415
ID 0: 9221   ID 102: 54   ID 109: 52   ID 989: 8   ID 1001: 4970
```

</details>

알게 된 것:

- 2절에서 3 이던 UID 1001 이 여기서는 4970 이다. 명령 실행은 시스템 콜 중 아주 작은 부분이다.
- 2초 사이에도 1500번쯤 늘어난다. GitHub Actions 의 러너 프로그램도 runner 사용자로 돌고 있어서, 우리가 명령을 실행하지 않아도 계속 센다.
- 102, 109, 989 처럼 실행한 적 없는 사용자도 나온다. 뒤에서 도는 시스템 서비스의 계정이다.

→ 코드: [`ex3_all_syscalls.py`](ex3_all_syscalls.py)

### 연습 4 — 붙이는 일을 BCC 에 맡기기

해보는 것: 5절의 `hello_tail.py` 에서 이벤트에 붙이는 파이썬 줄을 지우고, BCC 가 알아서 붙이게 한다.

고친 곳: 함수 이름 자리에 `RAW_TRACEPOINT_PROBE(sys_enter)` 를 적고, 붙이는 줄을 지웠다.

```diff
- int hello(struct bpf_raw_tracepoint_args *ctx) {
+ RAW_TRACEPOINT_PROBE(sys_enter) {

- b.attach_raw_tracepoint(tp="sys_enter", fn_name="hello")
```

결과: 5절과 똑같이 나온다.

<!-- term: img/ex4.svg | ex4_macro.py | Executing a program|Creating a timer|Some other timer operation -->
<img src="img/ex4.svg" alt="매크로로 붙여도 execve 와 타이머가 같은 프로그램으로 넘어간 출력" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
b'       bash-3148    [000] ...3.   293.657342: bpf_trace_printk: Executing a program'
b'         ls-3149    [000] ...3.   293.659172: bpf_trace_printk: Executing a program'
b'       sudo-3150    [000] ...3.   293.660684: bpf_trace_printk: Executing a program'
b'       true-3151    [001] ...3.   293.668127: bpf_trace_printk: Executing a program'
b'    timeout-3152    [000] ...3.   293.669955: bpf_trace_printk: Executing a program'
b'    timeout-3152    [000] ...3.   293.670803: bpf_trace_printk: Creating a timer'
b'    timeout-3152    [000] ...3.   293.670807: bpf_trace_printk: Some other timer operation'
```

</details>

알게 된 것: `RAW_TRACEPOINT_PROBE(sys_enter)` 는 BCC 의 매크로다. BCC 가 이 이름을 보고 어디에 붙일지 알아내서 `attach` 를 대신 부른다. 붙이는 일이 없어진 것이 아니라 BCC 안으로 들어간 것이다.

→ 코드: [`ex4_macro.py`](ex4_macro.py)

### 연습 5 — 시스템 콜마다 세기

해보는 것: 누가 불렀는지 대신, 어떤 시스템 콜이 몇 번 불렸는지 센다.

고친 곳: 맵의 key 를 UID 에서 시스템 콜 번호로 바꿨다.

```c
u32 nr = ctx->args[1];              // 시스템 콜 번호
sys_count.increment(nr);
```

결과: 많은 순서로 10개와 `execve` 다.

<!-- term: img/ex5.svg | ex5_per_syscall.py — 횟수 · 번호 · 이름 | ^ +29 +59 execve$ -->
<img src="img/ex5.svg" alt="sched_yield 4701, openat 1493 순서이고 execve 는 29" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
    4701   24 sched_yield
    1493  257 openat
    1376    3 close
    1335    0 read
    1192   72 fcntl
     971  202 futex
     953    5 fstat
     767    9 mmap
     691  233 epoll_ctl
     577  321 bpf
      29   59 execve
```

</details>

알게 된 것:

- 맵의 key 를 무엇으로 하느냐에 따라 같은 이벤트로 다른 질문에 답할 수 있다. UID 로 세면 "누가", 번호로 세면 "무엇을"이다.
- 1위 `sched_yield` 는 CPU 를 다른 프로그램에 양보하는 시스템 콜이다. 그다음은 파일을 열고(`openat`) 닫고(`close`) 읽는(`read`) 일이다. `execve` 는 29번뿐이다.
- 321번 `bpf` 도 있다. 이 예제의 파이썬이 2초마다 맵을 읽느라 부른 것이 들어 있다. `bpf()` 는 [04편](https://kukie.tech/posts/cilium-ebpf-04/)에서 다룬다.

→ 코드: [`ex5_per_syscall.py`](ex5_per_syscall.py)

## 실행마다 달라지는 값

- PID, 시각, 횟수는 실행마다 다르다. UID 1001 의 `execve` 가 3 인 것은 같다.
- 러너 커널은 실행마다 바뀔 수 있다(aws · azure).
