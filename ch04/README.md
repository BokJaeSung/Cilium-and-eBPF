# ch04 — bpf() 시스템 콜

유저 공간 프로그램이 맵과 프로그램을 커널에 올리고, 이벤트에 붙이고, 데이터를 받을 때 부르는 시스템 콜을 strace 로 기록한다. 이어서 bpftool 로 맵 값을 바꾸고, 프로그램과 link 에 핀을 건다.

- 글: [Cilium & eBPF.04 The bpf() System Call](https://kukie.tech/posts/cilium-ebpf-04/)
- 워크플로: [`.github/workflows/ch04.yml`](../.github/workflows/ch04.yml)
- 실행 기록: [Actions run 47143690347](https://github.com/BokJaeSung/Cilium-and-eBPF/actions/runs/47143690347) — Summary 에 판정 표와 대표 출력, 아티팩트 `ch04-*` 에 단계별 출력 원본이 있다 (90일 보관)
- 판정 스크립트: [`summarize.py`](summarize.py) — 12개 항목 전부 통과

아래 출력은 모두 이 실행에서 옮겼다. strace 출력은 필요한 인자만 남기고 `…` 로 줄였다.

## 실행 환경

```
arch:    x86_64          (CPU 4개)
kernel:  7.0.0-1020-azure
os:      Ubuntu 24.04.5 LTS
bcc:     0.29.1+ds-1ubuntu7
strace:  6.8
bpftool: v7.5.0          (소스에서 빌드)
runner uid: 1001
```

## 파일

| 파일 | 내용 |
|---|---|
| `hello_config.py` | `execve` 마다 UID 로 `config` 맵에서 메시지를 찾아 perf 버퍼로 보낸다 |
| `hello_ring_config.py` | 위와 같고 perf 버퍼만 링 버퍼로 바꾼 것 |
| `hello_raw.py` | kprobe 대신 raw tracepoint `sys_enter` 에 붙인 것 (연습 5) |
| `lab.sh` | 아래 순서를 한 번에 돌리고 단계마다 `out/<단계>.txt` 에 남긴다 |

## 실행 방법

```bash
sudo ./lab.sh      # bpftool, strace, python3-bpfcc, opensnoop(BCC libbpf-tools) 이 필요하다
```

설치와 빌드 명령은 워크플로에 있다. `opensnoop` 은 BCC v0.29.1 의 `libbpf-tools` 에서 `USE_BLAZESYM=0` 으로 빌드한다. 기본값으로 빌드하면 함께 들어가는 blazesym 이 러너의 Rust 에서 컴파일되지 않는다.

## 1. perf 버퍼를 쓸 때의 시스템 콜

`hello_config.py` 를 strace 아래에서 돌린 기록이다.

<!-- term: img/perf.svg | strace python3 hello_config.py -->
<img src="img/perf.svg" alt="perf 버퍼 예제의 시스템 콜. 맵 만들기, 프로그램 로드, 이벤트 연결, 설정값 넣기, perf 버퍼 준비, 데이터 대기 순서" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
# 1. 맵 만들기
bpf(BPF_BTF_LOAD, {…}, 32)                                         = 3
bpf(BPF_MAP_CREATE, {map_type=BPF_MAP_TYPE_PERF_EVENT_ARRAY,
                     max_entries=4, map_name="output", …}, 72)     = 4
bpf(BPF_MAP_CREATE, {map_type=BPF_MAP_TYPE_HASH, key_size=4,
                     value_size=12, map_name="config", …}, 72)     = 5

# 2. 프로그램 로드
bpf(BPF_PROG_LOAD, {prog_type=BPF_PROG_TYPE_KPROBE, insn_cnt=47,
                    prog_name="hello", …}, 144)                    = 6

# 3. 이벤트 연결
perf_event_open({type=0x8 /* PERF_TYPE_??? */, …}, -1, 0, -1, …)   = 7
ioctl(7, PERF_EVENT_IOC_SET_BPF, 6)                                = 0
ioctl(7, PERF_EVENT_IOC_ENABLE, 0)                                 = 0

# 4. 설정값 넣기 (2번)
bpf(BPF_MAP_UPDATE_ELEM, {map_fd=5, …}, 32)                        = 0

# 5. perf 버퍼 준비 (CPU 1, 2, 3 에도 되풀이한다. fd 9, 10, 11)
perf_event_open({type=PERF_TYPE_SOFTWARE,
                 config=PERF_COUNT_SW_BPF_OUTPUT, …},
                -1, 0, -1, …)                                      = 8
mmap(NULL, 36864, PROT_READ|PROT_WRITE, MAP_SHARED, 8, 0)          = 0x7f33feb5a000
ioctl(8, PERF_EVENT_IOC_ENABLE, 0)                                 = 0
bpf(BPF_MAP_UPDATE_ELEM, {map_fd=4, …}, 32)                        = 0

# 6. 데이터 대기
poll([{fd=8, …}, {fd=9, …}, {fd=10, …}, {fd=11, …}], 4, -1)        = 1 ([{fd=9, revents=POLLIN}])
```

</details>

- fd 7 은 `execve` 의 kprobe, fd 6 은 `hello` 프로그램이다. `PERF_EVENT_IOC_SET_BPF` 가 둘을 잇는다.
- `type=0x8` 은 kprobe 다. 이 번호는 부팅할 때 정해지므로 컴퓨터마다 다를 수 있다. `/sys/bus/event_source/devices/kprobe/type` 이 이 러너에서 `8` 이다.
- `output` 맵의 항목은 4개이고 CPU 도 4개다. 버퍼는 CPU 마다 하나씩 만들고, 맵에는 그 버퍼의 fd 를 적는다.
- `mmap()` 이 버퍼 메모리를 파이썬과 공유한다. 그래서 데이터를 꺼낼 때는 `bpf()` 가 나오지 않는다.
- BCC 는 `poll()` 을 불렀다. ARM64 에는 `poll` 시스템 콜이 없어 같은 코드가 `ppoll` 로 보인다.

## 2. 링 버퍼를 쓸 때의 시스템 콜

`hello_ring_config.py` 에서 달라진 부분이다.

<!-- term: img/ring.svg | strace python3 hello_ring_config.py -->
<img src="img/ring.svg" alt="링 버퍼 예제에서 달라진 시스템 콜. 맵 하나, epoll_create1, mmap 두 번, epoll_ctl, epoll_wait" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
bpf(BPF_MAP_CREATE, {map_type=BPF_MAP_TYPE_RINGBUF, key_size=0,
                     value_size=0, max_entries=4096,
                     map_name="output", …}, 72)                    = 4
…
epoll_create1(EPOLL_CLOEXEC)                                       = 8
mmap(NULL, 4096, PROT_READ|PROT_WRITE, MAP_SHARED, 4, 0)           = 0x7f33efa74000
mmap(NULL, 12288, PROT_READ, MAP_SHARED, 4, 0x1000)                = 0x7f33efa71000
epoll_ctl(8, EPOLL_CTL_ADD, 4, {events=EPOLLIN, …})                = 0
epoll_wait(8, [{events=EPOLLIN, …}], 1, -1)                        = 1
```

</details>

`PERF_COUNT_SW_BPF_OUTPUT` 을 여는 호출과 `output` 맵에 적는 호출이 없다. 맵(fd 4) 자체가 버퍼라서 `mmap()` 과 `epoll_ctl()` 도 fd 4 를 쓴다. kprobe 에 붙이는 세 줄은 그대로다.

## 3. 연습

연습 1~5 는 위의 예제를 그대로 띄우거나 조금 바꿔서 확인한다. 연습 6, 7 은 BPF link 가 필요해서 `opensnoop` 이라는 다른 프로그램을 쓴다.

| 연습 | 확인하는 것 | 결과 |
|---|---|---|
| [1](#연습-1--올리기-전과-후의-명령어-수) | 커널에 올리면 명령어 수가 달라지는지 | 47개 → 49개 |
| [2](#연습-2--bpftool-이-맵을-찾는-방법) | `bpftool` 이 이름으로 맵을 어떻게 찾는지 | 모든 맵을 하나씩 확인 |
| [3](#연습-3--실행-중에-메시지-바꾸기) | 프로그램을 끄지 않고 메시지를 바꿀 수 있는지 | 바뀐다 |
| [4](#연습-4--프로그램에-핀-걸기) | 프로그램에 핀을 걸면 파이썬을 꺼도 실행되는지 | 남지만 실행되지 않는다 |
| [5](#연습-5--다른-이벤트에-붙이기) | 다른 이벤트에 붙이면 시스템 콜이 달라지는지 | 세 줄 → 한 줄 |
| [6](#연습-6--bpf-link-보기) | BPF link 에 무엇이 적혀 있는지 | 이벤트와 프로그램 번호 |
| [7](#연습-7--link-에-핀-걸기) | link 에 핀을 걸면 프로그램을 꺼도 실행되는지 | 계속 실행된다 |

### 연습 1 — 올리기 전과 후의 명령어 수

해보는 것: BCC 가 커널에 넘긴 명령어 수와, 커널에 올라간 뒤의 명령어 수를 비교한다.

```bash
bpftool prog show name hello            # 올라간 뒤의 크기
bpftool prog dump xlated name hello     # 올라간 뒤의 명령어
```

결과: 2개가 늘었다.

| | 명령어 수 | 어디서 보나 |
|---|---|---|
| 올리기 전 | 47 | strace 의 `insn_cnt=47` |
| 올린 뒤 | 49 | `bpftool` 의 `xlated 392B`. 명령어 하나가 8바이트라 392 ÷ 8 = 49 |

알게 된 것: 커널은 받은 명령어를 그대로 두지 않는다. 검증기가 맵에서 값을 찾는 부분을 더 빠른 코드로 바꾸면서 명령어 두 개를 더 넣었다.

<!-- term: img/ex1.svg | bpftool prog dump xlated name hello -->
<img src="img/ex1.svg" alt="맵 조회 호출 뒤에 명령어 두 개가 더해진 바이트코드" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
  27: (85) call __htab_map_lookup_elem#381632   # 맵에서 항목을 찾는다
  28: (15) if r0 == 0x0 goto pc+1               # 더해진 명령어: 없으면 건너뛴다
  29: (07) r0 += 56                             # 더해진 명령어: 항목 안에서 값이 있는 곳으로 옮긴다
```

</details>

참고: 출력의 줄 수를 세면 49 가 나오지 않는다. `(18)` 로 시작하는 명령은 한 줄이지만 두 개로 센다.

→ 글: [04편 3.3 프로그램 로드](https://kukie.tech/posts/cilium-ebpf-04/#33-프로그램-로드)

### 연습 2 — bpftool 이 맵을 찾는 방법

해보는 것: 예제를 두 개 띄우면 이름이 `config` 인 맵도 두 개가 된다. 이때 `bpftool` 이 맵을 어떻게 찾는지 strace 로 본다.

```bash
strace -e trace=bpf bpftool map dump name config
```

결과: 먼저 맵을 찾는다. 커널에 있는 맵 11개를 하나씩 돌면서 이름을 확인한다.

<!-- term: img/ex2-find.svg | strace bpftool map dump name config — 맵 찾기 -->
<img src="img/ex2-find.svg" alt="맵을 하나씩 돌며 이름을 확인하는 시스템 콜" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
bpf(BPF_MAP_GET_NEXT_ID, {start_id=…, next_id=0 => …}, 12)    # 다음 맵의 번호(id)를 받는다
bpf(BPF_MAP_GET_FD_BY_ID, {map_id=…}, 12)                     # 그 맵을 쓸 fd 를 받는다
bpf(BPF_OBJ_GET_INFO_BY_FD, {info={bpf_fd=…}}, 16)            # 이름이 config 인지 확인한다
…                                                             # 맵마다 되풀이
bpf(BPF_MAP_GET_NEXT_ID, {start_id=33, …}, 12)                = -1 ENOENT   # 더 없다
```

</details>

그다음 찾은 맵의 값을 읽는다. 맵마다 항목이 두 개(UID 0, 1001) 들어 있다.

<!-- term: img/ex2-read.svg | strace bpftool map dump name config — 값 읽기 -->
<img src="img/ex2-read.svg" alt="key 를 받고 값을 읽는 일을 되풀이하는 시스템 콜" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
bpf(BPF_MAP_GET_NEXT_KEY, {map_fd=3, key=NULL, …}, 24)        = 0           # 첫 번째 key 를 받는다
bpf(BPF_MAP_LOOKUP_ELEM, {map_fd=3, …}, 32)                   = 0           # 그 key 의 값을 읽는다
bpf(BPF_MAP_GET_NEXT_KEY, {map_fd=3, …}, 24)                  = 0           # 다음 key 를 받는다
bpf(BPF_MAP_LOOKUP_ELEM, {map_fd=3, …}, 32)                   = 0           # 그 key 의 값을 읽는다
bpf(BPF_MAP_GET_NEXT_KEY, {map_fd=3, …}, 24)                  = -1 ENOENT   # 더 없다
# 두 번째 config 맵도 map_fd=4 로 똑같이 읽는다
```

</details>

알게 된 것:

- 이름은 겹칠 수 있어서 `bpftool` 은 모든 맵을 확인하고, 이름이 `config` 인 맵을 둘 다(id 31, 33) 보여 준다.
- `ENOENT` 는 여기서 오류가 아니라 "끝까지 봤다"는 신호다.
- `bpftool` 도 파이썬처럼 `bpf()` 를 부른다. 특별한 통로를 쓰지 않는다.

→ 글: [04편 7.1 맵 찾기와 값 읽기](https://kukie.tech/posts/cilium-ebpf-04/#71-맵-찾기와-값-읽기)

### 연습 3 — 실행 중에 메시지 바꾸기

해보는 것: 예제를 끄지 않고, 맵에 든 runner(UID 1001)의 메시지를 `Hi runner!` 에서 `Hi there` 로 바꾼다.

```bash
bpftool map update name config key hex e9 03 00 00 value hex 48 69 20 74 68 65 72 65 00 00 00 00
```

맵에는 바이트로 적어야 해서 숫자가 길다.

- `e9 03 00 00` — UID 1001. 16진수로 `0x03e9` 이고, x86-64 는 작은 자리부터 적으므로 `e9` 가 앞에 온다.
- `48 69 20 74 68 65 72 65` — 글자 `Hi there`. 값은 12바이트로 정해져 있어서 남는 자리를 `00` 으로 채운다.

결과: 바로 다음 명령부터 메시지가 바뀌었다.

<!-- term: img/ex3.svg | hello_config.py — pid · uid · command · message -->
<img src="img/ex3.svg" alt="UID 1001 의 메시지가 Hi runner! 에서 Hi there 로 바뀐 출력" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
4197 1001 sudo Hi runner!      # 바꾸기 전: sudo -u runner true
4199 1 sudo Hello World        # sudo -u daemon true — 맵에 없는 UID 는 기본 메시지
--- updated
4207 1001 sudo Hi there        # 바꾼 뒤
4209 1 sudo Hello World
```

</details>

알게 된 것: `hello` 는 실행될 때마다 맵을 새로 읽는다. 그래서 설정을 맵에 두면 프로그램을 다시 올리지 않고 동작을 바꿀 수 있다.

→ 글: [04편 7.3 실행 중에 값 바꾸기](https://kukie.tech/posts/cilium-ebpf-04/#73-실행-중에-값-바꾸기)

### 연습 4 — 프로그램에 핀 걸기

해보는 것: 파이썬을 끄면 `hello` 도 커널에서 사라진다. 핀을 걸어 두면 남는지, 남으면 실행도 되는지 본다.

```bash
bpftool prog pin name hello /sys/fs/bpf/hi
```

실행 횟수(`run_cnt`)는 `sysctl kernel.bpf_stats_enabled=1` 을 켜야 세어진다.

결과: 핀을 걸면 남는다. 하지만 명령을 더 실행해도 실행 횟수가 10 에서 늘지 않았다.

| 파이썬을 끈 뒤 | 커널에 남아 있나 | `execve` 때 실행되나 |
|---|---|---|
| 핀을 걸지 않음 | X | X |
| 핀을 걸어 둠 | O | X (실행 횟수 10 → 10) |
| 걸었던 핀을 지움 | X | X |

알게 된 것: 프로그램에 건 핀은 프로그램만 남긴다. `execve` 와의 연결은 파이썬이 가진 fd 7 이 붙잡고 있어서, 파이썬이 끝나면 함께 끊긴다. 연결까지 남기는 방법은 연습 7 에서 해본다.

→ 글: [04편 6.2 프로그램 핀과 link 핀](https://kukie.tech/posts/cilium-ebpf-04/#62-프로그램-핀과-link-핀)

### 연습 5 — 다른 이벤트에 붙이기

해보는 것: `hello` 를 `execve` 의 kprobe 대신 raw tracepoint `sys_enter` 에 붙이고, 연결할 때의 시스템 콜이 어떻게 달라지는지 본다. 코드는 `hello_raw.py` 다.

결과: 세 줄이 한 줄로 줄었다.

<!-- term: img/ex5.svg | 연결할 때의 시스템 콜 -->
<img src="img/ex5.svg" alt="kprobe 는 세 줄, raw tracepoint 는 한 줄" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
# kprobe
perf_event_open({type=0x8, …}, -1, 0, -1, …)    = 7
ioctl(7, PERF_EVENT_IOC_SET_BPF, 6)             = 0
ioctl(7, PERF_EVENT_IOC_ENABLE, 0)              = 0

# raw tracepoint
bpf(BPF_RAW_TRACEPOINT_OPEN, {raw_tracepoint={name="sys_enter", prog_fd=6}}, 16) = 7
```

</details>

알게 된 것:

- 프로그램을 올리는 방법은 같지만, 붙이는 방법은 어디에 붙이느냐에 따라 다르다.
- `sys_enter` 는 `execve` 만이 아니라 모든 시스템 콜이 지나가는 곳이다. 그래서 `hello_raw.py` 는 첫머리에서 `execve`(x86-64 에서 59번)가 아니면 바로 끝낸다.
- `perf_event_open()` 은 여기서도 네 번 나온다. 데이터를 받을 perf 버퍼를 CPU 4개에 하나씩 만드는 호출이고, 붙이는 일과는 상관없다.

→ 글: [04편 4.3 종류마다 다른 연결 방법](https://kukie.tech/posts/cilium-ebpf-04/#43-종류마다-다른-연결-방법)

### 연습 6 — BPF link 보기

해보는 것: BPF link 는 "이 이벤트에 이 프로그램이 붙어 있다"를 나타내는 커널 객체다. 위의 예제는 link 를 만들지 않으므로, link 를 만드는 `opensnoop`(파일을 여는 프로세스를 보여 주는 도구)을 띄워 놓고 본다.

<!-- term: img/ex6.svg | bpftool link · prog -->
<img src="img/ex6.svg" alt="link 17 이 프로그램 226 과 sys_enter_openat 의 연결임을 보여 주는 출력" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ bpftool link list id 17
17: perf_event  prog 226                  # 프로그램 226 번이
	tracepoint sys_enter_openat       # 이 이벤트에 붙어 있다
	bpf_cookie 0
	pids opensnoop(4285)              # opensnoop 이 갖고 있다

$ bpftool prog list id 226
226: tracepoint  name tracepoint__syscalls__sys_enter_openat  …  run_cnt 198
```

</details>

알게 된 것: link 에 적힌 `prog 226` 을 프로그램 목록에서 찾으면 실제로 그 프로그램이 나온다. link 하나를 보면 어느 이벤트에 어느 프로그램이 붙었는지 알 수 있다.

→ 글: [04편 6.2 프로그램 핀과 link 핀](https://kukie.tech/posts/cilium-ebpf-04/#62-프로그램-핀과-link-핀)

### 연습 7 — link 에 핀 걸기

해보는 것: 연습 4 에서는 프로그램에 핀을 걸었더니 남기만 하고 실행되지 않았다. 이번에는 link 에 핀을 걸고 `opensnoop` 을 끈다. 비교하려고 다른 link(19번)에는 핀을 걸지 않았다.

```bash
bpftool link pin id 17 /sys/fs/bpf/mylink
```

결과: 핀을 건 쪽은 `opensnoop` 을 꺼도 계속 실행된다.

| `opensnoop` 을 끈 뒤 | 커널에 남아 있나 | 파일을 열 때 실행되나 |
|---|---|---|
| link 17 (핀을 걸어 둠) | link 와 프로그램 모두 O | O (실행 횟수 220 → 221) |
| link 19 (핀을 걸지 않음) | X | X |

알게 된 것: link 는 이벤트와의 연결과 프로그램을 함께 붙잡는다. 그래서 link 에 핀을 걸면 둘 다 남는다. 핀 파일을 지우면 둘 다 사라진다.

| 핀을 건 대상 | 프로그램이 남나 | 실행되나 |
|---|---|---|
| 프로그램 (연습 4) | O | X |
| link (연습 7) | O | O |

→ 글: [04편 6.2 프로그램 핀과 link 핀](https://kukie.tech/posts/cilium-ebpf-04/#62-프로그램-핀과-link-핀)

## 실행마다 달라지는 값

- 프로그램 · 맵 · link 의 id, PID, 메모리 주소는 실행마다 다르다.
- 러너 커널은 실행마다 바뀔 수 있다(aws · azure). 명령어 수 47 과 49, kprobe 의 `type` 8 은 두 커널에서 같았다.
- `execve` 입구에서 읽은 이름이라 `ls` 가 아니라 그것을 실행한 `bash` 가 찍힌다.
