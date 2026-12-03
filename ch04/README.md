# ch04 — bpf() 시스템 콜

유저 공간 프로그램이 맵과 프로그램을 커널에 올리고, 이벤트에 붙이고, 데이터를 받을 때 부르는 시스템 콜을 strace 로 기록한다. 이어서 bpftool 로 맵 값을 바꾸고, 프로그램과 link 에 핀을 건다.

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

```
bpf(BPF_BTF_LOAD, …)                                                               = 3
bpf(BPF_MAP_CREATE, {map_type=BPF_MAP_TYPE_PERF_EVENT_ARRAY, max_entries=4, map_name="output", …}) = 4
bpf(BPF_MAP_CREATE, {map_type=BPF_MAP_TYPE_HASH, key_size=4, value_size=12, map_name="config", …}) = 5
bpf(BPF_PROG_LOAD, {prog_type=BPF_PROG_TYPE_KPROBE, insn_cnt=47, prog_name="hello", …})            = 6

perf_event_open({type=0x8 /* PERF_TYPE_??? */, …}, -1, 0, -1, …)                   = 7
ioctl(7, PERF_EVENT_IOC_SET_BPF, 6)                                                = 0
ioctl(7, PERF_EVENT_IOC_ENABLE, 0)                                                 = 0

bpf(BPF_MAP_UPDATE_ELEM, {map_fd=5, …})                                            = 0    # 2번

perf_event_open({type=PERF_TYPE_SOFTWARE, config=PERF_COUNT_SW_BPF_OUTPUT, …}, -1, 0, -1, …) = 8
mmap(NULL, 36864, PROT_READ|PROT_WRITE, MAP_SHARED, 8, 0)                          = 0x7f33feb5a000
ioctl(8, PERF_EVENT_IOC_ENABLE, 0)                                                 = 0
bpf(BPF_MAP_UPDATE_ELEM, {map_fd=4, …})                                            = 0
# 위 네 줄을 CPU 1, 2, 3 에도 되풀이한다 (fd 9, 10, 11)

poll([{fd=8, …}, {fd=9, …}, {fd=10, …}, {fd=11, …}], 4, -1)                        = 1 ([{fd=9, revents=POLLIN}])
```

- fd 7 은 `execve` 의 kprobe, fd 6 은 `hello` 프로그램이다. `PERF_EVENT_IOC_SET_BPF` 가 둘을 잇는다.
- `type=0x8` 은 kprobe 다. 이 번호는 부팅할 때 정해지므로 컴퓨터마다 다를 수 있다. `/sys/bus/event_source/devices/kprobe/type` 이 이 러너에서 `8` 이다.
- `output` 맵의 항목은 4개이고 CPU 도 4개다. 버퍼는 CPU 마다 하나씩 만들고, 맵에는 그 버퍼의 fd 를 적는다.
- `mmap()` 이 버퍼 메모리를 파이썬과 공유한다. 그래서 데이터를 꺼낼 때는 `bpf()` 가 나오지 않는다.
- BCC 는 `poll()` 을 불렀다. ARM64 에는 `poll` 시스템 콜이 없어 같은 코드가 `ppoll` 로 보인다.

## 2. 링 버퍼를 쓸 때의 시스템 콜

`hello_ring_config.py` 에서 달라진 부분이다.

```
bpf(BPF_MAP_CREATE, {map_type=BPF_MAP_TYPE_RINGBUF, key_size=0, value_size=0, max_entries=4096, map_name="output", …}) = 4
…
epoll_create1(EPOLL_CLOEXEC)                                  = 8
mmap(NULL, 4096, PROT_READ|PROT_WRITE, MAP_SHARED, 4, 0)      = …
mmap(NULL, 12288, PROT_READ, MAP_SHARED, 4, 0x1000)           = …
epoll_ctl(8, EPOLL_CTL_ADD, 4, {events=EPOLLIN, …})           = 0
epoll_wait(8, [{events=EPOLLIN, …}], 1, -1)                   = 1
```

`PERF_COUNT_SW_BPF_OUTPUT` 을 여는 호출과 `output` 맵에 적는 호출이 없다. 맵(fd 4) 자체가 버퍼라서 `mmap()` 과 `epoll_ctl()` 도 fd 4 를 쓴다. kprobe 에 붙이는 세 줄은 그대로다.

## 3. 연습

### 연습 1 — insn_cnt 와 xlated 명령어 수

| | 명령어 수 |
|---|---|
| `BPF_PROG_LOAD` 의 `insn_cnt` | 47 |
| `bpftool prog show` 의 `xlated 392B` ÷ 8 | 49 |

두 값이 2만큼 다르다. 검증기가 해시 맵 조회 헬퍼 호출을 커널 함수 직접 호출로 바꾸면서 명령어 두 개를 더 넣기 때문이다.

```
  27: (85) call __htab_map_lookup_elem#381632
  28: (15) if r0 == 0x0 goto pc+1        # 더해진 명령어
  29: (07) r0 += 56                      # 더해진 명령어 (항목의 시작에서 값의 위치로)
```

`insn_cnt` 는 커널에 건넨 바이트코드의 길이이고, xlated 는 검증기가 고친 뒤의 바이트코드다. 출력의 줄 수로 세면 또 다르다. 64비트 값을 넣는 `(18)` 명령은 한 줄이지만 두 칸을 차지한다.

### 연습 2 — config 맵이 둘일 때

예제를 두 개 띄우면 이름이 `config` 인 맵이 두 개 생긴다(id 31, 33). `strace -e trace=bpf bpftool map dump name config` 의 기록이다.

```
# 맵 찾기 — 러너에 있는 맵 11개를 하나씩 확인
bpf(BPF_MAP_GET_NEXT_ID, {start_id=…, next_id=0 => …})
bpf(BPF_MAP_GET_FD_BY_ID, {map_id=…})
bpf(BPF_OBJ_GET_INFO_BY_FD, {info={bpf_fd=…}})
…
bpf(BPF_MAP_GET_NEXT_ID, {start_id=33, …})                    = -1 ENOENT

# 값 읽기 — 맵마다 항목 2개
bpf(BPF_MAP_GET_NEXT_KEY, {map_fd=3, key=NULL, …})            = 0
bpf(BPF_MAP_LOOKUP_ELEM, {map_fd=3, …})                       = 0
bpf(BPF_MAP_GET_NEXT_KEY, {map_fd=3, …})                      = 0
bpf(BPF_MAP_LOOKUP_ELEM, {map_fd=3, …})                       = 0
bpf(BPF_MAP_GET_NEXT_KEY, {map_fd=3, …})                      = -1 ENOENT
# map_fd=4 로 한 번 더
```

이름이 다른 맵의 fd 는 바로 닫으므로 같은 번호 3 이 되풀이해 쓰인다. 이름이 맞는 첫 맵이 3 을 계속 쥐면, 그다음부터는 4 가 나온다.

### 연습 3 — 도는 중에 맵 값 바꾸기

```bash
bpftool map update name config key hex e9 03 00 00 value hex 48 69 20 74 68 65 72 65 00 00 00 00
```

key 는 UID 1001(`0x3e9`)을 리틀 엔디언 4바이트로, value 는 `Hi there` 를 12바이트로 적은 것이다. 프로그램을 다시 올리지 않았는데 다음 이벤트부터 메시지가 바뀐다.

```
4197 1001 sudo Hi runner!      # 바꾸기 전: sudo -u runner true
4199 1 sudo Hello World        # sudo -u daemon true — 맵에 없는 UID 는 기본 메시지
--- updated
4207 1001 sudo Hi there        # 바꾼 뒤
4209 1 sudo Hello World
```

### 연습 4 — 프로그램에 핀 걸기

```bash
bpftool prog pin name hello /sys/fs/bpf/hi
```

| 파이썬을 끝낸 뒤 | 프로그램 | `execve` 때 실행 |
|---|---|---|
| 핀 X | X | X |
| 핀 O | O | X (`run_cnt` 10 → 10) |
| 핀을 지움 | X | X |

핀은 프로그램만 붙잡는다. kprobe 와의 연결은 파이썬이 가진 fd 7 에 달려 있어서 파이썬과 함께 사라진다. 실행 횟수는 `sysctl kernel.bpf_stats_enabled=1` 로 세었다.

### 연습 5 — raw tracepoint 에 붙이기

```
bpf(BPF_RAW_TRACEPOINT_OPEN, {raw_tracepoint={name="sys_enter", prog_fd=6}}, 16) = 7
```

kprobe 에 붙일 때의 `perf_event_open()` 과 `ioctl()` 두 번이 이 한 줄로 줄었다. perf 버퍼를 만드는 `perf_event_open()` 은 그대로 네 번 나온다. `sys_enter` 는 모든 시스템 콜이 지나가므로, 프로그램 첫머리에서 `execve`(x86-64 59번)만 남긴다.

### 연습 6 — opensnoop 의 BPF link

```
$ bpftool link list id 17
17: perf_event  prog 226
	tracepoint sys_enter_openat
	bpf_cookie 0
	pids opensnoop(4285)

$ bpftool prog list id 226
226: tracepoint  name tracepoint__syscalls__sys_enter_openat  tag faeb442ee60dc635  gpl run_time_ns 112396 run_cnt 198
```

link 의 `prog 226` 이 프로그램 목록의 id 와 같다. link 는 "이 이벤트에 이 프로그램이 붙어 있다"를 나타내는 커널 객체다.

### 연습 7 — link 에 핀 걸기

```bash
bpftool link pin id 17 /sys/fs/bpf/mylink
```

`opensnoop` 을 끝낸 뒤의 상태다.

| link | 남아 있음 | 파일을 열 때 실행 |
|---|---|---|
| 17 (핀 O) | link 와 프로그램 모두 O | O (`run_cnt` 220 → 221) |
| 19 (핀 X) | X | X |

연습 4 와 다른 점은 실행이 계속된다는 것이다. link 가 이벤트와의 연결과 프로그램을 함께 붙잡는다. 핀 파일을 지우면 둘 다 사라진다.

## 실행마다 달라지는 값

- 프로그램 · 맵 · link 의 id, PID, 메모리 주소는 실행마다 다르다.
- 러너 커널은 실행마다 바뀔 수 있다(aws · azure). 명령어 수 47 과 49, kprobe 의 `type` 8 은 두 커널에서 같았다.
- `execve` 입구에서 읽은 이름이라 `ls` 가 아니라 그것을 실행한 `bash` 가 찍힌다.
