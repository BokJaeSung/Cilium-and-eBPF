#!/usr/bin/env bash
# sudo ./lab.sh — bpf() 시스템 콜 기록과 연습 1~7
# 결과는 out/<단계>.txt. 각 명령 앞에 "$ 명령" 줄을 남긴다.
set -u
cd "$(dirname "$0")"
OUT=out; mkdir -p "$OUT"
BPFTOOL=${BPFTOOL:-bpftool}
OPENSNOOP=${OPENSNOOP:-opensnoop}
CALLS=bpf,perf_event_open,ioctl,mmap,poll,ppoll,epoll_create1,epoll_ctl,epoll_wait,epoll_pwait

bpftool() { "$BPFTOOL" "$@"; }
run() {   # run <파일> <명령...>
  local f=$1; shift
  { echo "\$ $*"; eval "$*" 2>&1; echo; } >> "$OUT/$f.txt"
}
note() { echo "# $2" >> "$OUT/$1.txt"; }
wait_ready() { for _ in $(seq 120); do grep -q "^ready" "$1" 2>/dev/null && return 0; sleep 0.5; done; echo "ready X: $1"; cat "$1"; return 1; }
start() {   # start <스크립트> <출력 파일> → PID
  : > "$OUT/$2"
  python3 -u "$1" >> "$OUT/$2" 2>&1 & PID=$!   # 중간에 표시 줄을 끼워 넣으므로 이어 쓰기
  wait_ready "$OUT/$2"
}
stop() { kill -TERM "$1" 2>/dev/null; wait "$1" 2>/dev/null; sleep 1; }
trigger() {   # execve 를 일으킨다: root, runner(1001), daemon(1)
  ls / > /dev/null; sudo -u runner true; sudo -u daemon true; sleep 0.5
}
traced() {   # traced <스크립트> <이름> — strace 아래에서 돌리고 필요한 줄만 남긴다
  strace -e trace=$CALLS -o "$OUT/raw.strace" python3 -u "$1" > "$OUT/$2.txt" 2>&1 & local sp=$!
  wait_ready "$OUT/$2.txt"; trigger
  pkill -TERM -P "$sp"; wait "$sp" 2>/dev/null; sleep 1
  grep -E '^bpf\(|^perf_event_open|PERF_EVENT_IOC|^mmap.*MAP_SHARED, [0-9]+|^p?poll|^epoll' "$OUT/raw.strace" \
    | grep -v 'PROT_READ, MAP_SHARED, 3, 0)' > "$OUT/strace_$2.txt"   # 파이썬이 여는 로캘 파일은 뺀다
  rm "$OUT/raw.strace"
}
prog_field() {   # prog_field <id> <필드>
  bpftool prog show id "$1" -j 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin).get(sys.argv[1], 0))' "$2"
}
prog_id() { bpftool prog show name "$1" -j | python3 -c 'import json,sys; d=json.load(sys.stdin); d=d[0] if isinstance(d, list) else d; print(d["id"])'; }

rm -f /sys/fs/bpf/hi /sys/fs/bpf/mylink
sysctl -q kernel.bpf_stats_enabled=1        # run_cnt(실행 횟수)를 세게 한다

# 0. 본문 — perf 버퍼, 링 버퍼가 부르는 시스템 콜
run env "nproc"
run env "cat /sys/bus/event_source/devices/kprobe/type"
traced hello_config.py perf
traced hello_ring_config.py ring

# 1. insn_cnt 와 xlated 명령어 수
start hello_config.py ex1_prog.txt
grep -oE 'prog_type=BPF_PROG_TYPE_KPROBE, insn_cnt=[0-9]+' "$OUT/strace_perf.txt" | tail -1 >> "$OUT/ex1.txt"
ID=$(prog_id hello)
run ex1 "bpftool prog show name hello"
run ex1 "bpftool prog dump xlated name hello"
echo "bytes_xlated / 8 = $(( $(prog_field "$ID" bytes_xlated) / 8 ))" >> "$OUT/ex1.txt"
stop "$PID"

# 2. config 맵이 둘일 때 bpftool 이 부르는 시스템 콜
start hello_config.py ex2_a.txt; A=$PID
start hello_config.py ex2_b.txt; B=$PID
run ex2 "bpftool map show name config"
run ex2 "bpftool map dump name config"
strace -e trace=bpf -o "$OUT/strace_ex2.txt" "$BPFTOOL" map dump name config > /dev/null
stop "$A"; stop "$B"

# 3. 도는 중에 맵 값 바꾸기
start hello_config.py ex3_events.txt
trigger
echo "--- map update" >> "$OUT/ex3_events.txt"
run ex3 "bpftool map dump name config"
run ex3 "bpftool map update name config key hex e9 03 00 00 value hex 48 69 20 74 68 65 72 65 00 00 00 00"
run ex3 "bpftool map dump name config"
sleep 0.5; echo "--- updated" >> "$OUT/ex3_events.txt"
trigger
stop "$PID"

# 4. 프로그램 핀
start hello_config.py ex4_nopin.txt
run ex4 "bpftool prog list name hello"
stop "$PID"
note ex4 "핀 없이 파이썬을 끝낸 뒤"
run ex4 "bpftool prog list name hello"

start hello_config.py ex4_pin.txt
ID=$(prog_id hello)
run ex4 "bpftool prog pin name hello /sys/fs/bpf/hi"
trigger
stop "$PID"
note ex4 "핀을 걸고 파이썬을 끝낸 뒤"
run ex4 "bpftool prog list name hello"
R1=$(prog_field "$ID" run_cnt); trigger; R2=$(prog_field "$ID" run_cnt)
echo "run_cnt: execve 전 $R1, 후 $R2" >> "$OUT/ex4.txt"
run ex4 "rm /sys/fs/bpf/hi"; sleep 1
run ex4 "bpftool prog list name hello"

# 5. raw tracepoint
traced hello_raw.py raw

# 6. opensnoop 의 BPF link
"$OPENSNOOP" > /dev/null 2>&1 & OP=$!
for _ in $(seq 40); do bpftool link show 2>/dev/null | grep -q "opensnoop(" && break; sleep 0.5; done
cat /etc/hostname > /dev/null; sleep 1
# opensnoop 의 link 만: openat 입구(핀을 걸 것)와 openat 출구(비교용)
read -r LID LPROG OLID OPROG < <(bpftool link show -j | python3 -c '
import json, sys
l = [x for x in json.load(sys.stdin) if any(p["comm"] == "opensnoop" for p in x.get("pids", []))]
pick = lambda tp: next(x for x in l if tp in json.dumps(x).replace("\"", " ").split())
a, b = pick("sys_enter_openat"), pick("sys_exit_openat")
print(a["id"], a["prog_id"], b["id"], b["prog_id"])')
run ex6 "bpftool link list id $LID"
run ex6 "bpftool link list id $OLID"
run ex6 "bpftool prog list id $LPROG"
run ex6 "bpftool prog list id $OPROG"

# 7. link 핀
run ex7 "bpftool link pin id $LID /sys/fs/bpf/mylink"
kill -TERM "$OP"; wait "$OP" 2>/dev/null; sleep 1
note ex7 "opensnoop 을 끝낸 뒤"
run ex7 "pgrep -c opensnoop"
run ex7 "bpftool link list id $LID"
run ex7 "bpftool prog list id $LPROG"
note ex7 "핀을 걸지 않은 link"
run ex7 "bpftool link list id $OLID"
R1=$(prog_field "$LPROG" run_cnt); cat /etc/hostname > /dev/null; sleep 0.5; R2=$(prog_field "$LPROG" run_cnt)
echo "run_cnt: 파일 열기 전 $R1, 후 $R2" >> "$OUT/ex7.txt"
run ex7 "rm /sys/fs/bpf/mylink"; sleep 1
run ex7 "bpftool link list id $LID"
run ex7 "bpftool prog list id $LPROG"

sysctl -q kernel.bpf_stats_enabled=0
sed -i -E 's/provjobd[0-9]*/(러너 에이전트)/g' "$OUT"/*.txt   # 러너 내부 프로세스 이름은 남기지 않는다
echo "lab done"
