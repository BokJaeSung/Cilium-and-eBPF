#!/usr/bin/env bash
# sudo ./lab.sh — 컴파일 → 로드 → 확인 → XDP 부착 → 실행 → 맵 → 떼기 → 내리기
# 결과는 out/<단계>.txt. 각 명령 앞에 "$ 명령" 줄을 남긴다.
set -u
cd "$(dirname "$0")"
OUT=out; mkdir -p "$OUT"
BPFTOOL=${BPFTOOL:-bpftool}
TR=/sys/kernel/tracing/trace_pipe

run() {   # run <파일> <명령...>
  local f=$1; shift
  { echo "\$ $*"; eval "$*" 2>&1; echo; } >> "$OUT/$f.txt"
}
bpftool() { "$BPFTOOL" "$@"; }

# 0. 정리 (재실행 대비)
rm -f /sys/fs/bpf/hello /sys/fs/bpf/hello_nog /sys/fs/bpf/hello_func /sys/fs/bpf/abort
ip netns del lab 2>/dev/null; ip link del veth0 2>/dev/null

# 1. 컴파일과 오브젝트 파일
run compile "make -s clean all && ls *.o"
run compile "file hello.bpf.o"
run sections "llvm-objdump -h hello.bpf.o"
run objdump "llvm-objdump -S hello.bpf.o"

# 1-1. 로드 한 번이 부르는 bpf() 시스템 콜 (순서 기록용, 핀은 바로 지운다)
strace -f -e trace=bpf -o "$OUT/strace_load.txt" "$BPFTOOL" prog load hello.bpf.o /sys/fs/bpf/hello_st
rm -f /sys/fs/bpf/hello_st

# 2. 로드와 핀
run load "bpftool prog load hello.bpf.o /sys/fs/bpf/hello"
run load "ls /sys/fs/bpf"
run show "bpftool prog list name hello"
run show "bpftool prog show name hello --pretty"
ID=$(bpftool prog show name hello -j | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')
TAG=$(bpftool prog show name hello -j | python3 -c 'import json,sys; print(json.load(sys.stdin)["tag"])')
run show "bpftool prog show tag $TAG"
run show "bpftool prog show pinned /sys/fs/bpf/hello"

# 3. 검증 · JIT 뒤의 모습
run xlated "bpftool prog dump xlated name hello"
run jited  "bpftool prog dump jited name hello"

# 4. veth 한 쌍 — 러너의 eth0 대신 여기에 붙인다
ip netns add lab
ip link add veth0 type veth peer name veth1 netns lab
ip addr add 10.10.0.1/24 dev veth0; ip link set veth0 up
ip -n lab addr add 10.10.0.2/24 dev veth1; ip -n lab link set veth1 up; ip -n lab link set lo up

# 5. XDP 에 부착
run attach "bpftool net attach xdp id $ID dev veth0" || true
grep -q "veth0" <(bpftool net list) || run attach "bpftool net attach xdpgeneric id $ID dev veth0"
run attach "bpftool net list"
run attach "ip link show dev veth0"

# 6. 패킷을 보내고 trace_pipe 읽기
timeout 5 cat "$TR" > "$OUT/trace.txt" & TP=$!
sleep 1
run ping "ip netns exec lab ping -c 5 -i 0.2 10.10.0.1"
wait $TP

# 7. 전역 변수 = 맵
run maps "bpftool prog show name hello"
for m in $(bpftool prog show name hello -j | python3 -c 'import json,sys; print(*json.load(sys.stdin)["map_ids"])'); do
  run maps "bpftool map show id $m"
done
run maps "bpftool map dump name hello.bss"
run maps "bpftool map dump name hello.rodata"

# 8. 떼기
run detach "bpftool net detach xdp dev veth0"
grep -q "veth0" <(bpftool net list) && run detach "bpftool net detach xdpgeneric dev veth0"
run detach "bpftool net list"
run detach "bpftool prog show name hello"

# 9. 내리기
run unload "rm /sys/fs/bpf/hello"
sleep 1
run unload "bpftool prog show name hello"
run unload "ls /sys/fs/bpf"

# 10. -g 없이 컴파일한 것 — BTF 없는 맵 내용
run nog "bpftool prog load hello-nog.bpf.o /sys/fs/bpf/hello_nog"
run nog "bpftool prog show pinned /sys/fs/bpf/hello_nog"
for m in $(bpftool prog show pinned /sys/fs/bpf/hello_nog -j | python3 -c 'import json,sys; print(*json.load(sys.stdin)["map_ids"])'); do
  run nog "bpftool map dump id $m"
done
rm /sys/fs/bpf/hello_nog

# 11. BPF to BPF 호출
run func "bpftool prog load hello-func.bpf.o /sys/fs/bpf/hello_func"
run func "bpftool prog list name hello"
run func "bpftool prog dump xlated name hello"
rm /sys/fs/bpf/hello_func

# 12. 연습 4 — 0 을 돌려주는 XDP. veth 에서만 해 본다
run abort "bpftool prog load hello-abort.bpf.o /sys/fs/bpf/abort"
AID=$(bpftool prog show name abort_all -j | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')
run abort "bpftool net attach xdp id $AID dev veth0" || true
grep -q "veth0" <(bpftool net list) || run abort "bpftool net attach xdpgeneric id $AID dev veth0"
run abort "ip netns exec lab ping -c 3 -W 1 10.10.0.1"
run abort "bpftool net detach xdp dev veth0; bpftool net detach xdpgeneric dev veth0 2>/dev/null; true"
run abort "ip netns exec lab ping -c 3 -W 1 10.10.0.1"
rm /sys/fs/bpf/abort

# 13. 연습 1 — bpftool 대신 ip 명령으로 로드하고 붙이기 (핀을 걸지 않는다)
run ex1 "ip link set dev veth0 xdp obj hello.bpf.o sec xdp"
run ex1 "ip link show dev veth0"
run ex1 "bpftool net list dev veth0"
run ex1 "bpftool prog list name hello"
run ex1 "ls /sys/fs/bpf"
run ex1 "ip link set dev veth0 xdp off"
sleep 1
run ex1 "ip link show dev veth0"
run ex1 "bpftool prog list name hello"

# 14. 연습 2, 3 — 02편의 BCC 예제를 띄워 놓고 bpftool 로 들여다보기
bcc_start() {
  python3 -u "../ch02/$1" > /tmp/bcc.txt 2>&1 & BP=$!
  for _ in $(seq 120); do grep -q "^ready" /tmp/bcc.txt && return; sleep 0.5; done
  cat /tmp/bcc.txt
}
bcc_stop() { kill -INT $BP; sleep 1; kill -9 $BP 2>/dev/null; wait $BP 2>/dev/null; rm -f /tmp/bcc.txt; }

bcc_start hello_map.py
run ex2 "bpftool prog show name hello"
run ex2 "bpftool prog dump xlated name hello"
run ex2 "bpftool prog dump jited name hello"
bcc_stop
run ex2 "bpftool prog show name hello"

bcc_start hello_tail.py
for n in hello ignore_nr hello_exec hello_timer; do run ex3 "bpftool prog list name $n"; done
run ex3 "bpftool map dump name syscall | grep -v 'No such'"
run ex3_xlated "bpftool prog dump xlated name hello"
bcc_stop

ip netns del lab
echo "lab done"
