#!/usr/bin/env bash
# sudo ./lab.sh — BTF 읽기와 vmlinux.h 만들기
# 결과는 out/<단계>.txt. 각 명령 앞에 "$ 명령" 줄을 남긴다.
set -u
cd "$(dirname "$0")"
OUT=out; mkdir -p "$OUT"
BPFTOOL=${BPFTOOL:-bpftool}
VMLINUX=/sys/kernel/btf/vmlinux

bpftool() { "$BPFTOOL" "$@"; }
run() {   # run <파일> <명령...>
  local f=$1; shift
  { echo "\$ $*"; eval "$*" 2>&1; echo; } >> "$OUT/$f.txt"
}
note() { echo "# $2" >> "$OUT/$1.txt"; }
wait_ready() { for _ in $(seq 120); do grep -q "^ready" "$1" 2>/dev/null && return 0; sleep 0.5; done; echo "ready X: $1"; cat "$1"; return 1; }
json() { python3 -c "import json,sys; d=json.load(sys.stdin); d=d[0] if isinstance(d, list) else d; print(d$1)"; }

# 0. 커널 BTF 가 있는가
run env "grep CONFIG_DEBUG_INFO_BTF= /boot/config-\$(uname -r)"
run env "ls -l $VMLINUX"
run env "ls /sys/kernel/btf | wc -l"
run env "ls /sys/kernel/btf | head -5"

# 1. 예제가 도는 동안 BTF 목록과 프로그램 정보
strace -e trace=bpf -o "$OUT/raw.strace" python3 -u hello_config.py > "$OUT/hello.txt" 2>&1 & SP=$!
wait_ready "$OUT/hello.txt"
PROG=$(bpftool prog show name hello -j | json '["id"]')
BTF=$(bpftool prog show name hello -j | json '["btf_id"]')
CFG=$(bpftool map show name config -j | json '["id"]')
run list "bpftool btf list"
run list "bpftool prog show name hello"
run list "bpftool map show name config"
run list "bpftool map show id $CFG -j"
echo "prog=$PROG btf=$BTF config=$CFG" >> "$OUT/ids.txt"

# 2. BTF 내용 — 전체, 맵 하나, 프로그램 하나
run dump "bpftool btf dump id $BTF"
run dump "bpftool btf dump id $BTF | grep -c '^\['"
run dump_map "bpftool btf dump map name config"
run dump_map "bpftool btf dump map name config key"
run dump_map "bpftool btf dump map name config value"
run dump_prog "bpftool btf dump prog id $PROG"

# 3. 맵 내용 — BTF 가 있는 config, BTF 가 없는 맵
run pretty "bpftool map dump name config"
bpftool map create /sys/fs/bpf/nobtf type hash key 4 value 12 entries 4 name nobtf
run pretty "bpftool map update pinned /sys/fs/bpf/nobtf key hex 00 00 00 00 value hex 48 65 79 20 72 6f 6f 74 21 00 00 00"
run pretty "bpftool map show pinned /sys/fs/bpf/nobtf"
run pretty "bpftool map dump pinned /sys/fs/bpf/nobtf"
rm -f /sys/fs/bpf/nobtf

# 연습 1. btf dump map · prog — 대상을 고르는 여러 방법
TAG=$(bpftool prog show name hello -j | json '["tag"]')
bpftool map pin id $CFG /sys/fs/bpf/config
bpftool prog pin id $PROG /sys/fs/bpf/hello
for sel in "id $CFG" "name config" "pinned /sys/fs/bpf/config"; do
  run ex1_map "bpftool btf dump map $sel | md5sum"
done
run ex1_map "bpftool btf dump map id $CFG kv"
run ex1_map "bpftool btf dump map id $CFG all"
for sel in "id $PROG" "name hello" "tag $TAG" "pinned /sys/fs/bpf/hello"; do
  run ex1_prog "bpftool btf dump prog $sel | md5sum"
done
run ex1_prog "bpftool btf dump prog id $PROG | grep -c '^\['"
run ex1_prog "bpftool btf dump id $BTF | md5sum"
run ex1_prog "bpftool btf dump prog id $PROG format c | head -20"
rm -f /sys/fs/bpf/config /sys/fs/bpf/hello

pkill -TERM -P "$SP"; wait "$SP" 2>/dev/null; sleep 1
grep -E '^bpf\(BPF_(BTF_LOAD|MAP_CREATE)' "$OUT/raw.strace" | sed -E 's/btf="[^"]*"/btf="…"/' > "$OUT/strace_btf.txt"
rm -f "$OUT/raw.strace"

# 4. 커널 BTF 의 바이트와 크기
run raw "xxd -l 32 $VMLINUX"
run raw "bpftool btf dump file $VMLINUX | grep -c '^\['"
run raw "bpftool btf dump file $VMLINUX | grep -E \"^\[[0-9]+\] STRUCT 'task_struct' \""
TS=$(bpftool btf dump file $VMLINUX | grep -E "^\[[0-9]+\] STRUCT 'task_struct' " | head -1 | grep -oE '^\[[0-9]+\]' | tr -d '[]')
run raw "bpftool btf dump file $VMLINUX | awk '/^\[$TS\] STRUCT/{s=1;print;next} s&&/^\[/{exit} s' | grep -E \"'(pid|tgid|comm|real_parent)' \""
run raw "bpftool btf dump file $VMLINUX | grep -E \"^\[[0-9]+\] (TYPEDEF '(u32|__u32)'|INT 'unsigned int')\""

# 5. vmlinux.h 만들기
run hdr "bpftool btf dump file $VMLINUX format c > vmlinux.h"
run hdr "ls -l vmlinux.h"
run hdr "wc -l vmlinux.h"
run hdr "head -6 vmlinux.h"
run hdr "grep -nE '^typedef (unsigned int __u32|__u32 u32);' vmlinux.h"
run hdr "grep -n '^struct task_struct {' vmlinux.h"
L=$(grep -n '^struct task_struct {' vmlinux.h | cut -d: -f1)
run hdr "awk -v L=$L 'NR>=L && /^};/{exit} NR>=L' vmlinux.h | grep -nE '\\<(pid|comm)(\\[|;)'"
run hdr "tail -4 vmlinux.h"

# 6. 빈칸(패딩) — 직접 만든 구조체
run pad "clang -g -O2 -target bpf -c pad.bpf.c -o pad.bpf.o"
run pad "bpftool btf dump file pad.bpf.o"
run pad "pahole -C something pad.bpf.o"

# 연습 2. 같은 프로그램의 BTF — .o 파일과 커널에 올린 뒤
run ex2 "bpftool prog load pad.bpf.o /sys/fs/bpf/pad"
run ex2 "bpftool prog show pinned /sys/fs/bpf/pad"
run ex2 "bpftool map show name pad.bss"
bpftool btf dump file pad.bpf.o > "$OUT/ex2_file.txt"
bpftool btf dump prog pinned /sys/fs/bpf/pad > "$OUT/ex2_prog.txt"
run ex2 "grep -c '^\[' $OUT/ex2_file.txt $OUT/ex2_prog.txt"
run ex2 "diff $OUT/ex2_file.txt $OUT/ex2_prog.txt"
run ex2 "bpftool btf dump map name pad.bss"
rm -f /sys/fs/bpf/pad

# 7. 다른 커널의 BTF — BTFHub 에서 받은 Ubuntu 20.04 커널 5.4 의 task_struct
HUB=https://github.com/aquasecurity/btfhub-archive/raw/main/ubuntu/20.04/x86_64/5.4.0-91-generic.btf.tar.xz
mkdir -p /tmp/btfhub && curl -fsSL "$HUB" -o /tmp/btfhub/k.tar.xz && tar -C /tmp/btfhub -xJf /tmp/btfhub/k.tar.xz
OLD=$(ls /tmp/btfhub/*.btf | head -1)
run hub "ls -l $OLD"
run hub "bpftool btf dump file $OLD | grep -c '^\['"
run hub "bpftool btf dump file $OLD | grep -E \"^\[[0-9]+\] STRUCT 'task_struct' \""
TS2=$(bpftool btf dump file "$OLD" | grep -E "^\[[0-9]+\] STRUCT 'task_struct' " | head -1 | grep -oE '^\[[0-9]+\]' | tr -d '[]')
run hub "bpftool btf dump file $OLD | awk '/^\[$TS2\] STRUCT/{s=1;print;next} s&&/^\[/{exit} s' | grep -E \"'(pid|tgid|comm|real_parent)' \""

rm -f vmlinux.h pad.bpf.o
sed -i -E 's/provjobd[0-9]*/(러너 에이전트)/g' "$OUT"/*.txt
echo "lab done"
