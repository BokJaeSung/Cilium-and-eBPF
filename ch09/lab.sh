#!/usr/bin/env bash
# sudo ./lab.sh — 9장: seccomp, 시스템 콜 기록, 경로 바꿔치기(TOCTOU), LSM, 종료 신호
set -u
cd "$(dirname "$0")"
OUT=$PWD/out; mkdir -p "$OUT"
export BPFTOOL=${BPFTOOL:-bpftool}
CF="-target bpf -D __TARGET_ARCH_x86 -I/usr/include/x86_64-linux-gnu -O2 -g -fms-extensions -Wno-microsoft-anon-tag -Wno-missing-declarations"
P=/sys/fs/bpf/ch09; CG=/sys/fs/cgroup/ch09-app
bpftool() { "$BPFTOOL" "$@"; }
run() { local f=$1; shift; echo "[$f] $*" | cut -c1-140; { echo "\$ $*"; eval "$*" 2>&1; echo; } >> "$OUT/$f.txt"; }
attach() { rm -rf $P; mkdir -p $P/prog $P/map; bpftool prog loadall $1.bpf.o $P/prog pinmaps $P/map autoattach; }
detach() { rm -rf $P; sleep 0.2; }

bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h
for f in *.bpf.c; do clang $CF -c "$f" -o "${f%.c}.o" & done; wait   # 동시에 컴파일
for f in *.bpf.c; do [ -s "${f%.c}.o" ] || { echo "컴파일 실패: $f"; exit 1; }; done
gcc -O2 -o seccomp seccomp.c && gcc -O2 -o jail jail.c && gcc -O2 -pthread -o swap swap.c \
  && gcc -O2 -o reader reader.c && gcc -O2 -o watcher watcher.c -lbpf || exit 1
mkdir -p /t; echo memo > /t/memo.txt; echo priv > /t/priv.txt

# --- 1. seccomp
run seccomp "./seccomp strict; echo \"종료 코드 \$?\""
run seccomp "./seccomp filter"

# --- 2. eBPF 로 기록 → seccomp 규칙 → 디스크가 꽉 찬 날
in_cg() { mkdir -p $CG; bash -c 'echo $$ > '$CG'/cgroup.procs; exec "$@"' _ "$@"; }
profile() { bpftool -j map dump pinned $P/map/seen | python3 profile.py "$(stat -c %i $CG)" "$OUT/$1"; }
mkdir -p /full; mount -t tmpfs -o size=16k tmpfs /full
attach record || exit 1
run record "in_cg python3 app.py /t/data"
run record "profile normal"
detach
run record "./jail $OUT/normal.nr python3 app.py /t/data   # 기록한 것만 허용"
run record "python3 app.py /full/data                      # 규칙 없음, 디스크 가득"
run record "./jail $OUT/normal.nr python3 app.py /full/data   # 기록한 것만 허용, 디스크 가득"
attach record
run record "in_cg python3 app.py /t/data; in_cg python3 app.py /full/data"
run record "profile both"
detach
run record "./jail $OUT/both.nr python3 app.py /full/data   # 두 경우를 모두 기록한 규칙"

# --- 3. 경로 바꿔치기
results() {
  bpftool -j map dump pinned $P/map/result | python3 -c '
import json, sys
s = lambda b: b if isinstance(b, str) else bytes(int(x, 0) if isinstance(x, str) else x for x in b).split(b"\0")[0].decode()
for e in sorted(json.load(sys.stdin), key=lambda e: -e["formatted"]["value"]):
    k = e["formatted"]["key"]
    print("%7d번  입구 %-9s fd_install %-9s 출구 %-9s" % (e["formatted"]["value"], s(k["enter"]), s(k["install"]), s(k["exit"])))'
}
attach toctou || exit 1
run toctou "./swap 100000"
run toctou "results"
detach; attach toctou
run toctou "./swap 100000 attack"
run toctou "results"
detach

# --- 4. LSM (러너의 커널 그대로)
bash lsm.sh runner

# --- 5. 종료 신호: 유저 공간 kill 과 bpf_send_signal
leak() {
  rm -f /t/leak; touch /t/leak; local killed=0
  for i in $(seq 200); do ./reader /t/leak; [ $? = 137 ] && killed=$((killed+1)); done 2>/dev/null
  echo "200번 실행: 읽어서 저장 $(grep -c step1 /t/leak), 0.05초 뒤 두 번째 저장 $(grep -c step2 /t/leak), 종료당함 $killed"
}
run signal "leak   # 아무것도 안 붙임"
attach notify || exit 1
./watcher $P/map/events & W=$!; sleep 0.5
run signal "leak   # 비동기: 알림을 받고 유저 공간에서 kill"
kill $W; detach
attach kill || exit 1
run signal "leak   # 동기: 커널 안에서 bpf_send_signal(9)"
run signal "cat /t/priv.txt   # reader 가 아닌 프로그램"
detach
umount /full
