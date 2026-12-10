#!/usr/bin/env bash
# sudo ./lab.sh — libbpf + CO-RE 로 hello-buffer-config 를 빌드하고 돌린다 (연습 3~6 포함)
# 결과는 out/<단계>.txt. 각 명령 앞에 "$ 명령" 줄을 남긴다.
set -u
cd "$(dirname "$0")"
OUT=out; mkdir -p "$OUT"
BPFTOOL=${BPFTOOL:-bpftool}
U=${SUDO_USER:-runner}
ARCH=$(uname -m | sed 's/x86_64/x86/;s/aarch64/arm64/')
INC=/usr/include/$(uname -m)-linux-gnu
CF="-target bpf -D __TARGET_ARCH_$ARCH -I$INC -Wall -O2 -g"

bpftool() { "$BPFTOOL" "$@"; }
run() { local f=$1; shift; { echo "\$ $*"; eval "$*" 2>&1; echo; } >> "$OUT/$f.txt"; }
wait_ready() { for _ in $(seq 120); do grep -q "^ready" "$1" 2>/dev/null && return 0; sleep 0.25; done; echo "ready X: $1"; cat "$1"; return 1; }
trig() { "$@" > /dev/null 2>&1; }

# 0. 버전
run env "dpkg-query -W -f='\${Version}\n' libbpf-dev"
run env "$BPFTOOL version"
run env "grep -h LIBBPF_MAJOR_VERSION -A1 /usr/include/bpf/libbpf_version.h | tr -s ' '"

# 1. 컴파일 옵션 (-g, -O2, __TARGET_ARCH)
bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h
run build "clang $CF -c hello-buffer-config.bpf.c -o hello-buffer-config.bpf.o"
run build "ls -l hello-buffer-config.bpf.o"
run build "readelf -S hello-buffer-config.bpf.o | grep -cE '\.debug_'"
run build "llvm-strip -g hello-buffer-config.bpf.o"
run build "ls -l hello-buffer-config.bpf.o"
run build "readelf -S hello-buffer-config.bpf.o | grep -cE '\.debug_'"
run build "readelf -S hello-buffer-config.bpf.o | grep -E 'BTF'"
run noarch "clang -target bpf -I$INC -Wall -O2 -g -c hello-buffer-config.bpf.c -o /tmp/noarch.o 2>&1 | grep -E 'error' | head -3"
run o0 "clang -target bpf -D __TARGET_ARCH_$ARCH -I$INC -O0 -g -c hello-buffer-config.bpf.c -o /tmp/o0.o 2>&1 | grep -E 'error' | head -3"
run o0 "ls -l /tmp/o0.o"
run o0 "llvm-objdump -d /tmp/o0.o | grep -cE 'call'"
run o0 "bpftool prog load /tmp/o0.o /sys/fs/bpf/o0 2>&1 | grep -vE '^(;|[0-9]+:|\s*$)' | tail -8"
rm -f /sys/fs/bpf/o0

# 2. .o 안의 BTF 와 맵 정의
run obj "bpftool btf dump file hello-buffer-config.bpf.o | grep -c '^\['"
run obj "bpftool btf dump file hello-buffer-config.bpf.o | grep -E \"STRUCT 'data_t'|STRUCT 'user_msg_t'|FUNC 'hello'|DATASEC\""
run obj "bpftool btf dump file hello-buffer-config.bpf.o | grep -A4 \"STRUCT '(anon)' size=32 vlen=4\""
run obj "bpftool btf dump file hello-buffer-config.bpf.o | grep -E 'ARRAY .* nr_elems=(1|10240)$'"
run obj "llvm-objdump -d hello-buffer-config.bpf.o | head -40"

# 3. skeleton
run skel "bpftool gen skeleton hello-buffer-config.bpf.o > hello-buffer-config.skel.h"
run skel "wc -l hello-buffer-config.skel.h"
run skel "awk '/^struct hello_buffer_config_bpf \{/{s=1} s{print} s&&/^\};/{exit}' hello-buffer-config.skel.h"
run skel "grep -oE 'hello_buffer_config_bpf__[a-z_]+\(' hello-buffer-config.skel.h | sort -u"
run skel "grep -E '\*sz = [0-9]+;' hello-buffer-config.skel.h"
run skel "awk '/elf_bytes\(size_t/{f=1} f&&/return/{print substr(\$0,1,70); exit}' hello-buffer-config.skel.h"
run skel "cc -g -O2 -Wall -o hello-buffer-config hello-buffer-config.c -lbpf -lelf -lz"
run skel "cc -g -O2 -Wall -o find-map find-map.c -lbpf -lelf -lz"
run skel "cc -g -O2 -Wall -o manual-attach manual-attach.c -lbpf -lelf -lz"
run skel "ls -l hello-buffer-config"

# 연습 3. bpftool -d prog load 의 디버그 출력
bpftool -d prog load hello-buffer-config.bpf.o /sys/fs/bpf/hello > "$OUT/ex3_full.txt" 2>&1
run ex3 "wc -l < $OUT/ex3_full.txt"
run ex3 "grep -E 'libbpf: (elf: section|sec |license|map .*created|prog .*found program)' $OUT/ex3_full.txt | head -20"
run ex3 "grep -E 'CO-RE|relo #|patched' $OUT/ex3_full.txt"
run ex3 "bpftool prog show pinned /sys/fs/bpf/hello"
rm -f /sys/fs/bpf/hello

# 연습 4. 다른 커널의 vmlinux.h 로 빌드 → 로드할 때 위치가 바뀐다
HUB=https://github.com/aquasecurity/btfhub-archive/raw/main/ubuntu/20.04/x86_64/5.4.0-91-generic.btf.tar.xz
mkdir -p /tmp/btfhub k54 k70 && curl -fsSL "$HUB" -o /tmp/btfhub/k.tar.xz && tar -C /tmp/btfhub -xJf /tmp/btfhub/k.tar.xz
cp vmlinux.h k70/vmlinux.h
bpftool btf dump file /tmp/btfhub/5.4.0-91-generic.btf format c > k54/vmlinux.h
run ex4 "head -6 k54/vmlinux.h"
for k in k70 k54; do
  cp core_pid.bpf.c $k/   # "vmlinux.h" 는 소스 옆에서 먼저 찾으므로 헤더 폴더 안에서 빌드
  run ex4 "clang $CF -c $k/core_pid.bpf.c -o core_pid.$k.o 2>&1 | grep -v -E 'warning|^ *[0-9]* *\\||^ *\\^|warnings? generated'"
  run ex4 "llvm-objdump -d core_pid.$k.o | grep -E '\+= |call'"
done
for k in k70 k54; do
  bpftool -d prog load core_pid.$k.o /sys/fs/bpf/core_$k > "$OUT/ex4_$k.txt" 2>&1
  run ex4 "grep -E 'CO-RE relocating|relo #|patched' $OUT/ex4_$k.txt"
  run ex4 "bpftool prog dump xlated pinned /sys/fs/bpf/core_$k | grep -E '\+= |call'"
  rm -f /sys/fs/bpf/core_$k
done

# 4. 실행 — .o 파일을 치워도 실행 파일 하나로 돈다
mv hello-buffer-config.bpf.o /tmp/hidden.bpf.o
run run "ls hello-buffer-config.bpf.o"
./hello-buffer-config -t 5 > "$OUT/run_default.txt" 2>&1 & P=$!
wait_ready "$OUT/run_default.txt"
run run "bpftool prog show name hello"
run run "bpftool link show"
run run "bpftool map show | grep -A2 -E 'name (output|my_config|hello_bu)'"
trig /usr/bin/true; trig sudo -u "$U" /usr/bin/id
wait $P
run run "grep -E 'ready|/usr/bin/(true|id)' $OUT/run_default.txt"

# 4-1. open 과 load 사이에 전역 변수 바꾸기 / load 뒤에 바꾸기
./hello-buffer-config -m 'Hi there!' -t 4 > "$OUT/run_pre.txt" 2>&1 & P=$!
wait_ready "$OUT/run_pre.txt"; trig /usr/bin/true; wait $P
run open "grep -E 'open|ready|/usr/bin/true' $OUT/run_pre.txt"
./hello-buffer-config -l 'Late!' -t 7 > "$OUT/run_late.txt" 2>&1 & P=$!
wait_ready "$OUT/run_late.txt"; sleep 1; trig /usr/bin/true; sleep 4; trig /usr/bin/whoami; wait $P
run open "grep -E 'load|ready|/usr/bin/(true|whoami)' $OUT/run_late.txt"

# 연습 5. UID 별 메시지
./hello-buffer-config -c -t 5 > "$OUT/run_cfg.txt" 2>&1 & P=$!
wait_ready "$OUT/run_cfg.txt"
run ex5 "bpftool map dump name my_config"
trig /usr/bin/true; trig sudo -u "$U" /usr/bin/id
wait $P
run ex5 "grep -E 'my_config|ready|/usr/bin/(true|id)' $OUT/run_cfg.txt"
mv /tmp/hidden.bpf.o hello-buffer-config.bpf.o

# 5. 고정한 맵 찾기
run findmap "bpftool map create /sys/fs/bpf/findme type array key 4 value 32 entries 4 name findme"
run findmap "./find-map"
rm -f /sys/fs/bpf/findme
run findmap "./find-map"

# 연습 6. 섹션 이름 바꾸기, 직접 붙이기
run ex6 "clang $CF -DPROG_SEC='\"bokjaesung\"' -c hello-buffer-config.bpf.c -o wrong.bpf.o"
run ex6 "readelf -S wrong.bpf.o | grep -E 'bokjaesung'"
run ex6 "bpftool prog load wrong.bpf.o /sys/fs/bpf/wrong 2>&1 | grep -vE '^\s*$' | head -6"
rm -f /sys/fs/bpf/wrong
run ex6 "clang $CF -DPROG_SEC='\"kprobe\"' -c hello-buffer-config.bpf.c -o hello-kprobe.bpf.o"
./manual-attach hello-kprobe.bpf.o __x64_sys_execve > "$OUT/run_manual.txt" 2>&1 & P=$!
wait_ready "$OUT/run_manual.txt"; trig /usr/bin/true; wait $P
run ex6 "grep -E 'section|attached|ready|/usr/bin/true' $OUT/run_manual.txt"
# 연습 6 뒷부분 — 내가 고른 이벤트: mkdir 시스템 콜. pathname 이 첫 인자라 같은 프로그램이 그대로 읽는다
./manual-attach hello-kprobe.bpf.o __x64_sys_mkdir > "$OUT/run_mkdir.txt" 2>&1 & P=$!
wait_ready "$OUT/run_mkdir.txt"; trig mkdir /tmp/ebpf-ex6; trig sudo -u "$U" mkdir /tmp/ebpf-ex6-u; wait $P
rmdir /tmp/ebpf-ex6 /tmp/ebpf-ex6-u 2>/dev/null
run ex6 "grep -E 'section|attached|ready|ebpf-ex6' $OUT/run_mkdir.txt"

rm -rf vmlinux.h k54 k70 *.o *.skel.h hello-buffer-config find-map manual-attach
sed -i -E 's/provjobd[0-9]*/(러너 에이전트)/g' "$OUT"/*.txt
echo "lab done"
