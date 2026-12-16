#!/usr/bin/env bash
# sudo ./lab.sh — 검증기를 일부러 실패시키며 로그를 모은다
# 실험마다 out/v_<이름>.txt 에 컴파일·로드 전체 출력, out/<묶음>.txt 에 요약을 남긴다
set -u
cd "$(dirname "$0")"
OUT=out; mkdir -p "$OUT"
BPFTOOL=${BPFTOOL:-bpftool}
ARCH=$(uname -m | sed 's/x86_64/x86/;s/aarch64/arm64/')
INC=/usr/include/$(uname -m)-linux-gnu
CF="-target bpf -D __TARGET_ARCH_$ARCH -I$INC -Wall -Wno-pointer-arith -O2 -g"

bpftool() { "$BPFTOOL" "$@"; }
run() { local f=$1; shift; { echo "\$ $*"; eval "$*" 2>&1; echo; } >> "$OUT/$f.txt"; }

bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h

# v 이름 [clang 옵션...] — 컴파일하고 bpftool 로 로드해 본다. 실패하면 libbpf 가 검증기 로그를 붙여 준다
v() {
  local n=$1; shift
  local f="$OUT/v_$n.txt"
  { echo "\$ clang $CF $* -c verifier.bpf.c -o v_$n.o"; clang $CF "$@" -c verifier.bpf.c -o "v_$n.o" 2>&1; echo "clang rc=$?"; } > "$f"
  { echo "\$ bpftool prog load v_$n.o /sys/fs/bpf/v_$n"; bpftool prog load "v_$n.o" "/sys/fs/bpf/v_$n" 2>&1; echo "load rc=$?"; } >> "$f"
  rm -f "/sys/fs/bpf/v_$n"
}
# 검증기 로그의 마지막 부분과 결과만 뽑는다
tailog() { local n=$1 k=${2:-14}; grep -B"$k" -m1 -- '-- END PROG LOAD LOG --' "$OUT/v_$n.txt" | grep -v -- '-- END'; grep -E 'rc=' "$OUT/v_$n.txt"; }

# 0. 통과하는 기본 프로그램 — 로그 모양 보기
v base
run base "grep -E 'rc=' $OUT/v_base.txt"
bpftool -d prog load v_base.o /sys/fs/bpf/v_base > "$OUT/v_base_d.txt" 2>&1; rm -f /sys/fs/bpf/v_base
run base "grep -cE '^[0-9]+: ' $OUT/v_base_d.txt"
run base "grep -m1 -B2 -A12 '^; data.counter = c;' $OUT/v_base_d.txt"
run base "grep -E '^processed ' $OUT/v_base_d.txt"
run base "llvm-objdump -d --no-show-raw-insn v_base.o | grep -cE '^ +[0-9]+:'"

# 0-1. 흐름 그래프 (Visualizing Control Flow)
bpftool prog load v_base.o /sys/fs/bpf/v_base > /dev/null 2>&1
run visual "bpftool prog dump xlated pinned /sys/fs/bpf/v_base visual > $OUT/hello.dot; wc -l < $OUT/hello.dot"
run visual "grep -cE '^\s+fn_0_bb_[0-9]+ \[' $OUT/hello.dot"
rm -f /sys/fs/bpf/v_base

# 1. 헬퍼 — 프로그램 종류마다 쓸 수 있는 헬퍼가 다르다
v xdp_sec -DHELLO_SEC='"xdp"'
run helper "tailog xdp_sec 6"
v xdp_pid -DXDP_PID
run helper "tailog xdp_pid 6"
v xdp_uid -DXDP_UID
run helper "tailog xdp_uid 6"
v xdp_comm -DXDP_COMM
run helper "tailog xdp_comm 6"
v xdp_task -DXDP_TASK
run helper "tailog xdp_task 6"
v xdp_pru -DXDP_PRU
run helper "tailog xdp_pru 6"
v xdp_signal -DXDP_SIGNAL
run helper "tailog xdp_signal 6"
v kp_xdp -DKP_XDP_HELPER
run helper "tailog kp_xdp 6"

# 2. 헬퍼 인자
v bad_map_arg -DBAD_MAP_ARG
run arg "grep -E 'incompatible|warning' $OUT/v_bad_map_arg.txt | head -3"
run arg "tailog bad_map_arg 8"

# 3. 라이선스
v license -DLICENSE_STR='"Proprietary"'
run license "tailog license 6"

# 4. 메모리 — 패킷
v pkt_end -DPKT_END_MOVE
run pkt "tailog pkt_end 6"
v pkt_nocheck -DPKT_READ -DPKT_NO_CHECK
run pkt "tailog pkt_nocheck 8"
v pkt_ok -DPKT_READ
run pkt "tailog pkt_ok 2"
bpftool -d prog load v_pkt_ok.o /sys/fs/bpf/v_pkt_ok > "$OUT/v_pkt_ok_d.txt" 2>&1; rm -f /sys/fs/bpf/v_pkt_ok
run pkt "grep -A3 -m1 '^; if ((void \*)(eth + 1) > data_end)' $OUT/v_pkt_ok_d.txt"
run pkt "grep -m2 -B1 -A2 '^; bpf_printk(\"proto' $OUT/v_pkt_ok_d.txt"

# 5. 메모리 — 배열 (전역 변수 = 맵 값, 지역 변수 = 스택)
v array -DARRAY_OFF_BY_ONE
run array "tailog array 16"
v stack -DSTACK_OFF_BY_ONE
run array "tailog stack 8"

# 6. 메모리 — NULL 확인
v null -DNO_NULL_CHECK
run null "tailog null 10"

# 7. 컨텍스트
v ctx -DCTX_COMMON
run ctx "tailog ctx 6"

# 8. 루프
v loop_ok -DLOOP_OK
run loop "llvm-objdump -d --no-show-raw-insn v_loop_ok.o | awk '/<xdp_hello>:/{s=1} s' | grep -cE '^ +[0-9]+:'"
run loop "llvm-objdump -d --no-show-raw-insn v_loop_ok.o | awk '/<xdp_hello>:/{s=1} s' | grep -E 'goto|call'"
bpftool -d prog load v_loop_ok.o /sys/fs/bpf/v_loop_ok > "$OUT/v_loop_ok_d.txt" 2>&1; rm -f /sys/fs/bpf/v_loop_ok
run loop "grep -c 'call bpf_trace_printk' $OUT/v_loop_ok_d.txt"
awk "/prog 'xdp_hello': -- BEGIN/{s=1} /-- END PROG LOAD LOG/{if(s)exit} s" "$OUT/v_loop_ok_d.txt" > "$OUT/v_loop_ok_xdp.txt"
run loop "grep -E '^(5: \\(bf\\) r3 = r7|11: \\(15\\)|12: \\(05\\)|13: )' $OUT/v_loop_ok_xdp.txt | head -24"
run loop "grep -c '^5: (bf) r3 = r7' $OUT/v_loop_ok_xdp.txt"
run loop "grep -E '^processed ' $OUT/v_loop_ok_d.txt"
v loop_unroll -DLOOP_UNROLL
run loop "llvm-objdump -d --no-show-raw-insn v_loop_unroll.o | awk '/<xdp_hello>:/{s=1} s' | grep -cE '^ +[0-9]+:'"
run loop "llvm-objdump -d --no-show-raw-insn v_loop_unroll.o | awk '/<xdp_hello>:/{s=1} s' | grep -cE 'call'"
v loop_bad -DLOOP_BAD
run loop "tailog loop_bad 6"
v loop_helper -DLOOP_HELPER
run loop "tailog loop_helper 2"
bpftool -d prog load v_loop_helper.o /sys/fs/bpf/v_loop_helper > "$OUT/v_loop_helper_d.txt" 2>&1; rm -f /sys/fs/bpf/v_loop_helper
run loop "grep -E '^processed ' $OUT/v_loop_helper_d.txt"

# 9. 반환값
v noret -DNO_RETURN -DNO_PRINTK
run ret "grep -E 'warning' $OUT/v_noret.txt | head -2"
run ret "llvm-objdump -d --no-show-raw-insn v_noret.o | awk '/<xdp_hello>:/{s=1} s&&NF' | head -8"
run ret "tailog noret 6"
v noret_printk -DNO_RETURN
run ret "llvm-objdump -d --no-show-raw-insn v_noret_printk.o | awk '/<xdp_hello>:/{s=1} s&&NF' | tail -4"
run ret "tailog noret_printk 2"

# 10. 닿지 않는 명령
v unreach -DUNREACHABLE
run unreach "tailog unreach 4"

rm -f vmlinux.h *.o
sed -i -E 's/provjobd[0-9]*/(러너 에이전트)/g' "$OUT"/*.txt
echo "lab done"
