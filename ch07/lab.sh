#!/usr/bin/env bash
# sudo ./lab.sh — 7장: 프로그램 타입과 부착 타입. 책 예제를 7.0 커널에서 돌리고 연습 1~5 를 한다
# 결과는 out/<단계>.txt. 각 명령 앞에 "$ 명령" 줄을 남긴다.
set -u
cd "$(dirname "$0")"
OUT=out; mkdir -p "$OUT"
BPFTOOL=${BPFTOOL:-bpftool}
ARCH=$(uname -m | sed 's/x86_64/x86/;s/aarch64/arm64/')
INC=/usr/include/$(uname -m)-linux-gnu
CF0="-target bpf -D __TARGET_ARCH_$ARCH -I$INC -O2 -g"
CF="$CF0 -fms-extensions -Wno-microsoft-anon-tag"   # 7.0: struct filename 안의 이름 없는 struct __filename_head
T=/sys/kernel/tracing

bpftool() { "$BPFTOOL" "$@"; }
run() { local f=$1; shift; echo "[$f] $*" | cut -c1-120; { echo "\$ $*"; eval "$*" 2>&1; echo; } >> "$OUT/$f.txt"; }
wait_ready() { for _ in $(seq 120); do grep -q "^ready" "$1" 2>/dev/null && return 0; sleep 0.25; done; echo "ready X: $1"; cat "$1"; return 1; }
trig() { for c in /bin/true /bin/ls /usr/bin/id; do "$c" > /dev/null 2>&1; done; }
trace_clear() { echo > $T/trace; }

bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h

# 0. 7.0 커널에 어떤 함수가 있나
run kallsyms "grep -wcE 'do_execve' /proc/kallsyms"
run kallsyms "grep -wE 'do_execveat_common|do_execve|__x64_sys_execve' /proc/kallsyms | awk '{print \$2, \$3}'"
run kallsyms "grep -wE 'do_unlinkat|filename_unlinkat|__x64_sys_unlinkat' /proc/kallsyms | awk '{print \$2, \$3}'"
run kallsyms "bpftool btf dump file /sys/kernel/btf/vmlinux | grep -A6 \"FUNC_PROTO.*\" | grep -B1 -A0 \"'do_execveat_common'\" | head -3"
run kallsyms "bpftool btf dump file /sys/kernel/btf/vmlinux | grep -E \"FUNC '(do_execve|do_execveat_common|do_unlinkat|filename_unlinkat)'\""

# 1. 책 그대로 (-DBOOK): do_execve 에 붙는 kprobe · fentry
build() {  # build 이름 [clang 옵션]
  local n=$1; shift
  clang $CF "$@" -c hello.bpf.c -o "$n.bpf.o" && bpftool gen skeleton "$n.bpf.o" name hello_bpf > hello.skel.h \
    && cc -g -O2 -Wall -o "$n" hello.c -lbpf -lelf -lz
}
run msext "clang $CF0 -DBOOK -c hello.bpf.c -o /tmp/x.o 2>&1 | grep -E 'error:' | sort -u"
run msext "grep -n -A3 '^struct filename {' vmlinux.h"
run msext "grep -n -A4 '^struct __filename_head {' vmlinux.h"
run msext "clang $CF -DBOOK -c hello.bpf.c -o /tmp/x.o && echo 'build ok (-fms-extensions)'"
build book -DBOOK
run book "timeout 10 ./book 2>&1 | grep -vE '^\s*$' | head -12"
build execveat -DEXECVEAT
run execveat "timeout 10 ./execveat kprobe_do_execve 2>&1 | grep -vE '^\s*$' | head -6"
run execveat "timeout 10 ./execveat fentry_execve 2>&1 | grep -vE '^\s*$' | head -6"
run execveat "grep -wE 'security_bprm_check|bprm_execve' /proc/kallsyms | awk '{print \$2, \$3}'"

sysctl -qw kernel.bpf_stats_enabled=1
trace_clear
# 2. 고친 예제 + 연습 1 (strace 로 BPF_PROG_LOAD 보기)
build hello
strace -f -e trace=bpf -o "$OUT/strace_full.txt" ./hello > "$OUT/hello_run.txt" 2>&1 &
HP=$!
wait_ready "$OUT/hello_run.txt"
sleep 0.5; trig; sleep 1
run attach "bpftool prog show | grep -E '^[0-9]+: ' | awk '{print \$2, \$4}'"
run attach "bpftool perf show"
run attach "bpftool prog show | grep -A1 -E 'name (kprobe_sys_execve|kprobe_do_execve|fentry_execve|tp_sys_enter_execve|tp_btf_exec|raw_tp_exec)' | grep -oE 'name [a-z_]+|run_cnt [0-9]+' | paste - -"
run attach "grep -oE 'tp_execve: .*' $T/trace | sort | uniq -c | head"
run tpmiss "bpftool prog show name tp_sys_enter_execve | head -1"
run tpmiss "bpftool prog show name kprobe_sys_execve | head -1"
run tpmiss "bpftool prog show | grep -E '^[0-9]+: tracepoint' | head"
run attach "bpftool link show | grep -E '^[0-9]+: '"
run attach "grep -c bpf_trampoline /proc/kallsyms"
run attach "grep bpf_trampoline /proc/kallsyms | awk '{print \$2, \$3, \$4}' | head -3"
pkill -TERM -x hello; timeout 20 tail --pid=$HP -f /dev/null; kill -9 $HP 2>/dev/null
run hello "grep -E '^ready|/bin/true|/usr/bin/id' $OUT/hello_run.txt | head -20"
run ex1 "grep -c 'BPF_PROG_LOAD' $OUT/strace_full.txt"
run ex1 "perl -ne 'next unless /BPF_PROG_LOAD/; my @f; for my \$k (qw(prog_type prog_name expected_attach_type)) { push @f, \$1 if /(\$k=[^,]+)/ } print join(\" \", @f), (/= (-?\d+)/ ? \" -> \$1\" : \"\"), \"\\n\"' $OUT/strace_full.txt | grep -v 'prog_name=\"\"'"
run ex1 "grep -E 'BPF_RAW_TRACEPOINT_OPEN|BPF_LINK_CREATE' $OUT/strace_full.txt | grep -oE 'BPF_[A-Z_]+, \\{[^}]*\\}' | cut -c1-160"

# 2-1. 같은 tracepoint 를 tracefs 로 켜면 실행마다 기록되나
trace_clear
echo 1 > $T/events/syscalls/sys_enter_execve/enable
trig; sleep 0.5
echo 0 > $T/events/syscalls/sys_enter_execve/enable
run tpmiss "grep -c 'sys_execve(' $T/trace"
run tpmiss "grep -oE 'sys_execve\\(filename: [0-9a-f]+' $T/trace | head -3"
run tpmiss "grep -cE '^ *(true|ls|id|bash)-' $T/trace"

# 3. 연습 2: 하나만 로드
./hello tp_sys_enter_execve > "$OUT/one_run.txt" 2>&1 &
HP=$!
wait_ready "$OUT/one_run.txt"
sleep 0.5; trig; sleep 1
run ex2 "bpftool prog show | grep -E '^[0-9]+: ' | grep -cE 'hello|execve|exec'"
run ex2 "bpftool prog show | grep -E '^[0-9]+: ' | awk '{print \$2, \$4}' | grep -E 'exec'"
kill -TERM $HP; timeout 20 tail --pid=$HP -f /dev/null; kill -9 $HP 2>/dev/null
run ex2 "grep -E '/bin/true|/usr/bin/id' $OUT/one_run.txt | head -5"

# 4. 책의 tp_btf + trace_event_raw_* 구조체로 ctx->pid 읽기
clang $CF -DBOOK_TP_BTF_PID -c hello.bpf.c -o tpbtf_book.bpf.o
bpftool -d prog loadall tpbtf_book.bpf.o /sys/fs/bpf/tpb > "$OUT/tpbtf_book_full.txt" 2>&1; echo "load rc=$?" >> "$OUT/tpbtf_book_full.txt"
rm -rf /sys/fs/bpf/tpb
run tpbtf "grep -E 'invalid bpf_context access|ctx->pid|load rc=' $OUT/tpbtf_book_full.txt | head -6"
run tpbtf "bpftool btf dump file /sys/kernel/btf/vmlinux | grep -A4 \"STRUCT 'trace_event_raw_sched_process_exec'\""

# 5. 연습 3: filename_unlinkat 에 kprobe · kretprobe · fentry · fexit
clang $CF -c unlink.bpf.c -o unlink.bpf.o
run ex3 "bpftool prog loadall unlink.bpf.o /sys/fs/bpf/ul autoattach && echo loaded"
trace_clear
touch /tmp/kukie-a; rm -f /tmp/kukie-a; rm /tmp/kukie-none 2>/dev/null; sleep 0.5
run ex3 "grep -E 'kprobe:|kretprobe:|fentry:|fexit:' $T/trace | grep -E 'kukie|ret=' | sed -E 's/^ *//' | cut -c1-140 | head -12"
run ex3 "bpftool link show | grep -E 'tracing|kprobe|perf_event' | head"
rm -rf /sys/fs/bpf/ul
run ex3_old "clang $CF -DFN=do_unlinkat -c unlink.bpf.c -o unlink_old.bpf.o && bpftool prog loadall unlink_old.bpf.o /sys/fs/bpf/ulo autoattach 2>&1 | grep -vE '^\s*$' | tail -4"
rm -rf /sys/fs/bpf/ulo

# 6. 연습 4: sched_process_exec 를 tp · tp_btf · raw_tp 로
run ex4 "cat $T/events/sched/sched_process_exec/format"
clang $CF -c exec_tp.bpf.c -o exec_tp.bpf.o
run ex4 "bpftool prog loadall exec_tp.bpf.o /sys/fs/bpf/et autoattach && echo loaded"
trace_clear
/usr/bin/id > /dev/null; sleep 0.5
run ex4 "grep -E ' (tp|tp_btf|raw_tp): ' $T/trace | grep '/usr/bin/id' | sed -E 's/^ *//' | cut -c1-150 | head -6"
rm -rf /sys/fs/bpf/et

# 7. 연습 5: 한 인터페이스에 XDP 두 개
ip link add veth0 type veth peer name veth1; ip link set veth0 up; ip link set veth1 up
clang $CF -c xdp.bpf.c -o xdp.bpf.o
run ex5 "bpftool prog loadall xdp.bpf.o /sys/fs/bpf/xdp && ls /sys/fs/bpf/xdp"
run ex5 "bpftool net attach xdp pinned /sys/fs/bpf/xdp/xdp_one dev veth0 && echo attached one"
run ex5 "bpftool net attach xdp pinned /sys/fs/bpf/xdp/xdp_two dev veth0"
run ex5 "bpftool net show dev veth0"
run ex5 "ip link show dev veth0 | grep -oE 'xdp[a-z]*|prog/xdp id [0-9]+'"
run ex5 "bpftool net attach xdp pinned /sys/fs/bpf/xdp/xdp_two dev veth0 overwrite && echo replaced"
run ex5 "ip -d link show dev veth0 | grep -oE 'prog/xdp id [0-9]+ name [a-z_]+' | head -1"
run ex5 "ip link set dev veth0 xdp off && ip link show dev veth0 | grep -c 'prog/xdp'"
rm -rf /sys/fs/bpf/xdp; ip link del veth0

# 8. 부착 타입이 ctx 접근을 바꾼다 (CGROUP_SOCK)
clang $CF -DSECNAME='"cgroup/sock_create"' -c sock.bpf.c -o sock_create.bpf.o
clang $CF -c sock.bpf.c -o sock_bind.bpf.o
bpftool -d prog load sock_create.bpf.o /sys/fs/bpf/sc > "$OUT/sock_create_full.txt" 2>&1; echo "load rc=$?" >> "$OUT/sock_create_full.txt"
bpftool prog load sock_bind.bpf.o /sys/fs/bpf/sb > "$OUT/sock_bind_full.txt" 2>&1; echo "load rc=$?" >> "$OUT/sock_bind_full.txt"
run atype "grep -E 'invalid bpf_context access|load rc=' $OUT/sock_create_full.txt | head -3"
run atype "grep -E 'load rc=' $OUT/sock_bind_full.txt"
run atype "bpftool prog show pinned /sys/fs/bpf/sb | head -1"
rm -f /sys/fs/bpf/sc /sys/fs/bpf/sb

# 9. 타입마다 쓸 수 있는 헬퍼 수
bpftool feature probe kernel > "$OUT/feature.txt" 2>&1
for t in kprobe tracing tracepoint xdp sched_cls cgroup_skb lsm socket_filter; do
  n=$(awk -v t="$t" '$0 ~ "helpers supported for program type "t":"{f=1;next} f&&/helpers supported for program type/{exit} f&&/- bpf_/{c++} END{print c+0}' "$OUT/feature.txt")
  echo "$t $n"
done > "$OUT/helpers_n.txt"
run helpers "cat $OUT/helpers_n.txt | column -t"
run helpers "grep -cE 'eBPF program_type [a-z_]+ is available' $OUT/feature.txt"

echo "lab done"
