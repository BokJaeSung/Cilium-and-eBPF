#!/usr/bin/env bash
# sudo ./lab.sh — 8장: XDP · TC 로 패킷 버리기, 고치기, 보내기. OpenSSL uprobe
# 결과는 out/<단계>.txt. 각 명령 앞에 "$ 명령" 줄을 남긴다.
# 네임스페이스: client(.2)  lb(.10)  a(.11)  b(.12) 가 sw 안의 브리지로 이어진다. 주소는 문서용 192.0.2.0/24
set -u
cd "$(dirname "$0")"
OUT=out; mkdir -p "$OUT"
BPFTOOL=${BPFTOOL:-bpftool}
ARCH=$(uname -m | sed 's/x86_64/x86/;s/aarch64/arm64/')
CF="-target bpf -D __TARGET_ARCH_$ARCH -I/usr/include/$(uname -m)-linux-gnu -O2 -g -fms-extensions -Wno-microsoft-anon-tag"
T=/sys/kernel/tracing
P=/sys/fs/bpf/ch08

bpftool() { "$BPFTOOL" "$@"; }
# ip netns exec 는 /sys 를 새로 마운트해 bpffs 가 안 보인다. 네트워크 네임스페이스만 바꾼다
in_ns() { local n=$1; shift; nsenter --net="/run/netns/$n" "$@"; }
run() { local f=$1; shift; echo "[$f] $*" | cut -c1-120; { echo "\$ $*"; eval "$*" 2>&1; echo; } >> "$OUT/$f.txt"; }
trace_clear() { echo > $T/trace; }
traced() { sleep 0.3; grep -oE "bpf_trace_printk: $1.*" $T/trace | sed 's/bpf_trace_printk: //' | sort | uniq -c; }
pings() { ping -4 -c 3 -i 0.3 -W 1 "$@" | grep -E 'transmitted'; }

rm -rf $P; mkdir -p $P
bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h
for f in ping tc; do clang $CF -c $f.bpf.c -o $f.bpf.o && bpftool prog loadall $f.bpf.o $P/$f || exit 1; done

# --- 네트워크 준비
ip netns add sw
in_ns sw ip link add br0 type bridge
in_ns sw ip link set br0 up
for n in client:2:02 lb:10:0a a:11:0b b:12:0c; do
  IFS=: read -r name ip mac <<< "$n"
  ip netns add "$name"
  ip link add "v-$name" type veth peer name eth0 netns "$name"
  ip link set "v-$name" netns sw
  in_ns sw ip link set "v-$name" master br0 up
  in_ns "$name" ip link set eth0 address "02:00:00:00:00:$mac"
  in_ns "$name" ip addr add "192.0.2.$ip/24" dev eth0
  in_ns "$name" ip link set eth0 up
  in_ns "$name" ip link set lo up
done
sleep 2
run net "in_ns client ip -br addr show eth0"
run net "in_ns client ping -c 1 -W 2 192.0.2.10 | grep transmitted"
run net "in_ns client ping -c 1 -W 2 192.0.2.11 | grep transmitted; in_ns client ping -c 1 -W 2 192.0.2.12 | grep transmitted"

# --- 1. XDP: lo 에서 ping 보기 → 버리기 (연습 1)
for p in ping_pass ping_drop; do
  trace_clear
  run "$p" "bpftool net attach xdpgeneric pinned $P/ping/$p dev lo && bpftool net show dev lo | grep -A1 '^xdp'"
  run "$p" "pings 127.0.0.1"
  run "$p" "traced 'xdp ping'"
  bpftool net detach xdpgeneric dev lo
done
# 다른 곳으로 보낸 ping 은 응답만 XDP 를 지난다
trace_clear
run oneway "in_ns client bpftool net attach xdpgeneric pinned $P/ping/ping_pass dev eth0"
run oneway "in_ns client ping -4 -c 3 -i 0.3 -W 1 192.0.2.10 | grep transmitted"
run oneway "traced 'xdp ping'"
in_ns client "$BPFTOOL" net detach xdpgeneric dev eth0

# --- 2. XDP 를 붙이는 세 방식
run modes "in_ns lb bpftool net attach xdpoffload pinned $P/ping/ping_drop dev eth0"
run modes "bpftool net attach xdpdrv pinned $P/ping/ping_drop dev lo"
run modes "in_ns lb bpftool net attach xdpdrv pinned $P/ping/ping_drop dev eth0 && in_ns lb bpftool net show dev eth0 | grep -A1 '^xdp'"
in_ns lb "$BPFTOOL" net detach xdpdrv dev eth0

# 버린 패킷이 tcpdump 에 보이나 (받는 쪽 lb 에서)
seen() {
  in_ns lb timeout 4 tcpdump -nn -l -i eth0 'icmp[0] = 8' > "$OUT/dump_$1.log" 2>/dev/null &
  local d=$!; sleep 1
  in_ns client ping -4 -c 3 -i 0.3 -W 1 192.0.2.10 | grep transmitted
  wait $d; echo "$1: tcpdump 에 보인 요청 $(grep -c 'echo request' "$OUT/dump_$1.log")"
}
run dump "seen none"
in_ns lb "$BPFTOOL" net attach xdpdrv pinned $P/ping/ping_drop dev eth0
run dump "seen xdpdrv"
in_ns lb "$BPFTOOL" net detach xdpdrv dev eth0
in_ns lb "$BPFTOOL" net attach xdpgeneric pinned $P/ping/ping_drop dev eth0
run dump "seen xdpgeneric"
in_ns lb "$BPFTOOL" net detach xdpgeneric dev eth0
in_ns lb tc qdisc add dev eth0 clsact
in_ns lb tc filter add dev eth0 ingress bpf da object-pinned $P/tc/tc_ping
run dump "seen tc_ingress"
in_ns lb tc filter del dev eth0 ingress

# --- 3. TC: 방향과 리턴 코드
trace_clear
run tcdir "in_ns lb tc filter add dev eth0 ingress bpf da object-pinned $P/tc/tc_ping && in_ns lb tc filter show dev eth0 ingress"
run tcdir "in_ns client ping -4 -c 3 -i 0.3 -W 1 192.0.2.10 | grep transmitted   # client → lb"
run tcdir "in_ns lb ping -4 -c 3 -i 0.3 -W 1 192.0.2.2 | grep transmitted   # lb → client"
in_ns lb tc filter del dev eth0 ingress
run tcdir "in_ns lb tc filter add dev eth0 egress bpf da object-pinned $P/tc/tc_ping"
run tcdir "in_ns client ping -4 -c 3 -i 0.3 -W 1 192.0.2.10 | grep transmitted   # client → lb"
run tcdir "in_ns lb ping -4 -c 3 -i 0.3 -W 1 192.0.2.2 | grep transmitted   # lb → client"
in_ns lb tc filter del dev eth0 egress
for first in tc_ok tc_unspec; do
  in_ns lb tc filter add dev eth0 ingress pref 1 bpf da object-pinned $P/tc/$first
  in_ns lb tc filter add dev eth0 ingress pref 2 bpf da object-pinned $P/tc/tc_ping
  run tcact "in_ns lb tc filter show dev eth0 ingress | grep -oE 'pref [0-9]+ .*tc_[a-z]+' | awk '{print \$1, \$2, \$NF}'"
  run tcact "in_ns client ping -4 -c 3 -i 0.3 -W 1 192.0.2.10 | grep transmitted   # 첫 프로그램 = $first"
  in_ns lb tc filter del dev eth0 ingress
done

# --- 4. TC 가 직접 ping 에 답한다. 커널은 답하지 못하게 막아 둔다
echos() { in_ns lb awk '/^Icmp:/ {if (!h) {for (i=1;i<=NF;i++) n[i]=$i; h=1} else for (i=1;i<=NF;i++) if (n[i]=="InEchos") print "InEchos", $i}' /proc/net/snmp; }
run pong "in_ns lb sysctl -w net.ipv4.icmp_echo_ignore_all=1"
run pong "in_ns client ping -4 -c 3 -i 0.3 -W 1 192.0.2.10 | grep transmitted"
trace_clear
run pong "in_ns lb tc filter add dev eth0 ingress bpf da object-pinned $P/tc/tc_pingpong"
run pong "echos"
run pong "in_ns client ping -4 -c 3 -i 0.3 -W 1 192.0.2.10"
run pong "echos"
run pong "traced 'tc answered'"
in_ns lb tc filter del dev eth0 ingress
in_ns lb sysctl -qw net.ipv4.icmp_echo_ignore_all=0

# --- 5. XDP 로드밸런서
nsenter --net=/run/netns/a python3 server.py A 80 > /dev/null 2>&1 & SA=$!   # 함수로 부르면 kill 이 서브셸만 끈다
nsenter --net=/run/netns/b python3 server.py B 80 > /dev/null 2>&1 & SB=$!
sleep 1
run lb0 "in_ns client curl -s -m 2 http://192.0.2.11/; in_ns client curl -s -m 2 http://192.0.2.12/"
run lb0 "in_ns client curl -s -m 2 http://192.0.2.10/; echo \"curl exit=\$?\"   # LB 프로그램 없음"
try20() { seq 20 | xargs -P 10 -I{} nsenter --net=/run/netns/client curl -s -m 3 http://192.0.2.10/ 2>/dev/null | sort | uniq -c | sed 's/$/ 가 답함/'; }
count() { local r; r=$(try20); echo "${r:-      0 답 없음}"; echo "성공 $(awk '/가 답함/ {s+=$1} END {print s+0}' <<< "$r") / 20"; }
offload() { for n in client lb a b; do in_ns $n ethtool -K eth0 tx "$1" > /dev/null 2>&1; done; for n in client lb a b; do in_ns sw ethtool -K v-$n tx "$1" > /dev/null 2>&1; done; echo "tx checksum offload $1: $(in_ns client ethtool -k eth0 | grep '^tx-checksumming')"; }
lb() {  # lb 단계 "clang 옵션"
  clang $CF $2 -c lb.bpf.c -o lb.bpf.o && rm -f $P/lb && bpftool prog load lb.bpf.o $P/lb || return 1
  in_ns lb "$BPFTOOL" net attach xdpgeneric pinned $P/lb dev eth0
}
unlb() { in_ns lb "$BPFTOOL" net detach xdpgeneric dev eth0; }
run lb_sum "offload off"
lb x "-DSTICKY";            run lb_sum "count   # TCP 체크섬은 고치지 않음"; unlb
lb x "-DSTICKY -DTCP_CSUM"; run lb_sum "count   # TCP 체크섬도 고침"
# 정상 동작할 때 양쪽에서 본 주소
in_ns client timeout 4 tcpdump -nn -l -e -i eth0 tcp > "$OUT/lb_client.log" 2>/dev/null &
in_ns a timeout 4 tcpdump -nn -l -e -i eth0 tcp > "$OUT/lb_a.log" 2>/dev/null &
sleep 1; try20 > /dev/null; sleep 3.5
run lb_addr "grep -oE '192\.0\.2\.[0-9]+\.[0-9]+ > 192\.0\.2\.[0-9]+\.[0-9]+' $OUT/lb_client.log | sed -E 's/\.([0-9]+) >/ >/; s/\.[0-9]+\$//' | sort | uniq -c   # client 에서"
run lb_addr "grep -oE '192\.0\.2\.[0-9]+\.[0-9]+ > 192\.0\.2\.[0-9]+\.[0-9]+' $OUT/lb_a.log | sed -E 's/\.([0-9]+) >/ >/; s/\.[0-9]+\$//' | sort | uniq -c   # a 에서"
unlb
lb x "-DTCP_CSUM";          run lb_rand "count   # 패킷마다 백엔드를 새로 뽑음"; unlb
run lb_offl "offload on"
lb x "-DSTICKY";            run lb_offl "count   # TCP 체크섬은 고치지 않음"; unlb
kill $SA $SB 2>/dev/null

# --- 6. OpenSSL uprobe
LIBSSL=$(ldconfig -p | awk '/libssl\.so\.3 / && /x86-64/ {print $NF; exit}'); LIBSSL=$(readlink -f "$LIBSSL")
openssl req -x509 -newkey rsa:2048 -nodes -keyout /tmp/k.pem -out /tmp/c.pem -days 1 -subj /CN=localhost 2>/dev/null
openssl s_server -quiet -accept 8443 -key /tmp/k.pem -cert /tmp/c.pem -www > /dev/null 2>&1 & SS=$!
sleep 1
run ssl "ldd \$(command -v curl) | grep -oE 'lib(curl|ssl)[^ ]* => [^ ]+'"
clang $CF -DLIBSSL="\"$LIBSSL\"" -c ssl.bpf.c -o ssl.bpf.o
run ssl "bpftool prog loadall ssl.bpf.o $P/ssl autoattach && echo attached"
trace_clear
timeout 5 tcpdump -nn -U -i lo -w /tmp/ssl.pcap 'tcp port 8443' 2>/dev/null & D=$!
sleep 1
run ssl "curl -sk --http1.1 -o /dev/null -w '%{http_code}\n' -H 'X-Note: hello-plain' https://127.0.0.1:8443/"
sleep 0.5; cp $T/trace "$OUT/ssl_trace.log"; wait $D
run ssl "grep -A6 -E 'curl.*SSL_write entry: GET' $OUT/ssl_trace.log | sed -E 's/.*bpf_trace_printk: //' | head -8"
run ssl "grep -E 'curl.*SSL_read exit' $OUT/ssl_trace.log | sed -E 's/.*bpf_trace_printk: //' | head -3"
run ssl "grep -c hello-plain $OUT/ssl_trace.log   # uprobe"
run ssl "strings -n 6 /tmp/ssl.pcap | grep -c hello-plain   # lo 의 패킷"
run ssl "ls -l /tmp/ssl.pcap | awk '{print \$5, \"bytes\"}'"
# 같은 라이브러리라도 다른 파일이면 잡히지 않는다 (컨테이너마다 사본이 있는 상황)
mkdir -p /tmp/copy; cp "$LIBSSL" /tmp/copy/libssl.so.3; trace_clear
run ssl_copy "LD_LIBRARY_PATH=/tmp/copy ldd \$(command -v curl) | grep -oE 'libssl[^ ]* => [^ ]+'"
run ssl_copy "LD_LIBRARY_PATH=/tmp/copy curl -sk --http1.1 -o /dev/null -w '%{http_code}\n' -H 'X-Note: hello-plain' https://127.0.0.1:8443/"
sleep 0.5
run ssl_copy "grep -c 'curl.*SSL_write' $T/trace"
rm -rf $P/ssl
# 연습 3: BCC sslsniff
if command -v sslsniff-bpfcc > /dev/null; then
  timeout -s INT 25 sslsniff-bpfcc -c curl > "$OUT/sslsniff.log" 2>&1 & S=$!
  sleep 15; curl -sk --http1.1 -o /dev/null -H 'X-Note: hello-plain' https://127.0.0.1:8443/; wait $S
  run sslsniff "dpkg-query -W -f='bpfcc-tools \${Version}\n' bpfcc-tools"
  run sslsniff "grep -E 'error:|errors generated|hello-plain' $OUT/sslsniff.log | cut -c1-160 | head"
fi
kill $SS 2>/dev/null

rm -rf $P
for n in client lb a b sw; do ip netns del $n; done
echo "lab done"
