# ch08 — 네트워크: XDP · TC · 로드밸런서 · OpenSSL uprobe

ping 을 버리는 XDP 프로그램에서 시작해, TC 로 커널 대신 ping 에 답하고, XDP 로드밸런서로 요청을 두 서버에 나눈다. 마지막으로 OpenSSL 함수에 uprobe 를 붙여 암호화되기 전의 내용을 읽는다.

- 글: [Cilium & eBPF.09 Packet Processing with XDP and TC](https://kukie.tech/posts/cilium-ebpf-09/)
- 워크플로: [`.github/workflows/ch08.yml`](../.github/workflows/ch08.yml)
- 실행 기록: [Actions run 51941430816](https://github.com/BokJaeSung/Cilium-and-eBPF/actions/runs/51941430816) — 커널 `7.0.0-1020-azure`
  - Summary 에 판정 표와 대표 출력, 아티팩트 `ch08-*` 에 단계별 출력 원본이 있다 (90일 보관)
- 판정 스크립트: [`summarize.py`](summarize.py) — 16개 항목 전부 통과

아래 출력은 모두 이 실행에서 옮겼다. 긴 명령은 줄이고, `/sys/fs/bpf/ch08` 은 `$P` 로 적었다.

## 실행 환경

```
arch:    x86_64
kernel:  7.0.0-1020-azure
os:      Ubuntu 24.04.5 LTS
clang:   Ubuntu clang version 18.1.3 (1ubuntu1)
libbpf:  1:1.3.0-2ubuntu0.1
bpftool: bpftool v7.5.0
runner uid: 1001
```

## 파일

| 파일 | 내용 |
|---|---|
| `parse.h` | 이더넷 → IPv4 → ICMP 헤더를 `data_end` 와 비교하며 읽는 함수 |
| `ping.bpf.c` | XDP. ping 요청과 응답을 구분해 출력하고 통과(`ping_pass`) 또는 버림(`ping_drop`) |
| `tc.bpf.c` | TC. ping 요청 버리기(`tc_ping`), 직접 답하기(`tc_pingpong`), 리턴값만 다른 `tc_ok` · `tc_unspec` |
| `lb.bpf.c` | XDP 로드밸런서. `-DSTICKY` 는 연결마다 백엔드를 고정하고, `-DTCP_CSUM` 은 TCP 체크섬도 고친다 |
| `ssl.bpf.c` | `SSL_write` uprobe, `SSL_read` uprobe · uretprobe |
| `server.py` | 자기 이름(A, B)을 돌려주는 HTTP 서버 |
| `lab.sh` | 네임스페이스를 만들고 전체를 실행한다. 단계별 출력은 `out/<단계>.txt` |

## 네트워크

모든 실습은 러너 한 대 안의 네트워크 네임스페이스에서 한다. 주소는 문서용 대역 192.0.2.0/24 를 쓴다.

```text
client .2 ----+
lb     .10 ---+--- br0 (netns: sw)
a      .11 ---+
b      .12 ---+
```

- 각 네임스페이스의 `eth0` 은 veth 이고, 반대쪽 끝은 `sw` 안의 브리지에 붙어 있다.
- `in_ns <이름> <명령>` 은 그 네임스페이스에서 명령을 실행하는 `lab.sh` 의 함수다. `ip netns exec` 는 `/sys` 를 새로 마운트해 핀한 프로그램이 보이지 않으므로 `nsenter --net` 을 쓴다.

## 실행 방법

```bash
sudo ./lab.sh      # clang, llvm, libbpf-dev, bpftool, iproute2, ethtool, tcpdump, curl, openssl 이 필요하다
```

끝나면 네임스페이스와 핀을 지운다. 중간에 멈췄다면 `ip netns del <이름>` 으로 다섯 네임스페이스를 지우고 `/sys/fs/bpf/ch08` 도 지운다.

## 1. XDP 로 ping 보기와 버리기

해보는 것: `lo` 에 `ping_pass` 와 `ping_drop` 을 차례로 붙이고 자기 자신에게 ping 을 보낸다. `client` 의 `eth0` 에도 붙여 다른 네임스페이스로 보낸다.

<!-- term: img/ping.svg | XDP 로 보는 ping 요청과 응답 | xdp ping (?:request|reply)|generic id \d+ -->
<img src="img/ping.svg" alt="XDP 로 보는 ping 요청과 응답" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ bpftool net attach xdpgeneric pinned $P/ping/ping_pass dev lo && bpftool net show dev lo | grep
    -A1 '^xdp'
xdp:
lo(1) generic id 109

$ pings 127.0.0.1
3 packets transmitted, 3 received, 0% packet loss, time 612ms

$ traced 'xdp ping'
      3 xdp ping reply
      3 xdp ping request

$ bpftool net attach xdpgeneric pinned $P/ping/ping_drop dev lo && bpftool net show dev lo | grep
    -A1 '^xdp'
xdp:
lo(1) generic id 111

$ pings 127.0.0.1
3 packets transmitted, 0 received, 100% packet loss, time 608ms

$ traced 'xdp ping'
      3 xdp ping request

$ in_ns client bpftool net attach xdpgeneric pinned $P/ping/ping_pass dev eth0

$ in_ns client ping -4 -c 3 -i 0.3 -W 1 192.0.2.10 | grep transmitted
3 packets transmitted, 3 received, 0% packet loss, time 611ms

$ traced 'xdp ping'
      3 xdp ping reply
```

</details>

알게 된 것:

- `lo` 에서는 요청과 응답이 모두 들어오는 패킷이라 둘 다 보인다. 요청을 버리면 응답은 만들어지지 않는다.
- 다른 곳으로 보낸 ping 은 응답만 보인다. XDP 는 나가는 패킷에 실행되지 않는다.

→ 글: [09편 2.2 ping 버리기](https://kukie.tech/posts/cilium-ebpf-09/#22-ping-버리기)

## 2. XDP 를 붙이는 세 방식과 tcpdump

해보는 것: `xdpoffload` · `xdpdrv` 로 붙여 드라이버마다 지원하는 방식을 확인한다. 같은 ping 을 XDP 와 TC 에서 버리고 tcpdump 에 보이는지 센다.

<!-- term: img/modes.svg | xdpoffload · xdpdrv · tcpdump | Invalid argument|Operation not supported|tcpdump 에 보인 요청 \d -->
<img src="img/modes.svg" alt="xdpoffload · xdpdrv · tcpdump" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ in_ns lb bpftool net attach xdpoffload pinned $P/ping/ping_drop dev eth0
Error: interface xdpoffload attach failed: Invalid argument

$ bpftool net attach xdpdrv pinned $P/ping/ping_drop dev lo
libbpf: Kernel error message: Underlying driver does not support XDP in native mode
Error: interface xdpdrv attach failed: Operation not supported

$ in_ns lb bpftool net attach xdpdrv pinned $P/ping/ping_drop dev eth0 && in_ns lb bpftool net show
    dev eth0 | grep -A1 '^xdp'
xdp:
eth0(2) driver id 111

$ seen none
3 packets transmitted, 3 received, 0% packet loss, time 605ms
none: tcpdump 에 보인 요청 3

$ seen xdpdrv
3 packets transmitted, 0 received, 100% packet loss, time 609ms
xdpdrv: tcpdump 에 보인 요청 0

$ seen xdpgeneric
3 packets transmitted, 0 received, 100% packet loss, time 609ms
xdpgeneric: tcpdump 에 보인 요청 0

$ seen tc_ingress
3 packets transmitted, 0 received, 100% packet loss, time 606ms
tc_ingress: tcpdump 에 보인 요청 3
```

</details>

알게 된 것:

- veth 는 native(`xdpdrv`)를 지원하고 offload 는 지원하지 않는다. `lo` 는 generic 만 된다.
- XDP 가 버린 패킷은 native 와 generic 모두 tcpdump 에 보이지 않는다. 커널은 generic XDP → tcpdump 용 복사 → TC ingress 순서로 진행한다(`net/core/dev.c` 의 `__netif_receive_skb_core()`).
- TC ingress 가 버린 패킷은 tcpdump 에 보인다.

→ 글: [09편 2.3 실행 위치](https://kukie.tech/posts/cilium-ebpf-09/#23-실행-위치)

## 3. TC 의 방향과 리턴값

해보는 것: ping 요청을 버리는 `tc_ping` 을 `lb` 의 ingress 와 egress 에 번갈아 붙인다. 그다음 아무것도 하지 않는 프로그램을 앞에 두고 리턴값만 `TC_ACT_OK` · `TC_ACT_UNSPEC` 으로 바꾼다.

<!-- term: img/tcdir.svg | tc_ping 을 ingress 와 egress 에 | 100% packet loss|No buffer space available|direct-action -->
<img src="img/tcdir.svg" alt="tc_ping 을 ingress 와 egress 에" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ in_ns lb tc filter add dev eth0 ingress bpf da object-pinned $P/tc/tc_ping && in_ns lb tc filter
    show dev eth0 ingress
filter protocol all pref 49152 bpf chain 0
filter protocol all pref 49152 bpf chain 0 handle 0x1 tc_ping:[*fsobj] direct-action not_in_hw id
    118 name tc_ping tag 8ad216bb744764bd jited

$ in_ns client ping -4 -c 3 -i 0.3 -W 1 192.0.2.10 | grep transmitted   # client → lb
3 packets transmitted, 0 received, 100% packet loss, time 609ms

$ in_ns lb ping -4 -c 3 -i 0.3 -W 1 192.0.2.2 | grep transmitted   # lb → client
3 packets transmitted, 3 received, 0% packet loss, time 611ms

$ in_ns lb tc filter add dev eth0 egress bpf da object-pinned $P/tc/tc_ping

$ in_ns client ping -4 -c 3 -i 0.3 -W 1 192.0.2.10 | grep transmitted   # client → lb
3 packets transmitted, 3 received, 0% packet loss, time 605ms

$ in_ns lb ping -4 -c 3 -i 0.3 -W 1 192.0.2.2 | grep transmitted   # lb → client
ping: sendmsg: No buffer space available
ping: sendmsg: No buffer space available
ping: sendmsg: No buffer space available
3 packets transmitted, 0 received, 100% packet loss, time 2411ms
```

</details>

<!-- term: img/tcact.svg | 앞 프로그램의 리턴값 | tc_ok|tc_unspec|\d received -->
<img src="img/tcact.svg" alt="앞 프로그램의 리턴값" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ in_ns lb tc filter show dev eth0 ingress   # pref 와 이름만
pref 1 tc_ok
pref 2 tc_ping

$ in_ns client ping -4 -c 3 -i 0.3 -W 1 192.0.2.10 | grep transmitted   # 첫 프로그램 = tc_ok
3 packets transmitted, 3 received, 0% packet loss, time 608ms

$ in_ns lb tc filter show dev eth0 ingress   # pref 와 이름만
pref 1 tc_unspec
pref 2 tc_ping

$ in_ns client ping -4 -c 3 -i 0.3 -W 1 192.0.2.10 | grep transmitted   # 첫 프로그램 = tc_unspec
3 packets transmitted, 0 received, 100% packet loss, time 608ms
```

</details>

알게 된 것:

- ingress 는 받는 요청만, egress 는 보내는 요청만 막는다. egress 에서 버리면 보내는 프로세스가 `ENOBUFS` 를 바로 받는다.
- 앞 프로그램이 `TC_ACT_OK` 를 돌려주면 뒤의 `tc_ping` 이 실행되지 않는다. `TC_ACT_UNSPEC` 이면 실행된다.

→ 글: [09편 3.1 ingress와 egress](https://kukie.tech/posts/cilium-ebpf-09/#31-ingress와-egress)

## 4. 커널 대신 ping 에 답하기

해보는 것: `lb` 의 커널이 ping 에 답하지 않게 하고(`icmp_echo_ignore_all=1`) `tc_pingpong` 을 붙인다. 커널이 받은 요청 수 `InEchos` 를 앞뒤로 본다.

<!-- term: img/pong.svg | tc_pingpong | InEchos \d+|tc answered ping|3 received -->
<img src="img/pong.svg" alt="tc_pingpong" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ in_ns lb sysctl -w net.ipv4.icmp_echo_ignore_all=1
net.ipv4.icmp_echo_ignore_all = 1

$ in_ns client ping -4 -c 3 -i 0.3 -W 1 192.0.2.10 | grep transmitted
3 packets transmitted, 0 received, 100% packet loss, time 606ms

$ in_ns lb tc filter add dev eth0 ingress bpf da object-pinned $P/tc/tc_pingpong

$ echos
InEchos 16

$ in_ns client ping -4 -c 3 -i 0.3 -W 1 192.0.2.10
PING 192.0.2.10 (192.0.2.10) 56(84) bytes of data.
64 bytes from 192.0.2.10: icmp_seq=1 ttl=64 time=0.035 ms
64 bytes from 192.0.2.10: icmp_seq=2 ttl=64 time=0.050 ms
64 bytes from 192.0.2.10: icmp_seq=3 ttl=64 time=0.045 ms
--- 192.0.2.10 ping statistics ---
3 packets transmitted, 3 received, 0% packet loss, time 612ms
rtt min/avg/max/mdev = 0.035/0.043/0.050/0.006 ms

$ echos
InEchos 16

$ traced 'tc answered'
      3 tc answered ping
```

</details>

알게 된 것:

- ping 은 3개 모두 응답을 받고 `InEchos` 는 그대로다. 요청이 커널의 ICMP 코드에 도달하지 않았다.
- 출발지와 목적지를 맞바꾸면 합이 같아 IP 체크섬은 그대로 두어도 된다. `type` 을 바꾼 ICMP 체크섬만 고친다.
- `bpf_clone_redirect()` 는 `sk_buff` 를 복제한 뒤 원본 쪽 데이터를 새로 복사한다(`net/core/filter.c` 의 `bpf_try_make_head_writable()`). 원본을 바로 버리는 이 프로그램에서는 `bpf_redirect()` 가 비용이 적다.

→ 글: [09편 3.3 커널 대신 ping에 답하기](https://kukie.tech/posts/cilium-ebpf-09/#33-커널-대신-ping에-답하기)

## 5. XDP 로드밸런서

해보는 것: `client` 가 `lb` 로 보낸 HTTP 요청을 A 와 B 로 나눈다. TCP 체크섬 수정, 연결 고정, 체크섬 offload 를 하나씩 바꿔 가며 `curl` 을 20번씩 보낸다.

| 연결 고정 | TCP 체크섬 수정 | tx offload | 성공 |
|---|---|---|---|
| O | X | 끔 | 0 / 20 |
| O | O | 끔 | 20 / 20 |
| X (패킷마다 선택) | O | 끔 | 3 / 20 |
| O | X | 켬 | 20 / 20 |

<!-- term: img/lb.svg | curl 20번 | 성공 \d+ / 20|curl exit=7 -->
<img src="img/lb.svg" alt="curl 20번" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ in_ns client curl -s -m 2 http://192.0.2.11/; in_ns client curl -s -m 2 http://192.0.2.12/
A
B

$ in_ns client curl -s -m 2 http://192.0.2.10/; echo "curl exit=$?"   # LB 프로그램 없음
curl exit=7

$ offload off
tx checksum offload off: tx-checksumming: off

$ count   # TCP 체크섬은 고치지 않음
      0 답 없음
성공 0 / 20

$ count   # TCP 체크섬도 고침
     10 A 가 답함
     10 B 가 답함
성공 20 / 20

$ count   # 패킷마다 백엔드를 새로 뽑음
      3 B 가 답함
성공 3 / 20

$ offload on
tx checksum offload on: tx-checksumming: on

$ count   # TCP 체크섬은 고치지 않음
     12 A 가 답함
      8 B 가 답함
성공 20 / 20
```

</details>

<!-- term: img/lb-addr.svg | 양쪽에서 본 주소 | 192\.0\.2\.10(?!\d) -->
<img src="img/lb-addr.svg" alt="양쪽에서 본 주소" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ in_ns client tcpdump -nn -l -e -i eth0 tcp   # 주소별 패킷 수
    116 192.0.2.10 > 192.0.2.2
    126 192.0.2.2 > 192.0.2.10

$ in_ns a tcpdump -nn -l -e -i eth0 tcp        # 주소별 패킷 수
     76 192.0.2.10 > 192.0.2.11
     69 192.0.2.11 > 192.0.2.10
```

</details>

알게 된 것:

- TCP 체크섬에는 IP 주소가 들어가므로, 주소를 바꾸고 고치지 않으면 백엔드가 패킷을 버린다.
- offload 를 켜면 고치지 않아도 성공한다. 보내는 쪽이 남긴 `CHECKSUM_PARTIAL` 표시가 veth 를 그대로 건너가고, 받는 커널은 이 표시가 있으면 검사하지 않는다(`include/linux/skbuff.h` 의 `skb_csum_unnecessary()`). 그래서 실습은 offload 를 끄고 비교한다.
- 백엔드를 패킷마다 뽑으면 한 연결의 패킷이 나뉘어 대부분 실패한다.
- `client` 와 백엔드는 서로를 보지 못하고 LB 만 본다. 출발지까지 LB 로 바꿨기 때문이다.
- 단순하게 줄인 부분: `client` 가 하나라 출발지 포트만 맵의 키로 쓰고, 주소와 MAC 을 코드에 적었다.

→ 글: [09편 4 Load Balancer](https://kukie.tech/posts/cilium-ebpf-09/#4-load-balancer--주소를-고쳐-나누기)

## 6. 암호화되기 전의 내용

해보는 것: `curl` 로 `X-Note: hello-plain` 헤더를 HTTPS 로 보내고, `SSL_write` · `SSL_read` 의 uprobe 출력과 `lo` 의 패킷을 비교한다. 같은 `libssl.so.3` 의 사본을 쓰게 하고 다시 보낸다.

<!-- term: img/ssl.svg | SSL_write · SSL_read 와 패킷 | X-Note: hello-plain$ -->
<img src="img/ssl.svg" alt="SSL_write · SSL_read 와 패킷" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ bpftool prog loadall ssl.bpf.o $P/ssl autoattach && echo attached
attached

$ curl -sk --http1.1 -o /dev/null -w '%{http_code}\n' -H 'X-Note: hello-plain'
    https://127.0.0.1:8443/
200

$ cat out/ssl_trace.log   # curl 이 부른 것만, 앞부분 생략
SSL_write entry: GET / HTTP/1.1
Host: 127.0.0.1:8443
User-Agent: curl/8.5.0
Accept: */*
X-Note: hello-plain
SSL_read exit: HTTP/1.0 200 ok
Content-type: text/html

$ grep -c hello-plain out/ssl_trace.log   # uprobe
1

$ strings -n 6 /tmp/ssl.pcap | grep -c hello-plain   # lo 의 패킷
0

$ ls -l /tmp/ssl.pcap | awk '{print $5, "bytes"}'
9303 bytes
```

</details>

<!-- term: img/ssl-copy.svg | libssl 사본을 쓰는 curl | /tmp/copy/libssl\.so\.3|^0$ -->
<img src="img/ssl-copy.svg" alt="libssl 사본을 쓰는 curl" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ LD_LIBRARY_PATH=/tmp/copy ldd $(command -v curl) | grep -oE 'libssl[^ ]* => [^ ]+'
libssl.so.3 => /tmp/copy/libssl.so.3

$ LD_LIBRARY_PATH=/tmp/copy curl -sk --http1.1 -o /dev/null -w '%{http_code}\n' -H 'X-Note:
    hello-plain' https://127.0.0.1:8443/
200

$ grep -c 'curl.*SSL_write' /sys/kernel/tracing/trace
0
```

</details>

알게 된 것:

- uprobe 에는 요청이 평문으로 나오고, 패킷에는 `hello-plain` 이 없다.
- `SSL_read` 는 끝나야 버퍼가 채워진다. 입구에서 버퍼 주소를 맵에 저장하고 출구에서 읽는다.
- uprobe 는 파일에 붙는다. 내용이 같아도 다른 파일을 쓰는 프로세스는 잡히지 않는다. 이미지마다 사본이 있는 컨테이너가 이 경우다.

→ 글: [09편 5 TLS](https://kukie.tech/posts/cilium-ebpf-09/#5-tls--암호화된-패킷의-내용)

### BCC sslsniff

Ubuntu 24.04 의 `sslsniff-bpfcc` 는 커널 7.0 에서 컴파일되지 않아 `ssl.bpf.c` 를 따로 만들었다.

```text
$ dpkg-query -W -f='bpfcc-tools ${Version}\n' bpfcc-tools
bpfcc-tools 0.29.1+ds-1ubuntu7

$ grep -E 'error:|errors generated' out/sslsniff.log
include/linux/fs.h:2432:15: error: static assertion failed due to requirement 'sizeof(struct
    filename) % 64 == 0': sizeof(struct filename) % 64 == 0
include/linux/ns_common.h:25:23: error: no member named 'ns_id' in 'struct ns_common'
include/linux/ns_common.h:26:13: error: no member named 'ns_id' in 'struct ns_common'
include/linux/ns_common.h:62:26: error: no member named '__ns_ref_active' in 'struct ns_common'
/virtual/main.c:82:29: error: cannot call non-static helper function
6 warnings and 5 errors generated.
```

## 실행마다 달라지는 값

- 프로그램 id, 응답 시간, 패킷 수는 실행마다 다르다. 러너 커널도 바뀔 수 있다.
- A 와 B 가 답한 횟수는 무작위다. 합계가 20 인지와 둘 다 답했는지만 판정한다.
- 패킷마다 백엔드를 뽑을 때의 성공 횟수도 무작위다. 앞선 실행에서는 1 / 20 이었다.
