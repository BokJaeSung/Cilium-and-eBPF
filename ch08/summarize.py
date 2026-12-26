#!/usr/bin/python3
"""out/*.txt 를 읽어 판정하고 summary.md 를 만든다. 판정 실패가 있으면 종료 코드 1."""
import os
import re
import sys
from pathlib import Path

out = Path(sys.argv[1] if len(sys.argv) > 1 else "out")


def read(name):
    p = out / f"{name}.txt"
    return p.read_text(errors="replace") if p.exists() else ""


groups = ["net", "ping_pass", "ping_drop", "oneway", "modes", "dump", "tcdir", "tcact", "pong", "lb0", "lb_sum", "lb_addr", "lb_rand", "lb_offl", "ssl", "ssl_copy", "sslsniff"]
R = {n: read(n) for n in groups}


def rx(name):  # ping 이 받은 응답 수
    return [int(n) for n in re.findall(r"transmitted, (\d+) received", R[name])]


def won(name):  # 로드밸런서로 성공한 요청 수
    return [int(n) for n in re.findall(r"성공 (\d+) / 20", R[name])]


def traced(name, what):
    m = re.search(rf"^ *(\d+) {what}$", R[name], re.M)
    return int(m.group(1)) if m else 0


shown = dict(re.findall(r"^(\w+): tcpdump 에 보인 요청 (\d+)$", R["dump"], re.M))
sum2 = (won("lb_sum") + [-1, -1])[:2]

checks = [
    ("준비", "네 네임스페이스가 서로 통신", rx("net") == [1, 1, 1]),
    ("XDP", "lo 에서는 요청과 응답이 모두 보임", (traced("ping_pass", "xdp ping request"), traced("ping_pass", "xdp ping reply")) == (3, 3)),
    ("XDP", "버리면 요청만 보이고 응답은 생기지 않음", rx("ping_drop") == [0] and (traced("ping_drop", "xdp ping request"), traced("ping_drop", "xdp ping reply")) == (3, 0)),
    ("XDP", "밖으로 보낸 ping 은 응답만 보임", (traced("oneway", "xdp ping request"), traced("oneway", "xdp ping reply")) == (0, 3)),
    ("XDP 방식", "veth 는 offload 를 지원하지 않고 native 는 됨", "Error" in R["modes"].split("xdpdrv")[0] and "driver" in R["modes"]),
    ("tcpdump", "XDP 가 버린 요청은 안 보이고 TC 가 버린 요청은 보임", shown == {"none": "3", "xdpdrv": "0", "xdpgeneric": "0", "tc_ingress": "3"}),
    ("TC 방향", "ingress 는 받는 ping 만, egress 는 보내는 ping 만 막음", rx("tcdir") == [0, 3, 3, 0]),
    ("TC 리턴 코드", "OK 면 뒤 프로그램이 실행되지 않고 UNSPEC 이면 실행됨", rx("tcact") == [3, 0]),
    ("TC 응답", "커널이 답하지 않아도 eBPF 가 답함", rx("pong") == [0, 3] and traced("pong", "tc answered ping") == 3),
    ("TC 응답", "커널의 InEchos 는 늘지 않음", len(set(re.findall(r"InEchos (\d+)", R["pong"]))) == 1),
    ("로드밸런서", "TCP 체크섬을 고치지 않으면 전부 실패", sum2[0] == 0),
    ("로드밸런서", "TCP 체크섬까지 고치면 20 / 20, A 와 B 가 모두 답함", sum2[1] == 20 and "A 가 답함" in R["lb_sum"] and "B 가 답함" in R["lb_sum"]),
    ("로드밸런서", "client 는 LB 만, 백엔드도 LB 만 봄", "192.0.2.2 > 192.0.2.10" in R["lb_addr"] and "192.0.2.10 > 192.0.2.11" in R["lb_addr"] and "192.0.2.2 > 192.0.2.11" not in R["lb_addr"]),
    ("로드밸런서", "패킷마다 새로 뽑으면 연결이 깨짐", won("lb_rand") != [] and won("lb_rand")[0] < 20),
    ("OpenSSL", "uprobe 에는 내용이 보이고 패킷에는 없음", re.search(r"[1-9]\d*\n\n\$ strings .*\n0\n", R["ssl"]) is not None),
    ("OpenSSL", "라이브러리 사본을 쓰면 잡히지 않음", re.search(r"200\n", R["ssl_copy"]) is not None and R["ssl_copy"].rstrip().endswith("\n0")),
]
ok = all(c[2] for c in checks)

sha = os.environ.get("GITHUB_SHA", "")[:7]
md = [f"# ch08 네트워크 {'✅' if ok else '❌'}\n",
      f"소스 커밋: `{sha}`\n" if sha else "",
      "## 판정\n", "| 단계 | 확인 내용 | 결과 |\n|---|---|---|"]
md += [f"| {a} | {b} | {'✅' if c else '❌'} |" for a, b, c in checks]
md += ["", "## 대표 출력\n"]
for name in R:
    lines = [l[:300] for l in R[name].splitlines() if l.strip()][:80]
    md.append(f"### {name}\n\n```\n" + "\n".join(lines) + "\n```\n")
(out / "summary.md").write_text("\n".join(md))
print("\n".join(md))
sys.exit(0 if ok else 1)
