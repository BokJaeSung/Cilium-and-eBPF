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


def loaded(n):
    m = re.search(r"load rc=(\d+)", read(f"v_{n}"))
    return m is not None and m.group(1) == "0"


def rejected(n):
    m = re.search(r"load rc=(\d+)", read(f"v_{n}"))
    return m is not None and m.group(1) != "0"


groups = ["base", "visual", "helper", "arg", "license", "pkt", "array", "null", "ctx", "loop", "ret", "unreach"]
R = {n: read(n) for n in groups}

checks = [
    ("기본", "통과하는 프로그램과 processed 줄", loaded("base") and "processed" in R["base"]),
    ("흐름 그래프", "xlated visual 로 dot 출력", "digraph" in (out / "hello.dot").read_text(errors="replace") if (out / "hello.dot").exists() else False),
    ("헬퍼", "종류가 다른 헬퍼 호출 거부 (send_signal@XDP, xdp_adjust_head@kprobe)", rejected("xdp_signal") and rejected("kp_xdp")),
    ("인자", "맵 자리에 스택 주소를 넘기면 거부", rejected("bad_map_arg")),
    ("라이선스", "GPL 아닌 라이선스로 GPL 헬퍼 호출 거부", rejected("license")),
    ("패킷", "data_end 를 옮기면 거부", rejected("pkt_end")),
    ("패킷", "범위 확인 없이 패킷 읽기 거부", rejected("pkt_nocheck")),
    ("패킷", "범위 확인하면 통과", loaded("pkt_ok")),
    ("배열", "전역 배열 off-by-one 거부", rejected("array")),
    ("배열", "스택 배열 off-by-one 거부 (연습 1)", rejected("stack")),
    ("NULL", "조회 결과를 확인 없이 읽으면 거부", rejected("null")),
    ("컨텍스트", "tracepoint 공통 필드 읽기 거부 (연습 4)", rejected("ctx")),
    ("루프", "상한 10 루프 통과 (연습 2)", loaded("loop_ok")),
    ("루프", "상한 없는 루프 거부 (연습 3)", rejected("loop_bad")),
    ("루프", "bpf_loop 는 통과", loaded("loop_helper")),
    ("반환값", "return 없으면 거부", rejected("noret")),
    ("닿지 않는 명령", "거부", rejected("unreach")),
]
ok = all(c[2] for c in checks)

sha = os.environ.get("GITHUB_SHA", "")[:7]
md = [f"# ch06 검증기 {'✅' if ok else '❌'}\n",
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
