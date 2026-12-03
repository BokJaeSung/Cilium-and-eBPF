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


def last(text, cmd):
    """text 에서 마지막 '$ cmd' 의 출력."""
    parts = re.split(r"^\$ " + re.escape(cmd) + r".*$", text, flags=re.M)
    return re.split(r"^[$#] ", parts[-1], flags=re.M)[0].strip() if len(parts) > 1 else "(없음)"


env, perf, ring, raw = read("env"), read("strace_perf"), read("strace_ring"), read("strace_raw")
ex1, ex2, st2 = read("ex1"), read("ex2"), read("strace_ex2")
ex3, ex4, ex6, ex7 = read("ex3_events"), read("ex4"), read("ex6"), read("ex7")

ncpu = int((re.search(r"\$ nproc\n(\d+)", env) or [0, 0])[1])
insn = re.search(r"insn_cnt=(\d+)", ex1)
xl = re.search(r"bytes_xlated / 8 = (\d+)", ex1)
before, _, rest = ex3.partition("--- map update")
after = rest.partition("--- updated")[2]
r4 = re.search(r"execve 전 (\d+), 후 (\d+)", ex4)
r7 = re.search(r"열기 전 (\d+), 후 (\d+)", ex7)
nopin = ex4.partition("# 핀 없이")[2].partition("$ bpftool prog pin")[0]
pinned = ex4.partition("# 핀을 걸고")[2].partition("$ rm")[0]
link7 = ex7.partition("# opensnoop")[2].partition("# 핀을")[0]
bpfout = len(re.findall(r"^perf_event_open.*PERF_COUNT_SW_BPF_OUTPUT", perf, flags=re.M))

checks = [
    ("perf 버퍼", "벨: `perf_event_open` 과 `PERF_EVENT_IOC_SET_BPF`", "PERF_EVENT_IOC_SET_BPF" in perf),
    ("perf 버퍼", f"CPU 수({ncpu})만큼 `PERF_COUNT_SW_BPF_OUTPUT`", ncpu > 0 and bpfout == ncpu),
    ("링 버퍼", "`BPF_MAP_TYPE_RINGBUF` 하나, `PERF_COUNT_SW_BPF_OUTPUT` X, `epoll` 사용",
     "BPF_MAP_TYPE_RINGBUF" in ring and "BPF_OUTPUT" not in ring and "epoll_create1" in ring),
    ("연습 1", "`insn_cnt` 와 xlated 명령어 수를 둘 다 읽음", bool(insn and xl)),
    ("연습 2", "`config` 맵 2개, `GET_NEXT_ID` → `GET_NEXT_KEY` → `LOOKUP_ELEM`",
     len(re.findall(r"name config", last(ex2, "bpftool map show"))) == 2
     and all(c in st2 for c in ("BPF_MAP_GET_NEXT_ID", "BPF_MAP_GET_NEXT_KEY", "BPF_MAP_LOOKUP_ELEM"))),
    ("연습 3", "UID 1001 의 메시지가 `Hi runner!` → `Hi there`",
     "1001 sudo Hi runner!" in before and "1001 sudo Hi there" in after and "Hi runner!" not in after),
    ("연습 4", "핀 없이 끝내면 프로그램 X", "kprobe  name hello" in ex4 and "# 핀 없이" in ex4 and "kprobe  name hello" not in nopin),
    ("연습 4", "핀을 걸면 남지만 실행 횟수는 그대로", "kprobe  name hello" in pinned and bool(r4) and r4[1] == r4[2] != "0"),
    ("연습 4", "핀을 지우면 프로그램 X", "$ rm /sys/fs/bpf/hi" in ex4 and "name hello" not in last(ex4, "bpftool prog list")),
    ("연습 5", "`BPF_RAW_TRACEPOINT_OPEN` 사용, `PERF_EVENT_IOC_SET_BPF` X",
     "BPF_RAW_TRACEPOINT_OPEN" in raw and "IOC_SET_BPF" not in raw and "1001 sudo Hi runner!" in read("raw")),
    ("연습 6", "`opensnoop` 의 `perf_event` link", "opensnoop(" in ex6 and "perf_event" in ex6),
    ("연습 7", "끝낸 뒤에도 link 와 프로그램이 남고 실행 횟수가 늘어남",
     "perf_event" in link7 and "xlated" in link7 and bool(r7) and int(r7[2]) > int(r7[1])),
]
ok = all(c[2] for c in checks)

sha = os.environ.get("GITHUB_SHA", "")[:7]
md = [f"# ch04 — bpf() 시스템 콜 {'✅' if ok else '❌'}\n",
      f"소스 커밋: `{sha}`\n" if sha else "",
      "## 실행 환경\n", "```\n" + env.strip() + "\n```\n",
      "## 판정\n", "| 단계 | 확인 내용 | 결과 |\n|---|---|---|"]
md += [f"| {a} | {b} | {'✅' if c else '❌'} |" for a, b, c in checks]
md += ["", "## 대표 출력\n"]
for name, text, n in (("strace — perf 버퍼", perf, 40), ("strace — 링 버퍼", ring, 30),
                      ("strace — raw tracepoint", raw, 30), ("연습 1", ex1, 6),
                      ("연습 3", ex3, 40), ("연습 4", ex4, 60), ("연습 6", ex6, 60), ("연습 7", ex7, 50)):
    lines = [l[:300] for l in text.splitlines() if l.strip()][:n]
    md.append(f"### {name}\n\n```\n" + "\n".join(lines) + "\n```\n")
(out / "summary.md").write_text("\n".join(md))
print("\n".join(md))
sys.exit(0 if ok else 1)
