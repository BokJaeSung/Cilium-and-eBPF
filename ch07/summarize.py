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


groups = ["kallsyms", "msext", "book", "execveat", "hello", "attach", "tpmiss", "ex1", "ex2", "tpbtf", "ex3", "ex3_old", "ex4", "ex5", "atype", "helpers"]
R = {n: read(n) for n in groups}
types = set(re.findall(r"prog_type=BPF_PROG_TYPE_([A-Z_]+)", R["ex1"]))
msgs = set(re.findall(r"(sys_execve|do_execve|fentry_execv|tp_execve|tp_btf_exec|raw_tp_exec)", read("hello_run")))

checks = [
    ("커널", "do_execve 가 없다 (7.0)", re.search(r"grep -wcE 'do_execve' /proc/kallsyms\n0\n", R["kallsyms"]) is not None),
    ("책 예제", "do_execve 그대로면 로드 실패", "load failed" in R["book"] or "failed" in R["book"]),
    ("7.0", "struct filename 의 name 은 -fms-extensions 가 있어야 보임", "no member named 'name'" in R["msext"] and "build ok" in R["msext"]),
    ("7.0", "do_execveat_common 이름으로는 kprobe·fentry 모두 실패", R["execveat"].count("failed") >= 2),
    ("고친 예제", "여섯 프로그램이 모두 이벤트를 보냄", len(msgs) == 6),
    ("연습 1", "BPF_PROG_LOAD 에 KPROBE·TRACING·TRACEPOINT·RAW_TRACEPOINT", {"KPROBE", "TRACING", "TRACEPOINT", "RAW_TRACEPOINT"} <= types),
    ("perf", "bpftool perf show 에 kprobe·tracepoint 가 보임", "kprobe" in R["attach"] and "tracepoint" in R["attach"]),
    ("연습 2", "하나만 로드", re.search(r"^1$", R["ex2"], re.M) is not None and "tp_sys_enter_execve" in R["ex2"]),
    ("tp_btf", "책 방식(trace_event_raw_* 로 ctx->pid)은 거부", "load rc=0" not in R["tpbtf"] and "rc=" in R["tpbtf"]),
    ("연습 3", "fexit 가 인자와 리턴값을 함께 봄", re.search(r"fexit: .*name=/tmp/kukie-none ret=-2", R["ex3"]) is not None),
    ("연습 3", "kretprobe 는 리턴값만", "kretprobe: " in R["ex3"] and "ret=-2" in R["ex3"]),
    ("연습 3", "do_unlinkat 이름으로는 붙지 않음 (7.0)", "loaded" not in R["ex3_old"]),
    ("연습 4", "tp · tp_btf · raw_tp 가 같은 실행을 봄", all(f" {k}: " in R["ex4"] for k in ("tp", "tp_btf", "raw_tp"))),
    ("연습 5", "두 번째 XDP 는 붙지 않음", re.search(r"busy|already|exist", R["ex5"], re.I) is not None),
    ("부착 타입", "sock_create 에서 src_port 읽기 거부, post_bind4 는 통과", "load rc=0" not in R["atype"].split("$ grep -E 'load rc=' ")[0] and "load rc=0" in R["atype"]),
]
ok = all(c[2] for c in checks)

sha = os.environ.get("GITHUB_SHA", "")[:7]
md = [f"# ch07 프로그램 타입과 부착 타입 {'✅' if ok else '❌'}\n",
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
