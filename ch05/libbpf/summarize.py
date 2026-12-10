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


R = {n: read(n) for n in ["env", "build", "noarch", "o0", "obj", "skel", "ex3", "ex4", "run", "open", "ex5", "findmap", "ex6"]}
k70, k54 = read("ex4_k70"), read("ex4_k54")

checks = [
    ("컴파일", "llvm-strip -g 뒤 .debug_ 섹션 0개, .BTF 남음", re.search(r"debug_'\n0\n", R["build"]) is not None and ".BTF.ext" in R["build"]),
    ("컴파일", "__TARGET_ARCH 없이 컴파일하면 에러", "error" in R["noarch"]),
    ("오브젝트", "맵 정의가 BTF 에 (max_entries 10240)", "nr_elems=10240" in R["obj"] and "'max_entries'" in R["obj"]),
    ("skeleton", "구조체와 open·load·attach·destroy 함수", "struct hello_buffer_config_bpf {" in R["skel"] and "__open_and_load(" in R["skel"] and "__destroy(" in R["skel"]),
    ("연습 3", "bpftool -d 에 CO-RE 재배치 줄", "CO-RE relocating" in R["ex3"] or "relo #" in R["ex3"]),
    ("연습 4", "5.4 헤더로 빌드한 .o 를 로드하면 위치가 바뀜", re.search(r"patched insn #\d+ \S+ (off|imm) (\d+) -> (?!\2\b)\d+", k54) is not None),
    ("실행", ".o 없이 실행 파일만으로 Hello World", "No such file" in R["run"] and "Hello World" in R["run"]),
    ("open·load", "load 전에 바꾼 메시지", "Hi there!" in R["open"]),
    ("open·load", "load 뒤에 바꾼 메시지", re.search(r"/usr/bin/whoami\s+Late!", R["open"]) is not None),
    ("연습 5", "UID 별 메시지", "Hey root!" in R["ex5"] and "Hi runner!" in R["ex5"]),
    ("고정 맵", "find-map 이 findme 를 찾음", "Name: findme" in R["findmap"] and "No FD" in R["findmap"]),
    ("연습 6", "모르는 섹션 이름은 로드 실패", "bokjaesung" in R["ex6"] and re.search(r"missing BPF prog type|failed|error", R["ex6"], re.I) is not None),
    ("연습 6", "kprobe 를 직접 붙여 이벤트 수신", "attached kprobe" in R["ex6"] and "/usr/bin/true" in R["ex6"]),
    ("연습 6", "고른 이벤트(mkdir)에 붙여 경로 수신", "attached kprobe to __x64_sys_mkdir" in R["ex6"] and "/tmp/ebpf-ex6" in R["ex6"]),
]
ok = all(c[2] for c in checks)

sha = os.environ.get("GITHUB_SHA", "")[:7]
md = [f"# ch05 libbpf — CO-RE {'✅' if ok else '❌'}\n",
      f"소스 커밋: `{sha}`\n" if sha else "",
      "## 판정\n", "| 단계 | 확인 내용 | 결과 |\n|---|---|---|"]
md += [f"| {a} | {b} | {'✅' if c else '❌'} |" for a, b, c in checks]
md += ["", "## 대표 출력\n"]
for name in R:
    lines = [l[:300] for l in R[name].splitlines() if l.strip()][:60]
    md.append(f"### {name}\n\n```\n" + "\n".join(lines) + "\n```\n")
(out / "summary.md").write_text("\n".join(md))
print("\n".join(md))
sys.exit(0 if ok else 1)
