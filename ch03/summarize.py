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


env, objdump, load, show = read("env"), read("objdump"), read("load"), read("show")
xlated, jited, attach, trace = read("xlated"), read("jited"), read("attach"), read("trace")
maps, detach, unload, nog = read("maps"), read("detach"), read("unload"), read("nog")
func, abort = read("func"), read("abort")
ex1, ex2, ex3 = read("ex1"), read("ex2"), read("ex3")

unload_show = unload.split("$ bpftool prog show name hello")[-1].split("$ ")[0].strip()
pings = re.findall(r"(\d+)% packet loss", abort)

checks = [
    ("오브젝트 파일", "`xdp` 섹션에 `hello`, 마지막이 `r0 = 2` · `exit`",
     "section xdp" in objdump and re.search(r"r0 = (0x)?2\b", objdump) is not None and "exit" in objdump),
    ("로드", "핀 `/sys/fs/bpf/hello` 생성", "hello" in load.split("$ ls /sys/fs/bpf")[-1]),
    ("확인", "종류 `xdp`, 맵 2개", '"type": "xdp"' in show and re.search(r'"map_ids": \[\s*\d+,\s*\d+', show) is not None),
    ("검증 · JIT", "xlated 에 `bpf_trace_printk` 호출", "bpf_trace_printk" in xlated),
    ("검증 · JIT", "jited 기계어 출력", len(jited.strip().splitlines()) > 5 and "libbfd" not in jited),
    ("부착", "`veth0` 에 XDP 프로그램", "veth0" in attach),
    ("실행", "패킷마다 `Hello World n`", trace.count("Hello World") >= 3),
    ("전역 변수", "`hello.bss` 에 `counter`, `hello.rodata` 에 형식 문자열",
     '"counter"' in maps and "Hello World %d" in maps),
    ("떼기", "net list 에서 사라지고 프로그램은 남음",
     "veth0" not in detach.split("$ bpftool net list")[-1].split("$ ")[0] and "name hello" in detach.split("$ bpftool prog show")[-1]),
    ("내리기", "핀 삭제 뒤 프로그램 X", unload_show == ""),
    ("BTF 없음", "맵 내용이 바이트로만", "key: 00 00 00 00" in nog),
    ("BPF to BPF", "xlated 에 `call pc+`", "call pc+" in func),
    ("연습 1", "`ip link` 로 붙이면 `veth0` 에 나오고, 떼면 프로그램도 사라짐",
     "prog/xdp" in ex1.split("xdp off")[0] and "prog/xdp" not in ex1.split("xdp off")[-1]
     and ex1.split("$ bpftool prog list name hello")[-1].strip() == ""),
    ("연습 2", "BCC 의 `hello` 가 kprobe 로 보이고 xlated · jited 가 나옴",
     "kprobe  name hello" in ex2 and "r1 = " in ex2 and "pushq" in ex2),
    ("연습 3", "꼬리 호출 예제의 프로그램 넷이 따로 보임",
     all(f"raw_tracepoint  name {n}" in ex3 for n in ("hello", "ignore_nr", "hello_exec", "hello_timer"))),
    ("연습 4 · 0 반환", "부착 중 100% 손실, 뗀 뒤 0% 손실", pings[:2] == ["100", "0"]),
]
ok = all(c[2] for c in checks)

sha = os.environ.get("GITHUB_SHA", "")[:7]
md = [f"# ch03 — 컴파일부터 내리기까지 {'✅' if ok else '❌'}\n",
      "블로그 글: https://kukie.tech/posts/cilium-ebpf-03/\n",
      f"소스 커밋: `{sha}`\n" if sha else "",
      "## 실행 환경\n", "```\n" + env.strip() + "\n```\n",
      "## 판정\n", "| 단계 | 확인 내용 | 결과 |\n|---|---|---|"]
md += [f"| {a} | {b} | {'✅' if c else '❌'} |" for a, b, c in checks]
md += ["", "## 대표 출력\n"]
for name, text, n in (("llvm-objdump -S", objdump, 30), ("prog dump xlated", xlated, 20),
                      ("trace_pipe", trace, 6), ("map dump", maps, 40), ("BPF to BPF", func, 30),
                      ("연습 1", ex1, 40), ("연습 2", ex2, 60), ("연습 3", ex3, 40)):
    lines = [l for l in text.splitlines() if l.strip()][:n]
    md.append(f"### {name}\n\n```\n" + "\n".join(lines) + "\n```\n")
(out / "summary.md").write_text("\n".join(md))
print("\n".join(md))
sys.exit(0 if ok else 1)
