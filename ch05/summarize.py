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


env, lst, dump, dmap, dprog = read("env"), read("list"), read("dump"), read("dump_map"), read("dump_prog")
pretty, raw, hdr, pad, st = read("pretty"), read("raw"), read("hdr"), read("pad"), read("strace_btf")
hub = read("hub")
x1m, x1p, x2 = read("ex1_map"), read("ex1_prog"), read("ex2")

def same_md5(t):
    h = re.findall(r"^([0-9a-f]{32})", t, re.M)
    return len(h) >= 3 and len(set(h)) == 1

ids = dict(re.findall(r"(\w+)=(\d+)", read("ids")))

checks = [
    ("커널 BTF", "`/sys/kernel/btf/vmlinux` 존재", "/sys/kernel/btf/vmlinux" in env and "No such" not in env),
    ("목록", "`btf list` 에 vmlinux 와 예제의 BTF", "name [vmlinux]" in lst and f"prog_ids {ids.get('prog', '?')}" in lst),
    ("내용", "`user_msg_t` 12바이트, `message` 칸", "STRUCT 'user_msg_t' size=12" in dump and "'message'" in dump),
    ("내용", "`hello` 함수와 함수 원형", "FUNC 'hello'" in dump and "FUNC_PROTO" in dump),
    ("맵 하나", "`config` 의 키 u32 · 값 user_msg_t", "'u32'" in dmap and "user_msg_t" in dmap),
    ("출력", "BTF 있는 맵은 이름, 없는 맵은 바이트",
     '"message"' in pretty and "Hey root!" in pretty and re.search(r"48 65 79 20", pretty) is not None),
    ("시스템 콜", "`BPF_BTF_LOAD` 뒤 `config` 생성에 btf 번호들", "BPF_BTF_LOAD" in st and "btf_value_type_id=" in st),
    ("바이트", "BTF 매직 9f eb", re.search(r"9feb", raw.replace(" ", "")) is not None),
    ("커널 타입", "`task_struct` 의 `pid` 위치", "'pid'" in raw and "bits_offset=" in raw),
    ("헤더", "vmlinux.h 에 typedef 와 task_struct", "typedef __u32 u32;" in hdr and "struct task_struct {" in hdr),
    ("빈칸", "`number` 가 64비트째", "'number'" in pad and "bits_offset=64" in pad),
    ("연습 1", "맵·프로그램을 id · name · tag · pinned 로 골라도 같은 BTF", same_md5(x1m) and len(set(re.findall(r"^([0-9a-f]{32})", x1p, re.M))) <= 2 and x1p.count("md5sum") >= 5),
    ("연습 2", ".o 와 커널에 올린 뒤의 BTF 비교", "$ diff" in x2 and "STRUCT 'something'" in read("ex2_prog")),
    ("다른 커널", "BTFHub 의 5.4 커널 BTF 에서 `task_struct` 의 `pid`", "STRUCT 'task_struct'" in hub and "'pid'" in hub),
]
ok = all(c[2] for c in checks)

sha = os.environ.get("GITHUB_SHA", "")[:7]
md = [f"# ch05 — BTF {'✅' if ok else '❌'}\n",
      f"소스 커밋: `{sha}`\n" if sha else "",
      "## 실행 환경\n", "```\n" + env.strip() + "\n```\n",
      "## 판정\n", "| 단계 | 확인 내용 | 결과 |\n|---|---|---|"]
md += [f"| {a} | {b} | {'✅' if c else '❌'} |" for a, b, c in checks]
md += ["", "## 대표 출력\n"]
for name, text, n in (("목록", lst, 40), ("BTF 전체", dump, 120), ("맵 하나", dmap, 20), ("프로그램 하나", dprog, 30),
                      ("맵 출력", pretty, 40), ("시스템 콜", st, 10), ("커널 BTF", raw, 30), ("vmlinux.h", hdr, 40),
                      ("빈칸", pad, 40), ("연습 1 맵", x1m, 40), ("연습 1 프로그램", x1p, 40), ("연습 2", x2, 60)):
    lines = [l[:300] for l in text.splitlines() if l.strip()][:n]
    md.append(f"### {name}\n\n```\n" + "\n".join(lines) + "\n```\n")
(out / "summary.md").write_text("\n".join(md))
print("\n".join(md))
sys.exit(0 if ok else 1)
