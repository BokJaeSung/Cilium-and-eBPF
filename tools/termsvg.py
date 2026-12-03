#!/usr/bin/env python3
"""README 의 출력 블록을 터미널 창 모양 SVG 로 그린다.

  python3 tools/termsvg.py ch04/README.md

README 에서 아래 모양을 찾아 img/이름.svg 를 만든다. 글자는 README 의 코드 블록에서 읽는다.

  <!-- term: img/이름.svg | 창 제목 | 노랗게 칠할 정규식(없어도 된다) -->
  … <details> … ```text … ``` … </details>
"""
import html
import pathlib
import re
import sys

FG, DIM, KEY, NUM, FN, STR, ERR = "#c9d1d9", "#8b949e", "#f2cc60", "#7ee787", "#79c0ff", "#ffa657", "#ff7b72"
RULES = [                                                   # 앞에 있는 규칙이 먼저다
    (DIM, r"(?:(?<=\s\s)|^)#\s.*$"),                        # 설명
    (DIM, r"^;.*$|^---.*$|/\*.*?\*/|…"),                    # 원본 C 줄, 구분선, 생략
    (ERR, r"-1 ENOENT"),
    (NUM, r"(?<=\s= )(?:0x[0-9a-f]+|\d+)(?=\s|$)"),           # 반환값
    (NUM, r"(?<=fd=)\d+|(?<=^ioctl\()\d+|(?<=^epoll_ctl\()\d+|(?<=^epoll_wait\()\d+|(?<=SET_BPF, )\d+|(?<=CTL_ADD, )\d+|(?<=MAP_SHARED, )\d+"),
    (FN, r"^(?:bpf|perf_event_open|ioctl|mmap|poll|epoll_\w+)(?=\()"),
    (KEY, r"\b(?:BPF|PERF|EPOLL)_\w+"),
    (KEY, r"\bHi there\b|\bHi runner!|\bHello World\b|(?<=tracepoint )sys_enter_openat|\bprog 226\b|^226(?=:)|run_cnt \d+"),
    (STR, r'"[^"]*"'),
]
FS, LH, PAD, TOP, W = 13, 21, 18, 34, 880
MONO = "ui-monospace,SFMono-Regular,'SF Mono',Menlo,Consolas,'Liberation Mono',monospace"


def lexer(hl):
    rules = RULES[:2] + ([(KEY, hl)] if hl else []) + RULES[2:]
    return [c for c, _ in rules], re.compile("|".join(f"({p})" for _, p in rules))


def color(line, colors, lex):
    if line.startswith("$ "):
        return f'<tspan fill="{NUM}">$</tspan> <tspan fill="#f0f6fc">{html.escape(line[2:])}</tspan>'
    out, pos = "", 0
    for m in lex.finditer(line):
        if not m[0]:
            continue
        out += html.escape(line[pos:m.start()], quote=False)
        out += f'<tspan fill="{colors[m.lastindex - 1]}">{html.escape(m[0], quote=False)}</tspan>'
        pos = m.end()
    return out + html.escape(line[pos:], quote=False)


def svg(title, text, hl):
    colors, lex = lexer(hl)
    lines = text.expandtabs(8).rstrip("\n").split("\n")
    h = TOP + len(lines) * LH + 22
    o = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {h}" width="{W}" height="{h}" role="img" aria-label="{html.escape(title)}">',
         f'<rect x=".5" y=".5" width="{W-1}" height="{h-1}" rx="9" fill="#0d1117" stroke="#30363d"/>',
         f'<path d="M1,{TOP} V10 a9,9 0 0 1 9,-9 H{W-10} a9,9 0 0 1 9,9 V{TOP} z" fill="#161b22"/><path d="M1,{TOP} H{W-1}" stroke="#30363d"/>']
    o += [f'<circle cx="{18+i*18}" cy="17" r="5.5" fill="{c}"/>' for i, c in enumerate(("#ff5f57", "#febc2e", "#28c840"))]
    o.append(f'<g font-family="{MONO}" font-size="{FS}"><text x="{W/2}" y="21.5" text-anchor="middle" font-size="12" fill="{DIM}">{html.escape(title)}</text>')
    for i, l in enumerate(lines):
        if l.strip():
            o.append(f'<text x="{PAD}" y="{TOP+24+i*LH}" fill="{FG}" xml:space="preserve" style="white-space:pre">{color(l, colors, lex)}</text>')
    return "\n".join(o + ["</g></svg>"]) + "\n"


for name in sys.argv[1:]:
    md = pathlib.Path(name)
    for path, title, hl, text in re.findall(r"<!-- term: (\S+) \| (.*?)(?: \| (.*?))? -->.*?```text\n(.*?)```", md.read_text(), re.S):
        long = [l for l in text.split("\n") if len(l.expandtabs(8)) > 104]
        if long:
            sys.exit(f"{path}: 한 줄이 104자를 넘는다\n" + "\n".join(long))
        f = md.parent / path
        f.parent.mkdir(exist_ok=True)
        f.write_text(svg(title, text, hl))
        print(f)
