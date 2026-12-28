# out/*.txt → summary.md, 기대한 결과인지 확인
import os, re, sys

out = sys.argv[1]
def rd(n):
    p = os.path.join(out, n + ".txt")
    return open(p).read() if os.path.exists(p) else ""
sec, rec, toc, sig, run, vm = map(rd, ["seccomp", "record", "toctou", "signal", "lsm_runner", "lsm_vm"])
def part(t, name): return (re.search(r"== %s\n(.*?)(?=\n== |\Z)" % name, t, re.S) or [0, ""])[1]
rows = [tuple(map(int, m)) for m in re.findall(r"읽어서 저장 (\d+), .*?두 번째 저장 (\d+), 종료당함 (\d+)", sig)]
checks = [
    ("strict 모드가 openat 에서 종료", "종료 코드 137" in sec and "나오지 않는다" not in sec),
    ("필터가 AF_PACKET 만 거부", "후 socket(AF_INET) → OK" in sec and "후 socket(AF_PACKET) → Operation not permitted" in sec),
    ("평소만 기록한 규칙은 알림을 막음", "알림도 실패" in rec),
    ("바꿔치기: 입구 memo, 실제 priv", bool(re.search(r"입구 memo\.txt +fd_install priv\.txt +출구 priv\.txt", toc))),
    ("fd_install 과 출구가 항상 일치", bool(toc) and all(a == b for a, b in re.findall(r"fd_install (\S+) +출구 (\S+)", toc))),
    ("LSM 이 파일 이름을 기록", "trace: chmod secret.txt 777" in part(vm or run, "lsm_log")),
    ("LSM 이 secret.txt 만 막음", part(vm or run, "lsm_deny").count("not permitted") == 1),
    ("fmod_ret 이 secret.txt 만 막음", part(run, "fmod_deny").count("not permitted") == 1),
    ("동기 종료는 한 번도 안 샘", len(rows) == 3 and rows[2][0] == 0),
]
md = ["## 확인", "", "| 항목 | 결과 |", "|---|---|"] + [f"| {n} | {'OK' if ok else '**실패**'} |" for n, ok in checks]
for n, t in [("seccomp", sec), ("record", rec), ("toctou", toc), ("lsm_runner", run), ("signal", sig)] + ([("lsm_vm", vm)] if vm else []):
    md += ["", f"### {n}", "```text", t.rstrip() or "(없음)", "```"]
open(os.path.join(out, "summary.md"), "w").write("\n".join(md) + "\n")
print("\n".join(md[:15]))
sys.exit(0 if all(ok for _, ok in checks) else 1)
