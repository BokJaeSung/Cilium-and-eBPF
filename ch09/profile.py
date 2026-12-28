# bpftool map dump -j < stdin → cgroup 하나의 시스템 콜 번호와 이름
import json, re, sys

cg, out = int(sys.argv[1]), sys.argv[2]
hdr = open("/usr/include/x86_64-linux-gnu/asm/unistd_64.h").read()
names = {int(n): s for s, n in re.findall(r"#define __NR_(\w+) (\d+)", hdr)}
nrs = sorted(e["formatted"]["key"]["nr"] for e in json.load(sys.stdin)
             if e["formatted"]["key"]["cgroup"] == cg)
open(out + ".nr", "w").write("\n".join(map(str, nrs)) + "\n")
got = sorted(names.get(n, str(n)) for n in nrs)
json.dump({"defaultAction": "SCMP_ACT_ERRNO",
           "syscalls": [{"names": got, "action": "SCMP_ACT_ALLOW"}]}, open(out + ".json", "w"))
print(len(got), "개:", " ".join(got))
