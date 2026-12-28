#!/usr/bin/env bash
# lsm.sh <이름표> — LSM 훅과 fmod_ret 으로 chmod 막기. 러너와, lsm= 에 bpf 를 넣어 부팅한 VM 에서 각각 돌린다
cd "$(dirname "$0")"
TAG=$1; F=out/lsm_$TAG.txt; T=/sys/kernel/tracing; P=/sys/fs/bpf/lsm
BPFTOOL=${BPFTOOL:-bpftool}
mountpoint -q /sys/kernel/security || mount -t securityfs none /sys/kernel/security
mountpoint -q /sys/fs/bpf || mount -t bpf none /sys/fs/bpf
mountpoint -q $T || mount -t tracefs none $T
D=$(mktemp -d); echo x > $D/secret.txt; echo x > $D/other.txt; cd $D
F=$OLDPWD/$F; S=$OLDPWD
{
  echo "커널 $(uname -r)"
  echo "LSM: $(cat /sys/kernel/security/lsm)"
  for p in none lsm_log lsm_deny fmod_deny; do
    chmod 600 secret.txt other.txt; echo > $T/trace; rm -rf $P; mkdir -p $P
    echo; echo "== $p"
    [ $p = none ] || "$BPFTOOL" prog loadall $S/$p.bpf.o $P autoattach || echo "attach 실패"
    for f in secret.txt other.txt; do
      echo "\$ chmod 777 $f"; chmod 777 $f 2>&1; echo "  → $(stat -c %a $f)"
    done
    sleep 0.3; grep -oE 'bpf_trace_printk: chmod.*' $T/trace | sed 's/bpf_trace_printk: /  trace: /'
    rm -rf $P; sleep 0.2
  done
} > $F 2>&1
cat $F
