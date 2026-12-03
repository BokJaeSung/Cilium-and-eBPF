#!/usr/bin/env bash
# 꼬리 호출 예제의 출력은 수백만 줄이라 요약만 남기고 원본은 지운다: ./tail_summary.sh <이름>
f=out/$1.txt
{
  echo "total lines: $(wc -l < "$f")"
  echo "--- 꼬리 호출된 프로그램이 찍은 줄"
  grep -E "Executing|timer" "$f" | head -30
  echo "--- Another syscall 상위 번호"
  grep -o "Another syscall: [0-9]*" "$f" | sort | uniq -c | sort -rn | head -8
  echo "--- 기록한 프로세스 상위"
  grep -oE "^b'[[:space:]]*[^ ]+-[0-9]+" "$f" | sed -E "s/^b'[[:space:]]*//; s/-[0-9]+$//" \
    | sort | uniq -c | sort -rn | head -5
} | sed -E 's/provjobd[0-9]+/(러너 에이전트)/' > "out/$1_summary.txt"
rm "$f"
