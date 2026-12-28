# Cilium-and-eBPF

블로그 [Cilium & eBPF](https://kukie.tech/series/cilium-&-ebpf/) 시리즈의 편별 실습 모음.
실행은 GitHub Actions `ubuntu-24.04` 러너(x86-64)에서 하고, 결과는 각 폴더 README 와 Actions 실행 요약(Summary)에 남긴다. 폴더마다 글의 예제와, 예제를 조금씩 고쳐 보는 연습이 함께 있다.

| 편 | 내용 |
|---|---|
| [ch02](ch02/) | BCC hello world, 해시 맵, perf·링 버퍼, 꼬리 호출, 연습 5개 |
| [ch03](ch03/) | clang · bpftool 로 XDP 프로그램 컴파일, 올리기, 붙이기, 떼기, 내리기, 연습 4개 |
| [ch04](ch04/) | strace 로 본 `bpf()` · `perf_event_open()` 호출, 맵 값 바꾸기, 프로그램과 link 핀 |
| [ch05](ch05/) | `bpftool` 로 읽는 BTF, 맵을 만들 때 넘기는 타입 번호, `vmlinux.h`, BTFHub 커널 5.4 와 `task_struct` 위치 비교, 연습 2개 |
| [ch05/libbpf](ch05/libbpf/) | libbpf · CO-RE 로 다시 만든 `hello-buffer-config`, 컴파일 옵션, skeleton, 커널 5.4 헤더로 빌드해 재배치 확인, 연습 4개(3~6) |
| [ch06](ch06/) | 검증기 규칙을 하나씩 어긴 로드와 검증기 로그 — 헬퍼, 인자, 라이선스, 패킷 · 배열 범위, NULL, 컨텍스트, 루프, 반환값, 닿지 않는 명령, 연습 4개 |
| [ch07](ch07/) | 같은 `execve()` 를 kprobe · fentry · tracepoint · `tp_btf` · raw tracepoint 로, 커널 7.0 에서 깨지는 책 예제(`do_execve`, `struct filename`), 부착 타입에 따른 컨텍스트 접근, 연습 5개 |
| [ch08](ch08/) | XDP 로 ping 버리기, 붙이는 세 방식과 tcpdump, TC 로 방향별 차단과 직접 응답, XDP 로드밸런서와 체크섬, OpenSSL uprobe 로 암호화 전 내용 읽기 |
| [ch09](ch09/) | seccomp strict 모드와 필터, eBPF 로 기록한 시스템 콜로 규칙 만들기, 경로 바꿔치기(TOCTOU), BPF LSM 으로 chmod 막기, `bpf_send_signal()` 과 유저 공간 kill 비교 |
