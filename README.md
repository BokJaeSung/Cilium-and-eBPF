# Cilium-and-eBPF

블로그 [Cilium & eBPF](https://kukie.tech/series/cilium-&-ebpf/) 시리즈의 편별 실습 모음.
실행은 GitHub Actions `ubuntu-24.04` 러너(x86-64)에서 하고, 결과는 각 폴더 README 와 Actions 실행 요약(Summary)에 남깁니다.

| 편 | 내용 |
|---|---|
| [ch02](ch02/) | BCC hello world, 해시 맵, perf·링 버퍼, 꼬리 호출 |
| [ch03](ch03/) | clang · bpftool 로 XDP 프로그램 컴파일, 로드, 부착, 떼기, 내리기 |
| [ch04](ch04/) | strace 로 본 `bpf()` · `perf_event_open()` 호출, 맵 값 바꾸기, 프로그램과 link 핀 |
