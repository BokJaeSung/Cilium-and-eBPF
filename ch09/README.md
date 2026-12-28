# ch09 — 보안: seccomp · 시스템 콜 기록 · TOCTOU · BPF LSM · 종료 신호

seccomp 로 시스템 콜을 거르는 것에서 시작해, eBPF 로 기록한 시스템 콜 목록을 규칙으로 쓴다. 시스템 콜 입구에서 읽은 파일 이름이 실제로 열린 파일과 다를 수 있음을 확인하고, LSM 훅과 `bpf_send_signal()` 로 커널 안에서 막는다.

- 글: [Cilium & eBPF.10 Runtime Security with eBPF](https://kukie.tech/posts/cilium-ebpf-10/)
- 워크플로: [`.github/workflows/ch09.yml`](../.github/workflows/ch09.yml)
- 실행 기록: [Actions run 52288876155](https://github.com/BokJaeSung/Cilium-and-eBPF/actions/runs/52288876155) — 커널 `7.0.0-1020-azure`
  - Summary 에 판정 표와 전체 출력, 아티팩트 `ch09-*` 에 단계별 출력 원본이 있다 (90일 보관)
- 판정 스크립트: [`summarize.py`](summarize.py) — 9개 항목 전부 통과

아래 출력은 모두 이 실행에서 옮겼다. 규칙 파일의 긴 경로는 `out/` 부터만 적고, 3절에서는 프로그램을 시작할 때 라이브러리를 여는 줄을 뺐다.

## 실행 환경

```
arch:    x86_64
kernel:  7.0.0-1020-azure
os:      Ubuntu 24.04.5 LTS
clang:   Ubuntu clang version 18.1.3 (1ubuntu1)
libbpf:  1:1.3.0-2ubuntu0.1
bpftool: bpftool v7.5.0
runner uid: 1001
```

## 파일

| 파일 | 내용 |
|---|---|
| `seccomp.c` | strict 모드, 그리고 `socket(AF_PACKET)` 만 거부하는 필터(cBPF) |
| `record.bpf.c` · `profile.py` | cgroup 마다 부른 시스템 콜을 맵에 적고, seccomp 프로파일로 바꾼다 |
| `jail.c` | 번호 목록에 있는 시스템 콜만 허용하고 명령을 실행한다 |
| `app.py` | 파일을 저장하고, 실패하면 UDP 로 알리는 앱 |
| `swap.c` · `toctou.bpf.c` | `openat()` 을 부르는 동안 이름을 바꾸는 앱, 입구 · `fd_install` · 출구에서 이름을 적는 프로그램 |
| `lsm_log.bpf.c` · `lsm_deny.bpf.c` | `lsm/path_chmod` 훅에서 기록, 거부 |
| `fmod_deny.bpf.c` | 같은 거부를 `fmod_ret/security_path_chmod` 로 |
| `reader.c` | 비밀 파일을 읽어 두 번 저장하는 앱 |
| `notify.bpf.c` · `watcher.c` | 링 버퍼로 알리고 유저 공간에서 `kill()` |
| `kill.bpf.c` | 커널 안에서 `bpf_send_signal(9)` |
| `lab.sh` · `lsm.sh` | 전체 실행, LSM 부분. 단계별 출력은 `out/<단계>.txt` |

실습 프로그램이 붙는 자리의 커널 코드도 [`kernel/`](kernel) 에 옮겨 두었다. 리눅스 v7.0 에서 필요한 함수만 그대로 옮긴 읽기용이고, 함수마다 원본 링크가 있다.

| 파일 | 내용 |
|---|---|
| [`kernel/open.c`](kernel/open.c) | `openat()` 에서 LSM 훅을 지나 `fd_install()` 까지 |
| [`kernel/chmod.c`](kernel/chmod.c) | `chmod()` 에서 `security_path_chmod()`, eBPF 프로그램이 연결되는 빈 함수까지 |
| [`kernel/write.c`](kernel/write.c) | `write()` 에서 쓰기 전에 묻는 `security_file_permission()` 까지 |

## 실행 방법

```bash
sudo ./lab.sh      # x86-64, clang, llvm, gcc, libbpf-dev, bpftool, python3 이 필요하다
```

`/t` 와 `/full` 에 시험용 파일을 만들고 그 파일만 읽는다. LSM 부분은 `/sys/kernel/security/lsm` 에 `bpf` 가 있어야 막힌다. 워크플로는 러너에 `bpf` 가 없을 때만 `lsm=…,bpf` 로 부팅한 VM 에서 `lsm.sh` 를 다시 돌린다. 이번 러너에는 켜져 있었다.

## 1. seccomp strict 모드와 필터

해보는 것: strict 모드에서 `openat()` 을 부르고, 필터를 붙인 앞뒤로 `socket()` 을 부른다.

<!-- term: img/seccomp.svg | strict 모드와 BPF 필터 | Killed|종료 코드 137|not permitted|Seccomp:.* -->
<img src="img/seccomp.svg" alt="strict 모드와 BPF 필터" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ ./seccomp strict; echo "종료 코드 $?"
write() 는 허용
./lab.sh: line 10:  4237 Killed                  ./seccomp strict
종료 코드 137

$ ./seccomp filter
전 socket(AF_INET) → OK
전 socket(AF_PACKET) → OK
후 socket(AF_INET) → OK
후 socket(AF_PACKET) → Operation not permitted
Seccomp:	2
```

</details>

알게 된 것:

- strict 모드는 `read` · `write` · `_exit` · `sigreturn` 밖의 시스템 콜을 부르면 종료시킨다(137 = 128 + SIGKILL 9).
- 필터는 번호와 함께 인자도 볼 수 있다. 같은 `socket()` 에서 첫 인자가 `AF_PACKET` 일 때만 거부한다.
- `execve()` 뒤에도 필터가 남는다. 마지막 줄의 `Seccomp: 2` 는 `exec` 로 바뀐 `grep` 의 상태다.

→ 글: [10편 3.1 strict 모드와 필터](https://kukie.tech/posts/cilium-ebpf-10/#31-strict-모드와-필터)

## 2. 기록으로 만든 규칙

해보는 것: `app.py` 가 평소에 부르는 시스템 콜을 기록해 그것만 허용한다. 그 규칙으로 디스크가 꽉 찬 상황을 실행한 뒤, 그 상황까지 기록해 다시 만든다.

<!-- term: img/record.svg | eBPF 로 기록한 시스템 콜과 규칙 | ^\d+ 개|알림도 실패.*|알림 전송 -->
<img src="img/record.svg" alt="eBPF 로 기록한 시스템 콜과 규칙" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ in_cg python3 app.py /t/data
저장 성공

$ profile normal
35 개: access arch_prctl brk close dup2 epoll_create1 execve exit_group fcntl fstat futex getcwd
    getdents64 getegid geteuid getgid getrandom gettid getuid ioctl lseek mmap mprotect munmap
    newfstatat openat pread64 prlimit64 read readlink rseq rt_sigaction set_robust_list
    set_tid_address write

$ ./jail out/normal.nr python3 app.py /t/data   # 기록한 것만 허용
저장 성공

$ python3 app.py /full/data                      # 규칙 없음, 디스크 가득
저장 실패: No space left on device
알림 전송

$ ./jail out/normal.nr python3 app.py /full/data   # 기록한 것만 허용, 디스크 가득
저장 실패: No space left on device
알림도 실패: Operation not permitted

$ in_cg python3 app.py /t/data; in_cg python3 app.py /full/data
저장 성공
저장 실패: No space left on device
알림 전송

$ profile both
39 개: access arch_prctl brk close dup2 epoll_create1 execve exit_group fcntl fstat futex getcwd
    getdents64 getegid geteuid getgid getpeername getrandom getsockname gettid getuid ioctl lseek
    mmap mprotect munmap newfstatat openat pread64 prlimit64 read readlink rseq rt_sigaction sendto
    set_robust_list set_tid_address socket write

$ ./jail out/both.nr python3 app.py /full/data   # 두 경우를 모두 기록한 규칙
저장 실패: No space left on device
알림 전송
```

</details>

알게 된 것:

- 평소 기록은 35개, 오류 상황까지는 39개다. 차이는 `socket` · `sendto` · `getsockname` · `getpeername` 이다.
- 평소만 기록한 규칙은 저장에 성공하는 동안 문제가 없다가, 디스크가 꽉 찬 날 알림까지 막는다.

→ 글: [10편 3.2 기록으로 만드는 규칙](https://kukie.tech/posts/cilium-ebpf-10/#32-기록으로-만드는-규칙)

## 3. 경로 바꿔치기 (TOCTOU)

해보는 것: 한 스레드가 `openat()` 을 10만 번 부르는 동안 다른 스레드가 같은 버퍼의 이름을 `memo` ↔ `priv` 로 바꾼다. 입구에서 읽은 이름, `fd_install()` 에 온 파일, 출구에서 fd 표로 찾은 파일을 비교한다.

<!-- term: img/toctou.svg | 입구 · fd_install · 출구에서 본 이름 | 입구 memo.txt +fd_install priv.txt.*|입구 priv.txt +fd_install memo.txt.* -->
<img src="img/toctou.svg" alt="입구 · fd_install · 출구에서 본 이름" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ ./swap 100000
앱이 실제로 읽은 내용: memo 100000번, priv 0번

$ results
 100000번  입구 memo.txt  fd_install memo.txt  출구 memo.txt

$ ./swap 100000 attack
앱이 실제로 읽은 내용: memo 49993번, priv 50007번

$ results
  26156번  입구 priv.txt  fd_install priv.txt  출구 priv.txt
  25998번  입구 memo.txt  fd_install memo.txt  출구 memo.txt
  23995번  입구 priv.txt  fd_install memo.txt  출구 memo.txt
  23851번  입구 memo.txt  fd_install priv.txt  출구 priv.txt
```

</details>

알게 된 것:

- 이름을 바꾸면 입구에서 본 이름의 절반 가까이가 실제로 열린 파일과 다르다. `sys_enter` 에서 읽은 뒤 커널이 이름을 다시 읽기 때문이다.
- `fd_install()` 과 출구는 커널이 연 `struct file` 을 보므로 항상 같고, 앱이 읽은 내용과도 맞는다.

→ 글: [10편 5.1 입구에서 읽은 이름](https://kukie.tech/posts/cilium-ebpf-10/#51-입구에서-읽은-이름)

## 4. LSM 훅으로 chmod 막기

해보는 것: `path_chmod` 훅에서 기록만 하고, 다음에는 `secret.txt` 를 거부한다. 같은 거부를 `fmod_ret` 으로도 한다.

<!-- term: img/lsm.svg | path_chmod 훅 | LSM: .*|Operation not permitted|trace: chmod.* -->
<img src="img/lsm.svg" alt="path_chmod 훅" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
커널 7.0.0-1020-azure
LSM: lockdown,capability,landlock,yama,apparmor,bpf,ima,evm

== none
$ chmod 777 secret.txt
  → 777
$ chmod 777 other.txt
  → 777

== lsm_log
$ chmod 777 secret.txt
  → 777
$ chmod 777 other.txt
  → 777
  trace: chmod secret.txt 777
  trace: chmod other.txt 777

== lsm_deny
$ chmod 777 secret.txt
chmod: changing permissions of 'secret.txt': Operation not permitted
  → 600
$ chmod 777 other.txt
  → 777

== fmod_deny
$ chmod 777 secret.txt
chmod: changing permissions of 'secret.txt': Operation not permitted
  → 600
$ chmod 777 other.txt
  → 777
```

</details>

알게 된 것:

- LSM 훅은 권한을 바꾸기 전에 불린다. `-EPERM` 을 돌려주면 `chmod` 가 실패하고 파일은 600 그대로다.
- `fmod_ret` 은 `security_` 로 시작하는 함수의 결과를 바꿀 수 있어 같은 결과가 나온다.
- `bpf_printk()` 는 `%o` 를 받지 않는다. 처음에는 기록이 비어 있어 권한을 세 자리로 나눠 찍도록 고쳤다.

→ 글: [10편 6.1 chmod 거부](https://kukie.tech/posts/cilium-ebpf-10/#61-chmod-거부)

## 5. 유저 공간의 kill 과 bpf_send_signal

해보는 것: `reader` 는 `/t/priv.txt` 를 읽어 바로 한 번, 0.05초 뒤에 한 번 더 저장한다. 200번씩 실행하면서 저장된 횟수를 센다.

<!-- term: img/signal.svg | 비동기 종료와 동기 종료 | 저장 \d+,|종료당함 \d+ -->
<img src="img/signal.svg" alt="비동기 종료와 동기 종료" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ leak   # 아무것도 안 붙임
200번 실행: 읽어서 저장 200, 0.05초 뒤 두 번째 저장 200, 종료당함 0

$ leak   # 비동기: 알림을 받고 유저 공간에서 kill
200번 실행: 읽어서 저장 198, 0.05초 뒤 두 번째 저장 0, 종료당함 200

$ leak   # 동기: 커널 안에서 bpf_send_signal(9)
200번 실행: 읽어서 저장 0, 0.05초 뒤 두 번째 저장 0, 종료당함 200

$ cat /t/priv.txt   # reader 가 아닌 프로그램
priv
```

</details>

알게 된 것:

- 유저 공간에서 `kill()` 하면 200번 모두 종료되지만 198번은 이미 첫 번째 저장을 마쳤다. 두 번째 저장은 한 번도 못 했다.
- `bpf_send_signal(9)` 은 앱이 `openat()` 에서 돌아오기 전에 처리되어 한 번도 저장하지 못했다.

→ 글: [10편 8.1 비동기와 동기](https://kukie.tech/posts/cilium-ebpf-10/#81-비동기와-동기)

## 실행마다 달라지는 값

- 3절의 횟수는 두 스레드가 겹치는 순간에 따라 달라진다. 판정은 어긋난 경우가 있는지, `fd_install` 과 출구가 항상 같은지만 본다.
- 비동기 종료에서 첫 번째 저장에 성공한 횟수도 달라진다. 앞선 실행에서는 196번이었다. 판정은 동기 종료의 저장이 0번인지만 본다.
- 러너의 커널과 LSM 목록은 바뀔 수 있다.
