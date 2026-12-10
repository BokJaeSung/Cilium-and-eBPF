# ch05 — BTF 와 vmlinux.h

eBPF 프로그램과 맵이 커널에 함께 올리는 BTF 를 `bpftool` 로 읽는다. 맵을 만들 때 BTF 가 어떻게 넘어가는지 strace 로 보고, 커널의 BTF 로 `vmlinux.h` 를 만든다. 마지막으로 BTFHub 에서 받은 커널 5.4 의 BTF 와 `task_struct` 의 필드 위치를 비교한다.

장의 뒷부분(libbpf 로 만든 CO-RE 프로그램, skeleton, 연습 3~6)은 [`libbpf/`](libbpf/README.md) 에 따로 있다.

- 글: [Cilium & eBPF.05 BTF and vmlinux.h](https://kukie.tech/posts/cilium-ebpf-05/) · 뒷부분 [06 CO-RE Programs with libbpf](https://kukie.tech/posts/cilium-ebpf-06/)
- 워크플로: [`.github/workflows/ch05.yml`](../.github/workflows/ch05.yml)
- 실행 기록
  - 1~7: [Actions run 48294120683](https://github.com/BokJaeSung/Cilium-and-eBPF/actions/runs/48294120683) — 커널 `7.0.0-1018-aws`
  - 연습: [Actions run 48296410056](https://github.com/BokJaeSung/Cilium-and-eBPF/actions/runs/48296410056) — 커널 `7.0.0-1020-azure`
  - Summary 에 판정 표와 대표 출력, 아티팩트 `ch05-*` 에 단계별 출력 원본이 있다 (90일 보관)
- 판정 스크립트: [`summarize.py`](summarize.py) — 14개 항목 전부 통과

아래 출력은 모두 이 두 실행에서 옮겼다. 긴 출력은 필요한 줄만 남기고 `…` 로 줄였다.

## 실행 환경

```
arch:    x86_64
kernel:  7.0.0-1018-aws   (연습은 7.0.0-1020-azure)
os:      Ubuntu 24.04.5 LTS
bcc:     0.29.1+ds-1ubuntu7
clang:   18.1.3
pahole:  v1.25
bpftool: v7.5.0          (소스에서 빌드)
```

## 파일

| 파일 | 내용 |
|---|---|
| `hello_config.py` | 04 의 예제. `config` 맵(UID → 메시지)과 함께 BTF 를 올린다 |
| `pad.bpf.c` | 1바이트 필드 뒤에 8바이트 필드를 둔 구조체. 패딩과 연습 2 에 쓴다 |
| `lab.sh` | 아래 순서를 한 번에 돌리고 단계마다 `out/<단계>.txt` 에 남긴다 |
| [`libbpf/`](libbpf/README.md) | libbpf 와 CO-RE 로 다시 만든 `hello-buffer-config`, skeleton, 연습 3~6. 워크플로 `ch05-libbpf.yml` |

## 실행 방법

```bash
sudo ./lab.sh      # bpftool, strace, python3-bpfcc, clang, pahole(dwarves), xxd 가 필요하다
```

설치와 빌드 명령은 워크플로에 있다. 커널이 `CONFIG_DEBUG_INFO_BTF=y` 로 빌드되어 `/sys/kernel/btf/vmlinux` 가 있어야 한다.

## 1. BTF 목록

`hello_config.py` 를 띄워 둔 채로 커널에 있는 BTF 를 본다.

<!-- term: img/list.svg | bpftool btf list | name \[vmlinux\]|prog_ids 85|map_ids 13 -->
<img src="img/list.svg" alt="BTF 목록. 1번 vmlinux, 모듈 BTF, 예제가 올린 97번" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ bpftool btf list
1: name [vmlinux]  size 7175197B               # 커널 본체
2: name [aesni_intel]  size 5408B              # 여기부터 커널 모듈
…
21: name [btrfs]  size 284915B
…
97: name <anon>  size 2298B  prog_ids 85  map_ids 13
	pids python3(3309)                         # 예제가 올린 BTF
…
141: name <anon>  size 44641B
	pids bpftool(3338)                         # 이 목록을 찍는 bpftool 자신
```

</details>

- 한 줄이 BTF 하나다. `/sys/kernel/btf` 에는 커널 본체 1개와 모듈 75개의 파일이 있다.
- 97번은 프로그램 85번(`hello`)과 맵 13번(`config`)이 함께 쓴다. 같은 코드에서 나온 프로그램과 맵은 BTF 하나를 나눠 쓴다.
- `output` 맵(12번)은 목록에 없다. 데이터를 넘기기만 하는 perf 버퍼라 값의 모양을 적을 필요가 없다.

→ 글: [05편 4.2 BTF 목록](https://kukie.tech/posts/cilium-ebpf-05/#42-btf-목록)

## 2. BTF 읽기

97번의 내용이다. 모두 57줄이고, 한 줄이 타입 하나다.

<!-- term: img/dump.svg | bpftool btf dump id 97 | 'user_msg_t'|'u32'|'__u32'|'hello' -->
<img src="img/dump.svg" alt="u32 에서 unsigned int 까지, user_msg_t 에서 char 배열까지 번호로 이어지는 타입" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ bpftool btf dump id 97
[1] TYPEDEF 'u32' type_id=2                                   # u32 → 2번
[2] TYPEDEF '__u32' type_id=3                                 # __u32 → 3번
[3] INT 'unsigned int' size=4 bits_offset=0 nr_bits=32 encoding=(none)
[4] STRUCT 'user_msg_t' size=12 vlen=1                        # 12바이트, 필드 1개
	'message' type_id=6 bits_offset=0
[5] INT 'char' size=1 bits_offset=0 nr_bits=8 encoding=SIGNED
[6] ARRAY '(anon)' type_id=5 index_type_id=7 nr_elems=12      # char 12개
[7] INT '__ARRAY_SIZE_TYPE__' size=4 bits_offset=0 nr_bits=32 encoding=(none)
[8] STRUCT '____btf_map_config' size=16 vlen=2                # BCC 가 만든 키+값 묶음
	'key' type_id=1 bits_offset=0
	'value' type_id=4 bits_offset=32
…
[10] PTR '(anon)' type_id=0                                   # void *
[11] FUNC_PROTO '(anon)' ret_type_id=12 vlen=1
	'ctx' type_id=10
[12] INT 'int' size=4 bits_offset=0 nr_bits=32 encoding=SIGNED
[13] FUNC 'hello' type_id=11 linkage=static                   # int hello(void *ctx)
…
```

</details>

알게 된 것:

- BTF 는 같은 정의를 두 번 적지 않고 번호로 가리킨다. `u32` → `__u32` → `unsigned int` 처럼 기본 타입이 나올 때까지 따라가면 실제 모양이 나온다.
- 들여쓴 줄은 새 타입이 아니라 위 구조체의 필드다. 그래서 번호가 없다.
- 함수도 적힌다. `FUNC` 이 이름, `FUNC_PROTO` 가 받는 것과 돌려주는 것이다. 타입 0번은 따로 줄이 없고 `void` 를 뜻한다.
- 57개 중 15번부터는 BCC 가 `config.lookup()` 같은 문법을 위해 만든 구조체와 함수 포인터다.

→ 글: [05편 4.3 타입 한 줄 읽기](https://kukie.tech/posts/cilium-ebpf-05/#43-타입-한-줄-읽기), [4.6 함수와 함수 원형](https://kukie.tech/posts/cilium-ebpf-05/#46-함수와-함수-원형)

## 3. 맵을 만들 때 넘기는 BTF

`hello_config.py` 를 strace 아래에서 돌린 기록이다.

<!-- term: img/strace.svg | strace -e trace=bpf python3 hello_config.py | btf_fd=3|btf_key_type_id=1|btf_value_type_id=4|btf_size=2298 -->
<img src="img/strace.svg" alt="BTF 를 먼저 올리고, config 맵을 만들 때 btf_fd 와 키·값 타입 번호를 넘기는 시스템 콜" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
bpf(BPF_BTF_LOAD, {btf="…"…, btf_size=2298, …}, 32)              = 3
bpf(BPF_MAP_CREATE, {map_type=BPF_MAP_TYPE_PERF_EVENT_ARRAY,
                     map_name="output", btf_fd=0, …}, 72)        = 4
bpf(BPF_MAP_CREATE, {map_type=BPF_MAP_TYPE_HASH, key_size=4,
                     value_size=12, map_name="config", btf_fd=3,
                     btf_key_type_id=1, btf_value_type_id=4, …}, 72) = 5
```

</details>

- `btf_fd=3` 은 먼저 올린 BTF 전체, `btf_key_type_id=1` 과 `btf_value_type_id=4` 는 그 안의 줄 번호다. 2 의 출력에서 1번은 `u32`, 4번은 `user_msg_t` 다.
- 커널은 1번의 크기(4)가 `key_size` 와, 4번의 크기(12)가 `value_size` 와 같은지 확인한다.
- `output` 은 `btf_fd=0` 이다. BTF 없이 만든다.

→ 글: [05편 4.5 맵과 BTF](https://kukie.tech/posts/cilium-ebpf-05/#45-맵과-btf)

## 4. BTF 가 있는 맵과 없는 맵

같은 크기(키 4, 값 12)의 맵을 BTF 없이 하나 더 만들고 같은 값을 넣어 비교했다.

<!-- term: img/pretty.svg | bpftool map dump — config · nobtf | "Hey root!"|"Hi runner!"|48 65 79 20 72 6f 6f 74 -->
<img src="img/pretty.svg" alt="BTF 가 있는 config 는 이름과 문자열로, 없는 nobtf 는 바이트로 출력된다" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ bpftool map dump name config
[{
        "key": 1001,
        "value": {
            "message": "Hi runner!"
        }
    },{
        "key": 0,
        "value": {
            "message": "Hey root!"
        }
    }
]
$ bpftool map dump pinned /sys/fs/bpf/nobtf
key: 00 00 00 00  value: 48 65 79 20 72 6f 6f 74  21 00 00 00
Found 1 element
```

</details>

알게 된 것: 커널 안의 값은 둘 다 같은 바이트다. BTF 가 있어야 `bpftool` 이 12바이트를 `message` 라는 문자 배열로 읽는다.

→ 글: [05편 4.5 맵과 BTF](https://kukie.tech/posts/cilium-ebpf-05/#45-맵과-btf)

## 5. 필드 사이의 패딩

`pad.bpf.c` 의 구조체는 1바이트 `letter` 뒤에 8바이트 `number` 가 온다.

<!-- term: img/pad.svg | bpftool btf dump file pad.bpf.o · pahole | bits_offset=64|XXX 7 bytes hole -->
<img src="img/pad.svg" alt="number 가 64비트째에서 시작하고 pahole 이 7바이트 패딩을 표시한다" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ bpftool btf dump file pad.bpf.o
…
[5] STRUCT 'something' size=16 vlen=2
	'letter' type_id=6 bits_offset=0
	'number' type_id=7 bits_offset=64          # 1바이트째가 아니라 8바이트째
…
$ pahole -C something pad.bpf.o
struct something {
	char                       letter;               /*     0     1 */

	/* XXX 7 bytes hole, try to pack */

	unsigned long long         number;               /*     8     8 */
	…
```

</details>

알게 된 것: 8바이트 정수는 8의 배수 위치에 놓여서 `letter` 뒤 7바이트가 빈다. 필드 크기만으로는 위치를 계산할 수 없고, 위치를 직접 적은 BTF 가 필요하다.

→ 글: [05편 4.4 필드 위치와 패딩](https://kukie.tech/posts/cilium-ebpf-05/#44-필드-위치와-패딩)

## 6. 커널 BTF 와 vmlinux.h

커널 BTF 의 앞 32바이트와, 그 안의 `task_struct` 다.

<!-- term: img/raw.svg | 커널 BTF — 바이트와 task_struct | 9feb|'pid'|bits_offset=22144 -->
<img src="img/raw.svg" alt="커널 BTF 의 매직 9f eb, 타입 170,994개, task_struct 의 pid 위치" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ xxd -l 32 /sys/kernel/btf/vmlinux
00000000: 9feb 0100 1800 0000 0000 0000 a4e6 4100  ..............A.
00000010: a4e6 4100 6195 2b00 0000 0000 0000 000a  ..A.a.+.........
$ bpftool btf dump file /sys/kernel/btf/vmlinux | grep -c '^\['
170994
$ bpftool btf dump file /sys/kernel/btf/vmlinux | grep -E "^\[[0-9]+\] STRUCT 'task_struct' "
[157510] STRUCT 'task_struct' size=9856 vlen=270
$ bpftool btf dump file /sys/kernel/btf/vmlinux | awk … | grep -E "'(pid|tgid|comm|real_parent)' "
	'pid' type_id=143151 bits_offset=22144        # 2768바이트째
	'tgid' type_id=143151 bits_offset=22176
	'real_parent' type_id=27 bits_offset=22272
	'comm' type_id=63 bits_offset=26496
```

</details>

- `9f eb` 는 리틀엔디언으로 적힌 매직 `0xEB9F` 다. 헤더 길이 24(`0x18`), 타입 섹션 4,318,884바이트(`0x41e6a4`), 문자열 섹션 2,856,289바이트(`0x2b9561`)가 이어진다. 24 + 4,318,884 + 2,856,289 = 7,175,197 로 파일 크기와 같다.
- `pid` 는 22144비트째, 곧 2768바이트째에 있다.

이 BTF 를 C 로 바꾼 것이 `vmlinux.h` 다.

<!-- term: img/hdr.svg | bpftool btf dump file /sys/kernel/btf/vmlinux format c | preserve_access_index|169289|^#pragma.* -->
<img src="img/hdr.svg" alt="169,289줄짜리 vmlinux.h. 처음과 끝의 pragma, typedef 두 줄, task_struct" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h
$ wc -l vmlinux.h
169289 vmlinux.h
$ head -6 vmlinux.h
#ifndef __VMLINUX_H__
#define __VMLINUX_H__

#ifndef BPF_NO_PRESERVE_ACCESS_INDEX
#pragma clang attribute push (__attribute__((preserve_access_index)), apply_to = record)
#endif
$ grep -nE '^typedef (unsigned int __u32|__u32 u32);' vmlinux.h
33698:typedef unsigned int __u32;
33712:typedef __u32 u32;
$ grep -n '^struct task_struct {' vmlinux.h
141381:struct task_struct {
$ tail -4 vmlinux.h
#pragma clang attribute pop
#endif

#endif /* __VMLINUX_H__ */
```

</details>

알게 된 것:

- BTF 에 번호로 이어져 있던 `u32` → `__u32` → `unsigned int` 가 `typedef` 두 줄로 돌아온다.
- 처음과 끝의 `#pragma` 가 그 사이의 모든 구조체에 `preserve_access_index` 를 붙인다. 이 헤더로 컴파일하면 구조체 필드에 접근할 때마다 재배치 기록이 남는다.

→ 글: [05편 5.1 커널 BTF의 크기](https://kukie.tech/posts/cilium-ebpf-05/#51-커널-btf의-크기), [5.2 vmlinux.h 만들기](https://kukie.tech/posts/cilium-ebpf-05/#52-vmlinuxh-만들기)

## 7. 다른 커널의 task_struct

BTFHub 에서 Ubuntu 20.04 의 커널 5.4 BTF(`5.4.0-91-generic.btf`)를 받아 같은 명령으로 읽었다.

<!-- term: img/hub.svg | BTFHub — ubuntu 20.04 · 5.4.0-91-generic | \[146\]|\[28322\]|bits_offset=17920 -->
<img src="img/hub.svg" alt="커널 5.4 의 task_struct 는 9,216바이트이고 pid 는 17920비트째. task_struct 가 두 개 있다" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ OLD=/tmp/btfhub/5.4.0-91-generic.btf
$ ls -l $OLD
-rw-r----- 1 runner docker 4581383 Nov 30  2021 /tmp/btfhub/5.4.0-91-generic.btf
$ bpftool btf dump file $OLD | grep -c '^\['
106447
$ bpftool btf dump file $OLD | grep -E "^\[[0-9]+\] STRUCT 'task_struct' "
[146] STRUCT 'task_struct' size=9216 vlen=213
[28322] STRUCT 'task_struct' size=9216 vlen=213     # 같은 이름이 하나 더 있다
$ bpftool btf dump file $OLD | awk … | grep -E "'(pid|tgid|comm|real_parent)' "
	'pid' type_id=60 bits_offset=17920             # 2240바이트째
	'tgid' type_id=60 bits_offset=17952
	'real_parent' type_id=147 bits_offset=18048
	'comm' type_id=396 bits_offset=21440
```

</details>

결과: 같은 `pid` 가 다른 위치에 있다.

| | 커널 7.0 | 커널 5.4 |
|---|---|---|
| `task_struct` 크기 · 필드 수 | 9,856바이트 · 270개 | 9,216바이트 · 213개 |
| `pid` | 22144비트 = 2768바이트째 | 17920비트 = 2240바이트째 |
| `comm` | 26496비트 = 3312바이트째 | 21440비트 = 2680바이트째 |
| 타입 번호 | 157510 | 146 (28322 도 있음) |

알게 된 것: 커널 7.0 기준으로 컴파일한 `task->pid` 를 커널 5.4 에 그대로 올리면 528바이트 앞의 엉뚱한 필드를 읽는다. CO-RE 는 두 BTF 를 번호가 아니라 이름(`task_struct`, `pid`)으로 맞춰 이 숫자를 고친다.

→ 글: [05편 3.2 local BTF와 target BTF](https://kukie.tech/posts/cilium-ebpf-05/#32-local-btf와-target-btf), [5.3 BTF가 없는 커널](https://kukie.tech/posts/cilium-ebpf-05/#53-btf가-없는-커널)

## 8. 연습

연습 1, 2 는 BTF 를 읽는 것이라 이번에 했다. 연습 3~6 은 libbpf 로 만든 CO-RE 프로그램(`hello-buffer-config.bpf.o`)이 있어야 해서 [`libbpf/`](libbpf/README.md#7-연습-36) 에서 했다.

| 연습 | 확인하는 것 | 결과 |
|---|---|---|
| [1](#연습-1--btf-dump-map--prog-의-대상-고르기) | 맵과 프로그램을 여러 방법으로 골라도 같은 BTF 가 나오는지 | 같다. 프로그램의 BTF 는 BTF 전체 |
| [2](#연습-2--o-파일과-올린-뒤의-btf) | `.o` 의 BTF 와 커널에 올린 뒤의 BTF 가 같은지 | 섹션 크기 두 필드만 다르다 |
| [3~6](libbpf/README.md#7-연습-36) | `bpftool -d prog load` 의 재배치, 다른 `vmlinux.h` 로 빌드, 섹션 이름 바꾸기 | 5.4 헤더로 빌드한 `.o` 의 `pid` 2240 이 로드할 때 2768 로 고쳐진다 |

### 연습 1 — btf dump map · prog 의 대상 고르기

해보는 것: `bpftool` 은 맵을 `id`, `name`, `pinned` 로, 프로그램은 거기에 `tag` 까지 더해 고를 수 있다. 같은 맵과 프로그램을 모든 방법으로 골라 출력을 비교한다. 출력이 길어서 `md5sum` 으로 비교했다.

```bash
bpftool map pin id 13 /sys/fs/bpf/config
bpftool prog pin id 92 /sys/fs/bpf/hello
```

<!-- term: img/ex1.svg | bpftool btf dump map · prog — 고르는 방법 | 6a64a4f3f355438864dfb3b1ba039445|53fa83d94ff96225924587d13b47327d -->
<img src="img/ex1.svg" alt="맵 세 방법, 프로그램 네 방법이 모두 같은 해시. 프로그램의 BTF 는 btf dump id 와 같다" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ bpftool btf dump map id 13 | md5sum
6a64a4f3f355438864dfb3b1ba039445  -
$ bpftool btf dump map name config | md5sum
6a64a4f3f355438864dfb3b1ba039445  -
$ bpftool btf dump map pinned /sys/fs/bpf/config | md5sum
6a64a4f3f355438864dfb3b1ba039445  -
$ bpftool btf dump prog id 92 | md5sum
53fa83d94ff96225924587d13b47327d  -
$ bpftool btf dump prog name hello | md5sum
53fa83d94ff96225924587d13b47327d  -
$ bpftool btf dump prog tag 0979d7c8a36d5c92 | md5sum
53fa83d94ff96225924587d13b47327d  -
$ bpftool btf dump prog pinned /sys/fs/bpf/hello | md5sum
53fa83d94ff96225924587d13b47327d  -
$ bpftool btf dump prog id 92 | grep -c '^\['
57
$ bpftool btf dump id 84 | md5sum                   # 이 실행에서 예제의 BTF 는 84번
53fa83d94ff96225924587d13b47327d  -
```

</details>

맵은 뒤에 무엇을 보여 줄지도 고를 수 있다.

| 명령 끝 | 나오는 것 |
|---|---|
| (없음) · `kv` | 키와 값의 타입 두 줄 (`[1] u32`, `[4] user_msg_t`) |
| `key` · `value` | 그중 하나 |
| `all` | 그 맵이 쓰는 BTF 전체 57줄 |

알게 된 것:

- 고르는 방법은 맵이나 프로그램을 찾는 길만 다르다. 찾은 뒤에는 같은 BTF 를 읽는다.
- 프로그램의 BTF 는 그 프로그램 함수만이 아니라 BTF 전체다. `btf dump prog` 는 `btf dump id 84` 와 같은 57줄을 낸다. 같은 BTF 를 쓰는 맵도 `all` 로 보면 같은 57줄이 나온다.
- `btf dump prog … format c` 도 된다. `vmlinux.h` 와 같은 머리(`#pragma … preserve_access_index`)가 붙은 C 헤더가 나온다.

→ 글: [05편 4.5 맵과 BTF](https://kukie.tech/posts/cilium-ebpf-05/#45-맵과-btf)

### 연습 2 — .o 파일과 올린 뒤의 BTF

해보는 것: `pad.bpf.o` 를 `bpftool` 로 커널에 올리고, 파일 안의 BTF 와 커널에 올라간 BTF 를 비교한다.

```bash
bpftool prog load pad.bpf.o /sys/fs/bpf/pad
bpftool btf dump file pad.bpf.o            > ex2_file.txt
bpftool btf dump prog pinned /sys/fs/bpf/pad > ex2_prog.txt
diff ex2_file.txt ex2_prog.txt
```

<!-- term: img/ex2.svg | .o 의 BTF 와 커널에 올린 BTF | size=16|size=4|size=0 -->
<img src="img/ex2.svg" alt="13줄 중 DATASEC 두 줄의 size 만 0 에서 16, 4 로 바뀐다" width="880">

<details>
<summary>텍스트로 보기</summary>

```text
$ bpftool prog show pinned /sys/fs/bpf/pad
184: xdp  name pad  tag c9cdb6fbe761719f  gpl
	xlated 56B  jited 48B  memlock 4096B  map_ids 53
	btf_id 194
$ bpftool map show name pad.bss
53: array  name pad.bss  flags 0x400
	key 4B  value 16B  max_entries 1  memlock 8192B
	btf_id 194
$ grep -c '^\[' ex2_file.txt ex2_prog.txt
ex2_file.txt:13
ex2_prog.txt:13
$ diff ex2_file.txt ex2_prog.txt
15c15
< [12] DATASEC '.bss' size=0 vlen=1
---
> [12] DATASEC '.bss' size=16 vlen=1
17c17
< [13] DATASEC 'license' size=0 vlen=1
---
> [13] DATASEC 'license' size=4 vlen=1
```

</details>

결과: 거의 같지만 완전히 같지는 않다.

| | `.o` 파일 | 커널에 올린 뒤 |
|---|---|---|
| 타입 수 | 13 | 13 |
| 타입 번호 · 이름 · 필드 위치 | — | 모두 같다 |
| `DATASEC '.bss'` 의 `size` | 0 | 16 |
| `DATASEC 'license'` 의 `size` | 0 | 4 |

알게 된 것:

- `DATASEC` 은 전역 변수가 들어 있는 섹션의 타입이다. clang 은 섹션 크기를 0 으로 남기고, libbpf 가 올리기 전에 ELF 의 실제 섹션 크기로 채운다. 커널은 크기가 0 인 `DATASEC` 을 받지 않는다.
- 그래서 "같아야 한다" 는 타입 번호와 구조체 모양에 대한 말이다. 프로그램을 올리는 라이브러리는 BTF 를 조금 고쳐서 올린다.
- 전역 변수 `sample` 은 `pad.bss` 라는 배열 맵(항목 1개, 값 16바이트)이 된다. 이 맵의 값 타입이 `[12] DATASEC '.bss'` 다. 키는 BTF 가 없어 `btf dump map name pad.bss` 에 `[0] UNKNOWN` 으로 나온다.

→ 글: [05편 4.3 타입 한 줄 읽기](https://kukie.tech/posts/cilium-ebpf-05/#43-타입-한-줄-읽기)

## 실행마다 달라지는 값

- 프로그램 · 맵 · BTF 의 id, PID 는 실행마다 다르다. 첫 실행에서 예제의 BTF 는 97번, 연습을 돌린 실행에서는 84번이다.
- 러너 커널도 실행마다 바뀐다(aws · azure). 두 커널 모두 7.0 이고 `task_struct` 크기와 `pid` 위치(22144비트)는 같았다. 하지만 `task_struct` 의 타입 번호는 157510 과 160054 로 달랐고, 커널 BTF 크기도 7,175,197 과 7,320,981바이트로 달랐다. 타입 번호는 커널마다 달라서 CO-RE 는 번호가 아니라 이름으로 맞춘다.
