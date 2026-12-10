# make            → 커널 쪽 .o, skeleton, 사용자 쪽 실행 파일
ARCH    ?= $(shell uname -m | sed 's/x86_64/x86/;s/aarch64/arm64/')
BPFTOOL ?= bpftool
BPF_CFLAGS = -target bpf -D __TARGET_ARCH_$(ARCH) -I/usr/include/$(shell uname -m)-linux-gnu -Wall -O2 -g

all: hello-buffer-config find-map manual-attach

vmlinux.h:
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $@

hello-buffer-config.bpf.o: %.o: %.c vmlinux.h hello-buffer-config.h
	clang $(BPF_CFLAGS) -c $< -o $@
	llvm-strip -g $@

hello-buffer-config.skel.h: hello-buffer-config.bpf.o
	$(BPFTOOL) gen skeleton $< > $@

hello-buffer-config: hello-buffer-config.c hello-buffer-config.skel.h hello-buffer-config.h
	cc -g -O2 -Wall -o $@ $< -lbpf -lelf -lz

find-map manual-attach: %: %.c
	cc -g -O2 -Wall -o $@ $< -lbpf -lelf -lz

clean:
	rm -f *.o *.skel.h vmlinux.h hello-buffer-config find-map manual-attach
