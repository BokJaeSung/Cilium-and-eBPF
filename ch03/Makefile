ARCH   := $(shell uname -m)
CFLAGS := -target bpf -I/usr/include/$(ARCH)-linux-gnu -O2

all: hello.bpf.o hello-nog.bpf.o hello-func.bpf.o hello-abort.bpf.o

%.bpf.o: %.bpf.c
	clang $(CFLAGS) -g -c $< -o $@

# 같은 소스를 -g 없이 — BTF 가 없으면 맵 내용이 바이트로만 보인다
hello-nog.bpf.o: hello.bpf.c
	clang $(CFLAGS) -c $< -o $@

clean:
	rm -f *.o
