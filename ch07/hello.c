// 사용자 쪽: ./hello [프로그램 이름]
//   인자가 없으면 hello.bpf.o 의 프로그램을 모두 로드하고 붙인다 (책과 같다)
//   인자가 있으면 그 프로그램 하나만 로드하고 붙인다 (연습 2)
#include <stdio.h>
#include <string.h>
#include <signal.h>
#include <errno.h>
#include <bpf/libbpf.h>
#include "hello.h"
#include "hello.skel.h"

static volatile sig_atomic_t stop;
static void on_sig(int s) { stop = 1; }

static int print_fn(enum libbpf_print_level level, const char *fmt, va_list args)
{
	return level >= LIBBPF_DEBUG ? 0 : vfprintf(stderr, fmt, args);
}

static void handle_event(void *ctx, int cpu, void *data, unsigned int sz)
{
	struct data_t *m = data;
	printf("%-6d %-6d %-16s %-16s %s\n", m->pid, m->uid, m->command, m->path, m->message);
	fflush(stdout);
}

static void lost_event(void *ctx, int cpu, long long unsigned int n) { printf("lost event\n"); }

int main(int argc, char **argv)
{
	struct hello_bpf *skel;
	struct bpf_program *prog;
	struct perf_buffer *pb;
	int err;

	libbpf_set_print(print_fn);
	signal(SIGINT, on_sig);
	signal(SIGTERM, on_sig);

	skel = hello_bpf__open();
	if (!skel) { printf("open failed\n"); return 1; }

	if (argc > 1) {                                   // 연습 2: 고른 프로그램만 남긴다
		int found = 0;
		bpf_object__for_each_program(prog, skel->obj) {
			int keep = strcmp(bpf_program__name(prog), argv[1]) == 0;
			bpf_program__set_autoload(prog, keep);
			found |= keep;
		}
		if (!found) { printf("no program named %s\n", argv[1]); return 1; }
	}

	err = hello_bpf__load(skel);
	if (err) { printf("load failed: %d\n", err); hello_bpf__destroy(skel); return 1; }

	err = hello_bpf__attach(skel);                   // autoload 가 꺼진 프로그램은 건너뛴다
	if (err) { printf("attach failed: %d\n", err); hello_bpf__destroy(skel); return 1; }

	pb = perf_buffer__new(bpf_map__fd(skel->maps.output), 8, handle_event, lost_event, NULL, NULL);
	if (!pb) { printf("perf buffer failed\n"); hello_bpf__destroy(skel); return 1; }

	printf("ready\n"); fflush(stdout);
	while (!stop) {
		err = perf_buffer__poll(pb, 100);
		if (err < 0 && err != -EINTR) { printf("poll error %d\n", err); break; }
	}
	perf_buffer__free(pb);
	hello_bpf__destroy(skel);
	return 0;
}
