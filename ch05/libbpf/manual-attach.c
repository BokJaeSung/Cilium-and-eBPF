// 연습 6: skeleton 없이 .o 파일을 열고, SEC("kprobe") 프로그램을 직접 붙인다
#include <stdio.h>
#include <time.h>
#include <bpf/libbpf.h>
#include "hello-buffer-config.h"

static void handle_event(void *ctx, int cpu, void *data, unsigned int sz)
{
	struct data_t *m = data;
	printf("%-6d %-6d %-16s %-16s %s\n", m->pid, m->uid, m->command, m->path, m->message);
}

int main(int argc, char **argv)
{
	const char *file = argc > 1 ? argv[1] : "hello-kprobe.bpf.o";
	const char *func = argc > 2 ? argv[2] : "__x64_sys_execve";
	setvbuf(stdout, NULL, _IOLBF, 0);

	struct bpf_object *obj = bpf_object__open_file(file, NULL);
	if (!obj) { printf("open failed\n"); return 1; }
	if (bpf_object__load(obj)) { printf("load failed\n"); return 1; }

	struct bpf_program *prog = bpf_object__find_program_by_name(obj, "hello");
	printf("section \"%s\" → type %s\n", bpf_program__section_name(prog),
	       libbpf_bpf_prog_type_str(bpf_program__type(prog)));
	struct bpf_link *link = bpf_program__attach_kprobe(prog, false, func);
	if (!link) { printf("attach failed\n"); return 1; }
	printf("attached kprobe to %s\n", func);

	struct bpf_map *map = bpf_object__find_map_by_name(obj, "output");
	struct perf_buffer *pb = perf_buffer__new(bpf_map__fd(map), 8, handle_event, NULL, NULL, NULL);
	printf("ready\n");
	time_t t0 = time(NULL);
	while (time(NULL) - t0 < 6)
		perf_buffer__poll(pb, 100);

	perf_buffer__free(pb);
	bpf_link__destroy(link);
	bpf_object__close(obj);
	return 0;
}
