// 사용자 쪽: skeleton 으로 열고, 로드하고, 붙이고, perf 버퍼를 읽는다
//   -m 글자  load 전에 전역 변수 message 를 바꾼다 (open 과 load 사이)
//   -l 글자  load 뒤 3초가 지나면 message 를 바꾼다
//   -c       my_config 에 UID 별 메시지를 넣는다 (연습 5)
//   -t 초    이 시간이 지나면 끝낸다 (기본 10)
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <time.h>
#include <bpf/libbpf.h>
#include "hello-buffer-config.h"
#include "hello-buffer-config.skel.h"

static int libbpf_print_fn(enum libbpf_print_level level, const char *format, va_list args)
{
	if (level >= LIBBPF_DEBUG)
		return 0;
	return vfprintf(stderr, format, args);
}

static void handle_event(void *ctx, int cpu, void *data, unsigned int data_sz)
{
	struct data_t *m = data;
	printf("%-6d %-6d %-16s %-16s %s\n", m->pid, m->uid, m->command, m->path, m->message);
}

static void lost_event(void *ctx, int cpu, long long unsigned int cnt)
{
	printf("lost %llu events on CPU #%d\n", cnt, cpu);
}

static double now(void)
{
	struct timespec t;
	clock_gettime(CLOCK_MONOTONIC, &t);
	return t.tv_sec + t.tv_nsec / 1e9;
}

static void set_msg(char *dst, const char *src)
{
	strncpy(dst, src, 11);
	dst[11] = 0;
}

static void set_config(struct hello_buffer_config_bpf *skel, unsigned int uid, const char *msg)
{
	struct { char message[12]; } v = {};
	set_msg(v.message, msg);
	int err = bpf_map__update_elem(skel->maps.my_config, &uid, sizeof(uid), &v, sizeof(v), BPF_ANY);
	printf("my_config[%u] = \"%s\" (err %d)\n", uid, v.message, err);
}

int main(int argc, char **argv)
{
	const char *pre = NULL, *late = NULL;
	int config = 0, opt, err;
	double timeout = 10;

	while ((opt = getopt(argc, argv, "m:l:ct:")) != -1) {
		if (opt == 'm') pre = optarg;
		else if (opt == 'l') late = optarg;
		else if (opt == 'c') config = 1;
		else if (opt == 't') timeout = atof(optarg);
	}
	setvbuf(stdout, NULL, _IOLBF, 0);
	libbpf_set_print(libbpf_print_fn);

	struct hello_buffer_config_bpf *skel = hello_buffer_config_bpf__open();
	if (!skel) {
		printf("Failed to open BPF object\n");
		return 1;
	}
	if (pre) {
		set_msg(skel->data->message, pre);
		printf("open 뒤 load 전: message = \"%s\"\n", skel->data->message);
	}
	err = hello_buffer_config_bpf__load(skel);
	if (err) {
		printf("Failed to load BPF object: %d\n", err);
		hello_buffer_config_bpf__destroy(skel);
		return 1;
	}
	if (config) {
		set_config(skel, 0, "Hey root!");
		const char *s = getenv("SUDO_UID");
		if (s)
			set_config(skel, atoi(s), "Hi runner!");
	}
	err = hello_buffer_config_bpf__attach(skel);
	if (err) {
		printf("Failed to attach BPF skeleton: %d\n", err);
		hello_buffer_config_bpf__destroy(skel);
		return 1;
	}
	struct perf_buffer *pb = perf_buffer__new(bpf_map__fd(skel->maps.output), 8,
						  handle_event, lost_event, NULL, NULL);
	if (!pb) {
		printf("Failed to create perf buffer\n");
		hello_buffer_config_bpf__destroy(skel);
		return 1;
	}
	printf("ready\n");

	double t0 = now();
	int changed = 0;
	while (now() - t0 < timeout) {
		err = perf_buffer__poll(pb, 100);
		if (err < 0 && err != -EINTR) {
			printf("Error polling perf buffer: %d\n", err);
			break;
		}
		if (late && !changed && now() - t0 > 3) {
			set_msg(skel->data->message, late);
			printf("load 뒤: message = \"%s\"\n", skel->data->message);
			changed = 1;
		}
	}
	perf_buffer__free(pb);
	hello_buffer_config_bpf__destroy(skel);
	return 0;
}
