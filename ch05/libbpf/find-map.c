// 고정해 둔 맵을 경로로 찾는다
#include <stdio.h>
#include <bpf/bpf.h>

int main(void)
{
	struct bpf_map_info info = {};
	unsigned int len = sizeof(info);

	int findme = bpf_obj_get("/sys/fs/bpf/findme");
	if (findme <= 0) {
		printf("No FD\n");
	} else {
		bpf_obj_get_info_by_fd(findme, &info, &len);
		printf("Name: %s\n", info.name);
	}
	return 0;
}
