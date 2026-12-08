#include <stdio.h>
#include <string.h>
#include <bpf/bpf.h>
#include "sys_read_freplace_target.skel.h"

int main(void)
{
	struct sys_read_freplace_target *skel = sys_read_freplace_target__open_and_load();
	struct bpf_prog_info info = {};
	__u32 info_len = sizeof(info);
	int err;

	if (!skel) {
		perror("load sys_read_freplace_target");
		return 1;
	}
	err = sys_read_freplace_target__attach(skel);
	if (!err)
		err = bpf_prog_get_info_by_fd(bpf_program__fd(skel->progs.on_read), &info, &info_len);
	if (err) {
		fprintf(stderr, "sys_read_freplace_target: %s\n", strerror(-err));
	} else {
		printf("%u\n", info.id);
		fflush(stdout);
		/* The test closes stdin after wprof finishes capturing. */
		(void)getchar();
	}
	sys_read_freplace_target__destroy(skel);
	return err != 0;
}
