#include <stdio.h>
#include <string.h>
#include <bpf/bpf.h>
#include "sys_read_freplace_target.skel.h"

int main(int argc, char **argv)
{
	struct sys_read_freplace_target *skel;
	struct bpf_program *prog, *target;
	struct bpf_prog_info info = {};
	__u32 info_len = sizeof(info);
	const char *name = argc > 1 ? argv[1] : "on_read";
	int err;

	if (argc > 2) {
		fprintf(stderr, "usage: %s [program-name]\n", argv[0]);
		return 1;
	}
	skel = sys_read_freplace_target__open();
	if (!skel) {
		perror("open sys_read_freplace_target");
		return 1;
	}
	target = bpf_object__find_program_by_name(skel->obj, name);
	if (!target) {
		fprintf(stderr, "unknown program: %s\n", name);
		sys_read_freplace_target__destroy(skel);
		return 1;
	}
	bpf_object__for_each_program(prog, skel->obj)
		bpf_program__set_autoload(prog, prog == target);
	err = sys_read_freplace_target__load(skel);
	if (!err)
		err = sys_read_freplace_target__attach(skel);
	if (!err)
		err = bpf_prog_get_info_by_fd(bpf_program__fd(target), &info, &info_len);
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
