#include <vmlinux.h>
#include <bpf/bpf_helpers.h>

__noinline int global_read(u32 fd, u32 count)
{
	return fd + count;
}

SEC("tp/syscalls/sys_enter_read")
int on_read(struct syscall_trace_enter *ctx)
{
	return global_read(ctx->args[0], ctx->args[2]);
}

char LICENSE[] SEC("license") = "GPL";
