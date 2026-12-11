/* Keep the fixture's partial types separate from the definitions in vmlinux.h. */
#define task_struct task_struct___vmlinux
#define signal_struct signal_struct___vmlinux
#define bpf_map_type bpf_map_type___vmlinux
#include <vmlinux.h>
#undef bpf_map_type
#undef signal_struct
#undef task_struct
#include <bpf/bpf_core_read.h>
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

struct task_struct {
	pid_t pid;
};

/* Only kernel BTF supplies the fields of this type to wprof. */
struct signal_struct;

/* The high word distinguishes an eight-byte read from the kernel's four-byte read. */
enum bpf_map_type {
	EIGHT_BYTE_VALUE = (1ULL << 32) | BPF_MAP_TYPE_ARRAY,
};

struct foo {
	struct foo **children;
	volatile struct foo *parent;
	struct task_struct *task;
	struct signal_struct *signal;
	int value;
	unsigned int flag : 1;
	enum bpf_map_type map_type;
	struct {
		int first;
		int second;
	} nested;
	enum { WIDE_NEGATIVE = -(1LL << 40) } wide_enum;
};

__weak int field_accessors_test_target(struct foo *p, struct foo **pp, struct foo ***ppp, int scalar)
{
	if (!p || !pp || !ppp)
		return 0;
	return *ppp == pp && *pp == p ? p->value : 0;
}

SEC("tp/syscalls/sys_enter_read")
int arg_field_accessors_test_target(void *ctx)
{
	struct task_struct *task = bpf_get_current_task_btf();
	/* Only the attached probe reads the parent's value. */
	volatile struct foo parent = { .value = 7 };
	struct foo child = {
		.parent = &parent,
		.task = task,
		.value = 42,
		.map_type = EIGHT_BYTE_VALUE,
		.nested.second = 19,
		.wide_enum = WIDE_NEGATIVE,
	};
	struct foo *p = &child;
	struct foo **pp = &p;

	BPF_CORE_READ_INTO(&child.signal, (struct task_struct___vmlinux *)task, signal);

	/* Referencing the local type ID keeps the pid field in the fixture's BTF. */
	return field_accessors_test_target(p, pp, &pp, bpf_core_type_id_local(struct task_struct));
}

typedef enum bpf_map_type kernel_enum_alias_t[2];

struct arrelem_data {
	int scalar;
	int *ptr;
	kernel_enum_alias_t enum_array;
	struct {
		int first;
		int second;
	} items[2];
	void *opaque;
	struct arrelem_data *next;
};

__weak int arrelem_accessors_test_target(struct arrelem_data *p, int *values)
{
	return 0;
}

SEC("tp/syscalls/sys_enter_read")
int arg_arrelem_accessors_test_target(void *ctx)
{
	int values[] = {11, 22, 33, 44};
	struct arrelem_data data = {
		.ptr = values,
		.enum_array = {0, EIGHT_BYTE_VALUE},
		.items = {{11, 22}, {33, 44}},
	};

	return arrelem_accessors_test_target(&data, values);
}

union container_word {
	int value;
	unsigned int bits;
};

struct container_sample {
	union container_word word;
	int tag;
	int *ptr;
	unsigned int flag : 1;
	/* Put deep behind 17 anonymous members, one past the lookup limit. */
#define FOUR_ANON_STRUCTS(member) struct { struct { struct { struct { member; }; }; }; }
	struct {
		FOUR_ANON_STRUCTS(FOUR_ANON_STRUCTS(FOUR_ANON_STRUCTS(FOUR_ANON_STRUCTS(int deep))));
	};
#undef FOUR_ANON_STRUCTS
};

__weak int container_of_test_target(struct container_sample *p, int *tag, int scalar, struct task_struct *task __arg_trusted)
{
	return 0;
}

SEC("tp/syscalls/sys_enter_read")
int arg_container_of_test_target(void *ctx)
{
	struct container_sample data = { .word.value = -1, .tag = 42 };

	return container_of_test_target(&data, &data.tag, 17, bpf_get_current_task_btf());
}

typedef char terminal_text_t[4];

struct terminal_data {
	struct terminal_data *next;
	terminal_text_t text;
	int numbers[2];
	double real;
	__int128 wide;
	char tail[];
};

__weak int terminal_test_target(struct terminal_data *p)
{
	return 0;
}

SEC("tp/syscalls/sys_enter_read")
int arg_terminal_test_target(void *ctx)
{
	struct terminal_data data = {};

	return terminal_test_target(&data);
}

char LICENSE[] SEC("license") = "GPL";
