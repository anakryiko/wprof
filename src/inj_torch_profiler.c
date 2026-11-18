// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
/* Copyright (c) 2026 Meta Platforms, Inc. */
#define _GNU_SOURCE
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <dlfcn.h>
#include <unistd.h>
#include <pthread.h>
#include <sys/mman.h>

#include "inj.h"
#include "pytorch_data.h"
#include "strset.h"
#include "strcache.h"

/* ==================== RecordFunction hooking ====================
 *
 * PyTorch's RecordFunction callback system lets us capture ops on autograd
 * threads (pt_autograd_0, etc.) which never execute Python code and thus
 * can't be reached via PyEval_SetProfile.
 *
 * We resolve the C++ API symbols from libtorch_cpu.so via their mangled names
 * and construct the RecordFunctionCallback struct manually to match the ABI.
 */

/* Dump file state (own, not shared with inj_pytrace.c) */
#define TORCH_DUMP_BUF_SZ (256 * 1024)
#define TORCH_DUMP_MAX_STRS_SZ (16 * 1024 * 1024)

static struct chunker torch_chunker;	/* headerless event stream */
static FILE *torch_respool_dump;	/* resource pool (header + string pool), written at finalize */
static struct strset *torch_respool_strs;

static bool torch_active;
static pthread_mutex_t torch_lock;

/* We define a wrapper struct that exactly matches the C++ layout */
struct rf_callback_struct {
	void *start;        /* 0  */
	void *end;          /* 8  */
	double prob;        /* 16 */
	bool scopes[10];    /* 24 */
	bool needs_inputs;  /* 34 */
	bool needs_outputs; /* 35 */
	bool needs_ids;     /* 36 */
	u8 pad[3];          /* 37-39 */
} __attribute__((packed));

_Static_assert(sizeof(struct rf_callback_struct) == 40,
	       "rf_callback_struct must be 40 bytes");
/*
 * addGlobalCallback takes a 40-byte RecordFunctionCallback struct by value.
 * On x86_64, structs >16 bytes are passed on the stack. On aarch64, they're
 * passed by indirect reference (pointer in x0). In both cases the C compiler
 * generates the correct calling convention automatically when we call through
 * a function pointer typed to take the struct by value.
 *
 * RecordFunction C++ APIs — resolved before inject
 */
static u64 (*rf_add_global_callback)(struct rf_callback_struct cb);
static const char *(*rf_name)(const void *record_fn);
static void (*rf_remove_callback)(u64 handle);

static u64 rf_callback_handle;
static bool rf_active;

/*
 * at::RecordFunction field offsets, the same on x86_64 and aarch64 with
 * libstdc++ since PyTorch 2.4 (kwinputs_ addition). The accessors are inline,
 * so there is nothing to resolve. Relevant layout:
 *
 *   0x000  vtable (virtual ~RecordFunction())
 *   0x008  StepCallbacks step_callbacks_
 *   0x058    uint64_t thread_id_
 *   0x060    RecordScope scope_
 *   0x068  bool called_start_callbacks_
 *   0x070  ObserverContextList ctx_
 *   0x0a0  std::variant<std::string, schema_ref_t> fn_
 *   0x0c8  int64_t sequence_nr_
 *   0x0d0  c10::ArrayRef<const c10::IValue> inputs_
 *   0x0e0  std::unordered_map<std::string, c10::IValue> kwinputs_
 *   0x118  std::vector<c10::IValue> outputs_
 *   0x130  uint64_t fwd_thread_id_
 */
#define RF_OFF_THREAD_ID	0x058
#define RF_OFF_SEQ_NR		0x0c8
#define RF_OFF_FWD_THREAD_ID	0x130

/*
 * Lock-free op-name interner (see strcache.h). RecordFunction fires on many
 * threads, so this keeps the common path -- an op name already interned -- off
 * torch_lock; only a name's first sighting takes the lock. Backed by
 * torch_respool_strs / torch_lock, wired up in pytorch_session_setup().
 */
static struct strcache torch_name_cache;

/* ==================== Op args: input shapes and collectives ====================
 *
 * Op args are rendered into one string (see WPYTORCH_ARGS_SEP) mirroring
 * Kineto's cpu_op args, interned into their own pool (torch_args_strs).
 */
#define TORCH_ARGS_MAX_STRS_SZ (256 * 1024 * 1024)
#define TORCH_ARGS_BUF_SZ (16 * 1024)

static u32 torch_flags;			/* enum wpytorch_setup_flags */
static struct strset *torch_args_strs;
static struct strcache torch_args_cache;
static u32 comms_name_off;		/* "record_param_comms" in torch_respool_strs */

struct args_buf {
	char *buf;
	size_t len;
	bool overflow;
};

static __thread char args_tls_buf[TORCH_ARGS_BUF_SZ];

static void ab_putn(struct args_buf *b, const char *s, size_t n)
{
	if (b->len + n >= TORCH_ARGS_BUF_SZ) {
		b->overflow = true;
		return;
	}
	memcpy(b->buf + b->len, s, n);
	b->len += n;
}

static void ab_puts(struct args_buf *b, const char *s)
{
	ab_putn(b, s, strlen(s));
}

static void ab_putc(struct args_buf *b, char c)
{
	ab_putn(b, &c, 1);
}

static void ab_put_i64(struct args_buf *b, s64 v)
{
	char tmp[24];
	int i = sizeof(tmp);
	u64 u = v < 0 ? -(u64)v : (u64)v;

	do {
		tmp[--i] = '0' + u % 10;
		u /= 10;
	} while (u);
	if (v < 0)
		tmp[--i] = '-';
	ab_putn(b, tmp + i, sizeof(tmp) - i);
}

static void ab_key(struct args_buf *b, const char *key)
{
	if (b->len)
		ab_putc(b, WPYTORCH_ARGS_SEP);
	ab_puts(b, key);
	ab_putc(b, WPYTORCH_ARGS_KV_SEP);
}

/* ---- record_param_comms metadata, via PyTorch's own saveNcclMeta() ---- */

/* torch::profiler::impl::SaveNcclMetaConfig */
struct save_nccl_meta_cfg {
	bool truncate;
	bool introspect_metadata;
	bool introspect_inputs;
	bool introspect_outputs;
};

/* libstdc++ (cxx11 ABI) std::string */
struct cxx_string {
	char *ptr;
	size_t len;
	union {
		char local[16];
		size_t cap;
	};
};

/* libstdc++ std::unordered_map<std::string, std::string> node and table */
struct cxx_hash_node {
	struct cxx_hash_node *next;
	struct cxx_string key;
	struct cxx_string val;
	/* cached hash code follows */
};

struct cxx_hashtable {
	void **buckets;
	size_t bucket_cnt;
	struct cxx_hash_node *first;	/* _M_before_begin._M_nxt */
	size_t elem_cnt;
	float max_load_factor;		/* _M_rehash_policy */
	size_t next_resize;
	void *single_bucket;
};

static void *save_nccl_meta;		/* returns cxx_hashtable by value (sret) */
static void (*cxx_delete)(void *p);	/* operator delete(void *) */

/*
 * Call a C++ function returning a non-trivial class by value with two pointer
 * args: fn(&ret, a0, a1). The return slot pointer goes in rdi on x86_64, but in
 * the dedicated x8 register on aarch64.
 */
void *call_sret2(void *fn, void *ret, const void *a0, const void *a1);
#if defined(__aarch64__)
__asm__(
	".pushsection .text\n"
	".globl call_sret2\n"
	".hidden call_sret2\n"
	".type call_sret2, %function\n"
"call_sret2:\n"
	"mov x9, x0\n"
	"mov x8, x1\n"
	"mov x0, x2\n"
	"mov x1, x3\n"
	"br x9\n"
	".size call_sret2, .-call_sret2\n"
	".popsection\n"
);
#elif defined(__x86_64__)
__asm__(
	".pushsection .text\n"
	".globl call_sret2\n"
	".hidden call_sret2\n"
	".type call_sret2, @function\n"
"call_sret2:\n"
	"mov %rdi, %rax\n"
	"mov %rsi, %rdi\n"
	"mov %rdx, %rsi\n"
	"mov %rcx, %rdx\n"
	"jmp *%rax\n"
	".size call_sret2, .-call_sret2\n"
	".popsection\n"
);
#endif

static void cxx_string_free(struct cxx_string *s)
{
	if (s->ptr != s->local)
		cxx_delete(s->ptr);
}

static int cmp_hash_node_keys(const void *a, const void *b)
{
	const struct cxx_hash_node *na = *(const struct cxx_hash_node **)a;
	const struct cxx_hash_node *nb = *(const struct cxx_hash_node **)b;

	return strcmp(na->key.ptr, nb->key.ptr);
}

/* Values come out of saveNcclMeta() as JSON already (strings quoted), keys as Kineto's. */
static void append_comms_args(struct args_buf *b, const void *record_fn)
{
	struct save_nccl_meta_cfg cfg = { .truncate = true, .introspect_metadata = true };
	struct cxx_hash_node *nodes[64], *n, *next;
	struct cxx_hashtable ht;
	int cnt = 0;

	memset(&ht, 0, sizeof(ht));
	call_sret2(save_nccl_meta, &ht, record_fn, &cfg);

	for (n = ht.first; n && cnt < ARRAY_SIZE(nodes); n = n->next)
		nodes[cnt++] = n;
	qsort(nodes, cnt, sizeof(nodes[0]), cmp_hash_node_keys);
	for (int i = 0; i < cnt; i++) {
		ab_key(b, nodes[i]->key.ptr);
		ab_putn(b, nodes[i]->val.ptr, nodes[i]->val.len);
	}

	for (n = ht.first; n; n = next) {
		next = n->next;
		cxx_string_free(&n->key);
		cxx_string_free(&n->val);
		cxx_delete(n);
	}
	if (ht.buckets && ht.buckets != &ht.single_bucket)
		cxx_delete(ht.buckets);
}

/* ---- op input shapes, read straight out of c10::IValue / c10::TensorImpl ----
 *
 * RecordFunction::inputs_ (with needs_inputs set) is an ArrayRef of IValues.
 * Their layouts aren't ABI, and moved twice in 2025, so the parts that differ
 * across PyTorch versions are worked out at runtime, see below.
 */
struct ivalue {
	union {
		u64 payload;
		s64 as_int;
		double as_double;
	};
	u32 tag;
	u32 pad;
};

/* IValue tags that are the same in all PyTorch versions we support */
enum { IV_TAG_NONE = 0, IV_TAG_TENSOR = 1, IV_TAG_DOUBLE = 3, IV_TAG_INT = 5 };

enum iv_kind { IVK_OTHER, IVK_NONE, IVK_TENSOR, IVK_DOUBLE, IVK_INT, IVK_BOOL, IVK_LIST };

/*
 * PyTorch 2.9 inserted the UInt tag after Int, shifting all tags past it by
 * one: Bool went 9 -> 10, GenericList 13 -> 14. Bools give it away: their
 * payload is 0 or 1, while the tags they can be confused with (Bool's
 * SymBool and Tuple neighbors) carry a pointer. Until a Bool is seen,
 * lists are left alone.
 */
static int iv_tag_list = -1;

static enum iv_kind iv_classify(const struct ivalue *v)
{
	switch (v->tag) {
	case IV_TAG_NONE: return IVK_NONE;
	case IV_TAG_TENSOR: return IVK_TENSOR;
	case IV_TAG_DOUBLE: return IVK_DOUBLE;
	case IV_TAG_INT: return IVK_INT;
	case 9:
	case 10:
		if (v->payload <= 1) {
			if (__atomic_load_n(&iv_tag_list, __ATOMIC_RELAXED) < 0)
				__atomic_store_n(&iv_tag_list, v->tag == 9 ? 13 : 14, __ATOMIC_RELAXED);
			return IVK_BOOL;
		}
		return IVK_OTHER;
	default:
		if ((int)v->tag == __atomic_load_n(&iv_tag_list, __ATOMIC_RELAXED))
			return IVK_LIST;
		return IVK_OTHER;
	}
}

/*
 * c10::intrusive_ptr_target, the base of TensorImpl and of list/tuple/string
 * payloads, packed its strong and weak refcounts into one u64 in 2025. The
 * weak count is at least 1 while there are strong references, so the packed
 * word always has upper bits set, while the old separate strong refcount
 * never does.
 */
static int iv_obj_base_sz(const void *obj)
{
	return (*(const u64 *)(obj + 8) >> 32) ? 16 : 24;
}

/*
 * TensorImpl starts with the intrusive_ptr_target base, then storage_,
 * autograd_meta_, extra_meta_, version_counter_ (8 bytes each) and
 * pyobj_slot_, which shrank from 16 to 8 bytes in 2025. Then come:
 *
 *   +0    size_t sizes_and_strides_.size_ (dim)
 *   +8    int64_t sizes[5] then strides[5] inline, or a pointer to
 *         sizes[dim] followed by strides[dim] if dim > 5
 *   +88   int64_t storage_offset_
 *   +96   int64_t numel_
 *   +104  caffe2::TypeMeta data_type_ (u16 index == ScalarType)
 *   +106  std::optional<c10::Device> device_opt_ (type, index, engaged)
 *   +109  bitfields
 *
 * The pyobj_slot_ size is settled by checking numel_ against the product of
 * inline sizes for both candidates, which a wrong guess can't pass for a
 * tensor with 2+ elements. Once enough tensors agreed, the offset is locked
 * in and also trusted for tensors that can't be checked (scalars, >5 dims).
 */
#define TI_SIZES_CALIB_VOTES 16

static int ti_sizes_off;		/* locked-in sizes_and_strides_ offset, 0 if not yet */
static int ti_sizes_votes[2];

#define TI_DIM		0
#define TI_SIZES	8
#define TI_STRIDES	48
#define TI_NUMEL	96
#define TI_DTYPE	104
#define TI_DEV_ENGAGED	108
#define TI_POLICY_BITS	110	/* sizes_strides_policy_:2 at bit 2, has_symbolic_sizes_strides_ at bit 4 */

static bool ti_check_sizes_off(const void *impl, int off)
{
	u64 dim = *(const u64 *)(impl + off + TI_DIM);
	const s64 *sizes = impl + off + TI_SIZES;
	s64 numel = 1;

	if (dim < 1 || dim > 5)
		return false;
	for (int i = 0; i < dim; i++) {
		if (sizes[i] < 0)
			return false;
		numel *= sizes[i];
	}
	return numel >= 2 && numel == *(const s64 *)(impl + off + TI_NUMEL) &&
	       *(const u16 *)(impl + off + TI_DTYPE) < 64 &&
	       *(const u8 *)(impl + off + TI_DEV_ENGAGED) <= 1;
}

/* Returns TensorImpl sizes_and_strides_ offset known good for impl, or 0. */
static int ti_sizes_off_for(const void *impl, bool *locked)
{
	int off = __atomic_load_n(&ti_sizes_off, __ATOMIC_ACQUIRE);
	int base, cand[2];
	bool ok[2];

	*locked = off != 0;
	if (off)
		return off;

	base = iv_obj_base_sz(impl) + 32;
	cand[0] = base + 8;
	cand[1] = base + 16;
	ok[0] = ti_check_sizes_off(impl, cand[0]);
	ok[1] = ti_check_sizes_off(impl, cand[1]);
	if (ok[0] == ok[1])
		return 0;

	int idx = ok[1];
	int votes = __atomic_add_fetch(&ti_sizes_votes[idx], 1, __ATOMIC_RELAXED);
	if (votes >= TI_SIZES_CALIB_VOTES && __atomic_load_n(&ti_sizes_votes[!idx], __ATOMIC_RELAXED) == 0) {
		int expected = 0;
		if (__atomic_compare_exchange_n(&ti_sizes_off, &expected, cand[idx], false,
						__ATOMIC_RELEASE, __ATOMIC_RELAXED))
			vlog("PyTorch TensorImpl layout calibrated: sizes_and_strides_ at +%d\n", cand[idx]);
	}
	return cand[idx];
}

/* TypeMeta::name() of each ScalarType, as Kineto reports them in "Input type" */
static const char *const scalar_type_names[] = {
	"unsigned char", "signed char", "short", "int", "long", "c10::Half", "float", "double",
	"c10::complex<c10::Half>", "c10::complex<float>", "c10::complex<double>", "bool",
	"c10::qint8", "c10::quint8", "c10::qint32", "c10::BFloat16", "c10::quint4x2", "c10::quint2x4",
	"c10::bits1x8", "c10::bits2x4", "c10::bits4x2", "c10::bits8", "c10::bits16",
	"c10::Float8_e5m2", "c10::Float8_e4m3fn", "c10::Float8_e5m2fnuz", "c10::Float8_e4m3fnuz",
	"unsigned short", "unsigned int", "unsigned long",
};

struct tensor_info {
	int dim;
	const s64 *sizes;
	const s64 *strides;
	const char *dtype;
};

static bool tensor_info(const void *impl, struct tensor_info *ti)
{
	static __thread char dtype_buf[16];
	bool locked;
	int off = ti_sizes_off_for(impl, &locked);
	u8 policy;
	u16 dtype;
	u64 dim;

	if (!off)
		return false;

	/* custom sizes/strides (undefined, nested, python subclass, ...) or symbolic: not inline */
	policy = *(const u8 *)(impl + off + TI_POLICY_BITS);
	if (policy & 0x1c)
		return false;

	dim = *(const u64 *)(impl + off + TI_DIM);
	if (dim > 64 || (dim > 5 && !locked))
		return false;

	ti->dim = dim;
	if (dim <= 5) {
		ti->sizes = impl + off + TI_SIZES;
		ti->strides = impl + off + TI_STRIDES;
	} else {
		ti->sizes = *(const s64 **)(impl + off + TI_SIZES);
		ti->strides = ti->sizes + dim;
	}

	dtype = *(const u16 *)(impl + off + TI_DTYPE);
	if (dtype < ARRAY_SIZE(scalar_type_names)) {
		ti->dtype = scalar_type_names[dtype];
	} else {
		snprintf(dtype_buf, sizeof(dtype_buf), "ScalarType%u", dtype);
		ti->dtype = dtype_buf;
	}
	return true;
}

static void ab_put_dims(struct args_buf *b, const s64 *v, int n)
{
	ab_putc(b, '[');
	for (int i = 0; i < n; i++) {
		if (i)
			ab_puts(b, ", ");
		ab_put_i64(b, v[i]);
	}
	ab_putc(b, ']');
}

/* c10::List payload: ListImpl { intrusive_ptr_target; std::vector<IValue> list; TypePtr elementType; } */
static bool iv_list_elems(const struct ivalue *v, const struct ivalue **elems, int *cnt)
{
	const void *impl = (const void *)v->payload;
	const struct ivalue *const *vec = impl + iv_obj_base_sz(impl);
	const struct ivalue *begin = vec[0], *end = vec[1], *cap = vec[2];

	if (begin > end || end > cap || ((uintptr_t)begin & 7) || (end - begin) > 4096)
		return false;
	*elems = begin;
	*cnt = end - begin;
	return true;
}

/* Kineto doesn't show TensorList shapes past this many tensors */
#define TENSOR_LIST_DISPLAY_LIMIT 30

enum input_part { IN_DIMS, IN_TYPE, IN_STRIDES, IN_CONCRETE };

/* like IValue's operator<<: integral values as "1.", the rest with max_digits10 precision */
static void ab_put_double(struct args_buf *b, double d)
{
	char tmp[32];
	int n;

	if (d > -1e18 && d < 1e18 && d == (double)(s64)d) {
		if (d == 0 && __builtin_signbit(d))
			ab_putc(b, '-');
		ab_put_i64(b, (s64)d);
		ab_putc(b, '.');
		return;
	}
	n = snprintf(tmp, sizeof(tmp), "%.17g", d);
	ab_putn(b, tmp, n);
}

static void ab_put_scalar(struct args_buf *b, const struct ivalue *v, enum iv_kind kind)
{
	if (kind == IVK_INT)
		ab_put_i64(b, v->as_int);
	else if (kind == IVK_DOUBLE)
		ab_put_double(b, v->as_double);
	else
		ab_puts(b, v->payload ? "True" : "False");
}

static void append_input(struct args_buf *b, const struct ivalue *v, enum iv_kind kind, enum input_part part)
{
	const struct ivalue *elems;
	struct tensor_info ti;
	enum iv_kind elem_kind;
	int cnt;

	switch (kind) {
	case IVK_TENSOR:
		if (!tensor_info((const void *)v->payload, &ti))
			goto empty;
		if (part == IN_DIMS)
			ab_put_dims(b, ti.sizes, ti.dim);
		else if (part == IN_STRIDES)
			ab_put_dims(b, ti.strides, ti.dim);
		else if (part == IN_TYPE)
			ab_putc(b, '"'), ab_puts(b, ti.dtype), ab_putc(b, '"');
		else
			ab_puts(b, "\"\"");
		return;
	case IVK_INT:
	case IVK_DOUBLE:
	case IVK_BOOL:
		if (part == IN_TYPE) {
			ab_puts(b, "\"Scalar\"");
		} else if (part == IN_CONCRETE) {
			ab_putc(b, '"');
			ab_put_scalar(b, v, kind);
			ab_putc(b, '"');
		} else {
			ab_puts(b, "[]");
		}
		return;
	case IVK_LIST:
		if (!iv_list_elems(v, &elems, &cnt))
			goto empty;
		if (cnt == 0) {
			/* can't tell an empty int[] from an empty Tensor[], the latter is rare */
			ab_puts(b, part == IN_TYPE ? "\"ScalarList\"" : part == IN_CONCRETE ? "\"[]\"" : "[]");
			return;
		}
		elem_kind = iv_classify(&elems[0]);
		if (elem_kind == IVK_TENSOR) {
			if (part == IN_TYPE) {
				ab_puts(b, "\"TensorList\"");
			} else if (part == IN_CONCRETE) {
				ab_puts(b, "\"\"");
			} else {
				ab_putc(b, '[');
				for (int i = 0; i < cnt && cnt <= TENSOR_LIST_DISPLAY_LIMIT; i++) {
					if (i)
						ab_puts(b, ", ");
					if (elems[i].tag == IV_TAG_TENSOR &&
					    tensor_info((const void *)elems[i].payload, &ti))
						ab_put_dims(b, part == IN_DIMS ? ti.sizes : ti.strides, ti.dim);
					else
						ab_puts(b, "[]");
				}
				ab_putc(b, ']');
			}
			return;
		}
		if (elem_kind == IVK_INT || elem_kind == IVK_DOUBLE || elem_kind == IVK_BOOL) {
			if (part == IN_TYPE) {
				ab_puts(b, "\"ScalarList\"");
			} else if (part == IN_CONCRETE) {
				ab_puts(b, "\"[");
				for (int i = 0; i < cnt; i++) {
					if (i)
						ab_puts(b, ", ");
					ab_put_scalar(b, &elems[i], iv_classify(&elems[i]));
				}
				ab_puts(b, "]\"");
			} else {
				ab_puts(b, "[]");
			}
			return;
		}
		goto empty;
	default:
		goto empty;
	}
empty:
	ab_puts(b, part == IN_TYPE || part == IN_CONCRETE ? "\"\"" : "[]");
}

#define RF_OFF_INPUTS		0x0d0	/* c10::ArrayRef<const c10::IValue> inputs_ */

static void append_shapes_args(struct args_buf *b, const void *record_fn)
{
	static const char *const keys[] = {
		[IN_DIMS] = "Input Dims",
		[IN_TYPE] = "Input type",
		[IN_STRIDES] = "Input Strides",
		[IN_CONCRETE] = "Concrete Inputs",
	};
	const struct ivalue *inputs = *(const struct ivalue **)(record_fn + RF_OFF_INPUTS);
	size_t cnt = *(const size_t *)(record_fn + RF_OFF_INPUTS + 8);
	u8 kinds[256];

	if (cnt == 0 || cnt > ARRAY_SIZE(kinds))
		return;

	/* classify upfront: a Bool anywhere among inputs settles how to read lists before it */
	for (size_t i = 0; i < cnt; i++)
		kinds[i] = iv_classify(&inputs[i]);
	for (size_t i = 0; i < cnt; i++) {
		if (kinds[i] == IVK_OTHER)
			kinds[i] = iv_classify(&inputs[i]);
	}

	for (int part = 0; part < ARRAY_SIZE(keys); part++) {
		ab_key(b, keys[part]);
		ab_putc(b, '[');
		for (size_t i = 0; i < cnt; i++) {
			if (i)
				ab_puts(b, ", ");
			append_input(b, &inputs[i], kinds[i], part);
		}
		ab_putc(b, ']');
	}
}

/* Render and intern op args, if any are captured for this op; 0 if none. */
static u32 rf_collect_args(const void *record_fn, u32 name_off)
{
	struct args_buf b = { .buf = args_tls_buf };
	bool comms = false;
	int off;

	if ((torch_flags & WPYTORCH_CAPTURE_COMMS) && name_off == comms_name_off && save_nccl_meta) {
		append_comms_args(&b, record_fn);
		comms = true;
	}
	if (torch_flags & WPYTORCH_CAPTURE_SHAPES) {
		size_t len = b.len;

		append_shapes_args(&b, record_fn);
		if (b.overflow) {
			b.len = len;
			b.overflow = false;
		}
	}
	if (b.len == 0 || b.overflow)
		return 0;
	b.buf[b.len] = '\0';

	/* collective metadata is unique per call (sequence number), keep it out of the cache */
	if (comms) {
		pthread_mutex_lock(&torch_lock);
		off = strset__add_str(torch_args_strs, b.buf);
		pthread_mutex_unlock(&torch_lock);
		return off < 0 ? 0 : off;
	}
	return strcache_intern(&torch_args_cache, b.buf);
}

/*
 * RecordFunction start callback.
 *
 * C++ signature: std::unique_ptr<ObserverContext> (*)(const RecordFunction&)
 * The hidden return pointer for non-trivial return types is passed differently:
 *   x86_64:  rdi (1st param reg) = ret_slot, rsi (2nd) = record_fn
 *   aarch64: x8 (dedicated reg) = ret_slot, x0 (1st param reg) = record_fn
 *
 * On x86_64 the C ABI maps ret_slot to the first parameter directly.
 * On aarch64 the trampoline handles the x8→x0, x0→x1 shuffle before calling.
 */
static void *rf_start_cb(void *ret_slot, const void *record_fn)
{
	if (!torch_active || !torch_chunker.cur) {
		*(void **)ret_slot = NULL;
		return ret_slot;
	}
	if (!run_ctx->sess_start_ts) {
		*(void **)ret_slot = NULL;
		return ret_slot;
	}

	u64 ts = ktime_now_ns();
	u32 tid = inj_gettid();
	const char *name = rf_name(record_fn);
	u32 name_off = strcache_intern(&torch_name_cache, name);

	union {
		struct wpytorch_event ev;
		u8 raw[WPYTORCH_MAX_EVENT_SZ];
	} rec;
	struct wpytorch_event *ev = &rec.ev;

	*ev = (struct wpytorch_event){
		.ts = ts,
		.tid = tid,
		.what = WPYTORCH_ENTRY,
		.name_off = name_off,
	};

	s64 seq = *(const s64 *)(record_fn + RF_OFF_SEQ_NR);
	if (seq > 0) {
		u64 fwd_tid = *(const u64 *)(record_fn + RF_OFF_FWD_THREAD_ID);

		ev->what = WPYTORCH_ENTRY_SEQ;
		ev->seq_nr = seq;
		ev->rf_tid = fwd_tid ? -(s16)fwd_tid : (s16)*(const u64 *)(record_fn + RF_OFF_THREAD_ID);
	}

	u32 args_off = torch_flags ? rf_collect_args(record_fn, name_off) : 0;
	if (args_off) {
		ev->what = ev->what == WPYTORCH_ENTRY_SEQ ? WPYTORCH_ENTRY_SEQ_ARGS : WPYTORCH_ENTRY_ARGS;
		*wpytorch_args_off_ptr(ev) = args_off;
		*(wpytorch_args_off_ptr(ev) + 1) = 0;
		__atomic_add_fetch(&run_ctx->pytorch_args_cnt, 1, __ATOMIC_RELAXED);
	}

	int err = chunker_write(&torch_chunker, ev, wpytorch_event_sz(ev), ts);
	if (err)
		elog("Failed to write PyTorch event: %d\n", err);

	*(void **)ret_slot = NULL;
	return ret_slot;
}

/*
 * RecordFunction end callback.
 * C++ signature: void (*)(const RecordFunction&, ObserverContext*)
 * Void return, two pointer args — trivially portable across ABIs.
 */
static void rf_end_cb(const void *record_fn, void *ctx)
{
	if (!torch_active || !torch_chunker.cur)
		return;
	if (!run_ctx->sess_start_ts)
		return;

	u64 ts = ktime_now_ns();
	u32 tid = inj_gettid();
	const char *name = rf_name(record_fn);
	u32 name_off = strcache_intern(&torch_name_cache, name);

	struct wpytorch_event ev = {
		.ts = ts,
		.tid = tid,
		.what = WPYTORCH_EXIT,
		.name_off = name_off,
	};

	int err = chunker_write(&torch_chunker, &ev, wpytorch_event_sz(&ev), ts);
	if (err)
		elog("Failed to write PyTorch event: %d\n", err);
}

/* ==================== RecordFunction trampoline ====================
 *
 * Permanent trampoline that survives dlclose of libwprofinj.so.
 * PyTorch's RecordFunction caches callback pointers at construction time;
 * if those point directly into libwprofinj.so they dangle after dlclose.
 * The trampoline lives in mmap'd memory that is never freed.
 *
 * Critical ordering: refcount++ BEFORE loading the callback pointer.
 * This pairs with the retract side which stores NULL BEFORE checking
 * refcount, giving a total order that prevents use-after-unmap.
 */
struct rf_tramp_data {
	void *start_cb;		/* offset 0 */
	void *end_cb;		/* offset 8 */
	long refcount;		/* offset 16 */
};

#if defined(__aarch64__)
__asm__(
	".pushsection .trampoline, \"ax\", @progbits\n"
	".arch_extension lse\n"
	".globl rf_tramp_start\n"
	".hidden rf_tramp_start\n"
"rf_tramp_start:\n"

	/* start trampoline: x8=ret_slot, x0=record_fn (C++ hidden-return-ptr ABI) */
	".globl rf_tramp_rf_start\n"
	".hidden rf_tramp_rf_start\n"
	".type rf_tramp_rf_start, %function\n"
"rf_tramp_rf_start:\n"
	/* data = *data_ptr */
	"adr    x9, rf_tramp_data_ptr\n"
	"ldr    x9, [x9]\n"
	/* atomic_fetch_add(&data->refcount, 1, acq_rel) */
	"add    x11, x9, #16\n"
	"mov    x10, #1\n"
	"ldaddal x10, xzr, [x11]\n"
	/* cb = data->start_cb; if (!cb) goto bail */
	"ldr    x10, [x9]\n"
	"cbz    x10, 0f\n"
	/* save frame + data ptr; shuffle x8/x0 ABI; call rf_start_cb(ret_slot, record_fn) */
	"stp    x29, x30, [sp, #-32]!\n"
	"mov    x29, sp\n"
	"str    x9, [sp, #16]\n"
	"mov    x1, x0\n"
	"mov    x0, x8\n"
	"blr    x10\n"
	/* atomic_fetch_add(&data->refcount, -1, acq_rel); return */
	"ldr    x9, [sp, #16]\n"
	"add    x11, x9, #16\n"
	"mov    x10, #-1\n"
	"ldaddal x10, xzr, [x11]\n"
	"ldp    x29, x30, [sp], #32\n"
	"ret\n"
"0:\n"
	/* bail: refcount--; *ret_slot = NULL; return ret_slot */
	"mov    x10, #-1\n"
	"ldaddal x10, xzr, [x11]\n"
	"str    xzr, [x8]\n"
	"mov    x0, x8\n"
	"ret\n"
	".size rf_tramp_rf_start, .-rf_tramp_rf_start\n"

	/* end trampoline: x0=record_fn, x1=observer_ctx */
	".globl rf_tramp_rf_end\n"
	".hidden rf_tramp_rf_end\n"
	".type rf_tramp_rf_end, %function\n"
"rf_tramp_rf_end:\n"
	/* data = *data_ptr */
	"adr    x9, rf_tramp_data_ptr\n"
	"ldr    x9, [x9]\n"
	/* atomic_fetch_add(&data->refcount, 1, acq_rel) */
	"add    x11, x9, #16\n"
	"mov    x10, #1\n"
	"ldaddal x10, xzr, [x11]\n"
	/* cb = data->end_cb; if (!cb) goto bail */
	"ldr    x10, [x9, #8]\n"
	"cbz    x10, 0f\n"
	/* save frame + data ptr; call rf_end_cb(record_fn, observer_ctx) */
	"stp    x29, x30, [sp, #-32]!\n"
	"mov    x29, sp\n"
	"str    x9, [sp, #16]\n"
	"blr    x10\n"
	/* atomic_fetch_add(&data->refcount, -1, acq_rel); return */
	"ldr    x9, [sp, #16]\n"
	"add    x11, x9, #16\n"
	"mov    x10, #-1\n"
	"ldaddal x10, xzr, [x11]\n"
	"ldp    x29, x30, [sp], #32\n"
	"ret\n"
"0:\n"
	/* bail: refcount--; return */
	"mov    x10, #-1\n"
	"ldaddal x10, xzr, [x11]\n"
	"ret\n"
	".size rf_tramp_rf_end, .-rf_tramp_rf_end\n"

	".globl rf_tramp_data_ptr\n"
	".hidden rf_tramp_data_ptr\n"
"rf_tramp_data_ptr: .quad 0\n"
	".globl rf_tramp_end\n"
	".hidden rf_tramp_end\n"
"rf_tramp_end:\n"
	".popsection\n"
);
#elif defined(__x86_64__)
__asm__(
	".pushsection .trampoline, \"ax\", @progbits\n"
	".globl rf_tramp_start\n"
	".hidden rf_tramp_start\n"
"rf_tramp_start:\n"

	/* start trampoline: rdi=ret_slot, rsi=record_fn */
	".globl rf_tramp_rf_start\n"
	".hidden rf_tramp_rf_start\n"
	".type rf_tramp_rf_start, @function\n"
"rf_tramp_rf_start:\n"
	/* data = *data_ptr */
	"lea    rf_tramp_data_ptr(%rip), %rcx\n"
	"mov    (%rcx), %rcx\n"
	/* atomic refcount++ (lock = full barrier on x86) */
	"lock addq $1, 16(%rcx)\n"
	/* cb = data->start_cb; if (!cb) goto bail */
	"mov    (%rcx), %rax\n"
	"test   %rax, %rax\n"
	"jz     0f\n"
	/* save data ptr; call rf_start_cb(ret_slot, record_fn) */
	"push   %rcx\n"
	"call   *%rax\n"
	/* atomic refcount--; return (rax = return value from callback) */
	"pop    %rcx\n"
	"lock subq $1, 16(%rcx)\n"
	"ret\n"
"0:\n"
	/* bail: refcount--; *ret_slot = NULL; return ret_slot */
	"lock subq $1, 16(%rcx)\n"
	"movq   $0, (%rdi)\n"
	"mov    %rdi, %rax\n"
	"ret\n"
	".size rf_tramp_rf_start, .-rf_tramp_rf_start\n"

	/* end trampoline: rdi=record_fn, rsi=observer_ctx */
	".globl rf_tramp_rf_end\n"
	".hidden rf_tramp_rf_end\n"
	".type rf_tramp_rf_end, @function\n"
"rf_tramp_rf_end:\n"
	/* data = *data_ptr */
	"lea    rf_tramp_data_ptr(%rip), %rcx\n"
	"mov    (%rcx), %rcx\n"
	/* atomic refcount++ */
	"lock addq $1, 16(%rcx)\n"
	/* cb = data->end_cb; if (!cb) goto bail */
	"mov    8(%rcx), %rax\n"
	"test   %rax, %rax\n"
	"jz     0f\n"
	/* save data ptr; call rf_end_cb(record_fn, observer_ctx) */
	"push   %rcx\n"
	"call   *%rax\n"
	/* atomic refcount--; return */
	"pop    %rcx\n"
	"lock subq $1, 16(%rcx)\n"
	"ret\n"
"0:\n"
	/* bail: refcount--; return */
	"lock subq $1, 16(%rcx)\n"
	"ret\n"
	".size rf_tramp_rf_end, .-rf_tramp_rf_end\n"

	".globl rf_tramp_data_ptr\n"
	".hidden rf_tramp_data_ptr\n"
"rf_tramp_data_ptr: .quad 0\n"
	".globl rf_tramp_end\n"
	".hidden rf_tramp_end\n"
"rf_tramp_end:\n"
	".popsection\n"
);
#endif

extern char rf_tramp_start[], rf_tramp_end[];
extern char rf_tramp_rf_start[], rf_tramp_rf_end[];
extern char rf_tramp_data_ptr[];

static struct rf_tramp_data *tramp_data;
static void *tramp_start_fn;
static void *tramp_end_fn;

static int rf_tramp_install(void)
{
	long page_sz = sysconf(_SC_PAGESIZE);
	size_t code_sz = rf_tramp_end - rf_tramp_start;

	void *mem = mmap(NULL, 2 * page_sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (mem == MAP_FAILED)
		return -errno;

	memcpy(mem, rf_tramp_start, code_sz);

	struct rf_tramp_data *data = mem + page_sz;
	memset(data, 0, sizeof(*data));

	/* Patch the data pointer embedded in the copied trampoline code */
	size_t dp_off = rf_tramp_data_ptr - rf_tramp_start;
	*(void **)(mem + dp_off) = data;

	if (mprotect(mem, page_sz, PROT_READ | PROT_EXEC) < 0) {
		int err = -errno;
		munmap(mem, 2 * page_sz);
		return err;
	}

	tramp_data = data;
	tramp_start_fn = mem + (rf_tramp_rf_start - rf_tramp_start);
	tramp_end_fn = mem + (rf_tramp_rf_end - rf_tramp_start);

	return 0;
}

/* RecordScope enum values from ATen/record_function.h */
#define RF_SCOPE_FUNCTION          0
#define RF_SCOPE_BACKWARD_FUNCTION 1
#define RF_SCOPE_USER_SCOPE        7
#define RF_SCOPE_COUNT             10

static void rf_register(void)
{
	if (rf_tramp_install() < 0) {
		elog("Failed to install RecordFunction trampoline, skipping callback registration\n");
		return;
	}

	__atomic_store_n(&tramp_data->start_cb, (void *)rf_start_cb, __ATOMIC_RELEASE);
	__atomic_store_n(&tramp_data->end_cb, (void *)rf_end_cb, __ATOMIC_RELEASE);

	struct rf_callback_struct cb = {
		.start = tramp_start_fn,
		.end = tramp_end_fn,
		.prob = 1.0,
		.scopes = { [RF_SCOPE_FUNCTION] = true, [RF_SCOPE_BACKWARD_FUNCTION] = true, [RF_SCOPE_USER_SCOPE] = true },
		/* makes PyTorch box every op's arguments into RecordFunction::inputs_ */
		.needs_inputs = torch_flags & WPYTORCH_CAPTURE_SHAPES,
	};

	rf_callback_handle = rf_add_global_callback(cb);
	rf_active = true;

	vlog("RecordFunction callback registered via trampoline (handle=%llu)\n", (unsigned long long)rf_callback_handle);
}

static void rf_unregister(void)
{
	if (!rf_active)
		return;

	__atomic_store_n(&tramp_data->start_cb, NULL, __ATOMIC_SEQ_CST);
	__atomic_store_n(&tramp_data->end_cb, NULL, __ATOMIC_SEQ_CST);

	rf_remove_callback(rf_callback_handle);

	vlog("Draining in-flight RecordFunction trampoline calls...\n");
	while (__atomic_load_n(&tramp_data->refcount, __ATOMIC_ACQUIRE) != 0)
		usleep(1);

	vlog("RecordFunction callback unregistered (handle=%llu)\n", (unsigned long long)rf_callback_handle);
	rf_active = false;
}

static int verify_mutex_symbols(void)
{
	const char *syms[] = {
		"pthread_mutex_init",
		"pthread_mutex_lock",
		"pthread_mutex_unlock",
		"pthread_mutex_destroy"
	};

	for (int i = 0; i < ARRAY_SIZE(syms); i++) {
		if (!dlsym(RTLD_DEFAULT, syms[i])) {
			elog("%s not available in tracee\n", syms[i]);
			return -ENOENT;
		}
	}
	return 0;
}

/* Table of function pointers assigned from host-resolved addresses, must match pytorch_sym_names order */
static void **torch_resolve_syms[PYTORCH_SYM_CNT] = {
	(void **)&rf_add_global_callback,
	(void **)&rf_remove_callback,
	(void **)&rf_name,
	(void **)&save_nccl_meta,
};

/* ==================== Dump file management ==================== */

static void init_wpytorch_header(struct wpytorch_data_hdr *hdr)
{
	memset(hdr, 0, sizeof(*hdr));
	memcpy(hdr->magic, "WPYTO", 6);
	hdr->hdr_sz = sizeof(*hdr);
}

/* ==================== Public API ==================== */

/* Always consumes events_fd and respool_fd: keeps them via fdopen on success, closes them on failure. */
int pytorch_session_setup(int events_fd, int respool_fd, unsigned long *sym_addrs, int sym_addr_cnt, u32 flags)
{
	int err = 0;

	if (sym_addr_cnt != PYTORCH_SYM_CNT) {
		elog("BUG: PyTorch torch_sym_addr_cnt:%d != PYTORCH_SYM_CNT:%d\n", sym_addr_cnt, PYTORCH_SYM_CNT);
		zclose(events_fd);
		zclose(respool_fd);
		return -EINVAL;
	}

	/* Assign RecordFunction API pointers from host-resolved addresses */
	for (int i = 0; i < sym_addr_cnt; i++) {
		*torch_resolve_syms[i] = (void *)sym_addrs[i];
		if (sym_addrs[i])
			vlog("  %s = %p\n", pytorch_sym_names[i], (void *)sym_addrs[i]);
	}

	if (!rf_add_global_callback || !rf_remove_callback || !rf_name) {
		elog("Missing required PyTorch RecordFunction symbols\n");
		zclose(events_fd);
		zclose(respool_fd);
		return -ENOENT;
	}

	torch_respool_strs = strset__new(TORCH_DUMP_MAX_STRS_SZ, "", 1);
	torch_args_strs = strset__new(TORCH_ARGS_MAX_STRS_SZ, "", 1);
	if (!torch_respool_strs || !torch_args_strs) {
		elog("Failed to create PyTorch string set\n");
		err = -ENOMEM;
		goto cleanup;
	}

	torch_flags = flags;
	if ((torch_flags & WPYTORCH_CAPTURE_COMMS) && !save_nccl_meta) {
		elog("PyTorch has no (cxx11 ABI) saveNcclMeta(), can't capture collectives metadata\n");
		torch_flags &= ~WPYTORCH_CAPTURE_COMMS;
	}
	/*
	 * Python loads extensions RTLD_LOCAL, so libstdc++ usually isn't in the
	 * global scope. Its operator delete is just free(), and allocators that
	 * replace operator new/delete (jemalloc, tcmalloc) replace malloc/free too.
	 */
	cxx_delete = dlsym(RTLD_DEFAULT, "_ZdlPv") ?: free;
	vlog("PyTorch op args capture:%s%s\n",
	     torch_flags & WPYTORCH_CAPTURE_SHAPES ? " shapes" : "",
	     torch_flags & WPYTORCH_CAPTURE_COMMS ? " comms" : "");

	err = chunker_init(&torch_chunker, events_fd, INJ_FEAT_PYTORCH, TORCH_DUMP_BUF_SZ);
	if (err)
		goto cleanup;
	events_fd = -1;		/* the chunker owns it now */

	torch_respool_dump = fdopen(respool_fd, "w");
	if (!torch_respool_dump) {
		err = -errno;
		elog("Failed to create FILE wrapper around PyTorch resource pool FD %d: %d\n", respool_fd, err);
		goto cleanup;
	}

	if ((err = verify_mutex_symbols()) < 0)
		goto cleanup;

	torch_active = true;
	pthread_mutex_init(&torch_lock, NULL);
	strcache_init(&torch_name_cache, torch_respool_strs, &torch_lock);
	strcache_init(&torch_args_cache, torch_args_strs, &torch_lock);
	comms_name_off = strcache_intern(&torch_name_cache, "record_param_comms");

	/*
	 * The event fd is tracked by chunker_init; track the resource pool too, before
	 * rf_register so the RecordFunction callback can't fire on an untracked fd
	 * (a fork in that window would leave the child's fd unprotected).
	 */
	inj_track_dump_fd(respool_fd);

	rf_register();

	return 0;

cleanup:
	torch_active = false;
	strset__free(torch_respool_strs);
	torch_respool_strs = NULL;
	strset__free(torch_args_strs);
	torch_args_strs = NULL;
	chunker_finalize(&torch_chunker);		/* closes and untracks the event stream */
	if (torch_respool_dump) {
		fclose(torch_respool_dump);
		torch_respool_dump = NULL;
	} else {
		zclose(respool_fd);
	}
	zclose(events_fd);
	return err;
}

int pytorch_session_finalize(void)
{
	int err = 0;

	if (!torch_chunker.cur)
		return 0;

	rf_unregister();
	strcache_reset(&torch_name_cache); /* safe: rf_unregister drained all in-flight callbacks */
	strcache_reset(&torch_args_cache);
	torch_active = false;
	pthread_mutex_destroy(&torch_lock);

	/* finalize the headerless event stream: just flush and close */
	chunker_finalize(&torch_chunker);
	run_ctx->pytorch_event_cnt = torch_chunker.total_event_cnt;
	run_ctx->pytorch_byte_sz = torch_chunker.total_byte_sz;

	/* write the resource pool: header followed by the string pool, then the op args pool */
	const char *strs = strset__data(torch_respool_strs);
	size_t strs_sz = strset__data_size(torch_respool_strs);
	const char *args_strs = strset__data(torch_args_strs);
	size_t args_strs_sz = strset__data_size(torch_args_strs);

	struct wpytorch_data_hdr hdr;
	init_wpytorch_header(&hdr);
	hdr.sess_start_ns = run_ctx->sess_start_ts;
	hdr.sess_end_ns = run_ctx->sess_end_ts;
	hdr.strs_sz = strs_sz;
	hdr.args_strs_sz = args_strs_sz;

	inj_untrack_dump_fd(fileno(torch_respool_dump));

	if (fwrite(&hdr, sizeof(hdr), 1, torch_respool_dump) != 1) {
		err = -errno;
		elog("Failed to fwrite() PyTorch resource pool header: %d\n", err);
		return err;
	}

	if (fwrite(strs, 1, strs_sz, torch_respool_dump) != strs_sz) {
		err = -errno;
		elog("Failed to write strings to PyTorch resource pool: %d\n", err);
		return err;
	}

	if (fwrite(args_strs, 1, args_strs_sz, torch_respool_dump) != args_strs_sz) {
		err = -errno;
		elog("Failed to write op args to PyTorch resource pool: %d\n", err);
		return err;
	}

	fflush(torch_respool_dump);
	fsync(fileno(torch_respool_dump));
	fclose(torch_respool_dump);
	torch_respool_dump = NULL;

	vlog("PyTorch profiler finalized: %llu events, %zu string bytes, %zu op args bytes\n",
	     torch_chunker.total_event_cnt, strs_sz, args_strs_sz);

	strset__free(torch_respool_strs);
	torch_respool_strs = NULL;
	strset__free(torch_args_strs);
	torch_args_strs = NULL;

	return 0;
}
