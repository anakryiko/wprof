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
#include <sys/syscall.h>
#include <linux/membarrier.h>

#include "inj.h"
#include "pytorch_data.h"
#include "inj_strpool.h"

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
static struct strpool *torch_respool_strs;

static bool torch_active;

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

/* ==================== Op inputs ====================
 *
 * With needs_inputs set, PyTorch boxes each op's arguments into c10::IValues
 * and passes them to the callbacks as RecordFunction::inputs_. They are encoded
 * straight out of PyTorch's in-memory objects into the ENTRY_EXT record, see
 * struct wpytorch_wire_ext. None of the layouts read here are ABI: they are hard-coded
 * for current PyTorch (2026-04 and later) and sanity-checked on every input;
 * a mismatch before any tensor passed the checks turns input capture off for
 * the session, a later one drops the op's inputs.
 */
#define RF_OFF_INPUTS		0x0d0	/* c10::ArrayRef<const c10::IValue> inputs_: data, size */

static enum wpytorch_part torch_inputs;		/* captured parts */
static bool torch_inputs_broken;		/* layout check failed, inputs no longer captured */
static bool torch_layout_seen;			/* a tensor passed the layout check */

/*
 * c10::IValue: an 8-byte payload, interpreted per tag: int64_t, double, bool,
 * or a pointer to a refcounted object (TensorImpl, ListImpl, ...).
 */
struct ivalue {
	union {
		u64 payload;
		s64 as_int;
		double as_double;
		const void *ptr;
	};
	u32 tag;
	u32 pad;
};

/* IValue::Tag values since PyTorch 2.9, which inserted UInt after Int */
enum {
	IV_TAG_NONE = 0,
	IV_TAG_TENSOR = 1,
	IV_TAG_DOUBLE = 3,
	IV_TAG_COMPLEX_DOUBLE = 4,
	IV_TAG_INT = 5,
	IV_TAG_UINT = 6,
	IV_TAG_SYM_INT = 7,
	IV_TAG_SYM_FLOAT = 8,
	IV_TAG_SYM_BOOL = 9,
	IV_TAG_BOOL = 10,
	IV_TAG_LIST = 14,	/* GenericList, also for int[], float[], Tensor[], ... */
	IV_TAG_LIMIT = 64,	/* loose bound for the layout check; 2.9 has 28 tags, Enum (27) last */
};

/* NULL or misaligned, so not a pointer to a PyTorch object or IValue array */
static bool bad_ptr(const void *p)
{
	return !p || ((uintptr_t)p & 7);
}

/*
 * Refcounted IValue payloads derive from c10::intrusive_ptr_target: vtable
 * and strong/weak refcounts packed into one u64. ListImpl follows it with
 * std::vector<IValue> list (begin, end, capacity pointers).
 */
#define IV_OBJ_BASE_SZ		16
#define LIST_OFF_VEC		IV_OBJ_BASE_SZ

/*
 * TensorImpl follows the base with storage_, autograd_meta_, extra_meta_,
 * version_counter_ and pyobj_slot_ (8 bytes each), then:
 *
 *   +56   size_t sizes_and_strides_.size_ (dim)
 *   +64   int64_t sizes[5] then strides[5] inline, or a pointer to
 *         sizes[dim] followed by strides[dim] if dim > 5
 *   +144  int64_t storage_offset_
 *   +152  int64_t numel_
 *   +160  caffe2::TypeMeta data_type_ (u16 index == c10::ScalarType)
 *   +162  std::optional<c10::Device> device_opt_ (type, index, engaged)
 *   +165  bitfields
 *
 * sizes_and_strides_ is only authoritative under the default sizes/strides
 * policy; tensors with custom (undefined, nested, Python subclass, ...) or
 * symbolic sizes aren't recorded.
 */
#define TI_DIM		56
#define TI_SIZES	64
#define TI_STRIDES	104
#define TI_NUMEL	152
#define TI_DTYPE	160
#define TI_DEV_ENGAGED	164
#define TI_POLICY_BITS	166	/* sizes_strides_policy_:2 at bit 2, has_symbolic_sizes_strides_ at bit 4 */

/* tensor rank goes into a tag byte's high nibble */
#define TI_DIM_MAX	14

struct tensor_info {
	const s64 *sizes;
	const s64 *strides;
	u8 dim;
	u8 dtype;		/* c10::ScalarType */
};

enum { TI_OK, TI_SKIP, TI_BAD };

/*
 * Check the layout guess against the tensor: dtype must be a ScalarType,
 * device_opt_'s engaged flag a bool and, until a tensor passed, numel_ the
 * product of sizes. Sizes behind a pointer (more than 5 dims) are only read
 * once a tensor with inline sizes passed.
 */
static int tensor_info(const void *impl, struct tensor_info *ti)
{
	u64 dim = *(const u64 *)(impl + TI_DIM);
	u16 dtype = *(const u16 *)(impl + TI_DTYPE);
	const s64 *sizes = impl + TI_SIZES;
	const s64 *strides = impl + TI_STRIDES;
	u64 numel = 1;

	if (dtype >= 64 || *(const u8 *)(impl + TI_DEV_ENGAGED) > 1)
		return TI_BAD;
	if (*(const u8 *)(impl + TI_POLICY_BITS) & 0x1c)
		return TI_SKIP;
	if (dim > 5) {
		if (dim > TI_DIM_MAX || !__atomic_load_n(&torch_layout_seen, __ATOMIC_RELAXED))
			return TI_SKIP;
		sizes = *(const s64 **)(impl + TI_SIZES);
		if (bad_ptr(sizes))
			return TI_BAD;
		strides = sizes + dim;
	}

	if (!__atomic_load_n(&torch_layout_seen, __ATOMIC_RELAXED)) {
		for (int i = 0; i < dim; i++) {
			if (sizes[i] < 0)
				return TI_BAD;
			numel *= sizes[i];
		}
		if (numel != *(const u64 *)(impl + TI_NUMEL))
			return TI_BAD;
		if (dim > 0)
			__atomic_store_n(&torch_layout_seen, true, __ATOMIC_RELAXED);
	}
	ti->sizes = sizes;
	ti->strides = strides;
	ti->dim = dim;
	ti->dtype = dtype;
	return TI_OK;
}

/* bytes an input can take at most, a TENSOR_LIST of TI_DIM_MAX-dim tensors, plus put_uvarint()'s overrun */
#define INPUT_MAX_SZ	(1 + 10 + WPYTORCH_INPUT_LIST_MAX * (1 + 2 * TI_DIM_MAX * 10) + 7)

/*
 * unsigned LEB128: 7 bits per byte, low first, top bit set on all but the last
 * byte; values below 2^56 are stored as 8 little-endian bytes at once, so up to
 * 7 bytes past the end get overwritten
 */
static u8 *put_uvarint(u8 *p, u64 v)
{
	u64 w;
	int n;

	if (v >= 1ULL << 56) {
		for (; v >= 0x80; v >>= 7)
			*p++ = v | 0x80;
		*p++ = v;
		return p;
	}
	n = (64 - __builtin_clzll(v | 1) + 6) / 7;
	w = (v & 0x7fULL) | (v << 1 & 0x7f00ULL) | (v << 2 & 0x7f0000ULL) | (v << 3 & 0x7f000000ULL) |
	    (v << 4 & 0x7f00000000ULL) | (v << 5 & 0x7f0000000000ULL) | (v << 6 & 0x7f000000000000ULL) |
	    (v << 7 & 0x7f00000000000000ULL);
	put_unaligned_u64(p, w | (0x8080808080808080ULL & ((1ULL << 8 * (n - 1)) - 1)));
	return p + n;
}

/* zigzag: 0, -1, 1, -2, ... -> 0, 1, 2, 3, ..., then uvarint */
static u8 *put_svarint(u8 *p, s64 v)
{
	return put_uvarint(p, ((u64)v << 1) ^ (u64)(v >> 63));
}

/* raw IEEE 754 bytes, little endian like all supported hosts */
static u8 *put_double(u8 *p, double d)
{
	u64 bits;

	memcpy(&bits, &d, sizeof(bits));
	put_unaligned_u64(p, bits);
	return p + 8;
}

static u8 *put_scalar(u8 *p, const struct ivalue *v, int kind)
{
	if (kind == WPYTORCH_IN_INT)
		return put_svarint(p, v->as_int);
	if (kind == WPYTORCH_IN_DOUBLE)
		return put_double(p, v->as_double);
	*p = v->payload;
	return p + 1;
}

/* sizes and strides of a TENSOR or a recorded tensor of a TENSOR_LIST */
static u8 *put_shape(u8 *p, const struct tensor_info *ti, enum wpytorch_part parts)
{
	if (!(parts & WPYTORCH_PART_SHAPES))
		return p;
	for (int i = 0; i < ti->dim; i++)
		p = put_uvarint(p, ti->sizes[i]);
	for (int i = 0; i < ti->dim; i++)
		p = put_uvarint(p, ti->strides[i]);
	return p;
}

/* list kind by its first n elements: all tensors (or None), all ints, all doubles, or all bools; -1 on a mismatch */
static int list_kind(const struct ivalue *elems, u32 n)
{
	int tensors = 0, nones = 0, ints = 0, doubles = 0, bools = 0;

	if (n == 0)
		return WPYTORCH_IN_INT_LIST;
	for (u32 i = 0; i < n; i++) {
		switch (elems[i].tag) {
		case IV_TAG_TENSOR:
			tensors++;
			break;
		case IV_TAG_NONE:
			nones++;
			break;
		case IV_TAG_INT:
			ints++;
			break;
		case IV_TAG_DOUBLE:
			doubles++;
			break;
		case IV_TAG_BOOL:
			if (elems[i].payload > 1)
				return -1;
			bools++;
			break;
		default:
			if (elems[i].tag >= IV_TAG_LIMIT)
				return -1;
			break;
		}
	}
	if (tensors && tensors + nones == n)
		return WPYTORCH_IN_TENSOR_LIST;
	if (ints == n)
		return WPYTORCH_IN_INT_LIST;
	if (doubles == n)
		return WPYTORCH_IN_DOUBLE_LIST;
	if (bools == n)
		return WPYTORCH_IN_BOOL_LIST;
	return WPYTORCH_IN_OTHER;
}

/* NULL on a layout mismatch */
static u8 *put_list(u8 *p, const void *list, enum wpytorch_part parts)
{
	const uintptr_t *vec = list + LIST_OFF_VEC;
	uintptr_t begin = vec[0], end = vec[1], cap = vec[2];
	const struct ivalue *elems = (const void *)begin;
	struct tensor_info ti;
	u32 cnt, n, i;
	int kind;

	if (begin > end || end > cap || (end - begin) % sizeof(struct ivalue) || (end && bad_ptr(elems)))
		return NULL;
	cnt = (end - begin) / sizeof(struct ivalue);
	n = cnt < WPYTORCH_INPUT_LIST_MAX ? cnt : WPYTORCH_INPUT_LIST_MAX;

	if (cnt > 0 && cnt <= WPYTORCH_INPUT_LIST_MAX && elems[0].tag == IV_TAG_INT) {
		u8 *q = p;

		*q++ = WPYTORCH_IN_INT_LIST;
		if (parts & WPYTORCH_PART_VALS)
			q = put_uvarint(q, cnt);
		for (i = 0; i < cnt && elems[i].tag == IV_TAG_INT; i++) {
			if (parts & WPYTORCH_PART_VALS)
				q = put_svarint(q, elems[i].as_int);
		}
		if (i == cnt)
			return q;
	}

	kind = list_kind(elems, n);
	if (kind < 0)
		return NULL;
	if (kind >= WPYTORCH_IN_INT_LIST && cnt > WPYTORCH_INPUT_LIST_MAX)
		kind = WPYTORCH_IN_OTHER;

	*p++ = kind;
	if (kind == WPYTORCH_IN_TENSOR_LIST) {
		p = put_uvarint(p, cnt);
		for (i = 0; i < n; i++) {
			int res = TI_SKIP;

			if (elems[i].tag == IV_TAG_TENSOR) {
				if (bad_ptr(elems[i].ptr))
					return NULL;
				res = tensor_info(elems[i].ptr, &ti);
			}
			if (res == TI_BAD)
				return NULL;
			/* rank 0 if the tensor isn't recorded */
			*p++ = res == TI_OK ? ti.dim : 0;
			if (res == TI_OK)
				p = put_shape(p, &ti, parts);
		}
	} else if (kind != WPYTORCH_IN_OTHER && (parts & WPYTORCH_PART_VALS)) {
		p = put_uvarint(p, cnt);
		/* list kinds are their element kinds + 3 */
		for (i = 0; i < cnt; i++)
			p = put_scalar(p, &elems[i], kind - 3);
	}
	return p;
}

/* one input's parts, NULL on a layout mismatch */
static u8 *put_input(u8 *p, const struct ivalue *v, enum wpytorch_part parts)
{
	struct tensor_info ti;

	if (v->tag == IV_TAG_TENSOR) {
		if (bad_ptr(v->ptr))
			return NULL;
		switch (tensor_info(v->ptr, &ti)) {
		case TI_BAD:
			return NULL;
		case TI_SKIP:
			*p = WPYTORCH_IN_OTHER;
			return p + 1;
		}
		*p++ = WPYTORCH_IN_TENSOR | ti.dim << 4;
		p = put_shape(p, &ti, parts);
		if (parts & WPYTORCH_PART_TYPES)
			*p++ = ti.dtype;
		return p;
	}
	if (v->tag == IV_TAG_INT) {
		*p++ = WPYTORCH_IN_INT;
		return parts & WPYTORCH_PART_VALS ? put_svarint(p, v->as_int) : p;
	}
	if (v->tag == IV_TAG_NONE) {
		*p = WPYTORCH_IN_OTHER;
		return p + 1;
	}
	if (v->tag == IV_TAG_LIST)
		return bad_ptr(v->ptr) ? NULL : put_list(p, v->ptr, parts);

	switch (v->tag) {
	case IV_TAG_DOUBLE:
		*p++ = WPYTORCH_IN_DOUBLE;
		return parts & WPYTORCH_PART_VALS ? put_double(p, v->as_double) : p;
	case IV_TAG_BOOL:
		if (v->payload > 1)
			return NULL;
		*p++ = WPYTORCH_IN_BOOL;
		if (parts & WPYTORCH_PART_VALS)
			*p++ = v->payload;
		return p;
	case IV_TAG_COMPLEX_DOUBLE:
	case IV_TAG_UINT:
	case IV_TAG_SYM_INT:
	case IV_TAG_SYM_FLOAT:
	case IV_TAG_SYM_BOOL:
		*p = WPYTORCH_IN_SCALAR;
		return p + 1;
	default:
		if (v->tag >= IV_TAG_LIMIT)
			return NULL;
		*p = WPYTORCH_IN_OTHER;
		return p + 1;
	}
}

/*
 * Encodes the op's inputs as an input stream (see struct wpytorch_wire_ext) at
 * buf, which has room for WPYTORCH_INPUTS_MAX_SZ + INPUT_MAX_SZ bytes; returns
 * its length, 0 if they are dropped.
 */
static u32 rf_encode_inputs(const struct ivalue *inputs, size_t cnt, u8 *buf)
{
	u8 *p = buf;

	if (cnt == 0 || __atomic_load_n(&torch_inputs_broken, __ATOMIC_RELAXED))
		return 0;
	/* each input takes at least its tag byte */
	if (cnt > WPYTORCH_INPUTS_MAX_SZ || bad_ptr(inputs))
		goto mismatch;

	p = put_uvarint(p, cnt);
	for (size_t i = 0; i < cnt; i++) {
		p = put_input(p, &inputs[i], torch_inputs);
		if (!p)
			goto mismatch;
		if (p - buf > WPYTORCH_INPUTS_MAX_SZ)
			goto drop;
	}
	return p - buf;

mismatch:
	/* once a tensor passed the layout check, a mismatch only drops the op's inputs */
	if (!__atomic_load_n(&torch_layout_seen, __ATOMIC_RELAXED)) {
		if (!__atomic_exchange_n(&torch_inputs_broken, true, __ATOMIC_RELAXED)) {
			run_ctx->pytorch_inputs_disabled = true;
			elog("Unexpected PyTorch IValue/TensorImpl layout, disabling op inputs capture\n");
		}
		return 0;
	}
drop:
	__atomic_add_fetch(&run_ctx->pytorch_inputs_drop_cnt, 1, __ATOMIC_RELAXED);
	return 0;
}

/* TensorImpl fields tensor_info() reads, from dim to the policy bits, of the first tensor inputs */
static void prefetch_inputs(const struct ivalue *inputs, size_t cnt)
{
	if (bad_ptr(inputs))
		return;
	for (size_t i = 0; i < cnt && i < 8; i++) {
		const void *impl = inputs[i].ptr;

		if (inputs[i].tag != IV_TAG_TENSOR || bad_ptr(impl))
			continue;
		__builtin_prefetch(impl + TI_DIM);
		__builtin_prefetch(impl + TI_DIM + 64);
		__builtin_prefetch(impl + TI_POLICY_BITS);
	}
}

/* ==================== Collectives metadata ====================
 *
 * PyTorch wraps each collective in a record_param_comms op, with the
 * collective's metadata in a torch::ParamCommsDebugInfo set as the thread's
 * PARAM_COMMS_INFO debug info. On that op's entry, it is looked up with
 * c10::ThreadLocalDebugInfo::get() and copied into the ENTRY_EXT record, see
 * struct wpytorch_comms. Like for op inputs, the layout is hard-coded and
 * sanity-checked on every op; a mismatch before any op passed the checks turns
 * comms capture off for the session, a later one drops the op's comms.
 */

/* libstdc++ std::string: data is NUL-terminated and is either buf, for up to 15 chars, or cap + 1 heap bytes */
struct cxx_string {
	const char *data;
	u64 len;
	union {
		char buf[16];
		u64 cap;
	};
};

/* libstdc++ std::vector */
struct cxx_vector {
	const void *begin;
	const void *end;
	const void *cap_end;
};

/* torch::ParamCommsDebugInfo, a c10::DebugInfoBase (just a vtable) */
struct param_comms_debug_info {
	const void *vtable;
	/* std::tuple<std::string, std::string> pgName_: name, description, laid out last first */
	struct cxx_string pg_desc;
	struct cxx_string pg_name;
	s32 rank;
	s32 world_size;
	struct cxx_string coll_name;
	s64 in_nelems;
	s64 out_nelems;
	u8 dtype;			/* at::ScalarType */
	struct cxx_vector in_splits;	/* std::vector<int64_t> */
	struct cxx_vector out_splits;
	s32 global_rank_start;
	s32 global_rank_stride;
	struct cxx_vector group_ranks;	/* start + i * stride, not read */
	u8 async;			/* bool */
	s64 seq;			/* -1 if not set */
	u8 p2p;				/* bool */
};

_Static_assert(offsetof(struct param_comms_debug_info, p2p) == 0xe8, "ParamCommsDebugInfo layout");

/* static c10::ThreadLocalDebugInfo::get(DebugInfoKind); DebugInfoKind is a class wrapping one pointer */
static const struct param_comms_debug_info *(*debug_info_get)(uintptr_t kind);

static bool torch_comms;			/* comms captured */
static uintptr_t torch_comms_kind;		/* c10::DebugInfoKind::PARAM_COMMS_INFO */
static const char torch_comms_op[] = "record_param_comms";
static bool torch_comms_broken;			/* layout check failed, comms no longer captured */
static bool torch_comms_seen;			/* an op passed the layout check */

/* longer names are taken for a layout mismatch */
#define COMMS_STR_MAX_LEN	1024
/* and so are more split sizes */
#define COMMS_SPLITS_MAX_CNT	(1 << 24)
/* and bigger process groups */
#define COMMS_GROUP_MAX_SIZE	(1 << 24)

struct comms_splits {
	const s64 *in;
	const s64 *out;
	u64 in_cnt;
	u64 out_cnt;
};

/*
 * An exported c10 symbol: global if PyTorch is linked into the binary, else
 * found among the dependencies of the library with RecordFunction (libc10.so).
 */
static void *torch_dlsym(const char *name)
{
	void *sym = dlsym(RTLD_DEFAULT, name);
	Dl_info info;
	void *lib;

	if (sym || !dladdr(rf_add_global_callback, &info) || !info.dli_fname)
		return sym;
	lib = dlopen(info.dli_fname, RTLD_LAZY | RTLD_NOLOAD);
	if (!lib)
		return NULL;
	sym = dlsym(lib, name);
	dlclose(lib);
	return sym;
}

/* a std::string's data, NULL if it doesn't look like one */
static const char *comms_str(const struct cxx_string *s)
{
	if (bad_ptr(s->data) || s->len > COMMS_STR_MAX_LEN || s->len > (s->data == s->buf ? 15 : s->cap) ||
	    s->data[s->len] != '\0')
		return NULL;
	return s->data;
}

/* string offset, 0 for an empty string or one not fitting the pool */
static u32 comms_intern(const char *s)
{
	int off = s[0] ? strpool__intern(torch_respool_strs, s) : 0;

	return off < 0 ? 0 : off;
}

/* a std::vector<int64_t> of split sizes, false if it doesn't look like one */
static bool comms_splits(const struct cxx_vector *v, const s64 **elems, u64 *cnt)
{
	const s64 *begin = v->begin;
	const s64 *end = v->end;

	*elems = begin;
	*cnt = 0;
	if (!begin)
		return !end && !v->cap_end;
	if (bad_ptr(begin) || bad_ptr(end) || end < begin || v->cap_end < v->end || end - begin > COMMS_SPLITS_MAX_CNT)
		return false;

	*cnt = end - begin;
	for (u64 i = 0; i < *cnt && i < WPYTORCH_COMMS_LIST_MAX; i++) {
		if (begin[i] < 0)
			return false;
	}
	return true;
}

/* fills c and sp from the op's ParamCommsDebugInfo; false if it has none or it is dropped */
static bool rf_read_comms(struct wpytorch_comms *c, struct comms_splits *sp)
{
	const struct param_comms_debug_info *pc;
	const char *coll, *pg_name, *pg_desc;

	if (__atomic_load_n(&torch_comms_broken, __ATOMIC_RELAXED))
		return false;
	pc = debug_info_get(torch_comms_kind);
	if (!pc)
		return false;
	if (bad_ptr(pc))
		goto mismatch;

	/* plain fields first, so a different layout is mostly caught before following any pointer */
	if (pc->world_size < 0 || pc->world_size > COMMS_GROUP_MAX_SIZE || pc->in_nelems < 0 || pc->out_nelems < 0 ||
	    pc->dtype >= 64 || pc->async > 1 || pc->p2p > 1 || pc->seq < -1)
		goto mismatch;
	coll = comms_str(&pc->coll_name);
	pg_name = comms_str(&pc->pg_name);
	pg_desc = comms_str(&pc->pg_desc);
	if (!coll || !pg_name || !pg_desc || !comms_splits(&pc->in_splits, &sp->in, &sp->in_cnt) ||
	    !comms_splits(&pc->out_splits, &sp->out, &sp->out_cnt))
		goto mismatch;

	*c = (struct wpytorch_comms){
		.coll_name_off = comms_intern(coll),
		.pg_name_off = comms_intern(pg_name),
		.pg_desc_off = comms_intern(pg_desc),
		.rank = pc->rank,
		.group_size = pc->world_size,
		.global_rank_start = pc->global_rank_start,
		.global_rank_stride = pc->global_rank_stride,
		.dtype = pc->dtype,
		.flags = (pc->async ? WPYTORCH_COMMS_ASYNC : 0) | (pc->p2p ? WPYTORCH_COMMS_P2P : 0),
		.in_nelems = pc->in_nelems,
		.out_nelems = pc->out_nelems,
		.seq = pc->seq,
	};
	if (!__atomic_load_n(&torch_comms_seen, __ATOMIC_RELAXED))
		__atomic_store_n(&torch_comms_seen, true, __ATOMIC_RELAXED);
	return true;

mismatch:
	/* once an op passed the layout check, a mismatch only drops the op's comms */
	if (!__atomic_load_n(&torch_comms_seen, __ATOMIC_RELAXED)) {
		if (!__atomic_exchange_n(&torch_comms_broken, true, __ATOMIC_RELAXED)) {
			run_ctx->pytorch_comms_disabled = true;
			elog("Unexpected PyTorch ParamCommsDebugInfo layout, disabling comms capture\n");
		}
		return false;
	}
	__atomic_add_fetch(&run_ctx->pytorch_comms_drop_cnt, 1, __ATOMIC_RELAXED);
	return false;
}

/* split count, then the first up to WPYTORCH_COMMS_LIST_MAX split sizes */
static u8 *put_splits(u8 *p, const s64 *elems, u64 cnt)
{
	p = put_uvarint(p, cnt);
	for (u64 i = 0; i < cnt && i < WPYTORCH_COMMS_LIST_MAX; i++)
		p = put_uvarint(p, elems[i]);
	return p;
}

/* 8-byte loads and stores, the last ones overlapping, like the kernel's memcpy_orig() */
static void name_copy(void *dst, const char *src, u32 len)
{
	if (len >= 8) {
		for (u32 i = 0; i + 8 < len; i += 8)
			put_unaligned_u64(dst + i, get_unaligned_u64(src + i));
		put_unaligned_u64(dst + len - 8, get_unaligned_u64(src + len - 8));
	} else if (len >= 4) {
		put_unaligned_u32(dst, get_unaligned_u32(src));
		put_unaligned_u32(dst + len - 4, get_unaligned_u32(src + len - 4));
	} else {
		for (u32 i = 0; i < len; i++)
			((char *)dst)[i] = src[i];
	}
}

/* writes ev followed by the op name at rec, returns their size */
static size_t put_event(void *rec, const struct wpytorch_event *ev, const char *name, size_t name_len)
{
	size_t hdr_sz = wpytorch_event_hdr_sz(ev), name_sz = wpytorch_name_sz(ev->name_len);
	u32 len = ev->name_len;

	memcpy(rec, ev, hdr_sz);
	/* the NUL and padding are within the name's last 8 bytes */
	*(u64 *)(rec + hdr_sz + name_sz - 8) = 0;
	name_copy(rec + hdr_sz, name, len);
	if (len < name_len)
		memcpy(rec + hdr_sz + len - 3, "...", 3);
	return hdr_sz + name_sz;
}

static u32 name_len_cap(size_t name_len)
{
	return name_len < WPYTORCH_NAME_MAX_SZ ? name_len : WPYTORCH_NAME_MAX_SZ - 1;
}

static void torch_write(struct wpytorch_event *ev, const char *name, size_t name_len)
{
	void *rec;

	ev->name_len = name_len_cap(name_len);
	rec = chunker_reserve(&torch_chunker, wpytorch_event_hdr_sz(ev) + wpytorch_name_sz(ev->name_len), ev->ts);
	if (rec)
		put_event(rec, ev, name, name_len);
}

/*
 * Writes ev as an ENTRY_EXT record with the op's inputs and, if comms is set,
 * its comms, or as it is if it gets neither. The extension is encoded in
 * place, in room for the largest one, which is given back after.
 */
static void torch_write_ext(struct wpytorch_event *ev, const char *name, size_t name_len,
			    const struct ivalue *inputs, size_t cnt, bool comms)
{
	enum wpytorch_part parts = 0;
	struct wpytorch_wire_ext *x;
	struct wpytorch_comms c;
	struct comms_splits sp;
	size_t max_sz, sz;
	u32 inputs_len;
	void *rec;
	u8 *p, *q;

	if (comms && rf_read_comms(&c, &sp))
		parts |= WPYTORCH_PART_COMMS;
	ev->name_len = name_len_cap(name_len);
	max_sz = WPYTORCH_EVENT_SEQ_SZ + wpytorch_name_sz(ev->name_len) + sizeof(*x) + sizeof(c) +
		 WPYTORCH_INPUTS_MAX_SZ + INPUT_MAX_SZ + (comms ? WPYTORCH_COMMS_SPLITS_MAX_SZ : 0) + 8;
	rec = chunker_reserve(&torch_chunker, max_sz, ev->ts);
	if (!rec)
		return;

	x = rec + WPYTORCH_EVENT_SEQ_SZ + wpytorch_name_sz(ev->name_len);
	*x = (struct wpytorch_wire_ext){};
	p = (u8 *)(x + 1);
	if (parts & WPYTORCH_PART_COMMS) {
		memcpy(p, &c, sizeof(c));
		p += sizeof(c);
	}
	inputs_len = rf_encode_inputs(inputs, cnt, p);
	if (inputs_len > 0) {
		parts |= torch_inputs;
		x->inputs_len = inputs_len;
		p += inputs_len;
	}
	if ((parts & WPYTORCH_PART_COMMS) && (sp.in_cnt || sp.out_cnt)) {
		q = put_splits(p, sp.in, sp.in_cnt);
		q = put_splits(q, sp.out, sp.out_cnt);
		x->splits_len = q - p;
		p = q;
	}
	if (parts == 0) {
		sz = put_event(rec, ev, name, name_len);
		chunker_trim(&torch_chunker, max_sz - sz);
		return;
	}

	x->parts = parts;
	/* seq_nr and rf_tid stay 0 if the op has no sequence number */
	ev->what = WPYTORCH_ENTRY_EXT;
	put_event(rec, ev, name, name_len);
	sz = (void *)x - rec + wpytorch_wire_ext_sz(x);
	memset(p, 0, rec + sz - (void *)p);
	chunker_trim(&torch_chunker, max_sz - sz);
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

	const struct ivalue *inputs = NULL;
	size_t cnt = 0;
	if (torch_inputs) {
		inputs = *(const struct ivalue **)(record_fn + RF_OFF_INPUTS);
		cnt = *(const size_t *)(record_fn + RF_OFF_INPUTS + 8);
		prefetch_inputs(inputs, cnt);
	}

	u64 ts = ktime_now_ns();
	u32 tid = inj_gettid();
	const char *name = rf_name(record_fn);
	size_t name_len = strlen(name);

	struct wpytorch_event ev = {
		.ts = ts,
		.tid = tid,
		.what = WPYTORCH_ENTRY,
	};

	s64 seq = *(const s64 *)(record_fn + RF_OFF_SEQ_NR);
	if (seq > 0) {
		u64 fwd_tid = *(const u64 *)(record_fn + RF_OFF_FWD_THREAD_ID);

		ev.what = WPYTORCH_ENTRY_SEQ;
		ev.seq_nr = seq;
		ev.rf_tid = fwd_tid ? -(s16)fwd_tid : (s16)*(const u64 *)(record_fn + RF_OFF_THREAD_ID);
	}

	bool comms = torch_comms && name_len == sizeof(torch_comms_op) - 1 && memcmp(name, torch_comms_op, name_len) == 0;
	if (cnt > 0 || comms)
		torch_write_ext(&ev, name, name_len, inputs, cnt, comms);
	else
		torch_write(&ev, name, name_len);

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

	struct wpytorch_event ev = {
		.ts = ts,
		.tid = tid,
		.what = WPYTORCH_EXIT,
	};

	torch_write(&ev, name, strlen(name));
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
 *
 * The refcount is sharded by thread: a thread uses the shard indexed by the
 * top RF_TRAMP_SHARD_BITS bits of its thread pointer times 2^64/phi, each
 * shard in its own 128 bytes (adjacent cache lines get prefetched together).
 * The first thread to use a shard claims it by storing its thread pointer in
 * owner and from then on counts in refcount with plain loads and stores, with
 * no barrier between refcount++ and the callback pointer load: retract issues
 * membarrier(MEMBARRIER_CMD_PRIVATE_EXPEDITED) after storing NULL, which
 * orders both for every thread. Other threads using a claimed shard count in
 * shared with atomic ops.
 */
#define RF_TRAMP_SHARD_BITS 7

struct rf_tramp_shard {
	long owner;		/* offset 0 */
	long refcount;		/* offset 8 */
	long shared;		/* offset 16 */
} __attribute__((aligned(128)));

struct rf_tramp_data {
	void *start_cb;		/* offset 0 */
	void *end_cb;		/* offset 8 */
	struct rf_tramp_shard shards[1 << RF_TRAMP_SHARD_BITS];	/* offset 128 */
};

/* hardcoded in the trampolines below */
_Static_assert(offsetof(struct rf_tramp_data, shards) == 128, "shards offset");
_Static_assert(sizeof(struct rf_tramp_shard) == 128, "shard size");
_Static_assert(offsetof(struct rf_tramp_shard, refcount) == 8, "refcount offset");
_Static_assert(offsetof(struct rf_tramp_shard, shared) == 16, "shared offset");
_Static_assert(RF_TRAMP_SHARD_BITS == 7, "shard index bits");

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
	/* shard = &data->shards[(tp * 0x9e3779b97f4a7c15) >> 57] */
	"mrs    x12, tpidr_el0\n"
	"movz   x11, #0x7c15\n"
	"movk   x11, #0x7f4a, lsl #16\n"
	"movk   x11, #0x79b9, lsl #32\n"
	"movk   x11, #0x9e37, lsl #48\n"
	"mul    x10, x12, x11\n"
	"lsr    x10, x10, #57\n"
	"add    x11, x9, x10, lsl #7\n"
	"add    x11, x11, #128\n"
	/* if (shard->owner != tp) goto not_owner */
	"ldr    x10, [x11]\n"
	"cmp    x10, x12\n"
	"b.ne   1f\n"
"2:\n"
	/* shard->refcount++ (plain, owner is the only writer) */
	"ldr    x10, [x11, #8]\n"
	"add    x10, x10, #1\n"
	"str    x10, [x11, #8]\n"
	/* cb = data->start_cb; if (!cb) goto bail */
	"ldr    x10, [x9]\n"
	"cbz    x10, 0f\n"
	/* save frame + shard ptr; shuffle x8/x0 ABI; call rf_start_cb(ret_slot, record_fn) */
	"stp    x29, x30, [sp, #-32]!\n"
	"mov    x29, sp\n"
	"str    x11, [sp, #16]\n"
	"mov    x1, x0\n"
	"mov    x0, x8\n"
	"blr    x10\n"
	/* store_release(&shard->refcount, shard->refcount - 1); return */
	"ldr    x11, [sp, #16]\n"
	"ldr    x10, [x11, #8]!\n"
	"sub    x10, x10, #1\n"
	"stlr   x10, [x11]\n"
	"ldp    x29, x30, [sp], #32\n"
	"ret\n"
"0:\n"
	/* bail: refcount--; *ret_slot = NULL; return ret_slot */
	"ldr    x10, [x11, #8]\n"
	"sub    x10, x10, #1\n"
	"str    x10, [x11, #8]\n"
	"str    xzr, [x8]\n"
	"mov    x0, x8\n"
	"ret\n"
"1:\n"
	/* not_owner: claim the shard if it has no owner yet */
	"cbnz   x10, 3f\n"
	"casal  x10, x12, [x11]\n"
	"cbz    x10, 2b\n"
"3:\n"
	/* atomic_fetch_add(&shard->shared, 1, acq_rel) */
	"add    x11, x11, #16\n"
	"mov    x10, #1\n"
	"ldaddal x10, xzr, [x11]\n"
	/* cb = data->start_cb; if (!cb) goto bail_shared */
	"ldr    x10, [x9]\n"
	"cbz    x10, 4f\n"
	"stp    x29, x30, [sp, #-32]!\n"
	"mov    x29, sp\n"
	"str    x11, [sp, #16]\n"
	"mov    x1, x0\n"
	"mov    x0, x8\n"
	"blr    x10\n"
	/* atomic_fetch_add(&shard->shared, -1, acq_rel); return */
	"ldr    x11, [sp, #16]\n"
	"mov    x10, #-1\n"
	"ldaddal x10, xzr, [x11]\n"
	"ldp    x29, x30, [sp], #32\n"
	"ret\n"
"4:\n"
	/* bail_shared: shared--; *ret_slot = NULL; return ret_slot */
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
	/* shard = &data->shards[(tp * 0x9e3779b97f4a7c15) >> 57] */
	"mrs    x12, tpidr_el0\n"
	"movz   x11, #0x7c15\n"
	"movk   x11, #0x7f4a, lsl #16\n"
	"movk   x11, #0x79b9, lsl #32\n"
	"movk   x11, #0x9e37, lsl #48\n"
	"mul    x10, x12, x11\n"
	"lsr    x10, x10, #57\n"
	"add    x11, x9, x10, lsl #7\n"
	"add    x11, x11, #128\n"
	/* if (shard->owner != tp) goto not_owner */
	"ldr    x10, [x11]\n"
	"cmp    x10, x12\n"
	"b.ne   1f\n"
"2:\n"
	/* shard->refcount++ (plain, owner is the only writer) */
	"ldr    x10, [x11, #8]\n"
	"add    x10, x10, #1\n"
	"str    x10, [x11, #8]\n"
	/* cb = data->end_cb; if (!cb) goto bail */
	"ldr    x10, [x9, #8]\n"
	"cbz    x10, 0f\n"
	/* save frame + shard ptr; call rf_end_cb(record_fn, observer_ctx) */
	"stp    x29, x30, [sp, #-32]!\n"
	"mov    x29, sp\n"
	"str    x11, [sp, #16]\n"
	"blr    x10\n"
	/* store_release(&shard->refcount, shard->refcount - 1); return */
	"ldr    x11, [sp, #16]\n"
	"ldr    x10, [x11, #8]!\n"
	"sub    x10, x10, #1\n"
	"stlr   x10, [x11]\n"
	"ldp    x29, x30, [sp], #32\n"
	"ret\n"
"0:\n"
	/* bail: refcount--; return */
	"ldr    x10, [x11, #8]\n"
	"sub    x10, x10, #1\n"
	"str    x10, [x11, #8]\n"
	"ret\n"
"1:\n"
	/* not_owner: claim the shard if it has no owner yet */
	"cbnz   x10, 3f\n"
	"casal  x10, x12, [x11]\n"
	"cbz    x10, 2b\n"
"3:\n"
	/* atomic_fetch_add(&shard->shared, 1, acq_rel) */
	"add    x11, x11, #16\n"
	"mov    x10, #1\n"
	"ldaddal x10, xzr, [x11]\n"
	/* cb = data->end_cb; if (!cb) goto bail_shared */
	"ldr    x10, [x9, #8]\n"
	"cbz    x10, 4f\n"
	"stp    x29, x30, [sp, #-32]!\n"
	"mov    x29, sp\n"
	"str    x11, [sp, #16]\n"
	"blr    x10\n"
	/* atomic_fetch_add(&shard->shared, -1, acq_rel); return */
	"ldr    x11, [sp, #16]\n"
	"mov    x10, #-1\n"
	"ldaddal x10, xzr, [x11]\n"
	"ldp    x29, x30, [sp], #32\n"
	"ret\n"
"4:\n"
	/* bail_shared: shared--; return */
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
	/* shard = &data->shards[(tp * 0x9e3779b97f4a7c15) >> 57] */
	"mov    %fs:0, %r8\n"
	"movabs $0x9e3779b97f4a7c15, %rax\n"
	"imul   %r8, %rax\n"
	"shr    $57, %rax\n"
	"shl    $7, %rax\n"
	"lea    128(%rcx,%rax), %rdx\n"
	/* if (shard->owner != tp) goto not_owner */
	"cmp    %r8, (%rdx)\n"
	"jne    1f\n"
"2:\n"
	/* shard->refcount++ (plain, owner is the only writer) */
	"addq   $1, 8(%rdx)\n"
	/* cb = data->start_cb; if (!cb) goto bail */
	"mov    (%rcx), %rax\n"
	"test   %rax, %rax\n"
	"jz     0f\n"
	/* save shard ptr; call rf_start_cb(ret_slot, record_fn) */
	"push   %rdx\n"
	"call   *%rax\n"
	/* shard->refcount--; return (rax = return value from callback) */
	"pop    %rdx\n"
	"subq   $1, 8(%rdx)\n"
	"ret\n"
"0:\n"
	/* bail: refcount--; *ret_slot = NULL; return ret_slot */
	"subq   $1, 8(%rdx)\n"
	"movq   $0, (%rdi)\n"
	"mov    %rdi, %rax\n"
	"ret\n"
"1:\n"
	/* not_owner: claim the shard if it has no owner yet */
	"mov    (%rdx), %rax\n"
	"test   %rax, %rax\n"
	"jnz    3f\n"
	"lock cmpxchg %r8, (%rdx)\n"
	"je     2b\n"
"3:\n"
	/* atomic shard->shared++ */
	"lock addq $1, 16(%rdx)\n"
	/* cb = data->start_cb; if (!cb) goto bail_shared */
	"mov    (%rcx), %rax\n"
	"test   %rax, %rax\n"
	"jz     4f\n"
	"push   %rdx\n"
	"call   *%rax\n"
	/* atomic shard->shared--; return */
	"pop    %rdx\n"
	"lock subq $1, 16(%rdx)\n"
	"ret\n"
"4:\n"
	/* bail_shared: shared--; *ret_slot = NULL; return ret_slot */
	"lock subq $1, 16(%rdx)\n"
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
	/* shard = &data->shards[(tp * 0x9e3779b97f4a7c15) >> 57] */
	"mov    %fs:0, %r8\n"
	"movabs $0x9e3779b97f4a7c15, %rax\n"
	"imul   %r8, %rax\n"
	"shr    $57, %rax\n"
	"shl    $7, %rax\n"
	"lea    128(%rcx,%rax), %rdx\n"
	/* if (shard->owner != tp) goto not_owner */
	"cmp    %r8, (%rdx)\n"
	"jne    1f\n"
"2:\n"
	/* shard->refcount++ (plain, owner is the only writer) */
	"addq   $1, 8(%rdx)\n"
	/* cb = data->end_cb; if (!cb) goto bail */
	"mov    8(%rcx), %rax\n"
	"test   %rax, %rax\n"
	"jz     0f\n"
	/* save shard ptr; call rf_end_cb(record_fn, observer_ctx) */
	"push   %rdx\n"
	"call   *%rax\n"
	/* shard->refcount--; return */
	"pop    %rdx\n"
	"subq   $1, 8(%rdx)\n"
	"ret\n"
"0:\n"
	/* bail: refcount--; return */
	"subq   $1, 8(%rdx)\n"
	"ret\n"
"1:\n"
	/* not_owner: claim the shard if it has no owner yet */
	"mov    (%rdx), %rax\n"
	"test   %rax, %rax\n"
	"jnz    3f\n"
	"lock cmpxchg %r8, (%rdx)\n"
	"je     2b\n"
"3:\n"
	/* atomic shard->shared++ */
	"lock addq $1, 16(%rdx)\n"
	/* cb = data->end_cb; if (!cb) goto bail_shared */
	"mov    8(%rcx), %rax\n"
	"test   %rax, %rax\n"
	"jz     4f\n"
	"push   %rdx\n"
	"call   *%rax\n"
	/* atomic shard->shared--; return */
	"pop    %rdx\n"
	"lock subq $1, 16(%rdx)\n"
	"ret\n"
"4:\n"
	/* bail_shared: shared--; return */
	"lock subq $1, 16(%rdx)\n"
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
	size_t mem_sz = page_sz + (sizeof(struct rf_tramp_data) + page_sz - 1) / page_sz * page_sz;

	if (syscall(__NR_membarrier, MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED, 0, 0) < 0)
		return -errno;

	void *mem = mmap(NULL, mem_sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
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
		munmap(mem, mem_sz);
		return err;
	}

	tramp_data = data;
	tramp_start_fn = mem + (rf_tramp_rf_start - rf_tramp_start);
	tramp_end_fn = mem + (rf_tramp_rf_end - rf_tramp_start);

	run_ctx->tramp_start = (u64)mem;
	run_ctx->tramp_end = (u64)mem + code_sz;
	run_ctx->tramp_src = (u64)rf_tramp_start;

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
		.needs_inputs = torch_inputs != 0,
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

	syscall(__NR_membarrier, MEMBARRIER_CMD_PRIVATE_EXPEDITED, 0, 0);

	vlog("Draining in-flight RecordFunction trampoline calls...\n");
	int owned = 0;
	for (int i = 0; i < ARRAY_SIZE(tramp_data->shards); i++) {
		struct rf_tramp_shard *shard = &tramp_data->shards[i];
		while (__atomic_load_n(&shard->refcount, __ATOMIC_ACQUIRE) != 0 ||
		       __atomic_load_n(&shard->shared, __ATOMIC_ACQUIRE) != 0)
			usleep(1);
		if (__atomic_load_n(&shard->owner, __ATOMIC_RELAXED))
			owned++;
	}
	vlog("RecordFunction trampoline shards owned: %d\n", owned);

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
int pytorch_session_setup(int events_fd, int respool_fd, unsigned long *sym_addrs, int sym_addr_cnt,
			  enum wpytorch_part parts)
{
	char parts_str[32] = "";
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

	torch_respool_strs = strpool__new(TORCH_DUMP_MAX_STRS_SZ);
	if (!torch_respool_strs) {
		elog("Failed to create PyTorch string pool\n");
		err = -ENOMEM;
		goto cleanup;
	}

	torch_inputs = parts & WPYTORCH_PART_INPUTS;
	torch_inputs_broken = false;
	torch_layout_seen = false;
	for (int i = 0; i < ARRAY_SIZE(wpytorch_input_part_names); i++) {
		if (torch_inputs & (1 << i))
			strcat(strcat(parts_str, " "), wpytorch_input_part_names[i]);
	}
	if (torch_inputs)
		vlog("PyTorch op inputs capture:%s\n", parts_str);

	torch_comms = false;
	torch_comms_broken = false;
	torch_comms_seen = false;
	if (parts & WPYTORCH_PART_COMMS) {
		/* c10::DebugInfoKind::PARAM_COMMS_INFO, an exported object since PyTorch 2026-05 */
		const uintptr_t *kind = torch_dlsym("_ZN3c1013DebugInfoKind16PARAM_COMMS_INFOE");

		debug_info_get = torch_dlsym("_ZN3c1020ThreadLocalDebugInfo3getENS_13DebugInfoKindE");
		if (!kind || !debug_info_get) {
			run_ctx->pytorch_comms_disabled = true;
			elog("PyTorch too old for comms capture (needs 2026-05 or newer), not capturing comms\n");
		} else {
			torch_comms_kind = *kind;
			torch_comms = true;
			vlog("PyTorch comms capture on\n");
		}
	}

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
	strpool__free(torch_respool_strs);
	torch_respool_strs = NULL;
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
	torch_active = false;

	/* finalize the headerless event stream: just flush and close */
	chunker_finalize(&torch_chunker);
	run_ctx->pytorch_event_cnt = torch_chunker.total_event_cnt;
	run_ctx->pytorch_byte_sz = torch_chunker.total_byte_sz;
	run_ctx->pytorch_str_drop_cnt = strpool__drop_cnt(torch_respool_strs);

	/* write the resource pool: header followed by the string pool */
	struct wpytorch_data_hdr hdr;
	init_wpytorch_header(&hdr);
	hdr.sess_start_ns = run_ctx->sess_start_ts;
	hdr.sess_end_ns = run_ctx->sess_end_ts;
	hdr.strs_sz = strpool__size(torch_respool_strs);

	inj_untrack_dump_fd(fileno(torch_respool_dump));

	if (fwrite(&hdr, sizeof(hdr), 1, torch_respool_dump) != 1) {
		err = -errno;
		elog("Failed to fwrite() PyTorch resource pool header: %d\n", err);
		goto cleanup;
	}

	err = strpool__write(torch_respool_strs, torch_respool_dump);
	if (err) {
		elog("Failed to write strings to PyTorch resource pool: %d\n", err);
		goto cleanup;
	}

	fflush(torch_respool_dump);
	fsync(fileno(torch_respool_dump));

	vlog("PyTorch profiler finalized: %llu events, %zu string bytes\n",
	     torch_chunker.total_event_cnt, strpool__size(torch_respool_strs));

cleanup:
	fclose(torch_respool_dump);
	torch_respool_dump = NULL;
	strpool__free(torch_respool_strs);
	torch_respool_strs = NULL;
	return err;
}
