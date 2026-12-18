/* SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause) */
/* Copyright (c) 2026 Meta Platforms, Inc. */
#ifndef __PYTORCH_DATA_H_
#define __PYTORCH_DATA_H_

#include "wprof_types.h"

#define WPYTORCH_DATA_FLAG_INCOMPLETE 0xffffffffffffffffULL

/* RecordFunction what values */
enum wpytorch_what {
	WPYTORCH_ENTRY = 20,
	WPYTORCH_EXIT  = 21,
	WPYTORCH_ENTRY_SEQ = 22,	/* ENTRY carrying autograd sequence info (seq_nr, rf_tid) */
	WPYTORCH_ENTRY_EXT = 23,	/* ENTRY carrying extension parts, and sequence info if seq_nr != 0 */
};

/*
 * ENTRY_EXT parts: what the injectee is set up to capture
 * (inj_msg_pytorch_setup.parts), an ENTRY_EXT record holds
 * (wpytorch_entry_ext.parts) and WEXTRA_PYTORCH_PARTS records. The input parts
 * are what -f py-torch-inputs=PART flags select, COMMS is -f py-torch-comms.
 */
enum wpytorch_part {
	WPYTORCH_PART_SHAPES = 0x1,	/* tensor sizes and strides */
	WPYTORCH_PART_TYPES = 0x2,	/* tensor dtypes */
	WPYTORCH_PART_VALS = 0x4,	/* scalar and scalar list values */
	WPYTORCH_PART_INPUTS = WPYTORCH_PART_SHAPES | WPYTORCH_PART_TYPES | WPYTORCH_PART_VALS,
	WPYTORCH_PART_COMMS = 0x8,	/* collective metadata of record_param_comms ops */
	WPYTORCH_PART_UNSET = -1,	/* wprof only: parts not set on the command line or by the data */
};

/* PART names of -f py-torch-inputs=PART, by bit number of enum wpytorch_part */
static const char *const wpytorch_input_part_names[] = { "shapes", "types", "vals" };

/*
 * Op inputs: the op's arguments as RecordFunction::inputs() has them, i.e.
 * the c10::IValues the dispatcher boxed them into, encoded compactly in the
 * tracee and only decoded and rendered at emit time. The encoding is split
 * into five payloads, each holding one part of all inputs, in input order:
 *
 *   tags     uvarint input count, then a tag byte per input: its kind (enum
 *            wpytorch_input_kind) in the low nibble and, for TENSOR, its rank
 *            (number of dims, 0..14) in the high nibble. A TENSOR_LIST tag is
 *            followed by the uvarint tensor count and a rank byte for each of
 *            the first WPYTORCH_INPUT_LIST_MAX tensors (0 if the tensor's
 *            sizes can't be read, e.g. a None in Tensor?[]).
 *   dims     uvarint sizes of each TENSOR and each recorded tensor of a
 *            TENSOR_LIST, rank values per tensor.
 *   strides  uvarint strides, laid out like dims.
 *   types    dtype byte (c10::ScalarType) of each TENSOR; tensors of a
 *            TENSOR_LIST have none.
 *   vals     INT as zigzag varint, DOUBLE as 8 raw bytes, BOOL as one byte,
 *            *_LIST as uvarint element count followed by the elements
 *            encoded the same way.
 *
 * uvarint is unsigned LEB128: 7 bits per byte, low bits first, top bit set on
 * all but the last byte. Zigzag varint is the uvarint of (v << 1) ^ (v >> 63),
 * mapping small negative numbers to small unsigned ones (0, -1, 1, -2 -> 0, 1,
 * 2, 3).
 */
enum wpytorch_payload {
	WPYTORCH_PAYLOAD_TAGS,
	WPYTORCH_PAYLOAD_DIMS,
	WPYTORCH_PAYLOAD_STRIDES,
	WPYTORCH_PAYLOAD_TYPES,
	WPYTORCH_PAYLOAD_VALS,
	WPYTORCH_PAYLOAD_SPLITS,	/* COMMS split sizes, see struct wpytorch_comms */
	NR_WPYTORCH_PAYLOADS,
};

/*
 * Extension of an ENTRY_EXT op entry in the data file, laid out after the
 * entry as:
 *
 *   struct wpytorch_entry_ext
 *   fixed-size data of each set part that has any, in part bit order, each
 *   a multiple of 8 bytes (only COMMS has any, struct wpytorch_comms)
 *   variable-size payloads, back to back in enum wpytorch_payload order
 *   zero padding to 8 bytes
 *
 * The payload of a part that wasn't captured is empty, as is one with nothing
 * to record (e.g. dims of an op without tensor inputs); parts tells them apart.
 */
struct wpytorch_entry_ext {
	u16 parts;			/* captured parts, enum wpytorch_part bits */
	u16 lens[NR_WPYTORCH_PAYLOADS];	/* payload sizes, in enum wpytorch_payload order */
	u16 reserved;			/* zero */
};

/*
 * Extension of an ENTRY_EXT record as the injectee writes it, after the op
 * name: struct wpytorch_wire_ext, the parts' fixed-size data as in struct
 * wpytorch_entry_ext, the input stream, the SPLITS payload, zero padding to 8
 * bytes. The input stream has what goes into the input payloads written in
 * one pass over the inputs, each input's parts together: the input count,
 * then per input its tag byte and, for a TENSOR, its dims, strides and types
 * bytes; for a TENSOR_LIST, the tensor count and, per recorded tensor, its
 * rank byte, dims and strides; for a scalar or scalar list, its vals bytes.
 * Merge splits it into the payloads of struct wpytorch_entry_ext.
 */
struct wpytorch_wire_ext {
	u16 parts;			/* captured parts, enum wpytorch_part bits */
	u16 inputs_len;			/* input stream bytes */
	u16 splits_len;			/* SPLITS payload bytes */
	u16 reserved;			/* zero */
};

/*
 * Collective metadata of a record_param_comms op, as PyTorch records it for
 * its profiler: the COMMS part's fixed-size data. String offsets are into the
 * string table, 0 for an empty string.
 *
 * all_to_all ops also have per-peer split sizes (element counts), in the
 * SPLITS payload: the uvarint input split count followed by the first up to
 * WPYTORCH_COMMS_LIST_MAX input split sizes as uvarints, then the same for the
 * output splits. The payload is empty if there are neither.
 */
struct wpytorch_comms {
	u32 coll_name_off;	/* collective name, e.g. "allreduce", "all_to_allv" */
	u32 pg_name_off;	/* process group name, e.g. "0" */
	u32 pg_desc_off;	/* process group description, e.g. "default_pg" */
	s32 rank;		/* rank in the process group; the peer's for send and recv */
	s32 group_size;		/* ranks in the process group */
	s32 global_rank_start;	/* global rank of the group's first rank */
	s32 global_rank_stride;	/* global rank distance of consecutive group ranks, if > 0 */
	u8  dtype;		/* c10::ScalarType */
	u8  flags;		/* enum wpytorch_comms_flag bits */
	u16 reserved;		/* zero */
	s64 in_nelems;		/* input elements */
	s64 out_nelems;		/* output elements */
	s64 seq;		/* sequence number of the collective (or p2p op) in the group, -1 if none */
};

_Static_assert(sizeof(struct wpytorch_comms) % 8 == 0, "fixed-size data must be a multiple of 8 bytes");

enum wpytorch_comms_flag {
	WPYTORCH_COMMS_ASYNC = 0x1,	/* asynchronous op */
	WPYTORCH_COMMS_P2P = 0x2,	/* point-to-point op, seq counts p2p ops */
};

/* split sizes recorded per list */
#define WPYTORCH_COMMS_LIST_MAX 1024
/* SPLITS payload bytes at most: two counts and lists of uvarints of up to 10 bytes */
#define WPYTORCH_COMMS_SPLITS_MAX_SZ (2 * (10 + WPYTORCH_COMMS_LIST_MAX * 10))

/* low nibble of a tag byte, see enum wpytorch_payload; *_LIST kinds are their element kind + 3 */
enum wpytorch_input_kind {
	WPYTORCH_IN_OTHER = 0,		/* nothing recorded: None, string, undefined or unreadable tensor, ... */
	WPYTORCH_IN_TENSOR = 1,
	WPYTORCH_IN_TENSOR_LIST = 2,
	WPYTORCH_IN_INT = 3,
	WPYTORCH_IN_DOUBLE = 4,
	WPYTORCH_IN_BOOL = 5,
	WPYTORCH_IN_INT_LIST = 6,	/* also empty lists, whatever their element type */
	WPYTORCH_IN_DOUBLE_LIST = 7,
	WPYTORCH_IN_BOOL_LIST = 8,
	WPYTORCH_IN_SCALAR = 9,		/* complex, unsigned or symbolic scalar, value not recorded */
};

/*
 * Like in Kineto (which uses 30), scalar lists are recorded if they have up to
 * this many elements and not at all otherwise; of tensor lists, which Kineto
 * records in full, only the first this many tensors are.
 */
#define WPYTORCH_INPUT_LIST_MAX 32
/* payload bytes of one op's inputs; an op whose inputs don't fit gets none */
#define WPYTORCH_INPUTS_MAX_SZ 4096

struct wpytorch_data_hdr {
	char magic[6]; /* "WPYTO\0" */
	u16 hdr_sz;
	u64 flags;
	u64 sess_start_ns;
	u64 sess_end_ns;
	u64 strs_sz;		/* string pool immediately follows this header */
} __attribute__((aligned(8)));

/*
 * RecordFunction (pytorch) event: an op entry/exit. Pytorch is the high-volume
 * stream, so the record is kept compact -- just a tid and the op name.
 *
 * Records are variable-sized (see wpytorch_event_sz()): ENTRY_SEQ and
 * ENTRY_EXT records carry the autograd fields after name_len (seq_nr is 0
 * in ENTRY_EXT of an op without one), all others end right after name_len.
 * The op name follows, NUL-terminated and zero-padded to 8 bytes, and in
 * ENTRY_EXT then its extension (see struct wpytorch_wire_ext), padded to 8
 * bytes. seq_nr and rf_tid must only be accessed if wpytorch_has_seq().
 *
 * WPYTORCH_ENTRY_SEQ is the ENTRY of an op that has an autograd sequence number.
 * A forward op gets the recording thread's current sequence number; the backward
 * op of the autograd node it creates gets the same number plus the id of the
 * forward op's thread, which together pair the two up.
 *
 * Sequence number 0 is not recorded: threads that never create autograd nodes
 * stay at it, so it is mostly noise, at the cost of each thread's first node.
 *
 * Thread ids are RecordFunction's own: a process-wide counter starting at 1,
 * assigned on a thread's first use and never reused. Merge maps them to tasks.
 * Both are assumed to fit: 48 bits of sequence numbers outlast any process, and
 * thread ids stay far below 2^15.
 */
struct wpytorch_event {
	u64 ts;
	u32 tid;
	u8  what:8;		/* enum wpytorch_what */
	u32 name_len:24;	/* op name length, without the NUL */

	/* WPYTORCH_ENTRY_SEQ and WPYTORCH_ENTRY_EXT only, packed into one u64 */
	u64 seq_nr:48;		/* autograd sequence number */
	s16 rf_tid;		/* forward op: recording thread's RecordFunction thread id;
				 * backward op: negated thread id of its forward op */
};

_Static_assert(sizeof(struct wpytorch_event) == 24, "seq_nr and rf_tid must pack into one u64");

#define WPYTORCH_EVENT_SEQ_SZ	sizeof(struct wpytorch_event)
#define WPYTORCH_EVENT_SZ	(WPYTORCH_EVENT_SEQ_SZ - sizeof(u64))

/* op name bytes at most, NUL included; longer names are cut short to end with "..." */
#define WPYTORCH_NAME_MAX_SZ	8192

/* ENTRY_EXT extension in the data file, padded */
#define WPYTORCH_MAX_EXT_SZ	(sizeof(struct wpytorch_entry_ext) + sizeof(struct wpytorch_comms) +			\
				 WPYTORCH_INPUTS_MAX_SZ + WPYTORCH_COMMS_SPLITS_MAX_SZ + 8)

static inline bool wpytorch_has_ext(const struct wpytorch_event *e)
{
	return e->what == WPYTORCH_ENTRY_EXT;
}

static inline bool wpytorch_has_seq(const struct wpytorch_event *e)
{
	return e->what == WPYTORCH_ENTRY_SEQ || (e->what == WPYTORCH_ENTRY_EXT && e->seq_nr != 0);
}

static inline size_t wpytorch_event_hdr_sz(const struct wpytorch_event *e)
{
	return e->what == WPYTORCH_ENTRY_SEQ || e->what == WPYTORCH_ENTRY_EXT ? WPYTORCH_EVENT_SEQ_SZ : WPYTORCH_EVENT_SZ;
}

/* name with its NUL and padding */
static inline size_t wpytorch_name_sz(u32 name_len)
{
	return (name_len + 1 + 7) & ~7UL;
}

static inline const char *wpytorch_event_name(const struct wpytorch_event *e)
{
	return (const void *)e + wpytorch_event_hdr_sz(e);
}

static inline const struct wpytorch_wire_ext *wpytorch_wire_ext(const struct wpytorch_event *e)
{
	return (const void *)e + WPYTORCH_EVENT_SEQ_SZ + wpytorch_name_sz(e->name_len);
}

/* fixed-size data of parts */
static inline size_t wpytorch_ext_fixed_sz(enum wpytorch_part parts)
{
	return (parts & WPYTORCH_PART_COMMS) ? sizeof(struct wpytorch_comms) : 0;
}

/* COMMS is the only part with fixed-size data, so it comes right after the header */
static inline const struct wpytorch_comms *wpytorch_ext_comms(const struct wpytorch_entry_ext *ext)
{
	return (ext->parts & WPYTORCH_PART_COMMS) ? (const void *)(ext + 1) : NULL;
}

/* the first payload */
static inline const u8 *wpytorch_ext_payloads(const struct wpytorch_entry_ext *ext)
{
	return (const void *)(ext + 1) + wpytorch_ext_fixed_sz(ext->parts);
}

/* header, fixed-size data and payloads */
static inline size_t wpytorch_entry_ext_sz(const struct wpytorch_entry_ext *in)
{
	size_t sz = sizeof(*in) + wpytorch_ext_fixed_sz(in->parts);

	for (int i = 0; i < NR_WPYTORCH_PAYLOADS; i++)
		sz += in->lens[i];
	return sz;
}

/* extension with its padding */
static inline size_t wpytorch_entry_ext_padded_sz(const struct wpytorch_entry_ext *ext)
{
	return (wpytorch_entry_ext_sz(ext) + 7) & ~7UL;
}

/* with its padding */
static inline size_t wpytorch_wire_ext_sz(const struct wpytorch_wire_ext *x)
{
	return (sizeof(*x) + wpytorch_ext_fixed_sz(x->parts) + x->inputs_len + x->splits_len + 7) & ~7UL;
}

static inline size_t wpytorch_event_sz(const struct wpytorch_event *e)
{
	size_t sz = wpytorch_event_hdr_sz(e) + wpytorch_name_sz(e->name_len);
	if (wpytorch_has_ext(e))
		sz += wpytorch_wire_ext_sz(wpytorch_wire_ext(e));
	return sz;
}

static inline const char *wpytorch_str(struct wpytorch_data_hdr *hdr, u32 off)
{
	return (void *)hdr + hdr->hdr_sz + off;
}

/* WPYTORCH_EVENT ITERATOR */
struct wpytorch_event_record {
	struct wpytorch_event *e;
	int idx;
};

struct wpytorch_event_iter {
	void *next;
	void *last;
	int next_idx;
	struct wpytorch_event_record rec;
};

static inline struct wpytorch_event_iter wpytorch_event_iter_new(void *data, size_t sz)
{
	return (struct wpytorch_event_iter) {
		.next = data,
		.last = data + sz,
	};
}

static inline struct wpytorch_event_record *wpytorch_event_iter_next(struct wpytorch_event_iter *it)
{
	if (it->next >= it->last)
		return NULL;

	it->rec.e = it->next;
	it->rec.idx = it->next_idx;

	it->next += wpytorch_event_sz(it->next);
	it->next_idx += 1;

	return &it->rec;
}

#define wpytorch_for_each_event(rec, data, sz) for (					\
	struct wpytorch_event_iter it = wpytorch_event_iter_new(data, sz);		\
	(rec = wpytorch_event_iter_next(&it));						\
)

#endif /* __PYTORCH_DATA_H_ */
