/* SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause) */
/* Copyright (c) 2025 Meta Platforms, Inc. */
#ifndef __PROTOBUF_H_
#define __PROTOBUF_H_

#include <stdio.h>

#include "utils.h"
#include "wprof.h"
#include "wpb.h"

typedef u32 pb_iid;

/* from include/linux/interrupt.h */
enum irq_vec {
	HI_SOFTIRQ=0,
	TIMER_SOFTIRQ,
	NET_TX_SOFTIRQ,
	NET_RX_SOFTIRQ,
	BLOCK_SOFTIRQ,
	IRQ_POLL_SOFTIRQ,
	TASKLET_SOFTIRQ,
	SCHED_SOFTIRQ,
	HRTIMER_SOFTIRQ,
	RCU_SOFTIRQ,

	NR_SOFTIRQS
};

const char *softirq_str(int vec_nr);
const char *ipi_kind_str(enum wprof_ipi_kind kind);

enum waking_reason {
	WREASON_UNKNOWN,
	WREASON_WOKEN,
	WREASON_WOKEN_NEW,
	WREASON_PREEMPTED,
	WREASON_INVALID,

	NR_WREASON,
};

enum waking_reason wreason_enum(enum waking_flags flags);
const char *wreason_str(enum waking_flags flags);

/* named WTF_* bit combinations, indexing wirqctx_str_map[] and IID_ANNV_IRQ_CTX */
enum wprof_irq_ctx {
	WIRQCTX_NORMAL			= 0,
	WIRQCTX_HARDIRQ			= 0x1,
	WIRQCTX_SOFTIRQ			= 0x2,
	WIRQCTX_HARDIRQ_SOFTIRQ		= 0x1 | 0x2,
	WIRQCTX_NMI			= 0x4,
	WIRQCTX_NMI_HARDIRQ		= 0x4 | 0x1,
	WIRQCTX_NMI_SOFTIRQ		= 0x4 | 0x2,
	WIRQCTX_NMI_HARDIRQ_SOFTIRQ	= 0x4 | 0x2 | 0x1,

	NR_WIRQCTX,
};

enum wprof_irq_ctx wirqctx_enum(__u8 flags);
const char *wirqctx_str(__u8 flags);

/* numeric values match CUPTI_ACTIVITY_MEMCPY_KIND_xxx definitions */
enum cuda_memcpy_kind {
	CUDA_MEMCPY_UNKN = 0,

	CUDA_MEMCPY_HTOD = 1,
	CUDA_MEMCPY_DTOH = 2,
	CUDA_MEMCPY_HTOA = 3,
	CUDA_MEMCPY_ATOH = 4,
	CUDA_MEMCPY_ATOA = 5,
	CUDA_MEMCPY_ATOD = 6,
	CUDA_MEMCPY_DTOA = 7,
	CUDA_MEMCPY_DTOD = 8,
	CUDA_MEMCPY_HTOH = 9,
	CUDA_MEMCPY_PTOP = 10,

	NR_CUDA_MEMCPY_KIND,
};

enum cuda_memory_kind {
	CUDA_MEM_UNKN = 0,

	CUDA_MEM_PAGEABLE = 1,		/* CUPTI_ACTIVITY_MEMORY_KIND_PAGEABLE */
	CUDA_MEM_PINNED = 2,		/* CUPTI_ACTIVITY_MEMORY_KIND_PINNED */
	CUDA_MEM_DEVICE = 3,		/* CUPTI_ACTIVITY_MEMORY_KIND_DEVICE */
	CUDA_MEM_ARRAY = 4,		/* CUPTI_ACTIVITY_MEMORY_KIND_ARRAY */
	CUDA_MEM_MANAGED = 5,		/* CUPTI_ACTIVITY_MEMORY_KIND_MANAGED */
	CUDA_MEM_DEVICE_STATIC = 6,	/* CUPTI_ACTIVITY_MEMORY_KIND_DEVICE_STATIC */
	CUDA_MEM_MANAGED_STATIC = 7,	/* CUPTI_ACTIVITY_MEMORY_KIND_MANAGED_STATIC */

	NR_CUDA_MEMORY_KIND,
};

enum cuda_sync_type {
	CUDA_SYNC_UNKN = 0,

	CUDA_SYNC_EVENT_SYNC = 1,	/* CUPTI_ACTIVITY_SYNCHRONIZATION_TYPE_EVENT_SYNCHRONIZE */
	CUDA_SYNC_STREAM_WAIT_EVENT = 2,/* CUPTI_ACTIVITY_SYNCHRONIZATION_TYPE_STREAM_WAIT_EVENT */
	CUDA_SYNC_STREAM_SYNC = 3,	/* CUPTI_ACTIVITY_SYNCHRONIZATION_TYPE_STREAM_SYNCHRONIZE */
	CUDA_SYNC_CONTEXT_SYNC = 4,	/* CUPTI_ACTIVITY_SYNCHRONIZATION_TYPE_CONTEXT_SYNCHRONIZE */

	NR_CUDA_SYNC_TYPE,
};

/*
 * Dense re-numbering of CUpti_ActivityOverheadKind, whose raw values are
 * sparse (1, then 1<<16, 2<<16, ...). cuda_overhead_kind_compact() maps the
 * raw wire value onto this compact enum.
 */
enum cuda_overhead_kind {
	CUDA_OVERHEAD_UNKN = 0,

	CUDA_OVERHEAD_DRIVER_COMPILER = 1,
	CUDA_OVERHEAD_BUFFER_FLUSH = 2,
	CUDA_OVERHEAD_INSTRUMENTATION = 3,
	CUDA_OVERHEAD_RESOURCE = 4,
	CUDA_OVERHEAD_MODULE_LOADING = 5,
	CUDA_OVERHEAD_LAZY_FUNCTION_LOADING = 6,
	CUDA_OVERHEAD_COMMAND_BUFFER_FULL = 7,
	CUDA_OVERHEAD_ACTIVITY_BUFFER_REQUEST = 8,
	CUDA_OVERHEAD_UVM_ACTIVITY_INIT = 9,

	NR_CUDA_OVERHEAD_KIND,
};

const char *cuda_memcpy_kind_str(enum cuda_memcpy_kind);
const char *cuda_sync_type_str(int type);
const char *cuda_memory_kind_str(int kind);
const char *cuda_overhead_kind_str(int kind);
int cuda_overhead_kind_compact(u32 raw_overhead_kind);

/*
 * Perfetto interns strings per InternedData table, each table with its own
 * iid space, so the fixed strings of each table are numbered from 1.
 */
enum pb_str_table {
	PB_STR_CAT,		/* event_categories */
	PB_STR_NAME,		/* event_names */
	PB_STR_ANNK,		/* debug_annotation_names */
	PB_STR_ANNV,		/* debug_annotation_string_values */
	NR_PB_STR_TABLES,
};

enum { IID_NONE = 0 };

enum pb_cat_iid {
	CAT_START_IID = 1, __CAT_RESET_IID = CAT_START_IID - 1,
		IID_CAT_ONCPU,					/* ONCPU */
		IID_CAT_OFFCPU,					/* OFFCPU */
		IID_CAT_HARDIRQ,				/* HARDIRQ */
		IID_CAT_SOFTIRQ,				/* SOFTIRQ */
		IID_CAT_WQ,					/* WQ */
		IID_CAT_TIMER,					/* TIMER */
		IID_CAT_EXEC,					/* EXEC */
		IID_CAT_EXIT,					/* EXIT */
		IID_CAT_FREE,					/* FREE */
		IID_CAT_WAKEUP,					/* WAKEUP */
		IID_CAT_WAKER_NEW,				/* WAKER_NEW */
		IID_CAT_WAKEE_NEW,				/* WAKEE_NEW */
		IID_CAT_WAKER,					/* WAKER */
		IID_CAT_WAKEE,					/* WAKEE */
		IID_CAT_PREEMPTOR,				/* PREEMPTOR */
		IID_CAT_PREEMPTEE,				/* PREEMPTEE */
		IID_CAT_WAKER_UNKN,				/* WAKER_UNKNOWN */
		IID_CAT_WAKEE_UNKN,				/* WAKEE_UNKNOWN */
		IID_CAT_FORKING,				/* FORKING */
		IID_CAT_FORKED,					/* FORKED */
		IID_CAT_RENAME,					/* RENAME */
		IID_CAT_IPI,					/* IPI */
		IID_CAT_IPI_SEND,				/* IPI_SEND */
		IID_CAT_REQUEST,				/* REQUEST */
		IID_CAT_REQUEST_THREAD,				/* REQUEST_THREAD */
		IID_CAT_REQUEST_BEGIN,				/* REQUEST_BEGIN */
		IID_CAT_REQUEST_SET,				/* REQUEST_SET */
		IID_CAT_REQUEST_UNSET,				/* REQUEST_UNSET */
		IID_CAT_REQUEST_REPLY,				/* REQUEST_REPLY */
		IID_CAT_REQUEST_END,				/* REQUEST_END */
		IID_CAT_REQUEST_CLEAR,				/* REQUEST_CLEAR */
		IID_CAT_REQ_TASK_ENQUEUE,			/* REQ_TASK_ENQUEUE */
		IID_CAT_REQ_TASK_DEQUEUE,			/* REQ_TASK_DEQUEUE */
		IID_CAT_REQ_TASK_COMPLETE,			/* REQ_TASK_COMPLETE */
		IID_CAT_REQ_RPC_REQUEST,			/* REQ_RPC_REQUEST */
		IID_CAT_REQ_RPC_RESPONSE,			/* REQ_RPC_RESPONSE */
		IID_CAT_CUDA_KERNEL, 				/* CUDA_KERNEL */
		IID_CAT_CUDA_MEMCPY, 				/* CUDA_MEMCPY */
		IID_CAT_CUDA_API, 				/* CUDA_API */
		IID_CAT_CUDA_MEMSET, 				/* CUDA_MEMSET */
		IID_CAT_CUDA_SYNC,				/* CUDA_SYNC */
		IID_CAT_CUDA_OVERHEAD,				/* CUDA_OVERHEAD */
		IID_CAT_CUDA_DEVICE,				/* CUDA_DEVICE */
		IID_CAT_SCX_DSQ,				/* SCX_DSQ */
		IID_CAT_PYTRACE,				/* PYTRACE */
		IID_CAT_PYTORCH,				/* PYTORCH */
		IID_CAT_UTRACE,					/* UTRACE */
		IID_CAT_TIMER_CALLSTACK,			/* TIMER_CALLSTACK */
		IID_CAT_PMU_EVENT,				/* PMU */
	CAT_END_IID,
};

enum pb_name_iid {
	NAME_START_IID = 1, __NAME_RESET_IID = NAME_START_IID - 1,
		IID_NAME_TIMER,					/* TIMER */
		IID_NAME_EXEC,					/* EXEC */
		IID_NAME_EXIT,					/* EXIT */
		IID_NAME_FREE,					/* FREE */
		IID_NAME_WAKEUP,				/* WAKEUP */
		IID_NAME_WAKER_NEW,				/* WAKER_NEW */
		IID_NAME_WAKEE_NEW,				/* WAKEE_NEW */
		IID_NAME_WAKER,					/* WAKER */
		IID_NAME_WAKEE,					/* WAKEE */
		IID_NAME_PREEMPTOR,				/* PREEMPTOR */
		IID_NAME_PREEMPTEE,				/* PREEMPTEE */
		IID_NAME_WAKER_UNKN,				/* WAKER_UNKNOWN */
		IID_NAME_WAKEE_UNKN,				/* WAKEE_UNKNOWN */
		IID_NAME_FORKING,				/* FORKING */
		IID_NAME_FORKED,				/* FORKED */
		IID_NAME_RENAME,				/* RENAME */
		IID_NAME_SOFTIRQ,				/* SOFTIRQ:... */
		IID_NAME_SOFTIRQ_LAST = IID_NAME_SOFTIRQ + NR_SOFTIRQS - 1,
		IID_NAME_IPI,					/* IPI:... */
		IID_NAME_IPI_LAST = IID_NAME_IPI + NR_IPIS - 1,
		IID_NAME_IPI_SEND,				/* IPI_SEND:... */
		IID_NAME_IPI_SEND_LAST = IID_NAME_IPI_SEND + NR_IPIS - 1,
		IID_NAME_REQUEST_BEGIN,				/* REQUEST_BEGIN */
		IID_NAME_REQUEST_SET,				/* REQUEST_SET */
		IID_NAME_REQUEST_UNSET,				/* REQUEST_UNSET */
		IID_NAME_REQUEST_REPLY,				/* REQUEST_REPLY */
		IID_NAME_REQUEST_END,				/* REQUEST_END */
		IID_NAME_REQUEST_CLEAR,				/* REQUEST_CLEAR */
		IID_NAME_TASK_ENQUEUE,				/* TASK_ENQUEUE */
		IID_NAME_TASK_DEQUEUE,				/* TASK_DEQUEUE */
		IID_NAME_TASK_COMPLETE,				/* TASK_COMPLETE */
		IID_NAME_RPC_RESPONSE,				/* RPC_RESPONSE */
		IID_NAME_CUDA_MEMCPY,				/* cudaMemcpy:... */
		IID_NAME_CUDA_MEMCPY_LAST = IID_NAME_CUDA_MEMCPY + NR_CUDA_MEMCPY_KIND - 1,
		IID_NAME_CUDA_MEMSET,				/* memset:... */
		IID_NAME_CUDA_MEMSET_LAST = IID_NAME_CUDA_MEMSET + NR_CUDA_MEMORY_KIND - 1,
		IID_NAME_CUDA_SYNC,				/* sync:... */
		IID_NAME_CUDA_SYNC_LAST = IID_NAME_CUDA_SYNC + NR_CUDA_SYNC_TYPE - 1,
		IID_NAME_CUDA_OVERHEAD,				/* overhead:... */
		IID_NAME_CUDA_OVERHEAD_LAST = IID_NAME_CUDA_OVERHEAD + NR_CUDA_OVERHEAD_KIND - 1,
	NAME_END_IID,
};

enum pb_annk_iid {
	ANNK_START_IID = 1, __ANNK_RESET_IID = ANNK_START_IID - 1,
		IID_ANNK_CPU,					/* cpu */
		IID_ANNK_NUMA_NODE,				/* numa_node */
		IID_ANNK_SWITCH_TO,				/* switch_to */
		IID_ANNK_SWITCH_TO_TID,				/* switch_to_tid */
		IID_ANNK_SWITCH_TO_PID,				/* switch_to_pid */
		IID_ANNK_SWITCH_FROM,				/* switch_from */
		IID_ANNK_SWITCH_FROM_TID,			/* switch_from_tid */
		IID_ANNK_SWITCH_FROM_PID,			/* switch_from_pid */
		IID_ANNK_RENAMED_TO,				/* renamed_to */
		IID_ANNK_WAKER_CPU,				/* waker_cpu */
		IID_ANNK_WAKER_NUMA_NODE,			/* waker_numa_node */
		IID_ANNK_WAKING_DELAY_US,			/* waking_delay_us */
		IID_ANNK_COMPOUND_DELAY_US,			/* compound_delay_us */
		IID_ANNK_COMPOUND_CHAIN_LEN,			/* compound_chain_len */
		IID_ANNK_WAKER,					/* waker */
		IID_ANNK_WAKER_TID,				/* waker_tid */
		IID_ANNK_WAKER_PID,				/* waker_pid */
		IID_ANNK_WAKING_REASON,				/* waking_reason */
		IID_ANNK_OFFCPU_REASON,				/* offcpu_reason */
		IID_ANNK_OFFCPU_DUR_US,				/* offcpu_dur_us */
		IID_ANNK_WAKEE,					/* wakee */
		IID_ANNK_WAKEE_TID,				/* wakee_tid */
		IID_ANNK_WAKEE_PID,				/* wakee_pid */
		IID_ANNK_IRQ_CTX,				/* irq_ctx */
		IID_ANNK_FORKED_INTO,				/* forked_into */
		IID_ANNK_FORKED_INTO_TID,			/* forked_into_tid */
		IID_ANNK_FORKED_INTO_PID,			/* forked_into_pid */
		IID_ANNK_FORKED_FROM,				/* forked_from */
		IID_ANNK_FORKED_FROM_TID,			/* forked_from_tid */
		IID_ANNK_FORKED_FROM_PID,			/* forked_from_pid */
		IID_ANNK_FILENAME,				/* filename */
		IID_ANNK_TID_CHANGED_FROM,			/* tid_changed_from */
		IID_ANNK_OLD_NAME,				/* old_name */
		IID_ANNK_NEW_NAME,				/* new_name */
		IID_ANNK_ACTION,				/* action */
		IID_ANNK_IRQ,					/* irq */
		IID_ANNK_SENDER_CPU,				/* sender_cpu */
		IID_ANNK_TARGET_CPU,				/* target_cpu */
		IID_ANNK_IPI_DELAY_US,				/* ipi_delay_us */
		IID_ANNK_REQ_NAME,				/* req_name */
		IID_ANNK_REQ_ID,				/* req_id */
		IID_ANNK_REQ_LATENCY_US,			/* req_latency_us */
		IID_ANNK_SCX_LAYER_ID,				/* scx_layer_id */
		IID_ANNK_SCX_DSQ_ID,				/* scx_dsq_id */
		IID_ANNK_REQ_TASK_ID,				/* task_id */
		IID_ANNK_RPC_ID,				/* rpc_id */
		IID_ANNK_RPC_SERVICE,				/* service */
		IID_ANNK_RPC_METHOD,				/* method */
		IID_ANNK_RPC_SUCCESS,				/* success */
		IID_ANNK_REQ_TASK_WAIT_US,			/* task_wait_time_us */
		IID_ANNK_REQ_TASK_COMM,				/* task_comm */
		IID_ANNK_REQ_TASK_TID,				/* task_tid */
		IID_ANNK_CUDA_DEVICE_ID,			/* device_id */
		IID_ANNK_CUDA_SRC_DEVICE_ID,			/* src_device_id */
		IID_ANNK_CUDA_DST_DEVICE_ID,			/* dst_device_id */
		IID_ANNK_CUDA_STREAM_ID,			/* stream_id */
		IID_ANNK_CUDA_BLOCK_X,				/* block_x */
		IID_ANNK_CUDA_BLOCK_Y,				/* block_y */
		IID_ANNK_CUDA_BLOCK_Z,				/* block_z */
		IID_ANNK_CUDA_GRID_X,				/* grid_x */
		IID_ANNK_CUDA_GRID_Y,				/* grid_y */
		IID_ANNK_CUDA_GRID_Z,				/* grid_z */
		IID_ANNK_CUDA_KIND,				/* kind */
		IID_ANNK_CUDA_BYTE_CNT, 			/* byte_cnt */
		IID_ANNK_CUDA_SRC_KIND,				/* src_kind */
		IID_ANNK_CUDA_DST_KIND,				/* dst_kind */
		IID_ANNK_CUDA_CONTEXT_ID,			/* context_id */
		IID_ANNK_CUDA_EVENT_ID,				/* event_id */
		IID_ANNK_CUDA_MANGLED_NAME,			/* mangled_name */
		IID_ANNK_CUDA_GPU_DELAY_US,			/* gpu_delay_us */
		IID_ANNK_CUDA_REGS_PER_THREAD,			/* regs_per_thread */
		IID_ANNK_CUDA_STATIC_SMEM,			/* static_smem */
		IID_ANNK_CUDA_DYNAMIC_SMEM,			/* dynamic_smem */
		IID_ANNK_CUDA_LOCAL_MEM,			/* local_mem_per_thread */
		IID_ANNK_CUDA_SMEM_CARVEOUT,			/* smem_carveout */
		IID_ANNK_CUDA_GRAPH_ID,				/* graph_id */
		IID_ANNK_CUDA_GRAPH_NODE_ID,			/* graph_node_id */
		IID_ANNK_CUDA_CHANNEL_ID,			/* channel_id */
		IID_ANNK_CUDA_CHANNEL_TYPE,			/* channel_type */
		IID_ANNK_CUDA_CLUSTER_X,			/* cluster_x */
		IID_ANNK_CUDA_CLUSTER_Y,			/* cluster_y */
		IID_ANNK_CUDA_CLUSTER_Z,			/* cluster_z */
		IID_ANNK_CUDA_PRIORITY,				/* priority */
		IID_ANNK_PYTRACE_FILE,				/* file */
		IID_ANNK_PYTRACE_LINENO,			/* lineno */
		IID_ANNK_INPUTS,				/* inputs */
		IID_ANNK_INPUT_DIMS,				/* dims */
		IID_ANNK_INPUT_STRIDES,				/* strides */
		IID_ANNK_INPUT_TYPES,				/* types */
		IID_ANNK_INPUT_VALS,				/* vals */
		IID_ANNK_SAMPLE_PERIOD,				/* sample_period */
		IID_ANNK_COMMS,					/* comms */
		IID_ANNK_COMMS_COLLECTIVE,			/* collective */
		IID_ANNK_COMMS_PG_NAME,				/* pg_name */
		IID_ANNK_COMMS_PG_DESC,				/* pg_desc */
		IID_ANNK_COMMS_RANK,				/* rank */
		IID_ANNK_COMMS_GROUP_SIZE,			/* group_size */
		IID_ANNK_COMMS_GLOBAL_RANK_START,		/* global_rank_start */
		IID_ANNK_COMMS_GLOBAL_RANK_STRIDE,		/* global_rank_stride */
		IID_ANNK_COMMS_GROUP_RANKS,			/* group_ranks */
		IID_ANNK_COMMS_PEER_GLOBAL_RANK,		/* peer_global_rank */
		IID_ANNK_COMMS_DTYPE,				/* dtype */
		IID_ANNK_COMMS_IN_NELEMS,			/* in_nelems */
		IID_ANNK_COMMS_OUT_NELEMS,			/* out_nelems */
		IID_ANNK_COMMS_IN_SPLIT_SIZES,			/* in_split_sizes */
		IID_ANNK_COMMS_IN_SPLIT_CNT,			/* in_split_cnt */
		IID_ANNK_COMMS_OUT_SPLIT_SIZES,			/* out_split_sizes */
		IID_ANNK_COMMS_OUT_SPLIT_CNT,			/* out_split_cnt */
		IID_ANNK_COMMS_SEQ,				/* seq */
		IID_ANNK_COMMS_ID,				/* comms_id */
		IID_ANNK_COMMS_P2P,				/* p2p */
		IID_ANNK_COMMS_ASYNC,				/* async */
	ANNK_END_IID,
};

enum pb_annv_iid {
	ANNV_START_IID = 1, __ANNV_RESET_IID = ANNV_START_IID - 1,
		IID_ANNV_SOFTIRQ_ACTION,			/* sched, net-rx, rcu, ... */
		IID_ANNV_SOFTIRQ_ACTION_LAST = IID_ANNV_SOFTIRQ_ACTION + NR_SOFTIRQS - 1,
		IID_ANNV_WAKING_REASON,				/* preempted, waking, etc. */
		IID_ANNV_WAKING_REASON_LAST = IID_ANNV_WAKING_REASON + NR_WREASON - 1,
		IID_ANNV_IRQ_CTX,				/* hardirq, nmi+softirq, etc. */
		IID_ANNV_IRQ_CTX_LAST = IID_ANNV_IRQ_CTX + NR_WIRQCTX - 1,
		IID_ANNV_OFFCPU_STATE,				/* runnable, preempted, etc. */
		IID_ANNV_OFFCPU_STATE_LAST = IID_ANNV_OFFCPU_STATE + NR_WPROF_TASK_RUN_STATES - 1,
		IID_ANNV_CUDA_MEMCPY_KIND,			/* DtoH, HtoD, etc. */
		IID_ANNV_CUDA_MEMCPY_KIND_LAST = IID_ANNV_CUDA_MEMCPY_KIND + NR_CUDA_MEMCPY_KIND - 1,
		IID_ANNV_CUDA_MEMORY_KIND,			/* pageable, pinned, device, etc. */
		IID_ANNV_CUDA_MEMORY_KIND_LAST = IID_ANNV_CUDA_MEMORY_KIND + NR_CUDA_MEMORY_KIND - 1,
		IID_ANNV_CUDA_SYNC_TYPE,			/* event_sync, stream_sync, etc. */
		IID_ANNV_CUDA_SYNC_TYPE_LAST = IID_ANNV_CUDA_SYNC_TYPE + NR_CUDA_SYNC_TYPE - 1,
		IID_ANNV_CUDA_OVERHEAD_KIND,			/* driver_compiler, buffer_flush, etc. */
		IID_ANNV_CUDA_OVERHEAD_KIND_LAST = IID_ANNV_CUDA_OVERHEAD_KIND + NR_CUDA_OVERHEAD_KIND - 1,
	ANNV_END_IID,
};

const char *pb_static_str(enum pb_str_table table, int iid);

int wpb_stream_write(void *ctx, const uint8_t *buf, size_t count);

struct pb_str {
	int iid;
	const char *s;
};

#define iid_str(id, str) ((struct pb_str){.iid=(id),.s=(str)})

struct pb_id_set {
	u64 *ids;
	int cnt;
	int cap;
};

void ids_reset(struct pb_id_set *ids);
void ids_append_id(struct pb_id_set *ids, u64 id);

enum pb_ann_kind {
	PB_ANN_BOOL,
	PB_ANN_UINT,
	PB_ANN_INT,
	PB_ANN_DOUBLE,
	PB_ANN_PTR,
	PB_ANN_STR,
	PB_ANN_STR_IID,
	PB_ANN_DICT,		/* val_uint: number of following anns that are its entries */
};

struct pb_ann_val {
	enum pb_ann_kind kind;
	union {
		bool val_bool;
		uint64_t val_uint;
		int64_t val_int;
		double val_double;
		const void *val_ptr;
		const char *val_str;
		u64 val_str_iid;
	};
};

struct pb_ann {
	const char *name;
	u64 name_iid;
	struct pb_ann_val val;
};

#define MAX_ANN_CNT 64
struct pb_anns {
	int cnt;
	struct pb_ann anns[MAX_ANN_CNT];
};

void anns_reset(struct pb_anns *anns);
struct pb_ann_val *anns_add_val(struct pb_anns *anns, pb_iid key_iid, const char *key);
void anns_add_str(struct pb_anns *anns, pb_iid key_iid, const char *key, pb_iid value_iid, const char *value);
void anns_add_uint(struct pb_anns *anns, pb_iid key_iid, const char *key, uint64_t value);
void anns_add_bool(struct pb_anns *anns, pb_iid key_iid, const char *key, bool value);
void anns_add_int(struct pb_anns *anns, pb_iid key_iid, const char *key, int64_t value);
void anns_add_double(struct pb_anns *anns, pb_iid key_iid, const char *key, double value);
int anns_add_dict(struct pb_anns *anns, pb_iid key_iid, const char *key);
void anns_end_dict(struct pb_anns *anns, int dict);

struct pb_str_iids {
	int cnt, cap;
	int *iids;
	const char **strs;
};

struct pb_mapping {
	int iid;
	u64 start;
	u64 end;
	u64 start_offset;
};

struct pb_mapping_iids {
	int cnt, cap;
	struct pb_mapping *mappings;
};

struct pb_frame {
	int iid;
	int function_name_id;
	int mapping_id;
	u64 rel_pc;
};

struct pb_frame_iids {
	int cnt, cap;
	struct pb_frame *frames;
};

struct pb_callstack {
	int iid;
	int frame_cnt;
	int *frame_ids;
};

struct pb_callstack_iids {
	int cnt, cap;
	struct pb_callstack *callstacks;
};

void reset_str_iids(struct pb_str_iids *iids);
void append_str_iid(struct pb_str_iids *iids, int iid, const char *s);
void append_mapping_iid(struct pb_mapping_iids *iids, int iid, u64 start, u64 end, u64 offset);
void append_frame_iid(struct pb_frame_iids *iids, int iid, int mapping_iid, int fname_iid, u64 rel_pc);
void append_callstack_frame_iid(struct pb_callstack_iids *iids, int iid, int frame_iid);

struct wprof_data_hdr;
int init_pb_trace(struct wpb_writer *writer, struct wprof_data_hdr *hdr);

struct hashmap;

struct str_iid_domain {
	struct hashmap *str_iids;
	int next_str_iid;
	const char *domain_desc;
	/* newly interned strings, not yet emitted as interned data */
	struct pb_str_iids pending;
};

struct stack_trace_iids {
	struct pb_str_iids func_names;
	struct pb_frame_iids frames;
	struct pb_callstack_iids callstacks;
	struct pb_mapping_iids mappings;
};

pb_iid str_iid_for(struct str_iid_domain *d, const char *s, bool *new_iid, const char **out_str);

/* FtraceEvent buffering for per-CPU bundles */
#define MAX_FTRACE_EVENTS_PER_BUNDLE 1024

struct ftrace_event_buffer {
	struct wpb_ftrace_event *events;
	int cnt;
	int cap;
};

struct ftrace_cpu_bundle {
	struct ftrace_event_buffer buffer;
};

void ftrace_buffer_init(struct ftrace_event_buffer *buf);
void ftrace_buffer_reset(struct ftrace_event_buffer *buf);
void ftrace_buffer_free(struct ftrace_event_buffer *buf);
struct wpb_ftrace_event *ftrace_buffer_add(struct ftrace_event_buffer *buf);

#endif /* __PROTOBUF_H_ */
