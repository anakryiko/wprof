/* SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause) */
/* Copyright (c) 2026 Meta Platforms, Inc. */
#ifndef __WEVENT_H_
#define __WEVENT_H_

#include "wprof_types.h"
#include "wprof.h"

/*
 * Persisted event structures (wevent_*).
 *
 * These are compact versions of wprof_* structures optimized for storage:
 * - Strings replaced with offsets into a shared string pool
 * - Task info replaced with task_id; references into thread table
 * - PMU counter values replaced with ctrs_id references into values table
 */

/* Task (thread) info entry */
struct wevent_task {
	u32 tid;
	u32 pid;
	u32 ppid;
	u32 flags;
	u32 comm_stroff;	/* offset into string pool */
	u32 pcomm_stroff;	/* offset into string pool */
	u32 cmdline_stroff;	/* offset into string pool; reserved, always 0 for now */
};

/*
 * PMU event/counter definition. Covers --pmu counters (real and derived) and
 * -S pmu= sampled events uniformly. The role is positional: defs are stored as
 * [reals][derived][sampled], delimited by pmu_def_real_cnt / pmu_def_deriv_cnt
 * in the header (sampled count = total - real - deriv). Sampled events carry no
 * extra fields here -- their rate lives in the persisted -S pmu= spec string and
 * is needed only for display; per-sample data lives on the wevent_pmu_event.
 */
struct wevent_pmu_def {
	u32 perf_type;
	u32 name_stroff;	/* offset into string pool */
	u64 config;
	u64 config1;
	u64 config2;
};

/* Flags stored in wevent.flags */
enum wevent_flag {
	WEF_PYTORCH_LINKED = 0x1,	/* PYTORCH_ENTRY: one end of a forward/backward op link */
};

/* Full persisted event - header followed by type-specific data */
struct wevent {
	u16 sz;				/* includes header size */
	u16 flags;			/* enum wevent_flag bitmask */
	enum event_kind kind;
	u32 task_id;
	u16 cpu;
	u16 numa_node;
	u64 ts;

	union {
		struct wevent_switch {
			u32 next_task_id;
			u32 pmu_vals_id;
			u32 offcpu_stack_id;
			u32 prev_task_state;
			u32 last_next_task_state;
			int prev_prio;
			int next_prio;
			int next_task_scx_layer_id; /* sched-ext specific; -1 if no layer */
			u32 next_task_scx_dsq_id; /* sched-ext specific */
			u32 pystack_id;
		} swtch;

		struct wevent_timer {
			u32 timer_stack_id;
			u32 pystack_id;
		} timer;

		struct wevent_pmu_event {
			u64 sample_period;	/* counts this sample represents */
			u32 pmu_idx;		/* which sampled event fired (0-based -S pmu= index) */
			u32 pmu_stack_id;
			u32 pystack_id;
			u32 pmu_vals_id;
		} pmu_event;

		struct wevent_waking {
			u32 wakee_task_id;
			u32 waker_stack_id;
			u8 prio;		/* 0xff is SCHED_DEADLINE's -1 */
			u8 flags;		/* enum wprof_irqctx_flag bitmask */
			u16 reserved;
			int target_cpu;
		} waking;

		struct wevent_wakeup_new {
			u32 wakee_task_id;
			u32 waker_stack_id;
			u8 prio;		/* 0xff is SCHED_DEADLINE's -1 */
			u8 flags;		/* enum wprof_irqctx_flag bitmask */
			u16 reserved;
			int target_cpu;
		} wakeup_new;

		struct wevent_hardirq {
			u64 hardirq_ts;
			int irq;
			u32 name_stroff;
			u32 pmu_vals_id;
		} hardirq;

		struct wevent_softirq {
			u64 softirq_ts;
			int vec_nr;
			u32 pmu_vals_id;
		} softirq;

		struct wevent_wq_info {
			u64 wq_ts;
			u32 desc_stroff;
			u32 pmu_vals_id;
		} wq;

		struct wevent_fork {
			u32 child_task_id;
		} fork;

		struct wevent_exec {
			u32 old_tid;
			u32 filename_stroff;
		} exec;

		struct wevent_task_rename {
			u32 new_comm_stroff;
		} rename;

		struct wevent_task_exit {
		} task_exit;

		struct wevent_task_free {
		} task_free;

		struct wevent_ipi_send {
			u64 ipi_id;		/* 0 if unknown */
			enum wprof_ipi_kind kind;
			int target_cpu;		/* -1, if multicast IPI */
		} ipi_send;

		struct wevent_ipi_info {
			u64 ipi_ts;
			u64 send_ts;		/* 0, if unknown origination timestamp */
			u64 ipi_id;		/* 0, if unknown */
			enum wprof_ipi_kind kind;
			int send_cpu;		/* -1, if multicast IPI or unknown */
			u32 pmu_vals_id;
		} ipi;

		struct wevent_req_ctx {
			u64 req_ts;
			u64 req_id;
			enum wprof_req_event_kind req_event; /* BEGIN, SET, UNSET, REPLY, END, CLEAR */
			u32 req_name_stroff;
			u32 req_stack_id;
			u32 pmu_vals_id;
		} req;

		struct wevent_req_rpc_ctx {
			enum wprof_req_event_kind rpc_event; /* RPC_REQUEST/RPC_RESPONSE */
			u8 success; /* response only */
			u64 req_id;
			u64 rpc_id;
			u32 service_stroff; /* request only */
			u32 method_stroff;  /* request only */
		} req_rpc;

		struct wevent_req_task_ctx {
			enum wprof_req_event_kind req_task_event; /* ENQUEUE/DEQUEUE/STATS */
			u32 pmu_vals_id;
			u64 req_id;
			u64 req_task_id;
			u64 enqueue_ts;
			u64 wait_time_ns;
			u64 run_time_ns;
		} req_task;

		struct wevent_scx_dsq {
			u64 scx_dsq_insert_ts;
			u64 scx_dsq_id;
			u32 scx_layer_id;
			enum scx_dsq_insert_type scx_dsq_insert_type;
		} scx_dsq;

		/* CUDA activity events (from CUPTI) */
		struct wevent_cuda_api { /* host-side CUDA API call */
			u64 end_ts;
			u32 task_id;
			u32 corr_id;
			u32 cbid;
			u32 ret_val;
			u32 cuda_stack_id; /* comes from EV_CUDA_CALL (BPF-side) */
			u8 kind;
		} cuda_api;

		struct wevent_cuda_kernel {
			u64 end_ts;
			u32 name_stroff;
			u32 corr_id;
			u32 device_id;
			u32 ctx_id;
			u32 stream_id;
			u32 grid_x, grid_y, grid_z;
			u32 block_x, block_y, block_z;
			/*
			 * Optional tail (see wevent_cuda_kernel_has_attrs()), absent
			 * in older data dumps.
			 */
			u32 static_smem;
			u32 dynamic_smem;
			u32 local_mem_per_thread;
			u32 smem_executed;	/* per-SM shared memory carveout the kernel ran with */
			u16 regs_per_thread;
			/* zeroed if CUPTI predates CUpti_ActivityKernel9 */
			u8 shmem_limit_config;	/* enum wcuda_shmem_limit */
			u8 channel_type;	/* enum wcuda_channel_type */
			u32 channel_id;
			u32 graph_id;
			u64 graph_node_id;
			u32 cluster_x, cluster_y, cluster_z;
			/* op args of the record_param_comms the kernel was launched from, if any */
			u32 comms_stroff;
		} cuda_kernel;

		struct wevent_cuda_memcpy {
			u64 end_ts;
			u64 byte_cnt;
			u32 corr_id;
			u32 device_id;
			u32 src_device_id; /* for peer-to-peer (MEMCPY2) copies; else == device_id */
			u32 dst_device_id; /* for peer-to-peer (MEMCPY2) copies; else == device_id */
			u32 ctx_id;
			u32 stream_id;
			u8 copy_kind;
			u8 src_kind;
			u8 dst_kind;
		} cuda_memcpy;

		struct wevent_cuda_memset {
			u64 end_ts;
			u64 byte_cnt;
			u32 corr_id;
			u32 device_id;
			u32 ctx_id;
			u32 stream_id;
			u32 value;
			u8 mem_kind;
		} cuda_memset;

		struct wevent_cuda_sync {
			u64 end_ts;
			u32 corr_id;
			u32 stream_id;
			u32 ctx_id;
			u32 event_id;
			u8 sync_type;
		} cuda_sync;

		struct wevent_cuda_overhead {
			u64 end_ts;
			u32 overhead_kind;	/* raw CUpti_ActivityOverheadKind */
			u32 device_id;
			u32 ctx_id;
			u32 stream_id;
			u8 object_kind;		/* enum wcuda_object_kind */
		} cuda_overhead;

		/* Python function tracing events (from PyEval_SetProfile) */
		struct wevent_pytrace {
			u32 func_name_stroff;
			u32 file_name_stroff;
			u32 lineno;
		} pytrace;

		/* PyTorch RecordFunction events (from at::addGlobalCallback) */
		struct wevent_rf {
			u32 name_stroff;	/* op name, e.g. "aten::linear" — only set for PYTORCH_ENTRY */
			/*
			 * Optional tail, only on PYTORCH_ENTRY of ops with an autograd
			 * sequence number (see wevent_pytorch_has_seq()). A backward op
			 * links to the forward op that has the same seq_nr in task
			 * fwd_task_id; both ends of a link have WEF_PYTORCH_LINKED set.
			 */
			u32 fwd_task_id;	/* backward op: task of its forward op; 0 for forward ops */
			s64 seq_nr;		/* 0 if none */
			/*
			 * Optional tail after that, only on PYTORCH_ENTRY of ops with
			 * captured op args (see wevent_pytorch_has_args()), with seq_nr
			 * zeroed if the op has no sequence number. Op args are a string
			 * of key/value pairs, see WPYTORCH_ARGS_SEP.
			 */
			u32 args_stroff;
		} rf;

		/* User-defined tracing (utrace) */
		struct wevent_utrace {
			u32 utrace_id;
			u32 utrace_stack_id;
			/* trailing variable-size data:
			 *   s32 arg_refs[arg_cnt]  -- per-arg reference:
			 *                             string args -> stroff into string pool
			 *                             integer args -> bloboff into blob pool
			 *                             faulted read -> negative errno
			 */
		} utrace;
	};
};

#define WEVENT_SZ(kind) offsetofend(struct wevent, kind)

#define WEVENT_RF_SZ offsetofend(struct wevent, rf.name_stroff)
#define WEVENT_RF_SEQ_SZ offsetofend(struct wevent, rf.seq_nr)
#define WEVENT_RF_ARGS_SZ offsetofend(struct wevent, rf.args_stroff)

static inline bool wevent_pytorch_has_seq(const struct wevent *e)
{
	return e->sz >= WEVENT_RF_SEQ_SZ && e->rf.seq_nr != 0;
}

static inline bool wevent_pytorch_has_args(const struct wevent *e)
{
	return e->sz >= WEVENT_RF_ARGS_SZ && e->rf.args_stroff != 0;
}

#define WEVENT_CUDA_KERNEL_BASE_SZ offsetofend(struct wevent, cuda_kernel.block_z)

static inline bool wevent_cuda_kernel_has_attrs(const struct wevent *e)
{
	return e->sz >= offsetofend(struct wevent, cuda_kernel.cluster_z);
}

static inline u32 wevent_cuda_kernel_comms(const struct wevent *e)
{
	return e->sz >= offsetofend(struct wevent, cuda_kernel.comms_stroff) ? e->cuda_kernel.comms_stroff : 0;
}

/* task->prio narrowed to u8 on the wire, where 0xff stands in for SCHED_DEADLINE's -1 */
static inline int wevent_prio(u8 prio)
{
	return prio == 0xff ? -1 : prio;
}

/*
 * Get the fixed size of a wevent (not including trailing stack traces).
 * Returns 0 for unknown event kinds.
 */
static inline size_t wevent_fixed_sz(const struct wevent *e)
{
	switch (e->kind) {
	case EV_SWITCH:		return WEVENT_SZ(swtch);
	case EV_TIMER:		return WEVENT_SZ(timer);
	case EV_PMU_EVENT:	return WEVENT_SZ(pmu_event);
	case EV_WAKING:		return WEVENT_SZ(waking);
	case EV_WAKEUP_NEW:	return WEVENT_SZ(wakeup_new);
	case EV_HARDIRQ_EXIT:	return WEVENT_SZ(hardirq);
	case EV_SOFTIRQ_EXIT:	return WEVENT_SZ(softirq);
	case EV_WQ_END:		return WEVENT_SZ(wq);
	case EV_FORK:		return WEVENT_SZ(fork);
	case EV_EXEC:		return WEVENT_SZ(exec);
	case EV_TASK_RENAME:	return WEVENT_SZ(rename);
	case EV_TASK_EXIT:	return WEVENT_SZ(task_exit);
	case EV_TASK_FREE:	return WEVENT_SZ(task_free);
	case EV_IPI_SEND:	return WEVENT_SZ(ipi_send);
	case EV_IPI_EXIT:	return WEVENT_SZ(ipi);
	case EV_REQ_EVENT:	return WEVENT_SZ(req);
	case EV_REQ_TASK_EVENT:	return WEVENT_SZ(req_task);
	case EV_SCX_DSQ_END:	return WEVENT_SZ(scx_dsq);
	case EV_CUDA_KERNEL:	return wevent_cuda_kernel_has_attrs(e) ? WEVENT_SZ(cuda_kernel)
									: WEVENT_CUDA_KERNEL_BASE_SZ;
	case EV_CUDA_MEMCPY:	return WEVENT_SZ(cuda_memcpy);
	case EV_CUDA_MEMSET:	return WEVENT_SZ(cuda_memset);
	case EV_CUDA_SYNC:	return WEVENT_SZ(cuda_sync);
	case EV_CUDA_API:	return WEVENT_SZ(cuda_api);
	case EV_CUDA_OVERHEAD:	return WEVENT_SZ(cuda_overhead);

	case EV_PYTRACE_ENTRY:	return WEVENT_SZ(pytrace);
	case EV_PYTRACE_EXIT:	return WEVENT_SZ(pytrace);

	case EV_PYTORCH_ENTRY:	return e->sz >= WEVENT_RF_ARGS_SZ ? WEVENT_RF_ARGS_SZ :
				       e->sz >= WEVENT_RF_SEQ_SZ ? WEVENT_RF_SEQ_SZ : WEVENT_RF_SZ;
	case EV_PYTORCH_EXIT:	return WEVENT_RF_SZ;

	case EV_UTRACE_INSTANT:
	case EV_UTRACE_ENTRY:
	case EV_UTRACE_EXIT:	return WEVENT_SZ(utrace);

	case EV_CUDA_CALL:	return 0; /* CUDA_CALL is "merged" into CUDA_API */
	default:		return 0;
	}
}

static inline const char *wevent_kind_name(enum event_kind kind)
{
	switch (kind) {
	case EV_SWITCH:		return "switch";
	case EV_TIMER:		return "timer";
	case EV_PMU_EVENT:	return "pmu_event";
	case EV_WAKING:		return "waking";
	case EV_WAKEUP_NEW:	return "wakeup_new";
	case EV_HARDIRQ_EXIT:	return "hardirq";
	case EV_SOFTIRQ_EXIT:	return "softirq";
	case EV_WQ_END:		return "wq";
	case EV_FORK:		return "fork";
	case EV_EXEC:		return "exec";
	case EV_TASK_RENAME:	return "task_rename";
	case EV_TASK_EXIT:	return "task_exit";
	case EV_TASK_FREE:	return "task_free";
	case EV_IPI_SEND:	return "ipi_send";
	case EV_IPI_EXIT:	return "ipi_exit";
	case EV_REQ_EVENT:	return "req_event";
	case EV_REQ_TASK_EVENT:	return "req_task_event";
	case EV_REQ_RPC_EVENT:	return "req_rpc_event";
	case EV_SCX_DSQ_END:	return "scx_dsq_end";
	case EV_CUDA_CALL:	return "cuda_call";
	case EV_CUDA_KERNEL:	return "cuda_kernel";
	case EV_CUDA_MEMCPY:	return "cuda_memcpy";
	case EV_CUDA_MEMSET:	return "cuda_memset";
	case EV_CUDA_SYNC:	return "cuda_sync";
	case EV_CUDA_API:	return "cuda_api";
	case EV_CUDA_OVERHEAD:	return "cuda_overhead";
	case EV_PYTRACE_ENTRY:	return "pytrace_entry";
	case EV_PYTRACE_EXIT:	return "pytrace_exit";
	case EV_PYTORCH_ENTRY:	return "pytorch_entry";
	case EV_PYTORCH_EXIT:	return "pytorch_exit";
	case EV_UTRACE_INSTANT:	return "utrace_instant";
	case EV_UTRACE_ENTRY:	return "utrace_entry";
	case EV_UTRACE_EXIT:	return "utrace_exit";
	default:		return "unknown";
	}
}

#endif /* __WEVENT_H_ */
