// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
/* Copyright (c) 2025 Meta Platforms, Inc. */
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <time.h>
#include <unistd.h>

#include "hashmap.h"
#include "utils.h"
#include "protobuf.h"
#include "wprof.h"
#include "env.h"
#include "data.h"
#include "wevent.h"
#include "stacktrace.h"
#include "cuda_data.h"
#include "pytorch_data.h"
#include "emit_pytorch.h"
#include "demangle.h"
#include "requests.h"
#include "utrace_cfg.h"
#include "utrace.h"

#include "json.h"

static __thread struct json_state js;

_Static_assert(IID_ANNV_OFFCPU_STATE_LAST - IID_ANNV_OFFCPU_STATE + 1 == NR_WPROF_TASK_RUN_STATES,
	       "task-state annotation IIDs must match enum wprof_task_run_state");

static enum wprof_task_run_state classify_task_state(u32 packed_state)
{
	u32 state = packed_state & ~WPROF_TASK_STATE_PREEMPTED;

	if (packed_state & WPROF_TASK_STATE_PREEMPTED)
		return WTRS_PREEMPTED;
	if ((state & WPROF_EXIT_TRACE) == WPROF_EXIT_TRACE)
		return WTRS_EXIT_TRACE;
	if (state & WPROF_EXIT_DEAD)
		return WTRS_EXIT_DEAD;
	if (state & WPROF_EXIT_ZOMBIE)
		return WTRS_EXIT_ZOMBIE;
	if (state & WPROF_TASK_RTLOCK_WAIT)
		return WTRS_RTLOCK_WAIT;
	if (state & WPROF_TASK_FROZEN)
		return WTRS_FROZEN;
	if ((state & WPROF_TASK_IDLE) == WPROF_TASK_IDLE)
		return WTRS_IDLE;
	if (state & WPROF_TASK_STOPPED)
		return WTRS_STOPPED;
	if (state & WPROF_TASK_TRACED)
		return WTRS_TRACED;
	if (state & WPROF_TASK_PARKED)
		return WTRS_PARKED;
	if (state & WPROF_TASK_DEAD)
		return WTRS_TASK_DEAD;
	if (state & WPROF_TASK_WAKING)
		return WTRS_WAKING;
	if (state & WPROF_TASK_NEW)
		return WTRS_NEW;
	if ((state & WPROF_TASK_KILLABLE) == WPROF_TASK_KILLABLE)
		return WTRS_KILLABLE_SLEEP;
	if (state & WPROF_TASK_INTERRUPTIBLE)
		return WTRS_INTERRUPTIBLE_SLEEP;
	if (state & WPROF_TASK_UNINTERRUPTIBLE)
		return WTRS_UNINTERRUPTIBLE_SLEEP;
	if (state & (WPROF_TASK_FREEZABLE | WPROF_TASK_FREEZABLE_UNSAFE))
		return WTRS_FREEZABLE;
	if (state == WPROF_TASK_RUNNING)
		return WTRS_RUNNABLE;
	return WTRS_UNKNOWN;
}

static pb_iid task_state_ann_iid(enum wprof_task_run_state state)
{
	return IID_ANNV_OFFCPU_STATE + state;
}

static const char *task_state_str(enum wprof_task_run_state state)
{
	return pb_static_str(PB_STR_ANNV, task_state_ann_iid(state));
}

/* Match the state normalization performed by Linux's sched_switch tracepoint. */
static u32 task_state_to_ftrace(u32 packed_state)
{
	u32 raw_state = packed_state & ~WPROF_TASK_STATE_PREEMPTED;
	u32 state;

	if (packed_state & WPROF_TASK_STATE_PREEMPTED)
		return WPROF_TASK_REPORT_MAX;

	state = raw_state & WPROF_TASK_REPORT;
	if ((raw_state & WPROF_TASK_IDLE) == WPROF_TASK_IDLE)
		state = WPROF_TASK_REPORT_IDLE;
	if (raw_state & (WPROF_TASK_RTLOCK_WAIT | WPROF_TASK_FROZEN))
		state = WPROF_TASK_UNINTERRUPTIBLE;

	return state ? 1U << (31 - __builtin_clz(state)) : WPROF_TASK_RUNNING;
}

enum track_child_order {
	CHILD_ORDER_INVALID,
	CHILD_ORDER_CHRONO,
	CHILD_ORDER_EXPLICIT,
};

enum track_merge_behavior {
	MERGE_DEFAULT,
	MERGE_BY_NAME,
	MERGE_NONE,
	MERGE_BY_KEY,
};

/*
 * Best-effort nesting state for -e py-combine. RecordFunction callbacks can
 * cross Python frame boundaries, while Perfetto requires slices on one track
 * to be LIFO. Defer and re-anchor PyTorch slices to a compatible PyTrace depth
 * where possible (see emit_pytorch_event_combined()).
 */
enum uscope_state {
	USCOPE_PENDING_ENTRY_EMIT,	/* begin not emitted yet (still re-parentable) */
	USCOPE_PENDING_EXIT_EVENT,	/* begin emitted, open, awaiting the pytorch exit */
	USCOPE_PENDING_EXIT_EMIT,	/* exit seen, end deferred until depth restores */
};

struct uscope_entry {
	const struct wevent *entry;	/* stable mmap ptr: name + create ts */
	u64 ts;				/* begin ts: create ts, or last violating-exit ts */
	int depth;			/* settled pytrace depth it brackets */
	enum uscope_state state;
};

/*
 * A span exit takes the track its entry opened: it carries no entry-side
 * arguments to re-render a templated id from, and its thread may have migrated
 * to another CPU meanwhile. The id the entry resolved is remembered here and
 * matched back innermost-first.
 */
struct utrace_open_span {
	u32 cfg_id;			/* index of the utrace cfg the span belongs to */
	u32 utrace_id;			/* track id its entry resolved */
};

struct task_state {
	int tid, pid;
	pb_iid name_iid;
	pb_iid old_name_iid;
	char comm[TASK_COMM_FULL_LEN];
	/* task renames */
	u64 rename_ts;
	char old_comm[TASK_COMM_FULL_LEN];
	/* on-cpu state */
	enum wprof_task_run_state run_state;
	u64 oncpu_ts;
	u64 offcpu_ts;
	/* waker info collected from EV_WAKING/EV_WAKING_NEW */
	u64 waking_ts;
	u32 waker_task_id;
	u16 waker_cpu;
	u16 waker_numa_node;
	enum waking_flags waking_flags;
	/* perf counters */
	const struct pmu_val *oncpu_ctrs;

	/* active request and the counters it ran up on this thread */
	u64 req_id; /* active ongoing request ID */
	u64 req_task_set_ts; /* when the accounting interval began, 0 if none is running */
	const struct pmu_val *req_task_ctrs; /* counters when the current on-cpu stretch began */
	u64 req_task_ts; /* when that stretch began */
	struct pmu_val req_task_cum[MAX_REAL_PMU_COUNTERS];
	u64 req_task_cum_ns;
	/*
	 * Executor work item dequeued inside the active REQ_SET/REQ_UNSET stretch,
	 * 0 if none. The dequeue lands after the slice has already opened, so it is
	 * held here and annotated onto the slice when REQ_UNSET closes it.
	 */
	u64 req_task_id;
	u64 req_task_wait_ns;
	u64 req_task_pmu_dur_ns; /* folded work item's interval, awaiting its slice; 0 if none */

	u64 compound_delay_ns; /* scheduling/running delay, including dependency tasks' ones */
	u64 compound_chain_len; /* length of continuous waker-wakee chain */
	/* PyTrace/PyTorch slice nesting state */
	int pytrace_depth;
	int pytorch_depth;
	/* innermost open record_param_comms op with comms, and ops opened in it since */
	const struct wevent *comms_op;
	int comms_op_depth;
	struct uscope_entry *uscope;
	int uscope_cnt, uscope_cap;
	/* utrace spans with a templated id that are open on this thread */
	struct utrace_open_span *utspans;
	int utspan_cnt, utspan_cap;
};

static struct hashmap *tasks;
static struct hashmap *emitted_descrs;

/*
 * A utrace_id identifies a track: the scope, the container within it, and the
 * id: string (or the defining cfg, when there is none) intern to one dense id.
 * Equal ids meet on one track whether written literally or rendered from a
 * template, and everything a track needs rides on its id.
 */
struct utrace_track {
	enum utrace_scope scope;
	u32 scope_id;		/* container: tid, pid, CPU, or 0 for global */
	u32 cfg_id;		/* defining cfg, names the track and JSON when name is NULL */
	const char *name;	/* interned id: string, NULL when the cfg has no id: */
	u64 track_uuid;		/* assigned when the track descriptor is emitted, 0 before */
};

static struct hashmap *utrace_track_ids;	/* (scope, scope_id, name | cfg_id) -> utrace_id */
static struct utrace_track *utrace_tracks;	/* utrace_id -> track; id 0 is reserved as "none" */
static u32 utrace_track_next_id = 1;		/* id 0 is never handed out */
static u32 utrace_track_cap;

static size_t utrace_track_hash_fn(long id, void *ctx)
{
	const struct utrace_track *tr = &utrace_tracks[id];
	size_t h = tr->name ? str_hash(tr->name) : tr->cfg_id;

	return (h * 31 + tr->scope_id) * 31 + tr->scope;
}

static bool utrace_track_equal_fn(long a, long b, void *ctx)
{
	const struct utrace_track *x = &utrace_tracks[a], *y = &utrace_tracks[b];

	if (x->scope != y->scope || x->scope_id != y->scope_id)
		return false;
	if (!x->name || !y->name)
		return x->name == y->name && x->cfg_id == y->cfg_id;
	return strcmp(x->name, y->name) == 0;
}

static struct hashmap *utrace_flow_ids;		/* rendered flow key -> flow id */
static u64 utrace_flow_next_id = 1;

/*
 * Per (pmu_idx, cpu) snapshot of the previous PMU sample's absolute counter
 * values, so each sample reports the delta since the previous sample of the same
 * -Spmu= trigger on the same CPU. Perf counters are free-running per-CPU, so the
 * captured values are absolute; deltas are reconstructed here at emit time.
 */
static struct pmu_val *pmu_cpu_val;	/* [pmu_event_cnt][cpu_cnt][pmu_real_cnt] previous absolute counters */
static bool *pmu_cpu_val_seen;		/* [pmu_event_cnt][cpu_cnt] whether a previous sample exists */
static u64 *pmu_cpu_val_ts;		/* [pmu_event_cnt][cpu_cnt] when that previous sample was taken */

static inline u64 clamp_ts(u64 ts)
{
	if (ts_before(ts, env.sess_start_ts))
		return env.sess_start_ts;
	if (ts_after(ts, env.sess_end_ts))
		return env.sess_end_ts;
	return ts;
}

enum track_kind {
	TK_PROCESS_META,	/* process metadata track (by PID), empty anchor */
	TK_THREAD_META,		/* thread metadata track (by TID), empty anchor */
	TK_IDLE_META,		/* idle thread track (by CPU), empty anchoe */

	TK_THREAD,		/* thread event track (by TID), child of thread metadata */

	TK_IDLE,		/* idle thread event track (by CPU), child of idle thread metadata */

	TK_CPU,			/* per-CPU track (by CPU), child of the CPUS folder */

	TK_SPECIAL,		/* special and fake groups (idle, kernel, requests, cuda, session) */

	TK_DYNAMIC,		/* dynamically allocated track UUIDs (see enum dyn_track_kind) */

	TK_MULT,
};

/*
 * Order matters: the TKS_* value of a folder track doubles as its
 * sibling_order_rank under the session track, so declaration order here is the
 * top-to-bottom display order of the group folders.
 */
enum track_special {
	TKS_SESSION = 1,

	TKS_IDLE = 2,
	TKS_KERNEL = 3,

	TKS_REQUESTS = 4,
	TKS_CUDA = 5,

	TKS_UNRESOLVED = 6,

	TKS_UTRACE = 7,
	TKS_CPUS = 8,
};

#define TRACK_UUID(kind, id) (((u64)(id) * TK_MULT) + (u64)kind)

#define TRACK_UUID_IDLE		TRACK_UUID(TK_SPECIAL, TKS_IDLE)
#define TRACK_UUID_KERNEL	TRACK_UUID(TK_SPECIAL, TKS_KERNEL)
#define TRACK_UUID_REQUESTS	TRACK_UUID(TK_SPECIAL, TKS_REQUESTS)
#define TRACK_UUID_CUDA		TRACK_UUID(TK_SPECIAL, TKS_CUDA)
#define TRACK_UUID_SESSION	TRACK_UUID(TK_SPECIAL, TKS_SESSION)
#define TRACK_UUID_UNRESOLVED	TRACK_UUID(TK_SPECIAL, TKS_UNRESOLVED)
#define TRACK_UUID_UTRACE	TRACK_UUID(TK_SPECIAL, TKS_UTRACE)
#define TRACK_UUID_CPUS		TRACK_UUID(TK_SPECIAL, TKS_CPUS)

enum dyn_track_kind {
	__DTK_GAP = TK_MULT - 1,	/* we need to not overlap with enum track_kind */

	DTK_PROC_REQS,			/* requests of given PID (by PID) */
	DTK_REQ,			/* single request of given PID (id1 = pid, id2 = req_id) */
	DTK_REQ_THREAD,			/* request-participating thread (id1 = tid, id2 = req_id) */

	DTK_CUDA_PROC,			/* CUDA-using process track (id1 = pid) */
	DTK_CUDA_PROC_GPU,		/* CUDA-using process's GPU track (id1 = pid, id2 = gpu_id) */
	DTK_CUDA_PROC_STREAM,		/* CUDA-using process's GPU stream track (id1 = pid, id2 = stream_id) */
	DTK_CUDA_PROC_STREAM_SYNC,	/* per-stream sync sub-track, merged with the stream (id1 = pid, id2 = stream_id) */
	DTK_CUDA_PROC_OVERHEAD,		/* CUDA/driver overhead track not attributable to a thread (id1 = pid) */

	DTK_UNRESOLVED,			/* unresolved-ref task track (id1 = tid), child of the UNRESOLVED folder */

	/*
	 * Children of the thread track, in desired display order. The enum value
	 * is passed as sibling_order_rank, so ordering is implicit in declaration
	 * order. DTK_UTRACE MUST stay last because utrace tracks use
	 * (DTK_UTRACE + utrace_id) for their rank to differentiate the multiple
	 * per-thread tracks under the same kind.
	 */
	DTK_TIMER,			/* per-thread timer track (id1 = tid) */
	DTK_TIMER_CALLSTACK,		/* per-thread embedded timer callstack slice track (id1 = tid) */
	DTK_PMU_EVENT,			/* per-thread sampled PMU-event track (id1 = tid, id2 = pmu_idx) */
	DTK_PYTRACE,			/* Python-traced thread track (by TID) */
	DTK_PYTORCH,			/* PyTorch RecordFunction thread track (by TID) */
	DTK_THREAD_CUDA,		/* per-thread CUDA API calls track (id1 = tid) */
	DTK_THREAD_CUDA_OVERHEAD,	/* per-thread CUDA/driver overhead track (id1 = tid) */
	DTK_REQ_THREAD_EMBED,		/* first-event-per-thread tracking for embed mode (id1 = tid, id2 = req_id) */
	DTK_UTRACE,			/* rank base for utrace tracks; they live in utrace_tracks[], not here */
};

struct track_key {
	enum dyn_track_kind kind;
	u32 id1;
	u64 id2;
};

/*
 * Tagged union of dynamic track state. Common fields are always present;
 * the per-kind extension union is allocated only for kinds that need extra
 * state (see track_state_size). The `kind` field discriminates the union.
 */
struct track_state {
	u32 kind : 31;		/* enum dyn_track_kind */
	u32 exists : 1;		/* track descriptor has been emitted */
	u32 track_id;

	union {
		/* DTK_REQ */
		struct {
			u64 start_ts;	/* earliest evidence of the request, 0 if none seen yet */
			/* last lifecycle event: 0 = slice not open, REQ_BEGIN = open, anything else = closed */
			enum wprof_req_event_kind last_event;
		} req;

		/* DTK_REQ_THREAD */
		struct {
			u64 task_id;	/* executor work item the open slice runs, 0 if none */
			u64 wait_ns;	/* how long that work item sat in the executor queue */
			bool open;	/* a slice is open on this track */
			bool saw_set;	/* REQ_SET fell inside it, so REQ_UNSET is what closes it */
		} req_thread;

		/* DTK_REQ_THREAD_EMBED */
		struct {
			bool open;	/* a slice is open on this thread's REQUESTS track */
		} req_embed;

		/* DTK_TIMER_CALLSTACK */
		struct {
			u64 last_ts;
			u32 last_tr_id;
			int active_depth;
		} cs;

		/* DTK_CUDA_PROC_STREAM */
		struct {
			u64 gpu_track_id;	/* parent GPU track, so the sync sub-track can share it */
		} stream;
	};
};

static size_t track_state_size(enum dyn_track_kind kind)
{
	switch (kind) {
	case DTK_REQ:
		return offsetofend(struct track_state, req);
	case DTK_REQ_THREAD:
		return offsetofend(struct track_state, req_thread);
	case DTK_REQ_THREAD_EMBED:
		return offsetofend(struct track_state, req_embed);
	case DTK_TIMER_CALLSTACK:
		return offsetofend(struct track_state, cs);
	case DTK_CUDA_PROC_STREAM:
		return offsetofend(struct track_state, stream);
	case DTK_PROC_REQS:
	case DTK_PYTRACE:
	case DTK_PYTORCH:
	case DTK_TIMER:
	case DTK_PMU_EVENT:
	case DTK_CUDA_PROC:
	case DTK_CUDA_PROC_GPU:
	case DTK_CUDA_PROC_STREAM_SYNC:
	case DTK_CUDA_PROC_OVERHEAD:
	case DTK_THREAD_CUDA:
	case DTK_THREAD_CUDA_OVERHEAD:
	case DTK_UNRESOLVED:
		return offsetof(struct track_state, req);
	default:
		BUG("unknown dynamic track kind %d\n", kind);
	}
}

static inline size_t track_hash_fn(long key, void *ctx)
{
	struct track_key *p = (void *)key;

	return hash_combine(((u64)p->kind << 32) | p->id1, p->id2);
}

static inline bool track_equal_fn(long k1, long k2, void *ctx)
{
	struct track_key *p1 = (void *)k1;
	struct track_key *p2 = (void *)k2;

	return p1->kind == p2->kind &&
	       p1->id1 == p2->id1 &&
	       p1->id2 == p2->id2;
}

static struct hashmap *tracks;
static u64 dyn_track_next_id = 1;
static __thread struct wpb_writer *cur_wpb_writer;

struct emit_state {
	struct wpb_track_event ev;
	struct pb_anns anns;
	struct pb_id_set flow_ids;
	int callstack_iid;
	/* runtime-interned strings, one iid space per interned table (see enum pb_str_table) */
	struct str_iid_domain name_iids;
	struct str_iid_domain annk_iids;
	struct str_iid_domain annv_iids;
};

static __thread struct emit_state em;

static inline struct track_key track_key(enum dyn_track_kind kind, u32 id1, u64 id2)
{
	return (struct track_key) { .kind = kind, .id1 = id1, .id2 = id2 };
}

static struct track_state *track_state_get_or_add(enum dyn_track_kind kind, u32 id1, u64 id2)
{
	struct track_key k = track_key(kind, id1, id2);
	struct track_state *s;

	if (hashmap__find(tracks, &k, &s))
		return s;

	struct track_key *pk = calloc(1, sizeof(struct track_key));
	struct track_state *ps = calloc(1, track_state_size(kind));

	ps->kind = kind;
	ps->track_id = TRACK_UUID(TK_DYNAMIC, dyn_track_next_id++);

	*pk = k;
	hashmap__add(tracks, pk, ps);

	return ps;
}

static struct track_state *track_state_find(enum dyn_track_kind kind, u32 id1, u64 id2)
{
	struct track_key k = track_key(kind, id1, id2);
	struct track_state *s;

	if (hashmap__find(tracks, &k, &s))
		return s;

	return NULL;
}

static bool track_state_delete(enum dyn_track_kind kind, u32 id1, u64 id2)
{
	struct track_key k = track_key(kind, id1, id2);
	struct track_key *old_k;
	struct track_state *old_s;

	if (hashmap__delete(tracks, &k, &old_k, &old_s)) {
		free(old_k);
		free(old_s);
		return true;
	}

	return false;
}

static struct hashmap *cuda_corrs;

static inline u64 cuda_corr_key(u32 pid, u32 corr_id)
{
	return ((u64)pid << 32) | corr_id;
}

struct cuda_corr_info {
	u64 api_ts;
	const struct wevent *comms_op;	/* record_param_comms op the API call was made in */
};

static struct cuda_corr_info *cuda_corr_get(u32 pid, u32 corr_id)
{
	u64 key = cuda_corr_key(pid, corr_id);
	struct cuda_corr_info *info;

	if (hashmap__find(cuda_corrs, key, &info))
		return info;

	info = calloc(1, sizeof(*info));
	hashmap__set(cuda_corrs, key, info, NULL, NULL);

	return info;
}

static const struct wevent *cuda_corr_comms_op(u32 pid, u32 corr_id)
{
	struct cuda_corr_info *info;

	if (hashmap__find(cuda_corrs, cuda_corr_key(pid, corr_id), &info))
		return info->comms_op;
	return NULL;
}

static struct cuda_corr_info *cuda_corr_pop(u32 pid, u32 corr_id)
{
	u64 key = cuda_corr_key(pid, corr_id);
	struct cuda_corr_info *info;

	if (hashmap__delete(cuda_corrs, key, NULL, &info))
		return info;

	return NULL;
}

/* WEXTRA_CUDA_DEVICE entries, in data order */
static struct wcuda_device *cuda_devs;
static int cuda_dev_cnt;

static void load_cuda_devices(struct wprof_data_hdr *hdr)
{
	for (u64 i = 0; i < hdr->extra_cnt; i++) {
		const struct wprof_extra_param *e = wevent_extra_param(hdr, i);

		if (e->kind != WEXTRA_CUDA_DEVICE)
			continue;

		cuda_devs = realloc(cuda_devs, (cuda_dev_cnt + 1) * sizeof(*cuda_devs));
		cuda_devs[cuda_dev_cnt++] = wevent_cuda_device(hdr, e->bloboff);
	}
}

/* NULL if the process had no device info for it */
static const struct wcuda_device *cuda_dev_find(u32 pid, u32 dev_id)
{
	for (int i = 0; i < cuda_dev_cnt; i++) {
		const struct wcuda_device *d = &cuda_devs[i];

		if (d->pid == pid && d->id == dev_id)
			return d->name_stroff ? d : NULL;
	}
	return NULL;
}

const char *cuda_pci_bus_id_str(const struct wcuda_device *d)
{
	return sfmt("%08X:%02X:%02X.0", d->pci_domain, d->pci_bus, d->pci_device);
}

static const char *cuda_channel_type_str(u8 channel_type)
{
	switch (channel_type) {
	case WCUDA_CHANNEL_COMPUTE: return "compute";
	case WCUDA_CHANNEL_ASYNC_MEMCPY: return "async_memcpy";
	case WCUDA_CHANNEL_DECOMP: return "decomp";
	default: return "unknown";
	}
}

/* runtime-interned iids of a table start right after its fixed ones */
static void init_str_iid_domain(struct str_iid_domain *d, int first_iid, const char *desc)
{
	*d = (struct str_iid_domain) {
		.str_iids = hashmap__new(str_hash_fn, str_equal_fn, NULL),
		.next_str_iid = first_iid,
		.domain_desc = desc,
	};
}

int init_emit(struct worker_state *w)
{
	tasks = hashmap__new(hash_identity_fn, hash_equal_fn, NULL);
	if (!tasks)
		return -ENOMEM;

	tracks = hashmap__new(track_hash_fn, track_equal_fn, NULL);
	if (!tracks)
		return -ENOMEM;

	cuda_corrs = hashmap__new(hash_identity_fn, hash_equal_fn, NULL);
	if (!cuda_corrs)
		return -ENOMEM;

	emitted_descrs = hashmap__new(hash_identity_fn, hash_equal_fn, NULL);
	if (!emitted_descrs)
		return -ENOMEM;

	utrace_track_ids = hashmap__new(utrace_track_hash_fn, utrace_track_equal_fn, NULL);
	if (!utrace_track_ids)
		return -ENOMEM;

	utrace_flow_ids = hashmap__new(str_hash_fn, str_equal_fn, NULL);
	if (!utrace_flow_ids)
		return -ENOMEM;

	init_str_iid_domain(&em.name_iids, NAME_END_IID, "event_name");
	init_str_iid_domain(&em.annk_iids, ANNK_END_IID, "ann_name");
	init_str_iid_domain(&em.annv_iids, ANNV_END_IID, "ann_value");

	cur_wpb_writer = w->wpb_writer;

	/*
	 * Per (sampled-event, cpu) baseline for reconstructing PMU-sample counter
	 * deltas, keyed by the event's 0-based index (the bpf_cookie).
	 */
	if (env.pmu_event_cnt > 0 && env.pmu_real_cnt > 0) {
		size_t cells = env.pmu_event_cnt * env.stats->cpu_cnt;

		pmu_cpu_val = calloc(cells * env.pmu_real_cnt, sizeof(*pmu_cpu_val));
		pmu_cpu_val_seen = calloc(cells, sizeof(*pmu_cpu_val_seen));
		pmu_cpu_val_ts = calloc(cells, sizeof(*pmu_cpu_val_ts));
	}

	return 0;
}

/*
 * HIGH-LEVEL TRACE RECORD EMITTING INTERFACES
 */
__unused
static void __emit_kv_str(struct pb_str key, struct pb_str value)
{
	anns_add_str(&em.anns, key.iid, key.s, value.iid, value.s);
}

#define emit_kv_str(key, value) __emit_kv_str(__pb_annk((key)), __pb_annv((value)))

__unused
__attribute__((format(printf, 2, 3)))
static void emit_kv_fmt(struct pb_str key, const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);

	anns_add_str(&em.anns, key.iid, key.s, IID_NONE, vsfmt(fmt, ap));

	va_end(ap);
}

__unused
static void __emit_kv_int(struct pb_str key, int64_t value)
{
	anns_add_int(&em.anns, key.iid, key.s, value);
}

#define emit_kv_int(key, value) __emit_kv_int(__pb_annk((key)), (value))

__unused
static void __emit_kv_bool(struct pb_str key, bool value)
{
	anns_add_bool(&em.anns, key.iid, key.s, value);
}

#define emit_kv_bool(key, value) __emit_kv_bool(__pb_annk((key)), (value))

__unused
static void __emit_kv_float(struct pb_str key, const char *fmt, double value)
{
	anns_add_double(&em.anns, key.iid, key.s, value);
}

#define emit_kv_float(key, fmt, value) __emit_kv_float(__pb_annk((key)), (fmt), (value))

/* annotations emitted until emit_kv_dict_end() are nested in the dict */
__unused
static int __emit_kv_dict_begin(struct pb_str key)
{
	return anns_add_dict(&em.anns, key.iid, key.s);
}

#define emit_kv_dict_begin(key) __emit_kv_dict_begin(__pb_annk((key)))

__unused
static void emit_kv_dict_end(int dict)
{
	anns_end_dict(&em.anns, dict);
}

/*
 * Flow ids are global within a trace, so each flow kind is scoped by a tag in
 * the top FLOW_KIND_BITS bits, the rest being a hash of one or two kind-specific
 * values that both ends of the flow must agree on. Timestamps alone are not
 * unique: wakeups on different CPUs often share the same nanosecond (e.g.,
 * tick-aligned hrtimer expirations), cross-linking unrelated flows.
 */
enum flow_kind {
	FLOW_WAKE,		/* waking ts, wakee tid */
	FLOW_PREEMPT,		/* preemption ts, preemptee tid */
	FLOW_FORK,		/* fork ts, child tid */
	FLOW_IPI,		/* IPI id */
	FLOW_REQ,		/* request id */
	FLOW_REQ_THREAD,	/* request id, tid */
	FLOW_REQ_TASK,		/* request id, request task id */
	FLOW_REQ_RPC,		/* request id, RPC id */
	FLOW_CUDA,		/* pid, CUDA correlation id */
	FLOW_UTRACE,		/* sequential id assigned to rendered utrace flow key */
	FLOW_FWDBWD,		/* PyTorch forward op task id, autograd sequence number */
	NR_FLOW_KINDS,
};

#define FLOW_KIND_BITS 4
_Static_assert(NR_FLOW_KINDS <= (1 << FLOW_KIND_BITS), "flow kinds outgrew FLOW_KIND_BITS");

__unused
static void emit_flow_id(enum flow_kind kind, u64 id)
{
	ids_append_id(&em.flow_ids, ((u64)kind << (64 - FLOW_KIND_BITS)) | (hash_mix64(id) >> FLOW_KIND_BITS));
}

__unused
static void emit_flow_id2(enum flow_kind kind, u64 a, u64 b)
{
	emit_flow_id(kind, hash_mix64(a) ^ b);
}

__unused
static void emit_callstack(struct worker_state *w, int iid)
{
	if (iid <= 0)
		return;
	mark_stack_trace_used(w, iid);
	em.callstack_iid = iid;
}

struct emit_rec { bool done; };

static __thread struct wpb_intern *wpb_interns;
static __thread int wpb_intern_cap;

static struct wpb_str wpb_no_str(void)
{
	return (struct wpb_str){};
}

static struct wpb_str wpb_str_from_cstr(u64 iid, const char *s)
{
	if (iid && !env.pb_disable_interns)
		return (struct wpb_str){ .iid = iid };
	if (!s)
		return wpb_no_str();
	return (struct wpb_str){ .s = s, .len = strlen(s) };
}

static struct wpb_str wpb_str_from_pb_str(struct pb_str s)
{
	return wpb_str_from_cstr(s.iid, s.s);
}

static void wpb_convert_ann_val(const struct pb_ann_val *src, struct wpb_annot *dst)
{
	switch (src->kind) {
	case PB_ANN_BOOL:
		dst->kind = WPB_ANN_BOOL;
		dst->val.b = src->val_bool;
		return;
	case PB_ANN_UINT:
		dst->kind = WPB_ANN_UINT;
		dst->val.u = src->val_uint;
		return;
	case PB_ANN_INT:
		dst->kind = WPB_ANN_INT;
		dst->val.i = src->val_int;
		return;
	case PB_ANN_DOUBLE:
		dst->kind = WPB_ANN_DOUBLE;
		dst->val.d = src->val_double;
		return;
	case PB_ANN_PTR:
		dst->kind = WPB_ANN_PTR;
		dst->val.ptr = (uintptr_t)src->val_ptr;
		return;
	case PB_ANN_STR:
		dst->kind = WPB_ANN_STR;
		dst->val.s = wpb_str_from_cstr(0, src->val_str);
		return;
	case PB_ANN_STR_IID:
		dst->kind = WPB_ANN_STR_IID;
		dst->val.s = (struct wpb_str){ .iid = src->val_str_iid };
		return;
	case PB_ANN_DICT:
		dst->kind = WPB_ANN_DICT;
		dst->val.u = src->val_uint;
		return;
	default:
		BUG("unsupported annotation value kind %d\n", src->kind);
	}
}

static void wpb_convert_annotations(struct wpb_annot *dst, const struct pb_anns *src)
{
	for (int i = 0; i < src->cnt; i++) {
		const struct pb_ann *ann = &src->anns[i];

		dst[i].name = wpb_str_from_cstr(ann->name_iid, ann->name);
		wpb_convert_ann_val(&ann->val, &dst[i]);
	}
}

static struct wpb_intern *wpb_get_interns(int cnt)
{
	if (cnt <= wpb_intern_cap)
		return wpb_interns;

	int new_cap = wpb_intern_cap ?: 16;
	while (new_cap < cnt)
		new_cap *= 2;

	wpb_interns = realloc(wpb_interns, new_cap * sizeof(*wpb_interns));
	wpb_intern_cap = new_cap;
	return wpb_interns;
}

static struct wpb_intern_set wpb_convert_interns(struct wpb_intern *dst, const struct pb_str_iids *src)
{
	for (int i = 0; i < src->cnt; i++) {
		const char *s = src->strs[i];

		dst[i].iid = src->iids[i];
		dst[i].s = s;
		dst[i].len = strlen(s);
	}
	return (struct wpb_intern_set){ .entries = dst, .cnt = src->cnt };
}

/* strings interned since the last packet, to be carried as that packet's interned data */
static void wpb_pending_interns(struct wpb_intern_set *names, struct wpb_intern_set *ann_names,
				struct wpb_intern_set *ann_values)
{
	int cnt = em.name_iids.pending.cnt + em.annk_iids.pending.cnt + em.annv_iids.pending.cnt;
	struct wpb_intern *interns = wpb_get_interns(cnt);

	*names = wpb_convert_interns(interns, &em.name_iids.pending);
	*ann_names = wpb_convert_interns(interns + names->cnt, &em.annk_iids.pending);
	*ann_values = wpb_convert_interns(interns + names->cnt + ann_names->cnt, &em.annv_iids.pending);
}

static void reset_pending_emit_state(void)
{
	reset_str_iids(&em.name_iids.pending);
	reset_str_iids(&em.annk_iids.pending);
	reset_str_iids(&em.annv_iids.pending);
	ids_reset(&em.flow_ids);
	em.callstack_iid = 0;
}

static void wpb_emit_track_descriptor_with_interns(struct wpb_track_descriptor *desc)
{
	wpb_pending_interns(&desc->event_names, &desc->debug_annotation_names, &desc->debug_annotation_string_values);
	wpb_emit_track_descriptor(cur_wpb_writer, desc);
	reset_pending_emit_state();
}

static void emit_cleanup(struct emit_rec *r)
{
	struct wpb_annot annots[MAX_ANN_CNT];

	wpb_convert_annotations(annots, &em.anns);
	wpb_pending_interns(&em.ev.event_names, &em.ev.debug_annotation_names, &em.ev.debug_annotation_string_values);

	em.ev.annots = annots;
	em.ev.annot_cnt = em.anns.cnt;
	em.ev.flow_ids = (const uint64_t *)em.flow_ids.ids;
	em.ev.flow_cnt = em.flow_ids.cnt;
	em.ev.callstack_iid = em.callstack_iid;

	wpb_emit_track_event(cur_wpb_writer, &em.ev);
	reset_pending_emit_state();
}

enum task_kind {
	TASK_NORMAL,
	TASK_IDLE,
	TASK_KERNEL,
	TASK_UNRESOLVED,	/* synthesized "TID N" task for an unresolvable ref */
};

#define TRACK_RANK_IDLE		-2
#define TRACK_RANK_KERNEL	-1

static bool is_idle_task(const struct wprof_task *t)
{
	/*
	 * idle carries a synthetic negative tid (-(cpu + 1)); an unresolvable ref
	 * is synthesized with its real, positive tid, so both have pid 0.
	 */
	return t->pid == 0 && (int)t->tid < 0;
}

static enum task_kind task_kind(const struct wprof_task *t)
{
	if (is_idle_task(t))
		return TASK_IDLE;
	if (t->pid == 0)		/* pid 0 but not idle: an unresolvable ref */
		return TASK_UNRESOLVED;
	if (t->flags & (PF_KTHREAD | PF_WQ_WORKER))
		return TASK_KERNEL;
	return TASK_NORMAL;
}

static int task_tid(const struct wprof_task *t)
{
	return is_idle_task(t) ? 0 : t->tid;
}

static int track_tid(const struct wprof_task *t)
{
	/*
	 * Even though it would be natural to assing TID 0 to swapper/0, this
	 * interferes with native ftrace scheduler view of Perfetto, so we
	 * need to avoid having any thread with TID 0, so swapper/N have N+1
	 * TID...
	 */
	return is_idle_task(t) ? -t->tid : t->tid;
}

#define TRACK_PID_IDLE		2000000000ULL
#define TRACK_PID_KERNEL	2000000001ULL

static int track_pid(const struct wprof_task *t)
{
	enum task_kind kind = task_kind(t);

	switch (kind) {
	case TASK_NORMAL:
		return t->pid;
	case TASK_IDLE:
		return TRACK_PID_IDLE;
	case TASK_KERNEL:
		return TRACK_PID_KERNEL;
	default:
		BUG("unexpected task kind in track_pid(): %d\n", kind);
	}
}

static int track_thread_rank(const struct wprof_task *t)
{
	return task_tid(t);
}

static int track_process_rank(const struct wprof_task *t)
{
	enum task_kind kind = task_kind(t);

	switch (kind) {
	case TASK_NORMAL:
		return t->pid + 1000000000ULL;
	case TASK_IDLE:
		return TRACK_RANK_IDLE;
	case TASK_KERNEL:
		return TRACK_RANK_KERNEL;
	default:
		BUG("unexpected task kind in track_process_rank(): %d\n", kind);
	}
}

#define TRACK_NAME_IDLE "IDLE"
#define TRACK_NAME_KERNEL "KERNEL"
#define TRACK_NAME_UNRESOLVED "UNRESOLVED"

static const char *track_pcomm(const struct wprof_task *t)
{
	enum task_kind kind = task_kind(t);

	switch (kind) {
	case TASK_NORMAL:
		return t->pcomm;
	case TASK_IDLE:
		return TRACK_NAME_IDLE;
	case TASK_KERNEL:
		return TRACK_NAME_KERNEL;
	default:
		BUG("unexpected task kind in track_pcomm(): %d\n", kind);
	}
}

__unused
static const u64 kind_track_uuid(enum task_kind kind)
{
	switch (kind) {
	case TASK_IDLE:
		return TRACK_UUID_IDLE;
	case TASK_KERNEL:
		return TRACK_UUID_KERNEL;
	default:
		BUG("unexpected task kind in kind_track_uuid(): %d\n", kind);
	}
}

__unused
static const u64 kind_track_pid(enum task_kind kind)
{
	switch (kind) {
	case TASK_IDLE:
		return TRACK_PID_IDLE;
	case TASK_KERNEL:
		return TRACK_PID_KERNEL;
	default:
		BUG("unexpected task kind in kind_track_pid(): %d\n", kind);
	}
}

__unused
static const char *kind_track_name(enum task_kind kind)
{
	switch (kind) {
	case TASK_IDLE:
		return TRACK_NAME_IDLE;
	case TASK_KERNEL:
		return TRACK_NAME_KERNEL;
	default:
		BUG("unexpected task kind in kind_track_name(): %d\n", kind);
	}
}

__unused
static const int kind_track_rank(enum task_kind kind)
{
	switch (kind) {
	case TASK_IDLE:
		return TRACK_RANK_IDLE;
	case TASK_KERNEL:
		return TRACK_RANK_KERNEL;
	default:
		BUG("unexpected task kind in kind_track_rank(): %d\n", kind);
	}
}

static uint64_t trackid_thread_meta(const struct wprof_task *t)
{
	if (task_kind(t) == TASK_IDLE)
		return TRACK_UUID(TK_IDLE_META, track_tid(t));
	else
		return TRACK_UUID(TK_THREAD_META, track_tid(t));
}

static uint64_t trackid_thread(const struct wprof_task *t)
{
	switch (task_kind(t)) {
	case TASK_IDLE:
		return TRACK_UUID(TK_IDLE, track_tid(t));
	case TASK_UNRESOLVED:
		return track_state_get_or_add(DTK_UNRESOLVED, t->tid, 0)->track_id;
	default:
		return TRACK_UUID(TK_THREAD, track_tid(t));
	}
}

static uint64_t trackid_process(const struct wprof_task *t)
{
	enum task_kind k = task_kind(t);

	if (k == TASK_NORMAL)
		return TRACK_UUID(TK_PROCESS_META, t->pid);
	else
		return kind_track_uuid(k);
}

static inline u64 trackid_req_thread(u64 req_id, const struct wprof_task *t)
{
	return track_state_get_or_add(DTK_REQ_THREAD, t->tid, req_id)->track_id;
}

static inline u64 trackid_req(u64 req_id, const struct wprof_task *t)
{
	return track_state_get_or_add(DTK_REQ, t->pid, req_id)->track_id;
}

static inline u64 trackid_process_reqs(const struct wprof_task *t)
{
	return track_state_get_or_add(DTK_PROC_REQS, t->pid, 0)->track_id;
}

static inline u64 trackid_pytrace_thread(int tid)
{
	return track_state_get_or_add(DTK_PYTRACE, tid, 0)->track_id;
}

static inline u64 trackid_pytorch_thread(int tid)
{
	return track_state_get_or_add(DTK_PYTORCH, tid, 0)->track_id;
}

enum instant_scope {
	SCOPE_THREAD,
	SCOPE_PROCESS,
	SCOPE_GLOBAL,
};

__unused
static const char *scope_str_map[] = {
	[SCOPE_THREAD] = "t",
	[SCOPE_PROCESS] = "p",
	[SCOPE_GLOBAL] = "g",
};

__unused
static const char *scope_str(enum instant_scope scope)
{
	return scope_str_map[scope];
}

enum emit_flags {
	EM_START = 0x01,
	EM_END = 0x02,
};

__unused
static struct emit_rec emit_instant_pre(u64 track_uuid, u64 ts,
					struct pb_str name, struct pb_str cat,
					enum emit_flags flags)
{
	em.ev = (struct wpb_track_event) {
		.ts = ts - env.sess_start_ts,
		.trusted_packet_sequence_id = WPB_SEQ_ID_GENERIC,
		.track_uuid = track_uuid,
		.event_type = WPB_TRACK_EVENT_INSTANT,
		.name = wpb_str_from_pb_str(name),
		.category = wpb_str_from_pb_str(cat),
	};
	anns_reset(&em.anns);

	/* ... could have args emitted afterwards */
	return (struct emit_rec){};
}

#define emit_instant(track, ts, name, cat)							\
	for (struct emit_rec ___r __cleanup(emit_cleanup) =					\
	     emit_instant_pre(track, ts, __pb_name(name), __pb_cat(cat), 0);			\
	     !___r.done; ___r.done = true)

__unused
static struct emit_rec emit_slice_point_pre(u64 track_uuid, u64 ts,
					    struct pb_str name, struct pb_str cat,
					    enum emit_flags flags)
{
	em.ev = (struct wpb_track_event) {
		.ts = ts - env.sess_start_ts,
		.trusted_packet_sequence_id = WPB_SEQ_ID_GENERIC,
		.track_uuid = track_uuid,
		.event_type = (flags & EM_END) ? WPB_TRACK_EVENT_SLICE_END : WPB_TRACK_EVENT_SLICE_BEGIN,
		.name = wpb_str_from_pb_str(name),
		.category = wpb_str_from_pb_str(cat),
	};

	/* allow explicitly not providing the name */
	if (!name.iid && !name.s)
		em.ev.name = wpb_no_str();
	/* end slice points don't need to repeat the name */
	if (flags & EM_END)
		em.ev.name = wpb_no_str();
	anns_reset(&em.anns);

	/* ... could have args emitted afterwards */
	return (struct emit_rec){};
}


static inline struct pb_str __pb_str_literal(const char *str) { return iid_str(0, str); }
static inline struct pb_str __pb_cat_iid(int iid) { return iid_str(iid, pb_static_str(PB_STR_CAT, iid)); }
static inline struct pb_str __pb_name_iid(int iid) { return iid_str(iid, pb_static_str(PB_STR_NAME, iid)); }
static inline struct pb_str __pb_annk_iid(int iid) { return iid_str(iid, pb_static_str(PB_STR_ANNK, iid)); }
static inline struct pb_str __pb_annv_iid(int iid) { return iid_str(iid, pb_static_str(PB_STR_ANNV, iid)); }
static inline struct pb_str __pb_str_iidstr(struct pb_str str) { return str; }

#define __pb_str(arg, iid_fn) _Generic((arg),							\
	const char *: __pb_str_literal,								\
	char *: __pb_str_literal,								\
	int: iid_fn,										\
	unsigned int: iid_fn,									\
	struct pb_str: __pb_str_iidstr								\
)((arg))

#define __pb_cat(arg) __pb_str(arg, __pb_cat_iid)
#define __pb_name(arg) __pb_str(arg, __pb_name_iid)
#define __pb_annk(arg) __pb_str(arg, __pb_annk_iid)
#define __pb_annv(arg) __pb_str(arg, __pb_annv_iid)

#define emit_slice_begin(track, ts, name, cat)							\
	for (struct emit_rec ___r __cleanup(emit_cleanup) =					\
	     emit_slice_point_pre(track, ts, __pb_name(name), __pb_cat(cat), EM_START);		\
	     !___r.done; ___r.done = true)

#define emit_slice_end(track, ts, name, cat)							\
	for (struct emit_rec ___r __cleanup(emit_cleanup) =					\
	     emit_slice_point_pre(track, ts, __pb_name(name), __pb_cat(cat), EM_END);		\
	     !___r.done; ___r.done = true)


__unused
static struct emit_rec emit_counter_pre(u64 ts, const struct wprof_task *t,
					pb_iid name_iid, const char *name)
{
	/* TODO: support counters */
	return (struct emit_rec){ .done = true };
}

#define emit_counter(ts, t, name_iid, name)							\
	for (struct emit_rec ___r __cleanup(emit_cleanup) =					\
	     emit_counter_pre(ts, t, name_iid, name);						\
	     !___r.done; ___r.done = true)

static bool kind_track_emitted[] = {
	[TASK_IDLE] = false,
	[TASK_KERNEL] = false,
	[TASK_UNRESOLVED] = false,
};

static void emit_kind_track_descr(enum task_kind k)
{
	u64 track_uuid = kind_track_uuid(k);
	const char *track_name = kind_track_name(k);
	int track_rank = kind_track_rank(k);
	int track_pid = kind_track_pid(k);

	struct wpb_track_descriptor desc = {
		.trusted_packet_sequence_id = WPB_SEQ_ID_THREADS,
		.kind = WPB_TRACK_DESCRIPTOR_PROCESS,
		.uuid = track_uuid,
		.process_pid = track_pid,
		.process_name = wpb_str_from_cstr(0, track_name),
		.child_ordering = k == TASK_KERNEL ? WPB_TRACK_CHILD_ORDER_LEXICOGRAPHIC : WPB_TRACK_CHILD_ORDER_EXPLICIT,
		.sibling_order_rank = track_rank,
		/* sibling_merge_behavior left as default (mergeable) */
	};
	wpb_emit_track_descriptor_with_interns(&desc);
}

static void __emit_track_descr(__u64 track_uuid, __u64 parent_track_uuid,
			       const char *name, int rank,
			       enum track_child_order child_order, enum track_merge_behavior merge,
			       __u64 merge_key)
{
	int child_ordering;
	switch (child_order) {
		case CHILD_ORDER_CHRONO:
			child_ordering = WPB_TRACK_CHILD_ORDER_CHRONOLOGICAL;
			break;
		case CHILD_ORDER_EXPLICIT:
			child_ordering = WPB_TRACK_CHILD_ORDER_EXPLICIT;
			break;
		case CHILD_ORDER_INVALID:
		default:
			BUG("invalid child_order in track_child_order()\n");
			break;
	}

	int merge_behavior;
	switch (merge) {
		case MERGE_BY_NAME:
			merge_behavior = WPB_TRACK_MERGE_BY_TRACK_NAME;
			break;
		case MERGE_NONE:
			merge_behavior = WPB_TRACK_MERGE_NONE;
			break;
		case MERGE_BY_KEY:
			merge_behavior = WPB_TRACK_MERGE_BY_KEY;
			break;
		case MERGE_DEFAULT:
		default:
			merge_behavior = 0;
			break;
	}

	struct wpb_track_descriptor desc = {
		.trusted_packet_sequence_id = WPB_SEQ_ID_GENERIC,
		.kind = WPB_TRACK_DESCRIPTOR_GENERIC,
		.uuid = track_uuid,
		.parent_uuid = parent_track_uuid,
		.name = wpb_str_from_cstr(0, name),
		.child_ordering = child_ordering,
		.sibling_order_rank = rank,
		.sibling_merge_behavior = merge_behavior,
		.sibling_merge_key = merge_key,
		.emit_disallow_merging_with_system_tracks = 1,
		.disallow_merging_with_system_tracks = 0,
	};
	wpb_emit_track_descriptor_with_interns(&desc);
}

static void emit_track_descr_merged(__u64 track_uuid, __u64 parent_track_uuid,
				    const char *name, int rank, __u64 merge_key)
{
	__emit_track_descr(track_uuid, parent_track_uuid, name, rank,
			   CHILD_ORDER_CHRONO, MERGE_BY_KEY, merge_key);
}

static void emit_track_descr(__u64 track_uuid, __u64 parent_track_uuid, const char *name, int rank)
{
	__emit_track_descr(track_uuid, parent_track_uuid, name, rank, CHILD_ORDER_CHRONO, MERGE_DEFAULT, 0);
}

static void emit_track_descr_explicit(__u64 track_uuid, __u64 parent_track_uuid, const char *name, int rank)
{
	__emit_track_descr(track_uuid, parent_track_uuid, name, rank, CHILD_ORDER_EXPLICIT, MERGE_DEFAULT, 0);
}

/* UUID of the session track; init_pb_trace() anchors the START event on it. */
u64 session_track_uuid(void)
{
	return TRACK_UUID_SESSION;
}

static void emit_process_track_descr(const struct wprof_task *t)
{
	const char *pcomm;

	pcomm = track_pcomm(t);
	struct wpb_track_descriptor desc = {
		.trusted_packet_sequence_id = WPB_SEQ_ID_THREADS,
		.kind = WPB_TRACK_DESCRIPTOR_PROCESS,
		.uuid = trackid_process(t),
		.process_pid = track_pid(t),
		.process_name = wpb_str_from_cstr(0, pcomm),
		.child_ordering = WPB_TRACK_CHILD_ORDER_EXPLICIT,
		.sibling_order_rank = track_process_rank(t),
		/* sibling_merge_behavior left as default (mergeable) */
	};
	wpb_emit_track_descriptor_with_interns(&desc);

	struct wpb_kernel_process proc = {
		.pid = track_pid(t),
		.ppid = t->ppid,
		.cmdline = wpb_str_from_cstr(0, pcomm),
	};
	wpb_emit_generic_kernel_process_tree(cur_wpb_writer, &proc, 1);
}

static void emit_thread_track_descr(const struct wprof_task *t, const char *comm)
{
	struct wpb_track_descriptor desc = {
		.trusted_packet_sequence_id = WPB_SEQ_ID_THREADS,
		.kind = WPB_TRACK_DESCRIPTOR_THREAD,
		.uuid = trackid_thread_meta(t),
		.thread_tid = track_tid(t),
		.thread_pid = track_pid(t),
		.thread_name = wpb_str_from_cstr(0, comm),
		.child_ordering = WPB_TRACK_CHILD_ORDER_EXPLICIT,
		.sibling_order_rank = track_thread_rank(t),
		/* sibling_merge_behavior left as default (mergeable) */
	};
	wpb_emit_track_descriptor_with_interns(&desc);
}

static pb_iid emit_intern_str(struct str_iid_domain *d, const char *s)
{
	pb_iid iid = 0;
	bool new_iid;
	const char *iid_str;

	iid = str_iid_for(d, s, &new_iid, &iid_str);
	if (new_iid)
		append_str_iid(&d->pending, iid, iid_str);
	return iid;
}

static void emit_pmu_intern_names(struct worker_state *w)
{
	struct pb_str_iids names = {}, ann_names = {};
	char buf[256];
	const char *s;

	if (env.pmu_real_cnt <= 0 && env.pmu_deriv_cnt <= 0 && env.pmu_event_cnt <= 0)
		return;

	for (int i = 0; i < env.pmu_real_cnt; i++) {
		struct pmu_event *pmu = &env.pmu_reals[i];
		snprintf(buf, sizeof(buf), "pmu:%s", pmu->name);
		pmu->name_iid = str_iid_for(&em.annk_iids, buf, NULL, &s);
		append_str_iid(&ann_names, pmu->name_iid, s);
	}
	for (int i = 0; i < env.pmu_deriv_cnt; i++) {
		struct pmu_event *pmu = &env.pmu_derivs[i];
		snprintf(buf, sizeof(buf), "pmu:%s", pmu->name);
		pmu->name_iid = str_iid_for(&em.annk_iids, buf, NULL, &s);
		append_str_iid(&ann_names, pmu->name_iid, s);
	}
	for (int i = 0; i < env.pmu_event_cnt; i++) {
		struct pmu_event *pmu = &env.pmu_events[i];
		bool new_iid;

		pmu->name_iid = str_iid_for(&em.name_iids, pmu->name, &new_iid, &s);
		if (new_iid)
			append_str_iid(&names, pmu->name_iid, s);
	}

	struct wpb_intern *interns = wpb_get_interns(names.cnt + ann_names.cnt);
	struct wpb_interned_data data = {
		.ts = 0,
		.trusted_packet_sequence_id = WPB_SEQ_ID_THREADS,
		.event_names = wpb_convert_interns(interns, &names),
		.debug_annotation_names = wpb_convert_interns(interns + names.cnt, &ann_names),
	};
	wpb_emit_interned_data(cur_wpb_writer, &data);

	free(names.iids);
	free(names.strs);
	free(ann_names.iids);
	free(ann_names.strs);
}

/**
 * emit_perf_counters - Emit perf counter with derived metrics support
 * @st_ctrs: start counter value (may be null)
 * @ev_ctrs: end counter value (may be null)
 *
 * Context switch has a pair of values, the rest of entries (e.g. ipi, wq) have just one perf
 * value. For the latter case, diffs should be set to true and ev_ctrs used for final values.
 */
/*
 * Take the slice duration into account, scaling up if the counter was
 * multiplexed. A counter that never made it onto hardware measured nothing at
 * all, which is not the same as counting zero, so report it as NAN.
 */
static double pmu_value(const struct pmu_val *st_ctrs, const struct pmu_val *ev_ctrs,
			int idx, bool diffs, u64 dt_ns)
{
	double value = diffs ? ev_ctrs[idx].val : ev_ctrs[idx].val - st_ctrs[idx].val;
	u64 run_ns = diffs ? ev_ctrs[idx].run_ns : ev_ctrs[idx].run_ns - st_ctrs[idx].run_ns;

	if (!dt_ns)
		return value;
	if (!run_ns)
		return NAN;
	return value * dt_ns / run_ns;
}

static void emit_perf_counters(const struct pmu_val *st_ctrs, const struct pmu_val *ev_ctrs,
			       bool diffs, u64 dt_ns)
{
	if (!ev_ctrs)
		return;
	if (!diffs && !st_ctrs)
		return;

	for (int i = 0; i < env.pmu_real_cnt; i++) {
		const struct pmu_event *ev = &env.pmu_reals[i];
		double value = pmu_value(st_ctrs, ev_ctrs, ev->def_idx, diffs, dt_ns);

		if (!isnan(value))
			emit_kv_float(iid_str(ev->name_iid, ev->name), "%.6lf", value);
	}
	for (int i = 0; i < env.pmu_deriv_cnt; i++) {
		const struct pmu_event *ev = &env.pmu_derivs[i];
		int num_idx = (int)ev->config1;
		int denom_idx = (int)ev->config2;
		double num = pmu_value(st_ctrs, ev_ctrs, num_idx, diffs, dt_ns);
		double denom = pmu_value(st_ctrs, ev_ctrs, denom_idx, diffs, dt_ns);
		double value = denom == 0 ? NAN : num / denom;

		if (!isnan(value))
			emit_kv_float(iid_str(ev->name_iid, ev->name), "%.6lf", value);
	}
}

static void json_pmu_counters(struct json_state *j, const struct pmu_val *st_ctrs,
			      const struct pmu_val *ev_ctrs, bool diffs, u64 dt_ns)
{
	if (!ev_ctrs)
		return;
	if (!diffs && !st_ctrs)
		return;
	if (env.pmu_real_cnt + env.pmu_deriv_cnt == 0)
		return;

	json_subarr_start(j, "pmus");
	for (int i = 0; i < env.pmu_real_cnt; i++) {
		const struct pmu_event *ev = &env.pmu_reals[i];
		double value = pmu_value(st_ctrs, ev_ctrs, ev->def_idx, diffs, dt_ns);

		if (isnan(value))
			json_arr_null(j);
		else
			json_arr_float(j, "%.6lf", value);
	}
	for (int i = 0; i < env.pmu_deriv_cnt; i++) {
		const struct pmu_event *ev = &env.pmu_derivs[i];
		int num_idx = (int)ev->config1;
		int denom_idx = (int)ev->config2;
		double num = pmu_value(st_ctrs, ev_ctrs, num_idx, diffs, dt_ns);
		double denom = pmu_value(st_ctrs, ev_ctrs, denom_idx, diffs, dt_ns);
		double value = denom == 0 ? NAN : num / denom;

		if (isnan(value))
			json_arr_null(j);
		else
			json_arr_float(j, "%.6lf", value);
	}
	json_arr_end(j);
}

/*
 * Counters are free-running per-CPU, so only the stretches the task actually
 * spent on CPU can be charged to its request; the gaps between a switch-out and
 * the next switch-in belong to whatever else ran there.
 */
static void req_task_oncpu_start(struct task_state *st, const struct pmu_val *ctrs, u64 ts)
{
	st->req_task_ctrs = ctrs;
	st->req_task_ts = ts;
}

static void req_task_oncpu_end(struct task_state *st, const struct pmu_val *ctrs, u64 ts)
{
	if (!st->req_task_ctrs || !ctrs)
		return;

	for (int i = 0; i < env.pmu_real_cnt; i++) {
		st->req_task_cum[i].val += ctrs[i].val - st->req_task_ctrs[i].val;
		st->req_task_cum[i].run_ns += ctrs[i].run_ns - st->req_task_ctrs[i].run_ns;
	}
	st->req_task_cum_ns += ts - st->req_task_ts;
	st->req_task_ctrs = NULL;
}

static void req_task_reset(struct task_state *st, const struct pmu_val *ctrs, u64 ts)
{
	if (env.pmu_real_cnt)
		memset(st->req_task_cum, 0, env.pmu_real_cnt * sizeof(*st->req_task_cum));
	st->req_task_cum_ns = 0;
	st->req_task_set_ts = ts;
	st->req_task_pmu_dur_ns = 0;
	req_task_oncpu_start(st, ctrs, ts);
}

static struct task_state *task_state_try_get(struct worker_state *w, const struct wprof_task *t)
{
	unsigned long key = t->tid;
	struct task_state *st;

	if (hashmap__find(tasks, key, &st))
		return st;

	return NULL;
}

static struct task_state *task_state(struct worker_state *w, const struct wprof_task *t)
{
	unsigned long key = t->tid;
	struct task_state *st;

	if (hashmap__find(tasks, key, &st))
		return st;

	st = calloc(1, sizeof(*st));
	st->tid = t->tid;
	st->pid = t->pid;
	wprof_strlcpy(st->comm, t->comm, sizeof(st->comm));
	st->name_iid = emit_intern_str(&em.name_iids, t->comm);

	hashmap__set(tasks, key, st, NULL, NULL);

	return st;
}

enum { TDK_THREAD = 0, TDK_PROCESS = 1, TDK_THREAD_IDLE = 2, TDK_CPU = 3 };

static bool track_descr_emitted(int kind, u32 id)
{
	unsigned long key = (unsigned long)kind << 32 | id;
	return hashmap__find(emitted_descrs, key, NULL);
}

static void track_descr_mark_emitted(int kind, u32 id)
{
	unsigned long key = (unsigned long)kind << 32 | id;
	hashmap__set(emitted_descrs, key, (void *)1, NULL, NULL);
}

/* per-CPU track under the session's CPUS folder, both created on first use */
static u64 trackid_cpu(u32 cpu)
{
	static bool cpus_folder;
	u64 track_id = TRACK_UUID(TK_CPU, cpu);

	if (!track_descr_emitted(TDK_CPU, cpu)) {
		track_descr_mark_emitted(TDK_CPU, cpu);
		if (!cpus_folder) {
			emit_track_descr_explicit(TRACK_UUID_CPUS, TRACK_UUID_SESSION, "CPUS", TKS_CPUS);
			cpus_folder = true;
		}
		emit_track_descr(track_id, TRACK_UUID_CPUS, sfmt("CPU %u", cpu), cpu);
	}
	return track_id;
}

static void emit_track_descrs(struct worker_state *w, const struct wprof_task *t)
{
	enum task_kind tkind = task_kind(t);

	if (tkind == TASK_UNRESOLVED) {
		if (!kind_track_emitted[TASK_UNRESOLVED]) {
			emit_track_descr_explicit(TRACK_UUID_UNRESOLVED, TRACK_UUID_SESSION,
						  TRACK_NAME_UNRESOLVED, TKS_UNRESOLVED);
			kind_track_emitted[TASK_UNRESOLVED] = true;
		}

		struct track_state *s = track_state_get_or_add(DTK_UNRESOLVED, t->tid, 0);
		if (!s->exists) {
			emit_track_descr(s->track_id, TRACK_UUID_UNRESOLVED, sfmt("TID %d", t->tid), 0);
			s->exists = true;
		}
		return;
	}

	if (tkind == TASK_NORMAL) {
		if (!track_descr_emitted(TDK_PROCESS, t->pid)) {
			track_descr_mark_emitted(TDK_PROCESS, t->pid);
			emit_process_track_descr(t);
		}
	} else if (!kind_track_emitted[tkind]) {
		emit_kind_track_descr(tkind);
		kind_track_emitted[tkind] = true;
	}

	int tdk = tkind == TASK_IDLE ? TDK_THREAD_IDLE : TDK_THREAD;
	if (!track_descr_emitted(tdk, t->tid)) {
		track_descr_mark_emitted(tdk, t->tid);
		emit_thread_track_descr(t, t->comm);
		/* EXPLICIT ordering: children sorted by sibling_order_rank (= DTK kind) */
		emit_track_descr_explicit(trackid_thread(t), trackid_thread_meta(t), t->comm, TK_THREAD);
	}
}

static void task_state_delete(struct wprof_task *t)
{
	unsigned long key = t->tid;
	struct task_state *st;

	if (hashmap__delete(tasks, key, NULL, &st)) {
		free(st->uscope);
		free(st->utspans);
		free(st);
	}
}

static bool should_trace_task(const struct wprof_task *task)
{
	/* Denying takes precedence. Any matching deny filter rejects sample. */
	for (int i = 0; i < env.deny_pid_cnt; i++)
		if (task->pid == env.deny_pids[i])
			return false;
	for (int i = 0; i < env.deny_tid_cnt; i++)
		if (task->tid == env.deny_tids[i])
			return false;
	for (int i = 0; i < env.deny_pname_cnt; i++)
		if (wprof_glob_match(env.deny_pnames[i], task->pcomm))
			return false;
	for (int i = 0; i < env.deny_tname_cnt; i++)
		if (wprof_glob_match(env.deny_tnames[i], task->comm))
			return false;
	if (env.deny_idle && is_idle_task(task)) /* real idle, not an unresolved ref */
		return false;
	if (env.deny_kthread && (task->flags & PF_KTHREAD))
		return false;

	/* Any matching allow filter accepts sample. If there are no
	 * filtering, sample is implicitly allowed. If filters are set, but
	 * none match - reject.
	 */
	bool needs_match = false;
	for (int i = 0; i < env.allow_pid_cnt; i++) {
		if (task->pid == env.allow_pids[i])
			return true;
		needs_match = true;
	}
	for (int i = 0; i < env.allow_tid_cnt; i++) {
		if (task->tid == env.allow_tids[i])
			return true;
		needs_match = true;
	}
	for (int i = 0; i < env.allow_pname_cnt; i++) {
		if (wprof_glob_match(env.allow_pnames[i], task->pcomm))
			return true;
		needs_match = true;
	}
	for (int i = 0; i < env.allow_tname_cnt; i++) {
		if (wprof_glob_match(env.allow_tnames[i], task->comm))
			return true;
		needs_match = true;
	}
	if (env.allow_idle) {
		if (is_idle_task(task))
			return true;
		needs_match = true;
	}
	if (env.allow_kthread) {
		if (task->flags & PF_KTHREAD)
			return true;
		needs_match = true;
	}
	if (needs_match)
		return false;
	return true;
}

static void json_task(struct json_state *j, const char *key, const struct wprof_task *t)
{
	int tid = task_tid(t);

	json_subobj_start(j, key);
	if (tid)
		json_kv_int(j, "tid", tid);
	json_kv_int(j, "pid", t->pid);
	json_kv_str(j, "comm", t->comm);
	json_kv_str(j, "pcomm", t->pcomm);
	json_obj_end(j);
}

/* EV_TIMER */

static u64 ensure_timer_thread_track(const struct wprof_task *t)
{
	struct track_state *s = track_state_get_or_add(DTK_TIMER, t->tid, 0);

	if (!s->exists) {
		__emit_track_descr(s->track_id, trackid_thread(t),
				   "TIMER", s->kind, CHILD_ORDER_CHRONO, MERGE_NONE, 0);
		s->exists = true;
	}
	return s->track_id;
}

/*
 * Render a timer-sampled call stack as nested Perfetto slices.
 *
 * Each consecutive timer sample for the same thread either continues an
 * already-open slice (frame still on stack) or closes/opens slices as the
 * stack diverges. Frames are matched by func_name_stroff so that the same
 * function at different PCs is treated as the same active slice.
 */
static void emit_embed_callstack(struct worker_state *w, const struct wprof_task *t, u64 ts, u32 tr_id)
{
	struct wprof_data_hdr *hdr = w->dump_hdr;
	struct track_state *s = track_state_get_or_add(DTK_TIMER_CALLSTACK, t->tid, 0);

	if (!s->exists) {
		__emit_track_descr(s->track_id, trackid_thread(t),
				   "TIMER CALLSTACKS", s->kind, CHILD_ORDER_CHRONO, MERGE_NONE, 0);
		s->exists = true;
	}

	int old_depth = s->cs.active_depth;
	int new_depth = 0;
	u32 *new_frame_ids = NULL;
	u32 *old_frame_ids = NULL;

	if (tr_id) {
		struct wstack_trace *new_st = wstack_trace(hdr, tr_id);
		new_depth = new_st->frame_mapping_cnt;
		new_frame_ids = wstack_frame_ids(hdr, new_st);
	}
	if (s->cs.last_tr_id)
		old_frame_ids = wstack_frame_ids(hdr, wstack_trace(hdr, s->cs.last_tr_id));

	/*
	 * Treat the previous sample as consecutive only if it arrived within one
	 * timer period (plus slop for capture-time jitter); otherwise treat the
	 * current sample as a fresh start.
	 */
	const u64 slop_ns = 10000; /* 10us between timer interrupt and capture */
	bool consecutive = s->cs.last_tr_id && (ts - s->cs.last_ts) <= env.timer_period_ns + slop_ns;

	int common = 0;
	if (consecutive) {
		/* Find common prefix between old and new stacks (matched by func_name_stroff) */
		while (common < old_depth && common < new_depth) {
			u32 old_key = wstack_frame(hdr, old_frame_ids[common])->func_name_stroff;
			u32 new_key = wstack_frame(hdr, new_frame_ids[common])->func_name_stroff;
			if (old_key != new_key)
				break;
			common++;
		}
	}

	/*
	 * Close diverged slices at the previous sample's ts; open new slices at
	 * the same point for consecutive samples (no visual gap). For
	 * non-consecutive (gap too large) or first-ever samples, open at
	 * ts - period to reflect just the current sample's interval.
	 */
	u64 start_ts = consecutive ? s->cs.last_ts : clamp_ts(ts - env.timer_period_ns);
	char name_buf[512];

	/* Close diverged old slices (deepest first) */
	for (int d = old_depth - 1; d >= common; d--) {
		const struct wstack_frame *f = wstack_frame(hdr, old_frame_ids[d]);
		const char *name = format_stack_frame(hdr, f, name_buf, sizeof(name_buf), 0);
		pb_iid name_iid = emit_intern_str(&em.name_iids, name);
		emit_slice_end(s->track_id, s->cs.last_ts, iid_str(name_iid, name), IID_CAT_TIMER_CALLSTACK);
	}

	/* Open new slices (shallowest first) */
	for (int d = common; d < new_depth; d++) {
		const struct wstack_frame *f = wstack_frame(hdr, new_frame_ids[d]);
		const char *name = format_stack_frame(hdr, f, name_buf, sizeof(name_buf), 0);
		pb_iid name_iid = emit_intern_str(&em.name_iids, name);
		emit_slice_begin(s->track_id, start_ts, iid_str(name_iid, name), IID_CAT_TIMER_CALLSTACK);
	}

	s->cs.last_ts = ts;
	s->cs.last_tr_id = tr_id;
	s->cs.active_depth = new_depth;
}

/*
 * Close all open embed-callstack slices at end of trace, at the last observed
 * sample timestamp (the timer event represents the end of its slice).
 */
static void finalize_embed_callstacks(struct worker_state *w)
{
	struct wprof_data_hdr *hdr = w->dump_hdr;
	struct hashmap_entry *entry;
	int bkt;
	char name_buf[512];

	hashmap__for_each_entry(tracks, entry, bkt) {
		struct track_state *s = entry->pvalue;

		if (s->kind != DTK_TIMER_CALLSTACK)
			continue;

		u32 *frame_ids = wstack_frame_ids(hdr, wstack_trace(hdr, s->cs.last_tr_id));

		for (int d = s->cs.active_depth - 1; d >= 0; d--) {
			const struct wstack_frame *f = wstack_frame(hdr, frame_ids[d]);
			const char *name = format_stack_frame(hdr, f, name_buf, sizeof(name_buf), 0);
			pb_iid name_iid = emit_intern_str(&em.name_iids, name);
			emit_slice_end(s->track_id, s->cs.last_ts, iid_str(name_iid, name), IID_CAT_TIMER_CALLSTACK);
		}

		s->cs.active_depth = 0;
	}
}

static void emit_timer(struct worker_state *w, const struct wevent *e)
{
	struct wprof_task task = wevent_resolve_task(w->dump_hdr, e->task_id);

	emit_track_descrs(w, &task);

	int tr_id = 0;
	if (env.requested_stack_traces & ST_TIMER) {
		tr_id = e->timer.timer_stack_id;
		/* use stitched native+Python callstack when available */
		if (e->timer.pystack_id > 0)
			tr_id = e->timer.pystack_id;
	}

	if (env.emit_timer_ticks || tr_id > 0) {
		u64 track_uuid = ensure_timer_thread_track(&task);
		emit_instant(track_uuid, e->ts, IID_NAME_TIMER, IID_CAT_TIMER) {
			emit_kv_int(IID_ANNK_CPU, e->cpu);
			if (env.emit_numa)
				emit_kv_int(IID_ANNK_NUMA_NODE, e->numa_node);
			emit_callstack(w, tr_id);
		}
	}

	if (env.emit_embed_stacks)
		emit_embed_callstack(w, &task, e->ts, tr_id);
}

static void emit_timer_json(struct worker_state *w, const struct wevent *e)
{
	struct json_state *j = &js;
	struct wprof_task task = wevent_resolve_task(w->dump_hdr, e->task_id);

	if (!(env.requested_stack_traces & ST_TIMER) || e->timer.timer_stack_id <= 0)
		return;

	json_obj_start(j);
	json_kv_ts(j, "ts", e->ts - env.sess_start_ts);
	json_kv_str(j, "t", "timer");
	json_task(j, "task", &task);
	json_kv_int(j, "cpu", e->cpu);
	if (env.emit_numa)
		json_kv_int(j, "numa", e->numa_node);
	json_kv_int(j, "stack_id", e->timer.pystack_id ?: e->timer.timer_stack_id);
	json_obj_end(j);
}

static int process_timer(struct worker_state *w, const struct wevent *e)
{
	struct wprof_task task = wevent_resolve_task(w->dump_hdr, e->task_id);

	if (!should_trace_task(&task))
		return 0;

	if (env.json_path)
		emit_timer_json(w, e);
	else
		emit_timer(w, e);
	return 0;
}

/* EV_PMU_EVENT */

static u64 ensure_pmu_event_track(const struct wprof_task *t, u32 pmu_idx, const char *name)
{
	struct track_state *s = track_state_get_or_add(DTK_PMU_EVENT, t->tid, pmu_idx);

	if (!s->exists) {
		__emit_track_descr(s->track_id, trackid_thread(t),
				   name, s->kind, CHILD_ORDER_CHRONO, MERGE_NONE, 0);
		s->exists = true;
	}
	return s->track_id;
}

static void emit_pmu_event(struct worker_state *w, const struct wevent *e,
			   const struct pmu_val *st_ctrs, u64 dt_ns)
{
	struct wprof_task task = wevent_resolve_task(w->dump_hdr, e->task_id);
	/* pmu_idx is the sampled event's 0-based index (the perf_event bpf_cookie) */
	const struct pmu_event *pmu = &env.pmu_events[e->pmu_event.pmu_idx];
	const struct pmu_val *pmu_vals = wevent_pmu_vals(w->dump_hdr, e->pmu_event.pmu_vals_id);

	emit_track_descrs(w, &task);

	int tr_id = 0;
	if (env.requested_stack_traces & ST_PMU) {
		tr_id = e->pmu_event.pmu_stack_id;
		/* use stitched native+Python callstack when available */
		if (e->pmu_event.pystack_id > 0)
			tr_id = e->pmu_event.pystack_id;
	}

	u64 track_uuid = ensure_pmu_event_track(&task, e->pmu_event.pmu_idx, pmu->name);
	emit_instant(track_uuid, e->ts, iid_str(pmu->name_iid, pmu->name), IID_CAT_PMU_EVENT) {
		emit_kv_int(IID_ANNK_CPU, e->cpu);
		if (env.emit_numa)
			emit_kv_int(IID_ANNK_NUMA_NODE, e->numa_node);
		if (e->pmu_event.sample_period)
			emit_kv_int(IID_ANNK_SAMPLE_PERIOD, e->pmu_event.sample_period);
		emit_perf_counters(st_ctrs, pmu_vals, false, dt_ns);
		emit_callstack(w, tr_id);
	}
}

static void emit_pmu_event_json(struct worker_state *w, const struct wevent *e,
				const struct pmu_val *st_ctrs, u64 dt_ns)
{
	struct json_state *j = &js;
	struct wprof_task task = wevent_resolve_task(w->dump_hdr, e->task_id);
	const struct pmu_val *pmu_vals = wevent_pmu_vals(w->dump_hdr, e->pmu_event.pmu_vals_id);

	json_obj_start(j);
	json_kv_ts(j, "ts", e->ts - env.sess_start_ts);
	json_kv_str(j, "t", "pmu_event");
	json_task(j, "task", &task);
	json_kv_int(j, "cpu", e->cpu);
	if (env.emit_numa)
		json_kv_int(j, "numa", e->numa_node);
	json_kv_str(j, "pmu", env.pmu_events[e->pmu_event.pmu_idx].name);
	if (e->pmu_event.sample_period)
		json_kv_int(j, "sample_period", e->pmu_event.sample_period);
	if ((env.requested_stack_traces & ST_PMU) && e->pmu_event.pmu_stack_id > 0)
		json_kv_int(j, "stack_id", e->pmu_event.pystack_id ?: e->pmu_event.pmu_stack_id);
	json_pmu_counters(j, st_ctrs, pmu_vals, false, dt_ns);
	json_obj_end(j);
}

static int process_pmu_event(struct worker_state *w, const struct wevent *e)
{
	struct wprof_task task = wevent_resolve_task(w->dump_hdr, e->task_id);

	if (!should_trace_task(&task))
		return 0;

	/*
	 * Counters are captured as absolute per-CPU values; report the delta since
	 * the previous sample of this -Spmu= trigger on this CPU. The first sample
	 * per (trigger, cpu) has no baseline yet, so it emits no counter values.
	 */
	struct pmu_val *prev = NULL;
	bool *seen = NULL;
	u64 *prev_ts = NULL, dt_ns = 0;
	const struct pmu_val *st_ctrs = NULL;
	if (env.pmu_real_cnt) {
		size_t cell = e->pmu_event.pmu_idx * env.stats->cpu_cnt + e->cpu;

		prev = &pmu_cpu_val[cell * env.pmu_real_cnt];
		seen = &pmu_cpu_val_seen[cell];
		prev_ts = &pmu_cpu_val_ts[cell];
		st_ctrs = *seen ? prev : NULL;
		dt_ns = *seen ? e->ts - *prev_ts : 0;
	}

	if (env.json_path)
		emit_pmu_event_json(w, e, st_ctrs, dt_ns);
	else
		emit_pmu_event(w, e, st_ctrs, dt_ns);

	if (env.pmu_real_cnt) {
		memcpy(prev, wevent_pmu_vals(w->dump_hdr, e->pmu_event.pmu_vals_id),
		       env.pmu_real_cnt * sizeof(struct pmu_val));
		*prev_ts = e->ts;
		*seen = true;
	}
	return 0;
}

static void flush_ftrace_bundle(struct worker_state *w, int cpu)
{
	struct ftrace_cpu_bundle *bundle = &w->ftrace_bundles[cpu];
	struct ftrace_event_buffer *buf = &bundle->buffer;

	if (buf->cnt == 0)
		return;

	wpb_emit_ftrace_bundle(w->wpb_writer, cpu, buf->events, buf->cnt);

	ftrace_buffer_reset(buf);
}

static struct ftrace_cpu_bundle *ftrace_get_bundle(struct worker_state *w, int cpu)
{
	if (cpu >= w->ftrace_bundle_cnt) {

		w->ftrace_bundles = realloc(w->ftrace_bundles, (cpu + 1) * sizeof(*w->ftrace_bundles));
		for (int i = w->ftrace_bundle_cnt; i <= cpu; i++)
			ftrace_buffer_init(&w->ftrace_bundles[i].buffer);
		w->ftrace_bundle_cnt = cpu + 1;
	}

	return &w->ftrace_bundles[cpu];
}

static struct wpb_ftrace_event *add_ftrace_event(struct worker_state *w, int cpu, u64 ts, u32 pid)
{
	struct ftrace_cpu_bundle *bundle = ftrace_get_bundle(w, cpu);
	struct ftrace_event_buffer *buf = &bundle->buffer;

	if (buf->cnt >= MAX_FTRACE_EVENTS_PER_BUNDLE)
		flush_ftrace_bundle(w, cpu);

	struct wpb_ftrace_event *ev = ftrace_buffer_add(buf);

	ev->timestamp = ts - env.sess_start_ts;
	ev->pid = pid;

	return ev;
}

/* EV_SWITCH */
struct switch_ctx {
	bool trace_waker, trace_prev, trace_next;
	bool has_waking;
	u64 waking_ts;
	u32 waker_task_id;
	u16 waker_cpu;
	u16 waker_numa_node;
	enum waking_flags waking_flags;

	struct task_state *prev_st;
	enum wprof_task_run_state prev_state;
	const char *prev_name;
	pb_iid prev_name_iid;
	bool prev_renamed;
	bool prev_fake_begin;
	const struct pmu_val *prev_oncpu_ctrs;
	u64 prev_oncpu_ts;
	const struct pmu_val *pmu_vals;

	struct task_state *next_st;
	u64 next_offcpu_dur_ns;
	enum wprof_task_run_state next_state;
};

static void emit_switch(struct worker_state *w, const struct wevent *e, struct switch_ctx *s)
{
	struct wprof_data_hdr *hdr = w->dump_hdr;
	struct wprof_task task = wevent_resolve_task(hdr, e->task_id);
	struct wprof_task next = wevent_resolve_task(hdr, e->swtch.next_task_id);
	struct wprof_task waker = wevent_resolve_task(hdr, s->waker_task_id);
	enum flow_kind waking_flow = s->waking_flags == WF_PREEMPTED ? FLOW_PREEMPT : FLOW_WAKE;

	/*
	 * Preemptor side: prev (task) was preempted -- went off-CPU still runnable
	 * -- by next; render on next's timeline at the switch. Real wakeups render
	 * their waker instant at EV_WAKING instead. The matching preemptee instant
	 * is rendered at prev's next switch-in, paired by flow id. The idle task is
	 * always runnable, so exclude it -- it is never actually preempted.
	 */
	if (s->trace_next && !is_idle_task(&task) && s->prev_state == WTRS_PREEMPTED) {
		emit_track_descrs(w, &next);

		emit_instant(trackid_thread(&next), e->ts, IID_NAME_PREEMPTOR, IID_CAT_PREEMPTOR) {
			emit_kv_int(IID_ANNK_CPU, e->cpu);
			if (env.emit_numa)
				emit_kv_int(IID_ANNK_NUMA_NODE, e->numa_node);

			emit_kv_str(IID_ANNK_WAKEE,
				    iid_str(emit_intern_str(&em.annv_iids, task.comm), task.comm));
			if (env.emit_tidpid) {
				emit_kv_int(IID_ANNK_WAKEE_TID, task_tid(&task));
				emit_kv_int(IID_ANNK_WAKEE_PID, task.pid);
			}

			emit_flow_id2(FLOW_PREEMPT, e->ts, task_tid(&task));
		}
	}

	if (!s->trace_prev)
		goto skip_prev_task;

	emit_track_descrs(w, &task);

	/* We are about to emit SLICE_END without corresponding SLICE_BEGIN ever being emitted;
	 * normally, Perfetto will just skip such SLICE_END and won't render anything, which is
	 * annoying and confusing. We want to avoid this, so we'll emit a fake SLICE_BEGIN with
	 * fake timestamp ZERO.
	 */
	if (s->prev_fake_begin) {
		emit_slice_begin(trackid_thread(&task),
				 env.sess_start_ts,
				 iid_str(s->prev_name_iid, s->prev_name), IID_CAT_ONCPU) {
			emit_kv_int(IID_ANNK_CPU, e->cpu);
			if (env.emit_numa)
				emit_kv_int(IID_ANNK_NUMA_NODE, e->numa_node);
		}
	}

	emit_slice_end(trackid_thread(&task),
		       e->ts, iid_str(s->prev_name_iid, s->prev_name), IID_CAT_ONCPU) {
		emit_kv_int(IID_ANNK_CPU, e->cpu);
		if (env.emit_numa)
			emit_kv_int(IID_ANNK_NUMA_NODE, e->numa_node);

		/* IDLE threads always go off-cpu to run something else */
		if (!is_idle_task(&task))
			emit_kv_str(IID_ANNK_OFFCPU_REASON, task_state_ann_iid(s->prev_state));

		emit_kv_str(IID_ANNK_SWITCH_TO,
			    iid_str(emit_intern_str(&em.annv_iids, next.comm), next.comm));
		if (env.emit_tidpid) {
			emit_kv_int(IID_ANNK_SWITCH_TO_TID, task_tid(&next));
			emit_kv_int(IID_ANNK_SWITCH_TO_PID, next.pid);
		}

		emit_perf_counters(s->prev_oncpu_ctrs, s->pmu_vals, false /* !diffs */,
				   s->prev_oncpu_ts ? e->ts - s->prev_oncpu_ts : 0);

		if (s->prev_renamed)
			emit_kv_str(IID_ANNK_RENAMED_TO, iid_str(emit_intern_str(&em.annv_iids, task.comm), task.comm));

		if (env.requested_stack_traces & ST_OFFCPU) {
			/* use stitched native+Python callstack when available */
			u32 stack_id = e->swtch.pystack_id > 0 ? e->swtch.pystack_id : e->swtch.offcpu_stack_id;
			emit_callstack(w, stack_id);
		}
	}

skip_prev_task:
	if (!s->trace_next)
		goto skip_next_task;

	emit_track_descrs(w, &next);

	if (!s->has_waking)
		goto skip_waking;

	if (is_ts_in_range(s->waking_ts)/* && s->waker_cpu != e->cpu*/) {
		/* event on wakee's timeline */
		pb_iid wakee_ev_name, wakee_ev_cat;
		if (s->waking_flags == WF_PREEMPTED) {
			wakee_ev_name = IID_NAME_PREEMPTEE;
			wakee_ev_cat = IID_CAT_PREEMPTEE;
		} else if (s->waking_flags == WF_WOKEN) {
			wakee_ev_name = IID_NAME_WAKEE;
			wakee_ev_cat = IID_CAT_WAKEE;
		} else if (s->waking_flags == WF_WOKEN_NEW) {
			wakee_ev_name = IID_NAME_WAKEE_NEW;
			wakee_ev_cat = IID_CAT_WAKEE_NEW;
		} else {
			wakee_ev_name = IID_NAME_WAKEE_UNKN;
			wakee_ev_cat = IID_CAT_WAKEE_UNKN;
		}
		emit_instant(trackid_thread(&next),
			     s->waking_ts, wakee_ev_name, wakee_ev_cat) {
			emit_kv_int(IID_ANNK_CPU, e->cpu);
			if (env.emit_numa)
				emit_kv_int(IID_ANNK_NUMA_NODE, e->numa_node);

			emit_flow_id2(waking_flow, s->waking_ts, task_tid(&next));
		}
	}

skip_waking:
	emit_slice_begin(trackid_thread(&next),
			 e->ts, iid_str(s->next_st->name_iid, next.comm), IID_CAT_ONCPU) {
		emit_kv_int(IID_ANNK_CPU, e->cpu);
		if (env.emit_numa)
			emit_kv_int(IID_ANNK_NUMA_NODE, e->numa_node);

		if (s->next_offcpu_dur_ns)
			emit_kv_float(IID_ANNK_OFFCPU_DUR_US, "%.3lf", s->next_offcpu_dur_ns / 1000.0);

		if (s->has_waking) {
			emit_kv_str(IID_ANNK_WAKER,
				    iid_str(emit_intern_str(&em.annv_iids, waker.comm), waker.comm));
			if (env.emit_tidpid) {
				emit_kv_int(IID_ANNK_WAKER_TID, task_tid(&waker));
				emit_kv_int(IID_ANNK_WAKER_PID, waker.pid);
			}
			emit_kv_str(IID_ANNK_WAKING_REASON,
				    IID_ANNV_WAKING_REASON + wreason_enum(s->waking_flags));
			emit_kv_int(IID_ANNK_WAKER_CPU, s->waker_cpu);
			if (env.emit_numa)
				emit_kv_int(IID_ANNK_WAKER_NUMA_NODE, s->waker_numa_node);
			emit_kv_float(IID_ANNK_WAKING_DELAY_US, "%.3lf", (e->ts - s->waking_ts) / 1000.0);
		}

		if (env.emit_sched_extras && s->next_st->compound_delay_ns) {
			emit_kv_float(IID_ANNK_COMPOUND_DELAY_US, "%.3lf", s->next_st->compound_delay_ns / 1000.0);
			emit_kv_int(IID_ANNK_COMPOUND_CHAIN_LEN, s->next_st->compound_chain_len);
		}

		emit_kv_str(IID_ANNK_SWITCH_FROM,
			    iid_str(emit_intern_str(&em.annv_iids, task.comm), task.comm));
		if (env.emit_tidpid) {
			emit_kv_int(IID_ANNK_SWITCH_FROM_TID, task_tid(&task));
			emit_kv_int(IID_ANNK_SWITCH_FROM_PID, task.pid);
		}

		if (env.capture_scx && e->swtch.next_task_scx_layer_id >= 0) {
			emit_kv_int(IID_ANNK_SCX_LAYER_ID, e->swtch.next_task_scx_layer_id);
			emit_kv_int(IID_ANNK_SCX_DSQ_ID, e->swtch.next_task_scx_dsq_id);
		}

		if (s->has_waking && is_ts_in_range(s->waking_ts))
			emit_flow_id2(waking_flow, s->waking_ts, task_tid(&next));
	}

skip_next_task:
	if (!env.emit_sched_view)
		goto skip_sched_view;

	if (s->trace_prev || s->trace_next) {
		struct wpb_ftrace_event *fev = add_ftrace_event(w, e->cpu, e->ts, task_tid(&task));

		fev->kind = WPB_FTRACE_SCHED_SWITCH;
		fev->prev_comm = is_idle_task(&task) ? wpb_no_str() : wpb_str_from_cstr(0, task.comm);
		fev->prev_pid = task_tid(&task);
		fev->prev_prio = e->swtch.prev_prio;
		fev->prev_state = task_state_to_ftrace(e->swtch.prev_task_state);
		fev->next_comm = is_idle_task(&next) ? wpb_no_str() : wpb_str_from_cstr(0, next.comm);
		fev->next_pid = task_tid(&next);
		fev->next_prio = e->swtch.next_prio;
	}

skip_sched_view:
	;
}

static void emit_switch_json(struct worker_state *w, const struct wevent *e, struct switch_ctx *s)
{
	struct json_state *j = &js;
	struct wprof_data_hdr *hdr = w->dump_hdr;
	struct wprof_task task = wevent_resolve_task(hdr, e->task_id);
	struct wprof_task next = wevent_resolve_task(hdr, e->swtch.next_task_id);
	struct wprof_task waker = wevent_resolve_task(hdr, s->waker_task_id);

	json_obj_start(j);
	json_kv_ts(j, "ts", e->ts - env.sess_start_ts);
	json_kv_str(j, "t", "switch");
	json_task(j, "prev", &task);
	json_task(j, "next", &next);
	json_kv_int(j, "cpu", e->cpu);
	if (env.emit_numa)
		json_kv_int(j, "numa", e->numa_node);
	json_kv_str(j, "prev_state", task_state_str(s->prev_state));
	json_kv_int(j, "prev_prio", e->swtch.prev_prio);
	json_kv_int(j, "next_prio", e->swtch.next_prio);
	if (s->has_waking) {
		if (is_ts_in_range(s->waking_ts))
			json_kv_ts(j, "waking_ts", s->waking_ts - env.sess_start_ts);
		json_kv_str(j, "waking_reason", wreason_str(s->waking_flags));
		json_task(j, "waker", &waker);
		json_kv_int(j, "waking_cpu", s->waker_cpu);
	}
	if (s->next_offcpu_dur_ns) {
		json_kv_ts(j, "offcpu_dur", s->next_offcpu_dur_ns);
		json_kv_str(j, "next_state", task_state_str(s->next_state));
	}
	if ((env.requested_stack_traces & ST_OFFCPU) && e->swtch.offcpu_stack_id > 0)
		json_kv_int(j, "offcpu_stack_id", e->swtch.pystack_id ?: e->swtch.offcpu_stack_id);
	if (s->next_st && s->next_st->compound_delay_ns) {
		json_kv_ts(j, "compound_delay", s->next_st->compound_delay_ns);
		json_kv_int(j, "compound_chain_len", s->next_st->compound_chain_len);
	}
	json_pmu_counters(j, s->prev_oncpu_ctrs, s->pmu_vals, false,
			  s->prev_oncpu_ts ? e->ts - s->prev_oncpu_ts : 0);
	json_obj_end(j);
}

static int process_switch(struct worker_state *w, const struct wevent *e)
{
	if (!env.capture_sched)
		return 0;

	struct wprof_data_hdr *hdr = w->dump_hdr;
	struct wprof_task task = wevent_resolve_task(hdr, e->task_id);
	struct wprof_task next = wevent_resolve_task(hdr, e->swtch.next_task_id);

	struct switch_ctx s = {
		.trace_prev = should_trace_task(&task),
		.trace_next = should_trace_task(&next),
		.prev_state = classify_task_state(e->swtch.prev_task_state),
		.next_state = classify_task_state(e->swtch.last_next_task_state),
	};

	/*
	 * Waker/wakee lands on the wakee's task_state -- from EV_WAKING for real
	 * wakeups (gated by -f wakeup), or recorded below on the preemptee at
	 * switch-out for preemption. Either way it's consumed here on switch-in.
	 */
	struct task_state *next_st = task_state_try_get(w, &next);
	if (next_st && next_st->waking_ts != 0) {
		s.has_waking = true;
		s.waking_ts = next_st->waking_ts;
		s.waker_task_id = next_st->waker_task_id;
		s.waker_cpu = next_st->waker_cpu;
		s.waker_numa_node = next_st->waker_numa_node;
		s.waking_flags = next_st->waking_flags;
		next_st->waking_ts = 0;
		next_st->waker_task_id = 0;
		next_st->waker_cpu = 0;
		next_st->waker_numa_node = 0;
		next_st->waking_flags = 0;
	}

	struct wprof_task waker = wevent_resolve_task(hdr, s.waker_task_id);
	s.trace_waker = s.has_waking && is_ts_in_range(s.waking_ts) && should_trace_task(&waker);

	struct task_state *waker_st = NULL;
	if (s.trace_waker)
		waker_st = task_state(w, &waker);

	if (s.trace_prev) {
		s.prev_st = task_state(w, &task);
		/* take into account task rename for switched-out task to maintain consistently named trace slice */
		s.prev_name = s.prev_st->rename_ts ? s.prev_st->old_comm : s.prev_st->comm;
		s.prev_name_iid = s.prev_st->rename_ts ? s.prev_st->old_name_iid : s.prev_st->name_iid;
		s.prev_renamed = s.prev_st->rename_ts != 0;
		s.prev_fake_begin = s.prev_st->oncpu_ts == 0;
		s.prev_oncpu_ctrs = s.prev_st->oncpu_ctrs;
		s.prev_oncpu_ts = s.prev_st->oncpu_ts;
		s.pmu_vals = wevent_pmu_vals(hdr, e->swtch.pmu_vals_id);

		if (s.prev_st->req_task_set_ts)
			req_task_oncpu_end(s.prev_st, s.pmu_vals, e->ts);

		s.prev_st->rename_ts = 0;
		s.prev_st->oncpu_ctrs = NULL;
		s.prev_st->oncpu_ts = 0;
		s.prev_st->offcpu_ts = e->ts;
		s.prev_st->run_state = s.prev_state;

		/* record preemption on the preemptee (waker = next); consumed at its switch-in */
		if (s.prev_state == WTRS_PREEMPTED && !is_idle_task(&task) && s.prev_st->waking_ts == 0) {
			s.prev_st->waking_ts = e->ts;
			s.prev_st->waker_task_id = e->swtch.next_task_id;
			s.prev_st->waker_cpu = e->cpu;
			s.prev_st->waker_numa_node = e->numa_node;
			s.prev_st->waking_flags = WF_PREEMPTED;
		}
	}

	if (s.trace_next) {
		s.next_st = task_state(w, &next);
		s.next_st->oncpu_ctrs = wevent_pmu_vals(hdr, e->swtch.pmu_vals_id);
		s.next_st->oncpu_ts = e->ts;

		if (s.next_st->req_task_set_ts)
			req_task_oncpu_start(s.next_st, s.next_st->oncpu_ctrs, e->ts);

		s.next_offcpu_dur_ns = s.next_st->offcpu_ts ? e->ts - s.next_st->offcpu_ts : e->ts - env.sess_start_ts;
		s.next_st->offcpu_ts = 0;

		if (s.has_waking) {
			if (s.waking_flags == WF_PREEMPTED) {
				/*
				 * for preemption case, we just accummulate preempted time,
				 * without paying attention to compound delay of our preemptor
				 */
				s.next_st->compound_delay_ns += e->ts - s.waking_ts;
				s.next_st->compound_chain_len += 1;
			} else {
				/*
				 * for non-preemption, we "inherit" our waker's compound chain
				 * and delay, and add our own wakeup delay to it to keep the
				 * chain going
				 */
				s.next_st->compound_delay_ns = e->ts - s.waking_ts;
				s.next_st->compound_chain_len = 1;

				s.next_st->compound_delay_ns += waker_st ? waker_st->compound_delay_ns : 0;
				s.next_st->compound_chain_len += waker_st ? waker_st->compound_chain_len : 0;
			}
		}

		s.next_st->run_state = WTRS_RUNNING;
	}

	if (env.json_path) {
		if (s.trace_prev || s.trace_next)
			emit_switch_json(w, e, &s);
	} else {
		emit_switch(w, e, &s);
	}
	return 0;
}

/* EV_FORK */
static void emit_fork(struct worker_state *w, const struct wevent *e)
{
	struct wprof_data_hdr *hdr = w->dump_hdr;
	struct wprof_task task = wevent_resolve_task(hdr, e->task_id);
	struct wprof_task child = wevent_resolve_task(hdr, e->fork.child_task_id);

	if (should_trace_task(&task)) {
		emit_track_descrs(w, &task);

		emit_instant(trackid_thread(&task), e->ts, IID_NAME_FORKING, IID_CAT_FORKING) {
			emit_kv_int(IID_ANNK_CPU, e->cpu);
			if (env.emit_numa)
				emit_kv_int(IID_ANNK_NUMA_NODE, e->numa_node);

			emit_kv_str(IID_ANNK_FORKED_INTO,
				    iid_str(emit_intern_str(&em.annv_iids, child.comm), child.comm));
			emit_flow_id2(FLOW_FORK, e->ts, task_tid(&child));
			if (env.emit_tidpid) {
				emit_kv_int(IID_ANNK_FORKED_INTO_TID, task_tid(&child));
				emit_kv_int(IID_ANNK_FORKED_INTO_PID, child.pid);
			}
		}
	}

	if (should_trace_task(&child)) {
		emit_track_descrs(w, &child);

		emit_instant(trackid_thread(&child), e->ts, IID_NAME_FORKED, IID_CAT_FORKED) {
			emit_kv_int(IID_ANNK_CPU, e->cpu);
			if (env.emit_numa)
				emit_kv_int(IID_ANNK_NUMA_NODE, e->numa_node);

			emit_kv_str(IID_ANNK_FORKED_FROM,
				    iid_str(emit_intern_str(&em.annv_iids, task.comm), task.comm));
			emit_flow_id2(FLOW_FORK, e->ts, task_tid(&child));
			if (env.emit_tidpid) {
				emit_kv_int(IID_ANNK_FORKED_FROM_TID, task_tid(&task));
				emit_kv_int(IID_ANNK_FORKED_FROM_PID, task.pid);
			}
		}
	}
}

static void emit_fork_json(struct worker_state *w, const struct wevent *e)
{
	struct json_state *j = &js;
	struct wprof_data_hdr *hdr = w->dump_hdr;
	struct wprof_task task = wevent_resolve_task(hdr, e->task_id);
	struct wprof_task child = wevent_resolve_task(hdr, e->fork.child_task_id);

	json_obj_start(j);
	json_kv_ts(j, "ts", e->ts - env.sess_start_ts);
	json_kv_str(j, "t", "fork");
	json_task(j, "task", &task);
	json_task(j, "child", &child);
	json_kv_int(j, "cpu", e->cpu);
	if (env.emit_numa)
		json_kv_int(j, "numa", e->numa_node);
	json_obj_end(j);
}

static int process_fork(struct worker_state *w, const struct wevent *e)
{
	if (!env.capture_task_life)
		return 0;

	struct wprof_data_hdr *hdr = w->dump_hdr;
	struct wprof_task task = wevent_resolve_task(hdr, e->task_id);
	struct wprof_task child = wevent_resolve_task(hdr, e->fork.child_task_id);

	if (!should_trace_task(&task) && !should_trace_task(&child))
		return 0;

	if (env.json_path)
		emit_fork_json(w, e);
	else
		emit_fork(w, e);
	return 0;
}

/* EV_EXEC */
static void emit_exec(struct worker_state *w, const struct wevent *e)
{
	struct wprof_data_hdr *hdr = w->dump_hdr;
	struct wprof_task task = wevent_resolve_task(hdr, e->task_id);

	emit_track_descrs(w, &task);

	emit_instant(trackid_thread(&task), e->ts, IID_NAME_EXEC, IID_CAT_EXEC) {
		emit_kv_int(IID_ANNK_CPU, e->cpu);
		if (env.emit_numa)
			emit_kv_int(IID_ANNK_NUMA_NODE, e->numa_node);

		const char *fname = wevent_str(hdr, e->exec.filename_stroff);
		emit_kv_str(IID_ANNK_FILENAME, iid_str(emit_intern_str(&em.annv_iids, fname), fname));
		if (task.tid != e->exec.old_tid)
			emit_kv_int(IID_ANNK_TID_CHANGED_FROM, e->exec.old_tid);
	}
}

static void emit_exec_json(struct worker_state *w, const struct wevent *e)
{
	struct json_state *j = &js;
	struct wprof_data_hdr *hdr = w->dump_hdr;
	struct wprof_task task = wevent_resolve_task(hdr, e->task_id);

	json_obj_start(j);
	json_kv_ts(j, "ts", e->ts - env.sess_start_ts);
	json_kv_str(j, "t", "exec");
	json_task(j, "task", &task);
	json_kv_int(j, "cpu", e->cpu);
	if (env.emit_numa)
		json_kv_int(j, "numa", e->numa_node);
	json_kv_str(j, "filename", wevent_str(hdr, e->exec.filename_stroff));
	if (task.tid != e->exec.old_tid)
		json_kv_int(j, "old_tid", e->exec.old_tid);
	json_obj_end(j);
}

static int process_exec(struct worker_state *w, const struct wevent *e)
{
	if (!env.capture_task_life)
		return 0;

	struct wprof_task task = wevent_resolve_task(w->dump_hdr, e->task_id);

	if (!should_trace_task(&task))
		return 0;

	if (env.json_path)
		emit_exec_json(w, e);
	else
		emit_exec(w, e);
	return 0;
}

/* EV_TASK_RENAME */
static void emit_task_rename(struct worker_state *w, const struct wevent *e)
{
	struct wprof_data_hdr *hdr = w->dump_hdr;
	struct wprof_task task = wevent_resolve_task(hdr, e->task_id);
	const char *new_comm = wevent_str(hdr, e->rename.new_comm_stroff);

	emit_track_descrs(w, &task);
	u64 track = trackid_thread(&task);

	emit_instant(track, e->ts, IID_NAME_RENAME, IID_CAT_RENAME) {
		emit_kv_int(IID_ANNK_CPU, e->cpu);
		if (env.emit_numa)
			emit_kv_int(IID_ANNK_NUMA_NODE, e->numa_node);

		emit_kv_str(IID_ANNK_OLD_NAME, iid_str(emit_intern_str(&em.annv_iids, task.comm), task.comm));
		emit_kv_str(IID_ANNK_NEW_NAME, iid_str(emit_intern_str(&em.annv_iids, new_comm), new_comm));
	}

	emit_thread_track_descr(&task, new_comm);
	emit_track_descr(track, trackid_thread_meta(&task), new_comm, TK_THREAD);
}

static void emit_task_rename_json(struct worker_state *w, const struct wevent *e)
{
	struct json_state *j = &js;
	struct wprof_data_hdr *hdr = w->dump_hdr;
	struct wprof_task task = wevent_resolve_task(hdr, e->task_id);
	const char *new_comm = wevent_str(hdr, e->rename.new_comm_stroff);

	json_obj_start(j);
	json_kv_ts(j, "ts", e->ts - env.sess_start_ts);
	json_kv_str(j, "t", "task_rename");
	json_subobj_start(j, "task");
		if (task_tid(&task))
			json_kv_int(j, "tid", task_tid(&task));
		json_kv_int(j, "pid", task.pid);
		json_kv_str(j, "old_comm", task.comm);
		json_kv_str(j, "comm", new_comm);
	json_obj_end(j);
	json_kv_int(j, "cpu", e->cpu);
	if (env.emit_numa)
		json_kv_int(j, "numa", e->numa_node);
	json_obj_end(j);
}

static int process_task_rename(struct worker_state *w, const struct wevent *e)
{
	struct wprof_data_hdr *hdr = w->dump_hdr;
	struct wprof_task task = wevent_resolve_task(hdr, e->task_id);
	struct task_state *st;

	if (!should_trace_task(&task))
		return 0;

	/* JSON output carries no per-task render state to maintain */
	if (env.json_path) {
		if (env.capture_task_life)
			emit_task_rename_json(w, e);
		return 0;
	}

	if (!env.capture_task_life)
		goto skip_emit;

	emit_task_rename(w, e);

skip_emit:
	/*
	 * Always track the rename so context-switch slices stay correctly named,
	 * even when the RENAME event itself is suppressed.
	 */
	st = task_state(w, &task);

	if (st->rename_ts == 0) {
		wprof_strlcpy(st->old_comm, task.comm, sizeof(st->old_comm));
		st->rename_ts = e->ts;
		st->old_name_iid = st->name_iid;
	}

	const char *new_comm = wevent_str(hdr, e->rename.new_comm_stroff);
	wprof_strlcpy(st->comm, new_comm, sizeof(st->comm));

	st->name_iid = emit_intern_str(&em.name_iids, new_comm);

	return 0;
}

/* EV_TASK_EXIT */
static void emit_task_exit(struct worker_state *w, const struct wevent *e)
{
	struct wprof_task task = wevent_resolve_task(w->dump_hdr, e->task_id);

	emit_track_descrs(w, &task);

	emit_instant(trackid_thread(&task), e->ts, IID_NAME_EXIT, IID_CAT_EXIT) {
		emit_kv_int(IID_ANNK_CPU, e->cpu);
		if (env.emit_numa)
			emit_kv_int(IID_ANNK_NUMA_NODE, e->numa_node);
	}
}

static void emit_task_exit_json(struct worker_state *w, const struct wevent *e)
{
	struct json_state *j = &js;
	struct wprof_task task = wevent_resolve_task(w->dump_hdr, e->task_id);

	json_obj_start(j);
	json_kv_ts(j, "ts", e->ts - env.sess_start_ts);
	json_kv_str(j, "t", "task_exit");
	json_task(j, "task", &task);
	json_kv_int(j, "cpu", e->cpu);
	if (env.emit_numa)
		json_kv_int(j, "numa", e->numa_node);
	json_obj_end(j);
}

static int process_task_exit(struct worker_state *w, const struct wevent *e)
{
	if (!env.capture_task_life)
		return 0;

	struct wprof_task task = wevent_resolve_task(w->dump_hdr, e->task_id);

	if (!should_trace_task(&task))
		return 0;

	if (env.json_path)
		emit_task_exit_json(w, e);
	else
		emit_task_exit(w, e);
	/* we still might be getting task events, too early to delete the state */
	return 0;
}

/* EV_TASK_FREE */
static void emit_task_free(struct worker_state *w, const struct wevent *e)
{
	struct wprof_task task = wevent_resolve_task(w->dump_hdr, e->task_id);

	emit_track_descrs(w, &task);

	emit_instant(trackid_thread(&task), e->ts, IID_NAME_FREE, IID_CAT_FREE) {
		emit_kv_int(IID_ANNK_CPU, e->cpu);
		if (env.emit_numa)
			emit_kv_int(IID_ANNK_NUMA_NODE, e->numa_node);
	}
}

static void emit_task_free_json(struct worker_state *w, const struct wevent *e)
{
	struct json_state *j = &js;
	struct wprof_task task = wevent_resolve_task(w->dump_hdr, e->task_id);

	json_obj_start(j);
	json_kv_ts(j, "ts", e->ts - env.sess_start_ts);
	json_kv_str(j, "t", "task_free");
	json_task(j, "task", &task);
	json_kv_int(j, "cpu", e->cpu);
	if (env.emit_numa)
		json_kv_int(j, "numa", e->numa_node);
	json_obj_end(j);
}

static int process_task_free(struct worker_state *w, const struct wevent *e)
{
	struct wprof_task task = wevent_resolve_task(w->dump_hdr, e->task_id);

	if (!env.capture_task_life)
		goto skip_emit;

	if (!should_trace_task(&task))
		goto skip_emit;

	if (env.json_path)
		emit_task_free_json(w, e);
	else
		emit_task_free(w, e);

skip_emit:
	/* always release the render state, even when the FREE event is suppressed */
	task_state_delete(&task);

	return 0;
}

/* EV_WAKING / EV_WAKEUP_NEW (identical layout, distinguished by waking flag) */
static void emit_waking(struct worker_state *w, const struct wevent *e, enum waking_flags flags)
{
	struct wprof_data_hdr *hdr = w->dump_hdr;
	struct wprof_task task = wevent_resolve_task(hdr, e->task_id);	/* the waker */
	struct wprof_task wakee = wevent_resolve_task(hdr, e->waking.wakee_task_id);

	emit_track_descrs(w, &task);
	if (should_trace_task(&wakee))
		emit_track_descrs(w, &wakee);

	/*
	 * Waker instant on the waker's timeline at wake time; its flow id (the wake
	 * timestamp) pairs it with the wakee side rendered at that thread's
	 * switch-in. Preemption has no EV_WAKING and is rendered at the switch
	 * instead (see emit_switch).
	 */
	int tr_id = (env.requested_stack_traces & ST_WAKER) ? e->waking.waker_stack_id : 0;
	pb_iid name = flags == WF_WOKEN_NEW ? IID_NAME_WAKER_NEW : IID_NAME_WAKER;
	pb_iid cat = flags == WF_WOKEN_NEW ? IID_CAT_WAKER_NEW : IID_CAT_WAKER;

	emit_instant(trackid_thread(&task), e->ts, name, cat) {
		emit_kv_int(IID_ANNK_CPU, e->cpu);
		if (env.emit_numa)
			emit_kv_int(IID_ANNK_NUMA_NODE, e->numa_node);
		emit_kv_str(IID_ANNK_WAKEE, iid_str(emit_intern_str(&em.annv_iids, wakee.comm), wakee.comm));
		if (env.emit_tidpid) {
			emit_kv_int(IID_ANNK_WAKEE_TID, task_tid(&wakee));
			emit_kv_int(IID_ANNK_WAKEE_PID, wakee.pid);
		}
		if (e->waking.flags & WTF_IRQ_CTX_MASK)
			emit_kv_str(IID_ANNK_IRQ_CTX, IID_ANNV_IRQ_CTX + wirqctx_enum(e->waking.flags));
		emit_flow_id2(FLOW_WAKE, e->ts, task_tid(&wakee));
		emit_callstack(w, tr_id);
	}
}

static void emit_waking_json(struct worker_state *w, const struct wevent *e, enum waking_flags flags)
{
	struct json_state *j = &js;
	struct wprof_data_hdr *hdr = w->dump_hdr;
	struct wprof_task task = wevent_resolve_task(hdr, e->task_id);	/* the waker */
	struct wprof_task wakee = wevent_resolve_task(hdr, e->waking.wakee_task_id);

	json_obj_start(j);
	json_kv_ts(j, "ts", e->ts - env.sess_start_ts);
	json_kv_str(j, "t", flags == WF_WOKEN_NEW ? "wakeup_new" : "waking");
	json_task(j, "waker", &task);
	json_task(j, "wakee", &wakee);
	json_kv_int(j, "cpu", e->cpu);
	if (env.emit_numa)
		json_kv_int(j, "numa", e->numa_node);
	if (e->waking.flags & WTF_IRQ_CTX_MASK)
		json_kv_str(j, "irq_ctx", wirqctx_str(e->waking.flags));
	if ((env.requested_stack_traces & ST_WAKER) && e->waking.waker_stack_id > 0)
		json_kv_int(j, "waker_stack_id", e->waking.waker_stack_id);
	json_obj_end(j);
}

static int process_waking(struct worker_state *w, const struct wevent *e)
{
	if (!env.capture_wakeup)
		return 0;

	enum waking_flags flags = e->kind == EV_WAKEUP_NEW ? WF_WOKEN_NEW : WF_WOKEN;
	struct wprof_data_hdr *hdr = w->dump_hdr;
	struct wprof_task wakee = wevent_resolve_task(hdr, e->waking.wakee_task_id);
	bool trace_wakee = should_trace_task(&wakee);

	/* track first wake per off-cpu period on the wakee; consumed at its switch-in */
	if (!trace_wakee)
		goto emit;

	struct task_state *wakee_st = task_state(w, &wakee);
	if (wakee_st->waking_ts == 0) {
		wakee_st->waking_ts = e->ts;
		wakee_st->waker_task_id = e->task_id;
		wakee_st->waker_cpu = e->cpu;
		wakee_st->waker_numa_node = e->numa_node;
		wakee_st->waking_flags = flags;
	}

emit:
	;
	struct wprof_task task = wevent_resolve_task(hdr, e->task_id);
	bool trace_waker = should_trace_task(&task);

	if (!env.json_path && env.emit_sched_view && trace_wakee && trace_waker && is_ts_in_range(e->ts)) {
		struct wpb_ftrace_event *fev = add_ftrace_event(w, e->cpu, e->ts, task_tid(&task));

		fev->kind = flags == WF_WOKEN_NEW ? WPB_FTRACE_SCHED_WAKEUP_NEW : WPB_FTRACE_SCHED_WAKING;
		fev->comm = wpb_str_from_cstr(0, wakee.comm);
		fev->event_pid = task_tid(&wakee);
		fev->prio = wevent_prio(e->waking.prio);
		fev->target_cpu = e->waking.target_cpu;
	}

	if (!trace_waker)
		return 0;
	if (env.json_path)
		emit_waking_json(w, e, flags);
	else
		emit_waking(w, e, flags);
	return 0;
}


/* EV_HARDIRQ_EXIT */
static void emit_hardirq_exit(struct worker_state *w, const struct wevent *e)
{
	struct wprof_data_hdr *hdr = w->dump_hdr;
	struct wprof_task task = wevent_resolve_task(hdr, e->task_id);

	emit_track_descrs(w, &task);

	const char *action = wevent_str(hdr, e->hardirq.name_stroff);
	const char *slice_name = sfmt("HARDIRQ:%s", action);
	struct pb_str name = iid_str(emit_intern_str(&em.name_iids, slice_name), slice_name);

	u64 start_ts = clamp_ts(e->hardirq.hardirq_ts);
	emit_slice_begin(trackid_thread(&task), start_ts, name, IID_CAT_HARDIRQ) {
		emit_kv_int(IID_ANNK_CPU, e->cpu);
		if (env.emit_numa)
			emit_kv_int(IID_ANNK_NUMA_NODE, e->numa_node);
		emit_kv_int(IID_ANNK_IRQ, e->hardirq.irq);
		emit_kv_str(IID_ANNK_ACTION, iid_str(emit_intern_str(&em.annv_iids, action), action));
	}
	emit_slice_end(trackid_thread(&task), e->ts, name, IID_CAT_HARDIRQ) {
		const struct pmu_val *pmu_vals = wevent_pmu_vals(hdr, e->hardirq.pmu_vals_id);
		emit_perf_counters(NULL, pmu_vals, true /* diffs */, e->ts - e->hardirq.hardirq_ts);
	}
}

static void emit_hardirq_exit_json(struct worker_state *w, const struct wevent *e)
{
	struct json_state *j = &js;
	struct wprof_data_hdr *hdr = w->dump_hdr;
	struct wprof_task task = wevent_resolve_task(hdr, e->task_id);
	u64 start_ts = clamp_ts(e->hardirq.hardirq_ts);

	json_obj_start(j);
	json_kv_ts(j, "ts", e->ts - env.sess_start_ts);
	json_kv_str(j, "t", "hardirq");
	json_task(j, "task", &task);
	json_kv_ts(j, "dur", e->ts - start_ts);
	if (is_ts_in_range(e->hardirq.hardirq_ts))
		json_kv_ts(j, "start_ts", start_ts - env.sess_start_ts);
	json_kv_int(j, "cpu", e->cpu);
	if (env.emit_numa)
		json_kv_int(j, "numa", e->numa_node);
	json_kv_int(j, "irq", e->hardirq.irq);
	json_kv_str(j, "action", wevent_str(hdr, e->hardirq.name_stroff));
	json_pmu_counters(j, NULL, wevent_pmu_vals(hdr, e->hardirq.pmu_vals_id), true,
			  e->ts - e->hardirq.hardirq_ts);
	json_obj_end(j);
}

static int process_hardirq_exit(struct worker_state *w, const struct wevent *e)
{
	if (!env.capture_hardirq)
		return 0;

	struct wprof_task task = wevent_resolve_task(w->dump_hdr, e->task_id);

	if (!should_trace_task(&task))
		return 0;

	if (env.json_path)
		emit_hardirq_exit_json(w, e);
	else
		emit_hardirq_exit(w, e);
	return 0;
}

/* EV_SOFTIRQ_EXIT */
static void emit_softirq_exit(struct worker_state *w, const struct wevent *e)
{
	struct wprof_data_hdr *hdr = w->dump_hdr;
	struct wprof_task task = wevent_resolve_task(hdr, e->task_id);

	emit_track_descrs(w, &task);

	pb_iid name_iid, act_iid;
	if (e->softirq.vec_nr >= 0 && e->softirq.vec_nr < NR_SOFTIRQS) {
		name_iid = IID_NAME_SOFTIRQ + e->softirq.vec_nr;
		act_iid = IID_ANNV_SOFTIRQ_ACTION + e->softirq.vec_nr;
	} else {
		name_iid = IID_NONE;
		act_iid = IID_NONE;
	}

	u64 start_ts = clamp_ts(e->softirq.softirq_ts);
	emit_slice_begin(trackid_thread(&task),
			 start_ts,
			 iid_str(name_iid, sfmt("%s:%s", "SOFTIRQ", softirq_str(e->softirq.vec_nr))),
			 IID_CAT_SOFTIRQ) {
		emit_kv_int(IID_ANNK_CPU, e->cpu);
		if (env.emit_numa)
			emit_kv_int(IID_ANNK_NUMA_NODE, e->numa_node);
		emit_kv_str(IID_ANNK_ACTION, iid_str(act_iid, softirq_str(e->softirq.vec_nr)));
	}

	emit_slice_end(trackid_thread(&task),
		       e->ts,
		       iid_str(name_iid, sfmt("%s:%s", "SOFTIRQ", softirq_str(e->softirq.vec_nr))),
		       IID_CAT_SOFTIRQ) {
		const struct pmu_val *pmu_vals = wevent_pmu_vals(hdr, e->softirq.pmu_vals_id);
		emit_perf_counters(NULL, pmu_vals, true /* diffs */, e->ts - e->softirq.softirq_ts);
	}
}

static void emit_softirq_exit_json(struct worker_state *w, const struct wevent *e)
{
	struct json_state *j = &js;
	struct wprof_task task = wevent_resolve_task(w->dump_hdr, e->task_id);
	u64 start_ts = clamp_ts(e->softirq.softirq_ts);

	json_obj_start(j);
	json_kv_ts(j, "ts", e->ts - env.sess_start_ts);
	json_kv_str(j, "t", "softirq");
	json_task(j, "task", &task);
	json_kv_ts(j, "dur", e->ts - start_ts);
	if (is_ts_in_range(e->softirq.softirq_ts))
		json_kv_ts(j, "start_ts", start_ts - env.sess_start_ts);
	json_kv_int(j, "cpu", e->cpu);
	if (env.emit_numa)
		json_kv_int(j, "numa", e->numa_node);
	json_kv_str(j, "action", softirq_str(e->softirq.vec_nr));
	json_pmu_counters(j, NULL, wevent_pmu_vals(w->dump_hdr, e->softirq.pmu_vals_id), true,
			  e->ts - e->softirq.softirq_ts);
	json_obj_end(j);
}

static int process_softirq_exit(struct worker_state *w, const struct wevent *e)
{
	if (!env.capture_softirq)
		return 0;

	struct wprof_task task = wevent_resolve_task(w->dump_hdr, e->task_id);

	if (!should_trace_task(&task))
		return 0;

	if (env.json_path)
		emit_softirq_exit_json(w, e);
	else
		emit_softirq_exit(w, e);
	return 0;
}

/* EV_WQ_END */
static void emit_wq_end(struct worker_state *w, const struct wevent *e)
{
	struct wprof_data_hdr *hdr = w->dump_hdr;
	struct wprof_task task = wevent_resolve_task(hdr, e->task_id);

	emit_track_descrs(w, &task);

	const char *desc = wevent_str(hdr, e->wq.desc_stroff);

	u64 start_ts = clamp_ts(e->wq.wq_ts);
	emit_slice_begin(trackid_thread(&task),
			 start_ts,
			 iid_str(IID_NONE, sfmt("%s:%s", "WQ", desc)),
			 IID_CAT_WQ) {
		emit_kv_int(IID_ANNK_CPU, e->cpu);
		if (env.emit_numa)
			emit_kv_int(IID_ANNK_NUMA_NODE, e->numa_node);
		emit_kv_str(IID_ANNK_ACTION, iid_str(emit_intern_str(&em.annv_iids, desc), desc));
	}
	emit_slice_end(trackid_thread(&task),
		       e->ts,
		       iid_str(IID_NONE, sfmt("%s:%s", "WQ", desc)),
		       IID_CAT_WQ) {
		const struct pmu_val *pmu_vals = wevent_pmu_vals(hdr, e->wq.pmu_vals_id);
		emit_perf_counters(NULL, pmu_vals, true /* diffs */, e->ts - e->wq.wq_ts);
	}
}

static void emit_wq_end_json(struct worker_state *w, const struct wevent *e)
{
	struct json_state *j = &js;
	struct wprof_data_hdr *hdr = w->dump_hdr;
	struct wprof_task task = wevent_resolve_task(hdr, e->task_id);
	u64 start_ts = clamp_ts(e->wq.wq_ts);

	json_obj_start(j);
	json_kv_ts(j, "ts", e->ts - env.sess_start_ts);
	json_kv_str(j, "t", "wq");
	json_task(j, "task", &task);
	json_kv_ts(j, "dur", e->ts - start_ts);
	if (is_ts_in_range(e->wq.wq_ts))
		json_kv_ts(j, "start_ts", start_ts - env.sess_start_ts);
	json_kv_int(j, "cpu", e->cpu);
	if (env.emit_numa)
		json_kv_int(j, "numa", e->numa_node);
	json_kv_str(j, "desc", wevent_str(hdr, e->wq.desc_stroff));
	json_pmu_counters(j, NULL, wevent_pmu_vals(hdr, e->wq.pmu_vals_id), true,
			  e->ts - e->wq.wq_ts);
	json_obj_end(j);
}

static int process_wq_end(struct worker_state *w, const struct wevent *e)
{
	if (!env.capture_wq)
		return 0;

	struct wprof_task task = wevent_resolve_task(w->dump_hdr, e->task_id);

	if (!should_trace_task(&task))
		return 0;

	if (env.json_path)
		emit_wq_end_json(w, e);
	else
		emit_wq_end(w, e);
	return 0;
}

static const char *scx_dsq_insert_type_str(enum scx_dsq_insert_type type)
{
	switch (type) {
	case SCX_DSQ_INSERT: return "dsq_insert";
	case SCX_DSQ_INSERT_VTIME: return "dsq_insert_vtime";
	case SCX_DSQ_DISPATCH: return "dispatch";
	case SCX_DSQ_DISPATCH_VTIME: return "dispatch_vtime";
	case SCX_DSQ_MOVE: return "dsq_move";
	case SCX_DSQ_MOVE_VTIME: return "dsq_move_vtime";
	case SCX_DSQ_DISPATCH_FROM_DSQ: return "dispatch_from_dsq";
	case SCX_DSQ_DISPATCH_VTIME_FROM_DSQ: return "dispatch_vtime_from_dsq";
	default: return "unknown";
	}
}

/* EV_SCX_DSQ_END */
static void emit_scx_dsq_end(struct worker_state *w, const struct wevent *e)
{
	struct wprof_data_hdr *hdr = w->dump_hdr;
	struct wprof_task task = wevent_resolve_task(hdr, e->task_id);

	emit_track_descrs(w, &task);

	const char *insert_type_str = scx_dsq_insert_type_str(e->scx_dsq.scx_dsq_insert_type);
	pb_iid insert_type_str_iid = emit_intern_str(&em.annv_iids, insert_type_str);

	const char *name = sfmt("DSQ:%s_0x%llx", insert_type_str, (u64)e->scx_dsq.scx_dsq_id);
	pb_iid name_iid = emit_intern_str(&em.name_iids, name);

	u64 start_ts = clamp_ts(e->scx_dsq.scx_dsq_insert_ts);
	emit_slice_begin(trackid_thread(&task),
			 start_ts, iid_str(name_iid, name), IID_CAT_SCX_DSQ) {
		emit_kv_int(IID_ANNK_CPU, e->cpu);
		if (env.emit_numa)
			emit_kv_int(IID_ANNK_NUMA_NODE, e->numa_node);
		emit_kv_str(IID_ANNK_ACTION, iid_str(insert_type_str_iid, insert_type_str));
	}
	emit_slice_end(trackid_thread(&task),
		       e->ts, iid_str(name_iid, name), IID_CAT_SCX_DSQ) {
		emit_kv_int(IID_ANNK_SCX_DSQ_ID, e->scx_dsq.scx_dsq_id);
		emit_kv_int(IID_ANNK_SCX_LAYER_ID, e->scx_dsq.scx_layer_id);
	}
}

static void emit_scx_dsq_end_json(struct worker_state *w, const struct wevent *e)
{
	struct json_state *j = &js;
	struct wprof_task task = wevent_resolve_task(w->dump_hdr, e->task_id);
	u64 start_ts = clamp_ts(e->scx_dsq.scx_dsq_insert_ts);

	json_obj_start(j);
	json_kv_ts(j, "ts", e->ts - env.sess_start_ts);
	json_kv_str(j, "t", "scx_dsq");
	json_task(j, "task", &task);
	json_kv_ts(j, "dur", e->ts - start_ts);
	if (is_ts_in_range(e->scx_dsq.scx_dsq_insert_ts))
		json_kv_ts(j, "start_ts", start_ts - env.sess_start_ts);
	json_kv_int(j, "cpu", e->cpu);
	if (env.emit_numa)
		json_kv_int(j, "numa", e->numa_node);
	json_kv_str(j, "insert_type", scx_dsq_insert_type_str(e->scx_dsq.scx_dsq_insert_type));
	json_kv_int(j, "dsq_id", e->scx_dsq.scx_dsq_id);
	json_kv_int(j, "layer_id", e->scx_dsq.scx_layer_id);
	json_obj_end(j);
}

static int process_scx_dsq_end(struct worker_state *w, const struct wevent *e)
{
	if (!env.capture_scx)
		return 0;

	struct wprof_task task = wevent_resolve_task(w->dump_hdr, e->task_id);

	if (!should_trace_task(&task))
		return 0;

	if (env.json_path)
		emit_scx_dsq_end_json(w, e);
	else
		emit_scx_dsq_end(w, e);
	return 0;
}

/* EV_IPI_SEND */
static void emit_ipi_send(struct worker_state *w, const struct wevent *e)
{
	struct wprof_task task = wevent_resolve_task(w->dump_hdr, e->task_id);

	emit_track_descrs(w, &task);
	u64 kern_track = trackid_thread(&task);

	pb_iid name_iid;
	if (e->ipi_send.kind >= 0 && e->ipi_send.kind < NR_IPIS)
		name_iid = IID_NAME_IPI_SEND + e->ipi_send.kind;
	else
		name_iid = IID_NAME_IPI_SEND + IPI_INVALID;
	const char *name = sfmt("%s:%s", "IPI_SEND", ipi_kind_str(e->ipi_send.kind));

	emit_instant(kern_track, e->ts, iid_str(name_iid, name), IID_CAT_IPI_SEND) {
		emit_kv_int(IID_ANNK_CPU, e->cpu);
		if (env.emit_numa)
			emit_kv_int(IID_ANNK_NUMA_NODE, e->numa_node);
		if (e->ipi_send.ipi_id > 0)
			emit_flow_id(FLOW_IPI, e->ipi_send.ipi_id);
		if (e->ipi_send.target_cpu >= 0)
			emit_kv_int(IID_ANNK_TARGET_CPU, e->ipi_send.target_cpu);
	}
}

static void emit_ipi_send_json(struct worker_state *w, const struct wevent *e)
{
	struct json_state *j = &js;
	struct wprof_task task = wevent_resolve_task(w->dump_hdr, e->task_id);

	json_obj_start(j);
	json_kv_ts(j, "ts", e->ts - env.sess_start_ts);
	json_kv_str(j, "t", "ipi_send");
	json_task(j, "task", &task);
	json_kv_int(j, "cpu", e->cpu);
	if (env.emit_numa)
		json_kv_int(j, "numa", e->numa_node);
	json_kv_str(j, "kind", ipi_kind_str(e->ipi_send.kind));
	if (e->ipi_send.target_cpu >= 0)
		json_kv_int(j, "target_cpu", e->ipi_send.target_cpu);
	json_obj_end(j);
}

static int process_ipi_send(struct worker_state *w, const struct wevent *e)
{
	if (!env.capture_ipis)
		return 0;

	struct wprof_task task = wevent_resolve_task(w->dump_hdr, e->task_id);

	if (!should_trace_task(&task))
		return 0;

	if (env.json_path)
		emit_ipi_send_json(w, e);
	else
		emit_ipi_send(w, e);
	return 0;
}

/* EV_IPI_EXIT */
static void emit_ipi_exit(struct worker_state *w, const struct wevent *e)
{
	struct wprof_data_hdr *hdr = w->dump_hdr;
	struct wprof_task task = wevent_resolve_task(hdr, e->task_id);

	emit_track_descrs(w, &task);

	pb_iid name_iid;
	if (e->ipi.kind >= 0 && e->ipi.kind < NR_IPIS)
		name_iid = IID_NAME_IPI + e->ipi.kind;
	else
		name_iid = IID_NAME_IPI + IPI_INVALID;
	const char *name = sfmt("%s:%s", "IPI", ipi_kind_str(e->ipi.kind));

	u64 start_ts = clamp_ts(e->ipi.ipi_ts);
	emit_slice_begin(trackid_thread(&task),
			 start_ts, iid_str(name_iid, name), IID_CAT_IPI) {
		emit_kv_int(IID_ANNK_CPU, e->cpu);
		if (env.emit_numa)
			emit_kv_int(IID_ANNK_NUMA_NODE, e->numa_node);
	}
	emit_slice_end(trackid_thread(&task),
		       e->ts, iid_str(name_iid, name), IID_CAT_IPI) {
		if (e->ipi.ipi_id > 0)
			emit_flow_id(FLOW_IPI, e->ipi.ipi_id);
		if (e->ipi.send_ts > 0) {
			emit_kv_int(IID_ANNK_SENDER_CPU, e->ipi.send_cpu);
			/*
			 * The two timestamps are taken on different CPUs, so the send can
			 * read as the later of the two and the unsigned difference wrap.
			 */
			if (ts_after_or_at(e->ipi.ipi_ts, e->ipi.send_ts))
				emit_kv_float(IID_ANNK_IPI_DELAY_US, "%.3lf", (e->ipi.ipi_ts - e->ipi.send_ts) / 1000.0);
		}
		const struct pmu_val *pmu_vals = wevent_pmu_vals(hdr, e->ipi.pmu_vals_id);
		emit_perf_counters(NULL, pmu_vals, true /* diffs */, e->ts - e->ipi.ipi_ts);
	}
}

static void emit_ipi_exit_json(struct worker_state *w, const struct wevent *e)
{
	struct json_state *j = &js;
	struct wprof_task task = wevent_resolve_task(w->dump_hdr, e->task_id);
	u64 start_ts = clamp_ts(e->ipi.ipi_ts);

	json_obj_start(j);
	json_kv_ts(j, "ts", e->ts - env.sess_start_ts);
	json_kv_str(j, "t", "ipi");
	json_task(j, "task", &task);
	json_kv_ts(j, "dur", e->ts - start_ts);
	if (is_ts_in_range(e->ipi.ipi_ts))
		json_kv_ts(j, "start_ts", start_ts - env.sess_start_ts);
	json_kv_int(j, "cpu", e->cpu);
	if (env.emit_numa)
		json_kv_int(j, "numa", e->numa_node);
	json_kv_str(j, "kind", ipi_kind_str(e->ipi.kind));
	if (e->ipi.send_ts > 0) {
		json_kv_int(j, "sender_cpu", e->ipi.send_cpu);
		if (ts_after_or_at(e->ipi.ipi_ts, e->ipi.send_ts))
			json_kv_ts(j, "ipi_delay", e->ipi.ipi_ts - e->ipi.send_ts);
	}
	json_pmu_counters(j, NULL, wevent_pmu_vals(w->dump_hdr, e->ipi.pmu_vals_id), true,
			  e->ts - e->ipi.ipi_ts);
	json_obj_end(j);
}

static int process_ipi_exit(struct worker_state *w, const struct wevent *e)
{
	if (!env.capture_ipis)
		return 0;

	struct wprof_task task = wevent_resolve_task(w->dump_hdr, e->task_id);

	if (!should_trace_task(&task))
		return 0;

	if (env.json_path)
		emit_ipi_exit_json(w, e);
	else
		emit_ipi_exit(w, e);
	return 0;
}

static u64 ensure_process_reqs_track(const struct wprof_task *t)
{
	struct track_state *s = track_state_get_or_add(DTK_PROC_REQS, t->pid, 0);

	if (!s->exists) {
		emit_track_descr(s->track_id, TRACK_UUID_REQUESTS,
				 sfmt("%s %u", t->pcomm, t->pid), 0);
		s->exists = true;
	}
	return s->track_id;
}

static u64 ensure_req_track(const struct wprof_task *t, u64 req_id, const char *req_name)
{
	struct track_state *s = track_state_get_or_add(DTK_REQ, t->pid, req_id);

	/*
	 * req task events know req_id but not request name, but they might arrive before
	 * REQ_BEGIN/REQ_SET events, so we defer track descriptor emit until we get request name
	 * known
	 */
	if (!s->exists && req_name) {
		emit_track_descr(s->track_id, trackid_process_reqs(t),
				 sfmt("REQ:%s (%llu)", req_name, req_id), 0);
		s->exists = true;
	}
	return s->track_id;
}

static struct track_state *ensure_req_thread_track(const struct wprof_task *t, u64 req_id)
{
	struct track_state *s = track_state_get_or_add(DTK_REQ_THREAD, t->tid, req_id);

	if (!s->exists) {
		emit_track_descr_merged(s->track_id, trackid_req(req_id, t),
					sfmt("REQ TASKS (%llu)", req_id), 0, req_id);
		s->exists = true;
	}
	return s;
}

static struct track_state *ensure_thread_req_track(const struct wprof_task *t)
{
	struct track_state *s = track_state_get_or_add(DTK_REQ_THREAD_EMBED, t->tid, 0);

	if (!s->exists) {
		__emit_track_descr(s->track_id, trackid_thread(t),
				   "REQUESTS", s->kind, CHILD_ORDER_CHRONO, MERGE_NONE, 0);
		s->exists = true;
	}
	return s;
}

static bool req_embed_first_event(const struct wprof_task *t, u64 req_id)
{
	struct track_state *s = track_state_get_or_add(DTK_REQ_THREAD_EMBED, t->tid, req_id);
	if (s->exists)
		return false;
	s->exists = true;
	return true;
}

/*
 * The per-thread slice opens at whichever of REQ_SET and REQ_TASK_DEQUEUE comes
 * first, so whichever of REQ_UNSET and REQ_TASK_STATS matches the opener closes
 * it here, carrying the work item it ran and the counters of the closing event.
 */
static void req_thread_slice_end(struct worker_state *w, struct track_state *rts,
				 u64 ts, u64 req_id, const struct task_state *st,
				 const struct pmu_val *req_ctrs, u64 req_oncpu_ns, u64 req_offcpu_ns)
{
	const char *task_name = sfmt("%s (%d)", st->comm, st->tid);
	struct pb_str name = iid_str(emit_intern_str(&em.name_iids, task_name), task_name);

	emit_slice_end(rts->track_id, ts, name, IID_CAT_REQUEST_THREAD) {
		if (rts->req_thread.task_id) {
			emit_kv_int(IID_ANNK_REQ_TASK_ID, rts->req_thread.task_id);
			emit_kv_float(IID_ANNK_REQ_TASK_WAIT_US, "%.3lf", rts->req_thread.wait_ns / 1000.0);
		}
		if (req_ctrs) {
			emit_kv_float(IID_ANNK_OFFCPU_DUR_US, "%.3lf", req_offcpu_ns / 1000.0);
			emit_perf_counters(NULL, req_ctrs, true /* diffs */, req_oncpu_ns);
		}
		/* pairs this slice with the TASK_ENQUEUE that handed it the work item */
		if (rts->req_thread.task_id)
			emit_flow_id2(FLOW_REQ_TASK, req_id, rts->req_thread.task_id);
	}

	rts->req_thread.open = false;
	rts->req_thread.saw_set = false;
	rts->req_thread.task_id = 0;
	rts->req_thread.wait_ns = 0;
}

/* EV_REQ_EVENT */
static void emit_req_event(struct worker_state *w, const struct wevent *e,
			   const struct pmu_val *req_ctrs, u64 req_oncpu_ns, u64 req_offcpu_ns)
{
	struct wprof_data_hdr *hdr = w->dump_hdr;
	struct wprof_task task = wevent_resolve_task(hdr, e->task_id);
	struct task_state *st = task_state(w, &task);

	emit_track_descrs(w, &task);

	u64 req_id = e->req.req_id;
	const char *req_name = wevent_str(hdr, e->req.req_name_stroff);

	pb_iid req_name_iid = emit_intern_str(&em.name_iids, req_name);
	pb_iid req_name_val_iid = emit_intern_str(&em.annv_iids, req_name);

	const char *thread_req_name = sfmt("REQ:%s (%llu)", req_name, req_id);
	pb_iid thread_req_name_iid = emit_intern_str(&em.name_iids, thread_req_name);

	const char *task_name = sfmt("%s (%d)", st->comm, st->tid);
	pb_iid task_name_iid = emit_intern_str(&em.name_iids, task_name);

	int req_stack_id = (env.requested_stack_traces & ST_REQ) ? e->req.req_stack_id : 0;

	ensure_process_reqs_track(&task);
	u64 req_track_uuid = ensure_req_track(&task, req_id, req_name);

	struct track_state *rts = NULL;
	if (env.emit_req_split)
		rts = ensure_req_thread_track(&task, req_id);

	struct track_state *ets = NULL;
	u64 thread_req_track_uuid = 0;
	bool first_embed_event = false;
	if (env.emit_req_embed) {
		ets = ensure_thread_req_track(&task);
		thread_req_track_uuid = ets->track_id;
		first_embed_event = req_embed_first_event(&task, req_id);
	}

	struct track_state *rs = track_state_get_or_add(DTK_REQ, task.pid, req_id);

	/*
	 * The slice spans the request's synchronous part, so it needs a known end.
	 * REQ_BEGIN opens it below; a request already in flight when the session
	 * started gets one only once REPLY shows where that part finished, truncated
	 * on the left at the session start. CLEAR and END say nothing about it, so a
	 * request seen only through those renders as bare markers and no slice.
	 */
	if (rs->req.last_event == 0 && e->req.req_event == REQ_REPLY) {
		u64 begin_ts = e->req.req_ts;

		if (begin_ts && (!rs->req.start_ts || ts_before(begin_ts, rs->req.start_ts)))
			rs->req.start_ts = begin_ts;
		begin_ts = rs->req.start_ts ? clamp_ts(rs->req.start_ts) : env.sess_start_ts;

		emit_slice_begin(req_track_uuid, begin_ts, iid_str(req_name_iid, req_name), IID_CAT_REQUEST) {
			emit_kv_str(IID_ANNK_REQ_NAME, iid_str(req_name_val_iid, req_name));
			emit_kv_int(IID_ANNK_REQ_ID, e->req.req_id);
			emit_flow_id(FLOW_REQ, req_id);
		}
		rs->req.last_event = REQ_BEGIN;
	}

	switch (e->req.req_event) {
	case REQ_BEGIN: {
		if (!rs->req.start_ts || ts_before(e->ts, rs->req.start_ts))
			rs->req.start_ts = e->ts;

		/* emitted before the slice opens, so the marker sits beside it instead of nesting */
		emit_instant(req_track_uuid, e->ts, IID_NAME_REQUEST_BEGIN, IID_CAT_REQUEST_BEGIN) {
			emit_kv_str(IID_ANNK_REQ_NAME, iid_str(req_name_val_iid, req_name));
			emit_kv_int(IID_ANNK_REQ_ID, e->req.req_id);
		}

		emit_slice_begin(req_track_uuid, rs->req.start_ts, iid_str(req_name_iid, req_name), IID_CAT_REQUEST) {
			emit_kv_str(IID_ANNK_REQ_NAME, iid_str(req_name_val_iid, req_name));
			emit_kv_int(IID_ANNK_REQ_ID, e->req.req_id);
			emit_flow_id(FLOW_REQ, req_id);
		}
		rs->req.last_event = REQ_BEGIN;

		if (env.emit_req_embed) {
			emit_instant(thread_req_track_uuid, e->ts, iid_str(thread_req_name_iid, thread_req_name), IID_CAT_REQUEST_BEGIN) {
				emit_kv_str(IID_ANNK_REQ_NAME, iid_str(req_name_val_iid, req_name));
				emit_kv_int(IID_ANNK_REQ_ID, e->req.req_id);
				if (first_embed_event)
					emit_flow_id(FLOW_REQ, req_id);
				emit_flow_id2(FLOW_REQ_THREAD, req_id, task.tid);
				emit_callstack(w, req_stack_id);
			}
		}
		break;
	}
	case REQ_SET:
		if (env.emit_req_split) {
			if (!rts->req_thread.open) {
				emit_slice_begin(rts->track_id,
						 e->ts, iid_str(task_name_iid, task_name), IID_CAT_REQUEST_THREAD) {
					emit_kv_str(IID_ANNK_REQ_NAME, iid_str(req_name_val_iid, req_name));
					emit_kv_int(IID_ANNK_REQ_ID, e->req.req_id);
				}
				rts->req_thread.open = true;
			}
			rts->req_thread.saw_set = true;
		}

		if (env.emit_req_embed) {
			emit_slice_begin(thread_req_track_uuid, e->ts, iid_str(thread_req_name_iid, thread_req_name), IID_CAT_REQUEST_THREAD) {
				emit_kv_str(IID_ANNK_REQ_NAME, iid_str(req_name_val_iid, req_name));
				emit_kv_int(IID_ANNK_REQ_ID, e->req.req_id);
				if (first_embed_event)
					emit_flow_id(FLOW_REQ, req_id);
				emit_flow_id2(FLOW_REQ_THREAD, req_id, task.tid);
				emit_callstack(w, req_stack_id);
			}
			ets->req_embed.open = true;
		}
		break;
	case REQ_UNSET:
		/*
		 * A request already in flight when the window started has no REQ_SET
		 * here, so there is no slice to close and the event is drawn on its
		 * own instead.
		 */
		if (env.emit_req_split && rts->req_thread.saw_set) {
			req_thread_slice_end(w, rts, e->ts, req_id, st, req_ctrs, req_oncpu_ns, req_offcpu_ns);
		} else if (env.emit_req_split) {
			emit_instant(rts->track_id, e->ts, IID_NAME_REQUEST_UNSET, IID_CAT_REQUEST_UNSET) {
				emit_kv_str(IID_ANNK_REQ_NAME, iid_str(req_name_val_iid, req_name));
				emit_kv_int(IID_ANNK_REQ_ID, e->req.req_id);
				emit_kv_str(IID_ANNK_REQ_TASK_COMM,
					    iid_str(emit_intern_str(&em.annv_iids, st->comm), st->comm));
				emit_kv_int(IID_ANNK_REQ_TASK_TID, task_tid(&task));
			}
		}

		if (env.emit_req_embed && ets->req_embed.open) {
			emit_slice_end(thread_req_track_uuid, e->ts, iid_str(thread_req_name_iid, thread_req_name), IID_CAT_REQUEST_THREAD) {
				if (st->req_task_id) {
					emit_kv_int(IID_ANNK_REQ_TASK_ID, st->req_task_id);
					emit_kv_float(IID_ANNK_REQ_TASK_WAIT_US, "%.3lf", st->req_task_wait_ns / 1000.0);
				}
				if (req_ctrs) {
					emit_kv_float(IID_ANNK_OFFCPU_DUR_US, "%.3lf", req_offcpu_ns / 1000.0);
					emit_perf_counters(NULL, req_ctrs, true /* diffs */, req_oncpu_ns);
				}
				emit_flow_id2(FLOW_REQ_THREAD, req_id, task.tid);
				if (st->req_task_id)
					emit_flow_id2(FLOW_REQ_TASK, req_id, st->req_task_id);
				emit_callstack(w, req_stack_id);
			}
			ets->req_embed.open = false;
		} else if (env.emit_req_embed) {
			emit_instant(thread_req_track_uuid, e->ts, iid_str(thread_req_name_iid, thread_req_name), IID_CAT_REQUEST_UNSET) {
				emit_kv_str(IID_ANNK_REQ_NAME, iid_str(req_name_val_iid, req_name));
				emit_kv_int(IID_ANNK_REQ_ID, e->req.req_id);
				emit_flow_id2(FLOW_REQ_THREAD, req_id, task.tid);
				emit_callstack(w, req_stack_id);
			}
		}
		break;
	case REQ_REPLY:
	case REQ_END:
	case REQ_CLEAR: {
		/*
		 * The request's synchronous part ends at REPLY, so that is what closes
		 * the slice and defines the latency; CLEAR, then END, close the ones
		 * that never report a REPLY. Every event carries the start BPF recorded,
		 * which is unset for a request that began before the session started.
		 */
		bool closes = rs->req.last_event == REQ_BEGIN;
		bool latency_known = e->req.req_ts != 0;
		double latency_us = (e->ts - e->req.req_ts) / 1000.0;
		enum pb_cat_iid cat;
		enum pb_name_iid name;

		switch (e->req.req_event) {
		case REQ_REPLY:
			cat = IID_CAT_REQUEST_REPLY;
			name = IID_NAME_REQUEST_REPLY;
			break;
		case REQ_END:
			cat = IID_CAT_REQUEST_END;
			name = IID_NAME_REQUEST_END;
			break;
		case REQ_CLEAR:
			cat = IID_CAT_REQUEST_CLEAR;
			name = IID_NAME_REQUEST_CLEAR;
			break;
		default:
			BUG("unhandled req event %d\n", e->req.req_event);
		}

		if (env.emit_req_embed) {
			emit_instant(thread_req_track_uuid, e->ts, iid_str(thread_req_name_iid, thread_req_name), cat) {
				emit_kv_str(IID_ANNK_REQ_NAME, iid_str(req_name_val_iid, req_name));
				emit_kv_int(IID_ANNK_REQ_ID, e->req.req_id);
				if (closes && latency_known)
					emit_kv_float(IID_ANNK_REQ_LATENCY_US, "%.6lf", latency_us);
				if (first_embed_event)
					emit_flow_id(FLOW_REQ, req_id);
				emit_flow_id2(FLOW_REQ_THREAD, req_id, task.tid);
				emit_callstack(w, req_stack_id);
			}
		}

		if (closes) {
			emit_slice_end(req_track_uuid, e->ts, iid_str(req_name_iid, req_name), IID_CAT_REQUEST) {
				emit_kv_str(IID_ANNK_REQ_NAME, iid_str(req_name_val_iid, req_name));
				emit_kv_int(IID_ANNK_REQ_ID, e->req.req_id);
				if (latency_known)
					emit_kv_float(IID_ANNK_REQ_LATENCY_US, "%.6lf", latency_us);
				emit_flow_id(FLOW_REQ, req_id);
			}
		}

		/* emitted after any slice end, so the marker lands on the track rather than inside the slice */
		emit_instant(req_track_uuid, e->ts, name, cat) {
			emit_kv_str(IID_ANNK_REQ_NAME, iid_str(req_name_val_iid, req_name));
			emit_kv_int(IID_ANNK_REQ_ID, e->req.req_id);
		}
		rs->req.last_event = e->req.req_event;

		/* END is the request object's last event, so the track state can go */
		if (e->req.req_event == REQ_END)
			track_state_delete(DTK_REQ, task.pid, req_id);
		break;
	}
	default:
		BUG("unhandled req event %d\n", e->req.req_event);
	}
}

static const char *req_event_str(enum wprof_req_event_kind kind)
{
	switch (kind) {
	case REQ_BEGIN:  return "begin";
	case REQ_SET:    return "set";
	case REQ_UNSET:  return "unset";
	case REQ_CLEAR:  return "clear";
	case REQ_END:    return "end";
	case REQ_REPLY:  return "reply";
	default:         return "unknown";
	}
}

static void emit_req_event_json(struct worker_state *w, const struct wevent *e,
				const struct pmu_val *req_ctrs, u64 req_oncpu_ns, u64 req_offcpu_ns)
{
	struct json_state *j = &js;
	struct wprof_data_hdr *hdr = w->dump_hdr;
	struct wprof_task task = wevent_resolve_task(hdr, e->task_id);

	json_obj_start(j);
	json_kv_ts(j, "ts", e->ts - env.sess_start_ts);
	json_kv_str(j, "t", "req_event");
	json_task(j, "task", &task);
	json_kv_int(j, "cpu", e->cpu);
	if (env.emit_numa)
		json_kv_int(j, "numa", e->numa_node);
	json_kv_str(j, "event", req_event_str(e->req.req_event));
	json_kv_int(j, "req_id", e->req.req_id);
	json_kv_str(j, "req_name", wevent_str(hdr, e->req.req_name_stroff));
	if (e->req.req_event != REQ_BEGIN && e->req.req_event != REQ_SET &&
	    e->req.req_event != REQ_UNSET && e->req.req_ts)
		json_kv_ts(j, "latency", e->ts - e->req.req_ts);
	if ((env.requested_stack_traces & ST_REQ) && e->req.req_stack_id > 0)
		json_kv_int(j, "stack_id", e->req.req_stack_id);
	if (req_ctrs) {
		json_kv_ts(j, "offcpu_dur", req_offcpu_ns);
		json_pmu_counters(j, NULL, req_ctrs, true /* diffs */, req_oncpu_ns);
	}
	json_obj_end(j);
}

static int process_req_event(struct worker_state *w, const struct wevent *e)
{
	if (!env.capture_requests)
		return 0;
	if (!env.capture_req_ctxs && (e->req.req_event == REQ_SET || e->req.req_event == REQ_UNSET))
		return 0;

	struct wprof_data_hdr *hdr = w->dump_hdr;
	struct wprof_task task = wevent_resolve_task(hdr, e->task_id);

	if (!should_trace_task(&task))
		return 0;

	if (w->req_allowlist.ids && !req_allowlist_has(&w->req_allowlist, task.pid, e->req.req_id))
		return 0;

	struct task_state *st = task_state(w, &task);
	const struct pmu_val *req_ctrs = NULL;
	u64 req_oncpu_ns = 0, req_offcpu_ns = 0;

	switch (e->req.req_event) {
	case REQ_SET:
		st->req_id = e->req.req_id;
		st->req_task_id = 0;
		st->req_task_wait_ns = 0;
		st->req_task_pmu_dur_ns = 0;
		if (env.req_pmu_layer == REQ_PMU_CTXS)
			req_task_reset(st, wevent_pmu_vals(hdr, e->req.pmu_vals_id), e->ts);
		break;
	case REQ_UNSET:
		if (env.req_pmu_layer == REQ_PMU_CTXS) {
			/* without a REQ_SET the request was caught in mid-flight; nothing was accumulated */
			if (st->req_task_set_ts && env.pmu_real_cnt) {
				req_task_oncpu_end(st, wevent_pmu_vals(hdr, e->req.pmu_vals_id), e->ts);
				req_ctrs = st->req_task_cum;
				req_oncpu_ns = st->req_task_cum_ns;
				req_offcpu_ns = (e->ts - st->req_task_set_ts) - req_oncpu_ns;
			}
			st->req_task_set_ts = 0;
		} else if (st->req_task_pmu_dur_ns > 0) {
			/* the work item folded into this slice ran these up between dequeue and stats */
			req_ctrs = st->req_task_cum;
			req_oncpu_ns = st->req_task_cum_ns;
			req_offcpu_ns = st->req_task_pmu_dur_ns - req_oncpu_ns;
		}
		st->req_id = 0;
		break;
	case REQ_BEGIN:
	case REQ_REPLY:
	case REQ_END:
	case REQ_CLEAR:
		break;
	default:
		BUG("unhandled req event %d\n", e->req.req_event);
	}

	if (env.json_path)
		emit_req_event_json(w, e, req_ctrs, req_oncpu_ns, req_offcpu_ns);
	else
		emit_req_event(w, e, req_ctrs, req_oncpu_ns, req_offcpu_ns);

	return 0;
}

/* EV_REQ_TASK_EVENT */
static void emit_req_task_event(struct worker_state *w, const struct wevent *e,
				const struct pmu_val *req_ctrs, u64 req_oncpu_ns, u64 req_offcpu_ns)
{
	struct wprof_data_hdr *hdr = w->dump_hdr;
	struct wprof_task task = wevent_resolve_task(hdr, e->task_id);
	struct task_state *st = task_state(w, &task);

	emit_track_descrs(w, &task);

	u64 req_id = e->req_task.req_id;

	struct track_state *rts = NULL;
	if (env.emit_req_split) {
		ensure_process_reqs_track(&task);
		ensure_req_track(&task, req_id, NULL);
		rts = ensure_req_thread_track(&task, req_id);
	}

	u64 thread_req_track_uuid = 0;
	bool first_embed_event = false;
	if (env.emit_req_embed) {
		thread_req_track_uuid = ensure_thread_req_track(&task)->track_id;
		first_embed_event = req_embed_first_event(&task, req_id);
	}

	switch (e->req_task.req_task_event) {
	case REQ_TASK_ENQUEUE: {
		struct track_state *rs = track_state_get_or_add(DTK_REQ, task.pid, req_id);
		if (!rs->req.start_ts || ts_before(e->ts, rs->req.start_ts))
			rs->req.start_ts = e->ts;

		if (env.emit_req_split) {
			emit_instant(rts->track_id, e->ts,
				     IID_NAME_TASK_ENQUEUE, IID_CAT_REQ_TASK_ENQUEUE) {
				emit_kv_str(IID_ANNK_REQ_TASK_COMM,
					    iid_str(emit_intern_str(&em.annv_iids, st->comm), st->comm));
				emit_kv_int(IID_ANNK_REQ_TASK_TID, task_tid(&task));
				emit_kv_int(IID_ANNK_REQ_ID, e->req_task.req_id);
				emit_kv_int(IID_ANNK_REQ_TASK_ID, e->req_task.req_task_id);
				emit_flow_id2(FLOW_REQ_TASK, req_id, e->req_task.req_task_id);
			}
		}

		if (env.emit_req_embed) {
			emit_instant(thread_req_track_uuid, e->ts,
				     IID_NAME_TASK_ENQUEUE, IID_CAT_REQ_TASK_ENQUEUE) {
				emit_kv_int(IID_ANNK_REQ_ID, e->req_task.req_id);
				emit_kv_int(IID_ANNK_REQ_TASK_ID, e->req_task.req_task_id);
				if (first_embed_event)
					emit_flow_id(FLOW_REQ, req_id);
				emit_flow_id2(FLOW_REQ_THREAD, req_id, task.tid);
				emit_flow_id2(FLOW_REQ_TASK, req_id, e->req_task.req_task_id);
			}
		}
		break;
	}
	case REQ_TASK_DEQUEUE: {
		bool folded = req_id != 0 && st->req_id == req_id && st->req_task_id == 0;

		if (folded) {
			st->req_task_id = e->req_task.req_task_id;
			st->req_task_wait_ns = e->req_task.wait_time_ns;
		}

		if (env.emit_req_split) {
			const char *task_name = sfmt("%s (%d)", st->comm, st->tid);
			struct pb_str name = iid_str(emit_intern_str(&em.name_iids, task_name), task_name);

			if (!rts->req_thread.open) {
				emit_slice_begin(rts->track_id, e->ts, name, IID_CAT_REQUEST_THREAD) {
					emit_kv_int(IID_ANNK_REQ_ID, e->req_task.req_id);
					emit_kv_int(IID_ANNK_REQ_TASK_ID, e->req_task.req_task_id);
				}
				rts->req_thread.open = true;
			}

			/*
			 * The slice carries one work item, annotated on when it closes. A
			 * second one dequeued inside it keeps its own events rather than
			 * displacing the first, which is what embed mode does as well.
			 */
			if (rts->req_thread.task_id) {
				emit_instant(rts->track_id, e->ts, IID_NAME_TASK_DEQUEUE, IID_CAT_REQ_TASK_DEQUEUE) {
					emit_kv_str(IID_ANNK_REQ_TASK_COMM,
						    iid_str(emit_intern_str(&em.annv_iids, st->comm), st->comm));
					emit_kv_int(IID_ANNK_REQ_TASK_TID, task_tid(&task));
					emit_kv_int(IID_ANNK_REQ_ID, e->req_task.req_id);
					emit_kv_int(IID_ANNK_REQ_TASK_ID, e->req_task.req_task_id);
					emit_kv_float(IID_ANNK_REQ_TASK_WAIT_US, "%.3lf", e->req_task.wait_time_ns / 1000.0);
					emit_flow_id2(FLOW_REQ_TASK, req_id, e->req_task.req_task_id);
				}
			} else {
				rts->req_thread.task_id = e->req_task.req_task_id;
				rts->req_thread.wait_ns = e->req_task.wait_time_ns;
			}
		}

		/*
		 * A dequeue inside the REQ_SET/REQ_UNSET stretch this thread is already
		 * running folds into that slice: the work item is held above and
		 * annotated on when the slice closes, instead of being drawn as an event
		 * of its own. Everything else has no slice to enhance and is still drawn.
		 */
		if (env.emit_req_embed && !folded) {
			emit_instant(thread_req_track_uuid, e->ts,
				     IID_NAME_TASK_DEQUEUE, IID_CAT_REQ_TASK_DEQUEUE) {
				emit_kv_int(IID_ANNK_REQ_ID, e->req_task.req_id);
				emit_kv_int(IID_ANNK_REQ_TASK_ID, e->req_task.req_task_id);
				emit_kv_float(IID_ANNK_REQ_TASK_WAIT_US, "%.3lf", e->req_task.wait_time_ns / 1000.0);
				if (first_embed_event)
					emit_flow_id(FLOW_REQ, req_id);
				emit_flow_id2(FLOW_REQ_THREAD, req_id, task.tid);
				emit_flow_id2(FLOW_REQ_TASK, req_id, e->req_task.req_task_id);
			}
		}
		break;
	}
	case REQ_TASK_STATS: {
		bool folded = st->req_task_id != 0 && st->req_task_id == e->req_task.req_task_id &&
			      st->req_id == req_id;

		/* the slice this work item folded into carries it, counters included */
		if (folded && req_ctrs)
			st->req_task_pmu_dur_ns = req_oncpu_ns + req_offcpu_ns;

		if (env.emit_req_split) {
			/* a REQ_SET inside this slice hands the close over to its REQ_UNSET */
			if (rts->req_thread.open && !rts->req_thread.saw_set &&
			    rts->req_thread.task_id == e->req_task.req_task_id) {
				req_thread_slice_end(w, rts, e->ts, req_id, st, req_ctrs, req_oncpu_ns, req_offcpu_ns);
			} else if (rts->req_thread.task_id && rts->req_thread.task_id != e->req_task.req_task_id) {
				/* the work item this slice didn't take reports on its own */
				emit_instant(rts->track_id, e->ts, IID_NAME_TASK_COMPLETE, IID_CAT_REQ_TASK_COMPLETE) {
					emit_kv_str(IID_ANNK_REQ_TASK_COMM,
						    iid_str(emit_intern_str(&em.annv_iids, st->comm), st->comm));
					emit_kv_int(IID_ANNK_REQ_TASK_TID, task_tid(&task));
					emit_kv_int(IID_ANNK_REQ_ID, e->req_task.req_id);
					emit_kv_int(IID_ANNK_REQ_TASK_ID, e->req_task.req_task_id);
					emit_kv_float(IID_ANNK_REQ_TASK_WAIT_US, "%.3lf", e->req_task.wait_time_ns / 1000.0);
					if (req_ctrs) {
						emit_kv_float(IID_ANNK_OFFCPU_DUR_US, "%.3lf", req_offcpu_ns / 1000.0);
						emit_perf_counters(NULL, req_ctrs, true /* diffs */, req_oncpu_ns);
					}
					emit_flow_id2(FLOW_REQ_TASK, req_id, e->req_task.req_task_id);
				}
			}
		}

		if (env.emit_req_embed && !folded) {
			emit_instant(thread_req_track_uuid, e->ts,
				     IID_NAME_TASK_COMPLETE, IID_CAT_REQ_TASK_COMPLETE) {
				emit_kv_int(IID_ANNK_REQ_ID, e->req_task.req_id);
				emit_kv_int(IID_ANNK_REQ_TASK_ID, e->req_task.req_task_id);
				emit_kv_float(IID_ANNK_REQ_TASK_WAIT_US, "%.3lf", e->req_task.wait_time_ns / 1000.0);
				if (req_ctrs) {
					emit_kv_float(IID_ANNK_OFFCPU_DUR_US, "%.3lf", req_offcpu_ns / 1000.0);
					emit_perf_counters(NULL, req_ctrs, true /* diffs */, req_oncpu_ns);
				}
				emit_flow_id2(FLOW_REQ_THREAD, req_id, task.tid);
				emit_flow_id2(FLOW_REQ_TASK, req_id, e->req_task.req_task_id);
			}
		}
		break;
	}
	default:
		BUG("unhandled req task event %d\n", e->req_task.req_task_event);
	}
}

/* EV_REQ_RPC_EVENT */
static void emit_req_rpc_event(struct worker_state *w, const struct wevent *e)
{
	struct wprof_data_hdr *hdr = w->dump_hdr;
	struct wprof_task task = wevent_resolve_task(hdr, e->task_id);

	emit_track_descrs(w, &task);

	u64 req_id = e->req_rpc.req_id;
	u64 rpc_id = e->req_rpc.rpc_id;
	bool is_request = e->req_rpc.rpc_event == REQ_RPC_REQUEST;
	const char *service = wevent_str(hdr, e->req_rpc.service_stroff);
	const char *method = wevent_str(hdr, e->req_rpc.method_stroff);
	struct pb_str name;
	pb_iid cat;

	if (is_request) {
		const char *s = sfmt("RPC:%s.%s", service, method);

		name = iid_str(emit_intern_str(&em.name_iids, s), s);
		cat = IID_CAT_REQ_RPC_REQUEST;
	} else {
		name = iid_str(IID_NAME_RPC_RESPONSE, "RPC_RESPONSE");
		cat = IID_CAT_REQ_RPC_RESPONSE;
	}

	if (env.emit_req_split) {
		ensure_process_reqs_track(&task);
		ensure_req_track(&task, req_id, NULL);
		u64 req_thread_track_uuid = ensure_req_thread_track(&task, req_id)->track_id;

		emit_instant(req_thread_track_uuid, e->ts, name, cat) {
			emit_kv_str(IID_ANNK_REQ_TASK_COMM, task.comm);
			emit_kv_int(IID_ANNK_REQ_TASK_TID, task_tid(&task));
			emit_kv_int(IID_ANNK_REQ_ID, req_id);
			emit_kv_int(IID_ANNK_RPC_ID, rpc_id);
			if (is_request) {
				emit_kv_str(IID_ANNK_RPC_SERVICE, service);
				emit_kv_str(IID_ANNK_RPC_METHOD, method);
			} else {
				emit_kv_bool(IID_ANNK_RPC_SUCCESS, e->req_rpc.success);
			}
			emit_flow_id2(FLOW_REQ_RPC, req_id, rpc_id);
		}
	}

	if (env.emit_req_embed) {
		u64 thread_req_track_uuid = ensure_thread_req_track(&task)->track_id;
		bool first_embed_event = req_embed_first_event(&task, req_id);

		emit_instant(thread_req_track_uuid, e->ts, name, cat) {
			emit_kv_int(IID_ANNK_REQ_ID, req_id);
			emit_kv_int(IID_ANNK_RPC_ID, rpc_id);
			if (is_request) {
				emit_kv_str(IID_ANNK_RPC_SERVICE, service);
				emit_kv_str(IID_ANNK_RPC_METHOD, method);
			} else {
				emit_kv_bool(IID_ANNK_RPC_SUCCESS, e->req_rpc.success);
			}
			if (first_embed_event)
				emit_flow_id(FLOW_REQ, req_id);
			emit_flow_id2(FLOW_REQ_THREAD, req_id, task.tid);
			emit_flow_id2(FLOW_REQ_RPC, req_id, rpc_id);
		}
	}
}

static const char *req_rpc_event_str(enum wprof_req_event_kind kind)
{
	switch (kind) {
	case REQ_RPC_REQUEST:  return "rpc_request";
	case REQ_RPC_RESPONSE: return "rpc_response";
	default:               return "unknown";
	}
}

static void emit_req_rpc_event_json(struct worker_state *w, const struct wevent *e)
{
	struct json_state *j = &js;
	struct wprof_data_hdr *hdr = w->dump_hdr;
	struct wprof_task task = wevent_resolve_task(hdr, e->task_id);

	json_obj_start(j);
	json_kv_ts(j, "ts", e->ts - env.sess_start_ts);
	json_kv_str(j, "t", "req_rpc_event");
	json_task(j, "task", &task);
	json_kv_int(j, "cpu", e->cpu);
	if (env.emit_numa)
		json_kv_int(j, "numa", e->numa_node);
	json_kv_str(j, "event", req_rpc_event_str(e->req_rpc.rpc_event));
	json_kv_int(j, "req_id", e->req_rpc.req_id);
	json_kv_int(j, "rpc_id", e->req_rpc.rpc_id);
	if (e->req_rpc.rpc_event == REQ_RPC_REQUEST) {
		json_kv_str(j, "service", wevent_str(hdr, e->req_rpc.service_stroff));
		json_kv_str(j, "method", wevent_str(hdr, e->req_rpc.method_stroff));
	} else {
		json_kv_bool(j, "success", e->req_rpc.success);
	}
	json_obj_end(j);
}

static int process_req_rpc_event(struct worker_state *w, const struct wevent *e)
{
	if (!env.capture_requests || !env.capture_req_rpc)
		return 0;

	struct wprof_task task = wevent_resolve_task(w->dump_hdr, e->task_id);

	if (!should_trace_task(&task))
		return 0;

	if (w->req_allowlist.ids && !req_allowlist_has(&w->req_allowlist, task.pid, e->req_rpc.req_id))
		return 0;

	if (env.json_path)
		emit_req_rpc_event_json(w, e);
	else
		emit_req_rpc_event(w, e);
	return 0;
}

static const char *req_task_event_str(enum wprof_req_event_kind kind)
{
	switch (kind) {
	case REQ_TASK_ENQUEUE: return "enqueue";
	case REQ_TASK_DEQUEUE: return "dequeue";
	case REQ_TASK_STATS:   return "stats";
	default:               return "unknown";
	}
}

static void emit_req_task_event_json(struct worker_state *w, const struct wevent *e,
				     const struct pmu_val *req_ctrs, u64 req_oncpu_ns, u64 req_offcpu_ns)
{
	struct json_state *j = &js;
	struct wprof_task task = wevent_resolve_task(w->dump_hdr, e->task_id);

	json_obj_start(j);
	json_kv_ts(j, "ts", e->ts - env.sess_start_ts);
	json_kv_str(j, "t", "req_task_event");
	json_task(j, "task", &task);
	json_kv_int(j, "cpu", e->cpu);
	if (env.emit_numa)
		json_kv_int(j, "numa", e->numa_node);
	json_kv_str(j, "event", req_task_event_str(e->req_task.req_task_event));
	json_kv_int(j, "req_id", e->req_task.req_id);
	json_kv_int(j, "req_task_id", e->req_task.req_task_id);
	if (e->req_task.wait_time_ns)
		json_kv_ts(j, "wait_time", e->req_task.wait_time_ns);
	if (req_ctrs) {
		json_kv_ts(j, "offcpu_dur", req_offcpu_ns);
		json_pmu_counters(j, NULL, req_ctrs, true /* diffs */, req_oncpu_ns);
	}
	json_obj_end(j);
}

static int process_req_task_event(struct worker_state *w, const struct wevent *e)
{
	if (!env.capture_requests || !env.capture_req_tasks)
		return 0;

	struct wprof_task task = wevent_resolve_task(w->dump_hdr, e->task_id);

	if (!should_trace_task(&task))
		return 0;

	if (w->req_allowlist.ids && !req_allowlist_has(&w->req_allowlist, task.pid, e->req_task.req_id))
		return 0;

	struct wprof_data_hdr *hdr = w->dump_hdr;
	const struct pmu_val *req_ctrs = NULL;
	u64 req_oncpu_ns = 0, req_offcpu_ns = 0;

	if (env.req_pmu_layer == REQ_PMU_TASKS) {
		struct task_state *st = task_state(w, &task);

		switch (e->req_task.req_task_event) {
		case REQ_TASK_ENQUEUE:
			break;
		case REQ_TASK_DEQUEUE:
			req_task_reset(st, wevent_pmu_vals(hdr, e->req_task.pmu_vals_id), e->ts);
			break;
		case REQ_TASK_STATS:
			/* without a DEQUEUE the task was caught in mid-flight; nothing was accumulated */
			if (st->req_task_set_ts && env.pmu_real_cnt) {
				req_task_oncpu_end(st, wevent_pmu_vals(hdr, e->req_task.pmu_vals_id), e->ts);
				req_ctrs = st->req_task_cum;
				req_oncpu_ns = st->req_task_cum_ns;
				req_offcpu_ns = (e->ts - st->req_task_set_ts) - req_oncpu_ns;
			}
			st->req_task_set_ts = 0;
			break;
		default:
			BUG("unhandled req task event %d\n", e->req_task.req_task_event);
		}
	}

	if (env.json_path)
		emit_req_task_event_json(w, e, req_ctrs, req_oncpu_ns, req_offcpu_ns);
	else
		emit_req_task_event(w, e, req_ctrs, req_oncpu_ns, req_offcpu_ns);
	return 0;
}

/*
 * Per-PID CUDA fallback track for orphan sync events that have no stream
 * association (or reference a stream we never saw a kernel/memcpy/memset on,
 * meaning we don't know its device). Emitted lazily from process_cuda_sync;
 * the regular kernel/memcpy/memset paths attach directly to the GPU+stream
 * tracks and never trigger this. PIDs without orphan syncs produce no
 * fallback row, keeping the top-level CUDA folder clean.
 */
static u64 ensure_cuda_proc_track(int pid, const char *proc_name)
{
	struct track_state *s = track_state_get_or_add(DTK_CUDA_PROC, pid, 0);

	if (!s->exists) {
		__emit_track_descr(s->track_id, TRACK_UUID_CUDA,
				   sfmt("%s %d (CUDA)", proc_name, pid), 0,
				   CHILD_ORDER_CHRONO, MERGE_BY_NAME, 0);
		s->exists = true;
	}
	return s->track_id;
}

static void emit_cuda_device_props(struct wprof_data_hdr *hdr, u64 track_uuid, int pid, u32 gpu_id)
{
	const struct wcuda_device *d = cuda_dev_find(pid, gpu_id);
	const char *name;

	if (!d)
		return;
	name = wevent_str(hdr, d->name_stroff);

	emit_instant(track_uuid, env.sess_start_ts, sfmt("%s (PID %d)", name, pid), IID_CAT_CUDA_DEVICE) {
		emit_kv_int(IID_ANNK_CUDA_DEVICE_ID, d->id);
		emit_kv_str("name", name);
		emit_kv_str("uuid", uuid_str(d->uuid));
		emit_kv_str("pci_bus_id", cuda_pci_bus_id_str(d));
		emit_kv_fmt(__pb_annk("compute_capability"), "%u.%u", d->compute_major, d->compute_minor);
		emit_kv_int("total_mem", d->total_mem);
		emit_kv_int("num_sms", d->num_sms);
		emit_kv_int("warp_size", d->warp_size);
		emit_kv_int("max_threads_per_block", d->max_threads_per_block);
		emit_kv_int("max_threads_per_sm", d->max_threads_per_sm);
		emit_kv_int("max_blocks_per_sm", d->max_blocks_per_sm);
		emit_kv_int("regs_per_block", d->regs_per_block);
		emit_kv_int("regs_per_sm", d->regs_per_sm);
		emit_kv_int("smem_per_block", d->smem_per_block);
		emit_kv_int("smem_per_block_optin", d->smem_per_block_optin);
		emit_kv_int("smem_per_sm", d->smem_per_sm);
		emit_kv_int("reserved_smem_per_block", d->reserved_smem_per_block);
		emit_kv_int("l2_cache_size", d->l2_cache_size);
		emit_kv_int("clock_rate_khz", d->clock_rate_khz);
		emit_kv_int("mem_clock_rate_khz", d->mem_clock_rate_khz);
		emit_kv_int("mem_bus_width", d->mem_bus_width);
		emit_kv_int("driver_version", d->driver_version);
		emit_kv_int("cupti_version", d->cupti_version);
	}
}

static u64 ensure_cuda_proc_gpu_track(struct wprof_data_hdr *hdr, int pid, u32 gpu_id)
{
	struct track_state *s = track_state_get_or_add(DTK_CUDA_PROC_GPU, pid, gpu_id);

	if (!s->exists) {
		emit_track_descr(s->track_id, TRACK_UUID_CUDA,
				 sfmt("GPU #%u", gpu_id), gpu_id + 1);
		s->exists = true;
		emit_cuda_device_props(hdr, s->track_id, pid, gpu_id);
	}
	return s->track_id;
}

static u64 ensure_cuda_proc_stream_track(int pid, u32 gpu_id, u32 stream_id, const char *proc_name)
{
	struct track_state *s = track_state_get_or_add(DTK_CUDA_PROC_STREAM, pid, stream_id);

	if (!s->exists) {
		struct track_state *gpu = track_state_find(DTK_CUDA_PROC_GPU, pid, gpu_id);
		s->stream.gpu_track_id = gpu->track_id;
		__emit_track_descr(s->track_id, gpu->track_id,
				   sfmt("Stream #%u (%s %d)", stream_id, proc_name, pid), 0,
				   CHILD_ORDER_CHRONO, MERGE_BY_NAME, 0);
		s->exists = true;
	}
	return s->track_id;
}

/*
 * A sync's CPU-side wait spans multiple GPU ops, so it can't live on the stream
 * track without crossing them. Put it on a same-named sibling under the same GPU
 * so Perfetto merges the two into one row.
 */
static u64 ensure_cuda_proc_stream_sync_track(int pid, u32 stream_id, const char *proc_name)
{
	struct track_state *sync = track_state_get_or_add(DTK_CUDA_PROC_STREAM_SYNC, pid, stream_id);

	if (!sync->exists) {
		struct track_state *stream = track_state_find(DTK_CUDA_PROC_STREAM, pid, stream_id);
		__emit_track_descr(sync->track_id, stream->stream.gpu_track_id,
				   sfmt("Stream #%u (%s %d)", stream_id, proc_name, pid), 0,
				   CHILD_ORDER_CHRONO, MERGE_BY_NAME, 0);
		sync->exists = true;
	}
	return sync->track_id;
}

static u64 ensure_cuda_api_track(int tid, const char *comm)
{
	struct track_state *s = track_state_get_or_add(DTK_THREAD_CUDA, tid, 0);

	if (!s->exists) {
		__emit_track_descr(s->track_id, TRACK_UUID(TK_THREAD, tid),
				   "CUDA", s->kind, CHILD_ORDER_CHRONO, MERGE_BY_NAME, 0);
		s->exists = true;
	}
	return s->track_id;
}

/*
 * Overhead rides its own track (so it can overlap the API slices without
 * breaking nesting), but shares the "CUDA" name so Perfetto merges it into the
 * thread's CUDA API row instead of showing a separate overhead track.
 */
static u64 ensure_cuda_overhead_thread_track(int tid, const char *comm)
{
	struct track_state *s = track_state_get_or_add(DTK_THREAD_CUDA_OVERHEAD, tid, 0);

	if (!s->exists) {
		__emit_track_descr(s->track_id, TRACK_UUID(TK_THREAD, tid),
				   "CUDA", DTK_THREAD_CUDA, CHILD_ORDER_CHRONO, MERGE_BY_NAME, 0);
		s->exists = true;
	}
	return s->track_id;
}

/*
 * Process-attributed overhead (device/context/stream) merges into the process's
 * "(CUDA)" row, matching the by-name merge used for the per-thread case.
 */
static u64 ensure_cuda_overhead_proc_track(int pid, const char *proc_name)
{
	struct track_state *s = track_state_get_or_add(DTK_CUDA_PROC_OVERHEAD, pid, 0);

	if (!s->exists) {
		__emit_track_descr(s->track_id, TRACK_UUID_CUDA,
				   sfmt("%s %d (CUDA)", proc_name, pid), 0,
				   CHILD_ORDER_CHRONO, MERGE_BY_NAME, 0);
		s->exists = true;
	}
	return s->track_id;
}

static bool is_time_range_in_session(u64 start_ts, u64 end_ts)
{
	if (ts_before(end_ts, env.sess_start_ts))
		return false;
	if (ts_after(start_ts, env.sess_end_ts))
		return false;
	return true;
}

/*
 * Simplify a demangled C++ function name by stripping template parameters,
 * anonymous namespace markers, and function arguments, in place. Examples:
 *   "foo::bar<int, std::vector<char>>::baz(int, char*)" -> "foo::bar::baz"
 *   "foo::(anonymous namespace)::bar(void)" -> "foo::::bar"
 */
static void simplify_demangled_name(char *name)
{
	int i, j, nest_lvl = 0;

	for (i = 0, j = 0; name[i]; i++) {
		/* skip the (anonymous namespace) marker wholesale, wherever it appears */
		if (name[i] == '(' && strncmp(&name[i], "(anonymous namespace)", 21) == 0) {
			i += 20; /* the loop's i++ steps past the rest of the marker */
			continue;
		}
		/* blah<whatever> -> blah (nesting tracked only by <>) */
		if (name[i] == '<') {
			nest_lvl++;
			continue;
		}
		if (name[i] == '>') {
			nest_lvl--;
			continue;
		}

		/* func(args...) -> func (stop at top-level opening paren) */
		if (nest_lvl == 0 && name[i] == '(')
			break;

		if (nest_lvl == 0) {
			name[j] = name[i];
			j++;
		}
	}
	name[j] = '\0';
}

/* rendered comms lists and dtype; annotations point into these until the event is written out */
static __thread struct sbuf pytorch_comms_bufs[NR_PYTORCH_COMMS_LISTS];
static __thread struct sbuf pytorch_comms_dtype_buf;

static const struct wpytorch_comms *pytorch_comms(const struct wevent *e, const struct wpytorch_entry_ext **ext)
{
	const struct wpytorch_entry_ext *x = wevent_pytorch_ext(e);

	if (!x || env.capture_pytorch_comms != TRUE)
		return NULL;
	*ext = x;
	return wpytorch_ext_comms(x);
}

static const char *pytorch_comms_dtype(const struct wpytorch_comms *c)
{
	sbuf_reset(&pytorch_comms_dtype_buf);
	pytorch_put_dtype(&pytorch_comms_dtype_buf, c->dtype);
	return sbuf_str(&pytorch_comms_dtype_buf);
}

static void emit_pytorch_comms(struct wprof_data_hdr *hdr, const struct wevent *e)
{
	const struct wpytorch_entry_ext *ext;
	const struct wpytorch_comms *c = pytorch_comms(e, &ext);
	struct sbuf *bufs = pytorch_comms_bufs;
	const char *coll, *pg_name, *pg_desc, *s;
	s64 peer;
	u64 n;
	int dict;

	if (!c)
		return;

	coll = wevent_str(hdr, c->coll_name_off);
	pg_name = wevent_str(hdr, c->pg_name_off);
	pg_desc = wevent_str(hdr, c->pg_desc_off);
	dict = emit_kv_dict_begin(IID_ANNK_COMMS);
	emit_kv_str(IID_ANNK_COMMS_COLLECTIVE, iid_str(emit_intern_str(&em.annv_iids, coll), coll));
	emit_kv_str(IID_ANNK_COMMS_PG_NAME, iid_str(emit_intern_str(&em.annv_iids, pg_name), pg_name));
	emit_kv_str(IID_ANNK_COMMS_PG_DESC, iid_str(emit_intern_str(&em.annv_iids, pg_desc), pg_desc));
	emit_kv_int(IID_ANNK_COMMS_RANK, c->rank);
	emit_kv_int(IID_ANNK_COMMS_GROUP_SIZE, c->group_size);
	emit_kv_int(IID_ANNK_COMMS_GLOBAL_RANK_START, c->global_rank_start);
	emit_kv_int(IID_ANNK_COMMS_GLOBAL_RANK_STRIDE, c->global_rank_stride);
	if (c->global_rank_stride > 0) {
		s = pytorch_comms_render(ext, PTCL_GROUP_RANKS, &bufs[PTCL_GROUP_RANKS], &n);
		emit_kv_str(IID_ANNK_COMMS_GROUP_RANKS, iid_str(emit_intern_str(&em.annv_iids, s), s));
	}
	peer = pytorch_comms_peer(coll, c);
	if (peer >= 0)
		emit_kv_int(IID_ANNK_COMMS_PEER_GLOBAL_RANK, peer);
	s = pytorch_comms_dtype(c);
	emit_kv_str(IID_ANNK_COMMS_DTYPE, iid_str(emit_intern_str(&em.annv_iids, s), s));
	emit_kv_int(IID_ANNK_COMMS_IN_NELEMS, c->in_nelems);
	emit_kv_int(IID_ANNK_COMMS_OUT_NELEMS, c->out_nelems);
	s = pytorch_comms_render(ext, PTCL_IN_SPLITS, &bufs[PTCL_IN_SPLITS], &n);
	if (n > 0)
		emit_kv_str(IID_ANNK_COMMS_IN_SPLIT_SIZES, s);
	if (n > WPYTORCH_COMMS_LIST_MAX)
		emit_kv_int(IID_ANNK_COMMS_IN_SPLIT_CNT, n);
	s = pytorch_comms_render(ext, PTCL_OUT_SPLITS, &bufs[PTCL_OUT_SPLITS], &n);
	if (n > 0)
		emit_kv_str(IID_ANNK_COMMS_OUT_SPLIT_SIZES, s);
	if (n > WPYTORCH_COMMS_LIST_MAX)
		emit_kv_int(IID_ANNK_COMMS_OUT_SPLIT_CNT, n);
	if (c->seq >= 0) {
		emit_kv_int(IID_ANNK_COMMS_SEQ, c->seq);
		/* a string: Perfetto shows uint64 args as int64 */
		emit_kv_fmt(__pb_annk(IID_ANNK_COMMS_ID), "%llu", pytorch_comms_id(pg_name, c));
	}
	emit_kv_bool(IID_ANNK_COMMS_P2P, c->flags & WPYTORCH_COMMS_P2P);
	emit_kv_bool(IID_ANNK_COMMS_ASYNC, c->flags & WPYTORCH_COMMS_ASYNC);
	emit_kv_dict_end(dict);
}

static void emit_pytorch_comms_json(struct json_state *j, struct wprof_data_hdr *hdr, const struct wevent *e)
{
	const struct wpytorch_entry_ext *ext;
	const struct wpytorch_comms *c = pytorch_comms(e, &ext);
	struct sbuf *bufs = pytorch_comms_bufs;
	const char *coll, *pg_name;
	s64 peer;
	u64 n;

	if (!c)
		return;

	coll = wevent_str(hdr, c->coll_name_off);
	pg_name = wevent_str(hdr, c->pg_name_off);
	json_subobj_start(j, "comms");
	json_kv_str(j, "collective", coll);
	json_kv_str(j, "pg_name", pg_name);
	json_kv_str(j, "pg_desc", wevent_str(hdr, c->pg_desc_off));
	json_kv_int(j, "rank", c->rank);
	json_kv_int(j, "group_size", c->group_size);
	json_kv_int(j, "global_rank_start", c->global_rank_start);
	json_kv_int(j, "global_rank_stride", c->global_rank_stride);
	if (c->global_rank_stride > 0) {
		pytorch_comms_render(ext, PTCL_GROUP_RANKS, &bufs[PTCL_GROUP_RANKS], &n);
		json_key(j, "group_ranks");
		json_write(j, bufs[PTCL_GROUP_RANKS].buf, bufs[PTCL_GROUP_RANKS].len);
	}
	peer = pytorch_comms_peer(coll, c);
	if (peer >= 0)
		json_kv_int(j, "peer_global_rank", peer);
	json_kv_str(j, "dtype", pytorch_comms_dtype(c));
	json_kv_int(j, "in_nelems", c->in_nelems);
	json_kv_int(j, "out_nelems", c->out_nelems);
	pytorch_comms_render(ext, PTCL_IN_SPLITS, &bufs[PTCL_IN_SPLITS], &n);
	if (n > 0) {
		json_key(j, "in_split_sizes");
		json_write(j, bufs[PTCL_IN_SPLITS].buf, bufs[PTCL_IN_SPLITS].len);
	}
	if (n > WPYTORCH_COMMS_LIST_MAX)
		json_kv_int(j, "in_split_cnt", n);
	pytorch_comms_render(ext, PTCL_OUT_SPLITS, &bufs[PTCL_OUT_SPLITS], &n);
	if (n > 0) {
		json_key(j, "out_split_sizes");
		json_write(j, bufs[PTCL_OUT_SPLITS].buf, bufs[PTCL_OUT_SPLITS].len);
	}
	if (n > WPYTORCH_COMMS_LIST_MAX)
		json_kv_int(j, "out_split_cnt", n);
	if (c->seq >= 0) {
		json_kv_int(j, "seq", c->seq);
		json_kv_uint(j, "comms_id", pytorch_comms_id(pg_name, c));
	}
	json_kv_bool(j, "p2p", c->flags & WPYTORCH_COMMS_P2P);
	json_kv_bool(j, "async", c->flags & WPYTORCH_COMMS_ASYNC);
	json_obj_end(j);
}

static void emit_gpu_delay(u64 ts, int pid, u32 corr_id)
{
	struct cuda_corr_info *ci = cuda_corr_pop(pid, corr_id);
	if (ci && ci->api_ts)
		emit_kv_float(IID_ANNK_CUDA_GPU_DELAY_US, "%.3lf", (ts - ci->api_ts) / 1000.0);
	free(ci);
}

/* EV_CUDA_KERNEL */
static void emit_cuda_kernel(struct worker_state *w, const struct wevent *e)
{
	const struct wevent_cuda_kernel *cu = &e->cuda_kernel;
	struct wprof_data_hdr *hdr = w->dump_hdr;
	struct wprof_task task = wevent_resolve_task(hdr, e->task_id);

	ensure_cuda_proc_gpu_track(hdr, task.pid, cu->device_id);
	u64 track_uuid = ensure_cuda_proc_stream_track(task.pid, cu->device_id, cu->stream_id, task.pcomm);

	const char *cuda_kern_name = wevent_str(hdr, cu->name_stroff);

	char demangled_buf[4096];
	const char *cuda_kern_name_demangled = NULL;
	if (demangle_symbol(cuda_kern_name, demangled_buf, sizeof(demangled_buf)) >= 0) {
		simplify_demangled_name(demangled_buf);
		cuda_kern_name_demangled = demangled_buf;
	}

	const char *name = cuda_kern_name_demangled ?: cuda_kern_name;
	pb_iid name_iid = emit_intern_str(&em.name_iids, name);
	const struct wevent *comms_op = cuda_corr_comms_op(task.pid, cu->corr_id);

	emit_slice_begin(track_uuid, clamp_ts(e->ts), iid_str(name_iid, name), IID_CAT_CUDA_KERNEL) {
		if (name != cuda_kern_name) {
			pb_iid mangled_name_iid = emit_intern_str(&em.annv_iids, cuda_kern_name);
			emit_kv_str(IID_ANNK_CUDA_MANGLED_NAME, iid_str(mangled_name_iid, cuda_kern_name));
		}

		emit_gpu_delay(e->ts, task.pid, cu->corr_id);

		emit_kv_int(IID_ANNK_CUDA_DEVICE_ID, cu->device_id);
		emit_kv_int(IID_ANNK_CUDA_STREAM_ID, cu->stream_id);
		emit_kv_int(IID_ANNK_CUDA_CONTEXT_ID, cu->ctx_id);
		emit_kv_int(IID_ANNK_CUDA_BLOCK_X, cu->block_x);
		emit_kv_int(IID_ANNK_CUDA_BLOCK_Y, cu->block_y);
		emit_kv_int(IID_ANNK_CUDA_BLOCK_Z, cu->block_z);
		emit_kv_int(IID_ANNK_CUDA_GRID_X, cu->grid_x);
		emit_kv_int(IID_ANNK_CUDA_GRID_Y, cu->grid_y);
		emit_kv_int(IID_ANNK_CUDA_GRID_Z, cu->grid_z);

		if (e->sz >= offsetofend(struct wevent, cuda_kernel.cluster_z)) {
			emit_kv_int(IID_ANNK_CUDA_REGS_PER_THREAD, cu->regs_per_thread);
			emit_kv_int(IID_ANNK_CUDA_STATIC_SMEM, cu->static_smem);
			emit_kv_int(IID_ANNK_CUDA_DYNAMIC_SMEM, cu->dynamic_smem);
			if (cu->local_mem_per_thread)
				emit_kv_int(IID_ANNK_CUDA_LOCAL_MEM, cu->local_mem_per_thread);
			emit_kv_int(IID_ANNK_CUDA_SMEM_CARVEOUT, cu->smem_carveout);
			if (cu->graph_id) {
				emit_kv_int(IID_ANNK_CUDA_GRAPH_ID, cu->graph_id);
				emit_kv_int(IID_ANNK_CUDA_GRAPH_NODE_ID, cu->graph_node_id);
			}
			emit_kv_int(IID_ANNK_CUDA_CHANNEL_ID, cu->channel_id);
			emit_kv_str(IID_ANNK_CUDA_CHANNEL_TYPE, cuda_channel_type_str(cu->channel_type));
			if (cu->cluster_x) {
				emit_kv_int(IID_ANNK_CUDA_CLUSTER_X, cu->cluster_x);
				emit_kv_int(IID_ANNK_CUDA_CLUSTER_Y, cu->cluster_y);
				emit_kv_int(IID_ANNK_CUDA_CLUSTER_Z, cu->cluster_z);
			}
		}
		if (e->sz >= offsetofend(struct wevent, cuda_kernel.priority) && cu->priority)
			emit_kv_int(IID_ANNK_CUDA_PRIORITY, cu->priority);
		if (comms_op)
			emit_pytorch_comms(hdr, comms_op);

		emit_flow_id2(FLOW_CUDA, task.pid, cu->corr_id);
	}

	emit_slice_end(track_uuid, clamp_ts(cu->end_ts), iid_str(name_iid, name), IID_CAT_CUDA_KERNEL);
}

static void emit_cuda_kernel_json(struct worker_state *w, const struct wevent *e)
{
	struct json_state *j = &js;
	const struct wevent_cuda_kernel *cu = &e->cuda_kernel;
	struct wprof_task task = wevent_resolve_task(w->dump_hdr, e->task_id);
	const struct wevent *comms_op;

	json_obj_start(j);
	json_kv_ts(j, "ts", clamp_ts(e->ts) - env.sess_start_ts);
	json_kv_str(j, "t", "cuda_kernel");
	json_task(j, "task", &task);
	json_kv_ts(j, "dur", clamp_ts(cu->end_ts) - clamp_ts(e->ts));
	json_kv_int(j, "cpu", e->cpu);
	if (env.emit_numa)
		json_kv_int(j, "numa", e->numa_node);
	json_kv_str(j, "name", wevent_str(w->dump_hdr, cu->name_stroff));
	json_kv_int(j, "device_id", cu->device_id);
	json_kv_int(j, "stream_id", cu->stream_id);
	json_subarr_start(j, "grid");
	json_arr_int(j, cu->grid_x);
	json_arr_int(j, cu->grid_y);
	json_arr_int(j, cu->grid_z);
	json_arr_end(j);
	json_subarr_start(j, "block");
	json_arr_int(j, cu->block_x);
	json_arr_int(j, cu->block_y);
	json_arr_int(j, cu->block_z);
	json_arr_end(j);
	json_kv_int(j, "corr_id", cu->corr_id);

	if (e->sz >= offsetofend(struct wevent, cuda_kernel.cluster_z)) {
		json_kv_int(j, "regs_per_thread", cu->regs_per_thread);
		json_kv_int(j, "static_smem", cu->static_smem);
		json_kv_int(j, "dynamic_smem", cu->dynamic_smem);
		if (cu->local_mem_per_thread)
			json_kv_int(j, "local_mem_per_thread", cu->local_mem_per_thread);
		json_kv_int(j, "smem_carveout", cu->smem_carveout);
		if (cu->graph_id) {
			json_kv_uint(j, "graph_id", cu->graph_id);
			json_kv_uint(j, "graph_node_id", cu->graph_node_id);
		}
		json_kv_uint(j, "channel_id", cu->channel_id);
		json_kv_str(j, "channel_type", cuda_channel_type_str(cu->channel_type));
		if (cu->cluster_x) {
			json_subarr_start(j, "cluster");
			json_arr_int(j, cu->cluster_x);
			json_arr_int(j, cu->cluster_y);
			json_arr_int(j, cu->cluster_z);
			json_arr_end(j);
		}
	}
	if (e->sz >= offsetofend(struct wevent, cuda_kernel.priority) && cu->priority)
		json_kv_int(j, "priority", cu->priority);
	comms_op = cuda_corr_comms_op(task.pid, cu->corr_id);
	if (comms_op)
		emit_pytorch_comms_json(j, w->dump_hdr, comms_op);
	json_obj_end(j);
}

static int process_cuda_kernel(struct worker_state *w, const struct wevent *e)
{
	if (!env.capture_cuda)
		return 0;

	struct wprof_task task = wevent_resolve_task(w->dump_hdr, e->task_id);
	if (!should_trace_task(&task))
		return 0;

	if (!is_time_range_in_session(e->ts, e->cuda_kernel.end_ts))
		return 0;

	if (env.json_path)
		emit_cuda_kernel_json(w, e);
	else
		emit_cuda_kernel(w, e);
	return 0;
}

/* EV_CUDA_MEMCPY */
static void emit_cuda_memcpy(struct worker_state *w, const struct wevent *e)
{
	const struct wevent_cuda_memcpy *cu = &e->cuda_memcpy;
	struct wprof_data_hdr *hdr = w->dump_hdr;
	struct wprof_task task = wevent_resolve_task(hdr, e->task_id);

	ensure_cuda_proc_gpu_track(hdr, task.pid, cu->device_id);
	u64 track_uuid = ensure_cuda_proc_stream_track(task.pid, cu->device_id, cu->stream_id, task.pcomm);

	pb_iid name_iid, kind_iid;
	if (cu->copy_kind >= CUDA_MEMCPY_UNKN && cu->copy_kind < NR_CUDA_MEMCPY_KIND) {
		name_iid = IID_NAME_CUDA_MEMCPY + cu->copy_kind;
		kind_iid = IID_ANNV_CUDA_MEMCPY_KIND + cu->copy_kind;
	} else {
		name_iid = IID_NONE;
		kind_iid = IID_NONE;
	}

	const char *copy_kind_str = cuda_memcpy_kind_str(cu->copy_kind);
	struct pb_str name = iid_str(name_iid, sfmt("%s:%s", "memcpy", copy_kind_str));

	emit_slice_begin(track_uuid, clamp_ts(e->ts), name, IID_CAT_CUDA_MEMCPY) {
		emit_gpu_delay(e->ts, task.pid, cu->corr_id);

		emit_kv_int(IID_ANNK_CUDA_BYTE_CNT, cu->byte_cnt);
		emit_kv_str(IID_ANNK_CUDA_KIND, iid_str(kind_iid, copy_kind_str));

		pb_iid src_kind_iid = cu->src_kind >= CUDA_MEM_UNKN && cu->src_kind < NR_CUDA_MEMORY_KIND
			? IID_ANNV_CUDA_MEMORY_KIND + cu->src_kind : IID_NONE;
		pb_iid dst_kind_iid = cu->dst_kind >= CUDA_MEM_UNKN && cu->dst_kind < NR_CUDA_MEMORY_KIND
			? IID_ANNV_CUDA_MEMORY_KIND + cu->dst_kind : IID_NONE;
		emit_kv_str(IID_ANNK_CUDA_SRC_KIND, iid_str(src_kind_iid, cuda_memory_kind_str(cu->src_kind)));
		emit_kv_str(IID_ANNK_CUDA_DST_KIND, iid_str(dst_kind_iid, cuda_memory_kind_str(cu->dst_kind)));

		emit_kv_int(IID_ANNK_CUDA_DEVICE_ID, cu->device_id);
		if (cu->src_device_id != cu->dst_device_id) {
			emit_kv_int(IID_ANNK_CUDA_SRC_DEVICE_ID, cu->src_device_id);
			emit_kv_int(IID_ANNK_CUDA_DST_DEVICE_ID, cu->dst_device_id);
		}
		emit_kv_int(IID_ANNK_CUDA_STREAM_ID, cu->stream_id);
		emit_kv_int(IID_ANNK_CUDA_CONTEXT_ID, cu->ctx_id);
		if (e->sz >= offsetofend(struct wevent, cuda_memcpy.graph_node_id)) {
			if (cu->graph_id) {
				emit_kv_int(IID_ANNK_CUDA_GRAPH_ID, cu->graph_id);
				emit_kv_int(IID_ANNK_CUDA_GRAPH_NODE_ID, cu->graph_node_id);
			}
			emit_kv_int(IID_ANNK_CUDA_CHANNEL_ID, cu->channel_id);
			emit_kv_str(IID_ANNK_CUDA_CHANNEL_TYPE, cuda_channel_type_str(cu->channel_type));
		}

		emit_flow_id2(FLOW_CUDA, task.pid, cu->corr_id);
	}

	emit_slice_end(track_uuid, clamp_ts(cu->end_ts), name, IID_CAT_CUDA_MEMCPY);
}

static void emit_cuda_memcpy_json(struct worker_state *w, const struct wevent *e)
{
	struct json_state *j = &js;
	const struct wevent_cuda_memcpy *cu = &e->cuda_memcpy;
	struct wprof_task task = wevent_resolve_task(w->dump_hdr, e->task_id);

	json_obj_start(j);
	json_kv_ts(j, "ts", clamp_ts(e->ts) - env.sess_start_ts);
	json_kv_str(j, "t", "cuda_memcpy");
	json_task(j, "task", &task);
	json_kv_ts(j, "dur", clamp_ts(cu->end_ts) - clamp_ts(e->ts));
	json_kv_int(j, "cpu", e->cpu);
	if (env.emit_numa)
		json_kv_int(j, "numa", e->numa_node);
	json_kv_int(j, "byte_cnt", cu->byte_cnt);
	json_kv_str(j, "kind", cuda_memcpy_kind_str(cu->copy_kind));
	json_kv_str(j, "src_kind", cuda_memory_kind_str(cu->src_kind));
	json_kv_str(j, "dst_kind", cuda_memory_kind_str(cu->dst_kind));
	json_kv_int(j, "device_id", cu->device_id);
	json_kv_int(j, "src_device_id", cu->src_device_id);
	json_kv_int(j, "dst_device_id", cu->dst_device_id);
	json_kv_int(j, "stream_id", cu->stream_id);
	json_kv_int(j, "corr_id", cu->corr_id);
	if (e->sz >= offsetofend(struct wevent, cuda_memcpy.graph_node_id)) {
		if (cu->graph_id) {
			json_kv_uint(j, "graph_id", cu->graph_id);
			json_kv_uint(j, "graph_node_id", cu->graph_node_id);
		}
		json_kv_uint(j, "channel_id", cu->channel_id);
		json_kv_str(j, "channel_type", cuda_channel_type_str(cu->channel_type));
	}
	json_obj_end(j);
}

static int process_cuda_memcpy(struct worker_state *w, const struct wevent *e)
{
	if (!env.capture_cuda)
		return 0;

	struct wprof_task task = wevent_resolve_task(w->dump_hdr, e->task_id);
	if (!should_trace_task(&task))
		return 0;

	if (!is_time_range_in_session(e->ts, e->cuda_memcpy.end_ts))
		return 0;

	if (env.json_path)
		emit_cuda_memcpy_json(w, e);
	else
		emit_cuda_memcpy(w, e);
	return 0;
}

/* EV_CUDA_MEMSET */
static void emit_cuda_memset(struct worker_state *w, const struct wevent *e)
{
	const struct wevent_cuda_memset *cu = &e->cuda_memset;
	struct wprof_data_hdr *hdr = w->dump_hdr;
	struct wprof_task task = wevent_resolve_task(hdr, e->task_id);

	ensure_cuda_proc_gpu_track(hdr, task.pid, cu->device_id);
	u64 track_uuid = ensure_cuda_proc_stream_track(task.pid, cu->device_id, cu->stream_id, task.pcomm);

	pb_iid name_iid, kind_iid;
	if (cu->mem_kind >= CUDA_MEM_UNKN && cu->mem_kind < NR_CUDA_MEMORY_KIND) {
		name_iid = IID_NAME_CUDA_MEMSET + cu->mem_kind;
		kind_iid = IID_ANNV_CUDA_MEMORY_KIND + cu->mem_kind;
	} else {
		name_iid = IID_NONE;
		kind_iid = IID_NONE;
	}
	const char *mem_kind_str = cuda_memory_kind_str(cu->mem_kind);
	struct pb_str name = iid_str(name_iid, sfmt("%s:%s", "memset", mem_kind_str));

	emit_slice_begin(track_uuid, clamp_ts(e->ts), name, IID_CAT_CUDA_MEMSET) {
		emit_gpu_delay(e->ts, task.pid, cu->corr_id);

		emit_kv_int(IID_ANNK_CUDA_BYTE_CNT, cu->byte_cnt);
		emit_kv_str(IID_ANNK_CUDA_KIND, iid_str(kind_iid, mem_kind_str));
		emit_kv_int(IID_ANNK_CUDA_DEVICE_ID, cu->device_id);
		emit_kv_int(IID_ANNK_CUDA_STREAM_ID, cu->stream_id);
		emit_kv_int(IID_ANNK_CUDA_CONTEXT_ID, cu->ctx_id);
		if (e->sz >= offsetofend(struct wevent, cuda_memset.graph_node_id)) {
			if (cu->graph_id) {
				emit_kv_int(IID_ANNK_CUDA_GRAPH_ID, cu->graph_id);
				emit_kv_int(IID_ANNK_CUDA_GRAPH_NODE_ID, cu->graph_node_id);
			}
			emit_kv_int(IID_ANNK_CUDA_CHANNEL_ID, cu->channel_id);
			emit_kv_str(IID_ANNK_CUDA_CHANNEL_TYPE, cuda_channel_type_str(cu->channel_type));
		}

		emit_flow_id2(FLOW_CUDA, task.pid, cu->corr_id);
	}

	emit_slice_end(track_uuid, clamp_ts(cu->end_ts), name, IID_CAT_CUDA_MEMSET);
}

static void emit_cuda_memset_json(struct worker_state *w, const struct wevent *e)
{
	struct json_state *j = &js;
	const struct wevent_cuda_memset *cu = &e->cuda_memset;
	struct wprof_task task = wevent_resolve_task(w->dump_hdr, e->task_id);

	json_obj_start(j);
	json_kv_ts(j, "ts", clamp_ts(e->ts) - env.sess_start_ts);
	json_kv_str(j, "t", "cuda_memset");
	json_task(j, "task", &task);
	json_kv_ts(j, "dur", clamp_ts(cu->end_ts) - clamp_ts(e->ts));
	json_kv_int(j, "cpu", e->cpu);
	if (env.emit_numa)
		json_kv_int(j, "numa", e->numa_node);
	json_kv_int(j, "byte_cnt", cu->byte_cnt);
	json_kv_str(j, "kind", cuda_memory_kind_str(cu->mem_kind));
	json_kv_int(j, "device_id", cu->device_id);
	json_kv_int(j, "stream_id", cu->stream_id);
	json_kv_int(j, "corr_id", cu->corr_id);
	if (e->sz >= offsetofend(struct wevent, cuda_memset.graph_node_id)) {
		if (cu->graph_id) {
			json_kv_uint(j, "graph_id", cu->graph_id);
			json_kv_uint(j, "graph_node_id", cu->graph_node_id);
		}
		json_kv_uint(j, "channel_id", cu->channel_id);
		json_kv_str(j, "channel_type", cuda_channel_type_str(cu->channel_type));
	}
	json_obj_end(j);
}

static int process_cuda_memset(struct worker_state *w, const struct wevent *e)
{
	if (!env.capture_cuda)
		return 0;

	struct wprof_task task = wevent_resolve_task(w->dump_hdr, e->task_id);
	if (!should_trace_task(&task))
		return 0;

	if (!is_time_range_in_session(e->ts, e->cuda_memset.end_ts))
		return 0;

	if (env.json_path)
		emit_cuda_memset_json(w, e);
	else
		emit_cuda_memset(w, e);
	return 0;
}

/* EV_CUDA_SYNC */
static void emit_cuda_sync(struct worker_state *w, const struct wevent *e)
{
	const struct wevent_cuda_sync *cu = &e->cuda_sync;
	struct wprof_data_hdr *hdr = w->dump_hdr;
	struct wprof_task task = wevent_resolve_task(hdr, e->task_id);
	u64 track_uuid;

	if ((int)cu->stream_id == -1 /* CUPTI_SYNCHRONIZATION_INVALID_VALUE */) {
		/*
		 * some SYNC events don't have stream association,
		 * so we put them on "global" (CUDA) process track
		 */
		track_uuid = ensure_cuda_proc_track(task.pid, task.pcomm);
	} else if (track_state_find(DTK_CUDA_PROC_STREAM, task.pid, cu->stream_id)) {
		/*
		 * SYNC events don't record device ID (only in CUDA 13+, which we don't take
		 * advantage of just yet), so we can't build the GPU->stream structure from
		 * scratch here; reuse the existing stream track's GPU parent and put SYNC on
		 * its dedicated sync sub-track (UI-merged with the stream, no op crossing).
		 */
		track_uuid = ensure_cuda_proc_stream_sync_track(task.pid, cu->stream_id, task.pcomm);
	} else {
		/*
		 * otherwise we don't have GPU ID to ensure proper track structure, so put this
		 * sync event on (CUDA) process track
		 */
		track_uuid = ensure_cuda_proc_track(task.pid, task.pcomm);
	}

	pb_iid name_iid, kind_iid;
	if (cu->sync_type >= CUDA_SYNC_UNKN && cu->sync_type < NR_CUDA_SYNC_TYPE) {
		name_iid = IID_NAME_CUDA_SYNC + cu->sync_type;
		kind_iid = IID_ANNV_CUDA_SYNC_TYPE + cu->sync_type;
	} else {
		name_iid = IID_NONE;
		kind_iid = IID_NONE;
	}

	const char *sync_type_str = cuda_sync_type_str(cu->sync_type);
	struct pb_str name = iid_str(name_iid, sfmt("%s:%s", "sync", sync_type_str));

	emit_slice_begin(track_uuid, clamp_ts(e->ts), name, IID_CAT_CUDA_SYNC) {
		emit_gpu_delay(e->ts, task.pid, cu->corr_id);

		emit_kv_str(IID_ANNK_CUDA_KIND, iid_str(kind_iid, sync_type_str));
		emit_kv_int(IID_ANNK_CUDA_STREAM_ID, cu->stream_id);
		emit_kv_int(IID_ANNK_CUDA_CONTEXT_ID, cu->ctx_id);
		emit_kv_int(IID_ANNK_CUDA_EVENT_ID, cu->event_id);

		emit_flow_id2(FLOW_CUDA, task.pid, cu->corr_id);
	}

	emit_slice_end(track_uuid, clamp_ts(cu->end_ts), name, IID_CAT_CUDA_SYNC);
}

static void emit_cuda_sync_json(struct worker_state *w, const struct wevent *e)
{
	struct json_state *j = &js;
	const struct wevent_cuda_sync *cu = &e->cuda_sync;
	struct wprof_task task = wevent_resolve_task(w->dump_hdr, e->task_id);

	json_obj_start(j);
	json_kv_ts(j, "ts", clamp_ts(e->ts) - env.sess_start_ts);
	json_kv_str(j, "t", "cuda_sync");
	json_task(j, "task", &task);
	json_kv_ts(j, "dur", clamp_ts(cu->end_ts) - clamp_ts(e->ts));
	json_kv_int(j, "cpu", e->cpu);
	if (env.emit_numa)
		json_kv_int(j, "numa", e->numa_node);
	json_kv_str(j, "kind", cuda_sync_type_str(cu->sync_type));
	json_kv_int(j, "stream_id", cu->stream_id);
	json_kv_int(j, "corr_id", cu->corr_id);
	json_obj_end(j);
}

static int process_cuda_sync(struct worker_state *w, const struct wevent *e)
{
	if (!env.capture_cuda)
		return 0;

	struct wprof_task task = wevent_resolve_task(w->dump_hdr, e->task_id);
	if (!should_trace_task(&task))
		return 0;

	if (!is_time_range_in_session(e->ts, e->cuda_sync.end_ts))
		return 0;

	if (env.json_path)
		emit_cuda_sync_json(w, e);
	else
		emit_cuda_sync(w, e);
	return 0;
}

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Warray-bounds"
extern const char *cupti_driver_cbid_str_map[];
extern int cupti_driver_cbid_str_map_sz;

extern const char *cupti_runtime_cbid_str_map[];
extern int cupti_runtime_cbid_str_map_sz;

static const char *cuda_driver_cbid_str(int cbid)
{
	if (cbid <= 0 || cbid >= cupti_driver_cbid_str_map_sz)
		return "???";

	const char *s = cupti_driver_cbid_str_map[cbid];
	return s ?: "???";
}

static const char *cuda_runtime_cbid_str(int cbid)
{
	if (cbid <= 0 || cbid >= cupti_runtime_cbid_str_map_sz)
		return "???";

	const char *s = cupti_runtime_cbid_str_map[cbid];
	return s ?: "???";
}
#pragma GCC diagnostic pop

/* WCK_CUDA_API */
static void emit_cuda_api(struct worker_state *w, const struct wevent *e)
{
	struct wprof_data_hdr *hdr = w->dump_hdr;
	struct wprof_task task = wevent_resolve_task(hdr, e->task_id);

	emit_track_descrs(w, &task);

	u64 track_uuid = ensure_cuda_api_track(task.tid, task.comm);

	const char *name;
	switch (e->cuda_api.kind) {
	case WCUDA_CUDA_API_DRIVER: name = cuda_driver_cbid_str(e->cuda_api.cbid); break;
	case WCUDA_CUDA_API_RUNTIME: name = cuda_runtime_cbid_str(e->cuda_api.cbid); break;
	default: name = "???"; break;
	}

	pb_iid name_iid = emit_intern_str(&em.name_iids, name);
	int stack_id = (env.requested_stack_traces & ST_CUDA) ? e->cuda_api.cuda_stack_id : 0;

	emit_slice_begin(track_uuid, clamp_ts(e->ts), iid_str(name_iid, name), IID_CAT_CUDA_API) {
		emit_callstack(w, stack_id);

		if (e->cuda_api.corr_id != 0)
			emit_flow_id2(FLOW_CUDA, task.pid, e->cuda_api.corr_id);
	}

	emit_slice_end(track_uuid, clamp_ts(e->cuda_api.end_ts), iid_str(name_iid, name), IID_CAT_CUDA_API);

	bool py_split = env.capture_pytorch && !(env.emit_py_combine && env.capture_pytrace);
	enum dyn_track_kind py_kind = py_split ? DTK_PYTORCH : DTK_PYTRACE;
	struct track_state *py = track_state_find(py_kind, task.tid, 0);
	if (py && py->exists) {
		emit_slice_begin(py->track_id, clamp_ts(e->ts), iid_str(name_iid, name), IID_CAT_CUDA_API) {
			emit_callstack(w, stack_id);
			if (e->cuda_api.corr_id != 0)
				emit_flow_id2(FLOW_CUDA, task.pid, e->cuda_api.corr_id);
		}
		emit_slice_end(py->track_id, clamp_ts(e->cuda_api.end_ts), iid_str(name_iid, name), IID_CAT_CUDA_API);
	}
}

static void emit_cuda_api_json(struct worker_state *w, const struct wevent *e)
{
	struct json_state *j = &js;
	struct wprof_task task = wevent_resolve_task(w->dump_hdr, e->task_id);

	const char *name;
	switch (e->cuda_api.kind) {
	case WCUDA_CUDA_API_DRIVER: name = cuda_driver_cbid_str(e->cuda_api.cbid); break;
	case WCUDA_CUDA_API_RUNTIME: name = cuda_runtime_cbid_str(e->cuda_api.cbid); break;
	default: name = "???"; break;
	}

	json_obj_start(j);
	json_kv_ts(j, "ts", clamp_ts(e->ts) - env.sess_start_ts);
	json_kv_str(j, "t", "cuda_api");
	json_task(j, "task", &task);
	json_kv_ts(j, "dur", clamp_ts(e->cuda_api.end_ts) - clamp_ts(e->ts));
	json_kv_int(j, "cpu", e->cpu);
	if (env.emit_numa)
		json_kv_int(j, "numa", e->numa_node);
	json_kv_str(j, "name", name);
	json_kv_int(j, "corr_id", e->cuda_api.corr_id);
	if ((env.requested_stack_traces & ST_CUDA) && e->cuda_api.cuda_stack_id > 0)
		json_kv_int(j, "stack_id", e->cuda_api.cuda_stack_id);
	json_obj_end(j);
}

static int process_cuda_api(struct worker_state *w, const struct wevent *e)
{
	enum tristate capture = e->cuda_api.corr_id == 0 ? env.capture_cuda_bpf : env.capture_cuda;
	if (capture != TRUE)
		return 0;

	struct wprof_task task = wevent_resolve_task(w->dump_hdr, e->task_id);
	if (!should_trace_task(&task))
		return 0;

	if (!is_time_range_in_session(e->ts, e->cuda_api.end_ts))
		return 0;

	/* check if we failed to resolve TID at data capture time */
	if (task.tid == 0)
		return 0;

	if (e->cuda_api.corr_id != 0) {
		/* remember host-side API call timestamp, and the comms op it was made in */
		struct cuda_corr_info *ci = cuda_corr_get(task.pid, e->cuda_api.corr_id);
		struct task_state *st = task_state_try_get(w, &task);

		ci->api_ts = e->ts;
		if (st)
			ci->comms_op = st->comms_op;
	}

	if (env.json_path)
		emit_cuda_api_json(w, e);
	else
		emit_cuda_api(w, e);
	return 0;
}

/* WCK_CUDA_OVERHEAD */
static void emit_cuda_overhead(struct worker_state *w, const struct wevent *e)
{
	const struct wevent_cuda_overhead *ov = &e->cuda_overhead;
	struct wprof_data_hdr *hdr = w->dump_hdr;
	struct wprof_task task = wevent_resolve_task(hdr, e->task_id);
	bool dcs = wcuda_obj_is_dcs(ov->object_kind);
	u64 track_uuid;

	/*
	 * Thread-attributed overhead (e.g. JIT/driver compilation) rides a
	 * dedicated per-thread track; everything else (buffer flush, device/
	 * stream/context work) lands on a per-process overhead track so it never
	 * crosses the thread's own slices.
	 */
	if (ov->object_kind == WCUDA_OBJ_THREAD) {
		emit_track_descrs(w, &task);
		track_uuid = ensure_cuda_overhead_thread_track(task.tid, task.comm);
	} else {
		track_uuid = ensure_cuda_overhead_proc_track(task.pid, task.pcomm);
	}

	int kind = cuda_overhead_kind_compact(ov->overhead_kind);
	pb_iid name_iid = IID_NAME_CUDA_OVERHEAD + kind;
	pb_iid kind_iid = IID_ANNV_CUDA_OVERHEAD_KIND + kind;
	const char *kind_str = cuda_overhead_kind_str(kind);
	struct pb_str name = iid_str(name_iid, sfmt("%s:%s", "overhead", kind_str));

	emit_slice_begin(track_uuid, clamp_ts(e->ts), name, IID_CAT_CUDA_OVERHEAD) {
		emit_kv_str(IID_ANNK_CUDA_KIND, iid_str(kind_iid, kind_str));
		if (dcs) {
			emit_kv_int(IID_ANNK_CUDA_DEVICE_ID, ov->device_id);
			emit_kv_int(IID_ANNK_CUDA_CONTEXT_ID, ov->ctx_id);
			emit_kv_int(IID_ANNK_CUDA_STREAM_ID, ov->stream_id);
		}
	}

	emit_slice_end(track_uuid, clamp_ts(ov->end_ts), name, IID_CAT_CUDA_OVERHEAD);
}

static void emit_cuda_overhead_json(struct worker_state *w, const struct wevent *e)
{
	struct json_state *j = &js;
	const struct wevent_cuda_overhead *ov = &e->cuda_overhead;
	struct wprof_task task = wevent_resolve_task(w->dump_hdr, e->task_id);

	json_obj_start(j);
	json_kv_ts(j, "ts", clamp_ts(e->ts) - env.sess_start_ts);
	json_kv_str(j, "t", "cuda_overhead");
	json_task(j, "task", &task);
	json_kv_ts(j, "dur", clamp_ts(ov->end_ts) - clamp_ts(e->ts));
	json_kv_int(j, "cpu", e->cpu);
	if (env.emit_numa)
		json_kv_int(j, "numa", e->numa_node);
	json_kv_str(j, "kind", cuda_overhead_kind_str(cuda_overhead_kind_compact(ov->overhead_kind)));
	if (wcuda_obj_is_dcs(ov->object_kind)) {
		json_kv_int(j, "device_id", ov->device_id);
		json_kv_int(j, "context_id", ov->ctx_id);
		json_kv_int(j, "stream_id", ov->stream_id);
	}
	json_obj_end(j);
}

static int process_cuda_overhead(struct worker_state *w, const struct wevent *e)
{
	if (!env.capture_cuda)
		return 0;

	struct wprof_task task = wevent_resolve_task(w->dump_hdr, e->task_id);
	if (!should_trace_task(&task))
		return 0;

	if (!is_time_range_in_session(e->ts, e->cuda_overhead.end_ts))
		return 0;

	/* check if we failed to resolve TID at data capture time */
	if (task.tid == 0)
		return 0;

	if (env.json_path)
		emit_cuda_overhead_json(w, e);
	else
		emit_cuda_overhead(w, e);
	return 0;
}

/* PYTRACE (Python function tracing) */

static u64 ensure_pytrace_thread_track(int tid)
{
	struct track_state *s = track_state_get_or_add(DTK_PYTRACE, tid, 0);
	u64 track_uuid = trackid_pytrace_thread(tid);

	if (!s->exists) {
		__emit_track_descr(track_uuid,
				   TRACK_UUID(TK_THREAD, tid),
				   "PYTRACE", s->kind,
				   CHILD_ORDER_CHRONO, MERGE_NONE, 0);
		s->exists = true;
	}
	return track_uuid;
}

static u64 ensure_pytorch_thread_track(int tid)
{
	struct track_state *s = track_state_get_or_add(DTK_PYTORCH, tid, 0);
	u64 track_uuid = trackid_pytorch_thread(tid);

	if (!s->exists) {
		__emit_track_descr(track_uuid,
				   TRACK_UUID(TK_THREAD, tid),
				   "PYTORCH", s->kind,
				   CHILD_ORDER_CHRONO, MERGE_NONE, 0);
		s->exists = true;
	}
	return track_uuid;
}

static const struct {
	int annk;		/* IID_ANNK_xxx */
	const char *json_key;
	enum wpytorch_part part;
} pytorch_input_keys[] = {
	[PTIK_DIMS] = { IID_ANNK_INPUT_DIMS, "dims", WPYTORCH_PART_SHAPES },
	[PTIK_STRIDES] = { IID_ANNK_INPUT_STRIDES, "strides", WPYTORCH_PART_SHAPES },
	[PTIK_TYPES] = { IID_ANNK_INPUT_TYPES, "types", WPYTORCH_PART_TYPES },
	[PTIK_VALS] = { IID_ANNK_INPUT_VALS, "vals", WPYTORCH_PART_VALS },
};

/* rendered op inputs; annotations point into these until the event is written out */
static __thread struct sbuf pytorch_input_bufs[NR_PYTORCH_INPUT_KEYS];

/* inputs parts both recorded for the op and asked for, without vals if no input has one */
static enum wpytorch_part pytorch_inputs_parts(const struct wevent *e, const struct wpytorch_entry_ext **in)
{
	const struct wpytorch_entry_ext *inputs = wevent_pytorch_ext(e);
	enum wpytorch_part parts;

	if (!inputs)
		return 0;
	parts = inputs->parts & env.capture_pytorch_inputs;
	if (inputs->lens[WPYTORCH_PAYLOAD_VALS] == 0)
		parts &= ~WPYTORCH_PART_VALS;
	*in = inputs;
	return parts;
}

/* shapes and types repeat a lot, so they are interned; vals are mostly unique */
static void emit_pytorch_inputs(const struct wevent *e)
{
	const struct wpytorch_entry_ext *in;
	enum wpytorch_part parts = pytorch_inputs_parts(e, &in);
	int dict;

	if (parts == 0)
		return;
	dict = emit_kv_dict_begin(IID_ANNK_INPUTS);
	for (int k = 0; k < NR_PYTORCH_INPUT_KEYS; k++) {
		const char *s;

		if (!(parts & pytorch_input_keys[k].part))
			continue;

		s = pytorch_inputs_render(in, k, &pytorch_input_bufs[k]);
		if (k == PTIK_VALS)
			emit_kv_str(pytorch_input_keys[k].annk, s);
		else
			emit_kv_str(pytorch_input_keys[k].annk, iid_str(emit_intern_str(&em.annv_iids, s), s));
	}
	emit_kv_dict_end(dict);
}

static void emit_pytorch_inputs_json(struct json_state *j, const struct wevent *e)
{
	const struct wpytorch_entry_ext *in;
	enum wpytorch_part parts = pytorch_inputs_parts(e, &in);

	if (parts == 0)
		return;
	json_subobj_start(j, "inputs");
	for (int k = 0; k < NR_PYTORCH_INPUT_KEYS; k++) {
		struct sbuf *sb = &pytorch_input_bufs[k];

		if (!(parts & pytorch_input_keys[k].part))
			continue;

		pytorch_inputs_render(in, k, sb);
		json_key(j, pytorch_input_keys[k].json_key);
		json_write(j, sb->buf, sb->len);
	}
	json_obj_end(j);
}

/* both ends of a forward/backward op link get the same (forward task, seq) flow id */
static void emit_pytorch_link(const struct wevent *e)
{
	if (!(e->flags & WEF_PYTORCH_LINKED))
		return;

	emit_flow_id2(FLOW_FWDBWD, e->rf.fwd_task_id ?: e->task_id, e->rf.seq_nr);
}

static struct uscope_entry *uscope_push(struct task_state *st)
{
	if (st->uscope_cnt == st->uscope_cap) {
		st->uscope_cap = st->uscope_cap ? st->uscope_cap * 2 : 16;
		st->uscope = realloc(st->uscope, st->uscope_cap * sizeof(*st->uscope));
	}
	return &st->uscope[st->uscope_cnt++];
}

static void uscope_emit_begin(struct worker_state *w, struct uscope_entry *u)
{
	const struct wevent *e = u->entry;
	struct wprof_data_hdr *hdr = w->dump_hdr;
	struct wprof_task task = wevent_resolve_task(hdr, e->task_id);
	u64 track_uuid = ensure_pytrace_thread_track(task.tid);
	const char *name = e->rf.name_stroff ? wevent_str(hdr, e->rf.name_stroff) : "?";
	pb_iid name_iid = emit_intern_str(&em.name_iids, name);

	emit_slice_begin(track_uuid, u->ts, iid_str(name_iid, name), IID_CAT_PYTORCH) {
		emit_pytorch_link(e);
		emit_pytorch_inputs(e);
		emit_pytorch_comms(hdr, e);
	}
}

static void uscope_emit_end(struct worker_state *w, const struct uscope_entry *u, u64 ts)
{
	struct wprof_task task = wevent_resolve_task(w->dump_hdr, u->entry->task_id);
	u64 track_uuid = ensure_pytrace_thread_track(task.tid);

	emit_slice_end(track_uuid, ts, "", IID_CAT_PYTORCH);
}

static void emit_pytrace_event(struct worker_state *w, const struct wevent *e)
{
	struct wprof_data_hdr *hdr = w->dump_hdr;
	struct wprof_task task = wevent_resolve_task(hdr, e->task_id);
	struct task_state *st = task_state(w, &task);

	/* ensure parent task track exists */
	emit_track_descrs(w, &task);

	u64 track_uuid = ensure_pytrace_thread_track(task.tid);

	const char *func_name = wevent_str(hdr, e->pytrace.func_name_stroff);
	const char *file = e->pytrace.file_name_stroff ? wevent_str(hdr, e->pytrace.file_name_stroff) : NULL;
	const char *base = file ? strrchr(file, '/') : NULL;
	base = base ? base + 1 : file;
	pb_iid file_iid = file ? emit_intern_str(&em.annv_iids, file) : 0;

	const char *display_name = base ? sfmt("%s (%s:%u)", func_name, base, e->pytrace.lineno) : func_name;
	pb_iid name_iid = emit_intern_str(&em.name_iids, display_name);

	if (e->kind == EV_PYTRACE_ENTRY) {
		/*
		 * This Python frame is about to nest; first make visible any
		 * RecordFunctions whose begin we deferred, so the frame lands
		 * under them (outermost first).
		 */
		for (int i = 0; i < st->uscope_cnt; i++) {
			struct uscope_entry *u = &st->uscope[i];
			if (u->state == USCOPE_PENDING_ENTRY_EMIT) {
				uscope_emit_begin(w, u);
				u->state = USCOPE_PENDING_EXIT_EVENT;
			}
		}
		emit_slice_begin(track_uuid, e->ts, iid_str(name_iid, display_name), IID_CAT_PYTRACE) {
			if (file)
				emit_kv_str(IID_ANNK_PYTRACE_FILE, iid_str(file_iid, file));
			if (e->pytrace.lineno)
				emit_kv_int(IID_ANNK_PYTRACE_LINENO, e->pytrace.lineno);
		}
		st->pytrace_depth++;
	} else {
		if (st->pytrace_depth == 0) {
			/* synthetic start for a frame that began before the recording session */
			emit_slice_begin(track_uuid, env.sess_start_ts, iid_str(name_iid, display_name), IID_CAT_PYTRACE) {
				if (file)
					emit_kv_str(IID_ANNK_PYTRACE_FILE, iid_str(file_iid, file));
				if (e->pytrace.lineno)
					emit_kv_int(IID_ANNK_PYTRACE_LINENO, e->pytrace.lineno);
			}
		}

		emit_slice_end(track_uuid, e->ts, iid_str(name_iid, display_name), IID_CAT_PYTRACE);
		if (st->pytrace_depth > 0)
			st->pytrace_depth--;

		/*
		 * This exit may un-nest a not-yet-emitted RecordFunction (its
		 * creating __enter__/op-call frames returning): float such RFs up
		 * to the restored depth and back-date their start to this exit, so
		 * they begin where the `with` body actually begins.
		 */
		for (int i = 0; i < st->uscope_cnt; i++) {
			struct uscope_entry *u = &st->uscope[i];
			if (u->state == USCOPE_PENDING_ENTRY_EMIT && u->depth > st->pytrace_depth) {
				u->depth = st->pytrace_depth;
				u->ts = e->ts;
			}
		}
		/*
		 * Flush RFs whose exit already fired once their bracketed depth is
		 * restored (innermost first).
		 */
		while (st->uscope_cnt > 0) {
			struct uscope_entry *u = &st->uscope[st->uscope_cnt - 1];
			if (u->state != USCOPE_PENDING_EXIT_EMIT || u->depth < st->pytrace_depth)
				break;
			uscope_emit_end(w, u, e->ts);
			st->uscope_cnt--;
		}
	}
}

static void emit_pytrace_event_json(struct worker_state *w, const struct wevent *e)
{
	struct json_state *j = &js;
	struct wprof_data_hdr *hdr = w->dump_hdr;
	struct wprof_task task = wevent_resolve_task(hdr, e->task_id);

	const char *func_name = wevent_str(hdr, e->pytrace.func_name_stroff);
	const char *file = e->pytrace.file_name_stroff ? wevent_str(hdr, e->pytrace.file_name_stroff) : NULL;

	json_obj_start(j);
	json_kv_ts(j, "ts", e->ts - env.sess_start_ts);
	json_kv_str(j, "t", e->kind == EV_PYTRACE_ENTRY ? "pytrace_entry" : "pytrace_exit");
	json_task(j, "task", &task);
	json_kv_str(j, "name", func_name);

	if (file)
		json_kv_str(j, "file", file);
	if (e->pytrace.lineno)
		json_kv_int(j, "lineno", e->pytrace.lineno);
	json_obj_end(j);
}

static int process_pytrace(struct worker_state *w, const struct wevent *e)
{
	if (!env.capture_pytrace)
		return 0;

	struct wprof_task task = wevent_resolve_task(w->dump_hdr, e->task_id);
	if (!should_trace_task(&task))
		return 0;

	if (!is_ts_in_range(e->ts))
		return 0;

	if (env.json_path) {
		emit_pytrace_event_json(w, e);
	} else {
		emit_pytrace_event(w, e);
	}
	return 0;
}

static void emit_pytorch_event_combined(struct worker_state *w, const struct wevent *e)
{
	struct wprof_task task = wevent_resolve_task(w->dump_hdr, e->task_id);
	struct task_state *st = task_state(w, &task);

	/* ensure parent task track exists */
	emit_track_descrs(w, &task);

	if (e->kind == EV_PYTORCH_ENTRY) {
		/*
		 * Defer the begin: a RecordFunction is born deep inside the
		 * `with record_function()` machinery, but its real scope is the
		 * body that runs after those frames return. Settle its depth and
		 * start lazily (see emit_pytrace_event).
		 */
		struct uscope_entry *u = uscope_push(st);
		*u = (struct uscope_entry){
			.entry = e,
			.ts = e->ts,
			.depth = st->pytrace_depth,
			.state = USCOPE_PENDING_ENTRY_EMIT,
		};
	} else {
		if (st->uscope_cnt == 0) {
			/*
			 * RecordFunction start can fire on a different thread than
			 * end (async ops); we don't support that yet and assume the
			 * RF began before the recording session: synthetic start.
			 */
			struct uscope_entry *fake = uscope_push(st);
			*fake = (struct uscope_entry){
				.entry = e,
				.ts = env.sess_start_ts,
				.depth = st->pytrace_depth,
				.state = USCOPE_PENDING_ENTRY_EMIT,
			};
		}

		struct uscope_entry *u = &st->uscope[st->uscope_cnt - 1];
		if (u->state == USCOPE_PENDING_ENTRY_EMIT)
			uscope_emit_begin(w, u); /* leaf RF: begin before end */

		if (st->pytrace_depth <= u->depth) {
			/* nothing deeper open (RAII op, or depth already restored) */
			uscope_emit_end(w, u, e->ts);
			st->uscope_cnt--;
		} else {
			/*
			 * deeper Python frames still open (the __exit__ teardown):
			 * defer the end until they unwind back to our depth.
			 */
			u->state = USCOPE_PENDING_EXIT_EMIT;
		}
	}
}

static void emit_pytorch_event_split(struct worker_state *w, const struct wevent *e)
{
	struct wprof_data_hdr *hdr = w->dump_hdr;
	struct wprof_task task = wevent_resolve_task(hdr, e->task_id);
	struct task_state *st = task_state(w, &task);

	emit_track_descrs(w, &task);
	u64 track_uuid = ensure_pytorch_thread_track(task.tid);
	const char *name = e->rf.name_stroff ? wevent_str(hdr, e->rf.name_stroff) : "?";
	pb_iid name_iid = emit_intern_str(&em.name_iids, name);

	if (e->kind == EV_PYTORCH_ENTRY) {
		emit_slice_begin(track_uuid, e->ts, iid_str(name_iid, name), IID_CAT_PYTORCH) {
			emit_pytorch_link(e);
			emit_pytorch_inputs(e);
			emit_pytorch_comms(hdr, e);
		}
		st->pytorch_depth++;
	} else {
		if (st->pytorch_depth == 0)
			emit_slice_begin(track_uuid, env.sess_start_ts, iid_str(name_iid, name), IID_CAT_PYTORCH);
		emit_slice_end(track_uuid, e->ts, "", IID_CAT_PYTORCH);
		if (st->pytorch_depth > 0)
			st->pytorch_depth--;
	}
}

static void emit_pytorch_event_json(struct worker_state *w, const struct wevent *e)
{
	struct json_state *j = &js;
	struct wprof_data_hdr *hdr = w->dump_hdr;
	struct wprof_task task = wevent_resolve_task(hdr, e->task_id);

	const char *name = e->rf.name_stroff ? wevent_str(hdr, e->rf.name_stroff) : "?";

	json_obj_start(j);
	json_kv_ts(j, "ts", e->ts - env.sess_start_ts);
	json_kv_str(j, "t", e->kind == EV_PYTORCH_ENTRY ? "pytorch_entry" : "pytorch_exit");
	json_task(j, "task", &task);
	json_kv_str(j, "name", name);
	if (e->kind == EV_PYTORCH_ENTRY && wevent_pytorch_has_seq(e)) {
		json_kv_int(j, "seq", e->rf.seq_nr);
		if (e->rf.fwd_task_id) {
			struct wprof_task fwd_task = wevent_resolve_task(hdr, e->rf.fwd_task_id);

			json_task(j, "fwd_task", &fwd_task);
		}
		if (e->flags & WEF_PYTORCH_LINKED)
			json_kv_bool(j, "linked", true);
	}
	emit_pytorch_inputs_json(j, e);
	emit_pytorch_comms_json(j, hdr, e);
	json_obj_end(j);
}

/* track the innermost record_param_comms op open on a thread, for kernels launched in it */
static void pytorch_track_comms_op(struct task_state *st, const struct wevent *e)
{
	const struct wpytorch_entry_ext *ext;

	if (e->kind == EV_PYTORCH_ENTRY && pytorch_comms(e, &ext)) {
		st->comms_op = e;
		st->comms_op_depth = 0;
	} else if (!st->comms_op) {
		return;
	} else if (e->kind == EV_PYTORCH_ENTRY) {
		st->comms_op_depth++;
	} else if (st->comms_op_depth > 0) {
		st->comms_op_depth--;
	} else {
		st->comms_op = NULL;
	}
}

static int process_pytorch(struct worker_state *w, const struct wevent *e)
{
	if (!env.capture_pytorch)
		return 0;

	struct wprof_task task = wevent_resolve_task(w->dump_hdr, e->task_id);
	if (!should_trace_task(&task))
		return 0;

	pytorch_track_comms_op(task_state(w, &task), e);

	if (!is_ts_in_range(e->ts))
		return 0;

	if (env.json_path) {
		emit_pytorch_event_json(w, e);
		return 0;
	}

	/*
	 * HACK: ## GpuTracer ## RecordFunctions straddle ProfilerStep#N
	 * boundaries (born in one step, closed in the next), violating the LIFO
	 * slice nesting and truncating the long ProfilerStep slice. Drop them from
	 * the emitted trace (combined and split paths alike); they remain in the
	 * JSON output path.
	 */
	const char *rf_name = e->rf.name_stroff ? wevent_str(w->dump_hdr, e->rf.name_stroff) : "?";
	if (strcmp(rf_name, "## GpuTracer ##") == 0)
		return 0;

	if (env.emit_py_combine && env.capture_pytrace)
		emit_pytorch_event_combined(w, e);
	else
		emit_pytorch_event_split(w, e);
	return 0;
}

static const char *utrace_probe_name(const struct utrace_cfg *cfg)
{
	switch (cfg->type) {
	case UTRACE_UPROBE:
	case UTRACE_URETPROBE:
	case UTRACE_UPROBE_SPAN:	return cfg->uprobe.name;
	case UTRACE_KPROBE:
	case UTRACE_KRETPROBE:
	case UTRACE_KPROBE_SPAN:	return cfg->kprobe.name;
	case UTRACE_USDT:		return cfg->usdt.name;
	case UTRACE_TRACEPOINT:		return cfg->tp.name;
	case UTRACE_RAW_TRACEPOINT:	return cfg->raw_tp.name;
	case UTRACE_BPF_PROBE:
	case UTRACE_BPF_RETPROBE:
	case UTRACE_BPF_SPAN:		return cfg->bpf_prog.name;
	default:			return "?";
	}
}

static u32 utrace_intern_track(enum utrace_scope scope, u32 scope_id, const char *name, u32 cfg_id)
{
	if (!utrace_tracks) {
		utrace_track_cap = 16;
		utrace_tracks = calloc(utrace_track_cap, sizeof(*utrace_tracks));
	} else if (utrace_track_next_id == utrace_track_cap) {
		utrace_track_cap *= 2;
		utrace_tracks = realloc(utrace_tracks, utrace_track_cap * sizeof(*utrace_tracks));
	}

	/* stage the candidate at the next id, where the hashmap callbacks see it */
	struct utrace_track *tr = &utrace_tracks[utrace_track_next_id];
	long id;

	*tr = (struct utrace_track){ .scope = scope, .scope_id = scope_id, .cfg_id = cfg_id, .name = name };
	if (hashmap__find(utrace_track_ids, utrace_track_next_id, &id))
		return id;

	if (name)
		tr->name = strdup(name);
	hashmap__add(utrace_track_ids, utrace_track_next_id, utrace_track_next_id);

	return utrace_track_next_id++;
}

static u64 utrace_flow_id(const char *key)
{
	long id;

	if (hashmap__find(utrace_flow_ids, key, &id))
		return id;

	id = utrace_flow_next_id++;
	hashmap__add(utrace_flow_ids, strdup(key), id);
	return id;
}

static u32 utrace_scope_id(enum utrace_scope scope, const struct wprof_task *t, const struct wevent *e)
{
	switch (scope) {
	case UTRACE_SCOPE_THREAD:	return t->tid;
	case UTRACE_SCOPE_PROCESS:	return t->pid;
	case UTRACE_SCOPE_CPU:		return e->cpu;
	case UTRACE_SCOPE_GLOBAL:	return 0;
	default:			BUG("unexpected utrace scope in utrace_scope_id(): %d\n", scope);
	}
}

static u64 utrace_scope_parent(enum utrace_scope scope, const struct wprof_task *t, u32 scope_id)
{
	static bool utrace_folder;

	switch (scope) {
	case UTRACE_SCOPE_THREAD:
		return trackid_thread(t);
	case UTRACE_SCOPE_PROCESS:
		return trackid_process(t);
	case UTRACE_SCOPE_CPU:
		return trackid_cpu(scope_id);
	case UTRACE_SCOPE_GLOBAL:
		if (!utrace_folder) {
			emit_track_descr_explicit(TRACK_UUID_UTRACE, TRACK_UUID_SESSION, "UTRACE", TKS_UTRACE);
			utrace_folder = true;
		}
		return TRACK_UUID_UTRACE;
	default:
		BUG("unexpected utrace scope in utrace_scope_parent(): %d\n", scope);
	}
}

static u64 ensure_utrace_track(const struct wprof_task *t, u32 utrace_id)
{
	struct utrace_track *tr = &utrace_tracks[utrace_id];

	if (!tr->track_uuid) {
		tr->track_uuid = TRACK_UUID(TK_DYNAMIC, dyn_track_next_id++);

		char span_name[256];
		const char *name = tr->name;
		if (!name) {
			const struct utrace_cfg *cfg = &env.utrace->cfgs[tr->cfg_id];

			if (cfg->type == UTRACE_SPAN) {
				snprintf(span_name, sizeof(span_name), "%s — %s",
					 utrace_probe_name(cfg->span.entry), utrace_probe_name(cfg->span.exit));
				name = span_name;
			} else {
				name = utrace_probe_name(cfg);
			}
		}

		emit_track_descr(tr->track_uuid, utrace_scope_parent(tr->scope, t, tr->scope_id),
				 name, DTK_UTRACE + utrace_id);
	}
	return tr->track_uuid;
}

static s64 read_int_blob(struct wprof_data_hdr *hdr, u32 bloboff, enum utrace_arg_type type)
{
	const void *p = wevent_blob(hdr, bloboff);

	switch (type) {
	case UTRACE_ARG_U8:  return *(const u8 *)p;
	case UTRACE_ARG_S8:  return *(const s8 *)p;
	case UTRACE_ARG_U16: return *(const u16 *)p;
	case UTRACE_ARG_S16: return *(const s16 *)p;
	case UTRACE_ARG_U32: return *(const u32 *)p;
	case UTRACE_ARG_S32: return *(const s32 *)p;
	case UTRACE_ARG_U64: case UTRACE_ARG_PTR: return *(const u64 *)p;
	case UTRACE_ARG_S64: return *(const s64 *)p;
	default: return 0;
	}
}

/*
 * Render a utrace arg value into buf, honoring /x and /map; returns the number
 * of characters written (snprintf semantics). A mapped value renders as its
 * label, /x (and ptr) as 0x-hex, strings verbatim, everything else as decimal.
 * `ref` is the per-arg blob (or string) offset; callers filter faulted (negative)
 * refs beforehand.
 */
static int utrace_format_arg(char *buf, size_t buf_sz, struct wprof_data_hdr *hdr, u32 ref,
			     const struct utrace_param *p)
{
	if (p->arg.arg_type == UTRACE_ARG_STR)
		return snprintf(buf, buf_sz, "%s", wevent_str(hdr, ref));

	s64 val = read_int_blob(hdr, ref, p->arg.arg_type);

	if (p->arg.map_cnt) {
		const char *label = utrace_arg_map_lookup(p->arg.map, p->arg.map_cnt, (unsigned long long)val);
		if (label)
			return snprintf(buf, buf_sz, "%s", label);
	}
	if (p->arg.hex || p->arg.arg_type == UTRACE_ARG_PTR)
		return snprintf(buf, buf_sz, "0x%llx", (unsigned long long)val);

	if (utrace_arg_is_signed(p->arg.arg_type))
		return snprintf(buf, buf_sz, "%lld", (long long)val);
	return snprintf(buf, buf_sz, "%llu", (unsigned long long)val);
}

/*
 * Resolve the cfg that owns an event's args: for a generic ~~ span it's the
 * firing leg (entry/exit); *ret_filter says whether ret/non-ret filtering
 * applies (only native spans split their args across the two events).
 */
static const struct utrace_cfg *utrace_arg_cfg(const struct wevent *e, bool *ret_filter)
{
	const struct utrace_cfg *cfg = &env.utrace->cfgs[e->utrace.utrace_id];

	*ret_filter = cfg_is_span(cfg) && cfg->type != UTRACE_SPAN;
	if (cfg->type == UTRACE_SPAN)
		cfg = (e->kind == EV_UTRACE_EXIT) ? cfg->span.exit : cfg->span.entry;
	return cfg;
}

static bool utrace_arg_for_event(const struct wevent *e, bool ret_filter, const struct utrace_param *p)
{
	if (p->type != UTRACE_PARAM_ARG)
		return false;
	if (ret_filter && e->kind == EV_UTRACE_ENTRY && p->arg.arg_idx == UTRACE_ARG_RET)
		return false;
	if (ret_filter && e->kind == EV_UTRACE_EXIT && p->arg.arg_idx != UTRACE_ARG_RET)
		return false;
	return true;
}

static int utrace_render_env(char *buf, size_t buf_sz, const struct wevent *e,
			     const struct wprof_task *t, enum utrace_env_ref ref)
{
	switch (ref) {
	case UTRACE_ENV_TID:	return snprintf(buf, buf_sz, "%d", task_tid(t));
	case UTRACE_ENV_PID:	return snprintf(buf, buf_sz, "%u", t->pid);
	case UTRACE_ENV_PPID:	return snprintf(buf, buf_sz, "%u", t->ppid);
	case UTRACE_ENV_COMM:	return snprintf(buf, buf_sz, "%s", t->comm);
	case UTRACE_ENV_PCOMM:	return snprintf(buf, buf_sz, "%s", t->pcomm);
	case UTRACE_ENV_CPU:	return snprintf(buf, buf_sz, "%d", e->cpu);
	case UTRACE_ENV_NUMA:	return snprintf(buf, buf_sz, "%d", e->numa_node);
	default:		return 0;
	}
}

/*
 * Format a compiled template, substituting {arg_name} placeholders with actual
 * argument values and {env:...} ones with the event's capture context. Only
 * entry-side args (non-ret) are available for substitution. Returns length
 * written (like snprintf).
 */
static int utrace_render_tmpl(char *buf, size_t buf_sz, struct wprof_data_hdr *hdr,
			      const struct wevent *e, const struct wprof_task *t,
			      const struct utrace_tmpl_seg *segs, int seg_cnt, int arg_cnt)
{
	const s32 *arg_refs = (const s32 *)((const void *)e + WEVENT_SZ(utrace));
	size_t pos = 0;

	for (int i = 0; i < seg_cnt && pos < buf_sz - 1; i++) {
		const struct utrace_tmpl_seg *seg = &segs[i];
		int n = 0;

		if (seg->type == UTRACE_TMPL_SEG_LIT) {
			n = snprintf(buf + pos, buf_sz - pos, "%.*s", seg->lit.len, seg->lit.s);
		} else if (seg->type == UTRACE_TMPL_SEG_ENV) {
			n = utrace_render_env(buf + pos, buf_sz - pos, e, t, seg->env);
		} else if (seg->arg.arg_idx < arg_cnt && arg_refs[seg->arg.arg_idx] >= 0) {
			n = utrace_format_arg(buf + pos, buf_sz - pos, hdr, arg_refs[seg->arg.arg_idx],
					      seg->arg.param);
		}
		if (n > 0)
			pos += n < (int)(buf_sz - pos) ? n : buf_sz - pos - 1;
	}

	buf[pos] = '\0';
	return pos;
}

static int utrace_render_name(char *buf, size_t buf_sz, struct wprof_data_hdr *hdr,
			      const struct wevent *e, const struct wprof_task *t,
			      const struct utrace_cfg *cfg, int arg_cnt)
{
	if (cfg->settings.name_segs) {
		return utrace_render_tmpl(buf, buf_sz, hdr, e, t, cfg->settings.name_segs,
					  cfg->settings.name_seg_cnt, arg_cnt);
	} else {
		return snprintf(buf, buf_sz, "%s", utrace_probe_name(cfg));
	}
}

static bool utrace_render_flow(char *buf, size_t buf_sz, struct wprof_data_hdr *hdr,
			       const struct wevent *e, const struct wprof_task *t,
			       const struct utrace_cfg *cfg, int arg_cnt)
{
	if (!cfg->settings.flow_segs || e->kind == EV_UTRACE_EXIT)
		return false;
	utrace_render_tmpl(buf, buf_sz, hdr, e, t, cfg->settings.flow_segs,
			   cfg->settings.flow_seg_cnt, arg_cnt);
	return true;
}

static void utrace_span_push(struct task_state *st, u32 cfg_id, u32 utrace_id)
{
	if (st->utspan_cnt == st->utspan_cap) {
		st->utspan_cap = st->utspan_cap ? st->utspan_cap * 2 : 8;
		st->utspans = realloc(st->utspans, st->utspan_cap * sizeof(*st->utspans));
	}
	st->utspans[st->utspan_cnt++] = (struct utrace_open_span){ .cfg_id = cfg_id, .utrace_id = utrace_id };
}

/*
 * Take back what the innermost span of this cfg still open on the thread
 * resolved to. Spans of different cfgs can interleave, so this isn't always the
 * top entry. Returns 0 if the thread has no such span open.
 */
static u32 utrace_span_pop(struct task_state *st, u32 cfg_id)
{
	for (int i = st->utspan_cnt - 1; i >= 0; i--) {
		if (st->utspans[i].cfg_id != cfg_id)
			continue;

		u32 utrace_id = st->utspans[i].utrace_id;

		memmove(&st->utspans[i], &st->utspans[i + 1],
			(st->utspan_cnt - i - 1) * sizeof(*st->utspans));
		st->utspan_cnt--;
		return utrace_id;
	}
	return 0;
}

/*
 * Resolve the utrace id of the track an event belongs on: the id: setting,
 * rendered first if it is templated, under the container of the cfg's scope. A
 * span's exit takes back what its entry resolved. Returns 0 for the exit of a
 * span that was already open when the capture (or the replay window) started,
 * as what its entry resolved to is unknown.
 */
static u32 utrace_event_id(struct worker_state *w, const struct wevent *e,
			   const struct utrace_cfg *cfg, const struct wprof_task *t, int arg_cnt)
{
	u32 cfg_id = e->utrace.utrace_id;
	const char *name = cfg->settings.id;
	char buf[256];
	u32 utrace_id;

	if (e->kind == EV_UTRACE_EXIT)
		return utrace_span_pop(task_state(w, t), cfg_id);

	if (cfg->settings.id_segs) {
		utrace_render_tmpl(buf, sizeof(buf), w->dump_hdr, e, t, cfg->settings.id_segs,
				   cfg->settings.id_seg_cnt, arg_cnt);
		name = buf;
	}
	utrace_id = utrace_intern_track(cfg->settings.scope,
					utrace_scope_id(cfg->settings.scope, t, e), name, cfg_id);

	if (e->kind == EV_UTRACE_ENTRY)
		utrace_span_push(task_state(w, t), cfg_id, utrace_id);

	return utrace_id;
}

static void emit_utrace_args(struct worker_state *w, const struct wevent *e,
			     const struct utrace_cfg *cfg, int arg_cnt, bool ret_filter)
{
	struct wprof_data_hdr *hdr = w->dump_hdr;
	const s32 *arg_refs = (const s32 *)((const void *)e + WEVENT_SZ(utrace));

	int arg_idx = 0;
	for (int i = 0; i < cfg->param_cnt && arg_idx < arg_cnt; i++) {
		const struct utrace_param *p = &cfg->params[i];
		if (!utrace_arg_for_event(e, ret_filter, p))
			continue;
		if (arg_refs[arg_idx] < 0) {
			arg_idx++;
			continue;
		}

		const char *name_str = p->arg.name;
		if (!name_str) {
			if (p->arg.arg_idx == UTRACE_ARG_RET)
				name_str = "ret";
			else
				name_str = sfmt("arg%d", p->arg.arg_idx);
		}
		/* annotation keys are stored by pointer and encoded later, so intern them */
		struct pb_str name = iid_str(emit_intern_str(&em.annk_iids, name_str), name_str);

		char vbuf[256];

		utrace_format_arg(vbuf, sizeof(vbuf), hdr, arg_refs[arg_idx], p);
		/*
		 * val_str is read later in emit_cleanup, after we return, so vbuf would
		 * be dead by then; sfmt's thread-local ring keeps it alive past this frame
		 */
		emit_kv_str(name, sfmt("%s", vbuf));
		arg_idx++;
	}
}

static void emit_utrace_anns(struct worker_state *w, const struct wevent *e, const struct wprof_task *t,
			      const struct utrace_cfg *cfg, int arg_cnt)
{
	for (int i = 0; i < cfg->settings.ann_cnt; i++) {
		const struct utrace_ann *ann = &cfg->settings.anns[i];
		char buf[256];

		if (e->kind == EV_UTRACE_EXIT && ann->has_args)
			continue;

		utrace_render_tmpl(buf, sizeof(buf), w->dump_hdr, e, t, ann->segs, ann->seg_cnt, arg_cnt);

		struct pb_str name = iid_str(emit_intern_str(&em.annk_iids, ann->name), ann->name);

		emit_kv_str(name, sfmt("%s", buf));
	}
}

static void emit_utrace_event(struct worker_state *w, const struct wevent *e)
{
	struct wprof_data_hdr *hdr = w->dump_hdr;
	struct wprof_task task = wevent_resolve_task(hdr, e->task_id);

	u32 cfg_id = e->utrace.utrace_id;
	const struct utrace_cfg *cfg = &env.utrace->cfgs[cfg_id];
	bool ret_filter;
	const struct utrace_cfg *arg_cfg = utrace_arg_cfg(e, &ret_filter);

	/* Count args for this event side */
	int arg_cnt = 0;
	for (int i = 0; i < arg_cfg->param_cnt; i++) {
		if (utrace_arg_for_event(e, ret_filter, &arg_cfg->params[i]))
			arg_cnt++;
	}

	u32 utrace_id = utrace_event_id(w, e, cfg, &task, arg_cnt);
	enum event_kind emit_kind = e->kind;

	/*
	 * An exit with no entry to pair up with has no slice to close, so it goes
	 * to the cfg's own track as a standalone instant, as an untemplated id
	 * would have put it.
	 */
	if (!utrace_id) {
		utrace_id = utrace_intern_track(cfg->settings.scope,
						utrace_scope_id(cfg->settings.scope, &task, e),
						cfg->settings.id, cfg_id);
		emit_kind = EV_UTRACE_INSTANT;
	}

	emit_track_descrs(w, &task);
	u64 track_uuid = ensure_utrace_track(&task, utrace_id);

	/* Format the event name: use name_tmpl unless it needs the entry-side args an exit lacks */
	char name_buf[256];
	const char *name;
	if (cfg->settings.name_segs && (e->kind != EV_UTRACE_EXIT || !cfg->settings.name_has_args)) {
		utrace_render_name(name_buf, sizeof(name_buf), hdr, e, &task, cfg, arg_cnt);
		name = name_buf;
	} else {
		name = utrace_probe_name(arg_cfg);
	}
	pb_iid name_iid = emit_intern_str(&em.name_iids, name);

	u32 stack_id = (env.requested_stack_traces & ST_UTRACE) ? e->utrace.utrace_stack_id : 0;

	char flow_buf[256];
	u64 flow_id = 0;
	if (utrace_render_flow(flow_buf, sizeof(flow_buf), hdr, e, &task, cfg, arg_cnt))
		flow_id = utrace_flow_id(flow_buf);

	switch (emit_kind) {
	case EV_UTRACE_ENTRY:
		emit_slice_begin(track_uuid, e->ts, iid_str(name_iid, name), IID_CAT_UTRACE) {
			emit_utrace_args(w, e, arg_cfg, arg_cnt, ret_filter);
			emit_utrace_anns(w, e, &task, cfg, arg_cnt);
			if (stack_id > 0)
				emit_callstack(w, stack_id);
			if (flow_id)
				emit_flow_id(FLOW_UTRACE, flow_id);
		}
		break;
	case EV_UTRACE_EXIT:
		emit_slice_end(track_uuid, e->ts, iid_str(name_iid, name), IID_CAT_UTRACE) {
			emit_utrace_args(w, e, arg_cfg, arg_cnt, ret_filter);
			emit_utrace_anns(w, e, &task, cfg, arg_cnt);
			if (stack_id > 0)
				emit_callstack(w, stack_id);
		}
		break;
	default: /* EV_UTRACE_INSTANT */
		emit_instant(track_uuid, e->ts, iid_str(name_iid, name), IID_CAT_UTRACE) {
			emit_utrace_args(w, e, arg_cfg, arg_cnt, ret_filter);
			emit_utrace_anns(w, e, &task, cfg, arg_cnt);
			if (stack_id > 0)
				emit_callstack(w, stack_id);
			if (flow_id)
				emit_flow_id(FLOW_UTRACE, flow_id);
		}
		break;
	}
}

static void emit_utrace_json(struct worker_state *w, const struct wevent *e)
{
	struct json_state *j = &js;
	struct wprof_data_hdr *hdr = w->dump_hdr;
	struct wprof_task task = wevent_resolve_task(hdr, e->task_id);

	u32 cfg_id = e->utrace.utrace_id;
	const struct utrace_cfg *cfg = &env.utrace->cfgs[cfg_id];
	bool ret_filter;
	const struct utrace_cfg *arg_cfg = utrace_arg_cfg(e, &ret_filter);

	const char *type_str;
	switch (e->kind) {
	case EV_UTRACE_ENTRY: type_str = "utrace_entry"; break;
	case EV_UTRACE_EXIT: type_str = "utrace_exit"; break;
	default: type_str = "utrace_instant"; break;
	}

	json_obj_start(j);
	json_kv_ts(j, "ts", e->ts - env.sess_start_ts);
	json_kv_str(j, "t", type_str);
	json_task(j, "task", &task);
	json_kv_int(j, "cpu", e->cpu);
	if (env.emit_numa)
		json_kv_int(j, "numa", e->numa_node);

	/* Count actual args for this event (filtered for entry/exit) */
	int arg_cnt = 0;
	for (int i = 0; i < arg_cfg->param_cnt; i++) {
		if (utrace_arg_for_event(e, ret_filter, &arg_cfg->params[i]))
			arg_cnt++;
	}

	/* Emit formatted name and probe id */
	u32 utrace_id = utrace_event_id(w, e, cfg, &task, arg_cnt);
	const char *id_str = utrace_id ? utrace_tracks[utrace_id].name : cfg->settings.id;

	if (id_str) {
		json_kv_str(j, "utrace_id", id_str);
	} else {
		char id_buf[16];
		snprintf(id_buf, sizeof(id_buf), "%u", cfg_id);
		json_kv_str(j, "utrace_id", id_buf);
	}
	char name_buf[256];
	const char *name;
	if (cfg->settings.name_segs && (e->kind != EV_UTRACE_EXIT || !cfg->settings.name_has_args)) {
		utrace_render_name(name_buf, sizeof(name_buf), hdr, e, &task, cfg, arg_cnt);
		name = name_buf;
	} else {
		name = utrace_probe_name(arg_cfg);
	}
	json_kv_str(j, "name", name);

	char flow_buf[256];
	if (utrace_render_flow(flow_buf, sizeof(flow_buf), hdr, e, &task, cfg, arg_cnt))
		json_kv_str(j, "flow_id", flow_buf);

	/* Decode args from wevent trailing data */
	const s32 *arg_refs = (const s32 *)((const void *)e + WEVENT_SZ(utrace));

	if (arg_cnt > 0) {
		json_subobj_start(j, "args");
		int arg_idx = 0;
		for (int i = 0; i < arg_cfg->param_cnt && arg_idx < arg_cnt; i++) {
			const struct utrace_param *p = &arg_cfg->params[i];
			if (!utrace_arg_for_event(e, ret_filter, p))
				continue;

			const char *name = p->arg.name;
			if (!name) {
				if (p->arg.arg_idx == UTRACE_ARG_RET)
					name = "ret";
				else
					name = sfmt("arg%d", p->arg.arg_idx);
			}

			if (arg_refs[arg_idx] < 0) {
				json_kv_null(j, name);
				arg_idx++;
				continue;
			}

			/*
			 * Plain integers keep native JSON numeric typing; only /x,
			 * /map, ptr and str render as (string) text via the formatter.
			 */
			if (!p->arg.hex && !p->arg.map_cnt && utrace_arg_is_int(p->arg.arg_type)) {
				s64 v = read_int_blob(hdr, arg_refs[arg_idx], p->arg.arg_type);

				if (utrace_arg_is_signed(p->arg.arg_type))
					json_kv_int(j, name, v);
				else
					json_kv_uint(j, name, (u64)v);
			} else {
				char vbuf[256];

				utrace_format_arg(vbuf, sizeof(vbuf), hdr, arg_refs[arg_idx], p);
				json_kv_str(j, name, vbuf);
			}
			arg_idx++;
		}
		json_obj_end(j);
	}

	bool has_anns = false;
	for (int i = 0; i < cfg->settings.ann_cnt; i++) {
		const struct utrace_ann *ann = &cfg->settings.anns[i];
		char abuf[256];

		if (e->kind == EV_UTRACE_EXIT && ann->has_args)
			continue;
		if (!has_anns)
			json_subobj_start(j, "anns");
		has_anns = true;

		utrace_render_tmpl(abuf, sizeof(abuf), hdr, e, &task, ann->segs, ann->seg_cnt, arg_cnt);
		json_kv_str(j, ann->name, abuf);
	}
	if (has_anns)
		json_obj_end(j);

	if ((env.requested_stack_traces & ST_UTRACE) && e->utrace.utrace_stack_id > 0)
		json_kv_int(j, "stack_id", e->utrace.utrace_stack_id);

	json_obj_end(j);
}

static int process_utrace(struct worker_state *w, const struct wevent *e)
{
	if (!env.capture_utrace)
		return 0;

	if (!is_ts_in_range(e->ts))
		return 0;

	struct wprof_data_hdr *hdr = w->dump_hdr;
	struct wprof_task task = wevent_resolve_task(hdr, e->task_id);

	if (!should_trace_task(&task))
		return 0;

	if (env.json_path)
		emit_utrace_json(w, e);
	else
		emit_utrace_event(w, e);

	return 0;
}

/*
 * Event dispatch table. Each handler must early-return when its capture
 * feature (env.capture_*) is disabled, so that replaying a dump with
 * -f no-<feature> drops those events from both the Perfetto and JSON output.
 * The capture flags are resolved to a definite on/off before emit in the
 * record and replay paths alike. When adding a new event/feature, don't
 * forget this gate.
 */
static handle_event_fn emit_fns[] = {
	[EV_TIMER] = process_timer,
	[EV_PMU_EVENT] = process_pmu_event,
	[EV_SWITCH] = process_switch,
	[EV_WAKEUP_NEW] = process_waking,
	[EV_WAKING] = process_waking,
	[EV_HARDIRQ_EXIT] = process_hardirq_exit,
	[EV_SOFTIRQ_EXIT] = process_softirq_exit,
	[EV_WQ_END] = process_wq_end,
	[EV_FORK] = process_fork,
	[EV_EXEC] = process_exec,
	[EV_TASK_RENAME] = process_task_rename,
	[EV_TASK_EXIT] = process_task_exit,
	[EV_TASK_FREE] = process_task_free,
	[EV_IPI_SEND] = process_ipi_send,
	[EV_IPI_EXIT] = process_ipi_exit,
	[EV_REQ_EVENT] = process_req_event,
	[EV_REQ_TASK_EVENT] = process_req_task_event,
	[EV_REQ_RPC_EVENT] = process_req_rpc_event,
	[EV_SCX_DSQ_END] = process_scx_dsq_end,
	[EV_CUDA_KERNEL] = process_cuda_kernel,
	[EV_CUDA_MEMCPY] = process_cuda_memcpy,
	[EV_CUDA_MEMSET] = process_cuda_memset,
	[EV_CUDA_SYNC] = process_cuda_sync,
	[EV_CUDA_API] = process_cuda_api,
	[EV_CUDA_OVERHEAD] = process_cuda_overhead,
	[EV_PYTRACE_ENTRY] = process_pytrace,
	[EV_PYTRACE_EXIT] = process_pytrace,
	[EV_PYTORCH_ENTRY] = process_pytorch,
	[EV_PYTORCH_EXIT] = process_pytorch,
	[EV_UTRACE_INSTANT] = process_utrace,
	[EV_UTRACE_ENTRY] = process_utrace,
	[EV_UTRACE_EXIT] = process_utrace,
};

/* "cuda_devices": one entry per GPU used by a traced process */
static void emit_cuda_devices_json(struct wprof_data_hdr *hdr)
{
	struct json_state *j = &js;

	if (cuda_dev_cnt == 0)
		return;

	json_subarr_start(j, "cuda_devices");
	for (int i = 0; i < cuda_dev_cnt; i++) {
		const struct wcuda_device *d = &cuda_devs[i];
		const char *pcomm = wevent_str(hdr, d->pcomm_stroff);
		struct wprof_task task = { .tid = d->pid, .pid = d->pid, .comm = pcomm, .pcomm = pcomm };

		if (!should_trace_task(&task))
			continue;

		json_arr_elem(j);
		json_obj_start(j);
		json_kv_int(j, "pid", d->pid);
		json_kv_str(j, "pcomm", pcomm);
		json_kv_int(j, "id", d->id);
		if (d->name_stroff) {
			json_kv_str(j, "name", wevent_str(hdr, d->name_stroff));
			json_kv_str(j, "uuid", uuid_str(d->uuid));
			json_kv_str(j, "pci_bus_id", cuda_pci_bus_id_str(d));
			json_kv_int(j, "driver_version", d->driver_version);
			json_kv_int(j, "cupti_version", d->cupti_version);
			json_kv_int(j, "compute_major", d->compute_major);
			json_kv_int(j, "compute_minor", d->compute_minor);
			json_kv_uint(j, "total_mem", d->total_mem);
			json_kv_int(j, "num_sms", d->num_sms);
			json_kv_int(j, "warp_size", d->warp_size);
			json_kv_int(j, "max_threads_per_block", d->max_threads_per_block);
			json_kv_int(j, "max_threads_per_sm", d->max_threads_per_sm);
			json_kv_int(j, "max_blocks_per_sm", d->max_blocks_per_sm);
			json_kv_int(j, "regs_per_block", d->regs_per_block);
			json_kv_int(j, "regs_per_sm", d->regs_per_sm);
			json_kv_int(j, "smem_per_block", d->smem_per_block);
			json_kv_int(j, "smem_per_block_optin", d->smem_per_block_optin);
			json_kv_int(j, "smem_per_sm", d->smem_per_sm);
			json_kv_int(j, "reserved_smem_per_block", d->reserved_smem_per_block);
			json_kv_int(j, "l2_cache_size", d->l2_cache_size);
			json_kv_int(j, "clock_rate_khz", d->clock_rate_khz);
			json_kv_int(j, "mem_clock_rate_khz", d->mem_clock_rate_khz);
			json_kv_int(j, "mem_bus_width", d->mem_bus_width);
		}
		json_obj_end(j);
	}
	json_arr_end(j);
}

static void emit_header_json(struct worker_state *w)
{
	struct json_state *j = &js;
	struct wprof_data_hdr *hdr = w->dump_hdr;
	struct wprof_data_cfg *cfg = wprof_cfg(hdr);

	struct wstack_hdr *shdr = wstack_hdr(hdr);
	/* exclude the dummy zero-entry; report 0 when stacks aren't emitted (--no-stacks) */
	int stack_cnt = (shdr && env.requested_stack_traces) ? shdr->stack_cnt - 1 : 0;

	json_obj_start(j);
	json_kv_fmt(j, "version", "%d.%d", hdr->version_major, hdr->version_minor);
	json_kv_str(j, "timestamp", fmt_timestamp_ns(cfg->realtime_start_ns));
	json_kv_float(j, "dur", "%.9lf", (env.sess_end_ts - env.sess_start_ts) / 1e9);
	json_kv_int(j, "timer_freq_hz", (env.requested_stack_traces & ST_TIMER) ? env.timer_freq_hz : 0);
	for (int i = 0; i < capture_feature_cnt; i++) {
		const struct capture_feature *f = &capture_features[i];
		json_kv_bool(j, f->json_key, cfg_has_feat(cfg->capture_features, f));
	}

	json_subarr_start(j, "stacks");
	if (env.requested_stack_traces & ST_TIMER)
		json_arr_str(j, "timer");
	if (env.requested_stack_traces & ST_OFFCPU)
		json_arr_str(j, "offcpu");
	if (env.requested_stack_traces & ST_WAKER)
		json_arr_str(j, "waker");
	if (env.requested_stack_traces & ST_CUDA)
		json_arr_str(j, "cuda");
	if (env.requested_stack_traces & ST_REQ)
		json_arr_str(j, "req");
	if (env.requested_stack_traces & ST_UTRACE)
		json_arr_str(j, "utrace");
	if (env.requested_stack_traces & ST_PMU)
		json_arr_str(j, "pmu");
	json_arr_end(j);

	json_kv_int(j, "stack_cnt", stack_cnt);

	json_subarr_start(j, "pmus");
	for (int i = 0; i < env.pmu_real_cnt; i++)
		json_arr_str(j, env.pmu_reals[i].name);
	for (int i = 0; i < env.pmu_deriv_cnt; i++)
		json_arr_str(j, env.pmu_derivs[i].name);
	json_arr_end(j);

	{
		int metadata_cnt = 0, extras_cnt = 0;
		for (u64 i = 0; i < hdr->extra_cnt; i++) {
			if (wevent_extra_param(hdr, i)->kind == WEXTRA_METADATA)
				metadata_cnt++;
			else if (wevent_extra_param(hdr, i)->kind != WEXTRA_STATS &&
				 wevent_extra_param(hdr, i)->kind != WEXTRA_CUDA_DEVICE)
				extras_cnt++;
		}
		if (metadata_cnt) {
			json_subobj_start(j, "metadata");
			for (u64 i = 0; i < hdr->extra_cnt; i++) {
				struct wprof_extra_param *e = wevent_extra_param(hdr, i);
				if (e->kind != WEXTRA_METADATA)
					continue;
				const char *kv = wevent_str(hdr, e->stroff);
				const char *eq = strchr(kv, '=');
				json_kv_str(j, sfmt("%.*s", (int)(eq - kv), kv), eq + 1);
			}
			json_obj_end(j);
		}
		if (extras_cnt) {
			json_subarr_start(j, "extras");
			for (u64 i = 0; i < hdr->extra_cnt; i++) {
				struct wprof_extra_param *e = wevent_extra_param(hdr, i);
				if (e->kind == WEXTRA_METADATA || e->kind == WEXTRA_STATS ||
				    e->kind == WEXTRA_CUDA_DEVICE)
					continue;
				json_arr_str(j, extra_param_str(hdr, e));
			}
			json_arr_end(j);
		}
	}

	emit_cuda_devices_json(hdr);

	json_obj_end(j);
}

static void emit_stacks_json(struct worker_state *w)
{
	struct json_state *j = &js;
	struct wprof_data_hdr *hdr = w->dump_hdr;
	char frame_buf[1024];

	struct wstack_trace_record *trec;
	wstack_for_each_trace(trec, hdr, 0) {
		json_obj_start(j);
		json_kv_int(j, "id", trec->idx);

		json_subarr_start(j, "frames");
		bool has_src = false;
		for (int i = 0; i < trec->frame_cnt; i++) {
			const struct wstack_frame *f = wstack_frame(hdr, trec->frame_ids[i]);
			const char *name = format_stack_frame(hdr, f, frame_buf, sizeof(frame_buf), CS_FMT_FUNC_OFFSET);
			json_arr_str(j, name);
			if (!has_src && f->src_path_stroff) {
				const char *src = wstack_str(hdr, f->src_path_stroff);
				if (src && src[0])
					has_src = true;
			}
		}
		json_arr_end(j);

		if (has_src) {
			json_subarr_start(j, "srcs");
			for (int i = 0; i < trec->frame_cnt; i++) {
				const struct wstack_frame *f = wstack_frame(hdr, trec->frame_ids[i]);
				const char *src = f->src_path_stroff ? wstack_str(hdr, f->src_path_stroff) : NULL;
				if (src && src[0] && f->line_num > 0)
					json_arr_fmt(j, "%s:%u", src, f->line_num);
				else
					json_arr_str(j, "");
			}
			json_arr_end(j);
		}

		json_obj_end(j);
	}
}

int emit_trace(struct worker_state *w)
{
	int err;

	wprintf("Generating trace...\n");

	load_cuda_devices(w->dump_hdr);

	js = (struct json_state)JSON_STATE_INIT(env.json_path ? w->trace : NULL);

	if (env.json_path) {
		emit_header_json(w);
		if (env.requested_stack_traces)
			emit_stacks_json(w);
	} else {
		emit_pmu_intern_names(w);

		/*
		 * SESSION is a top-level folder grouping the synthetic group tracks
		 * (REQUESTS, CUDA, ...); child_ordering is EXPLICIT so they sort by their
		 * TKS_* value. The zero-timestamp START event (see init_pb_trace) is
		 * anchored on the session track.
		 *
		 * The leading space in the name is load-bearing: Perfetto orders root
		 * tracks lexicographically by name (sibling_order_rank is ignored at the
		 * root), and a space sorts before every process/thread name, floating the
		 * session folder to the top. The UI renders the title with white-space:
		 * nowrap, which collapses the leading space, so it still displays "SESSION".
		 */
		emit_track_descr_explicit(TRACK_UUID_SESSION, 0, " SESSION", TKS_SESSION);
		if (env.capture_requests)
			emit_track_descr(TRACK_UUID_REQUESTS, TRACK_UUID_SESSION, "REQUESTS", TKS_REQUESTS);
		if (env.capture_cuda == TRUE)
			emit_track_descr_explicit(TRACK_UUID_CUDA, TRACK_UUID_SESSION, "CUDA", TKS_CUDA);

		if (env.requested_stack_traces) {
			struct wstack_hdr *shdr = wstack_hdr(w->dump_hdr);
			w->stacks_used = calloc((shdr->stack_cnt + 63) / 64, sizeof(u64));
			w->frames_used = calloc((shdr->frame_cnt + 63) / 64, sizeof(u64));
		}
	}

	err = process_events(w, emit_fns, ARRAY_SIZE(emit_fns));
	if (env.json_path)
		json_finish(&js);
	if (err)
		return err;

	if (env.emit_embed_stacks && !env.json_path)
		finalize_embed_callstacks(w);

	if (!env.json_path) {
		if (env.emit_sched_view) {
			for (int cpu = 0; cpu < w->ftrace_bundle_cnt; cpu++) {
				flush_ftrace_bundle(w, cpu);
			}
		}

		if (env.requested_stack_traces) {
			err = generate_stack_traces(w);
			if (err) {
				eprintf("Failed to append stack traces to trace '%s': %d\n", env.trace_path, err);
				return err;
			}
		}
	}

	return 0;
}
