// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
/* Copyright (c) 2025 Meta Platforms, Inc. */
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#define BPF_USDT_MAX_SPEC_CNT 1024
#include <bpf/usdt.bpf.h>

#include "wprof.h"
#include "utrace_cfg.h"
#include "wprof.bpf.h"

#include "strobelight/bpf_lib/python/include/structs.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

struct cpu_state {
	u64 ipi_counter;
	u64 ipi_ts;
	u64 ipi_send_ts;
	int ipi_send_cpu;
	/* start counters for current duration CPU-affinitized event */
	struct perf_counters ctrs;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, int); /* task_id, see task_id() */
	__type(value, struct task_state);
} task_states SEC(".maps");

/*
 * Preferred backend for per-task state: BPF task-local storage, keyed by the
 * task_struct itself. Falls back to the task_states hash above when disabled
 * (--debug=no-task-storage) or when a storage allocation fails; see task_state().
 */
struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct task_state);
} task_states_storage SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, u32);
	__type(value, struct wprof_bpf_stats);
	__uint(max_entries, 1);
} stats SEC(".maps");


#define SCRATCH_DEPTH 6

enum scratch_pool {
	SCRATCH_STACK_TRACE,
	SCRATCH_PMU_VALS,
	SCRATCH_PYMSG,
	SCRATCH_UTRACE,
	NR_SCRATCH_POOLS,
};

struct scratch_hdr {
	u32 slot;
	u32 sz;
};

_Static_assert(sizeof(struct scratch_hdr) == 8, "scratch data is expected at 8-byte offset");

/* bit N set means slot N of the pool is in use on this CPU */
struct scratch_masks {
	u64 masks[NR_SCRATCH_POOLS];
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, u32);
	__type(value, struct scratch_masks);
	__uint(max_entries, 1);
} scratch_masks SEC(".maps");

struct stack_trace_slot {
	struct scratch_hdr hdr;
	struct stack_trace st __attribute__((aligned(8)));
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, u32);
	__type(value, struct stack_trace_slot);
	__uint(max_entries, SCRATCH_DEPTH);
} stack_trace_scratch SEC(".maps");

struct perf_counters_slot {
	struct scratch_hdr hdr;
	struct perf_counters ctrs __attribute__((aligned(8)));
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, u32);
	__type(value, struct perf_counters_slot);
	__uint(max_entries, SCRATCH_DEPTH);
} perf_ctrs_scratch SEC(".maps");

struct pystacks_message_slot {
	struct scratch_hdr hdr;
	struct pystacks_message msg __attribute__((aligned(8)));
};

/* per-CPU scratch buffer for receiving pystacks data */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, struct pystacks_message_slot);
} wprof_pymsg_heap SEC(".maps");

#define inc_stat(stat) ({							\
	u64 __s = 0;								\
	struct wprof_bpf_stats *s = bpf_map_lookup_elem(&stats, (void *)&zero);	\
	if (s) { s->stat++; __s = s->stat; }					\
	__s;									\
})

struct {
	__uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
	__type(key, int);
	__type(value, int);
} perf_cntrs SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH_OF_MAPS);
	__type(key, u32);
	__array(values, struct {
		__uint(type, BPF_MAP_TYPE_RINGBUF);
		 /* max_entries doesn't matter, just to successfully create inner map proto */
		__uint(max_entries, 64 * 1024);
	});
} rbs SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, u32);
	__type(value, struct cpu_state);
	__uint(max_entries, 1);
} cpu_states SEC(".maps");

/* FILTERING */
const volatile enum wprof_filt_mode filt_mode;

int allow_pids[1] SEC(".data.allow_pids");
const volatile int allow_pid_cnt;
int deny_pids[1] SEC(".data.deny_pids");
const volatile int deny_pid_cnt;

int allow_tids[1] SEC(".data.allow_tids");
const volatile int allow_tid_cnt;
int deny_tids[1] SEC(".data.deny_tids");
const volatile int deny_tid_cnt;

struct glob_str allow_pnames[1] SEC(".data.allow_pnames");
const volatile int allow_pname_cnt;
struct glob_str deny_pnames[1] SEC(".data.deny_pnames");
const volatile int deny_pname_cnt;

struct glob_str allow_tnames[1] SEC(".data.allow_tnames");
const volatile int allow_tname_cnt;
struct glob_str deny_tnames[1] SEC(".data.deny_tnames");
const volatile int deny_tname_cnt;
/* END FILTERING */

const volatile u32 perf_ctr_cnt = MAX_REAL_PMU_COUNTERS; /* for veristat, reset in user space */

u32 rb_cpu_map[2] SEC(".data.rb_cpu_map");
const volatile u64 rb_cpu_map_mask = 0x1;
const volatile u64 rb_cnt = 1;

/*
 * In flight-recorder mode we emit each event's task identities inline on every
 * event, so every retained chunk is self-contained and resolves no matter which
 * older chunks were evicted. Outside flight-recorder mode a task's identity is
 * emitted once (WTASK_F_INFO_EMITTED); fr_enabled selects between the two.
 */
const volatile bool fr_enabled = false;

const volatile u64 rb_submit_threshold_bytes;

const volatile enum stack_trace_kind requested_stack_traces = ST_ALL;
const volatile bool capture_scx = true;
const volatile bool capture_scx_layer_id = true;
const volatile bool capture_task_life = true;
const volatile bool capture_req_ctxs = true;
const volatile bool capture_req_ctxs_pmu = true;
const volatile bool capture_req_tasks_pmu = true;

/*
 * Use BPF task-local storage for per-task state (the default). When false
 * (--debug=no-task-storage, or a per-task allocation fails) task_state() uses
 * the task_states hash instead. const volatile so the storage path is
 * dead-code-eliminated when off, letting the task_states_storage map be skipped
 * (autocreate=false) with no load error.
 */
const volatile bool use_task_storage = true;

const volatile bool capture_pystacks = true;

static int zero = 0;
static struct task_state empty_task_state;

u64 session_start_ts;
u64 session_end_ts;

static u32 pack_task_state(u32 task_state, struct task_struct *task, bool preempt)
{
	u32 state = task_state | task->exit_state;

	if (preempt)
		state |= WPROF_TASK_STATE_PREEMPTED;
	return state;
}

static int wprof_task_cpu(struct task_struct *task)
{
	struct thread_info *ti = bpf_core_cast(&task->thread_info, struct thread_info);

	return ti->cpu;
}

/* XXX: pass CPU explicitly to avoid unnecessary surprises */
static __always_inline int task_id(int pid)
{
	/* use CPU ID for identifying idle tasks */
	return pid ?: -(bpf_get_smp_processor_id() + 1);
}

static struct task_state *task_state_hash(int id)
{
	struct task_state *s;

	s = bpf_map_lookup_elem(&task_states, &id);
	if (!s) {
		bpf_map_update_elem(&task_states, &id, &empty_task_state, BPF_NOEXIST);
		s = bpf_map_lookup_elem(&task_states, &id);
	}
	if (!s)
		(void)inc_stat(task_state_drops);
	return s;
}

__hidden struct task_state *task_state(struct task_struct *task)
{
	int id = task_id(task->pid);
	struct task_state *s;

	if (!use_task_storage)
		goto lookup_hash;

	s = bpf_task_storage_get(&task_states_storage, task, &empty_task_state,
				 BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!s) {
		/* storage allocation failed; degrade to the hash for this task */
		(void)inc_stat(task_storage_fallbacks);
		goto lookup_hash;
	}

	/* first creation: adopt any state left in the hash by an earlier fallback */
	if (!(s->flags & WTASK_F_LOCAL_STORAGE)) {
		struct task_state *h = bpf_map_lookup_elem(&task_states, &id);
		if (h) {
			*s = *h;
			bpf_map_delete_elem(&task_states, &id);
		}
		__sync_fetch_and_or(&s->flags, WTASK_F_LOCAL_STORAGE);
	}
	return s;

lookup_hash:
	return task_state_hash(id);
}

/* don't create an entry if it's not there already */
static struct task_state *task_state_peek(struct task_struct *task)
{
	int id = task_id(task->pid);
	if (use_task_storage) {
		struct task_state *s = bpf_task_storage_get(&task_states_storage, task, NULL, 0);
		if (s)
			return s;
	}
	return bpf_map_lookup_elem(&task_states, &id);
}

static void task_state_delete(struct task_struct *task)
{
	int id = task_id(task->pid);
	if (use_task_storage)
		bpf_task_storage_delete(&task_states_storage, task);
	bpf_map_delete_elem(&task_states, &id);
}

struct comm_str { char str[TASK_COMM_LEN]; };

bool glob_match_comm(struct glob_str *glob, struct comm_str *comm)
{
	return glob_match(glob->pat, sizeof(glob->pat), comm->str, sizeof(comm->str));
}

static bool should_trace_task(struct task_struct *tsk, u64 now_ts)
{
	if (unlikely(session_start_ts == 0)) /* we are still starting */
		return false;

	/*
	 * Skip events outside the session [start, end] time range;
	 * session_end_ts == 0 means "no end" (flight-recorder runs until stopped).
	 */
	if (unlikely((long)(now_ts - session_start_ts) < 0 ||
		     (session_end_ts && (long)(now_ts - session_end_ts) > 0)))
		return false;

	enum wprof_filt_mode mode = filt_mode;
	if (likely(mode == 0))
		return true;

	/* DENY filtering */
	if (mode & FILT_DENY_IDLE) {
		if (tsk->pid == 0)
			return false;
	}
	if (mode & FILT_DENY_KTHREAD) {
		if (tsk->flags & PF_KTHREAD)
			return false;
	}
	if (mode & FILT_DENY_PID) {
		u32 pid = tsk->tgid;
		for (int i = 0; i < deny_pid_cnt; i++) {
			if (deny_pids[i] == pid)
				return false;
		}
	}
	if (mode & FILT_DENY_TID) {
		u32 tid = tsk->pid;
		for (int i = 0; i < deny_tid_cnt; i++) {
			if (deny_tids[i] == tid)
				return false;
		}
	}
	if (mode & FILT_DENY_PNAME) {
		struct comm_str pcomm;
		bpf_probe_read_kernel(pcomm.str, sizeof(pcomm.str), tsk->group_leader->comm);
		for (int i = 0; i < deny_pname_cnt; i++) {
			if (glob_match(deny_pnames[i].pat, sizeof(deny_pnames[i].pat),
				       pcomm.str, sizeof(pcomm.str)))
				return false;
		}
	}
	if (mode & FILT_DENY_TNAME) {
		struct comm_str comm;
		bpf_probe_read_kernel(comm.str, sizeof(comm.str), tsk->comm);
		for (int i = 0; i < deny_tname_cnt; i++) {
			if (glob_match(deny_tnames[i].pat, sizeof(deny_tnames[i].pat),
				       comm.str, sizeof(comm.str)))
				return false;
		}
	}

	/* ALLOW filtering */
	bool needs_match = false;
	if (mode & FILT_ALLOW_PID) {
		u32 pid = tsk->tgid;
		for (int i = 0; i < allow_pid_cnt; i++) {
			if (allow_pids[i] == pid)
				return true;
		}
		needs_match = true;
	}
	if (mode & FILT_ALLOW_TID) {
		u32 tid = tsk->pid;
		for (int i = 0; i < allow_tid_cnt; i++) {
			if (allow_tids[i] == tid)
				return true;
		}
		needs_match = true;
	}
	if (mode & FILT_ALLOW_PNAME) {
		struct comm_str pcomm;
		bpf_probe_read_kernel(pcomm.str, sizeof(pcomm.str), tsk->group_leader->comm);
		for (int i = 0; i < allow_pname_cnt; i++) {
			if (glob_match(allow_pnames[i].pat, sizeof(allow_pnames[i].pat),
				       pcomm.str, sizeof(pcomm.str)))
				return true;
		}
		needs_match = true;
	}
	if (mode & FILT_ALLOW_TNAME) {
		struct comm_str comm;
		bpf_probe_read_kernel(comm.str, sizeof(comm.str), tsk->comm);
		for (int i = 0; i < allow_tname_cnt; i++) {
			if (glob_match(allow_tnames[i].pat, sizeof(allow_tnames[i].pat),
				       comm.str, sizeof(comm.str)))
				return true;
		}
		needs_match = true;
	}
	if (mode & FILT_ALLOW_IDLE) {
		if (tsk->pid == 0)
			return true;
		needs_match = true;
	}
	if (mode & FILT_ALLOW_KTHREAD) {
		if (tsk->flags & PF_KTHREAD)
			return true;
		needs_match = true;
	}
	if (needs_match)
		return false;
	return true;
}

static inline void fill_task_name(struct task_struct *t, char *comm, int max_len)
{
	if (t->flags & PF_KTHREAD) {
		struct kthread *k = bpf_core_cast(t->worker_private, struct kthread);
		int err = -1;

		if (bpf_core_field_exists(struct kthread, full_name) && k->full_name)
			err = bpf_probe_read_kernel_str(comm, max_len, k->full_name);
		if (err < 0)
			__builtin_memcpy(comm, t->comm, TASK_COMM_LEN);
	} else {
		__builtin_memcpy(comm, t->comm, TASK_COMM_LEN);
	}
}

static int fill_task_info(struct task_struct *t, struct wprof_thread *info)
{
	info->tid = t->pid;
	if (info->tid == 0) /* idle thread */
		info->tid = -(bpf_get_smp_processor_id() + 1);
	info->pid = t->tgid;
	info->ppid = t->group_leader->real_parent->tgid;
	info->flags = t->flags;
	fill_task_name(t, info->comm, sizeof(info->comm));
	__builtin_memcpy(info->pcomm, t->group_leader->comm, sizeof(info->pcomm));

	return 0;
}

struct rb_ctx {
	void *rb;
	void *ev;
	struct bpf_dynptr dptr;
	u64 has_dptr;
};

static __always_inline void *pick_rescue_rb()
{
	u32 rb_slot;
	void *rb1, *rb2;

	rb_slot = bpf_get_prandom_u32() % rb_cnt;
	rb1 = bpf_map_lookup_elem(&rbs, &rb_slot);

	rb_slot = bpf_get_prandom_u32() % rb_cnt;
	rb2 = bpf_map_lookup_elem(&rbs, &rb_slot);

	if (!rb1 || !rb2) /* should never happen */
		return NULL;

	u64 rb1_used = bpf_ringbuf_query(rb1, BPF_RB_AVAIL_DATA);
	u64 rb2_used = bpf_ringbuf_query(rb2, BPF_RB_AVAIL_DATA);
	return rb1_used < rb2_used ? rb1 : rb2;
}

static __always_inline struct rb_ctx __rb_event_reserve(struct task_struct *p, u64 fix_sz, u64 dyn_sz,
							void **ev_out, struct bpf_dynptr **dptr)
{
	struct rb_ctx rb_ctx = {};
	void *rb;
	u32 cpu = bpf_get_smp_processor_id();
	u32 rb_slot = rb_cpu_map[cpu & rb_cpu_map_mask];

	rb = bpf_map_lookup_elem(&rbs, &rb_slot);
	if (!rb) {
		(void)inc_stat(rb_misses);
		return rb_ctx;
	}
	rb_ctx.rb = rb;
	rb_ctx.has_dptr = true;

	if (bpf_ringbuf_reserve_dynptr(rb, fix_sz + dyn_sz, 0, &rb_ctx.dptr)) {
		bpf_ringbuf_submit_dynptr(&rb_ctx.dptr, 0); /* no-op */

		/*
		 * If designated ringbuf is full, fallback to picking best (least full) out of two
		 * randomly picked ringbufs in a last ditch effort. This is meant to even out
		 * utilization of ringbufs if system event load is highly skewed to smaller subset
		 * of CPUs.
		 */
		rb_ctx.rb = rb = pick_rescue_rb();
		if (!rb) {
			(void)inc_stat(rb_misses);
			rb_ctx.has_dptr = false;
			return rb_ctx;
		}

		if (bpf_ringbuf_reserve_dynptr(rb, fix_sz + dyn_sz, 0, &rb_ctx.dptr)) {
			(void)inc_stat(rb_drops);
		} else {
			(void)inc_stat(rb_rescues);
			(void)inc_stat(rb_handled);
		}
	} else {
		(void)inc_stat(rb_handled);
	}

	*ev_out = rb_ctx.ev = bpf_dynptr_data(&rb_ctx.dptr, 0, fix_sz);
	if (dptr)
		*dptr = &rb_ctx.dptr;

	return rb_ctx;
}

static void __rb_event_submit(void *arg)
{
	struct rb_ctx *ctx = arg;

	if (!ctx->has_dptr)
		return;

	long queued_sz = bpf_ringbuf_query(ctx->rb, BPF_RB_AVAIL_DATA);
	long flags = queued_sz >= rb_submit_threshold_bytes ? BPF_RB_FORCE_WAKEUP : BPF_RB_NO_WAKEUP;

	/* no-op, if ctx->rb is NULL */
	bpf_ringbuf_submit_dynptr(&ctx->dptr, flags);
}

static __always_inline struct scratch_hdr *scratch_hdr(const void *data)
{
	return (void *)data - sizeof(struct scratch_hdr);
}

static __always_inline u32 scratch_sz(const void *data)
{
	return data ? scratch_hdr(data)->sz : 0;
}

static __always_inline void scratch_slot_put(u64 *mask, u32 slot)
{
	barrier();
	__c11_atomic_fetch_and((_Atomic u64 *)mask, ~(1ULL << slot), __ATOMIC_RELAXED);
}

static __always_inline int scratch_slot_get_slow(u64 *mask, u64 old, int depth)
{
	struct wprof_bpf_stats *s;
	u64 cur, free;

	for (int i = 1; i < depth; i++) {
		/* lowest clear bit */
		free = ~old & (old + 1);
		if (free >> depth)
			break;
		cur = __sync_fetch_and_or(mask, free);
		if (!(cur & free))
			return __builtin_ctzll(free);
		old |= cur;
	}

	/* we ran out of per-CPU scratch slots due to nesting */
	s = bpf_map_lookup_elem(&stats, &zero);
	if (s)
		__sync_fetch_and_add(&s->scratch_overflows, 1);
	return -1;
}

static __always_inline void *scratch_get(void *map, enum scratch_pool pool, int depth)
{
	struct scratch_masks *m;
	struct scratch_hdr *hdr;
	u64 *mask, old;
	int slot;

	m = bpf_map_lookup_elem(&scratch_masks, &zero);
	if (!m)
		return NULL; /* shouldn't happen */

	mask = &m->masks[pool];
	old = __sync_fetch_and_or(mask, 1);
	slot = (old & 1) ? scratch_slot_get_slow(mask, old, depth) : zero;
	if (slot < 0)
		return NULL;

	hdr = bpf_map_lookup_elem(map, &slot);
	if (!hdr) {
		scratch_slot_put(mask, slot);
		return NULL; /* shouldn't happen */
	}

	hdr->slot = slot;
	hdr->sz = 0;
	return (void *)hdr + sizeof(*hdr);
}

static __always_inline void scratch_put(enum scratch_pool pool, void *data)
{
	struct scratch_masks *m;

	if (!data)
		return;

	m = bpf_map_lookup_elem(&scratch_masks, &zero);
	if (!m)
		return; /* shouldn't happen */

	scratch_slot_put(&m->masks[pool], scratch_hdr(data)->slot);
}

static void __capture_perf_counters(struct perf_counters *c, struct perf_counters *prev_c, int cpu)
{
	struct bpf_perf_event_value perf_val;

	for (u64 i = 0; i < perf_ctr_cnt; i++) {
		int idx = cpu * perf_ctr_cnt + i, err;

		err = bpf_perf_event_read_value(&perf_cntrs, idx, &perf_val, sizeof(perf_val));
		if (err) {
			bpf_printk("Failed to read perf counter #%d for #%d: %d", err, i, cpu);
			c->ctr[i].val = 0;
			c->ctr[i].run_ns = 0;
		} else {
			c->ctr[i].val = perf_val.counter;
			c->ctr[i].run_ns = perf_val.running;
		}
	}

	if (prev_c) {
		for (u64 i = 0; i < perf_ctr_cnt; i++) {
			c->ctr[i].val -= prev_c->ctr[i].val;
			c->ctr[i].run_ns -= prev_c->ctr[i].run_ns;
		}
	}
}

static struct perf_counters *capture_perf_counters(struct perf_counters *prev_c, int cpu)
{
	struct perf_counters *c;

	if (perf_ctr_cnt == 0)
		return NULL;

	c = scratch_get(&perf_ctrs_scratch, SCRATCH_PMU_VALS, SCRATCH_DEPTH);
	if (!c)
		return NULL;

	__capture_perf_counters(c, prev_c, cpu);
	scratch_hdr(c)->sz = perf_ctr_cnt * sizeof(struct pmu_val);
	return c;
}

static __always_inline void put_perf_counters(struct perf_counters *c)
{
	scratch_put(SCRATCH_PMU_VALS, c);
}

static void __capture_stack_trace(void *ctx, struct task_struct *task, struct stack_trace *st,
				  enum stack_trace_kind kind, bool user_only)
{
	struct task_struct *cur = bpf_get_current_task_btf();
	u64 off = zero;

	if (!task)
		task = cur;

	st->stack_id = 0;
	st->kind = kind;
	st->pid = task->tgid;

	if (user_only)
		st->kstack_sz = -ENOENT;
	else if (task == cur)
		st->kstack_sz = bpf_get_stack(ctx, st->addrs, sizeof(st->addrs) / 2, 0);
	else
		st->kstack_sz = bpf_get_task_stack(task, st->addrs, sizeof(st->addrs) / 2, 0);
	if (st->kstack_sz > 0)
		off += st->kstack_sz;

	if (off > sizeof(st->addrs) / 2) /* impossible */
		off = sizeof(st->addrs) / 2;

	st->ustack_sz = bpf_get_task_stack(task, (void *)st->addrs + off, sizeof(st->addrs) / 2, BPF_F_USER_STACK);
}

static __always_inline struct stack_trace *__grab_stack_trace(void *ctx, struct task_struct *task,
							      enum stack_trace_kind kind, bool user_only)
{
	struct stack_trace *st;

	st = scratch_get(&stack_trace_scratch, SCRATCH_STACK_TRACE, SCRATCH_DEPTH);
	if (!st)
		return NULL;

	__capture_stack_trace(ctx, task, st, kind, user_only);
	scratch_hdr(st)->sz = (st->kstack_sz < 0 ? 0 : st->kstack_sz) +
			      (st->ustack_sz < 0 ? 0 : st->ustack_sz) +
			      offsetof(struct stack_trace, addrs);
	return st;
}

static __always_inline struct stack_trace *grab_stack_trace(void *ctx, struct task_struct *task,
							    enum stack_trace_kind kind)
{
	return __grab_stack_trace(ctx, task, kind, false /*!user_only*/);
}

static __always_inline struct stack_trace *grab_stack_trace_user(void *ctx, struct task_struct *task,
								 enum stack_trace_kind kind)
{
	return __grab_stack_trace(ctx, task, kind, true /*user_only*/);
}

static __always_inline void put_stack_trace(struct stack_trace *tr)
{
	scratch_put(SCRATCH_STACK_TRACE, tr);
}

static int emit_stack_trace(struct stack_trace *t, struct bpf_dynptr *dptr, size_t offset)
{
	u32 sz = scratch_sz(t);

	if (sz == 0)
		return -ENODATA;
	barrier_var(sz);
	if (sz > sizeof(*t))
		return -E2BIG; /* shouldn't ever happen */
	return bpf_dynptr_write(dptr, offset, t, sz, 0);
}

static int emit_pmu_values(struct perf_counters *c, struct bpf_dynptr *dptr, size_t offset)
{
	u32 sz = scratch_sz(c);

	barrier_var(sz);
	if (sz > sizeof(*c))
		return -E2BIG; /* shouldn't ever happen */
	return bpf_dynptr_write(dptr, offset, c->ctr, sz, 0);
}

static __always_inline bool init_wprof_event(struct wprof_event *e, u32 sz, enum event_kind kind, u64 ts, struct task_struct *p)
{
	e->sz = sz;
	e->flags = 0;
	e->kind = kind;
	e->ts = ts;
	e->cpu = bpf_get_smp_processor_id();
	e->numa_node = bpf_get_numa_node_id();
	e->task_id = task_id(p->pid);
	return true; /* makes emit_task_event() macro a bit easier to write */
}

#define emit_task_event(e, fix_sz, dyn_sz, kind, ts, task)					\
	for (struct rb_ctx __cleanup(__rb_event_submit) rb_ctx =					\
			__rb_event_reserve(task, fix_sz, dyn_sz, (void **)&(e), NULL);		\
	     e && rb_ctx.ev && init_wprof_event(e, fix_sz + dyn_sz, kind, ts, task);		\
	     rb_ctx.ev = NULL)

#define emit_task_event_dyn(e, dptr, fix_sz, dyn_sz, kind, ts, task)				\
	for (struct rb_ctx __cleanup(__rb_event_submit) rb_ctx =					\
			__rb_event_reserve(task, fix_sz, dyn_sz, (void **)&(e), &(dptr));	\
	     e && rb_ctx.ev && init_wprof_event(e, fix_sz + dyn_sz, kind, ts, task);		\
	     rb_ctx.ev = NULL)

struct task_infos {
	u64 cnt;
	u32 data_sz;
	struct task_info_item {
		struct task_struct *task;
		struct task_state *state;
	} items[];
};

/*
 * Declare a task_infos with exactly CNT item slots. The header and its items
 * have to be one allocation: items[] is indexed off the end of the header, and
 * two separate stack declarations are laid out in whatever order LLVM picks.
 */
#define DEF_TASK_INFOS(NAME, CNT)								\
	union {											\
		struct task_infos infos;							\
		u8 store[sizeof(struct task_infos) + (CNT) * sizeof(struct task_info_item)];	\
	} NAME

static void task_infos_init(struct task_infos *tis)
{
	tis->cnt = 0;
	tis->data_sz = 0;
}

static void __task_infos_add(struct task_infos *tis, struct task_struct *t, struct task_state *st, bool force)
{
	/* idle task info is synthesized in user space as a special case */
	if (t->pid == 0)
		return;

	/*
	 * Outside flight-recorder mode a task's identity is emitted just once. In
	 * flight-recorder mode we emit it on every event so each chunk is
	 * self-contained. force overrides both (e.g. exec's new identity).
	 */
	if (!force && !fr_enabled && st && (st->flags & WTASK_F_INFO_EMITTED))
		return;

	tis->items[tis->cnt].task = t;
	tis->items[tis->cnt].state = st;
	tis->cnt += 1;
	tis->data_sz += sizeof(struct wprof_thread);
}

static void task_infos_add(struct task_infos *tis, struct task_struct *t, struct task_state *st)
{
	__task_infos_add(tis, t, st, false);
}

/* Add a task's identity unconditionally, even if already emitted (e.g. exec's new identity). */
static void task_infos_force_add(struct task_infos *tis, struct task_struct *t, struct task_state *st)
{
	__task_infos_add(tis, t, st, true);
}

static u32 task_infos_emit(struct task_infos *tis, struct bpf_dynptr *dptr, u64 off)
{
	struct wprof_thread *r;
	u64 i;

	for (i = 0; i < tis->cnt; i++, off += sizeof(*r)) {
		r = bpf_dynptr_data(dptr, off, sizeof(*r));
		if (!r)
			return 0; /* can't happen */

		fill_task_info(tis->items[i].task, r);

		struct task_state *st = tis->items[i].state;
		if (st) {
			barrier_var(st);
			st->flags |= WTASK_F_INFO_EMITTED;
		}
	}
	return ((1 << tis->cnt) - 1) << EF_TASK_INFO_SHIFT;
}

static int emit_pystacks(struct pystacks_message *pymsg, struct bpf_dynptr *dptr, size_t offset)
{
	u32 py_sz = scratch_sz(pymsg);

	if (py_sz == 0)
		return -ENODATA;
	barrier_var(py_sz);
	if (py_sz > sizeof(*pymsg))
		return -E2BIG;
	return bpf_dynptr_write(dptr, offset, pymsg, py_sz, 0);
}

int pystacks_read_stacks(void *bpf_ctx, struct task_struct *task,
			 struct pystacks_message *py_msg_buffer);

static __always_inline struct pystacks_message *capture_pystack(void *ctx, struct task_struct *task)
{
	struct pystacks_message *pymsg;
	int sz;

	pymsg = scratch_get(&wprof_pymsg_heap, SCRATCH_PYMSG, 1);
	if (!pymsg)
		return NULL;

	sz = pystacks_read_stacks(ctx, task, pymsg);
	if (sz <= 0) {
		scratch_put(SCRATCH_PYMSG, pymsg);
		return NULL;
	}

	scratch_hdr(pymsg)->sz = sz;
	(void)inc_stat(pystacks_found);
	return pymsg;
}

static __always_inline void put_pystack(struct pystacks_message *pymsg)
{
	scratch_put(SCRATCH_PYMSG, pymsg);
}

void emit_scx_dsq_event(u64 end_ts, struct task_struct *task, struct task_state *s)
{
	struct wprof_event *e;
	struct bpf_dynptr *dptr;
	size_t fix_sz = EV_SZ(scx_dsq);

	DEF_TASK_INFOS(tis, 1);
	task_infos_init(&tis.infos);
	task_infos_add(&tis.infos, task, s);
	size_t tasks_sz = tis.infos.data_sz;

	emit_task_event_dyn(e, dptr, fix_sz, tasks_sz, EV_SCX_DSQ_END, end_ts, task) {
		e->scx_dsq = s->scx_dsq;
		if (tasks_sz)
			e->flags |= task_infos_emit(&tis.infos, dptr, fix_sz);
	}
}

SEC("?perf_event")
int wprof_timer_tick(void *ctx)
{
	u64 now_ts = bpf_ktime_get_ns();
	struct task_struct *cur = bpf_get_current_task_btf();

	if (!should_trace_task(cur, now_ts))
		return 0;

	struct task_state *st = task_state(cur);
	if (!st)
		return 0;

	struct wprof_event *e;
	struct bpf_dynptr *dptr;
	struct stack_trace *tr = NULL;
	size_t fix_sz = EV_SZ(timer);

	if (requested_stack_traces & ST_TIMER)
		tr = grab_stack_trace(ctx, NULL, ST_TIMER);
	size_t tr_sz = scratch_sz(tr);

	struct pystacks_message *pymsg = NULL;
	if (capture_pystacks) {
		(void)inc_stat(pystacks_attempted);
		pymsg = capture_pystack(ctx, cur);
	}
	size_t py_sz = scratch_sz(pymsg);

	DEF_TASK_INFOS(tis, 1);
	task_infos_init(&tis.infos);
	task_infos_add(&tis.infos, cur, st);
	size_t tasks_sz = tis.infos.data_sz;

	emit_task_event_dyn(e, dptr, fix_sz, tr_sz + py_sz + tasks_sz, EV_TIMER, now_ts, cur) {
		if (tr) {
			emit_stack_trace(tr, dptr, fix_sz);
			e->flags |= ST_TIMER;
		}
		if (pymsg) {
			emit_pystacks(pymsg, dptr, fix_sz + tr_sz);
			e->flags |= EF_PYSTACK;
		}
		if (tasks_sz)
			e->flags |= task_infos_emit(&tis.infos, dptr, fix_sz + tr_sz + py_sz);
	}

	put_pystack(pymsg);
	put_stack_trace(tr);

	return 0;
}

SEC("?perf_event")
int wprof_pmu_event(struct bpf_perf_event_data *ctx)
{
	u64 now_ts = bpf_ktime_get_ns();
	struct task_struct *cur = bpf_get_current_task_btf();
	int cpu = bpf_get_smp_processor_id();

	if (!should_trace_task(cur, now_ts))
		return 0;

	struct perf_counters *pmu_vals = capture_perf_counters(NULL, cpu);
	size_t pmu_sz = scratch_sz(pmu_vals);

	struct stack_trace *tr = NULL;
	if (requested_stack_traces & ST_PMU)
		tr = grab_stack_trace(ctx, NULL, ST_PMU);
	size_t tr_sz = scratch_sz(tr);

	struct pystacks_message *pymsg = NULL;
	if (capture_pystacks) {
		(void)inc_stat(pystacks_attempted);
		pymsg = capture_pystack(ctx, cur);
	}
	size_t py_sz = scratch_sz(pymsg);

	struct wprof_event *e;
	struct bpf_dynptr *dptr;
	size_t fix_sz = EV_SZ(pmu_event);

	DEF_TASK_INFOS(tis, 1);
	task_infos_init(&tis.infos);
	task_infos_add(&tis.infos, cur, task_state(cur));
	size_t tasks_sz = tis.infos.data_sz;

	emit_task_event_dyn(e, dptr, fix_sz, pmu_sz + tr_sz + py_sz + tasks_sz, EV_PMU_EVENT, now_ts, cur) {
		e->pmu_event.pmu_idx = bpf_get_attach_cookie(ctx);
		e->pmu_event.sample_period = ctx->sample_period;

		if (pmu_vals) {
			emit_pmu_values(pmu_vals, dptr, fix_sz);
			e->flags |= EF_PMU_VALS;
		}
		if (tr) {
			emit_stack_trace(tr, dptr, fix_sz + pmu_sz);
			e->flags |= ST_PMU;
		}
		if (pymsg) {
			emit_pystacks(pymsg, dptr, fix_sz + pmu_sz + tr_sz);
			e->flags |= EF_PYSTACK;
		}
		if (tasks_sz)
			e->flags |= task_infos_emit(&tis.infos, dptr, fix_sz + pmu_sz + tr_sz + py_sz);
	}

	put_pystack(pymsg);
	put_stack_trace(tr);
	put_perf_counters(pmu_vals);

	return 0;
}

SEC("?tp_btf/sched_switch")
int BPF_PROG(wprof_task_switch,
	     bool preempt,
	     struct task_struct *prev,
	     struct task_struct *next,
	     unsigned prev_state)
{
	u64 now_ts = bpf_ktime_get_ns();
	struct task_state *sprev, *snext;
	struct wprof_event *e;
	int cpu = bpf_get_smp_processor_id();

	if (!should_trace_task(prev, now_ts) && !should_trace_task(next, now_ts))
		return 0;

	sprev = task_state(prev);
	snext = task_state(next);
	if (!sprev || !snext)
		return 0;

	struct perf_counters *pmu_vals = capture_perf_counters(NULL, cpu);
	size_t pmu_sz = scratch_sz(pmu_vals);

	u32 packed_state = pack_task_state(prev_state, prev, preempt);
	sprev->last_task_state = packed_state;

	struct bpf_dynptr *dptr;
	struct stack_trace *tr_out = NULL;
	size_t fix_sz = EV_SZ(swtch);

	if (requested_stack_traces & ST_OFFCPU)
		tr_out = grab_stack_trace(ctx, NULL, ST_OFFCPU);
	size_t tr_out_sz = scratch_sz(tr_out);

	struct pystacks_message *pymsg = NULL;
	if (capture_pystacks) {
		(void)inc_stat(pystacks_attempted);
		pymsg = capture_pystack(ctx, prev);
	}
	size_t py_sz = scratch_sz(pymsg);

	int scx_layer_id = -1;
	u64 scx_dsq_id = 0;
	if (capture_scx) {
		scx_layer_id = snext->scx_dsq.scx_layer_id;
		scx_dsq_id = snext->scx_dsq.scx_dsq_id;
		handle_dsq(now_ts, next, snext);
	}

	DEF_TASK_INFOS(tis, 2);
	task_infos_init(&tis.infos);
	task_infos_add(&tis.infos, prev, sprev);
	task_infos_add(&tis.infos, next, snext);
	size_t tasks_sz = tis.infos.data_sz;

	emit_task_event_dyn(e, dptr, fix_sz, pmu_sz + tr_out_sz + py_sz + tasks_sz, EV_SWITCH, now_ts, prev) {
		e->swtch.prev_task_state = packed_state;
		e->swtch.last_next_task_state = snext->last_task_state;
		e->swtch.prev_prio = prev->prio;
		e->swtch.next_prio = next->prio;
		e->swtch.next_task_id = task_id(next->pid);

		e->swtch.next_task_scx_layer_id = scx_layer_id;
		e->swtch.next_task_scx_dsq_id = scx_dsq_id;

		e->flags = 0;
		if (pmu_vals) {
			emit_pmu_values(pmu_vals, dptr, fix_sz);
			e->flags |= EF_PMU_VALS;
		}
		if (tr_out) {
			emit_stack_trace(tr_out, dptr, fix_sz + pmu_sz);
			e->flags |= ST_OFFCPU;
		}
		if (pymsg) {
			emit_pystacks(pymsg, dptr, fix_sz + pmu_sz + tr_out_sz);
			e->flags |= EF_PYSTACK;
		}
		if (tasks_sz)
			e->flags |= task_infos_emit(&tis.infos, dptr, fix_sz + pmu_sz + tr_out_sz + py_sz);
	}

	put_pystack(pymsg);
	put_stack_trace(tr_out);
	put_perf_counters(pmu_vals);

	return 0;
}

extern bool CONFIG_PREEMPT_RT __kconfig __weak;

#if defined(__TARGET_ARCH_x86)
extern const int __preempt_count __ksym __weak;

/*
 * preempt_count moved out of struct pcpu_hot into its own per-CPU variable in
 * v6.14; kernels in [v6.1, v6.14) keep it here.
 */
struct pcpu_hot___local {
	int preempt_count;
} __attribute__((preserve_access_index));

extern struct pcpu_hot___local pcpu_hot __ksym __weak;
#endif

struct task_struct___preempt_rt {
	int softirq_disable_cnt;
} __attribute__((preserve_access_index));

/*
 * preempt_count layout, transcribed from include/linux/preempt.h (vmlinux.h
 * carries types, not macros):
 *
 *	PREEMPT_MASK:	0x000000ff
 *	SOFTIRQ_MASK:	0x0000ff00
 *	HARDIRQ_MASK:	0x000f0000
 *	    NMI_MASK:	0x00f00000
 */
#define PC_PREEMPT_BITS		8
#define PC_SOFTIRQ_BITS		8
#define PC_HARDIRQ_BITS		4
#define PC_NMI_BITS		4

#define PC_PREEMPT_SHIFT	0
#define PC_SOFTIRQ_SHIFT	(PC_PREEMPT_SHIFT + PC_PREEMPT_BITS)
#define PC_HARDIRQ_SHIFT	(PC_SOFTIRQ_SHIFT + PC_SOFTIRQ_BITS)
#define PC_NMI_SHIFT		(PC_HARDIRQ_SHIFT + PC_HARDIRQ_BITS)

#define PC_IRQ_MASK(x)		((1u << (x)) - 1)

#define PC_HARDIRQ_MASK		(PC_IRQ_MASK(PC_HARDIRQ_BITS) << PC_HARDIRQ_SHIFT)
#define PC_NMI_MASK		(PC_IRQ_MASK(PC_NMI_BITS) << PC_NMI_SHIFT)
#define PC_SOFTIRQ_OFFSET	(1u << PC_SOFTIRQ_SHIFT)

static __always_inline int get_preempt_count(void)
{
#if defined(__TARGET_ARCH_x86)
	if (bpf_ksym_exists(&__preempt_count))
		return *(int *)bpf_this_cpu_ptr(&__preempt_count);
	if (bpf_core_field_exists(pcpu_hot.preempt_count))
		return ((struct pcpu_hot___local *)bpf_this_cpu_ptr(&pcpu_hot))->preempt_count;
#elif defined(__TARGET_ARCH_arm64)
	return bpf_get_current_task_btf()->thread_info.preempt.count;
#elif defined(__TARGET_ARCH_powerpc)
	return bpf_get_current_task_btf()->thread_info.preempt_count;
#endif
	return 0;
}

/*
 * Which interrupt context the current CPU is in. The softirq bit tracks
 * in_serving_softirq(), so it tests SOFTIRQ_OFFSET rather than the whole
 * softirq field: a plain BH-disabled section is not softirq context.
 */
static __always_inline u8 cur_irqctx_flags(void)
{
	int pc = get_preempt_count();
	u8 flags = 0;

	if (pc & PC_NMI_MASK)
		flags |= WTF_NMI;
	if (pc & PC_HARDIRQ_MASK)
		flags |= WTF_HARDIRQ;

	if (!CONFIG_PREEMPT_RT) {
		if (pc & PC_SOFTIRQ_OFFSET)
			flags |= WTF_SOFTIRQ;
	} else {
		struct task_struct___preempt_rt *tsk = (void *)bpf_get_current_task_btf();

		if (tsk->softirq_disable_cnt & PC_SOFTIRQ_OFFSET)
			flags |= WTF_SOFTIRQ;
	}

	return flags;
}

static __always_inline int handle_waking(void *ctx, struct task_struct *p, enum event_kind kind)
{
	u64 now_ts = bpf_ktime_get_ns();
	struct task_state *s;
	struct task_struct *task;

	if (!should_trace_task(p, now_ts))
		return 0;

	s = task_state(p);
	if (!s)
		return 0;
	task = bpf_get_current_task_btf();

	struct wprof_event *e;
	struct bpf_dynptr *dptr;
	struct stack_trace *tr = NULL;
	size_t fix_sz = EV_SZ(waking);

	if (requested_stack_traces & ST_WAKER)
		tr = grab_stack_trace(ctx, NULL, ST_WAKER);
	size_t dyn_sz = scratch_sz(tr);

	DEF_TASK_INFOS(tis, 2);
	task_infos_init(&tis.infos);
	task_infos_add(&tis.infos, task, task_state(task));
	task_infos_add(&tis.infos, p, s);
	size_t tasks_sz = tis.infos.data_sz;

	emit_task_event_dyn(e, dptr, fix_sz, dyn_sz + tasks_sz, kind, now_ts, task) {
		e->waking.wakee_task_id = task_id(p->pid);
		e->waking.prio = p->prio;
		e->waking.target_cpu = wprof_task_cpu(p);
		e->waking.flags = cur_irqctx_flags();
		if (tr) {
			emit_stack_trace(tr, dptr, fix_sz);
			e->flags |= ST_WAKER;
		}
		if (tasks_sz)
			e->flags |= task_infos_emit(&tis.infos, dptr, fix_sz + dyn_sz);
	}

	put_stack_trace(tr);

	s->last_task_state = pack_task_state(p->__state, p, false);

	return 0;
}

SEC("?tp_btf/sched_waking")
int BPF_PROG(wprof_task_waking, struct task_struct *p)
{
	return handle_waking(ctx, p, EV_WAKING);
}

SEC("?tp_btf/sched_wakeup_new")
int BPF_PROG(wprof_task_wakeup_new, struct task_struct *p)
{
	return handle_waking(ctx, p, EV_WAKEUP_NEW);
}

/*
SEC("?tp_btf/sched_wakeup")
int BPF_PROG(wprof_task_wakeup, struct task_struct *p)
{
	struct wprof_event *e;
	u64 now_ts = bpf_ktime_get_ns();

	if (!should_trace_task(p, now_ts))
		return 0;

	emit_task_event(e, EV_SZ(task), 0, EV_WAKEUP, now_ts, p);

	return 0;
}
*/

SEC("?tp_btf/task_rename")
int BPF_PROG(wprof_task_rename, struct task_struct *task, const char *comm)
{
	u64 now_ts = bpf_ktime_get_ns();
	struct wprof_event *e;
	struct bpf_dynptr *dptr;
	size_t fix_sz = EV_SZ(rename);

	if (!should_trace_task(task, now_ts))
		return 0;

	if (task->flags & (PF_KTHREAD | PF_WQ_WORKER))
		return 0;

	struct task_state *s = task_state(task);
	if (!s)
		return 0;

	/*
	 * At the task_rename tracepoint task->comm still holds the OLD name, so
	 * emit the task's (old) identity with the event. This makes the rename
	 * self-identifying even when the task is first seen here (e.g. a process
	 * exec'd from a parent forked before the session) rather than resolving to
	 * the null/idle task. task_infos_add is a no-op if the old identity was
	 * already emitted.
	 */
	DEF_TASK_INFOS(tis, 1);
	task_infos_init(&tis.infos);
	task_infos_add(&tis.infos, task, s);
	size_t tasks_sz = tis.infos.data_sz;

	emit_task_event_dyn(e, dptr, fix_sz, tasks_sz, EV_TASK_RENAME, now_ts, task) {
		bpf_probe_read_kernel_str(e->rename.new_comm, sizeof(e->rename.new_comm), comm);
		if (tasks_sz)
			e->flags |= task_infos_emit(&tis.infos, dptr, fix_sz);
	}

	/* identity changed; force re-emit of task info (new name) on the next event */
	__sync_fetch_and_and(&s->flags, ~WTASK_F_INFO_EMITTED);

	return 0;
}


SEC("?tp_btf/sched_process_fork")
int BPF_PROG(wprof_task_fork, struct task_struct *parent, struct task_struct *child)
{
	u64 now_ts = bpf_ktime_get_ns();
	struct wprof_event *e;
	struct bpf_dynptr *dptr;

	if (!should_trace_task(parent, now_ts) && !should_trace_task(child, now_ts))
		return 0;

	size_t fix_sz = EV_SZ(fork);

	DEF_TASK_INFOS(tis, 2);
	task_infos_init(&tis.infos);
	task_infos_add(&tis.infos, parent, task_state(parent));
	task_infos_add(&tis.infos, child, task_state(child));
	size_t tasks_sz = tis.infos.data_sz;

	emit_task_event_dyn(e, dptr, fix_sz, tasks_sz, EV_FORK, now_ts, parent) {
		e->fork.child_task_id = task_id(child->pid);
		if (tasks_sz)
			e->flags |= task_infos_emit(&tis.infos, dptr, fix_sz);
	}

	return 0;
}

SEC("?tp_btf/sched_process_exec")
int BPF_PROG(wprof_task_exec, struct task_struct *p, int old_pid, struct linux_binprm *bprm)
{
	u64 now_ts = bpf_ktime_get_ns();
	struct wprof_event *e;
	struct bpf_dynptr *dptr;
	size_t fix_sz = EV_SZ(exec);

	if (!should_trace_task(p, now_ts))
		return 0;

	struct task_state *s = task_state(p);
	if (!s)
		return 0;

	/*
	 * p->comm is already the new (post-exec) name here, so force-emit the task's
	 * new identity inline: self-identifying (even on first sight) and the current
	 * identity going forward, without racily clearing the emitted flag first.
	 */
	DEF_TASK_INFOS(tis, 1);
	task_infos_init(&tis.infos);
	task_infos_force_add(&tis.infos, p, s);
	size_t tasks_sz = tis.infos.data_sz;

	emit_task_event_dyn(e, dptr, fix_sz, tasks_sz, EV_EXEC, now_ts, p) {
		e->exec.old_tid = old_pid;
		bpf_probe_read_kernel_str(e->exec.filename, sizeof(e->exec.filename), bprm->filename);
		if (tasks_sz)
			e->flags |= task_infos_emit(&tis.infos, dptr, fix_sz);
	}

	return 0;
}

SEC("?tp_btf/sched_process_exit")
int BPF_PROG(wprof_task_exit, struct task_struct *p)
{
	u64 now_ts = bpf_ktime_get_ns();
	struct wprof_event *e;
	struct bpf_dynptr *dptr;

	if (!should_trace_task(p, now_ts))
		return 0;

	size_t fix_sz = EV_SZ(task_exit);

	DEF_TASK_INFOS(tis, 1);
	task_infos_init(&tis.infos);
	task_infos_add(&tis.infos, p, task_state(p));
	size_t tasks_sz = tis.infos.data_sz;

	emit_task_event_dyn(e, dptr, fix_sz, tasks_sz, EV_TASK_EXIT, now_ts, p) {
		if (tasks_sz)
			e->flags |= task_infos_emit(&tis.infos, dptr, fix_sz);
	}

	return 0;
}

SEC("tp_btf/sched_process_free")
int BPF_PROG(wprof_task_free, struct task_struct *p)
{
	u64 now_ts = bpf_ktime_get_ns();
	struct task_state *s;

	if (!should_trace_task(p, now_ts))
		goto cleanup;

	s = task_state_peek(p);
	if (!s)
		return 0;

	/* always free the task_state entry; only emit the event when enabled */
	if (capture_task_life) {
		struct wprof_event *e;
		struct bpf_dynptr *dptr;
		size_t fix_sz = EV_SZ(task_free);

		/*
		 * Carry the task's identity so the free event is self-identifying even
		 * for a task first seen here (e.g. pre-existing and never scheduled
		 * in-window) rather than resolving to the null/idle task. No-op if the
		 * identity was already emitted.
		 */
		DEF_TASK_INFOS(tis, 1);
		task_infos_init(&tis.infos);
		task_infos_add(&tis.infos, p, s);
		size_t tasks_sz = tis.infos.data_sz;

		emit_task_event_dyn(e, dptr, fix_sz, tasks_sz, EV_TASK_FREE, now_ts, p) {
			if (tasks_sz)
				e->flags |= task_infos_emit(&tis.infos, dptr, fix_sz);
		}
	}

cleanup:
	task_state_delete(p);

	return 0;
}

static int handle_hardirq(u64 now_ts, struct task_struct *task,
			  struct irqaction *action, int irq, bool start)
{
	struct task_state *s;
	struct wprof_event *e;
	int cpu;

	s = task_state(task);
	if (!s)
		return 0;

	cpu = bpf_get_smp_processor_id();
	if (start) {
		s->hardirq_ts = now_ts;
		if (perf_ctr_cnt)
			__capture_perf_counters(&s->ctrs, NULL, cpu);
		return 0;
	}

	if (s->hardirq_ts == 0) /* we never recorded matching start, ignore */
		return 0;

	struct perf_counters *pmu_delta = capture_perf_counters(&s->ctrs, cpu);
	size_t pmu_sz = scratch_sz(pmu_delta);

	struct bpf_dynptr *dptr;
	size_t fix_sz = EV_SZ(hardirq);

	DEF_TASK_INFOS(tis, 1);
	task_infos_init(&tis.infos);
	task_infos_add(&tis.infos, task, s);
	size_t tasks_sz = tis.infos.data_sz;

	emit_task_event_dyn(e, dptr, fix_sz, pmu_sz + tasks_sz, EV_HARDIRQ_EXIT, now_ts, task) {
		e->hardirq.hardirq_ts = s->hardirq_ts;
		e->hardirq.irq = irq;
		bpf_probe_read_kernel_str(&e->hardirq.name, sizeof(e->hardirq.name), action->name);

		if (pmu_delta) {
			emit_pmu_values(pmu_delta, dptr, fix_sz);
			e->flags |= EF_PMU_VALS;
		}
		if (tasks_sz)
			e->flags |= task_infos_emit(&tis.infos, dptr, fix_sz + pmu_sz);
	}

	put_perf_counters(pmu_delta);

	s->hardirq_ts = 0;

	return 0;
}

SEC("?tp_btf/irq_handler_entry")
int BPF_PROG(wprof_hardirq_entry, int irq, struct irqaction *action)
{
	u64 now_ts = bpf_ktime_get_ns();
	struct task_struct *task = bpf_get_current_task_btf();

	if (!should_trace_task(task, now_ts))
		return 0;

	return handle_hardirq(now_ts, task, action, irq, true /*start*/);
}

SEC("?tp_btf/irq_handler_exit")
int BPF_PROG(wprof_hardirq_exit, int irq, struct irqaction *action, int ret)
{
	u64 now_ts = bpf_ktime_get_ns();
	struct task_struct *task = bpf_get_current_task_btf();

	if (!should_trace_task(task, now_ts))
		return 0;

	return handle_hardirq(now_ts, task, action, irq, false /*!start*/);
}

static int handle_softirq(u64 now_ts, struct task_struct *task, int vec_nr, bool start)
{
	struct task_state *s;
	struct wprof_event *e;
	int cpu;

	s = task_state(task);
	if (!s)
		return 0;

	cpu = bpf_get_smp_processor_id();
	if (start) {
		s->softirq_ts = now_ts;
		__capture_perf_counters(&s->ctrs, NULL, cpu);
		return 0;
	}

	if (s->softirq_ts == 0) /* we never recorded matching start, ignore */
		return 0;

	struct perf_counters *pmu_delta = capture_perf_counters(&s->ctrs, cpu);
	size_t pmu_sz = scratch_sz(pmu_delta);

	struct bpf_dynptr *dptr;
	size_t fix_sz = EV_SZ(softirq);

	DEF_TASK_INFOS(tis, 1);
	task_infos_init(&tis.infos);
	task_infos_add(&tis.infos, task, s);
	size_t tasks_sz = tis.infos.data_sz;

	emit_task_event_dyn(e, dptr, fix_sz, pmu_sz + tasks_sz, EV_SOFTIRQ_EXIT, now_ts, task) {
		e->softirq.softirq_ts = s->softirq_ts;
		e->softirq.vec_nr = vec_nr;

		if (pmu_delta) {
			emit_pmu_values(pmu_delta, dptr, fix_sz);
			e->flags |= EF_PMU_VALS;
		}
		if (tasks_sz)
			e->flags |= task_infos_emit(&tis.infos, dptr, fix_sz + pmu_sz);
	}

	put_perf_counters(pmu_delta);

	s->softirq_ts = 0;

	return 0;
}

SEC("?tp_btf/softirq_entry")
int BPF_PROG(wprof_softirq_entry, int vec_nr)
{
	u64 now_ts = bpf_ktime_get_ns();
	struct task_struct *task = bpf_get_current_task_btf();

	if (!should_trace_task(task, now_ts))
		return 0;

	return handle_softirq(now_ts, task, vec_nr, true /*start*/);
}

SEC("?tp_btf/softirq_exit")
int BPF_PROG(wprof_softirq_exit, int vec_nr)
{
	u64 now_ts = bpf_ktime_get_ns();
	struct task_struct *task = bpf_get_current_task_btf();

	if (!should_trace_task(task, now_ts))
		return 0;

	return handle_softirq(now_ts, task, vec_nr, false /*!start*/);
}

static __always_inline bool is_valid_wq_char(char c)
{
	switch (c) {
	case '_': case '-': case '[': case ']': case '\\': case '/': case '=':
	case '.': case ',': case ';': case ':':
	case '0' ... '9':
	case 'a' ... 'z':
	case 'A' ... 'Z':
		return true;
	default:
		return false;
	}
}

static int handle_workqueue(u64 now_ts, struct task_struct *task, struct work_struct *work, bool start)
{
	struct task_state *s;
	struct wprof_event *e;
	int cpu, err;

	s = task_state(task);
	if (!s)
		return 0;

	cpu = bpf_get_smp_processor_id();
	if (start) {
		struct kthread *k = bpf_core_cast(task->worker_private, struct kthread);
		struct worker *worker = bpf_core_cast(k->data, struct worker);

		s->wq_ts = now_ts;

		err = bpf_probe_read_kernel_str(s->wq_name, sizeof(s->wq_name), worker->desc);
		if (err < 0 || !is_valid_wq_char(s->wq_name[0])) {
			s->wq_name[0] = '?';
			s->wq_name[1] = '?';
			s->wq_name[2] = '?';
			s->wq_name[3] = '\0';
		}

		__capture_perf_counters(&s->ctrs, NULL, cpu);
		return 0;
	}

	if (s->wq_ts == 0) /* we never recorded matching start, ignore */
		return 0;

	struct perf_counters *pmu_delta = capture_perf_counters(&s->ctrs, cpu);
	size_t pmu_sz = scratch_sz(pmu_delta);

	struct bpf_dynptr *dptr;
	size_t fix_sz = EV_SZ(wq);

	DEF_TASK_INFOS(tis, 1);
	task_infos_init(&tis.infos);
	task_infos_add(&tis.infos, task, s);
	size_t tasks_sz = tis.infos.data_sz;

	emit_task_event_dyn(e, dptr, fix_sz, pmu_sz + tasks_sz, EV_WQ_END, now_ts, task) {
		e->wq.wq_ts = s->wq_ts;
		__builtin_memcpy(e->wq.desc, s->wq_name, sizeof(e->wq.desc));

		if (pmu_delta) {
			emit_pmu_values(pmu_delta, dptr, fix_sz);
			e->flags |= EF_PMU_VALS;
		}
		if (tasks_sz)
			e->flags |= task_infos_emit(&tis.infos, dptr, fix_sz + pmu_sz);
	}

	put_perf_counters(pmu_delta);

	s->wq_ts = 0;

	return 0;
}

SEC("?tp_btf/workqueue_execute_start")
int BPF_PROG(wprof_wq_exec_start, struct work_struct *work)
{
	u64 now_ts = bpf_ktime_get_ns();
	struct task_struct *task = bpf_get_current_task_btf();

	if (!should_trace_task(task, now_ts))
		return 0;

	return handle_workqueue(now_ts, task, work, true /*start*/);
}

SEC("?tp_btf/workqueue_execute_end")
int BPF_PROG(wprof_wq_exec_end, struct work_struct *work /* , work_func_t function */)
{
	u64 now_ts = bpf_ktime_get_ns();
	struct task_struct *task = bpf_get_current_task_btf();

	if (!should_trace_task(task, now_ts))
		return 0;

	return handle_workqueue(now_ts, task, work, false /*!start*/);
}

static struct cpu_state all_cpus_state;

static int handle_ipi_send(u64 now_ts, struct task_struct *task,
			   enum wprof_ipi_kind ipi_kind, int target_cpu)
{
	struct cpu_state *s;
	struct wprof_event *e;
	struct bpf_dynptr *dptr;
	int cpu;

	if (target_cpu >= 0) {
		s = bpf_map_lookup_percpu_elem(&cpu_states, &zero, target_cpu);
		if (!s) /* shouldn't happen */
			return 0;
	} else {
		s = &all_cpus_state;
	}

	cpu = bpf_get_smp_processor_id();

	s->ipi_send_ts = now_ts;
	s->ipi_send_cpu = cpu;
	s->ipi_counter += 1;

	size_t fix_sz = EV_SZ(ipi_send);

	DEF_TASK_INFOS(tis, 1);
	task_infos_init(&tis.infos);
	task_infos_add(&tis.infos, task, task_state(task));
	size_t tasks_sz = tis.infos.data_sz;

	emit_task_event_dyn(e, dptr, fix_sz, tasks_sz, EV_IPI_SEND, now_ts, task) {
		e->ipi_send.kind = ipi_kind;
		e->ipi_send.target_cpu = target_cpu;
		e->ipi_send.ipi_id = s->ipi_counter | ((u64)target_cpu << 48);
		if (tasks_sz)
			e->flags |= task_infos_emit(&tis.infos, dptr, fix_sz);
	}

	return 0;
}

SEC("?tp_btf/ipi_send_cpu")
int BPF_PROG(wprof_ipi_send_cpu, int cpu)
{
	u64 now_ts = bpf_ktime_get_ns();
	struct task_struct *task = bpf_get_current_task_btf();

	if (!should_trace_task(task, now_ts))
		return 0;

	return handle_ipi_send(now_ts, task, IPI_SINGLE, cpu);
}

SEC("?tp_btf/ipi_send_cpumask")
int BPF_PROG(wprof_ipi_send_mask, struct cpumask *mask)
{
	u64 now_ts = bpf_ktime_get_ns();
	struct task_struct *task = bpf_get_current_task_btf();

	if (!should_trace_task(task, now_ts))
		return 0;

	return handle_ipi_send(now_ts, task, IPI_MULTI, -1);
}

__attribute__((unused))
static int handle_ipi(u64 now_ts, struct task_struct *task, enum wprof_ipi_kind ipi_kind, bool start)
{
	struct cpu_state *s;
	struct wprof_event *e;
	int cpu;

	s = bpf_map_lookup_elem(&cpu_states, &zero);
	if (!s) /* can't happen */
		return 0;

	cpu = bpf_get_smp_processor_id();
	if (start) {
		s->ipi_ts = now_ts;
		__capture_perf_counters(&s->ctrs, NULL, cpu);
		return 0;
	}

	if (s->ipi_ts == 0) /* we never recorded matching start, ignore */
		return 0;

	struct perf_counters *pmu_delta = capture_perf_counters(&s->ctrs, cpu);
	size_t pmu_sz = scratch_sz(pmu_delta);

	struct bpf_dynptr *dptr;
	size_t fix_sz = EV_SZ(ipi);

	DEF_TASK_INFOS(tis, 1);
	task_infos_init(&tis.infos);
	task_infos_add(&tis.infos, task, task_state(task));
	size_t tasks_sz = tis.infos.data_sz;

	emit_task_event_dyn(e, dptr, fix_sz, pmu_sz + tasks_sz, EV_IPI_EXIT, now_ts, task) {
		e->ipi.kind = ipi_kind;
		e->ipi.ipi_ts = s->ipi_ts;

		if (ipi_kind == IPI_SINGLE && s->ipi_send_ts > 0) {
			e->ipi.send_ts = s->ipi_send_ts;
			e->ipi.send_cpu = s->ipi_send_cpu;
			e->ipi.ipi_id = s->ipi_counter | ((u64)cpu << 48);
		} else if (ipi_kind == IPI_MULTI && all_cpus_state.ipi_send_ts > 0) {
			e->ipi.send_ts = all_cpus_state.ipi_send_ts;
			e->ipi.send_cpu = all_cpus_state.ipi_send_cpu;
			e->ipi.ipi_id = 0;
		} else {
			e->ipi.send_ts = 0;
			e->ipi.send_cpu = -1;
			e->ipi.ipi_id = 0;
		}

		if (pmu_delta) {
			emit_pmu_values(pmu_delta, dptr, fix_sz);
			e->flags |= EF_PMU_VALS;
		}
		if (tasks_sz)
			e->flags |= task_infos_emit(&tis.infos, dptr, fix_sz + pmu_sz);
	}

	put_perf_counters(pmu_delta);

	s->ipi_ts = 0;

	return 0;
}

#if defined(__TARGET_ARCH_x86)

#define RESCHEDULE_VECTOR		0xfd
#define CALL_FUNCTION_VECTOR		0xfc
#define CALL_FUNCTION_SINGLE_VECTOR	0xfb

SEC("?tp_btf/call_function_entry")
int BPF_PROG(wprof_ipi_multi_entry, int vector)
{
	u64 now_ts;
	struct task_struct *task;

	if (vector != CALL_FUNCTION_VECTOR)
		return 0;

	now_ts = bpf_ktime_get_ns();
	task = bpf_get_current_task_btf();
	if (!should_trace_task(task, now_ts))
		return 0;

	return handle_ipi(now_ts, task, IPI_MULTI, true /*start*/);
}

SEC("?tp_btf/call_function_exit")
int BPF_PROG(wprof_ipi_multi_exit, int vector)
{
	u64 now_ts;
	struct task_struct *task;

	if (vector != CALL_FUNCTION_VECTOR)
		return 0;

	now_ts = bpf_ktime_get_ns();
	task = bpf_get_current_task_btf();
	if (!should_trace_task(task, now_ts))
		return 0;

	return handle_ipi(now_ts, task, IPI_MULTI, false /*!start*/);
}

SEC("?tp_btf/call_function_single_entry")
int BPF_PROG(wprof_ipi_single_entry, int vector)
{
	u64 now_ts;
	struct task_struct *task;

	if (vector != CALL_FUNCTION_SINGLE_VECTOR)
		return 0;

	now_ts = bpf_ktime_get_ns();
	task = bpf_get_current_task_btf();
	if (!should_trace_task(task, now_ts))
		return 0;

	return handle_ipi(now_ts, task, IPI_SINGLE, true /*start*/);
}

SEC("?tp_btf/call_function_single_exit")
int BPF_PROG(wprof_ipi_single_exit, int vector)
{
	u64 now_ts;
	struct task_struct *task;

	if (vector != CALL_FUNCTION_SINGLE_VECTOR)
		return 0;

	now_ts = bpf_ktime_get_ns();
	task = bpf_get_current_task_btf();
	if (!should_trace_task(task, now_ts))
		return 0;

	return handle_ipi(now_ts, task, IPI_SINGLE, false /*!start*/);
}

SEC("?tp_btf/reschedule_entry")
int BPF_PROG(wprof_ipi_resched_entry, int vector)
{
	u64 now_ts;
	struct task_struct *task;

	if (vector != RESCHEDULE_VECTOR)
		return 0;

	now_ts = bpf_ktime_get_ns();
	task = bpf_get_current_task_btf();
	if (!should_trace_task(task, now_ts))
		return 0;

	return handle_ipi(now_ts, task, IPI_RESCHED, true /*start*/);
}

SEC("?tp_btf/reschedule_exit")
int BPF_PROG(wprof_ipi_resched_exit, int vector)
{
	u64 now_ts;
	struct task_struct *task;

	if (vector != RESCHEDULE_VECTOR)
		return 0;

	now_ts = bpf_ktime_get_ns();
	task = bpf_get_current_task_btf();
	if (!should_trace_task(task, now_ts))
		return 0;

	return handle_ipi(now_ts, task, IPI_RESCHED, false /*!start*/);
}

#elif defined(__TARGET_ARCH_arm64)

/*
 * arm64 ipi_entry/ipi_exit tracepoints pass a reason string from
 * ipi_types[] array. We only need the first character to distinguish:
 *   'R' -> "Rescheduling interrupts"  -> IPI_RESCHED
 *   'F' -> "Function call interrupts" -> IPI_SINGLE (no single vs multi distinction on arm64)
 */
static __always_inline enum wprof_ipi_kind ipi_reason_to_kind(const char *reason)
{
	char c = 0;
	bpf_probe_read_kernel(&c, 1, reason);
	switch (c) {
	case 'R': return IPI_RESCHED;
	case 'F': return IPI_SINGLE;
	default: return IPI_INVALID;
	}
}

SEC("?tp_btf/ipi_entry")
int BPF_PROG(wprof_ipi_entry, const char *reason)
{
	u64 now_ts;
	struct task_struct *task;
	enum wprof_ipi_kind kind;

	kind = ipi_reason_to_kind(reason);
	if (kind == IPI_INVALID)
		return 0;

	now_ts = bpf_ktime_get_ns();
	task = bpf_get_current_task_btf();
	if (!should_trace_task(task, now_ts))
		return 0;

	return handle_ipi(now_ts, task, kind, true /*start*/);
}

SEC("?tp_btf/ipi_exit")
int BPF_PROG(wprof_ipi_exit, const char *reason)
{
	u64 now_ts;
	struct task_struct *task;
	enum wprof_ipi_kind kind;

	kind = ipi_reason_to_kind(reason);
	if (kind == IPI_INVALID)
		return 0;

	now_ts = bpf_ktime_get_ns();
	task = bpf_get_current_task_btf();
	if (!should_trace_task(task, now_ts))
		return 0;

	return handle_ipi(now_ts, task, kind, false /*!start*/);
}

#endif

struct req_state {
	u64 start_ts;
};

struct req_key {
	u64 req_id;
	u64 tgid;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, struct req_key);
	__type(value, struct req_state);
} req_states SEC(".maps");

static struct req_state empty_req_state;

/* attached to thrift:crochet_request_data_context USDT */
SEC("?usdt")
int BPF_USDT(wprof_req_ctx, u64 req_id, const char *endpoint, enum wprof_req_event_kind event_kind)
{
	u64 now_ts = bpf_ktime_get_ns();
	struct task_struct *task = bpf_get_current_task_btf();
	struct req_state *s;

	if (!should_trace_task(task, now_ts))
		return 0;

	struct req_key key = { .req_id = req_id, .tgid = task->tgid };

	if (!capture_req_ctxs && (event_kind == REQ_SET || event_kind == REQ_UNSET))
		return 0;

	/* TODO: drop this remap once the minor version bump frees 15 up (see data.h) */
	if (event_kind == CROCHET_USDT_REPLY)
		event_kind = REQ_REPLY;

	switch (event_kind) {
	case REQ_BEGIN:
		s = bpf_map_lookup_elem(&req_states, &key);
		if (!s) {
			bpf_map_update_elem(&req_states, &key, &empty_req_state, BPF_NOEXIST);
			s = bpf_map_lookup_elem(&req_states, &key);
		}
		if (!s) {
			(void)inc_stat(req_state_drops);
			return 0;
		}
		s->start_ts = now_ts;
		break;
	case REQ_SET:
	case REQ_UNSET:
	case REQ_REPLY:
	case REQ_END:
	case REQ_CLEAR:
		/*
		 * No state means the request began before the session started (or we
		 * ran out of req_states space). Still report the event, just with an
		 * unknown start; the endpoint name comes with every event, so only the
		 * request's start timestamp is actually lost.
		 */
		s = bpf_map_lookup_elem(&req_states, &key);
		break;
	default:
		return 0;
	}

	struct wprof_event *e;
	struct bpf_dynptr *dptr;
	struct stack_trace *tr = NULL;
	size_t fix_sz = EV_SZ(req);

	struct perf_counters *pmu_vals = NULL;
	if (capture_req_ctxs_pmu)
		pmu_vals = capture_perf_counters(NULL, bpf_get_smp_processor_id());
	size_t pmu_sz = scratch_sz(pmu_vals);

	if (requested_stack_traces & ST_REQ)
		tr = grab_stack_trace_user(ctx, NULL, ST_REQ);
	size_t tr_sz = scratch_sz(tr);

	DEF_TASK_INFOS(tis, 1);
	task_infos_init(&tis.infos);
	task_infos_add(&tis.infos, task, task_state(task));
	size_t tasks_sz = tis.infos.data_sz;

	emit_task_event_dyn(e, dptr, fix_sz, pmu_sz + tr_sz + tasks_sz, EV_REQ_EVENT, now_ts, task) {
		e->req.req_id = req_id;
		e->req.req_ts = s ? s->start_ts : 0;
		e->req.req_event = event_kind;
		if (bpf_probe_read_user_str(e->req.req_name, sizeof(e->req.req_name), endpoint) < 0)
			e->req.req_name[0] = '\0';
		if (pmu_vals) {
			emit_pmu_values(pmu_vals, dptr, fix_sz);
			e->flags |= EF_PMU_VALS;
		}
		if (tr) {
			emit_stack_trace(tr, dptr, fix_sz + pmu_sz);
			e->flags |= ST_REQ;
		}
		if (tasks_sz)
			e->flags |= task_infos_emit(&tis.infos, dptr, fix_sz + pmu_sz + tr_sz);
	}

	if (event_kind == REQ_CLEAR)
		bpf_map_delete_elem(&req_states, &key);

	put_stack_trace(tr);
	put_perf_counters(pmu_vals);

	return 0;
}

/* thrift:client_rpc_request_v1 USDT handler */
SEC("?usdt")
int BPF_USDT(wprof_req_rpc_request,
	     u64 req_id, u64 rpc_id, const char *service, const char *method)
{
	u64 now_ts = bpf_ktime_get_ns();
	struct task_struct *task = bpf_get_current_task_btf();

	if (!should_trace_task(task, now_ts))
		return 0;

	struct wprof_event *e;
	struct bpf_dynptr *dptr;
	size_t fix_sz = EV_SZ(req_rpc);

	DEF_TASK_INFOS(tis, 1);
	task_infos_init(&tis.infos);
	task_infos_add(&tis.infos, task, task_state(task));
	size_t tasks_sz = tis.infos.data_sz;

	emit_task_event_dyn(e, dptr, fix_sz, tasks_sz, EV_REQ_RPC_EVENT, now_ts, task) {
		e->req_rpc.rpc_event = REQ_RPC_REQUEST;
		e->req_rpc.req_id = req_id;
		e->req_rpc.rpc_id = rpc_id;
		e->req_rpc.success = 0;
		if (bpf_probe_read_user_str(e->req_rpc.service, sizeof(e->req_rpc.service), service) < 0)
			e->req_rpc.service[0] = '\0';
		if (bpf_probe_read_user_str(e->req_rpc.method, sizeof(e->req_rpc.method), method) < 0)
			e->req_rpc.method[0] = '\0';
		if (tasks_sz)
			e->flags |= task_infos_emit(&tis.infos, dptr, fix_sz);
	}

	return 0;
}

/* thrift:client_rpc_response_v1 USDT handler */
SEC("?usdt")
int BPF_USDT(wprof_req_rpc_response, u64 req_id, u64 rpc_id, u64 success)
{
	u64 now_ts = bpf_ktime_get_ns();
	struct task_struct *task = bpf_get_current_task_btf();

	if (!should_trace_task(task, now_ts))
		return 0;

	struct wprof_event *e;
	struct bpf_dynptr *dptr;
	size_t fix_sz = EV_SZ(req_rpc);

	DEF_TASK_INFOS(tis, 1);
	task_infos_init(&tis.infos);
	task_infos_add(&tis.infos, task, task_state(task));
	size_t tasks_sz = tis.infos.data_sz;

	emit_task_event_dyn(e, dptr, fix_sz, tasks_sz, EV_REQ_RPC_EVENT, now_ts, task) {
		e->req_rpc.rpc_event = REQ_RPC_RESPONSE;
		e->req_rpc.req_id = req_id;
		e->req_rpc.rpc_id = rpc_id;
		e->req_rpc.success = success != 0;
		e->req_rpc.service[0] = '\0';
		e->req_rpc.method[0] = '\0';
		if (tasks_sz)
			e->flags |= task_infos_emit(&tis.infos, dptr, fix_sz);
	}

	return 0;
}

/* folly:thread_pool_executor_task_enqueued USDT handler */
SEC("?usdt")
int BPF_USDT(wprof_req_task_enqueue,
	     const char *thread_factory_pfx, u64 req_id, u64 enqueue_ts,
	     u64 task_id)
{
	u64 now_ts = bpf_ktime_get_ns();
	struct task_struct *task = bpf_get_current_task_btf();

	if (!should_trace_task(task, now_ts))
		return 0;

	struct wprof_event *e;
	struct bpf_dynptr *dptr;
	size_t fix_sz = EV_SZ(req_task);

	DEF_TASK_INFOS(tis, 1);
	task_infos_init(&tis.infos);
	task_infos_add(&tis.infos, task, task_state(task));
	size_t tasks_sz = tis.infos.data_sz;

	emit_task_event_dyn(e, dptr, fix_sz, tasks_sz, EV_REQ_TASK_EVENT, now_ts, task) {
		e->req_task.req_task_event = REQ_TASK_ENQUEUE;
		e->req_task.req_id = req_id;
		e->req_task.task_id = task_id;
		e->req_task.enqueue_ts = enqueue_ts;
		e->req_task.wait_time_ns = 0;
		e->req_task.run_time_ns = 0;
		if (tasks_sz)
			e->flags |= task_infos_emit(&tis.infos, dptr, fix_sz);
	}

	return 0;
}

/* folly:thread_pool_executor_task_dequeued USDT handler */
SEC("?usdt")
int BPF_USDT(wprof_req_task_dequeue,
	     const char *thread_factory_pfx, u64 req_id, u64 enqueue_ts,
	     u64 wait_time_ns, u64 task_id)
{
	u64 now_ts = bpf_ktime_get_ns();
	struct task_struct *task = bpf_get_current_task_btf();

	if (!should_trace_task(task, now_ts))
		return 0;

	struct wprof_event *e;
	struct bpf_dynptr *dptr;
	size_t fix_sz = EV_SZ(req_task);

	struct perf_counters *pmu_vals = NULL;
	if (capture_req_tasks_pmu)
		pmu_vals = capture_perf_counters(NULL, bpf_get_smp_processor_id());
	size_t pmu_sz = scratch_sz(pmu_vals);

	DEF_TASK_INFOS(tis, 1);
	task_infos_init(&tis.infos);
	task_infos_add(&tis.infos, task, task_state(task));
	size_t tasks_sz = tis.infos.data_sz;

	emit_task_event_dyn(e, dptr, fix_sz, pmu_sz + tasks_sz, EV_REQ_TASK_EVENT, now_ts, task) {
		e->req_task.req_task_event = REQ_TASK_DEQUEUE;
		e->req_task.req_id = req_id;
		e->req_task.task_id = task_id;
		e->req_task.enqueue_ts = enqueue_ts;
		e->req_task.wait_time_ns = wait_time_ns;
		e->req_task.run_time_ns = 0;
		if (pmu_vals) {
			emit_pmu_values(pmu_vals, dptr, fix_sz);
			e->flags |= EF_PMU_VALS;
		}
		if (tasks_sz)
			e->flags |= task_infos_emit(&tis.infos, dptr, fix_sz + pmu_sz);
	}

	put_perf_counters(pmu_vals);

	return 0;
}

/* folly:thread_pool_executor_task_stats USDT handler */
SEC("?usdt")
int BPF_USDT(wprof_req_task_stats,
	     const char *thread_factory_pfx, u64 req_id, u64 enqueue_ts,
	     u64 wait_time_ns, u64 run_time_ns, u64 task_id)
{
	u64 now_ts = bpf_ktime_get_ns();
	struct task_struct *task = bpf_get_current_task_btf();

	if (!should_trace_task(task, now_ts))
		return 0;

	struct wprof_event *e;
	struct bpf_dynptr *dptr;
	size_t fix_sz = EV_SZ(req_task);

	struct perf_counters *pmu_vals = NULL;
	if (capture_req_tasks_pmu)
		pmu_vals = capture_perf_counters(NULL, bpf_get_smp_processor_id());
	size_t pmu_sz = scratch_sz(pmu_vals);

	DEF_TASK_INFOS(tis, 1);
	task_infos_init(&tis.infos);
	task_infos_add(&tis.infos, task, task_state(task));
	size_t tasks_sz = tis.infos.data_sz;

	emit_task_event_dyn(e, dptr, fix_sz, pmu_sz + tasks_sz, EV_REQ_TASK_EVENT, now_ts, task) {
		e->req_task.req_task_event = REQ_TASK_STATS;
		e->req_task.req_id = req_id;
		e->req_task.task_id = task_id;
		e->req_task.enqueue_ts = enqueue_ts;
		e->req_task.wait_time_ns = wait_time_ns;
		e->req_task.run_time_ns = run_time_ns;
		if (pmu_vals) {
			emit_pmu_values(pmu_vals, dptr, fix_sz);
			e->flags |= EF_PMU_VALS;
		}
		if (tasks_sz)
			e->flags |= task_infos_emit(&tis.infos, dptr, fix_sz + pmu_sz);
	}

	put_perf_counters(pmu_vals);

	return 0;
}

SEC("?usdt")
int BPF_USDT(wprof_cuda_call, int domain, int cbid, __u32 corr_id)
{
	u64 now_ts = bpf_ktime_get_ns();
	struct task_struct *task = bpf_get_current_task_btf();

	if (!should_trace_task(task, now_ts))
		return 0;

	struct wprof_event *e;
	struct bpf_dynptr *dptr;
	struct stack_trace *tr = NULL;
	size_t fix_sz = EV_SZ(cuda_call);

	if (requested_stack_traces & ST_CUDA)
		tr = grab_stack_trace_user(ctx, NULL, ST_CUDA);
	size_t dyn_sz = scratch_sz(tr);

	DEF_TASK_INFOS(tis, 1);
	task_infos_init(&tis.infos);
	task_infos_add(&tis.infos, task, task_state(task));
	size_t tasks_sz = tis.infos.data_sz;

	emit_task_event_dyn(e, dptr, fix_sz, dyn_sz + tasks_sz, EV_CUDA_CALL, now_ts, task) {
		e->cuda_call.domain = domain;
		e->cuda_call.cbid = cbid;
		e->cuda_call.corr_id = corr_id;
		if (tr) {
			emit_stack_trace(tr, dptr, fix_sz);
			e->flags |= ST_CUDA;
		}
		if (tasks_sz)
			e->flags |= task_infos_emit(&tis.infos, dptr, fix_sz + dyn_sz);
	}

	put_stack_trace(tr);

	return 0;
}

SEC("?uprobe.multi")
int wprof_cuda_bpf_entry(struct pt_regs *ctx)
{
	u64 now_ts = bpf_ktime_get_ns();
	struct task_struct *task = bpf_get_current_task_btf();

	if (!should_trace_task(task, now_ts))
		return 0;

	struct task_state *s = task_state(task);
	if (!s)
		return 0;

	/* Track runtime and driver nesting so only outermost calls are emitted. */
	if (s->cuda_bpf_depth == 0) {
		u64 cookie = bpf_get_attach_cookie(ctx);
		s->cuda_bpf_ts = now_ts;
		s->cuda_bpf_kind = cookie >> 32;
		s->cuda_bpf_cbid = cookie;
	}
	s->cuda_bpf_depth++;

	return 0;
}

SEC("?uretprobe.multi")
int wprof_cuda_bpf_exit(struct pt_regs *ctx)
{
	u64 now_ts = bpf_ktime_get_ns();
	struct task_struct *task = bpf_get_current_task_btf();
	if (!should_trace_task(task, now_ts))
		return 0;

	struct task_state *s = task_state_peek(task);
	/* A return can belong to a call that entered before the session started. */
	if (!s || s->cuda_bpf_depth == 0)
		return 0;

	s->cuda_bpf_depth--;
	if (s->cuda_bpf_depth != 0)
		return 0;

	struct wprof_event *e;
	struct bpf_dynptr *dptr;
	struct stack_trace *tr = NULL;
	size_t fix_sz = EV_SZ(cuda_api);

	if (requested_stack_traces & ST_CUDA)
		tr = grab_stack_trace_user(ctx, NULL, ST_CUDA);
	size_t tr_sz = scratch_sz(tr);

	DEF_TASK_INFOS(tis, 1);
	task_infos_init(&tis.infos);
	task_infos_add(&tis.infos, task, s);
	size_t tasks_sz = tis.infos.data_sz;

	/* Use entry time so merge orders completed API calls by their start. */
	emit_task_event_dyn(e, dptr, fix_sz, tr_sz + tasks_sz, EV_CUDA_API, s->cuda_bpf_ts, task) {
		e->cuda_api.end_ts = now_ts;
		e->cuda_api.kind = s->cuda_bpf_kind;
		e->cuda_api.cbid = s->cuda_bpf_cbid;
		e->cuda_api.corr_id = 0;
		e->cuda_api.ret_val = (u32)PT_REGS_RC(ctx);
		if (tr) {
			emit_stack_trace(tr, dptr, fix_sz);
			e->flags |= ST_CUDA;
		}
		if (tasks_sz)
			e->flags |= task_infos_emit(&tis.infos, dptr, fix_sz + tr_sz);
	}

	put_stack_trace(tr);

	return 0;
}

/* ==================== UTRACE (user-defined tracing) ==================== */

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__type(key, u32);
	__type(value, struct utrace_probe_cfg);
} utrace_probe_cfgs SEC(".maps");

#define UTRACE_SCRATCH_SZ (MAX_UTRACE_ARGS * MAX_UTRACE_STR_SZ)

struct utrace_scratch {
	s16 arg_lens[MAX_UTRACE_ARGS];
	char buf[UTRACE_SCRATCH_SZ];
};

struct utrace_scratch_slot {
	struct scratch_hdr hdr;
	struct utrace_scratch scratch __attribute__((aligned(8)));
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, u32);
	__type(value, struct utrace_scratch_slot);
	__uint(max_entries, SCRATCH_DEPTH);
} utrace_scratch SEC(".maps");

static __always_inline void put_utrace_scratch(struct utrace_scratch *scratch)
{
	scratch_put(SCRATCH_UTRACE, scratch);
}

static int utrace_read_arg_pt_regs(struct pt_regs *regs, int idx, u64 *value)
{
	u64 val;

	switch (idx) {
	case UTRACE_ARG_RET: val = PT_REGS_RC_CORE(regs); break;
	case 0: val = PT_REGS_PARM1_CORE(regs); break;
	case 1: val = PT_REGS_PARM2_CORE(regs); break;
	case 2: val = PT_REGS_PARM3_CORE(regs); break;
	case 3: val = PT_REGS_PARM4_CORE(regs); break;
	case 4: val = PT_REGS_PARM5_CORE(regs); break;
#if defined(__TARGET_ARCH_x86) || defined(__TARGET_ARCH_arm64)
	case 5: val = PT_REGS_PARM6_CORE(regs); break;
#endif
#if defined(__TARGET_ARCH_arm64)
	case 6: val = PT_REGS_PARM7_CORE(regs); break;
	case 7: val = PT_REGS_PARM8_CORE(regs); break;
#endif
	default: return -EINVAL;
	}
	*value = val;
	return 0;
}

static int utrace_read_arg_fentry(void *ctx, int idx, u64 *value)
{
	u64 val = 0;
	int err;

	if (idx == UTRACE_ARG_RET)
		err = bpf_get_func_ret(ctx, &val);
	else
		err = bpf_get_func_arg(ctx, idx, &val);
	if (err)
		return err;
	*value = val;
	return 0;
}

static int utrace_read_arg_raw_tp(void *ctx, int idx, u64 *value)
{
	u64 val = 0;
	void *args;
	int err;

	err = bpf_probe_read_kernel(&args, sizeof(args), &ctx);
	if (err)
		return err;
	err = bpf_probe_read_kernel(&val, sizeof(val), args + idx * sizeof(u64));
	if (err)
		return err;
	*value = val;
	return 0;
}

enum utrace_handler_flags {
	UTRACE_PF_KERNEL	= 1 << 0,
	UTRACE_PF_FENTRY	= 1 << 1,
	UTRACE_PF_USDT		= 1 << 2,
	UTRACE_PF_RAW_TP	= 1 << 3,
};

static u64 utrace_adjust_scalar(u64 val, u16 size, bool is_signed)
{
	int shift = (sizeof(val) - size) * 8;

	val <<= shift;
	if (is_signed)
		val = (s64)val >> shift;
	else
		val >>= shift;
	return val;
}

static int utrace_read_arg(void *ctx, enum utrace_handler_flags flags,
			  const struct utrace_read_op *op, u64 *value)
{
	u64 val = 0;
	int arg_idx = op->arg_idx;
	int err;

	if (flags & UTRACE_PF_USDT) {
		err = bpf_usdt_arg(ctx, arg_idx, (long *)&val);
		if (err)
			return err;
	} else if (flags & UTRACE_PF_RAW_TP) {
		err = utrace_read_arg_raw_tp(ctx, arg_idx, &val);
		if (err)
			return err;
	} else if (flags & UTRACE_PF_FENTRY) {
		err = utrace_read_arg_fentry(ctx, arg_idx, &val);
		if (err)
			return err;
	} else {
		err = utrace_read_arg_pt_regs(ctx, arg_idx, &val);
		if (err)
			return err;
	}
	val = utrace_adjust_scalar(val, op->size, op->flags & UTRACE_READ_F_SIGNED);
	*value = val;
	return 0;
}

static int utrace_read_val(u64 cur, const struct utrace_read_op *op, u64 *value)
{
	u64 val;
	int err = bpf_probe_read_kernel(&val, sizeof(val), (void *)(cur + (s64)op->offset));
	if (err)
		return err;
	*value = utrace_adjust_scalar(val, op->size, op->flags & UTRACE_READ_F_SIGNED);
	return 0;
}

static int utrace_read_str(u64 cur, enum utrace_handler_flags flags,
			  const struct utrace_read_op *op, void *buf)
{
	size_t size = op->size;
	if (size > MAX_UTRACE_STR_SZ)
		return -E2BIG;

	if (op->flags & UTRACE_READ_F_TP_DATA_LOC) {
		u32 data_loc = 0;

		bpf_probe_read_kernel(&data_loc, sizeof(data_loc), (void *)(cur + op->offset));
		return bpf_probe_read_kernel_str(buf, size, (void *)(cur + (data_loc & 0xffff)));
	}

	if (op->flags & UTRACE_READ_F_KERNEL)
		return bpf_probe_read_kernel_str(buf, size, (void *)(cur + op->offset));
	/* kernel addresses have high bit set (negative as s64) */
	if ((flags & UTRACE_PF_KERNEL) && (s64)cur >= 0)
		return bpf_probe_read_user_str(buf, size, (void *)(cur + op->offset));
	if (flags & UTRACE_PF_KERNEL)
		return bpf_probe_read_kernel_str(buf, size, (void *)(cur + op->offset));
	else
		return bpf_copy_from_user_str(buf, size, (void *)(cur + op->offset), 0);
}

static __always_inline int utrace_handle_probe(void *ctx, enum utrace_handler_flags flags)
{
	u64 now_ts = bpf_ktime_get_ns();
	struct task_struct *task = bpf_get_current_task_btf();

	if (!should_trace_task(task, now_ts))
		return 0;

	u32 cookie = (flags & UTRACE_PF_USDT) ? bpf_usdt_cookie(ctx) : bpf_get_attach_cookie(ctx);
	struct utrace_probe_cfg *cfg = bpf_map_lookup_elem(&utrace_probe_cfgs, &cookie);
	if (!cfg)
		return 0;

	u64 arg_cnt = cfg->arg_cnt;
	if (arg_cnt > MAX_UTRACE_ARGS)
		arg_cnt = MAX_UTRACE_ARGS;

	struct utrace_scratch *scratch = scratch_get(&utrace_scratch, SCRATCH_UTRACE, SCRATCH_DEPTH);
	if (!scratch) {
		(void)inc_stat(utrace_drops);
		return 0;
	}

	u32 scratch_off = zero;
	struct bpf_dynptr scratch_dptr;
	bpf_dynptr_from_mem(scratch->buf, sizeof(scratch->buf), 0, &scratch_dptr);

	/*
	 * Read args into scratch buffer to calculate dyn_sz.
	 * String and integer values are interleaved uniformly, only the
	 * number of bytes consumed differs.
	 */
	int i;
	bpf_for(i, 0, arg_cnt) {
		u8 op_cnt = cfg->arg_op_cnt[i];
		u64 val = 0;
		int j, err;
		void *p;

		bpf_for(j, 0, op_cnt) {
			if (j >= MAX_UTRACE_READ_OPS)
				break;

			const struct utrace_read_op *op = &cfg->arg_ops[i][j];
			switch (op->kind) {
			case UTRACE_READ_CTX:
				/* read through the stack slot to get a scalar out of ctx */
				bpf_probe_read_kernel(&val, sizeof(val), &ctx);
				break;
			case UTRACE_READ_ARG:
				err = utrace_read_arg(ctx, flags, op, &val);
				if (err)
					goto out_arg;
				break;
			case UTRACE_READ_VAL:
				err = utrace_read_val(val, op, &val);
				if (err)
					goto out_arg;
				break;
			case UTRACE_READ_STR:
				p = bpf_dynptr_data(&scratch_dptr, scratch_off, MAX_UTRACE_STR_SZ);
				if (!p) {
					err = -ENOSPC;
					goto out_arg;
				}
				/* READ_STR is always the last operation setting final len */
				err = utrace_read_str(val, flags, op, p);
				goto out_arg;
			default:
				err = -EINVAL;
				goto out_arg;
			}
		}
		/* READ_STR does its own variable-sized read into dynptr, skipping this part */
		p = bpf_dynptr_data(&scratch_dptr, scratch_off, sizeof(u64));
		if (p) {
			*(u64 *)p = val;
			err = sizeof(u64);
		} else {
			err = -ENOSPC;
		}
out_arg:
		scratch->arg_lens[i] = err;
		if (err > 0)
			scratch_off += err;
	}

	struct stack_trace *tr = NULL;
	if ((cfg->flags & UTRACE_FL_CAPTURE_STACK) && (requested_stack_traces & ST_UTRACE)) {
		if (flags & UTRACE_PF_KERNEL)
			tr = grab_stack_trace(ctx, NULL, ST_UTRACE);
		else
			tr = grab_stack_trace_user(ctx, NULL, ST_UTRACE);
	}
	size_t tr_sz = scratch_sz(tr);

	enum event_kind ev_kind;
	switch (cfg->event_type) {
	case UTRACE_ENTRY: ev_kind = EV_UTRACE_ENTRY; break;
	case UTRACE_EXIT: ev_kind = EV_UTRACE_EXIT; break;
	default: ev_kind = EV_UTRACE_INSTANT; break;
	}

	struct wprof_event *e;
	struct bpf_dynptr *dptr;
	size_t fix_sz = EV_SZ(utrace);

	DEF_TASK_INFOS(tis, 1);
	task_infos_init(&tis.infos);
	task_infos_add(&tis.infos, task, task_state(task));
	size_t tasks_sz = tis.infos.data_sz;

	/* task info records sit between the stack traces and the args blob */
	size_t dyn_sz = tr_sz + tasks_sz + scratch_off;
	emit_task_event_dyn(e, dptr, fix_sz, dyn_sz, ev_kind, now_ts, task) {
		e->utrace.utrace_id = cfg->utrace_id;
		__builtin_memcpy(e->utrace.arg_len, scratch->arg_lens, sizeof(scratch->arg_lens));

		if (tr) {
			emit_stack_trace(tr, dptr, fix_sz);
			e->flags |= ST_UTRACE;
		}

		if (tasks_sz)
			e->flags |= task_infos_emit(&tis.infos, dptr, fix_sz + tr_sz);

		if (scratch_off > sizeof(scratch->buf))
			scratch_off = sizeof(scratch->buf);
		bpf_dynptr_write(dptr, fix_sz + tr_sz + tasks_sz, scratch->buf, scratch_off, 0);
	}

	put_stack_trace(tr);
	put_utrace_scratch(scratch);

	return 0;
}

SEC("?uprobe.s")
int wprof_ut_uprobe(struct pt_regs *ctx)
{
	return utrace_handle_probe(ctx, 0);
}

SEC("?uretprobe.s")
int wprof_ut_uret(struct pt_regs *ctx)
{
	return utrace_handle_probe(ctx, 0);
}

SEC("?usdt.s")
int wprof_ut_usdt(struct pt_regs *ctx)
{
	return utrace_handle_probe(ctx, UTRACE_PF_USDT);
}

SEC("?raw_tp")
int wprof_ut_raw_tp(struct bpf_raw_tracepoint_args *ctx)
{
	return utrace_handle_probe(ctx, UTRACE_PF_KERNEL | UTRACE_PF_RAW_TP);
}

SEC("?tp")
int wprof_ut_tp(void *ctx)
{
	return utrace_handle_probe(ctx, UTRACE_PF_KERNEL);
}

SEC("?kprobe")
int wprof_ut_kprobe(struct pt_regs *ctx)
{
	return utrace_handle_probe(ctx, UTRACE_PF_KERNEL);
}

SEC("?kprobe.multi")
int wprof_ut_kmulti(struct pt_regs *ctx)
{
	return utrace_handle_probe(ctx, UTRACE_PF_KERNEL);
}

SEC("?kretprobe")
int wprof_ut_kret(struct pt_regs *ctx)
{
	return utrace_handle_probe(ctx, UTRACE_PF_KERNEL);
}

SEC("?kretprobe.multi")
int wprof_ut_kretmulti(struct pt_regs *ctx)
{
	return utrace_handle_probe(ctx, UTRACE_PF_KERNEL);
}

SEC("?fentry")
int wprof_ut_bpf_entry(void *ctx)
{
	return utrace_handle_probe(ctx, UTRACE_PF_KERNEL | UTRACE_PF_FENTRY);
}

SEC("?fexit")
int wprof_ut_bpf_exit(void *ctx)
{
	return utrace_handle_probe(ctx, UTRACE_PF_KERNEL | UTRACE_PF_FENTRY);
}
