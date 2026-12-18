// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
/* Copyright (c) 2025 Meta Platforms, Inc. */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>

#include "persist.h"
#include "stacktrace.h"
#include "utils.h"
#include "pmu.h"
#include "cuda_data.h"
#include "pytrace_data.h"
#include "pytorch_data.h"
#include "utrace_cfg.h"
#include "utrace.h"
#include "proc.h"
#include "../libbpf/src/strset.h"
#include "../libbpf/src/hashmap.h"
#include "blobset.h"

#define THREAD_TABLE_INIT_CAP 1024

/*
 * Thread table lookup key.
 * We store a pointer to this in the hashmap, so it must be heap-allocated.
 */
struct thread_key {
	u32 tid;
	u32 pid;
	char comm[TASK_COMM_FULL_LEN];
	char pcomm[TASK_COMM_LEN];
};

static size_t thread_key_hash_fn(long key, void *ctx)
{
	const struct thread_key *k = (void *)key;
	size_t h;

	h = k->tid;
	h = h * 31 + k->pid;
	h = h * 31 + str_hash(k->comm);
	h = h * 31 + str_hash(k->pcomm);
	return h;
}

static bool thread_key_equal_fn(long a, long b, void *ctx)
{
	const struct thread_key *ka = (void *)a;
	const struct thread_key *kb = (void *)b;

	return ka->tid == kb->tid &&
	       ka->pid == kb->pid &&
	       strcmp(ka->comm, kb->comm) == 0 &&
	       strcmp(ka->pcomm, kb->pcomm) == 0;
}

int persist_state_init(struct persist_state *ps, int pmu_cnt)
{
	memset(ps, 0, sizeof(*ps));

	ps->strs = strset__new(UINT_MAX, "", 1);
	ps->blobs = blobset__new();

	ps->threads.lookup = hashmap__new(thread_key_hash_fn, thread_key_equal_fn, NULL);
	ps->threads.entries = calloc(THREAD_TABLE_INIT_CAP, sizeof(*ps->threads.entries));
	ps->threads.capacity = THREAD_TABLE_INIT_CAP;
	ps->threads.count = 1; /* reserve index 0 as invalid/null */

	ps->pmu_vals.real_pmu_cnt = pmu_cnt;
	ps->pmu_vals.count = 1; /* reserve index 0 as null entry */

	ps->tid_cache = hashmap__new(hash_identity_fn, hash_equal_fn, NULL);
	ps->thread_states = hashmap__new(hash_identity_fn, hash_equal_fn, NULL);
	ps->rf_tasks = hashmap__new(hash_identity_fn, hash_equal_fn, NULL);
	ps->rf_fwds = hashmap__new(hash_identity_fn, hash_equal_fn, NULL);
	ps->cuda_gpus = hashmap__new(hash_identity_fn, hash_equal_fn, NULL);

	return 0;
}

void persist_state_free(struct persist_state *ps)
{
	struct hashmap_entry *entry;
	size_t bkt;

	if (ps->threads.lookup) {
		/* free all allocated keys */
		hashmap__for_each_entry(ps->threads.lookup, entry, bkt) {
			free((void *)entry->key);
		}
		hashmap__free(ps->threads.lookup);
	}
	free(ps->threads.entries);
	free(ps->pmu_defs);
	strset__free(ps->strs);
	blobset__free(ps->blobs);

	if (ps->tid_cache) {
		hashmap__for_each_entry(ps->tid_cache, entry, bkt)
			free(entry->pvalue);
		hashmap__free(ps->tid_cache);
	}
	if (ps->thread_states) {
		hashmap__for_each_entry(ps->thread_states, entry, bkt)
			free(entry->pvalue);
		hashmap__free(ps->thread_states);
	}
	hashmap__free(ps->rf_tasks);
	hashmap__free(ps->rf_fwds);
	free(ps->rf_link_offs);
	if (ps->cuda_gpus) {
		hashmap__for_each_entry(ps->cuda_gpus, entry, bkt)
			free(entry->pvalue);
		hashmap__free(ps->cuda_gpus);
	}
}

int persist_stroff(struct persist_state *ps, const char *str)
{
	if (!str || !str[0])
		return 0;
	return strset__add_str(ps->strs, str);
}

int persist_bloboff(struct persist_state *ps, const void *data, size_t len, size_t align)
{
	if (!data || len == 0)
		return 0;
	return blobset__add_blob(ps->blobs, data, len, align);
}

static void persist_update_task_slot(struct persist_state *ps, int task_id, const struct wprof_thread *task)
{
	struct wevent_task *entry = &ps->threads.entries[task_id];

	entry->tid = task->tid;
	entry->pid = task->pid;
	entry->ppid = task->ppid;
	entry->flags = task->flags;
	entry->comm_stroff = persist_stroff(ps, task->comm);
	entry->pcomm_stroff = persist_stroff(ps, task->pcomm);
	entry->cmdline_stroff = 0;
}

static int persist_alloc_task_slot(struct persist_state *ps)
{
	if (ps->threads.count >= ps->threads.capacity) {
		size_t new_cap = ps->threads.capacity * 3 / 2;

		ps->threads.entries = realloc(ps->threads.entries, new_cap * sizeof(*ps->threads.entries));
		ps->threads.capacity = new_cap;
	}

	return ps->threads.count++;
}

static void persist_update_lookup_index(struct persist_state *ps, const struct wprof_thread *task, int task_id)
{
	/* allocate key for hashmap (needs to persist) */
	struct thread_key *pkey = malloc(sizeof(*pkey));

	pkey->tid = task->tid;
	pkey->pid = task->pid;
	snprintf(pkey->comm, sizeof(pkey->comm), "%s", task->comm);
	snprintf(pkey->pcomm, sizeof(pkey->pcomm), "%s", task->pcomm);

	/* already interned elsewhere (e.g. the CUDA/Python join)? keep it, drop the dup */
	if (hashmap__add(ps->threads.lookup, pkey, (long)task_id))
		free(pkey);
}

int persist_task_id(struct persist_state *ps, const struct wprof_thread *task)
{
	struct thread_key key;
	long task_id;

	key.tid = task->tid;
	key.pid = task->pid;
	snprintf(key.comm, sizeof(key.comm), "%s", task->comm);
	snprintf(key.pcomm, sizeof(key.pcomm), "%s", task->pcomm);

	if (hashmap__find(ps->threads.lookup, &key, &task_id))
		return task_id;

	task_id = persist_alloc_task_slot(ps);
	persist_update_task_slot(ps, task_id, task);
	persist_update_lookup_index(ps, task, task_id);

	return task_id;
}

int persist_pmu_vals_id(struct persist_state *ps, const struct pmu_val *vals)
{
	if (!vals || ps->pmu_vals.real_pmu_cnt == 0)
		return 0;

	size_t sz = ps->pmu_vals.real_pmu_cnt * sizeof(struct pmu_val);

	if (fwrite(vals, sz, 1, ps->pmu_vals.dump) != 1) {
		eprintf("Failed to write PMU values: %s\n", errstr(-errno));
		exit(1);
	}
	ps->pmu_vals.count += 1;

	return ps->pmu_vals.count - 1;
}

int persist_add_pmu_def(struct persist_state *ps, const struct pmu_event *ev)
{
	ps->pmu_defs = realloc(ps->pmu_defs, (ps->pmu_def_total_cnt + 1) * sizeof(*ps->pmu_defs));

	struct wevent_pmu_def *def = &ps->pmu_defs[ps->pmu_def_total_cnt];
	memset(def, 0, sizeof(*def));
	def->perf_type = ev->perf_type;
	def->config = ev->config;
	def->config1 = ev->config1;
	def->config2 = ev->config2;
	def->name_stroff = persist_stroff(ps, ev->name);

	ps->pmu_def_total_cnt += 1;
	return ps->pmu_def_total_cnt - 1;
}

static void fill_wevent_hdr(struct wevent *dst, const struct wprof_event *e, u32 task_id, u16 sz)
{
	dst->sz = sz;
	dst->flags = 0;
	dst->kind = e->kind;
	dst->task_id = task_id;
	dst->cpu = e->cpu;
	dst->numa_node = e->numa_node;
	dst->ts = e->ts;
}

struct tid_cache_value {
	int host_tid;
	int task_id;
	char thread_name[16];
};

/* per-host-TID persist state: latest identity (interned on demand) plus CUDA join fields */
struct persist_thread_state {
	const struct wprof_thread *info;	/* latest identity record, points into the mmap'd dump */
	int task_id;				/* interned id for `info` (0 = not yet interned) */
	int backref_task_id;		/* slot of a synthesized "TID N" task, awaiting backpatch (0 = none) */
	u32 cuda_corr_id;
	u32 cuda_stack_id;
};

/* find-or-create the per-thread state for a host TID (calloc'd, so task_id starts at 0) */
static struct persist_thread_state *persist_thread_state(struct persist_state *ps, long tid)
{
	struct persist_thread_state *st;

	if (!hashmap__find(ps->thread_states, tid, &st)) {
		st = calloc(1, sizeof(*st));
		hashmap__add(ps->thread_states, tid, st);
	}
	return st;
}

/*
 * Record the trailing self-identifying wprof_thread records an event carries,
 * keyed by tid, so bare int refs on this and later events can resolve to them.
 * The pointer (into the mmap'd dump, valid for the whole merge) is stored;
 * interning is otherwise deferred to resolve_task_ref() so tasks only ever seen
 * out of the session window (flight recorder) never get a dense id. A fresh
 * record resets the cached id, so rename/exec identity changes are picked up.
 *
 * If the tid already has a synthesized "TID N" backref slot, rewrite that slot
 * in place with the real identity here.
 */
void persist_task_infos(struct persist_state *ps, const struct wprof_event *e)
{
	int cnt;
	const struct wprof_thread *infos = bpf_event_task_infos(e, &cnt);

	for (int i = 0; i < cnt; i++) {
		struct persist_thread_state *st = persist_thread_state(ps, infos[i].tid);

		if (st->backref_task_id) {
			persist_update_task_slot(ps, st->backref_task_id, &infos[i]);
			persist_update_lookup_index(ps, &infos[i], st->backref_task_id);
			st->backref_task_id = 0;
		}

		st->info = &infos[i];
		st->task_id = 0;
	}
}

/*
 * Resolve a bare task ref (the tid emitted in a raw wprof_event) to a dense
 * task_id, interning the recorded identity on first use. A zero ref means "no
 * task" (e.g. a switch with no waker). A task is normally recorded by a task-info
 * record before it's referenced, but that's not guaranteed: in flight-recorder
 * mode the identity record may have scrolled out of the retained window, or a
 * ringbuf reserve may have dropped it. A missing mapping therefore resolves to
 * the null task (0) rather than being fatal.
 *
 * Idle tasks are the exception: BPF does not emit their identity, so a negative
 * ref -- the CPU encoded as -(cpu + 1) -- is resolved by fabricating a
 * "swapper/N" record on first sighting.
 */
static int resolve_task_ref(struct persist_state *ps, int tid)
{
	struct persist_thread_state *st;

	if (!tid)
		return 0;

	if (hashmap__find(ps->thread_states, (long)(u32)tid, &st) && st->info)
		goto persist;

	if (tid >= 0) {
		st = persist_thread_state(ps, (long)(u32)tid);
		if (!st->backref_task_id) {
			struct wprof_thread synth = {};

			synth.pid = 0;
			synth.tid = tid;
			snprintf(synth.comm, sizeof(synth.comm), "TID %d", tid);
			snprintf(synth.pcomm, sizeof(synth.pcomm), "<unknown>");

			st->backref_task_id = persist_alloc_task_slot(ps);
			persist_update_task_slot(ps, st->backref_task_id, &synth);
		}
		return st->backref_task_id;
	}

	/* synthesize idle task info */
	st = persist_thread_state(ps, (long)(u32)tid);
	if (!st->info) {
		struct wprof_thread *idle = calloc(1, sizeof(*idle));
		idle->tid = tid;
		idle->flags = PF_KTHREAD;
		snprintf(idle->comm, sizeof(idle->comm), "swapper/%d", -(tid + 1));
		snprintf(idle->pcomm, sizeof(idle->pcomm), "swapper/%d", -(tid + 1));

		st->info = idle;
	}
persist:
	if (!st->task_id)
		st->task_id = persist_task_id(ps, st->info);
	return st->task_id;
}

int persist_bpf_event(struct persist_state *ps, const struct wprof_event *e, struct wevent *dst)
{
	int task_id = resolve_task_ref(ps, e->task_id);

	switch (e->kind) {
	case EV_SWITCH: {
		fill_wevent_hdr(dst, e, task_id, WEVENT_SZ(swtch));

		dst->swtch.next_task_id = resolve_task_ref(ps, e->swtch.next_task_id);
		dst->swtch.pmu_vals_id = persist_pmu_vals_id(ps, bpf_event_pmu_vals(e));
		dst->swtch.prev_task_state = e->swtch.prev_task_state;
		dst->swtch.last_next_task_state = e->swtch.last_next_task_state;
		dst->swtch.prev_prio = e->swtch.prev_prio;
		dst->swtch.next_prio = e->swtch.next_prio;
		dst->swtch.next_task_scx_layer_id = e->swtch.next_task_scx_layer_id;
		dst->swtch.next_task_scx_dsq_id = e->swtch.next_task_scx_dsq_id;
		dst->swtch.offcpu_stack_id = bpf_event_stack_id(e, ST_OFFCPU);
		dst->swtch.pystack_id = bpf_event_pystack_id(e);
		break;
	}
	case EV_TIMER:
		fill_wevent_hdr(dst, e, task_id, WEVENT_SZ(timer));
		dst->timer.timer_stack_id = bpf_event_stack_id(e, ST_TIMER);
		dst->timer.pystack_id = bpf_event_pystack_id(e);
		break;

	case EV_PMU_EVENT:
		fill_wevent_hdr(dst, e, task_id, WEVENT_SZ(pmu_event));
		dst->pmu_event.pmu_idx = e->pmu_event.pmu_idx;
		dst->pmu_event.sample_period = e->pmu_event.sample_period;
		dst->pmu_event.pmu_vals_id = persist_pmu_vals_id(ps, bpf_event_pmu_vals(e));
		dst->pmu_event.pmu_stack_id = bpf_event_stack_id(e, ST_PMU);
		dst->pmu_event.pystack_id = bpf_event_pystack_id(e);
		break;

	case EV_WAKING: {
		fill_wevent_hdr(dst, e, task_id, WEVENT_SZ(waking));

		dst->waking.wakee_task_id = resolve_task_ref(ps, e->waking.wakee_task_id);
		dst->waking.waker_stack_id = bpf_event_stack_id(e, ST_WAKER);
		dst->waking.prio = e->waking.prio;
		dst->waking.flags = e->waking.flags;
		dst->waking.reserved = 0;
		dst->waking.target_cpu = e->waking.target_cpu;
		break;
	}
	case EV_WAKEUP_NEW: {
		fill_wevent_hdr(dst, e, task_id, WEVENT_SZ(wakeup_new));

		dst->wakeup_new.wakee_task_id = resolve_task_ref(ps, e->wakeup_new.wakee_task_id);
		dst->wakeup_new.waker_stack_id = bpf_event_stack_id(e, ST_WAKER);
		dst->wakeup_new.prio = e->wakeup_new.prio;
		dst->wakeup_new.flags = e->wakeup_new.flags;
		dst->wakeup_new.reserved = 0;
		dst->wakeup_new.target_cpu = e->wakeup_new.target_cpu;
		break;
	}
	case EV_HARDIRQ_EXIT: {
		fill_wevent_hdr(dst, e, task_id, WEVENT_SZ(hardirq));

		dst->hardirq.hardirq_ts = e->hardirq.hardirq_ts;
		dst->hardirq.irq = e->hardirq.irq;
		dst->hardirq.name_stroff = persist_stroff(ps, e->hardirq.name);
		dst->hardirq.pmu_vals_id = persist_pmu_vals_id(ps, bpf_event_pmu_vals(e));
		break;
	}
	case EV_SOFTIRQ_EXIT: {
		fill_wevent_hdr(dst, e, task_id, WEVENT_SZ(softirq));

		dst->softirq.softirq_ts = e->softirq.softirq_ts;
		dst->softirq.vec_nr = e->softirq.vec_nr;
		dst->softirq.pmu_vals_id = persist_pmu_vals_id(ps, bpf_event_pmu_vals(e));
		break;
	}
	case EV_WQ_END: {
		fill_wevent_hdr(dst, e, task_id, WEVENT_SZ(wq));

		dst->wq.wq_ts = e->wq.wq_ts;
		dst->wq.desc_stroff = persist_stroff(ps, e->wq.desc);
		dst->wq.pmu_vals_id = persist_pmu_vals_id(ps, bpf_event_pmu_vals(e));
		break;
	}
	case EV_FORK: {
		fill_wevent_hdr(dst, e, task_id, WEVENT_SZ(fork));

		dst->fork.child_task_id = resolve_task_ref(ps, e->fork.child_task_id);
		break;
	}
	case EV_EXEC:
		fill_wevent_hdr(dst, e, task_id, WEVENT_SZ(exec));

		dst->exec.old_tid = e->exec.old_tid;
		dst->exec.filename_stroff = persist_stroff(ps, e->exec.filename);
		break;

	case EV_TASK_RENAME:
		fill_wevent_hdr(dst, e, task_id, WEVENT_SZ(rename));

		dst->rename.new_comm_stroff = persist_stroff(ps, e->rename.new_comm);
		break;

	case EV_TASK_EXIT:
		fill_wevent_hdr(dst, e, task_id, WEVENT_SZ(task_exit));
		break;

	case EV_TASK_FREE:
		fill_wevent_hdr(dst, e, task_id, WEVENT_SZ(task_free));
		break;

	case EV_IPI_SEND:
		fill_wevent_hdr(dst, e, task_id, WEVENT_SZ(ipi_send));

		dst->ipi_send.ipi_id = e->ipi_send.ipi_id;
		dst->ipi_send.kind = e->ipi_send.kind;
		dst->ipi_send.target_cpu = e->ipi_send.target_cpu;
		break;

	case EV_IPI_EXIT: {
		fill_wevent_hdr(dst, e, task_id, WEVENT_SZ(ipi));

		dst->ipi.ipi_ts = e->ipi.ipi_ts;
		dst->ipi.send_ts = e->ipi.send_ts;
		dst->ipi.ipi_id = e->ipi.ipi_id;
		dst->ipi.kind = e->ipi.kind;
		dst->ipi.send_cpu = e->ipi.send_cpu;
		dst->ipi.pmu_vals_id = persist_pmu_vals_id(ps, bpf_event_pmu_vals(e));
		break;
	}
	case EV_REQ_EVENT:
		fill_wevent_hdr(dst, e, task_id, WEVENT_SZ(req));

		dst->req.req_ts = e->req.req_ts;
		dst->req.req_id = e->req.req_id;
		dst->req.req_event = e->req.req_event;
		dst->req.req_name_stroff = persist_stroff(ps, e->req.req_name);
		dst->req.req_stack_id = bpf_event_stack_id(e, ST_REQ);
		dst->req.pmu_vals_id = persist_pmu_vals_id(ps, bpf_event_pmu_vals(e));
		break;

	case EV_REQ_RPC_EVENT:
		fill_wevent_hdr(dst, e, task_id, WEVENT_SZ(req_rpc));

		dst->req_rpc.rpc_event = e->req_rpc.rpc_event;
		dst->req_rpc.req_id = e->req_rpc.req_id;
		dst->req_rpc.rpc_id = e->req_rpc.rpc_id;
		dst->req_rpc.success = e->req_rpc.success;
		dst->req_rpc.service_stroff = persist_stroff(ps, e->req_rpc.service);
		dst->req_rpc.method_stroff = persist_stroff(ps, e->req_rpc.method);
		break;

	case EV_REQ_TASK_EVENT:
		fill_wevent_hdr(dst, e, task_id, WEVENT_SZ(req_task));

		dst->req_task.req_task_event = e->req_task.req_task_event;
		dst->req_task.pmu_vals_id = persist_pmu_vals_id(ps, bpf_event_pmu_vals(e));
		dst->req_task.req_id = e->req_task.req_id;
		dst->req_task.req_task_id = e->req_task.task_id;
		dst->req_task.enqueue_ts = e->req_task.enqueue_ts;
		dst->req_task.wait_time_ns = e->req_task.wait_time_ns;
		dst->req_task.run_time_ns = e->req_task.run_time_ns;
		break;

	case EV_SCX_DSQ_END:
		fill_wevent_hdr(dst, e, task_id, WEVENT_SZ(scx_dsq));

		dst->scx_dsq.scx_dsq_insert_ts = e->scx_dsq.scx_dsq_insert_ts;
		dst->scx_dsq.scx_dsq_id = e->scx_dsq.scx_dsq_id;
		dst->scx_dsq.scx_layer_id = e->scx_dsq.scx_layer_id;
		dst->scx_dsq.scx_dsq_insert_type = e->scx_dsq.scx_dsq_insert_type;
		break;

	case EV_UTRACE_INSTANT:
	case EV_UTRACE_ENTRY:
	case EV_UTRACE_EXIT: {
		u32 utrace_id = e->utrace.utrace_id;
		const struct utrace_cfg *cfg = &env.utrace->cfgs[utrace_id];
		/*
		 * Native spans split one cfg's args across entry/exit by ret-ness; a
		 * generic ~~ span uses the firing leg and keeps all of that leg's args.
		 */
		bool ret_filter = cfg_is_span(cfg) && cfg->type != UTRACE_SPAN;
		if (cfg->type == UTRACE_SPAN)
			cfg = (e->kind == EV_UTRACE_EXIT) ? cfg->span.exit : cfg->span.entry;

		/* Derive arg_cnt from config, filtered for entry/exit */
		int arg_cnt = 0;
		for (int i = 0; i < cfg->param_cnt; i++) {
			const struct utrace_param *p = &cfg->params[i];
			if (p->type != UTRACE_PARAM_ARG)
				continue;
			if (ret_filter && e->kind == EV_UTRACE_ENTRY && p->arg.arg_idx == UTRACE_ARG_RET)
				continue;
			if (ret_filter && e->kind == EV_UTRACE_EXIT && p->arg.arg_idx != UTRACE_ARG_RET)
				continue;
			arg_cnt++;
		}

		u16 wsz = WEVENT_SZ(utrace) + arg_cnt * sizeof(s32);
		fill_wevent_hdr(dst, e, task_id, wsz);

		dst->utrace.utrace_id = utrace_id;
		dst->utrace.utrace_stack_id = bpf_event_stack_id(e, ST_UTRACE);

		/* Walk BPF event trailing data using arg_len[] */
		const void *dyn_data = (const void *)e + EV_SZ(utrace);
		/* skip past stack trace and task-info records preceding the args */
		dyn_data += bpf_event_stack_traces_sz(e);
		dyn_data += bpf_event_task_infos_sz(e);

		s32 *arg_refs = (s32 *)((void *)dst + WEVENT_SZ(utrace));
		int dyn_off = 0;

		for (int i = 0; i < arg_cnt && i < MAX_UTRACE_ARGS; i++) {
			s16 len = e->utrace.arg_len[i];

			if (len <= 0) {
				arg_refs[i] = len < 0 ? len : -EINVAL;
				continue;
			}

			/* Determine type from config arg at position i */
			int cfg_arg_idx = 0;
			const struct utrace_param *p = NULL;
			for (int j = 0; j < cfg->param_cnt; j++) {
				p = &cfg->params[j];
				if (p->type != UTRACE_PARAM_ARG)
					continue;
				if (ret_filter && e->kind == EV_UTRACE_ENTRY && p->arg.arg_idx == UTRACE_ARG_RET)
					continue;
				if (ret_filter && e->kind == EV_UTRACE_EXIT && p->arg.arg_idx != UTRACE_ARG_RET)
					continue;
				if (cfg_arg_idx == i)
					break;
				cfg_arg_idx++;
			}

			if (p && p->arg.arg_type == UTRACE_ARG_STR) {
				const char *str = (const char *)dyn_data + dyn_off;
				arg_refs[i] = persist_stroff(ps, str);
			} else {
				int arg_sz = utrace_arg_size(p->arg.arg_type);
				/* BPF stores all integer args as u64; on little-endian
				 * reading just arg_sz bytes gives the correct value */
				arg_refs[i] = persist_bloboff(ps, dyn_data + dyn_off, arg_sz, arg_sz);
			}
			dyn_off += len;
		}
		break;
	}

	case EV_CUDA_API:
		fill_wevent_hdr(dst, e, task_id, WEVENT_SZ(cuda_api));

		dst->cuda_api.end_ts = e->cuda_api.end_ts;
		dst->cuda_api.task_id = task_id;
		dst->cuda_api.corr_id = e->cuda_api.corr_id;
		dst->cuda_api.cbid = e->cuda_api.cbid;
		dst->cuda_api.ret_val = e->cuda_api.ret_val;
		dst->cuda_api.cuda_stack_id = bpf_event_stack_id(e, ST_CUDA);
		dst->cuda_api.kind = e->cuda_api.kind;
		break;

	/* ephemeral */
	case EV_CUDA_CALL: {
		struct persist_thread_state *st = persist_thread_state(ps, e->task_id);

		st->cuda_corr_id = e->cuda_call.corr_id;
		st->cuda_stack_id = bpf_event_stack_id(e, ST_CUDA);
		return 0; /* consumed, no wevent to write */
	}

	default:
		BUG("unrecognized event type %d while persisting\n", e->kind);
	}

	return dst->sz;
}

static struct tid_cache_value *resolve_cuda_host_tid(struct persist_state *ps,
						     int host_pid, const char *proc_name,
						     int namespaced_pid, int namespaced_tid)
{
	long key = ((u64)host_pid << 32) | (u32)namespaced_tid;
	struct tid_cache_value *ti = NULL;

	if (hashmap__find(ps->tid_cache, key, &ti))
		return ti;

	ti = calloc(1, sizeof(*ti));

	if (host_pid == namespaced_pid) {
		/* no namespacing, no need to resolve TID */
		ti->host_tid = namespaced_tid;
	} else {
		ti->host_tid = host_tid_by_ns_tid(host_pid, namespaced_tid);
		if (ti->host_tid < 0) {
			eprintf("FAILED to resolve host-level TID by namespaced TID %d (PID %d, %s): %d\n",
				namespaced_tid, host_pid, proc_name, ti->host_tid);
			/* negative cache this TID so we don't do expensive look ups again */
			ti->host_tid = 0;
			ti->thread_name[0] = '\0';
			hashmap__add(ps->tid_cache, key, ti);
			return ti;
		}
	}

	(void)thread_name_by_tid(host_pid, ti->host_tid, ti->thread_name, sizeof(ti->thread_name));
	hashmap__add(ps->tid_cache, key, ti);

	struct wprof_thread task = {
		.tid = ti->host_tid,
		.pid = host_pid,
		.flags = 0,
	};
	snprintf(task.comm, sizeof(task.comm), "%s", ti->thread_name);
	snprintf(task.pcomm, sizeof(task.pcomm), "%s", proc_name);

	ti->task_id = persist_task_id(ps, &task);

	return ti;
}

static void fill_cuda_wevent_hdr(struct wevent *dst, const struct wcuda_event *e,
				 enum event_kind kind, u32 task_id, u16 sz)
{
	dst->sz = sz;
	dst->flags = 0;
	dst->kind = kind;
	dst->task_id = task_id;
	dst->cpu = 0;
	dst->numa_node = 0;
	dst->ts = e->ts;
}

static void persist_cuda_gpu(struct persist_state *ps, int host_pid, const char *proc_name,
			     const struct wcuda_data_hdr *cuda_hdr, const char *cuda_strs, u32 dev_id)
{
	const struct wcuda_device *devs = (const void *)cuda_hdr + cuda_hdr->hdr_sz;
	long key = ((u64)host_pid << 32) | dev_id;
	struct wcuda_device *d;

	if (hashmap__find(ps->cuda_gpus, key, NULL))
		return;

	d = calloc(1, sizeof(*d));
	if (dev_id < cuda_hdr->dev_cnt) {
		*d = devs[dev_id];
		d->name_stroff = persist_stroff(ps, cuda_strs + d->name_stroff);
	}
	d->sz = sizeof(*d);
	d->pid = host_pid;
	d->id = dev_id;
	d->pcomm_stroff = persist_stroff(ps, proc_name);
	hashmap__add(ps->cuda_gpus, key, d);
}

int persist_cuda_event(struct persist_state *ps, const struct wcuda_event *e, struct wevent *dst,
		       int host_pid, const char *proc_name,
		       const struct wcuda_data_hdr *cuda_hdr, const char *cuda_strs)
{
	struct tid_cache_value *ti;

	switch (e->kind) {
	case WCK_CUDA_API: {
		ti = resolve_cuda_host_tid(ps, host_pid, proc_name, e->cuda_api.pid, e->cuda_api.tid);
		fill_cuda_wevent_hdr(dst, e, EV_CUDA_API, ti->task_id, WEVENT_SZ(cuda_api));

		dst->cuda_api.end_ts = e->cuda_api.end_ts;
		dst->cuda_api.corr_id = e->cuda_api.corr_id;
		dst->cuda_api.cbid = e->cuda_api.cbid;
		dst->cuda_api.task_id = ti->task_id;
		dst->cuda_api.ret_val = e->cuda_api.ret_val;
		dst->cuda_api.cuda_stack_id = 0;
		dst->cuda_api.kind = e->cuda_api.kind;

		/* Look up cuda_stack_id by resolved host TID, coming from EV_CALL_STACK */
		if (ti->host_tid > 0) {
			struct persist_thread_state *st;

			if (hashmap__find(ps->thread_states, (long)ti->host_tid, &st)) {
				/* If we dropped some events, we might not find a match */
				if (st->cuda_corr_id == e->cuda_api.corr_id)
					dst->cuda_api.cuda_stack_id = st->cuda_stack_id;
				/*
				 * If we had some drops, let's reset corr_id to recover for
				 * subsequent CUDA_API events, at least
				 */
				st->cuda_corr_id = 0;
				st->cuda_stack_id = 0;
			}
		}
		break;
	}

	case WCK_CUDA_KERNEL:
		ti = resolve_cuda_host_tid(ps, host_pid, proc_name, host_pid, host_pid);
		fill_cuda_wevent_hdr(dst, e, EV_CUDA_KERNEL, ti->task_id, WEVENT_SZ(cuda_kernel));

		dst->cuda_kernel.end_ts = e->cuda_kernel.end_ts;
		dst->cuda_kernel.name_stroff = persist_stroff(ps, cuda_strs + e->cuda_kernel.name_off);
		dst->cuda_kernel.corr_id = e->cuda_kernel.corr_id;
		dst->cuda_kernel.device_id = e->cuda_kernel.device_id;
		dst->cuda_kernel.ctx_id = e->cuda_kernel.ctx_id;
		dst->cuda_kernel.stream_id = e->cuda_kernel.stream_id;
		dst->cuda_kernel.grid_x = e->cuda_kernel.grid_x;
		dst->cuda_kernel.grid_y = e->cuda_kernel.grid_y;
		dst->cuda_kernel.grid_z = e->cuda_kernel.grid_z;
		dst->cuda_kernel.block_x = e->cuda_kernel.block_x;
		dst->cuda_kernel.block_y = e->cuda_kernel.block_y;
		dst->cuda_kernel.block_z = e->cuda_kernel.block_z;
		dst->cuda_kernel.static_smem = e->cuda_kernel.static_smem;
		dst->cuda_kernel.dynamic_smem = e->cuda_kernel.dynamic_smem;
		dst->cuda_kernel.local_mem_per_thread = e->cuda_kernel.local_mem_per_thread;
		dst->cuda_kernel.smem_carveout = e->cuda_kernel.smem_carveout;
		dst->cuda_kernel.regs_per_thread = e->cuda_kernel.regs_per_thread;
		dst->cuda_kernel.channel_type = e->cuda_kernel.channel_type;
		dst->cuda_kernel.channel_id = e->cuda_kernel.channel_id;
		dst->cuda_kernel.graph_id = e->cuda_kernel.graph_id;
		dst->cuda_kernel.graph_node_id = e->cuda_kernel.graph_node_id;
		dst->cuda_kernel.cluster_x = e->cuda_kernel.cluster_x;
		dst->cuda_kernel.cluster_y = e->cuda_kernel.cluster_y;
		dst->cuda_kernel.cluster_z = e->cuda_kernel.cluster_z;
		dst->cuda_kernel.priority = e->cuda_kernel.priority;
		persist_cuda_gpu(ps, host_pid, proc_name, cuda_hdr, cuda_strs, e->cuda_kernel.device_id);
		break;

	case WCK_CUDA_MEMCPY:
		ti = resolve_cuda_host_tid(ps, host_pid, proc_name, host_pid, host_pid);
		fill_cuda_wevent_hdr(dst, e, EV_CUDA_MEMCPY, ti->task_id, WEVENT_SZ(cuda_memcpy));

		dst->cuda_memcpy.end_ts = e->cuda_memcpy.end_ts;
		dst->cuda_memcpy.byte_cnt = e->cuda_memcpy.byte_cnt;
		dst->cuda_memcpy.corr_id = e->cuda_memcpy.corr_id;
		dst->cuda_memcpy.device_id = e->cuda_memcpy.device_id;
		dst->cuda_memcpy.src_device_id = e->cuda_memcpy.src_device_id;
		dst->cuda_memcpy.dst_device_id = e->cuda_memcpy.dst_device_id;
		dst->cuda_memcpy.ctx_id = e->cuda_memcpy.ctx_id;
		dst->cuda_memcpy.stream_id = e->cuda_memcpy.stream_id;
		dst->cuda_memcpy.copy_kind = e->cuda_memcpy.copy_kind;
		dst->cuda_memcpy.src_kind = e->cuda_memcpy.src_kind;
		dst->cuda_memcpy.dst_kind = e->cuda_memcpy.dst_kind;
		dst->cuda_memcpy.channel_type = e->cuda_memcpy.channel_type;
		dst->cuda_memcpy.channel_id = e->cuda_memcpy.channel_id;
		dst->cuda_memcpy.graph_id = e->cuda_memcpy.graph_id;
		dst->cuda_memcpy.graph_node_id = e->cuda_memcpy.graph_node_id;
		persist_cuda_gpu(ps, host_pid, proc_name, cuda_hdr, cuda_strs, e->cuda_memcpy.device_id);
		persist_cuda_gpu(ps, host_pid, proc_name, cuda_hdr, cuda_strs, e->cuda_memcpy.src_device_id);
		persist_cuda_gpu(ps, host_pid, proc_name, cuda_hdr, cuda_strs, e->cuda_memcpy.dst_device_id);
		break;

	case WCK_CUDA_MEMSET:
		ti = resolve_cuda_host_tid(ps, host_pid, proc_name, host_pid, host_pid);
		fill_cuda_wevent_hdr(dst, e, EV_CUDA_MEMSET, ti->task_id, WEVENT_SZ(cuda_memset));

		dst->cuda_memset.end_ts = e->cuda_memset.end_ts;
		dst->cuda_memset.byte_cnt = e->cuda_memset.byte_cnt;
		dst->cuda_memset.corr_id = e->cuda_memset.corr_id;
		dst->cuda_memset.device_id = e->cuda_memset.device_id;
		dst->cuda_memset.ctx_id = e->cuda_memset.ctx_id;
		dst->cuda_memset.stream_id = e->cuda_memset.stream_id;
		dst->cuda_memset.value = e->cuda_memset.value;
		dst->cuda_memset.mem_kind = e->cuda_memset.mem_kind;
		dst->cuda_memset.channel_type = e->cuda_memset.channel_type;
		dst->cuda_memset.channel_id = e->cuda_memset.channel_id;
		dst->cuda_memset.graph_id = e->cuda_memset.graph_id;
		dst->cuda_memset.graph_node_id = e->cuda_memset.graph_node_id;
		persist_cuda_gpu(ps, host_pid, proc_name, cuda_hdr, cuda_strs, e->cuda_memset.device_id);
		break;

	case WCK_CUDA_SYNC:
		ti = resolve_cuda_host_tid(ps, host_pid, proc_name, host_pid, host_pid);
		fill_cuda_wevent_hdr(dst, e, EV_CUDA_SYNC, ti->task_id, WEVENT_SZ(cuda_sync));

		dst->cuda_sync.end_ts = e->cuda_sync.end_ts;
		dst->cuda_sync.corr_id = e->cuda_sync.corr_id;
		dst->cuda_sync.stream_id = e->cuda_sync.stream_id;
		dst->cuda_sync.ctx_id = e->cuda_sync.ctx_id;
		dst->cuda_sync.event_id = e->cuda_sync.event_id;
		dst->cuda_sync.sync_type = e->cuda_sync.sync_type;
		break;

	case WCK_CUDA_OVERHEAD: {
		bool dcs = wcuda_obj_is_dcs(e->cuda_overhead.object_kind);
		if (e->cuda_overhead.object_kind == WCUDA_OBJ_THREAD)
			ti = resolve_cuda_host_tid(ps, host_pid, proc_name,
						   e->cuda_overhead.pt.pid, e->cuda_overhead.pt.tid);
		else if (e->cuda_overhead.object_kind == WCUDA_OBJ_PROCESS)
			ti = resolve_cuda_host_tid(ps, host_pid, proc_name, host_pid, host_pid);
		else /* DEVICE/CONTEXT/STREAM */
			ti = resolve_cuda_host_tid(ps, host_pid, proc_name, host_pid, host_pid);
		fill_cuda_wevent_hdr(dst, e, EV_CUDA_OVERHEAD, ti->task_id, WEVENT_SZ(cuda_overhead));

		dst->cuda_overhead.end_ts = e->cuda_overhead.end_ts;
		dst->cuda_overhead.overhead_kind = e->cuda_overhead.overhead_kind;
		dst->cuda_overhead.object_kind = e->cuda_overhead.object_kind;
		dst->cuda_overhead.device_id = dcs ? e->cuda_overhead.dcs.device_id : 0;
		dst->cuda_overhead.ctx_id = dcs ? e->cuda_overhead.dcs.ctx_id : 0;
		dst->cuda_overhead.stream_id = dcs ? e->cuda_overhead.dcs.stream_id : 0;
		break;
	}

	default:
		BUG("unrecognized CUDA event type %d while persisting\n", e->kind);
	}

	return dst->sz;
}

static const struct wpytrace_code_entry *lookup_pytrace_code(const struct wpytrace_code_entry *code_map,
							     u64 code_map_cnt, u64 code_key)
{
	struct wpytrace_code_entry key = { .code_key = code_key };
	return bsearch(&key, code_map, code_map_cnt, sizeof(*code_map), wpytrace_code_entry_cmp);
}

int persist_pytrace_event(struct persist_state *ps, const struct wpytrace_event *e, struct wevent *dst,
			 int host_pid, int ns_pid, const char *proc_name,
			 const struct wpytrace_code_entry *code_map, u64 code_map_cnt,
			 const char *pytrace_strs)
{
	/* resolve the (possibly namespaced) tid to a task */
	struct tid_cache_value *ti = resolve_cuda_host_tid(ps, host_pid, proc_name, ns_pid, e->tid);

	dst->flags = 0;
	dst->task_id = ti->task_id;
	dst->cpu = 0;
	dst->numa_node = 0;
	dst->ts = e->ts;
	dst->sz = WEVENT_SZ(pytrace);
	dst->kind = (e->what == 0) ? EV_PYTRACE_ENTRY : EV_PYTRACE_EXIT;

	const struct wpytrace_code_entry *ce = lookup_pytrace_code(code_map, code_map_cnt, e->code_key);
	if (ce) {
		dst->pytrace.func_name_stroff = persist_stroff(ps, pytrace_strs + ce->func_name_off);
		dst->pytrace.file_name_stroff = persist_stroff(ps, pytrace_strs + ce->file_name_off);
		dst->pytrace.lineno = ce->lineno;
	} else {
		dst->pytrace.func_name_stroff = persist_stroff(ps, "<unknown>");
		dst->pytrace.file_name_stroff = 0;
		dst->pytrace.lineno = 0;
	}

	return dst->sz;
}

static long rf_fwd_key(u32 task_id, s64 seq)
{
	return hash_mix64(task_id) ^ seq;
}

/*
 * Fill in dst's autograd sequence fields; false if the op has none, or its
 * forward op wasn't captured.
 */
static bool persist_rf_seq(struct persist_state *ps, const struct wpytorch_event *e, struct wevent *dst,
			   u64 off, int host_pid, const struct tid_cache_value *ti)
{
	long fwd_task_id = 0, fwd_off;

	/*
	 * Map RecordFunction thread ids to tasks: a forward op's thread is known
	 * from the forward op itself, which merges in before any backward op of
	 * the autograd node it created. If it isn't known, the forward op wasn't
	 * captured and there is nothing to link the backward op to.
	 *
	 * Ops arrive in start time order. Of all the forward ops sharing a
	 * sequence number, the last one to start is the one that created the
	 * autograd node, so each forward op replaces the candidate for its key.
	 * All of them start before the node is created and its backward op can
	 * only start after that, so the first backward op with a matching key
	 * claims the right candidate. That forward op is already written out by
	 * then, so it is flagged later, see rf_link_offs.
	 */
	if (!wpytorch_has_seq(e))
		return false;

	if (e->rf_tid > 0) {
		if (ti->task_id) {
			hashmap__set(ps->rf_tasks, ((u64)host_pid << 32) | (u32)e->rf_tid, ti->task_id, NULL, NULL);
			hashmap__set(ps->rf_fwds, rf_fwd_key(ti->task_id, e->seq_nr), off, NULL, NULL);
		}
	} else {
		if (!hashmap__find(ps->rf_tasks, ((u64)host_pid << 32) | (u32)-e->rf_tid, &fwd_task_id))
			return false;

		if (hashmap__delete(ps->rf_fwds, rf_fwd_key(fwd_task_id, e->seq_nr), NULL, &fwd_off)) {
			if (ps->rf_link_cnt == ps->rf_link_cap) {
				ps->rf_link_cap = ps->rf_link_cap ? ps->rf_link_cap * 2 : 1024;
				ps->rf_link_offs = realloc(ps->rf_link_offs,
							   ps->rf_link_cap * sizeof(*ps->rf_link_offs));
			}
			ps->rf_link_offs[ps->rf_link_cnt++] = fwd_off;
			dst->flags |= WEF_PYTORCH_LINKED;
		}
	}

	dst->rf.fwd_task_id = fwd_task_id;
	dst->rf.seq_nr = e->seq_nr;
	return true;
}

/* walks an ENTRY_EXT record's input stream (see struct wpytorch_wire_ext), sorting its bytes into input payloads */
struct in_split {
	const u8 *p;
	const u8 *end;
	u8 *dst[WPYTORCH_PAYLOAD_SPLITS];	/* where each payload's bytes go, NULL to only count them */
	u16 lens[WPYTORCH_PAYLOAD_SPLITS];
};

static void split_take(struct in_split *s, enum wpytorch_payload payload, size_t n)
{
	n = min(n, s->end - s->p);
	if (s->dst[payload]) {
		memcpy(s->dst[payload], s->p, n);
		s->dst[payload] += n;
	}
	s->lens[payload] += n;
	s->p += n;
}

static u8 split_byte(struct in_split *s, enum wpytorch_payload payload)
{
	u8 b = s->p < s->end ? *s->p : 0;

	split_take(s, payload, 1);
	return b;
}

static u64 split_uvarint(struct in_split *s, enum wpytorch_payload payload)
{
	u64 v = 0;

	for (int shift = 0; shift < 64; shift += 7) {
		u8 b = split_byte(s, payload);

		v |= (u64)(b & 0x7f) << shift;
		if (!(b & 0x80))
			break;
	}
	return v;
}

static void split_shape(struct in_split *s, int rank, enum wpytorch_part parts)
{
	if (!(parts & WPYTORCH_PART_SHAPES))
		return;
	for (int i = 0; i < rank; i++)
		split_uvarint(s, WPYTORCH_PAYLOAD_DIMS);
	for (int i = 0; i < rank; i++)
		split_uvarint(s, WPYTORCH_PAYLOAD_STRIDES);
}

static void split_scalar(struct in_split *s, int kind)
{
	if (kind == WPYTORCH_IN_INT)
		split_uvarint(s, WPYTORCH_PAYLOAD_VALS);
	else
		split_take(s, WPYTORCH_PAYLOAD_VALS, kind == WPYTORCH_IN_DOUBLE ? 8 : 1);
}

static void split_inputs(struct in_split *s, enum wpytorch_part parts)
{
	u64 cnt = split_uvarint(s, WPYTORCH_PAYLOAD_TAGS);

	for (u64 i = 0; i < cnt && s->p < s->end; i++) {
		u8 tag = split_byte(s, WPYTORCH_PAYLOAD_TAGS);
		int kind = tag & 0xf;
		u64 n;

		switch (kind) {
		case WPYTORCH_IN_TENSOR:
			split_shape(s, tag >> 4, parts);
			if (parts & WPYTORCH_PART_TYPES)
				split_take(s, WPYTORCH_PAYLOAD_TYPES, 1);
			break;
		case WPYTORCH_IN_TENSOR_LIST:
			n = split_uvarint(s, WPYTORCH_PAYLOAD_TAGS);
			for (u64 k = 0; k < n && k < WPYTORCH_INPUT_LIST_MAX; k++)
				split_shape(s, split_byte(s, WPYTORCH_PAYLOAD_TAGS), parts);
			break;
		case WPYTORCH_IN_INT:
		case WPYTORCH_IN_DOUBLE:
		case WPYTORCH_IN_BOOL:
			if (parts & WPYTORCH_PART_VALS)
				split_scalar(s, kind);
			break;
		case WPYTORCH_IN_INT_LIST:
		case WPYTORCH_IN_DOUBLE_LIST:
		case WPYTORCH_IN_BOOL_LIST:
			if (!(parts & WPYTORCH_PART_VALS))
				break;
			n = split_uvarint(s, WPYTORCH_PAYLOAD_VALS);
			/* list kinds are their element kinds + 3 */
			for (u64 k = 0; k < n && s->p < s->end; k++)
				split_scalar(s, kind - 3);
			break;
		}
	}
}

/*
 * Converts an ENTRY_EXT record's extension (see struct wpytorch_wire_ext) to
 * the data file's (see struct wpytorch_entry_ext), which is decoded only at
 * emit time, moving comms strings over to the data file's string table.
 * Returns its size with padding.
 */
static size_t persist_pytorch_ext(struct persist_state *ps, const struct wpytorch_wire_ext *x,
				  struct wpytorch_entry_ext *ext, const char *strs)
{
	const void *fixed = x + 1;
	const u8 *in = fixed + wpytorch_ext_fixed_sz(x->parts);
	struct in_split cnt = { .p = in, .end = in + x->inputs_len }, cp = cnt;
	size_t sz;
	u8 *p;

	*ext = (struct wpytorch_entry_ext){ .parts = x->parts };
	p = (u8 *)(ext + 1);
	if (x->parts & WPYTORCH_PART_COMMS) {
		struct wpytorch_comms *c = (void *)p;

		memcpy(c, fixed, sizeof(*c));
		c->coll_name_off = c->coll_name_off ? persist_stroff(ps, strs + c->coll_name_off) : 0;
		c->pg_name_off = c->pg_name_off ? persist_stroff(ps, strs + c->pg_name_off) : 0;
		c->pg_desc_off = c->pg_desc_off ? persist_stroff(ps, strs + c->pg_desc_off) : 0;
		p += sizeof(*c);
	}

	/* payload sizes first, then their bytes */
	split_inputs(&cnt, x->parts);
	for (int i = 0; i < WPYTORCH_PAYLOAD_SPLITS; i++) {
		ext->lens[i] = cnt.lens[i];
		cp.dst[i] = p;
		p += cnt.lens[i];
	}
	split_inputs(&cp, x->parts);

	ext->lens[WPYTORCH_PAYLOAD_SPLITS] = x->splits_len;
	memcpy(p, in + x->inputs_len, x->splits_len);
	p += x->splits_len;

	sz = wpytorch_entry_ext_padded_sz(ext);
	memset(p, 0, (void *)ext + sz - (void *)p);
	return sz;
}

/* off is where dst will be written, relative to the start of events */
int persist_pytorch_event(struct persist_state *ps, const struct wpytorch_event *e, struct wevent *dst,
			  u64 off, int host_pid, int ns_pid, const char *proc_name, const char *strs)
{
	/* resolve the (possibly namespaced) tid to a task */
	struct tid_cache_value *ti = resolve_cuda_host_tid(ps, host_pid, proc_name, ns_pid, e->tid);

	dst->flags = 0;
	dst->task_id = ti->task_id;
	dst->cpu = 0;
	dst->numa_node = 0;
	dst->ts = e->ts;
	dst->sz = WEVENT_RF_SZ;
	dst->kind = (e->what == WPYTORCH_EXIT) ? EV_PYTORCH_EXIT : EV_PYTORCH_ENTRY;
	dst->rf.name_stroff = persist_stroff(ps, wpytorch_event_name(e));
	dst->rf.fwd_task_id = 0;
	dst->rf.seq_nr = 0;

	if (persist_rf_seq(ps, e, dst, off, host_pid, ti))
		dst->sz = WEVENT_RF_SEQ_SZ;

	if (wpytorch_has_ext(e)) {
		dst->flags |= WEF_PYTORCH_EXT;
		dst->sz = WEVENT_RF_SEQ_SZ + persist_pytorch_ext(ps, wpytorch_wire_ext(e), &dst->rf.ext, strs);
	}

	return dst->sz;
}
