/* SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause) */
/* Copyright (c) 2026 Meta Platforms, Inc. */
#ifndef __PERSIST_H_
#define __PERSIST_H_

#include "wprof_types.h"
#include "wprof.h"
#include "cuda_data.h"
#include "pytrace_data.h"
#include "pytorch_data.h"
#include "wevent.h"
#include "pmu.h"

struct strset;
struct blobset;
struct hashmap;

struct thread_table {
	struct hashmap *lookup;		/* hash(tid, pid, comm, pcomm) -> task_id */
	struct wevent_task *entries;
	u32 count;
	u32 capacity;
};

struct pmu_vals_table {
	FILE *dump;			/* file-backed storage for PMU values */
	u32 count;
	int real_pmu_cnt;		/* number of real PMU counters per entry */
};

struct persist_state {
	struct strset *strs;
	struct blobset *blobs;
	struct thread_table threads;
	struct pmu_vals_table pmu_vals;
	struct wevent_pmu_def *pmu_defs;	/* counted reals + derived, then sampled-only events */
	int pmu_def_total_cnt;
	struct hashmap *tid_cache;	/* (host_pid, ns_tid) -> tid_cache_value for CUDA TID resolution */
	struct hashmap *thread_states;	/* host TID -> per-thread persist state (task_id + cuda corr/stack) */
	struct hashmap *rf_tasks;	/* (host_pid, RecordFunction thread id) -> task_id */
	struct hashmap *rf_fwds;	/* (task_id, seq_nr) -> offset of the latest forward op */
	struct hashmap *rf_comms;	/* task_id -> op args stroff of its open record_param_comms */
	struct hashmap *comms_corrs;	/* (host_pid, CUDA corr_id) -> op args stroff of the launching collective */
	u64 *rf_link_offs;		/* linked forward ops, to be flagged once written out */
	int rf_link_cnt, rf_link_cap;
};

int persist_state_init(struct persist_state *ps, int pmu_cnt);
void persist_state_free(struct persist_state *ps);

int persist_task_id(struct persist_state *ps, const struct wprof_thread *task);
int persist_pmu_vals_id(struct persist_state *ps, const struct pmu_val *vals);
int persist_stroff(struct persist_state *ps, const char *str);
int persist_bloboff(struct persist_state *ps, const void *data, size_t len, size_t align);
int persist_add_pmu_def(struct persist_state *ps, const struct pmu_event *ev);
void persist_task_infos(struct persist_state *ps, const struct wprof_event *e);
int persist_bpf_event(struct persist_state *ps, const struct wprof_event *e, struct wevent *dst);
int persist_cuda_event(struct persist_state *ps, const struct wcuda_event *e, struct wevent *dst,
		       int host_pid, const char *proc_name, const char *cuda_strs);
int persist_pytrace_event(struct persist_state *ps, const struct wpytrace_event *e, struct wevent *dst,
			 int host_pid, int ns_pid, const char *proc_name,
			 const struct wpytrace_code_entry *code_map, u64 code_map_cnt,
			 const char *pytrace_strs);
int persist_pytorch_event(struct persist_state *ps, const struct wpytorch_event *e, struct wevent *dst,
			  u64 off, int host_pid, int ns_pid, const char *proc_name, const char *strs,
			  const char *args_strs);

#endif /* __PERSIST_H_ */
