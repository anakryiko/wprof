/* SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause) */
/* Copyright (c) 2026 Meta Platforms, Inc. */
#ifndef __INJMGR_H_
#define __INJMGR_H_

#include <stdbool.h>
#include "inj_common.h"		/* enum inj_feature, PYTRACE_SYM_CNT, PYTORCH_SYM_CNT */

#define LIBWPROFINJ_SESSION_TIMEOUT_MS 60000
#define LIBWPROFINJ_SETUP_TIMEOUT_MS 60000
#define LIBWPROFINJ_TEARDOWN_TIMEOUT_MS 60000

struct tracee_state;
struct inj_run_ctx;
struct bpf_state;
struct bpf_program;
struct fr_chunk;

/*
 * Flight-recorder bookkeeping for one feature's event stream of one injectee.
 * wprof creates every chunk file and hands its fd to the tracee, mirroring the
 * tracee's own current/spare pair: `cur` is the chunk being written, `spare` the
 * pre-handed next one. Neither is in the FR priority queue yet (no CHUNK_DONE),
 * so merge reads them directly. On CHUNK_DONE `cur` is the completed chunk: it
 * moves to the FR thread, `spare` becomes `cur`, and a fresh spare is handed out.
 */
struct inj_fr_stream {
	int next_seq;			/* sequence number for the next chunk file */
	struct fr_chunk *cur;		/* chunk the tracee is currently writing */
	struct fr_chunk *spare;		/* pre-handed next chunk, or NULL */
};

/* Injectee lifecycle states, shared across features and persisted as stat values. */
enum injectee_state {
	INJECTEE_UNINIT,
	INJECTEE_INJECTED,
	INJECTEE_PENDING,
	INJECTEE_ACTIVE,
	INJECTEE_INACTIVE,
	INJECTEE_SETUP_TIMEOUT,
	INJECTEE_SETUP_FAILED,
	INJECTEE_IGNORED,
	INJECTEE_DIED,			/* exited/crashed mid-session (UDS EOF) */
	INJECTEE_SHUTDOWN_TIMEOUT,
	INJECTEE_SHUTDOWN_FAILED,
};

static inline const char *injectee_state_str(enum injectee_state state)
{
	switch (state) {
	case INJECTEE_UNINIT: return "UNINIT";
	case INJECTEE_INJECTED: return "INJECTED";
	case INJECTEE_PENDING: return "PENDING";
	case INJECTEE_ACTIVE: return "ACTIVE";
	case INJECTEE_INACTIVE: return "INACTIVE";
	case INJECTEE_SETUP_TIMEOUT: return "SETUP_TIMEOUT";
	case INJECTEE_SETUP_FAILED: return "SETUP_FAILED";
	case INJECTEE_IGNORED: return "IGNORED";
	case INJECTEE_DIED: return "DIED";
	case INJECTEE_SHUTDOWN_TIMEOUT: return "SHUTDOWN_TIMEOUT";
	case INJECTEE_SHUTDOWN_FAILED: return "SHUTDOWN_FAILED";
	default: return "???";
	}
}

/*
 * One injectee: a process we inject libwprofinj.so into exactly once, even when
 * several features (CUDA, PyTrace, PyTorch) are captured from it. Each feature
 * multiplexes its own session over the one shared UDS / run_ctx. The low-level
 * ptrace injection state lives behind the opaque struct tracee_state.
 */
struct injectee {
	int pid;
	int ns_pid;
	const char *proc_name;

	struct tracee_state *tracee;
	int uds_fd;
	struct inj_run_ctx *ctx;
	int lib_fd;			/* libwprofinj.so memfd, for USDT attach */
	int log_fd;
	char *log_path;

	enum injectee_state state;
	enum inj_feature detect_feats;	/* detected on the process */
	enum inj_feature avail_feats;	/* reached FEAT_READY */
	bool force_cuda;		/* nvidia-smi/explicit: skip the CUPTI-present check */

	int cuda_events_fd;		/* headerless event dump */
	char *cuda_events_path;
	int cuda_respool_fd;		/* resource pool (header + strs) */
	char *cuda_respool_path;

	int py_version_minor;
	unsigned long py_sym_addrs[PYTRACE_SYM_CNT];
	int pytrace_events_fd;		/* headerless event dump */
	char *pytrace_events_path;
	int pytrace_respool_fd;		/* resource pool (header + code map + strs) */
	char *pytrace_respool_path;

	unsigned long pytorch_sym_addrs[PYTORCH_SYM_CNT];
	int pytorch_events_fd;		/* headerless event dump */
	char *pytorch_events_path;
	int pytorch_respool_fd;		/* resource pool (header + strs) */
	char *pytorch_respool_path;

	/* flight-recorder mode only: per-feature chunk-handoff state */
	struct inj_fr_stream cuda_fr;
	struct inj_fr_stream pytrace_fr;
	struct inj_fr_stream pytorch_fr;

	/* selected env vars snapshotted at attach, persisted as WEXTRA_PROC_META */
	char *meta_strs;		/* meta_kv_cnt pairs of NUL-terminated key,value */
	u32 meta_strs_sz;
	u32 meta_kv_cnt;
};

const char *inj_proc_str(int pid, int ns_pid, const char *name);
const char *injectee_str(const struct injectee *inj);

/*
 * Process one readiness event on an active injectee's UDS (main epoll loop).
 * Returns true if the injectee died (UDS EOF/error) — the caller then drops its
 * fd from the watch set; the session and other injectees carry on regardless.
 */
bool injmgr_handle_uds(int injectee_idx);

int injmgr_setup(int workdir_fd);	/* enumerate, detect, inject once per PID */
int injmgr_prepare(int workdir_fd, long sess_timeout_ms);
int injmgr_activate(long sess_start_ts, long sess_end_ts);
int injmgr_attach_usdts(struct bpf_state *st, struct bpf_program *prog);
void injmgr_deactivate(void);
void injmgr_retract(void);
void injmgr_teardown(void);

/*
 * Per-feature detection (cuda.c / pytrace.c): inspect a candidate PID and report
 * whether the feature applies, resolving any host-side symbols the lib needs.
 * pytrace_detect doubles as the "is Python" gate that pytorch_detect depends on.
 */
bool cuda_detect(int pid, bool force);
bool pytrace_detect(int pid, int *out_py_minor, unsigned long *out_py_sym_addrs);
bool pytorch_detect(int pid, unsigned long *out_pytorch_sym_addrs);

#endif /* __INJMGR_H_ */
