// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
// Copyright (c) 2026 Meta Platforms, Inc.
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <unistd.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdatomic.h>

#include "injmgr.h"
#include "proc.h"
#include "env.h"
#include "flightrec.h"
#include "sys.h"
#include "inj_common.h"
#include "inject.h"
#include "bpf_utils.h"

#define LIBWPROFINJ_LOG_PATH_FMT "wprofinj-log.%d.%d.log"
#define LIBWPROFINJ_CUDA_EVENTS_PATH_FMT "wprofinj-cuda.%d.%d.events"
#define LIBWPROFINJ_CUDA_RESPOOL_PATH_FMT "wprofinj-cuda.%d.%d.respool"
#define LIBWPROFINJ_PYTRACE_EVENTS_PATH_FMT "wprofinj-pytrace.%d.%d.events"
#define LIBWPROFINJ_PYTRACE_RESPOOL_PATH_FMT "wprofinj-pytrace.%d.%d.respool"
#define LIBWPROFINJ_PYTORCH_EVENTS_PATH_FMT "wprofinj-pytorch.%d.%d.events"
#define LIBWPROFINJ_PYTORCH_RESPOOL_PATH_FMT "wprofinj-pytorch.%d.%d.respool"

/* Flight-recorder rotated chunk files (per feature, sequence-numbered). */
#define LIBWPROFINJ_CUDA_CHUNK_PATH_FMT "wprofinj-cuda.%d.%d.%03d.chunk"
#define LIBWPROFINJ_PYTRACE_CHUNK_PATH_FMT "wprofinj-pytrace.%d.%d.%03d.chunk"
#define LIBWPROFINJ_PYTORCH_CHUNK_PATH_FMT "wprofinj-pytorch.%d.%d.%03d.chunk"

/* Upper bound on injection worker threads; injection is ptrace/IO-bound. */
#define INJMGR_MAX_WORKERS 8

const char *inj_proc_str(int pid, int ns_pid, const char *name)
{
	static __thread char buf[128];

	if (pid == ns_pid)
		snprintf(buf, sizeof(buf), "PID %d (%s)", pid, name);
	else
		snprintf(buf, sizeof(buf), "PID %d=%d (%s)", pid, ns_pid, name);

	return buf;
}

const char *injectee_str(const struct injectee *inj)
{
	return inj_proc_str(inj->pid, inj->ns_pid, inj->proc_name);
}

static const char *inj_feat_str(enum inj_feature feats)
{
	static __thread char buf[32];
	int n = 0;

	buf[0] = '\0';
	if (feats & INJ_FEAT_CUDA)
		n += snprintf(buf + n, sizeof(buf) - n, "%sCUDA", buf[0] ? "+" : "");
	if (feats & INJ_FEAT_PYTRACE)
		n += snprintf(buf + n, sizeof(buf) - n, "%sPyTrace", buf[0] ? "+" : "");
	if (feats & INJ_FEAT_PYTORCH)
		n += snprintf(buf + n, sizeof(buf) - n, "%sPyTorch", buf[0] ? "+" : "");

	return buf[0] ? buf : "none";
}

/*
 * Candidate PID set built during enumeration. Each PID records which features
 * we intend to probe for (the union across discovery sources), so /proc is
 * scanned once even when several features use PROC discovery.
 */
struct inj_cand {
	int pid;
	enum inj_feature intents;
	bool force_cuda;
};

static struct inj_cand *inj_cands;
static int inj_cand_cnt;

static void injmgr_add_candidate(int pid, enum inj_feature intent, bool force_cuda)
{
	for (int i = 0; i < inj_cand_cnt; i++) {
		if (inj_cands[i].pid != pid)
			continue;
		inj_cands[i].intents |= intent;
		inj_cands[i].force_cuda |= force_cuda;
		return;
	}

	inj_cands = realloc(inj_cands, (inj_cand_cnt + 1) * sizeof(*inj_cands));
	inj_cands[inj_cand_cnt].pid = pid;
	inj_cands[inj_cand_cnt].intents = intent;
	inj_cands[inj_cand_cnt].force_cuda = force_cuda;
	inj_cand_cnt++;
}

static bool injmgr_cuda_uses_proc(void)    { return env.cuda_discovery == CUDA_DISCOVER_PROC; }
static bool injmgr_cuda_uses_smi(void)     { return env.cuda_discovery == CUDA_DISCOVER_SMI; }
static bool injmgr_pytrace_uses_proc(void) { return env.capture_pytrace == TRUE && env.pytrace_discovery == PYTRACE_DISCOVER_PROC; }
static bool injmgr_pytrace_uses_smi(void)  { return env.capture_pytrace == TRUE && env.pytrace_discovery == PYTRACE_DISCOVER_NV_SMI; }
static bool injmgr_pytorch_uses_proc(void) { return env.capture_pytorch == TRUE && env.pytorch_discovery == PYTRACE_DISCOVER_PROC; }
static bool injmgr_pytorch_uses_smi(void)  { return env.capture_pytorch == TRUE && env.pytorch_discovery == PYTRACE_DISCOVER_NV_SMI; }

static void injmgr_enumerate_candidates(void)
{
	enum inj_feature proc_intents = (injmgr_cuda_uses_proc() ? INJ_FEAT_CUDA : 0) |
					(injmgr_pytrace_uses_proc() ? INJ_FEAT_PYTRACE : 0) |
					(injmgr_pytorch_uses_proc() ? INJ_FEAT_PYTORCH : 0);
	enum inj_feature smi_intents = (injmgr_cuda_uses_smi() ? INJ_FEAT_CUDA : 0) |
				       (injmgr_pytrace_uses_smi() ? INJ_FEAT_PYTRACE : 0) |
				       (injmgr_pytorch_uses_smi() ? INJ_FEAT_PYTORCH : 0);

	if (proc_intents) {
		int *pidp;
		wprof_for_each(proc, pidp)
			injmgr_add_candidate(*pidp, proc_intents, false);
	}

	if (smi_intents) {
		vprintf("Using nvidia-smi to find processes for %s...\n", inj_feat_str(smi_intents));
		int *pidp;
		wprof_for_each(gpu_pid, pidp) {
			/* nvidia-smi/explicit CUDA forces past the CUPTI-present check */
			injmgr_add_candidate(*pidp, smi_intents, smi_intents & INJ_FEAT_CUDA);
		}
	}

	for (int i = 0; i < env.cuda_pid_cnt; i++)
		injmgr_add_candidate(env.cuda_pids[i], INJ_FEAT_CUDA, true);
	for (int i = 0; i < env.pytrace_pid_cnt; i++)
		injmgr_add_candidate(env.pytrace_pids[i], INJ_FEAT_PYTRACE, false);
	for (int i = 0; i < env.pytorch_pid_cnt; i++)
		injmgr_add_candidate(env.pytorch_pids[i], INJ_FEAT_PYTORCH, false);
}

/*
 * Environment variables snapshotted per injectee and persisted as
 * WEXTRA_PROC_META. A strict allowlist: distributed-training rank identity and
 * MAST/Tupperware job identity, so cross-rank joins and fleet attribution don't
 * have to be derived in post-processing. No secrets are captured.
 */
static const char * const proc_meta_env_allow[] = {
	"RANK", "LOCAL_RANK", "GROUP_RANK", "ROLE_RANK",
	"WORLD_SIZE", "LOCAL_WORLD_SIZE", "GROUP_WORLD_SIZE",
	"MAST_HPC_JOB_NAME", "MAST_HPC_JOB_VERSION", "MAST_HPC_TASK_GROUP_NAME",
	"MAST_HPC_TASK_GROUP_SIZE", "MAST_HPC_ATTEMPT_INDEX",
	"TW_TASK_ID", "TW_JOB_NAME", "TW_JOB_CLUSTER", "TW_JOB_USER",
	"TW_TASK_NAME", "TW_HANDLE",
};

static bool proc_meta_key_allowed(const char *key, size_t key_len)
{
	for (size_t i = 0; i < ARRAY_SIZE(proc_meta_env_allow); i++) {
		if (strlen(proc_meta_env_allow[i]) == key_len &&
		    memcmp(proc_meta_env_allow[i], key, key_len) == 0)
			return true;
	}
	return false;
}

/* Read /proc/<pid>/environ (NUL-separated KEY=VALUE) and keep the allowlisted
 * entries as packed "KEY\0VALUE\0" pairs in the injectee. Best-effort. */
static void injmgr_capture_proc_meta(struct injectee *inj)
{
	char path[32];
	char *env_buf = NULL, *meta = NULL;
	size_t env_sz = 0, env_cap = 0, meta_sz = 0;
	u32 kv_cnt = 0;
	int fd;

	snprintf(path, sizeof(path), "/proc/%d/environ", inj->pid);
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return;

	for (;;) {
		if (env_sz == env_cap) {
			if (env_cap >= (1u << 20))	/* 1 MiB cap */
				break;
			env_cap = env_cap ? env_cap * 2 : 65536;
			env_buf = realloc(env_buf, env_cap);
		}
		ssize_t n = read(fd, env_buf + env_sz, env_cap - env_sz);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		if (n == 0)
			break;
		env_sz += n;
	}
	close(fd);

	for (size_t off = 0; off < env_sz; ) {
		const char *entry = env_buf + off;
		size_t rem = env_sz - off, len = strnlen(entry, rem);
		const char *eq, *val;
		size_t key_len, val_len, add;

		if (len == rem)		/* truncated trailing entry, no NUL */
			break;
		off += len + 1;

		eq = memchr(entry, '=', len);
		if (!eq)
			continue;
		key_len = eq - entry;
		if (!proc_meta_key_allowed(entry, key_len))
			continue;

		val = eq + 1;
		val_len = len - key_len - 1;
		add = key_len + 1 + val_len + 1;
		meta = realloc(meta, meta_sz + add);
		memcpy(meta + meta_sz, entry, key_len);
		meta[meta_sz + key_len] = '\0';
		memcpy(meta + meta_sz + key_len + 1, val, val_len);
		meta[meta_sz + key_len + 1 + val_len] = '\0';
		meta_sz += add;
		kv_cnt++;
	}
	free(env_buf);

	if (kv_cnt == 0) {
		free(meta);
		return;
	}

	inj->meta_strs = meta;
	inj->meta_strs_sz = meta_sz;
	inj->meta_kv_cnt = kv_cnt;
	vprintf("Captured %u metadata env var(s) for PID %d\n", kv_cnt, inj->pid);
}

static struct injectee *injmgr_add_injectee(struct tracee_state *tracee)
{
	const struct tracee_info *info = tracee_info(tracee);
	struct injectee *inj;

	env.injectees = realloc(env.injectees, (env.injectee_cnt + 1) * sizeof(*env.injectees));
	inj = &env.injectees[env.injectee_cnt];
	memset(inj, 0, sizeof(*inj));

	inj->pid = info->pid;
	inj->ns_pid = info->ns_pid;
	inj->proc_name = info->name;
	inj->uds_fd = info->uds_fd;
	inj->tracee = tracee;
	inj->ctx = info->run_ctx;
	inj->lib_fd = info->lib_fd;
	inj->log_fd = -1;
	inj->cuda_events_fd = -1;
	inj->cuda_respool_fd = -1;
	inj->pytrace_events_fd = -1;
	inj->pytrace_respool_fd = -1;
	inj->pytorch_events_fd = -1;
	inj->pytorch_respool_fd = -1;

	injmgr_capture_proc_meta(inj);

	env.injectee_cnt++;
	return inj;
}

struct inj_detect_info {
	int py_version_minor;
	unsigned long py_sym_addrs[PYTRACE_SYM_CNT];
	unsigned long pytorch_sym_addrs[PYTORCH_SYM_CNT];
};

/* One worker's outcome for a candidate, folded into env.injectees serially. */
struct inj_result {
	int err;			/* <0: injection failed */
	bool created;			/* an injectee was produced (features detected) */
	struct tracee_state *tracee;
	int log_fd;
	char *log_path;
	enum inj_feature feats;
	bool force_cuda;
	struct inj_detect_info info;
};

static enum inj_feature injmgr_detect_feats(const struct inj_cand *c, struct inj_detect_info *d)
{
	enum inj_feature feats = 0;

	if ((c->intents & INJ_FEAT_CUDA) && cuda_detect(c->pid, c->force_cuda))
		feats |= INJ_FEAT_CUDA;

	/* PyTrace and PyTorch both require the process to be Python. */
	if (c->intents & (INJ_FEAT_PYTRACE | INJ_FEAT_PYTORCH)) {
		if (pytrace_detect(c->pid, &d->py_version_minor, d->py_sym_addrs)) {
			if (c->intents & INJ_FEAT_PYTRACE)
				feats |= INJ_FEAT_PYTRACE;
			if ((c->intents & INJ_FEAT_PYTORCH) && pytorch_detect(c->pid, d->pytorch_sym_addrs))
				feats |= INJ_FEAT_PYTORCH;
		}
	}

	return feats;
}

/*
 * Detect + inject one candidate, recording the outcome in *res. Runs on a
 * worker thread, so it must not touch env.injectees (or any shared state beyond
 * thread-safe helpers); the result is folded into env.injectees serially later.
 */
static void injmgr_inject(const struct inj_cand *c, int workdir_fd, struct inj_result *res)
{
	struct inj_detect_info d = {};
	enum inj_feature feats = injmgr_detect_feats(c, &d);
	if (!feats)
		return;

	const char *who = inj_proc_str(c->pid, ns_tid_by_host_tid(c->pid, c->pid), proc_name(c->pid));
	vprintf("%s uses %s, injecting...\n", who, inj_feat_str(feats));

	char log_path[512];
	snprintf(log_path, sizeof(log_path), LIBWPROFINJ_LOG_PATH_FMT, getpid(), c->pid);
	int log_fd = openat(workdir_fd, log_path, O_RDWR | O_CREAT | O_CLOEXEC, 0644);
	if (log_fd < 0) {
		res->err = -errno;
		eprintf("Failed to create %s log file at '%s': %d\n", who, log_path, res->err);
		return;
	}

	struct tracee_state *tracee = tracee_inject(c->pid);
	if (!tracee) {
		res->err = -errno;
		close(log_fd);
		eprintf("PTRACE injection failed for %s: %d\n", who, res->err);
		return;
	}

	/* request libwprofinj-side USDTs to be triggered if we need stack traces */
	bool use_usdts = (feats & INJ_FEAT_CUDA) && (env.requested_stack_traces & ST_CUDA);
	int err = tracee_handshake(tracee, log_fd, use_usdts);
	if (err) {
		eprintf("Injection handshake with %s failed: %d\n", who, err);
		close(log_fd);
		int rerr = tracee_retract(tracee);
		if (rerr)
			eprintf("PTRACE retraction failed for %s: %d\n", who, rerr);
		else
			tracee_free(tracee);
		res->err = err;
		return;
	}

	/* handshake transfers UDS FD ownership to us; record it for serial collection */
	res->created = true;
	res->tracee = tracee;
	res->log_fd = log_fd;
	res->log_path = strdup(log_path);
	res->feats = feats;
	res->force_cuda = c->force_cuda;
	res->info = d;
}

/* Shared state for the injection worker pool. */
struct injmgr_pool {
	int workdir_fd;
	atomic_int next;		/* next candidate index to claim */
	struct inj_result *results;
};

static void *injmgr_worker(void *arg)
{
	struct injmgr_pool *pool = arg;
	int i;

	while ((i = atomic_fetch_add(&pool->next, 1)) < inj_cand_cnt)
		injmgr_inject(&inj_cands[i], pool->workdir_fd, &pool->results[i]);

	return NULL;
}

int injmgr_setup(int workdir_fd)
{
	injmgr_enumerate_candidates();
	if (inj_cand_cnt == 0)
		return 0;

	/*
	 * Detection and ptrace injection are independent per candidate and
	 * dominated by per-process I/O and ptrace round-trips, so run them over a
	 * small worker pool. Each worker fills its own results[] slot and never
	 * touches env.injectees; the results are folded in serially afterwards.
	 */
	struct inj_result *results = calloc(inj_cand_cnt, sizeof(*results));
	int worker_cnt = min(inj_cand_cnt, INJMGR_MAX_WORKERS);
	struct injmgr_pool pool = { .workdir_fd = workdir_fd, .next = 0, .results = results };

	vprintf("Injecting into %d process%s using %d worker%s...\n",
		inj_cand_cnt, inj_cand_cnt > 1 ? "es" : "",
		worker_cnt, worker_cnt > 1 ? "s" : "");

	/* Spawn worker_cnt-1 helpers; the calling thread is a worker too. */
	pthread_t threads[INJMGR_MAX_WORKERS];
	int spawned = 0;
	for (int t = 0; t < worker_cnt - 1; t++) {
		if (pthread_create(&threads[spawned], NULL, injmgr_worker, &pool) == 0)
			spawned++;
	}
	injmgr_worker(&pool);
	for (int t = 0; t < spawned; t++)
		pthread_join(threads[t], NULL);

	/* Fold results into env.injectees in candidate order (single-threaded). */
	for (int i = 0; i < inj_cand_cnt; i++) {
		struct inj_result *res = &results[i];

		if (res->err) {
			eprintf("Injection into PID %d (%s) failed: %d (skipping...)\n",
				inj_cands[i].pid, proc_name(inj_cands[i].pid), res->err);
			continue;
		}
		if (!res->created)
			continue;

		struct injectee *inj = injmgr_add_injectee(res->tracee);
		inj->log_fd = res->log_fd;
		inj->log_path = res->log_path;
		inj->detect_feats = res->feats;
		inj->force_cuda = res->force_cuda;
		inj->py_version_minor = res->info.py_version_minor;
		memcpy(inj->py_sym_addrs, res->info.py_sym_addrs, sizeof(inj->py_sym_addrs));
		memcpy(inj->pytorch_sym_addrs, res->info.pytorch_sym_addrs, sizeof(inj->pytorch_sym_addrs));
		inj->state = INJECTEE_INJECTED;
	}

	free(results);
	free(inj_cands);
	inj_cands = NULL;
	inj_cand_cnt = 0;

	return 0;
}

/* One feature's dump plumbing, resolved from an inj_feature for the chunk protocol. */
struct inj_feat_dump {
	struct inj_fr_stream *fr;
	enum fr_chunk_src src;
	const char *chunk_fmt;		/* chunk filename template, per feature */
	int *events_fd;			/* the *_SETUP event fd/path (chunk 0 in FR mode) */
	char **events_path;
};

static struct inj_feat_dump injmgr_feat_dump(struct injectee *inj, enum inj_feature feat)
{
	switch (feat) {
	case INJ_FEAT_CUDA:
		return (struct inj_feat_dump){ &inj->cuda_fr, FR_SRC_CUDA, LIBWPROFINJ_CUDA_CHUNK_PATH_FMT,
					       &inj->cuda_events_fd, &inj->cuda_events_path };
	case INJ_FEAT_PYTRACE:
		return (struct inj_feat_dump){ &inj->pytrace_fr, FR_SRC_PYTRACE, LIBWPROFINJ_PYTRACE_CHUNK_PATH_FMT,
					       &inj->pytrace_events_fd, &inj->pytrace_events_path };
	case INJ_FEAT_PYTORCH:
		return (struct inj_feat_dump){ &inj->pytorch_fr, FR_SRC_PYTORCH, LIBWPROFINJ_PYTORCH_CHUNK_PATH_FMT,
					       &inj->pytorch_events_fd, &inj->pytorch_events_path };
	}
	BUG("unknown injectee feature %d\n", feat);
}

/*
 * FR mode: create the tracee's next spare chunk file, hand its fd over (CHUNK_FD),
 * and record it as an fr_chunk. wprof owns the file exactly like a BPF chunk -- it
 * stores the path (for reporting, eviction, and reopen-at-merge) but never writes
 * it (f stays NULL; the tracee writes through its SCM_RIGHTS copy), so wprof closes
 * its own fd once handed off. Returns the chunk, or NULL on error (the tracee then
 * keeps writing its current chunk, never blocking).
 */
static struct fr_chunk *injmgr_hand_spare(struct injectee *inj, enum inj_feature feat, int injectee_idx)
{
	struct inj_feat_dump d = injmgr_feat_dump(inj, feat);
	int seq = d.fr->next_seq;
	char name[512], path[PATH_MAX];
	snprintf(name, sizeof(name), d.chunk_fmt, getpid(), inj->pid, seq);
	snprintf(path, sizeof(path), "%s/%s", fr_workdir(), name);

	int fd = open(path, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
	if (fd < 0) {
		eprintf("Failed to create chunk '%s' for %s: %d\n", path, injectee_str(inj), -errno);
		return NULL;
	}

	struct inj_msg msg = { .kind = INJ_MSG_CHUNK_FD, .chunk_fd = { .feature = feat } };
	int err = uds_send_data(inj->uds_fd, &msg, sizeof(msg), &fd, 1);
	close(fd);	/* the tracee holds its own copy; wprof reopens the chunk by path at merge */
	if (err < 0) {
		eprintf("Failed to send CHUNK_FD (%s) to %s: %d\n",
			inj_feature_str(feat), injectee_str(inj), err);
		unlink(path);
		return NULL;
	}

	struct fr_chunk *c = calloc(1, sizeof(*c));
	c->src = d.src;
	c->src_idx = injectee_idx;
	c->seq = seq;
	c->path = strdup(path);
	/* f == NULL: the tracee is the writer; stats arrive via CHUNK_DONE */

	d.fr->next_seq = seq + 1;
	return c;
}

/*
 * FR mode: adopt the *_SETUP event file as chunk 0 of the stream and prime the
 * first spare. Chunk 0 is a normal on-disk chunk like the spares: wprof keeps its
 * path (from the *_SETUP name) and drops its events_fd (the tracee keeps writing
 * its copy; merge reopens by path).
 */
static int injmgr_fr_arm(struct injectee *inj, enum inj_feature feat, int injectee_idx)
{
	struct inj_feat_dump d = injmgr_feat_dump(inj, feat);
	struct fr_chunk *c = calloc(1, sizeof(*c));

	c->src = d.src;
	c->src_idx = injectee_idx;
	c->seq = 0;
	char full[PATH_MAX];
	snprintf(full, sizeof(full), "%s/%s", fr_workdir(), *d.events_path);
	c->path = strdup(full);
	/* f == NULL: wprof only reads chunk 0 (at merge); the tracee wrote it */

	zclose(*d.events_fd);		/* wprof reopens by path at merge, like every other chunk */
	free(*d.events_path);
	*d.events_path = NULL;		/* the stream's chunk owns the path now */

	d.fr->cur = c;
	d.fr->next_seq = 1;

	d.fr->spare = injmgr_hand_spare(inj, feat, injectee_idx);	/* prime the first spare */
	return d.fr->spare ? 0 : -EIO;
}

/* Free one feature stream's outstanding chunks (cur + spare); files go with the workdir. */
static void injmgr_fr_stream_free(struct inj_fr_stream *s)
{
	struct fr_chunk *chunks[] = { s->cur, s->spare };

	for (int i = 0; i < ARRAY_SIZE(chunks); i++) {
		struct fr_chunk *c = chunks[i];
		if (!c)
			continue;
		free(c->path);
		free(c);
	}
	s->cur = s->spare = NULL;
}

static int injmgr_send_cuda_setup(struct injectee *inj, int workdir_fd)
{
	char events_path[512], respool_path[512];
	int events_fd, respool_fd, err;

	snprintf(events_path, sizeof(events_path), LIBWPROFINJ_CUDA_EVENTS_PATH_FMT, getpid(), inj->pid);
	snprintf(respool_path, sizeof(respool_path), LIBWPROFINJ_CUDA_RESPOOL_PATH_FMT, getpid(), inj->pid);

	events_fd = openat(workdir_fd, events_path, O_RDWR | O_CREAT | O_CLOEXEC, 0644);
	if (events_fd < 0) {
		err = -errno;
		eprintf("Failed to create CUDA event dump for %s at '%s': %d\n", injectee_str(inj), events_path, err);
		return err;
	}
	respool_fd = openat(workdir_fd, respool_path, O_RDWR | O_CREAT | O_CLOEXEC, 0644);
	if (respool_fd < 0) {
		err = -errno;
		eprintf("Failed to create CUDA resource pool for %s at '%s': %d\n", injectee_str(inj), respool_path, err);
		close(events_fd);
		return err;
	}

	/* fds[0] = headerless event dump, fds[1] = resource pool */
	int fds[2] = { events_fd, respool_fd };
	struct inj_msg msg = { .kind = INJ_MSG_CUDA_SETUP };
	err = uds_send_data(inj->uds_fd, &msg, sizeof(msg), fds, 2);
	if (err < 0) {
		eprintf("Failed to send CUDA_SETUP to %s: %d\n", injectee_str(inj), err);
		close(events_fd);
		close(respool_fd);
		return err;
	}

	inj->cuda_events_fd = events_fd;
	inj->cuda_events_path = strdup(events_path);
	inj->cuda_respool_fd = respool_fd;
	inj->cuda_respool_path = strdup(respool_path);
	return 0;
}

static int injmgr_send_pytrace_setup(struct injectee *inj, int workdir_fd)
{
	char events_path[512], respool_path[512];
	int events_fd, respool_fd, err;

	snprintf(events_path, sizeof(events_path), LIBWPROFINJ_PYTRACE_EVENTS_PATH_FMT, getpid(), inj->pid);
	snprintf(respool_path, sizeof(respool_path), LIBWPROFINJ_PYTRACE_RESPOOL_PATH_FMT, getpid(), inj->pid);

	events_fd = openat(workdir_fd, events_path, O_RDWR | O_CREAT | O_CLOEXEC, 0644);
	if (events_fd < 0) {
		err = -errno;
		eprintf("Failed to create PyTrace event dump for %s at '%s': %d\n", injectee_str(inj), events_path, err);
		return err;
	}
	respool_fd = openat(workdir_fd, respool_path, O_RDWR | O_CREAT | O_CLOEXEC, 0644);
	if (respool_fd < 0) {
		err = -errno;
		eprintf("Failed to create PyTrace resource pool for %s at '%s': %d\n", injectee_str(inj), respool_path, err);
		close(events_fd);
		return err;
	}

	/* fds[0] = headerless event dump, fds[1] = resource pool */
	int fds[2] = { events_fd, respool_fd };
	struct inj_msg msg = {
		.kind = INJ_MSG_PYTRACE_SETUP,
		.pytrace_setup = { .py_version_minor = inj->py_version_minor },
	};
	memcpy(msg.pytrace_setup.sym_addrs, inj->py_sym_addrs, sizeof(inj->py_sym_addrs));
	err = uds_send_data(inj->uds_fd, &msg, sizeof(msg), fds, 2);
	if (err < 0) {
		eprintf("Failed to send PYTRACE_SETUP to %s: %d\n", injectee_str(inj), err);
		close(events_fd);
		close(respool_fd);
		return err;
	}

	inj->pytrace_events_fd = events_fd;
	inj->pytrace_events_path = strdup(events_path);
	inj->pytrace_respool_fd = respool_fd;
	inj->pytrace_respool_path = strdup(respool_path);
	return 0;
}

static int injmgr_send_pytorch_setup(struct injectee *inj, int workdir_fd)
{
	char events_path[512], respool_path[512];
	int events_fd, respool_fd, err;

	snprintf(events_path, sizeof(events_path), LIBWPROFINJ_PYTORCH_EVENTS_PATH_FMT, getpid(), inj->pid);
	snprintf(respool_path, sizeof(respool_path), LIBWPROFINJ_PYTORCH_RESPOOL_PATH_FMT, getpid(), inj->pid);

	events_fd = openat(workdir_fd, events_path, O_RDWR | O_CREAT | O_CLOEXEC, 0644);
	if (events_fd < 0) {
		err = -errno;
		eprintf("Failed to create PyTorch event dump for %s at '%s': %d\n", injectee_str(inj), events_path, err);
		return err;
	}
	respool_fd = openat(workdir_fd, respool_path, O_RDWR | O_CREAT | O_CLOEXEC, 0644);
	if (respool_fd < 0) {
		err = -errno;
		eprintf("Failed to create PyTorch resource pool for %s at '%s': %d\n", injectee_str(inj), respool_path, err);
		close(events_fd);
		return err;
	}

	/* fds[0] = headerless event dump, fds[1] = resource pool */
	int fds[2] = { events_fd, respool_fd };
	struct inj_msg msg = { .kind = INJ_MSG_PYTORCH_SETUP };
	memcpy(msg.pytorch_setup.pytorch_sym_addrs, inj->pytorch_sym_addrs, sizeof(inj->pytorch_sym_addrs));
	if (env.capture_torch_shapes == TRUE)
		msg.pytorch_setup.flags |= WPYTORCH_CAPTURE_SHAPES;
	if (env.capture_torch_comms == TRUE)
		msg.pytorch_setup.flags |= WPYTORCH_CAPTURE_COMMS;
	err = uds_send_data(inj->uds_fd, &msg, sizeof(msg), fds, 2);
	if (err < 0) {
		eprintf("Failed to send PYTORCH_SETUP to %s: %d\n", injectee_str(inj), err);
		close(events_fd);
		close(respool_fd);
		return err;
	}

	inj->pytorch_events_fd = events_fd;
	inj->pytorch_events_path = strdup(events_path);
	inj->pytorch_respool_fd = respool_fd;
	inj->pytorch_respool_path = strdup(respool_path);
	return 0;
}

int injmgr_prepare(int workdir_fd, long sess_timeout_ms)
{
	/* Pass 1: open dumps and send each detected feature's *_SETUP message. */
	for (int i = 0; i < env.injectee_cnt; i++) {
		struct injectee *inj = &env.injectees[i];
		int err = 0;

		if (inj->detect_feats & INJ_FEAT_CUDA)
			err = err ?: injmgr_send_cuda_setup(inj, workdir_fd);
		if (inj->detect_feats & INJ_FEAT_PYTRACE)
			err = err ?: injmgr_send_pytrace_setup(inj, workdir_fd);
		if (inj->detect_feats & INJ_FEAT_PYTORCH)
			err = err ?: injmgr_send_pytorch_setup(inj, workdir_fd);

		if (err) {
			inj->state = INJECTEE_SETUP_FAILED;
			continue;
		}
		inj->state = INJECTEE_PENDING;
	}

	/* Pass 2: now that every tracee is set up, start their sessions together. */
	for (int i = 0; i < env.injectee_cnt; i++) {
		struct injectee *inj = &env.injectees[i];

		if (inj->state != INJECTEE_PENDING)
			continue;

		struct inj_msg msg = {
			.kind = INJ_MSG_START_SESSION,
			.start_session = { .session_timeout_ms = sess_timeout_ms },
		};
		int err = uds_send_data(inj->uds_fd, &msg, sizeof(msg), NULL, 0);
		if (err < 0) {
			eprintf("Failed to send START_SESSION to %s: %d\n", injectee_str(inj), err);
			inj->state = INJECTEE_SETUP_FAILED;
		}
	}

	/* Pass 3: wait for each tracee to report readiness, record available features. */
	vprintf("Waiting for tracees to be ready...\n");
	u64 start_ts = ktime_now_ns();
	for (int i = 0; i < env.injectee_cnt; i++) {
		struct injectee *inj = &env.injectees[i];

		if (inj->state != INJECTEE_PENDING)
			continue;

		while (*(volatile enum inj_setup_state *)&inj->ctx->setup_state == INJ_SETUP_PENDING &&
		       (ktime_now_ns() - start_ts < LIBWPROFINJ_SETUP_TIMEOUT_MS * 1000000ULL)) {
			usleep(10000);
		}

		if (inj->ctx->cuda_feat_state == FEAT_READY)
			inj->avail_feats |= INJ_FEAT_CUDA;
		if (inj->ctx->pytrace_feat_state == FEAT_READY)
			inj->avail_feats |= INJ_FEAT_PYTRACE;
		if (inj->ctx->pytorch_feat_state == FEAT_READY)
			inj->avail_feats |= INJ_FEAT_PYTORCH;

		switch (inj->ctx->setup_state) {
		case INJ_SETUP_READY:
			vprintf("%s is READY (%s)!\n", injectee_str(inj), inj_feat_str(inj->avail_feats));
			inj->state = INJECTEE_ACTIVE;
			break;
		case INJ_SETUP_FAILED:
			/* A CUPTI-busy CUDA-only tracee is IGNORED, not failed. */
			if (inj->detect_feats == INJ_FEAT_CUDA && inj->ctx->cuda_feat_state == FEAT_IGNORED) {
				dprintf(1, "%s will be IGNORED: %s\n", injectee_str(inj), inj->ctx->cuda_feat_hint);
				inj->state = INJECTEE_IGNORED;
			} else {
				vprintf("%s failed initial setup.\n", injectee_str(inj));
				inj->state = INJECTEE_SETUP_FAILED;
			}
			break;
		default:
			vprintf("%s TIMED OUT! Ignoring it...\n", injectee_str(inj));
			inj->state = INJECTEE_SETUP_TIMEOUT;
			break;
		}

		/* Surface any per-feature problem even when another feature succeeded. */
		if ((inj->detect_feats & INJ_FEAT_CUDA) && inj->state == INJECTEE_ACTIVE && inj->ctx->cuda_feat_state == FEAT_IGNORED)
			vprintf("  CUDA: %s requested but not captured: %s\n", injectee_str(inj), inj->ctx->cuda_feat_hint);
		if ((inj->detect_feats & INJ_FEAT_CUDA) && inj->ctx->cuda_feat_state == FEAT_FAILED && inj->ctx->cuda_feat_hint[0])
			vprintf("  CUDA: %s: %s\n", injectee_str(inj), inj->ctx->cuda_feat_hint);
		if ((inj->detect_feats & INJ_FEAT_PYTRACE) && inj->ctx->pytrace_feat_state == FEAT_FAILED && inj->ctx->pytrace_feat_hint[0])
			vprintf("  PyTrace: %s: %s\n", injectee_str(inj), inj->ctx->pytrace_feat_hint);
		if ((inj->detect_feats & INJ_FEAT_PYTORCH) && inj->ctx->pytorch_feat_state == FEAT_FAILED && inj->ctx->pytorch_feat_hint[0])
			vprintf("  PyTorch: %s: %s\n", injectee_str(inj), inj->ctx->pytorch_feat_hint);
	}

	return 0;
}

int injmgr_activate(long sess_start_ts, long sess_end_ts)
{
	for (int i = 0; i < env.injectee_cnt; i++) {
		struct injectee *inj = &env.injectees[i];

		if (inj->state != INJECTEE_ACTIVE)
			continue;

		/*
		 * Flight-recorder: adopt each ready feature's event file as chunk 0 and
		 * prime a spare before opening the gate, so the tracee can rotate as soon
		 * as it starts writing. A failure here just means that feature won't
		 * rotate (it keeps growing its current chunk) -- non-fatal, so carry on.
		 */
		if (env.flightrec) {
			enum inj_feature feats[] = { INJ_FEAT_CUDA, INJ_FEAT_PYTRACE, INJ_FEAT_PYTORCH };

			for (int f = 0; f < ARRAY_SIZE(feats); f++) {
				if (!(inj->avail_feats & feats[f]))
					continue;
				int err = injmgr_fr_arm(inj, feats[f], i);
				if (err) {
					eprintf("!!! Failed to arm %s chunking for %s: %d; it will not rotate\n",
						inj_feature_str(feats[f]), injectee_str(inj), err);
				}
			}
		}

		inj->ctx->sess_end_ts = sess_end_ts;
		inj->ctx->fr_chunk_size = env.flightrec ? env.fr_chunk_size : 0;
		inj->ctx->sess_start_ts = sess_start_ts;	/* the "go" gate: set last */
	}

	return 0;
}

int injmgr_attach_usdts(struct bpf_state *st, struct bpf_program *prog)
{
	for (int i = 0; i < env.injectee_cnt; i++) {
		struct injectee *inj = &env.injectees[i];

		if (inj->state != INJECTEE_ACTIVE)
			continue;
		if (!(inj->avail_feats & INJ_FEAT_CUDA))
			continue;

		char lib_path[32];
		snprintf(lib_path, sizeof(lib_path), "/proc/%d/fd/%d", inj->pid, inj->lib_fd);

		int err = attach_usdt_probe(st, prog, "libwprofinj.so", lib_path, "wprof", "cuda_call", false);
		if (err) {
			eprintf("Failed to attach CUDA USDTs for %s: %d, skipping...\n", injectee_str(inj), err);
			continue;
		}

		vprintf("Attached CUDA USDTs for %s.\n", injectee_str(inj));
	}

	return 0;
}

static void injmgr_dump_tracee_log(struct injectee *inj)
{
	if (!(env_log_set & LOG_TRACEE))
		return;

	if (inj->log_fd < 0) /* already dumped (and consumed the fd) */
		return;

	vprintf("%s LOG (%s) DUMP (LAST STATE %s):\n"
		"=======================================================================================================\n",
		injectee_str(inj), inj->log_path, injectee_state_str(inj->state));

	lseek(inj->log_fd, 0, SEEK_SET); /* just in case */

	FILE *f = fdopen(inj->log_fd, "r");
	if (!f) {
		int err = -errno;
		eprintf("Failed to create FILE wrapper around %s log FD: %d\n", injectee_str(inj), err);
		return;
	}

	char buf[4096];
	while (fgets(buf, sizeof(buf), f))
		vprintf("    %s", buf);

	vprintf("=======================================================================================================\n");

	fclose(f);
	inj->log_fd = -1;
}

bool injmgr_handle_uds(int injectee_idx)
{
	struct injectee *inj = &env.injectees[injectee_idx];
	struct inj_msg msg;
	int ret = uds_recv_data(inj->uds_fd, &msg, sizeof(msg));

	if (ret <= 0) {
		/*
		 * EOF (0) or error: the injectee closed its UDS end, i.e. it exited or
		 * crashed mid-session. Log loudly, mark it, and let the caller drop it
		 * from the watch set -- the session and other injectees carry on.
		 */
		eprintf("!!! %s died mid-session (UDS %s); dropping it and carrying on!\n",
			injectee_str(inj), ret == 0 ? "EOF" : "error");
		if (inj->state == INJECTEE_ACTIVE)
			inj->state = INJECTEE_DIED;
		return true;
	}

	switch (msg.kind) {
	case INJ_MSG_CHUNK_DONE: {
		enum inj_feature feat = msg.chunk_done.feature;
		struct inj_feat_dump d = injmgr_feat_dump(inj, feat);

		/*
		 * The tracee rotated its current chunk onto the spare, so `cur` is the
		 * just-completed chunk: stamp its stats and hand it to the FR thread,
		 * promote the spare to current, and prime a fresh spare.
		 */
		struct fr_chunk *done = d.fr->cur;
		done->end_ts = msg.chunk_done.end_ts;
		done->byte_sz = msg.chunk_done.byte_sz;
		done->event_cnt = msg.chunk_done.event_cnt;

		d.fr->cur = d.fr->spare;
		d.fr->spare = NULL;
		fr_handoff(done);

		/* Replenish the tracee's spare 1:1; on failure it keeps writing its current chunk. */
		d.fr->spare = injmgr_hand_spare(inj, feat, injectee_idx);
		if (!d.fr->spare) {
			eprintf("!!! %s: failed to replenish %s chunk spare; it will not rotate further\n",
				injectee_str(inj), inj_feature_str(feat));
		}
		break;
	}
	default:
		eprintf("Unrecognized UDS message %s from %s\n", inj_msg_str(msg.kind), injectee_str(inj));
		break;
	}

	return false;
}

void injmgr_deactivate(void)
{
	if (env.injectees_deactivated)
		return;

	wprintf("Deactivating trace injections...\n");

	for (int i = 0; i < env.injectee_cnt; i++) {
		struct injectee *inj = &env.injectees[i];

		if (inj->state == INJECTEE_IGNORED) {
			zclose(inj->uds_fd);
			if (env.debug_level)
				injmgr_dump_tracee_log(inj);
			continue;
		}

		if (inj->state == INJECTEE_SETUP_FAILED || inj->state == INJECTEE_SETUP_TIMEOUT) {
			zclose(inj->uds_fd);
			injmgr_dump_tracee_log(inj);
			continue;
		}

		if (inj->state == INJECTEE_DIED) {
			/* already gone (detected mid-session): nothing to signal */
			zclose(inj->uds_fd);
			injmgr_dump_tracee_log(inj);
			continue;
		}

		vprintf("Signaling %s to exit...\n", injectee_str(inj));

		struct inj_msg msg = { .kind = INJ_MSG_SHUTDOWN };
		int err = uds_send_data(inj->uds_fd, &msg, sizeof(msg), NULL, 0);

		/* regardless of outcome, close UDS fd */
		zclose(inj->uds_fd);

		if (err < 0) {
			eprintf("Failed to send SHUTDOWN command cleanly to %s: %d\n", injectee_str(inj), err);
			if (inj->state == INJECTEE_ACTIVE)
				inj->state = INJECTEE_SHUTDOWN_FAILED;
			injmgr_dump_tracee_log(inj);
			continue;
		}
	}

	vprintf("Waiting for tracees to shut down...\n");
	u64 start_ts = ktime_now_ns();
	for (int i = 0; i < env.injectee_cnt; i++) {
		struct injectee *inj = &env.injectees[i];

		if (inj->state != INJECTEE_ACTIVE &&
		    inj->state != INJECTEE_IGNORED &&
		    inj->state != INJECTEE_SETUP_FAILED)
			continue;

		while (!inj->ctx->worker_thread_done &&
		       (ktime_now_ns() - start_ts < LIBWPROFINJ_TEARDOWN_TIMEOUT_MS * 1000000ULL)) {
			usleep(10000);
		}

		if (!inj->ctx->worker_thread_done) {
			eprintf("%s TIMED OUT DURING TEARDOWN! SKIPPING PTRACE RETRACTION!\n", injectee_str(inj));
			inj->state = INJECTEE_SHUTDOWN_TIMEOUT;
			injmgr_dump_tracee_log(inj);
			continue;
		}

		if (inj->state == INJECTEE_ACTIVE) {
			if (inj->avail_feats & INJ_FEAT_CUDA)
				vprintf("CUDA: %s shut down cleanly: %ld records.\n", injectee_str(inj), inj->ctx->cupti_rec_cnt);
			if (inj->avail_feats & INJ_FEAT_PYTORCH)
				vprintf("PyTorch: %s shut down cleanly: %ld events, %ld bytes.\n",
					injectee_str(inj), inj->ctx->pytorch_event_cnt, inj->ctx->pytorch_byte_sz);
			if (inj->avail_feats & INJ_FEAT_PYTRACE) {
				vprintf("PyTrace: %s shut down cleanly: %ld events, %ld bytes, %ld code objects cached.\n",
					injectee_str(inj), inj->ctx->pytrace_event_cnt, inj->ctx->pytrace_byte_sz,
					inj->ctx->pytrace_code_cache_cnt);
			}
			inj->state = INJECTEE_INACTIVE;
		} else {
			dprintf(1, "%s has shut down cleanly.\n", injectee_str(inj));
		}
		injmgr_dump_tracee_log(inj);
	}

	env.injectees_deactivated = true;
}

void injmgr_retract(void)
{
	if (env.injectees_retracted)
		return;

	wprintf("Retracting trace injections...\n");

	for (int i = 0; i < env.injectee_cnt; i++) {
		struct injectee *inj = &env.injectees[i];

		if (inj->state != INJECTEE_IGNORED &&
		    inj->state != INJECTEE_SETUP_FAILED &&
		    inj->state != INJECTEE_INACTIVE)
			continue;

		dprintf(1, "Retracting %s...\n", injectee_str(inj));

		int err = tracee_retract(inj->tracee);
		if (err)
			eprintf("Retraction for %s FAILED: %d!\n", injectee_str(inj), err);
	}

	env.injectees_retracted = true;
}

void injmgr_teardown(void)
{
	injmgr_deactivate();
	injmgr_retract();

	for (int i = 0; i < env.injectee_cnt; i++) {
		struct injectee *inj = &env.injectees[i];

		zclose(inj->uds_fd);
		zclose(inj->cuda_events_fd);
		zclose(inj->cuda_respool_fd);
		zclose(inj->pytrace_events_fd);
		zclose(inj->pytrace_respool_fd);
		zclose(inj->pytorch_events_fd);
		zclose(inj->pytorch_respool_fd);
		zclose(inj->log_fd);

		/* Free any outstanding chunks merge didn't consume; files go with the workdir. */
		injmgr_fr_stream_free(&inj->cuda_fr);
		injmgr_fr_stream_free(&inj->pytrace_fr);
		injmgr_fr_stream_free(&inj->pytorch_fr);

		/*
		 * Free the low-level ptrace state only here, at the very end: merge
		 * reads inj->proc_name (which aliases tracee->proc_name) and runs
		 * after deactivate/retract, so it must outlive retraction.
		 */
		tracee_free(inj->tracee);
		inj->tracee = NULL;
	}
}
