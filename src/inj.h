/* SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause) */
/* Copyright (c) 2025 Meta Platforms, Inc. */
#ifndef __INJ_H_
#define __INJ_H_

#define _GNU_SOURCE
#include <stdbool.h>
#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <errno.h>
#include <dlfcn.h>
#include <unistd.h>
#include <fcntl.h>
#include <time.h>
#include <pthread.h>
#include <sys/syscall.h>

#include "inj_common.h"

#define zclose(fd) do { if (fd >= 0) { close(fd); fd = -1; } } while (0)
#define __printf(a, b) __attribute__((format(printf, a, b)))
#define __weak __attribute__((weak))
#define __aligned(N) __attribute__((aligned(N)))
#define ARRAY_SIZE(arr) (sizeof(arr) / sizeof(arr[0]))

#define elog(fmt, ...) do { log_printf(0, fmt, ##__VA_ARGS__); } while (0)
#define log(fmt, ...) do { log_printf(1, fmt, ##__VA_ARGS__); } while (0)
#define vlog(fmt, ...) do { log_printf(2, fmt, ##__VA_ARGS__); } while (0)
#define dlog(fmt, ...) do { log_printf(3, fmt, ##__VA_ARGS__); } while (0)

/* Record a human-readable reason into a fixed-size run_ctx hint buffer. */
#define inj_set_feat_hint(hint, fmt, ...) snprintf(hint, sizeof(hint), fmt, ##__VA_ARGS__)

extern struct inj_setup_ctx *setup_ctx;
extern struct inj_run_ctx *run_ctx;
extern struct strpool *cuda_respool_strs;
extern bool inj_exiting;

__printf(2, 3)
void log_printf(int verbosity, const char *fmt, ...);

void *dyn_resolve_sym(const char *sym_name, void *dlopen_handle);

/*
 * Register/unregister a dump fd while its session is live. On fork(), an atfork
 * child handler redirects every tracked fd to /dev/null (see libwprofinj_init),
 * so a forked child -- which we never capture in -- can neither write new events
 * nor flush its inherited stdio buffers into the parent's capture files.
 */
void inj_track_dump_fd(int fd);
void inj_untrack_dump_fd(int fd);

static inline uint64_t timespec_to_ns(struct timespec *ts)
{
	return ts->tv_sec * 1000000000ULL + ts->tv_nsec;
}

struct inj_clock {
	u64 seq;
	u64 cyc0;
	u64 ns0;
	u64 mult;
	u64 max_delta;
};

extern struct inj_clock inj_clock;

void inj_clock_init(void);
u64 inj_clock_slow(void);

static inline u64 inj_cycles(void)
{
#if defined(__x86_64__)
	return __builtin_ia32_rdtsc();
#elif defined(__aarch64__)
	u64 cyc;

	asm volatile("mrs %0, cntvct_el0" : "=r"(cyc));
	return cyc;
#else
	return 0;
#endif
}

/*
 * CLOCK_MONOTONIC extrapolated with the TSC or CNTVCT counter from an anchor that
 * inj_clock_slow() refreshes from clock_gettime() every few ms.
 */
static inline u64 ktime_now_ns(void)
{
	u64 seq, cyc0, ns0, mult, max_delta, delta;

	seq = __atomic_load_n(&inj_clock.seq, __ATOMIC_ACQUIRE);
	cyc0 = __atomic_load_n(&inj_clock.cyc0, __ATOMIC_RELAXED);
	ns0 = __atomic_load_n(&inj_clock.ns0, __ATOMIC_RELAXED);
	mult = __atomic_load_n(&inj_clock.mult, __ATOMIC_RELAXED);
	max_delta = __atomic_load_n(&inj_clock.max_delta, __ATOMIC_RELAXED);
	delta = inj_cycles() - cyc0;
	__atomic_thread_fence(__ATOMIC_ACQUIRE);
	if (delta >= max_delta || (seq & 1) || __atomic_load_n(&inj_clock.seq, __ATOMIC_RELAXED) != seq)
		return inj_clock_slow();
	return ns0 + (delta * mult >> 32);
}

/*
 * gettid() is not cached by glibc, so each call is a real syscall. The hot
 * tracing paths call it per event, so cache it per-thread. New threads start
 * with freshly zeroed TLS, so the cache re-reads correctly (a real tid is never
 * 0). We don't support tracing from forked children (they'd inherit and corrupt
 * the parent's dump fd/stdio buffer regardless), so the post-fork stale-tid case
 * is moot.
 */
static inline u32 inj_gettid(void)
{
	static __thread u32 cached_tid;

	if (cached_tid == 0)
		cached_tid = (u32)syscall(SYS_gettid);
	return cached_tid;
}

#define atomic_add(p, v) __atomic_add_fetch((p), (v), __ATOMIC_RELAXED)
#define atomic_store(p, v) __atomic_store_n((p), (v), __ATOMIC_SEQ_CST)
#define atomic_load(p) __atomic_load_n((p), __ATOMIC_SEQ_CST)
#define atomic_xchg(p, v) __atomic_exchange_n((p), v, __ATOMIC_SEQ_CST)

struct chunk {
	int fd;
	u64 byte_sz;
	u64 event_cnt;
	u64 end_ts;		/* max event ts written to this chunk */
};

struct chunk_buf {
	struct chunk_buf *next;		/* link in the full queue or the free list */
	struct chunk_buf *all_next;	/* link in the list of all buffers */
	size_t len;
	u64 event_cnt;
	u64 max_ts;
	char data[];
};

/*
 * Per-feature data-stream writer. Event writes run on many tracee threads: each
 * thread appends records to its own buffer, allocated on its first write, and
 * once it's full queues it for the worker thread and takes an empty one from the
 * free list, waiting for the worker if too many buffers are allocated already.
 * The worker writes queued buffers out to the current chunk and returns them to
 * the free list. In flight-recorder mode (run_ctx->fr_chunk_size set) the worker
 * rotates the current chunk onto a pre-received spare once it fills and hands
 * the completed chunk off to wprof; otherwise it is a plain single file.
 */
struct chunker {
	enum inj_feature feature;
	int slot;			/* chunker_slot(feature) */
	size_t buf_sz;			/* size of each record buffer, header included */

	struct chunk_buf *full __aligned(64); /* full buffers queued for the worker (atomic) */
	struct chunk_buf *all;		/* all allocated buffers (atomic) */
	pthread_mutex_t free_lock;
	pthread_cond_t free_condvar;	/* signaled per buffer returned to the free list, broadcast on draining */
	struct chunk_buf *free;		/* empty buffers */
	u32 extra_buf_cnt;		/* allocated buffers beyond one per thread */
	bool draining;			/* session is ending: allocate instead of waiting for the worker */

	/* worker only */
	struct chunk *cur;		/* current chunk being written */
	struct chunk *spare;		/* pre-received next chunk (CHUNK_FD), or NULL */
	u64 total_event_cnt;		/* cumulative across chunks, for run_ctx stats */
	u64 total_byte_sz;		/* cumulative across chunks, for run_ctx stats */
} __aligned(64);

int chunker_init(struct chunker *chunker, int events_fd, enum inj_feature feature, size_t buf_sz);
void *chunker_reserve(struct chunker *chunker, size_t sz, u64 ts);
void chunker_trim(struct chunker *chunker, size_t sz);
void chunker_write(struct chunker *chunker, const void *rec, size_t sz, u64 ts);
int chunker_finalize(struct chunker *chunker);

int cuda_dump_event(struct wcuda_event *e);
int cuda_dump_finalize(void);

int init_cupti_activities(void);
int start_cupti_activities(void);
void finalize_cupti_activities(void);
const struct wcuda_device *cuda_devices(u32 *cnt);
void cuda_devices_free(void);

int pytrace_session_setup(int events_fd, int respool_fd, int version_minor,
			  unsigned long *sym_addrs, int sym_addr_cnt);
int pytrace_session_finalize(void);

int pytorch_session_setup(int events_fd, int respool_fd, unsigned long *sym_addrs, int sym_addr_cnt,
			  enum wpytorch_part parts);
int pytorch_session_finalize(void);

#endif /* __INJ_H_ */
