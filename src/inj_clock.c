// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
/* Copyright (c) 2026 Meta Platforms, Inc. */
#include <fcntl.h>
#include <string.h>
#include <unistd.h>

#include "inj.h"

#if defined(__x86_64__)
#define INJ_CLOCKSOURCE "tsc"
#elif defined(__aarch64__)
#define INJ_CLOCKSOURCE "arch_sys_counter"
#endif

#define CLOCK_MIN_BASE_NS	1000000ULL	/* 1ms */
#define CLOCK_MAX_WINDOW_NS	10000000ULL	/* 10ms */
#define CLOCK_REBASE_NS		1000000000ULL	/* 1s */

struct inj_clock inj_clock __aligned(64);

static bool clock_enabled;
static bool clock_lock;

/* writer-only state, protected by clock_lock */
static u64 base_cyc, base_ns, mid_cyc, mid_ns;
static u64 min_gap = UINT64_MAX;

static inline u64 inj_cycles_ordered(void)
{
#if defined(__x86_64__)
	__builtin_ia32_lfence();
	return __builtin_ia32_rdtsc();
#elif defined(__aarch64__)
	u64 cyc;

	asm volatile("isb; mrs %0, cntvct_el0" : "=r"(cyc) :: "memory");
	return cyc;
#else
	return 0;
#endif
}

/* CLOCK_MONOTONIC and the cycle count at the same moment, +/- *gap / 2 */
static u64 clock_read(u64 *cyc, u64 *gap)
{
	struct timespec t;
	u64 c1, c2;

	c1 = inj_cycles_ordered();
	clock_gettime(CLOCK_MONOTONIC, &t);
	c2 = inj_cycles_ordered();
	*gap = c2 - c1;
	*cyc = c1 + *gap / 2;
	return timespec_to_ns(&t);
}

void inj_clock_init(void)
{
#ifdef INJ_CLOCKSOURCE
	char buf[32] = {};
	u64 cyc, gap, ns;
	int fd, n;

	fd = open("/sys/devices/system/clocksource/clocksource0/current_clocksource", O_RDONLY | O_CLOEXEC);
	if (fd >= 0) {
		n = read(fd, buf, sizeof(buf) - 1);
		close(fd);
		clock_enabled = n > 0 && strcmp(buf, INJ_CLOCKSOURCE "\n") == 0;
	}

	for (int i = 0; clock_enabled && i < 16; i++) {
		ns = clock_read(&cyc, &gap);
		if (gap >= min_gap)
			continue;
		min_gap = gap;
		base_cyc = mid_cyc = cyc;
		base_ns = mid_ns = ns;
	}
#endif
	vlog("Timestamps from %s\n", clock_enabled ? "hardware counter" : "clock_gettime()");
}

static void clock_publish(u64 cyc, u64 ns, u64 mult, u64 max_delta)
{
	u64 seq = inj_clock.seq;

	__atomic_store_n(&inj_clock.seq, seq + 1, __ATOMIC_RELAXED);
	__atomic_thread_fence(__ATOMIC_RELEASE);
	__atomic_store_n(&inj_clock.cyc0, cyc, __ATOMIC_RELAXED);
	__atomic_store_n(&inj_clock.ns0, ns, __ATOMIC_RELAXED);
	__atomic_store_n(&inj_clock.mult, mult, __ATOMIC_RELAXED);
	__atomic_store_n(&inj_clock.max_delta, max_delta, __ATOMIC_RELAXED);
	__atomic_store_n(&inj_clock.seq, seq + 2, __ATOMIC_RELEASE);
}

/*
 * mult comes from a base anchor 1-2s old (the initial one early on), and the
 * extrapolation window is capped at 1/16 of that baseline.
 */
static void clock_reanchor(u64 cyc, u64 ns)
{
	u64 dns, mult, win_ns;

	if (ns - mid_ns >= CLOCK_REBASE_NS) {
		base_cyc = mid_cyc;
		base_ns = mid_ns;
		mid_cyc = cyc;
		mid_ns = ns;
	}

	dns = ns - base_ns;
	if (dns < CLOCK_MIN_BASE_NS || cyc <= base_cyc)
		return;

	mult = ((unsigned __int128)dns << 32) / (cyc - base_cyc);
	win_ns = dns / 16 < CLOCK_MAX_WINDOW_NS ? dns / 16 : CLOCK_MAX_WINDOW_NS;
	clock_publish(cyc, ns, mult, ((unsigned __int128)win_ns << 32) / mult);
}

u64 inj_clock_slow(void)
{
	struct timespec t;
	u64 cyc, gap, ns;

	if (!clock_enabled) {
		clock_gettime(CLOCK_MONOTONIC, &t);
		return timespec_to_ns(&t);
	}

	ns = clock_read(&cyc, &gap);
	if (__atomic_exchange_n(&clock_lock, true, __ATOMIC_ACQUIRE))
		return ns;
	if (gap < min_gap)
		min_gap = gap;
	if (gap <= 4 * min_gap && (inj_clock.max_delta == 0 || cyc - inj_clock.cyc0 >= inj_clock.max_delta))
		clock_reanchor(cyc, ns);
	__atomic_store_n(&clock_lock, false, __ATOMIC_RELEASE);
	return ns;
}
