/* SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause) */
/* Copyright (c) 2025 Meta Platforms, Inc. */
#ifndef __WPROF_TYPES_H_
#define __WPROF_TYPES_H_

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <limits.h>

typedef unsigned long long u64;
typedef signed long long s64;
typedef unsigned int u32;
typedef signed int s32;
typedef unsigned short u16;
typedef signed short s16;
typedef unsigned char u8;
typedef signed char s8;

static inline u64 get_unaligned_u64(const void *p)
{
	const struct { u64 v; } __attribute__((packed, may_alias)) *ptr = p;

	return ptr->v;
}

static inline void put_unaligned_u64(void *p, u64 v)
{
	struct { u64 v; } __attribute__((packed, may_alias)) *ptr = p;

	ptr->v = v;
}

static inline u32 get_unaligned_u32(const void *p)
{
	const struct { u32 v; } __attribute__((packed, may_alias)) *ptr = p;

	return ptr->v;
}

static inline void put_unaligned_u32(void *p, u32 v)
{
	struct { u32 v; } __attribute__((packed, may_alias)) *ptr = p;

	ptr->v = v;
}

/* wraparound-safe comparison of two monotonic (ktime) timestamps */
static inline int ts_cmp(u64 a, u64 b)
{
	s64 d = (s64)(a - b);

	return (d > 0) - (d < 0);
}

static inline bool ts_before(u64 a, u64 b)
{
	return ts_cmp(a, b) < 0;
}

static inline bool ts_after(u64 a, u64 b)
{
	return ts_cmp(a, b) > 0;
}

static inline bool ts_before_or_at(u64 a, u64 b)
{
	return ts_cmp(a, b) <= 0;
}

static inline bool ts_after_or_at(u64 a, u64 b)
{
	return ts_cmp(a, b) >= 0;
}

static inline u64 ts_max(u64 a, u64 b)
{
	return ts_after(a, b) ? a : b;
}

#endif /* __WPROF_TYPES_H_ */
