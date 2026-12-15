// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
/* Copyright (c) 2026 Meta Platforms, Inc. */
#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

#include "inj_strpool.h"

#define STRPOOL_CHUNK_SZ	(2UL * 1024 * 1024)
/* smallest page size on supported architectures, larger page sizes are multiples of it */
#define STRPOOL_MIN_PAGE_SZ	4096
#define STRPOOL_CACHELINE_SZ	64
#define STRPOOL_INDEX_INIT_ORDER 14	/* 16K slots */

#define GOLDEN_RATIO_64		0x61C8864680B583EBULL
#define ONE_BITS		0x0101010101010101ULL
#define HIGH_BITS		0x8080808080808080ULL

struct strpool {
	pthread_mutex_t lock;		/* serializes appends and index updates */
	u32 len;			/* next free offset, chunk tail padding included */
	u32 index_cnt;			/* used index slots */
	u64 drop_cnt;			/* strings that didn't fit */

	/*
	 * Open-addressing index of pool strings: a 64-byte aligned slot array, with
	 * log2 of its size in the low bits. A slot holds the upper 32 bits of the
	 * string's hash (tag) and its offset as (tag << 32 | off), 0 if empty. The
	 * tag also picks the first slot to probe.
	 */
	uintptr_t index __attribute__((aligned(STRPOOL_CACHELINE_SZ)));
	u64 **retired;			/* replaced slot arrays, freed with the pool */
	u32 retired_cnt;
	u32 max_chunks;
	char *chunks[];			/* NULL until allocated */
};

static inline u64 get_unaligned_u64(const void *p)
{
	const struct { u64 v; } __attribute__((packed, may_alias)) *ptr = p;

	return ptr->v;
}

static inline u64 rol64(u64 w, unsigned int s)
{
	return (w << s) | (w >> (64 - s));
}

/* fs/namei.c HASH_MIX(), 64-bit variant */
#define HASH_MIX(x, y, a) \
	(x ^= (a), y ^= x, x = rol64(x, 12), x += y, y = rol64(y, 45), y *= 9)

/* murmur3 64-bit finalizer */
static inline u64 fmix64(u64 k)
{
	k ^= k >> 33;
	k *= 0xff51afd7ed558ccdULL;
	k ^= k >> 33;
	k *= 0xc4ceb9fe1a85ec53ULL;
	k ^= k >> 33;
	return k;
}

/* 8 bytes at p, without reading past the NUL, for loads that would cross a page */
static u64 strpool_load_tail(const char *p)
{
	u64 a = 0;

	for (int i = 0; i < 8 && p[i]; i++)
		a |= (u64)(unsigned char)p[i] << (i * 8);
	return a;
}

/*
 * Word-at-a-time string hash, as in fs/namei.c hashlen_string(), which also
 * returns the string length. Loads can go past the NUL, but never into the
 * next page.
 */
static u64 strpool_hash(const char *s, size_t *len_out)
{
	size_t lim = STRPOOL_MIN_PAGE_SZ - ((uintptr_t)s & (STRPOOL_MIN_PAGE_SZ - 1));
	u64 x = 0, y = 0, a, mask;
	size_t len = 0;

	for (;;) {
		if (len + 8 <= lim) {
			a = get_unaligned_u64(s + len);
		} else {
			a = strpool_load_tail(s + len);
			lim += STRPOOL_MIN_PAGE_SZ;
		}
		mask = (a - ONE_BITS) & ~a & HIGH_BITS;
		if (mask)
			break;
		HASH_MIX(x, y, a);
		len += 8;
	}
	x ^= a & (((mask - 1) & ~mask) >> 7);
	*len_out = len + (__builtin_ctzll(mask) >> 3);
	return fmix64(y ^ x * GOLDEN_RATIO_64);
}

static char *strpool_ptr(const struct strpool *pool, size_t off)
{
	return pool->chunks[off / STRPOOL_CHUNK_SZ] + off % STRPOOL_CHUNK_SZ;
}

static u32 strpool_index_order(uintptr_t index)
{
	return index & (STRPOOL_CACHELINE_SZ - 1);
}

static u64 *strpool_index_slots(uintptr_t index)
{
	return (u64 *)(index - strpool_index_order(index));
}

static u32 strpool_index_mask(uintptr_t index)
{
	return (1ULL << strpool_index_order(index)) - 1;
}

static uintptr_t strpool_index_new(u32 order)
{
	size_t sz = sizeof(u64) << order;
	u64 *slots = aligned_alloc(STRPOOL_CACHELINE_SZ, sz);
	memset(slots, 0, sz);
	return (uintptr_t)slots | order;
}

/* Find s of length len, returning its slot, or 0 with *pos set to the empty slot ending the probe */
static u64 strpool_index_find(const struct strpool *pool, uintptr_t index, const char *s, size_t len, u32 tag, u32 *pos)
{
	u64 *slots = strpool_index_slots(index), slot;
	u32 mask = strpool_index_mask(index), i = tag & mask;

	while ((slot = __atomic_load_n(&slots[i], __ATOMIC_ACQUIRE))) {
		if (slot >> 32 == tag && (u32)slot % STRPOOL_CHUNK_SZ + len + 1 <= STRPOOL_CHUNK_SZ &&
		    memcmp(strpool_ptr(pool, (u32)slot), s, len + 1) == 0)
			break;
		i = (i + 1) & mask;
	}
	*pos = i;
	return slot;
}

/* Replace the index with one twice the size; lockless readers can keep using the old one */
static void strpool_index_grow(struct strpool *pool)
{
	u64 *old = strpool_index_slots(pool->index), *slots;
	u32 old_cap = strpool_index_mask(pool->index) + 1, mask;
	uintptr_t index;

	index = strpool_index_new(strpool_index_order(pool->index) + 1);
	slots = strpool_index_slots(index);
	mask = strpool_index_mask(index);
	for (u32 i = 0; i < old_cap; i++) {
		u64 slot = old[i];
		if (slot == 0)
			continue;

		u32 j = (slot >> 32) & mask;
		while (slots[j])
			j = (j + 1) & mask;
		slots[j] = slot;
	}

	pool->retired = realloc(pool->retired, (pool->retired_cnt + 1) * sizeof(*pool->retired));
	pool->retired[pool->retired_cnt++] = old;
	__atomic_store_n(&pool->index, index, __ATOMIC_RELEASE);
}

static int strpool_append(struct strpool *pool, const char *s, size_t len)
{
	size_t off = pool->len;
	u32 idx;
	char *p;

	if (off % STRPOOL_CHUNK_SZ + len + 1 > STRPOOL_CHUNK_SZ)
		off = (off / STRPOOL_CHUNK_SZ + 1) * STRPOOL_CHUNK_SZ;
	idx = off / STRPOOL_CHUNK_SZ;
	if (idx == pool->max_chunks)
		return -ENOMEM;
	if (!pool->chunks[idx]) {
		p = mmap(NULL, STRPOOL_CHUNK_SZ, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		if (p == MAP_FAILED)
			return -ENOMEM;
		pool->chunks[idx] = p;
	}

	p = strpool_ptr(pool, off);
	memcpy(p, s, len); /* chunk memory is zero-filled, so the NUL is already there */

	pool->len = off + len + 1;
	return off;
}

struct strpool *strpool__new(size_t max_sz)
{
	struct strpool *pool;
	u32 max_chunks;
	size_t sz;

	if (max_sz > INT_MAX)
		max_sz = INT_MAX;
	max_chunks = (max_sz + STRPOOL_CHUNK_SZ - 1) / STRPOOL_CHUNK_SZ;

	sz = sizeof(*pool) + max_chunks * sizeof(pool->chunks[0]);
	pool = aligned_alloc(STRPOOL_CACHELINE_SZ, sz);
	memset(pool, 0, sz);
	pool->max_chunks = max_chunks;
	pool->index = strpool_index_new(STRPOOL_INDEX_INIT_ORDER);
	pthread_mutex_init(&pool->lock, NULL);

	if (strpool_append(pool, "", 0) < 0) {
		strpool__free(pool);
		return NULL;
	}
	return pool;
}

void strpool__free(struct strpool *pool)
{
	if (!pool)
		return;

	free(strpool_index_slots(pool->index));
	for (u32 i = 0; i < pool->retired_cnt; i++)
		free(pool->retired[i]);
	free(pool->retired);
	for (u32 i = 0; i < pool->max_chunks && pool->chunks[i]; i++)
		munmap(pool->chunks[i], STRPOOL_CHUNK_SZ);
	pthread_mutex_destroy(&pool->lock);
	free(pool);
}

static __attribute__((noinline)) int strpool_intern_trunc(struct strpool *pool, const char *s)
{
	char buf[STRPOOL_MAX_STR_LEN];

	memcpy(buf, s, sizeof(buf) - 4);
	memcpy(buf + sizeof(buf) - 4, "...", 4);
	return strpool__intern(pool, buf);
}

int strpool__intern(struct strpool *pool, const char *s)
{
	uintptr_t index;
	size_t len;
	u32 tag, pos;
	u64 slot;
	int off;

	if (s[0] == '\0')
		return 0;

	tag = strpool_hash(s, &len) >> 32;
	if (len + 1 > STRPOOL_MAX_STR_LEN)
		return strpool_intern_trunc(pool, s);

	index = __atomic_load_n(&pool->index, __ATOMIC_ACQUIRE);
	slot = strpool_index_find(pool, index, s, len, tag, &pos);
	if (slot)
		return (u32)slot;

	pthread_mutex_lock(&pool->lock);
	if ((pool->index_cnt + 1) * 2 > strpool_index_mask(pool->index) + 1)
		strpool_index_grow(pool);
	index = pool->index;
	slot = strpool_index_find(pool, index, s, len, tag, &pos);
	if (slot) {
		pthread_mutex_unlock(&pool->lock);
		return (u32)slot;
	}

	off = strpool_append(pool, s, len);
	if (off < 0) {
		__atomic_add_fetch(&pool->drop_cnt, 1, __ATOMIC_RELAXED);
	} else {
		__atomic_store_n(&strpool_index_slots(index)[pos], (u64)tag << 32 | off, __ATOMIC_RELEASE);
		pool->index_cnt++;
	}
	pthread_mutex_unlock(&pool->lock);
	return off;
}

const char *strpool__str(const struct strpool *pool, u32 off)
{
	return strpool_ptr(pool, off);
}

size_t strpool__size(const struct strpool *pool)
{
	return pool->len;
}

u64 strpool__drop_cnt(const struct strpool *pool)
{
	return pool->drop_cnt;
}

int strpool__write(const struct strpool *pool, FILE *f)
{
	size_t left = pool->len, sz;

	for (u32 i = 0; left > 0; i++) {
		sz = left < STRPOOL_CHUNK_SZ ? left : STRPOOL_CHUNK_SZ;
		if (fwrite(pool->chunks[i], 1, sz, f) != sz)
			return -errno;
		left -= sz;
	}
	return 0;
}
