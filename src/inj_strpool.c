// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
/* Copyright (c) 2026 Meta Platforms, Inc. */
#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

#include "hashmap.h"
#include "inj_strpool.h"

#define STRPOOL_CHUNK_SZ	(2UL * 1024 * 1024)

struct strpool {
	size_t len;		/* next free offset, chunk tail padding included */
	u32 chunk_cnt;		/* allocated chunks */
	u32 max_chunks;
	u64 drop_cnt;		/* strings that were too long or didn't fit */
	struct hashmap *index;	/* pool string address -> offset */
	char *chunks[];
};

static size_t strpool_hash_fn(long key, void *ctx)
{
	return str_hash((const char *)key);
}

static bool strpool_equal_fn(long key1, long key2, void *ctx)
{
	return strcmp((const char *)key1, (const char *)key2) == 0;
}

static char *strpool_ptr(const struct strpool *pool, size_t off)
{
	return pool->chunks[off / STRPOOL_CHUNK_SZ] + off % STRPOOL_CHUNK_SZ;
}

static int strpool_add_chunk(struct strpool *pool)
{
	char *chunk;

	if (pool->chunk_cnt == pool->max_chunks)
		return -ENOMEM;

	chunk = mmap(NULL, STRPOOL_CHUNK_SZ, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (chunk == MAP_FAILED)
		return -ENOMEM;

	pool->chunks[pool->chunk_cnt++] = chunk;
	return 0;
}

static int strpool_append(struct strpool *pool, const char *s, size_t len)
{
	size_t off = pool->len;
	char *p;
	int err;

	if (off % STRPOOL_CHUNK_SZ + len + 1 > STRPOOL_CHUNK_SZ)
		off = (off / STRPOOL_CHUNK_SZ + 1) * STRPOOL_CHUNK_SZ;
	if (off / STRPOOL_CHUNK_SZ == pool->chunk_cnt) {
		err = strpool_add_chunk(pool);
		if (err)
			return err;
	}

	p = strpool_ptr(pool, off);
	memcpy(p, s, len); /* chunk memory is zero-filled, so the NUL is already there */
	hashmap__add(pool->index, (long)p, off);

	pool->len = off + len + 1;
	return off;
}

struct strpool *strpool__new(size_t max_sz)
{
	struct strpool *pool;
	u32 max_chunks;

	if (max_sz > INT_MAX)
		max_sz = INT_MAX;
	max_chunks = (max_sz + STRPOOL_CHUNK_SZ - 1) / STRPOOL_CHUNK_SZ;

	pool = calloc(1, sizeof(*pool) + max_chunks * sizeof(pool->chunks[0]));
	pool->max_chunks = max_chunks;
	pool->index = hashmap__new(strpool_hash_fn, strpool_equal_fn, NULL);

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

	hashmap__free(pool->index);
	for (u32 i = 0; i < pool->chunk_cnt; i++)
		munmap(pool->chunks[i], STRPOOL_CHUNK_SZ);
	free(pool);
}

int strpool__intern(struct strpool *pool, const char *s)
{
	long off;
	size_t len;
	int ret;

	if (hashmap__find(pool->index, (long)s, &off))
		return off;

	len = strlen(s);
	if (len + 1 > STRPOOL_MAX_STR_LEN) {
		pool->drop_cnt++;
		return -E2BIG;
	}

	ret = strpool_append(pool, s, len);
	if (ret < 0)
		pool->drop_cnt++;
	return ret;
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
