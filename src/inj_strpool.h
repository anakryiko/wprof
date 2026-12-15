/* SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause) */
/* Copyright (c) 2026 Meta Platforms, Inc. */
#ifndef __INJ_STRPOOL_H_
#define __INJ_STRPOOL_H_

#include <stdio.h>

#include "wprof_types.h"

/*
 * strpool: append-only, deduplicated pool of strings, addressed by offset.
 *
 * Strings live in fixed-size chunks that are allocated on demand and never move,
 * so a string's address stays valid for the pool's lifetime. A string that
 * doesn't fit into the rest of the current chunk starts the next one, leaving
 * zero padding behind. Offsets are linear across chunks, so dumping the chunks
 * back to back (padding included) gives a flat buffer of NUL-terminated strings
 * indexed by the same offsets. Offset 0 is always the empty string.
 *
 * strpool__intern() is thread-safe, and lock-free for strings already in the pool.
 */

#define STRPOOL_MAX_STR_LEN	8192	/* including the terminating NUL */

struct strpool;

struct strpool *strpool__new(size_t max_sz);
void strpool__free(struct strpool *pool);

/*
 * Add s to the pool, unless it's already there. Strings longer than
 * STRPOOL_MAX_STR_LEN - 1 are cut short to end with "...". Returns its
 * offset, or -ENOMEM if the pool is full. Failures are counted, see
 * strpool__drop_cnt().
 */
int strpool__intern(struct strpool *pool, const char *s);

const char *strpool__str(const struct strpool *pool, u32 off);
size_t strpool__size(const struct strpool *pool);
u64 strpool__drop_cnt(const struct strpool *pool);
int strpool__write(const struct strpool *pool, FILE *f);

#endif /* __INJ_STRPOOL_H_ */
