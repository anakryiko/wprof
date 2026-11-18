/* SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause) */
/* Copyright (c) 2026 Meta Platforms, Inc. */
#ifndef __CUDA_OCC_H_
#define __CUDA_OCC_H_

#include "wprof_types.h"
#include "cuda_data.h"
#include "wevent.h"

enum cuda_occ_limit {
	CUDA_OCC_LIMIT_WARPS	= 0x1,
	CUDA_OCC_LIMIT_REGS	= 0x2,
	CUDA_OCC_LIMIT_SMEM	= 0x4,
	CUDA_OCC_LIMIT_BLOCKS	= 0x8,
};

/*
 * Theoretical occupancy of a kernel launch, mirroring what Kineto reports
 * (its numbers come from cudaOccMaxActiveBlocksPerMultiprocessor() in CUDA's
 * cuda_occupancy.h).
 */
struct cuda_occ {
	int active_blocks;		/* resident blocks per SM: min of the block_limit_* */
	u32 limiters;			/* enum cuda_occ_limit mask of limits equal to active_blocks */
	int block_limit_warps;
	int block_limit_regs;
	int block_limit_smem;
	int block_limit_blocks;
	int alloc_regs_per_block;
	int alloc_smem_per_block;
	double blocks_per_sm;		/* launched blocks per SM, regardless of residency */
	double warps_per_sm;		/* launched warps per SM, regardless of residency */
	double occupancy;		/* est. achieved occupancy, 0..1 */
};

int cuda_occ_calc(const struct wcuda_device *dev, const struct wevent_cuda_kernel *k, struct cuda_occ *occ);
const char *cuda_occ_limiters_str(u32 limiters);

#endif /* __CUDA_OCC_H_ */
