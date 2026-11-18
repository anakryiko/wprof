// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
/* Copyright (c) 2026 Meta Platforms, Inc. */
#include <errno.h>
#include <limits.h>
#include <string.h>

#include "cuda_occ.h"

static int div_round_up(int x, int y)
{
	return (x + y - 1) / y;
}

static int round_up(int x, int y)
{
	return y * div_round_up(x, y);
}

static int min_int(int a, int b)
{
	return a < b ? a : b;
}

/*
 * Same algorithm as cudaOccMaxActiveBlocksPerMultiprocessor(), restricted to
 * Volta+ (compute capability 7.0 and newer): every SM has 4 sub-partitions,
 * registers are allocated per warp in units of 256, and per-block shared
 * memory is allocated in units of 256 bytes on Volta/Turing and 128 bytes after.
 */
int cuda_occ_calc(const struct wcuda_device *dev, const struct wevent_cuda_kernel *k, struct cuda_occ *occ)
{
	const int reg_unit = 256, max_regs_per_thread = 256, sub_parts = 4;
	int block_sz = k->block_x * k->block_y * k->block_z;
	u64 grid_sz = (u64)k->grid_x * k->grid_y * k->grid_z;
	int smem_unit, warps_per_block, regs_per_warp, smem_total, smem_limit, carveout;

	memset(occ, 0, sizeof(*occ));

	if (dev->compute_major < 7 || block_sz <= 0 || !dev->num_sms || !dev->warp_size || !dev->max_threads_per_sm)
		return -EINVAL;

	smem_unit = dev->compute_major == 7 ? 256 : 128;
	warps_per_block = div_round_up(block_sz, dev->warp_size);

	/* warps */
	if (block_sz > dev->max_threads_per_block)
		occ->block_limit_warps = 0;
	else
		occ->block_limit_warps = (dev->max_threads_per_sm / dev->warp_size) / warps_per_block;

	/*
	 * Registers: each sub-partition holds a quarter of the SM's registers and
	 * whole warps. The per-block hardware check assumes the block's warps are
	 * spread over all sub-partitions at once, so it rounds them up to a
	 * multiple of the sub-partition count.
	 */
	regs_per_warp = round_up(k->regs_per_thread * dev->warp_size, reg_unit);
	occ->alloc_regs_per_block = regs_per_warp * warps_per_block;
	if (dev->regs_per_block < regs_per_warp * round_up(warps_per_block, sub_parts) ||
	    dev->regs_per_block < occ->alloc_regs_per_block ||
	    k->regs_per_thread > max_regs_per_thread)
		occ->block_limit_regs = 0;
	else if (regs_per_warp == 0)
		occ->block_limit_regs = INT_MAX;
	else
		occ->block_limit_regs = (dev->regs_per_sm / sub_parts / regs_per_warp) * sub_parts / warps_per_block;

	/* blocks */
	occ->block_limit_blocks = dev->max_blocks_per_sm ?: 32;

	/*
	 * Shared memory. The driver reserves some per block on top of what the
	 * kernel asks for (Ampere+).
	 *
	 * A kernel that ran fit within its per-block limit, so one using more than
	 * the default limit must have opted into the larger one. Kineto passes the
	 * default limit for every kernel instead, which zeroes the occupancy of
	 * all such kernels (most GEMMs, all NCCL kernels).
	 */
	smem_total = k->static_smem + k->dynamic_smem + dev->reserved_smem_per_block;
	occ->alloc_smem_per_block = round_up(smem_total, smem_unit);
	smem_limit = smem_total > dev->smem_per_block ? dev->smem_per_block_optin : dev->smem_per_block;
	if (dev->compute_major >= 8)
		smem_limit += dev->reserved_smem_per_block;

	/* the carveout the driver actually picked for this launch, if known */
	carveout = k->smem_executed ?: dev->smem_per_sm;

	if (occ->alloc_smem_per_block > smem_limit)
		occ->block_limit_smem = 0;
	else if (occ->alloc_smem_per_block == 0)
		occ->block_limit_smem = INT_MAX;
	else if (carveout < occ->alloc_smem_per_block)
		/* the driver grows the carveout to fit at least one block */
		occ->block_limit_smem = 1;
	else
		occ->block_limit_smem = carveout / occ->alloc_smem_per_block;

	occ->active_blocks = min_int(min_int(occ->block_limit_warps, occ->block_limit_regs),
				     min_int(occ->block_limit_smem, occ->block_limit_blocks));
	if (occ->active_blocks == occ->block_limit_warps)
		occ->limiters |= CUDA_OCC_LIMIT_WARPS;
	if (occ->active_blocks == occ->block_limit_regs)
		occ->limiters |= CUDA_OCC_LIMIT_REGS;
	if (occ->active_blocks == occ->block_limit_smem)
		occ->limiters |= CUDA_OCC_LIMIT_SMEM;
	if (occ->active_blocks == occ->block_limit_blocks)
		occ->limiters |= CUDA_OCC_LIMIT_BLOCKS;

	/* a grid smaller than a full wave can't fill the SMs, whatever the limits */
	occ->blocks_per_sm = (double)grid_sz / dev->num_sms;
	occ->warps_per_sm = occ->blocks_per_sm * block_sz / dev->warp_size;
	occ->occupancy = (occ->blocks_per_sm < occ->active_blocks ? occ->blocks_per_sm : occ->active_blocks)
			 * block_sz / dev->max_threads_per_sm;

	return 0;
}

const char *cuda_occ_limiters_str(u32 limiters)
{
	static const char *strs[] = {
		[0] = "",
		[CUDA_OCC_LIMIT_WARPS] = "warps",
		[CUDA_OCC_LIMIT_REGS] = "regs",
		[CUDA_OCC_LIMIT_WARPS | CUDA_OCC_LIMIT_REGS] = "warps|regs",
		[CUDA_OCC_LIMIT_SMEM] = "smem",
		[CUDA_OCC_LIMIT_WARPS | CUDA_OCC_LIMIT_SMEM] = "warps|smem",
		[CUDA_OCC_LIMIT_REGS | CUDA_OCC_LIMIT_SMEM] = "regs|smem",
		[CUDA_OCC_LIMIT_WARPS | CUDA_OCC_LIMIT_REGS | CUDA_OCC_LIMIT_SMEM] = "warps|regs|smem",
		[CUDA_OCC_LIMIT_BLOCKS] = "blocks",
		[CUDA_OCC_LIMIT_WARPS | CUDA_OCC_LIMIT_BLOCKS] = "warps|blocks",
		[CUDA_OCC_LIMIT_REGS | CUDA_OCC_LIMIT_BLOCKS] = "regs|blocks",
		[CUDA_OCC_LIMIT_WARPS | CUDA_OCC_LIMIT_REGS | CUDA_OCC_LIMIT_BLOCKS] = "warps|regs|blocks",
		[CUDA_OCC_LIMIT_SMEM | CUDA_OCC_LIMIT_BLOCKS] = "smem|blocks",
		[CUDA_OCC_LIMIT_WARPS | CUDA_OCC_LIMIT_SMEM | CUDA_OCC_LIMIT_BLOCKS] = "warps|smem|blocks",
		[CUDA_OCC_LIMIT_REGS | CUDA_OCC_LIMIT_SMEM | CUDA_OCC_LIMIT_BLOCKS] = "regs|smem|blocks",
		[CUDA_OCC_LIMIT_WARPS | CUDA_OCC_LIMIT_REGS | CUDA_OCC_LIMIT_SMEM | CUDA_OCC_LIMIT_BLOCKS] =
			"warps|regs|smem|blocks",
	};

	return strs[limiters & 0xf];
}
