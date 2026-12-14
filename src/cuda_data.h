/* SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause) */
/* Copyright (c) 2025 Meta Platforms, Inc. */
#ifndef __CUDA_DATA_H_
#define __CUDA_DATA_H_

#include "wprof_types.h"

#define WCUDA_DATA_MAJOR 1
#define WCUDA_DATA_MINOR 0
#define WCUDA_DATA_FLAG_INCOMPLETE 0xffffffffffffffffULL

struct wcuda_data_cfg {
	int dummy;
};

/*
 * CUDA device properties, as seen by one process: id is that process's CUDA
 * ordinal (subject to CUDA_VISIBLE_DEVICES), the same one CUPTI reports as
 * deviceId; uuid identifies the physical GPU.
 *
 * Also persisted as is, as one WEXTRA_CUDA_DEVICE blob per GPU used by a
 * traced process. Append-only: readers zero-fill fields past sz.
 */
struct wcuda_device {
	u32 sz;			/* sizeof(struct wcuda_device), set when persisted */
	u32 pid;		/* host PID, set when persisted */
	u32 id;
	u32 pcomm_stroff;	/* set when persisted */
	u32 name_stroff;	/* into the CUDA dump's string pool until persisted; 0 if no device info */
	u32 driver_version;	/* cuDriverGetVersion() */
	u32 cupti_version;	/* cuptiGetVersion() */
	u32 compute_major;
	u32 compute_minor;
	u32 num_sms;
	u32 warp_size;
	u32 max_threads_per_block;
	u32 max_threads_per_sm;
	u32 max_blocks_per_sm;
	u32 regs_per_block;
	u32 regs_per_sm;
	u32 smem_per_block;
	u32 smem_per_block_optin;
	u32 smem_per_sm;
	u32 reserved_smem_per_block;
	u32 l2_cache_size;
	u32 clock_rate_khz;
	u32 mem_clock_rate_khz;
	u32 mem_bus_width;
	u32 pci_domain;
	u32 pci_bus;
	u32 pci_device;
	u32 reserved;
	u64 total_mem;
	u8 uuid[16];
} __attribute__((aligned(8)));

struct wcuda_data_hdr {
	char magic[6]; /* "WCUDA\0" */
	u16 hdr_sz;
	u64 flags;
	int version_major;
	int version_minor;
	u64 sess_start_ns;
	u64 sess_end_ns;
	u64 strs_sz;		/* string pool follows the device records */
	struct wcuda_data_cfg cfg;

	u32 dev_cnt;		/* struct wcuda_device records right after this header, index == id */
} __attribute__((aligned(8)));

enum wcuda_event_kind {
	WCK_INVALID = 0,
	/* Currently this needs to be non-overlapping with enum event_kind */
	WCK_CUDA_KERNEL = 50,
	WCK_CUDA_MEMCPY = 51,
	WCK_CUDA_MEMSET = 52,
	WCK_CUDA_SYNC = 53,
	WCK_CUDA_API = 54,
	WCK_CUDA_OVERHEAD = 55,
};

enum wcuda_cuda_api_kind {
	WCUDA_CUDA_API_UNKNOWN = 0,
	WCUDA_CUDA_API_DRIVER = 1,
	WCUDA_CUDA_API_RUNTIME = 2,
};

/* mirrors CUpti_ActivityObjectKind for attributing overhead records */
enum wcuda_object_kind {
	WCUDA_OBJ_UNKNOWN = 0,
	WCUDA_OBJ_PROCESS = 1,
	WCUDA_OBJ_THREAD = 2,
	WCUDA_OBJ_DEVICE = 3,
	WCUDA_OBJ_CONTEXT = 4,
	WCUDA_OBJ_STREAM = 5,
};

/* mirrors CUpti_ChannelType */
enum wcuda_channel_type {
	WCUDA_CHANNEL_INVALID = 0,
	WCUDA_CHANNEL_COMPUTE = 1,
	WCUDA_CHANNEL_ASYNC_MEMCPY = 2,
	WCUDA_CHANNEL_DECOMP = 3,
};

/* true when attribution uses the dcs union arm (device/context/stream) */
static inline bool wcuda_obj_is_dcs(u8 object_kind)
{
	return object_kind == WCUDA_OBJ_DEVICE ||
	       object_kind == WCUDA_OBJ_CONTEXT ||
	       object_kind == WCUDA_OBJ_STREAM;
}

/* intentionally kept compatible in the first 8 bytes with wprof_event */
struct wcuda_event {
	u16 sz;
	u16 flags;
	enum wcuda_event_kind kind;
	u64 ts;

	char __wcuda_data[0]; /* marker field */
	union {
		struct wcuda_cuda_kernel {
			u64 end_ts;
			u32 name_off;
			u32 corr_id;
			u32 device_id;
			u32 ctx_id;
			u32 stream_id;
			u32 grid_x, grid_y, grid_z;
			u32 block_x, block_y, block_z;
			u32 static_smem;
			u32 dynamic_smem;
			u32 local_mem_per_thread;
			u32 smem_carveout;	/* per-SM shared memory carveout (CUPTI's sharedMemoryExecuted) */
			u16 regs_per_thread;
			/* zeroed if CUPTI predates CUpti_ActivityKernel9 */
			u8 channel_type;	/* enum wcuda_channel_type */
			u32 channel_id;
			u32 graph_id;
			u64 graph_node_id;
			u32 cluster_x, cluster_y, cluster_z;
			s32 priority;		/* zeroed if CUPTI predates CUpti_ActivityKernel11 */
		} cuda_kernel;
		struct wcuda_cuda_memcpy {
			u64 end_ts;
			u64 byte_cnt;
			u32 corr_id;
			u32 device_id;
			u32 src_device_id; /* for peer-to-peer (MEMCPY2) copies; else == device_id */
			u32 dst_device_id; /* for peer-to-peer (MEMCPY2) copies; else == device_id */
			u32 ctx_id;
			u32 stream_id;
			u8 copy_kind;
			u8 src_kind;
			u8 dst_kind;
			/* zeroed if CUPTI predates CUpti_ActivityMemcpy5 */
			u8 channel_type;	/* enum wcuda_channel_type */
			u32 channel_id;
			u32 graph_id;
			u64 graph_node_id;
		} cuda_memcpy;
		struct wcuda_cuda_api {
			u64 end_ts;
			enum wcuda_cuda_api_kind kind;
			u32 corr_id;
			u32 cbid;
			u32 tid;
			u32 pid;
			u32 ret_val;
		} cuda_api;
		struct wcuda_cuda_memset {
			u64 end_ts;
			u64 byte_cnt;
			u32 corr_id;
			u32 device_id;
			u32 ctx_id;
			u32 stream_id;
			u32 value;
			u8 mem_kind;
			/* zeroed if CUPTI predates CUpti_ActivityMemset4 */
			u8 channel_type;	/* enum wcuda_channel_type */
			u32 channel_id;
			u32 graph_id;
			u64 graph_node_id;
		} cuda_memset;
		struct wcuda_cuda_sync {
			u64 end_ts;
			u32 corr_id;
			u32 stream_id;
			u32 ctx_id;
			u32 event_id;
			u8 sync_type;
		} cuda_sync;
		struct wcuda_cuda_overhead {
			u64 end_ts;
			u32 overhead_kind;	/* raw CUpti_ActivityOverheadKind */
			u8 object_kind;		/* enum wcuda_object_kind */
			/* attribution is object_kind-specific, mirroring CUpti_ActivityObjectKindId */
			union {
				struct {
					u32 pid;
					u32 tid;
				} pt;			/* PROCESS/THREAD */
				struct {
					u32 device_id;
					u32 ctx_id;
					u32 stream_id;
				} dcs;			/* DEVICE/CONTEXT/STREAM */
			};
		} cuda_overhead;
	};
};

static inline const char *wcuda_str(struct wcuda_data_hdr *hdr, u32 off)
{
	return (void *)hdr + hdr->hdr_sz + hdr->dev_cnt * sizeof(struct wcuda_device) + off;
}

/* WCUDA_EVENT ITERATOR */
struct wcuda_event_record {
	struct wcuda_event *e;
	int idx;
};

struct wcuda_event_iter {
	void *next;
	void *last;
	int next_idx;
	struct wcuda_event_record rec;
};

static inline struct wcuda_event_iter wcuda_event_iter_new(void *data, size_t sz)
{
	return (struct wcuda_event_iter) {
		.next = data,
		.last = data + sz,
	};
}

static inline struct wcuda_event_record *wcuda_event_iter_next(struct wcuda_event_iter *it)
{
	if (it->next >= it->last)
		return NULL;

	it->rec.e = it->next;
	it->rec.idx = it->next_idx;

	it->next += it->rec.e->sz;
	it->next_idx += 1;

	return &it->rec;
}

#define wcuda_for_each_event(rec, data, sz) for (					\
	struct wcuda_event_iter it = wcuda_event_iter_new(data, sz);			\
	(rec = wcuda_event_iter_next(&it));						\
)


#endif /* __CUDA_DATA_H_ */
