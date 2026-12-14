// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
/* Copyright (c) 2025 Meta Platforms, Inc. */
#define _GNU_SOURCE
#include <stdbool.h>
#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <time.h>
#include <sched.h>
#include <poll.h>
#include <link.h>

#include <usdt.h>

#include "wprof_cupti.h"
#include "inj.h"
#include "inj_strpool.h"
#include "inj_common.h"
#include "cuda_data.h"

static CUptiResult (*cupti_activity_enable)(CUpti_ActivityKind kind);
static CUptiResult (*cupti_activity_disable)(CUpti_ActivityKind kind);
static CUptiResult (*cupti_activity_enable_driver_api)(CUpti_CallbackId cbid, uint8_t enable);
static CUptiResult (*cupti_activity_enable_runtime_api)(CUpti_CallbackId cbid, uint8_t enable);
static CUptiResult (*cupti_activity_enable_all_sync_records)(uint8_t enable);
static CUptiResult (*cupti_activity_register_callbacks)(CUpti_BuffersCallbackRequestFunc, CUpti_BuffersCallbackCompleteFunc);
static CUptiResult (*cupti_activity_flush_all)(uint32_t flag);
static CUptiResult (*cupti_activity_get_next_record)(uint8_t *buffer, size_t validBufferSizeBytes, CUpti_Activity **record);
static CUptiResult (*cupti_activity_get_num_dropped_records)(CUcontext context, uint32_t streamId, size_t *dropped);
static CUptiResult (*cupti_get_timestamp)(u64 *timestamp);
static CUptiResult (*cupti_get_result_string)(CUptiResult result, const char **str);
static CUptiResult (*cupti_get_thread_id_type)(CUpti_ActivityThreadIdType *type);
static CUptiResult (*cupti_set_thread_id_type)(CUpti_ActivityThreadIdType type);
static CUptiResult (*cupti_get_version)(uint32_t *version);

static CUptiResult (*cupti_subscribe)(CUpti_SubscriberHandle *subscriber, CUpti_CallbackFunc callback, void *userdata);
static CUptiResult (*cupti_unsubscribe)(CUpti_SubscriberHandle subscriber);
static CUptiResult (*cupti_enable_domain)(uint32_t enable, CUpti_SubscriberHandle subscriber, CUpti_CallbackDomain domain);
static CUptiResult (*cupti_finalize)(void);

static struct {
	void *sym_pptr;
	const char *sym_name;
} cupti_resolve_syms[] = {
	{&cupti_activity_enable, "cuptiActivityEnable"},
	{&cupti_activity_disable, "cuptiActivityDisable"},
	{&cupti_activity_register_callbacks, "cuptiActivityRegisterCallbacks"},
	{&cupti_activity_flush_all, "cuptiActivityFlushAll"},
	{&cupti_activity_get_next_record, "cuptiActivityGetNextRecord"},
	{&cupti_activity_get_num_dropped_records, "cuptiActivityGetNumDroppedRecords"},
	{&cupti_get_timestamp, "cuptiGetTimestamp"},
	{&cupti_get_result_string, "cuptiGetResultString"},
	{&cupti_get_thread_id_type, "cuptiGetThreadIdType"},
	{&cupti_set_thread_id_type, "cuptiSetThreadIdType"},
	{&cupti_get_version, "cuptiGetVersion"},
	{&cupti_subscribe, "cuptiSubscribe"},
	{&cupti_unsubscribe, "cuptiUnsubscribe"},
	{&cupti_enable_domain, "cuptiEnableDomain"},
	{&cupti_finalize, "cuptiFinalize"},
};

enum cupti_phase {
	CUPTI_UNINIT, /* we haven't initialized yet */
	CUPTI_INITIALIZED, /* libcupti.so loaded and symbols resolved */
	CUPTI_SUBSCR, /* we have initialized and subscribed */
	CUPTI_DRAINING, /* shutting down, but still passing through records */
	CUPTI_DRAINED, /* discard anything */
};

static void *cupti_handle = NULL;
static CUpti_ActivityThreadIdType cupti_old_thread_id_type = CUPTI_ACTIVITY_THREAD_ID_TYPE_SYSTEM;
static CUpti_SubscriberHandle cupti_subscr = NULL;
static bool cupti_subscr_enabled = false;

static enum cupti_phase cupti_phase = CUPTI_UNINIT;
static long cupti_alloc_buf_cnt = 0;

static long cupti_processing __aligned(64);

#define CUPTI_BUF_SZ (2 * 1024 * 1024)
#define CUPTI_DRAIN_BUF_SZ (256 * 1024)

static const char *cupti_errstr(CUptiResult res)
{
	const char *errstr = "???";

	cupti_get_result_string(res, &errstr);

	return errstr ?: "???";
}

static u64 gpu_time_now_ns(void)
{
	u64 timestamp;
	cupti_get_timestamp(&timestamp);
	return timestamp;
}

static u64 calibrate_gpu_clocks(void)
{
	u64 best_gap = UINT64_MAX;
	u64 best_gpu_ts = 0;
	u64 best_cpu_ts = 0;

	for (int i = 0; i < 100; i++) {
		u64 cpu_ts1 = ktime_now_ns();
		u64 gpu_ts = gpu_time_now_ns();
		u64 cpu_ts2 = ktime_now_ns();

		u64 gap = cpu_ts2 - cpu_ts1;
		if (gap < best_gap) {
			best_gap = gap;
			best_gpu_ts = gpu_ts;
			best_cpu_ts = (cpu_ts1 + cpu_ts2) / 2;
		}
	}

	return best_cpu_ts - best_gpu_ts;
}

/*
 * cuptiGetTimestamp() only settles into its final clock domain once the tracee's
 * CUDA stack is fully up, so we can't calibrate the GPU<->CPU offset back at
 * feature-setup time. Calibrate lazily on the first conversion instead, by which
 * point records are already flowing and the clock is stable. The unlocked check
 * can race for the first few records, but every racer computes the same delta.
 */
static u64 gpu_to_cpu_time_ns(u64 gpu_ts)
{
	static u64 gpu_to_cpu_time_delta_ns;
	if (gpu_to_cpu_time_delta_ns == 0)
		gpu_to_cpu_time_delta_ns = calibrate_gpu_clocks();
	return gpu_ts + gpu_to_cpu_time_delta_ns;
}

static bool cupti_has_kernel9;
static bool cupti_has_kernel11;
static bool cupti_has_memcpy5;
static u32 cupti_version;

/* ==================== CUDA device properties ==================== */

static CUresult (*cu_driver_get_version)(int *version);
static CUresult (*cu_device_get_count)(int *count);
static CUresult (*cu_device_get)(CUdevice *dev, int ordinal);
static CUresult (*cu_device_get_name)(char *name, int len, CUdevice dev);
static CUresult (*cu_device_get_uuid)(u8 uuid[16], CUdevice dev);
static CUresult (*cu_device_total_mem)(u64 *bytes, CUdevice dev);
static CUresult (*cu_device_get_attribute)(int *val, CUdevice_attribute attr, CUdevice dev);

static void cuda_resolve_driver_syms(void)
{
	void *h = dlopen("libcuda.so.1", RTLD_NOLOAD | RTLD_LAZY);
	if (!h) {
		vlog("libcuda.so.1 isn't loaded (%s), no CUDA device properties\n", dlerror());
		return;
	}

	cu_driver_get_version = dlsym(h, "cuDriverGetVersion");
	cu_device_get_count = dlsym(h, "cuDeviceGetCount");
	cu_device_get = dlsym(h, "cuDeviceGet");
	cu_device_get_name = dlsym(h, "cuDeviceGetName");
	cu_device_get_uuid = dlsym(h, "cuDeviceGetUuid_v2") ?: dlsym(h, "cuDeviceGetUuid");
	cu_device_total_mem = dlsym(h, "cuDeviceTotalMem_v2");
	cu_device_get_attribute = dlsym(h, "cuDeviceGetAttribute");

	dlclose(h);
}

static u32 cuda_dev_attr(CUdevice dev, CUdevice_attribute attr)
{
	int val;
	return cu_device_get_attribute(&val, attr, dev) == 0 ? val : 0;
}

static u32 cuda_dev_cnt;
static struct wcuda_device *cuda_devs;

static void cuda_query_devices(void)
{
	int cnt = 0, ver = 0, err;

	cuda_dev_cnt = 0;

	if (!cu_driver_get_version || !cu_device_get_count || !cu_device_get || !cu_device_get_name ||
	    !cu_device_get_uuid || !cu_device_total_mem || !cu_device_get_attribute)
		return;

	err = cu_device_get_count(&cnt);
	if (err) {
		vlog("cuDeviceGetCount() failed (%d), no CUDA device properties\n", err);
		return;
	}

	cu_driver_get_version(&ver);

	cuda_devs = realloc(cuda_devs, cnt * sizeof(*cuda_devs));
	for (int i = 0; i < cnt; i++) {
		struct wcuda_device *d = &cuda_devs[i];
		char name[256] = "";
		CUdevice dev;
		int name_off;

		if (cu_device_get(&dev, i) != 0)
			break;

		cu_device_get_name(name, sizeof(name), dev);
		name_off = strpool__intern(cuda_respool_strs, name);

		*d = (struct wcuda_device) {
			.id = i,
			.name_stroff = name_off < 0 ? 0 : name_off,
			.driver_version = ver,
			.cupti_version = cupti_version,
			.compute_major = cuda_dev_attr(dev, CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MAJOR),
			.compute_minor = cuda_dev_attr(dev, CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MINOR),
			.num_sms = cuda_dev_attr(dev, CU_DEVICE_ATTRIBUTE_MULTIPROCESSOR_COUNT),
			.warp_size = cuda_dev_attr(dev, CU_DEVICE_ATTRIBUTE_WARP_SIZE),
			.max_threads_per_block = cuda_dev_attr(dev, CU_DEVICE_ATTRIBUTE_MAX_THREADS_PER_BLOCK),
			.max_threads_per_sm = cuda_dev_attr(dev, CU_DEVICE_ATTRIBUTE_MAX_THREADS_PER_MULTIPROCESSOR),
			.max_blocks_per_sm = cuda_dev_attr(dev, CU_DEVICE_ATTRIBUTE_MAX_BLOCKS_PER_MULTIPROCESSOR),
			.regs_per_block = cuda_dev_attr(dev, CU_DEVICE_ATTRIBUTE_MAX_REGISTERS_PER_BLOCK),
			.regs_per_sm = cuda_dev_attr(dev, CU_DEVICE_ATTRIBUTE_MAX_REGISTERS_PER_MULTIPROCESSOR),
			.smem_per_block = cuda_dev_attr(dev, CU_DEVICE_ATTRIBUTE_MAX_SHARED_MEMORY_PER_BLOCK),
			.smem_per_block_optin = cuda_dev_attr(dev, CU_DEVICE_ATTRIBUTE_MAX_SHARED_MEMORY_PER_BLOCK_OPTIN),
			.smem_per_sm = cuda_dev_attr(dev, CU_DEVICE_ATTRIBUTE_MAX_SHARED_MEMORY_PER_MULTIPROCESSOR),
			.reserved_smem_per_block = cuda_dev_attr(dev, CU_DEVICE_ATTRIBUTE_RESERVED_SHARED_MEMORY_PER_BLOCK),
			.l2_cache_size = cuda_dev_attr(dev, CU_DEVICE_ATTRIBUTE_L2_CACHE_SIZE),
			.clock_rate_khz = cuda_dev_attr(dev, CU_DEVICE_ATTRIBUTE_CLOCK_RATE),
			.mem_clock_rate_khz = cuda_dev_attr(dev, CU_DEVICE_ATTRIBUTE_MEMORY_CLOCK_RATE),
			.mem_bus_width = cuda_dev_attr(dev, CU_DEVICE_ATTRIBUTE_GLOBAL_MEMORY_BUS_WIDTH),
			.pci_domain = cuda_dev_attr(dev, CU_DEVICE_ATTRIBUTE_PCI_DOMAIN_ID),
			.pci_bus = cuda_dev_attr(dev, CU_DEVICE_ATTRIBUTE_PCI_BUS_ID),
			.pci_device = cuda_dev_attr(dev, CU_DEVICE_ATTRIBUTE_PCI_DEVICE_ID),
		};
		cu_device_total_mem(&d->total_mem, dev);
		cu_device_get_uuid(d->uuid, dev);

		cuda_dev_cnt++;
	}

	vlog("Recorded %u of %d CUDA device(s), driver version %d\n", cuda_dev_cnt, cnt, ver);
}

const struct wcuda_device *cuda_devices(u32 *cnt)
{
	*cnt = cuda_dev_cnt;
	return cuda_devs;
}

void cuda_devices_free(void)
{
	free(cuda_devs);
	cuda_devs = NULL;
	cuda_dev_cnt = 0;
}

static void detect_cupti_version(void)
{
	if (cupti_get_version(&cupti_version) != CUPTI_SUCCESS) {
		elog("FAILED to get CUPTI version!");
		return;
	}
	log("CUPTI version:%u\n", cupti_version);

	cupti_has_kernel9 = cupti_version >= CUPTI_API_VERSION_KERNEL9;
	cupti_has_kernel11 = cupti_version >= CUPTI_API_VERSION_KERNEL11;
	cupti_has_memcpy5 = cupti_version >= CUPTI_API_VERSION_MEMCPY5;
}

static void CUPTIAPI buffer_requested(uint8_t **buffer, size_t *size, size_t *max_num_records)
{
	size_t buf_sz = CUPTI_BUF_SZ;
	uint8_t *buf;

	atomic_add(&cupti_alloc_buf_cnt, 1);

	if (atomic_load(&cupti_phase) >= CUPTI_DRAINING)
		buf_sz = CUPTI_DRAIN_BUF_SZ;

	buf = (uint8_t *)malloc(buf_sz);
	if (!buf) {
		*buffer = NULL;
		*size = 0;
		*max_num_records = 0;
		elog("FAILED to allocate CUPTI activity buffer!\n");
		return;
	}

	if (buf_sz <= CUPTI_DRAIN_BUF_SZ)
		vlog("Giving DRAIN BUFFER (%p, %zu bytes) to CUPTI, we are DRAINING!..\n", buf, buf_sz);
	else
		vlog("CUPTI activity buffer allocated (%p, %zu bytes)\n", buf, buf_sz);

	*buffer = buf;
	*size = buf_sz;
	*max_num_records = 0; /* no limit on number of records */
}

static bool rec_within_session(u64 rec_start_ts, u64 rec_end_ts, u64 sess_start_ts, u64 sess_end_ts)
{
	if (sess_start_ts == 0 || ts_before(rec_end_ts, sess_start_ts))
		return false;
	if (sess_end_ts && ts_after(rec_start_ts, sess_end_ts))
		return false;
	return true;
}

/* keep in sync with the API calls ignored in handle_cupti_record() */
static const CUpti_CallbackId cupti_driver_skip_cbids[] = {
	CUPTI_DRIVER_TRACE_CBID_cuPointerGetAttribute,
	CUPTI_DRIVER_TRACE_CBID_cuPointerGetAttributes,
	CUPTI_DRIVER_TRACE_CBID_cuDevicePrimaryCtxGetState,
	CUPTI_DRIVER_TRACE_CBID_cuCtxGetCurrent,
	CUPTI_DRIVER_TRACE_CBID_cuKernelGetAttribute,
	CUPTI_DRIVER_TRACE_CBID_cuDeviceGetAttribute,
	CUPTI_DRIVER_TRACE_CBID_cuCtxGetDevice,
	CUPTI_DRIVER_TRACE_CBID_cuFuncGetAttribute,
	CUPTI_DRIVER_TRACE_CBID_cuEventQuery,
	CUPTI_DRIVER_TRACE_CBID_cuStreamQuery,
	CUPTI_DRIVER_TRACE_CBID_cuStreamQuery_ptsz,
	CUPTI_DRIVER_TRACE_CBID_cuOccupancyMaxActiveBlocksPerMultiprocessorWithFlags,
	CUPTI_DRIVER_TRACE_CBID_cuStreamIsCapturing,
	CUPTI_DRIVER_TRACE_CBID_cuStreamIsCapturing_ptsz,
	CUPTI_DRIVER_TRACE_CBID_cuStreamGetCaptureInfo,
	CUPTI_DRIVER_TRACE_CBID_cuStreamGetCaptureInfo_ptsz,
	CUPTI_DRIVER_TRACE_CBID_cuThreadExchangeStreamCaptureMode,
	CUPTI_DRIVER_TRACE_CBID_cuStreamGetCaptureInfo_v2,
	CUPTI_DRIVER_TRACE_CBID_cuStreamGetCaptureInfo_v2_ptsz,
	CUPTI_DRIVER_TRACE_CBID_cuKernelGetFunction,
	CUPTI_DRIVER_TRACE_CBID_cuFuncGetName,
	CUPTI_DRIVER_TRACE_CBID_cuKernelGetName,
	CUPTI_DRIVER_TRACE_CBID_cuStreamGetCaptureInfo_v3,
	CUPTI_DRIVER_TRACE_CBID_cuStreamGetCaptureInfo_v3_ptsz,
	CUPTI_DRIVER_TRACE_CBID_cuStreamGetGreenCtx,
	CUPTI_DRIVER_TRACE_CBID_cuCtxGetDevice_v2,
};

static const CUpti_CallbackId cupti_runtime_skip_cbids[] = {
	CUPTI_RUNTIME_TRACE_CBID_cudaGetLastError_v3020,
	CUPTI_RUNTIME_TRACE_CBID_cudaPeekAtLastError_v3020,
	CUPTI_RUNTIME_TRACE_CBID_cudaGetDevice_v3020,
	CUPTI_RUNTIME_TRACE_CBID_cudaStreamIsCapturing_v10000,
	CUPTI_RUNTIME_TRACE_CBID_cudaStreamQuery_v3020,
	CUPTI_RUNTIME_TRACE_CBID_cudaEventQuery_v3020,
	CUPTI_RUNTIME_TRACE_CBID_cudaPointerGetAttributes_v4000,
	CUPTI_RUNTIME_TRACE_CBID_cudaDeviceGetAttribute_v5000,
	CUPTI_RUNTIME_TRACE_CBID_cudaStreamQuery_ptsz_v7000,
	CUPTI_RUNTIME_TRACE_CBID_cudaOccupancyMaxActiveBlocksPerMultiprocessorWithFlags_v7000,
	CUPTI_RUNTIME_TRACE_CBID_cudaStreamGetCaptureInfo_v10010,
	CUPTI_RUNTIME_TRACE_CBID_cudaStreamGetCaptureInfo_ptsz_v10010,
	CUPTI_RUNTIME_TRACE_CBID_cudaThreadExchangeStreamCaptureMode_v10010,
	CUPTI_RUNTIME_TRACE_CBID_cudaGetFuncBySymbol_v11000,
	CUPTI_RUNTIME_TRACE_CBID_cudaStreamGetCaptureInfo_v2_v11030,
	CUPTI_RUNTIME_TRACE_CBID_cudaStreamGetCaptureInfo_v2_ptsz_v11030,
	CUPTI_RUNTIME_TRACE_CBID_cudaStreamGetCaptureInfo_v12030,
	CUPTI_RUNTIME_TRACE_CBID_cudaStreamGetCaptureInfo_ptsz_v12030,
};

static int handle_cupti_record(CUpti_Activity *rec)
{
	switch (rec->kind) {
	case CUPTI_ACTIVITY_KIND_KERNEL:
	case CUPTI_ACTIVITY_KIND_CONCURRENT_KERNEL: {
		CUpti_ActivityKernel4 *r = (CUpti_ActivityKernel4 *)rec;
		CUpti_ActivityKernel9 *r9 = cupti_has_kernel9 ? (CUpti_ActivityKernel9 *)rec : NULL;
		CUpti_ActivityKernel11 *r11 = cupti_has_kernel11 ? (CUpti_ActivityKernel11 *)rec : NULL;

		u64 start_ts = gpu_to_cpu_time_ns(r->start);
		u64 end_ts = gpu_to_cpu_time_ns(r->end);
		if (!rec_within_session(start_ts, end_ts, run_ctx->sess_start_ts, run_ctx->sess_end_ts))
			return -ENODATA;

		int name_off = strpool__intern(cuda_respool_strs, r->name);
		struct wcuda_event e = {
			.sz = sizeof(e),
			.kind = WCK_CUDA_KERNEL,
			.ts = start_ts,
			.cuda_kernel = {
				.end_ts = end_ts,
				.name_off = name_off < 0 ? 0 : name_off,
				.corr_id = r->correlationId,
				.device_id = r->deviceId,
				.stream_id = r->streamId,
				.ctx_id = r->contextId,
				.grid_x = r->gridX,
				.grid_y = r->gridY,
				.grid_z = r->gridZ,
				.block_x = r->blockX,
				.block_y = r->blockY,
				.block_z = r->blockZ,
				.static_smem = r->staticSharedMemory,
				.dynamic_smem = r->dynamicSharedMemory,
				.local_mem_per_thread = r->localMemoryPerThread,
				.smem_carveout = r->sharedMemoryExecuted,
				.regs_per_thread = r->registersPerThread,
			},
		};
		if (r9) {
			e.cuda_kernel.channel_type = r9->channelType;
			e.cuda_kernel.channel_id = r9->channelID;
			e.cuda_kernel.graph_id = r9->graphId;
			e.cuda_kernel.graph_node_id = r9->graphNodeId;
			e.cuda_kernel.cluster_x = r9->clusterX;
			e.cuda_kernel.cluster_y = r9->clusterY;
			e.cuda_kernel.cluster_z = r9->clusterZ;
		}
		if (r11)
			e.cuda_kernel.priority = r11->priority;
		return cuda_dump_event(&e);
	}
	case CUPTI_ACTIVITY_KIND_MEMCPY: {
		CUpti_ActivityMemcpy *r = (CUpti_ActivityMemcpy *)rec;
		CUpti_ActivityMemcpy5 *r5 = cupti_has_memcpy5 ? (CUpti_ActivityMemcpy5 *)rec : NULL;

		u64 start_ts = gpu_to_cpu_time_ns(r->start);
		u64 end_ts = gpu_to_cpu_time_ns(r->end);
		if (!rec_within_session(start_ts, end_ts, run_ctx->sess_start_ts, run_ctx->sess_end_ts))
			return -ENODATA;

		struct wcuda_event e = {
			.sz = sizeof(e),
			.kind = WCK_CUDA_MEMCPY,
			.ts = start_ts,
			.cuda_memcpy = {
				.end_ts = end_ts,
				.byte_cnt = r->bytes,
				.copy_kind = r->copyKind,
				.src_kind = r->srcKind,
				.dst_kind = r->dstKind,
				.corr_id = r->correlationId,
				.device_id = r->deviceId,
				.src_device_id = r->deviceId,
				.dst_device_id = r->deviceId,
				.stream_id = r->streamId,
				.ctx_id = r->contextId,
			},
		};
		if (r5) {
			e.cuda_memcpy.channel_type = r5->channelType;
			e.cuda_memcpy.channel_id = r5->channelID;
			e.cuda_memcpy.graph_id = r5->graphId;
			e.cuda_memcpy.graph_node_id = r5->graphNodeId;
		}
		return cuda_dump_event(&e);
	}
	case CUPTI_ACTIVITY_KIND_MEMCPY2: {
		CUpti_ActivityMemcpyPtoP *r = (CUpti_ActivityMemcpyPtoP *)rec;
		CUpti_ActivityMemcpyPtoP4 *r4 = cupti_has_memcpy5 ? (CUpti_ActivityMemcpyPtoP4 *)rec : NULL;

		u64 start_ts = gpu_to_cpu_time_ns(r->start);
		u64 end_ts = gpu_to_cpu_time_ns(r->end);
		if (!rec_within_session(start_ts, end_ts, run_ctx->sess_start_ts, run_ctx->sess_end_ts))
			return -ENODATA;

		struct wcuda_event e = {
			.sz = sizeof(e),
			.kind = WCK_CUDA_MEMCPY,
			.ts = start_ts,
			.cuda_memcpy = {
				.end_ts = end_ts,
				.byte_cnt = r->bytes,
				.copy_kind = r->copyKind,
				.src_kind = r->srcKind,
				.dst_kind = r->dstKind,
				.corr_id = r->correlationId,
				.device_id = r->deviceId,
				.src_device_id = r->srcDeviceId,
				.dst_device_id = r->dstDeviceId,
				.stream_id = r->streamId,
				.ctx_id = r->contextId,
			},
		};
		if (r4) {
			e.cuda_memcpy.channel_type = r4->channelType;
			e.cuda_memcpy.channel_id = r4->channelID;
			e.cuda_memcpy.graph_id = r4->graphId;
			e.cuda_memcpy.graph_node_id = r4->graphNodeId;
		}
		return cuda_dump_event(&e);
	}
	case CUPTI_ACTIVITY_KIND_DRIVER:
	case CUPTI_ACTIVITY_KIND_RUNTIME: {
		CUpti_ActivityAPI *r = (CUpti_ActivityAPI *)rec;

		u64 start_ts = gpu_to_cpu_time_ns(r->start);
		u64 end_ts = gpu_to_cpu_time_ns(r->end);
		if (!rec_within_session(start_ts, end_ts, run_ctx->sess_start_ts, run_ctx->sess_end_ts))
			return -ENODATA;

		enum wcuda_cuda_api_kind kind;
		if (rec->kind == CUPTI_ACTIVITY_KIND_DRIVER) {
			kind = WCUDA_CUDA_API_DRIVER;
			/* ignore not interesting but very spammy API calls */
			switch (r->cbid) {
			case CUPTI_DRIVER_TRACE_CBID_cuPointerGetAttribute:
			case CUPTI_DRIVER_TRACE_CBID_cuPointerGetAttributes:
			case CUPTI_DRIVER_TRACE_CBID_cuDevicePrimaryCtxGetState:
			case CUPTI_DRIVER_TRACE_CBID_cuCtxGetCurrent:
			case CUPTI_DRIVER_TRACE_CBID_cuKernelGetAttribute:
			case CUPTI_DRIVER_TRACE_CBID_cuDeviceGetAttribute:
			case CUPTI_DRIVER_TRACE_CBID_cuCtxGetDevice:
			case CUPTI_DRIVER_TRACE_CBID_cuFuncGetAttribute:
			case CUPTI_DRIVER_TRACE_CBID_cuEventQuery:
			case CUPTI_DRIVER_TRACE_CBID_cuStreamQuery:
			case CUPTI_DRIVER_TRACE_CBID_cuStreamQuery_ptsz:
			case CUPTI_DRIVER_TRACE_CBID_cuOccupancyMaxActiveBlocksPerMultiprocessorWithFlags:
			case CUPTI_DRIVER_TRACE_CBID_cuStreamIsCapturing:
			case CUPTI_DRIVER_TRACE_CBID_cuStreamIsCapturing_ptsz:
			case CUPTI_DRIVER_TRACE_CBID_cuStreamGetCaptureInfo:
			case CUPTI_DRIVER_TRACE_CBID_cuStreamGetCaptureInfo_ptsz:
			case CUPTI_DRIVER_TRACE_CBID_cuThreadExchangeStreamCaptureMode:
			case CUPTI_DRIVER_TRACE_CBID_cuStreamGetCaptureInfo_v2:
			case CUPTI_DRIVER_TRACE_CBID_cuStreamGetCaptureInfo_v2_ptsz:
			case CUPTI_DRIVER_TRACE_CBID_cuKernelGetFunction:
			case CUPTI_DRIVER_TRACE_CBID_cuFuncGetName:
			case CUPTI_DRIVER_TRACE_CBID_cuKernelGetName:
			case CUPTI_DRIVER_TRACE_CBID_cuStreamGetCaptureInfo_v3:
			case CUPTI_DRIVER_TRACE_CBID_cuStreamGetCaptureInfo_v3_ptsz:
			case CUPTI_DRIVER_TRACE_CBID_cuStreamGetGreenCtx:
			case CUPTI_DRIVER_TRACE_CBID_cuCtxGetDevice_v2:
				return -ENODATA;
			default:
				break;
			}
		} else {
			kind = WCUDA_CUDA_API_RUNTIME;
			/* ignore not interesting but very spammy API calls */
			switch (r->cbid) {
			case CUPTI_RUNTIME_TRACE_CBID_cudaGetLastError_v3020:
			case CUPTI_RUNTIME_TRACE_CBID_cudaPeekAtLastError_v3020:
			case CUPTI_RUNTIME_TRACE_CBID_cudaGetDevice_v3020:
			case CUPTI_RUNTIME_TRACE_CBID_cudaStreamIsCapturing_v10000:
			case CUPTI_RUNTIME_TRACE_CBID_cudaStreamQuery_v3020:
			case CUPTI_RUNTIME_TRACE_CBID_cudaEventQuery_v3020:
			case CUPTI_RUNTIME_TRACE_CBID_cudaPointerGetAttributes_v4000:
			case CUPTI_RUNTIME_TRACE_CBID_cudaDeviceGetAttribute_v5000:
			case CUPTI_RUNTIME_TRACE_CBID_cudaStreamQuery_ptsz_v7000:
			case CUPTI_RUNTIME_TRACE_CBID_cudaOccupancyMaxActiveBlocksPerMultiprocessorWithFlags_v7000:
			case CUPTI_RUNTIME_TRACE_CBID_cudaStreamGetCaptureInfo_v10010:
			case CUPTI_RUNTIME_TRACE_CBID_cudaStreamGetCaptureInfo_ptsz_v10010:
			case CUPTI_RUNTIME_TRACE_CBID_cudaThreadExchangeStreamCaptureMode_v10010:
			case CUPTI_RUNTIME_TRACE_CBID_cudaGetFuncBySymbol_v11000:
			case CUPTI_RUNTIME_TRACE_CBID_cudaStreamGetCaptureInfo_v2_v11030:
			case CUPTI_RUNTIME_TRACE_CBID_cudaStreamGetCaptureInfo_v2_ptsz_v11030:
			case CUPTI_RUNTIME_TRACE_CBID_cudaStreamGetCaptureInfo_v12030:
			case CUPTI_RUNTIME_TRACE_CBID_cudaStreamGetCaptureInfo_ptsz_v12030:
				return -ENODATA;
			default:
				break;
			}
		}

		struct wcuda_event e = {
			.sz = sizeof(e),
			.kind = WCK_CUDA_API,
			.ts = start_ts,
			.cuda_api = {
				.end_ts = end_ts,
				.kind = kind,
				.corr_id = r->correlationId,
				.pid = r->processId,
				.tid = r->threadId,
				.cbid = r->cbid,
				.ret_val = r->returnValue,
			},
		};
		return cuda_dump_event(&e);
	}
	case CUPTI_ACTIVITY_KIND_MEMSET: {
		CUpti_ActivityMemset *r = (CUpti_ActivityMemset *)rec;
		CUpti_ActivityMemset4 *r4 = cupti_has_memcpy5 ? (CUpti_ActivityMemset4 *)rec : NULL;

		u64 start_ts = gpu_to_cpu_time_ns(r->start);
		u64 end_ts = gpu_to_cpu_time_ns(r->end);
		if (!rec_within_session(start_ts, end_ts, run_ctx->sess_start_ts, run_ctx->sess_end_ts))
			return -ENODATA;

		struct wcuda_event e = {
			.sz = sizeof(e),
			.kind = WCK_CUDA_MEMSET,
			.ts = start_ts,
			.cuda_memset = {
				.end_ts = end_ts,
				.byte_cnt = r->bytes,
				.corr_id = r->correlationId,
				.device_id = r->deviceId,
				.ctx_id = r->contextId,
				.stream_id = r->streamId,
				.value = r->value,
				.mem_kind = r->memoryKind,
			},
		};
		if (r4) {
			e.cuda_memset.channel_type = r4->channelType;
			e.cuda_memset.channel_id = r4->channelID;
			e.cuda_memset.graph_id = r4->graphId;
			e.cuda_memset.graph_node_id = r4->graphNodeId;
		}
		return cuda_dump_event(&e);
	}
	case CUPTI_ACTIVITY_KIND_SYNCHRONIZATION: {
		CUpti_ActivitySynchronization *r = (CUpti_ActivitySynchronization *)rec;

		u64 start_ts = gpu_to_cpu_time_ns(r->start);
		u64 end_ts = gpu_to_cpu_time_ns(r->end);
		if (!rec_within_session(start_ts, end_ts, run_ctx->sess_start_ts, run_ctx->sess_end_ts))
			return -ENODATA;

		struct wcuda_event e = {
			.sz = sizeof(e),
			.kind = WCK_CUDA_SYNC,
			.ts = start_ts,
			.cuda_sync = {
				.end_ts = end_ts,
				.corr_id = r->correlationId,
				.stream_id = r->streamId,
				.ctx_id = r->contextId,
				.event_id = r->cudaEventId,
				.sync_type = r->type,
			},
		};
		return cuda_dump_event(&e);
	}
	case CUPTI_ACTIVITY_KIND_OVERHEAD: {
		CUpti_ActivityOverhead *r = (CUpti_ActivityOverhead *)rec;

		u64 start_ts = gpu_to_cpu_time_ns(r->start);
		u64 end_ts = gpu_to_cpu_time_ns(r->end);
		if (!rec_within_session(start_ts, end_ts, run_ctx->sess_start_ts, run_ctx->sess_end_ts))
			return -ENODATA;

		struct wcuda_event e = {
			.sz = sizeof(e),
			.kind = WCK_CUDA_OVERHEAD,
			.ts = start_ts,
			.cuda_overhead = {
				.end_ts = end_ts,
				.overhead_kind = r->overheadKind,
				.object_kind = r->objectKind,
			},
		};
		switch (r->objectKind) {
		case CUPTI_ACTIVITY_OBJECT_PROCESS:
			e.cuda_overhead.pt.pid = r->objectId.pt.processId;
			break;
		case CUPTI_ACTIVITY_OBJECT_THREAD:
			e.cuda_overhead.pt.pid = r->objectId.pt.processId;
			e.cuda_overhead.pt.tid = r->objectId.pt.threadId;
			break;
		case CUPTI_ACTIVITY_OBJECT_DEVICE:
		case CUPTI_ACTIVITY_OBJECT_CONTEXT:
		case CUPTI_ACTIVITY_OBJECT_STREAM:
			e.cuda_overhead.dcs.device_id = r->objectId.dcs.deviceId;
			e.cuda_overhead.dcs.ctx_id = r->objectId.dcs.contextId;
			e.cuda_overhead.dcs.stream_id = r->objectId.dcs.streamId;
			break;
		default:
			break;
		}
		return cuda_dump_event(&e);
	}
	case CUPTI_ACTIVITY_KIND_CUDA_EVENT:
		/*
		 * XXX: event is a means to connect GPU-side sync scope with CPU-side sync API call,
		 * but it has no time stamp, so hard to integrate into wprof right now
		 */
		break;
	default:
		vlog("  Activity kind: %d\n", rec->kind);
		break;
	}

	return -ENODATA;
}

static void CUPTIAPI buffer_completed(CUcontext ctx, uint32_t stream_id, uint8_t *buf,
				      size_t buf_sz, size_t data_sz)
{
	CUptiResult status;
	long err_cnt = 0;
	size_t drop_cnt = 0;
	long rec_cnt = 0;
	long ignore_cnt = 0;

	vlog("CUPTI activity buffer completed (%p, sz %zu, data_sz %zu)\n", buf, buf_sz, data_sz);

	if (buf_sz <= CUPTI_DRAIN_BUF_SZ) {
		free(buf);
		return;
	}

	atomic_store(&cupti_processing, 1);

	enum cupti_phase phase = atomic_load(&cupti_phase);
	if (phase >= CUPTI_DRAINED || data_sz == 0 || run_ctx->sess_start_ts == 0) {
		free(buf);
		atomic_store(&cupti_processing, 0);
		return;
	}

	CUpti_Activity *rec = NULL;
	while (true) {
		status = cupti_activity_get_next_record(buf, data_sz, &rec);
		if (status == CUPTI_ERROR_MAX_LIMIT_REACHED)
			break;
		if (status != CUPTI_SUCCESS) {
			elog("Failed to get next CUPTI activity record: %d (%s)\n",
			     status, cupti_errstr(status));
			break;
		}

		int err = handle_cupti_record(rec);
		if (err == -ENODATA) {
			ignore_cnt += 1;
		} else if (err) {
			elog("Failed to handle record #%zu: %d\n", rec_cnt, err);
			err_cnt += 1;
		} else {
			rec_cnt += 1;
		}
	}

	status = cupti_activity_get_num_dropped_records(ctx, stream_id, &drop_cnt);
	if (status != CUPTI_SUCCESS) {
		elog("Failed to get number of CUPTI activity dropped record count: %d (%s)!\n",
			status, cupti_errstr(status));
	} else if (drop_cnt > 0) {
		elog("!!! CUPTI Activity API dropped %zu records!\n", drop_cnt);
	}

	free(buf);

	vlog("Processed %zu CUPTI activity records (%ld errors, %zu dropped, %ld ignored).\n",
	     rec_cnt, err_cnt, drop_cnt, ignore_cnt);

	atomic_add(&run_ctx->cupti_rec_cnt, rec_cnt);
	atomic_add(&run_ctx->cupti_drop_cnt, drop_cnt);
	atomic_add(&run_ctx->cupti_err_cnt, err_cnt);
	atomic_add(&run_ctx->cupti_ignore_cnt, ignore_cnt);
	atomic_add(&run_ctx->cupti_buf_cnt, 1);
	atomic_add(&run_ctx->cupti_data_sz, data_sz);

	atomic_store(&cupti_processing, 0);
}

static bool cupti_lazy_init(void)
{
	cupti_handle = dlopen("libcupti.so", RTLD_NOLOAD | RTLD_LAZY);
	if (cupti_handle) {
		struct link_map *lm;
		int ret = dlinfo(cupti_handle, RTLD_DI_LINKMAP, &lm);
		vlog("Found %s (base %lx, handle %lx)!\n",
				ret == 0 ? lm->l_name : "libcupti.so",
				ret == 0 ? lm->l_addr: -1,
				(long)cupti_handle);
	} else {
		/* call dlerror() regardless to clear error */
		const char *err_msg = dlerror();
		vlog("Failed to find libcupti.so: %s!\n", err_msg);
	}

	for (int i = 0; i < ARRAY_SIZE(cupti_resolve_syms); i++) {
		const char *sym_name = cupti_resolve_syms[i].sym_name;
		void **sym_pptr = (void **)cupti_resolve_syms[i].sym_pptr;
		*sym_pptr = dyn_resolve_sym(sym_name, cupti_handle);
		if (!*sym_pptr)
			return false;
	}

	cupti_activity_enable_driver_api = dlsym(cupti_handle ?: RTLD_DEFAULT, "cuptiActivityEnableDriverApi");
	cupti_activity_enable_runtime_api = dlsym(cupti_handle ?: RTLD_DEFAULT, "cuptiActivityEnableRuntimeApi");
	cupti_activity_enable_all_sync_records = dlsym(cupti_handle ?: RTLD_DEFAULT, "cuptiActivityEnableAllSyncRecords");

	cupti_phase = CUPTI_INITIALIZED;

	return true;
}

static CUpti_ActivityKind cupti_act_kinds[] = {
	CUPTI_ACTIVITY_KIND_CONCURRENT_KERNEL,
	CUPTI_ACTIVITY_KIND_MEMCPY,
	CUPTI_ACTIVITY_KIND_MEMCPY2,
	CUPTI_ACTIVITY_KIND_DRIVER,
	CUPTI_ACTIVITY_KIND_RUNTIME,
	CUPTI_ACTIVITY_KIND_MEMSET,
	CUPTI_ACTIVITY_KIND_SYNCHRONIZATION,
	CUPTI_ACTIVITY_KIND_OVERHEAD,
};

static const char *cupti_act_kind_strs[] = {
	[CUPTI_ACTIVITY_KIND_CONCURRENT_KERNEL] = "CONCURRENT_KERNEL",
	[CUPTI_ACTIVITY_KIND_MEMCPY] = "MEMCPY",
	[CUPTI_ACTIVITY_KIND_MEMCPY2] = "MEMCPY2",
	[CUPTI_ACTIVITY_KIND_DRIVER] = "DRIVER",
	[CUPTI_ACTIVITY_KIND_RUNTIME] = "RUNTIME",
	[CUPTI_ACTIVITY_KIND_MEMSET] = "MEMSET",
	[CUPTI_ACTIVITY_KIND_SYNCHRONIZATION] = "SYNCHRONIZATION",
	[CUPTI_ACTIVITY_KIND_CUDA_EVENT] = "EVENT",
	[CUPTI_ACTIVITY_KIND_OVERHEAD] = "OVERHEAD",
};

static const char *cupti_act_kind_str(CUpti_ActivityKind kind)
{
	if (kind < 0 || kind >= ARRAY_SIZE(cupti_act_kind_strs))
		return "???";

	return cupti_act_kind_strs[kind] ?: "???";
}

void finalize_cupti_activities(void);

/* Initialize CUPTI activity setup */
int init_cupti_activities(void)
{
	if (!cupti_lazy_init()) {
		elog("Failed to find and resolve CUPTI library!\n");
		return -ESRCH;
	}

	detect_cupti_version();
	cuda_resolve_driver_syms();

	vlog("CUPTI setup successfully initialized.\n");

	return 0;
}

static void cupti_callback(void *userdata, CUpti_CallbackDomain domain, CUpti_CallbackId cbid, const void *cbdata);

static void cupti_enable_subscription(void)
{
	CUptiResult ret;

	/*
	 * We can enable subscription domains early if CUDA stack traces are requested (so that we
	 * get that USDT triggered; or we can do it at the very end just to do CUPTI finalization
	 */
	if (cupti_subscr_enabled)
		return;

	vlog("Enabling CUPTI_CB_DOMAIN_RUNTIME_API subscription...\n");
	ret = cupti_enable_domain(1, cupti_subscr, CUPTI_CB_DOMAIN_RUNTIME_API);
	if (ret != CUPTI_SUCCESS)
		elog("Failed to enable CUPTI_CB_DOMAIN_RUNTIME_API subscription: %d (%s)\n", ret, cupti_errstr(ret));

	vlog("Enabling CUPTI_CB_DOMAIN_DRIVER_API subscription...\n");
	ret = cupti_enable_domain(1, cupti_subscr, CUPTI_CB_DOMAIN_DRIVER_API);
	if (ret != CUPTI_SUCCESS)
		elog("Failed to enable CUPTI_CB_DOMAIN_DRIVER_API subscription: %d (%s)\n", ret, cupti_errstr(ret));

	cupti_subscr_enabled = true;
}

static void cupti_disable_spammy_apis(void)
{
	CUptiResult ret;

	if (!cupti_activity_enable_driver_api || !cupti_activity_enable_runtime_api) {
		vlog("CUPTI can't disable activity records of individual API calls.\n");
		return;
	}

	for (int i = 0; i < ARRAY_SIZE(cupti_driver_skip_cbids); i++) {
		ret = cupti_activity_enable_driver_api(cupti_driver_skip_cbids[i], 0);
		if (ret != CUPTI_SUCCESS) {
			vlog("Failed to disable CUPTI activity records of driver API %u: %d (%s)\n",
			     cupti_driver_skip_cbids[i], ret, cupti_errstr(ret));
		}
	}
	for (int i = 0; i < ARRAY_SIZE(cupti_runtime_skip_cbids); i++) {
		ret = cupti_activity_enable_runtime_api(cupti_runtime_skip_cbids[i], 0);
		if (ret != CUPTI_SUCCESS) {
			vlog("Failed to disable CUPTI activity records of runtime API %u: %d (%s)\n",
			     cupti_runtime_skip_cbids[i], ret, cupti_errstr(ret));
		}
	}

	vlog("CUPTI activity records of spammy API calls disabled.\n");
}

static void cupti_disable_spammy_sync_records(void)
{
	CUptiResult ret;

	if (!cupti_activity_enable_all_sync_records) {
		vlog("CUPTI can't disable sync records of not ready event and stream queries.\n");
		return;
	}

	ret = cupti_activity_enable_all_sync_records(0);
	if (ret != CUPTI_SUCCESS) {
		vlog("Failed to disable CUPTI sync records of not ready event and stream queries: %d (%s)\n",
		     ret, cupti_errstr(ret));
		return;
	}

	vlog("CUPTI sync records of not ready event and stream queries disabled.\n");
}

int start_cupti_activities(void)
{
	CUptiResult ret;
	int err = -EPROTO;

	vlog("Calling cuptiSubscribe()...\n");

	ret = cupti_subscribe(&cupti_subscr, cupti_callback, NULL);
	if (ret == CUPTI_ERROR_MULTIPLE_SUBSCRIBERS_NOT_SUPPORTED) {
		/*
		 * Most likely CUDA/GPU isn't used by this process (or, unlikely,
		 * another CUPTI tool is active). The caller maps -EBUSY to
		 * FEAT_IGNORED; record the reason here, where we actually know it.
		 */
		elog("No CUDA is used by this process or another CUPTI tool is active right now! Bailing...\n");
		inj_set_feat_hint(run_ctx->cuda_feat_hint, "CUDA/GPU not used by this process (or CUPTI in use by another tool)");
		return -EBUSY;
	} else if (ret != CUPTI_SUCCESS) {
		elog("Failed to perform CUPTI subscription: %d (%s)!\n", ret, cupti_errstr(ret));
		return -EPROTO;
	}

	atomic_store(&cupti_phase, CUPTI_SUBSCR);

	vlog("Calling cuptiGetThreadIdType()...\n");
	ret = cupti_get_thread_id_type(&cupti_old_thread_id_type);
	if (ret != CUPTI_SUCCESS) {
		elog("Failed to get current thread ID type: %d (%s)!\n", ret, cupti_errstr(ret));
		goto unsubscr;
	}

	if (cupti_old_thread_id_type != CUPTI_ACTIVITY_THREAD_ID_TYPE_SYSTEM) {
		/*
		 * Ask CUPTI to give use real (though may be namespaced) thread ID,
		 * not pthread_self() garbage
		 */
		ret = cupti_set_thread_id_type(CUPTI_ACTIVITY_THREAD_ID_TYPE_SYSTEM);
		if (ret != CUPTI_SUCCESS) {
			elog("Failed to set current thread ID type to system one: %d (%s)!\n", ret, cupti_errstr(ret));
			goto unsubscr;
		}
	}

	/* Register callbacks for activity buffer management */
	vlog("Calling cuptiActivityRegisterCallbacks()...\n");
	ret = cupti_activity_register_callbacks(buffer_requested, buffer_completed);
	if (ret != CUPTI_SUCCESS) {
		elog("Failed to register CUPTI activity callbacks: %d (%s)!\n",
		     ret, cupti_errstr(ret));
		cupti_set_thread_id_type(cupti_old_thread_id_type);
		goto unsubscr;
	}

	vlog("CUPTI activity callbacks registered.\n");

	/* Subscribe to various activity kinds */
	for (int i = 0; i < ARRAY_SIZE(cupti_act_kinds); i++) {
		CUpti_ActivityKind kind = cupti_act_kinds[i];

		ret = cupti_activity_enable(kind);
		if (ret != CUPTI_SUCCESS) {
			err = -EINVAL;
			elog("Failed to subscribe to CUPTI activity kind '%s': %d (%s)!\n",
			     cupti_act_kind_str(kind), ret, cupti_errstr(ret));
			goto cleanup;
		}
		vlog("CUPTI activity kind '%s' activated successfully.\n", cupti_act_kind_str(kind));
	}

	cupti_disable_spammy_apis();
	cupti_disable_spammy_sync_records();

	if (run_ctx->use_usdts)
		cupti_enable_subscription();

	vlog("CUPTI activity subscription initialized successfully.\n");

	cuda_query_devices();
	
	return 0;

unsubscr:
	(void)cupti_unsubscribe(cupti_subscr);
cleanup:
	finalize_cupti_activities();
	return err;
}

static void cupti_finalize_cb(bool do_finalize)
{
	/* deactivate any activity we might have activated */
	for (int i = 0; i < ARRAY_SIZE(cupti_act_kinds); i++) {
		CUpti_ActivityKind kind = cupti_act_kinds[i];

		vlog("Disabling CUPTI activity %s...\n", cupti_act_kind_str(kind));
		(void)cupti_activity_disable(kind);
	}

	if (cupti_old_thread_id_type != CUPTI_ACTIVITY_THREAD_ID_TYPE_SYSTEM) {
		vlog("Restoring original CUPTI thread ID type setting...\n");
		(void)cupti_set_thread_id_type(cupti_old_thread_id_type);
	}

	/*
	 * Make sure any remaining accummulated records between last flush and
	 * disabling activities are drained and buffers are freed properly
	 */
	vlog("Flushing CUPTI activity buffers again...\n");
	/* drain buffers forcefully to avoid getting our callbacks called */
	(void)cupti_activity_flush_all(CUPTI_ACTIVITY_FLAG_FLUSH_FORCED);

	vlog("Unsubscribing from CUPTI...\n");
	cupti_unsubscribe(cupti_subscr);

	/*
	 * cuptiFinalize() has to run from inside a CUPTI callback (serialized by
	 * CUPTI, with no CUDA API in flight on this thread), so only the callback
	 * path asks for it. The fallback path -- finalize_cupti_activities() giving
	 * up because the tracee went CUDA-idle -- runs on the worker thread with no
	 * such guarantee, so it skips cuptiFinalize() and only tears down our
	 * subscription. Unsubscribing already stops every one of our callbacks,
	 * which is what keeps a later CUDA call from firing them against torn-down
	 * state; the skipped finalize just leaks CUPTI-internal state, which is
	 * harmless since libcupti is dlclosed right after and the tracee keeps its
	 * own reference to it.
	 */
	if (do_finalize) {
		vlog("Finalizing CUPTI...\n");
		cupti_finalize();
	}

	vlog("CUPTI finalization DONE.\n");
}

static volatile bool cupti_finalizing __aligned(64) = false;
static long cupti_fini_cnt = 0;
static int cupti_fini_pipe_fds[2] = {-1, -1};

/*
 * How long finalize_cupti_activities() waits for the tracee's next CUDA API call
 * to drive callback-based cuptiFinalize() before forcing teardown itself. Kept
 * well under wprof's LIBWPROFINJ_TEARDOWN_TIMEOUT_MS (60s) so the worker finishes
 * and signals worker_thread_done in time for clean ptrace retraction. In an
 * actively-training tracee a CUDA call arrives within microseconds; this only
 * ever elapses when the tracee has gone CUDA-idle at teardown.
 */
#define CUPTI_FINALIZE_WAIT_MS 5000

static __thread CUpti_CallbackId cur_cbid = 0;
static __thread CUpti_CallbackDomain cur_domain = 0;

static void cupti_callback(void *userdata, CUpti_CallbackDomain domain, CUpti_CallbackId cbid, const void *cbdata)
{
	if (domain != CUPTI_CB_DOMAIN_DRIVER_API && domain != CUPTI_CB_DOMAIN_RUNTIME_API)
		return;

	const CUpti_CallbackData *cb = cbdata;

	if (!run_ctx->use_usdts)
		goto skip_usdt;

	if (cb->callbackSite == CUPTI_API_ENTER) {
		if (cur_cbid) /* we have ongoing tracked CBID, ignore this one */
			goto skip_usdt;

		switch (cuda_api_category(domain, cbid)) {
		case CUDA_CAT_LAUNCH:
		case CUDA_CAT_SYNC:
		case CUDA_CAT_MEM:
			/*
			 * Some higher-level API calls, e.g., cudaLaunchKernel, will
			 * eventually call lower-level API (i.e., cuLaunchKernel).
			 * CUPTI will trigger callback for both, but cuLaunchKernel
			 * is not the actual API that was triggered by user code,
			 * so we want to ignore it.
			 * For this we keep current active "interesting" CBID,
			 * and reset it in a matching CUPTI_API_EXIT callsite.
			 */
			cur_cbid = cbid;
			cur_domain = domain;
			USDT(wprof, cuda_call, domain, cbid, cb->correlationId);
			break;
		case CUDA_CAT_OTHER:
			break;
		}
	} else { /* CUPTI_API_EXIT */
		if (cur_domain == domain && cur_cbid == cbid) {
			cur_domain = 0;
			cur_cbid = 0;
		}
	}

skip_usdt:
	if (cb->callbackSite != CUPTI_API_EXIT)
		return;

	if (!cupti_finalizing)
		return;

	/* make sure only one thread performs finalization */
	if (atomic_add(&cupti_fini_cnt, 1) == 1) {
		vlog("CUDA callback thread (TID %d) is finalizing CUPTI....\n", gettid());
		cupti_finalize_cb(true /* do_finalize: safe from inside the callback */);
		cupti_finalizing = false;
		/* unblock other CUDA threads and wprofinj thread by closing write end of pipe */
		vlog("CUDA callback thread (TID %d) is DONE, waking everyone up.\n", gettid());
		close(cupti_fini_pipe_fds[1]);
	}
}

/* Finalize CUPTI and flush any remaining activity records */
void finalize_cupti_activities(void)
{
	enum cupti_phase phase = atomic_load(&cupti_phase);
	if (phase < CUPTI_INITIALIZED)
		return;

	if (phase == CUPTI_INITIALIZED)
		goto unload_cupti; /* we didn't really subscribe */

	vlog("Starting DRAINING phase...\n");
	atomic_store(&cupti_phase, CUPTI_DRAINING);

	bool live = true || atomic_load(&cupti_alloc_buf_cnt) > 0;
	if (live) {
		vlog("Flushing CUPTI activity buffers...\n");
		/* drain buffers forcefully to avoid getting our callbacks called */
		(void)cupti_activity_flush_all(CUPTI_ACTIVITY_FLAG_FLUSH_FORCED);

		vlog("Moving to DRAINED phase and waiting for CUPTI activity processing to cease...\n");
		atomic_store(&cupti_phase, CUPTI_DRAINED);
		while (atomic_load(&cupti_processing) != 0)
			sched_yield();
	} else {
		vlog("Skipping CUPTI activity flush as CUPTI doesn't seem to be active!\n");
	}

	vlog("Finalizing CUDA data dump...\n");
	int err = cuda_dump_finalize();
	if (err) /* not much we can do about that, but report it loudly */
		elog("!!! CUDA dump finalization returned error: %d\n", err);

	if (live && inj_exiting) {
		vlog("Process is exiting, tearing down CUPTI subscription right away...\n");
		cupti_finalize_cb(false /* do_finalize: unsafe off the callback */);
	} else if (live) {
		if (pipe2(cupti_fini_pipe_fds, O_CLOEXEC) < 0)
			elog("Failed to create pipe FDs: %d!\n", -errno);

		cupti_finalizing = true;

		cupti_enable_subscription();

		/*
		 * cuptiFinalize() must run from inside a CUPTI callback, so we re-enable
		 * the callback subscription and wait for the tracee's next CUDA API call
		 * to drive it (see cupti_callback). But a CUDA-idle tracee -- e.g. parked
		 * on a CPU-side collective at teardown -- may not issue another CUDA call
		 * for a long time. Blocking here forever would make wprof's teardown time
		 * out and SKIP ptrace retraction, leaving libwprofinj resident with the
		 * CUPTI subscription still live; a later CUDA call then fires our callback
		 * on a driver thread against torn-down state and crashes the tracee. So
		 * bound the wait and, if nothing drives finalization in time, tear the
		 * subscription down ourselves below.
		 */
		vlog("Waiting up to %dms for a CUDA API call to drive CUPTI finalization...\n",
		     CUPTI_FINALIZE_WAIT_MS);
		int pipe_fd = cupti_fini_pipe_fds[0];
		struct pollfd pfd = { .fd = pipe_fd, .events = POLLIN };
		int pret;
		/* retry on EINTR so a signal doesn't cut the wait short */
		do { pret = poll(&pfd, 1, CUPTI_FINALIZE_WAIT_MS); } while (pret < 0 && errno == EINTR);

		if (pret > 0) {
			char tmp;
			ssize_t r;
			/* retry on EINTR so a signal doesn't make us skip reading the done signal */
			do { r = read(pipe_fd, &tmp, 1); } while (r < 0 && errno == EINTR);

			vlog("Letting CUPTI Callback API finish running our callbacks...\n");
			/* wait 50ms to give CUPTI Callback APIs time to exit our callbacks */
			usleep(50 * 1000);

			vlog("CUPTI activity API finalized!\n");
		} else {
			if (pret < 0)
				elog("poll() waiting for CUPTI finalization failed: %d\n", -errno);
			elog("No CUDA API call drove CUPTI finalization within %dms (tracee CUDA-idle); "
			     "forcing subscription teardown to keep retraction safe.\n", CUPTI_FINALIZE_WAIT_MS);

			/* a last-moment callback must not also try to finalize */
			cupti_finalizing = false;

			/* exactly one of {this path, a racing callback} performs the teardown */
			if (atomic_add(&cupti_fini_cnt, 1) == 1) {
				cupti_finalize_cb(false /* do_finalize: unsafe off the callback */);
				close(cupti_fini_pipe_fds[1]);
			}
		}

		atomic_store(&cupti_fini_pipe_fds[0], -1);
		close(pipe_fd);
	}

unload_cupti:
	if (cupti_handle) {
		vlog("Performing dlclose(libcupti.so) to not leak its handle...\n");
		int err = dlclose(cupti_handle);
		if (err)
			vlog("dlclose(libcupti.so) FAILED: %d\n", -errno);
		else
			vlog("dlclose(libcupti.so) finished successfully.\n");
		cupti_handle = NULL;
	}

	atomic_store(&cupti_phase, CUPTI_UNINIT);

	vlog("Done tearing down CUPTI functionality!\n");
}
