// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
/* Copyright (c) 2026 Meta Platforms, Inc. */
#include "bpf_utils.h"
#include "cuda_bpf.h"
#include "cuda_data.h"
#include "elf_utils.h"
#include "env.h"
#include "proc.h"
#include "wprof_cupti.h"
#include "wprof.skel.h"

extern const char *cupti_driver_cbid_str_map[];
extern int cupti_driver_cbid_str_map_sz;
extern const char *cupti_runtime_cbid_str_map[];
extern int cupti_runtime_cbid_str_map_sz;

struct cuda_bpf_binary {
	char *attach_path;
	char *name;
	unsigned long *offsets;
	u64 *cookies;
	size_t probe_cnt;
};

struct cuda_bpf_target {
	int pid;
	bool required;
	struct cuda_bpf_binary *binaries;
	size_t binary_cnt;
};

struct cuda_bpf_apis {
	const char **names;
	u64 *cookies;
	size_t cnt;
};

static struct cuda_bpf_target *targets;
static size_t target_cnt;
static struct cuda_bpf_apis runtime_apis, driver_apis;

static bool is_driver_library(const char *path)
{
	static const char library[] = "libcuda.so";
	const char *basename = strrchr(path, '/');

	if (!basename)
		return false;
	basename++;
	if (strncmp(basename, library, sizeof(library) - 1) != 0)
		return false;
	char suffix = basename[sizeof(library) - 1];
	return suffix == '\0' || suffix == '.' || suffix == ' ';
}

static bool process_has_libcuda(int pid)
{
	struct vma_info *vma;
	wprof_for_each(vma, vma, pid, VMA_QUERY_FILE_BACKED_VMA | VMA_QUERY_VMA_EXECUTABLE) {
		if (is_driver_library(vma->vma_name))
			return true;
	}
	return false;
}

static void add_target(int pid, bool required)
{
	for (size_t i = 0; i < target_cnt; i++) {
		if (targets[i].pid == pid) {
			targets[i].required |= required;
			return;
		}
	}
	targets = realloc(targets, (target_cnt + 1) * sizeof(*targets));
	targets[target_cnt] = (struct cuda_bpf_target){ .pid = pid, .required = required };
	target_cnt++;
}

static void free_binary(struct cuda_bpf_binary *bin)
{
	free(bin->attach_path);
	free(bin->name);
	free(bin->offsets);
	free(bin->cookies);
}

static void free_target(struct cuda_bpf_target *target)
{
	for (size_t i = 0; i < target->binary_cnt; i++)
		free_binary(&target->binaries[i]);
	free(target->binaries);
	target->binaries = NULL;
	target->binary_cnt = 0;
}

static void select_apis(struct cuda_bpf_apis *apis, bool driver)
{
	CUpti_CallbackDomain domain = driver ? CUPTI_CB_DOMAIN_DRIVER_API : CUPTI_CB_DOMAIN_RUNTIME_API;
	enum wcuda_cuda_api_kind kind = driver ? WCUDA_CUDA_API_DRIVER : WCUDA_CUDA_API_RUNTIME;
	const char **cbid_names = driver ? cupti_driver_cbid_str_map : cupti_runtime_cbid_str_map;
	int cbid_cnt = driver ? cupti_driver_cbid_str_map_sz : cupti_runtime_cbid_str_map_sz;

	apis->names = malloc(cbid_cnt * sizeof(*apis->names));
	apis->cookies = calloc(cbid_cnt, sizeof(*apis->cookies));
	apis->cnt = 0;
	for (int cbid = 0; cbid < cbid_cnt; cbid++) {
		if (cuda_api_category(domain, cbid) == CUDA_CAT_OTHER)
			continue;
		apis->names[apis->cnt] = cbid_names[cbid];
		apis->cookies[apis->cnt] = ((u64)kind << 32) | cbid;
		apis->cnt++;
	}
}

static void free_apis(struct cuda_bpf_apis *apis)
{
	free(apis->names);
	free(apis->cookies);
	apis->names = NULL;
	apis->cookies = NULL;
	apis->cnt = 0;
}

static void cuda_bpf_cleanup(void)
{
	for (size_t i = 0; i < target_cnt; i++)
		free_target(&targets[i]);
	free(targets);
	targets = NULL;
	target_cnt = 0;
	free_apis(&runtime_apis);
	free_apis(&driver_apis);
}

static int discover_binary(struct cuda_bpf_target *target, const struct vma_info *vma, bool driver)
{
	const struct cuda_bpf_apis *apis = driver ? &driver_apis : &runtime_apis;
	char path[128];

	/* Use /proc/<pid>/map_files/ to access binary through the process's mount namespace. */
	snprintf(path, sizeof(path), "/proc/%d/map_files/%llx-%llx", target->pid, vma->vma_start, vma->vma_end);

	struct cuda_bpf_binary bin = {
		.offsets = calloc(apis->cnt, sizeof(*bin.offsets)),
		.cookies = calloc(apis->cnt, sizeof(*bin.cookies)),
	};

	int err = elf_find_syms(path, STT_FUNC, apis->names, apis->cnt, bin.offsets, NULL);
	if (err && err != -ENOENT)
		goto out;
	err = 0;

	for (size_t i = 0; i < apis->cnt; i++) {
		if (bin.offsets[i] == 0)
			continue;
		bin.offsets[bin.probe_cnt] = bin.offsets[i];
		bin.cookies[bin.probe_cnt] = apis->cookies[i];
		bin.probe_cnt++;
	}
	if (bin.probe_cnt == 0)
		goto out;

	bin.attach_path = strdup(path);
	bin.name = strdup(vma->vma_name);

	target->binaries = realloc(target->binaries, (target->binary_cnt + 1) * sizeof(*target->binaries));
	target->binaries[target->binary_cnt] = bin;
	target->binary_cnt++;
	return bin.probe_cnt;

out:
	free_binary(&bin);
	return err;
}

static int discover_target(struct cuda_bpf_target *target)
{
	u32 last_dev_major = 0, last_dev_minor = 0;
	u64 last_inode = 0;
	bool have_runtime_probes = false, have_driver_probes = false;
	struct vma_info *vma;
	wprof_for_each(vma, vma, target->pid, VMA_QUERY_FILE_BACKED_VMA | VMA_QUERY_VMA_EXECUTABLE) {
		if (vma->vma_name[0] != '/')
			continue;
		/* Avoid repeated ELF lookups for consecutive VMAs backed by the same file. */
		if (vma->dev_major == last_dev_major && vma->dev_minor == last_dev_minor && vma->inode == last_inode)
			continue;
		last_dev_major = vma->dev_major;
		last_dev_minor = vma->dev_minor;
		last_inode = vma->inode;

		bool driver = is_driver_library(vma->vma_name);
		int cnt = discover_binary(target, vma, driver);
		if (cnt < 0) {
			eprintf("cuda-bpf: failed to resolve %s for PID %d: %d\n", vma->vma_name, target->pid, cnt);
			return cnt;
		}
		if (cnt > 0) {
			have_driver_probes |= driver;
			have_runtime_probes |= !driver;
		}
	}
	int err = -errno;
	if (err)
		return err;

	if (target->binary_cnt == 0) {
		eprintf("cuda-bpf: no selected APIs found in mapped binaries for PID %d\n", target->pid);
		return -ENOENT;
	}
	if (!have_runtime_probes)
		eprintf("WARNING: cuda-bpf: no runtime API symbols found in mapped binaries for PID %d\n", target->pid);
	if (!have_driver_probes)
		eprintf("WARNING: cuda-bpf: no driver API symbols found in mapped binaries for PID %d\n", target->pid);

	return 0;
}

int cuda_bpf_prepare(void)
{
	int err;
	for (int i = 0; i < env.cuda_bpf_pid_cnt; i++)
		add_target(env.cuda_bpf_pids[i], true);
	if (env.cuda_bpf_discovery == CUDA_DISCOVER_SMI) {
		/* An empty nvidia-smi list is valid. Explicit PIDs still go through discovery. */
		ensure_nv_smi_pids();
		for (int i = 0; i < env.nv_smi_pid_cnt; i++)
			add_target(env.nv_smi_pids[i], true);
	} else if (env.cuda_bpf_discovery == CUDA_DISCOVER_PROC) {
		int *pid;
		wprof_for_each(proc, pid) {
			if (!process_has_libcuda(*pid))
				continue;
			add_target(*pid, false);
		}
	}

	select_apis(&runtime_apis, false);
	select_apis(&driver_apis, true);

	for (size_t i = 0; i < target_cnt; i++) {
		struct cuda_bpf_target *target = &targets[i];
		err = discover_target(target);
		if (err && target->required) {
			eprintf("cuda-bpf: failed to prepare required PID %d: %d\n", target->pid, err);
			goto fail;
		}
		if (err) {
			eprintf("WARNING: cuda-bpf: failed to prepare PID %d: %d, skipping...\n", target->pid, err);
			free_target(target);
		}
	}

	/* Filter out tentative targets with no CUDA attach points. */
	size_t kept = 0;
	for (size_t i = 0; i < target_cnt; i++) {
		if (targets[i].binary_cnt > 0) {
			targets[kept] = targets[i];
			kept++;
		}
	}
	target_cnt = kept;
	if (target_cnt > 0)
		return 1;
	eprintf("WARNING: cuda-bpf: no targets could be prepared; CUDA API calls will not be traced\n");
	err = 0;

fail:
	cuda_bpf_cleanup();
	return err;
}

static int attach_target_probes(struct bpf_state *st, const struct cuda_bpf_target *target, bool retprobe)
{
	struct bpf_program *prog = retprobe ? st->skel->progs.wprof_cuda_bpf_exit : st->skel->progs.wprof_cuda_bpf_entry;
	for (size_t i = 0; i < target->binary_cnt; i++) {
		const struct cuda_bpf_binary *bin = &target->binaries[i];

		LIBBPF_OPTS(bpf_uprobe_multi_opts, opts, .offsets = bin->offsets, .cookies = bin->cookies,
			    .cnt = bin->probe_cnt, .retprobe = retprobe);
		struct bpf_link *link = bpf_program__attach_uprobe_multi(prog, target->pid, bin->attach_path, NULL, &opts);
		int err = link ? add_link(st, link) : -errno;
		if (err) {
			eprintf("cuda-bpf: failed to attach %s probes in %s (%s) for PID %d: %d\n",
				retprobe ? "return" : "entry", bin->name, bin->attach_path, target->pid, err);
			return err;
		}
	}
	return 0;
}

int cuda_bpf_attach(struct bpf_state *st)
{
	int err = 0;
	for (size_t i = 0; i < target_cnt; i++) {
		const struct cuda_bpf_target *target = &targets[i];

		/* Arm all returns first so an entry can't run without its matching return probe. */
		err = attach_target_probes(st, target, true);
		err = err ?: attach_target_probes(st, target, false);
		if (err)
			break;

		vprintf("cuda-bpf: attached probes for PID %d in %zu mapped binaries\n",
			target->pid, target->binary_cnt);
	}

	cuda_bpf_cleanup();
	return err;
}
