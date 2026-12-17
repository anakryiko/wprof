/* SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause) */
/* Copyright (c) 2025 Meta Platforms, Inc. */
#ifndef __ENV_H_
#define __ENV_H_

#include "utils.h"
#include "protobuf.h"
#include "wpb.h"
#include "wprof.h"
#include "data.h"
#include "pytrace.h"
#include "requests.h"
#include "utrace_cfg.h"
#include "pytorch_data.h"

#define WPROF_VERSION "0.8.1"

#define DEFAULT_RINGBUF_SZ (16 * 1024 * 1024)
#define DEFAULT_FR_CHUNK_SZ (32 * 1024 * 1024)
#define DEFAULT_FR_KEEP_TIME_NS (1000000000LL)	/* 1s */
#define DEFAULT_FR_KEEP_SIZE (1LL << 30)	/* 1 GiB */
#define DEFAULT_TASK_STATE_SZ (32 * 1024)
/* task_states hash capacity when it only backs task-local storage fallbacks */
#define TASK_STATE_FALLBACK_SZ (4 * 1024)

#define DEFAULT_TIMER_FREQ_HZ 100
#define DEFAULT_PMU_EVENT_FREQ_HZ 1000
#define DEFAULT_DURATION_MS 1000
#define DEFAULT_REQUESTED_STACK_TRACES ST_NONE
#define DEFAULT_CAPTURE_IPIS FALSE
#define DEFAULT_CAPTURE_REQUESTS FALSE
#define DEFAULT_CAPTURE_REQ_CTXS TRUE
#define DEFAULT_CAPTURE_REQ_TASKS TRUE
#define DEFAULT_CAPTURE_REQ_RPC TRUE
#define DEFAULT_REQ_PMU_LAYER REQ_PMU_NONE
#define DEFAULT_CAPTURE_SCX FALSE
#define DEFAULT_CAPTURE_CUDA FALSE
#define DEFAULT_CAPTURE_CUDA_BPF FALSE
#define DEFAULT_CAPTURE_PYSTACKS FALSE
#define DEFAULT_CAPTURE_PYTRACE FALSE
#define DEFAULT_CAPTURE_TORCH_PROFILER FALSE
#define DEFAULT_CAPTURE_UTRACE FALSE
#define DEFAULT_CAPTURE_SOFTIRQ TRUE
#define DEFAULT_CAPTURE_HARDIRQ TRUE
#define DEFAULT_CAPTURE_SCHED TRUE
#define DEFAULT_CAPTURE_WAKEUP TRUE
#define DEFAULT_CAPTURE_TASK_LIFE TRUE
#define DEFAULT_CAPTURE_WQ FALSE

#define DEFAULT_EMIT_NUMA FALSE
#define DEFAULT_EMIT_TIDPID FALSE
#define DEFAULT_EMIT_TIMER_TICKS FALSE
#define DEFAULT_EMIT_SCHED FALSE
#define DEFAULT_EMIT_SCHED_EXTRAS FALSE
#define DEFAULT_EMIT_PYSTACKS_ONLY FALSE
#define DEFAULT_EMIT_REQ_SPLIT TRUE
#define DEFAULT_EMIT_REQ_EMBED FALSE
#define DEFAULT_EMIT_EMBED_STACKS FALSE
#define DEFAULT_EMIT_PY_COMBINE FALSE

extern bool env_verbose;
extern int env_debug_level;
extern enum log_subset env_log_set;

enum req_pmu_layer {
	REQ_PMU_UNSET = -1,
	REQ_PMU_NONE,	/* --pmu counters without request-level accounting (default) */
	REQ_PMU_CTXS,	/* charged to crochet request contexts */
	REQ_PMU_TASKS,	/* charged to folly executor tasks */
};

enum cuda_discover_strategy {
	CUDA_DISCOVER_NONE, /* no automatic discovery */
	CUDA_DISCOVER_SMI,  /* use nvidia-smi (default) */
	CUDA_DISCOVER_PROC, /* scan /proc for libcupti.so (CUPTI) or libcuda.so (BPF) */
};

enum pystacks_discover_strategy {
	PYSTACKS_DISCOVER_NONE,      /* no automatic discovery */
	PYSTACKS_DISCOVER_PROC,      /* find Python processes via /proc scan (default) */
	PYSTACKS_DISCOVER_NV_SMI, /* use nvidia-smi to find GPU Python processes */
};

enum pytrace_discover_strategy {
	PYTRACE_DISCOVER_NONE,		/* no automatic discovery */
	PYTRACE_DISCOVER_PROC,		/* find Python processes via /proc scan (default) */
	PYTRACE_DISCOVER_NV_SMI,	/* use nvidia-smi to find GPU Python processes */
};

/* session lifecycle, driven by the single epoll control loop in main() */
enum sess_state {
	SESS_STANDBY,	/* waiting for the prepare trigger */
	SESS_PREP,	/* discovery / injection / BPF setup */
	SESS_ARMED,	/* waiting for the activate trigger (BPF drops events in-kernel) */
	SESS_RECORDING,	/* collecting until session end */
	SESS_DONE,	/* leave loop -> post-processing */
};

/*
 * Session-control epoll tags, stored in epoll_event.data.u32 to identify the
 * ready fd. The fixed triggers/timers/signal come first; each watched injectee
 * UDS is tagged CTLS_INJECTEE_UDS_BASE + its injectee index.
 */
enum epoll_tag {
	CTL_PREP_TRIGGER,
	CTL_ACTIVATE_TRIGGER,
	CTL_STOP_TRIGGER,
	CTL_END_TIMER,
	CTL_SIGNAL,
	CTLS_INJECTEE_UDS_BASE
};

/* what starts a session phase (--prepare / --activate) or ends the session (--stop) */
enum trigger_kind {
	TRIG_UNSET = 0,	/* option not given: prepare at startup, activate right after prepare */
	TRIG_TIME,	/* time spec */
	TRIG_SIGINT,	/* "sig:int": wait for SIGINT */
	TRIG_UTRACE,	/* utrace:<probe>: wait for its first hit */
};

struct trigger_spec {
	enum trigger_kind kind;
	struct timespec_spec time;	/* TRIG_TIME */
	struct utrace_cfg *utrace_cfg;	/* TRIG_UTRACE: parsed probe, owned by the trigger once started (then NULL) */
	char *str;			/* raw CLI spec, persisted via WEXTRA */
};

static inline bool trigger_is_event(const struct trigger_spec *spec)
{
	return spec->kind == TRIG_SIGINT || spec->kind == TRIG_UTRACE;
}

struct utrace_trigger;

/* trigger of one session phase transition: preparation, activation, or stop */
struct phase_trigger {
	const char *phase;		/* "preparation" / "activation" / "stop", for messages */
	struct trigger_spec *spec;
	enum epoll_tag tag;		/* CTL_PREP_TRIGGER / CTL_ACTIVATE_TRIGGER / CTL_STOP_TRIGGER */
	int fd;				/* timerfd for a time, eventfd for sigint, utrace ringbuf fd (or -1) */
	struct utrace_trigger *utrace_probe;	/* TRIG_UTRACE, while attached */
};

struct sess_ctl {
	int epoll_fd;
	struct phase_trigger prep_trig;
	struct phase_trigger activate_trig;
	struct phase_trigger stop_trig;
	int sess_end_tfd;
	int sig_efd;
	int sigint_fd;		/* trigger eventfd of the phase waiting for SIGINT, or -1; taken by the signal handler */
	enum sess_state state;
	bool activate_deferred;	/* --activate time resolves only once the event-triggered prepare fires */
	bool session_activated;
	bool session_complete;
	u64 prepare_target_ts;
	u64 activate_target_ts;
	u64 sess_end_target_ts;
	u64 stopped_ts;		/* when the --stop trigger fired, the recorded window ends there */
};

struct wprof_bpf;
struct req_list_cfg;
struct ksyms;
struct injectee;
struct utrace_session;

enum seal_kind {
	SEAL_FILE_OUTPUT = 1 << 0,	/* --seal file-output (alias --seal-output) */
	SEAL_FILE_INPUT = 1 << 1,	/* --seal file-input */
	SEAL_UPROBE_ARGS = 1 << 2,	/* --seal uprobe-args */
};

struct env {
	bool verbose;
	int debug_level;
	enum log_subset log_set;
	bool emit_stats;
	bool record;
	bool replay;
	bool replay_info;
	bool symbolize_frugally;

	/* data collection configuration */
	u64 ktime_start_ns;
	u64 realtime_start_ns;
	u64 duration_ns;

	/* flight-recorder mode (--flight-record / -F) */
	bool flightrec;
	s64 fr_keep_time_ns;	/* -1 until set; resolved in main() */
	s64 fr_keep_size;	/* -1 until set; resolved in main() */
	u64 fr_chunk_size;

	/* delayed preparation and activation (--prepare / --activate) */
	struct trigger_spec prepare_spec;
	struct trigger_spec activate_spec;
	struct trigger_spec stop_spec;

	/* for replay only, mutually exclusive with duration_ns */
	s64 replay_start_offset_ns;
	s64 replay_end_offset_ns;

	enum stack_trace_kind requested_stack_traces;
	enum stack_trace_kind denied_stack_traces;

	/* data capture features */
	enum tristate capture_ipis;
	enum tristate capture_requests;
	enum tristate capture_req_ctxs;		/* crochet REQ_SET/REQ_UNSET events */
	enum tristate capture_req_tasks;	/* folly executor task enqueue/dequeue/stats */
	enum tristate capture_req_rpc;		/* thrift client RPC request/response */
	enum req_pmu_layer req_pmu_layer;	/* which request layer PMU counters are charged to */
	enum tristate capture_scx;
	enum tristate capture_cuda;
	enum tristate capture_cuda_bpf;
	enum tristate capture_pystacks;
	enum tristate capture_pytrace;
	enum tristate capture_pytorch;
	enum tristate capture_utrace;
	enum tristate capture_softirq;
	enum tristate capture_hardirq;
	enum tristate capture_sched;	/* context-switch on/off-CPU slices */
	enum tristate capture_wakeup;	/* waker/wakee tracking */
	enum tristate capture_task_life;	/* task lifetime events (fork/exec/exit/rename) */
	enum tristate capture_wq;	/* kernel workqueue execution */
	enum wpytorch_part capture_pytorch_inputs;
	enum tristate capture_pytorch_comms;

	/* trace visualization features */
	enum tristate emit_sched_view;
	enum tristate emit_numa;
	enum tristate emit_tidpid;
	enum tristate emit_timer_ticks;
	enum tristate emit_sched_extras;
	enum tristate emit_pystacks_only;
	enum tristate emit_req_split;
	enum tristate emit_req_embed;
	enum tristate emit_embed_stacks;
	enum tristate emit_py_combine;

	int timer_freq_hz;
	u64 timer_period_ns;	/* derived from timer_freq_hz */

	struct wprof_bpf *skel;
	const struct wprof_stats *stats;

	int pmu_real_cnt;
	struct pmu_event *pmu_reals;
	int pmu_deriv_cnt;
	struct pmu_event *pmu_derivs;
	int pmu_unresolved_cnt;
	struct pmu_event *pmu_unresolveds;

	int pmu_event_cnt;			/* -1 = unset */
	struct pmu_event *pmu_events;		/* sampled -S pmu= events */

	/* request listing */
	bool req_list;
	struct req_list_cfg *req_list_cfg;

	int ringbuf_sz;
	int task_state_sz;
	size_t ringbuf_cnt;
	size_t num_cpus;

	u64 actual_start_ts;
	u64 sess_start_ts;
	u64 sess_end_ts;

	struct sess_ctl sess_ctl;	/* session control loop state */

	char *data_path;
	char *trace_path;
	char *json_path;
	enum seal_kind seals;		/* bitmask */

	bool pb_debug_interns;
	bool pb_disable_interns;
	bool keep_workdir;
	bool raw_stacks;
	bool no_tsidx;		/* replay: ignore the timestamp index, force full walk */
	bool no_task_storage;	/* force per-task state into the hash map, not task-local storage */
	int usdt_spec_cnt;	/* override libbpf's USDT spec map size (0 = compiled-in default) */

	/* FILTERING */
	char **allow_pnames, **deny_pnames;
	int allow_pname_cnt, deny_pname_cnt;

	char **allow_tnames, **deny_tnames;
	int allow_tname_cnt, deny_tname_cnt;

	int *allow_pids, *deny_pids;
	int allow_pid_cnt, deny_pid_cnt;
	/* -p/-P nv-smi: expand to nvidia-smi GPU PIDs at capture setup (record mode) */
	bool allow_pids_nv_smi, deny_pids_nv_smi;

	int *allow_tids, *deny_tids;
	int allow_tid_cnt, deny_tid_cnt;

	bool allow_idle, deny_idle;
	bool allow_kthread, deny_kthread;

	/* EXPERIMENTAL (request tracking) */
	char **req_paths;
	int req_path_cnt;
	int *req_pids;
	int req_pid_cnt;
	char **req_globs;
	int req_glob_cnt;
	bool req_global_discovery;

	struct hashmap *req_binaries;

	/* EXPERIMENTAL (CUDA tracking) */
	int *cuda_pids;
	int cuda_pid_cnt;
	enum cuda_discover_strategy cuda_discovery;
	int *cuda_bpf_pids;
	int cuda_bpf_pid_cnt;
	enum cuda_discover_strategy cuda_bpf_discovery;

	/* EXPERIMENTAL (Python stacks) */
	int *pystacks_pids;
	int pystacks_pid_cnt;
	enum pystacks_discover_strategy pystacks_discovery;

	/* EXPERIMENTAL (Python function tracing) */
	int *pytrace_pids;
	int pytrace_pid_cnt;
	enum pytrace_discover_strategy pytrace_discovery;

	/* EXPERIMENTAL (PyTorch RecordFunction tracing) */
	int *pytorch_pids;
	int pytorch_pid_cnt;
	enum pytrace_discover_strategy pytorch_discovery;

	/* unified injection registry: one injectee per PID, shared across features */
	struct injectee *injectees;
	int injectee_cnt;
	bool injectees_deactivated;
	bool injectees_retracted;

	/* nvidia-smi PID discovery (lazy, shared across features) */
	int *nv_smi_pids;
	int nv_smi_pid_cnt;
	bool nv_smi_discovered;

	/* user-defined tracing (utrace) */
	struct utrace_session *utrace;

	/* user-defined metadata (key=value pairs) */
	char **metadata;
	int metadata_cnt;

	/* persisted data header, set after merge or before replay */
	struct wprof_data_hdr *data_hdr;
};

extern struct env env;

static inline bool is_ts_in_range(u64 ts)
{
	if (ts_before(ts, env.sess_start_ts))
		return false;
	if (ts_after_or_at(ts, env.sess_end_ts))
		return false;
	return true;
}

extern const struct argp argp;

struct capture_feature {
	const char *name;
	const char *header;
	const char *json_key;
	enum tristate default_val;
	size_t env_flag_off;
	u64 cfg_bit;
	bool inverted;	/* cfg_bit is set when the feature is DISABLED (default-on features) */
};

extern const struct capture_feature capture_features[];
extern const int capture_feature_cnt;

/* whether feature f is recorded as captured in cfg bits, honoring inverted bits */
static inline bool cfg_has_feat(u64 cfg_bits, const struct capture_feature *f)
{
	bool bit = !!(cfg_bits & f->cfg_bit);

	return f->inverted ? !bit : bit;
}

/* op input parts, e.g. "shapes,types" */
static inline const char *pytorch_inputs_str(enum wpytorch_part parts)
{
	const char *s = "";

	for (int i = 0; i < ARRAY_SIZE(wpytorch_input_part_names); i++) {
		if (parts & (1 << i))
			s = sfmt("%s,%s", s, wpytorch_input_part_names[i]);
	}
	return s[0] ? s + 1 : "none";
}

/* ENTRY_EXT parts to capture */
static inline enum wpytorch_part pytorch_parts(void)
{
	return env.capture_pytorch_inputs | (env.capture_pytorch_comms == TRUE ? WPYTORCH_PART_COMMS : 0);
}

static inline const char *req_pmu_layer_str(enum req_pmu_layer layer)
{
	switch (layer) {
	case REQ_PMU_NONE: return "none";
	case REQ_PMU_CTXS: return "ctxs";
	case REQ_PMU_TASKS: return "tasks";
	default: return "unset";
	}
}

/*
 * Table of trace emit (-e) options: the WEXTRA_EMIT_* kind they persist as,
 * their env field, and default value. Used to resolve UNSET options to their
 * default and to persist non-default ones (see wprof.c and collect_extras()).
 * Restore and rendering use explicit switches keyed on the kind.
 */
struct emit_feature {
	enum wprof_extra_param_kind kind;
	size_t env_flag_off;
	enum tristate default_val;
};

extern const struct emit_feature emit_features[];
extern const int emit_feature_cnt;

struct fr_chunk;		/* flight-recorder chunk; see flightrec.h */

struct worker_state {
	int worker_id;

	FILE *trace;
	struct wpb_writer *wpb_writer;

	FILE *dump;
	char *dump_path;
	void *dump_mem;
	size_t dump_sz;
	struct wprof_data_hdr *dump_hdr;
	struct ring_buffer *rb_manager;

	struct fr_chunk *cur_chunk;   /* current/open chunk; owns dump/dump_path aliases */
	struct fr_chunk *chunks;      /* merge-time: all this worker's chunks, current first */

	/* stack trace usage markers */
	u64 *stacks_used; /* bitmask */
	u64 *frames_used; /* bitmask */

	/* ftrace event buffering per-CPU */
	struct ftrace_cpu_bundle *ftrace_bundles;
	int ftrace_bundle_cnt;

	/* request filtering for trace output */
	struct req_allowlist req_allowlist;

	/* stats */
	u64 rb_handled_cnt;
	u64 rb_handled_sz;
	u64 rb_ignored_cnt;
	u64 rb_ignored_sz;
} __attribute__((aligned(64)));

#endif /* __ENV_H_ */
