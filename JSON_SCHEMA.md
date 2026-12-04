# wprof JSON Output Schema

wprof's JSON mode (`-J`/`--json-trace`) emits newline-delimited JSON (one JSON object
per line) describing a profiling session. The output consists of three sections
in a fixed order:

1. **Header** — exactly 1 line, session metadata
2. **Stacks** — exactly `stack_cnt` lines (0 if stack traces are not emitted)
3. **Events** — remaining lines, time-ordered trace events

## Conventions

- **Timestamps** and **durations** are float seconds (nanosecond precision via
  `%.9lf`). Timestamps are relative to session start (i.e., first event is
  near 0.0).
- **Task objects** represent a thread or process identity. The `tid` field is
  omitted for idle threads (`pid` 0, comm `swapper/N`). An unresolved task
  reference — one whose identity was never recorded — appears as `pid` 0 with a
  present positive `tid`, comm `"TID N"`, and pcomm `"<unknown>"`.
  ```json
  {"tid": 1234, "pid": 1000, "comm": "myapp"}
  ```
- Header fields are always present, except `metadata` and `extras`, which are
  omitted when the capture has neither, so consumers can rely on a fixed schema
  for the rest.
- JSON examples below are shown multi-line for readability; in actual output
  each record is a single compact line.

## Header

The first line contains session metadata. Example:

```json
{
  "version": "3.3",
  "timestamp": "2026-09-15T17:04:31.783Z",
  "dur": 1.000000000,
  "timer_freq_hz": 997,
  "capture_ipis": false,
  "capture_requests": true,
  "capture_scx": false,
  "capture_cuda": false,
  "capture_pystacks": false,
  "capture_pytrace": false,
  "capture_pytorch": false,
  "capture_torch_shapes": false,
  "capture_torch_comms": false,
  "capture_utrace": false,
  "capture_softirq": true,
  "capture_hardirq": true,
  "capture_sched": true,
  "capture_wakeup": true,
  "capture_task_life": true,
  "capture_wq": false,
  "stacks": ["timer", "offcpu"],
  "stack_cnt": 42,
  "pmus": ["instructions", "cycles", "IPC"],
  "metadata": {"uuid": "9dfaa182-...", "hostname": "devgpu004", "kernel": "6.13.2", "arch": "x86_64"},
  "extras": ["--pmu instructions", "-f req-pmu=tasks"]
}
```

| Field               | Type            | Description                                                            |
|---------------------|-----------------|------------------------------------------------------------------------|
| `version`           | string          | Format version (`"major.minor"`)                                       |
| `timestamp`         | string          | Session start wall-clock time, ISO 8601 UTC                            |
| `dur`               | float           | Session duration in seconds                                            |
| `timer_freq_hz`     | int             | On-CPU timer interrupt frequency (0 if timer stacks are not emitted)   |
| `capture_ipis`      | bool            | Whether IPI events were captured                                       |
| `capture_requests`  | bool            | Whether request tracing was enabled                                    |
| `capture_scx`       | bool            | Whether sched-ext events were captured                                 |
| `capture_cuda`      | bool            | Whether CUDA activity was captured                                     |
| `capture_pystacks`  | bool            | Whether Python stack traces were captured                              |
| `capture_pytrace`   | bool            | Whether Python function tracing was captured                           |
| `capture_pytorch`   | bool            | Whether PyTorch RecordFunction tracing was captured                    |
| `capture_torch_shapes` | bool         | Whether PyTorch op input shapes were captured (`-f torch-shapes`)      |
| `capture_torch_comms` | bool          | Whether PyTorch collectives metadata was captured (`-f torch-comms`)   |
| `capture_utrace`    | bool            | Whether user-defined tracing (utrace) was enabled                      |
| `capture_softirq`   | bool            | Whether softirq events were captured                                   |
| `capture_hardirq`   | bool            | Whether hardirq events were captured                                   |
| `capture_sched`     | bool            | Whether context switches were captured                                 |
| `capture_wakeup`    | bool            | Whether wakeup events were captured                                    |
| `capture_task_life` | bool            | Whether task fork/exec/exit events were captured                       |
| `capture_wq`        | bool            | Whether workqueue events were captured                                 |
| `stacks`            | array of string | Stack trace kinds emitted (e.g., `["timer","offcpu"]`, `[]` if none)   |
| `stack_cnt`         | int             | Number of stack trace lines that follow (0 if none)                    |
| `pmus`              | array of string | PMU counter names (e.g., `["instructions","cycles"]`, `[]` if none)    |
| `metadata`          | object          | *(optional)* Capture environment: `uuid`, `hostname`, `kernel`, `arch` |
| `extras`            | array of string | *(optional)* Non-default capture options, as command-line fragments    |
| `cuda_devices`      | array of object | *(optional)* CUDA devices, per traced CUDA process (see below)         |
| `proc_meta`         | array of object | *(optional)* Selected env vars, per traced process (see below)         |

Each `proc_meta` entry carries `pid` and an `env` object of allowlisted
environment variables captured from the traced process at injection time:
distributed-training rank identity (`RANK`, `LOCAL_RANK`, `GROUP_RANK`,
`WORLD_SIZE`, ...) and MAST/Tupperware job identity (`MAST_HPC_JOB_NAME`,
`MAST_HPC_TASK_GROUP_NAME`, `TW_TASK_ID`, `TW_JOB_NAME`, ...). Only variables
that were actually set are present; a process with none is omitted. Values are
strings, verbatim from the environment.

Each `cuda_devices` entry describes the CUDA devices one traced process could
see: `pid`, `driver_version` (as `cuDriverGetVersion()`, e.g. `13000`),
`cupti_version` (as `cuptiGetVersion()`), and `devices`, an array of objects
with `id` (the process's CUDA ordinal, as in `device_id` of CUDA events; subject
to `CUDA_VISIBLE_DEVICES`), `name`, `uuid` (physical GPU, as in `nvidia-smi
-L`), `pci_bus_id`, `compute_major`, `compute_minor`, `total_mem`, `num_sms`,
`warp_size`, `max_threads_per_block`, `max_threads_per_sm`,
`max_blocks_per_sm`, `regs_per_block`, `regs_per_sm`, `smem_per_block`,
`smem_per_block_optin`, `smem_per_sm`, `reserved_smem_per_block`,
`l2_cache_size`, `clock_rate_khz`, `mem_clock_rate_khz`, `mem_bus_width`
(memory sizes in bytes, field meanings as in `cudaDeviceProp`).

## Callstacks (stack traces)

Each stack trace line describes a resolved call stack. Example:

```json
{
  "id": 42,
  "frames": [
    "[U] main+0x1a",
    "[U] do_work+0x35",
    "[U] epoll_wait+0x19",
    "[K] entry_SYSCALL_64_after_hwframe+0x4b",
    "[K] do_syscall_64+0x6b",
    "[K] schedule+0x8e"
  ],
  "srcs": [
    "src/main.c:42",
    "src/work.c:118",
    "",
    "",
    "",
    ""
  ]
}
```

| Field    | Type            | Description                                                                                     |
|----------|-----------------|-------------------------------------------------------------------------------------------------|
| `id`     | int             | Stack trace ID, referenced by event fields (`stack_id`, `offcpu_stack_id`, `waker_stack_id`)    |
| `frames` | array of string | Symbolized frame names, outermost caller first (bottom-to-top); user frames precede kernel frames |
| `srcs`   | array of string | *(optional)* Parallel to `frames`; `"path:line"` or `""`. Present when any frame has source info|

### Frame name format

- `[K] func_name+0xNN` — kernel frame with function offset
- `[U] func_name+0xNN` — userspace frame with function offset
- `[Py] func_name` — Python frame (source info in `srcs` array)
- `[U] func_name (inlined)` — inlined frame (no offset)
- `[K] <unknown>` / `[U] <unknown>` — unsymbolized frame

The `+0xNN` offset is omitted when zero.

## Events

Each event line has a `"t"` field identifying the event type, plus common and
type-specific fields.

### Common fields

These fields appear on every event:

| Field  | Type   | Description                                                       |
|--------|--------|-------------------------------------------------------------------|
| `ts`   | float  | Timestamp in seconds relative to session start                    |
| `t`    | string | Event type                                                        |
| `cpu`  | int    | CPU number where the event occurred                               |
| `numa` | int    | *(optional)* NUMA node; present only when `-e numa` is enabled    |

Most events include a `task` object identifying the associated thread. The
`switch` event uses `prev` and `next`, and `waking`/`wakeup_new` use `waker`
and `wakee`, instead.

**Timestamp semantics:** For duration-based events (`hardirq`, `softirq`, `wq`,
`ipi`, `scx_dsq`, and CUDA events), `ts` is the **end** timestamp and
`start_ts` marks the beginning. The duration `dur` equals `ts - start_ts`.
For instantaneous events (`switch`, `timer`, `fork`, `exec`, etc.), `ts` is
when the event occurred.

**PMU counters:** When present, the `pmus` array contains hardware performance
counter values accumulated during the event's time span (e.g., instructions
executed during an interrupt handler, or during `prev`'s last on-CPU slice for
`switch` events). Values are parallel to the header's `pmus` name array. A
value is `null` when the counter was not on the PMU during the span (kernel
multiplexing); counters declared in one `--pmu` group (`group=`) are always
present or absent together.

---

### Scheduling events

#### `switch` — context switch

Emitted when a thread is switched off-CPU and another is switched on.

| Field                | Type           | Description                                                                    |
|----------------------|----------------|--------------------------------------------------------------------------------|
| `prev`               | task           | Thread being switched out                                                      |
| `next`               | task           | Thread being switched in                                                       |
| `prev_state`         | string         | Interpreted scheduler state of `prev`; values are listed below                 |
| `prev_prio`          | int            | Scheduling priority of `prev`                                                  |
| `next_prio`          | int            | Scheduling priority of `next`                                                  |
| `waking_ts`          | float          | *(optional)* Timestamp when `next` was woken                                   |
| `waking_reason`      | string         | *(optional)* Why the thread was woken (e.g., `"woken"`)                        |
| `waker`              | task           | *(optional)* Thread that woke `next`                                           |
| `waking_cpu`         | int            | *(optional)* CPU where the waker ran                                           |
| `offcpu_dur`         | float          | *(optional)* How long `next` was off-CPU, in seconds                           |
| `next_state`         | string         | *(optional)* State in which `next` previously went off-CPU                     |
| `offcpu_stack_id`    | int            | *(optional)* Stack trace ID for the off-CPU stack                              |
| `compound_delay`     | float          | *(optional)* Accumulated wakeup chain delay, in seconds                        |
| `compound_chain_len` | int            | *(optional)* Length of the waker-wakee chain                                   |
| `pmus`               | array of float | *(optional)* PMU counter values, parallel to header `pmus`                     |

Scheduler state values preserve distinct reasons for a task going off-CPU. For
example, `rtlock_wait` and `frozen` remain distinct from
`uninterruptible_sleep`.

| Value                     | Meaning                                                     |
|---------------------------|-------------------------------------------------------------|
| `runnable`                | Runnable when switched out                                  |
| `preempted`               | Switched out by scheduler preemption                        |
| `interruptible_sleep`     | Interruptible sleep (`TASK_INTERRUPTIBLE`)                  |
| `uninterruptible_sleep`   | Uninterruptible sleep (`TASK_UNINTERRUPTIBLE`)              |
| `killable_sleep`          | Killable uninterruptible sleep (`TASK_KILLABLE`)            |
| `stopped`                 | Stopped task                                                |
| `traced`                  | Task stopped under tracing                                  |
| `exit_dead`               | Dead exit state                                             |
| `exit_zombie`             | Zombie exit state                                           |
| `exit_trace`              | Combined traced-exit state                                  |
| `parked`                  | Parked kernel thread                                        |
| `task_dead`               | Dead task state                                             |
| `rtlock_wait`             | Waiting for a real-time lock                                |
| `freezable`               | In a freezable wait                                         |
| `frozen`                  | Frozen by the freezer                                       |
| `idle`                    | Idle/no-load sleep                                          |
| `waking`                  | Wakeup is in progress                                       |
| `new`                     | Newly created task not yet runnable                         |
| `unknown`                 | Unrecognized state-bit combination                          |

```json
{
  "ts": 0.500123456,
  "t": "switch",
  "prev": {"tid": 1234, "pid": 1000, "comm": "worker"},
  "next": {"tid": 5678, "pid": 5000, "comm": "myapp"},
  "cpu": 3,
  "prev_state": "interruptible_sleep",
  "prev_prio": 120,
  "next_prio": 120,
  "waking_ts": 0.500100000,
  "waking_reason": "woken",
  "waker": {"tid": 9999, "pid": 5000, "comm": "scheduler"},
  "waking_cpu": 7,
  "offcpu_dur": 0.005000000,
  "next_state": "interruptible_sleep",
  "offcpu_stack_id": 42,
  "compound_delay": 0.006500000,
  "compound_chain_len": 3,
  "pmus": [150000.0, 80000.0, 1.875]
}
```

#### `waking` — thread wakeup

Emitted on every wakeup (`sched_waking`), including repeat wakeups before the
woken thread runs. The same waker→wakee relationship is also reflected on the
woken thread's subsequent `switch` (its `waker`/`waking_ts`/`waking_reason`).

| Field            | Type   | Description                                                                  |
|------------------|--------|------------------------------------------------------------------------------|
| `waker`          | task   | Thread performing the wakeup (idle when woken from interrupt context)        |
| `wakee`          | task   | Thread being woken                                                           |
| `irq_ctx`        | string | *(optional)* Interrupt context the wakeup was issued from; omitted if normal |
| `waker_stack_id` | int    | *(optional)* Stack trace ID for the waker's stack (present with `-Swaker`)   |

`irq_ctx` is one of `hardirq`, `softirq` or `nmi`. The three are independent,
so they can combine, joined with `+` in that order (e.g. `hardirq+softirq`
when a hardirq interrupted softirq processing). It is absent for wakeups
issued from normal task context.

```json
{
  "ts": 0.500100000,
  "t": "waking",
  "waker": {"tid": 9999, "pid": 5000, "comm": "scheduler"},
  "wakee": {"tid": 5678, "pid": 5000, "comm": "myapp"},
  "cpu": 7,
  "irq_ctx": "hardirq",
  "waker_stack_id": 99
}
```

#### `wakeup_new` — new thread wakeup

Same as `waking`, but for a newly created thread's first wakeup
(`sched_wakeup_new`); `t` is `"wakeup_new"` with the same fields.

#### `timer` — on-CPU timer sample

Periodic timer interrupt capturing what a thread is doing on-CPU.

| Field      | Type | Description                          |
|------------|------|--------------------------------------|
| `task`     | task | Thread running on-CPU                |
| `stack_id` | int  | Stack trace ID for the on-CPU stack  |

```json
{
  "ts": 0.010012345,
  "t": "timer",
  "task": {"tid": 1234, "pid": 1000, "comm": "myapp"},
  "cpu": 5,
  "stack_id": 17
}
```

#### `pmu_event` — sampled PMU event

Overflow sample of a `-S pmu=<event>` PMU/software event, capturing what a thread
is doing plus the configured `--pmu` counter values at the sample.

| Field           | Type           | Description                                                      |
|-----------------|----------------|-----------------------------------------------------------------|
| `task`          | task           | Thread running when the event overflowed                        |
| `cpu`           | int            | CPU the sample fired on                                         |
| `pmu`           | string         | Which sampled event fired (e.g. `cpu-cycles`, `cpu-clock`)      |
| `sample_period` | int            | *(optional)* Event counts this sample represents                |
| `stack_id`      | int            | *(optional)* Stack trace ID (present when `pmu` stacks enabled) |
| `pmus`          | array of float | *(optional)* PMU counter values, parallel to header `pmus`      |

```json
{
  "ts": 0.000005148,
  "t": "pmu_event",
  "task": {"pid": 0, "comm": "swapper/96"},
  "cpu": 96,
  "pmu": "cpu-cycles",
  "sample_period": 1000000,
  "stack_id": 20,
  "pmus": [78.000000]
}
```

---

### Interrupt events

#### `hardirq` — hardware interrupt

| Field      | Type           | Description                                                                |
|------------|----------------|----------------------------------------------------------------------------|
| `task`     | task           | Thread interrupted                                                         |
| `dur`      | float          | Duration of interrupt handling                                             |
| `start_ts` | float          | *(optional)* Start timestamp (omitted if interrupt started before session) |
| `irq`      | int            | IRQ number                                                                 |
| `action`   | string         | IRQ handler name                                                           |
| `pmus`     | array of float | *(optional)* PMU counter values, parallel to header `pmus`                 |

```json
{
  "ts": 0.000234175,
  "t": "hardirq",
  "task": {"pid": 0, "comm": "swapper/187"},
  "dur": 0.000011568,
  "start_ts": 0.000222607,
  "cpu": 187,
  "irq": 193,
  "action": "nvme1q30"
}
```

#### `softirq` — software interrupt

| Field      | Type           | Description                                                |
|------------|----------------|------------------------------------------------------------|
| `task`     | task           | Thread interrupted                                         |
| `dur`      | float          | Duration of softirq handling                               |
| `start_ts` | float          | *(optional)* Start timestamp                               |
| `action`   | string         | Softirq type (e.g., `"rcu"`, `"timer"`, `"net_rx"`)       |
| `pmus`     | array of float | *(optional)* PMU counter values, parallel to header `pmus` |

```json
{
  "ts": 0.000297060,
  "t": "softirq",
  "task": {"pid": 0, "comm": "swapper/253"},
  "dur": 0.000000411,
  "start_ts": 0.000296649,
  "cpu": 253,
  "action": "rcu"
}
```

#### `ipi_send` — inter-processor interrupt sent

| Field        | Type   | Description                                    |
|--------------|--------|------------------------------------------------|
| `task`       | task   | Thread that sent the IPI                       |
| `kind`       | string | IPI kind                                       |
| `target_cpu` | int    | *(optional)* Target CPU (omitted for multicast)|

```json
{
  "ts": 0.100500000,
  "t": "ipi_send",
  "task": {"tid": 1234, "pid": 1000, "comm": "myapp"},
  "cpu": 3,
  "kind": "reschedule",
  "target_cpu": 7
}
```

#### `ipi` — inter-processor interrupt received

| Field        | Type           | Description                                                |
|--------------|----------------|------------------------------------------------------------|
| `task`       | task           | Thread interrupted by the IPI                              |
| `dur`        | float          | Duration of IPI handling                                   |
| `start_ts`   | float          | *(optional)* Start timestamp                               |
| `kind`       | string         | IPI kind                                                   |
| `sender_cpu` | int            | *(optional)* CPU that sent the IPI                         |
| `ipi_delay`  | float          | *(optional)* Delay between send and receive, in seconds    |
| `pmus`       | array of float | *(optional)* PMU counter values, parallel to header `pmus` |

```json
{
  "ts": 0.100501500,
  "t": "ipi",
  "task": {"tid": 5678, "pid": 5000, "comm": "worker"},
  "dur": 0.000000800,
  "start_ts": 0.100500700,
  "cpu": 7,
  "kind": "reschedule",
  "sender_cpu": 3,
  "ipi_delay": 0.000000200
}
```

---

### Workqueue events

#### `wq` — workqueue execution

| Field      | Type           | Description                                                |
|------------|----------------|------------------------------------------------------------|
| `task`     | task           | Worker thread                                              |
| `dur`      | float          | Duration of work item execution                            |
| `start_ts` | float          | *(optional)* Start timestamp                               |
| `desc`     | string         | Work function description                                  |
| `pmus`     | array of float | *(optional)* PMU counter values, parallel to header `pmus` |

```json
{
  "ts": 0.000202497,
  "t": "wq",
  "task": {"tid": 2525993, "pid": 2525993, "comm": "kworker/u1266:1"},
  "dur": 0.000084638,
  "start_ts": 0.000117859,
  "cpu": 187,
  "desc": "btrfs-delalloc"
}
```

---

### Task lifecycle events

#### `fork` — new thread/process created

| Field   | Type | Description          |
|---------|------|----------------------|
| `task`  | task | Parent thread        |
| `child` | task | Newly created thread |

```json
{
  "ts": 0.004985681,
  "t": "fork",
  "task": {"tid": 1318694, "pid": 1318624, "comm": "Collection-7"},
  "child": {"tid": 2688142, "pid": 2688142, "comm": "Collection-7"},
  "cpu": 211
}
```

#### `exec` — process executed a new binary

| Field      | Type   | Description                                     |
|------------|--------|-------------------------------------------------|
| `task`     | task   | Thread that called exec                         |
| `filename` | string | Path of the new executable                      |
| `old_tid`  | int    | *(optional)* Previous TID, if changed by exec   |

```json
{
  "ts": 0.032770664,
  "t": "exec",
  "task": {"tid": 2688142, "pid": 2688142, "comm": "env"},
  "cpu": 133,
  "filename": "/usr/bin/env"
}
```

#### `task_rename` — thread name changed

The `task` object for this event has an extra `old_comm` field with the
previous name, and `comm` contains the new name.

| Field  | Type | Description                                                          |
|--------|------|----------------------------------------------------------------------|
| `task` | task | Thread being renamed; contains both `old_comm` and `comm` (new name) |

```json
{
  "ts": 0.032690002,
  "t": "task_rename",
  "task": {"tid": 2688142, "pid": 2688142, "old_comm": "Collection-7", "comm": "env"},
  "cpu": 133
}
```

#### `task_exit` — thread exiting

| Field  | Type | Description    |
|--------|------|----------------|
| `task` | task | Exiting thread |

```json
{
  "ts": 0.036811976,
  "t": "task_exit",
  "task": {"tid": 2688143, "pid": 2688143, "comm": "check_service_e"},
  "cpu": 75
}
```

#### `task_free` — thread resources freed

| Field  | Type | Description                              |
|--------|------|------------------------------------------|
| `task` | task | Thread whose resources are being freed   |

```json
{
  "ts": 0.062299945,
  "t": "task_free",
  "task": {"tid": 2688143, "pid": 2688143, "comm": "check_service_e"},
  "cpu": 224
}
```

---

### Request tracing events

#### `req_event` — request lifecycle event

| Field      | Type   | Description                                                     |
|------------|--------|-----------------------------------------------------------------|
| `task`     | task   | Thread handling the request                                     |
| `event`    | string | Event type: `"begin"`, `"set"`, `"unset"`, `"reply"`, `"end"`, `"clear"` |
| `req_id`   | int    | Request identifier                                              |
| `req_name` | string | Request name                                                    |
| `latency`  | float  | *(optional)* Request latency in seconds, on the `"reply"` or `"clear"` that ended it, if its `"begin"` was recorded |
| `stack_id` | int    | *(optional)* Stack trace ID (present with `-Sreq`)               |
| `offcpu_dur` | float | *(optional)* Time spent off-CPU                                |
| `pmus`     | array of float | *(optional)* PMU counter totals for request task slice           |

```json
{
  "ts": 0.200000000,
  "t": "req_event",
  "task": {"tid": 1234, "pid": 1000, "comm": "server"},
  "cpu": 3,
  "event": "end",
  "req_id": 42,
  "req_name": "HTTP GET /api/data",
  "latency": 0.015300000
}
```

The counters cover on-CPU time only; `offcpu_dur` is excluded from them.

#### `req_task_event` — request task scheduling event

| Field         | Type   | Description                                          |
|---------------|--------|------------------------------------------------------|
| `task`        | task   | Thread involved                                      |
| `event`       | string | Event type: `"enqueue"`, `"dequeue"`, `"stats"`      |
| `req_id`      | int    | Request identifier                                   |
| `req_task_id` | int    | Request task identifier                              |
| `wait_time`   | float  | *(optional)* Time spent waiting, in seconds          |
| `offcpu_dur`  | float  | *(optional)* Time spent off-CPU, in seconds          |
| `pmus`        | array of float | *(optional)* PMU counter totals for the task run (on `"stats"` events) |

```json
{
  "ts": 0.200100000,
  "t": "req_task_event",
  "task": {"tid": 1234, "pid": 1000, "comm": "server"},
  "cpu": 3,
  "event": "dequeue",
  "req_id": 42,
  "req_task_id": 100,
  "wait_time": 0.003200000
}
```

The counters cover on-CPU time only; `offcpu_dur` is excluded from them.

#### `req_rpc_event` — thrift client RPC event

| Field     | Type   | Description                                     |
|-----------|--------|-------------------------------------------------|
| `task`    | task   | Thread the event fired on                       |
| `event`   | string | Event type: `"rpc_request"` or `"rpc_response"` |
| `req_id`  | int    | Request identifier the RPC belongs to           |
| `rpc_id`  | int    | RPC identifier, unique within the process       |
| `service` | string | *(request only)* Callee service name            |
| `method`  | string | *(request only)* Callee method name             |
| `success` | bool   | *(response only)* Whether the RPC succeeded     |

```json
{
  "ts": 0.200500000,
  "t": "req_rpc_event",
  "task": {"tid": 1234, "pid": 1000, "comm": "server"},
  "cpu": 3,
  "event": "rpc_request",
  "req_id": 42,
  "rpc_id": 87123,
  "service": "Ards",
  "method": "getAds"
}
```

---

### Sched-ext events

#### `scx_dsq` — sched-ext dispatch queue event

| Field         | Type   | Description                                    |
|---------------|--------|------------------------------------------------|
| `task`        | task   | Thread being dispatched                        |
| `dur`         | float  | Time spent in the dispatch queue               |
| `start_ts`    | float  | *(optional)* Insertion timestamp               |
| `insert_type` | string | How the task was inserted into the DSQ         |
| `dsq_id`      | int    | Dispatch queue ID                              |
| `layer_id`    | int    | Sched-ext layer ID                             |

```json
{
  "ts": 0.300500000,
  "t": "scx_dsq",
  "task": {"tid": 1234, "pid": 1000, "comm": "worker"},
  "dur": 0.000050000,
  "start_ts": 0.300450000,
  "cpu": 5,
  "insert_type": "dispatch",
  "dsq_id": 1,
  "layer_id": 0
}
```

---

### CUDA host events

#### `cuda_api` — host-side CUDA API call

These events are associated with the calling thread, like any other
thread-level event.

| Field      | Type   | Description                          |
|------------|--------|--------------------------------------|
| `task`     | task   | Thread making the CUDA API call      |
| `dur`      | float  | Duration of the API call             |
| `name`     | string | API function name                    |
| `corr_id`  | int    | Correlation ID (links to GPU events) |
| `stack_id` | int    | *(optional)* Stack trace ID          |

```json
{
  "ts": 1.000200000,
  "t": "cuda_api",
  "task": {"tid": 1234, "pid": 1000, "comm": "trainer"},
  "dur": 0.000050000,
  "cpu": 3,
  "name": "cudaLaunchKernel",
  "corr_id": 500,
  "stack_id": 88
}
```

#### `cuda_overhead` — CUPTI/driver overhead

CUPTI-reported overhead such as buffer flush, JIT/driver compilation, and
module loading. Attribution follows CUPTI's object model: thread-attributed
overhead is associated with the offending thread, while process- and
device/context/stream-attributed overhead is associated with the owning
process. `device_id`, `context_id`, and `stream_id` are emitted only for
device/context/stream-attributed overhead.

| Field        | Type   | Description                                  |
|--------------|--------|----------------------------------------------|
| `task`       | task   | Offending thread, or owning process          |
| `dur`        | float  | Overhead duration                            |
| `kind`       | string | Overhead kind (e.g. `"cupti_buffer_flush"`)  |
| `device_id`  | int    | *(optional)* GPU device ID                   |
| `context_id` | int    | *(optional)* CUDA context ID                 |
| `stream_id`  | int    | *(optional)* CUDA stream ID                  |

```json
{
  "ts": 1.000300000,
  "t": "cuda_overhead",
  "task": {"tid": 1234, "pid": 1000, "comm": "trainer"},
  "dur": 0.000030000,
  "cpu": 3,
  "kind": "cupti_buffer_flush"
}
```

---

### CUDA GPU events

These events represent activity on the GPU. The `task` object identifies
the host process that owns the GPU context, not a thread running on the CPU.

#### `cuda_kernel` — GPU kernel execution

| Field       | Type         | Description                          |
|-------------|--------------|--------------------------------------|
| `task`      | task         | Host process owning the GPU context  |
| `dur`       | float        | Kernel execution duration            |
| `name`      | string       | Kernel function name (demangled)     |
| `device_id` | int          | GPU device ID                        |
| `stream_id` | int          | CUDA stream ID                       |
| `grid`      | array of int | Grid dimensions `[x, y, z]`          |
| `block`     | array of int | Block dimensions `[x, y, z]`         |
| `corr_id`   | int          | Correlation ID (links to host API)   |

Launch attributes, present unless `-e no-cuda-kernel-attrs` (and absent in
data captured by older wprof versions):

| Field                  | Type         | Description                                                         |
|------------------------|--------------|---------------------------------------------------------------------|
| `regs_per_thread`      | int          | Registers per thread                                                |
| `static_smem`          | int          | Static shared memory per block, bytes                               |
| `dynamic_smem`         | int          | Dynamic shared memory per block, bytes                              |
| `local_mem_per_thread` | int          | Local memory per thread, bytes                                      |
| `smem_carveout`        | int          | Per-SM shared memory carveout the kernel ran with, bytes (0: unknown) |
| `shmem_limit`          | string       | Per-block shared memory limit: `"default"` or `"optin"`              |
| `graph_id`             | int          | CUDA graph ID (0 if not launched from a CUDA graph)                 |
| `graph_node_id`        | int          | CUDA graph node ID (0 if not launched from a CUDA graph)            |
| `channel_id`           | int          | Hardware channel (queue) the kernel was submitted to                |
| `channel_type`         | string       | `"compute"`, `"async_memcpy"`, or `"unknown"`                       |
| `cluster`              | array of int | *(optional)* Thread block cluster dimensions `[x, y, z]`            |

`graph_id`, `graph_node_id`, `channel_*`, `shmem_limit` and `cluster` need
CUPTI from CUDA 12.0 or newer, otherwise they are 0/`"unknown"`/`"default"`.

`comms` object, *(optional)*, with `-f torch-comms`: for kernels launched
inside a PyTorch `record_param_comms` op (i.e. NCCL collectives), a copy of
that op's `args` (see `pytorch_entry`), linking the GPU kernel to its
collective's metadata.

`occupancy` object, present unless `-e no-cuda-occupancy`, if the launch
attributes and the device properties (see `cuda_devices` in the header) are
known. It is theoretical occupancy, computed like CUDA's occupancy calculator
(and Kineto); unlike Kineto, kernels that opted into more than the default
per-block shared memory are accounted for, instead of reporting 0:

| Field                  | Type   | Description                                                           |
|------------------------|--------|-----------------------------------------------------------------------|
| `blocks_per_sm`        | float  | Launched blocks per SM (grid size / SM count)                         |
| `warps_per_sm`         | float  | Launched warps per SM                                                 |
| `occupancy`            | float  | Est. achieved occupancy, 0..1: min(`active_blocks`, `blocks_per_sm`) × block size / max threads per SM |
| `active_blocks`        | int    | Max resident blocks per SM: min of the `block_limit_*` values         |
| `limiters`             | string | Limits equal to `active_blocks`, `\|`-separated: `warps`, `regs`, `smem`, `blocks` |
| `block_limit_warps`    | int    | Max resident blocks per SM due to warp slots                          |
| `block_limit_regs`     | int    | ... due to registers (2147483647: unlimited)                          |
| `block_limit_smem`     | int    | ... due to shared memory, given `smem_carveout` (2147483647: unlimited) |
| `block_limit_blocks`   | int    | ... due to the hardware block limit                                   |
| `alloc_regs_per_block` | int    | Registers allocated per block                                         |
| `alloc_smem_per_block` | int    | Shared memory allocated per block, including driver-reserved, bytes   |

```json
{
  "ts": 1.000250000,
  "t": "cuda_kernel",
  "task": {"tid": 1234, "pid": 1000, "comm": "trainer"},
  "dur": 0.002000000,
  "cpu": 3,
  "name": "volta_sgemm_128x64_nn",
  "device_id": 0,
  "stream_id": 7,
  "grid": [256, 1, 1],
  "block": [128, 1, 1],
  "corr_id": 500,
  "regs_per_thread": 32,
  "static_smem": 0,
  "dynamic_smem": 0,
  "local_mem_per_thread": 0,
  "smem_carveout": 32768,
  "shmem_limit": "default",
  "graph_id": 0,
  "graph_node_id": 0,
  "channel_id": 3,
  "channel_type": "compute",
  "occupancy": {"blocks_per_sm": 1.939, "warps_per_sm": 7.758, "occupancy": 0.1212, "active_blocks": 16,
                "limiters": "warps|regs", "block_limit_warps": 16, "block_limit_regs": 16, "block_limit_smem": 32,
                "block_limit_blocks": 32, "alloc_regs_per_block": 4096, "alloc_smem_per_block": 1024}
}
```

#### `cuda_memcpy` — GPU memory copy

Covers both regular copies and peer-to-peer (device-to-device, e.g. NVLink)
copies. For peer-to-peer copies, `kind` is `"PtoP"` and `src_device_id` /
`dst_device_id` identify the source and destination GPUs; for regular copies
both equal `device_id`.

| Field           | Type   | Description                                  |
|-----------------|--------|----------------------------------------------|
| `task`          | task   | Host process owning the GPU context          |
| `dur`           | float  | Transfer duration                            |
| `byte_cnt`      | int    | Bytes transferred                            |
| `kind`          | string | Copy direction (e.g., `"HtoD"`, `"DtoH"`, `"PtoP"`) |
| `src_kind`      | string | Source memory kind                           |
| `dst_kind`      | string | Destination memory kind                      |
| `device_id`     | int    | GPU device ID the copy is attributed to      |
| `src_device_id` | int    | Source GPU device ID (== `device_id` unless peer-to-peer) |
| `dst_device_id` | int    | Destination GPU device ID (== `device_id` unless peer-to-peer) |
| `stream_id`     | int    | CUDA stream ID                               |
| `corr_id`       | int    | Correlation ID (links to host API)           |

```json
{
  "ts": 1.005000000,
  "t": "cuda_memcpy",
  "task": {"tid": 1234, "pid": 1000, "comm": "trainer"},
  "dur": 0.000500000,
  "cpu": 3,
  "byte_cnt": 4194304,
  "kind": "HtoD",
  "src_kind": "pageable",
  "dst_kind": "device",
  "device_id": 0,
  "src_device_id": 0,
  "dst_device_id": 0,
  "stream_id": 7,
  "corr_id": 501
}
```

#### `cuda_memset` — GPU memory set

| Field       | Type   | Description                          |
|-------------|--------|--------------------------------------|
| `task`      | task   | Host process owning the GPU context  |
| `dur`       | float  | Operation duration                   |
| `byte_cnt`  | int    | Bytes set                            |
| `kind`      | string | Memory kind                          |
| `device_id` | int    | GPU device ID                        |
| `stream_id` | int    | CUDA stream ID                       |
| `corr_id`   | int    | Correlation ID (links to host API)   |

```json
{
  "ts": 1.006000000,
  "t": "cuda_memset",
  "task": {"tid": 1234, "pid": 1000, "comm": "trainer"},
  "dur": 0.000010000,
  "cpu": 3,
  "byte_cnt": 1048576,
  "kind": "device",
  "device_id": 0,
  "stream_id": 7,
  "corr_id": 502
}
```

#### `cuda_sync` — GPU synchronization

| Field       | Type   | Description                          |
|-------------|--------|--------------------------------------|
| `task`      | task   | Host process owning the GPU context  |
| `dur`       | float  | Synchronization duration             |
| `kind`      | string | Synchronization type                 |
| `stream_id` | int    | CUDA stream ID                       |
| `corr_id`   | int    | Correlation ID (links to host API)   |

```json
{
  "ts": 1.010000000,
  "t": "cuda_sync",
  "task": {"tid": 1234, "pid": 1000, "comm": "trainer"},
  "dur": 0.001000000,
  "cpu": 3,
  "kind": "stream",
  "stream_id": 7,
  "corr_id": 503
}
```

---

### Python function tracing events

These events are emitted when Python function tracing (`-f py-trace`) is enabled.
They represent deterministic function call/return events captured via
`PyEval_SetProfile`, providing exact function call trees with timestamps.

#### `pytrace_entry` — Python function entry

| Field    | Type   | Description                                |
|----------|--------|--------------------------------------------|
| `task`   | task   | Thread entering the function               |
| `name`   | string | Qualified function name                    |
| `file`   | string | *(optional)* Source file path              |
| `lineno` | int    | *(optional)* First line number of function |

```json
{
  "ts": 0.500100000,
  "t": "pytrace_entry",
  "task": {"tid": 1234, "pid": 1000, "comm": "python3"},
  "name": "module.MyClass.process",
  "file": "/app/module.py",
  "lineno": 42
}
```

#### `pytrace_exit` — Python function exit

| Field  | Type   | Description                     |
|--------|--------|---------------------------------|
| `task` | task   | Thread returning from function  |
| `name` | string | Qualified function name         |

```json
{
  "ts": 0.500200000,
  "t": "pytrace_exit",
  "task": {"tid": 1234, "pid": 1000, "comm": "python3"},
  "name": "module.MyClass.process"
}
```

---

### User-defined tracing (utrace) events

These events are emitted when user-defined probes are configured via `-U`.
See [UTRACE.md](UTRACE.md) for the full probe definition syntax.

Three event types are emitted depending on the probe kind:

- `utrace_instant` — point-in-time event (non-span probes)
- `utrace_entry` — span start (entry side of span probes)
- `utrace_exit` — span end (exit side of span probes)

#### `utrace_instant` / `utrace_entry` / `utrace_exit`

| Field       | Type            | Description                                                           |
|-------------|-----------------|-----------------------------------------------------------------------|
| `task`      | task            | Thread where the probe fired                                          |
| `utrace_id` | string          | Custom probe ID (`id:` with placeholders rendered) or numeric index   |
| `name`      | string          | Event name (probe name or formatted via `name:` template)             |
| `flow_id`   | string          | *(optional)* Rendered `flow:` key, on entry and instant events only   |
| `args`      | object          | *(optional)* Captured arguments as key-value pairs                    |
| `anns`      | object          | *(optional)* Rendered `ann:` templates as string key-values           |
| `stack_id`  | int             | *(optional)* Stack trace ID (when `stack` parameter is enabled)       |

Argument values are formatted by type: integers as decimal numbers,
pointers as `"0x..."` hex strings, strings as JSON strings.

```json
{
  "ts": 0.001234000,
  "t": "utrace_instant",
  "task": {"tid": 1234, "pid": 1000, "comm": "myapp", "pcomm": "myapp"},
  "cpu": 3,
  "utrace_id": "syscalls",
  "name": "syscall #1",
  "args": {"id": 1}
}
```

```json
{
  "ts": 0.005000000,
  "t": "utrace_entry",
  "task": {"tid": 1234, "pid": 1000, "comm": "myapp", "pcomm": "myapp"},
  "cpu": 3,
  "utrace_id": "0",
  "name": "sched_switch",
  "args": {
    "prev_comm": "myapp",
    "prev_pid": 1234,
    "next_comm": "worker",
    "next_pid": 5678
  }
}
```

---

### PyTorch RecordFunction tracing events

These events are emitted when PyTorch tracing (`-f py-torch`) is enabled.
They capture PyTorch operator execution via the RecordFunction callback system,
covering autograd threads and other C++ threads.

#### `pytorch_entry` — PyTorch operator entry

| Field      | Type   | Description                                                      |
|------------|--------|------------------------------------------------------------------|
| `task`     | task   | Thread entering the operator                                     |
| `name`     | string | Operator name (e.g., `"aten::mm"`)                               |
| `seq`      | int    | Optional. Non-zero autograd sequence number, if the op has one   |
| `fwd_task` | task   | Optional, backward ops only. Thread that ran the forward op      |
| `linked`   | bool   | Optional. `true` on both ends of a forward/backward op link      |
| `args`     | object | Optional. Op arguments, with `-f torch-shapes`/`-f torch-comms`  |

A backward op (`fwd_task` set) corresponds to a forward op on `fwd_task`'s
thread with the same `seq`. Several forward ops can share a `seq` (e.g.
`aten::linear` and the `aten::t` it calls); the backward op belongs to the one
that started last, which is the op that created the autograd node. wprof
pairs them up at capture time and sets `linked` on both: the forward op of a
linked backward op is the linked op on `fwd_task`'s thread with the same `seq`.
Either end may be filtered out of the output, e.g. by time range.

`args` uses the same keys and value formats as Kineto's `cpu_op` args:

| Key               | Type  | Description                                                              |
|-------------------|-------|--------------------------------------------------------------------------|
| `Input Dims`      | array | `-f torch-shapes`: per input, tensor sizes (`[]` for non-tensors); a list of size arrays for tensor lists |
| `Input type`      | array | Per input, tensor dtype (e.g. `"float"`, `"c10::BFloat16"`), or `"Scalar"`, `"ScalarList"`, `"TensorList"`, `""` (other) |
| `Input Strides`   | array | Per input, tensor strides, laid out like `Input Dims`                    |
| `Concrete Inputs` | array | Per input, value of scalars and scalar lists as a string, `""` otherwise |

With `-f torch-comms`, `record_param_comms` ops (collectives) also get the
metadata PyTorch's profiler records for them, under the same keys as Kineto:
`Collective name`, `dtype`, `In msg nelems`, `Out msg nelems`, `In split size`,
`Out split size`, `Group size`, `Global rank start`, `Global rank stride`,
`Process Group Name`, `Process Group Description`, `Process Group Ranks`,
`Rank`, and, depending on the PyTorch version, `Seq` and others. Integers are
JSON numbers, other values strings.

```json
{
  "ts": 0.600100000,
  "t": "pytorch_entry",
  "task": {"tid": 1234, "pid": 1000, "comm": "pt_autograd_0"},
  "name": "aten::mm",
  "args": {"Input Dims": [[256, 1024], [1024, 4096]], "Input type": ["c10::BFloat16", "c10::BFloat16"],
           "Input Strides": [[1024, 1], [1, 1024]], "Concrete Inputs": ["", ""]}
}
```

#### `pytorch_exit` — PyTorch operator exit

| Field  | Type   | Description                           |
|--------|--------|---------------------------------------|
| `task` | task   | Thread returning from the operator    |
| `name` | string | Operator name                         |

```json
{
  "ts": 0.600200000,
  "t": "pytorch_exit",
  "task": {"tid": 1234, "pid": 1000, "comm": "pt_autograd_0"},
  "name": "aten::mm"
}
```
