# wprof

## About

Wprof is a low-overhead BPF-based tracer and profiler with the focus
on holistic system-level performance data capture and analysis. It
employs powerful and flexible model of split data capture vs
analysis/visualization phases, which allows to iterate on captured
performance data with exactly the same original data. Wprof generates
Perfetto-based traces and provides many options for filtering and
narrowing down exact subset of data to be visualized.

## Installing wprof


### From distribution packages

`wprof` can be installed using the package manager on some Linux distributions.

[![Packaging status](
https://repology.org/badge/vertical-allrepos/wprof.svg?exclude_unsupported=1
)](https://repology.org/project/wprof/versions)

### Building wprof

Building BPF programs requires Clang 19 or newer.

First install the dependencies. On DNF-based systems (Fedora / Enterprise Linux):

```shell
$ sudo dnf -y install elfutils-devel zlib-devel
```

On Debian/Ubuntu (default `clang` on Ubuntu 24.04 is 18, so install `clang-20`
and build with `make CLANG=clang-20`):

```shell
$ sudo apt install libelf-dev zlib1g-dev
```

Then get and build `wprof` itself:

```shell
$ # if you don't have Rust toolchain installed just yet
$ # curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
$ git clone https://github.com/anakryiko/wprof.git
$ git submodule update --init --recursive
$ cd wprof/src
$ make -j$(nproc)
```

## Using wprof

Start with:

```
$ sudo ./wprof -d1000 -T trace.pb
```

You'll end up with 1 (one) second trace data stored in `wprof.data` and
corresponding Perfetto trace in `trace.pb`. You can reuse that data using
replay mode to modify Perfetto trace parameters. Check `--help` for more
details.

```
$ ./wprof -R -d500 -T trace-500ms.pb
```

For programmatic analysis, emit NDJSON instead of parsing the Perfetto trace,
and inspect the data model with `--json-schema`:

```
$ ./wprof -R -I -D wprof.data          # inspect captured data
$ ./wprof -R -D wprof.data -J trace.json  # JSON output (use -J - for stdout)
$ ./wprof --json-schema               # print the JSON data model and exit
```

## Manual

Reference documentation for individual wprof features: what they do, how to use
them, and their gotchas and implications. New features should be documented here
as they land.

### User-defined tracing (utrace)

wprof supports user-defined probes for capturing custom events alongside
its built-in tracing. Supports uprobes, kprobes, USDT, tracepoints, raw
tracepoints, and BPF program probes with argument capture, stack traces,
and name formatting. BTF-backed kernel probes can also follow typed fields and
apply casts or `container_of`, for example:

```shell
wprof -U 'k:wake_up_process (arg:p.real_parent.comm/name(parent_comm))'
```

See [UTRACE.md](UTRACE.md) for full documentation.

### Delayed and triggered capture: `--prepare`, `--activate`, and `--stop`

Starting a capture has two phases, and these flags let you control *when* each
happens independently:

- `--prepare <when>` — when to set everything up (load BPF, attach probes,
  inject into target processes). Defaults to immediately at startup.
- `--activate <when>` — when to open the session window and stamp `t=0` (the
  point recording actually begins). Defaults to right after preparation finishes.

A third flag can end the recording early:

- `--stop <when>` — when to stop recording, if that comes before `-d` runs out.
  `-d` is required then, as a time limit, except with `-F`, where the flight
  recorder keeps its window up to the stop. Takes the same specs, and `+<dur>`
  counts from activation.

> **Overhead note:** preparing early is not free, and how cheap it is depends on
> what is traced. Once prepared, the tracing machinery is live. For BPF and the
> Python/PyTorch trace callbacks, each pre-activation event just hits a
> session-window check and returns without recording, so the per-event cost is
> much smaller than during active collection. CUPTI is partly an exception: once
> subscribed (at prepare) it keeps filling its activity buffers in the background
> regardless, so that part of the cost isn't avoided — but wprof still discards
> those buffers without copying or writing them, so it stays cheaper than active
> collection. For **minimum overhead**, delay `--prepare` so activation follows
> it immediately; for **precise activation timing**, prepare ahead of time and
> accept the extra overhead until activation.

`<when>` is either a time spec, resolved against the local clock, or an event
to wait for:

| Spec             | Meaning |
|------------------|---------|
| `@now`           | immediately |
| `@<ISO time>`    | absolute local wall-clock time (e.g. `@14:30`, `@14:30:05`, `@2026-06-10T14:30:00`); date-only means midnight, time-only means today |
| `+<dur>`         | offset from wprof start (`+30s`, `+5m`, `+1h`) |
| `/<dur>`         | align to the next epoch-aligned period boundary (`/10s`, `/1m`) |
| `sig:int`        | wait for SIGINT (Ctrl-C) |
| `utrace:<probe>` | wait for the first hit of a utrace probe (`ut:<probe>` for short), e.g. `utrace:u:main(path:/usr/bin/app)`, `utrace:k:oom_kill_process`, `utrace:usdt:app:iter_start(pid:1234)` |

```
$ sudo ./wprof --activate +30s -d 5s -T trace.pb     # set up now, record 5s starting 30s from now
$ sudo ./wprof --activate @14:30:00 -d 10s -T t.pb   # start recording at 14:30 local time
$ sudo ./wprof --prepare +1s --activate /10s -d 5s   # prep at +1s, start on the next round 10s boundary
$ sudo ./wprof --activate sig:int -d 5s -T t.pb      # set up now, record 5s once Ctrl-C is pressed
$ sudo ./wprof --prepare sig:int --activate sig:int  # Ctrl-C to set up, Ctrl-C to start
$ sudo ./wprof --activate 'utrace:k:oom_kill_process' -d 2s                         # set up now, record 2s from the first OOM kill
$ sudo ./wprof --prepare 'ut:u:main(path:/usr/bin/app)' --activate +5s -d 10s       # set up once app starts, record 10s from 5s after that
$ sudo ./wprof --activate 'ut:usdt:libc:setjmp(comm:bash)' -d 5s                    # record 5s once any running bash hits libc's setjmp USDT
$ sudo ./wprof --stop 'utrace:k:oom_kill_process' -d 1m                             # record until the first OOM kill, for at most 1 minute
$ sudo ./wprof -F10s --stop 'ut:k:oom_kill_process'                                 # keep the last 10s before the first OOM kill
```

**Gotchas and implications**

- **Preparation is the expensive part; activation is cheap.** Doing setup ahead
  of time means recording starts with minimal latency at the activation instant,
  which is useful for hitting a precise moment or starting many hosts together.
- **Aligning multiple machines.** `/<dur>` is epoch-referenced, so hosts with
  synchronized clocks that all pass e.g. `--activate /10s` begin recording at the
  same wall-clock instant without having to agree on an exact timestamp.
- **No ring buffer pressure during the lead time.** Pre-activation events are
  dropped in-kernel, so even a long lead time consumes no ring buffer space (some
  tracing overhead is still paid, though — see the overhead note above).
- **Ctrl-C starts a phase only while wprof waits for it.** With `sig:int`, wprof
  prints `Pending ... trigger, press Ctrl-C (SIGINT) to proceed...`, and the
  next SIGINT starts that phase. At any other time, including during
  preparation, SIGINT stops wprof as usual; stopping before activation records
  nothing. SIGTERM always stops.
- **utrace triggers take a subset of utrace probe definitions** (see
  [UTRACE.md](UTRACE.md)): any instant probe target with the `path:`, `pid:`,
  and `comm:` filters of uprobe and USDT probes, but no argument or stack
  capture, settings, or spans. The first hit on any CPU fires the trigger, and
  wprof reports which process, thread, and CPU it was, then detaches the probe.
- **A utrace trigger attaches when its phase can come next**: a `--prepare`
  trigger at startup, an `--activate` trigger as preparation starts. `pid:` and
  `comm:` match processes running at that point, and a probe that can't be
  resolved fails the capture then. To wait for a process that isn't running yet,
  probe its binary system-wide with `path:`. An `--activate` trigger hit during
  preparation activates the capture as soon as preparation is done. A `--stop`
  trigger attaches as recording starts, so it can't stop it before that.
- **Time specs after an event-triggered `--prepare`.** `--activate +<dur>`
  counts from the moment the `--prepare` event happened rather than from wprof
  start, and `--activate /<dur>` picks the first period boundary after
  preparation is done.
- **`@<ISO time>` is local time**, including DST. A bare time-of-day is *today*;
  if it has already passed, that is an error (wprof does not roll to tomorrow).
- **Errors fail fast.** Where it can tell up front, wprof rejects a `--prepare`,
  `--activate`, or `--stop` time in the past, or one earlier than the phase
  before it, before doing any setup. If `--activate` slips into the past *during* preparation
  (prep took longer than the lead time), the capture bails out cleanly.
- **Injected tracees stay alive.** When tracing CUDA/Python targets, the injected
  agent's safety auto-retract timeout is sized to span the whole
  prepare→session-end window, so a long `--activate` delay won't make tracees
  detach mid-session. When the activation time isn't known at preparation
  (an event-triggered `--activate`, or an aligned `--activate` after an
  event-triggered `--prepare`), the timeout is disabled, as in flight-recorder
  mode, and tracees rely on noticing that wprof exited to clean up.
- **`-d` is measured from activation.** `t=0` is the activation instant and the
  session runs for the requested duration from there. A `Ctrl-C` before the
  duration elapses clamps the recorded window to the interrupt point, and a
  `sig:int` or `utrace:` `--stop` to the moment it fired. A `--stop` time just
  ends the session earlier.
- **While waiting**, wprof prints `Pending preparation trigger...` /
  `Pending activation trigger...` / `Pending stop trigger...` so you can see
  which phase it is waiting for.

### PMU counters: `--pmu`

`--pmu <event>` reads a hardware or software perf counter around every event
wprof records, so each on-CPU slice, IRQ, and so on is annotated with how many
of that event happened during it. Repeatable; each counter is one per-CPU
`perf_event_open()`.

| Form             | Examples                                                                                               | Counter name                          |
|------------------|--------------------------------------------------------------------------------------------------------|---------------------------------------|
| generic hardware | `cycles`, `cpu-cycles`, `instructions`, `cache-misses`, `branches`, `branch-misses`, `ref-cycles`, ... | as written                            |
| raw              | `r003c`                                                                                                | `raw_0x3c`                            |
| PMU-style        | `cpu/cpu-cycles/`, `cpu/event=0x3c,umask=0x01/`, `cpu/event=0x3c,name=my_ev/`                          | `cpu_cpu-cycles`, `cpu_0x3c`, `my_ev` |
| software         | `page-faults`, `sw:cpu-clock`, `context-switches`, ...                                                 | as written                            |
| hardware cache   | `l1-dcache-load-misses`, `LLC-loads`, `dTLB-store-misses`, ...                                         | as written                            |
| derived ratio    | `derived:ipc=instructions/cycles`                                                                      | `ipc`                                 |

PMU-style attributes are any field the PMU declares in
`/sys/bus/event_source/devices/<dev>/format/` (`event`, `umask`, `edge`,
`inv`, `cmask`, ... on `cpu`), plus raw `config`, `config1`, `config2`, and
`name` and `group`; symbolic names inside `cpu/.../` resolve through
`/sys/bus/event_source/devices/<dev>/events/`. A derived ratio
names two other `--pmu` counters and is computed at emit time, so it costs no
hardware counter.

```
$ sudo ./wprof -d 5s --pmu cycles --pmu instructions --pmu 'derived:ipc=instructions/cycles' -T trace.pb
```

**Counter groups: `group=`**

A CPU has only a handful of hardware counters, and when more are requested the
kernel *multiplexes*: it rotates counters on and off the PMU, and wprof scales
each value by the fraction of a slice it was actually counting. Counters rotate
independently, so during a slice one may be on the PMU while another is off — a
derived ratio like IPC then can't be computed, and even when both are present
they were measured over *different* parts of the slice.

Tagging counters with the same `group=` opens them as one perf event group: the
kernel puts all of them on the PMU together or none of them, so they always
cover the same time. The tag goes in a trailing `/.../` attribute block on any
form, or alongside the other attributes of a PMU-style spec:

```
$ sudo ./wprof -d 5s --pmu 'cycles/group=ipc/' --pmu 'instructions/group=ipc/' \
                    --pmu 'derived:ipc=instructions/cycles' -T trace.pb
$ sudo ./wprof -d 5s --pmu 'cpu/event=0x76,group=ipc/' --pmu 'cpu/event=0xc0,group=ipc/' -T trace.pb
```

Grouping changes only how counters are scheduled; their names, values and the
ratios over them are unchanged, and a ratio of two counters in one group is
exact even when the group was multiplexed, since the scaling cancels.

**Gotchas and implications**

- **A group must fit the PMU whole.** A group larger than the available
  counters opens fine but never counts; its members show up in the end-of-capture
  multiplexing warning as active 0.00%.
- **One sampled counter per group.** A group can't have more than one counter
  used by `-Spmu=`.
- **Groups can't span PMUs** — core and uncore events, or the P-core and E-core
  PMUs of a hybrid CPU, can't share a group.

### PMU event sampling: `-S pmu=...`

Beyond the fixed-rate on-CPU `TIMER` profiler, wprof can sample on an arbitrary
**PMU event** — any hardware or software perf event. On each overflow it captures
a **stack trace** and, if `--pmu` counters are configured, their **values at that
sample**, and renders each sample as an instant on a per-thread child track named
after the event. It composes with `TIMER`, `--pmu`, `-f py-stacks`, and filters.

It is a kind of `-S`/`--stacks` (stacks are intrinsic to it). `-S` takes an
*attached* argument, so write `-Spmu=…` or `--stacks=pmu=…`:

```
-Spmu=<event-or-name>[@<rate>]        # repeatable
```

**Event** (before `@`) is either a full PMU spec — same syntax as `--pmu`
(see above: `cpu-cycles`, `cache-misses`, `r003c`, `cpu/event=0x3c/`, `sw:cpu-clock`, ...) —
or the **name of an event already declared with `--pmu`** (so you can both count
and sample the same event without repeating its definition; order doesn't
matter). Derived metrics can't be sampled and are rejected.

**Rate** (after `@`):

| Form                 | Meaning |
|----------------------|---------|
| `<n>hz` / `freq=<n>` | frequency mode — n samples/sec/CPU; the kernel auto-tunes the period (`hz` is case-insensitive) |
| `<n>` / `period=<n>` | period mode — one sample every n events |
| *(omitted)*          | frequency mode at the default (1000hz) |

```
$ sudo ./wprof -d 5s -Spmu=cpu-cycles -T trace.pb                       # 1000hz, stack per sample
$ sudo ./wprof -d 5s -Spmu=cpu-cycles@4000hz -T trace.pb                # 4000hz
$ sudo ./wprof -d 5s -Spmu=cache-misses@period=100000 -T trace.pb       # every 100k misses
$ sudo ./wprof -d 5s --pmu instructions -Spmu=instructions@2000hz -T trace.pb   # sample a --pmu event by name
$ sudo ./wprof -d 5s -Spmu=cpu-cycles --pmu instructions --pmu cache-misses -T trace.pb  # +counters per sample
```

Each sampled event becomes a per-thread child track labeled with the event name;
the sample's stack is attached as an interned callstack and any `--pmu` counters
ride along as annotations. In JSON (`-J`) the rows are `"t":"pmu_event"` with
`pmu`, `sample_period`, `stack_id`, and `pmus`.

**Gotchas and implications**

- **`-S` arg must be attached.** `-Spmu=…` / `--stacks=pmu=…`, not `-S pmu=…`
  (a space makes argp treat it as a positional argument).
- **Sampling rate is capped by the kernel.** Frequency mode is clamped by
  `/proc/sys/kernel/perf_event_max_sample_rate`; asking for a higher `@<n>hz`
  makes `perf_event_open` fail with `EINVAL`. Period mode can run much hotter —
  a tiny period means a high interrupt rate and large captures, so choose it
  deliberately.
- **Hardware events need PMU access** and a resolvable event (e.g. `cpu-cycles`,
  `instructions`); software events like `sw:cpu-clock` work without a PMU.
- **The spec is recorded.** The `-Spmu=…` string and the resolved event/rate are
  saved into `wprof.data` and shown by `wprof -R -I` (as `--stacks pmu=…` under
  `Stack traces:`), so a capture is self-describing.

### CUDA host API tracing

`-f cuda-bpf=PID` uses BPF uprobes to trace selected CUDA runtime and
driver API calls: launch, memory and synchronization. Nested API calls
are skipped. `-Scuda` adds user stacks. Use `-f no-cuda-bpf` to disable
the BPF collector or hide its calls in replay. `-f no-cuda` does the same
for CUPTI. Pass both flags to hide all CUDA events.

```shell
$ sudo ./wprof -f cuda-bpf=PID -Scuda -d1000 -T cuda.pb
```

| Option | Processes to trace |
|---|---|
| `-f cuda-bpf=PID` | One PID. Repeat for multiple PIDs. |
| `-f cuda-bpf` or `-f cuda-bpf=nv-smi` | PIDs listed by `nvidia-smi`. |
| `-f cuda-bpf=all` | Processes with `libcuda` mapped. |

- CUDA API symbols must be in `.dynsym` or `.symtab`.
  Statically linked CUDA runtime APIs are supported. Inlined calls are not traced.
- Initialize CUDA before attaching. Libraries loaded later are not traced.
- Discovery must prepare every explicit PID and every PID reported by
  `nvidia-smi`, which must find at least one PID. With `=all`, discovery reports
  and skips targets it cannot prepare. Any probe attach failure aborts the capture.
- `-f cuda-bpf` and `-f cuda` are mutually exclusive.
- Requires `uprobe.multi` with PID filtering for all threads. Tested on Linux 6.16.
