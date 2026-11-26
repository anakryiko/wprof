from multiprocessing.process import BaseProcess
from pathlib import Path
import ctypes
import os
import re
import subprocess
import time

from tests import Artifacts, Sh, assert_equal, assert_no_events, test


def read_dev_zero():
    # Each x86-64 read(2) takes the syscall path through do_syscall_64 to __x64_sys_read.
    with open("/dev/zero", "rb", buffering=0) as zero:
        while True:
            os.read(zero.fileno(), 1)
            time.sleep(0.01)


# - k: and kret: each emit one instant event per target function call.
# - kspan: emits one entry followed by one exit per target function call.
# - By default, the trace contains no stacks.
@test
def kprobe_events(sh: Sh) -> None:
    reader = sh.fork(read_dev_zero)
    _, artifacts = sh.wprof_capture_json(
        """
        -d 1s -p $pid
        -U 'k:__x64_sys_read | name:kprobe_entry |'
        -U 'kret:__x64_sys_read | name:kprobe_ret |'
        -U 'kspan:__x64_sys_read | name:kprobe_span |'
        -U 'tp:syscalls:sys_exit_read | name:tp_read_exit |'
        """,
        pid=reader.pid,
    )
    events = artifacts.json.select(lambda e: e.t.startswith("utrace_") and e.task.pid == reader.pid)
    read_exit = ("tp_read_exit", "utrace_instant")
    exits = [i for i, e in enumerate(events) if (e.name, e.t) == read_exit]
    assert len(exits) >= 20, f"only {len(exits)} read syscall exits"
    complete_reads = events[exits[0] + 1:exits[-1] + 1]
    assert not artifacts.json.stacks, f"unexpectedly captured {len(artifacts.json.stacks)} stack traces"

    # Between tp_read_exit N and N+1, expect each of these sequences:
    #   k:      {"name": "kprobe_entry", "t": "utrace_instant"}
    #   kret:   {"name": "kprobe_ret",   "t": "utrace_instant"}
    #   kspan:  {"name": "kprobe_span",  "t": "utrace_entry"}
    #           {"name": "kprobe_span",  "t": "utrace_exit"}
    # Filter each probe with the tracepoint so the checks allow interleaving.
    def check_stream(*expected: tuple[str, str]) -> None:
        name, _ = expected[0]
        stream = tuple((e.name, e.t) for e in complete_reads if e.name in (name, "tp_read_exit"))
        one_read = expected + (read_exit,)
        assert_equal(stream, one_read * (len(exits) - 1))

    check_stream(("kprobe_entry", "utrace_instant"))
    check_stream(("kprobe_ret", "utrace_instant"))
    check_stream(("kprobe_span", "utrace_entry"), ("kprobe_span", "utrace_exit"))


# Check that stack traces can be captured for [k:, kret:, kspan:] events.
@test
def kprobe_stacks(sh: Sh) -> None:
    reader = sh.fork(read_dev_zero)
    _, artifacts = sh.wprof_capture_json(
        """
        -d 1s --stacks=utrace -p $pid
        -U 'k:__x64_sys_read(stack) | name:kprobe_entry |'
        -U 'kret:__x64_sys_read(stack) | name:kprobe_ret |'
        -U 'kspan:__x64_sys_read(stack) | name:kprobe_span |'
        """,
        pid=reader.pid,
    )
    trace = artifacts.json

    observed = set()
    for event in trace.select(lambda e: e.t.startswith("utrace_") and e.task.pid == reader.pid):
        leaf = None
        if hasattr(event, "stack_id"):
            frame = trace.stacks[event.stack_id].frames[-1]
            leaf = frame.partition("+0x")[0]
        observed.add((event.name, event.t, leaf))

    # A return probe sees the caller. A native span captures its stack on entry.
    assert_equal(observed, {
        ("kprobe_entry", "utrace_instant", "[K] __x64_sys_read"),
        ("kprobe_ret",   "utrace_instant", "[K] do_syscall_64"),
        ("kprobe_span",  "utrace_entry",   "[K] __x64_sys_read"),
        ("kprobe_span",  "utrace_exit",    None),
    })


def check_read_probe(sh: Sh, reader: BaseProcess, selector: str, *, no_dwarf: bool = False) -> None:
    _, artifacts = sh.wprof_capture_json(
        "-d 1s -p $pid -U $selector", pid=reader.pid, selector=selector, no_dwarf=no_dwarf,
    )
    events = artifacts.json.select(lambda e: e.task.pid == reader.pid, name="__x64_sys_read")
    assert events, f"{selector} produced no events for reader PID {reader.pid}"


# - k:, kret: and kspan: each fire on a read when the function and file match.
@test
def kprobe_file_selector(sh: Sh) -> None:
    reader = sh.fork(read_dev_zero)
    check_read_probe(sh, reader, "k:__x64_sys_read@fs/read_write.c")
    check_read_probe(sh, reader, "kret:__x64_sys_read@fs/read_write.c")
    check_read_probe(sh, reader, "kspan:__x64_sys_read@fs/read_write.c")


def check_unresolved_probe(sh: Sh, selector: str, *, no_dwarf: bool = False) -> None:
    process, artifacts = sh.wprof_capture_json(
        "-d 1s -U $selector", selector=selector, no_dwarf=no_dwarf, check=False,
    )
    assert process.returncode > 0, f"{selector} exited with status {process.returncode}"
    error = f"utrace: failed to resolve kernel probe '{selector}': -ESRCH"
    assert error in artifacts.stderr, artifacts.stderr


# - Without vmlinux DWARF, func fires and func@file gives an error.
@test
def kprobe_file_selector_without_dwarf(sh: Sh) -> None:
    reader = sh.fork(read_dev_zero)
    check_unresolved_probe(sh, "k:__x64_sys_read@fs/read_write.c", no_dwarf=True)
    check_read_probe(sh, reader, "k:__x64_sys_read", no_dwarf=True)


# - k:, kret: and kspan: each give an error for a known function in the wrong file.
@test
def kprobe_wrong_file_selector(sh: Sh) -> None:
    check_unresolved_probe(sh, "k:__x64_sys_read@does_not_exist.c")
    check_unresolved_probe(sh, "kret:__x64_sys_read@does_not_exist.c")
    check_unresolved_probe(sh, "kspan:__x64_sys_read@does_not_exist.c")


# - k:, kret: and kspan: each give an error for an unknown function.
@test
def krpobe_unknown_function_selector(sh: Sh) -> None:
    check_unresolved_probe(sh, "k:wprof_no_such_function")
    check_unresolved_probe(sh, "kret:wprof_no_such_function")
    check_unresolved_probe(sh, "kspan:wprof_no_such_function")


def kernel_call_offset(caller: str, callee: str) -> int:
    release = os.uname().release
    modules = Path("/usr/lib/modules") / release
    images = (modules / f"vmlinux-{release}", modules / "build/vmlinux", Path(f"/boot/vmlinux-{release}"))
    image = next((path for path in images if path.is_file()), None)
    assert image is not None, f"cannot find vmlinux for {release}"

    asm = subprocess.check_output(
        ["objdump", "-d", "--prefix-addresses", "--no-show-raw-insn", f"--disassemble={caller}", image],
        text=True, timeout=60,
    )
    # Example: ffff... <vfs_write+0x1b1> call ffff... <__fsnotify_parent>
    pattern = rf"<{re.escape(caller)}\+(0x[0-9a-f]+)>[ \t]+callq?[ \t]+[0-9a-f]+[ \t]+<{re.escape(callee)}>$"
    offsets = re.findall(pattern, asm, re.MULTILINE)
    assert len(offsets) == 1, f"{image}: expected one call from {caller} to {callee}, found {offsets}"
    return int(offsets[0], 16)


# - k:vfs_write fires on write() and on both zero-byte and one-byte pwrite().
# - A probe at the call to __fsnotify_parent fires only on the one-byte pwrite().
# - The offset probe warns once about skipped inline copies of vfs_write.
@test(requires=["vfs-write-inlined"])
def kprobe_offsets(sh: Sh) -> None:
    offset = kernel_call_offset("vfs_write", "__fsnotify_parent")
    # A successful *nonempty* write to the watched file takes this path:
    #   vfs_write -> fsnotify_modify -> __fsnotify_parent
    target = sh.tempfile()
    libc = ctypes.CDLL(None, use_errno=True)
    watch_fd = libc.inotify_init1(os.O_CLOEXEC)
    assert watch_fd >= 0, os.strerror(ctypes.get_errno())
    sh.callback(os.close, watch_fd)
    watch = libc.inotify_add_watch(watch_fd, os.fsencode(target.name), 0x02)  # IN_MODIFY
    assert watch >= 0, os.strerror(ctypes.get_errno())
    fd = target.fileno()

    # Triggers inotify path described above only when len(data) > 0.
    def write_loop(write, data: bytes, *args: int) -> None:
        while True:
            written = write(fd, data, *args)
            assert written == len(data)
            time.sleep(0.01)

    writer = sh.fork(write_loop, os.write, b"x")
    empty_pwriter = sh.fork(write_loop, os.pwrite, b"", 0)
    pwriter = sh.fork(write_loop, os.pwrite, b"x", 0)
    _, artifacts = sh.wprof_capture_json(
        """-d 1s -p $writer -p $empty_pwriter -p $pwriter
           -U 'k:vfs_write | name:entry |'
           -U 'k:vfs_write+$offset | name:notify |'
           -U 'tp:syscalls:sys_exit_write | name:write_exit |'
           -U 'tp:syscalls:sys_exit_pwrite64 | name:pwrite_exit |'""",
        writer=writer.pid, empty_pwriter=empty_pwriter.pid, pwriter=pwriter.pid, offset=hex(offset),
    )
    events = artifacts.json.select_dict(key=lambda e: (e.task.pid, e.name), t="utrace_instant")

    def check_hits(pid: int, name: str, syscall_exit: str) -> None:
        exits = len(events[pid, syscall_exit])
        hits = len(events[pid, name])
        assert exits >= 20, f"only {exits} {syscall_exit} events for PID {pid}"
        # Recording can start or stop between the probe and the syscall exit.
        assert abs(hits - exits) <= 1, f"{hits} {name} hits for {exits} syscall exits on PID {pid}"

    # write() hits the entry probe on an inline copy of vfs_write. The offset probe skips inline copies.
    check_hits(writer.pid, "entry", "write_exit")
    assert_no_events(events, (writer.pid, "notify"))

    # An empty pwrite() enters standalone vfs_write. With zero bytes written, it skips fsnotify_modify().
    check_hits(empty_pwriter.pid, "entry", "pwrite_exit")
    assert_no_events(events, (empty_pwriter.pid, "notify"))

    # A one-byte pwrite() enters standalone vfs_write and reaches the probed call to __fsnotify_parent().
    check_hits(pwriter.pid, "entry", "pwrite_exit")
    check_hits(pwriter.pid, "notify", "pwrite_exit")
    stderr = artifacts.stderr
    assert stderr.count("attachments to inlined functions") == 1, stderr


# - k: with an invalid offset gives an attachment error.
@test
def kprobe_invalid_offset(sh: Sh) -> None:
    process, artifacts = sh.wprof_capture_json("-d 1s -U k:simple_read_from_buffer+0x7fffffff", check=False)
    assert process.returncode > 0, f"invalid offset exited with status {process.returncode}"
    assert "utrace: failed to attach kprobe to 'simple_read_from_buffer' at 0x" in artifacts.stderr, artifacts.stderr


def read_sysfs_file_workload(path: str) -> None:
    # Reopen the attribute so each read invokes its show callback.
    while True:
        with open(path, "rb", buffering=0) as attr:
            attr.read(1)
        time.sleep(0.01)


# - A known function in an unloaded module gives an error.
# - Bare and module-qualified probes fire equally often once the module is loaded.
# - An unknown module, a different loaded module, or vmlinux as the owner gives an error.
@test
def basic_module_selector(sh: Sh) -> None:
    if not Path("/sys/module/st").exists():
        check_unresolved_probe(sh, "k:st:max_sg_segs_show")
    sh.modprobe("st")
    sh.modprobe("udp_diag")
    check_unresolved_probe(sh, "k:no_such_mod:max_sg_segs_show")
    check_unresolved_probe(sh, "k:udp_diag:max_sg_segs_show")
    check_unresolved_probe(sh, "k:vmlinux:max_sg_segs_show")

    # read(2) -> vfs_read -> seq_read_iter -> sysfs_kf_seq_show
    #   -> drv_attr_show -> max_sg_segs_show (drivers/scsi/st.c)
    reader = sh.fork(read_sysfs_file_workload, "/sys/bus/scsi/drivers/st/max_sg_segs")
    _, artifacts = sh.wprof_capture_json(
        """-d 1s -p $pid
           -U 'k:max_sg_segs_show | name:no_selector |'
           -U 'k:st:max_sg_segs_show | name:with_selector |'
           -U 'tp:syscalls:sys_exit_read | name:tp_read_exit |'""",
        pid=reader.pid,
    )
    events = artifacts.json.select_dict(
        lambda e: e.task.pid == reader.pid,
        key=lambda e: e.name,
        t="utrace_instant",
    )
    exits = len(events["tp_read_exit"])
    no_selector = len(events["no_selector"])
    with_selector = len(events["with_selector"])
    assert exits >= 2, f"only {exits} read exits for reader PID {reader.pid}"
    # Capture can start or stop between a probe and the syscall exit.
    assert abs(no_selector - exits) <= 1, f"{no_selector=}, {exits=}"
    assert abs(with_selector - exits) <= 1, f"{with_selector=}, {exits=}"


def trigger_version_show_workload(sh: Sh) -> tuple[BaseProcess, BaseProcess]:
    # Source-level call paths for the two reads, with intermediate frames omitted.
    #   read(2) -> vfs_read -> seq_read_iter -> sysfs_kf_seq_show
    #     -> kobj_attr_show -> version_show (arch/x86/kernel/ksysfs.c)  for boot_params/version
    #     -> drv_attr_show  -> version_show (drivers/scsi/st.c)         for st/version
    sh.modprobe("st")
    kernel_reader = sh.fork(read_sysfs_file_workload, "/sys/kernel/boot_params/version")
    module_reader = sh.fork(read_sysfs_file_workload, "/sys/bus/scsi/drivers/st/version")
    return kernel_reader, module_reader


# - vmlinux:func selector picks only calls to the main kernel function.
# - mod:func picks only calls to the module function of the same name.
#
# TODO: This also has to check raw `func` selector behavior,
#       but the main logic is flawed at the moment,
#       so this check is omitted.
@test
def kernel_module_name_collision(sh: Sh) -> None:
    kernel_reader, module_reader = trigger_version_show_workload(sh)
    _, artifacts = sh.wprof_capture_json(
        """-d 1s -p $kernel_pid -p $module_pid
           -U 'k:vmlinux:version_show | name:vmlinux |'
           -U 'k:st:version_show | name:st |'""",
        kernel_pid=kernel_reader.pid, module_pid=module_reader.pid,
    )
    events = artifacts.json.select_dict(key=lambda e: (e.task.pid, e.name), t="utrace_instant")
    vmlinux = len(events[kernel_reader.pid, "vmlinux"])
    st = len(events[module_reader.pid, "st"])
    assert vmlinux >= 2, f"only {vmlinux} vmlinux events for the kernel reader"
    assert st >= 2, f"only {st} st events for the module reader"
    assert_no_events(events, (kernel_reader.pid, "st"))
    assert_no_events(events, (module_reader.pid, "vmlinux"))


# - func@file and vmlinux:func@file match the kernel function by path or basename.
# - No module functions named 'func' triggered.
@test
def kernel_module_file_selectors(sh: Sh) -> None:
    kernel_reader, module_reader = trigger_version_show_workload(sh)
    _, artifacts = sh.wprof_capture_json(
        """-d 1s -p $kernel_pid -p $module_pid
           -U 'k:version_show@arch/x86/kernel/ksysfs.c | name:path |'
           -U 'k:version_show@ksysfs.c | name:basename |'
           -U 'k:vmlinux:version_show@arch/x86/kernel/ksysfs.c | name:vmlinux_path |'
           -U 'k:vmlinux:version_show@ksysfs.c | name:vmlinux_basename |'
           -U 'k:st:version_show | name:st |'""",
        kernel_pid=kernel_reader.pid, module_pid=module_reader.pid,
    )
    events = artifacts.json.select_dict(key=lambda e: e.task.pid, t="utrace_instant")
    assert_equal({e.name for e in events[kernel_reader.pid]}, {"path", "basename", "vmlinux_path", "vmlinux_basename"})
    assert_equal({e.name for e in events[module_reader.pid]}, {"st"})


# - A wrong directory, partial directory name, or partial basename gives an error.
# - func@file and vmlinux:func@file give an error for the module file.
# - mod:func@file gives an error for either file. File lookup uses vmlinux DWARF only.
@test
def kernel_module_file_selectors_invalid(sh: Sh) -> None:
    sh.modprobe("st")
    # @file selectors pointing at partial or non-existing file names.
    check_unresolved_probe(sh, "k:version_show@wrong/ksysfs.c")
    check_unresolved_probe(sh, "k:version_show@ernel/ksysfs.c")
    check_unresolved_probe(sh, "k:version_show@ysfs.c")
    check_unresolved_probe(sh, "k:vmlinux:version_show@wrong/ksysfs.c")
    check_unresolved_probe(sh, "k:vmlinux:version_show@ernel/ksysfs.c")
    check_unresolved_probe(sh, "k:vmlinux:version_show@ysfs.c")

    # @file selectors use DWARF, DWARF is not inspected for modules (for now).
    check_unresolved_probe(sh, "k:version_show@drivers/scsi/st.c")
    # vmlinux: excludes the st module that defines version_show in st.c.
    check_unresolved_probe(sh, "k:vmlinux:version_show@drivers/scsi/st.c")
    # The version_show in ksysfs.c belongs to vmlinux, outside the requested st module.
    check_unresolved_probe(sh, "k:st:version_show@arch/x86/kernel/ksysfs.c")
    # The owner and file match. Looking up st.c would require indexing the st module's DWARF.
    check_unresolved_probe(sh, "k:st:version_show@drivers/scsi/st.c")


def write_workload() -> None:
    fd = os.memfd_create("vfs-write-test")
    try:
        while True:
            os.lseek(fd, 0, os.SEEK_SET)
            written = os.write(fd, b"x")
            assert written == 1
            time.sleep(0.01)
    finally:
        os.close(fd)


def pwrite_workload() -> None:
    fd = os.memfd_create("vfs-pwrite-test")
    try:
        while True:
            written = os.pwrite(fd, b"x", 0)
            assert written == 1
            time.sleep(0.01)
    finally:
        os.close(fd)


# Pick a function `func`, such that it is inlined on some path and is
# not inlined on another path, check that:
# - k:func and k:func+0 each fire once per inline or standalone call.
# - k:func(arg:2) fires only for standalone calls and warns about skipped inline sites.
# - kret:func emits one return event per standalone call and warns once about skipped inline sites.
# - kspan:func emits an entry and exit per standalone call and warns once about skipped inline sites.
@test(requires=["vfs-write-inlined"])
def kprobe_inlined_and_standalone_events(sh: Sh) -> None:
    # On the vfs-write-inlined kernel these syscalls reach different copies.
    #   write(2)  -> ksys_write    -> vfs_write (inlined)
    #   pwrite(2) -> ksys_pwrite64 -> vfs_write (standalone)
    writer = sh.fork(write_workload)
    pwriter = sh.fork(pwrite_workload)

    def capture(probes: str):
        _, artifacts = sh.wprof_capture_json(
            f"""-d 1s -p $write_pid -p $pwrite_pid
                -U 'tp:syscalls:sys_exit_write | name:tp_write_exit |'
                -U 'tp:syscalls:sys_exit_pwrite64 | name:tp_pwrite_exit |'
                {probes}""",
            write_pid=writer.pid, pwrite_pid=pwriter.pid,
        )
        events = artifacts.json.select_dict(
            lambda e: e.t in {"utrace_instant", "utrace_entry", "utrace_exit"},
            key=lambda e: (e.task.pid, e.name),
        )
        writes = len(events[writer.pid, "tp_write_exit"])
        pwrites = len(events[pwriter.pid, "tp_pwrite_exit"])
        assert writes >= 20 and pwrites >= 20, f"{writes=}, {pwrites=}"
        return events, writes, pwrites, artifacts

    def check_hits(hits, exits: int) -> None:
        # Recording can start or stop between the probe and the syscall exit.
        assert abs(len(hits) - exits) <= 1, f"{len(hits)} probe hits for {exits} syscall exits"

    events, writes, pwrites, _ = capture(
        """-U 'k:vfs_write | name:entry |'
           -U 'k:vfs_write+0 | name:zero_offset |'"""
    )
    check_hits(events[writer.pid, "entry"], writes)
    check_hits(events[writer.pid, "zero_offset"], writes)
    check_hits(events[pwriter.pid, "entry"], pwrites)
    check_hits(events[pwriter.pid, "zero_offset"], pwrites)

    def check_standalone(events, pwrites: int, artifacts: Artifacts, hits) -> None:
        assert_no_events(events, (writer.pid, "vfs_write"))
        check_hits(hits, pwrites)

        stderr = artifacts.stderr
        assert stderr.count("attachments to inlined functions") == 1, stderr

    events, _, pwrites, artifacts = capture("-U 'k:vfs_write(arg:2)'")
    check_standalone(events, pwrites, artifacts, events[pwriter.pid, "vfs_write"])
    events, _, pwrites, artifacts = capture("-U 'kret:vfs_write'")
    check_standalone(events, pwrites, artifacts, events[pwriter.pid, "vfs_write"])
    events, _, pwrites, artifacts = capture("-U 'kspan:vfs_write'")
    span = events[pwriter.pid, "vfs_write"]
    entries = [e for e in span if e.t == "utrace_entry"]
    exits = [e for e in span if e.t == "utrace_exit"]
    check_standalone(events, pwrites, artifacts, entries)
    check_standalone(events, pwrites, artifacts, exits)


# - write() stacks end in __x64_sys_write for the inlined vfs_write call.
# - pwrite() stacks end in vfs_write for the standalone call.
@test(requires=["vfs-write-inlined"])
def kprobe_inlined_and_standalone_stacks(sh: Sh) -> None:
    writer = sh.fork(write_workload)
    pwriter = sh.fork(pwrite_workload)
    _, artifacts = sh.wprof_capture_json(
        "-d 1s --stacks=utrace -p $write_pid -p $pwrite_pid -U 'k:vfs_write(stack)'",
        write_pid=writer.pid, pwrite_pid=pwriter.pid,
    )
    trace = artifacts.json
    events_by_pid = trace.select_dict(t="utrace_instant", name="vfs_write", key=lambda e: e.task.pid)

    def check_stack_leaf(events, regex: str) -> None:
        assert events, f"no vfs_write events to check against {regex}"
        pattern = re.compile(regex)
        for event in events:
            leaf = trace.stacks[event.stack_id].frames[-1]
            assert pattern.fullmatch(leaf), f"expected {regex} at the leaf, got {leaf!r}"

    # Sampled stacks on @v6.16, from outermost to innermost frame.
    #
    #   write() (vfs_write inlined)               pwrite() (vfs_write not inlined)
    #   ---------------------------               --------------------------------
    #   ...                                       ...
    #   [U] _PyEval_EvalFrameDefault+0xd326       [U] _PyEval_EvalFrameDefault+0xd326
    #   [U] os_write(...)+0x168
    #   [U] __GI___libc_write+0x13                [U] __libc_pwrite64+0x16
    #   [K] entry_SYSCALL_64_after_hwframe+0x76   [K] entry_SYSCALL_64_after_hwframe+0x76
    #   [K] do_syscall_64+0xc7                    [K] do_syscall_64+0xc7
    #   [K] __x64_sys_write+0x89                  [K] __x64_sys_pwrite64+0x70
    #                                             [K] vfs_write+0x9
    check_stack_leaf(events_by_pid[writer.pid], r"\[K\] __x64_sys_write\+0x[0-9a-fA-F]+")
    check_stack_leaf(events_by_pid[pwriter.pid], r"\[K\] vfs_write\+0x[0-9a-fA-F]+")


# - k:func and k:func@header each fire once per call to a function that is inlined at all invocations.
# - Using the caller's source file in k:func@file gives an error.
# - kret:func and kspan:func each give an error for a function that is inlined at all invocations.
@test
def kprobe_inline_only(sh: Sh) -> None:
    # Use pipe_fs_i.h:pipe_buf_release() as a target inlined at all invocations.
    def drain_pipe() -> None:
        rfd, wfd = os.pipe()
        while True:
            # Draining the buffer takes read(2) -> anon_pipe_read -> pipe_update_tail -> pipe_buf_release.
            written = os.write(wfd, b"x")
            data = os.read(rfd, 1)
            assert written == 1 and data == b"x"
            time.sleep(0.01)

    reader = sh.fork(drain_pipe)
    _, artifacts = sh.wprof_capture_json(
        """-d 1s -p $pid
           -U 'k:pipe_buf_release | name:no_selector |'
           -U 'k:pipe_buf_release@include/linux/pipe_fs_i.h | name:with_selector |'
           -U 'tp:syscalls:sys_exit_read | name:tp_read_exit |'""",
        pid=reader.pid,
    )
    events = artifacts.json.select_dict(lambda e: e.task.pid == reader.pid, key=lambda e: e.name, t="utrace_instant")
    reads = len(events["tp_read_exit"])
    no_selector = len(events["no_selector"])
    with_selector = len(events["with_selector"])
    assert reads >= 20, f"only {reads} read syscall exits"
    # Capture can start or stop between the release and the syscall exit.
    assert abs(no_selector - reads) <= 1, f"{no_selector} no_selector hits for {reads} reads"
    assert abs(with_selector - reads) <= 1, f"{with_selector} with_selector hits for {reads} reads"

    check_unresolved_probe(sh, "k:pipe_buf_release@fs/pipe.c")
    check_unresolved_probe(sh, "kret:pipe_buf_release")
    check_unresolved_probe(sh, "kspan:pipe_buf_release")
