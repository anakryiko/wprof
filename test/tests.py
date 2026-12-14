#!/usr/bin/env python3
"""Kernel test harness using only the Python standard library."""
from collections import defaultdict
from collections.abc import Callable, Hashable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, chdir, contextmanager
from dataclasses import asdict, dataclass, field
from fnmatch import fnmatchcase
from functools import cached_property, wraps
from multiprocessing.process import BaseProcess
from pathlib import Path
from string import Template
from tempfile import NamedTemporaryFile, TemporaryDirectory, mkdtemp
from types import SimpleNamespace
from typing import Any, IO, TypeVar
import argparse
import asyncio
import difflib
import gzip
import importlib.util
import inspect
import json
import logging
import multiprocessing
import os
import re
import shlex
import shutil
import subprocess
import sys
import time
import traceback

TEST_DIR = Path(__file__).resolve().parent
K = TypeVar("K", bound=Hashable)


def verbose() -> bool:
    return logging.getLogger().isEnabledFor(logging.INFO)


def privileged(command):
    return command if os.geteuid() == 0 else ["sudo", "-n", *command]


def kill(process, *, as_root: bool = True):
    if isinstance(process, subprocess.Popen):
        if process.poll() is not None:
            return
        # Processes have their own process group. The profiler may run through
        # sudo, while VNG and its children belong to the host user.
        command = ["kill", "-TERM", "--", f"-{process.pid}"]
        subprocess.run(privileged(command) if as_root else command,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            command = ["kill", "-KILL", "--", f"-{process.pid}"]
            subprocess.run(privileged(command) if as_root else command,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
            process.wait(timeout=5)
    else:
        exitcode = process.exitcode
        if process.is_alive():
            process.terminate()
            process.join(timeout=5)
        if process.is_alive():
            process.kill()
        process.join()
        process.close()
        if exitcode not in (None, 0):
            raise AssertionError(f"forked function exited {exitcode}")


def open_artifact(path: Path) -> IO[str]:
    if path.suffix == ".gz":
        return gzip.open(path, "rt")
    if path.exists():
        return path.open()
    return gzip.open(path.with_name(path.name + ".gz"), "rt")


def copy_and_compress(path: Path) -> None:
    with TemporaryDirectory(dir=path.parent) as staging:
        compressed = Path(staging) / (path.name + ".gz")
        with path.open("rb") as source, gzip.open(compressed, "wb", compresslevel=1) as target:
            shutil.copyfileobj(source, target)
        compressed.replace(path.parent / compressed.name)


def compress_artifacts(directory: Path) -> None:
    # Writers have finished; remove originals only after compression succeeds.
    for path in directory.rglob("*"):
        if path.is_file() and path.suffix in (".json", ".log"):
            copy_and_compress(path)
            path.unlink()


def trace_json_object(pairs: list[tuple[str, Any]]) -> SimpleNamespace:
    """Collect repeated field values in a list, e.g. {"n":42,"n":17} gives n=[42,17]."""
    result = SimpleNamespace()
    fields = result.__dict__
    converted = set()
    for name, value in pairs:
        if name not in fields:
            fields[name] = value
        elif name in converted:
            fields[name].append(value)
        else:
            fields[name] = [fields[name], value]
            converted.add(name)
    return result


class JsonTrace:
    def __init__(self, path: Path) -> None:
        self.path = path
        decoder = json.JSONDecoder(object_pairs_hook=trace_json_object)
        with open_artifact(path) as stream:
            self.header: SimpleNamespace = decoder.decode(next(stream))
            self.stacks: dict[int, SimpleNamespace] = {}
            for _ in range(self.header.stack_cnt):
                stack = decoder.decode(next(stream))
                self.stacks[stack.id] = stack
            self.events: list[SimpleNamespace] = [decoder.decode(line) for line in stream]

    def select(self, predicate: Callable[[SimpleNamespace], bool] | None = None,
               **filters: object) -> list[SimpleNamespace]:
        """Return event objects matching field equalities and an optional predicate."""
        return [event for event in self.events
                if all(getattr(event, field, None) == value for field, value in filters.items())
                and (predicate is None or predicate(event))]

    def select_dict(self, predicate: Callable[[SimpleNamespace], bool] | None = None, *,
                    key: Callable[[SimpleNamespace], K], **filters: object) -> defaultdict[K, list[SimpleNamespace]]:
        """Group selected events by key(event); missing keys create empty lists."""
        groups: defaultdict[K, list[SimpleNamespace]] = defaultdict(list)
        for event in self.select(predicate, **filters):
            groups[key(event)].append(event)
        return groups


@dataclass
class Artifacts:
    directory: Path
    count: int = 0

    def __post_init__(self) -> None:
        self.data_path = self.directory / f"trace-{self.count}.data"
        self.json_path = self.directory / f"trace-{self.count}.json"
        self.stdout_path = self.directory / f"wprof-stdout-{self.count}.log"
        self.stderr_path = self.directory / f"wprof-stderr-{self.count}.log"

    @property
    def stdout(self) -> str:
        with open_artifact(self.stdout_path) as stream:
            return stream.read()

    @property
    def stderr(self) -> str:
        with open_artifact(self.stderr_path) as stream:
            return stream.read()

    @cached_property
    def json(self) -> JsonTrace:
        return JsonTrace(self.json_path)


def skip_self_frame_on_assert(fn):
    @wraps(fn)
    def check(*args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except AssertionError as err:
            if not verbose():
                # Clear traceback to current self frame from the
                # exception backtrace. As the exception propagates,
                # the caller becomes the innermost frame.
                # This is to shorten the report as below:
                #
                #   Traceback (most recent call last):
                #     File ".../tests.py", line 421, in run_test
                #       TESTS[name].run(sh)
                #     File ".../utrace.py", line 304, in kernel_module_name_collision
                #       assert_no_events(events, (module_reader.pid, "no_selector"))
                # --- 8< --- drop this ---------------------------------------------
                #     File ".../tests.py", line 149, in assert_no_events
                #       raise AssertionError(
                # --- >8 -----------------------------------------------------------
                #   AssertionError: (202, 'no_selector') unexpectedly present: ...
                err.__traceback__ = None
            raise
    return check


@skip_self_frame_on_assert
def assert_events(events: Sequence[SimpleNamespace], expected: dict | list[dict]) -> None:
    """Every selected event must match a template, and every template must occur."""

    def as_namespace(value):
        if isinstance(value, dict):
            return SimpleNamespace(**{key: as_namespace(item) for key, item in value.items()})
        if isinstance(value, list):
            return [as_namespace(item) for item in value]
        return value

    shapes = [expected] if isinstance(expected, dict) else expected
    templates = [vars(as_namespace(shape)).items() for shape in shapes]
    seen = set()
    for event in events:
        # Match the specified top-level fields. Nested values such as args must match in full.
        fields = vars(event).items()
        matches = [i for i, template in enumerate(templates) if template <= fields]
        assert matches, f"unexpected event: {event!r}, expected one of {shapes!r}"
        seen.update(matches)
    missing = [shape for i, shape in enumerate(shapes) if i not in seen]
    assert not missing, f"missing events: {missing!r}"


@skip_self_frame_on_assert
def assert_no_events(events: Mapping[K, list[SimpleNamespace]], key: K) -> None:
    found = events.get(key, [])
    if found:
        raise AssertionError(
            f"{key!r} unexpectedly present: {len(found)} event(s), "
            f"first: {found[0]!r}"
        )


@skip_self_frame_on_assert
def assert_equal(actual: object, expected: object) -> None:
    if actual == expected:
        return
    message = f"actual: {actual!r}\nexpected: {expected!r}"
    if isinstance(actual, list) and isinstance(expected, list):
        diff = "\n".join(difflib.unified_diff(expected, actual, fromfile="expected", tofile="actual", lineterm=""))
        if diff:
            message += f"\n{diff}"
    raise AssertionError(message)


class LookupDict(dict):
    def __init__(self, lookup):
        super().__init__()
        self.lookup = lookup

    def __missing__(self, key):
        self[key] = value = self.lookup(key)
        return value


class Sh(ExitStack):
    def __init__(self, directory: Path, binary: Path, *, keep_artifacts: bool = False):
        super().__init__()
        self.directory = directory
        self.binary = binary
        self.keep_artifacts = keep_artifacts
        self.count = 0

    def tempfile(self, **kwargs):
        kwargs.setdefault("dir", "/tmp")
        return self.enter_context(NamedTemporaryFile(**kwargs))

    def tempdir(self, **kwargs) -> Path:
        kwargs.setdefault("dir", "/tmp")
        return Path(self.enter_context(TemporaryDirectory(**kwargs)))

    def modprobe(self, module: str) -> None:
        subprocess.run(privileged(["modprobe", module]), check=True, timeout=10)

    def fork(self, function: Callable[..., object], *args: Any, **kwargs: Any) -> BaseProcess:
        # Fork preserves local functions and inherited sockets.
        process = multiprocessing.get_context("fork").Process(target=function, args=args, kwargs=kwargs)
        process.start()
        self.callback(kill, process)
        return process

    def shell(self, command: str, **kwargs: Any) -> subprocess.Popen[Any]:
        logging.info("Command: %s", command)
        process = subprocess.Popen(command, shell=True, start_new_session=True, **kwargs)
        self.callback(kill, process)
        return process

    def run_binary(self, binary: str | Path) -> subprocess.Popen[bytes]:
        return self.shell("exec " + shlex.quote(str(binary)))

    # Create /tmp/wprof-*.data, artifacts.data_path is potentially on
    # a 9p mount, which does not support mmap(), wprof needs to be
    # able to mmap() this file. Expose the file through a symlink at
    # artifacts.data_path. On exit, save a compressed copy if keep_artifacts
    # is set or the test is failing, then remove the symlink.
    def _create_recording(self, artifacts: Artifacts) -> str:
        prefix = f"wprof-{self.directory.name}-{artifacts.count}-"
        recording = self.tempfile(prefix=prefix, suffix=".data")
        path = artifacts.data_path
        path.symlink_to(recording.name)
        self.callback(path.unlink)

        def save(exc_type, exc, tb):
            if self.keep_artifacts or exc_type is not None:
                copy_and_compress(path)

        self.push(save)
        return recording.name

    def wprof(self, parameters: str, *, no_dwarf: bool = False,
              **substitutions: object) -> tuple[subprocess.Popen[bytes], Artifacts]:
        artifacts = Artifacts(self.directory, self.count)
        self.count += 1

        def lookup(key):
            match key:
                case "data":
                    return self._create_recording(artifacts)
                case "json":
                    # Create the file as the test user before wprof runs as root.
                    artifacts.json_path.touch()
                    return artifacts.json_path
                case _:
                    return substitutions[key]

        values = LookupDict(lookup)
        # Substitute after tokenization so spaces and shell metacharacters
        # in values stay inside one argument.
        args = [Template(arg).substitute(values) for arg in shlex.split(parameters)]
        wrapper = [str(TEST_DIR / "ci/without-vmlinux.sh")] if no_dwarf else []
        command = "exec " + shlex.join(privileged([*wrapper, str(self.binary), *args]))
        with artifacts.stdout_path.open("w") as stdout, artifacts.stderr_path.open("w") as stderr:
            process = self.shell(command, stdout=stdout, stderr=stderr)
        return process, artifacts

    def _wprof_wait(self, parameters: str, *, timeout: float, check: bool, no_dwarf: bool,
                    **substitutions: object) -> tuple[subprocess.Popen[bytes], Artifacts]:
        process, artifacts = self.wprof(parameters, no_dwarf=no_dwarf, **substitutions)
        status = process.wait(timeout=timeout)
        if check and status != 0:
            raise AssertionError(f"wprof exited with status {status}\n{artifacts.stderr}")
        return process, artifacts

    def wprof_capture_data(self, parameters: str, *, timeout: float = 60, no_dwarf: bool = False, check: bool = True,
                           **substitutions: object) -> Artifacts:
        """Capture data, raising on a nonzero exit status unless check=False."""
        _, artifacts = self._wprof_wait("-D $data " + parameters, timeout=timeout, check=check,
                                        no_dwarf=no_dwarf, **substitutions)
        return artifacts

    def wprof_capture_json(self, parameters: str, *, timeout: float = 60, no_dwarf: bool = False, check: bool = True,
                           **substitutions: object) -> tuple[subprocess.Popen[bytes], Artifacts]:
        """Capture data and JSON, raising on a nonzero exit status unless check=False."""
        return self._wprof_wait("-D $data -J $json " + parameters, timeout=timeout, check=check,
                                no_dwarf=no_dwarf, **substitutions)

    def wprof_replay(self, capture: Artifacts, parameters: str = "", *, timeout: float = 60, no_dwarf: bool = False,
                     check: bool = True, **substitutions: object) -> Artifacts:
        """Replay a capture and return the artifacts from this run."""
        substitutions["recording"] = capture.data_path
        _, artifacts = self._wprof_wait("-R -D $recording " + parameters, timeout=timeout, check=check,
                                        no_dwarf=no_dwarf, **substitutions)
        return artifacts


def match_test_name(name: str, pattern: str) -> bool:
    stem, _, function = name.partition("/")
    stem_pattern, separator, function_pattern = pattern.partition("/")
    return fnmatchcase(stem, stem_pattern) and (
        not separator or fnmatchcase(function, function_pattern)
    )


@contextmanager
def capture_output(directory: Path):
    # Capture OS descriptors as well as Python prints, including inherited child output.
    with ExitStack() as cleanup:
        sys.stdout.flush()
        sys.stderr.flush()
        for fd, name in ((1, "test-stdout.log"), (2, "test-stderr.log")):
            stream = cleanup.enter_context((directory / name).open("w"))
            saved = os.dup(fd)
            cleanup.callback(os.close, saved)
            cleanup.callback(os.dup2, saved, fd)
            os.dup2(stream.fileno(), fd)
        try:
            yield
        finally:
            sys.stdout.flush()
            sys.stderr.flush()


def load_case_modules():
    for path in sorted((TEST_DIR / "cases").glob("*.py")):
        if path.name.startswith("_"):
            continue
        name = f"_wprof_case_{path.stem}"
        if name not in sys.modules:
            spec = importlib.util.spec_from_file_location(name, path)
            module = importlib.util.module_from_spec(spec)
            sys.modules[name] = module
            spec.loader.exec_module(module)


@dataclass
class TestResult:
    name: str
    artifacts: str | None  # Relative to this report's artifact root. None after cleanup.
    outcome: str = "passed"
    complete: bool = False
    details: list[str] = field(default_factory=list)
    kernel_tag: str | None = None


@dataclass
class ReportData:
    results: list[TestResult] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    complete: bool = False

    def failed(self) -> bool:
        return bool(self.errors) or any(r.outcome == "failed" for r in self.results)


def read_report(path: Path) -> ReportData:
    data = json.loads(path.read_text())
    data["results"] = [TestResult(**result) for result in data["results"]]
    return ReportData(**data)


# Save progress as we go so an interrupted run leaves a partial report.
class RunReport:
    def __init__(self, path: Path | None, artifact_root: Path, *, kernel_tag: str | None = None,
                 keep_artifacts: bool = False):
        self.path = path
        self.artifact_root = artifact_root
        self.keep_artifacts = keep_artifacts
        self.kernel_tag = kernel_tag
        self.data = ReportData()
        self.start = time.monotonic()
        self.boot_uptime = None

    def write(self):
        if self.path:
            write_report(self.path, self.data)

    def begin(self, name: str, directory: Path) -> TestResult:
        if self.boot_uptime is None:
            self.boot_uptime = time.clock_gettime(time.CLOCK_BOOTTIME)
        self.test_start = time.monotonic()
        record = TestResult(name=name, artifacts=str(directory.relative_to(self.artifact_root)),
                            kernel_tag=self.kernel_tag)
        self.data.results.append(record)
        # Leave an incomplete record if the process or VM dies during this test.
        self.write()
        return record

    def end(self, record: TestResult) -> None:
        record.complete = True
        label, outcome = record.name + ":", record.outcome
        timing = f" {time.monotonic() - self.test_start:7.2f}s" if verbose() else ""
        print(f"{label:<{79 - len(outcome)}} {outcome}{timing}", flush=True)
        if outcome == "failed":
            for message in record.details:
                print(message, flush=True)
        if record.artifacts is not None:
            directory = self.artifact_root / record.artifacts
            if outcome == "passed" and not self.keep_artifacts:
                shutil.rmtree(directory)
                record.artifacts = None
            else:
                if outcome == "failed" or verbose():
                    for name in ("test-stdout.log", "test-stderr.log"):
                        path = directory / name
                        if path.exists() and path.stat().st_size:
                            print(f"Captured {name} ({path}.gz):\n{path.read_text()}", flush=True)
                compress_artifacts(directory)
        self.write()

    def finish(self) -> int:
        self.data.complete = True
        self.write()
        if verbose():
            boot = f"{self.boot_uptime:.2f}s" if self.boot_uptime is not None else "n/a"
            print(f"{len(self.data.results)} tests, done in {time.monotonic() - self.start:.2f}s (boot {boot})")
        return int(self.data.failed())


def runner_main(args: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="tests.py --runner", fromfile_prefix_chars="@")
    parser.add_argument("tests", nargs="+")
    parser.add_argument("--report-json", type=Path)
    parser.add_argument("--kernel", default="host-no-vm", help="kernel label for reporting (default: %(default)s)")
    parser.add_argument("--artifact-root", type=Path, metavar="DIR",
                        help="directory for test artifacts (default: a new temporary directory)")
    parser.add_argument("--keep-artifacts", action="store_true")
    parser.add_argument("--wprof", type=Path, default=TEST_DIR.parent / "src/wprof")
    parser.add_argument("-v", "--verbose", action="count", default=0)
    options = parser.parse_args(args)
    logging.basicConfig(level=logging.INFO if options.verbose else logging.WARNING, format="%(message)s")
    artifact_root = options.artifact_root.resolve() if options.artifact_root else Path(mkdtemp(prefix="wprof-runner-"))
    report = RunReport(options.report_json.resolve() if options.report_json else None, artifact_root,
                       kernel_tag=options.kernel, keep_artifacts=options.keep_artifacts)
    try:
        load_case_modules()
        for name in options.tests:
            if name not in TESTS:
                raise ValueError(f"Unknown test: {name}")
    except Exception:
        message = traceback.format_exc()
        print(message, file=sys.stderr)
        report.data.errors.append(message)
        return report.finish()
    report.write()
    binary = options.wprof.resolve()
    artifact_root.mkdir(parents=True, exist_ok=True)
    try:
        for name in options.tests:
            run_test(name, binary, report)
    except Exception:
        message = traceback.format_exc()
        print(message, file=sys.stderr)
        report.data.errors.append(message)
    return report.finish()


@dataclass
class TestCase:
    run: Callable[[Sh], None]
    requires: frozenset[str]


TESTS: dict[str, TestCase] = {}


def test(function=None, *, requires: Sequence[str] = ()):
    def register(fn: Callable[[Sh], None]):
        TESTS[test_name(fn)] = TestCase(fn, frozenset(requires))
        return fn
    return register if function is None else register(function)


def test_name(function: Callable[[Sh], None]) -> str:
    path = Path(inspect.getfile(function))
    return f"{path.stem}/{function.__name__}"


def run_test(name, binary, report):
    directory = report.artifact_root / name.replace("/", "-")
    directory.mkdir()
    record = report.begin(name, directory)
    try:
        with capture_output(directory), chdir(directory), Sh(directory, binary, keep_artifacts=report.keep_artifacts) as sh:
            TESTS[name].run(sh)
    except Exception:
        # A cleanup failure also fails the test; chained tracebacks retain the body failure.
        record.outcome = "failed"
        record.details.append(traceback.format_exc())
    report.end(record)


def hugetlb_available() -> bool:
    info = dict(line.split(":", 1) for line in Path("/proc/meminfo").read_text().splitlines())
    return int(info.get("HugePages_Total", "0")) > 0


def start_vm(options: argparse.Namespace, vm_id: int, shared_dir: Path,
             guest_command: list[str], *, kernel: Path, hugetlb: bool) -> subprocess.Popen[str]:
    shared_dir = shared_dir.resolve()
    shared_dir.mkdir(parents=True, exist_ok=True)
    # Convert RAM amount from <float> Gb to <int> Mb.
    memory = f"{int(options.vm_memory * 1024)}M"
    # vng passes the image path through a shell when invoking virtme-run.
    command = [
        "vng",
        "--run", shlex.quote(str(kernel.resolve())),
        "--user", "root",
        "--name", f"wprof-vm{vm_id}",
        "--cpus", str(options.vm_cpus),
        "--memory", memory,
        "--disable-microvm",
        "--cwd", str(Path.cwd()),
        "--rwdir", f"{shared_dir}={shared_dir}",
    ]
    # Use the same machine with and without hugepage backing.
    qemu_opts = ["-machine", "q35"]
    # Empyrical data shows that on (some?) hosts with huge pages pool
    # VM boot is much faster (4x times) if `hugetlb=on` option is
    # passed to QEMU.
    if hugetlb:
        # Unfortunately, VNG does not provide an option to pass
        # `hugetlb` to QEMU.
        # However, a `--numa` parameter suppresses VNG's automatic
        # memory configuration and allows to configure memory device
        # "manually". Use it here as a workaround: create a machine
        # with a single NUMA node.
        command.extend(["--numa", "0,memdev=mem"])
        qemu_opts.extend(["-object", f"memory-backend-memfd,id=mem,size={memory},share=on,hugetlb=on"])
    command.append("--qemu-opts=" + shlex.join(qemu_opts))
    if options.ssh:
        command.extend(["--ssh", str(options.ssh), "--ssh-tcp"])
    command.extend(["--exec", shlex.join(guest_command)])

    logging.info("VM %d: %s", vm_id, shlex.join(command))
    return subprocess.Popen(
        command,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
        start_new_session=True,
    )


async def log_monitor(stream: IO[str], log: IO[str], prefix: str) -> None:
    while line := await asyncio.to_thread(stream.readline):
        log.write(line)
        if line.strip():
            print(prefix + line.rstrip("\n"), flush=True)


async def wait_vm(process: subprocess.Popen[str], deadline: float, log: IO[str]) -> None:
    def wait_and_kill() -> None:
        try:
            timeout = None if deadline == 0 else max(0, deadline - time.monotonic())
            process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            logging.error("VM killed after a timeout, see %s", log.name)
            kill(process, as_root=False)
            # timeout(1) status
            process.returncode = 124

    await asyncio.to_thread(wait_and_kill)


_hugetlb_warning_shown = False


def maybe_show_hugetlb_warning(log_path: Path) -> None:
    global _hugetlb_warning_shown
    if _hugetlb_warning_shown:
        return
    with open_artifact(log_path) as log:
        if any(re.search(r"qemu.*Cannot allocate memory", line) for line in log):
            logging.error(
                "QEMU could not allocate memory with hugetlb enabled; try --no-hugetlb (see %s)",
                log_path)
            _hugetlb_warning_shown = True


def read_vm_report(path: Path, expected: list[str]) -> ReportData:
    try:
        report = read_report(path)
        results = report.results
        names = [result.name for result in results]
        completed = {result.name for result in results if result.complete is True}
        if not isinstance(report.errors, list) or any(not isinstance(e, str) for e in report.errors):
            raise ValueError("invalid errors list")
        if any(result.outcome not in ("passed", "failed", "skipped") for result in results):
            raise ValueError("invalid test outcome")
        if len(names) != len(set(names)) or set(names) - set(expected):
            raise ValueError("duplicate or unexpected test names")
        missing = set(expected) - completed
        if missing:
            report.errors.append("unfinished tests: " + ", ".join(sorted(missing)))
        if report.complete is not True:
            report.errors.append("runner did not finish its session")
        return report
    except (OSError, ValueError, KeyError, TypeError) as err:
        return ReportData(errors=[f"{path}: {err}"])


def collect_tests(pattern: str) -> list[str]:
    load_case_modules()
    return [name for name in TESTS if match_test_name(name, pattern)]


def write_report(final_report: Path, report: ReportData) -> None:
    final_report.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=final_report.parent) as staging:
        new = Path(staging) / "report.json"
        new.write_text(json.dumps(asdict(report), indent=2) + "\n")
        new.replace(final_report)


def run_tests_on_host(options: argparse.Namespace, shared_dir: Path,
                      tests: list[str], final_report: Path) -> ReportData:
    runner_args = [*tests, "--wprof", str(options.wprof.resolve()), *(["-v"] * options.verbose),
                   "--artifact-root", str(shared_dir),
                   "--report-json", str(final_report),
                   *(["--keep-artifacts"] if options.keep_artifacts else [])]
    runner_main(runner_args)
    try:
        report = read_report(final_report)
    except (OSError, ValueError, KeyError, TypeError) as err:
        report = ReportData(errors=[f"Cannot read runner report: {err}"], complete=True)
        write_report(final_report, report)
    return report


def prepare_ssh_guest(shared_dir: Path, guest_command: list[str], ssh: int) -> list[str]:
    if os.environ.get("WPROF_IMAGE_ID"):
        key = Path.home() / ".ssh/id_ed25519"
        if not key.exists():
            key.parent.mkdir(mode=0o700, exist_ok=True)
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key], check=True)
        connect_hint = f"  ./test/ci/with-ci-env.sh ssh -p {ssh} root@localhost"
    else:
        connect_hint = (f"  vng --ssh-client {ssh} --ssh-tcp\n"
                        f"  ssh -F ~/.cache/virtme-ng/.ssh/virtme-ng-ssh.conf -p {ssh} virtme-ng")

    script = shared_dir / "run-tests.sh"
    script.write_text(
        "#!/bin/sh\n"
        "set -e\n"
        f"cd {shlex.quote(str(Path.cwd()))}\n"
        f"exec {shlex.join(guest_command)}\n"
    )

    # Copy into guest-local /tmp so the script can be edited during the session.
    setup = shared_dir / "ssh-setup.sh"
    setup.write_text(
        "set -e\n"
        f"cp {shlex.quote(str(script))} /tmp/run-tests.sh\n"
        "chmod +x /tmp/run-tests.sh\n"
        "echo 'VM started, to connect:'\n"
        f"echo '{connect_hint}'\n"
        "echo 'To execute the tests, run /tmp/run-tests.sh inside the guest.'\n"
        "echo 'Press Ctrl-C in the launcher terminal to stop the VM.'\n"
        "exec sleep infinity\n"
    )
    return ["/bin/sh", str(setup)]


# File system mapping host -> guest:
# - / -> /, read-only.
# - /tmp/wprof-tests-current -> /tmp/wprof-tests-current: read/write:
#   - vm-N.args: runner arguments, removed after the VMs exit.
#   - report-vmN.json: per-VM results, with test names and outcomes, removed after merging.
#   - report.json: combined results and infrastructure errors.
#   - vm-N.log.gz: VNG and guest console output.
#   - some_test/trace-0.json.gz
#   - some_test/wprof-stdout-0.log.gz
#   - some_test/wprof-stderr-0.log.gz
#   - some_test/test-stdout.log.gz
#   - some_test/test-stderr.log.gz
# - _ -> /tmp, guest /tmp is private (to allow mmap'ing files within it).
#
# Test names go in an argument file (vm-N.args):
#
#   --artifact-root
#   /tmp/wprof-tests-current
#   --report-json
#   /tmp/wprof-tests-current/report-vm0.json
#   utrace/test_vfs_write_span
#   utrace/test_vfs_write_retprobe
#
# Example VM launch command:
#
#   vng --run /boot/vmlinuz-... --user root --name wprof-vm0 \
#       --cpus 2 --memory 4G --rwdir /tmp/wprof-tests-current \
#       --disable-microvm --qemu-opts='-machine q35' \
#       --exec '/usr/bin/python3.11 -B -u \
#       /work/wprof/test/tests.py --runner @/tmp/wprof-tests-current/vm-0.args'
def run_tests_in_vm(options: argparse.Namespace, shared_dir: Path,
                    tests: list[str], *, kernel: Path, tag: str | None) -> ReportData:
    kernel_label = f"@{tag}" if tag else options.kernel or "host-vm"
    vm_count = min(options.vms, len(tests))
    batches = [tests[i::vm_count] for i in range(vm_count)]
    hugetlb = not options.no_hugetlb and hugetlb_available()
    logging.info("Running %d tests in %d VMs; artifacts: %s",
                 len(tests), vm_count, shared_dir)

    async def run_vms() -> list[int]:
        with ExitStack() as cleanup:
            # One blocking read and wait per VM, plus room for timeout cleanup.
            # Register the pool first so cleanup stops the VMs before joining threads.
            pool = cleanup.enter_context(ThreadPoolExecutor(max_workers=2 * vm_count + 1))
            asyncio.get_running_loop().set_default_executor(pool)
            vm_processes = []
            async with asyncio.TaskGroup() as group:
                for vm_id, batch in enumerate(batches):
                    # Do not mistake a previous run's report for this VM's results.
                    (shared_dir / f"report-vm{vm_id}.json").unlink(missing_ok=True)
                    runner_args = [
                        "--wprof", str(options.wprof.resolve()),
                        # Keep @RECIPE inside the option so argparse won't read it as an argument file.
                        f"--kernel={kernel_label}",
                        *(["-v"] * options.verbose),
                        *(["--keep-artifacts"] if options.keep_artifacts else []),
                        "--artifact-root", str(shared_dir),
                        "--report-json", str(shared_dir / f"report-vm{vm_id}.json"),
                        *batch,
                    ]
                    args_file = shared_dir / f"vm-{vm_id}.args"
                    # The runner's @file syntax takes one argument per line, without shell quoting.
                    args_file.write_text("\n".join(runner_args) + "\n")
                    guest_command = [
                        sys.executable, "-B", "-u",
                        str(Path(__file__).resolve()), "--runner", f"@{args_file}",
                    ]
                    if options.ssh:
                        guest_command = prepare_ssh_guest(shared_dir, guest_command, options.ssh)
                    log = cleanup.enter_context(gzip.open(
                        shared_dir / f"vm-{vm_id}.log.gz", "wt", compresslevel=1))
                    deadline = 0 if options.ssh else time.monotonic() + options.vm_timeout
                    process = start_vm(options, vm_id, shared_dir, guest_command, kernel=kernel, hugetlb=hugetlb)
                    vm_processes.append(process)
                    assert process.stdout is not None
                    stream = cleanup.enter_context(process.stdout)
                    # Kill before closing stdout: a cancelled monitor may still have a blocked reader thread.
                    cleanup.callback(kill, process, as_root=False)
                    group.create_task(log_monitor(stream, log, f"vm{vm_id}: "))
                    group.create_task(wait_vm(process, deadline, log))
            return [process.returncode for process in vm_processes]

    statuses = asyncio.run(run_vms())

    for vm_id in range(vm_count):
        (shared_dir / f"vm-{vm_id}.args").unlink(missing_ok=True)

    results: list[TestResult] = []
    errors: list[str] = []
    for vm_id, (batch, status) in enumerate(zip(batches, statuses)):
        log_path = shared_dir / f"vm-{vm_id}.log.gz"
        report_path = shared_dir / f"report-vm{vm_id}.json"
        if options.ssh and not report_path.exists():
            # An SSH session may end without running the tests.
            report = ReportData()
        else:
            report = read_vm_report(report_path, batch)
        if hugetlb and status != 0:
            maybe_show_hugetlb_warning(log_path)
        if status != 0 and not report.failed():
            report.errors.append(f"VM exited unsuccessfully; see {log_path}")
        for result in report.results:
            if tag and result.artifacts is not None:
                result.artifacts = f"{tag}/{result.artifacts}"
            results.append(result)
        errors.extend(f"VM {vm_id}: {error}" for error in report.errors)
    report = ReportData(results=results, errors=errors, complete=True)
    for vm_id in range(vm_count):
        (shared_dir / f"report-vm{vm_id}.json").unlink(missing_ok=True)
    return report


def prepare_run_directory(base: Path) -> Path:
    base = base.resolve()
    base.mkdir(parents=True, exist_ok=True)
    current = base / "wprof-tests-current"
    previous = base / "wprof-tests-previous"
    if current.exists():
        if previous.exists():
            shutil.rmtree(previous)
        current.rename(previous)
    current.mkdir()
    return current


def read_bundle_features(bundle: Path) -> set[str]:
    marker = bundle / "build-inputs"
    if not marker.is_file():
        raise ValueError(f"missing {marker}")
    release = (bundle / "release").read_text().strip()
    modules = bundle / "lib/modules" / release
    for path in (bundle / ".config", bundle / "bzImage", modules / f"vmlinux-{release}", modules / "modules.dep"):
        if not path.is_file():
            raise ValueError(f"missing {path}")
    return set((bundle / "features").read_text().split())


def select_tests(matched: list[str], tag: str | None, pattern: str, features: set[str]) -> list[str]:
    selected = [name for name in matched if TESTS[name].requires <= features]
    label = f"{tag}: " if tag else ""
    if not selected:
        missing = sorted({feature for name in matched for feature in TESTS[name].requires - features})
        print(f"{label}no eligible tests for {pattern!r}; missing kernel features: {', '.join(missing)}")
        return selected

    print(f"{label}selected tests: {len(selected)}", flush=True)
    for name in selected:
        logging.info("%s%s", label, name)
    return selected


def print_summary(report: ReportData, tag: str | None) -> None:
    label = f"{tag}: " if tag else ""
    counts = {outcome: sum(r.complete and r.outcome == outcome for r in report.results)
              for outcome in ("passed", "failed", "skipped")}
    print(f"{label}{counts['passed']} passed, {counts['failed']} failed, {counts['skipped']} skipped, "
          f"{len(report.errors)} infrastructure errors")
    for error in report.errors:
        logging.error("%s%s", label, error)


def launcher_main(args: list[str]) -> int:
    start = time.monotonic()
    parser = argparse.ArgumentParser(
        prog="tests.py", allow_abbrev=False,
        description="Run selected tests in virtme-ng guests or on the host.",
    )
    parser.add_argument("-t", dest="test_pattern", default="*", metavar="GLOB",
                        help="match FILE or FILE/FUNCTION globs, without the file extension (default: all)")
    parser.add_argument("--wprof", type=Path, default=TEST_DIR.parent / "src/wprof",
                        help="wprof binary to test (default: src/wprof)")
    cache_home = Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache")
    parser.add_argument("--cache-dir", type=Path, metavar="DIR", default=cache_home / "wprof-tests",
                        help="cache containing the kernel bundles built by Make (default: %(default)s)")
    parser.add_argument("--basetemp", type=Path, default=Path("/tmp"),
                        help="parent of wprof-tests-current and wprof-tests-previous (default: /tmp)")
    parser.add_argument("--keep-artifacts", action="store_true", help="keep artifacts for passing tests too")
    parser.add_argument("--ssh", nargs="?", type=int, const=2222, metavar="N",
                        help="prepare one VM for manual testing over SSH (default: 2222); disable VM timeout")
    parser.add_argument("--vms", type=int, default=1, help="maximum parallel VMs (default: 1)")
    selection = parser.add_mutually_exclusive_group()
    selection.add_argument("--no-vm", action="store_true", help="run tests on the host instead of starting VMs")
    selection.add_argument("--kernel", metavar="IMAGE|DIR",
                           help="boot an image or kernel build tree (default: host's installed image)")
    selection.add_argument("--kernel-bundle", metavar="RECIPE", help="boot the bundle built for RECIPE")
    selection.add_argument("--all-kernels", action="store_true", help="run eligible tests on each configured kernel")
    parser.add_argument("--kernel-features", nargs="*", metavar="GLOB",
                        help="override available kernel features with space-separated names or globs")
    parser.add_argument("--vm-cpus", type=int, default=2, help="CPUs per VM (default: 2)")
    parser.add_argument("--vm-memory", type=float, default=4.0, help="memory per VM in GiB (default: 4)")
    parser.add_argument("--no-hugetlb", action="store_true", help="disable hugepage backing for guest RAM")
    parser.add_argument("--vm-timeout", type=float, default=300, help="seconds per VM, including boot (default: 300)")
    parser.add_argument("--report-json", type=Path, help="write results as JSON (default: <output directory>/report.json)")
    parser.add_argument("-v", "--verbose", action="count", default=0, help="show commands and verbose test output")
    options = parser.parse_args(args)
    if options.ssh is not None:
        if not 1 <= options.ssh <= 65535:
            parser.error("--ssh must be a TCP port between 1 and 65535")
        if options.no_vm:
            parser.error("--ssh cannot be combined with --no-vm")
        if options.all_kernels:
            parser.error("--ssh requires a single target")
        options.vms = 1
    if not options.no_vm and (options.vms < 1 or options.vm_cpus < 1 or
                              options.vm_memory <= 0 or options.vm_timeout <= 0):
        parser.error("--vms, --vm-cpus, --vm-memory and --vm-timeout must be positive")
    logging.basicConfig(level=logging.INFO if options.verbose > 0 else logging.WARNING, format="%(message)s")

    options.cache_dir = options.cache_dir.resolve()
    if options.all_kernels or options.kernel_bundle is not None:
        try:
            tags = subprocess.check_output(["make", "-s", "--no-print-directory", "-C", TEST_DIR, "list-kernel-tags"],
                                           text=True).splitlines()
        except (OSError, subprocess.CalledProcessError) as err:
            parser.error(f"cannot list kernel recipes: {err}")
        if options.kernel_bundle is not None and options.kernel_bundle not in tags:
            parser.error(f"unknown kernel recipe {options.kernel_bundle!r}; choose from {', '.join(tags)}")

    shared_dir = prepare_run_directory(options.basetemp)
    final_report = options.report_json.resolve() if options.report_json else shared_dir / "report.json"
    try:
        matched = collect_tests(options.test_pattern)
    except Exception as err:
        logging.exception("Cannot collect tests")
        failure = ReportData(errors=[f"Test collection failed: {err}"], complete=True)
        write_report(final_report, failure)
        return 1

    def run_for_tag(tag: str | None) -> ReportData:
        features: set[str] = set()
        if tag:
            bundle = options.cache_dir / "bundles" / tag
            kernel = bundle / "bzImage"
            try:
                features = read_bundle_features(bundle)
            except (OSError, ValueError) as err:
                make = ["make", "-C", str(TEST_DIR), f"CACHE_DIR={options.cache_dir}"]
                clean = shlex.join([*make, f"clean-kernel-{tag}"])
                build = shlex.join([*make, f"kernel-{tag}"])
                message = (f"Incomplete kernel bundle: {err}.\n"
                           f"Run {clean} &&\n"
                           f"    {build}")
                return ReportData(errors=[message], complete=True)
        else:
            kernel = Path(options.kernel or f"/boot/vmlinuz-{os.uname().release}")
        if options.kernel_features is not None:
            features = {feature for name in matched for feature in TESTS[name].requires
                        if any(fnmatchcase(feature, pattern) for pattern in options.kernel_features)}
        selected = select_tests(matched, tag, options.test_pattern, features)
        if not selected:
            return ReportData(complete=True)
        directory = shared_dir / tag if tag else shared_dir
        try:
            directory.mkdir(exist_ok=True)
            if options.no_vm:
                return run_tests_on_host(options, directory, selected, final_report)
            else:
                return run_tests_in_vm(options, directory, selected, kernel=kernel, tag=tag)
        except Exception as err:
            logging.exception("%sfailed to run tests", f"{tag}: " if tag else "")
            return ReportData(errors=[str(err)], complete=True)

    if not matched:
        print(f"no tests match {options.test_pattern!r}")
        report = ReportData(complete=True)
        write_report(final_report, report)
        print_summary(report, options.kernel_bundle)
    elif options.all_kernels:
        reports = {}
        combined = ReportData()
        for tag in tags:
            write_report(final_report, combined)
            report = run_for_tag(tag)
            reports[tag] = report
            combined.results.extend(report.results)
            combined.errors.extend(f"{tag}: {error}" for error in report.errors)
        combined.complete = True
        write_report(final_report, combined)
        for tag, report in reports.items():
            print_summary(report, tag)
            for result in report.results:
                if result.outcome == "failed":
                    print(f"  {tag} {result.name}")
        report = combined
    else:
        report = run_for_tag(options.kernel_bundle)
        write_report(final_report, report)
        print_summary(report, options.kernel_bundle)
    print(f"Report: {final_report} (elapsed time: {time.monotonic() - start:.2f}s)")
    return int(report.failed())


if __name__ == "__main__":
    # Files under cases/*.py import the `test` decorator as `from tests`
    # (referring to this module).
    # Make "tests" to be an alias of __main__ when this script runs as
    # __main__, such that tests.TESTS and __main__.TESTS refer to the
    # same registry.
    sys.modules["tests"] = sys.modules["__main__"]
    try:
        args = sys.argv[1:]
        if args and args[0] == "--runner":
            status = runner_main(args[1:])
        else:
            status = launcher_main(args)
    except KeyboardInterrupt:
        # Cleanup has unwound; suppress the traceback and use the conventional Ctrl-C status.
        status = 130
    raise SystemExit(status)
