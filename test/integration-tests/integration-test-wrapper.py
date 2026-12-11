#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later

"""Test wrapper command for driving integration tests."""

import argparse
import base64
import contextlib
import dataclasses
import datetime
import json
import math
import os
import re
import shlex
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import textwrap
import time
from collections.abc import Iterator
from pathlib import Path
from types import FrameType
from typing import BinaryIO, NoReturn, Optional

# Journal MESSAGE_ID under which the per-subtest results are logged.
# Keep in sync with test/units/test-control.sh.
SUBTEST_RESULT_MESSAGE_ID = '27479699ef7fb3465eb94a6a2224ac15'

EMERGENCY_EXIT_DROPIN = '''\
[Unit]
Wants=emergency-exit.service
'''


EMERGENCY_EXIT_SERVICE = '''\
[Unit]
DefaultDependencies=no
Conflicts=shutdown.target
Conflicts=rescue.service
Before=shutdown.target
Before=rescue.service
FailureAction=exit

[Service]
ExecStart=false
'''


SMBIOS_TYPE0 = (
    struct.pack(
        '<BBHBBHBBQBBBBBB',
        0,  # Type 0: BIOS Information
        24,  # Length of the formatted section
        0,  # Handle
        0,  # Vendor string
        0,  # BIOS version string
        0xE800,  # BIOS starting address segment
        0,  # BIOS release date string
        0,  # BIOS ROM size
        0x08,  # BIOS characteristics: not supported
        0,  # BIOS characteristics extension byte 1
        0x0C,  # BIOS characteristics extension byte 2: TCD/SVVP and UEFI, but not VM
        0,  # System BIOS major release
        0,  # System BIOS minor release
        0,  # Embedded controller major release
        0,  # Embedded controller minor release
    )
    + b'\0\0'
)


@dataclasses.dataclass(frozen=True)
class Summary:
    distribution: str
    release: str
    architecture: str
    builddir: Path
    buildsubdir: Path
    environment: dict[str, str]

    @classmethod
    def get(cls, args: argparse.Namespace) -> 'Summary':
        j = json.loads(
            subprocess.run(
                [
                    args.mkosi,
                    '--directory', os.fspath(args.mkosi_dir),
                    '--json',
                    'summary',
                ],
                stdout=subprocess.PIPE,
                text=True,
            ).stdout
        )  # fmt: skip

        return Summary(
            distribution=j['Images'][-1]['Distribution'],
            release=j['Images'][-1]['Release'],
            architecture=j['Images'][-1]['Architecture'],
            builddir=Path(j['Images'][-1]['BuildDirectory']),
            buildsubdir=Path(j['Images'][-1]['BuildSubdirectory']),
            environment=j['Images'][-1]['Environment'],
        )


def process_coredumps(args: argparse.Namespace, journal_file: Path) -> bool:
    # Collect executable paths of all coredumps and filter out the expected ones.

    if args.coredump_exclude_regex:
        exclude_regex = re.compile(args.coredump_exclude_regex)
    else:
        exclude_regex = None

    result = subprocess.run(
        [
            'coredumpctl',
            '--file', journal_file,
            '--json=short',
        ],
        stdout=subprocess.PIPE,
        text=True,
    )  # fmt: skip

    # coredumpctl returns a non-zero exit status if there are no coredumps.
    if result.returncode != 0:
        return False

    coredumps = json.loads(result.stdout)

    coredumps = [
        coredump for coredump in coredumps if not exclude_regex or not exclude_regex.search(coredump['exe'])
    ]

    if not coredumps:
        return False

    subprocess.run(
        [
            'coredumpctl',
            '--file', journal_file,
            '--no-pager',
            'info',
            *(coredump['exe'] for coredump in coredumps),
        ],
        stdout=sys.stderr,
        check=True,
    )  # fmt: skip

    return True


def process_sanitizer_report(args: argparse.Namespace, journal_file: Path) -> bool:
    # Collect sanitizer reports from the journal file.

    if args.sanitizer_exclude_regex:
        exclude_regex = re.compile(args.sanitizer_exclude_regex)
    else:
        exclude_regex = None

    total = 0
    fatal = 0
    asan = 0
    ubsan = 0
    msan = 0

    # Internal errors:
    # ==2554==LeakSanitizer has encountered a fatal error.
    # ==2554==HINT: For debugging, try setting environment variable LSAN_OPTIONS=verbosity=1:log_threads=1
    # ==2554==HINT: LeakSanitizer does not work under ptrace (strace, gdb, etc)
    fatal_begin = re.compile(r'==[0-9]+==.+?\w+Sanitizer has encountered a fatal error')
    fatal_end = re.compile(r'==[0-9]+==HINT:\s+\w+Sanitizer')

    # 'Standard' errors:
    #
    # TODO: there's currently a bug in LLVM 22 due to which certain systemd
    # units can throw the following warning:
    # [ 3366.747202] systemd-oomd[93]: ==93==WARNING: ptrace appears to be blocked (is seccomp enabled?).
    #                LeakSanitizer may hang.
    # [ 3366.747202] systemd-oomd[93]: ==93==Child exited with signal 15.
    #
    # which is then picked up by the following regex and causes the test to
    # fail. Let's, temporarily, exclude this warning from the regex to mitigate
    # this.
    #
    # See: https://github.com/llvm/llvm-project/issues/193714
    standard_begin = re.compile(r'([0-9]+: runtime error|==[0-9]+==(?!WARNING: ptrace).+?\w+Sanitizer)')
    standard_end = re.compile(r'SUMMARY:\s+(\w+)Sanitizer')

    # extract COMM
    find_comm = re.compile(r'^\[[.0-9 ]+?\]\s(.*?:)\s')

    with subprocess.Popen(
        [
            'journalctl',
            '--output', 'short-monotonic',
            '--no-hostname',
            '--quiet',
            '--priority', 'info',
            '--file', journal_file,
        ],
        stdout=subprocess.PIPE,
        text=True,
    ) as p:  # fmt: skip
        assert p.stdout

        is_fatal = False
        is_standard = False
        comm = None

        while True:
            line = p.stdout.readline()
            if not line and p.poll() is not None:
                break

            if not is_standard and fatal_begin.search(line):
                m = find_comm.search(line)
                if m:
                    if exclude_regex and exclude_regex.search(m.group(1)):
                        continue
                    comm = m.group(1)

                sys.stderr.write(line)

                is_fatal = True
                total += 1
                fatal += 1
                continue

            if is_fatal:
                if comm and comm not in line:
                    continue

                sys.stderr.write(line)

                if fatal_end.search(line):
                    print(file=sys.stderr)
                    is_fatal = False
                    comm = None
                continue

            if standard_begin.search(line):
                m = find_comm.search(line)
                if m:
                    if exclude_regex and exclude_regex.search(m.group(1)):
                        continue
                    comm = m.group(1)

                sys.stderr.write(line)

                is_standard = True
                total += 1
                continue

            if is_standard:
                if comm and comm not in line:
                    continue

                sys.stderr.write(line)

                kind = standard_end.search(line)
                if kind:
                    print(file=sys.stderr)
                    is_standard = False
                    comm = None

                    t = kind.group(1)
                    if t == 'Address':
                        asan += 1
                    elif t == 'UndefinedBehavior':
                        ubsan += 1
                    elif t == 'Memory':
                        msan += 1

    if total > 0:
        print(
            f'Found {total} sanitizer issues ({fatal} internal, {asan} asan, {ubsan} ubsan, {msan} msan).',
            file=sys.stderr,
        )
    else:
        print('No sanitizer issues found.', file=sys.stderr)

    return total > 0


def process_coverage(args: argparse.Namespace, summary: Summary, name: str, journal_file: Path) -> None:
    coverage = subprocess.run(
        [
            'journalctl',
            '--file', journal_file,
            '--field=COVERAGE_TAR',
        ],
        stdout=subprocess.PIPE,
        text=True,
        check=True,
    ).stdout  # fmt: skip

    (args.meson_build_dir / 'test/coverage').mkdir(exist_ok=True)

    initial = args.meson_build_dir / 'test/coverage/initial.coverage-info'
    output = args.meson_build_dir / f'test/coverage/{name}.coverage-info'

    for b64 in coverage.splitlines():
        tarball = base64.b64decode(b64)

        with tempfile.TemporaryDirectory(prefix='coverage-') as tmp:
            subprocess.run(
                [
                    'tar',
                    '--extract',
                    '--file', '-',
                    '--directory', tmp,
                    '--keep-directory-symlink',
                    '--no-overwrite-dir',
                    '--zstd',
                ],
                input=tarball,
                stdout=sys.stderr,
                check=True,
            )  # fmt: skip

            for p in Path(tmp).iterdir():
                if not p.name.startswith('#'):
                    continue

                dst = Path(tmp) / p.name.replace('#', '/').lstrip('/')
                dst.parent.mkdir(parents=True, exist_ok=True)
                p.rename(dst)

            subprocess.run(
                [
                    'find',
                    tmp,
                    '-name', '*.gcda',
                    '-size', '0',
                    '-delete',
                ],
                stdout=sys.stderr,
                check=True,
            )  # fmt: skip

            subprocess.run(
                [
                    'rsync',
                    '--archive',
                    '--prune-empty-dirs',
                    '--include=*/',
                    '--include=*.gcno',
                    '--exclude=*',
                    f'{os.fspath(summary.builddir / summary.buildsubdir)}/',
                    os.fspath(Path(tmp) / 'work/build'),
                ],
                stdout=sys.stderr,
                check=True,
            )

            gcov_tool = (
                ['--gcov-tool', 'llvm-cov', '--gcov-tool', 'gcov']
                if summary.environment.get('LLVM', '0') == '1'
                else []
            )

            subprocess.run(
                [
                    'lcov',
                    *gcov_tool,
                    '--directory', tmp,
                    '--base-directory', 'src/',
                    '--capture',
                    '--exclude', '*.gperf',
                    '--output-file', f'{output}.new',
                    '--ignore-errors', 'inconsistent,inconsistent,source,negative',
                    '--substitute', 's#src/src#src#g',
                    '--no-external',
                    '--quiet',
                ],
                stdout=sys.stderr,
                check=True,
                cwd=os.fspath(args.mkosi_dir),
            )  # fmt: skip

            subprocess.run(
                [
                    'lcov',
                    '--ignore-errors', 'inconsistent,inconsistent,format,corrupt,empty',
                    '--add-tracefile', output if output.exists() else initial,
                    '--add-tracefile', f'{output}.new',
                    '--output-file', output,
                    '--quiet',
                ],
                stdout=sys.stderr,
                check=True,
                cwd=os.fspath(args.mkosi_dir),
            )  # fmt: skip

            Path(f'{output}.new').unlink()

            print(f'Wrote coverage report for {name} to {output}', file=sys.stderr)


def in_userns() -> bool:
    # The initial user namespace has a well-known inode number (USER_NS_INIT_INO, linux/nsfs.h).
    # Without kernel support for user namespaces, ours can only be the initial one.
    try:
        return os.stat('/proc/self/ns/user').st_ino != 0xEFFFFFFD
    except OSError:
        return False


def host_is_vm() -> bool:
    # systemd-detect-virt may be missing where the wrapper runs (a tools tree); x86 raises the cpuinfo
    # flag under any hypervisor, elsewhere assume bare metal.
    detect = shutil.which('systemd-detect-virt')
    if detect:
        return subprocess.run([detect, '--vm', '--quiet'], check=False).returncode == 0
    try:
        return 'hypervisor' in Path('/proc/cpuinfo').read_text()
    except OSError:
        return False


def coco_host_type() -> Optional[str]:
    try:
        if Path('/sys/module/kvm_intel/parameters/tdx').read_text().strip() == 'Y':
            return 'tdx'
    except OSError:
        pass
    try:
        if (
            Path('/sys/module/kvm_amd/parameters/sev_snp').read_text().strip() == 'Y'
            and Path('/dev/sev').exists()
        ):
            return 'sev-snp'
    except OSError:
        pass
    return None


def coco_nspawn_args(coco_type: str) -> list[str]:
    # systemd-nspawn args (appended after '--' in boot mode) that expose what a confidential guest needs
    # beyond the KVM and vsock devices that come with --vm-images.
    binds: list[str] = []
    if coco_type == 'sev-snp':
        binds += ['--bind=/dev/sev']
    # TDX guests obtain quotes via the host's Quote Generation Service; forward its socket if present.
    if coco_type == 'tdx' and Path('/run/tdx-qgs/qgs.socket').exists():
        binds += ['--bind=/run/tdx-qgs/qgs.socket']
    return binds


@dataclasses.dataclass(frozen=True)
class SubtestResult:
    name: str
    result: str  # pass, fail or skip


def read_subtest_results(journal_file: Path) -> list[SubtestResult]:
    # The records are best-effort (see test-control.sh): tests without subtests, or environments
    # whose logger can't reach the journal, simply yield none.
    result = subprocess.run(
        [
            'journalctl',
            '--file', journal_file,
            '--output', 'json',
            f'MESSAGE_ID={SUBTEST_RESULT_MESSAGE_ID}',
        ],
        stdout=subprocess.PIPE,
        text=True,
    )  # fmt: skip
    if result.returncode != 0:
        return []

    results = []
    # Not splitlines(): it also splits on U+0085/U+2028/U+2029, which journalctl's JSON output
    # leaves unescaped, and a record torn apart at one of them would fail to parse.
    for line in result.stdout.split('\n'):
        if not line:
            continue
        j = json.loads(line)
        name, res = j.get('SUBTEST'), j.get('SUBTEST_RESULT')
        # An embedded newline in the name would inject lines into the TAP stream, and anything
        # but the known result values would be misreported as a pass.
        if isinstance(name, str) and '\n' not in name and res in ('pass', 'fail', 'skip'):
            results.append(SubtestResult(name=name, result=res))
    return results


def emit_tap(results: list[SubtestResult]) -> None:
    print('TAP version 13')
    print(f'1..{len(results)}')
    for i, r in enumerate(results, start=1):
        # '#' would start a TAP directive mid-description.
        line = f'{"ok" if r.result != "fail" else "not ok"} {i} - {r.name.replace("#", "_")}'
        if r.result == 'skip':
            line += ' # SKIP'
        print(line)


def exit_skip(tap: bool, reason: str) -> NoReturn:
    print(reason, file=sys.stderr)
    if tap:
        print('TAP version 13')
        print(f'1..0 # SKIP {reason.replace("#", "_")}')
        exit(0)
    exit(77)


def statfs(path: Path) -> str:
    return subprocess.run(
        ['stat', '--file-system', os.fspath(path), '--format=%T'],
        stdout=subprocess.PIPE,
        text=True,
        check=True,
    ).stdout.strip()


def vm_processes(mkosi_pid: int) -> Iterator[tuple[Path, str]]:
    # Other integration tests may be running their own VMs. Only inspect this mkosi process tree.
    pending = [Path(f'/proc/{mkosi_pid}')]
    while pending:
        proc = pending.pop()
        for children in proc.glob('task/*/children'):
            try:
                pending.extend(Path('/proc') / pid for pid in children.read_text().split())
            except (FileNotFoundError, ProcessLookupError):
                continue  # The thread exited, but the process may still be there.
            except OSError as e:
                print(f'Could not read {children}: {e}', file=sys.stderr)
        try:
            exe = (proc / 'exe').readlink().name
        except (FileNotFoundError, ProcessLookupError):
            continue  # Exited while walking the tree.
        except OSError as e:
            print(f'Could not inspect {proc}: {e}', file=sys.stderr)
            continue
        if exe.startswith('qemu-system-') or exe in ('qemu-kvm', 'swtpm'):
            yield proc, exe


def dump_vm_stacks(mkosi_pid: int) -> None:
    found = False
    for proc, exe in vm_processes(mkosi_pid):
        found = True
        print(f'Host thread stacks for {exe} (PID {proc.name}):', file=sys.stderr)
        try:
            subprocess.run(
                [
                    'gdb', '--nx', '--batch', '-iex', 'set auto-load off',
                    '-ex', 'set print frame-arguments none', '-ex', f'attach {proc.name}',
                    '-ex', 'thread apply all bt 20', '-ex', 'detach',
                ],
                env=os.environ | {'DEBUGINFOD_URLS': ''},
                stdout=sys.stderr,
                timeout=15,
                check=True,
            )  # fmt: skip
        except (OSError, subprocess.SubprocessError) as e:
            print(f'Could not collect {exe} backtrace: {e}', file=sys.stderr)
            for task in sorted((proc / 'task').glob('*')):
                try:
                    comm = (task / 'comm').read_text().strip()
                    wchan = (task / 'wchan').read_text().strip()
                    print(f'TID {task.name} ({comm}): wchan={wchan}', file=sys.stderr)
                    print((task / 'stack').read_text().rstrip(), file=sys.stderr)
                except OSError as err:
                    print(f'Could not read thread state for {task}: {err}', file=sys.stderr)

    if not found:
        print(f'No QEMU or swtpm process found below mkosi PID {mkosi_pid}', file=sys.stderr)


def report_ring_fds(proc: Path) -> None:
    rings = epolls = 0
    for fd in (proc / 'fd').iterdir():
        try:
            target = str(fd.readlink())
            if target == 'anon_inode:[eventpoll]':
                epolls += 1
            elif target == 'anon_inode:[io_uring]':
                rings += 1
                # Do not dump CQE contents or registered buffers. Head/tail show whether QEMU
                # has unconsumed completions while its main thread is sleeping.
                positions = [
                    s
                    for s in (proc / 'fdinfo' / fd.name).read_text().splitlines()
                    if s.partition(':')[0]
                    in ('SqHead', 'SqTail', 'CqHead', 'CqTail', 'CachedSqHead', 'CachedCqTail')
                ]
                print(f'QEMU ring fd={fd.name}: {", ".join(positions)}', file=sys.stderr)
        except (FileNotFoundError, ProcessLookupError):
            continue
    print(f'QEMU poll descriptors: io_uring={rings} eventpoll={epolls}', file=sys.stderr)


def capture_thread_state(mkosi_pid: int, notifier: Optional[tuple[int, int]] = None) -> bool:
    # Unlike a debugger attach, procfs does not stop or signal these threads.
    seen = set()
    for proc, exe in vm_processes(mkosi_pid):
        if exe != 'swtpm':
            try:
                report_ring_fds(proc)
            except OSError as e:
                print(f'Could not inspect QEMU poll descriptors for {proc}: {e}', file=sys.stderr)
        if notifier and int(proc.name) == notifier[0] and notifier[1] >= 0:
            fdinfo = proc / 'fdinfo' / str(notifier[1])
            try:
                counters = [line for line in fdinfo.read_text().splitlines() if line.startswith('eventfd-')]
                print(
                    f'TPM notifier fd={notifier[1]}: {", ".join(counters) or "not an eventfd"}',
                    file=sys.stderr,
                )
            except OSError as e:
                print(f'Could not read TPM notifier {fdinfo}: {e}', file=sys.stderr)
        for task in sorted((proc / 'task').glob('*')):
            try:
                comm = (task / 'comm').read_text().strip()
                stat = (task / 'stat').read_text().rsplit(') ', 1)[1].split()
                wchan = (task / 'wchan').read_text().strip()
                print(
                    f'{exe}[{proc.name}] TID {task.name} ({comm}): state={stat[0]} wchan={wchan} '
                    f'utime_ticks={stat[11]} stime_ticks={stat[12]}',
                    file=sys.stderr,
                )
                seen.add('swtpm' if exe == 'swtpm' else 'qemu')
                print(
                    f'  schedstat (runtime_ns wait_ns timeslices): {(task / "schedstat").read_text().strip()}',
                    file=sys.stderr,
                )
                print((task / 'stack').read_text().rstrip(), file=sys.stderr)
            except OSError as e:
                print(f'Could not read {exe} thread state from {task}: {e}', file=sys.stderr)
    if seen != {'qemu', 'swtpm'}:
        print(
            f'Incomplete thread snapshot below mkosi PID {mkosi_pid}: found {sorted(seen)}', file=sys.stderr
        )
        return False
    return True


def diagnose_vm_boot(proc: subprocess.Popen[bytes], monitor: Path, reason: str) -> None:
    timestamp = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds')
    print(f'{timestamp}: {reason}; collecting VM diagnostics.', file=sys.stderr, flush=True)
    probe = Path(__file__).resolve().parents[2] / 'tools/qemu_monitor.py'
    for sample in (1, 2):
        print(f'QEMU monitor sample {sample}:', file=sys.stderr)
        try:
            # Reserve the last 3s of the 10s budget to resume a VM if the probe was killed while sampling.
            subprocess.run([sys.executable, probe, monitor], stdout=sys.stderr, timeout=7, check=True)
        except (OSError, subprocess.SubprocessError) as e:
            print(f'Could not collect QEMU monitor sample {sample}: {e}', file=sys.stderr)
            try:
                subprocess.run(
                    [sys.executable, probe, '--resume-if-needed', monitor],
                    stdout=sys.stderr,
                    timeout=3,
                    check=True,
                )
            except (OSError, subprocess.SubprocessError) as resume_error:
                print(
                    f'Could not restore QEMU run state after sample {sample}; VM may still be paused: {resume_error}',
                    file=sys.stderr,
                )
        if sample == 1:
            try:
                proc.wait(timeout=5)
                return  # The VM exited between samples.
            except subprocess.TimeoutExpired:
                pass

    # Attaching a debugger stops the threads, so do this after both PC samples, even if QMP was stuck.
    dump_vm_stacks(proc.pid)


def qemu_pid_for_monitor(mkosi_pid: int, monitor: Path) -> Optional[int]:
    # The unique argument distinguishes the VM from mkosi's short-lived QEMU version/feature checks.
    # Use the PID in our namespace, without opening the QMP socket to inspect its peer.
    argument = os.fsencode(f'unix:{monitor},server=on,wait=off')
    for child, exe in vm_processes(mkosi_pid):
        if exe not in ('qemu-system-x86_64', 'qemu-kvm'):
            continue
        try:
            if argument in (child / 'cmdline').read_bytes().split(b'\0'):
                return int(child.name)
        except (FileNotFoundError, ProcessLookupError):
            continue
    return None


def find_qemu_pid(proc: subprocess.Popen[bytes], monitor: Path) -> int:
    deadline = time.monotonic() + 60
    while proc.poll() is None and time.monotonic() < deadline:
        if (pid := qemu_pid_for_monitor(proc.pid, monitor)) is not None:
            return pid
        time.sleep(0.05)
    raise ProcessLookupError(
        f'No QEMU with monitor {monitor} below mkosi PID {proc.pid} (status {proc.poll()})'
    )


@contextlib.contextmanager
def tpm_timing_trace(
    proc: subprocess.Popen[bytes], monitor: Path, log: Path
) -> Iterator[Optional[BinaryIO]]:
    probe = Path(__file__).resolve().parents[2] / 'tools/qemu_monitor.py'
    try:
        with log.open('w') as out:
            pid = find_qemu_pid(proc, monitor)
            tracer = subprocess.Popen(
                [sys.executable, probe, '--trace-tpm', str(pid)], stdout=out, stderr=out
            )
    except OSError as e:
        print(f'Could not start TPM TIS tracing; continuing without timings: {e}', file=sys.stderr)
        yield None
        return

    print(f'TPM TIS timing log: {log}', file=sys.stderr)
    try:
        with log.open('rb') as records:
            yield records
    finally:
        tracer.send_signal(signal.SIGINT)
        try:
            rc = tracer.wait(timeout=3)
        except subprocess.TimeoutExpired:
            print('TPM tracer did not exit; killing it, timing log may be incomplete', file=sys.stderr)
            tracer.kill()
            rc = tracer.wait()
        if rc not in (0, -signal.SIGINT):
            print(f'TPM tracer exited with status {rc}; see {log} for details', file=sys.stderr)


def guest_journal_cursor(journal_file: Path) -> bytes:
    # journal-remote preallocates the file. The tail cursor changes with each entry, even within
    # one boot, and remains distinguishable when guest monotonic time restarts at a reboot.
    if not journal_file.exists():
        return b''
    return subprocess.check_output(
        ['journalctl', '--file', journal_file, '-qn0', '--show-cursor'], timeout=5
    )


def overdue_tpm_returns(records: BinaryIO) -> Iterator[tuple[int, int, int]]:
    while line := records.readline():
        if not line.endswith(b'\n'):
            records.seek(-len(line), os.SEEK_CUR)
            break
        if m := re.match(rb'TPM overdue return_ns=(\d+) .* pid=(\d+) notifier_fd=(-?\d+) ', line):
            yield int(m[1]), int(m[2]), int(m[3])


def wait_for_probe_trial(
    proc: subprocess.Popen[bytes],
    monitor: Path,
    journal_file: Path,
    arm: str,
    started: Optional[float] = None,
    records: Optional[BinaryIO] = None,
) -> int:
    if started is None:
        started = time.monotonic()
    idle_since = started
    next_poll = started + 5
    startup_snapshot = False
    last_cursor = b''
    stage = 0
    probe = Path(__file__).resolve().parents[2] / 'tools/qemu_monitor.py'

    def mark(event: str) -> None:
        # Firmware can leave a partial console line. Keep each host marker on its own line in the log.
        sys.stderr.write(f'\nQMP-TRIAL {arm} {time.monotonic() - started:.3f} {event}\n')
        sys.stderr.flush()

    def snapshot(reason: str, notifier: Optional[tuple[int, int]] = None) -> None:
        mark(f'host snapshot begin {reason} monotonic_ns={time.monotonic_ns()}')
        complete = capture_thread_state(proc.pid, notifier)
        mark(f'host snapshot end {reason} complete={int(complete)} monotonic_ns={time.monotonic_ns()}')

    mark('start')
    if mode := os.getenv('TEST_QEMU_FDMON'):
        mark(f'fdmon expected={mode}')
    fds_reported = False
    try:
        while True:
            try:
                status = proc.wait(timeout=0.5 if records is not None else 5)
                mark(f'VM exited status={status}')
                return status
            except subprocess.TimeoutExpired:
                pass

            if records is not None:
                for returned, pid, fd in overdue_tpm_returns(records):
                    snapshot(f'return_ns={returned}', (pid, fd))
                if time.monotonic() < next_poll:
                    continue
                next_poll = time.monotonic() + 5

            mark('poll')
            if arm in ('none', 'capture') and not fds_reported and monitor.is_socket():
                try:
                    if (qemu_pid := qemu_pid_for_monitor(proc.pid, monitor)) is not None:
                        report_ring_fds(Path(f'/proc/{qemu_pid}'))
                        fds_reported = True
                except OSError as e:
                    print(f'Could not inspect QEMU poll descriptors: {e}', file=sys.stderr)
                    fds_reported = True
            try:
                cursor = guest_journal_cursor(journal_file)
            except (OSError, subprocess.SubprocessError) as e:
                mark(f'cursor unavailable: {e}')
                # Do not intervene on the basis of an unreadable journal.
                continue

            now = time.monotonic()
            if cursor and cursor != last_cursor:
                if not last_cursor or stage:
                    mark(f'journal advanced after {now - idle_since:.3f}s')
                last_cursor, idle_since, stage = cursor, now, 0
                continue

            if (
                arm in ('none', 'capture')
                and not last_cursor
                and not startup_snapshot
                and now - started >= 30
            ):
                # This also covers a stall before BPF attached or before any TPM command was submitted.
                snapshot('startup_idle')
                startup_snapshot = True
            if stage == 2 or now - idle_since < (stage + 1) * 120:
                continue
            if (rc := proc.poll()) is not None:
                return rc

            stage += 1
            if arm in ('none', 'capture'):
                # The original zero-journal hang may precede any observed TPM request. Keep this
                # fallback, but don't open the monitor: even a status query can mask the delay.
                mark(f'checkpoint stage={stage} action=none idle={now - idle_since:.3f}s')
                snapshot(f'journal_idle_stage={stage}')
                continue

            action = 'status' if stage == 1 else arm
            which = f'stage={stage} action={action}'
            mark(f'probe begin {which} idle={now - idle_since:.3f}s')
            try:
                reply = subprocess.check_output(
                    [sys.executable, probe, '--idle-probe', action, monitor], text=True, timeout=5
                )
            except (OSError, subprocess.SubprocessError) as e:
                mark(f'probe failed {which}: {e}')
            else:
                mark(f'probe end {which} {reply.strip()}')
    finally:
        mark('end')


def wait_with_vm_diagnostics(
    proc: subprocess.Popen[bytes], monitor: Path, journal_file: Path, deadline: Optional[float]
) -> int:
    last_cursor = b''
    idle_since: Optional[float] = time.monotonic()
    # Two 10s QMP probes, a 5s gap and two 15s GDB calls. Allow another 10s for polling and reading the cursor.
    final_at = deadline - 65 if deadline is not None else None
    while True:
        try:
            return proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass

        cursor = b''
        try:
            cursor = guest_journal_cursor(journal_file)
        except (OSError, subprocess.SubprocessError) as e:
            print(f'Could not check the guest journal: {e}', file=sys.stderr)

        now = time.monotonic()
        if cursor and cursor != last_cursor:
            last_cursor = cursor
            idle_since = now
        if final_at is not None and now >= final_at:
            if proc.poll() is None:
                diagnose_vm_boot(proc, monitor, 'Final snapshot before Meson timeout')
            return proc.wait()  # Meson still owns the timeout and the verdict.
        if idle_since is not None and now - idle_since >= 120:
            if (rc := proc.poll()) is not None:
                return rc
            diagnose_vm_boot(proc, monitor, 'No new guest journal entry observed for 2 minutes')
            idle_since = None  # Only sample once per stall. New entries rearm the watchdog.


INTERRUPTED = False


def onsignal(signal: int, frame: Optional[FrameType]) -> None:
    global INTERRUPTED
    if INTERRUPTED:
        return

    INTERRUPTED = True
    raise KeyboardInterrupt()


def main() -> None:
    started = time.monotonic()
    signal.signal(signal.SIGINT, onsignal)
    signal.signal(signal.SIGTERM, onsignal)
    signal.signal(signal.SIGHUP, onsignal)

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--mkosi', default=None)
    parser.add_argument('--meson-source-dir', required=True, type=Path)
    parser.add_argument('--meson-build-dir', required=True, type=Path)
    parser.add_argument('--name', required=True)
    parser.add_argument('--unit', required=True)
    parser.add_argument('--storage', required=True)
    parser.add_argument('--firmware', required=True)
    parser.add_argument('--slow', action=argparse.BooleanOptionalAction)
    parser.add_argument('--vm', action=argparse.BooleanOptionalAction)
    parser.add_argument(
        '--vm-boot-diagnostics',
        action=argparse.BooleanOptionalAction,
        help='collect EFI and VM diagnostics on journal inactivity and before the test timeout',
    )
    parser.add_argument(
        '--test-timeout', type=int, default=0, help='base Meson timeout in seconds for VM diagnostics'
    )
    parser.add_argument('--exit-code', required=True, type=int)
    parser.add_argument('--coredump-exclude-regex', required=True)
    parser.add_argument('--sanitizer-exclude-regex', required=True)
    parser.add_argument('--rtc', action=argparse.BooleanOptionalAction)
    parser.add_argument('--tpm', action=argparse.BooleanOptionalAction)
    parser.add_argument('--vm-images', action=argparse.BooleanOptionalAction)
    parser.add_argument('--coco', default=None, choices=('tdx', 'sev-snp', 'any'))
    parser.add_argument('--skip', action=argparse.BooleanOptionalAction)
    parser.add_argument('--suppress-sync', action=argparse.BooleanOptionalAction, default=False)
    parser.add_argument('--tap', action=argparse.BooleanOptionalAction, default=False)
    parser.add_argument('--hide-hypervisor', action=argparse.BooleanOptionalAction, default=False)
    parser.add_argument('mkosi_args', nargs='*')
    args = parser.parse_args()

    deadline = None
    if args.vm_boot_diagnostics and args.test_timeout > 0:
        # Meson applies --timeout-multiplier in the parent and doesn't export the resulting deadline.
        try:
            multiplier = float(os.getenv('TEST_TIMEOUT_MULTIPLIER', '1'))
        except ValueError as e:
            parser.error(f'Invalid TEST_TIMEOUT_MULTIPLIER: {e}')
        if not math.isfinite(multiplier):
            parser.error('TEST_TIMEOUT_MULTIPLIER must be finite')
        if multiplier > 0:
            deadline = started + args.test_timeout * multiplier

    if not args.mkosi:
        args.mkosi = shutil.which('mkosi')
        if not args.mkosi:
            print('Could not find mkosi which is required to run the integration tests', file=sys.stderr)
            sys.exit(1)

    # The meson source directory can either be the top-level repository directory or the
    # test/integration-tests/standalone subdirectory in the repository directory. The mkosi configuration
    # will always be a parent directory of one of these directories and at most 4 levels upwards, so don't
    # look further than that.
    dirs = [args.meson_source_dir] + list(args.meson_source_dir.parents)
    for p in dirs[: min(len(dirs), 4)]:
        if (p / 'mkosi/mkosi.conf').exists():
            setattr(args, 'mkosi_dir', p)
            break
    else:
        print(
            f'Directory with mkosi config not found in any parent directories of {args.meson_source_dir}',
            file=sys.stderr,
        )
        exit(1)

    if args.slow and not bool(int(os.getenv('SYSTEMD_SLOW_TESTS', '0'))):
        exit_skip(args.tap, f'SYSTEMD_SLOW_TESTS=1 not found in environment, skipping {args.name}')

    if args.vm and bool(int(os.getenv('TEST_NO_QEMU', '0'))):
        exit_skip(args.tap, f'TEST_NO_QEMU=1, skipping {args.name}')

    if args.skip:
        exit_skip(args.tap, f'meson requirements for test {args.name} were not fulfilled, skipping')

    for s in os.getenv('TEST_SKIP', '').split():
        if s in args.name:
            exit_skip(args.tap, f'Skipping {args.name} due to TEST_SKIP')

    keep_journal = os.getenv('TEST_SAVE_JOURNAL', 'fail')
    shell = bool(int(os.getenv('TEST_SHELL', '0')))
    summary = Summary.get(args)

    # Whether a human is interactively running this test, e.g. via 'meson test --interactive'.
    # Both stdin and stdout must be connected to a terminal: meson always captures test stdout
    # (e.g. to parse TAP output) unless run interactively, and while meson 1.5 and newer also
    # redirect stdin from /dev/null, older versions, e.g. 1.3.2 as shipped by Ubuntu noble,
    # inherit it from the invoking terminal, e.g. when run via 'mkosi box', which passes its
    # own stdin through to the invoked command.
    interactive = sys.stdin.isatty() and sys.stdout.isatty()

    if shell and not interactive:
        print(
            '--interactive must be passed to meson test to use TEST_SHELL=1',
            file=sys.stderr,
        )
        exit(1)

    name = args.name + (f'-{i}' if (i := os.getenv('MESON_TEST_ITERATION')) else '')
    arm = os.getenv('TEST_QMP_PROBE_ARM') or None
    fdmon = os.getenv('TEST_QEMU_FDMON') or None
    if fdmon and (
        fdmon not in ('auto', 'no-io-uring')
        or arm not in ('none', 'capture')
        or summary.architecture != 'x86-64'
    ):
        parser.error('TEST_QEMU_FDMON requires auto or no-io-uring and an x86-64 none/capture trial')
    if arm is not None:
        if arm not in ('none', 'status', 'pc', 'capture'):
            parser.error('TEST_QMP_PROBE_ARM must be none, status, pc or capture')
        if not (args.vm and args.vm_boot_diagnostics) or interactive:
            parser.error('QMP probe trials require a non-interactive diagnostic VM')
        if (arm == 'capture') != (os.getenv('TEST_TPM_TIMING') == '1'):
            parser.error('TEST_TPM_TIMING=1 is required for capture and incompatible with the other arms')
        if arm == 'capture' and not (args.tpm and summary.architecture == 'x86-64'):
            parser.error('The stall capture requires an x86-64 VM with a TPM')
        if int(os.getenv('TEST_NO_KVM', '0')):
            parser.error('QMP probe trials require KVM')
    # Keep a failed control journal when the treatment is run next, without changing the VM identity.
    journal_name = f'{name}-{arm}.journal' if arm else f'{name}.journal'

    dropin = textwrap.dedent(
        '''\
        [Service]
        StandardOutput=journal+console
        '''
    )

    if not shell:
        dropin += textwrap.dedent(
            '''
            [Unit]
            SuccessAction=exit
            SuccessActionExitStatus=123
            '''
        )

    if os.getenv('TEST_MATCH_SUBTEST'):
        dropin += textwrap.dedent(
            f'''
            [Service]
            Environment=TEST_MATCH_SUBTEST={os.environ['TEST_MATCH_SUBTEST']}
            '''
        )

    if os.getenv('TEST_MATCH_TESTCASE'):
        dropin += textwrap.dedent(
            f'''
            [Service]
            Environment=TEST_MATCH_TESTCASE={os.environ['TEST_MATCH_TESTCASE']}
            '''
        )

    if os.getenv('TEST_RUN_DFUZZER'):
        dropin += textwrap.dedent(
            f'''
            [Service]
            Environment=TEST_RUN_DFUZZER={os.environ['TEST_RUN_DFUZZER']}
            '''
        )

    if os.getenv('TEST_JOURNAL_USE_TMP', '0') == '1':
        if statfs(Path('/tmp')) != 'tmpfs' and statfs(Path('/dev/shm')) == 'tmpfs':
            tmp = Path('/dev/shm')
        else:
            tmp = Path('/tmp')

        journal_file = tmp / 'systemd-integration-tests/journal' / journal_name
    else:
        journal_file = (args.meson_build_dir / 'test/journal' / journal_name).absolute()

    journal_file.unlink(missing_ok=True)

    if not interactive:
        dropin += textwrap.dedent(
            '''
            [Unit]
            FailureAction=exit
            '''
        )
    elif not shell:
        dropin += textwrap.dedent(
            '''
            [Unit]
            Wants=multi-user.target getty-pre.target
            Before=getty-pre.target

            [Service]
            StandardInput=tty
            StandardOutput=inherit
            StandardError=inherit
            TTYReset=yes
            TTYVHangup=yes
            IgnoreSIGPIPE=no
            # bash ignores SIGTERM
            KillSignal=SIGHUP
            '''
        )

    if interactive:
        dropin += textwrap.dedent(
            '''
            [Service]
            ExecStartPre=/usr/lib/systemd/tests/testdata/integration-test-setup.sh setup
            ExecStopPost=/usr/lib/systemd/tests/testdata/integration-test-setup.sh finalize
            StateDirectory=%N
            '''
        )

    if args.rtc:
        if sys.version_info >= (3, 12):
            now = datetime.datetime.now(datetime.UTC)
        else:
            now = datetime.datetime.utcnow()

        rtc = datetime.datetime.strftime(now, r'%Y-%m-%dT%H:%M:%S')
    else:
        rtc = None

    # Whenever possible, boot without an initrd. This requires the target distribution kernel to have the
    # necessary modules (virtio-blk, ext4) builtin.
    if args.firmware == 'linux-noinitrd' and summary.distribution not in ('fedora', 'arch'):
        firmware = 'linux'
    else:
        firmware = args.firmware

    vm = args.vm or os.getuid() != 0 or os.getenv('TEST_PREFER_QEMU', '0') == '1'

    # Extra host directories to expose to the test, each bound read-only into the boot-mode
    # container at /work/<basename>.
    bind_dirs_args: list[str] = []
    for bind_dir in shlex.split(os.getenv('TEST_BIND_DIRS', '')):
        path = Path(bind_dir)
        if not path.is_absolute() or path.name in ('', '..') or ':' in bind_dir:
            sys.exit(f"TEST_BIND_DIRS entries must be absolute, named and without ':', got: {bind_dir}")
        if not path.is_dir():
            sys.exit(f'TEST_BIND_DIRS entry is not a directory: {bind_dir}')
        bind_dirs_args += [f'--bind-ro={os.fspath(path)}:/work/{path.name}']

    smbios_type0 = None
    qemu_hide_hypervisor_args = None
    if args.hide_hypervisor:
        smbios_type0 = tempfile.NamedTemporaryFile(prefix='systemd-integration-test-smbios-')
        smbios_type0.write(SMBIOS_TYPE0)
        smbios_type0.flush()
        qemu_hide_hypervisor_args = f'-smbios file={smbios_type0.name}'
        if summary.architecture in ('x86', 'x86-64'):
            qemu_hide_hypervisor_args = f'-cpu max,hypervisor=off {qemu_hide_hypervisor_args}'

    # Tests that boot a full guest need the mkosi-built images, which are build outputs rather than
    # installed test artifacts, and KVM for the guest. Make the output directory available at
    # /work/vm-images on request: bound read-only into the boot-mode container together with the host's
    # KVM and vsock device nodes, or shared into the VM as a runtime tree, where the guest runs on nested
    # KVM. One level of nesting works, two don't: on a host that is itself a VM (CI runners), a guest
    # inside the test VM never gets going.
    vm_images_mkosi_args: list[str] = []
    vm_images_nspawn_args: list[str] = []
    if args.vm_images:
        output_dir = args.meson_build_dir / 'mkosi.output'
        if not output_dir.exists():
            print(
                f'--vm-images requested but {output_dir} does not exist (images not built?); '
                f'/work/vm-images will be unavailable and tests depending on it will skip',
                file=sys.stderr,
            )
        elif vm:
            if host_is_vm():
                exit_skip(
                    args.tap,
                    f'{args.name} boots a guest inside the test VM, which needs a bare-metal host, skipping',
                )
            vm_images_mkosi_args = [f'--runtime-tree={os.fspath(output_dir)}:/work/vm-images']
        else:
            if not Path('/dev/kvm').exists():
                exit_skip(args.tap, f'{args.name} needs /dev/kvm on the host to boot a guest, skipping')
            if not Path('/dev/vhost-vsock').exists():
                exit_skip(
                    args.tap,
                    f'{args.name} needs /dev/vhost-vsock (load the vhost_vsock module) for the guest '
                    f'notify channel, skipping',
                )
            vm_images_nspawn_args = [
                f'--bind-ro={os.fspath(output_dir)}:/work/vm-images',
                '--bind=/dev/kvm',
                '--bind=/dev/vhost-vsock',
            ]

    # Coco needs to launch a real (L1) confidential guest, which requires the boot-mode nspawn on
    # a coco-capable bare-metal host. Nested QEMU VM (vm mode) won't work.
    coco_boot_args: list[str] = []
    if args.coco:
        if vm:
            exit_skip(
                args.tap,
                f'{args.name} needs bare-metal boot mode (root, no nesting) for confidential VMs, skipping',
            )
        host = coco_host_type()
        if host is None or (args.coco != 'any' and host != args.coco):
            exit_skip(
                args.tap, f'Host does not provide coco={args.coco} (detected: {host}), skipping {args.name}'
            )
        if not args.vm_images:
            sys.exit(f'{args.name}: --coco needs --vm-images for the guest image and devices')
        coco_boot_args = coco_nspawn_args(host)
        # /sys/module/*/parameters isn't reliably readable inside the nspawn container, so hand the
        # resolved coco type to the test via the environment instead of making it re-detect.
        dropin += textwrap.dedent(
            f'''
            [Service]
            Environment=COCO_TYPE={host}
            '''
        )

    # Extra mkosi options for this invocation only. Each has to use the '--option=value' syntax.
    test_mkosi_args = shlex.split(os.getenv('TEST_MKOSI_ARGS', ''))
    for arg in test_mkosi_args:
        if not re.fullmatch('--[^=]+=.*', arg):
            sys.exit(f"TEST_MKOSI_ARGS must contain only '--option=value' mkosi options, got: {arg}")

    cmd = [
        args.mkosi,
        '--directory', os.fspath(args.mkosi_dir),
        '--machine', name,
        '--ephemeral=yes',
        *(['--forward-journal', journal_file] if journal_file else []),
        *(
            [
                '--credential', f'systemd.extra-unit.emergency-exit.service={shlex.quote(EMERGENCY_EXIT_SERVICE)}',
                '--credential', f'systemd.unit-dropin.emergency.target={shlex.quote(EMERGENCY_EXIT_DROPIN)}',
            ]
            if not interactive
            else []
        ),
        '--credential', f'systemd.unit-dropin.{args.unit}={shlex.quote(dropin)}',
        '--runtime-network=none',
        *([f'--qemu-args=-rtc base={rtc}'] if rtc else []),
        *([f'--qemu-args={qemu_hide_hypervisor_args}'] if qemu_hide_hypervisor_args else []),
        *args.mkosi_args,
        '--firmware', firmware,
        *(['--kvm', 'no'] if int(os.getenv('TEST_NO_KVM', '0')) else []),
        '--tpm', 'yes' if args.tpm else 'no',
        '--kernel-command-line-extra',
        ' '.join(
            [
                'systemd.hostname=H',
                f'SYSTEMD_UNIT_PATH=/usr/lib/systemd/tests/testdata/{args.name}.units:/usr/lib/systemd/tests/testdata/units:',
                *([f'systemd.unit={args.unit}'] if not shell else []),
                'systemd.mask=systemd-networkd-wait-online.service',
                *(
                    [
                        'systemd.mask=serial-getty@.service',
                        'systemd.show_status=error',
                        'systemd.crash_shell=0',
                        'systemd.crash_action=poweroff',
                        'loglevel=6',
                    ]
                    if not interactive
                    else []
                ),
            ]
        ),
        '--credential', f"journal.storage={'persistent' if interactive else args.storage}",
        *(['--runtime-build-sources=no', '--register=no'] if not interactive else []),
        *test_mkosi_args,
        *(['--kvm=yes'] if arm else []),
        *vm_images_mkosi_args,
        'vm' if vm else 'boot',
        *(
            [
                '--',
                '--capability=CAP_BPF',
                f'--suppress-sync={"yes" if args.suppress_sync else "no"}',
                # In a non-initial user namespace the kernel only allows mounting a fresh proc or
                # sysfs if the mount namespace already contains a fully visible mount of the same
                # filesystem type (mount_too_revealing()), which nspawn's pivoted root doesn't.
                # Satisfy the check with read-only binds, but only when actually confined, as
                # they expose the outer proc and sysfs to the container. Bind non-recursively:
                # carried-along submounts (e.g. lxcfs overmounts of container runtimes) would
                # spoil full visibility wherever they end up locked, and --bind-ro wouldn't make
                # them read-only either.
                *(
                    ['--bind-ro=/proc:/work/proc:norbind', '--bind-ro=/sys:/work/sys:norbind']
                    if in_userns()
                    else []
                ),
                *bind_dirs_args,
                *vm_images_nspawn_args,
                *coco_boot_args,
            ]
            if not vm
            else []
        ),
    ]  # fmt: skip

    def run_test() -> subprocess.CompletedProcess[bytes]:
        # All test output goes to stderr: stdout is reserved for machine-readable results.
        if not (vm and args.vm_boot_diagnostics) or interactive:
            return subprocess.run(cmd, stdout=sys.stderr)

        # Keep the Unix socket path short and private to this attempt.
        with tempfile.TemporaryDirectory(dir='/tmp', prefix='vm-boot-') as tmp:
            monitor = Path(tmp) / 'qmp'
            qemu_args = f'-qmp unix:{monitor},server=on,wait=off -d cpu_reset'
            if summary.architecture in ('x86', 'x86-64', 'arm', 'arm64'):
                qemu_args += ' -smbios type=11,value=io.systemd.stub.debug-image-map=1'
            vm_cmd = [cmd[0], f'--qemu-args={qemu_args}', *cmd[1:]]
            launched = time.monotonic()
            with subprocess.Popen(vm_cmd, stdout=sys.stderr) as proc:
                try:
                    trace = (
                        args.tpm and summary.architecture == 'x86-64' and os.getenv('TEST_TPM_TIMING') == '1'
                    )
                    log = args.meson_build_dir / 'meson-logs' / f'{name}-tpm-timing.log'
                    with (
                        tpm_timing_trace(proc, monitor, log)
                        if trace
                        else contextlib.nullcontext(None) as records
                    ):
                        if arm:
                            return subprocess.CompletedProcess(
                                vm_cmd,
                                wait_for_probe_trial(proc, monitor, journal_file, arm, launched, records),
                            )
                        return subprocess.CompletedProcess(
                            vm_cmd, wait_with_vm_diagnostics(proc, monitor, journal_file, deadline)
                        )
                except KeyboardInterrupt:
                    proc.kill()
                    raise

    try:
        result = run_test()

        # On Debian/Ubuntu we get a lot of random QEMU crashes. Retry once, and then skip if it fails again.
        if arm != 'capture' and args.vm and result.returncode == 247 and args.exit_code != 247:
            if journal_file:
                journal_file.unlink(missing_ok=True)
            print(
                f'Test {args.name} failed due to QEMU crash (error 247), retrying...',
                file=sys.stderr,
            )
            result = run_test()
            if args.vm and result.returncode == 247 and args.exit_code != 247:
                exit_skip(args.tap, f'Test {args.name} failed due to QEMU crash (error 247), ignoring')
            print(
                f'Test {args.name} worked on re-run after QEMU crash (error 247)',
                file=sys.stderr,
            )
    except KeyboardInterrupt:
        result = subprocess.CompletedProcess(args=cmd, returncode=-signal.SIGINT)

    coredumps = process_coredumps(args, journal_file)

    sanitizer = False
    if summary.environment.get('SANITIZERS'):
        sanitizer = process_sanitizer_report(args, journal_file)

    if (
        summary.environment.get('COVERAGE', '0') == '1'
        and result.returncode in (args.exit_code, 77)
        and not coredumps
        and not sanitizer
    ):
        process_coverage(args, summary, name, journal_file)

    subtest_results: list[SubtestResult] = []
    if args.tap:
        subtest_results = read_subtest_results(journal_file)

    if keep_journal == '0' or (
        keep_journal == 'fail'
        and result.returncode in (args.exit_code, 77)
        and not coredumps
        and not sanitizer
    ):
        journal_file.unlink(missing_ok=True)
    elif os.getenv('TEST_JOURNAL_USE_TMP', '0') == '1' and journal_file.exists():
        dst = args.meson_build_dir / 'test/journal' / journal_name
        dst.parent.mkdir(parents=True, exist_ok=True)
        journal_file = Path(shutil.move(journal_file, dst))

    if shell or (result.returncode in (args.exit_code, 77) and not coredumps and not sanitizer):
        exit_code = 0 if shell or result.returncode == args.exit_code else 77
        exit_str = 'succeeded' if exit_code == 0 else 'skipped'
    else:
        # 0 also means we failed so translate that to a non-zero exit code to mark the test as failed.
        exit_code = result.returncode or 1
        exit_str = 'failed'

    if journal_file.exists():
        ops = []

        if os.getenv('GITHUB_ACTIONS'):
            id = os.environ['GITHUB_RUN_ID']
            wf = os.environ['GITHUB_WORKFLOW']
            iter = os.environ['GITHUB_RUN_ATTEMPT']
            runner = os.environ['TEST_RUNNER']
            suffix = 'stall-capture' if arm in ('capture', 'none') else 'failed-test-journals'
            artifact = f'ci-{wf}-{id}-{iter}-{summary.distribution}-{summary.release}-{runner}-{suffix}'
            ops += [f'gh run download {id} --name {artifact} -D ci/{artifact}']
            journal_file = Path(f'ci/{artifact}/test/journal/{journal_name}')

        ops += [f'journalctl --file {journal_file} --no-hostname -o short-monotonic -u {args.unit} -p info']

        print(
            f'Test {exit_str}, relevant logs can be viewed with: \n\n{(" && ".join(ops))}\n', file=sys.stderr
        )

    if args.tap:
        results = subtest_results
        if not results:
            # No subtest records: a test without subtests, or an environment without journal
            # records. Report the whole test as a single point.
            whole_test = {'succeeded': 'pass', 'skipped': 'skip', 'failed': 'fail'}[exit_str]
            results = [SubtestResult(name=args.name, result=whole_test)]
        elif exit_str == 'failed' and all(r.result != 'fail' for r in results):
            # The failure is not attributable to any subtest: it happened outside of them, or
            # coredumps/sanitizer findings failed the test. Report it as a point of its own.
            results = [*results, SubtestResult(name=args.name, result='fail')]
        emit_tap(results)
        # The TAP stream carries the verdict; a non-zero exit would make meson report ERROR
        # instead of attributing the failure to the failed points.
        exit(0)

    exit(exit_code)


if __name__ == '__main__':
    main()
