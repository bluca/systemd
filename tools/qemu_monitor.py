# SPDX-License-Identifier: LGPL-2.1-or-later
"""Query a QEMU monitor for the VM state and each vCPU's program counter."""

import argparse
import json
import os
import re
import shutil
import socket
import struct
import sys
import time
from pathlib import Path
from typing import Any, Optional


class QMP:
    def __init__(self, sock: socket.socket) -> None:
        self.file = sock.makefile('rw', encoding='utf-8')
        self.read()  # greeting
        self.execute('qmp_capabilities')

    def read(self) -> dict[str, Any]:
        line = self.file.readline()
        if not line:
            raise ValueError('QEMU closed the QMP connection')
        reply = json.loads(line)
        assert isinstance(reply, dict)
        return reply

    def execute(self, command: str, **arguments: Any) -> Any:
        json.dump({'execute': command, 'arguments': arguments}, self.file)
        self.file.write('\n')
        self.file.flush()
        while True:
            reply = self.read()
            if 'error' in reply:
                raise ValueError(f"QMP {command} failed: {reply['error'].get('desc')}")
            if 'return' in reply:
                return reply['return']
            # Anything else is an asynchronous event.

    def hmp(self, cpu: int, command: str) -> str:
        reply = self.execute('human-monitor-command', **{'cpu-index': cpu, 'command-line': command})
        if not isinstance(reply, str):
            raise ValueError(f'Expected a text reply to HMP {command!r}')
        return reply

    def read_virtual(self, cpu: int, address: int, count: int, size: str) -> list[int]:
        reply = self.hmp(cpu, f'x /{count}{size}x {address:#x}').strip()
        m = re.fullmatch(r'((?:0x)?[0-9a-fA-F]+):((?:\s+0x[0-9a-fA-F]+)+)', reply)
        if not m or int(m[1], 16) != address or len(words := m[2].split()) != count:
            raise ValueError(f'Cannot read guest virtual address {address:#x}: {reply!r}')
        return [int(word, 16) for word in words]


def snapshot_mmio_write(qmp: QMP, cpu: int, pc: int) -> None:
    if pc < 2:
        return

    # Both affected OVMF builds use `mov byte ptr [rcx], dl; ret`. At either instruction [RSP] is
    # the return address. Read bytes rather than relying on QEMU having a disassembler.
    code = bytes(qmp.read_virtual(cpu, pc - 2, 5, 'b'))
    if not (code.startswith(b'\x88\x11\xc3') or code.endswith(b'\x88\x11\xc3')):
        return

    state = qmp.hmp(cpu, 'info registers')
    if 'EIP=' in state or re.search(r'\bCPL=[1-3]\b', state):
        return  # Not 64-bit supervisor code.
    regs = {k: int(v, 16) for k, v in re.findall(r'\b(RIP|RCX|RSP)=([0-9a-fA-F]+)\b', state)}
    if regs.keys() != {'RIP', 'RCX', 'RSP'} or regs['RIP'] != pc or not re.search(r'\bCPL=0\b', state):
        raise ValueError('Incomplete or inconsistent x86-64 register snapshot')

    rcx = regs['RCX']
    locality, offset = divmod(rcx - 0xFED40000, 0x1000)
    if 0 <= locality < 5:
        # QEMU's x86 tpm-tis: five 4 KiB locality windows.
        name = {0x00: ' ACCESS', 0x18: ' STS', 0x24: ' DATA_FIFO'}.get(offset, '')
        register = f'TPM TIS locality {locality}, offset {offset:#05x}{name}'
    else:
        register = 'outside the x86 TPM TIS window'
    print(f'vCPU {cpu} byte-write helper: RCX={rcx:#x} ({register})', flush=True)
    (caller,) = qmp.read_virtual(cpu, regs['RSP'], 1, 'g')
    print(f'vCPU {cpu} saved return address: {caller:#x}', flush=True)


def resume_vm(qmp: QMP, marker: Path) -> None:
    status = qmp.execute('query-status')['status']
    if status == 'paused':
        qmp.execute('cont')
    elif status != 'running':
        print(f'Not resuming VM from state {status}', file=sys.stderr)
    marker.unlink()


def snapshot_cpus(qmp: QMP, marker: Path) -> None:
    status = qmp.execute('query-status')['status']
    print(f'VM status: {status}', flush=True)
    cpus = qmp.execute('query-cpus-fast')
    x86 = [cpu['cpu-index'] for cpu in cpus if cpu['target'] == 'x86_64']
    pause = status == 'running' and bool(x86)
    if pause:
        marker.touch(exist_ok=False)
    try:
        if pause:
            qmp.execute('stop')
            stopped = qmp.execute('query-status')['status']
            if stopped != 'paused':
                raise ValueError(f'Expected a paused VM after stop, got {stopped}')
        pcs = {}
        for cpu in cpus:
            index = cpu['cpu-index']
            pc = int(qmp.hmp(index, 'p /x $pc'), 16)
            print(f"vCPU {index} (TID {cpu['thread-id']}): PC={pc:#x}", flush=True)
            pcs[index] = pc

        for index in x86:
            try:
                snapshot_mmio_write(qmp, index, pcs[index])
            except ValueError as e:
                print(f'vCPU {index}: could not collect MMIO write context: {e}', file=sys.stderr)

        # Record all PCs and operands first, even if the disassembler is unavailable.
        for index, pc in pcs.items():
            print(f'vCPU {index} instructions at {pc:#x}:', flush=True)
            print(qmp.hmp(index, f'x /4i {pc:#x}').rstrip(), flush=True)
    finally:
        if pause:
            resume_vm(qmp, marker)


def idle_probe(qmp: QMP, action: str) -> None:
    status = qmp.execute('query-status')['status']
    if status != 'running':
        raise ValueError(f'VM is {status}, not running')

    if action == 'pc':
        # A single live read, not the stop/cont used for a stack snapshot.
        pc = int(qmp.hmp(0, 'p /x $pc'), 16)
        print(f'status={status} vcpu=0 pc={pc:#x}')
    else:
        assert action == 'status'
        print(f'status={status}')


def snapshot(path: Path, *, resume_only: bool = False, probe: Optional[str] = None) -> None:
    # The wrapper may kill a probe on timeout. Record ownership *before* sending stop so it can
    # recover via a fresh connection, without ever starting a VM that was already paused.
    marker = path.with_name(path.name + '.resume')
    if resume_only and not marker.exists():
        return
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(3)
        sock.connect(os.fspath(path))
        qmp = QMP(sock)
        if probe is not None:
            idle_probe(qmp, probe)
        elif resume_only:
            print('Recovering QEMU run state after an interrupted sample', file=sys.stderr)
            resume_vm(qmp, marker)
        elif marker.exists():
            raise ValueError('Previous sample still needs --resume-if-needed')
        else:
            snapshot_cpus(qmp, marker)


def trace_tpm(target: Path) -> None:
    bpftrace = shutil.which('bpftrace')
    if not bpftrace:
        raise FileNotFoundError('bpftrace is not in PATH')
    if str(target).isdecimal():
        pid = int(str(target))
    else:
        # mkosi creates the private socket when it launches QEMU. Use the peer PID as seen from our
        # namespace, not a system-wide process-name lookup or a PID from inside the sandbox.
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(3)
            while True:
                try:
                    sock.connect(os.fspath(target))
                    break
                except (FileNotFoundError, ConnectionRefusedError):
                    time.sleep(0.1)
            pid, _, _ = struct.unpack(
                '3i', sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize('3i'))
            )

    exe = Path(f'/proc/{pid}/exe')
    if exe.readlink().name not in ('qemu-system-x86_64', 'qemu-kvm'):
        raise ValueError(f'PID {pid} is not the expected x86 QEMU executable')
    program = Path(__file__).with_name('qemu-tpm-timing.bt.in').read_text().replace('QEMU_EXE', str(exe))
    print(f'TPM-TIS attaching to QEMU PID {pid}; skipping any command already in flight', flush=True)
    os.execl(bpftrace, 'bpftrace', '-q', '-B', 'line', '-p', str(pid), '-e', program, str(pid))


def report_efi_pcs(path: Path) -> None:
    boot = 0
    images: Optional[list[tuple[int, int, str]]] = None
    sampled = False
    with path.open(encoding='utf-8', errors='replace') as f:
        for line in f:
            line = line.rstrip('\r\n')
            if line.endswith('EFI image map: begin'):
                boot += 1
                images = []
            elif images is not None and (
                m := re.search(r'EFI image: (0x[\da-f]+)\+(0x[\da-f]+) (.+)$', line)
            ):
                images.append((int(m[1], 16), int(m[2], 16), m[3]))
            elif images is not None and (
                line.startswith('test:')
                or re.search(
                    r'CPU Reset \(CPU |BdsDxe: (?:loading|starting) Boot|systemd-(?:boot|stub)@0x|\[\s*\d+\.\d+\]',
                    line,
                )
            ):
                # Never resolve a sample taken in Linux or on a later boot against a stale firmware map.
                images = None
            elif re.match(r'vCPU \d+ byte-write helper: RCX=', line):
                print(line)
            elif m := re.fullmatch(
                r'vCPU \d+ (?:\(TID \d+\): PC=|saved return address: )(0x[\da-f]+)', line
            ):
                sampled = True
                if images is None:
                    print(f'{line}: no active EFI image map')
                    continue
                pc = int(m[1], 16)
                matches = [(base, name) for base, size, name in images if base <= pc < base + size]
                if not matches:
                    print(f'{line}: outside the recorded images for EFI boot {boot}')
                for base, name in matches:
                    print(f'{line}: EFI boot {boot}, {name!r} + {pc - base:#x} (base {base:#x})')
    if not sampled:
        print('No watchdog vCPU samples found in the Meson log.')


class InvalidFdmonControl(ValueError):
    """The VM did not produce the evidence required for this comparison arm."""


def check_fdmon_control(expected: Optional[str], launched: Optional[str], rings: Optional[int]) -> bool:
    if not expected:
        return True
    if expected != launched:
        raise InvalidFdmonControl(f'Expected the {expected} QEMU launcher marker, got {launched!r}')
    if rings is None:
        raise InvalidFdmonControl(f'No QEMU descriptor inventory for {expected}')
    if expected == 'no-io-uring' and rings:
        raise InvalidFdmonControl('Unexpected io_uring descriptor in the no-io-uring control')
    if expected == 'auto' and not rings:
        print('No io_uring descriptor in the default control; do not count this as an io_uring comparison.')
        return False
    return True


def report_probe_trial(path: Path, *, required_fdmon: Optional[str] = None) -> bool:
    # The markers and QEMU's unmodified console share Meson's stderr pipe. Bracket the first Linux
    # timestamp in each interval without adding a serial device, proxying stdio or trusting guest time.
    previous = linux = None
    expected = launched = None
    rings: Optional[int] = None
    seen = False
    with path.open(encoding='utf-8', errors='replace') as f:
        for line in f:
            if m := re.match(r'QMP-TRIAL (none|status|pc|capture) (\d+\.\d+) (.+)', line):
                arm, elapsed, event = m.groups()
                if event.startswith('fdmon expected='):
                    expected = event.split('=', 1)[1]
                if linux is not None and event != 'start':
                    print(f'{arm} +{previous}..{elapsed}s Linux console (guest +{linux}s)')
                linux = None
                previous = None if event == 'end' else elapsed
                if event != 'poll':
                    print(f'{arm} +{elapsed}s {event}')
                seen = True
            elif m := re.match(r'TEST-86 QEMU fdmon=(\S+) disk_aio=threads ', line):
                launched = m[1]
                print(line.rstrip())
            elif m := re.match(r'QEMU poll descriptors: io_uring=(\d+)', line):
                rings = max(rings or 0, int(m[1]))
                print(line.rstrip())
            elif line.startswith('QEMU ring fd='):
                print(line.rstrip())
            elif previous is not None and linux is None and (m := re.search(r'\[\s*(\d+\.\d+)\]', line)):
                linux = m[1]
    if linux is not None:
        print(f'Linux console after +{previous}s (guest +{linux}s); no closing host timestamp')
    if not seen:
        raise ValueError(
            'No QMP trial markers recorded; check whether the VM started with TEST_QMP_PROBE_ARM'
        )
    if required_fdmon is not None and required_fdmon != expected:
        raise InvalidFdmonControl(f'Expected a {required_fdmon} trial, but the log identifies {expected!r}')
    comparable = check_fdmon_control(expected, launched, rings)
    if required_fdmon and comparable:
        print(f'Verified QEMU fdmon={required_fdmon} disk_aio=threads max_io_uring_fds={rings}')
    return comparable


def report_stall_capture(path: Path) -> bool:
    # Per-CPU trace buffers can drain out of order. Correlate by CLOCK_MONOTONIC, not print order.
    events: list[tuple[int, str]] = []
    phases: dict[int, list[tuple[int, str, str]]] = {}
    overdue: dict[int, int] = {}
    snapshots: dict[int, list[int]] = {}
    backends: dict[str, set[str]] = {}
    tpm_contexts: set[str] = set()
    expected = launched = None
    rings: Optional[int] = None
    started = ended = trace_started = showing_stack = showing_threads = False
    problem = None
    with path.open(encoding='utf-8', errors='replace') as f:
        for line in f:
            if m := re.match(r'QMP-TRIAL capture ([\d.]+) (.+)', line):
                elapsed, event = m.groups()
                if event == 'start':
                    started = True
                elif event.startswith('fdmon expected='):
                    expected = event.split('=', 1)[1]
                if event != 'poll':
                    print(f'capture +{elapsed}s {event}')
                showing_threads = event.startswith('host snapshot begin ')
                if m := re.match(r'host snapshot begin return_ns=(\d+) monotonic_ns=(\d+)', event):
                    snapshots.setdefault(int(m[1]), []).append(int(m[2]))
            elif m := re.match(r'TEST-86 QEMU fdmon=(\S+) disk_aio=threads ', line):
                launched = m[1]
                print(line.rstrip())
            elif m := re.match(r'QEMU poll descriptors: io_uring=(\d+)', line):
                rings = max(rings or 0, int(m[1]))
                print(line.rstrip())
            elif line.startswith('QEMU ring fd='):
                print(line.rstrip())
            elif m := re.match(r'QEMU fdmon ctx=(\S+) method=.*:fdmon_(\w+)_gsource_check', line):
                backends.setdefault(m[1], set()).add(m[2])
            elif m := re.match(r'TPM completion ctx=(\S+)', line):
                tpm_contexts.add(m[1])
            elif showing_threads and re.match(
                r'(?:\S+\[\d+\] TID|  schedstat|\[<|TPM notifier|Could not read)', line
            ):
                print(line.rstrip())
            elif m := re.match(
                r'TPM backend (trace_start|dispatch|worker_entry|worker_return|callback)_ns=(\d+)', line
            ):
                showing_stack = False
                if m[1] == 'trace_start':
                    trace_started = True
                else:
                    events.append((int(m[2]), m[1]))
            elif m := re.match(r'TPM handoff (\w+)_ns=(\d+) return_ns=(\d+)( rc=-?\d+)?', line):
                showing_stack = False
                phases.setdefault(int(m[3]), []).append((int(m[2]), m[1], m[4] or ''))
            elif m := re.match(r'TPM overdue return_ns=(\d+) observed_ns=(\d+)', line):
                overdue[int(m[1])] = int(m[2])
                print(line.rstrip())
            elif line.startswith('TPM main '):
                showing_stack = 'stack=' in line
                print(line.rstrip())
            elif showing_stack and line[:1].isspace():
                print(line.rstrip())
            elif line.startswith('TPM-TIS trace ended:'):
                ended = True
            elif re.match(
                r'(?:Lost \d+ events|TPM tracer (?:exited with status|did not exit)|ERROR:)', line, re.I
            ):
                problem = line.strip()

    # Also diagnose completed delays that fell between samples, including logs from before the live trigger.
    callbacks = {}
    returned = None
    for stamp, name in sorted(events):
        if name == 'worker_return':
            returned = stamp
        elif name == 'callback' and returned is not None:
            callbacks[returned] = stamp
            returned = None
        elif name in ('dispatch', 'worker_entry'):
            returned = None
    slow = {r for r, c in callbacks.items() if c - r >= 2_000_000_000}
    slow.update(overdue.keys() - callbacks.keys())
    for r in sorted(slow):
        callback = callbacks.get(r)
        delay = f'{(callback - r) / 1e9:.6f}s' if callback is not None else 'not observed'
        print(f'TPM worker return_ns={r} -> main-thread callback: {delay}')
        for ns, phase, rc in sorted(phases.get(r, [])):
            print(f'  {phase}: +{(ns - r) / 1e6:.3f}ms{rc}')
        boundaries = {phase: ns for ns, phase, _ in phases.get(r, [])}
        posted = boundaries.get('schedule_done')
        dequeued = boundaries.get('request_dequeue')
        if posted is not None and dequeued is not None and dequeued - posted >= 2_000_000_000:
            print(
                f'  BH scheduling finished; the main loop took {(dequeued - posted) / 1e9:.6f}s to take this request.'
            )
        elif 'schedule' in boundaries and boundaries['schedule'] - r >= 2_000_000_000:
            print('  Delay preceded the worker calling qemu_bh_schedule().')
        elif (
            posted is not None
            and 'schedule' in boundaries
            and posted - boundaries['schedule'] >= 2_000_000_000
        ):
            print('  The worker spent at least two seconds inside qemu_bh_schedule().')
        for ns in snapshots.get(r, []):
            when = (
                'after callback'
                if callback is not None and ns >= callback
                else 'before any observed callback'
            )
            print(f'  host snapshot: +{(ns - r) / 1e6:.3f}ms ({when})')
        if r not in phases:
            print('  No correlated bottom-half boundaries recorded.')

    check_fdmon_control(expected, launched, rings)
    for ctx in sorted(tpm_contexts):
        used = backends.get(ctx, set())
        print(f'TPM AioContext {ctx} observed FD monitor: {", ".join(sorted(used)) or "unknown"}')
        if launched == 'no-io-uring' and 'io_uring' in used:
            raise InvalidFdmonControl('The no-io-uring control actually used the io_uring FD monitor')
    if problem or not (started and ended and trace_started):
        raise ValueError(f'Incomplete TPM trace: {problem or "missing VM or tracer start/end"}')
    if not tpm_contexts:
        print('No TPM AioContext identified; descriptor inventory alone does not identify its FD monitor.')
    if not callbacks and not slow:
        raise ValueError('No measured TPM completion handoffs')
    if not slow:
        maximum = max(c - r for r, c in callbacks.items())
        print(f'No overdue completion; longest of {len(callbacks)} handoffs: {maximum / 1e6:.3f}ms')
    return bool(slow)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        '--resolve-efi-pcs', action='store_true', help='resolve sampled PCs in a Meson text log'
    )
    mode.add_argument(
        '--resume-if-needed', action='store_true', help='recover a VM paused by an interrupted sample'
    )
    mode.add_argument(
        '--trace-tpm', action='store_true', help='trace TPM TIS timings for a QEMU PID or private QMP socket'
    )
    mode.add_argument(
        '--idle-probe',
        choices=('status', 'pc'),
        help='query status, optionally reading the live PC of vCPU 0',
    )
    mode.add_argument(
        '--report-probe-trial', action='store_true', help='report host-timed progress from a QMP trial log'
    )
    mode.add_argument(
        '--verify-fdmon',
        choices=('auto', 'no-io-uring'),
        help='verify the requested launcher and ring descriptors; exit 77 if auto has no rings',
    )
    mode.add_argument(
        '--report-stall-capture',
        action='store_true',
        help='classify a Meson log plus TPM trace; exit 77 if no stall',
    )
    parser.add_argument(
        'path', type=Path, help='QMP socket, QEMU PID for --trace-tpm, or Meson log to process'
    )
    args = parser.parse_args()
    try:
        if args.trace_tpm:
            trace_tpm(args.path)
        elif args.resolve_efi_pcs:
            report_efi_pcs(args.path)
        elif args.report_probe_trial:
            report_probe_trial(args.path)
        elif args.verify_fdmon:
            sys.exit(0 if report_probe_trial(args.path, required_fdmon=args.verify_fdmon) else 77)
        elif args.report_stall_capture:
            sys.exit(0 if report_stall_capture(args.path) else 77)
        else:
            snapshot(args.path, resume_only=args.resume_if_needed, probe=args.idle_probe)
    except InvalidFdmonControl as e:
        print(f'Invalid QEMU backend control: {e}', file=sys.stderr)
        sys.exit(os.EX_CONFIG)
    except (OSError, ValueError) as e:
        action = (
            'trace TPM timings'
            if args.trace_tpm
            else 'read the Meson log'
            if args.resolve_efi_pcs
            or args.report_probe_trial
            or args.report_stall_capture
            or args.verify_fdmon
            else 'query the QEMU monitor'
        )
        sys.exit(f'Could not {action}: {e}')
