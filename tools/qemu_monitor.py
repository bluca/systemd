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
        return self.execute('human-monitor-command', **{'cpu-index': cpu, 'command-line': command})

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


def snapshot(path: Path, *, resume_only: bool = False) -> None:
    # The wrapper may kill a probe on timeout. Record ownership *before* sending stop so it can
    # recover via a fresh connection, without ever starting a VM that was already paused.
    marker = path.with_name(path.name + '.resume')
    if resume_only and not marker.exists():
        return
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(3)
        sock.connect(os.fspath(path))
        qmp = QMP(sock)
        if resume_only:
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
    parser.add_argument(
        'path', type=Path, help='QMP socket, QEMU PID for --trace-tpm, or Meson log with --resolve-efi-pcs'
    )
    args = parser.parse_args()
    try:
        if args.trace_tpm:
            trace_tpm(args.path)
        elif args.resolve_efi_pcs:
            report_efi_pcs(args.path)
        else:
            snapshot(args.path, resume_only=args.resume_if_needed)
    except (OSError, ValueError) as e:
        action = (
            'trace TPM timings'
            if args.trace_tpm
            else 'read the Meson log'
            if args.resolve_efi_pcs
            else 'query the QEMU monitor'
        )
        sys.exit(f'Could not {action}: {e}')
