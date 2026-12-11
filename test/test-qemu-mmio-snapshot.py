#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later

import contextlib
import io
import runpy
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest.mock import Mock, call

probe = runpy.run_path(sys.argv[1])


class Monitor(probe['QMP']):
    def __init__(self, state, code, stack, rcx=0xFED42024):
        self.state = state
        self.code = code
        self.stack = stack
        self.rcx = rcx
        self.transitions = []

    def execute(self, command, **args):
        if command == 'query-status':
            return {'status': self.state}
        if command == 'query-cpus-fast':
            return [{'target': 'x86_64', 'cpu-index': 3, 'thread-id': 47}]
        if command in ('stop', 'cont'):
            self.transitions.append(command)
            self.state = 'paused' if command == 'stop' else 'running'
            return {}

        assert command == 'human-monitor-command' and args['cpu-index'] == 3
        assert self.state == 'paused', 'PC, registers and stack must come from the same stopped state'
        return {
            'p /x $pc': '0x7ac47ebd\r\n',
            'x /5bx 0x7ac47ebb': '000000007ac47ebb: ' + self.code + '\r\n',
            'info registers': f'RCX={self.rcx:016x} RSP=0000000100084ea8\r\nRIP=000000007ac47ebd CPL=0\r\n',
            'x /1gx 0x100084ea8': '0000000100084ea8: ' + self.stack + '\r\n',
            'x /4i 0x7ac47ebd': '0x7ac47ebd: Asm output not supported on this arch\r\n',
        }[args['command-line']]


def collect(mon):
    with tempfile.TemporaryDirectory() as d:
        marker = Path(d) / 'qmp.resume'
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            probe['snapshot_cpus'](mon, marker)
        assert not marker.exists()
        return out.getvalue(), err.getvalue()


# RET immediately after the byte write. Neither the guest stack pointer nor its contents fit in 32 bits.
mon = Monitor('running', '0x88 0x11 0xc3 0x66 0x8b', '0x000000017ac49d37')
out, err = collect(mon)
assert mon.transitions == ['stop', 'cont'] and mon.state == 'running'
assert 'RCX=0xfed42024 (TPM TIS locality 2, offset 0x024 DATA_FIFO)' in out and not err
assert 'vCPU 3 saved return address: 0x17ac49d37' in out

# PC on the store itself, but the stack is unreadable. Keep RCX and do not resume a pre-paused VM.
mon = Monitor('paused', '0x89 0xd0 0x88 0x11 0xc3', 'Cannot access memory', rcx=0xFED40018)
out, err = collect(mon)
assert not mon.transitions and mon.state == 'paused'
assert 'RCX=0xfed40018 (TPM TIS locality 0, offset 0x018 STS)' in out
assert 'Cannot access memory' in err and 'saved return address:' not in out

# A nearby byte-read helper also ends in RET. Do not report its stack as a write caller.
mon = Monitor('running', '0x8a 0x01 0xc3 0x55 0x48', 'Cannot access memory')
out, err = collect(mon)
assert 'saved return address:' not in out and 'RCX=' not in out and not err

# Only the optional PC probe may read a register. Neither monitor probe may stop or resume the VM.
for arm in ('status', 'pc'):
    qmp = Mock(spec=probe['QMP'])
    qmp.execute.return_value = {'status': 'running'}
    qmp.hmp.return_value = '0x7ac47ebd\r\n'
    with contextlib.redirect_stdout(io.StringIO()):
        probe['idle_probe'](qmp, arm)
    assert qmp.method_calls == [call.execute('query-status')] + (
        [call.hmp(0, 'p /x $pc')] if arm == 'pc' else []
    )

# Use host receipt intervals, not a Linux timestamp which starts over on each boot. Console output
# during a probe is distinguishable from output arriving after the reply.
with tempfile.TemporaryDirectory() as d:
    log = Path(d) / 'trial.txt'
    log.write_text(
        'QMP-TRIAL pc 235.100 poll\n'
        'QMP-TRIAL pc 240.100 probe begin stage=2 action=pc idle=240.100s\n'
        '[    0.000000] Linux version\n'
        'QMP-TRIAL pc 240.130 probe end stage=2 action=pc status=running vcpu=0 pc=0x7ac47ebd\n'
        '[    0.012340] Kernel command line\n'
        'QMP-TRIAL pc 245.130 end\n'
        '[    1.000000] Outside the trial\n'
        'QMP-TRIAL none 0.000 start\n'
        'QMP-TRIAL none 120.100 checkpoint stage=1 action=none idle=120.100s\n'
        '[    0.000000] Linux version\n'
        'QMP-TRIAL none 125.100 end\n'
    )
    with contextlib.redirect_stdout(io.StringIO()) as timeline:
        probe['report_probe_trial'](log)
    assert timeline.getvalue().splitlines() == [
        'pc +240.100s probe begin stage=2 action=pc idle=240.100s',
        'pc +240.100..240.130s Linux console (guest +0.000000s)',
        'pc +240.130s probe end stage=2 action=pc status=running vcpu=0 pc=0x7ac47ebd',
        'pc +240.130..245.130s Linux console (guest +0.012340s)',
        'pc +245.130s end',
        'none +0.000s start',
        'none +120.100s checkpoint stage=1 action=none idle=120.100s',
        'none +120.100..125.100s Linux console (guest +0.000000s)',
        'none +125.100s end',
    ]

    # Verify the mode requested by CI, not just what the wrapper happened to log. A real guest
    # pass with the launcher bypassed is not a valid backend comparison.
    for wanted, expected, launched, rings, rc in (
        ('no-io-uring', 'no-io-uring', 'no-io-uring', 0, 0),
        ('no-io-uring', 'no-io-uring', None, 3, 78),
        ('no-io-uring', 'no-io-uring', 'no-io-uring', 1, 78),
        ('no-io-uring', 'no-io-uring', 'no-io-uring', None, 78),
        ('no-io-uring', None, None, 0, 78),
        ('no-io-uring', 'auto', 'auto', 3, 78),
        ('auto', 'auto', 'auto', 3, 0),
        ('auto', 'auto', 'auto', 0, 77),
    ):
        log.write_text(
            'QMP-TRIAL none 0.000 start\n'
            + (f'QMP-TRIAL none 0.000 fdmon expected={expected}\n' if expected else '')
            + (f'TEST-86 QEMU fdmon={launched} disk_aio=threads nodes=1\n' if launched else '')
            + (f'QEMU poll descriptors: io_uring={rings} eventpoll=1\n' if rings is not None else '')
            + 'QMP-TRIAL none 10.000 end\n'
        )
        result = subprocess.run(
            [sys.executable, sys.argv[1], '--verify-fdmon', wanted, log], capture_output=True, text=True
        )
        assert result.returncode == rc, (wanted, expected, launched, rings, result)

    # A slow worker is not a slow handoff. Detect the two-second boundary even if the live sampler
    # missed it and events from different CPUs arrived out of order.
    prefix = 'QMP-TRIAL capture 0.000 start\nTPM backend trace_start_ns=1\n'
    trace = (
        'TPM backend dispatch_ns=10\nTPM backend worker_entry_ns=20\n'
        'TPM backend worker_return_ns=4000000000\nTPM backend callback_ns=5999999999\n'
    )
    end = 'TPM-TIS trace ended: completed=1\n'
    log.write_text(prefix + trace + end)
    assert not probe['report_stall_capture'](log)
    log.write_text(
        prefix + trace + 'TPM backend callback_ns=9000000000\n'
        'TPM backend worker_return_ns=7000000000\n'
        'TPM handoff request_dequeue_ns=8999999990 return_ns=7000000000\n'
        'TPM handoff schedule_done_ns=7000000100 return_ns=7000000000\n' + end
    )
    with contextlib.redirect_stdout(io.StringIO()) as timeline:
        assert probe['report_stall_capture'](log)
    assert 'main-thread callback: 2.000000s' in timeline.getvalue()
    assert timeline.getvalue().index('schedule_done:') < timeline.getvalue().index('request_dequeue:')
    log.write_text(
        prefix + 'TPM backend worker_return_ns=42\nTPM overdue return_ns=42 observed_ns=2200000042\n' + end
    )
    with contextlib.redirect_stdout(io.StringIO()) as timeline:
        assert probe['report_stall_capture'](log)
    assert 'main-thread callback: not observed' in timeline.getvalue()

    log.write_text(
        prefix + 'QMP-TRIAL capture 0.000 fdmon expected=no-io-uring\n'
        'TEST-86 QEMU fdmon=no-io-uring disk_aio=threads nodes=1\n'
        'QEMU poll descriptors: io_uring=0 eventpoll=1\n'
        'QEMU fdmon ctx=0x40 method=uprobe:/proc/42/exe:fdmon_io_uring_gsource_check\n'
        'TPM completion ctx=0x40\n' + trace + end
    )
    try:
        probe['report_stall_capture'](log)
    except ValueError as e:
        assert 'actually used the io_uring FD monitor' in str(e)
    else:
        raise AssertionError('Do not label an io_uring run as the fallback control')
