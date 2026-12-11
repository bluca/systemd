#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later

import contextlib
import io
import runpy
import sys
import tempfile
from pathlib import Path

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
