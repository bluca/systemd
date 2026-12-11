#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later

import contextlib
import io
import os
import runpy
import shutil
import subprocess
import sys
import time
from pathlib import Path
from unittest.mock import Mock, patch

wrapper = runpy.run_path(sys.argv[1])
wait_for_vm = wrapper['wait_with_vm_diagnostics']


def simulate(cursor, *, start=0, finish=600, deadline=600, arm=None, log=None, records=None):
    now = start
    captures = []
    proc = Mock()
    proc.poll.return_value = None
    proc.pid = 123

    def wait(timeout=None):
        nonlocal now
        if timeout is None or now + timeout >= finish:
            now = finish
            return 77
        now += timeout
        raise subprocess.TimeoutExpired('mkosi', timeout)

    def output(args, **kwargs):
        if args[0] == 'journalctl':
            return cursor(now)
        assert args[-3] == '--idle-probe' and args[-1] == Path('qmp')
        captures.append((now, args[-2]))
        return 'status=running\n'

    def snapshot(pid, notifier=None):
        captures.append((now, f'procfs {pid}' + (f' notifier={notifier}' if notifier else '')))
        return True

    proc.wait.side_effect = wait
    with (
        patch.object(time, 'monotonic', lambda: now),
        patch.object(subprocess, 'check_output', side_effect=output),
        patch.dict(
            wait_for_vm.__globals__,
            diagnose_vm_boot=lambda p, m, why: captures.append((now, why)),
            capture_thread_state=snapshot,
        ),
        contextlib.redirect_stderr(log if log is not None else io.StringIO()),
    ):
        if arm is None:
            assert wait_for_vm(proc, Path('qmp'), Path(__file__), deadline) == 77
        else:
            assert (
                wrapper['wait_for_probe_trial'](proc, Path('qmp'), Path(__file__), arm, records=records)
                == 77
            )
    return captures


def growing(t):
    return f'-- cursor: {t}'.encode()


# A preallocated empty journal never rearms the inactivity probe. It still gets a final snapshot.
idle, final = simulate(lambda t: b'')
assert idle[0] == 120
assert 60 <= 600 - final[0] <= 70 and final[1].startswith('Final'), final

# The final snapshot is independent of journal progress and uses the scaled deadline, not the VM launch
# time (a mkosi retry may start much later than the wrapper).
(scaled,) = simulate(growing, start=600, finish=1200, deadline=1200)
assert scaled == (final[0] + 600, final[1]), scaled
assert simulate(growing, finish=300) == []
assert simulate(growing, deadline=None) == []
assert simulate(lambda t: b'', deadline=None) == [idle]

# A stall can end before the final snapshot is due. Don't postpone the earlier capture.
assert simulate(lambda t: growing(min(t, 380)), finish=510) == [(500, idle[1])]

# If the two triggers coincide, do not attach the debugger twice.
assert simulate(lambda t: growing(min(t, final[0] - 120))) == [final]

for arm in ('status', 'pc'):
    # No final snapshot or additional intervention if the VM stays silent after the second probe.
    assert simulate(lambda t: b'', arm=arm) == [(120, 'status'), (240, arm)]
    # Progress between probes cancels the pending intervention. A later stall starts with status again.
    assert simulate(lambda t: b'' if t < 180 else b'new cursor', arm=arm) == [
        (120, 'status'),
        (300, 'status'),
        (420, arm),
    ]

# The passive control keeps the same (rearmed) checkpoints without invoking the monitor at either one.
log = io.StringIO()
assert simulate(lambda t: b'' if t < 180 else b'new cursor', arm='none', log=log) == [
    (30, 'procfs 123'),
    (120, 'procfs 123'),
    (300, 'procfs 123'),
    (420, 'procfs 123'),
]
assert [line for line in log.getvalue().splitlines() if ' checkpoint ' in line] == [
    'QMP-TRIAL none 120.000 checkpoint stage=1 action=none idle=120.000s',
    'QMP-TRIAL none 300.000 checkpoint stage=1 action=none idle=120.000s',
    'QMP-TRIAL none 420.000 checkpoint stage=2 action=none idle=240.000s',
]

# No QMP rescue, including a zero-journal hang without usable BPF records.
assert simulate(lambda t: b'', arm='capture') == [
    (30, 'procfs 123'),
    (120, 'procfs 123'),
    (240, 'procfs 123'),
]
assert simulate(lambda t: b'early cursor', arm='capture') == [(125, 'procfs 123'), (245, 'procfs 123')]
assert simulate(growing, arm='capture') == []

# Consume only complete trace records. An overdue handoff triggers a host snapshot without a journal stall.
marker = b'TPM overdue return_ns=55 observed_ns=2000000055 worker_tid=8 pid=7 notifier_fd=9 poll_start_ns=11'
records = io.BytesIO(marker)
assert list(wrapper['overdue_tpm_returns'](records)) == []
assert records.tell() == 0
records = io.BytesIO(marker + b'\n')
assert simulate(growing, arm='capture', records=records, finish=20) == [(0.5, 'procfs 123 notifier=(7, 9)')]

# The A/B launcher changes disk AIO in both cases, not a filename containing an escaped comma,
# a different drive's cache settings, or an option belonging to another device.
launcher = runpy.run_path(str(Path(sys.argv[1]).with_name('test-86-qemu.py')))
args = [
    '-blockdev',
    'driver=raw,file.filename=/a,,file.aio=io_uring,,b,file.aio=io_uring,cache.direct=on',
    '-blockdev',
    'driver=raw,file.filename=/b,file.aio=io_uring',
    '-device',
    'example,file.aio=io_uring',
]
assert launcher['configure_disks'](args) == 2
assert args[1] == 'driver=raw,file.filename=/a,,file.aio=io_uring,,b,file.aio=threads,cache.direct=on'
assert args[3] == 'driver=raw,file.filename=/b,file.aio=threads'
assert args[5] == 'example,file.aio=io_uring'

# The launcher stays installed across boots; native boots must keep mkosi's original disk AIO.
native = ['-qmp', 'stdio', '-blockdev', 'driver=raw,file.aio=io_uring']
for env in ({}, {'TEST_QEMU_FDMON': ''}):
    with (
        patch.dict(os.environ, env, clear=True),
        patch.object(sys, 'argv', ['qemu-system-x86_64', *native]),
        patch.object(shutil, 'which', return_value='/usr/bin/qemu-system-x86_64'),
        patch.object(os, 'execv') as execv,
    ):
        launcher['main']()
        execv.assert_called_once_with(
            '/usr/bin/qemu-system-x86_64', ['/usr/bin/qemu-system-x86_64', *native]
        )
