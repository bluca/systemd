#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later

import runpy
import subprocess
import sys
import time
from pathlib import Path
from unittest.mock import Mock, patch

wait_for_vm = runpy.run_path(sys.argv[1])['wait_with_vm_diagnostics']


def simulate(cursor, *, start=0, finish=600, deadline=600):
    now = start
    captures = []
    proc = Mock()
    proc.poll.return_value = None

    def wait(timeout=None):
        nonlocal now
        if timeout is None or now + timeout >= finish:
            now = finish
            return 77
        now += timeout
        raise subprocess.TimeoutExpired('mkosi', timeout)

    proc.wait.side_effect = wait
    with (
        patch.object(time, 'monotonic', lambda: now),
        patch.object(subprocess, 'check_output', side_effect=lambda *a, **kw: cursor(now)),
        patch.dict(wait_for_vm.__globals__, diagnose_vm_boot=lambda p, m, why: captures.append((now, why))),
    ):
        assert wait_for_vm(proc, Path('qmp'), Path(__file__), deadline) == 77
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
