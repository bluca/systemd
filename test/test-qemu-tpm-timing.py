#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
"""Manual bpftrace smoke test with a disposable QEMU/swtpm and known delays on either side of STS_GO."""

import contextlib
import ctypes
import os
import re
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

PROBE = Path(__file__).resolve().parents[1] / 'tools/qemu_monitor.py'


@contextlib.contextmanager
def disposable_vm(directory):
    with contextlib.ExitStack() as stack:

        def start(args):
            proc = stack.enter_context(subprocess.Popen(args, stdin=subprocess.DEVNULL))
            stack.callback(proc.terminate)
            return proc

        def wait_socket(path, proc):
            until = time.monotonic() + 10
            while not path.is_socket():
                if proc.poll() is not None or time.monotonic() >= until:
                    raise RuntimeError(f'{path} not ready (process status: {proc.poll()})')
                time.sleep(0.05)

        ctrl, qtest = directory / 'swtpm', directory / 'qtest'
        tpm = start(
            [
                'swtpm',
                'socket',
                '--tpm2',
                '--tpmstate',
                f'dir={directory}',
                '--ctrl',
                f'type=unixio,path={ctrl}',
            ]
        )
        wait_socket(ctrl, tpm)
        qemu = start(
            [
                'qemu-system-x86_64',
                '-machine',
                'q35,accel=tcg',
                '-S',
                '-m',
                '32',
                '-nodefaults',
                '-display',
                'none',
                '-monitor',
                'none',
                '-net',
                'none',
                '-qtest-log',
                '/dev/null',
                '-qmp',
                f'unix:{directory}/qmp,server=on,wait=off',
                '-qtest',
                f'unix:{qtest},server=on,wait=off',
                '-chardev',
                f'socket,id=t,path={ctrl}',
                '-tpmdev',
                'emulator,id=t,chardev=t',
                '-device',
                'tpm-tis,tpmdev=t',
            ]
        )
        wait_socket(qtest, qemu)
        sock = stack.enter_context(socket.socket(socket.AF_UNIX))
        sock.settimeout(5)
        sock.connect(str(qtest))
        stream = stack.enter_context(sock.makefile('rw', encoding='ascii'))

        def transact(command):
            stream.write(command + '\n')
            stream.flush()
            reply = stream.readline().split()
            if not reply or reply[0] != 'OK':
                raise RuntimeError('QEMU qtest transaction failed')
            return int(reply[1], 0) if len(reply) > 1 else None

        yield qemu, tpm, transact


@contextlib.contextmanager
def stopped_main_thread(qemu):
    # Stop only the leader of our own disposable QEMU. SIGSTOP would also freeze its TPM worker.
    libc = ctypes.CDLL(None, use_errno=True)
    libc.ptrace.restype = ctypes.c_long

    def ptrace(op):
        if libc.ptrace(op, qemu.pid, None, None) < 0:
            err = ctypes.get_errno()
            raise OSError(err, f'ptrace({op:#x}, {qemu.pid}): {os.strerror(err)}')

    ptrace(0x4206)  # PTRACE_SEIZE
    stopped = False
    try:
        ptrace(0x4207)  # PTRACE_INTERRUPT
        until = time.monotonic() + 5
        while time.monotonic() < until:
            pid, status = os.waitpid(qemu.pid, os.WNOHANG)
            if pid:
                if not os.WIFSTOPPED(status):
                    raise RuntimeError(f'Test QEMU exited while stopping its main thread: {status}')
                stopped = True
                break
            time.sleep(0.01)
        if not stopped:
            raise TimeoutError('Test QEMU main thread did not stop')
        yield
    finally:
        if stopped:
            ptrace(17)  # PTRACE_DETACH
        elif qemu.poll() is None:
            qemu.kill()


def transfer(
    transact,
    tpm,
    command,
    *,
    fifo_delay=0,
    backend_delay=0,
    wait_worker=None,
    hold_main=None,
    wait_overdue=None,
):
    transact('writeb 0xfed40000 2')  # request locality 0
    transact('writel 0xfed40018 64')  # COMMAND_READY
    start = time.monotonic_ns()
    for i, byte in enumerate(command):
        transact(f'writeb 0xfed40024 {byte}')
        if i == 0:
            time.sleep(fifo_delay)
    if backend_delay:
        tpm.send_signal(signal.SIGSTOP)
    with contextlib.ExitStack() as stack:
        try:
            if backend_delay:
                _, status = os.waitpid(tpm.pid, os.WUNTRACED)
                assert os.WIFSTOPPED(status)
            before_go = time.monotonic_ns()
            transact('writeb 0xfed40018 32')  # STS_GO
            after_go = time.monotonic_ns()
            if wait_worker:
                wait_worker(before_go)
            time.sleep(backend_delay)
            if hold_main:
                stack.enter_context(hold_main())
        finally:
            if backend_delay:
                tpm.send_signal(signal.SIGCONT)
        if wait_overdue:
            wait_overdue(before_go)
    until = time.monotonic() + 5
    while not transact('readl 0xfed40018') & 0x10:  # DATA_AVAILABLE
        if time.monotonic() >= until:
            raise TimeoutError('No response from test TPM')
        time.sleep(0.005)
    done = time.monotonic_ns()
    header = bytes(transact('readb 0xfed40024') for _ in range(10))
    length = int.from_bytes(header[2:6], 'big')
    assert 10 <= length <= 4096 and header[6:10] == bytes(4), 'Test TPM command failed'
    for _ in range(length - 10):
        transact('readb 0xfed40024')
    transact('writeb 0xfed40000 32')  # release locality
    return (after_go - start) // 1000, (done - before_go) // 1000


def main():
    getrandom = bytes.fromhex('8001 0000000c 0000017b 0008')
    with tempfile.TemporaryDirectory(prefix='test-tpm-timing-', dir='/tmp') as tmp:
        directory = Path(tmp)
        with disposable_vm(directory) as (qemu, tpm, transact):
            transfer(transact, tpm, bytes.fromhex('8001 0000000c 00000144 0000'))  # TPM2_Startup(CLEAR)
            log = directory / 'timings'
            with (
                log.open('w') as out,
                subprocess.Popen(
                    [sys.executable, PROBE, '--trace-tpm', str(qemu.pid)], stdout=out
                ) as tracer,
            ):
                try:
                    until = time.monotonic() + 30
                    while 'complete_ns=' not in log.read_text():
                        if tracer.poll() is not None or time.monotonic() >= until:
                            raise RuntimeError(
                                f'No complete timing; check bpftrace diagnostics above.\n{log.read_text()}'
                            )
                        transfer(transact, tpm, getrandom)
                        time.sleep(0.1)

                    fifo_us, backend_us = 125_000, 250_000
                    offset = log.stat().st_size

                    def wait_record(prefix, before_go):
                        until = time.monotonic() + 8
                        while tracer.poll() is None and time.monotonic() < until:
                            if any(
                                int(ts) >= before_go
                                for ts in re.findall(rf'^{prefix}(\d+)', log.read_text()[offset:], re.M)
                            ):
                                return
                            time.sleep(0.01)
                        raise RuntimeError(f'Missing trace record: {prefix}')

                    start = time.monotonic_ns()
                    max_fifo, max_backend = transfer(
                        transact,
                        tpm,
                        getrandom,
                        fifo_delay=fifo_us / 1e6,
                        backend_delay=backend_us / 1e6,
                        wait_worker=lambda ns: wait_record('TPM backend worker_entry_ns=', ns),
                        hold_main=lambda: stopped_main_thread(qemu),
                        wait_overdue=lambda ns: wait_record('TPM overdue return_ns=', ns),
                    )
                    until = time.monotonic() + 5
                    while time.monotonic() < until:
                        output = log.read_text()[offset:]
                        times = {
                            name: int(ns)
                            for name, ns in re.findall(
                                r'^TPM backend (dispatch|worker_entry|worker_return|callback)_ns=(\d+)',
                                output,
                                re.M,
                            )
                            if int(ns) >= start
                        }
                        phases = {
                            name: int(ns)
                            for name, ns, returned in re.findall(
                                r'^TPM handoff (\w+)_ns=(\d+) return_ns=(\d+)', output, re.M
                            )
                            if int(returned) == times.get('worker_return')
                        }
                        for line in output.splitlines():
                            m = re.search(
                                r'complete_ns=\d+ fifo_to_go_us=(\d+) go_to_complete_us=(\d+) backend_rc=0$',
                                line,
                            )
                            if (
                                m
                                and fifo_us <= int(m[1]) <= max_fifo
                                and backend_us <= int(m[2]) <= max_backend
                                and times.keys() == {'dispatch', 'worker_entry', 'worker_return', 'callback'}
                                and times['dispatch']
                                <= times['worker_entry']
                                < times['worker_return']
                                <= times['callback']
                                and (times['worker_return'] - times['worker_entry']) // 1000 >= backend_us
                                and times['callback'] - times['worker_return'] >= 2_000_000_000
                                and {'schedule', 'schedule_done', 'pool_dispatch', 'request_dequeue'}
                                <= phases.keys()
                                and times['worker_return']
                                <= phases['schedule']
                                <= phases['schedule_done']
                                <= phases['pool_dispatch']
                                <= phases['request_dequeue']
                                <= times['callback']
                            ):
                                print(
                                    f'PASS: {line}; worker lifecycle: {times}; handoff: {phases}', flush=True
                                )
                                return
                        time.sleep(0.05)
                    raise AssertionError(
                        f'No timing matching both injected delays:\n{log.read_text()[offset:]}'
                    )
                finally:
                    tracer.send_signal(signal.SIGINT)
                    try:
                        tracer.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        tracer.kill()


if __name__ == '__main__':
    main()
