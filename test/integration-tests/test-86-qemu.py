#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
"""Exec the distro QEMU with identical disk AIO in both TEST-86 fd-monitor comparison arms."""

import ctypes
import errno
import os
import re
import shutil
import sys
from pathlib import Path


def deny_ring_setup() -> None:
    # Only this process (about to exec QEMU) inherits the filter. Do not change host sysctls,
    # mkosi, swtpm, guest policy or the binaries in the tools tree.
    lib = ctypes.CDLL('libseccomp.so.2')
    lib.seccomp_init.argtypes = [ctypes.c_uint32]
    lib.seccomp_init.restype = ctypes.c_void_p
    lib.seccomp_release.argtypes = [ctypes.c_void_p]
    lib.seccomp_release.restype = None
    lib.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
    lib.seccomp_rule_add.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int, ctypes.c_uint]
    lib.seccomp_load.argtypes = [ctypes.c_void_p]
    nr = lib.seccomp_syscall_resolve_name(b'io_uring_setup')
    if nr < 0:
        raise ValueError('libseccomp does not know io_uring_setup')
    ctx = lib.seccomp_init(0x7FFF0000)  # SCMP_ACT_ALLOW
    if not ctx:
        raise MemoryError('seccomp_init')
    try:
        rc = lib.seccomp_rule_add(ctx, 0x00050000 | errno.EPERM, nr, 0)  # SCMP_ACT_ERRNO
        if rc < 0:
            raise OSError(-rc, 'seccomp_rule_add(io_uring_setup)')
        rc = lib.seccomp_load(ctx)
        if rc < 0:
            raise OSError(-rc, 'seccomp_load')
    finally:
        lib.seccomp_release(ctx)


def configure_disks(args: list[str]) -> int:
    # Pinned mkosi explicitly requests io_uring for its disk nodes. Denying setup alone would make
    # those disks fail to open. Match the standalone key (QEMU escapes literal commas as ",,").
    changed = 0
    for i, arg in enumerate(args):
        if i and args[i - 1] == '-blockdev':
            args[i], n = re.subn(r'(?<!,),file\.aio=io_uring(?=,(?!,)|$)', ',file.aio=threads', arg)
            changed += n
    return changed


def main() -> None:
    args = sys.argv[1:]
    if args == ['--check-filter']:
        deny_ring_setup()
        return
    path = os.pathsep.join(
        p for p in os.get_exec_path() if Path(p).resolve() != Path(__file__).parent.resolve()
    )
    qemu = shutil.which('qemu-system-x86_64', path=path) or shutil.which('/usr/libexec/qemu-kvm')
    if not qemu:
        sys.exit('Cannot find the real QEMU for TEST-86')
    if (mode := os.getenv('TEST_QEMU_FDMON')) and '-qmp' in args:
        if mode not in ('auto', 'no-io-uring'):
            sys.exit(f'Unknown TEST_QEMU_FDMON={mode}')
        if not (n := configure_disks(args)):
            sys.exit('Did not find the expected mkosi io_uring disk node')
        if mode == 'no-io-uring':
            deny_ring_setup()
        print(f'TEST-86 QEMU fdmon={mode} disk_aio=threads nodes={n}', file=sys.stderr, flush=True)
    os.execv(qemu, [qemu, *args])


if __name__ == '__main__':
    main()
