#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later

import subprocess
import sys

log = '''\
BdsDxe: starting Boot0002
\x1b[0mEFI image map: begin
EFI image: 0x1000+0x200 FvFile(A)
EFI image map: end
vCPU 0 (TID 9): PC=0x11ff
vCPU 0 byte-write helper: RCX=0xfed40024 (TPM TIS locality 0, offset 0x024 DATA_FIFO)
vCPU 0 saved return address: 0x1081
vCPU 0 (TID 9): PC=0x1200
[    1.072756] Linux console output
vCPU 0 (TID 9): PC=0x1100
EFI image map: begin
EFI image: 0x1200+0x80 FvFile(B)
EFI image map: end
EFI image: 0x3000+0x100 Linux EFI kernel
vCPU 0 (TID 9): PC=0x1200
vCPU 0 (TID 9): PC=0x3008
BdsDxe: loading Boot0002
vCPU 0 (TID 9): PC=0x1200
EFI image map: begin
EFI image: 0x1000+0x200 FvFile(A)
EFI image map: end
CPU Reset (CPU 0)
vCPU 0 (TID 9): PC=0x1100
'''

output = subprocess.check_output(
    [sys.executable, sys.argv[1], '--resolve-efi-pcs', '/dev/stdin'], input=log, text=True
)
assert output.splitlines() == [
    "vCPU 0 (TID 9): PC=0x11ff: EFI boot 1, 'FvFile(A)' + 0x1ff (base 0x1000)",
    'vCPU 0 byte-write helper: RCX=0xfed40024 (TPM TIS locality 0, offset 0x024 DATA_FIFO)',
    "vCPU 0 saved return address: 0x1081: EFI boot 1, 'FvFile(A)' + 0x81 (base 0x1000)",
    'vCPU 0 (TID 9): PC=0x1200: outside the recorded images for EFI boot 1',
    'vCPU 0 (TID 9): PC=0x1100: no active EFI image map',
    "vCPU 0 (TID 9): PC=0x1200: EFI boot 2, 'FvFile(B)' + 0x0 (base 0x1200)",
    "vCPU 0 (TID 9): PC=0x3008: EFI boot 2, 'Linux EFI kernel' + 0x8 (base 0x3000)",
    'vCPU 0 (TID 9): PC=0x1200: no active EFI image map',
    'vCPU 0 (TID 9): PC=0x1100: no active EFI image map',
], output
