# SPDX-License-Identifier: GPL-2.0-only
"""First INIT and last RELEASE with and without a surviving valid header."""
from copy import copy
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess as sp

io = runpy.run_path(Path(__file__).with_name('qemu-v6-io-errors.py'))
power = io['power']
B, page, pos, q = io['B'], io['page'], io['pos'], io['q']


def receipt(log):
    token, = re.findall(rb'v6 receipt=([0-9a-f]+)', log)
    return bytes.fromhex(token.decode())


def check(disk, boot, plan, image, token, expected):
    assert not any(power['valid'](page(image, n)) for n in plan.slots)
    assert token[32:48].hex() == plan.op
    # The original guest is gone. Carry only its reported receipt into
    # another initramfs and expose the entire disk read-only.
    Path('edge-receipt').write_text(token.hex()+'\n')
    with open('initrd-boundary', 'wb') as out, open('initrd', 'rb') as src:
        shutil.copyfileobj(src, out)
        sp.run(['cpio', '--quiet', '-o', '-H', 'newc', '--owner=0:0'],
               input=b'edge-receipt\n', stdout=out, check=True)
    disk.write_bytes(image)
    log = boot('boundary', plan.op)
    assert disk.read_bytes() == image
    if expected.startswith('boundary residue'):
        assert b'guest boundary exit=1' in log and b'v6 boundary=' not in log
        assert expected.encode() in log, log[-1000:]
    else:
        assert b'guest boundary exit=0' in log and b'v6 boundary='+expected.encode() in log


class First(io['ErrorDisk']):
    def authorize(self, fd, n, data):
        assert power['valid'](data) and io['phase'](data) == 'Init'
        assert n == q(data, 104)+1 and q(data, 16) == 1
        self.writes.add(n)


def first(cmd, disk, boot, plan, source, kind):
    n = min(plan.slots)+1
    fault = First(plan, {n}, n, kind)
    damaged = io['inject'](cmd, fault, 'prepare', source)
    token = receipt(fault.log)
    init = token[:B]
    assert power['valid'](init) and q(init, 104)+1 == n
    assert init[8:12] == b'\x06\x00\x00\x00' and init[2952:4064] == bytes(1112)
    assert page(source, n) == b'\xa5'*B
    fresh = copy(plan)
    fresh.op = init[32:48].hex()
    io['check_failure'](source, damaged, fault, lambda _: init)
    if kind in ('write-late', 'flush-late'):
        assert io['control'](fresh, damaged) == (init, 1)
        repair = io['RepairDisk'](fresh, q(init, 112)+1, init)
        result, writes = power['exercise'](cmd, fresh, 'cancel', damaged, disk=repair)
        assert repair.repaired and writes == fresh.slots | fresh.fixed
        expected = bytearray(source)
        for x in writes:
            expected[pos(x):pos(x+1)] = power['ZERO']
        assert result == expected
        status = 'cancelled'
    else:
        status = 'TornFirst' if kind == 'partial' else 'Start'
        check(disk, boot, fresh, damaged, token, status)
        if kind == 'partial':
            retry_erase(cmd, disk, boot, fresh, damaged, token, n, init=True)
            status = f'cancelled slot={n} retry=none'
    print(f'EIO boundary INIT {kind} result={status}', flush=True)


class Erase(io['ErrorDisk']):
    expected = power['ZERO']

    def authorize(self, fd, n, data):
        assert n == self.target and data == self.expected
        self.writes.add(n)


def retry_erase(cmd, disk, boot, plan, damaged, token, n, *, init=False):
    # A second EIO can leave the same tail, a shorter one or a clean disk.
    # Boot once per distinct persistent image, with no surviving disk cache.
    tails = set()
    action = 'cancel-boundary' if init else 'finish-boundary'
    status = 'Start' if init else 'FinishFixedOnly(1)'
    prefix = token[:512] + bytes(B-512)
    expected = bytearray(damaged)
    expected[pos(n):pos(n+1)] = power['ZERO']
    for kind in io['KINDS']:
        fault = Erase(plan, {n}, n, kind)
        if init:
            fault.expected = prefix
        after = io['inject'](cmd, fault, action, damaged)
        assert b'v6 boundary=' not in fault.log and fault.writes == {n}
        io['check_failure'](damaged, after, fault, lambda _: fault.expected)
        print(f'EIO {action} {kind} slot={n}', flush=True)
        tail = page(after, n)
        if tail in tails:
            continue
        tails.add(tail)
        if tail == power['ZERO']:
            check(disk, boot, plan, after, token, status)
        else:
            stage = 'finish'
            if init:
                assert tail[:512] == token[:512]
                stage = 'cancel-prefix' if tail == prefix else 'cancel-first'
                if kind == 'partial':
                    check(disk, boot, plan, after, token, 'TornFirst')
            disk.write_bytes(after)
            log = boot(stage, plan.op)
            assert f'guest {stage} complete'.encode() in log
            assert re.findall(b'v6 boundary='+re.escape(status.encode())+rb' erased_slot=(\w+)', log) == [
                str(n).encode(), b'none']
        repaired = disk.read_bytes()
        assert repaired == expected
        if init:
            power['verify_ext4'](repaired, True)
        else:
            power['verify'](plan, repaired, False)
    assert len(tails) == 3
    if init:
        # Only one changed sector remains. Lose the final FLUSH on either
        # side of persistence. No other block or byte may have changed.
        staged = bytearray(damaged)
        staged[pos(n):pos(n+1)] = prefix
        for kind in ('flush', 'flush-late'):
            fault = Erase(plan, {n}, n, kind)
            after = io['inject'](cmd, fault, action, staged)
            assert b'v6 boundary=' not in fault.log and fault.writes == {n}
            assert after == (staged if kind == 'flush' else expected)
            check(disk, boot, plan, after, token, 'TornFirst' if kind == 'flush' else 'Start')
            print(f'EIO cancel-boundary final {kind} slot={n}', flush=True)


def last(cmd, disk, boot, plan, image, kind):
    h, copies = io['control'](plan, image)
    assert copies == 2 and io['phase'](h) == 'Release'
    fault = io['ReleaseDisk'](plan, image, h, kind, last=True)
    damaged = io['inject'](cmd, fault, 'resume', image)
    token = receipt(fault.log)
    assert token[:B] == h and token[B:B+8] == b'E4GRFIX6'
    n = fault.target
    before = bytearray(plan.commit)
    before[pos(n):pos(n+1)] = h
    io['check_failure'](before, damaged, fault, lambda _: power['ZERO'])
    if kind in ('write', 'flush'):
        assert io['control'](plan, damaged) == (h, 1)
        repair = io['RepairDisk'](plan, q(h, 104)+q(h, 16)%2, h)
        result, writes = power['exercise'](cmd, plan, 'resume', damaged, disk=repair)
        assert repair.repaired and writes == plan.slots
        power['verify'](plan, result, False)
        status = 'resumed'
    else:
        status = f'boundary residue at block {n}' if kind == 'partial' else 'FinishFixedOnly(1)'
        check(disk, boot, plan, damaged, token, status)
        if kind == 'partial':
            retry_erase(cmd, disk, boot, plan, damaged, token, n)
            status = f'finished slot={n} retry=none'
        else:
            power['verify'](plan, damaged, False)
    print(f'EIO boundary RELEASE {kind} result={status}', flush=True)


def run(cmd, disk, boot, prefix, src, tail, compare_preview):
    def seed(stage):
        nonlocal source
        source = disk.read_bytes()
        return boot(stage)

    source = None
    plan, prepared = power['seed'](disk, seed, prefix, src, tail, compare_preview)
    case = os.environ['E4GR_V6_CASE']
    assert case in ('all', 'init', 'release')
    done = 0
    if case in ('all', 'init'):
        for kind in io['KINDS']:
            first(cmd, disk, boot, plan, source, kind)
            done += 1
        done += len(io['KINDS']) + 2  # tail, then final sector
    if case in ('all', 'release'):
        trace = io['Reference'](plan)
        clean, _ = power['exercise'](cmd, plan, 'apply', prepared, disk=trace)
        power['verify'](plan, clean, False)
        for kind in io['KINDS']:
            last(cmd, disk, boot, plan, trace.starts['Release'], kind)
            done += 1
        done += len(io['KINDS'])  # failures in finish-boundary itself
    print(f'v6 boundary errors OK: {done} failures with cold checks', flush=True)
