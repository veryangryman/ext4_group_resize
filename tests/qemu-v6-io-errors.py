# SPDX-License-Identifier: GPL-2.0-only
"""Report EIO to the unmodified converter, then discard the virtual disk cache."""
import errno
import os
from pathlib import Path
import re
import runpy
import select
import signal
import struct
import time

power = runpy.run_path(Path(__file__).with_name('qemu-v6-power.py'))
PowerDisk = power['PowerDisk']
B, BASE, SECTOR = power['B'], power['BASE'], power['SECTOR']
pos, page, q = power['pos'], power['page'], power['q']
latest, phase = power['latest'], power['phase']
WRITE, FLUSH = power['nbd']['WRITE'], power['nbd']['FLUSH']
KINDS = ('write', 'partial', 'write-late', 'flush', 'flush-late')


def control(plan, image):
    return latest(page(image, n) for n in plan.slots)


def packets(plan):
    return [plan.redo.keys() - {0}, {0}]


class Reference(PowerDisk):
    """Snapshot successful publications, never the unflushed guest view."""
    def __init__(self, plan):
        super().__init__(plan, None)
        self.starts = {}

    def process(self, fd, cmd, offset, size, data):
        control_write = cmd == FLUSH and self.plan.slots.intersection(self.cache)
        result = super().process(fd, cmd, offset, size, data)
        if control_write:
            records = [os.pread(fd, B, pos(n)) for n in self.plan.slots]
            if not any(map(power['valid'], records)):
                return result
            h, copies = latest(records)
            state = phase(h)
            if copies == 2 and os.environ['E4GR_V6_SUITE'] in ('cleanup-errors', 'boundary-errors'):
                if ((state == 'EraseBody' and q(h, 664) == 0) or state == 'EraseFixed'
                        or (state == 'Release' and records.count(power['ZERO']) == 2)):
                    assert state not in self.starts
                    self.starts[state] = os.pread(fd, os.fstat(fd).st_size, 0)
            if copies == 2 and state in ('Applying', 'Rollback', 'Verified'):
                step = q(h, 640 if state == 'Rollback' else 632)
                if state == 'Verified' or step < 2:
                    key = (state, step)
                    assert key not in self.starts
                    raw = os.pread(fd, os.fstat(fd).st_size, 0)
                    assert control(self.plan, raw) == (h, 2)
                    self.starts[key] = raw
        return result


class ErrorDisk(PowerDisk):
    def __init__(self, plan, group, target, kind):
        super().__init__(plan, None)
        self.group = group
        self.target = target
        self.kind = kind
        self.errors = 0

    def process(self, fd, cmd, offset, size, data):
        if cmd == WRITE:
            touched = set(range((offset-BASE)//B, (offset+size-BASE+B-1)//B))
            assert touched and touched <= self.group, ('write outside open packet', touched)
        # Guest writeback may retry I/O. Never let a later FLUSH turn an
        # early failure into a successful persistence event.
        if self.hit and cmd in (WRITE, FLUSH):
            self.errors += 1
            return errno.EIO, b''
        if cmd == FLUSH and self.cache:
            assert self.cache.keys() == self.group and self.writes == self.group
            assert self.kind in ('flush', 'flush-late')
            if self.kind == 'flush-late':
                super().process(fd, cmd, offset, size, data)
            self.hit = True
        else:
            result = super().process(fd, cmd, offset, size, data)
            if cmd != WRITE or self.target not in self.writes or self.kind.startswith('flush'):
                return result
            # authorize() has validated the complete page, including any
            # sectors delivered by earlier SCSI requests.
            n = self.target
            new = self.cache[n]
            old = os.pread(fd, B, pos(n))
            assert len(power['changed'](old, new)) >= 2
            if self.kind == 'partial':
                at = power['changed'](old, new)[0]
                assert os.pwrite(fd, new[at:at+SECTOR], pos(n)+at) == SECTOR
            elif self.kind == 'write-late':
                assert os.pwrite(fd, new, pos(n)) == B
            else:
                assert self.kind == 'write'
            os.fdatasync(fd)
            self.hit = True
        self.errors += 1
        return errno.EIO, b''


def wait_error(vm):
    log = bytearray()
    deadline = time.monotonic() + 120
    while not re.search(rb'guest fault exit=\d+\r?\n', log):
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not select.select([vm.stdout], [], [], remaining)[0]:
            raise TimeoutError(log[-1800:])
        data = os.read(vm.stdout.fileno(), 8192)
        assert data, log[-1800:]
        log.extend(data)
    vm.kill()
    return log


def inject(cmd, disk, verb, image):
    code, log, damaged = power['launch'](cmd, disk, verb, image, 'fault', wait_error)
    assert disk.hit and code == -signal.SIGKILL, log[-1800:]
    assert re.search(rb'guest fault exit=1\r?\n', log) and b'os error 5' in log, log[-1800:]
    assert b'cleanup=complete' not in log and b'guest failed' not in log
    disk.log = log
    return damaged


def trial(cmd, plan, image, rollback, step, kind):
    state = 'Rollback' if rollback else 'Applying'
    h, copies = control(plan, image)
    assert copies == 2 and phase(h) == state
    assert (q(h, 632), q(h, 640), q(h, 648)) == ((2, step, 2) if rollback else (step, 0, 0))
    disk = ErrorDisk(plan, packets(plan)[step], 0 if step else plan.target, kind)
    damaged = inject(cmd, disk, 'resume', image)
    # Build the expected durable bytes from the authenticated plan and
    # starting snapshot. Include both generations of both control pairs.
    expected = bytearray(image)
    table = plan.undo if rollback else plan.redo
    n = disk.target
    if kind == 'partial':
        at = power['changed'](page(image, n), table[n])[0]
        expected[pos(n)+at:pos(n)+at+SECTOR] = table[n][at:at+SECTOR]
        assert page(damaged, n) not in (page(image, n), table[n])
    elif kind in ('write-late', 'flush-late'):
        for x in ({n} if kind == 'write-late' else disk.group):
            expected[pos(x):pos(x+1)] = table[x]
    assert damaged == expected and control(plan, damaged) == (h, 2)
    print(f'EIO {state} {kind} packet={step} target={n} responses={disk.errors} '
          f'durable_changed={damaged != image} progress=unchanged', flush=True)
    recovered, writes = power['exercise'](cmd, plan, 'resume', damaged)
    assert writes - plan.journal == set.union(*packets(plan)[step:])
    power['verify'](plan, recovered, rollback)


class CommitDisk(ErrorDisk):
    """Allow the first slot its own barrier when failing the second."""
    def __init__(self, plan, verified, side, kind):
        self.old, copies = control(plan, verified)
        assert phase(self.old) == 'Verified' and copies == 2
        self.slots = [q(self.old, i)+(q(self.old, 16)+1) % 2 for i in (104, 112)]
        target = self.slots[side]
        super().__init__(plan, {target}, target, kind)
        self.first_pending = side == 1
        self.decision = None

    def authorize(self, fd, n, data):
        super().authorize(fd, n, data)
        assert n == (self.slots[0] if self.first_pending else self.target)
        expected = bytearray(self.old)
        struct.pack_into('<QII', expected, 16, q(self.old, 16)+1, 7, 1)
        expected[416:448] = self.old[-32:]
        expected[704:712] = data[704:712]  # publication time
        assert q(data, 704) and data[:-32] == expected[:-32] and power['valid'](data)
        if self.decision is None:
            self.decision = bytes(data)
        assert data == self.decision
        if not self.first_pending:
            self.writes.add(n)

    def process(self, fd, cmd, offset, size, data):
        if not self.first_pending:
            return super().process(fd, cmd, offset, size, data)
        if cmd == WRITE:
            assert pos(self.slots[0]) <= offset < offset+size <= pos(self.slots[0]+1)
        publish = cmd == FLUSH and bool(self.cache)
        result = PowerDisk.process(self, fd, cmd, offset, size, data)
        if publish:
            assert os.pread(fd, B, pos(self.slots[0])) == self.decision
            self.first_pending = False
        return result


class RepairDisk(PowerDisk):
    def __init__(self, plan, missing, decision):
        super().__init__(plan, None)
        self.missing = missing
        self.decision = decision
        self.repaired = False

    def process(self, fd, cmd, offset, size, data):
        if not self.repaired and cmd == WRITE:
            assert pos(self.missing) <= offset < offset+size <= pos(self.missing+1)
        repair = not self.repaired and cmd == FLUSH and bool(self.cache)
        result = super().process(fd, cmd, offset, size, data)
        if repair:
            assert latest(os.pread(fd, B, pos(n)) for n in self.plan.slots) == (self.decision, 2)
            self.repaired = True
        return result


def commit_trial(cmd, plan, verified, side, kind):
    disk = CommitDisk(plan, verified, side, kind)
    damaged = inject(cmd, disk, 'commit', verified)
    count = side + int(kind in ('write-late', 'flush-late'))
    expected = bytearray(verified)
    for n in disk.slots[:count]:
        expected[pos(n):pos(n+1)] = disk.decision
    if kind == 'partial':
        at = pos(disk.target)
        expected[at:at+SECTOR] = disk.decision[:SECTOR]
        assert not power['valid'](page(damaged, disk.target))
    assert damaged == expected
    assert control(plan, damaged) == ((disk.decision, count) if count else (disk.old, 2))
    print(f'EIO commit slot={side} {kind} committed_copies={count} responses={disk.errors}', flush=True)
    repair = RepairDisk(plan, disk.slots[1], disk.decision) if count == 1 else None
    verb = 'resume' if count else 'rollback'
    recovered, writes = power['exercise'](cmd, plan, verb, damaged, disk=repair)
    assert repair is None or repair.repaired
    assert writes - plan.journal == (set() if count else set(plan.undo))
    power['verify'](plan, recovered, not count)


def check_failure(image, damaged, disk, expected_page):
    """Compare all bytes, including slots and ungranted free space."""
    expected = bytearray(image)
    n = disk.target
    new = expected_page(n)
    changes = power['changed'](page(image, n), new)
    assert len(changes) >= 2
    if disk.kind == 'partial':
        at = changes[0]
        expected[pos(n)+at:pos(n)+at+SECTOR] = new[at:at+SECTOR]
        assert page(damaged, n) not in (page(image, n), new)
    elif disk.kind in ('write-late', 'flush-late'):
        for x in ({n} if disk.kind == 'write-late' else disk.group):
            expected[pos(x):pos(x+1)] = expected_page(x)
    assert damaged == expected, (disk.kind, n)


class ReleaseDisk(ErrorDisk):
    """Resume repeats both inactive slot removals before retiring RELEASE."""
    def __init__(self, plan, image, h, kind, *, last=False):
        parity = q(h, 16) % 2
        target = q(h, 112 if last else 104) + parity
        super().__init__(plan, {target}, target, kind)
        self.prior = [q(h, i)+1-parity for i in (104, 112)]
        assert all(page(image, n) == power['ZERO'] for n in self.prior)
        if last:
            self.prior.append(q(h, 104)+parity)
        assert page(image, target) == h

    def process(self, fd, cmd, offset, size, data):
        if not self.prior:
            return super().process(fd, cmd, offset, size, data)
        n = self.prior[0]
        if cmd == WRITE:
            assert pos(n) <= offset < offset+size <= pos(n+1)
        barrier = cmd == FLUSH and bool(self.cache)
        result = PowerDisk.process(self, fd, cmd, offset, size, data)
        if barrier:
            assert self.writes == {n} and os.pread(fd, B, pos(n)) == power['ZERO']
            self.writes.clear()
            self.prior.pop(0)
        return result


def cleanup_trial(cmd, plan, image, rollback, state, kind):
    h, copies = control(plan, image)
    assert phase(h) == state and copies == 2
    assert struct.unpack_from('<I', h, 28)[0] == (2 if rollback else 1)
    assert q(h, 664) == (0 if state == 'EraseBody' else len(plan.body))
    if state == 'EraseBody':
        disk = ErrorDisk(plan, plan.body, plan.erase, kind)
    elif state == 'EraseFixed':
        disk = ErrorDisk(plan, plan.fixed, plan.spare, kind)
    else:
        assert state == 'Release'
        disk = ReleaseDisk(plan, image, h, kind)
    target = disk.target
    damaged = inject(cmd, disk, 'resume', image)
    check_failure(image, damaged, disk, lambda _: power['ZERO'])
    missing = state == 'Release' and kind in ('partial', 'write-late', 'flush-late')
    assert control(plan, damaged) == (h, 1 if missing else 2)
    print(f'EIO cleanup rollback={rollback} {state} {kind} copies={1 if missing else 2} '
          f'erased={q(h,664)} target={target}', flush=True)
    repair = RepairDisk(plan, target, h) if missing else None
    result, writes = power['exercise'](cmd, plan, 'resume', damaged, disk=repair)
    assert repair is None or repair.repaired
    remaining = set(plan.slots)
    if state != 'Release':
        remaining.update(plan.fixed)
    if state == 'EraseBody':
        remaining.update(plan.body)
    assert writes == remaining, (state, writes ^ remaining)
    power['verify'](plan, result, rollback)


def run(cmd, disk, boot, prefix, src, tail, compare_preview):
    plan, prepared = power['seed'](disk, boot, prefix, src, tail, compare_preview)
    def baseline(verb, start):
        reference = Reference(plan)
        clean, _ = power['exercise'](cmd, plan, verb, start, disk=reference)
        power['verify'](plan, clean, verb == 'rollback')
        return reference.starts

    assert KINDS and len(set(KINDS)) == len(KINDS)
    done = 0
    starts = baseline('apply', prepared)
    verified = starts.pop(('Verified', 2))
    if os.environ['E4GR_V6_SUITE'] == 'cleanup-errors':
        outcome = os.environ['E4GR_V6_CASE']
        assert outcome in ('all', 'commit', 'rollback')
        for rollback in (False, True):
            if outcome != 'all' and rollback != (outcome == 'rollback'):
                continue
            if rollback:
                starts = baseline('rollback', verified)
            for state in ('Release', 'EraseBody', 'EraseFixed'):
                for kind in KINDS:
                    cleanup_trial(cmd, plan, starts[state], rollback, state, kind)
                    done += 1
        print(f'v6 cleanup errors OK: {done} failures, {done} cold recoveries', flush=True)
        return
    if os.environ['E4GR_V6_SUITE'] == 'commit-errors':
        for side in (0, 1):
            for kind in KINDS:
                commit_trial(cmd, plan, verified, side, kind)
                done += 1
        print(f'v6 commit errors OK: {done} failures, {done} cold recoveries', flush=True)
        return
    starts.update(baseline('rollback', verified))
    for rollback in (False, True):
        state = 'Rollback' if rollback else 'Applying'
        for step in (0, 1):
            image = starts.pop((state, step))
            for kind in KINDS:
                trial(cmd, plan, image, rollback, step, kind)
                done += 1
    assert not starts
    print(f'v6 I/O errors OK: {done} failures, {done} cold recoveries, 2 uninterrupted controls', flush=True)
