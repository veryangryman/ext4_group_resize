# SPDX-License-Identifier: GPL-2.0-only
"""Write and barrier faults while building the two-packet v6 journal."""
from copy import copy
import os
from pathlib import Path
import re
import runpy

io = runpy.run_path(Path(__file__).with_name('qemu-v6-io-errors.py'))
power, PowerDisk, ErrorDisk = io['power'], io['PowerDisk'], io['ErrorDisk']
B, pos, page, q = io['B'], io['pos'], io['page'], io['q']
phase, latest, control = io['phase'], io['latest'], io['control']
FLUSH = io['FLUSH']
STEPS = ('fixed', 'pairs', 'data', 'primary')


class Trace(PowerDisk):
    """Record the durable input and pending bytes of each non-control FLUSH."""
    def __init__(self, free):
        super().__init__(None, None)
        self.free = free
        self.slots = set()
        self.batches = []

    def authorize(self, fd, n, data):
        assert n in self.free
        if not self.slots:
            assert power['valid'](data) and phase(data) == 'Init'
            self.slots = {q(data, i)+j for i in (104, 112) for j in range(2)}
        if n in self.slots:
            assert power['valid'](data)
        else:
            h, copies = latest(os.pread(fd, B, pos(x)) for x in self.slots)
            assert copies == 2 and phase(h) in ('Init', 'Planning')

    def process(self, fd, cmd, offset, size, data):
        if cmd == FLUSH and self.cache:
            if self.slots.intersection(self.cache):
                assert len(self.cache) == 1
            else:
                image = os.pread(fd, os.fstat(fd).st_size, 0)
                self.batches.append((image, {n: bytes(p) for n, p in self.cache.items()}))
        return super().process(fd, cmd, offset, size, data)


def layout(plan, batches, prepared):
    # Independently derive the three packets from MAP. X alternates,
    # ROWS carries up to 42 entries per page, and block 0 travels alone.
    x, pairs, rows, redo, undo, pairs1, rows1, redo1, undo1 = plan.streams
    assert len(x) == 2 and len(redo) == len(undo) == 54 and len(rows) == 3
    assert len(pairs) == 1
    ready, _ = control(plan, prepared)
    assert len(batches) == len(STEPS)
    init, copies = control(plan, batches[0][0])
    assert phase(init) == 'Init' and copies == 2
    fixed = [q(init, i) for i in range(144, 208, 16)]
    assert all(q(init, i) == 1 for i in range(152, 216, 16))
    groups = [set(fixed), {x[1], *pairs, *pairs1},
              {x[0], *(n for s in (rows, rows1, redo, redo1, undo, undo1) for n in s[:-1])},
              {x[1], rows[-1], rows1[-1], redo[-1], redo1[-1], undo[-1], undo1[-1]}]
    assert set.union(*groups[1:]) == plan.body
    for i, ((image, pending), group) in enumerate(zip(batches, groups, strict=True)):
        assert pending.keys() == group and group <= plan.journal
        if i:
            h, copies = control(plan, image)
            assert copies == 2 and phase(h) == 'Planning' and q(h, 688) == i-1
            assert q(h, 600) == (53 if i == 3 else 0)
            assert q(h, 616) == (0 if i == 1 else q(ready, 616))
            # The persisted grant must cover every pending page. Neither
            # sealed copy of any earlier packet may be overwritten.
            writable = set()
            for stream, blocks in enumerate(plan.streams):
                kind = stream if stream < 5 else stream - 4
                high, sealed = q(h, 488+24*kind), q(h, 496+24*kind)
                assert sealed <= high <= len(blocks)
                writable.update(blocks[sealed:high])
            assert group <= writable
    return fixed, [fixed[0], pairs1[0], redo[0], undo1[-1]]


class Install(ErrorDisk):
    """Each fresh prepare generates new identities. Accept only two INIT writes first."""
    def __init__(self, plan, group, target, kind):
        super().__init__(plan, group, target, kind)
        self.init = None
        self.headers = 0

    def authorize(self, fd, n, data):
        if self.headers < 2:
            assert power['valid'](data) and phase(data) == 'Init' and q(data, 16) == 1
            assert n == q(data, 104+8*self.headers)+1 and n in self.plan.slots
            if self.init is None:
                self.init = bytes(data)
            assert data == self.init
        else:
            assert n in self.group
            self.writes.add(n)

    def process(self, fd, cmd, offset, size, data):
        if self.headers == 2:
            return super().process(fd, cmd, offset, size, data)
        publish = cmd == FLUSH and bool(self.cache)
        if publish:
            assert len(self.cache) == 1
        result = PowerDisk.process(self, fd, cmd, offset, size, data)
        if publish:
            self.headers += 1
        return result


def install_trial(cmd, plan, source, fixed, kind):
    disk = Install(plan, set(fixed), fixed[0], kind)
    damaged = io['inject'](cmd, disk, 'prepare', source)
    # The CLI emitted the full INIT receipt before its first write.
    receipt, = re.findall(rb'v6 receipt=([0-9a-f]+)', disk.log)
    receipt = bytes.fromhex(receipt.decode())
    assert len(receipt) == 3*B and receipt[:B] == disk.init
    assert control(plan, damaged) == (disk.init, 2)
    assert fixed == [q(disk.init, i) for i in range(144, 208, 16)]
    before = bytearray(source)
    for offset in (104, 112):
        n = q(disk.init, offset)+1
        before[pos(n):pos(n+1)] = disk.init
    objects = dict(zip(fixed, [receipt[B:2*B]]*2 + [receipt[2*B:]]*2, strict=True))
    io['check_failure'](before, damaged, disk, objects.__getitem__)
    current = copy(plan)
    current.op = disk.init[32:48].hex()
    result, writes = power['exercise'](cmd, current, 'cancel', damaged)
    assert writes == plan.slots | plan.fixed
    expected = bytearray(source)
    for n in writes:
        expected[pos(n):pos(n+1)] = power['ZERO']
    assert result == expected
    assert all(page(result, n) == page(source, n) for n in plan.body)
    print(f'EIO prepare fixed {kind} cancelled fixed={len(plan.fixed)} body_untouched=true', flush=True)


class PlanningFault(ErrorDisk):
    def __init__(self, plan, pending, target, kind):
        super().__init__(plan, set(pending), target, kind)
        self.pending = pending

    def authorize(self, fd, n, data):
        assert data == self.pending[n]
        self.writes.add(n)


class Continue(PowerDisk):
    def __init__(self, plan, remaining):
        super().__init__(plan, None)
        self.remaining = list(remaining)
        self.ready = None

    def authorize(self, fd, n, data):
        if self.ready is None and n not in self.plan.slots:
            assert self.remaining and data == self.remaining[0][n]
        else:
            super().authorize(fd, n, data)

    def process(self, fd, cmd, offset, size, data):
        pending = self.ready is None and cmd == FLUSH and bool(self.cache)
        if pending and not self.plan.slots.intersection(self.cache):
            assert self.cache == self.remaining.pop(0)
        result = super().process(fd, cmd, offset, size, data)
        if pending:
            h, copies = latest(os.pread(fd, B, pos(n)) for n in self.plan.slots)
            if phase(h) == 'Prepared' and copies == 2:
                assert not self.remaining
                self.ready = os.pread(fd, os.fstat(fd).st_size, 0)
        return result


def planning_trial(cmd, plan, prepared, batches, i, target, kind):
    image, pending = batches[i]
    disk = PlanningFault(plan, pending, target, kind)
    damaged = io['inject'](cmd, disk, 'resume', image)
    io['check_failure'](image, damaged, disk, pending.__getitem__)
    assert control(plan, damaged) == control(plan, image)
    recovery = Continue(plan, [pages for _, pages in batches[i:]])
    result, _ = power['exercise'](cmd, plan, 'resume', damaged, disk=recovery)
    # A fresh publication changes timestamps and control chain digests only.
    actual = bytearray(recovery.ready)
    h, copies = control(plan, actual)
    before, _ = control(plan, prepared)
    assert copies == 2 and h[:416] == before[:416] and h[448:704] == before[448:704]
    assert h[712:-32] == before[712:-32]
    for n in plan.slots:
        actual[pos(n):pos(n+1)] = page(prepared, n)
    assert actual == prepared
    power['verify'](plan, result, False)
    print(f'EIO prepare {STEPS[i]} {kind} pages={len(pending)} sealed={i-1} prepared=true', flush=True)


def run(cmd, disk, boot, prefix, src, tail, compare_preview):
    trace = Trace(power['free_blocks']())

    def record(stage):
        assert stage == 'seed'
        trace.source = disk.read_bytes()
        code, log, prepared = power['launch'](cmd, trace, 'prepare', trace.source, stage,
                                               lambda vm: vm.communicate(timeout=120)[0])
        assert code == 0 and b'guest failed' not in log and not trace.cache, log[-1500:]
        disk.write_bytes(prepared)
        return log

    plan, prepared = power['seed'](disk, record, prefix, src, tail, compare_preview)
    fixed, targets = layout(plan, trace.batches, prepared)
    case = os.environ['E4GR_V6_CASE']
    assert case in ('all', *STEPS)
    done = 0
    for i, name in enumerate(STEPS):
        if case in ('all', name):
            for kind in io['KINDS']:
                if i:
                    planning_trial(cmd, plan, prepared, trace.batches, i, targets[i], kind)
                else:
                    install_trial(cmd, plan, trace.source, fixed, kind)
                done += 1
    print(f'v6 prepare errors OK: {done} failures, {done} cold recoveries', flush=True)
