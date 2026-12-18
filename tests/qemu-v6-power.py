# SPDX-License-Identifier: GPL-2.0-only
"""Power cuts at the virtual disk, without hooks in the guest binary."""
from hashlib import sha256
import os
from pathlib import Path
import re
import runpy
import signal
import struct
import subprocess as sp

nbd = runpy.run_path(Path(__file__).with_name('qemu-disk.py'))
B, SECTOR = 4096, 512
ZERO = bytes(B)
BASE = 1 << 20
PHASE = {1: 'Init', 2: 'Planning', 3: 'Prepared', 4: 'Applying', 5: 'Verified', 6: 'Rollback',
         7: 'Committed', 8: 'RolledBack', 9: 'Cancelled', 10: 'EraseBody', 11: 'EraseFixed', 12: 'Release'}


def pos(block):
    return BASE + block * B


def page(image, block):
    return image[pos(block):pos(block+1)]


def q(data, at):
    return struct.unpack_from('<Q', data, at)[0]


def valid(h):
    return h[:8] == b'E4GRJNL6' and h[-32:] == sha256(b'E4GR/v6/control\0'+h[:-32]).digest()


def phase(h):
    return PHASE[struct.unpack_from('<I', h, 24)[0]]


def latest(records):
    good = [h for h in records if valid(h)]
    h = max(good, key=lambda p: q(p, 16))
    assert all(p == h for p in good if q(p, 16) == q(h, 16))
    return h, good.count(h)


def changed(a, b):
    return [i for i in range(0, B, SECTOR) if a[i:i+SECTOR] != b[i:i+SECTOR]]


def free_blocks():
    # Use e2fsprogs' accounting, independent of the converter's ownership scan.
    info = sp.check_output(['dumpe2fs', 'source.img'], text=True)
    free = set()
    for group in re.findall(r'^  Free blocks: *(.*)$', info, re.M):
        for extent in group.split(', '):
            if extent:
                ends = list(map(int, extent.split('-')))
                free.update(range(ends[0], ends[-1]+1))
    assert len(free) == int(re.search(r'^Free blocks: +(\d+)', info, re.M)[1])
    return free


class Plan:
    """Decode this two-packet fixture once, before damaging any journal bytes."""
    def __init__(self, source, prepared, free, op):
        blocks = (len(source) - BASE)//B - 1
        self.slots = {n for n in range(blocks) if valid(page(prepared, n))}
        h, copies = latest(page(prepared, n) for n in self.slots)
        assert phase(h) == 'Prepared' and copies == 2 and h[32:48].hex() == op
        assert self.slots == {q(h, i)+j for i in (104, 112) for j in range(2)}
        assert q(h, 96) == blocks and q(h, 624) == 2 and q(h, 680) == 0
        self.op = op
        fixed = [range(q(h, i), q(h, i)+q(h, i+8)) for i in range(144, 224, 16)]
        self.fixed = set().union(*fixed)
        self.spare = fixed[4].start
        streams = [[] for _ in range(9)]
        for a, b in zip(fixed[0], fixed[1], strict=True):
            m = page(prepared, a)
            assert m == page(prepared, b) and m[:8] == b'E4GRMAP6'
            for i in range(struct.unpack_from('<I', m, 28)[0]):
                kind, logical, physical, length = struct.unpack_from('<4Q', m, 64+i*32)
                assert logical == len(streams[kind])
                streams[kind].extend(range(physical, physical+length))
        for i, stream in enumerate(streams):
            k = i if i < 5 else i-4
            cap, high, sealed = struct.unpack_from('<3Q', h, 480+24*k)
            # This fixture has no ungranted suffixes or replacement pages.
            assert cap == high == len(stream) and (not k or sealed == high)
            if i >= 5:
                for a, b in zip(streams[k], stream, strict=True):
                    assert page(prepared, a) == page(prepared, b)
        self.streams = streams
        self.body = set().union(*streams)
        self.journal = self.slots | self.fixed | self.body
        assert len(self.journal) == 4 + sum(map(len, fixed)) + sum(map(len, streams))
        assert self.journal <= free
        self.redo, self.undo = {}, {}
        for addr in streams[2]:
            rows = page(prepared, addr)
            assert rows[:8] == b'E4GRROW6'
            for i in range(struct.unpack_from('<I', rows, 28)[0]):
                row = rows[64+i*96:64+(i+1)*96]
                n, ordinal, rank = struct.unpack_from('<3Q', row)
                assert ordinal == len(self.redo) and n not in self.redo and n < blocks
                for kind, idx, table, digest in [(5, ordinal, self.redo, row[32:64]),
                                                 (6, rank, self.undo, row[64:96])]:
                    if idx == 2**64-1:
                        assert kind == 6 and n in free
                        continue
                    data = page(prepared, streams[kind-2][idx])
                    key = struct.pack('<I16sQQ', kind, h[32:48], ordinal, n)
                    assert sha256(b'E4GR/v6/block\0'+key+data).digest() == digest
                    table[n] = data
        assert (len(self.redo), len(self.undo)) == (q(h, 600), q(h, 608))
        # A shrink with all W protected makes the rollback comparison exact.
        assert self.redo.keys() == self.undo.keys()
        assert not self.journal.intersection(self.redo)
        assert list(self.redo)[-1] == 0 and 0 in self.undo
        assert all(page(source, n) == old for n, old in self.undo.items())
        assert len(changed(self.undo[0], self.redo[0])) >= 2
        self.target = next(n for n in self.undo if n and len(changed(self.undo[n], self.redo[n])) >= 2)
        self.erase = next(n for n in streams[3] if len(changed(page(prepared, n), ZERO)) >= 2)
        # Build the expected whole disk from the original, never from a resumed run.
        initial = bytearray(source)
        for n in self.journal:
            initial[pos(n):pos(n+1)] = page(prepared, n)
        assert initial == prepared, 'prepare wrote outside J'
        for n in self.journal:
            initial[pos(n):pos(n+1)] = ZERO
        self.rollback = bytes(initial)
        for n, data in self.redo.items():
            initial[pos(n):pos(n+1)] = data
        self.commit = bytes(initial)
        print(f'prepared W={len(self.redo)} U={len(self.undo)} body={len(self.body)} '
              f'fixed={len(self.fixed)} slots={len(self.slots)}', flush=True)

    def check(self, image, rollback):
        expected = self.rollback if rollback else self.commit
        if image != expected:
            assert len(image) == len(expected)
            offset = next(i for i in range(0, len(image), B) if image[i:i+B] != expected[i:i+B])
            raise AssertionError(f'whole disk mismatch at block {(offset-BASE)//B}')

    def selftest(self):
        for rollback, good in [(True, self.rollback), (False, self.commit)]:
            self.check(good, rollback)
            bad = bytearray(good)
            for offset in (440, pos(self.target), pos(self.erase), pos(self.spare),
                           pos(min(self.slots)), len(bad)-B):
                bad[offset] ^= 1
                try:
                    self.check(bad, rollback)
                except AssertionError:
                    pass
                else:
                    raise AssertionError(f'missed corruption at {offset}')
                bad[offset] ^= 1
        print('whole-disk oracle: 2 controls and 12 corruptions OK', flush=True)


class Cut(Exception):
    pass


class PowerDisk(nbd['Server']):
    """Acknowledge cached writes. Only FLUSH and the chosen sector survive SIGKILL."""
    def __init__(self, plan, cut):
        self.path = Path('fault.raw')
        self.plan = plan
        self.cut = cut
        self.cache = {}
        self.sectors = {}
        self.split = False
        self.hit = None
        self.writes = set()
        self.flushes = 0

    def serve(self, listener):
        try:
            super().serve(listener)
        except Cut:
            pass

    def authorize(self, fd, n, data):
        p = self.plan
        h, copies = latest(os.pread(fd, B, pos(x)) for x in p.slots)
        state = phase(h)
        if n in p.slots:
            if data != ZERO:
                assert valid(data) and data[32:48].hex() == p.op
                assert q(data, 16) in (q(h, 16), q(h, 16)+1)
                return
            assert state == 'Release'
        else:
            assert copies == 2, (state, copies, n)
            if state in ('Applying', 'Rollback'):
                forward = state == 'Applying'
                step = q(h, 632 if forward else 640)
                assert step in (0, 1) and (n == 0) == (step == 1)
                assert data == (p.redo if forward else p.undo)[n]
            elif state == 'EraseBody':
                assert n in p.body and data == ZERO
            elif state == 'EraseFixed':
                assert n in p.fixed and data == ZERO
            else:
                raise AssertionError((state, n))
        self.writes.add(n)
        if self.cut == (state, n) or (self.cut == 'release' and state == 'Release'
                                     and copies == 2 and os.pread(fd, B, pos(n)) == h):
            old = os.pread(fd, B, pos(n))
            diff = changed(old, data)
            assert len(diff) >= 2, (state, n, diff)
            at = diff[0]
            mixed = old[:at]+data[at:at+SECTOR]+old[at+SECTOR:]
            assert mixed != old and mixed != data
            assert os.pwrite(fd, data[at:at+SECTOR], pos(n)+at) == SECTOR
            os.fdatasync(fd)
            self.hit = (h, n, mixed)
            # Never acknowledge the intercepted request. All other pending
            # writes die with this server, including the rest of a merged I/O.
            self.vm.kill()
            raise Cut

    def process(self, fd, cmd, offset, size, data):
        if cmd == nbd['READ']:
            buf = bytearray(os.pread(fd, size, offset))
            assert len(buf) == size
            for n in range((offset-BASE)//B, (offset+size-BASE+B-1)//B):
                if n in self.cache:
                    lo, hi = max(offset, pos(n)), min(offset+size, pos(n+1))
                    buf[lo-offset:hi-offset] = self.cache[n][lo-pos(n):hi-pos(n)]
            return 0, bytes(buf)
        if cmd == nbd['FLUSH']:
            for n, block in self.cache.items():
                assert len(self.sectors[n]) == B//SECTOR, ('partial page at FLUSH', n, self.sectors[n])
                assert os.pwrite(fd, block, pos(n)) == B
            if self.cache:
                self.flushes += 1
            self.cache.clear()
            self.sectors.clear()
            os.fdatasync(fd)
            return 0, b''
        assert cmd == nbd['WRITE'] and offset % SECTOR == size % SECTOR == 0, (cmd, offset, size)
        assert BASE <= offset < offset+size <= os.fstat(fd).st_size-B
        if (offset % B or size % B) and not self.split:
            print(f'split WRITE offset={offset-BASE} size={size}', flush=True)
            self.split = True
        # A SCSI request can end part way through a page. Cache each
        # sector and check the assembled page before acknowledging its last part.
        for i in range(0, size, SECTOR):
            n, at = divmod(offset+i-BASE, B)
            if n not in self.cache:
                self.cache[n] = bytearray(os.pread(fd, B, pos(n)))
                self.sectors[n] = set()
            assert at not in self.sectors[n], ('repeated sector before FLUSH', n, at)
            self.sectors[n].add(at)
            self.cache[n][at:at+SECTOR] = data[i:i+SECTOR]
            if len(self.sectors[n]) == B//SECTOR:
                self.authorize(fd, n, self.cache[n])
        return 0, b''


def launch(cmd, disk, verb, image, stage, wait):
    plan = disk.plan
    disk.path.write_bytes(image)
    args = cmd.copy()
    args[args.index('-append')+1] += f' pass={stage} verb={verb}'
    if verb in ('finish-boundary', 'cancel-boundary'):
        args[args.index('-initrd')+1] = 'initrd-boundary'
        args[args.index('-append')+1] += f' saved={plan.op}'
    elif verb != 'prepare':
        h, _ = latest(page(image, n) for n in plan.slots)
        args[args.index('-append')+1] += f' saved={plan.op} phase={phase(h)}'
    with disk.connect() as addr:
        args[args.index('-drive')+1] = f'file={addr},format=raw,if=none,id=disk,cache=writeback'
        args[-1] += ',write-cache=on'
        with sp.Popen(args, stdout=sp.PIPE, stderr=sp.STDOUT) as vm:
            disk.vm = vm
            try:
                log = wait(vm)
            finally:
                if vm.poll() is None:
                    vm.kill()
    return vm.returncode, log, disk.path.read_bytes()


def exercise(cmd, plan, verb, image, cut=None, *, disk=None):
    if disk is None:
        disk = PowerDisk(plan, cut)
    code, log, result = launch(cmd, disk, verb, image, 'power', lambda vm: vm.communicate(timeout=120)[0])
    if cut is not None:
        assert code == -signal.SIGKILL and disk.hit, (cut, log[-1500:])
        before, n, mixed = disk.hit
        after, copies = latest(page(result, x) for x in plan.slots)
        assert before == after and copies == (1 if cut == 'release' else 2)
        assert page(result, n) == mixed
        print(f'SIGKILL {verb} {phase(after)} seq={q(after,16)} copies={copies} '
              f'applied={q(after,632)} restored={q(after,640)} erased={q(after,664)} '
              f'block={n} mixed=512/4096 flushes={disk.flushes}', flush=True)
    else:
        assert code == 0 and b'guest power complete' in log and not disk.cache, log[-1500:]
        assert b'guest failed' not in log and b'cleanup=complete' in log
        if phase(latest(page(image, n) for n in plan.slots)[0]) in (
                'Committed', 'EraseBody', 'EraseFixed', 'Release'):
            assert b'guest irreversible decision' in log, log[-1500:]
            assert b'command not permitted in current v6 phase' in log, log[-1500:]
    return result, disk.writes


def verify(plan, image, rollback):
    plan.check(image, rollback)
    verify_ext4(image, rollback)


def verify_ext4(image, rollback):
    fs = image[BASE:-B]
    ipg = struct.unpack_from('<I', fs, 1024+40)[0]
    assert ipg == (512 if rollback else 64)
    Path('final.img').write_bytes(fs)
    sp.run(['e2fsck', '-fn', 'final.img'], check=True)
    inodes = set()
    for name in ('/alias', '/parent/data'):
        assert sp.check_output(['debugfs', '-R', 'cat '+name, 'final.img']) == Path('payload').read_bytes()
        stat = sp.check_output(['debugfs', '-R', 'stat '+name, 'final.img'])
        inodes.add(re.search(rb'Inode: (\d+)', stat)[1])
    assert len(inodes) == 1
    print(f'whole disk, hardlink, payload, e2fsck OK ipg={ipg}', flush=True)


def seed(disk, boot, prefix, src, tail, compare_preview):
    assert __debug__ and Path.cwd() == Path('/tmp') and len(prefix) == BASE and len(tail) == B
    free = free_blocks()
    source = bytearray(prefix + src + tail)
    # Make missed cleanup observable even on untouched spare pages.
    for n in free:
        source[pos(n):pos(n+1)] = b'\xa5'*B
    disk.write_bytes(source)
    log = boot('seed')
    op = re.search(rb'guest prepared ([a-f0-9]{32})', log)[1].decode()
    prepared = disk.read_bytes()
    compare_preview(log, prepared)
    plan = Plan(source, prepared, free, op)
    plan.selftest()
    return plan, prepared


def run(cmd, disk, boot, prefix, src, tail, compare_preview):
    plan, prepared = seed(disk, boot, prefix, src, tail, compare_preview)

    def step(image, cut, verb='resume', required=(), *, progress=None):
        result, writes = exercise(cmd, plan, verb, image, cut)
        assert set(required) <= writes, ('missing replay', set(required)-writes)
        if cut is not None:
            # Independently verify counters from disk. The interrupted
            # operation must not be included in confirmed progress.
            header, _ = latest(page(result, x) for x in plan.slots)
            outcome = struct.unpack_from('<I', header, 28)[0]
            observed = (q(header, 632), q(header, 640), q(header, 664), outcome)
            assert observed == progress, (cut, observed, progress)
        return result

    # Positive control from the exact same PREPARED image.
    reference = step(prepared, None, 'apply', plan.redo.keys() | plan.journal)
    verify(plan, reference, False)
    first = step(prepared, ('Applying', plan.target), 'apply', progress=(0, 0, 0, 0))
    torn = step(first, ('Applying', 0), required=plan.redo.keys()-{0}, progress=(1, 0, 0, 0))
    assert page(torn, 0) not in (plan.redo[0], plan.undo[0])
    assert all(page(torn, n) == data for n, data in plan.redo.items() if n)
    del prepared, first

    # Fork exactly the same torn superblock into forward and reverse recovery.
    body = step(torn, ('EraseBody', plan.erase), required={0}, progress=(2, 0, 0, 1))
    cleared = (2, 0, len(plan.body), 1)
    fixed = step(body, ('EraseFixed', plan.spare), required=plan.body, progress=cleared)
    release = step(fixed, 'release', required=plan.fixed, progress=cleared)
    committed = step(release, None, required=plan.slots)
    assert committed == reference
    verify(plan, committed, False)
    del body, fixed, release, committed, reference

    reverse = step(torn, ('Rollback', plan.target), 'rollback', progress=(1, 0, 0, 0))
    assert page(reverse, 0) == page(torn, 0)
    body = step(reverse, ('EraseBody', plan.erase), required=plan.undo, progress=(1, 2, 0, 2))
    restored = step(body, None, required=plan.journal)
    verify(plan, restored, True)
    print('v6 power OK: 7 interrupted writes, 2 recovery directions, 1 uninterrupted control', flush=True)
