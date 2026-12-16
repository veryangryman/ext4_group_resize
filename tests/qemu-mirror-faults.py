# SPDX-License-Identifier: GPL-2.0-only
"""Fail a specific logical mirror append on the third virtio disk."""
import errno
import os
from pathlib import Path
import runpy
from struct import unpack_from

suite = Path(__file__).parent
nbd = runpy.run_path(suite/'qemu-disk.py')
decode_plan = runpy.run_path(suite/'qemu-apply.py')['decode_plan']
cleanup_schedule = runpy.run_path(suite/'qemu-commit.py')['cleanup_schedule']
media = Path('mirror.raw')
faults = ('write', 'flush', 'flush-late')


class MirrorDisk(nbd['Server']):
    """Expose unflushed ext4 writes to reads but discard them on power loss."""
    def __init__(self, record, fault):
        self.path = media
        self.record = record
        self.fault = fault
        self.pending = []
        self.trigger = None
        self.failed = False

    def select(self, data, offset):
        # A partial final filesystem block can be rewritten with several
        # record prefixes. Select by the enclosed v5 state, never by LBA.
        pos = data.find(b'E4GRMIR1')
        while pos >= 0:
            if data[pos+24:pos+32] == b'E4GRJNL5' and pos+80 <= len(data):
                event, = unpack_from('<Q', data, pos+8)
                if (event, *unpack_from('<IIQQ', data, pos+40)) == self.record:
                    self.trigger = offset+pos, data[pos:pos+80]
                    return
            pos = data.find(b'E4GRMIR1', pos+1)

    def persist(self, file):
        for pos, data in self.pending:
            assert os.pwrite(file, data, pos) == len(data)
        self.pending.clear()
        os.fdatasync(file)

    def process(self, file, cmd, offset, size, data):
        if cmd == nbd['READ']:
            buf = bytearray(os.pread(file, size, offset))
            assert len(buf) == size
            for pos, chunk in self.pending:
                lo, hi = max(offset, pos), min(offset+size, pos+len(chunk))
                if lo < hi:
                    buf[lo-offset:hi-offset] = chunk[lo-pos:hi-pos]
            return 0, buf
        if self.failed:
            return errno.EIO, b''
        if cmd == nbd['WRITE']:
            if self.trigger is None:
                self.select(data, offset)
            if self.trigger is not None and self.fault == 'write':
                self.failed = True
            else:
                self.pending.append((offset, data))
        else:
            assert cmd == nbd['FLUSH'] and not offset and not size
            if self.trigger is None or self.fault == 'flush-late':
                self.persist(file)
            self.failed = self.trigger is not None
        return (errno.EIO if self.failed else 0), b''

    def check(self):
        assert self.failed and self.trigger is not None, (self.record, self.fault)
        pos, prefix = self.trigger
        with media.open('rb') as f:
            f.seek(pos)
            assert (f.read(len(prefix)) == prefix) == (self.fault == 'flush-late')
        print(f'CLI mirror EIO: {self.record} {self.fault} at byte {pos} OK', flush=True)


def exercise(disk, start, source, used, fixture, invoke, plan, verify, contents, reopen=None):
    B, run, block, seal = (fixture[k] for k in ('B', 'run', 'block', 'seal'))
    assert reopen is None or reopen in faults
    cases = (reopen,) if reopen else faults
    probe = runpy.run_path(suite/'qemu-mirror-reopen.py')['Reopen'] if reopen else None

    def fs(raw):
        return raw[start:start+len(source)]

    def fail(action, record, fault, *args, **kwargs):
        audit = probe(fixture, record, fault) if probe else None
        dev = MirrorDisk(record, fault)
        error = b'image already cleaned, journal mirror receipt:' if record[0] == 3 else b'journal mirror:'
        with dev.connect() as backend:
            invoke(action, *args, replay=True, mirror=True, mirror_backend=backend,
                   refusal=error, **kwargs)
        dev.check()
        image = fs(disk.read_bytes())
        if audit:
            audit.probe(invoke, image, args[0] if args else '-')
        return image, audit

    runpy.run_path(suite/'qemu-cli-mirror.py')['create_media'](run)
    empty = media.read_bytes()
    for fault in cases:
        media.write_bytes(empty)
        _, seed = fail('prepare', (1, 1, 0, 1, 0), fault, unchanged=True)
    if not seed or seed.raw is not None:
        if seed:
            # Never overwrite an existing orphan, even an empty one.
            invoke('prepare', replay=True, mirror=True, unchanged=True,
                   refusal=b'journal mirror: File exists')
            assert seed.read() == seed.raw
        media.write_bytes(empty)
    # If the directory entry was lost, retry directly on the recovered FS.
    op, areas = invoke('prepare', replay=True, mirror=True, phase=2, completed_checks=1,
                       check=b'paused PREPARED')
    prepared, prepared_log = disk.read_bytes(), media.read_bytes()
    slots, groups, redo, undo = decode_plan(source, fs(prepared), used, areas, fixture, plan, 64)
    assert set(redo) == undo

    def command(action, **kwargs):
        invoke(action, op, areas, replay=True, **kwargs)

    def pair(seq):
        return [{s+seq%2} for s in slots]

    def check_pair(image, record):
        _, phase, step, seq, progress = record
        h = block(image, slots[0]+seq%2)
        assert h == seal(h) == block(image, slots[1]+seq%2)
        assert unpack_from('<IIQQ', h, 16) == (phase, step, seq, progress)
        assert h[40:56].hex() == op
        command('status', check=[f' seq={seq} hash='.encode(),
                f'phase={phase} progress={progress} cleanup={step} copies=2 '.encode()])
        return h

    # Reference disks come from an uninterrupted mirrored execution.
    command('apply', mirror=True, phase=4, targets=redo, writes=undo, completed_checks=1,
            check=b'paused VERIFIED')
    verified, verified_log = disk.read_bytes(), media.read_bytes()
    h, (a, b, c, d), _, _, erase, tail = cleanup_schedule(fs(verified), fixture, slots, areas)
    seq, = unpack_from('<Q', h, 24)
    assert seq == 4+len(groups)+2
    cleanup = erase+[{c}, {d}]+tail
    command('commit', mirror=True, targets=redo, writes=set(), expected=areas,
            barriers=[{a}, {b}]+cleanup, check=b'cleaned phase=6')
    clean = disk.read_bytes()
    verify(Path('clean.img'), 64, contents)

    first = groups[0]
    for fault in cases:
        disk.write_bytes(prepared)
        media.write_bytes(prepared_log)
        record = (2, 3, 0, 6, 1)
        partial, audit = fail('apply', record, fault, op, areas, phase=3, writes=first,
                              targets={n: redo[n] for n in first}, barriers=pair(5)+[first]+pair(6))
        current = check_pair(partial, record)
        if fault == 'flush':
            command('rollback', mirror=bool(audit), targets={}, writes=undo, expected=areas | undo,
                    completed_checks=2, check=b'cleaned phase=7')
            verify(Path('clean.img'), 512, contents)
        else:
            command('resume', mirror=bool(audit), phase=4, targets=redo, writes=undo-first,
                    completed_checks=1, check=b'paused VERIFIED')
            command('commit', mirror=bool(audit), targets=redo, writes=set(), expected=areas, check=b'cleaned phase=6')
            assert disk.read_bytes() == clean
        if audit:
            audit.finished(current, op, 7 if fault == 'flush' else 6)

    for fault in cases:
        disk.write_bytes(verified)
        media.write_bytes(verified_log)
        record = (2, 6, 1, seq+1, 0)
        committed, audit = fail('commit', record, fault, op, areas, phase=6, targets=redo,
                                writes=set(), barriers=[{a}, {b}])
        current = check_pair(committed, record)
        command('rollback', mirror=bool(audit), refusal=b'already COMMITTED: resume cleanup')
        command('resume', mirror=bool(audit), targets=redo, writes=set(), expected=areas, barriers=cleanup,
                completed_checks=2, check=b'cleaned phase=6')
        assert disk.read_bytes() == clean
        if audit:
            audit.finished(current, op, 6)

    for fault in cases:
        disk.write_bytes(verified)
        media.write_bytes(verified_log)
        _, audit = fail('commit', (3, 6, 2, seq+2, 0), fault, op, areas, targets=redo, writes=set(),
                        expected=areas, barriers=[{a}, {b}]+cleanup)
        assert disk.read_bytes() == clean
        command('status', check=b'journal=not_found')
        if audit:
            command('resume', mirror=True, refusal=b'no verified header')
            assert audit.read() == audit.raw
    print('CLI mirror faults: seed, progress, irreversible commit and clean receipt OK', flush=True)
