# SPDX-License-Identifier: GPL-2.0-only
"""Inject storage faults after a durable terminal decision on a disposable partition."""
from pathlib import Path
import runpy
from struct import unpack_from

faults = runpy.run_path(Path(__file__).with_name('qemu-cli-faults.py'))
cleanup_schedule = runpy.run_path(Path(__file__).with_name('qemu-commit.py'))['cleanup_schedule']
B = faults['B']
ZERO = bytes(B)


class CleanupDisk(faults['ReplayDisk']):
    """Only the two publications of step two may carry nonzero bytes."""

    def __init__(self, disk, start, length, kind, address, batches, pair):
        super().__init__(disk, start, length, kind, address, batches)
        self.pair = pair
        self.pages = []

    def process(self, file, cmd, offset, size, data):
        if cmd == faults['nbd']['WRITE']:
            if (offset-self.start)//B in self.pair:
                assert size == B and offset == self.start + self.pair[len(self.pages)]*B
                self.pages.append(data)
            else:
                assert not any(data)
        return super().process(file, cmd, offset, size, data)


def exercise(disk, start, source, used, fixture, invoke, inject, plan, verify, contents, *,
             scenario, target_ipg):
    forward = scenario.startswith('cli-commit-')
    phase, action = (6, 'resume') if forward else (7, 'rollback')

    def fs(raw):
        return raw[start:start+len(source)]

    op, areas = invoke('prepare', phase=2, replay=True, completed_checks=1, check=b'paused PREPARED')
    slots, groups, redo, undo = faults['decode_plan'](
        source, fs(disk.read_bytes()), used, areas, fixture, plan, target_ipg)
    assert set(redo) == undo
    targets = redo if forward else {}

    def run(verb, **kwargs):
        invoke(verb, op, areas, replay=True, **kwargs)
        return disk.read_bytes()

    verified = run('apply', phase=4, targets=redo, writes=undo, completed_checks=1,
                   check=b'paused VERIFIED')
    layout = cleanup_schedule(fs(verified), fixture, slots, areas)
    if scenario.endswith('-streams'):
        assert len(layout[4][1]) > 256
    verb = 'commit' if forward else 'rollback'
    writes = set() if forward else undo
    done = f'cleaned phase={phase}'.encode()
    clean = run(verb, targets=targets, writes=writes, completed_checks=2 if forward else 3, check=done)
    path = Path('control.img')
    path.write_bytes(fs(clean))
    verify(path, target_ipg if forward else 512, contents)
    assert fs(clean)[1128:1144] == source[1128:1144]

    # Undo first publishes ROLLBACK, then one generation per batch.
    seq = unpack_from('<Q', layout[0], 24)[0] + (1 if forward else 2+len(groups))
    disk.write_bytes(verified)
    initial = run(verb, phase=phase, targets=targets, writes=writes,
                  cut=2 if forward else 4+3*len(groups))
    check_cleanup(disk, start, fixture, run, inject, fs, op, slots, layout, initial, clean,
                  scenario=scenario, phase=phase, seq=seq, action=action, targets=targets)


def check_cleanup(disk, start, fixture, run, inject, fs, op, slots, layout, initial, clean,
                  *, scenario, phase, seq, action, targets):
    block, seal, replace = (fixture[k] for k in ('block', 'seal', 'replace'))
    header, _, streams, fixed, erase, _ = layout
    body = scenario.endswith('-streams')
    done = f'cleaned phase={phase}'.encode()
    a, b = (n+seq%2 for n in slots)
    c, d = (n+(seq+1)%2 for n in slots)
    tail = [{n} for n in fixed+[a,b,c,d]]
    step_two = [{c},{d}]

    def publication(page, step):
        assert page == seal(page) and page[:16] == header[:16]
        assert unpack_from('<IIQQ', page, 16) == (phase, step, seq+step-1, 0)
        assert page[40:3952] == header[40:3952] and page[3968:4064] == header[3968:4064]

    publication(block(fs(initial), a), 1)
    assert block(fs(initial), a) == block(fs(initial), b)
    if scenario.endswith('-maps'):
        # Test the same corrupt bytes on either side of the last use of the map.
        m0, m1 = unpack_from('<2Q', header, 112)
        offset = start//B

        def corrupt(raw, *addresses):
            return fixture['damage'](raw, *(offset+n for n in addresses))

        def status(step, copies):
            run('status', check=(f' seq={seq+step-1} hash='.encode(),
                f'phase={phase} progress=0 cleanup={step} copies={copies} '.encode(),
                b'deep_check=not_run'))

        def unreadable(raw, reason):
            disk.write_bytes(raw)
            dev = CleanupDisk(disk, start, len(fs(raw)), 'read', m0, [], ())
            assert inject(action, op, dev, reason) == fs(raw)
            assert dev.hits and not dev.attempted and dev.trace == [('read-error', m0)]*dev.hits
            return dev.read_sizes

        # Equal bytes do not authenticate either copy. Even the missing
        # decision header must not be restored without a valid step-one map.
        lost = corrupt(initial, m0, m1)
        invalid = block(lost, offset+m0)
        assert invalid == block(lost, offset+m1) != block(initial, offset+m0)
        for copies in (2, 1):
            disk.write_bytes(lost if copies == 2 else corrupt(lost, b))
            run(action, refusal=b'both copies damaged',
                check=tuple(f'warning=hash_mismatch kind=map copy={i} '.encode() for i in (0, 1)))
            status(1, copies)
        sizes = unreadable(corrupt(initial, m1), b'both copies damaged')
        assert len(sizes) >= 3 and sizes.count(B) >= 2
        print(f'CLI phase={phase} step=1: two bad maps, no writes or header repair OK', flush=True)

        # Restore just one authentic map in the fixture. Require every
        # physical stream address to be erased before either new header.
        for copies in (1, 2):
            disk.write_bytes(corrupt(initial, m0))
            barriers = erase+step_two[:copies]
            raw = run(action, targets=targets, writes=set(), barriers=barriers, cut=len(barriers),
                      check=b'copies=1 selected=1 missing=0 ')
            data = fs(raw)
            publication(block(data, c), 2)
            assert (block(data, c) == block(data, d)) == (copies == 2)
            assert all(block(data, n) == ZERO for n in streams)

            # With step two durable, unusable map contents are disposable.
            # The pages must still be readable, even before repairing the pair.
            lost = corrupt(raw, m1)
            assert block(lost, offset+m0) == block(lost, offset+m1) == invalid
            unreadable(lost, f'read block {m0}: Input/output error'.encode())
            status(2, copies)
            result = run(action, targets=targets, writes=set(), barriers=step_two[copies:]+tail,
                         completed_checks=2, check=(b'map_check skipped=cleanup_step_2', done))
            assert result == clean
            print(f'CLI phase={phase} step=2 copies={copies}: EIO held, hash loss cleaned OK',
                  flush=True)
        return
    if not body:
        initial = run(action, phase=phase, targets=targets, writes=set(),
                      barriers=erase+step_two, cut=len(erase)+2)
        publication(block(fs(initial), c), 2)
        assert block(fs(initial), c) == block(fs(initial), d)
    before = fs(initial)
    if not body:
        assert all(block(before, n) == ZERO for n in streams)

    def finish(barriers):
        recovered = run(action, targets=targets, writes=set(), barriers=barriers,
                        completed_checks=2, check=done)
        assert recovered == clean

    def fail(kind, addr):
        disk.write_bytes(initial)
        dev = CleanupDisk(disk, start, len(before), kind, addr, erase if body else [],
                          (c,d) if body else ())
        if kind == 'read':
            reason = (b'cleanup held: unreadable image, pointers retained' if body else
                      f'read block {addr}: Input/output error'.encode())
            assert inject(action, op, dev, reason) == before
            assert dev.hits and not dev.attempted and dev.trace == [('read-error',addr)]*dev.hits
            if body:
                assert dev.read_sizes.count(B) >= 2
            run(action, isolation='broken', refusal=b'guest isolation not confirmed')
            run('status', check=f'phase={phase} progress=0 cleanup={1 if body else 2} copies=2'.encode())
            finish(erase+step_two+tail if body else tail)
            print(f'CLI cleanup phase={phase} read held at {addr}, isolation checked', flush=True)
            return

        actual = inject(action, op, dev)
        expected = bytearray(before)
        trace = []
        attempted = set()
        schedule = erase+step_two if body else tail
        for batch in schedule:
            multi = len(batch) > 1
            failed = addr in batch
            if failed and kind in ('write', 'partial'):
                # Other merged requests from this batch need not reach NBD.
                assert attempted | {addr} <= dev.attempted <= attempted | batch
                trace.append((kind+'-error', addr))
                if kind == 'partial':
                    page = dev.pages[-1] if dev.pages else ZERO
                    torn = page[:512]+block(before, addr)[512:]
                    assert torn != block(before, addr) and torn != page
                    replace(expected, addr, torn)
                break
            attempted.update(batch)
            key = tuple(sorted(batch)) if multi else min(batch)
            if not multi:
                trace.append(('write', key))
            if not failed or kind == 'flush-late':
                for n in batch:
                    page = dev.pages[0] if body and n in (c,d) else ZERO
                    replace(expected, n, page)
            if failed:
                assert attempted == dev.attempted
                trace.append((kind+'-error', key))
                break
            trace.append(('batch-flush' if multi else 'flush', key))
        else:
            raise AssertionError('fault outside cleanup schedule')
        assert dev.hits == 1 and dev.trace == trace, dev.trace[-6:]
        if dev.pages:
            publication(dev.pages[0], 2)
            assert dev.pages == [dev.pages[0]]*len(dev.pages)
        assert actual == expected
        print(f'CLI cleanup phase={phase} block={addr} fault={kind} durable bytes OK', flush=True)

        if body:
            # Maps and both step-one headers must survive even a late error
            # on B. Once A survives, repair B before releasing either map.
            assert all(block(actual, n) == block(before, n) for n in fixed+[a,b])
            copies = sum(block(actual, n) == dev.pages[0] for n in (c,d)) if dev.pages else 0
            finish((erase+step_two if not copies else step_two[copies:])+tail)
        elif addr == d and kind in ('partial', 'flush-late'):
            # The last magic can disappear before the last page is clean.
            assert (disk.read_bytes() == clean) == (kind == 'flush-late')
            run('status', check=b'journal=not_found')
            run(action, refusal=b'no verified header')
        else:
            repair = [{c}] if block(actual, c) != block(before, c) else []
            assert block(actual, d) == block(before, d)
            finish(repair+tail)

    if body:
        assert len(erase) >= 2 and all(len(batch)>1 for batch in erase)
        addr = next(n for n in streams[256:] if any(block(before, n)[:512]) and any(block(before, n)[512:]))
        for kind in ('read', 'write', 'partial', 'flush', 'flush-late'):
            fail(kind, addr)
        fail('partial', c)
        fail('flush', d)
        fail('flush-late', d)
    else:
        fail('read', fixed[-1])
        for kind in ('write', 'flush', 'flush-late'):
            fail(kind, fixed[1])
        fail('partial', c)
        fail('flush', d)
        fail('partial', d)
        fail('flush-late', d)
    print(f'CLI {scenario}: cleanup fault matrix OK', flush=True)
