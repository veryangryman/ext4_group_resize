# SPDX-License-Identifier: GPL-2.0-only
"""Persistent EIO during guest journal relocation, publication and cleanup."""
import errno
from pathlib import Path
import runpy
from struct import pack_into, unpack_from

faults = runpy.run_path(Path(__file__).with_name('qemu-cli-faults.py'))
nbd, B = faults['nbd'], faults['B']
HELD = b'cleanup held: unreadable image, pointers retained'


class RelocationDisk(faults['ReplayDisk']):
    """Keep the read failure independent of write/FLUSH fault injection."""
    def __init__(self, disk, start, length, bad, kind='none', target=None):
        super().__init__(disk, start, length, kind, target, [])
        self.failures = {n: [] for n in ((bad,) if isinstance(bad, int) else bad)}
        assert self.failures and all(0 <= n < length//B for n in self.failures)
        self.requests = []

    def check_retries(self):
        # Linux may also fail a larger read-ahead request.
        for n, sizes in self.failures.items():
            assert len(sizes) >= 3 and sizes.count(B) >= 2, (n, sizes)

    def process(self, file, cmd, offset, size, data):
        if cmd == nbd['READ']:
            failed = False
            for n, sizes in self.failures.items():
                pos = self.start + n*B
                if offset < pos+B and offset+size > pos:
                    sizes.append(size)
                    failed = True
            if failed:
                return errno.EIO, b''
        if cmd == nbd['WRITE']:
            assert size == B
            self.requests.append(((offset-self.start)//B, data))
        return super().process(file, cmd, offset, size, data)


def synced(addresses):
    return [(event, n) for n in addresses for event in ('write', 'flush')]


def check_status(run, spare, capacity, seq, originals, copies=2, phase=2, cleanup=0, progress=0):
    markers = [f' seq={seq} hash='.encode(),
               f'phase={phase} progress={progress} cleanup={cleanup} copies={copies} '.encode(),
               f'deep_check=not_run spare_used={len(originals)} spare_capacity={capacity} '.encode()]
    for i, n in enumerate(originals):
        active = 'false' if n in originals[i+1:] else 'true'
        markers.append(f'replacement index={i} original={n} spare={spare+i} active={active}'.encode())
    run('status', check=markers)


def exercise(disk, start, source, used, fixture, invoke, with_backend, plan, verify, contents, scenario, target_ipg):
    block, seal, replace, damage = (fixture[k] for k in ('block', 'seal', 'replace', 'damage'))

    def fs(raw):
        return raw[start:start+len(source)]

    op, areas = invoke('prepare', phase=2, replay=True, completed_checks=1, check=b'paused PREPARED')
    ready = fs(disk.read_bytes())
    slots, groups, redo, undo = faults['decode_plan'](source, ready, used, areas, fixture, plan, target_ipg)
    assert set(redo) == undo
    header, d0, d1, _ = plan(ready)
    m0, m1 = unpack_from('<QQ', header, 112)
    pages, = unpack_from('<Q', header, 152)
    spare, capacity, count = unpack_from('<QII', header, 344)
    assert capacity >= 2 and count == 0
    # Make even a torn write to a mostly empty spare distinguishable.
    with disk.open('r+b') as file:
        file.seek(start+spare*B)
        file.write(b'\x7e'*B)
    initial = disk.read_bytes()
    ready = fs(initial)
    index = 'index', 0, 0, d0[0], d1[0]
    mapping = 'map', 0, 0, m0, m1

    def run(action, **kwargs):
        invoke(action, op, areas, replay=True, **kwargs)
        return disk.read_bytes()

    def pair(seq):
        return [s+seq%2 for s in slots]

    def status(seq, originals, copies=2, **kwargs):
        check_status(run, spare, capacity, seq, originals, copies, **kwargs)

    def inject(dev, action='resume', refusal=None, **kwargs):
        raw = with_backend(action, op, dev, cli_fault=bool(refusal), refusal=refusal,
                           completed_checks=0, **kwargs)
        dev.check_retries()
        return raw

    def relocate(case, before=ready, previous=header, *, cut=0, kind='none', at=None):
        label, copy, logical, original, peer = case
        phase, cleanup, seq = unpack_from('<IIQ', previous, 16)
        seq += 1
        count, = unpack_from('<I', previous, 356)
        old = [unpack_from('<Q', previous, 360+8*i)[0] for i in range(count)]
        bad = next((spare+i for i in reversed(range(count)) if old[i] == original), original)
        order = [spare+count, *pair(seq)]
        dev = RelocationDisk(disk, start, len(source), bad, kind, None if at is None else order[at])
        detail = f'kind={label} copy={copy} logical={logical} original={original} physical={bad}'
        markers = [f'error=EIO {detail} retries=2'.encode()]
        refusal = None
        if at is not None:
            refusal = b'sync image: Input/output error'
        elif not cut:
            markers.append((f'relocated seq={seq} phase={phase} {detail} error=EIO retries=2 '
                            f'peer=verified spare={order[0]} used={count+1} capacity={capacity} '
                            f'cleanup={cleanup}').encode())
            if cleanup:
                refusal = HELD
            else:
                markers.append(f'paused PREPARED seq={seq} direct=true'.encode())
        raw = inject(dev, refusal=refusal, cut=cut, check=markers)

        # Reconstruct every durable byte from the pre-fault image and the
        # requested write prefix. A failed late FLUSH already persisted data.
        attempted = at+1 if at is not None else cut or 3
        durable = attempted if at is None else at+int(kind == 'flush-late')
        trace = synced(order[:attempted])
        if at is not None:
            trace = trace[:-2 if kind in ('write', 'partial') else -1]
            trace.append((kind+'-error', order[at]))
        assert dev.hits == int(at is not None) and dev.trace == trace, dev.trace
        assert [n for n, _ in dev.requests] == order[:attempted]
        assert dev.requests[0][1] == block(before, peer)
        if attempted >= 2:
            expected = bytearray(previous)
            pack_into('<Q', expected, 24, seq)
            pack_into('<I', expected, 356, count+1)
            pack_into('<Q', expected, 360+8*count, original)
            expected[3952:3968] = dev.requests[1][1][3952:3968]  # publication time
            assert all(data == seal(expected) for _, data in dev.requests[1:])
        expected = bytearray(before)
        for addr, data in dev.requests[:durable]:
            replace(expected, addr, data)
        if kind == 'partial':
            addr, data = dev.requests[at]
            replace(expected, addr, data[:512]+block(before, addr)[512:])
        assert raw == expected
        return raw, max(0, durable-1)

    def apply():
        return run('apply', phase=4, targets=redo, writes=undo, completed_checks=1,
                   check=b'paused VERIFIED')

    def finish(action='commit'):
        forward = action != 'rollback'
        raw = run(action, targets=redo if forward else {}, writes=set() if forward else undo,
                  expected=areas if forward else areas | undo, completed_checks=2,
                  check=b'cleaned phase=6' if forward else b'cleaned phase=7')
        image = Path('clean.img')
        verify(image, target_ipg if forward else 512, contents)
        assert fs(raw)[1128:1144] == source[1128:1144]
        return raw

    if scenario == 'cli-relocate':
        for case in (mapping, index, ('redo', 0, pages, d0[pages], d1[pages]),
                     ('undo', 1, len(d1)-1, d1[-1], d0[-1])):
            label, copy, logical, bad, peer = case
            disk.write_bytes(damage(initial, start//B+peer))
            dev = RelocationDisk(disk, start, len(source), bad)
            refused = inject(dev, refusal=b'both copies damaged',
                             check=f'error=EIO kind={label} copy={copy} logical={logical} '.encode())
            assert refused == damage(ready, peer) and not dev.requests
            disk.write_bytes(initial)
            relocate(case)
            repaired = disk.read_bytes()
            # Neither original page can now supply a good copy. Only the
            # published spare allows a read-only preflight to succeed.
            disk.write_bytes(damage(repaired, start//B+bad, start//B+peer))
            run('resume', unchanged=True, check=(b'paused PREPARED seq=5 ',
                f'warning=hash_mismatch kind={label} copy={1-copy} '.encode()))
            disk.write_bytes(repaired)
            print(f'CLI {label}: double loss refused, spare rediscovered OK', flush=True)
        status(5, [bad])
        finish('rollback')

        # Lose the first redo page of the next batch with W partly applied.
        # Stop at a singleton and require the exact remaining replay schedule.
        disk.write_bytes(initial)
        prefix = groups[0] | groups[1]
        partial = run('apply', targets={n: redo[n] for n in prefix}, writes=prefix, phase=3, cut=8)
        checkpoint = block(fs(partial), pair(7)[0])
        assert unpack_from('<IIQQ', checkpoint, 16) == (3, 0, 7, 2)
        logical = pages + list(redo).index(min(groups[2]))
        case = 'redo', 0, logical, d0[logical], d1[logical]
        relocate(case, fs(partial), checkpoint, cut=2)
        status(8, [d0[logical]], copies=1, phase=3, progress=2)
        barriers = [{pair(8)[1]}]
        for seq, group in enumerate(groups[2:], 9):
            barriers.append(group)
            barriers.extend({n} for n in pair(seq))
        barriers.extend({n} for n in pair(seq+1))
        run('resume', phase=4, targets=redo, writes=undo-prefix, barriers=barriers,
            completed_checks=1, check=(b'repaired_headers=1 ', b'paused VERIFIED'))
        finish()
        print('CLI APPLYING: redo spare confirmed before remaining batches OK', flush=True)
        return

    if scenario == 'cli-relocate-faults':
        def restart(**fault):
            disk.write_bytes(initial)
            interrupted, copies = relocate(index, **fault)
            if 'cut' in fault:
                if copies:
                    status(5, [d0[0]], copies)
                else:
                    status(4, [])
            if not copies:
                # Even a durable spare is not authoritative without its pointer.
                relocate(index, interrupted)
            else:
                if copies == 1:
                    # No allocation or new generation. Publish exactly the
                    # surviving bytes, including the original timestamp.
                    a, b = pair(5)
                    restored = run('resume', phase=2, expected={b}, barriers=[{b}],
                                   check=b'paused PREPARED seq=5 ')
                    expected = bytearray(interrupted)
                    replace(expected, b, block(interrupted, a))
                    assert fs(restored) == expected
                else:
                    run('resume', unchanged=True, check=b'paused PREPARED seq=5 ')
            print(f'CLI relocation {fault}: copies={copies} restart OK', flush=True)

        for cut in (1, 2, 3):
            restart(cut=cut)
        for at in range(3):
            for kind in ('write', 'partial', 'flush', 'flush-late'):
                restart(kind=kind, at=at)
        apply()
        finish()
        return

    assert scenario == 'cli-relocate-cleanup'

    def held(bad, action='resume'):
        dev = RelocationDisk(disk, start, len(source), bad)
        before = fs(disk.read_bytes())
        raw = inject(dev, action, HELD, check=f'read block {bad}: EIO confirmed retries=2'.encode())
        if action == 'commit':
            # A verified decision is permanent even when cleanup cannot start.
            seq = 6+len(groups)+3
            assert dev.trace == synced(pair(seq))
            expected = bytearray(before)
            prev = block(before, pair(seq-1)[0])
            page = block(raw, pair(seq)[0])
            decision = bytearray(prev)
            pack_into('<IIQQ', decision, 16, 6, 1, seq, 0)
            decision[3952:3968] = page[3952:3968]
            assert page == seal(decision)
            for n in pair(seq):
                replace(expected, n, page)
            assert raw == expected
            status(seq, [d0[0], d0[0]], phase=6, cleanup=1)
        else:
            assert raw == before and not dev.requests

    once, _ = relocate(index)
    relocate(index, once, block(once, pair(5)[0]))
    status(6, [d0[0], d0[0]])
    apply()
    held(d0[0], 'commit')
    held(d0[0])
    held(spare)
    clean = finish('resume')
    print('CLI retired index and retired spare held cleanup until both readable OK', flush=True)

    # Lose a map after the decision, when stream contents can no longer
    # authorize cleanup. A singleton must be completed even if EIO persists.
    disk.write_bytes(initial)
    apply()
    committed = run('commit', targets=redo, writes=set(), phase=6, cut=2)
    seq = 4+len(groups)+3
    decision = block(fs(committed), pair(seq)[0])
    for cut in (2, 0):
        disk.write_bytes(committed)
        raw, copies = relocate(mapping, fs(committed), decision, cut=cut)
        status(seq+1, [m0], copies, phase=6, cleanup=1)
        if copies == 1:
            a, b = pair(seq+1)
            dev = RelocationDisk(disk, start, len(source), m0)
            restored = inject(dev, refusal=HELD)
            assert dev.trace == synced([b])
            expected = bytearray(raw)
            replace(expected, b, block(raw, a))
            assert restored == expected
        held(m0)
        disk.write_bytes(damage(disk.read_bytes(), start//B+m0, start//B+m1))
        assert finish('resume') == clean
    print('CLI map relocation after COMMITTED: both pointers before cleanup, all J zero OK', flush=True)
