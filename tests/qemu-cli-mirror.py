# SPDX-License-Identifier: GPL-2.0-only
"""Persistent mirror and exact repair on a separate disposable virtio disk."""
from pathlib import Path
import runpy
from struct import unpack_from

suite = Path(__file__).parent
frames = runpy.run_path(suite/'mirror-frames.py')['frames']
decode_plan = runpy.run_path(suite/'qemu-apply.py')['decode_plan']
media = Path('mirror.raw')
EXACT = b'repair requires an exact confirmed mirror header'


def create_media(run):
    with media.open('xb') as f:
        f.truncate(32 << 20)
    run('mkfs.ext4', '-q', '-b', '4096', '-E', 'lazy_itable_init=0,lazy_journal_init=0', media)


def exercise(disk, start, source, used, fixture, invoke, with_backend, plan, verify, contents, recorder):
    B, run, block, damage, replace = (fixture[k] for k in ('B', 'run', 'block', 'damage', 'replace'))

    def fs(raw):
        return raw[start:start+len(source)]

    def read_log():
        run('e2fsck', '-fn', media)
        assert b'Mode:  0600' in run('debugfs', '-R', 'stat /journal', media)
        return run('debugfs', '-R', 'cat /journal', media)

    create_media(run)
    empty = media.read_bytes()
    invoke('prepare', replay=True, mirror=True, mirror_ro=True, unchanged=True,
           refusal=b'journal mirror: Read-only file system')
    assert media.read_bytes() == empty
    op, areas = invoke('prepare', replay=True, phase=2, mirror=True,
                       completed_checks=1, check=b'paused PREPARED')
    prepared = disk.read_bytes()
    ready = fs(prepared)
    slots, groups, redo, undo = decode_plan(source, ready, used, areas, fixture, plan, 64)
    assert set(redo) == undo
    header, d0, d1, _ = plan(ready)
    m0, m1, size = unpack_from('<3Q', header, 112)
    index, = unpack_from('<Q', header, 152)
    saved = read_log()
    records = frames(saved, B)
    assert [event for event, _, _ in records] == [1, 2, 2, 2, 2]
    assert records[0][1] == records[1][1] and records[-1][1] == header
    assert records[0][2] == ready[m0*B:(m0+size)*B] == ready[m1*B:(m1+size)*B]
    assert records[-1][2] == b''.join(block(ready, n) for n in d0)
    assert not any(body for _, _, body in records[1:-1])
    seed_disk = media.read_bytes()

    def command(action, *, mirror=True, **kwargs):
        invoke(action, op, areas, replay=True, mirror=mirror, **kwargs)

    def status(state, **kwargs):
        before = media.read_bytes()
        command('status', check=[f'journal_mirror integrity=ok comparison={state} '.encode(),
                                 *kwargs.pop('markers', [])], **kwargs)
        assert media.read_bytes() == before

    status('matched')
    media.write_bytes(empty)
    command('apply', refusal=b'journal mirror:', unchanged=True)
    media.write_bytes(seed_disk)
    command('apply', mirror_ro=True, refusal=b'journal mirror: Read-only file system', unchanged=True)
    # Change a physical byte of the external file while it is unmounted.
    first = int(run('debugfs', '-R', 'bmap /journal 0', media))
    assert block(seed_disk, first) == saved[:B]
    media.write_bytes(damage(seed_disk, first))
    command('apply', refusal=b'journal mirror:', unchanged=True)
    media.write_bytes(seed_disk)
    print('CLI mirror: private seed and plan, absent, read-only and damaged mirrors OK', flush=True)

    def repair(*, dry=False, writes=(), refusal=None, cut=0, markers=(), checks=1, **kwargs):
        before = fs(disk.read_bytes())
        other = media.read_bytes()
        dev = recorder(disk)
        result = with_backend('repair-journal', op, dev, mirror=True, dry_run=dry,
                              completed_checks=checks, unchanged=not writes and not refusal,
                              refusal=refusal, cut=cut, check=markers, **kwargs)
        assert media.read_bytes() == other
        assert dev.trace == [(start+n*B, B) for n in writes], dev.trace
        assert sorted(set(dev.flushes)-{0}) == list(range(1, len(writes)+1))
        expected = bytearray(before)
        for n in writes:
            replace(expected, n, block(ready, n))
        assert expected == result
        return result

    # Lose a header and both on-volume copies of the same map, index, redo
    # and undo pages. A singleton alone cannot supply any of these bodies.
    order = [slots[0], *sorted([m0, m1, d0[1], d1[1], d0[index], d1[index], d0[-1], d1[-1]])]
    assert len(set(order)) == 9 and areas.issuperset(order)
    damaged = damage(prepared, *(start//B+n for n in order))
    disk.write_bytes(damaged)
    command('resume', mirror=False, refusal=b'both copies damaged')
    repair(cid='00'*16, refusal=b'stale command ID')
    repair(dry=True, markers=[b'read_only=true', b'dry_run=true header_pages=1 body_pages=8 '
                              b'maps=2 index=2 redo=2 undo=2 total=9', b'stopped=true written=0'])
    repair(writes=order[:3], cut=3)
    assert repair(writes=order[3:], markers=[b'header_pages=0 body_pages=6',
                  b'stopped=true written=6 verified=true seq=4 phase=2 progress=0']) == ready
    repair(markers=[b'total=0', b'stopped=true written=0'])
    assert disk.read_bytes() == prepared
    print('CLI mirror: 9 pages, dry run, power loss after 3, exact remaining 6 and no replay OK', flush=True)

    # Missing or older on-volume publications cannot be reconstructed by
    # treating the log as a decision oracle.
    disk.write_bytes(damage(prepared, *(start//B+s for s in slots)))
    repair(refusal=EXACT)
    disk.write_bytes(damage(prepared, *(start//B+s+i for s in slots for i in (0, 1))))
    repair(refusal=b'no verified header')
    disk.write_bytes(prepared)
    command('apply', mirror=False, phase=4, targets=redo, writes=undo,
            completed_checks=1, check=b'paused VERIFIED')
    assert media.read_bytes() == seed_disk
    status('behind')
    repair(refusal=EXACT)
    print('CLI mirror: no header, newer and older mirrors refused without writes OK', flush=True)

    disk.write_bytes(prepared)
    # The two APPLYING slots are durable but the controller kills the VM
    # before confirmed() can append their receipt to the other disk.
    command('apply', phase=3, cut=2, barriers=[{s+1} for s in slots])
    current = block(fs(disk.read_bytes()), slots[0]+1)
    assert unpack_from('<IIQQ', current, 16) == (3, 0, 5, 0)
    command('resume', phase=4, targets=redo, writes=undo, completed_checks=1,
            check=[b'journal_mirror event=2 seq=5 phase=3 progress=0', b'paused VERIFIED'])
    verified = read_log()
    assert verified.startswith(saved) and verified != saved
    history = frames(verified, B)
    assert history[len(records)] == (2, current, b'')
    latest = history[-1][1]
    seq = 4+len(groups)+2
    assert unpack_from('<IIQ', latest, 16) == (4, 0, seq)
    image = fs(disk.read_bytes())
    assert all(latest == block(image, s+seq%2) for s in slots)
    status('matched')
    command('commit', targets=redo, writes=set(), expected=areas, check=b'cleaned phase=6')
    verify(Path('clean.img'), 64, contents)
    cleaned = read_log()
    assert cleaned.startswith(verified)
    events = frames(cleaned, B)
    assert events[-1][0] == 3 and events[-2][1] == events[-1][1]
    assert {unpack_from('<I', h, 16)[0] for _, h, _ in events} == {1, 2, 3, 4, 6}
    assert [unpack_from('<Q', h, 24)[0] for _, h, _ in events[1:-1]] == list(range(1, len(events)-1))
    assert sum(bool(body) for _, _, body in events) == 2
    status('no_active_header', markers=[b'cleaned=true', b'journal=not_found'])
    print('CLI mirror: full sequence, verified target and cleanup receipt OK', flush=True)
