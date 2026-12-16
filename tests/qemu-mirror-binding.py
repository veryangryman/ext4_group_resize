# SPDX-License-Identifier: GPL-2.0-only
"""Interleave v5 binding publication with a separate, fallible mirror disk."""
from pathlib import Path
import runpy
from struct import unpack_from

suite = Path(__file__).parent
mirror = runpy.run_path(suite/'qemu-cli-mirror.py')
faults = runpy.run_path(suite/'qemu-mirror-faults.py')
check_page = runpy.run_path(suite/'qemu-binding.py')['check_page']
media = mirror['media']
CONFLICT = b'journal mirror: conflicting or newer mirror'


def exercise(fixture, disk, offset, target, before, prev, adopting, pair, request, command, status, finish):
    B, run, block, damage, replace = (fixture[k] for k in ('B', 'run', 'block', 'damage', 'replace'))
    action, origin, kind, checks = ('adopt-copy', 'copy', 2, 0) if adopting else ('rebind', 'same', 1, 1)
    phase, _, seq, progress = unpack_from('<IIQQ', prev, 16)
    a, b = pair(seq+1)
    original = disk.read_bytes()
    seed = media.read_bytes()

    def records():
        run('e2fsck', '-fn', media)
        return mirror['frames'](run('debugfs', '-R', 'cat /journal', media), B)

    def publish(**kwargs):
        return command(action, binding=request(prev, origin), mirror=True, **kwargs)

    def validate(data, copies):
        page = block(data, a)
        cid = check_page(fixture, prev, page, kind, target, offset, timestamp=True)
        expected = bytearray(before)
        for n in (a, b)[:copies]:
            replace(expected, n, page)
        assert data == expected
        return page, cid

    # Neither a corrupt file nor a request to change binding permits an
    # implicit repair of a damaged old pair before validating the mirror.
    initial = records()
    assert unpack_from('<Q', initial[-1][1], 24)[0] == 4
    first = int(run('debugfs', '-R', 'bmap /journal 0', media))
    assert block(seed, first).startswith(b'E4GRMIR1')
    disk.write_bytes(damage(original, offset//B+pair(seq)[1]))
    media.write_bytes(damage(seed, first))
    publish(refusal=b'journal mirror:', unchanged=True, completed_checks=checks)
    disk.write_bytes(original)
    media.write_bytes(seed)

    # The first slot already invalidates the old ID. The mirror can contain
    # the parent (including progress made without it), never the singleton.
    one, branch_id = validate(publish(cut=1, writes=[a]), 1)
    status(one, 1, 'behind')
    command('repair-journal', cid=branch_id, mirror=True, refusal=b'binding incomplete')
    command('rollback', mirror=True, refusal=b'stale command ID')
    parent = records()
    assert parent == initial + ([(2, prev, b'')] if adopting else [])
    assert parent[-1][1] == prev
    intact = media.read_bytes()
    bound = command(action, binding=request(one, origin), cid=branch_id, mirror=True, writes=[b],
                    completed_checks=checks, check=[b'direct_binding repaired=1 new=false',
                    f'command={branch_id} seq={seq+1} kind={kind} phase={phase} '.encode()])
    assert validate(bound, 2) == (one, branch_id)
    status(one, 2, 'matched')
    assert records() == parent + [(2, one, b'')]
    sibling = media.read_bytes()

    # Only an exact pair permits restoring both on-volume map copies.
    maps = sorted(unpack_from('<2Q', one, 112))
    disk.write_bytes(damage(disk.read_bytes(), *(offset//B+n for n in maps)))
    assert command('repair-journal', cid=branch_id, mirror=True, writes=maps, completed_checks=checks,
                   check=b'stopped=true written=2 verified=true') == bound
    assert media.read_bytes() == sibling
    print(f'CLI {action}: pending ID, confirmed mirror and exact map repair OK', flush=True)

    # Fail the append of the new binding itself. Do not assume that an
    # unclean external filesystem contains a usable old or new record.
    ids = {branch_id}
    for fault in faults['faults']:
        disk.write_bytes(original)
        media.write_bytes(intact)
        dev = faults['MirrorDisk']((2, phase, 0, seq+1, progress), fault)
        with dev.connect() as backend:
            data = publish(mirror_backend=backend, refusal=b'journal mirror:', writes=[a, b])
        dev.check()
        page, cid = validate(data, 2)
        assert cid not in ids
        ids.add(cid)
        status(page, 2)
        media.write_bytes(intact)
        command('rollback', mirror=True, refusal=b'stale command ID')
        command('repair-journal', cid=cid, mirror=True, refusal=mirror['EXACT'])

    # Same operation, generation and phase, different valid command ID.
    media.write_bytes(sibling)
    command('status', mirror=True, refusal=CONFLICT)
    command('repair-journal', cid=cid, mirror=True, refusal=mirror['EXACT'])
    command('rollback', cid=branch_id, mirror=True, refusal=b'stale command ID')
    command('rollback', cid=cid, mirror=True, refusal=CONFLICT, unchanged=True, completed_checks=0)
    assert records() == parent + [(2, one, b'')]

    media.write_bytes(intact)
    status(page, 2, 'behind')
    finish(cid, adopting)
    final = records()
    assert final[:len(parent)+1] == parent + [(2, page, b'')]
    assert final[-1] == (3, final[-2][1], b'')
    assert unpack_from('<II', final[-1][1], 16) == (7 if adopting else 6, 2)
    for i, (event, h, body) in enumerate(final[len(parent):-1], 1):
        assert event == 2 and not body and unpack_from('<Q', h, 24)[0] == seq+i
        assert h[40:56] == prev[40:56] and h[2424:2440].hex() == cid
    print(f'CLI {action}: stale and sibling mirrors refused, parent caught up through cleanup OK', flush=True)
