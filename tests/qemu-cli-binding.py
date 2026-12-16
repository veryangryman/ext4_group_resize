# SPDX-License-Identifier: GPL-2.0-only
"""Rebind a prepared partition and adopt a moved, partially applied GPT copy."""
from pathlib import Path
import runpy
from struct import unpack_from

suite = Path(__file__).parent
check_page = runpy.run_path(suite/'qemu-binding.py')['check_page']
decode_plan = runpy.run_path(suite/'qemu-apply.py')['decode_plan']


def exercise(kernel, fixture, boot, virtio_hash, verify, disk, start, source, used,
             contents, invoke, plan, recorder, scenario):
    block, replace, digest, B = (fixture[k] for k in ('block', 'replace', 'digest', 'B'))
    run, damage = fixture['run'], fixture['damage']
    length = len(source)+B
    serial = 'e4gr-v5-copy'
    target = virtio_hash(serial)
    mirrored = scenario != 'cli-binding'
    if mirrored:
        runpy.run_path(suite/'qemu-cli-mirror.py')['create_media'](run)
    op, areas = invoke('prepare', phase=2, replay=True, mirror=mirrored,
                       completed_checks=1, check=b'paused PREPARED')
    prepared = disk.read_bytes()
    ready = prepared[start:start+len(source)]
    slots, groups, redo, undo = decode_plan(source, ready, used, areas, fixture, plan, 64)
    header = plan(ready)[0]
    assert set(redo) == undo and header[40:56].hex() == op
    offset = start

    def pair(seq):
        return [s+seq%2 for s in slots]

    def request(h, origin):
        return origin, unpack_from('<Q', h, 24)[0], digest(h).hex(), target.hex()

    def command(action, *, writes=(), replay=True, **kwargs):
        before = disk.read_bytes()
        dev = recorder(disk)
        with dev.connect() as backend:
            raw = boot(kernel, disk, op, action, part=1, offset=offset, length=length,
                       serial=serial, selected=serial, backend=backend, replay=replay, **kwargs)
        end = offset+len(source)
        assert Path('control.raw').read_bytes() == source
        assert raw == disk.read_bytes() and raw[:offset] == before[:offset] and raw[end:] == before[end:]
        if isinstance(writes, set):
            # Replay and erase may merge writes. Check all addresses including rewrites.
            touched = set()
            for pos, size in dev.trace:
                assert pos % B == size % B == 0
                first = (pos-offset)//B
                touched.update(range(first, first+size//B))
            assert touched == writes
        else:
            assert dev.trace == [(offset+n*B, B) for n in writes], dev.trace
            assert sorted(set(dev.flushes)-{0}) == list(range(1, len(writes)+1))
            if not writes:
                assert raw == before
        return raw[offset:end]

    def status(h, copies, comparison=None):
        phase, _, seq, progress = unpack_from('<IIQQ', h, 16)
        markers = [
            f'op={op} command={h[2424:2440].hex()} seq={seq} hash={digest(h).hex()}'.encode(),
            f'phase={phase} progress={progress} cleanup=0 copies={copies} '.encode(),
            f'pending={str(copies == 1).lower()} scheme=1 target={target.hex()} '.encode(),
            f'offset={offset} length={length} observed_scheme=1 observed={target.hex()} '.encode(),
            f'observed_offset={offset} observed_length={length} control_ok=true'.encode()]
        if comparison:
            markers.append(f'journal_mirror integrity=ok comparison={comparison} '.encode())
        command('status', mirror=bool(comparison), check=markers)

    def transition(before, prev, action, checks):
        adopting = action == 'adopt-copy'
        origin, kind = ('copy', 2) if adopting else ('same', 1)
        phase, _, seq, progress = unpack_from('<IIQQ', prev, 16)
        a, b = pair(seq+1)
        one = command(action, binding=request(prev, origin), cut=1, writes=[a])
        page = block(one, a)
        cid = check_page(fixture, prev, page, kind, target, offset, timestamp=True)
        expected = bytearray(before)
        replace(expected, a, page)
        assert one == expected
        status(page, 1)
        command('resume', cid=cid, refusal=b'binding incomplete')
        command('rollback', refusal=b'stale command ID')
        other, proof = ('rebind', 'same') if adopting else ('adopt-copy', 'copy')
        command(other, binding=request(page, proof), cid=cid, refusal=b'different pending binding')
        # Repeating the original request is stale. Confirm the new snapshot
        # with its own ID, retaining the singleton's exact bytes.
        command(action, binding=request(prev, origin), refusal=b'stale command ID')
        report = (f'bound op={op} command={cid} seq={seq+1} kind={kind} phase={phase} '
                  f'progress={progress} cleanup=0 stopped=true freshness=unproven ')
        bound = command(action, binding=request(page, origin), cid=cid, writes=[b],
                        completed_checks=checks, check=[b'direct_binding repaired=1 new=false', report.encode()])
        replace(expected, b, page)
        assert bound == expected
        status(page, 2)
        command('rollback' if adopting else 'apply', refusal=b'stale command ID')
        print(f'CLI {action}: singleton, stale IDs, exact pair and stop OK', flush=True)
        return cid

    def check(data, ipg):
        expected = bytearray(source)
        if ipg == 64:
            for n, page in redo.items():
                replace(expected, n, page)
        for n in areas:
            replace(expected, n, bytes(B))
        assert data == expected
        image = Path('bound.img')
        image.write_bytes(data)
        verify(image, ipg, contents)

    def move():
        nonlocal offset
        # Move an exact copy after the first confirmed batch. Keep the trailing
        # partition block, adjacent partition and both GPTs under observation.
        disk.write_bytes(prepared)
        prefix = groups[0]
        invoke('apply', op, areas, phase=3, replay=True, cut=5, writes=prefix,
               targets={n: redo[n] for n in prefix})
        snapshot = disk.read_bytes()[start:start+length]
        mixed = snapshot[:-B]
        current = block(mixed, pair(6)[0])
        assert unpack_from('<IIQQ', current, 16) == (3, 0, 6, 1)
        offset = 2 << 20
        disk.write_bytes(b'\x6d' * (36 << 20))
        table = (f'label: gpt\n\nstart={offset//512}, size={length//512}, type=L\n'
                 f'start={(offset+length)//512}, size=2048, type=L\n')
        run('sfdisk', '--no-reread', '--no-tell-kernel', '--wipe', 'never',
            '--wipe-partitions', 'never', disk, input=table, text=True)
        run('sfdisk', '--verify', disk)
        with disk.open('r+b') as f:
            f.seek(offset)
            f.write(snapshot)
        return mixed, current

    def finish(cid, adopting):
        if adopting:
            check(command('rollback', cid=cid, mirror=mirrored, writes=areas | undo, completed_checks=2,
                          check=b'cleaned phase=7'), 512)
            print('CLI adopt-copy: moved APPLYING partition rolled back, GPT and file data OK', flush=True)
            return
        command('resume', cid=cid, mirror=mirrored, unchanged=True, completed_checks=0, check=b'paused PREPARED')
        command('apply', cid=cid, mirror=mirrored, writes=undo | {s+i for s in slots for i in (0, 1)},
                completed_checks=1, check=b'paused VERIFIED')
        check(command('commit', cid=cid, mirror=mirrored, writes=areas, check=b'cleaned phase=6'), 64)

    if mirrored:
        adopting = scenario == 'cli-mirror-adopt'
        before, prev = move() if adopting else (ready, header)
        return runpy.run_path(suite/'qemu-mirror-binding.py')['exercise'](
            fixture, disk, offset, target, before, prev, adopting, pair, request, command, status, finish)

    same = request(header, 'same')
    cid = transition(ready, header, 'rebind', 1)
    finish(cid, False)

    # Fail closed even when an old header needs repair.
    bad = start//B+pair(4)[1]
    disk.write_bytes(damage(prepared, bad))
    for key, value in [('offset', 0), ('length', len(source)), ('proof', 'copy')]:
        command('rebind', binding=same, bind_override=(key, value),
                refusal=b'missing origin confirmation' if key == 'proof' else b'guest binding selection mismatch')
    command('rebind', binding=same, isolation='broken', refusal=b'guest isolation not confirmed')
    command('rebind', binding=same, replay=False, refusal=b'guest replay selection mismatch')
    command('rebind', binding=('same', 3, *same[2:]), refusal=b'stale header')
    command('rebind', binding=('same', 4, '00'*32, same[3]), refusal=b'stale header')
    command('rebind', binding=(*same[:3], '00'*32), refusal=b'unexpected target')
    m0, m1 = unpack_from('<2Q', header, 112)
    disk.write_bytes(damage(prepared, bad, start//B+m0, start//B+m1))
    command('rebind', binding=same, refusal=b'both copies damaged')
    print('CLI rebind: proof, isolation, geometry, snapshot and deep check refused before writes OK', flush=True)

    mixed, current = move()
    command('resume', refusal=b'target mismatch')
    command('rebind', binding=request(current, 'same'), refusal=b'rebind changes offset')
    cid = transition(mixed, current, 'adopt-copy', 0)
    finish(cid, True)
