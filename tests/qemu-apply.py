# SPDX-License-Identifier: GPL-2.0-only
"""Check standalone guest replay against both saved directions and the original ext4."""
from pathlib import Path
import runpy
from struct import unpack_from


def decode_plan(source, data, used, areas, fixture, plan, target_ipg, *, pauses=3):
    block, digest, B = (fixture[k] for k in ('block', 'digest', 'B'))
    h, d0, _, _ = plan(data)
    assert h[12] & 3 == pauses
    slots = unpack_from('<2Q', h, 96)
    pages, = unpack_from('<Q', h, 152)
    index = b''.join(block(data, n) for n in d0[:pages])
    assert digest(index) == h[208:240] and index[8:24] == h[40:56]
    count, undos, batches = unpack_from('<3Q', index, 24)
    assert unpack_from('<I', h, 2580) == (64,)
    last = int(unpack_from('<I', source, 1064) != (target_ipg,))
    assert len(d0) == pages+count+undos and batches == (count-last+63)//64+last
    groups = [set() for _ in range(batches)]
    redo, undo = {}, set()
    for i in range(count):
        pos = B*(1+i//46)+88*(i%46)
        addr, batch, old = unpack_from('<2QI', index, pos)
        assert addr < len(source)//B and addr not in areas and addr not in redo
        assert batch == (i//64 if i < count-last else batches-1)
        assert old == int(addr in used)
        groups[batch].add(addr)
        redo[addr] = block(data, d0[pages+i])
        assert digest(redo[addr]) == index[pos+24:pos+56]
        if old:
            saved = block(data, d0[pages+count+len(undo)])
            assert saved == block(source, addr) and digest(saved) == index[pos+56:pos+88]
            undo.add(addr)
    assert len(undo) == undos and all(groups)
    if unpack_from('<I', source, 1064) == (target_ipg,):
        assert h[12] & 4 and 0 not in redo and set(redo) == undo
    else:
        assert groups[-1] == {0} and 0 in undo
        assert unpack_from('<I', redo[0], 1064) == (target_ipg,)
    print(f'CLI plan: {count} redo, {undos} undo, {batches} batches', flush=True)
    return slots, groups, redo, undo


def exercise(disk, start, source, original, used, fixture, invoke, plan, verify, contents, *,
             commit, target_ipg):
    block = fixture['block']

    def filesystem(raw):
        return raw[start:start+len(source)]

    def check_fs(raw, ipg):
        path = Path('actual.img')
        path.write_bytes(filesystem(raw))
        verify(path, ipg, contents)

    # Neither the boot selection nor a saved policy alone can authorize W.
    if not commit:
        op, _ = invoke('prepare', phase=2, completed_checks=1, check=b'paused PREPARED')
        invoke('apply', op, refusal=b'guest replay requires VERIFIED pause')
        invoke('apply', op, replay=True, refusal=b'guest replay selection mismatch')
        disk.write_bytes(original)
    op, areas = invoke('prepare', phase=2, replay=True, completed_checks=1, check=b'paused PREPARED')
    ready = disk.read_bytes()
    data = filesystem(ready)
    slots, groups, redo, undo = decode_plan(source, data, used, areas, fixture, plan, target_ipg)
    batches = len(groups)

    def run(action, **kwargs):
        invoke(action, op, areas, replay=True, **kwargs)
        return disk.read_bytes()

    def checkpoint(raw, phase, progress):
        fs = filesystem(raw)
        head = max((block(fs, n+i) for n in slots for i in (0, 1)),
                   key=lambda p: unpack_from('<Q', p, 24)[0])
        assert unpack_from('<II', head, 16) == (phase, 0)
        assert unpack_from('<Q', head, 32) == (progress,)
        for n in areas - {s+i for s in slots for i in (0, 1)}:
            assert block(fs, n) == block(data, n), n

    if commit:
        run('commit', refusal=b'guest command not allowed in current phase')
    else:
        invoke('apply', op, refusal=b'guest replay selection mismatch')
        invoke('apply', op, replay=True, cid='0'*32, refusal=b'stale command ID')
        run('resume', unchanged=True, check=b'paused PREPARED')
    verified = run('apply', targets=redo, writes=set(redo), phase=4, completed_checks=1,
                   slot='vda', check=b'paused VERIFIED')
    checkpoint(verified, 4, 0)
    check_fs(verified, target_ipg)
    if commit:
        return runpy.run_path(Path(__file__).with_name('qemu-commit.py'))['exercise'](
            disk, start, fixture, run, verified, filesystem, check_fs, slots, areas, redo)
    run('resume', unchanged=True, completed_checks=1, check=b'paused VERIFIED')
    run('apply', refusal=b'guest command not allowed in current phase')

    # Free targets have no undo. They must keep their last written bytes.
    def rollback(before, remaining, checks=2):
        free = {n: buf for n, buf in before.items() if n not in used}
        clean = run('rollback', targets=free, writes=remaining, completed_checks=checks,
                    check=b'cleaned phase=7')
        check_fs(clean, 512)
        return clean

    clean = rollback(redo, undo, checks=3)
    disk.write_bytes(ready)
    # After both APPLYING headers and one confirmed batch, persist the next
    # data batch without either progress header. Only batch zero is confirmed.
    first = groups[0] | groups[1]
    partial = {n: redo[n] for n in first}
    assert any(n in undo and partial[n] != block(source, n) for n in partial)
    mixed = run('apply', targets=partial, writes=first, phase=3, cut=6)
    checkpoint(mixed, 3, 1)
    run('resume', isolation='broken', refusal=b'guest isolation not confirmed')
    invoke('rollback', op, refusal=b'guest replay selection mismatch')
    rollback(partial, undo)
    disk.write_bytes(mixed)
    resumed = run('resume', targets=redo, writes=set(redo)-groups[0], phase=4,
                  completed_checks=1, check=b'paused VERIFIED')
    checkpoint(resumed, 4, 0)
    check_fs(resumed, target_ipg)

    # Empty undo batches publish progress but need no data barrier.
    # Interrupt after a non-empty undo data barrier, before its progress.
    k = next(i for i in range(1, batches-1)
             if groups[i] & undo and set.union(*groups[:i]) & undo)
    confirmed = set.union(*groups[:k]) & undo
    restored = confirmed | (groups[k] & undo)
    assert any(redo[n] != block(source, n) for n in restored)
    remaining = {n: buf for n, buf in redo.items() if n not in restored}
    cut = 2 + 2*k + sum(bool(g & undo) for g in groups[:k+1])
    reverting = run('rollback', targets=remaining, writes=restored, phase=5, cut=cut)
    checkpoint(reverting, 5, k)
    run('resume', refusal=b'guest command not allowed in current phase')
    assert rollback(redo, undo-confirmed) == clean
    print('CLI apply: VERIFIED, interrupted forward and undo, contents and links OK')
