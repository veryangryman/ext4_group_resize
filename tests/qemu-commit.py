# SPDX-License-Identifier: GPL-2.0-only
"""Cut power between durable v5 decisions and both cleanup stages."""
from struct import unpack_from


def cleanup_schedule(before, fixture, slots, areas, *, phase=4):
    block, seal, B = (fixture[k] for k in ('block', 'seal', 'B'))
    header = max((block(before, slots[0]+i) for i in (0, 1)),
                 key=lambda h: unpack_from('<Q', h, 24)[0])
    seq, = unpack_from('<Q', header, 24)
    assert header == seal(header) and unpack_from('<II', header, 16) == (phase, 0)
    a, b = (p+(seq+1)%2 for p in slots)
    c, d = (p+seq%2 for p in slots)
    assert block(before, c) == block(before, d) == header

    # Include unused capacity. The manifest length alone undercounts the
    # blocks that still have to be erased before dropping the two maps.
    m0, m1, pages, rows = unpack_from('<4Q', header, 112)
    spare, count = unpack_from('<QI', header, 344)
    fixed = [n+i for n in (m0, m1) for i in range(pages)] + list(range(spare, spare+count))
    streams = []
    for i in range(rows):
        addr, size = unpack_from('<QQ', before, m0*B+32*i+16)
        streams.extend(range(addr, addr+size))
    assert set(streams+fixed+[a,b,c,d]) == areas
    assert len(streams)+len(fixed)+4 == len(areas)
    erase = [set(streams[i:i+256]) for i in range(0, len(streams), 256)]
    assert len(erase) >= 2
    tail = [{n} for n in fixed+[a,b,c,d]]
    return header, (a,b,c,d), streams, fixed, erase, tail


def exercise(disk, start, fixture, run, verified, filesystem, check_fs, slots, areas, redo):
    block, seal, B = (fixture[k] for k in ('block', 'seal', 'B'))
    before = filesystem(verified)
    header, (a,b,c,d), streams, fixed, erase, tail = cleanup_schedule(before, fixture, slots, areas)
    seq, = unpack_from('<Q', header, 24)
    pages, = unpack_from('<Q', header, 128)

    def finish(action, barriers, **kwargs):
        return run(action, targets=redo, writes=set(), barriers=barriers,
                   completed_checks=2, **kwargs)

    def publication(raw, step, first, peer=None):
        data = filesystem(raw)
        head = block(data, first)
        assert head == seal(head) and head[:16] == header[:16]
        assert unpack_from('<IIQQ', head, 16) == (6, step, seq+step, 0)
        assert head[40:3952] == header[40:3952] and head[3968:4064] == header[3968:4064]
        if peer is not None:
            assert block(data, peer) == head
        return head

    def changed_file(raw):
        # check_fs has already extracted and verified the target ext4.
        n = int(fixture['run']('debugfs', '-R', 'blocks /x12', 'actual.img').split()[0])
        assert n not in areas and n not in redo
        disk.write_bytes(fixture['damage'](raw, start//B+n))

    run('commit', cid='0'*32, refusal=b'stale command ID')
    run('commit', isolation='broken', refusal=b'guest isolation not confirmed')
    changed_file(verified)
    run('commit', refusal=b'source projection manifest mismatch')
    disk.write_bytes(verified)
    clean = finish('commit', [{a}, {b}]+erase+[{c}, {d}]+tail, check=b'cleaned phase=6')
    check_fs(clean, 64)

    # Commit A alone already precludes rollback, even though the previous
    # VERIFIED pair is intact. No erasure until B is durable as well.
    disk.write_bytes(verified)
    single = finish('commit', [{a}], cut=1)
    committed = publication(single, 1, a)
    assert all(block(filesystem(single), n) == block(before, n) for n in (b,c,d))
    run('status', check=b'phase=6 progress=0 cleanup=1 copies=1')
    for verb in ('rollback', 'commit'):
        run(verb, refusal=b'already COMMITTED: resume cleanup')
    partial = finish('resume', [{b}, erase[0]], cut=2, check=b'direct_streams phase=6')
    assert publication(partial, 1, a, b) == committed
    data = filesystem(partial)
    for n in areas-{a,b}:
        assert block(data, n) == (bytes(B) if n in erase[0] else block(before, n)), n
    changed_file(partial)
    run('resume', refusal=b'actual manifest mismatch')
    disk.write_bytes(partial)

    # Stream cleanup is restarted in full. Keep both maps until step two
    # has two durable headers, even if the first publication survived alone.
    single = finish('resume', erase+[{c}], cut=len(erase)+1)
    second = publication(single, 2, c)
    data = filesystem(single)
    assert all(block(data, n) == bytes(B) for n in streams)
    assert all(block(data, n) == block(before, n) for n in fixed+[d])
    assert publication(single, 1, a, b) == committed
    mapped = finish('resume', [{d}]+tail[:2*pages], cut=1+2*pages)
    assert publication(mapped, 2, c, d) == second
    data = filesystem(mapped)
    assert all(block(data, n) == bytes(B) for n in fixed[:2*pages])
    changed_file(mapped)
    run('resume', refusal=b'actual manifest mismatch', check=b'map_check skipped=cleanup_step_2')
    disk.write_bytes(mapped)
    last = finish('resume', tail[:-1], cut=len(tail)-1)
    assert publication(last, 2, d) == second
    data = filesystem(last)
    assert all(block(data, n) == bytes(B) for n in areas-{d})
    run('rollback', refusal=b'already COMMITTED: resume cleanup')
    restarted = finish('resume', [{c}]+tail, slot='vda', check=b'cleaned phase=6')
    assert restarted == clean
    check_fs(restarted, 64)
    run('status', check=b'journal=not_found')
    run('resume', refusal=b'no verified header')
    print(f'CLI commit: {len(streams)} stream blocks, {len(fixed)} fixed, '
          'both decisions protected, interrupted cleanup matches uninterrupted disk OK')
