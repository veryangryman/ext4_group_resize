# SPDX-License-Identifier: GPL-2.0-only
"""Standalone inode reorganization and the fixed point on the same partition."""
from pathlib import Path
import runpy
from struct import unpack_from

decode_plan = runpy.run_path(Path(__file__).with_name('qemu-apply.py'))['decode_plan']
full = dict(guest_policy='full', start_args=['--inode-policy=full'])
hybrid = dict(guest_policy='hybrid', start_args=['--inode-policy', 'hybrid'])


def errors(invoke):
    mismatch = b'guest inode policy mismatch'
    invoke('prepare', start_args=['--inode-policy=full'], refusal=mismatch)
    invoke('convert', replay='convert', guest_policy='full', refusal=mismatch)
    invoke('prepare', keep_ipg=True, ipg_arg=512, **full, refusal=b'wrong guest density')
    invoke('convert', replay='convert', ipg_arg='current', **full, refusal=b'wrong guest density')
    invoke('prepare', start_args=['--inode-policy=unknown'], refusal=b'invalid --inode-policy')
    invoke('prepare', keep_ipg=True, refusal=b'missing --ipg')
    invoke('convert', replay='convert', keep_ipg=True, **hybrid, refusal=b'missing --ipg')
    invoke('prepare', **hybrid, refusal=b'bootstrap at current density requires full')
    print('CLI policy: rejected invalid, mismatched and unchanged hybrid requests without writes')


def exercise(disk, start, original, fixture, invoke, plan, verify, contents, use_source):
    B, block = fixture['B'], fixture['block']
    manifest = runpy.run_path(Path(__file__).with_name('virtual-fs.py'))['manifest']
    path = Path('policy.img')
    source, used = use_source(original, set())

    def fs():
        return disk.read_bytes()[start:start+len(source)]

    def tree(data, ipg=512):
        path.write_bytes(data)
        verify(path, ipg, contents)
        assert data[1128:1144] == source[1128:1144]
        if ipg == 512:
            assert fixture['occupied'](path) == used and block(data, 0) == block(source, 0)
        return manifest(path)

    names = tree(source)

    def confirm_moves(ready, result):
        h, pages, _, _ = plan(ready)
        n, _, count = unpack_from('<3Q', h, 2584)
        first = 1+(n+45)//46
        pairs = [unpack_from('<II', ready, pages[first+i//512]*B+(i%512)*8) for i in range(count)]
        mapping = dict(pairs)
        assert len(mapping) == len(set(mapping.values())) == count
        assert names.keys() == result.keys()
        observed = set()
        for name, (old, *fields) in names.items():
            new, *actual = result[name]
            assert fields == actual and new == mapping.get(old, old), name
            if new != old:
                observed.add((old, new))
        assert sorted(observed) == pairs
        return count

    # 64 would force the same four moves in both policies. At 80 the old
    # numbers all fit, and full moves only a subset of the named objects.
    use_source(original, set(), 80)
    for options in (hybrid, full):
        disk.write_bytes(original)
        key = options['guest_policy']
        op, areas = invoke('prepare', phase=2, replay=True, completed_checks=1,
                            check=f'ipg=80 strategy=anchor policy={key}'.encode(), **options)
        ready = fs()
        assert bool(plan(ready)[0][12] & 4) == (key == 'full')
        _, _, redo, _ = decode_plan(source, ready, used, areas, fixture, plan, 80)
        invoke('apply', op, areas, phase=4, replay=True, targets=redo, writes=set(redo),
               completed_checks=1, check=b'paused VERIFIED')
        moves = confirm_moves(ready, tree(fs(), 80))
        if key == 'hybrid':
            assert moves == 0
        else:
            assert 0 < moves < len({v[0] for v in names.values()})
        print(f'CLI policy: 512 -> 80 {key}, pairs={moves}', flush=True)

    use_source(original, set())
    label = b'ipg=512 strategy=identity policy=full'
    op, areas = invoke('prepare', phase=1, cut=4, replay=True, keep_ipg=True, **full)
    invoke('status', op, check=label+b' counts=pending')
    invoke('resume', op, replay=True, guest_policy='hybrid', refusal=b'cannot change saved inode request')
    invoke('resume', op, areas, phase=2, replay=True, check=b'paused PREPARED')
    invoke('status', op, check=label+b' counts=sealed')
    ready = fs()
    slots, groups, redo, undo = decode_plan(source, ready, used, areas, fixture, plan, 512)
    h = plan(ready)[0]
    n, u, count = unpack_from('<3Q', h, 2584)
    assert n == u == len(redo) and count > 0
    assert unpack_from('<I', h, 2576) == (0,)

    def pair(seq):
        return [{s+seq%2} for s in slots]

    schedule = pair(5)
    for i, group in enumerate(groups):
        schedule += [group]+pair(6+i)
    schedule += pair(6+len(groups))

    # The first batch is durable but no progress header is visible.
    invoke('apply', op, areas, phase=3, cut=3, replay=True, barriers=schedule[:3],
           targets={n: redo[n] for n in groups[0]}, writes=groups[0])
    mixed = disk.read_bytes()
    assert unpack_from('<QQ', block(fs(), slots[0]+1), 24) == (5, 0)
    invoke('resume', op, areas, phase=4, replay=True, slot='vda', targets=redo, writes=undo,
           barriers=schedule[2:], completed_checks=1, check=b'paused VERIFIED')
    result = tree(fs())
    assert confirm_moves(ready, result) == count
    invoke('commit', op, areas, replay=True, targets=redo, writes=set(),
           expected=areas, check=b'cleaned phase=6')
    committed = disk.read_bytes()
    assert tree(fs()) == result
    print(f'CLI policy: {len(names)} paths, {count} moved inodes, W={n}, superblock unchanged', flush=True)

    disk.write_bytes(mixed)
    # APPLYING is a mixed filesystem. Only run e2fsck after restoring it.
    invoke('rollback', op, areas, replay=True, targets={}, writes=undo,
           completed_checks=2, check=b'cleaned phase=7')
    restored = fs()
    assert tree(restored) == names
    assert all(block(restored, i) == block(source, i) for i in used)

    disk.write_bytes(original)
    other, journal = invoke('convert', phase=4, replay='convert', **full,
                            barriers=pair(4)+schedule, planning_prefix=True,
                            targets=redo, writes=undo, completed_checks=2, check=b'paused VERIFIED')
    assert op != other and areas == journal
    invoke('commit', other, journal, replay='convert', targets=redo, writes=set(),
           expected=journal, check=b'cleaned phase=6')
    assert disk.read_bytes() == committed

    # A second full pass has no destination blocks. Interrupt cancellation
    # after publishing the decision, then audit cleanup against the new J.
    use_source(committed, set())
    empty, reserve = invoke('convert', phase=1, cut=4, replay='convert', keep_ipg=True, **full)
    invoke('resume', empty, reserve, replay='convert', phase=8, cut=2,
           check=b'cancel reason=empty_write_set')
    assert unpack_from('<QQQ', block(fs(), slots[0]), 2584) == (0, 0, 0)
    invoke('cancel', empty, reserve, replay='convert', expected=reserve, check=b'cleaned phase=8')
    assert tree(fs()) == result
    clean = disk.read_bytes()
    invoke('status', check=b'journal=not_found')
    disk.write_bytes(committed)
    invoke('prepare', addresses=reserve, replay=True, **full, completed_checks=3,
           expected=reserve, check=b'cancel reason=empty_write_set')
    assert disk.read_bytes() == clean
    print(f'CLI policy: repeated full, J={len(reserve)}, W=0, interrupted cancellation OK', flush=True)

