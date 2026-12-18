# SPDX-License-Identifier: GPL-2.0-only
"""Two standalone conversions on the same partition with independent cold restarts."""
from pathlib import Path
import runpy
from struct import unpack_from

manifest = runpy.run_path(Path(__file__).with_name('virtual-fs.py'))['manifest']
decode_plan = runpy.run_path(Path(__file__).with_name('qemu-apply.py'))['decode_plan']


def namespace(image):
    # Use the first path of each object as its identity. This compares all
    # names, hard-link groups, metadata and payloads without pinning inode IDs.
    first = {}
    return {path: (first.setdefault(ino, path), *fields)
            for path, (ino, *fields) in sorted(manifest(image).items())}


def direction(disk, start, source, used, fixture, invoke, plan, verify, contents, target, previous):
    block = fixture['block']
    old, = unpack_from('<I', source, 1064)
    assert (old, target) == ((512, 64) if previous is None else (64, 512))
    path = Path('roundtrip.img')
    path.write_bytes(source)
    verify(path, old, contents)
    names = namespace(path)
    assert names['/parent/alias'] == names['/parent/child/grand/clip']
    print(f'CLI {old} -> {target}: paths={len(names)} occupied={len(used)}', flush=True)

    def filesystem(raw):
        return raw[start:start+len(source)]

    def check(raw, ipg):
        actual = filesystem(raw)
        assert actual[1128:1144] == source[1128:1144]
        path.write_bytes(actual)
        verify(path, ipg, contents)
        assert namespace(path) == names
        if ipg == old:
            assert fixture['occupied'](path) == used
            assert all(block(actual, n) == block(source, n) for n in used)

    op, journal = invoke('prepare', phase=2, replay=True, completed_checks=1,
                         check=b'paused PREPARED')
    ready = disk.read_bytes()
    data = filesystem(ready)
    slots, groups, redo, undo = decode_plan(source, data, used, journal, fixture, plan, target)
    header = block(data, slots[0])
    assert header[56:72] == source[1128:1144]
    seq, = unpack_from('<Q', header, 24)

    def run(action, **kwargs):
        invoke(action, op, journal, replay=True, **kwargs)
        return disk.read_bytes()

    def pair(generation):
        return [{n+generation%2} for n in slots]

    def checkpoint(raw, phase, generation, progress):
        fs = filesystem(raw)
        head = block(fs, slots[0]+generation%2)
        assert unpack_from('<IIQQ', head, 16) == (phase, 0, generation, progress)
        for n in journal - {p+i for p in slots for i in (0, 1)}:
            assert block(fs, n) == block(data, n), n

    def commit():
        result = run('commit', targets=redo, writes=set(), expected=journal,
                     check=b'cleaned phase=6')
        check(result, target)
        return result

    if previous is not None:
        assert op != previous
        invoke('apply', previous, replay=True, refusal=b'wrong operation ID')
        run('apply', cid=previous, refusal=b'stale command ID')

    # Each batch has a data barrier and two progress publications. The
    # primary superblock is its own final batch. VERIFIED follows that pair.
    schedule = pair(seq+1)
    for i, group in enumerate(groups):
        schedule += [group]+pair(seq+2+i)
    schedule += pair(seq+2+len(groups))
    verified = run('apply', phase=4, targets=redo, writes=set(redo), barriers=schedule,
                   completed_checks=1, check=b'paused VERIFIED')
    checkpoint(verified, 4, seq+2+len(groups), 0)
    check(verified, target)
    reference = commit()

    # Fork only the disposable disk. Cut after the last ordinary batch has
    # reached disk but before either progress slot or the superblock update.
    disk.write_bytes(ready)
    k = len(groups)-2
    cut = 2+3*k+1
    partial = {n: buf for n, buf in redo.items() if n != 0}
    mixed = run('apply', phase=3, targets=partial, writes=set(partial),
                barriers=schedule[:cut], cut=cut)
    generation = seq+1+k
    checkpoint(mixed, 3, generation, k)
    assert any(block(source, n) != partial[n] for n in undo-{0})
    if previous is not None:
        invoke('rollback', previous, replay=True, refusal=b'wrong operation ID')

    # Undo may omit free targets. Empty batches still publish progress.
    free = {n: buf for n, buf in partial.items() if n not in undo}
    sparse = [g & undo for g in groups]
    empty = [i for i, g in enumerate(sparse) if not g]
    if previous is not None:
        # At width 64 each batch can include at least one occupied page.
        # Interrupt after skipping free rows, even in a mixed batch.
        skipped = [i for i, g in enumerate(groups) if g - undo]
        assert free and skipped
        progress = (empty or skipped)[-1]+1
        barriers = pair(generation+1)
        for i, group in enumerate(sparse[:progress]):
            if group:
                barriers.append(group)
            barriers += pair(generation+2+i)
        restored = set.union(*sparse[:progress])
        left = {n: buf for n, buf in partial.items() if n not in restored}
        interrupted = run('rollback', phase=5, targets=left, writes=restored,
                          barriers=barriers, cut=len(barriers))
        checkpoint(interrupted, 5, generation+1+progress, progress)
    else:
        restored = set()
    rolled = run('rollback', targets=free, writes=undo-restored, check=b'cleaned phase=7')
    check(rolled, old)
    disk.write_bytes(mixed)
    resumed = run('resume', phase=4, targets=redo, writes=groups[k] | {0}, slot='vda',
                  barriers=schedule[cut-1:], completed_checks=1, check=b'paused VERIFIED')
    checkpoint(resumed, 4, seq+2+len(groups), 0)
    check(resumed, target)
    assert commit() == reference
    print(f'CLI {old} -> {target}: rollback, restart and full disk OK, '
          f'free targets={len(free)} empty undo batches={len(empty)}', flush=True)
    return op
