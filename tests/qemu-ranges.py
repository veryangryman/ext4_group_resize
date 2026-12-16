# SPDX-License-Identifier: GPL-2.0-only
"""Exercise controller-selected, persistent ext4 free-block exclusions in QEMU."""
from pathlib import Path
import re
import runpy
from struct import pack, unpack_from

decode_plan = runpy.run_path(Path(__file__).with_name('qemu-apply.py'))['decode_plan']


def errors(invoke, blocks, slot):
    mismatch = b'guest reserve range selection mismatch'
    invoke('prepare', ranges=['600..601'], range_args=['601..602'], refusal=mismatch)
    invoke('convert', replay='convert', range_args=['600..601'], refusal=mismatch)
    for values, reason in [
        (['600..600'], b'expected --reserve-range START..END'),
        (['600..602', '601..603'], b'invalid exclusion'),
        (['600..601', '600..601'], b'invalid exclusion'),
        ([f'{blocks}..{blocks+1}'], b'invalid exclusion'),
        (['1..2'], b'bootstrap exclusion outside known free ranges'),
        ([f'{slot}..{slot+1}'], b'bootstrap grid_positions'),
        ([f'{n}..{n+1}' for n in range(600,764,2)], b'too many exclusions (maximum 81'),
    ]:
        invoke('prepare', ranges=values, refusal=reason, unchanged=reason.startswith(b'bootstrap '))
    print('CLI ranges: controller mismatch and invalid exclusions refused without writes')


def exercise(disk, start, source, used, fixture, invoke, plan, verify, contents, use_source):
    B, block, seal = (fixture[k] for k in ('B', 'block', 'seal'))
    path = Path('ranges.img')
    uuid = source[1128:1144]

    def fs(raw):
        return raw[start:start+len(source)]

    def check(raw, ipg):
        path.write_bytes(fs(raw))
        verify(path, ipg, contents)
        assert fs(raw)[1128:1144] == uuid

    def baseline(ipg):
        op, areas = invoke('prepare', phase=2, replay=True, completed_checks=1, check=b'paused PREPARED')
        data = fs(disk.read_bytes())
        header = plan(data)[0]
        _, _, redo, undo = decode_plan(source, data, used, areas, fixture, plan, ipg)
        invoke('apply', op, areas, phase=4, replay=True, targets=redo, writes=set(redo),
               completed_checks=1, check=b'paused VERIFIED')
        check(disk.read_bytes(), ipg)
        return op, areas, header, redo, undo

    # Shrink first. Growing back uses free space for new table blocks.
    op, areas, _, redo, _ = baseline(64)
    invoke('commit', op, areas, replay=True, targets=redo, writes=set(), check=b'cleaned phase=6')
    small = disk.read_bytes()
    check(small, 64)
    source, used = use_source(small, set())
    _, areas, header, unrestricted, old = baseline(512)
    map_block, = unpack_from('<Q', header, 112)
    tables = re.findall(rb'Inode table at (\d+)-', fixture['run']('dumpe2fs', path))
    growth = int(tables[1])+4
    assert map_block in areas and {growth, growth+1} <= set(unrestricted)-old

    # Supply 82 entries in a different order. Two adjacent ones must merge.
    extra = [(n,n+1) for n in range(600,758,2)]
    canonical = sorted(extra+[(growth,growth+2), (map_block,map_block+1)])
    assert all(a[1] < b[0] for a,b in zip(canonical,canonical[1:]))
    ranges = [f'{growth+1}..{growth+2}', f'{map_block}..{map_block+1}', f'{growth}..{growth+1}']
    ranges += [f'{a}..{b}' for a,b in reversed(extra)]
    reported = [f'{a}..{b}' for a,b in canonical]
    protected = {n for a,b in canonical for n in range(a,b)}
    assert len(protected) == 82 and protected.isdisjoint(used)
    marked = bytearray(small)
    for n in protected:
        fixture['replace'](marked, start//B+n, pack('<Q', n)*(B//8))
    source, used = use_source(marked, protected)
    print(f'CLI ranges: protecting map={map_block} table={growth}..{growth+2} count={len(canonical)}', flush=True)

    slots = unpack_from('<2Q', header, 96)

    def status(phase):
        invoke('status', op, check=f'phase={phase} progress='.encode(), expected_ranges=reported)
        data = fs(disk.read_bytes())
        encoded = b''.join(pack('<QQ', a,b) for a,b in canonical)
        for s in slots:
            for n in (s, s+1):
                page = block(data, n)
                if page[:8] != b'E4GRJNL5':
                    continue
                assert page == seal(page) and page[40:56].hex() == op
                assert unpack_from('<I', page, 2620) == (81,)
                assert page[2640:3936] == encoded

    # No range arguments are supplied to any legitimate restart.
    op, areas = invoke('prepare', replay=True, phase=1, cut=4, ranges=ranges)
    status(1)
    invoke('resume', op, replay=True, ranges=['600..601'], refusal=b'cannot change saved exclusions')
    invoke('resume', op, areas, replay=True, phase=2, check=b'paused PREPARED')
    status(2)
    ready = fs(disk.read_bytes())
    _, groups, redo, undo = decode_plan(source, ready, used, areas, fixture, plan, 512)
    moved, = unpack_from('<Q', plan(ready)[0], 112)
    assert moved != map_block and protected.isdisjoint(areas | set(redo))
    assert set(unrestricted) != set(redo)
    print(f'CLI ranges: moved map={moved} J={len(areas)} W={len(redo)}', flush=True)

    def pair(seq):
        return [{s+seq%2} for s in slots]

    schedule = pair(5)
    for i, group in enumerate(groups):
        schedule += [group]+pair(6+i)
    schedule += pair(6+len(groups))
    prefix = groups[0] | groups[1]
    invoke('apply', op, areas, replay=True, phase=3, cut=6, barriers=schedule[:6],
           targets={n: redo[n] for n in prefix}, writes=prefix)
    status(3)
    invoke('resume', op, areas, replay=True, phase=4, barriers=schedule[5:],
           targets=redo, writes=set(redo)-groups[0], completed_checks=1, check=b'paused VERIFIED')
    status(4)
    verified = disk.read_bytes()
    check(verified, 512)

    def commit(replay):
        invoke('commit', op, areas, replay=replay, targets=redo, writes=set(), check=b'cleaned phase=6')
        clean = disk.read_bytes()
        check(clean, 512)
        return clean

    clean = commit(True)
    disk.write_bytes(verified)
    free = {n: data for n,data in redo.items() if n not in undo}
    invoke('rollback', op, areas, replay=True, targets=free, writes=undo,
           completed_checks=3, check=b'cleaned phase=7')
    check(disk.read_bytes(), 64)
    restored = fs(disk.read_bytes())
    assert all(block(restored, n) == block(source, n) for n in used)

    disk.write_bytes(marked)
    op, journal = invoke('convert', replay='convert', ranges=ranges, phase=4, targets=redo,
                         writes=set(redo), barriers=pair(4)+schedule, planning_prefix=True,
                         completed_checks=2, check=b'paused VERIFIED')
    assert journal == areas
    status(4)
    assert commit('convert') == clean
    print('CLI ranges: marked blocks unchanged, both commits identical, rollback OK')
