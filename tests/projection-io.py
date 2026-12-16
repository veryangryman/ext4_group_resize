# SPDX-License-Identifier: GPL-2.0-only
"""Only for the synthetic archive geometry in group-memory.sh --projection."""
from collections import Counter, defaultdict
from pathlib import Path
import runpy
import subprocess as sp
import sys

recommend = runpy.run_path(str(Path(__file__).with_name("recommendations.py")))

exe, image, scratch, reference = sys.argv[1:]
blocks = 64455865210
groups = (blocks + 32767) // 32768
layouts = ('anchor', 'preserve', 'separate')
assert Path(image).stat().st_size == blocks * 4096


def run(binary, name):
    with open(name, 'xb') as out:
        result = sp.run([binary, '--image', image, '--ipg=512', '--write-map',
                         '--journal-map', '--stats', '--index-dir', scratch,
                         '--map-memory-mib=1'], stdout=out, stderr=sp.PIPE, text=True)
    print(name, result.stderr, flush=True)
    result.check_returncode()
    assert not list(Path(scratch).iterdir())
    return result.stderr.splitlines()


def parse(line):
    return {k: int(v) if v.isdecimal() else v
            for k, v in (kv.split('=', 1) for kv in line.split()[1:])}


if reference:
    run(reference, 'previous')
stats = run(exe, 'current')
if reference:
    recommend['compare_previous'](Path('current'), Path('previous'), include_index_stats=True)

# Only the short summaries and J need to be resident. W is a second pass.
rows = defaultdict(dict)
extents = defaultdict(list)
tags = {'virtual_tables=verified', 'virtual_links=verified', 'journal_plan',
        'write_set=verified', 'journal_space=found', 'projection_io'}
with open('current') as report:
    for line in report:
        tag = line.split(' ', 1)[0]
        if tag == 'journal_range':
            r = parse(line)
            extents[r['strategy']].append(r)
        elif tag in tags:
            r = parse(line)
            assert r['policy'] == 'hybrid' and r['ipg'] == 512
            assert tag not in rows[r['strategy']]
            rows[r['strategy']][tag] = r
        elif tag == 'external_index=anonymous':
            index_peak = parse(line)['peak_index_bytes']
            print(line.strip())
for line in stats:
    if line.startswith('projection_io '):
        r = parse(line)
        assert 'projection_io' not in rows[r['strategy']]
        rows[r['strategy']]['projection_io'] = r
assert set(rows) == set(extents) == set(layouts)
estimate, = [parse(line) for line in stats if line.startswith('scratch_estimate=run ')]
assert estimate['sort_pages_bound'] * 4096 == index_peak
assert estimate['merge_points'] > 0 and estimate['saved_pages'] > 0
largest = max(r['journal_plan']['one_copy_blocks'] for r in rows.values())
assert estimate['max_copy_blocks'] == largest
assert estimate['requested_blocks'] == 0
assert estimate['shortfall_blocks'] == estimate['scratch_bound_blocks'] == (
    2 + max(largest, index_peak // 4096) + estimate['saved_pages'])
reserved = {}
total = requests = 0
for name in layouts:
    assert set(rows[name]) == tags
    t, w, j, plan, io = (rows[name][tag] for tag in
                          ('virtual_tables=verified', 'write_set=verified',
                           'journal_space=found', 'journal_plan', 'projection_io'))
    fresh = groups * 32 if name == 'separate' else 0
    assert t['rebuilt_groups'] == t['inode_bitmap_writes'] == groups
    assert t['rewritten_table_blocks'] == t['rekeyed'] == 0
    assert t['new_table_blocks'] == w['new_blocks'] == fresh
    assert w['inodes'] == groups * 512 == w['free_inodes'] + 11
    assert w['undo_blocks'] + fresh == w['write_blocks']
    assert w['write_blocks'] == t['subset_blocks'] + w['super_writes'] + w['backup_gdt_writes']
    assert io['primary_gdt_blocks'] == (groups + 63) // 64
    assert io['backup_gdt_blocks'] == w['backup_gdt_blocks'] == 2 * (groups // 64) + 1
    assert io['super_blocks'] == w['superblocks']
    assert io['inode_bitmap_blocks'] == io['inode_blocks'] == 1
    assert io['link_blocks'] == rows[name]['virtual_links=verified']['read_blocks'] == 0
    assert io['read_blocks'] == t['read_blocks'] + w['superblocks']
    assert io['compare_blocks'] == (0 if fresh else groups * 32 - 1)
    assert io['compare_requests'] == (0 if fresh else groups)
    assert io['read_requests'] == io['read_blocks'] - io['compare_blocks'] + io['compare_requests']
    total += io['read_blocks']
    requests += io['read_requests']

    index = 1 + (w['write_blocks'] + 45) // 46
    copy = index + w['write_blocks'] + w['undo_blocks']
    assert plan['pairs'] == 0 and plan['index_blocks'] == index
    assert plan['one_copy_blocks'] == j['copy_blocks'] == copy
    sizes = Counter()
    for r in extents[name]:
        kind, a, b = r['kind'], r['start'], r['end']
        assert 0 <= a < b <= blocks and not a <= j['control'] < b
        assert r['offset'] == sizes[kind]
        sizes[kind] += b - a
        if kind in ('A', 'B'):
            assert a == j[kind.lower()] and b == a + 2
    areas = sorted((r['start'], r['end']) for r in extents[name])
    assert all(x[1] <= y[0] for x, y in zip(areas, areas[1:]))
    reserved[name] = areas
    assert len(areas) == j['map_entries'] + 5
    m = (j['map_entries'] + 127) // 128
    assert j['map_blocks'] == m
    assert sizes == dict(A=2, B=2, map0=m, map1=m, R=256, D0=copy, D1=copy)
    assert sum(sizes.values()) == j['reserved_blocks']
    print(name, 'W', w['write_blocks'], 'undo', w['undo_blocks'],
          'J', j['reserved_blocks'], 'map entries', j['map_entries'])

assert f'virtual_read_blocks={total} virtual_read_bytes={total*4096}' in stats
print('projection blocks', total, 'read requests', requests)
counts, ends, positions, undo, writes = (Counter() for _ in range(5))
with open('current') as report:
    for line in report:
        if not line.startswith('write_range '):
            continue
        r = parse(line)
        name, a, b = r['strategy'], r['start'], r['end']
        assert ends[name] <= a < b <= blocks
        ends[name] = b
        areas = reserved[name]
        while positions[name] < len(areas) and areas[positions[name]][1] <= a:
            positions[name] += 1
        assert positions[name] == len(areas) or areas[positions[name]][0] >= b
        assert not a <= rows[name]['journal_space=found']['control'] < b
        counts[name] += 1
        writes[name] += b - a
        if r['undo'] == 'true':
            undo[name] += b - a
        else:
            assert r['undo'] == 'false' and r['kind'] == 'inode_table' and name == 'separate'
for name in layouts:
    w = rows[name]['write_set=verified']
    assert counts[name] == w['ranges'] and ends[name] > 2**32
    assert writes[name] == w['write_blocks'] and undo[name] == w['undo_blocks']
print('archive geometry: all W and J ranges, read counts and offsets OK')
