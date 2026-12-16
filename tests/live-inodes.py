# SPDX-License-Identifier: GPL-2.0-only
"""Run only inside live-inodes.sh. Explicit inode numbers give an independent oracle."""
from array import array
from functools import lru_cache
from pathlib import Path
import os
import re
import struct
import runpy
import subprocess as sp
import sys

recommend = runpy.run_path(str(Path(__file__).with_name("recommendations.py")))

binary = '/tmp/target/release/ext4-group-analyze'
reference = sys.argv[1]
scratch = Path('scratch')
scratch.mkdir()
image = Path('live.img')
stride = 1 + 128 * 128
strategies = {'anchor', 'preserve', 'separate'}


def populate(branches):
    groups = 32 * branches + 16
    with image.open('xb') as stream:
        stream.truncate(groups * 128 * 1024**2)
    sp.run(['mkfs.ext4', '-q', '-b', '4096', '-I', '256', '-g', '32768',
            '-G', '16', '-N', str(groups * 2048), '-J', 'size=128',
            '-O', 'meta_bg,^resize_inode,^orphan_file',
            '-E', 'lazy_itable_init=1,lazy_journal_init=1,nodiscard', image], check=True)
    sp.run(['/tmp/populate', str(branches)], check=True)
    image.chmod(0o444)
    sp.run(['e2fsck', '-fn', image], check=True)
    return groups * 512


def analyze(exe, path, *args, disk=True):
    opts = ['--index-dir', scratch, '--map-memory-mib=1'] if disk else []
    with path.open('xb') as out:
        proc = sp.run([exe, '--image', image, '--ipg=512', '--stats', *opts, *args],
                      stdout=out, stderr=sp.PIPE, text=True)
    proc.check_returncode()
    assert not list(scratch.iterdir())
    stats = {k: int(v) for k, v in re.findall(r'(\w+)=(\d+)', proc.stderr)}
    print(path, stats)
    return stats


def normalized(path):
    with path.open('rb') as report:
        for line in report:
            if not line.startswith(b'external_index='):
                yield line.split(b' map_bytes=')[0]


def compare(path, other):
    from itertools import zip_longest
    for a, b in zip_longest(normalized(path), normalized(other)):
        assert a == b, (a, b)


def summaries(path, branches):
    used = 11 + branches * stride
    moved = branches // 2 * stride
    dirs = branches * 129
    tags = ('mapping=verified', 'virtual_links=verified', 'virtual_tables=verified',
            'references', 'stat_scan', 'journal_space=found', 'write_set=verified')
    rows = {s: {} for s in strategies}
    for line in path.read_text().splitlines():
        tag = line.split(' ', 1)[0]
        if tag in tags and 'policy=hybrid' in line:
            r = {k: int(v) if v.isdecimal() else v
                 for k, v in (kv.split('=', 1) for kv in line.split()[1:])}
            assert tag not in rows[r['strategy']]
            rows[r['strategy']][tag] = r
    report = path.read_text()
    assert f'directories={dirs+2} ' in report
    assert f'owner_kind=file blocks={branches * 128 * 127}\n' in report
    assert f'visible_objects={used-9} names={used-10} extra_hard_links=0' in report
    for name, result in rows.items():
        m, links, tables, r, walk, j, w = (result[tag] for tag in tags)
        assert m['used'] == used and m['mandatory_moves'] == m['total_moves'] == moved
        assert m['additional_moves'] == 0 and m['retained'] == used - moved
        assert tables['rekeyed'] == r['changed_names'] == moved
        assert r['changed_dot'] == dirs // 2 and r['changed_dotdot'] == branches * 64
        assert links['edits'] == moved + dirs // 2 + branches * 64
        assert links['directory_blocks'] == r['entry_blocks'] == 1 + dirs // 2
        assert walk['nonempty_dirs'] == 1 + dirs and walk['distinct_children'] == used - 10
        assert walk['sum_kmin'] == 8 * dirs + (branches + 16) // 16
        assert w['write_blocks'] == w['undo_blocks'] + w['new_blocks']
        assert j['copy_blocks'] == (w['write_blocks'] + w['undo_blocks'] + 1
                                    + (w['write_blocks'] + 45) // 46 + (moved + 511) // 512)
        print(name, 'moves', moved, 'edits', links['edits'], 'W', w['write_blocks'],
              'undo', w['undo_blocks'], 'J', j['reserved_blocks'])


def check_details(path, limit, branches):
    # The upper half starts exactly one above the new limit. Every inode
    # below it through 11 + moved is allocated and must retain its number.
    moved = branches // 2 * stride
    low_end = 11 + moved
    done = set()
    current = None
    with image.open('rb') as src, path.open('rb') as report:
        @lru_cache(maxsize=64)
        def block(addr):
            return os.pread(src.fileno(), 4096, addr * 4096)

        def finish():
            assert len(phi) == moved + 1
            assert names.count(1) == moved
            assert dots.count(1) == branches * 129 // 2
            assert parents.count(1) == branches * 64
            done.add(current)

        for line in report:
            if not line.startswith((b'assignment ', b'reference ')):
                continue
            tag, _, strategy, policy, *fields = line.split()
            assert policy == b'policy=hybrid'
            name = strategy.split(b'=')[1].decode()
            if name != current:
                if current is not None:
                    finish()
                assert name in strategies - done
                current = name
                phi = array('I', [0])
                occupied = bytearray(limit + 1)
                names, dots, parents = (bytearray(moved + 1) for _ in range(3))
            if tag == b'assignment':
                old, new, mandatory = fields
                assert mandatory == b'mandatory=true' and int(old[4:]) == limit + len(phi)
                dst = int(new[4:])
                assert low_end < dst <= limit and not occupied[dst]
                occupied[dst] = 1
                phi.append(dst)
                continue

            owner, target, addr, offset, kind, old, new = (f.split(b'=')[1] for f in fields)
            owner, old, offset = int(owner), int(old), int(offset)
            i = old - limit
            assert 1 <= i <= moved and int(new) == phi[i]
            assert owner == 2 or limit < owner <= limit + moved
            assert int(target) == (2 if owner == 2 else phi[owner - limit])
            data = block(int(addr))
            assert struct.unpack_from('<I', data, offset)[0] == old
            assert struct.unpack_from('<I', data, 0)[0] == owner
            pos = (i - 1) % stride
            if kind == b'name':
                parent = 2 if pos == 0 else old - pos if (pos - 1) % 128 == 0 else old - (pos - 1) % 128
                assert owner == parent and offset >= 24 and not names[i]
                names[i] = 1
            elif kind == b'dot':
                assert owner == old and offset == 0 and not dots[i]
                assert pos == 0 or (pos - 1) % 128 == 0
                dots[i] = 1
            else:
                child = owner - limit
                assert kind == b'dotdot' and pos == 0 and offset == 12
                assert 1 <= owner - old < stride and (owner - old - 1) % 128 == 0
                assert not parents[child]
                parents[child] = 1
        finish()
        assert done == strategies
        print('All destinations, directory owners, references and source offsets OK')


for branches in (2, 128):
    limit = populate(branches)
    before = image.stat()
    report = Path(f'summary-{branches}')
    if reference:
        old = Path(f'previous-{branches}')
        analyze(reference, old, '--plan-journal')
    stats = analyze(binary, report, '--plan-journal')
    if reference:
        recommend['compare_previous'](report, old)
    recommend['verify'](report.read_text())
    summaries(report, branches)
    if branches == 2:
        opts = ['--inode-policy=full', '--inode-map', '--write-map', '--journal-map']
        analyze(binary, Path('small-ram'), *opts, disk=False)
        analyze(binary, Path('small-ext'), *opts)
        compare(Path('small-ram'), Path('small-ext'))
    else:
        assert stats['index_read_bytes'] < 12 * 1024**3
        assert stats['index_write_bytes'] < 2 * 1024**3
        assert 0 < stats['peak_rss_kib'] < 32 * 1024
    details = Path(f'details-{branches}')
    analyze(binary, details, '--inode-map', '--plan-journal')
    check_details(details, limit, branches)
    assert before.st_ctime_ns == image.stat().st_ctime_ns
    image.rename(f'checked-{branches}.img')
