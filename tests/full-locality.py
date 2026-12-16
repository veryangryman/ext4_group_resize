# SPDX-License-Identifier: GPL-2.0-only
"""Compare policies at fixed layout. Run inside live-inodes.sh --full."""
from decimal import Decimal
from itertools import zip_longest
from pathlib import Path
import re
import runpy
import subprocess as sp
import sys

recommend = runpy.run_path(str(Path(__file__).with_name("recommendations.py")))

exe = '/tmp/target/release/ext4-group-analyze'
previous = sys.argv[1]
image = Path('live.img')
scratch = Path('scratch')
scratch.mkdir()


def populate(tree):
    groups = 512 if tree == 'scattered' else 4112
    with image.open('xb') as f:
        f.truncate(groups * (128 << 20))
    sp.run(['mkfs.ext4', '-q', '-b', '4096', '-I', '256', '-g', '32768',
            '-G', '16', '-N', str(groups * 2048), '-J', 'size=128',
            '-O', 'meta_bg,^resize_inode,^orphan_file',
            '-E', 'lazy_itable_init=1,lazy_journal_init=1,nodiscard', image], check=True)
    sp.run(['/tmp/populate', tree], check=True)
    image.chmod(0o444)
    sp.run(['e2fsck', '-fn', image], check=True)


def run(binary, path, ipg, detail=False, disk=True):
    # No --ipg for the standalone operation.
    opts = [] if ipg == 2048 else [f'--ipg={ipg}']
    if disk:
        opts += ['--index-dir', scratch, '--map-memory-mib=1']
    if detail:
        opts += ['--inode-map', '--write-map', '--journal-map']
    with path.open('wb') as out:
        p = sp.run([binary, '--image', image, '--plan-journal', '--inode-policy=full',
                    '--stats', *opts], stdout=out, stderr=sp.PIPE, text=True)
    assert p.returncode == 0, p.stderr
    assert not list(scratch.iterdir())
    stats = {k: int(v) for k, v in re.findall(r'(\w+)=(\d+)', p.stderr)}
    print(path, ipg, {k: stats[k] for k in ('index_read_bytes', 'index_write_bytes',
          'elapsed_ms', 'peak_rss_kib') if k in stats})
    return stats


def normalized(path, compact=False):
    with path.open('rb') as f:
        for line in f:
            if line.startswith(b'external_index='):
                continue
            if compact and line.startswith((b'assignment ', b'reference ', b'write_range ',
                                            b'virtual_gdt ', b'virtual_super ', b'journal_range ')):
                continue
            yield line.split(b' map_bytes=')[0]


def compare(left, right):
    for a, b in zip_longest(left, right):
        assert a == b, (a, b)


def verify(report, ipg, used, mandatory):
    layouts = ['identity'] if ipg == 2048 else ['anchor', 'preserve', 'separate']
    plans = {(s, p): {} for s in layouts for p in ['hybrid', 'full']}
    for line in report.read_text().splitlines():
        tag = line.partition(' ')[0]
        if tag not in ('mapping=verified', 'references', 'virtual_links=verified',
                       'write_set=verified', 'journal_space=found', 'journal_space=not_needed',
                       'locality', 'stat_scan') or 'strategy=' not in line:
            continue
        if tag == 'locality' and 'sample=all' not in line:
            continue
        row = dict(pair.split('=', 1) for pair in line.split()[1:])
        assert int(row['ipg']) == ipg
        plan = plans[row['strategy'], row['policy']]
        name = tag.partition('=')[0]
        assert name not in plan
        plan[name] = {k: int(v) if v.isdecimal() else v for k, v in row.items()}

    for (layout, policy), plan in plans.items():
        m, refs, links, w, j, loc, walk = (plan[k] for k in (
            'mapping', 'references', 'virtual_links', 'write_set', 'journal_space',
            'locality', 'stat_scan'))
        n = m['total_moves']
        assert m['used'] == used == m['retained'] + n
        assert m['mandatory_moves'] == mandatory == n - m['additional_moves']
        assert policy == 'full' or m['additional_moves'] == 0
        assert loc['objects'] == loc['data_objects'] == used - 10
        c, f, score = (Decimal(loc[k]) for k in ('mean_c', 'mean_f', 'mean_s'))
        assert abs((c + f) / 2 - score) <= Decimal('0.000001')
        assert refs['changed_names'] >= n
        assert links['edits'] == sum(refs['changed_' + k] for k in ('names', 'dot', 'dotdot'))
        assert links['directory_blocks'] == refs['affected_dir_blocks']
        writes, undo = w['write_blocks'], w['undo_blocks']
        assert writes == undo + w['new_blocks']
        if layout == 'identity' and policy == 'hybrid':
            assert n == writes == j['reserved_blocks'] == 0
        else:
            copy = writes + undo + (writes + 45) // 46 + (n + 511) // 512 + 1
            assert j['copy_blocks'] == copy
            assert j['reserved_blocks'] == 4 + 2 * (copy + j['map_blocks']) + j['spare_blocks']
        print(ipg, layout, policy, 'moves', n, 'C', c, 'F', f, 'S', score,
              'sum_k', walk['sum_k'], 'W', writes, 'undo', undo, 'J', j['reserved_blocks'])
        if policy == 'full':
            base = plans[layout, 'hybrid']
            assert walk['distinct_children'] == base['stat_scan']['distinct_children']
            baseline = Decimal(base['locality']['mean_s'])
            assert score <= baseline
            print('   gain_pct', round(100 * (baseline - score) / baseline, 7),
                  'extra_moves', m['additional_moves'],
                  'delta_W', writes - base['write_set']['write_blocks'],
                  'delta_J', j['reserved_blocks'] - base['journal_space']['reserved_blocks'])


for tree, used, above, targets in [('scattered', 66059, 49536, [512, 2048, 4096]),
                                   ('128', 2097291, 1048640, [512, 2048])]:
    populate(tree)
    before = image.stat().st_ctime_ns
    for ipg in targets:
        report = Path('summary')
        stats = run(exe, report, ipg)
        recommend['verify'](report.read_text())
        verify(report, ipg, used, above if ipg == 512 else 0)
        assert 0 < stats['peak_rss_kib'] < 32 * 1024
        assert 0 < stats['index_read_bytes'] < (2 if tree == 'scattered' else 24) << 30
        if previous:
            run(previous, Path('previous'), ipg)
            recommend['compare_previous'](report, Path('previous'))
        if tree == 'scattered':
            ram, disk = Path('ram'), Path('external')
            run(exe, ram, ipg, detail=True, disk=False)
            run(exe, disk, ipg, detail=True)
            compare(normalized(ram), normalized(disk))
            compare(normalized(report), normalized(disk, compact=True))
    assert before == image.stat().st_ctime_ns
    image.rename(tree + '.img')
    print('All plans verified for', tree)
