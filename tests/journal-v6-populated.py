# SPDX-License-Identifier: GPL-2.0-only
"""Run inside journal-v6.sh's private tmpfs. Report only verified trials."""
from array import array
import contextlib
import os
import re
from pathlib import Path
import runpy
import struct
import subprocess as sp
import sys

assert __debug__ and Path.cwd() == Path('/tmp')
tree = runpy.run_path(str(Path(__file__).with_name('live-tree.py')))
stages = ['first', 'source_init', 'second_write', 'views', 'journal_publish']


def mixed_source():
    image = Path('live.img')
    with image.open('xb') as f:
        f.truncate(122240*4096)
    sp.run(['mkfs.ext4', '-q', '-b', '4096', '-I', '256', '-g', '1536',
            '-G', '8', '-N', '163840', '-J', 'size=16',
            '-O', 'meta_bg,^resize_inode,^orphan_file,^metadata_csum_seed',
            '-E', 'lazy_itable_init=1,lazy_journal_init=1,nodiscard', image], check=True)
    sp.run(['debugfs', '-w', '-R', 'set_super_value first_meta_bg 1', image], check=True)
    # Only the empty artificial source may be repaired. All subsequent checks use -fn.
    repair = sp.run(['e2fsck', '-fy', image], stdout=sp.PIPE)
    assert repair.returncode in (0, 1), repair.stdout[-500:]
    sp.run(['tune2fs', '-L', 'mixed', image], check=True)
    sp.run(['/tmp/populate', '2', 'mixed'], check=True)
    # Changing first_meta_bg allocated legacy copies without seeding their
    # descriptors. Populate these only on the initial synthetic source.
    with image.open('r+b') as f:
        primary = os.pread(f.fileno(), 4096, 4096)
        for group in (1, 3, 5, 7, 9, 25, 27, 49):
            assert os.pwrite(f.fileno(), primary, (group*1536+1)*4096) == 4096
    info = sp.check_output(['dumpe2fs', image], text=True)
    gaps = []
    for line in re.findall(r'^  Free blocks: *(.*)$', info, re.M):
        for item in line.split(', '):
            if item:
                ends = list(map(int, item.split('-')))
                gaps.append(range(ends[0], ends[-1]+1))
    assert sum(map(len, gaps)) == int(re.search(r'^Free blocks: +(\d+)', info, re.M)[1])
    # The allocator needs two control pairs and one contiguous spare extent.
    assert all(any(x in g and x+1 in g for g in gaps) for x in (24448, 97792))
    large = sorted((len(g) for g in gaps if len(g) >= 16), reverse=True)
    print(f'mixed intervals={len(gaps)} large={large}', flush=True)
    assert len(large) == 3 and large[0] >= 256 and large[2] >= 64
    with image.open('rb') as f:
        for gap in gaps:
            assert os.pread(f.fileno(), len(gap)*4096, gap.start*4096) == bytes(len(gap)*4096)


def inspect(path, pairs=None):
    branches = int(os.environ['E4GR_BRANCHES'])
    original = array('Q')
    original.frombytes(Path('addresses').read_bytes())
    moves = None
    if pairs:
        raw = Path(pairs).read_bytes()
        moves = dict(struct.iter_unpack('<II', raw))
        assert moves and len(moves)*8 == len(raw) and all(k != v for k, v in moves.items())
    mixed = os.environ.get('E4GR_MIXED_IPG')
    opts = {}
    if mixed:
        size = Path(path).stat().st_size//4096
        with open(path, 'rb') as f:
            sb = os.pread(f.fileno(), 1024, 1024)
        assert struct.unpack_from('<I', sb, 260)[0] == 1
        assert struct.unpack_from('<I', sb, 96)[0] & 0x10  # META_BG
        assert struct.unpack_from('<I', sb, 4)[0] == size
        opts = dict(groups=(size+1535)//1536, split=63489)
        if not pairs:
            sp.run(['cmp', 'live.img', path], check=True)
    target = int(mixed or 512)
    tree['inspect'](branches, target if pairs else 2048, original, restored=not pairs,
                    path=Path(path), moves=moves, **opts)


def run(unit, branches, policy, mode):
    env = dict(os.environ, E4GR_BRANCHES=str(branches), E4GR_POLICY=policy,
               E4GR_ASSIGNMENT=mode, MALLOC_ARENA_MAX='1')
    test = 'journal::v6::plan::ext4::lab::populated::linked'
    result = sp.run([unit, '--exact', '--ignored', '--nocapture', test],
                    env=env, stdout=sp.PIPE, text=True, timeout=900)
    if result.returncode:
        print(result.stdout[-2000:], file=sys.stderr)
        result.check_returncode()
    row, = [line for line in result.stdout.splitlines() if line.startswith('linked_v6 ')]
    *measurements, checkpoint, plan = row.split()[1:]
    assert all(len(bytes.fromhex(h)) == 32 and int(h, 16) for h in (checkpoint, plan))
    values = list(map(int, measurements))
    assert len(values) == 12 and min(values) > 0
    times, total = values[5:10], values[-2]
    assert sum(times) == total
    print(f'{branches} {policy} {mode} prepare={total/1e9:.3f}s peak={values[4]}KiB',
          *(f'{name}={100*t/total:.1f}%' for name, t in zip(stages, times)),
          file=sys.stderr)
    return [branches, policy, branches*128*127, branches*129, branches*128, *values,
            mode, checkpoint, plan]


def main(unit, scale):
    print('branches', 'policy', 'files', 'dirs', 'aliases', 'moves', 'W', 'U',
          'packets', 'peak_kib', *(name+'_ns' for name in stages), 'prepare_ns',
          'reopen_ns', 'assignment', 'checkpoint', 'plan', sep='\t', flush=True)
    for branches in ([2, 8] if scale == 'all' else [int(scale)]):
        with contextlib.redirect_stdout(sys.stderr):
            tree['create'](branches)
            original, _ = tree['inspect'](branches, 2048)
            tree['controls'](branches, original)
            Path('addresses').write_bytes(original.tobytes())
        for policy in ['hybrid', 'full']:
            mode = os.environ['E4GR_AB']
            modes = ['recompute', 'reuse'] if mode == 'both' else [mode]
            rows = [run(unit, branches, policy, m) for m in modes]
            for row in rows[1:]:
                assert row[:9] == rows[0][:9] and row[-2:] == rows[0][-2:], 'different plans'
            for row in rows:
                print(*row, sep='\t', flush=True)
        Path('live.img').unlink()
        Path('addresses').unlink()


def cycle(unit, branches, mixed=None, damaged_copy=None, mode='mixed'):
    env = dict(os.environ, E4GR_BRANCHES=str(branches))
    env.pop('E4GR_MIXED_IPG', None)
    env.pop('E4GR_DAMAGED_PAIRS', None)
    env.pop('E4GR_PAIRS_EIO', None)
    env.pop('E4GR_PACKET_EIO', None)
    if mixed:
        env['E4GR_MIXED_IPG'] = str(mixed)
    if damaged_copy is not None:
        assert mixed and damaged_copy in (0, 1)
        key = 'E4GR_PACKET_EIO' if mode == 'packet-eio' else 'E4GR_DAMAGED_PAIRS'
        env[key] = str(damaged_copy)
        if mode == 'high-eio':
            env['E4GR_PAIRS_EIO'] = '1'
    test = 'journal::v6::plan::ext4::lab::populated::device_cycle'
    result = sp.run([unit, '--exact', '--ignored', '--nocapture', test],
                    env=env, text=True,
                    stdout=sp.PIPE, timeout=1800)
    if result.returncode:
        print(result.stdout[-2500:], file=sys.stderr)
        result.check_returncode()
    assert result.stdout.count('cycle_v6 ') == 2
    if mixed:
        assert all(f'growth ipg={mixed} groups={g}' in result.stdout for g in (96, 192))
        status = 'FinishFixedOnly' if mode == 'packet-eio' else 'Finish'
        for outcome in (1, 2):
            assert result.stdout.count(f'status={status}({outcome})') == 1
        if damaged_copy is not None:
            for rollback, stream in (('true', 'UNDO'), ('false', 'REDO')):
                case = f'target={mixed} damaged_copy={damaged_copy} rollback={rollback} '
                if mode == 'packet-eio':
                    assert result.stdout.count('packet_recovered ' + case + f'stream={stream} ') == 1
                else:
                    assert result.stdout.count('pairs_recovered ' + case) == 1
                assert result.stdout.count('eio_held ' + case) == int(mode.endswith('-eio'))
        else:
            assert not any(marker in result.stdout for marker in
                           ('pairs_recovered ', 'packet_recovered ', 'eio_held '))
    for line in result.stdout.splitlines():
        if line.startswith(('v6 ', 'cycle_v6 ', 'checked ', 'growth ', 'pairs_recovered ',
                            'packet_recovered ', 'eio_held ')):
            print(line)


if sys.argv[1] == 'inspect':
    inspect(*sys.argv[2:])
elif sys.argv[2] in ('mixed', 'high-recovery', 'high-eio', 'packet-eio'):
    mixed_source()
    original, _ = tree['inspect'](2, 2048, split=63489)
    tree['controls'](2, original, split=63489)
    Path('addresses').write_bytes(original.tobytes())
    for target in (896, 512):
        for damaged_copy in ((None,) if sys.argv[2] == 'mixed' else (0, 1)):
            cycle(sys.argv[1], 2, target, damaged_copy, mode=sys.argv[2])
elif sys.argv[2] == 'cycle':
    scale = os.environ['E4GR_SCALE']
    branches = 8 if scale == 'all' else int(scale)
    tree['create'](branches)
    original, _ = tree['inspect'](branches, 2048)
    tree['controls'](branches, original)
    Path('addresses').write_bytes(original.tobytes())
    cycle(sys.argv[1], branches)
elif sys.argv[2] == 'indexes':
    tree['create'](8)
    original, _ = tree['inspect'](8, 2048)
    tree['controls'](8, original)
    Path('addresses').write_bytes(original.tobytes())
    test = 'journal::v6::plan::ext4::lab::populated::index_recovery'
    result = sp.run([sys.argv[1], '--exact', '--ignored', '--nocapture', test],
                    env=dict(os.environ, E4GR_BRANCHES='8', MALLOC_ARENA_MAX='1'),
                    text=True, stdout=sp.PIPE, timeout=900)
    if result.returncode:
        print(result.stdout[-2000:], file=sys.stderr)
        result.check_returncode()
    summaries = [line for line in result.stdout.splitlines() if line.startswith('indexes_v6 ')]
    assert [line.split()[1] for line in summaries] == ['full=false', 'full=true']
    print(*summaries, sep='\n')
else:
    main(*sys.argv[1:])
