# SPDX-License-Identifier: GPL-2.0-only
"""Same free count, different capacity for contiguous 16-block inode tables."""
from contextlib import nullcontext
from pathlib import Path
from runpy import run_path
import re
import subprocess as sp
from time import monotonic

if not __debug__ or Path.cwd() != Path('/tmp'):
    raise SystemExit('run through the isolated test wrapper')

suite = Path(__file__).resolve().parent
pressure = run_path(suite/'pressure.py')
fragmented = run_path(suite/'converter-fragmented.py')
tree = run_path(suite/'populated.py')['check']
name = pressure['NAME']
run, edit = pressure['run'], pressure['edit']
geometry, gaps = pressure['geometry'], pressure['free_map']
groups, width = 6400, 16
size = 209356343 - 568000
analyzer = 'target/release/ext4-group-analyze'
converter = 'target/release/ext4-group-convert'


def fixture(source, fits):
    assert geometry(source) == (209356343, 128)
    assert name + '/' not in run('debugfs', '-R', 'ls -p /', source)
    edit(source, [f'write /dev/null {name}', f'fallocate {name} 0 {size-1}',
                  f'sif {name} size {size*4096}'])
    rows = pressure['extents'](source)
    assert sum(row[2] for row in rows) == size
    # Keep the same number of cuts at the same logical starts in both cases.
    starts = [a+k for a, _, n in rows for k in (128, 256) if n > k+128][:8192]
    lengths = [16]*7168 + [8]*1024 if fits else [15]*8192
    assert len(starts) == len(lengths) and sum(lengths) == 122880
    edit(source, [f'punch {name} {a} {a+n-1}' for a,n in zip(starts, lengths)])
    assert sum(row[2] for row in pressure['extents'](source)) == size - sum(lengths)
    return pressure['fingerprint'](source)


def tables(source, ipg):
    rows = run('dumpe2fs', '-g', source).splitlines()
    starts = [int(line.split(':')[-1]) for line in rows if line and line[0].isdigit()]
    blocks = {b for a in starts for b in range(a, a+ipg//16)}
    assert len(starts) == groups and len(blocks) == groups*(ipg//16)
    return blocks


def free(source):
    return {b for a, end in gaps(source) for b in range(a, end)}


def verify(source, ipg, original, digest):
    run('e2fsck', '-fn', source)
    assert geometry(source)[1] == ipg
    assert pressure['fingerprint'](source) == digest
    assert tree(source, extra_file=(name, size*4096)) == original


def refusal(args, reason):
    result = sp.run(args, capture_output=True, text=True)
    assert result.returncode == 1 and reason in result.stderr, (args, result.stderr[-500:])
    assert 'operation op=' not in result.stdout
    print(result.stderr.strip())


def check_journal(source, areas):
    with open(source, 'rb') as f:
        class Pages:
            def __getitem__(self, span):
                f.seek(span.start)
                return f.read(span.stop-span.start)
        fragmented['check_map'](Pages(), areas, [row[2] for row in areas[:2]])


def exercise(target, access, stamp):
    def empty():
        assert 'journal=not_found' in run(converter, 'status', *target)

    def action(cmd, *options):
        print('running', cmd)
        start = monotonic()
        log = run(converter, cmd, *target, '--isolated', '--progress=off',
                  '--memory-gib', '16', *options)
        print(cmd, 'elapsed_s', round(monotonic() - start, 3))
        for line in log.splitlines():
            if line.startswith(('paused ', 'cleaned ', 'direct_forward ', 'direct_undo ')):
                print(line)
        return log

    empty()
    with access(False) as src:
        run('e2fsck', '-fn', src)
        original = tree(src)
        initial = gaps(src)
        old = tables(src, 128)
    for fits in (True, False):
        empty()
        with access(True) as src:
            assert tree(src) == original
            print('layout', '16 and 8' if fits else '15')
            digest = fixture(src, fits)
        with access(False) as src:
            verify(src, 128, original, digest)
            pool = free(src)
            assert old == tables(src, 128) and old.isdisjoint(pool)
        common = [analyzer, *target, '--map-memory-mib=1']
        auto = [*common, '--bootstrap-journal=auto', '--ipg=256']
        prepare = ['--ipg=256', '--map-memory-mib=1', '--pause-before-commit', '--verify-data=full']
        if fits:
            count = len(pool)
            info, journal, areas = fragmented['reservation'](run(*auto), pool)
            # Repeat the first journal placement on the negative fixture
            # without requiring the automatic growth check to succeed.
            manual = [*common, '--bootstrap-journal='+info['copy_blocks'],
                      '--scratch-blocks='+info['scratch_blocks']]
        else:
            assert len(pool) == count
            _, journal, areas = fragmented['reservation'](run(*manual), pool)

        available = (pool - journal) | old
        slots = fragmented['capacity'](available, width)
        print('free', count, 'journal', len(journal), 'usable', len(available),
              'required', groups*width, 'slots', slots, 'need', groups)
        assert len(available) >= groups*width and (slots >= groups) == fits
        if fits:
            before = stamp()
            log = action('prepare', *prepare)
            assert 'paused PREPARED' in log
            after = stamp()
            print('prepare write indicators', before, after)
            assert before != after
            op = re.search(r'operation op=([0-9a-f]{32}) ', log)[1]
            with access(False) as src:
                check_journal(src, areas)
            assert 'paused VERIFIED' in action('apply', '--op', op)
            with access(False) as src:
                verify(src, 256, original, digest)
                new = tables(src, 256)
                assert new <= available and free(src) == (pool | old) - new
                print('table blocks reused', len(new & old), 'new', len(new - old))
            assert 'cleaned phase=7 ' in action('rollback', '--op', op)
        else:
            reason = (f'bootstrap table fragmentation: table_blocks={width} '
                      f'candidate_max_slots={slots} required_tables={groups}')
            before = stamp()
            refusal(auto, reason)
            assert stamp() == before
            refusal([converter, 'prepare', *target, '--isolated', '--memory-gib', '16',
                     '--progress=off', *prepare], reason)
            assert stamp() == before
            print('unchanged write indicators', before)
        empty()
        with access(False) as src:
            verify(src, 128, original, digest)
            assert free(src) == pool and tables(src, 128) == old
            if fits:
                with open(src, 'rb') as f:
                    for _, _, a, n in areas:
                        f.seek(a*4096)
                        for offset in range(0, n, 1024):
                            length = min(1024, n-offset)*4096
                            assert f.read(length) == bytes(length), (a+offset, n)
                print('zeroed journal blocks', len(journal))
        with access(True) as src:
            assert pressure['fingerprint'](src) == digest
            edit(src, ['rm '+name])
        with access(False) as src:
            run('e2fsck', '-fn', src)
            assert gaps(src) == initial and tree(src) == original
    empty()
    print('growth: equal free space, placement, rollback and refusal OK')


if __name__ == '__main__':
    image = Path('test.img')
    assert image.is_file() and not image.is_symlink() and image.stat().st_nlink == 1
    exercise(['--image', image], lambda write: nullcontext(image), lambda: image.stat().st_ctime_ns)
