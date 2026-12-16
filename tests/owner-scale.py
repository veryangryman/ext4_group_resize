# SPDX-License-Identifier: GPL-2.0-only
"""Exercise owner, link and sampling windows together in the private test tmpfs."""
import hashlib
import json
import os
from pathlib import Path
import subprocess as sp
import sys
from tempfile import TemporaryDirectory
from time import monotonic

assert __debug__ and Path.cwd() == Path('/tmp')
with open('units.json') as stream:
    unit, = [d['executable'] for d in map(json.loads, stream)
             if d.get('executable') and d['target']['name'] == 'ext4_group_analyze']
cli = '/tmp/target/release/ext4-group-analyze'
block = 4096


def generate(lab, dirs, split):
    tree = lab / 'tree'
    tree.mkdir()
    # Identical counts of nonzero blocks in both layouts. Only f00 has
    # four blocks, either contiguous in the file or separated by holes.
    for i in range(dirs):
        folder = tree / f'd{i:04}'
        folder.mkdir()
        for j in range(16):
            data = (16*i+j+1).to_bytes(4, 'little') * (block // 4)
            if j == 0:
                data = (bytes(block) if split else b'').join([data] * 4)
            (folder / f'f{j:02}').write_bytes(data)
    os.link(tree / 'd0000/f00', folder / 'alias')
    image = lab / 'image'
    with image.open('xb') as f:
        f.truncate(512 << 20)
    sp.run(['mkfs.ext4', '-q', '-b', '4096', '-I', '256', '-N', '81920',
            '-d', tree, '-O', 'meta_bg,^resize_inode,^orphan_file', image], check=True)
    image.chmod(0o444)
    sp.run(['e2fsck', '-fn', image], check=True, stdout=sp.DEVNULL)
    return image


def digest(image):
    with image.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').digest()


def line(log, prefix):
    found = [s for s in log.splitlines() if s.startswith(prefix)]
    assert len(found) == 1, (prefix, log[-1000:])
    return found[0]


def fields(row):
    return dict(token.split('=', 1) for token in row.split()[1:])


def measure(image, dirs, split, mode, budget, link_limit=None, memory=None):
    blocks = 19 * dirs
    name, arg, extra = [
        ('metadata', 0, []),
        ('blocks', blocks // 2 * block, ['--sample-bytes', str(blocks // 2 * block)]),
        ('files', 500000, ['--sample-ppm', '500000']),
        ('full', 0, []),
    ][mode]
    env = dict(os.environ, E4GR_TEST_OWNER_IMAGE=str(image), E4GR_TEST_OWNER_VERIFY=f'{mode}:{arg}')
    for key in ('MEMORY_GIB', 'OWNER_BYTES', 'LINK_BYTES', 'MANIFEST_BYTES'):
        env.pop('E4GR_TEST_' + key, None)
    options = ['--map-memory-mib', '16']
    if memory is None:
        env.update(E4GR_TEST_OWNER_BYTES=str(budget // 8),
                   E4GR_TEST_LINK_BYTES=str(link_limit or budget), E4GR_TEST_MANIFEST_BYTES=str(budget))
    elif memory == 'auto':
        options = []
    else:
        env['E4GR_TEST_MEMORY_GIB'] = str(memory)
        options = ['--memory-gib', '16'] if memory == 16 else [f'--memory-gib={memory}']
    start = monotonic()
    p = sp.run([unit, '--exact', 'inventory::bounded::file_profile', '--ignored', '--nocapture'],
               env=env, capture_output=True, text=True)
    elapsed = monotonic() - start
    assert p.returncode == 0, (p.stderr, p.stdout)
    root = line(p.stdout, 'owner_root=').split('=')[1]
    direct = int(line(p.stdout, 'owner_direct_bytes=').split('=')[1])
    coverage = line(p.stdout, 'coverage ')
    c = fields(coverage)
    stats = fields(line(p.stdout, 'actual_owners '))
    s = {k: int(v) for k, v in stats.items()}
    assert s['targets'] == 17 * dirs + 2 and s['directories'] == dirs + 2, s
    assert int(c['eligible_files']) == 16 * dirs and int(c['eligible_blocks']) == blocks, c
    if mode == 2:
        assert int(c['complete_files']) == 8 * dirs and int(c['partial_files']) == 0, c
    else:
        assert int(c['selected_blocks']) == (blocks if mode == 3 else arg // block), c
    assert s['data_spans'] >= (19 if split else 16) * dirs, s
    assert s['metadata_spans'] + s['data_spans'] == s['rows'], s
    assert s['window_bytes'] + s['link_bytes'] <= budget, s
    assert s['scans'] == sum(s[k + '_scans'] for k in ('physical', 'link', 'manifest')), s
    width = s['window_bytes'] // 24
    assert s['physical_scans'] == (s['rows'] - 1) // width, s
    assert s['index_limit'] == budget
    if memory is not None:
        assert s['scans'] == 0 and s['link_passes'] == 1, s
        assert width == s['rows']
    elif dirs == 4096 or budget < 512 << 10:
        assert s['link_passes'] > 1 and s['directory_spans'] > width and s['data_spans'] > width, s
        assert s['link_scans'] > 0 and s['manifest_scans'] > 0, s
        assert s['data_spans'] * 16 > s['link_bytes'], s
        if link_limit is not None:
            assert s['link_bytes'] <= link_limit < 4 * int(c['eligible_files']), s
        elif mode == 2:
            # One pass for file ranks and one for hashing after metadata.
            assert 4 * int(c['eligible_files']) <= s['link_bytes'], s
            m = (s['metadata_spans'] + width - 1) // width
            f = (s['data_spans'] + width - 1) // width
            assert s['manifest_scans'] <= m + 2*f, s
    # Read the same immutable file with the regular CLI and its full RAM index.
    run = sp.run([cli, '--image', image, '--verify-data', name, *extra, '--stats', *options,
                  '--manifest-seed', '07' * 16, '--expect-manifest', root],
                 text=True, capture_output=True)
    assert run.returncode == 0, run.stderr
    result = run.stdout
    if memory is not None:
        source = 'half_memtotal' if memory == 'auto' else 'explicit'
        target = host_half() if memory == 'auto' else memory << 30
        assert line(run.stderr, 'memory_source=') == (
            f'memory_source={source} memory_target_bytes={target} index_limit_bytes={budget}')
    else:
        assert ' index_limit_bytes=16777216' in run.stderr
    if memory is not None:
        prediction = sp.check_output([cli, '--image', image, '--estimate-memory', *options], text=True)
        ram = fields(line(prediction, 'ram_indexes=inventory '))
        assert ram['map_bytes'] == fields(line(result, 'inventory=verified '))['map_bytes']
        recovery = fields(line(prediction, 'recovery_indexes=post_s '))
        for key in ('link_passes', 'physical_rescans', 'owner_window_bytes', 'link_window_bytes'):
            actual = dict(physical_rescans='physical_scans', owner_window_bytes='window_bytes',
                          link_window_bytes='link_bytes').get(key, key)
            assert int(recovery[key]) == s[actual], (recovery, s)
        assert recovery['single_pass'] == 'true'
    assert line(result, 'coverage ') == coverage
    assert int(fields(line(result, 'manifest=match '))['manifest_read_bytes']) == direct
    print(f"mixed dirs={dirs} split={int(split)} mode={name} budget={budget} "
          f"rows={s['rows']} extents={s['data_spans']} dir_spans={s['directory_spans']} "
          f"index={s['window_bytes'] + s['link_bytes']} passes={s['link_passes']} "
          f"scans={s['physical_scans']}+{s['link_scans']}+{s['manifest_scans']}={s['scans']} "
          f"lib={s['lib_bytes']} direct={direct} elapsed={elapsed:.3f}s")
    return s, (root, coverage, direct)


def exercise(dirs, split, modes, budget):
    with TemporaryDirectory(dir='/tmp') as tmp:
        image = generate(Path(tmp), dirs, split)
        before = digest(image)
        rows = [measure(image, dirs, split, mode, budget) for mode in modes]
        if budget == 16 << 10:
            # Fit one fewer byte than the per-file table would need.
            reference, expected = rows[modes.index(2)]
            fallback, actual = measure(image, dirs, split, 2, budget, 4 * 16 * dirs - 1)
            assert actual == expected
            assert fallback['manifest_scans'] > reference['manifest_scans']
        assert digest(image) == before
        return [stats for stats, _ in rows]


def host_half():
    return int(line(Path('/proc/meminfo').read_text(), 'MemTotal:').split()[1]) * 512


def check_limits(image):
    # Include a clipped final growth as well as a genuine shortage.
    for mib in (1, 3, 4, 5, 6, 7, 8):
        args = [cli, '--image', image, '--map-memory-mib', str(mib)]
        report = sp.check_output([*args, '--estimate-memory'], text=True)
        if mib == 1:
            print(report.strip())
            for row in report.splitlines():
                if row.startswith('planner='):
                    assert 'index_fits=false' in row and 'within_target=false' in row
        for scope, command in (('inventory', '--inventory'), ('with_references', '--plan-inodes')):
            forecast = fields(line(report, f'ram_indexes={scope} '))
            actual = sp.run([*args, command], capture_output=True, text=True)
            if forecast['fits'] == 'true':
                assert actual.returncode == 0, (forecast, actual.stderr)
                assert fields(line(actual.stdout, 'inventory=verified '))['map_bytes'] == forecast['map_bytes']
            else:
                assert actual.returncode == 1 and 'inventory index memory limit reached' in actual.stderr
            print(f"limit={mib} scope={scope} fits={forecast['fits']} map_bytes={forecast['map_bytes']}")


def check_planners(image):
    args = [cli, '--image', image, '--memory-gib=16', '--stats']
    report = sp.run([*args, '--estimate-memory', '--inventory'], check=True, capture_output=True, text=True)
    base = fields(line(report.stdout, 'planner_space=ram '))
    assert base['range_source'] == 'verified'
    print(line(report.stdout, 'planner_space=ram '))
    for policy in ('hybrid', 'full'):
        model, = [r for r in report.stdout.splitlines()
                  if r.startswith('planner=inodes ') and f'policy={policy} ' in r]
        print(model)
        phases = [dict(t.split('=') for t in row.split()) for row in report.stderr.splitlines()
                  if row.startswith('planner_phase=') and f'policy={policy} ' in row]
        assert len(phases) == (6 if policy == 'full' else 5)
        assert max(int(p['modeled_bytes']) for p in phases) == int(fields(model)['modeled_bytes'])
        assert all(int(p['modeled_bytes']) == int(p['array_bytes']) + int(p['tree_payload_bytes'])
                   for p in phases)
        run = sp.run([*args, '--plan-inodes', '--inode-policy', policy], check=True,
                     capture_output=True, text=True)
        observed = fields(line(run.stderr, 'planner_resident=ram '))
        assert observed['space_bytes'] == base['space_bytes']
        assert int(observed['mapping_bytes']) <= int(base['mapping_bytes'])
        assert fields(model)['index_fits'] == 'true'
        assert fields(model)['mandatory_moves'] == '0'
        assert f'policy={policy} used=' in run.stdout
        print(policy, line(run.stderr, 'planner_resident=ram '), line(run.stderr, 'elapsed_ms='))


def exercise_ram(dirs):
    with TemporaryDirectory(dir='/tmp') as tmp:
        image = generate(Path(tmp), dirs, True)
        before = digest(image)
        for options in (['--memory-gib=0'], ['--memory-gib=-1'], ['--memory-gib=1.5'],
                        ['--memory-gib=18446744073709551615'], ['--memory-gib=16', '--memory-gib=32']):
            bad = sp.run([cli, '--image', image, '--inventory', *options], capture_output=True)
            assert bad.returncode == 2 and not bad.stdout and b'--memory-gib' in bad.stderr
        if dirs == 4096:
            check_limits(image)
            check_planners(image)
        expected = None
        for memory in ('auto', 16, 32):
            target = host_half() if memory == 'auto' else memory << 30
            _, result = measure(image, dirs, True, 2, target * 3 // 4, memory=memory)
            if expected is None:
                expected = result
            assert result == expected
        assert digest(image) == before


if sys.argv[1:] in (['matrix'], ['files']):
    for size in (512, 1024, 2048):
        exercise(size, True, [2], 512 << 10)
    modes = [2, 1, 0, 3] if sys.argv[1] == "matrix" else [2]
    split = exercise(4096, True, modes, 512 << 10)[0]
    packed, = exercise(4096, False, [2], 512 << 10)
    assert packed['data_spans'] < split['data_spans']
elif sys.argv[1:] == ['small']:
    exercise(128, True, [0, 1, 2, 3], 16 << 10)
    exercise_ram(128)
elif sys.argv[1:] == ['ram']:
    exercise_ram(4096)
else:
    raise ValueError('expected small, ram, files or matrix')
