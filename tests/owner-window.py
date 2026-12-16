# SPDX-License-Identifier: GPL-2.0-only
"""Same file-backed image, independent CLI index and terminal owner window."""
import json
import os
import re
import subprocess as sp
import sys
from pathlib import Path

image, case = sys.argv[1:]
with open('/tmp/units.json') as stream:
    unit, = [d['executable'] for d in map(json.loads, stream)
             if d.get('executable') and d['target']['name'] == 'ext4_group_analyze']
assert __debug__ and Path.cwd() == Path('/tmp')
if case == 'links':
    # Exceed the full 512 KiB with link targets alone. Keep physical
    # ownership small so this exercises an independent scaling axis.
    tree = Path('many-names')
    tree.mkdir()
    for i in range(256):
        folder = tree / f'd{i:03}'
        folder.mkdir()
        for j in range(256):
            (folder / f'f{j:03}').touch()
    (tree / 'd000/f000').write_bytes(b'x' * 7000)
    os.link(tree / 'd000/f000', tree / 'd255/alias')
    with open(image, 'xb') as f:
        f.truncate(256 << 20)
    sp.run(['mkfs.ext4', '-q', '-b', '4096', '-I', '256', '-N', '73728',
            '-d', tree, '-O', 'meta_bg,^resize_inode,orphan_file', image], check=True)
    sp.run(['e2fsck', '-fn', image], check=True, stdout=sp.DEVNULL)
    os.chmod(image, 0o444)
if case == 'parents':
    # Force every non-root parent onto a higher inode number. Stay at
    # root for the unlink operations and check debugfs diagnostics too.
    with open(image, 'xb') as f:
        f.truncate(31 << 20)
    sp.run(['mkfs.ext4', '-q', '-b', '4096', '-I', '256', '-g', '1024', '-N', '4096',
            '-O', 'meta_bg,^resize_inode,^orphan_file', image], check=True)
    path = '/start'
    commands = [f'write /dev/null /tmp{i}' for i in range(63)] + ['mkdir /start']
    for i in reversed(range(63)):
        path += '/d'
        commands.extend([f'rm /tmp{i}', f'mkdir {path}'])
    Path('parent-data').write_bytes((bytes(4096) + b'z' * 4096) * 17)
    commands.extend([f'write parent-data {path}/clip', f'ln {path}/clip /alias',
                     f'set_inode_field {path}/clip links_count 2'])
    debug = sp.run(['debugfs', '-w', '-f', '-', image], input='\n'.join(commands)+'\n',
                   text=True, check=True, capture_output=True)
    assert all(line.startswith('debugfs ') for line in debug.stderr.splitlines()), debug.stderr
    sp.run(['e2fsck', '-fn', image], check=True, stdout=sp.DEVNULL)

    def inode(name):
        stat = sp.check_output(['debugfs', '-R', 'stat ' + name, image], text=True)
        return int(re.search(r'Inode: (\d+)', stat)[1])

    assert inode('/start') - inode(path) == 63
    os.chmod(image, 0o444)
budget = 24 if case in ('shared', 'bad') else 65536


def profile(window, limit=512 * 1024, links=512 * 1024):
    env = dict(os.environ, E4GR_TEST_OWNER_IMAGE=image, E4GR_TEST_OWNER_BYTES=str(window),
               E4GR_TEST_OWNER_VERIFY="2:500000",
               E4GR_TEST_MANIFEST_BYTES=str(limit), E4GR_TEST_LINK_BYTES=str(links))
    p = sp.run([unit, '--exact', 'inventory::bounded::file_profile', '--ignored', '--nocapture'],
               env=env, capture_output=True, text=True)
    assert p.returncode == 0, (p.stderr, p.stdout)
    return p.stdout


output = profile(budget, links=24 if case == 'parents' else 512 * 1024)
if case == 'bad':
    assert re.search(r'owner_failure=xattr block \d+: refcount 1 with 2 owners', output), output
    print('owner window: bad shared refcount rejected across windows')
    sys.exit()

root = re.search(r'^owner_root=([0-9a-f]{64})$', output, re.M)
assert root, output
result = sp.check_output(['/tmp/target/release/ext4-group-analyze', '--image', image,
                          '--verify-data', 'files', '--sample-ppm', '500000',
                          '--manifest-seed', '07'*16, '--map-memory-mib', '4',
                          '--expect-manifest', root[1]], text=True)
assert 'manifest=match ' in result, result[-500:]


def owner_stats(report):
    row, = [s for s in report.splitlines() if s.startswith('actual_owners ')]
    return {k: int(v) for k, v in (item.split('=') for item in row.split()[1:])}


line, = [s for s in output.splitlines() if s.startswith('actual_owners ')]
stats = owner_stats(output)
assert stats['window_bytes'] <= budget
if case in ('links', 'parents'):
    # All rows are available after the census, even across link windows.
    assert stats['scans'] == 0, stats
else:
    assert stats['scans'] > 1, stats
assert stats['link_bytes'] + stats['window_bytes'] <= 512 * 1024
if case == 'links':
    assert stats['targets'] == 2 + 256 * 257 and stats['link_passes'] == 2
    assert stats['links_preloaded'] == 0
    assert stats['targets'] * 8 > 512 * 1024
    coverage, = [s for s in output.splitlines() if s.startswith('coverage ')]
    assert coverage in result
    # The orphan file occupies an inode but has no directory entry. The
    # same full link index fits either after shrinking the owner window
    # or from the start. Change just the initial window reservation.
    reads = []
    for window, early in [(512 << 10, 0), (budget, 1)]:
        full = profile(window, limit=1 << 20, links=1 << 20)
        s = owner_stats(full)
        assert s['links_preloaded'] == early and s['link_passes'] == 1, s
        assert s['scans'] == 0 and s['window_bytes'] == stats['window_bytes'], s
        assert 'owner_root=' + root[1] in full and coverage in full, full
        reads.append(s['lib_bytes'])
    assert 0 < reads[1] < reads[0], reads
    print('owner window: one link pass, lib_bytes late/early', *reads)
elif case == 'parents':
    assert stats['link_passes'] == stats['targets'] == 67
    coverage, = [s for s in output.splitlines() if s.startswith('coverage ')]
    assert coverage in result
    exact = 67 * 8 + 66 * 16
    for links, passes in [(119, 17), (240, 7), (exact-1, 2), (exact, 1), (4096, 1)]:
        check = profile(budget, links=links)
        assert 'owner_root=' + root[1] in check and coverage in check, check
        assert f'link_passes={passes}\n' in check, check
        assert f'links_preloaded={int(links >= exact)} ' in check, check
    os.chmod(image, 0o600)
    sp.run(['debugfs', '-w', '-R', 'set_inode_field /alias links_count 3', image],
           check=True, stdout=sp.DEVNULL)
    os.chmod(image, 0o444)
    for links in (24, exact):
        bad = profile(budget, links=links)
        assert 'missing 1 directory links' in bad and 'owner_root=' not in bad, bad
elif case == 'large':
    assert stats['rows'] * 24 > 1 << 20
    windows = (stats['rows'] + 2729) // 2730
    # Census provides the first window, plus one directory-only refill.
    assert stats['scans'] <= 2 * windows, stats
else:
    assert case == 'shared' and stats['shared'] == 1 and stats['scans'] < 3 * stats['rows']
    exact = profile(65536, 48)
    assert 'window_bytes=24 link_bytes=24 ' in exact and 'owner_root=' + root[1] in exact, exact
    assert 'link_passes=' + str(stats['targets']) + '\n' in exact, exact
    short = profile(65536, 47)
    assert 'owner_failure=owner window too small' in short and 'owner_root=' not in short, short
    print('owner window: shared budget down to the last byte OK')
print('owner window:', case, line, 'CLI root matches')
