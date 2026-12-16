# SPDX-License-Identifier: GPL-2.0-only
"""Run inside live-inodes.sh --scattered. All data lives in its private tmpfs."""
from collections import Counter, defaultdict
from itertools import zip_longest
from pathlib import Path
import re
import struct
import runpy
import subprocess as sp
import sys

recommend = runpy.run_path(str(Path(__file__).with_name("recommendations.py")))

binary = '/tmp/target/release/ext4-group-analyze'
previous = sys.argv[1]
image = Path('live.img')
scratch = Path('scratch')
limit = 512 * 512
strategies = {'anchor', 'preserve', 'separate'}
dirs = [12 + i * 2048 for i in range(512)]
files = [13 + 16 * ((40503 * i) & 65535) for i in range(65536)]
occupied = set(range(1, 12)) | set(dirs) | set(files)
moved = {ino for ino in occupied if ino > limit}
assert len(occupied) == 66059 and len(moved) == 49536


def build():
    scratch.mkdir()
    with image.open('xb') as f:
        f.truncate(64 << 30)
    sp.run(['mkfs.ext4', '-q', '-b', '4096', '-I', '256', '-g', '32768',
            '-G', '16', '-N', '1048576', '-J', 'size=128',
            '-O', 'meta_bg,^resize_inode,^orphan_file',
            '-E', 'lazy_itable_init=1,lazy_journal_init=1,nodiscard', image], check=True)
    sp.run(['/tmp/populate', 'scattered'], check=True)
    image.chmod(0o444)
    sp.run(['e2fsck', '-fn', image], check=True)


def source():
    # Use debugfs only for the address lists. Decode each dirent ourselves,
    # including later blocks where there is no "." at offset zero.
    owners = [2, *dirs]
    result = sp.check_output(['debugfs', '-f', '-', image], text=True,
                             input=''.join(f'blocks <{d}>\n' for d in owners))
    rows = [list(map(int, line.split())) for line in result.splitlines()
            if not line.startswith('debugfs')]
    edits = {}
    children = defaultdict(set)
    seen = set()
    with image.open('rb') as f:
        for i, (owner, blocks) in enumerate(zip(owners, rows, strict=True), -1):
            if owner == 2:
                assert len(blocks) == 2
                expected = {f'd{j:03d}'.encode(): d for j, d in enumerate(dirs)}
                expected[b'lost+found'] = 11
            else:
                assert len(blocks) == 3 and all(abs(a-b) > 1 for a, b in zip(blocks, blocks[1:]))
                expected = {}
                for prefix, shift in zip('abcd', [0, 37, 251, 0]):
                    start = (i - shift) % 512 * 128
                    for j in range(start, start + 128):
                        expected[f'{prefix}{j:07d}'.encode()] = files[j]
            expected.update({b'.': owner, b'..': 2})
            for addr in blocks:
                assert addr not in seen
                seen.add(addr)
                f.seek(4096 * addr)
                data = f.read(4096)
                off = 0
                while off < 4084:
                    ino, size, n, ftype = struct.unpack_from('<IHBB', data, off)
                    assert size >= 8 + n and size % 4 == 0
                    name = data[off+8:off+8+n]
                    assert expected.pop(name) == ino
                    kind = {b'.': 'dot', b'..': 'dotdot'}.get(name, 'name')
                    if kind == 'name':
                        children[owner].add(ino)
                    assert ftype == (1 if ino % 16 == 13 else 2)
                    if ino in moved:
                        edits[addr, off] = (owner, ino, kind)
                    off += size
                assert off == 4084
            assert not expected
    assert len(seen) == 1538 and {addr for addr, _ in edits} == seen
    assert Counter(r[2] for r in edits.values()) == {'dot': 384, 'name': 196992}
    assert all(len(children[d]) == 384 for d in dirs)
    return edits, children


def analyze(exe, stage, path, disk=True):
    opts = ['--index-dir', scratch, '--map-memory-mib=1'] if disk else []
    with path.open('xb') as out:
        p = sp.run([exe, '--image', image, '--ipg=512', '--stats', *opts, *stage],
                   stdout=out, stderr=sp.PIPE, text=True)
    assert p.returncode == 0, p.stderr
    assert not list(scratch.iterdir())
    stats = {k: int(v) for k, v in re.findall(r'(\w+)=(\d+)', p.stderr)}
    print(path, {k: v for k, v in stats.items() if k in (
        'index_read_bytes', 'index_write_bytes', 'elapsed_ms', 'peak_rss_kib')})
    return stats


def normalized(path):
    with path.open('rb') as out:
        for line in out:
            if not line.startswith(b'external_index='):
                yield line.split(b' map_bytes=')[0]


def compare(first, second):
    for a, b in zip_longest(normalized(first), normalized(second)):
        assert a == b, (a, b)


def details(path, edits, children):
    moves = defaultdict(dict)
    pending = {s: set(edits) for s in strategies}
    walks = {}
    verified = set()
    inventory = False
    with path.open() as report:
        for line in report:
            if line.startswith('visible_objects='):
                assert line.strip() == 'visible_objects=66050 names=262657 extra_hard_links=196608'
                inventory = True
            if not line.startswith(('assignment ', 'reference ', 'stat_scan ', 'virtual_links=verified ')):
                continue
            tag, *fields = line.split()
            r = dict(f.split('=', 1) for f in fields)
            s = r.get('strategy', 'original')
            if tag == 'stat_scan':
                assert s not in walks
                walks[s] = r
                continue
            assert s in strategies and r['policy'] == 'hybrid'
            phi = moves[s]
            if tag == 'virtual_links=verified':
                assert int(r['edits']) == len(edits) and int(r['directory_blocks']) == 1538
                assert s not in verified
                verified.add(s)
                continue
            old, new = int(r['old']), int(r['new'])
            if tag == 'assignment':
                assert old in moved and old not in phi and r['mandatory'] == 'true'
                assert 11 < new <= limit and new not in occupied
                phi[old] = new
            else:
                key = int(r['block']), int(r['offset'])
                pending[s].remove(key)
                owner = int(r['dir'])
                assert edits[key] == (owner, old, r['kind'])
                assert new == phi[old] and int(r['new_dir']) == phi.get(owner, owner)
    assert inventory and verified == strategies and set(walks) == strategies | {'original'}
    for s in strategies:
        assert not pending[s] and moves[s].keys() == moved
        assert len(set(moves[s].values())) == len(moved)
    for s, walk in walks.items():
        phi = moves[s]
        pages = [{(phi.get(ino, ino) - 1) // 16 for ino in targets}
                 for targets in children.values()]
        assert int(walk['nonempty_dirs']) == len(pages) == 513
        assert int(walk['distinct_children']) == sum(map(len, children.values())) == 197121
        assert int(walk['sum_kmin']) == 12321
        assert int(walk['sum_k']) == sum(map(len, pages))
        assert int(walk['union_blocks']) == len(set.union(*pages))
    print('All aliases, owners, source offsets, destinations and stat sets OK')


build()
before = image.stat().st_ctime_ns
for stage, read_mib, write_mib in [('inventory', 64, 64), ('plan-journal', 800, 320)]:
    args = ['--' + stage]
    if previous:
        analyze(previous, args, Path('previous-' + stage))
    stats = analyze(binary, args, Path(stage))
    if previous:
        recommend['compare_previous'](Path(stage), Path('previous-' + stage))
    if stage == 'plan-journal':
        recommend['verify'](Path(stage).read_text())
    assert 0 < stats['index_read_bytes'] < read_mib << 20
    assert 0 < stats['index_write_bytes'] < write_mib << 20

args = ['--inode-map', '--link-map', '--write-map', '--journal-map']
analyze(binary, args, Path('ram'), disk=False)
verbose = analyze(binary, args, Path('external'))
assert 0 < verbose['index_read_bytes'] < 800 << 20
compare(Path('ram'), Path('external'))
details(Path('external'), *source())
assert before == image.stat().st_ctime_ns

# One real count mismatch must be rejected both in batches and during merge.
image.chmod(0o600)
sp.run(['debugfs', '-w', '-R', 'set_inode_field <13> links_count 3', image], check=True)
image.chmod(0o444)
for stage in ['--inventory', '--plan-journal']:
    p = sp.run([binary, '--image', image, '--ipg=512', '--index-dir', scratch,
                '--map-memory-mib=1', stage], text=True, capture_output=True)
    assert p.returncode == 1 and 'inode 13: too many directory links' in p.stderr, p.stderr
    assert not list(scratch.iterdir())
print('Incorrect link count detected in both validation paths')
