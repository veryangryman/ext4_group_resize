# SPDX-License-Identifier: GPL-2.0-only
"""Replay actual Rust blocks on fresh copies of the analyzer.sh fixtures in tmpfs."""
from hashlib import file_digest
from itertools import groupby
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess as sp
from tempfile import TemporaryDirectory

assert Path.cwd() == Path('/tmp') and __debug__
exe = '/tmp/target/release/ext4-group-analyze'
with open('units.json') as events:
    unit, = [item['executable'] for item in map(json.loads, events)
             if item.get('executable') and item['target']['name'] == 'ext4_group_analyze']
B = 4096


def call(*args, **kwargs):
    p = sp.run(args, capture_output=True, **kwargs)
    assert p.returncode == 0, (args, p.stderr[-900:], p.stdout[-1200:])
    return p.stdout


def fsck(image):
    report = call('e2fsck', '-fn', image)
    assert all(f'Pass {i}:'.encode() in report for i in range(1, 6)), report
    return report


def debug(image, command):
    p = sp.run(['debugfs', '-R', command, image], capture_output=True)
    # debugfs can return zero after an error in the requested command.
    assert p.returncode == 0 and len(p.stderr.splitlines()) == 1 \
        and p.stderr.startswith(b'debugfs '), (command, p.stderr)
    return p.stdout


def digest(image):
    with image.open('rb') as f:
        return file_digest(f, 'sha256').digest()


def manifest(image):
    # The fixtures have simple ASCII names. Use paths, including every hard
    # link, and read the payload once per inode. Neither W nor Rust's list
    # of directory references is used to decide which paths to visit.
    pending = [('/', 2, 2)]
    seen = set()
    data = {}
    paths = {}
    while pending:
        path, owner, parent = pending.pop()
        assert owner not in seen
        seen.add(owner)
        dots = {}
        for row in debug(image, 'ls -p -l ' + path).decode('ascii').splitlines():
            if not row or row.startswith('/0/'):
                continue
            _, ino, mode, uid, gid, name, size, end = row.split('/')
            ino, mode = int(ino), int(mode, 8)
            assert not end and name
            if name in ('.', '..'):
                assert name not in dots
                dots[name] = ino
                continue
            child = path.rstrip('/') + '/' + name
            assert child not in paths
            if stat.S_ISDIR(mode):
                pending.append((child, ino, owner))
            elif ino not in data:
                assert stat.S_ISREG(mode) or stat.S_ISLNK(mode)
                if stat.S_ISLNK(mode) and int(size) < 60:
                    payload = re.search(rb'Fast link dest: "(.*)"', debug(image, 'stat '+child))[1]
                else:
                    payload = debug(image, 'cat '+child) if int(size) else b''
                assert len(payload) == int(size)
                data[ino] = payload
            paths[child] = (ino, mode, uid, gid, size, data.get(ino))
        assert dots == {'.': owner, '..': parent}, (path, dots)
    return paths


def rows(report, name):
    return [dict(kv.split('=', 1) for kv in line.split()[1:])
            for line in report.splitlines() if line.startswith(name+' ')]


def key(r):
    return ' '.join(k+'='+r[k] for k in ('ipg', 'strategy', 'policy'))


def replay(image, target, sample, ranges):
    shutil.copyfile(image, target)
    expected = [n for r in ranges for n in range(int(r['start']), int(r['end']))]
    assert sorted(set(expected)) == expected
    with sample.open('rb') as src, target.open('r+b') as out:
        for n in expected:
            assert src.read(8) == n.to_bytes(8, 'little')
            block = src.read(B)
            assert len(block) == B and (n+1)*B <= image.stat().st_size
            out.seek(n*B)
            out.write(block)
        assert not src.read(1)
    target.chmod(0o444)
    return len(expected)


def external_blocks(lab, args, expected):
    work = lab/'external'
    work.mkdir()
    argv = [*args, '--index-dir=.', '--map-memory-mib=1']
    output = call(unit, '--exact', 'sample::project', '--ignored', '--nocapture',
                  cwd=work, env=dict(os.environ, E4GR_TEST_SAMPLE='1', E4GR_TEST_EXTERNAL='1'),
                  input='\n'.join(argv)+'\n', text=True)
    assert 'external_index=anonymous' in output
    assert {f.stem for f in work.glob('*.blocks')} == expected
    return work


def same_blocks(sample, complete, ranges, primary, plan):
    # Compare every address and byte in W, including the end of partial
    # descriptor blocks and bytes outside the 1024-byte superblocks.
    matched = undo = 0
    first = {}
    with complete.open('rb') as src, sample.open('rb') as ext:
        for r in ranges:
            for n in range(int(r['start']), int(r['end'])):
                addr = src.read(8)
                data = src.read(B)
                assert addr == n.to_bytes(8, 'little') and len(data) == B
                kind = 'backup_gdt' if r['kind']=='gdt' and n not in primary else r['kind']
                first.setdefault(kind, ext.tell()+8)
                assert ext.read(8) == addr and ext.read(B) == data, (sample, n)
                matched += 1
                undo += r['undo']=='true'
        assert not src.read(1) and not ext.read(1)
        assert matched == int(plan['write_blocks'])
        assert undo == int(plan['undo_blocks'])
    return first


def check(image, ipg, *, full=False, extra=(), strategies=None, inspect=None):
    image = Path(image).resolve()
    image.chmod(0o444)
    before = digest(image)
    fsck(image)
    original = manifest(image)
    uuid = re.search(rb'^Filesystem UUID:\s+(\S+)$', call('dumpe2fs', '-h', image), re.M)[1]
    args = ['--image', str(image), '--write-map', '--inode-map', '--ipg', str(ipg), *extra]
    if full:
        args.append('--inode-policy=full')
    report = call(exe, *args, text=True)
    plans = rows(report, 'write_set=verified')
    if strategies is None:
        strategies = ('anchor', 'preserve', 'separate')
    policies = ('hybrid', 'full') if full else ('hybrid',)
    expected = {f'ipg={ipg} strategy={s} policy={p}' for s in strategies for p in policies}
    assert len(plans) == len(expected) and {key(r) for r in plans} == expected
    with TemporaryDirectory(dir='/tmp') as tmp:
        lab = Path(tmp)
        captured = call(unit, '--exact', 'sample::project', '--ignored', '--nocapture',
                        cwd=lab, env=dict(os.environ, E4GR_TEST_SAMPLE='1'),
                        input='\n'.join(args)+'\n', text=True)
        assert report in captured, (image, captured[:500])
        assert {f.stem for f in lab.glob('*.blocks')} == expected
        external = external_blocks(lab,args,expected)
        for plan in plans:
            label = key(plan)
            def select(tag):
                return [r for r in rows(report, tag) if key(r) == label]
            target = lab/'projected.img'
            ranges = select('write_range')
            primary = {int(r['primary']) for r in select('virtual_gdt')}
            assert primary
            sample = external/(label+'.blocks')
            def compare():
                return same_blocks(sample, lab/(label+'.blocks'), ranges, primary, plan)
            first = compare()
            challenges = {'number-tree': ('inode_table', 'directory'), 'deep': ('extent_node',),
                          'mixed': ('super', 'gdt', 'backup_gdt')}
            if plan['policy']=='hybrid' and plan['strategy']=='anchor':
                for kind in challenges.get(image.name, ()):
                    saved = sample.read_bytes()
                    pos = first[kind] + B - 1
                    sample.write_bytes(saved[:pos]+bytes([saved[pos]^1])+saved[pos+1:])
                    try:
                        compare()
                    except AssertionError:
                        pass
                    else:
                        raise AssertionError(f'external {kind} byte mismatch missed')
                    sample.write_bytes(saved)
                    compare()
                    print(f'external projection: {kind} single-byte sabotage detected OK')
            # Apply every external projection, including both compact retries.
            count = replay(image, target, external/(label+'.blocks'), ranges)
            assert count == int(plan['write_blocks'])
            if not count:
                assert digest(target) == before
            fsck(target)
            header = call('dumpe2fs', '-h', target, text=True)
            assert re.search(r'^Filesystem UUID:\s+(\S+)$', header, re.M)[1].encode() == uuid
            for field, value in [('Inodes per group', ipg), ('Inode count', plan['inodes']),
                                 ('Free inodes', plan['free_inodes']), ('Free blocks', plan['free_blocks'])]:
                assert re.search(rf'^{field}:\s+{value}$', header, re.M), (image, label, field)
            moves = {int(r['old']): int(r['new']) for r in select('assignment')}
            wanted = {path: (moves.get(i, i), *rest) for path, (i, *rest) in original.items()}
            actual = manifest(target)
            assert actual == wanted, (image, label, next(p for p in actual.keys() | wanted.keys()
                                                          if actual.get(p) != wanted.get(p)))
            # Reopen through the ordinary CLI. Even a nonempty first plan must
            # have zero pending writes on its own result at unchanged IPG.
            again, = rows(call(exe, '--image', target, '--write-set', text=True), 'write_set=verified')
            assert again['strategy'] == 'identity' and again['write_blocks'] == '0'
            if inspect:
                inspect(image, target, plan, actual, ranges)
            target.unlink()
    assert digest(image) == before
    print(f'virtual ext4: {image.name} -> {ipg}, {len(original)} names, {len(plans)} copies OK',
          flush=True)


def tree(image, target, plan, paths, ranges):
    dirs = ['/parent', '/parent/child', '/parent/child/grand']
    if plan['policy'] != 'hybrid':
        return
    assert {paths[d][0] for d in dirs} == {30, 31, 32}
    if plan['strategy'] == 'anchor':
        # Drop precisely the root directory update. The original block has a
        # valid checksum but refers to inode 513, beyond the new limit of 512.
        roots = set(map(int, debug(image, 'blocks <2>').split()))
        with image.open('rb') as src:
            data = {n: os.pread(src.fileno(), B, n*B) for n in roots}
        (root, stale), = [(n, v) for n, v in data.items() if b'parent' in v]
        assert any(r['kind'] == 'directory' and int(r['start']) <= root < int(r['end']) for r in ranges)
        target.chmod(0o600)
        with target.open('r+b') as out:
            out.seek(root*B)
            assert out.read(B) != stale
            out.seek(root*B)
            out.write(stale)
        p = sp.run(['e2fsck', '-fn', target], capture_output=True)
        assert p.returncode == 4 and b'parent' in p.stdout and b'513' in p.stdout, p.stdout
        print('virtual ext4: e2fsck rejected missing root update OK')
    if plan['strategy'] == 'preserve':
        # Grow an already transformed, inode-full meta_bg image beyond group 63.
        target.chmod(0o600)
        with target.open('r+b') as out:
            out.truncate(288 << 20)
        call('resize2fs', target)
        fsck(target)
        header = call('dumpe2fs', '-h', target, text=True)
        for field, value in [('Block count', 73728), ('Inode count', 4608),
                             ('Free inodes', 4096), ('Inodes per group', 64)]:
            assert re.search(rf'^{field}:\s+{value}$', header, re.M), field
        assert manifest(target) == paths
        print('virtual ext4: resize2fs 8 -> 72 groups after 512 -> 64 IPG OK')


def owners(image, target, plan, paths, ranges):
    assert paths['/a'] == paths['/again'] and paths['/a'][-1] == b'p'*B
    assert paths['/sparse'][-1] == (b'x'*B + bytes(B))*9
    assert paths['/fast'][-1] == b'xyz' and paths['/slow'][-1] == b'q'*90
    for name in ('/a', '/b'):
        cmd = f'ea_get {name} user.big'
        attr = debug(target, cmd)
        assert attr == debug(image, cmd) and b'0'*600 in attr, attr[:100]
    if plan['strategy'] == 'anchor' and plan['policy'] == 'hybrid':
        # File data is outside the metadata checksums. A single byte change
        # must pass e2fsck and still fail the independent content comparison.
        block = int(debug(target, 'bmap /a 0'))
        target.chmod(0o600)
        with target.open('r+b') as out:
            out.seek(block*B)
            assert out.read(1) == b'p'
            out.seek(block*B)
            out.write(b'Q')
        fsck(target)
        altered = manifest(target)
        assert {k for k in paths if altered[k] != paths[k]} == {'/a', '/again'}
        print('virtual ext4: content check detected both names despite clean e2fsck OK')


def indexed(image, target, plan, paths, ranges):
    assert len(paths) == 8203
    assert sum(v[0] == paths['/payload'][0] for v in paths.values()) == 8201
    assert (int(plan['write_blocks']) == 0) == (plan['policy'] == 'hybrid')


def tight():
    # Same capacity and fragmentation boundaries as journal-placement.py.
    # Test the complete filesystems for both ordinary and retried layouts,
    # including those without enough room for the planned journal.
    image = Path('tight.img')
    with image.open('xb') as f:
        f.truncate(31 << 20)
    call('mkfs.ext4', '-q', '-b', '4096', '-I', '256', '-g', '1024', '-N', '4096',
         '-O', 'resize_inode,orphan_file', image)
    report = call(exe, '--image', image, '--block-map', text=True)
    free = {i for a, b in re.findall(r'range=(\d+)\.\.(\d+) kind=free', report)
            for i in range(int(a), int(b))}
    for ipg, scratch, strategy, allowed in [
        (896, 0, 'compact', set(range(1200, 1256)) | set(range(4096, 4809))),
        (16, 60, 'compact_separate', set(range(500, 508)) | set(range(600, 986, 2))),
    ]:
        allowed.update((1587, 1588, 6348, 6349))
        assert allowed <= free
        extra = ['--plan-journal', f'--scratch-blocks={scratch}']
        for _, seq in groupby(enumerate(sorted(free-allowed)), lambda pair: pair[1]-pair[0]):
            run = [i for _, i in seq]
            extra.append(f'--reserve-range={run[0]}..{run[-1]+1}')
        check(image, ipg, extra=extra, strategies=('anchor', 'preserve', 'separate', strategy))


def round_trip(image, target, plan, paths, ranges):
    if plan['strategy'] == 'separate':
        assert plan['free_inodes'] == '3072'
        check(target, 512)


def stable(image, target, plan, paths, ranges):
    # This number has a different group or index in all three geometries.
    assert paths['/x513'][0] == paths['/stable-alias'][0] == 513
    for i in set(range(13, 514)) - {30}:
        assert paths[f'/x{i}'][0] == i


if __name__ == '__main__':
    check('number-tree', 64, full=True, inspect=tree)
    check('owners', 896, full=True, inspect=owners)
    check('deep', 16)
    check('htree', 512, full=True, strategies=('identity',), inspect=indexed)
    check('meta', 512)
    check('full', 896, inspect=round_trip)
    check('mixed', 256)
    check('stable-clean', 256, inspect=stable)
    check('stable-clean', 896, inspect=stable)
    tight()

