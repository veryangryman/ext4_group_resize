# SPDX-License-Identifier: GPL-2.0-only
"""Deterministic ext4 tree and independent debugfs oracle. Use inside bwrap."""
from collections import defaultdict
from hashlib import sha256, shake_256
from pathlib import Path
import subprocess as sp
import sys
from tempfile import TemporaryDirectory

ROOT = '/e4gr-test'
DIRS = [ROOT, ROOT+'/links', ROOT+'/empty']
SIZES = [0, 1, 37, 511, 512, 513, 4095, 4096, 4097, 8191, 8192, 65537,
         98317, 262144, 1048579, 131071]
FILES = {}
LINKS = {}
for group in range(24):
    parent = f'{ROOT}/set{group:02}'
    DIRS.append(parent)
    for n, size in enumerate(SIZES):
        path = f'{parent}/file{n:02}'
        FILES[path] = size
        if n in (2, 8, 14):
            LINKS[f'{ROOT}/links/copy{group:02}-{n:02}'] = path
FILES[ROOT+'/large'] = 8388611


def payload(name):
    return shake_256(name.encode()).digest(FILES[name])


def commands():
    # Only generate input for debugfs. The caller owns opening and locking.
    base = Path('payloads')
    base.mkdir()
    for directory in DIRS:
        print('mkdir', directory)
    for i, name in enumerate(FILES):
        source = base / str(i)
        source.write_bytes(payload(name))
        print('write', source, name)
    for alias, name in LINKS.items():
        print('ln', name, alias)
        print('set_inode_field', name, 'links_count 2')


def check_moves(before, after, moves):
    """Compare every directory entry with an old -> new inode map."""
    assert before and before.keys() == after.keys(), 'different directory entries'
    assert moves.keys() <= set(before.values()), 'unknown source inode'
    assert all(old != new and new > 0 for old, new in moves.items()), 'invalid move'
    assert len(set(before.values())) == len(set(after.values())), 'merged inodes'
    counts = dict(names=0, dot=0, dotdot=0)
    for path, old in before.items():
        assert after[path] == moves.get(old, old), path
        if after[path] != old:
            name = path.rsplit('/', 1)[1]
            counts[{'.': 'dot', '..': 'dotdot'}.get(name, 'names')] += 1
    return counts


def selftest():
    before = {'/a': 11, '/a/.': 11, '/a/..': 2, '/a/b': 12, '/a/b/..': 11,
              '/a/file': 13, '/link': 13}
    after = {'/a': 12, '/a/.': 12, '/a/..': 2, '/a/b': 11, '/a/b/..': 12,
             '/a/file': 14, '/link': 14}
    moves = {11: 12, 12: 11, 13: 14}
    assert check_moves(before, before, {}) == dict(names=0, dot=0, dotdot=0)
    assert check_moves(before, after, moves) == dict(names=4, dot=1, dotdot=1)
    for path in after:
        wrong = before[path] if before[path] != after[path] else 11
        try:
            check_moves(before, {**after, path: wrong}, moves)
        except AssertionError:
            continue
        raise AssertionError(f'missed incorrect inode for {path}')


def check(source, *, extra_file=None, all_references=False):
    def read(*cmds):
        result = sp.run(['debugfs', '-f', '-', source], input='\n'.join(cmds)+'\n',
                        capture_output=True, text=True, check=True)
        assert result.stderr.splitlines()[1:] == [], result.stderr[:500]
        return result.stdout

    directories = ['/', '/lost+found', *DIRS]
    listing = read(*(f'ls -p {d}' for d in directories))
    entries = {}
    refs = {}
    for line in listing.splitlines():
        if line.startswith('debugfs: ls -p '):
            parent = line.split()[-1].rstrip('/')
        elif line:
            _, inode, mode, _, _, name, size, _ = line.split('/')
            if not int(inode):
                continue
            path = f'{parent}/{name}'
            assert path not in refs, path
            refs[path] = int(inode)
            if name in ('.', '..'):
                continue
            entries[path] = (int(inode), int(mode, 8) >> 12, int(size or 0))
    for directory in directories:
        base = directory.rstrip('/')
        parent = base.rsplit('/', 1)[0]
        assert refs[base+'/.'] == (refs[base] if base else 2), base+'/.'
        assert refs[base+'/..'] == (refs[parent] if parent else 2), base+'/..'
    expected = set(DIRS) | {'/lost+found'} | FILES.keys() | LINKS.keys()
    if extra_file is not None:
        name, length = extra_file
        assert name not in expected and entries[name][1:] == (8, length)
        expected.add(name)
    assert entries.keys() == expected, sorted(entries.keys() ^ expected)[:8]
    owners = defaultdict(set)
    for path, (inode, kind, size) in entries.items():
        if extra_file and path == extra_file[0]:
            owners[inode].add(path)
            continue
        target = LINKS.get(path, path)
        assert kind == (8 if target in FILES else 4), path
        assert size == FILES.get(target, 0), path
        owners[inode].add(path)
    for name in FILES:
        aliases = {alias for alias, owner in LINKS.items() if owner == name}
        assert owners[entries[name][0]] == {name} | aliases, name
    # Dump one name from every independently verified hard-link class.
    digest = sha256()
    with TemporaryDirectory(dir='/tmp') as tmp:
        read(*(f'dump {name} {tmp}/{i}' for i, name in enumerate(FILES)))
        for i, name in enumerate(FILES):
            actual = (Path(tmp) / str(i)).read_bytes()
            assert actual == payload(name), name
            digest.update(name.encode()+b'\0'+sha256(actual).digest())
    print(f'tree_ok dirs={len(DIRS)} files={len(FILES)} aliases={len(LINKS)} '
          f'bytes={sum(FILES.values())} digest={digest.hexdigest()}')
    if all_references:
        return refs
    return {name: entries[name][0] for name in [*DIRS, *FILES]}


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('requires Python assertions')
    if sys.argv[1:] == ['--selftest']:
        selftest()
    elif sys.argv[1:] == ['commands']:
        commands()
    elif len(sys.argv) == 3 and sys.argv[1] == 'check':
        check(sys.argv[2])
    else:
        raise SystemExit('usage: populated.py --selftest | commands | check SOURCE')
