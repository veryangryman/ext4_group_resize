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


def check(source, *, extra_file=None):
    def read(*cmds):
        result = sp.run(['debugfs', '-f', '-', source], input='\n'.join(cmds)+'\n',
                        capture_output=True, text=True, check=True)
        assert result.stderr.splitlines()[1:] == [], result.stderr[:500]
        return result.stdout

    listing = read(*(f'ls -p {d}' for d in ['/', *DIRS]))
    entries = {}
    for line in listing.splitlines():
        if line.startswith('debugfs: ls -p '):
            parent = line.split()[-1].rstrip('/')
        elif line:
            _, inode, mode, _, _, name, size, _ = line.split('/')
            if name in ('.', '..') or not int(inode):
                continue
            path = f'{parent}/{name}'
            assert path not in entries, path
            entries[path] = (int(inode), int(mode, 8) >> 12, int(size or 0))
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
    return {name: entries[name][0] for name in [*DIRS, *FILES]}


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('requires Python assertions')
    if sys.argv[1:] == ['commands']:
        commands()
    elif len(sys.argv) == 3 and sys.argv[1] == 'check':
        check(sys.argv[2])
    else:
        raise SystemExit('usage: populated.py commands | check SOURCE')
