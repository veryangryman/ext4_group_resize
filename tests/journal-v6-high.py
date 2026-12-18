# SPDX-License-Identifier: GPL-2.0-only
"""Check both ends of the high-inode fixture independently of the planner."""
import os
from pathlib import Path
import re
import struct
import subprocess as sp
import sys

GROUPS = 2_097_151
FILES = (1_073_741_312, 1_073_741_313, 1_879_047_296, 1_879_047_297,
         2_147_483_647, 2_147_483_648, 4_294_963_201, 4_294_965_248)
DIR = 4_294_965_247
ALIAS = FILES[-1]


def inspect(path, ipg):
    # One read-only debugfs session. Read the named files' data from their
    # actual extent addresses, without trusting the planner's assignments.
    paths = ['/edge/n' + str(n) for n in FILES] + ['/alias']
    commands = ['ls -p /', 'ls -p /edge'] + ['stat ' + p for p in paths]
    result = sp.run(['debugfs', '-c', '-f', '-', path], input='\n'.join(commands)+'\n',
                    text=True, capture_output=True, check=True)
    parts = result.stdout.split('debugfs: ')[1:]
    assert len(parts) == len(commands), result.stderr
    output = {}
    for command, part in zip(commands, parts):
        line, _, body = part.partition('\n')
        assert line == command
        output[command] = body

    def entries(directory):
        names = {}
        for line in output['ls -p ' + directory].splitlines():
            if line:
                _, ino, mode, _, _, name, _, _ = line.split('/')
                assert name not in names
                names[name] = (int(ino), mode)
        return names

    root = entries('/')
    directory = root['edge'][0]
    assert root == {'.': (2, '040755'), '..': (2, '040755'),
                    'lost+found': (11, '040700'), 'edge': (directory, '040755'),
                    'alias': (root['alias'][0], '100644')}
    edge = entries('/edge')
    assert edge.pop('.') == (directory, '040755') and edge.pop('..') == (2, '040755')
    ids, blocks = {DIR: directory}, {}
    with open(path, 'rb') as f:
        sb = os.pread(f.fileno(), 1024, 1024)
        assert struct.unpack_from('<I', sb, 40)[0] == ipg
        assert struct.unpack_from('<I', sb, 260)[0] == 15368
        assert struct.unpack_from('<I', sb, 0)[0] == GROUPS * ipg
        assert struct.unpack_from('<I', sb, 16)[0] == GROUPS * ipg - 20
        for old, name in zip((*FILES, ALIAS), paths):
            stat = output['stat ' + name]
            ino = int(re.match(r'Inode: +(\d+) +Type: regular', stat)[1])
            entry = root['alias'] if name == '/alias' else edge.pop('n' + str(old))
            assert entry == (ino, '100644')
            assert ids.setdefault(old, ino) == ino, 'hard link'
            assert int(re.search(r'Links: +(\d+)', stat)[1]) == (2 if old == ALIAS else 1)
            assert re.search(r'\bSize: +4096\b', stat)
            block = int(re.search(r'EXTENTS:\n\(0\):(\d+)\s*\Z', stat)[1])
            assert blocks.setdefault(old, block) == block
            data = os.pread(f.fileno(), 4096, block * 4096)
            assert data == f'original inode {old}\n'.encode().ljust(4096, b'\0'), old
    assert not edge and len(set(blocks.values())) == len(FILES)
    assert len(set(ids.values())) == len(ids)
    assert all(11 < n <= GROUPS * ipg for n in ids.values())
    return ids, blocks


def verify(target, pairs, before, after):
    assert before[0] == {n: n for n in (*FILES, DIR)}
    assert before[1] == after[1], 'physical addresses'
    required = {n for n in before[0] if n > GROUPS * target}
    assert {n for n in after[0] if after[0][n] != n} == required, 'mandatory moves'
    assert sorted(pairs) == sorted((n, after[0][n]) for n in required), 'move map'
    assert len(required) == {896: 6, 512: 8}[target]


if __name__ == '__main__':
    assert __debug__ and Path.cwd() == Path('/tmp')
    target = int(sys.argv[1])
    pairs = list(struct.iter_unpack('<II', Path(sys.argv[3]).read_bytes()))
    before = inspect('live.img', 2048)
    after = inspect(sys.argv[2], target)
    verify(target, pairs, before, after)
    print(f'high_v6 target={target} moves={len(pairs)} pairs={pairs}', flush=True)
