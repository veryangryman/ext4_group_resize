# SPDX-License-Identifier: GPL-2.0-only
"""Linked populate-live.c fixture and independent ext4 oracle for v5 and v6."""
from array import array
import os
from pathlib import Path
from struct import unpack_from
import subprocess as sp
import sys

image = Path('live.img')
B = 4096
zeros = bytes(B)


def create(branches):
    assert __debug__ and Path.cwd() == Path('/tmp')
    groups = branches*32 + 16
    with image.open('xb') as f:
        f.truncate(groups*32768*B)
    sp.run(['mkfs.ext4', '-q', '-b', '4096', '-I', '256', '-g', '32768',
            '-G', '16', '-N', str(groups*2048), '-J', 'size=128',
            '-O', 'meta_bg,^resize_inode,^orphan_file,^metadata_csum_seed',
            '-E', 'lazy_itable_init=1,lazy_journal_init=1,nodiscard', image], check=True)
    sp.run(['/tmp/populate', str(branches), 'linked'], check=True)


def inspect(branches, ipg, original=None, restored=False, path=image, moves=None,
            *, split=None, groups=None):
    groups = groups or branches*32 + 16
    used = 11 + 16385*branches
    # Read the tree from disk, independent of the converter and its inode map.
    # All directories in our fixture except lost+found fit in one block.
    sp.run(['e2fsck', '-fn', path], check=True, stdout=sys.stderr)
    layout = sp.check_output(['dumpe2fs', '-g', path], text=True)
    tables = [int(line.split(':')[-1]) for line in layout.splitlines()
              if line and line[0].isdigit()]
    assert len(tables) == groups
    moved = 0
    seen = bytearray(groups*ipg+1)
    addresses = array('Q')
    names = [f'f{k:03}'.encode() for k in range(127)]
    aliases, first = {}, {}
    with path.open('rb', buffering=0) as f:
        fd = f.fileno()
        sb = os.pread(fd, 1024, 1024)
        assert unpack_from('<I', sb, 40)[0] == ipg
        assert unpack_from('<I', sb)[0] == groups*ipg
        assert unpack_from('<I', sb, 16)[0] == groups*ipg-used

        def inode(n, old, isdir, links):
            nonlocal moved
            assert 1 <= n <= groups*ipg and not seen[n], (n, old)
            seen[n] = 1
            moved += n != old
            if moves is not None:
                assert n == moves.get(old, old), (old, n, moves.get(old))
            if original is None or restored:
                assert n == old
            group, idx = divmod(n-1, ipg)
            raw = os.pread(fd, 256, tables[group]*B+idx*256)
            assert unpack_from('<H', raw)[0] >> 12 == (4 if isdir else 8)
            assert unpack_from('<H', raw, 26)[0] == links
            assert unpack_from('<I', raw, 4)[0] == B and not unpack_from('<I', raw, 108)[0]
            assert unpack_from('<I', raw, 32)[0] & 0x80000
            assert unpack_from('<4H', raw, 40) == (0xf30a, 1, 4, 0)
            logical, length, high, low = unpack_from('<IHHI', raw, 52)
            assert logical == 0 and length == 1
            block = (high << 32) + low
            addresses.append(block)
            if original is not None:
                assert original[len(addresses)-1] == block, (old, n, block)
            return os.pread(fd, B, block*B)

        def directory(n, old, parent, links):
            data = inode(n, old, True, links)
            entries, offset = {}, 0
            while offset < B:
                child, size, length, kind = unpack_from('<IHBB', data, offset)
                assert size % 4 == 0 and 8+length <= size <= B-offset
                if child:
                    name = data[offset+8:offset+8+length]
                    assert name not in entries
                    entries[name] = (child, kind)
                offset += size
            assert entries.pop(b'.') == (n, 2)
            assert entries.pop(b'..') == (parent, 2)
            return entries

        def pop(entries, name, kind):
            n, actual = entries.pop(name)
            assert actual == kind
            return n

        root = directory(2, 2, 2, branches+3)
        assert root.pop(b'lost+found') == (11, 2)
        old = 12
        for i in range(branches):
            if i == branches//2:
                old = split or groups*512+1
            branch = f'b{i:03}'.encode()
            parent = pop(root, branch, 2)
            children = directory(parent, old, 2, 130)
            old += 1
            for j in range(128):
                leaf = f'd{j:03}'.encode()
                entries = directory(pop(children, leaf, 2), old, parent, 2)
                old += 1
                aliases[(i+branches//2) % branches, j] = pop(entries, b'alias', 1)
                for k, name in enumerate(names):
                    n = pop(entries, name, 1)
                    if k == 0:
                        first[i, j] = n
                    data = inode(n, old, False, 2 if k == 0 else 1)
                    expected = b'/'.join((branch, leaf, name)).ljust(B, b'\0') if k % 16 == 0 else zeros
                    assert data == expected, (branch, leaf, name)
                    old += 1
                assert not entries
            assert not children
        assert not root and sum(seen) == used-10
        assert aliases == first, 'alias targets'
    if moves is not None:
        assert moved == len(moves)
    print(f'checked ipg={ipg} used={used} moved={moved} files={branches*128*127} aliases={len(first)}')
    return addresses, moved


def controls(branches, original, *, split=None):
    # Both modifications leave a consistent ext4. The independent reader
    # must reject them even though link counts, names and sizes still match.
    copy = Path('control.img')
    for error in [(b'b000', b'd000', b'f000'), 'alias targets']:
        sp.run(['cp', '--sparse=always', image, copy], check=True)
        if error == 'alias targets':
            peer = f'b{branches//2:03}'
            commands = ('unlink /b000/d000/alias\nunlink /b000/d001/alias\n'
                        f'link /{peer}/d001/f000 /b000/d000/alias\n'
                        f'link /{peer}/d000/f000 /b000/d001/alias\n')
            sp.run(['debugfs', '-w', '-f', '-', copy], input=commands, text=True,
                   check=True, stdout=sys.stderr)
        else:
            # Depth-first order starts with root, branch, leaf and f000.
            with copy.open('r+b') as f:
                f.seek(original[3]*B)
                f.write(b'X')
        try:
            inspect(branches, 2048, original, path=copy, split=split)
        except AssertionError as exc:
            assert exc.args == (error,), exc
        else:
            raise AssertionError(f'missed control {error}')
        copy.unlink()
    print('controls: data and alias swaps detected')
