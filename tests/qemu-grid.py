# SPDX-License-Identifier: GPL-2.0-only
"""Discover and repair v5 header pairs across two real 1 GiB GPT windows."""
import errno
import os
from pathlib import Path
import runpy
from struct import pack, unpack_from
import subprocess as sp

suite = Path(__file__).parent
prepare = runpy.run_path(suite/'qemu-prepare.py')
B = prepare['nbd']['B']
STEP = (1 << 30)//B
BLOCKS = 2*STEP
START = 1 << 20
LENGTH = BLOCKS*B
POSITIONS = [base+x for base in (0, STEP) for x in (STEP//5, 4*STEP//5)]
GRID = {n+i for n in POSITIONS for i in (0, 1)}
ZERO = bytes(B)


def sparse(path, offset=0):
    # Include both GPTs and the neighbour in the comparison. Keys are block
    # addresses relative to the partition, including negative addresses.
    out = {}
    with path.open('rb') as f:
        pos = 0
        while pos < path.stat().st_size:
            try:
                start = os.lseek(f.fileno(), pos, os.SEEK_DATA)
            except OSError as error:
                if error.errno == errno.ENXIO:
                    break
                raise
            pos = os.lseek(f.fileno(), start, os.SEEK_HOLE)
            assert start % B == pos % B == 0 and start < pos
            for addr in range(start, pos, B):
                page = os.pread(f.fileno(), B, addr)
                assert len(page) == B
                if page != ZERO:
                    out[(addr-offset)//B] = page
    return out


class GridDisk(prepare['Recorder']):
    def __init__(self, path):
        super().__init__(path)
        self.unseen = set(GRID)

    def process(self, file, cmd, offset, size, data):
        if cmd == prepare['nbd']['READ']:
            for n in tuple(self.unseen):
                pos = START+n*B
                if offset <= pos and pos+B <= offset+size:
                    self.unseen.remove(n)
        elif cmd == prepare['nbd']['WRITE']:
            assert not self.unseen, self.unseen
        return super().process(file, cmd, offset, size, data)


def exercise(kernel, fixture, boot, virtio_hash, replay):
    run, seal, digest = (fixture[k] for k in ('run', 'seal', 'digest'))
    disk, control = Path('fault.raw'), Path('control.raw')
    with control.open('xb') as f:
        f.truncate(LENGTH)
    run('mkfs.ext4', '-q', '-b', '4096', '-I', '256', '-g', '32768', '-N', '8192',
        '-J', 'size=4', '-O', 'meta_bg,^resize_inode,^orphan_file,^metadata_csum_seed', control)
    if replay:
        recovery = runpy.run_path(suite/'qemu-grid-replay.py')
        recovery['populate'](run, control)
    used = fixture['occupied'](control, BLOCKS)
    assert GRID.isdisjoint(used)
    with control.open('r+b') as f:
        for n in GRID:
            f.seek(n*B)
            f.write(pack('<Q', n)*(B//8))
    run('e2fsck', '-fn', control)
    source = sparse(control)
    disk_size = LENGTH+(4 << 20)
    with disk.open('xb') as f:
        f.truncate(disk_size)
    table = (f'label: gpt\n\nstart={START//512}, size={LENGTH//512}, type=L\n'
             f'start={(START+LENGTH)//512}, size=2048, type=L\n')
    run('sfdisk', '--no-reread', '--no-tell-kernel', '--wipe', 'never',
        '--wipe-partitions', 'never', disk, input=table, text=True)
    with disk.open('r+b') as f:
        for n, page in source.items():
            f.seek(START+n*B)
            f.write(page)
        f.seek(START+LENGTH)
        f.write(b'\x6d'*(1 << 20))
    original = sparse(disk, START)
    assert {n: p for n, p in original.items() if 0 <= n < BLOCKS} == source

    def analyzer(ranges, refusal=None):
        args = ['target/release/ext4-group-analyze', '--image', control, '--ipg=64',
                '--map-memory-mib=1', '--bootstrap-journal=auto']
        p = sp.run(args+[f'--reserve-range={r}' for r in ranges], capture_output=True)
        assert sparse(control) == source
        if refusal:
            assert p.returncode == 1 and refusal in p.stderr, p.stderr
            return
        assert p.returncode == 0, p.stderr
        head, _, *rows = p.stdout.decode().splitlines()
        def fields(line):
            return dict(field.split('=', 1) for field in line.split()[1:])
        summary = fields(head)
        info, areas, entries = fixture['reservation_fields'](summary, list(map(fields, rows)))
        reserved = set().union(*areas.values())
        assert len(reserved) == int(summary['reserved_blocks']) == sum(map(len, areas.values()))
        assert reserved.isdisjoint(used) and info[0] in used
        return info, areas, entries, reserved

    def command(action, op='-', *, allowed=(), barriers=None, **kwargs):
        before = sparse(disk, START)
        dev = GridDisk(disk)
        with dev.connect() as backend:
            boot(kernel, disk, op, action, part=1, offset=START, length=LENGTH, backend=backend,
                 replay=replay, **kwargs)
        assert not dev.unseen, dev.unseen
        assert control.stat().st_size == LENGTH and sparse(control) == source
        assert disk.stat().st_size == disk_size
        requests = []
        for pos, size in dev.trace:
            assert pos % B == size % B == 0 and size
            first = (pos-START)//B
            requests.append(range(first, first+size//B))
        written = {n for req in requests for n in req}
        if barriers is not None:
            assert not allowed
            allowed = set().union(*barriers)
            # Linux may coalesce requests within a barrier. Also check
            # multiplicity so a redundant WRITE cannot hide in a set.
            observed = []
            begin = 0
            for end in dev.flushes:
                if end > begin:
                    batch = [n for req in requests[begin:end] for n in req]
                    assert len(batch) == len(set(batch))
                    observed.append(set(batch))
                    begin = end
            assert begin == len(requests)
            prepare['check_barriers'](action, observed, barriers)
        assert written.issubset(allowed), sorted(written-set(allowed))[:8]
        after = sparse(disk, START)
        assert all(before.get(n) == after.get(n) for n in (before.keys() | after.keys())-written)
        if not replay and action == 'resume' and not kwargs.get('refusal'):
            n, = allowed
            assert dev.trace == [(START+n*B, B)] and 1 in dev.flushes
        if not replay and action == 'rollback':
            assert written == allowed and written.isdisjoint(after)
        return after

    def patch(n, page):
        with disk.open('r+b') as f:
            assert len(page) == B and n in GRID
            f.seek(START+n*B)
            f.write(page)

    left, inner_a, inner_b, right = POSITIONS
    # Excluding either half invalidates a position. Keep only one valid
    # pair for the refusal case, with ample space for every other object.
    def exclusions(*blocks):
        return [f'{n}..{n+1}' for n in blocks]

    trials = [(exclusions(left+1, right), (inner_a, inner_b), inner_a)]
    if not replay:
        bad = exclusions(left+1, inner_a, right)
        reason = b'bootstrap grid_positions'
        analyzer(bad, reason)
        assert command('prepare', ranges=bad, refusal=reason, unchanged=True) == original
        print('CLI grid: one available position, analyzer and guest refused before WRITE OK', flush=True)
        trials.insert(0, ([], (left, right), right))

    for ranges, slots, lost in trials:
        for n in GRID:
            patch(n, source[n])
        assert sparse(disk, START) == original
        info, areas, entries, reserved = analyzer(ranges)
        assert [areas[k] for k in ('A', 'B')] == [[n, n+1] for n in slots]
        assert reserved & GRID == set(areas['A']+areas['B'])
        ready = command('prepare', ranges=ranges, allowed=reserved, completed_checks=1,
                        check=b'paused PREPARED')
        h = ready[slots[0]]
        assert h[:8] == b'E4GRJNL5' and h == seal(h) == ready[slots[1]]
        assert unpack_from('<IIQQ', h, 16) == (2, 0, 4, 0)
        assert unpack_from('<5Q', h, 72) == (START, LENGTH, BLOCKS, *slots)
        assert h[240:272] == virtio_hash('e4gr-v5-target')
        assert unpack_from('<Q', h, 272)[0] == info[0]
        assert unpack_from('<QII', h, 344) == (info[3], info[4], 0)
        raw = b''.join(pack('<4Q', *entry) for entry in entries).ljust(len(areas['map0'])*B, b'\0')
        assert unpack_from('<4Q', h, 112) == (info[1], info[2], len(raw)//B, len(entries))
        assert digest(raw) == h[176:208]
        for name in ('map0', 'map1'):
            assert b''.join(ready.get(n, ZERO) for n in areas[name]) == raw
        op = h[40:56].hex()

        def status(copies):
            command('status', op, expected_ranges=ranges, check=[
                f'op={op} command={op} seq=4 hash={digest(h).hex()}'.encode(),
                f'phase=2 progress=0 cleanup=0 copies={copies} '.encode(), b'control_ok=true'])

        status(2)
        if replay:
            return recovery['exercise'](fixture, disk, control, START, original, used, ready,
                                        areas, reserved, ranges, command, sparse)
        patch(lost, ZERO)
        if ranges:
            # A third signature at the last position must stop discovery
            # even when two earlier positions already carry the journal.
            patch(right+1, b'E4GRJNL5'+bytes(B-8))
            command('resume', op, refusal=b'unexpected journal signatures on grid')
            patch(right+1, ready[right+1])
            # Remove the older generation too, losing this entire position.
            patch(lost+1, ZERO)
            del ready[lost+1]
        status(1)
        restored = command('resume', op, allowed={lost}, completed_checks=0, check=b'paused PREPARED')
        assert restored == ready
        status(2)
        clean = command('rollback', op, allowed=reserved, check=b'cleaned phase=7')
        assert clean == {n: data for n, data in original.items() if n not in reserved}
        run('sfdisk', '--verify', disk)
        command('status', check=b'journal=not_found')
        print(f'CLI grid: slots={slots} lost={lost} J={len(reserved)} only one repair WRITE OK', flush=True)
