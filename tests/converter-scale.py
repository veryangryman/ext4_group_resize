# SPDX-License-Identifier: GPL-2.0-only
"""Measure separate release invocations on fresh private ext4 files in bwrap."""
from collections import Counter
from hashlib import sha256
import os
from pathlib import Path
import re
import struct
import subprocess as sp
import sys

assert __debug__ and Path.cwd() == Path('/tmp')
tool = Path('/tmp/target/release/ext4-group-convert')
img, trace = Path('live.img'), Path('io.bin')
B = 4096
event = struct.Struct('<QII')


def run(*args, probe=False):
    env = os.environ.copy()
    if probe:
        assert not trace.exists()
        env.update(LD_PRELOAD='/tmp/probe.so', SCALE_EXE=str(args[0]))
    p = sp.run(args, env=env, capture_output=True, timeout=240)
    assert not p.returncode, (args, p.returncode, p.stderr[-500:], p.stdout[-1000:])
    return p.stdout


def measure(areas, schedule=None):
    # Attribute by physical address in the PREPARED reservation, even during
    # planning and erasure. Repeated means a second or later read in this process.
    counts, seen = Counter(), set()
    pending, verify = [], []
    batches = iter(schedule) if schedule is not None else None
    with trace.open('rb') as src:
        while data := src.read(65536 * event.size):
            for off, size, kind in event.iter_unpack(data):
                if kind == ord('r'):
                    if verify:
                        assert (off, size) == (verify.pop()*B, B)
                    counts['pread'] += 1
                    if not size:
                        continue
                    for a in range(off // B, (off + size + B - 1) // B):
                        if a in areas:
                            assert off <= a*B and (a+1)*B <= off+size
                            counts[areas[a]] += 1
                            counts['journal'] += 1
                            counts['repeat'] += a in seen
                            seen.add(a)
                elif kind == ord('w'):
                    assert off % B == 0 and size == B
                    if batches is not None:
                        assert not verify
                        if off//B in areas:
                            assert not pending
                        else:
                            pending.append(off//B)
                    counts['writes'] += 1
                    counts['w_' + areas.get(off//B, 'target')] += 1
                else:
                    assert not off and not size and kind in (ord('d'), ord('f'))
                    if batches is not None and pending:
                        assert pending == next(batches) and kind == ord('d')
                        verify, pending = pending[::-1], []
                        counts['data_barriers'] += 1
                    counts['fdatasync' if kind == ord('d') else 'fsync'] += 1
    trace.unlink()
    if batches is not None:
        assert not pending and not verify and next(batches, None) is None
    return counts


def selftest():
    img.write_bytes(bytes(3*B))
    run(sys.executable, '-I', '-c', """
import os
with open('live.img', 'r+b') as f, open('other', 'w+b') as other:
    os.pwrite(other.fileno(), bytes(4096), 0)
    os.fdatasync(other.fileno())
    fd = f.fileno()
    os.pread(fd, 8192, 0)
    os.pread(fd, 4096, 4096)
    os.pwrite(fd, bytes(4096), 8192)
    os.fdatasync(fd)
    os.fsync(fd)
""", probe=True)
    img.unlink()
    expected = Counter(pread=2, journal=3, repeat=1, slots=1, index=2,
                       writes=1, w_target=1, fdatasync=1, fsync=1)
    good = trace.read_bytes()
    assert measure({0: 'slots', 1: 'index'}) == expected
    trace.write_bytes(good[:-event.size])
    assert measure({0: 'slots', 1: 'index'}) != expected
    # Two targets, one barrier and both readbacks before the first slot.
    writes = b''.join(event.pack(i*B, B, ord('w')) for i in (2, 3))
    barrier = event.pack(0, 0, ord('d'))
    reads = b''.join(event.pack(i*B, B, ord('r')) for i in (2, 3))
    slot = event.pack(0, B, ord('w'))
    trace.write_bytes(writes + barrier + reads + slot)
    assert measure({0: 'slots'}, [[2, 3]])['data_barriers'] == 1
    for broken in (writes[:event.size] + barrier + writes[event.size:] + barrier + reads,
                   writes + barrier + reads[:event.size] + slot + reads[event.size:]):
        trace.write_bytes(broken)
        try:
            measure({0: 'slots'}, [[2, 3]])
        except AssertionError:
            trace.unlink(missing_ok=True)
        else:
            raise AssertionError('accepted a split batch or premature progress')
    print('probe selftest OK', file=sys.stderr)


def plan(gib):
    # Independent v5 grid scan on an integral number of GiB. Only clean,
    # fully replicated PREPARED operations without relocation are measured.
    with img.open('rb') as f:
        def read(a, length=1):
            f.seek(a*B)
            return f.read(length*B)

        headers = []
        step = (1 << 30)//B
        for i in range(gib):
            for frac in (1, 4):
                for parity in (0, 1):
                    raw = read(i*step + step*frac//5 + parity)
                    if raw[:8] == b'E4GRJNL5':
                        assert sha256(raw[:-32]).digest() == raw[-32:]
                        if struct.unpack_from('<I', raw, 16)[0] == 2:
                            headers.append(raw)
        assert len(headers) == 2 and headers[0] == headers[1]
        h = headers[0]
        assert h[2552:2560] == b'E4GRPAR5' and not any(h[356:360])
        a, b, m0, m1, length, rows, _, index = struct.unpack_from('<8Q', h, 96)
        spare, capacity = struct.unpack_from('<QI', h, 344)
        assert struct.unpack_from('<I', h, 2580) == (64,)
        n, u, pairs = struct.unpack_from('<3Q', h, 2584)
        assert index == 1 + (n+45)//46 + (pairs+511)//512
        mapping = read(m0, length)
        assert mapping == read(m1, length) and sha256(mapping).digest() == h[176:208]
        # Derive forward and sparse undo batches independently from D0.
        raw = bytearray()
        for i in range(rows):
            stream, offset, start, size = struct.unpack_from('<4Q', mapping, i*32)
            if stream == 0 and offset < index:
                assert len(raw) == B*offset
                raw.extend(read(start, min(size, index-offset)))
        assert sha256(raw).digest() == h[208:240]
        batches = (n-1+63)//64 + 1
        plans = {cmd: [[] for _ in range(batches)] for cmd in ('apply', 'rollback')}
        for i in range(n):
            addr, batch, protected = struct.unpack_from('<QQI', raw, B*(1+i//46)+88*(i%46))
            assert batch == (i//64 if i < n-1 else batches-1)
            plans['apply'][batch].append(addr)
            if protected:
                plans['rollback'][batch].append(addr)
        for cmd, groups in plans.items():
            assert groups[-1] == [0]
            plans[cmd] = [g for g in groups if g]
    areas = {}
    for name, start, size in [('slots', a, 2), ('slots', b, 2), ('map', m0, length),
                              ('map', m1, length), ('spare', spare, capacity)]:
        for addr in range(start, start+size):
            assert addr not in areas
            areas[addr] = name
    for i in range(rows):
        stream, offset, start, size = struct.unpack_from('<4Q', mapping, i*32)
        assert stream < 3 and 0 < start < start+size <= gib*step
        for j in range(size):
            assert start+j not in areas
            areas[start+j] = 'scratch' if stream == 2 else 'index' if offset+j < index else 'data'
    assert Counter(areas.values())['index'] == 2*index
    return (n, u, index, len(areas)), h[40:56].hex(), areas, plans


def fixture(gib):
    with img.open('xb') as f:
        f.truncate(gib << 30)
    source = 512 if gib == 1024 else 64
    run('mkfs.ext4', '-q', '-b', '4096', '-I', '256', '-g', '32768', '-G', '16',
        '-N', str(gib*8*source), '-J', 'size=16', '-d', 'tree',
        '-O', 'meta_bg,^resize_inode,^orphan_file,^metadata_csum_seed', img)
    return source


def validate(cmd, geometry, counts):
    n, u, index, reserved = geometry
    assert counts['fdatasync'] and counts['writes'], (cmd, counts)
    assert counts['map'] and counts['slots'] and counts['index'] >= index
    assert counts['repeat'] >= counts['journal'] - reserved
    assert counts['w_target'] == {'apply': n, 'rollback': u}.get(cmd, 0), (cmd, counts)
    batches = (n-1+63)//64 + 1
    if cmd == 'prepare' and counts['w_slots'] == 8:
        # No saved merges. S and both D copies end at independent
        # barriers, including the last partial batch. Two checkpoint
        # pages, the maps, the slots and three other flushes stay separate.
        plan_batches = (n+u+index+255)//256
        fixed = counts['w_slots'] + counts['w_map'] + 2 + 3
        assert counts['fdatasync'] == 3*plan_batches+fixed, (geometry, counts)
    if cmd == 'apply':
        assert counts['w_slots'] == 2*(batches+2)
        assert counts['writes'] == n + counts['w_slots']
        assert counts['data_barriers'] == batches
        assert counts['fdatasync'] == batches + counts['w_slots'] + 2
    if cmd in ('commit', 'rollback'):
        # Terminal decision, cleanup step and four erased slots. Rollback
        # also publishes its direction and progress even for empty batches.
        assert counts['w_slots'] == 8 + (2*(batches+1) if cmd == 'rollback' else 0)
        streams = sum(counts['w_' + name] for name in ('index', 'data', 'scratch'))
        assert streams + counts['w_map'] + counts['w_spare'] + 4 == reserved
        # Check the first MiB early, then at most 16 MiB per barrier.
        # Headers, maps and spares still sync individually.
        assert streams > 0
        erase = 1 + (max(0, streams-256)+4095)//4096
        checks = 3 if cmd == 'commit' else 4
        fixed = counts['writes'] - streams - counts['w_target']
        assert counts['fdatasync'] == fixed + erase + checks + counts['data_barriers']


def compare_windows(gib):
    results = []
    for exe, limit in [(Path('/tmp/variant/target/release/ext4-group-convert'), 8192), (tool, None)]:
        fixture(gib)
        common = ['--image', img, '--isolated', '--memory-gib', '16']
        run(exe, 'prepare', *common, '--ipg', '512', '--pause-before-commit')
        geometry, op, areas, plans = plan(gib)
        n = geometry[0]
        assert Counter(areas.values())['map'] == 2  # One page per copy.
        log = run(exe, 'apply', *common, '--op', op, probe=True).decode()
        passes = [int(x) for x in re.findall(rf'target_validation rows={n} passes=(\d+)', log)]
        assert passes == [1 if limit is None else (n + limit - 1)//limit]*2
        counts = measure(areas, plans['apply'])
        validate('apply', geometry, counts)
        results.append((geometry, sum(passes), counts))
        run(exe, 'commit', *common, '--op', op)
        run('e2fsck', '-fn', img)
        img.unlink()
    (g, before, base), (h, after, wider) = results
    assert g == h and before > after
    # Every omitted pass saves one map walk AND one lookup per index page.
    index = (before-after)*g[2]
    mapping = index + before-after
    total = index + mapping
    delta = Counter(index=index, map=mapping, journal=total, repeat=total, pread=total)
    assert base == wider + delta, (base, wider)
    print(f'{gib} GiB apply: passes={before}->{after} index_saved={index} '
          f'map_saved={mapping} journal_reads={base["journal"]}->{wider["journal"]} '
          f'fdatasync={base["fdatasync"]}')


def cycle(gib, memory, probe):
    source = fixture(gib)
    rows = {}
    # Independent shrink on a freshly formatted TiB, with no preceding growth.
    for target in ((64,) if gib == 1024 else (512, 64)):
        for end in (('commit',) if gib == 1024 else ('rollback', 'commit')):
            args = ['--ipg', str(target), '--pause-before-commit']
            for cmd in ('prepare', 'apply', end):
                argv = [tool, cmd, '--image', img, '--isolated', '--memory-gib', str(memory), *args]
                if not probe:
                    argv = ['/usr/bin/time', '-f', '%e %M', '-o', 'timing', *argv]
                log = run(*argv, probe=probe).decode()
                assert f'memory_target_bytes={memory << 30}' in log
                if cmd == 'prepare':
                    geometry, op, areas, plans = plan(gib)
                    assert f'operation op={op}' in log and 'paused PREPARED' in log
                    args = ['--op', op]
                elif cmd == 'apply':
                    assert 'paused VERIFIED' in log
                else:
                    assert 'cleaned phase=' in log
                n = geometry[0]
                passes = [int(x) for x in re.findall(rf'target_validation rows={n} passes=(\d+)', log)]
                assert passes and all(p == 1 for p in passes)
                if probe:
                    value = measure(areas, plans.get(cmd))
                    validate(cmd, geometry, value)
                else:
                    value = Path('timing').read_text().split()
                rows[target, end, cmd] = (geometry, sum(passes), value)
            run('e2fsck', '-fn', img)
            for name in ('/sample', '/link'):
                assert run('debugfs', '-R', 'cat ' + name, img) == payload
            if end == 'commit':
                source = target
            with img.open('rb') as f:
                f.seek(1064)
                assert int.from_bytes(f.read(4), 'little') == source
    img.unlink()
    return rows


selftest()
if sys.argv[1:] == ['--selftest']:
    sys.exit()
payload = bytes(range(256))*33
Path('tree').mkdir()
Path('tree/sample').write_bytes(payload)
os.link('tree/sample', 'tree/link')
if sys.argv[1:] == ['--window']:
    for size in (40, 128):
        compare_windows(size)
    sys.exit()
sizes = list(map(int, sys.argv[1:])) or [8, 40, 128]
assert all(g in (8, 40, 128, 1024) for g in sizes)
metrics = 'pread journal repeat slots map index data scratch spare writes w_target w_slots fdatasync fsync'
print('GiB RAM ipg branch cmd W U pages reserved passes seconds rssKiB', metrics)
for gib in sizes:
    reference = None
    for memory in (16, 32):
        plain = cycle(gib, memory, False)
        observed = cycle(gib, memory, True)
        assert plain.keys() == observed.keys()
        for key, (geometry, passes, counts) in observed.items():
            assert plain[key][:2] == (geometry, passes)
            print(gib, memory, *key, *geometry, passes, *plain[key][2], *(counts[k] for k in metrics.split()))
        if reference:
            for k in observed:
                assert reference[k] == observed[k], (k, reference[k], observed[k])
        reference = observed
