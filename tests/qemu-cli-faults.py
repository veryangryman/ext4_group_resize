# SPDX-License-Identifier: GPL-2.0-only
"""Crash after a reported replay error and inspect only the durable partition."""
from pathlib import Path
import runpy
from struct import unpack_from

nbd = runpy.run_path(Path(__file__).with_name('qemu-disk.py'))
decode_plan = runpy.run_path(Path(__file__).with_name('qemu-apply.py'))['decode_plan']
B = nbd['B']


class ReplayDisk(nbd['Disk']):
    def __init__(self, disk, start, length, kind, target, groups):
        assert start % B == length % B == 0
        self.start = start
        self.attempted = set()
        super().__init__(disk, range(start//B, (start+length)//B), kind, target,
                         batches=[sorted(group) for group in groups])

    def process(self, file, cmd, offset, size, data):
        if cmd == nbd['WRITE']:
            assert offset % B == size % B == 0 and size
            first = (offset-self.start)//B
            assert 0 <= first and first+size//B <= len(self.mapping)
            self.attempted.update(range(first, first+size//B))
        return super().process(file, cmd, offset, size, data)


def exercise(disk, start, source, used, fixture, invoke, inject, plan, verify, contents, target_ipg):
    block, seal = fixture['block'], fixture['seal']

    def fs(raw):
        return raw[start:start+len(source)]

    def check(raw, ipg):
        image = Path('recovered.img')
        image.write_bytes(fs(raw))
        verify(image, ipg, contents)
        assert fs(raw)[1128:1144] == source[1128:1144]

    op, areas = invoke('prepare', phase=2, replay=True, completed_checks=1, check=b'paused PREPARED')
    ready = disk.read_bytes()
    slots, groups, redo, undo = decode_plan(source, fs(ready), used, areas, fixture, plan, target_ipg)
    assert set(redo) == undo
    headers = {s+i for s in slots for i in (0, 1)}

    def run(action, **kwargs):
        invoke(action, op, areas, replay=True, **kwargs)
        return disk.read_bytes()

    verified = run('apply', phase=4, targets=redo, writes=undo, completed_checks=1,
                   check=b'paused VERIFIED')
    check(verified, target_ipg)
    committed = run('commit', targets=redo, writes=set(), check=b'cleaned phase=6')
    check(committed, target_ipg)
    disk.write_bytes(verified)
    rolled = run('rollback', targets={}, writes=undo, completed_checks=3, check=b'cleaned phase=7')
    check(rolled, 512)

    # A torn page must differ from both legitimate versions. Prefer a
    # multi-page batch after at least one durable progress publication.
    k, target = next((i, n) for i, group in enumerate(groups) if i and len(group)>1
                     for n in sorted(group) if block(source, n)[:512] != redo[n][:512]
                     and block(source, n)[512:] != redo[n][512:])

    def publication(seq):
        return [(event, s+seq%2) for s in slots for event in ('write', 'flush')]

    def fail(action, kind, index, addr):
        forward = action == 'apply'
        initial = ready if forward else verified
        disk.write_bytes(initial)
        before = fs(initial)
        phase = 3 if forward else 5
        origin = max((block(before, n) for n in headers), key=lambda h: unpack_from('<Q', h, 24))
        seq = unpack_from('<Q', origin, 24)[0]+1
        dev = ReplayDisk(disk, start, len(source), kind, addr, groups)
        damaged = inject(action, op, dev)
        prefix = set.union(*groups[:index])
        group = groups[index]
        assert addr in group and dev.hits == 1
        assert headers | prefix | {addr} <= dev.attempted <= headers | prefix | group
        trace = publication(seq)
        for i, done in enumerate(groups[:index]):
            if len(done) == 1:
                trace.extend([('write', min(done)), ('flush', min(done))])
            else:
                trace.append(('batch-flush', tuple(sorted(done))))
            trace.extend(publication(seq+i+1))
        if kind in ('write','partial'):
            trace.append((kind+'-error', addr))
        elif len(group) == 1:
            trace.extend([('write', addr), (kind+'-error', addr)])
        else:
            trace.append((kind+'-error', tuple(sorted(group))))
        assert dev.trace == trace, dev.trace

        # Both pairs must still hold the last two *successful* generations.
        for progress in (index-1, index):
            generation = seq+progress
            a, b = (block(damaged, s+generation%2) for s in slots)
            assert a == b == seal(a)
            assert unpack_from('<IIQQ', a, 16) == (phase, 0, generation, progress)
            assert a[:16] == origin[:16] and a[40:3952] == origin[40:3952]
            assert a[3968:4064] == origin[3968:4064]
        durable = prefix | group if kind == 'flush-late' else prefix
        for n in range(len(source)//B):
            if n in headers:
                continue
            expected = block(before, n)
            if n in durable or (kind == 'partial' and n == addr):
                page = redo[n] if forward else block(source, n)
                expected = page if n in durable else page[:512]+expected[512:]
            assert block(damaged, n) == expected, (action, kind, n)
        print(f'CLI {action} {kind}: block={addr} progress={index} durable={len(durable)}',
              flush=True)

        # Reopen with a fresh backend. Even a late FLUSH error requires
        # repeating the unacknowledged batch. Never rewrite the prefix.
        remaining = undo-prefix
        if forward:
            recovered = run('resume', phase=4, targets=redo, writes=remaining,
                            completed_checks=1, check=b'paused VERIFIED')
            check(recovered, target_ipg)
            assert run('commit', targets=redo, writes=set(), check=b'cleaned phase=6') == committed
        else:
            assert run('rollback', targets={}, writes=remaining, check=b'cleaned phase=7') == rolled

    for action in ('apply', 'rollback'):
        for kind in ('write', 'partial', 'flush', 'flush-late'):
            fail(action, kind, k, target)
        # The superblock can already show the new density while progress
        # still requires the last batch to be replayed.
        fail(action, 'flush-late', len(groups)-1, 0)
    print('Guest CLI replay EIO: all recovered disks match uninterrupted controls')
