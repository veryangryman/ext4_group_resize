# SPDX-License-Identifier: GPL-2.0-only
"""Observe every write by the standalone guest CLI, even identical rewrites."""
from itertools import zip_longest
from functools import partial
from pathlib import Path
import runpy
from struct import unpack_from

nbd = runpy.run_path(Path(__file__).with_name('qemu-disk.py'))


def check_barriers(action, observed, expected):
    # A cleanup can span hundreds of flushes of exactly one block each.
    # Report the first divergent addresses, even for equal-sized batches.
    for index, (got, want) in enumerate(zip_longest(observed, expected), 1):
        if got != want:
            got, want = got or set(), want or set()
            raise AssertionError(
                f'{action} nonempty FLUSH #{index} of {len(observed)} '
                f'(expected {len(expected)}): missing={sorted(want-got)[:8]} '
                f'extra={sorted(got-want)[:8]}')


class Recorder(nbd['Disk']):
    def __init__(self, path):
        super().__init__(path, ())
        self.flushes = []

    def process(self, file, cmd, offset, size, data):
        if cmd == nbd['WRITE']:
            self.trace.append((offset, size))
        elif cmd == nbd['FLUSH']:
            self.flushes.append(len(self.trace))
        # Empty mapping selects pass-through I/O, including merged writes.
        return super().process(file, cmd, offset, size, data)


def exercise(kernel, fixture, boot, virtio_hash, verify, scenario):
    run, block, seal, B = (fixture[k] for k in ('run', 'block', 'seal', 'B'))
    multi = scenario.startswith('cli-relocate-multi')
    if scenario == 'fragmented' or multi:
        fragmented = runpy.run_path(Path(__file__).with_name('qemu-fragmented.py'))
        image = fragmented['initial']()
        target_ipg = 256
    else:
        image, contents = fixture['content_fixture'](Path('/tmp'))
        target_ipg = 64
    if scenario in ('apply', 'cli-faults', 'cli-apply-progress', 'cli-rollback-progress',
                    'cli-rollback', 'cli-relocate', 'cli-commit-streams', 'cli-rollback-streams'):
        # Exercise several replay batches and a cleanup batch larger than
        # the first MiB. Fill the new inode capacity to change later pages.
        target_ipg = 384
        extra = 8*target_ipg - 512
        commands = ''.join(f'write /dev/null /new{i}\n' for i in range(extra))
        run('debugfs', '-w', '-f', '-', image, input=commands, text=True)
        run('e2fsck', '-fn', image)
        verify = partial(verify, extra=extra)
    if scenario.startswith('cli-empty-'):
        target_ipg = 512
        runpy.run_path(Path(__file__).with_name('qemu-cli-cancel.py'))['fixed_point'](image, fixture)
        verify(image, target_ipg, contents)
    initial = source = image.read_bytes()
    used = fixture['occupied'](image, len(source)//B)
    assert 0 in used and len(used) < len(source)//B
    start, length = 1 << 20, len(source)+B
    end = start+length
    volume = length//B
    slots = (volume//5, volume*4//5)
    disk, control = Path('fault.raw'), Path('control.raw')
    control.write_bytes(source)
    disk.write_bytes(b'\x6d' * (36 << 20))
    table = (f'label: gpt\n\nstart={start//512}, size={length//512}, type=L\n'
             f'start={end//512}, size=2048, type=L\n')
    run('sfdisk', '--no-reread', '--no-tell-kernel', '--wipe', 'never',
        '--wipe-partitions', 'never', disk, input=table, text=True)
    run('sfdisk', '--verify', disk)
    with disk.open('r+b') as f:
        f.seek(start)
        f.write(source+b'\xd1'*B)
    original = disk.read_bytes()
    protected = set()
    build = fixture['digest'](Path('target/release/ext4-group-convert').read_bytes())

    def journal(data, phase, converting):
        pages = [block(data, addr+i) for addr in slots for i in (0, 1)]
        h = max((p for p in pages if p[:8] == b'E4GRJNL5' and p == seal(p)),
                key=lambda p: unpack_from('<Q', p, 24)[0])
        seq, = unpack_from('<Q', h, 24)
        assert pages[seq%2] == pages[2+seq%2] == h
        if converting:
            assert h[12] & 3 == 2
        else:
            assert h[12] & 1
        assert unpack_from('<I', h, 16) == (phase,) and h[4032:4064] == build
        assert unpack_from('<5Q', h, 72) == (start, length, volume-1, *slots)
        assert unpack_from('<II', h, 160) == (unpack_from('<I', source, 1064)[0], target_ipg)
        assert h[240:272] == virtio_hash('e4gr-v5-target')
        m0, m1, size, rows = unpack_from('<4Q', h, 112)
        spare, capacity = unpack_from('<QI', h, 344)
        raw = data[m0*B:(m0+size)*B]
        assert raw == data[m1*B:(m1+size)*B] and fixture['digest'](raw) == h[176:208]
        ranges = [(x, 2) for x in slots]+[(m0, size), (m1, size), (spare, capacity)]
        ranges.extend(unpack_from('<QQ', raw, 32*i+16) for i in range(rows))
        addresses = set()
        for addr, count in ranges:
            assert count and addr+count < volume
            area = range(addr, addr+count)
            assert addresses.isdisjoint(area) and used.isdisjoint(area)
            addresses.update(area)
        return h[40:56].hex(), addresses

    def audit(trace, addresses):
        written = set()
        for offset, size in trace:
            assert offset % B == size % B == 0 and size > 0
            first = (offset-start)//B
            written.update(range(first, first+size//B))
        assert written <= addresses, sorted(written-addresses)[:8]
        return written

    def invoke(action, op='-', addresses=None, phase=None, expected=None,
               targets=None, writes=None, barriers=None, planning_prefix=False, **kwargs):
        before = disk.read_bytes()
        dev = Recorder(disk)
        if action == 'resume':
            kwargs.setdefault('completed_checks', 0)
        with dev.connect() as backend:
            raw = boot(kernel, disk, op, action, part=1, offset=start, length=length,
                       backend=backend, target_ipg=target_ipg, **kwargs)
        assert control.read_bytes() == initial and raw == disk.read_bytes()
        assert raw[:start] == original[:start] and raw[end-B:] == original[end-B:]
        if protected:
            # A rewrite with the same bytes still violates the exclusion.
            assert protected.isdisjoint(audit(dev.trace, set(range(volume-1))))
            assert all(block(raw, start//B+n) == block(source, n) for n in protected)
        # Mirror append errors can follow a durable target publication.
        if ((kwargs.get('refusal') and not kwargs.get('mirror_backend'))
                or kwargs.get('unchanged') or action == 'status'):
            assert not dev.trace and raw == before
            if kwargs.get('unchanged'):
                assert dev.flushes
            return
        data = raw[start:end-B]
        if phase:
            result = journal(data, phase, kwargs.get('replay') == 'convert')
            if addresses is not None:
                assert (op, addresses) == result
            op, addresses = result
        if targets is None:
            targets, writes = {}, set()
        assert protected.isdisjoint(addresses) and protected.isdisjoint(targets)
        assert addresses.isdisjoint(targets) and addresses.isdisjoint(writes)
        written = audit(dev.trace, addresses | writes)
        if barriers is not None:
            # Empty flushes come from preflight. Within each data barrier
            # Linux may merge or reorder requests, but not cross the barrier.
            previous = 0
            observed = []
            for end_write in dev.flushes:
                if end_write != previous:
                    requests = dev.trace[previous:end_write]
                    group = audit(requests, addresses | writes)
                    observed.append((group, sum(size for _, size in requests)))
                    previous = end_write
            assert previous == len(dev.trace)
            if planning_prefix:
                # Scratch pages may be reused before a flush. The prefix
                # must be journal-only. From PREPARED on, check every barrier.
                assert kwargs.get('replay') == 'convert' and len(observed) > len(barriers) > 0
                assert all(group <= addresses for group, _ in observed[:-len(barriers)])
                observed = observed[-len(barriers):]
            assert all(size == len(group)*B for group, size in observed)
            check_barriers(action, [group for group, _ in observed], barriers)
        assert written - addresses == writes, sorted((written - addresses) ^ writes)[:8]
        if planning_prefix:
            assert barriers is not None and action in ('convert', 'resume')
        elif writes and (phase or kwargs.get('cut')):
            assert written & addresses <= {s+i for s in slots for i in (0, 1)}
        if expected is not None:
            assert written == set(expected), sorted(written ^ set(expected))[:8]
        assert written and all(block(data, n) == targets.get(n, block(source, n))
                               for n in range(volume-1) if n not in addresses)
        if not phase and not kwargs.get('cut'):
            assert all(block(data, n) == bytes(B) for n in addresses)
            Path('clean.img').write_bytes(data)
            run('e2fsck', '-fn', 'clean.img')
        print(f'CLI {action}: J={len(addresses)} W={len(writes)} written={len(written)} outside=0', flush=True)
        return op, addresses

    # A write of the original superblock is invisible to a byte comparison.
    try:
        audit([(start, B)], {1})
    except AssertionError:
        pass
    else:
        raise AssertionError('write outside journal went undetected')
    def plan(reference):
        header = block(reference, slots[0])
        assert unpack_from('<IIQQ', header, 16) == (2, 0, 4, 0)
        m0, _, _, rows = unpack_from('<4Q', header, 112)
        streams = [[], [], []]
        for i in range(rows):
            stream, off, addr, count = unpack_from('<4Q', reference, m0*B+32*i)
            assert off == len(streams[stream])
            streams[stream].extend(range(addr, addr+count))
        d0, d1, scratch = streams
        prefix = block(reference, d0[0])
        assert prefix[:8] == b'E4GRPLN1'
        size, = unpack_from('<Q', prefix, 64)
        assert 0 < size <= min(len(d0), len(d1), len(scratch)-2)
        for i in range(size):
            assert (block(reference, d0[i]) == block(reference, d1[i])
                    == block(reference, scratch[i+2]))
        return header, d0[:size], d1[:size], scratch

    def use_source(raw, excluded, ipg=512):
        nonlocal source, used, target_ipg, protected
        disk.write_bytes(raw)
        source = raw[start:end-B]
        image.write_bytes(source)
        used = fixture['occupied'](image, len(source)//B)
        target_ipg = ipg
        protected = excluded
        assert protected.isdisjoint(used)
        return source, used

    if scenario in ('cli-binding', 'cli-mirror-rebind', 'cli-mirror-adopt'):
        return runpy.run_path(Path(__file__).with_name('qemu-cli-binding.py'))['exercise'](
            kernel, fixture, boot, virtio_hash, verify, disk, start, source, used,
            contents, invoke, plan, Recorder, scenario)

    if scenario.startswith('cli-'):
        def with_backend(action, op, dev, **kwargs):
            with dev.connect() as backend:
                raw = boot(kernel, disk, op, action, part=1, offset=start, length=length,
                           backend=backend, replay=True, target_ipg=target_ipg, **kwargs)
            assert control.read_bytes() == initial and raw == disk.read_bytes()
            assert raw[:start] == original[:start] and raw[end-B:] == original[end-B:]
            return raw[start:end-B]

        def inject(action, op, dev, refusal=b'sync image: Input/output error (os error 5)'):
            return with_backend(action, op, dev, cli_fault=True, refusal=refusal)

        if scenario == 'cli-mirror-faults' or scenario.startswith('cli-mirror-reopen-'):
            return runpy.run_path(Path(__file__).with_name('qemu-mirror-faults.py'))['exercise'](
                disk, start, source, used, fixture, invoke, plan, verify, contents,
                scenario.removeprefix('cli-mirror-reopen-') if scenario != 'cli-mirror-faults' else None)
        if scenario == 'cli-mirror':
            return runpy.run_path(Path(__file__).with_name('qemu-cli-mirror.py'))['exercise'](
                disk, start, source, used, fixture, invoke, with_backend, plan, verify, contents, Recorder)
        if multi:
            return runpy.run_path(Path(__file__).with_name('qemu-cli-multi.py'))['exercise'](
                disk, start, original, fixture, invoke, with_backend, plan, use_source, fragmented,
                scenario.removeprefix('cli-relocate-multi').lstrip('-'))
        if scenario.startswith('cli-relocate'):
            return runpy.run_path(Path(__file__).with_name('qemu-cli-relocate.py'))['exercise'](
                disk, start, source, used, fixture, invoke, with_backend, plan, verify, contents,
                scenario, target_ipg)
        args = disk, start, source, used, fixture, invoke, inject, plan, verify, contents
        if scenario.startswith(('cli-cancel', 'cli-empty-')):
            return runpy.run_path(Path(__file__).with_name('qemu-cli-cancel.py'))['exercise'](
                disk, start, source, fixture, invoke, inject, slots, scenario)
        if scenario == 'cli-faults':
            return runpy.run_path(Path(__file__).with_name('qemu-cli-faults.py'))['exercise'](
                *args, target_ipg)
        if scenario.endswith(('-streams', '-fixed', '-maps')):
            return runpy.run_path(Path(__file__).with_name('qemu-cli-cleanup.py'))['exercise'](
                *args, scenario=scenario, target_ipg=target_ipg)
        return runpy.run_path(Path(__file__).with_name('qemu-cli-headers.py'))['exercise'](
            *args, scenario=scenario, target_ipg=target_ipg)

    if scenario in ('verify', 'verify-errors'):
        tests = runpy.run_path(Path(__file__).with_name('qemu-verify.py'))
        if scenario == 'verify-errors':
            return tests['errors'](invoke)
        return tests['exercise'](disk, start, source, original, used, fixture, invoke, plan, verify, contents)

    if scenario in ('ranges', 'range-errors', 'policy', 'policy-errors', 'fragmented'):
        if scenario == 'fragmented':
            return fragmented['exercise'](disk, start, original, fixture, invoke, plan, use_source)
        if scenario.startswith('policy'):
            tests = runpy.run_path(Path(__file__).with_name('qemu-policy.py'))
            if scenario == 'policy-errors':
                target_ipg = 512
                return tests['errors'](invoke)
            return tests['exercise'](disk, start, original, fixture, invoke, plan, verify, contents, use_source)
        tests = runpy.run_path(Path(__file__).with_name('qemu-ranges.py'))
        if scenario == 'range-errors':
            return tests['errors'](invoke, volume-1, slots[0])
        return tests['exercise'](disk, start, source, used, fixture, invoke, plan, verify, contents, use_source)

    if scenario == 'roundtrip':
        direction = runpy.run_path(Path(__file__).with_name('qemu-roundtrip.py'))['direction']
        previous = None
        for target_ipg in (64, 512):
            if previous is not None:
                # Only the expectation changes. The second prepare uses the
                # same live partition, including free space left by commit.
                source = disk.read_bytes()[start:end-B]
                image.write_bytes(source)
                used = fixture['occupied'](image)
            previous = direction(disk, start, source, used, fixture, invoke, plan,
                                 verify, contents, target_ipg, previous)
        return

    if scenario == 'convert':
        return runpy.run_path(Path(__file__).with_name('qemu-convert.py'))['exercise'](
            disk, start, source, original, used, fixture, invoke, plan, verify, contents)

    if scenario in ('apply', 'commit'):
        return runpy.run_path(Path(__file__).with_name('qemu-apply.py'))['exercise'](
            disk, start, source, original, used, fixture, invoke, plan, verify, contents,
            commit=scenario == 'commit', target_ipg=target_ipg)

    if scenario == 'resume':
        op, areas = invoke('prepare', phase=1, cut=4)
        planning = disk.read_bytes()
        invoke('resume', op, areas, phase=2, slot='vda', check=b'paused PREPARED')
        reference = disk.read_bytes()[start:end-B]
        _, d0, d1, scratch = plan(reference)
        size = len(d0)
        batches = (size+255)//256
        def plan_barriers(stream):
            return [set(stream[i:i+256]) for i in range(0, size, 256)]
        disk.write_bytes(planning)
        invoke('resume', op, cid='0'*32, refusal=b'stale command ID')
        invoke('resume', op, isolation='broken', refusal=b'guest isolation not confirmed')
        invoke('resume', op, areas, phase=1, cut=batches+3,
               check=b'checkpoint_check progress=0 state=initial')
        saved = disk.read_bytes()
        assert unpack_from('<IIQQ', saved, start+slots[0]*B+16) == (1, 0, 2, 1)
        disk.write_bytes(fixture['damage'](saved, start//B+scratch[2]))
        invoke('resume', op, areas, check=b'cancel reason=scratch_damage', completed_checks=2)
        disk.write_bytes(saved)
        invoke('resume', op, areas, phase=1, cut=batches+3,
               check=b'planning resumed=1 projected=false',
               barriers=plan_barriers(d0)+[{scratch[1]}, {slots[0]+1}, {slots[1]+1}],
               expected=d0[:size]+[scratch[1], slots[0]+1, slots[1]+1])
        assert unpack_from('<IIQQ', disk.read_bytes(), start+(slots[0]+1)*B+16) == (1, 0, 3, 2)
        # Leave PREPARED with only one current copy. Resume may repair its peer.
        invoke('resume', op, areas, cut=batches+1, check=b'planning resumed=2 projected=false',
               barriers=plan_barriers(d1)+[{slots[0]}],
               expected=d1[:size]+[slots[0]])
        invoke('resume', op, areas, phase=2, check=b'paused PREPARED', expected=[slots[1]])
        invoke('resume', op, unchanged=True, check=b'paused PREPARED')
        ready = disk.read_bytes()[start:end-B]
        # Compare the whole journal except publication times and the checksums
        # covering them. The two runs share the same creation timestamp and ID.
        for n in areas:
            left, right = block(reference, n), block(ready, n)
            if n in {s+i for s in slots for i in (0, 1)}:
                assert left == seal(left) and right == seal(right)
                assert left[:3952]+left[3968:4064] == right[:3952]+right[3968:4064]
            else:
                assert left == right, n
        invoke('rollback', op, areas, cut=2)
        invoke('resume', op, refusal=b'guest command not allowed in current phase')
        invoke('rollback', op, areas, check=b'cleaned phase=7')
        # Independent control: start and plan through the test runner, which
        # does not request a pause. Neither phase may enter CLI replay.
        disk.write_bytes(original)
        raw = boot(kernel, disk, '-', 'start', part=1, offset=start, length=length)
        h = block(raw, start//B+slots[0]+1)
        assert h[:8] == b'E4GRJNL5' and h == seal(h) and not h[12] & 1
        op = h[40:56].hex()
        invoke('resume', op, refusal=b'guest replay selection mismatch')
        boot(kernel, disk, op, 'plan', part=1, offset=start, length=length, check=b'prepared seq=')
        invoke('resume', op, refusal=b'guest replay selection mismatch')
        print('CLI resume: checkpoints, singleton, idempotence and pause policy OK')
        return

    invoke('prepare', isolation='unknown', refusal=b'guest isolation not confirmed')
    op, areas = invoke('prepare', phase=1, cut=4)
    planning = disk.read_bytes()
    invoke('rollback', op, refusal=b'guest command not allowed in current phase')
    invoke('cancel', op, areas, slot='vda', check=b'cleaned phase=8')
    cancelled = disk.read_bytes()
    disk.write_bytes(planning)
    # Only the first copy of the cancellation decision reached disk.
    invoke('cancel', op, areas, cut=1)
    invoke('cancel', op, areas, check=b'cleaned phase=8')
    assert disk.read_bytes() == cancelled
    invoke('status', check=b'journal=not_found')
    op, areas = invoke('prepare', phase=2, completed_checks=1, check=b'paused PREPARED')
    ready = disk.read_bytes()
    data = ready[start:end-B]
    h = max((block(data, x+i) for x in slots for i in (0, 1)),
            key=lambda p: unpack_from('<Q', p, 24)[0])
    m0, _, pages, rows = unpack_from('<4Q', h, 112)
    mapping = data[m0*B:(m0+pages)*B]
    d0, = [addr for stream, off, addr, _ in
           (unpack_from('<4Q', mapping, i*32) for i in range(rows)) if stream == off == 0]
    batches, = unpack_from('<Q', block(data, d0), 40)
    assert 1 < batches < volume
    invoke('status', check=f'status op={op}'.encode())
    invoke('cancel', op, refusal=b'guest command not allowed in current phase')
    invoke('rollback', op, isolation='broken', refusal=b'guest isolation not confirmed')
    invoke('rollback', op, cid='0'*32, refusal=b'stale command ID')
    invoke('rollback', op, areas, slot='vda', check=b'cleaned phase=7')
    clean = disk.read_bytes()
    disk.write_bytes(ready)
    # Two publications of ROLLBACK and two per verified batch. Stop just
    # before checking the last batch containing the primary superblock.
    invoke('rollback', op, areas, cut=2*batches)
    interrupted = disk.read_bytes()
    disk.write_bytes(fixture['damage'](interrupted, start//B))
    invoke('rollback', op, refusal=b'guest target needs undo')
    disk.write_bytes(interrupted)
    invoke('rollback', op, areas, check=b'cleaned phase=7')
    assert disk.read_bytes() == clean
    disk.write_bytes(ready)
    invoke('rollback', op, areas, cut=2*batches+3)
    invoke('rollback', op, areas, check=b'cleaned phase=7')
    assert disk.read_bytes() == clean
    print('CLI PLANNING cancel and PREPARED rollback, cold restart and no writes to W OK')
