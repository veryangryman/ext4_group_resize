# SPDX-License-Identifier: GPL-2.0-only
"""Inject EIO into either copy of a forward or rollback journal publication."""
from pathlib import Path
import runpy
from struct import unpack_from

faults = runpy.run_path(Path(__file__).with_name('qemu-cli-faults.py'))
cleanup_schedule = runpy.run_path(Path(__file__).with_name('qemu-commit.py'))['cleanup_schedule']
B = faults['B']


class HeaderDisk(faults['ReplayDisk']):
    """Retain the exact wire bytes, including the writer's publication timestamp."""

    def __init__(self, disk, start, length, kind, target, pair, group):
        super().__init__(disk, start, length, kind, target, [group])
        self.pair = pair
        self.pages = []

    def process(self, file, cmd, offset, size, data):
        if cmd == faults['nbd']['WRITE'] and (offset-self.start)//B in self.pair:
            assert size == B and offset == self.start + self.pair[len(self.pages)]*B
            self.pages.append(data)
        return super().process(file, cmd, offset, size, data)


def exercise(disk, start, source, used, fixture, invoke, inject, plan, verify, contents, *, scenario, target_ipg):
    block, seal = fixture['block'], fixture['seal']

    def filesystem(raw):
        return raw[start:start+len(source)]

    def check(raw, ipg):
        path = Path('control.img')
        path.write_bytes(filesystem(raw))
        verify(path, ipg, contents)
        assert filesystem(raw)[1128:1144] == source[1128:1144]

    op, areas = invoke('prepare', phase=2, replay=True, completed_checks=1, check=b'paused PREPARED')
    prepared = disk.read_bytes()
    ready = filesystem(prepared)
    slots, groups, redo, undo = faults['decode_plan'](source, ready, used, areas, fixture, plan, target_ipg)
    assert set(redo) == undo

    def run(action, **kwargs):
        invoke(action, op, areas, replay=True, **kwargs)
        return disk.read_bytes()

    def rollback():
        return run('rollback', targets={}, writes=undo, completed_checks=3, check=b'cleaned phase=7')

    # Stop after the two progress records for the final batch. This keeps
    # earlier writes to the same physical slots out of the fault window.
    applied = run('apply', phase=3, targets=redo, writes=undo, cut=2+3*len(groups))
    verified = run('resume', phase=4, targets=redo, writes=set(), completed_checks=1,
                   check=b'paused VERIFIED')
    check(verified, target_ipg)
    header, (a,b,c,d), _, fixed, erase, tail = cleanup_schedule(filesystem(verified), fixture, slots, areas)
    clean = run('commit', targets=redo, writes=set(), barriers=[{a},{b}]+erase+[{c},{d}]+tail,
                check=b'cleaned phase=6')
    check(clean, target_ipg)
    disk.write_bytes(verified)
    rolled = rollback()
    check(rolled, 512)

    def positions(generation):
        return tuple(s+generation%2 for s in slots)

    def publish(generation):
        return [{n} for n in positions(generation)]

    def finish_replay(phase, seq, repair, confirmed=0, *, start=False):
        # Every missing copy must be flushed before another batch or cleanup.
        barriers = list(repair)
        remaining = set()
        if phase in (3, 5):
            for group in groups[confirmed:]:
                seq += 1
                remaining.update(group)
                barriers += [group]+publish(seq)
            seq += 1
            barriers += publish(seq)
        if phase == 3:
            result = run('apply' if start else 'resume', phase=4, targets=redo, writes=remaining,
                         barriers=barriers, completed_checks=1, check=b'paused VERIFIED')
            assert unpack_from('<IIQQ', block(filesystem(result), positions(seq)[0]), 16) == (4, 0, seq, 0)
            assert run('commit', targets=redo, writes=set(), check=b'cleaned phase=6') == clean
            return
        barriers += erase+publish(seq+1)+[{n} for n in fixed]+publish(seq)+publish(seq+1)
        result = run('rollback', targets={}, writes=remaining,
                     barriers=barriers, check=b'cleaned phase=7')
        assert result == rolled

    def enter_applying(seq, copies, page, expected, retry_cut):
        # Both PREPARED copies remain valid. A newer APPLYING singleton
        # changes the allowed command even though W is still identical.
        current = 3 if copies else 2
        run('status', check=f'phase={current} progress=0 cleanup=0 copies={copies or 2}'.encode())
        missing = publish(seq)[copies:]
        if not copies:
            run('resume', unchanged=True, check=b'paused PREPARED')
            finish_replay(3, seq, missing, start=True)
            return

        run('apply', refusal=b'guest command not allowed in current phase')
        if retry_cut:
            assert copies == 1
            run('resume', isolation='broken', refusal=b'guest isolation not confirmed')
            run('resume', cid='0'*32, refusal=b'stale command ID')
            # Exercise both legal choices from the same interrupted disk.
            interrupted = disk.read_bytes()
            finish_replay(5, seq+1, missing+publish(seq+1))
            disk.write_bytes(interrupted)
            restored = run('resume', phase=3, targets={}, writes=set(), barriers=missing, cut=1)
            fixture['replace'](expected, positions(seq)[1], page)
            assert filesystem(restored) == expected
            missing = []
        finish_replay(3, seq, missing)

    def partial_targets(count):
        prefix = set.union(*groups[:count])
        applied = prefix if phase == 3 else undo-prefix
        return prefix, {n: redo[n] for n in applied}

    def checkpoint(count):
        # Stop just after the preceding progress pair. The next batch will
        # reuse the slots holding count-1, not the latest valid pair.
        forward = phase == 3
        disk.write_bytes(prepared if forward else verified)
        prefix, targets = partial_targets(count)
        raw = run('apply' if forward else 'rollback', phase=phase, targets=targets,
                  writes=prefix, cut=2+3*count)
        return raw, phase, count

    progress_test = scenario in ('cli-apply-progress', 'cli-rollback-progress')
    if scenario == 'cli-applying':
        phase, action = 3, 'apply'
        base = prepared, 2, 0
    elif progress_test:
        phase, action = (3, 'resume') if scenario == 'cli-apply-progress' else (5, 'rollback')
        base = checkpoint(2)
    elif scenario == 'cli-rollback':
        # One confirmed batch and one flushed without progress. A stale
        # forward resume would genuinely modify W from this state.
        disk.write_bytes(prepared)
        prefix = groups[0] | groups[1]
        mixed = run('apply', phase=3, targets={n: redo[n] for n in prefix}, writes=prefix, cut=6)
        assert any(redo[n] != block(source, n) for n in prefix)
        phase, action = 5, 'rollback'
        base = mixed, 3, 1
    elif scenario == 'cli-rolled-back':
        # Stop after the final undo progress pair, before either terminal slot.
        disk.write_bytes(verified)
        undone = run('rollback', phase=5, targets={}, writes=undo, cut=2+3*len(groups))
        check(undone, 512)
        phase, action = 7, 'rollback'
        base = undone, 5, len(groups)
    elif scenario == 'cli-committed':
        phase, action = 6, 'commit'
        base = verified, 4, 0
    else:
        assert scenario == 'cli-verified'
        phase, action = 4, 'resume'
        base = applied, 3, len(groups)

    def fail(kind, i, origin):
        initial, previous_phase, progress = origin
        before = filesystem(initial)
        previous = max((block(before, s+j) for s in slots for j in (0, 1)),
                       key=lambda h: unpack_from('<Q', h, 24)[0])
        seq = unpack_from('<Q', previous, 24)[0]+1
        assert previous == seal(previous)
        assert all(block(before, n) == previous for n in positions(seq-1))
        assert unpack_from('<IIQQ', previous, 16) == (previous_phase, 0, seq-1, progress)
        pair = positions(seq)
        group = set()
        if progress_test:
            stale = block(before, pair[0])
            assert stale == seal(stale) == block(before, pair[1])
            assert unpack_from('<IIQQ', stale, 16) == (phase, 0, seq-2, progress-1)
            group = groups[progress]
            assert len(group) > 1 and progress+1 < len(groups)
        disk.write_bytes(initial)
        addr = pair[i]
        dev = HeaderDisk(disk, start, len(source), kind, addr, pair, group)
        actual = inject(action, op, dev)
        assert dev.attempted == group | set(pair[:i+1])
        events = [('batch-flush', tuple(sorted(group)))] if group else []
        events += [(event, n) for n in pair[:i] for event in ('write', 'flush')]
        if kind.startswith('flush'):
            events.append(('write', addr))
        assert dev.trace == events+[(kind+'-error', addr)] and dev.hits == 1, dev.trace
        page = dev.pages[0]
        assert dev.pages == [page]*(i+1)
        step = int(phase in (6, 7))
        assert page == seal(page) and page[:16] == previous[:16]
        next_progress = progress+1 if progress_test else 0
        assert unpack_from('<IIQQ', page, 16) == (phase, step, seq, next_progress)
        assert page[40:3952] == previous[40:3952] and page[3968:4064] == previous[3968:4064]

        # Derive durable bytes from the injected failure, independently of
        # what the guest discovers after reboot. Only late FLUSH saves its page.
        copies = i + int(kind == 'flush-late')
        expected = bytearray(before)
        for n in group:
            fixture['replace'](expected, n, redo[n] if phase == 3 else block(source, n))
        for n in pair[:copies]:
            fixture['replace'](expected, n, page)
        if kind == 'partial':
            expected[addr*B:addr*B+512] = page[:512]
            torn = block(expected, addr)
            assert torn != seal(torn) and torn != block(before, addr)
        assert actual == expected
        print(f'CLI phase={phase} copy={i+1} fault={kind} durable={copies}', flush=True)

        if scenario == 'cli-applying':
            return enter_applying(seq, copies, page, expected, kind == 'flush-late' and i == 0)

        repair = [{n} for n in pair[copies:]]
        if progress_test:
            # With neither new copy the old pair is already complete.
            # Republish progress only after repeating the unconfirmed batch.
            if not copies:
                repair = []
            confirmed = next_progress if copies else progress
            print(f'CLI progress={next_progress} confirmed={confirmed} '
                  f'remaining={sum(map(len, groups[confirmed:]))}', flush=True)
            if kind == 'flush-late' and i == 0:
                # Crash once more just after repairing B. Check the original
                # timestamp too, before another generation can overwrite it.
                _, targets = partial_targets(confirmed)
                restored = run(action, phase=phase, targets=targets, writes=set(),
                               barriers=repair, cut=1)
                fixture['replace'](expected, pair[1], page)
                assert filesystem(restored) == expected
                repair = []
            finish_replay(phase, seq if copies else seq-1, repair, confirmed)
        elif phase == 5 and not copies:
            assert previous_phase == 3
            run('resume', phase=4, targets=redo, writes=undo-groups[0],
                completed_checks=1, check=b'paused VERIFIED')
            assert run('commit', targets=redo, writes=set(), check=b'cleaned phase=6') == clean
        elif phase in (5, 7):
            refused = b'guest command not allowed in current phase'
            run('resume', refusal=refused)
            if kind == 'flush-late' and i == 0:
                run('commit', refusal=refused)
                run('apply', refusal=refused)
            finish_replay(phase, seq, repair)
        elif phase == 6 and copies:
            # Any complete COMMITTED publication binds the new direction.
            # If B is missing, its own flush must precede stream erasure.
            run('rollback', refusal=b'already COMMITTED: resume cleanup')
            result = run('resume', targets=redo, writes=set(), completed_checks=2,
                         barriers=repair+erase+[{c},{d}]+tail, check=b'cleaned phase=6')
            assert result == clean
        elif phase == 6:
            # No durable decision. Resume must leave both choices open.
            run('resume', unchanged=True, completed_checks=1, check=b'paused VERIFIED')
            assert rollback() == rolled
        else:
            # Finishing verification cannot apply W a second time, commit
            # the operation or silently replace a surviving publication.
            result = run('resume', phase=4, targets=redo, writes=set(), completed_checks=1,
                         unchanged=not repair, barriers=repair, check=b'paused VERIFIED')
            data = filesystem(result)
            restored = block(data, c)
            assert restored == seal(restored)
            assert restored[:3952] == header[:3952] and restored[3968:4064] == header[3968:4064]
            assert restored == block(data, d)
            if copies:
                assert restored == page
            for n in pair:
                fixture['replace'](expected, n, restored)
            assert data == expected
            assert rollback() == rolled

    for i in range(2):
        for kind in ('flush-late', 'write', 'partial', 'flush'):
            fail(kind, i, base)
    if progress_test:
        # Reuse the opposite parity, overwriting the initial phase record.
        fail('flush-late', 0, checkpoint(1))
    elif phase == 5:
        # In VERIFIED a commit would succeed if discovery ignored the
        # surviving ROLLBACK copy and chose the older complete pair.
        fail('flush-late', 0, (verified, 4, 0))
    print(f'CLI phase={phase}: both publication slots, durable bytes and recovery OK')
