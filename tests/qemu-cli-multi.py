# SPDX-License-Identifier: GPL-2.0-only
"""Two simultaneous guest read failures, one publication, exact spare budget."""
import errno
from pathlib import Path
import runpy
from struct import pack_into, unpack_from

relocation = runpy.run_path(Path(__file__).with_name('qemu-cli-relocate.py'))
B = relocation['B']
SHORTAGE = b'insufficient journal spares'


class GroupDisk(relocation['RelocationDisk']):
    def process(self, file, cmd, offset, size, data):
        if cmd == relocation['nbd']['WRITE'] and not self.requests:
            # Both pages must have been retried before touching even R[0].
            self.check_retries()
        return super().process(file, cmd, offset, size, data)


class ReadbackDisk(relocation['faults']['ReplayDisk']):
    """Accept and flush zero writes. Fail only the selected verification read."""
    def __init__(self, disk, start, length, batches, stop, *, corrupt=False):
        super().__init__(disk, start, length, 'none', None, batches)
        # ReplayDisk tracks multi-page batches only. Also watch individual
        # pages written with their own FLUSH during the second step.
        self.watched = set.union(*batches)
        self.stop = stop
        self.corrupt = corrupt
        self.reads = []

    def process(self, file, cmd, offset, size, data):
        nbd = relocation['nbd']
        if cmd == nbd['WRITE']:
            assert not self.hits and not any(data), (len(self.trace), len(self.reads), self.hits)
        if cmd == nbd['READ'] and self.trace:
            n = (offset-self.start)//B
            if n in self.watched:
                assert offset % B == 0 and size == B and not self.hits
                self.reads.append((len(self.trace), n))
                if len(self.reads) == self.stop:
                    self.hits += 1
                    if self.corrupt:
                        assert super().process(file, cmd, offset, size, data) == (0, bytes(B))
                        return 0, bytes(B-1)+b'\x01'
                    return errno.EIO, b''
        return super().process(file, cmd, offset, size, data)


def exercise(disk, start, original, fixture, invoke, with_backend, plan, use_source, fragmented, verb):
    for capacity in ((2,) if verb else (1, 2)):
        fragmented['make'](166 if capacity == 1 else 376, long=True, extra=capacity == 1)
        image = fragmented['image']
        raw = original[:start]+image.read_bytes()+original[start+fragmented['blocks']*B:]
        source, used = use_source(raw, set(), fragmented['target'])
        trial(disk, start, source, used, fixture, invoke, with_backend, plan, fragmented, capacity, verb)


def trial(disk, start, source, used, fixture, invoke, with_backend, plan, fragmented, capacity, verb):
    block, seal, replace, damage = (fixture[k] for k in ('block', 'seal', 'replace', 'damage'))

    def fs(raw):
        return raw[start:start+len(source)]

    op, areas = invoke('prepare', phase=2, replay=True, completed_checks=1, check=b'paused PREPARED')
    data = fs(disk.read_bytes())
    slots, groups, redo, undo = fragmented['decode_plan'](
        source, data, used, areas, fixture, plan, fragmented['target'])
    header, d0, d1, _ = plan(data)
    spare, actual, used_count = unpack_from('<QII', header, 344)
    assert (actual, used_count) == (capacity, 0)
    # Distinguish a durable replacement from an untouched or zero page.
    with disk.open('r+b') as file:
        file.seek(start+spare*B)
        for i in range(capacity):
            file.write(bytes([126+i])*B)
    initial = disk.read_bytes()
    pages, = unpack_from('<Q', header, 152)
    payload = [('redo', 0, pages, d0[pages], d1[pages]),
               ('undo', 1, len(d1)-1, d1[-1], d0[-1])]
    assert block(data, d1[pages]) != block(data, d0[-1])

    def run(action, **kwargs):
        invoke(action, op, areas, replay=True, **kwargs)
        return disk.read_bytes()

    def status(seq, cases, **kwargs):
        relocation['check_status'](run, spare, capacity, seq, [c[3] for c in cases], **kwargs)

    def pair(seq):
        return [s+seq%2 for s in slots]

    def failed_second(dev, before, result, cases, fault):
        # Even an error returned after both spares reached stable storage
        # cannot authorize either pointer. Include identical writes in the trace.
        first, second = [block(before, case[4]) for case in cases]
        assert dev.requests == [(spare, first), (spare+1, second)]
        trace = relocation['synced']([spare])
        if fault in ('flush', 'flush-late'):
            trace.append(('write', spare+1))
        trace.append((fault+'-error', spare+1))
        assert dev.hits == 1 and dev.trace == trace, dev.trace
        expected = bytearray(before)
        replace(expected, spare, first)
        if fault == 'partial':
            replace(expected, spare+1, second[:512]+block(before, spare+1)[512:])
        elif fault == 'flush-late':
            replace(expected, spare+1, second)
        assert result == expected

    def attempt(cases, *, action='resume', previous=header, refusal=None, cut=0, fault=None):
        before = fs(disk.read_bytes())
        phase, cleanup, seq = unpack_from('<IIQ', previous, 16)
        assert cleanup == 0 and (refusal or unpack_from('<I', previous, 356)[0] == 0)
        seq += 1
        originals = [c[3] for c in cases]
        if fault:
            assert not (cut or refusal) and len(cases) == capacity == 2
            refusal = b'sync image: Input/output error'
        dev = GroupDisk(disk, start, len(source), originals, fault or 'none', spare+1 if fault else None)
        markers = []
        for i, (kind, copy, logical, bad, _) in enumerate(cases):
            detail = f'kind={kind} copy={copy} logical={logical} original={bad} physical={bad}'
            markers.append(f'error=EIO {detail} retries=2'.encode())
            if not (cut or refusal):
                markers.append((f'relocated seq={seq} phase={phase} {detail} error=EIO retries=2 '
                                f'peer=verified spare={spare+i} used={len(cases)} capacity={capacity} '
                                'cleanup=0').encode())
        result = with_backend(action, op, dev, cli_fault=bool(refusal), refusal=refusal,
                              completed_checks=0, cut=cut, check=markers)
        dev.check_retries()
        if fault:
            failed_second(dev, before, result, cases, fault)
            return
        if refusal:
            assert result == before and not dev.trace and not dev.requests
            return

        # The complete group becomes visible in a single generation. Only
        # the publication time is supplied by the guest.
        expected = bytearray(before)
        order = [spare+i for i in range(len(cases))]+pair(seq)
        prefix = order[:cut or len(order)]
        assert dev.trace == relocation['synced'](prefix), dev.trace
        assert [n for n, _ in dev.requests] == prefix
        for (address, page), case in zip(dev.requests, cases):
            assert page == block(before, case[4])
            replace(expected, address, page)
        if len(prefix) > len(cases):
            page = bytearray(previous)
            pack_into('<Q', page, 24, seq)
            pack_into('<I', page, 356, len(cases))
            for i, n in enumerate(originals):
                pack_into('<Q', page, 360+8*i, n)
            page[3952:3968] = dev.requests[len(cases)][1][3952:3968]
            for n in prefix[len(cases):]:
                replace(expected, n, seal(page))
        assert result == expected
        return result

    if capacity == 1:
        for action in ('resume', 'apply', 'rollback'):
            attempt(payload, action=action, refusal=SHORTAGE)
        status(4, [])
        single = attempt(payload[:1])
        attempt(payload[1:], previous=block(single, pair(5)[0]), refusal=SHORTAGE)
        status(5, payload[:1])
        print('CLI multi: one spare, two failures refused without writes OK', flush=True)
        return

    remain = {n: page for n, page in redo.items() if n not in undo}

    def finish(action):
        forward = action != 'rollback'
        result = run(action, targets=redo if forward else remain, writes=set() if forward else undo,
                     expected=areas if forward else areas | undo, completed_checks=2 if forward else 3,
                     check=b'cleaned phase=6' if forward else b'cleaned phase=7')
        assert fs(result)[1128:1144] == source[1128:1144]
        assert unpack_from('<I', result, start+1064)[0] == (fragmented['target'] if forward else 64)
        return result

    def apply():
        return run('apply', phase=4, targets=redo, writes=set(redo), completed_checks=1,
                   check=b'paused VERIFIED')

    def retries(snapshot, previous, cases, action):
        phase, _, seq, progress = unpack_from('<IIQQ', previous, 16)
        for fault in ('write', 'partial', 'flush', 'flush-late'):
            disk.write_bytes(snapshot)
            attempt(cases, action=action, previous=previous, fault=fault)
            status(seq, [], phase=phase, progress=progress)
            # Preserve the actual failed disk across the retry. Both read
            # errors persist. Stop after publishing the two new headers.
            attempt(cases, action=action, previous=previous, cut=4)
            status(seq+1, cases, phase=phase, progress=progress)
            yield fault, seq+1

    def second_spare(snapshot, previous, cases):
        for fault, published in retries(snapshot, previous, cases, verb):
            if verb == 'apply':
                apply()
                finish('commit')
            else:
                finish(verb)
            print(f'CLI multi {verb}: second spare {fault}, both retried, seq={published} OK', flush=True)

    if verb == 'apply':
        return second_spare(initial, header, payload)

    # On a clean VERIFIED pair, interrupt both directions before publishing
    # the decision. Exercise a non-first page of each multi-page object.
    verified = apply()
    seq = 4+len(groups)+2
    previous = block(fs(verified), pair(seq)[0])
    assert unpack_from('<IIQQ', previous, 16) == (4, 0, seq, 0)

    def publication(generation):
        return [{n} for n in pair(generation)]

    def replay(generation, packets):
        barriers = []
        for i, batch in enumerate(packets, 1):
            if batch:
                barriers.append(batch)
            barriers += publication(generation+i)
        return barriers

    _, _, streams, fixed, erase, _ = fragmented['cleanup_schedule'](fs(verified), fixture, slots, areas)

    def cleanup(decision):
        return erase+publication(decision+1)+[{n} for n in fixed]+publication(decision)+publication(decision+1)

    def switch(snapshot, checkpoint, k, done, next_redo):
        # Force undo to use a replacement for a target that has actually
        # changed. The last undo page (superblock) is still untouched here.
        old = [n for n in redo if n in undo]
        target = next(n for n in old if n in done and redo[n] != block(source, n))
        logical = pages+len(redo)+old.index(target)
        assert block(data, d0[logical]) == block(source, target)
        cases = [next_redo, ('undo', 1, logical, d1[logical], d0[logical])]
        partial = {n: redo[n] for n in done}
        free = {n: redo[n] for n in done-undo}
        batches = [group & undo for group in groups]
        marker = f'replayed direction=undo start=0 end={len(groups)} empty={batches.count(set())}'.encode()
        reference = run('rollback', targets=free, writes=undo, expected=areas | undo,
                        completed_checks=2, check=(marker, b'cleaned phase=7'))
        moved = unpack_from('<Q', checkpoint, 24)[0]+1
        entry = moved+1
        decision = entry+len(groups)+1
        for copies in (2, 1):
            disk.write_bytes(snapshot)
            relocated = attempt(cases, previous=checkpoint, cut=2+copies)
            status(moved, cases, copies=copies, phase=3, progress=k)

            # Neither original nor peer can now supply either page. Loss
            # of the undo spare must stop even repair of a missing header.
            degraded = damage(disk.read_bytes(), *(start//B+n for c in cases for n in c[3:]))
            disk.write_bytes(damage(degraded, start//B+spare+1))
            run('rollback', refusal=b'both copies damaged')
            disk.write_bytes(degraded)

            # Interrupt once with a singleton ROLLBACK and once with both
            # copies. First finish any incomplete APPLYING publication.
            count = 3-copies
            barriers = publication(moved)[copies:]+publication(entry)[:count]
            turned = run('rollback', targets=partial, writes=set(), barriers=barriers,
                         cut=len(barriers), check=(f'direct_undo seq={moved} progress=0 '.encode(),
                         b'warning=hash_mismatch kind=redo copy=1 ', b'warning=hash_mismatch kind=undo copy=0 '))
            expected = bytearray(fs(degraded))
            page = bytearray(block(relocated, pair(moved)[0]))
            if copies == 1:
                replace(expected, pair(moved)[1], page)
            pack_into('<IIQQ', page, 16, 5, 0, entry, 0)
            page[3952:3968] = block(fs(turned), pair(entry)[0])[3952:3968]
            for n in pair(entry)[:count]:
                replace(expected, n, seal(page))
            assert fs(turned) == expected
            status(entry, cases, copies=count, phase=5)
            run('resume', refusal=b'guest command not allowed in current phase')

            barriers = publication(entry)[count:]+replay(entry, batches)+publication(decision)
            restored = run('rollback', targets=free, writes=undo, phase=7,
                           cut=len(barriers), barriers=barriers, check=marker)
            status(decision, cases, phase=7, cleanup=1)
            actual = fs(restored)
            assert all(block(actual, n) == block(source, n) for n in used)
            clean = run('rollback', targets=free, writes=set(), expected=areas,
                        barriers=cleanup(decision), completed_checks=2, check=b'cleaned phase=7')
            assert clean == reference
            print(f'CLI multi switch: APPLYING copies={copies} progress={k}, ROLLBACK copies={count} '
                  f'progress=0, undo={len(undo)} occupied={len(used)} identical disk OK', flush=True)

    if verb in ('applying', 'undo', 'switch'):
        forward = verb != 'undo'
        if verb != 'switch':
            reference = finish('commit' if forward else 'rollback')
        disk.write_bytes(initial if forward else verified)
        phase, entry = (3, 5) if forward else (5, seq+1)
        batches = groups if forward else [group & undo for group in groups]
        # Stop at a real boundary with changed targets on both sides.
        # An empty undo batch publishes progress without a data FLUSH.
        # On this tightly sized journal all ordinary rows can fit in
        # one batch. The separate superblock then remains to be replayed.
        k = next(i for i in range(1, len(batches)) if batches[i] and
                 any(redo[n] != block(source, n) for group in batches[:i] for n in group
                     if verb != 'switch' or n in undo))
        done, pending = set.union(*batches[:k]), set.union(*batches[k:])
        assert done.isdisjoint(pending) and 0 in pending and redo[0] != block(source, 0)
        print(f'CLI multi {verb}: progress={k} done={len(done)} pending={len(pending)}', flush=True)

        barriers = publication(entry)+replay(entry, batches[:k])
        changed = done if forward else set(redo)-done
        snapshot = run('apply' if forward else 'rollback', phase=phase, writes=done,
                       targets={n: redo[n] for n in changed}, cut=len(barriers), barriers=barriers)
        a, b = pair(entry+k)
        checkpoint = block(fs(snapshot), a)
        assert checkpoint == seal(checkpoint) == block(fs(snapshot), b)
        assert unpack_from('<IIQQ', checkpoint, 16) == (phase, 0, entry+k, k)

        # Lose redo for the next nonempty batch. When staying in the
        # same direction, also lose undo for the final superblock.
        target = min(batches[k])
        logical = pages + list(redo).index(target)
        cases = [('redo', 0, logical, d0[logical], d1[logical]), payload[1]]
        assert block(data, d1[logical]) == redo[target] and block(data, d0[-1]) == block(source, 0)
        if verb == 'switch':
            return switch(snapshot, checkpoint, k, done, cases[0])
        action, direction = ('resume', 'forward') if forward else ('rollback', 'undo')
        rest = batches[k:]
        marker = f'replayed direction={direction} start={k} end={len(groups)} empty={rest.count(set())}'.encode()
        for fault, published in retries(snapshot, checkpoint, cases, action):
            end = published+len(rest)+1
            barriers = replay(published, rest)+publication(end)
            if forward:
                run(action, phase=4, targets=redo, writes=pending, barriers=barriers,
                    completed_checks=1, check=(marker, b'paused VERIFIED'))
                end += 1
                barriers = publication(end)
            barriers += cleanup(end)
            writes = set() if forward else pending
            result = run('commit' if forward else action, targets=redo if forward else remain,
                         writes=writes, expected=areas | writes, barriers=barriers, completed_checks=2,
                         check=b'cleaned phase=6' if forward else (marker, b'cleaned phase=7'))
            assert result == reference
            print(f'CLI multi {verb}: second spare {fault}, seq={published} progress={k}, '
                  f'{len(pending)} remaining writes, identical disk OK', flush=True)
        return
    m0, m1, size = unpack_from('<3Q', header, 112)
    assert size == 2 and pages > 1
    metadata = [('map', 0, 1, m0+1, m1+1), ('index', 1, 1, d1[1], d0[1])]
    bad_map, bad_index = [c[3] for c in metadata]

    def held(action, bad):
        dev = relocation['RelocationDisk'](disk, start, len(source), bad)
        result = with_backend(action, op, dev, cli_fault=True, refusal=relocation['HELD'],
                              check=f'read block {bad[0]}: EIO confirmed retries=2'.encode())
        # The first unreadable address stops the pass. Later addresses
        # might only be touched by read-ahead.
        sizes = dev.failures[bad[0]]
        assert len(sizes) >= 3 and sizes.count(B) >= 2
        return dev, result

    if verb.startswith(('erase-', 'readback-', 'fixed-', 'slots-')):
        step, action = verb.split('-')
        forward = action == 'commit'
        phase, restart = (6, 'resume') if forward else (7, 'rollback')
        targets = redo if forward else remain
        reference = finish(action)
        disk.write_bytes(verified)
        relocated = attempt(metadata, action=action, previous=previous, cut=4)
        decision = seq+2
        barriers = []
        if not forward:
            barriers = publication(decision)+replay(decision, [g & undo for g in groups])
            decision += 1+len(groups)
        barriers += publication(decision)
        decided = run(action, phase=phase, targets=targets, writes=set() if forward else undo,
                      cut=len(barriers), barriers=barriers)
        before = fs(decided)
        a, b = pair(decision)
        page = bytearray(block(relocated, pair(seq+1)[0]))
        pack_into('<IIQQ', page, 16, phase, 1, decision, 0)
        page[3952:3968] = block(before, a)[3952:3968]
        assert seal(page) == block(before, a) == block(before, b)

        schedule = cleanup(decision)
        if step in ('fixed', 'slots'):
            # Both step-two headers must be durable before losing the maps.
            seq2 = decision+1
            prefix = erase+publication(seq2)
            tail = schedule[len(prefix):]
            ready = run(restart, phase=phase, targets=targets, writes=set(),
                        barriers=prefix, cut=len(prefix))
            base = fs(ready)
            c, d = pair(seq2)
            pack_into('<IIQQ', page, 16, phase, 2, seq2, 0)
            page[3952:3968] = block(base, c)[3952:3968]
            assert block(base, c) == block(base, d) == seal(page)
            assert all(block(base, n) == bytes(B) for n in streams)
            assert all(block(base, n) == block(before, n) for n in fixed+[a, b])
            assert fixed == [m0, bad_map, m1, m1+1, spare, spare+1]
            assert tail == [{n} for n in fixed+[a, b, c, d]]

            # One WRITE and one FLUSH per page. The second pass begins
            # only after both older slots have also been erased.
            order = fixed+[a, b, c, d]
            if step == 'slots':
                watched = [a, b, c, d]
                reads = [(14, a), (16, b)] + [(16, n) for n in watched]
                # Check C is zero and D still holds the decision before erasing D.
                reads += [(18, c), (18, d), (20, d)] + [(20, n) for n in watched]
                trials = [(i, False) for i in (1, 7, 8, 9, 13)]
            else:
                watched = fixed
                reads = [(2*i, n) for i, n in enumerate(fixed, 1)]
                reads += [(2*(len(fixed)+2), n) for n in fixed]
                trials = [(i, False) for i in (1, 4, 5, 6, 8, 12)]
                trials += [(2, True), (11, True)]
            for stop, corrupt in trials:
                disk.write_bytes(ready)
                events, addr = reads[stop-1]
                dev = ReadbackDisk(disk, start, len(source), [{n} for n in watched], stop,
                                   corrupt=corrupt)
                reason = (f'cleanup verification failed at block {addr}' if corrupt else
                          f'read block {addr}: Input/output error')
                result = with_backend(restart, op, dev, cli_fault=True, refusal=reason.encode(),
                                      check=f'direct_cleanup phase={phase} seq={seq2} '.encode())
                assert dev.hits == 1 and dev.reads == reads[:stop], dev.reads
                erased = order[:events//2]
                assert dev.trace == relocation['synced'](erased), dev.trace
                assert dev.attempted == set(erased) and not dev.dirty and not dev.pending
                expected = bytearray(base)
                for n in erased:
                    replace(expected, n, bytes(B))
                assert result == expected
                copies = 2 - (c in erased) - (d in erased)
                if copies:
                    status(seq2, metadata, phase=phase, cleanup=2, copies=copies)
                    repair = [{c}] if copies == 1 else []
                    clean = run(restart, targets=targets, writes=set(), expected=set(order),
                                barriers=repair+tail, completed_checks=2,
                                check=(b'map_check skipped=cleanup_step_2', f'cleaned phase={phase} seq={seq2} '.encode()))
                    assert clean == reference
                else:
                    # Only the external oracle knows the erase actually succeeded.
                    assert disk.read_bytes() == reference
                    assert run('status', check=b'journal=not_found') == reference
                    assert run(restart, refusal=b'no verified header') == reference
                fault = 'mismatch' if corrupt else 'EIO'
                print(f'CLI multi {verb}: {fault} read={stop} block={addr} erased={len(erased)} '
                      f'seq={seq2} copies={copies} identical disk OK', flush=True)
            return

        first = schedule[0]
        assert len(first) == 256 and bad_index in first and bad_map not in first
        assert any(block(before, bad_index)) and any(block(before, bad_map))
        if step == 'readback':
            assert len(erase) == 2
            # Verify each batch immediately, then the entire stream set
            # once more before publishing step two. Keep physical order.
            reads = [(1 if n in first else 2, n) for n in streams]+[(2, n) for n in streams]
            index = streams.index(bad_index)
            for stop in (index+1, len(streams), len(streams)+index+1, len(reads)):
                disk.write_bytes(decided)
                count, addr = reads[stop-1]
                dev = ReadbackDisk(disk, start, len(source), erase, stop)
                result = with_backend(restart, op, dev, cli_fault=True,
                                      refusal=f'read block {addr}: Input/output error'.encode(),
                                      check=f'direct_streams phase={phase} seq={decision} '.encode())
                assert dev.hits == 1 and dev.reads == reads[:stop]
                assert dev.trace == [('batch-flush', tuple(sorted(g))) for g in erase[:count]]
                erased = set.union(*erase[:count])
                assert dev.attempted == erased and not dev.dirty and not dev.pending
                expected = bytearray(before)
                for n in erased:
                    replace(expected, n, bytes(B))
                assert result == expected
                status(decision, metadata, phase=phase, cleanup=1)
                clean = run(restart, targets=targets, writes=set(), expected=areas, barriers=schedule,
                            completed_checks=2, check=f'cleaned phase={phase} seq={decision+1} '.encode())
                assert clean == reference
                print(f'CLI multi {verb}: EIO read={stop} block={addr} erased={len(erased)} '
                      f'seq={decision} full restart and identical disk OK', flush=True)
            return
        partial = run(restart, phase=phase, targets=targets, writes=set(), cut=1,
                      barriers=[first], check=f'direct_streams phase={phase} seq={decision} '.encode())
        expected = bytearray(before)
        for n in first:
            replace(expected, n, bytes(B))
        assert fs(partial) == expected
        for bad in ([bad_index], [bad_map]):
            dev, result = held(restart, bad)
            assert not dev.requests and not dev.trace and result == expected
            status(decision, metadata, phase=phase, cleanup=1)

        # With one damaged decision copy, only its exact repair is allowed.
        disk.write_bytes(damage(partial, start//B+b))
        status(decision, metadata, phase=phase, cleanup=1, copies=1)
        dev, result = held(restart, [bad_index, bad_map])
        assert dev.requests == [(b, block(before, a))] and dev.trace == relocation['synced']([b])
        assert result == expected
        status(decision, metadata, phase=phase, cleanup=1)
        if forward:
            run('rollback', refusal=b'already COMMITTED: resume cleanup')
        else:
            run('commit', refusal=b'guest command not allowed in current phase')

        # Step one has no per-batch checkpoint. Even the already zero
        # pages must be written again before either step-two publication.
        clean = run(restart, targets=targets, writes=set(), expected=areas, barriers=schedule,
                    completed_checks=2, check=f'cleaned phase={phase} seq={decision+1} '.encode())
        assert clean == reference
        print(f'CLI multi {verb}: seq={decision}, EIO after {len(first)} pages, '
              'pair restored, full cleanup and identical disk OK', flush=True)
        return
    if verb == 'cleanup':
        # A retired index lies in the streams, checked before the fixed
        # map blocks. The first confirmed EIO stops the entire erase pass.
        relocated = attempt(metadata, action='commit', previous=previous, cut=4)
        status(seq+1, metadata, phase=4)
        decision = seq+2
        expected = bytearray(relocated)
        for action, bad in [('commit', [bad_index, bad_map]), ('resume', [bad_map]),
                            ('resume', [bad_index])]:
            dev, result = held(action, bad)
            if action == 'commit':
                a, b = pair(decision)
                assert dev.trace == relocation['synced']([a, b])
                page = bytearray(block(relocated, pair(seq+1)[0]))
                pack_into('<IIQQ', page, 16, 6, 1, decision, 0)
                page[3952:3968] = block(result, a)[3952:3968]
                for n in (a, b):
                    replace(expected, n, seal(page))
            else:
                assert not dev.requests and not dev.trace
            assert result == expected
            status(decision, metadata, phase=6, cleanup=1)
        run('rollback', refusal=b'already COMMITTED: resume cleanup')
        finish('resume')
        print('CLI multi: both retired addresses held cleanup, pointers retained until readable OK', flush=True)
        return
    if verb:
        assert verb in ('rollback', 'commit')
        return second_spare(verified, previous, payload if verb == 'rollback' else metadata)
    for action, cases in [('rollback', payload), ('commit', metadata)]:
        disk.write_bytes(verified)
        attempt(cases, action=action, previous=previous, cut=4)
        status(seq+1, cases, phase=4)
        finish(action)
        print(f'CLI multi: VERIFIED relocation before {action} OK', flush=True)

    # A bad peer for the second failure must also prevent the first write.
    disk.write_bytes(damage(initial, start//B+payload[1][4]))
    attempt(payload, refusal=b'both copies damaged')
    disk.write_bytes(initial)
    attempt(payload)
    status(5, payload)
    repaired = disk.read_bytes()
    disk.write_bytes(damage(repaired, *(start//B+n for case in payload for n in case[3:])))
    run('resume', unchanged=True, check=(b'paused PREPARED seq=5 ',
        b'warning=hash_mismatch kind=redo copy=1 ', b'warning=hash_mismatch kind=undo copy=0 '))

    for cut in (1, 2, 3, 4):
        disk.write_bytes(initial)
        interrupted = attempt(payload, cut=cut)
        if cut <= 2:
            status(4, [])
            attempt(payload)
        else:
            status(5, payload, copies=cut-2)
            if cut == 3:
                a, b = pair(5)
                expected = bytearray(interrupted)
                replace(expected, b, block(interrupted, a))
                dev = relocation['RelocationDisk'](disk, start, len(source), [c[3] for c in payload])
                result = with_backend('resume', op, dev, completed_checks=0,
                                      check=b'paused PREPARED seq=5 ')
                assert result == expected and dev.trace == relocation['synced']([b])
            else:
                run('resume', unchanged=True, check=b'paused PREPARED seq=5 ')
        print(f'CLI multi: restart after FLUSH #{cut} OK', flush=True)

    # Stop apply just before the first replay header, then allow normal I/O.
    disk.write_bytes(initial)
    attempt(payload, action='apply', cut=4)
    apply()
    finish('commit')
    print('CLI multi: two spares, one generation before apply OK', flush=True)
