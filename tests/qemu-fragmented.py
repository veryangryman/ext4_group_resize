# SPDX-License-Identifier: GPL-2.0-only
"""Check placement refusals and every guest write on a fragmented GPT partition."""
from pathlib import Path
import runpy
from struct import unpack_from

suite = Path(__file__).parent
space = runpy.run_path(suite/'converter-fragmented.py')
decode_plan = runpy.run_path(suite/'qemu-apply.py')['decode_plan']
cleanup_schedule = runpy.run_path(suite/'qemu-commit.py')['cleanup_schedule']
namespace = runpy.run_path(suite/'qemu-roundtrip.py')['namespace']
image, B = space['image'], space['B']
# Four groups plus a single control block beyond ext4 in this partition.
blocks = 4*2048
slots = ((blocks+1)//5, (blocks+1)*4//5)
target = 256


def make(count, width=2, **kwargs):
    space['fixture'](count, width, bpg=2048, positions=slots, **kwargs)


def initial():
    make(400, both=False)
    return image


def exercise(disk, start, original, fixture, invoke, plan, use_source):
    end = start + blocks*B
    block = fixture['block']
    assert original[start:end] == image.read_bytes()

    def trial(count, reason=None, *, exclude=None):
        raw = original[:start]+image.read_bytes()+original[end:]
        source, used = use_source(raw, set(), target)
        free = space['free_map']()
        assert len(free) == count == unpack_from('<I', source, 1036)[0]
        # Let the read-only analyzer plan against exactly the partition length,
        # including its tail. Validate its ranges against dumpe2fs and the guest.
        partition = Path('partition.img')
        partition.write_bytes(raw[start:end+B])
        analyze = [space['analyzer'], '--bootstrap-journal=auto', '--map-memory-mib=1',
                   '--image', partition, '--ipg=256']
        log = space['run'](*analyze, error=reason)
        assert partition.read_bytes() == raw[start:end+B]
        if reason:
            invoke('prepare', replay=True, refusal=reason.encode(), unchanged=True)
            print(f'CLI fragmented: free={count} {reason} no writes OK', flush=True)
            return free
        info, reserved, ranges = space['reservation'](log, free)
        assert info['map_blocks'] == '2' and int(info['map_entries']) > 128
        assert space['capacity'](free-reserved, 16) == 3
        if count == 344:
            assert 'initial_copy_blocks=109' in log and info['copy_blocks'] == '95'
            assert len(reserved) == 296 and len(free-reserved) == 48
        # One exclusion must turn this exact valid input into a refusal.
        # The following prepare runs on the unchanged partition.
        addr, failure = exclude
        assert addr in free
        interval = f'{addr}..{addr+1}'
        space['run'](*analyze, '--reserve-range='+interval, error=failure)
        assert partition.read_bytes() == raw[start:end+B]
        invoke('convert', replay='convert', ranges=[interval], refusal=failure.encode(), unchanged=True)
        print(f'CLI fragmented: excluded={interval} {failure} no writes OK', flush=True)
        names = namespace(image)
        assert names['/alias'] == names['/data']
        assert names['/data'][-1] == space['payload']
        old = {n+i for n in space['starts']() for i in range(4)}

        def check(raw, rollback=False):
            data = raw[start:end]
            assert data[1128:1144] == source[1128:1144]
            assert unpack_from('<I', data, 1064)[0] == (64 if rollback else target)
            image.write_bytes(data)
            space['run']('e2fsck', '-fn', image)
            assert namespace(image) == names
            if rollback:
                assert space['free_map']() == free
                assert all(block(data, n) == block(source, n) for n in used)
            else:
                tables = space['starts']()
                assert tables == {10, *space['tables']}
                new = {n+i for n in tables for i in range(16)}
                assert space['free_map']() == (free | old) - new
                assert new.isdisjoint(reserved)

        op, areas = invoke('prepare', phase=2, replay=True, completed_checks=1,
                           check=b'paused PREPARED')
        data = disk.read_bytes()[start:end]
        assert areas == reserved
        space['check_map'](data, ranges, slots)
        positions, groups, redo, undo = decode_plan(source, data, used, areas, fixture, plan, target)
        assert slots == positions and set(redo)-undo == {n+i for n in space['tables'] for i in range(16)}

        def run(action, **kwargs):
            invoke(action, op, areas, replay=True, **kwargs)
            return disk.read_bytes()

        def pair(seq):
            return [{n+seq%2} for n in slots]

        def replay(seq, writes):
            barriers = pair(seq+1)
            for i, group in enumerate(groups):
                batch = group & writes
                if batch:
                    barriers.append(batch)
                barriers += pair(seq+2+i)
            return barriers

        prepared, = unpack_from('<Q', data, slots[0]*B+24)
        seq = prepared+len(groups)+2
        verified = run('apply', phase=4, targets=redo, writes=set(redo),
                       barriers=replay(prepared, set(redo))+pair(seq), completed_checks=1,
                       check=b'paused VERIFIED')
        check(verified)
        header, _, streams, fixed, erase, _ = cleanup_schedule(verified[start:end], fixture, slots, areas)
        assert unpack_from('<Q', header, 24)[0] == seq
        assert any(y != x+1 for x, y in zip(streams, streams[1:]))

        def cleanup(decision):
            return erase+pair(decision+1)+[{n} for n in fixed]+pair(decision)+pair(decision+1)

        # Undo skips targets that were free, including whole empty batches.
        remain = {n: data for n, data in redo.items() if n not in undo}
        decision = seq+len(groups)+2
        rollback = replay(seq, undo)+pair(decision)+cleanup(decision)
        rolled = run('rollback', targets=remain, writes=undo, barriers=rollback,
                     completed_checks=3, check=b'cleaned phase=7')
        check(rolled, rollback=True)

        # Interrupt cleanup after the first 256 scattered pages. Before
        # releasing the map, resume must repeat the entire erase sequence.
        disk.write_bytes(verified)
        cut = run('commit', phase=6, targets=redo, writes=set(), cut=3,
                  barriers=pair(seq+1)+erase[:1])
        for n in streams:
            at = start//B+n
            assert block(cut, at) == (bytes(B) if n in erase[0] else block(verified, at))
        result = run('resume', targets=redo, writes=set(), barriers=cleanup(seq+1),
                     expected=areas, completed_checks=2, check=b'cleaned phase=6')
        check(result)
        run('status', check=b'journal=not_found')
        print(f"CLI fragmented: free={count} gaps={info['gaps']} J={len(areas)} "
              f"rows={info['map_entries']} spare={info['spare_blocks']} "
              f"empty_undo={sum(not (g & undo) for g in groups)} rollback and commit OK", flush=True)
        return free

    trial(802, 'bootstrap grid_positions')
    make(750, 1)
    trial(752, 'bootstrap contiguous_maps')
    make(166)
    trial(337, 'bootstrap capacity')
    make(400)
    trial(804, 'bootstrap table fragmentation')
    make(376, long=True)
    trial(804, exclude=(2400, 'bootstrap table fragmentation'))
    make(145, long=True)
    before = trial(343, 'bootstrap insufficient table space')
    layout = space['run']('debugfs', '-R', 'extents /ballast', image)
    space['debug'](space['punch'](2700, 1, layout))
    space['run']('e2fsck', '-fn', image)
    assert space['free_map']() == before | {2700} and 2700 not in before
    trial(344, exclude=(2700, 'bootstrap insufficient table space'))
