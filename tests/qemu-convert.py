# SPDX-License-Identifier: GPL-2.0-only
"""Single guest invocation through PREPARED, with a mandatory VERIFIED pause."""
from pathlib import Path
import runpy
from struct import unpack_from

decode_plan = runpy.run_path(Path(__file__).with_name('qemu-apply.py'))['decode_plan']


def exercise(disk, start, source, original, used, fixture, invoke, plan, verify, contents):
    def fs(raw):
        return raw[start:start+len(source)]

    def check(raw, ipg):
        path = Path('actual.img')
        path.write_bytes(fs(raw))
        verify(path, ipg, contents)
        assert fs(raw)[1128:1144] == source[1128:1144]

    mismatch = b'guest replay selection mismatch'
    for replay in (False, True):
        invoke('convert', replay=replay, refusal=mismatch)
    invoke('convert', replay='convert', isolation='continuous', refusal=b'guest isolation not confirmed')
    invoke('prepare', replay='convert', refusal=mismatch)

    # Measure the plan length on the same input. Each copy takes one sync
    # per page. Two checkpoints and four header pairs follow the two maps.
    separate, areas = invoke('prepare', replay=True, phase=2,
                             completed_checks=1, check=b'paused PREPARED')
    h, pages, _, _ = plan(fs(disk.read_bytes()))
    prepared_cut = 2*unpack_from('<Q', h, 128)[0] + 3*len(pages) + 2 + 8
    prepared_pair = [{s} for s in unpack_from('<2Q', h, 96)]
    invoke('resume', separate, replay='convert', refusal=mismatch)
    disk.write_bytes(original)

    # A real convert on the same disk. Retain its operation ID across cuts.
    op, journal = invoke('convert', replay='convert', phase=1, cut=4)
    assert journal == areas and op != separate
    planning = disk.read_bytes()

    def run(action, **kwargs):
        invoke(action, op, areas, replay='convert', **kwargs)
        return disk.read_bytes()

    invoke('resume', op, replay=True, refusal=mismatch)
    run('resume', cid=separate, refusal=b'stale command ID')
    ready = run('resume', phase=2, cut=prepared_cut-4, barriers=prepared_pair, planning_prefix=True)
    slots, groups, redo, undo = decode_plan(source, fs(ready), used, areas, fixture, plan, 64, pauses=2)
    assert set(redo) == undo
    assert prepared_pair == [{s} for s in slots]
    invoke('resume', op, refusal=mismatch)
    invoke('resume', op, replay=True, refusal=mismatch)
    run('apply', refusal=b'guest apply requires PREPARED pause')
    run('resume', isolation='broken', refusal=b'guest isolation not confirmed')

    def publish(seq):
        return [{s+seq%2} for s in slots]

    replay = publish(5)
    for i, group in enumerate(groups):
        replay += [group]+publish(6+i)
    replay += publish(6+len(groups))

    def resume(barriers, writes, planning_prefix=False):
        raw = run('resume', phase=4, targets=redo, writes=writes, barriers=barriers,
                  slot='vda', completed_checks=1, planning_prefix=planning_prefix, check=b'paused VERIFIED')
        check(raw, 64)
        return raw

    verified = resume(replay, undo)
    run('resume', unchanged=True, completed_checks=1, check=b'paused VERIFIED')
    invoke('commit', op, replay=True, refusal=mismatch)
    clean = run('commit', targets=redo, writes=set(), check=b'cleaned phase=6')
    check(clean, 64)
    disk.write_bytes(verified)
    rolled = run('rollback', targets={}, writes=undo, completed_checks=3, check=b'cleaned phase=7')
    check(rolled, 512)

    # Resume PLANNING through both publication pairs without a second command.
    disk.write_bytes(planning)
    resume(prepared_pair+replay, undo, planning_prefix=True)
    assert run('commit', targets=redo, writes=set(), check=b'cleaned phase=6') == clean

    # Exercise the entire convert command with no intermediate shutdown.
    disk.write_bytes(original)
    op, journal = invoke('convert', replay='convert', phase=4, targets=redo, writes=undo,
                         barriers=prepared_pair+replay, planning_prefix=True,
                         completed_checks=2, start_args=['--progress=json'],
                         check=(b'paused VERIFIED', b'"event":"complete","phase":"apply","blocks":50,"total_blocks":50',
                                b'"event":"finished","phase":"paused_verified"'))
    assert journal == areas
    check(disk.read_bytes(), 64)
    assert run('rollback', targets={}, writes=undo, completed_checks=3, check=b'cleaned phase=7') == rolled

    # Stop with two batches on disk but only one confirmed. The next boot
    # must replay the second batch and keep the final pause.
    disk.write_bytes(original)
    prefix = groups[0] | groups[1]
    op, journal = invoke('convert', replay='convert', phase=3, cut=prepared_cut+6,
                         targets={n: redo[n] for n in prefix}, writes=prefix,
                         barriers=prepared_pair+replay[:6], planning_prefix=True)
    assert journal == areas
    h = fixture['block'](fs(disk.read_bytes()), slots[0])
    assert unpack_from('<IIQQ', h, 16) == (3, 0, 6, 1)
    invoke('resume', op, replay=True, refusal=mismatch)
    resume(replay[5:], undo-groups[0])
    assert run('commit', targets=redo, writes=set(), check=b'cleaned phase=6') == clean
    print(f'CLI convert: PREPARED sync={prepared_cut} replay barriers={len(replay)} '
          'PLANNING, PREPARED, APPLYING restarts and VERIFIED pause OK')
