# SPDX-License-Identifier: GPL-2.0-only
"""Measure current readiness on private images. No user paths."""
from pathlib import Path
import re
import runpy
from struct import unpack_from
import subprocess as sp
from tempfile import TemporaryDirectory
from typing import NamedTuple

assert __debug__ and Path.cwd()==Path('/tmp')
fixture = runpy.run_path(Path(__file__).with_name('journal-replay.py'))
run, seal, B = (fixture[k] for k in ('run','seal','B'))
runner = [fixture['unit'],'--exact','journal::v5::simulation::file_experiment','--ignored','--nocapture']


def latest(raw, phase):
    pages = [raw[i:i+B] for i in range(0,len(raw),B) if raw[i:i+8]==b'E4GRJNL5']
    assert len(pages)>=2 and all(p==seal(p) for p in pages)
    h = max(pages,key=lambda p: unpack_from('<Q',p,24)[0])
    assert pages.count(h)==2 and unpack_from('<I',h,16)==(phase,)
    return h


class Write(NamedTuple):
    offset: int
    requested: int
    result: int
    phase: int
    step: int
    index: int


def execute(f, op, action, trace=False, at=0, count=0):
    env = dict(fixture['env'], E4GR_TEST_ACCESS=fixture['access'](op, length=f.stat().st_size),
               E4GR_TEST_FILE_ACTION=action)
    if trace:
        env.update(LD_PRELOAD='/tmp/short-write.so', E4GR_AUDIT_AT=str(at),
                   E4GR_AUDIT_BYTES=str(count))
    p = sp.run(runner, cwd=f.parent, env=env, stdout=sp.PIPE, stderr=sp.STDOUT,
               text=True, timeout=45)
    writes = [Write(*map(int, line.split())) for line in re.findall(r'audit_io ([0-9 -]+)', p.stdout)]
    return p, writes


def check_stop(p, writes, prefix, count, temporary):
    # Compare every request to the control, including the one that failed.
    # A suffix retry, a new checkpoint or an automatic undo all fail here.
    last = prefix[-1]
    assert writes == prefix[:-1] + [last._replace(result=count)], (writes[-4:], last)
    label = 'temporary write at' if temporary else 'write block'
    reason = f'{label} {last.offset//B}: short write: {count} of {B} bytes'
    assert p.returncode == 101 and 'Error:' in p.stdout and reason in p.stdout, p.stdout[-1200:]


def selftest():
    # A reported error alone would miss a retry that also failed.
    p = sp.CompletedProcess([], 101, 'Error: write block 0: short write: 512 of 4096 bytes')
    full = Write(0, B, B, 0, 0, 0)
    short = full._replace(result=512)
    check_stop(p, [short], [full], 512, False)
    try:
        check_stop(p, [short, Write(512, B-512, B-512, 0, 0, 0)], [full], 512, False)
    except AssertionError:
        return
    raise AssertionError('suffix retry accepted')


def short_writes(f, initial, started, prepared, verified, final):
    op = latest(started, 1)[40:56].hex()
    f.write_bytes(initial)
    used = fixture['occupied'](f)
    assert 0 in used and len(used) < len(initial)//B
    slots = unpack_from('<QQ', latest(started, 1), 96)
    tests = 0

    def check_original(data):
        assert all(fixture['block'](data, i) == fixture['block'](initial, i) for i in used)
        run('e2fsck', '-fn', f)

    def recover(action):
        p, writes = execute(f, op, action, trace=True)
        assert p.returncode == 0, (action, p.stdout[-1400:])
        return writes

    def restored():
        data = f.read_bytes()
        check_original(data)
        assert all(data[i*B:(i+2)*B] == bytes(2*B) for i in slots)

    def exercise(action, source, cases):
        # Derive fault positions from a successful run with the same input.
        # A new start can generate another op ID, so compare addresses and kinds.
        nonlocal tests
        f.write_bytes(source)
        auth = '-' if action == 'start 64' else op
        p, control = execute(f, auth, action, trace=True)
        assert p.returncode == 0 and control, (action, p.stdout[-1200:])
        assert all(w.offset % B == 0 and w.requested == w.result == B for w in control)
        if action in ('rollback', 'cancel'):
            restored()
        for name, i, counts in cases(control):
            if i < 0:
                i += len(control)
            assert 0 <= i < len(control)
            for count in counts:
                tests += 1
                f.write_bytes(source)
                p, writes = execute(f, auth, action, trace=True, at=i+1, count=count)
                check_stop(p, writes, control[:i+1], count, name == 'temporary')
                damaged = f.read_bytes()
                offset = control[i].offset
                if all(w.offset != offset for w in control[:i]):
                    assert damaged[offset+count:offset+B] == source[offset+count:offset+B]
                if name.endswith('-block0'):
                    target = initial if action == 'rollback' else final
                    assert damaged[:count] == target[:count]
                    if count == 1536:
                        assert damaged[1064:1068] != source[1064:1068]
                        assert damaged[2044:2048] == source[2044:2048]
                print(f'short={name} bytes={count} block={offset//B} stopped=true', flush=True)
                if action == 'start 64':
                    check_original(damaged)
                    if name != 'initial-B':
                        # No valid header yet. A torn first slot still has magic.
                        p, writes = execute(f, '-', 'status', trace=True)
                        if name == 'initial-A' and count:
                            assert p.returncode and 'no verified header' in p.stdout
                        else:
                            assert not p.returncode and 'journal=not_found' in p.stdout
                        assert not writes and f.read_bytes() == damaged
                        continue
                    h = fixture['block'](damaged, control[i-1].offset//B)
                    assert seal(h) == h
                    new_op = h[40:56].hex()
                    p, _ = execute(f, new_op, 'cancel')
                    assert not p.returncode, p.stdout[-1200:]
                    restored()
                    continue
                if name == 'last-slot' and count:
                    # No more pointers. Only the tail of the last header differs.
                    p, writes = execute(f, op, 'resume', trace=True)
                    assert p.returncode and 'no verified header' in p.stdout
                    assert not writes and f.read_bytes() == damaged
                    assert damaged[:offset+count] == final[:offset+count]
                    assert damaged[offset+B:] == final[offset+B:]
                    assert damaged != final
                    run('e2fsck', '-fn', f)
                    continue
                if action == 'plan':
                    check_original(damaged)
                    if name != 'prepared-B':
                        recover('plan')
                        assert f.read_bytes() == prepared
                if action == 'verify' or name == 'commit-A':
                    # Roll back independently from the same torn image.
                    recover('rollback')
                    restored()
                    f.write_bytes(damaged)
                if name == 'commit-B':
                    # The first valid COMMITTED already determines direction.
                    p, writes = execute(f, op, 'rollback', trace=True)
                    assert p.returncode and 'terminal decision prevents rollback' in p.stdout
                    assert not writes and f.read_bytes() == damaged
                replay = recover('resume')
                if name in ('forward-batch', 'undo-batch'):
                    # The first interrupted batch must be repeated in full.
                    end = next(j for j in range(2, len(control)) if control[j].phase)
                    assert end > i and replay[:end-2] == control[2:end]
                if action in ('rollback', 'cancel'):
                    restored()
                else:
                    assert f.read_bytes() == final
                    run('e2fsck', '-fn', f)

    both = (512, 0)

    def start(w):
        assert len(w) == 4 and [x.phase for x in w] == [0, 0, 1, 1]
        yield 'map-A', 0, both
        yield 'map-B', 1, (512,)
        yield 'initial-A', 2, both
        yield 'initial-B', 3, (512,)

    def plan(w):
        yield 'temporary', 0, both
        scratch, d0, d1 = [i for i, x in enumerate(w) if x.index]
        for name, i in [('S', scratch), ('D0', d0), ('D1', d1)]:
            yield name+'-index', i, (512,)
            assert not w[i+1].phase
            yield name+'-body', i+1, (512,)
        yield 'checkpoint', next(i for i, x in enumerate(w) if x.phase == 1), (512,)
        assert w[-2].phase == w[-1].phase == 2
        yield 'prepared-B', -1, (512,)

    def batches(w, undo=False):
        direction = 'undo' if undo else 'forward'
        phase = 5 if undo else 3
        assert w[0].phase == w[1].phase == phase and not w[2].phase and not w[3].phase
        yield direction+'-batch', 3, both
        progress = next(i for i in range(2, len(w)) if w[i].phase == phase)
        yield direction+'-progress-A', progress, (512,)
        yield direction+'-progress-B', progress+1, (512,)
        zero, = [i for i, x in enumerate(w) if x.offset == 0]
        # 512 ends before ext4's superblock. 1536 actually changes the IPG.
        yield direction+'-block0', zero, (512, 1536)
        if undo:
            yield 'rolled-back-B', next(i for i, x in enumerate(w) if x.phase == 7)+1, (512,)
        else:
            yield 'verified-B', next(i for i, x in enumerate(w) if x.phase == 4)+1, (512,)

    def cleanup(w):
        assert w[0].phase == w[1].phase == 6 and w[0].step == 1
        yield 'commit-A', 0, (512,)
        yield 'commit-B', 1, (512,)
        yield 'streams', 2, (512,)
        second = next(i for i, x in enumerate(w) if x.phase == 6 and x.step == 2)
        yield 'cleanup-B', second+1, (512,)
        yield 'fixed', second+2, (512,)
        yield 'penultimate-slot', -2, (512,)
        yield 'last-slot', -1, both

    exercise('start 64', initial, start)
    exercise('plan', started, plan)
    exercise('verify', prepared, batches)
    exercise('resume', verified, cleanup)
    exercise('rollback', verified, lambda w: batches(w, True))
    exercise('cancel', started, lambda w: [('cancel-B', 1, (512,))])
    print(f'short_write_cases={tests} stop_and_restart=ok')


def measure(size, group, tail):
    with TemporaryDirectory(dir='/tmp') as tmp:
        f = Path(tmp)/'live.img'
        length = size<<20
        initial = fixture['geometry_image'](f, size, group, tail)
        label = f'ext4_mib={size} bpg={group} tail_bytes={tail}'
        report = run('/tmp/target/release/ext4-group-analyze','--image',f,'--ipg=64',
                     '--bootstrap-journal=auto','--map-memory-mib=1')
        assert b'bootstrap=candidate ' in report and f.read_bytes()==initial
        op = '-'

        def invoke(action):
            p, _ = execute(f, op, action)
            assert p.returncode == 0, p.stdout[-1200:]
            if tail:
                assert f.read_bytes()[-tail:] == initial[-tail:]
            return True

        invoke('start 64')
        started = f.read_bytes()
        header = latest(started, 1)
        assert unpack_from('<QQ', header, 80) == (len(initial), length//B)
        op = header[40:56].hex()
        assert invoke('plan')
        prepared = f.read_bytes()
        flags, = unpack_from('<I',latest(prepared,2),12)
        assert invoke('verify')
        verified = f.read_bytes()
        assert unpack_from('<I',latest(verified,4),12)==(flags,)
        assert invoke('resume')
        final = f.read_bytes()
        assert unpack_from('<I',final,1064)==(64,) and b'E4GRJNL5' not in final
        run('e2fsck','-fn',f)
        f.write_bytes(prepared)
        assert invoke('resume') and f.read_bytes()==final
        print(label,f'bootstrap=candidate flags={flags} resume_from_prepared=commit resume_from_verified=commit')
        if (size, group, tail) == (31, 1024, 0):
            short_writes(f, initial, started, prepared, verified, final)


selftest()
for args in fixture['GEOMETRIES']:
    measure(*args)
