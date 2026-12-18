# SPDX-License-Identifier: GPL-2.0-only
"""Exercise only release executables on a disposable private file in bwrap."""
import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import runpy
import select
from struct import pack, pack_into, unpack_from
import subprocess as sp

assert __debug__ and Path.cwd() == Path('/tmp')
B = 4096
exe = Path('target/release/ext4-group-convert').absolute()
analyze = exe.with_name('ext4-group-analyze')
f = Path('live.img')
tail = b'\xd1' * B
payload = bytes(range(256)) * 101
# None of these test-only controls may influence a release command.
env = dict(os.environ, E4GR_TEST_ACCESS='bad', E4GR_TEST_BEFORE_SYNC='1',
           E4GR_TEST_VERIFY='bad', E4GR_TEST_SAMPLE='1', E4GR_TEST_PAUSE='1',
           E4GR_TEST_MEMORY_GIB='bad', E4GR_TEST_TARGET_BYTES='0',
           E4GR_TEST_MERGE_PAGES='bad', E4GR_TEST_OWNER_BYTES='0')


def run(*args):
    p = sp.run(args, capture_output=True, timeout=40)
    assert not p.returncode, (args, p.stderr[-600:], p.stdout[-600:])
    return p.stdout


def call(cmd, *args, op=None, error=None, trace=None, path=f, isolated=True, tool=exe):
    argv = [tool, cmd, '--image', path, *args]
    if cmd != 'status' and isolated:
        argv.append('--isolated')
    if op:
        argv.extend(['--op', op])
    settings = env.copy()
    if trace is not None:
        settings.update(LD_PRELOAD='/tmp/short-write.so', E4GR_AUDIT_AT=str(trace),
                        E4GR_AUDIT_BYTES='512')
    check = (error and not trace) or cmd in ('status', 'check-boundary')
    if check:
        before = (f.stat().st_mtime_ns, sha256(f.read_bytes()).digest())
    p = sp.run(argv, env=settings, stdout=sp.PIPE, stderr=sp.STDOUT, text=True, timeout=60)
    assert (p.returncode == 0 if not error else p.returncode in (1, 2) and error in p.stdout), (
        argv, p.returncode, p.stdout[-1600:])
    if check:
        assert before == (f.stat().st_mtime_ns, sha256(f.read_bytes()).digest())
    if trace:
        sizes = re.findall(r'audit_io \d+ (\d+) (\d+)', p.stdout)
        assert len(sizes) == trace and sizes[-1] == ('4096', '512')
    assert f.read_bytes()[-B:] == tail
    return p.stdout


def status(phase):
    log = call('status')
    fields = dict(re.findall(r'\b(\w+)=([^ \n]+)', log))
    assert int(fields['phase']) == phase and fields['control_ok'] == 'true', log
    assert int(fields['ext4_blocks']) == 7936 and int(fields['length']) == 7937*B
    return fields


def clean(ipg):
    assert 'journal=not_found' in call('status')
    assert unpack_from('<I', f.read_bytes(), 1064) == (ipg,)
    run('e2fsck', '-fn', f)
    for name in ['/a', '/b']:
        assert run('debugfs', '-R', 'cat '+name, f) == payload
    assert run('debugfs', '-R', 'stat /a', f) == run('debugfs', '-R', 'stat /b', f)


def nth(log, phase, copy):
    records = re.findall(r'audit_io \d+ 4096 4096 (\d+) ', log)
    return [i+1 for i, v in enumerate(records) if int(v) == phase][copy]


assert b'--guest-device' not in run(exe, '--help')
assert b'--device ' not in run(exe, '--help')
assert sp.run([exe, 'status', '--guest-device'], capture_output=True, env=env).returncode == 2
with f.open('xb') as out:
    out.truncate(31 << 20)
run('mkfs.ext4', '-q', '-b', '4096', '-I', '256', '-g', '2048', '-N', '2048',
    '-O', 'meta_bg,^resize_inode,^orphan_file,^metadata_csum_seed', f)
Path('payload').write_bytes(payload)
Path('create').write_text('write payload /a\nln /a /b\nset_inode_field /a links_count 2\n')
run('debugfs', '-w', '-f', 'create', f)
with f.open('ab') as out:
    out.write(tail)
original = f.read_bytes()
uuid = '01234567-89ab-cdef-8123-0123456789ab'
device = ['--device', f, '--expect-uuid', uuid]
for args, reason in [
    (['--device', f], b'--device requires --expect-uuid'),
    (device + ['--image', f], b'choose one'),
    (device + ['--expect-uuid', uuid], b'duplicate'),
    (device + ['--expect-partuuid', '../x'], b'invalid --expect-partuuid'),
    (['--image', f, '--expect-uuid', uuid], b'device identity requires --device'),
    (device, b'expected block device'),
]:
    rejected = sp.run([analyze, *args], capture_output=True, env=env)
    assert rejected.returncode != 0 and reason in rejected.stderr, rejected
assert sp.run([exe, 'status', *device], capture_output=True, env=env).returncode == 2
clean(512)
assert 'E4GR_TEST_' not in run('strings', exe).decode(errors='replace')
assert sp.run([analyze, 'convert', '--image', f, '--ipg', '64'], capture_output=True).returncode != 0
# Even with the converter feature compiled in, the read-only planner must
# still compare placements and both numbering policies on the same fixture.
report = run(analyze, '--image', f, '--ipg=64', '--index-dir=.', '--write-set', '--inode-policy=full')
assert re.findall(rb'^mapping=verified ipg=64 strategy=(\w+) policy=(\w+) ', report, re.M) == [
    (layout, policy) for layout in (b'anchor', b'preserve', b'separate')
    for policy in (b'hybrid', b'full')
]
assert f.read_bytes() == original
call('convert', '--ipg', '64', isolated=False, error='--isolated')
call('convert', '--ipg', '63', error='invalid ipg')
for bad in ['0', '65', '-1', 'NaN', '18446744073709551616']:
    call('prepare', '--ipg=64', '--map-memory-mib', bad, error='--map-memory-mib must be in 1..64')
call('convert', '--ipg=64', '--map-memory-mib=1', '--map-memory-mib=2', error='duplicate option')
call('status', '--map-memory-mib=1', error='inapplicable option')
call('prepare', '--ipg', '64', '--pause-before-commit=false', error='flag takes no value')
call('start', '--ipg', '64', error='unknown command')
call('status', path='/dev/null', error='expected private image')
Path('alias').symlink_to(f)
call('convert', '--ipg', '64', path='alias', error='expected private image')
os.link(f, 'hard')
call('convert', '--ipg', '64', error='expected private image')
Path('hard').unlink()
with f.open('rb') as locked:
    fcntl.flock(locked, fcntl.LOCK_EX)
    call('status', error='image lock')
    call('prepare', '--ipg', '64', error='image lock')
assert 'journal=not_found' in call('status')
print('release: read-only analyzer, isolation, lock, file type and CLI refusals OK', flush=True)


def progress():
    base = [exe, 'prepare', '--image', f, '--ipg=64', '--isolated', '--pause-before-commit']
    call('prepare', '--ipg=64', '--progress=bad', error='expected --progress')
    call('prepare', '--ipg=64', '--progress=off', '--progress=json', error='duplicate option')
    assert not sp.run([exe, 'status', '--image', f], capture_output=True, check=True).stderr
    for dest in (Path('/dev/full'), f):
        with dest.open('ab') as err:
            p = sp.run([*base, '--progress=json'], stderr=err, stdout=sp.PIPE, timeout=30)
        assert p.returncode == 1 and f.read_bytes() == original

    # Use a real terminal on stderr only. Keep the normal stdout report separate.
    def terminal(argv, settings=env, code=0):
        master, slave = os.openpty()
        try:
            p = sp.run(argv, stdout=sp.PIPE, stderr=slave, timeout=30, env=settings)
            tty = bytearray()
            while select.select([master], [], [], 0)[0]:
                tty.extend(os.read(master, 8192))
            assert p.returncode == code and b'\r' not in p.stdout, tty
            return tty
        finally:
            os.close(slave)
            os.close(master)

    tty = terminal(base)
    assert b'\r\x1b[2K' in tty and b'[##########] 100.0%' in tty and b'ETA ' in tty, tty

    for flags in ([], ['--progress', 'plain'], ['--progress=off']):
        f.write_bytes(original)
        p = sp.run([*base, *flags], capture_output=True, check=True, timeout=30)
        assert b'paused PREPARED' in p.stdout and b'progress event=' not in p.stdout
        if flags == ['--progress=off']:
            assert not p.stderr
        else:
            assert b'\r' not in p.stderr and b'\x1b' not in p.stderr
            assert b'progress event=finished phase=paused_prepared ' in p.stderr

    def events(argv, fail=0):
        settings = env.copy()
        if fail:
            settings.update(LD_PRELOAD='/tmp/short-write.so', E4GR_AUDIT_AT=str(fail),
                            E4GR_AUDIT_BYTES='ENOSPC')
        p = sp.run([*argv, '--progress=json'], capture_output=True, env=settings, timeout=30)
        assert p.returncode == int(bool(fail)), p.stderr[-600:]
        rows = [json.loads(line) for line in p.stderr.splitlines() if not line.startswith(b'audit_io ')]
        assert rows[-1]['event'] == ('error' if fail else 'finished')
        if fail:
            assert 'No space left' in rows[-1]['message']
        for row in rows[:-1]:
            if row['total_blocks'] is None:
                assert row['blocks'] is row['percent'] is row['eta_s'] is None
            else:
                assert 0 <= row['blocks'] <= row['total_blocks']
                assert (row['percent'] == 100) == (row['blocks'] == row['total_blocks'])
        return rows

    f.write_bytes(original)
    prepared = events(base)
    assert prepared[-1]['phase'] == 'paused_prepared'
    starts = [e['phase'] for e in prepared if e['event'] == 'start']
    assert starts[starts.index('plan'):starts.index('plan_finish') + 1] == [
        'plan', 'plan_scan', 'plan_inventory', 'plan_space', 'plan_indexes',
        'plan_placement', 'plan_assign', 'plan_evaluate', 'plan_order',
        'plan_tables', 'plan_links', 'plan_writes', 'plan_report', 'plan_finish',
    ], starts
    def inventory(prefix):
        return [prefix+s for s in ('', '_sort', '_owners', '_links', '_manifest')]

    assert [p for p in starts if p.startswith('verify_views')] == [
        'verify_views', 'verify_views_setup', *inventory('verify_views_source'),
        *inventory('verify_views_target'), 'verify_views_pairs', 'verify_views_objects',
        'verify_views_finish',
    ], starts
    actual = [p for p in starts if p.startswith('verify_fs')]
    assert actual and actual == inventory('verify_fs') * actual.count('verify_fs'), starts
    op = status(2)['op']
    args = ['--image', f, '--isolated', '--op', op]
    for verb, phase, label in [('apply', 3, 'apply'), ('rollback', 5, 'rollback')]:
        before = f.read_bytes()
        log = call(verb, op=op, trace=0)
        first = nth(log, phase, 2) - nth(log, phase, 1) - 1
        assert first > 0
        # Stall FLUSH of the second copy of the first checkpoint. While the
        # executor is blocked the timer must still show zero confirmed blocks.
        f.write_bytes(before)
        slow = dict(env, LD_PRELOAD='/tmp/short-write.so', E4GR_AUDIT_AT='0',
                    E4GR_AUDIT_SYNC_AFTER=str(nth(log, phase, 3)), E4GR_AUDIT_SLOW_SYNC='1')
        tty = terminal([exe, verb, *args], slow, 1)
        wait = tty.split(b'audit_wait_sync')[1].split(b'audit_sync_eio')[0]
        readings = re.findall(label.encode()+rb' \[[-#]+\] [0-9.]+% (\d+)/', wait)
        assert readings and set(readings) == {b'0'}, wait
        # Interrupt the second progress header, then the next data batch.
        # Neither failed process may report completion of the replay.
        for extra in (0, 1):
            f.write_bytes(before)
            rows = events([exe, verb, *args], nth(log, phase, 3) + extra)
            assert not any(r['event'] in ('complete', 'finished') and r['phase'] == label for r in rows)
            assert status(phase)['progress'] == '1'
        rows = events([exe, 'resume', *args])
        replay = [r for r in rows if r['phase'] == label]
        assert replay[0]['blocks'] == first and replay[0]['mib_per_s'] is replay[0]['eta_s'] is None
        assert replay[-1]['percent'] == 100 and replay[-1]['event'] == 'complete'
        assert rows[-1]['phase'] == ('paused_verified' if phase == 3 else 'cleaned')
    clean(512)
    f.write_bytes(original)
    print('release: progress tty, plain, off, JSON, broken output, apply and rollback restart OK', flush=True)


progress()

# An output refusal before the first write must leave the file untouched.
for dest in [Path('/dev/full'), f]:
    with dest.open('ab') as output:
        p = sp.run([exe, 'prepare', '--image', f, '--ipg=64', '--isolated'], stdout=output,
                   stderr=sp.PIPE, env=env, timeout=30)
    assert p.returncode == 1 and f.read_bytes() == original

for prepare in [False, True]:
    for pause in [False, True]:
        f.write_bytes(original)
        cmd = 'prepare' if prepare else 'convert'
        args = ['--ipg=64', '--memory-gib', '1', '--verify-data', 'full']
        budget = (1 if prepare else 7) if pause else 64
        map_args = ['--map-memory-mib', str(budget)] if pause or prepare else []
        args.extend(map_args)
        estimate = run(analyze, '--image', f, '--ipg=64', '--bootstrap-journal=auto', *map_args)
        candidate = dict(re.findall(r'(\w+)=(\d+)', estimate.decode().splitlines()[0]))
        assert int(candidate['map_memory_mib']) == budget
        bound = dict(re.findall(r'(\w+)=(\d+)', estimate.decode().splitlines()[1]))
        assert int(bound['directory_blocks']) * 1023 > int(bound['walk_rows_bound']) == 21
        assert int(bound['expected_refs']) == int(bound['refs_bound']) == 7
        assert int(bound['page_limit']) == 2**32 - 1
        assert int(bound['row_limit']) == 2**32 - 1
        assert int(bound['merge_count_bits']) == 32
        if pause:
            args.append('--pause-before-commit')
        log = call(cmd, *args, trace=0)
        assert 'memory_target_bytes=1073741824' in log
        initial = next(line for line in log.splitlines() if line.startswith('bootstrap_initial '))
        sizes = dict(re.findall(r'(\w+)=(\d+)', initial))
        assert int(sizes['map_memory_mib']) == budget
        assert sizes['merge_count_bits'] == bound['merge_count_bits']
        assert all(sizes[k] == candidate[k+'_blocks'] for k in ('copy', 'scratch'))
        first = f.read_bytes()
        # A single PLANNING slot must suffice without replaying the command.
        f.write_bytes(original)
        call(cmd, *args, trace=nth(log, 1, 1), error='short write')
        s = status(1)
        op = s['op']
        assert s['copies'] == '1'
        assert int(s['memory_mib']) == budget
        call('resume', '--map-memory-mib=2', op=op, error='inapplicable option')
        assert s['pause_prepared'] == str(prepare).lower()
        assert s['pause_verified'] == str(pause).lower()
        assert s['verify_mode'] == '3'
        torn = f.read_bytes()
        call('cancel', op=op)
        clean(512)
        f.write_bytes(torn)
        call('resume', op=op)
        if prepare:
            s = status(2)
            assert int(s['memory_mib']) == budget
            assert s['actions'] == 'resume,apply,rollback'
            before = f.read_bytes()
            call('resume', op=op)
            assert f.read_bytes() == before
            call('commit', op=op, error='not allowed')
            call('apply', op='0'*32, error='wrong operation')
            call('rollback', op=op)
            clean(512)
            f.write_bytes(before)
            applied = call('apply', op=op, trace=0)
            # Interrupt both sides of the first APPLYING publication.
            for copy in (0, 1):
                f.write_bytes(before)
                call('apply', op=op, trace=nth(applied, 3, copy), error='short write')
                call('resume', op=op)
                if copy == 0:
                    status(2)
                    assert unpack_from('<I', f.read_bytes(), 1064) == (512,)
        if pause:
            s = status(4)
            assert s['actions'] == 'resume,commit,rollback'
            verified = f.read_bytes()
            call('resume', op=op)
            assert f.read_bytes() == verified
            call('apply', op=op, error='not allowed')
            call('rollback', op=op)
            clean(512)
            f.write_bytes(verified)
            call('commit', op=op)
        clean(64)
        final = f.read_bytes()
        # Cut the second copy of each requested pause and repair on resume.
        for phase in ([2] if prepare else []) + ([4] if pause else []):
            f.write_bytes(original)
            if phase == 2 or not prepare:
                call(cmd, *args, trace=nth(log, phase, 1), error='short write')
            else:
                f.write_bytes(before)
                call('apply', op=op, trace=nth(applied, 4, 1), error='short write')
            s = status(phase)
            assert s['copies'] == '1'
            call('resume', op=s['op'])
            assert status(phase)['copies'] == '2'
        f.write_bytes(first)
        if prepare:
            call('apply', op=status(2)['op'])
        if pause:
            call('commit', op=status(4)['op'])
        assert f.read_bytes() == final
        print(f'release: {cmd} pause={pause} both publications and restart OK', flush=True)

# An ENOSPC during the first batch leaves a recoverable operation.
f.write_bytes(original)
log = call('convert', '--ipg=64', trace=0)
at = nth(log, 3, 1) + 1
f.write_bytes(original)
p = sp.run([exe, 'convert', '--image', f, '--ipg=64', '--isolated'], capture_output=True,
           env=dict(env, LD_PRELOAD='/tmp/short-write.so', E4GR_AUDIT_AT=str(at),
                    E4GR_AUDIT_BYTES='ENOSPC'), timeout=30)
assert p.returncode == 1 and b'No space left' in p.stderr
assert p.stderr.count(b'audit_io ') == at
s = status(3)
assert s['progress'] == '0'
call('resume', op=s['op'])
clean(64)
call('convert', '--ipg', '512', '--inode-policy', 'full')
clean(512)
call('convert', '--inode-policy', 'full')
clean(512)
print('release: growth of IPG, independent full and untouched tail OK', flush=True)

f.write_bytes(original)
binding_mirror = ['--journal-mirror', 'binding journal']
call('prepare', '--ipg=64', '--pause-before-commit', *binding_mirror)
# Reject a stale length, and two freshly checksummed headers whose pause
# bit no longer matches the parameters authenticated by the plan.
ready = f.read_bytes()
s = status(2)
f.write_bytes(ready[:-B])
p = sp.run([exe, 'apply', '--image', f, '--isolated', '--op', s['op']], capture_output=True)
assert p.returncode == 1 and f.read_bytes() == ready[:-B]
changed = bytearray(ready)
for pos in range(0, len(ready), B):
    if ready[pos:pos+8] == b'E4GRJNL5':
        changed[pos+12] ^= 1
        changed[pos+4064:pos+B] = sha256(changed[pos:pos+4064]).digest()
f.write_bytes(changed)
call('resume', op=s['op'], error='planning parameter mismatch')
f.write_bytes(ready)
for action, confirmation in [('adopt-copy', '--confirm-copy'), ('rebind', '--confirm-same')]:
    prev = status(2)
    Path('other').write_bytes(f.read_bytes())
    Path('other').replace(f)
    s = status(2)
    assert s['observed'] != s['target']
    args = ['--command-id', prev['command']]
    call('resume', *args, op=s['op'], error='target mismatch')
    call(action, *binding_mirror, *args, confirmation, '--seq', s['seq'], '--hash', s['hash'],
         '--observed', s['observed'], '--length', s['length'], op=s['op'])
    call('rollback', *args, op=s['op'], error='stale command ID')
    s = status(2)
    call('resume', '--command-id', s['command'], op=s['op'])
    assert status(2)['pause_verified'] == 'true'
call('apply', *binding_mirror, '--command-id', s['command'], op=s['op'])
status(4)
call('commit', *binding_mirror, '--command-id', s['command'], op=s['op'])
assert 'cleaned=true' in call('status', *binding_mirror)
clean(64)
print('release: adopt-copy, rebind, stale commands and both persistent pauses OK')


# Verify the external log with an independent reader. A record is sealed
# over the preceding seal, its prefix, one v5 header and logical pages.
mirror = Path('external.journal')
opt = ['--journal-mirror', mirror]


decode_frames = runpy.run_path(Path(__file__).with_name('mirror-frames.py'))['frames']


def frames():
    return decode_frames(mirror.read_bytes(), B)


def mirror_status():
    before = (mirror.stat().st_mtime_ns, mirror.read_bytes())
    log = call('status', *opt)
    assert before == (mirror.stat().st_mtime_ns, mirror.read_bytes())
    assert 'journal_mirror integrity=ok' in log, log
    return log


def boundaries():
    def record(log, name):
        m = re.search(r'^boundary='+name+r' op=(\w+) .* receipt=(\S+)$', log, re.M)
        assert m, log[-1000:]
        return m[1], ['--receipt', m[2]]

    def compare(*args, **kwargs):
        before = (mirror.stat().st_mtime_ns, mirror.read_bytes())
        log = call('check-boundary', *args, trace=0, **kwargs)
        assert 'audit_io ' not in log
        assert before == (mirror.stat().st_mtime_ns, mirror.read_bytes())
        return log

    args = ['--ipg=64', '--pause-before-commit', *opt]
    f.write_bytes(original)
    ref = call('prepare', *args, trace=0)
    first = nth(ref, 1, 0)
    mirror.unlink()
    for at in (1, first):
        f.write_bytes(original)
        log = call('prepare', *args, trace=at, error='short write')
        op, receipt = record(log, 'start')
        for name, source in [('receipt', receipt), ('mirror', opt), ('both', receipt + opt)]:
            if at == 1:
                assert 'cleanup=unknown' in call('status')
                out = compare(*source, op=op)
                assert 'boundary_check=start' in out and 'filesystem=matched' in out
                assert 'torn_first_header=false cleanup=unknown' in out
            else:
                call('status', error='no verified header')
                out = compare(*source, op=op, error='journal residue')
                assert 'matching_maps=2 torn_first_header=true' in out
            assert 'reference='+name in out
        compare(*receipt, op='0'*32, error='wrong operation')
        compare(*receipt, '--command-id', '0'*32, op=op, error='stale command')
        compare(*receipt, op=op, isolated=False, error='--isolated')
        compare(op=op, error='requires --receipt')
        mirror.unlink()

    f.write_bytes(original)
    op, start = record(call('prepare', *args), 'start')
    compare(*start, op=op, error='active journal header')
    compare(*opt, op=op, error='latest event is not a boundary')
    call('apply', *opt, op=op)
    saved, verified = mirror.read_bytes(), f.read_bytes()
    log = call('commit', *opt, op=op, trace=0)
    last = log.count('audit_io ')
    _, finish = record(log, 'finish')
    clean(64)
    for source in [finish, opt, finish + opt]:
        assert 'fixed=zero nonzero_blocks=0' in compare(*source, op=op)
    compare(*start, *opt, op=op, error='receipt and mirror differ')
    bad = finish[1][:-1] + ('0' if finish[1][-1] != '0' else '1')
    compare('--receipt', bad, *opt, op=op, error='receipt checksum')
    with mirror.open('ab') as out:
        out.write(b'?')
    compare(*finish, *opt, op=op, error='journal mirror:')
    mirror.write_bytes(saved)
    f.write_bytes(verified)
    log = call('commit', *opt, op=op, trace=last, error='short write')
    _, finish = record(log, 'finish')
    addr = int(re.findall(r'audit_io (\d+) 4096 512', log)[-1]) // B
    assert 'journal=not_found' in call('status')
    for source in [finish, opt, finish + opt]:
        out = compare(*source, op=op, error='journal residue')
        assert f'fixed=residual first_nonzero={addr} nonzero_blocks=1' in out
    with f.open('r+b') as out:
        out.seek(addr * B)
        out.write(bytes(B))
    assert 'fixed=zero' in compare(*finish, *opt, op=op)
    f.write_bytes(original)
    compare(*finish, *opt, op=op, error='journal geometry mismatch')
    mirror.unlink()

    # Cancellation binds the source via the parameter hash. A structurally
    # valid ext4 with altered file data must fail under full verification.
    log = call('prepare', *args, '--verify-data=full', trace=nth(ref, 1, 1), error='short write')
    op, _ = record(log, 'start')
    _, cancelled = record(call('cancel', *opt, op=op), 'finish')
    out = compare(*cancelled, *opt, op=op)
    assert 'phase=8' in out and 'fixed=zero' in out
    with f.open('r+b') as file:
        file.seek(original.index(payload[:B]))
        file.write(b'X')
    compare(*cancelled, *opt, op=op, error='planning source mismatch')
    mirror.unlink()
    f.write_bytes(original)
    print('release: read-only first/last header checks with stdout, mirror and both OK', flush=True)


boundaries()


def check_plan():
    seed, *records = frames()
    assert seed[0] == 1 and records[0][:2] == (2, seed[1])
    h, mapping = seed[1:]
    assert sha256(mapping).digest() == h[176:208]
    event, ready, body = records[-1]
    assert event == 2 and unpack_from('<I', ready, 16) == (2,)
    assert all(e == 2 and not p for e, _, p in records[:-1])
    index = unpack_from('<Q', ready, 152)[0]
    assert sha256(body[:B*index]).digest() == ready[208:240]
    n, u = unpack_from('<QQ', body, 24)
    assert len(body) == (index+n+u)*B
    # Compare the entire logical stream with BOTH copies in the image.
    disk = f.read_bytes()
    for side in [0, 1]:
        stream = bytearray()
        for i in range(unpack_from('<Q', h, 136)[0]):
            s, off, addr, size = unpack_from('<4Q', mapping, 32*i)
            if s == side:
                assert off*B == len(stream)
                stream.extend(disk[addr*B:(addr+size)*B])
        assert stream[:len(body)] == body
    return ready


def plan_faults():
    # Locate all three live streams by their v5 prefix in the release trace.
    # Their addresses are stable across the fresh operation IDs.
    args = ['prepare', '--ipg=2048', *opt]
    f.write_bytes(original)
    log = call(*args, trace=0)
    check_plan()
    length = len(frames()[-1][2]) // B
    assert length > 256 and length % 256
    records = re.findall(r'audit_io (\d+) 4096 4096 \d+ \d+ (\d+)', log)
    pages = [int(addr)//B for addr, _ in records]
    starts = [i for i, (_, prefix) in enumerate(records) if prefix == '1']
    assert len(starts) == 3 and starts[-1]+length+2 == len(records)
    mirror.unlink()
    for progress, start in enumerate(starts):
        for fault in ('early', 'late', 'short', 'read', 'tail'):
            end = start + (length if fault == 'tail' else 256)
            settings = dict(env, LD_PRELOAD='/tmp/short-write.so', E4GR_AUDIT_AT='0')
            if fault == 'short':
                end -= 1
                settings.update(E4GR_AUDIT_AT=str(end), E4GR_AUDIT_BYTES='512')
                message = b'short write: 512'
            elif fault == 'read':
                hit = pages[start+127]
                settings.update(E4GR_AUDIT_READ_AFTER=str(end), E4GR_AUDIT_READ_EIO=str(hit))
                message = f'audit_read_eio {hit*B}'.encode()
            else:
                settings.update(E4GR_AUDIT_SYNC_AFTER=str(end))
                if fault == 'late':
                    settings.update(E4GR_AUDIT_SYNC_LATE='1')
                message = f'audit_sync_eio {end} late={int(fault == "late")}'.encode()
            f.write_bytes(original)
            p = sp.run([exe, *args, '--image', f, '--isolated'], env=settings,
                       capture_output=True, timeout=60)
            assert p.returncode == 1 and message in p.stderr, (progress, fault, p.stderr[-500:])
            assert [int(x)//B for x in re.findall(rb'audit_io (\d+) ', p.stderr)] == pages[:end]
            s = status(1)
            assert int(s['progress']) == progress and s['copies'] == '2'
            assert 'comparison=matched' in mirror_status()
            assert len(frames()) == progress+2 and not frames()[-1][2]
            if fault == 'early':
                # Simulate lost and torn pages in arbitrary order.
                damaged = bytearray(f.read_bytes())
                for i, addr in enumerate(pages[start:end]):
                    if i % 3 == 0:
                        damaged[addr*B:(addr+1)*B] = original[addr*B:(addr+1)*B]
                    elif i % 3 == 1:
                        damaged[addr*B:addr*B+512] = b'X'*512
                f.write_bytes(damaged)
            result = call('resume', *opt, op=s['op'], trace=0)
            assert f'planning resumed={progress} projected={str(progress == 0).lower()}' in result
            replay = [int(x)//B for x in re.findall(r'audit_io (\d+) 4096 4096', result)]
            assert replay[-(length+2):] == pages[starts[-1]:]
            if progress:
                assert replay == pages[start:]
            check_plan()
            call('rollback', *opt, op=s['op'])
            clean(512)
            mirror.unlink()
    print(f'plan batches: L={length}, S/D0/D1, 15 faults, mirror, resume and rollback OK', flush=True)


plan_faults()
f.write_bytes(original)
for path in [f, 'alias', 'payload', 'missing/subdir/file', '/dev/null']:
    call('prepare', '--ipg=64', '--journal-mirror', path, error='journal mirror:')
assert Path('payload').read_bytes() == payload
call('prepare', '--ipg=64', *opt, *opt, error='duplicate --journal-mirror')
call('prepare', '--ipg=64', '--journal-mirror', '--pause-before-commit', error='missing file')
call('prepare', '--ipg=64', '--pause-before-commit', *opt)
assert mirror.stat().st_mode & 0o777 == 0o600
ready = check_plan()
s = status(2)
op = s['op']
assert op == ready[40:56].hex()
assert 'comparison=matched' in mirror_status()
saved = mirror.read_bytes()
before = f.read_bytes()
call('resume', '--journal-mirror=external.journal', op=op)
assert mirror.read_bytes() == saved and f.read_bytes() == before
call('apply', '--journal-mirror', 'missing', op=op, error='journal mirror:')
assert not Path('missing').exists()
Path('sym').symlink_to(mirror)
call('apply', '--journal-mirror', 'sym', op=op, error='private regular file')
os.link(mirror, 'second')
call('apply', *opt, op=op, error='private regular file')
Path('second').unlink()
mirror.chmod(0o644)
call('apply', *opt, op=op, error='private regular file')
mirror.chmod(0o600)
with mirror.open('rb') as locked:
    fcntl.flock(locked, fcntl.LOCK_EX)
    call('apply', *opt, op=op, error='journal mirror: lock')
for pos in [0, 24+22, 24+B, len(saved)-B, len(saved)-1]:
    damaged = bytearray(saved)
    damaged[pos] ^= 1
    mirror.write_bytes(damaged)
    call('apply', *opt, op=op, error='journal mirror:')
    assert mirror.read_bytes() == damaged
# Even a recomputed outer seal cannot replace the payload hash in the index.
last = saved.rfind(b'E4GRMIR1')
damaged = bytearray(saved)
damaged[-33] ^= 1
damaged[-32:] = sha256(damaged[last-32:-32]).digest()
mirror.write_bytes(damaged)
call('apply', *opt, op=op, error='payload checksum')
mirror.write_bytes(saved[:-1])
call('apply', *opt, op=op, error='truncated record')
mirror.write_bytes(saved)
call('apply', *opt, op=op)
assert 'comparison=matched' in mirror_status()
verified = f.read_bytes()
verified_log = mirror.read_bytes()
call('rollback', *opt, op=op)
clean(512)
assert 'cleaned=true' in mirror_status()
records = frames()
assert records[-1][0] == 3 and records[-2][1] == records[-1][1]
assert {unpack_from('<I', h, 16)[0] for _, h, _ in records} == {1, 2, 3, 4, 5, 7}
assert [unpack_from('<Q', h, 24)[0] for _, h, _ in records[1:-1]] == list(range(1, len(records)-1))
assert sum(bool(body) for _, _, body in records) == 2
f.write_bytes(before)
mirror.write_bytes(verified_log)
call('apply', *opt, op=op, error='newer mirror')
mirror.write_bytes(saved)
# An omitted option leaves the mirror alone. Reconnect across a gap.
call('apply', op=op)
# A second execution of the same batches has its own publication times.
# Check both pairs, allowing only updated_at and its checksum to differ.
repeated = bytearray(f.read_bytes())
a, b = unpack_from('<QQ', ready, 96)
for parity in (0, 1):
    first = (a+parity)*B
    second = (b+parity)*B
    assert repeated[first:first+B] == repeated[second:second+B]
    for pos in [first, second]:
        assert sha256(repeated[pos:pos+4064]).digest() == repeated[pos+4064:pos+B]
        for lo, hi in [(3952, 3964), (4064, B)]:
            repeated[pos+lo:pos+hi] = verified[pos+lo:pos+hi]
assert repeated == verified and mirror.read_bytes() == saved
assert 'comparison=behind' in mirror_status()
call('commit', *opt, op=op)
clean(64)
assert 'phase=6' in mirror_status() and frames()[-1][0] == 3
print('release: mirror chain, map, index, redo, undo, gaps, commit and rollback OK', flush=True)


def mirror_fault(cmd, *args, at, fault):
    p = sp.run([exe, cmd, '--image', f, '--isolated', *opt, *args], capture_output=True,
               env=dict(env, LD_PRELOAD='/tmp/short-write.so', E4GR_AUDIT_MIRROR='1',
                        E4GR_AUDIT_AT=str(at), E4GR_AUDIT_BYTES=fault), timeout=40)
    assert p.returncode == 1 and b'journal mirror:' in p.stderr, p.stderr
    assert p.stderr.count(b'audit_io ') == at, p.stderr
    assert (b'No space left' if fault == 'ENOSPC' else b'short write') in p.stderr


# Refuse a new operation on any seed error, before writing even a map.
f.write_bytes(original)
for fault in ['ENOSPC', '512']:
    mirror.unlink()
    stamp = f.stat().st_mtime_ns
    mirror_fault('convert', '--ipg=64', at=2, fault=fault)
    assert f.stat().st_mtime_ns == stamp and f.read_bytes() == original

# Real short write of B on the image. Never report a confirmed PREPARED
# until both slots have survived, including after a new process repairs B.
mirror.unlink()
ref = call('prepare', '--ipg=64', trace=0)
f.write_bytes(original)
call('prepare', '--ipg=64', *opt, trace=nth(ref, 2, 1), error='short write')
s = status(2)
assert s['copies'] == '1'
assert 'comparison=behind' in mirror_status()
assert all(unpack_from('<I', h, 16)[0] == 1 for _, h, _ in frames())
call('resume', '--journal-mirror', 'missing', op=s['op'], error='journal mirror:')
call('resume', *opt, op=s['op'])
check_plan()
assert status(2)['copies'] == '2'
# If external publication of APPLYING fails, no target is touched.
mirror_fault('apply', '--op', s['op'], at=2, fault='512')
assert status(3)['progress'] == '0'
assert unpack_from('<I', f.read_bytes(), 1064) == (512,)
call('resume', *opt, op=s['op'], error='journal mirror:')
call('resume', op=s['op'])
clean(64)

# Cut after the primary commit. Preserve the decision, no further cleanup.
mirror.unlink()
f.write_bytes(original)
call('convert', '--ipg=64', '--pause-before-commit', *opt)
s = status(4)
mirror_fault('commit', '--op', s['op'], at=2, fault='ENOSPC')
assert status(6)['cleanup'] == '1'
call('rollback', op=s['op'], error='terminal decision')
call('resume', op=s['op'])
clean(64)

# Refuse the log of a different operation even with identical geometry.
other = mirror.with_name('old.journal')
mirror.unlink()
f.write_bytes(original)
call('prepare', '--ipg=64', '--journal-mirror', other)
f.write_bytes(original)
call('prepare', '--ipg=64', *opt)
op = status(2)['op']
call('apply', '--journal-mirror', other, op=op, error='wrong operation')
call('rollback', *opt, op=op)
clean(512)
mirror.unlink()
f.write_bytes(original)
call('convert', '--ipg=64', *opt)
clean(64)
assert 'cleaned=true' in mirror_status()
print('release: mirror seed, torn pair, write faults, stale operation and cold restart OK')

# A cancelled PLANNING operation has a map and a decision, no final plan.
mirror.unlink()
f.write_bytes(original)
call('prepare', '--ipg=64', *opt, trace=nth(ref, 1, 1), error='short write')
s = status(1)
assert [event for event, _, _ in frames()] == [1]
call('cancel', *opt, op=s['op'])
assert 'cleaned=true plan=false' in mirror_status()
assert 'phase=8' in mirror_status()
clean(512)


# Destructive tests below run only in private tmpfs. Decode the physical
# locations independently from the release journal implementation.
repair = 'repair-journal'


def u64(raw, pos):
    return unpack_from('<Q', raw, pos)[0]


def slots(h):
    return [u64(h, pos) + u64(h, 24) % 2 for pos in (96, 104)]


def locations(h, mapping, body):
    n, u, index = u64(body, 24), u64(body, 32), u64(h, 152)
    assert n > 0 and u > 0 and index > 1
    rows = [unpack_from('<4Q', mapping, i*32) for i in range(u64(h, 136))]

    def both(page):
        hits = [start + page - off for s, off, start, size in rows
                if s in (0, 1) and off <= page < off+size]
        assert len(hits) == 2
        return hits

    return [[u64(h, 112), u64(h, 120)], both(1), both(index), both(index+n)]


def damage(disk, addrs):
    assert len(addrs) == len(set(addrs))
    damaged = bytearray(disk)
    for addr in addrs:
        assert 0 < addr < len(disk)//B - 1
        damaged[addr*B+2039] ^= 0x5a  # past the end of a torn 512-byte write
    return damaged


def check_repair(disk, op, addrs):
    # Check every pwrite (including rewrites with unchanged bytes) and the
    # entire image after repair. Running twice must be a no-op.
    old = (mirror.stat().st_mtime_ns, mirror.read_bytes())
    damaged = damage(disk, addrs)
    f.write_bytes(damaged)
    stamp = f.stat().st_mtime_ns
    log = call(repair, *opt, '--dry-run', op=op, trace=0)
    assert f'total={len(addrs)}\n' in log and 'written=0' in log and 'audit_io' not in log
    assert f.stat().st_mtime_ns == stamp and f.read_bytes() == damaged
    log = call(repair, *opt, op=op, trace=0)
    if len(addrs) == 9:
        assert 'header_pages=1 body_pages=8 maps=2 index=2 redo=2 undo=2' in log
    writes = [int(x)//B for x in re.findall(r'audit_io (\d+) 4096 4096', log)]
    assert sorted(writes) == sorted(addrs), log[-1300:]
    assert f'written={len(addrs)} verified=true' in log and f.read_bytes() == disk
    log = call(repair, *opt, op=op, trace=0)
    assert 'written=0' in log and 'audit_io' not in log
    assert f.read_bytes() == disk and old == (mirror.stat().st_mtime_ns, mirror.read_bytes())


mirror.unlink()
f.write_bytes(original)
call('prepare', '--ipg=64', '--pause-before-commit', *opt)
op = status(2)['op']
ready = check_plan()
disk = f.read_bytes()
sealed = mirror.read_bytes()
mapping, body = frames()[0][2], frames()[-1][2]
kinds = locations(ready, mapping, body)
damaged_pages = sum(kinds, []) + slots(ready)[:1]
assert len(damaged_pages) == 9
for pair in kinds:
    f.write_bytes(damage(disk, pair))
    call('resume', op=op, error='both copies damaged')
f.write_bytes(damage(disk, damaged_pages))
call(repair, op=op, error='requires --journal-mirror')
call(repair, *opt, isolated=False, op=op, error='--isolated')
call(repair, *opt, '--dry-run=false', op=op, error='flag takes no value')
call(repair, *opt, op='0'*32, error='wrong operation ID')
call(repair, *opt, '--command-id', '0'*32, op=op, error='stale command ID')
call(repair, '--journal-mirror', other, op=op, error='exact confirmed mirror header')
mirror.write_bytes(sealed[:-1])
call(repair, *opt, op=op, error='truncated record')
mirror.write_bytes(sealed)
# A read error must stop before the header repair even if the other pages
# already compared successfully. The external file is never used as a spare.
bad = kinds[3][1]
damaged = f.read_bytes()
p = sp.run([exe, repair, '--image', f, '--isolated', '--op', op, *opt],
           capture_output=True, timeout=60,
           env=dict(env, LD_PRELOAD='/tmp/short-write.so', E4GR_AUDIT_AT='0',
                    E4GR_AUDIT_READ_EIO=str(bad)))
assert p.returncode == 1 and f'audit_read_eio {bad*B}'.encode() in p.stderr, p.stderr
assert b'audit_io ' not in p.stderr and f.read_bytes() == damaged
assert mirror.read_bytes() == sealed
# A changed protected W must fail validation of the proposed result before
# the single surviving header is duplicated or any journal byte rewritten.
protected = next(u64(body, i) for j in range(u64(body, 24))
                 for i in [B*(1+j//46) + (j % 46)*88]
                 if u64(body, i) and unpack_from('<I', body, i+16) == (1,))
f.write_bytes(damage(disk, damaged_pages + [protected]))
call(repair, *opt, op=op, error='untouched suffix mismatch')
# No trust in a file alone or in the preceding generation.
f.write_bytes(damage(disk, slots(ready)))
call(repair, *opt, op=op, error='exact confirmed mirror header')
f.write_bytes(damage(disk, [u64(ready, pos)+i for pos in (96, 104) for i in (0, 1)]))
call(repair, *opt, op=op, error='no verified header')
check_repair(disk, op, damaged_pages)
# Power loss during the header, body, and last repair. A second process
# must discover the remaining differences without a repair log.
for at in (1, 2, len(damaged_pages)):
    f.write_bytes(damage(disk, damaged_pages))
    call(repair, *opt, op=op, trace=at, error='short write')
    assert f.read_bytes() != disk
    call(repair, *opt, op=op)
    assert f.read_bytes() == disk and mirror.read_bytes() == sealed

forward = call('apply', *opt, op=op, trace=0)
s = status(4)
verified = f.read_bytes()
later = mirror.read_bytes()
# Even a one-step lag with the exact same plan is inadmissible.
assert frames()[-1][2] == b''
mirror.write_bytes(later[:-(24+B+32)])
assert 'comparison=behind' in mirror_status()
call(repair, *opt, op=op, error='exact confirmed mirror header')
mirror.write_bytes(later)
f.write_bytes(disk)
call(repair, *opt, op=op, error='exact confirmed mirror header')
check_repair(verified, op, kinds[3])
reverse = call('rollback', *opt, op=op, trace=0)
clean(512)
print('repair: nine pages, exact header, bad W, short writes, verified rollback OK', flush=True)

# A failed data barrier can leave any subset of the batch durable, including
# multiple torn pages. No progress slot or mirror record may acknowledge it.
restored = f.read_bytes()
f.write_bytes(verified)
mirror.write_bytes(later)
call('commit', *opt, op=op)
converted = f.read_bytes()


def replay_fault(cmd, phase, start, saved, reference, fault, switch=False):
    f.write_bytes(start)
    mirror.write_bytes(saved)
    records = [int(x)//B for x in re.findall(r'audit_io (\d+) 4096 4096', reference)]
    end = nth(reference, phase, 2)-1
    targets = records[2:end]
    assert len(targets) == min(64, u64(body, 24)-1) and 0 not in targets
    assert all(start[i*B:(i+1)*B] != (verified if phase == 3 else disk)[i*B:(i+1)*B]
               for i in targets)
    settings = dict(env, LD_PRELOAD='/tmp/short-write.so', E4GR_AUDIT_AT='0')
    if fault == 'short':
        end -= 2
        settings.update(E4GR_AUDIT_AT=str(end), E4GR_AUDIT_BYTES='512')
        message = b'short write: 512'
    elif fault == 'read':
        settings.update(E4GR_AUDIT_READ_AFTER=str(end), E4GR_AUDIT_READ_EIO=str(targets[-1]))
        message = f'audit_read_eio {targets[-1]*B}'.encode()
    else:
        settings.update(E4GR_AUDIT_SYNC_AFTER=str(end))
        if fault == 'late':
            settings.update(E4GR_AUDIT_SYNC_LATE='1')
        message = f'audit_sync_eio {end} late={int(fault == "late")}'.encode()
    p = sp.run([exe, cmd, '--image', f, '--isolated', '--op', op, *opt],
               env=settings, capture_output=True, timeout=60)
    assert p.returncode == 1 and message in p.stderr, (fault, p.stderr[-500:])
    assert [int(x)//B for x in re.findall(rb'audit_io (\d+) ', p.stderr)] == records[:end]
    s = status(phase)
    assert s['progress'] == '0' and s['copies'] == '2' and 'comparison=matched' in mirror_status()
    if fault == 'early':
        data = bytearray(f.read_bytes())
        for i in targets[::3]:
            data[i*B:(i+1)*B] = start[i*B:(i+1)*B]
        for i in targets[1::3]:
            data[i*B:(i+1)*B] = b'X'*B
        f.write_bytes(data)
    result = call('rollback' if switch else 'resume', *opt, op=op, trace=0)
    if not switch:
        writes = [int(x)//B for x in re.findall(r'audit_io (\d+) 4096 4096', result)]
        assert writes[:len(targets)] == targets
    if phase == 3 and not switch:
        status(4)
        call('commit', *opt, op=op)
        assert f.read_bytes() == converted
    else:
        assert f.read_bytes() == restored


for error in ('early', 'late', 'short', 'read'):
    replay_fault('apply', 3, disk, sealed, forward, error)
    replay_fault('rollback', 5, verified, later, reverse, error)
replay_fault('apply', 3, disk, sealed, forward, 'early', switch=True)
print('replay: partial persistence, both barriers, short writes, read EIO and undo switch OK')

# Interrupt W after a completed batch in each direction. Repair must retain
# both the torn target and the original progress, then allow ordinary resume.
for command, phase, start, log, trace in [
        ('apply', 3, disk, sealed, forward),
        ('rollback', 5, verified, later, reverse)]:
    f.write_bytes(start)
    mirror.write_bytes(log)
    fault = call(command, *opt, op=op, trace=nth(trace, phase, 3)+1, error='short write')
    hit = int(re.search(r'audit_io (\d+) 4096 512', fault)[1]) // B
    assert hit in {u64(body, B*(1+j//46) + (j % 46)*88) for j in range(u64(body, 24))}
    s = status(phase)
    assert int(s['progress']) == 1
    torn = f.read_bytes()
    check_repair(torn, op, sum(kinds, []))
    assert status(phase)['seq'] == s['seq']
    call('resume', *opt, op=op)
    if phase == 3:
        status(4)
        call('commit', *opt, op=op)
        clean(64)
    else:
        clean(512)
print('repair: torn W and progress preserved through apply and undo OK', flush=True)

# During PLANNING only the map is mirrored. A seed alone cannot
# authorize repair even when it encodes the same initial header.
mirror.unlink()
f.write_bytes(original)
call('prepare', '--ipg=64', *opt, trace=nth(ref, 1, 1)+1, error='short write')
s = status(1)
initial = f.read_bytes()
log = mirror.read_bytes()
assert [event for event, _, _ in frames()] == [1, 2]
seed = frames()[0][1]
mirror.write_bytes(log[:-(24+B+32)])
call(repair, *opt, op=s['op'], error='exact confirmed mirror header')
mirror.write_bytes(log)
check_repair(initial, s['op'], [u64(seed, 112), u64(seed, 120)])
call('cancel', *opt, op=s['op'])
clean(512)

# Construct a previously published relocation. The retired location is
# deliberately wrong and must not appear among repair destinations.
for retired in [kinds[0][0], kinds[2][0]]:
    spare = u64(ready, 344)
    assert unpack_from('<I', ready, 352)[0] >= 1 and u64(ready, 360) == 0
    moved = bytearray(ready)
    pack_into('<Q', moved, 24, u64(ready, 24)+1)
    pack_into('<IQ', moved, 356, 1, retired)
    moved[-32:] = sha256(moved[:-32]).digest()
    frame = pack('<8sQQ', b'E4GRMIR1', 2, 0) + moved
    mirror.write_bytes(sealed + frame + sha256(sealed[-32:] + frame).digest())
    relocated = damage(disk, [retired])
    relocated[spare*B:(spare+1)*B] = disk[retired*B:(retired+1)*B]
    for slot in slots(moved):
        relocated[slot*B:(slot+1)*B] = moved
    check_repair(relocated, op, [spare])

# COMMITTED survives both cleanup steps. Do not put erased plan or map
# pages back, even though the mirror retains a complete copy of each.
f.write_bytes(verified)
mirror.write_bytes(later)
commit_log = call('commit', *opt, op=op, trace=0)
cleaned = mirror.read_bytes()
for step in (1, 2):
    f.write_bytes(verified)
    mirror.write_bytes(later)
    call('commit', *opt, op=op, trace=nth(commit_log, 6, 2*step-1)+1, error='short write')
    s = status(6)
    assert int(s['cleanup']) == step
    incomplete = f.read_bytes()
    current = frames()[-1][1]
    assert unpack_from('<II', current, 16) == (6, step)
    if step == 2:
        pending = mirror.read_bytes()
        mirror.write_bytes(cleaned)
        call(repair, *opt, op=op, error='exact confirmed mirror header')
        mirror.write_bytes(pending)
    check_repair(incomplete, op, kinds[0] if step == 1 else slots(current)[:1])
    call('rollback', op=op, error='terminal decision')
    call('resume', *opt, op=op)
    clean(64)
print('repair: planning, retired pages and cleanup boundaries OK', flush=True)


# Check the exact layout with a decoder independent of Header::decode.
def publication(h):
    assert unpack_from('<I', h, 2412) == (1,)
    fields = {}
    for key, off in [('created_at', 3936), ('updated_at', 3952)]:
        seconds, nanos, reserved = unpack_from('<qII', h, off)
        assert seconds > 0 and nanos < 10**9 and not reserved
        fields[key] = f'{seconds}.{nanos:09d}'
    for key, off in [('creator_version', 3968), ('writer_version', 4000)]:
        fields[key] = h[off:off+32].rstrip(b'\0').decode('ascii')
    fields['build_id'] = h[4032:4064].hex()
    return fields


mirror.unlink()
f.write_bytes(original)
second_exe = Path('/tmp/other-version/target/release/ext4-group-convert')
version = re.search(r'^version = "([^"]+)"', (Path(__file__).parents[1]/'Cargo.toml').read_text(), re.M)[1]
other_version = '0.0.0-cross-test'
for tool, v in [(exe, version), (second_exe, other_version)]:
    assert run(tool, '--version').decode().strip() == (
        f'ext4-group-convert {v} build_id={sha256(tool.read_bytes()).hexdigest()}')

# Interrupt two different writers halfway through batch two. Replay with
# the current release must start at the saved boundary, including width 8.
for creator, width in [(second_exe, 8), (exe, 64)]:
    call('prepare', '--ipg=2048', '--pause-before-commit', *opt, tool=creator)
    op = status(2)['op']
    header = check_plan()
    assert unpack_from('<I', header, 2580) == (width,)
    plan = frames()[-1][2]
    count, _, batches = unpack_from('<3Q', plan, 24)
    assert count > 2*width+1 and batches == (count-1+width-1)//width+1
    rows = [unpack_from('<QQI', plan, B*(1+i//46)+88*(i%46)) for i in range(count)]
    targets = [addr for addr, _, _ in rows]
    empty = batches - len({batch for _, batch, protected in rows if protected})
    assert empty > 0
    assert targets[-1] == 0
    call('apply', *opt, op=op, tool=creator, trace=4+width+width//2, error='short write')
    assert status(3)['progress'] == '1'
    replay = call('resume', *opt, op=op, trace=0)
    writes = [int(x)//B for x in re.findall(r'audit_io (\d+) 4096 4096', replay)]
    assert writes[:width] == targets[width:2*width]
    assert len(writes) == count-width+2*(batches-1)+2
    status(4)
    assert all(unpack_from('<I', h, 2580) == (width,) for _, h, _ in frames())
    undo = call('rollback', *opt, op=op)
    assert f'replayed direction=undo start=0 end={batches} empty={empty}' in undo
    clean(512)
    mirror.unlink()
    f.write_bytes(original)
    print(f'replay width={width}: torn second batch, restart, rollback empty={empty} OK', flush=True)

call('prepare', '--ipg=64', '--map-memory-mib=1', '--pause-before-commit', *opt)
op = status(2)['op']
ready = check_plan()
assert unpack_from('<I', ready, 2608) == (1,)
first = publication(ready)
assert first.items() <= status(2).items()
assert first['creator_version'] == first['writer_version'] == version
assert first['build_id'] == sha256(exe.read_bytes()).hexdigest()
disk = f.read_bytes()
log = mirror.read_bytes()
assert all(disk[i*B:(i+1)*B] == ready for i in slots(ready))

# Even a single nanosecond difference breaks exact repair matching.
changed = bytearray(log)
off = changed.rfind(b'E4GRMIR1') + 24
changed[off+3960] ^= 1
changed[off+4064:off+B] = sha256(changed[off:off+4064]).digest()
changed[-32:] = sha256(changed[off-24-32:-32]).digest()
mirror.write_bytes(changed)
call(repair, *opt, op=op, error='exact confirmed mirror header')
mirror.write_bytes(log)

run(second_exe, 'apply', '--image', f, '--isolated', '--op', op, *opt)
s = status(4)
p = publication(frames()[-1][1])
assert p.items() <= s.items()
assert p['creator_version'] == version and p['created_at'] == first['created_at']
assert p['writer_version'] == other_version and p['build_id'] == sha256(second_exe.read_bytes()).hexdigest()
assert p['updated_at'] != first['updated_at']
# Repair from the creator binary must preserve the other writer's metadata.
check_repair(f.read_bytes(), op, slots(frames()[-1][1])[:1])
assert p.items() <= status(4).items()
call('commit', *opt, op=op)
clean(64)
all_records = frames()
for event, h, _ in all_records:
    assert unpack_from('<I', h, 2608) == (1,)
    meta = publication(h)
    assert meta['created_at'] == first['created_at'] and meta['creator_version'] == version
    phase = unpack_from('<I', h, 16)[0]
    writer = second_exe if phase in [3, 4] else exe
    assert meta['build_id'] == sha256(writer.read_bytes()).hexdigest()
    assert meta['writer_version'] == (other_version if writer == second_exe else version)
    if u64(h, 24) == 1:
        assert meta['created_at'] == meta['updated_at']
last = publication(all_records[-1][1])
assert all(f'{k}={v}' in mirror_status() for k, v in last.items())

# Legacy v5: remove the optional extension from both generations, reseal
# the headers, and resume. No fabricated historical timestamps on upgrade.
legacy = bytearray(disk)
for base in unpack_from('<QQ', ready, 96):
    for pos in [base*B, (base+1)*B]:
        assert legacy[pos:pos+8] == b'E4GRJNL5'
        legacy[pos+2412:pos+2416] = bytes(4)
        legacy[pos+3936:pos+4064] = bytes(128)
        legacy[pos+4064:pos+B] = sha256(legacy[pos:pos+4064]).digest()
f.write_bytes(legacy)
for phase in [2,4]:
    s = status(phase)
    assert all(s[k] == 'unknown' for k in first)
    call('apply' if phase == 2 else 'rollback', op=op)
clean(512)
print('publication: two builds, exact repair, independent hashes and legacy v5 OK')


# Protect blocks the unrestricted converter demonstrably uses for J and W.
def writes(log):
    records = re.findall(r'audit_io (\d+) (\d+) (-?\d+)', log)
    assert records and all(int(off) % B == 0 and int(size) == B for off, size, _ in records)
    return {int(off)//B for off, _, _ in records}


f.write_bytes(original)
call('convert', '--ipg=64')
clean(64)
small = f.read_bytes()
baseline = call('prepare', '--ipg=512', trace=0)
map_block = int(re.search(r'audit_io (\d+) 4096 4096', baseline)[1]) // B
applied = call('apply', op=status(2)['op'], trace=0)
clean(512)
# In group 1 the old table (4 blocks) grew to 32 blocks at its original address.
table = int(re.findall(rb'Inode table at (\d+)-', run('dumpe2fs', f))[1])
growth = table + 4
assert {growth, growth+1} <= writes(applied) - writes(baseline)
assert map_block in writes(baseline)
f.write_bytes(small)
for block in [growth, growth+1, map_block]:
    assert b'not in use' in run('debugfs', '-R', f'testb {block}', f)

mirror.unlink()
for bad, msg in [
    (['1..1'], 'START < END'), (['2..1'], 'START < END'), (['1..'], 'START < END'),
    (['1..2'], 'outside known free'), (['7936..7937'], 'invalid exclusion'),
    (['300..302', '301..303'], 'invalid exclusion'),
    (['300..302', '300..302'], 'invalid exclusion'),
    (['1587..1588'], 'grid_positions'),
    ([f'{i}..{i+1}' for i in range(300, 464, 2)], 'maximum 81'),
]:
    call('prepare', '--ipg=512', *opt, *['--reserve-range='+r for r in bad], error=msg)
    assert not mirror.exists()

# 82 inputs, 81 canonical ranges. The last range ends at byte 3936.
extra = [(i, i+1) for i in range(600, 758, 2)]
ranges = sorted(extra + [(growth, growth+2), (map_block, map_block+1)])
protected = {i for a, b in ranges for i in range(a, b)}
assert len(protected) == 82
marked = bytearray(small)
for i in protected:
    marked[i*B:(i+1)*B] = pack('<Q', i) * (B//8)
args = ['--ipg=512', '--pause-before-commit', '--reserve-range', f'{growth+1}..{growth+2}',
        f'--reserve-range={map_block}..{map_block+1}', '--reserve-range', f'{growth}..{growth+1}',
        *[f'--reserve-range={a}..{b}' for a, b in reversed(extra)]]


def untouched(log):
    assert not writes(log) & protected
    data = f.read_bytes()
    assert all(data[i*B:(i+1)*B] == marked[i*B:(i+1)*B] for i in protected)


f.write_bytes(marked)
ref = call('prepare', *args, trace=0)
untouched(ref)
f.write_bytes(marked)
untouched(call('prepare', *args, *opt, trace=nth(ref, 1, 1), error='short write'))
s = status(1)
op = s['op']
assert s['copies'] == '1' and s['exclusions'] == '81'
assert re.findall(r'^reserve_range=(\S+)$', call('status'), re.M) == [f'{a}..{b}' for a, b in ranges]
for cmd in ['status', 'resume', 'cancel']:
    call(cmd, '--reserve-range=300..301', op=op if cmd != 'status' else None,
         error='requires prepare or convert')
untouched(call('resume', *opt, op=op, trace=0))
check_plan()
untouched(call('apply', *opt, op=op, trace=0))
assert status(4)['exclusions'] == '81'
untouched(call('rollback', *opt, op=op, trace=0))
clean(64)
for _, h, _ in frames():
    assert unpack_from('<I', h, 2620) == (81,)
    assert h[2640:3936] == b''.join(pack('<QQ', a, b) for a, b in ranges)
    publication(h)
f.write_bytes(marked)
untouched(call('convert', *args, trace=0))
untouched(call('commit', op=status(4)['op'], trace=0))
clean(512)
print('reserve-range: J and W relocated, 81 ranges, restart, mirror, rollback and commit OK')


# Grow enough to exercise the first MiB, a full 16 MiB batch and a short tail.
# Decode the physical order independently before losing the map to cleanup.
mirror.unlink()
f.write_bytes(small)
call('convert', '--ipg=5888', '--pause-before-commit', *opt)
op = status(4)['op']
verified, later = f.read_bytes(), mirror.read_bytes()
_, h, mapping = frames()[0]
streams = []
for i in range(u64(h, 136)):
    stream, offset, start, length = unpack_from('<4Q', mapping, 32*i)
    streams.extend(range(start, start+length))
assert 256+4096 < len(streams) < 256+2*4096 and len(set(streams)) == len(streams)
boundaries = [0, 256, 256+4096, len(streams)]
maps = [base+i for base in unpack_from('<QQ', h, 112) for i in range(u64(h, 128))]
log = call('commit', *opt, op=op, trace=0)
order = [int(x)//B for x in re.findall(r'audit_io (\d+) 4096 4096', log)]
assert order[2:2+len(streams)] == streams
assert nth(log, 6, 2) == 3+len(streams)
reference = f.read_bytes()
assert all(reference[i*B:(i+1)*B] == bytes(B) for i in streams+maps)


def erase_fault(at, fault, first=None):
    f.write_bytes(verified)
    mirror.write_bytes(later)
    settings = dict(env, LD_PRELOAD='/tmp/short-write.so', E4GR_AUDIT_AT='0')
    if fault == 'short':
        settings.update(E4GR_AUDIT_AT=str(at), E4GR_AUDIT_BYTES='512')
        message = b'short write: 512'
    elif fault in ('early', 'late'):
        settings.update(E4GR_AUDIT_SYNC_AFTER=str(at))
        if fault == 'late':
            settings.update(E4GR_AUDIT_SYNC_LATE='1')
        message = f'audit_sync_eio {at} late={int(fault == "late")}'.encode()
    else:
        settings.update(E4GR_AUDIT_READ_AFTER=str(at), E4GR_AUDIT_READ_EIO=str(fault))
        message = f'audit_read_eio {fault*B}'.encode()
    p = sp.run([exe, 'commit', '--image', f, '--isolated', '--op', op, *opt],
               env=settings, capture_output=True, timeout=60)
    assert p.returncode == 1 and message in p.stderr, (fault, at, p.stderr[-500:])
    assert [int(x)//B for x in re.findall(rb'audit_io (\d+) ', p.stderr)] == order[:at]
    s = status(6)
    assert s['copies'] == '2' and s['cleanup'] == '1'
    assert 'comparison=matched' in mirror_status()
    partial = bytearray(f.read_bytes())
    assert all(partial[i*B:(i+1)*B] == verified[i*B:(i+1)*B] for i in maps)
    if fault == 'early':
        # A failed barrier need not persist a prefix. Model arbitrary loss
        # within this batch after killing the writer.
        assert first is not None
        for i in streams[first:at-2:2]:
            partial[i*B:(i+1)*B] = b'X'*B
        f.write_bytes(partial)
    call('rollback', op=op, error='terminal decision')
    retry = call('resume', *opt, op=op, trace=0)
    assert [int(x)//B for x in re.findall(r'audit_io (\d+) ', retry)] == order[2:]
    assert f.read_bytes() == reference
    clean(5888)


for first, end in zip(boundaries, boundaries[1:]):
    at = 2+end
    for fault in ('early', 'late', 'short', streams[at-3]):
        erase_fault(at, fault, first)
    erase_fault(3+first, 'short')
# A read failure in the final sweep of an already verified batch.
erase_fault(2+len(streams), streams[0])
print(f'cleanup: {len(streams)} pages, short writes, both barrier outcomes, readback and final sweep, cold resume OK')
