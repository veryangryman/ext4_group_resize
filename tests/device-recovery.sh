#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Exercise device CLI recovery without exposing any host block devices.
set -eu
cd "$(dirname "$0")/.."
exec bwrap --ro-bind / / --unshare-net --unshare-pid --proc /proc --dev /dev \
    --tmpfs /tmp --setenv CARGO_TARGET_DIR /tmp/target --setenv CARGO_HOME /tmp/cargo \
    --setenv CARGO_NET_OFFLINE true --setenv LC_ALL C \
    --setenv PATH "$PATH:/usr/sbin:/usr/bin:/bin" /bin/bash -seu <<'LAB'
cp -r Cargo.toml Cargo.lock src native build.rs /tmp/
cc -std=gnu11 -Wall -Wextra -Werror -shared -fPIC tests/short-write.c -o /tmp/hook.so
cd /tmp
# Replace sysfs and ioctl observations in the disposable build only.
# Keep selection, binding, UUID checks, direct reader and replay intact.
python3 -I - <<'PY'
from pathlib import Path
p = Path('src/device.rs')
s = p.read_text()
a = s.index('        let extent = range::inspect')
b = s.index('        Ok(Identity {', a)
s = s[:a] + """
        assert!(m.is_file() && path == Path::new("live.img"));
        let _ = write;
        let start = if std::env::var_os("MOVE").is_some() { 8192 } else { 4096 };
        // Model sectors beyond the last addressable page in both probes.
        let tail = if std::env::var_os("TAIL").is_some() { 512 } else { 0 };
        let extent = range::Extent {
            node: path.into(), parent: "test".into(), bytes: start..start + m.len() + tail,
        };
        let seq = 7;
        let wwid = std::env::var("TEST_WWID").unwrap_or_else(|_| "test-volume".into());
""" + s[b:]
p.write_text(s.replace('ffi::device_geometry(file)?',
    '(file.metadata().unwrap().len() + 512*u64::from(std::env::var_os("TAIL").is_some()), 7, 512)'))
p = Path('src/journal/v5/block_io.rs')
p.write_text(p.read_text().replace('if locked.is_file() {', 'if locked.is_file() && self.claim.is_none() {'))
PY
RUSTFLAGS="-A dead_code -A unused_imports" cargo build --offline --locked --features device --release
python3 -I - <<'PY'
import os
from hashlib import sha256
from pathlib import Path
import re
import subprocess as sp
from struct import unpack_from

assert __debug__
tool = 'target/release/ext4-group-convert'
image = Path('live.img')
uuid = '01234567-89ab-cdef-8123-0123456789ab'
other = '22222222-2222-4222-8222-222222222222'
part = '01234567-03'
B = 4096


def run(*args):
    return sp.run(args, capture_output=True, timeout=30, check=True).stdout


def call(cmd, *args, expect=uuid, partition=part, fail=None, cut=0, usage=False, **env):
    argv = [tool, cmd, '--device', image, '--expect-uuid', expect, '--expect-partuuid', partition, *args]
    if cmd != 'status':
        argv.append('--isolated')
    settings = dict(os.environ, LD_PRELOAD='/tmp/hook.so', E4GR_AUDIT_AT=str(cut),
                    E4GR_AUDIT_BYTES='512', **env)
    check = cmd in ('status', 'check-boundary') or (fail and not cut) or '--dry-run' in args
    if check:
        before = image.read_bytes()
    p = sp.run(argv, env=settings, capture_output=True, text=True, timeout=90)
    log = p.stdout + p.stderr
    assert (p.returncode == (2 if usage else 1) and fail in log if fail else not p.returncode), (argv, log[-1200:])
    if check:
        assert 'audit_io ' not in log and image.read_bytes() == before
    if cut:
        assert log.count('audit_io ') == cut and '4096 512 ' in log
    return log


def writes(log):
    return [int(n) for n in re.findall(r'^audit_io (\d+) 4096 4096 ', log, re.M)]


def patch(offset, value):
    with image.open('r+b') as f:
        f.seek(offset)
        f.write(value)


def clean(ipg):
    assert 'journal=not_found' in call('status')
    assert unpack_from('<I', image.read_bytes(), 1064) == (ipg,)
    run('e2fsck', '-fn', image)
    for name in ['/a', '/b']:
        assert run('debugfs', '-R', 'cat '+name, image) == b'payload'
    assert run('debugfs', '-R', 'stat /a', image) == run('debugfs', '-R', 'stat /b', image)


for identity in (other, uuid):
    with image.open('wb') as f:
        f.truncate(31 << 20)
    run('mkfs.ext4', '-F', '-q', '-b', '4096', '-I', '256', '-g', '2048', '-N', '2048',
        '-U', identity, '-O', 'meta_bg,^resize_inode,^orphan_file,^metadata_csum_seed', image)
    if identity == other:
        foreign = image.read_bytes()[:B]
Path('payload').write_bytes(b'payload')
Path('create').write_text('write payload /a\nln /a /b\nset_inode_field /a links_count 2\n')
run('debugfs', '-w', '-f', 'create', image)
clean(512)
original = image.read_bytes()
call('status', expect=other, fail='no verified header')
call('status', E4GR_AUDIT_READ_EIO='0', fail='unreadable block 0 and no verified header')
for cmd in ['prepare', 'convert']:
    call(cmd, '--ipg=64', expect=other, fail='filesystem UUID mismatch')
mirror = ['--journal-mirror', 'external.journal']
call('prepare', '--ipg=64', '--pause-before-commit', *mirror)
op = ['--op', re.search(r'status op=(\w+)', call('status'))[1]]
prepared = image.read_bytes()
patch(1128, bytes(16))
assert 'recovery=blocked' in call('status')
call('apply', *op, fail='outside interrupted batch')
image.write_bytes(prepared)
log = call('apply', *op)
forward = writes(log)
confirmed = int(re.search(r'^audit_io (\d+) 4096 4096 0 0 0$', log, re.M)[1])
assert confirmed > 0
verified = image.read_bytes()
patch(1128, bytes(16))
call('commit', *op, fail='outside interrupted batch')
image.write_bytes(verified)
backward = writes(call('rollback', *op))
clean(512)

image.write_bytes(prepared)
log = call('apply', *op, *mirror, cut=forward.index(0)+1, fail='short write')
assert 'audit_io 0 4096 512 ' in log
patch(1128, bytes(16))
torn = image.read_bytes()
status = call('status')
assert 'primary_uuid=mismatch' in status and 'recovery=preflight_required' in status
assert 'phase=3' in status and 'control_ok=true' in status
for cmd in ['status', 'resume']:
    args = [] if cmd == 'status' else op
    call(cmd, *args, expect=other, fail='journal UUID mismatch')
    call(cmd, *args, partition='01234567-04', fail='target mismatch')
    call(cmd, *args, TEST_WWID='other', fail='target mismatch')
    call(cmd, *args, MOVE='1', fail='target mismatch')
call('resume', '--op', '0'*32, fail='wrong operation')
call('resume', *op, '--command-id', '0'*32, fail='stale command')
eio = {'E4GR_AUDIT_READ_EIO': '0'}
log = call('status', **eio)
assert 'primary_uuid=unreadable' in log and 'recovery=blocked' in log and 'phase=3' in log
for cmd in ['resume', 'rollback']:
    call(cmd, *op, **eio, fail='unreadable block 0')
call('repair-journal', *op, *mirror, '--dry-run', **eio, fail='unreadable block 0')
call('repair-journal', *op, *mirror, '--dry-run')
headers = [i for i in range(0, len(torn), B) if torn.startswith(b'E4GRJNL5', i)]
assert len(headers) == 4
control = unpack_from('<Q', torn, headers[0] + 272)[0] * B
patch(control, bytes([torn[control] ^ 1]))
assert 'control_ok=false' in call('status')
call('resume', *op, fail='projection control mismatch')
image.write_bytes(torn)
for pos in headers:
    patch(pos + B - 1, bytes([torn[pos + B - 1] ^ 1]))
call('status', fail='no verified header')
call('resume', *op, fail='no verified header')
image.write_bytes(torn)
patch(0, foreign)
assert 'primary_uuid=conflict' in call('status')
call('resume', *op, fail='conflicting filesystem UUID')
call('rollback', *op, fail='conflicting filesystem UUID')
image.write_bytes(torn)
patch(confirmed, bytes([torn[confirmed] ^ 1]))
call('resume', *op, fail='confirmed prefix mismatch')
image.write_bytes(torn)
call('resume', *op, *mirror)
assert 'phase=4' in call('status')
log = call('commit', *op, *mirror)
clean(64)
receipt = re.search(r'boundary=finish .* receipt=(\S+)', log)[1]
args = ['check-boundary', *op, '--receipt', receipt, *mirror]
assert 'fixed=zero' in call(*args)
call(*args, expect=other, fail='journal UUID mismatch')
call(*args, MOVE='1', fail='target mismatch')
call(*args, TEST_WWID='different', fail='target mismatch')
call(*args, E4GR_AUDIT_READ_EIO=str(headers[0]//B), fail='read block')
image.write_bytes(torn)
patch(0, bytes(B))
call('rollback', *op, cut=3, fail='short write')
status = call('status')
assert 'phase=5' in status and 'progress=0' in status and 'recovery=preflight_required' in status
call('resume', *op)
clean(512)
image.write_bytes(verified)
log = call('rollback', *op, cut=backward.index(0)+1, fail='short write')
assert 'audit_io 0 4096 512 ' in log
patch(0, bytes(B))
assert 'phase=5' in call('status')
log = call('resume', *op)
clean(512)
receipt = re.search(r'boundary=finish .* receipt=(\S+)', log)[1]
assert 'fixed=zero' in call('check-boundary', *op, '--receipt', receipt)
call('check-boundary', *op, '--receipt', receipt, *mirror, fail='receipt and mirror differ')
print('device simulation: UUID, binding, EIO, interrupted apply and rollback OK')


def inspect(**env):
    log = call('status', '--inspect-binding', **env)
    fields = dict(re.findall(r'\b(\w+)=([^ \n]+)', log))
    assert fields['control_ok'] == 'true' and fields['freshness'] == 'unproven'
    return fields


def transfer(s, copy=False):
    return ['adopt-copy' if copy else 'rebind', '--confirm-copy' if copy else '--confirm-same',
            '--op', s['op'], '--command-id', s['command'], '--seq', s['seq'], '--hash', s['hash'],
            '--observed', s['observed'], '--length', s['observed_length'], '--offset', s['observed_offset']]


new = dict(TEST_WWID='next-volume', partition='11111111-08')
copy = dict(new, MOVE='1')
image.write_bytes(prepared)
call('status', **new, fail='target mismatch')
call('status', '--inspect-binding', expect=other, **new, fail='journal UUID mismatch')
call('resume', *op, **new, fail='target mismatch')
s = inspect(**new)
assert s['device_binding'] == 'different' and s['saved_tail_bytes'] == '0'
assert s['observed_offset'] == s['offset'] == '4096'
args = transfer(s)
call(*args[:-2], **new, fail='missing --offset', usage=True)
call(*args[:1], *args[2:], **new, fail='missing origin confirmation', usage=True)
call(*args, **copy, fail='unexpected target')
call(*args, **new, TAIL='1', fail='device tail mismatch')
call(*args, **new, **eio, fail='unreadable block 0')
call(*args, '--journal-mirror', 'missing', **new, fail='journal mirror:')
call(*transfer(inspect()), fail='unchanged identity')
call(*transfer(inspect(**copy)), **copy, fail='rebind changes offset')
for key, error in [('seq', 'stale header'), ('hash', 'stale header'),
                   ('observed', 'unexpected target'), ('observed_length', 'unexpected target'),
                   ('observed_offset', 'unexpected target'), ('command', 'stale command ID')]:
    call(*transfer(dict(s, **{key: '0'*len(s[key])})), **new, fail=error)
patch(control, bytes([prepared[control] ^ 1]))
call(*args, **new, fail='projection control mismatch')
image.write_bytes(prepared)

# Interrupt the second header publication. The surviving newer singleton
# already has its own command ID and can only complete that transition.
call(*args, **new, cut=2, fail='short write')
pending = inspect(**new)
assert pending['pending'] == 'true' and pending['command'] != s['command']
assert pending['op'] == s['op'] and pending['copies'] == '1'
cid = ['--command-id', pending['command']]
call('resume', *op, *cid, **new, fail='binding incomplete')
call(*args, **new, fail='stale command ID')
call(*transfer(pending, True), **new, fail='different pending binding')
log = call(*transfer(pending), **new)
assert len(writes(log)) == 1 and 'stopped=true' in log
bound = inspect(**new)
assert bound['pending'] == 'false' and bound['command'] == pending['command']
assert bound['phase'] == '2' and bound['progress'] == s['progress']
call('rollback', *op, **new, fail='stale command ID')
call('rollback', *op, *cid, **new)
clean(512)

# Adopt a copy with a different partition offset while the last forward
# batch is torn. Only the journal headers may change during the transfer.
image.write_bytes(torn)
s = inspect(**copy)
assert s['observed_offset'] == '8192' and s['offset'] == '4096'
log = call(*transfer(s, True), **copy)
assert 'stopped=true' in log and len(writes(log)) == 2 and set(writes(log)) <= set(headers)
bound = inspect(**copy)
assert bound['phase'] == '3' and bound['progress'] == s['progress']
assert bound['op'] == s['op'] and bound['command'] != s['command']
call('resume', *op, **copy, fail='stale command ID')
call('rollback', *op, '--command-id', bound['command'], **copy)
clean(512)
print('device simulation: pending rebind, stale IDs and isolated copy at new offset OK')

# Simulate a legacy device header by restoring the reserved zero field
# and the corresponding checksum. The initial parameter hash is identical.
image.write_bytes(original)
legacy_mirror = ['--journal-mirror', 'transfer.journal']
call('prepare', '--ipg=64', TAIL='1')
saved = image.read_bytes()
prior = inspect(TAIL='1')
assert prior['saved_tail_bytes'] == '512'
assert int(prior['observed_length']) == len(saved) + 512
call('status', '--inspect-binding', fail='device tail mismatch')
legacy = bytearray(saved)
for pos in range(0, len(saved), B):
    if saved.startswith(b'E4GRJNL5', pos):
        assert unpack_from('<I', saved, pos+2476)[0] == 513
        legacy[pos+2476:pos+2480] = bytes(4)
        legacy[pos+4064:pos+B] = sha256(legacy[pos:pos+4064]).digest()
image.write_bytes(legacy)
assert 'device_binding=matched' in call('status', TAIL='1')
# Presenting the same bytes as a regular image must not skip the legacy proof.
image_args = ['--image', image]
status = run(tool, 'status', *image_args).decode()
fields = dict(re.findall(r'\b(\w+)=([^ \n]+)', status))
p = sp.run([tool, *transfer(fields, True)[:-2], *image_args, '--isolated'],
           capture_output=True, timeout=30)
assert p.returncode == 1 and b'image transfer requires an image binding' in p.stderr
assert image.read_bytes() == legacy
old = ['--previous-wwid', 'test-volume', '--previous-partuuid', part]
call(*transfer(inspect(**new)), *old, **new, fail='previous device identity or length mismatch')
legacy_target = dict(new, TAIL='1')
s = inspect(**legacy_target)
assert s['saved_tail_bytes'] == 'unknown'
args = transfer(s)
call(*args, **legacy_target, fail='requires --previous-wwid')
for wrong in (old[:2], old[:-1]+['01234567-04'], [old[0], 'wrong', *old[2:]]):
    call(*args, *wrong, **legacy_target, fail='previous device identity or length mismatch')
log = call(*args, *old, **legacy_target)
assert 'stopped=true' in log and len(writes(log)) == 2
bound = inspect(**legacy_target)
assert bound['saved_tail_bytes'] == '512'
call('rollback', '--op', bound['op'], '--command-id', bound['command'], **legacy_target)
clean(512)

# A contemporary non-aligned partition and its mirror move together.
image.write_bytes(original)
call('prepare', '--ipg=64', *legacy_mirror, TAIL='1')
s = inspect(**legacy_target)
call(*transfer(s), *legacy_mirror, **legacy_target)
bound = inspect(**legacy_target)
assert 'comparison=matched' in call('status', *legacy_mirror, **legacy_target)
call('rollback', '--op', bound['op'], '--command-id', bound['command'], *legacy_mirror, **legacy_target)
clean(512)
print('device simulation: exact 512-byte tail, legacy proof, upgrade and mirror OK')
PY
LAB
