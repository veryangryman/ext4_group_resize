#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Force wide planning only in the creator. Recovery uses a normal release.
set -eu
cd "$(dirname "$0")/.."
exec bwrap --ro-bind / / --unshare-net --unshare-pid --proc /proc --dev /dev \
    --tmpfs /tmp --setenv CARGO_TARGET_DIR /tmp/target --setenv CARGO_HOME /tmp/cargo \
    --setenv CARGO_NET_OFFLINE true --setenv LC_ALL C \
    --setenv PATH "$PATH:/usr/sbin:/usr/bin:/bin" /bin/bash -seu <<'LAB'
cargo build --release --offline --locked --features converter
mkdir /tmp/variant
cp -r Cargo.toml Cargo.lock src native build.rs /tmp/variant/
cc -std=gnu11 -Wall -Wextra -Werror -shared -fPIC tests/short-write.c -o /tmp/hook.so
cd /tmp
sed -i 's/^const LEGACY_ROW_MAX: u64 = u32::MAX as u64;/const LEGACY_ROW_MAX: u64 = 1;/' \
    variant/src/journal/bootstrap/sizing.rs
cargo build --offline --locked --features converter --release \
    --manifest-path variant/Cargo.toml --target-dir variant/target
truncate -s 10000M live.img
mkfs.ext4 -q -b 4096 -I 256 -g 256 -G 16 -N 160000 -J size=4 \
    -O meta_bg,^resize_inode,^orphan_file,^metadata_csum_seed \
    -E lazy_itable_init=1,lazy_journal_init=1,nodiscard live.img
printf 'write /dev/null /payload\nlink /payload /alias\nsif /payload links_count 2\n' | debugfs -w -f - live.img
e2fsck -fn live.img
python3 -I - <<'PY'
import os
import re
import subprocess as sp

assert __debug__
tool = 'target/release/ext4-group-convert'
variant = 'variant/' + tool


def run(*args, cut=None):
    env = os.environ.copy()
    if cut is not None:
        env.update(E4GR_AUDIT_AT=str(cut), E4GR_AUDIT_BYTES='512', LD_PRELOAD='/tmp/hook.so')
    p = sp.run([*args, '--image', 'live.img'], env=env, capture_output=True, text=True, timeout=120)
    if cut:
        assert p.returncode == 1 and 'short write' in p.stderr, p.stderr[-500:]
    else:
        assert not p.returncode, (p.stderr[-500:], p.stdout[-500:])
    return p.stdout, p.stderr


def status():
    report = run(tool, 'status')[0]
    assert 'merge_count_bits=64' in report
    return re.search(r'op=([0-9a-f]{32}) ', report)[1], report


options = ['--ipg=64', '--map-memory-mib=1']
analyzer = 'variant/target/release/ext4-group-analyze'
estimate = run(analyzer, '--bootstrap-journal=auto', *options)[0]
assert 'expected_refs=7 refs_bound=7 merge_count_bits=64' in estimate
args = [variant, 'prepare', '--isolated', *options, '--pause-before-commit']
out, log = run(*args, cut=0)
assert 'paused PREPARED' in out and 'merge_point=' in out
# Find the second header write of the first merge after the initial pair.
lines = [line for line in log.splitlines() if line.startswith('audit_io ')]
at = [i for i, line in enumerate(lines, 1) if line.split()[4] == '1'][3]
op, _ = status()
run(tool, 'rollback', '--isolated', '--op', op)
run(*args, cut=at)
op, report = status()
assert all(x in report for x in ['phase=1 ', 'progress=1 ', 'copies=1 ']), report
restart = ['--isolated', '--op', op]
log = run(tool, 'resume', *restart)[0]
assert 'restored_streams=1 ' in log and 'paused PREPARED' in log, log[-1100:]
assert 'paused VERIFIED' in run(tool, 'apply', *restart)[0]
run(tool, 'rollback', *restart)
assert 'journal=not_found' in run(tool, 'status')[0]
print('64-bit checkpoint: one live slot, cold resume, apply and rollback OK')
PY
e2fsck -fn live.img
LAB
