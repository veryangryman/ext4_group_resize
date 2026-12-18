#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Optional scale test. Supply an older local release binary for paired runs.
set -eu
mode=memory
case "${1:-}" in
    --projection) mode=projection; shift ;;
    --scratch) mode=scratch; shift ;;
    --bootstrap) mode=bootstrap; shift ;;
esac
reference=
if [ "$#" -eq 1 ]; then reference=$(realpath -e "$1"); else test "$#" -eq 0; fi
cd "$(dirname "$0")/.."
exec bwrap --ro-bind / / --unshare-net --unshare-pid --proc /proc --dev /dev \
  --tmpfs /tmp --setenv CARGO_TARGET_DIR /tmp/target --setenv CARGO_HOME /tmp/cargo \
  --setenv CARGO_NET_OFFLINE true --setenv LC_ALL C \
  --setenv PATH "$PATH:/usr/sbin:/usr/bin:/bin" /bin/bash -seu -- "$reference" "$mode" <<'LAB'
cargo build --locked --release --offline
suite=$PWD/tests
cd /tmp
python3 -I - "$1" "$2" "$suite" <<'PY'
from pathlib import Path
import re
import resource
import subprocess as sp
import sys

current = '/tmp/target/release/ext4-group-analyze'
reference = sys.argv[1]
scratch = Path('scratch')
scratch.mkdir()


def run(exe, image, mode):
    args = [] if mode == 'bitmap' else [
        '--' + mode, '--index-dir', scratch, '--map-memory-mib=1']
    p = sp.run([exe, '--image', image, '--ipg=512', '--stats', *args],
               check=True, text=True, capture_output=True)
    stats = {k: int(v) for k, v in re.findall(r'(\w+)=(\d+)', p.stderr)}
    assert not list(scratch.iterdir())
    print(mode, Path(exe).parent.parent, stats, flush=True)
    lines = [s for s in p.stdout.splitlines() if not s.startswith('external_index=')]
    return lines, stats


def scratch_pair(image):
    def limits():
        resource.setrlimit(resource.RLIMIT_AS, (256 << 20, 256 << 20))

    def fields(text, tag):
        return [dict(kv.split('=', 1) for kv in line.split()[1:])
                for line in text.splitlines() if line.startswith(tag+' ')]

    def analyze(reserve):
        return sp.run([current, '--image', image, '--ipg=512', '--stats',
                       '--plan-journal', '--index-dir', scratch, '--map-memory-mib=1',
                       f'--scratch-blocks={reserve}'], preexec_fn=limits,
                      capture_output=True, text=True, check=True)

    requested = 0
    for expected in (26, 32):
        result = analyze(requested)
        assert not list(scratch.iterdir())
        info, = fields(result.stderr, 'scratch_estimate=run')
        print('scratch', info, flush=True)
        plans = fields(result.stdout, 'journal_plan')
        found = fields(result.stdout, 'journal_space=found')
        assert len(plans) == len(found) == 3
        assert {r['strategy'] for r in found} == {'anchor','preserve','separate'}
        assert all(int(r['scratch_blocks']) == requested for r in found)
        assert int(info['requested_blocks']) == requested
        assert int(info['merge_points']) == expected
        peak, = fields(result.stdout, 'external_index=anonymous')
        t = int(info['sort_pages_bound'])
        assert t * 4096 == int(peak['peak_index_bytes'])
        z = int(info['saved_pages'])
        sizes = {p['strategy']: 2 + max(t, int(p['one_copy_blocks'])) + z for p in plans}
        bound = max(sizes.values())
        print('candidate scratch', sizes, flush=True)
        assert int(info['scratch_bound_blocks']) == bound
        assert int(info['shortfall_blocks']) == max(0, bound-requested)
        if requested:
            assert bound == requested
        requested = bound

    auto = analyze('auto')
    assert not list(scratch.iterdir())
    assert auto.stdout == result.stdout
    assert fields(auto.stderr,'scratch_estimate=run') == [info]
    first, last = [dict(kv.split('=') for kv in line.split())
                   for line in auto.stderr.splitlines() if line.startswith('scratch_pass=')]
    assert (first['requested_blocks'],first['merge_points'])==('0','26')
    assert first['scratch_bound_blocks']==last['requested_blocks']==last['scratch_bound_blocks']==str(bound)
    assert last['merge_points']=='32'
    print('auto scratch: 26 -> 32 checkpoints, final report matches explicit size', flush=True)


def bootstrap(image):
    def estimate(ipg, policy, *extra):
        return sp.run([current, '--image', image, '--bootstrap-journal=auto',
                       f'--ipg={ipg}', f'--inode-policy={policy}', *extra],
                      capture_output=True, text=True)

    small = estimate(896, 'hybrid', '--map-memory-mib=1')
    assert small.returncode == 1 and 'bootstrap capacity:' in small.stderr, small.stderr
    assert ' kept_gaps=2048 ' in small.stderr and ' map_memory_mib=1 ' in small.stderr
    print('1 MiB 896:', small.stderr.strip(), flush=True)
    small = estimate(512, 'hybrid', '--map-memory-mib=1')
    assert small.returncode == 0, small.stderr
    header, bound = small.stdout.splitlines()[:2]
    print('1 MiB 512:', header, bound, flush=True)
    fields = dict(re.findall(r'(\w+)=(\d+)', bound))
    assert ' kept_gaps=2048 ' in header
    assert int(fields['table_read_blocks']) == groups*128-1
    assert int(fields['table_stale_blocks']) == 0
    assert int(fields['initial_copy_blocks'])-int(fields['copy_blocks']) == groups*32-2
    for ipg in (512, 896):
        for policy in ('hybrid', 'full'):
            result = estimate(ipg, policy)
            assert result.returncode == 0, result.stderr
            header, = (s for s in result.stdout.splitlines() if s.startswith('bootstrap=candidate '))
            fields = dict(re.findall(r'(\w+)=(\d+)', header))
            assert int(fields['map_memory_mib']) == 64
            assert int(fields['kept_gaps']) > 2048
            assert int(fields['reserved_blocks']) > 322119680
            assert 'initial_copy_blocks=' not in result.stdout
            assert f'bootstrap_bound=write_set ipg={ipg} policy={policy} ' in result.stdout
            print(ipg, policy, header, flush=True)
    print('peak child RSS KiB (including mkfs)', resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss)


suite_mode = sys.argv[2]
for blocks in ([131094 * 32768, 64455865210] if suite_mode == 'memory' else [64455865210]):
    groups = (blocks + 32767) // 32768
    image = Path(f'{groups}.img')
    with image.open('xb') as f:
        f.truncate(blocks * 4096)
    sp.run(['mkfs.ext4', '-q', '-b', '4096', '-g', '32768', '-G', '16',
            '-I', '256', '-N', str(groups * 2048), '-J', 'size=128',
            '-O', 'meta_bg,^resize_inode,^orphan_file',
            '-E', 'lazy_itable_init=1,lazy_journal_init=1,nodiscard', image], check=True)
    if suite_mode == 'bootstrap':
        # Match the grid origin on a partition longer than ext4.
        with image.open('r+b') as f:
            f.truncate(75198509434 * 4096)
    image.chmod(0o444)
    before = image.stat()
    print('groups', groups, 'allocated bytes', before.st_blocks * 512)
    if suite_mode == 'bootstrap':
        assert not reference
        bootstrap(image)
        assert before.st_ctime_ns == image.stat().st_ctime_ns
        continue
    if suite_mode == 'scratch':
        assert not reference
        scratch_pair(image)
        assert before.st_ctime_ns == image.stat().st_ctime_ns
        continue
    if suite_mode == 'projection':
        sp.run([sys.executable, '-I', Path(sys.argv[3]) / 'projection-io.py',
                current, image, scratch, reference], check=True)
        assert before.st_ctime_ns == image.stat().st_ctime_ns
        continue
    for mode in ('bitmap', 'inventory', 'plan-tables', 'plan-inodes'):
        if reference:
            expected, _ = run(reference, image, mode)
        lines, stats = run(current, image, mode)
        if reference:
            assert lines == expected, mode
        assert any(f' groups={groups} ' in s for s in lines)
        assert any(f'original_ipg=2048 inodes={2048 * groups} used=11 ' in s for s in lines)
        if mode.startswith('plan'):
            plans = [s for s in lines if s.startswith('placement=found ')]
            assert len(plans) == 3
            assert f' reused={groups * 32} allocate=0 release={groups * 96} ' in plans[0]
        if mode == 'bitmap':
            assert 0 < stats['range_index_bytes'] < groups * 8
        else:
            assert stats['range_index_bytes'] == 0
        # This almost empty image is dominated by libext2fs's 64-byte GDT.
        gdt_kib = (groups + 63) // 64 * 4
        assert 0 < stats['peak_rss_kib'] < gdt_kib + 24 * 1024, stats
    assert before.st_ctime_ns == image.stat().st_ctime_ns
    print('group memory OK', groups)
PY
LAB
