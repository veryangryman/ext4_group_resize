#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Scaled mixed-GDT lifecycle. Only synthetic sparse files in a private tmpfs.
set -eu
cd "$(dirname "$0")/.."
exec bwrap --ro-bind / / --unshare-net --unshare-pid --proc /proc --dev /dev \
    --tmpfs /tmp --setenv CARGO_TARGET_DIR /tmp/target --setenv CARGO_HOME /tmp/cargo \
    --setenv CARGO_NET_OFFLINE true --setenv LC_ALL C \
    --setenv PATH "$PATH:/usr/sbin:/usr/bin:/bin" /bin/bash -seu <<'LAB'
set -o pipefail
cargo build --locked --offline --features device --release
cost=$PWD/tests/index-cost.py
# Keep the old scripts as an independent reference for the report preset.
cp tools/archive-report.py tests/index-cost.py /tmp/target/release/
cd /tmp
img=source.img
truncate -s $(((72*32768-3206)*4096)) "$img"
mkfs.ext4 -q -b 4096 -I 256 -g 32768 -G 16 -N 147456 -J size=16 -O meta_bg,^resize_inode,^orphan_file,^metadata_csum_seed -E lazy_itable_init=1,lazy_journal_init=1,nodiscard "$img"
printf 'set_super_value first_meta_bg 1\n' | debugfs -w -f - "$img"
e2fsck -fy "$img" >repair.log 2>&1 || test "$?" = 1
tune2fs -L mixed "$img"
# Seed the older GDT copies after creating the mixed geometry.
python3 -I - <<'PY'
with open('source.img','r+b') as f:
    f.seek(4096)
    primary=f.read(4096)
    for g in (1,3,5,7,9,25,27,49):
        f.seek((g*32768+1)*4096)
        f.write(primary)
PY
printf 'independent mixed layout test\n' > payload
# Force one inode above both destination limits, then release the dummy range.
{
    for g in $(seq 1 68); do echo "set_bg $g flags 4"; done
    printf 'seti <12> 140000\nwrite payload /record\nln /record /alias\nsif /record links_count 2\nfreei <12> 140000\nstat /record\n'
} | debugfs -w -f - "$img" >create.log
e2fsck -fy "$img" >populated.log 2>&1 || test "$?" = 1
tune2fs -L archive "$img"
python3 -I - "$cost" <<'PY'
from pathlib import Path
import re
import runpy
import subprocess as sp
import sys

assert __debug__ and Path.cwd() == Path('/tmp')
estimate = runpy.run_path(sys.argv[1])['estimate']
assert estimate(0, 0, 0, 147456, 36864, 65536) == (0, 0, 0, 0)
assert estimate(8192, 1, 16384, 147456, 36864, 65536)[:3] == (212, 1, 1)
assert estimate(8193, 1, 16385, 147456, 36864, 65536)[:3] == (213, 2, 2)
assert estimate(8193, 1, 16385, 147456, 36864, 65544)[:3] == (213, 1, 1)
assert estimate(2182212, 2182212, 0, 4028491776, 1007122944, 12 << 30)[:3] == (47441, 1, 1)
B = 4096
source = Path('source.img')
live = Path('live.img')
tool = 'target/release/ext4-group-convert'
analyze = 'target/release/ext4-group-analyze'
n0, n1 = 72*32768-3206, 84*32768-5000


def run(*args, data=None):
    p = sp.run(args, input=data, capture_output=True, timeout=120)
    assert p.returncode == 0, (args[:4], p.stdout[-600:], p.stderr[-600:])
    return p.stdout.decode()


def fields(path):
    return dict(re.findall(r'^([^:\n]+):\s+(.+)$', run('dumpe2fs', '-h', path), re.M))


original = fields(source)
features = set('has_journal ext_attr dir_index filetype meta_bg extent 64bit flex_bg '
               'sparse_super large_file huge_file dir_nlink extra_isize metadata_csum'.split())


def check(path, ipg, blocks):
    run('e2fsck', '-fn', path)
    h = fields(path)
    assert set(h['Filesystem features'].split()) == features
    assert h['Filesystem UUID'] == original['Filesystem UUID']
    for key, value in [('Block count', blocks), ('Block size', B), ('Blocks per group', 32768),
                       ('First meta block group', 1), ('Flex block group size', 16),
                       ('Inodes per group', ipg), ('Inode size', 256),
                       ('Inode count', ((blocks+32767)//32768)*ipg)]:
        assert int(h[key]) == value, (key, h[key], value)
    inode = set()
    for name in ('/record', '/alias'):
        assert run('debugfs', '-R', 'cat '+name, path) == Path('payload').read_text()
        info = run('debugfs', '-R', 'stat '+name, path)
        assert 'Links: 2 ' in info
        inode.add(int(re.search(r'Inode: (\d+)', info)[1]))
    assert len(inode) == 1
    return inode.pop()


assert check(source, 2048, n0) == 140012
Path('scratch').mkdir(mode=0o700)
external = run(analyze, '--image', source, '--ipg', '512,896', '--inode-policy=full',
               '--index-dir', 'scratch', '--write-set', '--memory-gib', '16', '--stats')
combined = run('python3', '-I', sys.argv[1], data=external.encode()).splitlines()
assert run(analyze, '--index-cost', '-', data=external.encode()).splitlines() == combined
stamp = source.stat().st_ctime_ns
for mode in ([], ['--geometry-only']):
    reports = []
    for command in (['python3', '-I', 'target/release/archive-report.py'], [analyze]):
        args = ['--image', source, '--work-dir', 'scratch', '--memory-gib', '16', *mode]
        directory = Path(run(*command, *args).splitlines()[0].split()[-1])
        assert directory.stat().st_mode & 0o777 == 0o700
        assert {f.name for f in directory.iterdir()} == {'summary.txt', 'report.txt', 'stats.txt'}
        assert all(f.stat().st_mode & 0o777 == 0o600 for f in directory.iterdir())
        assert (directory / 'stats.txt').stat().st_size > 0
        reports.append([(directory / name).read_bytes() for name in ('report.txt', 'summary.txt')])
    assert reports[0] == reports[1]
    if not mode:
        result = run(analyze, '--index-cost', directory / 'report.txt', '--memory-gib', '32')
        assert result == run('python3', '-I', sys.argv[1], '--memory-gib', '32', data=reports[0][0])
assert source.stat().st_ctime_ns == stamp
Path('broken.img').write_bytes(bytes(4096))
failed = sp.run([analyze, '--image', 'broken.img', '--work-dir', 'scratch'], capture_output=True)
assert failed.returncode != 0
partial = Path(failed.stdout.decode().splitlines()[0].split()[-1])
assert {f.name for f in partial.iterdir()} == {'report.partial', 'stats.txt'}
assert 'analysis failed' in (partial / 'stats.txt').read_text()
print('Native archive reports match the reference')
for ipg in (512, 896):
    for mode in ('hybrid', 'full'):
        run('cp', '--sparse=always', source, live)
        run('truncate', '-s', str(n1*B), live)
        target = ['--image', live]
        policy = ['--ipg', str(ipg), '--inode-policy', mode]
        stamp = live.stat().st_ctime_ns
        for budget in (16, 32):
            report = run(analyze, *target, *policy, '--write-set', '--memory-gib', str(budget))
            assert 'first_meta_bg=1' in report and 'last_group_blocks=29562' in report
            assert f'write_set=verified ipg={ipg} strategy=anchor policy={mode}' in report
            assert 'backup_gdt_blocks=9' in report
            estimates = run('python3', '-I', sys.argv[1], '--memory-gib', str(budget), data=report.encode())
            key = f'ipg={ipg} strategy=anchor policy={mode} '
            cost = next(dict(x.split('=') for x in line.split())
                        for line in estimates.splitlines() if line.startswith(key))
            if budget == 16:
                predicted = cost
            assert predicted == cost
            assert any(line.startswith(key) and dict(x.split('=') for x in line.split()) == cost
                       for line in combined)
        report = run(analyze, *target, *policy, '--bootstrap-journal=auto')
        assert 'bootstrap=candidate' in report and 'target=unchecked' in report
        assert live.stat().st_ctime_ns == stamp

        opts = [*target, '--isolated', '--memory-gib=16', '--progress=off']
        start = run(tool, 'prepare', *opts, *policy, '--pause-before-commit', '--verify-data=full')
        op = re.search(r'^operation op=(\w+)', start, re.M)[1]
        opts += ['--op', op]
        assert 'phase=2 ' in run(tool, 'status', *target)
        applied = run(tool, 'apply', *opts)
        assert 'phase=4 ' in run(tool, 'status', *target)
        index = next(line for line in applied.splitlines() if line.startswith('index_check '))
        actual = dict(x.split('=') for x in index.split()[1:])
        assert int(actual['pairs']) >= 1
        for field in ('pages', 'redo', 'undo', 'pairs', 'pair_passes'):
            assert actual[field] == predicted[field], field
        assert f"target_validation rows={actual['redo']} passes={predicted['target_passes']} " in applied
        assert f"structural_passes={predicted['structural_passes']}" in applied
        assert f"structural_passes={predicted['staged_passes']}" in start
        overlay = re.search(r'overlay_check .*? bytes=(\d+) journal_bytes=\d+ inode_bytes=(\d+)', applied)
        moves = re.search(r'object_check .*? pair_bytes=(\d+)', applied)
        assert sum(map(int, (*overlay.groups(), moves[1]))) >= int(predicted['overlay_min_bytes'])
        run('cp', '--sparse=always', live, 'verified.img')
        run(tool, 'rollback', *opts)
        assert 'journal=not_found' in run(tool, 'status', *target)
        assert check(live, 2048, n0) == 140012
        # Restore the paused bytes on the same test inode for the other branch.
        run('cp', '--sparse=always', 'verified.img', live)
        run(tool, 'commit', *opts)
        assert 'journal=not_found' in run(tool, 'status', *target)
        ino = check(live, ipg, n0)
        assert ino <= ipg*72
        for size in (n1, 2*n1):
            run('truncate', '-s', str(size*B), live)
            run('resize2fs', live)
            assert check(live, ipg, size) == ino
        print(f"ipg={ipg} policy={mode} redo={actual['redo']} undo={actual['undo']} pairs={actual['pairs']} "
              f'inode={ino} rollback=ok commit=ok growth=72,84,168', flush=True)
PY
LAB
