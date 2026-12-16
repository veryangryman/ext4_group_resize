# SPDX-License-Identifier: GPL-2.0-only
"""End-to-end conversion of a populated ext4 in live-inodes.sh's private tmpfs."""
from array import array
from collections import Counter
import json
import os
from pathlib import Path
import re
from struct import unpack_from
import subprocess as sp
import sys

assert __debug__ and Path.cwd() == Path('/tmp')
tool = Path('/tmp/target/release/ext4-group-convert')
image = Path('live.img')
branches, endings = {
    'small': (2, ('rollback', 'commit')),
    'medium': (64, ('rollback',)),
    'medium-commit': (64, ('commit',)),
    'large': (128, ('commit',)),
    'xlarge': (256, ('commit',)),
}[sys.argv[1]]
policy = sys.argv[2]
assert policy in ('hybrid', 'full')
groups = branches*32 + 16
used = 11 + 16385*branches
B = 4096
zeros = bytes(B)

if branches == 256:
    required = 24 if policy == 'hybrid' else 29
    fs = os.statvfs('/tmp')
    available = int(re.search(r'MemAvailable:\s+(\d+)', Path('/proc/meminfo').read_text())[1])
    if min(fs.f_bavail * fs.f_frsize, available * 1024) < required * 2**30:
        sys.exit(f'xlarge {policy} requires {required} GiB free in tmpfs and MemAvailable')


def inspect(ipg, original=None, restored=False, path=image):
    # Read the tree from disk, independent of the converter and its inode map.
    # All directories in our fixture except lost+found fit in one block.
    sp.run(['e2fsck', '-fn', path], check=True)
    layout = sp.check_output(['dumpe2fs', '-g', path], text=True)
    tables = [int(line.split(':')[-1]) for line in layout.splitlines()
              if line and line[0].isdigit()]
    assert len(tables) == groups
    moved = 0
    seen = bytearray(groups*ipg+1)
    addresses = array('Q')
    names = [f'f{k:03}'.encode() for k in range(127)]
    aliases, first = {}, {}
    with path.open('rb', buffering=0) as f:
        fd = f.fileno()
        sb = os.pread(fd, 1024, 1024)
        assert unpack_from('<I', sb, 40)[0] == ipg
        assert unpack_from('<I', sb)[0] == groups*ipg
        assert unpack_from('<I', sb, 16)[0] == groups*ipg-used

        def inode(n, old, isdir, links):
            nonlocal moved
            assert 1 <= n <= groups*ipg and not seen[n], (n, old)
            seen[n] = 1
            moved += n != old
            if original is None or restored:
                assert n == old
            group, idx = divmod(n-1, ipg)
            raw = os.pread(fd, 256, tables[group]*B+idx*256)
            assert unpack_from('<H', raw)[0] >> 12 == (4 if isdir else 8)
            assert unpack_from('<H', raw, 26)[0] == links
            assert unpack_from('<I', raw, 4)[0] == B and not unpack_from('<I', raw, 108)[0]
            assert unpack_from('<I', raw, 32)[0] & 0x80000
            assert unpack_from('<4H', raw, 40) == (0xf30a, 1, 4, 0)
            logical, length, high, low = unpack_from('<IHHI', raw, 52)
            assert logical == 0 and length == 1
            block = (high << 32) + low
            addresses.append(block)
            if original is not None:
                assert original[len(addresses)-1] == block, (old, n, block)
            return os.pread(fd, B, block*B)

        def directory(n, old, parent, links):
            data = inode(n, old, True, links)
            entries, offset = {}, 0
            while offset < B:
                child, size, length, kind = unpack_from('<IHBB', data, offset)
                assert size % 4 == 0 and 8+length <= size <= B-offset
                if child:
                    name = data[offset+8:offset+8+length]
                    assert name not in entries
                    entries[name] = (child, kind)
                offset += size
            assert entries.pop(b'.') == (n, 2)
            assert entries.pop(b'..') == (parent, 2)
            return entries

        def pop(entries, name, kind):
            n, actual = entries.pop(name)
            assert actual == kind
            return n

        root = directory(2, 2, 2, branches+3)
        assert root.pop(b'lost+found') == (11, 2)
        old = 12
        for i in range(branches):
            if i == branches//2:
                old = groups*512+1
            branch = f'b{i:03}'.encode()
            parent = pop(root, branch, 2)
            children = directory(parent, old, 2, 130)
            old += 1
            for j in range(128):
                leaf = f'd{j:03}'.encode()
                entries = directory(pop(children, leaf, 2), old, parent, 2)
                old += 1
                aliases[(i+branches//2) % branches, j] = pop(entries, b'alias', 1)
                for k, name in enumerate(names):
                    n = pop(entries, name, 1)
                    if k == 0:
                        first[i, j] = n
                    data = inode(n, old, False, 2 if k == 0 else 1)
                    expected = b'/'.join((branch, leaf, name)).ljust(B, b'\0') if k % 16 == 0 else zeros
                    assert data == expected, (branch, leaf, name)
                    old += 1
                assert not entries
            assert not children
        assert not root and sum(seen) == used-10
        assert aliases == first, 'alias targets'
    print(f'checked ipg={ipg} used={used} moved={moved} files={branches*128*127} aliases={len(first)}')
    return addresses, moved


def controls(original):
    # Both modifications leave a consistent ext4. The independent reader
    # must reject them even though link counts, names and sizes still match.
    copy = Path('control.img')
    for error in [(b'b000', b'd000', b'f000'), 'alias targets']:
        sp.run(['cp', '--sparse=always', image, copy], check=True)
        if error == 'alias targets':
            commands = ('unlink /b000/d000/alias\nunlink /b000/d001/alias\n'
                        'link /b001/d001/f000 /b000/d000/alias\n'
                        'link /b001/d000/f000 /b000/d001/alias\n')
            sp.run(['debugfs', '-w', '-f', '-', copy], input=commands, text=True, check=True)
        else:
            # Depth-first order starts with root, branch, leaf and f000.
            with copy.open('r+b') as f:
                f.seek(original[3]*B)
                f.write(b'X')
        try:
            inspect(2048, original, path=copy)
        except AssertionError as exc:
            assert exc.args == (error,), exc
        else:
            raise AssertionError(f'missed control {error}')
        copy.unlink()
    print('controls: data and alias swaps detected')


def report_shares(scope, times):
    total = times.total()
    assert total > 0
    for name, seconds in times.most_common():
        print('share', scope, name, f'{seconds:.3f}', f'{100*seconds/total:.2f}')


def manifest_profile(action, log, totals):
    rows = [dict(item.split('=') for item in line.split()[1:])
            for line in log.splitlines() if line.startswith('manifest_profile ')]
    if not rows and 'e4gr_manifest_profile' not in os.environ.get('RUSTFLAGS', ''):
        return {}
    expected = {phase: count for phase, (count, _) in totals.items()
                if phase.startswith('verify_') and phase.endswith('_manifest')}
    assert expected and Counter(row['phase'] for row in rows) == expected
    parts = Counter()
    for phase in expected:
        values = Counter()
        for row in rows:
            if row['phase'] == phase:
                values.update({k: int(v) for k, v in row.items() if k != 'phase'})
        assert values['chunks'] > 0 and values['plain_blocks'] > 0
        assert (values['journal_blocks'] > 0) == (phase != 'verify_fs_manifest')
        wall = totals[phase][1]
        timed = {k: values[k]/1e9 for k in ('read', 'plain_sha', 'journal_sha', 'records')}
        # command_s rounds each interval boundary to milliseconds.
        assert sum(timed.values()) <= wall + expected[phase]*.001
        parts.update(timed)
        print('manifest', action, phase, 'seconds', f'{wall:.3f}', *(
            f'{key}={value}' for key, value in sorted(values.items())))
    other = sum(totals[p][1] for p in expected) - parts.total()
    parts['other'] = max(0, other)
    return {'manifest': parts}


def report_stages(action, progress, log):
    # Phases with no block count never emit "complete". Attribute each interval
    # to the displayed phase until the next start or the end of the command.
    totals = {}
    previous = None
    start = 0
    finished = False
    for line in progress.splitlines():
        if not line.startswith('{"event":'):
            continue
        event = json.loads(line)
        if event['event'] not in ('start', 'finished'):
            continue
        now = event['command_s']
        assert now >= start and not finished
        if previous is not None:
            count, seconds = totals.get(previous, (0, 0))
            totals[previous] = count + 1, seconds + (now - start)
        finished = event['event'] == 'finished'
        previous, start = event['phase'], now
    assert totals and finished
    # Each inventory ends just before its manifest. Preserve the old
    # source/target and verify_fs totals, and report their components too.
    detail = manifest_profile(action, log, totals)
    for scope, prefix in [('source', 'verify_views_source'), ('target', 'verify_views_target'),
                          ('fs', 'verify_fs')]:
        entries, scan = totals[prefix]
        parts = Counter(scan=scan)
        for part in ('sort', 'owners', 'links', 'manifest'):
            count, seconds = totals.pop(prefix+'_'+part)
            assert count == entries, (prefix, part, count, entries)
            parts[part] = seconds
        detail[scope] = parts
        if scope == 'fs':
            totals[prefix] = entries, parts.total()
        else:
            totals[prefix+'_manifest'] = entries, parts['manifest']
            totals[prefix] = entries, parts.total() - parts['manifest']
    # Keep the main profile comparable with the original verify_views
    # interval. Its first part ends when replay ordering starts.
    views = Counter()
    entries = totals['verify_views'][0]
    for part in ('', '_setup', '_source', '_source_manifest', '_target',
                 '_target_manifest', '_pairs', '_objects', '_finish'):
        count, seconds = totals.pop('verify_views'+part)
        assert count == entries
        views[part.lstrip('_') or 'current'] = seconds
    detail['views'] = views
    totals['verify_views'] = entries, views.total()
    for scope, parts in detail.items():
        report_shares(scope+'-'+action, parts)
    for phase, (count, seconds) in totals.items():
        print('stage', action, phase, count, f'{seconds:.3f}')
    times = Counter({name: seconds for name, (_, seconds) in totals.items()})
    report_shares(action, times)
    if action == 'prepare':
        names = list(totals)
        planning = names[names.index('plan'):names.index('plan_finish')+1]
        planner = Counter({name: times[name] for name in planning})
        print('planning_seconds', f'{planner.total():.3f}')
        report_shares('planner', planner)
        # For a fresh density change the converter only needs anchor.
        # Full still evaluates the hybrid baseline before improving it.
        assert totals['plan_placement'][0] == totals['plan_assign'][0] == 1
        assert totals.get('plan_improve', (0, 0))[0] == int(policy == 'full')
        for name in ('plan_evaluate', 'plan_order', 'plan_tables', 'plan_links', 'plan_writes'):
            assert totals[name][0] == (2 if policy == 'full' else 1), (name, totals[name])
    return times, detail


def command(action, *args):
    print('starting', action)
    with open('log', 'w') as out:
        result = sp.run(['/usr/bin/time', '-f', '%e %M', '-o', 'timing', tool,
                         action, '--image', image, '--memory-gib', '16', '--progress=json',
                         '--isolated', *args], stdout=out, stderr=sp.PIPE, text=True)
    log = Path('log').read_text()
    if result.returncode:
        print(log[-2400:])
        print(result.stderr[-2400:])
        result.check_returncode()
    times, detail = report_stages(action, result.stderr, log)
    # Even xlarge fits a complete link index alongside the owner window.
    owners = [line for line in log.splitlines() if line.startswith('actual_owners ')]
    assert owners and all(' links_preloaded=1 ' in line for line in owners), owners
    for line in log.splitlines():
        if line.startswith(('bootstrap_initial ', 'direct_forward ', 'direct_undo ', 'paused ',
                            'cleaned ', 'journal_plan ipg=512 strategy=anchor ')):
            print(line)
    elapsed, rss = Path('timing').read_text().split()
    print('result', branches, used, policy, action, elapsed, rss, image.stat().st_blocks//2)
    return log, times, detail


with image.open('xb') as f:
    f.truncate(groups*32768*B)
sp.run(['mkfs.ext4', '-q', '-b', '4096', '-I', '256', '-g', '32768',
        '-G', '16', '-N', str(groups*2048), '-J', 'size=128',
        '-O', 'meta_bg,^resize_inode,^orphan_file,^metadata_csum_seed',
        '-E', 'lazy_itable_init=1,lazy_journal_init=1,nodiscard', image], check=True)
sp.run(['/tmp/populate', str(branches), 'linked'], check=True)
original, _ = inspect(2048)
if branches == 2:
    controls(original)
for end in endings:
    log, prepare, detail = command('prepare', '--ipg', '512', '--inode-policy', policy,
                                   '--pause-before-commit')
    assert 'paused PREPARED' in log
    op = re.search(r'operation op=([0-9a-f]{32}) ', log)[1]
    pairs = int(re.search(rf'journal_plan ipg=512 strategy=anchor policy={policy} .*?pairs=(\d+)', log)[1])
    mandatory = branches//2*16385
    assert pairs >= mandatory and (policy == 'full' or pairs == mandatory)
    log, apply, apply_detail = command('apply', '--op', op)
    assert 'paused VERIFIED' in log
    assert inspect(512, original)[1] == pairs
    log, finish, finish_detail = command(end, '--op', op)
    assert ('cleaned phase=6 ' if end == 'commit' else 'cleaned phase=7 ') in log
    if end == 'rollback':
        inspect(2048, original, restored=True)
    else:
        assert inspect(512, original)[1] == pairs
    report_shares('commands-'+end, Counter({'prepare': prepare.total(), 'apply': apply.total(),
                                           end: finish.total()}))
    report_shares('cycle-'+end, prepare + apply + finish)
    for scope, parts in detail.items():
        parts.update(apply_detail[scope])
        parts.update(finish_detail[scope])
        report_shares(scope+'-cycle-'+end, parts)
    print(end, 'OK')
