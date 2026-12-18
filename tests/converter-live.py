# SPDX-License-Identifier: GPL-2.0-only
"""End-to-end conversion of a populated ext4 in live-inodes.sh's private tmpfs."""
from functools import partial
from collections import Counter
import json
import os
from pathlib import Path
import re
import runpy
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
tree = runpy.run_path(str(Path(__file__).with_name('live-tree.py')))
inspect = partial(tree['inspect'], branches)
used = 11 + 16385*branches

if branches == 256:
    required = 24 if policy == 'hybrid' else 29
    fs = os.statvfs('/tmp')
    available = int(re.search(r'MemAvailable:\s+(\d+)', Path('/proc/meminfo').read_text())[1])
    if min(fs.f_bavail * fs.f_frsize, available * 1024) < required * 2**30:
        sys.exit(f'xlarge {policy} requires {required} GiB free in tmpfs and MemAvailable')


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


tree['create'](branches)
original, _ = inspect(2048)
if branches == 2:
    tree['controls'](branches, original)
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
