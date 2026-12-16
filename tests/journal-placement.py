# SPDX-License-Identifier: GPL-2.0-only
"""Run by analyzer.sh in a private tmpfs. Cross-check J with sets of blocks."""
from collections import defaultdict
from hashlib import file_digest
from pathlib import Path
import re
import runpy
import subprocess as sp

recommend = runpy.run_path(str(Path(__file__).with_name("recommendations.py")))

exe = "/tmp/target/release/ext4-group-analyze"
image = Path("journal-fit.img")
fs = 7936


def call(*args, rc=0):
    p = sp.run(args, text=True, capture_output=True)
    assert p.returncode == rc, (args[:8], p.stderr[-500:], p.stdout[-500:])
    if args[0] == exe and any(opt in args for opt in ('--journal-map', '--plan-journal')):
        external = sp.run([*args, '--index-dir=/tmp', '--map-memory-mib=1'], text=True, capture_output=True)
        assert external.returncode == rc, (args[:8], external.stderr[-500:], external.stdout[-500:])
        if rc:
            assert external.stderr == p.stderr
        else:
            assert 'external_index=anonymous' in external.stdout
            recommend['verify'](p.stdout)
        def normalized(report):
            return [s.split(' map_bytes=')[0] for s in report.splitlines()
                    if not s.startswith('external_index=')]
        assert normalized(external.stdout) == normalized(p.stdout), args[:8]
    return p.stdout if rc == 0 else p.stderr


def digest():
    with image.open('rb') as f:
        return file_digest(f, 'sha256').digest()


def analyze(*args, rc=0):
    image.chmod(0o444)
    before = digest()
    text = call(exe, '--image', image, *args, rc=rc)
    assert digest() == before
    return text


def rows(text, tag):
    for line in text.splitlines():
        if line.startswith(tag + ' '):
            yield dict(kv.split('=', 1) for kv in line.split()[1:])


def runs(blocks):
    start = end = None
    for b in sorted(blocks):
        if b != end:
            if start is not None:
                yield f'--reserve-range={start}..{end}'
            start = b
        end = b + 1
    if start is not None:
        yield f'--reserve-range={start}..{end}'


def verify(text, excluded=frozenset(), scratch=0, tail=frozenset(), thirds=False):
    volume = image.stat().st_size // 4096
    # Deliberately use one short window in the small-image tests.
    assert volume < 262144
    positions = [volume // 5, 4 * volume // 5]
    grid = {b for x in positions for b in (x, x + 1)}
    if thirds:
        positions = [volume // 3, 2 * volume // 3]
        grid.update(b for x in positions for b in (x, x + 1))
    found = {}
    for summary in rows(text, 'journal_space=found'):
        key = tuple(summary[k] for k in ('ipg', 'strategy', 'policy'))
        assert key not in found
        found[key] = summary

        def select(tag):
            # The two policies share one physical table placement.
            if tag == 'table':
                return [r for r in rows(text, tag) if (r['ipg'], r['strategy']) == key[:2]]
            return [r for r in rows(text, tag)
                    if tuple(r[k] for k in ('ipg', 'strategy', 'policy')) == key]

        plan, = select('journal_plan')
        d = max(1, int(plan['one_copy_blocks']))
        changed = {b for r in select('write_range') for b in range(int(r['start']), int(r['end']))}
        targets = {b for r in select('table') for b in range(*map(int, r['new'].split('..')))}
        assert targets
        eligible = (free | tail) - excluded - changed - targets
        assert int(summary['body_pool_blocks']) == len(eligible - grid)
        assert [int(summary[k]) for k in ('a', 'b')] == positions
        assert int(summary['positions']) == 2
        assert summary['grid'] == ('thirds' if thirds else 'fifths')
        assert int(summary['control']) == control and control not in changed | free | targets
        assert int(summary['scratch_blocks']) == scratch
        assert int(summary['tail_blocks']) == len(tail)
        assert int(summary['min_blocks']) == 7 + 2*d + scratch
        allocated = set()
        sizes = defaultdict(int)
        counts = defaultdict(int)
        for r in select('journal_range'):
            stream = r['kind']
            region = set(range(int(r['start']), int(r['end'])))
            assert region and region <= eligible and not allocated & region
            assert int(r['offset']) == sizes[stream]
            if stream in ('A', 'B'):
                x = positions[int(stream == 'B')]
                assert region == {x, x + 1}
            else:
                assert not region & grid
            allocated.update(region)
            sizes[stream] += len(region)
            counts[stream] += 1
        assert all(counts[k] == 1 for k in ('A', 'B', 'map0', 'map1', 'R'))
        entries = sum(counts[k] for k in ('D0', 'D1', 'S'))
        m = (entries + 127) // 128
        assert int(summary['map_entries']) == entries
        assert sizes['map0'] == sizes['map1'] == int(summary['map_blocks']) == m
        assert sizes['D0'] == sizes['D1'] == int(summary['copy_blocks']) == d
        assert sizes['S'] == scratch
        assert 1 <= sizes['R'] == int(summary['spare_blocks']) <= 256
        assert len(allocated) == int(summary['reserved_blocks']) == 4 + 2*m + 2*d + scratch + sizes['R']
        assert len(allocated)*4096 == int(summary['reserved_bytes'])
    return found


with image.open('xb') as f:
    f.truncate(fs*4096)
call('mkfs.ext4', '-q', '-b', '4096', '-I', '256', '-g', '1024', '-N', '4096',
     '-O', 'resize_inode,orphan_file', image)
control = int(call('debugfs', '-R', 'bmap <8> 0', image))
info = call('dumpe2fs', image)
free = set()
for line in info.splitlines():
    if line.startswith('  Free blocks:'):
        for field in line.split(':')[1].replace(',', ' ').split():
            pair = field.split('-')
            free.update(range(int(pair[0]), int(pair[-1])+1))
assert len(free) == int(re.search(r'^Free blocks:\s+(\d+)', info, re.M)[1])

details = ['--journal-map', '--write-map', '--table-map']
options = ['--ipg', '256,512,896', '--inode-policy=full']
text = analyze(*details, *options)
compact = analyze('--plan-journal', *options)
assert compact.startswith('stage=journal-placement ') and 'journal_range ' not in compact
assert 'journal_space=unknown' not in compact and 'resize_feasibility=unknown' in compact
assert list(rows(text, 'journal_space=found')) == list(rows(compact, 'journal_space=found'))
assert list(rows(text, 'recommendation=selected')) == list(rows(compact, 'recommendation=selected'))
assert 'recommendation=' not in analyze('--write-set', '--ipg=256')
rejected = analyze('--plan-journal', '--ipg=3,16,512,896', '--min-free-inodes=128',
                   '--target-blocks=8589934592')
assert {r['ipg']:r['reason'] for r in rows(rejected, 'recommendation=none')} == {
    '3':'invalid_ipg', '16':'inode_capacity', '512':'target_counter', '896':'target_counter'}
assert 'recommendation=selected' not in rejected
no_tables = analyze('--plan-journal', '--ipg=896', *runs(free))
assert 'recommendation=none ipg=896 reason=no_placement' in no_tables
stable = Path('recommend-stable.img')
with stable.open('xb') as f:
    f.truncate(fs * 4096)
call('mkfs.ext4', '-q', '-b', '4096', '-I', '256', '-g', '1024', '-N', '4096',
     '-O', 'stable_inodes,^orphan_file', stable)
stable.chmod(0o444)
pinned = call(exe, '--image', stable, '--plan-journal', '--ipg=256')
same, = rows(pinned, 'recommendation=selected')
assert same['goals'] == 'writes,journal,moves' and same['mean_s'] == same['delta_mean_s'] == 'n/a'
print('recommendations: invalid density, capacity, target overflow, no placement and empty sample OK')
found = verify(text)
assert len(found) == 13 and ('512', 'identity', 'full') in found
noop, = rows(text, 'journal_space=not_needed')
assert (noop['ipg'], noop['policy']) == ('512', 'hybrid')
key = ('256', 'anchor', 'hybrid')
d = int(found[key]['copy_blocks'])
assert d == 40 and int(found[key]['reserved_blocks']) == 342
empty = analyze(*details, '--scratch-blocks=17')
assert verify(empty, scratch=17)['512', 'identity', 'hybrid']['purpose'] == 'planning_only'
assert 'write_blocks=0 undo_blocks=0' in empty

def estimate_scratch():
    before = digest()
    base = [exe,'--image',image,'--index-dir=/tmp','--map-memory-mib=1','--plan-journal']
    def probe(*args):
        p = sp.run([*base,*args,'--stats'],text=True,capture_output=True,check=True)
        assert p.stdout == sp.check_output([*base,*args],text=True)
        return p.stdout,p.stderr

    # The report covers all candidates in the invocation. It must not
    # silently use the last placement, or change the requested S.
    report, log = probe(*options)
    result, = rows(log,'scratch_estimate=run')
    peak, = rows(report,'external_index=anonymous')
    t = int(peak['peak_index_bytes'])//4096
    largest = max(int(p['one_copy_blocks']) for p in rows(report,'journal_plan'))
    assert result['saved_pages']==result['merge_points']=='0'
    assert int(result['max_copy_blocks'])==largest
    assert int(result['sort_pages_bound'])==t
    bound = 2 + max(largest,t)
    assert int(result['scratch_bound_blocks'])==int(result['shortfall_blocks'])==bound
    automatic, auto_log = probe(*options,'--scratch-blocks=auto')
    manual, manual_log = probe(*options,f'--scratch-blocks={bound}')
    assert automatic == manual
    assert list(rows(auto_log,'scratch_estimate=run')) == list(rows(manual_log,'scratch_estimate=run'))
    first, last = [dict(kv.split('=') for kv in l.split()) for l in auto_log.splitlines()
                   if l.startswith('scratch_pass=')]
    assert first['requested_blocks']=='0'
    assert first['scratch_bound_blocks']==last['requested_blocks']==last['scratch_bound_blocks']==str(bound)
    assert last['merge_points']=='0'
    for reserve in (bound-1,bound,bound+1):
        report,log = probe(*options,f'--scratch-blocks={reserve}')
        r, = rows(log,'scratch_estimate=run')
        assert int(r['requested_blocks'])==reserve and int(r['scratch_bound_blocks'])==bound
        assert int(r['shortfall_blocks'])==max(0,bound-reserve)
        found = list(rows(report,'journal_space=found'))
        assert found and all(int(p['scratch_blocks'])==reserve for p in found)
    for ipg,reason in [(512,'empty_write_set'), (16,'no_plan')]:
        _, log = probe(f'--ipg={ipg}','--min-free-inodes=128')
        assert f'scratch_estimate=unavailable reason={reason}' in log
        assert 'scratch_bound_blocks=' not in log
        p = sp.run([*base,f'--ipg={ipg}','--min-free-inodes=128','--scratch-blocks=auto'],
                   text=True,capture_output=True)
        assert p.returncode==1 and not p.stdout and f'automatic scratch unavailable: {reason}' in p.stderr
    for invalid in (['--plan-journal'], ['--index-dir=/tmp','--inventory'],
                    ['--index-dir=/tmp','--plan-journal','--scratch-blocks=0']):
        p = sp.run([exe,'--image',image,'--ipg=256','--scratch-blocks=auto',*invalid],capture_output=True)
        assert p.returncode==2 and not p.stdout
    assert digest()==before
    print('scratch estimate: multiple targets, exact reserve, +/- one page and no plan OK')

estimate_scratch()

# Exclude all but precisely the indicated blocks from BOTH allocators.
slots = {1587, 1588, 6348, 6349}
assert slots <= free


def bootstrap():
    args = ['--bootstrap-journal=40','--scratch-blocks=50','--map-memory-mib=1']
    def candidate(excluded):
        text = analyze(*args, *runs(excluded))
        summary, = rows(text,'bootstrap=candidate')
        assert summary['target']=='unchecked' and int(summary['control'])==control
        allocated = set()
        sizes = defaultdict(int)
        for row in rows(text,'journal_range'):
            r = set(range(int(row['start']),int(row['end'])))
            kind = row['kind']
            assert r and r <= free - excluded - allocated
            assert int(row['offset'])==sizes[kind]
            if kind in ('A','B'):
                assert r == ({1587,1588} if kind=='A' else {6348,6349})
            else:
                assert not r & slots
            allocated.update(r)
            sizes[kind] += len(r)
        assert sizes['D0']==sizes['D1']==40 and sizes['S']==50
        assert sizes['map0']==sizes['map1']==int(summary['map_blocks'])
        assert 1 <= sizes['R'] <= 256
        assert len(allocated)==int(summary['reserved_blocks'])
        return allocated
    chosen = candidate(set())
    assert len(chosen)==392
    # Plan independently with the physical reservation already excluded.
    projected = analyze('--write-map','--table-map','--ipg=256,896','--inode-policy=full',
                        *runs(chosen))
    tables = list(rows(projected,'table'))
    assert {row['ipg'] for row in tables}=={'256','896'}
    for row in tables:
        assert chosen.isdisjoint(range(*map(int,row['new'].split('..'))))
    writes = list(rows(projected,'write_range'))
    assert {row['ipg'] for row in writes}=={'256','896'}
    for row in writes:
        assert chosen.isdisjoint(range(int(row['start']),int(row['end'])))
    # Fragment the body and force both maps to grow.
    body = set(range(500,762,2)) | {800,801,810,811}
    allocated = candidate(free - slots - body)
    assert len(allocated)==4+2*2+1+130
    assert 'grid_positions' in analyze(*args,'--reserve-range=6349..6350',rc=1)
    assert 'capacity' in analyze(*args,*runs(free - slots - set(range(500,630))),rc=1)
    assert 'outside known free' in analyze(*args,'--reserve-range=0..1',rc=1)
    for invalid in (['--bootstrap-journal=0','--scratch-blocks=2'],
                    ['--bootstrap-journal=1','--scratch-blocks=auto'],
                    ['--bootstrap-journal=1'],[*args,'--index-dir=/tmp'],
                    [*args,'--ipg=256'],[*args,'--journal-map']):
        p = sp.run([exe,'--image',image,*invalid],text=True,capture_output=True)
        assert p.returncode==2 and not p.stdout and 'bootstrap requires' in p.stderr

    # Swap two bitmap bits within one group. Leave counters unchanged and
    # force every available body block into the reservation.
    bad = Path('bootstrap-bad.img')
    bad.write_bytes(image.read_bytes())
    Path('bootstrap-data').write_bytes(b'x'*4096)
    call('debugfs','-w','-R','write bootstrap-data /file',bad)
    file_block = int(call('debugfs','-R','bmap /file 0',bad))
    assert file_block in free and file_block < 1024 and file_block != 950
    call('debugfs','-w','-R',f'freeb {file_block}',bad)
    call('debugfs','-w','-R','setb 950',bad)
    bad.chmod(0o444)
    before = bad.read_bytes()
    fake = free - {950}
    allowed = slots | {file_block} | set(range(600,606))
    assert allowed <= fake
    proc = sp.run([exe,'--image',bad,'--bootstrap-journal=1','--scratch-blocks=2',
                   *runs(fake - allowed)],text=True,capture_output=True)
    assert proc.returncode==1 and not proc.stdout and bad.read_bytes()==before
    assert f'bootstrap overlap at block {file_block} with file owner' in proc.stderr,proc.stderr
    print('bootstrap: bounded candidate, replan both directions, two maps and bitmap swap OK')


bootstrap()


def constrained(body, scratch=0, reason=None, headers=slots):
    assert body <= free - slots
    excluded = free - headers - body
    text = analyze(*details, '--ipg=256', f'--scratch-blocks={scratch}', *runs(excluded))
    if reason:
        assert any(r['strategy'] == 'anchor' and r['reason'] == reason
                   for r in rows(text, 'journal_space=not_found')), list(rows(text, 'journal_space=not_found'))
        assert all(r['strategy'] != 'anchor' for r in rows(text, 'journal_range'))
    else:
        return verify(text, excluded, scratch)[key]


assert constrained(set(range(500, 583)))['spare_blocks'] == '1'
constrained(set(range(500, 582)), reason='capacity')
constrained(set(range(500, 1000)), reason='grid_positions', headers=slots-{6349})
isolated = set(range(500, 762, 2))
constrained(isolated | {764, 766, 768, 770}, scratch=49, reason='contiguous_maps')
two_maps = constrained(isolated | {800, 801, 810, 811}, scratch=50)
assert two_maps['map_blocks'] == '2' and two_maps['map_entries'] == '130'

# The first usable gap starts at A. Ordinary placement consumes it.
# Reproduce the joint result by explicitly withholding both pairs from
# table placement only, then compare the rebuilt W, checksums and mapping.
blocked = {x for x in free if x < 1587}
ordinary = analyze('--table-map', '--ipg=256,896', *runs(blocked))
assert any(r['new']=='1587..1603' for r in rows(ordinary, 'table'))
joint_opts = ['--ipg=256,896', '--inode-policy=full', '--inode-map']
joint = analyze(*details, *joint_opts, *runs(blocked))
assert len(verify(joint, blocked)) == 12
replanned = {(r['ipg'], r['strategy']) for r in rows(joint, 'joint=replanned')}
assert replanned == {('256', 'separate'), ('896', 'anchor'), ('896', 'preserve'), ('896', 'separate')}
manual = analyze('--write-map', '--table-map', *joint_opts, *runs(blocked | slots))
for tag in ('table', 'assignment', 'write_range', 'virtual_gdt', 'virtual_super',
            'write_set=verified', 'journal_plan', 'mapping=verified'):
    assert list(rows(joint, tag)) == list(rows(manual, tag)), tag

# Eight exact 16-block slots. A and B cost one slot each. Unrelated
# isolated blocks must not be counted as extra table capacity.
allowed = set(range(1587, 1603)) | set(range(6348, 6460)) | isolated
assert allowed <= free
tight = analyze(*details, '--ipg=256', *runs(free - allowed))
assert 'joint=insufficient_slots ipg=256 strategy=separate' in tight
assert 'slot_loss=2 remaining_slots=6' in tight
assert any(r['strategy']=='separate' and r['reason']=='grid_positions'
           for r in rows(tight, 'journal_space=not_found'))
print('joint placement: two densities, both policies, exact manual replay, no feasible pair OK')

# Enough blocks for the table sets and two headers, but not for the
# original body. Concentrating allocations saves one occupied bitmap,
# hence four blocks in two copies of redo + undo.
def pressure(end, full=False):
    allowed = slots | set(range(1200, 1256)) | set(range(4096, end))
    assert allowed <= free
    excluded = free - allowed
    args = ['--ipg=896', *runs(excluded)]
    if full:
        args.append('--inode-policy=full')
    text = analyze(*details, *args)
    summary = analyze('--plan-journal', *args)
    for tag in ('journal_space=found', 'journal_space=not_found', 'journal_retry=planned',
                'journal_retry=skipped', 'joint=compact', 'write_set=verified'):
        assert list(rows(text, tag)) == list(rows(summary, tag)), tag
    return text, verify(text, excluded)


tight, found = pressure(4809)
assert set(found) == {('896', 'compact', 'hybrid')}
winner, = found.values()
assert (winner['reserved_blocks'], winner['spare_blocks']) == ('549', '1')
assert (winner['body_pool_blocks'], winner['copy_blocks']) == ('545', '271')
for strategy in ('anchor', 'preserve'):
    original, = [r for r in rows(tight, 'journal_space=not_found') if r['strategy']==strategy]
    assert (original['reason'], original['copy_blocks']) == ('capacity', '273')
assert 'journal_retry=skipped ipg=896 strategy=compact_separate policy=hybrid reason=lower_bound' in tight
assert 'placement=found ipg=896 strategy=compact_separate' not in tight
changes = {r['strategy']: int(r['changed_bitmaps']) for r in rows(tight, 'placement=found')}
assert (changes['anchor'], changes['preserve'], changes['compact']) == (3, 3, 2)
for r in rows(tight, 'write_set=verified'):
    if r['strategy'] in ('anchor', 'preserve', 'compact'):
        assert int(r['new_blocks']) == 224
        assert int(r['undo_blocks']) == (20 if r['strategy']=='compact' else 21)
tight_rec, = rows(tight, 'recommendation=selected')
assert tight_rec['strategy'] == 'compact' and tight_rec['spare_blocks'] == '1'
short, no_fit = pressure(4808)
assert not no_fit and 'recommendation=none ipg=896 reason=no_journal' in short
both, found = pressure(4839, True)
retry, = rows(both, 'journal_retry=planned')
assert (retry['policy'],retry['strategy']) == ('full','compact')
assert ('896','anchor','hybrid') in found and ('896','compact','full') in found
assert ('896','anchor','full') not in found
assert 'journal_retry=' not in joint
print('compact body: one fewer bitmap, exact reserve, one short, independent full retry OK')

# Separate placement consumes the only contiguous run. Reserve enough
# contiguous space before moving four tables onto isolated free blocks.
allowed = slots | set(range(500,508)) | set(range(600,986,2))
assert allowed <= free
excluded = free - allowed
mapped = analyze(*details, '--ipg=16', '--scratch-blocks=60', *runs(excluded))
found = verify(mapped, excluded, scratch=60)
retry, = rows(mapped, 'journal_retry=planned')
assert (retry['strategy'],retry['reason'],retry['attempted_map_blocks']) == (
    'compact_separate', 'contiguous_maps', '2')
assert ('16','separate','hybrid') not in found
compact = found['16','compact_separate','hybrid']
assert (compact['map_entries'],compact['map_blocks'],compact['reserved_blocks']) == ('156','2','165')
target = {int(r['new'].split('..')[0]) for r in rows(mapped, 'table') if r['strategy']=='compact_separate'}
assert len(target)==8 and target <= allowed and not target & (slots | set(range(500,504)))
assert 'hold_map0=500..502 hold_map1=502..504' in mapped
blocked_all = analyze('--plan-journal','--ipg=16','--scratch-blocks=999999')
assert 'journal_retry=planned' not in blocked_all and 'journal_space=found' not in blocked_all
print('compact maps: two independent two-block runs, separate tables, impossible lower bound OK')

# Extend ONLY the image. No allocation can infer ownership of this tail.
image.chmod(0o600)
with image.open('r+b') as f:
    f.truncate(40960*4096)
assert 'reason=grid_positions' in analyze('--plan-journal', '--ipg=256')
tail = set(range(8000, 36000))
text = analyze(*details, '--ipg=256', '--journal-tail=8000..36000')
assert len(verify(text, tail=tail)) == 3
assert all(int(r['start']) in tail for r in rows(text, 'journal_range'))
alternate = analyze(*details, '--ipg=256', '--journal-tail=8000..36000', '--journal-grid=thirds')
assert len(verify(alternate, tail=tail, thirds=True)) == 3
assert 'journal_probes=4' in alternate
assert 'expected journal grid' in analyze('--plan-journal', '--journal-grid=wrong', rc=2)
assert 'require' in analyze('--inventory', '--journal-grid=auto', rc=2)
for bounds in ('1..9999', '32000..40961'):
    assert 'journal tail' in analyze('--plan-journal', '--journal-tail='+bounds, rc=1)
assert 'require' in analyze('--scratch-blocks=3', '--write-set', rc=2)
assert 'overflow' in analyze('--plan-journal', '--scratch-blocks=18446744073709551615', rc=1)
image.chmod(0o600)
with image.open('ab') as f:
    f.write(b'x')
assert '4096-byte' in analyze('--plan-journal', rc=1)
print('journal placement: independent block sets, exact capacity, fragmentation, scratch and explicit tail OK')

# The quarter grid coincides with bitmap blocks for flex=2. With flex=16,
# require both unselected pairs to stay outside every stream and both maps.
for flex in (2, 16):
    disk = Path(f'grid-{flex}.img')
    with disk.open('xb') as f:
        f.truncate(2 << 30)
    call('mkfs.ext4', '-q', '-b', '4096', '-I', '256', '-g', '32768', '-G', str(flex),
         '-O', 'meta_bg,^resize_inode,^orphan_file,^metadata_csum_seed', disk)
    disk.chmod(0o444)
    args = [exe, '--image', disk, '--journal-map', '--ipg=512']
    canonical = call(*args)
    assert canonical == call(*args, '--journal-grid=fifths')
    assert 'journal_probes=4' in canonical
    assert 'requested=fifths selected=fifths' in canonical
    assert 'fifths_free=4 protected_pairs=4' in canonical
    choices = list(rows(canonical, 'journal_space=found'))
    assert len(choices) == 3
    assert all((r['grid'], r['a'], r['b']) == ('fifths','52428','471859') for r in choices)
    primary = {52428, 209715, 314572, 471859}
    quarters = {65536, 196608, 327680, 458752}
    thirds = {87381, 174762, 349525, 436906}
    text = call(*args, '--journal-grid=quarters')
    alt = call(*args, '--journal-grid=thirds')
    auto = call(*args, '--journal-grid=auto')
    for report, starts in [(canonical,primary), (text,primary|quarters),
                           (alt,primary|thirds), (auto,primary|quarters|thirds)]:
        assert f'journal_probes={len(starts)}' in report
        assert f'protected_pairs={len(starts)}' in report
        for r in rows(report, 'journal_range'):
            if r['kind'] not in ('A', 'B'):
                assert not any(int(r['start']) <= b+k < int(r['end']) for b in starts for k in (0,1))
    if flex == 2:
        anchor, = [r for r in rows(text, 'journal_space=not_found') if r['strategy'] == 'anchor']
        assert anchor['positions'] == '0' and anchor['reason'] == 'grid_positions'
        assert int(anchor['body_pool_blocks']) > 490000
        assert 'selected=thirds quarters_free=0 thirds_free=4' in auto
        choices = list(rows(auto, 'journal_space=found'))
        assert len(choices)==3
        assert all((r['grid'],r['a'],r['b']) == ('thirds','87381','436906') for r in choices)
    else:
        assert 'selected=quarters quarters_free=4 thirds_free=4' in auto
        anchor, = [r for r in rows(text, 'journal_space=found') if r['strategy'] == 'anchor']
        assert (anchor['positions'], anchor['a'], anchor['b']) == ('4', '65536', '458752')
    # Also detect a marker in an unused pair on an otherwise valid FS.
    # The comparison modes must still check the primary grid before parsing ext4.
    marker = 87382 if flex == 2 else 209716
    disk.chmod(0o600)
    with disk.open('r+b') as raw:
        raw.seek(marker * 4096)
        raw.write(b'E4GRJNL5')
    disk.chmod(0o444)
    for more in ([], ['--index-dir=/tmp', '--map-memory-mib=1']):
        mode = ['--journal-grid=auto'] if flex == 2 else ['--journal-grid=quarters']
        result = sp.run([*args, *mode, *more], text=True, capture_output=True)
        assert result.returncode == 1 and not result.stdout
        assert f'journal at block {marker} ' in result.stderr
print('journal placement: fixed fifths, flex=2 and flex=16, explicit comparisons OK')

# Test a real allocation rather than an artificial exclusion. The extent
# covers a fifth and a quarter. Only the comparison on thirds can fit.
filled = Path('allocated.img')
with filled.open('xb') as f:
    f.truncate(1 << 30)
call('mkfs.ext4', '-q', '-b', '4096', '-I', '256', '-g', '32768', '-G', '16',
     '-O', 'meta_bg,^resize_inode,^orphan_file,^metadata_csum_seed', filled)
sp.run(['debugfs', '-w', '-f', '-', filled], check=True, text=True, capture_output=True,
       input='write /dev/null /archive\nfallocate /archive 0 65535\nset_inode_field /archive size 268435456\n')
call('e2fsck', '-fn', filled)
filled.chmod(0o444)
for b in (52428, 52429, 65536, 87381, 174762, 196608, 209715, 209716):
    state = call('debugfs', '-R', f'testb {b}', filled)
    assert ('marked in use' if b <= 65536 else 'not in use') in state
args = [exe, '--image', filled, '--ipg=512', '--plan-journal']
before = filled.stat()
assert 'reason=grid_positions' in call(*args, '--journal-grid=quarters')
fixed = call(*args)
assert 'journal_probes=2' in fixed and 'fifths_free=1 protected_pairs=2' in fixed
assert 'reason=grid_positions' in fixed and 'journal_space=found' not in fixed
assert 'recommendation=none ipg=512 reason=no_journal' in fixed
auto = call(*args, '--journal-grid=auto')
assert 'selected=thirds quarters_free=1 thirds_free=2' in auto
assert 'owner_kind=unwritten blocks=65536' in auto
assert 'journal_space=found ipg=512 strategy=anchor' in auto
assert 'a=87381 b=174762' in auto
assert filled.stat().st_mtime_ns == before.st_mtime_ns

# With no superblock, check both slots in the short window and two full
# windows. Non-grid markers must not affect a default run.
small = Path('grid-probes.img')
def probe(volume, pos, mode, expected=True):
    with small.open('wb') as f:
        f.truncate(volume * 4096)
        f.seek(pos * 4096)
        f.write(b'E4GRJNL5')
    args = [exe, '--image', small, '--ipg=512']
    if mode:
        args += ['--plan-journal', '--journal-grid=' + mode]
    p = sp.run(args, text=True, capture_output=True)
    msg = f'journal at block {pos} ' if expected else 'magic'
    assert p.returncode == 1 and not p.stdout and msg in p.stderr, (mode,pos,p.stderr)

for x in (25, 102, 52556, 209843, 314700, 471987):
    for pos in (x,x+1):
        for mode in (None, 'fifths', 'quarters', 'thirds', 'auto'):
            probe(524416,pos,mode)
    for pos in (x-1,x+2):
        probe(524416,pos,None,False)
for mode, xs in [('quarters',(16,48)), ('thirds',(21,42))]:
    for pos in (b+k for b in xs for k in (0,1)):
        probe(64,pos,None,False)
        probe(64,pos,mode)
        probe(64,pos,'auto')
print('journal grid: 256 MiB allocated, refusal without fallback, all slots before superblock OK')
