# SPDX-License-Identifier: GPL-2.0-only
"""Real free-space pressure, without simulated bitmap edits or mounts."""
from hashlib import file_digest, sha256
from mmap import ACCESS_READ, mmap
import os
from pathlib import Path
import re
from struct import unpack_from
import subprocess as sp

assert __debug__ and Path.cwd() == Path('/tmp')
image = Path('tight.img')
analyzer = Path('target/release/ext4-group-analyze').absolute()
converter = analyzer.with_name('ext4-group-convert')
B, blocks = 4096, 16384
grid = (blocks//5, blocks*4//5)
tables = (2400, 2500, 2600)
payload = b'fragmented layout\n'*271
Path('marker').write_bytes(payload)


def run(*args, commands='', error=None):
    p = sp.run(args, text=True, capture_output=True, input=commands, timeout=60)
    log = p.stdout + p.stderr
    assert p.returncode == int(bool(error)), (args, log[-1200:])
    if error:
        assert error in log, log[-1200:]
    return p.stdout


def debug(*commands):
    run('debugfs', '-w', '-f', '-', image, commands='\n'.join(commands)+'\n')


def free_map():
    free = set()
    for line in run('dumpe2fs', image).splitlines():
        if line.startswith('  Free blocks:'):
            for field in line.split(':')[1].replace(',', ' ').split():
                ends = field.split('-')
                free.update(range(int(ends[0]), int(ends[-1])+1))
    return free


def starts():
    return {int(s.split(':')[-1]) for s in run('dumpe2fs', '-g', image).splitlines()
            if s and s[0].isdigit()}


def punch(start, size, layout):
    for a, c, d in re.findall(r'(\d+) -\s*\d+\s+(\d+) -\s*(\d+)\s+\d+ Uninit', layout):
        if int(c) <= start <= start+size-1 <= int(d):
            logical = start-int(c)+int(a)
            return f'punch /ballast {logical} {logical+size-1}'
    raise AssertionError((start, size, layout))


def fixture(count, width, long=False, extra=False, both=True, *, bpg=4096, positions=grid):
    with image.open('wb') as f:
        f.truncate(4*bpg*B)
    run('mkfs.ext4', '-q', '-b', '4096', '-I', '256', '-g', str(bpg), '-G', '4',
        '-N', '256', '-J', 'size=4', '-O', 'meta_bg,^resize_inode,^orphan_file,^metadata_csum_seed', image)
    debug('write marker /data', 'link /data /alias', 'sif /data links_count 2',
          'write /dev/null /ballast')
    length = len(free_map())-2
    debug(f'fallocate /ballast 0 {length-1}', f'sif /ballast size {length*B}')
    # Translate physical positions using the actual unwritten extent tree.
    layout = run('debugfs', '-R', 'extents /ballast', image)

    holes = [punch(x, 2, layout) for x in positions[:2 if both else 1]]
    holes.extend(punch(128+i*(width+1), width, layout) for i in range(count))
    if long:
        holes.extend(punch(x, 16, layout) for x in tables)
    if extra:
        holes.append(punch(2700, 1, layout))
    debug(*holes)
    run('e2fsck', '-fn', image)
    assert starts() == {10, 14, 18, 22}


def page(data, addr, size=1):
    return data[addr*B:(addr+size)*B]


def check_map(data, ranges, positions=grid):
    # Match the analyzer's selection against both physical PREPARED copies.
    headers = [page(data, x+i) for x in positions for i in (0, 1)
               if unpack_from('<I', page(data, x+i), 16)[0] == 2]
    assert len(headers) == 2 and headers[0] == headers[1]
    h = headers[0]
    assert h[:8] == b'E4GRJNL5' and sha256(h[:-32]).digest() == h[-32:]
    a, b, m0, m1, size, rows = unpack_from('<6Q', h, 96)
    spare, capacity = unpack_from('<QI', h, 344)
    mapping = page(data, m0, size)
    assert mapping == page(data, m1, size) and sha256(mapping).digest() == h[176:208]
    assert ranges[:5] == [('A', 0, a, 2), ('B', 0, b, 2), ('map0', 0, m0, size),
                          ('map1', 0, m1, size), ('R', 0, spare, capacity)]
    assert len(ranges) == rows+5
    for i in range(rows):
        stream, offset, addr, length = unpack_from('<4Q', mapping, 32*i)
        assert ranges[5+i] == (('D0', 'D1', 'S')[stream], offset, addr, length)


def reservation(log, free):
    info = dict(re.findall(r'(\w+)=(\d+)', log.splitlines()[0]))
    journal, ranges = set(), []
    for line in log.splitlines():
        if not line.startswith('journal_range '):
            continue
        row = dict(s.split('=') for s in line.split()[1:])
        start, end = int(row['start']), int(row['end'])
        region = set(range(start, end))
        assert region and region <= free and journal.isdisjoint(region)
        journal.update(region)
        ranges.append((row['kind'], int(row['offset']), start, end-start))
    assert len(journal) == int(info['reserved_blocks'])
    return info, journal, ranges


def exercise(ipg, error=None, expected=None, exclude=(), refined=None, full=False, moved=False):
    options = ['--image', image, '--ipg', str(ipg), *exclude]
    if full:
        options.append('--inode-policy=full')
    before = image.read_bytes()
    free = free_map()
    assert unpack_from('<I', before, 1036)[0] == len(free)
    if expected:
        assert len(free) == expected, len(free)
    stamp = image.stat().st_ctime_ns
    log = run(analyzer, '--bootstrap-journal=auto', *options, error=error)
    assert image.stat().st_ctime_ns == stamp
    args = [converter, 'prepare', '--isolated', '--pause-before-commit', '--verify-data', 'full', *options]
    if error:
        assert 'operation op=' not in run(*args, error=error)
        assert image.stat().st_ctime_ns == stamp and image.read_bytes() == before
        assert 'journal=not_found' in run(converter, 'status', '--image', image)
        print(f'free={len(free)} unchanged: {error}')
        return

    info, journal, ranges = reservation(log, free)
    bound = dict(re.findall(r'(\w+)=(\d+)', log.splitlines()[1]))
    if refined is None:
        assert 'initial_copy_blocks' not in bound
    else:
        initial, stale = refined
        assert int(bound['initial_copy_blocks']) == initial
        live = 2 if moved else 1
        assert int(bound['table_live_blocks']) == live and int(bound['table_retained_blocks']) == 1
        assert int(bound['table_read_blocks']) == 16-live and int(bound['table_stale_blocks']) == stale
        target_live = 13 if full else live
        assert int(info['copy_blocks']) == initial - min(16, ipg//4) + live + target_live + stale
        assert int(info['scratch_blocks']) == int(info['copy_blocks']) + 2
        # Independently project every feasible placement outside this J.
        cuts = [f'--reserve-range={a}..{a+n}' for _, _, a, n in ranges]
        plans = run(analyzer, *options, '--write-map', '--index-dir=/tmp', *cuts)
        rows = [dict(re.findall(r'(\w+)=(\d+)', line)) for line in plans.splitlines()
                if line.startswith('write_set=verified ')]
        assert rows and all(int(row[k]) <= int(bound[k]) for row in rows
                            for k in ('write_blocks', 'undo_blocks'))
    old = {b for x in starts() for b in range(x, x+4)}
    original = set(range(blocks)) - free
    for end in ('rollback', 'commit'):
        initial = image.read_bytes()
        log = run(*args)
        assert 'paused PREPARED' in log
        op = re.search(r'operation op=([0-9a-f]{32}) ', log)[1]
        prepared = image.read_bytes()
        check_map(prepared, ranges)
        assert all(page(prepared, n) == page(initial, n) for n in set(range(blocks))-journal)
        resume = ['--image', image, '--op', op, '--isolated']
        assert 'paused VERIFIED' in run(converter, 'apply', *resume)
        run('e2fsck', '-fn', image)
        new = {b for x in starts() for b in range(x, x+ipg//16)}
        assert len(new) == 4*(ipg//16) and new <= old | (free-journal)
        if ipg == 256:
            assert starts() == {10, *tables}
        assert free_map() == (free | old) - new
        assert journal <= free_map()
        assert 'cleaned phase=' in run(converter, end, *resume)
        assert 'journal=not_found' in run(converter, 'status', '--image', image)
        run('e2fsck', '-fn', image)
        result = image.read_bytes()
        assert all(page(result, b) == bytes(B) for b in journal)
        if end == 'rollback':
            assert all(page(result, b) == page(before, b) for b in original)
        else:
            assert unpack_from('<I', result, 1064)[0] == ipg
        for name in ('/data', '/alias'):
            assert run('debugfs', '-R', 'cat '+name, image).encode() == payload
        assert run('debugfs', '-R', 'stat /data', image) == run('debugfs', '-R', 'stat /alias', image)
        if moved:
            ino = int(re.search(r'Inode: (\d+)', run('debugfs', '-R', 'stat /i129', image))[1])
            assert ino == 129 if end == 'rollback' else 10 < ino <= 128
    print(f"free={len(free)} gaps={info['gaps']} ipg={ipg} journal={len(journal)} "
          f"map={info['map_blocks']} spare={info['spare_blocks']} rollback and commit OK")


def table_read_fault(required):
    # Only the survey reads all three empty blocks after live block 10.
    settings = dict(os.environ, LD_PRELOAD='/tmp/short-write.so',
                    E4GR_AUDIT_READ_EIO='11', E4GR_AUDIT_TABLES='1')
    before = image.stat().st_ctime_ns, sha256(image.read_bytes()).digest()
    commands = [[analyzer, '--bootstrap-journal=auto']]
    if required:
        commands.append([converter, 'prepare', '--isolated'])
    for cmd in commands:
        p = sp.run([*cmd, '--image', image, '--ipg=256'], env=settings, text=True,
                   capture_output=True, timeout=60)
        assert p.returncode == int(required), p.stderr
        assert ('audit_read_eio 45056' in p.stderr) == required
        if required:
            assert 'bootstrap read inode table at block 11' in p.stderr
        assert before == (image.stat().st_ctime_ns, sha256(image.read_bytes()).digest())


def small_cases():
    fixture(400, 2, both=False)
    exercise(256, 'bootstrap grid_positions')
    fixture(750, 1)
    exercise(256, 'bootstrap contiguous_maps')
    fixture(166, 2)
    exercise(256, 'bootstrap capacity')
    fixture(400, 2)
    exercise(256, 'bootstrap table fragmentation', 804)
    fixture(376, 2, long=True)
    exercise(256, 'bootstrap table fragmentation', exclude=['--reserve-range=2400..2401'])
    exercise(256, expected=804)
    fixture(145, 2, long=True)
    exercise(256, 'bootstrap insufficient table space', 343)
    fixture(145, 2, long=True, extra=True)
    table_read_fault(True)
    exercise(256, expected=344, refined=(109, 0))
    fixture(166, 2, long=True)
    # The last byte of a free inode in an otherwise empty old table
    # block still needs undo. Verify it byte for byte on rollback.
    with image.open('r+b') as f:
        f.seek(26*B-1)
        f.write(b'\x81')
    exercise(256, expected=385, refined=(109, 1))
    fixture(166, 2, long=True, extra=True)
    table_read_fault(False)
    exercise(256, expected=386)
    fixture(185, 2, long=True)
    exercise(256, refined=(122, 0), full=True)
    fixture(175, 2)
    exercise(32)
    fixture(58, 2)
    exercise(32, 'bootstrap capacity', 121)
    fixture(59, 2)
    exercise(32, expected=123, refined=(44, 0))
    fixture(82, 2)
    debug(*(f'write /dev/null /i{i}' for i in range(14, 130)),
          *(f'rm /i{i}' for i in range(14, 129)))
    assert 'Inode: 129 ' in run('debugfs', '-R', 'stat /i129', image)
    # Clear just the seven blocks of deleted records between the first
    # live block and inode 129. Leave the high inode as a mandatory move.
    with image.open('r+b') as f:
        f.seek(11*B)
        f.write(bytes(7*B))
    run('e2fsck', '-fn', image)
    exercise(32, expected=169, refined=(57, 0), moved=True)


# More groups than fit in the old 1 MiB / 512 group cutoff. There is
# no dependence on a mounted filesystem or a large in-memory image copy.
groups = 2050


def large_fixture(count, width, tail, group_count=groups):
    with image.open('wb') as f:
        f.truncate(group_count << 20)
    run('mkfs.ext4', '-q', '-b', '4096', '-I', '256', '-g', '256', '-G', '16',
        '-N', str(group_count*16), '-J', 'size=4', '-O', 'meta_bg,^resize_inode,^orphan_file,^metadata_csum_seed',
        '-E', 'lazy_itable_init=1,lazy_journal_init=1,nodiscard', image)
    debug('write /dev/null /ballast')
    with image.open('rb') as f:
        length = unpack_from('<I', f.read(B), 1036)[0]-tail
    debug(f'fallocate /ballast 0 {length-1}', f'sif /ballast size {length*B}')
    layout = run('debugfs', '-R', 'extents /ballast', image)
    extents = [tuple(map(int, row)) for row in
               re.findall(r'(\d+) -\s*\d+\s+(\d+) -\s*(\d+)\s+\d+ Uninit', layout)]
    holes = []
    for logical, start, last in extents:
        if start < 20000:
            continue
        for x in range(start+20, last-width-20, width+1):
            a = logical+x-start
            holes.append(f'punch /ballast {a} {a+width-1}')
            if len(holes) == count:
                break
        if len(holes) == count:
            break
    assert len(holes) == count
    # Free the first header position last so extent nodes do not claim it.
    slot = (group_count*256 % 262144)//5
    pos, = [a+slot-x for a, x, y in extents if x <= slot < y]
    debug(*holes, f'punch /ballast {pos} {pos+1}')
    run('e2fsck', '-fn', image)


def exchange_tables():
    # Exchange two empty tables, preserving checksums and physical occupancy.
    rows = run('dumpe2fs', '-g', image).splitlines()
    t1, t2 = [row.split(':')[-1] for row in rows if row.startswith(('1:', '2:'))]
    assert int(t1) < int(t2)
    debug(f'set_bg 1 inode_table {t2}', f'set_bg 2 inode_table {t1}',
          'set_bg 1 checksum calc', 'set_bg 2 checksum calc')
    run('e2fsck', '-fn', image)


def capacity(available, width):
    slots = run_length = 0
    previous = -2
    for block in sorted(available):
        if block != previous+1:
            run_length = 0
        run_length += 1
        slots += run_length % width == 0
        previous = block
    return slots


def large_cases():
    common = ['--image', image, '--map-memory-mib=1']
    args = [analyzer, *common, '--bootstrap-journal=auto']
    prepare = [converter, 'prepare', *common, '--isolated', '--ipg=64', '--pause-before-commit']
    large_fixture(6900, 1, 55500)
    stamp = image.stat().st_ctime_ns
    with image.open('rb') as f:
        original = file_digest(f, 'sha256').digest()
    reason = 'after table scan: bootstrap table fragmentation: table_blocks=4 candidate_max_slots=1518 required_tables=2050'
    run(*args, '--ipg=64', error=reason)
    assert 'operation op=' not in run(*prepare, error=reason)
    with image.open('rb') as f:
        assert file_digest(f, 'sha256').digest() == original
    assert image.stat().st_ctime_ns == stamp
    print('2050 groups: excess singleton gaps, refused before first write')

    # With 2800 more free blocks, the normal packing still fails (687
    # slots), but smaller undo copies now leave room for every table.
    large_fixture(6900, 1, 58300)
    report = run(*args, '--ipg=64')
    assert 'initial_copy_blocks=18947' in report and 'table_read_blocks=2049' in report
    free = free_map()
    info, journal, ranges = reservation(report, free)
    assert int(info['copy_blocks']) == 16899 and len(journal) == 51449
    manual = run(analyzer, *common, '--bootstrap-journal=18947', '--scratch-blocks=19437')
    _, first, _ = reservation(manual, free)
    assert capacity((free-first) | starts(), 4) == 687
    slots = capacity((free-journal) | starts(), 4)
    assert slots >= groups
    log = run(*prepare)
    assert 'paused PREPARED' in log
    op = re.search(r'operation op=([0-9a-f]{32}) ', log)[1]
    with image.open('rb') as f, mmap(f.fileno(), 0, access=ACCESS_READ) as data:
        check_map(data, ranges, [r[2] for r in ranges[:2]])
    assert 'cleaned phase=' in run(converter, 'rollback', '--image', image, '--isolated', '--op', op)
    run('e2fsck', '-fn', image)
    print(f'2050 groups: refined J={len(journal)} slots={slots} OK')

    large_fixture(1850, 3, 59100)
    exchange_tables()
    free, old = free_map(), starts()
    assert len(old) == groups
    info, journal, ranges = reservation(run(*args, '--ipg=64'), free)
    # Manual packing is the exact first attempt, without any table retry.
    manual = run(analyzer, *common, '--bootstrap-journal='+info['copy_blocks'],
                 '--scratch-blocks='+info['scratch_blocks'])
    _, first, _ = reservation(manual, free)
    before, after = [capacity((free-j) | old, 4) for j in (first, journal)]
    assert before < groups <= after, (before, after)
    print(f'2050 groups: reversed descriptors, slots {before} -> {after}, J={len(journal)}')
    for end in ('rollback', 'commit'):
        log = run(*prepare)
        assert 'paused PREPARED' in log
        assert re.search(rf'placement=found ipg=64 strategy=anchor .*table_slots={after} ', log)
        op = re.search(r'operation op=([0-9a-f]{32}) ', log)[1]
        with image.open('rb') as f, mmap(f.fileno(), 0, access=ACCESS_READ) as data:
            check_map(data, ranges, [r[2] for r in ranges[:2]])
        resume = ['--image', image, '--op', op, '--isolated']
        assert 'paused VERIFIED' in run(converter, 'apply', *resume)
        new = {b for x in starts() for b in range(x, x+4)}
        assert len(new) == groups*4 and new <= old | (free-journal)
        assert free_map() == (free | old)-new
        run('e2fsck', '-fn', image)
        assert 'cleaned phase=' in run(converter, end, *resume)
        assert 'journal=not_found' in run(converter, 'status', '--image', image)
        run('e2fsck', '-fn', image)
        assert free_map() == (free if end == 'rollback' else (free | old)-new)
        with image.open('rb') as f, mmap(f.fileno(), 0, access=ACCESS_READ) as data:
            assert all(page(data, b) == bytes(B) for b in journal)
        print(f'2050 groups: {end} OK')

    # Gaps discarded from the bounded journal pool still fit whole tables.
    large_fixture(2200, 32, 237000)
    free = free_map()
    info, journal, _ = reservation(run(*args, '--ipg=512'), free)
    assert int(info['gaps']) > int(info['kept_gaps']) == 2048
    slots = capacity((free-journal) | starts(), 32)
    assert slots >= groups
    print(f"2050 groups: gaps={info['gaps']} kept=2048 slots={slots} OK")

    # With the shared default, keep all these gaps. Compare every extent
    # in both on-disk maps to the analyzer, including a different S size.
    small, _, _ = reservation(run(*args, '--ipg=64'), free)
    default = ['--image', image, '--ipg=64']
    wide, _, ranges = reservation(run(analyzer, '--bootstrap-journal=auto', *default), free)
    assert int(small['map_memory_mib']) == 1 and int(small['kept_gaps']) == 2048
    assert int(wide['map_memory_mib']) == 64
    assert int(wide['gaps']) == int(wide['kept_gaps']) > 2048
    assert int(wide['scratch_blocks']) < int(small['scratch_blocks'])
    log = run(converter, 'prepare', *default, '--isolated')
    op = re.search(r'operation op=([0-9a-f]{32}) ', log)[1]
    with image.open('rb') as f, mmap(f.fileno(), 0, access=ACCESS_READ) as data:
        check_map(data, ranges, [r[2] for r in ranges[:2]])
    assert 'cleaned phase=' in run(converter, 'rollback', '--image', image, '--isolated', '--op', op)
    run('e2fsck', '-fn', image)
    print(f"2050 groups: default kept={wide['kept_gaps']} S={small['scratch_blocks']} -> {wide['scratch_blocks']} OK")


def order_pages():
    # Just over one page of addresses at 1 MiB. At 2 MiB all fit at once.
    n = 32770
    large_fixture(10, 1, 1030000, group_count=n)
    with image.open('rb') as f:
        free = unpack_from('<I', f.read(B), 1036)[0]

    def plan(mib):
        stamp = image.stat().st_ctime_ns
        out = run(analyzer, '--image', image, '--bootstrap-journal=auto',
                  '--ipg=64', f'--map-memory-mib={mib}')
        assert image.stat().st_ctime_ns == stamp
        info = dict(re.findall(r'(\w+)=(\d+)', out.splitlines()[0]))
        # Force the second scan even if every free gap was retained.
        assert free-int(info['reserved_blocks']) < 4*n
        assert int(info['skipped_uninit_blocks']) == 0
        return out

    ordered = plan(1)
    exchange_tables()
    assert plan(1) == ordered
    ranges = [line for line in ordered.splitlines() if line.startswith('journal_range ')]
    assert ranges and ranges == [line for line in plan(2).splitlines() if line.startswith('journal_range ')]
    print('32770 groups: ordered, two-page and single-page sorting agree')


if __name__ == '__main__':
    small_cases()
    large_cases()
    order_pages()
