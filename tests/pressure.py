# SPDX-License-Identifier: GPL-2.0-only
"""Free space under a large unwritten file, without mounting ext4."""
from hashlib import sha256
import re
import subprocess as sp

NAME = '/e4gr-pressure'
COUNT, WIDTH = 6300, 1664
STEP = 262144
BLOCKS = 209715124
B = 4096


def run(*args, commands=None):
    result = sp.run(args, input=commands, capture_output=True, text=True)
    if result.returncode:
        raise RuntimeError((args, result.returncode, result.stderr[-1000:]))
    # debugfs may exit successfully after rejecting individual commands.
    if args[0] == 'debugfs' and result.stderr.splitlines()[1:]:
        raise RuntimeError(result.stderr[:1000])
    return result.stdout


def edit(source, commands):
    run('debugfs', '-w', '-f', '-', source, commands='\n'.join(commands)+'\n')


def geometry(source):
    data = run('dumpe2fs', '-h', source)
    fields = dict(re.findall(r'^([A-Za-z ]+): +([0-9]+)$', data, re.M))
    assert int(fields['Block size']) == B and int(fields['Block count']) == BLOCKS
    return int(fields['Free blocks']), int(fields['Inodes per group'])


def extents(source):
    output = run('debugfs', '-R', 'extents '+NAME, source)
    rows = []
    for line in output.splitlines()[1:]:
        depth, maximum = map(int, re.match(r'\s*(\d+)/\s*(\d+)', line).groups())
        if maximum != depth:
            continue
        start, last, physical, end, length = map(int, re.search(
            r'(\d+) -\s*(\d+)\s+(\d+) -\s*(\d+)\s+(\d+) Uninit$', line).groups())
        assert end-physical+1 == last-start+1 == length
        rows.append((start, physical, length))
    assert rows
    return rows


def fingerprint(source):
    rows = extents(source)
    digest = sha256(repr(rows).encode()).hexdigest()
    print('unwritten', len(rows), 'blocks', sum(row[2] for row in rows), digest, flush=True)
    return digest


def fragment(source):
    free, ipg = geometry(source)
    assert ipg == 128 and free > BLOCKS * .98
    listing = run('debugfs', '-R', 'ls -p /', source)
    assert NAME+'/' not in listing
    # Reserve enough for the external extent nodes even before punching.
    size = free - 4096
    edit(source, [f'write /dev/null {NAME}', f'fallocate {NAME} 0 {size-1}',
                  f'sif {NAME} size {size*B}'])
    rows = extents(source)
    assert sum(row[2] for row in rows) == size
    # Keep a header candidate near each end. Translate through actual leaf
    # mappings as physical blocks and file offsets need not agree.
    slots = [BLOCKS % STEP // 5, BLOCKS - STEP + STEP*4//5]
    cuts, others = [], []
    for logical, physical, length in rows:
        if length < 2*WIDTH:
            continue
        center = next((x for x in slots if physical+WIDTH <= x < physical+length-WIDTH), None)
        offset = logical + (center-physical if center else length//2) - WIDTH//2
        (cuts if center else others).append(offset)
    assert len(others) >= COUNT and len(cuts) == 2, (len(others), cuts)
    selected = others[:COUNT-len(cuts)] + cuts
    edit(source, [f'punch {NAME} {i} {i+WIDTH-1}' for i in selected])
    expected = size - COUNT*WIDTH
    assert sum(row[2] for row in extents(source)) == expected
    return fingerprint(source)


def free_map(source):
    # dumpe2fs prints one list per group. Join runs across group boundaries.
    gaps = []
    for line in run('dumpe2fs', source).splitlines():
        if not line.startswith('  Free blocks:'):
            continue
        for item in line.split(':')[1].replace(',', ' ').split():
            values = item.split('-')
            first, end = int(values[0]), int(values[-1])+1
            if gaps and gaps[-1][1] == first:
                gaps[-1] = (gaps[-1][0], end)
            else:
                gaps.append((first, end))
    free, ipg = geometry(source)
    largest = max(b-a for a,b in gaps)
    assert free == sum(b-a for a,b in gaps)
    print(f'ipg={ipg} free={free} used={100*(1-free/BLOCKS):.4f}% '
          f'runs={len(gaps)} longest={largest}', flush=True)
    return gaps


def control(source, target_free):
    # One allocation of almost the same size. Compensate for the blocks
    # allocated to the extent tree, so both filesystems have equal free space.
    free, ipg = geometry(source)
    assert ipg == 128 and free > BLOCKS * .98
    size = free - target_free
    edit(source, [f'write /dev/null {NAME}', f'fallocate {NAME} 0 {size-1}',
                  f'sif {NAME} size {size*B}'])
    overhead = target_free - geometry(source)[0]
    assert 0 < overhead < WIDTH
    edit(source, [f'punch {NAME} {size-overhead} {size-1}'])
    assert geometry(source)[0] == target_free


def reservation(output, free):
    meta = dict(re.findall(r'(\w+)=(\d+)', output.splitlines()[0]))
    areas = []
    for line in output.splitlines():
        if not line.startswith('journal_range '):
            continue
        v = dict(item.split('=') for item in line.split()[1:])
        a, b = int(v['start']), int(v['end'])
        assert a < b and any(x <= a < b <= y for x,y in free), (a,b)
        areas.append((v['kind'], int(v['offset']), a, b-a))
    spans = sorted((a, a+n) for _,_,a,n in areas)
    assert all(x[1] <= y[0] for x,y in zip(spans, spans[1:]))
    assert len(areas) == int(meta['map_entries']) + 5
    assert sum(b-a for a,b in spans) == int(meta['reserved_blocks'])
    print('reservation', len(areas)-5, 'map_blocks', meta['map_blocks'],
          'reserved', meta['reserved_blocks'], flush=True)
    return areas


def image_test():
    from pathlib import Path
    from runpy import run_path

    assert Path.cwd() == Path('/tmp')
    suite = Path(__file__).resolve().parent
    check = run_path(suite/'populated.py')['check']
    check_map = run_path(suite/'converter-fragmented.py')['check_map']
    image = 'test.img'
    other = 'control.img'
    before = free_map(image)
    used = geometry(image)[0] - 4096
    digest = fragment(image)
    gaps = free_map(image)
    assert len(gaps) >= COUNT and max(b-a for a,b in gaps) < 8192
    control(other, geometry(image)[0])
    control_gaps = free_map(other)
    assert max(b-a for a,b in control_gaps) > 100000
    run('e2fsck', '-fn', other)

    def plan(path, free):
        text = run('target/release/ext4-group-analyze', '--image', path, '--ipg', '64',
                   '--bootstrap-journal', 'auto', '--map-memory-mib', '1')
        return reservation(text, free)

    baseline = plan(other, control_gaps)
    areas = plan(image, gaps)
    assert len(baseline)-5 <= 8 and len(areas)-5 > 128
    # A deliberately invalid reservation must be rejected even with the same
    # number of blocks in the report.
    assert gaps[0][0] > 1
    try:
        reservation('map_entries=0 reserved_blocks=10\n' + ''.join(
            f'journal_range kind=A offset=0 start={i} end={i+2}\n' for i in range(0,10,2)), gaps)
    except AssertionError:
        pass
    else:
        raise AssertionError('reserved occupied blocks')

    def verify(ipg):
        run('e2fsck', '-fn', image)
        assert geometry(image)[1] == ipg and fingerprint(image) == digest
        return check(image, extra_file=(NAME, used*4096))

    def convert(action, *args):
        return run('target/release/ext4-group-convert', action, '--image', image,
                   '--progress=off', '--isolated', '--memory-gib', '16', *args)

    original = verify(128)
    ready = convert('prepare', '--ipg', '64', '--map-memory-mib=1', '--verify-data', 'full', '--pause-before-commit')
    assert 'paused PREPARED' in ready
    op = re.search(r'operation op=([0-9a-f]{32}) ', ready)[1]
    # Exercise the same offset-based reads as on a partition, without
    # requesting a single buffer the size of the volume.
    with open(image, 'rb') as f:
        class Pages:
            def __getitem__(self, span):
                f.seek(span.start)
                data = f.read(span.stop - span.start)
                assert len(data) == span.stop - span.start
                return data

        check_map(Pages(), areas, [row[2] for row in areas[:2]])
    print('both maps match the reservation', flush=True)
    assert 'paused VERIFIED' in convert('apply', '--op', op)
    assert verify(64) == original
    assert 'cleaned phase=7 ' in convert('rollback', '--op', op)
    assert 'journal=not_found' in run('target/release/ext4-group-convert', 'status', '--image', image)
    assert verify(128) == original and free_map(image) == gaps
    with open(image, 'rb') as f:
        for _, _, a, n in areas:
            f.seek(a*B)
            assert f.read(n*B) == bytes(n*B), (a,n)
    edit(image, [f'rm {NAME}'])
    run('e2fsck', '-fn', image)
    assert check(image) == original and free_map(image) == before
    print('pressure: placement, data, links, erasure and rollback OK')


if not __debug__:
    raise SystemExit('requires Python assertions')
if __name__ == '__main__':
    image_test()
