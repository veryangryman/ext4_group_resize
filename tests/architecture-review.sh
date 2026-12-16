#!/bin/bash
# Fixed synthetic images only. No host mounts or network.
set -eu
exec bwrap --ro-bind / / --unshare-net --unshare-pid --proc /proc --dev /dev \
  --tmpfs /tmp --chdir /tmp --setenv PATH /usr/sbin:/usr/bin:/bin --setenv LC_ALL C \
  /bin/bash -seu <<'LAB'
python3 -I - <<'PY'
from pathlib import Path
import subprocess as sp

def run(*args):
    return sp.run(args, check=True, capture_output=True, text=True).stdout.strip()

G, window = 32768, 262144
source, target, used = 64455865210, 75198509434, 167651696
groups = [(b + G - 1) // G for b in (source, target, 2 * target)]
assert groups == [1967037, 2294877, 4589753]
for n, maximum in zip(groups[1:], (1856, 928)):
    valid = [p for p in range(16, 32769, 16)
             if groups[0] * p >= used and n * p < 2**32]
    assert (min(valid), max(valid)) == (96, maximum)
    assert n * (maximum + 16) >= 2**32
    print('groups=%d P=%d..%d by U and counter only' % (n, min(valid), max(valid)))

def grid(size, denominator):
    for end in range(size, 0, -window):
        start = max(0, end - window)
        for k in (1, denominator - 1):
            x = start + (end - start) * k // denominator
            if x and x + 1 < end:
                yield x

def free_pairs(xs, occupied):
    return [x for x in xs if not ({x, x+1} & occupied)]

assert free_pairs([10, 20, 30], {11, 20}) == [30]
assert list(grid(window, 4)) == [65536, 196608]
assert list(grid(window, 3)) == [87381, 174762]
assert list(grid(window, 5)) == [52428, 209715]
for d in (4, 3, 5):
    for size, count in ((target, 573720), (2*target, 1147440)):
        assert sum(1 for _ in grid(size, d)) == count

def occupied_blocks(image, blocks):
    taken = set()
    for b in sorted(blocks):
        state = run('debugfs', '-R', 'testb %d' % b, image)
        if state == 'Block %d marked in use' % b:
            taken.add(b)
        else:
            assert state == 'Block %d not in use' % b, (b, state)
    return taken

for gib in (1, 2):
    for flex in (2, 16):
        image = 'disk-%d-%d' % (gib, flex)
        size = gib * window
        with Path(image).open('xb') as f:
            f.truncate(size * 4096)
        run('mkfs.ext4', '-q', '-b', '4096', '-I', '256', '-g', str(G),
            '-G', str(flex), '-O',
            '64bit,metadata_csum,meta_bg,^resize_inode,flex_bg,^orphan_file,^metadata_csum_seed', image)
        run('e2fsck', '-fn', image)
        h = dict((k, v.strip()) for k, v in (s.split(':', 1)
                 for s in run('dumpe2fs', '-h', image).splitlines() if ':' in s))
        for key, value in [('Block size',4096), ('Block count', size),
                           ('Blocks per group', G), ('Flex block group size', flex)]:
            assert int(h[key]) == value, (key, h[key])
        free = int(h['Free blocks'])
        assert free > size * 9 // 10
        bitmaps = {int(row.split(':')[4]) for row in run('dumpe2fs', '-g', image).splitlines()
                   if row and row[0].isdigit()}
        assert len(bitmaps) == size // G
        for d in (4, 3, 5):
            xs = list(grid(size, d))
            assert len(xs) == 2 * gib and len(set(xs)) == len(xs)
            blocks = {b for x in xs for b in (x, x+1)}
            assert len(blocks) == 4 * gib
            occupied = occupied_blocks(image, blocks)
            available = free_pairs(xs, occupied)
            print('%d GiB flex=%d free=%d/%d grid=1/%d pairs=%d/%d bitmap_hits=%d' %
                  (gib, flex, free, size, d, len(available), len(xs), len(blocks & bitmaps)))
            expected = blocks if d == 4 and flex == 2 else set()
            assert occupied == expected == blocks & bitmaps
            assert available == ([] if expected else xs)
# Independently check short windows, including a counterexample for fifths.
# With bigalloc only measure allocation, never run the converter.
for mib, group, flex, cluster, expected in [
        (31, 1024, 16, False, [2, 1, 2]),
        (640, G, 2, False, [2, 2, 0]),
        (768, G, 2, False, [2, 0, 2]),
        (1024, G, 2, True, [2, 2, 2])]:
    disk = Path(f'extra-{mib}')
    with disk.open('xb') as f:
        f.truncate(mib << 20)
    features = 'meta_bg,^resize_inode,^orphan_file,^metadata_csum_seed'
    opts = ['-C','65536'] if cluster else []
    run('mkfs.ext4','-q','-b','4096','-I','256','-g',str(group),'-G',str(flex),
        '-O', features + (',bigalloc' if cluster else ''), *opts, disk)
    run('e2fsck','-fn',disk)
    h = dict((k, v.strip()) for k, v in (s.split(':', 1)
             for s in run('dumpe2fs','-h',disk).splitlines() if ':' in s))
    assert int(h['Block count']) == mib * 256 and int(h['Block size']) == 4096
    assert int(h['Flex block group size']) == flex
    assert int(h['Blocks per group']) == group * (16 if cluster else 1)
    if cluster:
        assert int(h['Cluster size']) == 65536
    counts = []
    for d in (4, 3, 5):
        xs = list(grid(mib * 256, d))
        occupied = occupied_blocks(disk, {b for x in xs for b in (x, x+1)})
        counts.append(len(free_pairs(xs, occupied)))
        if mib == 31 and d == 3:
            journal = set(map(int, run('debugfs', '-R', 'blocks <8>', disk).split()))
            assert occupied == {2645,2646} <= journal
    print(f'{mib} MiB flex={flex} bigalloc={cluster} quarters/thirds/fifths={counts}')
    assert counts == expected
PY
LAB
