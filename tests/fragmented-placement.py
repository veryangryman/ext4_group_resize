# SPDX-License-Identifier: GPL-2.0-only
"""Fixed geometry and inode count. Run only in the private tmpfs of analyzer.sh."""
from pathlib import Path
import re
import subprocess as sp

binary = '/tmp/target/release/ext4-group-analyze'
image = Path('fragmented.img')
scratch = Path('fragments')
scratch.mkdir()


def debug(cmd):
    return sp.check_output(['debugfs', '-w', '-R', cmd, image], text=True)


def analyze(*args, disk=True):
    before = image.stat()
    opts = ['--map-memory-mib=1', '--index-dir', scratch] if disk else []
    result = sp.run([binary, '--image', image, '--stats', *opts, *args],
                    text=True, capture_output=True, check=True)
    assert image.stat().st_ctime_ns == before.st_ctime_ns
    assert not list(scratch.iterdir())
    assert ('external_index=anonymous' in result.stdout) == disk
    report = [s.split(' map_bytes=')[0] for s in result.stdout.splitlines()
              if not s.startswith('external_index=')]
    stats = {k: int(v) for k, v in re.findall(r'(\w+)=(\d+)', result.stderr)}
    return report, stats


with image.open('xb') as f:
    f.truncate(4 << 30)
sp.run(['mkfs.ext4', '-q', '-b', '4096', '-g', '32768', '-I', '256', '-N', '2048',
        '-O', 'meta_bg,^resize_inode,^orphan_file', image], check=True)
debug('write /dev/null /data')
debug('fallocate /data 0 799999')
debug('sif /data size 3276800000')

# Punch alternate logical blocks. Extent metadata itself also consumes blocks,
# so measure physical fragmentation separately with e2fsprogs.
previous = 0
for holes in (0, 100000, 400000):
    if holes:
        image.chmod(0o600)
        with sp.Popen(['debugfs', '-w', '-f', '-', image], stdin=sp.PIPE,
                      stdout=sp.DEVNULL, text=True) as proc:
            for i in range(2 * previous + 1, 2 * holes, 2):
                proc.stdin.write(f'punch /data {i} {i}\n')
        assert proc.returncode == 0
    previous = holes
    image.chmod(0o444)
    sp.run(['e2fsck', '-fn', image], stdout=sp.DEVNULL, check=True)
    report = sp.check_output(['debugfs', '-R', 'freefrag', image], text=True)
    gaps = int(re.search(r'Num\. free extent:\s*(\d+)', report)[1])
    assert gaps > holes * .95 if holes else gaps < 100
    options = ['--ipg=16', '--table-map']
    external, stats = analyze(*options)
    assert external == analyze(*options, disk=False)[0]
    assert sum(s.startswith('table ') for s in external) == 3 * 32
    rss = stats['peak_rss_kib']
    if not holes:
        control = rss
    assert 0 < rss <= control + 4096, (control, rss)
    # Table-only plans have no sorted directory reference stream. The
    # placement files must still contribute to both traffic counters.
    _, inventory = analyze('--inventory')
    for metric in ('index_read_bytes', 'index_write_bytes'):
        assert stats[metric] - inventory[metric] >= 17 * gaps, (stats, inventory)
    print('external placement:', holes, 'holes,', gaps, 'free extents,', rss, 'KiB RSS,',
          stats['index_read_bytes'], 'bytes read,', stats['index_write_bytes'], 'written')

options = ['--ipg=16,96', '--table-map', '--journal-map']
external, stats = analyze(*options)
assert external == analyze(*options, disk=False)[0]
assert sum(s.startswith('journal_space=found ') for s in external) == 6
assert stats['peak_rss_kib'] <= control + 4096
print('external placement: both directions with journal match RAM', stats)
