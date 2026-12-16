# SPDX-License-Identifier: GPL-2.0-only
"""Run only inside the private tmpfs created by analyzer.sh."""
import hashlib
from pathlib import Path
import resource
import subprocess as sp

binary = '/tmp/target/release/ext4-group-analyze'
work = Path('scratch-index')
work.mkdir()
seed = 'c0ffee00' * 4


def run(image, *args, status=0, short=False):
    def limits():
        resource.setrlimit(resource.RLIMIT_AS, (96 << 20, 96 << 20))
        if short:
            resource.setrlimit(resource.RLIMIT_FSIZE, (short, short))

    result = sp.run([binary, '--image', image, *args], capture_output=True,
                    preexec_fn=limits, restore_signals=False, text=True)
    assert not list(work.iterdir())
    assert result.returncode == status, (result.stderr, result.returncode)
    if status:
        assert not result.stdout
        return result.stderr
    if '--stats' in args:
        line, = [s for s in result.stderr.splitlines() if s.startswith('index_read_bytes=')]
        print(image, line)
        if '--build-tables' in args or '--group-map' in args:
            v, = [s for s in result.stderr.splitlines() if s.startswith('virtual_read_blocks=')]
            total = sum(int(s.split('read_blocks=')[-1]) for s in result.stdout.splitlines()
                        if s.startswith(('virtual_tables=verified ', 'virtual_links=verified ')))
            assert total and v == f'virtual_read_blocks={total} virtual_read_bytes={total*4096}'
            ios = [dict(kv.split('=') for kv in s.split()[1:])
                   for s in result.stderr.splitlines() if s.startswith('projection_io ')]
            assert len(ios) == sum(s.startswith('virtual_tables=verified ') for s in result.stdout.splitlines())
            assert sum(int(r['read_blocks']) for r in ios) == total
            for row in ios:
                blocks = sum(int(row[k + '_blocks']) for k in
                             ('inode', 'compare', 'inode_bitmap', 'primary_gdt',
                              'backup_gdt', 'super', 'link'))
                assert blocks == int(row['read_blocks'])
                compared, batches = int(row['compare_blocks']), int(row['compare_requests'])
                assert batches <= compared <= batches * 32
                assert int(row['read_requests']) == blocks - compared + batches
        if '--inode-map' in args or '--plan-inodes' in args or '--group-map' in args:
            plan, = [s for s in result.stderr.splitlines() if s.startswith('assignment_sorts=')]
            print(image, plan)
            values = dict(kv.split('=') for kv in plan.split())
            builds=[s for s in result.stdout.splitlines() if s.startswith('virtual_tables=verified ')]
            moved=sum(' rekeyed=0 ' not in s for s in builds)
            # Sort references, data, original walk, one walk per plan,
            # and target pairs only for mappings that actually move inodes.
            links = [s for s in result.stdout.splitlines() if s.startswith('virtual_links=verified ')]
            edits = [int(s.split(' edits=')[1].split()[0]) for s in links]
            # Physical edits have their own sort only for nonempty streams.
            assert int(values['assignment_sorts']) == 3 + len(builds) + moved + sum(bool(n) for n in edits)
            if links:
                assert len(links)==len(builds)
                print('external links: edited entries per plan', edits)
            if '--ipg=32768' in args:
                assert len(builds)==6 and moved>0
                assert len(edits)==6 and min(edits)==0 and max(edits)>10922
                print('external tables: sorted assignments for',moved,'of',len(builds),'plans')
            if image == tree:
                assert int(values['assignment_merge_passes']) >= 4
                assert int(values['peak_assignment_bytes']) > 1 << 20
                # Searching full object records repeatedly took >200 times
                # the working set on this exact fixture, vs <10 after joining.
                io = dict(item.split('=') for item in line.split())
                assert int(io['index_read_bytes']) < 32 * int(values['peak_assignment_bytes'])
        assert all(int(item.split('=')[1]) > 0 for item in line.split())
    return result.stdout.splitlines()


def compare(image, *options):
    args = [*options, '--manifest-seed', seed]
    ram = run(image, *args, '--map-memory-mib=4')
    disk = run(image, *args, '--map-memory-mib=1', '--stats', '--index-dir', work)
    info, = (s for s in disk if s.startswith('external_index='))
    disk.remove(info)
    assert len(disk) == len(ram)
    for a, b in zip(disk, ram):
        if a.startswith('inventory='):
            assert int(a.split(' map_bytes=')[1]) <= 1 << 20
            a, b = a.split(' map_bytes=')[0], b.split(' map_bytes=')[0]
        assert a == b, (a, b)
    print(image, info)
    return dict(item.split('=') for item in info.split())


image = 'many-groups'
before = Path(image).stat()
info = compare(image, '--block-map', '--build-tables', '--ipg=32,64,96',
               '--verify-data=files', '--sample-ppm=500000')
assert (info['runs'], info['merge_passes']) == ('3', '1')
assert int(info['peak_index_bytes']) > int(info['index_bytes']) > 1 << 20
for bad in ['missing-directory', image]:
    assert 'open index directory' in run(image, '--index-dir', bad, status=1)
assert 'O_TMPFILE' in run(image, '--index-dir', '/', status=1)
# An unchanged layout still needs a journal if scratch space was requested.
for opt in ['--journal-map', '--plan-journal']:
    result = run(image, '--index-dir', work, opt, '--scratch-blocks=17', '--map-memory-mib=1')
    assert any(s.startswith('journal_space=found ') and 'purpose=planning_only' in s for s in result)
    assert any(s.startswith('journal_range ') for s in result) == (opt == '--journal-map')
assert 'write external index page' in run(image, '--index-dir', work, short=4096, status=1)
assert Path(image).stat().st_ctime_ns == before.st_ctime_ns

# 4400 directories exceed 16 pages of 255 rows. 26400 targets exceed
# 48 pages of 510 rows. Force dirty evictions and a second coverage scan.
tree = Path('index-tree.img')
with tree.open('xb') as f:
    f.truncate(192 << 20)
sp.run(['mkfs.ext4', '-q', '-b', '4096', '-I', '256', '-N', '32768',
        '-O', 'resize_inode,^meta_bg,^orphan_file', tree], check=True)
Path('index-data').write_bytes(b'z' * 5000)
commands = []
for i in range(4400):
    commands.extend([f'mkdir /d{i}', f'write index-data /d{i}/data'])
    commands.extend(f'write /dev/null /d{i}/f{j}' for j in range(4))
debug = sp.run(['debugfs', '-w', '-f', '-', tree], input='\n'.join(commands)+'\n',
       text=True, capture_output=True, check=True)
assert debug.stdout.count('Allocated inode:') == 22000, debug.stderr[:1000]
sp.run(['e2fsck', '-fn', tree], stdout=sp.DEVNULL, check=True)
tree.chmod(0o444)


def digest():
    with tree.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').digest()


initial = digest()
summary = run(tree, '--index-dir', work, '--map-memory-mib=1')
assert any('visible_objects=26402 ' in s for s in summary), summary
for opts in [('--verify-data=blocks', '--sample-bytes=16777216'),
             ('--verify-data=files', '--sample-ppm=500000')]:
    compare(tree, '--table-map', '--ipg=16384,32768', *opts)
# A single full pass on the same tables, including all verbose changes.
assert 'memory limit reached' in run(tree, '--plan-inodes', '--map-memory-mib=1', status=1)
compare(tree, '--group-map', '--link-map', '--inode-map', '--inode-policy=full', '--verify-data=files', '--sample-ppm=500000')
# Restrict the maximum file length only after allowing the original indexes
# and reference stream. The source-object index alone exceeds this limit.
assert 'write external index page' in run(tree, '--plan-inodes', '--index-dir', work,
    '--map-memory-mib=1', short=1048576, status=1)
assert digest() == initial
print('external index: bounded runs, address limit, dirty evictions, manifests and I/O failures OK')

# Cross the 32767-pair sort boundary with a fully occupied source. The
# enlarged target's first group must receive all 32768 records, leaving
# its second group empty. No entries are renumbered in hybrid.
tree.chmod(0o600)
fill = ''.join(f'write /dev/null /d{i%4400}/extra{i}\n' for i in range(32768-26411))
debug = sp.run(['debugfs','-w','-f','-',tree],input=fill,text=True,capture_output=True,check=True)
assert debug.stdout.count('Allocated inode:') == 6357, debug.stderr[:1000]
sp.run(['e2fsck','-fn',tree],stdout=sp.DEVNULL,check=True)
tree.chmod(0o444)
initial=digest()
compare(tree,'--group-map','--build-links','--ipg=32768','--inode-policy=full','--verify-data=metadata')
out=run(tree,'--group-map','--ipg=32768','--index-dir',work,'--map-memory-mib=1')
groups=[dict(kv.split('=',1) for kv in s.split()[1:]) for s in out if s.startswith('virtual_group ')]
assert len(groups)==6
for row in groups:
    n=int(row['group'])*32768
    assert int(row['free_inodes'])==int(row['unused'])==n
assert digest()==initial
print('external tables: 32768 assignments across sorted runs, full and empty groups OK')
