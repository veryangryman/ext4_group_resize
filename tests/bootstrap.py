# SPDX-License-Identifier: GPL-2.0-only
"""Compare the pre-sort envelope against an independent external write-set run."""
from hashlib import file_digest
from pathlib import Path
import resource
import subprocess as sp
from tempfile import TemporaryDirectory

exe = '/tmp/target/release/ext4-group-analyze'
assert Path.cwd() == Path('/tmp') and __debug__


def no_files():
    resource.setrlimit(resource.RLIMIT_AS, (96 << 20, 96 << 20))
    resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))


def fields(line):
    return dict(pair.split('=', 1) for pair in line.split()[1:])


def bootstrap(image, *args, fail=None, rc=1):
    p = sp.run([exe, '--image', image, '--bootstrap-journal=auto', *args],
               capture_output=True, text=True, preexec_fn=no_files)
    if fail:
        assert p.returncode == rc and not p.stdout and fail in p.stderr, p
        return
    assert p.returncode == 0 and not p.stderr, p
    return p.stdout.splitlines()


def compare(image, ipg, policy, memory, excluded=()):
    budget = f'--map-memory-mib={memory}'
    target = [f'--ipg={ipg}', f'--inode-policy={policy}']
    options = [f'--reserve-range={a}..{b}' for a, b in excluded]
    header, bound, *rows = bootstrap(image, budget, *target, *options)
    assert header.startswith('bootstrap=candidate ') and bound.startswith('bootstrap_bound=write_set ')
    assert [header,bound,*rows] == bootstrap(image, budget, *target, *options, '--scratch-blocks=auto')
    info, upper = fields(header), fields(bound)
    assert info['target']=='unchecked' and upper['ipg']==str(ipg) and upper['policy']==policy
    assert int(upper['refs_bound']) == int(upper['expected_refs']) <= 341*int(upper['directory_blocks'])
    assert int(upper['walk_rows_bound']) == 3*int(upper['expected_refs'])
    copy, scratch = (int(upper[k]) for k in ('copy_blocks', 'scratch_blocks'))
    n, u, m = (int(upper[k]) for k in ('write_blocks', 'undo_blocks', 'pairs'))
    assert copy == 1 + (n+45)//46 + (m+511)//512 + n + u
    assert scratch == 2 + max(copy,int(upper['sort_pages'])) + int(upper['saved_pages'])
    manual = sp.run([exe,'--image',image,budget,f'--bootstrap-journal={copy}',
                     f'--scratch-blocks={scratch}',*options],text=True,capture_output=True,
                    check=True,preexec_fn=no_files)
    assert manual.stdout.splitlines() == [header,*rows]
    ranges = sorted((int(r['start']),int(r['end'])) for r in map(fields,rows))
    assert sum(b-a for a,b in ranges)==int(info['reserved_blocks'])
    assert all(b<=x for (_,b),(x,_) in zip(ranges,ranges[1:]))
    assert all(b<=x or y<=a for a,b in excluded for x,y in ranges)
    options.extend(f'--reserve-range={a}..{b}' for a,b in ranges)
    # Once J is fixed, no new journal or placement retries are requested.
    with TemporaryDirectory(dir='/tmp') as tmp:
        args = [exe,'--image',image,budget,*target,'--stats',f'--index-dir={tmp}',
                '--write-map','--table-map',*options]
        with sp.Popen(args,stdout=sp.PIPE,stderr=sp.PIPE,text=True) as run:
            copies, policies = [], set()
            tables = writes = 0
            for line in run.stdout:
                if line.startswith('journal_plan '):
                    r = fields(line)
                    assert int(r['pairs']) <= m
                    copies.append(int(r['one_copy_blocks']))
                elif line.startswith('write_set=verified '):
                    r = fields(line)
                    policies.add(r['policy'])
                    assert int(r['write_blocks'])<=n and int(r['undo_blocks'])<=u
                elif line.startswith(('table ','write_range ')):
                    r = fields(line)
                    if line.startswith('table '):
                        tables += 1
                        a,b = map(int,r['new'].split('..'))
                    else:
                        writes += 1
                        a,b = int(r['start']),int(r['end'])
                    assert all(b<=x or y<=a for x,y in ranges),line
            log = run.stderr.read()
            assert run.wait()==0 and tables and writes,log
    assert policies == ({'hybrid','full'} if policy=='full' else {'hybrid'})
    actual, = [fields(l) for l in log.splitlines() if l.startswith('scratch_estimate=run ')]
    assert max(copies)==int(actual['max_copy_blocks'])<=copy
    for k, name in [('sort_pages_bound','sort_pages'),('merge_points','merge_points'),
                    ('saved_pages','saved_pages'),('scratch_bound_blocks','scratch_blocks')]:
        assert int(actual[k])<=int(upper[name]),(image,k,actual,upper)
    print(f"bootstrap auto: {image} {ipg}/{policy} D={max(copies)}/{copy} "
          f"S={actual['scratch_bound_blocks']}/{scratch} tables={tables} ranges={writes}")
    return upper, actual


def sparse_directories():
    # Many short directories. Exercise all three layouts with and without
    # merges and compare to a real external plan excluding exactly this J.
    with TemporaryDirectory(dir='/tmp') as tmp:
        tree, image = Path(tmp)/'tree', Path(tmp)/'dirs.img'
        tree.mkdir()
        for i in range(1600):
            folder = tree/str(i)
            folder.mkdir()
            for j in range(15):
                (folder/str(j)).write_bytes(b'x')
        with image.open('xb') as f:
            f.truncate(2 << 30)
        sp.run(['mkfs.ext4', '-q', '-b', '4096', '-I', '256', '-g', '2048', '-G', '16',
                '-N', '131072', '-J', 'size=4', '-O', 'meta_bg,^resize_inode,^orphan_file,^metadata_csum_seed',
                '-E', 'lazy_itable_init=1,lazy_journal_init=1,nodiscard', '-d', tree, image], check=True)
        image.chmod(0o444)
        for policy in ('hybrid', 'full'):
            for memory in (1, 64):
                upper, actual = compare(image, 128, policy, memory)
                assert int(upper['expected_refs']) == 5 + 1600*(3+15)
                assert int(upper['sort_pages']) < int(upper['copy_blocks'])
                assert (int(actual['saved_pages']) > 0) == (memory == 1)
                assert (int(upper['saved_pages']) > 0) == (memory == 1)


def digest(image):
    with image.open('rb') as f:
        return file_digest(f,'sha256').digest()


tree = Path('number-tree')
before = digest(tree)
compare(tree,64,'hybrid',1,[(283,315),(3226,3232)])
compare(tree,80,'full',2)
compare(tree,512,'full',1)
compare(tree,896,'full',1)
bootstrap(tree,'--ipg=16',fail='target cannot hold')
bootstrap(tree,'--ipg=512',fail='requires full')
bootstrap(tree,'--ipg=32768',fail='bootstrap capacities')
bootstrap('recommend-stable.img','--ipg=512','--inode-policy=full',fail='stable_inodes')
bootstrap('bootstrap-bad.img','--ipg=256',fail='bootstrap overlap')
for args in [[], ['--ipg=64,80'], ['--ipg=64','--index-dir=/tmp'],
             ['--ipg=64','--scratch-blocks=20'], ['--ipg=64','--journal-map']]:
    bootstrap(tree,*args,fail='bootstrap requires',rc=2)
assert digest(tree)==before
compare('wide.img',32,'hybrid',1)
sparse_directories()
