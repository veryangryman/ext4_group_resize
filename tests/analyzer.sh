#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# All test data, Cargo metadata and build outputs live in private tmpfs.
set -eu
case "${1-}" in
  ""|converter|audit|lifecycle|discovery|qemu|qemu-faults|qemu-device|qemu-device-power|qemu-device-faults|qemu-device-decisions|qemu-device-final|qemu-device-undo|qemu-device-repeat|qemu-device-partition|qemu-device-cli-cancelled|qemu-device-cli-empty-cancelled|qemu-device-cli-cancel-streams|qemu-device-cli-cancel-fixed|qemu-device-cli-cancel-maps|qemu-device-cli-empty-streams|qemu-device-cli-empty-fixed|qemu-device-cli-empty-maps|qemu-device-cli-commit-streams|qemu-device-cli-commit-fixed|qemu-device-cli-commit-maps|qemu-device-cli-rollback-streams|qemu-device-cli-rollback-fixed|qemu-device-cli-rollback-maps|qemu-device-cli-applying|qemu-device-cli-apply-progress|qemu-device-cli-rollback-progress|qemu-device-cli-rollback|qemu-device-cli-rolled-back|qemu-device-cli-verified|qemu-device-cli-committed|qemu-device-cli-faults|qemu-device-cli-relocate|qemu-device-cli-relocate-faults|qemu-device-cli-relocate-cleanup|qemu-device-cli-relocate-multi|qemu-device-cli-relocate-multi-apply|qemu-device-cli-relocate-multi-rollback|qemu-device-cli-relocate-multi-commit|qemu-device-cli-relocate-multi-cleanup|qemu-device-cli-relocate-multi-applying|qemu-device-cli-relocate-multi-undo|qemu-device-cli-relocate-multi-switch|qemu-device-cli-relocate-multi-erase-commit|qemu-device-cli-relocate-multi-erase-rollback|qemu-device-cli-relocate-multi-readback-commit|qemu-device-cli-relocate-multi-readback-rollback|qemu-device-cli-relocate-multi-fixed-commit|qemu-device-cli-relocate-multi-fixed-rollback|qemu-device-cli-relocate-multi-slots-commit|qemu-device-cli-relocate-multi-slots-rollback|qemu-device-cli-binding|qemu-device-cli-mirror|qemu-device-cli-mirror-faults|qemu-device-cli-mirror-reopen-write|qemu-device-cli-mirror-reopen-flush|qemu-device-cli-mirror-reopen-flush-late|qemu-device-cli-mirror-rebind|qemu-device-cli-mirror-adopt|qemu-device-fragmented|qemu-device-roundtrip|qemu-device-policy|qemu-device-policy-errors|qemu-device-verify|qemu-device-verify-errors|qemu-device-ranges|qemu-device-range-errors|qemu-device-convert|qemu-device-commit|qemu-device-apply|qemu-device-resume|qemu-device-prepare|qemu-device-grid|qemu-device-grid-replay|qemu-device-status|qemu-device-geometry|qemu-device-binding) ;;
  *) echo "usage: bash tests/analyzer.sh [converter|audit|lifecycle|discovery|qemu|qemu-faults|qemu-device|qemu-device-power|qemu-device-faults|qemu-device-decisions|qemu-device-final|qemu-device-undo|qemu-device-repeat|qemu-device-partition|qemu-device-cli-cancelled|qemu-device-cli-empty-cancelled|qemu-device-cli-cancel-streams|qemu-device-cli-cancel-fixed|qemu-device-cli-cancel-maps|qemu-device-cli-empty-streams|qemu-device-cli-empty-fixed|qemu-device-cli-empty-maps|qemu-device-cli-commit-streams|qemu-device-cli-commit-fixed|qemu-device-cli-commit-maps|qemu-device-cli-rollback-streams|qemu-device-cli-rollback-fixed|qemu-device-cli-rollback-maps|qemu-device-cli-applying|qemu-device-cli-apply-progress|qemu-device-cli-rollback-progress|qemu-device-cli-rollback|qemu-device-cli-rolled-back|qemu-device-cli-verified|qemu-device-cli-committed|qemu-device-cli-faults|qemu-device-cli-relocate|qemu-device-cli-relocate-faults|qemu-device-cli-relocate-cleanup|qemu-device-cli-relocate-multi|qemu-device-cli-relocate-multi-apply|qemu-device-cli-relocate-multi-rollback|qemu-device-cli-relocate-multi-commit|qemu-device-cli-relocate-multi-cleanup|qemu-device-cli-relocate-multi-applying|qemu-device-cli-relocate-multi-undo|qemu-device-cli-relocate-multi-switch|qemu-device-cli-relocate-multi-erase-commit|qemu-device-cli-relocate-multi-erase-rollback|qemu-device-cli-relocate-multi-readback-commit|qemu-device-cli-relocate-multi-readback-rollback|qemu-device-cli-relocate-multi-fixed-commit|qemu-device-cli-relocate-multi-fixed-rollback|qemu-device-cli-relocate-multi-slots-commit|qemu-device-cli-relocate-multi-slots-rollback|qemu-device-cli-binding|qemu-device-cli-mirror|qemu-device-cli-mirror-faults|qemu-device-cli-mirror-reopen-write|qemu-device-cli-mirror-reopen-flush|qemu-device-cli-mirror-reopen-flush-late|qemu-device-cli-mirror-rebind|qemu-device-cli-mirror-adopt|qemu-device-fragmented|qemu-device-roundtrip|qemu-device-policy|qemu-device-policy-errors|qemu-device-verify|qemu-device-verify-errors|qemu-device-ranges|qemu-device-range-errors|qemu-device-convert|qemu-device-commit|qemu-device-apply|qemu-device-resume|qemu-device-prepare|qemu-device-grid|qemu-device-grid-replay|qemu-device-status|qemu-device-geometry|qemu-device-binding]" >&2; exit 2 ;;
esac
cd "$(dirname "$0")/.."
exec bwrap --ro-bind / / --unshare-net --unshare-pid --proc /proc --dev /dev \
  --tmpfs /tmp --setenv E4GR_SUITE "${1:-all}" --setenv CARGO_TARGET_DIR /tmp/target --setenv CARGO_HOME /tmp/cargo \
  --setenv CARGO_NET_OFFLINE true --setenv LC_ALL C \
  --setenv PATH "$PATH:/usr/sbin:/usr/bin:/bin" /bin/bash -seu <<'LAB'
unset E4GR_TEST_BEFORE_SYNC
if [[ $E4GR_SUITE == qemu-device-geometry ]]; then
    # Independent negative control, built without the guest-only cfg.
    RUSTFLAGS='' cargo build --locked --offline --release --features converter --bin ext4-group-convert
fi
if [[ $E4GR_SUITE == qemu-device* ]]; then
    export RUSTFLAGS="--cfg e4gr_qemu"
fi
if [[ $E4GR_SUITE =~ ^qemu-device-(status|prepare|grid|grid-replay|fragmented|policy|policy-errors|verify|verify-errors|ranges|range-errors|convert|commit|apply|resume|roundtrip|cli-((commit|rollback|cancel|empty)-(streams|fixed|maps)|cancelled|empty-cancelled|applying|apply-progress|rollback-progress|faults|relocate|relocate-faults|relocate-cleanup|relocate-multi(-apply|-rollback|-commit|-cleanup|-applying|-undo|-switch|-(erase|readback|fixed|slots)-(commit|rollback))?|binding|mirror|mirror-faults|mirror-reopen-(write|flush|flush-late)|mirror-rebind|mirror-adopt|verified|committed|rollback|rolled-back))$ ]]; then
    cargo build --locked --offline --release --features converter --bin ext4-group-convert
    # Even with forged environment variables the executable needs the guest boot selection.
    guest=/tmp/target/release/ext4-group-convert
    "$guest" --help | grep -F 'status --guest-device'
    rc=0
    e4gr_guest=1 device=1 "$guest" status --guest-device >/tmp/diag 2>&1 || rc=$?
    [[ $rc == 1 ]]
    grep -F 'not the disposable guest' /tmp/diag
fi
if [[ $E4GR_SUITE == qemu* ]]; then
    cargo test --release --locked --offline --no-run --message-format=json > /tmp/units.json
    cargo build --locked --offline --release
    suite=$PWD/tests
    cd /tmp
    exec python3 -I "$suite/qemu-power.py"
fi
if [[ $E4GR_SUITE == converter ]]; then
    cargo build --locked --offline --release --features converter
    # Same format, different executable and version. Keep both in the
    # disposable namespace. No test-only controls in either executable.
    mkdir /tmp/other-version
    cp -R src native build.rs /tmp/other-version/
    # Generate a journal with the previous replay width for restart tests.
    sed -i 's/^const REPLAY_BATCH: usize = 64;$/const REPLAY_BATCH: usize = 8;/' \
        /tmp/other-version/src/journal/v5/live.rs
    for manifest in Cargo.toml Cargo.lock; do
        sed 's/^version = "[^"]*"$/version = "0.0.0-cross-test"/' "$manifest" > "/tmp/other-version/$manifest"
    done
    cargo build --locked --offline --release --features converter --bin ext4-group-convert \
        --manifest-path /tmp/other-version/Cargo.toml --target-dir /tmp/other-version/target
    cc -std=gnu11 -Wall -Wextra -Werror -shared -fPIC tests/short-write.c -o /tmp/short-write.so
    suite=$PWD/tests
    cd /tmp
    python3 -I "$suite/converter-cli.py"
    exec python3 -I "$suite/converter-fragmented.py"
fi
if [[ $E4GR_SUITE == all ]]; then cargo test --locked --offline; fi
cargo test --locked --offline --no-run --message-format=json > /tmp/units.json
cargo build --locked --offline --release
if [[ $E4GR_SUITE == audit ]]; then
    cc -std=gnu11 -Wall -Wextra -Werror -shared -fPIC tests/short-write.c -o /tmp/short-write.so
    suite=$PWD/tests
    cd /tmp
    exec python3 -I "$suite/converter-audit.py"
fi
if [[ $E4GR_SUITE == discovery ]]; then
    suite=$PWD/tests
    cd /tmp
    exec python3 -I "$suite/journal-discovery.py"
fi
if [[ $E4GR_SUITE == lifecycle ]]; then
    suite=$PWD/tests
    cd /tmp
    exec python3 -I "$suite/journal-replay.py" lifecycle
fi
cc -std=gnu11 -Wall -Wextra -Werror -shared -fPIC tests/virtual-oracle.c \
    $(pkg-config --cflags --libs ext2fs) -o /tmp/oracle.so
cc -std=gnu11 -Wall -Wextra -Werror tests/view-channel.c \
    $(pkg-config --cflags --libs ext2fs) -o /tmp/view-channel
/tmp/view-channel
suite=$PWD/tests
export OWNER_TEST="$suite/owner-window.py"
cd /tmp
python3 -I "$suite/cli-output.py"
python3 -I "$suite/journal-discovery.py"
python3 -I - <<'PY'
from pathlib import Path
from hashlib import sha256
import subprocess as sp
import struct
import os
import re

exe='/tmp/target/release/ext4-group-analyze'
def call(*args, stdin=None):
    p=sp.run(args,input=stdin,capture_output=True,text=True)
    assert p.returncode==0,(args,p.stderr[-500:],p.stdout[-500:])
    return p.stdout

def new(name, features, ipg=512, size=31, group=1024, n=8):
    f=Path(name)
    with f.open('xb') as out:
        out.truncate(size*1024**2)
    call('mkfs.ext4','-q','-b','4096','-I','256','-g',str(group),'-N',str(n*ipg),'-O',features,f)
    call('e2fsck','-fn',f)
    return f

def digest(f):
    with f.open('rb') as src:
        h=sha256()
        for block in iter(lambda:src.read(1024**2),b''):
            h.update(block)
    return h.digest()

def analyze(f, *opts, error=None):
    f.chmod(0o444)
    before=digest(f)
    p=sp.run([exe,'--image',f,*opts],capture_output=True,text=True)
    if any(opt in opts for opt in ('--plan-inodes','--inode-map','--build-tables','--group-map',
                                   '--build-links','--link-map','--write-map','--write-set')) and not any(
            opt in opts for opt in ('--plan-journal','--journal-map')):
        external=sp.run([exe,'--image',f,*opts,'--index-dir=/tmp','--map-memory-mib=1'],
                        capture_output=True,text=True)
        assert p.returncode==external.returncode,(f,opts,external.stderr)
        if not p.returncode:
            assert 'external_index=anonymous' in external.stdout
        def normalized(text):
            return [s.split(' map_bytes=')[0] for s in text.splitlines()
                    if not s.startswith('external_index=')]
        assert normalized(p.stdout)==normalized(external.stdout),(f,opts)
    assert digest(f)==before,f
    if error is not None:
        assert p.returncode==1 and error in p.stderr and not p.stdout,(error,p)
    else:
        stage='inventory' if '--inventory' in opts or '--block-map' in opts else 'inode-bitmap'
        if '--plan-tables' in opts or '--table-map' in opts:
            stage='table-placement'
        if '--plan-inodes' in opts or '--inode-map' in opts:
            stage='inode-mapping'
        if '--build-tables' in opts or '--group-map' in opts:
            stage='virtual-tables'
        if '--build-links' in opts or '--link-map' in opts:
            stage='virtual-links'
        if '--write-set' in opts or '--write-map' in opts:
            stage='write-set'
        if '--estimate-memory' in opts:
            stage='memory-estimate'
        assert p.returncode==0 and p.stdout.startswith('stage='+stage+' '),p
        if '--stats' in opts:
            assert 'peak_rss_kib=' in p.stderr and 'libext2fs_read_bytes=' in p.stderr,p
            print(p.stderr.strip())
    return p.stdout

def check(report,*items):
    for item in items:
        assert item in report,(item,report)

def debug(f,commands):
    f.chmod(0o600)
    call('debugfs','-w','-f','-',f,stdin=commands)

def alter(f,offset,data):
    f.chmod(0o600)
    with f.open('r+b') as out:
        out.seek(offset)
        out.write(data)

def damaged(f,pos,reason,opts=('--ipg','512')):
    with f.open('rb') as src:
        src.seek(pos)
        b=src.read(1)
    alter(f,pos,bytes([b[0]^1]))
    analyze(f,*opts,error=reason)
    alter(f,pos,b)

classic='resize_inode,orphan_file'
meta='meta_bg,^resize_inode,^orphan_file,^metadata_csum_seed'
a=new('classic',classic)
opts=['--ipg','512,896,1871','--target-blocks','4699908096']
out=analyze(a,*opts)
check(out,'groups=8 last_group_blocks=768','H=12 reason=orphan_file',
    'uninit_groups=7','table_blocks=448 delta_blocks=192 delta_bytes=786432',
    'ipg=1871 invalid=', 'target_groups=4589754')
assert out==analyze(a,*opts)
assert out==analyze(a,*opts,'--stats')
check(analyze(a,'--inode-policy=full'),'ipg=512 limit=4096','additional_moves=unknown')
analyze(a,'--ipg','512','--target-blocks','100',error='smaller')
rows=[s.split(':') for s in call('dumpe2fs','-g',a).splitlines() if s and s[0].isdigit()]
assert len(rows)==8
damaged(a,1024+64,'superblock checksum')
damaged(a,4096+30,'descriptor checksum')
damaged(a,int(rows[0][5])*4096,'bitmap checksum')
damaged(a,int(rows[0][5])*4096+4095,'padding')
# The uninitialized map has no meaningful raw inode bits.
alter(a,int(rows[1][5])*4096,b'\xa5'*4096)
assert analyze(a,*opts)==out
j=int(call('debugfs','-R','bmap <8> 0',a))
damaged(a,j*4096+31,'JBD2 start')
orphan=int(call('debugfs','-R','bmap <12> 0',a))
damaged(a,orphan*4096,'checksum')
# Valid superblock checksum, inconsistent free inode count.
debug(a,'set_super_value free_inodes_count 123\n')
analyze(a,'--ipg','512',error='counter mismatch')
print('classic: journal, checksums, counters, UNINIT, padding and read-only checks OK')

b=new('meta',meta,2048)
debug(b,''.join(f'write /dev/null /x{i}\n' for i in range(12,8194))+
    'ln /x8193 /alias\nset_inode_field /x8193 links_count 2\n')
call('e2fsck','-fn',b)
assert call('debugfs','-R','stat /alias',b).startswith('Inode: 8193 ')
opts=['--ipg','1024,1856,2048,4096']
out=analyze(b,*opts)
check(out,'used=8193 ','groups_by_used_inodes 0=3 1=1 2048=4','free_after=-1 capacity_ok=false',
      'above_limit=1 changed_coords=7168 unchanged_coords=1024 slots=0',
      'above_limit=0 changed_coords=6337 unchanged_coords=1856',
      'above_limit=0 changed_coords=0 unchanged_coords=8193',
      'above_limit=0 changed_coords=6145 unchanged_coords=2048')
debug(b,'rm /x30\n')
call('e2fsck','-fn',b)
check(analyze(b,*opts),'used=8192 ','free_after=0 capacity_ok=true',
    'above_limit=1 changed_coords=7168 unchanged_coords=1023 slots=1')
print('meta_bg: high inode, hard link and freed slot OK')

c=new('full',meta)
debug(c,''.join(f'write /dev/null /x{i}\n' for i in range(12,4097)))
call('e2fsck','-fn',c)
check(analyze(c,'--ipg','880,896,1024','--min-free-inodes','3072',
              '--target-blocks','4699907000'),'used=4096 free_inodes=0',
    'free_after=2944 capacity_ok=false','free_after=3072 capacity_ok=true',
    'free_after=4096 capacity_ok=true','target_counter_ok=false')
print('exhausted inode namespace: reserve threshold OK')

d=new('late','^orphan_file',1024,64,32768,1)
debug(d,''.join(f'write /dev/null /x{i}\n' for i in range(12,513)))
call('tune2fs','-O','orphan_file',d)
debug(d,''.join(f'rm /x{i}\n' for i in range(12,513)))
call('e2fsck','-fn',d)
check(analyze(d,'--ipg','512,528'),'used=12 ','H=513 reason=orphan_file',
      'capacity_ok=true pins_ok=false','capacity_ok=true pins_ok=true')

assert 'recommendation=none ipg=512 reason=pinned_inode' in call(
    exe, '--image', d, '--ipg=512', '--plan-journal')
e=new('stable','stable_inodes')
stable=Path('stable-clean')
stable.write_bytes(e.read_bytes())
debug(stable,''.join(f'write /dev/null /x{i}\n' for i in range(13,514))+
      'ln /x513 /stable-alias\nset_inode_field /x513 links_count 2\nrm /x30\n')
call('e2fsck','-fn',stable)
assert call('debugfs','-R','stat /stable-alias',stable).startswith('Inode: 513 ')
check(analyze(e,'--ipg','512,896'),'H=12 reason=stable_inodes')
check(analyze(e,'--plan-tables','--ipg','256,896'),'placement=found ipg=256','placement=found ipg=896')
assert 'assignment ' not in analyze(e,'--inode-map','--ipg','256,896')
assert 'assignment ' not in analyze(stable,'--inode-map','--ipg','256,896')
analyze(e,'--inode-map','--inode-policy=full',error='stable_inodes')
analyze(e,'--inode-policy=full',error='stable_inodes')
for name,reason in [('mmp','MMP'),('bigalloc','unsupported features'),('inline_data','unsupported features')]:
    analyze(new(name,name),'--ipg','512',error=reason)

debug(e,'set_super_value feature_incompat 0x22c6\n')
analyze(e,'--ipg','512',error='needs_recovery')
e.chmod(0o600)
with e.open('r+b') as f:
    f.truncate(4096*64)
analyze(e,'--ipg','512',error='truncated')
alter(e,1024,b'\0'*1024)
analyze(e,'--ipg','512',error='magic')
alter(e,4096*52,b'E4GRJNL5')
analyze(e,'--ipg','512',error='journal at block 52')
print('pinned inode, stable numbers, excluded profiles, dirty image and journal precedence OK')

# Exercise the second meta group (64 descriptors per block).
large=new('more-groups',meta,512,287,1024,72)
check(analyze(large,'--ipg','512,896','--stats'),'groups=72 last_group_blocks=768',
      'original_ipg=512 inodes=36864','delta_blocks=1728')
for args in [[],['--ipg','512','--ipg','896'],['--image',large,'--inode-policy=bad'],
             ['--image',large,'--ipg','-1'],['--image',large,'--inventory','--reserve-range','1..2'],
             ['--image',large,'--plan-tables','--reserve-range','3..3']]:
    assert sp.run([exe,*args],capture_output=True).returncode==2
print('second meta group and invalid arguments OK')

# Read the free block intervals independently, then account for every address.
def free_map(f):
    text=call('dumpe2fs',f)
    total=int(re.search(r'^Block count:\s+(\d+)',text,re.M)[1])
    unused=set()
    for line in text.splitlines():
        if line.startswith('  Free blocks:'):
            for token in line.split(':',1)[1].replace(',',' ').split():
                pair=token.split('-')
                unused.update(range(int(pair[0]),int(pair[-1])+1))
    assert len(unused)==int(re.search(r'^Free blocks:\s+(\d+)',text,re.M)[1])>0
    return total,unused

def verify_map(f,report):
    total,unused=free_map(f)
    check(report,f'owned_blocks={total-len(unused)} ')
    seen=set()
    refs={}
    for line in report.splitlines():
        if not line.startswith('range='):
            continue
        row=dict(a.split('=') for a in line.split())
        start,end=map(int,row['range'].split('..'))
        assert 0<=start<end<=total
        for block in range(start,end):
            assert (block in unused)==(row['kind']=='free'),line
            if row['kind']=='xattr':
                refs.setdefault(block,[]).append(int(row['inode']))
                assert end==start+1
            if block in seen:
                assert row['kind']=='xattr' and len(refs[block])>1
            elif row['kind']=='free':
                assert 'inode' not in row
            seen.add(block)
    assert len(seen)==total
    return refs

def refresh(f,flags):
    # Only for constructing synthetic fixtures in the private tmpfs.
    f.chmod(0o600)
    p=sp.run(['e2fsck',flags,f],capture_output=True,text=True)
    assert p.returncode in (0,1),p
    call('e2fsck','-fn',f)
    return p.stdout

# Convert a populated linear directory to HTree. A live link to inode 8193
# crosses the group boundary. Deleting x30 left one additional free inode.
refresh(b,'-fyD')
root_flags=int(re.search(r'Flags: (0x\w+)',call('debugfs','-R','stat <2>',b))[1],16)
assert root_flags & 0x1000
check(analyze(b,'--inventory','--ipg','1024','--map-memory-mib','1'),
      'extra_hard_links=1','above_limit=1','inventory=verified')
check(analyze(c,'--inventory'),'free_inodes=0','extra_hard_links=0')
check(analyze(d,'--inventory'),'H=513 reason=orphan_file')
verify_map(large,analyze(large,'--block-map'))
Path('wide').write_bytes(b'z'*(8*1024**2))
debug(large,'write wide /wide\n')
call('e2fsck','-fn',large)
crossing=call('debugfs','-R','stat /wide',large)
assert any(int(first)//1024 != int(last)//1024 for first,last in
           re.findall(r'\):(\d+)-(\d+)',crossing)),crossing
wide=analyze(large,'--block-map')
verify_map(large,wide)
assert any(int(first)//1024 != (int(end)-1)//1024
           for first,end in re.findall(r'range=(\d+)\.\.(\d+) kind=file ',wide))
check(wide,'owner_kind=file blocks=2048\n')
print('inventory: HTree, full inode bitmap, late orphan and 72-group meta_bg OK')

f=new('owners',classic)
initial=analyze(f,'--block-map')
check(initial,'owner_kind=reserved_gdt blocks=615\n','owner_kind=resize_index blocks=1\n',
      'owner_kind=inode_table blocks=256\n','owned_blocks=1959 ')
assert verify_map(f,initial)=={}
Path('page').write_bytes(b'p'*4096)
Path('hole').write_bytes((b'x'*4096+bytes(4096))*9)
debug(f,'write page /a\nwrite page /b\nwrite hole /sparse\nwrite /dev/null /pre\n'
      'fallocate /pre 4 11\nsymlink /fast xyz\nsymlink /slow '+'q'*90+
      '\nln /a /again\nset_inode_field /a links_count 2\nea_set /a user.big '+'0'*600+'\n')
call('e2fsck','-fn',f)
def stat(path):
    return call('debugfs','-R','stat '+path,f)
def bmap(path,index=0):
    return int(call('debugfs','-R',f'bmap {path} {index}',f))
pa,pb=bmap('/a'),bmap('/b')
assert pa!=pb and stat('/again').startswith('Inode: 13 ')
attr=int(re.search(r'File ACL: (\d+)',stat('/a'))[1])
tree=int(re.search(r'\(ETB0\):(\d+)',stat('/sparse'))[1])
resize=int(re.search(r'\(DIND\):(\d+)',stat('<7>'))[1])
assert attr>0 and tree>0 and resize>0
report=analyze(f,'--block-map','--stats')
check(report,'owned_blocks=1981 ','visible_objects=8 names=8 extra_hard_links=1',
      'fast_symlinks=1','owner_kind=file blocks=11\n','owner_kind=unwritten blocks=8\n',
      'owner_kind=symlink blocks=1\n','owner_kind=extent_node blocks=1\n',
      f'range={pa}..{pa+1} kind=file inode=13 logical=0\n',
      f'range={tree}..{tree+1} kind=extent_node inode=15 logical=0\n')
for i in range(0,18,2):
    addr=bmap('/sparse',i)
    check(report,f'range={addr}..{addr+1} kind=file inode=15 logical={i}\n')
assert verify_map(f,report)=={attr:[13]}
assert '/again' not in report and 'user.big' not in report
print('inventory: inode 7 aliases, hard link, sparse extents, preallocation, symlinks OK')

def estimate_indexes(image):
    base=['--estimate-memory','--memory-gib=16','--map-memory-mib=1']
    quick=analyze(image,*base,'--stats')
    check(quick,'inventory=unchecked','reference_source=inode_counts','single_pass=true')
    verified=analyze(image,*base,'--inventory')
    def indexes(text):
        return text.split('planner_space=',1)[0]
    assert indexes(verified)==indexes(quick).replace('unchecked','verified').replace('inode_counts','directories')
    assert analyze(image,*base,'--index-dir=/tmp')==verified
    def fields(report,prefix):
        line,=[v for v in report.splitlines() if v.startswith(prefix)]
        return dict(pair.split('=',1) for pair in line.split())
    counts=fields(quick,'records=')
    upper=fields(quick,'planner_space=')
    planned=fields(verified,'planner_space=')
    assert upper['range_source']=='upper_bound' and planned['range_source']=='verified'
    assert int(upper['space_bytes'])>=int(planned['space_bytes'])
    assert upper['mapping_bytes']==planned['mapping_bytes']
    for policy in ('hybrid','full'):
        row,=[s for s in verified.splitlines() if s.startswith('planner=inodes ') and ' policy='+policy+' ' in s]
        model=fields(verified,row)
        assert int(model['array_bytes'])+int(model['tree_payload_bytes'])==int(model['modeled_bytes'])
        assert model['index_fits']=='true' and model['within_target']=='true'
        assert int(model['target_bytes'])==16<<30
    for scope,command in [('inventory','--inventory'),('with_references','--plan-inodes')]:
        estimate=fields(quick,'ram_indexes='+scope+' ')
        run=sp.run([exe,'--image',image,command,'--map-memory-mib=1','--stats'],
                   check=True,capture_output=True,text=True)
        actual=run.stdout
        if command=='--plan-inodes':
            live=fields(run.stderr,'planner_resident=ram ')
            assert live['space_bytes']==planned['space_bytes']
            assert int(live['mapping_bytes'])<=int(planned['mapping_bytes'])
            assert fields(actual,'owned_blocks=')['free_ranges']==planned['free_ranges']
        memory=fields(actual,'inventory=verified ')
        links=fields(actual,'visible_objects=')
        assert estimate['fits']=='true' and estimate['map_bytes']==memory['map_bytes'],(estimate,memory)
        assert all(counts[key]==memory[key] for key in ('records','directories'))
        assert counts['visible_objects']==links['visible_objects']
        assert int(counts['references'])==int(links['names'])+2*int(memory['directories'])
for image in (f,b,d):
    estimate_indexes(image)
forecast=analyze(b,'--estimate-memory','--ipg=512,1024,2048,4096')
check(forecast,'planner=skipped ipg=512 reason=capacity',
      'planner=inodes ipg=1024 policy=hybrid mandatory_moves=1 initial_free_runs=1 ',
      'planner=inodes ipg=1024 policy=full mandatory_moves=1 initial_free_runs=1 ',
      'planner=inodes ipg=2048 policy=hybrid mandatory_moves=0 initial_free_runs=5 slot_runs_bound=0 ',
      'planner=inodes ipg=4096 policy=full mandatory_moves=0 initial_free_runs=7 ')
assert forecast.count('planner=inodes ')==6
check(analyze(d,'--estimate-memory','--ipg=512,528'),
      'planner=skipped ipg=512 reason=pinned','ipg=528 policy=full mandatory_moves=0 initial_free_runs=2 ')
check(analyze(stable,'--estimate-memory'),'policy=full skipped=stable_inodes')
for bad in ('--plan-inodes','--reserve-range=1..2','--estimate-memory','--verify-data=metadata','--ipg=512,15'):
    p=sp.run([exe,'--image',f,'--estimate-memory',bad],capture_output=True)
    assert p.returncode==2 and not p.stdout,p
print('memory estimate: RAM capacities, directory counts, HTree, aliases and hidden inodes OK')

desc=[s.split(':') for s in call('dumpe2fs','-g',f).splitlines() if s and s[0].isdigit()]
bm=int(desc[0][4])
base=int(desc[0][6])
for pos,why in [(bm*4096,'block bitmap checksum'),(bm*4096+4095,'block bitmap padding'),
                (base*4096+12*256+40,'inode 13: invalid inode'),
                (tree*4096+4095,'extent tree read or checksum'),(attr*4096+1024,'invalid xattr'),
                (resize*4096+4,'expected GDT block'),(2*4096,'invalid GDT copy'),
                (bmap('<2>')*4096+4095,'directory inode 2')]:
    damaged(f,pos,why,('--block-map',))
assert analyze(f,'--block-map')==report
# Garbage in BLOCK_UNINIT must not change the result.
assert re.search(r'^Group 4:.*BLOCK_UNINIT',call('dumpe2fs',f),re.M)
alter(f,int(desc[4][4])*4096,b'\x5a'*4096)
assert analyze(f,'--block-map')==report
debug(f,'set_inode_field /a links_count 1\n')
analyze(f,'--inventory',error='too many directory links')
check(analyze(f,'--estimate-memory'),'inventory=unchecked')
analyze(f,'--estimate-memory','--inventory',error='too many directory links')
debug(f,'set_inode_field /a links_count 2\n')
debug(f,f'set_inode_field /b block[5] {pa}\n')
assert bmap('/b')==pa
analyze(f,'--inventory',error=f'conflicting owners at block {pa}')
debug(f,f'set_inode_field /b block[5] {pb}\n')
assert bmap('/b')==pb
debug(f,f'freeb {pb}\n')
analyze(f,'--block-map',error=f'owned block marked free at block {pb}')
debug(f,f'setb {pb}\n')
free=int(re.search(r'range=(\d+)\.\.\d+ kind=free',report)[1])
debug(f,f'setb {free}\n')
analyze(f,'--block-map',error=f'allocated block without owner at block {free}')
debug(f,f'freeb {free}\n')
assert analyze(f,'--block-map')==report
print('inventory: checksums, links, duplicate, missing owner and missing allocation rejected')

# Two distinct owners with the same external attribute. Fix just the count
# using an independent implementation, then check the single physical charge.
debug(f,f'set_inode_field /b file_acl {attr}\nset_inode_field /b blocks 16\n')
analyze(f,'--inventory',error=f'xattr block {attr}: refcount 1 with 2 owners')
analyze(f,'--inventory','--index-dir','/tmp',error=f'xattr block {attr}: refcount 1 with 2 owners')
print(call('python3','-I',os.environ['OWNER_TEST'],f,'bad'),end='')
assert 'reference count 1, should be 2' in refresh(f,'-fy')
shared=analyze(f,'--block-map')
assert verify_map(f,shared)=={attr:[13,14]}
print(call('python3','-I',os.environ['OWNER_TEST'],f,'shared'),end='')
check(shared,'owner_kind=xattr blocks=1\n','shared_xattr_blocks=1','owned_blocks=1981 ')
assert verify_map(f,analyze(f,'--block-map','--index-dir','/tmp'))=={attr:[13,14]}
print('inventory: shared xattr counted once with both inode owners OK')

# Reconstruct the physical and logical results with block sets and individual
# occupied inode numbers. All eight-group fixtures here have 1024 blocks/group.
def runs(blocks):
    from itertools import groupby
    for _,items in groupby(enumerate(sorted(blocks)),lambda kv:kv[1]-kv[0]):
        seq=[v for _,v in items]
        yield seq[0],seq[-1]+1

def placement(f,p0,occupied,ipgs,reserved=frozenset(),*opts):
    total,unused=free_map(f)
    old=[int(line.split(':')[6]) for line in call('dumpe2fs','-g',f).splitlines()
         if line and line[0].isdigit()]
    assert len(old)==8 and total==7936 and reserved<=unused
    before={x+i for x in old for i in range(p0//16)}
    args=['--table-map','--ipg',','.join(map(str,ipgs)),*opts]
    for start,end in reversed(list(runs(reserved))):
        args+=['--reserve-range',f'{start}..{end}']
    out=analyze(f,*args)
    assert 'placement=unknown' not in out
    check(out,'journal_space=unknown resize_feasibility=unknown','inventory=verified')
    plans={}
    for line in out.splitlines():
        if line.startswith('placement='):
            summary=dict(kv.split('=') for kv in line.split())
            key=(int(summary['ipg']),summary['strategy'])
            assert key not in plans
            plans[key]=(summary,{}, {})
        elif line.startswith(('table ','physical ')):
            kind,*fields=line.split()
            r=dict(kv.split('=') for kv in fields)
            group=int(r['group'])
            by_group=plans[int(r['ipg']),r['strategy']][1 if kind=='table' else 2]
            assert group not in by_group
            by_group[group]=r
    assert set(plans)=={(p,s) for p in ipgs for s in
                        (['identity'] if p==p0 else ['anchor','preserve','separate'])}
    for (p,s),(row,tables,physical) in plans.items():
        t=p//16
        pool=(unused-reserved) | (set() if s=='separate' else before)
        slots=sum((b-a)//t for a,b in runs(pool))
        assert int(row['table_slots'])==slots and int(row['usable_blocks'])==len(pool)
        if slots<8:
            assert not tables and not physical and row['placement']=='impossible'
            assert int(row['missing_tables'])==8-slots
            assert row['reason']==('fragmentation' if len(pool)>=8*t else 'insufficient_blocks')
            continue
        assert row['placement']=='found' and len(tables)==len(physical)==8
        after=set()
        dest=[]
        for g,start in enumerate(old):
            assert tables[g]['old']==f'{start}..{start+p0//16}'
            x,y=map(int,tables[g]['new'].split('..'))
            assert y-x==t and 0<x<y<=total
            dest.append(x)
            after.update(range(x,y))
        assert len(after)==8*t and after<=pool
        alloc,release=after-before,before-after
        retained=[i for i in occupied if i<=8*p]
        def address(starts,density,i):
            group,offset=divmod(i-1,density)
            return starts[group]*16+offset
        same=sum(address(old,p0,i)==address(dest,p,i) for i in retained)
        for k,v in dict(allocate=len(alloc),release=len(release),reused=len(after&before),
                        free_blocks_after=len(unused-alloc|release),excluded_blocks=len(reserved),
                        free_blocks_before_release=len(unused-alloc-reserved),
                        same_address=same,changed_address=len(retained)-same,
                        starts_kept=sum(a==b for a,b in zip(old,dest)),
                        crossings=sum(x//1024!=(x+t-1)//1024 for x in dest),
                        changed_bitmaps=len({x//1024 for x in alloc|release})).items():
            assert int(row[k])==v,(k,v,row)
        for g,r in physical.items():
            blocks=set(range(g*1024,(g+1)*1024))
            assert int(r['allocate'])==len(alloc&blocks)
            assert int(r['release'])==len(release&blocks)
            assert int(r['free_blocks_after'])==len((unused-alloc|release)&blocks)
    return plans

empty=new('table-test',classic)
ids=range(1,13)
plans=placement(empty,512,ids,[256,512,896])
assert plans==placement(empty,512,ids,[896,256,512],set(),'--target-blocks','4699908096')
assert plans[256,'anchor'][0]['release']=='128'
assert plans[896,'separate'][0]['allocate']=='448'
assert plans[512,'identity'][0]['changed_bitmaps']=='0'
assert plans[512,'identity']==placement(empty,512,ids,[512],set(),'--inode-policy=full')[512,'identity']
_,unused=free_map(empty)
all_reserved=placement(empty,512,ids,[256,896],unused)
assert all_reserved[256,'anchor'][0]['placement']=='found'
assert all_reserved[896,'anchor'][0]['reason']=='insufficient_blocks'
# Leave 9 * 55 = 495 free blocks in pieces too short for a 56-block table.
lo,hi=max(runs(unused),key=lambda ab:ab[1]-ab[0])
assert hi-lo>9*56+1
pieces={lo+1+56*j+k for j in range(9) for k in range(55)}
fragmented=placement(empty,512,ids,[896],unused-pieces)
assert fragmented[896,'separate'][0]['reason']=='fragmentation'
assert fragmented[896,'anchor'][0]['reason']=='fragmentation'
for ranges,err in [(['0..1'],'not entirely free'),(['7935..7937'],'invalid or overlapping'),
                   ([f'{lo}..{lo+3}',f'{lo+2}..{hi}'],'overlapping')]:
    analyze(empty,'--plan-tables',*['--reserve-range='+r for r in ranges],error=err)
analyze(empty,'--plan-tables','--reserve-range',plans[512,'identity'][1][0]['old'],
        error='not entirely free')
check(analyze(d,'--plan-tables','--ipg','512,528'),'placement=skipped ipg=512 capacity_ok=true pins_ok=false',
      'placement=found ipg=528')
check(analyze(c,'--plan-tables','--ipg','880,896','--min-free-inodes','3072'),
      'placement=skipped ipg=880 capacity_ok=false pins_ok=true','placement=found ipg=896')
placement(c,512,range(1,4097),[896,1024])
high=placement(b,2048,set(range(1,8194))-{30},[1024,1856,4096])
assert high[1024,'preserve'][0]['same_address']=='8191'
# Keep the high inode and its two names. Shrinking now leaves one mandatory
# replacement among 4096 occupied numbers and a hole at 30.
debug(b,''.join(f'rm /x{i}\n' for i in range(4097,8193)))
call('e2fsck','-fn',b)
archive=placement(b,2048,(set(range(1,4097))-{30})|{8193},[512,896])
assert archive[512,'preserve'][0]['same_address']=='4095'
assert archive[512,'anchor'][0]['same_address']=='511'
assert archive[512,'separate'][0]['same_address']=='0'
check(analyze(f,'--plan-tables','--ipg','256,896'),'shared_xattr_blocks=1','placement=found ipg=896')
print('table placement: physical accounting, inode addresses, growth, exclusions and fragmentation OK')

# Read raw directory entries for the known directory set independently of
# the planner. A reference is addressed by physical block and byte offset.
def directory_entries(f,dirs):
    entries={}
    with f.open('rb') as src:
        for i in dirs:
            for b in map(int,call('debugfs','-R',f'blocks <{i}>',f).split()):
                src.seek(b*4096)
                block=src.read(4096)
                offset=0
                while offset<4096:
                    target,length,n=struct.unpack_from('<IHB',block,offset)
                    assert length>=8 and length%4==0 and offset+length<=4096
                    if target:
                        name=block[offset+8:offset+8+n]
                        kind={b'.':'dot',b'..':'dotdot'}.get(name,'name')
                        entries[b,offset]=(i,kind,target)
                    offset+=length
    return entries

def fields(out,prefix):
    return [dict(v.split('=',1) for v in line.split()[1:])
            for line in out.splitlines() if line.startswith(prefix+' ')]

def verify_stat_scan(out,entries,phi,p,policy,strategy):
    rows=[r for r in fields(out,'table') if r['strategy']==strategy and int(r['ipg'])==p]
    starts={int(r['group']):int(r['new'].split('..')[0]) for r in rows}
    children={}
    for i,kind,t in entries.values():
        if kind=='name':
            children.setdefault(i,set()).add(t)
    sets=[]
    for ids in children.values():
        slots=[phi.get(t,t)-1 for t in ids]
        sets.append({starts[s//p]+(s%p)//16 for s in slots})
    row,=[r for r in fields(out,'stat_scan') if r['policy']==policy and r.get('strategy')==strategy]
    counts=sorted(map(len,sets))
    assert int(row['nonempty_dirs'])==len(counts)
    for name,pct in [('median_k',50),('p95_k',95),('max_k',100)]:
        assert int(row[name])==counts[(pct*len(counts)+99)//100-1]
    assert int(row['sum_k'])==sum(counts)
    assert int(row['distinct_children'])==sum(map(len,children.values()))
    assert int(row['sum_kmin'])==sum((len(v)+15)//16 for v in children.values())
    assert int(row['union_blocks'])==len(set.union(*sets))
    assert int(row['runs'])==sum(x-1 not in s for s in sets for x in s)

def verify_assignments(out,entries,ids,p,policy,strategy,mandatory):
    def lines(prefix):
        return [r for r in fields(out,prefix) if r['policy']==policy and
                r['strategy']==strategy and int(r['ipg'])==p]
    changes=lines('assignment')
    phi={int(r['old']):int(r['new']) for r in changes}
    assert len(phi)==len(changes)
    assert set(phi)<=ids and all(k!=v and k>10 for k,v in phi.items())
    target={phi.get(k,k) for k in ids}
    assert len(target)==len(ids) and 1<=min(target)<=max(target)<=p*8
    required={i for i in ids if i>p*8}
    assert required=={int(r['old']) for r in changes if r['mandatory']=='true'}
    assert len(required)==mandatory
    if policy=='hybrid':
        assert set(phi)==required
    summary,=lines('mapping=verified')
    assert int(summary['total_moves'])==len(phi)
    assert int(summary['additional_moves'])==len(phi)-mandatory
    expected={(b,o):(i,phi.get(i,i),kind,t,phi[t]) for (b,o),(i,kind,t) in entries.items() if t in phi}
    actual={(int(r['block']),int(r['offset'])):
           (int(r['dir']),int(r['new_dir']),r['kind'],int(r['old']),int(r['new']))
           for r in lines('reference')}
    assert len(actual)==len(lines('reference')) and actual==expected
    info,=lines('references')
    for kind in ['name','dot','dotdot']:
        assert int(info['changed_'+kind+('s' if kind=='name' else '')])==sum(
            v[2]==kind for v in expected.values())
    assert int(info['entry_blocks'])==len({b for b,o in expected})
    verify_stat_scan(out,entries,phi,p,policy,strategy)
    return phi

# The HTree fixture has a unique hole and two names for the high inode.
entries=directory_entries(b,[2,11])
assert sum(t==8193 for _,_,t in entries.values())==2
ids=(set(range(1,4097))-{30})|{8193}
mapped=analyze(b,'--inode-map','--table-map','--ipg','512')
for strategy in ['anchor','preserve','separate']:
    assert verify_assignments(mapped,entries,ids,512,'hybrid',strategy,1)=={8193:30}
for bad in [mapped.replace('new=30 ','new=31 ',1),
            mapped.replace('kind=name old=8193 new=30','kind=name old=8193 new=31',1)]:
    try:
        verify_assignments(bad,entries,ids,512,'hybrid','anchor',1)
    except AssertionError:
        pass
    else:
        raise AssertionError('assignment oracle accepted an incorrect destination')
check(analyze(d,'--plan-inodes','--ipg','512,528'),'placement=skipped ipg=512','mapping=verified ipg=528')
check(analyze(c,'--plan-inodes','--inode-policy=full'),'policy=full used=4096 mandatory_moves=0')
check(analyze(c,'--plan-inodes','--ipg','896'),'policy=hybrid used=4096 mandatory_moves=0 additional_moves=0')
print('inode assignments: HTree, hard links, unique hole, full bitmap, pins and growth OK')

tree=new('number-tree',meta)
debug(tree,''.join(f'write /dev/null /x{i}\n' for i in range(12,513))+
      'mkdir /parent\nmkdir /parent/child\nmkdir /parent/child/grand\n'
      'rm /x30\nrm /x31\nrm /x32\n')
call('e2fsck','-fn',tree)
for path,i in [('/parent',513),('/parent/child',514),('/parent/child/grand',515)]:
    assert call('debugfs','-R','stat '+path,tree).startswith(f'Inode: {i} ')
entries=directory_entries(tree,[2,11,513,514,515])
ids=set(range(1,516))-{30,31,32}
mapped=analyze(tree,'--inode-map','--table-map','--ipg','64','--inode-policy=full')
assert mapped==analyze(tree,'--inode-policy=full','--ipg','64','--inode-map','--table-map')
assert '/parent' not in mapped and 'grand' not in mapped
for strategy in ['anchor','preserve','separate']:
    for policy in ['hybrid','full']:
        phi=verify_assignments(mapped,entries,ids,64,policy,strategy,3)
        if policy=='hybrid':
            assert set(phi.values())=={30,31,32}
    scores=[float(r['mean_s']) for r in fields(mapped,'locality')
            if r.get('sample')=='all' and r['strategy']==strategy]
    assert len(scores)==2 and scores[1]<=scores[0]
check(mapped,'changed_names=3 changed_dot=3 changed_dotdot=2')
full=analyze(tree,'--inode-map','--table-map','--inode-policy=full')
assert verify_assignments(full,entries,ids,512,'hybrid','identity',0)=={}
assert verify_assignments(full,entries,ids,512,'full','identity',0)
initial,improved=[float(r['mean_s']) for r in fields(full,'locality') if r.get('sample')=='all']
assert initial>improved,(initial,improved)
print(f'standalone full: mean_s {initial} -> {improved}')
print('inode assignments: directory names, dot/dotdot, deterministic plans and standalone full OK')

# For the owners fixture, enumerate written blocks via debugfs. In particular
# the unwritten extent, shared xattr and external extent node must not enter F.
local=analyze(f,'--table-map','--inode-map','--ipg','896','--inode-policy=full')
entries=directory_entries(f,[2,11])
ids=set(range(1,19))
names={}
for (block,offset),(i,kind,t) in entries.items():
    if kind=='name':
        names.setdefault(t,[]).append(block)
assert set(names)==ids-set(range(1,11))-{12}
lpf=int(re.search(r'lost_found=(\d+)',local)[1])
names.pop(lpf,None)
data={11:list(map(int,call('debugfs','-R','blocks <11>',f).split())),
      13:[pa],14:[pb],15:[bmap('/sparse',i) for i in range(0,18,2)],18:[bmap('/slow')]}
for strategy in ['anchor','preserve','separate']:
    starts={int(r['group']):int(r['new'].split('..')[0]) for r in fields(local,'table')
            if r['strategy']==strategy}
    for policy in ['hybrid','full']:
        phi=verify_assignments(local,entries,ids,896,policy,strategy,0)
        cs,fs,ss=[],[],[]
        for t,blocks in names.items():
            pos=phi.get(t,t)-1
            x=starts[pos//896]+(pos%896)//16
            mean=lambda seq:sum(abs(x-b) for b in seq)/len(seq)
            cs.append(mean(blocks))
            if t in data:
                fs.append(mean(data[t]))
                ss.append((cs[-1]+fs[-1])/2)
            else:
                ss.append(cs[-1])
        row,=[r for r in fields(local,'locality') if r['policy']==policy and
              r['sample']=='all' and r['strategy']==strategy]
        assert int(row['objects'])==len(cs) and int(row['data_objects'])==len(fs)
        for k,seq in [('mean_c',cs),('mean_f',fs),('mean_s',ss)]:
            assert abs(float(row[k])-sum(seq)/len(seq))<0.000001,(row,seq)
        summary,=[r for r in fields(local,'references') if r['policy']==policy and
                  r['strategy']==strategy]
        assert int(summary['extent_nodes'])==int(15 in phi)
print('locality: name and data distances, sparse, unwritten, xattr, extent nodes and stat sets OK')

# Cross-check virtual bytes with libext2fs setters and independent per-bit
# construction. No target is saved, including by the C test adapter.
import ctypes as ct
lib=ct.CDLL('/tmp/oracle.so')
ptr,u32,u64=ct.c_void_p,ct.c_uint32,ct.c_uint64
lib.oracle_open.argtypes=[ct.c_char_p]
lib.oracle_open.restype=ptr
lib.oracle_inode.argtypes=[ptr,u32,u32,ptr]
lib.oracle_super.argtypes=[ptr,u32,u32,u32,u64,u32,ptr]
lib.oracle_descriptor.argtypes=[ptr,u32,u64,u32,ptr,ptr,u32,u32,u32,u32,ptr]
lib.ext2fs_free.argtypes=[ptr]
lib.ext2fs_free.restype=None
lib.ext2fs_crc32c_le.argtypes=[u32,ptr,ct.c_size_t]
lib.ext2fs_crc32c_le.restype=u32

def crc(data):
    return '%08x'%lib.ext2fs_crc32c_le(0xffffffff,bytes(data),len(data))

def bits(used,limit):
    buf=bytearray(b'\xff'*4096)
    for i in range(limit):
        if i not in used:
            buf[i//8]^=1<<(i%8)
    return bytes(buf)

def virtual(f,p0,ids,ipgs,full=False,extra=(),overhead_fix=0):
    args=['--write-map','--link-map','--group-map','--table-map','--inode-map','--ipg',','.join(map(str,ipgs)),*extra]
    if full:
        args.append('--inode-policy=full')
    text=analyze(f,*args)
    # Compare both table-only backends, then use the same libext2fs oracle
    # for the resulting group digests and the full projected write set.
    table_only=analyze(f,*args[2:])
    assert fields(table_only,'virtual_group')==fields(text,'virtual_group')
    assert fields(table_only,'assignment')==fields(text,'assignment')
    assert 'write_set=unknown' not in text and 'journal_space=unknown' in text
    total,unused=free_map(f)
    layout=[line.split(':') for line in call('dumpe2fs','-g',f).splitlines() if line and line[0].isdigit()]
    desc=[list(map(int,v[4:7])) for v in layout]
    supers={int(v[2]):int(v[0]) for v in layout if v[2]!='-1'}
    copies={}
    for v in layout:
        if v[3]=='-1':
            continue
        a,*b=map(int,v[3].split('-'))
        for block in range(a,(b[0] if b else a)+1):
            copies[block]=block-a if b else int(v[0])//64
    n=len(desc)
    before={start+k for _,_,start in desc for k in range(p0//16)}
    original=digest(f)
    def read(b):
        raw.seek(b*4096)
        return raw.read(4096)
    found=fields(text,'virtual_tables=verified')
    assert len(found)==sum(1 if p==p0 else 3 for p in ipgs)*(2 if full else 1)
    for row in found:
        p=int(row['ipg'])
        def select(kind):
            return [r for r in fields(text,kind) if all(r.get(k,row[k])==row[k]
                    for k in ['strategy','policy','ipg'])]
        phi={int(r['old']):int(r['new']) for r in select('assignment')}
        targets={phi.get(i,i):i for i in ids}
        assert len(targets)==len(ids)
        starts=[int(r['new'].split('..')[0]) for r in select('table')]
        after={start+k for start in starts for k in range(p//16)}
        free=unused-after | (before-after)
        assert len(after)==n*(p//16) and after<=unused|before
        groups=select('virtual_group')
        assert len(groups)==len(starts)==n
        rewritten=imap_writes=bmap_writes=descriptors=rebuilt=directories=0
        changed_gdt=set()
        expected_w={block:'inode_table' for block in after-before}
        target_gdt=bytearray()
        # A modified descriptor would redirect subsequent source inode
        # reads on the same handle. Keep the two views independent.
        fs=lib.oracle_open(bytes(f))
        source_fs=lib.oracle_open(bytes(f))
        assert fs and source_fs
        with f.open('rb') as raw:
            for g,r in enumerate(groups):
                bm,im,old=desc[g]
                gdt=int(r['gdt'])
                assert (int(r['group']),int(r['block_bitmap']),int(r['inode_bitmap']),int(r['table']))==(g,bm,im,starts[g])
                rawdesc=read(gdt)[64*(g%64):64*(g%64+1)]
                assert struct.unpack_from('<III',rawdesc)==(bm,im,old)
                flags=struct.unpack_from('<H',rawdesc,18)[0]
                members={i-g*p-1 for i in targets if g*p<i<=(g+1)*p}
                rebuild=p!=p0 or any((i-1)//p==g or (j-1)//p==g for i,j in phi.items())
                dirs=0
                table=bytearray(p*256)
                record=ct.create_string_buffer(256)
                for k in members:
                    new=g*p+k+1
                    assert lib.oracle_inode(source_fs,targets[new],new,record)==0
                    dirs+=int(int.from_bytes(record.raw[:2],'little')>>12==4)
                    table[k*256:(k+1)*256]=record.raw
                directories+=dirs
                imap=bits(members,p) if rebuild else None
                if rebuild:
                    rebuilt+=1
                    assert r['table_crc32c']==crc(table),(row,g,r,crc(table))
                    if flags&1 or read(im)!=imap:
                        imap_writes+=1
                        expected_w[im]='inode_bitmap'
                    for k in range(p//16):
                        block=starts[g]+k
                        if block in before and read(block)!=table[k*4096:(k+1)*4096]:
                            rewritten+=1
                            expected_w[block]='inode_table'
                else:
                    assert r['table_crc32c']=='preserved'
                tail=p-max(members,default=-1)-1 if rebuild else struct.unpack_from('<H',rawdesc,28)[0]
                area=set(range(g*1024,min((g+1)*1024,total)))
                free_b=len(free&area)
                update=bool((before^after)&area or (flags&2 and p!=p0 and after&area))
                bmap=bits({x-g*1024 for x in area-free},len(area)) if update else None
                assert r['imap_crc32c']==(crc(imap) if imap else 'preserved')
                assert r['bmap_crc32c']==(crc(bmap) if bmap else 'preserved')
                bmap_writes+=int(update)
                if update:
                    expected_w[bm]='block_bitmap'
                out=ct.create_string_buffer(64)
                assert lib.oracle_descriptor(fs,g,starts[g],p,imap,bmap,p-len(members),free_b,dirs,tail,out)==0
                expected=out.raw
                target_gdt.extend(expected)
                assert crc(expected)==r['desc_crc32c'],(g,r,expected.hex())
                assert (int(r['free_blocks']),int(r['free_inodes']),int(r['directories']),int(r['unused']))==(free_b,p-len(members),dirs,tail)
                def word(pos):
                    return struct.unpack_from('<H',expected,pos)[0]
                assert word(18)==int(r['flags']) and word(30)==int(r['desc_csum'],16)
                assert word(26)+65536*word(58)==int(r['inode_csum'],16)
                assert word(24)+65536*word(56)==int(r['block_csum'],16)
                if expected!=rawdesc:
                    descriptors+=1
                    changed_gdt.add(gdt)
            active=p!=p0 or bool(phi)
            super_rows=select('virtual_super')
            assert len(super_rows)==len(supers)
            assert {int(r['block']):int(r['group']) for r in super_rows}==supers
            overhead=struct.unpack_from('<I',read(0),1024+584)[0]
            if p!=p0 and overhead:
                overhead+=n*(p-p0)//16+overhead_fix
            for r in super_rows:
                block=int(r['block'])
                at=0 if block else 1024
                data=bytearray(read(block))
                if active:
                    out=ct.create_string_buffer(1024)
                    assert lib.oracle_super(fs,supers[block],p,n*p-len(ids),len(free),overhead,out)==0
                    data[at:at+1024]=out.raw
                assert crc(data[:at+1020]+data[at+1024:])==r['payload_crc32c'],(f,r,overhead)
                assert crc(data[at:at+1020])==r['checksum']
                assert (data!=read(block))==(r['changed']=='true')
                if data!=read(block):
                    expected_w[block]='super'
            gdt_rows=select('virtual_gdt')
            assert len(gdt_rows)==len(copies)
            assert {int(r['block']):int(r['index']) for r in gdt_rows}==copies
            backups=0
            for r in gdt_rows:
                block=int(r['block'])
                off=copies[block]*4096
                data=bytearray(read(block))
                if active:
                    piece=target_gdt[off:off+4096]
                    data[:len(piece)]=piece
                assert crc(data)==r['crc32c'],(f,r)
                assert (data!=read(block))==(r['changed']=='true')
                if data!=read(block):
                    expected_w[block]='gdt'
                    backups+=int(block not in changed_gdt)
            for r in select('virtual_link'):
                expected_w[int(r['block'])]='extent_node' if r['kind'].startswith('extent_') else 'directory'
            actual_w={}
            end=0
            for r in select('write_range'):
                start,stop=int(r['start']),int(r['end'])
                assert end<=start<stop<=total
                end=stop
                for block in range(start,stop):
                    assert (block in unused)==(r['undo']=='false')
                    actual_w[block]=r['kind']
            assert actual_w==expected_w,(f,row,actual_w.keys()^expected_w.keys())
            result,=select('write_set=verified')
            journal,=select('journal_plan')
            index=1+(len(expected_w)+45)//46+(len(phi)+511)//512 if expected_w else 0
            length=index+len(expected_w)+len(expected_w.keys()-unused)
            assert journal['format']=='5'
            assert [int(journal[k]) for k in ('pairs','index_blocks','one_copy_blocks','both_copies_blocks')]==[len(phi),index,length,2*length]
            for k,v in dict(write_blocks=len(expected_w),undo_blocks=len(expected_w.keys()-unused),
                            new_blocks=len(after-before),ranges=len(select('write_range')),
                            superblocks=len(supers),super_writes=list(expected_w.values()).count('super'),
                            backup_gdt_blocks=len(copies)-(n+63)//64,backup_gdt_writes=backups,
                            overhead_clusters=overhead).items():
                assert int(result[k])==v,(k,v,result)
        lib.ext2fs_free(fs)
        lib.ext2fs_free(source_fs)
        undo=rewritten+imap_writes+bmap_writes+len(changed_gdt)
        for k,v in dict(free_blocks=len(free),free_inodes=n*p-len(ids),directories=directories,
                        rebuilt_groups=rebuilt,rekeyed=len(phi),rewritten_table_blocks=rewritten,
                        new_table_blocks=len(after-before),inode_bitmap_writes=imap_writes,
                        block_bitmap_writes=bmap_writes,changed_descriptors=descriptors,
                        primary_gdt_writes=len(changed_gdt),subset_blocks=undo+len(after-before),
                        subset_undo_blocks=undo).items():
            assert int(row[k])==v,(k,v,row)
    assert digest(f)==original
    return text

check(analyze(empty,'--build-tables'),'rebuilt_groups=0','subset_blocks=0 subset_undo_blocks=0')
virtual(empty,512,set(range(1,13)),[256,512,896],True)
virtual(tree,512,set(range(1,516))-{30,31,32},[64,512],True)
virtual(b,2048,(set(range(1,4097))-{30})|{8193},[512])
virtual(c,512,set(range(1,4097)),[896])
virtual(f,512,set(range(1,19)),[896],True)
virtual(large,512,set(range(1,13)),[256])
print('virtual tables: second meta_bg descriptor block verified independently')

# With a stored checksum seed, changing the UUID must not change the seed.
empty.chmod(0o600)
call('tune2fs','-U','random',empty)
call('e2fsck','-fn',empty)
with empty.open('rb') as raw:
    raw.seek(1024)
    sb=raw.read(1024)
    raw.seek(4096*int(call('debugfs','-R','bmap <8> 0',empty))+48)
    journal_uuid=raw.read(16)
if journal_uuid!=sb[104:120]:
    # e2fsprogs 1.47.2 retained the old internal journal UUID. Exercise
    # the profile refusal, then create a fresh journal on this tmpfs fixture.
    analyze(empty,'--build-tables',error='internal journal UUID differs')
    empty.chmod(0o600)
    call('tune2fs','-O','^orphan_file',empty)
    call('tune2fs','-O','^has_journal',empty)
    call('tune2fs','-j',empty)
    call('tune2fs','-O','orphan_file',empty)
    call('e2fsck','-fn',empty)
    with empty.open('rb') as raw:
        raw.seek(1024)
        sb=raw.read(1024)
assert struct.unpack_from('<I',sb,96)[0]&0x2000
assert int(crc(sb[104:120]),16)!=struct.unpack_from('<I',sb,0x270)[0]
desc=[line.split(':') for line in call('dumpe2fs','-g',empty).splitlines() if line and line[0].isdigit()]
assert re.search(r'^Group 4:.*BLOCK_UNINIT',call('dumpe2fs',empty),re.M)
assert re.search(r'^Group 1:.*INODE_UNINIT',call('dumpe2fs',empty),re.M)
_,free=free_map(empty)
assert set(range(4096,5120))<=free
reserve=[f'--reserve-range={lo}..{hi}' for lo,hi in runs(free-set(range(4096,5120)))]
alter(empty,int(desc[4][4])*4096,b'\xa5'*4096)
alter(empty,int(desc[1][5])*4096,b'\x5a'*4096)
alter(empty,int(desc[1][6])*4096,b'\x6b'*4096)
check(analyze(empty,'--build-tables'),'rebuilt_groups=0','subset_blocks=0 subset_undo_blocks=0')
result=virtual(empty,512,set(range(1,13)),[256,896],True,reserve)
assert any(r['ipg']=='256' and r['strategy']=='anchor' and r['policy']=='hybrid' and
           r['rewritten_table_blocks']=='1' for r in fields(result,'virtual_tables=verified'))
assert any(r['group']=='4' and r['strategy']=='separate' and r['ipg']=='896' and
           int(r['flags'])&2==0 and int(r['free_blocks'])==576 for r in fields(result,'virtual_group'))
print('virtual tables: stored seed differs from UUID CRC, stale UNINIT bytes, forced group 4 OK')
print('virtual tables: complete record bytes, both bitmaps, checksums, flags, counts and changed blocks OK')

# Synthesize a transition at group 64. e2fsck fixes the changed ownership
# but on e2fsprogs 1.47.2 it can leave old backup superblocks and empty GDTs.
mixed=new('mixed',meta,512,288,1024,72)
debug(mixed,'set_super_value first_meta_bg 1\n')
repair=sp.run(['e2fsck','-fy',mixed],capture_output=True)
assert repair.returncode in (0,1),repair
call('e2fsck','-fn',mixed)
call('tune2fs','-L','mixed',mixed)
with mixed.open('r+b') as raw:
    raw.seek(4096)
    primary=raw.read(4096)
    for g in (1,3,5,7,9,25,27,49):
        raw.seek(4096*(g*1024+1))
        raw.write(primary)
    # Distinct surrounding bytes must survive in each projected block.
    for off in (77,2048,1024*4096+1100,65536*4096+512,66560*4096+513):
        raw.seek(off)
        raw.write(b'keep')
    raw.seek(1024+584)
    overhead=int.from_bytes(raw.read(4),'little')
call('e2fsck','-fn',mixed)
# 9 supers + 11 GDT + 144 maps + 2304 tables + 4096 journal blocks.
text=virtual(mixed,512,set(range(1,12)),[256,512,896],overhead_fix=6564-overhead)
check(text,'first_meta_bg=1','superblocks=9 super_writes=9 backup_gdt_blocks=9 backup_gdt_writes=9')
print('mixed:',next(line for line in text.splitlines() if line.startswith('write_set=verified ipg=256 strategy=anchor')))
summary=analyze(mixed,'--write-set','--ipg','256,512,896')
assert fields(text,'write_set=verified')==fields(summary,'write_set=verified')
assert not any(k in summary for k in ('write_range ','virtual_super ','virtual_gdt '))

def bad_copy(offset,change,reason):
    with mixed.open('rb') as raw:
        raw.seek(offset)
        original=raw.read(4096)
    altered=bytearray(original)
    change(altered)
    alter(mixed,offset,altered)
    mixed.chmod(0o444)
    before=digest(mixed)
    for extra in [[], ['--index-dir=/tmp', '--map-memory-mib=1']]:
        p=sp.run([exe,'--image',mixed,'--write-set','--ipg','256',*extra],capture_output=True,text=True)
        assert p.returncode==1 and reason in p.stderr and 'write_set=verified' not in p.stdout,p.stderr
    assert digest(mixed)==before
    alter(mixed,offset,original)

def old_geometry(data):
    struct.pack_into('<I',data,260,0)
    struct.pack_into('<I',data,1020,int(crc(data[:1020]),16))

bad_copy(1024*4096,old_geometry,'invalid superblock copy in group 1: s_first_meta_bg')
bad_copy(3072*4096,lambda b:b.__setitem__(1020,b[1020]^1),'invalid superblock copy in group 3: checksum')
bad_copy(3073*4096,lambda b:b.__setitem__(slice(None),bytes(4096)),'invalid backup GDT block 3073')
bad_copy(66560*4096,lambda b:b.__setitem__(511,b[511]^1),'invalid backup GDT block 66560 descriptor 71')
print('write set: mixed layout, both copy schemes, unchanged slack and damaged copies OK')

legacy=new('legacy','^resize_inode,^meta_bg,^orphan_file',512,288,1024,72)
text=virtual(legacy,512,set(range(1,12)),[256])
check(text,'superblocks=9 super_writes=9 backup_gdt_blocks=16 backup_gdt_writes=16')
print('write set: two-block classic GDT copies and exact physical ranges OK')
PY
python3 -I "$suite/virtual-links.py"
python3 -I "$suite/virtual-fs.py"
python3 -I "$suite/journal-replay.py"
python3 -I "$suite/journal-placement.py"

# Bigger sparse image, no full-image digest on this resource-limit test.
# 16384 groups require at least 49152 spans. At 24 bytes each even the
# group tables and bitmaps alone need more than 1 MiB.
bin=/tmp/target/release/ext4-group-analyze
truncate -s 16G many-groups
mkfs.ext4 -q -b 4096 -g 256 -I 256 -N 1048576 -O meta_bg,^resize_inode,^orphan_file \
  -E lazy_itable_init=1,lazy_journal_init=1 many-groups
chmod 0444 many-groups
"$bin" --estimate-memory --image many-groups --map-memory-mib 1 >forecast
grep '^ram_indexes=inventory fits=false map_bytes=unavailable .*sufficient_map_mib=2 ' forecast
grep '^recovery_indexes=post_s single_pass=false .* physical_rescans=2 link_passes=1' forecast
"$bin" --estimate-memory --image many-groups --map-memory-mib 1 --index-dir=/tmp >verified
grep 'inventory=verified' verified
grep '^ram_indexes=' forecast >expected
grep '^ram_indexes=' verified | cmp - expected
"$bin" --estimate-memory --image many-groups --map-memory-mib 2 >forecast
grep '^ram_indexes=inventory fits=true ' forecast
grep '^recovery_indexes=post_s single_pass=false .* physical_rescans=1 link_passes=1' forecast
if "$bin" --inventory --image many-groups --memory-gib 32 --map-memory-mib 1 >out 2>log; then exit 1; fi
test ! -s out
grep 'inventory index memory limit reached' log
"$bin" --write-set --ipg 32,64,96 --image many-groups --map-memory-mib 4 --stats >out
grep 'write_set=verified ipg=96 strategy=preserve .*backup_gdt_blocks=512 backup_gdt_writes=512 ' out
grep 'virtual_tables=verified ipg=96 strategy=preserve .*primary_gdt_writes=256 ' out
grep 'placement=found ipg=96 strategy=preserve' out
grep '^flags=.* groups=16384 ' out
grep 'inventory=verified' out
e2fsck -fn many-groups >fsck.log
allocated=$(awk -F'[ =]' '/^owned_blocks=/{print $2}' out)
test "$allocated" -gt 0
grep -q " $allocated/4194304 blocks" fsck.log
echo 'inventory: 16 GiB sparse image, memory cap and e2fsck allocation counts OK'
(
    ulimit -v 98304
    "$bin" --image many-groups --verify-data files --sample-ppm 500000 \
        --map-memory-mib 4 --stats >manifest.out
)
grep '^coverage .*eligible_files=0 .*selected_blocks=0 ' manifest.out
grep "^manifest=computed .*metadata_blocks=$allocated manifest_read_bytes=$((allocated*4096)) " manifest.out
echo 'manifest: 16 GiB sparse image under 96 MiB address space limit OK'
(ulimit -v 98304; python3 -I "$OWNER_TEST" many-groups large)
python3 -I "$OWNER_TEST" higher-parent.img parents
(ulimit -v 98304; python3 -I "$OWNER_TEST" many-links.img links)
(ulimit -v 98304; python3 -I "$suite/owner-scale.py" small)
python3 -I "$suite/external-index.py"
python3 -I "$suite/fragmented-placement.py"

# The smaller inode tables take free_blocks from below 2^32 to above it.
# Keep just the summary, superblocks and GDT rows from the streaming report.
n=131094
truncate -s $((n*128))M wide.img
mkfs.ext4 -q -b 4096 -g 32768 -I 256 -N $((n*64)) -J size=128 \
  -O meta_bg,^resize_inode,^orphan_file -E lazy_itable_init=1,lazy_journal_init=1,nodiscard wide.img
chmod 0444 wide.img
python3 -I "$suite/bootstrap.py"
# Select before any external owner sort, then check each reservation
# against the full, independently reconstructed free-space intervals.
(
    ulimit -v 98304
    "$bin" --image wide.img --bootstrap-journal 578533 --scratch-blocks 584375 \
        --map-memory-mib 1 >bootstrap.wide
)
python3 -I - "$bin" <<'PY'
import subprocess as sp
import sys

def fields(line):
    return dict(pair.split('=') for pair in line.split()[1:])

with open('bootstrap.wide') as report:
    summary = fields(next(report))
    intervals = sorted((int(r['start']),int(r['end'])) for r in map(fields,report))
assert int(summary['gaps'])>int(summary['kept_gaps'])==2048
assert intervals[-1][0]>2**32
assert sum(b-a for a,b in intervals)==int(summary['reserved_blocks'])==1741703
assert all(b<=x for (_,b),(x,_) in zip(intervals,intervals[1:]))
chosen = intervals.copy()
with sp.Popen([sys.argv[1],'--image','wide.img','--block-map'],stdout=sp.PIPE,text=True) as proc:
    for line in proc.stdout:
        if intervals and line.endswith(' kind=free\n'):
            a,b = map(int,line.split()[0][6:].split('..'))
            while intervals and intervals[0][0]<b:
                start,end = intervals.pop(0)
                assert a<=start<end<=b
    assert proc.wait()==0 and not intervals
# The validation pass may use temporary indexes. Withhold the entire
# candidate J before any table placement and check the original capacity.
args = [sys.argv[1],'--image','wide.img','--map-memory-mib=1','--index-dir=/tmp',
        '--stats','--ipg=32','--table-map','--write-map','--plan-journal',
        '--scratch-blocks=584375', *(f'--reserve-range={a}..{b}' for a,b in chosen)]
counts = [0,0]
copies = {}
with open('bootstrap.stats','w') as stats, sp.Popen(args,stdout=sp.PIPE,stderr=stats,text=True) as proc:
    for line in proc.stdout:
        if line.startswith('journal_plan '):
            r = fields(line)
            copies[r['strategy']] = int(r['one_copy_blocks'])
            continue
        if line.startswith('table '):
            counts[0]+=1
            a,b = map(int,fields(line)['new'].split('..'))
        elif line.startswith('write_range '):
            counts[1]+=1
            r = fields(line)
            a,b = int(r['start']),int(r['end'])
        else:
            continue
        assert all(b<=x or a>=y for x,y in chosen)
    assert proc.wait()==0
assert counts==[393282,88161] and copies=={'anchor':294082,'preserve':285801,'separate':578533}
with open('bootstrap.stats') as f:
    bound, = [fields(line) for line in f if line.startswith('scratch_estimate=run ')]
assert bound['requested_blocks']==bound['scratch_bound_blocks']=='584375'
print('bootstrap: 1 MiB index, 96 MiB address space, full owner comparison and replan above 2^32 OK')
PY
"$bin" --image wide.img --inventory --map-memory-mib 1 --index-dir /tmp >wide.ext
grep '^external_index=anonymous .* merge_passes=2 ' wide.ext
"$bin" --image wide.img --inventory >wide.ram
sed -e '/^external_index=/d' -e 's/ map_bytes=.*//' wide.ext >wide.filtered
sed 's/ map_bytes=.*//' wide.ram | cmp - wide.filtered
# Repeated binary search over the entire paged address index once caused
# 12.6 GB of reads on this layout. Exercise page fences across 2049 GDTs.
"$bin" --image wide.img --ipg 32 --build-tables --stats --index-dir /tmp --map-memory-mib 1 >tables.ext 2>tables.stats
"$bin" --image wide.img --ipg 32 --build-tables --stats >tables.ram 2>ram.stats
sed -e '/^external_index=/d' -e 's/ map_bytes=.*//' tables.ext >tables.filtered
sed 's/ map_bytes=.*//' tables.ram | cmp - tables.filtered
grep '^virtual_read_blocks=' ram.stats >expected.stats
grep '^virtual_read_blocks=' tables.stats | cmp - expected.stats
grep '^index_read_bytes=' tables.stats
awk -F'[ =]' '/^index_read_bytes=/ {if ($2>=536870912) exit 1}' tables.stats
grep '^virtual_tables=verified .*primary_gdt_writes=2049 ' tables.ext
# Keep every write range, including the addresses above 2^32. Compare
# the whole report and image reads for all three layouts, including undo.
"$bin" --image wide.img --ipg 32 --write-map --stats --index-dir /tmp --map-memory-mib 1 >writes.ext 2>writes.stats
"$bin" --image wide.img --ipg 32 --write-map --stats >writes.ram 2>ram.stats
sed -e '/^external_index=/d' -e 's/ map_bytes=.*//' writes.ext >writes.filtered
sed 's/ map_bytes=.*//' writes.ram | cmp - writes.filtered
grep '^virtual_read_blocks=' ram.stats >expected.stats
grep '^virtual_read_blocks=' writes.stats | cmp - expected.stats
grep '^assignment_sorts=9 .*assignment_merge_passes=[1-9]' writes.stats
grep '^index_read_bytes=' writes.stats
grep '^write_set=verified .*backup_gdt_blocks=4097 ' writes.ext
awk '/^write_range / {split($5,a,"="); if (a[2]+0>4294967296) high++}
     END {if (!high) exit 1}' writes.ext
echo 'external write set: complete map across 131094 groups matches RAM OK'
set -o pipefail
# Include all journal extents and any table-placement feedback in the comparison.
"$bin" --image wide.img --ipg 32 --write-map --journal-map --stats >journal.ram 2>ram.stats
(
    ulimit -v 98304
    "$bin" --image wide.img --ipg 32 --write-map --journal-map --index-dir /tmp --map-memory-mib 1 --stats >journal.ext 2>journal.stats
)
sed -e '/^external_index=/d' -e 's/ map_bytes=.*//' journal.ext >journal.filtered
sed 's/ map_bytes=.*//' journal.ram | cmp - journal.filtered
grep '^virtual_read_blocks=' ram.stats >expected.stats
grep '^virtual_read_blocks=' journal.stats | cmp - expected.stats
grep '^assignment_sorts=15 ' journal.stats
grep -Fx 'scratch_estimate=run sort_pages_bound=6147 merge_points=16 saved_pages=5840 max_copy_blocks=578533 scratch_bound_blocks=584375 requested_blocks=0 shortfall_blocks=584375' journal.stats
if grep -q '^scratch_estimate=' ram.stats; then exit 1; fi
grep '^index_read_bytes=' journal.stats
grep -E '^(virtual_super |virtual_gdt |write_set=verified |journal_space=)' journal.ext >wide.out
echo 'external journal: all ranges and W match RAM across 131094 groups OK'
grep 'journal_space=found ipg=32 strategy=anchor .*grid=fifths .* a=39321 b=4295635763 ' wide.out
python3 -I - <<'PY'
import ctypes as ct
from pathlib import Path
import struct
lib=ct.CDLL('/tmp/oracle.so')
ptr,u32,u64=ct.c_void_p,ct.c_uint32,ct.c_uint64
lib.oracle_open.argtypes=[ct.c_char_p]
lib.oracle_open.restype=ptr
lib.oracle_super.argtypes=[ptr,u32,u32,u32,u64,u32,ptr]
lib.ext2fs_free.argtypes=[ptr]
lib.ext2fs_free.restype=None
fs=lib.oracle_open(b'wide.img')
assert fs
with open('wide.img','rb') as src:
    src.seek(1024)
    sb=src.read(1024)
n=131094
free=struct.unpack_from('<I',sb,12)[0]+(struct.unpack_from('<I',sb,344)[0]<<32)
new_free=free+2*n
overhead=struct.unpack_from('<I',sb,584)[0]-2*n
assert free<2**32<new_free
seen=set()
high=set()
for line in Path('wide.out').read_text().splitlines():
    tag,*values=line.split()
    row=dict(v.split('=') for v in values)
    strategy=row['strategy']
    if tag=='write_set=verified':
        assert int(row['free_blocks'])==new_free and int(row['backup_gdt_blocks'])==4097
        seen.add(strategy)
    elif tag=='virtual_super':
        g=int(row['group'])
        target=ct.create_string_buffer(1024)
        assert lib.oracle_super(fs,g,32,n*32-11,new_free,overhead,target)==0
        assert struct.unpack_from('<I',target.raw,1020)[0]==int(row['checksum'],16)
        if g==78125:
            high.add((strategy,'super'))
    elif tag=='virtual_gdt' and int(row['index'])==2048:
        assert int(row['primary'])==2**32 and row['changed']=='true'
        high.add((strategy,int(row['block'])))
lib.ext2fs_free(fs)
assert seen=={'anchor','preserve','separate'}
assert high=={(s,b) for s in seen for b in ('super',2**32,2**32+32768)}
print('write set: 131094 groups, high GDT addresses, high superblock group and 64-bit free count OK')
PY
LAB
