#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Independent v5 map and target index generators. No block device or filesystem image.
set -eu
cd "$(dirname "$0")/.."
exec bwrap --ro-bind / / --unshare-net --unshare-pid --proc /proc --dev /dev \
  --tmpfs /tmp --setenv CARGO_TARGET_DIR /tmp/target --setenv CARGO_HOME /tmp/cargo \
  --setenv CARGO_NET_OFFLINE true --setenv LC_ALL C \
  --setenv PATH "$PATH:/usr/sbin:/usr/bin:/bin" /bin/bash -seu <<'LAB'
cargo test --release --locked --offline --no-run --message-format=json > /tmp/units.json
cd /tmp
python3 -I - <<'PY'
from hashlib import file_digest
import json
import os
from pathlib import Path
import re
import resource
from struct import pack_into, pack

unit, = [e['executable'] for e in map(json.loads,open('units.json'))
         if e.get('executable') and e['target']['name']=='ext4_group_analyze']
case='journal::v5::map::bounded::tests::file_profile'
path=Path('map.bin')
rows=1<<20
half=rows//2
mib=1<<20

def address(i):
    # Odd multiplier modulo 2^20. Every row occupies one isolated block.
    return (1<<35)+((i*309013+15)%rows)*32768

with path.open('xb') as f:
    buf=bytearray(4096)
    for i in range(rows):
        pack_into('<IIQQQ',buf,(i%128)*32,i//half,0,i%half,address(i),1)
        if i%128==127:
            f.write(buf)
assert path.stat().st_size==32*mib

def seal():
    with path.open('rb') as f:
        Path('map.sha256').write_bytes(file_digest(f,'sha256').digest())

def check(budget,collision=False,targets=False):
    name=case.replace('bounded::','targets::') if targets else case
    env=dict(os.environ,E4GR_TEST_MAP_BYTES=str(budget*mib))
    env.pop('E4GR_TEST_MAP_OVERLAP',None)
    if collision:
        env['E4GR_TEST_MAP_OVERLAP']='1'
    with open('report','wb') as out:
        pid=os.fork()
        if not pid:
            os.dup2(out.fileno(),1)
            resource.setrlimit(resource.RLIMIT_AS,(192*mib,192*mib))
            os.execve(unit,[unit,'--exact',name,'--ignored','--nocapture'],env)
            os._exit(1)
        _,status,usage=os.wait4(pid,0)
    log=Path('report').read_text()
    assert status==0 and '1 passed' in log,log
    if targets:
        if collision:
            stats=re.search('target_collision index_reads=([0-9]+) map_reads=([0-9]+)',log)
            index_reads,map_reads=map(int,stats.groups())
            if collision=='duplicate':
                assert index_reads==last//46+2 and map_reads==0
            else:
                assert index_reads==pages*3 and 2*8192<map_reads<=3*8192
            print(collision,stats[0],flush=True)
            return
        stats=re.search('address_bytes=([0-9]+) passes=([0-9]+) index_reads=([0-9]+) map_reads=([0-9]+)',log)
        passes=(3+budget-1)//budget
        assert tuple(map(int,stats.groups()))==(min(3,budget)*mib,passes,pages*passes,8192*passes)
        print(stats[0],'peak_kib=',usage.ru_maxrss,flush=True)
        return
    if collision:
        assert 'collision_reads=32768' in log.splitlines(),log
        print('resealed duplicate rejected',re.search('collision_reads=[0-9]+',log)[0])
        return
    stats=re.search('interval_bytes=([0-9]+) passes=([0-9]+) page_reads=([0-9]+)',log)
    assert tuple(map(int,stats.groups()))==(budget*mib,16//budget,8192*(16//budget))
    picks=re.findall(r'lookup=(\d+) physical=(\d+)',log)
    assert len(picks)==7 and all(address(int(i))==int(a) for i,a in picks)
    print(stats[0],'peak_kib=',usage.ru_maxrss,flush=True)

seal()
for budget in (1,4,16):
    check(budget)
# Logical descriptor pages of one chosen index. No redo/undo payloads
# are needed for address validation. Keep each batch in ascending order.
count=393216
pages=1+(count+45)//46
target=Path('targets.bin')
def dest(i):
    batch,offset=divmod(i,64)
    return (1<<35)+((batch*193)%(count//64))*32768+1+offset

def seal_targets():
    with target.open('rb') as f:
        Path('targets.sha256').write_bytes(file_digest(f,'sha256').digest())

with target.open('xb') as f:
    buf=bytearray(4096)
    pack_into('<8s16s6Q',buf,0,b'E4GRPLN1',bytes([1])*16,count,0,count//64,0,pages,pages+count)
    buf[168:200]=Path('map.sha256').read_bytes()
    f.write(buf)
    for i in range(count):
        if i%46==0:
            buf=bytearray(4096)
        pack_into('<QQ',buf,i%46*88,dest(i),i//64)
        if i%46==45 or i+1==count:
            f.write(buf)
assert target.stat().st_size==pages*4096
seal_targets()
for budget in (1,2,4):
    check(budget,targets=True)
# Replace just the first target of the last batch, preserving local order.
last=count-64
for reason,addr in [('duplicate',dest(0)),('D1',min(address(i) for i in range(half,rows)))]:
    assert addr<dest(last+1)
    with target.open('r+b') as f:
        f.seek((1+last//46)*4096+last%46*88)
        f.write(pack('<Q',addr))
    seal_targets()
    check(1,reason,targets=True)
# Repeat a high-ranked address in a different stream, beyond the first batch.
source=max(range(half),key=address)
with path.open('r+b') as f:
    f.seek((rows-1)*32+16)
    f.write(pack('<Q',address(source)))
seal()
check(4,True)
PY
LAB
