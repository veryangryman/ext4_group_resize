# SPDX-License-Identifier: GPL-2.0-only
"""Explicit v5 binding changes on an isolated virtio disk and a GPT copy."""
from pathlib import Path
from struct import pack_into, unpack_from
import runpy


def check_page(fixture, prev, page, kind, target, offset, *, timestamp=False):
    # Only the random command ID and optional publication time come from the guest.
    digest, seal = fixture['digest'], fixture['seal']
    n = unpack_from('<Q', prev, 24)[0]+1
    cid = page[2424:2440]
    assert cid not in (bytes(16),prev[40:56],prev[2424:2440])
    expected = bytearray(prev)
    pack_into('<Q',expected,24,n)
    pack_into('<Q',expected,72,offset)
    expected[240:272] = target
    pack_into('<HH', expected, 2408, kind, 1)
    # Bytes 2412..2416 identify publication metadata, outside the binding.
    assert unpack_from('<I', prev, 2412)[0] == int(timestamp)
    pack_into('<Q16s32s', expected, 2416, n, cid, digest(prev))
    if timestamp:
        expected[3952:3968] = page[3952:3968]
    want = seal(expected)
    assert page == want, [i for i in range(len(page)) if page[i] != want[i]][:20]
    return cid.hex()


def exercise(fixture, ready, areas, virtio_hash, boot, verify):
    B,V = fixture['B'],fixture['V']
    block,replace,digest,seal,damage,experiment = (fixture[k] for k in
        ('block','replace','digest','seal','damage','experiment'))
    disk = Path('fault.raw')
    serial = 'e4gr-v5-copy'
    target = virtio_hash(serial)
    a,b = (areas[k][0] for k in ('A','B'))

    def latest(data):
        pages = [block(data,x) for x in (a,a+1,b,b+1)]
        return max((p for p in pages if p[:8]==b'E4GRJNL5' and p==seal(p)),key=seq)

    def seq(h):
        return unpack_from('<Q',h,24)[0]

    def request(h,origin):
        return (origin,seq(h),digest(h).hex(),target.hex())

    def published(before,after,kind,offset,count):
        prev = latest(before)
        n = seq(prev)+1
        page = block(after,a+n%2)
        cid = check_page(fixture, prev, page, kind, target, offset)
        image = bytearray(before)
        for base in (a,b)[:count]:
            replace(image,base+n%2,page)
        assert image==after
        return page,cid

    def invoke(action, *, offset=0, **kwargs):
        before = disk.read_bytes()
        raw = boot(disk,action,selected=serial,serial=serial,offset=offset,part=int(offset>0),**kwargs)
        end = offset+V*B
        assert raw[:offset]==before[:offset] and raw[end:]==before[end:]
        if kwargs.get('refusal') or action=='status':
            assert raw==before
        return raw[offset:end]

    prev = latest(ready)
    assert prev[240:272]==virtio_hash('e4gr-v5-target') and unpack_from('<I',prev,16)==(2,)
    same = request(prev,'same')
    disk.write_bytes(ready)
    one = invoke('rebind',binding=same,cut=1,check=b'actual_check phase=2')
    pending,cid = published(ready,one,1,0,1)
    invoke('status',check=f'command={cid} seq={seq(pending)} hash={digest(pending).hex()}'.encode())
    invoke('resume',cid=cid,refusal=b'binding incomplete')
    invoke('rollback',refusal=b'stale command ID')
    invoke('adopt-copy',cid=cid,binding=request(pending,'copy'),refusal=b'different pending binding')
    bound = invoke('rebind',binding=request(pending,'same'),cid=cid,completed_checks=1,
                   check=b'direct_binding repaired=1 new=false')
    assert published(ready,bound,1,0,2)==(pending,cid)
    invoke('rebind',binding=same,refusal=b'stale command ID')
    invoke('rollback',refusal=b'stale command ID')
    verify(invoke('resume',cid=cid),experiment(ready,'resume'),64)
    print('binding: rebind cut, same ID on retry, stale commands blocked, explicit resume OK',flush=True)

    # A bad old slot cannot be repaired until even the deep checks pass.
    bad = b+seq(prev)%2
    disk.write_bytes(damage(ready,bad))
    invoke('rebind',binding=request(prev,'copy'),refusal=b'selection not confirmed')
    invoke('rebind',binding=('same',seq(prev),'00'*32,target.hex()),refusal=b'stale header')
    invoke('rebind',binding=(*same[:3],'00'*32),refusal=b'unexpected target')
    disk.write_bytes(damage(ready,bad,areas['map0'][0],areas['map1'][0]))
    invoke('rebind',binding=same,refusal=b'both copies damaged')
    disk.write_bytes(damage(ready,bad))
    Disk = runpy.run_path(Path(__file__).with_name('qemu-disk.py'))['Disk']
    dev = Disk(disk,range(V),'read',areas['D0'][4])
    with dev.connect() as backend:
        invoke('rebind',binding=same,backend=backend,refusal=b'binding requires separate repair')
    assert dev.hits>=2 and dev.trace==[('read-error',areas['D0'][4])]*dev.hits,dev.trace
    restored = invoke('rebind',binding=same,cut=1)
    assert restored==ready
    print('binding: wrong proof, stale snapshot, wrong target, corrupt maps and EIO stopped before repair OK',flush=True)

    # Move a coherent snapshot of interrupted APPLYING from a whole
    # disk to a different parent at a nonzero byte offset.
    mixed = experiment(ready,'resume 1')
    source = latest(mixed)
    assert unpack_from('<I',source,16)==(3,)
    offset = 1<<20
    disk.write_bytes(bytes([0x6d])*(34<<20))
    fixture['run']('sfdisk','--no-reread','--no-tell-kernel','--wipe','never',
                   '--wipe-partitions','never',disk,text=True,
                   input=f'label: gpt\n\nstart={offset//512}, size={V*B//512}, type=L\n')
    with disk.open('r+b') as f:
        f.seek(offset)
        f.write(mixed)
    invoke('rebind',offset=offset,binding=request(source,'same'),refusal=b'rebind changes offset')
    adopted = invoke('adopt-copy',offset=offset,binding=request(source,'copy'),
                     completed_checks=0,check=b'direct_binding repaired=0 new=true')
    current,cid = published(mixed,adopted,2,offset,2)
    invoke('status',offset=offset,check=f'command={cid} seq={seq(current)}'.encode())
    invoke('resume',offset=offset,refusal=b'stale command ID')
    verify(invoke('rollback',offset=offset,cid=cid),experiment(mixed,'rollback'),512)
    print('binding: adopted mixed GPT copy at 1 MiB and rolled back by new command ID OK',flush=True)
