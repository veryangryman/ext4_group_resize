# SPDX-License-Identifier: GPL-2.0-only
"""Cross-check a Rust v5 snapshot and run every restart in a fresh process."""
import fcntl
from hashlib import sha256
import json
import os
import re
import resource
import select
import signal
from pathlib import Path
from struct import pack, pack_into, unpack_from
import subprocess as sp
import sys
from tempfile import TemporaryDirectory

assert Path.cwd() == Path('/tmp') and __debug__
with open('units.json') as events:
    unit, = [e['executable'] for e in map(json.loads, events)
             if e.get('executable') and e['target']['name'] == 'ext4_group_analyze']
B = 4096
V = 7936
source = Path('/tmp/number-tree')
label = 'ipg=64 strategy=separate policy=hybrid'
env = dict(os.environ, E4GR_TEST_SAMPLE='1')


def run(*args, **kw):
    p = sp.run(args, capture_output=True, **kw)
    assert p.returncode == 0, (args, p.stderr[-700:], p.stdout[-500:])
    return p.stdout


def block(data, n):
    return data[n*B:(n+1)*B]


def erase_batches(streams):
    # Expected physical write order between cleanup FLUSHes. The first
    # MiB is checked separately, even when a longer batch would fit.
    if streams:
        yield streams[:256]
    for i in range(256, len(streams), 4096):
        yield streams[i:i+4096]


def digest(data):
    return sha256(data).digest()


GEOMETRIES = [(31,1024,0),(31,1024,B),(31,2048,0),(32,2048,0),(32,2048,B)]


def geometry_image(f, size, group, tail):
    length = size<<20
    groups = (length//B+group-1)//group
    with f.open('xb') as out:
        out.truncate(length)
    run('mkfs.ext4','-q','-b','4096','-I','256','-g',str(group),'-N',str(512*groups),
        '-O','meta_bg,^resize_inode,^orphan_file,^metadata_csum_seed',f)
    with f.open('ab') as out:
        out.write(b'\xd1'*tail)
    run('e2fsck','-fn',f)
    initial = f.read_bytes()
    assert unpack_from('<I',initial,1028)==(length//B,)
    assert unpack_from('<3I',initial,1056)==(group,group,512)
    return initial


def occupied(path, blocks=V):
    free = set()
    for line in run('dumpe2fs', path, text=True).splitlines():
        if line.startswith('  Free blocks:'):
            for field in line.split(':')[1].replace(',', ' ').split():
                pair = field.split('-')
                free.update(range(int(pair[0]), int(pair[-1])+1))
    return set(range(blocks)) - free


def manifest(data, used, op):
    # This fixture has no allocated user file data.
    h = sha256(b'E4GRMAN1'+op+bytes(9))
    for n in sorted(used):
        h.update(pack('<BQ', 1, n)+digest(block(data, n)))
    h.update(pack('<BQQ', 255, len(used), 0))
    return h.digest()


def access(op='-', cid=None, device='missing', offset=0, proof='selected',
           mode='manual', isolated='isolated', length=V*B):
    return f'{device} {offset} {length} {isolated} {proof} {mode} {op} {cid or op}'


def experiment(data, command, target=None, failure=None, check=None, faults=(), cut=None, auth=None, verify=None,
               budget=None, trace=None, manifest_bytes=None, merge_pages=None, target_bytes=None, owner_bytes=None, link_bytes=None,
               memory_gib=None):
    with TemporaryDirectory(dir='/tmp') as tmp:
        lab = Path(tmp)
        f = lab/'in.img'
        f.write_bytes(data)
        f.chmod(0o444)
        if target is not None:
            (lab/'target.img').write_bytes(target)
        # A successful manifest scan must no longer need a second
        # full image. Occupy the old create_new path as a regression guard.
        guard = lab/'manifest-view.img'
        if command.startswith(('prepare ','resume','rollback','finish ')):
            guard.write_bytes(b'untouched')
        settings = dict(env, E4GR_TEST_FAULTS=' '.join(faults))
        settings.pop('E4GR_TEST_MEMORY_GIB',None)
        if memory_gib is None:
            # Historical small windows are stress settings, independent of host RAM.
            if manifest_bytes is None:
                manifest_bytes = 512 << 10
            if owner_bytes is None:
                owner_bytes = 64 << 10
        else:
            settings['E4GR_TEST_MEMORY_GIB'] = str(memory_gib)
        settings.pop('E4GR_TEST_LINK_BYTES',None)
        if link_bytes is not None:
            settings['E4GR_TEST_LINK_BYTES']=str(link_bytes)
        settings.pop('E4GR_TEST_OWNER_BYTES',None)
        if owner_bytes is not None:
            settings['E4GR_TEST_OWNER_BYTES']=str(owner_bytes)
        settings.pop('E4GR_TEST_TARGET_BYTES',None)
        if target_bytes is not None:
            settings['E4GR_TEST_TARGET_BYTES']=str(target_bytes)
        settings.pop('E4GR_TEST_MERGE_PAGES',None)
        if merge_pages is not None:
            settings['E4GR_TEST_MERGE_PAGES']=str(merge_pages)
        settings.pop('E4GR_TEST_MANIFEST_BYTES',None)
        if manifest_bytes is not None:
            settings['E4GR_TEST_MANIFEST_BYTES']=str(manifest_bytes)
        settings.pop('E4GR_TEST_VERIFY',None)
        if verify is not None:
            assert command.startswith(('start ','start-auto ','prepare '))
            settings['E4GR_TEST_VERIFY'] = f'{verify[0]}:{verify[1]}'
        if auth is None:
            # Original bindings only. Never take the active command ID
            # from a new binding on behalf of an old caller.
            records = (block(data,n) for p in (V//5,4*V//5) for n in (p,p+1))
            op = next((h[40:56].hex() for h in records if h[:8]==b'E4GRJNL5' and h==seal(h)),'-')
            # Reference snapshots model the controller's original target.
            # The guest independently reads the serial on its locked disk.
            auth = (access(op,device='virtio:e4gr-v5-target',mode='stable')
                    if os.environ.get('E4GR_SUITE','').startswith('qemu-device') else access(op))
        settings['E4GR_TEST_ACCESS'] = auth
        settings.pop('E4GR_TEST_REPAIR_CUT', None)
        if cut is not None:
            settings['E4GR_TEST_REPAIR_CUT'] = str(cut)
        invocation = sp.run([unit,'--exact','journal::v5::simulation::experiment','--ignored',
                             '--nocapture'],cwd=lab,input=command,env=settings,text=True,capture_output=True)
        assert invocation.returncode == 0,(invocation.stderr[-700:], invocation.stdout[-500:])
        if command.startswith(('prepare ','resume','rollback','finish ')):
            assert guard.read_bytes()==b'untouched'
        log = invocation.stdout
        if trace is not None:
            trace.extend(log.splitlines())
        if command.startswith('start-bounded '):
            assert 'external_index=' not in log and 'write_set=' not in log and not invocation.stderr
            assert f.read_bytes()==data
        out = lab/'out.img'
        if failure:
            assert 'refused: '+failure in log and not out.exists(), log
            assert f.read_bytes()==data
            if check:
                assert check in log, log
            return
        if command=='status' or command.startswith('estimate '):
            assert not out.exists() and f.read_bytes()==data,log
            if command.startswith('estimate '):
                assert list(lab.iterdir())==[f]
            line, = [l for l in log.splitlines() if l.startswith(command.split()[0]+' ')]
            values = dict(kv.split('=',1) for kv in line.split()[1:])
            if command.startswith('estimate '):
                passes = [dict(kv.split('=') for kv in row.split()) for row in log.splitlines()
                          if row.startswith('estimate_pass=')]
                bounds = [dict(kv.split('=') for kv in row.split()[1:]) for row in
                          invocation.stderr.splitlines() if row.startswith('scratch_estimate=run ')]
                assert 2 <= len(passes) == len(bounds) <= 8
                size = '0'
                for step, bound in zip(passes, bounds):
                    assert size == step['requested_blocks'] == bound['requested_blocks']
                    size = step['scratch_blocks']
                assert size == passes[-1]['requested_blocks'] == values['scratch_blocks']
                assert all(passes[-1][k]==v for k,v in values.items())
                bound = bounds[-1]
                assert bound['merge_points']==values['merge_points']
                assert bound['saved_pages']==values['saved_pages']
                assert int(bound['sort_pages_bound']) >= int(values['sort_pages'])
                assert int(bound['scratch_bound_blocks']) >= int(values['scratch_blocks'])
                values['history'] = [tuple(int(r[k]) for k in
                                     ('requested_blocks','scratch_blocks','merge_points')) for r in passes]
                print('journal v5: settled',values['history'])
            return values
        assert out.exists(), log
        if budget is not None:
            # Measured separately from the probe, on an uninterrupted publication.
            t,q,z = budget
            assert f'sort_pages={t} peak_pages={t} ' in log
            levels = [l for l in log.splitlines() if l.startswith('merge_point=')]
            assert len(levels)==q
            assert max((int(l.split('..')[-1]) for l in levels),default=0)==z
        if check:
            for item in ([check] if isinstance(check,str) else check):
                assert item in log, log
        return out.read_bytes()


def inspect(data, expected, used):
    assert all(block(data, n) == block(expected, n) for n in used)
    with TemporaryDirectory(dir='/tmp') as tmp:
        p = Path(tmp)/'result.img'
        p.write_bytes(data)
        p.chmod(0o444)
        assert b'Pass 5:' in run('e2fsck', '-fn', p)
        assert occupied(p) == used


def damage(data, *addresses):
    out = bytearray(data)
    for n in addresses:
        out[n*B+21] ^= 1
    return out


def seal(data):
    return data[:4064]+digest(data[:4064])


def replace(data, addr, raw):
    assert len(raw) == B
    data[addr*B:(addr+1)*B] = raw


def next_slot(prev, phase, seq, step=0):
    raw = bytearray(prev)
    pack_into('<IIQQ', raw, 16, phase, step, seq, 0)
    return seal(raw)


def cleanup(start, phase, seq, areas, expected, used):
    # Test every publication boundary and representative cuts in each wipe.
    # This independent write schedule includes zeroes even for unused spares.
    a, b = areas['A'][0], areas['B'][0]
    prev = block(start, a+(seq-1)%2)
    first = next_slot(prev, phase, seq, 1)
    second = next_slot(first, phase, seq+1, 2)
    old = [x+seq%2 for x in (a,b)]
    current = [x+(seq+1)%2 for x in (a,b)]
    body = areas['D0']+areas['D1']
    fixed = areas['map0']+areas['map1']+areas['R']
    zero = bytes(B)
    schedule = ([(n, first) for n in old] + [(n,zero) for n in body]
                + [(n,second) for n in current] + [(n,zero) for n in fixed+old+current])
    cuts = (1, 2, 3, 78, 79, 154, 155, 156, 157, 158, 234, 414, 415, 416, 417, 418)
    assert len(schedule)==418 and len(body)==152 and len(fixed)==258
    clean = bytearray(start)
    for n in set().union(*areas.values()):
        replace(clean,n,zero)
    predicted = bytearray(start)
    for limit, (n, data) in enumerate(schedule,1):
        replace(predicted,n,data)
        if limit not in cuts:
            continue
        partial = experiment(start, f'finish {limit}')
        assert partial == predicted, (phase,limit)
        if limit == 418:
            inspect(partial, expected, used)
            experiment(partial, 'resume 8',failure='no verified header')
            break
        assert experiment(partial,'resume 8',check=f'cleaned phase={phase}') == clean
        if limit == 1:
            experiment(partial,'rollback 8',failure='terminal decision prevents rollback')
            # Tear the second copy and lose a previous slot as well.
            torn = damage(partial,current[0])
            torn[old[1]*B:old[1]*B+512] = first[:512]
            repaired = experiment(torn,'finish 1')
            replace(torn,old[1],first)
            assert repaired == torn
            del repaired
            assert experiment(torn,'resume 8') == clean
            del torn
        if limit == 2:
            # Decision durable. Even two damaged indexes no longer matter.
            assert experiment(damage(partial,areas['D0'][0],areas['D1'][0]),'resume 8') == clean
            experiment(damage(partial,*fixed[:2]),'finish 500',failure='both copies damaged')
            assert experiment(damage(partial,fixed[0]),'finish 500',check='bad_copies=1') == clean
        if limit == 155:
            # One step-two record prohibits touching the content of either map.
            torn = damage(partial,old[1],*fixed[:2])
            torn[current[1]*B:current[1]*B+512] = second[:512]
            assert experiment(torn,'resume 8') == clean
            del torn
        if limit == 158:
            # The index, both maps and both streams are gone. The result is
            # checked against the manifest in the headers, never replayed.
            experiment(damage(partial,0),'resume 8',failure='actual manifest mismatch')
            experiment(partial,'resume 8',link_bytes=23,failure='link window too small')
            experiment(partial,'resume 8',owner_bytes=23,failure='owner window too small')
            assert experiment(partial,'resume 8',owner_bytes=24,check='window_bytes=24 ')==clean
            if phase == 6:
                # The actual root alone cannot establish ext4 consistency.
                # Reseal all surviving records after breaking the root directory.
                bad = damage(partial, int(run('debugfs','-R','bmap <2> 0',source)))
                digest1 = manifest(bad,used,first[40:56])
                for addr in old+current:
                    slot = block(bad,addr)
                    slot[2520:2552] = digest1
                    replace(bad,addr,seal(slot))
                experiment(bad,'resume 8',failure='e2fsck rejected snapshot')
                del bad
        if limit == 417:
            experiment(damage(partial,current[1]),'resume 8',failure='no verified header')
        del partial
    print(f'journal v5: phase {phase}, {len(cuts)} cuts, exact erase order, no plan replay OK')


def completion(prepared, original, target, old, new, areas):
    a,b = areas['A'][0],areas['B'][0]
    experiment(prepared,'finish 500',failure='incomplete batches')
    applied = bytearray(experiment(prepared,'resume 8'))
    # Make the complete spare range observable. R is outside both manifests.
    for n in areas['R']:
        replace(applied,n,b'R'*B)
    v = next_slot(block(applied,a+1),4,12)
    interrupted = experiment(applied,'finish 1')
    assert block(interrupted,a)==v and block(interrupted,b)==block(applied,b)
    verified = experiment(applied,'verify 2',check='paused VERIFIED seq=12')
    assert block(verified,a)==block(verified,b)==v
    assert experiment(interrupted,'verify 1') == verified
    torn = damage(interrupted,a+1)
    torn[b*B:b*B+512] = v[:512]
    assert experiment(torn,'finish 500') == experiment(applied,'finish 500')
    del torn, interrupted
    committed = experiment(prepared,'resume',check='cleaned phase=6')
    assert committed == experiment(verified,'resume') == experiment(applied,'finish 500')
    inspect(committed,target,new)
    del committed
    rolled_back = experiment(prepared,'rollback',check='cleaned phase=7')
    inspect(rolled_back,original,old)
    del rolled_back
    experiment(damage(verified,0),'finish 500',failure='confirmed prefix mismatch')
    experiment(damage(verified,areas['D0'][0],areas['D1'][0]),'finish 500',
               failure='both copies damaged')
    # A torn first COMMITTED is still unconfirmed. VERIFIED permits rollback.
    torn = bytearray(verified)
    torn[(a+1)*B:(a+1)*B+512] = next_slot(v,6,13,1)[:512]
    undone = experiment(verified,'rollback 8',check='phase=5 progress=8')
    assert experiment(torn,'rollback 8') == undone
    assert experiment(verified,'rollback') == experiment(undone,'resume')
    del applied, torn
    cleanup(verified,6,13,areas,target,new)
    cleanup(undone,7,22,areas,original,old)
    print('journal v5: VERIFIED, auto-commit and rollback after pause OK')


def relocation(prepared, original, target, old, new, areas):
    a,b = areas['A'][0],areas['B'][0]
    m0,m1 = areas['map0'][0],areas['map1'][0]
    d0,d1 = areas['D0'],areas['D1']
    spare = areas['R'][0]
    bases = [m0, d1[1], d0[4], d1[-1]]
    peers = [m1, d0[1], d1[4], d0[-1]]
    faults = [f'eio:{n}' for n in bases]
    baseline = experiment(prepared,'resume 0')
    assert experiment(prepared,'resume 0',faults=[f'once:{m0}'],
                      check='warning=transient_read') == baseline
    for addr in [a, b+1, 0, 2048]:
        experiment(prepared,'resume',faults=[f'eio:{addr}'],failure='fault outside journal body')
    for fault, reason in [('mixed','inconsistent read probes'), ('short','short read')]:
        experiment(prepared,'resume',faults=[f'{fault}:{m0}'],failure=reason)
    for fault, reason in [('write','spare write error'), ('flush','spare flush error'),
                          ('corrupt','spare verification'), ('eio','replacement read EIO')]:
        experiment(prepared,'resume',faults=[faults[0],f'{fault}:{spare}'],failure=reason)
    experiment(prepared,'resume',faults=[f'eio:{d0[0]}',f'eio:{d1[1]}'],
               failure='both copies damaged')
    experiment(damage(prepared,m1),'resume',faults=faults,failure='both copies damaged')
    experiment(damage(prepared,d1[2]),'resume',faults=faults,
               failure='reconstructed object mismatch')
    tiny = bytearray(prepared)
    for n in (a,b,a+1,b+1):
        header = block(tiny,n)
        pack_into('<I',header,352,3)
        replace(tiny,n,seal(header))
    experiment(tiny,'resume',faults=faults,failure='insufficient journal spares')
    del tiny,baseline

    # Compare every crash point with a separately encoded prefix. No W,
    # progress, manifest, plan or source block may change during relocation.
    header = bytearray(block(prepared,a))
    pack_into('<Q',header,24,3)
    pack_into('<I4Q',header,356,4,*bases)
    writes = [(spare+i,block(prepared,n)) for i,n in enumerate(peers)]
    writes += [(a+1,seal(header)),(b+1,seal(header))]
    expected = bytearray(prepared)
    clean = experiment(prepared,'resume')
    for cut in range(7):
        if cut:
            replace(expected,*writes[cut-1])
        checks = [f'kind={kind} copy={i%2}' for i,kind in enumerate(('map','index','redo','undo'))]
        partial = experiment(prepared,'resume',faults=faults,cut=cut,
                             check=checks if cut==6 else None)
        assert partial == expected, cut
        resumed = experiment(partial,'resume 0',faults=faults,
                             check='repaired_headers=1' if cut==5 else None)
        assert block(resumed,a+1)==block(resumed,b+1)==seal(header)
        assert block(resumed,a)==block(resumed,b)==next_slot(seal(header),3,4)
        del resumed
    del expected
    # EIO on a replacement must repeat the original key, never chain it.
    again = faults+[f'eio:{spare}']
    moved = experiment(partial,'resume',faults=again,cut=3,
                       check=[f'original={m0} physical={spare}',f'spare={spare+4} used=5'])
    pack_into('<Q',header,24,4)
    pack_into('<I5Q',header,356,5,*bases,m0)
    assert block(moved,a)==block(moved,b)==seal(header)
    assert block(moved,spare+4)==block(prepared,m1)
    assert block(moved,spare)==block(partial,spare)
    rb = experiment(moved,'rollback 8',faults=again,
                    check=[f'original={m0} spare={spare} active=false',
                           f'original={m0} spare={spare+4} active=true'])
    inspect(rb,original,old)
    del rb,moved,partial
    # EIO on a physical D page survives until cleanup. Hold the decision
    # and map pointers, then finish without accessing the erased indexes.
    held = experiment(prepared,'resume',faults=[faults[2]],
                      check=f'cleanup=held address={d0[4]} pointers=retained')
    assert block(held,a)==block(held,b) and block(held,a)[16:24]==pack('<II',6,1)
    assert block(held,m0)==block(prepared,m0)
    assert experiment(held,'resume',faults=[faults[2]])==held
    assert experiment(held,'resume')==clean
    del held
    # Only a map may be relocated in terminal step 1. In step 2 the old
    # address and the entire spare pool still need verified physical wipes.
    applied = experiment(prepared,'resume 8')
    terminal = experiment(applied,'finish 4')
    verified = experiment(applied,'verify 2')
    paused = experiment(verified,'verify 2',faults=[faults[1]],
                        check='paused VERIFIED seq=13')
    assert block(paused,a+1)[16:24]==pack('<II',4,0)
    assert experiment(paused,'resume')==clean
    inspect(experiment(paused,'rollback'),original,old)
    del paused, verified
    held = experiment(terminal,'resume',faults=[faults[0]],
                      check=[f'cleanup=held address={m0}', 'relocated seq=14 phase=6 kind=map'])
    assert block(held,a+1)==block(held,b+1) and block(held,a+1)[16:24]==pack('<II',6,2)
    assert block(held,spare)==block(prepared,m1)
    second = experiment(held,'resume',faults=[f'eio:{spare}'],
                        check=f'cleanup=held address={spare}')
    assert block(second,a+1)==block(held,a+1)
    assert experiment(second,'resume')==clean
    for mode in ('short','flush','write'):
        stopped = experiment(held,'resume',faults=[f'{mode}:{spare}'],
                             check=f'cleanup=held address={spare}')
        assert block(stopped,a+1)==block(held,a+1)
        del stopped
    inspect(clean,target,new)
    print('journal v5: EIO relocation, 7 repair cuts, spare failure, both cleanup holds OK')




def identity(device):
    if device=='missing':
        return 3, bytes(32)
    kind,value = device.split(':',1)
    scheme = {'volume':1,'image':2}[kind]
    ns = f'test.{kind}-v1'.encode()
    return scheme, digest(b'E4GRVID1'+pack('<HH',scheme,len(ns))+ns
                          +pack('<H',len(value.encode()))+value.encode())


def request(prev,device,offset=0,kind='rebind',limit=2):
    proof = 'same' if kind=='rebind' else 'copy'
    scheme,fp = identity(device)
    seq = int.from_bytes(prev[24:32],'little')
    auth = access(prev[40:56].hex(),prev[2424:2440].hex(),device,offset,proof,
                  'manual' if scheme==3 else 'stable')
    return dict(command=f'{kind} {limit} {seq} {digest(prev).hex()} {fp.hex()} {offset} {V*B}',auth=auth)


def direct_binding(data, req, failure=None):
    # Replay the same explicit request without the snapshot write limit.
    kind,_,*args = req['command'].split()
    settings = dict(env,E4GR_TEST_ACCESS=req['auth'],E4GR_TEST_FILE_ACTION=' '.join([kind,*args]))
    with TemporaryDirectory(dir='/tmp') as tmp:
        disk = Path(tmp)/'live.img'
        disk.write_bytes(data)
        before = disk.stat()
        p = sp.run([unit,'--exact','journal::v5::simulation::file_experiment','--ignored','--nocapture'],
                   env=settings,cwd=tmp,stdout=sp.PIPE,stderr=sp.STDOUT,text=True,timeout=45)
        assert p.returncode==(101 if failure else 0),p.stdout[-1200:]
        if failure:
            assert failure in p.stdout and before.st_mtime_ns==disk.stat().st_mtime_ns,p.stdout[-1200:]
            assert disk.read_bytes()==data
            return
        assert 'stopped=true freshness=unproven' in p.stdout and 'direct_binding ' in p.stdout
        assert before.st_ino==disk.stat().st_ino and list(Path(tmp).iterdir())==[disk]
        return disk.read_bytes()


def move(data,seq,device,offset=0,kind='rebind',limit=2,warning=False):
    a,b = V//5,4*V//5
    prev = block(data,a+seq%2)
    assert prev==block(data,b+seq%2)==seal(prev) and prev[24:32]==pack('<Q',seq)
    req = request(prev,device,offset,kind,limit)
    checks = ['stopped=true','freshness=unproven'] if limit==2 else []
    if warning:
        checks.append('binding checked bad_copies=1')
    result = experiment(data,**req,check=checks)
    scheme,fp = identity(device)
    new = block(result,a+(seq+1)%2)
    cid = new[2424:2440]
    assert cid not in (bytes(16),prev[40:56],prev[2424:2440])
    expected = bytearray(prev)
    pack_into('<Q',expected,24,seq+1)
    pack_into('<Q',expected,72,offset)
    expected[240:272] = fp
    pack_into('<HHIQ16s32s',expected,2408,1 if kind=='rebind' else 2,scheme,0,seq+1,cid,digest(prev))
    assert new==seal(expected)
    # The entire range outside the newly published slots must be untouched.
    full = bytearray(data)
    for x in (a,b)[:limit]:
        replace(full,x+(seq+1)%2,new)
    assert full==result
    if limit==2:
        direct = direct_binding(data,req)
        # Only the newly drawn command ID and resulting checksum may differ.
        other = block(direct,a+(seq+1)%2)[2424:2440]
        assert other not in (bytes(16),prev[40:56],prev[2424:2440],cid)
        expected[2424:2440] = other
        for x in (a,b):
            replace(full,x+(seq+1)%2,seal(expected))
        assert direct==full
    auth = access(prev[40:56].hex(),cid.hex(),device,offset,mode='manual' if scheme==3 else 'stable')
    return result,auth


def binding(disk,original,target,old,new,areas,fields):
    a,b = areas['A'][0],areas['B'][0]
    image,volume = 'image:clone-01','volume:unit-02'
    prev = block(disk,a)
    op = prev[40:56].hex()
    auth = access(op,device=image,mode='stable')
    req = request(prev,image)
    status = experiment(disk,'status',auth=auth)
    assert status['command']==op==status['op'] and status['hash']==digest(prev).hex()
    assert status['observed']==identity(image)[1].hex() and status['target']==bytes(32).hex()
    assert status['copies']=='2' and status['pending']=='false'
    control = int.from_bytes(prev[272:280],'little')
    assert experiment(damage(disk,control),'status',auth=auth)['control_ok']=='false'
    experiment(damage(disk,control),**req,failure='control block mismatch')
    experiment(disk,'resume',auth=auth,failure='target mismatch')
    experiment(disk,'resume',auth=access(op,mode='stable'),failure='identity unavailable')
    experiment(disk,'resume',auth=access(op,isolated='lost'),failure='selection not confirmed')
    experiment(disk,'resume',auth=access(op,proof='none'),failure='selection not confirmed')
    experiment(disk,'resume',auth=access(op,device='unknown:x'),failure='unknown provider')
    experiment(disk,'resume',auth=access(op,length=V*B-B),failure='target range mismatch')
    experiment(disk,'rollback',auth=access('00'*16,op),failure='wrong operation ID')
    experiment(disk,**request(prev,volume,B),failure='rebind changes offset')
    experiment(disk,req['command'],auth=auth,failure='selection not confirmed')
    experiment(disk,req['command'],auth=request(prev,volume)['auth'],failure='unexpected target')
    experiment(disk,req['command'].replace(digest(prev).hex(),'00'*32),
               auth=req['auth'],failure='stale header')
    experiment(disk,**req,faults=[f"eio:{areas['D0'][4]}"],failure='binding requires separate repair')
    # A previous relocation is preserved on adoption, including its seq.
    patched = experiment(disk,'resume 0',faults=[f"eio:{areas['D0'][4]}"])
    adopted,rights = move(patched,4,volume,B,'adopt-copy')
    inspect(experiment(adopted,'resume',auth=rights),target,new)
    del patched,adopted
    experiment(damage(disk,areas['map0'][0],areas['map1'][0]),**req,failure='both copies damaged')
    # A missing old copy consumes the first write. No change of ID yet.
    assert experiment(damage(disk,b),**request(prev,image,limit=1))==disk
    assert experiment(disk,**request(prev,image,limit=0))==disk
    damaged = damage(disk,areas['D0'][4])
    moved,allowed = move(damaged,2,image,warning=True)
    inspect(experiment(moved,'resume',auth=allowed),target,new)
    del damaged,moved
    # A real initial stable binding on the same logical fixture, in another
    # private process directory on each invocation. No path is hashed.
    fresh = experiment(original,'prepare '+' '.join(map(str,fields)),target,auth=auth)
    initial = block(fresh,a)
    assert initial[240:272]==identity(image)[1] and initial[2408:2412]==pack('<HH',0,2)
    ticket = access(initial[40:56].hex(),device=image,mode='stable')
    inspect(experiment(fresh,'resume',auth=ticket),target,new)
    experiment(fresh,'resume',auth=access(initial[40:56].hex()),failure='target mismatch')
    manual,permit = move(fresh,2,'missing')
    experiment(manual,'resume',auth=permit.replace('manual','stable'),failure='identity unavailable')
    inspect(experiment(manual,'rollback',auth=permit),original,old)
    del fresh,manual
    partial,allowed = move(disk,2,image,limit=1)
    slot = block(partial,a+1)
    status = experiment(partial,'status',auth=access())
    assert status['pending']=='true' and status['copies']=='1' and status['command']==slot[2424:2440].hex()
    assert status['hash']==digest(slot).hex() and status['seq']=='3'
    for action in ('resume','rollback','finish 1','verify 1','cancel 1','plan 1'):
        experiment(partial,action,failure='stale command ID')
    experiment(partial,'resume',auth=allowed,failure='binding incomplete')
    experiment(partial,**req,failure='stale command ID')
    experiment(partial,**request(slot,volume),failure='different pending binding')
    experiment(partial,**request(slot,image,kind='adopt-copy'),failure='different pending binding')
    torn = bytearray(partial)
    torn[(b+1)*B:(b+1)*B+512] = slot[:512]
    torn[a*B+3] ^= 1
    fixed = experiment(torn,**request(slot,image),check='stopped=true')
    replace(torn,b+1,slot)
    assert fixed==torn
    del fixed,torn
    bound = experiment(partial,**request(slot,image),check='stopped=true')
    expected = bytearray(partial)
    replace(expected,b+1,slot)
    assert bound==expected
    del expected,partial
    experiment(bound,**req,failure='stale command ID')
    experiment(bound,'resume',auth=allowed.replace(image,volume),failure='target mismatch')
    experiment(bound,'rollback',auth=auth,failure='stale command ID')
    for off in (2440,280,312):
        bad = bytearray(bound)
        fake = bytearray(slot)
        fake[off] ^= 1
        for x in (a+1,b+1):
            replace(bad,x,seal(fake))
        experiment(bad,'status',failure='invalid transition')
    del bad
    print('journal v5: stable and manual IDs, stale requests, torn binding, parent hash and exact slots OK')
    mixed = experiment(bound,'resume 2',auth=allowed)
    experiment(mixed,**request(slot,volume),failure='stale header')
    apply = block(mixed,a)
    assert apply[24:40]==pack('<QQ',6,2)
    experiment(mixed,**request(apply,image,B,'adopt-copy'),failure='unchanged identity')
    copy_req = request(apply,volume,B,'adopt-copy')
    experiment(mixed,copy_req['command'],auth=copy_req['auth'].replace(' copy ',' same '),
               failure='selection not confirmed')
    experiment(damage(mixed,0),**copy_req,failure='untouched suffix mismatch')
    one,rights = move(mixed,6,volume,B,'adopt-copy',limit=1)
    # The older header still matches the old target. It cannot be selected.
    experiment(one,'resume',auth=allowed,failure='stale command ID')
    experiment(one,'rollback',auth=rights,failure='binding incomplete')
    newest = block(one,a+1)
    both = experiment(one,**request(newest,volume,B,'adopt-copy'),check='stopped=true')
    assert block(both,b+1)==newest
    inspect(experiment(both,'resume',auth=rights),target,new)
    del one,both
    clone,copy_auth = move(mixed,6,volume,B,'adopt-copy')
    experiment(clone,'resume',auth=allowed,failure='stale command ID')
    experiment(clone,'resume',auth=copy_auth.replace(f' {B} ', ' 0 '),failure='target mismatch')
    inspect(experiment(clone,'resume',auth=copy_auth),target,new)
    inspect(experiment(mixed,'rollback',auth=allowed),original,old)
    rolling = experiment(clone,'rollback 0',auth=copy_auth)
    experiment(damage(rolling,0),**request(block(rolling,a),image,B),failure='impossible rollback suffix')
    shifted,permit = move(rolling,8,image,B)
    inspect(experiment(shifted,'resume',auth=permit),original,old)
    del rolling,shifted,clone,mixed
    applied = experiment(bound,'resume 8',auth=allowed)
    verified = experiment(applied,'verify 2',auth=allowed)
    assert block(verified,a+1)[24:32]==pack('<Q',13)
    accepted,permit = move(verified,13,volume)
    inspect(experiment(accepted,'rollback',auth=permit),original,old)
    del accepted,applied
    # Step 2 no longer needs either map, index or payload.
    step2 = experiment(verified,'finish 158',auth=allowed)
    terminal,permit = move(step2,15,volume)
    experiment(terminal,'rollback',auth=permit,failure='terminal decision prevents rollback')
    inspect(experiment(terminal,'resume',auth=permit),target,new)
    print('journal v5: isolated copy, offset, mixed state, rollback boundary, VERIFIED and terminal rebind OK')

def parameter_hash(slot, source_root):
    end = 2608
    if slot[2552:2560]==b'E4GRPAR5':
        end = 2640 + 16 * unpack_from('<I',slot,2620)[0]
        if any(slot[2584:2608]):
            initial = bytearray(slot)
            initial[2584:2608] = bytes(24)
            initial[2624:2628] = slot[2632:2636]
            return digest(parameter_hash(initial,source_root)+slot[2584:2608]+slot[2624:2628])
    if slot[2552:2560] in (b'E4GRPAR2',b'E4GRPAR3',b'E4GRPAR4'):
        end = (2632 if slot[2552:2560]!=b'E4GRPAR2' else 2624) + 16 * int.from_bytes(slot[2620:2624], 'little')
    return digest(slot[2552:end] + slot[12:16] + slot[40:72] + slot[80:112]
                  + slot[160:208] + slot[2472:2488] + source_root)


def reservation_fields(summary, rows):
    areas = {}
    ranges = []
    for r in rows:
        name = r['kind']
        start, end = int(r['start']), int(r['end'])
        areas.setdefault(name, []).extend(range(start, end))
        if name in ('D0','D1','S'):
            ranges.append((('D0','D1','S').index(name), int(r['offset']), start, end-start))
    fields = [int(summary['control']), areas['map0'][0], areas['map1'][0],
              areas['R'][0], len(areas['R']), len(ranges)]
    fields.extend(x for r in ranges for x in r)
    return fields, areas, ranges


def start_planning(data, verify=None, ipg=64, strategy='separate', policy='hybrid', width=8,
                   excluded=(), sort=(0,0,0), points=(0,0)):
    memory, pages, limit = sort
    extended = bool(excluded or memory)
    auto = memory > 0 and pages == 0
    options = [f'--reserve-range={a}..{b}' for a,b in excluded]
    # Freeze the selected alternative. Only start gets these inputs.
    key = f'ipg={ipg} strategy={strategy} policy={policy}'

    def rows(tag):
        return [dict(kv.split('=', 1) for kv in line.split()[4:])
                for line in report.splitlines() if line.startswith(tag+' '+key+' ')]

    with TemporaryDirectory(dir='/tmp') as tmp:
        path = Path(tmp)/'source.img'
        path.write_bytes(data)
        path.chmod(0o444)
        args = ['/tmp/target/release/ext4-group-analyze', '--image', path,
                '--write-map', f'--ipg={ipg}', f'--inode-policy={policy}']
        args.extend(options)
        if memory:
            args.extend([f'--index-dir={tmp}', f'--map-memory-mib={memory}'])
        report = run(*args, text=True)
        plan, = rows('journal_plan')
        length = int(plan['one_copy_blocks'])
        writes, = rows('write_set=verified')
        settings = [ipg, ['identity','anchor','preserve','separate'].index(strategy),
                    int(policy=='full'), width, int(writes['write_blocks']),
                    int(writes['undo_blocks']), int(plan['pairs'])]
        exclusions = [len(excluded), *(n for r in excluded for n in r)]
        if auto:
            assert points==(0,0)
            probe = settings + [memory,limit] + exclusions
            info = experiment(data, 'estimate '+' '.join(map(str,probe)))
            pages = int(info['sort_pages'])
            points = int(info['merge_points']), int(info['saved_pages'])
            assert pages > 0 and int(info['scratch_blocks'])==max(length,pages)+2+points[1]
            print(f'journal v5: estimate {key} C={limit} L={length} T={pages} Q={points[0]} Z={points[1]}')
        scratch_extra = points[1]
        report = run(*args, '--journal-map', '--journal-grid=fifths',
                     f'--scratch-blocks={max(length,pages)+2+scratch_extra}', text=True)
    assert rows('write_set=verified') == [writes]
    summary, = rows('journal_space=found')
    fields, areas, ranges = reservation_fields(summary, rows('journal_range'))
    fields.extend(settings)
    fields.extend([memory, pages, limit, *exclusions])
    fields.extend(points)
    command = ('start-auto ' if auto else 'start ')+' '.join(map(str, fields))
    initial = experiment(data,command,verify=verify)
    experiment(initial,command,failure='existing journal')
    if auto and points[0]==28:
        for index in (-len(exclusions)-4, -2, -1):
            stale = fields.copy()
            stale[index] += 1
            experiment(data, 'start-auto '+' '.join(map(str,stale)),failure='changed sort estimate')
    if auto and limit==5:
        assert info['history']==[(0,107,52),(107,110,58),(110,110,58)]
        stale = fields[:-2]+[52,29]
        experiment(data, 'start-auto '+' '.join(map(str,stale)),failure='changed sort estimate')
    raw = b''.join(pack('<IIQQQ', s,0,off,start,length) for s,off,start,length in ranges).ljust(B,b'\0')
    assert block(initial,areas['map0'][0])==block(initial,areas['map1'][0])==raw
    slot = block(initial, areas['A'][0]+1)
    assert slot == block(initial, areas['B'][0]+1) == seal(slot)
    assert slot[12:16] == pack('<I', settings[2] << 2)
    assert slot[160:168] == pack('<II', 512, ipg)
    magic = b'E4GRPAR3' if points[0] else b'E4GRPAR2' if extended else b'E4GRPAR1'
    params = pack('<8s6I3Q', magic, 1, 1, 3, 1, settings[1], width, *settings[4:])
    if extended:
        params += pack('<4I', memory, pages, limit, len(excluded))
        if points[0]:
            params += pack('<II', *points)
        params += b''.join(pack('<QQ', a,b) for a,b in excluded)
    assert slot[2552:4064] == params.ljust(1512,b'\0')
    assert len(areas['S']) == max(length,pages)+2+scratch_extra
    return initial, areas, digest(raw)


def fixed_reservation(original, ipg, strategy, policy, limit, excluded=(), empty=False):
    # Independent CLI geometry and target. The snapshot process rechecks
    # the addresses, measures its own T/Q/Z and never sees the target bytes.
    key = f'ipg={ipg} strategy={strategy} policy={policy}'
    with TemporaryDirectory(dir='/tmp') as tmp:
        path = Path(tmp)/'original.img'
        path.write_bytes(original)
        path.chmod(0o444)
        exe = '/tmp/target/release/ext4-group-analyze'
        args = ['--image',str(path),f'--ipg={ipg}',f'--inode-policy={policy}','--map-memory-mib=1']
        args.extend(f'--reserve-range={a}..{b}' for a,b in excluded)
        head,bound,*rows = run(exe,*args,'--bootstrap-journal=auto',text=True).splitlines()
        assert head.startswith('bootstrap=candidate ') and bound.startswith('bootstrap_bound=write_set ')
        def parse(row):
            return dict(kv.split('=',1) for kv in row.split()[1:])
        rows = list(map(parse,rows))
        fields,areas,ranges = reservation_fields(parse(head),rows)
        args.extend(f"--reserve-range={r['start']}..{r['end']}" for r in rows)
        args.extend(['--write-map','--index-dir=.'])
        report = run(unit,'--exact','sample::project','--ignored','--nocapture',cwd=tmp,
                     input='\n'.join(args)+'\n',env=dict(env,E4GR_TEST_EXTERNAL='1'),text=True)
        def chosen(tag):
            row, = [r for r in report.splitlines() if r.startswith(f'{tag} {key} ')]
            return parse(row)
        plan,writes = chosen('journal_plan'),chosen('write_set=verified')
        size = int(plan['one_copy_blocks'])
        assert (size==0)==empty
        fields.extend([ipg, ['identity','anchor','preserve','separate'].index(strategy),
                       int(policy=='full'),8,int(writes['write_blocks']),int(writes['undo_blocks']),
                       int(plan['pairs']),1,limit,len(excluded),*(x for pair in excluded for x in pair)])
        expected = bytearray(original)
        with (Path(tmp)/(key+'.blocks')).open('rb') as f:
            while raw := f.read(8):
                replace(expected,int.from_bytes(raw,'little'),f.read(B))
        dest = Path(tmp)/'expected.img'
        dest.write_bytes(expected)
        old,new = occupied(path),occupied(dest)
    journal = set().union(*areas.values())
    assert not journal & (old|new)
    assert len(journal)==int(parse(head)['reserved_blocks'])
    def command(values):
        return 'start-fixed '+' '.join(map(str,values))
    if excluded:
        stale = fields.copy()
        stale[1],stale[2] = stale[2],stale[1]
        experiment(original,command(stale),failure='bootstrap reservation mismatch')
    initial = bytearray(experiment(original,command(fields)))
    a = areas['A'][0]
    slot = block(initial,a+1)
    assert slot==seal(slot)==block(initial,areas['B'][0]+1)
    assert slot[2552:2560]==b'E4GRPAR4'
    assert slot[312:344]==parameter_hash(slot,manifest(original,old,slot[40:56]))
    raw = b''.join(pack('<IIQQQ',s,0,off,start,n) for s,off,start,n in ranges).ljust(B,b'\0')
    assert block(initial,areas['map0'][0])==block(initial,areas['map1'][0])==raw
    memory,t,c,count,q,z = unpack_from('<6I',slot,2608)
    assert (memory,c,count)==(1,limit,len(excluded))
    assert (q==0)==(z==0)==(limit>1000)
    d0,d1,s = (areas[k] for k in ('D0','D1','S'))
    end = 2+max(t,size)
    assert size < len(d0)==len(d1) and end+z < len(s)
    slack = d0[size:]+d1[size:]+s[end:len(s)-z]
    for addr in slack:
        replace(initial,addr,bytes([173])*B)
    def clean(data):
        assert all(block(data,n)==bytes(B) for n in journal)
    log = []
    result = experiment(initial,'plan 10000',trace=log,budget=(t,q,z),
                        check='cancel reason=empty_write_set' if empty else f'prepared seq={q+4}')
    stats, = [dict(kv.split('=') for kv in l.split()) for l in log if l.startswith('sort_pages=')]
    before = int(stats['sort_writes'])+int(stats['checkpoint_writes'])
    if empty:
        cut = experiment(initial,f'plan {before}')
        assert all(block(cut,n)==block(initial,n) for n in slack)
        assert experiment(cut,'plan 10000')==result
        clean(result)
        inspect(result,original,old)
        print(f'journal v5: fixed empty full Q={q} D=0/{len(d0)} S={end+z}/{len(s)} OK')
        return
    assert all(block(result,n)==block(initial,n) for n in slack)
    assert all(block(result,n)==block(original,n) for n in range(V) if n not in journal)
    for i in range(size):
        assert block(result,d0[i])==block(result,d1[i])==block(result,s[i+2])
    if q:
        cut = experiment(initial,'plan 21')
        assert experiment(cut,'plan 10000',check='skipped_merges=1 ')==result
    for stage in (1,2):
        cut = experiment(initial,f'plan {before+stage*(size+3)+1}')
        assert experiment(cut,'plan 10000',check=f'resumed={q+stage} projected=false')==result
    if excluded:
        # Only the used prefix of D0 is a dependency at the second checkpoint.
        changed = damage(cut,d0[size],s[end])
        assert experiment(changed,'plan 10000')==damage(result,d0[size],s[end])
        cancelled = experiment(damage(cut,d0[size-1]),'plan 10000',check='cancel reason=scratch_damage')
        clean(cancelled)
        inspect(cancelled,original,old)
        del cancelled,changed
    del initial,cut
    partial = experiment(result,'resume 1')
    rollback = experiment(partial,'rollback')
    clean(rollback)
    inspect(rollback,original,old)
    del rollback
    finished = experiment(partial,'resume')
    clean(finished)
    inspect(finished,expected,new)
    if excluded:
        done = experiment(partial,'resume 10000')
        # Interrupt erasure inside the unused suffix of D0.
        wipe = experiment(done,f'finish {4+size+1}')
        assert block(wipe,d0[size])==bytes(B) and block(wipe,d0[-1])==bytes([173])*B
        assert experiment(wipe,'resume')==finished
        held = experiment(wipe,'resume',faults=[f'eio:{s[end]}'],
                          check=f'cleanup=held address={s[end]} pointers=retained')
        assert experiment(held,'status')['cleanup']=='1'
        assert experiment(held,'resume')==finished
    print(f'journal v5: fixed {key} Q={q} D={size}/{len(d0)} S={end+z}/{len(s)} both directions OK')


def fragmented_sort(initial,streams,root,reference,length):
    # Same physical reservation. Reverse the order of short ranges in
    # each stream, including the working pages and the saved merge levels.
    slots=[V//5+1,4*V//5+1]
    header=bytearray(block(initial,slots[0]))
    m0,m1,pages,_=unpack_from('<4Q',header,112)
    rows=[]
    moved=[]
    for j,addresses in enumerate(streams):
        groups=[]
        for addr in sorted(addresses):
            if not groups or groups[-1][-1]+1!=addr or len(groups[-1])==10:
                groups.append([])
            groups[-1].append(addr)
        moved.append([])
        for group in reversed(groups):
            rows.append((j,len(moved[j]),group[0],len(group)))
            moved[j].extend(group)
        assert sorted(moved[j])==sorted(addresses) and moved[j]!=addresses
    assert pages==1 and 90<=len(rows)<=128
    raw=b''.join(pack('<IIQQQ',j,0,off,a,n) for j,off,a,n in rows).ljust(B,b'\0')
    start=bytearray(initial)
    for addr in (m0,m1):
        replace(start,addr,raw)
    pack_into('<Q',header,136,len(rows))
    header[176:208]=digest(raw)
    header[312:344]=parameter_hash(header,root)
    for addr in slots:
        replace(start,addr,seal(header))
    report=f'map_stream pages=1 rows={len(rows)} runs={len(rows)} '
    ready=experiment(start,'plan 30000',check=report)
    cut=experiment(start,'plan 21')
    assert experiment(cut,'plan 30000',check=[report,'skipped_merges=1 '])==ready
    partial=experiment(start,'plan 16',merge_pages=1,check='merge_prefix=saved parent=1 pages=2')
    recovered=experiment(partial,'plan 30000',check=[report,'skipped_rows=408 '])
    # The optional marks may still occupy two unused scratch pages.
    assert experiment(recovered,'resume')==experiment(ready,'resume')
    del partial,recovered
    # Only the first index page contains hashes of the changed parameters
    # and map. Other descriptors, inode pairs, redo and undo stay identical.
    d0,d1,s=moved
    for i in range(length):
        page=block(ready,d0[i])
        assert page==block(ready,d1[i])==block(ready,s[i+2])
        if i:
            assert page==block(reference,streams[0][i])
    assert experiment(ready,'resume')==experiment(reference,'resume')
    print(f'journal v5: {len(rows)} ranges, fragmented D0/D1/S and merge restart OK')


def live_staging(initial, ready, slot, before, durable, streams, length):
    # The snapshot oracle counts pages. Kill the file writer at its first
    # S plan barrier, before the checkpoint, with D0 and D1 still temporary.
    empty = not length
    with TemporaryDirectory(dir='/tmp') as tmp:
        path = Path(tmp)/'live.img'
        path.write_bytes(initial)
        args = [unit,'--exact','journal::v5::simulation::file_experiment','--ignored','--nocapture']
        settings = dict(env,E4GR_TEST_ACCESS=access(slot[40:56].hex()),E4GR_TEST_FILE_ACTION='plan')
        if not empty:
            expected = experiment(initial,f'plan {before+min(length,256)}')
            d0,d1,s = streams
            assert block(expected,s[2])[:8]==b'E4GRPLN1'
            assert all(any(block(expected,x)!=block(initial,x) for x in area) for area in (d0,d1,s[3:]))
            with sp.Popen(args,cwd=tmp,env=dict(settings,E4GR_TEST_PAUSE=str(durable+1)),
                          stdin=sp.PIPE,stdout=sp.PIPE,stderr=sp.STDOUT) as child:
                try:
                    log = b''
                    while b'paused after sync\n' not in log:
                        assert select.select([child.stdout],[],[],30)[0],log[-1200:]
                        part = os.read(child.stdout.fileno(),4096)
                        assert part,log[-1200:]
                        log += part
                    assert b'direct_scratch pages=' in log,log[-1200:]
                    child.kill()
                    assert child.wait(timeout=10)==-signal.SIGKILL
                finally:
                    if child.poll() is None:
                        child.kill()
            assert path.read_bytes()==expected
            # None of the unsealed rows may be trusted on restart.
            path.write_bytes(damage(expected,d0[0],d1[0],s[2]))
        result=sp.run(args,cwd=tmp,env=settings,capture_output=True,timeout=45)
        assert result.returncode==0,(result.stdout[-1200:],result.stderr[-1200:])
        assert b'direct_scratch pages=' in result.stdout
        assert path.read_bytes()==ready
        print('journal v5: direct empty cancellation OK' if empty else
              'journal v5: direct staging, SIGKILL, discarded corrupt work and exact PREPARED OK',flush=True)


def bounded_case(original, ipg, strategy, policy, limit, empty=False):
    # Start first. Neither a map nor counts from a reference plan are inputs.
    extra = [(283,315),(3226,3232)] if ipg==64 else []
    params = [ipg,['identity','anchor','preserve','separate'].index(strategy),
              int(policy=='full'),8,1,limit,len(extra),*(x for r in extra for x in r)]
    initial = experiment(original,'start-bounded '+' '.join(map(str,params)),check='bootstrap_initial ')
    a,b = V//5,4*V//5
    slot = block(initial,a+1)
    assert slot==block(initial,b+1)==seal(slot)
    assert slot[2552:2560]==b'E4GRPAR5' and slot[2584:2608]==bytes(24)
    assert unpack_from('<IIQQ',slot,16)==(1,0,1,0)
    memory,t,c,k,qmax,z,cap,pad = unpack_from('<8I',slot,2608)
    assert (memory,c,k,cap,pad)==(1,limit,len(extra),qmax,0)
    assert slot[2640:4064]==b''.join(pack('<QQ',*r) for r in extra).ljust(1424,b'\0')
    m0,m1,m,n = unpack_from('<4Q',slot,112)
    spare,spares = unpack_from('<QI',slot,344)
    raw = initial[m0*B:(m0+m)*B]
    assert raw==initial[m1*B:(m1+m)*B] and digest(raw)==slot[176:208]
    ranges = [(a,a+2),(b,b+2),(m0,m0+m),(m1,m1+m),(spare,spare+spares)]
    d0,d1,s = streams = [[],[],[]]
    for i in range(n):
        j,off,start,length = unpack_from('<4Q',raw,32*i)
        assert off==len(streams[j])
        streams[j].extend(range(start,start+length))
        ranges.append((start,start+length))
    assert len(d0)==len(d1) and len(s)==2+max(t,len(d0))+z
    journal = {i for x,y in ranges for i in range(x,y)}
    assert len(journal)==sum(y-x for x,y in ranges)
    assert all(block(initial,i)==block(original,i) for i in range(V)
               if i not in {a+1,b+1,*range(m0,m0+m),*range(m1,m1+m)})
    key=f'ipg={ipg} strategy={strategy} policy={policy}'
    with TemporaryDirectory(dir='/tmp') as tmp:
        src=Path(tmp)/'original.img'
        src.write_bytes(original)
        src.chmod(0o444)
        old=occupied(src)
        root=manifest(original,old,slot[40:56])
        assert slot[312:344]==parameter_hash(slot,root)
        args=['--image',str(src),f'--ipg={ipg}',f'--inode-policy={policy}',
              '--map-memory-mib=1',*[f'--reserve-range={x}..{y}' for x,y in extra]]
        if limit==2**32-1:
            cli=run('/tmp/target/release/ext4-group-analyze',*args,'--bootstrap-journal=auto',text=True)
            selected=[dict(x.split('=') for x in l.split()[1:]) for l in cli.splitlines()[2:]]
            assert sorted(ranges)==sorted((int(r['start']),int(r['end'])) for r in selected)
        args.extend(['--write-map',*[f'--reserve-range={x}..{y}' for x,y in ranges]])
        log=run(unit,'--exact','sample::project','--ignored','--nocapture',cwd=tmp,
                input='\n'.join(args)+'\n',env=env,text=True)
        def field(tag,name):
            row,=[r for r in log.splitlines() if r.startswith(tag+' '+key+' ')]
            return int(dict(x.split('=',1) for x in row.split()[1:])[name])
        counts = (field('write_set=verified','write_blocks'),field('write_set=verified','undo_blocks'),
                  field('journal_plan','pairs'))
        length=field('journal_plan','one_copy_blocks')
        assert (length==0)==empty
        expected=bytearray(original)
        with (Path(tmp)/(key+'.blocks')).open('rb') as f:
            while addr:=f.read(8):
                replace(expected,int.from_bytes(addr,'little'),f.read(B))
        dest=Path(tmp)/'dest.img'
        dest.write_bytes(expected)
        new=occupied(dest)
    assert not journal & (old|new)
    def clean(data):
        assert all(block(data,i)==bytes(B) for i in journal)
    trace=[]
    ready=experiment(initial,'plan 30000',trace=trace,
                     check='cancel reason=empty_write_set' if empty else 'prepared seq=')
    stats,=[dict(kv.split('=') for kv in l.split()) for l in trace if l.startswith('sort_pages=')]
    stage=int(stats['stage_writes'])
    before=int(stats['sort_writes'])+int(stats['checkpoint_writes'])+stage
    pages=(counts[0]+63)//64
    pair_pages=(counts[2]+511)//512
    assert stage==counts[0]+pair_pages+pages*(1+max(0,pages-1).bit_length())
    if not empty:
        assert f'plan_stream blocks={length} directory_pages={pages} pair_pages={pair_pages}' in trace
    q=sum(l.startswith('merge_point=') for l in trace)
    assert q<=qmax and int(stats['peak_pages'])<=t and int(stats['sort_pages'])==t
    live_staging(initial,ready,slot,before,int(stats['checkpoint_writes']),streams,length)
    print(f'journal v5: bounded {key} L={length}/{len(d0)} Q={q}/{qmax} T={stats["peak_pages"]}/{t} Zmax={z}')
    if empty:
        cut=experiment(initial,f'plan {before}')
        assert all(block(cut,i)==block(original,i) for i in d0+d1)
        assert experiment(cut,'plan 30000')==ready
        clean(ready)
        inspect(ready,original,old)
        return
    assert length<=len(d0)
    final=block(ready,a+q%2)
    assert final==seal(final) and unpack_from('<3Q',final,2584)==counts
    assert final[312:344]==parameter_hash(final,root)!=slot[312:344]
    assert unpack_from('<3I',final,2624)==(q,z,qmax)
    assert all(block(ready,i)==block(original,i) for i in range(V) if i not in journal)
    assert all(block(ready,d0[i])==block(ready,d1[i])==block(ready,s[i+2]) for i in range(length))
    assert all(block(ready,i)==block(original,i) for i in d0[length:]+d1[length:])
    if ipg==64:
        # Use a 7-address window for publication. Even unused D capacity
        # and the very last S block remain reserved for cleanup.
        n=counts[0]
        report=f'target_validation rows={n} passes={(n+6)//7} address_bytes=56'
        assert experiment(initial,'plan 30000',target_bytes=56,check=report)==ready
        assert length<len(d0)
        index=unpack_from('<Q',final,152)[0]
        pos=1+(n-2)//46
        for conflict in (s[-1],d0[-1],d1[-1]):
            bad=bytearray(ready)
            for stream in (d0,d1):
                pack_into('<Q',bad,stream[pos]*B+((n-2)%46)*88,conflict)
            altered=bytearray(final)
            altered[208:240]=digest(b''.join(block(bad,i) for i in d0[:index]))
            for slot_addr in (a,b):
                replace(bad,slot_addr+q%2,seal(altered))
            experiment(bad,'resume 1',target_bytes=56,failure='invalid plan target')
        del bad
        fragmented_sort(initial,streams,root,ready,length)
    if ipg==896:
        # A cut in the directory merge, then at index/redo/undo boundaries.
        index=length-counts[0]-counts[1]
        # An interrupted run must re-open the complete index and both
        # directions before it can execute even a single batch.
        n,u,pairs=counts
        report=f'index_pages={index} redo={n} undo={u} pairs={pairs}'
        assert n>48 and u>0 and index>3
        for command,k in [('resume 1',length-1),('rollback 1',index+n-1)]:
            experiment(damage(ready,d0[k],d1[k]),command,failure='both copies damaged')
        experiment(damage(ready,d0[1],d1[index-1]),'resume 1',failure='both copies damaged')
        # Rows 40..47 in batch 5 cross a page. Rewind the same pair of
        # cursors for verification, then resume undo after that batch.
        mixed=damage(ready,d0[index-1],d1[index+46],d0[length-1])
        part=experiment(mixed,'resume 5',check=[f'replay_stream index_copy=1 {report}',
                                             'bad_copies=3'])
        step=experiment(part,'resume 1',check='snapshot phase=3 progress=6 ')
        assert step==experiment(mixed,'resume 6')
        back=experiment(step,'rollback 6',check='snapshot phase=5 progress=6 ')
        assert experiment(back,'resume')==experiment(step,'rollback')
        inspect(experiment(step,'resume'),expected,new)
        inspect(experiment(back,'resume'),original,old)
        del mixed,part,step,back
        # Two missing index pages, a redo and an undo. Cut just after
        # publishing the first replacement header, then reopen the snapshot.
        faults=[f'eio:{a}' for a in (d0[1],d0[index-1],d1[index+46],d0[length-1])]
        partial=experiment(ready,'resume 0',faults=faults,cut=5)
        repaired=experiment(partial,'resume 0',faults=faults,
                            check=['spare_used=4','repaired_headers=1 bad_copies=0'])
        assert repaired==experiment(ready,'resume 0',faults=faults,check='kind=index copy=0')
        step=experiment(repaired,'resume 6',faults=faults,check='bad_copies=0')
        inspect(experiment(step,'rollback'),original,old)
        inspect(experiment(step,'resume'),expected,new)
        del partial,repaired,step
        print('journal v5: streaming replay, page boundary, complete preflight and multi-page EIO OK')
        for pos in [before-1,before,before+index,before+index+counts[0],before+length-1,
                    before+length+3+length//2,before+2*(length+3)+length//2]:
            partial=experiment(initial,f'plan {pos}')
            if pos<=before:
                partial=damage(partial,d0[0],d1[0])
            assert experiment(partial,'plan 30000')==ready
        del partial
    if limit==16:
        early=experiment(initial,'plan 21')
        assert experiment(early,'plan 30000',check='skipped_merges=1 ')==ready
        del early
    # Before the first header, with A only, then with both A and B.
    for published in (0,1,2):
        cut=experiment(initial,f'plan {before+length+1+published}')
        status=experiment(cut,'status')
        assert status['copies']==('1' if published==1 else '2')
        assert status['counts']==('sealed' if published else 'pending')
        assert status['merge_points']==(str(q) if published else 'unknown')
        hdr=block(cut,a+(q+int(published>0)+1)%2)
        assert hdr[312:344]==(final if published else slot)[312:344]
        assert unpack_from('<3Q',hdr,2584)==(counts if published else (0,0,0))
        if published==1 and ipg==64:
            bad=bytearray(cut)
            damaged=bytearray(hdr)
            damaged[2600]^=1
            replace(bad,a+q%2,seal(damaged))
            experiment(bad,'plan 30000',failure='invalid transition')
            del bad
            # With only the new A slot, reconstruct the original hash from
            # the current source. There is no predecessor left to compare.
            lone=damage(cut,a+1-q%2,b+1-q%2,b+q%2)
            assert experiment(lone,'plan 30000',check='projected=false')==ready
            replace(lone,a+q%2,seal(damaged))
            experiment(lone,'plan 30000',failure='planning source mismatch')
            del lone
        assert experiment(cut,'plan 30000',check='projected='+('false' if published else 'true'))==ready
    del cut,initial
    mixed=experiment(ready,'resume 1')
    rolled=experiment(mixed,'rollback')
    clean(rolled)
    inspect(rolled,original,old)
    del rolled
    done=experiment(mixed,'resume')
    clean(done)
    inspect(done,expected,new)


def full_from_clean(original, ipg, *, empty=False):
    # Only the first invocation knows the policy. Derive the expected
    # reservation and W separately, before starting the operation.
    current, = unpack_from('<I',original,1064)
    same = current==ipg
    strategy = 'identity' if same else 'anchor'
    key = f'ipg={ipg} strategy={strategy} policy=full'
    with TemporaryDirectory(dir='/tmp') as tmp:
        disk = Path(tmp)/'live.img'
        disk.write_bytes(original)
        used = occupied(disk)
        args = ['--image',str(disk),f'--ipg={ipg}','--inode-policy=full','--map-memory-mib=1']
        head,bound,*rows = run('/tmp/target/release/ext4-group-analyze',*args,
                               '--bootstrap-journal=auto',text=True).splitlines()
        assert 'policy=full ' in bound
        def fields(line):
            return dict(kv.split('=',1) for kv in line.split()[1:])
        _,areas,_ = reservation_fields(fields(head),list(map(fields,rows)))
        journal = set().union(*areas.values())
        assert not journal & used
        a,b = (areas[k][0] for k in ('A','B'))
        opts = [*args,'--write-map',*[f'--reserve-range={r["start"]}..{r["end"]}'
                for r in map(fields,rows)]]
        expected = bytearray(original)
        with TemporaryDirectory(dir='/tmp') as ref:
            run(unit,'--exact','sample::project','--ignored','--nocapture',cwd=ref,
                input='\n'.join(opts)+'\n',env=env,text=True)
            writes = set()
            with (Path(ref)/(key+'.blocks')).open('rb') as f:
                while raw:=f.read(8):
                    addr = int.from_bytes(raw,'little')
                    writes.add(addr)
                    replace(expected,addr,f.read(B))
        assert bool(writes)!=empty and (0 in writes)==(not same)
        assert not writes & journal
        for addr in journal:
            replace(expected,addr,bytes(B))

        op = '-'
        def invoke(action,marker,*,error=False):
            settings = dict(env,E4GR_TEST_ACCESS=access(op),E4GR_TEST_FILE_ACTION=action)
            result = sp.run([unit,'--exact','journal::v5::simulation::file_experiment',
                             '--ignored','--nocapture'],cwd=tmp,env=settings,text=True,
                            stdout=sp.PIPE,stderr=sp.STDOUT,timeout=45)
            assert result.returncode==(101 if error else 0) and marker in result.stdout,result.stdout[-1400:]
            return result.stdout
        if same:
            for action,reason in [(f'start {ipg}','requires full'),(f'start {ipg} hybrid','requires full'),
                                  (f'start {ipg} typo','expected start')]:
                invoke(action,reason,error=True)
                assert disk.read_bytes()==original
        invoke('start full' if same and not empty else f'start {ipg} full',key)
        initial = disk.read_bytes()
        slot = block(initial,a+1)
        assert slot==block(initial,b+1)==seal(slot)
        assert unpack_from('<I',slot,12)==(4,) and unpack_from('<II',slot,160)==(current,ipg)
        assert unpack_from('<I',slot,2576)==(int(not same),)
        assert slot[2552:2560]==b'E4GRPAR5' and not any(slot[2584:2608])
        op = slot[40:56].hex()
        root = manifest(original,used,slot[40:56])
        assert slot[312:344]==parameter_hash(slot,root)
        assert all(block(initial,n)==block(original,n) for n in range(V) if n not in journal)
        invoke('status',key+' counts=pending')
        assert disk.read_bytes()==initial
        if empty:
            log = invoke('plan','cancel reason=empty_write_set')
            assert 'cleaned phase=8 ' in log and 'prepared seq=' not in log
        else:
            invoke('plan','prepared seq=')
            ready = disk.read_bytes()
            assert ready==experiment(initial,'plan 30000')
            header, = [block(ready,n) for n in (a,a+1) if unpack_from('<I',ready,n*B+16)==(2,)]
            count,undo,pairs = unpack_from('<3Q',header,2584)
            assert (count,undo)==(len(writes),len(used & writes))
            if same:
                assert pairs>0 and count==undo
            assert header[12:16]==slot[12:16] and header[312:344]==parameter_hash(header,root)
            assert all(block(ready,n)==block(original,n) for n in used)
            invoke('status',key+' counts=sealed')
            invoke('verify','paused VERIFIED ')
            applied = disk.read_bytes()
            assert all(block(applied,n)==block(expected,n) for n in writes)
            invoke('rollback','cleaned phase=7 ')
            inspect(disk.read_bytes(),original,used)
            disk.write_bytes(ready)
            invoke('resume','cleaned phase=6 ')
        assert disk.read_bytes()==expected
        run('e2fsck','-fn',disk)
        print(f'journal v5: direct full {current} -> {ipg}, W={len(writes)}, empty={empty} OK',flush=True)


def bounded_cases():
    original=source.read_bytes()
    for ipg in (64,512,896):
        full_from_clean(original,ipg)
    bounded_case(original,64,'separate','hybrid',16)
    bounded_case(original,896,'anchor','full',2**32-1)
    bounded_case(original,512,'identity','full',16)


def fixed_cases():
    original = source.read_bytes()
    fixed_reservation(original,64,'separate','hybrid',16,((283,315),(3226,3232)))
    fixed_reservation(original,896,'anchor','full',4096)
    fixed_reservation(original,512,'identity','full',16)


def apply_prepared(ready, op, batches, target, used):
    # File replay must consume the same schedule as the snapshot model,
    # including the older fixture whose rows alone specify boundaries.
    with TemporaryDirectory(dir='/tmp') as tmp:
        disk = Path(tmp)/'live.img'
        disk.write_bytes(ready)
        settings = dict(env,E4GR_TEST_ACCESS=access(op.hex()),E4GR_TEST_FILE_ACTION='resume')
        log = run(unit,'--exact','journal::v5::simulation::file_experiment','--ignored',
                  '--nocapture',cwd=tmp,env=settings)
        assert f'progress=0 batches={batches} repaired_headers=0 '.encode() in log,log[-1000:]
        assert b'actual_check phase=2 cleanup=0 side=source' in log
        assert log.count(b'object_check occupied=')==2
        assert b'cleaned phase=6 ' in log
        result = disk.read_bytes()
        assert result==experiment(ready,'resume')
        inspect(result,target,used)
        del result
        verified = experiment(experiment(ready,f'resume {batches}'),'verify 2')
        disk.write_bytes(verified)
        log = run(unit,'--exact','journal::v5::simulation::file_experiment','--ignored',
                  '--nocapture',cwd=tmp,env=dict(settings,E4GR_TEST_FILE_ACTION='rollback'))
        assert b'direct_undo ' in log and b'from_phase=4' in log and b'cleaned phase=7 ' in log
        assert log.count(b'object_check occupied=')==2 and b'direct_forward ' not in log
        result = disk.read_bytes()
        assert result==experiment(verified,'rollback')
        inspect(result,source.read_bytes(),occupied(source))
        print(f'journal v5: direct PREPARED and VERIFIED rollback, {batches} batches OK',flush=True)


def recipe_cases():
    original = source.read_bytes()
    old = occupied(source)
    for ipg, strategy, policy, width in [(80, 'preserve', 'full', 5),
                                         (528, 'anchor', 'hybrid', 13),
                                         (512, 'identity', 'full', 7)]:
        key = f'ipg={ipg} strategy={strategy} policy={policy}'
        initial, areas, _ = start_planning(original, ipg=ipg, strategy=strategy,
                                          policy=policy, width=width)
        a, b = (areas[k][0] for k in ('A','B'))
        slot = block(initial, a+1)
        root = manifest(original, old, slot[40:56])
        assert slot[312:344] == parameter_hash(slot, root)
        # Independent uninterrupted projection, never given to the new process.
        with TemporaryDirectory(dir='/tmp') as tmp:
            args = ['--image', str(source), '--write-map', f'--ipg={ipg}',
                    f'--inode-policy={policy}']
            run(unit, '--exact', 'sample::project', '--ignored', '--nocapture',
                cwd=tmp, input='\n'.join(args)+'\n', env=env, text=True)
            expected = bytearray(original)
            addresses = []
            with (Path(tmp)/(key+'.blocks')).open('rb') as f:
                while raw := f.read(8):
                    addr = int.from_bytes(raw, 'little')
                    addresses.append(addr)
                    replace(expected, addr, f.read(B))
            path = Path(tmp)/'target.img'
            path.write_bytes(expected)
            run('e2fsck', '-fn', path)
            new = occupied(path)
        assert (0 in addresses) == (ipg != 512)
        assert len(addresses) == int.from_bytes(slot[2584:2592], 'little')
        assert not set().union(*areas.values()) & (old | new)
        count = len(addresses) - int(0 in addresses)
        batches = (count+width-1)//width + int(0 in addresses)
        length = len(areas['D0'])
        status = experiment(initial, 'status')
        assert status['parameters']=='E4GRPAR1' and status['strategy']==strategy
        assert status['policy']==policy and int(status['ipg'])==ipg
        assert int(status['batches'])==batches and int(status['scratch_blocks'])==length+2
        total = 3*length+8
        ready = experiment(initial, f'plan {total}', check='prepared seq=4')
        # A torn first publication, then a second interruption in D0.
        cut = experiment(damage(initial, a+1), f'plan {length+5}')
        assert experiment(cut, f'plan {total}', check='resumed=1 projected=false') == ready
        header = block(ready,a)
        assert header[2552:2608] == slot[2552:2608]
        assert header[2488:2552] == root + manifest(expected, new, slot[40:56])
        index = block(ready, areas['D0'][0])
        assert int.from_bytes(index[40:48], 'little') == batches
        partial = experiment(ready, 'resume 1', check=f'batches={batches}')
        inspect(experiment(partial, 'rollback'), original, old)
        inspect(experiment(partial, 'resume'), expected, new)
        apply_prepared(ready, slot[40:56], batches, expected, new)
        if ipg==512:
            # Standalone full reorganisation ends in a multi-block batch.
            # A prefix is new, one block torn and the remaining suffix old.
            start = bytearray(experiment(ready,f'resume {batches-1}'))
            applied = experiment(ready,f'resume {batches}')
            final_rows = []
            for i in range(width*(batches-1),count):
                row = block(ready,areas['D0'][1+i//46])
                addr,group = unpack_from('<QQ',row,(i%46)*88)
                assert addr!=0 and group==batches-1
                final_rows.append(addr)
            assert len(final_rows)==6
            for addr in final_rows[:3]:
                replace(start,addr,block(applied,addr))
            replace(start,final_rows[3],b'X'*B)
            with TemporaryDirectory(dir='/tmp') as tmp:
                disk = Path(tmp)/'live.img'
                disk.write_bytes(start)
                args = [unit,'--exact','journal::v5::simulation::file_experiment','--ignored','--nocapture']
                settings = dict(env,E4GR_TEST_ACCESS=access(slot[40:56].hex()),E4GR_TEST_FILE_ACTION='verify')
                log = run(*args,cwd=tmp,env=settings)
                assert b'blocks=6 repaired=0 replacements=0 superblock=false' in log,log[-1000:]
                assert disk.read_bytes()==experiment(applied,'verify 2')
                assert block(disk.read_bytes(),0)==block(original,0)
                run(*args,cwd=tmp,env=dict(settings,E4GR_TEST_FILE_ACTION='resume'))
                assert disk.read_bytes()==experiment(ready,'resume')
                inspect(disk.read_bytes(),expected,new)
            print('journal v5: direct final six blocks of full, no W[0], VERIFIED and commit OK',flush=True)
            del start,applied
        print(f'journal v5: restart {key} width={width} batches={batches} '
              f'W={len(addresses)} D={length} both directions OK')
        del ready, partial, cut, initial
        if ipg >= 512:
            # Replay the same alternative through external assignment streams.
            start, ext, _ = start_planning(original, ipg=ipg, strategy=strategy, policy=policy,
                                            width=width, sort=(1,128,64))
            assert not set().union(*ext.values()) & (old | new)
            cut = experiment(start,'plan 10',check='interrupted=true')
            prepared = experiment(cut,'plan 10000',check=['external_index=journal_s ', 'prepared seq=4'])
            partial = experiment(prepared,'resume 1')
            inspect(experiment(partial,'rollback'),original,old)
            inspect(experiment(partial,'resume'),expected,new)
            print(f'journal v5: external restart {key} after sort cut, both directions OK')
            del start, cut, prepared, partial
        # Odd level counts switch the parity of both plan roots.
        budget = {80:(30,49,36), 528:(30,19,20), 512:(32,18,19)}[ipg]
        levels = budget[1]
        start, ext, _ = start_planning(original, ipg=ipg, strategy=strategy, policy=policy,
                                       width=width, sort=(1,0,16))
        assert not set().union(*ext.values()) & (old | new)
        uninterrupted = experiment(start,'plan 10000',check=f'prepared seq={levels+4}',budget=budget)
        cut = experiment(start,'plan 21')
        assert experiment(cut,'status')['progress']=='2'
        prepared = experiment(cut,'plan 10000',check='skipped_merges=1 ')
        assert prepared==uninterrupted
        partial = experiment(prepared,'resume 1')
        inspect(experiment(partial,'rollback'),original,old)
        inspect(experiment(partial,'resume'),expected,new)
        print(f'journal v5: {levels} merge points {key}, both directions OK')
        del start, cut, prepared, partial, uninterrupted
        if ipg == 512:
            # Repeat full on its independently checked fixed point.
            experiment(original,'estimate 512 0 1 7 0 0 0 1 16 0',
                       failure='projection differs from planning parameters')
            # 8 groups of 16 slots cannot fit this tree. No projection
            # was produced, which is distinct from a verified empty W.
            experiment(original,'estimate 16 3 1 7 3 1 0 1 16 0',
                       failure='missing selected projection')
            empty_full(expected, new)
        del expected


def cancellation_writes(data, areas, seq):
    a,b = (areas[k][0]+seq%2 for k in ('A','B'))
    x,y = (areas[k][0]+1-seq%2 for k in ('A','B'))
    first = bytearray(next_slot(block(data,x),8,seq,1))
    first[144:160] = bytes(16)
    first[208:240] = bytes(32)
    first = seal(first)
    last = next_slot(first,8,seq+1,2)
    streams = areas['D0']+areas['D1']+areas['S']
    fixed = areas['map0']+areas['map1']+areas['R']
    return ([(a,first),(b,first)]+[(n,bytes(B)) for n in streams]
            +[(x,last),(y,last)]+[(n,bytes(B)) for n in fixed+[a,b,x,y]])


def empty_full(data, used):
    full_from_clean(data,512,empty=True)
    bounded_case(data,512,"identity","full",16,empty=True)
    fixed_reservation(data,512,'identity','full',16,empty=True)
    opts = dict(ipg=512, strategy='identity', policy='full')
    with TemporaryDirectory(dir='/tmp') as tmp:
        path = Path(tmp)/'stable.img'
        path.write_bytes(data)
        path.chmod(0o444)
        args = ['/tmp/target/release/ext4-group-analyze','--image',path,'--ipg=512',
                '--inode-policy=full','--journal-map',f'--index-dir={tmp}','--map-memory-mib=1']
        key = 'ipg=512 strategy=identity policy=full'
        assert f'journal_space=not_needed {key} reserved_blocks=0' in run(*args,text=True)
        auto = sp.run([*args,'--scratch-blocks=auto','--stats'],capture_output=True,text=True,check=True)
        bound, = [dict(kv.split('=') for kv in l.split()[1:]) for l in auto.stderr.splitlines()
                  if l.startswith('scratch_estimate=run ')]
        size = int(bound['scratch_bound_blocks'])
        assert bound['max_copy_blocks']=='0' and bound['shortfall_blocks']=='0'
        assert size == 2 + int(bound['sort_pages_bound']) + int(bound['saved_pages'])
        assert f'journal_space=found {key} purpose=planning_only' in auto.stdout
        assert auto.stdout == run(*args,f'--scratch-blocks={size}',text=True)
        assert path.read_bytes()==data

    for sort, points, writes in [((0,0,0),0,0), ((1,0,16),12,145)]:
        initial, areas, _ = start_planning(data, **opts, sort=sort)
        journal = set().union(*areas.values())
        assert not journal & used
        assert len(areas['D0'])==len(areas['D1'])==1
        status = experiment(initial,'status')
        assert status['batches']=='0' and int(status['merge_points'])==points
        clean = bytearray(data)
        for n in journal:
            replace(clean,n,bytes(B))
        # Neither placeholder can receive a plan, even temporarily.
        start = bytearray(initial)
        for n in areas['D0']+areas['D1']:
            replace(start,n,bytes([123])*B)
        del initial
        why = 'cancel reason=empty_write_set'
        if points:
            cut = experiment(start,'plan 21')
            assert experiment(cut,'status')['progress']=='2'
            assert experiment(cut,'plan 10000',check=['skipped_merges=1 ',why])==clean
            del cut
        before = experiment(start,f'plan {writes}',check=why,
                            budget=(30,12,15) if points else None)
        status = experiment(before,'status')
        assert status['phase']=='1' and int(status['progress'])==points
        assert all(block(before,n)==block(start,n) for n in areas['D0']+areas['D1'])
        assert all(block(before,n)==block(data,n) for n in range(V) if n not in journal)
        experiment(before,'resume',failure='no prepared plan')
        experiment(damage(before,0),'plan 10000',failure='planning source mismatch')
        wipe = cancellation_writes(before,areas,points+2)
        predicted = bytearray(before)
        del before
        for i,(n,raw) in enumerate(wipe,1):
            replace(predicted,n,raw)
            if i not in (1,2,3,5,len(areas['S'])+5,len(wipe)-1,len(wipe)):
                continue
            partial = experiment(start,f'plan {writes+i}',check=why)
            assert partial==predicted,(points,i)
            if i==1:
                experiment(partial,'rollback',failure='terminal decision prevents rollback')
                healed = experiment(partial,'finish 1')
                replace(predicted,*wipe[1])
                assert healed==predicted
                del healed
            if i<len(wipe):
                assert experiment(partial,'resume',check='cleaned phase=8')==clean
            else:
                assert partial==clean
                inspect(partial,data,used)
            del partial
        del predicted, clean, start
        print(f'journal v5: empty full Q={points}, no plan, cancellation and wipe cuts OK')


def restart_inputs():
    excluded = ((283,315),(3226,3232))
    original = bytearray(source.read_bytes())
    old = occupied(source)
    forbidden = {i for a,b in excluded for i in range(a,b)}
    assert not forbidden & old
    for i in forbidden:
        replace(original,i,bytes([i%251+1])*B)

    # The default table placement uses all 32 blocks in the first exclusion.
    # Independently calculate the expected result with the normal RAM planner.
    with TemporaryDirectory(dir='/tmp') as tmp:
        path = Path(tmp)/'source.img'
        path.write_bytes(original)
        args = ['--image',str(path),'--ipg=64','--write-map']
        def projection(options):
            with TemporaryDirectory(dir='/tmp') as work:
                run(unit,'--exact','sample::project','--ignored','--nocapture',cwd=work,
                    input='\n'.join(args+options)+'\n',env=env,text=True)
                with (Path(work)/(label+'.blocks')).open('rb') as f:
                    return {int.from_bytes(n,'little'):f.read(B) for n in iter(lambda:f.read(8),b'')}
        ordinary = projection([])
        expected = projection([f'--reserve-range={a}..{b}' for a,b in excluded])
        assert set(ordinary) & forbidden == set(range(283,315))
        assert not set(expected) & forbidden and len(expected)==52
        target = bytearray(original)
        for n,data in expected.items():
            replace(target,n,data)
        path.write_bytes(target)
        new = occupied(path)
        inspect(target,target,new)

    def preserved(data):
        assert all(block(data,n)==block(original,n) for n in forbidden)

    initial, areas, _ = start_planning(original,excluded=excluded,sort=(1,96,64))
    a,b = (areas[k][0] for k in ('A','B'))
    journal = set().union(*areas.values())
    assert not journal & (old | new | forbidden)
    base = block(initial,a+1)
    root = manifest(original,old,base[40:56])
    assert base[312:344] == parameter_hash(base,root)
    status = experiment(initial,'status')
    assert [status[k] for k in ('parameters','memory_mib','sort_pages','run_limit',
                              'exclusions','scratch_blocks')] == ['E4GRPAR2','1','96','64','2','98']
    check = ['external_index=journal_s ', 'sort_pages=96 peak_pages=30 sort_writes=115 merges=12 interrupted=false',
             'prepared seq=4']
    ready = experiment(initial,'plan 351',check=check)
    assert block(ready,a)[2552:4064] == base[2552:4064]
    assert block(ready,a)[2488:2552] == root + manifest(target,new,base[40:56])
    # A cut inside the real page writer must leave only the sort pool dirty.
    s = areas['S']
    for limit in (1,57,114):
        cut = experiment(initial,f'plan {limit}',check=[f'sort_writes={limit} ', 'interrupted=true'])
        dirty = {n for n in range(V) if block(cut,n)!=block(initial,n)}
        assert dirty and dirty <= set(s[2:])
        assert experiment(cut,'status')['progress']=='0'
        assert experiment(cut,'plan 351',check=check) == ready
    clean = experiment(cut,'cancel 2000')
    assert all(block(clean,n)==bytes(B) for n in journal)
    preserved(clean)
    inspect(clean,original,old)
    del cut,clean
    # After S has been reused for the verified run, only 157 writes remain.
    first = experiment(initial,'plan 194')
    assert experiment(first,'status')['progress']=='1'
    assert experiment(first,'plan 157',check='resumed=1 projected=false')==ready
    partial = experiment(ready,'resume 1')
    for command,wanted,used in [('rollback',original,old),('resume',target,new)]:
        final = experiment(partial,command)
        preserved(final)
        inspect(final,wanted,used)
        assert all(block(final,n)==bytes(B) for n in journal)
    del first,partial,final,ready
    # Re-seal both slots, including the inner digest for structural errors.
    for pos, fmt, value, rehash, why in [
            (2608,'I',65,True,'invalid sort parameters'),
            (2612,'I',0,True,'invalid sort parameters'),
            (2616,'I',0,True,'invalid sort parameters'),
            (2620,'I',91,False,'too many exclusions'),
            (2624,'Q',315,True,'invalid exclusion'),
            (2640,'Q',314,True,'invalid exclusion'),
            (2648,'Q',7937,True,'invalid exclusion'),
            (2640,'Q',a,True,'journal in exclusion'),
            (2648,'Q',areas['D0'][0]+1,True,'journal in exclusion'),
            (2624,'Q',282,True,'occupied exclusion'),
            (2612,'I',97,True,'planning capacity'),
            (2608,'I',2,False,'planning source mismatch'),
            (2616,'I',63,False,'planning source mismatch'),
            (2624,'Q',284,False,'planning source mismatch'),
            (2648,'Q',3231,False,'planning source mismatch')]:
        raw = bytearray(base)
        pack_into('<'+fmt,raw,pos,value)
        if rehash:
            raw[312:344] = parameter_hash(raw,root)
        bad = bytearray(initial)
        for addr in (a+1,b+1):
            replace(bad,addr,seal(raw))
        experiment(bad,'plan 1000',failure=why)
    del initial,bad

    # Test each independent option and the measured high-water mark.
    for pages in (0,29,30):
        sort = (1,pages,64) if pages else (0,0,0)
        start, _, _ = start_planning(original,excluded=excluded,sort=sort)
        if pages==29:
            experiment(start,'plan 1000',failure='write external index page', check='sort capacity')
            inspect(experiment(start,'cancel 2000'),original,old)
            continue
        prepared = experiment(start,'plan 1000', check='peak_pages=30' if pages else 'prepared seq=4')
        final = experiment(prepared,'resume')
        preserved(final)
        inspect(final,target,new)
    start, _, _ = start_planning(original, sort=(2,96,64))
    prepared = experiment(start,'plan 1000',check='prepared seq=4')
    inspect(experiment(prepared,'rollback'),original,old)
    print('journal v5: PAR2 exclusions, 12 merges, 3 sort cuts, 29/30 pages, cleanup and both directions OK')


def merge_prefixes(initial,s,ready):
    # Same schedule of complete levels. On this small image reduce the
    # interval to one packed page to exercise marks inside the first pass.
    def plan(data,limit,**opts):
        return experiment(data,f'plan {limit}',merge_pages=1,**opts)

    assert plan(initial,524,check=['checkpoint_writes=162','prepared seq=32'])==ready
    tail=s[78:]
    first,second=s[32:34]
    saved=plan(initial,16)
    parent=block(saved,s[0])
    assert unpack_from('<4sI',parent,84)==(b'REFS',20)
    count,width=unpack_from('<II',parent,92)
    assert width==16 and count>408
    # Reconstruct the exact prefix and all eight cursors from the parent
    # with an independent stable sort. Per-page slack stays zero.
    entries=[block(saved,tail[i//204])[i%204*20:i%204*20+20] for i in range(count)]
    def key(i):
        r=entries[i]
        return (unpack_from('<I',r,12)[0],unpack_from('<Q',r)[0],unpack_from('<H',r,16)[0])
    order=[]
    for start in range(0,count,128):
        order+=sorted(range(start,min(count,start+128)),key=key)
    chain=bytes(32)
    for n,slot in enumerate((first,second),1):
        pos=204*n
        packed=b''.join(entries[i] for i in order[pos-204:pos]).ljust(B,b'\0')
        assert block(saved,tail[2+n])==packed
        chain=digest(chain+digest(packed))
        consumed=[0]*8
        for i in order[pos//128*128:pos]:
            consumed[i%128//16]+=1
        raw=pack('<8s32sQ32s8Q',b'E4GRMRG1',digest(parent),n,chain,*consumed)
        assert block(saved,slot)==seal(raw.ljust(B,b'\0'))

    def restart(data,skipped,**opts):
        trace=[]
        assert plan(data,524,trace=trace,**opts)==ready
        lines=[l for l in trace if l.startswith('merge_prefix=restored ')]
        assert len(lines)==int(skipped>0)
        if skipped:
            assert f' skipped_rows={skipped} ' in lines[0]

    for n in range(12,24):
        restart(plan(initial,n),0 if n<14 or n>=22 else 204 if n<16 else 408)
    again=plan(plan(initial,14),8,check=['skipped_rows=204 ','merge_prefix=saved parent=1 pages=2'])
    restart(again,408)
    del again
    # Resume in the final merge of this stream and on a chunk boundary
    # of the next stream. The latter must have eight zero counters.
    restart(plan(initial,25),204)
    aligned=plan(initial,63)
    assert block(aligned,first)[80:144]==bytes(64)
    restart(aligned,256)
    # No process-local option is required to use a previously sealed mark.
    assert experiment(saved,'plan 504',check='skipped_rows=408 ')==ready
    # Torn mark, mismatching parent, corrupt tail and corrupt shared prefix.
    torn=bytearray(saved)
    torn[second*B+512:(second+1)*B]=bytes(B-512)
    restart(torn,204)
    stale=bytearray(saved)
    replace(stale,second,block(plan(initial,27),second))
    restart(stale,204)
    restart(damage(saved,tail[4]),204,check='merge_prefix=discarded pages=2')
    restart(damage(saved,tail[3]),0,check='merge_prefix=discarded pages=1')
    # Recomputed hashes do not replace the whole-level order check.
    unordered=bytearray(saved)
    page=block(saved,tail[4])
    page=page[20:40]+page[:20]+page[40:]
    replace(unordered,tail[4],page)
    mark=bytearray(block(saved,second))
    mark[48:80]=digest(block(saved,first)[48:80]+digest(page))
    replace(unordered,second,seal(mark))
    plan(unordered,524,failure='merge order mismatch')
    del unordered
    # Re-sign contradictory cursors, including a sum-preserving change.
    for off,value,reason in [(40,3,'invalid merge prefix length'),
                             (80,17,'invalid merge cursor'),(80,0,'invalid merge cursor')]:
        bad=bytearray(saved)
        mark=bytearray(block(saved,second))
        if not value:
            counts=list(unpack_from('<8Q',mark,80))
            x=next(i for i,v in enumerate(counts) if v)
            y=next(i for i,v in enumerate(counts) if i!=x and v<width)
            counts[x]-=1
            counts[y]+=1
            mark[80:144]=pack('<8Q',*counts)
        else:
            mark[off:off+8]=pack('<Q',value)
        replace(bad,second,seal(mark))
        plan(bad,524,failure=reason)
    print('journal v5: 14 prefix cuts, 204/408 and 256 rows, torn marks, data damage and cursor checks OK')


def merge_points():
    original = source.read_bytes()
    old = occupied(source)
    opts = dict(excluded=((283,315),(3226,3232)),sort=(1,64,16))
    initial, areas, _ = start_planning(original, excluded=opts['excluded'], sort=(1,0,16))
    a,b = (areas[k][0] for k in ('A','B'))
    s = areas['S']
    assert len(s)==99
    tail = s[78:]
    base = block(initial,a+1)
    assert base[312:344] == parameter_hash(base,manifest(original,old,base[40:56]))
    assert base[2552:2560]==b'E4GRPAR3'
    assert unpack_from('<6I',base,2608)==(1,30,16,2,28,21)
    ready = experiment(initial,'plan 504', budget=(30,28,21), check=['prepared seq=32',
         'restored_streams=0 skipped_merges=0 points=28',
         'sort_writes=126 merges=18 interrupted=false checkpoint_writes=142'])
    merge_prefixes(initial,s,ready)
    # Independent oracle for the sealed levels, including the comparison key.
    keys = {b'REFS':lambda r:(unpack_from('<I',r,12)[0],unpack_from('<Q',r)[0],
                              unpack_from('<H',r,16)[0]),
            b'WALK':lambda r:unpack_from('<IQI',r),
            b'PAIR':lambda r:unpack_from('<II',r),
            b'WRUN':lambda r:unpack_from('<Q',r)}
    def directory(data,p):
        hdr = block(data,a+(p+1)%2)
        assert hdr == seal(hdr) and hdr[32:40]==pack('<Q',p)
        idx = (p-1)%2
        assert hdr[144:160]==pack('<QQ',idx,1)
        root = block(data,s[idx])
        assert digest(root)==hdr[208:240]
        length = unpack_from('<Q',root,40)[0]
        assert length%96==0 and not any(root[80+length:])
        assert root[:80]==pack('<8s16sQIIQ32s',b'E4GRCHK1',base[40:56],p,2,p,length,base[312:344])
        pages = set()
        streams = {}
        for off in range(80,80+length,96):
            k,tag,size,count,width,level,start,n = unpack_from('<I4s6I',root,off)
            assert width==16 and count>width and k not in streams
            assert n and start+n<=len(tail) and not pages.intersection(range(start,start+n))
            pages.update(range(start,start+n))
            raw = [block(data,j) for j in tail[start:start+n]]
            assert digest(b''.join(raw))==root[off+64:off+96]
            rows = []
            for page in raw:
                nr=min(B//size,count-len(rows))
                assert nr>0 and not any(page[nr*size:])
                rows.extend(page[i:i+size] for i in range(0,nr*size,size))
            assert len(rows)==count
            chunk = width*8**level
            for i in range(0,count,chunk):
                values = list(map(keys[tag],rows[i:i+chunk]))
                assert values==sorted(values)
            streams[k] = (level,sorted(rows))
        assert sum(l+1 for l,_ in streams.values())==p
        return streams

    # Only J is writable in PLANNING. Allow the existing file to be
    # updated through the end of J, but never a full-sized scratch copy.
    end = (max(max(region) for region in areas.values())+1)*B
    assert end < len(original)
    def limit_files():
        resource.setrlimit(resource.RLIMIT_FSIZE,(end,end))

    def direct(data, marker, *, plan=False, failure=False):
        with TemporaryDirectory(dir='/tmp') as tmp:
            path = Path(tmp)/'live.img'
            path.write_bytes(data)
            if not plan:
                path.chmod(0o400)
            settings = dict(env,E4GR_TEST_FILE_ACTION='plan' if plan else 'check-planning',
                            E4GR_TEST_ACCESS=access(base[40:56].hex()))
            result = sp.run([unit,'--exact','journal::v5::simulation::file_experiment',
                             '--ignored','--nocapture'],cwd=tmp,env=settings,stdout=sp.PIPE,
                            stderr=sp.STDOUT,text=True,preexec_fn=limit_files)
            assert result.returncode==(101 if failure else 0) and marker in result.stdout,result.stdout[-1600:]
            assert path.read_bytes()==(ready if plan and not failure else data)

    direct(initial,'checkpoint_check progress=0 state=initial direct=true')
    # Measured write boundaries for the 16-row runs on this fixture.
    ends = [12,21,30,57,66,75,88,97,106,113,119,125,132,137,155,164,173,
            180,186,192,213,222,231,238,244,250,257,262]
    previous = {}
    for p,n in enumerate(ends,1):
        cut = experiment(initial,f'plan {n}')
        streams = directory(cut,p)
        direct(cut,f'checkpoint_check progress={p} state=merge direct=true')
        assert all(streams[k][1]==rows for k,(_,rows) in previous.items())
        previous = streams
        skipped = p-len(streams)
        checks = [f'restored_streams={len(streams)} skipped_merges={skipped} points=28',
                  f' merges={18-skipped} interrupted=false', 'prepared seq=32']
        assert experiment(cut,'plan 504',check=checks)==ready
    assert len(previous)==10
    # Interrupt again just before publication of PREPARED. Both S+D0
    # and the preceding S-only checkpoint must reproduce the exact image.
    copied = len(areas['D0'])
    for p,stop in ((29,504-2-2*copied-3),(30,504-2)):
        saved = experiment(initial,f'plan {stop}')
        assert unpack_from('<Q',block(saved,a+(p+1)%2),32)[0]==p
        direct(saved,f'planning resumed={p} projected=false direct=true',plan=True)
    del cut,saved
    # Pass one publishes three pages, one root, then slots A1 and B1.
    for n in (15,16,17,18,19,20):
        cut = experiment(initial,f'plan {n}')
        p = 1 + int(n==20)
        assert len(directory(cut,p))==1
        assert experiment(cut,'plan 504',check=f'skipped_merges={p-1} ')==ready
    # Tear B1 and independently lose the preceding A0. Repair first.
    torn = bytearray(cut)
    torn[(b+1)*B:(b+1)*B+512] = block(cut,a+1)[:512]
    torn[a*B+31] ^= 1
    repaired = experiment(torn,'plan 1')
    replace(torn,b+1,block(cut,a+1))
    assert repaired==torn
    assert experiment(repaired,'plan 504',check='skipped_merges=1 ')==ready
    del repaired,torn,cut
    second = experiment(initial,'plan 21')
    # Resume from the second merge point on the same descriptor. All
    # remaining merge publications change the file during analysis.
    direct(second,'projection_input=descriptor',plan=True)
    # The previous root and its superseded data are no longer needed.
    assert experiment(damage(second,s[0],tail[0]),'plan 504')==ready
    direct(damage(second,s[0],tail[0]),'state=merge direct=true')
    for pos in (s[1],tail[3],tail[5]):
        direct(damage(second,pos),'damaged planning checkpoint',failure=True)
        clean = experiment(damage(second,pos),'plan 2000',check='reason=scratch_damage')
        inspect(clean,original,old)
        assert all(block(clean,n)==bytes(B) for n in set().union(*areas.values()))
    experiment(second,'plan 504',faults=[f'eio:{tail[3]}'],failure='unresolved planning I/O')
    # Re-seal payload, directory and both slots. Keep the old slot valid.
    def forged(edit,why):
        bad = bytearray(second)
        root = bytearray(block(bad,s[1]))
        edit(root,bad)
        replace(bad,s[1],root)
        slot = bytearray(block(bad,a+1))
        slot[208:240]=digest(root)
        for x in (a+1,b+1):
            replace(bad,x,seal(slot))
        experiment(bad,'plan 504',failure=why)
        if why.startswith('invalid merge'):
            direct(bad,why,plan=True,failure=True)
    for off,val,why in [(32,3,'invalid merge checkpoint'),(40,4096,'invalid merge directory'),
                        (104,21,'invalid merge extent'),(100,9,'invalid merge pass'),
                        (112,0,'merge input mismatch')]:
        def change(root,bad):
            if off==112:
                root[off]^=1
            else:
                pack_into('<I',root,off,val)
        forged(change,why)
    def change_rows(root,bad):
        off=tail[3]*B
        # Swap two REFS entries with distinct sort keys in the same run.
        assert keys[b'REFS'](bad[off:off+20]) < keys[b'REFS'](bad[off+20:off+40])
        bad[off:off+40]=bad[off+20:off+40]+bad[off:off+20]
        root[144:176]=digest(b''.join(block(bad,j) for j in tail[3:6]))
    forged(change_rows,'merge order mismatch')
    del second,clean
    # Survive two further interruptions in independent processes.
    part = experiment(initial,'plan 21')
    part = experiment(part,'plan 143',check=['sort_writes=75 ', 'checkpoint_writes=68'])
    assert experiment(part,'status')['progress']=='15'
    part = experiment(part,'plan 180',check='skipped_merges=9 ')
    assert experiment(part,'status')['progress']=='28'
    assert experiment(part,'plan 504',check='skipped_merges=18 ')==ready
    del part
    # Beyond the last merge: an interrupted plan run, both plan checkpoints,
    # and a restart with no dependency on the merge directory.
    for n,p in ((300,28),(347,29),(426,30)):
        cut = experiment(initial,f'plan {n}')
        if p>28:
            cut=damage(cut,tail[3])
            expected=damage(ready,tail[3])
        else:
            expected=ready
        assert experiment(cut,'plan 504',check=f'resumed={p} projected={str(p==28).lower()}')==expected
    partial = experiment(ready,'resume 1')
    inspect(experiment(partial,'rollback'),original,old)
    # Compare against the same plan without merge checkpoints.
    control,_,_ = start_planning(original,**opts)
    reference = experiment(experiment(control,'plan 1000'),'resume')
    final = experiment(partial,'resume')
    with TemporaryDirectory(dir='/tmp') as tmp:
        path=Path(tmp)/'reference.img'
        path.write_bytes(reference)
        inspect(final,reference,occupied(path))
    del partial,control,reference,final,ready,expected,cut,initial
    small,_,_=start_planning(original,points=(28,20),**opts)
    experiment(small,'plan 504',failure='merge checkpoint capacity')
    extra,_,_=start_planning(original,points=(29,21),**opts)
    experiment(extra,'plan 504',failure='merge schedule mismatch')
    del small,extra
    # A wider initial run can remove all checkpoints. Keep the external
    # indexes and use the existing PAR2 encoding in that case.
    for limit,budget in [(1,(30,65,32)), (5,(30,58,32)), (64,(30,20,21)), (4096,(29,0,0))]:
        t,q,z = budget
        start,areas,_=start_planning(original, excluded=opts['excluded'],sort=(1,0,limit))
        status = experiment(start,'status')
        assert status['parameters']==('E4GRPAR3' if q else 'E4GRPAR2')
        assert tuple(int(status[k]) for k in ('sort_pages','merge_points','saved_pages'))==budget
        assert len(areas['S'])==78+z
        done = experiment(start,'plan 10000',check=f'prepared seq={q+4}',budget=budget)
        cut = experiment(start,'plan 21')
        assert experiment(cut,'plan 10000')==done
        if limit==5:
            partial = experiment(done,'resume 1')
            inspect(experiment(partial,'rollback'),original,old)
            with TemporaryDirectory(dir='/tmp') as tmp:
                path = Path(tmp)/'control.img'
                control,_,_ = start_planning(original,**opts)
                target = experiment(experiment(control,'plan 1000'),'resume')
                path.write_bytes(target)
                inspect(experiment(partial,'resume'),target,occupied(path))
                del target,control,partial
        del start,done,cut
    print('journal v5: 28 checkpoints, 18 merges, torn slots, corrupted levels, cleanup and both directions OK')


def reject_bad_recipes(initial, base, slots, root):
    # Re-seal both copies. A valid outer checksum alone must never suffice.
    for off, value, rehash, reason in [
            (2559, ord('X'), True, 'unsupported planning version'),
            (2559, ord('4'), True, 'invalid fixed reservation parameters'),
            (2560, 2, True, 'unsupported planning version'),
            (2564, 2, True, 'unsupported planning version'),
            (2568, 1, True, 'unsupported planning version'),
            (2572, 2, True, 'unsupported planning version'),
            (2576, 4, True, 'unsupported projection parameters'),
            (2580, 0, True, 'invalid projection counts'),
            (2584, 0, True, 'invalid projection counts'),
            (2608, 1, False, 'unsupported header'),
            (12, 4, False, 'planning source mismatch'),
            (164, 80, False, 'planning source mismatch'),
            (2576, 2, False, 'planning source mismatch'),
            (2580, 5, False, 'planning source mismatch'),
            (2600, 4, True, 'projection differs from planning parameters')]:
        raw = bytearray(base)
        raw[off] = value
        if rehash:
            raw[312:344] = parameter_hash(raw, root)
        bad = bytearray(initial)
        for addr in slots:
            replace(bad, addr, seal(raw))
        experiment(bad, 'plan 236', failure=reason)
    raw = bytearray(base)
    raw[2552:2608] = bytes(56)
    for addr in slots:
        replace(bad, addr, seal(raw))
    experiment(bad, 'plan 236', failure='unknown test profile')
    print('journal v5: unknown versions, absent, inconsistent and rehashed parameters rejected OK')


def planning(original,target,old,new,template,payload):
    initial, areas, map_hash = start_planning(original)
    a,b = areas['A'][0],areas['B'][0]
    s,d0,d1 = areas['S'],areas['D0'],areas['D1']
    assert len(s)==78 and len(d0)==len(d1)==76
    journal = set().union(*areas.values())
    assert not journal & (old|new)
    base = block(initial,a+1)
    op = base[40:56]
    roots = manifest(original,old,op)+manifest(target,new,op)
    params = parameter_hash(base, roots[:32])
    assert base==block(initial,b+1)==seal(base) and base[312:344]==params
    assert base[2488:2552]==bytes(64) and base[144:160]==bytes(16)
    assert base[176:240]==map_hash+bytes(32)
    reject_bad_recipes(initial,base,(a+1,b+1),roots[:32])
    assert base[16:40]==pack('<IIQQ',1,0,1,0)
    assert all(block(initial,n)==block(original,n) for n in range(V) if n not in journal)
    index = bytearray(template)
    index[8:24] = op
    index[72:200] = params+roots+map_hash
    run_bytes = bytes(index)+payload
    run_hash = digest(run_bytes)
    schedule = []
    for p,dest in enumerate((s[2:],d0,d1),1):
        schedule.extend((n,block(run_bytes,j)) for j,n in enumerate(dest))
        slot = bytearray(base)
        if p<3:
            root = pack('<8s16sQIIQ32s4Q32s32s',b'E4GRCHK1',op,p,1,p,96,params,
                        p-1,2,76,4,run_hash,run_hash if p==2 else bytes(32)).ljust(B,b'\0')
            schedule.append((s[p-1],root))
            pack_into('<QQ',slot,24,p+1,p)
            pack_into('<QQ',slot,144,p-1,1)
            slot[208:240] = digest(root)
        else:
            pack_into('<IIQQ',slot,16,2,0,4,0)
            pack_into('<QQ',slot,144,0,4)
            slot[208:240] = digest(index)
            slot[2488:2552] = roots
        schedule.extend((n+(p+1)%2,seal(slot)) for n in (a,b))
    assert len(schedule)==236
    ready = experiment(initial,'plan 236',check=['planning resumed=0 projected=true','prepared seq=4'])
    predicted = bytearray(initial)
    cuts = (1,76,77,78,79,80,155,156,157,158,159,234,235,236)
    for i,(n,raw) in enumerate(schedule,1):
        replace(predicted,n,raw)
        if i not in cuts:
            continue
        partial = experiment(initial,f'plan {i}')
        assert partial==predicted,i
        if i in (78,157):
            healed = experiment(partial,'plan 1')
            replace(predicted,*schedule[i])
            assert healed==predicted
            del healed
        if i<235:
            p = int(i>=78)+int(i>=157)
            assert experiment(partial,'plan 236',check=f'planning resumed={p} projected={str(p==0).lower()}')==ready
        elif i==235:
            experiment(partial,'cancel 500',failure='not staged planning')
            assert experiment(partial,'resume 0',check='repaired_headers=1')==experiment(ready,'resume 0')
        else:
            assert partial==ready
    del predicted,partial
    print('journal v5: PLANNING, 14 cuts through PREPARED, independent SHA-256 and full snapshots OK')
    first = experiment(initial,'plan 79')
    second = experiment(first,'plan 79')
    switched,auth = move(second,3,'image:planning')
    experiment(switched,'plan 78',failure='stale command ID')
    req = request(block(second,a+1),'image:planning')
    experiment(damage(second,s[1]),**req,failure='damaged checkpoint')
    direct_binding(damage(second,s[1]),req,failure='damaged checkpoint')
    staged = experiment(switched,'plan 78',auth=auth,check='prepared seq=5')
    inspect(experiment(staged,'resume',auth=auth),target,new)
    del switched,staged
    assert experiment(damage(first,s[1],d0[5]),'plan 157')==ready
    assert experiment(damage(second,d1[7]),'plan 78')==ready
    experiment(second,'resume',failure='no prepared plan')
    experiment(second,'plan 236',faults=[f'eio:{s[2]}'],failure='unresolved planning I/O')
    experiment(damage(second,areas['map0'][0],areas['map1'][0]),'plan 236',failure='both copies damaged')
    experiment(damage(second,s[1],0),'plan 236',failure='planning source mismatch')
    moved = experiment(second,'plan 78',faults=[f"eio:{areas['map0'][0]}"],
                       check=['relocated seq=4 phase=1','prepared seq=5'])
    inspect(experiment(moved,'resume'),target,new)
    del moved
    # A checksum-valid but unsupported checkpoint is not proof of bit rot.
    forged = damage(second,s[1])
    slot = bytearray(block(second,a+1))
    slot[208:240] = digest(block(forged,s[1]))
    for x in (a,b):
        replace(forged,x+1,seal(slot))
    experiment(forged,'plan 236',failure='invalid checkpoint')
    del forged
    clean = bytearray(original)
    for n in journal:
        replace(clean,n,bytes(B))
    assert experiment(initial,'cancel 500',check='reason=requested')==clean
    for damaged in (s[1],s[17],d0[14]):
        cancelled = experiment(damage(second,damaged),'plan 500',
                               check=['reason=scratch_damage','cleaned phase=8'])
        assert cancelled==clean
    inspect(cancelled,original,old)
    fresh,_,_ = start_planning(cancelled)
    assert block(fresh,a+1)[40:56]!=op
    rebuilt = experiment(fresh,'plan 236')
    inspect(experiment(rebuilt,'resume'),target,new)
    del cancelled,fresh,rebuilt
    # A damaged old root is irrelevant. No scratch block is live after PREPARED.
    assert experiment(damage(second,s[0]),'plan 78')==damage(ready,s[0])
    assert experiment(damage(ready,*s),'resume')==experiment(ready,'resume')
    inspect(experiment(ready,'rollback'),original,old)
    experiment(ready,'cancel 500',failure='not staged planning')
    failed = damage(second,s[1])
    wipe = cancellation_writes(second,areas,4)
    assert len(wipe)==496
    predicted = bytearray(failed)
    for i,(n,raw) in enumerate(wipe,1):
        replace(predicted,n,raw)
        if i not in (1,2,3,155,232,233,234,235,236,493,494,495,496):
            continue
        partial = experiment(failed,f'plan {i}')
        assert partial==predicted,i
        if i in (1,236):
            experiment(damage(partial,0),'resume',failure='planning source mismatch')
            broken = damage(partial,areas['map0'][0],areas['map1'][0])
            if i==1:
                experiment(broken,'resume',failure='both copies damaged')
            else:
                assert experiment(broken,'resume')==clean
            del broken
        if i<496:
            assert experiment(partial,'resume',check='cleaned phase=8')==clean
        else:
            assert partial==clean
    held = experiment(experiment(failed,'plan 2'),'resume',
                      faults=[f'eio:{s[3]}'],check='cleanup=held')
    assert block(held,a)==block(held,b)==wipe[0][1]
    assert experiment(held,'resume')==clean
    print('journal v5: CANCELLED, 13 cleanup cuts, scratch damage, EIO and fresh operation OK')


def fragmented_map(original,target,old,new,areas,fields):
    # Use four blocks from the old spare pool for two two-page maps.
    # Interleave the two streams and reverse the second physical order.
    r=areas['R']
    assert len(r)>=6 and r==list(range(r[0],r[0]+len(r)))
    m0,m1,spare=r[0],r[2],r[4]
    body=sorted(areas['D0']+areas['D1'])
    d0,d1=body[::2],body[1::2][::-1]
    rows=[(s,i,addr,1) for s,d in enumerate((d0,d1)) for i,addr in enumerate(d)]
    request=[fields[0],m0,m1,spare,len(r)-4,len(rows),*(v for row in rows for v in row),
             *fields[6+4*fields[5]:]]
    report='map_stream pages=2 rows=152 runs=152 blocks=152'
    ready=experiment(original,'prepare '+' '.join(map(str,request)),target,check=report)
    raw=b''.join(pack('<IIQQQ',s,0,i,a,n) for s,i,a,n in rows).ljust(2*B,b'\0')
    assert ready[m0*B:(m0+2)*B]==ready[m1*B:(m1+2)*B]==raw
    assert all(block(ready,a)==block(ready,b) for a,b in zip(d0,d1))
    experiment(damage(ready,m0,m1+1),'resume 0',failure='both copies damaged')
    clean=experiment(ready,'resume 2')
    assert experiment(damage(ready,m0+1),'resume 2',target_bytes=56,check=['bad_copies=1',
                      'target_validation rows=52 passes=8 address_bytes=56 map_copy=1'])==damage(clean,m0+1)
    del clean
    faults=[f'eio:{m0+1}',f'eio:{d1[3]}']
    partial=experiment(ready,'resume 2',faults=faults,cut=3)
    assert block(partial,spare)==block(ready,m1+1)
    assert block(partial,spare+1)==block(ready,d0[3])
    mixed=experiment(partial,'resume 2',faults=faults,
                     check=[report,'spare_used=2','repaired_headers=1 bad_copies=0'])
    assert mixed==experiment(ready,'resume 2',faults=faults)
    for command,wanted,used in [('resume',target,new),('rollback',original,old)]:
        done=experiment(mixed,command,check=report)
        assert all(block(done,a)==bytes(B) for a in body+r+areas['A']+areas['B'])
        inspect(done,wanted,used)
    print('journal v5: fragmented map, 152 runs, both pages, interrupted relocation and cleanup OK')


def exercise(lab):
    args = ['--image', str(source), '--write-map', '--inode-map', '--journal-map', '--ipg=64']
    report = run('/tmp/target/release/ext4-group-analyze', *args, text=True)
    capture = run(unit, '--exact', 'sample::project', '--ignored', '--nocapture',
                  cwd=lab, input='\n'.join(args)+'\n', env=env, text=True)
    assert report in capture

    def rows(tag):
        return [dict(kv.split('=', 1) for kv in line.split()[4:])
                for line in report.splitlines() if line.startswith(tag+' '+label+' ')]

    summary, = rows('journal_space=found')
    areas = {}
    ranges = []
    for r in rows('journal_range'):
        name = r['kind']
        start, end = int(r['start']), int(r['end'])
        areas.setdefault(name, []).extend(range(start, end))
        if name in ('D0','D1','S'):
            ranges.append((('D0','D1','S').index(name), int(r['offset']), start, end-start))
    a, b = [areas[k][0] for k in ('A','B')]
    m0, m1 = [areas[k][0] for k in ('map0','map1')]
    d0, d1 = areas['D0'], areas['D1']
    control = int(summary['control'])
    assert (a, b) == (V//5, 4*V//5) and len(d0) == len(d1) == 76
    original = source.read_bytes()
    target = bytearray(original)
    writes = {n: r['undo']=='true' for r in rows('write_range')
              for n in range(int(r['start']), int(r['end']))}
    with (lab/(label+'.blocks')).open('rb') as f:
        for n in sorted(writes):
            assert f.read(8) == pack('<Q', n)
            replace(target, n, f.read(B))
        assert not f.read(1)
    target_file = lab/'projected.img'
    target_file.write_bytes(target)
    run('e2fsck', '-fn', target_file)
    old, new = occupied(source), occupied(target_file)
    assert len(old) == 1312 and len(new) == 1088
    assert {n for n in writes if writes[n]} == writes.keys() & old
    assert not set().union(*areas.values()) & (old | new)
    pairs = sorted((int(r['old']),int(r['new'])) for r in rows('assignment'))
    assert pairs == [(513,32),(514,31),(515,30)]
    order = sorted(writes.keys()-{0})+[0]
    assert len(order) == 52 and sum(writes.values()) == 20
    fields = [control, m0, m1, areas['R'][0], len(areas['R']), len(ranges)]
    fields.extend(x for r in ranges for x in r)
    fields.append(len(order))
    fields.extend(x for n in order for x in (n, int(writes[n])))
    fields.append(len(pairs))
    fields.extend(x for pair in pairs for x in pair)
    fragmented_map(original,target,old,new,areas,fields)
    disk = experiment(original, 'prepare '+' '.join(map(str, fields)), target)
    assert all(block(disk,n)==block(original,n) for n in writes)
    # Both inventories have to release directory records immediately.
    # Exercise an actual failure before any batch or header is published.
    trace=[]
    control_run=experiment(disk,'resume 0',trace=trace)
    for budget in (8,56,368,416):
        k=budget//8
        report=f'target_validation rows=52 passes={(52+k-1)//k} address_bytes={budget}'
        assert experiment(disk,'resume 0',target_bytes=budget,check=report)==control_run
    for command in ('resume 1','rollback 1'):
        experiment(disk,command,target_bytes=7,failure='target address budget')
    print('journal v5: bounded targets 52/8/2/1 passes and refusal before both directions OK')
    scans=[dict(item.split('=') for item in line.split()[1:]) for line in trace
           if line.startswith('manifest_inventory ')]
    assert len(scans)==2
    for scan in scans:
        assert 0<int(scan['bytes'])<=int(scan['limit'])==524288
        assert int(scan['spans'])>0 and scan['saved_refs']=='0'
    for gib in (16,32):
        assert experiment(disk,'resume 0',memory_gib=gib,check=f'limit={gib * 3 << 28} ')==control_run
    cap=max(int(scan['bytes']) for scan in scans)
    assert experiment(disk,'resume 0',manifest_bytes=cap,check=f'limit={cap} ')==control_run
    experiment(disk,'resume 1',manifest_bytes=0,failure='inventory index memory limit reached at 0 bytes')
    print(f'journal v5: inventory bytes={[int(scan["bytes"]) for scan in scans]}, '
          'no saved refs, bounded retry and refusal OK')
    del control_run
    h = block(disk,a)
    op = h[40:56]
    roots = manifest(original,old,op)+manifest(target,new,op)
    params = digest(b'test-v5:number-tree:64:separate:hybrid:8')
    raw = b''.join(pack('<IIQQQ', s,0,off,start,length) for s,off,start,length in ranges).ljust(B,b'\0')
    assert block(disk,m0) == block(disk,m1) == raw
    index = bytearray(4*B)
    pack_into('<8s16s6Q',index,0,b'E4GRPLN1',op,52,20,8,3,4,76)
    index[72:200] = params+roots+digest(raw)
    for j,n in enumerate(order):
        pack_into('<QQII32s32s', index,B*(1+j//46)+88*(j%46),n,j//8 if n else 7,
                  int(writes[n]),0,digest(block(target,n)),digest(block(original,n)) if writes[n] else bytes(32))
    index[3*B:3*B+24] = b''.join(pack('<II',*pair) for pair in pairs)
    data = b''.join(block(target,n) for n in order)+b''.join(block(original,n) for n in order if writes[n])
    for stream in (d0,d1):
        assert b''.join(block(disk,n) for n in stream) == index+data
    for phase in (1,2):
        slot = bytearray(B)
        pack_into('<8sHHIIIQQ16s16s',slot,0,b'E4GRJNL5',5,B,0,phase,0,phase,0,op,original[1128:1144])
        pack_into('<11Q4I',slot,72,0,V*B,V,a,b,m0,m1,1,len(ranges),0,4 if phase==2 else 0,512,64,1,256)
        slot[176:208] = digest(raw)
        pack_into('<Q32s32sQI',slot,272,control,digest(block(original,control)),params,areas['R'][0],len(areas['R']))
        pack_into('<HHIQ16s',slot,2408,0,3,0,1,op)
        pack_into('<H',slot,2472,1)
        if phase == 2:
            slot[208:240] = digest(index)
            slot[2488:2552] = roots
        assert block(disk,a+phase%2) == block(disk,b+phase%2) == seal(slot)
    print('journal v5: both slots, maps, indexes, manifests, moves and 144 redo/undo blocks match hashlib')
    apply_prepared(disk, op, 8, target, new)

    # Header with a valid hash but unsupported flags, and a conflicting copy.
    for offset, error in [(12,'unsupported header'), (312,'conflicting slots')]:
        bad = damage(disk)
        bad[a*B+offset] ^= 1
        replace(bad,a,seal(block(bad,a)))
        experiment(bad,'resume 8',failure=error)
    del bad
    for damaged in [(m0,m1), (d0[0],d1[1]), (d0[4],d1[4]), (d0[-1],d1[-1])]:
        experiment(damage(disk,*damaged),'resume 8',failure='both copies damaged')
    experiment(damage(disk,control),'resume 8',failure='control block mismatch')
    # A bitmap change fails the group counts before reaching the manifest.
    experiment(damage(disk,3),'resume 8',failure='fixture counters')
    untouched = int(run('debugfs', '-R', 'bmap <8> 1', source))
    assert untouched in (old & new) - writes.keys() - {control}
    experiment(damage(disk,untouched),'resume 8',failure='manifest mismatch')
    # Re-seal the entire index and both current headers after each edit.
    # These must fail structural checks, even with correct SHA-256 values.
    for pos, value, reason in [
            (24, 2**64-1, 'plan bounds'), (B, m0, 'invalid plan target'),
            (B+88, order[0], 'invalid plan target'), (B+8, 1, 'invalid batch order'),
            (B,a+1,'invalid plan target'),(B,b,'invalid plan target'),
            (B,m1,'invalid plan target'),(B,control,'invalid plan target'),
            (B,areas['R'][-1],'invalid plan target'),
            (B,d0[-1],'invalid plan target'),(B,d1[0],'invalid plan target'),
            (2*B+4*88,order[1],'invalid plan target'),
            (200, 1, 'noncanonical plan index'),
            (B+16, 2, 'noncanonical plan index'),
            (B+16, 1 << 32, 'noncanonical plan index'),
            (B+16*88+56, 1, 'noncanonical plan index'),
            (B+46*88, 1, 'noncanonical plan index'),
            (2*B+6*88, 1, 'noncanonical plan index'),
            (3*B+24, 1, 'noncanonical plan index'),
            (2*B, order[0], 'invalid plan target'),
            (3*B, 10 + (30 << 32), 'invalid inode pair'),
            (3*B, 513 + (10 << 32), 'invalid inode pair'),
            (3*B, 513 + (9999 << 32), 'inode set mismatch'),
            (3*B, 9999 + (32 << 32), 'invalid inode pair'),
            (3*B, 513 + (31 << 32), 'invalid inode pair')]:
        forged = bytearray(index)
        pack_into('<Q', forged, pos, value)
        bad = bytearray(disk)
        for stream in (d0,d1):
            for j in range(4):
                replace(bad,stream[j],block(forged,j))
        slot = bytearray(h)
        slot[208:240] = digest(forged)
        for addr in (a,b):
            replace(bad,addr,seal(slot))
        experiment(bad,'resume 8',target_bytes=56,failure=reason)
    del bad
    # One damaged map, the other index, then different copies of two payloads.
    mixed = damage(disk,a,m0,d1[1],d0[4],d1[-1])
    restored = experiment(mixed,'resume 8',check='repaired_headers=1 bad_copies=4')
    inspect(restored,target,new)
    del mixed, restored
    print('journal v5: degraded copies, resealed malformed plans and loss of both copies OK')
    partial = experiment(disk,'resume 2',check='phase=3 progress=2 batches=8')
    experiment(damage(partial,order[0]),'resume 8',failure='confirmed prefix mismatch')
    # Progress 2 (seq=5) in just one slot. Three different seq values survive.
    torn = bytearray(partial)
    previous = experiment(disk,'resume 0')
    replace(torn,b+1,block(previous,b+1))
    del previous
    healed = experiment(torn,'resume 0',check='seq=5 progress=2 repaired_headers=1')
    assert healed == partial
    # Tear B1 during publication, then independently corrupt A0. The newest
    # surviving record in A1 must repair B1 before doing any further work.
    torn[(b+1)*B:(b+1)*B+512] = block(partial,b+1)[:512]
    torn[a*B+10] ^= 1
    fixed = experiment(torn,'resume 0',check='seq=5 progress=2 repaired_headers=1')
    assert block(fixed,b+1) == block(partial,a+1)
    assert all(block(fixed,n)==block(partial,n) for n in writes)
    del fixed
    del healed, torn
    # Tear a fresh table inside the first unconfirmed batch.
    torn = bytearray(partial)
    assert not writes[order[16]]
    torn[order[16]*B:order[16]*B+512] = bytes([0x55])*512
    inspect(experiment(torn,'resume 8',check='seq=5 progress=2'),target,new)
    del partial, torn
    # Last batch is the superblock. Lose its first half and one header copy.
    late = experiment(disk,'resume 7',check='progress=7 batches=8')
    assert block(late,0) == block(original,0)
    broken = damage(late,a)
    broken[:2048] = bytes(2048)
    del late
    inspect(experiment(broken,'resume 8',check='progress=7 repaired_headers=1'),target,new)
    decision = bytearray(experiment(broken,'rollback 0',check='phase=5 progress=0'))
    replace(decision,b+1,block(broken,b+1))
    inspect(experiment(decision,'resume 8',check='phase=5 progress=8'),original,old)
    del decision
    undo = experiment(broken,'rollback 3',check='phase=5 progress=3')
    assert block(undo,0) == block(broken,0)
    # Resume must keep rolling back, even after losing one decision slot.
    undone = experiment(damage(undo,a),'resume 8',check='phase=5 progress=8')
    inspect(undone,original,old)
    del broken, undo, undone
    relocation(disk,original,target,old,new,areas)
    completion(disk,original,target,old,new,areas)
    binding(disk,original,target,old,new,areas,fields)
    planning(original,target,old,new,index,data)
    assert digest(source.read_bytes()) == digest(original)
    print('journal v5: resumed both ways, superblock last, e2fsck and all occupied blocks OK')



def content_fixture(lab, sparse=False):
    image = lab/'content.img'
    image.touch()
    with image.open('r+b') as f:
        f.truncate(V*B)
    run('mkfs.ext4','-q','-b','4096','-I','256','-g','1024','-N','4096',
        '-O','meta_bg,^resize_inode,^orphan_file,^metadata_csum_seed',image)
    content = {'/x12':b'A'*(8*B), '/x13':b'B'*73, '/x14':b'C'*B+bytes(3*B)+b'D'*B,
               '/parent/child/grand/clip': b'E'*(4*B-1), '/x15':bytes(7*B)}
    if sparse:
        content['/parent/child/grand/clip']=bytes(B).join(bytes([i])*B for i in range(1,7))
    files = {}
    for i,(name,data) in enumerate(content.items()):
        files[name] = lab/f'file{i}'
        files[name].write_bytes(data)
    commands = ''.join(f'write {files.get("/x"+str(i),"/dev/null")} /x{i}\n' for i in range(12,513))
    commands += 'mkdir /parent\nmkdir /parent/child\nmkdir /parent/child/grand\n'
    clip = '/parent/child/grand/clip'
    commands += f'write {files[clip]} {clip}\nln {clip} /parent/alias\nset_inode_field {clip} links_count 2\n'
    commands += 'fallocate /x15 2 4\n' + ''.join(f'rm /x{i}\n' for i in range(30,34))
    run('debugfs','-w','-f','-',image,input=commands,text=True)
    run('e2fsck','-fn',image)
    return image,content


def sampled(op,files,mode,argument):
    def uniform(m,tag,j):
        for attempt in range(1<<32):
            num = int.from_bytes(digest(b'E4GRSEL1'+op+pack('<BQQI',tag,m,j,attempt)),'little')
            if num < (1<<256)//m*m:
                return num%m
        raise AssertionError('attempts exhausted')

    def choose(pool,k):
        n = len(pool)
        shift = uniform(n,0,0)
        chosen = set()
        for j in range(k):
            lo,hi = j*n//k,(j+1)*n//k
            chosen.add(pool[(shift+lo+uniform(hi-lo,1,j))%n])
        assert len(chosen)==k
        return chosen

    blocks = set().union(*files.values())
    if mode==0:
        return set()
    if mode==1:
        return choose(sorted(blocks),min(len(blocks),argument//B))
    if mode==2:
        keys = choose(sorted(files),(len(files)*argument+999999)//1000000)
        return set().union(*(files[key] for key in keys))
    assert mode==3
    return blocks


def content_root(data,op,mode,arg,metadata,selected):
    h = sha256(b'E4GRMAN1'+op+pack('<BQ',mode,arg))
    for role,addresses in [(1,metadata),(2,selected)]:
        for n in sorted(addresses):
            h.update(pack('<BQ',role,n)+digest(block(data,n)))
    h.update(pack('<BQQ',255,len(metadata),len(selected)))
    return h.digest()


def changed_name(ready,areas,lab,target,metadata):
    # Keep a valid filesystem, the inode count and both file links. Change
    # only a name and recompute every dependent hash on both copies.
    path = lab/'renamed.img'
    path.write_bytes(target)
    run('debugfs','-w','-f','-',path,text=True,
        input='unlink /parent/alias\nln <30> /parent/other\n')
    addr = int(run('debugfs','-R','blocks /parent',path))
    changed = bytearray(target)
    replace(changed,addr,block(path.read_bytes(),addr))
    assert changed!=target
    path.write_bytes(changed)
    run('e2fsck','-fn',path)
    assert b'Inode: 30 ' in run('debugfs','-R','stat /parent/other',path)
    header=block(ready,areas['A'][0])
    root=content_root(changed,header[40:56],0,0,metadata,set())
    changed_redo(ready,areas,addr,block(changed,addr),root,b'tree or directory')

    # Keep the names and all data, change just the uid of the file with
    # two names. Its new number 30 is in the second table block of group 0.
    path.write_bytes(target)
    run('debugfs','-w','-R','set_inode_field <30> uid 12345',path)
    addr = unpack_from('<I',target,B+8)[0]+1
    changed = bytearray(target)
    replace(changed,addr,block(path.read_bytes(),addr))
    assert changed!=target
    path.write_bytes(changed)
    run('e2fsck','-fn',path)
    root=content_root(changed,header[40:56],0,0,metadata,set())
    changed_redo(ready,areas,addr,block(changed,addr),root,b'inode 516 -> 30 record')


def changed_redo(ready,areas,addr,page,root,reason):
    # Forge both plan copies and both newest slots. Every hash matches.
    bad=bytearray(ready)
    header=bytearray(block(bad,areas['A'][0]))
    assert header==block(bad,areas['B'][0]) and header[2520:2552]!=root
    header[2520:2552]=root
    for name in ('D0','D1'):
        stream=areas[name]
        n=unpack_from('<Q',block(bad,stream[0]),24)[0]
        length=unpack_from('<Q',block(bad,stream[0]),56)[0]
        index=bytearray().join(block(bad,k) for k in stream[:length])
        index[136:168]=root
        rows=[B*(1+i//46)+88*(i%46) for i in range(n)]
        j,=[i for i,row in enumerate(rows) if unpack_from('<Q',index,row)[0]==addr]
        index[rows[j]+24:rows[j]+56]=digest(page)
        replace(bad,stream[length+j],page)
        for i,k in enumerate(stream[:length]):
            replace(bad,k,block(index,i))
        header[208:240]=digest(index)
    for name in ('A','B'):
        replace(bad,areas[name][0],seal(header))
    experiment(bad,'resume 0',failure='object or reference mismatch')
    # Confirm both manifests and the bijection before refusing the plan.
    with TemporaryDirectory(dir='/tmp') as tmp:
        disk = Path(tmp)/'live.img'
        disk.write_bytes(bad)
        argv = [unit,'--exact','journal::v5::simulation::file_experiment','--ignored','--nocapture']
        for action in ('check-views','check-objects','resume','rollback'):
            disk.chmod(0o400 if action.startswith('check-') else 0o600)
            settings = dict(env,E4GR_TEST_FILE_ACTION=action,E4GR_TEST_ACCESS=access(header[40:56].hex()))
            result = sp.run(argv,cwd=tmp,env=settings,stdout=sp.PIPE,stderr=sp.STDOUT)
            log = result.stdout
            assert b'bijective=true' in log and log.count(b'view_check ')==2, log[-1500:]
            if action=='check-views':
                assert not result.returncode,log[-1500:]
            else:
                assert result.returncode and b'object or reference mismatch: inode' in log and reason in log, log[-1500:]
            assert disk.read_bytes()==bad


def changed_extent(lab):
    # Six separate written extents force an external leaf. Keep the
    # inode, the root of its tree and the set of occupied blocks intact.
    path,_=content_fixture(lab,sparse=True)
    initial,areas,_=start_planning(path.read_bytes())
    ready=experiment(initial,'plan 30000')
    target=experiment(ready,'resume')
    path.write_bytes(target)
    name='/parent/child/grand/clip'
    stat=run('debugfs','-R','stat '+name,path,text=True)
    ino=int(re.search(r'Inode: (\d+)',stat)[1])
    generation=int(re.search(r'Generation: (\d+)',stat)[1])
    addr=int(re.search(r'\(ETB0\):(\d+)',stat)[1])
    leaf=bytearray(block(target,addr))
    assert unpack_from('<4H',leaf)==(0xf30a,6,340,0)
    def checksum():
        crc=0xffffffff
        for byte in target[1128:1144]+pack('<II',ino,generation)+leaf[:-4]:
            crc^=byte
            for _ in range(8):
                crc=(crc>>1)^(0x82f63b78 if crc&1 else 0)
        return pack('<I',crc)
    assert leaf[-4:]==checksum()
    assert unpack_from('<H',leaf,16)[0]==unpack_from('<H',leaf,28)[0]==1
    leaf[18:24],leaf[30:36]=leaf[30:36],leaf[18:24]
    leaf[-4:]=checksum()
    with path.open('r+b') as f:
        f.seek(addr*B)
        f.write(leaf)
    run('e2fsck','-fn',path)
    op=block(ready,areas['A'][0])[40:56]
    report=run('/tmp/target/release/ext4-group-analyze','--image',path,
               '--verify-data=metadata','--manifest-seed',op.hex(),text=True)
    root=bytes.fromhex(re.search(r' root=([0-9a-f]{64}) ',report)[1])
    changed_redo(ready,areas,addr,leaf,root,b'tree or directory')
    print('journal v5: external leaf swap with intact inode, valid filesystem and resealed roots rejected OK')


def public_manifest(path,op,mode,arg,coverage,root,metadata,selected,expect='match'):
    args = ['/tmp/target/release/ext4-group-analyze','--image',path,
            '--verify-data',('metadata','blocks','files','full')[mode],
            '--manifest-seed',op.hex(),'--expect-manifest',root.hex(),'--map-memory-mib=1']
    if mode==1:
        args.append(f'--sample-bytes={arg}')
    elif mode==2:
        args.append(f'--sample-ppm={arg}')
    path.chmod(0o444)
    before = path.stat()
    result = sp.run(args,capture_output=True,text=True)
    external = sp.run(args+['--index-dir=/tmp'],capture_output=True,text=True)
    assert external.returncode == result.returncode,external.stderr
    assert external.stderr == result.stderr
    if expect=='mismatch':
        # A failed manifest check stops both modes before the inventory report.
        assert external.stdout == result.stdout and 'inventory=verified' not in external.stdout
    else:
        assert 'external_index=anonymous runs=1 merge_passes=0 ' in external.stdout
    def normalized(report):
        return [s.split(' map_bytes=')[0] for s in report.splitlines()
                if not s.startswith('external_index=')]
    assert normalized(result.stdout)==normalized(external.stdout)
    assert before.st_mtime_ns==path.stat().st_mtime_ns
    assert result.returncode==int(expect=='mismatch'),(result.stderr,result.stdout[:300])
    assert coverage in result.stdout
    line, = [l for l in result.stdout.splitlines() if l.startswith('manifest=')]
    info = dict(kv.split('=',1) for kv in line.split())
    assert info['manifest']==expect and info['seed']==op.hex()
    assert (info['root']==root.hex())==(expect=='match')
    assert int(info['metadata_blocks'])==len(metadata)
    assert int(info['manifest_read_bytes'])==B*(len(metadata)+len(selected))
    if expect=='mismatch':
        assert 'source manifest mismatch' in result.stderr


def public_arguments(path):
    args = ['/tmp/target/release/ext4-group-analyze','--image',path]
    for invalid in [
            ['--sample-bytes=4096'], ['--verify-data=blocks'],
            ['--verify-data=files','--sample-ppm=1000001'],
            ['--verify-data=blocks','--sample-bytes=4095'],
            ['--verify-data=blocks','--sample-bytes=8192','--sample-ppm=1'],
            ['--verify-data=full','--sample-ppm=1'],
            ['--verify-data=metadata','--manifest-seed=not-hex'],
            ['--verify-data=metadata','--expect-manifest','00'*32],
            ['--verify-data=full','--manifest-seed','01'*16,'--expect-manifest','ab'*31],
            ['--verify-data=full','--verify-data=metadata']]:
        r = sp.run(args+invalid,capture_output=True,text=True)
        assert r.returncode==2 and not r.stdout,invalid
    assert 'manifest=' not in run(*args,'--inventory',text=True)
    text = run(*args,'--verify-data=files','--sample-ppm=1',text=True)
    line, = [l for l in text.splitlines() if l.startswith('manifest=')]
    info = dict(kv.split('=',1) for kv in line.split())
    assert info['manifest']=='computed' and len(bytes.fromhex(info['seed']))==16
    repeat = run(*args,'--verify-data=files','--sample-ppm=1','--manifest-seed',info['seed'],
                 '--expect-manifest',info['root'],'--ipg=64','--plan-journal',text=True)
    assert 'manifest=match' in repeat and 'journal_space=found' in repeat
    print('journal v5: public manifest arguments, automatic seed, repeat and combined plan OK')


def owner_restart(terminal,coverage,auth=None):
    # Both maps and the whole body (including S) are gone.
    # Direct diagnostics must independently reproduce the selected root.
    slot = next(b for b in (block(terminal,V//5+i) for i in (0,1))
                if b==seal(b) and unpack_from('<I',b,20)[0]==2)
    phase = unpack_from('<I',slot,16)[0]
    assert phase in (6,7)
    pos = 2520 if phase==6 else 2488
    with TemporaryDirectory(dir='/tmp') as tmp:
        path = Path(tmp)/'live.img'
        path.write_bytes(terminal)
        path.chmod(0o400)
        settings = dict(env,E4GR_TEST_FILE_ACTION='check-actual',
                        E4GR_TEST_ACCESS=auth or access(slot[40:56].hex()),
                        E4GR_TEST_OWNER_BYTES='168',E4GR_TEST_LINK_BYTES='1104',
                        E4GR_TEST_MANIFEST_BYTES='524288')
        log = run(unit,'--exact','journal::v5::simulation::file_experiment','--ignored',
                  '--nocapture',env=settings,cwd=tmp,text=True)
        assert 'journal=fixed journal_bytes=80 inventory_limit=524208' in log, log[-1600:]
        assert f'root={slot[pos:pos+32].hex()} matched=true' in log and coverage in log, log[-1600:]
        assert path.read_bytes()==terminal
    # Separate directory/data windows, one combined window, then all
    # owners in the census. No extra room for link records in any case.
    base=None
    for width,maximum in ((7,18),(12,9),(44,0)):
        trace=[]
        out=experiment(terminal,'resume',auth=auth,check=coverage,
                       owner_bytes=width*24,link_bytes=1104,trace=trace)
        checks=[dict(t.split('=') for t in line.split()[1:]) for line in trace
                if line.startswith('actual_owners ')]
        assert checks and all(c==checks[0] for c in checks)
        first=checks[0]
        # Before projection and bitmap fusion, width 7 took 49..84
        # rescans and 7.4..14.1 MiB through the snapshot channel per root.
        assert int(first['window_bytes'])==width*24 and int(first['scans'])<=maximum, first
        assert 0<int(first['lib_bytes'])<=4*1024*1024, first
        assert int(first['link_bytes'])<=1104 and int(first['link_passes'])>1
        assert int(first['link_bytes'])+int(first['window_bytes'])<=512*1024
        if base is None:
            print('journal v5: after S',first)
            base=out
        assert out==base
    for gib in (16,32):
        trace=[]
        assert experiment(terminal,'resume',auth=auth,check=coverage,
                          memory_gib=gib,trace=trace)==base
        rows=[row for row in trace if row.startswith('actual_owners ')]
        assert rows and all(' scans=0 ' in row and
                            row.endswith(f' index_limit={gib * 3 << 28} link_passes=1')
                            for row in rows), rows
    return base


def misplaced_pair(ready,areas,which):
    # Keep W, all payloads and both filesystem manifests intact. Authenticate
    # the same false pair in both index copies and both PREPARED headers.
    bad = bytearray(ready)
    header = bytearray(block(ready,areas['A'][0]))
    assert header == block(ready,areas['B'][0]) and unpack_from('<I',header,16)[0]==2
    for name in ('D0','D1'):
        stream = areas[name]
        prefix = block(ready,stream[0])
        count,length = unpack_from('<QQ',prefix,48)
        assert count==4
        page = bytearray(block(ready,stream[length-1]))
        pairs = [unpack_from('<II',page,i*8) for i in range(count)]
        assert [a for a,b in pairs]==[513,514,515,516] and {b for a,b in pairs}==set(range(30,34))
        if which=='collision':
            pack_into('<I',page,4,12)  # retained in both versions
        elif which=='free':
            pack_into('<I',page,0,30 if pairs[0][1]!=30 else 31)
        elif which=='old-capacity':
            pack_into('<I',page,24,4097)
        elif which=='new-capacity':
            pack_into('<I',page,4,700)
        elif which=='swap':
            page[4:8],page[12:16] = page[12:16],page[4:8]
        else:
            raise AssertionError(which)
        replace(bad,stream[length-1],page)
        header[208:240] = digest(b''.join(block(bad,n) for n in stream[:length]))
    for name in ('A','B'):
        replace(bad,areas[name][0],seal(header))
    return bad


def misplaced_control(ready,areas,addr):
    # Authenticate the current file bytes at the wrong control address,
    # preserving the transition and all hashes in the plan itself.
    bad = bytearray(ready)
    for label in ('A','B'):
        for slot in (areas[label][0],areas[label][0]+1):
            h = bytearray(block(ready,slot))
            assert h[:8]==b'E4GRJNL5' and h==seal(h)
            pack_into('<Q32s',h,272,addr,digest(block(ready,addr)))
            replace(bad,slot,seal(h))
    return bad


def projected_manifests(mixed, op, roots, mode):
    # Exercise both libext2fs cursors with a narrow ownership window and
    # compare to the independent Python roots for every content policy.
    with TemporaryDirectory(dir='/tmp') as tmp:
        path = Path(tmp)/'live.img'
        path.write_bytes(mixed)
        path.chmod(0o400)
        args = [unit,'--exact','journal::v5::simulation::file_experiment','--ignored','--nocapture']
        settings = dict(env,E4GR_TEST_FILE_ACTION='check-objects',E4GR_TEST_ACCESS=access(op.hex()),
                        E4GR_TEST_OWNER_BYTES='168',E4GR_TEST_MANIFEST_BYTES='524288')
        report = run(*args,cwd=tmp,env=settings,text=True)
        assert report.count('actual_owners ')==2 and report.count('window_bytes=168 ')==2
        assert report.count('allocation_check ')==2 and report.count('journal_free=true exclusions_free=true')==2
        for i,name in enumerate(('source','target')):
            expected = roots[i*32:(i+1)*32].hex()
            assert f'view_check side={name} ' in report and f'root={expected} matched=true' in report
        assert 'inode_check occupied=512 moved=4 retained=508 bitmap_bytes=576 bijective=true' in report, report[-1400:]
        # 502 named objects besides root, one extra hard link, five dot pairs.
        assert 'object_check occupied=512 references=513 pair_bytes=32 matched=true' in report, report[-1400:]
        if mode==3:
            budget = re.search(r'overlay_check .*?bytes=(\d+) journal_bytes=(\d+) inode_bytes=(\d+) inventory_limit=(\d+)',report)
            sizes = list(map(int,budget.groups()))
            assert sizes[2]==(512+64)*8//8 and sum(sizes)==524288
            settings['E4GR_TEST_MANIFEST_BYTES']=str(sum(sizes[:3])-1)
            failed = sp.run(args,cwd=tmp,env=settings,capture_output=True)
            assert failed.returncode and b'inode bitmap budget' in failed.stderr
            settings['E4GR_TEST_MANIFEST_BYTES']=str(sizes[0]+sizes[1]-1)
            failed = sp.run(args,cwd=tmp,env=settings,capture_output=True)
            assert failed.returncode and b'journal interval budget' in failed.stderr
            # Reach the projection after validating addresses. A budget
            # below one u64 fails earlier, in the structural index pass.
            settings['E4GR_TEST_MANIFEST_BYTES']=str(sizes[0]-1)
            failed = sp.run(args,cwd=tmp,env=settings,capture_output=True)
            assert failed.returncode and b'projection index budget' in failed.stderr
            settings['E4GR_TEST_MANIFEST_BYTES']='1'
            failed = sp.run(args,cwd=tmp,env=settings,capture_output=True)
            assert failed.returncode and b'target address budget' in failed.stderr
        assert path.read_bytes()==mixed
        print(f'journal v5: projected manifests mode={mode} both roots match Python with 168-byte window',flush=True)


def file_restarts(ready, mixed, op, areas, original, old, target, new, sample, unwritten):
    # The child sees one file, no expected bytes or alternate plan.
    argv = [unit, '--exact', 'journal::v5::simulation::file_experiment', '--ignored', '--nocapture']
    with TemporaryDirectory(dir='/tmp') as tmp:
        disk = Path(tmp)/'live.img'
        disk.write_bytes(ready)
        identity = disk.stat().st_ino

        def invoke(action='resume', pause=None, refusal=None, check=None):
            settings = dict(env, E4GR_TEST_FILE_ACTION=action, E4GR_TEST_VERIFY='3:0',
                            E4GR_TEST_ACCESS=access('-' if action.startswith('start ') else op.hex()))
            settings.pop('E4GR_TEST_PAUSE', None)
            if pause:
                settings['E4GR_TEST_PAUSE'] = str(pause)
            with sp.Popen(argv, cwd=tmp, env=settings, stdin=sp.PIPE, stdout=sp.PIPE,
                          stderr=sp.STDOUT) as child:
                try:
                    if pause:
                        log = b''
                        while b'paused after sync\n' not in log:
                            assert select.select([child.stdout], [], [], 20)[0], log[-1000:]
                            chunk = os.read(child.stdout.fileno(), 4096)
                            assert chunk, log[-1000:]
                            log += chunk
                        child.kill()
                        assert child.wait(timeout=10) == -signal.SIGKILL
                    else:
                        log = child.communicate(timeout=30)[0]
                        if refusal:
                            assert child.returncode and refusal in log, log[-1000:]
                        else:
                            if check:
                                assert check in log, log[-1000:]
                            marker = {'start': b'bootstrap_initial ', 'plan': b'prepared seq=',
                                      'verify': b'paused VERIFIED seq=',
                                      'check-index': b'index_check ', 'check-plan': b'payload_check ',
                                      'check-state': b'state_check ', 'check-views': b'view_check side=target ',
                                      'check-objects': b'object_check ', 'check-overlay': b'overlay_digest side=target ',
                                      'check-actual': b'actual_check phase='}
                            if action=='check-actual':
                                assert log.count(b'actual_owners ')==1 and b'matched=true' in log, log[-1500:]
                                assert b'view_check ' not in log and b'index_check ' not in log
                            if action == 'check-views':
                                assert log.count(b' matched=true') >= 2 and b'bijective=true' in log, log[-1500:]
                            assert not child.returncode and marker.get(action.split()[0], b'cleaned phase=') in log, log[-1000:]
                finally:
                    if child.poll() is None:
                        child.kill()
            assert list(Path(tmp).iterdir()) == [disk]
            if action == 'plan' and not refusal:
                marker = f'projection_input=descriptor bytes={len(ready)} probes=2'.encode()
                assert (marker in log) == bool(pause), log[-1500:]
            assert disk.stat().st_ino == identity and disk.stat().st_size == len(ready)
            return disk.read_bytes()

        with disk.open('rb') as held:
            fcntl.flock(held, fcntl.LOCK_EX)
            assert invoke(refusal=b'image lock') == ready
        alias = Path(tmp)/'other'
        disk.rename(alias)
        disk.symlink_to(alias)
        # The private test path must not follow a symlink.
        p = sp.run(argv, cwd=tmp, env=dict(env, E4GR_TEST_FILE_ACTION='resume',
                   E4GR_TEST_ACCESS=access(op.hex())), capture_output=True)
        assert p.returncode and b'expected private image' in p.stderr and alias.read_bytes() == ready
        disk.unlink()
        alias.rename(disk)

        a, b = (areas[k][0] for k in ('A', 'B'))
        # A valid plan with two corrupt map copies must be refused before
        # the first write. With one valid peer recovery remains possible.
        m0, m1 = areas['map0'][0], areas['map1'][0]
        assert invoke('check-actual',check=b'phase=2 cleanup=0 side=source')==ready
        broken = damage(ready,m0,m1)
        disk.write_bytes(broken)
        assert invoke(refusal=b'both copies damaged') == broken
        assert invoke('rollback',refusal=b'both copies damaged') == broken
        del broken
        disk.write_bytes(damage(ready,m0))
        clean = experiment(ready,'resume')
        assert invoke(check=b'copies=1 selected=1 missing=0 ') == clean
        # Index diagnostics and recovery must also work independently of
        # which map survived. Target and inode checks run before any write.
        d0, d1 = areas['D0'], areas['D1']
        damaged = damage(ready,m0,d1[1])
        disk.write_bytes(damaged)
        assert invoke('check-index',check=b'copies=1 selected=0 missing=0 ') == damaged
        assert invoke(check=b'copies=1 selected=0 missing=0 ') == clean
        del damaged
        # The block selection is independent even within each D stream.
        prefix = block(ready,d0[0])
        count, undo = unpack_from('<QQ',prefix,24)
        pages, used = unpack_from('<QQ',prefix,56)
        assert count and undo and used == pages + count + undo
        damaged = damage(ready,m0,d1[1],d0[pages],d1[used-1])
        disk.write_bytes(damaged)
        check = b'degraded_redo=1 degraded_undo=1 missing=0 verified=true'
        assert invoke('check-plan',check=check) == damaged
        assert invoke('check-views',check=check) == damaged
        assert invoke(check=check) == clean
        del clean
        disk.write_bytes(damaged)
        assert invoke('rollback',check=check) == experiment(ready,'rollback')
        del damaged
        for pos in (pages,used-1):
            broken = damage(ready,d0[pos],d1[pos])
            disk.write_bytes(broken)
            assert invoke('check-index',check=b'payload_check=not_run') == broken
            for action in ('check-plan','resume','rollback'):
                assert invoke(action,refusal=b'both copies damaged') == broken
            del broken
        broken = damage(ready,d0[0],d1[1])
        disk.write_bytes(broken)
        for action in ('check-index','resume','rollback'):
            assert invoke(action,refusal=b'both copies damaged') == broken
        del broken
        disk.write_bytes(ready)
        assert invoke('check-state',check=b'phase=2 progress=0 targets=') == ready
        assert invoke('check-views',check=b'view_check side=source ipg=512 ') == ready
        for which,reason in [('collision',b'retained inode 12 only in source'),
                             ('free',b'is free or already paired'),
                             ('old-capacity',b'source inode 4097 outside capacity'),
                             ('new-capacity',b'target inode 700 outside capacity')]:
            bad = misplaced_pair(ready,areas,which)
            disk.write_bytes(bad)
            assert invoke('check-state',check=b'consistent=true')==bad
            for action in ('check-views','resume','rollback'):
                assert invoke(action,refusal=reason)==bad
            del bad
        # A permutation preserves both roots and the number bijection.
        # Reject it during direct comparison, even on a read-only open.
        bad = misplaced_pair(ready,areas,'swap')
        disk.write_bytes(bad)
        assert invoke('check-views',check=b'bijective=true')==bad
        for action in ('check-objects','resume','rollback'):
            assert invoke(action,refusal=b'object or reference mismatch: inode')==bad
        del bad
        for addr in (sample,unwritten):
            bad = misplaced_control(ready,areas,addr)
            disk.write_bytes(bad)
            assert invoke('check-state',check=b'control_ok=true') == bad
            for action in ('check-views','resume','rollback'):
                assert invoke(action,refusal=f'source control overlaps file data at block {addr}'.encode()) == bad
            del bad
        # File contents outside W are visible to both projected versions.
        damaged = damage(ready,sample)
        disk.write_bytes(damaged)
        assert invoke('check-state',check=b'consistent=true') == damaged
        for action in ('check-views','resume','rollback'):
            assert invoke(action,refusal=b'source projection manifest mismatch') == damaged
        disk.write_bytes(ready)
        del damaged
        # First copy of APPLYING, no write to W yet.
        one = invoke(pause=1)
        assert [n for n in range(V) if block(ready,n) != block(one,n)] == [a+1]
        assert unpack_from('<I', block(one,a+1),16) == (3,)
        del one
        # Repair B and stop at the data barrier, before either progress slot.
        durable = invoke(pause=2)
        partial = bytearray(durable)
        assert block(partial,a+1) == block(partial,b+1)
        index = block(ready, areas['D0'][1])
        rows = [unpack_from('<Q', index, i*88)[0] for i in range(8)]
        for i, addr in enumerate(rows):
            assert block(durable,addr) == block(mixed,addr)
            if i % 2:
                replace(partial,addr,block(ready,addr))
        disk.write_bytes(partial)
        del durable
        assert invoke('check-state',check=b'confirmed=0 current=8 ') == partial
        assert invoke('check-views',check=b'view_check side=target ipg=64 ') == partial
        assert invoke('check-actual',refusal=b'actual filesystem has incomplete batches')==partial
        damaged = damage(partial,0)
        disk.write_bytes(damaged)
        assert invoke('check-plan',check=b'verified=true') == damaged
        for action in ('check-state','resume','rollback'):
            assert invoke(action,refusal=b'untouched suffix mismatch at block 0 ') == damaged
        del damaged
        disk.write_bytes(partial)
        # Restart the unconfirmed batch, then interrupt its progress publication.
        single = invoke(pause=2)
        assert unpack_from('<Q',block(single,a),32) == (1,)
        assert block(single,b) == block(ready,b)
        assert all(block(single,n) == block(mixed,n) for n in rows)
        assert invoke('check-state',check=b'confirmed=8 current=8 ') == single
        damaged = damage(single,rows[1])
        disk.write_bytes(damaged)
        # No repair of the missing second progress record is allowed here.
        for action in ('check-state','resume','rollback'):
            assert invoke(action,refusal=b'confirmed prefix mismatch at block ') == damaged
        disk.write_bytes(single)
        del damaged,single
        # One repair, eight writes and both confirmations of the next batch.
        assert invoke(pause=4) == mixed
        # Finish all batches and interrupt cleanup after its first barrier.
        first = block(ready, areas['D0'][0])
        writes, _, batches = unpack_from('<QQQ',first,24)
        # Kill the process at the first VERIFIED slot. Recheck the
        # entire plan before repairing B, then publish COMMITTED one
        # slot per process. Compare every byte with the snapshot model.
        assert invoke('verify',check=b'direct_forward seq=7 progress=2 ') == experiment(
            experiment(ready,f'resume {batches}'),'verify 2')
        disk.write_bytes(mixed)
        before_last = invoke(pause=3*(batches - 3))
        assert before_last==experiment(ready,f'resume {batches-1}')
        applied = experiment(ready,f'resume {batches}')
        written = invoke('verify',pause=1)
        assert block(written,0)==block(applied,0) and written[B:]==before_last[B:]
        # Reopen with a durable W[0] and no corresponding progress.
        single_progress = invoke('verify',pause=2)
        expected = bytearray(applied)
        last_slot = b + (5+batches)%2
        replace(expected,last_slot,block(before_last,last_slot))
        assert single_progress==expected
        broken = damage(single_progress,0)
        disk.write_bytes(broken)
        assert invoke('verify',refusal=b'confirmed prefix mismatch')==broken
        disk.write_bytes(single_progress)
        assert invoke('verify',pause=1)==applied
        one_verified = invoke('verify',pause=1)
        del before_last,written,single_progress,broken,expected
        assert one_verified==experiment(applied,'verify 1')
        wrong = damage(one_verified,rows[0])
        disk.write_bytes(wrong)
        assert invoke(refusal=b'confirmed prefix mismatch')==wrong
        disk.write_bytes(one_verified)
        verified = invoke(pause=1)
        assert verified==experiment(applied,'verify 2')
        del applied,wrong,one_verified
        first_decision = invoke(pause=1)
        assert first_decision==experiment(verified,'finish 1')
        assert invoke('rollback',refusal=b'terminal decision prevents rollback')==first_decision
        assert invoke(pause=1)==experiment(verified,'finish 2')
        streams = areas['D0']+areas['D1']+areas['S']
        cleanup = invoke(pause=1)
        assert cleanup==experiment(verified,f'finish {2+min(256,len(streams))}')
        del first_decision,verified
        assert block(cleanup, areas['D0'][0]) == bytes(B)
        assert invoke('check-state',check=b'state_check skipped=no_active_index') == cleanup
        assert invoke('rollback', refusal=b'terminal decision prevents rollback') == cleanup
        maps = areas['map0']+areas['map1']

        def terminal_checks(image,phase,side):
            assert disk.read_bytes()==image
            mark = f'phase={phase} cleanup=1 side={side}'.encode()
            assert invoke('check-actual',check=mark)==image
            # At least one complete map is required until step 2.
            bad = damage(image,m0,m1)
            disk.write_bytes(bad)
            for action in ('check-actual','resume'):
                assert invoke(action,refusal=b'both copies damaged')==bad
            del bad
            disk.write_bytes(image)
            # Stop at the last stream page and at each new slot. A
            # restart while still at step one must repeat all erases.
            barriers = sum(1 for _ in erase_batches(streams))
            for slot in (0,1):
                assert invoke(pause=barriers+slot)==experiment(
                    image,f'finish {len(streams)+slot}')
            assert invoke(pause=1)==experiment(image,f'finish {len(streams)+2}')
            fixed = invoke(pause=len(maps))
            assert all(block(fixed,n)==bytes(B) for n in streams+maps)
            assert invoke('check-actual',check=b'journal=fixed journal_bytes=80 ')==fixed
            control, = unpack_from('<Q',block(ready,a),272)
            bad = damage(fixed,control)
            disk.write_bytes(bad)
            for action in ('check-actual','resume'):
                assert invoke(action,refusal=b'actual control mismatch')==bad
            del bad
            for at in (image,fixed):
                bad = damage(at,sample)
                disk.write_bytes(bad)
                for action in ('check-actual','resume'):
                    assert invoke(action,refusal=b'actual manifest mismatch')==bad
                del bad
            disk.write_bytes(fixed)
            for action in ('rollback','plan'):
                assert invoke(action,refusal=b'terminal decision prevents rollback or planning')==fixed
            return invoke(check=f'direct_cleanup phase={phase} '.encode())

        committed = terminal_checks(cleanup,6,'target')
        del cleanup
        assert committed == experiment(mixed, 'resume')
        inspect(committed, target, new)
        del committed

        # Independent branch. Corrupt an unconfirmed target as a torn-write
        # surrogate, then kill the rollback itself after its first header.
        disk.write_bytes(damage(partial, rows[1]))
        del partial
        undo = invoke('rollback', pause=1)
        assert unpack_from('<I', block(undo,a),16) == (5,)
        assert invoke('check-state',check=b'forward_min=0 forward_max=0 from_history=true') == undo
        assert invoke('check-views') == undo
        assert invoke('check-actual',refusal=b'actual filesystem has incomplete batches')==undo
        inspect(invoke(),original,old)
        # Stop just after the rollback decision is durable.
        back = experiment(undo,f'rollback {batches}')
        disk.write_bytes(back)
        assert invoke('check-actual',check=b'phase=5 cleanup=0 side=source')==back
        first_decision = invoke('rollback',pause=1)
        assert first_decision==experiment(back,'finish 1')
        assert invoke('rollback',refusal=b'terminal decision prevents rollback')==first_decision
        cleanup = invoke(pause=1)
        assert cleanup==experiment(back,'finish 2')
        del first_decision
        rolled = terminal_checks(cleanup,7,'source')
        del undo,back,cleanup
        inspect(rolled, original, old)
        del rolled

        # Interrupt after each map, then after the first odd slot. A fresh
        # start is legal only until the first valid header becomes visible.
        disk.write_bytes(original)
        one_map = invoke('start 64',pause=1)
        both_maps = invoke('start 64',pause=2)
        single = invoke('start 64',pause=3)
        hdr = block(single,a+1)
        assert hdr==seal(hdr) and hdr[:8]==b'E4GRJNL5'
        m0,m1,count = unpack_from('<3Q',hdr,112)
        assert count==1 and digest(block(one_map,m0))==hdr[176:208]
        assert block(one_map,m0)==block(both_maps,m1)
        for prior,later,n in ((original,one_map,m0),(one_map,both_maps,m1),(both_maps,single,a+1)):
            assert [i for i in range(V) if block(prior,i)!=block(later,i)]==[n]
        op = hdr[40:56]
        assert invoke('start 64',refusal=b'existing journal')==single
        # One repair followed by one CANCELLED slot. Restart can only
        # complete that decision and erase the journal.
        interrupted = invoke('cancel',pause=2)
        assert block(interrupted,b+1)==hdr
        assert unpack_from('<IIQQ',block(interrupted,a),16)==(8,1,2,0)
        assert invoke('plan',refusal=b'terminal decision prevents rollback')==interrupted
        inspect(invoke(check=b'cleaned phase=8'),original,old)
        del prior,later,one_map,both_maps,single,interrupted

        # Bootstrap from clean ext4, without feeding the process any counts or map.
        disk.write_bytes(original)
        converted = original
        for ipg in (64, 512):
            before = occupied(disk)
            cli = ['/tmp/target/release/ext4-group-analyze','--image',disk,'--write-map',f'--ipg={ipg}']
            run(*cli)
            assert disk.read_bytes()==converted
            initial = invoke(f'start {ipg}')
            public = sp.run(cli,capture_output=True)
            assert public.returncode and b'possible converter journal at block' in public.stderr
            assert disk.read_bytes()==initial
            header = block(initial, a+1)
            assert header == block(initial, b+1) == seal(header)
            assert unpack_from('<II',header,160) == ((512,64) if ipg == 64 else (64,512))
            op = header[40:56]
            assert invoke('check-actual',check=b'phase=1 cleanup=0 side=source')==initial
            # The first incomplete run has no published checkpoint.
            partial = invoke('plan', pause=1)
            assert block(partial,a) == block(initial,a) and block(partial,a+1) == header
            m, _, _, count = unpack_from('<4Q',header,112)
            runs = (unpack_from('<4Q', partial, m*B + 32*i) for i in range(count))
            page = next(start+2-off for stream,off,start,length in runs
                        if stream == 2 and off <= 2 < off+length)
            prefix = block(partial,page)
            assert prefix[:8] == b'E4GRPLN1'
            length, = unpack_from('<Q',prefix,64)
            del initial,partial
            # Complete S, its root and both headers. The next restart must
            # bypass projection and use this verified checkpoint.
            saved = invoke('plan', pause=(length+255)//256+3)
            assert block(saved,a) == block(saved,b) == seal(block(saved,a))
            assert unpack_from('<IIQQ',block(saved,a),16) == (1,0,2,1)
            assert invoke('check-actual',check=b'phase=1 cleanup=0 side=source')==saved
            del saved
            prepared = invoke('plan', check=b'planning resumed=1 projected=false')
            assert invoke('cancel',refusal=b'active decision requires resume or rollback')==prepared
            assert all(block(prepared, n) == block(converted,n) for n in before)
            assert invoke('check-views',check=f'view_check side=target ipg={ipg} '.encode()) == prepared
            del prepared
            invoke(pause=3)
            converted = invoke()
            assert unpack_from('<I',converted,1064) == (ipg,)
            assert b'Pass 5:' in run('e2fsck','-fn',disk)
            report = run('/tmp/target/release/ext4-group-analyze', '--image', disk,
                         '--verify-data=full', text=True)
            assert 'inventory=verified' in report and 'selected_blocks=15 ' in report
        print('journal v5: in-place file, clean ext4 -> 64 -> 512 with interrupted planning OK',
              flush=True)
        print('journal v5: in-place file, SIGKILL during publication, W, cleanup and rollback OK',
              flush=True)


def reverse_after_commit(data, contents, used):
    # Start from the just-cleaned 64-IPG snapshot, without rebuilding the source.
    start = experiment(data, 'start-bounded 512 1 0 8 1 4294967295 0', check='bootstrap_initial ')
    header = block(start, V//5 + 1)
    assert unpack_from('<II', header, 160) == (64, 512)
    assert unpack_from('<I', header, 2560) == (2,)
    ready = experiment(start, 'plan 30000', check='prepared seq=')
    del start
    mixed = experiment(ready, 'resume 1', check='snapshot phase=3 progress=1 ')
    del ready
    inspect(experiment(mixed, 'rollback'), data, used)
    restored = experiment(mixed, 'resume', check='cleaned phase=6')
    with TemporaryDirectory(dir='/tmp') as tmp:
        disk = Path(tmp)/'twice.img'
        disk.write_bytes(restored)
        disk.chmod(0o444)
        assert b'Pass 5:' in run('e2fsck', '-fn', disk)
        info = run('dumpe2fs', '-h', disk, text=True)
        assert re.search(r'^Inodes per group:\s+512$', info, re.M)
        assert re.search(r'^Free inodes:\s+3584$', info, re.M)
        for path, expected in contents.items():
            assert run('debugfs', '-R', 'cat ' + path, disk) == expected
        for path in ('/parent/child/grand/clip', '/parent/alias'):
            stat = run('debugfs', '-R', 'stat ' + path, disk)
            assert b'Inode: 30 ' in stat and b'Links: 2' in stat
        report = run('/tmp/target/release/ext4-group-analyze', '--image', disk,
                     '--verify-data=full', text=True)
        assert 'inventory=verified' in report and 'selected_blocks=15 ' in report
    print('journal v5: 512 -> 64 -> 512, second operation resumed and rolled back OK', flush=True)


def after_recovery(data, contents, ipg):
    # Use the bytes from the final fresh-process restart. No projection,
    # journal map or reference target is supplied to the next set of tools.
    with TemporaryDirectory(dir='/tmp') as tmp:
        lab = Path(tmp)
        disk = lab/'grown.img'
        disk.write_bytes(data)
        before = run('dumpe2fs', '-h', disk, text=True)
        uuid = re.search(r'^Filesystem UUID:\s+(\S+)$', before, re.M)[1]
        with disk.open('r+b') as f:
            f.truncate(288 << 20)
        run('resize2fs', disk)
        assert b'Pass 5:' in run('e2fsck', '-fn', disk)
        header = run('dumpe2fs', '-h', disk, text=True)
        for key, value in [('Filesystem UUID', uuid), ('Block count', 72*1024),
                           ('Inodes per group', ipg), ('Inode count', 72*ipg),
                           ('Free inodes', 72*ipg - 512)]:
            assert re.search(rf'^{key}:\s+{value}$', header, re.M), (key, value, header)

        def debug(command, write=False):
            args = ['debugfs', *(['-w'] if write else []), '-R', command, disk]
            p = sp.run(args, capture_output=True)
            # debugfs may exit successfully after a command error.
            assert p.returncode == 0 and len(p.stderr.splitlines()) == 1 and p.stderr.startswith(b'debugfs '), (command, p.stderr)
            return p.stdout

        new = lab/'new.data'
        new.write_bytes(b'post-recovery' * 1024)
        debug(f'write {new} /parent/new', write=True)
        disk.chmod(0o444)
        assert b'Pass 5:' in run('e2fsck', '-fn', disk)
        ino = int(re.search(rb'Inode: (\d+)', debug('stat /parent/new'))[1])
        if ipg == 64:
            # All 512 original positions were occupied at commit.
            assert ino > 512, ino
        clip = '/parent/child/grand/clip'
        for name, expected in {**contents, '/parent/alias': contents[clip],
                               '/parent/new': new.read_bytes()}.items():
            assert debug('cat ' + name) == expected, name
        for name in (clip, '/parent/alias'):
            info = debug('stat ' + name)
            assert (b'Inode: 30 ' if ipg == 64 else b'Inode: 516 ') in info and b'Links: 2' in info

        # Reopen with the public analyzer and plan the opposite direction.
        target = 512 if ipg == 64 else 64
        args = ['/tmp/target/release/ext4-group-analyze', '--image', disk,
                f'--ipg={target}', '--inode-policy=full', '--stats', '--memory-gib=16']
        peaks = {}
        for stage in ('build-tables', 'build-links', 'write-set', 'plan-journal'):
            p = sp.run([*args, '--'+stage], text=True, capture_output=True)
            assert p.returncode == 0, (stage, p.stderr[-1000:])
            peaks[stage] = int(re.search(r'peak_rss_kib=(\d+)', p.stderr)[1])
            for policy in ('hybrid', 'full'):
                assert f'policy={policy} used=513 ' in p.stdout, (stage, policy)
        assert 'journal_space=found ' in p.stdout and 'recommendation=selected ' in p.stdout
        print(f'journal v5: recovered IPG={ipg}, grown 8 -> 72 groups, new inode={ino}, '
              f'next IPG={target}, RSS KiB={peaks}', flush=True)

        if ipg == 64:
            # The next two operations use the grown file itself. Its second
            # primary GDT block is outside a 16-bit block address space.
            disk = disk.rename(lab/'live.img')
            disk.chmod(0o600)
            size = disk.stat().st_size
            inode = disk.stat().st_ino
            settings = dict(env, E4GR_TEST_VERIFY='3:0')
            settings.pop('E4GR_TEST_PAUSE', None)

            def execute(action, op='-'):
                settings.update(E4GR_TEST_ACCESS=access(op, length=size), E4GR_TEST_FILE_ACTION=action)
                return run(unit,'--exact','journal::v5::simulation::file_experiment','--ignored',
                           '--nocapture',cwd=lab,env=settings, text=True)

            for density in (512,64):
                assert 'bootstrap_initial ' in execute(f'start {density}')
                with disk.open('rb') as f:
                    f.seek((size//B//5 + 1)*B)
                    header = f.read(B)
                assert header == seal(header) and unpack_from('<I',header,2560) == (3,)
                op = header[40:56].hex()
                assert 'prepared seq=' in execute('plan',op)
                assert 'cleaned phase=6' in execute('resume',op)
                assert disk.stat().st_size == size and disk.stat().st_ino == inode
                assert b'Pass 5:' in run('e2fsck','-fn',disk)
                info = run('dumpe2fs', '-h', disk, text=True)
                for key, value in [('Filesystem UUID', uuid), ('Inodes per group',density),
                                   ('Inode count',72*density), ('Free inodes',72*density-513)]:
                    assert re.search(rf'^{key}:\s+{value}$',info,re.M),(key,value)
                for name, expected in {**contents, '/parent/alias':contents[clip],
                                       '/parent/new':new.read_bytes()}.items():
                    assert debug('cat ' + name) == expected
                stats = [debug('stat ' + name) for name in (clip,'/parent/alias')]
                assert all(b'Links: 2' in row for row in stats)
                assert len({re.search(rb'Inode: (\d+)',row)[1] for row in stats}) == 1
            print('journal v5: in-place file, 72 groups, second GDT, 64 -> 512 -> 64 OK',flush=True)


def content_tests(lab, lifecycle=False):
    path,contents = content_fixture(lab)
    args = ['--image', str(path), '--write-map','--inode-map','--journal-map',
            '--scratch-blocks=78','--ipg=64']
    run(unit,'--exact','sample::project','--ignored','--nocapture',
        cwd=lab,input='\n'.join(args)+'\n',env=env,text=True)
    original = path.read_bytes()
    target = bytearray(original)
    with (lab/(label+'.blocks')).open('rb') as f:
        while field:=f.read(8):
            replace(target,int.from_bytes(field,'little'),f.read(B))
    dest = lab/'projected.img'
    dest.write_bytes(target)
    run('e2fsck','-fn',dest)
    old,new = occupied(path),occupied(dest)

    def extents(image,name):
        return list(map(int,run('debugfs','-R','blocks '+name,image,text=True).split()))

    files = {}
    clip = '/parent/child/grand/clip'
    for name,value in contents.items():
        addresses = extents(path,name)
        assert addresses==extents(dest,name)
        if name!='/x15':
            files[addresses[0]]=set(addresses)
        for disk in (path,dest):
            out = lab/'extracted'
            run('debugfs','-R',f'dump {name} {out}',disk)
            assert out.read_bytes()==value
            out.unlink()
    for disk,ino in ((path,516),(dest,30)):
        for name in (clip,'/parent/alias'):
            info = run('debugfs','-R','stat '+name,disk,text=True)
            assert f'Inode: {ino} ' in info and 'Links: 2' in info
    blocks = set().union(*files.values())
    unwritten = set(extents(path,'/x15'))
    assert len(unwritten)==3 and len(blocks)==15 and len(files)==4
    assert (blocks|unwritten)<=old&new
    assert all(block(original,n)==block(target,n) for n in blocks|unwritten)
    public_arguments(path)

    modes = [(3,0)] if lifecycle else [(0,0),(1,6*B+111),(2,500000),(3,0)]
    for mode,arg in modes:
        initial,areas,_ = start_planning(original,verify=(mode,arg))
        a,b = areas['A'][0],areas['B'][0]
        op = block(initial,a+1)[40:56]
        selected = sampled(op,files,mode,arg)
        complete = sum(group<=selected for group in files.values())
        partial = sum(bool(group&selected) and not group<=selected for group in files.values())
        if mode==2:
            assert complete==2 and partial==0
        else:
            assert len(selected)=={0:0,1:6,3:15}[mode]
        coverage = (f'eligible_files=4 complete_files={complete} partial_files={partial} '
                    f'eligible_blocks=15 selected_blocks={len(selected)} selected_bytes={len(selected)*B}')
        at = experiment(initial,'plan 79',check=coverage)
        if selected:
            experiment(damage(at,min(selected)),'plan 157',failure='planning source mismatch')
        ready = experiment(at,'plan 157',check=coverage)
        del initial,at
        header = block(ready,a)
        assert header[2472:2488]==pack('<HB5xQ',1,mode,arg)
        roots = (content_root(original,op,mode,arg,old-blocks-unwritten,selected)
                 +content_root(target,op,mode,arg,new-blocks-unwritten,selected))
        assert header[2488:2552]==roots
        assert header[312:344]==parameter_hash(header,roots[:32])
        public_manifest(path,op,mode,arg,coverage,roots[:32],old-blocks-unwritten,selected)
        public_manifest(dest,op,mode,arg,coverage,roots[32:],new-blocks-unwritten,selected)
        for label2,pool,outcome in [('hit',selected,'mismatch'),('miss',blocks-selected,'match')]:
            if pool:
                damaged = lab/f'changed-{label2}-{mode}.img'
                damaged.write_bytes(damage(original,min(pool)))
                public_manifest(damaged,op,mode,arg,coverage,roots[:32],old-blocks-unwritten,selected,outcome)
                damaged.unlink()
        for stream in ('D0','D1'):
            assert block(ready,areas[stream][0])[104:168]==roots
        status = experiment(ready,'status')
        assert (int(status['verify_mode']),int(status['verify_arg']))==(mode,arg)
        for n in sorted(blocks):
            if n in selected:
                experiment(damage(ready,n),'resume 0',failure='manifest mismatch')
            else:
                experiment(damage(ready,n),'resume 0',check=coverage)
        # Raw bytes under an unwritten extent are not file contents.
        experiment(damage(ready,*unwritten),'resume 0',check=coverage)
        if mode==0:
            changed_name(ready,areas,lab,target,new-blocks-unwritten)
            # Valid destination set but wrong correspondence of objects.
            bad = bytearray(ready)
            for stream in ('D0','D1'):
                n = areas[stream][3]
                i,j = n*B+4,n*B+12
                bad[i:i+4],bad[j:j+4] = bad[j:j+4],bad[i:i+4]
            forged = bytearray(header)
            forged[208:240] = digest(b''.join(block(bad,n) for n in areas['D0'][:4]))
            for addr in (a,b):
                replace(bad,addr,seal(forged))
            experiment(bad,'resume 0',failure='object or reference mismatch')
            del bad
        if mode==3:
            # Padding after EOF in the 73-byte file is still hashed.
            pad = bytearray(ready)
            pad[(extents(path,'/x13')[0]+1)*B-1] ^= 1
            experiment(pad,'resume 0',failure='manifest mismatch')
            del pad
        mixed = experiment(ready,'resume 2',check=coverage)
        projected_manifests(mixed,op,roots,mode)
        if mode == 3:
            file_restarts(ready, mixed, op, areas, original, old, target, new, min(selected), min(unwritten))
        adopted,auth = move(mixed,7,'image:sample',B,'adopt-copy')
        if mode==3:
            downgraded = bytearray(adopted)
            for addr in (a,b):
                slot = block(downgraded,addr)
                slot[2474] = 0
                replace(downgraded,addr,seal(slot))
            experiment(downgraded,'status',failure='invalid transition')
            del downgraded
        applied = experiment(adopted,'resume 6',auth=auth,check=coverage)
        verified = experiment(applied,'verify 2',auth=auth,check=coverage)
        del applied,adopted
        if selected:
            experiment(damage(verified,min(selected)),'resume',auth=auth,failure='manifest mismatch')
        # 2 slots + 230 body + 2 slots + both maps, no plan remains.
        terminal = experiment(verified,'finish 236',auth=auth)
        if selected:
            experiment(damage(terminal,max(selected)),'resume',auth=auth,failure='actual manifest mismatch')
        actual=experiment(terminal,'resume',auth=auth,check=coverage)
        inspect(actual,target,new)
        assert owner_restart(terminal,coverage,auth)==actual
        if mode == 3:
            reverse_after_commit(actual, contents, new)
            after_recovery(actual, contents, 64)
        del actual
        del terminal,verified
        rolled = experiment(mixed,'rollback 8')
        terminal = experiment(rolled,'finish 236')
        if selected:
            experiment(damage(terminal,min(selected)),'resume',failure='actual manifest mismatch')
        actual=experiment(terminal,'resume',check=coverage)
        inspect(actual,original,old)
        assert owner_restart(terminal,coverage)==actual
        if mode == 3:
            after_recovery(actual, contents, 512)
        del actual
        del ready,mixed,rolled,terminal
        print(f'journal v5: data mode={mode} eligible=15 selected={len(selected)} '
              f'complete_files={complete} partial_files={partial}, 15 mutations, both roots and cleanup OK')
    assert path.read_bytes()==original
    assert dest.read_bytes()==target


if __name__ == '__main__':
    if sys.argv[1:] == ['lifecycle']:
        with TemporaryDirectory(dir='/tmp') as tmp:
            content_tests(Path(tmp), lifecycle=True)
        sys.exit(0)

    bounded_cases()
    fixed_cases()
    merge_points()
    restart_inputs()
    recipe_cases()

    with TemporaryDirectory(dir='/tmp') as tmp:
        exercise(Path(tmp))

    with TemporaryDirectory(dir='/tmp') as tmp:
        changed_extent(Path(tmp))

    with TemporaryDirectory(dir='/tmp') as tmp:
        content_tests(Path(tmp))
