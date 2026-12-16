# SPDX-License-Identifier: GPL-2.0-only
"""Independent v5 journals on sparse files and a pair of real ext4 images."""
from hashlib import sha256
import errno
import os
from pathlib import Path
import resource
import runpy
from struct import pack, pack_into, unpack_from
import subprocess as sp
from tempfile import TemporaryDirectory

assert __debug__ and Path.cwd() == Path('/tmp')
fixture = runpy.run_path(Path(__file__).with_name('journal-replay.py'))
B, STEP = 4096, 1 << 18
OP = bytes(range(16))
CONTROL = b'control!' * (B//8)


def sealed(data):
    return data[:-32] + sha256(data[:-32]).digest()


def header(blocks, slots, base):
    # Only the header and control page are present. No dependency can be
    # inferred from a successful header search, including the map itself.
    h = bytearray(B)
    pack_into('<8sHHIIIQQ16s16s',h,0,b'E4GRJNL5',5,B,0,1,0,1,0,OP,b'U'*16)
    pack_into('<11Q4I',h,72,0,blocks*B,blocks,*slots,base+12,base+13,1,3,0,0,512,64,1,256)
    h[176:208] = sha256(b'map').digest()
    pack_into('<Q32s32sQI',h,272,base+231,sha256(CONTROL).digest(),sha256(b'params').digest(),base+80,8)
    pack_into('<HHIQ16s',h,2408,0,3,0,1,OP)
    pack_into('<H',h,2472,1)
    pack_into('<8s6I3Q',h,2552,b'E4GRPAR5',3,1,3,1,3,8,0,0,0)
    pack_into('<8I2Q',h,2608,8,200000,1000,1,0,0,0,0,base+400,base+600)
    return sealed(h)


def check_maps(record, base, slots, put, run, negatives):
    # 4096 one-block data rows interleaved by physical address, then three
    # scratch rows. The two grid positions split a 1 GiB window into thirds
    # of unequal size. No stream includes any of the four grid blocks.
    rows = [(s,i,base+2048+2*i+s,1) for s in range(2) for i in range(2048)]
    rows.extend([(2,0,base+12000,38000), (2,38000,base+54000,154000),
                 (2,192000,base+211000,8002)])
    pages = (len(rows)+127)//128
    assert (len(rows),pages) == (4099,33)
    raw = bytearray(pages*B)
    for i,row in enumerate(rows):
        pack_into('<4Q',raw,i*32,*row)
    m0, m1, spare = base+12, base+110, base+80
    h = bytearray(record)
    pack_into('<4Q',h,112,m0,m1,pages,len(rows))

    def publish(header, parity=1):
        for slot in slots:
            put(slot+parity,sealed(header))

    def install(data):
        for addr in (m0,m1):
            for i in range(pages):
                put(addr+i,data[i*B:(i+1)*B])
        h[176:208] = sha256(data).digest()
        publish(h)

    def inspect(*tokens, **opts):
        run(*tokens,action='check-map',**opts)

    install(raw)
    summary = 'map_check pages=33 rows=4099 copies=2 selected=0 missing=0 '
    inspect(summary+'d0=2048 d1=2048 scratch=200002 passes=2 interval_bytes=65536',
            'deep_check=not_run')
    print(f'maps at {m0},{m1} pages=33 rows=4099 passes=2 OK',flush=True)
    if not negatives:
        return
    run('index_check skipped=no_active_index',action='check-index')
    # PLANNING has an actual source to check before attempting a mirror.
    # These map-only sparse files have no ext4 superblock.
    for action in ('check-actual','resume','rollback'):
        run(summary,action=action,error='invalid ext4 magic')
    # Each page is available somewhere, but neither entire copy is good.
    put(m0+32,bytes(B))
    inspect('warning=hash_mismatch kind=map copy=0','copies=1 selected=1 ')
    put(m1,bytes(B))
    inspect(error='both copies damaged')
    run(action='resume',error='both copies damaged')
    run(action='rollback',error='both copies damaged')
    run('status op=', 'deep_check=not_run')
    put(m0+32,raw[-B:])
    inspect('warning=hash_mismatch kind=map copy=1','copies=1 selected=0 ')
    # Both map copies and the header digest agree on each malformed table.
    for offset, value, reason in (
        (4096*32+16,base+6143,'journal overlap'),  # straddles heap boundary
        (4097*32+16,base+50000,'stream on search grid'),
        (4098*32+24,8001,'bootstrap stream capacities'),
        (4098*32+8,192001,'map order'),
        (128*32+16,base+410,'journal in exclusion'),
        (127*32+16,m1+32,'journal overlap'),
        (len(rows)*32,1,'map padding'),
    ):
        bad = raw.copy()
        pack_into('<Q',bad,offset,value)
        install(bad)
        inspect(error=reason)
    install(raw)
    # Two relocations of the same page. Only the latest spare is usable.
    moved = h.copy()
    pack_into('<Q',moved,24,3)
    pack_into('<I2Q',moved,356,2,m0+32,m0+32)
    put(m0+32,bytes(B))
    put(spare+1,raw[-B:])
    publish(moved)
    inspect(summary)
    put(spare+1,bytes(B))
    put(spare,raw[-B:])
    inspect('copies=1 selected=1 ')
    # CANCELLED still needs the map in step 1. Step 2 tolerates its erasure.
    put(m1,bytes(B))
    ending = h.copy()
    pack_into('<IIQ',ending,16,8,1,2)
    publish(h)
    publish(ending,0)
    inspect(error='both copies damaged')
    pack_into('<IIQ',ending,16,8,2,3)
    publish(ending)
    inspect('map_check skipped=cleanup_step_2', 'cleanup=2 ')
    run('state_check skipped=no_active_index',action='check-state')
    run('index_check skipped=no_active_index',action='check-index')
    print('maps: independent copies, overlap, exclusions, spare and cleanup OK',flush=True)


def check_state(h, slots, target, n, batches, put, run, content, negatives):
    # W consists of n-1 consecutive targets and block zero in its own
    # final batch. Only the first and last targets have old images.
    def slot(phase,progress,seq):
        current = h.copy()
        pack_into('<IIQQ',current,16,phase,0,seq,progress)
        return sealed(current)

    def publish(phase,progress,seq,previous=None):
        for a in slots:
            put(a+seq%2,slot(phase,progress,seq))
            put(a+1-seq%2,previous or bytes(B))

    def inspect(*tokens, **opts):
        run(*tokens,action='check-state',**opts)

    first, last = content(0,True), content(n-1,True)
    put(target,first)
    put(0,last)
    inspect('phase=2 progress=0 targets=8200 confirmed=0 current=0 remaining=8200',
            'consistent=true','deep_check=not_run')
    for i in range(8):
        put(target+i,content(i,False))
    torn = content(8,False)[:512] + bytes([0x5a])*(B-512)
    put(target+8,torn)
    publish(3,1,6)
    inspect('phase=3 progress=1 targets=8200 confirmed=8 current=8 remaining=8184')
    # Independent byte oracle in address order. Block zero comes first.
    # Free source targets retain current bytes, including the torn write.
    control, = unpack_from('<Q',h,272)
    expected = []
    for name in ('source','target'):
        d = sha256()
        for j in range(n):
            i = (j-1)%n
            d.update(pack('<Q',0 if j==0 else target+i))
            if name == 'target':
                data = content(i,False)
            elif i in (0,n-1):
                data = content(i,True)
            elif i < 8:
                data = content(i,False)
            else:
                data = torn if i==8 else bytes(B)
            d.update(data)
        d.update(pack('<Q',control)+CONTROL)
        expected.append(f'overlay_digest side={name} hash={d.hexdigest()}')
    run('overlay_check targets=8200 protected=2 bytes=393696 ',*expected,action='check-overlay')
    print(f'state and both projections: interrupted apply, first W={target}, final W=0 OK',flush=True)
    if not negatives:
        return
    # A bad byte in the previous batch or in a protected future block
    # must stop even a requested rollback. The stored plan is still intact.
    for a,restore,why in [(target+7,content(7,False),'confirmed prefix mismatch'),
                          (0,last,'untouched suffix mismatch')]:
        put(a,torn)
        run('payload_check redo=',action='check-plan')
        for action in ('check-state','resume','rollback'):
            run(action=action,error=f'{why} at block {a} ')
        put(a,restore)

    # With no predecessor a forward boundary of 0 or 1 fits the tail.
    # An observed transition from APPLYING(2) excludes both candidates.
    publish(5,0,8)
    inspect('forward_min=0 forward_max=1 from_history=false')
    publish(5,0,8,slot(3,2,7))
    inspect(error=f'impossible rollback suffix at block {target+8} ')
    for i in range(8,16):
        put(target+i,content(i,False))
    inspect('forward_min=2 forward_max=2 from_history=true')
    put(target,first)
    # One of the two seq=7 slots survives publication of seq=9.
    put(slots[0]+1,slot(5,1,9))
    put(target+8,torn)
    inspect('confirmed=8 current=8 remaining=8184 forward_min=2 forward_max=2 from_history=true')
    put(target,torn)
    inspect(error=f'confirmed prefix mismatch at block {target} ')
    put(target,first)
    # Two incompatible forward boundaries, even without any history.
    publish(5,1,9)
    put(0,torn)
    inspect(error='impossible rollback suffix at block 0 ')
    put(0,last)
    inspect('forward_min=0 forward_max=2 from_history=false')

    # Torn primary superblock is allowed only while its batch is in flight.
    for i in range(n-1):
        put(target+i,content(i,False))
    put(0,torn)
    publish(3,batches-1,batches+4)
    inspect('confirmed=8199 current=1 remaining=0')
    publish(3,batches,batches+5)
    inspect(error='confirmed prefix mismatch at block 0 ')
    publish(4,0,batches+6)
    inspect(error='confirmed prefix mismatch at block 0 ')
    put(0,content(n-1,False))
    inspect('confirmed=8200 current=0 remaining=0')
    publish(5,0,batches+7,slot(4,0,batches+6))
    inspect('forward_min=1026 forward_max=1026 from_history=true')
    put(0,last)
    inspect(error='impossible rollback suffix at block 0 ')
    publish(5,batches,2*batches+7)
    inspect(error=f'confirmed prefix mismatch at block {target} ')
    put(target,first)
    inspect('confirmed=8200 current=0 remaining=0')
    publish(2,0,4)
    print('state: prefix, interrupted batch, rollback history and final superblock OK',flush=True)


def check_index(record, base, slots, put, run, negatives):
    # The index pages alternate D0 and D1 physically, including pages on
    # opposite sides of map row 128. Initially no payload is present.
    n, undo, pairs = 8200, 2, 16385
    batches = (n-1+7)//8+1
    pair_page = 1+(n+45)//46
    pages = pair_page+(pairs+511)//512
    assert pages == 213
    h = bytearray(record)
    rows = []
    def addr(s, j):
        assert 0 <= j < 10848
        if j >= 2048:
            return base+7000+9000*s+(j-2048)
        return base+2048+2*j+s
    for s in (0,1):
        rows.extend((s,i,addr(s,i),1) for i in range(2048))
        rows.append((s,2048,base+7000+9000*s,8800))
    rows.extend([(2,0,base+27000,23000), (2,23000,base+54000,154000),
                 (2,177000,base+211000,23002)])
    raw = bytearray(33*B)
    for i,row in enumerate(rows):
        pack_into('<4Q',raw,i*32,*row)
    m0, m1, spare = base+12, base+110, base+80
    for a in (m0,m1):
        for j in range(33):
            put(a+j,raw[j*B:(j+1)*B])
    pack_into('<IIQ',h,16,2,0,4)
    pack_into('<6Q',h,112,m0,m1,33,len(rows),0,pages)
    h[176:208] = sha256(raw).digest()
    h[2488:2552] = sha256(b'source').digest()+sha256(b'target').digest()
    pack_into('<3Q',h,2584,n,undo,pairs)
    h[312:344] = fixture['parameter_hash'](h,h[2488:2520])
    index = bytearray(pages*B)
    pack_into('<8s16s6Q',index,0,b'E4GRPLN1',OP,n,undo,batches,pairs,pages,pages+n+undo)
    index[72:200] = h[312:344]+h[2488:2552]+h[176:208]
    def offset(i):
        return (1+i//46)*B+88*(i%46)
    target = base+238000
    for i in range(n):
        a, batch = (target+i,i//8) if i < n-1 else (0,batches-1)
        old = i in (0,n-1)
        pack_into('<QQII32s32s',index,offset(i),a,batch,old,0,b'N'*32,b'O'*32 if old else bytes(32))
    for i in range(pairs):
        pack_into('<II',index,pair_page*B+8*i,11+i,11+(i+1)%pairs)

    def publish(header, parity=0):
        for a in slots:
            put(a+1-parity,bytes(B))
            put(a+parity,sealed(header))

    def install(data):
        for j in range(pages):
            for s in (0,1):
                put(addr(s,j),data[j*B:(j+1)*B])
        h[208:240] = sha256(data).digest()
        publish(h)

    def inspect(*tokens, **opts):
        run(*tokens,action='check-index',**opts)

    install(index)
    summary = 'index_check pages=213 copies=2 selected=0 missing=0 '
    inspect(summary+'redo=8200 undo=2 pairs=16385 pair_passes=1 payload_check=not_run',
            'target_validation rows=8200 passes=1 address_bytes=65600 map_copy=0 '
            'destination_bytes=65540 structural_passes=1')
    print(f'index at {addr(0,0)},{addr(1,0)} pages=213 targets=8200 pairs=16385 OK',flush=True)
    def payloads():
        # Each page contains its descriptor ordinal and side. The old
        # pages correspond only to the first and last of the 8200 targets.
        if negatives:
            install(index)
            run(action='check-plan',error='both copies damaged')
        def content(row, old):
            return pack('<QQ',row,old)+bytes(B-24)+pack('<Q',~row & (2**64-1))
        for j in range(n+undo):
            old = j >= n
            i = (0,n-1)[j-n] if old else j
            data = content(i,old)
            pos = offset(i)+(56 if old else 24)
            index[pos:pos+32] = sha256(data).digest()
            for s in (0,1):
                put(addr(s,pages+j),data)
        install(index)
        ok = 'payload_check redo=8200 undo=2 degraded_redo=0 degraded_undo=0 missing=0 verified=true'
        run(ok,'deep_check=not_run',action='check-plan')
        print(f'payload redo=8200 undo=2 two copies through {addr(1,pages+n+undo-1)} OK',flush=True)
        check_state(h,slots,target,n,batches,put,run,content,negatives)
        if not negatives:
            return
        for action in ('resume','rollback'):
            run(ok,action=action,error='invalid ext4 magic')
        # One damaged block in each stream, independently of the map and
        # index choices. The second undo entry is far from its descriptor.
        last = pages+n+undo-1
        put(m0,bytes(B))
        put(addr(1,0),bytes(B))
        put(addr(0,2048),bytes(B))
        put(addr(1,last),bytes(B))
        run('map_check pages=33 rows=4101 copies=1 selected=1',
            'index_check pages=213 copies=1 selected=0',
            'warning=hash_mismatch kind=redo copy=0 logical=2048',
            f'warning=hash_mismatch kind=undo copy=1 logical={last}',
            'degraded_redo=1 degraded_undo=1 missing=0 verified=true',action='check-plan')
        for s,logical,kind,data in [(1,2048,'redo',content(2048-pages,False)),
                                    (0,last,'undo',content(n-1,True))]:
            put(addr(s,logical),bytes(B))
            run('payload_check=not_run',action='check-index')
            for action in ('check-plan','resume','rollback'):
                run(f'warning=hash_mismatch kind={kind} copy={s} logical={logical} ',
                    action=action,error='both copies damaged')
            put(addr(s,logical),data)
        put(m0,raw[:B])
        put(addr(1,0),index[:B])
        put(addr(0,2048),content(2048-pages,False))
        put(addr(1,last),content(n-1,True))
        # Make the two copies agree on the wrong page. Comparing them
        # with one another cannot replace checking the index hash.
        for logical in (pages,pages+1,2047,2048,pages+n-1,pages+n,last):
            for s in (0,1):
                put(addr(s,logical),content(123456,False))
            run(action='check-plan',error='both copies damaged')
            old = logical >= pages+n
            i = (0,n-1)[logical-pages-n] if old else logical-pages
            for s in (0,1):
                put(addr(s,logical),content(i,old))
        # The latest spare replaces D1's last undo page. A readable old
        # spare or an unused tail page cannot rescue a missing active one.
        moved = h.copy()
        pack_into('<Q',moved,24,6)
        pack_into('<I2Q',moved,356,2,addr(1,last),addr(1,last))
        put(addr(1,last),bytes(B))
        put(spare,bytes(B))
        put(spare+1,content(n-1,True))
        put(addr(1,last+1),content(n-1,True))
        publish(moved)
        run(ok,action='check-plan')
        put(addr(0,last),bytes(B))
        run('degraded_undo=1','overlay_digest side=source','overlay_digest side=target',action='check-overlay')
        put(spare,content(n-1,True))
        put(spare+1,bytes(B))
        put(addr(0,last),bytes(B))
        run(action='check-plan',error='both copies damaged')
        print('payload: independent peers, run boundaries, wrong bytes and latest spare OK',flush=True)

    if not negatives:
        return payloads()
    # Validate the length and parameter seal even before following D0/D1.
    for off, value, reason in ((152,pages+1,'index length'), (312,0,'planning parameter mismatch')):
        bad = h.copy()
        pack_into('<Q',bad,off,value)
        publish(bad)
        inspect(error=reason)
    publish(h)
    # Select map 1 and index 0. Damage different pages in the two index
    # copies, including the last page containing just one pair.
    put(m0,bytes(B))
    put(addr(1,pages-1),bytes(B))
    inspect('map_check pages=33 rows=4101 copies=1 selected=1',
            'index_check pages=213 copies=1 selected=0','warning=hash_mismatch kind=index copy=1')
    put(addr(0,1),bytes(B))
    inspect(error='both copies damaged')
    run('map_check ',action='check-map')
    for action in ('resume','rollback'):
        run(action=action,error='both copies damaged')
    put(addr(1,pages-1),index[-B:])
    inspect('index_check pages=213 copies=1 selected=1')
    put(m0,raw[:B])
    # A valid hash on each modified copy must not conceal a structural error.
    for pos, fmt, value, reason in (
        (8,'Q',1,'noncanonical plan index'),
        (24,'Q',2**64-1,'plan bounds'),
        (104,'Q',0,'noncanonical plan index'),
        (offset(8192),'Q',target,'invalid plan target'),
        (offset(0),'Q',base+15799,'invalid plan target'),  # unused tail of D0
        (offset(0),'Q',base+410,'invalid plan target'),
        (offset(0),'Q',spare,'invalid plan target'),
        (offset(46)+8,'Q',0,'invalid plan target'),
        (offset(46)+16,'I',2,'noncanonical plan index'),
        (offset(46)+16,'I',1,'undo count'),
        (offset(45)+88,'Q',1,'noncanonical plan index'),
        (pair_page*B+512*8,'I',522,'invalid inode pair'),
        (pair_page*B+16384*8+4,'I',12,'invalid inode pair'),
        (len(index)-1,'B',1,'noncanonical plan index'),
    ):
        bad = index.copy()
        pack_into('<'+fmt,bad,pos,value)
        install(bad)
        inspect(error=reason)
    install(index)
    # A previously relocated page is accessed through the latest spare.
    moved = h.copy()
    pack_into('<Q',moved,24,6)
    pack_into('<I2Q',moved,356,2,addr(0,128),addr(0,128))
    put(addr(0,128),bytes(B))
    put(spare+1,index[128*B:129*B])
    publish(moved)
    inspect(summary)
    put(spare+1,bytes(B))
    put(spare,index[128*B:129*B])
    inspect('index_check pages=213 copies=1 selected=1')
    put(addr(1,0),bytes(B))
    # After COMMITTED the index may be gone while the map is still required.
    ending = h.copy()
    pack_into('<IIQ',ending,16,6,1,batches+7)
    publish(ending,(batches+7)%2)
    inspect('map_check pages=33','index_check skipped=no_active_index')
    run('payload_check skipped=no_active_index',action='check-plan')
    run('state_check skipped=no_active_index',action='check-state')
    print('index: independent peers, rehashed corruptions, relocations and cleanup OK',flush=True)
    payloads()


def root_of(image, seed=OP.hex()):
    report = fixture['run']('/tmp/target/release/ext4-group-analyze','--image',image,
                            '--verify-data=metadata','--manifest-seed',seed,text=True)
    line, = [s for s in report.splitlines() if s.startswith('manifest=')]
    return bytes.fromhex(dict(kv.split('=',1) for kv in line.split())['root'])


def pages(image, addresses):
    with image.open('rb') as f:
        return {a: os.pread(f.fileno(),B,a*B) for a in addresses}


def check_start(path,slots,put,run,ipgs,occupied):
    # Real start, without a preinstalled map. Check every range against
    # dumpe2fs, and build the two expected map pages from the analyzer.
    action = f'start {ipgs[1]}'
    def reservation(target,policy):
        head, _, *rows = fixture['run']('/tmp/target/release/ext4-group-analyze',
            '--image',path,f'--ipg={target}',f'--inode-policy={policy}','--map-memory-mib=1',
            '--bootstrap-journal=auto',text=True).splitlines()
        def parse(row):
            return dict(kv.split('=',1) for kv in row.split()[1:])
        return fixture['reservation_fields'](parse(head),list(map(parse,rows)))
    fields,areas,ranges = reservation(ipgs[1],'hybrid')
    journal = set().union(*areas.values())
    assert journal.isdisjoint(occupied) and fields[0] in occupied
    assert all(areas[k]==[a,a+1] for k,a in zip(('A','B'),slots))
    original = pages(path,occupied)
    original_j = pages(path,journal)
    if path.stat().st_size==STEP*B:
        # These 1 GiB files have stable_inodes. Even a standalone full
        # request must fail before any reservation is written.
        for request in ('start full', f'start {ipgs[1]} full'):
            run(action=request,op='-',error='stable_inodes forbids full reorganization')
        assert pages(path,occupied)==original and pages(path,journal)==original_j
    # A sealed but unmarked neighbour must not become a conflicting
    # generation after publication of the first odd slot.
    put(slots[0],sealed(bytes(B)))
    run(action=action,op='-',error='conflicting initial slot')
    put(slots[0],original_j[slots[0]])
    run('bootstrap_initial ', 'started op=', 'seq=1 direct=true', action=action,op='-')
    header,peer = (pages(path,[a+1])[a+1] for a in slots)
    assert header==peer==sealed(header) and header[2552:2560]==b'E4GRPAR5'
    assert unpack_from('<IIQQ',header,16)==(1,0,1,0)
    assert unpack_from('<2I',header,160)==ipgs and header[2584:2608]==bytes(24)
    assert unpack_from('<Q',header,272)[0]==fields[0]
    assert header[280:312]==sha256(original[fields[0]]).digest()
    raw = b''.join(pack('<4Q',*r) for r in ranges).ljust(len(areas['map0'])*B,b'\0')
    assert unpack_from('<4Q',header,112)==(fields[1],fields[2],len(raw)//B,len(ranges))
    assert sha256(raw).digest()==header[176:208]
    expected_j = original_j.copy()
    for k in ('map0','map1'):
        for i,addr in enumerate(areas[k]):
            expected_j[addr]=raw[i*B:(i+1)*B]
    for a in slots:
        expected_j[a+1]=header
    assert pages(path,journal)==expected_j and pages(path,occupied)==original
    seed = header[40:56].hex()
    run('state=initial direct=true',action='check-planning',op=seed)
    run(action=action,op='-',error='existing journal')
    run(action='cancel',op=seed,cid='ab'*16,error='stale command ID')
    put(fields[0],fixture['damage'](original[fields[0]],0))
    run(action='cancel',op=seed,error='actual control mismatch')
    put(fields[0],original[fields[0]])
    run('cancel reason=requested','cleaned phase=8 ',action='cancel',op=seed,clean=True)
    assert pages(path,occupied)==original
    assert all(b==bytes(B) for b in pages(path,journal).values())
    assert header[312:344]==fixture['parameter_hash'](header,root_of(path,seed))
    fixture['run']('e2fsck','-fn',path)
    # Fresh operation. The whole volume is much larger than RLIMIT_AS.
    run('started op=', action=action,op='-')
    start = pages(path,[slots[0]+1])[slots[0]+1]
    seed = start[40:56].hex()
    run('projection_input=descriptor','direct_scratch pages=', 'planning resumed=0 projected=true direct=true',
        'prepared seq=',action='plan',op=seed,planned=True)
    assert pages(path,occupied)==original
    heads = pages(path,[a+i for a in slots for i in (0,1)])
    prepared = [b for b in heads.values() if unpack_from('<I',b,16)[0]==2]
    assert len(prepared)==2 and prepared[0]==prepared[1]==sealed(prepared[0])
    used,undo,pairs = unpack_from('<3Q',prepared[0],2584)
    assert used>=undo>0 and not pairs
    length = 1+(used+45)//46+used+undo
    def stream(which,off):
        addresses = areas[which][off:off+length]
        assert len(addresses)==length
        return b''.join(pages(path,addresses).values())
    data = stream('S',2)
    assert data==stream('D0',0)==stream('D1',0)
    assert sha256(data[:(1+(used+45)//46)*B]).digest()==prepared[0][208:240]
    run('object_check occupied=11 ',action='check-objects',op=seed)
    run('paused VERIFIED ',action='verify',op=seed,paused=True)
    assert unpack_from('<I',pages(path,[0])[0],1064)==(ipgs[1],)
    # Independently decode every descriptor and compare the applied image
    # with the redo pages and undo bytes with the original filesystem.
    cursor = 1+(used+45)//46
    saved = cursor+used
    targets = set()
    for i in range(used):
        off = B*(1+i//46)+(i%46)*88
        addr,_,protected = unpack_from('<QQI',data,off)
        assert addr not in targets and addr not in journal and protected==(addr in occupied)
        targets.add(addr)
        redo = data[(cursor+i)*B:(cursor+i+1)*B]
        assert pages(path,[addr])[addr]==redo and sha256(redo).digest()==data[off+24:off+56]
        if protected:
            assert data[saved*B:(saved+1)*B]==original[addr]
            assert sha256(original[addr]).digest()==data[off+56:off+88]
            saved += 1
    assert saved==length and addr==0
    run('cleaned phase=7 ',action='rollback',op=seed,clean=True)
    assert pages(path,occupied)==original
    assert all(b==bytes(B) for b in pages(path,journal).values())
    fixture['run']('e2fsck','-fn',path)
    if path.stat().st_size==2*STEP*B:
        # Run full on the committed hybrid result. Among the first
        # eleven inode numbers only /lost+found is eligible to move.
        for src,target,policy in ((*ipgs,'hybrid'),(*reversed(ipgs),'full')):
            _,current,_ = reservation(target,policy)
            request = f'start {target} {policy}'
            run(f'ipg={target} strategy=anchor policy={policy}',action=request,op='-')
            a = current['A']
            start = pages(path,[a[1]])[a[1]]
            assert unpack_from('<II',start,160)==(src,target)
            seed = start[40:56].hex()
            run('prepared seq=',action='plan',op=seed,planned=True)
            latest, = [b for b in pages(path,a).values() if unpack_from('<I',b,16)[0]==2]
            assert unpack_from('<I',latest,12)==(4 if policy=='full' else 0,)
            writes,_,pairs = unpack_from('<3Q',latest,2584)
            assert pairs==int(policy=='full'),pairs
            dest = 11
            if pairs:
                page = 1+(writes+45)//46
                left,right = (pages(path,[current[k][page]])[current[k][page]] for k in ('D0','D1'))
                old,dest = unpack_from('<II',left)
                assert left==right and old==11 and dest>11 and not any(left[8:])
            run('direct_forward seq=4 progress=0 ', 'from_phase=2', 'direct_decision phase=4 ',
                action='resume',op=seed,clean=True)
            assert unpack_from('<I',pages(path,[0])[0],1064)==(target,)
            assert all(b==bytes(B) for b in pages(path,set().union(*current.values())).values())
            fixture['run']('e2fsck','-fn',path)
            assert root_of(path,seed)==latest[2520:2552]
            info = fixture['run']('debugfs','-R','stat /lost+found',path)
            assert f'Inode: {dest} '.encode() in info,info
            print(f'2 GiB ext4 {src} -> {target} {policy}: lost+found={dest}, commit and cleanup OK',flush=True)
    print(f'{path.stat().st_size//(STEP*B)} GiB ext4 {ipgs}: direct start, {len(journal)} reserved, cancel, fresh plan, verify, rollback OK',flush=True)

def ext4_views(path, slots, put, run, ipgs):
    # Both projections must describe the same objects. Build a sparse twin
    # from the wide image, retaining the first four blocks of each table.
    # Only the eleven reserved/initial slots in group 0 are occupied.
    other = path.with_name('target.img')
    images = (path,other)
    wide,narrow = (images[ipgs.index(p)] for p in (512,64))
    for image in images:
        with image.open('ab') as f:
            f.truncate(STEP*B)
    fixture['run']('mkfs.ext4','-q','-b','4096','-I','256','-g','32768',
                   '-N','4096','-U','55555555-5555-5555-5555-555555555555',
                   '-O','meta_bg,^resize_inode,^orphan_file,^metadata_csum_seed,stable_inodes',
                   '-J','size=4',wide)
    with wide.open('rb') as src, narrow.open('r+b') as dst:
        for addr in sorted(fixture['occupied'](wide,STEP)):
            assert os.pwrite(dst.fileno(),os.pread(src.fileno(),B,addr*B),addr*B)==B
    fixture['run']('debugfs','-w','-f','-',narrow,text=True,
                   input='set_super_value inodes_per_group 64\nset_super_value inodes_count 512\n'
                         'set_super_value free_inodes_count 501\n')
    # Repair only this disposable fixture's counters, padding and free maps.
    fixed = sp.run(['e2fsck','-fy',narrow],capture_output=True)
    assert fixed.returncode==1, fixed

    roots, used = [], []
    for image,ipg in zip(images,ipgs):
        # Group 6 holds the test journal. Its bitmap and inode table are
        # stored in group 0. Stale ones in BLOCK_UNINIT must not allocate J.
        with image.open('r+b') as fs:
            desc = os.pread(fs.fileno(),64,B+6*64)
            bitmap,imap,table = unpack_from('<III',desc)
            assert unpack_from('<H',desc,18)[0]&3==3 and max(bitmap,imap,table) < 32768
            # Different stale inode bytes must still give the same empty group.
            if ipg==512:
                assert os.pwrite(fs.fileno(),bytes([255])*B,imap*B)==B
            assert os.pwrite(fs.fileno(),b'\xff'*B,bitmap*B)==B
        fixture['run']('e2fsck','-fn',image)
        roots.append(root_of(image))
        used.append(fixture['occupied'](image,STEP))

    before, after = (pages(p,used[1]) for p in (path,other))
    targets = sorted(a for a in after if a and before[a]!=after[a]) + [0]
    base = 220000
    control = min(a for a in used[0] & used[1] if before[a]==after[a] and a!=0)

    check_start(path,slots,put,run,ipgs,used[0])

    def install(targets, protected, control=control, *, scratch=None, spare=None, exclude=None,
                full=False, width=8):
        undo = [a for a in targets if a in protected]
        n,u = len(targets),len(undo)
        batches = (n-1+width-1)//width+1
        length = 1+(n+45)//46
        size = length+n+u
        assert base+1024+3*size+2 < STEP
        reserved = set(range(base,base+1024+3*size+2)) | {a+i for a in slots for i in (0,1)}
        assert reserved.isdisjoint(used[0]|used[1])
        h = bytearray(header(STEP,slots,base))
        pack_into('<II',h,160,*ipgs)
        if full:
            pack_into('<I',h,12,4)
        h[2552:2560] = b'E4GRPAR1'
        pack_into('<I',h,2580,width)
        h[2608:] = bytes(B-2608)
        pack_into('<IIQ',h,16,2,0,4)
        pack_into('<3Q',h,2584,n,u,0)
        raw = bytearray(B)
        for s in range(3):
            pack_into('<4Q',raw,32*s,s,0,base+1024+s*size,size+2*(s==2))
        if scratch is not None:
            pack_into('<Q',raw,2*32+16,scratch)
        if spare is not None:
            pack_into('<Q',h,344,spare)
        if exclude is not None:
            h[2552:2560] = b'E4GRPAR2'
            pack_into('<IQQ',h,2620,1,exclude,exclude+1)
        for a in (base+12,base+13):
            put(a,raw)
        pack_into('<Q32s',h,272,control,sha256(pages(path,[control])[control]).digest())
        pack_into('<3Q',h,136,3,0,length)
        h[176:208] = sha256(raw).digest()
        h[2488:2552] = b''.join(roots)
        h[312:344] = fixture['parameter_hash'](h,roots[0])
        index = bytearray(length*B)
        pack_into('<8s16s6Q',index,0,b'E4GRPLN1',OP,n,u,batches,0,length,size)
        index[72:200] = h[312:344]+h[2488:2552]+h[176:208]
        for i,a in enumerate(targets):
            old = a in protected
            pack_into('<QQII32s32s',index,(1+i//46)*B+88*(i%46),a,
                      i//width if a else batches-1,old,0,sha256(after[a]).digest(),
                      sha256(before[a]).digest() if old else bytes(32))
        for start in (base+1024,base+1024+size):
            for i in range(length):
                put(start+i,index[i*B:(i+1)*B])
            for i,a in enumerate(targets):
                put(start+length+i,after[a])
            for i,a in enumerate(undo):
                put(start+length+n+i,before[a])
        h[208:240] = sha256(index).digest()
        for a in slots:
            put(a,sealed(h))
        return h,index,size,batches,n,u

    h,index,size,batches,n,u = install(targets,used[0])
    expected = [f'view_check side={name} ipg={ipg} root={root.hex()} matched=true'
                for name,ipg,root in zip(('source','target'),ipgs,roots)]
    run(*expected, f'allocation_check side=source occupied_targets={u} free_targets={n-u}',
        f'allocation_check side=target occupied_targets={n} free_targets=0',
        'journal_bytes=128 inode_bytes=576 ',
        'inode_check occupied=11 moved=0 retained=11 bitmap_bytes=576 bijective=true',action='check-views')

    run(*expected,'object_check occupied=11 references=5 pair_bytes=0 matched=true',action='check-objects')

    # Change the uid of a retained directory and authenticate its new
    # manifest. A mirror would fail on size before finding this mismatch.
    valid,valid_root = after,roots[1]
    fixture['run']('debugfs','-w','-R','set_inode_field <11> uid 12345',other)
    fixture['run']('e2fsck','-fn',other)
    after,roots[1] = pages(other,used[1]),root_of(other)
    changed = sorted(a for a in after if a and before[a]!=after[a])+[0]
    assert roots[1]!=valid_root and control not in changed
    install(changed,used[0])
    run('bijective=true',action='check-views')
    for action in ('check-objects','resume','rollback'):
        run('bijective=true',action=action,error='object or reference mismatch: inode 11 -> 11 record')
    after,roots[1] = valid,valid_root

    # Reseal the map, index, payloads and headers for each false claim.
    # The actual ext4 metadata and both expected roots stay the same.
    def reject(why, *args, **kwargs):
        install(*args,**kwargs)
        run('consistent=true',action='check-state')
        for action in ('check-views','resume','rollback'):
            run('consistent=true',action=action,error=why)

    # No pairs are present, but stable_inodes still rules out full.
    reject('stable_inodes forbids full reorganization',targets,used[0],full=True)
    # Block 5 of group 6's table (in group 0) exists only on the wide side.
    wide = ipgs.index(512)
    table, = unpack_from('<I',(before,after)[wide][1],6*64+8)
    relocated = table+4
    assert relocated in used[wide]-used[1-wide] and relocated not in targets
    occupied_side,free_side = ('source','target')[wide],('target','source')[wide]
    reject(f'{free_side} control block {relocated} is free',targets,used[0],relocated)
    reject(f'{occupied_side} occupied journal block {relocated}',targets,used[0],spare=relocated)
    reject(f'{occupied_side} occupied exclusion at block {relocated}',targets,used[0],exclude=relocated)
    if wide:
        # A zero-filled table block becomes allocated even if its bytes
        # did not change. It may have a redo entry, but must have no undo.
        extra = sorted(targets[:-1]+[relocated])+[0]
        install(extra,used[0])
        run(*expected,f'allocation_check side=source occupied_targets={u} free_targets={n+1-u}',
            f'allocation_check side=target occupied_targets={n+1} free_targets=0',action='check-views')
        reject(f'source allocation mismatch at block {relocated} occupied=false undo=true',
               extra,used[0]|{relocated})
    # Only the very last block of the unused scratch stream overlaps.
    allocated = used[0]|used[1]
    last = next(a for a in sorted(used[0]) if a > size+1 and a not in targets
                and a!=control and allocated.isdisjoint(range(a-size-1,a)))
    reject(f'source occupied journal block {last}',targets,used[0],scratch=last-size-1)
    missing = next(a for a in targets if a and a in used[0])
    reject(f'source allocation mismatch at block {missing} occupied=true undo=false',
           targets,used[0]-{missing})
    tail = STEP-1
    assert tail not in used[0]|used[1]
    before[tail] = after[tail] = bytes(B)
    extra = targets[:-1]+[tail,0]
    reject(f'source allocation mismatch at block {tail} occupied=false undo=true',
           extra,used[0]|{tail})
    reject(f'target allocation mismatch at block {tail} occupied=false undo=false',
           extra,used[0])
    reject(f'source control block {tail} is free',targets,used[0],tail)
    def publish(slot):
        seq = unpack_from('<Q',slot,24)[0]
        for a in slots:
            put(a+1-seq%2,bytes(B))
            put(a+seq%2,sealed(slot))

    def fingerprint(omit=()):
        # Hash the address and contents of every nonzero block. A punched
        # hole and an allocated zero page are equivalent on this tmpfs.
        digest = sha256()
        with path.open('rb') as f:
            pos = 0
            while pos < STEP*B:
                try:
                    start = os.lseek(f.fileno(),pos,os.SEEK_DATA)
                except OSError as e:
                    if e.errno != errno.ENXIO:
                        raise
                    break
                pos = os.lseek(f.fileno(),start,os.SEEK_HOLE)
                assert pos>start and start%B==pos%B==0
                for addr in range(start//B,pos//B):
                    data = os.pread(f.fileno(),B,addr*B)
                    assert len(data)==B
                    if addr not in omit and data!=bytes(B):
                        digest.update(pack('<Q',addr)+data)
        return digest.digest()

    def actual(phase,side):
        # No plan or stream bytes survive. The first cleanup step still
        # depends on the map, including scratch capacity not in use.
        slot = bytearray(h)
        if phase==8:
            slot[144:160] = bytes(16)
            slot[208:240] = bytes(32)
            slot[2488:2552] = bytes(64)
        for addr in range(base+1024,base+1024+3*size+2):
            put(addr,bytes(B))
        for step in (1,2):
            seq = (1 if phase==8 else 6+batches)+step
            pack_into('<IIQQ',slot,16,phase,step,seq,0)
            publish(slot)
            scope = 'mapped journal_bytes=128' if step==1 else 'fixed journal_bytes=80'
            mark = f'actual_check phase={phase} cleanup={step} side={("source","target")[side]} ipg={ipgs[side]} journal={scope}'
            run(mark,f'root={roots[side].hex()} matched=true',action='check-actual')
            if step==1:
                previous = sealed(slot)
                raw = pages(path,[base+12])[base+12]
                put(base+12,bytes(B))
                run('copies=1 selected=1 ',mark,action='check-actual')
                put(base+13,bytes(B))
                for action in ('check-actual','resume'):
                    run(action=action,error='both copies damaged')
                # A valid map must not authorize a single block of an
                # occupied table, even when it is the last scratch row.
                bad = bytearray(slot)
                table = unpack_from('<I',(before,after)[side][1],8)[0]
                invalid = bytearray(raw)
                pack_into('<Q',invalid,80,table)
                bad[176:208] = sha256(invalid).digest()
                bad[312:344] = fixture['parameter_hash'](bad,roots[0])
                put(base+13,invalid)
                publish(bad)
                run(action='resume',error=f'occupied journal block {table}')
                # Only the replacement in R still holds a valid map.
                # A retired index page in D0 must also be erased.
                start = bytearray(slot)
                pack_into('<Q',start,24,seq+1)
                streams = set(range(base+1024,base+1024+3*size+2))
                retired = [base+12] if phase==8 else [base+12,base+1024]
                pack_into('<I',start,356,len(retired))
                for i,addr in enumerate(retired):
                    pack_into('<Q',start,360+8*i,addr)
                publish(start)
                if phase!=8:
                    put(slots[side]+(seq+1)%2,bytes(B))
                for addr in streams | set(range(base+80,base+88)) | {base+12,base+13}:
                    put(addr,bytes([addr%251+1])*B)
                put(base+80,raw)
                allowed = streams | set(range(base+80,base+88)) | {base+12,base+13}
                allowed.update(a+i for a in slots for i in (0,1))
                expected = fingerprint(allowed)
                for action in ('plan','rollback'):
                    run(action=action,error='terminal decision prevents rollback')
                run(mark,'copies=1 selected=0 missing=0 ',
                    f'journal op={OP.hex()} seq={seq+1} phase={phase} progress=0 cleanup=1 ',
                    f'replacement index=0 original={base+12} spare={base+80} active=true',
                    f'direct_streams phase={phase} seq={seq+1} repaired={int(phase!=8)} ranges=3 blocks={len(streams)} ',
                    f'cleaned phase={phase} seq={seq+2} direct=true',action='resume',clean=True)
                assert all(page==bytes(B) for page in pages(path,allowed).values())
                assert fingerprint()==expected
                run('status journal=not_found')
                fixture['run']('e2fsck','-fn',path)
                assert root_of(path)==roots[side]
            else:
                bad = bytearray(slot)
                # The manifest is still protected even without either map.
                if phase==8:
                    bad[312] ^= 1
                    reason = 'planning source mismatch'
                else:
                    bad[2488+side*32] ^= 1
                    bad[312:344] = fixture['parameter_hash'](bad,bad[2488:2520])
                    reason = 'actual manifest mismatch'
                publish(bad)
                for action in ('check-actual','resume'):
                    run('map_check skipped=cleanup_step_2',action=action,error=reason)
                # A retained block is never a safe address for spare erasure.
                bad = bytearray(slot)
                table = unpack_from('<I',(before,after)[side][1],8)[0]
                pack_into('<Q',bad,344,table)
                publish(bad)
                for action in ('check-actual','resume'):
                    run(action=action,error=f'occupied journal block {table}')
                publish(slot)
                # Only one of the two step-2 publications may have reached
                # stable storage. Both old headers still identify step 1.
                for a in slots:
                    put(a+1-seq%2,previous)
                if phase!=8:
                    put(slots[side]+seq%2,bytes(B))
                for addr in [base+12,base+13,*range(base+80,base+88)]:
                    put(addr,bytes([addr%251+1])*B)
                fixed = {base+12,base+13,*range(base+80,base+88)}
                fixed.update(a+i for a in slots for i in (0,1))
                expected = fingerprint(fixed)
                run(action='rollback',error='terminal decision prevents rollback')
                run(mark,f'direct_cleanup phase={phase} seq={seq} repaired={int(phase!=8)} ',
                    f'cleaned phase={phase} seq={seq} direct=true',action='resume',clean=True)
                assert all(page==bytes(B) for page in pages(path,fixed).values())
                assert fingerprint()==expected
                run('status journal=not_found')
                run(action='resume',error='no verified header')
                fixture['run']('e2fsck','-fn',path)
                assert root_of(path)==roots[side]

    def decision(phase, action):
        # Open the verified target or a fully undone source with one
        # active slot missing. Recreate J after each independent run.
        at, _, length, count, _, _ = install(targets,used[0])
        side = int(phase==4)
        seq = count + (6 if side else 5)
        pack_into('<IIQQ',at,16,phase,0,seq,0 if side else count)
        publish(at)
        put(slots[side]+seq%2,bytes(B))
        mark = f'actual_check phase={phase} cleanup=0 side={("source","target")[side]}'
        run(mark,action='check-actual')
        before_refusal = fingerprint()
        run(action=action,op='aa'*16,error='wrong operation ID')
        run(action=action,cid='bb'*16,error='stale command ID')
        run(action='plan',error='active decision requires resume or rollback')
        assert fingerprint()==before_refusal
        addr = next(n for n in targets if n and n in used[0])
        old = pages(path,[addr])[addr]
        put(addr,fixture['damage'](old,0))
        run(action=action,error='confirmed prefix mismatch')
        put(addr,old)
        # Even when all target bytes match, both directions of the plan
        # are required until the terminal decision is published.
        data = [base+1024,base+1024+length]
        for offset in (0, length-1):
            changed = [n+offset for n in data]
            old_pages = pages(path,changed)
            for n,page in old_pages.items():
                put(n,fixture['damage'](page,0))
            run(action=action,error='both copies damaged')
            for n,page in old_pages.items():
                put(n,page)
        put(data[0],fixture['damage'](pages(path,data)[data[0]],0))
        allowed = set(range(base+1024,base+1024+3*length+2))
        allowed.update([base+12,base+13,*range(base+80,base+88)])
        allowed.update(a+i for a in slots for i in (0,1))
        expected_digest = fingerprint(allowed)
        terminal = 6 if side else 7
        run(mark,'index_check pages=','copies=1 selected=1 missing=0 ',
            f'direct_decision phase={phase} seq={seq} repaired=1 replacements=0 next_phase={terminal} next_seq={seq+1}',
            f'cleaned phase={terminal} seq={seq+2} direct=true',action=action,clean=True)
        assert all(page==bytes(B) for page in pages(path,allowed).values())
        assert fingerprint()==expected_digest
        run('status journal=not_found')
        fixture['run']('e2fsck','-fn',path)
        assert root_of(path)==roots[side]

    # Deliberately order the single-row batches by decreasing address.
    # The projection sorts by address. Replay must restore journal order.
    order = targets[:-1][::-1]+[0]
    assert len(order)>=4
    for prepared in (True,False):
        for a in order:
            put(a,before[a])
        at,_,length,count,_,_ = install(order,used[0],width=1)
        assert count==len(order)
        seq,progress = (4,0) if prepared else (6,1)
        if not prepared:
            pack_into('<IIQQ',at,16,3,0,seq,progress)
            put(order[0],after[order[0]])
            put(order[1],b'X'*B)
        publish(at)
        put(slots[1]+seq%2,bytes(B))
        # A lost LAST redo must prevent even repairing the first header.
        end = [base+1024+i*length+unpack_from('<Q',at,152)[0]+count-1 for i in (0,1)]
        for addr in end:
            put(addr,bytes(B))
        unchanged = fingerprint()
        run(action='resume',error='both copies damaged')
        assert fingerprint()==unchanged
        put(end[1],after[0])
        journal = set(range(base+1024,base+1024+3*length+2))
        journal.update([base+12,base+13,*range(base+80,base+88)])
        journal.update(a+i for a in slots for i in (0,1))
        without = fingerprint(journal | set(order))
        action = 'verify' if prepared else 'resume'
        run(*expected,f'direct_forward seq={seq} progress={progress} batches={count} repaired_headers=1 ',
            f'direct_batch seq={progress+5} progress={progress} blocks=1 ',
            f'direct_batch seq={count+4} progress={count-1} blocks=1 ',
            f'direct_verify seq={count+5} repaired=0 ',action=action,paused=prepared,clean=not prepared)
        assert pages(path,order)=={a:after[a] for a in order}
        if prepared:
            run('direct_decision phase=4 ',action='resume',clean=True)
        assert all(page==bytes(B) for page in pages(path,journal).values())
        assert fingerprint(order)==without
        fixture['run']('e2fsck','-fn',path)
        assert root_of(path)==roots[1]
    for a in order:
        put(a,before[a])
    print(f'1 GiB ext4 {ipgs}: PREPARED and torn early APPLYING, {count} reversed batches OK',flush=True)

    # Include a whole batch that was free on the source during expansion.
    # Keep arbitrary bytes there to detect even a zero fill during undo.
    undo_order = order.copy()
    if wide:
        undo_order.insert(2, relocated)
    for phase,progress,history in [(2,0,False),(3,2,False),(3,len(undo_order),False),
                                   (4,0,False),(5,0,True),(5,1,False)]:
        at,_,length,count,_,protected = install(undo_order,used[0],width=1)
        assert count==len(undo_order) and protected==len(order)
        applied = {2:0,3:progress,4:count,5:3}[phase]
        seq = {2:4,3:5+progress,4:6+count,5:6+applied+progress}[phase]
        for j,a in enumerate(undo_order):
            done = j<applied and not (phase==5 and j<progress)
            put(a,after[a] if done else before[a])
        if phase==3 and progress<count:
            put(undo_order[progress],b'X'*B)
        if phase==5:
            put(undo_order[progress],b'Y'*B)
        if wide and phase!=4 and not (phase==3 and progress==count):
            put(relocated,b'F'*B)
        pack_into('<IIQQ',at,16,phase,0,seq,progress)
        publish(at)
        put(slots[1]+seq%2,bytes(B))
        if history:
            previous = bytearray(at)
            pack_into('<IIQQ',previous,16,3,0,seq-1,applied)
            for a in slots:
                put(a+1-seq%2,sealed(previous))
            # A forward boundary of 3 excludes an untouched block in batch 1.
            bad = undo_order[1]
            put(bad,before[bad])
            unchanged = fingerprint()
            for action in ('resume','rollback'):
                run(action=action,error='impossible rollback suffix')
            assert fingerprint()==unchanged
            put(bad,after[bad])
            if wide:
                # No undo exists, but this target was still confirmed by
                # the forward pass. It must match redo until rollback reaches it.
                unchanged = fingerprint()
                run(action='resume',error=f'impossible rollback suffix at block {relocated} ')
                assert fingerprint()==unchanged
                put(relocated,after[relocated])
        if phase==5 and progress:
            put(order[0],after[order[0]])
            unchanged = fingerprint()
            run(action='resume',error='confirmed prefix mismatch')
            assert fingerprint()==unchanged
            put(order[0],before[order[0]])
        # Lose both copies of the final undo. No header repair or decision.
        end = [base+1024+i*length+length-1 for i in (0,1)]
        for addr in end:
            put(addr,bytes(B))
        unchanged = fingerprint()
        run(action='rollback',error='both copies damaged')
        assert fingerprint()==unchanged
        put(end[1],before[0])
        journal = set(range(base+1024,base+1024+3*length+2))
        journal.update([base+12,base+13,*range(base+80,base+88)])
        journal.update(a+i for a in slots for i in (0,1))
        # Exclude only protected addresses and J, never the formerly free row.
        without = fingerprint(journal | set(order))
        start = progress if phase==5 else 0
        markers = [f'direct_undo seq={seq} progress={start} batches={count} repaired_headers=1 ',
                   f'replayed direction=undo start={start} end={count} empty={int(bool(wide))}',
                   'direct_decision phase=5 ', 'cleaned phase=7 ']
        if phase==5:
            markers.append(f'from_history={str(history).lower()} consistent=true')
        run(*markers,action='resume' if phase==5 else 'rollback',clean=True)
        assert pages(path,order)=={a:before[a] for a in order}
        assert all(page==bytes(B) for page in pages(path,journal).values())
        assert fingerprint(order)==without
        fixture['run']('e2fsck','-fn',path)
        assert root_of(path)==roots[0]
    if wide:
        put(relocated,before[relocated])
    print(f'1 GiB ext4 {ipgs}: six direct undo states, history and sparse batches OK',flush=True)

    # Restore just the live dependencies. The other copies contain
    # arbitrary bytes, as after an interrupted copy into free space.
    def staged(progress, *, malformed=False):
        ready, index, length, *_ = install(targets,used[0])
        d0 = base+1024
        s = d0+2*length
        data = pages(path,range(d0,d0+length))
        digest = sha256(b''.join(data[d0+i] for i in range(length))).digest()
        for i in range(length):
            put(s+2+i,data[d0+i])
            if progress==1:
                put(d0+i,bytes([0xbc])*B)
            put(d0+length+i,bytes([0xbd])*B)
        root = pack('<8s16sQIIQ32s4Q32s32s',b'E4GRCHK1',OP,progress,1,progress,96,
                    ready[312:344],progress-1,2,length,len(index)//B,
                    digest,digest if progress==2 else bytes(32)).ljust(B,b'\0')
        if malformed:
            root = root[:-1]+b'!'
        put(s+progress-1,root)
        slot = bytearray(ready)
        pack_into('<IIQQ',slot,16,1,0,progress+1,progress)
        pack_into('<2Q',slot,144,progress-1,1)
        slot[208:240] = sha256(root).digest()
        slot[2488:2552] = bytes(64)
        publish(slot)
        put(slots[1]+(progress+1)%2,bytes(B))
        return ready, data, d0, s, length

    # Deliberately reserve space for only block zero. Both real plans
    # exceed four D0 pages. No header or source block may be touched.
    initial, _, capacity, *_ = install([0],used[0])
    pack_into('<IIQQ',initial,16,1,0,1,0)
    initial[144:160] = bytes(16)
    initial[208:240] = bytes(32)
    initial[2488:2552] = bytes(64)
    publish(initial)
    run('checkpoint_check progress=0 state=initial direct=true',action='check-planning')
    work = range(base+1024,base+1024+capacity)
    assert capacity==4
    outside, old = fingerprint(work), pages(path,work)
    run('state=initial direct=true','stage_writes=4 ',action='plan',error='temporary payload capacity',temporary=True)
    assert fingerprint(work)==outside and pages(path,work)!=old
    run('state=initial direct=true',action='check-planning')
    initial[312] ^= 1
    publish(initial)
    for action in ('check-planning','plan'):
        run(action=action,error='planning source mismatch')

    for progress,state in ((1,'scratch'),(2,'scratch+d0')):
        ready, data, d0, s, length = staged(progress)
        mark = f'checkpoint_check progress={progress} state={state} direct=true'
        run(mark,action='check-planning')
        run(action='plan',cid='bb'*16,error='stale command ID')
        put(control,fixture['damage'](before[control],0))
        run(action='plan',error='actual control mismatch')
        put(control,before[control])
        allowed = set(range(d0,s)) | {a+i for a in slots for i in (0,1)}
        if progress==1:
            allowed.add(s+1)
        unchanged = fingerprint(allowed)
        run(mark,f'planning resumed={progress} projected=false direct=true repaired=1',
            'prepared seq=4 direct=true',*expected,action='plan',planned=True)
        assert fingerprint(allowed)==unchanged
        assert all(page==sealed(ready) for page in pages(path,slots).values())
        assert all(page==data[d0+(a-d0)%length] for a,page in pages(path,range(d0,s)).items())
        run(action='check-planning',error='not staged planning')
        run(*expected,action='check-objects')
    staged(1,malformed=True)
    run(action='plan',error='invalid checkpoint')
    for progress,kind in ((1,'root'),(1,'scratch'),(2,'d0')):
        _, _, d0, s, length = staged(progress)
        damaged = dict(root=s,scratch=s+1+length,d0=d0+length-1)[kind]
        put(damaged,fixture['damage'](pages(path,[damaged])[damaged],0))
        run(action='check-planning',error='damaged planning checkpoint')
        journal = set(range(d0,s+length+2)) | {base+12,base+13,*range(base+80,base+88)}
        journal.update(a+i for a in slots for i in (0,1))
        unchanged = fingerprint(journal)
        run('cancel reason=scratch_damage','cleaned phase=8 ',action='plan',clean=True)
        assert fingerprint()==unchanged
        assert all(page==bytes(B) for page in pages(path,journal).values())
    fixture['run']('e2fsck','-fn',path)
    assert root_of(path)==roots[0]
    print(f'1 GiB ext4 {ipgs}: PLANNING from S and S+D0, cancellations and refusals OK',flush=True)

    decision(5,'resume')
    decision(5,'rollback')
    for phase in (7,8):
        install(targets,used[0])
        actual(phase,0)
    install(targets,used[0])
    publish(h)
    run('actual_check phase=2 cleanup=0 side=source',action='check-actual')
    print('allocation: stale BLOCK_UNINIT, flex_bg, undo, journal, exclusions and control OK',flush=True)
    put(control,fixture['damage'](before[control],0))
    run(action='check-views',error='projection control mismatch')
    put(control,before[control])
    # All batches except the last are durable. Neither ext4 can use the
    # actual superblock now. Each must fetch its own version from the journal.
    for a in targets[:-1]:
        put(a,after[a])
    put(0,bytes(B))
    seq = batches+4
    pack_into('<IIQQ',h,16,3,0,seq,batches-1)
    for a in slots:
        put(a+1-seq%2,bytes(B))
        put(a+seq%2,sealed(h))
    run(*expected,'current=1 remaining=0',action='check-views')
    run(action='check-actual',error='actual filesystem has incomplete batches')
    run(*expected,'object_check occupied=11 references=5 pair_bytes=0 matched=true',action='check-objects')
    # Reseal a wrong target manifest. Source must still verify independently.
    h[2520] ^= 1
    index[136] ^= 1
    h[208:240] = sha256(index).digest()
    for a in slots:
        put(a+seq%2,sealed(h))
    for start in (base+1024,base+1024+size):
        put(start,index[:B])
    for action in ('check-views','verify','resume'):
        run(expected[0],action=action,error='target projection manifest mismatch')

    # Replay the final batch from a destroyed block 0, or finish a
    # checkpoint which was interrupted after its first publication.
    for done,stop in ((False,True),(True,True),(False,False)):
        at, _, length, count, writes, _ = install(targets,used[0])
        seq = count + 4 + done
        pack_into('<IIQQ',at,16,3,0,seq,count-1+done)
        publish(at)
        put(slots[1]+seq%2,bytes(B))
        put(0,bytes(B))
        current = fingerprint()
        run(action='verify',cid='bc'*16,error='stale command ID')
        if done:
            run(action='resume',error='confirmed prefix mismatch')
            assert fingerprint()==current
            put(0,after[0])
        else:
            previous = targets[0]
            put(previous,fixture['damage'](after[previous],0))
            run(action='resume',error='confirmed prefix mismatch')
            put(previous,after[previous])
            redo = [base+1024+i*length+unpack_from('<Q',at,152)[0]+writes-1 for i in (0,1)]
            assert all(d==after[0] for d in pages(path,redo).values())
            for addr in redo:
                put(addr,bytes(B))
            unchanged = fingerprint()
            run(action='resume',error='both copies damaged')
            assert fingerprint()==unchanged
            put(redo[1],after[0])
        slots_only = {a+i for a in slots for i in (0,1)}
        journal = slots_only | set(range(base+1024,base+1024+3*length+2))
        journal.update([base+12,base+13,*range(base+80,base+88)])
        expected_digest = fingerprint(journal | {0})
        marker = f'direct_verify seq={count+5} repaired={int(done)} next_seq={count+6}'
        if stop:
            before_verify = fingerprint(slots_only | {0})
            run(*expected,marker,f'paused VERIFIED seq={count+6} direct=true',action='verify',paused=True)
            assert fingerprint(slots_only|{0})==before_verify
            assert pages(path,[0])[0]==after[0]
            for a in slots:
                current = pages(path,[a+(count+6)%2])[a+(count+6)%2]
                assert current==sealed(current)
                assert unpack_from('<IIQQ',current,16)==(4,0,count+6,0)
            run('paused VERIFIED ',action='verify')
            run('direct_decision phase=4 ',action='resume',clean=True)
        else:
            run(*expected,marker,'blocks=1 repaired=1 replacements=0 superblock=true',
                'direct_decision phase=4 ',action='resume',clean=True)
        assert pages(path,[0])[0]==after[0]
        assert all(d==bytes(B) for d in pages(path,journal).values())
        assert fingerprint({0})==expected_digest
        fixture['run']('e2fsck','-fn',path)
        assert root_of(path)==roots[1]
    print(f'1 GiB ext4 {ipgs}: block 0, verified pause, confirmed restart and auto-commit OK',flush=True)
    put(0,after[0])
    h,index,size,batches,n,u = install(targets,used[0])
    for phase,progress in ((3,batches),(4,0)):
        at = bytearray(h)
        pack_into('<IIQQ',at,16,phase,0,phase+2+batches,progress)
        publish(at)
        run(f'actual_check phase={phase} cleanup=0 side=target',action='check-actual')
    decision(4,'resume')
    install(targets,used[0])
    actual(6,1)
    print(f'1 GiB ext4 {ipgs}: direct VERIFIED and completed ROLLBACK with one slot OK',flush=True)
    print(f'1 GiB ext4 {ipgs}: actual roots and reservations at both cleanup stages OK',flush=True)
    print(f'1 GiB ext4 {ipgs}: {n} targets, {u} undo, two CLI roots with torn superblock OK',flush=True)


def check(blocks, positions, first, last, *, negatives=False, ipgs=None):
    base = blocks-STEP
    with TemporaryDirectory(dir='/tmp') as tmp:
        path = Path(tmp)/'live.img'
        with path.open('x+b',buffering=0) as disk:
            disk.truncate(blocks*B)
            def put(addr, data):
                assert len(data) == B and 0 <= addr < blocks
                assert os.pwrite(disk.fileno(),data,addr*B) == B

            def run(*expected, action='status', error=None, clean=False, op=OP.hex(), cid=None, paused=False, planned=False, temporary=False):
                path.chmod(0o400 if action=='status' or action.startswith('check-') else 0o600)
                meta = path.stat()
                settings = dict(fixture['env'],E4GR_TEST_FILE_ACTION=action,
                                E4GR_TEST_ACCESS=fixture['access'](op,cid,length=blocks*B))
                result = sp.run([fixture['unit'],'--exact','journal::v5::simulation::file_experiment',
                                 '--ignored','--nocapture'],cwd=tmp,env=settings,stdout=sp.PIPE,
                                stderr=sp.STDOUT,text=True)
                log = result.stdout
                assert result.returncode == (101 if error else 0), log[-1500:]
                assert f'probes={positions} bytes={positions*8192} ' in log, log
                for token in expected:
                    assert token in log, (token,log)
                if error:
                    assert error in log, (error,log)
                    assert 'status op=' not in log
                    if error in ('wrong operation ID','stale command ID'):
                        assert 'map_check ' not in log and 'direct_decision ' not in log
                now = path.stat()
                if (paused or clean) and ('direct_forward ' in log or 'direct_undo ' in log):
                    assert log.count('index_check pages=')==2,log
                    assert log.count('object_check occupied=')==2,log
                    assert 'direct_batch ' in log,log
                if paused:
                    assert action=='verify' and not error and now.st_size==meta.st_size
                    checks = 1 + ('actual_check phase=2 ' in log)
                    assert now.st_ino==meta.st_ino and log.count('actual_check phase=')==checks,log
                    assert 'direct_decision ' not in log and 'direct_streams ' not in log,log
                    assert ('direct_batch ' in log)==('direct_forward ' in log),log
                elif action.startswith('start ') and not error:
                    assert now.st_ino==meta.st_ino and now.st_size==meta.st_size
                    assert 'map_check pages=' in log and 'copies=2 selected=0 missing=0' in log
                elif temporary:
                    assert action=='plan' and error and now.st_size==meta.st_size
                    assert now.st_ino==meta.st_ino and 'prepared seq=' not in log
                elif planned:
                    assert action=='plan' and not error and now.st_size==meta.st_size
                    checks = 2 + ('projection_input=descriptor' in log)
                    assert now.st_ino==meta.st_ino and log.count('actual_check phase=')==checks,log
                    assert 'direct_batch ' not in log and 'direct_streams ' not in log
                elif clean:
                    assert action in ('resume','rollback','plan','cancel') and not error and now.st_size==meta.st_size
                    checks = 3 + ('direct_streams ' in log) + ('direct_decision ' in log) + (action in ('plan','cancel'))
                    if 'direct_forward ' in log and 'from_phase=2' in log:
                        # A complete run from PREPARED also verifies the source.
                        assert log.count('actual_check phase=2 cleanup=0 side=source ')==1
                        checks += 1
                    if 'direct_undo ' in log:
                        assert 'direct_forward ' not in log and 'direct_verify ' not in log
                        checks += any(f'actual_check phase={phase} ' in log for phase in (2,3,4))
                    assert now.st_ino==meta.st_ino and log.count('actual_check phase=')==checks, log
                    assert 'marked_positions=0' in log and 'direct=true' in log
                else:
                    assert (now.st_size,now.st_mtime_ns,now.st_blocks) == (meta.st_size,meta.st_mtime_ns,meta.st_blocks)

            if ipgs and blocks==2*STEP:
                # Four probes. A and B live in separate grid windows.
                fixture['run']('mkfs.ext4','-q','-b','4096','-I','256','-g','32768',
                               '-N','8192','-J','size=4','-O',
                               'meta_bg,^resize_inode,^orphan_file,^metadata_csum_seed',path)
                return check_start(path,(first,last),put,run,ipgs,fixture['occupied'](path,blocks))
            if ipgs:
                assert blocks==STEP
                return ext4_views(path,(first,last),put,run,ipgs)
            record = header(blocks,(first,last),base)
            put(base+231,CONTROL)
            put(first+1,record)
            put(last+1,record)
            identity = f'journal_grid a={first} b={last} generations=1'
            run(identity,'copies=2 ','control_ok=true','parameters=E4GRPAR5','deep_check=not_run')
            print(f'discovery blocks={blocks} probes={positions} slots={first},{last} '
                  f'allocated={path.stat().st_blocks*512} bytes OK',flush=True)
            if not negatives:
                check_maps(record,base,(first,last),put,run,False)
                return check_index(record,base,(first,last),put,run,False)
            run(action='start 64',error='existing journal')
            run(action='check-map',error='both copies damaged')
            put(first+1,bytes(B))
            run(identity,'copies=1 ')
            put(first+1,fixture['damage'](record,0))
            run(identity,'copies=1 ')
            put(base+231,bytes(B))
            run('control_ok=false')
            put(base+231,CONTROL)
            put(last+1,bytes(B))
            run(error='no verified header')
            put(first+1,bytes(B))
            run('status journal=not_found')
            run(action='check-map',error='no verified header')
            run(action='resume',error='no verified header')
            put(first+1,record)
            altered = bytearray(record)
            altered[312] ^= 1
            put(last+1,sealed(altered))
            run(error='conflicting slots')
            put(last+1,record)
            extra = base+STEP//5
            put(extra,b'E4GRJNL4'+bytes(B-8))
            run(error='unexpected journal signatures')
            put(extra,bytes(B))
            put(last+1,bytes(B))
            put(extra,record)
            run(error='unexpected journal position')
            put(extra,bytes(B))
            put(first+1,header(blocks,(first,last+1),base))
            run(error='unexpected journal position')
            put(first+1,bytes(B))
            # Recompute the checksum so these reach the structural checks.
            for offset, fmt, values, reason in (
                (0,'8s',(b'E4GRJNL4',),'unsupported header'),
                (80,'Q',((blocks-1)*B,),'header volume mismatch'),
                (112,'Q',(extra+1,),'map on search grid'),
                (344,'Q',(extra-1,),'spares on search grid'),
                (2640,'QQ',(base+10,base+15),'journal in exclusion'),
            ):
                altered = bytearray(record)
                pack_into('<'+fmt,altered,offset,*values)
                put(last+1,sealed(altered))
                run(error=reason)
            put(last+1,bytes(B))
            put(last,record)
            run(error='header bounds')
            put(last,bytes(B))
            check_maps(record,base,(first,last),put,run,True)
            check_index(record,base,(first,last),put,run,True)
            print('discovery refusal, conflicts, parity, empty grid and degraded copies OK',flush=True)


# Bound address space for the child, including any accidental full mirror.
resource.setrlimit(resource.RLIMIT_AS,(128 << 20,128 << 20))
for pair in ((512,64),(64,512)):
    check(STEP,2,STEP//5,4*STEP//5,ipgs=pair)
check(2*STEP,4,STEP//5,STEP+4*STEP//5,ipgs=(512,64))
check(2*STEP+5,5,1,STEP+5+4*STEP//5,negatives=True)
for size in (75198509434,2*75198509434):
    short = size%STEP
    assert short > 5 and size-STEP > 2**32
    check(size,2*(size//STEP+1),short//5,size-STEP+4*STEP//5)
