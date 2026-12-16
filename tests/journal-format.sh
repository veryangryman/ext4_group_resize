#!/bin/bash
# Fixed synthetic images only. No host mounts or network.
set -eu
exec bwrap --ro-bind / / --unshare-net --unshare-pid --proc /proc --dev /dev \
  --tmpfs /tmp --chdir /tmp --setenv PATH /usr/sbin:/usr/bin:/bin --setenv LC_ALL C \
  /bin/bash -seu <<'LAB'
python3 -I - <<'PY'
"""Small format fixture, not a general reader. No devices or input files."""
from hashlib import sha256
from struct import pack, unpack_from

BS, STEP = 4096, 262144
Z = bytes(BS)
V, FS = 2*STEP+128, 2*STEP
A, B = 32, V-STEP//4
OP, UUID = bytes(range(16)), bytes(range(16, 32))
MAG = b'E4GRJNL1'
def H(data):
    return sha256(data).digest()

def page(data):
    assert len(data) <= BS
    return data.ljust(BS, b'\0')

def grid(v):
    while v:
        size = min(v, STEP)
        for pos in (v-size+3*size//4, v-size+size//4):
            if pos:
                yield pos
        v -= size

def damaged(data):
    return data[:57] + bytes([data[57]^1]) + data[58:]

def rejects(fn, *args):
    try:
        fn(*args)
    except AssertionError:
        return
    raise AssertionError('unsafe acceptance')

assert list(grid(V)) == [B, V-3*STEP//4, 196736, 65664, 96, A]
assert list(grid(1)) == []
assert sum(1 for _ in grid(75198509434)) == 573720
assert sum(1 for _ in grid(2*75198509434)) == 1147440
for p,blocks,rows in [(512,62945184,1368374),(896,110154072,2394654)]:
    assert 1967037*p//16 == blocks and (blocks+45)//46 == rows

# Two fragmented streams with different breakpoints and a scratch page.
D = [[200,201,300,301,302],[400,500,501,502,503]]
runs = [(0,0,200,2), (0,2,300,3), (1,0,400,1), (1,1,500,4), (2,0,600,1)]
def make_map(spec):
    return page(b''.join(pack('<IIQQQ',stream,0,logical,addr,n)
                         for stream,logical,addr,n in spec))

M = make_map(runs)
old0, new0, new9 = page(b'old super'), page(b'new super'), page(b'new table')
params = H(b'fixed parameters')
def plan(m=M, target=9):
    prefix = pack('<8s16s6Q',b'E4GRPLN1',OP,2,1,2,0,2,5)
    desc = page(prefix + params + H(b'source') + H(b'target') + H(m))
    rows = page(pack('<QQII32s32s',target,0,0,0,H(new9),bytes(32))
              + pack('<QQII32s32s',0,1,1,0,H(new0),H(old0)))
    return [desc,rows,new9,new0,old0]

def seal(body):
    return body[:4064] + H(body[:4064])

def slot(seq=2,state=2,count=0,step=0,*,m=M,idx=None,op=OP,flags=3,version=1):
    if idx is None:
        idx = plan(m)
    prefix = pack('<8sHHIIIQQ16s16s',MAG,version,BS,flags,state,step,seq,count,op,UUID)
    layout = pack('<11Q4I',0,V*BS,FS,A,B,100,101,1,5,0,2,2048,512,1,256)
    body = prefix + layout + H(m) + H(idx[0]+idx[1]) + H(b'device')
    return seal(page(body + pack('<Q',8) + H(page(b'anchor')) + params))

def fixture(spec=runs,target=9):
    m = make_map(spec)
    idx = plan(m,target)
    header = slot(m=m,idx=idx)
    disk = {A:header,B:header,0:damaged(old0),8:page(b'anchor'),
            100:m,101:m,600:page(b'scratch')}
    for addresses in D:
        disk.update(zip(addresses,idx))
    return disk

def scan(disk):
    # Only the small fixture's geometry, identity and transitions are accepted.
    slots = []
    for pos in grid(V):
        h = disk.get(pos,Z)
        if h[:8] != MAG:
            continue
        assert pos in (A,B)
        if H(h[:4064]) != h[4064:]:
            continue
        assert unpack_from('<HHI',h,8) == (1,BS,3)
        assert h[40:72] == OP+UUID
        assert unpack_from('<11Q4I',h,72) == (0,V*BS,FS,A,B,100,101,1,5,0,2,2048,512,1,256)
        assert h[240:272] == H(b'device') and unpack_from('<Q',h,272)==(8,)
        assert h[280:344] == H(disk[8])+params and not any(h[344:4064])
        state,step,seq,count = unpack_from('<IIQQ',h,16)
        assert (state,step,count) == {
            2:(2,0,0),3:(3,0,0),4:(3,0,1),5:(3,0,2),
            6:(4,0,0),7:(6,1,0),8:(6,2,0)}.get(seq)
        slots.append((seq,h))
    assert slots
    if len(slots)==2:
        (x,h),(y,g) = sorted(slots)
        assert y-x <= 1 and h[40:4064]==g[40:4064]
        assert x!=y or h==g
    return max(slots)

def select(options,digest):
    good = [data for data in options if H(data)==digest]
    assert good and len(set(good))==1
    return good[0]

def streams(disk,h):
    m = select([disk[100],disk[101]],h[176:208])
    assert not any(m[160:])
    used = {0,8,100,101,*grid(V)}
    out = [[],[],[]]
    prev = -1
    for i in range(5):
        s,pad,l,a,n = unpack_from('<IIQQQ',m,32*i)
        assert prev<=s<=2 and not pad and len(out[s])==l and 0<n<=V-a
        assert n<=5  # fixed small fixture
        for b in range(a,a+n):
            assert b not in used
            used.add(b)
            out[s].append(b)
        prev = s
    assert list(map(len,out)) == [5,5,1]
    return out

def recover(disk):
    seq,h = scan(disk)
    assert seq <= 6
    addresses = streams(disk,h)
    copies = [[disk.get(b,Z) for b in stream] for stream in addresses[:2]]
    root = select([c[0]+c[1] for c in copies],h[208:240])
    assert unpack_from('<8s16s6Q',root)==(b'E4GRPLN1',OP,2,1,2,0,2,5)
    assert root[72:200]==params+H(b'source')+H(b'target')+h[176:208]
    assert not any(root[200:BS]) and not any(root[BS+176:])
    redo,undo = {},{}
    for i in range(2):
        t,k,flags,pad,new,old = unpack_from('<QQII32s32s',root,BS+88*i)
        assert k==i and flags==i and not pad and t<FS and t not in redo
        assert t not in (8,A,B,100,101) and all(t not in stream for stream in addresses)
        assert (t==0)==(i==1)
        redo[t] = select([c[2+i] for c in copies],new)
        if flags:
            undo[t] = select([c[4+len(undo)] for c in copies],old)
        else:
            assert old==bytes(32)
    return redo,undo

base = fixture()
expected = ({9:new9,0:new0},{0:old0})
assert base[0]!=old0 and recover(base)==expected
pairs = [(100,101),*zip(*D)]
for x,y in pairs:
    for bad in (x,y):
        assert recover({**base,bad:damaged(base[bad])})==expected
    rejects(recover,{**base,x:damaged(base[x]),y:damaged(base[y])})
# Valid map 1, index 0, redo from 1, undo from 0. No valid whole stream.
assert recover({**base,**{b:damaged(base[b]) for b in (100,500,300,503)}})==expected
# Neither index is valid as a whole. Splicing both would be unsafe.
rejects(recover,{**base,200:damaged(base[200]),500:damaged(base[500])})
for bad in (slot(version=2),slot(flags=8),slot(op=b'X'*16),slot(5,3,2)):
    rejects(scan,{**base,B:bad})
rejects(scan,{**base,96:slot()})
rejects(scan,{**base,8:Z})
rejects(scan,{**base,A:Z,B:Z})
# Checksums recomputed on purpose. Layout must be checked independently.
for addr in (V-1,100,200,A,400,9):
    bad = runs.copy()
    bad[1] = (0,2,addr,3)
    rejects(recover,fixture(bad))
for target in (100,500,600,0,FS):
    rejects(recover,fixture(target=target))

# Fixture at VERIFIED. A torn COMMITTED must never appear durable
# unless the bytes form the complete new slot. A complete first publication
# rules out rollback even if the second copy is torn.
v,c,end = slot(6,4),slot(7,6,0,1),slot(8,6,0,2)
cases = 0
for old,new,before,after in [(slot(),slot(3,3),2,3),(v,c,6,7),(c,end,7,8)]:
    for cut in range(4097):
        mixed = new[:cut]+old[cut:]
        assert scan({**base,A:mixed,B:old})[0] == (after if mixed==new else before)
        assert scan({**base,A:new,B:mixed})[0] == after
        cases += 2
    for mask in range(256):
        mixed = b''.join((new if mask>>j&1 else old)[j*512:(j+1)*512] for j in range(8))
        assert scan({**base,A:mixed,B:old})[0] == (after if mixed==new else before)
        cases += 1

# Power cuts during cleanup. No dependence on the plan index after
# terminal publication, or on either map after publication of step 2.
def cleanup(disk,limit):
    d = dict(disk)
    def write(addr,value):
        nonlocal limit
        if limit==0:
            return False
        d[addr] = value
        limit -= 1
        return True
    seq,h = scan(d)
    assert seq in (7,8)
    if seq==7:
        for pos in (A,B):
            if d[pos]!=c and not write(pos,c):
                return d
        assert d[A]==d[B]==c
        for stream in streams(d,h):
            for addr in stream:
                if not write(addr,Z):
                    return d
    if d[B]==end and d[A]!=end:
        # A is always retired first, after both maps are zero.
        assert d[100]==d[101]==Z
        if d[A]!=Z and not write(A,Z):
            return d
        write(B,Z)
        return d
    for pos in (A,B):
        if d[pos]!=end and not write(pos,end):
            return d
    assert d[A]==d[B]==end
    for addr in (100,101,A,B):
        if not write(addr,Z):
            return d
    return d

start = {**base,0:new0,9:new9,A:c,B:v}
clean = {b:(data if b in (0,8,9) else Z) for b,data in start.items()}
for stop in range(18):
    interrupted = cleanup(start,stop)
    assert interrupted[0]==new0 and interrupted[9]==new9
    assert cleanup(interrupted,100)==clean
assert cleanup(start,18)==clean
retiring = cleanup(start,16)
assert retiring[A]==retiring[B]==end
for cut in (1,512,2048,4064,4095):
    torn = Z[:cut]+end[cut:]
    assert cleanup({**retiring,A:torn},100)==clean
    rejects(scan,{**clean,B:torn})
rejects(scan,clean)
print('scan, geometry and sizes OK; 12 single-copy faults, 6 paired losses, mixed faults OK')
print(cases,'partial publications; 18 cleanup restart positions OK')
PY
LAB
