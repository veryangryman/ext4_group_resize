#!/bin/bash
# Fixed synthetic images only. No host mounts or network.
set -eu
exec bwrap --ro-bind / / --unshare-net --unshare-pid --proc /proc --dev /dev \
  --tmpfs /tmp --chdir /tmp --setenv PATH /usr/sbin:/usr/bin:/bin --setenv LC_ALL C \
  /bin/bash -seu <<'LAB'
python3 -I - <<'PY'
"""Model of v2 header publication only. The disk is four immutable byte strings."""
from hashlib import sha256
from struct import pack, unpack_from
from functools import lru_cache

Z = bytes(4096)
MAG = b'E4GRJNL2'
OP = bytes(range(16))
# Physical order A0,A1,B0,B1. A slot of generation s has index s%2.
def pair(s):
    return s%2, 2+s%2

def grid(v):
    while v:
        width = min(v,262144)
        for offset in (3*width//4,width//4):
            x = v-width+offset
            if x and x+1<v:
                yield x
        v -= width

assert list(grid(128))==[96,32]
assert list(grid(4))==[1]
assert list(grid(1))==[]
assert sum(1 for _ in grid(75198509434))==573720
assert sum(1 for _ in grid(150397018868))==1147440

def put(d,i,x):
    return d[:i]+(x,)+d[i+1:]

def H(x):
    return sha256(x).digest()

def seal(x):
    return x[:4064]+H(x[:4064])

@lru_cache(None)
def page(seq,phase,op=OP):
    state,step,k = codes[phase]
    fields = pack('<8sHHIIIQQ16s',MAG,2,4096,3,state,step,seq,k,op)
    # Opaque binding fixture. Root and volume verification are outside this model.
    return seal((fields + bytes(40) + pack('<QQ',32,96)).ljust(4096,b'\0'))

codes = dict(L=(1,0,0),P=(2,0,0),A0=(3,0,0),A1=(3,0,1),A2=(3,0,2),
             V=(4,0,0),R0=(5,0,0),R1=(5,0,1),R2=(5,0,2),
             C=(6,1,0),B=(7,1,0),X=(8,1,0),
             C2=(6,2,0),B2=(7,2,0),X2=(8,2,0))
decode = {v:k for k,v in codes.items()}
edges = dict(L=('P','X'),P=('A0','R0'),A0=('A1','R0'),A1=('A2','R0'),
             A2=('V','R0'),V=('C','R0'),R0=('R1',),R1=('R2',),R2=('B',),
             C=('C2',),B=('B2',),X=('X2',))

@lru_cache(None)
def parse(x):
    if H(x[:4064])!=x[4064:]:
        return None
    magic,v,size,flags,s,t,n,k,op = unpack_from('<8sHHIIIQQ16s',x)
    assert (magic,v,size,flags,op)==(MAG,2,4096,3,OP) and n>0
    assert (s,t,k) in decode and unpack_from('<QQ',x,96)==(32,96)
    return n,decode[s,t,k]

def read(d):
    by_seq = {}
    for i,x in enumerate(d):
        item = parse(x)
        if item is None:
            continue
        n,p = item
        assert i in pair(n)
        assert by_seq.setdefault(n,(p,x))==(p,x)
    if not by_seq:
        return None
    lo,hi = min(by_seq),max(by_seq)
    assert hi-lo<=2 and len(by_seq)==hi-lo+1
    for s in range(lo,hi):
        assert by_seq[s+1][0] in edges.get(by_seq[s][0],())
    p,x = by_seq[hi]
    return hi,p,x

def repair(d):
    s,p,x = read(d)
    return [(i,x) for i in pair(s) if d[i]!=x]

def confirmed(d):
    return read(d) is not None and not repair(d)

def rejects(d):
    try:
        read(d)
    except AssertionError:
        return
    raise AssertionError('unsafe header combination accepted')

def corrupt(x):
    return x[:93]+bytes([x[93]^1])+x[94:]

def mix(old,new,mask):
    return b''.join((new if mask>>j&1 else old)[512*j:512*j+512] for j in range(8))

def during(old,new):
    # All sector masks reduce to at most three semantic outcomes.
    variants = {None:corrupt(new)}
    for mask in range(256):
        x = mix(old,new,mask)
        if parse(x) is not None:
            assert x in (old,new)
        variants[parse(x)] = x
    assert parse(old) in variants and parse(new) in variants
    return tuple(variants.values())

def faults(d,active):
    yield d,False
    for i in range(4):
        if i!=active:
            yield put(d,i,corrupt(d[i])),True

def publish(d,n,p):
    x = page(n,p)
    for i in pair(n):
        d = put(d,i,x)
    return d

# Negative control for the old "first valid slot commits" rule.
# The same observed (invalid,V) follows two different histories.
v,c = page(6,'V'),page(7,'C')
torn = mix(v,c,1)
assert parse(torn) is None
old_before = (torn,v)
old_after = (c,v)
assert (old_after[0][:4064]+v[4064:],v)==old_before
assert old_before != old_after
# With only two slots, even a two-copy rule loses the previous state
# when the first one tears and the second one suffers an independent fault.
assert all(parse(x) is None for x in (torn,corrupt(v)))

# Independent traces cover both directions and all three cleanup decisions.
paths = ['L P A0 A1 A2 V C C2','L X X2']
for prefix in ('L P','L P A0','L P A0 A1','L P A0 A1 A2','L P A0 A1 A2 V'):
    paths.append(prefix+' R0 R1 R2 B B2')
cases = restarts = losses = 0
seen = set()
terminal = []
for path in paths:
    d = (Z,)*4
    history = path.split()
    for n,p in enumerate(history,1):
        before = d
        d = publish(d,n,p)
        if (before,n,p) in seen:
            continue
        seen.add((before,n,p))
        x = page(n,p)
        assert confirmed(d)
        # A late fault after both copies are durable cannot roll back seq.
        for j in range(4):
            one = put(d,j,corrupt(d[j]))
            assert read(one)==(n,p,x)
            losses += 1
        pending = before
        for i in pair(n):
            for fragment in during(pending[i],x):
                for broken,spent in faults(put(pending,i,fragment),i):
                    cases += 1
                    # Oracle uses the write history and raw bytes, never the reader.
                    expected = n if x in broken else n-1
                    result = read(broken)
                    if not expected:
                        assert result is None and not confirmed(broken)
                        continue
                    assert result[:2]==(expected,history[expected-1])
                    assert confirmed(broken)==(broken.count(result[2])==2)
                    assert len(repair(broken))<=1
                    for j,copy in repair(broken):
                        # A crash while restoring the peer must preserve every
                        # acknowledged generation. Spend at most one late fault.
                        for part in during(broken[j],copy):
                            intermediate = put(broken,j,part)
                            trials = [(intermediate,True)] if spent else faults(intermediate,j)
                            for again,_ in trials:
                                restarts += 1
                                latest = n if x in again else n-1
                                recovered = read(again)
                                if not latest:
                                    assert recovered is None
                                    continue
                                assert recovered[:2]==(latest,history[latest-1])
                                for pos,b in repair(again):
                                    again = put(again,pos,b)
                                assert confirmed(again) and read(again)==recovered
                        fixed = put(broken,j,copy)
                        assert confirmed(fixed) and read(fixed)==result
            pending = put(pending,i,x)
    terminal.append((d,n,p))

# Abort on conflicts, including a different decision at the same seq.
stable = publish(publish((Z,)*4,5,'A2'),6,'V')
half = put(stable,1,c)
assert read(half)==(7,'C',c) and not confirmed(half) and repair(half)==[(3,c)]
# Find the odd slot even with an unreadable signature at offset zero.
image = {33:c,97:corrupt(c),0:corrupt(v)}
scanned = tuple(image.get(x+i,Z) for x in sorted(grid(128)) for i in range(2))
assert read(scanned)==(7,'C',c) and repair(scanned)==[(3,c)]
assert read(put(half,3,page(7,'C')))[1]=='C'
rejects(put(half,3,page(7,'R0')))
rejects(put(half,3,page(7,'C',b'?'*16)))
rejects(put(half,0,c))
rejects(put(stable,1,page(9,'C')))
rejects(put(stable,1,page(7,'A0')))
rejects((Z,page(5,'A2'),Z,c))
rejects(put(half,3,seal(c[:12]+pack('<I',7)+c[16:])))
# Reversing the retirement order exposes the obsolete step 1 after the
# maps it would need have been erased. Always clear the older pair first.
retire = unknown = 0
for disk,n,p in terminal:
    previous = pair(n-1)
    current = pair(n)
    unsafe = put(put(disk,current[0],Z),current[1],Z)
    assert read(unsafe)[1]==p[0] and read(unsafe)[1]!=p
    for i in previous+current:
        for part in during(disk[i],Z):
            for broken,_ in faults(put(disk,i,part),i):
                retire += 1
                got = read(broken)
                if got is None:
                    assert i in current and all(parse(broken[j]) is None for j in previous)
                    unknown += 1
                else:
                    assert got[:2]==(n,p)
        disk = put(disk,i,Z)
    assert read(disk) is None
print(len(seen),'publication edges;',cases,'interruption cases;',losses,'post-ack faults')
print(restarts,'interruptions during repair;',retire,'retirement cases;',unknown,'without a marker')
print('two-slot counterexample, conflict rejection and retirement order OK')
PY
LAB
