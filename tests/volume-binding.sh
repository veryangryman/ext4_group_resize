#!/bin/bash
# Fixed synthetic images only. No host mounts or network.
set -eu
exec bwrap --ro-bind / / --unshare-net --unshare-pid --proc /proc --dev /dev \
  --tmpfs /tmp --chdir /tmp --setenv PATH /usr/sbin:/usr/bin:/bin --setenv LC_ALL C \
  /bin/bash -seu <<'LAB'
python3 -I - <<'PY'
"""Private tmpfs images and synthetic provider IDs only."""
from hashlib import sha256
from itertools import product
from pathlib import Path
from struct import pack, pack_into, unpack_from
import os

BL = 4096
Z = bytes(BL)
V = 128*BL
A,B = 32,96
slots = (A,A+1,B,B+1)
OP,NEW,THIRD = (bytes([i])*16 for i in (1,2,3))
H = lambda x: sha256(x).digest()
def check(ok):
    if not ok:
        raise ValueError('denied')

def identity(s,namespace,raw):
    check(s in (1,2) and 1<=len(namespace)<=64 and 1<=len(raw)<=1024)
    check(all(i in b'abcdefghijklmnopqrstuvwxyz0123456789._-' for i in namespace))
    return H(b'E4GRVID1'+pack('<HH',s,len(namespace))+namespace+pack('<H',len(raw))+raw)

first = identity(2,b'fixture-v1',b'original')
second = identity(2,b'fixture-v1',b'copy')
assert first!=identity(1,b'fixture-v1',b'original')
assert identity(1,b'ab',b'c')!=identity(1,b'a',b'bc')
def seal(b):
    return bytes(b[:4064])+H(b[:4064])
def num(h,at):
    return unpack_from('<Q',h,at)[0]
def pair(n):
    return (A+n%2,B+n%2)

anchor = b'K'*BL
after = b'N'*BL
before = b'O'*BL
mixed = before[:422]+after[422:]
def initial():
    b=bytearray(BL)
    pack_into('<8sHHIIIQQ16s16s',b,0,b'E4GRJNL4',4,BL,3,3,0,6,1,OP,b'F'*16)
    pack_into('<11Q4I',b,72,0,V,128,A,B,41,42,1,2,0,2,2048,512,1,256)
    b[176:240] = H(b'map')+H(b'plan')
    b[240:272] = first
    pack_into('<Q',b,272,8)
    b[280:344] = H(anchor)+H(b'params')
    pack_into('<QII',b,344,100,8,1)
    pack_into('<Q',b,360,51)
    pack_into('<HHIQ16s32s',b,2408,0,2,0,1,OP,bytes(32))
    return seal(b)

def move(h,kind,scheme,device,off,cid):
    seq = num(h,24)+1
    check(kind in (1,2) and cid not in (OP,bytes(16),h[2424:2440]))
    check(scheme in (1,2,3) and (scheme==3)==(device==bytes(32)))
    check(kind==2 or off==num(h,72))
    b = bytearray(h)
    pack_into('<Q',b,24,seq)
    pack_into('<Q',b,72,off)
    b[240:272] = device
    pack_into('<HHIQ16s32s',b,2408,kind,scheme,0,seq,cid,H(h))
    return seal(b)

def inspect(img):
    valid = {}
    for a in slots:
        h = img[a]
        if H(h[:4064])!=h[4064:]:
            continue
        n = num(h,24)
        check(h[:12]==b'E4GRJNL4'+pack('<HH',4,BL) and a in pair(n))
        check(h[40:56]==OP and num(h,80)==V and 1<=num(h,2416)<=n)
        check(valid.setdefault(n,h)==h)
    check(valid and max(valid)-min(valid)<=2)
    # This fixture contains consecutive changes of binding only.
    for n in range(min(valid),max(valid)):
        check(n+1 in valid)
        h = valid[n+1]
        k,s = unpack_from('<HH',h,2408)
        check(move(valid[n],k,s,h[240:272],num(h,72),h[2424:2440])==h)
    return valid[max(valid)]

def gate(img,device,expected,*,off=0,length=V,iso=True,unique=True,manual=False,
         change=None,proof=False,plan=True):
    h = inspect(img)
    check(length==V and iso and unique and plan and expected==h[2424:2440])
    check(num(h,272)==8 and H(img[8])==h[280:312])
    # Applying(1): first packet new, second possibly torn, third protected and old.
    check(img[3]==after and img[0]==before)
    if change:
        kind,parent,new_target = change
        check(proof and H(h)==parent and device==new_target)
        check(kind in (1,2) and (kind==2 or off==num(h,72)))
        check(device!=bytes(32) or manual)
        if num(h,24)==num(h,2416)>1 and any(img[a]!=h for a in pair(num(h,24))):
            # Only complete this exact binding. No second adoption or new ID.
            check(kind==unpack_from('<H',h,2408)[0] and device==h[240:272])
            check(off==num(h,72))
    else:
        check(num(h,72)==off and h[240:272]==device)
        check(device!=bytes(32) or (manual and proof))
        check(all(img[a]==h for a in pair(num(h,24))))
    return h

def rejects(fn,*args,**kwargs):
    try:
        fn(*args,**kwargs)
    except ValueError:
        return
    raise AssertionError('unsafe acceptance')

old=initial()
base={a:Z for a in slots}
base.update({0:before,3:after,4:mixed,8:anchor,A:old,B:old})
assert gate(base,first,OP)==old
rejects(gate,base,second,OP)
rejects(gate,base,first,NEW)
for invalid in (dict(off=BL),dict(length=V+BL),dict(iso=False),dict(unique=False),dict(plan=False)):
    rejects(gate,base,first,OP,**invalid)
for block in (0,3,8):
    rejects(gate,{**base,block:Z},first,OP)
assert gate({**base,4:Z},first,OP)==old
rejects(gate,{**base,A:Z,B:Z},first,OP)
request = (2,H(old),second)
rejects(gate,base,second,OP,change=request)
rejects(gate,base,second,OP,proof=True,change=(2,H(Z),second))
rejects(gate,base,second,OP,proof=True,change=request,iso=False)
rejects(gate,base,second,OP,proof=True,change=(1,H(old),second),off=BL)
assert gate(base,second,OP,proof=True,change=request,off=BL)==old
assert gate(base,second,OP,proof=True,change=(1,H(old),second))==old
copy=move(old,2,2,second,BL,NEW)
rebound=move(old,1,2,second,0,NEW)
manual=move(old,1,3,bytes(32),0,NEW)
def both(img,h):
    return {**img,**dict.fromkeys(pair(num(h,24)),h)}
complete=both(base,copy)
assert gate(complete,second,NEW,off=BL)==copy
rejects(gate,complete,second,OP,off=BL)
rejects(gate,complete,first,OP)
rejects(gate,both(base,manual),bytes(32),NEW)
assert gate(both(base,manual),bytes(32),NEW,manual=True,proof=True)==manual
next_h=move(copy,1,2,first,BL,THIRD)
three={**complete,A:next_h}
assert inspect(three)==next_h
rejects(gate,three,second,NEW,off=BL)
rejects(inspect,{**complete,B+1:rebound})
for at in [12,16,20,32,40,56,80,160,208,312,356,360,2416,2440]:
    changed=bytearray(copy)
    changed[at]^=1
    rejects(inspect,both(base,seal(changed)))

# Newest record wins before checking which target matches.
cuts=0
for h,off in ((copy,BL),(rebound,0)):
    for mask in range(256):
        fragment = b''.join((h if mask>>j&1 else Z)[j*512:j*512+512] for j in range(8))
        for first_done in (False,True):
            d={**base,A+1:h if first_done else fragment,B+1:fragment if first_done else Z}
            newest=inspect(d)
            assert newest==(h if first_done or fragment==h else old)
            if newest==h:
                rejects(gate,d,first,OP)
                # Resume is blocked until a separate, idempotent finish.
                if d[B+1]!=h:
                    rejects(gate,d,second,NEW,off=off)
                    kind=unpack_from('<H',h,2408)[0]
                    rejects(gate,d,first,NEW,off=off,proof=True,change=(kind,H(h),first))
                    d[B+1]=gate(d,second,NEW,off=off,proof=True,change=(kind,H(h),second))
                assert gate(d,second,NEW,off=off)==h
            else:
                rejects(gate,d,second,OP,off=off)
            cuts+=1

# Cross-check the linear rollback suffix test with a brute-force oracle.
def possible(packets):
    lo,hi=0,len(packets)
    for j,(new,original) in enumerate(packets):
        if not new:
            hi=min(hi,j)
        if not original:
            lo=max(lo,j)
    return lo<=hi

suffixes=0
for size in range(7):
    for packets in product(tuple(product((False,True),repeat=2)),repeat=size):
        oracle=any(all(j==k or (new if j<k else original)
                       for j,(new,original) in enumerate(packets)) for k in range(size+1))
        assert possible(packets)==oracle
        suffixes+=1

# Real file identity for a single tmpfs lifetime. The binding provider above
# remains synthetic and cannot prove identity across a real reboot.
image=bytearray(V)
for a,b in base.items():
    image[a*BL:(a+1)*BL]=b
path=Path('source')
path.write_bytes(image)
with path.open('rb') as f:
    renamed=path.rename('renamed')
    os.link(renamed,'alias')
    assert os.path.samefile(f.fileno(),'alias')
    path.write_bytes(renamed.read_bytes())
    assert not os.path.samefile(f.fileno(),path)
    assert path.read_bytes()==renamed.read_bytes()
    with path.open('r+b') as g:
        for a in pair(7):
            assert os.pwrite(g.fileno(),move(old,2,2,second,0,NEW),a*BL)==BL
            os.fsync(g.fileno())
    assert f.read()==image and Path('alias').read_bytes()==image
    adopted=path.read_bytes()
    diff={i for i in range(V//BL) if image[i*BL:(i+1)*BL]!=adopted[i*BL:(i+1)*BL]}
    assert diff==set(pair(7))
    # A full, coherent rollback of all bytes with the same provider ID
    # cannot be detected from those bytes. Isolation is an independent input.
    snap=dict(base)
    assert gate(snap,first,OP)==gate(base,first,OP)
    rejects(gate,snap,first,OP,iso=False)

print('binding, stale commands, clone and manual selection OK')
print(cuts,'publication cases;',suffixes,'rollback suffixes; tmpfs changed only slots',sorted(diff))
PY
LAB
