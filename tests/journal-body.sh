#!/bin/bash
# Fixed synthetic images only. No host mounts or network.
set -eu
exec bwrap --ro-bind / / --unshare-net --unshare-pid --proc /proc --dev /dev \
  --tmpfs /tmp --chdir /tmp --setenv PATH /usr/sbin:/usr/bin:/bin --setenv LC_ALL C \
  /bin/bash -seu <<'LAB'
python3 -I - <<'PY'
"""Fixed v3 body and replacement fixture. No device I/O."""
from hashlib import sha256
from struct import pack, pack_into, unpack_from
from itertools import chain

BL = 4096
Z = bytes(BL)
R, CAP = 8000, 8
V, FS = 262144+128,32768
slots = (32,33,96,97)
OP = bytes(range(16))
def H(x):
    return sha256(x).digest()

def page(x):
    assert len(x)<=BL
    return x.ljust(BL,b'\0')

def bad(x):
    return x[:121]+bytes([x[121]^1])+x[122:]

# 129 single-block runs yield two map pages. Two copies have unrelated layouts.
D = [tuple(2000+2*i for i in range(64)),tuple(5000-3*i for i in range(64))]
M = [(100,101),(105,106)]
m = b''.join(pack('<IIQQQ',s,0,i,a,1) for s,stream in enumerate(D+[(7000,)])
             for i,a in enumerate(stream)).ljust(2*BL,b'\0')
redo = [page(pack('<Q',i+100)) for i in range(47)]
undo = [page(pack('<Q',i+200)) for i in range(14)]
rows = [pack('<QQII32s32s',301+i if i<46 else 0,int(i==46),int(i>=33),0,H(new),
             H(undo[i-33]) if i>=33 else bytes(32)) for i,new in enumerate(redo)]
index = [page(pack('<8s16s6Q',b'E4GRPLN1',OP,47,14,2,0,3,64)
              +H(b'params')+H(b'src')+H(b'dst')+H(m)),
         page(b''.join(rows[:46])),page(rows[46])]
root = H(b''.join(index))
maps = [m[:BL],m[BL:]]
original = {0:page(b'protected W'),7000:page(b'temporary')}
for c in range(2):
    original.update(zip(M[c],maps))
    original.update(zip(D[c],index+redo+undo))
# Trusted layout for this fixture only. Expected digests for data come from rows.
objects = [(M,H(m)),([d[:3] for d in D],root)]
for i in range(61):
    row = rows[i] if i<47 else rows[i-47+33]
    objects.append(([(d[3+i],) for d in D],row[24:56] if i<47 else row[56:88]))
targets = set(chain.from_iterable(M+D))
def pair(n):
    return slots[n%2],slots[2+n%2]

def header(seq,table):
    x = bytearray(BL)
    pack_into('<8sHHIIIQQ16s',x,0,b'E4GRJNL3',3,BL,3,3,0,seq,1,OP)
    pack_into('<11Q4I',x,72,0,V*BL,FS,32,96,100,105,2,129,0,3,2048,512,1,256)
    x[176:240] = H(m)+root
    x[312:344] = H(b'params')
    pack_into('<QII',x,344,R,CAP,len(table))
    for j,a in enumerate(table):
        pack_into('<Q',x,360+8*j,a)
    x[4064:] = H(x[:4064])
    return bytes(x)

def check(b):
    if not b:
        raise ValueError('stop')

def layout_ok(v,w):
    grid = set()
    end = v
    while end:
        width = min(end,262144)
        for x in (end-width+width//4,end-width+3*width//4):
            if x and x+1<end:
                grid.update((x,x+1))
        end -= width
    j = list(chain(*M,*D,[7000],range(R,R+CAP)))
    return (set(slots)<=grid and FS<=v and len(j)==len(set(j))
            and all(0<a<v and a not in grid for a in j)
            and len(w)==len(set(w))==47 and w[-1]==0
            and all(0<=a<FS and a not in j and a not in slots for a in w))

w = [unpack_from('<Q',row)[0] for row in rows]
assert layout_ok(V,w)
assert not layout_ok(FS,w)
assert not layout_ok(V,[32]+w[1:])
assert not layout_ok(V,[R]+w[1:])

class Cut(Exception):
    pass

class Disk:
    def __init__(self):
        self.data = dict(original)
        self.data.update({a:header(6,()) for a in pair(6)})
        self.eio = set()
        self.once = set()
        self.log = []
        self.cut = self.fail = None
    def read(self,a):
        if a in self.eio or a in self.once:
            self.once.discard(a)
            raise OSError('read EIO')
        return self.data.get(a,Z)
    def write(self,a,b):
        assert a in slots or R<=a<R+CAP
        self.log.append(a)
        if self.fail=='write':
            raise OSError('write EIO')
        if self.cut and len(self.log)==self.cut[0]:
            split = self.cut[1]
            self.data[a] = b[:split]+self.data.get(a,Z)[split:]
            raise Cut()
        self.data[a] = b
    def flush(self):
        if self.fail=='flush':
            raise OSError('flush EIO')

def current(d):
    found = {}
    for a in slots:
        h = d.read(a)
        if H(h[:4064])!=h[4064:]:
            continue
        n = unpack_from('<Q',h,24)[0]
        base,cap,u = unpack_from('<QII',h,344)
        check(a in pair(n) and base==R and cap==CAP and u<=cap)
        t = unpack_from('<%dQ'%u,h,360)
        check(set(t)<=targets and h==header(n,t))
        check(found.setdefault(n,t)==t)
    check(found)
    for n in range(min(found),max(found)):
        check(n+1 in found and n in found)
        old,new = found[n],found[n+1]
        check(len(new)>len(old) and new[:len(old)]==old)
    n = max(found)
    return n,found[n]

def locate(t):
    return {a:R+i for i,a in enumerate(t)}

def inspect(d,t):
    redirect = locate(t)
    warn,move = [],{}
    for copies,want in objects:
        valid,errors = [],[]
        for addresses in copies:
            buffers = []
            for j,base in enumerate(addresses):
                a = redirect.get(base,base)
                try:
                    chunk = d.read(a)
                except OSError:
                    # Only exact read errors enter the two-probe branch.
                    retry = []
                    for _ in range(2):
                        try:
                            retry.append(d.read(a))
                        except OSError:
                            retry.append(None)
                    if retry==[None,None]:
                        errors.append((base,j))
                        chunk = None
                    else:
                        check(retry[0] is not None and retry[0]==retry[1])
                        warn.append(('transient',a))
                        chunk = retry[1]
                buffers.append(chunk)
            if None not in buffers:
                if H(b''.join(buffers))==want:
                    valid.append(buffers)
                else:
                    warn.append(('hash',addresses))
        check(valid and (len(valid)==1 or valid[0]==valid[1]))
        for base,j in errors:
            move[base] = valid[0][j]
    return warn,move

def resume(d,readonly=False):
    n,t = current(d)
    warn,move = inspect(d,t)
    if readonly:
        return warn,move
    # Finish a partial publication before allocating more space.
    for a in pair(n):
        if d.read(a)!=header(n,t):
            d.write(a,header(n,t))
            d.flush()
            check(d.read(a)==header(n,t))
    if not move:
        return warn,t
    nt = t+tuple(move)
    check(len(nt)<=CAP)
    for i,b in enumerate(move.values(),len(t)):
        d.write(R+i,b)
    d.flush()
    for i,b in enumerate(move.values(),len(t)):
        check(d.read(R+i)==b)
    warnings,more = inspect(d,nt)
    check(not more)
    for copies,digest in objects:
        for copy in copies:
            if set(copy).intersection(move):
                check(H(b''.join(d.read(locate(nt).get(a,a)) for a in copy))==digest)
    for slot in pair(n+1):
        x = header(n+1,nt)
        d.write(slot,x)
        d.flush()
        check(d.read(slot)==x)
    check(current(d)==(n+1,nt) and not inspect(d,nt)[1])
    return warnings,nt

def stops(d):
    try:
        resume(d)
    except (ValueError,OSError):
        return
    raise AssertionError('unsafe continuation')

for a in sorted(targets):
    d = Disk()
    d.data[a] = bad(d.data[a])
    warning,t = resume(d)
    assert len(warning)==1 and warning[0][0]=='hash' and t==() and not d.log
    d = Disk()
    d.eio = {a}
    assert set(resume(d,True)[1])=={a} and not d.log
    assert resume(d)==([],(a,))
    assert d.log==[R,*pair(7)] and d.data[R]==original[a]
    assert all(d.data[k]==b for k,b in original.items())
    # Persistent fault at the published spare. Last entry for a wins.
    d.eio.add(R)
    assert resume(d)==([],(a,a)) and d.data[R+1]==original[a]
    assert current(d)==(8,(a,a))
    d.once.add(R+1)
    assert resume(d)==([('transient',R+1)],(a,a))
    assert d.log==[R,*pair(7),R+1,*pair(8)]

for copies,_ in objects:
    d = Disk()
    d.eio.add(copies[0][0])
    other = copies[1][-1]
    d.data[other] = bad(d.data[other])
    stops(d)
    assert not d.log
# Mixed EIO and checksum failures in independent objects.
d = Disk()
d.eio.update((100,D[1][1],D[0][12],D[1][56]))
d.data[D[0][22]] = bad(d.data[D[0][22]])
warning,t = resume(d)
assert len(warning)==1 and len(t)==4 and set(t)==d.eio
# An additional bad page of the SAME object prevents publication.
d = Disk()
d.eio.add(100)
d.data[101] = bad(d.data[101])
stops(d)
assert current(d)==(6,()) and d.log==[R]
for step in ('write','flush'):
    d = Disk()
    d.eio.add(100)
    d.fail = step
    stops(d)
    assert current(d)==(6,()) and d.log==[R]
d = Disk()
d.eio.update(D[0][3:3+CAP+1])
stops(d)
assert not d.log
for forbidden in (0,32,R,7000,9999):
    d = Disk()
    d.data[33] = header(7,(forbidden,))
    stops(d)
    assert not d.log
d = Disk()
d.data[33] = header(7,(100,))
d.data[32] = header(8,(105,101))
stops(d)
assert not d.log

# Three pages must reach their new addresses before either control record.
failed = (101,D[1][1],D[0][-1])
cuts = repairs = 0
for step in range(1,6):
    for split in (0,1,7,24,32,356,360,368,384,512,1024,2048,4064,4095,4096):
        d = Disk()
        d.eio.update(failed)
        d.cut = (step,split)
        try:
            resume(d)
            raise AssertionError('missing cut')
        except Cut:
            pass
        seen = current(d)
        assert seen in ((6,()),(7,failed))
        if seen[0]==7:
            assert all(d.read(R+i)==original[b] for i,b in enumerate(failed))
            if d.read(97)!=header(7,failed):
                d.cut = (len(d.log)+1,512)
                try:
                    resume(d)
                    raise AssertionError('repair not interrupted')
                except Cut:
                    pass
                repairs += 1
        d.cut = None
        assert resume(d)==([],failed) and current(d)==(7,failed)
        assert all(d.read(s)==header(7,failed) for s in pair(7))
        assert all(d.data[k]==b for k,b in original.items())
        cuts += 1

# Cleanup uses original addresses and keeps the entire spare pool until step 2.
def wipe(d,phase):
    clear = list(chain(*D,[7000])) if phase==1 else list(chain(*M,range(R,R+CAP)))
    for a in clear:
        d.data[a] = Z
        d.flush()
        check(d.read(a)==Z)

d = Disk()
d.eio.update((100,D[0][4]))
assert resume(d)==([],(100,D[0][4]))
headers = {a:d.data[a] for a in slots}
for phase,blocked in [(1,D[0][4]),(2,100)]:
    try:
        wipe(d,phase)
        raise AssertionError('released on unreadable page')
    except OSError:
        pass
    assert all(d.data[a]==b for a,b in headers.items())
    if phase==1:
        assert d.read(R)==maps[0]
    d.eio.remove(blocked)
    wipe(d,phase)
assert all(d.read(a)==Z for a in targets.union(range(R,R+CAP)))
assert d.data[0]==original[0]
print(len(targets),'each: checksum warning / EIO / replacement EIO / transient;')
print(len(objects),'lost objects rejected;',cuts,'publication cuts;',repairs,'repair cuts; cleanup holds OK')
PY
LAB
