#!/bin/bash
# Fixed synthetic images only. No host mounts or network.
set -eu
exec bwrap --ro-bind / / --unshare-net --unshare-pid --proc /proc --dev /dev \
  --tmpfs /tmp --chdir /tmp --setenv PATH /usr/sbin:/usr/bin:/bin --setenv LC_ALL C \
  /bin/bash -seu <<'LAB'
set -o pipefail
export E2FSPROGS_FAKE_TIME=1700000000
truncate -s 32M seed
mkfs.ext4 -q -b 4096 -I 256 -N 1024 -O 64bit,metadata_csum,^orphan_file seed
python3 -I - <<'PY'
from pathlib import Path
for n in [1,2,4,8]:
    Path(str(n)).write_bytes(b''.join(bytes([17+i])*4096 for i in range(n)))
PY
for side in src dst; do
    cp seed "$side"
    {
        if test "$side" = src; then
            echo 'write /dev/null /empty'
            echo 'write 8 /data'
        else
            echo 'write 8 /data'
            echo 'write /dev/null /empty'
        fi
        echo 'mkdir /child'
        echo 'ln /data /child/twin'
        echo 'sif /data links_count 2'
        echo 'ea_set /data user.tag demo'
        for n in 1 2 4; do echo "write $n /f$n"; done
    } | debugfs -w -f - "$side" >commands
    e2fsck -fn "$side" >check
done
python3 -I - <<'PY'
"""Small independent reader for the fixed, single-group ext4 fixtures only."""
from hashlib import sha256
from struct import unpack_from,pack
from copy import deepcopy
import os
import shutil

B=4096
seed=bytes(range(16))
H=lambda b:sha256(b).digest()
def u16(b,p):
    return unpack_from('<H',b,p)[0]
def u32(b,p):
    return unpack_from('<I',b,p)[0]
def readfs(path):
    nodes,edges={},{}
    fd=os.open(path,os.O_RDONLY)
    try:
        def block(i):
            assert 0<=i<8192
            return os.pread(fd,B,B*i)
        sb=block(0)[1024:]
        assert u16(sb,56)==0xef53 and u16(sb,88)==256 and u32(sb,0)==1024
        desc=block(1)
        bitmap=block(u32(desc,4))
        table=u32(desc,8)
        used=[i+1 for i in range(1024) if bitmap[i//8] & (1<<(i%8))]
        assert used==list(range(1,18))
        for i in [2]+used[10:]:
            b=os.pread(fd,256,table*B+(i-1)*256)
            kind=u16(b,0)&0xf000
            assert kind in (0x4000,0x8000) and u32(b,32)&0x80000
            assert u16(b,40)==0xf30a and u16(b,46)==0 and not u32(b,104)
            runs=[]
            for j in range(u16(b,42)):
                l,n,hi,lo=unpack_from('<IHHI',b,52+j*12)
                assert 0<n<32768 and hi==0 and lo+n<=8192
                runs.append((l,n,lo))
            # Mask only checksum fields, and store the extent map separately.
            meta=b[:40]+b[100:124]+b[126:130]+b[132:]
            nodes[i]=(kind,meta,tuple(runs))
            if kind==0x4000:
                for _,n,lo in runs:
                    for k in range(n):
                        buf=block(lo+k)
                        p=0
                        while p<B:
                            t,size,nm,typ=unpack_from('<IHBB',buf,p)
                            assert size>=8+nm and size%4==0 and p+size<=B
                            if t:
                                key=i,buf[p+8:p+8+nm]
                                assert key not in edges
                                edges[key]=t,typ
                            p+=size
        assert edges[2,b'child']==(14,2)
        assert edges[14,b'twin']==edges[2,b'data']
        assert b'demo' in nodes[edges[2,b'data'][0]][1]
        return nodes,edges
    finally:
        os.close(fd)

def uniform(n,tag,j):
    # Rejection sampling for an exact uniform residue.
    assert 0<n<2**64
    for attempt in range(2**32):
        raw=H(b'E4GRSEL1'+seed+pack('<BQQI',tag,n,j,attempt))
        v=int.from_bytes(raw,'little')
        if v<2**256-(2**256%n):
            return v%n
    raise AssertionError('counter exhausted')

def ranks(n,k):
    assert 0<=k<=n
    if not k:
        return set()
    offset=uniform(n,0,0)
    out=set()
    for j in range(k):
        a,b=j*n//k,(j+1)*n//k
        out.add((offset+a+uniform(b-a,1,j))%n)
    assert len(out)==k
    return out

def files(nodes):
    # Indexed by first written block. Excludes empty files from sampling.
    result={}
    for kind,meta,extents in nodes.values():
        if kind==0x8000 and extents:
            blocks=[lo+t for _,n,lo in extents for t in range(n)]
            assert blocks[0] not in result
            result[blocks[0]]=blocks
    return result

def selected(nodes,mode,value=0):
    f=files(nodes)
    blocks=sorted(b for lst in f.values() for b in lst)
    assert len(blocks)==len(set(blocks))
    if mode=='metadata':
        return []
    if mode=='full':
        return blocks
    if mode=='blocks':
        k=min(len(blocks),value//B)
        assert value>=B
        return [blocks[i] for i in sorted(ranks(len(blocks),k))]
    assert mode=='files' and 0<value<=1000000
    count=(len(f)*value+999999)//1000000
    return sorted(b for j in ranks(len(f),count) for b in f[sorted(f)[j]])

def frame(t,b):
    return pack('<HQ',t,len(b))+b

def manifest(path,fs,inv,mode,value=0,damage=None):
    nodes,edges=fs
    assert set(inv)<=set(nodes)
    norm=lambda i:inv.get(i,i)
    assert len({norm(i) for i in nodes})==len(nodes)
    records=[]
    for i,(kind,meta,runs) in nodes.items():
        records.append(((1,norm(i)),frame(1,pack('<I',norm(i))+meta)))
        for l,n,b in runs:
            records.append(((2,norm(i),l),frame(2,pack('<IQQQ',norm(i),l,n,b))))
    for (parent,name),(target,typ) in edges.items():
        assert target in nodes and parent in nodes
        records.append(((3,norm(parent),name),frame(3,pack('<IIHB',norm(parent),norm(target),len(name),typ)+name)))
    read=[]
    fd=os.open(path,os.O_RDONLY)
    try:
        for b in selected(nodes,mode,value):
            data=os.pread(fd,B,B*b)
            assert len(data)==B
            read.append(b)
            if damage==b:
                data=bytes([data[0]^1])+data[1:]
            records.append(((4,b),frame(4,pack('<Q',b)+H(data))))
    finally:
        os.close(fd)
    header=frame(0,seed+pack('<BQ',('metadata','blocks','files','full').index(mode),value))
    return H(b'E4GRTST1'+header+b''.join(x for _,x in sorted(records))),read

def native(path,fs,mode,value):
    # Restricted metadata inventory for this small fixture, not a discovery pass.
    fd=os.open(path,os.O_RDONLY)
    try:
        def block(i):
            return os.pread(fd,B,B*i)
        desc=block(1)
        meta={0,1,u32(desc,0),u32(desc,4),*range(u32(desc,8),u32(desc,8)+64)}
        for kind,_,runs in fs[0].values():
            if kind==0x4000:
                for _,n,lo in runs:
                    meta.update(range(lo,lo+n))
        chosen=selected(fs[0],mode,value)
        assert not meta.intersection(selected(fs[0],'full'))
        tag=('metadata','blocks','files','full').index(mode)
        h=sha256(b'E4GRMAN1'+seed+pack('<BQ',tag,value))
        for role,addresses in [(1,sorted(meta)),(2,chosen)]:
            for b in addresses:
                h.update(pack('<BQ',role,b)+H(block(b)))
        h.update(pack('<BQQ',255,len(meta),len(chosen)))
        return h.digest()
    finally:
        os.close(fd)

src,dst=readfs('src'),readfs('dst')
inv={12:13,13:12}
assert src[1][2,b'data'][0]==13 and dst[1][2,b'data'][0]==12
assert [len(x) for x in files(src[0]).values()]==[8,1,2,4]
for mode,value in [('metadata',0),('blocks',6*B+111),('files',500000),('full',0)]:
    baseline,read=manifest('src',src,{},mode,value)
    result,read2=manifest('dst',dst,inv,mode,value)
    assert baseline==result and read==read2
    assert native('src',src,mode,value)!=native('dst',dst,mode,value)
    assert manifest('dst',dst,{},mode,value)[0]!=baseline
    all_blocks=selected(src[0],'full')
    assert len(all_blocks)==15
    if mode=='files':
        groups=list(files(src[0]).values())
        assert sum(set(g).issubset(read) for g in groups)==2
        assert all(not set(g).intersection(read) or set(g).issubset(read) for g in groups)
    else:
        assert len(read)==dict(metadata=0,blocks=6,full=15)[mode]
    for b in all_blocks:
        changed=manifest('dst',dst,inv,mode,value,b)[0]!=baseline
        assert changed==(b in read)
    print(mode,'read',len(read),'of',len(all_blocks),'detected',len(read))

# Detect changed hard-link topology, an altered parent, raw name, metadata,
# inline xattr, extent address and sparse layout even without content I/O.
expected=manifest('src',src,{},'metadata')[0]
for case in range(7):
    n,e=deepcopy(dst)
    kind,meta,extents=n[12]
    l,count,lo=extents[0]
    if case==0:
        e[14,b'twin']=(13,1)
    if case==1:
        e[14,b'..']=(14,2)
    if case==2:
        e[2,b'Data']=e.pop((2,b'data'))
    if case==3:
        n[12]=kind,bytes([meta[0]^1])+meta[1:],extents
    if case==4:
        n[12]=kind,meta.replace(b'demo',b'demO'),extents
    if case==5:
        n[12]=kind,meta,((l,count,lo+1),)
    if case==6:
        n[12]=kind,meta,((l+1,count-1,lo+1),)
    assert manifest('dst',(n,e),inv,'metadata')[0]!=expected

# All rotations of any fixed set of k stratified picks cover every
# position k times. Verify without exercising the digest comparison.
cases=0
for n in range(1,33):
    for k in range(1,n+1):
        picks=ranks(n,k)
        assert all(sum((i-shift)%n in picks for shift in range(n))==k for i in range(n))
        cases+=1
assert ranks(0,0)==set()
print('7 metadata changes; 60 content mutations;',cases,'rotation checks OK')

# One physical byte change after verification. Both virtual views now read
# the same bad byte. Only a saved pre-change root can detect this in general.
shutil.copyfile('dst','changed')
b=selected(dst[0],'blocks',6*B+111)[0]
with open('changed','r+b') as f:
    f.seek(b*B)
    first=f.read(1)[0]
    f.seek(b*B)
    f.write(bytes([first^1]))
assert readfs('changed')==dst
for mode,val in [('metadata',0),('blocks',6*B+111),('full',0)]:
    assert (native('changed',dst,mode,val)==native('dst',dst,mode,val))==(mode=='metadata')
print('one changed payload byte: metadata unchanged, selected and full roots changed')

# Exercise the exact v5 fields in isolation. No slot selection in this test.
from struct import pack_into
def terminal(mode,arg,phase,roots):
    h=bytearray(B)
    pack_into('<8sHHIII',h,0,b'E4GRJNL5',5,B,0,phase,2)
    h[40:56]=seed
    pack_into('<HB5xQ',h,2472,1,mode,arg)
    h[2488:2552]=roots
    h[4064:]=H(h[:4064])
    return bytes(h)

def verify_terminal(h,path,fs):
    assert h[4064:]==H(h[:4064]) and h[40:56]==seed
    assert u16(h,2472)==1 and h[2475:2480]==bytes(5)
    mode=('metadata','blocks','files','full')[h[2474]]
    arg=unpack_from('<Q',h,2480)[0]
    saved={6:h[2520:2552],7:h[2488:2520]}[u32(h,16)]
    return saved==native(path,fs,mode,arg)

for code,(mode,val) in enumerate([('metadata',0),('blocks',6*B+111),('files',500000),('full',0)]):
    index=bytearray(B)
    index[104:136]=native('src',src,mode,val)
    index[136:168]=native('dst',dst,mode,val)
    done=terminal(code,val,6,index[104:168])
    back=terminal(code,val,7,index[104:168])
    index[:]=bytes(B)
    assert verify_terminal(done,'dst',dst) and verify_terminal(back,'src',src)
    assert not verify_terminal(done,'src',src) and not verify_terminal(back,'dst',dst)
    assert verify_terminal(done,'changed',dst)==(b not in selected(dst[0],mode,val))
print('v5 roots after index removal: 4 modes, commit and rollback OK')
PY
e2fsck -fn changed >check
LAB
