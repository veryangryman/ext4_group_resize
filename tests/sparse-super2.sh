#!/bin/bash
# Fixed synthetic images only. No host mounts or network.
set -eu
exec bwrap --ro-bind / / --unshare-net --unshare-pid --proc /proc --dev /dev \
  --tmpfs /tmp --chdir /tmp --setenv PATH /usr/sbin:/usr/bin:/bin --setenv LC_ALL C \
  /bin/bash -seu <<'LAB'
# e2fsprogs 1.47.2: record the precise result, including four known
# post-resize failures. A different toolchain requires re-evaluation.
python3 -I - <<'PY'
from pathlib import Path
from struct import unpack_from
import subprocess as sp

def tool(*args):
    return sp.check_output(args,stderr=sp.PIPE,text=True)

def layout(image, groups, backups, mode, size):
    with image.open('rb') as f:
        f.seek(1024)
        sb=f.read(1024)
        assert unpack_from("<I",sb,4)[0]==groups*size
        assert unpack_from("<I",sb,32)[0]==size
        assert unpack_from("<I",sb,40)[0]==(2048 if size==32768 else 128)
        compat,incompat,ro=unpack_from("<III",sb,92)
        assert compat&0x200 and ro&1
        assert bool(compat&16)==(mode=="reserve") and bool(incompat&16)==(mode=="meta")
        pair=unpack_from("<II",sb,0x24c)
        last=1 if groups==8 and backups==1 else groups-1
        assert pair==[(0,0),(0,last),(1,last)][backups]
        expected={0,*pair}
        for g in expected:
            f.seek(g*size*4096 if g else 1024)
            copy=f.read(1024)
            assert copy[56:58]==b"\x53\xef" and copy[104:120]==sb[104:120]
            assert unpack_from("<H",copy,90)[0]==g
    rows=[line.split(":") for line in tool("dumpe2fs","-g",image).splitlines()
          if line and line[0].isdigit()]
    assert len(rows)==groups
    assert {int(r[0]) for r in rows if r[2]!="-1"}==expected
    gdt={int(r[0]) for r in rows if r[3]!="-1"}
    assert gdt==({0,1} if mode=="meta" else expected)
    return pair

for size,mode,flag,diff in [(1024,"reserve","resize_inode","-(1024--1152)"),
                            (1024,"plain","^resize_inode","-(1024--1025)"),
                            (1024,"meta","meta_bg,^resize_inode","-1025"),
                            (32768,"reserve","resize_inode","-(32768--32896)")]:
    large = size==32768
    for backups in ([1,2] if large else range(3)):
        image=Path(f"{mode}{size}-{backups}.img")
        with image.open("xb") as f:
            f.truncate(8*size*4096)
        opts=f"num_backup_sb={backups}" + (",lazy_journal_init=1" if large else "")
        tool("mkfs.ext4","-q","-b","4096","-I","256","-g",str(size),"-G","16",
             "-N","16384" if large else "1024","-O","sparse_super2,"+flag,"-E",opts,image)
        before=layout(image,8,backups,mode,size)
        tool("e2fsck","-fn",image)
        with image.open("r+b") as f:
            f.truncate(12*size*4096)
        tool("resize2fs",image)
        after=layout(image,12,backups,mode,size)
        p=sp.run(["e2fsck","-fn",image],stdout=sp.PIPE,stderr=sp.STDOUT,text=True)
        print(size,mode,backups,before,"->",after,"e2fsck",p.returncode)
        if backups==1:
            assert p.returncode==4 and "Block bitmap differences:  "+diff in p.stdout.splitlines(),p.stdout
            print("Observed bitmap mismatch",diff)
        else:
            assert p.returncode==0,p.stdout
PY
LAB
