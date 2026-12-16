#!/bin/bash
# Fixed synthetic images only. No host mounts or network.
set -eu
exec bwrap --ro-bind / / --unshare-net --unshare-pid --proc /proc --dev /dev \
  --tmpfs /tmp --chdir /tmp --setenv PATH /usr/sbin:/usr/bin:/bin --setenv LC_ALL C \
  /bin/bash -seu <<'LAB'
python3 -I - <<'PY'
import struct
import subprocess as sp
from pathlib import Path

def readnum(data, offset, fmt="I"):
    return struct.unpack_from("<"+fmt, data, offset)[0]

image = Path("big.img")
for k, trials in [(4, [512,528,544,560]), (16, [512,528,544,560,736,752])]:
    baseline = None
    for p in trials:
        with image.open("wb") as stream:
            stream.truncate(128*1024**2)
        sp.run(["mkfs.ext4","-q","-I","256","-b","4096","-C",str(k*4096),
                "-O","bigalloc,meta_bg,^resize_inode,^orphan_file","-N",str(p),image],check=True)
        sp.run(["e2fsck","-fn",image],check=True,stdout=sp.DEVNULL)
        text = sp.check_output(["dumpe2fs","-h",image],text=True,stderr=sp.DEVNULL)
        header = dict(line.split(":",1) for line in text.splitlines() if ":" in line)
        assert "bigalloc" in header["Filesystem features"].split()
        assert int(header["Inodes per group"]) == int(header["Inode count"]) == p
        assert int(header["Cluster size"]) == k*4096
        blocks = int(header["Block count"])
        assert int(header["Blocks per group"]) == k*int(header["Clusters per group"])
        assert blocks == 32768 and blocks % k == 0
        with image.open("rb") as stream:
            stream.seek(4096)
            gd = stream.read(64)
            assert readnum(gd,8) == 34
            stream.seek(readnum(gd,0)*4096)
            used = int.from_bytes(stream.read(blocks//k//8), "little")
        free_clusters = readnum(gd,12,"H") + (readnum(gd,44,"H")<<16)
        free = int(header["Free blocks"])
        assert free_clusters == blocks//k - used.bit_count() and free == k*free_clusters
        t = int(header["Inode blocks per group"])
        assert t == p//16 and used & (1 << ((34+t-1)//k))
        overhead = int(header["Overhead clusters"])
        if baseline is None:
            baseline = free, overhead
        # The table starts at 34. Its original 32 blocks end just before 66.
        delta = (34+t-1)//k - 65//k
        assert free == baseline[0] - k*delta and overhead == baseline[1]+delta
        print("blocks/cluster",k,"P",p,"table",t,"free blocks",free,"delta",free-baseline[0])
PY
LAB
