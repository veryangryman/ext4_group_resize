#!/bin/bash
# Fixed synthetic images only. No host mounts or network.
set -eu
exec bwrap --ro-bind / / --unshare-net --unshare-pid --proc /proc --dev /dev \
  --tmpfs /tmp --chdir /tmp --setenv PATH /usr/sbin:/usr/bin:/bin --setenv LC_ALL C \
  /bin/bash -seu <<'LAB'
set -euo pipefail
cd /tmp
mkdir -p rd/{bin,dev,proc,sys,mnt}
cp /usr/bin/busybox rd/bin
ln -s busybox rd/bin/sh
k=6.12.63+deb13-amd64
for m in crypto/crc32c_generic lib/crc16 fs/mbcache fs/jbd2/jbd2 fs/ext4/ext4 drivers/block/virtio_blk; do
  xz -dc /lib/modules/$k/kernel/$m.ko.xz > rd/${m##*/}.ko
done
mkdir -p rd/etc
cp /etc/mke2fs.conf rd/etc/
for tool in /usr/sbin/mke2fs; do
  cp "$tool" rd/
  for lib in $(ldd "$tool" | awk '/=> \// {print $3}'); do cp -L --parents "$lib" rd/; done
done
cp -L --parents /lib64/ld-linux-x86-64.so.2 rd/
cat >rd/init <<'GUEST'
#!/bin/sh
export PATH=/bin
/bin/busybox --install -s /bin
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs devtmpfs /dev
exec >/dev/console 2>&1
trap 'poweroff -f' EXIT
set -e
for m in crc32c_generic crc16 mbcache jbd2 ext4 virtio_blk; do insmod /$m.ko; done
sleep 1
# These are private guest disks created in the lab below.
/mke2fs -q -F -b 4096 -O journal_dev /dev/vdd
/mke2fs -q -F -t ext4 -b 4096 -I 256 -J device=/dev/vdd /dev/vdc
mount -t ext4 /dev/vdc /mnt
echo external >/mnt/file
umount /mnt
mount -t ext4 -o ro /dev/vdc /mnt
test "$(cat /mnt/file)" = external
umount /mnt
echo EXTERNAL-OK
mount -t ext4 /dev/vdb /mnt
block=$(cat /mmp)
dd if=/dev/vdb bs=4096 skip="$block" count=1 2>/dev/null | od -An -tx4 -N8
umount /mnt
for d in a e; do
  mount -t ext4 -o commit=120 /dev/vd$d /mnt
  echo init >/mnt/start
  sync
  for i in 1 2 3 4; do
    echo test$i | dd of=/mnt/test$i conv=fsync
  done
  cat /proc/fs/ext4/vd$d/fc_info
  if test "$d" = a; then umount /mnt; fi
done
# e is intentionally left mounted on poweroff to capture a non-clean state.
echo 'GUEST VERIFIED'
GUEST
chmod +x rd/init
drives=()
for id in a b c d e; do
  truncate -s 128M "$id.img"
  drives+=(-drive "file=$id.img,if=virtio,format=raw")
done
for id in a e; do mkfs.ext4 -b 4096 -I 256 -q -O fast_commit "$id.img"; done
mkfs.ext4 -b 4096 -I 256 -q -O mmp b.img
dumpe2fs -h b.img 2>/dev/null | awk '/^MMP block number:/ {print $NF}' >rd/mmp
test -s rd/mmp
(cd rd; find . | cpio -o -H newc 2>/dev/null | gzip -1) > initrd.gz
boot() {
  timeout 75 qemu-system-x86_64 -accel tcg -cpu max -m 384 -smp 2 \
    -nodefaults -display none -serial stdio -nic none -no-reboot \
    -kernel "/boot/vmlinuz-$k" -initrd initrd.gz -append "console=ttyS0 quiet panic=1 $1" \
    "${drives[@]}" </dev/null 2>&1 | tee vm.log
  grep -q 'GUEST VERIFIED' vm.log
}
boot test
# Read both clean and unclean fixtures without replaying the log.
e2fsck -fn a.img
e2fsck -fn b.img
python3 -I - <<'PY'
from struct import unpack_from
from pathlib import Path
import re
import subprocess as sp

def read(name,offset):
    with open(name+".img","rb") as f:
        f.seek(offset)
        b = f.read(1024)
        assert len(b)==1024
        return b

def le(b,pos):
    return unpack_from("<I",b,pos)[0]

def be(b,pos):
    return unpack_from(">I",b,pos)[0]

log = Path("vm.log").read_text()
assert "EXTERNAL-OK" in log
commits = re.findall(r"^(\d+) commits$",log,re.M)
assert len(commits)==2 and all(int(c)>0 for c in commits)
for name in "ae":
    sb = read(name,1024)
    assert le(sb,92)&0x400 and le(sb,224)==8 and le(sb,228)==0
    addr = int(sp.check_output(["debugfs","-R","bmap <8> 0",name+".img"],stderr=sp.DEVNULL))
    j = read(name,addr*4096)
    assert be(j,0)==0xc03b3998 and be(j,4)==4 and be(j,12)==4096
    assert 0<be(j,84)<be(j,16)
    dirty = name=="e"
    assert bool(le(sb,96)&4)==dirty
    assert bool(be(j,28))==dirty and bool(be(j,40)&0x20)==dirty
    print(name,"needs recovery",dirty,"JBD2 start",be(j,28),"FC blocks",be(j,84))

sb = read("b",1024)
assert le(sb,96)&0x100 and le(sb,96)&0x2000
addr = unpack_from("<Q",sb,0x168)[0]
assert 0<addr<le(sb,4)
mmp = read("b",addr*4096)
active = int(re.search(r"004d4d50 ([a-f0-9]{8})",log).group(1),16)
assert active<=0xe24d4d4f and le(mmp,0)==0x4d4d50 and le(mmp,4)==0xff4d4d50
crc=le(sb,0x270)
for v in mmp[:1020]:
    crc ^= v
    for _ in range(8):
        crc=(crc>>1) ^ (0x82f63b78 if crc&1 else 0)
assert crc==le(mmp,1020)
print("MMP active -> clean, CRC32C verified")

fs,dev,j = read("c",1024),read("d",1024),read("d",4096)
assert le(fs,92)&4 and not le(fs,96)&8 and not le(fs,96)&4
assert le(fs,224)==0 and le(fs,228)!=0 and any(fs[208:224])
assert le(dev,96)&8 and fs[208:224]==dev[104:120]
assert be(j,0)==0xc03b3998 and be(j,64)==1 and be(j,28)==0
print("External journal: one user, UUID matched, journal_dev on separate image")
PY
LAB
