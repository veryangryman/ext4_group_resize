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
for m in crypto/crc32c_generic lib/crc16 fs/quota/quota_tree fs/quota/quota_v2 fs/mbcache fs/jbd2/jbd2 fs/ext4/ext4 drivers/block/virtio_blk; do
  xz -dc /lib/modules/$k/kernel/$m.ko.xz > rd/${m##*/}.ko
done
for tool in /usr/bin/{chattr,lsattr}; do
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
for m in crc32c_generic crc16 quota_tree quota_v2 mbcache jbd2 ext4 virtio_blk; do insmod /$m.ko; done
sleep 1
for drive in a b c d e f; do
  dev=/dev/vd$drive
  if grep -qw prepare /proc/cmdline; then
    mount -t ext4 "$dev" /mnt
    cd /mnt
    if test "$drive" = f; then rm x[0-9]*; fi
    mkdir team
    if test "$drive" != b; then /chattr -p 513 +P team; fi
    echo sample >team/item
    chown 1234:2345 team/item
    ln team/item team/alias
    if test "$drive" = c; then
      for i in $(seq 16 512); do : >t$i; done
    fi
    echo probe >probe
    if test "$drive" = c; then rm t[0-9]*; fi
    cd /
    umount /mnt
  fi
  mount -t ext4 -o ro,block_validity "$dev" /mnt
  cd /mnt
  test "$(cat team/item)" = sample
  test "$(cat team/alias)" = sample
  test "$(stat -c %i team/item)" = "$(stat -c %i team/alias)"
  test "$(cat probe)" = probe
  /lsattr -pd team team/item
  echo "checked $drive $(stat -c %i probe)"
  cd /
  umount /mnt
done
echo 'GUEST VERIFIED'
GUEST
chmod +x rd/init
(cd rd; find . | cpio -o -H newc 2>/dev/null | gzip -1) > initrd.gz

drives=()
for id in a b c d e f; do
  case $id in
    a|f) opts=(-O project) ;;
    b) opts=(-O quota) ;;
    c|d) opts=(-O quota,project,stable_inodes) ;;
    e) opts=(-O quota,project -E quotatype=prjquota) ;;
  esac
  truncate -s 64M "$id.img"
  mkfs.ext4 -q -b 4096 -I 256 -g 8192 -G 16 -N 1024 "${opts[@]}" "$id.img"
  if test "$id" = f; then
    seq 13 512 | sed 's@^@write /dev/null /x@' | debugfs -w -f - f.img >commands
    grep -qx 'Allocated inode: 512' commands
    tune2fs -Q prjquota f.img
    e2fsck -fn f.img
  fi
  drives+=(-drive "file=$id.img,if=virtio,format=raw")
done
boot() {
  timeout 75 qemu-system-x86_64 -accel tcg -cpu max -m 384 -smp 2 \
    -nodefaults -display none -serial stdio -nic none -no-reboot \
    -kernel "/boot/vmlinuz-$k" -initrd initrd.gz -append "console=ttyS0 quiet panic=1 $1" \
    "${drives[@]}" </dev/null 2>&1 | tee vm.log
  grep -q 'GUEST VERIFIED' vm.log
}
boot prepare
# Capture the logical order of the tables and the quota files before moving them.
inspect() {
python3 -I - "$1" <<'PY'
from pathlib import Path
import struct
import subprocess as sp
import sys
import hashlib

def word(data,offset):
    return struct.unpack_from("<I",data,offset)[0]

def debug(cmd):
    return sp.check_output(["debugfs","-R",cmd,image],stderr=sp.DEVNULL)

profiles = {
    # quota inode numbers, project flag, stable flag, probe number
    "a": ((0,0,0), True, False, 15),
    "b": ((3,4,0), False, False, 15),
    "c": ((3,4,12), True, True, 513),
    "d": ((3,4,12), True, True, 16),
    "e": ((0,0,12), True, False, 16),
    "f": ((0,0,513), True, False, 15),
}
for label,(quota,project,stable,probe) in profiles.items():
    image = label+".img"
    sp.run(["e2fsck","-fn",image],check=True,stdout=sp.DEVNULL)
    with open(image,"rb") as f:
        def read(at,n):
            f.seek(at)
            data = f.read(n)
            assert len(data) == n
            return data
        sb = read(1024,1024)
        assert tuple(word(sb,x) for x in (0x240,0x244,0x26c)) == quota
        assert word(sb,0x280) == (13 if quota[2] == 12 else 12)
        assert bool(word(sb,100)&0x100) == any(quota)
        assert bool(word(sb,100)&0x2000) == project
        assert bool(word(sb,92)&0x800) == stable
        assert word(sb,0)==1024 and word(sb,40)==512 and word(sb,32)==8192
        gd = [read(4096+64*i,64) for i in range(2)]
        starts = [word(g,8) for g in gd]
        assert starts == ([69,37] if sys.argv[1]=="after" and stable else [37,69])
        tables = b"".join(read(t*4096,32*4096) for t in starts)
        def inode(i):
            return tables[(i-1)*256:i*256]
        bitmap = b"".join(read(word(g,4)*4096,64) for g in gd)
        bits = int.from_bytes(bitmap,"little")
        item = 15 if quota[2] == 12 else 14
        expected = ((1 << item)-1) | (1 << (probe-1))
        if label == "f":
            expected |= 1 << (quota[2]-1)
            assert quota[2] > 2*256 and quota[2] <= 2*272
        assert bits == expected
        assert debug("stat /probe").startswith(f"Inode: {probe} ".encode())
        for path in ("item","alias"):
            assert debug("stat /team/"+path).startswith(f"Inode: {item} ".encode())
        assert struct.unpack_from("<H",inode(item),26)[0] == 2
        assert bool(word(inode(item-1),32)&0x20000000) == project
        for n in (item-1,item):
            assert struct.unpack_from("<H",inode(n),128)[0] >= 32
            assert word(inode(n),156) == (513 if project else 0)
        if stable:
            assert bits.bit_count() == 16
            # P=256 -> L=512, P=272 -> L=544, P=768 -> L=1536.
            assert [bits.bit_length() <= 2*p for p in (256,272,768)] == [label=="d",True,True]
        state = hashlib.sha256(sb[104:120]+bitmap+tables)
        for number,kind,who,space,count in zip(quota,("user","group","project"),
                (1234,2345,513),(4096,4096,8192),(1,1,2)):
            if not number:
                continue
            raw = debug(f"cat <{number}>")
            assert len(raw) == word(inode(number),4) > 0
            state.update(raw)
            rows = debug("list_quota "+kind).decode().splitlines()[1:]
            assert [who,space,0,0,count,0,0] in [list(map(int,r.split())) for r in rows if r.strip()]
        saved = Path(label+".sha256")
        if sys.argv[1] == "before":
            saved.write_bytes(state.digest())
        else:
            assert saved.read_bytes() == state.digest()
        print(label,sys.argv[1],starts,"quota",quota,"stable",stable,"U",bits.bit_count(),"max",bits.bit_length())
PY
}
inspect before
# Only move the two tables on the stable_inodes images. P remains 512.
for id in c d; do
  cp "$id.img" old
  dd if=old of="$id.img" bs=4096 count=32 skip=37 seek=69 conv=notrunc status=none
  dd if=old of="$id.img" bs=4096 count=32 skip=69 seek=37 conv=notrunc status=none
  printf '%s\n' 'set_bg 0 inode_table 69' 'set_bg 0 checksum calc' \
    'set_bg 1 inode_table 37' 'set_bg 1 checksum calc' | debugfs -w -f - "$id.img"
done
inspect after
boot verify
inspect after
LAB
