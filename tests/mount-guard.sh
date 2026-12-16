#!/bin/bash
# Fixed synthetic media only. The test bit has no reserved meaning in ext4.
set -eu
exec bwrap --ro-bind / / --unshare-net --unshare-pid --proc /proc --dev /dev \
  --tmpfs /tmp --chdir /tmp --setenv LC_ALL C --setenv PATH /usr/sbin:/usr/bin:/bin \
  /bin/bash -seu <<'LAB'
set -euo pipefail
mkdir -p rd/{bin,dev,proc,sys,mnt}
cp /usr/bin/busybox rd/bin
ln -s busybox rd/bin/sh
k=6.12.63+deb13-amd64
for m in crypto/crc32c_generic lib/crc16 fs/mbcache fs/jbd2/jbd2 fs/ext4/ext4 drivers/block/virtio_blk; do
  xz -dc /lib/modules/$k/kernel/$m.ko.xz > rd/${m##*/}.ko
done
cat >rd/init <<'GUEST'
#!/bin/sh
export PATH=/bin
/bin/busybox --install -s /bin
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs devtmpfs /dev
exec >/dev/console 2>&1
uname -r
for m in crc32c_generic crc16 mbcache jbd2 ext4 virtio_blk; do
  insmod /$m.ko || poweroff -f
done
sleep 1
for d in a b c d e f g; do
  for opt in ro ro,noload ro,sb=4096 rw; do
    echo "TRY vd$d $opt"
    if mount -t ext4 -o "$opt" /dev/vd$d /mnt; then
      mode=$(awk '$2=="/mnt" {print substr($4,1,2)}' /proc/mounts)
      echo "RESULT vd$d $opt $mode"
      umount /mnt || poweroff -f
    else
      echo "RESULT vd$d $opt rejected"
    fi
  done
done
poweroff -f
GUEST
chmod +x rd/init
(cd rd || exit; find . | cpio -o -H newc 2>/dev/null | gzip -1) > initrd.gz

boot() {
  local disk
  local -a drives=()
  for disk in "$@"; do
    drives+=(-drive "file=$disk.img,if=virtio,format=raw")
  done
  timeout 90 qemu-system-x86_64 -accel tcg -cpu max -m 384 -smp 2 \
    -nodefaults -display none -serial stdio -nic none -no-reboot \
    -kernel "/boot/vmlinuz-$k" -initrd initrd.gz -append 'console=ttyS0 quiet panic=1' \
    "${drives[@]}" </dev/null 2>&1 | tee vm.log
}


truncate -s 31M clean.img
mkfs.ext4 -q -b 4096 -I 256 -g 1024 -G 16 -N 4096 -O 64bit,metadata_csum,meta_bg,^resize_inode,flex_bg,^orphan_file,^metadata_csum_seed clean.img
dumpe2fs -g clean.img
e2fsck -fn clean.img
python3 - <<'PY'
from struct import unpack_from,pack_into
from shutil import copyfile
def crc(data):
    x=0xffffffff
    for b in data:
        x ^= b
        for _ in range(8):
            x=(x>>1) ^ (0x82f63b78 if x&1 else 0)
    return x
for name in ['dirty','readonly','primary','all','restored','errors']:
    copyfile('all.img' if name=='restored' else 'clean.img',name+'.img')
    with open(name+'.img','r+b') as f:
        for index,pos in enumerate([1024]+[x*1024*4096 for x in [1,3,5,7]]):
            if index and name not in ('all','restored'):continue
            f.seek(pos)
            s=bytearray(f.read(1024))
            assert unpack_from('<H',s,56)[0]==0xef53
            assert crc(s[:1020])==unpack_from('<I',s,1020)[0]
            if name in ('dirty','errors'):
                pack_into('<H',s,58,0 if name=='dirty' else 3)
            else:
                off,bit=(100,0x1000) if name=='readonly' else (96,1<<31)
                old=unpack_from('<I',s,off)[0]
                assert bool(old & bit)==(name=='restored')
                pack_into('<I',s,off,old^bit)
            pack_into('<I',s,1020,crc(s[:1020]))
            f.seek(pos)
            f.write(s)
PY
cmp clean.img restored.img
for id in clean dirty readonly primary all restored errors; do
  rc=0
  e2fsck -fn "$id.img" >report 2>&1 || rc=$?
  case $id in
    primary|all) test "$rc" = 8; grep 'unsupported feature.*FEATURE_I31' report ;;
    *) test "$rc" = 0 ;;
  esac
done
# Explicit backup selection can reach the checker even when the primary blocks it.
for id in clean primary all; do
  rc=0
  e2fsck -fn -b 1024 -B 4096 "$id.img" >report 2>&1 || rc=$?
  echo "backup check $id rc=$rc"
  if test "$id" = all; then
    test "$rc" = 8
    grep 'unsupported feature.*FEATURE_I31' report
  else
    grep 'Pass 5:' report
  fi
done
for id in primary all; do
  cp "$id.img" trial.img
  rc=0
  e2fsck -p trial.img >out 2>&1 || rc=$?
  test "$rc" = 8
  grep 'unsupported feature.*FEATURE_I31' out
  cmp "$id.img" trial.img
done
sha256sum primary.img all.img >sums
boot clean dirty readonly primary all restored errors
sha256sum -c sums
tr -d '\r' <vm.log | grep '^RESULT ' >results
test "$(wc -l <results)" = 28
for d in a b c d e f g; do
  for opt in ro ro,noload ro,sb=4096 rw; do
    expected=ro
    if test "$opt" = rw && test "$d" != c; then expected=rw; fi
    if test "$d" = e || { test "$d" = d && test "$opt" != ro,sb=4096; }; then
      expected=rejected
    fi
    grep -Fxq "RESULT vd$d $opt $expected" results
  done
done
test "$(grep -c 'unsupported optional features (80000000)' vm.log)" = 7
echo "Verified 28 mount requests"
LAB
