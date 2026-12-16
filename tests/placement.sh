#!/bin/bash
# Reproduce the inode table placement experiment. No input images or host mounts.
set -eu
exec bwrap --ro-bind / / --unshare-net --unshare-pid --proc /proc --dev /dev \
  --tmpfs /tmp --chdir /tmp --setenv LC_ALL C --setenv PATH /usr/sbin:/usr/bin:/bin \
  /bin/bash -seu <<'LAB'
set -o pipefail
trap 'echo "Failed at lab line $LINENO" >&2' ERR

# The guest uses a local Debian kernel and matching modules. No host modprobe.
mkdir -p rd/{bin,dev,proc,sys,mnt}
cp /usr/bin/busybox rd/bin
ln -s busybox rd/bin/sh
k=6.12.63+deb13-amd64
for m in crypto/crc32c_generic lib/crc16 fs/mbcache fs/jbd2/jbd2 fs/ext4/ext4 drivers/block/virtio_blk; do
  xz -dc /lib/modules/$k/kernel/$m.ko.xz > rd/${m##*/}.ko
done
cp /usr/sbin/resize2fs rd/
for lib in $(ldd /usr/sbin/resize2fs | awk '/=> \// {print $3}'); do
  cp -L --parents "$lib" rd/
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
uname -r
for m in crc32c_generic crc16 mbcache jbd2 ext4 virtio_blk; do
  insmod /$m.ko || poweroff -f
done
sleep 1
if ! test -b /dev/vdb; then
  mount -t ext4 /dev/vda /mnt && /resize2fs /dev/vda && umount /mnt && echo 'MIXED GROWN'
  poweroff -f
  exit
fi
for d in a b c d e f g h i; do
  echo "BEGIN vd$d"
  if mount -t ext4 -o rw,block_validity /dev/vd$d /mnt; then
    if test "$d" = h; then
      /resize2fs /dev/vdh || poweroff -f
    fi
    if test "$(cat /mnt/low)" = root-check && test "$(cat /mnt/high)" = remote-check &&
      echo changed-low >> /mnt/low && echo changed-high >> /mnt/high &&
      echo new-file > /mnt/new && sync && umount /mnt &&
      mount -t ext4 -o ro,block_validity /dev/vd$d /mnt &&
      test "$(tail -1 /mnt/low)" = changed-low && test "$(tail -1 /mnt/high)" = changed-high &&
      test "$(cat /mnt/new)" = new-file && umount /mnt; then
      echo "PASS vd$d"
    else
      echo "FAIL vd$d"
    fi
  else
    echo "REJECT vd$d"
  fi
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

# One descriptor block initially. The online resize requires a second.
truncate -s 128M mixed.img
mkfs.ext4 -q -b 4096 -I 256 -g 1024 -G 16 -N 4096 -O 64bit,metadata_csum,^meta_bg,^resize_inode,flex_bg,^orphan_file,^metadata_csum_seed mixed.img
dumpe2fs -h mixed.img | grep -E "Filesystem features|Inodes per group"
truncate -s 288M mixed.img
boot mixed
grep -q 'MIXED GROWN' vm.log
dumpe2fs -h mixed.img >header
grep -E '^First meta block group: +1$' header
grep -E '^Block count: +73728$' header
e2fsck -fn mixed.img

echo root-check >low
echo remote-check >high
{
  echo "write low /low"
  seq 13 8192 | sed 's@^@write /dev/null /f@'
  echo "write high /high"
} >cmds

# Extract table starts from group descriptors, including after growth.
tables() {
  dumpe2fs -g "$1" | awk -F: '$1 ~ /^[0-9]+$/ && $1<72 {print $1, $7}'
}

swap_tables() {
  local src=$1 g=$2 img=$3 a b
  a=$(awk '$1==0 {print $2}' layout)
  b=$(awk -v g="$g" '$1==g {print $2}' layout)
  test "$a" -gt 0 && test "$b" -gt 0 || exit 1
  echo "$img groups 0/$g swap blocks $a/$b"
  cp "$src" "$img"
  dd if="$src" of="$img" bs=4096 count=8 skip="$a" seek="$b" conv=notrunc status=none
  dd if="$src" of="$img" bs=4096 count=8 skip="$b" seek="$a" conv=notrunc status=none
  printf '%s\n' "set_bg 0 inode_table $b" "set_bg 0 checksum calc" \
    "set_bg $g inode_table $a" "set_bg $g checksum calc" | debugfs -w -f - "$img"
  awk -v g="$g" -v a="$a" -v b="$b" '{print $1, ($1==0 ? b : $1==g ? a : $2)}' layout >"$img.want"
}

for mode in flex plain mixed; do
  f=$mode-base.img
  if test "$mode" = mixed; then
    cp mixed.img "$f"
  else
    truncate -s 288M "$f"
    features=64bit,metadata_csum,meta_bg,^resize_inode,^orphan_file,^metadata_csum_seed
    if test "$mode" = flex; then
      set -- -G 16 -O "$features,flex_bg"
    else
      set -- -O "$features,^flex_bg"
    fi
    mkfs.ext4 -q -b 4096 -I 256 -g 1024 -N 9216 "$@" "$f"
  fi
  dumpe2fs -h "$f" >header
  grep -Eq '^Inodes per group: +128$' header
  grep -Eq '^Inode blocks per group: +8$' header
  debugfs -w -f cmds "$f" >out
  grep -qx 'Allocated inode: 8193' out
  e2fsck -fn "$f"
  tables "$f" >layout
  test "$(wc -l <layout)" = 72
  cp layout "$f.want"
  if test "$mode" = flex; then
    swap_tables "$f" 1 flex-1.img
    swap_tables "$f" 16 flex-16.img
  fi
  swap_tables "$f" 64 "$mode-64.img"
done

# Deliberate negative control: identical operation without flex_bg.
rc=0
e2fsck -fn plain-64.img >reject.log 2>&1 || rc=$?
test "$rc" = 4
grep 'Inode table for group 0 is not in group' reject.log
ok=(flex-base flex-1 flex-16 flex-64 plain-base mixed-64)
for id in "${ok[@]}" mixed-base; do
  tables "$id.img" | cmp "$id.img.want" -
  e2fsck -fn "$id.img"
  for name in low high; do debugfs -R "cat /$name" "$id.img" | cmp "$name" -; done
done
cp mixed-64.img online.img
cp mixed-64.img.want online.img.want
truncate -s 544M online.img
boot "${ok[@]}" plain-64 online mixed-base
for d in a b c d e f h i; do grep -q "^PASS vd$d" vm.log; done
grep -q '^REJECT vdg' vm.log
grep -q 'Inode table for group 0 not in group' vm.log

printf 'root-check\nchanged-low\n' > low.expected
printf 'remote-check\nchanged-high\n' > high.expected
echo new-file > new.expected
for id in "${ok[@]}" mixed-base online; do
  img=$id.img
  echo "Checking $img"
  e2fsck -fn "$img"
  tables "$img" | cmp "$img.want" -
  if test "$id" != online; then
    debugfs -R 'stat /' "$img" | grep 'Blockcount:'
    e2fsck -fp "$img"
    debugfs -R 'stat /' "$img" | grep 'Blockcount:'
    tables "$img" | cmp "$img.want" -
    truncate -s 544M "$img"
    resize2fs "$img"
  fi
  e2fsck -fn "$img"
  dumpe2fs -h "$img" >header
  grep -E '^Block count: +139264$' header
  case $id in mixed-*|online) grep -E '^First meta block group: +1$' header ;; esac
  tables "$img" | cmp "$img.want" -
  for name in low high new; do
    debugfs -R "cat /$name" "$img" | cmp "$name.expected" -
  done
  echo "VERIFIED $img"
done
LAB
