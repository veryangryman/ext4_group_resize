#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Only a disposable guest can see the synthetic partition.
set -eu
cd "$(dirname "$0")/.."
exec bwrap --ro-bind / / --unshare-net --unshare-pid --proc /proc --dev /dev \
    --tmpfs /tmp --setenv CARGO_TARGET_DIR /tmp/target --setenv CARGO_HOME /tmp/cargo \
    --setenv CARGO_NET_OFFLINE true --setenv LC_ALL C \
    --setenv PATH "$PATH:/usr/sbin:/usr/bin:/bin" /bin/bash -seu <<'LAB'
set -o pipefail
cargo build --locked --offline --release --bin ext4-group-analyze
mkdir -p /tmp/rd/{bin,dev,proc,sys,mnt,etc,work,tmp,usr/lib}
cp tools/archive-report.py tests/index-cost.py /tmp/rd/
cd /tmp
cp target/release/ext4-group-analyze rd/
cp /usr/bin/busybox rd/bin
ln -s busybox rd/bin/sh
cp -L /usr/bin/python3 rd/bin/python3
cp -R /usr/lib/python3.13 rd/usr/lib/
ln -s usr/lib rd/lib
for lib in $(ldd rd/ext4-group-analyze rd/bin/python3 | awk '/=> \// {print $3}'); do
    cp -L --parents "$lib" rd/
done
cp -L --parents /lib64/ld-linux-x86-64.so.2 rd/
k=6.12.63+deb13-amd64
for m in crypto/crc32c_generic lib/crc16 fs/mbcache fs/jbd2/jbd2 fs/ext4/ext4 drivers/block/virtio_blk; do
    xz -dc /lib/modules/$k/kernel/$m.ko.xz > rd/${m##*/}.ko
done
truncate -s 384M src.img
mkfs.ext4 -q -b 4096 -I 256 -N 6144 -U 01234567-89ab-cdef-8123-0123456789ab \
    -O ^orphan_file,^metadata_csum_seed -E lazy_itable_init=0 src.img
echo data >payload
debugfs -w -f - src.img <<'DEBUG'
set_bg 1 flags 4
set_bg 2 flags 4
seti <12> 1588
write payload /one
seti <1601> 1399
write payload /two
seti <3001> 2799
write payload /three
freei <12> 1588
freei <1601> 1399
freei <3001> 2799
DEBUG
e2fsck -fy src.img >repair.log 2>&1 || test "$?" = 1
e2fsck -fn src.img
target/release/ext4-group-analyze --image src.img --ipg 512,896 >offline
grep 'above_limit=' offline
test "$(awk -F'[= ]+' '/above_limit=/ {print $3}' offline | xargs)" = "3 2"
truncate -s 385M disk.img
printf 'label: dos\nlabel-id: 0x6ad41591\nstart=2048, type=83\n' | \
    sfdisk --no-reread --no-tell-kernel --wipe never --wipe-partitions never disk.img >/dev/null
dd if=src.img of=disk.img bs=1M seek=1 conv=sparse,notrunc status=none
cat >rd/init <<'GUEST'
#!/bin/sh
export PATH=/bin
/bin/busybox --install -s /bin
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs devtmpfs /dev
exec >/dev/console 2>&1
trap 'poweroff -f' EXIT
set -ex
for m in crc32c_generic crc16 mbcache jbd2 ext4 virtio_blk; do insmod /$m.ko; done
sleep 1
mkdir -p /dev/disk/by-partuuid
ln -s /dev/vda1 /dev/disk/by-partuuid/6ad41591-01
set -- --device /dev/vda1 --expect-uuid 01234567-89ab-cdef-8123-0123456789ab --expect-partuuid 6ad41591-01
if /ext4-group-analyze "$@" --mounted-estimate --ipg 512; then exit 1; fi
mount -t ext4 -o rw /dev/vda1 /mnt
if /ext4-group-analyze "$@" --ipg 512; then exit 1; fi
if /ext4-group-analyze "$@" --mounted-estimate --ipg 512 --write-set; then exit 1; fi
if /ext4-group-analyze --device /dev/vda1 --expect-uuid 11234567-89ab-cdef-8123-0123456789ab \
    --expect-partuuid 6ad41591-01 --mounted-estimate --ipg 512; then exit 1; fi
# Writes to an existing file leave the occupied inode set unchanged.
(while true; do echo record >> /mnt/one; sleep 0.01; done) &
writer=$!
python3 -I /archive-report.py "$@" --work-dir /work --mounted-estimate || {
    cat /work/*/stats.txt
    exit 1
}
kill -0 "$writer"
kill "$writer"
wait "$writer" || true
test "$(wc -l </mnt/one)" -gt 1
cat /work/*/stats.txt /work/*/summary.txt
grep -q 'boundary_bitmaps=2' /work/*/stats.txt
grep -q 'consistent_snapshot=no' /work/*/summary.txt
grep -q 'ipg=512 limit=1536 mandatory_moves_estimate=3 ' /work/*/summary.txt
grep -q 'ipg=896 limit=2688 mandatory_moves_estimate=2 ' /work/*/summary.txt
grep -q 'beyond_target_tib=463.73' /work/*/summary.txt
grep -q 'beyond_target_tib=24.87' /work/*/summary.txt
umount /mnt
/ext4-group-analyze "$@" --ipg 512,896 >/after
grep -q 'above_limit=3 ' /after
grep -q 'above_limit=2 ' /after
# Start appending new files before sampling. Exact totals can change.
mount -t ext4 -o rw /dev/vda1 /mnt
(
  i=0
  while true; do
    echo record >/mnt/call-$i
    i=$((i+1))
    sleep 0.05
  done
) &
writer=$!
sleep 0.22
/ext4-group-analyze "$@" --mounted-estimate --ipg 512,896,2048 --stats >/growing
kill -0 "$writer"
kill "$writer"
wait "$writer" || true
test -e /mnt/call-1
grep -q 'mandatory_moves_estimate=0 ' /growing
grep -q 'ipg=512 limit=1536 mandatory_moves_estimate=3 ' /growing
grep -q 'ipg=896 limit=2688 mandatory_moves_estimate=2 ' /growing
cat /growing
umount /mnt
echo MOUNTED-PASS
GUEST
chmod +x rd/init
(cd rd; find . | cpio -o -H newc 2>/dev/null | gzip -1) >initrd.gz
timeout 90 qemu-system-x86_64 -accel tcg -cpu max -m 512 -smp 2 \
    -nodefaults -display none -serial stdio -nic none -no-reboot \
    -kernel "/boot/vmlinuz-$k" -initrd initrd.gz -append 'console=ttyS0 quiet panic=1' \
    -drive file=disk.img,if=virtio,format=raw </dev/null 2>&1 | tr -d '\r' >guest.log
grep -q '^MOUNTED-PASS$' guest.log || { tail -55 guest.log; exit 1; }
grep -F 'analysis failed: block device mounted' guest.log
grep -F 'analysis failed: ext4 mount not visible' guest.log
grep -F 'analysis failed: filesystem UUID mismatch' guest.log
grep -E '^(ipg=|stage=|elapsed_ms=|MOUNTED-PASS)' guest.log
LAB
