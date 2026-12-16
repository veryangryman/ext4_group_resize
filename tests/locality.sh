#!/bin/bash
# Measure allocations by the guest kernel. No input images or host mounts.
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
mount -t ext4 /dev/vda /mnt || poweroff -f
echo root >/mnt/item
for i in 1 2 3 4 5 6 7 8; do
  mkdir /mnt/t$i || poweroff -f
  mkdir /mnt/t$i/c || poweroff -f
  echo "entry $i" >/mnt/t$i/item
  echo "nested $i" >/mnt/t$i/c/item
done
sync
umount /mnt && echo 'ALLOCATED'
poweroff -f
GUEST
chmod +x rd/init
(cd rd || exit; find . | cpio -o -H newc 2>/dev/null | gzip -1) > initrd.gz

truncate -s 256M flex.img
mkfs.ext4 -q -b 4096 -I 256 -g 1024 -G 16 -N 8192 -O 64bit,metadata_csum,meta_bg,^resize_inode,flex_bg,^orphan_file,^metadata_csum_seed flex.img
timeout 90 qemu-system-x86_64 -accel tcg -cpu max -m 384 -smp 2 \
  -nodefaults -display none -serial stdio -nic none -no-reboot \
  -kernel "/boot/vmlinuz-$k" -initrd initrd.gz -append 'console=ttyS0 quiet panic=1' \
  -drive file=flex.img,if=virtio,format=raw </dev/null 2>&1 | tee vm.log
grep -q ALLOCATED vm.log
e2fsck -fn flex.img
dumpe2fs -g flex.img >groups
dumpe2fs -h flex.img >header
grep -E '^Inodes per group: +128$' header
grep -E '^Flex block group size: +16$' header
grep -E '^Blocks per group: +1024$' header
python3 -I - <<'PY'
from pathlib import Path
import re
import subprocess

table = {int(row.split(":")[0]): int(row.split(":")[-1])
         for row in Path("groups").read_text().splitlines() if row and row[0].isdigit()}
assert len(table) == 64


def record(name):
    def debugfs(what):
        return subprocess.check_output(["debugfs", "-R", what+" "+name, "flex.img"],
                                       stderr=subprocess.DEVNULL, text=True)
    number = int(re.search(r"^Inode: (\d+)", debugfs("stat"))[1])
    group, slot = divmod(number-1, 128)
    block = table[group] + slot//16
    imap = debugfs("imap")
    assert int(re.search(r"located at block (\d+)", imap)[1]) == block
    assert int(re.search(r"offset (0x[0-9a-f]+)", imap)[1], 16) == (slot % 16)*256
    # All measured directories and regular files occupy exactly one block.
    data, = map(int, debugfs("blocks").split())
    return number, group, block, data


names = ["/", "/item"] + [f"/t{i}"+suffix for i in range(1, 9)
                          for suffix in ("", "/c", "/item", "/c/item")]
rows = {name: record(name) for name in names}
assert len({r[0] for r in rows.values()}) == len(names)
summary = []
print("path ino group table_group data_group table_block data_block dir_distance data_distance")
for name, (ino, group, block, data) in rows.items():
    if name == "/":
        continue
    parent = rows[str(Path(name).parent)]
    print(name, ino, group, block//1024, data//1024, block, data,
          abs(parent[3]-block), abs(data-block))
    if name.endswith("/item"):
        summary.append((group//16 == parent[1]//16, block//16384 == data//16384,
                        group % 16 == parent[0] % 16))
assert len(summary) == 17
print("17 files: same parent flex, same physical flex as data, parent ino mod 16 matches",
      *map(sum, zip(*summary)))
print("objects with table outside logical group",
      sum(group != block//1024 for _, group, block, _ in rows.values()))
PY
LAB
