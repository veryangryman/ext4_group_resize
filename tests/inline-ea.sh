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
for tool in /usr/bin/{setfattr,getfattr}; do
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
for drive in a b c d e; do
mount -t ext4 /dev/vd$drive /mnt
cd /mnt
mkdir parent parent/d
for n in 1 2 3 4 5 6; do echo "$n" >parent/d/f$n; done
printf '%0100d' 1 >parent/d/f1
value=$(printf '%08192d' 2)
long=user.$(printf '%090d' 3)
other=$long
if test "$drive" != c; then other=user.$(printf '%090d' 4); fi
touch one two three
case "$drive" in d|e) printf abc >one ;; esac
case "$drive" in b|d|e)
  for i in $(seq 23 512); do : >tmp$i; done
;; esac
/setfattr -n user.large -v "$value" one
/setfattr -n "$long" -v "$value" two
/setfattr -n "$other" -v "$value" three
case "$drive" in b|d|e) rm tmp* ;; esac
cd /
umount /mnt
mount -t ext4 -o ro /dev/vd$drive /mnt
cd /mnt
test "$(cat parent/d/f1)" = "$(printf '%0100d' 1)"
for n in 2 3 4 5 6; do test "$(cat parent/d/f$n)" = "$n"; done
test "$(/getfattr --only-values -n user.large one)" = "$value"
case "$drive" in d|e) test "$(cat one)" = abc ;; esac
test "$(/getfattr --only-values -n "$long" two)" = "$value"
test "$(/getfattr --only-values -n "$other" three)" = "$value"
cd /
umount /mnt
echo "VERIFIED $drive"
done
echo 'GUEST VERIFIED'
GUEST
chmod +x rd/init
(cd rd; find . | cpio -o -H newc 2>/dev/null | gzip -1) > initrd.gz
truncate -s 64M volume
mkfs.ext4 -q -b 4096 -I 256 -N 1024 -O inline_data,ea_inode,meta_bg,^resize_inode,^orphan_file,^metadata_csum_seed volume
for id in a b c; do cp volume "$id.img"; done
for id in d e; do
  cluster=16384
  if test "$id" = e; then cluster=65536; fi
  truncate -s 64M "$id.img"
  mkfs.ext4 -q -b 4096 -I 256 -N 1024 -C "$cluster" \
    -O bigalloc,inline_data,ea_inode,meta_bg,^resize_inode,^orphan_file,^metadata_csum_seed "$id.img"
done
timeout 75 qemu-system-x86_64 -accel tcg -cpu max -m 384 -smp 2 \
  -nodefaults -display none -serial stdio -nic none -no-reboot \
  -kernel "/boot/vmlinuz-$k" -initrd initrd.gz -append 'console=ttyS0 quiet panic=1' \
  -drive file=a.img,if=virtio,format=raw -drive file=b.img,if=virtio,format=raw \
  -drive file=c.img,if=virtio,format=raw -drive file=d.img,if=virtio,format=raw \
  -drive file=e.img,if=virtio,format=raw </dev/null 2>&1 | tee vm.log
grep -q 'GUEST VERIFIED' vm.log
e2fsck -fn a.img
e2fsck -fn b.img
e2fsck -fn d.img
e2fsck -fn e.img
rc=0
e2fsck -fn c.img >shared.log 2>&1 || rc=$?
cat shared.log
test "$rc" = 4
grep -qx 'Extended attribute inode 23 ref count is 3, should be 2. Fix? no' shared.log
python3 -I - <<'PY'
from struct import unpack_from

def word(b, offset):
    return unpack_from("<I", b, offset)[0]

def half(b, offset):
    return unpack_from("<H", b, offset)[0]

def entries(data):
    pos = 0
    result = []
    while pos < len(data):
        ino, size, n, typ = unpack_from("<IHBB", data, pos)
        assert size % 4 == 0 and 8 + n <= size <= len(data) - pos
        assert typ == 1
        result.append((ino, data[pos+8:pos+8+n]))
        pos += size
    return result

def inline_parts(inode):
    assert word(inode, 32) & 0x10000000 and not word(inode, 28)
    head = 128 + half(inode, 128)
    assert word(inode, head) == 0xea020000
    base = head + 4
    assert inode[base:base+2] == bytes([4,7]) and inode[base+16:base+20] == b"data"
    assert not word(inode, base+4)
    start, size = base + half(inode, base+2), word(inode, base+8)
    assert start + size <= 256
    return inode[40:100], inode[start:start+size]

for name, target in [("a",23), ("b",513), ("c",23), ("d",513), ("e",513)]:
    with open(name+".img", "rb") as f:
        def read(at, size):
            f.seek(at)
            data = f.read(size)
            assert len(data) == size
            return data
        group = read(4096, 64)
        table = word(group, 8)
        def inode(number):
            return read(4096*table + (number-1)*256, 256)
        bits = int.from_bytes(read(word(group, 4)*4096, 128), "little")
        assert bits == (1 << 22) - 1 | (1 << (target - 1))
        first, second = inline_parts(inode(13))
        assert word(first, 0) == 12
        assert entries(first[4:]) == [(13+i, f"f{i}".encode()) for i in range(1,5)]
        assert entries(second) == [(18,b"f5"), (19,b"f6")]
        a,b = inline_parts(inode(14))
        assert len(b) == 40 and a+b == b"0"*99+b"1"
        assert inline_parts(inode(15))[1] == b""
        owner = inode(20)
        field = 128 + half(owner,128) + 4
        if name in ("d","e"):
            sb = read(1024, 1024)
            k = 4 if name == "d" else 16
            assert word(sb,100) & 0x200 and word(sb,96) & 0x8400 == 0x8400
            assert 1 << (word(sb,28) - word(sb,24)) == k
            assert word(sb,4) == 16384 and word(sb,0) == word(sb,40) == 1024
            allocated = int.from_bytes(read(word(group,0)*4096, 16384//k//8), "little")
            free = 16384//k - allocated.bit_count()
            assert free == half(group,12) and free*k == word(sb,12)
            assert word(owner,32) & 0x10000000 and word(owner,4) == 3
            assert owner[40:43] == b"abc" and owner[field+16:field+20] == b"data"
            assert owner[field:field+2] == bytes([4,7]) and not word(owner,field+4)
            assert not word(owner,field+8)
            field += 20
            assert owner[field+16:field+21] == b"large"
            # Candidate P=512, with the old table start. No changes to the FS.
            assert table == 34 and target == 513
            old = set(range(table,table+64))
            new = set(range(table,table+32))
            old_clusters = {b//k for b in old}
            new_clusters = {b//k for b in new}
            assert all(allocated & (1 << c) for c in old_clusters)
            assert len(old_clusters-new_clusters) == 32//k
            assert (table+32)//k in new_clusters
            assert old_clusters-new_clusters != {b//k for b in old-new}
            # Renumber the EA inode into slot 23 in the model. Inodes 20
            # and 23 share a destination block, so they need a single image.
            assert table+(target-1)//16 not in new
            assert table+22//16 == table+19//16 == 35
            print(name, "K", k, "table clusters", len(old_clusters), "->",
                  len(new_clusters), "boundary cluster retained", (table+32)//k)
        assert word(owner,field+4) == target and word(owner,field+8) == 8192
        addresses = [word(inode(i),104) for i in (21,22)]
        assert all(addresses) and (addresses[0] == addresses[1]) == (name == "c")
        for addr in set(addresses):
            block = read(addr*4096,4096)
            assert word(block,0) == 0xea020000 and word(block,4) == addresses.count(addr)
            assert word(block,36) == target and word(block,40) == 8192
        ea = inode(target)
        assert word(ea,32) & 0x00200000 and word(ea,4) == 8192
        assert half(ea,26) == 1 and (word(ea,12)<<32 | word(ea,36)) == 3
        print(name, "inline dir 4+2, file 60+40, EA inode", target,
              "owners 3, physical EA entries", 1+len(set(addresses)))
PY
LAB
