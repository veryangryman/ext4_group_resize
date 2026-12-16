#!/bin/bash
# Compare directory scans on two layouts in a disposable VM. No input images or host mounts.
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
# Small guest probe to separate readdir from fstatat. No timing assumptions.
gcc -static -O2 -Wall -Wextra -Werror -x c -o rd/scan - <<'C'
#define _GNU_SOURCE
#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static unsigned long sectors(const char *device)
{
    char path[80];
    unsigned long count, busy;
    snprintf(path, sizeof(path), "/sys/block/%s/stat", device);
    for (int i = 0; i < 200; i++) {
        FILE *f = fopen(path, "r");
        assert(f);
        int rc = fscanf(f, "%*u %*u %lu %*u %*u %*u %*u %*u %lu", &count, &busy);
        assert(rc == 2);
        fclose(f);
        if (!busy)
            return count;
        usleep(10000);
    }
    assert(0);
}

static void scan(int d, int packed, int attributes)
{
    char path[32];
    snprintf(path, sizeof(path), "/mnt/d%02d", d);
    DIR *dir = opendir(path);
    assert(dir);
    int seen[128] = {0}, alias = 0;
    for (;;) {
        errno = 0;
        struct dirent *entry = readdir(dir);
        if (!entry) {
            assert(!errno);
            break;
        }
        const char *name = entry->d_name;
        if (!strcmp(name, ".") || !strcmp(name, ".."))
            continue;
        int n = 0;
        if (!strcmp(name, "alias")) {
            alias++;
        } else {
            assert(sscanf(name, "f%d", &n) == 1 && n >= 0 && n < 128);
            seen[n]++;
        }
        ino_t want = 513 + (packed ? d*128 + n : n*16 + d);
        assert(entry->d_ino == want);
        if (attributes) {
            struct stat st;
            assert(fstatat(dirfd(dir), name, &st, AT_SYMLINK_NOFOLLOW) == 0);
            assert(st.st_ino == want && S_ISREG(st.st_mode) && st.st_size == 0);
            assert(st.st_nlink == (want == 513 ? 2u : 1u));
        }
    }
    assert(alias == (d == 0));
    for (int n = 0; n < 128; n++)
        assert(seen[n] == 1);
    closedir(dir);
}

int main(int argc, char **argv)
{
    assert(argc == 4);
    int packed = !strcmp(argv[2], "packed");
    unsigned long v[5];
    v[0] = sectors(argv[1]);
    for (int i = 0; i < 16; i++)
        scan(i, packed, 0);
    v[1] = sectors(argv[1]);
    scan(0, packed, 1);
    v[2] = sectors(argv[1]);
    scan(0, packed, 1);
    v[3] = sectors(argv[1]);
    for (int i = 1; i < 16; i++)
        scan(i, packed, 1);
    v[4] = sectors(argv[1]);
    printf("SCAN %s %s %lu %lu %lu %lu %lu\n", argv[2], argv[3],
           v[1]-v[0], v[2]-v[1], v[3]-v[2], v[4]-v[3], v[4]-v[1]);
    return 0;
}
C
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
for device in vda vdb vdc vdd; do
  case $device in vda|vdc) layout=packed ;; *) layout=striped ;; esac
  case $device in vda|vdb) ra=0 ;; *) ra=32 ;; esac
  mount -t ext4 -o "ro,noload,inode_readahead_blks=$ra" "/dev/$device" /mnt || poweroff -f
  /scan "$device" "$layout" "$ra" || poweroff -f
  umount /mnt || poweroff -f
done
echo 'SCAN DONE'
poweroff -f
GUEST
chmod +x rd/init
(cd rd || exit; find . | cpio -o -H newc 2>/dev/null | gzip -1) > initrd.gz

export E2FSPROGS_FAKE_TIME=1700000000
truncate -s 64M seed
mkfs.ext4 -q -b 4096 -I 256 -g 1024 -G 16 -N 8192 -O 64bit,metadata_csum,meta_bg,^resize_inode,flex_bg,^orphan_file,^metadata_csum_seed seed
# Keep directory inodes in group 0. Start the measured files at group 1.
{
  printf 'mkdir /d%02d\n' {0..15}
  seq 28 512 | sed 's@^@write /dev/null /pad@'
} | debugfs -w -f - seed >cmds
for layout in packed striped; do
  cp seed "$layout.img"
  python3 -I - "$layout" <<'PY' | debugfs -w -f - "$layout.img" >cmds
import sys
for i in range(2048):
    d, f = divmod(i, 128) if sys.argv[1] == "packed" else (i % 16, i // 16)
    print(f"write /dev/null /d{d:02}/f{f:03}")
print("ln /d00/f000 /d00/alias")
print("sif /d00/f000 links_count 2")
PY
  e2fsck -fn "$layout.img"
  dumpe2fs -h "$layout.img" >header
  grep -Eq '^Inodes per group: +512$' header
  dumpe2fs -g "$layout.img" >"$layout.groups"
done
cmp packed.groups striped.groups
python3 -I - <<'PY'
from pathlib import Path
table = {int(r[0]): int(r[6]) for line in Path("packed.groups").read_text().splitlines()
         if line and line[0].isdigit() for r in [line.split(":")]}
for layout in ("packed", "striped"):
    sets = [set() for _ in range(16)]
    for i in range(2048):
        g, slot = divmod(512 + i, 512)
        sets[i // 128 if layout == "packed" else i % 16].add(table[g] + slot // 16)
    assert {len(s) for s in sets} == ({8} if layout == "packed" else {128})
    assert len(set.union(*sets)) == 128
    print(layout, "blocks per directory", len(sets[0]), "sum", sum(map(len, sets)),
          "union", len(set.union(*sets)))
PY

# Separate read-only virtio disks keep the guest page caches independent.
drives=()
for layout in packed striped packed striped; do
  drives+=(-drive "file=$layout.img,if=virtio,format=raw,readonly=on")
done
timeout 90 qemu-system-x86_64 -accel tcg -cpu max -m 384 -smp 2 \
  -nodefaults -display none -serial stdio -nic none -no-reboot \
  -kernel "/boot/vmlinuz-$k" -initrd initrd.gz -append 'console=ttyS0 quiet panic=1' \
  "${drives[@]}" </dev/null 2>&1 | tee vm.log
grep -q 'SCAN DONE' vm.log
python3 -I - <<'PY'
from pathlib import Path

def decode(lines):
    results = {}
    for line in lines:
        if not line.startswith("SCAN ") or line == "SCAN DONE":
            continue
        _, layout, ra, *values = line.split()
        key = layout, int(ra)
        assert key not in results
        names, first, warm, rest, total = map(int, values)
        assert first + warm + rest == total
        results[key] = names, first, warm, rest, total
    assert set(results) == {(kind, ra) for kind in ("packed", "striped") for ra in (0, 32)}
    for ra in (0, 32):
        packed, striped = results["packed", ra], results["striped", ra]
        assert packed[0] == striped[0] > 0
        assert packed[2] == striped[2] == 0
    # In this pinned fixture without readahead one block equals eight sectors.
    assert results["packed", 0][1:] == (64, 0, 960, 1024)
    assert results["striped", 0][1:] == (1024, 0, 0, 1024)
    return results

lines = Path("vm.log").read_text().splitlines()
for bad in ([line for line in lines if not line.startswith("SCAN striped 32 ")],
            [line.replace("SCAN packed 0 ", "SCAN striped 0 ") for line in lines]):
    try:
        decode(bad)
    except AssertionError:
        pass
    else:
        raise AssertionError("accepted missing or duplicate observation")
print("KiB: layout ra_blocks names_all stat_first stat_repeat stat_rest stat_all_incl_repeat")
for key, sectors in decode(lines).items():
    print(*key, *(s / 2 for s in sectors))
PY
LAB
