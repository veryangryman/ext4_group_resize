#!/bin/bash
# Compare requests for the same metadata in a disposable VM. No input images or host mounts.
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
truncate -s 128M sample.img
mkfs.ext4 -q -b 4096 -I 256 -g 4096 -G 16 -N 4096 -O 64bit,metadata_csum,meta_bg,^resize_inode,flex_bg,^orphan_file,^metadata_csum_seed sample.img
python3 -I - <<'PY' | debugfs -w -f - sample.img >commands
from pathlib import Path
Path("pad").write_bytes(b"p"*4096)
with open("sparse", "wb") as f:
    for n in range(6):
        f.seek(n*8192)
        f.write(b"x"*4096)
for i in range(128):
    print(f"mkdir /d{i}")
    if i % 8 == 7 and i < 127:
        print(f"write pad /gap{i}")
for i in range(128):
    print(f"write sparse /d{i}/f")
PY
e2fsck -fn sample.img
{
  for i in {0..127}; do
    echo "blocks /d$i"
    echo "stat /d$i/f"
  done
} | debugfs -f - sample.img >addresses
sha256sum sample.img >original.sha
python3 -I - <<'PY'
from pathlib import Path
import re
text = Path("addresses").read_text()
dirs = list(map(int, re.findall(r"^debugfs: blocks /d\d+\n(\d+) *$", text, re.M)))
trees = list(map(int, re.findall(r"^\(ETB0\):(\d+),", text, re.M)))
assert len(dirs) == len(trees) == 128
order = [b for pair in zip(dirs, trees) for b in pair]
assert len(set(order)) == 256
with open("sample.img", "rb") as src, open("rd/want", "wb") as out:
    for block in order:
        src.seek(block * 4096)
        buf = src.read(4096)
        assert len(buf) == 4096
        out.write(buf)

def ranges(blocks, gap, bounded):
    # Greedy single pass, checking size and read amplification at every step.
    result = []
    for b in blocks:
        if result:
            start, end, used = result[-1]
            extra = b+1-start-(used+1)
            if (0 <= b-end <= gap and b+1-start <= 256
                    and (not bounded or extra*8 <= used+1)):
                result[-1] = start, b+1, used+1
                continue
        result.append((b,b+1,1))
    return result

def plan(blocks, window, gap, bounded):
    return [r for i in range(0, len(blocks), window)
            for r in ranges(sorted(blocks[i:i+window]), gap, bounded)]

assert ranges([1, 3], 1, True) == [(1, 2, 1), (3, 4, 1)]
assert ranges([*range(7), 8], 1, True) == [(0, 9, 8)]
assert len(ranges([*range(16), 18], 1, True)) == 2
assert len(ranges(range(257), 1, True)) == 2
assert ranges([60000000000, 60000000001], 0, True) == [(60000000000, 60000000002, 2)]

with open("rd/plan", "w") as f:
    print(*order, file=f)
    for name, window, gap, bounded in [
            ("path", 1, 0, True), ("window", 32, 1, True),
            ("adjacent", 256, 0, True), ("small", 256, 1, True),
            ("wide-control", 256, 6, False)]:
        requests = plan(order, window, gap, bounded)
        covered = [b for start,end,_ in requests for b in range(start,end)]
        assert len(covered) == len(set(covered)) and set(order) <= set(covered)
        assert all(0 <= start < end <= 32768 and end-start <= 256 for start,end,_ in requests)
        if bounded:
            assert all((end-start)*8 <= used*9 for start,end,used in requests)
        if name == "adjacent":
            assert len(covered) == len(order)
        if name == "small":
            assert len(requests) == 129 and len(covered) == 271
        if name == "wide-control":
            assert len(covered) > 3*len(order)
        print(name, len(requests), file=f)
        for start,end,_ in requests:
            print(start, end-start, file=f)
PY
# Guest-only reader: the VM has one read-only synthetic virtio disk.
gcc -pthread -static -O2 -Wall -Wextra -Werror -x c -o rd/reader - <<'C'
#define _GNU_SOURCE
#include <assert.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

enum { B = 4096, N = 256, MAX_THREADS = 16 };
static int fd, count, block[N], start[N], length[N];
static unsigned char expected[N][B];
static _Atomic int cursor, seen[N];

static void *read_queue(void *unused)
{
    (void)unused;
    unsigned char *buf = aligned_alloc(B, B*N);
    assert(buf);
    for (;;) {
        int i = atomic_fetch_add(&cursor, 1);
        if (i >= count)
            break;
        ssize_t bytes = (ssize_t)length[i] * B;
        assert(pread(fd, buf, bytes, (off_t)start[i] * B) == bytes);
        for (int j = 0; j < N; j++) {
            int offset = block[j] - start[i];
            if (offset < 0 || offset >= length[i])
                continue;
            assert(!memcmp(expected[j], buf + offset*B, B));
            assert(atomic_fetch_add(&seen[j], 1) == 0);
        }
    }
    free(buf);
    return NULL;
}

struct stats { unsigned long reads, sectors; };

static struct stats stats(void)
{
    struct stats s;
    FILE *f = fopen("/sys/block/vda/stat", "r");
    assert(f && fscanf(f, "%lu %*u %lu", &s.reads, &s.sectors) == 2);
    fclose(f);
    return s;
}

int main(void)
{
    fd = open("/dev/vda", O_RDONLY | O_DIRECT);
    FILE *plan = fopen("/plan", "r"), *want = fopen("/want", "rb");
    assert(fd >= 0 && plan && want);
    assert(fread(expected, B, N, want) == N);
    for (int i = 0; i < N; i++)
        assert(fscanf(plan, "%d", &block[i]) == 1);
    puts("policy workers pread KiB guest_reads guest_KiB");
    for (int test = 0; test < 5; test++) {
        char policy[32];
        assert(fscanf(plan, "%31s %d", policy, &count) == 2 && count > 0 && count <= N);
        int blocks = 0;
        for (int i = 0; i < count; i++) {
            assert(fscanf(plan, "%d %d", &start[i], &length[i]) == 2);
            assert(length[i] > 0 && length[i] <= N);
            blocks += length[i];
        }
        for (int workers = 1; workers <= MAX_THREADS; workers *= 4) {
            pthread_t t[MAX_THREADS];
            cursor = 0;
            for (int i = 0; i < N; i++)
                seen[i] = 0;
            struct stats before = stats();
            for (int i = 0; i < workers; i++)
                assert(!pthread_create(&t[i], NULL, read_queue, NULL));
            for (int i = 0; i < workers; i++)
                assert(!pthread_join(t[i], NULL));
            struct stats after = stats();
            for (int i = 0; i < N; i++)
                assert(seen[i] == 1);
            printf("%s %d %d %d %lu %lu\n", policy, workers, count, blocks*4,
                   after.reads-before.reads, (after.sectors-before.sectors)/2);
            assert(after.sectors-before.sectors == (unsigned long)blocks*8);
        }
    }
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
/reader && echo 'IO DONE'
poweroff -f
GUEST
chmod +x rd/init
(cd rd || exit; find . | cpio -o -H newc 2>/dev/null | gzip -1) > initrd.gz
timeout 90 qemu-system-x86_64 -accel tcg -cpu max -m 384 -smp 2 \
  -nodefaults -display none -serial stdio -nic none -no-reboot \
  -kernel "/boot/vmlinuz-$k" -initrd initrd.gz -append 'console=ttyS0 quiet panic=1' \
  -drive file=sample.img,if=virtio,format=raw,readonly=on </dev/null 2>&1 | tee vm.log
grep -q 'IO DONE' vm.log
sha256sum -c original.sha
LAB
