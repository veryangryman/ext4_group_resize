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
for m in crypto/crc32c_generic lib/crc16 crypto/xts crypto/cts fs/mbcache fs/jbd2/jbd2 fs/ext4/ext4 drivers/block/virtio_blk; do
  xz -dc /lib/modules/$k/kernel/$m.ko.xz > rd/${m##*/}.ko
done
# Small fixture generator for the guest only. Public synthetic key bytes.
gcc -static -O2 -Wall -Werror -x c -o rd/fixture - <<'C'
#include <linux/fs.h>
#include <linux/fscrypt.h>
#include <linux/fsverity.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#define CHECK(x) do { if (!(x)) { perror(#x); exit(1); } } while (0)

static void file(const char *path, int create, int pattern, int encrypted)
{
    unsigned char want[8193], got[8193];
    for (int i=0; i<sizeof(want); i++) want[i] = (i*37 + pattern) % 251;
    if (create) {
        int out = open(path, O_WRONLY|O_CREAT|O_EXCL, 0600);
        CHECK(out >= 0);
        CHECK(write(out,want,sizeof(want)) == sizeof(want));
        CHECK(close(out) == 0);
    }
    int fd = open(path,O_RDONLY), flags;
    CHECK(fd >= 0);
    if (create) {
        struct fsverity_enable_arg arg = {.version=1,
            .hash_algorithm=FS_VERITY_HASH_ALG_SHA256,.block_size=4096};
        CHECK(ioctl(fd,FS_IOC_ENABLE_VERITY,&arg) == 0);
    }
    CHECK(ioctl(fd,FS_IOC_GETFLAGS,&flags) == 0);
    CHECK((flags & FS_VERITY_FL) && !!(flags & FS_ENCRYPT_FL) == encrypted);
    CHECK(read(fd,got,sizeof(got)) == sizeof(got) && !memcmp(got,want,sizeof(got)));
    CHECK(read(fd,got,1) == 0);
    struct fsverity_digest *d = calloc(1,sizeof(*d)+32);
    CHECK(d);
    d->digest_size = 32;
    CHECK(ioctl(fd,FS_IOC_MEASURE_VERITY,d)==0 && d->digest_size==32);
    printf("digest %d ",pattern);
    for (int i=0;i<32;i++) printf("%02x",d->digest[i]);
    puts("");
    free(d);
    close(fd);
}

int main(int argc, char **argv)
{
    CHECK(argc==3);
    int create = !strcmp(argv[1],"prepare");
    char mode = argv[2][0];
    int encrypted = mode!='a';
    struct fscrypt_policy_v2 policy = {.version=FSCRYPT_POLICY_V2,
        .contents_encryption_mode=FSCRYPT_MODE_AES_256_XTS,
        .filenames_encryption_mode=FSCRYPT_MODE_AES_256_CTS};
    if (mode=='c') policy.flags = FSCRYPT_POLICY_FLAG_IV_INO_LBLK_64;
    if (mode=='d') policy.flags = FSCRYPT_POLICY_FLAG_IV_INO_LBLK_32;
    int root = open(".",O_DIRECTORY|O_RDONLY);
    CHECK(root>=0);
    if (encrypted) {
        struct fscrypt_add_key_arg *a = calloc(1,sizeof(*a)+64);
        CHECK(a);
        a->key_spec.type=FSCRYPT_KEY_SPEC_TYPE_IDENTIFIER;
        a->raw_size=64;
        for (int i=0;i<64;i++) a->raw[i]=i+1;
        CHECK(ioctl(root,FS_IOC_ADD_ENCRYPTION_KEY,a)==0);
        memcpy(policy.master_key_identifier,a->key_spec.u.identifier,16);
        free(a);
    }
    if (create) CHECK(mkdir("names",0700)==0);
    int dir = open("names",O_RDONLY|O_DIRECTORY), flags;
    CHECK(dir>=0);
    if (create) {
        CHECK(ioctl(dir,FS_IOC_GETFLAGS,&flags)==0);
        flags |= FS_CASEFOLD_FL;
        CHECK(ioctl(dir,FS_IOC_SETFLAGS,&flags)==0);
        if (mode=='b') {
            for (int f=8; f<=16; f*=2) {
                policy.flags=f;
                CHECK(ioctl(dir,FS_IOC_SET_ENCRYPTION_POLICY,&policy)==-1 && errno==EINVAL);
            }
            policy.flags=0;
        }
        if (encrypted) CHECK(ioctl(dir,FS_IOC_SET_ENCRYPTION_POLICY,&policy)==0);
    }
    CHECK(ioctl(dir,FS_IOC_GETFLAGS,&flags)==0 && (flags & FS_CASEFOLD_FL));
    if (encrypted) {
        struct fscrypt_get_policy_ex_arg p = {.policy_size=sizeof(p.policy)};
        CHECK(ioctl(dir,FS_IOC_GET_ENCRYPTION_POLICY_EX,&p)==0);
        CHECK(!memcmp(&p.policy.v2,&policy,sizeof(policy)));
    }
    CHECK(fchdir(dir)==0);
    file(create ? "Caf\303\251" : "CAFE\314\201",create,1,encrypted);
    file(create ? "Second" : "SECOND",create,2,encrypted);
    if (create) {
        CHECK(link("Second","Alias")==0);
        for (int i=0;i<320;i++) {
            char name[48];
            snprintf(name,sizeof(name),"long-item-number-%03d",i);
            int fd = open(name,O_CREAT|O_EXCL|O_WRONLY,0600);
            CHECK(fd>=0);
            close(fd);
        }
    }
    struct stat one,two,alias;
    CHECK(stat("CAF\303\211",&one)==0 && stat("second",&two)==0 && stat("alias",&alias)==0);
    CHECK(two.st_ino==alias.st_ino && two.st_nlink==2 && one.st_ino!=two.st_ino);
    if (create) CHECK(one.st_ino==14 && two.st_ino==15);
    for (int i=0;i<320;i++) {
        char name[48];
        struct stat st;
        snprintf(name,sizeof(name),"LONG-ITEM-NUMBER-%03d",i);
        CHECK(stat(name,&st)==0 && st.st_ino==16+i);
    }
    CHECK(ioctl(dir,FS_IOC_GETFLAGS,&flags)==0 && (flags & FS_INDEX_FL));
    printf("profile %c policy %u directory indexed, inodes %lu %lu\n",
            mode,policy.flags,one.st_ino,two.st_ino);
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
trap 'poweroff -f' EXIT
set -e
for m in crc32c_generic crc16 xts cts mbcache jbd2 ext4 virtio_blk; do insmod /$m.ko; done
sleep 1
stage=verify
opt=ro
if grep -qw prepare /proc/cmdline; then stage=prepare; opt=rw; fi
for drive in a b c d; do
  mount -t ext4 -o "$opt" /dev/vd$drive /mnt
  cd /mnt
  /fixture "$stage" "$drive"
  cd /
  umount /mnt
done
echo 'GUEST VERIFIED'
GUEST
chmod +x rd/init
(cd rd; find . | cpio -o -H newc 2>/dev/null | gzip -1) > initrd.gz

drives=()
for id in a b c d; do
  features=casefold,verity
  if test "$id" != a; then features+=,encrypt; fi
  case $id in c|d) features+=,stable_inodes ;; esac
  truncate -s 64M "$id.img"
  mkfs.ext4 -q -b 4096 -I 256 -g 8192 -G 16 -N 1024 -O "$features" "$id.img"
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
grep '^digest ' vm.log >before
test "$(wc -l < before)" = 8
for id in a b c d; do e2fsck -fn "$id.img"; done
# Fixed fixtures only, not a general ext4 editor. Validate offsets and original
# checksums before changing either synthetic image. This step uses no key.
python3 -I - <<'PY'
from struct import unpack_from,pack,pack_into
import subprocess as sp
from collections import Counter

def u32(b,pos):
    return unpack_from("<I",b,pos)[0]

def crc(seed,data):
    for v in data:
        seed ^= v
        for _ in range(8):
            seed = (seed>>1) ^ (0x82f63b78 if seed & 1 else 0)
    return seed

def bmap(ino,index):
    out = sp.check_output(["debugfs","-R",f"bmap <{ino}> {index}",image],stderr=sp.DEVNULL)
    return int(out)

for id in "abcd":
    image = id+".img"
    with open(image,"rb") as f:
        src = f.read()
    def block(n):
        return src[n*4096:(n+1)*4096]
    sb = src[1024:2048]
    stable = id in "cd"
    assert bool(u32(sb,92)&0x800) == stable
    assert u32(sb,96)&0x2000 and u32(sb,96)&0x20000
    assert bool(u32(sb,96)&0x10000) == (id!="a")
    assert u32(sb,100)&0x8000 and u32(sb,40)==512
    assert [u32(block(1),off) for off in (8,72)] == [37,69]
    seed = u32(sb,0x270)
    def inode(i):
        return bytearray(block(37)[(i-1)*256:i*256])
    def iseed(i,b):
        return crc(seed,pack("<I",i)+b[100:104])
    def checksum(i,b):
        tmp = b[:]
        tmp[124:126] = tmp[130:132] = bytes(2)
        return crc(iseed(i,b),tmp)
    def verify(i):
        b = inode(i)
        assert b[124:126]+b[130:132] == pack("<I",checksum(i,b))
        return b
    directory = verify(13)
    assert u32(directory,32)&0x40001000 == 0x40001000
    assert bool(u32(directory,32)&0x800) == (id!="a")
    changed = {}
    table = bytearray(block(37))
    for i in (14,15):
        entry = verify(i)
        assert u32(entry,4)==8193 and u32(entry,32)&0x100000
        assert bool(u32(entry,32)&0x800) == (id!="a")
        assert unpack_from("<H",entry,46)[0]==0  # no external extent nodes
        assert [j for j in range(18) if bmap(i,j)] == [0,1,2,16,17]
        if not stable:
            n = 29-i
            c = pack("<I",checksum(n,entry))
            entry[124:126],entry[130:132] = c[:2],c[2:]
            table[(n-1)*256:n*256] = entry
    if not stable:
        changed[37] = table
    seen = Counter()
    h = iseed(13,directory)
    # This fixture has a single HTree root followed only by leaves.
    assert block(bmap(13,0))[30]==0
    for j in range(1,u32(directory,4)//4096):
        addr = bmap(13,j)
        leaf = bytearray(block(addr))
        assert leaf[-8:-4] == bytes([12,0,0,222])
        assert u32(leaf,4092) == crc(h,leaf[:4084])
        p = 0
        while p<4084:
            i,length,n,typ = unpack_from("<IHBB",leaf,p)
            end = (8+n+3)&~3
            assert length>=end and length%4==0 and p+length<=4084
            if i:
                seen[i]+=1
                if id!="a":
                    assert length>=end+8
                    assert any(leaf[p+end:p+end+8])
                if i in (14,15) and not stable:
                    pack_into("<I",leaf,p,29-i)
            p+=length
        if leaf!=block(addr):
            pack_into("<I",leaf,4092,crc(h,leaf[:4084]))
            changed[addr] = leaf
    assert seen[14]==1 and seen[15]==2 and sum(seen.values())==323
    if not stable:
        with open(image,"r+b") as f:
            for n,data in changed.items():
                f.seek(n*4096)
                f.write(data)
        with open(image,"rb") as f:
            for n in range(16384):
                assert f.read(4096)==changed.get(n,block(n))
    print(id,"directory entries",sum(seen.values()),"swapped file numbers",not stable)
PY
# With stable numbers only swap the physical tables at unchanged P.
for id in c d; do
  cp "$id.img" old
  dd if=old of="$id.img" bs=4096 count=32 skip=37 seek=69 conv=notrunc status=none
  dd if=old of="$id.img" bs=4096 count=32 skip=69 seek=37 conv=notrunc status=none
  printf '%s\n' 'set_bg 0 inode_table 69' 'set_bg 0 checksum calc' \
    'set_bg 1 inode_table 37' 'set_bg 1 checksum calc' | debugfs -w -f - "$id.img"
  dumpe2fs -g "$id.img" | awk -F: '$1~/^[01]$/ {print $7}' >starts
  printf '69\n37\n' | cmp - starts
done
for id in a b c d; do e2fsck -fn "$id.img"; done
boot verify
grep '^digest ' vm.log | cmp before -
for id in a b; do grep -q "^profile $id .*inodes 15 14" vm.log; done
for id in c d; do grep -q "^profile $id .*inodes 14 15" vm.log; done
for id in a b c d; do e2fsck -fn "$id.img"; done
LAB
