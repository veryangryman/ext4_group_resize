#!/bin/bash
# Fixed synthetic images only. No host mounts or network.
set -eu
exec bwrap --ro-bind / / --unshare-net --unshare-pid --proc /proc --dev /dev \
  --tmpfs /tmp --chdir /tmp --setenv PATH /usr/sbin:/usr/bin:/bin --setenv LC_ALL C \
  /bin/bash -seu <<'LAB'
set -eo pipefail
mkdir -p rd/{bin,dev,proc,sys,mnt,etc}
cp /usr/bin/busybox rd/bin
ln -s busybox rd/bin/sh
ln -s /proc/mounts rd/etc/mtab
k=6.12.63+deb13-amd64
for m in crypto/crc32c_generic lib/crc16 fs/mbcache fs/jbd2/jbd2 fs/ext4/ext4 drivers/block/virtio_blk; do
  xz -dc /lib/modules/$k/kernel/$m.ko.xz > rd/${m##*/}.ko
done
cp -L /usr/sbin/e2fsck rd/bin/
for lib in $(ldd /usr/sbin/e2fsck | awk '/=> \// {print $3}'); do cp -L --parents "$lib" rd/; done
cp -L --parents /lib64/ld-linux-x86-64.so.2 rd/
# The tail is a test string, never a converter journal or an ext4 flag.
truncate -s 31M test.img
mkfs.ext4 -q -b 4096 -I 256 -O ^orphan_file test.img
truncate -s 32M test.img
printf 'TEST-HOLD' | dd of=test.img bs=1 seek=$((31*1024*1024)) conv=notrunc status=none
e2fsck -fn test.img >/dev/null
sha256sum test.img >original.sha

gcc -Wall -Wextra -Werror -O2 -static -x c -o rd/probe - <<'C'
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define OK(x) do { if (!(x)) { perror(#x); exit(1); } } while (0)
static const char *dev = "/dev/vda", *alias = "/dev/alias";
static int claim(void) { return open(alias, O_RDWR|O_EXCL|O_CLOEXEC); }
static int mount_ro(void) { return mount(dev,"/mnt","ext4",MS_RDONLY,"noload"); }
static int visible(void) {
    FILE *f = fopen("/proc/self/mountinfo","r");
    OK(f);
    char *s = NULL;
    size_t n = 0;
    int seen = 0;
    while (getline(&s,&n,f)>=0)
        if (strstr(s," /mnt ")) seen=1;
    free(s);
    fclose(f);
    return seen;
}
static void check_tail(void) {
    char buf[9];
    int fd = open(dev,O_RDONLY);
    OK(fd>=0);
    OK(pread(fd,buf,9,31*1024*1024)==9 && !memcmp(buf,"TEST-HOLD",9));
    OK(close(fd)==0 && !visible());
}
static void first_boot(void) {
    int ready[2], status;
    char c;
    OK(pipe(ready)==0);
    pid_t holder=fork();
    OK(holder>=0);
    if (!holder) {
        close(ready[0]);
        int fd=open(dev,O_RDWR|O_EXCL|O_CLOEXEC);
        OK(fd>=0 && flock(fd,LOCK_EX|LOCK_NB)==0);
        OK(write(ready[1],"r",1)==1);
        for (;;) pause();
    }
    close(ready[1]);
    OK(read(ready[0],&c,1)==1);
    close(ready[0]);
    OK(claim()<0 && errno==EBUSY);
    OK(mount_ro()<0 && errno==EBUSY);
    puts("PASS held claim blocks second claim and mount");
    int raw=open(alias,O_RDONLY);
    OK(raw>=0);
    OK(flock(raw,LOCK_EX|LOCK_NB)<0 && errno==EWOULDBLOCK);
    close(raw);
    raw=open(alias,O_RDWR|O_CLOEXEC);
    printf("OBSERVE plain O_RDWR fd=%d errno=%d (no write)\n",raw,raw<0?errno:0);
    OK(raw>=0);
    close(raw);
    pid_t checker=fork();
    OK(checker>=0);
    if (!checker) {
        execl("/bin/e2fsck","e2fsck","-fn",dev,(char *)0);
        _exit(127);
    }
    OK(waitpid(checker,&status,0)==checker && WIFEXITED(status));
    printf("OBSERVE checker rc=%d\n",WEXITSTATUS(status));
    OK(WEXITSTATUS(status)==0);
    OK(kill(holder,SIGKILL)==0);
    OK(waitpid(holder,&status,0)==holder && WIFSIGNALED(status) && WTERMSIG(status)==SIGKILL);
    int fd=claim();
    OK(fd>=0 && flock(fd,LOCK_EX|LOCK_NB)==0);
    close(fd);
    puts("PASS owner killed, claim and flock available");

    int finish[2];
    OK(pipe(ready)==0 && pipe(finish)==0);
    pid_t other=fork();
    OK(other>=0);
    if (!other) {
        close(ready[0]); close(finish[1]);
        OK(unshare(CLONE_NEWNS)==0);
        OK(mount(NULL,"/",NULL,MS_PRIVATE|MS_REC,NULL)==0);
        OK(mount_ro()==0 && visible());
        OK(write(ready[1],"m",1)==1 && read(finish[0],&c,1)==1);
        OK(umount("/mnt")==0);
        _exit(0);
    }
    close(ready[1]); close(finish[0]);
    OK(read(ready[0],&c,1)==1 && !visible());
    OK(claim()<0 && errno==EBUSY);
    OK(write(finish[1],"u",1)==1);
    OK(waitpid(other,&status,0)==other && WIFEXITED(status) && WEXITSTATUS(status)==0);
    puts("PASS mount hidden from parent, claim rejected");
    fd=claim();
    OK(fd>=0 && flock(fd,LOCK_EX|LOCK_NB)==0);
    puts("PASS shutting down guest with live holder");
    for (;;) pause();
}
int main(int argc, char **argv) {
    setbuf(stdout,NULL);
    OK(argc==2 && symlink(dev,alias)==0);
    struct stat s;
    OK(stat(dev,&s)==0 && S_ISBLK(s.st_mode));
    check_tail();
    if (!strcmp(argv[1],"first")) first_boot();
    if (!strcmp(argv[1],"held")) {
        int fd=claim();
        OK(fd>=0 && flock(fd,LOCK_EX|LOCK_NB)==0);
        check_tail();
        OK(close(fd)==0 && !visible());
        puts("PASS maintenance boot: no mount or automatic release requested");
        return 0;
    }
    OK(!strcmp(argv[1],"control"));
    int fd=claim();
    OK(fd>=0 && flock(fd,LOCK_EX|LOCK_NB)==0);
    close(fd);
    int ordinary=open(dev,O_RDONLY);
    OK(ordinary>=0 && flock(ordinary,LOCK_EX|LOCK_NB)==0);
    OK(mount_ro()==0 && visible());
    OK(umount("/mnt")==0);
    close(ordinary);
    puts("PASS control boot: marker remains, locks gone, mount with flock alone allowed");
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
case "$(cat /proc/cmdline)" in
  *testboot=first*)
    /probe first >/tmp-log 2>&1 &
    pid=$!
    for i in $(seq 1 12); do
      grep -q 'PASS shutting down' /tmp-log && break
      kill -0 "$pid" || break
      sleep 1
    done
    cat /tmp-log
    kill -0 "$pid" && grep -q 'PASS shutting down' /tmp-log && echo 'HOLDER ALIVE'
    ;;
  *testboot=held*) /probe held ;;
  *testboot=control*) /probe control ;;
esac
poweroff -f
GUEST
chmod +x rd/init
(cd rd; find . | cpio -o -H newc 2>/dev/null | gzip -1) >initrd.gz
for name in first held control; do
  timeout 90 qemu-system-x86_64 -accel tcg -cpu max -m 384 -smp 2 \
    -nodefaults -display none -serial stdio -nic none -no-reboot \
    -kernel "/boot/vmlinuz-$k" -initrd initrd.gz \
    -append "console=ttyS0 quiet panic=1 testboot=$name" \
    -drive file=test.img,if=virtio,format=raw </dev/null 2>&1 | tr -d '\r' | tee "$name.log"
  sha256sum -c original.sha
done
grep -Fxq 'HOLDER ALIVE' first.log
test "$(grep -c '^PASS ' first.log)" = 4
grep -q '^PASS maintenance boot:' held.log
grep -q '^PASS control boot:' control.log
LAB
