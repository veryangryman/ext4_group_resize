#!/bin/bash
# Fixed synthetic images only. No host mounts or network.
set -eu
exec bwrap --ro-bind / / --unshare-net --unshare-pid --proc /proc --dev /dev \
  --tmpfs /tmp --chdir /tmp --setenv PATH /usr/sbin:/usr/bin:/bin --setenv LC_ALL C \
  --setenv RUSTC "${RUSTC:-$(command -v rustc)}" /bin/bash -seu <<'LAB'
set -eu
cd /tmp
"$RUSTC" --version
pkg-config --modversion ext2fs
cat > read.c <<'C'
#include <stdint.h>
#include <sys/types.h>
#include <ext2fs/ext2fs.h>
int probe(const char *file, uint64_t *blocks, uint32_t *ipg, uint32_t *groups) {
    ext2_filsys fs = NULL;
    errcode_t err = ext2fs_open(file, EXT2_FLAG_64BITS, 0, 0, unix_io_manager, &fs);
    if (err) return 1;
    *blocks = ext2fs_blocks_count(fs->super);
    *ipg = fs->super->s_inodes_per_group;
    *groups = fs->group_desc_count;
    ext2fs_free(fs);
    return 0;
}
C
cat > read.rs <<'RS'
use std::ffi::{c_char,c_int,CStr};
unsafe extern "C" {fn probe(file:*const c_char,blocks:*mut u64,ipg:*mut u32,groups:*mut u32)->c_int;}
fn read(file:&CStr)->Result<(u64,u32,u32),i32>{
    let (mut n,mut p,mut g)=(0,0,0);
    let status=unsafe {probe(file.as_ptr(),&mut n,&mut p,&mut g)};
    if status==0 {Ok((n,p,g))} else {Err(status)}
}
fn main(){
    assert_eq!(read(c"invalid"),Err(1));
    println!("invalid input rejected");
    for (name,p) in [(c"image512",512),(c"image896",896)]{
        let r=read(name).unwrap();
        println!("{name:?} (blocks, P, groups) = {r:?}");
        assert_eq!(r,(262144,p,8));
    }
}
RS
cc -Wall -Werror $(pkg-config --cflags ext2fs) -c read.c -o read.o
args=(-C link-arg=read.o)
for flag in $(pkg-config --libs ext2fs); do args+=(-C "link-arg=$flag"); done
"$RUSTC" --edition 2024 read.rs "${args[@]}" -o read
truncate -s 1024 invalid
for p in 512 896; do
  truncate -s 1G image$p
  mkfs.ext4 -q -b 4096 -I 256 -g 32768 -N $((8*p)) -O 64bit,metadata_csum,meta_bg,^resize_inode,flex_bg,^orphan_file,^metadata_csum_seed image$p
  dumpe2fs -h image$p 2>/dev/null | grep -E '^(Block count:|Inodes per group:|Blocks per group:)'
done
chmod 0444 image* invalid
sha256sum image* invalid > before
./read
sha256sum -c before
LAB
