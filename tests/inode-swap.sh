#!/bin/bash
# Fixed 31 MiB images, no external inputs. Both geometries are identical.
set -eu
here=$(cd -- "$(dirname -- "$0")" && pwd)
exec bwrap --ro-bind / / --unshare-net --unshare-pid --proc /proc --dev /dev \
  --tmpfs /tmp --chdir /tmp --setenv PATH /usr/sbin:/usr/bin:/bin --setenv LC_ALL C \
  /bin/bash -seu -- "$here/volume-model.py" <<'LAB'
set -euo pipefail
export E2FSPROGS_FAKE_TIME=1700000000
echo 'two names' >payload
truncate -s 31M seed
mkfs.ext4 -q -b 4096 -I 256 -g 1024 -G 16 -N 1024 -O 64bit,metadata_csum,meta_bg,^resize_inode,flex_bg,^orphan_file,^metadata_csum_seed seed
for name in original swapped; do
  cp seed "$name.img"
  {
    if test "$name" = original; then echo 'write /dev/null /empty'; else echo 'write payload /item'; fi
    seq 13 128 | sed 's@^@write /dev/null /f@'
    if test "$name" = original; then echo 'write payload /item'; else echo 'write /dev/null /empty'; fi
    seq 130 1024 | sed 's@^@write /dev/null /f@'
    echo 'ln /item /also'
    echo 'sif /item links_count 2'
  } | debugfs -w -f - "$name.img" >cmds
  e2fsck -fn "$name.img"
  dumpe2fs "$name.img" >layout
  grep -Eq '^Free inodes: +0$' layout
  grep '^Group 7: (Blocks 7168-7935)' layout | grep -v BLOCK_UNINIT
  grep -Eq '^  Free blocks: 7169-7935$' layout
done
# debugfs updates the lifetime write counter differently for these two
# allocation orders. Normalize only that counter and its superblock checksum.
python3 -I - <<'PY'
with open("original.img", "rb") as src, open("swapped.img", "r+b") as dst:
    a, b = src.read(4096), dst.read(4096)
    assert a[:1400] == b[:1400] and a[1408:2044] == b[1408:2044] and a[2048:] == b[2048:]
    dst.seek(0)
    dst.write(a)
PY

check_tree() {
  local image=$1 item=$2 empty=$3 path
  e2fsck -fn "$image"
  for path in item also; do
    debugfs -R "stat /$path" "$image" >stat.out
    grep -Eq "^Inode: $item " stat.out
    grep -Eq '^Links: 2 ' stat.out
    debugfs -R "cat /$path" "$image" | cmp payload -
    debugfs -R "blocks /$path" "$image" | grep -Eq '^87 *$'
  done
  debugfs -R 'stat /empty' "$image" >stat.out
  grep -Eq "^Inode: $empty " stat.out
  grep -Eq 'Size: 0$' stat.out
  grep -Eq '^Links: 1 ' stat.out
}
check_tree original.img 129 12
check_tree swapped.img 12 129
python3 -I "$1" --swap
check_tree original-resume.result 12 129
check_tree original-rollback.result 129 12
LAB
