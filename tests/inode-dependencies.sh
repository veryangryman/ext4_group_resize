#!/bin/bash
# Compare four independently populated clones. No real device or input file.
set -eu
exec bwrap --ro-bind / / --unshare-net --unshare-pid --proc /proc --dev /dev \
  --tmpfs /tmp --chdir /tmp --setenv LC_ALL C --setenv PATH /usr/sbin:/usr/bin:/bin \
  /bin/bash -seu <<'LAB'
set -euo pipefail
export E2FSPROGS_FAKE_TIME=1700000000
truncate -s 32M seed
mkfs.ext4 -q -b 4096 -I 256 -g 1024 -G 16 -N 2048 -O 64bit,metadata_csum,meta_bg,^resize_inode,flex_bg,dir_index,^orphan_file,^metadata_csum_seed seed
python3 -I - <<'PY'
with open("payload", "wb") as file:
    for i in range(8):
        file.seek(8192*i)
        file.write(bytes([i+1])*4096)
PY
for kind in base file dir both; do
  # Empty placeholders change just the selected inode numbers.
  cp seed "$kind"
  {
    if [[ $kind = dir || $kind = both ]]; then echo 'write /dev/null /p1'; fi
    echo 'mkdir /tree'
    if [[ $kind != dir && $kind != both ]]; then echo 'write /dev/null /p1'; fi
    if [[ $kind = file || $kind = both ]]; then echo 'write /dev/null /p2'; fi
    echo 'write payload /item'
    if [[ $kind != file && $kind != both ]]; then echo 'write /dev/null /p2'; fi
    echo 'mkdir /tree/child'
    echo 'ln /item /tree/child/alias'
    echo 'sif /item links_count 2'
    printf 'ea_set /item user.big %0600d\n' 0
    seq 1 800 | sed 's@^@write /dev/null /tree/example@'
    echo 'rm /p1'
    echo 'rm /p2'
  } | debugfs -w -f - "$kind" >cmds
  e2fsck -fyD "$kind" >log 2>&1 || { test $? -eq 1 || { tail log; exit 1; }; }
  e2fsck -fn "$kind"
  for name in /item /tree/child/alias; do
    debugfs -R "cat $name" "$kind" 2>/dev/null | cmp payload -
  done
done
dumpe2fs -g base >groups

python3 -I - <<'PY'
from pathlib import Path
import re
import subprocess

SIZE = 4096


def query(image, command):
    return subprocess.check_output(["debugfs", "-R", command, image],
                                   stderr=subprocess.DEVNULL, text=True)


def blocks(image, name):
    return list(map(int, query(image, "blocks " + name).split()))


def check_layout(image):
    file_number = 15 if image in ("file", "both") else 14
    dir_number = 13 if image in ("dir", "both") else 12
    tree = query(image, "stat /tree")
    assert tree.startswith(f"Inode: {dir_number} ") and "Flags: 0x81000" in tree
    assert query(image, "stat /tree/child/..").startswith(f"Inode: {dir_number} ")
    for name in ("/item", "/tree/child/alias"):
        stat = query(image, "stat " + name)
        assert stat.startswith(f"Inode: {file_number} ") and "Links: 2 " in stat
    attr = int(re.search(r"File ACL: (\d+)", stat)[1])
    extent = int(re.search(r"\(ETB0\):(\d+)", stat)[1])
    data = set(blocks(image, "/item")) - {extent}
    assert attr > 0 and len(data) == 8
    root, = blocks(image, "/")
    child, = blocks(image, "/tree/child")
    index, *leaves = blocks(image, "/tree")
    assert len(leaves) >= 2
    return root, child, index, leaves, extent, attr, data


def differences(image, checksum_only):
    changed = set()
    with open("base", "rb") as src, open(image, "rb") as dst:
        for i in range(8192):
            a, b = src.read(SIZE), dst.read(SIZE)
            assert len(a) == len(b) == SIZE
            if a != b:
                changed.add(i)
                if i in checksum_only:
                    assert a[:-4] == b[:-4], (image, i)
        assert not src.read(1) and not dst.read(1)
    return changed


def stale(image, block, reason):
    # Restore a single old block and require a specific diagnostic.
    with open("base", "rb") as src, open(image, "rb") as dst:
        src.seek(block * SIZE)
        bad = bytearray(dst.read())
        bad[block * SIZE:(block + 1) * SIZE] = src.read(SIZE)
    Path("bad").write_bytes(bad)
    check = subprocess.run(["e2fsck", "-fn", "bad"], stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, text=True)
    assert check.returncode == 4 and reason in check.stdout, check.stdout
    print("detected stale block", block, reason)


layout = check_layout("base")
root, child, index, leaves, extent, attr, data = layout
groups = [row.split(":") for row in Path("groups").read_text().splitlines()
          if row and row[0].isdigit()]
assert len(groups) == 8
# In this fixture all four inode slots share one 4 KiB table block.
common = {int(groups[0][3]), int(groups[1][3]), int(groups[0][5]),
          int(groups[0][6]), root, child}
assert len(common | {index, extent, attr} | set(leaves) | data) == 17 + len(leaves)
expected = {"file": common | {extent}, "dir": common | {index} | set(leaves)}
expected["both"] = expected["file"] | expected["dir"]
for image, want in expected.items():
    assert check_layout(image) == layout
    actual = differences(image, set(leaves) | {extent})
    assert actual == want, (image, sorted(actual ^ want))
    print(image, len(actual), sorted(actual))
stale("file", extent, "checksum does not match extent")
stale("file", child, "unused inode")
stale("dir", leaves[0], "fails checksum")
stale("dir", child, "should be /tree (13)")
PY
LAB
