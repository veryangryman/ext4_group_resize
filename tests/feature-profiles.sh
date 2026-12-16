#!/bin/bash
# Test fixtures for FEATURES.md, no device arguments or host writes.
set -eu
exec bwrap --ro-bind / / --unshare-net --unshare-pid --proc /proc --dev /dev \
  --tmpfs /tmp --chdir /tmp --setenv PATH /usr/sbin:/usr/bin:/bin --setenv LC_ALL C \
  /bin/bash -seu <<'LAB'
python3 - <<'PY'
from pathlib import Path
import struct
import subprocess

def run(*args, commands=None):
    p = subprocess.run(args, input=commands, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if p.returncode:
        raise SystemExit((args, p.returncode, p.stdout, p.stderr))
    return p.stdout

def check(ok, *message):
    if not ok:
        raise SystemExit(str(message))

# Exact control profiles, including the settings local mkfs uses by default.
base = "has_journal ext_attr dir_index filetype extent 64bit flex_bg sparse_super large_file huge_file dir_nlink extra_isize metadata_csum"
modern = "resize_inode orphan_file metadata_csum_seed"
common = (0x002c, 0x02c2, 0x046b)
allowed = (0x103c, 0x22d2, 0x046b)

def profile(words):
    c, i, r = words
    return (all((w & required) == required and not w & ~mask
                for w, required, mask in zip(words, common, allowed))
            and not (c & 0x10 and i & 0x10))

check(profile(common), "base")
for word in range(3):
    for bit in (0x80000000, common[word] & -common[word]):
        changed = list(common)
        changed[word] ^= bit
        check(not profile(changed), "unexpected acceptance", changed)
for words in [(0x3c, 0x2d2, 0x46b), (0x2c, 0x2c6, 0x46b),
              (0x102c, 0x2c2, 0x1046b)]:
    check(not profile(words), "incompatible features or pending recovery", words)

def sample(label, options, extra, expected, accept, orphan=None):
    image = Path("test.img")
    with image.open("wb") as stream:
        stream.truncate(64 * 1024**2)
    run("mkfs.ext4", "-q", "-b", "4096", "-I", "256", *options, image)
    if label == "late":
        run("debugfs", "-w", "-R", "write /dev/null /item", image)
        run("tune2fs", "-O", "orphan_file", image)
        check(run("debugfs", "-R", "stat /item", image).startswith(b"Inode: 12 "), label)
    if label == "high":
        def batch(prefix):
            commands = "".join(f"{prefix} /x{n}\n" for n in range(12, 513))
            run("debugfs", "-w", "-f", "-", image, commands=commands.encode())
        batch("write /dev/null")
        run("tune2fs", "-O", "orphan_file", image)
        batch("rm")
    run("e2fsck", "-fn", image)
    header = dict(line.split(":", 1) for line in run("dumpe2fs", "-h", image).decode().splitlines() if ":" in line)
    names = set(header["Filesystem features"].split())
    check(names == set((base + " " + extra).split()), label, "feature names", names)
    with image.open("rb") as stream:
        stream.seek(1024)
        sb = stream.read(1024)
    words = struct.unpack_from("<III", sb, 0x5c)
    check(words == expected and profile(words) == accept, label, words, expected)
    if orphan is not None:
        ino = struct.unpack_from("<I", sb, 0x280)[0]
        check(ino == orphan == int(header["Orphan file inode"]), label, ino)
        if label == "high":
            check(int(header["Inode count"]) == int(header["Inodes per group"]) == 1024
                  and int(header["Free inodes"]) == 1012, label, "one group, 12 allocated")
            check(12 <= 512 < ino <= 528, label, "pinned inode above target")
        data = run("debugfs", "-R", f"cat <{ino}>", image)
        check(data and len(data) % 4096 == 0, label, len(data))
        for start in range(0, len(data), 4096):
            block = data[start:start+4096]
            check(not any(block[:-8]) and struct.unpack_from("<I", block, 4088)[0] == 0x0b10ca04,
                  label, "orphan slots or magic", start)
    if "resize_inode" in names:
        stat = run("debugfs", "-R", "stat <7>", image)
        check(b"(DIND)" in stat and b"(IND)" in stat, label, "resize inode")
    print(label, *(hex(w) for w in words), "candidate" if accept else "excluded", "orphan", orphan)

# Three layouts, with independently toggled orphan file and stored seed.
for layout, flags, compat, incompat in [
    ("classic", "", 0x2c, 0x2c2),
    ("meta", "meta_bg", 0x2c, 0x2d2),
    ("resize", "resize_inode", 0x3c, 0x2c2),
]:
    for orphan in (False, True):
        for seed in (False, True):
            names = flags.split()
            if orphan:
                names.append("orphan_file")
            if seed:
                names.append("metadata_csum_seed")
            opts = [f if f in names else "^"+f for f in
                    ("resize_inode", "meta_bg", "orphan_file", "metadata_csum_seed")]
            default = layout == "resize" and orphan and seed
            sample("default" if default else f"{layout}-orphan{int(orphan)}-seed{int(seed)}",
                   [] if default else ["-O", ",".join(opts)], " ".join(names),
                   (compat | (0x1000 if orphan else 0),
                    incompat | (0x2000 if seed else 0), 0x46b), True, 12 if orphan else None)

sample("late", ["-O", "^orphan_file"], modern, (0x103c, 0x22c2, 0x46b), True, 13)
sample("high", ["-N", "1024", "-O", "^orphan_file"], modern, (0x103c, 0x22c2, 0x46b), True, 513)
for feature, words in [
    ("stable_inodes", (0x183c, 0x22c2, 0x46b)),
    ("sparse_super2", (0x123c, 0x22c2, 0x46b)),
    ("fast_commit", (0x143c, 0x22c2, 0x46b)),
    ("ea_inode", (0x103c, 0x26c2, 0x46b)),
    ("inline_data", (0x103c, 0xa2c2, 0x46b)),
    ("quota", (0x103c, 0x22c2, 0x56b)),
    ("bigalloc", (0x103c, 0x22c2, 0x66b)),
]:
    opts = ["-O", feature]
    if feature == "bigalloc":
        opts += ["-C", "16384"]
    sample(feature, opts, modern + " " + feature, words, False)
PY
LAB
