#!/bin/bash
# Fixed synthetic inputs only. The Python model never opens a device.
set -eu
case "$#:${1-}" in
  0:|1:--metadata) ;;
  *) echo "usage: $0 [--metadata]" >&2; exit 2 ;;
esac
here=$(cd -- "$(dirname -- "$0")" && pwd)
exec bwrap --ro-bind / / --unshare-net --unshare-pid --proc /proc --dev /dev \
  --tmpfs /tmp --chdir /tmp --setenv PATH /usr/sbin:/usr/bin:/bin --setenv LC_ALL C \
  /bin/bash -seu -- "$here/volume-model.py" "$@" <<'LAB'
set -euo pipefail
# Keep unrelated inode timestamp differences out of the fixed-size log.
export E2FSPROGS_FAKE_TIME=1700000000
echo 'conversation test' >payload
expected=payload
if test "${2-}" = --metadata; then
  expected=omitted
  truncate -s "$(stat -c %s payload)" omitted
fi
for kind in full low high; do
  img=$kind.img
  if test "$kind" = full; then p=128; else p=256; fi
  if test "$kind" = high; then ino=1025; else ino=12; fi
  truncate -s 31M "$img"
  mkfs.ext4 -q -U 12345678-9abc-4def-b012-3456789abcde -b 4096 -I 256 -g 1024 -G 16 -N $((8*p)) -O 64bit,metadata_csum,meta_bg,^resize_inode,flex_bg,^orphan_file,^metadata_csum_seed "$img"
  {
    if test "$kind" = high; then echo 'write /dev/null /spare'; else echo 'write payload /item'; fi
    seq 13 1024 | sed 's@^@write /dev/null /f@'
    if test "$kind" = high; then echo 'write payload /item'; echo 'rm /spare'; fi
    echo 'ln /item /also'
    echo 'sif /item links_count 2'
  } | debugfs -w -f - "$img" >cmds
  for name in item also; do
    debugfs -R "stat /$name" "$img" >stat.out
    grep -Eq "^Inode: $ino " stat.out
    grep -Eq "^Links: 2 " stat.out
    debugfs -R "cat /$name" "$img" 2>/dev/null | cmp payload -
  done
  e2fsck -fn "$img"
  dumpe2fs "$img" >layout
  grep -Eq '^Block count: +7936$' layout
  grep -Eq '^Group 7: \(Blocks 7168-7935\)' layout
  grep '^Group 7:' layout | grep -v BLOCK_UNINIT
  grep -Eq '^  Free blocks: 7169-7935$' layout
  if test "${2-}" = --metadata; then
    mv "$img" "$kind.source"
    e2image -r "$kind.source" "$img"
    dumpe2fs -g "$kind.source" >groups
    dumpe2fs -g "$img" | cmp groups -
    debugfs -R 'blocks /item' "$kind.source" >file-block
    e2fsck -fn "$img"
    python3 -I - "$kind" <<'PY'
from pathlib import Path
import sys

# These fixed eight groups have a single primary GDT block in group 0.
kind = sys.argv[1]
backup = set()
for line in Path("groups").read_text().splitlines():
    if line and line[0].isdigit():
        group, _, sb, gdt, *_ = line.split(":")
        if int(group):
            backup.update(int(b) for b in (sb, gdt) if b != "-1")
assert backup == {1024, 1025, 3072, 5120, 7168}
data = int(Path("file-block").read_text())
assert data not in backup
missing = set()
with open(kind + ".source", "rb") as src, open(kind + ".img", "r+b") as dst:
    for pos in range(7936):
        original, copy = src.read(4096), dst.read(4096)
        assert len(original) == len(copy) == 4096
        if pos == data:
            assert original.startswith(Path("payload").read_bytes()) and copy == bytes(4096)
        elif original != copy:
            assert pos in backup and copy == bytes(4096), pos
            missing.add(pos)
    assert not src.read(1) and not dst.read(1)
    for pos in missing:
        src.seek(pos * 4096)
        dst.seek(pos * 4096)
        dst.write(src.read(4096))
    for pos in backup:
        src.seek(pos * 4096)
        dst.seek(pos * 4096)
        assert src.read(4096) == dst.read(4096), pos
print(kind, "restored backup blocks", sorted(missing), "omitted data block", data)
PY
    e2fsck -fn "$img"
  fi
done

python3 -I - <<'PY'
from hashlib import sha256
from pathlib import Path

BLOCK = 4096
SECTOR = 512


def digest(data):
    return sha256(data).digest()


def blocks(name):
    data = Path(name + ".img").read_bytes()
    assert len(data) == 31 * 1024**2
    return tuple(data[i:i+BLOCK] for i in range(0, len(data), BLOCK))


def interrupted(start, writes, order):
    """All prefixes, including a torn block at every internal sector boundary."""
    current = start.copy()
    yield current.copy()
    for pos in order:
        before, after = current[pos], writes[pos]
        for offset in range(SECTOR, BLOCK, SECTOR):
            current[pos] = after[:offset] + before[offset:]
            yield current.copy()
        current[pos] = after
        yield current.copy()


def validate(records, expected, target, active):
    if target != active or len(records) != len(expected):
        return False
    return all((i, digest(data)) == ref for (i, data), ref in zip(records, expected))


def decision_cuts():
    # One fresh slot, known durable PREPARED, trusted exclusive access.
    # Only a complete COMMITTED record for this generation can select new.
    def record(tx):
        body = (b"COMMITTED/" + tx).ljust(BLOCK - 32, b"\x51")
        return body + digest(body)

    marker = record(b"current")
    blank = bytes(BLOCK)

    def valid(slot):
        return digest(slot[:-32]) == slot[-32:] and slot.startswith(b"COMMITTED/current\x51")

    for mask in range(256):
        slot = b"".join((marker if mask & (1 << n) else blank)[n*SECTOR:(n+1)*SECTOR]
                        for n in range(8))
        assert valid(slot) == (mask == 255)
    assert not valid(record(b"stale"))
    print("commit slot: 255 incomplete, 1 complete")


def exercise(source, destination):
    old, new = blocks(source), blocks(destination)
    order = [i for i in range(1, len(old)) if old[i] != new[i]] + [0]
    assert old[0] != new[0] and 1 in order and 1024 in order
    before = {i: old[i] for i in order}
    after = {i: new[i] for i in order}
    # The test oracle uses the full, independent images, including free bytes.
    for values, oracle in [(before, old), (after, new)]:
        check = list(old)
        for i, data in values.items():
            check[i] = data
        assert tuple(check) == oracle
    journal = list(before.items())
    trusted = [(i, digest(data)) for i, data in journal]
    assert validate(journal, trusted, source, source)
    assert not validate(journal, trusted, destination, source)
    assert not validate(journal[:-1], trusted, source, source)
    damaged = journal.copy()
    damaged[0] = (order[0], after[order[0]])
    assert not validate(damaged, trusted, source, source)

    # Historical full-undo control. The volume-only model runs below.
    # A partial terminal record is not a decision. Isolation is still active.
    def recover(state, decision):
        if decision == "COMMITTED":
            if state != after:
                raise ValueError("commit before target flush")
            return state
        if decision != "ROLLBACK":
            raise ValueError("no decision")
        restored = state.copy()
        for i, data in journal:
            restored[i] = data
        return restored

    assert recover(after, "COMMITTED") == after
    cuts = double = 0
    # Second ordering models early persistence of later writes within the batch.
    for sequence in [order, list(reversed(order[:-1])) + [0]]:
        for partial in interrupted(before, after, sequence):
            cuts += 1
            assert recover(partial, "ROLLBACK") == before
            for again in interrupted(partial, before, order):
                double += 1
                assert recover(again, "ROLLBACK") == before

    # Break the ordering: lose the last before-image after the superblock changed.
    missing = after.copy()
    missing.update(journal[:-1])
    assert missing != before and missing[0] != before[0]
    # A missing target flush permits a durable decision with an old descriptor.
    stale = after.copy()
    stale[1] = before[1]
    try:
        recover(stale, "COMMITTED")
    except ValueError:
        pass
    else:
        raise AssertionError("missed stale descriptor")
    print(source, "->", destination, "blocks", len(order), "cuts", cuts,
          "second cuts", double, "controls OK")


decision_cuts()
exercise("high", "full")
exercise("full", "low")
PY
python3 -I "$1"
for img in *.result; do
  e2fsck -fn "$img"
  if test "$img" = high-rollback.result; then ino=1025; else ino=12; fi
  for name in item also; do
    debugfs -R "stat /$name" "$img" >stat.out
    grep -Eq "^Inode: $ino " stat.out
    grep -Eq "^Links: 2 " stat.out
    debugfs -R "cat /$name" "$img" | cmp "$expected" -
  done
done
LAB
