#!/bin/bash
# Fixed synthetic records in a throwaway file. No device or input arguments.
set -eu
exec bwrap --ro-bind / / --unshare-net --unshare-pid --proc /proc --dev /dev \
  --tmpfs /tmp --chdir /tmp --setenv LC_ALL C --setenv PATH /usr/sbin:/usr/bin:/bin \
  python3 -I - <<'PY'
import hashlib
import heapq
import json
import os
from pathlib import Path
import struct

BLOCK = 4096
REC = struct.Struct("<IIQ")
CHUNK, FAN = 512, 4
COUNT = 16 * CHUNK + 373
SIZE = COUNT * REC.size
BANK = (SIZE + BLOCK - 1) // BLOCK * BLOCK
IMAGE = Path("scratch")
BINDING = "fixture-v1/operation-1/links/child-parent-block"


def require(ok):
    if not ok:
        raise ValueError("invalid checkpoint")


def source():
    # A hot owner spans runs. Identical tuples are separate directory entries.
    for i in range(COUNT):
        j = i // 2
        yield (42 if j % 3 else 4000000000 - j, (j * 73) % 97 + 12,
               60000000000 - j * 17)


def chunks():
    import itertools
    stream = source()
    while rows := list(itertools.islice(stream, CHUNK)):
        yield sorted(rows)


def records(run):
    offset, count, checksum = run
    digest = hashlib.sha256()
    previous = None
    with IMAGE.open("rb") as f:
        f.seek(offset)
        for _ in range(count):
            buf = f.read(REC.size)
            require(len(buf) == REC.size)
            digest.update(buf)
            row = REC.unpack(buf)
            require(previous is None or previous <= row)
            yield row
            previous = row
    require(digest.hexdigest() == checksum)


def verify(level, runs):
    require(0 <= level <= 2 and len(runs) == (17, 5, 2)[level])
    start = pos = 2 * BLOCK + level % 2 * BANK
    for run in runs:
        offset, count, _ = run
        require(offset == pos and 0 < count <= COUNT)
        pos += count * REC.size
        require(pos <= start + SIZE)
        for _ in records(run):
            pass
    require(pos == start + SIZE)


def update_slot(slot, data, torn=False):
    with IMAGE.open("r+b") as f:
        f.seek(slot * BLOCK)
        n = 512 if torn else BLOCK
        require(f.write(data[:n]) == n)
        f.flush()
        os.fsync(f.fileno())
        f.seek(slot * BLOCK)
        require(f.read(n) == data[:n])


def reopen(binding=BINDING):
    slots = []
    with IMAGE.open("rb") as f:
        for _ in range(2):
            data = f.read(BLOCK)
            require(len(data) == BLOCK)
            if hashlib.sha256(data[:-32]).digest() != data[-32:]:
                continue
            identity, level, runs = json.loads(data[:-32])
            require(identity == binding)
            slots.append((level, runs, data))
    require(slots)
    if len(slots) == 2:
        require(slots[0][2] == slots[1][2] or abs(slots[0][0]-slots[1][0]) == 1)
    level, runs, header = max(slots, key=lambda x: x[0])
    verify(level, runs)  # No fallback from a published but damaged generation.
    return level, runs, header


def build(level, streams, cut=None):
    runs = []
    with IMAGE.open("r+b") as f:
        f.seek(2 * BLOCK + (level % 2) * BANK)
        for stream in streams:
            start = f.tell()
            digest = hashlib.sha256()
            count = 0
            for row in stream:
                buf = REC.pack(*row)
                if cut == "body" and not runs and count == 127:
                    f.write(buf[:7])
                    return
                require(f.write(buf) == REC.size)
                count += 1
                digest.update(buf)
            runs.append([start, count, digest.hexdigest()])
        f.flush()
        os.fsync(f.fileno())
    verify(level, runs)
    if cut == "verified":
        return
    body = json.dumps([BINDING, level, runs]).encode().ljust(BLOCK-32, b" ")
    require(len(body) == BLOCK-32)
    header = body + hashlib.sha256(body).digest()
    for slot in (0, 1):
        update_slot(slot, header, cut == ("tear", slot))
        if cut in (("tear", slot), ("slot", slot)):
            return


def advance(cut=None):
    level, runs, header = reopen()
    require(level < 2)
    # Repair any older or incomplete copy before recycling the other bank.
    with IMAGE.open("rb") as f:
        copies = [f.read(BLOCK), f.read(BLOCK)]
    for slot, old in enumerate(copies):
        if old != header:
            update_slot(slot, header)
    streams = (heapq.merge(*(records(r) for r in runs[i:i+FAN]))
               for i in range(0, len(runs), FAN))
    build(level+1, streams, cut)


def finish():
    while True:
        level, runs, _ = reopen()
        if len(runs) <= FAN:
            # Final merge streams into a digest without writing another run.
            digest = hashlib.sha256()
            for row in heapq.merge(*(records(run) for run in runs)):
                digest.update(REC.pack(*row))
            return digest.digest()
        advance()


def rejected(binding=BINDING):
    before = IMAGE.read_bytes()
    try:
        reopen(binding)
    except ValueError:
        require(IMAGE.read_bytes() == before)
    else:
        raise AssertionError("accepted invalid checkpoint")


# The oracle and crash snapshots are outside the simulated sorter.
expected = hashlib.sha256(b"".join(REC.pack(*r) for r in sorted(source()))).digest()
IMAGE.write_bytes(bytes(2*BLOCK + 2*BANK))
build(0, chunks())
cuts = ["body", "verified", ("tear", 0), ("slot", 0), ("tear", 1), ("slot", 1)]
for level in (0, 1):
    snapshot = IMAGE.read_bytes()
    for cut in cuts:
        IMAGE.write_bytes(snapshot)
        advance(cut)
        promoted = cut in (("slot", 0), ("tear", 1), ("slot", 1))
        require(reopen()[0] == level + int(promoted))
        require(finish() == expected)
    IMAGE.write_bytes(snapshot)
    advance()
    print("verified transition", level, "->", level+1, "cuts", len(cuts))

require(finish() == expected)
rejected("different operation")
level, runs, header = reopen()
snapshot = IMAGE.read_bytes()
for offset in (runs[0][0]+5, runs[-1][0]+runs[-1][1]*REC.size-1):
    broken = bytearray(snapshot)
    broken[offset] ^= 1
    IMAGE.write_bytes(broken)
    rejected()
IMAGE.write_bytes(snapshot[:runs[-1][0]+runs[-1][1]*REC.size-1])
rejected()
IMAGE.write_bytes(bytes(2*BLOCK) + snapshot[2*BLOCK:])
rejected()
print("records", COUNT, "runs 17 -> 5 -> 2 -> stream, negative controls 5")
PY
