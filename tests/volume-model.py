"""In-memory crash model for fixed 31 MiB fixtures, including an inode swap."""
from hashlib import sha256
import json
from pathlib import Path
import sys

BLOCK, RESERVED, BATCH = 4096, 128, 8
ZERO = bytes(BLOCK)
MARK = b"!" * BLOCK


def require(ok):
    if not ok:
        raise ValueError("invalid state")


def header(seq, phase, done, count, root):
    body = json.dumps(["test-v1", seq, phase, done, count, root]).encode()
    body = body.ljust(BLOCK - 32, b" ")
    return body + sha256(body).digest()


def prepare(old, new):
    # The shell checked that the whole reserved area is free in both fixtures.
    limit = len(old) - RESERVED
    require(len(old) == len(new) == 7936)
    addresses = [i for i in range(1, limit) if old[i] != new[i]] + [0]
    require(len(addresses) > 1)
    index = json.dumps(addresses).encode().ljust(BLOCK, b" ")
    payload = [index] + [image[i] for image in (old, new) for i in addresses]
    require(len(index) == BLOCK and len(payload) <= RESERVED - 2)
    root = sha256(b"".join(payload)).hexdigest()
    volume = old[:limit] + [MARK] * RESERVED
    volume[limit:limit+len(payload)] = payload
    for seq in (0, 1):
        volume[-2 + seq] = header(seq, "forward", 0, len(addresses), root)
    return volume


def reopen(volume):
    # Only the volume survives. Neither the old superblock nor a side file is read.
    slots = []
    for pos, slot in enumerate(volume[-2:]):
        if sha256(slot[:-32]).digest() == slot[-32:]:
            magic, seq, phase, done, n, root = json.loads(slot[:-32])
            require(magic == "test-v1" and seq % 2 == pos)
            slots.append((seq, phase, done, n, root))
    require(slots and len({s[3:] for s in slots}) == 1)
    seq, phase, done, n, root = max(slots)
    require(0 < n and 1 + 2*n <= RESERVED - 2 and 0 <= done <= n)
    base = len(volume) - RESERVED
    data = volume[base:base+1+2*n]
    require(sha256(b"".join(data)).hexdigest() == root)
    order = json.loads(data[0])
    require(len(set(order)) == len(order) == n and order[-1] == 0)
    require(all(0 <= i < base for i in order))
    return seq, phase, done, root, order, data[1:n+1], data[n+1:]


def advance(volume, direction, cut=None):
    seq, phase, done, root, order, undo, redo = reopen(volume)
    require(direction in ("forward", "back"))
    require(phase == direction or (phase == "forward" and direction == "back"))
    n = len(order)

    def persist(state, progress, tear=False):
        nonlocal seq
        seq += 1
        pos = -2 + seq % 2
        record = header(seq, state, progress, n, root)
        volume[pos] = record[:512] + volume[pos][512:] if tear else record

    if phase != direction:
        persist("back", 0)  # Durable choice before writing any undo data.
        done = 0
    values = undo if direction == "back" else redo
    require(all(volume[order[i]] == values[i] for i in range(done)))
    written = []
    while done < n:
        # Separate final batch for the primary superblock.
        end = min(done + BATCH, n-1) if done < n-1 else n
        for i in range(done, end):
            addr = order[i]
            written.append(addr)
            if cut == ("data", i):
                volume[addr] = values[i][:1536] + volume[addr][1536:]
                return written
            volume[addr] = values[i]
        # Model a successful flush and verification before each checkpoint.
        require(all(volume[order[i]] == values[i] for i in range(done, end)))
        persist(direction, end, cut == ("slot", end))
        if cut in (("slot", end), ("done", end)):
            return written
        done = end
    terminal = "committed" if direction == "forward" else "rolled_back"
    persist(terminal, n)
    persist(terminal, n)
    return written


def rejected(volume, direction):
    snapshot = volume.copy()
    try:
        advance(volume, direction)
    except ValueError:
        require(snapshot == volume)
    else:
        raise AssertionError("unsafe transition allowed")


def fixture(name):
    data = Path(name + ".img").read_bytes()
    return [data[i:i+BLOCK] for i in range(0, len(data), BLOCK)]


def unordered_batch(start, old, new, ends):
    """Crash after any subset of a batch reached disk, before its checkpoint."""
    base = start.copy()
    if len(ends) >= 3:
        advance(base, "forward", ("done", ends[0]))
    _, _, done, _, order, _, _ = reopen(base)
    end = next(e for e in ends if e > done)
    batch = order[done:end]
    require(0 not in batch and all(old[b] != new[b] for b in batch))
    confirmed = base.copy()
    require(advance(confirmed, "forward", ("done", end)) == batch)
    cases = 1 << len(batch)
    for mask in range(cases):
        state = base.copy()
        for i, block in enumerate(batch):
            if mask & (1 << i):
                state[block] = new[block]
        # A valid progress slot cannot make missing data durable.
        if mask != cases - 1:
            premature = state.copy()
            premature[-2:] = confirmed[-2:]
            rejected(premature, "forward")
        resumed = state.copy()
        require(advance(resumed, "forward") == order[done:])
        require(resumed[:-RESERVED] == new[:-RESERVED])
        advance(state, "back")
        require(state[:-RESERVED] == old[:-RESERVED])
    print("unordered batch", len(batch), "subsets", cases, "early checkpoints rejected", cases-1)


def exercise(source, destination, *, swap=False):
    old, new = fixture(source), fixture(destination)
    if swap:
        # Two inode table blocks and two directory blocks. Identical bitmaps
        # and descriptors. Keep the final superblock checkpoint in the model.
        require([i for i in range(len(old)) if old[i] != new[i]] == [18, 26, 82, 90])
    else:
        require(old[0] != new[0] and old[1] != new[1])
    start = prepare(old, new)
    n = len(reopen(start)[4])
    ends = list(range(BATCH, n-1, BATCH)) + [n-1, n]
    unordered_batch(start, old, new, ends)
    cuts = [("data", i) for i in range(n)]
    cuts += [(op, i) for op in ("slot", "done") for i in ends]
    for cut in cuts:
        volume = start.copy()
        advance(volume, "forward", cut)
        _, _, done, _, order, _, _ = reopen(volume)
        eligible = [end for end in ends if end < cut[1] or
                    (end == cut[1] and cut[0] != "slot")]
        require(done == max([0] + eligible))
        resumed = volume.copy()
        require(advance(resumed, "forward") == order[done:])
        require(resumed[:-RESERVED] == new[:-RESERVED])
        rejected(resumed, "back")
        # A second interruption while resuming, then rollback, then a third cut.
        if done < n:
            advance(volume, "forward", ("data", n-1))
        advance(volume, "back", ("data", n-1))
        rejected(volume, "forward")
        advance(volume, "back")
        require(volume[:-RESERVED] == old[:-RESERVED])
        rejected(volume, "forward")

    for bad in ([-RESERVED], [-1, -2]):
        broken = start.copy()
        for i in bad:
            broken[i] = ZERO
        rejected(broken, "forward")
        rejected(broken, "back")
    stale = start.copy()
    advance(stale, "forward", ("done", ends[0]))
    require(reopen(stale)[2] == ends[0])
    stale[order[0]] = old[order[0]]
    rejected(stale, "forward")
    for outcome, result, want in (("resume", resumed, new), ("rollback", volume, old)):
        # Model journal cleanup only after both terminal records are durable.
        result[-RESERVED:] = [ZERO] * RESERVED
        require(result[:-RESERVED] == want[:-RESERVED] and result[-1] != MARK)
        Path(source + "-" + outcome + ".result").write_bytes(b"".join(result))
    print(source, "->", destination, "in-volume cuts", len(cuts), "batches", len(ends))


if sys.argv[1:] == ["--swap"]:
    exercise("original", "swapped", swap=True)
else:
    require(len(sys.argv) == 1)
    exercise("high", "full")
    exercise("full", "low")
