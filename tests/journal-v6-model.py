# SPDX-License-Identifier: GPL-2.0-only
"""Executable examples for JOURNAL-V6.md. Pure model, no device or image I/O."""
from itertools import product
from typing import NamedTuple


def ceil(n, k):
    return (n+k-1)//k


class Cursor(NamedTuple):
    seq: int
    high: int
    sealed: int
    applied: int = 0
    phase: str = 'building'


def recover(slots):
    # None represents an unusable page. This model covers one transition
    # between already validated adjacent generations of a single operation.
    by_seq = {}
    for pos, row in enumerate(slots):
        if row is not None:
            if row.seq % 2 != pos % 2 or by_seq.setdefault(row.seq, row) != row:
                raise ValueError('conflict')
    if not by_seq:
        raise ValueError('no authority')
    return by_seq[max(by_seq)]


def publications(older, current, new):
    slots = [None]*4
    for gen in (older, current):
        i = gen.seq % 2
        slots[i] = slots[i+2] = gen
    yield slots.copy(), False
    for pos in (new.seq % 2, new.seq % 2 + 2):
        slots[pos] = None
        yield slots.copy(), False
        slots[pos] = new
        yield slots.copy(), False
    yield slots, True


def check_publications():
    # One high-water mark, one incomplete write, one independent erasure.
    history = [
        Cursor(1, 0, 0), Cursor(2, 4, 0), Cursor(3, 4, 3),
        Cursor(4, 8, 3), Cursor(5, 8, 7), Cursor(6, 8, 7, 0, 'prepared'),
        Cursor(7, 8, 7, 0, 'apply'), Cursor(8, 8, 7, 1, 'apply'),
        Cursor(9, 8, 7, 2, 'verified'), Cursor(10, 8, 7, 2, 'commit'),
        Cursor(11, 8, 7, 2, 'erase'),
    ]
    count = 0
    for older, old, new in zip(history, history[1:], history[2:]):
        for pages, confirmed in publications(older, old, new):
            for bad in (None, 0, 1, 2, 3):
                damaged = pages.copy()
                if bad is not None:
                    damaged[bad] = None
                winner = recover(damaged)
                assert winner == (new if new in damaged else old)
                assert not confirmed or winner == new
                active = new if confirmed else old
                assert winner.high >= active.high >= active.sealed
                # A single survivor is repaired before use. The winner
                # survives a torn write to the other slot of its parity.
                for pos in (winner.seq % 2, winner.seq % 2 + 2):
                    if damaged[pos] != winner:
                        damaged[pos] = None
                        assert recover(damaged) == winner
                        damaged[pos] = winner
                assert damaged.count(winner) == 2
                count += 1
    # Negative controls. Issuing after one copy loses the grant on
    # corruption. Erasing only the sealed prefix skips a torn tail.
    a, b, c = history[1:4]
    single = next(p for p, _ in publications(a, b, c) if p.count(c) == 1)
    single[single.index(c)] = None
    assert recover(single).high < c.high
    # Restarting the builder can discard V but never the earlier grant.
    restart = c._replace(seq=c.seq+1, sealed=0, high=c.high)
    for pages, confirmed in publications(a, b, c):
        for pos in range(4):
            damaged = pages.copy()
            damaged[pos] = None
            limit = c.high if confirmed else b.high
            for end in range(b.sealed, limit+1):
                assert end <= recover(damaged).high
    assert c.sealed < c.high <= restart.high
    for invalid in ([b, None, None, None], [None, b, None, b._replace(high=6)], [None]*4):
        try:
            recover(invalid)
        except ValueError:
            continue
        raise AssertionError('invalid slots accepted')
    return count


def variants(state, indices):
    # An interrupted write may retain the previous image, reach the new
    # image, or leave neither. A previously torn page can tear again.
    for values in product(('old', 'new', 'torn'), repeat=len(indices)):
        trial = state.copy()
        for i, value in zip(indices, values):
            trial[i] = value
        yield trial


def valid_rollback(state, batches, protected, a, r):
    f = min(a+1, len(batches))
    if not (0 <= a <= len(batches) and 0 <= r <= f):
        return False
    for i, batch in enumerate(batches):
        if i < r or i >= f:
            expected = 'old'
        elif i == r or i == a:
            continue
        else:
            expected = 'new'
        if any(state[j] != expected for j in batch if j in protected):
            return False
    return True


def check_replay():
    batches = ((1, 3, 4), (2, 5), (0,))
    protected = {0, 1, 3, 5}
    source = ['old' if i in protected else 'free' for i in range(6)]
    target = ['new']*6
    count = 0
    for a in range(len(batches)+1):
        state = source.copy()
        for batch in batches[:a]:
            for i in batch:
                state[i] = 'new'
        window = batches[a] if a < len(batches) else ()
        for cut in variants(state, window):
            forward = cut.copy()
            for batch in batches[a:]:
                for i in batch:
                    forward[i] = 'new'
            assert forward == target
            # Freeze a on entry to rollback. Include the interrupted
            # packet and always restore the primary superblock last.
            undo = [tuple(i for i in batch if i in protected) for batch in batches[:a+1]]
            for r, batch in enumerate(undo):
                for partial in variants(cut, batch):
                    assert valid_rollback(partial, batches, protected, a, r)
                    # A third torn page outside BOTH windows is fatal,
                    # even if replay would happen to fix it.
                    for j in protected.difference(batch, window):
                        damaged = partial.copy()
                        damaged[j] = 'torn'
                        assert not valid_rollback(damaged, batches, protected, a, r)
                    restored = partial.copy()
                    for pending in undo[r:]:
                        for i in pending:
                            restored[i] = 'old'
                    assert all(restored[i] == source[i] for i in protected)
                    assert valid_rollback(restored, batches, protected, a, len(undo))
                    count += 1
                for i in batch:
                    cut[i] = 'old'
    assert any(i in protected for i in batches[0])
    # Omitting the interrupted packet on rollback at a=0 would fail.
    assert any(s[1] != source[1] for s in variants(source, batches[0]))
    return count


def shape(w, u, moves, batch):
    assert 0 <= u <= w and w and batch > 0
    whole, tail = divmod(w-1, batch)
    rows = whole*ceil(batch, 42) + ceil(tail, 42) + 1
    return w, u, rows, ceil(moves, 504)


def scenario(w, u, moves, batch=4096):
    # Hypothetical archive case, not the measured write set.
    maximum, t, z = 127_182_660, 19_977_856, 32_594_928
    cap_moves = 55_667_276
    cap = shape(maximum, maximum, cap_moves, batch)
    actual = shape(w, u, moves, batch)
    quanta = (65536, 65536, 4096, 4096)
    grants = [ceil(n, q) for n, q in zip(actual, quanta)]
    enabled = [min(c, k*q) for c, k, q in zip(cap, grants, quanta)]
    assert all(n <= e <= c for n, e, c in zip(actual, enabled, cap))
    l5 = w + u + 1 + ceil(w, 46) + ceil(moves, 512)
    d5 = 2*maximum + 1 + ceil(maximum, 46) + ceil(cap_moves, 512)
    assert moves <= cap_moves and d5 == 257_238_888
    e5 = 2*d5 + 2 + max(t, d5) + z
    assert e5 == 804_311_594
    e6 = t + z + 2 + 2*sum(enabled)
    reserved = t + z + 2 + 2*sum(cap)
    np = 1 + ceil(w-1, batch)
    s5 = (3*ceil(l5, 256), 3*(1+ceil(w-1, 64)), 1+ceil(max(0, e5-256), 4096))
    s6 = (3*(np+ceil(actual[3], 4096))+2*sum(grants), 3*np, 3*ceil(e6, 65536))
    return l5, sum(actual), e5, e6, reserved, s5, s6


if __name__ == '__main__':
    assert __debug__, 'run without -O'
    print('publication cuts', check_publications(), 'replay cuts', check_replay())
    assert shape(1, 1, 1, 4096) == (1, 1, 1, 1)
    assert shape(4098, 0, 505, 4096) == (4098, 0, 100, 2)
    for n in (15, 50, 100, 125):
        for b in ((64, 1024, 4096, 16384) if n == 50 else (4096,)):
            w = n*1_000_000
            l5, l6, e5, e6, cap, s5, s6 = scenario(w, w, 55_667_276, b)
            print(f'W={n}M B={b} L5={l5} L6={l6} reserve6={cap} E6={e6} '
                  f'erase_TiB={3*e5/2**28:.3f}->{3*e6/2**28:.3f} '
                  f'plan_write_TiB={3*l5/2**28:.3f}->{2*l6/2**28:.3f} '
                  f'sync5={s5}/{sum(s5)} sync6_upper={s6}/{sum(s6)}')
