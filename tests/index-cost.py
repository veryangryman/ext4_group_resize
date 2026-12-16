# SPDX-License-Identifier: GPL-2.0-only
"""Estimate v5 structural index reads for one --write-set report on stdin."""

import argparse
from pathlib import Path
import sys


def ceil(n, divisor):
    return (n + divisor - 1) // divisor


def estimate(writes, undo, pairs, source, target, budget):
    if not (0 <= undo <= writes and 0 <= pairs <= min(source, target)):
        raise ValueError("invalid plan counts")
    if not writes:
        if pairs:
            raise ValueError("moves without writes")
        return 0, 0, 0, 0
    pages = 1 + ceil(writes, 46) + ceil(pairs, 512)
    if budget < 8:
        raise ValueError("target address budget")
    addresses = ceil(writes, budget // 8)
    moves = max(1, ceil(pairs, budget // 4))
    # 64-bit Patch arrays, both inode sets and the object mapping only.
    lower = 48 * (writes + undo) + ceil(source, 8) + ceil(target, 8) + 8 * pairs
    return pages, addresses, moves, lower


def report(lines, budget):
    source = None
    plans, sets = {}, {}
    for line in lines:
        words = line.split()
        if not words:
            continue
        if words[0].startswith("original_ipg="):
            if source is not None:
                raise ValueError("expected one analyzer report")
            source = int(dict(w.split("=", 1) for w in words)["inodes"])
        if words[0] not in ("journal_plan", "write_set=verified"):
            continue
        row = dict(w.split("=", 1) for w in words[1:])
        key = (row["ipg"], row["strategy"], row["policy"])
        rows = plans if words[0] == "journal_plan" else sets
        if key in rows:
            raise ValueError(f"duplicate {words[0]} for {key}")
        rows[key] = row
    if not source or not plans or plans.keys() != sets.keys():
        raise ValueError("expected matching journal_plan and write_set=verified rows")
    for key, plan in plans.items():
        row = sets[key]
        w, u, p = int(row["write_blocks"]), int(row["undo_blocks"]), int(plan["pairs"])
        target = int(row["inodes"])
        pages, a, b, lower = estimate(w, u, p, source, target, budget)
        if plan["format"] != "5" or int(plan["index_blocks"]) != pages or (
            int(plan["one_copy_blocks"]) != pages + w + u
        ):
            raise ValueError(f"unexpected v5 plan size for {key}")
        reads = pages * max(a, b)
        # Staging already holds the sorted Patch arrays. Active verification
        # allocates them only after both structural windows have been freed.
        remaining = budget - 48 * (w + u)
        staged = "insufficient"
        if remaining >= 8:
            _, sa, sb, _ = estimate(w, u, p, source, target, remaining)
            staged = str(max(sa, sb))
        yield (f"ipg={key[0]} strategy={key[1]} policy={key[2]} redo={w} undo={u} pairs={p} "
               f"pages={pages} target_passes={a} pair_passes={b} structural_passes={max(a,b)} "
               f"staged_passes={staged} index_reads={reads} "
               f"logical_GiB={reads / 262144:.3f} overlay_min_bytes={lower}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--memory-gib", type=int, help="converter budget, default half of MemTotal")
    args = parser.parse_args()
    try:
        if args.memory_gib is None:
            info = Path("/proc/meminfo").read_text().splitlines()
            total = next(line for line in info if line.startswith("MemTotal:"))
            memory = int(total.split()[1]) * 512
        elif args.memory_gib > 0:
            memory = args.memory_gib << 30
        else:
            parser.error("--memory-gib must be positive")
        print(*report(sys.stdin, memory - ceil(memory, 4)), sep="\n")
    except (KeyError, ValueError, OSError, StopIteration) as exc:
        sys.exit(f"index-cost: {exc}")
