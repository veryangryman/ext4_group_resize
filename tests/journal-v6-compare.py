# SPDX-License-Identifier: GPL-2.0-only
"""Validate all paired observations before reporting any timing."""
from collections import Counter
from itertools import permutations
from statistics import median, mean
import sys

STREAM = sys.argv[1:2] == ["--stream"]
PATHS = ("v5_64", "v6_4096", "stream_4096") if STREAM else ("v5_64", "v6_64", "v6_4096")
CASES = {64: (49, 49, 3), 896: (464, 16, 0), 512: (81, 81, 489)}
ROUNDS = range(1, 13)
HEADER = ("ipg round position variant W U moves input_ns staging_ns assembly_ns "
          "write_ns publish_ns reopen_ns snapshot_publish_ns snapshot_reopen_ns").split()


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def parse(lines):
    data, order = {}, {}
    for line in lines:
        fields = line.split()
        check(len(fields) == len(HEADER), "column count")
        ipg, trial, pos = map(int, fields[:3])
        version = fields[3]
        key = ipg, trial, version
        check(ipg in CASES and trial in ROUNDS and version in PATHS and key not in data,
              "unexpected or duplicate observation")
        check(tuple(map(int, fields[4:7])) == CASES[ipg], "different projection")
        check(pos in range(3) and (ipg, trial, pos) not in order, "duplicate position")
        order[ipg, trial, pos] = version
        t = tuple(map(int, fields[7:]))
        check(all(n >= 0 for n in t) and min(t[0], *t[3:6]) > 0, "invalid time")
        if version == PATHS[0]:
            check(min(t[1:3]) > 0 and t[6:] == (0, 0), "invalid v5 stages")
        elif version == "stream_4096":
            check(t[1:3] == (0, 0) and t[6:] == (0, 0), "snapshot in streaming path")
        else:
            check(t[1:3] == (0, 0) and 0 < t[6] < t[4] and 0 < t[7] < t[5],
                  "invalid v6 snapshot")
        data[key] = t
    check(len(data) == len(CASES) * len(ROUNDS) * len(PATHS), "incomplete run")
    for ipg in CASES:
        orders = Counter(tuple(order[ipg, n, p] for p in range(3)) for n in ROUNDS)
        check(orders == Counter({p: 2 for p in permutations(PATHS)}), "unbalanced order")
    return data


def selftest():
    good = []
    for ipg, counts in CASES.items():
        for n, order in enumerate(list(permutations(PATHS)) * 2, 1):
            for pos, v in enumerate(order):
                times = (1, 2, 3, 4, 5, 6, 0, 0) if v == PATHS[0] else (1, 0, 0, 4, 5, 6, 2, 3)
                if v == "stream_4096":
                    times = (*times[:6], 0, 0)
                good.append(" ".join(map(str, (ipg, n, pos, v, *counts, *times))))
    parse(good)
    for bad in [good[1:], good + good[:1],
                [good[0].replace("49 49", "49 48"), *good[1:]],
                [good[0], good[1].replace("2 3", "8 3"), *good[2:]],
                [*good[:3], good[3].replace(" 0 v5", " 1 v5"), *good[4:]]]:
        try:
            parse(bad)
        except ValueError:
            continue
        raise RuntimeError("bad sample accepted")


def report(data):
    for ipg in CASES:
        base = [sum(data[ipg, n, PATHS[0]][:5]) for n in ROUNDS]
        for version in PATHS:
            rows = [data[ipg, n, version] for n in ROUNDS]
            totals = [sum(t[:5]) for t in rows]
            avg = [mean(col) for col in zip(*rows)]
            speed = median(b / t for b, t in zip(base, totals))
            wins = sum(t < b for b, t in zip(base, totals))
            print(f"IPG={ipg} {version} prepare_ms mean={mean(totals)/1e6:.3f} "
                  f"median={median(totals)/1e6:.3f} paired_v5_ratio={speed:.3f} wins={wins}/12 "
                  f"reopen_ms mean={avg[5]/1e6:.3f} median={median(t[5] for t in rows)/1e6:.3f}")
            print("  " + " ".join(f"{label[:-3]}={ns/1e6:.3f}ms({100*ns/mean(totals):.1f}%)"
                                  for label, ns in zip(HEADER[7:12], avg)))
            if version == "stream_4096":
                old = [data[ipg, n, "v6_4096"] for n in ROUNDS]
                for label, f in [("prepare", lambda t: sum(t[:5])), ("reopen", lambda t: t[5])]:
                    ratios = [f(a)/f(b) for a, b in zip(old, rows)]
                    print(f"  {label} paired_snapshot_ratio={median(ratios):.3f} "
                          f"wins={sum(x > 1 for x in ratios)}/12")
            elif version != PATHS[0]:
                print(f"  snapshot_ms publication={avg[6]/1e6:.3f} "
                      f"({100*avg[6]/mean(totals):.1f}% of prepare) "
                      f"reopen={avg[7]/1e6:.3f} ({100*avg[7]/avg[5]:.1f}% of reopen)")


if __name__ == "__main__":
    selftest()
    args = sys.argv[2:] if STREAM else sys.argv[1:]
    if args != ["--selftest"]:
        check(not args and sys.stdin.readline().split() == HEADER, "expected TSV header")
        report(parse(sys.stdin))
