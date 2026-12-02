#!/usr/bin/env python3
"""Growth of a recorded series (iss-sample.sh, ipid-sample.sh).
Usage: series-rate.py file.csv [file.csv ...]
For a csv with the columns trial, seconds, [prober_port,] isn|ipid it prints
the number of samples, the step between neighbours (modulo 2^32 for isn,
2^16 for ipid): min / median / max, and for isn the growth per second of each
step: min / median / max, and over the whole series."""
import csv, statistics, sys
for f in sys.argv[1:]:
    rows = list(csv.DictReader(open(f)))
    col = "isn" if rows and "isn" in rows[0] else "ipid"
    mod = 2**32 if col == "isn" else 2**16
    v = [int(r[col]) for r in rows]; t = [float(r["seconds"]) for r in rows]
    if len(v) < 2: print(f"{f}: {len(v)} samples"); continue
    st = [(b - a) % mod for a, b in zip(v, v[1:])]
    line = f"{f}: {len(v)} samples; step min/median/max {min(st)}/{int(statistics.median(st))}/{max(st)}"
    if col == "isn":
        ports = {r.get("prober_port") for r in rows}
        rate = [s / (b - a) for s, a, b in zip(st, t, t[1:]) if b > a]
        total = sum(st) / (t[-1] - t[0])
        line += f"; per second min/median/max {min(rate):.0f}/{statistics.median(rate):.0f}/{max(rate):.0f}; whole series {total:.0f} per second; prober ports: {len(ports)}"
    else:
        line += f"; distinct values {len(set(v))}; zero values {v.count(0)}"
    print(line)
