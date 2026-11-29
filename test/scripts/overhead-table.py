#!/usr/bin/env python3
"""Usage: overhead-table.py dir
Median (minimum-maximum) over the rounds of overhead.sh, per condition and protocol.
"to guest": the prober sends, the guest receives; "from guest": the guest sends."""
import json, os, re, statistics as st, sys
d = sys.argv[1]
def runs(c, v, kind):
    out = []
    for r in range(1, 100):
        p = f"{d}/{c}-r{r}-{v}-{kind}"
        if not os.path.exists(p): break
        out.append(p)
    return out
def fmt(x, nd=2):
    return f"{st.median(x):.{nd}f} ({min(x):.{nd}f}-{max(x):.{nd}f})" if x else "-"
for v in ("v4", "v6"):
    print(f"== IP{v}")
    print("condition | to guest Gbit/s | from guest Gbit/s | connections/s | connect median us | connect 99% us | ping mean ms | rounds")
    for c in ("none", "0", "6", "7", "8", "6i", "8i"):
        row = [c]; n = 0
        for k in ("toguest.json", "fromguest.json"):
            g = []
            for p in runs(c, v, k):
                try: g.append(json.load(open(p))["end"]["sum_received"]["bits_per_second"] / 1e9)
                except Exception as e: print("unreadable", p, e)
            row.append(fmt(g)); n = max(n, len(g))
        cs = []
        for p in runs(c, v, "conn.json"):
            try: cs.append(json.load(open(p)))
            except Exception as e: print("unreadable", p, e)
        row += [fmt([x["per_sec"] for x in cs], 0), fmt([x["p50_us"] for x in cs], 1), fmt([x["p99_us"] for x in cs], 1)]
        pg = []
        for p in runs(c, v, "ping.txt"):
            m = re.search(r"= [\d.]+/([\d.]+)/", open(p).read())
            if m: pg.append(float(m.group(1)))
        row += [fmt(pg, 3), str(n)]
        print(" | ".join(row))
