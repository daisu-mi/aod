#!/usr/bin/env python3
"""Summarise repeated Nmap OS-detection outputs, and compare two sets.

Usage:
  analyze-nmap.py NAME=GLOB [NAME=GLOB ...]

Each GLOB names the output files of one target (for example
"kind7=out/kind7-nmap4-run*.txt"). For every set the script prints
  - how many outputs there are and how often each verdict line occurs,
  - how many tries Nmap made inside each run (with -d or -v it prints
    "OS detection (try #N)"; it repeats the measurement, up to five times,
    until one try matches a database entry perfectly, and reports the best),
  - for the tests whose values do not depend on timing (OPS, WIN, ECN, T1-T7,
    U1, IE): how many distinct values occur and which,
  - for the SEQ test, whose values are computed from six probes and change
    from scan to scan: the range of the numeric fields (SP, ISR, GCD) and the
    counts of the others (TI, CI, II, SS, TS).
When exactly two sets are given it also says, test by test, whether the two
sets have the same values. IPv6 fingerprints hold raw packets, not these
tests; for them only the verdicts are counted.
"""
import collections, glob, re, statistics, sys

FIXED = ["OPS", "WIN", "ECN", "T1", "T2", "T3", "T4", "T5", "T6", "T7", "U1", "IE"]
NUM = ["SP", "ISR", "GCD"]; CAT = ["TI", "CI", "II", "SS", "TS"]
VERDICT = re.compile(r"^(OS details|No exact OS matches|No OS matches|Aggressive OS guesses|Running \(JUST GUESSING\)|Too many fingerprints)")

def parse(path):
    text = open(path, errors="replace").read()
    verdict = [l.strip()[:120] for l in text.splitlines() if VERDICT.match(l)]
    tries = len(re.findall(r"OS detection \(try #\d+\)", text))
    fp = "".join(l[3:] for l in text.splitlines() if l.startswith("OS:"))
    if not fp:
        m = re.search(r"TCP/IP fingerprint:\n((?:[A-Z0-9]+\(.*\)\n)+)", text)
        fp = m.group(1).replace("\n", "") if m else ""
    tests = dict(re.findall(r"([A-Z][A-Z0-9]*)\(([^)]*)\)", fp))
    return verdict, tests, tries

def fields(s):
    return dict(f.split("=", 1) for f in s.split("%") if "=" in f)

def summarise(name, files):
    out = {"n": len(files), "tries": collections.Counter(), "verdict": collections.Counter(), "fixed": {}, "num": {}, "cat": {}, "nofp": 0}
    fixed = {t: collections.Counter() for t in FIXED}
    num = {k: [] for k in NUM}; cat = {k: collections.Counter() for k in CAT}
    for f in files:
        verdict, tests, tries = parse(f)
        out["tries"][tries] += 1
        out["verdict"][" / ".join(verdict) or "(no verdict line)"] += 1
        if "SEQ" not in tests and "OPS" not in tests:
            out["nofp"] += 1; continue
        for t in FIXED:
            fixed[t][tests.get(t, "(absent)")] += 1
        seq = fields(tests.get("SEQ", ""))
        for k in NUM:
            if k in seq:
                try: num[k].append(int(seq[k].split("-")[0], 16))
                except ValueError: pass
        for k in CAT:
            cat[k][seq.get(k, "(absent)")] += 1
    out["fixed"], out["num"], out["cat"] = fixed, num, cat
    print(f"=== {name}: {out['n']} outputs")
    for v, c in out["verdict"].most_common():
        print(f"  {c:4d}  {v}")
    print("  tries Nmap made inside one run (it measures again, up to five times, until a perfect match): "
          + ", ".join(f"{t} tries: {c} output(s)" for t, c in sorted(out["tries"].items())))
    if out["nofp"] == out["n"]:
        print("  (no IPv4-style test lines: verdicts only)"); return out
    if out["nofp"]:
        print(f"  outputs without a fingerprint: {out['nofp']}")
    print("  fixed tests (distinct values):")
    for t in FIXED:
        c = fixed[t]
        if len(c) == 1:
            print(f"    {t:3} 1   {next(iter(c))[:100]}")
        else:
            print(f"    {t:3} {len(c)}")
            for v, k in c.most_common(4): print(f"          {k:4d}  {v[:100]}")
    print("  SEQ, numeric fields (hex): min / median / max, n")
    for k in NUM:
        v = num[k]
        if v: print(f"    {k:3} {min(v):X} / {int(statistics.median(v)):X} / {max(v):X}, {len(v)}")
    print("  SEQ, other fields:")
    for k in CAT:
        print(f"    {k:3} " + ", ".join(f"{v}:{c}" for v, c in cat[k].most_common()))
    return out

sets = []
for arg in sys.argv[1:]:
    name, pat = arg.split("=", 1)
    sets.append((name, summarise(name, sorted(glob.glob(pat)))))
if len(sets) == 2 and all(s[1]["nofp"] < s[1]["n"] for s in sets):
    (a, A), (b, B) = sets
    print(f"=== {a} against {b}")
    print("  fixed tests:")
    for t in FIXED:
        same = set(A["fixed"][t]) == set(B["fixed"][t])
        print(f"    {t:3} {'same values' if same else 'DIFFERENT'}")
    print("  SEQ (computed from six probes; SP, ISR, GCD and TS change from scan to scan on one host):")
    for k in NUM:
        if A["num"][k] and B["num"][k]:
            print(f"    {k:3} {min(A['num'][k]):X}-{max(A['num'][k]):X} against {min(B['num'][k]):X}-{max(B['num'][k]):X}")
    for k in CAT:
        same = set(A['cat'][k]) == set(B['cat'][k])
        tag = "  same values" if same else ("  different in these scans (TS changes from scan to scan)" if k == "TS" else "  DIFFERENT")
        print(f"    {k:3} {dict(A['cat'][k])} against {dict(B['cat'][k])}{tag}")
    nd = [t for t in FIXED if set(A["fixed"][t]) != set(B["fixed"][t])]
    print(f"  fixed tests with the same values: {len(FIXED) - len(nd)} of {len(FIXED)}" + (f"; different: {', '.join(nd)}" if nd else ""))
