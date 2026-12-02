#!/usr/bin/env python3
"""Print the IPv6 replies recorded in Nmap OS-detection outputs in a form
that can be compared between hosts, and compare two outputs.

Usage: nmap6-form.py NAME=file.txt [NAME=file.txt]

Nmap's IPv6 fingerprint holds each reply as raw bytes (addresses masked).
For every reply this prints the fields that do not change from scan to scan:
  IPv6:   traffic class, whether the flow label is 0, payload length, next
          header, hop limit
  TCP:    flags, window, options (timestamp values masked), whether the
          sequence number is 0, the acknowledgment field (0, the same as the
          sequence field, or another value), urgent pointer
  ICMPv6: type, code, the four bytes after the checksum, length, and for
          errors the length and the first seven bytes of the quoted packet;
          for neighbor advertisements the options (link-layer address masked)
Left out because they change with every scan or connection: the flow label
value, ports, sequence and acknowledgment values, checksums, timestamps,
the hop limit of the quoted probe, the link-layer address.
With two files it prints the probes whose forms differ.
"""
import re, sys

def expand(p):
    out = []; i = 0
    for m in re.finditer(r"((?:XX|[0-9a-fA-F]{2}))\{(\d+)\}|(XX|[0-9a-fA-F]{2})", p):
        if m.group(3): out.append(m.group(3))
        else: out.extend([m.group(1)] * int(m.group(2)))
    return out

def num(b):
    return int("".join(b), 16) if b and "XX" not in b else None

def tcpopts(o):
    out, i = [], 0
    while i < len(o):
        k = int(o[i], 16)
        if k == 0: out.append("eol"); i += 1; continue
        if k == 1: out.append("nop"); i += 1; continue
        if i + 1 >= len(o): out.append("bad"); break
        l = int(o[i+1], 16)
        if l < 2: out.append("bad"); break
        v = o[i+2:i+l]
        if k == 2: out.append("mss=%d" % num(v))
        elif k == 3: out.append("ws=%d" % num(v))
        elif k == 4: out.append("sackok")
        elif k == 8: out.append("ts(echo %s)" % ("ffffffff" if "".join(v[4:]) == "ffffffff" else "other"))
        else: out.append("opt%d" % k)
        i += l
    return ",".join(out)

def form(p):
    b = expand(p)
    if len(b) < 40: return "short"
    w = num(b[0:4]); tc = (w >> 20) & 0xff; fl = w & 0xfffff
    plen, nh, hlim = num(b[4:6]), int(b[6], 16), int(b[7], 16)
    s = "tclass=%d flow=%s plen=%d nh=%d hlim=%d" % (tc, "0" if fl == 0 else "set", plen, nh, hlim)
    t = b[40:]
    if nh == 6 and len(t) >= 20:
        seq, ack = num(t[4:8]), num(t[8:12]); off = int(t[12], 16) >> 4; fl8 = int(t[13], 16)
        names = "".join(n for bit, n in ((1,"F"),(2,"S"),(4,"R"),(8,"P"),(16,"A"),(32,"U"),(64,"E"),(128,"C")) if fl8 & bit)
        s += " | tcp flags=%s win=%04x seq=%s ack=%s urg=%d opts=[%s]" % (
            names, num(t[14:16]), "0" if seq == 0 else "set",
            "0" if ack == 0 else ("same as seq" if ack == seq else "other"), num(t[18:20]), tcpopts(t[20:off*4]))
    elif nh == 58 and len(t) >= 8:
        typ, code = int(t[0], 16), int(t[1], 16)
        s += " | icmp6 type=%d code=%d word=%s len=%d" % (typ, code, "".join(t[4:8]), len(t))
        rest = t[8:]
        if typ < 128 and len(rest) >= 40:      # an error: the quoted packet
            # of the quoted packet only the length and the first seven bytes
            # are kept: the eighth is the hop limit Nmap chose for the probe
            s += " quoted_len=%d quoted_head=%s" % (len(rest), "".join(rest[0:7]))
        elif typ in (135, 136):
            opt = rest[16:]     # after the target address
            if len(opt) == 8 and opt[1] == "01":
                opt = opt[:2] + ["(link-layer address)"]
            s += " nd_options=%s" % ("".join(opt) or "none")
        else:
            s += " data_len=%d" % len(rest)
    return s

def load(path):
    text = open(path, errors="replace").read()
    fp = "".join(l[3:] for l in text.splitlines() if l.startswith("OS:"))
    return dict((m.group(1), form(m.group(2))) for m in re.finditer(r"([A-Z][A-Z0-9]*)\(P=([^%)]*)", fp))

sets = []
for a in sys.argv[1:]:
    name, path = a.split("=", 1); d = load(path); sets.append((name, d))
    print("=== %s (%s)" % (name, path))
    for k, v in d.items(): print("  %-5s %s" % (k, v))
if len(sets) == 2:
    (a, A), (b, B) = sets
    keys = list(dict.fromkeys(list(A) + list(B)))
    diff = [k for k in keys if A.get(k) != B.get(k)]
    print("=== %s against %s: %d replies in one, %d in the other, %d of the same form" % (a, b, len(A), len(B), len(keys) - len(diff)))
    for k in diff:
        print("  DIFFERENT %s\n    %s: %s\n    %s: %s" % (k, a, A.get(k, "(no reply)"), b, B.get(k, "(no reply)")))
    if not diff: print("  every reply has the same form")
