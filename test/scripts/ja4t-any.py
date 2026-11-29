#!/usr/bin/env python3
"""Print the SYN and SYN/ACK segments of a capture in the JA4T / JA4TS form.

Form (as FoxIO's JA4T): window_optionkinds_MSS_windowscale
Works for IPv4 and IPv6. One line per distinct (source, kind, string, TTL).
Usage: ja4t-any.py file.pcap
"""
import subprocess, sys

def kinds(hexstr):
    b = bytes.fromhex(hexstr.replace(":", "")) if hexstr else b""
    out, i = [], 0
    while i < len(b):
        k = b[i]; out.append(str(k))
        if k == 0: break
        if k == 1: i += 1; continue
        if i + 1 >= len(b) or b[i+1] < 2: break
        i += b[i+1]
    return "-".join(out) if out else "00"

# tshark reads the capture from standard input (it may not open the path itself)
cmd = ["tshark", "-r", "-", "-Y", "tcp.flags.syn==1", "-T", "fields", "-E", "separator=|",
       "-e", "ip.src", "-e", "ipv6.src", "-e", "tcp.flags.ack", "-e", "ip.ttl", "-e", "ipv6.hlim",
       "-e", "tcp.window_size_value", "-e", "tcp.options", "-e", "tcp.options.mss_val",
       "-e", "tcp.options.wscale.shift"]
seen = set()
for line in subprocess.run(cmd, stdin=open(sys.argv[1], "rb"), capture_output=True).stdout.decode().splitlines():
    s4, s6, ack, ttl, hlim, win, opts, mss, ws = (line.split("|") + [""] * 9)[:9]
    src = s4 or s6
    fam = "IPv4" if s4 else "IPv6"
    kind = "JA4TS" if ack in ("1", "True") else "JA4T"
    fp = f"{win}_{kinds(opts)}_{mss or '00'}_{ws or '00'}"
    row = (fam, src, kind, fp, ttl or hlim)
    if row not in seen:
        seen.add(row)
        print(f"{fam} {src:26} {kind:5} {fp:36} ttl={ttl or hlim}")
