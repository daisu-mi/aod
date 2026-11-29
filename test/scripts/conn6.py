#!/usr/bin/env python3
# Usage: conn6.py count address interface
# Connects to port 9 of the address over IPv6, count times, closing with a
# reset each time, and prints the timings as JSON (as conn.py does over IPv4).
import json, socket, struct, sys, time

n = int(sys.argv[1]); addr = sys.argv[2]; scope = socket.if_nametoindex(sys.argv[3])
lat = []
t0 = time.perf_counter()
for _ in range(n):
    s = socket.socket(socket.AF_INET6)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    a = time.perf_counter()
    s.connect((addr, 9, 0, scope))
    lat.append(time.perf_counter() - a)
    s.close()
el = time.perf_counter() - t0
lat.sort()
us = lambda x: round(x * 1e6, 1)
print(json.dumps({"n": n, "per_sec": round(n / el, 1), "p50_us": us(lat[n // 2]),
                  "p99_us": us(lat[n * 99 // 100])}))
