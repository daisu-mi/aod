#!/usr/bin/env python3
# Usage: conn4-any.py count address
# conn.py with the address as an argument (conn.py always connects to
# 10.99.0.2): connects to port 9 of the address over IPv4, count times,
# closing with a reset each time, and prints the timings as JSON.
import json, socket, struct, sys, time

n = int(sys.argv[1]); addr = sys.argv[2]
lat = []
t0 = time.perf_counter()
for _ in range(n):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    a = time.perf_counter()
    s.connect((addr, 9))
    lat.append(time.perf_counter() - a)
    s.close()
el = time.perf_counter() - t0
lat.sort()
us = lambda x: round(x * 1e6, 1)
print(json.dumps({"n": n, "per_sec": round(n / el, 1), "p50_us": us(lat[n // 2]),
                  "p99_us": us(lat[n * 99 // 100])}))
