#!/usr/bin/env python3
"""Connections for the tests of the Linux module (linux-parity-tests.sh).
Only the two test addresses of the guest linux2 are accepted as targets.

  quick ADDR PORT N           N connections one after another, each closed
                              with a reset (SO_LINGER 0)
  fin ADDR PORT N [SRCPORT] [GAP]
                              N connections, each closed with FINs after the
                              guest has closed its side; from one source port
                              when SRCPORT is given, GAP seconds apart
  fill ADDR PORT N BASEPORT   as fin, but connection i comes from source port
                              BASEPORT + i, so that the N connections are N
                              different pairs of ports
  hold ADDR PORT SRCPORT FIFO open one connection to an SSH server, read its
                              banner, then wait: each line written to FIFO
                              makes it send a line and read the answer
Prints one JSON line (hold: one line per step).
"""
import json, socket, struct, sys, time

ALLOWED = ("10.99.0.22", "10.99.0.26")
def target(addr, port):
    if addr in ALLOWED:
        return socket.AF_INET, (addr, port)
    a, _, dev = addr.partition("%")
    if a.lower().startswith("fe80:") and dev == "aodtap3":
        return socket.AF_INET6, (a, port, 0, socket.if_nametoindex(dev))
    sys.exit("refused: %s is not a test address of linux2" % addr)

cmd, addr, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
fam, sa = target(addr, port)
if cmd == "quick":
    n = int(sys.argv[4]); fail = 0; t0 = time.perf_counter()
    for _ in range(n):
        s = socket.socket(fam); s.settimeout(3)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        try: s.connect(sa)
        except OSError: fail += 1
        s.close()
    el = time.perf_counter() - t0
    print(json.dumps({"test": "quick", "target": addr, "port": port, "opened": n, "failed": fail,
                      "seconds": round(el, 2), "per_second": round(n / el, 1)}))
elif cmd == "fin":
    n = int(sys.argv[4]); sport = int(sys.argv[5]) if len(sys.argv) > 5 else 0
    gap = float(sys.argv[6]) if len(sys.argv) > 6 else 0.0
    fail = noeof = 0; t0 = time.perf_counter()
    for _ in range(n):
        s = socket.socket(fam); s.settimeout(3)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            if sport: s.bind(("", sport) if fam == socket.AF_INET else ("::", sport))
            s.connect(sa)
            try:
                while s.recv(4096): pass          # until the guest's FIN
            except OSError: noeof += 1
        except OSError: fail += 1
        s.close()
        if gap: time.sleep(gap)
    el = time.perf_counter() - t0
    print(json.dumps({"test": "fin", "target": addr, "port": port, "source_port": sport or "any", "opened": n,
                      "failed": fail, "no_fin_from_guest": noeof, "seconds": round(el, 2)}))
elif cmd == "fill":
    n, base = int(sys.argv[4]), int(sys.argv[5]); fail = noeof = 0; t0 = time.perf_counter()
    for i in range(n):
        s = socket.socket(fam); s.settimeout(3)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind(("", base + i) if fam == socket.AF_INET else ("::", base + i))
            s.connect(sa)
            try:
                while s.recv(4096): pass
            except OSError: noeof += 1
        except OSError: fail += 1
        s.close()
    el = time.perf_counter() - t0
    print(json.dumps({"test": "fill", "target": addr, "port": port, "source_ports": "%d-%d" % (base, base + n - 1),
                      "opened": n, "failed": fail, "no_fin_from_guest": noeof, "seconds": round(el, 2)}))
elif cmd == "hold":
    sport, fifo = int(sys.argv[4]), sys.argv[5]
    s = socket.socket(fam); s.settimeout(5)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("", sport) if fam == socket.AF_INET else ("::", sport)); s.connect(sa)
    banner = s.recv(200)
    print(json.dumps({"step": "connected", "local": s.getsockname()[:2], "banner": banner.decode(errors="replace").strip()}), flush=True)
    first = True
    for line in open(fifo):
        try:
            if first:                 # our banner; the server answers with its key exchange message
                s.sendall(b"SSH-2.0-aodtest\r\n"); first = False
            else:                     # anything else: the server answers with a disconnect or closes
                s.sendall(b"\x00\x00\x00\x0c\x0a\x15" + b"\x00" * 10)
            data = s.recv(4096)
            print(json.dumps({"step": line.strip(), "sent": True, "received_bytes": len(data)}), flush=True)
        except OSError as e:
            print(json.dumps({"step": line.strip(), "error": str(e)}), flush=True)
    s.close()
