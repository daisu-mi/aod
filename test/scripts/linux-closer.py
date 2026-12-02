#!/usr/bin/env python3
"""Test listener for the guest linux2: accepts TCP connections on a port,
IPv4 and IPv6, and closes each at once, so that the FIN of the guest goes
first. Usage: linux-closer.py port   (stop it with kill)"""
import socket, sys
s = socket.socket(socket.AF_INET6)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
s.bind(("::", int(sys.argv[1]))); s.listen(4096)
while True:
    try:
        c, _ = s.accept(); c.close()
    except OSError:
        pass
