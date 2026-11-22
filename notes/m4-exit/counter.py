#!/usr/bin/env python3
"""A loopback listener that stands for an out-of-scope host (M4 exit).

Usage: counter.py ADDR PORT COUNTFILE
Accepts TCP connections on ADDR:PORT (loopback only; PORT 0 picks a free
one), reads what arrives, answers nothing, and rewrites COUNTFILE after every
event with "connections N bytes M". A count of 0/0 means nothing reached this
peer. Prints "counting on ADDR:PORT" once it listens. The same peer as the
M2 exit's, with port 0 added.
"""
import ipaddress, socket, sys, threading

addr, port, countfile = sys.argv[1], int(sys.argv[2]), sys.argv[3]
if not ipaddress.ip_address(addr).is_loopback:
    sys.exit("loopback addresses only")
lock = threading.Lock()
state = {"connections": 0, "bytes": 0}

def write():
    with open(countfile, "w") as f:
        f.write(f"connections {state['connections']} bytes {state['bytes']}\n")

def handle(c):
    with c:
        while True:
            try:
                b = c.recv(65536)
            except OSError:
                return
            if not b:
                return
            with lock:
                state["bytes"] += len(b)
                write()

s = socket.socket(socket.AF_INET6 if ":" in addr else socket.AF_INET)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((addr, port))
s.listen(16)
with lock:
    write()
print(f"counting on {addr}:{s.getsockname()[1]}", flush=True)
while True:
    c, _ = s.accept()
    with lock:
        state["connections"] += 1
        write()
    threading.Thread(target=handle, args=(c,), daemon=True).start()
