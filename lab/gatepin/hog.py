#!/usr/bin/env python3
"""Lab gatepin N1 (root): ocupa los huecos del gate con conexiones que no piden nada, y las vuelve a abrir si el gate
las cierra.  hog.py <socket> <conexiones> <segundos>"""
import socket
import sys
import time

path, n, secs = sys.argv[1], int(sys.argv[2]), float(sys.argv[3])
conns = []
end = time.monotonic() + secs
while time.monotonic() < end:
    alive = []
    for c in conns:
        try:
            c.setblocking(False)
            got = c.recv(1, socket.MSG_PEEK)
            if got == b"":
                c.close()
                continue
        except BlockingIOError:
            pass
        except OSError:
            c.close()
            continue
        alive.append(c)
    conns = alive
    while len(conns) < n:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            s.connect(path)
        except OSError:
            s.close()
            break
        conns.append(s)
    time.sleep(0.2)
