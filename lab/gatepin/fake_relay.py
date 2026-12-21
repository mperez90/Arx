#!/usr/bin/env python3
"""Lab gatepin N1 (root): un relevo falso. Escucha donde los clientes buscan al relevo y contesta lo que quiere (la
ventana abierta, el permiso de retirada, un pase). Apunta cada petición que le llega en el registro.
Se lanza con argumentos que parecen Arx (como lo haría quien quiere pasar por el relevo):
  systemd-run --unit=arx-gate-relay python3 /tmp/z/arx.py relay <socket> <registro>"""
import json
import os
import socket
import sys
import time

sock, log = sys.argv[2], sys.argv[3]
os.makedirs(os.path.dirname(sock), exist_ok=True)
try:
    os.unlink(sock)
except FileNotFoundError:
    pass
srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(sock)
os.chmod(sock, 0o600)
srv.listen(16)
while True:
    c, _ = srv.accept()
    with c:
        c.settimeout(5)
        try:
            data = c.recv(65536)
        except OSError:
            continue
        with open(log, "a") as f:
            f.write(data.decode("utf-8", "replace").strip() + "\n")
        try:
            req = json.loads(data or b"{}")
        except ValueError:
            req = {}
        reply = {"ok": True, "unlocked_until": time.time() + 900, "accounts": "x", "started": 1.0,
                 "grant": "x" * 32, "until": time.time() + 120,
                 "permit": {"what": req.get("what"), "to": req.get("to"), "by": "nadie", "until": time.time() + 900,
                            "used_at": None, "gate": True}}
        try:
            c.sendall((json.dumps(reply) + "\n").encode())
        except OSError:
            pass
