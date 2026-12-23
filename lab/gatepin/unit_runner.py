#!/usr/bin/env python3
"""Corre, dentro de su unidad de systemd, las órdenes que le llegan por un FIFO (una por línea, en JSON: id y argv) y
deja el código de salida en /run/imp-runner/<unidad>.<id>.rc. Para el lab de execmem: la misma unidad (el mismo cgroup)
en la fase de aprender y en la de negar."""
import json
import os
import subprocess
import sys

name = sys.argv[1]
d = "/run/imp-runner"
fifo = f"{d}/{name}.fifo"
while True:
    with open(fifo) as f:
        for line in f:
            if not line.strip():
                continue
            req = json.loads(line)
            if req.get("argv") == ["__exit__"]:
                sys.exit(0)
            try:
                rc = subprocess.run(req["argv"], capture_output=True, timeout=60, check=False).returncode
            except OSError as e:          # el núcleo negó el exec: EPERM/EACCES → 200 + errno
                rc = 200 + (e.errno or 0)
            tmp = f"{d}/{name}.{req['id']}.tmp"
            with open(tmp, "w") as out:
                out.write(str(rc))
            os.rename(tmp, f"{d}/{name}.{req['id']}.rc")
