#!/usr/bin/env python3
"""Dentro de la VM, como root y fuera de Arx (lo usa run.sh): un directorio con la forma de un conjunto de la
autoprotección (los seis mapas con sus tamaños, sin programas que lo guarden), para comprobar que Arx no lo toma por
suyo (revisión gatepin, H1/H2).
  fakeset.py LIB create                  crea /sys/fs/bpf/arx-sec-1 (ocupado)
  fakeset.py LIB register PID ROLE       apunta a ese proceso en su «who» (1 guardián, 5 relevo)
  fakeset.py LIB remove                  lo quita"""
import os
import struct
import sys

sys.path.insert(0, sys.argv[1])
from arx.modules import bpflsm as b  # noqa: E402

PATH = "/sys/fs/bpf/arx-sec-1"
cmd = sys.argv[2]
if cmd == "create":
    os.makedirs(PATH, exist_ok=True)
    for name, (ks, vs, n, kname) in b.SEC_MAP_SPECS.items():
        fd = b.map_create(ks, vs, n, kname)
        if name == "occupied":
            b.map_update(fd, struct.pack("<I", 0), struct.pack("<I", 1))
        b.obj_pin(fd, os.path.join(PATH, name))
        os.close(fd)
elif cmd == "register":
    pid, role = int(sys.argv[3]), int(sys.argv[4])
    with open(f"/proc/{pid}/stat") as f:
        start = int(f.read().rsplit(")", 1)[1].split()[19])
    fd = b.obj_get(os.path.join(PATH, "who"))
    b.map_update(fd, b.who_key(pid, role, start), struct.pack("<I", 1))
    os.close(fd)
elif cmd == "remove" and os.path.isdir(PATH):   # el gate pudo descartarlo ya (vacante)
    for n in os.listdir(PATH):
        os.unlink(os.path.join(PATH, n))
    os.rmdir(PATH)
