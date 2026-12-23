#!/usr/bin/env python3
"""Dentro de la VM, como root y fuera de Arx (lo lanza run.sh mientras arranca el gate): durante N segundos recorre los
mapas BPF nuevos (id mayor que el más alto al empezar) y pide cada uno por su id PARA ESCRIBIR. Apunta los «arx_*» que
consiguió (id nombre), uno por línea. run.sh comprueba después que ninguno es de los que usa el gate."""
import os
import sys
import time

sys.path.insert(0, sys.argv[3] if len(sys.argv) > 3 else "/usr/lib/arx/arx.pyz")
from arx.modules import bpflsm as b  # noqa: E402

BPF_MAP_GET_NEXT_ID = 12
out, end = sys.argv[1], time.time() + float(sys.argv[2])


def ids_after(start):
    found, cur = [], start
    while True:
        try:
            r = b.next_id(BPF_MAP_GET_NEXT_ID, cur)
        except OSError:
            return found
        if r is None:
            return found
        found.append(r)
        cur = r


base = max(ids_after(0) or [0])
got, seen, asked = {}, set(), 0
while time.time() < end:
    for mid in ids_after(base):
        if mid in seen:
            continue
        asked += 1
        try:
            fd = b._sys(b.BPF_MAP_GET_FD_BY_ID, b._attr([(0, "I", mid), (8, "I", 0)]))
        except OSError:
            continue
        try:
            name = b.map_info(fd)["name"]
        finally:
            os.close(fd)
        seen.add(mid)
        if name.startswith("arx_"):
            got[mid] = name
with open(out, "w") as f:
    f.write(f"# base {base} asked {asked}\n")
    for mid, name in sorted(got.items()):
        f.write(f"{mid} {name}\n")
