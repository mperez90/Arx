#!/usr/bin/env python3
"""Dentro de la VM, como root y fuera de Arx (lo llama run.sh): desde el enlace fijado del gate, su programa y sus mapas
por id. Lo negado del gate no se le da a quien no está registrado en el conjunto, ni para leer (con un descriptor de
lectura, un programa BPF podría escribirlo). Sale 0 si la cadena se corta antes de tener un descriptor de lo negado;
imprime dónde."""
import ctypes
import glob
import os
import struct
import sys

sys.path.insert(0, "/usr/lib/arx/arx.pyz")
from arx.modules import bpflsm as b  # noqa: E402

sets = [p for p in glob.glob("/sys/fs/bpf/arx-sec-*") if os.path.exists(os.path.join(p, "g_link"))]
if not sets:
    print("  sin enlace fijado"); sys.exit(1)
print("  ruta de lo negado en el conjunto:", "sí" if os.path.exists(os.path.join(sets[0], "g_denied")) else "no")
if os.path.exists(os.path.join(sets[0], "g_denied")):
    sys.exit(1)
lfd = b.obj_get(os.path.join(sets[0], "g_link"))
prog_id = struct.unpack_from("<I", b.obj_info(lfd, 64), 8)[0]
os.close(lfd)
try:
    pfd = b._sys(b.BPF_PROG_GET_FD_BY_ID, b._attr([(0, "I", prog_id)]))
except OSError as e:
    print(f"  el programa por id: {e.strerror} (modguard: solo Arx)"); sys.exit(0)
ids = (ctypes.c_uint32 * 16)()
info = ctypes.create_string_buffer(232)
struct.pack_into("<I", info, 52, 16)
struct.pack_into("<Q", info, 56, ctypes.addressof(ids))
b._sys(b.BPF_OBJ_GET_INFO_BY_FD, b._attr([(0, "I", pfd), (4, "I", 232), (8, "Q", ctypes.addressof(info))]))
n = struct.unpack_from("<I", info.raw, 52)[0]
os.close(pfd)
got, refused, writable = [], 0, []
for mid in list(ids)[:n]:
    try:   # V1: para escribir, ninguno de los mapas del gate a quien no está registrado
        wfd = b._sys(b.BPF_MAP_GET_FD_BY_ID, b._attr([(0, "I", mid), (8, "I", 0)]))
        writable.append(b.map_info(wfd)["name"])
        os.close(wfd)
    except OSError:
        pass
    try:
        mfd = b._sys(b.BPF_MAP_GET_FD_BY_ID, b._attr([(0, "I", mid), (8, "I", b.BPF_F_RDONLY)]))
    except OSError as e:
        refused += 1
        print(f"  mapa {mid} del programa: {e.strerror}")
        continue
    got.append(b.map_info(mfd)["name"])
    os.close(mfd)
print("  mapas del programa abiertos para leer:", got, "· para escribir:", writable or "ninguno")
sys.exit(0 if "arx_denied" not in got and refused >= 1 and not writable else 1)
