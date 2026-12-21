#!/usr/bin/env python3
"""Dentro de la VM, como root y fuera de Arx (lo lanza run.sh durante una transacción del paquete): durante N segundos,
desde cada enlace fijado del gate, intenta conseguir un descriptor (para leer) del mapa de lo negado. Con el conjunto
vacante tampoco se da a nadie (observación de la revisión de gatepin). Escribe en el fichero dado «intentos llegados
al mapa / conseguidos»."""
import ctypes
import glob
import os
import struct
import sys
import time

sys.path.insert(0, sys.argv[3] if len(sys.argv) > 3 else "/usr/lib/arx/arx.pyz")
from arx.modules import bpflsm as b  # noqa: E402

out, end = sys.argv[1], time.time() + float(sys.argv[2])
reached = got = 0
while time.time() < end:
    for path in glob.glob("/sys/fs/bpf/arx-sec-*/g_link"):
        try:
            lfd = b.obj_get(path)
            prog_id = struct.unpack_from("<I", b.obj_info(lfd, 64), 8)[0]
            os.close(lfd)
            pfd = b._sys(b.BPF_PROG_GET_FD_BY_ID, b._attr([(0, "I", prog_id)]))
        except OSError:
            continue
        ids = (ctypes.c_uint32 * 16)()
        info = ctypes.create_string_buffer(232)
        struct.pack_into("<I", info, 52, 16)
        struct.pack_into("<Q", info, 56, ctypes.addressof(ids))
        try:
            b._sys(b.BPF_OBJ_GET_INFO_BY_FD, b._attr([(0, "I", pfd), (4, "I", 232), (8, "Q", ctypes.addressof(info))]))
        except OSError:
            os.close(pfd)
            continue
        n = struct.unpack_from("<I", info.raw, 52)[0]
        os.close(pfd)
        for mid in list(ids)[:n]:
            try:
                mfd = b._sys(b.BPF_MAP_GET_FD_BY_ID, b._attr([(0, "I", mid), (8, "I", b.BPF_F_RDONLY)]))
            except OSError:
                reached += 1          # el de lo negado (los demás se dan para leer)
                continue
            if b.map_info(mfd)["name"] == "arx_denied":
                got += 1
            os.close(mfd)
    time.sleep(0.05)
with open(out, "w") as f:
    f.write(f"{reached} {got}\n")
