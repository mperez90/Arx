#!/usr/bin/env python3
"""Revisión de gatepin, G1, la pieza del núcleo: un backend del gate creado aquí (sin modguard que guarde sus ids): con
un descriptor de LECTURA pedido por id, ni una llamada escribe el latido ni vacía la política o las zonas, ni un
programa BPF escribe a través de él (BPF_F_RDONLY_PROG). Uso (root): rdonly_standalone.py [src]"""
import os
import struct
import sys

sys.path.insert(0, sys.argv[1] if len(sys.argv) > 1 else "/usr/lib/arx/arx.pyz")
from arx.modules import bpflsm as b  # noqa: E402

BPF_MAP_GET_FD_BY_ID, SOCKET_FILTER = 14, 1
fails = 0


def check(what, ok, extra=""):
    global fails
    fails += 0 if ok else 1
    print(("  ✓ " if ok else "  ✗ ") + what + (f"  [{extra}]" if extra else ""), flush=True)


e = b.Enforcer()
e.set_zones([os.stat("/dev/shm").st_dev])
e.protect({12345: "x.service"})
for name, fd, ks in (("latido", e.hb_fd, 4), ("política", e.protect_fd, 8), ("zonas", e.zones_fd, 4)):
    mid = b.map_info(fd)["id"]
    ro = b._sys(BPF_MAP_GET_FD_BY_ID, b._attr([(0, "I", mid), (8, "I", b.BPF_F_RDONLY)]))
    try:
        if name == "latido":
            b.map_update(ro, struct.pack("<I", 0), struct.pack("<Q", 1 << 62))
        else:
            b._elem(b.BPF_MAP_DELETE_ELEM, ro, next(iter(b.map_items(ro, ks, 4, 4))))
        check(f"{name}: una llamada con el descriptor de lectura no escribe ni borra", False)
    except OSError as x:
        check(f"{name}: una llamada con el descriptor de lectura no escribe ni borra", True, x.strerror)
    prog = b.assemble([b.st_dw(10, -8, 0), b.ld_map_fd(1, ro), b.mov_reg(2, 10), b.add_imm(2, -8),
                       b.call(b.HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, "out"), b.st_dw(0, 0, 0),
                       "out", b.mov_imm(0, 0), b.exit_()])
    try:
        pfd, _ = b.prog_load(prog, 0, b"imp_ro", prog_type=SOCKET_FILTER, attach_type=0)
        os.close(pfd)
        check(f"{name}: un programa BPF no escribe a través de él", False, "el verificador lo aceptó")
    except OSError as x:
        why = next((ln.strip() for ln in str(x).splitlines() if "forbidden" in ln or "read-only" in ln),
                   (str(x).splitlines() or [""])[0][:70])
        check(f"{name}: un programa BPF no escribe a través de él", True, why[:80])
    os.close(ro)
# control: el mapa de lo negado (sin la bandera) sí lo escribiría un programa
mid = b.map_info(e.denied_fd)["id"]
ro = b._sys(BPF_MAP_GET_FD_BY_ID, b._attr([(0, "I", mid), (8, "I", b.BPF_F_RDONLY)]))
prog = b.assemble([b.st_dw(10, -8, 0), b.ld_map_fd(1, ro), b.mov_reg(2, 10), b.add_imm(2, -8),
                   b.call(b.HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, "out"), b.st_dw(0, 0, 0),
                   "out", b.mov_imm(0, 0), b.exit_()])
try:
    pfd, _ = b.prog_load(prog, 0, b"imp_ro", prog_type=SOCKET_FILTER, attach_type=0)
    os.close(pfd)
    check("control: sin la bandera, el verificador sí lo deja (lo que se mide arriba es la bandera)", True)
except OSError as x:
    check("control: sin la bandera, el verificador sí lo deja", False, str(x)[-80:])
os.close(ro)
e.close()
sys.exit(1 if fails else 0)
