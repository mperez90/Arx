#!/usr/bin/env python3
"""Dentro de la VM, como root (lo llama run.sh): revisión de gatepin, G1 y G2, contra el gate de verdad.
  · los mapas del gate que el programa solo lee (la política, las zonas y el latido) llevan BPF_F_RDONLY_PROG y lo
    negado no (fdinfo del gate);
  · quien no es Arx no los pide por su id; y si lo consiguiera, un descriptor de lectura no deja escribirlos ni con
    una llamada ni con un programa BPF (el verificador lo rechaza);
  · «ids» del conjunto: los del conjunto y el de lo negado del backend de ahora, nada más.
Sale 0 si todo se cumple; imprime ✓/✗."""
import ctypes
import glob
import os
import struct
import sys

sys.path.insert(0, "/usr/lib/arx/arx.pyz")
from arx.modules import bpflsm as b  # noqa: E402

BPF_MAP_GET_FD_BY_ID = 14
BPF_PROG_TYPE_SOCKET_FILTER = 1
fails = 0


def check(what, ok, extra=""):
    global fails
    fails += 0 if ok else 1
    print(("  ✓ " if ok else "  ✗ ") + what + (f"  [{extra}]" if extra else ""), flush=True)


def gate_pid():
    for p in glob.glob("/sys/fs/cgroup/system.slice/arx-gate.service/cgroup.procs"):
        pids = open(p).read().split()
        if pids:
            return int(pids[0])
    return None


def gate_maps(pid):
    out = []
    for fd in os.listdir(f"/proc/{pid}/fd"):
        try:
            if os.readlink(f"/proc/{pid}/fd/{fd}") != "anon_inode:bpf-map":
                continue
            info = dict(line.split(":", 1) for line in open(f"/proc/{pid}/fdinfo/{fd}").read().splitlines() if ":" in line)
        except OSError:
            continue
        out.append({k.strip(): v.strip() for k, v in info.items()})
    return out


def set_ids():
    """Los ids que guarda el conjunto (los del backend incluidos): el latido tiene la misma forma que otro mapa del gate
    (arx_mod_seq, de modguard), así que se elige entre los que el conjunto guarda."""
    out = set()
    for d in glob.glob("/sys/fs/bpf/arx-sec-*"):
        try:
            fd = b.obj_get(os.path.join(d, "ids"), b.BPF_F_RDONLY)
        except OSError:
            continue
        try:
            out |= {struct.unpack("<I", k)[0] for k in b.map_items(fd, 4, 4, b.MAX_IDS)}
        finally:
            os.close(fd)
    return out


GUARDED = set_ids()


def pick(maps, mtype, ks, vs, n):
    got = [m for m in maps if int(m.get("map_type", -1)) == mtype and int(m.get("key_size", -1)) == ks
           and int(m.get("value_size", -1)) == vs and int(m.get("max_entries", -1)) == n]
    return sorted(got, key=lambda m: int(m.get("map_id", 0)) not in GUARDED)


pid = gate_pid()
if not pid:
    print("  ✗ el gate no corre"); sys.exit(1)
maps = gate_maps(pid)
want = {"política": pick(maps, b.BPF_MAP_TYPE_HASH, 8, 4, b.MAX_PROTECT),
        "zonas": pick(maps, b.BPF_MAP_TYPE_HASH, 4, 4, b.MAX_ZONES),
        "latido": pick(maps, b.BPF_MAP_TYPE_ARRAY, 4, 8, 1),
        "negado": pick(maps, b.BPF_MAP_TYPE_HASH, 8, 16, b.MAX_DENIED)}
for name, ms in want.items():
    if not ms:
        check(f"el gate tiene su mapa de {name}", False)
        continue
    flags = int(ms[0].get("map_flags", "0"), 16)
    ro = bool(flags & b.BPF_F_RDONLY_PROG)
    check(f"{name}: BPF_F_RDONLY_PROG {'sí' if ro else 'no'}", ro == (name != "negado"), f"map_flags={flags:#x}")

libc = ctypes.CDLL(None, use_errno=True)
for name in ("latido", "política", "zonas"):
    if not want[name]:
        continue
    mid = int(want[name][0]["map_id"])
    try:
        fd = b._sys(BPF_MAP_GET_FD_BY_ID, b._attr([(0, "I", mid), (8, "I", b.BPF_F_RDONLY)]))
    except OSError as e:
        check(f"{name}: quien no es Arx no lo pide por su id", True, f"{e.strerror}")
        continue
    check(f"{name}: descriptor de lectura por id (modguard no está, o no lo guarda)", True, "se sigue comprobando")
    try:
        if name == "latido":
            b.map_update(fd, struct.pack("<I", 0), struct.pack("<Q", 1 << 62))
        else:
            b._elem(b.BPF_MAP_DELETE_ELEM, fd, next(iter(b.map_items(fd, 8 if name == "política" else 4, 4, 1)), b"\0" * 8))
        check(f"{name}: un descriptor de lectura no deja escribir ni borrar", False)
    except OSError as e:
        check(f"{name}: un descriptor de lectura no deja escribir ni borrar", True, e.strerror)
    ks = 4 if name in ("latido", "zonas") else 8
    prog = b.assemble([b.st_dw(10, -8, 0), b.ld_map_fd(1, fd), b.mov_reg(2, 10), b.add_imm(2, -8),
                       b.call(b.HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, "out"), b.st_dw(0, 0, 0),
                       "out", b.mov_imm(0, 0), b.exit_()])
    try:
        pfd, _log = b.prog_load(prog, 0, b"imp_rdonly", prog_type=BPF_PROG_TYPE_SOCKET_FILTER, attach_type=0)
        os.close(pfd)
        check(f"{name}: un programa BPF no escribe a través del descriptor de lectura", False, "el verificador lo aceptó")
    except OSError as e:
        check(f"{name}: un programa BPF no escribe a través del descriptor de lectura", True,
              (str(e).splitlines() or [""])[0][:60])
    os.close(fd)

sets = glob.glob("/sys/fs/bpf/arx-sec-*")
if sets:
    fd = b.obj_get(os.path.join(sets[0], "ids"), b.BPF_F_RDONLY)
    n = len(b.map_items(fd, 4, 4, b.MAX_IDS))
    os.close(fd)
    # los seis del conjunto y los cuatro mapas del backend de ahora (V1: lo negado, la política, las zonas y el latido)
    check(f"«ids» del conjunto: {n} (los {len(b.SEC_MAPS)} del conjunto y los 4 del backend de ahora)",
          n == len(b.SEC_MAPS) + 4)
sys.exit(1 if fails else 0)
