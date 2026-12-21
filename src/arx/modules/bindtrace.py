"""Arx · bindtrace: quién abrió cada puerto, aunque el socket viviera un milisegundo (B93, rc11)

El vigía de puertos (portwatch) ve los oyentes nuevos cada 2 s por sock_diag, que da el puerto, la cuenta y el inodo
del socket, nunca el proceso. El dueño se busca después en /proc/*/fd: si el socket ya se cerró, no hay nadie. Así
llegó al señuelo el B93: «UDP 22800, de root, abrió y cerró antes del barrido, sin dueño» → alto y el puerto bloqueado
una hora. Era el propio Arx (el bind de prueba a todos los puertos de rootcheck). Una puerta trasera que escucha unos
segundos (un «knock» que recibe una orden y se cierra) deja exactamente la misma huella, y tampoco se sabía quién era.

Con el LSM bpf, un programa en `socket_bind` apunta cada bind a un puerto concreto (TCP o UDP, IPv4 o IPv6) en un mapa
LRU por (protocolo, puerto): cuándo (reloj monótono), el proceso, la cuenta, su unidad o sesión (cgroup de 2º nivel) y
su nombre. Nunca niega nada. Lo hace el gate (arx-gate), que ya tiene los programas del kernel; el guardián pregunta
por el socket del gate solo cuando un oyente nuevo y desconocido se quedó sin dueño. Sin LSM bpf (Ubuntu sin
`lsm=…,bpf`) no carga y todo sigue como antes, con la marca de la sonda propia (rootcheck.own_probe / probing).

Coste: una búsqueda y una escritura en un mapa por cada bind() con puerto explícito (los clientes hacen connect()
con puerto 0, que no se apunta).
"""
from __future__ import annotations

import os
import socket
import struct
import time

from arx.i18n import tr
from arx.modules import bpflsm as b

HOOK = "bpf_lsm_socket_bind"
HELPER_PROBE_READ_KERNEL = 113
SOCK_STREAM, SOCK_DGRAM = 1, 2
PROTO = {"tcp": SOCK_STREAM, "udp": SOCK_DGRAM}
MAX_BINDS = 8192
VALUE = 56            # ktime, pid_tgid, uid_gid, cgroup de 2º nivel, familia, comm[16]
FRESH_S = 30.0        # un bind de hace más de esto no explica un oyente que se acaba de ver


def settings(cfg: dict | None) -> dict:
    v = str(((cfg or {}).get("ports") or {}).get("bind_trace", "on")).lower()
    return {"enabled": v not in ("off", "false", "0", "no")}


def offsets(btf: b.BTF) -> dict | None:
    from arx.modules import kbrake
    tid = btf.find(btf.KIND_FUNC, HOOK)
    params = kbrake.func_params(btf, HOOK) or []
    s_type = btf.member("socket", "type")
    if tid is None or s_type is None or "sock" not in params or "address" not in params:
        return None
    return {"hook": tid, "sock": params.index("sock"), "address": params.index("address"), "type": s_type}


def ldx_h(dst: int, src: int, off: int) -> bytes:
    return b.insn(0x69, dst, src, off)


def lsh_imm(dst: int, imm: int) -> bytes:
    return b.insn(0x67, dst, 0, 0, imm)


def or_reg(dst: int, src: int) -> bytes:
    return b.insn(0x4F, dst, src)


def program(off: dict, binds_fd: int) -> bytes:
    """r6 = ctx, r7 = socket y luego la clave, r8 = familia, r9 = 1 TCP / 2 UDP. Siempre devuelve 0 (no niega)."""
    return b.assemble([
        b.mov_reg(6, 1),
        b.ldx_dw(7, 6, 8 * off["sock"]),
        ("jeq_imm", 7, 0, "out"),
        ldx_h(2, 7, off["type"]),                               # sock->type
        b.mov_imm(9, SOCK_STREAM), ("jeq_imm", 2, SOCK_STREAM, "typed"),
        b.mov_imm(9, SOCK_DGRAM), ("jeq_imm", 2, SOCK_DGRAM, "typed"),
        ("ja", "out"),
        "typed",
        b.ldx_dw(3, 6, 8 * off["address"]),
        ("jeq_imm", 3, 0, "out"),
        # la copia del sockaddr ya está en el kernel (move_addr_to_kernel, 128 bytes): leer 8 es seguro
        b.mov_reg(1, 10), b.add_imm(1, -16), b.mov_imm(2, 8), b.call(HELPER_PROBE_READ_KERNEL),
        ("jne_imm", 0, 0, "out"),
        ldx_h(8, 10, -16),                                      # sa_family
        ("jeq_imm", 8, socket.AF_INET, "fam"),
        ("jeq_imm", 8, socket.AF_INET6, "fam"),
        ("ja", "out"),
        "fam",
        ldx_h(7, 10, -14),                                      # el puerto, en orden de red
        ("jeq_imm", 7, 0, "out"),                               # puerto 0: lo elige el kernel (un cliente)
        b.mov_reg(2, 9), lsh_imm(2, 16), or_reg(7, 2),
        b.stx_w(10, 7, -4),
        b.call(b.HELPER_KTIME), b.stx_dw(10, 0, -72),
        b.call(b.HELPER_PID_TGID), b.stx_dw(10, 0, -64),
        b.call(b.HELPER_UID_GID), b.stx_dw(10, 0, -56),
        b.mov_imm(1, 2), b.call(b.HELPER_ANCESTOR_CGROUP), b.stx_dw(10, 0, -48),   # la unidad, o la sesión
        b.stx_dw(10, 8, -40),
        b.mov_reg(1, 10), b.add_imm(1, -32), b.mov_imm(2, 16), b.call(b.HELPER_COMM),
        b.ld_map_fd(1, binds_fd), b.mov_reg(2, 10), b.add_imm(2, -4),
        b.mov_reg(3, 10), b.add_imm(3, -72), b.mov_imm(4, b.BPF_ANY), b.call(b.HELPER_MAP_UPDATE),
        "out",
        b.mov_imm(0, 0),
        b.exit_()])


def key(proto: str, port: int) -> bytes:
    """(tipo << 16) | el puerto tal y como está en memoria (orden de red leído como u16 little-endian)."""
    raw = struct.unpack("<H", struct.pack(">H", int(port) & 0xFFFF))[0]
    return struct.pack("<I", (PROTO[proto] << 16) | raw)


def decode(value: bytes, now_ns: int) -> dict:
    ktime, pid_tgid, ugid, cg2, fam = struct.unpack_from("<QQQQQ", value)
    return {"ago_s": round(max(0, now_ns - ktime) / 1e9, 3), "pid": int(pid_tgid >> 32), "tid": int(pid_tgid & 0xFFFFFFFF),
            "uid": int(ugid & 0xFFFFFFFF), "cg2": int(cg2), "family": "ipv6" if fam == socket.AF_INET6 else "ipv4",
            "comm": value[40:56].split(b"\0", 1)[0].decode("utf-8", "replace")}


class BindTrace:
    """En arx-gate: el programa, su enlace y el mapa. Construirlo puede lanzar BpfError (sin LSM bpf, sin BTF)."""

    def __init__(self, btf_path: str = b.BTF_PATH):
        with open(btf_path, "rb") as f:
            self.off = offsets(b.BTF(f.read()))
        if self.off is None:
            raise b.BpfError(0, tr("this kernel's BTF lacks the socket_bind hook"))
        self.fds: list[int] = []
        try:
            # LRU: un servidor DNS que hace bind a puertos al azar por consulta no la llena, la renueva
            self.binds_fd = b.map_create(4, VALUE, MAX_BINDS, b"arx_binds", 9)
            self.fds.append(self.binds_fd)
            fd, _log = b.prog_load(program(self.off, self.binds_fd), self.off["hook"], b"arx_bind")
            self.fds.append(fd)
            self.fds.append(b.attach(fd))
        except BaseException:
            self.close()
            raise

    def own_fds(self) -> list[int]:
        return list(self.fds)

    def owner(self, proto: str, port: int, now_ns: int | None = None, fresh_s: float = FRESH_S) -> dict | None:
        """Quién hizo el último bind a ese puerto, si fue hace menos de `fresh_s`; None si nadie o si es viejo."""
        if proto not in PROTO or not 0 < int(port) < 65536:
            return None
        try:
            raw = b._elem(b.BPF_MAP_LOOKUP_ELEM, self.binds_fd, key(proto, port), b"\0" * VALUE)
        except (b.BpfError, OSError):
            return None
        if not raw:
            return None
        rec = decode(raw[:VALUE], time.monotonic_ns() if now_ns is None else now_ns)
        return rec if rec["ago_s"] <= fresh_s else None

    def close(self) -> None:
        for fd in reversed(self.fds):
            try:
                os.close(fd)
            except OSError:
                pass
        self.fds = []


def describe(rec: dict, proc: str = "/proc") -> dict:
    """Completa lo apuntado con lo que se pueda leer ahora: el programa si el proceso sigue vivo, la unidad o la sesión
    por el cgroup de 2º nivel."""
    from arx.modules import modguard
    out = dict(rec)
    out["alive"] = False
    try:
        with open(f"{proc}/{rec['pid']}/comm", encoding="utf-8", errors="replace", newline="\n") as f:
            same = f.read(64).strip() == rec.get("comm")
        if same:      # el mismo nombre: el mismo proceso, no otro que heredó el pid
            out["exe"] = os.readlink(f"{proc}/{rec['pid']}/exe")
            out["alive"] = True
    except OSError:
        pass
    unit = modguard.unit_of(rec.get("cg2") or 0)
    if unit:
        out["unit"] = unit
    else:
        su = modguard.session_uid(rec.get("cg2") or 0)
        if su is not None:
            out["session_uid"] = su
    return out
