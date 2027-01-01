"""Arx · bpflsm — el bloqueo previo dentro del núcleo (W5, eBPF-LSM, EXPERIMENTAL, 0.1.0)

El gate de fanotify (gate.py) para ANTES de correr lo que un servicio intenta ejecutar desde un sitio escribible, pero
cada decisión pasa por un proceso, con su plazo de 100 ms. Este backend toma la
regla principal (un SERVICIO vigilado que ejecuta un fichero de un tmpfs: /dev/shm, /tmp en tmpfs, /run/user…) y la
decide el propio núcleo, en el gancho LSM `bprm_check_security`, sin ida y vuelta: nada espera a Arx.

Cómo, sin libbpf ni clang (solo ctypes):
  · BTF del núcleo (/sys/kernel/btf/vmlinux): un parser mínimo da el id del gancho y los desplazamientos de
    `linux_binprm.file`, `file.f_inode`, `inode.i_sb`, `inode.i_ino` y `super_block.s_magic` de ESTE núcleo;
  · el programa (~35 instrucciones, ensambladas aquí): si el fichero está en un tmpfs y el cgroup de quien ejecuta
    está en el mapa `protect`, cuenta en `denied` (por cgroup: veces e inodo) y en `denied_by` (por cgroup y cuenta:
    además, de quién es el fichero) y devuelve -EPERM; si no, 0. El
    verificador del núcleo comprueba cada carga contra los tipos de BTF;
  · se carga y se engancha con bpf(2) (BPF_PROG_LOAD de tipo LSM y BPF_RAW_TRACEPOINT_OPEN). El enlace vive mientras
    viva el descriptor de `arx-gate`: si el proceso muere, el núcleo lo suelta y todo queda ABIERTO (sin pin en bpffs).

Solo si: el gate está en «prevent» (con --enforce), `gate.backend = bpf-lsm`, el LSM `bpf` está activo
(/sys/kernel/security/lsm; Ubuntu, Debian y RHEL lo traen compilado, pero hay que añadir `lsm=…,bpf` al arranque) y
hay BTF. Si algo falla, sigue el gate de fanotify como siempre. Limitaciones (por eso es experimental): solo tmpfs
(/tmp o /var/tmp en el disco siguen con fanotify), solo servicios (los contenedores, con fanotify); un servicio con
permisos propios (`arx gate allow --unit`) se deja a fanotify, y con permisos globales (por ruta o hash, sin
servicio) este backend no se activa: no puede casar rutas en el núcleo.
"""
from __future__ import annotations

import array
import contextlib
import contextvars
import ctypes
import errno
import os
import platform
import re
import stat
import secrets
import struct
import threading
import time

from arx import cgroupfs
from arx.i18n import tr

LSM_LIST = "/sys/kernel/security/lsm"
BTF_PATH = "/sys/kernel/btf/vmlinux"
CGROUP_ROOT = "/sys/fs/cgroup"
HOOK = "bpf_lsm_bprm_check_security"
TMPFS_MAGIC = 0x01021994
BTRFS_MAGIC = 0x9123683E
EPERM = 1

# bpf(2)
SYS_BPF = {"x86_64": 321, "aarch64": 280, "arm64": 280, "riscv64": 280, "ppc64le": 361, "s390x": 351}
BPF_MAP_CREATE, BPF_MAP_LOOKUP_ELEM, BPF_MAP_UPDATE_ELEM, BPF_MAP_DELETE_ELEM, BPF_MAP_GET_NEXT_KEY = 0, 1, 2, 3, 4
BPF_PROG_LOAD, BPF_RAW_TRACEPOINT_OPEN = 5, 17
BPF_PROG_ATTACH, BPF_PROG_DETACH, BPF_PROG_QUERY, BPF_LINK_CREATE = 8, 9, 16, 28
BPF_CGROUP_SYSCTL = 18     # el attach_type de los programas de sysctl de un cgroup (sysctlguard)
BPF_MAP_TYPE_HASH = 1
BPF_MAP_TYPE_ARRAY = 2
BPF_MAP_TYPE_INODE_STORAGE = 28
BPF_MAP_TYPE_TASK_STORAGE = 29
BPF_PROG_TYPE_LSM = 29
BPF_PROG_TYPE_TRACING, BPF_TRACE_FENTRY, BPF_TRACE_FEXIT, BPF_MODIFY_RETURN = 26, 24, 25, 26
BPF_LSM_MAC = 27
BPF_ANY, BPF_NOEXIST = 0, 1
BPF_PSEUDO_MAP_FD, BPF_PSEUDO_FUNC = 1, 4
HELPER_MAP_LOOKUP, HELPER_MAP_UPDATE, HELPER_CGROUP_ID, HELPER_ANCESTOR_CGROUP = 1, 2, 80, 123
HELPER_MAP_DELETE = 3
HELPER_KTIME, HELPER_PID_TGID, HELPER_UID_GID, HELPER_COMM = 5, 14, 15, 16
HELPER_PROBE_READ_KERNEL_STR = 115
HELPER_CURRENT_TASK_BTF = 158
HELPER_FOR_EACH_MAP_ELEM = 164
UNIT_LEVELS = (2, 3)      # system.slice/x.service, arx.slice/arx.service (nivel 2) o system.slice/y.slice/x.service (3)
MAX_PROTECT = 4096
MAX_DENIED = 4096
MAX_ZONES = 256
LOG_SIZE = 4 << 20        # lo que se le deja al verificador para decir por qué no
BPF_LOG_STATS = 4         # en su registro, solo el motivo y lo que le costó
# 0.1.2 (gatepin): fijado en el conjunto protegido, el programa del gate mantiene la protección mientras el gate vuelve;
# niega cuando el último latido del gate es más reciente que esto
GATE_GRACE_S = 300
GATE_GRACE_NS = GATE_GRACE_S * 1_000_000_000
# Solo el enlace tiene ruta: mantiene vivo el programa y sus mapas. A lo negado llega el gate siguiente desde el enlace
# (programa → mapas, por id); el conjunto solo da un descriptor de ese mapa al gate o al guardián registrados (o, para
# leer, con el conjunto vacante). La política y el latido, por id, solo Arx (modguard)
GATE_PINS = ("g_link",)
BY_MAP = b"arx_denied_by"  # lo negado, por (cgroup, cuenta). El de un gate anterior a la 0.1.2 no lo tiene: no se sabe la cuenta
GATE_DENIED = ("g_denied", "g_denied_by")
KEPT_MAPS = "k_m_"         # los de kept.py: los pone y los quita quien los tiene
EARLY_CUSTODY = "/sys/fs/bpf/arx-early-custody"        # what custodyboot closes, until the gate takes it into its set
CUSTODY_PIN, CUSTODY_MAPS = "cu_", "cu_m_"      # lo de custodybook.py: sigue aunque su conjunto se descarte
KEPT_IDS = ("intents",)    # mapas fijados fuera del conjunto que siguen en «ids» de un gate a otro (keep_pinned)
IDS_ANY_FD = 2             # valor en «ids»: ningún descriptor (ni para leer) a quien no esté registrado


# ── BTF ──────────────────────────────────────────────────────────────────────
class _Types:
    """Los tipos de un BTF, por su id: (nombre, clase, vlen, tamaño o tipo, dónde empieza lo suyo, kflag). Un núcleo tiene
    más de cien mil: de cada uno se guarda solo dónde está y se lee al pedirlo."""
    __slots__ = ("data", "at")
    _HEAD = struct.Struct("<III").unpack_from

    def __init__(self, data: bytes, at: array.array):
        self.data, self.at = data, at          # at[0]: el tipo 0 (void), que no está en los datos

    def __len__(self) -> int:
        return len(self.at)

    def _one(self, pos: int) -> tuple[int, int, int, int, int, int]:
        if not pos:
            return (0, 0, 0, 0, 0, 0)
        name_off, info, size_type = self._HEAD(self.data, pos)
        return (name_off, (info >> 24) & 0x1F, info & 0xFFFF, size_type, pos + 12, (info >> 31) & 1)

    def __getitem__(self, i):
        got = self.at[i]
        return [self._one(pos) for pos in got] if isinstance(i, slice) else self._one(got)

    def __iter__(self):
        return map(self._one, self.at)


class BTF:
    """Lo justo de BTF: tipos por id, nombres, miembros de struct/union (también dentro de los anónimos) y funciones."""
    KIND_STRUCT, KIND_UNION, KIND_FUNC = 4, 5, 12
    _EXTRA = {1: lambda v: 4, 2: lambda v: 0, 3: lambda v: 12, 4: lambda v: 12 * v, 5: lambda v: 12 * v,
              6: lambda v: 8 * v, 7: lambda v: 0, 8: lambda v: 0, 9: lambda v: 0, 10: lambda v: 0, 11: lambda v: 0,
              12: lambda v: 0, 13: lambda v: 8 * v, 14: lambda v: 4, 15: lambda v: 12 * v, 16: lambda v: 0,
              17: lambda v: 4, 18: lambda v: 0, 19: lambda v: 12 * v}

    def __init__(self, data: bytes, str_base: int = 0, type_base: int = 0, base_strs: bytes | None = None):
        """`str_base` y `type_base`: en el BTF de un módulo (dividido), dónde acaban los nombres y los tipos del núcleo
        (los suyos siguen a esos). `base_strs`: los nombres del núcleo, que el módulo reutiliza (un miembro «root» o
        «vfs_inode» lleva el nombre que ya estaba en vmlinux)."""
        self.str_base, self.type_base = int(str_base), max(0, int(type_base) - 1)
        self.base_strs = base_strs
        if len(data) < 24:
            raise ValueError("not BTF")
        magic, _ver, _flags, hdr_len, type_off, type_len, str_off, str_len = struct.unpack_from("<HBBIIIII", data, 0)
        if magic != 0xEB9F:
            raise ValueError("not BTF")
        self.data = data
        start = hdr_len + type_off
        self.strs = data[hdr_len + str_off:hdr_len + str_off + str_len]
        head, extra = _Types._HEAD, self._EXTRA
        at, names = array.array("I", (0,)), array.array("I", (0,))
        pos, end = start, start + type_len
        while pos < end:
            name_off, info, _size_type = head(data, pos)
            kind = (info >> 24) & 0x1F
            if kind not in extra:
                raise ValueError(f"unknown BTF kind {kind}")
            at.append(pos)
            names.append(name_off)
            pos += 12 + extra[kind](info & 0xFFFF)
        self.types = _Types(data, at)
        self._names = names.tobytes()          # el nombre de cada tipo, seguidos: se busca en ellos sin recorrerlos
        self._found: dict[tuple[int, str], int | None] = {}

    def name(self, off: int) -> str:
        strs = self.strs
        if self.str_base:
            if off < self.str_base:
                if self.base_strs is None:
                    return ""
                strs = self.base_strs    # un nombre que ya tenía el núcleo
            else:
                off -= self.str_base
        end = strs.find(b"\0", off)
        return strs[off:end if end >= 0 else None].decode("ascii", "replace")

    def find(self, kind: int, name: str) -> int | None:
        """El id de un tipo por su nombre. El de un gancho (`bpf_lsm_X`), el de la función donde Arx pone ahí sus programas
        en este núcleo (hookmode)."""
        if kind == self.KIND_FUNC and name.startswith("bpf_lsm_"):
            from arx.modules import hookmode
            return hookmode.resolve(self, name)
        return self.lookup(kind, name)

    def lookup(self, kind: int, name: str) -> int | None:
        """El id del tipo que se llama así, tal cual."""
        if (kind, name) not in self._found:
            self._found[kind, name] = self._find(kind, name)
            if kind == self.KIND_FUNC:
                from arx.modules import hookargs
                hookargs.learn(self, self._found[kind, name])
        return self._found[kind, name]

    def _find(self, kind: int, name: str) -> int | None:
        """El primero de los tipos de esa clase que se llaman así."""
        if kind not in (self.KIND_STRUCT, self.KIND_UNION, self.KIND_FUNC) or not name or not name.isascii():
            return None
        whole, tails = [], set()               # dónde está ese nombre: entero, o al final de otro más largo
        for strs, base in ((self.base_strs or b"", 0), (self.strs, self.str_base)):
            text, pos = name.encode("ascii") + b"\0", -1
            while (pos := strs.find(text, pos + 1)) >= 0:
                if pos and strs[pos - 1]:
                    tails.add(base + pos)
                elif base + pos:
                    whole.append(base + pos)
        got = [tid for off in whole if (tid := self._named(kind, off)) is not None]
        if not got and tails:
            got = [tid for tid, off in enumerate(memoryview(self._names).cast("I"))
                   if off in tails and self.types[tid][1] == kind]
        return min(got, default=None)

    def _named(self, kind: int, off: int) -> int | None:
        want, pos = struct.pack("=I", off), -1
        while (pos := self._names.find(want, pos + 1)) >= 0:
            if pos % 4 == 0 and self.types[pos // 4][1] == kind:
                return pos // 4
        return None

    def member(self, struct_name: str, field: str) -> int | None:
        """Desplazamiento en BYTES de un campo de un struct (entra en los struct y union anónimos)."""
        tid = self.find(self.KIND_STRUCT, struct_name)
        return None if tid is None else self._member_in(tid, field, 0, 0)

    def bit(self, struct_name: str, field: str) -> int | None:
        """El bit en que está un campo de UN bit de un struct, contado desde su principio (little-endian: byte * 8 + bit)."""
        tid = self.find(self.KIND_STRUCT, struct_name)
        return None if tid is None else self._member_in(tid, field, 0, 0, bit=True)

    def size(self, name: str) -> int | None:
        """Lo que ocupa, en bytes, un struct o un union."""
        tid = self.find(self.KIND_STRUCT, name) or self.find(self.KIND_UNION, name)
        return self.types[tid][3] if tid else None

    def _member_in(self, tid: int, field: str, base_bits: int, depth: int, bit: bool = False) -> int | None:
        if depth > 6:
            return None
        _n, kind, vlen, _s, at, kflag = self.types[tid]
        if kind not in (self.KIND_STRUCT, self.KIND_UNION):
            return None
        for i in range(vlen):
            m_name, m_type, m_off = struct.unpack_from("<III", self.data, at + 12 * i)
            bits = base_bits + ((m_off & 0xFFFFFF) if kflag else m_off)
            if m_name and self.name(m_name) == field:
                if bit:
                    return bits if kflag and m_off >> 24 == 1 else None
                return bits // 8 if bits % 8 == 0 else None
            if not m_name:
                inner = self._resolve(m_type)
                got = self._member_in(inner, field, bits, depth + 1, bit) if inner else None
                if got is not None:
                    return got
        return None

    def _resolve(self, tid: int) -> int | None:
        for _ in range(10):
            if self.type_base:
                tid = tid - self.type_base if tid > self.type_base else 0   # un tipo del núcleo: no se recorre
            if tid <= 0 or tid >= len(self.types):
                return None
            _n, kind, _v, size_type, _a, _f = self.types[tid]
            if kind in (self.KIND_STRUCT, self.KIND_UNION):
                return tid
            if kind in (8, 9, 10, 11, 18):      # typedef, volatile, const, restrict, type_tag
                tid = size_type
                continue
            return None
        return None


_BTF = BTF
BTF_KEEP_S = 30.0          # cuánto se guarda sin que nadie lo pida
_kernel_btf: dict = {"key": None, "btf": None, "at": 0.0}
_kernel_btf_lock = threading.Lock()


def mntns_inum(btf: BTF) -> int | None:
    """Where the number of a mount namespace is, inside `struct mnt_namespace`."""
    ns, inum = btf.member("mnt_namespace", "ns"), btf.member("ns_common", "inum")
    return None if ns is None or inum is None else ns + inum


def kernel_btf(path: str | None = None) -> BTF:
    """El BTF de ese fichero (el del núcleo, si no se dice otro). Al arrancar lo piden casi a la vez una treintena de
    programas, en varios hilos: se lee una vez y se comparte. Quien da vueltas lo suelta con `rest_btf`."""
    path = path or BTF_PATH
    with open(path, "rb") as f:
        if BTF is not _BTF:
            return BTF(f.read())
        st = os.fstat(f.fileno())
        key = (path, st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)
        with _kernel_btf_lock:
            btf = _kernel_btf["btf"] if _kernel_btf["key"] == key else None
            if btf is None:
                _kernel_btf.update(key=None, btf=None)     # el de antes se suelta antes de leer otro
                btf = BTF(f.read())
            _kernel_btf.update(key=key, btf=btf, at=time.monotonic())
        return btf


def rest_btf(now: float | None = None) -> bool:
    """Suelta el BTF del núcleo (unos 10 MB) si hace BTF_KEEP_S que nadie lo pide. True si lo soltó."""
    now = time.monotonic() if now is None else now
    if _kernel_btf["btf"] is None or now - _kernel_btf["at"] < BTF_KEEP_S:
        return False
    with _kernel_btf_lock:
        if now - _kernel_btf["at"] < BTF_KEEP_S:
            return False
        _kernel_btf.update(key=None, btf=None)
    return True


def offsets(btf: BTF) -> dict | None:
    """Lo que el programa necesita de ESTE núcleo, o None si algo falta. Además, si están, lo de subir por los
    directorios hasta la raíz de una zona que no es un sistema de ficheros propio (`walk`: /tmp y /var/tmp en la raíz) y,
    para distinguir sus subvolúmenes en btrfs, lo de btrfs_inode (`btrfs`)."""
    out = {"hook": btf.find(BTF.KIND_FUNC, HOOK),
           "file": btf.member("linux_binprm", "file"), "f_inode": btf.member("file", "f_inode"),
           "i_sb": btf.member("inode", "i_sb"), "i_ino": btf.member("inode", "i_ino"), "i_uid": btf.member("inode", "i_uid"),
           "s_magic": btf.member("super_block", "s_magic"), "s_dev": btf.member("super_block", "s_dev")}
    if not all(v is not None for v in out.values()):
        return None
    walk = {"f_path": btf.member("file", "f_path"), "path_dentry": btf.member("path", "dentry"),
            "d_parent": btf.member("dentry", "d_parent"), "d_inode": btf.member("dentry", "d_inode")}
    out["walk"] = walk if all(v is not None for v in walk.values()) else None
    out["btrfs"] = None
    if out["walk"] is not None and getattr(btf, "data", None):
        from arx.modules import kshield
        bt = kshield.btrfs_offsets(btf)
        out["btrfs"] = bt if kshield._vt_subvol_ready(bt) else None
    return out


# ── ensamblador (el subconjunto que usa el programa) ─────────────────────────
def insn(code: int, dst: int = 0, src: int = 0, off: int = 0, imm: int = 0) -> bytes:
    return struct.pack("<BBhi", code, (src << 4) | dst, off, imm)


def mov_imm(dst, imm):
    return insn(0xB7, dst, 0, 0, imm)


def mov_reg(dst, src):
    return insn(0xBF, dst, src)


def add_imm(dst, imm):
    return insn(0x07, dst, 0, 0, imm)


def add_reg(dst, src):
    return insn(0x0F, dst, src)


def ldx_dw(dst, src, off):
    return insn(0x79, dst, src, off)


def ldx_w(dst, src, off):
    return insn(0x61, dst, src, off)


def stx_w(dst, src, off):
    return insn(0x63, dst, src, off)


def stx_dw(dst, src, off):
    return insn(0x7B, dst, src, off)


def st_dw(dst, off, imm):
    return insn(0x7A, dst, 0, off, imm)


def atomic_add_dw(dst, src, off):
    return insn(0xDB, dst, src, off, 0)


def lsh_imm(dst, imm):
    return insn(0x67, dst, 0, 0, imm)


def or_reg(dst, src):
    return insn(0x4F, dst, src)


def sub_reg(dst, src):
    return insn(0x1F, dst, src)


def lsh_reg(dst, src):
    return insn(0x6F, dst, src)


def rsh_imm(dst, imm):
    return insn(0x77, dst, 0, 0, imm)


def and_imm(dst, imm):
    return insn(0x57, dst, 0, 0, imm)


def and_reg(dst, src):
    return insn(0x5F, dst, src)


def ld_imm64(dst, value):
    return insn(0x18, dst, 0, 0, _s32(value & 0xFFFFFFFF)) + insn(0, 0, 0, 0, _s32(value >> 32))


def div_imm(dst, imm):
    return insn(0x37, dst, 0, 0, imm)


def st_w(dst, off, imm):
    return insn(0x62, dst, 0, off, imm)


def call(helper):
    return insn(0x85, 0, 0, 0, helper)


def exit_():
    return insn(0x95)


def ld_map_fd(dst, fd):
    return insn(0x18, dst, BPF_PSEUDO_MAP_FD, 0, fd) + insn(0, 0, 0, 0, 0)


def for_each(map_fd: int, func: str) -> list:
    """bpf_for_each_map_elem (Linux 5.13+): llama a la función `func` con cada elemento de ese mapa hasta que devuelve 1. En
    ella r2 apunta a la clave y r4 es la pila de quien la llama. El verificador comprueba la función una vez, y no una por
    vuelta como con un bucle. Usa r0-r5."""
    return [ld_map_fd(1, map_fd), ("func", 2, func), mov_reg(3, 10), mov_imm(4, 0), call(HELPER_FOR_EACH_MAP_ELEM)]


def _placed(parts: list) -> list:
    """Las funciones (("sub", partes), donde estén) van detrás del programa, cada una seguida."""
    main = [p for p in parts if not (isinstance(p, tuple) and p[0] == "sub")]
    return main + [i for p in parts if isinstance(p, tuple) and p[0] == "sub" for i in p[1]]


def functions(insns: bytes) -> list[int]:
    """Dónde empieza cada función del programa: él mismo y las que se pasan a un ayudante."""
    starts = {0}
    for at in range(0, len(insns), 8):
        if insns[at] == 0x18 and insns[at + 1] >> 4 == BPF_PSEUDO_FUNC:
            starts.add(at // 8 + 1 + struct.unpack_from("<i", insns, at + 4)[0])
    return sorted(starts)


def function_btf(n: int) -> bytes:
    """El BTF de `n` funciones estáticas que devuelven un int (tipos 3 a 2 + n): lo pide el núcleo para aceptar una."""
    names = b"\0int\0" + b"".join(b"f%d\0" % i for i in range(n))
    types = struct.pack("<IIII", 1, 1 << 24, 4, 1 << 24 | 32) + struct.pack("<III", 0, 13 << 24, 1)
    for i in range(n):
        types += struct.pack("<III", names.index(b"\0f%d\0" % i) + 1, 12 << 24, 2)
    return struct.pack("<HBBIIIII", 0xEB9F, 1, 0, 24, 0, len(types), len(types), len(names)) + types + names


def assemble(parts: list) -> bytes:
    """Instrucciones (bytes), etiquetas (str), saltos a etiqueta: ("ja", etq), ("jne_imm"|"jeq_imm", reg, imm, etq); la
    dirección de una función, ("func", reg, etq), y su cuerpo, ("sub", partes)."""
    parts = _placed(parts)
    labels, pos = {}, 0
    for part in parts:
        if isinstance(part, str):
            if part in labels:   # 0.1.2 · lim-kernel: una etiqueta repetida dejaba código inalcanzable sin decir dónde
                raise ValueError(f"duplicate BPF label: {part}")
            labels[part] = pos
        else:
            pos += (2 if part[0] == "func" else 1) if isinstance(part, tuple) else len(part) // 8
    out, pos = bytearray(), 0
    for part in parts:
        if isinstance(part, str):
            continue
        if isinstance(part, tuple):
            rel = labels[part[-1]] - pos - 1
            if part[0] == "func":
                out += insn(0x18, part[1], BPF_PSEUDO_FUNC, 0, rel) + insn(0, 0, 0, 0, 0)
                pos += 2
                continue
            # 0.1.2 · lim-kernel: jeq32/jne32 (BPF_JMP32, Linux 5.1+) comparan los 32 bits de abajo: un s_magic con el
            # bit alto puesto (ramfs, hugetlbfs) en un imm de 32 bits se extendería con signo y no casaría nunca
            code = {"ja": 0x05, "jne_imm": 0x55, "jeq_imm": 0x15, "jeq_reg": 0x1D, "jgt_reg": 0x2D,
                    "jne_reg": 0x5D, "jgt_imm": 0x25, "jeq32_imm": 0x16, "jne32_imm": 0x56, "jset_imm": 0x45,
                    "jge_reg": 0x3D, "jsle32_imm": 0xD6, "jne32_reg": 0x5E}[part[0]]
            if part[0] == "ja":
                out += insn(code, 0, 0, rel)
            elif part[0].endswith("_reg"):
                out += insn(code, part[1], part[2], rel)
            else:   # un imm de 32 bits sin signo (0x858458f6) va con su patrón de bits
                imm = part[2] - (1 << 32) if 0x7FFFFFFF < part[2] <= 0xFFFFFFFF else part[2]
                out += insn(code, part[1], 0, rel, imm)
            pos += 1
            continue
        out += part
        pos += len(part) // 8
    return bytes(out)


def _s32(v: int) -> int:
    """Los 32 bits de un inmediato, con su patrón (insn los empaqueta con signo)."""
    return v - (1 << 32) if v > 0x7FFFFFFF else v


def _beat_ok(hb_fd: int | None) -> list:
    """0.1.2 (gatepin): se niega cuando el gate latió hace menos de GATE_GRACE_S. Fijado, el programa sigue
    enganchado aunque el gate muera, y mantiene la protección mientras el gate vuelve.
    Usa r0-r3 y r9 (el programa no la usa)."""
    if hb_fd is None:
        return []
    return [st_w(10, -36, 0), ld_map_fd(1, hb_fd), mov_reg(2, 10), add_imm(2, -36), call(HELPER_MAP_LOOKUP),
            ("jeq_imm", 0, 0, "allow"),
            ldx_dw(9, 0, 0), call(HELPER_KTIME), insn(0x1F, 0, 9),        # r0 = ahora − latido (r9 sobrevive)
            insn(0x18, 2, 0, 0, _s32(GATE_GRACE_NS & 0xFFFFFFFF)), insn(0, 0, 0, 0, _s32(GATE_GRACE_NS >> 32)),
            ("jgt_reg", 0, 2, "allow")]


def _denied_by(off: dict, by_fd: int | None) -> list:
    """Cuenta lo negado por (cgroup, cuenta que ejecuta): {veces, inodo, dueño del fichero}. r6 = ctx; r7 = inodo; la clave
    del cgroup, en [r10-8]. Gasta r0-r5, r9 y [r10-80, r10-40)."""
    if by_fd is None:
        return []
    return [ldx_dw(2, 6, 0), ldx_dw(2, 2, off["file"]), ("jeq_imm", 2, 0, "deny"),
            ldx_dw(2, 2, off["f_inode"]), ("jeq_imm", 2, 0, "deny"),
            ldx_w(9, 2, off["i_uid"]),
            ldx_dw(1, 10, -8), stx_dw(10, 1, -56),
            call(HELPER_UID_GID),
            stx_w(10, 0, -48), st_w(10, -44, 0),   # la cuenta (el uid real) son los 32 bits de abajo
            ld_map_fd(1, by_fd), mov_reg(2, 10), add_imm(2, -56), call(HELPER_MAP_LOOKUP),
            ("jeq_imm", 0, 0, "new_by"),
            mov_imm(1, 1), atomic_add_dw(0, 1, 0), stx_dw(0, 7, 8), stx_dw(0, 9, 16),
            ("ja", "deny"),
            "new_by",
            st_dw(10, -80, 1), stx_dw(10, 7, -72), stx_dw(10, 9, -64),
            ld_map_fd(1, by_fd), mov_reg(2, 10), add_imm(2, -56), mov_reg(3, 10), add_imm(3, -80),
            mov_imm(4, BPF_ANY), call(HELPER_MAP_UPDATE)]


ZONE_DEPTH = 32           # desenrollado (sin bucles acotados): los directorios que se suben buscando la raíz de una zona
ZONE_LOOP_DEPTH = 1024    # con un bucle acotado: más de los que caben en una ruta normal (PATH_MAX); más, dentro y aviso
ZONE_LOOP_LEAST = 128     # el bucle más corto que se pide antes de desenrollarlo
JMP_SEQ = 8192            # los saltos por decidir que el verificador guarda a la vez, como mucho (Linux 5.3+)
ZONE_ROOTS_MAX = 64
ZONE_DEEP_MAX = 1024
ZONE_TMPFS, ZONE_ROOTS = 1, 2   # el valor de `zones`: un tmpfs entero, o un disco con raíces de zona (zroots)


def _zone_level(off: dict, zroots_fd: int) -> list:
    """Un nivel de la subida: r7 = el dentry. Su (ino, s_dev | subvolumen << 32) en zroots: a «zone»; si no, sigue debajo.
    El subvolumen es btrfs_inode.root->anon_dev, leído con probe_read_kernel (que admite cualquier dirección) y pasado por
    r8, que lo deja en 0 si el disco no es btrfs. La pila: [-56, -40) la clave; -88 lo del subvolumen.

    Ningún salto de un nivel sigue subiendo: o acaba, o es el camino de abajo. Uno que siguiera por su lado obligaría al
    verificador a recorrer otra vez lo que queda del bucle por cada nivel, y si eso le cabe o no dependería de detalles de
    cada núcleo (_zone_walk)."""
    bt = off.get("btrfs")
    out = [ldx_dw(1, 7, off["walk"]["d_inode"]), ("jeq_imm", 1, 0, "zone"),    # (una carpeta siempre lo tiene)
           ldx_dw(2, 1, off["i_ino"]), stx_dw(10, 2, -56)]
    if bt is not None:
        out += [mov_reg(3, 1), add_imm(3, bt["btrfs_root"] - bt["btrfs_vfs_inode"]),
                st_dw(10, -88, 0), mov_reg(1, 10), add_imm(1, -88), mov_imm(2, 8), call(HELPER_PROBE_READ_KERNEL),
                ldx_dw(3, 10, -88), and_reg(3, 8), add_imm(3, bt["btrfs_anon_dev"]),
                st_dw(10, -88, 0), mov_reg(1, 10), add_imm(1, -88), mov_imm(2, 4), call(HELPER_PROBE_READ_KERNEL),
                ldx_w(1, 10, -88), and_reg(1, 8), stx_w(10, 1, -44)]
    return out + [ld_map_fd(1, zroots_fd), mov_reg(2, 10), add_imm(2, -56), call(HELPER_MAP_LOOKUP),
                  ("jne_imm", 0, 0, "zone")]


def zone_depths(off: dict) -> list[int]:
    """Los niveles del bucle que se piden al núcleo, del más hondo al más corto. El verificador recorre el bucle entero
    y guarda un salto por decidir por cada condición de cada nivel, JMP_SEQ como mucho."""
    each = 2 + sum(1 for x in _zone_level(off, 0) if isinstance(x, tuple))
    out, depth = [], ZONE_LOOP_DEPTH
    while depth >= ZONE_LOOP_LEAST:
        if depth * each < JMP_SEQ - 64:        # (64: lo de antes del bucle)
            out.append(depth)
        depth //= 2
    return out


def _zone_walk(off: dict, zroots_fd: int, zdeep_fd: int | None = None, loop: int = ZONE_LOOP_DEPTH) -> list:
    """bprm->file en un disco con raíces de zona: sube por d_parent desde su dentry buscando la raíz de una zona
    (_zone_level). La halla: a «zone». Llega a la raíz del sistema de ficheros: «allow». Con `loop`, un bucle acotado
    (Linux 5.3+) de esos niveles (zone_depths); con 0, desenrollado, ZONE_DEPTH.
    Más hondo que el límite: dentro («zone»), y su inodo y su disco quedan en zdeep para el aviso.

    El disco es el mismo en toda la subida (el de la clave, -32), y si es btrfs también: r8 = todo unos si lo es, 0 si no,
    sin un salto (con dos entradas, el verificador recorrería el bucle dos veces)."""
    w = off["walk"]
    out = [ldx_dw(2, 6, 0), ldx_dw(2, 2, off["file"]), ("jeq_imm", 2, 0, "allow"),
           ldx_dw(7, 2, w["f_path"] + w["path_dentry"]), ("jeq_imm", 7, 0, "allow"),
           ldx_w(1, 10, -32), stx_dw(10, 1, -48)]
    if off.get("btrfs") is not None:
        out += [ldx_dw(1, 10, -64), ld_imm64(2, BTRFS_MAGIC), sub_reg(1, 2),      # 0 si es btrfs
                mov_imm(8, 0), sub_reg(8, 1), or_reg(8, 1), rsh_imm(8, 63), add_imm(8, -1)]
    up = [ldx_dw(2, 7, w["d_parent"]), ("jeq_reg", 2, 7, "allow"), ("jeq_imm", 2, 0, "allow"), mov_reg(7, 2)]
    if loop:
        out += [mov_imm(9, 0),
                "zw_loop", *_zone_level(off, zroots_fd), *up,
                add_imm(9, 1), ("jgt_imm", 9, loop - 1, "zw_deep"), ("ja", "zw_loop")]
    else:
        out += [*_zone_level(off, zroots_fd), *up] * ZONE_DEPTH
    out += ["zw_deep"]
    if zdeep_fd is not None:   # zdeep[inodo del fichero] = {s_dev | uid << 32, veces}
        out += [ld_map_fd(1, zdeep_fd), mov_reg(2, 10), add_imm(2, -72), call(HELPER_MAP_LOOKUP),
                ("jeq_imm", 0, 0, "zw_dnew"), mov_imm(1, 1), atomic_add_dw(0, 1, 8), ("ja", "zone"),
                "zw_dnew", call(HELPER_UID_GID), stx_w(10, 0, -100), ldx_w(1, 10, -32), stx_w(10, 1, -104),
                st_dw(10, -96, 1),
                ld_map_fd(1, zdeep_fd), mov_reg(2, 10), add_imm(2, -72), mov_reg(3, 10), add_imm(3, -104),
                mov_imm(4, BPF_ANY), call(HELPER_MAP_UPDATE)]
    return out + [("ja", "zone")]


def program(off: dict, protect_fd: int, denied_fd: int, zones_fd: int, hb_fd: int | None = None,
            zroots_fd: int | None = None, zdeep_fd: int | None = None,
            loop: int = ZONE_LOOP_DEPTH, by_fd: int | None = None) -> bytes:
    """El programa LSM. r6 = ctx; r7 = inodo; r8 = cgroup de la UNIDAD de quien ejecuta.

    Solo los tmpfs que vigila el gate (los de escritura para todos: su s_dev en el mapa `zones`): un memfd vive en el
    montaje interno de shmem (runc se re-ejecuta desde uno) y /run es de root; ni uno ni otro se tocan aquí.

    El cgroup que cuenta es el de la unidad (su ancestro de nivel 2, o 3 dentro de un slice), no el exacto del hilo:
    un servicio con subárbol delegado podía mover el hilo que ejecuta a un sub-cgroup (threaded, profundo o recién
    creado) que el mapa no tenía (revisión de seguridad de la fase 6). Moverse dentro de su subárbol no cambia el
    ancestro.

    Con `zroots_fd` (y lo de `walk` en off): las zonas que no son un sistema de ficheros propio (/tmp y /var/tmp en la
    raíz, los directorios que añadiste) por su raíz, subiendo por los directorios (_zone_walk): sin marcas por
    directorio, sin tope y sin la carrera de un directorio recién creado."""
    walk = zroots_fd is not None and off.get("walk") is not None
    return assemble([
        mov_reg(6, 1),
        ldx_dw(2, 6, 0),                       # bprm (primer argumento del gancho)
        ldx_dw(2, 2, off["file"]),             # bprm->file
        ("jeq_imm", 2, 0, "allow"),            # (lo que el verificador puede dar por nulo, mirado: test_0112_bpf_nulos)
        ldx_dw(2, 2, off["f_inode"]),          # file->f_inode
        ("jeq_imm", 2, 0, "allow"),
        ldx_dw(7, 2, off["i_ino"]),            # inode->i_ino (para decir qué fichero)
        stx_dw(10, 7, -72),
        ldx_dw(2, 2, off["i_sb"]),             # inode->i_sb
        ldx_dw(3, 2, off["s_magic"]),          # sb->s_magic
        stx_dw(10, 3, -64),
        ldx_w(3, 2, off["s_dev"]),             # sb->s_dev (dev_t del núcleo)
        stx_w(10, 3, -32),
        ld_map_fd(1, zones_fd),
        mov_reg(2, 10), add_imm(2, -32),
        call(HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "allow"),            # un disco que el gate no vigila
        ldx_w(1, 0, 0),
        ldx_dw(3, 10, -64),
        ("jne_imm", 1, ZONE_TMPFS, "z_roots"),
        ("jne_imm", 3, TMPFS_MAGIC, "allow"),  # un tmpfs entero
        ("ja", "zone"),
        "z_roots",
        *(_zone_walk(off, zroots_fd, zdeep_fd, loop) if walk else [("ja", "allow")]),   # ZONE_ROOTS
        "zone",
        ldx_dw(7, 10, -72),                    # el inodo del fichero, para decir cuál
        mov_imm(1, UNIT_LEVELS[0]),
        call(HELPER_ANCESTOR_CGROUP),
        mov_reg(8, 0),
        stx_dw(10, 8, -8),                     # la clave (el cgroup de la unidad), en la pila
        ld_map_fd(1, protect_fd),
        mov_reg(2, 10), add_imm(2, -8),
        call(HELPER_MAP_LOOKUP),
        ("jne_imm", 0, 0, "hit"),
        mov_imm(1, UNIT_LEVELS[1]),            # una unidad dentro de un slice (system.slice/y.slice/x.service)
        call(HELPER_ANCESTOR_CGROUP),
        mov_reg(8, 0),
        stx_dw(10, 8, -8),
        ld_map_fd(1, protect_fd),
        mov_reg(2, 10), add_imm(2, -8),
        call(HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "allow"),            # no es un servicio protegido
        "hit",
        *_beat_ok(hb_fd),
        ld_map_fd(1, denied_fd),
        mov_reg(2, 10), add_imm(2, -8),
        call(HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "new"),
        mov_imm(1, 1),
        atomic_add_dw(0, 1, 0),                # veces += 1
        stx_dw(0, 7, 8),                       # último inodo
        ("ja", "who"),
        "new",
        st_dw(10, -24, 1),                     # {veces: 1, inodo}
        stx_dw(10, 7, -16),
        ld_map_fd(1, denied_fd),
        mov_reg(2, 10), add_imm(2, -8),
        mov_reg(3, 10), add_imm(3, -24),
        mov_imm(4, BPF_ANY),
        call(HELPER_MAP_UPDATE),
        "who",
        *_denied_by(off, by_fd),
        "deny",
        mov_imm(0, -EPERM),
        exit_(),
        "allow",
        mov_imm(0, 0),
        exit_(),
    ])


# ── bpf(2) ───────────────────────────────────────────────────────────────────
class BpfError(OSError):
    log = ""     # lo que dijo el verificador, entero


_libc = None


# rc12: cuántos objetos BPF (mapas, programas, enlaces) ha creado este proceso. Un número de descriptor reutilizado
# por otro objeto pasa por aquí: quien guarda ids por descriptor (modguard.protect_ids) sabe que debe releerlos.
created = [0]
_CREATES = (0, 5, 17)   # BPF_MAP_CREATE, BPF_PROG_LOAD, BPF_RAW_TRACEPOINT_OPEN
# las órdenes que pueden tardar segundos dentro del núcleo (el verificador; poner, cambiar o quitar un programa espera a
# que acaben las tareas que lo usan): BPF_PROG_LOAD, BPF_PROG_ATTACH, BPF_PROG_DETACH, BPF_RAW_TRACEPOINT_OPEN,
# BPF_LINK_CREATE, BPF_LINK_UPDATE, BPF_LINK_DETACH
_LONG = (5, 8, 9, 17, 28, 29, 34)
_inside: dict = {}               # {hilo: cuántas de esas tiene en curso}
_READS_ATTR = (1, 2, 3, 4, 21)   # BPF_MAP_{LOOKUP,UPDATE,DELETE}_ELEM, BPF_MAP_GET_NEXT_KEY, BPF_MAP_LOOKUP_AND_DELETE_ELEM


def in_the_kernel(thread: int) -> bool:
    """¿Está ese hilo dentro de una orden larga (_LONG)?"""
    return bool(_inside.get(thread))


def _sys(cmd: int, attr: bytes) -> int:
    global _libc
    nr = SYS_BPF.get(platform.machine())
    if nr is None:
        raise BpfError(0, f"bpf(2) number unknown for {platform.machine()}")
    if cmd == BPF_PROG_LOAD:
        from arx.modules import ftguard
        ftguard.loadable(attr)     # los interruptores del núcleo que usa ese programa, puestos; si no, no se carga
    if _libc is None:
        _libc = ctypes.CDLL(None, use_errno=True)
        _libc.syscall.restype = ctypes.c_long
    # un búfer de ctypes va tal cual: quien lo pasa lee en él lo que el núcleo escribe (BPF_PROG_QUERY). En las órdenes de
    # un elemento el núcleo solo lee el attr: los bytes, sin copiarlos
    buf = attr if cmd in _READS_ATTR or isinstance(attr, ctypes.Array) else ctypes.create_string_buffer(attr, len(attr))
    if cmd in _LONG:
        me = threading.get_ident()
        _inside[me] = _inside.get(me, 0) + 1
        try:
            r = _libc.syscall(ctypes.c_long(nr), ctypes.c_int(cmd), buf, ctypes.c_uint(len(attr)))
            e = ctypes.get_errno() if r < 0 else 0
        finally:
            _inside[me] -= 1
            if not _inside[me]:
                del _inside[me]
    else:
        r = _libc.syscall(ctypes.c_long(nr), ctypes.c_int(cmd), buf, ctypes.c_uint(len(attr)))
        e = ctypes.get_errno() if r < 0 else 0
    if r < 0:
        raise BpfError(e, os.strerror(e))
    if cmd in _CREATES:
        created[0] += 1
    return int(r)


def next_id(cmd: int, start: int) -> int | None:
    """BPF_*_GET_NEXT_ID: el id siguiente a `start` (lo escribe el núcleo en attr.next_id), o None si no hay más
    (ENOENT). Otro error sube como BpfError."""
    global _libc
    nr = SYS_BPF.get(platform.machine())
    if nr is None:
        raise BpfError(0, f"bpf(2) number unknown for {platform.machine()}")
    if _libc is None:
        _libc = ctypes.CDLL(None, use_errno=True)
        _libc.syscall.restype = ctypes.c_long
    attr = _attr([(0, "I", start)])
    buf = ctypes.create_string_buffer(attr, len(attr))
    r = _libc.syscall(ctypes.c_long(nr), ctypes.c_int(cmd), buf, ctypes.c_uint(len(attr)))
    if r < 0:
        e = ctypes.get_errno()
        if e == 2:
            return None
        raise BpfError(e, os.strerror(e))
    return int.from_bytes(buf.raw[4:8], "little") or None


def _attr(fields: list[tuple[int, str, int]], size: int = 128) -> bytes:
    """Un bpf_attr: (desplazamiento, formato struct, valor)."""
    b = bytearray(size)
    for off, fmt, val in fields:
        struct.pack_into("<" + fmt, b, off, val)
    return bytes(b)


BPF_F_RDONLY_PROG = 1 << 7    # ningún programa BPF escribe en el mapa (solo las llamadas al sistema, con un fd de escritura)
BPF_F_NO_PREALLOC = 1 << 0    # lo pide LPM_TRIE
BPF_MAP_TYPE_LPM_TRIE = 11
# ── los árboles de Arx: sus ficheros, guardados por programas del conjunto fijado (siguen negando si el gate cae) ──
# roots: un ARRAY de un elemento con TREE_MAX_ROOTS registros {ino u64, kdev u32, kind u32} (kind 0 = libre), que el gate
# escribe y recalcula (set_roots): el tag de los programas no depende de los inodos, y una raíz que cambia es una
# actualización del mapa, sin sustituir programas
TREE_MAX_ROOTS, TREE_ROOT_SIZE = 16, 16
TREE_ROOT, TREE_UNITS, TREE_TMP = 1, 2, 3          # un árbol de Arx; un directorio de unidades; el temporal de un árbol
# el directorio de estado, otra vez y después de los demás: lo que no tiene copia sellada vive directamente en él (la
# subida por los árboles no lo mira: ya casó con su TREE_ROOT)
TREE_STATE = 4
TREE_STORE_SUFFIX = b".tpmkey"                    # lo de `store` que se reconoce por cómo acaba (las llaves del TPM)
# left: LEFT_AT = la hora (ktime) a la que murió el gate registrado (l_tree_free); LEFT_PERMIT ≠ 0: se fue con permiso
# (lo escribe él antes de irse); LEFT_WINDOW: hasta cuándo (ktime) está abierta la ventana de una cuenta
LEFT_AT, LEFT_PERMIT, LEFT_WINDOW = 0, 1, 2
TREE_LEFT_HOLD_NS = 120 * 1_000_000_000        # D1: tras una salida sin permiso, se niega este tiempo
TREE_TX_DEPTH = 16                             # la transacción verificada: current y hasta tantos antecesores
TREE_NAME_MAX = 64                             # bytes del nombre en las claves (d_name, con el NUL)
TREE_NAME_KEY = 16 + TREE_NAME_MAX               # {dir_ino u64, kdev u32, pad u32, name[TREE_NAME_MAX]}
TREE_MAX_STORE, TREE_MAX_TX, TREE_MAX_ALLOW = 64, 32, 256
TREE_MAX_CODE = 4096          # los ficheros con el código que corre Arx (el suyo, Python y sus bibliotecas)


def map_create(key_size: int, value_size: int, max_entries: int, name: bytes, kind: int = BPF_MAP_TYPE_HASH,
               flags: int = 0) -> int:
    a = bytearray(_attr([(0, "I", kind), (4, "I", key_size), (8, "I", value_size),
                         (12, "I", max_entries), (16, "I", flags)]))
    a[28:28 + 16] = name[:15].ljust(16, b"\0")
    return _sys(BPF_MAP_CREATE, bytes(a))


BPF_BTF_LOAD, BPF_F_NO_PREALLOC = 18, 1
INT_AND_U64 = struct.pack("<HBBIIIII", 0xEB9F, 1, 0, 24, 0, 32, 32, 9) + \
    struct.pack("<IIII", 1, 1 << 24, 4, 32) + struct.pack("<IIII", 5, 1 << 24, 8, 64) + b"\0int\0u64\0"


def btf_load(btf: bytes) -> int:
    buf = ctypes.create_string_buffer(btf, len(btf))
    return _sys(BPF_BTF_LOAD, _attr([(0, "Q", ctypes.addressof(buf)), (16, "I", len(btf))]))


def inode_storage_create(name: bytes, kind: int | None = None) -> int:
    """Un mapa que guarda un número de 64 bits en el propio inodo: nace con la primera nota y muere con él, así que otro
    fichero con el mismo número de inodo no hereda nada. Fuera del núcleo se escribe por un descriptor del fichero; un
    programa LSM, por su inodo. Con `kind` BPF_MAP_TYPE_TASK_STORAGE, lo mismo en una tarea. El núcleo lo pide sin tope y con los tipos de su clave y su valor en BTF."""
    btf_fd = btf_load(INT_AND_U64)
    try:
        a = bytearray(_attr([(0, "I", BPF_MAP_TYPE_INODE_STORAGE if kind is None else kind), (4, "I", 4), (8, "I", 8), (12, "I", 0),
                             (16, "I", BPF_F_NO_PREALLOC), (48, "I", btf_fd), (52, "I", 1), (56, "I", 2)]))
        a[28:28 + 16] = name[:15].ljust(16, b"\0")
        return _sys(BPF_MAP_CREATE, bytes(a))
    finally:
        os.close(btf_fd)


_ELEM_ATTR = struct.Struct("<I4xQQQ96x")   # map_fd, key, value (o next_key), flags; lo demás del attr, a cero


def _elem(cmd: int, fd: int, key: bytes, value: bytes | None = None, flags: int = 0) -> bytes | None:
    """Una operación sobre un elemento. El núcleo exige a cero todo lo que va detrás del último campo de cada orden
    (CHECK_ATTR): en un borrado, el último es la clave. Con el puntero de valor puesto, BPF_MAP_DELETE_ELEM daba
    EINVAL y ningún borrado ocurría (rc10: el freno dejaba frenado hasta 15 min lo que Arx soltaba, y la
    autoprotección seguía protegiendo pids viejos)."""
    n = len(key)
    if cmd == BPF_MAP_DELETE_ELEM:
        kbuf = ctypes.create_string_buffer(key, n)
        _sys(cmd, _ELEM_ATTR.pack(fd, ctypes.addressof(kbuf), 0, 0))
        return None
    at = n + 7 & ~7                  # la clave y, alineado detrás, el valor: un solo búfer
    size = 64 if value is None else len(value)
    buf = ctypes.create_string_buffer(key.ljust(at, b"\0") + (value or b""), at + size)
    where = ctypes.addressof(buf)
    _sys(cmd, _ELEM_ATTR.pack(fd, where, where + at, flags))
    return buf.raw[at:]


class Counter:
    """El primer u64 de un mapa de tipo array, para quien lo mira varias veces por segundo: la orden y su búfer, ya
    hechos. De un solo hilo."""

    def __init__(self, fd: int):
        self.fd = fd
        self.buf = (ctypes.c_uint64 * 2)()          # la clave (0) y, detrás, el valor
        where = ctypes.addressof(self.buf)
        self.attr = _ELEM_ATTR.pack(fd, where, where + 8, 0)

    def read(self) -> int:
        """Lo que vale ahora. BpfError si no se puede leer."""
        _sys(BPF_MAP_LOOKUP_ELEM, self.attr)
        return self.buf[1]


def map_update(fd: int, key: bytes, value: bytes, flags: int = BPF_ANY) -> None:
    _elem(BPF_MAP_UPDATE_ELEM, fd, key, value, flags)


BPF_MAP_FREEZE = 22


def map_freeze(fd: int) -> None:
    """Desde aquí ninguna llamada cambia el mapa (ni con un descriptor que alguien tuviera antes)."""
    _sys(BPF_MAP_FREEZE, _attr([(0, "I", fd)]))


def map_delete(fd: int, key: bytes) -> bool:
    try:
        _elem(BPF_MAP_DELETE_ELEM, fd, key)
        return True
    except BpfError:
        return False


_first: dict[int, bytes] = {}                      # descriptor → attr de «la primera clave»: solo depende de su número
_first_key = ctypes.create_string_buffer(4096)     # donde el núcleo deja esa clave; nadie la lee


def _empty(fd: int) -> bool:
    """¿Dice el núcleo que el mapa no tiene ninguna clave (ENOENT al pedir la primera)? Casi siempre lo están los de lo
    apuntado, que se miran varias veces por segundo. Con cualquier otra respuesta, False: map_items lo recorre."""
    attr = _first.get(fd)
    if attr is None:
        if len(_first) >= 256:
            _first.clear()
        attr = _first[fd] = _ELEM_ATTR.pack(fd, 0, ctypes.addressof(_first_key), 0)
    try:
        _sys(BPF_MAP_GET_NEXT_KEY, attr)
    except BpfError as e:
        return e.errno == errno.ENOENT
    return False


def map_items(fd: int, key_size: int, value_size: int, limit: int = MAX_DENIED, whole: bool = False) -> dict[bytes, bytes]:
    """Lo que hay en el mapa. `whole`: entero o un error (OSError), nunca lo que dio tiempo a leer: para quien decide por lo
    que NO está."""
    if _empty(fd):
        return {}
    out: dict[bytes, bytes] = {}
    key = None
    for _ in range(limit + 1 if whole else limit):
        cur = ctypes.create_string_buffer(key_size) if key is None else ctypes.create_string_buffer(key, key_size)
        nxt = ctypes.create_string_buffer(key_size)
        attr = _attr([(0, "I", fd), (8, "Q", 0 if key is None else ctypes.addressof(cur)),
                      (16, "Q", ctypes.addressof(nxt))])
        try:
            _sys(BPF_MAP_GET_NEXT_KEY, attr)
        except BpfError as e:
            if whole and e.errno != errno.ENOENT:
                raise
            break
        key = nxt.raw
        try:
            out[key] = _elem(BPF_MAP_LOOKUP_ELEM, fd, key, b"\0" * value_size)[:value_size]
        except BpfError as e:
            if whole and e.errno != errno.ENOENT:      # ENOENT: la quitaron entre medias
                raise
            continue
    else:
        if whole:
            raise BpfError(errno.EAGAIN, "the map changed while it was read")
    return out


_LOG_TAIL = re.compile(r"processed \d+ insns|verification time|stack depth|insns processed|max_states")
_LOG_REPORT = "\nVerification failed:"


def verifier_error(e: OSError, log: bytes, tail: int = 2000) -> BpfError:
    """Por qué no aceptó el núcleo un programa: primero lo que dijo al final de su registro (el motivo) y después lo de
    antes. Quien lo guarda recorta por el final, y el motivo queda siempre. Los núcleos 7.x añaden al final una
    explicación larga (_LOG_REPORT): el motivo es la línea de antes. El registro entero, en `verifier_log`
    (vacío: lo negó otro antes del verificador)."""
    text = log.decode("ascii", "replace").strip()
    own, _, more = text.partition(_LOG_REPORT)
    lines = [ln for ln in own.split("\n") if ln.strip() and not _LOG_TAIL.match(ln.strip())]
    if not lines and more:
        lines = more.strip().split("\n")[:1]
    said = f"{e.strerror}: {lines[-1].strip()}" if lines else f"{e.strerror}"
    rest = "\n".join(lines[:-1])[-tail:]
    out = BpfError(e.errno, f"{said} · {rest}" if rest else said)
    out.verifier_log = text
    return out


# lo que deja de cubrir cada programa de la autoprotección si queda sellado (para decirlo); el resto, por su nombre
PROGRAM_COVERS = {
    "arx_self_kill": "signals that would kill or stop Arx", "arx_self_trace": "tracing Arx",
    "arx_self_cgf": "freezing, killing or limiting Arx through its cgroups", "arx_self_own": "Arx's own sealed files",
    "arx_self_tpm": "the TPM Arx seals with", "arx_self_mkdir": "cgroups created inside Arx's",
    "arx_self_mount": "mounts over Arx's cgroup tree", "arx_self_move_m": "mounts moved over Arx's cgroup tree",
    "arx_still_kill": "resuming what Arx stopped", "arx_still_sigio": "resuming what Arx stopped",
    "arx_still_trace": "tracing what Arx stopped", "arx_still_told": "noticing at once that what Arx stopped was resumed",
    "arx_self_attr": "changes to the times of Arx's cgroups", "arx_cgmv": "Arx's processes moved out of their cgroup",
}


def program_covers(name: str) -> str:
    return PROGRAM_COVERS.get(name, "")


def seal_aux() -> int:
    """La versión de Arx y del núcleo, en 32 bits: un sello de otra ya no vale."""
    import zlib
    from arx import __version__
    return zlib.crc32(f"{__version__}|{platform.release()}".encode()) & 0xFFFFFFFF


def prog_key(name: bytes, prog_type, attach_type, attach_btf_id: int, flags: int, variant: bytes = b"") -> bytes:
    import hashlib
    return hashlib.sha256(b"%s|%r|%r|%d|%d" % (bytes(name), prog_type, attach_type, int(attach_btf_id), int(flags)) +
                          (b"|" + variant if variant else b"")).digest()


def _prog_id(key: bytes) -> int:
    return int.from_bytes(key[:8], "little")


def seal_with(sec) -> None:
    """gate-vuelve (2): desde aquí, lo que el gate carga se apunta en su conjunto (`sec`, SecretGuard), con el pid de
    este gate (ANCHOR_GATE_PID); None, nada."""
    _sealer["sec"] = sec
    if sec is not None:
        with _quiet():
            sec.anchor_put(ANCHOR_GATE_PID, 0, os.getpid(), _boot_seconds(), bytes(32), only=True)


TO_COMPARE = b"compare"      # variante de lo que se carga solo para leer su tag: no cubre nada


def sealed_now() -> dict:
    """{id: nombre} de lo sellado en el conjunto del gate con esta versión de Arx y del núcleo, una vez por nombre. Sin
    lo que este proceso tiene cargado en otra variante ni lo que solo se carga para comparar."""
    sec = _sealer["sec"]
    if sec is None:
        return {}
    aux = seal_aux()
    try:
        have = sec.progs()
    except OSError:
        return {}
    out: dict[int, str] = {}
    for kind, a, aid in have:
        if kind != ANCHOR_PROG_SEALED or a != aux:
            continue
        name, hook, variant = _sealer["sealed"].get(aid, ("?", 0, b""))
        if variant.startswith(TO_COMPARE) or _sealer["loaded"].get((name, hook)) or \
                (name != "?" and name in out.values()):
            continue
        out[aid] = name
    return out


def _was_loaded(aid: int, name: bytes, hook: int, ok: bool, variant: bytes) -> None:
    """Qué variantes de cada programa tiene cargadas este proceso, y el nombre de las que el conjunto tiene selladas."""
    label = bytes(name).decode("ascii", "replace")
    if not ok:
        _sealer["sealed"][aid] = (label, hook, variant)
        _sealer["loaded"].get((label, hook), set()).discard(aid)
    elif not variant.startswith(TO_COMPARE):
        _sealer["loaded"].setdefault((label, hook), set()).add(aid)


loaded: set[int] = set()     # los ids de los programas que cargó este proceso (el núcleo no los repite)
_between: dict = {"thread": None, "call": None}


def between_loads(call) -> None:
    """`call()` antes de cargar cada programa en el hilo que lo pide aquí (None: nada). Cargar uno tarda lo que el
    verificador, y el bucle del gate puede cargar decenas en una sola vuelta."""
    _between.update(thread=threading.get_ident() if call is not None else None, call=call)


def prog_load(insns: bytes, attach_btf_id: int, name: bytes = b"arx_gate_tmpfs", flags: int = 0,
              prog_type: int | None = None, attach_type: int | None = None,
              lic: bytes = b"Dual BSD/GPL", variant: bytes = b"", as_is: bool = False) -> tuple[int, str]:
    """(fd, registro del verificador). `as_is`: las instrucciones van al núcleo tal cual (hookargs.forms).
    `flags`: prog_flags (BPF_F_SLEEPABLE para los ganchos que pueden dormir).
    `prog_type`/`attach_type`: otro tipo que un LSM (BPF_PROG_TYPE_TRACING + BPF_TRACE_FENTRY para un fentry).
    gate-vuelve (2), con el conjunto del gate (seal_with): uno sellado no se carga (BpfError); antes de cargar, se apunta
    que se está cargando; si el verificador lo rechaza (con su registro), queda sellado. `variant`: cuál de las formas del
    mismo programa es (sin algo que este núcleo no admite, con otra profundidad): cada una tiene su sello. Sin tipo, uno
    de los que deciden en un gancho: va como diga hookmode, y el modo entra en su sello."""
    from arx.modules import hookmode, ownprogs
    decides = prog_type is None and attach_type is None
    prog_type, attach_type, variant = hookmode.shape(attach_btf_id, prog_type, attach_type, variant)
    call = _between["call"]
    if call is not None and _between["thread"] == threading.get_ident():
        call()
    sec, key = _sealer["sec"], None
    if sec is not None:
        key = prog_key(name, prog_type, attach_type, attach_btf_id, flags, variant)
        aid, aux = _prog_id(key), seal_aux()
        try:
            have = sec.progs()
        except OSError:
            have = {}
        if (ANCHOR_PROG_SEALED, aux, aid) in have:
            _was_loaded(aid, name, attach_btf_id, False, variant)
            raise BpfError(125, f"{bytes(name).decode('ascii', 'replace')}: sealed in this boot")   # ECANCELED
        try:
            if not _prog_room(sec):
                raise OSError("no room for program anchors")
            if not sec.prog_put(ANCHOR_PROG_LOADING, aux, aid, _boot_seconds(), key):
                key = None                                   # un conjunto de antes, sin el mapa de programas
        except OSError:
            key = None
    try:
        with ownprogs.loading() as seen:
            got = _prog_load(insns, attach_btf_id, name, flags, prog_type, attach_type, lic, **({"as_is": True} if as_is
                                                                                                else {}))
            seen(got[0])
        if decides and got[0] in _loaded:    # aunque hookmode lo ponga con otro tipo
            _loaded[got[0]] = (_loaded[got[0]][0], BPF_PROG_TYPE_LSM)
        if sec is not None:
            _was_loaded(aid, name, attach_btf_id, True, variant)
        if key is not None:
            with _quiet():
                sec.prog_drop(ANCHOR_PROG_DIED, seal_aux(), _prog_id(key))   # cargó: lo de antes ya no es seguido
        return got
    except BpfError as e:
        may = _sealer.get("may_seal")
        # solo con el registro del verificador en la mano: sin él, lo negó otro antes (un módulo de seguridad, la
        # política), y eso se reintenta
        verifier = bool(str(getattr(e, "verifier_log", "") or "").strip())
        if key is not None:
            with _quiet():                               # su «cargando» deja sitio al sello
                sec.prog_drop(ANCHOR_PROG_LOADING, seal_aux(), _prog_id(key))
        # uno que solo se compara puede no casar con los mapas de otro conjunto: no dice nada del que se usa
        if key is not None and not variant.startswith(TO_COMPARE) and e.errno in SEAL_ERRNOS and verifier and \
                _prog_room(sec) and \
                (may is None or may(bytes(name))):
            with _quiet():
                sec.prog_put(ANCHOR_PROG_SEALED, seal_aux(), _prog_id(key), _boot_seconds(), key)
                _was_loaded(aid, name, attach_btf_id, False, variant)
        raise
    finally:
        if key is not None:
            with _quiet():
                sec.prog_drop(ANCHOR_PROG_LOADING, seal_aux(), _prog_id(key))


def _prog_room(sec) -> bool:
    """¿Cabe otra ancla de programa en su mapa? (PROG_ANCHORS_MAX)"""
    try:
        have = sec.progs()
    except OSError:
        return False
    kinds = (ANCHOR_PROG_LOADING, ANCHOR_PROG_SEALED, ANCHOR_PROG_DIED)
    return sum(1 for (k, _a, _i) in have if k in kinds) < PROG_ANCHORS_MAX


def _boot_seconds() -> float:
    clk = getattr(time, "CLOCK_BOOTTIME", None)
    return time.clock_gettime(clk) if clk is not None else time.monotonic()


class _quiet:
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return exc[0] is not None and issubclass(exc[0], OSError)


def _prog_load(insns: bytes, attach_btf_id: int, name: bytes = b"arx_gate_tmpfs", flags: int = 0,
               prog_type: int | None = None, attach_type: int | None = None,
               lic: bytes = b"Dual BSD/GPL", as_is: bool = False) -> tuple[int, str]:
    """(fd, registro del verificador, que solo se le pide si no lo acepta: escribirlo cuesta más que comprobar el programa,
    y uno que no le cabe hace que rechace también lo que está bien). Si tampoco carga la segunda vez, el error de la primera
    con ese registro (verifier_error). Si lo llenó, el motivo puede no haber cabido (antes de Linux 6.4 se queda con el
    principio): se pide otra vez sin el paso a paso (BPF_LOG_STATS), y va detrás."""
    from arx.modules import hookargs
    if not as_is:
        insns = hookargs.fitted(insns, attach_btf_id)
    ibuf = ctypes.create_string_buffer(insns, len(insns))
    lbuf = ctypes.create_string_buffer(lic)
    ptype = BPF_PROG_TYPE_LSM if prog_type is None else prog_type
    a = bytearray(_attr([(0, "I", ptype), (4, "I", len(insns) // 8),
                         (8, "Q", ctypes.addressof(ibuf)), (16, "Q", ctypes.addressof(lbuf)), (44, "I", flags),
                         (68, "I", BPF_LSM_MAC if attach_type is None else attach_type), (108, "I", attach_btf_id)]))
    a[48:48 + 16] = name[:15].ljust(16, b"\0")
    starts = functions(insns)
    if len(starts) > 1:                                      # con funciones: su BTF y dónde empieza cada una
        info = ctypes.create_string_buffer(b"".join(struct.pack("<II", at, 3 + i) for i, at in enumerate(starts)))
        btf_fd = btf_load(function_btf(len(starts)))
        try:
            struct.pack_into("<IIQI", a, 72, btf_fd, 8, ctypes.addressof(info), len(starts))
            return _prog_try(a, name, ptype)
        finally:
            os.close(btf_fd)
    return _prog_try(a, name, ptype)


def _prog_try(a: bytearray, name: bytes, ptype: int) -> tuple[int, str]:
    try:
        fd, text = _sys(BPF_PROG_LOAD, bytes(a)), ""
    except BpfError as e:
        first, said, log = e, b"", ctypes.create_string_buffer(LOG_SIZE)
        for level in (1, BPF_LOG_STATS):
            ctypes.memset(log, 0, 1)
            struct.pack_into("<IIQ", a, 24, level, LOG_SIZE, ctypes.addressof(log))
            try:
                fd, text = _sys(BPF_PROG_LOAD, bytes(a)), log.value.decode("ascii", "replace")
                break
            except BpfError:
                said += log.value + b"\n"
            if len(log.value) < LOG_SIZE - 1:
                raise verifier_error(first, said) from None
        else:
            raise verifier_error(first, said) from None
    _loaded[fd] = (bytes(name[:15]).decode("ascii", "replace"), ptype)
    return fd, text


_loaded: dict[int, tuple[str, int]] = {}      # fd de un programa cargado → (nombre, tipo; LSM si decide en un gancho)
_attached: dict[str, int] = {}                # nombre → tipo, de lo enganchado por este proceso


def attached_besides_lsm() -> list[str]:
    """Lo que este proceso tiene enganchado y no decide en un gancho LSM (un tracepoint, un kprobe): lo que sigue en un
    núcleo que no engancha los que deciden. Con lo que cubre cada uno, si se sabe."""
    return sorted(tr(program_covers(n)) if program_covers(n) else n for n, t in _attached.items()
                  if t != BPF_PROG_TYPE_LSM)


def load_failure(e: BaseException) -> str:
    """Por qué no cargó: "no_attach" (el núcleo no engancha ese tipo de programa: ENOTSUPP, EOPNOTSUPP), "denied" (lo
    negó otro antes del verificador: EACCES o EPERM sin su registro), "sealed" (sellado en este arranque) o "error"."""
    n = getattr(e, "errno", None)
    if n in (95, 524):
        return "no_attach"
    if n == 125:
        return "sealed"
    if n in (1, 13) and not str(getattr(e, "verifier_log", "") or "").strip():
        return "denied"
    return "error"


LOCKDOWN = "/sys/kernel/security/lockdown"


def foreign_lsms(lsm_path: str | None = None, lockdown_path: str = LOCKDOWN, progs=None) -> list[str]:
    """Los módulos de seguridad cargados, además de capability, que deciden sobre bpf(): lockdown con su modo, y en
    «bpf» los programas LSM que no son de Arx (por su nombre)."""
    out = []
    for lsm in lsm_list(lsm_path):
        if lsm == "capability":
            continue
        if lsm == "lockdown":
            try:
                with open(lockdown_path, newline="\n") as f:
                    mode = next((w.strip("[]") for w in f.read().split() if w.startswith("[")), "")
            except OSError:
                mode = ""
            out.append(f"lockdown ({mode})" if mode else lsm)
            continue
        if lsm == "bpf":
            others = _foreign_lsm_programs() if progs is None else list(progs)
            out.append(f"bpf ({', '.join(others[:6])})" if others else lsm)
            continue
        out.append(lsm)
    return out


def _foreign_lsm_programs(limit: int = 512) -> list[str]:
    from arx.modules import rootcheck
    try:
        ids = rootcheck.bpf_prog_ids(limit) or []
    except OSError:
        return []
    names = []
    for pid in ids:
        info = rootcheck.bpf_prog_info(pid)
        if info and info.get("type") == "lsm" and not str(info.get("name", "")).startswith("arx_"):
            names.append(str(info.get("name") or f"id {pid}"))
    return sorted(set(names))


def attach(prog_fd: int) -> int:
    """El enlace (un fd): mientras viva, el programa decide; al cerrarse, se suelta."""
    link = _sys(BPF_RAW_TRACEPOINT_OPEN, _attr([(0, "Q", 0), (8, "I", prog_fd)]))
    if prog_fd in _loaded:
        name, ptype = _loaded[prog_fd]
        _attached[name] = ptype
    return link


CLOSE_WIDTH = 8        # los hilos que sueltan enlaces a la vez (cuentan en el TasksMax de la unidad)
CLOSE_WAIT_S = 8.0     # lo que se espera, como mucho, a que los suelten


_aside = None       # al irse el gate: quien suelta los enlaces sin esperar al núcleo (kept.let_go)


def set_aside(how) -> None:
    global _aside
    _aside = how


def close_fds(fds, links=(), width: int = CLOSE_WIDTH, wait: float = CLOSE_WAIT_S) -> None:
    """Cierra los descriptores, cada número una vez: primero los enlaces, varios a la vez (soltar uno hace al núcleo
    rehacer el trampolín de su gancho; en serie, lo que tarda cada uno se suma), y después el resto, del último al
    primero. Sin hilos, uno tras otro, en este."""
    seen: set[int] = set()

    def once(seq) -> list[int]:
        out = []
        for fd in seq:
            if isinstance(fd, int) and fd >= 0 and fd not in seen:
                seen.add(fd)
                out.append(fd)
        return out
    first = once(links)
    rest = once(reversed(list(fds)))
    if _aside is not None and first:
        _aside(first)
        first = []
    close_links(first, width, wait)
    _close_each(rest)


def _close_each(fds: list[int]) -> None:
    for fd in fds:
        try:
            os.close(fd)
        except OSError:
            pass


def close_links(fds: list[int], width: int = CLOSE_WIDTH, wait: float = CLOSE_WAIT_S) -> None:
    """Varios a la vez y esperando al núcleo, haya o no quien los suelte sin esperar (set_aside)."""
    n = min(max(1, int(width)), len(fds))
    if n <= 1:
        _close_each(fds)
        return
    threads = []
    for i in range(n):
        share = fds[i::n]
        t = threading.Thread(target=_close_each, args=(share,), name="arx-close-links", daemon=True)
        try:
            t.start()
        except RuntimeError:   # sin hilos (TasksMax): los suyos, aquí
            _close_each(share)
            continue
        threads.append(t)
    end = time.monotonic() + wait
    for t in threads:
        t.join(max(0.0, end - time.monotonic()))


BPF_OBJ_PIN, BPF_OBJ_GET, BPF_OBJ_GET_INFO_BY_FD = 6, 7, 15
BPF_F_RDONLY = 1 << 3


def obj_pin(fd: int, path: str) -> None:
    p = ctypes.create_string_buffer(os.fsencode(path))
    _sys(BPF_OBJ_PIN, _attr([(0, "Q", ctypes.addressof(p)), (8, "I", fd)]))


def replace_pin(fd: int, path: str) -> None:
    """Fija `fd` en `path`, en el sitio de lo que hubiera: con un nombre temporal y un renombrado encima."""
    tmp = path + MEND_SUFFIX
    try:
        os.unlink(tmp)            # lo que dejara un gate que murió entre fijar y renombrar
    except FileNotFoundError:
        pass
    obj_pin(fd, tmp)
    os.replace(tmp, path)


def obj_get(path: str, flags: int = 0) -> int:
    """Un descriptor del objeto fijado en `path` (para leer y escribir, salvo BPF_F_RDONLY)."""
    p = ctypes.create_string_buffer(os.fsencode(path))
    return _sys(BPF_OBJ_GET, _attr([(0, "Q", ctypes.addressof(p)), (12, "I", flags)]))


def obj_info(fd: int, size: int = 88) -> bytes:
    buf = ctypes.create_string_buffer(size)
    _sys(BPF_OBJ_GET_INFO_BY_FD, _attr([(0, "I", fd), (4, "I", size), (8, "Q", ctypes.addressof(buf))]))
    return buf.raw


def map_info(fd: int) -> dict:
    raw = obj_info(fd, 88)
    kind, mid, ks, vs, n, flags = struct.unpack_from("<IIIIII", raw, 0)
    return {"type": kind, "id": mid, "key": ks, "value": vs, "max": n, "flags": flags,
            "name": raw[24:40].split(b"\0", 1)[0].decode("ascii", "replace")}


# ── estado del sistema ───────────────────────────────────────────────────────
def lsm_list(path: str | None = None) -> list[str]:
    try:
        with open(path or LSM_LIST, newline="\n") as f:
            return [x for x in f.read().strip().split(",") if x]
    except OSError:
        return []


def recommended_lsm(lsms: list[str]) -> str:
    """La lista lsm= que se recomienda: la de ahora, con landlock y bpf al final si faltan. Revisión 0.1.2 (O5): una
    lista sin landlock es justo lo que el grupo «boot» marca como crítico (se apaga una defensa)."""
    out = [x for x in lsms if x]
    for want in ("landlock", "bpf"):
        if want not in out:
            out.append(want)
    return ",".join(out)


def available() -> tuple[bool, str]:
    """(¿se puede?, por qué no / qué hay)."""
    if not os.path.exists(BTF_PATH):
        return False, tr("this kernel has no BTF ({p})", p=BTF_PATH)
    from arx.modules import hookmode
    lsms, how = lsm_list(), hookmode.mode()
    if how == hookmode.NONE:
        if not lsms or "bpf" in lsms or hookmode.unasked():
            return False, hookmode.why()
        return False, hookmode.why() + " \u00b7 " + tr("the bpf LSM is not active (now: {l}); add it at boot, keeping the list: "
                                                      "lsm={want}", l=",".join(lsms), want=recommended_lsm(lsms))
    if platform.machine() not in SYS_BPF:
        return False, tr("unsupported architecture: {a}", a=platform.machine())
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        return False, tr("needs root")
    return True, ",".join(lsms) + (" (fmod_ret)" if how == hookmode.FMODRET else "")


def kernel_dev(st_dev: int) -> int:
    """st_dev (glibc) → dev_t del núcleo (MKDEV: mayor << 20 | menor), el que el programa lee de sb->s_dev."""
    return (os.major(st_dev) << 20) | os.minor(st_dev)


def kernel_dev_of(fd: int, st_dev: int | None = None, proc: str = "/proc") -> int:
    """El dispositivo del SUPERBLOQUE del fichero abierto en `fd` (sb->s_dev, el que lee un programa LSM), no el
    st_dev de stat: en btrfs, stat da el de cada subvolumen, y en overlayfs sin xino el de la capa, y un mapa del núcleo
    con el st_dev no casa nunca (el fichero de secretos quedaba sin guarda: lo encontró la pista L3). Se lee de
    /proc/self/mountinfo por el mnt_id del descriptor (mountinfo da sb->s_dev). Si no se puede, el de stat."""
    dev = super_dev_of(fd, proc)
    if dev is not None:
        return dev
    return kernel_dev(os.fstat(fd).st_dev if st_dev is None else st_dev)


def super_dev_of(fd: int, proc: str = "/proc") -> int | None:
    """El de kernel_dev_of según mountinfo, o None si no se pudo leer (lo que se recuerde, solo con este)."""
    try:
        with open(f"{proc}/self/fdinfo/{int(fd)}", newline="\n") as f:
            mnt = next(int(line.split()[1]) for line in f if line.startswith("mnt_id:"))
        with open(f"{proc}/self/mountinfo", newline="\n") as f:
            for line in f:
                parts = line.split()
                if len(parts) > 2 and parts[0] == str(mnt):
                    major, minor = (int(x) for x in parts[2].split(":"))
                    return (major << 20) | minor
    except (OSError, ValueError, StopIteration, IndexError):
        pass
    return None


def root_key(fd: int) -> tuple[int, int, int | None]:
    """(inodo, dispositivo del superbloque, subvolumen de btrfs o 0) de la carpeta abierta en `fd`: la de una zona. None, si no
    se sabe en qué montaje está: podría ser btrfs, y no va al núcleo (Enforcer.set_roots)."""
    from arx.modules import fusefence
    st = os.fstat(fd)
    mount = fusefence.mount_of_fd(fd)
    sub = None if not mount else kernel_dev(st.st_dev) if mount.get("fstype") == "btrfs" else 0
    return st.st_ino, kernel_dev_of(fd, st.st_dev), sub


def cgroup_id(path: str) -> int | None:
    """El id (inodo) del cgroup `path`, desde la raíz abierta del árbol (selfprotect._cg_stat): un montaje encima de la
    ruta no cambia cuál es."""
    from arx.modules import selfprotect
    try:
        return selfprotect._cg_stat(os.path.join(CGROUP_ROOT, path.strip("/")), ns=False).st_ino
    except OSError:
        return None


# ── el gestor (en arx-gate) ──────────────────────────────────────────────────
class Enforcer:
    """Carga el programa, mantiene el mapa de cgroups protegidos y lee las denegaciones."""

    def __init__(self, btf_path: str = BTF_PATH):
        self.off = offsets(kernel_btf(btf_path))
        if self.off is None:
            raise BpfError(0, tr("this kernel's BTF lacks what the program needs"))
        # revisión de gatepin (G1): el programa solo LEE la política y el latido: BPF_F_RDONLY_PROG, como los mapas del
        # conjunto (c0dbcc0: un programa BPF escribía a través de un descriptor de solo lectura). `denied` lo escribe
        self.protect_fd = map_create(8, 4, MAX_PROTECT, b"arx_protect", flags=BPF_F_RDONLY_PROG)
        self.denied_fd = map_create(8, 16, MAX_DENIED, b"arx_denied")
        self.by_fd = -1
        self.zones_fd = map_create(4, 4, MAX_ZONES, b"arx_zones", flags=BPF_F_RDONLY_PROG)
        self.hb_fd = self.zroots_fd = self.zdeep_fd = -1
        self.walk_mode = None                     # "loop" (bucle acotado) o "unrolled" (desenrollado)
        self.walk_depth = 0                       # los niveles que sube
        self.mono_offset_ns = timens_monotonic_offset_ns()
        try:
            self.by_fd = map_create(16, 24, MAX_DENIED, BY_MAP)
            self.hb_fd = map_create(4, 8, 1, b"arx_gate_hb", BPF_MAP_TYPE_ARRAY, flags=BPF_F_RDONLY_PROG)
            if self.off.get("walk") is not None:   # las zonas de la raíz, por su carpeta (sin marcas por directorio)
                self.zroots_fd = map_create(16, 8, ZONE_ROOTS_MAX, b"arx_zroots", flags=BPF_F_RDONLY_PROG)
                self.zdeep_fd = map_create(8, 16, ZONE_DEEP_MAX, b"arx_zdeep")
            self.beat()
            self.prog_fd, self.log = self._load()
            self.link_fd = attach(self.prog_fd)
        except BaseException:
            for fd in (self.protect_fd, self.denied_fd, self.zones_fd, self.by_fd, self.hb_fd, self.zroots_fd,
                       self.zdeep_fd, getattr(self, "prog_fd", -1)):
                if fd >= 0:
                    os.close(fd)
            raise
        self.pinned: str | None = None            # el conjunto protegido donde quedó fijado (gatepin)
        self.protected: dict[int, str] = {}       # cgroup id → unidad
        self.zones: set[int] = set()              # dev_t del núcleo de los tmpfs vigilados
        self.owed: dict[int, tuple[int, int]] = {}   # cgroup id → (negaciones de las que aún no se sabe la cuenta, su inodo)
        self.root_devs: set[int] = set()          # los discos con raíces de zona (zroots)
        self.roots: dict[str, bytes] = {}         # ruta → (ino, s_dev | subvolumen << 32) de cada raíz de zona en el núcleo
        self.roots_out: dict[str, str] = {}       # ruta → por qué no va al núcleo (la cubren las marcas de fanotify)

    def _load(self):
        """El programa con la subida en un bucle acotado, el más hondo que acepte el verificador de este núcleo; si no
        acepta ninguno, desenrollado."""
        args = (self.off, self.protect_fd, self.denied_fd, self.zones_fd, self.hb_fd,
                self.zroots_fd if self.zroots_fd >= 0 else None, self.zdeep_fd if self.zdeep_fd >= 0 else None)
        if self.zroots_fd < 0:
            return prog_load(program(*args, by_fd=self.by_fd), self.off["hook"])
        for depth in zone_depths(self.off):
            try:
                got = prog_load(program(*args, loop=depth, by_fd=self.by_fd), self.off["hook"],
                                variant=b"loop%d" % depth)
            except BpfError as e:
                self.loop_why = str(e)[:200]
                continue
            self.walk_mode, self.walk_depth = "loop", depth
            return got
        got = prog_load(program(*args, loop=0, by_fd=self.by_fd), self.off["hook"], variant=b"unrolled")
        self.walk_mode, self.walk_depth = "unrolled", ZONE_DEPTH
        return got

    def deep(self) -> list[dict]:
        """Lo ejecutado más hondo que el límite en un disco con zona (contó como dentro): [{ino, dev, n}], una vez."""
        out = []
        if getattr(self, "zdeep_fd", -1) < 0:
            return out
        for k in list(map_items(self.zdeep_fd, 8, 16, ZONE_DEEP_MAX)):
            try:
                v = map_take(self.zdeep_fd, k, 16)
            except OSError:
                continue
            dev, uid, n = struct.unpack("<IIQ", v[:16])
            out.append({"ino": struct.unpack("<Q", k)[0], "dev": dev, "uid": uid, "n": n})
        return out

    @property
    def walking(self) -> bool:
        """¿Decide el núcleo también las zonas de la raíz, por su carpeta?"""
        return getattr(self, "zroots_fd", -1) >= 0

    def set_zones(self, st_devs) -> None:
        """Los tmpfs que el gate vigila (su st_dev visto desde aquí, en orden de prioridad): al dev_t del núcleo."""
        self.zones = {kernel_dev(d) for d in list(st_devs)[:MAX_ZONES]}
        self._put_zone_devs()

    def _put_zone_devs(self) -> None:
        """`zones`: cada tmpfs vigilado entero (ZONE_TMPFS) y cada disco con raíces de zona (ZONE_ROOTS)."""
        want = {d: ZONE_ROOTS for d in getattr(self, "root_devs", set())}
        want.update({d: ZONE_TMPFS for d in self.zones})
        had = getattr(self, "_zone_devs", {})
        for d in set(had) - set(want):
            map_delete(self.zones_fd, struct.pack("<I", d))
        for d, v in list(want.items())[:MAX_ZONES]:
            if had.get(d) != v:
                map_update(self.zones_fd, struct.pack("<I", d), struct.pack("<I", v))
        self._zone_devs = want

    def set_roots(self, roots: dict) -> dict:
        """Las zonas que no son un sistema de ficheros propio (/tmp y /var/tmp en la raíz, las que añadiste), por su
        carpeta: {ruta: su `root_key`, o por qué no la tiene}. En btrfs sin lo de btrfs_inode en el BTF, no: el programa no
        sabría su subvolumen; tampoco sin saber el montaje (las cubre fanotify, y queda en `roots_out`). {ruta: por qué
        no}."""
        if not self.walking:
            return {p: "walk" for p in roots}
        ids, out = {}, {}
        for path, key in roots.items():
            if isinstance(key, str):
                out[path] = key
            elif key[2] is None:
                out[path] = "mount"
            elif key[2] and self.off.get("btrfs") is None:
                out[path] = "btrfs"
            elif len(ids) >= ZONE_ROOTS_MAX:
                out[path] = "full"
            else:
                ino, dev, sub = key
                ids[path] = struct.pack("<QQ", ino, (dev & 0xFFFFFFFF) | (sub & 0xFFFFFFFF) << 32)
        want = set(ids.values())
        for k in list(map_items(self.zroots_fd, 16, 8, ZONE_ROOTS_MAX)):
            if k not in want:
                map_delete(self.zroots_fd, k)
        for k in want:
            map_update(self.zroots_fd, k, struct.pack("<Q", 1))
        self.roots, self.roots_out = ids, out
        self.root_devs = {struct.unpack_from("<QQ", k)[1] & 0xFFFFFFFF for k in ids.values()}
        self._put_zone_devs()
        return out

    def protect(self, cgroups: dict[int, str]) -> None:
        """Deja en el mapa exactamente esos cgroups (id → unidad)."""
        want = dict(list(cgroups.items())[:MAX_PROTECT])
        for cg in [c for c in self.protected if c not in want]:
            map_delete(self.protect_fd, struct.pack("<Q", cg))
            self.protected.pop(cg, None)
        for cg, unit in want.items():
            if cg not in self.protected:
                map_update(self.protect_fd, struct.pack("<Q", cg), struct.pack("<I", 1))
            self.protected[cg] = unit

    def denials(self) -> list[dict]:
        """Lo denegado desde la última vez: [{cgroup, unit, n, ino, uid, owner}]. Cada entrada se consume al leerla (leer y
        borrar en una llamada): en el mapa queda solo lo que nadie ha contado, que es lo que lee el gate siguiente si este
        muere (revisión de gatepin, U1)."""
        return [{**d, "unit": self.protected.get(d["cgroup"])}
                for d in take_denials(self.denied_fd, self.by_fd, self.owed)]

    def beat(self) -> None:
        """El latido del gate, en el reloj de bpf_ktime_get_ns (CLOCK_MONOTONIC del espacio de tiempo inicial: dentro de
        un espacio de nombres de tiempo se le quita su desplazamiento, G5). Lo llama el gate cada segundo; lanza si no
        se pudo escribir (el gate lo dice y lo reintenta)."""
        if self.hb_fd >= 0:
            now = time.monotonic_ns() - self.mono_offset_ns
            map_update(self.hb_fd, struct.pack("<I", 0), struct.pack("<Q", now))

    def gate_ids(self) -> dict:
        """Los ids de los mapas del gate, para «ids» del conjunto ANTES de fijar (G3). Todos, aunque no tengan ruta: se
        pueden pedir por id, y el programa del conjunto (que sigue con el gate muerto, a diferencia de modguard) solo
        guarda lo que está en «ids» (V1). Lo negado con IDS_ANY_FD; la política, las zonas y el latido, para escribir
        solo el registrado (para leer no sirve de nada: BPF_F_RDONLY_PROG)."""
        out = {"g_denied": map_info(self.denied_fd)["id"], "g_denied_by": map_info(self.by_fd)["id"],
               "g_protect": map_info(self.protect_fd)["id"],
               "g_zones": map_info(self.zones_fd)["id"], "g_hb": map_info(self.hb_fd)["id"]}
        if self.walking:
            out.update(g_zroots=map_info(self.zroots_fd)["id"],
                       g_zdeep=map_info(self.zdeep_fd)["id"])
        return out

    def pin_into(self, path: str) -> None:
        """0.1.2 (gatepin): fija el enlace (y lo negado) dentro del conjunto protegido de la autoprotección. Lo que
        protege ese conjunto lo protege a él: nadie más que el gate o el guardián registrados lo quita, lo mueve ni
        desmonta bpffs; lo negado, solo para leer (sus ids van antes a «ids»: gate_ids). Muerto el gate, el núcleo sigue
        negando mientras el gate vuelve; el gate siguiente lee lo negado y lo sustituye por lo suyo."""
        obj_pin(self.link_fd, os.path.join(path, "g_link"))
        self.pinned = path

    def unpin(self) -> None:
        """Quita lo fijado (el gate deja de decidir en el núcleo: modo observar, otro backend, permisos por ruta)."""
        if self.pinned:
            path, self.pinned = self.pinned, None
            drop_gate_pins(path)

    def close(self) -> None:
        """Suelta los descriptores. Sin fijar, el enlace se suelta y el núcleo deja de preguntar al programa; fijado en
        el conjunto, sigue decidiendo mientras dure el latido o hasta que se quite el conjunto."""
        for name in ("link_fd", "prog_fd", "protect_fd", "denied_fd", "by_fd", "zones_fd", "hb_fd", "zroots_fd",
                     "zdeep_fd"):
            fd = getattr(self, name, -1)
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
                setattr(self, name, -1)


# ── B4: autoprotección (nadie, ni root, mata ni traza a Arx sin la palabra) ──────────────────────────────────────
# Dos programas sobre los mismos mapas, en ganchos LSM:
#   · task_kill: una señal a un proceso de Arx (el guardián, rol 1; el gate, rol 2) desde cualquiera que no sea Arx se
#     niega, salvo: las inofensivas (0, SIGCHLD, SIGCONT, SIGURG, SIGWINCH), la ventana que abre tu palabra, y systemd
#     (pid 1) en lo que necesita: su SIGTERM (cada proceso de Arx decide: apagado, actualización del paquete o tu palabra)
#     y todo cuando el gate lo permite (un apagado en curso, o un guardián colgado: el vigía de systemd tiene que poder
#     reiniciarlo). Al gate, igual: un gate colgado se va él solo antes de que venza su WatchdogSec (gate.py) y systemd
#     lo vuelve a arrancar;
#   · ptrace_access_check: adjuntarse a Arx (ptrace, /proc/<pid>/mem, process_vm_writev) desde fuera de Arx se niega
#     siempre, salvo la ventana; leer (ps, ls -l /proc/<pid>/exe) no se toca.
# Cada negativa cuenta en `tries` (por quién la intentó): el gate lo lee y el guardián lo convierte en un aviso.
SELF_HOOKS = ("bpf_lsm_task_kill", "bpf_lsm_ptrace_access_check", "bpf_lsm_file_open")
# Lab B4 en Debian 13: `systemctl kill -s KILL arx` pasaba. systemd intenta el proceso principal (negado) y después
# escribe en `cgroup.kill` de la unidad: ese SIGKILL lo manda el núcleo y no pasa por task_kill. Lo mismo congelar con
# `cgroup.freeze`. El tercer programa (file_open) niega abrir para escribir esos dos ficheros de los cgroups de Arx (y de
# su slice, arx.slice) a quien no es Arx, con las mismas reglas para systemd. `cgroup.procs` no: systemd escribe en él para
# arrancar la unidad (negarlo podía dejar a Arx sin volver tras un fallo) y sacar a Arx de su cgroup se escribe en el
# del destino.
CGROUP2_MAGIC = 0x63677270
FMODE_WRITE = 0x2
# Revisión A3 (rendimiento): también sus topes. Un memory.high o memory.max rebajado frena al guardián (y lo hace
# reiniciarse), un memory.swap.max a cero le quita el swap y un pids.max de 1 lo deja sin hilos ni procesos. A
# diferencia de kill y freeze (acciones), los topes son atributos que systemd escribe al crear el cgroup de la unidad
# (antes de que el gate los anote) y vuelve a aplicar a una unidad en marcha (set-property, daemon-reload). Los de las
# unidades de Arx y de su slice (ROLE_LIMITS): el guardián y el gate; pid 1, con la ventana de una cuenta, en un apagado
# o con el guardián colgado, como lo demás de Arx; cualquier otro, no. Los de un cgroup de encima que no es de Arx
# (system.slice, mientras una unidad instalada antes aún corre ahí; ROLE_SLICE_LIMITS): pid 1 siempre (el
# administrador los cambia por systemd); el guardián y el gate, también. Con la
# autoprotección puesta, el guardián quita los drop-ins ajenos (selfprotect.keep_units) y el guardián y el gate escriben
# sus topes como los declara su unidad (gate.keep_own_limits).
CG_ACTION_FILES = ("cgroup.kill", "cgroup.freeze")
CG_ATTR_FILES = ("memory.high", "memory.max", "memory.swap.max", "pids.max")
CG_FILES = CG_ACTION_FILES + CG_ATTR_FILES
# Verificación 0.1.2 (S-N6): `cgroup.procs` y `cgroup.threads` NO. En systemd 249-257 el hijo de pid 1 se mete él mismo
# en el cgroup antes del exec (cg_attach_everywhere con pid 0; si falla, 219/CGROUP), y también lo hacen ExecStartPre,
# ExecStopPost y ExecReload: negarlo a quien no es pid 1 dejaba a Arx sin volver tras un fallo. Estar en el cgroup ya no
# hace a nadie Arx (la identidad es el MainPID comprobado y su linaje), y lo ajeno que aparezca dentro lo mata el gate.
HARMLESS_SIGNALS = (0, 17, 18, 23, 28)
SIGTERM = 15
PTRACE_MODE_ATTACH = 0x02
PTRACE_MARK = 255          # en `tries`, «señal» 255 = un ptrace
CG_MARK = 254              # 254 = escribir en cgroup.kill/freeze/procs de Arx
SECRET_MARK = 253          # 253 = abrir el fichero de los secretos TOTP del gate (revisión de L3)
ARXFILE_MARK = 251         # 251 = abrir un fichero que solo lee Arx (el valor de autorización del TPM; L3, M1)
MAX_SECRETS = 8
ROLE_GUARD, ROLE_GATE = 1, 2
ROLE_WATCH = 3   # 0.1.2: el vigía del DNS: protegido como el guardián, sin poder sobre los demás procesos de Arx
# Verificación N4: lo que lanzan el guardián y el gate se protege igual (nadie de fuera lo mata ni lo traza), pero
# como actor solo puede con otros hijos: un nft cambiado o un ld.so.preload no traza al gate ni le manda señales.
ROLE_CHILD = 4
# En el mapa de ficheros de los cgroups: los topes de las unidades de Arx (memory.high, memory.max…), que pid 1 escribe
# solo cuando puede con Arx (ventana, apagado, guardián colgado), y los de los cgroups de encima, que escribe siempre
ROLE_LIMITS = 5
ROLE_SLICE_LIMITS = 6
# el estado: {hasta cuándo dura la ventana, systemd puede, desde cuándo el gate se da por colgado} (CLOCK_MONOTONIC)
STATE_VALUE = 24
GATE_STALE_NS = 9 * 10**9     # sin decir que sigue vivo; por debajo del WatchdogSec=10s de su unidad
MAX_SELF = 512
MAX_TPM_EXES = 64
TRIES_VALUE = 48           # veces, señal, destino, uid/gid, comm[16]


def self_offsets(btf: BTF) -> dict | None:
    out = {"kill": btf.find(BTF.KIND_FUNC, SELF_HOOKS[0]), "ptrace": btf.find(BTF.KIND_FUNC, SELF_HOOKS[1]),
           "open": btf.find(BTF.KIND_FUNC, SELF_HOOKS[2]), "tgid": btf.member("task_struct", "tgid"),
           "f_mode": btf.member("file", "f_mode"), "f_inode": btf.member("file", "f_inode"),
           "i_sb": btf.member("inode", "i_sb"), "i_ino": btf.member("inode", "i_ino"),
           "s_magic": btf.member("super_block", "s_magic"), "s_dev": btf.member("super_block", "s_dev")}
    if not all(v is not None for v in out.values()):
        return None
    out["mkdir"] = btf.find(BTF.KIND_FUNC, MKDIR_HOOK)   # L3-6: opcional (un núcleo sin él sigue con el repaso de 2 s)
    # 0.1.2 · lanzamiento (rev-lanzamiento, N2): opcional. El dentry de inode_setattr va en otra posición según el
    # núcleo (5.14: dentry, attr; 6.3 en adelante: idmap, dentry, attr): se toma de los nombres de su BTF
    out["setattr"] = btf.find(BTF.KIND_FUNC, SETATTR_HOOK)
    out["d_inode"] = btf.member("dentry", "d_inode")
    from arx.modules import kbrake
    params = kbrake.func_params(btf, SETATTR_HOOK) or []
    out["setattr_dentry"] = params.index("dentry") if "dentry" in params else None
    # cgvista (M1): montar encima de lo de los cgroups de Arx (sb_mount: el destino es «path»; move_mount: «to_path»),
    # desde el espacio de montajes de systemd o el de Arx; opcional
    from arx.modules import kshield
    out["p_dentry"] = btf.member("path", "dentry")
    out["nsproxy"] = btf.member("task_struct", "nsproxy")
    out["mnt_ns"] = btf.member("nsproxy", "mnt_ns")
    out["mntns_inum"] = kshield._mntns_inum(btf)
    for key, (hook, arg) in MOUNT_HOOKS.items():
        names = kbrake.func_params(btf, hook) or []
        out[key] = btf.find(BTF.KIND_FUNC, hook)
        out[key + "_arg"] = names.index(arg) if arg in names else None
        # rev-cgvista2 (4): las banderas de sb_mount (un remontaje o un cambio de propagación no pone nada encima)
        out[key + "_flags_arg"] = names.index("flags") if "flags" in names else None
    out["p_mnt"] = btf.member("path", "mnt")
    out["mnt_flags"] = btf.member("vfsmount", "mnt_flags")
    # rev-cgvista3 (3b): volver a montar el superbloque de cgroup2 (sus opciones son de todo el sistema), también por
    # fspick + fsconfig(RECONFIGURE), que no pasa por sb_mount
    names = kbrake.func_params(btf, "bpf_lsm_sb_remount") or []
    out["sb_remount"] = btf.find(BTF.KIND_FUNC, "bpf_lsm_sb_remount")
    out["sb_remount_arg"] = names.index("sb") if "sb" in names else None
    # cgvista4: un montaje NUEVO del superbloque de cgroup2 del sistema (mount -t cgroup2, fsopen + FSCONFIG_CMD_CREATE)
    # aplica sus opciones en get_tree, antes de ningún gancho que lo pueda negar; vfs_get_tree llama a sb_set_mnt_opts
    # justo después, por los dos caminos. Y sb_mount ve el tipo: un montaje nuevo de cgroup2 por mount(2) se niega antes.
    names = kbrake.func_params(btf, "bpf_lsm_sb_set_mnt_opts") or []
    out["sb_set_mnt_opts"] = btf.find(BTF.KIND_FUNC, "bpf_lsm_sb_set_mnt_opts")
    out["sb_set_mnt_opts_arg"] = names.index("sb") if "sb" in names else None
    names = kbrake.func_params(btf, "bpf_lsm_sb_mount") or []
    out["mount_type_arg"] = names.index("type") if "type" in names else None
    cgns, inum = btf.member("nsproxy", "cgroup_ns"), btf.member("cgroup_namespace", "ns")
    nsc = btf.member("ns_common", "inum")
    out["cgroup_ns"] = cgns
    out["cgns_inum"] = None if inum is None or nsc is None else inum + nsc
    # revisión de L3 (R6): opcionales, para negar el TPM a quien no es Arx
    out["i_rdev"] = btf.member("inode", "i_rdev")
    out["real_parent"] = btf.member("task_struct", "real_parent")
    # tercera revisión (T1): el ejecutable de quien abre (task->mm->exe_file->f_inode, con i_sb->s_dev), para dejar
    # pasar lo que PID 1 lanza para usar el TPM (systemd-executor, systemd-cryptsetup, tpm2-abrmd…)
    out["mm"] = btf.member("task_struct", "mm")
    out["exe_file"] = btf.member("mm_struct", "exe_file")
    # rev-gatepin13 (N2): la generación del inodo en la clave de `exes` (un inodo liberado y reutilizado por otro
    # fichero no es el que pasó: ni abre el TPM ni se le niega escribir)
    out["i_generation"] = btf.member("inode", "i_generation")
    # N2 de raíz (con protect.tpm_strict): lo que se escribe por un descriptor de antes o por una proyección compartida
    out["perm"] = btf.find(BTF.KIND_FUNC, "bpf_lsm_file_permission")
    out["mmap"] = btf.find(BTF.KIND_FUNC, "bpf_lsm_mmap_file")
    out["mprot"] = btf.find(BTF.KIND_FUNC, "bpf_lsm_file_mprotect")
    out["vm_flags"] = btf.member("vm_area_struct", "vm_flags")
    out["vm_file"] = btf.member("vm_area_struct", "vm_file")
    # rev-gatepin14 (N1): truncar por la ruta (truncate, O_TRUNC) o por un descriptor (ftruncate)
    out["ptrunc"] = btf.find(BTF.KIND_FUNC, "bpf_lsm_path_truncate")
    out["ftrunc"] = btf.find(BTF.KIND_FUNC, "bpf_lsm_file_truncate")
    out["path_dentry"] = btf.member("path", "dentry")
    out["d_inode"] = btf.member("dentry", "d_inode")
    return out


# La clave de `tries` lleva el tgid en los 22 bits de abajo (PID_MAX_LIMIT es 2^22), encima la clase del intento (los 7
# bits de abajo de r7: la señal, 1-64, o la marca, 233-255) y en los 3 de arriba el hueco: un proceso tiene, por clase,
# TRY_TARGETS huecos con un destino distinto cada uno, y el último para los destinos que no cupieron en ellos. La señal o
# la marca enteras van en el valor. La clave 0 (ningún intento la da: la señal 0 no se niega) cuenta los que no cupieron:
# la pone quien crea o adopta el mapa. Hasta el esquema 3 la clave era el tgid solo, y hasta el 11 la clase tenía 8 bits y
# no había huecos (una marca ponía el bit del primero): el mapa es el mismo y quien lee entiende las tres (drain_tries).
TRY_CLASS_SHIFT, TRY_SLOT_SHIFT = 22, 29
TRY_PID_MASK, TRY_CLASS_MASK = (1 << TRY_CLASS_SHIFT) - 1, 0x7F
TRY_TARGETS = 7
TRIES_LOST = 0
# mientras se construye un programa de los de antes (one_target): con una entrada por proceso y clase, y el último destino
_ONE_TARGET: contextvars.ContextVar = contextvars.ContextVar("arx_one_target", default=False)


@contextlib.contextmanager
def one_target():
    """Lo que se construya dentro, como hasta el esquema 11. También como decorador de un constructor."""
    was = _ONE_TARGET.set(True)
    try:
        yield
    finally:
        _ONE_TARGET.reset(was)


def try_key(tgid: int, kind: int, slot: int = 0) -> bytes:
    """La clave de `tries` de lo que ese proceso intentó de esa clase (una señal o una marca), en ese hueco."""
    return struct.pack("<I", int(tgid) | (int(kind) & TRY_CLASS_MASK) << TRY_CLASS_SHIFT | int(slot) << TRY_SLOT_SHIFT)


def note_in_slot(tries_fd: int, slot: int, first: list, again: list) -> list:
    """Cuenta un intento en el hueco de su destino: el tgid de quien lo hace en [r10+slot], la clase en r7 y el destino en
    r8; sigue en la etiqueta «deny», que va al final. `first` deja en [r10-88, r10-40) el valor de un destino nuevo;
    `again` pone al día el que ya estaba (r6). Conserva r7-r9."""
    def look() -> list:
        return [ld_map_fd(1, tries_fd), mov_reg(2, 10), add_imm(2, slot), call(HELPER_MAP_LOOKUP)]

    def put(flags: int) -> list:
        return [ld_map_fd(1, tries_fd), mov_reg(2, 10), add_imm(2, slot), mov_reg(3, 10), add_imm(3, -88),
                mov_imm(4, flags), call(HELPER_MAP_UPDATE), ("jeq_imm", 0, 0, "deny")]
    out = [
        ldx_w(1, 10, slot),
        mov_reg(2, 7),
        and_imm(2, TRY_CLASS_MASK),
        lsh_imm(2, TRY_CLASS_SHIFT),
        or_reg(1, 2),
        stx_w(10, 1, slot),
    ]
    for _ in range(TRY_TARGETS):
        out += [
            *look(),
            ("jeq_imm", 0, 0, "t_first"),
            mov_reg(6, 0),                      # r6 (el ctx ya no hace falta) = el valor del mapa
            ldx_dw(1, 6, 16),
            ("jeq_reg", 1, 8, "t_again"),
            ldx_w(1, 10, slot),
            add_imm(1, 1 << TRY_SLOT_SHIFT),
            stx_w(10, 1, slot),
        ]
    return out + [
        *look(),                                # el de los demás destinos
        mov_reg(6, 0),
        ("jne_imm", 0, 0, "t_again"),
        "t_first",
        *first,
        *put(BPF_NOEXIST),
        *look(),                                # no se pudo: ¿lo acaba de poner otro hilo?
        ("jeq_imm", 0, 0, "t_rest"),
        mov_reg(6, 0),
        ldx_dw(1, 6, 16),
        ("jeq_reg", 1, 8, "t_again"),
        "t_rest",                               # el hueco es de otro destino, o el mapa está lleno: con los demás
        ldx_w(1, 10, slot),
        mov_imm(2, TRY_TARGETS),
        lsh_imm(2, TRY_SLOT_SHIFT),
        or_reg(1, 2),
        stx_w(10, 1, slot),
        *look(),
        mov_reg(6, 0),
        ("jne_imm", 0, 0, "t_again"),
        *put(BPF_ANY),
        st_w(10, slot, TRIES_LOST),             # no cupo: se cuenta aparte
        *look(),
        ("jeq_imm", 0, 0, "deny"),
        mov_imm(1, 1),
        atomic_add_dw(0, 1, 0),
        ("ja", "deny"),
        "t_again",
        mov_imm(1, 1),
        atomic_add_dw(6, 1, 0),
        *again,
        "deny",
    ]


def _note_try(tries_fd: int, slot: int, label: str | None = "record", comm: int | None = None) -> list:
    """Anota un intento negado, con el tgid de quien lo hace en [r10+slot], su clase en r7 y el destino en r8, uno por
    destino distinto hasta TRY_TARGETS y los demás juntos (note_in_slot); sigue en la etiqueta «deny». Gasta r1-r6,
    [r10+slot] y [r10-88, r10-40). `comm`: el desplazamiento de task_struct.comm, para los tipos de programa que no tienen
    bpf_get_current_comm (el nombre se lee de la tarea)."""
    def name(base: int, at: int) -> list:
        if comm is None:
            return [mov_reg(1, base), add_imm(1, at), mov_imm(2, 16), call(HELPER_COMM)]
        return [call(HELPER_CURRENT_TASK), mov_reg(3, 0), add_imm(3, comm), mov_reg(1, base), add_imm(1, at),
                mov_imm(2, 16), call(HELPER_PROBE_READ_KERNEL)]
    if not _ONE_TARGET.get():
        return ([label] if label else []) + note_in_slot(
            tries_fd, slot,
            [st_dw(10, -88, 1), stx_dw(10, 7, -80), stx_dw(10, 8, -72), call(HELPER_UID_GID), stx_dw(10, 0, -64),
             *name(10, -56)],
            [stx_dw(6, 7, 8), stx_dw(6, 8, 16), call(HELPER_UID_GID), stx_dw(6, 0, 24), *name(6, 32)])
    return ([label] if label else []) + [
        ldx_w(1, 10, slot),
        mov_reg(2, 7),
        lsh_imm(2, TRY_CLASS_SHIFT),
        or_reg(1, 2),
        stx_w(10, 1, slot),
        ld_map_fd(1, tries_fd),
        mov_reg(2, 10), add_imm(2, slot),
        call(HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "new"),
        mov_reg(6, 0),                          # r6 (el ctx ya no hace falta) = el valor del mapa
        mov_imm(1, 1),
        atomic_add_dw(6, 1, 0),
        stx_dw(6, 7, 8),
        stx_dw(6, 8, 16),
        call(HELPER_UID_GID),
        stx_dw(6, 0, 24),
        *name(6, 32),
        ("ja", "deny"),
        "new",
        st_dw(10, -88, 1),
        stx_dw(10, 7, -80),
        stx_dw(10, 8, -72),
        call(HELPER_UID_GID),
        stx_dw(10, 0, -64),
        *name(10, -56),
        ld_map_fd(1, tries_fd),
        mov_reg(2, 10), add_imm(2, slot),
        mov_reg(3, 10), add_imm(3, -88),
        mov_imm(4, BPF_ANY),
        call(HELPER_MAP_UPDATE),
        ("jeq_imm", 0, 0, "deny"),
        st_w(10, slot, TRIES_LOST),             # no cupo: se cuenta aparte
        ld_map_fd(1, tries_fd),
        mov_reg(2, 10), add_imm(2, slot),
        call(HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "deny"),
        mov_imm(1, 1),
        atomic_add_dw(0, 1, 0),
        "deny",
    ]


def _self_tail(protect_fd: int, state_fd: int, tries_fd: int, pid1_rules: bool, sigterm_ok: bool = True,
               strict_slot: int | None = None, target_is_task: bool = True) -> list:
    """Lo común tras saber que el destino (r8) es de Arx, con r7 = señal (o PTRACE_MARK) y el rol en [r10-8].
    `strict_slot`: con él, lo de fuera se anota igual pero solo se niega si en [r10+strict_slot] hay un 1 (T1: el
    TPM, por omisión, se avisa). `target_is_task`: r8 es el tgid de un proceso (una señal, ptrace) y «el propio
    proceso» pasa. Si r8 es un inodo o un número de dispositivo (ficheros de cgroup, mkdir, dispositivos), no: un
    proceso cuyo pid coincidiera con ese número (se puede buscar a base de fork) pasaba como si fuera el destino."""
    out = [
        call(HELPER_PID_TGID),
        rsh_imm(0, 32),
        mov_reg(9, 0),                          # r9 = quién lo intenta (tgid)
    ]
    if target_is_task:
        out += [("jeq_reg", 9, 8, "allow")]     # el propio proceso
    out += [
        stx_w(10, 9, -12),
        ld_map_fd(1, protect_fd),
        mov_reg(2, 10), add_imm(2, -12),
        call(HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "outsider"),
        ldx_w(5, 0, 0),
        ("jeq_imm", 5, ROLE_WATCH, "outsider"),  # el vigía del DNS: sobre otros de Arx, como uno de fuera
        ("jne_imm", 5, ROLE_CHILD, "allow"),    # el guardián o el gate
        ldx_w(4, 10, -8),
        ("jeq_imm", 4, ROLE_CHILD, "allow"),    # un hijo, sobre otro hijo (timeout, una tubería)
        "outsider",
        call(HELPER_KTIME),
        stx_dw(10, 0, -24),
        st_w(10, -28, 0),
        ld_map_fd(1, state_fd),
        mov_reg(2, 10), add_imm(2, -28),
        call(HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "record"),
        ldx_dw(1, 0, 0),                        # hasta cuándo dura la ventana de tu palabra
        ldx_dw(2, 10, -24),
        ("jgt_reg", 1, 2, "allow"),
        ldx_dw(3, 0, 8),                        # ¿systemd puede con el guardián? (apagado o guardián colgado)
    ]
    if pid1_rules:
        # systemd: su SIGTERM (lo decide el proceso de Arx) y, con cualquier papel de destino, lo demás solo cuando el gate
        # se lo permite (un apagado en curso o un guardián colgado)
        out += [("jne_imm", 9, 1, "record")]
        if sigterm_ok:
            out += [("jeq_imm", 7, SIGTERM, "allow")]
        out += [
            ldx_w(4, 10, -8),
            ("jeq_imm", 4, ROLE_SLICE_LIMITS, "allow"),   # los topes de un cgroup de encima que no es de Arx
            ("jne_imm", 3, 0, "allow"),
            # el gate, colgado (lleva GATE_STALE_NS sin decir que sigue vivo): su WatchdogSec lo mata y lo vuelve a
            # arrancar
            ("jne_imm", 4, ROLE_GATE, "record"),
            ldx_dw(1, 0, 16),
            ("jeq_imm", 1, 0, "record"),
            ldx_dw(2, 10, -24),
            ("jgt_reg", 2, 1, "allow"),
        ]
    # tries[{quién, clase}] = {veces, señal, destino, uid/gid, comm[16]}: el nombre y la cuenta se toman aquí, en el núcleo
    # (un `kill` dura milisegundos: cuando el gate lo lee de /proc ya no está)
    out += _note_try(tries_fd, -12)
    if strict_slot is not None:
        out += [ldx_w(1, 10, strict_slot), ("jeq_imm", 1, 0, "allow")]
    out += [
        mov_imm(0, -EPERM),
        exit_(),
        "allow",
        mov_imm(0, 0),
        exit_(),
    ]
    return out


def _target(off: dict, protect_fd: int) -> list:
    """r8 = tgid del destino (primer argumento: task_struct *); si no es de Arx, permitir. Su rol, en [r10-8]."""
    return [
        ldx_dw(1, 6, 0),
        ldx_w(8, 1, off["tgid"]),
        stx_w(10, 8, -4),
        ld_map_fd(1, protect_fd),
        mov_reg(2, 10), add_imm(2, -4),
        call(HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "allow"),
        ldx_w(3, 0, 0),
        stx_w(10, 3, -8),
    ]


def cgfile_program(off: dict, protect_fd: int, state_fd: int, tries_fd: int, files_fd: int) -> bytes:
    """file_open: abrir PARA ESCRIBIR un fichero de control de un cgroup de Arx (su inodo, en `files`, con el rol de
    su unidad). r8 = inodo (lo que se anota como «destino»), r7 = CG_MARK."""
    return assemble([
        mov_reg(6, 1),
        ldx_dw(1, 6, 0),                       # file
        ldx_w(2, 1, off["f_mode"]),
        and_imm(2, FMODE_WRITE),
        ("jeq_imm", 2, 0, "allow"),
        ldx_dw(2, 1, off["f_inode"]),
        ("jeq_imm", 2, 0, "allow"),
        ldx_dw(3, 2, off["i_sb"]),
        ldx_dw(3, 3, off["s_magic"]),
        ("jne_imm", 3, CGROUP2_MAGIC, "allow"),
        ldx_dw(8, 2, off["i_ino"]),
        stx_dw(10, 8, -40),
        ld_map_fd(1, files_fd),
        mov_reg(2, 10), add_imm(2, -40),
        call(HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "allow"),
        ldx_w(3, 0, 0),
        stx_w(10, 3, -8),                      # el rol de la unidad dueña del fichero
        mov_imm(7, CG_MARK),
        *_self_tail(protect_fd, state_fd, tries_fd, pid1_rules=True, sigterm_ok=False, target_is_task=False),
    ])


# ── los secretos TOTP del gate, en el núcleo y fijados en bpffs (verificación de 0c8abc4, punto 2) ──────────────────
# Antes el programa vivía con el descriptor del gate: `systemctl stop arx-gate` y root leía el fichero. Ahora es un
# CONJUNTO propio fijado en bpffs (/sys/fs/bpf/arx-sec-<n>): sobrevive a la parada del gate, y el propio LSM lo protege.
# Cinco programas sobre seis mapas:
#   · file_open: abrir (para lo que sea) un fichero de `files` (inodo y dispositivo) solo lo puede el GATE registrado;
#   · inode_unlink e inode_rename: quitar o mover lo fijado (`pins`: cada fichero del conjunto y su directorio) solo el
#     gate registrado, o nadie registrado (vacante);
#   · sb_umount: desmontar el bpffs que lo guarda (`pins`, inodo 0), lo mismo; la copia de ese montaje en el espacio de
#     montajes de un servicio, si quitarla no llega a ningún otro, se deja (systemd la quita al darle un /sys nuevo);
#   · bpf_map: un descriptor PARA ESCRIBIR en uno de sus mapas (`ids`) solo el gate o el guardián registrados (vacante,
#     nadie: solo se descarta).
#     Para leer, cualquiera (bpftool sigue listando). Lo que manda va siempre en las CLAVES (un iterador de mapas puede
#     cambiar valores con un descriptor de solo lectura, nunca claves).
# «Registrado» = la clave {tgid, rol, comienzo en ticks} en `who`: el número del proceso y cuándo nació (el comienzo del
# líder del grupo, start_boottime / 10 ms, lo mismo que /proc/<pid>/stat), así un pid reutilizado no hereda nada.
# «Vacante» = sin la clave 0 en `occupied`: lo deja así el último proceso de Arx que se va por una salida aceptada (tu
# cuenta, la protección apagada, un apagado, una actualización del paquete); si mueren a la fuerza, queda ocupado y
# nadie lee los secretos hasta reiniciar el servidor (falla cerrado). Cada intento negado cuenta en `tries`, también con
# el gate parado: el siguiente lo lee y avisa.
SEC_HOOKS = {"open": "bpf_lsm_file_open", "unlink": "bpf_lsm_inode_unlink", "rename": "bpf_lsm_inode_rename",
             "umount": "bpf_lsm_sb_umount", "map": "bpf_lsm_bpf_map", "kill": "bpf_lsm_task_kill",
             "ptrace": "bpf_lsm_ptrace_access_check", "ioctl": "bpf_lsm_file_ioctl", "lock": "bpf_lsm_file_lock",
             "ioctl32": "bpf_lsm_file_ioctl_compat", "bpf": "bpf_lsm_bpf", "prog": "bpf_lsm_bpf_prog",
             # 0.1.2 · pinroot (ROOT_SCHEMA): el conjunto guarda también dónde vive
             "rmdir": "bpf_lsm_inode_rmdir", "mkdir": "bpf_lsm_inode_mkdir", "symlink": "bpf_lsm_inode_symlink",
             "create": "bpf_lsm_inode_create", "link": "bpf_lsm_inode_link", "renin": "bpf_lsm_inode_rename",
             "mount": "bpf_lsm_sb_mount", "mvmount": "bpf_lsm_move_mount", "free": "bpf_lsm_task_free",
             # los árboles de Arx (sus programas se añaden con claves tree_<x>); la muerte del gate
             "tree_free": "bpf_lsm_task_free", "tree_unlink": "bpf_lsm_inode_unlink", "tree_rmdir": "bpf_lsm_inode_rmdir",
             "tree_rename": "bpf_lsm_inode_rename", "tree_ptrunc": "bpf_lsm_path_truncate",
             "tree_ftrunc": "bpf_lsm_file_truncate", "tree_link": "bpf_lsm_inode_link",
             "tree_open": "bpf_lsm_file_open", "tree_setattr": "bpf_lsm_inode_setattr",
             "sigio": "bpf_lsm_file_send_sigiotask", "limit": "bpf_lsm_task_setrlimit",
             "switch": "bpf_lsm_file_open", "core": "bpf_lsm_locked_down", "kread": "bpf_lsm_kernel_read_file",
             "kload": "bpf_lsm_kernel_load_data", "swap": "bpf_lsm_file_open", "trace": "bpf_lsm_bpf",
             "probe": "bpf_lsm_perf_event_alloc",
             "claim": "bpf_lsm_bpf",               # el valor de salida del conjunto (sec_claim_program)
             # las versiones de recuperación (keepguard)
             "keep_unlink": "bpf_lsm_inode_unlink", "keep_rmdir": "bpf_lsm_inode_rmdir",
             "keep_create": "bpf_lsm_inode_create", "keep_mkdir": "bpf_lsm_inode_mkdir",
             "keep_mknod": "bpf_lsm_inode_mknod", "keep_symln": "bpf_lsm_inode_symlink",
             "keep_rename": "bpf_lsm_inode_rename", "keep_link": "bpf_lsm_inode_link",
             "keep_open": "bpf_lsm_file_open", "keep_attr": "bpf_lsm_inode_setattr",
             "keep_ioctl": "bpf_lsm_file_ioctl", "keep_ioctl32": "bpf_lsm_file_ioctl_compat",
             "keep_mount": "bpf_lsm_sb_mount", "keep_mvmnt": "bpf_lsm_move_mount",
             "keep_perm": "bpf_lsm_inode_permission"}
KEEP_HOOKS = tuple(h for h in SEC_HOOKS if h.startswith("keep_"))
SEC_MAPS = ("who", "files", "pins", "ids", "occupied", "tries")
SEC_LINKS = ("l_open", "l_unlink", "l_rename", "l_umount", "l_map", "l_kill", "l_ptrace", "l_ioctl", "l_lock",
             "l_ioctl32", "l_bpf", "l_prog", "l_rmdir", "l_mkdir", "l_symlink", "l_create", "l_link", "l_renin",
             "l_mount", "l_mvmount", "l_free", "l_tree_free", "l_tree_unlink", "l_tree_rmdir", "l_tree_rename",
             "l_tree_ptrunc", "l_tree_ftrunc", "l_tree_link", "l_tree_open", "l_tree_setattr",
             "l_sigio", "l_limit", "l_switch", "l_core", "l_kread", "l_kload", "l_swap", "l_trace", "l_probe",
             "l_claim", *(f"l_{h}" for h in KEEP_HOOKS))
SEC_SYSCTL = "c_sysctl"     # el programa de sysctl del gate (sysctlguard), fijado en el conjunto: no tiene enlace
# revisión gatepin (rev-gatepin7): un descriptor de un fichero de `files` que alguien no registrado llegue a tener (el
# reto del relevo pasa uno sin acceso por SCM_RIGHTS) no sirve para ioctl (FS_IOC_SETFLAGS: inmutable) ni para flock,
# bloqueos o arrendamientos (F_SETLEASE): file_ioctl y file_lock con la misma regla que file_open
SEC_FD_GUARD = ("l_ioctl", "l_lock")
# rev-gatepin8 (G1): el esquema del conjunto, en el valor de la clave 0 de `occupied` (los programas solo miran que esté).
# Los programas de un conjunto son los del gate que lo creó: 1 = sin generación en las claves de `files` (hasta 85c5ba40,
# y los de release); 2 = con generación (buscan con ella y sin ella); 3 = el de rename mira también el destino
# (sec_rename_program); 4 = la clave de `tries` lleva también la clase del intento (_note_try); 5 = también
# file_ioctl_compat (los ioctl de 32 bits), con la regla de file_ioctl; SYSCTL_SCHEMA = l_bpf, l_prog y los mapas `knobs` y
# `judged` (sysctlguard); ROOT_SCHEMA = el conjunto guarda dónde vive (pinroot: sus programas, `lead` y `gone`); los demás,
# donde se definen. Un gate que adopta uno de esquema menor pone sus programas encima (upgrade_programs)
SYSCTL_SCHEMA = 6
GEN_SCHEMA = 2             # desde aquí los programas buscan la generación en «files»
# 0.1.2 (gatepin): el relevo del gate en una actualización (gaterelay) se registra con su propio rol: pide los mapas del
# conjunto como el guardián, y nadie de fuera (ni pid 1) lo mata, lo para ni lo traza (sec_kill/sec_ptrace)
ROLE_RELAY = 5
# si un núcleo no los acepta, el conjunto se crea igual (sin la guarda del relevo; sin la de ioctl y bloqueos, el relevo no
# da el reto y no atiende cuentas; sin los de pinroot, el conjunto no guarda dónde vive, como hasta el esquema 6)
SEC_OPTIONAL_HOOKS = ("kill", "ptrace", "ioctl", "lock", "ioctl32", "bpf", "prog",
                      "rmdir", "mkdir", "symlink", "create", "link", "renin", "mount", "mvmount", "free",
                      "tree_free", "tree_unlink", "tree_rmdir", "tree_rename", "tree_ptrunc",
                      "tree_ftrunc", "tree_link", "tree_open", "tree_setattr",
                      "sigio", "limit", "switch", "core", "kread", "kload", "swap", "trace", "probe",
                      "claim", *KEEP_HOOKS)                       # los de los árboles:
                                                                             # file_truncate, desde Linux 6.2)
RELAY_OK_SIGNALS = (0, 17, 18, 23, 28, 15, 2)   # las inofensivas, y SIGTERM y SIGINT (decide él: StopPolicy)
PIN_MARK = 250             # 250 = quitar, mover o desmontar lo fijado de los secretos (252 es el TPM, L3)
MAPW_MARK = 249            # 249 = pedir un descriptor para escribir en sus mapas (251 es tpm-auth.key, L3)
SWITCH_MARK, SYSRQ_MARK = 245, 244   # un interruptor del núcleo (ftguard) o kernel.sysrq (sysctlguard)
CGBPF_MARK = 241           # 241 = poner o quitar un programa de sysctl en un cgroup (sec_bpf_program), o tener uno que cambia lo
#                            que escriben los demás (sec_prog_program: el destino es SET_NEW_VALUE)
NSEC_PER_TICK = 10_000_000  # /proc da el comienzo en ticks de USER_HZ = 100
HELPER_CURRENT_TASK, HELPER_PROBE_READ_KERNEL = 35, 113
PROG_TYPE_CGROUP_SYSCTL, PROG_TYPE_EXT = 23, 28
SET_NEW_VALUE = 104        # bpf_sysctl_set_new_value
JUDGE_MAX = 2048           # las instrucciones que sec_prog_program mira de un programa
BPF_FS_MAGIC = 0xCAFE4A11
FMODE_WRITE_BIT = 0x2
# 0.1.2 (gatesign): «files» guarda el fichero de los secretos (dos mientras se reescribe), tpm-auth.key y las cinco llaves
# que firman (una más mientras una sustituye a otra): con 8 no quedaba margen. Un conjunto de antes (de este arranque,
# adoptado en un relevo) conserva el tamaño con que se creó: el tope de cada conjunto es el de su mapa (files_cap).
# «ids» lleva los mapas del conjunto, los que duran más que un gate (KEPT_IDS) y los del backend de dos gates a la vez
# (el que se va y el que llega): con 32 no cabían; uno heredado con menos sitio se rehace (ids_short)
MAX_WHO, MAX_SEC_FILES, MAX_PINS, MAX_IDS = 8, 16, 32, 64
# 0.1.2 · pinroot: cualquier directorio con el prefijo de los conjuntos (PIN_PREFIX) contaba como un conjunto de Arx; con
# Arx parado, root fabricaba uno al lado del de verdad (el gate siguiente lo esperaba, o creía el traspaso que llevara).
# Ahora cada conjunto guarda dónde vive, con sus programas en el núcleo aunque Arx esté parado: crear en CUALQUIER bpffs
# un nombre con el prefijo (mkdir, symlink, un fichero fijado, un enlace o renombrar hacia él) solo lo hace su gate
# registrado, o nadie lo impide si el conjunto está vacante o su gate y su relevo ya no viven (un Arx que murió a la
# fuerza no impide reinstalar en el mismo arranque); montar sobre su directorio o sobre algo de dentro, y quitar su
# directorio, solo el gate registrado o vacante (como quitar o mover lo de dentro). «Su gate y su relevo»: las claves
# de `lead` (las pone quien se registra con ese rol) que siguen en `who` y que `gone` no da por muertas: el programa de
# task_free apunta allí al líder de un proceso registrado que se libera. `gone` solo da descriptor al registrado
# (IDS_ANY_FD): nadie de fuera lo escribe con un programa suyo para abrir la creación.
ROOT_SCHEMA = 7
TREE_SCHEMA = 8            # los árboles de Arx: sus mapas (SEC_NEW_MAPS) y sus programas (tree_<x>)
TREE_WHO_SCHEMA = 9        # los mismos árboles; sus programas miran a los registrados antes que nada (_tree_rule)
# l_sigio y l_limit (procguard), l_switch y el mapa `killed`; l_core, l_kread, l_kload, l_swap, l_trace, l_probe y los
# mapas `core`, `coreok` y `swaps` (coreguard)
CORE_SCHEMA = 10
VOUCH_SCHEMA = 11          # los mismos de coreguard, con los paquetes comprobados: el mapa `corepid`, y `coreok` más grande
TRY_SCHEMA = 12            # los intentos en `tries`, uno por destino distinto (note_in_slot): el mapa es el mismo
KEEP_SCHEMA = 13           # las versiones de recuperación: el mapa `keep` y los programas de keepguard
LOOK_SCHEMA = 14           # al abrir lo del conjunto, lo negado al guardián registrado no va a `tries`
DM_SCHEMA = 15             # las instantáneas de LVM (keepguard._tables), y `keep` más grande
GLANCE_SCHEMA = 16         # el guardián registrado abre cualquier programa de sysctl (sec_prog_program)
HALF_SCHEMA = 17           # el mapa `half`: el valor de las dos mitades del TPM entre un gate y el siguiente; y adjuntarse a
                           # PID 1 mientras lo guarda (PID1_HOLDS, ptrace_program)
EXIT_SCHEMA = 18           # el mapa `exit` (el valor de salida) y el programa que lo admite (sec_claim_program)
RMDIR_SCHEMA = 19          # quitar un directorio de los árboles se apunta con su propia marca (tree_rmdir_program)
SET_SCHEMA = RMDIR_SCHEMA
ROOT_MARK = 246            # 246 = crear en bpffs algo con el nombre de un conjunto de los secretos (247 es EXEW_MARK)
LEAD_GATE, LEAD_RELAY = 0, 1
MAX_GONE = 64
ROOT_NAME_HOOKS = ("mkdir", "symlink", "create", "link", "renin")
ROOT_MOUNT_HOOKS = ("mount", "mvmount")
# El montaje de bpffs del servidor, en `pins`: su mnt_id es el valor de la clave (inodo 0, dispositivo), y cuenta solo si
# está también la clave (mnt_id, dispositivo, PIN_MOUNT), que solo escribe quien puede escribir en el mapa. Sin saberlo,
# MOUNT_UNKNOWN: ninguna copia se quita
PIN_MOUNT = 1
MOUNT_UNKNOWN = 1


def sec_offsets(btf: BTF) -> dict | None:
    out = {hook: btf.find(BTF.KIND_FUNC, name) for hook, name in SEC_HOOKS.items()}
    out.update({"group_leader": btf.member("task_struct", "group_leader"),
                "start": btf.member("task_struct", "start_boottime") or btf.member("task_struct", "real_start_time"),
                "f_inode": btf.member("file", "f_inode"), "i_ino": btf.member("inode", "i_ino"),
                "i_sb": btf.member("inode", "i_sb"), "s_dev": btf.member("super_block", "s_dev"),
                "i_generation": btf.member("inode", "i_generation"),
                "d_inode": btf.member("dentry", "d_inode"), "mnt_sb": btf.member("vfsmount", "mnt_sb"),
                "map_id": btf.member("bpf_map", "id"), "tgid": btf.member("task_struct", "tgid")})
    # pinroot: lo que necesitan los programas de ROOT_SCHEMA; sin ello, el gancho no se usa (como uno opcional que el
    # núcleo no admite)
    extra = {"s_magic": btf.member("super_block", "s_magic"), "d_name": btf.member("dentry", "d_name"),
             "qstr_name": btf.member("qstr", "name"), "p_dentry": btf.member("path", "dentry"),
             "d_parent": btf.member("dentry", "d_parent"), "pid": btf.member("task_struct", "pid"),
             "real_parent": btf.member("task_struct", "real_parent"), "f_path": btf.member("file", "f_path"),
             "f_mode": btf.member("file", "f_mode"), "ia_valid": btf.member("iattr", "ia_valid")}
    from arx.modules import kbrake
    # la posición del dentry en inode_setattr cambia con el núcleo (como en self_offsets); el iattr va detrás
    params = (kbrake.func_params(btf, SETATTR_HOOK) or []) if out["tree_setattr"] is not None else []
    extra["setattr_dentry"] = params.index("dentry") if "dentry" in params else None
    trees = tuple(h for h in SEC_HOOKS if h.startswith("tree_") and h != "tree_free")   # los de los árboles (_tree_rule)
    need = {"s_magic": ROOT_NAME_HOOKS, "d_name": ROOT_NAME_HOOKS + trees, "qstr_name": ROOT_NAME_HOOKS + trees,
            "p_dentry": ROOT_MOUNT_HOOKS + ("tree_ptrunc", "tree_ftrunc"), "d_parent": ROOT_MOUNT_HOOKS + trees,
            "pid": ("free", "tree_free"), "real_parent": trees, "f_path": ("tree_ftrunc",),
            "f_mode": ("tree_open",), "ia_valid": ("tree_setattr",), "setattr_dentry": ("tree_setattr",)}
    for k, hooks in need.items():
        if extra[k] is None:
            for h in hooks:
                out[h] = None
    out.update(extra)
    # sec_umount_program: struct mount (el argumento es su miembro mnt). Sin alguno, niega para cualquier copia
    mount = {"m_mnt": btf.member("mount", "mnt"), "m_id": btf.member("mount", "mnt_id"),
             "m_group": btf.member("mount", "mnt_group_id"), "m_parent": btf.member("mount", "mnt_parent")}
    out.update(mount)
    prog = {"p_type": btf.member("bpf_prog", "type"), "p_len": btf.member("bpf_prog", "len"),
            "p_insns": btf.member("bpf_prog", "insnsi"), "p_aux": btf.member("bpf_prog", "aux"),
            "a_id": btf.member("bpf_prog_aux", "id"), "a_dst": btf.member("bpf_prog_aux", "saved_dst_prog_type")}
    entry, inode = btf.member("proc_inode", "sysctl_entry"), btf.member("proc_inode", "vfs_inode")
    switch = {"f_mode": btf.member("file", "f_mode"), "s_magic": btf.member("super_block", "s_magic"),
              "sysctl_entry": None if entry is None or inode is None else entry - inode,
              "procname": btf.member("ctl_table", "procname")}
    from arx.modules import coreguard, keepguard, kshield
    guarded, more = coreguard.needs(btf)
    kept = keepguard.needs(btf)
    if None in (*kept.values(), *(out[k] for k in ("p_dentry", "d_parent", "real_parent", "f_path", "f_mode"))):
        out.update(dict.fromkeys(KEEP_HOOKS))
    if out["setattr_dentry"] is None:
        out["keep_attr"] = None
    bt = kshield.btrfs_offsets(btf) if getattr(btf, "data", None) else {}
    more["btrfs"] = bt if kshield._vt_subvol_ready(bt) else None
    if more["btrfs"] is None:
        out[keepguard.LAZY] = None
    if any(v is None for k, v in out.items() if k not in SEC_OPTIONAL_HOOKS and k not in extra and k not in mount):
        return None
    # sec_claim_program mira que quien lo presenta corre en la unidad del gate (coreguard._starting)
    claim = {k: more.get(k) for k in coreguard.WHERE_UNIT}
    for hook, needs in (("prog", prog), ("switch", switch), ("claim", claim), *guarded.items()):
        if None in needs.values():
            out[hook] = None
    return {**more, **kept, **guarded["core"], **guarded["swap"], **guarded["probe"], **out, **prog, **switch}


def _sec_who(off: dict, who_fd: int, roles: tuple, yes: str) -> list:
    """Salta a `yes` si quien corre está registrado en `who` con alguno de esos roles. Deja su tgid en [r10-16]."""
    out = [
        call(HELPER_PID_TGID), rsh_imm(0, 32), stx_w(10, 0, -16),
        call(HELPER_CURRENT_TASK),
        mov_reg(3, 0), add_imm(3, off["group_leader"]),
        mov_reg(1, 10), add_imm(1, -24), mov_imm(2, 8),
        call(HELPER_PROBE_READ_KERNEL),                # [r10-24] = task->group_leader
        ldx_dw(3, 10, -24), add_imm(3, off["start"]),
        mov_reg(1, 10), add_imm(1, -8), mov_imm(2, 8),
        call(HELPER_PROBE_READ_KERNEL),                # [r10-8] = el comienzo del líder, en ns de CLOCK_BOOTTIME
        ldx_dw(1, 10, -8), div_imm(1, NSEC_PER_TICK), stx_dw(10, 1, -8),
    ]
    for role in roles:
        out += [st_w(10, -12, role), ld_map_fd(1, who_fd), mov_reg(2, 10), add_imm(2, -16),
                call(HELPER_MAP_LOOKUP), ("jne_imm", 0, 0, yes)]
    return out


def _sec_vacant(occupied_fd: int, yes: str) -> list:
    return [st_w(10, -44, 0), ld_map_fd(1, occupied_fd), mov_reg(2, 10), add_imm(2, -44),
            call(HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, yes)]


def _sec_tail(tries_fd: int) -> list:
    """r7 = marca, r8 = destino; el tgid en [r10-16]. Cuenta en `tries` y niega."""
    return [
        *_note_try(tries_fd, -16),
        mov_imm(0, -EPERM),
        exit_(),
        "allow",
        mov_imm(0, 0),
        exit_(),
    ]


def sec_open_program(off: dict, m: dict) -> bytes:
    """file_open: un fichero de `files` solo lo abre el gate registrado, o el relevo de una actualización (ni root, ni
    pid 1, ni el guardián, ni con la ventana: nadie más los necesita). Lo negado se cuenta en `tries`, menos lo del
    guardián registrado: al vigilar los ficheros del sistema, el núcleo le abre también estos."""
    return assemble([
        mov_reg(6, 1),
        ldx_dw(1, 6, 0),                       # file
        ldx_dw(2, 1, off["f_inode"]),
        ("jeq_imm", 2, 0, "allow"),
        ldx_dw(8, 2, off["i_ino"]),
        stx_dw(10, 8, -40),
        ldx_dw(3, 2, off["i_sb"]),
        ldx_w(9, 3, off["s_dev"]),
        stx_w(10, 9, -32),
        ldx_w(4, 2, off["i_generation"]),      # lab de gatepin: la generación (un inodo reutilizado no es el mismo)
        stx_w(10, 4, -28),
        ld_map_fd(1, m["files"]),
        mov_reg(2, 10), add_imm(2, -40),
        call(HELPER_MAP_LOOKUP),
        ("jne_imm", 0, 0, "listed"),
        st_w(10, -28, 0),                      # lo que se apuntó sin generación (cgroupfs)
        ld_map_fd(1, m["files"]),
        mov_reg(2, 10), add_imm(2, -40),
        call(HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "allow"),
        "listed",
        # gatepin (revisión M5): el relevo de una actualización atiende las cuentas con esos secretos mientras no hay gate
        *_sec_who(off, m["who"], (ROLE_GATE, ROLE_RELAY), "allow"),
        st_w(10, -12, ROLE_GUARD), ld_map_fd(1, m["who"]), mov_reg(2, 10), add_imm(2, -16),
        call(HELPER_MAP_LOOKUP), ("jne_imm", 0, 0, "guard"),
        mov_imm(7, SECRET_MARK),
        *_sec_tail(m["tries"]),
        "guard",
        mov_imm(0, -EPERM),
        exit_(),
    ])


def arxfile_program(off: dict, protect_fd: int, tries_fd: int, secrets_fd: int) -> bytes:
    """file_open (cuarta revisión de L3, M1): los ficheros que solo lee Arx (el valor de autorización de lo que Arx
    sella en el TPM): el guardián y el gate (su rol en `protect`, no el de un hijo suyo). Root, pid 1 y cualquier
    otro, no. Lo negado se anota en `tries` (ARXFILE_MARK). La misma forma que secret_program (de la pista cuentas),
    con el gate Y el guardián."""
    return assemble([
        mov_reg(6, 1),
        ldx_dw(1, 6, 0),                       # file
        ldx_dw(2, 1, off["f_inode"]),
        ("jeq_imm", 2, 0, "allow"),
        ldx_dw(8, 2, off["i_ino"]),
        stx_dw(10, 8, -40),
        ldx_dw(3, 2, off["i_sb"]),
        ldx_w(9, 3, off["s_dev"]),             # r9 = dispositivo (sb->s_dev)
        ld_map_fd(1, secrets_fd),
        mov_reg(2, 10), add_imm(2, -40),
        call(HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "allow"),
        ldx_w(3, 0, 0),
        ("jne_reg", 3, 9, "allow"),            # el mismo número de inodo en otro sistema de ficheros: no es él
        call(HELPER_PID_TGID),
        rsh_imm(0, 32),
        stx_w(10, 0, -12),
        ld_map_fd(1, protect_fd),
        mov_reg(2, 10), add_imm(2, -12),
        call(HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "record"),
        ldx_w(5, 0, 0),
        ("jeq_imm", 5, ROLE_WATCH, "record"),  # el vigía del DNS, como un hijo: no
        ("jne_imm", 5, ROLE_CHILD, "allow"),   # el guardián o el gate
        "record",
        mov_imm(7, ARXFILE_MARK),
        *_note_try(tries_fd, -12, label=None),
        mov_imm(0, -EPERM),
        exit_(),
        "allow",
        mov_imm(0, 0),
        exit_(),
    ])


# 0.1.2 · lim-confianza (L3-6): `inode_mkdir` bajo los cgroups de Arx. Root creaba `arx.service/x` y metía ahí lo que
# quisiera; el gate lo mataba en su repaso de 2 s (S-N3), pero esos dos segundos el proceso estaba en el árbol de Arx.
# Ahora el núcleo niega crear un subcgroup dentro de las unidades de Arx a quien no es Arx (con las reglas de pid 1:
# systemd no crea subcgroups en una unidad sin Delegate=, y si lo hiciera, pid 1 pasa). El directorio de cada unidad va
# en el mismo mapa que sus ficheros de control (un directorio nunca se abre para escribir: cgfile_program no lo toca).
MKDIR_HOOK = "bpf_lsm_inode_mkdir"


def mkdir_program(off: dict, protect_fd: int, state_fd: int, tries_fd: int, files_fd: int) -> bytes:
    """inode_mkdir(dir, dentry, mode): crear un directorio dentro de un cgroup de Arx (el inodo del padre, en `files`).
    r8 = inodo del padre (lo que se anota como «destino»), r7 = CG_MARK."""
    return assemble([
        mov_reg(6, 1),
        ldx_dw(2, 6, 0),                       # dir (el inodo del padre)
        ldx_dw(3, 2, off["i_sb"]),
        ldx_dw(3, 3, off["s_magic"]),
        ("jne_imm", 3, CGROUP2_MAGIC, "allow"),
        ldx_dw(8, 2, off["i_ino"]),
        stx_dw(10, 8, -40),
        ld_map_fd(1, files_fd),
        mov_reg(2, 10), add_imm(2, -40),
        call(HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "allow"),
        ldx_w(3, 0, 0),
        stx_w(10, 3, -8),                      # el rol de la unidad dueña del directorio
        mov_imm(7, CG_MARK),
        *_self_tail(protect_fd, state_fd, tries_fd, pid1_rules=True, sigterm_ok=False, target_is_task=False),
    ])


# 0.1.2 · lanzamiento (rev-lanzamiento, N2): `inode_setattr` sobre lo de los cgroups de Arx. La identidad del proceso
# principal se coteja con la hora de creación del cgroup de su unidad (selfprotect._launch_anchor), y root cambiaba
# esas horas con touch (utimensat) o el dueño y los permisos con chown/chmod. Ahora el núcleo lo niega a quien no es
# Arx en los directorios de las unidades de Arx y en sus ficheros de control (los mismos inodos de `files`), con las
# reglas de pid 1 (systemd no cambia atributos de los cgroups de una unidad sin Delegate=; si lo hiciera, pid 1 pasa en
# lo que puede tocar). Opcional: si el núcleo no lo admite, el ancla sigue acotada entre su suelo y su techo.
SETATTR_HOOK = "bpf_lsm_inode_setattr"


def setattr_program(off: dict, protect_fd: int, state_fd: int, tries_fd: int, files_fd: int) -> bytes:
    """inode_setattr(…, dentry, attr): cambiar las horas, el dueño o los permisos de un inodo de un cgroup de Arx (en
    `files`). r8 = el inodo (lo que se anota como «destino»), r7 = CG_MARK."""
    return assemble([
        mov_reg(6, 1),
        ldx_dw(2, 6, 8 * off["setattr_dentry"]),   # dentry
        ("jeq_imm", 2, 0, "allow"),
        ldx_dw(2, 2, off["d_inode"]),
        ("jeq_imm", 2, 0, "allow"),
        ldx_dw(3, 2, off["i_sb"]),
        ldx_dw(3, 3, off["s_magic"]),
        ("jne_imm", 3, CGROUP2_MAGIC, "allow"),
        ldx_dw(8, 2, off["i_ino"]),
        stx_dw(10, 8, -40),
        ld_map_fd(1, files_fd),
        mov_reg(2, 10), add_imm(2, -40),
        call(HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "allow"),
        ldx_w(3, 0, 0),
        stx_w(10, 3, -8),                      # el rol de la unidad dueña
        mov_imm(7, CG_MARK),
        *_self_tail(protect_fd, state_fd, tries_fd, pid1_rules=True, sigterm_ok=False, target_is_task=False),
    ])


# 0.1.2 · cgvista (rev-lanzamiento2, M1, pieza 3): montajes sobre el árbol de cgroups de Arx. El gate lee el árbol
# desde un descriptor de su raíz sin cruzar montajes; además, el núcleo niega a quien no es Arx montar (mount,
# move_mount) sobre un inodo de `files` (los directorios de las unidades de Arx y sus ficheros de control) o de `mnts`
# (la raíz de cgroup2 y arx.slice, que no van en `files`: ahí crean cgroups systemd, docker o kubelet con su driver
# cgroupfs, y mkdir_program los negaría), con las reglas de pid 1, pero solo desde los espacios de montajes que
# importan (`mntns`: el de pid 1 y los de las unidades de Arx, que lo reciben por propagación). systemd prepara cada
# unidad (ProtectControlGroups=, ReadOnlyPaths=…) en un espacio de montajes nuevo, y lo de un contenedor va en el suyo:
# eso no se toca.
MOUNT_HOOKS = {"mount": ("bpf_lsm_sb_mount", "path"), "move_mount": ("bpf_lsm_move_mount", "to_path")}
MOUNT_MARK = 248           # 248 = montar sobre el árbol de cgroups de Arx (249 es MAPW_MARK)
CGOPTS_MARK = 239          # 239 = montar o volver a montar cgroup2 (las opciones de todo el sistema); 246 es de pinroot
MAX_MNTNS = 16
MOUNT_KEYS = ("p_dentry", "d_inode", "nsproxy", "mnt_ns", "mntns_inum")


MS_RDONLY, MS_REMOUNT, MS_BIND = 0x1, 0x20, 0x1000
MS_PROPAGATION = (1 << 17) | (1 << 18) | (1 << 19) | (1 << 20)   # MS_UNBINDABLE, MS_PRIVATE, MS_SLAVE, MS_SHARED
MNT_READONLY = 0x40


def _mount_flags(off: dict, arg: int, flags_arg: int | None, mntns_fd: int) -> list:
    """rev-cgvista2 (4) y rev-cgvista3 (3a): lo que no pone nada encima pasa: un cambio de propagación y, FUERA de los
    espacios de montajes de `mntns` (donde systemd prepara las unidades: ReadOnlyPaths=, ProtectControlGroups=…), un
    remontaje de las banderas de un montaje (MS_REMOUNT|MS_BIND) salvo si quita el solo lectura a uno que lo tiene.
    Dentro (el de pid 1 y los de Arx: dejar de solo lectura /sys/fs/cgroup es dejar sin cgroups a systemd), el
    remontaje del superbloque (MS_REMOUNT solo: las opciones de todo el sistema de cgroup2) y lo demás, a las reglas de
    siempre (mnt_check)."""
    if flags_arg is None or off.get("p_mnt") is None or off.get("mnt_flags") is None:
        return []
    return [
        ldx_dw(4, 6, 8 * flags_arg),
        mov_reg(5, 4), and_imm(5, MS_REMOUNT),
        ("jeq_imm", 5, 0, "mnt_noremount"),
        mov_reg(5, 4), and_imm(5, MS_BIND),
        ("jeq_imm", 5, 0, "mnt_check"),        # el superbloque: como siempre
        mov_reg(5, 4), and_imm(5, MS_RDONLY),
        ("jne_imm", 5, 0, "mnt_rbind_ns"),     # se queda (o se pone) de solo lectura
        ldx_dw(2, 6, 8 * arg),
        ("jeq_imm", 2, 0, "mnt_check"),
        ldx_dw(2, 2, off["p_mnt"]),
        ("jeq_imm", 2, 0, "mnt_check"),
        ldx_w(3, 2, off["mnt_flags"]),
        and_imm(3, MNT_READONLY),
        ("jeq_imm", 3, 0, "mnt_rbind_ns"),     # no era de solo lectura: nada que quitar
        ("ja", "mnt_check"),                   # le quitaría el solo lectura
        "mnt_rbind_ns",                        # ¿desde un espacio de montajes de mntns?
        call(HELPER_CURRENT_TASK_BTF),
        ("jeq_imm", 0, 0, "mnt_check"),
        ldx_dw(1, 0, off["nsproxy"]),
        ("jeq_imm", 1, 0, "mnt_check"),
        ldx_dw(1, 1, off["mnt_ns"]),
        ("jeq_imm", 1, 0, "mnt_check"),
        ldx_w(1, 1, off["mntns_inum"]),
        stx_w(10, 1, -44),
        ld_map_fd(1, mntns_fd),
        mov_reg(2, 10), add_imm(2, -44),
        call(HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "allow"),            # fuera: una unidad que se prepara
        ("ja", "mnt_check"),                   # dentro: las reglas de siempre
        "mnt_noremount",
        mov_reg(5, 4), and_imm(5, MS_BIND),
        ("jne_imm", 5, 0, "mnt_check"),        # un bind: pone algo encima
        mov_reg(5, 4), and_imm(5, MS_PROPAGATION),
        ("jne_imm", 5, 0, "allow"),            # solo la propagación
        "mnt_check",
    ]


def mount_program(off: dict, protect_fd: int, state_fd: int, tries_fd: int, files_fd: int, mnts_fd: int,
                  mntns_fd: int, arg: int, flags_arg: int | None = None) -> bytes:
    """sb_mount(dev, path, …) o move_mount(from, to): el destino (`arg`: la posición del struct path) es un inodo de
    `files` (el directorio de una unidad de Arx o sus ficheros de control: desde cualquier espacio de montajes, que un
    montaje en otro le llega por propagación) o de `mnts` (la raíz de cgroup2 y system.slice: solo desde un espacio de
    montajes de `mntns`; systemd los vuelve a montar al preparar una unidad con ProtectControlGroups=, en uno nuevo).
    r8 = el inodo, r7 = MOUNT_MARK. `flags_arg`: la posición de las banderas de sb_mount (rev-cgvista2, 4)."""
    return assemble([
        mov_reg(6, 1),
        *_mount_flags(off, arg, flags_arg, mntns_fd),
        ldx_dw(2, 6, 8 * arg),                 # struct path * del destino
        ("jeq_imm", 2, 0, "allow"),
        ldx_dw(2, 2, off["p_dentry"]),
        ("jeq_imm", 2, 0, "allow"),
        ldx_dw(2, 2, off["d_inode"]),
        ("jeq_imm", 2, 0, "allow"),
        ldx_dw(3, 2, off["i_sb"]),
        ldx_dw(3, 3, off["s_magic"]),
        ("jne_imm", 3, CGROUP2_MAGIC, "allow"),
        ldx_dw(8, 2, off["i_ino"]),
        stx_dw(10, 8, -40),
        ld_map_fd(1, files_fd),
        mov_reg(2, 10), add_imm(2, -40),
        call(HELPER_MAP_LOOKUP),
        ("jne_imm", 0, 0, "mnt_files"),        # lo de las unidades de Arx: sin mirar el espacio de montajes
        ld_map_fd(1, mnts_fd),
        mov_reg(2, 10), add_imm(2, -40),
        call(HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "allow"),
        ldx_w(3, 0, 0),
        stx_w(10, 3, -8),                      # el rol
        call(HELPER_CURRENT_TASK_BTF),
        ("jeq_imm", 0, 0, "allow"),
        ldx_dw(1, 0, off["nsproxy"]),
        ("jeq_imm", 1, 0, "allow"),            # una tarea que sale
        ldx_dw(1, 1, off["mnt_ns"]),
        ("jeq_imm", 1, 0, "allow"),
        ldx_w(1, 1, off["mntns_inum"]),
        stx_w(10, 1, -44),
        ld_map_fd(1, mntns_fd),
        mov_reg(2, 10), add_imm(2, -44),
        call(HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "allow"),            # la raíz o system.slice en otro espacio: una unidad que se prepara
        ("ja", "mnt_rules"),
        "mnt_files",
        ldx_w(3, 0, 0),
        stx_w(10, 3, -8),                      # el rol
        "mnt_rules",
        mov_imm(7, MOUNT_MARK),
        *_self_tail(protect_fd, state_fd, tries_fd, pid1_rules=True, sigterm_ok=False, target_is_task=False),
    ])


CG2_EVENT_AT, CG2_EVENT_SIZE = -136, 32      # el registro del ringbuf urgente, en la pila [-136, -104)
CG2_HOOK_MOUNT, CG2_HOOK_REMOUNT = 1, 2


def _from_init_cgns(off: dict, label: str = "allow") -> list:
    """Si quien lo hace no está en el espacio de cgroups inicial, a `label`: desde otro (un contenedor, systemd-nspawn
    tras su unshare) un montaje de cgroup2 comparte el superbloque del sistema, pero sus opciones no cambian
    (apply_cgroup_root_flags solo actúa en init_cgroup_ns). Sin los desplazamientos (nsproxy, cgroup_ns, cgns_inum),
    nada: como antes. Usa r0 y r1."""
    if any(off.get(k) is None for k in ("nsproxy", "cgroup_ns", "cgns_inum")):
        return []
    return [
        call(HELPER_CURRENT_TASK_BTF),
        ("jeq_imm", 0, 0, label),
        ldx_dw(1, 0, off["nsproxy"]),
        ("jeq_imm", 1, 0, label),
        ldx_dw(1, 1, off["cgroup_ns"]),
        ("jeq_imm", 1, 0, label),
        ldx_w(1, 1, off["cgns_inum"]),
        ("jne32_imm", 1, INIT_CGROUP_NS, label),   # los 32 bits de abajo (el imm se extendería con signo)
    ]


def _cg2_event(ring: tuple[int, int] | None, hook: int) -> list:
    """cgvista4: al ringbuf urgente del gate, {tipo KIND_CG2_OPTIONS, tgid, gancho, 0, comm[16]}: el gate mira las
    opciones en el acto (y las repone si cambiaron). Sin ringbuf, nada: queda su repaso. Usa r0-r5."""
    if ring is None:
        return []
    from arx.modules import bpfring
    at = CG2_EVENT_AT
    return [
        st_w(10, at, bpfring.KIND_CG2_OPTIONS),
        call(HELPER_PID_TGID),
        rsh_imm(0, 32),
        stx_w(10, 0, at + 4),
        st_w(10, at + 8, hook),
        st_w(10, at + 12, 0),
        mov_reg(1, 10), add_imm(1, at + 16),
        mov_imm(2, 16),
        call(HELPER_COMM),
        *bpfring.emit(ring[0], ring[1], at, CG2_EVENT_SIZE),
    ]


def remount_program(off: dict, protect_fd: int, state_fd: int, tries_fd: int, arg: int,
                    dev: int | None = None, ring: tuple[int, int] | None = None) -> bytes:
    """rev-cgvista3 (3b): sb_remount(sb, …) del superbloque de cgroup2 (mount -o remount, o fspick + RECONFIGURE): sus
    opciones son de todo el sistema (nsdelegate, memory_recursiveprot…). Con el papel de los topes de encima: pid 1
    pasa siempre (systemd las pone al arrancar), Arx también (repone las suyas) y lo demás con la ventana. r8 = 1 (la
    raíz del árbol), r7 = CGOPTS_MARK. `dev`: el s_dev del superbloque de cgroup2 del sistema. Desde cualquier espacio
    de cgroups: un contenedor con el suyo comparte ese superbloque, y su remontaje (sin bind) le pondría el solo lectura
    o las opciones a todo el sistema (runc y systemd-nspawn ponen de solo lectura su montaje con bind, que no pasa por
    aquí)."""
    return assemble([
        mov_reg(6, 1),
        ldx_dw(2, 6, 8 * arg),                 # struct super_block *
        ("jeq_imm", 2, 0, "allow"),
        ldx_dw(3, 2, off["s_magic"]),
        ("jne_imm", 3, CGROUP2_MAGIC, "allow"),
        *([ldx_w(3, 2, off["s_dev"]), ("jne32_imm", 3, dev, "allow")] if dev is not None else []),
        *_cg2_event(ring, CG2_HOOK_REMOUNT),   # antes de que cambien: el gate vuelve a mirar en seguida
        mov_imm(8, 1),
        st_w(10, -8, ROLE_SLICE_LIMITS),
        mov_imm(7, CGOPTS_MARK),
        *_self_tail(protect_fd, state_fd, tries_fd, pid1_rules=True, sigterm_ok=False, target_is_task=False),
    ])


def cg2opts_program(off: dict, protect_fd: int, state_fd: int, tries_fd: int, arg: int, dev: int,
                    ring: tuple[int, int] | None = None) -> bytes:
    """cgvista4: sb_set_mnt_opts(sb, …) con el superbloque de cgroup2 del sistema (su s_dev): alguien lo montó otra vez
    (mount(2) o fsopen + FSCONFIG_CMD_CREATE) y get_tree ya aplicó sus opciones a todo el sistema. A quien no es pid 1
    ni Arx (ni tiene la ventana) se le niega el montaje mismo (falla y no se queda con él); el guardián repone las
    opciones. Desde otro espacio de cgroups (un contenedor con el suyo, systemd-nspawn) el montaje comparte el mismo
    superbloque pero no le cambia las opciones: pasa. r8 = 1, r7 = CGOPTS_MARK."""
    return assemble([
        mov_reg(6, 1),
        ldx_dw(2, 6, 8 * arg),                 # struct super_block *
        ("jeq_imm", 2, 0, "allow"),
        ldx_dw(3, 2, off["s_magic"]),
        ("jne_imm", 3, CGROUP2_MAGIC, "allow"),
        ldx_w(3, 2, off["s_dev"]),
        ("jne32_imm", 3, dev, "allow"),
        *_from_init_cgns(off),                 # desde otro espacio de cgroups, el mismo superbloque sin cambiarlas
        *_cg2_event(ring, CG2_HOOK_MOUNT),     # ya cambiaron (get_tree): el guardián las repone en el acto
        mov_imm(8, 1),
        st_w(10, -8, ROLE_SLICE_LIMITS),
        mov_imm(7, CGOPTS_MARK),
        *_self_tail(protect_fd, state_fd, tries_fd, pid1_rules=True, sigterm_ok=False, target_is_task=False),
    ])


def cg2watch_program(off: dict, arg: int, dev: int, ring: tuple[int, int], hook: int) -> bytes:
    """cgvista4, el del guardián: el mismo aviso que el gate (KIND_CG2_OPTIONS, al ringbuf urgente del guardián) cuando
    se monta o se vuelve a montar el superbloque de cgroup2 del sistema (su s_dev), sin decidir nada: deja pasar
    siempre. Con él, el guardián repone las opciones en el acto."""
    return assemble([
        mov_reg(6, 1),
        ldx_dw(2, 6, 8 * arg),                 # struct super_block *
        ("jeq_imm", 2, 0, "allow"),
        ldx_dw(3, 2, off["s_magic"]),
        ("jne_imm", 3, CGROUP2_MAGIC, "allow"),
        ldx_w(3, 2, off["s_dev"]),
        ("jne32_imm", 3, dev, "allow"),
        *(_from_init_cgns(off) if hook == CG2_HOOK_MOUNT else []),   # un remontaje, desde cualquier espacio
        *_cg2_event(ring, hook),
        "allow",
        mov_imm(0, 0),
        exit_(),
    ])


class Cg2Watch:
    """cgvista4, en el guardián: los dos avisos de cgroup2 (sb_set_mnt_opts: un montaje nuevo; sb_remount: uno vuelto a
    montar) a su ringbuf urgente. Solo avisan; lo que se niega lo niega el gate. `hooks`: los que quedaron puestos."""

    def __init__(self, ring: tuple[int, int], btf_path: str = BTF_PATH):
        from arx import cgroupfs
        self.off = self_offsets(kernel_btf(btf_path))
        if self.off is None:
            raise BpfError(0, tr("this kernel's BTF lacks what self-protection needs"))
        dev = cgroupfs.cgroup2_dev()
        self.fds: list[int] = []
        self.hooks: list[str] = []
        if dev is None:
            return
        for name, arg, hook in (("sb_set_mnt_opts", "sb_set_mnt_opts_arg", CG2_HOOK_MOUNT),
                                ("sb_remount", "sb_remount_arg", CG2_HOOK_REMOUNT)):
            if self.off.get(name) is None or self.off.get(arg) is None:
                continue
            try:
                fd, _log = prog_load(cg2watch_program(self.off, self.off[arg], dev, ring, hook), self.off[name],
                                     b"arx_cg2_watch")
                self.fds.append(fd)
                self.fds.append(attach(fd))
                self.hooks.append(name)
            except BpfError:
                continue

    def close(self) -> None:
        for fd in reversed(self.fds):
            try:
                os.close(fd)
            except OSError:
                pass
        self.fds, self.hooks = [], []


INIT_CGROUP_NS = 0xEFFFFFFB
CGROUP2_NAME = (0x6F726763, 0x00327075)   # «cgroup2\0» en dos palabras de 32 bits (little-endian)
MS_MOVE = 0x2000


def newcg2_program(off: dict, protect_fd: int, state_fd: int, tries_fd: int, type_arg: int, flags_arg: int) -> bytes:
    """cgvista4: sb_mount(dev, path, type, flags, data) de un montaje NUEVO de tipo «cgroup2» desde el espacio de cgroups
    inicial: se niega antes de get_tree (las opciones no llegan a cambiar) a quien no es pid 1 ni Arx. Desde otro
    espacio de cgroups (un contenedor con el suyo) comparte el superbloque pero no le cambia las opciones: pasa. Un
    remontaje, un bind, un move o un cambio de propagación no montan nada nuevo. `type` es la copia del núcleo
    (copy_mount_string)."""
    return assemble([
        mov_reg(6, 1),
        ldx_dw(4, 6, 8 * flags_arg),
        and_imm(4, MS_REMOUNT | MS_BIND | MS_MOVE | MS_PROPAGATION),
        ("jne_imm", 4, 0, "allow"),
        ldx_dw(3, 6, 8 * type_arg),
        ("jeq_imm", 3, 0, "allow"),
        st_dw(10, -16, 0),
        mov_reg(1, 10), add_imm(1, -16),
        mov_imm(2, 8),
        call(HELPER_PROBE_READ_KERNEL_STR),
        ldx_w(1, 10, -16),
        ("jne_imm", 1, CGROUP2_NAME[0], "allow"),
        ldx_w(1, 10, -12),
        ("jne_imm", 1, CGROUP2_NAME[1], "allow"),
        *_from_init_cgns(off),
        mov_imm(8, 1),
        st_w(10, -8, ROLE_SLICE_LIMITS),
        mov_imm(7, CGOPTS_MARK),
        *_self_tail(protect_fd, state_fd, tries_fd, pid1_rules=True, sigterm_ok=False, target_is_task=False),
    ])


# Revisión de L3 (R6): el TPM (/dev/tpmrm0, /dev/tpm0) solo para Arx. Quien sea root podía pedirle al TPM lo mismo que
# el gate (abrir la llave sellada del estado del gate, subir el contador hasta dejar inservible el estado guardado).
# file_open de un dispositivo de caracteres cuyo número (i_rdev, en el formato del núcleo) está en `devs`.
# Tercera revisión (T1): negarlo a todos rompía usos legítimos con el gate en marcha (LoadCredentialEncrypted al
# arrancar un servicio, crypttab con tpm2-device, tpm2-abrmd, systemd-pcrphase, la atestación). Ahora pasan sin aviso:
#   · Arx, sus hijos (con rol) y lo que lanza Arx aunque el gate aún no lo haya anotado (su padre es Arx);
#   · PID 1 (init.scope) y lo que PID 1 lanza con uno de los ejecutables de tpmusers.EXES (su inodo y el dispositivo
#     de su superbloque, en `exes`): systemd-executor abre las credenciales cifradas, systemd-cryptsetup los volúmenes…
# Lo demás se ANOTA (DEV_MARK) y solo se niega si el valor del dispositivo en `devs` lleva el bit de «estricto»
# (protect.tpm_strict, que pone el administrador). Opcional: si el núcleo no lo admite, el TPM queda como estaba.
DEV_MARK = 252             # 253 es SECRET_MARK (pista cuentas)
DEV_STRICT = 1 << 8
EXEW_MARK = 247            # 247 = abrir para escribir un ejecutable de la lista del TPM (rev-gatepin13, N2; 248 es MOUNT_MARK)


def _exe_in(off: dict, task_reg: int, exes_fd: int, fail: str) -> list:
    """¿El ejecutable de la tarea de `task_reg` (mm->exe_file->f_inode: inodo y i_sb->s_dev) está en `exes`? Si no (o
    no tiene), salta a `fail`. Usa r1-r5 y la pila en [-104, -89)."""
    return [
        ldx_dw(1, task_reg, off["mm"]),
        ("jeq_imm", 1, 0, fail),
        ldx_dw(1, 1, off["exe_file"]),
        ("jeq_imm", 1, 0, fail),
        ldx_dw(1, 1, off["f_inode"]),
        ("jeq_imm", 1, 0, fail),
        ldx_dw(2, 1, off["i_ino"]),
        stx_dw(10, 2, -104),
        ldx_dw(3, 1, off["i_sb"]),
        ("jeq_imm", 3, 0, fail),
        ldx_w(4, 3, off["s_dev"]),
        stx_w(10, 4, -96),
        *_exe_gen(off, 1),
        ld_map_fd(1, exes_fd),
        mov_reg(2, 10), add_imm(2, -104),
        call(HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, fail),
    ]


def _exe_gen(off: dict, inode_reg: int) -> list:
    """La generación del inodo en [-92, -88) de la clave de `exes` (0 si este núcleo no la da por BTF)."""
    if off.get("i_generation") is None:
        return [st_w(10, -92, 0)]
    return [ldx_w(4, inode_reg, off["i_generation"]), stx_w(10, 4, -92)]


def devfile_program(off: dict, protect_fd: int, state_fd: int, tries_fd: int, devs_fd: int,
                    exes_fd: int | None = None) -> bytes:
    """T1: pasan PID 1, lo de Arx y lo que PID 1 lanza con un ejecutable de la lista; también el hijo que ese lanza sin
    cambiar de ejecutable (systemd-executor abre LoadCredentialEncrypted en un hijo suyo, «(sd-mkdcreds)»)."""
    exe_check = exes_fd is not None and all(off.get(k) is not None for k in ("mm", "exe_file", "s_dev"))
    parts = [
        mov_reg(6, 1),
        ldx_dw(1, 6, 0),                       # file
        ldx_dw(2, 1, off["f_inode"]),
        ("jeq_imm", 2, 0, "allow"),
        ldx_w(3, 2, off["i_rdev"]),
        ("jeq_imm", 3, 0, "allow"),
        stx_w(10, 3, -36),
        ld_map_fd(1, devs_fd),
        mov_reg(2, 10), add_imm(2, -36),
        call(HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "allow"),
        ldx_w(3, 0, 0),
        mov_reg(4, 3),
        rsh_imm(4, 8),
        stx_w(10, 4, -40),                     # ¿estricto?
        and_imm(3, 0xFF),
        stx_w(10, 3, -8),                      # el rol del dispositivo (ROLE_CHILD: los hijos de Arx también)
        call(HELPER_CURRENT_TASK_BTF),
        mov_reg(7, 0),                         # r7 = la tarea
        ldx_w(1, 7, off["tgid"]),
        ("jeq_imm", 1, 1, "allow"),            # PID 1
        ldx_dw(6, 7, off["real_parent"]),      # r6 = su padre (el contexto ya no hace falta)
        ("jeq_imm", 6, 0, "own"),
        ldx_w(2, 6, off["tgid"]),
        stx_w(10, 2, -44),
        ld_map_fd(1, protect_fd),
        mov_reg(2, 10), add_imm(2, -44),
        call(HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "exe" if exe_check else "own"),
        ldx_w(5, 0, 0),
        ("jeq_imm", 5, ROLE_WATCH, "exe" if exe_check else "own"),   # el vigía del DNS no lanza nada: como un hijo
        ("jne_imm", 5, ROLE_CHILD, "allow"),   # lo lanzó el guardián o el gate
    ]
    if exe_check:
        parts += [
            "exe",
            *_exe_in(off, 7, exes_fd, "own"),  # su ejecutable es de la lista…
            ldx_w(2, 10, -44),
            ("jeq_imm", 2, 1, "allow"),        # …y lo lanzó PID 1
            *_exe_in(off, 6, exes_fd, "own"),  # …o lo lanzó uno de la lista
            ldx_dw(1, 6, off["real_parent"]),
            ("jeq_imm", 1, 0, "own"),
            ldx_w(2, 1, off["tgid"]),
            ("jeq_imm", 2, 1, "allow"),        # que lanzó PID 1
        ]
    parts += [
        "own",
        ldx_w(8, 10, -36),                     # «destino»: el número del dispositivo
        mov_imm(7, DEV_MARK),
        *_self_tail(protect_fd, state_fd, tries_fd, pid1_rules=False, sigterm_ok=False, strict_slot=-40,
                   target_is_task=False),
    ]
    return assemble(parts)


MAY_WRITE = 0x2            # el `mask` de file_permission
PROT_WRITE = 0x2
MAP_SHARED_BIT = 0x1       # MAP_SHARED y MAP_SHARED_VALIDATE (MAP_PRIVATE no lo lleva)
VM_SHARED = 0x8


def _exe_listed(off: dict, inode_reg: int, exes_fd: int, no: str) -> list:
    """¿El inodo de `inode_reg` (inodo, dispositivo del superbloque, generación) está en `exes`? Si no, salta a `no`.
    Deja el número del inodo en r8 (el «destino» que se anota). Usa r1-r4 y la pila en [-104, -88)."""
    return [
        ("jeq_imm", inode_reg, 0, no),
        ldx_dw(8, inode_reg, off["i_ino"]),
        stx_dw(10, 8, -104),
        ldx_dw(3, inode_reg, off["i_sb"]),
        ("jeq_imm", 3, 0, no),
        ldx_w(4, 3, off["s_dev"]),
        stx_w(10, 4, -96),
        *_exe_gen(off, inode_reg),
        ld_map_fd(1, exes_fd),
        mov_reg(2, 10), add_imm(2, -104),
        call(HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, no),
    ]


def _exe_denied(protect_fd: int, state_fd: int, tries_fd: int) -> list:
    """Lo común de negar escribir un ejecutable de la lista: sin rol, EXEW_MARK, y pasa lo de Arx y la ventana."""
    return [
        st_w(10, -8, 0),                       # sin rol: ni los hijos de Arx
        mov_imm(7, EXEW_MARK),
        *_self_tail(protect_fd, state_fd, tries_fd, pid1_rules=False, sigterm_ok=False, target_is_task=False),
    ]


def permwrite_program(off: dict, protect_fd: int, state_fd: int, tries_fd: int, exes_fd: int) -> bytes:
    """N2 de raíz (con protect.tpm_strict): file_permission con MAY_WRITE (cada write, pwrite, writev, copy_file_range,
    splice…) sobre un inodo de la lista del TPM: un descriptor abierto para escribir ANTES de que el inodo entrara en la
    lista no le cambia el contenido después. Lo primero que mira es la máscara: sin MAY_WRITE (toda lectura) sale ya."""
    return assemble([
        ldx_dw(2, 1, 8),                       # mask
        and_imm(2, MAY_WRITE),
        ("jeq_imm", 2, 0, "allow"),
        ldx_dw(1, 1, 0),                       # file
        ("jeq_imm", 1, 0, "allow"),
        ldx_dw(2, 1, off["f_inode"]),
        *_exe_listed(off, 2, exes_fd, "allow"),
        *_exe_denied(protect_fd, state_fd, tries_fd),
    ])


def mmapwrite_program(off: dict, protect_fd: int, state_fd: int, tries_fd: int, exes_fd: int) -> bytes:
    """N2 de raíz: mmap_file compartido y para escribir (PROT_WRITE y MAP_SHARED) de un inodo de la lista del TPM: lo
    que se escribe en esa memoria va al fichero sin pasar por file_permission."""
    from arx.modules import hookmode
    prot, flags = hookmode.map_args()
    return assemble([
        ldx_dw(2, 1, 8 * prot),
        and_imm(2, PROT_WRITE),
        ("jeq_imm", 2, 0, "allow"),
        ldx_dw(3, 1, 8 * flags),
        and_imm(3, MAP_SHARED_BIT),
        ("jeq_imm", 3, 0, "allow"),
        ldx_dw(1, 1, 0),                       # file (NULL: memoria anónima)
        ("jeq_imm", 1, 0, "allow"),
        ldx_dw(2, 1, off["f_inode"]),
        *_exe_listed(off, 2, exes_fd, "allow"),
        *_exe_denied(protect_fd, state_fd, tries_fd),
    ])


def mprotwrite_program(off: dict, protect_fd: int, state_fd: int, tries_fd: int, exes_fd: int) -> bytes:
    """N2 de raíz: file_mprotect a PROT_WRITE de una proyección compartida (VM_SHARED) de un inodo de la lista: la que
    se proyectó para leer de un descriptor que también escribe."""
    return assemble([
        ldx_dw(2, 1, 16),                      # prot
        and_imm(2, PROT_WRITE),
        ("jeq_imm", 2, 0, "allow"),
        ldx_dw(1, 1, 0),                       # vma
        ("jeq_imm", 1, 0, "allow"),
        ldx_dw(3, 1, off["vm_flags"]),
        and_imm(3, VM_SHARED),
        ("jeq_imm", 3, 0, "allow"),
        ldx_dw(1, 1, off["vm_file"]),
        ("jeq_imm", 1, 0, "allow"),
        ldx_dw(2, 1, off["f_inode"]),
        *_exe_listed(off, 2, exes_fd, "allow"),
        *_exe_denied(protect_fd, state_fd, tries_fd),
    ])


def _close_quiet(fd: int) -> None:
    try:
        os.close(fd)
    except OSError:
        pass


def truncate_program(off: dict, protect_fd: int, state_fd: int, tries_fd: int, exes_fd: int, by_path: bool) -> bytes:
    """rev-gatepin14 (N1): path_truncate (truncate por la ruta, un open con O_TRUNC) o file_truncate (ftruncate, también
    por un descriptor de antes) de un inodo de la lista del TPM: se queda vacío sin escribir nada dentro, y eso tampoco
    cambia lo que pasó sin cambiar el inodo. EPERM, con la misma excepción de Arx y la ventana de tu palabra."""
    head = [
        ldx_dw(1, 1, 0),                       # path | file
        ("jeq_imm", 1, 0, "allow"),
    ]
    if by_path:
        head += [
            ldx_dw(1, 1, off["path_dentry"]),
            ("jeq_imm", 1, 0, "allow"),
            ldx_dw(2, 1, off["d_inode"]),
        ]
    else:
        head += [ldx_dw(2, 1, off["f_inode"])]
    return assemble([
        *head,
        *_exe_listed(off, 2, exes_fd, "allow"),
        *_exe_denied(protect_fd, state_fd, tries_fd),
    ])


TRUNCATE_PROGRAMS = (("ptrunc", True, b"arx_self_tpmt"), ("ftrunc", False, b"arx_self_tpmf"))


STRICT_WRITE_PROGRAMS = (("perm", permwrite_program, b"arx_self_tpmp"), ("mmap", mmapwrite_program, b"arx_self_tpmm"),
                         ("mprot", mprotwrite_program, b"arx_self_tpmr"))


def exewrite_program(off: dict, protect_fd: int, state_fd: int, tries_fd: int, exes_fd: int) -> bytes:
    """rev-gatepin13 (N2): file_open PARA ESCRIBIR un ejecutable de la lista del TPM (`exes`: su inodo y el dispositivo
    de su superbloque), también por el enlace mágico de /proc (el systemd-executor de antes que PID 1 retiene tras una
    actualización): nadie, tampoco PID 1. Lo que la lista permite se permite por inodo: escribir encima cambiaría lo que
    pasó sin cambiar el inodo. dpkg y rpm no escriben encima: crean el nuevo y lo renombran sobre la ruta. Lo negado se
    anota en `tries` (EXEW_MARK, destino = el inodo); pasa con la ventana de tu palabra."""
    return assemble([
        mov_reg(6, 1),
        ldx_dw(1, 6, 0),                       # file
        ldx_w(2, 1, off["f_mode"]),
        and_imm(2, FMODE_WRITE),
        ("jeq_imm", 2, 0, "allow"),
        ldx_dw(2, 1, off["f_inode"]),
        *_exe_listed(off, 2, exes_fd, "allow"),
        *_exe_denied(protect_fd, state_fd, tries_fd),
    ])


def sec_pin_program(off: dict, m: dict) -> bytes:
    """inode_unlink / inode_rename (el directorio es el primer argumento y el dentry el segundo, en los dos): nada
    dentro del directorio del conjunto ni él mismo se quita ni se mueve, salvo el gate registrado o vacante. Por el
    directorio: cada fichero que se fija dentro queda protegido desde que existe."""
    return assemble([
        mov_reg(6, 1),
        ldx_dw(2, 6, 0),                       # el directorio (inode)
        ldx_dw(8, 2, off["i_ino"]),
        stx_dw(10, 8, -40),
        ldx_dw(3, 2, off["i_sb"]),
        ldx_w(9, 3, off["s_dev"]),
        stx_w(10, 9, -32),
        st_w(10, -28, 0),
        ld_map_fd(1, m["pins"]),
        mov_reg(2, 10), add_imm(2, -40),
        call(HELPER_MAP_LOOKUP),
        ("jne_imm", 0, 0, "guarded"),
        ldx_dw(1, 6, 8),                       # dentry
        ldx_dw(2, 1, off["d_inode"]),
        ("jeq_imm", 2, 0, "allow"),            # un dentry negativo (el verificador exige mirarlo)
        ldx_dw(8, 2, off["i_ino"]),
        stx_dw(10, 8, -40),
        ldx_dw(3, 2, off["i_sb"]),
        ldx_w(9, 3, off["s_dev"]),
        stx_w(10, 9, -32),
        ld_map_fd(1, m["pins"]),
        mov_reg(2, 10), add_imm(2, -40),
        call(HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "allow"),
        "guarded",
        *_sec_who(off, m["who"], (ROLE_GATE,), "allow"),
        *_sec_vacant(m["occupied"], "allow"),
        mov_imm(7, PIN_MARK),
        *_sec_tail(m["tries"]),
    ])


def _sec_pinned(off: dict, m: dict, inode_reg: int) -> list:
    """¿Está en `pins` el inodo al que apunta `inode_reg`? (r0: el valor o 0). Deja su número en r8 (el «destino»)."""
    return [ldx_dw(8, inode_reg, off["i_ino"]), stx_dw(10, 8, -40),
            ldx_dw(3, inode_reg, off["i_sb"]), ldx_w(9, 3, off["s_dev"]), stx_w(10, 9, -32), st_w(10, -28, 0),
            ld_map_fd(1, m["pins"]), mov_reg(2, 10), add_imm(2, -40), call(HELPER_MAP_LOOKUP)]


def sec_rename_program(off: dict, m: dict) -> bytes:
    """inode_rename(old_dir, old_dentry, new_dir, new_dentry): nada sale del directorio del conjunto, entra en él ni
    ocupa el sitio de lo que hay dentro, salvo el gate registrado o vacante (como sec_pin_program). Mira el directorio y
    el dentry de origen y los de destino."""
    return assemble([
        mov_reg(6, 1),
        ldx_dw(2, 6, 0),                       # old_dir
        *_sec_pinned(off, m, 2),
        ("jne_imm", 0, 0, "guarded"),
        ldx_dw(1, 6, 8),                       # old_dentry
        ldx_dw(2, 1, off["d_inode"]),
        ("jeq_imm", 2, 0, "to"),
        *_sec_pinned(off, m, 2),
        ("jne_imm", 0, 0, "guarded"),
        "to",
        ldx_dw(2, 6, 16),                      # new_dir
        *_sec_pinned(off, m, 2),
        ("jne_imm", 0, 0, "guarded"),
        ldx_dw(1, 6, 24),                      # new_dentry (negativo si el destino no existe)
        ldx_dw(2, 1, off["d_inode"]),
        ("jeq_imm", 2, 0, "allow"),
        *_sec_pinned(off, m, 2),
        ("jeq_imm", 0, 0, "allow"),
        "guarded",
        *_sec_who(off, m["who"], (ROLE_GATE,), "allow"),
        *_sec_vacant(m["occupied"], "allow"),
        mov_imm(7, PIN_MARK),
        *_sec_tail(m["tries"]),
    ])


def _sec_mount_copy(off: dict, m: dict) -> list:
    """Con el valor de la clave del bpffs en r0 y esa clave en [r10-40], salta a «allow» si lo que se quita es otro
    montaje del mismo bpffs y quitarlo no llega a ninguno más: su mnt_id no es el del servidor y su padre no está en
    ningún grupo de propagación. Lo que no se pueda leer, sigue. Gasta r7, r8 y [r10-24, r10-8)."""
    need = [off.get(k) for k in ("m_mnt", "m_id", "m_group", "m_parent")]
    if None in need:
        return []
    m_mnt, m_id, m_group, m_parent = need

    def read(at: int, size: int, reg: int, delta: int) -> list:
        return [mov_reg(1, 10), add_imm(1, at), mov_imm(2, size), mov_reg(3, reg), add_imm(3, delta),
                call(HELPER_PROBE_READ_KERNEL), ("jne_imm", 0, 0, "guarded")]
    return [
        ldx_w(7, 0, 0),                        # el mnt_id del servidor…
        stx_dw(10, 7, -40), st_w(10, -28, PIN_MOUNT),
        ld_map_fd(1, m["pins"]), mov_reg(2, 10), add_imm(2, -40), call(HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "guarded"),          # …si está también en una clave
        ldx_dw(8, 6, 0),                       # vfsmount: el miembro mnt de struct mount
        *read(-12, 4, 8, m_id - m_mnt),
        ldx_w(1, 10, -12), ("jeq_reg", 1, 7, "guarded"),
        *read(-24, 8, 8, m_parent - m_mnt),
        ldx_dw(8, 10, -24), ("jeq_imm", 8, 0, "guarded"),
        *read(-12, 4, 8, m_group),
        ldx_w(1, 10, -12), ("jeq_imm", 1, 0, "allow"),
    ]


def sec_umount_program(off: dict, m: dict) -> bytes:
    """sb_umount: el bpffs que guarda el conjunto (en `pins` con inodo 0) no se desmonta, salvo el gate o vacante. Una
    copia de ese montaje en otro espacio de montajes, que se quita solo ahí, sí (_sec_mount_copy)."""
    return assemble([
        mov_reg(6, 1),
        ldx_dw(1, 6, 0),                       # vfsmount
        ldx_dw(3, 1, off["mnt_sb"]),
        ldx_w(9, 3, off["s_dev"]),
        mov_imm(8, 0),
        stx_dw(10, 8, -40),
        stx_w(10, 9, -32),
        st_w(10, -28, 0),
        ld_map_fd(1, m["pins"]),
        mov_reg(2, 10), add_imm(2, -40),
        call(HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "allow"),
        *_sec_mount_copy(off, m),
        "guarded",
        *_sec_who(off, m["who"], (ROLE_GATE,), "allow"),
        *_sec_vacant(m["occupied"], "allow"),
        mov_imm(8, 0),
        mov_imm(7, PIN_MARK),
        *_sec_tail(m["tries"]),
    ])


def sec_map_program(off: dict, m: dict, claims: bool = True) -> bytes:
    """bpf_map: un descriptor para escribir en un mapa del conjunto (su id en `ids`) solo el gate o el guardián
    registrados. Vacante, nadie (verificación de c0dbcc0, baja: un conjunto vacante solo se descarta). Para leer,
    cualquiera, salvo lo marcado IDS_ANY_FD (lo negado del gate, que su programa escribe: un descriptor de lectura
    bastaría para escribirlo desde otro programa): ese, solo el registrado, también vacante (nadie). Desde EXIT_SCHEMA, también quien acaba de presentar el
    valor de salida (sec_claim_program lo deja en `exit`): con eso se registra. `claims`: False en los de antes."""
    claimed = [] if m.get("exit") is None or not claims else [
        # [r10-16, r10): {su tgid, ROLE_RELAY (el último que miró _sec_who), su comienzo en ticks}
        st_w(10, -12, ROLE_GATE), *_exit_key(EXIT_CLAIMED), ld_map_fd(1, m["exit"]), mov_reg(2, 10),
        add_imm(2, EXIT_AT), call(HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, "refuse"),
        ldx_dw(1, 0, 0), ldx_dw(2, 10, -16), ("jne_reg", 1, 2, "refuse"),
        ldx_dw(1, 0, 8), ldx_dw(2, 10, -8), ("jeq_reg", 1, 2, "allow"), "refuse"]
    return assemble([
        mov_reg(6, 1),
        ldx_dw(1, 6, 0),                       # bpf_map
        ldx_w(8, 1, off["map_id"]),
        stx_w(10, 8, -32),
        ld_map_fd(1, m["ids"]),
        mov_reg(2, 10), add_imm(2, -32),
        call(HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "allow"),
        ldx_w(9, 0, 0),                        # el valor (r9: sobrevive a las llamadas)
        ldx_dw(2, 6, 8),                       # fmode
        and_imm(2, FMODE_WRITE_BIT),
        ("jeq_imm", 9, IDS_ANY_FD, "strict"),
        ("jeq_imm", 2, 0, "allow"),            # para leer: cualquiera
        ("ja", "who"),
        "strict",                              # lo negado del gate: para leer o escribir, solo el registrado
        "who",
        *_sec_who(off, m["who"], (ROLE_GATE, ROLE_GUARD, ROLE_RELAY), "allow"),
        *claimed,
        mov_imm(7, MAPW_MARK),
        *_sec_tail(m["tries"]),
    ])


def _sec_target_relay(off: dict, who_fd: int, task_reg: int, no: str) -> list:
    """¿El proceso `task_reg` (un task_struct del contexto) es el relevo registrado? Si no, salta a `no`. Deja su tgid
    en r8."""
    return [
        ldx_w(8, task_reg, off["tgid"]),
        stx_w(10, 8, -16),
        st_w(10, -12, ROLE_RELAY),
        ldx_dw(2, task_reg, off["group_leader"]),
        ("jeq_imm", 2, 0, no),
        ldx_dw(3, 2, off["start"]),
        div_imm(3, NSEC_PER_TICK),
        stx_dw(10, 3, -8),
        ld_map_fd(1, who_fd), mov_reg(2, 10), add_imm(2, -16),
        call(HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, no),
        call(HELPER_PID_TGID), rsh_imm(0, 32),
        ("jeq_reg", 0, 8, no),                 # él mismo
    ]


KILLED = struct.Struct("<IIIIQII16s")     # señal, tgid y uid de quien la mandó, tgid del gate, cuándo (ns), por qué pasó, 0, nombre
KILLED_WHY = {1: "systemd", 2: "account", 3: "arx"}


def _killed_note(killed_fd: int) -> list:
    """Apunta en `killed` la señal que le llega al gate (r7), con su tgid en r8, quién la manda en [r10-16] y por qué pasa
    en r9."""
    return [stx_w(10, 7, -112), ldx_w(1, 10, -16), stx_w(10, 1, -108),
            call(HELPER_UID_GID), stx_w(10, 0, -104), stx_w(10, 8, -100),
            call(HELPER_KTIME), stx_dw(10, 0, -96), stx_w(10, 9, -88), st_w(10, -84, 0),
            st_dw(10, -80, 0), st_dw(10, -72, 0), mov_reg(1, 10), add_imm(1, -80), mov_imm(2, 16), call(HELPER_COMM),
            st_w(10, -60, 0), ld_map_fd(1, killed_fd), mov_reg(2, 10), add_imm(2, -60), mov_reg(3, 10), add_imm(3, -112),
            mov_imm(4, BPF_ANY), call(HELPER_MAP_UPDATE)]


def sec_kill_program(off: dict, m: dict) -> bytes:
    """task_kill: al relevo registrado solo le llegan de fuera las señales inofensivas, SIGTERM y SIGINT (las decide
    él, como el guardián); SIGKILL, SIGSTOP y las demás, solo de un proceso registrado en el conjunto (tampoco pid 1:
    `systemctl kill -s KILL` no lo saca; una parada de verdad le llega como SIGTERM). Al gate registrado, las que no son
    inofensivas solo le llegan de un proceso registrado, de systemd (pid 1) o con la ventana de una cuenta (`knobs`,
    KNOB_SYSRQ), y la última queda apuntada en `killed` (SecretGuard.killed_by): lo que manda el propio núcleo no pasa
    por aquí."""
    window = [] if m.get("knobs") is None else [
        *_knob(m["knobs"], KNOB_SYSRQ), ("jeq_imm", 0, 0, "no"), ldx_dw(6, 0, 8), call(HELPER_KTIME),
        mov_imm(9, 2), ("jgt_reg", 6, 0, "passes")]
    return assemble([
        mov_reg(6, 1),
        ldx_w(7, 6, 16),                       # la señal (tercer argumento)
        *[("jeq_imm", 7, sig, "allow") for sig in HARMLESS_SIGNALS],
        ldx_dw(1, 6, 0),                       # el destino
        ldx_w(8, 1, off["tgid"]), stx_w(10, 8, -16), st_w(10, -12, ROLE_RELAY),
        ldx_dw(2, 1, off["group_leader"]), ("jeq_imm", 2, 0, "allow"), ldx_dw(3, 2, off["start"]), div_imm(3, NSEC_PER_TICK),
        stx_dw(10, 3, -8),
        ld_map_fd(1, m["who"]), mov_reg(2, 10), add_imm(2, -16), call(HELPER_MAP_LOOKUP), ("jne_imm", 0, 0, "relay"),
        st_w(10, -12, ROLE_GATE),
        ld_map_fd(1, m["who"]), mov_reg(2, 10), add_imm(2, -16), call(HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, "allow"),
        *_sec_vacant(m["occupied"], "allow"),
        call(HELPER_PID_TGID), rsh_imm(0, 32), ("jeq_reg", 0, 8, "allow"),      # él mismo
        *_sec_who(off, m["who"], (ROLE_GATE, ROLE_GUARD, ROLE_RELAY), "arx"),
        mov_imm(9, 1), ldx_w(1, 10, -16), ("jeq_imm", 1, 1, "passes"),
        *window,
        ("ja", "no"),
        "arx", mov_imm(9, 3),
        "passes", *(_killed_note(m["killed"]) if m.get("killed") is not None else []), ("ja", "allow"),
        "relay",
        *[("jeq_imm", 7, sig, "allow") for sig in RELAY_OK_SIGNALS if sig not in HARMLESS_SIGNALS],
        *_sec_who(off, m["who"], (ROLE_GATE, ROLE_GUARD, ROLE_RELAY), "allow"),
        "no", *_sec_tail(m["tries"]),
    ])


def sec_ptrace_program(off: dict, m: dict) -> bytes:
    """ptrace_access_check: adjuntarse al relevo (ptrace, /proc/<pid>/mem, process_vm_writev) solo desde un proceso
    registrado en el conjunto; leer (ps, /proc/<pid>/exe) no se toca."""
    return assemble([
        mov_reg(6, 1),
        ldx_dw(2, 6, 8),                       # mode
        and_imm(2, PTRACE_MODE_ATTACH),
        ("jeq_imm", 2, 0, "allow"),
        ldx_dw(1, 6, 0),                       # el destino
        *_sec_target_relay(off, m["who"], 1, "allow"),
        *_sec_who(off, m["who"], (ROLE_GATE, ROLE_GUARD, ROLE_RELAY), "allow"),
        mov_imm(7, PTRACE_MARK),
        *_sec_tail(m["tries"]),
    ])


def _sec_lead_live(m: dict, live: str) -> list:
    """pinroot: ¿vive el gate (o el relevo) de este conjunto? Las claves de `lead` que siguen en `who` y que `gone` no da
    por muertas: con una, a `live`. Usa r0-r3 y [r10-44, r10-24) (ni el tgid de [r10-16] ni la zona de _note_try)."""
    out: list = []
    for slot in (LEAD_GATE, LEAD_RELAY):
        nxt = f"lead_next{slot}"
        out += [st_w(10, -44, slot), ld_map_fd(1, m["lead"]), mov_reg(2, 10), add_imm(2, -44),
                call(HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, nxt),
                ldx_dw(1, 0, 0), stx_dw(10, 1, -40),     # {tgid, rol}
                ldx_dw(1, 0, 8), stx_dw(10, 1, -32),     # comienzo en ticks
                ldx_w(1, 10, -40), ("jeq_imm", 1, 0, nxt),
                ld_map_fd(1, m["who"]), mov_reg(2, 10), add_imm(2, -40), call(HELPER_MAP_LOOKUP),
                ("jeq_imm", 0, 0, nxt),                  # ya no está registrado
                ld_map_fd(1, m["gone"]), mov_reg(2, 10), add_imm(2, -40), call(HELPER_MAP_LOOKUP),
                ("jeq_imm", 0, 0, live),                 # registrado y sin morir: vive
                nxt]
    return out


def sec_name_program(off: dict, m: dict, dir_arg: int, dentry_arg: int) -> bytes:
    """pinroot: inode_mkdir, inode_symlink, inode_create (fijar un objeto), inode_link e inode_rename (el destino): un
    nombre que empieza por PIN_PREFIX en un directorio de CUALQUIER bpffs (el de pin_root, otro montado en otra ruta o
    el mismo montado dos veces) solo lo crea el gate registrado; vacante, o sin gate ni relevo vivos (_sec_lead_live),
    nadie lo impide. `dir_arg`/`dentry_arg`: dónde van el directorio (inode) y el dentry nuevo entre los argumentos.
    r8 = el inodo del directorio (lo que se anota como «destino»), r7 = ROOT_MARK."""
    return _sec_name(off, m, _sec_named(off, dir_arg, dentry_arg, "allow"))


def _sec_named(off: dict, dir_arg: int, dentry_arg: int, no: str) -> list:
    """Sigue si es un nombre de los fijados en un bpffs (r8, el inodo del directorio); si no, a `no`."""
    lo, hi = struct.unpack("<II", PIN_PREFIX.encode("ascii")[:8])
    return [
        ldx_dw(2, 6, 8 * dir_arg),             # el directorio
        ("jeq_imm", 2, 0, no),
        ldx_dw(3, 2, off["i_sb"]),
        ldx_dw(3, 3, off["s_magic"]),
        ("jne32_imm", 3, BPF_FS_MAGIC, no),    # solo en bpffs (un s_magic con el bit alto: jne32)
        ldx_dw(8, 2, off["i_ino"]),
        ldx_dw(2, 6, 8 * dentry_arg),          # el dentry nuevo
        ("jeq_imm", 2, 0, no),
        ldx_dw(3, 2, off["d_name"] + off["qstr_name"]),
        mov_reg(1, 10), add_imm(1, -32), mov_imm(2, 8),
        call(HELPER_PROBE_READ_KERNEL),        # los 8 primeros bytes del nombre (uno más corto lleva su NUL dentro)
        ("jne_imm", 0, 0, no),
        ldx_w(3, 10, -32), ("jne_imm", 3, lo, no),
        ldx_w(3, 10, -28), ("jne_imm", 3, hi, no),
    ]


def _sec_name(off: dict, m: dict, named: list) -> bytes:
    return assemble([
        mov_reg(6, 1),
        *named,
        *_sec_who(off, m["who"], (ROLE_GATE,), "allow"),
        *_sec_vacant(m["occupied"], "allow"),
        *_sec_lead_live(m, "guarded"),
        ("ja", "allow"),
        "guarded",
        mov_imm(7, ROOT_MARK),
        *_sec_tail(m["tries"]),
    ])


def sec_mkdir_program(off: dict, m: dict) -> bytes:
    return sec_name_program(off, m, 0, 1)      # inode_mkdir(dir, dentry, mode)


def sec_symlink_program(off: dict, m: dict) -> bytes:
    return sec_name_program(off, m, 0, 1)      # inode_symlink(dir, dentry, old_name)


def sec_create_program(off: dict, m: dict) -> bytes:
    return sec_name_program(off, m, 0, 1)      # inode_create(dir, dentry, mode): también fijar (vfs_mkobj)


def sec_link_program(off: dict, m: dict) -> bytes:
    return sec_name_program(off, m, 1, 2)      # inode_link(old_dentry, dir, new_dentry)


def sec_renin_program(off: dict, m: dict) -> bytes:
    """inode_rename(old_dir, old_dentry, new_dir, new_dentry): el nombre nuevo, y en un intercambio también el otro."""
    from arx.modules import hookmode
    swap = hookmode.exchange(6, 2, "allow")
    if swap is None:
        return sec_name_program(off, m, 2, 3)
    return _sec_name(off, m, [*_sec_named(off, 2, 3, "other"), ("ja", "named"),
                              "other", *swap, *_sec_named(off, 0, 1, "allow"), "named"])


def sec_mount_program(off: dict, m: dict) -> bytes:
    """pinroot: sb_mount(dev, path, …) y move_mount(from, to): montar sobre el directorio del conjunto (en `pins`) o
    sobre algo de dentro (su padre está en `pins`) cambiaría lo que se ve en su sitio: solo el gate registrado, o
    vacante (como quitar o mover lo de dentro, sec_pin_program). El destino es el segundo argumento en los dos."""
    return assemble([
        mov_reg(6, 1),
        ldx_dw(2, 6, 8),                       # struct path * del destino
        ("jeq_imm", 2, 0, "allow"),
        ldx_dw(7, 2, off["p_dentry"]),         # r7 = su dentry (hasta poner la marca)
        ("jeq_imm", 7, 0, "allow"),
        ldx_dw(2, 7, off["d_inode"]),
        ("jeq_imm", 2, 0, "parent"),
        *_sec_pinned(off, m, 2),
        ("jne_imm", 0, 0, "guarded"),
        "parent",
        ldx_dw(2, 7, off["d_parent"]),
        ("jeq_imm", 2, 0, "allow"),
        ldx_dw(2, 2, off["d_inode"]),
        ("jeq_imm", 2, 0, "allow"),
        *_sec_pinned(off, m, 2),
        ("jeq_imm", 0, 0, "allow"),
        "guarded",
        *_sec_who(off, m["who"], (ROLE_GATE,), "allow"),
        *_sec_vacant(m["occupied"], "allow"),
        mov_imm(7, PIN_MARK),
        *_sec_tail(m["tries"]),
    ])


# ── el valor de salida (EXIT_SCHEMA) ──
# Un conjunto ocupado cuyos registrados han muerto todos no lo podía tomar nadie hasta reiniciar. El gate que lo tiene deja
# en `exit` un valor al azar, y en disco lo mismo cifrado para la llave de cada cuenta de seguridad (setexit): quien trae las
# palabras de una abre el suyo, y el gate que espera lo presenta aquí con la orden EXIT_CMD de bpf(2), que el núcleo no
# conoce. Las claves de `exit`: {EXIT_VALUE, el valor}; {EXIT_CLAIMED, 0}: quien lo presentó (su clave de `who`), hasta
# que se registra; {EXIT_GUARD, n}: la clave de cada guardián registrado (`lead` solo lleva el gate y el relevo).
EXIT_VALUE, EXIT_CLAIMED, EXIT_GUARD = 1, 2, 3
EXIT_LEN, EXIT_GUARDS = 32, 8               # tantos guardianes como caben en `who`
EXIT_CMD = 0x41525845
EXIT_DONE = 115                            # lo que contesta al admitirlo: EINPROGRESS con el número de Linux, no el de esta máquina
EXIT_ASK = struct.Struct("<II32s32s")      # el id de `who` del conjunto, 0, el valor que hay y el que queda en su lugar
EXIT_AT = -236                             # la clave que miran los programas, en la pila: [r10-236, r10-200)


def _exit_key(kind: int, n: int = 0) -> list:
    """La clave {kind, n, 0…} de `exit` en [r10+EXIT_AT, +36)."""
    return [st_w(10, EXIT_AT, kind), st_w(10, EXIT_AT + 4, n), st_w(10, EXIT_AT + 8, 0),
            *[st_dw(10, EXIT_AT + at, 0) for at in (12, 20, 28)]]


def exit_key(kind: int, body: bytes | int = 0) -> bytes:
    return struct.pack("<I", kind) + (body if isinstance(body, bytes) else struct.pack("<I", body)).ljust(EXIT_LEN, b"\0")


def sec_claim_program(off: dict, m: dict) -> bytes:
    """bpf(EXIT_CMD): un proceso de la unidad del gate, recién arrancado por systemd, presenta el valor de salida de este
    conjunto (EXIT_ASK lo nombra por el id de su `who`). Si está ocupado y ningún registrado vive, el valor se quita de
    `exit` (borrarlo es compararlo entero, y solo le sale a uno), queda el siguiente en su lugar y su clave en
    {EXIT_CLAIMED}: sec_map_program ya le da los mapas. Contesta EXIT_DONE (hecho), EBUSY (vive alguien) o EPERM; las
    demás órdenes, y las de otro conjunto, siguen."""
    from arx.modules import coreguard
    if m.get("exit") is None or m.get("lead") is None or m.get("gone") is None:
        return assemble([mov_imm(0, 0), exit_()])
    at = EXIT_AT - 4                           # EXIT_ASK entero en [r10-240, r10-168)
    guards: list = []
    for n in range(EXIT_GUARDS):
        nxt = f"guard_next{n}"
        guards += [*_exit_key(EXIT_GUARD, n), ld_map_fd(1, m["exit"]), mov_reg(2, 10), add_imm(2, EXIT_AT),
                   call(HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, nxt),
                   ldx_dw(1, 0, 0), stx_dw(10, 1, -40), ldx_dw(1, 0, 8), stx_dw(10, 1, -32),
                   ld_map_fd(1, m["who"]), mov_reg(2, 10), add_imm(2, -40), call(HELPER_MAP_LOOKUP),
                   ("jeq_imm", 0, 0, nxt),
                   ld_map_fd(1, m["gone"]), mov_reg(2, 10), add_imm(2, -40), call(HELPER_MAP_LOOKUP),
                   ("jeq_imm", 0, 0, "busy"), nxt]
    return assemble([
        mov_reg(6, 1),
        ldx_w(8, 6, 0),
        ("jne32_imm", 8, EXIT_CMD, "allow"),
        ldx_w(2, 6, 16), ("jgt_imm", 2, EXIT_ASK.size - 1, "sized"), ("ja", "allow"), "sized",
        ldx_dw(9, 6, 8),                       # attr: la copia del núcleo
        ("jeq_imm", 9, 0, "allow"),
        mov_reg(3, 9), mov_reg(1, 10), add_imm(1, at), mov_imm(2, 8), call(HELPER_PROBE_READ_KERNEL),
        ("jne_imm", 0, 0, "allow"),
        ld_map_fd(1, m["ids"]), mov_reg(2, 10), add_imm(2, at), call(HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "allow"),            # no es de este conjunto
        mov_imm(7, MAPW_MARK), ldx_w(8, 10, at),
        # quién: su clave de `who` queda en [r10-16, r10) y registrado no lo presenta nadie
        *_sec_who(off, m["who"], (ROLE_GUARD, ROLE_RELAY, ROLE_GATE), "busy"),
        *_sec_vacant(m["occupied"], "refuse"),
        *_sec_lead_live(m, "busy"),
        *guards,
        call(HELPER_CURRENT_TASK), mov_reg(6, 0), stx_dw(10, 7, -160), stx_dw(10, 9, -152),
        *coreguard._starting(off, "arx"),      # gasta r6, r7 y [r10-88, r10-32)
        ldx_dw(7, 10, -160), ("ja", "refuse"),
        "arx",
        ldx_dw(7, 10, -160),
        ldx_dw(3, 10, -152), mov_reg(1, 10), add_imm(1, at), mov_imm(2, EXIT_ASK.size),
        call(HELPER_PROBE_READ_KERNEL),
        ("jne_imm", 0, 0, "refuse"),
        ldx_dw(1, 10, at + 40), *[x for n in (48, 56, 64) for x in (ldx_dw(2, 10, at + n), or_reg(1, 2))],
        ("jeq_imm", 1, 0, "refuse"),           # el siguiente, a ceros: no lo hay
        st_w(10, EXIT_AT, EXIT_VALUE),         # {EXIT_VALUE, el valor}
        ld_map_fd(1, m["exit"]), mov_reg(2, 10), add_imm(2, EXIT_AT), call(HELPER_MAP_DELETE),
        ("jne_imm", 0, 0, "refuse"),
        st_w(10, EXIT_AT + 32, EXIT_VALUE),    # {EXIT_VALUE, el siguiente}: el final del de antes ya no hace falta
        ld_map_fd(1, m["exit"]), mov_reg(2, 10), add_imm(2, EXIT_AT + 32), mov_reg(3, 10), add_imm(3, -16),
        mov_imm(4, BPF_ANY), call(HELPER_MAP_UPDATE),
        *_exit_key(EXIT_CLAIMED),
        ld_map_fd(1, m["exit"]), mov_reg(2, 10), add_imm(2, EXIT_AT), mov_reg(3, 10), add_imm(3, -16),
        mov_imm(4, BPF_ANY), call(HELPER_MAP_UPDATE),
        mov_imm(0, -EXIT_DONE), exit_(),
        "busy", mov_imm(0, -errno.EBUSY), exit_(),
        "refuse",
        *_sec_tail(m["tries"]),
    ])


def exit_claim(who_id: int, value: bytes, following: bytes) -> int:
    """Presenta el valor de salida al núcleo. Devuelve el errno: EXIT_DONE si lo admitió (sec_claim_program)."""
    try:
        _sys(EXIT_CMD, EXIT_ASK.pack(int(who_id), 0, bytes(value), bytes(following)))
    except OSError as e:
        return e.errno or 0
    return 0


def sec_free_program(off: dict, m: dict) -> bytes:
    """pinroot: task_free(task). El líder (pid == tgid) de un proceso registrado en `who` con cualquiera de sus roles se
    apunta en `gone` al liberarse (lo que mira _sec_lead_live). No niega nada."""
    out = [
        mov_reg(6, 1),
        ldx_dw(1, 6, 0),                       # task
        ("jeq_imm", 1, 0, "out"),
        ldx_w(2, 1, off["pid"]),
        ldx_w(3, 1, off["tgid"]),
        ("jne_reg", 2, 3, "out"),              # un hilo: el proceso sigue
        # P2 (rev-pinancla): una tarea que no llegó a nacer (copy_process falló en alloc_pid) se libera siendo aún copia
        # de quien la creaba: su pid, tgid y comienzo, pero su líder es el de aquella. Solo el líder de verdad se apunta
        ldx_dw(2, 1, off["group_leader"]),
        ("jeq_imm", 2, 0, "out"),              # puede ser nulo (el verificador no deja compararlo sin mirarlo antes)
        ("jne_reg", 2, 1, "out"),
        stx_w(10, 3, -16),
        ldx_dw(2, 1, off["start"]),            # su propio comienzo (es el líder)
        div_imm(2, NSEC_PER_TICK),
        stx_dw(10, 2, -8),
        st_dw(10, -24, 1),
    ]
    for role in (ROLE_GATE, ROLE_GUARD, ROLE_RELAY):
        nxt = f"free_next{role}"
        out += [st_w(10, -12, role), ld_map_fd(1, m["who"]), mov_reg(2, 10), add_imm(2, -16),
                call(HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, nxt),
                ld_map_fd(1, m["gone"]), mov_reg(2, 10), add_imm(2, -16), mov_reg(3, 10), add_imm(3, -24),
                mov_imm(4, BPF_ANY), call(HELPER_MAP_UPDATE),
                nxt]
    return assemble(out + ["out", mov_imm(0, 0), exit_()])


def sec_bpf_program(off: dict, m: dict) -> bytes:
    """bpf(2): los programas de sysctl de un cgroup los quita el gate registrado. Poner uno lo puede cualquiera con permiso
    desde que el gate dice en `knobs` (KNOB_OPEN_TO_ALL) que ninguno de los que hay cambia lo que escriben los demás: los
    que se cargan después los mira sec_prog_program. Con el conjunto vacante no se niega nada."""
    may = [("jeq_imm", 8, BPF_PROG_DETACH, "no"), *_knob(m["knobs"], KNOB_OPEN_TO_ALL), ("jeq_imm", 0, 0, "no"),
           ldx_w(1, 0, 0), ("jne_imm", 1, 0, "allow"), "no"] if m.get("knobs") is not None else []
    return assemble([
        mov_reg(6, 1),
        ldx_w(8, 6, 0),                        # la orden: un int, sus 32 bits de abajo
        *[("jeq_imm", 8, cmd, "look") for cmd in (BPF_PROG_ATTACH, BPF_PROG_DETACH, BPF_LINK_CREATE)],
        ("ja", "allow"),
        "look",
        ldx_dw(3, 6, 8),                       # attr
        ("jeq_imm", 3, 0, "allow"),
        ldx_w(3, 3, 8),                        # attach_type, en el mismo sitio en las tres
        ("jne_imm", 3, BPF_CGROUP_SYSCTL, "allow"),
        *_sec_vacant(m["occupied"], "allow"),
        *_sec_who(off, m["who"], (ROLE_GATE,), "allow"),
        *may, mov_imm(7, CGBPF_MARK), *_sec_tail(m["tries"])])


def _knob(knobs_fd: int, knob: int) -> list:
    return [st_w(10, -60, knob), ld_map_fd(1, knobs_fd), mov_reg(2, 10), add_imm(2, -60), call(HELPER_MAP_LOOKUP)]


def _nonzero(reg: int, bits: int) -> list:
    """reg = 1 si no es cero, sin saltar. Cabe en `bits`, 32 como mucho. Usa r0."""
    return [mov_imm(0, 1), insn(0x67, 0, 0, 0, bits), add_imm(0, -1), insn(0x0F, reg, 0), rsh_imm(reg, bits)]


def sec_prog_program(off: dict, m: dict, looks: bool = True) -> bytes:
    """bpf_prog: el núcleo pasa por aquí antes de dar un descriptor de un programa (al cargarlo, por su id, desde bpffs). De
    los de sysctl mira qué hacen, en sus instrucciones ya comprobadas. Uno que llama a bpf_sysctl_set_new_value cambia lo que
    escriben los demás: solo lo tiene el gate registrado; el guardián registrado también lo abre, porque repasa todos los del
    servidor (ponerlo en un cgroup lo mira sec_bpf_program; `looks`: False en los esquemas de antes). Cuentan igual uno que salta a otro programa, uno de más de JUDGE_MAX
    instrucciones o que no se deja leer, y uno que sustituye una función de otro de sysctl. Los que solo miran, pasan.
    El número que esa llamada lleva en este núcleo está en `knobs` (KNOB_NEW_VALUE; lo apunta sysctlguard, y sin él todos
    cuentan). Lo que ve cuando lo pide el gate queda en `judged`: {última llamada, ¿cambia lo que se escribe?, id}.
    Cada vuelta va sin saltos: el verificador guarda un estado por cada uno, y así recorrerlas todas es barato."""
    if m.get("knobs") is None or m.get("judged") is None:
        return assemble([mov_imm(0, 0), exit_()])          # un conjunto de antes, que aún no tiene esos mapas
    return assemble([
        ldx_dw(6, 1, 0),
        ("jeq_imm", 6, 0, "allow"),
        st_dw(10, -56, 0), st_dw(10, -48, 0),              # la última llamada, y si cambia lo que se escribe
        ldx_w(1, 6, off["p_type"]),
        ("jeq_imm", 1, PROG_TYPE_CGROUP_SYSCTL, "scan"),
        ("jne_imm", 1, PROG_TYPE_EXT, "allow"),
        ldx_dw(1, 6, off["p_aux"]), ("jeq_imm", 1, 0, "allow"),
        ldx_w(1, 1, off["a_dst"]), ("jne_imm", 1, PROG_TYPE_CGROUP_SYSCTL, "allow"),
        ("ja", "changes"),
        "scan",
        *_knob(m["knobs"], KNOB_NEW_VALUE), mov_imm(9, 0), ("jeq_imm", 0, 0, "known"), ldx_w(9, 0, 0), "known",
        ldx_w(7, 6, off["p_len"]), ("jgt_imm", 7, JUDGE_MAX, "changes"),
        mov_imm(8, 0),
        "loop", ("jgt_reg", 7, 8, "more"),
        ("jeq_imm", 9, 0, "changes"), ("ja", "who"),
        "more",
        mov_reg(3, 8), insn(0x67, 3, 0, 0, 3), insn(0x0F, 3, 6), add_imm(3, off["p_insns"]),
        mov_reg(1, 10), add_imm(1, -72), mov_imm(2, 8), call(HELPER_PROBE_READ_KERNEL),
        ldx_dw(5, 10, -48), insn(0x4F, 5, 0),              # r5: ¿cambia? Una que no se lee cuenta
        ldx_dw(1, 10, -72),
        mov_reg(2, 1), and_imm(2, 0xFF), insn(0xA7, 2, 0, 0, 0xF5), *_nonzero(2, 8), insn(0xA7, 2, 0, 0, 1),
        insn(0x4F, 5, 2),                                  # salta a otro programa
        # una función del núcleo (no una del propio programa ni un kfunc: src_reg 1 y 2): r2, todo unos si lo es
        mov_reg(2, 1), and_imm(2, 0xFFFF), insn(0xA7, 2, 0, 0, 0x85), *_nonzero(2, 16), add_imm(2, -1),
        rsh_imm(1, 32),                                    # r1: su número
        ldx_dw(3, 10, -56), mov_reg(4, 3), insn(0xAF, 4, 1), insn(0x5F, 4, 2), insn(0xAF, 3, 4), stx_dw(10, 3, -56),
        insn(0xAF, 1, 9), *_nonzero(1, 32), insn(0xA7, 1, 0, 0, 1), insn(0x5F, 1, 2), insn(0x4F, 5, 1),
        stx_dw(10, 5, -48),
        add_imm(8, 1), ("ja", "loop"),
        "changes", st_dw(10, -48, 1),
        "who", *_sec_vacant(m["occupied"], "allow"), *_sec_who(off, m["who"], (ROLE_GATE,), "gate"),
        ldx_w(1, 10, -48), ("jeq_imm", 1, 0, "allow"),      # sus 32 bits: _sec_vacant usa los otros
        *([st_w(10, -12, ROLE_GUARD), ld_map_fd(1, m["who"]), mov_reg(2, 10), add_imm(2, -16),   # la clave de _sec_who
           call(HELPER_MAP_LOOKUP), ("jne_imm", 0, 0, "allow")] if looks else []),
        mov_imm(8, SET_NEW_VALUE), mov_imm(7, CGBPF_MARK), *_sec_tail(m["tries"]),
        "gate",
        ldx_w(1, 10, -56), stx_w(10, 1, -88), ldx_w(1, 10, -48), stx_w(10, 1, -84), st_dw(10, -80, 0),
        ldx_dw(1, 6, off["p_aux"]), ("jeq_imm", 1, 0, "note"), ldx_w(1, 1, off["a_id"]), stx_w(10, 1, -80),
        "note", st_w(10, -60, 0), ld_map_fd(1, m["judged"]), mov_reg(2, 10), add_imm(2, -60), mov_reg(3, 10),
        add_imm(3, -88), mov_imm(4, BPF_ANY), call(HELPER_MAP_UPDATE), ("ja", "allow")])


# ── los trozos comunes de los programas de los árboles de Arx (y la muerte del gate) ──
def sec_tree_free_program(off: dict, m: dict) -> bytes:
    """Los árboles de Arx: task_free(task). Si el que se libera es el líder de verdad (como sec_free_program) del GATE
    registrado en `who`, apunta en `left` la hora de su muerte (LEFT_AT, en bpf_ktime): los programas de los árboles
    niegan TREE_LEFT_HOLD_NS desde ahí si no se fue con permiso (_tree_gate_down). No niega nada."""
    return assemble([
        mov_reg(6, 1),
        ldx_dw(1, 6, 0),                       # task
        ("jeq_imm", 1, 0, "out"),
        ldx_w(2, 1, off["pid"]),
        ldx_w(3, 1, off["tgid"]),
        ("jne_reg", 2, 3, "out"),              # un hilo
        ldx_dw(2, 1, off["group_leader"]),
        ("jeq_imm", 2, 0, "out"),              # puede ser nulo (el verificador no deja compararlo sin mirarlo antes)
        ("jne_reg", 2, 1, "out"),              # una tarea que no llegó a nacer
        stx_w(10, 3, -16),
        ldx_dw(2, 1, off["start"]),
        div_imm(2, NSEC_PER_TICK),
        stx_dw(10, 2, -8),
        st_w(10, -12, ROLE_GATE),
        ld_map_fd(1, m["who"]), mov_reg(2, 10), add_imm(2, -16), call(HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "out"),              # no es el gate registrado
        st_w(10, -24, LEFT_AT),
        call(HELPER_KTIME), stx_dw(10, 0, -32),
        ld_map_fd(1, m["left"]), mov_reg(2, 10), add_imm(2, -24), mov_reg(3, 10), add_imm(3, -32),
        mov_imm(4, BPF_ANY), call(HELPER_MAP_UPDATE),
        "out", mov_imm(0, 0), exit_()])


def _tree_gate_down(m: dict, deny: str, allow: str) -> list:
    """Los árboles de Arx, para quien no está registrado (_tree_rule lo mira antes): con el gate o el relevo del
    conjunto vivos (_sec_lead_live) sigue abajo, a la regla del programa. Sin ellos: se fue con permiso (LEFT_PERMIT) →
    `allow`; murió hace menos de TREE_LEFT_HOLD_NS (LEFT_AT) → `deny`; si no, o sin hora apuntada (un conjunto de antes
    de los árboles) → `allow` (D1). Usa r0-r3 y [r10-64, r10-24); una vez por programa (sus etiquetas son fijas)."""
    return [*_sec_lead_live(m, "tree_up"),
            st_w(10, -52, LEFT_PERMIT), ld_map_fd(1, m["left"]), mov_reg(2, 10), add_imm(2, -52),
            call(HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, "tree_noperm"),
            ldx_dw(1, 0, 0), ("jne_imm", 1, 0, allow),
            "tree_noperm",
            st_w(10, -52, LEFT_AT), ld_map_fd(1, m["left"]), mov_reg(2, 10), add_imm(2, -52),
            call(HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, allow),
            ldx_dw(1, 0, 0), stx_dw(10, 1, -64),
            call(HELPER_KTIME), ldx_dw(1, 10, -64), insn(0x1F, 0, 1),   # r0 = ahora − su muerte
            rsh_imm(0, 20),                                             # en unidades de 2^20 ns (≈ 1 ms)
            ("jgt_imm", 0, TREE_LEFT_HOLD_NS >> 20, allow),
            ("ja", deny),
            "tree_up"]


def _tree_rule(off: dict, m: dict, deny: str, allow: str) -> list:
    """Los árboles de Arx: quién pasa siempre, y en qué orden se mira. Primero, el gate, el guardián o el relevo registrados (_sec_who):
    a `allow` también con el gate caído o con el que llega ya registrado y aún sin poner en `lead`. Después, para los
    demás, si el gate no vive (_tree_gate_down: a `deny` o a `allow`). Y con el gate vivo, la ventana de una cuenta o la
    transacción del paquete (_tree_granted); si no, sigue abajo. Usa r0-r5, r9 y [r10-96, r10-8]; deja el tgid y el
    comienzo de current en [r10-16]/[r10-8] (los de _sec_who). Una vez por programa."""
    return [*_sec_who(off, m["who"], (ROLE_GATE, ROLE_GUARD, ROLE_RELAY), allow),
            *_tree_gate_down(m, deny, allow),
            *_tree_granted(off, m, allow)]


def _tree_granted(off: dict, m: dict, yes: str) -> list:
    """Los árboles de Arx: a `yes` con la ventana de una cuenta abierta (LEFT_WINDOW > ahora) o en la transacción
    verificada del gestor de paquetes: current o uno de sus antecesores por real_parent, hasta TREE_TX_DEPTH, con su
    (tgid, comienzo) en `tx`. Usa r0-r5, r9 y [r10-96, r10-48)."""
    out = [st_w(10, -52, LEFT_WINDOW), ld_map_fd(1, m["left"]), mov_reg(2, 10), add_imm(2, -52),
           call(HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, "tree_nowin"),
           ldx_dw(1, 0, 0), stx_dw(10, 1, -64),
           call(HELPER_KTIME), ldx_dw(1, 10, -64), ("jgt_reg", 1, 0, yes),   # hasta > ahora: abierta
           "tree_nowin",
           call(HELPER_CURRENT_TASK), mov_reg(9, 0)]
    for i in range(TREE_TX_DEPTH):
        out += [("jeq_imm", 9, 0, "tree_notx"),
                mov_reg(3, 9), add_imm(3, off["group_leader"]), mov_reg(1, 10), add_imm(1, -96), mov_imm(2, 8),
                call(HELPER_PROBE_READ_KERNEL),                  # [r10-96] = su líder
                ldx_dw(3, 10, -96), add_imm(3, off["tgid"]), mov_reg(1, 10), add_imm(1, -88), mov_imm(2, 4),
                call(HELPER_PROBE_READ_KERNEL),                  # [r10-88] = tgid
                st_w(10, -84, 0),
                ldx_dw(3, 10, -96), add_imm(3, off["start"]), mov_reg(1, 10), add_imm(1, -80), mov_imm(2, 8),
                call(HELPER_PROBE_READ_KERNEL),
                ldx_dw(1, 10, -80), div_imm(1, NSEC_PER_TICK), stx_dw(10, 1, -80),
                ld_map_fd(1, m["tx"]), mov_reg(2, 10), add_imm(2, -88), call(HELPER_MAP_LOOKUP),
                ("jne_imm", 0, 0, yes),
                mov_reg(3, 9), add_imm(3, off["real_parent"]), mov_reg(1, 10), add_imm(1, -96), mov_imm(2, 8),
                call(HELPER_PROBE_READ_KERNEL), ldx_dw(1, 10, -96),
                ("jeq_reg", 1, 9, "tree_notx"),                    # init_task: su padre es él mismo
                mov_reg(9, 1)]
    return out + ["tree_notx"]


def _tree_name_key(off: dict, dir_reg: int, dentry_reg: int, at: int) -> list:
    """Los árboles de Arx: en [r10+at, r10+at+TREE_NAME_KEY) la clave {inodo del directorio, su dispositivo, 0, nombre} del dentry nuevo
    o quitado en ese directorio (para `allow`). `dir_reg`: el inode del directorio; `dentry_reg`: el dentry.
    Usa r0-r5; los dos registros de entrada, en r6-r9 (no se tocan)."""
    out = [st_dw(10, at + 16 + i, 0) for i in range(0, TREE_NAME_MAX, 8)]
    return out + [
        ldx_dw(1, dir_reg, off["i_ino"]), stx_dw(10, 1, at),
        ldx_dw(1, dir_reg, off["i_sb"]), ldx_w(1, 1, off["s_dev"]), stx_w(10, 1, at + 8), st_w(10, at + 12, 0),
        mov_reg(3, dentry_reg), add_imm(3, off["d_name"] + off["qstr_name"]),
        mov_reg(1, 10), add_imm(1, at + 16), mov_imm(2, 8), call(HELPER_PROBE_READ_KERNEL),   # el puntero al nombre
        ldx_dw(3, 10, at + 16), st_dw(10, at + 16, 0),
        mov_reg(1, 10), add_imm(1, at + 16), mov_imm(2, TREE_NAME_MAX), call(HELPER_PROBE_READ_KERNEL_STR)]


# lo que autoriza una entrada de `allow` (en el campo del rol de su clave): quitar ese nombre, o ponerle encima un fichero
# concreto (por su inodo). La de una cosa no vale para la otra
ALLOW_REMOVE, ALLOW_REPLACE = 0, 1


def _tree_allowed_once(off: dict, m: dict, at: int, yes: str, op: int = ALLOW_REMOVE, src_reg: int | None = None) -> list:
    """Los árboles de Arx: con la clave de nombre ya en [r10+at+16, …) (_tree_name_key en at + 16) y el tgid y comienzo de current en
    [r10-16]/[r10-8] (los de _sec_who), mira en `allow` una autorización de una sola vez para `op`:
    si está, no ha caducado y (con `src_reg`, el dentry de lo que se mueve) es para ese mismo inodo, la gasta (la quita)
    y salta a `yes`; solo quien consigue quitarla la usa. Usa r0-r3, [r10+at, r10+at+16) y [r10-64, r10-56)."""
    same = [] if src_reg is None else [
        ldx_dw(2, 0, 8), ldx_dw(1, src_reg, off["d_inode"]), ("jeq_imm", 1, 0, "tree_noallow"),
        ldx_dw(1, 1, off["i_ino"]), ("jne_reg", 1, 2, "tree_noallow")]
    return [ldx_dw(1, 10, -16), stx_dw(10, 1, at),          # {tgid, rol} — el rol de _sec_who no importa: va la operación
            st_w(10, at + 4, op), ldx_dw(1, 10, -8), stx_dw(10, 1, at + 8),
            ld_map_fd(1, m["allow"]), mov_reg(2, 10), add_imm(2, at), call(HELPER_MAP_LOOKUP),
            ("jeq_imm", 0, 0, "tree_noallow"),
            *same,
            ldx_dw(1, 0, 0), stx_dw(10, 1, -64),
            call(HELPER_KTIME), ldx_dw(1, 10, -64), ("jgt_reg", 0, 1, "tree_noallow"),   # ahora > hasta: caducada
            ld_map_fd(1, m["allow"]), mov_reg(2, 10), add_imm(2, at), call(HELPER_MAP_DELETE),
            ("jeq_imm", 0, 0, yes),                          # ya no estaba: la gastó otro hilo
            "tree_noallow"]

# ── los árboles de Arx: quitar lo que hay dentro ──────────────────────────────────────────────────────────────────────
TREE_DEPTH = 16              # niveles de directorio que se suben buscando una raíz (lo de Arx está a menos)
TREE_DIR_MARK = 232          # 232 = quitar un directorio de los árboles de Arx (el gate mira si tenía algo dentro)
KEEP_MARK = 233              # 233 = cambiar una versión de recuperación (keepguard)
TREE_MARK = 234              # 234 = quitar, vaciar o mover lo de los árboles de Arx (235-243: ftguard, tpm y cgroup2)
# «arx.» y «arx-»: los cuatro primeros bytes de un nombre, leídos como u32 (little-endian)
TREE_UNIT_PREFIXES = tuple(int.from_bytes(x, "little") for x in (b"arx.", b"arx-"))
_TREE_PREV = -104            # el dentry anterior de la subida: el hijo directo de un directorio de unidades
_TREE_NAMEP, _TREE_NAME4 = -120, -112
_TREE_AT = -208              # la clave de la autorización de una vez: [r10-208, r10-112)


def _tree_roots_ptr(m: dict, none: str) -> list:
    """r8 = las raíces (el valor de `roots`); sin él, a `none`."""
    return [st_w(10, -4, 0), ld_map_fd(1, m["roots"]), mov_reg(2, 10), add_imm(2, -4), call(HELPER_MAP_LOOKUP),
            ("jeq_imm", 0, 0, none), mov_reg(8, 0)]


def _tree_walk(off: dict, start_reg: int, protected: str, out: str, tmp: str | None = None, tag: str = "tw",
               units_self: str | None = None) -> list:
    """Desde el dentry de `start_reg`, sube por d_parent hasta TREE_DEPTH niveles buscando una raíz de las de r8 (por
    inodo y, si casa, por dispositivo): TREE_ROOT → `protected`; TREE_TMP → `protected` si es el propio temporal y `out`
    si se llega desde dentro (lo que se borra ahí solo puede ser un temporal); TREE_UNITS → `out` si es el propio
    directorio, y si no, `protected` solo si el nombre de lo que está directamente dentro empieza por «arx.» o «arx-». Sin raíz,
    `out`: fuera de los árboles, sin negar nada. Todo puntero que el núcleo da por anulable (d_inode, i_sb, d_parent, el
    nombre) se comprueba antes de usarse. `tmp`: adónde va lo de dentro de un temporal (si no, a `out`); `tag`: el
    prefijo de sus etiquetas (dos subidas en un programa); `units_self`: adónde va el propio directorio de unidades (si
    no, a `out`). Usa r0-r5 y r9, [r10-120, r10-96)."""
    tmp, units_self = tmp or out, units_self or out
    code = [mov_reg(9, start_reg), st_dw(10, _TREE_PREV, 0)]
    for lv in range(TREE_DEPTH):
        up = f"{tag}_up{lv}"
        code += [ldx_dw(1, 9, off["d_inode"]), ("jeq_imm", 1, 0, up),
                 ldx_dw(2, 1, off["i_ino"]),
                 ldx_dw(3, 1, off["i_sb"]), ("jeq_imm", 3, 0, up), ldx_w(3, 3, off["s_dev"])]
        for k in range(TREE_MAX_ROOTS):
            b, nxt = TREE_ROOT_SIZE * k, f"{tag}_n{lv}_{k}"
            code += [ldx_dw(4, 8, b), ("jeq_imm", 4, 0, up),          # las raíces van seguidas: un 0, ya no hay más
                     ("jne_reg", 4, 2, nxt),
                     ldx_w(4, 8, b + 8), ("jne_reg", 4, 3, nxt),
                     ldx_w(4, 8, b + 12),
                     ("jeq_imm", 4, TREE_ROOT, protected),
                     ("jeq_imm", 4, TREE_TMP, protected if lv == 0 else tmp),
                     ("jeq_imm", 4, TREE_UNITS, units_self if lv == 0 else f"{tag}_unit"),
                     nxt]
        code += [up, ldx_dw(1, 9, off["d_parent"]), ("jeq_imm", 1, 0, out), ("jeq_reg", 1, 9, out),
                 stx_dw(10, 9, _TREE_PREV), mov_reg(9, 1)]
    return code + [("ja", out),
                   f"{tag}_unit",
                   ldx_dw(3, 10, _TREE_PREV), ("jeq_imm", 3, 0, out),
                   add_imm(3, off["d_name"] + off["qstr_name"]),
                   mov_reg(1, 10), add_imm(1, _TREE_NAMEP), mov_imm(2, 8), call(HELPER_PROBE_READ_KERNEL),
                   ("jne_imm", 0, 0, out),
                   ldx_dw(3, 10, _TREE_NAMEP), ("jeq_imm", 3, 0, out),
                   st_w(10, _TREE_NAME4, 0),
                   mov_reg(1, 10), add_imm(1, _TREE_NAME4), mov_imm(2, 4), call(HELPER_PROBE_READ_KERNEL),
                   ("jne_imm", 0, 0, out),
                   ldx_w(1, 10, _TREE_NAME4),
                   *[("jeq_imm", 1, x, protected) for x in TREE_UNIT_PREFIXES],
                   ("ja", out)]


def tree_unlink_program(off: dict, m: dict, rule=_tree_rule, dirs: bool = False) -> bytes:
    """inode_unlink / inode_rmdir (dir, dentry): nada de los árboles de Arx ni de sus unidades se quita, salvo quien
    pasa siempre (el gate, el guardián y el relevo registrados, la ventana de una cuenta, la transacción del paquete) o
    con la autorización de una vez que dejó el gate para ESE nombre y ESE proceso. Lo de su .arx-tmp, sí (un temporal).
    Con el gate caído sin permiso, se niega un rato; después se abre (_tree_gate_down). Fuera de los árboles, nada."""
    return assemble([
        mov_reg(6, 1),
        ldx_dw(7, 6, 8), ("jeq_imm", 7, 0, "allow"),                 # el dentry
        *_tree_roots_ptr(m, "allow"),
        *_tree_walk(off, 7, "tree_prot", "allow"),
        "tree_prot",
        *rule(off, m, "tree_deny", "allow"),
        ldx_dw(9, 6, 0), ("jeq_imm", 9, 0, "tree_deny"),            # el directorio
        *_tree_name_key(off, 9, 7, _TREE_AT + 16),
        *_tree_allowed_once(off, m, _TREE_AT, "allow"),
        "tree_deny",
        call(HELPER_PID_TGID), rsh_imm(0, 32), stx_w(10, 0, -16),   # quien (también si se negó antes de mirarlo)
        mov_imm(8, 0), ldx_dw(1, 7, off["d_inode"]), ("jeq_imm", 1, 0, "tree_target"), ldx_dw(8, 1, off["i_ino"]),
        "tree_target",
        mov_imm(7, TREE_DIR_MARK) if dirs else mov_imm(7, TREE_MARK),
        *_sec_tail(m["tries"]),
    ])


def tree_rmdir_program(off: dict, m: dict) -> bytes:
    """inode_rmdir: lo mismo, con su marca. El núcleo pregunta antes de saber si el directorio está vacío: con algo dentro
    no se iba a quitar de todos modos, y eso lo distingue el gate al leer el intento."""
    return tree_unlink_program(off, m, dirs=True)


RENAME_EXCHANGE = 2
_TREE_SRC = -128             # de dónde sale lo que se mueve: 0 fuera, 1 un temporal, 2 de un árbol
_TREE_OVER = -216            # 1: lo que se mueve se pone encima de algo de un árbol, sin intercambio (r7: el destino)
_TREE_STORE = -168           # la clave de `store`: {prefixlen u32, name[32]}, en [r10-168, r10-132)
_TREE_TAIL = -176            # la longitud del nombre (qstr.len), y después sus 8 últimos bytes en _TREE_NAME4


def _tree_class_a(off: dict, m: dict, dentry_reg: int, yes: str, no: str, unsure: str | None = None) -> list:
    """¿Lo que nombra el dentry de `dentry_reg`, en el directorio de r1 (un inode), es de lo que no tiene copia sellada
    (clase a: directamente en el directorio de estado, TREE_STATE, y con un nombre de `store` por su principio o con
    TREE_STORE_SUFFIX al final)? A `yes` si lo es o si no se puede leer su nombre; a `no` si no; sin poder saber qué
    directorio es (sin inode o sin superbloque), a `unsure` (por omisión `yes`: quien ya sabe que está en un árbol
    protege en la duda; quien no, no niega). Usa r0-r5 y [r10-176, r10-104)."""
    size = TREE_NAME_MAX // 2
    unsure = unsure or yes
    code = [("jeq_imm", 1, 0, unsure), ldx_dw(2, 1, off["i_ino"]),
            ldx_dw(3, 1, off["i_sb"]), ("jeq_imm", 3, 0, unsure), ldx_w(3, 3, off["s_dev"])]
    for k in range(TREE_MAX_ROOTS):
        b, nxt = TREE_ROOT_SIZE * k, f"ca_n{k}"
        code += [ldx_dw(4, 8, b), ("jeq_imm", 4, 0, no),
                 ("jne_reg", 4, 2, nxt), ldx_w(4, 8, b + 8), ("jne_reg", 4, 3, nxt),
                 ldx_w(4, 8, b + 12), ("jeq_imm", 4, TREE_STATE, "ca_state"),
                 nxt]
    suffix = int.from_bytes(TREE_STORE_SUFFIX, "little")
    return code + [
        ("ja", no),
        "ca_state",
        mov_reg(3, dentry_reg), add_imm(3, off["d_name"] + off["qstr_name"]),
        mov_reg(1, 10), add_imm(1, _TREE_NAMEP), mov_imm(2, 8), call(HELPER_PROBE_READ_KERNEL),
        ("jne_imm", 0, 0, yes),
        ldx_dw(3, 10, _TREE_NAMEP), ("jeq_imm", 3, 0, yes),
        *[st_dw(10, _TREE_STORE + i, 0) for i in range(0, 4 + size + 4, 8)],
        st_w(10, _TREE_STORE, size * 8),
        mov_reg(1, 10), add_imm(1, _TREE_STORE + 4), mov_imm(2, size), call(HELPER_PROBE_READ_KERNEL_STR),
        ("jgt_imm", 0, size, yes),                                   # un error (negativo): como si lo fuera
        ld_map_fd(1, m["store"]), mov_reg(2, 10), add_imm(2, _TREE_STORE), call(HELPER_MAP_LOOKUP),
        ("jne_imm", 0, 0, yes),
        # por cómo acaba: los 8 últimos bytes del nombre (qstr.len, justo antes del puntero al nombre)
        st_dw(10, _TREE_TAIL, 0),
        mov_reg(3, dentry_reg), add_imm(3, off["d_name"] + off["qstr_name"] - 4),
        mov_reg(1, 10), add_imm(1, _TREE_TAIL), mov_imm(2, 4), call(HELPER_PROBE_READ_KERNEL),
        ("jne_imm", 0, 0, yes),
        ldx_w(1, 10, _TREE_TAIL), ("jgt_imm", 1, len(TREE_STORE_SUFFIX), "ca_tail"), ("ja", no),
        "ca_tail",
        ldx_dw(3, 10, _TREE_NAMEP), add_reg(3, 1), add_imm(3, -8),
        st_dw(10, _TREE_NAME4, 0),
        mov_reg(1, 10), add_imm(1, _TREE_NAME4), mov_imm(2, 8), call(HELPER_PROBE_READ_KERNEL),
        ("jne_imm", 0, 0, yes),
        ldx_dw(1, 10, _TREE_NAME4), rsh_imm(1, 8 * (8 - len(TREE_STORE_SUFFIX))),
        insn(0x18, 2, 0, 0, _s32(suffix & 0xFFFFFFFF)), insn(0, 0, 0, 0, _s32(suffix >> 32)),
        ("jeq_reg", 1, 2, yes),
        ("ja", no)]


def tree_rename_program(off: dict, m: dict, rule=_tree_rule) -> bytes:
    """inode_rename (old_dir, old_dentry, new_dir, new_dentry, flags): en los árboles de Arx solo se reemplaza con un
    temporal de su .arx-tmp, y nunca lo que no tiene copia sellada (clase a: `store`). Mover lo que está (dentro del
    mismo árbol o fuera), meter algo de fuera, entrar en un .arx-tmp o un intercambio (RENAME_EXCHANGE) con algo de un
    árbol: solo quien pasa siempre (_tree_rule), o poner un fichero con la autorización de una vez que dejó el gate
    para ESE nombre, ESE proceso y ESE inodo (una unidad de Arx, que no tiene .arx-tmp). Fuera de los árboles, nada."""
    return assemble([
        mov_reg(6, 1),
        *_tree_roots_ptr(m, "allow"),
        st_dw(10, _TREE_SRC, 0), st_dw(10, _TREE_OVER, 0),
        ldx_dw(7, 6, 8), ("jeq_imm", 7, 0, "tr_dst"),             # lo que se mueve
        *_tree_walk(off, 7, "tr_src_prot", "tr_dst", tmp="tr_src_tmp", tag="ts", units_self="tr_src_prot"),
        "tr_src_tmp", st_dw(10, _TREE_SRC, 1), ("ja", "tr_dst"),
        "tr_src_prot", st_dw(10, _TREE_SRC, 2),
        "tr_dst",
        ldx_dw(7, 6, 24), ("jeq_imm", 7, 0, "tr_dst_out"),         # adónde (negativo si no existe: su padre vale)
        *_tree_walk(off, 7, "tr_dst_prot", "tr_dst_out", tmp="tr_dst_tmp", tag="td", units_self="tree_prot"),
        "tr_dst_out",                                                 # adónde, fuera: lo de un árbol sale de él
        ldx_dw(1, 10, _TREE_SRC), ("jeq_imm", 1, 2, "tree_prot"), ("ja", "allow"),
        "tr_dst_tmp",                                                 # a un .arx-tmp no entra nada de fuera
        ldx_dw(1, 10, _TREE_SRC), ("jeq_imm", 1, 1, "allow"), ("ja", "tree_prot"),
        "tr_dst_prot",
        ldx_dw(1, 6, 32), and_imm(1, RENAME_EXCHANGE), ("jne_imm", 1, 0, "tree_prot"),
        st_dw(10, _TREE_OVER, 1),
        ldx_dw(1, 10, _TREE_SRC), ("jne_imm", 1, 1, "tree_prot"),   # solo un temporal reemplaza
        ldx_dw(1, 6, 16),                                             # el directorio de destino
        *_tree_class_a(off, m, 7, "tree_prot", "allow"),
        "tree_prot",
        *rule(off, m, "tree_deny", "allow"),
        ldx_dw(1, 10, _TREE_OVER), ("jeq_imm", 1, 0, "tree_deny"),
        ldx_dw(8, 6, 8), ("jeq_imm", 8, 0, "tree_deny"),            # lo que se mueve
        ldx_dw(9, 6, 16), ("jeq_imm", 9, 0, "tree_deny"),           # el directorio de destino
        *_tree_name_key(off, 9, 7, _TREE_AT + 16),
        *_tree_allowed_once(off, m, _TREE_AT, "allow", op=ALLOW_REPLACE, src_reg=8),
        "tree_deny",
        call(HELPER_PID_TGID), rsh_imm(0, 32), stx_w(10, 0, -16),
        mov_imm(8, 0), ldx_dw(1, 6, 8), ("jeq_imm", 1, 0, "tree_target"), ldx_dw(1, 1, off["d_inode"]),
        ("jeq_imm", 1, 0, "tree_target"), ldx_dw(8, 1, off["i_ino"]),
        "tree_target",
        mov_imm(7, TREE_MARK),
        *_sec_tail(m["tries"]),
    ])


def tree_trunc_program(off: dict, m: dict, file: bool = False, link: bool = False, rule=_tree_rule) -> bytes:
    """path_truncate (path) / file_truncate (file, Linux 6.2+: ftruncate y open con O_TRUNC) / inode_link (old_dentry,
    dir, new_dentry): lo que no tiene copia sellada (clase a: lo del gate, el registro y las llaves, directamente en el
    estado) no se vacía ni se enlaza en otro sitio (un enlace fuera lo dejaría vaciar por ese otro nombre), salvo quien
    pasa siempre. Lo demás, nada: ni se sube por los árboles (lo de cada sitio, por su directorio)."""
    if link:
        dentry = []
    elif file:
        dentry = [ldx_dw(7, 7, off["f_path"] + off["p_dentry"]), ("jeq_imm", 7, 0, "allow")]
    else:
        dentry = [ldx_dw(7, 7, off["p_dentry"]), ("jeq_imm", 7, 0, "allow")]
    return assemble([
        mov_reg(6, 1),
        ldx_dw(7, 6, 0), ("jeq_imm", 7, 0, "allow"),
        *dentry,
        *_tree_roots_ptr(m, "allow"),
        ldx_dw(1, 7, off["d_parent"]), ("jeq_imm", 1, 0, "allow"), ("jeq_reg", 1, 7, "allow"),
        ldx_dw(1, 1, off["d_inode"]),
        *_tree_class_a(off, m, 7, "tree_prot", "allow", unsure="allow"),
        "tree_prot",
        *rule(off, m, "tree_deny", "allow"),
        "tree_deny",
        call(HELPER_PID_TGID), rsh_imm(0, 32), stx_w(10, 0, -16),
        mov_imm(8, 0), ldx_dw(1, 7, off["d_inode"]), ("jeq_imm", 1, 0, "tree_target"), ldx_dw(8, 1, off["i_ino"]),
        "tree_target",
        mov_imm(7, TREE_MARK),
        *_sec_tail(m["tries"]),
    ])


def tree_ftrunc_program(off: dict, m: dict) -> bytes:
    return tree_trunc_program(off, m, file=True)


def tree_link_program(off: dict, m: dict) -> bytes:
    return tree_trunc_program(off, m, link=True)


# Los bits de iattr.ia_valid que guarda cada fichero de `code` (su valor): el tamaño, siempre; el modo y el dueño, solo en
# lo de Arx (un gestor de paquetes cambia el modo del fichero que acaba de sustituir, y eso es suyo)
ATTR_MODE, ATTR_UID, ATTR_GID, ATTR_SIZE = 1, 2, 4, 8
CODE_ANY = ATTR_SIZE
CODE_OWN = ATTR_MODE | ATTR_UID | ATTR_GID | ATTR_SIZE


def tree_code_program(off: dict, m: dict, setattr: bool = False, rule=_tree_rule) -> bytes:
    """file_open (file) / inode_setattr ([idmap,] dentry, iattr): los ficheros con el código que corre Arx (`code`, por
    inodo) no se abren para escribir ni se les cambia lo que dice su valor (CODE_ANY, CODE_OWN), salvo quien pasa
    siempre. Lo que no es una apertura para escribir ni un cambio de esos atributos (leerlos, ejecutarlos) sale lo
    primero."""
    if setattr:
        at = 8 * off["setattr_dentry"]
        head = [ldx_dw(1, 6, at + 8), ("jeq_imm", 1, 0, "allow"),
                ldx_w(9, 1, off["ia_valid"]), and_imm(9, CODE_OWN), ("jeq_imm", 9, 0, "allow"),
                ldx_dw(1, 6, at), ("jeq_imm", 1, 0, "allow"),
                ldx_dw(7, 1, off["d_inode"])]
        listed = [ldx_w(1, 0, 0), and_reg(1, 9), ("jeq_imm", 1, 0, "allow")]
    else:
        head = [ldx_dw(1, 6, 0), ("jeq_imm", 1, 0, "allow"),
                ldx_w(2, 1, off["f_mode"]), and_imm(2, FMODE_WRITE_BIT), ("jeq_imm", 2, 0, "allow"),
                ldx_dw(7, 1, off["f_inode"])]
        listed = []
    return assemble([
        mov_reg(6, 1),
        *head,
        ("jeq_imm", 7, 0, "allow"),
        ldx_dw(1, 7, off["i_ino"]), stx_dw(10, 1, -40),
        ldx_dw(1, 7, off["i_sb"]), ("jeq_imm", 1, 0, "allow"),
        ldx_w(1, 1, off["s_dev"]), stx_w(10, 1, -32),
        ldx_w(1, 7, off["i_generation"]), stx_w(10, 1, -28),
        ld_map_fd(1, m["code"]), mov_reg(2, 10), add_imm(2, -40), call(HELPER_MAP_LOOKUP),
        ("jne_imm", 0, 0, "listed"),
        st_w(10, -28, 0),                      # un sistema de ficheros que no da la generación
        ld_map_fd(1, m["code"]), mov_reg(2, 10), add_imm(2, -40), call(HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "allow"),
        "listed",
        *listed,
        *rule(off, m, "tree_deny", "allow"),
        "tree_deny",
        call(HELPER_PID_TGID), rsh_imm(0, 32), stx_w(10, 0, -16),
        ldx_dw(8, 7, off["i_ino"]),
        mov_imm(7, TREE_MARK),
        *_sec_tail(m["tries"]),
    ])


def tree_setattr_program(off: dict, m: dict) -> bytes:
    return tree_code_program(off, m, setattr=True)


def sec_sigio_program(off: dict, m: dict) -> bytes:
    """file_send_sigiotask(task, fown, sig): una señal por E/S al relevo registrado, negada salvo las inofensivas, la
    haga llegar quien la haga llegar (quien corre es quien hizo la E/S: se apunta sin autor)."""
    from arx.modules import procguard
    return assemble([
        mov_reg(6, 1),
        ldx_w(7, 6, 16),                       # la señal; 0 = SIGIO
        *[("jeq_imm", 7, sig, "allow") for sig in procguard.HARMLESS_IO],
        ldx_dw(1, 6, 0),
        ldx_w(8, 1, off["tgid"]),
        stx_w(10, 8, -16), st_w(10, -12, ROLE_RELAY),
        ldx_dw(2, 1, off["group_leader"]), ("jeq_imm", 2, 0, "allow"),
        ldx_dw(3, 2, off["start"]),
        div_imm(3, NSEC_PER_TICK),
        stx_dw(10, 3, -8),
        ld_map_fd(1, m["who"]), mov_reg(2, 10), add_imm(2, -16),
        call(HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "allow"),
        lsh_imm(7, 32), or_reg(8, 7),          # el destino y, arriba, la señal
        mov_imm(7, procguard.SIGIO_MARK),
        st_w(10, -16, 0),
        *_sec_tail(m["tries"]),
    ])


def sec_limit_program(off: dict, m: dict) -> bytes:
    """task_setrlimit(task, …): los límites del relevo registrado los cambian él, los demás procesos de Arx y pid 1."""
    from arx.modules import procguard
    return assemble([
        mov_reg(6, 1),
        ldx_dw(1, 6, 0),
        *_sec_target_relay(off, m["who"], 1, "allow"),
        ("jeq_imm", 0, 1, "allow"),            # pid 1
        *_sec_who(off, m["who"], (ROLE_GATE, ROLE_GUARD, ROLE_RELAY), "allow"),
        mov_imm(1, procguard.LIMITS["rlimit"]), lsh_imm(1, 32), or_reg(8, 1),
        mov_imm(7, procguard.LIMIT_MARK),
        *_sec_tail(m["tries"]),
    ])


def sec_switch_program(off: dict, m: dict) -> bytes:
    """file_open: mientras `knobs` lo diga (KNOB_OPEN: el programa de sysctl de Arx no está puesto, como en un servidor sin
    cgroup2), abrir para escribir las claves de ftguard.SWITCHES es solo del gate registrado. La clave se reconoce por el
    nombre de su ctl_table, el mismo en todos los montajes de /proc."""
    if m.get("knobs") is None:
        return assemble([mov_imm(0, 0), exit_()])       # un conjunto de antes, que aún no tiene ese mapa
    from arx.modules import ftguard, procguard, sysctlguard
    names = [(sysctlguard.KEYS.index(key), key.rsplit("/", 1)[1].encode("ascii")) for key in ftguard.SWITCHES]
    size = max(len(n) for _i, n in names) + 1           # con su cero
    out = [
        mov_reg(6, 1),
        ldx_dw(1, 6, 0),
        ldx_w(2, 1, off["f_mode"]), and_imm(2, FMODE_WRITE), ("jeq_imm", 2, 0, "allow"),
        ldx_dw(9, 1, off["f_inode"]), ("jeq_imm", 9, 0, "allow"),
        ldx_dw(2, 9, off["i_sb"]), ldx_dw(2, 2, off["s_magic"]), ("jne_imm", 2, procguard.PROC_MAGIC, "allow"),
        st_w(10, -20, KNOB_OPEN), ld_map_fd(1, m["knobs"]), mov_reg(2, 10), add_imm(2, -20), call(HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "allow"),
        ldx_w(1, 0, 0), ("jeq_imm", 1, 0, "allow"),
        *_sec_vacant(m["occupied"], "allow"),
        *procguard._read(9, off["sysctl_entry"], 8), ldx_dw(7, 10, -40), ("jeq_imm", 7, 0, "allow"),
        *procguard._read(7, off["procname"], 8), ldx_dw(7, 10, -40),
        st_dw(10, -40, 0), st_dw(10, -32, 0),
        *procguard._read(7, 0, size),
        ldx_dw(7, 10, -40), ldx_dw(9, 10, -32),
    ]
    for i, name in names:
        out += [sysctlguard._imm64(1, sysctlguard._word(name)), ("jne_reg", 7, 1, f"k{i}"),
                sysctlguard._imm64(1, sysctlguard._word(name[8:])), ("jne_reg", 9, 1, f"k{i}"),
                mov_imm(8, sysctlguard.OPENED + i), ("ja", "who"), f"k{i}"]
    return assemble([*out, ("ja", "allow"), "who", *_sec_who(off, m["who"], (ROLE_GATE,), "allow"),
                     mov_imm(7, SWITCH_MARK), *_sec_tail(m["tries"])])


def _core(name: str):
    """El programa de ese nombre de coreguard (que importa este módulo)."""
    def build(off: dict, m: dict) -> bytes:
        from arx.modules import coreguard
        return getattr(coreguard, name)(off, m)
    build.__name__ = name
    return build


def _keep(hook: str):
    """El programa de keepguard (que importa este módulo) para ese gancho."""
    def build(off: dict, m: dict) -> bytes:
        from arx.modules import keepguard
        return getattr(keepguard, keepguard.PROGRAMS[hook])(off, m)
    build.__name__ = hook
    return build


def _fits(hook: str, fds: dict) -> bool:
    """¿Lleva ese programa un conjunto con estos mapas? Los de los árboles y los de keepguard, solo con los suyos."""
    if hook.startswith("keep_"):
        from arx.modules import keepguard
        return keepguard.ready(hook, fds)
    return not hook.startswith("tree_") or tree_ready(fds)


SEC_PROGRAMS = (("open", "l_open", sec_open_program, b"arx_sec_open"),
                ("unlink", "l_unlink", sec_pin_program, b"arx_sec_unlink"),
                ("rename", "l_rename", sec_rename_program, b"arx_sec_rename2"),
                ("umount", "l_umount", sec_umount_program, b"arx_sec_umount"),
                ("map", "l_map", sec_map_program, b"arx_sec_map"),
                ("kill", "l_kill", sec_kill_program, b"arx_sec_kill"),
                ("ptrace", "l_ptrace", sec_ptrace_program, b"arx_sec_ptrace"),
                # file_ioctl(file, cmd, arg) y file_lock(file, cmd): el primer argumento es el mismo que el de file_open
                ("ioctl", "l_ioctl", sec_open_program, b"arx_sec_ioctl"),
                ("lock", "l_lock", sec_open_program, b"arx_sec_lock"),
                ("ioctl32", "l_ioctl32", sec_open_program, b"arx_sec_ioctl32"),
                ("bpf", "l_bpf", sec_bpf_program, b"arx_sec_bpf"),
                ("prog", "l_prog", sec_prog_program, b"arx_sec_prog"),
                # pinroot (ROOT_SCHEMA): inode_rmdir(dir, dentry), con la misma regla que quitar lo de dentro
                ("rmdir", "l_rmdir", sec_pin_program, b"arx_sec_rmdir"),
                ("mkdir", "l_mkdir", sec_mkdir_program, b"arx_sec_mkdir"),
                ("symlink", "l_symlink", sec_symlink_program, b"arx_sec_symlink"),
                ("create", "l_create", sec_create_program, b"arx_sec_create"),
                ("link", "l_link", sec_link_program, b"arx_sec_link"),
                ("renin", "l_renin", sec_renin_program, b"arx_sec_renin"),
                ("mount", "l_mount", sec_mount_program, b"arx_sec_mount"),
                ("mvmount", "l_mvmount", sec_mount_program, b"arx_sec_mvmount"),
                ("free", "l_free", sec_free_program, b"arx_sec_free"),
                ("tree_free", "l_tree_free", sec_tree_free_program, b"arx_tree_free"),
                ("tree_unlink", "l_tree_unlink", tree_unlink_program, b"arx_tree_unlink"),
                ("tree_rmdir", "l_tree_rmdir", tree_rmdir_program, b"arx_tree_rmdir"),
                ("tree_rename", "l_tree_rename", tree_rename_program, b"arx_tree_rename"),
                ("tree_ptrunc", "l_tree_ptrunc", tree_trunc_program, b"arx_tree_ptrunc"),
                ("tree_ftrunc", "l_tree_ftrunc", tree_ftrunc_program, b"arx_tree_ftrunc"),
                ("tree_link", "l_tree_link", tree_link_program, b"arx_tree_link"),
                ("tree_open", "l_tree_open", tree_code_program, b"arx_tree_open"),
                ("tree_setattr", "l_tree_setattr", tree_setattr_program, b"arx_tree_setatt"),
                ("sigio", "l_sigio", sec_sigio_program, b"arx_sec_sigio"),
                ("limit", "l_limit", sec_limit_program, b"arx_sec_limit"),
                ("switch", "l_switch", sec_switch_program, b"arx_sec_switch"),
                ("core", "l_core", _core("reason_program"), b"arx_sec_core"),
                ("kread", "l_kread", _core("read_program"), b"arx_sec_kread"),
                ("kload", "l_kload", _core("load_program"), b"arx_sec_kload"),
                ("swap", "l_swap", _core("swap_program"), b"arx_sec_swap"),
                ("trace", "l_trace", _core("trace_program"), b"arx_sec_trace"),
                ("probe", "l_probe", _core("probe_program"), b"arx_sec_probe"),
                ("claim", "l_claim", sec_claim_program, b"arx_sec_claim"),
                *((h, f"l_{h}", _keep(h), os.fsencode(f"arx_{h}"[:15])) for h in KEEP_HOOKS))


def old_builds(link: str) -> tuple:
    """Los constructores de los programas de versiones anteriores de Arx para ese enlace (bpflsm_hist): un conjunto que
    los lleve se reconoce como de Arx y recibe los de esta versión (mend)."""
    from arx.modules import bpflsm_hist
    return (*bpflsm_hist.OLD_BUILDS.get(link, ()), *bpflsm_hist.schema_11(link))


def _known_programs(link: str, build, off: dict, attach: int | None, kname: bytes, fds: dict):
    """Los programas de Arx que puede llevar ese enlace: («ok» u «old», la función que carga uno para leer su tag). «ok» es
    solo el de esta versión como se carga ahora; «old», los de versiones anteriores y el de esta sin ajustar las lecturas de
    sus argumentos (hookargs.forms). La función lanza BpfError, o KeyError si al conjunto le falta un mapa."""
    from arx.modules import hookargs
    for n, bld in enumerate((build, *old_builds(link)) if attach is not None else ()):
        try:
            forms = hookargs.forms(bld(off, fds), attach)
        except (BpfError, KeyError) as e:
            def fail(e=e):
                raise e
            yield "old", fail
            continue
        for i, insns in enumerate(forms):
            form = TO_COMPARE + b"%d" % n + b"w" * i
            yield "old" if n or i else "ok", lambda insns=insns, form=form: prog_load(
                insns, attach, kname, variant=form, as_is=True)


MEND_SUFFIX = "-new"        # el nombre temporal al reponer un enlace fijado (bpffs niega los nombres con punto)
BPF_LINK_TYPE_TRACING = 2


def _health_branch(off: dict, ask_fd: int, answer_fd: int) -> list:
    """La comprobación de salud del gate (SelfGuard.check), con el ctx en r6 y la señal en r7: si el hilo que dice `ask`
    se manda a sí mismo la señal 0, su número se copia a `answer` y se le contesta lo que pide (EPERM o nada). Lo demás
    sigue. Gasta r0-r5, r8, r9 y [r10-24, r10)."""
    return [
        ("jne_imm", 7, 0, "no_ask"),
        st_w(10, -4, 0),
        ld_map_fd(1, ask_fd),
        mov_reg(2, 10), add_imm(2, -4),
        call(HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "no_ask"),
        ldx_w(9, 0, 0),                         # el número (0: no se pregunta nada)
        ("jeq_imm", 9, 0, "no_ask"),
        ldx_w(8, 0, 4),                         # qué contestar
        ldx_dw(1, 0, 8),                        # el hilo que pregunta
        stx_dw(10, 1, -16),
        call(HELPER_PID_TGID),
        ldx_dw(1, 10, -16),
        ("jne_reg", 0, 1, "no_ask"),
        rsh_imm(0, 32),
        ldx_dw(1, 6, 0),
        ldx_w(1, 1, off["tgid"]),
        ("jne_reg", 0, 1, "no_ask"),
        ld_map_fd(1, answer_fd),
        mov_reg(2, 10), add_imm(2, -4),
        call(HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "no_ask"),
        stx_dw(0, 9, 0),
        ("jeq_imm", 8, 0, "allow"),
        mov_imm(0, -EPERM),
        exit_(),
        "no_ask",
    ]


def kill_program(off: dict, protect_fd: int, state_fd: int, tries_fd: int, ask_fd: int | None = None,
                 answer_fd: int | None = None) -> bytes:
    harmless = [("jeq_imm", 7, s, "allow") for s in HARMLESS_SIGNALS]
    health = _health_branch(off, ask_fd, answer_fd) if ask_fd is not None and answer_fd is not None else []
    return assemble([mov_reg(6, 1), ldx_dw(7, 6, 16), *health, *harmless, *_target(off, protect_fd),
                     *_self_tail(protect_fd, state_fd, tries_fd, pid1_rules=True)])


HEALTH_ASK = struct.Struct("<IIQ")     # número, qué contestar (1: EPERM) y el hilo que pregunta (pid_tgid)
# Mientras PID 1 guarda en su FDSTORE el valor de las dos mitades del gate (memfd_secret), adjuntarse a PID 1 (ptrace,
# process_vm_* y pidfd_getfd: todos piden el modo ATTACH) se niega como adjuntarse a Arx: solo Arx, o la ventana de una
# cuenta. Leer (/proc/1/fd, lsof, ss) no se toca. La marca: esta clave en `protect` (ningún tgid es 0xFFFFFFFF).
PID1_HOLDS = 0xFFFFFFFF
_PID1_HOLDS_IMM = PID1_HOLDS - (1 << 32)   # el mismo, como inmediato de 32 bits con signo (st_w lo escribe así)


def ptrace_program(off: dict, protect_fd: int, state_fd: int, tries_fd: int) -> bytes:
    return assemble([mov_reg(6, 1), ldx_dw(1, 6, 8), and_imm(1, PTRACE_MODE_ATTACH), ("jeq_imm", 1, 0, "allow"),
                     mov_imm(7, PTRACE_MARK),
                     ldx_dw(1, 6, 0), ldx_w(8, 1, off["tgid"]), ("jne_imm", 8, 1, "pid1_arx"),
                     st_w(10, -4, _PID1_HOLDS_IMM),
                     ld_map_fd(1, protect_fd), mov_reg(2, 10), add_imm(2, -4), call(HELPER_MAP_LOOKUP),
                     ("jeq_imm", 0, 0, "allow"),
                     ldx_w(3, 0, 0), stx_w(10, 3, -8), st_w(10, -4, 1),
                     ("ja", "pid1_tail"),
                     "pid1_arx",
                     *_target(off, protect_fd),
                     "pid1_tail",
                     *_self_tail(protect_fd, state_fd, tries_fd, pid1_rules=False)])


class SelfGuard:
    """Carga los dos programas (en arx-gate), mantiene quién es Arx, la ventana de la palabra y el permiso de systemd,
    y lee los intentos."""

    def __init__(self, btf_path: str = BTF_PATH, ring: tuple[int, int] | None = None):
        """`ring`: (fd, fd de los perdidos) del ringbuf urgente del gate (bpfring.urgent), para lo que tiene que saber en
        el acto (cgvista4: las opciones de cgroup2)."""
        from arx.modules import procguard
        btf = kernel_btf(btf_path)
        self.off = self_offsets(btf)
        if self.off is None:
            raise BpfError(0, tr("this kernel's BTF lacks what self-protection needs"))
        self.fds: list[int] = []
        self.links: list[int] = []       # los de `fds` que enganchan: al cerrar, los primeros (close_fds)
        try:
            self.protect_fd = map_create(4, 4, MAX_SELF, b"arx_self")
            self.fds.append(self.protect_fd)
            self.state_fd = map_create(4, STATE_VALUE, 1, b"arx_self_state", BPF_MAP_TYPE_ARRAY)
            self.fds.append(self.state_fd)
            self.tries_fd = map_create(4, TRIES_VALUE, MAX_DENIED, b"arx_self_tries")
            self.fds.append(self.tries_fd)
            seed_tries(self.tries_fd)
            self.files_fd = map_create(8, 4, MAX_SELF, b"arx_self_cgf")
            self.fds.append(self.files_fd)
            self.arxfiles_fd = map_create(8, 4, MAX_SECRETS, b"arx_self_own")   # L3, M1
            self.fds.append(self.arxfiles_fd)
            self.ask_fd = map_create(4, HEALTH_ASK.size, 1, b"arx_self_ask", BPF_MAP_TYPE_ARRAY, BPF_F_RDONLY_PROG)
            self.fds.append(self.ask_fd)
            self.answer_fd = map_create(4, 8, 1, b"arx_self_ans", BPF_MAP_TYPE_ARRAY)
            self.fds.append(self.answer_fd)
            self.not_loaded: list[str] = []     # gate-vuelve (2): los sellados en este arranque; el resto carga
            for prog, hook, name in ((kill_program, "kill", b"arx_self_kill"),
                                     (ptrace_program, "ptrace", b"arx_self_trace"),
                                     (cgfile_program, "open", b"arx_self_cgf"),
                                     (arxfile_program, "open", b"arx_self_own")):
                if prog is arxfile_program:      # cuarta revisión de L3 (M1): el valor de autorización del TPM
                    args = (self.off, self.protect_fd, self.tries_fd, self.arxfiles_fd)
                else:
                    args = (self.off, self.protect_fd, self.state_fd, self.tries_fd) + \
                        ((self.files_fd,) if prog is cgfile_program else
                         (self.ask_fd, self.answer_fd) if prog is kill_program else ())
                try:
                    fd, _log = prog_load(prog(*args), self.off[hook], name)
                except BpfError as e:
                    if load_failure(e) != "sealed":
                        raise
                    self.not_loaded.append(name.decode())
                    continue
                self.fds.append(fd)
                self._hooked(attach(fd))
            self.devs_fd = None
            self.exes_fd = None
            self.tpm_guarded = False
            if self.off.get("i_rdev") is not None and self.off.get("real_parent") is not None:
                try:   # R6: opcional
                    self.devs_fd = map_create(4, 4, 8, b"arx_self_devs")
                    self.fds.append(self.devs_fd)
                    self.exes_fd = map_create(16, 4, MAX_TPM_EXES, b"arx_self_tpmx")   # T1
                    self.fds.append(self.exes_fd)
                    fd, _log = prog_load(devfile_program(self.off, self.protect_fd, self.state_fd, self.tries_fd,
                                                         self.devs_fd, self.exes_fd), self.off["open"],
                                         b"arx_self_tpm")
                    self.fds.append(fd)
                    self._hooked(attach(fd))
                    self.tpm_guarded = True
                except BpfError:
                    self.tpm_guarded = False
            self._load_exe_writes()
            self.mkdir_guarded = False
            if self.off.get("mkdir") is not None:
                try:   # L3-6: si este núcleo no lo admite, sigue lo demás (y el repaso de 2 s del gate)
                    fd, _log = prog_load(mkdir_program(self.off, self.protect_fd, self.state_fd, self.tries_fd,
                                                       self.files_fd), self.off["mkdir"], b"arx_self_mkdir")
                    self.fds.append(fd)
                    self._hooked(attach(fd))
                    self.mkdir_guarded = True
                except BpfError:
                    self.mkdir_guarded = False
            self.mounts_guarded: list[str] = []
            self.mnts_fd = self.mntns_fd = None
            if all(self.off.get(k) is not None for k in MOUNT_KEYS):
                for key in MOUNT_HOOKS:
                    if self.off.get(key) is None or self.off.get(key + "_arg") is None:
                        continue
                    try:   # cgvista (M1): si este núcleo no lo admite, sigue lo demás
                        if self.mnts_fd is None:
                            self.mnts_fd = map_create(8, 4, 16, b"arx_self_mnts")
                            self.fds.append(self.mnts_fd)
                            self.mntns_fd = map_create(4, 4, MAX_MNTNS, b"arx_self_mntns")
                            self.fds.append(self.mntns_fd)
                        fd, _log = prog_load(mount_program(self.off, self.protect_fd, self.state_fd, self.tries_fd,
                                                           self.files_fd, self.mnts_fd, self.mntns_fd,
                                                           self.off[key + "_arg"], self.off.get(key + "_flags_arg")),
                                             self.off[key],
                                             b"arx_self_" + key.encode()[:6])
                        self.fds.append(fd)
                        self._hooked(attach(fd))
                        self.mounts_guarded.append(key)
                    except BpfError:
                        continue
            self.cg2opts_guarded: list[str] = []
            cg2dev = cgroupfs.cgroup2_dev()
            if cg2dev is not None and self.off.get("sb_set_mnt_opts") is not None \
                    and self.off.get("sb_set_mnt_opts_arg") is not None:
                try:   # cgvista4: si este núcleo no lo admite, sigue el repaso del gate (las opciones)
                    fd, _log = prog_load(cg2opts_program(self.off, self.protect_fd, self.state_fd, self.tries_fd,
                                                         self.off["sb_set_mnt_opts_arg"], cg2dev, ring),
                                         self.off["sb_set_mnt_opts"], b"arx_self_cg2op")
                    self.fds.append(fd)
                    self._hooked(attach(fd))
                    self.cg2opts_guarded.append("sb_set_mnt_opts")
                except BpfError:
                    pass
            if self.off.get("mount") is not None and self.off.get("mount_type_arg") is not None \
                    and self.off.get("mount_flags_arg") is not None \
                    and all(self.off.get(k) is not None for k in ("nsproxy", "cgroup_ns", "cgns_inum")):
                try:
                    fd, _log = prog_load(newcg2_program(self.off, self.protect_fd, self.state_fd, self.tries_fd,
                                                        self.off["mount_type_arg"], self.off["mount_flags_arg"]),
                                         self.off["mount"], b"arx_self_cg2mn")
                    self.fds.append(fd)
                    self._hooked(attach(fd))
                    self.cg2opts_guarded.append("sb_mount")
                except BpfError:
                    pass
            self.remount_guarded = False
            if self.off.get("sb_remount") is not None and self.off.get("sb_remount_arg") is not None:
                try:   # rev-cgvista3 (3b): si este núcleo no lo admite, sigue lo demás (y el repaso de las opciones)
                    fd, _log = prog_load(remount_program(self.off, self.protect_fd, self.state_fd, self.tries_fd,
                                                         self.off["sb_remount_arg"], cg2dev, ring),
                                         self.off["sb_remount"],
                                         b"arx_self_remnt")
                    self.fds.append(fd)
                    self._hooked(attach(fd))
                    self.remount_guarded = True
                except BpfError:
                    self.remount_guarded = False
            self.setattr_guarded = False
            if all(self.off.get(k) is not None for k in ("setattr", "setattr_dentry", "d_inode")):
                try:   # rev-lanzamiento (N2): si este núcleo no lo admite, sigue lo demás
                    fd, _log = prog_load(setattr_program(self.off, self.protect_fd, self.state_fd, self.tries_fd,
                                                         self.files_fd), self.off["setattr"], b"arx_self_attr")
                    self.fds.append(fd)
                    self._hooked(attach(fd))
                    self.setattr_guarded = True
                except BpfError:
                    self.setattr_guarded = False
            self.procguard = procguard.ProcGuard(self, btf)
        except BaseException:
            self.close()
            raise
        self.procs: dict[int, int] = {}
        self.cgfiles: dict[int, int] = {}
        self.arxfiles: dict[tuple[int, int], bool] = {}
        self.tpm_exes: dict[tuple[int, int], str] = {}
        self.tpm_strict = False
        self.seen: dict[int, int] = {}
        self.lost: int | None = 0
        self.unlock_until_ns = 0
        self.pid1_ok = False
        self.gate_stale_ns = 0
        # el reloj de bpf_ktime_get_ns: CLOCK_MONOTONIC del espacio de tiempo inicial (dentro de uno con desfase se le
        # quita, como en Enforcer.beat)
        self.mono_offset_ns = timens_monotonic_offset_ns()

    def check(self) -> bool:
        """¿Corren los programas de Arx? El gate se manda la señal 0 con un número al azar por preguntar, pidiendo una vez
        que pase y otra que no: su programa copia el número y contesta lo pedido. False si algo no casa; lanza OSError si
        no se pudo preguntar."""
        zero, ok = struct.pack("<I", 0), True
        me = os.getpid() << 32 | threading.get_native_id()
        for deny in (0, 1):
            number = 1 + secrets.randbelow(0xFFFFFFFF)
            map_update(self.ask_fd, zero, HEALTH_ASK.pack(number, deny, me))
            try:
                os.kill(os.getpid(), 0)
                denied = 0
            except PermissionError:
                denied = 1
            finally:
                map_update(self.ask_fd, zero, bytes(HEALTH_ASK.size))
            got = _elem(BPF_MAP_LOOKUP_ELEM, self.answer_fd, zero, bytes(8))
            ok = ok and denied == deny and struct.unpack("<Q", got[:8])[0] == number
        return ok

    def _load_exe_writes(self) -> None:
        """N2 y N1 (rev-gatepin13/14): abrir para escribir y truncar un ejecutable de la lista del TPM, negado (programas
        opcionales: lo que este núcleo no admite se queda sin cargar y lo dice el estado del gate)."""
        self.exes_write_guarded = False
        self.exes_truncate_guarded = []
        if self.tpm_guarded and self.exes_fd is not None and self.off.get("s_dev") is not None:
            try:   # N2: opcional (sin él, lo que cambie en el sitio sale de la lista en la vuelta siguiente)
                fd, _log = prog_load(exewrite_program(self.off, self.protect_fd, self.state_fd, self.tries_fd,
                                                      self.exes_fd), self.off["open"], b"arx_self_tpmw")
                self.fds.append(fd)
                self._hooked(attach(fd))
                self.exes_write_guarded = True
            except BpfError:
                self.exes_write_guarded = False
            for hook, by_path, tname in TRUNCATE_PROGRAMS:   # N1: opcional, según el núcleo
                needs = ("path_dentry", "d_inode") if by_path else ()
                if self.off.get(hook) is None or any(self.off.get(k) is None for k in needs):
                    continue
                try:
                    fd, _log = prog_load(truncate_program(self.off, self.protect_fd, self.state_fd,
                                                          self.tries_fd, self.exes_fd, by_path),
                                         self.off[hook], tname)
                    self.fds.append(fd)
                    self._hooked(attach(fd))
                    self.exes_truncate_guarded.append(hook)
                except BpfError:
                    continue

    def protect(self, procs: dict[int, int]) -> None:
        """Exactamente esos procesos (tgid → rol)."""
        want = dict(list(procs.items())[:MAX_SELF])
        for p in [p for p in self.procs if p not in want]:
            map_delete(self.protect_fd, struct.pack("<I", p))
            self.procs.pop(p, None)
        for p, role in want.items():
            if self.procs.get(p) != role:
                map_update(self.protect_fd, struct.pack("<I", p), struct.pack("<I", role))
            self.procs[p] = role

    def protect_files(self, inodes: dict[int, int], keep: bool = False, core=()) -> None:
        """Exactamente esos ficheros de control de cgroup (inodo → rol de su unidad). `keep` (cgvista, M1): la vista del
        árbol no se pudo comprobar o le falta el directorio de una unidad en marcha: se añade lo que se ve y no se quita
        nada (un inodo de cgroupfs no se reutiliza en un arranque: lo que sobra no protege a nadie más). `core`: lo de
        cada unidad (su directorio y sus ficheros de control, los de system.slice y los topes de encima): con más de
        MAX_SELF, lo primero que se guarda, también lo de antes con `keep` (rev-cgvista N1); luego lo que se ve ahora y,
        de lo de antes, lo más reciente."""
        core = set(core or ())
        old_core = set(getattr(self, "cgcore", None) or ()) if keep else set()
        old = [(i, r) for i, r in self.cgfiles.items() if i not in inodes] if keep else []
        new = list(inodes.items())
        ranked = [p for p in new if p[0] in core] + [p for p in old if p[0] in old_core] + \
            [p for p in new if p[0] not in core] + [p for p in reversed(old) if p[0] not in old_core]
        want = dict(ranked[:MAX_SELF])
        self.cgcore = {i for i in want if i in core or i in old_core}
        for i in [i for i in self.cgfiles if i not in want]:
            map_delete(self.files_fd, struct.pack("<Q", i))
            self.cgfiles.pop(i, None)
        for i, role in want.items():
            if self.cgfiles.get(i) != role:
                map_update(self.files_fd, struct.pack("<Q", i), struct.pack("<I", role))
            self.cgfiles[i] = role

    def protect_mounts(self, inodes: dict[int, int], namespaces) -> None:
        """cgvista (M1): exactamente esos inodos de más sobre los que no se monta (la raíz de cgroup2, arx.slice) y
        esos espacios de montajes (los inodos de /proc/<pid>/ns/mnt) desde los que se mira."""
        if getattr(self, "mnts_fd", None) is None:
            return
        want = dict(list(inodes.items())[:16])
        have = self.__dict__.setdefault("mnts", {})
        for i in [i for i in have if i not in want]:
            map_delete(self.mnts_fd, struct.pack("<Q", i))
            have.pop(i, None)
        for i, role in want.items():
            if have.get(i) != role:
                map_update(self.mnts_fd, struct.pack("<Q", i), struct.pack("<I", role))
            have[i] = role
        ns_want = {int(n) for n in list(namespaces)[:MAX_MNTNS] if n}
        ns_have = self.__dict__.setdefault("mntns", set())
        for n in [n for n in ns_have if n not in ns_want]:
            map_delete(self.mntns_fd, struct.pack("<I", n))
            ns_have.discard(n)
        for n in sorted(ns_want - ns_have):
            map_update(self.mntns_fd, struct.pack("<I", n), struct.pack("<I", 1))
            ns_have.add(n)

    def protect_arx_files(self, files) -> None:
        """M1: exactamente esos ficheros que solo lee Arx [(dispositivo del núcleo, inodo)]."""
        want = {(int(d), int(i)) for d, i in list(files)[:MAX_SECRETS] if i}
        for key in [k for k in self.arxfiles if k not in want]:
            map_delete(self.arxfiles_fd, struct.pack("<Q", key[1]))
            self.arxfiles.pop(key, None)
        for key in want - set(self.arxfiles):
            map_update(self.arxfiles_fd, struct.pack("<Q", key[1]), struct.pack("<I", key[0] & 0xFFFFFFFF))
            self.arxfiles[key] = True

    def protect_devices(self, paths=("/dev/tpmrm0", "/dev/tpm0"), strict: bool = False) -> list[str]:
        """R6: esos dispositivos solo para Arx. El número va en el formato del núcleo (MKDEV: mayor << 20 | menor), no
        en el de stat. T1: sin `strict`, lo de fuera se anota y se avisa, no se niega. Devuelve los protegidos."""
        out = []
        if not self.tpm_guarded or self.devs_fd is None:
            return out
        import os as _os
        self.tpm_strict = bool(strict)
        self.strict_writes(self.tpm_strict)
        for p in paths:
            try:
                st = _os.stat(p)
            except OSError:
                continue
            kdev = (_os.major(st.st_rdev) << 20) | _os.minor(st.st_rdev)
            map_update(self.devs_fd, struct.pack("<I", kdev),
                       struct.pack("<I", ROLE_CHILD | (DEV_STRICT if strict else 0)))
            out.append(p)
        return out

    def strict_writes(self, on: bool) -> list[str]:
        """N2 de raíz, solo con protect.tpm_strict: file_permission, mmap_file y file_mprotect niegan escribir en un
        ejecutable de la lista del TPM por un descriptor o una proyección de antes. Se cargan al ponerlo y se sueltan al
        quitarlo (una búsqueda en un mapa por escritura, solo mientras esté puesto). Devuelve los ganchos cargados."""
        loaded = self.__dict__.setdefault("strict_fds", {})
        off = getattr(self, "off", None) or {}
        if not on or getattr(self, "exes_fd", None) is None:
            for hook in list(loaded):
                for fd in loaded.pop(hook):
                    _close_quiet(fd)
            return []
        for hook, build, name in STRICT_WRITE_PROGRAMS:
            needs = {"perm": (), "mmap": (), "mprot": ("vm_flags", "vm_file")}[hook]
            if hook in loaded or off.get(hook) is None or any(off.get(k) is None for k in needs):
                continue
            try:
                fd, _log = prog_load(build(off, self.protect_fd, self.state_fd, self.tries_fd, self.exes_fd),
                                     off[hook], name)
            except BpfError:
                continue
            try:
                loaded[hook] = [fd, attach(fd)]
            except (BpfError, OSError):
                _close_quiet(fd)
        return sorted(loaded)

    def strict_stats(self) -> dict[str, list[int]]:
        """{gancho: [ns, veces]} de los programas de strict_writes (bpf_prog_info: run_time_ns y run_cnt). El núcleo solo
        los cuenta con kernel.bpf_stats_enabled=1 (si no, 0): es cómo se mide lo que cuesta cada escritura."""
        out = {}
        for hook, fds in (getattr(self, "strict_fds", None) or {}).items():
            try:
                info = obj_info(fds[0], 232)
                out[hook] = [struct.unpack_from("<Q", info, 192)[0], struct.unpack_from("<Q", info, 200)[0]]
            except (OSError, struct.error):
                continue
        return out

    def allow_tpm_exes(self, exes: dict[tuple, str]) -> None:
        """T1: exactamente esos ejecutables ((inodo, dispositivo del núcleo[, generación]) → nombre) pasan si los lanzó
        PID 1. rev-gatepin13 (N2): con la generación del inodo si el núcleo la da (si no, 0 en la clave)."""
        if self.exes_fd is None:
            return
        gen = (getattr(self, "off", None) or {}).get("i_generation") is not None
        want = {(int(k[0]), int(k[1]), int(k[2]) if gen and len(k) > 2 else 0): name
                for k, name in list(exes.items())[:MAX_TPM_EXES]}
        for k in [k for k in self.tpm_exes if k not in want]:
            map_delete(self.exes_fd, struct.pack("<QII", k[0], k[1] & 0xFFFFFFFF, k[2] & 0xFFFFFFFF))
            self.tpm_exes.pop(k, None)
        for k, name in want.items():
            if k not in self.tpm_exes:
                map_update(self.exes_fd, struct.pack("<QII", k[0], k[1] & 0xFFFFFFFF, k[2] & 0xFFFFFFFF),
                           struct.pack("<I", 1))
            self.tpm_exes[k] = name

    def _state(self) -> None:
        map_update(self.state_fd, struct.pack("<I", 0),
                   struct.pack("<QQQ", self.unlock_until_ns, int(self.pid1_ok), self.gate_stale_ns))

    def unlock(self, until_ns: int) -> None:
        """Hasta `until_ns` (CLOCK_MONOTONIC de este proceso; al núcleo, sin el desfase de su espacio de tiempo), nada
        se niega: lo abrió tu palabra."""
        until_ns = int(until_ns)
        self.unlock_until_ns = max(0, until_ns - getattr(self, "mono_offset_ns", 0)) if until_ns else 0
        self._state()

    def gate_alive(self, now_ns: int | None = None) -> None:
        """El gate sigue vivo (cada vuelta de su bucle): si deja de decirlo durante GATE_STALE_NS, systemd puede con él
        (su WatchdogSec lo mata y lo vuelve a arrancar). Una vez decidido irse (leaving), ya no lo dice."""
        if getattr(self, "leaving_since", None) is not None:
            return
        now = (time.monotonic_ns() - getattr(self, "mono_offset_ns", 0)) if now_ns is None else int(now_ns)
        self.gate_stale_ns = now + GATE_STALE_NS
        self._state()

    def leaving(self) -> None:
        """El gate ya decidió irse (una parada que aceptó él mismo): deja de decir que sigue vivo y su latido vence desde
        ya, como el de un gate colgado. Si su salida pasa del TimeoutStopSec de la unidad, pid 1 puede con él; nadie
        más (la regla es solo de pid 1, y este mapa solo lo escribe el gate)."""
        if getattr(self, "leaving_since", None) is not None:
            return
        self.leaving_since = time.monotonic()
        self.gate_stale_ns = 1
        self._state()

    def allow_systemd(self, yes: bool) -> None:
        if bool(yes) != self.pid1_ok:
            self.pid1_ok = bool(yes)
            self._state()

    def attempts(self) -> list[dict]:
        """Los intentos nuevos desde la última vez: [{sender, n, sig, target}] (sig 255: ptrace)."""
        out, self.lost = drain_tries(self.tries_fd, self.seen)
        return out

    def close(self) -> None:
        self.strict_writes(False)
        fds, links, self.fds, self.links = self.fds, getattr(self, "links", []), [], []
        close_fds(fds, links=links)      # uno tras otro, cada enlace esperaba al núcleo: más de un segundo de la parada

    def _hooked(self, link: int) -> None:
        self.__dict__.setdefault("links", []).append(link)
        self.fds.append(link)


# ── el conjunto fijado de los secretos del gate (verificación de 0c8abc4, punto 2) ─────────────────────────────────
PIN_ROOT = "/sys/fs/bpf"
PIN_PREFIX = "arx-sec-"  # bpffs no admite puntos en los nombres (EPERM)
# 0.1.3 (actualiza): la 0.1.3rc1 creaba su conjunto con el nombre del último de sus mapas en vez del suyo. Es un
# conjunto como los demás (se comprueba igual: programas, dueño y lo anotado por su gate); sin verlo, el que dejaba ese
# gate parecía no tener directorio y nadie lo tomaba. Los nuevos nunca se llaman así
RC1_SET_NAME = "progs"
# nombre, tamaño de clave, de valor, máximo, nombre en el núcleo. Verificación de c0dbcc0 (alta, medido en 6.12): un
# programa BPF escribe en un mapa a través de un descriptor de SOLO LECTURA (root lo pedía con OBJ_GET, con el gate
# parado, y se apuntaba en `who` o borraba `files`/`occupied`). Esos mapas se crean con BPF_F_RDONLY_PROG: ningún
# programa escribe en ellos (los nuestros solo los leen); `tries` sí lo escriben nuestros programas.
HALF_VALUE = 40            # el mapa `half` del conjunto: {hasta: double, valor de las dos mitades: 32}
SEC_MAP_SPECS = {"who": (16, 4, MAX_WHO, b"arx_sec_who"), "files": (16, 4, MAX_SEC_FILES, b"arx_sec_files"),
                 "pins": (16, 4, MAX_PINS, b"arx_sec_pins"), "ids": (4, 4, MAX_IDS, b"arx_sec_ids"),
                 "occupied": (4, 4, 1, b"arx_sec_occ"), "tries": (4, TRIES_VALUE, MAX_DENIED, b"arx_sec_tries"),
                 "episode": (16, 40, 16, b"arx_sec_epis"), "anchors": (16, 40, 64, b"arx_sec_anchor"),
                 "knobs": (4, 16, 4, b"arx_sec_knobs"), "judged": (4, 16, 1, b"arx_sec_judged"),
                 # pinroot: {slot: clave de `who`} del gate (LEAD_GATE) y del relevo (LEAD_RELAY); los muertos apuntados
                 "lead": (4, 16, 2, b"arx_sec_lead"), "gone": (16, 8, MAX_GONE, b"arx_sec_gone"),
                 "killed": (4, KILLED.size, 1, b"arx_sec_killed"),
                 "core": (4, 32, 16, b"arx_sec_core"), "coreok": (16, 4, 4096, b"arx_sec_coreok"),
                 "corepid": (16, 4, 256, b"arx_sec_corepid"),
                 "swaps": (4, 4, 256, b"arx_sec_swaps"),
                 # gate-vuelve (2): las anclas de los programas (cargando, muerto, sellado), aparte de las de la parada
                 # y la purga: llenar uno no deja sin sitio al otro
                 "progs": (16, 40, 32, b"arx_sec_progs"),
                 # los árboles de Arx (sus ficheros, guardados por programas del conjunto): TREE_MAPS
                 "roots": (4, TREE_ROOT_SIZE * TREE_MAX_ROOTS, 1, b"arx_sec_roots"), "left": (4, 8, 4, b"arx_sec_left"),
                 "store": (4 + TREE_NAME_MAX // 2, 4, TREE_MAX_STORE, b"arx_sec_store"),
                 "tx": (16, 4, TREE_MAX_TX, b"arx_sec_tx"),
                 "allow": (16 + TREE_NAME_KEY, 16, TREE_MAX_ALLOW, b"arx_sec_allow"),
                 "code": (16, 4, TREE_MAX_CODE, b"arx_sec_code"),
                 "keep": (16, 4, 1024, b"arx_sec_keep"),
                 # el valor de las dos mitades del TPM entre un gate que se va y el siguiente, cuando systemd no lo
                 # guarda (half_put): {hasta (CLOCK_BOOTTIME, s), valor}; el gate que llega lo toma y lo pone a ceros
                 "half": (4, HALF_VALUE, 1, b"arx_sec_half"),
                 # el valor de salida del conjunto (sec_claim_program)
                 "exit": (4 + EXIT_LEN, 16, 16, b"arx_sec_exit")}
# el tipo y los flags de los que no son HASH (las 4-tuplas de arriba se desempaquetan en muchos sitios)
SEC_MAP_KINDS = {"roots": (BPF_MAP_TYPE_ARRAY, 0), "store": (BPF_MAP_TYPE_LPM_TRIE, BPF_F_NO_PREALLOC)}
SEC_RDONLY_PROG = ("who", "files", "pins", "ids", "occupied", "episode", "anchors", "knobs", "lead", "progs",
                   "roots", "store", "tx", "code", "core", "coreok", "swaps", "corepid", "keep", "half")
# ni para leer a quien no esté registrado (IDS_ANY_FD): `gone` lo escribe un programa (sec_free); `left` (los árboles), el
# programa de task_free y el gate: con un descriptor, root se daría «se fue con permiso» y abriría los árboles;
# `half` y `exit` llevan un valor que nadie más tiene (`exit` lo escribe también sec_claim_program)
SEC_ANY_FD = ("gone", "left", "half", "exit")
# tmpleak5: el episodio del gate sin poder guardar sus contadores (P5), donde root no lo quita con el gate parado: un
# mapa más del conjunto, fijado en su directorio (no se quita ni se mueve) y en `ids` (solo el gate o el guardián lo
# escriben). Clave {tipo, 0, id del episodio}: EPISODE_OPEN con {desde, sha256 de la marca de /run} mientras dura;
# EPISODE_SEEN, el de otro conjunto (que ya no se puede escribir) que un gate ya tuvo en cuenta. Un conjunto de antes,
# sin este mapa, sigue valiendo (opcional al adoptarlo y en el relevo)
# los de los programas de los árboles de Arx (claves tree_<x>). Si el núcleo no da alguno al crear el conjunto, el
# conjunto se hace sin ellos y sin esos programas (tree_ready): los árboles nunca dejan sin guardar los secretos de los códigos
TREE_MAPS = ("roots", "left", "store", "tx", "allow", "code")
# Desde SYSCTL_SCHEMA: `knobs`, lo que el gate les dice a estos programas (KNOB_SYSRQ: la base de kernel.sysrq y hasta cuándo
# vale una ventana, en el CLOCK_MONOTONIC del núcleo), y `judged`, lo que sec_prog_program le contesta. Desde ROOT_SCHEMA
# (pinroot), `lead` y `gone`. Desde TREE_SCHEMA, los de los árboles de Arx. Desde CORE_SCHEMA, KNOB_OPEN: 1 si las claves
# las guarda sec_switch_program (l_switch); `killed`, la última señal que le llegó al gate (sec_kill_program), y los de
# coreguard: `core` (qué se hace con cada cosa, y hasta cuándo dura cada ventana y de quién es),
# `coreok` (los ejecutables que pasan) y `swaps` (los dispositivos de swap). Desde VOUCH_SCHEMA, `corepid`: los gestores de
# paquetes con una transacción comprobada y los servicios que son un guion de un paquete comprobado. `progs` (gate-vuelve) no lo usa ningún
# programa: el gate registrado lo crea en un conjunto que no lo tenga (SecretGuard.ensure_map)
SEC_OPTIONAL = ("episode", "anchors", "knobs", "judged", "lead", "gone", "killed", "core", "coreok", "swaps",
                "corepid", "progs", "keep", "half", "exit") + TREE_MAPS
SEC_NEW_MAPS = {SYSCTL_SCHEMA: ("knobs", "judged"),   # los que trae cada esquema: al subir, nacen vacíos (upgrade_programs)
                ROOT_SCHEMA: ("lead", "gone"),
                TREE_SCHEMA: TREE_MAPS,
                CORE_SCHEMA: ("killed", "core", "coreok", "swaps"),
                VOUCH_SCHEMA: ("coreok", "corepid"),
                KEEP_SCHEMA: ("keep",),
                DM_SCHEMA: ("keep",),
                HALF_SCHEMA: ("half",),
                EXIT_SCHEMA: ("exit",)}
KNOB_SYSRQ, KNOB_OPEN, KNOB_NEW_VALUE, KNOB_OPEN_TO_ALL = 0, 1, 2, 3


def tree_ready(fds: dict) -> bool:
    """¿Están todos los mapas de los árboles? Sin alguno, sus programas no se cargan (ni al crear, ni al reponer)."""
    return all(n in fds for n in TREE_MAPS)
EPISODE_OPEN, EPISODE_SEEN = 1, 2
# Anclas del arranque, en su propio mapa del conjunto (opcional, como `episode`): lo que un gate deja dicho al irse para
# el siguiente de este arranque. Clave {tipo, aux, id}; valor {at, digest}. Escriben solo el gate o el guardián
# registrados; leer lo deja el núcleo a todos. Tipos: la parada por apagado (1, y 2 ya avisada) y el traspaso de una
# retirada con permiso (3, y 4 ya usado)
ANCHOR_STOP_SHUTDOWN, ANCHOR_STOP_SEEN, ANCHOR_PURGE_HANDOFF, ANCHOR_PURGE_SEEN = 1, 2, 3, 4
ANCHOR_GATE_LEFT = 5      # el gate que deja su registro al irse: (pid, comienzo en ticks), para no contarse como ajeno
ANCHOR_PKG_TX = 6         # la transacción del paquete de Arx que el gate avaló: el gestor (pid, comienzo en ticks)
ANCHOR_DOWNGRADE_REFUSED = 7   # B1: la transacción cuyo prerm no consiguió apartar a Arx: el gestor (pid, comienzo)
ANCHOR_KDUMP = 8          # el kdump de la distribución ya cargó su kernel en este arranque (selfprotect.kdump_turn)
ANCHOR_GATE_READY = 9     # gate-vuelve (1): el gate llegó a READY (id: su pid; at: el reloj del arranque)
# gate-vuelve (2): el programa que se está cargando (si el gate muere en medio, un oops: el siguiente lo sella) y el que
# quedó sellado (no se vuelve a cargar). En el conjunto del propio gate (nadie más escribe ahí): aux, la versión de Arx y
# del núcleo (con otra, ya no vale); id y huella, del programa (nombre, tipo, gancho y flags)
ANCHOR_PROG_LOADING, ANCHOR_PROG_SEALED = 10, 11
ANCHOR_PROG_DIED = 12     # muertes seguidas del gate cargándolo (su `at` es cuántas): a la segunda o a la quinta, se sella
ANCHOR_GATE_PID = 13      # el gate que apunta lo que carga (id: su pid): el siguiente pregunta quién lo mató (killed_by)
ANCHOR_WINDOW = 14        # la última ventana (at: hasta cuándo, reloj de pared; resumen: el arranque del gate, si se paró con
#                          ella abierta): la recupera el gate siguiente
SEAL_ERRNOS = (22, 13, 7)          # EINVAL, EACCES, E2BIG: el verificador lo rechaza (otra vez igual)…
PROG_ANCHORS_MAX = 30              # …y como mucho tantas en su mapa (de 32): sitio siempre para la siguiente
_sealer: dict = {"sec": None, "sealed": {}, "loaded": {}, "may_seal": None}
ANCHOR_SET_MADE = 15      # pinroot (P4): el gate que hizo el conjunto lo anota en él al hacerlo: aux, la cuenta de
                          # soft-reboots
ANCHOR_GUARD_WAS = 16     # un guardián registrado aquí: (pid, comienzo en ticks) y, en la huella, dónde empiezan sus
                          # argumentos (con cada exec cambia). El gate siguiente sabe así quién fue Arx
ANCHOR_PLACES = 17        # la huella de lo que el gate deja en /run de sus directorios: aux, la cuenta de soft-reboots


def pin_root() -> str:
    """Donde se fijan los conjuntos. La unidad del gate deja /sys/fs/bpf de escritura con ReadOnlyPaths explícitos del
    resto de /sys (revisión de L1; con ProtectKernelTunables no se podía, medido en systemd 252 y 257)."""
    return PIN_ROOT


def trees_closed_to(path: str, me: tuple[int, int], roles: tuple[int, ...] = (ROLE_GATE,)) -> bool:
    """¿Cierra ese conjunto fijado los árboles al proceso `me` = (tgid, comienzo)? Tiene raíces, alguien lo ocupa y `me` no
    está en su `who` con ninguno de `roles`. Lo que se lee, para leer (se lo deja a cualquiera); lo que no se pudo mirar no
    los cierra."""
    def items(name: str, k: int, v: int, n: int) -> dict:
        fd = obj_get(os.path.join(path, name), BPF_F_RDONLY)
        try:
            return map_items(fd, k, v, n)
        finally:
            os.close(fd)
    try:
        return any(any(v) for v in items("roots", 4, TREE_ROOT_SIZE * TREE_MAX_ROOTS, 1).values()) and \
            bool(items("occupied", 4, 4, 1)) and \
            not {who_key(me[0], r, me[1]) for r in roles} & set(items("who", 16, 4, MAX_WHO))
    except OSError:
        return False


def set_name_ok(name: str) -> bool:
    """¿Es el nombre de un conjunto de Arx? arx-sec-<n>, o el que le ponía la 0.1.3rc1."""
    num = name[len(PIN_PREFIX):] if name.startswith(PIN_PREFIX) else ""
    return name == RC1_SET_NAME or (num.isascii() and num.isdigit())


def _rc1_set(path: str) -> bool:
    """Un directorio con ese nombre puede ser de otro programa: solo se mira si tiene dentro lo de un conjunto."""
    return all(os.path.lexists(os.path.join(path, n)) for n in ("who", "occupied", "files", "ids"))


def secret_sets(root: str | None = None) -> list[str]:
    """Los conjuntos fijados que hay (del más viejo al más nuevo). pinroot: en pin_root (sin `root`), solo si es un bpffs
    (pin_root_ok) y solo directorios de verdad de ese mismo bpffs (ni un enlace simbólico ni algo montado encima)."""
    real = root is None
    root = root or pin_root()
    try:
        names = [n for n in os.listdir(root)
                 if n.startswith(PIN_PREFIX) or (n == RC1_SET_NAME and _rc1_set(os.path.join(root, n)))]
    except OSError:
        return []
    if real and names:
        if pin_root_ok(root) is False:
            return []
        try:
            dev = os.stat(root).st_dev
        except OSError:
            return []
        keep = []
        for n in names:
            try:
                st = os.lstat(os.path.join(root, n))
            except OSError:
                continue
            if stat.S_ISDIR(st.st_mode) and st.st_dev == dev:
                keep.append(n)
        names = keep
    return [os.path.join(root, n) for n in sorted(names, key=lambda n: (n != RC1_SET_NAME, len(n), n))]


def anchor_key(kind: int, aux: int, aid: int) -> bytes:
    return struct.pack("<IIQ", int(kind) & 0xFFFFFFFF, int(aux) & 0xFFFFFFFF, int(aid) & 0xFFFFFFFFFFFFFFFF)


def anchor_value(at: float, digest: bytes) -> bytes:
    return struct.pack("<d", float(at)) + bytes(digest or b"")[:32].ljust(32, b"\0")


def killed_note(raw: bytes | None) -> dict | None:
    """Lo que sec_kill_program dejó en `killed`: {"sig", "sender", "uid", "gate", "at" (hora del reloj), "by" (KILLED_WHY),
    "comm"}. None si no hay nada."""
    if raw is None or len(raw) < KILLED.size:
        return None
    sig, sender, uid, gate, ktime, why, _zero, comm = KILLED.unpack_from(raw)
    if not gate:
        return None
    ago = max(0, time.monotonic_ns() - timens_monotonic_offset_ns() - ktime) / 1e9
    return {"sig": sig, "sender": sender, "uid": uid, "gate": gate, "at": time.time() - ago, "by": KILLED_WHY.get(why, "?"),
            "comm": comm.split(b"\0", 1)[0].decode("utf-8", "replace")}


def last_killed(root: str | None = None) -> list[dict]:
    """La última señal que llegó al gate de cada conjunto fijado (leer lo deja el núcleo a todos), como killed_note."""
    out = []
    for path in secret_sets(root):
        try:
            fd = obj_get(os.path.join(path, "killed"), BPF_F_RDONLY)
        except OSError:
            continue                      # un conjunto de antes, sin ese mapa
        try:
            got = killed_note(map_items(fd, 4, KILLED.size, 1).get(struct.pack("<I", 0)))
        except OSError:
            got = None
        finally:
            os.close(fd)
        if got is not None:
            out.append(got)
    return out


def anchor_entries(root: str | None = None) -> list[dict] | None:
    """Las anclas de todos los conjuntos fijados (leer lo deja el núcleo a todos): [{"set", "kind", "aux", "id", "at",
    "digest"}]. Un conjunto sin el mapa (de antes) no aporta ninguna; None si uno que lo tiene no se puede leer (quien
    lo usa falla cerrado)."""
    import errno as _errno
    out = []
    for path in secret_sets(root):
        try:
            fd = obj_get(os.path.join(path, "anchors"), BPF_F_RDONLY)
        except OSError as e:
            if e.errno == _errno.ENOENT:
                continue
            return None
        try:
            items = map_items(fd, 16, 40, SEC_MAP_SPECS["anchors"][2], whole=True)
        except OSError:
            return None
        finally:
            os.close(fd)
        for k, v in items.items():
            kind, aux, aid = struct.unpack("<IIQ", k)
            out.append({"set": path, "kind": kind, "aux": aux, "id": aid, "at": struct.unpack_from("<d", v)[0],
                        "digest": bytes(v[8:40])})
    return out


def episode_key(kind: int, eid: int) -> bytes:
    return struct.pack("<IIQ", int(kind), 0, int(eid))


def episode_value(since: float, sha: str | None) -> bytes:
    try:
        digest = bytes.fromhex(sha or "")[:32]
    except ValueError:
        digest = b""
    return struct.pack("<d", float(since)) + digest.ljust(32, b"\0")


def open_episodes(root: str | None = None) -> dict:
    """tmpleak5: los episodios sin guardar (P5) que siguen abiertos en los conjuntos fijados, de cualquiera (leer lo
    deja el núcleo a todos): {id: {"since", "sha"}}, sin los que algún conjunto da por vistos. Un conjunto con el mapa que
    no se puede leer cuenta como un episodio abierto sin marca (id 0): falla cerrado."""
    import errno as _errno
    opened: dict = {}
    seen: set = set()
    for path in secret_sets(root):
        try:
            fd = obj_get(os.path.join(path, "episode"), BPF_F_RDONLY)
        except OSError as e:
            if e.errno != _errno.ENOENT:
                opened[0] = {"since": None, "sha": None}
            continue
        try:
            items = map_items(fd, 16, 40, SEC_MAP_SPECS["episode"][2])
        except OSError:
            opened[0] = {"since": None, "sha": None}
            continue
        finally:
            os.close(fd)
        for k, v in items.items():
            kind, _pad, eid = struct.unpack("<IIQ", k)
            if kind == EPISODE_SEEN:
                seen.add(eid)
            elif kind == EPISODE_OPEN:
                digest = v[8:40]
                opened[eid] = {"since": struct.unpack_from("<d", v)[0],
                               "sha": digest.hex() if digest.strip(b"\0") else None}
    return {eid: e for eid, e in opened.items() if eid not in seen}


def _kept_id(name: str) -> bool:
    """¿Es de los que siguen en «ids» aunque cambie el backend del gate?"""
    return name in SEC_MAPS + SEC_OPTIONAL + KEPT_IDS or name.startswith((KEPT_MAPS, CUSTODY_MAPS))


def who_key(tgid: int, role: int, ticks: int) -> bytes:
    return struct.pack("<IIQ", int(tgid), int(role), int(ticks))


# ── ¿es Arx quien corre? (rev-deteccion10, 1): por identidad, no por cgroup ──────────────────────────────────────────
# Estar en el cgroup de una unidad de Arx no hace a nadie Arx (S-N6). La identidad es el proceso: su tgid y el comienzo
# de su líder en ticks, los del guardián y el gate verificados (selfprotect.arx_identity), nunca sus hijos. Cada
# programa que la necesita lleva su propio mapa de identidades (clave ident_key, valor u32 a 1) y lo pone al día con
# sync_ident; en el núcleo, current_ident deja la clave de quien corre y is_ident salta si está.
IDENT_MAX = 16


def ident_key(tgid: int, ticks: int) -> bytes:
    """Clave de un mapa de identidades: tgid, relleno a 0 y el comienzo del líder en ticks (como /proc/<pid>/stat)."""
    return struct.pack("<IIQ", int(tgid), 0, int(ticks))


def current_ident(off: dict, at: int, task_btf: bool = False) -> list:
    """Deja en [r10+at, +16) la clave de quien corre (ident_key): su tgid y el comienzo de su group_leader en ticks. Usa
    r0-r3 y solo esos 16 bytes; si una lectura falla, el comienzo queda en 0 y no casa con nadie.

    Con `task_btf` (bpf_get_current_task_btf, Linux 5.11+), las lecturas son cargas directas: el programa no pide
    probe_read_kernel y carga igual en un núcleo que se lo niega a todos. Sin él, con probe_read_kernel (vale en todo
    programa de traza o LSM; el puntero al líder pasa por [at+8])."""
    out = [call(HELPER_PID_TGID), rsh_imm(0, 32), stx_w(10, 0, at), st_w(10, at + 4, 0)]
    if task_btf:
        out += [call(HELPER_CURRENT_TASK_BTF),
                ldx_dw(1, 0, off["group_leader"]),
                # sin líder (un núcleo que lo dé por anulable): 0. En esa rama, uno que no lo da por anulable lo
                # deja como puntero: el 0 se pone a mano (si no, «pointer arithmetic prohibited» en el div de abajo)
                insn(0x15, 1, 0, 2, 0),
                ldx_dw(1, 1, off["start"]),            # su comienzo, en ns
                insn(0x05, 0, 0, 1, 0),
                mov_imm(1, 0)]
    else:
        out += [call(HELPER_CURRENT_TASK),
                mov_reg(3, 0), add_imm(3, off["group_leader"]),
                mov_reg(1, 10), add_imm(1, at + 8), mov_imm(2, 8),
                call(HELPER_PROBE_READ_KERNEL),        # [at+8] = task->group_leader
                ldx_dw(3, 10, at + 8), add_imm(3, off["start"]),
                mov_reg(1, 10), add_imm(1, at + 8), mov_imm(2, 8),
                call(HELPER_PROBE_READ_KERNEL),        # [at+8] = su comienzo, en ns
                ldx_dw(1, 10, at + 8)]
    return [*out, div_imm(1, NSEC_PER_TICK), stx_dw(10, 1, at + 8)]


def is_ident(fd: int, at: int, yes: str) -> list:
    """Salta a `yes` si la clave de [r10+at] (current_ident) está en el mapa de identidades `fd`. Usa r0-r3."""
    return [ld_map_fd(1, fd), mov_reg(2, 10), add_imm(2, at), call(HELPER_MAP_LOOKUP), ("jne_imm", 0, 0, yes)]


def sync_ident(fd: int, want, have) -> set:
    """Pone el mapa de identidades `fd` en `want` ({(tgid, ticks)}), sabiendo que tenía `have`. Devuelve lo que tiene
    ahora: lo que no cupo o no se pudo poner, fuera; lo que no se pudo quitar, dentro."""
    want = {(int(t), int(s)) for t, s in want}
    now = set(have)
    for t, s in now - want:
        if map_delete(fd, ident_key(t, s)):
            now.discard((t, s))
    for t, s in sorted(want - now):
        if len(now) >= IDENT_MAX:
            break
        try:
            map_update(fd, ident_key(t, s), struct.pack("<I", 1))
            now.add((t, s))
        except (BpfError, OSError):
            continue
    return now


def file_key(kdev: int, ino: int, gen: int = 0) -> bytes:
    """Clave de `files`: inodo, dispositivo y generación del inodo (lab de gatepin: un inodo que se libera y se
    reutiliza para otro fichero tiene otra generación; 0 = sin generación, para lo que no la da, como cgroupfs)."""
    return struct.pack("<QII", int(ino), int(kdev) & 0xFFFFFFFF, int(gen) & 0xFFFFFFFF)


def file_listed(fd: int, kdev: int, ino: int) -> bool:
    """¿Está ese fichero (dispositivo e inodo, con cualquier generación) en el mapa `files` de un conjunto?"""
    head = struct.pack("<QI", int(ino), int(kdev) & 0xFFFFFFFF)
    return any(k[:12] == head for k in map_items(fd, 16, 4, MAX_SEC_FILES))


FS_IOC_GETVERSION = 0x80087601    # _IOR('v', 1, long): inode->i_generation en ext4, xfs, btrfs y f2fs


def file_generation(fd: int) -> int:
    """La generación del inodo de un descriptor abierto (FS_IOC_GETVERSION); 0 si el sistema de ficheros no la da."""
    got = file_generation_or_none(fd)
    return 0 if got is None else got


def file_generation_or_none(fd: int) -> int | None:
    """La generación del inodo de un descriptor abierto (FS_IOC_GETVERSION), o None si el sistema de ficheros no la da
    por ese ioctl (tmpfs, overlayfs: el núcleo puede tener una que desde aquí no se lee)."""
    import fcntl
    try:
        got = fcntl.ioctl(fd, FS_IOC_GETVERSION, b"\0" * 8)
    except OSError:
        return None
    return struct.unpack_from("<I", got)[0]


def timens_monotonic_offset_ns(path: str = "/proc/self/timens_offsets") -> int:
    """El desplazamiento de CLOCK_MONOTONIC de este espacio de nombres de tiempo (0 en el inicial o sin timens)."""
    try:
        with open(path, encoding="ascii", errors="replace", newline="\n") as f:
            for line in f:
                p = line.split()
                if len(p) == 3 and p[0] in ("monotonic", "1"):
                    return int(p[1]) * 1_000_000_000 + int(p[2])
    except (OSError, ValueError):
        pass
    return 0


BPF_MAP_LOOKUP_AND_DELETE_ELEM, BPF_PROG_GET_FD_BY_ID, BPF_MAP_GET_FD_BY_ID = 21, 13, 14
_TAKE_OK = [True]


def map_take(fd: int, key: bytes, value_size: int) -> bytes:
    """Lee y borra una entrada en una sola llamada (BPF_MAP_LOOKUP_AND_DELETE_ELEM, mapas hash desde 5.14); en núcleos
    sin ella, leer y borrar (lo que llegue entre las dos se pierde, nunca se cuenta dos veces)."""
    if _TAKE_OK[0]:
        try:
            got = _elem(BPF_MAP_LOOKUP_AND_DELETE_ELEM, fd, key, b"\0" * max(value_size, 8))
            return got[:value_size]
        except BpfError as e:
            if e.errno not in (22, 95, 524):     # EINVAL, EOPNOTSUPP, ENOTSUPP: el núcleo no la tiene
                raise
            _TAKE_OK[0] = False
    got = _elem(BPF_MAP_LOOKUP_ELEM, fd, key, b"\0" * max(value_size, 8))
    _elem(BPF_MAP_DELETE_ELEM, fd, key)
    return got[:value_size]


def seed_tries(fd: int) -> bool:
    """Pone la clave de los intentos que no caben (TRIES_LOST), a cero. False si no se pudo (un mapa lleno: se vuelve a
    intentar al leerlo, ya con sitio)."""
    try:
        map_update(fd, struct.pack("<I", TRIES_LOST), b"\0" * TRIES_VALUE)
        return True
    except OSError:
        return False


def drain_tries(fd: int, seen: dict) -> tuple[list[dict], int | None]:
    """Lo anotado en un mapa de intentos, leído y borrado (leído: fuera; un mapa lleno no anota los siguientes):
    ([{sender, n, sig, target, uid, comm}], cuántos no cupieron); `more`, si lo hay, cuántas de esas n fueron contra
    destinos que ya no cabían por separado (el que se da es el último). `seen`: lo ya contado de lo que no se pudo borrar.
    El segundo es None si el mapa estaba lleno y sin contador (los programas de un esquema anterior): no se sabe."""
    import errno as _errno
    out = []
    items = map_items(fd, 4, TRIES_VALUE)
    lost_key = struct.pack("<I", TRIES_LOST)
    counter = items.pop(lost_key, None)
    for k, v in items.items():
        key = struct.unpack("<I", k)[0]
        try:
            v, before, taken = map_take(fd, k, TRIES_VALUE), seen.pop(key, 0), True
        except OSError as e:
            if e.errno == _errno.ENOENT:
                continue                      # lo sacó otro (el relevo y el gate leen el mismo conjunto)
            before, taken = seen.get(key, 0), False
        n, sig, target, ugid = struct.unpack_from("<QQQQ", v)
        if not taken:
            seen[key] = n
        if n > before:
            out.append({"sender": key & TRY_PID_MASK, "n": n - before, "sig": int(sig), "target": int(target),
                        "uid": int(ugid & 0xFFFFFFFF), "comm": v[32:48].split(b"\0", 1)[0].decode("utf-8", "replace"),
                        **({"more": n - before} if key >> TRY_SLOT_SHIFT == TRY_TARGETS else {})})
    if counter is None:
        seed_tries(fd)
        return out, None if len(items) >= MAX_DENIED else 0
    n = struct.unpack_from("<Q", counter)[0]
    lost = max(0, n - seen.get(TRIES_LOST, 0))
    if n:
        seen[TRIES_LOST] = 0 if seed_tries(fd) else n
    return out, lost


def drain_counts(fd: int, seen: dict, limit: int) -> dict[int, int]:
    """{tgid: cuántos nuevos} de un mapa de contadores por proceso, leído y borrado como drain_tries."""
    out = {}
    for k, v in map_items(fd, 4, 8, limit=limit).items():
        tgid, n = struct.unpack("<I", k)[0], struct.unpack("<Q", v)[0]
        new = n - seen.pop(tgid, 0)
        if not map_delete(fd, k):
            seen[tgid] = n
        if new > 0:
            out[tgid] = new
    return out


def gate_map_fd(path: str, name: bytes, flags: int = BPF_F_RDONLY) -> int | None:
    """Desde el enlace fijado del gate: su programa y, de sus mapas, el que se llama `name` (para leer, o con flags=0
    para leer y escribir). Solo lo consigue el registrado en el conjunto (el programa del conjunto mira «ids»). None si
    no hay enlace o no se pudo."""
    try:
        lfd = obj_get(os.path.join(path, "g_link"))            # un enlace solo se abre O_RDWR (no da más poder)
    except OSError:
        return None
    try:
        prog_id = struct.unpack_from("<I", obj_info(lfd, 64), 8)[0]
    finally:
        os.close(lfd)
    try:
        pfd = _sys(BPF_PROG_GET_FD_BY_ID, _attr([(0, "I", prog_id)]))
    except OSError:
        return None
    try:
        ids = (ctypes.c_uint32 * 16)()
        info = ctypes.create_string_buffer(232)
        struct.pack_into("<I", info, 52, 16)                     # nr_map_ids
        struct.pack_into("<Q", info, 56, ctypes.addressof(ids))  # map_ids
        _sys(BPF_OBJ_GET_INFO_BY_FD, _attr([(0, "I", pfd), (4, "I", 232), (8, "Q", ctypes.addressof(info))]))
        n = struct.unpack_from("<I", info.raw, 52)[0]
    finally:
        os.close(pfd)
    for mid in list(ids)[:min(n, 16)]:
        try:
            mfd = _sys(BPF_MAP_GET_FD_BY_ID, _attr([(0, "I", mid), (8, "I", flags)]))
        except OSError:
            continue
        try:
            if map_info(mfd)["name"] == name.decode():
                return mfd
        except OSError:
            pass
        os.close(mfd)
    return None


def _gate_denied_fd(path: str) -> int | None:
    """Lo negado del gate fijado, para leer (gate_map_fd)."""
    return gate_map_fd(path, b"arx_denied")


# gatepin, relevo en una actualización: un latido «en el futuro» hace que el programa fijado deje de negar ya (resta
# sin signo: ahora − latido da la vuelta y pasa de GATE_GRACE_NS). Lo escribe quien suelta el conjunto sin dejar a
# nadie que apunte lo negado (el guardián si no pudo dejar el relevo, el relevo al irse sin pasarlo)
BEAT_RELEASED = 1 << 63


def _taken(fd: int, key_size: int, value_size: int):
    for k in list(map_items(fd, key_size, value_size)):
        try:
            yield k, map_take(fd, k, value_size)
        except OSError:
            continue


def _denial_rows(denied, by, owed: dict | None = None) -> list[dict]:
    """Los dos mapas, juntos: una fila por (cgroup, cuenta) y, de lo que solo está en el primero, una sin cuenta. `owed`: lo que
    la vez anterior aún no se sabía de quién era (el programa escribe un mapa y después el otro, y se leen en marcha)."""
    out, left, inos = [], {}, {}
    for k, v in denied:
        n, ino = struct.unpack("<QQ", v[:16])
        if n:
            cg = struct.unpack("<Q", k)[0]
            left[cg], inos[cg] = left.get(cg, 0) + int(n), int(ino)
    for k, v in by:
        cg, uid = struct.unpack("<QI", k[:12])
        n, ino, owner = struct.unpack("<QQQ", v[:24])
        if n:
            left[cg] = left.get(cg, 0) - int(n)
            out.append({"cgroup": cg, "n": int(n), "ino": int(ino), "uid": int(uid), "owner": int(owner)})
    before = owed if owed is not None else {}
    for cg in {*left, *before}:
        now = before.get(cg, (0, 0))[0] + left.get(cg, 0)
        lost = now if owed is None else min(now, before.get(cg, (0, 0))[0])
        if lost > 0:
            out.append({"cgroup": cg, "n": lost, "ino": inos.get(cg) or before.get(cg, (0, 0))[1], "uid": None, "owner": None})
            now -= lost
        if owed is not None:
            if now:
                owed[cg] = (now, inos.get(cg) or before.get(cg, (0, 0))[1])
            else:
                owed.pop(cg, None)
    return out


def take_denials(fd: int, by_fd: int | None = None, owed: dict | None = None) -> list[dict]:
    """Lo negado en el núcleo, consumido (cada entrada se lee y se borra en una llamada): [{cgroup, n, ino, uid, owner}]; sin
    el mapa de cuentas, `uid` y `owner` son None. Pide descriptores para escribir (el gate, o el relevo registrado)."""
    return _denial_rows(_taken(fd, 8, 16), _taken(by_fd, 16, 24) if by_fd is not None and by_fd >= 0 else (), owed)


def stale_denials(path: str) -> tuple[list[dict], int | None]:
    """Lo que negó el núcleo con el backend que fijó otro gate y nadie contó (el gate vivo consume cada entrada al
    leerla): ([{cgroup, n, ino, uid, owner}], id del mapa). Se llega desde el enlace fijado; ([], None) si no hay o no se
    pudo."""
    fd = _gate_denied_fd(path)
    if fd is None:
        return [], None
    by = None
    try:
        by = gate_map_fd(path, BY_MAP)
        mid = map_info(fd)["id"]
        return _denial_rows(map_items(fd, 8, 16).items(), map_items(by, 16, 24).items() if by is not None else ()), mid
    finally:
        for x in (fd, by):
            if x is not None:
                os.close(x)


def drop_gate_pins(path: str, names=GATE_PINS) -> None:
    """0.1.2 (gatepin): quita del conjunto lo fijado del gate (lo de un gate anterior, o el propio al dejar el núcleo).
    Solo lo deja el núcleo al gate registrado o con el conjunto vacante."""
    for n in names:
        try:
            os.unlink(os.path.join(path, n))
        except FileNotFoundError:
            pass


def make_vacant(occ_fd: int) -> None:
    """Deja vacante el conjunto de ese mapa `occupied`. OSError si sigue ocupado (map_delete solo dice que no)"""
    if not map_delete(occ_fd, struct.pack("<I", 0)) and map_items(occ_fd, 4, 4, 1):
        raise OSError(errno.EPERM, "the set stays occupied: the kernel did not let its record be removed")


def discard_set(path: str) -> None:
    """Quita un conjunto fijado (los ficheros y el directorio). Solo lo deja el núcleo si está vacante o si quien lo
    pide es el gate registrado en él; si no, BpfError/OSError (EPERM). Antes, su programa de sysctl deja el cgroup.
    Con algo en custodia fijado en él quedan eso y `occupied`, que lo dice vacante: lo recoge custodybook.carry."""
    from arx.modules import sysctlguard
    sysctlguard.release_pinned(os.path.join(path, SEC_SYSCTL))
    # `occupied`, el último: quien pare a medias deja uno que todavía dice que está vacante, y el gate siguiente acaba
    names = os.listdir(path)
    kept = any(n.startswith(CUSTODY_PIN) for n in names)
    for n in sorted(names, key=lambda n: n == "occupied"):
        if not kept or not n.startswith(CUSTODY_PIN) and n != "occupied":
            os.unlink(os.path.join(path, n))
    if not kept:
        os.rmdir(path)


def early_custody() -> str | None:
    """The place where custodyboot left what is in custody, if it is there: a directory of the bpffs itself."""
    try:
        st = os.lstat(EARLY_CUSTODY)
        if stat.S_ISDIR(st.st_mode) and st.st_dev == os.stat(os.path.dirname(EARLY_CUSTODY)).st_dev and \
                pin_root_ok(os.path.dirname(EARLY_CUSTODY)) is not False:
            return EARLY_CUSTODY
    except OSError:
        pass
    return None


def drop_early_custody() -> None:
    """Takes away that place and what is pinned there, the programs before their maps. Without it, nothing."""
    if (path := early_custody()) is None:
        return
    for n in sorted(os.listdir(path), key=lambda n: n.startswith(CUSTODY_MAPS)):
        with contextlib.suppress(FileNotFoundError):
            os.unlink(os.path.join(path, n))
    os.rmdir(path)


def link_program(lfd: int) -> tuple[int, bytes, bytes]:
    """De un descriptor de un enlace que decide en un gancho: un descriptor de su programa, bpf_link_info y bpf_prog_info.
    OSError si no es uno (otra clase de objeto, otro tipo de enlace o de programa que el de este modo: hookmode)."""
    from arx.modules import hookmode
    try:
        with open(f"/proc/self/fdinfo/{lfd}", encoding="ascii", errors="replace", newline="\n") as f:
            text = f.read(4096)
    except OSError as e:
        raise BpfError(e.errno or 0, "no fdinfo") from e
    if "\nlink_id:" not in "\n" + text:
        raise BpfError(0, "not a link")
    linfo = obj_info(lfd, 64)
    ltype, prog_id = struct.unpack_from("<I", linfo, 0)[0], struct.unpack_from("<I", linfo, 8)[0]
    if ltype != BPF_LINK_TYPE_TRACING:
        raise BpfError(0, "not an LSM link")
    pfd = _sys(BPF_PROG_GET_FD_BY_ID, _attr([(0, "I", prog_id)]))
    try:
        pinfo = obj_info(pfd, PROG_INFO_SIZE)
        if struct.unpack_from("<I", pinfo, 0)[0] != hookmode.hook_shape(0)[0]:
            raise BpfError(0, "not an LSM program")
    except BaseException:
        os.close(pfd)
        raise
    return pfd, linfo, pinfo


PROG_INFO_SIZE = 232     # bpf_prog_info hasta attach_btf_id (offset 224)


BPF_PROG_GET_NEXT_ID = 11
SEC_OPEN_NAME = b"arx_sec_open"     # el programa que lleva todo conjunto de los secretos, de cualquier versión


def sec_programs_loaded(limit: int = 8192) -> list[list[int]] | None:
    """P3 (rev-pinancla): de los programas del núcleo, los «arx_sec_open» (uno por conjunto de los secretos, esté o no
    su directorio a la vista): los ids de los mapas de cada uno. None si este núcleo no enumera (o no deja mirarlos)."""
    out: list[list[int]] = []
    cur = 0
    for _ in range(limit):
        try:
            nxt = next_id(BPF_PROG_GET_NEXT_ID, cur)
        except BpfError:
            return None
        if nxt is None:
            return out
        cur = nxt
        try:
            pfd = _sys(BPF_PROG_GET_FD_BY_ID, _attr([(0, "I", nxt)]))
        except BpfError:
            continue                  # ya no está, o no es de mirar: no es uno de Arx que se pueda decir
        try:
            info = obj_info(pfd, PROG_INFO_SIZE)
            if bytes(info[64:80]).split(b"\0")[0] == SEC_OPEN_NAME:
                out.append(prog_map_ids(pfd))
        except BpfError:
            continue
        finally:
            os.close(pfd)
    return out


def bpffs_mount_id(root: str, st_dev: int, mountinfo: str = "/proc/1/mountinfo") -> int | None:
    """El mnt_id del montaje de bpffs con ese dispositivo en `root`, entre los del servidor (los del proceso 1).
    MOUNT_UNKNOWN si no está o si hay más de uno (no se sabe cuál se quitaría); None si no se puede leer."""
    root, dev = os.path.normpath(root), f"{os.major(st_dev)}:{os.minor(st_dev)}"
    try:
        with open(mountinfo, encoding="utf-8", errors="replace", newline="\n") as f:
            lines = f.read().split("\n")
    except OSError:
        return None
    found = set()
    for line in lines:
        left, _, right = line.partition(" - ")
        parts = left.split(" ")
        if len(parts) > 4 and right.split(" ")[0] == "bpf" and parts[2] == dev and \
                parts[4].replace("\\040", " ") == root and parts[0].isdigit():
            found.add(int(parts[0]))
    return found.pop() if len(found) == 1 else MOUNT_UNKNOWN


def pin_root_covered(root: str | None = None, mountinfo: str = "/proc/self/mountinfo", visible=None) -> bool:
    """P3: ¿hay un bpffs montado en `root` que no es lo que se ve ahí? Dos maneras: lo que se ve en `root` no es un bpffs
    (otra cosa montada encima, en ese sitio o en un padre), o algo montado ENCIMA de un bpffs en ese mismo sitio (su
    padre es el de debajo). Lo de debajo no se ve: un conjunto puede seguir ahí sin directorio a la vista. Lo que systemd
    hace en el espacio de montajes de un servicio (volver a montar /sys de solo lectura y /sys/fs/bpf encima, con sus
    submontajes) no cuenta: lo que se ve en `root` sigue siendo un bpffs y no hay uno sobre otro. `visible`: si lo que se
    ve en `root` es un bpffs; por omisión, pin_root_ok."""
    root = os.path.normpath(root or pin_root())
    try:
        with open(mountinfo, encoding="utf-8", errors="replace", newline="\n") as f:
            lines = f.read().split("\n")
    except OSError:
        return False
    at_root: dict[int, tuple[int, str, str, str]] = {}   # id → (padre, tipo, dispositivo, raíz), de los de `root`
    for line in lines:
        left, _, right = line.partition(" - ")
        parts, rparts = left.split(), right.split()
        if len(parts) < 5 or not rparts or not parts[0].isdigit() or not parts[1].isdigit():
            continue
        if parts[4].replace("\\040", " ") == root:
            at_root[int(parts[0])] = (int(parts[1]), rparts[0], parts[2], parts[3])
    bpf = {mid: v for mid, v in at_root.items() if v[1] == "bpf"}
    if not bpf:
        return False
    for _mid, (parent, kind, dev, froot) in at_root.items():
        below = bpf.get(parent)
        # algo montado sobre un bpffs en ese mismo sitio; el mismo bpffs otra vez (systemd, ReadWritePaths: mismo
        # dispositivo y misma raíz) no tapa nada
        if below is not None and (kind != "bpf" or (dev, froot) != (below[2], below[3])):
            return True
    seen = pin_root_ok(root) if visible is None else visible
    return seen is False              # hay un bpffs en `root` y lo que se ve ahí no lo es

def prog_tag(pinfo: bytes) -> bytes:
    """bpf_prog_info.tag: el resumen de las instrucciones que calcula el núcleo (con las referencias a mapas puestas a
    cero: el mismo programa con otros mapas da el mismo)."""
    return bytes(pinfo[8:16])


def prog_map_ids(pfd: int, limit: int = 16) -> list[int]:
    """Los ids de los mapas que usa un programa (bpf_prog_info.nr_map_ids y map_ids), en el orden del núcleo (el de su
    primera aparición en las instrucciones). Más de `limit`: BpfError."""
    ids = (ctypes.c_uint32 * limit)()
    info = ctypes.create_string_buffer(PROG_INFO_SIZE)
    struct.pack_into("<I", info, 52, limit)
    struct.pack_into("<Q", info, 56, ctypes.addressof(ids))
    _sys(BPF_OBJ_GET_INFO_BY_FD, _attr([(0, "I", pfd), (4, "I", PROG_INFO_SIZE), (8, "Q", ctypes.addressof(info))]))
    n = struct.unpack_from("<I", info.raw, 52)[0]
    if n > limit:
        raise BpfError(0, "too many maps")
    return [int(x) for x in list(ids)[:n]]


def prog_attach_btf_id(pinfo: bytes) -> int:
    """bpf_prog_info.attach_btf_id (0 si este núcleo no lo da)."""
    return struct.unpack_from("<I", pinfo, 224)[0] if len(pinfo) >= 228 else 0


def link_hook_ok(linfo: bytes, pinfo: bytes, btf_id: int, ref_prog_btf: int | None = None) -> bool:
    """¿Ese enlace y su programa están en el gancho `btf_id`? El enlace, del tipo de este modo (hookmode) y con
    target_btf_id igual al gancho (bpf_link_info.tracing); el programa, con attach_btf_id igual al gancho
    (bpf_prog_info). `ref_prog_btf`: el attach_btf_id del programa de Arx de referencia para ese gancho: si es 0, este
    núcleo no da ese campo y el del fijado también tiene que ser 0. Sin gancho resuelto, no."""
    attach_type, target = struct.unpack_from("<I", linfo, 16)[0], struct.unpack_from("<I", linfo, 24)[0]
    from arx.modules import hookmode
    if not btf_id or attach_type != hookmode.hook_shape(btf_id)[1] or target != btf_id:
        return False
    pbtf = prog_attach_btf_id(pinfo)
    return pbtf == (0 if ref_prog_btf == 0 else btf_id)


def set_dir_fd(path: str) -> int | None:
    """Un descriptor O_PATH del directorio de un conjunto: sujeta el montaje de bpffs (y con él los pins) aunque lo
    desmonten por encima. None si no se pudo."""
    try:
        return os.open(path, getattr(os, "O_PATH", os.O_RDONLY) | os.O_DIRECTORY | getattr(os, "O_CLOEXEC", 0))
    except OSError:
        return None


def pin_root_ok(root: str | None = None) -> bool | None:
    """pinroot: ¿es `root` un bpffs? Montado encima otra cosa (o movido su bpffs) un directorio con el prefijo ahí no es
    un conjunto: lo de un tmpfs o un enlace simbólico no lo guarda nadie. None fuera de Linux (no se puede preguntar).
    Con O_PATH: qué sistema de ficheros es se sabe sin poder leer el directorio (systemd lo monta 0700), así que quien no
    es root ve lo mismo que root y no un sitio «tapado»."""
    from arx import cgroupfs
    try:
        fd = os.open(root or pin_root(),
                     (getattr(os, "O_PATH", 0) or os.O_RDONLY) | os.O_DIRECTORY | getattr(os, "O_CLOEXEC", 0))
    except OSError:
        return False
    try:
        kind = cgroupfs.fstype(fd)
    finally:
        os.close(fd)
    return None if kind is None else kind == BPF_FS_MAGIC


# lab de soft-reboot: los errores que no dicen nada del conjunto (sin memoria, sin descriptores, ocupado, una señal); con
# ellos set_shape_why responde «unsure: …» y quien pregunta lo vuelve a mirar pronto en vez de recordarlo un minuto
SHAPE_TRANSIENT = frozenset({errno.ENOMEM, errno.EAGAIN, errno.EINTR, errno.EMFILE, errno.ENFILE, errno.EBUSY,
                             errno.ENOBUFS})


def held_back(path: str, ids_fd: int | None = None) -> frozenset:
    """Los mapas del conjunto `path` que el núcleo solo da al registrado (SEC_ANY_FD) cuando quien pregunta no lo está:
    pedirlos solo deja apuntada una negativa que ya se sabe, así que nadie los pide. Se sabe por el propio conjunto, con
    lo que cualquiera puede leer: `ids` lista tantos con IDS_ANY_FD como hay en el directorio, y `who` no lleva a este
    proceso. Vacío si está registrado, si el conjunto no los marca (uno de antes) o si no se pudo mirar."""
    from arx.modules import arxprog
    own = None
    try:
        if ids_fd is None:
            ids_fd = own = obj_get(os.path.join(path, "ids"), BPF_F_RDONLY)
        closed = sum(1 for v in map_items(ids_fd, 4, 4, MAX_IDS).values() if v == struct.pack("<I", IDS_ANY_FD))
        there = frozenset(n for n in SEC_ANY_FD if os.path.lexists(os.path.join(path, n)))
        if not there or closed != len(there):
            return frozenset()
        ticks = int(arxprog.stat_fields("/proc/self/stat")[19])
        who = obj_get(os.path.join(path, "who"), BPF_F_RDONLY)
        try:
            listed = map_items(who, 16, 4, MAX_WHO)
        finally:
            os.close(who)
        mine = any(who_key(os.getpid(), role, ticks) in listed for role in (ROLE_GATE, ROLE_GUARD, ROLE_RELAY))
        return frozenset() if mine else there
    except (OSError, ValueError, IndexError):
        return frozenset()
    finally:
        if own is not None:
            os.close(own)


def set_shape_why(path: str, btf_path: str = BTF_PATH) -> str | None:
    """pinroot: ¿es `path` un conjunto de Arx, mirado desde un proceso que no está registrado en él? Sus mapas tienen la
    forma de los de Arx y su `ids` los lista; cada enlace fijado es un programa de Arx (de esta versión o de una
    anterior, bpflsm_hist) en su gancho y con los mapas de ESE conjunto en su orden; los obligatorios están (los
    opcionales, si están, también tienen que serlo). Un mapa que solo da descriptor al registrado (SEC_ANY_FD) se
    sustituye, para calcular el tag, por uno de la misma forma (el tag no depende de los mapas): en su sitio, el
    programa fijado tiene que usar un mapa que el conjunto lista con IDS_ANY_FD. None si lo es; si no, por qué."""
    import errno as _errno

    def passing(e) -> bool:      # lab de soft-reboot: lo que no dice nada del conjunto (selfprotect.UNSURE)
        return getattr(e, "errno", None) in SHAPE_TRANSIENT
    try:
        off = sec_offsets(kernel_btf(btf_path))
    except (OSError, ValueError):
        return "unsure: btf"
    if off is None:
        return "btf"
    fds: dict[str, int] = {}
    stand: dict[str, int] = {}
    try:
        try:
            fds["ids"] = obj_get(os.path.join(path, "ids"), BPF_F_RDONLY)
            listed = {struct.unpack("<I", k)[0]: struct.unpack("<I", v)[0]
                      for k, v in map_items(fds["ids"], 4, 4, MAX_IDS).items()}
        except OSError as e:
            return "unsure: ids" if passing(e) else "ids"
        back = held_back(path, fds["ids"])
        for name in SEC_MAPS + SEC_OPTIONAL:
            if name in fds:
                continue
            ks, vs, n, kname = SEC_MAP_SPECS[name]
            try:
                if name in back:       # lo negaría: se trata igual, sin pedirlo
                    raise PermissionError(_errno.EPERM, name)
                fds[name] = obj_get(os.path.join(path, name), BPF_F_RDONLY)
            except OSError as e:
                if name in SEC_OPTIONAL and e.errno == _errno.ENOENT:
                    continue
                if name in SEC_ANY_FD and e.errno == _errno.EPERM:
                    try:
                        fds[name] = stand[name] = sec_map_create(name, rdonly=False)
                    except OSError:
                        return f"unsure: map {name}"
                    continue
                return f"unsure: map {name}" if passing(e) else f"map {name}"
            got = map_info(fds[name])
            if (got["key"], got["value"]) != (ks, vs) or got["id"] not in listed or \
                    got.get("type", BPF_MAP_TYPE_HASH) != SEC_MAP_KINDS.get(name, (BPF_MAP_TYPE_HASH, 0))[0] or \
                    (name in SEC_RDONLY_PROG and not got["flags"] & BPF_F_RDONLY_PROG):
                return f"map {name}"
        real = {map_info(fd)["id"] for n_, fd in fds.items() if n_ not in stand}
        stand_ids = {map_info(fd)["id"] for fd in stand.values()}
        for hook, link, build, kname in SEC_PROGRAMS:
            try:
                lfd = obj_get(os.path.join(path, link))
            except OSError as e:
                if passing(e):
                    return f"unsure: {link}"
                if hook in SEC_OPTIONAL_HOOKS:
                    continue
                return f"missing {link}"
            pfd = None
            try:
                pfd, linfo, pinfo = link_program(lfd)
                tag, used = prog_tag(pinfo), prog_map_ids(pfd)
                want, doubt = None, False
                for _kind, load in _known_programs(link, build, off, off.get(hook), kname, fds):
                    try:
                        qfd, _log = load()
                    except (BpfError, KeyError) as e:
                        doubt = doubt or passing(e)   # sin memoria para el verificador: no dice que no sea este
                        continue
                    try:
                        qinfo = obj_info(qfd, PROG_INFO_SIZE)
                        if prog_tag(qinfo) == tag:
                            want = (prog_map_ids(qfd), prog_attach_btf_id(qinfo))
                            break
                    finally:
                        os.close(qfd)
                if want is None and doubt:
                    return f"unsure: {link}"
                if want is None or not link_hook_ok(linfo, pinfo, off.get(hook) or 0, want[1]) or \
                        len(used) != len(want[0]):
                    return f"foreign {link}"
                for a, e in zip(used, want[0]):
                    if e in stand_ids:
                        if listed.get(a) != IDS_ANY_FD or a in real:
                            return f"foreign {link}"
                    elif a != e:
                        return f"foreign {link}"
            except OSError as e:
                # ENOENT: el enlace está en la mano, así que su programa existe; quien no lo enseña por su id es lo que un
                # gate que ya no está dejó fijado (kept), y deja de hacerlo en segundos
                return f"unsure: {link}" if passing(e) or e.errno == _errno.ENOENT else f"foreign {link}"
            finally:
                for fd in (lfd, pfd):
                    if fd is not None:
                        try:
                            os.close(fd)
                        except OSError:
                            pass
        return None
    finally:
        for fd in fds.values():
            try:
                os.close(fd)
            except OSError:
                pass


def sec_map_create(name: str, rdonly: bool = True) -> int:
    """Un mapa del conjunto, con su forma (SEC_MAP_SPECS), su tipo y sus flags (SEC_MAP_KINDS) y, si es de los que los
    programas solo leen, BPF_F_RDONLY_PROG. `rdonly=False`: el de sustitución de set_shape_why (el tag no depende de él)."""
    ks, vs, n, kname = SEC_MAP_SPECS[name]
    kind, flags = SEC_MAP_KINDS.get(name, (BPF_MAP_TYPE_HASH, 0))
    if rdonly and name in SEC_RDONLY_PROG:
        flags |= BPF_F_RDONLY_PROG
    return map_create(ks, vs, n, kname, kind=kind, flags=flags)


def new_set_name() -> str:
    """El nombre de un conjunto nuevo (único en un arranque): el gate lo anota como su intención antes de crearlo."""
    return f"{PIN_PREFIX}{time.monotonic_ns()}"


def half_take_fd(fd: int, expired_at: float | None = None) -> tuple[float, bytes] | None:
    """El `half` de un conjunto: (hasta, valor) y a ceros; con `expired_at`, solo si ya pasó su plazo (el guardián)."""
    raw = _elem(BPF_MAP_LOOKUP_ELEM, fd, struct.pack("<I", 0), b"\0" * HALF_VALUE)[:HALF_VALUE]
    if len(raw) < HALF_VALUE or not any(raw):
        return None
    until = struct.unpack_from("<d", raw)[0]
    if expired_at is not None and until >= expired_at:
        return None
    map_update(fd, struct.pack("<I", 0), b"\0" * HALF_VALUE)
    return until, bytes(raw[8:HALF_VALUE])


def _prog_first(row: tuple) -> bool:
    """El orden en que se enganchan los de SEC_PROGRAMS: l_prog delante (sysctlguard.prime) y los demás como están."""
    return row[1] != "l_prog"


class SecretGuard:
    """Los secretos TOTP del gate en el núcleo: un conjunto fijado en bpffs que sobrevive a la parada del gate."""
    on_files = None                          # a quién se le dice que los ficheros guardados cambiaron (Keeper)

    def __init__(self, path: str | None, fds: dict, ids: dict, created: bool):
        self.path, self.fds, self.ids, self.created = path, fds, ids, created
        self.files: set[tuple[int, int]] = set()
        try:   # cuántos ficheros caben en el «files» de este conjunto (uno de antes puede ser más pequeño)
            self.files_cap = int(map_info(fds["files"])["max"]) if "files" in fds else MAX_SEC_FILES
        except Exception:  # noqa: BLE001 - sin poder leerlo (un mapa de prueba), el de esta versión
            self.files_cap = MAX_SEC_FILES
        self.who: set[tuple[int, int, int]] = set()
        self.seen: dict[int, int] = {}
        self.lost: int | None = 0            # los que no cupieron en `tries` desde la última lectura (drain_tries)
        self.unheld: dict[str, str] = {}     # enlaces fijados que no son el programa de ahora (hold_links)
        self.dir_fd: int | None = None       # O_PATH del directorio: sujeta el montaje de bpffs (set_dir_fd)

    @property
    def pinned(self) -> bool:
        return self.path is not None

    @classmethod
    def create(cls, me: tuple[int, int], root: str | None = None, btf_path: str = BTF_PATH,
               pin: bool = True, name: str | None = None) -> "SecretGuard":
        """Un conjunto nuevo, con `me` = (tgid, comienzo en ticks) registrado como gate y ocupado ANTES de fijar nada
        (nadie más llega a tener un descriptor para escribir). Sin bpffs (pin=False), vive con el gate, como antes.
        `name`: el que el gate anotó antes como su intención (new_set_name); sin él, uno nuevo."""
        off = sec_offsets(kernel_btf(btf_path))
        if off is None:
            raise BpfError(0, tr("this kernel's BTF lacks what self-protection needs"))
        fds: dict[str, int] = {}
        path = None
        try:
            for key in SEC_MAP_SPECS:
                try:
                    fds[key] = sec_map_create(key)
                except OSError:
                    if key in TREE_MAPS or key == "keep":
                        continue          # sin los árboles (tree_ready), el conjunto guarda lo de siempre
                    raise
            ids = {key: map_info(fd)["id"] for key, fd in fds.items()}
            for key, mid in ids.items():
                map_update(fds["ids"], struct.pack("<I", mid),
                           struct.pack("<I", IDS_ANY_FD if key in SEC_ANY_FD else 1))
            map_update(fds["occupied"], struct.pack("<I", 0), struct.pack("<I", SET_SCHEMA))
            map_update(fds["who"], who_key(me[0], ROLE_GATE, me[1]), struct.pack("<I", 1))
            map_update(fds["lead"], struct.pack("<I", LEAD_GATE), who_key(me[0], ROLE_GATE, me[1]))
            seed_tries(fds["tries"])
            from arx.modules import sysctlguard
            learn = sysctlguard.expect(fds)
            for hook, link, build, kname in sorted(SEC_PROGRAMS, key=_prog_first):
                if learn and link != "l_prog":
                    learn = False
                    sysctlguard.prime(fds)     # con l_prog puesto y antes de l_bpf: el que solo mira no se niega nunca
                if off.get(hook) is None and hook in SEC_OPTIONAL_HOOKS:
                    continue
                if not _fits(hook, fds):
                    continue
                try:
                    pfd, _log = prog_load(build(off, fds), off[hook], kname)
                except BpfError:
                    if hook in SEC_OPTIONAL_HOOKS:
                        continue          # sin la guarda del relevo, el conjunto sigue guardando sus secretos
                    raise
                fds["p_" + hook] = pfd
                fds[link] = attach(pfd)
            if pin:
                spot = os.path.join(root or pin_root(), name or new_set_name())
                os.mkdir(spot, 0o700)
                path = spot                # suyo solo desde aquí: uno que ya estaba no se quita si algo falla
                st = os.stat(path)
                kdev = kernel_dev(st.st_dev)
                map_update(fds["pins"], file_key(kdev, st.st_ino), struct.pack("<I", 1))
                map_update(fds["pins"], file_key(kdev, 0), struct.pack("<I", 1))      # el bpffs entero: no se desmonta
                for key in SEC_MAPS + SEC_OPTIONAL + SEC_LINKS:
                    if key in fds:
                        obj_pin(fds[key], os.path.join(path, key))
        except BaseException:
            for fd in fds.values():
                try:
                    os.close(fd)
                except OSError:
                    pass
            if path:
                try:
                    discard_set(path)
                except OSError:
                    pass
            raise
        g = cls(path, fds, ids, True)
        g.who = {(me[0], ROLE_GATE, me[1])}
        g.schema = SET_SCHEMA
        g.dir_fd = set_dir_fd(path) if path else None
        g.hold_mount()
        return g

    @classmethod
    def adopt(cls, path: str, ids: dict, btf_path: str = BTF_PATH) -> "SecretGuard":
        """El conjunto de antes, cuando el guardián registró aquí a este gate (relevo): descriptores de sus mapas para
        escribir (el núcleo solo los da a quien está registrado) y los mismos ids que dijo el guardián."""
        import errno as _errno
        fds: dict[str, int] = {}
        try:
            for name in SEC_MAPS + SEC_OPTIONAL:
                try:
                    fds[name] = obj_get(os.path.join(path, name))
                except OSError as e:
                    if name in SEC_OPTIONAL and e.errno == _errno.ENOENT and name not in (ids or {}):
                        continue          # un conjunto de antes de tmpleak5
                    raise
                got = map_info(fds[name])
                ks, vs, n, kname = SEC_MAP_SPECS[name]
                if got["id"] != int((ids or {}).get(name) or -1) or (got["key"], got["value"]) != (ks, vs) or \
                        (name in SEC_RDONLY_PROG and not got["flags"] & BPF_F_RDONLY_PROG):
                    raise BpfError(0, f"{name}: not the set the guardian named")
        except BaseException:
            for fd in fds.values():
                try:
                    os.close(fd)
                except OSError:
                    pass
            raise
        g = cls(path, fds, {k: int(v) for k, v in ids.items()}, False)
        g.who = {struct.unpack("<IIQ", k) for k in map_items(fds["who"], 16, 4, MAX_WHO)}
        g.files = {(struct.unpack("<QII", k)[1], struct.unpack("<QII", k)[0], struct.unpack("<QII", k)[2])
                   for k in map_items(fds["files"], 16, 4, max(g.files_cap, MAX_SEC_FILES))}
        try:
            val = _elem(BPF_MAP_LOOKUP_ELEM, fds["occupied"], struct.pack("<I", 0), b"\0" * 4)
        except OSError:
            val = None
        g.schema = struct.unpack("<I", val)[0] if val else 1
        try:
            off = sec_offsets(kernel_btf(btf_path))
        except (OSError, ValueError):
            off = None
        g.dir_fd = set_dir_fd(path)
        g.unheld = g.hold_links(off)
        g.hold_mount()
        g.take_lead()
        return g

    def hold_mount(self, mountinfo: str = "/proc/1/mountinfo") -> int | None:
        """En `pins`, cuál es el montaje de bpffs del servidor (bpffs_mount_id), si no es el que ya dice. Al cambiar,
        primero la clave nueva, luego el valor y al final fuera la clave de antes: en ningún momento deja de haber uno.
        Lo que falle deja lo que había. Devuelve el mnt_id, o None si no se pudo."""
        fd = self.fds.get("pins")
        if fd is None or not self.path:
            return None
        try:
            st_dev = os.stat(self.path).st_dev
            kdev, mid = kernel_dev(st_dev), bpffs_mount_id(os.path.dirname(self.path), st_dev, mountinfo)
            if mid is None:
                return None                    # sin descriptores libres un momento: sigue valiendo lo que dice
            items = map_items(fd, 16, 4, MAX_PINS)
            whole, mine = file_key(kdev, 0), file_key(kdev, mid, PIN_MOUNT)
            if whole not in items:
                return None                    # lo que se ve en esa ruta no es el bpffs del conjunto
            if mid != MOUNT_UNKNOWN and mine not in items:
                map_update(fd, mine, struct.pack("<I", 1))
            if items[whole] != struct.pack("<I", mid):
                map_update(fd, whole, struct.pack("<I", mid))
            for key in items:
                if key[12:] == struct.pack("<I", PIN_MOUNT) and (key != mine or mid == MOUNT_UNKNOWN):
                    map_delete(fd, key)
        except (OSError, BpfError):
            return None
        return mid

    def upgrade_programs(self, btf_path: str = BTF_PATH) -> bool:
        """rev-gatepin8 (G1): el gate registrado que adopta un conjunto de esquema menor pone los programas de ahora en
        todos sus enlaces fijados, con los mismos mapas (mend: primero se enganchan todos, mientras conviven niegan los
        dos; después cada enlace se sustituye y el viejo se suelta), y entonces sube el esquema. Las claves de «files»
        con generación las escribe después el repaso del gate (Keeper._sync_generation), ya con el esquema nuevo. True
        si quedó; si algo falla, lanza y el esquema no cambia."""
        if not self.path or getattr(self, "schema", 1) >= SET_SCHEMA:
            return True
        self._new_maps()
        made = getattr(self, "maps_made", None)
        if callable(made):
            made()                        # el gate anota los ids que tiene ahora el conjunto
        self._exit_guards(self.who, prune=True)      # antes de que haya un valor (setrecover.sync), los que ya están
        self.mend([link for _hook, link, _build, _kname in SEC_PROGRAMS], btf_path)
        map_update(self.fds["occupied"], struct.pack("<I", 0), struct.pack("<I", SET_SCHEMA))
        self.schema = SET_SCHEMA
        return True

    def ensure_map(self, name: str) -> bool:
        """gate-vuelve: un mapa opcional que ningún programa usa (`progs`) y a este conjunto le falta (uno de antes): lo
        crea el gate registrado, como los de un esquema nuevo. True si el conjunto lo tiene."""
        if name not in self.fds and self.path:
            self._new_maps([name])
        return name in self.fds

    def _new_maps(self, only: list[str] | None = None) -> None:
        """Los mapas que traen los esquemas que a este conjunto le faltan (SEC_NEW_MAPS), o los de `only`: creados ahora (lo
        que hubiera con ese nombre se sustituye), en «ids» ANTES de fijarlos (nadie los pide por id sin pasar por
        sec_map_program), con IDS_ANY_FD los de SEC_ANY_FD; `coreok` y `keep`, con lo que llevaban. Lo que ya creó este
        proceso en un intento anterior no se vuelve a crear: un conjunto con poco sitio en «ids» avanza de uno en uno
        (pinroot). `lead` cuenta en cuanto están él y `gone`. Si uno falla, lo suyo sale de «ids», se suelta y lanza (se
        reintenta)."""
        made = self.__dict__.setdefault("_made_maps", set())
        names = list(only) if only is not None else \
            [n for v, names in sorted(SEC_NEW_MAPS.items()) if v > getattr(self, "schema", 1) for n in names]
        for name in names:
            if name in made and name in self.fds:
                if name == "gone":
                    self.set_lead()
                continue
            fd = sec_map_create(name)       # con su tipo y sus flags (SEC_MAP_KINDS)
            mid = None
            try:
                if name in ("coreok", "keep") and name in self.fds:       # el de antes, más pequeño: lo suyo sigue valiendo
                    for k, v in map_items(self.fds[name], *SEC_MAP_SPECS[name][:3]).items():
                        map_update(fd, k, v)
                mid = map_info(fd)["id"]
                map_update(self.fds["ids"], struct.pack("<I", mid),
                           struct.pack("<I", IDS_ANY_FD if name in SEC_ANY_FD else 1))
                if self.path:
                    replace_pin(fd, os.path.join(self.path, name))
            except BaseException:
                if mid is not None:
                    try:
                        map_delete(self.fds["ids"], struct.pack("<I", mid))
                    except OSError:
                        pass
                _close_quiet(fd)
                raise
            old, self.fds[name] = self.fds.get(name), fd
            gone, self.ids[name] = self.ids.get(name), mid
            made.add(name)
            if gone is not None and gone != mid:
                try:
                    map_delete(self.fds["ids"], struct.pack("<I", int(gone)))
                except OSError:
                    pass
            if old is not None:
                _close_quiet(old)
            if name == "gone":
                self.set_lead()

    ensure_maps = _new_maps        # pinroot: el nombre de antes

    # ── lo que los programas de los árboles de Arx leen del conjunto (lo escribe el gate registrado) ──
    def set_roots(self, roots) -> bool:
        """Las raíces: [(inodo, dispositivo del núcleo, TREE_ROOT|TREE_UNITS|TREE_TMP)], hasta TREE_MAX_ROOTS (ValueError si son
        más: nunca se deja fuera una en silencio). False sin el mapa (un conjunto de antes, aún sin subir)."""
        fd = self.fds.get("roots")
        if fd is None:
            return False
        roots = list(roots)
        if len(roots) > TREE_MAX_ROOTS:
            raise ValueError(f"{len(roots)} roots, at most {TREE_MAX_ROOTS}")
        val = b"".join(struct.pack("<QII", int(i), int(d) & 0xFFFFFFFF, int(k)) for i, d, k in roots)
        map_update(fd, struct.pack("<I", 0), val.ljust(TREE_ROOT_SIZE * TREE_MAX_ROOTS, b"\0"))
        return True

    def _left(self, slot: int, value: int | None) -> bool:
        fd = self.fds.get("left")
        if fd is None:
            return False
        key = struct.pack("<I", slot)
        if value is None:
            try:
                map_delete(fd, key)
            except OSError:
                pass
        else:
            map_update(fd, key, struct.pack("<Q", int(value) & 0xFFFFFFFFFFFFFFFF))
        return True

    def leave_mark(self, permitted: bool = True) -> bool:
        """El gate, antes de una salida con permiso (permiso usado, transacción, parada avalada): «se fue con permiso», y
        los programas de los árboles abren en el acto. Sin él, niegan TREE_LEFT_HOLD_NS tras su muerte (l_tree_free)."""
        return self._left(LEFT_PERMIT, 1 if permitted else None)

    def left_clear(self) -> bool:
        """El gate que se registra: sin el permiso con que se fue el de antes (una caída de este no se toma por una salida
        con permiso). La hora de la muerte se queda: con este vivo no cuenta, y la suya la pone l_tree_free encima; quitarla
        con `lead` aún en el de antes abriría los árboles (sin hora apuntada, D1)."""
        return self._left(LEFT_PERMIT, None)

    def carry_trees(self, other) -> None:
        """Lo que otro conjunto de este gate da a los programas de los árboles (el de antes, al volver a hacerlo o al
        fijarlo), aquí igual: store, code, la transacción, las autorizaciones de una vez y la ventana; las raíces,
        lo último (lo que encienden ya tiene con qué decidir). Sin los mapas en alguno de los dos, nada."""
        theirs = getattr(other, "fds", None) or {}
        for name in ("store", "code", "tx", "allow"):
            if name in self.fds and name in theirs:
                ks, vs, n, _k = SEC_MAP_SPECS[name]
                for k, v in map_items(theirs[name], ks, vs, n).items():
                    map_update(self.fds[name], k, v)
        if "keep" in self.fds and "keep" in theirs:
            from arx.modules import keepguard
            self.set_keep([k for k in keepguard.entries(theirs["keep"]) if k[0]])
        if "left" in self.fds and "left" in theirs:
            got = map_items(theirs["left"], 4, 8, SEC_MAP_SPECS["left"][2]).get(struct.pack("<I", LEFT_WINDOW))
            if got is not None:
                map_update(self.fds["left"], struct.pack("<I", LEFT_WINDOW), got)
        if "roots" in self.fds and "roots" in theirs:
            got = map_items(theirs["roots"], 4, TREE_ROOT_SIZE * TREE_MAX_ROOTS, 1).get(struct.pack("<I", 0))
            if got is not None:
                map_update(self.fds["roots"], struct.pack("<I", 0), got)

    def ids_short(self) -> bool:
        """El «ids» de este conjunto se creó con menos sitios que los de esta versión (sin poder leerlo: no)."""
        try:
            return int(map_info(self.fds["ids"])["max"]) < MAX_IDS
        except (OSError, KeyError, TypeError, ValueError):
            return False

    def ids_prunable(self) -> int:
        """Cuántos de «ids» no son de este conjunto ni de lo que este gate puso (guard_ids): lo que prune_ids puede
        quitar. Con 0 y sin sitio para lo que falta, ese conjunto no lo va a tener nunca."""
        listed = {struct.unpack("<I", k)[0] for k in map_items(self.fds["ids"], 4, 4, MAX_IDS)}
        return len(listed - {int(v) for v in list(self.ids.values())})

    def window_until(self, ktime_ns: int | None) -> bool:
        """Hasta cuándo está abierta la ventana de una cuenta, en el reloj de bpf_ktime_get_ns (CLOCK_MONOTONIC); None o 0:
        cerrada."""
        return self._left(LEFT_WINDOW, int(ktime_ns) if ktime_ns else None)

    @staticmethod
    def store_key(name: str | bytes, prefix: bool = False) -> bytes:
        """La clave de `store` (LPM_TRIE): {prefixlen en bits, name[32]}. `prefix`: lo que empieza por `name`."""
        raw = os.fsencode(name) if isinstance(name, str) else bytes(name)   # un nombre de fichero: sus bytes
        size = TREE_NAME_MAX // 2
        if len(raw) > size:
            raise ValueError("name too long for store")
        bits = len(raw) * 8 if prefix else size * 8
        return struct.pack("<I", bits) + raw.ljust(size, b"\0")

    def set_store(self, entries) -> bool:
        """`store`: exactamente {(nombre, ¿prefijo?): clase}; lo de más se quita, lo que falta se pone."""
        return self._set_exactly("store", {self.store_key(n, p): struct.pack("<I", int(c))
                                            for (n, p), c in dict(entries).items()}, TREE_MAX_STORE)

    def set_keep(self, roots, btf_path: str = BTF_PATH) -> bool:
        """Las raíces de las versiones de recuperación: exactamente [(inodo, dispositivo, subvolumen de btrfs o 0)] (root_key).
        Con la primera de btrfs se pone también keepguard.LAZY. False sin el mapa."""
        from arx.modules import keepguard
        if "keep" not in self.fds:
            return False
        self._set_exactly("keep", keepguard.wanted(roots), SEC_MAP_SPECS["keep"][2])
        link = f"l_{keepguard.LAZY}"
        if link not in self.fds and _fits(keepguard.LAZY, self.fds):
            if self.path:
                self.mend((link,), btf_path)
            else:                                  # sin bpffs, vive con el gate
                off = sec_offsets(kernel_btf(btf_path))
                hook, _link, build, kname = next(p for p in SEC_PROGRAMS if p[1] == link)
                if off is not None and off.get(hook) is not None:
                    pfd, _log = prog_load(build(off, self.fds), off[hook], kname)
                    self.fds["p_" + hook] = pfd
                    self.fds[link] = attach(pfd)
        return True

    @staticmethod
    def name_key(dir_ino: int, kdev: int, name: str | bytes) -> bytes:
        """{dir_ino u64, kdev u32, pad u32, name[TREE_NAME_MAX]}: el nombre en un directorio (allow). El programa lee
        como mucho TREE_NAME_MAX - 1 bytes de un nombre: uno de ese largo podría ser otro más largo, y no se autoriza."""
        raw = os.fsencode(name) if isinstance(name, str) else bytes(name)   # un nombre de fichero: sus bytes
        if len(raw) >= TREE_NAME_MAX - 1:
            raise ValueError("name too long")
        return struct.pack("<QII", int(dir_ino), int(kdev) & 0xFFFFFFFF, 0) + raw.ljust(TREE_NAME_MAX, b"\0")

    def _set_exactly(self, name: str, want: dict, cap: int) -> bool:
        fd = self.fds.get(name)
        if fd is None:
            return False
        if len(want) > cap:
            raise OSError(errno.ENOSPC, f"{name}: at most {cap}")
        ks, vs = SEC_MAP_SPECS[name][0], SEC_MAP_SPECS[name][1]
        have = map_items(fd, ks, vs, cap)
        extra = [k for k in have if k not in want]
        # primero lo nuevo, después se quita lo de más. Si no caben las dos cosas, antes se quita solo lo de más que
        # estorba: lo que está en los dos no deja de estar en ningún momento
        room = max(0, len(have) + sum(1 for k in want if k not in have) - cap)
        for k in extra[:room]:
            map_delete(fd, k)
        for k, v in want.items():
            if have.get(k) != v:
                map_update(fd, k, v)
        for k in extra[room:]:
            map_delete(fd, k)
        return True

    def set_tx(self, procs) -> bool:
        """La transacción verificada del gestor de paquetes: exactamente esos procesos ((tgid, comienzo en ticks)) y, con
        ellos, sus descendientes (los programas suben por real_parent hasta TREE_TX_DEPTH)."""
        return self._set_exactly("tx", {who_key(pid, 0, ticks): struct.pack("<I", 1) for pid, ticks in procs}, TREE_MAX_TX)

    def set_code(self, entries) -> bool:
        """`code`: exactamente {file_key: CODE_ANY | CODE_OWN} (tree_code_program). Si no caben, no cambia nada y lanza
        ENOSPC."""
        return self._set_exactly("code", {k: struct.pack("<I", int(v)) for k, v in dict(entries).items()}, TREE_MAX_CODE)

    def add_code(self, key: bytes, kind: int) -> bool:
        """Uno más en `code`, sin tocar los demás (el temporal que el gate está a punto de comprobar)."""
        fd = self.fds.get("code")
        if fd is None:
            return False
        map_update(fd, key, struct.pack("<I", int(kind)))
        return True

    @staticmethod
    def allow_key(tgid: int, start: int, dir_ino: int, kdev: int, name: str | bytes, op: int = ALLOW_REMOVE) -> bytes:
        return who_key(tgid, op, start) + SecretGuard.name_key(dir_ino, kdev, name)

    def allow_once(self, tgid: int, start: int, dir_ino: int, kdev: int, name: str | bytes, until_ns: int,
                   src_ino: int | None = None) -> bool:
        """Una autorización de una sola vez (el programa la gasta al usarla) para que ese proceso quite ese nombre de ese
        directorio antes de `until_ns` (ktime), o con `src_ino` para que le ponga encima el fichero de ese inodo: la orden
        que el gate no puede hacer por ella (ProtectSystem)."""
        fd = self.fds.get("allow")
        if fd is None:
            return False
        op = ALLOW_REMOVE if src_ino is None else ALLOW_REPLACE
        map_update(fd, self.allow_key(tgid, start, dir_ino, kdev, name, op), struct.pack("<QQ", int(until_ns), int(src_ino or 0)))
        return True

    def allow_drop(self, tgid: int, start: int, dir_ino: int, kdev: int, name: str | bytes, op: int = ALLOW_REMOVE) -> None:
        fd = self.fds.get("allow")
        if fd is not None:
            try:
                map_delete(fd, self.allow_key(tgid, start, dir_ino, kdev, name, op))
            except OSError:
                pass

    def allow_expire(self, now_ns: int) -> int:
        """Las autorizaciones ya caducadas, fuera (cada vuelta del gate). Cuántas quitó."""
        fd = self.fds.get("allow")
        if fd is None:
            return 0
        gone = 0
        ks = SEC_MAP_SPECS["allow"][0]
        for k, v in map_items(fd, ks, SEC_MAP_SPECS["allow"][1], TREE_MAX_ALLOW).items():
            if struct.unpack("<Q", v[:8])[0] <= int(now_ns):
                try:
                    map_delete(fd, k)
                    gone += 1
                except OSError:
                    pass
        return gone

    def exit_ready(self) -> bool:
        """¿Admite este conjunto un valor de salida? Con su mapa y los programas que lo miran (l_claim, l_map) y el que
        apunta a los que mueren (l_free); un conjunto de antes o un núcleo sin alguno, no."""
        return "exit" in self.fds and getattr(self, "schema", SET_SCHEMA) >= EXIT_SCHEMA and \
            all(link in self.fds for link in ("l_claim", "l_free", "l_map"))

    def exit_values(self) -> set[bytes]:
        """Los valores de salida que admite ahora."""
        fd = self.fds.get("exit")
        return set() if fd is None else {k[4:] for k in map_items(fd, *SEC_MAP_SPECS["exit"][:3])
                                         if k[:4] == struct.pack("<I", EXIT_VALUE)}

    def exit_put(self, values) -> None:
        """Exactamente esos (dos como mucho: el que hay y el que lo sustituye): primero los nuevos, después fuera los demás."""
        want = [bytes(v) for v in values]
        if len(want) > 2 or any(len(v) != EXIT_LEN or not any(v) for v in want):
            raise ValueError("exit values")
        have = self.exit_values()
        for v in want:
            if v not in have:
                map_update(self.fds["exit"], exit_key(EXIT_VALUE, v), b"\0" * 16)
        for v in have - set(want):
            map_delete(self.fds["exit"], exit_key(EXIT_VALUE, v))

    def _exit_guards(self, entries, prune: bool) -> None:
        """Los guardianes registrados, en `exit`: con uno vivo no se admite el valor. Los que llegan se apuntan antes de
        registrarlos y los que se van se quitan después (`prune`). Con los mismos que ya constan en ese mapa, nada."""
        fd = self.fds.get("exit")
        if fd is None:
            return
        guards = sorted(e for e in entries if e[1] == ROLE_GUARD)
        now = (self.ids.get("exit"), guards)
        if self.__dict__.get("_exit_noted") == now:
            return
        self.__dict__["_exit_noted"] = None
        want = {exit_key(EXIT_GUARD, n): who_key(*e) for n, e in enumerate(guards[:EXIT_GUARDS])}
        for k, v in want.items():
            map_update(fd, k, v)
        if len(guards) > EXIT_GUARDS:          # no caben: sin valor no hay quien lo presente
            self.exit_put(())
        if prune:
            left = [k for k in map_items(fd, *SEC_MAP_SPECS["exit"][:3])
                    if k[:4] == struct.pack("<I", EXIT_GUARD) and k not in want and not map_delete(fd, k)]
            if not left and len(guards) <= EXIT_GUARDS and now[0] is not None:
                self.__dict__["_exit_noted"] = now

    @classmethod
    def claim(cls, path: str, value: bytes, following: bytes, me: tuple[int, int],
              btf_path: str = BTF_PATH) -> tuple[int, "SecretGuard | None"]:
        """Presenta el valor de salida del conjunto `path` y, si el núcleo lo admite, registra a `me` (tgid, comienzo en
        ticks) como su gate. (errno, conjunto): EXIT_DONE con el conjunto adoptado; con otro, None. EXIT_DONE y None: lo
        admitió, pero algo falló al adoptarlo y `me` ya no consta (unclaim, withdraw). Lo que lanza un OSError es anterior a
        presentarlo."""
        fd = obj_get(os.path.join(path, "who"), BPF_F_RDONLY)
        try:
            code = exit_claim(map_info(fd)["id"], value, following)
        finally:
            os.close(fd)
        if code != EXIT_DONE:
            return code, None
        g = None
        try:
            g = cls._claimed(path, btf_path)
            g.set_who({(me[0], ROLE_GATE, me[1])})
            map_delete(g.fds["exit"], exit_key(EXIT_CLAIMED))
            return code, g
        except BaseException as e:
            from arx.modules import vitals
            try:
                g.withdraw(me) if g is not None else cls.unclaim(path)
            except OSError as again:
                vitals.counted("bpflsm.SecretGuard.claim", again)
            finally:
                if g is not None:
                    g.close()
            if not isinstance(e, OSError):
                raise
            vitals.counted("bpflsm.SecretGuard.claim", e)
            return code, None

    @classmethod
    def _claimed(cls, path: str, btf_path: str) -> "SecretGuard":
        """El conjunto que acaba de admitir a este proceso, con los ids de sus mapas leídos de él."""
        ids = {}
        for name in SEC_MAPS + SEC_OPTIONAL:
            try:
                fd = obj_get(os.path.join(path, name))
            except OSError as e:
                if name in SEC_OPTIONAL and e.errno == errno.ENOENT:
                    continue
                raise
            try:
                ids[name] = map_info(fd)["id"]
            finally:
                os.close(fd)
        return cls.adopt(path, ids, btf_path)

    @staticmethod
    def unclaim(path: str) -> None:
        """Quien fue admitido y no llegó a registrarse deja de constar en `exit`."""
        fd = obj_get(os.path.join(path, "exit"))
        try:
            map_delete(fd, exit_key(EXIT_CLAIMED))
        finally:
            os.close(fd)

    def withdraw(self, me: tuple[int, int]) -> None:
        """El gate `me` = (tgid, comienzo), admitido con el valor de salida, se retira sin haberlo tomado: fuera de `who`, de
        `lead` y de `exit`. El conjunto sigue ocupado y con lo que guarda: el valor siguiente lo abre. Lanza si sigue en `who`."""
        mine = who_key(me[0], ROLE_GATE, me[1])
        map_delete(self.fds["who"], mine)
        if "exit" in self.fds:
            map_delete(self.fds["exit"], exit_key(EXIT_CLAIMED))
        self.who = {struct.unpack("<IIQ", k) for k in map_items(self.fds["who"], 16, 4, MAX_WHO, whole=True)}
        self.set_lead()
        if struct.unpack("<IIQ", mine) in self.who:
            raise OSError(errno.EIO, "the gate is still registered in the set")

    def half_put(self, until: float, value: bytes) -> bool:
        """El valor de las dos mitades del TPM, para el gate siguiente de este arranque, hasta `until` (CLOCK_BOOTTIME).
        Solo el gate, el guardián y el relevo registrados tienen un descriptor de `half` (IDS_ANY_FD). False sin él."""
        fd = self.fds.get("half")
        if fd is None or len(value) != HALF_VALUE - 8:
            return False
        map_update(fd, struct.pack("<I", 0), struct.pack("<d", float(until)) + bytes(value))
        return True

    def half_take(self) -> tuple[float, bytes] | None:
        """Lo que dejó el gate anterior en `half` (hasta, valor), y el mapa a ceros. None si no había nada."""
        fd = self.fds.get("half")
        if fd is None:
            return None
        return half_take_fd(fd)

    def not_gone(self, key: bytes) -> None:
        """P2 (rev-pinancla): el registrado que sigue vivo quita su clave de `gone` (la que una tarea copiada de él dejó al
        liberarse en un núcleo que no la distinga): `lead` vuelve a contar con él."""
        fd = self.fds.get("gone")
        if fd is None:
            return
        try:
            map_delete(fd, key)
        except OSError:
            pass

    def _own_lead(self) -> bytes | None:
        """La clave de este proceso como gate registrado, si lo está."""
        mine = [e for e in self.who if e[0] == os.getpid() and e[1] == ROLE_GATE]
        return who_key(*max(mine)) if mine else None

    def take_lead(self) -> None:
        """El gate que adopta el conjunto, en `lead` nada más registrarlo quien se lo pasa: hasta entonces los programas de
        los árboles siguen contando con el anterior, que ya no vive, y no miran las autorizaciones que dé este. Quien lo
        adopta sin ser el gate no lo toca. Si falla, lo pone la vuelta (set_who)."""
        key = self._own_lead()
        if key is None or "lead" not in self.fds:
            return
        try:
            map_update(self.fds["lead"], struct.pack("<I", LEAD_GATE), key)
        except OSError:
            pass

    def leads(self) -> bool:
        """¿Cuentan los programas con este proceso como gate? Lo que diga `lead`; un conjunto de antes, sin él, sí."""
        if "lead" not in self.fds:
            return True
        key = self._own_lead()
        try:
            return key is not None and \
                _elem(BPF_MAP_LOOKUP_ELEM, self.fds["lead"], struct.pack("<I", LEAD_GATE), b"\0" * 16) == key
        except OSError:
            return False

    def set_lead(self) -> None:
        """pinroot: `lead` con lo que hay en `who` del gate y del relevo (o vacío): lo que mira sec_name_program para
        saber si viven. Y fuera de `gone` lo de quien ya no está registrado (no se acumula)."""
        if "lead" not in self.fds:
            return
        for slot, role in ((LEAD_GATE, ROLE_GATE), (LEAD_RELAY, ROLE_RELAY)):
            e = next((e for e in sorted(self.who) if e[1] == role), None)
            if e is None:
                map_delete(self.fds["lead"], struct.pack("<I", slot))
            else:
                map_update(self.fds["lead"], struct.pack("<I", slot), who_key(*e))
        if "gone" in self.fds:
            keep = {who_key(*e) for e in self.who}
            for k in list(map_items(self.fds["gone"], 16, 8, MAX_GONE)):
                if k not in keep:
                    map_delete(self.fds["gone"], k)

    def expected_tags(self, off: dict) -> dict:
        """{enlace: {tag: («ok» u «old», ids de sus mapas en orden, attach_btf_id)}}: los programas de Arx de esta
        versión para cada gancho (y los de versiones anteriores, old_builds), cargados con los mapas de este conjunto
        para leer su tag, qué mapas usan, en el orden en que los nombran (el del núcleo: la primera aparición), y el
        gancho que dice el núcleo (0 si no lo da). No se enganchan. Los de versiones anteriores, de bpflsm_hist."""
        out: dict[str, dict[bytes, str]] = {}
        for hook, link, build, kname in SEC_PROGRAMS:
            for kind, load in _known_programs(link, build, off, off.get(hook), kname, self.fds):
                try:
                    pfd, _log = load()
                except (BpfError, KeyError):     # KeyError: un conjunto de antes, sin los mapas de pinroot
                    continue
                try:
                    pinfo = obj_info(pfd, PROG_INFO_SIZE)
                    out.setdefault(link, {}).setdefault(prog_tag(pinfo), (kind, tuple(prog_map_ids(pfd)),
                                                                          prog_attach_btf_id(pinfo)))
                except OSError:
                    pass
                finally:
                    os.close(pfd)
        return out

    def hold_links(self, off: dict | None) -> dict:
        """Los enlaces fijados del conjunto, sujetos también por este proceso (como los sujeta quien lo crea): solo un
        enlace de LSM en su gancho cuyo programa es uno de Arx: su tag (lo calcula el núcleo de las instrucciones) y
        los mapas que usa, exactamente los que usa el de Arx con los mapas de este conjunto y en el mismo orden (dos
        mapas de la misma forma, uno en el sitio del otro, no valen). {enlace: por qué no} de los que no: «missing» (no está),
        «foreign» (lo fijado no es eso) u «old» (de una versión anterior: se sujeta igual y recibe el de esta, mend).
        Sin `off` (sin BTF) no se puede comprobar: no se sujeta nada. Un gancho opcional que este núcleo no admite no
        cuenta (el conjunto va sin él, como al crearlo). En un conjunto de esquema anterior, un opcional que falte es de
        la versión que lo creó («old»; upgrade_programs los pone todos); un programa que no es de esta versión ni de una
        anterior (bpflsm_hist), ajeno."""
        out: dict[str, str] = {}
        if not self.path or off is None:
            return out
        tags = self.expected_tags(off)
        old_schema = getattr(self, "schema", SET_SCHEMA) < SET_SCHEMA
        for hook, link, _build, _kname in SEC_PROGRAMS:
            if link in self.fds or (hook in SEC_OPTIONAL_HOOKS and link not in tags):
                continue
            try:
                lfd = obj_get(os.path.join(self.path, link))
            except OSError:
                if hook in KEEP_HOOKS and not old_schema and not _fits(hook, self.fds):
                    continue          # el conjunto va sin él a propósito
                out[link] = "old" if old_schema and hook in SEC_OPTIONAL_HOOKS else "missing"
                continue
            pfd = kind = None
            try:
                pfd, linfo, pinfo = link_program(lfd)
                want = tags.get(link, {}).get(prog_tag(pinfo))
                ref = (want or next(iter(tags.get(link, {}).values()), None) or (None, None, None))[2]
                if want is not None and link_hook_ok(linfo, pinfo, off.get(hook) or 0, ref) and \
                        tuple(prog_map_ids(pfd)) == want[1]:
                    kind = want[0]
            except OSError:
                pass
            if kind is not None:
                self.fds[link], self.fds["p_" + link[2:]] = lfd, pfd
                if kind == "old":
                    out[link] = "old"
                continue
            for fd in (lfd, pfd):
                if fd is not None:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
            out[link] = "foreign"
        return out

    def mend(self, links, btf_path: str = BTF_PATH) -> None:
        """El gate registrado pone el programa de ahora en esos enlaces fijados (los de `hold_links` que no lo llevan):
        primero se enganchan todos (mientras conviven, niegan los dos), después cada uno se fija con un nombre temporal y
        se renombra encima del que había, que se suelta. Si algo falla, lo nuevo se suelta y lanza (se reintenta)."""
        want = sorted((p for p in SEC_PROGRAMS if p[1] in set(links)), key=_prog_first)
        if not want or not self.path:
            return
        off = sec_offsets(kernel_btf(btf_path))
        if off is None:
            raise BpfError(0, tr("this kernel's BTF lacks what self-protection needs"))
        new: dict[str, tuple[int, int]] = {}
        skipped = []
        from arx.modules import sysctlguard
        learn = want[0][1] == "l_prog" and sysctlguard.expect(self.fds)       # como en create
        try:
            for hook, link, build, kname in want:
                if learn and link != "l_prog":
                    learn = False
                    sysctlguard.prime({**self.fds, "l_prog": new["l_prog"][1]} if "l_prog" in new else self.fds)
                if off.get(hook) is None and hook in SEC_OPTIONAL_HOOKS or not _fits(hook, self.fds):
                    skipped.append(link)      # este núcleo no lo tiene: el conjunto sigue sin él, como al crearlo
                    continue
                try:
                    pfd, _log = prog_load(build(off, self.fds), off[hook], kname)
                except BpfError:
                    if hook in SEC_OPTIONAL_HOOKS:
                        skipped.append(link)
                        continue
                    raise
                try:
                    new[link] = (pfd, attach(pfd))
                except BaseException:
                    os.close(pfd)
                    raise
            if learn:                            # solo se ponía ese
                learn = False
                sysctlguard.prime({**self.fds, "l_prog": new["l_prog"][1]} if "l_prog" in new else self.fds)
            for link, (_pfd, lfd) in new.items():
                replace_pin(lfd, os.path.join(self.path, link))
        except BaseException:
            if learn:
                sysctlguard.prime({**self.fds, "l_prog": None})
            for pfd, lfd in new.values():
                for fd in (lfd, pfd):
                    try:
                        os.close(fd)
                    except OSError:
                        pass
            raise
        for link, (pfd, lfd) in new.items():
            for key, fd in ((link, lfd), ("p_" + link[2:], pfd)):
                old = self.fds.get(key)
                if old is not None:
                    try:
                        os.close(old)
                    except OSError:
                        pass
                self.fds[key] = fd
        for link in list(new) + skipped:
            getattr(self, "unheld", {}).pop(link, None)

    def guard_ids(self, ids: dict) -> None:
        """0.1.2 (gatepin): mapas de fuera del conjunto fijados en él (los del gate): solo el registrado los pide para
        escribir (sec_map_program mira «ids»). Si uno no entra, se deshace lo que entró y lanza."""
        done = []
        try:
            for name, mid in ids.items():
                value = IDS_ANY_FD if name in GATE_DENIED else 1
                map_update(self.fds["ids"], struct.pack("<I", int(mid)), struct.pack("<I", value))
                done.append(name)
                self.ids[name] = int(mid)
        except BaseException:
            for name in done:
                map_delete(self.fds["ids"], struct.pack("<I", int(ids[name])))
                self.ids.pop(name, None)
            raise

    def forget_ids(self, names) -> None:
        """Fuera de «ids» esos mapas, si ningún otro nombre los tiene."""
        for name in names:
            mid = self.ids.pop(name, None)
            if mid is not None and mid not in self.ids.values():
                map_delete(self.fds["ids"], struct.pack("<I", int(mid)))

    def keep_pinned(self, name: str, mid: int, dev: int, ino: int) -> None:
        """Un mapa de Arx fijado fuera del conjunto, que dura más que un gate (KEPT_IDS): solo el registrado lo pide para
        escribir (su id, en «ids») y solo el gate quita su nombre (su inodo, en `pins`). Lo de uno anterior, fuera."""
        old = self.__dict__.setdefault("kept", {}).get(name)
        key = file_key(kernel_dev(dev), ino)
        map_update(self.fds["pins"], key, struct.pack("<I", 1))
        self.guard_ids({name: mid})
        self.kept[name] = (int(mid), key)
        if old is not None and old[0] != int(mid):
            map_delete(self.fds["ids"], struct.pack("<I", old[0]))
        if old is not None and old[1] != key:
            map_delete(self.fds["pins"], old[1])

    def _note_custody(self) -> None:
        """Los mapas de custodia fijados en el conjunto que este gate aún no ha recogido también son suyos."""
        try:
            path = getattr(self, "path", None)
            names = [n for n in os.listdir(path) if n.startswith(CUSTODY_MAPS)] if path else []
            for n in names:
                if n not in self.ids:
                    fd = obj_get(os.path.join(path, n))
                    try:
                        self.guard_ids({n: map_info(fd)["id"]})
                    finally:
                        os.close(fd)
        except OSError as e:
            from arx.modules import vitals
            vitals.swallowed("bpflsm.SecretGuard._note_custody", e)

    def prune_ids(self, keep=()) -> int:
        """Revisión de gatepin (G2): fuera de «ids» todo lo que no es del conjunto ni está en `keep` (lo del backend
        de ahora): los de backends anteriores, de este gate o de otro, no se acumulan hasta llenarlo. Cuántos quitó."""
        self._note_custody()
        own = {int(v) for k, v in list(self.ids.items()) if _kept_id(k)}
        want = own | {int(x) for x in keep}
        gone = 0
        for k in list(map_items(self.fds["ids"], 4, 4, MAX_IDS)):
            mid = struct.unpack("<I", k)[0]
            if mid not in want:
                map_delete(self.fds["ids"], k)
                gone += 1
        for name in [n for n, v in list(self.ids.items()) if not _kept_id(n) and
                     int(v) not in want]:
            self.ids.pop(name, None)
        return gone

    def set_who(self, entries) -> None:
        """Exactamente esos registrados: {(tgid, rol, comienzo en ticks)}."""
        want = {(int(a), int(b), int(c)) for a, b, c in list(entries)[:MAX_WHO]}
        self._exit_guards(self.who | want, prune=False)
        for e in self.who - want:
            map_delete(self.fds["who"], who_key(*e))
        for e in want - self.who:
            map_update(self.fds["who"], who_key(*e), struct.pack("<I", 1))
        self.who = want
        self.set_lead()
        self._exit_guards(want, prune=True)

    def _norm(self, files) -> set:
        gen = getattr(self, "schema", SET_SCHEMA) >= GEN_SCHEMA   # G1: los programas viejos solo buscan sin generación
        return {(int(f[0]), int(f[1]), int(f[2]) if gen and len(f) > 2 else 0) for f in list(files) if f[1]}

    def _guard_lock(self):
        lock = self.__dict__.get("_files_lock")
        if lock is None:
            lock = self.__dict__.setdefault("_files_lock", threading.RLock())
        return lock

    def _apply(self, want: set) -> None:
        """El mapa «files», exactamente `want` (ya con lo retenido). Si no cabe, no cambia nada y lanza ENOSPC."""
        if len(want) > getattr(self, "files_cap", MAX_SEC_FILES):
            raise OSError(errno.ENOSPC, f"the pinned set keeps at most {self.files_cap} files")
        for d, i, g in want - self.files:          # G2: primero lo nuevo, después se quita lo viejo
            map_update(self.fds["files"], file_key(d, i, g), struct.pack("<I", 1))
        for d, i, g in self.files - want:
            map_delete(self.fds["files"], file_key(d, i, g))
        self.files = want
        if self.on_files is not None:
            self.on_files()

    def _held(self) -> dict:
        """{clave: [dueño, (dispositivo, inodo) de su stat, ya en su ruta]}. Ni el tiempo ni que el fichero se quede sin
        nombre la sueltan (mientras el gate lo tiene abierto, el conjunto lo guarda): su dueño la suelta si no llegó a su
        ruta (release_file), o la asienta (settle_file) y la suelta el primer repaso que la ve en su ruta."""
        return self.__dict__.setdefault("held", {})

    def generation(self) -> int:
        """Cuántas veces entró algo en «files» (retenido, añadido, asentado) o salió por su dueño: quien calcula su lista
        por ruta, fuera de este cerrojo, la lee ANTES y se la pasa a set_files."""
        with self._guard_lock():
            return int(self.__dict__.get("files_gen", 0))

    def _bump(self) -> None:
        self.__dict__["files_gen"] = int(self.__dict__.get("files_gen", 0)) + 1

    def set_files(self, files, gen: int | None = None) -> bool:
        """Esos ficheros: {(dispositivo del núcleo, inodo[, generación])} (sin generación, 0), más los que se están
        escribiendo aparte (hold_file), que siguen hasta que su dueño los suelte o, ya asentados, hasta que esta lista
        los incluya (vistos en su ruta). `gen`, la de generation() leída antes de calcular la lista: si desde entonces
        entró o salió algo, la lista puede no verlo y aquí solo se añade (nada sale) y se devuelve False (que se calcule
        otra vez ya). Si no caben en el conjunto, no cambia nada y lanza (OSError ENOSPC): nunca se suelta uno para hacer
        sitio a otro. True si quedaron exactamente esos (y lo retenido)."""
        with self._guard_lock():
            asked = self._norm(files)
            held = self._held()
            if gen is not None and int(gen) != int(self.__dict__.get("files_gen", 0)):
                self._apply(self.files | asked | set(held))
                return False
            self._apply(asked | set(held))
            for key in [k for k in asked if k in held and held[k][2]]:
                held.pop(key, None)     # asentado y visto en su ruta: desde ahora lo guarda quien lo pide
            return True

    def add_file(self, kdev: int, ino: int, gen: int = 0) -> None:
        """Uno más; lo retenido por otros sigue retenido."""
        with self._guard_lock():
            self._apply(self.files | self._norm([(kdev, ino, gen)]))
            self._bump()

    def hold_file(self, kdev: int, ino: int, gen: int = 0, owner: str = "", ident=None) -> None:
        """0.1.2 (gatesign): un fichero que se está escribiendo aparte (aún no en su ruta): se guarda ya y ningún
        set_files lo quita hasta que su dueño lo suelte (keyfiles: settle_file si llegó a su ruta, release_file si no).
        `ident`: su (dispositivo, inodo) del stat (holds). Las retenciones son de su dueño: las de otro no se tocan."""
        with self._guard_lock():
            key = next(iter(self._norm([(kdev, ino, gen)])))
            self._apply(self.files | {key})
            self._held()[key] = [owner, tuple(ident) if ident is not None else None, False]
            self._bump()

    def settle_file(self, kdev: int, ino: int, owner: str = "") -> None:
        """Lo retenido llegó a su ruta: queda marcado así y sigue retenido hasta que un repaso con la generación de
        ahora lo vea en su ruta (set_files); uno calculado antes no lo saca. Uno retenido por otro dueño, como está."""
        with self._guard_lock():
            held = self._held()
            for f in [f for f in held if (f[0], f[1]) == (int(kdev), int(ino))]:
                if held[f][0] == owner:
                    held[f][2] = True
            self._bump()

    def release_file(self, kdev: int, ino: int, owner: str = "") -> None:
        """Fuera del conjunto: uno sustituido o uno que no llegó a su sitio (con su descriptor ya cerrado: keyfiles).
        Uno retenido por otro dueño se queda."""
        with self._guard_lock():
            held = self._held()
            mine = {f for f in self.files if (f[0], f[1]) == (int(kdev), int(ino))}
            if any(held.get(f, (owner,))[0] != owner for f in mine):
                return
            for f in mine:
                held.pop(f, None)
            self._apply(self.files - mine)
            self._bump()

    def carry_held(self, other) -> None:
        """pinroot: lo que otro conjunto de este gate retiene (el de antes, al volver a fijarlo), retenido aquí igual: con
        su dueño, su identidad y si ya se asentó. Solo su dueño lo suelta después (keyfiles)."""
        src = dict(getattr(other, "__dict__", {}).get("held") or {})
        if not src:
            return
        with self._guard_lock():
            self._apply(self.files | set(src))
            held = self._held()
            for key, meta in src.items():
                held[key] = list(meta)
            self._bump()

    def holds(self, dev: int, ino: int) -> bool:
        """¿Retiene este proceso ese fichero (dispositivo e inodo de su stat)?"""
        with self._guard_lock():
            return any(v[1] == (int(dev), int(ino)) for v in self._held().values())

    def lists(self, kdev: int, ino: int) -> bool:
        return any((d, i) == (int(kdev), int(ino)) for d, i, _g in self.files)

    def episode_put(self, kind: int, eid: int, since: float = 0.0, sha: str | None = None) -> bool:
        """tmpleak5: anota un episodio (abierto, o de otro conjunto ya visto). False sin el mapa (un conjunto de antes)."""
        fd = self.fds.get("episode")
        if fd is None:
            return False
        map_update(fd, episode_key(kind, eid), episode_value(since, sha))
        return True

    def anchor_put(self, kind: int, aux: int, aid: int, at: float, digest: bytes, only: bool = False,
                   new: bool = False) -> bool:
        """Anota un ancla en este conjunto; con `only`, quita antes las demás de ese tipo; con `new`, solo si no está (si
        está, se queda como estaba). False sin el mapa."""
        fd = self.fds.get("anchors")
        if fd is None:
            return False
        if only:
            for k in map_items(fd, 16, 40, SEC_MAP_SPECS["anchors"][2]):
                if struct.unpack("<IIQ", k)[0] == int(kind):
                    map_delete(fd, k)
        try:
            map_update(fd, anchor_key(kind, aux, aid), anchor_value(at, digest), *((BPF_NOEXIST,) if new else ()))
        except OSError as e:
            if not new or e.errno != errno.EEXIST:
                raise
        return True

    def anchor_drop(self, kind: int, aux: int, aid: int) -> None:
        fd = self.fds.get("anchors")
        if fd is not None:
            map_delete(fd, anchor_key(kind, aux, aid))

    def prog_put(self, kind: int, aux: int, aid: int, at: float, digest: bytes) -> bool:
        """Un ancla de programa (ANCHOR_PROG_*) en su mapa aparte; False sin él (un conjunto de antes)."""
        fd = self.fds.get("progs")
        if fd is None:
            return False
        map_update(fd, anchor_key(kind, aux, aid), anchor_value(at, digest))
        return True

    def prog_drop(self, kind: int, aux: int, aid: int) -> None:
        fd = self.fds.get("progs")
        if fd is not None:
            map_delete(fd, anchor_key(kind, aux, aid))

    def progs(self) -> dict:
        """Las anclas de programa de este conjunto: {(tipo, aux, id): (at, digest)}."""
        fd = self.fds.get("progs")
        if fd is None:
            return {}
        out = {}
        for k, v in map_items(fd, 16, 40, SEC_MAP_SPECS["progs"][2]).items():
            out[struct.unpack("<IIQ", k)] = (struct.unpack_from("<d", v)[0], bytes(v[8:40]))
        return out

    def anchors(self) -> dict:
        """Las de este conjunto: {(tipo, aux, id): (at, digest)}. OSError si no se pueden leer todas."""
        fd = self.fds.get("anchors")
        if fd is None:
            return {}
        out = {}
        for k, v in map_items(fd, 16, 40, SEC_MAP_SPECS["anchors"][2], whole=True).items():
            out[struct.unpack("<IIQ", k)] = (struct.unpack_from("<d", v)[0], bytes(v[8:40]))
        return out

    def killed_by(self, pid: int) -> dict | None:
        """La última señal que le llegó de fuera al gate `pid` de este conjunto (killed_note: "sig", "sender", "uid", "comm",
        "at", "by"), sin contar las inofensivas. None si no le llegó ninguna (una que manda el núcleo, como la falta de
        memoria, no se apunta), si no se sabe o si el conjunto es de antes de ese mapa."""
        fd = self.fds.get("killed")
        if fd is None:
            return None
        try:
            got = killed_note(_elem(BPF_MAP_LOOKUP_ELEM, fd, struct.pack("<I", 0), b"\0" * KILLED.size))
        except OSError:
            return None
        return got if got is not None and got["gate"] == pid else None

    def episode_drop(self, eid: int) -> None:
        fd = self.fds.get("episode")
        if fd is not None:
            map_delete(fd, episode_key(EPISODE_OPEN, eid))

    def episodes(self) -> dict:
        """Los de este conjunto: {(tipo, id): (desde, sha)}."""
        fd = self.fds.get("episode")
        if fd is None:
            return {}
        out = {}
        for k, v in map_items(fd, 16, 40, SEC_MAP_SPECS["episode"][2]).items():
            kind, _pad, eid = struct.unpack("<IIQ", k)
            out[(kind, eid)] = (struct.unpack_from("<d", v)[0], v[8:40].hex())
        return out

    def vacate(self, me: tuple[int, int, int]) -> bool:
        """Se va `me` por una salida aceptada: fuera su registro y, si no queda nadie, vacante. ¿Quedó vacante?
        Lo que queda se mira en el mapa, no en lo que este proceso recuerda: el guardián que se va a la vez (gate y
        guardián parados juntos con la ventana de una cuenta) ya quitó el suyo, y con lo recordado el conjunto
        quedaba ocupado sin nadie (lab de gatepin: el gate siguiente esperaba para siempre)."""
        self.set_who(self.who - {me})
        try:
            left = map_items(self.fds["who"], 16, 4, MAX_WHO)
        except OSError as e:
            from arx.modules import vitals
            vitals.counted("bpflsm.SecretGuard.vacate", e)
            left = self.who
        if left:
            return False
        make_vacant(self.fds["occupied"])
        return True

    def attempts(self) -> list[dict]:
        """Los intentos negados desde la última vez (también los de mientras el gate estaba parado)."""
        out, self.lost = drain_tries(self.fds["tries"], self.seen)
        return out

    def close(self) -> None:
        """Suelta los descriptores de este proceso. Lo fijado sigue (y con ello la protección)."""
        for fd in list(self.fds.values()) + ([self.dir_fd] if getattr(self, "dir_fd", None) is not None else []):
            try:
                os.close(fd)
            except OSError:
                pass
        self.fds, self.dir_fd = {}, None

    def unpin(self) -> None:
        """Quita el conjunto (la protección se va): solo con una salida que lo permite (tu cuenta, la protección
        apagada, quitar Arx con permiso). El núcleo solo lo deja al gate registrado."""
        if self.path:
            # vacante antes de quitar nada: parado a medias (el tope de una parada), lo que quede lo quita el gate
            # siguiente, en vez de esperar a que alguien se lo pase
            if (occ := (getattr(self, "fds", None) or {}).get("occupied")) is not None:
                make_vacant(occ)
            discard_set(self.path)
            self.path = None
        self.close()
