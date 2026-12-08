"""Arx · bpflsm — el bloqueo previo dentro del núcleo (W5, eBPF-LSM, EXPERIMENTAL, 0.1.0)

El gate de fanotify (gate.py) para ANTES de correr lo que un servicio intenta ejecutar desde un sitio escribible, pero
cada decisión pasa por un proceso: con su plazo de 100 ms y sus tres maneras de quedar abierto. Este backend toma la
regla principal (un SERVICIO vigilado que ejecuta un fichero de un tmpfs: /dev/shm, /tmp en tmpfs, /run/user…) y la
decide el propio núcleo, en el gancho LSM `bprm_check_security`, sin ida y vuelta: nada espera a Arx.

Cómo, sin libbpf ni clang (solo ctypes):
  · BTF del núcleo (/sys/kernel/btf/vmlinux): un parser mínimo da el id del gancho y los desplazamientos de
    `linux_binprm.file`, `file.f_inode`, `inode.i_sb`, `inode.i_ino` y `super_block.s_magic` de ESTE núcleo;
  · el programa (~35 instrucciones, ensambladas aquí): si el fichero está en un tmpfs y el cgroup de quien ejecuta
    está en el mapa `protect`, cuenta en `denied` (por cgroup: veces e inodo) y devuelve -EPERM; si no, 0. El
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

import ctypes
import os
import platform
import struct

from arx.i18n import tr

LSM_LIST = "/sys/kernel/security/lsm"
BTF_PATH = "/sys/kernel/btf/vmlinux"
CGROUP_ROOT = "/sys/fs/cgroup"
HOOK = "bpf_lsm_bprm_check_security"
TMPFS_MAGIC = 0x01021994
EPERM = 1

# bpf(2)
SYS_BPF = {"x86_64": 321, "aarch64": 280, "arm64": 280, "riscv64": 280, "ppc64le": 361, "s390x": 351}
BPF_MAP_CREATE, BPF_MAP_LOOKUP_ELEM, BPF_MAP_UPDATE_ELEM, BPF_MAP_DELETE_ELEM, BPF_MAP_GET_NEXT_KEY = 0, 1, 2, 3, 4
BPF_PROG_LOAD, BPF_RAW_TRACEPOINT_OPEN = 5, 17
BPF_MAP_TYPE_HASH = 1
BPF_PROG_TYPE_LSM = 29
BPF_LSM_MAC = 27
BPF_ANY = 0
BPF_PSEUDO_MAP_FD = 1
HELPER_MAP_LOOKUP, HELPER_MAP_UPDATE, HELPER_CGROUP_ID, HELPER_ANCESTOR_CGROUP = 1, 2, 80, 123
UNIT_LEVELS = (2, 3)      # system.slice/x.service (nivel 2) o system.slice/y.slice/x.service (nivel 3)
MAX_PROTECT = 4096
MAX_DENIED = 4096
MAX_ZONES = 256
LOG_SIZE = 1 << 20


# ── BTF ──────────────────────────────────────────────────────────────────────
class BTF:
    """Lo justo de BTF: tipos por id, nombres, miembros de struct/union (también dentro de los anónimos) y funciones."""
    KIND_STRUCT, KIND_UNION, KIND_FUNC = 4, 5, 12
    _EXTRA = {1: lambda v: 4, 2: lambda v: 0, 3: lambda v: 12, 4: lambda v: 12 * v, 5: lambda v: 12 * v,
              6: lambda v: 8 * v, 7: lambda v: 0, 8: lambda v: 0, 9: lambda v: 0, 10: lambda v: 0, 11: lambda v: 0,
              12: lambda v: 0, 13: lambda v: 8 * v, 14: lambda v: 4, 15: lambda v: 12 * v, 16: lambda v: 0,
              17: lambda v: 4, 18: lambda v: 0, 19: lambda v: 12 * v}

    def __init__(self, data: bytes):
        if len(data) < 24:
            raise ValueError("not BTF")
        magic, _ver, _flags, hdr_len, type_off, type_len, str_off, str_len = struct.unpack_from("<HBBIIIII", data, 0)
        if magic != 0xEB9F:
            raise ValueError("not BTF")
        self.data = data
        start = hdr_len + type_off
        self.strs = data[hdr_len + str_off:hdr_len + str_off + str_len]
        self.types: list[tuple[int, int, int, int, int, int]] = [(0, 0, 0, 0, 0, 0)]
        pos, end = start, start + type_len
        while pos < end:
            name_off, info, size_type = struct.unpack_from("<III", data, pos)
            kind, vlen, kflag = (info >> 24) & 0x1F, info & 0xFFFF, (info >> 31) & 1
            extra = self._EXTRA.get(kind)
            if extra is None:
                raise ValueError(f"unknown BTF kind {kind}")
            self.types.append((name_off, kind, vlen, size_type, pos + 12, kflag))
            pos += 12 + extra(vlen)
        self._by_name: dict[tuple[int, str], int] = {}

    def name(self, off: int) -> str:
        end = self.strs.find(b"\0", off)
        return self.strs[off:end if end >= 0 else None].decode("ascii", "replace")

    def find(self, kind: int, name: str) -> int | None:
        if not self._by_name:
            for tid, (noff, k, _v, _s, _a, _f) in enumerate(self.types):
                if noff and k in (self.KIND_STRUCT, self.KIND_UNION, self.KIND_FUNC):
                    self._by_name.setdefault((k, self.name(noff)), tid)
        return self._by_name.get((kind, name))

    def member(self, struct_name: str, field: str) -> int | None:
        """Desplazamiento en BYTES de un campo de un struct (entra en los struct y union anónimos)."""
        tid = self.find(self.KIND_STRUCT, struct_name)
        return None if tid is None else self._member_in(tid, field, 0, 0)

    def _member_in(self, tid: int, field: str, base_bits: int, depth: int) -> int | None:
        if depth > 6:
            return None
        _n, kind, vlen, _s, at, kflag = self.types[tid]
        if kind not in (self.KIND_STRUCT, self.KIND_UNION):
            return None
        for i in range(vlen):
            m_name, m_type, m_off = struct.unpack_from("<III", self.data, at + 12 * i)
            bits = base_bits + ((m_off & 0xFFFFFF) if kflag else m_off)
            if m_name and self.name(m_name) == field:
                return bits // 8 if bits % 8 == 0 else None
            if not m_name:
                inner = self._resolve(m_type)
                got = self._member_in(inner, field, bits, depth + 1) if inner else None
                if got is not None:
                    return got
        return None

    def _resolve(self, tid: int) -> int | None:
        for _ in range(10):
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


def offsets(btf: BTF) -> dict | None:
    """Lo que el programa necesita de ESTE núcleo, o None si algo falta."""
    out = {"hook": btf.find(BTF.KIND_FUNC, HOOK),
           "file": btf.member("linux_binprm", "file"), "f_inode": btf.member("file", "f_inode"),
           "i_sb": btf.member("inode", "i_sb"), "i_ino": btf.member("inode", "i_ino"),
           "s_magic": btf.member("super_block", "s_magic"), "s_dev": btf.member("super_block", "s_dev")}
    return out if all(v is not None for v in out.values()) else None


# ── ensamblador (el subconjunto que usa el programa) ─────────────────────────
def insn(code: int, dst: int = 0, src: int = 0, off: int = 0, imm: int = 0) -> bytes:
    return struct.pack("<BBhi", code, (src << 4) | dst, off, imm)


def mov_imm(dst, imm):
    return insn(0xB7, dst, 0, 0, imm)


def mov_reg(dst, src):
    return insn(0xBF, dst, src)


def add_imm(dst, imm):
    return insn(0x07, dst, 0, 0, imm)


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


def call(helper):
    return insn(0x85, 0, 0, 0, helper)


def exit_():
    return insn(0x95)


def ld_map_fd(dst, fd):
    return insn(0x18, dst, BPF_PSEUDO_MAP_FD, 0, fd) + insn(0, 0, 0, 0, 0)


def assemble(parts: list) -> bytes:
    """Instrucciones (bytes), etiquetas (str) y saltos a etiqueta: ("ja", etq), ("jne_imm"|"jeq_imm", reg, imm, etq)."""
    labels, pos = {}, 0
    for part in parts:
        if isinstance(part, str):
            labels[part] = pos
        else:
            pos += 1 if isinstance(part, tuple) else len(part) // 8
    out, pos = bytearray(), 0
    for part in parts:
        if isinstance(part, str):
            continue
        if isinstance(part, tuple):
            rel = labels[part[-1]] - pos - 1
            code = {"ja": 0x05, "jne_imm": 0x55, "jeq_imm": 0x15}[part[0]]
            out += insn(code, 0, 0, rel) if part[0] == "ja" else insn(code, part[1], 0, rel, part[2])
            pos += 1
            continue
        out += part
        pos += len(part) // 8
    return bytes(out)


def program(off: dict, protect_fd: int, denied_fd: int, zones_fd: int) -> bytes:
    """El programa LSM. r6 = ctx; r7 = inodo; r8 = cgroup de la UNIDAD de quien ejecuta.

    Solo los tmpfs que vigila el gate (los de escritura para todos: su s_dev en el mapa `zones`): un memfd vive en el
    montaje interno de shmem (runc se re-ejecuta desde uno) y /run es de root; ni uno ni otro se tocan aquí.

    El cgroup que cuenta es el de la unidad (su ancestro de nivel 2, o 3 dentro de un slice), no el exacto del hilo:
    un servicio con subárbol delegado podía mover el hilo que ejecuta a un sub-cgroup (threaded, profundo o recién
    creado) que el mapa no tenía (revisión de seguridad de la fase 6). Moverse dentro de su subárbol no cambia el
    ancestro."""
    return assemble([
        mov_reg(6, 1),
        ldx_dw(2, 6, 0),                       # bprm (primer argumento del gancho)
        ldx_dw(2, 2, off["file"]),             # bprm->file
        ldx_dw(2, 2, off["f_inode"]),          # file->f_inode
        ldx_dw(7, 2, off["i_ino"]),            # inode->i_ino (para decir qué fichero)
        ldx_dw(2, 2, off["i_sb"]),             # inode->i_sb
        ldx_dw(3, 2, off["s_magic"]),          # sb->s_magic
        ("jne_imm", 3, TMPFS_MAGIC, "allow"),
        ldx_w(3, 2, off["s_dev"]),             # sb->s_dev (dev_t del núcleo)
        stx_w(10, 3, -32),
        ld_map_fd(1, zones_fd),
        mov_reg(2, 10), add_imm(2, -32),
        call(HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "allow"),            # un tmpfs que el gate no vigila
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
        ld_map_fd(1, denied_fd),
        mov_reg(2, 10), add_imm(2, -8),
        call(HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "new"),
        mov_imm(1, 1),
        atomic_add_dw(0, 1, 0),                # veces += 1
        stx_dw(0, 7, 8),                       # último inodo
        ("ja", "deny"),
        "new",
        st_dw(10, -24, 1),                     # {veces: 1, inodo}
        stx_dw(10, 7, -16),
        ld_map_fd(1, denied_fd),
        mov_reg(2, 10), add_imm(2, -8),
        mov_reg(3, 10), add_imm(3, -24),
        mov_imm(4, BPF_ANY),
        call(HELPER_MAP_UPDATE),
        "deny",
        mov_imm(0, -EPERM),
        exit_(),
        "allow",
        mov_imm(0, 0),
        exit_(),
    ])


# ── bpf(2) ───────────────────────────────────────────────────────────────────
class BpfError(OSError):
    pass


_libc = None


def _sys(cmd: int, attr: bytes) -> int:
    global _libc
    nr = SYS_BPF.get(platform.machine())
    if nr is None:
        raise BpfError(0, f"bpf(2) number unknown for {platform.machine()}")
    if _libc is None:
        _libc = ctypes.CDLL(None, use_errno=True)
        _libc.syscall.restype = ctypes.c_long
    buf = ctypes.create_string_buffer(attr, len(attr))
    r = _libc.syscall(ctypes.c_long(nr), ctypes.c_int(cmd), buf, ctypes.c_uint(len(attr)))
    if r < 0:
        e = ctypes.get_errno()
        raise BpfError(e, os.strerror(e))
    return int(r)


def _attr(fields: list[tuple[int, str, int]], size: int = 128) -> bytes:
    """Un bpf_attr: (desplazamiento, formato struct, valor)."""
    b = bytearray(size)
    for off, fmt, val in fields:
        struct.pack_into("<" + fmt, b, off, val)
    return bytes(b)


def map_create(key_size: int, value_size: int, max_entries: int, name: bytes) -> int:
    a = bytearray(_attr([(0, "I", BPF_MAP_TYPE_HASH), (4, "I", key_size), (8, "I", value_size),
                         (12, "I", max_entries)]))
    a[28:28 + 16] = name[:15].ljust(16, b"\0")
    return _sys(BPF_MAP_CREATE, bytes(a))


def _elem(cmd: int, fd: int, key: bytes, value: bytes | None = None, flags: int = 0) -> bytes | None:
    kbuf = ctypes.create_string_buffer(key, len(key))
    vbuf = ctypes.create_string_buffer(value, len(value)) if value is not None else ctypes.create_string_buffer(64)
    attr = _attr([(0, "I", fd), (8, "Q", ctypes.addressof(kbuf)), (16, "Q", ctypes.addressof(vbuf)),
                  (24, "Q", flags)])
    _sys(cmd, attr)
    return vbuf.raw


def map_update(fd: int, key: bytes, value: bytes) -> None:
    _elem(BPF_MAP_UPDATE_ELEM, fd, key, value, BPF_ANY)


def map_delete(fd: int, key: bytes) -> bool:
    try:
        _elem(BPF_MAP_DELETE_ELEM, fd, key)
        return True
    except BpfError:
        return False


def map_items(fd: int, key_size: int, value_size: int, limit: int = MAX_DENIED) -> dict[bytes, bytes]:
    out: dict[bytes, bytes] = {}
    key = None
    for _ in range(limit):
        cur = ctypes.create_string_buffer(key_size) if key is None else ctypes.create_string_buffer(key, key_size)
        nxt = ctypes.create_string_buffer(key_size)
        attr = _attr([(0, "I", fd), (8, "Q", 0 if key is None else ctypes.addressof(cur)),
                      (16, "Q", ctypes.addressof(nxt))])
        try:
            _sys(BPF_MAP_GET_NEXT_KEY, attr)
        except BpfError:
            break
        key = nxt.raw
        try:
            out[key] = _elem(BPF_MAP_LOOKUP_ELEM, fd, key, b"\0" * value_size)[:value_size]
        except BpfError:
            continue
    return out


def prog_load(insns: bytes, attach_btf_id: int) -> tuple[int, str]:
    """(fd, registro del verificador)."""
    ibuf = ctypes.create_string_buffer(insns, len(insns))
    lic = ctypes.create_string_buffer(b"Dual BSD/GPL")
    log = ctypes.create_string_buffer(LOG_SIZE)
    a = bytearray(_attr([(0, "I", BPF_PROG_TYPE_LSM), (4, "I", len(insns) // 8), (8, "Q", ctypes.addressof(ibuf)),
                         (16, "Q", ctypes.addressof(lic)), (24, "I", 1), (28, "I", LOG_SIZE),
                         (32, "Q", ctypes.addressof(log)), (68, "I", BPF_LSM_MAC), (108, "I", attach_btf_id)]))
    a[48:48 + 16] = b"arx_gate_tmpfs".ljust(16, b"\0")
    try:
        fd = _sys(BPF_PROG_LOAD, bytes(a))
    except BpfError as e:
        raise BpfError(e.errno, f"{e.strerror}: {log.value.decode('ascii', 'replace')[-2000:]}") from None
    return fd, log.value.decode("ascii", "replace")


def attach(prog_fd: int) -> int:
    """El enlace (un fd): mientras viva, el programa decide; al cerrarse, se suelta."""
    return _sys(BPF_RAW_TRACEPOINT_OPEN, _attr([(0, "Q", 0), (8, "I", prog_fd)]))


# ── estado del sistema ───────────────────────────────────────────────────────
def lsm_list(path: str | None = None) -> list[str]:
    try:
        with open(path or LSM_LIST) as f:
            return [x for x in f.read().strip().split(",") if x]
    except OSError:
        return []


def available() -> tuple[bool, str]:
    """(¿se puede?, por qué no / qué hay)."""
    if not os.path.exists(BTF_PATH):
        return False, tr("this kernel has no BTF ({p})", p=BTF_PATH)
    lsms = lsm_list()
    if "bpf" not in lsms:
        return False, tr("the bpf LSM is not active (now: {l}); add it at boot: lsm={l},bpf",
                         l=",".join(lsms) or "?")
    if platform.machine() not in SYS_BPF:
        return False, tr("unsupported architecture: {a}", a=platform.machine())
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        return False, tr("needs root")
    return True, ",".join(lsms)


def kernel_dev(st_dev: int) -> int:
    """st_dev (glibc) → dev_t del núcleo (MKDEV: mayor << 20 | menor), el que el programa lee de sb->s_dev."""
    return (os.major(st_dev) << 20) | os.minor(st_dev)


def cgroup_id(path: str) -> int | None:
    try:
        return os.stat(os.path.join(CGROUP_ROOT, path.strip("/"))).st_ino
    except OSError:
        return None


# ── el gestor (en arx-gate) ──────────────────────────────────────────────────
class Enforcer:
    """Carga el programa, mantiene el mapa de cgroups protegidos y lee las denegaciones."""

    def __init__(self, btf_path: str = BTF_PATH):
        with open(btf_path, "rb") as f:
            self.off = offsets(BTF(f.read()))
        if self.off is None:
            raise BpfError(0, tr("this kernel's BTF lacks what the program needs"))
        self.protect_fd = map_create(8, 4, MAX_PROTECT, b"arx_protect")
        self.denied_fd = map_create(8, 16, MAX_DENIED, b"arx_denied")
        self.zones_fd = map_create(4, 4, MAX_ZONES, b"arx_zones")
        try:
            self.prog_fd, self.log = prog_load(program(self.off, self.protect_fd, self.denied_fd, self.zones_fd),
                                               self.off["hook"])
            self.link_fd = attach(self.prog_fd)
        except BaseException:
            for fd in (self.protect_fd, self.denied_fd, self.zones_fd, getattr(self, "prog_fd", -1)):
                if fd >= 0:
                    os.close(fd)
            raise
        self.protected: dict[int, str] = {}       # cgroup id → unidad
        self.zones: set[int] = set()              # dev_t del núcleo de los tmpfs vigilados
        self.seen: dict[int, int] = {}            # cgroup id → veces ya contadas

    def set_zones(self, st_devs) -> None:
        """Los tmpfs que el gate vigila (su st_dev visto desde aquí, en orden de prioridad): al dev_t del núcleo."""
        want = {kernel_dev(d) for d in list(st_devs)[:MAX_ZONES]}
        for d in self.zones - want:
            map_delete(self.zones_fd, struct.pack("<I", d))
        for d in want - self.zones:
            map_update(self.zones_fd, struct.pack("<I", d), struct.pack("<I", 1))
        self.zones = want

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
        """Lo denegado desde la última vez: [{cgroup, unit, n, ino}]."""
        out = []
        for k, v in map_items(self.denied_fd, 8, 16).items():
            cg = struct.unpack("<Q", k)[0]
            n, ino = struct.unpack("<QQ", v)
            new = n - self.seen.get(cg, 0)
            if new > 0:
                self.seen[cg] = n
                out.append({"cgroup": cg, "unit": self.protected.get(cg), "n": new, "ino": ino})
        return out

    def close(self) -> None:
        """Suelta el enlace: el núcleo deja de preguntar al programa (todo abierto)."""
        for name in ("link_fd", "prog_fd", "protect_fd", "denied_fd", "zones_fd"):
            fd = getattr(self, name, -1)
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
                setattr(self, name, -1)
