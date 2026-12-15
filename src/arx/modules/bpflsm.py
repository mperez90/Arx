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
BPF_MAP_TYPE_ARRAY = 2
BPF_PROG_TYPE_LSM = 29
BPF_LSM_MAC = 27
BPF_ANY = 0
BPF_PSEUDO_MAP_FD = 1
HELPER_MAP_LOOKUP, HELPER_MAP_UPDATE, HELPER_CGROUP_ID, HELPER_ANCESTOR_CGROUP = 1, 2, 80, 123
HELPER_KTIME, HELPER_PID_TGID, HELPER_UID_GID, HELPER_COMM = 5, 14, 15, 16
HELPER_CURRENT_TASK_BTF = 158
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


def rsh_imm(dst, imm):
    return insn(0x77, dst, 0, 0, imm)


def and_imm(dst, imm):
    return insn(0x57, dst, 0, 0, imm)


def st_w(dst, off, imm):
    return insn(0x62, dst, 0, off, imm)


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
            code = {"ja": 0x05, "jne_imm": 0x55, "jeq_imm": 0x15, "jeq_reg": 0x1D, "jgt_reg": 0x2D,
                    "jne_reg": 0x5D, "jgt_imm": 0x25}[part[0]]
            if part[0] == "ja":
                out += insn(code, 0, 0, rel)
            elif part[0].endswith("_reg"):
                out += insn(code, part[1], part[2], rel)
            else:
                out += insn(code, part[1], 0, rel, part[2])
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


# rc12: cuántos objetos BPF (mapas, programas, enlaces) ha creado este proceso. Un número de descriptor reutilizado
# por otro objeto pasa por aquí: quien guarda ids por descriptor (modguard.protect_ids) sabe que debe releerlos.
created = [0]
_CREATES = (0, 5, 17)   # BPF_MAP_CREATE, BPF_PROG_LOAD, BPF_RAW_TRACEPOINT_OPEN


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
    if cmd in _CREATES:
        created[0] += 1
    return int(r)


def _attr(fields: list[tuple[int, str, int]], size: int = 128) -> bytes:
    """Un bpf_attr: (desplazamiento, formato struct, valor)."""
    b = bytearray(size)
    for off, fmt, val in fields:
        struct.pack_into("<" + fmt, b, off, val)
    return bytes(b)


def map_create(key_size: int, value_size: int, max_entries: int, name: bytes, kind: int = BPF_MAP_TYPE_HASH) -> int:
    a = bytearray(_attr([(0, "I", kind), (4, "I", key_size), (8, "I", value_size),
                         (12, "I", max_entries)]))
    a[28:28 + 16] = name[:15].ljust(16, b"\0")
    return _sys(BPF_MAP_CREATE, bytes(a))


def _elem(cmd: int, fd: int, key: bytes, value: bytes | None = None, flags: int = 0) -> bytes | None:
    """Una operación sobre un elemento. El núcleo exige a cero todo lo que va detrás del último campo de cada orden
    (CHECK_ATTR): en un borrado, el último es la clave. Con el puntero de valor puesto, BPF_MAP_DELETE_ELEM daba
    EINVAL y ningún borrado ocurría (rc10: el freno dejaba frenado hasta 15 min lo que Arx soltaba, y la
    autoprotección seguía protegiendo pids viejos)."""
    kbuf = ctypes.create_string_buffer(key, len(key))
    fields = [(0, "I", fd), (8, "Q", ctypes.addressof(kbuf))]
    vbuf = None
    if cmd != BPF_MAP_DELETE_ELEM:
        vbuf = ctypes.create_string_buffer(value, len(value)) if value is not None else ctypes.create_string_buffer(64)
        fields += [(16, "Q", ctypes.addressof(vbuf)), (24, "Q", flags)]
    _sys(cmd, _attr(fields))
    return vbuf.raw if vbuf is not None else None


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


def prog_load(insns: bytes, attach_btf_id: int, name: bytes = b"arx_gate_tmpfs") -> tuple[int, str]:
    """(fd, registro del verificador)."""
    ibuf = ctypes.create_string_buffer(insns, len(insns))
    lic = ctypes.create_string_buffer(b"Dual BSD/GPL")
    log = ctypes.create_string_buffer(LOG_SIZE)
    a = bytearray(_attr([(0, "I", BPF_PROG_TYPE_LSM), (4, "I", len(insns) // 8), (8, "Q", ctypes.addressof(ibuf)),
                         (16, "Q", ctypes.addressof(lic)), (24, "I", 1), (28, "I", LOG_SIZE),
                         (32, "Q", ctypes.addressof(log)), (68, "I", BPF_LSM_MAC), (108, "I", attach_btf_id)]))
    a[48:48 + 16] = name[:15].ljust(16, b"\0")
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
    lsms = lsm_list()
    if "bpf" not in lsms:
        return False, tr("the bpf LSM is not active (now: {l}); add it at boot, keeping the list: lsm={want}",
                         l=",".join(lsms) or "?", want=recommended_lsm(lsms))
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


# ── B4: autoprotección (nadie, ni root, mata ni traza a Arx sin la palabra) ──────────────────────────────────────
# Dos programas sobre los mismos mapas, en ganchos LSM:
#   · task_kill: una señal a un proceso de Arx (el guardián, rol 1; el gate, rol 2) desde cualquiera que no sea Arx se
#     niega, salvo: las inofensivas (0, SIGCHLD, SIGCONT, SIGURG, SIGWINCH), la ventana que abre tu palabra, y systemd
#     (pid 1) en lo que necesita: su SIGTERM (el guardián decide: apagado, actualización del paquete o tu palabra), todo
#     al gate (si se cuelga, debe poder matarlo: el gate falla abierto) y todo al guardián cuando el gate lo permite (un
#     apagado en curso, o un guardián colgado: el vigía de systemd tiene que poder reiniciarlo);
#   · ptrace_access_check: adjuntarse a Arx (ptrace, /proc/<pid>/mem, process_vm_writev) desde fuera de Arx se niega
#     siempre, salvo la ventana; leer (ps, ls -l /proc/<pid>/exe) no se toca.
# Cada negativa cuenta en `tries` (por quién la intentó): el gate lo lee y el guardián lo convierte en un aviso.
SELF_HOOKS = ("bpf_lsm_task_kill", "bpf_lsm_ptrace_access_check", "bpf_lsm_file_open")
# Lab B4 en Debian 13: `systemctl kill -s KILL arx` pasaba. systemd intenta el proceso principal (negado) y después
# escribe en `cgroup.kill` de la unidad: ese SIGKILL lo manda el núcleo y no pasa por task_kill. Lo mismo congelar con
# `cgroup.freeze`. El tercer programa (file_open) niega abrir para escribir esos dos ficheros de los cgroups de Arx (y de
# system.slice) a quien no es Arx, con las mismas reglas para systemd. `cgroup.procs` no: systemd escribe en él para
# arrancar la unidad (negarlo podía dejar a Arx sin volver tras un fallo) y sacar a Arx de su cgroup se escribe en el
# del destino.
CGROUP2_MAGIC = 0x63677270
FMODE_WRITE = 0x2
CG_FILES = ("cgroup.kill", "cgroup.freeze")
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
# Verificación N4: lo que lanzan el guardián y el gate se protege igual (nadie de fuera lo mata ni lo traza), pero
# como actor solo puede con otros hijos: un nft cambiado o un ld.so.preload no traza al gate ni le manda señales.
ROLE_CHILD = 4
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
    # revisión de L3 (R6): opcionales, para negar el TPM a quien no es Arx
    out["i_rdev"] = btf.member("inode", "i_rdev")
    out["real_parent"] = btf.member("task_struct", "real_parent")
    # tercera revisión (T1): el ejecutable de quien abre (task->mm->exe_file->f_inode, con i_sb->s_dev), para dejar
    # pasar lo que PID 1 lanza para usar el TPM (systemd-executor, systemd-cryptsetup, tpm2-abrmd…)
    out["mm"] = btf.member("task_struct", "mm")
    out["exe_file"] = btf.member("mm_struct", "exe_file")
    return out


def _self_tail(protect_fd: int, state_fd: int, tries_fd: int, pid1_rules: bool, sigterm_ok: bool = True,
               strict_slot: int | None = None) -> list:
    """Lo común tras saber que el destino (r8) es de Arx, con r7 = señal (o PTRACE_MARK) y el rol en [r10-8].
    `strict_slot`: con él, lo de fuera se anota igual pero solo se niega si en [r10+strict_slot] hay un 1 (T1: el
    TPM, por omisión, se avisa)."""
    out = [
        call(HELPER_PID_TGID),
        rsh_imm(0, 32),
        mov_reg(9, 0),                          # r9 = quién lo intenta (tgid)
        ("jeq_reg", 9, 8, "allow"),             # el propio proceso
        stx_w(10, 9, -12),
        ld_map_fd(1, protect_fd),
        mov_reg(2, 10), add_imm(2, -12),
        call(HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "outsider"),
        ldx_w(5, 0, 0),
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
        out += [("jne_imm", 9, 1, "record")]
        if sigterm_ok:
            out += [("jeq_imm", 7, SIGTERM, "allow")]
        out += [
            ldx_w(4, 10, -8),
            ("jeq_imm", 4, ROLE_GATE, "allow"),
            ("jne_imm", 3, 0, "allow"),
        ]
    # tries[quién] = {veces, señal, destino, uid/gid, comm[16]}: el nombre y la cuenta se toman aquí, en el núcleo (un
    # `kill` dura milisegundos: cuando el gate lo lee de /proc ya no está)
    out += [
        "record",
        ld_map_fd(1, tries_fd),
        mov_reg(2, 10), add_imm(2, -12),
        call(HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "new"),
        mov_reg(6, 0),                          # r6 (el ctx ya no hace falta) = el valor del mapa
        mov_imm(1, 1),
        atomic_add_dw(6, 1, 0),
        stx_dw(6, 7, 8),
        stx_dw(6, 8, 16),
        call(HELPER_UID_GID),
        stx_dw(6, 0, 24),
        mov_reg(1, 6), add_imm(1, 32),
        mov_imm(2, 16),
        call(HELPER_COMM),
        ("ja", "deny"),
        "new",
        st_dw(10, -88, 1),
        stx_dw(10, 7, -80),
        stx_dw(10, 8, -72),
        call(HELPER_UID_GID),
        stx_dw(10, 0, -64),
        mov_reg(1, 10), add_imm(1, -56),
        mov_imm(2, 16),
        call(HELPER_COMM),
        ld_map_fd(1, tries_fd),
        mov_reg(2, 10), add_imm(2, -12),
        mov_reg(3, 10), add_imm(3, -88),
        mov_imm(4, BPF_ANY),
        call(HELPER_MAP_UPDATE),
        "deny",
    ]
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
        *_self_tail(protect_fd, state_fd, tries_fd, pid1_rules=True, sigterm_ok=False),
    ])


def secret_program(off: dict, protect_fd: int, tries_fd: int, secrets_fd: int) -> bytes:
    """file_open (revisión de L3): abrir, para lo que sea, el fichero de los secretos TOTP del gate (su inodo y su
    dispositivo, en `secrets`) solo lo puede el gate. Ni root, ni el guardián, ni pid 1, ni con la ventana abierta:
    nadie más que el gate necesita leerlos. Lo negado se anota en `tries` (SECRET_MARK) para el aviso."""
    return assemble([
        mov_reg(6, 1),
        ldx_dw(1, 6, 0),                       # file
        ldx_dw(2, 1, off["f_inode"]),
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
        ("jeq_imm", 5, ROLE_GATE, "allow"),
        "record",
        mov_imm(7, SECRET_MARK),
        ld_map_fd(1, tries_fd),
        mov_reg(2, 10), add_imm(2, -12),
        call(HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "new"),
        mov_reg(6, 0),
        mov_imm(1, 1),
        atomic_add_dw(6, 1, 0),
        stx_dw(6, 7, 8),
        stx_dw(6, 8, 16),
        call(HELPER_UID_GID),
        stx_dw(6, 0, 24),
        mov_reg(1, 6), add_imm(1, 32),
        mov_imm(2, 16),
        call(HELPER_COMM),
        ("ja", "deny"),
        "new",
        st_dw(10, -88, 1),
        stx_dw(10, 7, -80),
        stx_dw(10, 8, -72),
        call(HELPER_UID_GID),
        stx_dw(10, 0, -64),
        mov_reg(1, 10), add_imm(1, -56),
        mov_imm(2, 16),
        call(HELPER_COMM),
        ld_map_fd(1, tries_fd),
        mov_reg(2, 10), add_imm(2, -12),
        mov_reg(3, 10), add_imm(3, -88),
        mov_imm(4, BPF_ANY),
        call(HELPER_MAP_UPDATE),
        "deny",
        mov_imm(0, -EPERM),
        exit_(),
        "allow",
        mov_imm(0, 0),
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
        ("jne_imm", 5, ROLE_CHILD, "allow"),   # el guardián o el gate
        "record",
        mov_imm(7, ARXFILE_MARK),
        ld_map_fd(1, tries_fd),
        mov_reg(2, 10), add_imm(2, -12),
        call(HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "new"),
        mov_reg(6, 0),
        mov_imm(1, 1),
        atomic_add_dw(6, 1, 0),
        stx_dw(6, 7, 8),
        stx_dw(6, 8, 16),
        call(HELPER_UID_GID),
        stx_dw(6, 0, 24),
        mov_reg(1, 6), add_imm(1, 32),
        mov_imm(2, 16),
        call(HELPER_COMM),
        ("ja", "deny"),
        "new",
        st_dw(10, -88, 1),
        stx_dw(10, 7, -80),
        stx_dw(10, 8, -72),
        call(HELPER_UID_GID),
        stx_dw(10, 0, -64),
        mov_reg(1, 10), add_imm(1, -56),
        mov_imm(2, 16),
        call(HELPER_COMM),
        ld_map_fd(1, tries_fd),
        mov_reg(2, 10), add_imm(2, -12),
        mov_reg(3, 10), add_imm(3, -88),
        mov_imm(4, BPF_ANY),
        call(HELPER_MAP_UPDATE),
        "deny",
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
        *_self_tail(protect_fd, state_fd, tries_fd, pid1_rules=True, sigterm_ok=False),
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
        st_w(10, -92, 0),
        ld_map_fd(1, exes_fd),
        mov_reg(2, 10), add_imm(2, -104),
        call(HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, fail),
    ]


def devfile_program(off: dict, protect_fd: int, state_fd: int, tries_fd: int, devs_fd: int,
                    exes_fd: int | None = None) -> bytes:
    """T1: pasan PID 1, lo de Arx y lo que PID 1 lanza con un ejecutable de la lista; también el hijo que ese lanza sin
    cambiar de ejecutable (systemd-executor abre LoadCredentialEncrypted en un hijo suyo, «(sd-mkdcreds)»)."""
    exe_check = exes_fd is not None and all(off.get(k) is not None for k in ("mm", "exe_file", "s_dev"))
    parts = [
        mov_reg(6, 1),
        ldx_dw(1, 6, 0),                       # file
        ldx_dw(2, 1, off["f_inode"]),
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
        *_self_tail(protect_fd, state_fd, tries_fd, pid1_rules=False, sigterm_ok=False, strict_slot=-40),
    ]
    return assemble(parts)


def kill_program(off: dict, protect_fd: int, state_fd: int, tries_fd: int) -> bytes:
    harmless = [("jeq_imm", 7, s, "allow") for s in HARMLESS_SIGNALS]
    return assemble([mov_reg(6, 1), ldx_dw(7, 6, 16), *harmless, *_target(off, protect_fd),
                     *_self_tail(protect_fd, state_fd, tries_fd, pid1_rules=True)])


def ptrace_program(off: dict, protect_fd: int, state_fd: int, tries_fd: int) -> bytes:
    return assemble([mov_reg(6, 1), ldx_dw(1, 6, 8), and_imm(1, PTRACE_MODE_ATTACH), ("jeq_imm", 1, 0, "allow"),
                     mov_imm(7, PTRACE_MARK), *_target(off, protect_fd),
                     *_self_tail(protect_fd, state_fd, tries_fd, pid1_rules=False)])


class SelfGuard:
    """Carga los dos programas (en arx-gate), mantiene quién es Arx, la ventana de la palabra y el permiso de systemd,
    y lee los intentos."""

    def __init__(self, btf_path: str = BTF_PATH):
        with open(btf_path, "rb") as f:
            self.off = self_offsets(BTF(f.read()))
        if self.off is None:
            raise BpfError(0, tr("this kernel's BTF lacks what self-protection needs"))
        self.fds: list[int] = []
        try:
            self.protect_fd = map_create(4, 4, MAX_SELF, b"arx_self")
            self.fds.append(self.protect_fd)
            self.state_fd = map_create(4, 16, 1, b"arx_self_state", BPF_MAP_TYPE_ARRAY)
            self.fds.append(self.state_fd)
            self.tries_fd = map_create(4, TRIES_VALUE, MAX_DENIED, b"arx_self_tries")
            self.fds.append(self.tries_fd)
            self.files_fd = map_create(8, 4, MAX_SELF, b"arx_self_cgf")
            self.fds.append(self.files_fd)
            self.secrets_fd = map_create(8, 4, MAX_SECRETS, b"arx_self_sec")
            self.fds.append(self.secrets_fd)
            self.arxfiles_fd = map_create(8, 4, MAX_SECRETS, b"arx_self_own")   # L3, M1
            self.fds.append(self.arxfiles_fd)
            for prog, hook, name in ((kill_program, "kill", b"arx_self_kill"),
                                     (ptrace_program, "ptrace", b"arx_self_trace"),
                                     (cgfile_program, "open", b"arx_self_cgf")):
                args = (self.off, self.protect_fd, self.state_fd, self.tries_fd) + \
                    ((self.files_fd,) if prog is cgfile_program else ())
                fd, _log = prog_load(prog(*args), self.off[hook], name)
                self.fds.append(fd)
                self.fds.append(attach(fd))
            # revisión de L3: el fichero de los secretos TOTP, solo del gate
            fd, _log = prog_load(secret_program(self.off, self.protect_fd, self.tries_fd, self.secrets_fd),
                                 self.off["open"], b"arx_self_sec")
            self.fds.append(fd)
            self.fds.append(attach(fd))
            # cuarta revisión de L3 (M1): el valor de autorización de lo que Arx sella en el TPM, solo de Arx
            fd, _log = prog_load(arxfile_program(self.off, self.protect_fd, self.tries_fd, self.arxfiles_fd),
                                 self.off["open"], b"arx_self_own")
            self.fds.append(fd)
            self.fds.append(attach(fd))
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
                    self.fds.append(attach(fd))
                    self.tpm_guarded = True
                except BpfError:
                    self.tpm_guarded = False
            self.mkdir_guarded = False
            if self.off.get("mkdir") is not None:
                try:   # L3-6: si este núcleo no lo admite, sigue lo demás (y el repaso de 2 s del gate)
                    fd, _log = prog_load(mkdir_program(self.off, self.protect_fd, self.state_fd, self.tries_fd,
                                                       self.files_fd), self.off["mkdir"], b"arx_self_mkdir")
                    self.fds.append(fd)
                    self.fds.append(attach(fd))
                    self.mkdir_guarded = True
                except BpfError:
                    self.mkdir_guarded = False
        except BaseException:
            self.close()
            raise
        self.procs: dict[int, int] = {}
        self.cgfiles: dict[int, int] = {}
        self.secrets: dict[tuple[int, int], bool] = {}
        self.arxfiles: dict[tuple[int, int], bool] = {}
        self.tpm_exes: dict[tuple[int, int], str] = {}
        self.tpm_strict = False
        self.seen: dict[int, int] = {}
        self.unlock_until_ns = 0
        self.pid1_ok = False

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

    def protect_files(self, inodes: dict[int, int]) -> None:
        """Exactamente esos ficheros de control de cgroup (inodo → rol de su unidad)."""
        want = dict(list(inodes.items())[:MAX_SELF])
        for i in [i for i in self.cgfiles if i not in want]:
            map_delete(self.files_fd, struct.pack("<Q", i))
            self.cgfiles.pop(i, None)
        for i, role in want.items():
            if self.cgfiles.get(i) != role:
                map_update(self.files_fd, struct.pack("<Q", i), struct.pack("<I", role))
            self.cgfiles[i] = role

    def protect_secrets(self, files) -> None:
        """Exactamente esos ficheros de secretos [(dispositivo del núcleo, inodo)] (revisión de L3)."""
        want = {(int(d), int(i)) for d, i in list(files)[:MAX_SECRETS] if i}
        for key in [k for k in self.secrets if k not in want]:
            map_delete(self.secrets_fd, struct.pack("<Q", key[1]))
            self.secrets.pop(key, None)
        for key in want - set(self.secrets):
            map_update(self.secrets_fd, struct.pack("<Q", key[1]), struct.pack("<I", key[0] & 0xFFFFFFFF))
            self.secrets[key] = True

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

    def allow_tpm_exes(self, exes: dict[tuple[int, int], str]) -> None:
        """T1: exactamente esos ejecutables ((inodo, dispositivo del núcleo) → nombre) pasan si los lanzó PID 1."""
        if self.exes_fd is None:
            return
        want = dict(list(exes.items())[:MAX_TPM_EXES])
        for k in [k for k in self.tpm_exes if k not in want]:
            map_delete(self.exes_fd, struct.pack("<QII", k[0], k[1], 0))
            self.tpm_exes.pop(k, None)
        for k, name in want.items():
            if k not in self.tpm_exes:
                map_update(self.exes_fd, struct.pack("<QII", k[0], k[1], 0), struct.pack("<I", 1))
            self.tpm_exes[k] = name

    def _state(self) -> None:
        map_update(self.state_fd, struct.pack("<I", 0), struct.pack("<QQ", self.unlock_until_ns, int(self.pid1_ok)))

    def unlock(self, until_ns: int) -> None:
        """Hasta `until_ns` (CLOCK_MONOTONIC del núcleo), nada se niega: lo abrió tu palabra."""
        self.unlock_until_ns = max(0, int(until_ns))
        self._state()

    def allow_systemd(self, yes: bool) -> None:
        if bool(yes) != self.pid1_ok:
            self.pid1_ok = bool(yes)
            self._state()

    def attempts(self) -> list[dict]:
        """Los intentos nuevos desde la última vez: [{sender, n, sig, target}] (sig 255: ptrace)."""
        out = []
        for k, v in map_items(self.tries_fd, 4, TRIES_VALUE).items():
            sender = struct.unpack("<I", k)[0]
            n, sig, target, ugid = struct.unpack_from("<QQQQ", v)
            comm = v[32:48].split(b"\0", 1)[0].decode("utf-8", "replace")
            new = n - self.seen.get(sender, 0)
            if new > 0:
                self.seen[sender] = n
                out.append({"sender": sender, "n": new, "sig": int(sig), "target": int(target),
                            "uid": int(ugid & 0xFFFFFFFF), "comm": comm})
        return out

    def close(self) -> None:
        for fd in reversed(self.fds):
            try:
                os.close(fd)
            except OSError:
                pass
        self.fds = []
