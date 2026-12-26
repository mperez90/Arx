"""0.1.3 · la memoria de los servicios frente a sus ficheros.

De los procesos que autentican (sshd, sudo, login, polkitd…) y de los que escuchan en la red se comprueba que:
  · el código cargado es el de su fichero (solo las páginas propias: las demás son la caché del fichero, y no pueden ser
    otra cosa);
  · cada función resuelta de otra biblioteca (los huecos de la GOT) lleva a donde el enlazador la pudo resolver: el
    símbolo de ese nombre, en un objeto cargado que lo exporta;
  · cada biblioteca cargada es de un paquete y está como la instaló.

Se lee el fichero que de verdad está cargado (`map_files`, también si ya no tiene nombre), nunca el que hay hoy en esa
ruta: tras actualizar un paquete, el servicio sin reiniciar sigue con el anterior, y eso no es una diferencia. De la
memoria del proceso solo se leen páginas de código y los huecos de esas tablas: ningún dato.

Lo que también cambia código o tablas y se conoce: los uprobes registrados, los IFUNC (al vDSO o al propio objeto), el
enlace perezoso, las PLT canónicas y las directas de glibc, y los parches en vivo de espacio de usuario.

Solo avisa. Reparto: primero lo recién arrancado o lo que ha cargado algo; el resto se repasa cada REVIEW_S, con un tope
de CPU por barrido."""
from __future__ import annotations

import hashlib
import os
import platform
import struct
import time
from array import array
from bisect import bisect_right
from collections import OrderedDict

from arx.i18n import tr
from arx.modules import fusefence, proctable, statsig

PROC = "/proc"
CODE_KIND, LIB_KIND = "process_code_changed", "auth_library_unknown"
CODE_SET, LIB_SET = "process_code", "auth_libraries"

REVIEW_S = 300.0          # cada proceso se vuelve a mirar entero
CPU_PER_SWEEP_S = 0.05    # tiempo de CPU por barrido; siempre al menos un proceso
RETRY_S = 20.0            # lo que quedó a medias (el gestor de paquetes trabajando) se repite antes
CONFIRM_S = 0.1           # una diferencia se vuelve a mirar antes de contarla
HASH_PER_SWEEP = 16 << 20   # bytes de bibliotecas nuevas que se resumen por barrido
ELF_MAX, VERDICT_MAX = 160, 1024
SLOTS_MAX = 200_000       # huecos de un objeto
TABLE_MAX = 32 << 20      # bytes de una tabla de un ELF
PAGES_MAX = 1024          # páginas propias que se comparan por segmento y pasada
CHANGES_MAX = 16
SHOWN = 5

AUTH_NAMES = frozenset({
    "sshd", "sshd-session", "sshd-auth", "sudo", "su", "runuser", "login", "systemd-logind", "polkitd", "cron", "crond",
    "atd", "vsftpd", "dropbear", "cockpit-session", "gdm-session-worker", "sssd_pam", "sssd_be", "winbindd",
    "unix_chkpwd"})

# Aquí se engancha lo que quiera juzgar los mismos procesos sin volver a recorrerlos: funciones f(pid, exe, objetos) ->
# [hallazgos], llamadas con cada proceso de autenticación examinado
per_process: list = []

PT_LOAD, PT_DYNAMIC, PF_X, PF_W = 1, 2, 1, 2
ET_EXEC, ET_DYN = 2, 3
DT = {"PLTRELSZ": 2, "HASH": 4, "STRTAB": 5, "SYMTAB": 6, "RELA": 7, "RELASZ": 8, "STRSZ": 10, "TEXTREL": 22,
      "JMPREL": 23, "FLAGS": 30, "GNU_HASH": 0x6FFFFEF5}
DF_TEXTREL = 4
NOTYPE, OBJECT, FUNC, IFUNC = 0, 1, 2, 10
X86_64, AARCH64 = 62, 183
# por máquina: (JUMP_SLOT, GLOB_DAT, IRELATIVE)
RELOCS = {X86_64: (7, 6, 37), AARCH64: (1026, 1025, 1032)}
MACHINES = {"x86_64": X86_64, "aarch64": AARCH64, "arm64": AARCH64}
NO_SYM = 0xFFFFFFFF
DATA, VDSO = 0xFFFFFFFF, 0xFFFFFFFE   # en `good_to`: el hueco de un dato, y uno que lleva al vDSO
NOP5 = b"\x0f\x1f\x44\x00\x00"
TRAMPOLINE = "[uprobes-trampoline]"
# las herramientas que cambian código de un proceso en marcha para no reiniciarlo
LIVE_PATCHERS = ("/usr/bin/kcarectl", "/usr/libexec/kcare/libcare-client", "/usr/bin/libcare-ctl", "/usr/sbin/libcare-ctl",
                 "/usr/bin/libcare-client", "/usr/bin/ulp", "/usr/sbin/ulp")
# el byte alto de cada entrada de pagemap: presente (0x80) y no de un fichero (0x20), o en el intercambio (0x40)
_OWN_PAGE = bytes(1 if (b & 0x80 and not b & 0x20) or b & 0x40 else 0 for b in range(256))

_elfs: OrderedDict = OrderedDict()       # firma del fichero -> Elf, o None si no es un ELF que se sepa leer
_verdicts: OrderedDict = OrderedDict()   # (firma, ruta, ¿autentica?) -> "ok" u otra cosa
_procs: dict[int, dict] = {}
_state = {"serial": 0, "hashed": 0}


def reset() -> None:
    _elfs.clear()
    _verdicts.clear()
    _procs.clear()
    _state.update(serial=0, hashed=0)


# ── un ELF, lo justo ─────────────────────────────────────────────────────────
def gnu_hash(name: bytes) -> int:
    h = 5381
    for c in name:
        h = (h * 33 + c) & 0xFFFFFFFF
    return h


def _sysv_hash(name: bytes) -> int:
    h = 0
    for c in name:
        h = (h << 4) + c
        g = h & 0xF0000000
        h = (h ^ (g >> 24)) & ~g & 0xFFFFFFFF
    return h


class Elf:
    """Segmentos y huecos de un ELF de 64 bits, en tablas compactas: las tablas de símbolos no se guardan."""

    __slots__ = ("machine", "etype", "loads", "dyn", "textrel", "slots", "syms", "groups", "init", "good_to", "good_at",
                 "serial", "lo", "hi")

    def __init__(self, read):
        head = read(0, 64)
        if len(head) < 64 or head[:6] != b"\x7fELF\x02\x01":
            raise ValueError("not a 64-bit little-endian ELF")
        self.etype, self.machine, _v, _entry, phoff, _sh, _fl, _eh, phentsize, phnum = \
            struct.unpack_from("<HHIQQQIHHH", head, 16)
        if self.machine not in RELOCS or phentsize != 56 or not 0 < phnum <= 128:
            raise ValueError("unsupported ELF")
        ph = list(struct.iter_unpack("<IIQQQQQQ", _exact(read, phoff, 56 * phnum)))
        self.loads = tuple((va, off, fsz, msz, fl) for t, fl, off, va, _pa, fsz, msz, _al in ph if t == PT_LOAD and msz)
        if not self.loads:
            raise ValueError("no loadable segment")
        self.lo = min(s[0] for s in self.loads)
        self.hi = max(s[0] + s[3] for s in self.loads)
        self.dyn = {}
        textrel = False
        for t, _fl, off, _va, _pa, fsz, _msz, _al in ph:
            if t != PT_DYNAMIC:
                continue
            for tag, val in struct.iter_unpack("<qQ", _exact(read, off, min(fsz, 1 << 16) & ~15)):
                if tag == 0:
                    break
                self.dyn.setdefault(tag, val)
                textrel = textrel or tag == DT["TEXTREL"] or (tag == DT["FLAGS"] and bool(val & DF_TEXTREL))
        self.textrel = textrel
        self._read_slots(read)
        _state["serial"] += 1
        self.serial = _state["serial"]

    def offset(self, vaddr: int | None) -> int | None:
        for va, off, fsz, _m, _f in self.loads if vaddr is not None else ():
            if va <= vaddr < va + fsz:
                return vaddr - va + off
        return None

    def _read_slots(self, read) -> None:
        jump, glob, irel = RELOCS[self.machine]
        found: dict[int, int] = {}
        for start, size in (("RELA", "RELASZ"), ("JMPREL", "PLTRELSZ")):
            at, n = self.offset(self.dyn.get(DT[start])), self.dyn.get(DT[size], 0)
            if at is None or not 24 <= n <= TABLE_MAX:
                continue
            for where, info, _add in struct.iter_unpack("<QQq", _exact(read, at, n - n % 24)):
                kind = info & 0xFFFFFFFF
                if where & 7 or kind not in (jump, glob, irel):
                    continue
                if kind == irel:
                    found[where] = NO_SYM
                elif info >> 32:
                    found[where] = info >> 32
        order = sorted(found)[:SLOTS_MAX]
        self.slots, self.syms = array("Q", order), array("I", [found[w] for w in order])
        groups: list[list[int]] = []   # [dirección, bytes, primer hueco, último + 1]
        for i, w in enumerate(order):
            if groups and w - (groups[-1][0] + groups[-1][1]) <= 64:
                groups[-1][1], groups[-1][3] = w + 8 - groups[-1][0], i + 1
            else:
                groups.append([w, 8, i, i + 1])
        self.groups = tuple(map(tuple, groups))
        self.init = array("Q", bytes(8 * len(order)))
        for lo, n, first, last in self.groups:
            at = self.offset(lo)
            raw = read(at, n) if at is not None else b""
            for i in range(first, last):
                rel = order[i] - lo
                if rel + 8 <= len(raw):
                    self.init[i] = int.from_bytes(raw[rel:rel + 8], "little")
        # el último destino bueno de cada hueco: (número del objeto, desplazamiento). Otro proceso con los mismos
        # ficheros, en otras direcciones, se comprueba sin volver a buscar ningún nombre
        self.good_to, self.good_at = array("I", bytes(4 * len(order))), array("Q", bytes(8 * len(order)))

    def exec_segments(self):
        return [s for s in self.loads if s[4] & PF_X and not s[4] & PF_W and s[2]]


def _exact(read, at: int, n: int) -> bytes:
    raw = read(at, n)
    if len(raw) != n:
        raise ValueError("truncated ELF")
    return raw


class Symbols:
    """Las tablas de símbolos de un ELF mientras se examina un proceso; después se sueltan."""

    def __init__(self, elf: Elf, read):
        self.read, self.elf = read, elf
        d = elf.dyn
        self.sym, self.str = elf.offset(d.get(DT["SYMTAB"])), elf.offset(d.get(DT["STRTAB"]))
        self.strs = read(self.str, min(d.get(DT["STRSZ"], 0), TABLE_MAX)) if self.str is not None else b""
        self.buckets = self.chain = array("I")
        self.first, self.count, self.gnu = 0, 0, True
        at = elf.offset(d.get(DT["GNU_HASH"]))
        old = elf.offset(d.get(DT["HASH"]))
        if at is not None:
            n, self.first, bloom, _s = struct.unpack("<IIII", _exact(read, at, 16))
            if 16 * n > TABLE_MAX or 8 * bloom > TABLE_MAX:
                raise ValueError("bad hash table")
            self.buckets = array("I", _exact(read, at + 16 + 8 * bloom, 4 * n))
            top = max(self.buckets, default=0)
            self.count = self.first
            if top >= self.first and top:
                self.chain, end = self._chain(at + 16 + 8 * bloom + 4 * n, top - self.first)
                self.count = self.first + end
        elif old is not None:
            n, self.count = struct.unpack("<II", _exact(read, old, 8))
            if 4 * (n + self.count) > TABLE_MAX:
                raise ValueError("bad hash table")
            self.buckets = array("I", _exact(read, old + 8, 4 * n))
            self.chain, self.gnu = array("I", _exact(read, old + 8 + 4 * n, 4 * self.count)), False
        if elf.syms:
            self.count = max(self.count, 1 + max((s for s in elf.syms if s != NO_SYM), default=0))
        self.count = min(self.count, TABLE_MAX // 24)
        self.syms = read(self.sym, 24 * self.count) if self.sym is not None else b""

    def _chain(self, at: int, last: int) -> tuple[array, int]:
        out = array("I")
        while 4 * len(out) < TABLE_MAX:
            raw = self.read(at + 4 * len(out), 1 << 16)
            raw = raw[:len(raw) & ~3]
            if not raw:
                break
            out.frombytes(raw)
            for i in range(max(last, len(out) - len(raw) // 4), len(out)):
                if out[i] & 1:
                    return out[:i + 1], i + 1
        raise ValueError("bad hash table")

    def name(self, at: int) -> bytes:
        end = self.strs.find(b"\0", at)
        return self.strs[at:end] if end >= 0 else b""

    def at(self, i: int) -> tuple | None:
        """(nombre, tipo, ¿definido?, valor) del símbolo i."""
        if not 0 <= i < len(self.syms) // 24:
            return None
        name, info, _o, shndx, value, _size = struct.unpack_from("<IBBHQQ", self.syms, i * 24)
        return self.name(name), info & 15, shndx != 0, value

    def find(self, name: bytes) -> list[tuple]:
        """[(tipo, ¿definido?, valor)] de ese nombre, en todas sus versiones."""
        out = []
        if not self.buckets or not name:
            return out
        if self.gnu:
            h = gnu_hash(name)
            i = self.buckets[h % len(self.buckets)]
            while i >= self.first and i and i - self.first < len(self.chain):
                c = self.chain[i - self.first]
                if (c ^ h) >> 1 == 0 and (s := self.at(i)) and s[0] == name:
                    out.append(s[1:])
                if c & 1:
                    break
                i += 1
        else:
            i, seen = self.buckets[_sysv_hash(name) % len(self.buckets)], 0
            while i and i < len(self.chain) and seen <= len(self.chain):
                if (s := self.at(i)) and s[0] == name:
                    out.append(s[1:])
                i, seen = self.chain[i], seen + 1
        return [s for s in out if s[1] or s[2]]

    def exported_at(self, value: int) -> bool:
        """¿Empieza ahí una función exportada?"""
        return any(shndx and v == value and info & 15 in (FUNC, IFUNC)
                   for _n, info, _o, shndx, v, _s in struct.iter_unpack("<IBBHQQ", self.syms[:len(self.syms) // 24 * 24]))


# ── un proceso ───────────────────────────────────────────────────────────────
class Map:
    __slots__ = ("lo", "hi", "perms", "off", "key", "path")

    def __init__(self, lo, hi, perms, off, key, path):
        self.lo, self.hi, self.perms, self.off, self.key, self.path = lo, hi, perms, off, key, path

    @property
    def rng(self) -> str:
        return f"{self.lo:x}-{self.hi:x}"


class Obj:
    """Un ELF cargado en el proceso: `base` es donde queda su dirección 0."""
    __slots__ = ("path", "deleted", "key", "base", "elf", "st", "rng", "has")

    def __init__(self, m: Map, base: int, elf: Elf, st):
        self.path = m.path.removesuffix(" (deleted)")
        self.deleted, self.key, self.base, self.elf, self.st = m.path.endswith(" (deleted)"), m.key, base, elf, st
        self.rng, self.has = m.rng, set()

    @property
    def name(self) -> str:
        return os.path.basename(self.path)


def mappings(pid: int) -> list[Map]:
    out = []
    with open(f"{PROC}/{int(pid)}/maps", encoding="utf-8", errors="surrogateescape", newline="\n") as f:
        for line in f:
            p = line.rstrip("\n").split(None, 5)
            if len(p) < 5:
                continue
            lo, _, hi = p[0].partition("-")
            out.append(Map(int(lo, 16), int(hi, 16), p[1], int(p[2], 16), (p[3], p[4]) if p[4] != "0" else None,
                           p[5] if len(p) > 5 else ""))
    return out


def _page() -> int:
    return os.sysconf("SC_PAGE_SIZE")


def _signature(st) -> tuple:
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns


class Proc:
    """Lo que se lee de un proceso, con sus descriptores: se cierra al acabar."""

    def __init__(self, pid: int):
        self.pid, self.dir = int(pid), f"{PROC}/{int(pid)}"
        self.maps = mappings(pid)
        self._starts = [m.lo for m in self.maps]
        self._files: dict = {}
        self._symbols: dict = {}
        self._mem = self._pagemap = None
        self.vdso = next(((m.lo, m.hi) for m in self.maps if m.path == "[vdso]"), (0, 0))
        self.stale = False   # algo cambió mientras se miraba
        self.objs: list[Obj] = []

    def __enter__(self):
        self._mem = os.open(f"{self.dir}/mem", os.O_RDONLY | os.O_CLOEXEC)
        try:
            self.objs = self._objects()
        except BaseException:
            self.__exit__()
            raise
        by_lo = sorted(self.objs, key=lambda o: o.base + o.elf.lo)
        self._obj_lo, self._obj = [o.base + o.elf.lo for o in by_lo], by_lo
        return self

    def __exit__(self, *_a):
        for f in self._files.values():
            f.close()
        self._files.clear()
        self._symbols.clear()
        for fd in (self._mem, self._pagemap):
            if fd is not None and fd >= 0:
                os.close(fd)
        self._mem = self._pagemap = None

    # lecturas
    def mem(self, at: int, n: int) -> bytes:
        try:
            return os.pread(self._mem, n, at)
        except OSError:   # un tramo que no se puede leer (más allá del final del fichero)
            return b""

    def pagemap(self, at: int, pages: int) -> bytes | None:
        if self._pagemap is None:
            try:
                self._pagemap = os.open(f"{self.dir}/pagemap", os.O_RDONLY | os.O_CLOEXEC)
            except OSError:
                self._pagemap = -1
        if self._pagemap < 0:
            return None
        try:
            raw = os.pread(self._pagemap, pages * 8, at // _page() * 8)
        except OSError:
            return None
        return raw if len(raw) == pages * 8 else None

    def link(self, rng: str) -> str:
        return f"{self.dir}/map_files/{rng}"

    def file(self, key, rng: str):
        """read(desde, bytes) del fichero que está cargado ahí."""
        f = self._files.get(key)
        if f is None:
            f = self._files[key] = fusefence.proc_open(self.link(rng))
        fd = f.fileno()

        def read(at: int, n: int) -> bytes:
            return os.pread(fd, n, at) if n > 0 else b""
        return read

    def symbols(self, o: Obj) -> Symbols | None:
        if o.elf.serial not in self._symbols:
            try:
                self._symbols[o.elf.serial] = Symbols(o.elf, self.file(o.key, o.rng))
            except (OSError, ValueError, struct.error):
                self._symbols[o.elf.serial] = None
        return self._symbols[o.elf.serial]

    # qué hay en una dirección
    def map_at(self, addr: int) -> Map | None:
        i = bisect_right(self._starts, addr) - 1
        return self.maps[i] if i >= 0 and addr < self.maps[i].hi else None

    def obj_at(self, addr: int) -> Obj | None:
        i = bisect_right(self._obj_lo, addr) - 1
        if i < 0:
            return None
        o, page = self._obj[i], _page()   # entre dos segmentos puede haber memoria de otro
        return o if any((o.base + va) // page * page <= addr < -(-(o.base + va + msz) // page) * page
                        for va, _off, _f, msz, _fl in o.elf.loads) else None

    def _elf(self, m: Map):
        """(Elf, stat) de lo cargado en ese rango; (None, None) si no es un ELF."""
        st = fusefence.proc_stat(self.link(m.rng))
        sig = _signature(st)
        if sig in _elfs:
            _elfs.move_to_end(sig)
            return _elfs[sig], st
        try:
            elf = Elf(self.file(m.key, m.rng))
        except (ValueError, struct.error, OverflowError):
            elf = None
        if not statsig.racy(statsig.sig(st)):
            _elfs[sig] = elf
            while len(_elfs) > ELF_MAX:
                _elfs.popitem(last=False)
        return elf, st

    def _objects(self) -> list[Obj]:
        """Los ELF cargados, uno por cada vez que lo están. Un fichero que solo se ha mapeado para leerlo no cuenta: lo
        cargado tiene un tramo ejecutable, o al menos dos de sus segmentos en su sitio."""
        count: dict = {}
        for m in self.maps:
            if m.key:
                count[m.key] = count.get(m.key, 0) + (2 if "x" in m.perms else 1)
        page, out, by_key, failed = _page(), [], {}, set()
        for m in self.maps:
            if not m.key or count[m.key] < 2 or m.key in failed or not m.path.startswith("/"):
                continue
            here = next((o for o in by_key.get(m.key, ()) if self._place(o, m, page)), None)
            if here is None:
                try:
                    elf, st = self._elf(m)
                except OSError:
                    self.stale = True   # desapareció mientras se miraba, o no se deja leer
                    continue
                if elf is None:
                    failed.add(m.key)
                    continue
                base = self._base(elf, m, page)
                if base is None:
                    continue
                here = Obj(m, base, elf, st)
                if not self._place(here, m, page):
                    continue
                by_key.setdefault(m.key, []).append(here)
                out.append(here)
            if "x" in m.perms:
                here.has.add("x")
        return [o for o in out if len(o.has) >= 2]

    @staticmethod
    def _base(elf: Elf, m: Map, page: int) -> int | None:
        if elf.etype == ET_EXEC:
            return 0
        guess = None
        for va, off, fsz, _msz, fl in elf.loads:
            if off // page * page <= m.off < off + max(fsz, 1):
                base = m.lo - (va + m.off - off)
                if base >= 0 and base % page == 0:
                    if bool(fl & PF_X) == ("x" in m.perms):
                        return base
                    guess = base if guess is None else guess
        return guess

    @staticmethod
    def _place(o: Obj, m: Map, page: int) -> bool:
        for i, (va, off, fsz, _msz, _fl) in enumerate(o.elf.loads):
            if off // page * page <= m.off < off + max(fsz, 1) and m.lo == o.base + va + m.off - off:
                o.has.add(i)
                return True
        return False


# ── las tablas de saltos ─────────────────────────────────────────────────────
def _check_slots(p: Proc, main: Obj | None, out: list) -> None:
    where = {o.elf.serial: o.base for o in p.objs}
    dup = len(where) != len(p.objs)   # el mismo fichero cargado dos veces (dlmopen): sin el atajo
    for o in p.objs:
        e = o.elf
        for lo, n, first, last in e.groups:
            raw = p.mem(o.base + lo, n)
            if len(raw) != n:
                continue
            vals = array("Q", raw)
            for i in range(first, last):
                v = vals[(e.slots[i] - lo) >> 3]
                if not v:
                    continue
                to = e.good_to[i]
                if to == DATA or (to == VDSO and p.vdso[0] and p.vdso[0] + e.good_at[i] == v):
                    continue
                if to and not dup and to in where and where[to] + e.good_at[i] == v:
                    continue
                if e.init[i] and v in (e.init[i], o.base + e.init[i]):
                    continue   # aún sin resolver
                t = p.obj_at(v)
                bad = _slot(p, o, i, v, t, main)
                if bad is None:
                    if t is not None:
                        e.good_to[i], e.good_at[i] = t.elf.serial, v - t.base
                    elif p.vdso[0] <= v < p.vdso[1]:
                        e.good_to[i], e.good_at[i] = VDSO, v - p.vdso[0]
                elif bad and len(out) < CHANGES_MAX:
                    out.append(bad)


def _in_text(o: Obj, v: int) -> bool:
    return any(o.base + va <= v < o.base + va + msz for va, _off, _f, msz, fl in o.elf.loads if fl & PF_X)


def _slot(p: Proc, o: Obj, i: int, v: int, t: Obj | None, main: Obj | None) -> dict | None:
    """None si ese hueco lleva a donde el enlazador lo pudo llevar; {} si no es una función (no se juzga); si no, la
    diferencia."""
    vdso = p.vdso[0] <= v < p.vdso[1]
    idx = o.elf.syms[i]
    if idx == NO_SYM:   # IRELATIVE: lo eligió el propio objeto
        if vdso or t is o and _in_text(o, v):
            return None
        s = p.symbols(t) if t else None
        if s and s.exported_at(v - t.base):
            return None
        return _change("slot", p, o, o.elf.slots[i], v, t, "")
    mine = p.symbols(o)
    sym = mine.at(idx) if mine else None
    if sym is None or not sym[0]:
        return {}
    if sym[1] not in (NOTYPE, FUNC, IFUNC):
        o.elf.good_to[i] = DATA
        return {}
    name, kind, defined, value = sym
    if t is not None:
        s = p.symbols(t)
        if s is None:
            return {}
        for k, there, val in s.find(name):
            if there and k == IFUNC and _in_text(t, v):
                return None
            if t.base + val == v and (there or t is main):
                return None
        if t is o and defined and o.base + value == v:
            return None
    if vdso or kind == NOTYPE:
        for other in p.objs:
            s = p.symbols(other)
            for k, there, _val in s.find(name) if s else ():
                if there and vdso and k == IFUNC:
                    return None
                if there and k not in (NOTYPE, FUNC, IFUNC):
                    return {}
    return _change("slot", p, o, o.elf.slots[i], v, t, name.decode("ascii", "replace")[:80])


def _change(what: str, p: Proc, o: Obj, at: int, v: int | None, t: Obj | None, symbol: str) -> dict:
    m = p.map_at(v) if v is not None else None
    to = t.path if t else (m.path if m and m.path else "")
    return {"what": what, "object": o.path, "at": at, "symbol": symbol, "to": to, "known": t is not None,
            "exec_memory": bool(m and "x" in m.perms and not m.key), "st": o.st}


# ── el código ────────────────────────────────────────────────────────────────
def _own_pages(p: Proc, o: Obj, seg: tuple, page: int) -> list[int]:
    """Las páginas de ese segmento que no son la caché de su fichero."""
    va, off, fsz, _msz, _fl = seg
    lo, hi = (o.base + va) // page * page, o.base + va + fsz
    pages: list[int] = []
    i = max(bisect_right(p._starts, lo) - 1, 0)
    for m in p.maps[i:]:
        if m.lo >= hi:
            break
        a, b = max(m.lo, lo), min(m.hi, (hi + page - 1) // page * page)
        if a >= b or m.perms.startswith("---"):
            continue
        raw = None
        if m.key == o.key and m.lo - m.off == o.base + va - off:
            raw = p.pagemap(a, (b - a) // page)
        if raw is None:   # otra cosa en ese sitio, o sin pagemap: se compara entero
            pages.extend(range(a, b, page))
            continue
        own = raw[7::8].translate(_OWN_PAGE)
        at = own.find(1)
        while at >= 0:
            pages.append(a + at * page)
            at = own.find(1, at + 1)
    return pages


def _check_text(p: Proc, out: list, turn: int = 0) -> None:
    page = _page()
    for o in p.objs:
        if o.elf.textrel:
            continue
        for seg in o.elf.exec_segments():
            pages = _own_pages(p, o, seg, page)
            if not pages:
                continue
            if len(pages) > PAGES_MAX:   # un programa enorme copiado a páginas grandes: por turnos
                start = turn * PAGES_MAX % len(pages)
                pages = (pages[start:] + pages[:start])[:PAGES_MAX]
            va, off, fsz = seg[:3]
            lo, hi = o.base + va, o.base + va + fsz
            read = p.file(o.key, o.rng)
            for a in pages:
                b, a = min(a + page, hi), max(a, lo)
                live, disk = p.mem(a, b - a), read(a - lo + off, b - a)
                if live == disk or len(live) != len(disk):
                    continue
                bad = _explain(p, o, a, a - lo + off, live, disk)
                if bad:
                    if len(out) < CHANGES_MAX:
                        out.append(bad)
                    if bad["what"] == "code":
                        break


def _explain(p: Proc, o: Obj, addr: int, off: int, live: bytes, disk: bytes) -> dict | None:
    """¿Por qué esa página no es la del fichero? None si todo son sondas y saltos que se conocen."""
    from arx.modules import smbprobe
    arm = o.elf.machine == AARCH64
    unit, brk = (4, struct.pack("<I", 0xD42000A0)) if arm else (1, b"\xcc")
    key, link = (o.st.st_dev, o.st.st_ino), p.link(o.rng)
    odd: list[int] = []
    first_odd = None
    i, n = 0, len(live)
    while i < n:
        if live[i] == disk[i]:
            # al siguiente byte distinto, a saltos
            step = 256
            while i < n and live[i:i + step] == disk[i:i + step]:
                i += step
            while i < n and live[i] == disk[i]:
                i += 1
            continue
        i -= (off + i) % unit
        if i < 0:
            return _change("code", p, o, addr - o.base, None, None, "")
        if live[i:i + unit] == brk:
            seen = len(odd)
            if smbprobe._site_ok(key, off + i, link, odd):
                i += unit
                continue
            if len(odd) > seen:
                first_odd = first_odd if first_odd is not None else i
                i += unit
                continue
        to = None
        if not arm:
            if live[i:i + 1] == b"\xe8" and disk[i:i + 5] == NOP5 and i + 5 <= n:
                m = p.map_at(addr + i + 5 + int.from_bytes(live[i + 1:i + 5], "little", signed=True))
                if m and m.path == TRAMPOLINE:
                    i += 5
                    continue
            to = _jump_x86(live, i, addr)
            if to is not None and _direct_plt(p, o, addr + i - o.base, to):
                i += 16 - (addr + i - o.base) % 16
                continue
        else:
            to = _jump_arm(live, i, addr)
        return _change("code", p, o, addr + i - o.base, to, p.obj_at(to) if to else None, "")
    if first_odd is not None:
        return _change("probe", p, o, addr + first_odd - o.base, None, None, "")
    return None


def _jump_x86(live: bytes, i: int, addr: int) -> int | None:
    if live[i:i + 1] == b"\xe9" and i + 5 <= len(live):
        return (addr + i + 5 + int.from_bytes(live[i + 1:i + 5], "little", signed=True)) & 0xFFFFFFFFFFFFFFFF
    if live[i:i + 3] == b"\xd5\x00\xa1" and i + 11 <= len(live):   # JMPABS
        return int.from_bytes(live[i + 3:i + 11], "little")
    if live[i:i + 6] == b"\xff\x25\x00\x00\x00\x00" and i + 14 <= len(live):   # jmp [rip+0], y la dirección detrás
        return int.from_bytes(live[i + 6:i + 14], "little")
    return None


def _jump_arm(live: bytes, i: int, addr: int) -> int | None:
    if i + 4 > len(live):
        return None
    word = int.from_bytes(live[i:i + 4], "little")
    if word >> 26 == 0b000101:   # b
        rel = word & 0x3FFFFFF
        return addr + i + 4 * (rel - (1 << 26) if rel & (1 << 25) else rel)
    return None


def _direct_plt(p: Proc, o: Obj, at: int, to: int) -> bool:
    """glibc puede cambiar cada entrada de la PLT por un salto directo (glibc.cpu.plt_rewrite): vale en su PLT, que el
    objeto declara, si lleva a donde lleva alguno de sus huecos."""
    plt, size = o.elf.dyn.get(0x70000000), o.elf.dyn.get(0x70000001, 0)
    if plt is None or not plt <= at < plt + size:
        return False
    for lo, n, _f, _l in o.elf.groups:
        raw = p.mem(o.base + lo, n)
        if len(raw) == n and to in array("Q", raw):
            return True
    return False


def examine(pid: int, turn: int = 0, visit=None) -> tuple[list[dict], bool]:
    """(diferencias, ¿se vio entero?) del código y de las tablas de saltos de un proceso. OSError si ya no está. `visit`
    recibe los objetos cargados."""
    out: list[dict] = []
    with Proc(pid) as p:
        if platform.machine() in MACHINES:
            want = MACHINES[platform.machine()]
            p.objs = [o for o in p.objs if o.elf.machine == want]
        exe = _exe(pid)
        main = next((o for o in p.objs if o.path == exe or o.elf.etype == ET_EXEC), p.objs[0] if p.objs else None)
        _check_slots(p, main, out)
        _check_text(p, out, turn)
        if visit is not None:
            visit(p)
        return out, not p.stale


def _exe(pid: int) -> str | None:
    link = proctable.exe_link(pid)
    return link.removesuffix(" (deleted)") if link else None


# ── las bibliotecas ──────────────────────────────────────────────────────────
def _stem(name: str) -> str:
    head, sep, _tail = name.partition(".so")
    return head + sep


def _during_packages(at: float) -> bool:
    """¿Estaba el gestor cambiando algún paquete en ese instante? Una acción que no llegó a cerrarse cuenta solo un rato."""
    from arx.modules import pkgtx
    return any(w["t0"] <= at < (w["t0"] + pkgtx.DEFER_MAX_S if w["t1"] is None else w["t1"] + 1.0)
               for ws in pkgtx.windows().values() for w in ws)


def _gone(p: Proc, o: Obj, started: float) -> str:
    """El fichero que hay cargado ya no es el de su ruta. "ok" si se fue al actualizar su paquete con el proceso ya en
    marcha; "wait" si el gestor no contesta o está a medias; "unsure" si hubo una transacción en ese momento y no se
    sabe de qué paquete era; "unknown" si nada lo explica."""
    from arx.modules import exeid, pkgtx, provenance
    if o.path.startswith("/memfd:"):
        return "unknown"
    link = p.link(o.rng)
    if os.path.lexists(o.path):
        got = exeid._updated(p.pid, link, o.path)
        if got is None:
            return "wait"
        if got == exeid.UPDATED:
            return "ok"
        same = _as_installed(p, o)
        if same:
            return same
    elif o.st.st_uid == 0 and not o.st.st_mode & 0o022 and ".so" in o.name:
        # con la versión en el nombre, la nueva se llama de otra forma: su vecina de hoy
        folder, stem = os.path.dirname(o.path), _stem(o.name)
        try:
            if os.stat(folder).st_dev == o.st.st_dev:
                near = [f"{folder}/{n}" for n in sorted(os.listdir(folder)) if _stem(n) == stem][:8]
                for pkg in {provenance.package_of(os.path.realpath(n)) for n in near} - {None}:
                    if exeid.changed_since(pkg, started):
                        return "ok"
        except OSError:
            pass
    if pkgtx.open_now():
        return "wait"
    # al quitarle el último nombre cambia su ctime: eso fue dentro de una transacción, o no
    return "unsure" if o.st.st_ctime >= started and _during_packages(o.st.st_ctime) else "unknown"


def _owner(path: str) -> tuple[str, str] | None:
    """(ruta, paquete) de quien instaló ese fichero, por su ruta o por la que tiene sin enlaces (/lib → /usr/lib)."""
    from arx.modules import provenance
    return next(((n, pkg) for n in dict.fromkeys((path, os.path.realpath(path))) if (pkg := provenance.package_of(n))),
                None)


def _as_installed(p: Proc, o: Obj) -> str | None:
    """Si lo cargado tiene, byte a byte, lo que hoy hay en su ruta: "ok" o "modified", según sea o no lo de su paquete.
    None si es otra cosa. Volver a instalar la misma versión cambia el fichero por otro igual, y en el registro del
    gestor eso no es un cambio de versión."""
    from arx.modules import provenance
    owner = _owner(o.path)
    if owner is None:
        return None
    try:
        with fusefence.proc_open(o.path) as f:
            if os.fstat(f.fileno()).st_size != o.st.st_size:
                return None
            if _state["hashed"] + 2 * o.st.st_size > HASH_PER_SWEEP and _state["hashed"]:
                return "wait"
            _state["hashed"] += 2 * o.st.st_size
            today = _sha(lambda at, n: os.pread(f.fileno(), n, at), o.st.st_size)
    except OSError:
        return None
    if today != _sha(p.file(o.key, o.rng), o.st.st_size):
        return None
    # es el mismo contenido: se juzga igual que si el proceso tuviera cargado el de hoy
    return "modified" if provenance.intact(owner[0], owner[1]) is False else "ok"


def _library(p: Proc, o: Obj, started: float, auth: bool) -> str:
    """"ok", "wait", "unsure", "unknown" (de ningún paquete) o "modified" (no es la que instaló su paquete)."""
    from arx.modules import provenance
    try:
        now = fusefence.proc_stat(o.path)
        same = (now.st_dev, now.st_ino) == (o.st.st_dev, o.st.st_ino)
    except OSError:
        same = False
    if o.deleted or not same:
        return _gone(p, o, started) if auth else "ok"
    owner = _owner(o.path)
    if owner is None:
        return "unknown" if auth else "ok"
    if _state["hashed"] + o.st.st_size > HASH_PER_SWEEP and _state["hashed"]:
        return "wait"
    _state["hashed"] += o.st.st_size
    if provenance.intact(*owner) is not False:
        return "ok"
    return "modified"


def _libraries(p: Proc, exe: str | None, started: float | None, auth: bool, out: list) -> bool:
    """Añade a `out` las que no cuadran. False si queda alguna por mirar."""
    from arx.modules import containers, pkgdb, provenance, response
    todo = []
    for o in p.objs:
        if o.path == exe:
            continue
        sig = (_signature(o.st), o.path, auth)
        if _verdicts.get(sig) == "ok":
            _verdicts.move_to_end(sig)
        elif all(o.st.st_ino != q.st.st_ino or o.st.st_dev != q.st.st_dev for q, _s in todo):
            todo.append((o, sig))
    if not todo or started is None or not provenance.available() or containers.of_pid(p.pid) or _other_root(p.pid):
        return True
    if response._package_manager_running():
        return False
    done = True
    try:
        pkgdb.owners([o.path for o, _s in todo if not o.deleted])   # una sola pregunta para todas
        for o, sig in todo:
            got = _library(p, o, started, auth)
            if got == "wait":
                done = False
            elif got == "ok":
                if not statsig.racy(statsig.sig(o.st)):
                    _verdicts[sig] = got
                    while len(_verdicts) > VERDICT_MAX:
                        _verdicts.popitem(last=False)
            else:
                out.append({"what": got, "object": o.path, "deleted": o.deleted,
                            "sha256": _sha(p.file(o.key, o.rng), o.st.st_size)})
    except provenance.NoAnswer:
        return False
    return done


def _other_root(pid: int) -> bool:
    """¿Tiene otra raíz (un contenedor, un chroot)? Los paquetes de aquí no dicen nada de sus ficheros."""
    try:
        a, b = fusefence.proc_stat(f"{PROC}/{pid}/root"), os.stat("/")
    except OSError:
        return True
    return (a.st_dev, a.st_ino) != (b.st_dev, b.st_ino)


def _sha(read, size: int) -> str:
    h = hashlib.sha256()
    for at in range(0, min(size, 1 << 28), 1 << 20):
        h.update(read(at, 1 << 20))
    return h.hexdigest()


# ── los hallazgos ────────────────────────────────────────────────────────────
def _live_patcher() -> bool:
    from arx.modules import provenance
    for path in LIVE_PATCHERS:
        if os.path.exists(path):
            try:
                if provenance.package_of(path):
                    return True
            except provenance.NoAnswer:
                return True
    return False


def _diff_id(d: dict) -> str:
    return "|".join((d["what"], d["object"], d["symbol"] or f"{d['at']:#x}", os.path.basename(d["to"])))


def _describe(d: dict) -> str:
    at = f"{os.path.basename(d['object'])}+{d['at']:#x}"
    if d["what"] == "probe":
        return tr("{at}: a registered probe that is not at the start of a function", at=at)
    to = d["to"] or tr("memory that comes from no file")
    if d["what"] == "code":
        if d["to"] or d["exec_memory"]:
            return tr("{at}: the code jumps to {to}", at=at, to=to)
        return tr("{at}: the code is not the file's", at=at)
    return tr("{object}: the call to {symbol} goes to {to}", object=os.path.basename(d["object"]),
              symbol=d["symbol"] or at, to=to)


def _code_finding(pid: int, exe: str, auth: bool, diffs: list[dict], started: float | None) -> dict:
    # un fichero escrito en su sitio con el proceso en marcha: sus tablas de símbolos ya no son las que se usaron. Si es
    # el de su paquete no es eso (el gestor pone uno nuevo, no escribe en el anterior), y el código tampoco cambia así
    rewritten = [d for d in diffs if d["what"] == "slot" and started is not None and d["st"].st_mtime > started
                 and not any(_verdicts.get((_signature(d["st"]), d["object"], a)) == "ok" for a in (True, False))]
    patched = [d for d in diffs if d["what"] == "code" and d["exec_memory"]]
    if all(d["what"] == "probe" for d in diffs) or len(rewritten) == len(diffs):
        sev = "med"
    elif len(patched) == len(diffs) and _live_patcher():
        sev = "low"
    else:
        sev = "crit" if auth else "high"
    ids = sorted({_diff_id(d) for d in diffs})
    digest = hashlib.sha256("\n".join(ids).encode()).hexdigest()[:12]
    if sev == "low":
        why = tr("this server has a tool that patches running programs without restarting them, and this is how it does "
                 "it: check that it has just applied a patch")
    elif sev == "med":
        why = tr("a library rewritten in place or a tracing tool leaves this too: restart the service and see whether it "
                 "comes back")
    else:
        why = tr("nothing in the system changes the code of a running service like this: whoever did it can take over what "
                 "the service does, also who gets in. Keep the evidence (the process and the file of the target), restart "
                 "the service from another session and, if it comes back, treat the server as compromised")
    return {"kind": CODE_KIND, "sev": sev,
            "detail": tr("the code of {exe} (pid {pid}) in memory is not what its files say: {what}", exe=exe, pid=pid,
                         what="; ".join(_describe(d) for d in diffs[:SHOWN])),
            "why": why,
            "target": {"service": exe, "service_pid": pid, "set": CODE_SET, "item": f"{exe}|{digest}"},
            "fp_key": f"{CODE_KIND}|{exe}|{digest}"}


def _library_finding(pid: int, exe: str, d: dict) -> dict:
    path, sha = d["object"], d["sha256"][:12]
    if d["what"] == "modified":
        sev = "crit"
        detail = tr("{exe} (pid {pid}) has loaded {path}, which is not what its package installed", exe=exe, pid=pid,
                    path=path)
    elif d["what"] == "unsure":
        sev = "low"
        detail = tr("{exe} (pid {pid}) still has {path} loaded: its file was replaced or removed during a "
                    "package operation, and it is not the one the packages have now", exe=exe, pid=pid, path=path)
    elif d["deleted"]:
        sev = "high"
        detail = tr("{exe} (pid {pid}) has loaded {path} from a file that is no longer on disk, and no package update explains it",
                    exe=exe, pid=pid, path=path)
    else:
        sev = "high"
        detail = tr("{exe} (pid {pid}) has loaded {path}, which belongs to no package", exe=exe, pid=pid, path=path)
    if sev == "low":
        why = tr("restart the service: if it was the package operation, it will not come back")
    else:
        why = tr("a library or a PAM module inside a service that checks passwords sees them all and decides who gets in: "
                 "if you installed it yourself, accept it; if not, keep a copy, reinstall the package of the service (and "
                 "libpam) and change the passwords used since then")
    return {"kind": LIB_KIND, "sev": sev, "detail": detail, "why": why,
            "target": {"service": exe, "service_pid": pid, "path": path, "sha256": d["sha256"], "set": LIB_SET,
                       "item": f"{path}|{sha}"},
            "fp_key": f"{LIB_KIND}|{path}|{sha}|{d['what']}"}


# ── el reparto ───────────────────────────────────────────────────────────────
def is_auth(exe: str | None) -> bool:
    return bool(exe) and os.path.basename(exe) in AUTH_NAMES


def _listeners() -> set[int]:
    from arx.modules import portwatch, recon
    try:
        inodes = {str(i) for _h, _p, i in portwatch.listening()}
    except OSError:
        return set()
    owners = recon._socket_inode_owners() if inodes else {}
    return {pid for i in inodes for pid, _exe_path in owners.get(i, ())}


def _loaded(pid: int) -> int:
    return hash(tuple((m.lo, m.key) for m in mappings(pid) if "x" in m.perms))


def _queue(now: float) -> list[int]:
    """Los pids por mirar en este barrido: lo nuevo, lo que ha cargado algo y lo que toca repasar, en ese orden y con los
    que autentican delante."""
    listeners, me, seen, todo = _listeners(), os.getpid(), set(), []
    for pid in proctable.pids():
        exe = _exe(pid)
        auth = is_auth(exe)
        if pid == me or not exe or not (auth or pid in listeners):
            continue
        f = proctable.stat_fields(pid)
        if not f or len(f) < 21:
            continue
        seen.add(pid)
        born, size = f[19], f[20]
        rec = _procs.get(pid)
        if rec is None or rec["born"] != born or rec["exe"] != exe:
            rec = _procs[pid] = {"born": born, "size": size, "exe": exe, "auth": auth, "loaded": None, "next": 0.0,
                                 "turn": 0, "found": []}
        elif rec["size"] != size and rec["loaded"] is not None:
            rec["size"] = size
            try:
                if _loaded(pid) != rec["loaded"]:
                    rec["loaded"], rec["next"] = None, 0.0
            except OSError:
                continue
        if rec["loaded"] is None or now >= rec["next"]:
            todo.append((rec["loaded"] is not None, not auth, rec["next"], pid))
    for pid in [q for q in _procs if q not in seen]:
        del _procs[pid]
    return [t[-1] for t in sorted(todo)]


def _same(pid: int, born) -> bool:
    f = proctable._read_stat(pid)
    return bool(f) and len(f) > 19 and f[19] == born


def check(pid: int, exe: str, auth: bool, born=None, turn: int = 0) -> tuple[list[dict], bool]:
    """(hallazgos de un proceso, ¿se vio todo?)."""
    from arx.modules import procid
    started = procid.started_at(pid)
    libs: list[dict] = []
    extra: list[dict] = []
    whole = [True]

    def visit(p: Proc) -> None:
        whole[0] = _libraries(p, exe, started, auth, libs)
        for fn in per_process if auth else ():
            extra.extend(fn(pid, exe, p.objs) or [])
    diffs, seen = examine(pid, turn, visit)
    if diffs:   # cargar o soltar algo mientras se mira también deja diferencias: solo cuenta lo que sigue
        time.sleep(CONFIRM_S)
        still = {_diff_id(d) for d in examine(pid, turn)[0]}
        diffs = [d for d in diffs if _diff_id(d) in still]
    if (diffs or libs) and born is not None and not _same(pid, born):
        return [], True
    out = [_library_finding(pid, exe, d) for d in libs]
    if diffs:
        out.insert(0, _code_finding(pid, exe, auth, diffs, started))
    return out + extra, seen and whole[0]


def sweep(sets: dict | None = None, now: float | None = None) -> list[dict]:
    if platform.machine() not in MACHINES or not os.path.exists(f"{PROC}/self/maps"):
        return []
    now = time.monotonic() if now is None else now
    known = {k: set((sets or {}).get(k) or ()) for k in (CODE_SET, LIB_SET)}
    _state["hashed"] = 0
    t0 = time.thread_time()
    for pid in _queue(now):
        rec = _procs[pid]
        try:
            rec["loaded"] = _loaded(pid)
            found, whole = check(pid, rec["exe"], rec["auth"], rec["born"], rec["turn"])
        except OSError:   # ya no está, o no se deja mirar: en la siguiente vuelta
            found, whole = [], True
        rec["turn"] += 1
        rec["next"] = now + (REVIEW_S if whole else RETRY_S)
        rec["found"] = found
        if time.thread_time() - t0 >= CPU_PER_SWEEP_S:
            break
    out: dict[str, dict] = {}
    for rec in _procs.values():   # lo visto se sigue diciendo hasta que el proceso se repasa o se va
        for f in rec["found"]:
            t = f.get("target") or {}
            if t.get("item") not in known.get(t.get("set"), ()):
                out.setdefault(f["fp_key"], f)
    return list(out.values())
