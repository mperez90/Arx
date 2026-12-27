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

Solo avisa. Reparto: cada proceso se mira al arrancar, cuando carga algo y cada REVIEW_S, los que autentican delante. El
trabajo va por pasos (generadores): al gastar la CPU del barrido se deja donde está y sigue en el siguiente. Lo que no se
pudo leer entero no se juzga, y una diferencia se dice cuando se ve otra vez."""
from __future__ import annotations

import errno
import hashlib
import os
import platform
import struct
import time
from array import array
from bisect import bisect_right
from collections import OrderedDict
from itertools import compress
from operator import or_

from arx.i18n import tr
from arx.modules import fusefence, proctable, statsig, vitals

PROC = "/proc"
CODE_KIND, LIB_KIND = "process_code_changed", "auth_library_unknown"
CODE_SET, LIB_SET = "process_code", "auth_libraries"

REVIEW_S = 300.0          # cada proceso se vuelve a mirar entero
CPU_PER_SWEEP_S = 0.04    # tiempo de CPU por barrido
SLICE_MIN_S = 0.01        # y lo que se avanza siempre, aunque la cola se haya llevado lo demás
TURNS_MAX = 10            # barridos seguidos con el mismo proceso antes de dejar pasar a los demás
RETRY_S = 20.0            # lo que quedó sin ver (el gestor de paquetes trabajando, algo que cambió) se repite antes
CONFIRM_S = 2.0           # una diferencia se cuenta si sigue ahí pasado esto (más que uprobes.MISS_S)
CONFIRMS_MAX = 3          # veces seguidas que se vuelve antes por diferencias que no se repiten
HASH_PER_SWEEP = 16 << 20   # bytes de bibliotecas nuevas que se resumen por barrido
ELF_BYTES = 16 << 20      # lo que se guarda de los ELF ya leídos
SYMBOL_BYTES = 32 << 20   # tablas de símbolos a la vez, mientras se mira un proceso
FILES_OPEN = 4            # ficheros abiertos a la vez
VERDICT_MAX, SHAS_MAX = 1024, 256
SLOTS_MAX = 200_000       # huecos de un objeto
TABLE_MAX = 32 << 20      # bytes de una tabla de un ELF: con una mayor, no se juzga
BUCKETS_MAX = 1 << 20
NAME_MAX = 1 << 16
RUN_PAGES = 16            # páginas propias que se comparan de una vez
CHANGES_MAX = 16
JOBS_MAX = 8              # procesos a medio mirar a la vez; los que autentican tienen otro tanto
WHOLE_FILE = 1 << 28      # de una biblioteca mayor se resume el principio, y cuenta también su firma
SHOWN = 5

AUTH_NAMES = frozenset({
    "sshd", "sshd-session", "sshd-auth", "sudo", "sudo-rs", "su", "su-rs", "runuser", "login", "systemd-logind", "polkitd",
    "cron", "crond", "atd", "vsftpd", "dropbear", "cockpit-session", "gdm-session-worker", "sssd_pam", "sssd_be", "winbindd",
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
_shas: OrderedDict = OrderedDict()       # firma -> sha256 de una biblioteca que no cuadra
_procs: dict[int, dict] = {}
_state = {"serial": 0, "hashed": 0, "held": 0, "listeners": set()}
HOLD = object()   # un paso que no puede seguir en este barrido


def reset() -> None:
    for rec in _procs.values():
        if rec["job"] is not None:
            rec["job"].close()
    for known in (_elfs, _verdicts, _shas, _procs):
        known.clear()
    _state.update(serial=0, hashed=0, held=0, listeners=set())


def finish(steps):
    """El resultado de un trabajo por pasos, de una vez."""
    while True:
        try:
            if next(steps) is HOLD:
                _state["hashed"] = 0
        except StopIteration as done:
            return done.value


def _remember(known: OrderedDict, key, value, limit: int) -> None:
    known[key] = value
    known.move_to_end(key)
    while len(known) > limit:
        known.popitem(last=False)


def _keep(sig: tuple, elf) -> None:
    """Guarda un ELF ya leído; sobran los que hace más que no se usan, por lo que ocupan sus tablas."""
    old = _elfs.pop(sig, None)
    _state["held"] += _size(elf) - (_size(old) if old else 0)
    _elfs[sig] = elf
    while _state["held"] > ELF_BYTES and len(_elfs) > 1:
        _state["held"] -= _size(_elfs.popitem(last=False)[1])


def _size(elf) -> int:
    return 512 if elf is None else elf.size()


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
                 "serial", "lo", "hi", "top")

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
        self.slots, self.syms, self.init = array("Q"), array("I"), array("Q")
        self.good_to, self.good_at, self.groups, self.top = array("I"), array("Q"), (), 0
        _state["serial"] += 1
        self.serial = _state["serial"]

    def size(self) -> int:
        return 2048 + 32 * len(self.slots) + 200 * len(self.groups)

    def offset(self, vaddr: int | None) -> int | None:
        for va, off, fsz, _m, _f in self.loads if vaddr is not None else ():
            if va <= vaddr < va + fsz:
                return vaddr - va + off
        return None

    def fill(self, read):
        """Los huecos, por pasos."""
        jump, glob, irel = RELOCS[self.machine]
        found: dict[int, int] = {}
        for start, size in (("RELA", "RELASZ"), ("JMPREL", "PLTRELSZ")):
            at, n = self.offset(self.dyn.get(DT[start])), self.dyn.get(DT[size], 0)
            if at is None or not 24 <= n <= TABLE_MAX:
                continue
            table = yield from _pull(read, at, n - n % 24)
            for i in range(0, len(table), 24 * 1024):
                yield
                for where, info, _add in struct.iter_unpack("<QQq", table[i:i + 24 * 1024]):
                    kind = info & 0xFFFFFFFF
                    if where & 7 or kind not in (jump, glob, irel):
                        continue
                    if kind == irel:
                        found[where] = NO_SYM
                    elif info >> 32:
                        found[where] = info >> 32
                if len(found) >= SLOTS_MAX:
                    break
        order = sorted(found)[:SLOTS_MAX]
        yield
        slots, syms = array("Q", order), array("I", [found[w] for w in order])
        yield
        self.top = max((s for s in syms if s != NO_SYM), default=0)
        groups: list[list[int]] = []   # [dirección, bytes, primer hueco, último + 1]
        for i, w in enumerate(order):
            if not i & 1023:
                yield
            if groups and w - (groups[-1][0] + groups[-1][1]) <= 64:
                groups[-1][1], groups[-1][3] = w + 8 - groups[-1][0], i + 1
            else:
                groups.append([w, 8, i, i + 1])
        init = array("Q", bytes(8 * len(order)))
        for lo, n, first, last in groups:
            at = self.offset(lo)
            raw = read(at, n) if at is not None else b""
            for i in range(first, last):
                if not i & 1023:
                    yield
                rel = order[i] - lo
                if rel + 8 <= len(raw):
                    init[i] = int.from_bytes(raw[rel:rel + 8], "little")
        # el último destino bueno de cada hueco: (número del objeto, desplazamiento). Otro proceso con los mismos
        # ficheros, en otras direcciones, se comprueba sin volver a buscar ningún nombre
        self.good_to, self.good_at = array("I", bytes(4 * len(order))), array("Q", bytes(8 * len(order)))
        self.slots, self.syms, self.init, self.groups = slots, syms, init, tuple(map(tuple, groups))

    def exec_segments(self):
        return [s for s in self.loads if s[4] & PF_X and not s[4] & PF_W and s[2]]


def _exact(read, at: int, n: int) -> bytes:
    raw = read(at, n)
    if len(raw) != n:
        raise ValueError("truncated ELF")
    return raw


def _pull(read, at: int, n: int):
    """Una tabla entera, a trozos."""
    out = bytearray()
    while len(out) < n:
        out += _exact(read, at + len(out), min(n - len(out), 1 << 20))
        yield
    return bytes(out)


class Symbols:
    """Las tablas de símbolos de un ELF mientras se examina un proceso; después se sueltan. Si no caben o están cortadas,
    ValueError: con media tabla no se sabe a dónde podía ir cada función."""

    def __init__(self, elf: Elf, read):
        self.read, self.elf = read, elf
        self.syms = self.strs = b""
        self.buckets = self.chain = array("I")
        self.first, self.count, self.gnu = 0, 0, True
        self._exports: frozenset | None = None

    def load(self):
        read, elf, d = self.read, self.elf, self.elf.dyn
        sym, names = elf.offset(d.get(DT["SYMTAB"])), elf.offset(d.get(DT["STRTAB"]))
        at, old = elf.offset(d.get(DT["GNU_HASH"])), elf.offset(d.get(DT["HASH"]))
        if at is not None:
            n, self.first, bloom, _s = struct.unpack("<IIII", _exact(read, at, 16))
            if n > BUCKETS_MAX or 8 * bloom > TABLE_MAX:
                raise ValueError("table too big")
            self.buckets = array("I", (yield from _pull(read, at + 16 + 8 * bloom, 4 * n)))
            top = max(self.buckets, default=0)
            self.count = self.first
            if top >= self.first and top:
                self.chain = yield from self._chain(at + 16 + 8 * bloom + 4 * n, top - self.first)
                self.count = self.first + len(self.chain)
        elif old is not None:
            n, self.count = struct.unpack("<II", _exact(read, old, 8))
            if n > BUCKETS_MAX or 24 * self.count > TABLE_MAX:
                raise ValueError("table too big")
            self.buckets = array("I", (yield from _pull(read, old + 8, 4 * n)))
            self.chain, self.gnu = array("I", (yield from _pull(read, old + 8 + 4 * n, 4 * self.count))), False
        if elf.top:
            self.count = max(self.count, 1 + elf.top)
        size = d.get(DT["STRSZ"], 0)
        if 24 * self.count > TABLE_MAX or size > TABLE_MAX:
            raise ValueError("table too big")
        if names is not None:
            self.strs = yield from _pull(read, names, size)
        if sym is not None:
            self.syms = yield from _pull(read, sym, 24 * self.count)
        return self

    def size(self) -> int:
        return 1024 + len(self.syms) + len(self.strs) + 4 * (len(self.buckets) + len(self.chain)) + \
            64 * len(self._exports or ())

    def _chain(self, at: int, last: int):
        out = array("I")
        while 24 * len(out) < TABLE_MAX:
            raw = self.read(at + 4 * len(out), 1 << 14)
            raw = raw[:len(raw) & ~3]
            if not raw:
                break
            out.frombytes(raw)
            for i in range(max(last, len(out) - len(raw) // 4), len(out)):
                if out[i] & 1:
                    return out[:i + 1]
            yield
        raise ValueError("bad hash table")

    def _row(self, i: int) -> tuple | None:
        return struct.unpack_from("<IBBHQQ", self.syms, i * 24) if 0 <= i < len(self.syms) // 24 else None

    def at(self, i: int) -> tuple | None:
        """(nombre, tipo, ¿definido?, valor) del símbolo i."""
        s = self._row(i)
        if s is None:
            return None
        end = self.strs.find(b"\0", s[0], s[0] + NAME_MAX)
        return self.strs[s[0]:end] if end >= 0 else b"", s[1] & 15, s[3] != 0, s[4]

    def find(self, name: bytes):
        """[(tipo, ¿definido?, valor)] de ese nombre, en todas sus versiones. Por pasos: una cadena puede ser larga."""
        out: list[tuple] = []
        if not self.buckets or not name:
            return out
        h = gnu_hash(name) if self.gnu else _sysv_hash(name)
        i, whole, seen = self.buckets[h % len(self.buckets)], name + b"\0", 0
        last = len(self.chain) + (self.first if self.gnu else 0)
        while i and (i >= self.first or not self.gnu) and i < last and seen < len(self.chain):
            seen += 1
            if not seen & 1023:
                yield
            c = self.chain[i - self.first] if self.gnu else 0
            if (not self.gnu or (c ^ h) >> 1 == 0) and (s := self._row(i)) and self.strs.startswith(whole, s[0]):
                out.append((s[1] & 15, s[3] != 0, s[4]))
            if c & 1:
                break
            i = i + 1 if self.gnu else self.chain[i]
        return [s for s in out if s[1] or s[2]]

    def exports(self):
        """Dónde empieza cada función exportada."""
        if self._exports is None:
            got: set[int] = set()
            func = bytes(1 if t & 15 in (FUNC, IFUNC) else 0 for t in range(256))
            for i in range(0, len(self.syms), 24 * 4096):
                part = self.syms[i:i + 24 * 4096]
                here = map(or_, part[6::24], part[7::24])
                both = [a and b for a, b in zip(part[4::24].translate(func), here)]
                got.update(compress(array("Q", part)[1::3], both))
                yield
            self._exports = frozenset(got)
        return self._exports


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
    __slots__ = ("path", "deleted", "key", "base", "elf", "st", "rng", "has", "piece")

    def __init__(self, m: Map, base: int, elf: Elf, st):
        self.path = m.path.removesuffix(" (deleted)")
        self.deleted, self.key, self.base, self.elf, self.st = m.path.endswith(" (deleted)"), m.key, base, elf, st
        self.rng, self.has, self.piece = m.rng, set(), False

    def whole(self) -> bool:
        """¿Está cargado? El enlazador pone todos sus segmentos: al menos dos, si su fichero da contenido a más de uno."""
        filed = sum(1 for _va, _off, fsz, _msz, _fl in self.elf.loads if fsz)
        return len(self.has - {"x"}) >= 2 or filed == 1 and "x" in self.has

    @property
    def name(self) -> str:
        return os.path.basename(self.path)


def mappings(pid: int) -> list[Map]:
    return finish(_mappings(pid))


def _mappings(pid: int):
    out: list[Map] = []
    with open(f"{PROC}/{int(pid)}/maps", encoding="utf-8", errors="surrogateescape", newline="\n") as f:
        for n, line in enumerate(f, 1):
            if not n & 255:
                yield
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


def _missing(e: OSError) -> bool:
    return e.errno in (errno.ENOENT, errno.ESRCH)


class Proc:
    """Lo que se lee de un proceso, con sus descriptores: entre dos barridos y al acabar no queda ninguno abierto."""

    def __init__(self, pid: int):
        self.pid, self.dir = int(pid), f"{PROC}/{int(pid)}"
        self.maps: list[Map] = []
        self._starts: list[int] = []
        self._files: OrderedDict = OrderedDict()
        self._symbols: OrderedDict = OrderedDict()
        self._mem = self._pagemap = None
        self._readable: dict = {}   # fichero cargado -> ¿se puede leer sin esperar a quien lo sirve?
        self._targets: dict = {}
        self.vdso = (0, 0)
        self.stale = False   # algo cambió mientras se miraba
        self.refused: OSError | None = None   # un fichero cargado que no se dejó leer
        self.objs: list[Obj] = []
        self.pieces: list[Obj] = []   # código de un fichero en otro sitio, sin el resto del objeto

    def read_maps(self):
        self.maps = yield from _mappings(self.pid)
        self._starts = [m.lo for m in self.maps]
        self.vdso = next(((m.lo, m.hi) for m in self.maps if m.path == "[vdso]"), (0, 0))

    def load(self):
        """Lo cargado, por pasos."""
        if not self.maps:
            yield from self.read_maps()
        self._open_mem()
        self.objs, self.pieces = yield from self._objects()
        self._obj = sorted(self.objs, key=lambda o: o.base + o.elf.lo)
        self._obj_lo = [o.base + o.elf.lo for o in self._obj]

    def __enter__(self):
        try:
            finish(self.load())
        except BaseException:
            self.rest()
            raise
        return self

    def __exit__(self, *_a):
        self.rest()
        self._symbols.clear()

    def drop_tables(self) -> None:
        self._symbols.clear()
        self._targets = {}

    def rest(self) -> None:
        """Cierra lo abierto; si se sigue leyendo, se vuelve a abrir."""
        while self._files:
            self._files.popitem()[1].close()
        for fd in (self._mem, self._pagemap):
            if fd is not None and fd >= 0:
                os.close(fd)
        self._mem = self._pagemap = None

    # lecturas
    def _open_mem(self) -> int:
        if self._mem is None:
            self._mem = os.open(f"{self.dir}/mem", os.O_RDONLY | os.O_CLOEXEC)
        return self._mem

    def mem(self, at: int, n: int) -> bytes:
        """b"" si no se puede leer: más allá del final del fichero, o de un sistema de ficheros al que no se pregunta."""
        fd = self._open_mem()
        if not self.readable(at, at + n):
            return b""
        try:
            return os.pread(fd, n, at)
        except (OSError, OverflowError):
            return b""

    def readable(self, lo: int, hi: int) -> bool:
        """La memoria de un fichero que sirve otro proceso (FUSE) no se lee: habría que esperarlo."""
        for i in range(max(bisect_right(self._starts, lo) - 1, 0), len(self.maps)):
            m = self.maps[i]
            if m.lo >= hi:
                break
            if not m.key or m.hi <= lo:
                continue
            if m.key not in self._readable:
                try:
                    fusefence.proc_stat(self.link(m.rng))
                    self._readable[m.key] = True
                except OSError as e:
                    self.stale = self.stale or _missing(e)
                    self._readable[m.key] = False
            if not self._readable[m.key]:
                return False
        return True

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
        except (OSError, OverflowError):
            return None
        return raw if len(raw) == pages * 8 else None

    def link(self, rng: str) -> str:
        return f"{self.dir}/map_files/{rng}"

    def _fd(self, key, rng: str) -> int:
        f = self._files.get(key)
        if f is None:
            f = self._files[key] = fusefence.proc_open(self.link(rng))
            while len(self._files) > FILES_OPEN:
                self._files.popitem(last=False)[1].close()
        return f.fileno()

    def file(self, key, rng: str):
        """read(desde, bytes) del fichero que está cargado ahí."""
        def read(at: int, n: int) -> bytes:
            try:
                return os.pread(self._fd(key, rng), n, at) if n > 0 else b""
            except OverflowError:
                return b""
        return read

    def is_still(self, rng: str, sig: tuple) -> None:
        """OSError si ahí ya no está ese fichero, tal cual: lo leído en varios barridos no sería de uno solo."""
        if _signature(fusefence.proc_stat(self.link(rng))) != sig:
            raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), rng)

    def symbols(self, o: Obj) -> Symbols | None:
        return finish(self.tables(o))

    def tables(self, o: Obj):
        """Las tablas de símbolos de ese objeto; None si no se pueden leer enteras."""
        serial = o.elf.serial
        if serial in self._symbols:
            self._symbols.move_to_end(serial)
            return self._symbols[serial]
        try:
            got = yield from Symbols(o.elf, self.file(o.key, o.rng)).load()
            self.is_still(o.rng, _signature(o.st))
        except (OSError, ValueError, struct.error) as e:
            self.stale = self.stale or isinstance(e, OSError) and _missing(e)
            got = None
        self._symbols[serial] = got
        while len(self._symbols) > 1 and sum(s.size() for s in self._symbols.values() if s) > SYMBOL_BYTES:
            self._symbols.popitem(last=False)
        return got

    def targets(self, o: Obj):
        """A dónde llevan los huecos de ese objeto."""
        if (o.elf.serial, o.base) not in self._targets:
            got: set[int] = set()
            for lo, n, _f, _l in o.elf.groups:
                raw = self.mem(o.base + lo, n)
                if len(raw) == n:
                    got.update(array("Q", raw))
                yield
            self._targets = {(o.elf.serial, o.base): got}
        return self._targets[o.elf.serial, o.base]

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
        """(Elf, stat) de lo cargado en ese rango; (None, stat) si no es un ELF."""
        st = fusefence.proc_stat(self.link(m.rng))
        sig = _signature(st)
        if sig in _elfs:
            _elfs.move_to_end(sig)
            return _elfs[sig], st
        read = self.file(m.key, m.rng)
        try:
            elf = Elf(read)
            yield from elf.fill(read)
        except (ValueError, struct.error):
            elf = None
        self.is_still(m.rng, sig)
        if not statsig.racy(statsig.sig(st)):
            _keep(sig, elf)
        return elf, st

    def _objects(self):
        """(los ELF cargados, uno por cada vez que lo están; los trozos de código sueltos). Un fichero que solo se ha
        mapeado para leerlo no cuenta. Un trozo suelto no tiene tablas ni datos en su sitio: libffi, por ejemplo, vuelve a
        poner en otra dirección una página suya, una por cada tanda de funciones de retorno."""
        count: dict = {}
        for m in self.maps:
            if m.key:
                count[m.key] = count.get(m.key, 0) + (2 if "x" in m.perms else 1)
        page, out, known, at = _page(), [], {}, {}
        for n, m in enumerate(self.maps):
            if not n & 63:
                yield
            if not m.key or count[m.key] < 2 or not m.path.startswith("/"):
                continue
            if m.key not in known:
                try:
                    known[m.key] = yield from self._elf(m)
                    self._readable[m.key] = True
                except OSError as e:
                    if _missing(e):
                        self.stale = True   # desapareció mientras se miraba: con otro de sus tramos, o en otro momento
                        continue
                    known[m.key] = None, None   # un dispositivo, o un sistema de ficheros al que no se pregunta
                    self.refused = e
            elf, st = known[m.key]
            if elf is None:
                continue
            here = next((o for i, b in self._fits(elf, m, page) if (o := at.get((m.key, b))) and not o.has.add(i)), None)
            if here is None:
                base = self._base(elf, m, page)
                i = next((i for i, b in self._fits(elf, m, page) if b == base), None)
                if base is None or i is None:
                    continue
                here = at[m.key, base] = Obj(m, base, elf, st)
                here.has.add(i)
                out.append(here)
            if "x" in m.perms:
                here.has.add("x")
        loaded, pieces = [], []
        for o in out:
            if o.whole():
                loaded.append(o)
            elif "x" in o.has:
                o.piece = True
                pieces.append(o)
        return loaded, pieces

    @staticmethod
    def _fits(elf: Elf, m: Map, page: int) -> list[tuple[int, int]]:
        """(segmento, base) por cada segmento que puede ser ese tramo."""
        return [(i, m.lo - (va + m.off - off)) for i, (va, off, fsz, _msz, _fl) in enumerate(elf.loads)
                if off // page * page <= m.off < off + max(fsz, 1)]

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


# ── las tablas de saltos ─────────────────────────────────────────────────────
def _check_slots(p: Proc, main: Obj | None, out: list):
    where = {o.elf.serial: o.base for o in p.objs}
    dup = len(where) != len(p.objs)   # el mismo fichero cargado dos veces (dlmopen): sin el atajo
    for o in p.objs:
        e, left = o.elf, []
        yield
        for lo, n, first, last in e.groups:
            raw = p.mem(o.base + lo, n)
            if len(raw) != n:
                continue
            vals = array("Q", raw)
            for i in range(first, last):
                if not i & 63:
                    yield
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
                left.append((v, i))
        if not left:
            continue
        # primero los nombres, que están en este objeto, y después cada destino de una vez: dos tablas grandes que no
        # caben juntas se leen una vez, no una por hueco
        mine = (yield from p.tables(o)) if any(e.syms[i] != NO_SYM for _v, i in left) else None
        names = {}
        for n, (_v, i) in enumerate(left):
            if not n & 255:
                yield
            names[i] = mine.at(e.syms[i]) if mine and e.syms[i] != NO_SYM else None
        for n, (v, i) in enumerate(sorted(left)):
            if not n & 63:
                yield
            t = p.obj_at(v)
            bad = yield from _slot(p, o, i, v, t, main, names[i])
            if bad is None:
                if t is not None:
                    e.good_to[i], e.good_at[i] = t.elf.serial, v - t.base
                elif p.vdso[0] <= v < p.vdso[1]:
                    e.good_to[i], e.good_at[i] = VDSO, v - p.vdso[0]
            elif bad:
                out.append(bad)
                if len(out) >= CHANGES_MAX:   # con estas basta: el resto no cambia lo que se dice
                    return


def _in_text(o: Obj, v: int) -> bool:
    return any(o.base + va <= v < o.base + va + msz for va, _off, _f, msz, fl in o.elf.loads if fl & PF_X)


def _slot(p: Proc, o: Obj, i: int, v: int, t: Obj | None, main: Obj | None, sym: tuple | None):
    """None si ese hueco lleva a donde el enlazador lo pudo llevar; {} si no es una función (no se juzga); si no, la
    diferencia. `sym`: lo que pide, según la tabla de su objeto."""
    vdso = p.vdso[0] <= v < p.vdso[1]
    if o.elf.syms[i] == NO_SYM:   # IRELATIVE: lo eligió el propio objeto
        if vdso or t is o and _in_text(o, v):
            return None
        s = (yield from p.tables(t)) if t else None
        if t and (s is None or v - t.base in (yield from s.exports())):
            return {} if s is None else None
        return _change("slot", p, o, o.elf.slots[i], v, t, "")
    if sym is None or not sym[0]:
        return {}
    if sym[1] not in (NOTYPE, FUNC, IFUNC):
        o.elf.good_to[i] = DATA
        return {}
    name, kind, defined, value = sym
    if t is not None:
        s = yield from p.tables(t)
        if s is None:
            return {}
        for k, there, val in (yield from s.find(name)):
            if there and k == IFUNC and _in_text(t, v):
                return None
            if t.base + val == v and (there or t is main):
                return None
        if t is o and defined and o.base + value == v:
            return None
    if vdso or kind == NOTYPE:
        for other in p.objs:
            s = yield from p.tables(other)
            if s is None:
                return {}
            for k, there, _val in (yield from s.find(name)):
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
def _own_pages(p: Proc, o: Obj, seg: tuple, page: int):
    """Las páginas de ese segmento que no son la caché de su fichero: (desde, hasta), en trozos; None entre medias."""
    va, off, fsz, _msz, _fl = seg
    lo, hi = (o.base + va) // page * page, o.base + va + fsz
    for i in range(max(bisect_right(p._starts, lo) - 1, 0), len(p.maps)):
        m = p.maps[i]
        if m.lo >= hi:
            break
        a, b = max(m.lo, lo), min(m.hi, (hi + page - 1) // page * page)
        if a >= b or m.perms.startswith("---"):
            continue
        same = m.key == o.key and m.lo - m.off == o.base + va - off
        if o.piece and not same:   # lo de al lado no es suyo
            continue
        while a < b:
            end = min(b, a + 4096 * page)
            raw = p.pagemap(a, (end - a) // page) if same else None
            # otra cosa en ese sitio, o sin pagemap: se compara entero
            own = raw[7::8].translate(_OWN_PAGE) if raw is not None else b"\1" * ((end - a) // page)
            yield None
            at = own.find(1)
            while at >= 0:
                n = own.find(0, at, at + RUN_PAGES)
                n = min(at + RUN_PAGES, len(own)) if n < 0 else n
                yield a + at * page, a + n * page
                at = own.find(1, n)
            a = end


def _check_text(p: Proc, out: list):
    page = _page()
    for o in (*p.objs, *p.pieces):
        if o.elf.textrel:
            continue
        for seg in o.elf.exec_segments():
            va, off, fsz = seg[:3]
            lo, hi = o.base + va, o.base + va + fsz
            read = p.file(o.key, o.rng)
            for run in _own_pages(p, o, seg, page):
                yield
                if run is None:
                    continue
                a, b = max(run[0], lo), min(run[1], hi)
                disk = read(a - lo + off, b - a)
                if not disk:   # más allá del final del fichero
                    break
                if p.mem(a, b - a) == disk:
                    continue
                bad = yield from _check_pages(p, o, a, b, a - lo + off, page)
                if bad:
                    out.append(bad)
                    if len(out) >= CHANGES_MAX:
                        return
                    if bad["what"] == "code":
                        break


def _check_pages(p: Proc, o: Obj, a: int, b: int, off: int, page: int):
    """La primera página de ese trozo que no es la de su fichero."""
    read = p.file(o.key, o.rng)
    while a < b:
        end = min(b, a // page * page + page)
        live, disk = p.mem(a, end - a), read(off, end - a)
        yield
        if not live and disk and not p.readable(a, end) and not p.stale:
            return _change("code", p, o, a - o.base, None, None, "")   # hay otro fichero encima, y no se puede leer
        if live != disk and len(live) == len(disk):
            bad = yield from _explain(p, o, a, off, live, disk)
            if bad:
                return bad
        a, off = end, off + end - a
    return None


def _explain(p: Proc, o: Obj, addr: int, off: int, live: bytes, disk: bytes):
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
            if to is not None and (yield from _direct_plt(p, o, addr + i - o.base, to)):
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


def _direct_plt(p: Proc, o: Obj, at: int, to: int):
    """glibc puede cambiar cada entrada de la PLT por un salto directo (glibc.cpu.plt_rewrite): vale en su PLT, que el
    objeto declara, si lleva a donde lleva alguno de sus huecos."""
    if o.piece:   # sus huecos no están ahí
        return False
    plt, size = o.elf.dyn.get(0x70000000), o.elf.dyn.get(0x70000001, 0)
    return plt is not None and plt <= at < plt + size and to in (yield from p.targets(o))


def _examine(p: Proc):
    """Las diferencias del código y de las tablas de saltos de un proceso ya cargado."""
    slots: list[dict] = []
    text: list[dict] = []
    if platform.machine() in MACHINES:
        want = MACHINES[platform.machine()]
        p.objs = [o for o in p.objs if o.elf.machine == want]
        p.pieces = [o for o in p.pieces if o.elf.machine == want]
    exe = _exe(p.pid)
    main = next((o for o in p.objs if o.path == exe or o.elf.etype == ET_EXEC), p.objs[0] if p.objs else None)
    yield from _check_slots(p, main, slots)
    yield from _check_text(p, text)
    return slots + text


def examine(pid: int, visit=None) -> tuple[list[dict], bool]:
    """(diferencias, ¿se vio entero?) del código y de las tablas de saltos de un proceso. OSError si ya no está. `visit`
    recibe los objetos cargados."""
    with Proc(pid) as p:
        out = finish(_examine(p))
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


def _gone(p: Proc, o: Obj, started: float):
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
        same = yield from _as_installed(p, o)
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


def _as_installed(p: Proc, o: Obj):
    """Si lo cargado tiene, byte a byte, lo que hoy hay en su ruta: "ok" o "modified", según sea o no lo de su paquete.
    None si es otra cosa. Volver a instalar la misma versión cambia el fichero por otro igual, y en el registro del
    gestor eso no es un cambio de versión."""
    from arx.modules import provenance
    owner = _owner(o.path)
    if owner is None:
        return None
    size, loaded = o.st.st_size, p.file(o.key, o.rng)
    try:
        with fusefence.proc_open(o.path) as f:
            if os.fstat(f.fileno()).st_size != size or size > WHOLE_FILE:
                return None
            yield from _room(2 * size)
            for at in range(0, size, 1 << 20):
                part = os.pread(f.fileno(), 1 << 20, at)
                if not part or part != loaded(at, 1 << 20):
                    return None
                yield
    except OSError:
        return None
    # es el mismo contenido: se juzga igual que si el proceso tuviera cargado el de hoy
    return "modified" if provenance.intact(owner[0], owner[1]) is False else "ok"


def _library(p: Proc, o: Obj, started: float, auth: bool):
    """"ok", "wait", "unsure", "unknown" (de ningún paquete) o "modified" (no es la que instaló su paquete)."""
    try:
        now = fusefence.proc_stat(o.path)
        same = (now.st_dev, now.st_ino) == (o.st.st_dev, o.st.st_ino)
    except OSError:
        same = False
    if o.deleted or not same:
        return (yield from _gone(p, o, started)) if auth else "ok"
    owner = _owner(o.path)
    if owner is None:
        return "unknown" if auth else "ok"
    return "modified" if (yield from _as_packaged(p, o, owner)) is False else "ok"


def _as_packaged(p: Proc, o: Obj, owner: tuple[str, str]):
    """Lo de provenance.intact; una biblioteca grande, a trozos y entre varios barridos."""
    from arx.modules import keptcontent, provenance
    if keptcontent.packaged(o.st):
        return True
    size = o.st.st_size
    if size <= HASH_PER_SWEEP:
        yield from _room(size)
        return provenance.intact(*owner)
    want = provenance.expected_digests(*owner)
    if not want:
        return None
    read, sums = p.file(o.key, o.rng), {algo: hashlib.new(algo, usedforsecurity=False) for algo, _hex in want}
    for at in range(0, size, 1 << 20):
        if not at % HASH_PER_SWEEP:
            yield from _room(min(size - at, HASH_PER_SWEEP))
        block = read(at, 1 << 20)
        for h in sums.values():
            h.update(block)
        yield
    p.is_still(o.rng, _signature(o.st))
    return any((algo, h.hexdigest()) in want for algo, h in sums.items())


def _libraries(p: Proc, exe: str | None, started: float | None, auth: bool, out: list):
    """Añade a `out` las que no cuadran. False si queda alguna por mirar."""
    from arx.modules import containers, pkgdb, provenance
    todo, files = [], set()
    for o in p.objs:
        if o.path == exe or (o.st.st_dev, o.st.st_ino) in files:
            continue
        files.add((o.st.st_dev, o.st.st_ino))
        sig = (_signature(o.st), o.path, auth)
        if _verdicts.get(sig) == "ok":
            _verdicts.move_to_end(sig)
        else:
            todo.append((o, sig))
    if not todo or started is None or not provenance.available() or containers.of_pid(p.pid) or _other_root(p.pid):
        return True
    if _packages_moving():
        return False
    done = True
    try:
        paths = [o.path for o, _s in todo if not o.deleted]
        for i in range(0, len(paths), 256):   # una pregunta para muchas
            yield
            pkgdb.owners(paths[i:i + 256])
        for o, sig in todo:
            yield
            got = yield from _library(p, o, started, auth)
            if got == "ok":
                if not statsig.racy(statsig.sig(o.st)):
                    _remember(_verdicts, sig, got, VERDICT_MAX)
            elif got == "wait" or _packages_moving():   # si el gestor empezó entre medias, lo visto es de antes y de después
                done = False
            else:
                out.append({"what": got, "object": o.path, "deleted": o.deleted, "sha256": (yield from _summary(p, o))})
    except provenance.NoAnswer:
        return False
    return done


def _packages_moving() -> bool:
    from arx.modules import pkgtx, response
    return bool(response._package_manager_running() or pkgtx.open_now())


def _other_root(pid: int) -> bool:
    """¿Tiene otra raíz (un contenedor, un chroot)? Los paquetes de aquí no dicen nada de sus ficheros."""
    try:
        a, b = fusefence.proc_stat(f"{PROC}/{pid}/root"), os.stat("/")
    except OSError:
        return True
    return (a.st_dev, a.st_ino) != (b.st_dev, b.st_ino)


def _room(size: int):
    """Espera al barrido en que quepa leer eso; lo que no cabe en ninguno va solo en uno."""
    while _state["hashed"] and _state["hashed"] + size > HASH_PER_SWEEP:
        yield HOLD
    _state["hashed"] += size


def _summary(p: Proc, o: Obj):
    """El sha256 de lo cargado; una vez por fichero."""
    sig = _signature(o.st)
    if sig in _shas:
        _shas.move_to_end(sig)
        return _shas[sig]
    size, read, h = o.st.st_size, p.file(o.key, o.rng), hashlib.sha256()
    yield from _room(min(size, WHOLE_FILE))
    for at in range(0, min(size, WHOLE_FILE), 1 << 20):
        h.update(read(at, 1 << 20))
        yield
    if size > WHOLE_FILE:
        h.update(repr(sig).encode())
    if not statsig.racy(statsig.sig(o.st)):
        _remember(_shas, sig, h.hexdigest(), SHAS_MAX)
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
    """Los pids con un puerto a la escucha; si esta vez no se puede leer la lista, los de la última."""
    from arx.modules import portwatch, recon
    try:
        inodes = {str(i) for _h, _p, i in portwatch.listening()}
    except OSError:
        return _state["listeners"]
    owners = recon._socket_inode_owners() if inodes else {}
    _state["listeners"] = {pid for i in inodes for pid, _exe_path in owners.get(i, ())}
    return _state["listeners"]


def _loaded(maps: list[Map]) -> int:
    return hash(tuple((m.lo, m.key) for m in maps if m.key and "x" in m.perms))


def _record(born, size, exe: str, now: float) -> dict:
    return {"born": born, "size": size, "exe": exe, "auth": is_auth(exe), "loaded": None, "next": now, "job": None,
            "runs": 0, "late": False, "fails": 0, "moved": 0, "confirms": 0, "pending": set(), "code": {}, "libs": {},
            "extra": [], "found": []}


def _close(rec: dict) -> None:
    if rec["job"] is not None:
        rec["job"].close()
    rec.update(job=None, runs=0, late=False)


def _queue(now: float) -> list[int]:
    """Los pids por mirar en este barrido: los que autentican delante; después lo que está a medias y lo que lleva más
    esperando. Lo que ha tardado mucho va al final, por turnos."""
    listeners, me, seen, todo = _listeners(), os.getpid(), set(), []
    for pid in proctable.pids():
        exe = _exe(pid)
        if pid == me or not exe or not (is_auth(exe) or pid in listeners):
            continue
        f = proctable.stat_fields(pid)
        if not f or len(f) < 21:
            continue
        seen.add(pid)
        born, size = f[19], f[20]
        rec = _procs.get(pid)
        if rec is None or rec["born"] != born or rec["exe"] != exe:
            if rec is not None:
                _close(rec)
            rec = _procs[pid] = _record(born, size, exe, now)
        grown = rec["size"] != size and rec["loaded"] is not None and not rec["fails"]
        if rec["job"] is not None or now >= rec["next"] or grown:
            due = min(rec["next"], now)
            todo.append((not rec["auth"] or rec["late"], rec["job"] is None or rec["late"], due, pid))
    for pid in [q for q in _procs if q not in seen]:
        _close(_procs.pop(pid))
    return [t[-1] for t in sorted(todo)]


def _same(pid: int, born, exe: str) -> bool:
    """¿Sigue siendo ese proceso, con ese programa?"""
    f = proctable._read_stat(pid)
    return bool(f) and len(f) > 19 and f[19] == born and \
        (proctable._read_exe(pid) or "").removesuffix(" (deleted)") == exe


class Look:
    """Un proceso a medio mirar."""

    def __init__(self, pid: int, exe: str, auth: bool, unless: int | None = None):
        self.pid, self.exe, self.auth, self.unless = pid, exe, auth, unless
        self.proc = Proc(pid)
        self.loaded: int | None = None
        self.diffs: list[dict] = []
        self.libs: list[dict] = []
        self.extra: list[dict] = []
        self.started: float | None = None
        self.whole = self.moved = False
        self.steps = self._steps()

    def _steps(self):
        """True si se miró; False si lo cargado es lo de la otra vez (`unless`)."""
        from arx.modules import procid
        p = self.proc
        yield from p.read_maps()
        self.loaded = _loaded(p.maps)
        if self.loaded == self.unless:
            return False
        self.started = procid.started_at(self.pid)
        yield from p.load()
        if p.refused and not p.objs:   # «sin diferencias» sería no haber mirado nada: que conste
            vitals.counted("memint.unread", p.refused)
        self.diffs = yield from _examine(p)
        p.drop_tables()   # lo que queda puede esperar su sitio varios barridos
        yield
        self.whole = yield from _libraries(p, self.exe, self.started, self.auth, self.libs)
        for fn in per_process if self.auth else ():
            yield
            self.extra += fn(self.pid, self.exe, p.objs) or []
        if self.diffs:   # con otra cosa cargada desde que se empezó, no se sabe a dónde llevaba cada función
            self.moved = _loaded((yield from _mappings(self.pid))) != self.loaded
        self.whole = self.whole and not p.stale
        return True

    def advance(self, end: float) -> bool | None:
        """Lo que da de sí hasta `end`: None si queda; si acabó, lo de _steps."""
        try:
            while next(self.steps) is not HOLD and time.thread_time() < end:
                pass
        except StopIteration as done:
            return done.value
        return None

    def close(self) -> None:
        self.steps.close()
        self.proc.rest()
        self.proc.drop_tables()


def check(pid: int, exe: str, auth: bool) -> tuple[list[dict], bool]:
    """(hallazgos de un proceso, ¿se vio todo?), de una vez."""
    look = Look(pid, exe, auth)
    try:
        finish(look.steps)
    finally:
        look.close()
    return _findings(pid, exe, auth, look.diffs, look.libs, look.started) + look.extra, look.whole


def _findings(pid: int, exe: str, auth: bool, diffs: list[dict], libs: list[dict], started: float | None) -> list[dict]:
    return ([_code_finding(pid, exe, auth, diffs, started)] if diffs else []) + \
        [_library_finding(pid, exe, d) for d in libs]


def _settle(pid: int, rec: dict, look: Look, now: float) -> None:
    """Anota lo que se vio de un proceso, y cuándo se vuelve."""
    whole = look.whole
    diffs = {_diff_id(d): d for d in look.diffs}
    rec["moved"] = rec["moved"] + 1 if look.moved else 0
    if 0 < rec["moved"] <= CONFIRMS_MAX:   # si no para de cambiar, vale lo que se ve
        diffs, whole = {}, False
    # cargar o soltar algo mientras se mira también deja diferencias: solo cuenta lo que sigue en la vuelta siguiente
    fresh = diffs.keys() - rec["pending"] - rec["code"].keys()
    code = {k: d for k, d in diffs.items() if k not in fresh}
    libs = {(d["what"], d["object"], d["sha256"]): d for d in look.libs}
    if not whole:   # lo que no se llegó a ver no ha dejado de estar
        code, libs = {**rec["code"], **code}, {**rec["libs"], **libs}
    rec.update(code=code, libs=libs, extra=look.extra, pending=fresh, loaded=look.loaded, fails=0,
               confirms=rec["confirms"] + 1 if fresh else 0)
    rec["found"] = _findings(pid, rec["exe"], rec["auth"], list(code.values())[:CHANGES_MAX], list(libs.values()),
                             look.started) + look.extra
    wait = REVIEW_S if whole else RETRY_S
    rec["next"] = now + (min(CONFIRM_S, wait) if 0 < rec["confirms"] <= CONFIRMS_MAX else wait)


def _turn(pid: int, rec: dict, size, now: float, end: float) -> None:
    """Un rato de un proceso."""
    if rec["job"] is None:
        rec["size"] = size
        rec["job"] = Look(pid, rec["exe"], rec["auth"], rec["loaded"] if now < rec["next"] else None)
    look = rec["job"]
    try:
        done = look.advance(end)
        if done is None:
            look.proc.rest()
            rec["runs"] += 1
            if rec["runs"] >= TURNS_MAX:
                rec.update(late=True, runs=0, next=now)
                look.proc.drop_tables()
            return
        if not _same(pid, rec["born"], rec["exe"]):   # el número es ya de otro, o corre otra cosa
            rec.update(loaded=None, next=now)
        elif done:
            _settle(pid, rec, look, now)
    except Exception as e:  # noqa: BLE001 - un proceso que no se deja mirar no deja a los demás sin mirar
        vitals.swallowed("memint.sweep", e)
        rec["fails"] += 1
        rec["next"] = now + min(RETRY_S * 2 ** min(rec["fails"] - 1, 8), REVIEW_S)
    _close(rec)


def sweep(sets: dict | None = None, now: float | None = None) -> list[dict]:
    if platform.machine() not in MACHINES or not os.path.exists(f"{PROC}/self/maps"):
        return []
    now = time.monotonic() if now is None else now
    known = {k: set((sets or {}).get(k) or ()) for k in (CODE_SET, LIB_SET)}
    _state["hashed"] = 0
    end = time.thread_time() + CPU_PER_SWEEP_S
    todo = _queue(now)
    end = max(end, time.thread_time() + SLICE_MIN_S)
    opened = sum(rec["job"] is not None for rec in _procs.values())
    for pid in todo:
        rec = _procs[pid]
        if rec["job"] is None and opened >= (2 * JOBS_MAX if rec["auth"] else JOBS_MAX):
            continue
        f = proctable.stat_fields(pid)
        opened -= rec["job"] is not None
        _turn(pid, rec, f[20] if f and len(f) > 20 else rec["size"], now, end)
        opened += rec["job"] is not None
        if time.thread_time() >= end:
            break
    out: dict[str, dict] = {}
    for rec in _procs.values():   # lo visto se sigue diciendo hasta que el proceso se repasa o se va
        for f in rec["found"]:
            t = f.get("target") or {}
            if t.get("item") not in known.get(t.get("set"), ()):
                out.setdefault(f["fp_key"], f)
    return list(out.values())
