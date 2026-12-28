"""Dónde hay un uprobe registrado en este sistema (0.1.2, rev-deteccion10, 5).

Un uprobe pone un punto de ruptura (int3 en x86) en una página de código del proceso: esa página pasa a ser suya
(anónima) y difiere del fichero en ese byte. smbprobe solo da por bueno un int3 en el código de smbd donde hay un
uprobe registrado: el (dispositivo, inodo, desplazamiento en el fichero) de una sonda que el núcleo tiene puesta.

De dónde sale la lista:
  · tracefs: `uprobe_events` (perf probe, o lo que se escriba a mano);
  · los enlaces de BPF: perf_event con uprobe (el núcleo da fichero y desplazamiento desde 6.6) y uprobe_multi (6.8);
  · los descriptores perf con un programa BPF de cada proceso (BPF_TASK_FD_QUERY, 4.18+), que cubre los enlaces de
    perf_event de antes de 6.6 y las sondas puestas con PERF_EVENT_IOC_SET_BPF.
Lo que no aparece en ninguna (una sonda perf sin programa BPF, un módulo del núcleo) no cuenta como registrado.
"""
from __future__ import annotations

import ctypes
import os
import platform
import struct
import sys
import time

from arx.textio import textlines

TRACEFS = ("/sys/kernel/tracing", "/sys/kernel/debug/tracing")
PROC = "/proc"
TTL_S = 30.0          # la lista se rehace como mucho cada esto, salvo que falte un sitio
MISS_S = 1.0          # con un sitio que no está, se rehace, pero no más de una vez por segundo
MAX_FDS = 200_000     # descriptores que se miran, como mucho, en un barrido de los procesos
MAX_LINKS = 4096
MAX_OFFSETS = 65536
BPF_OBJ_GET_INFO_BY_FD, BPF_TASK_FD_QUERY, BPF_LINK_GET_FD_BY_ID, BPF_LINK_GET_NEXT_ID = 15, 20, 30, 31
LINK_PERF_EVENT, LINK_UPROBE_MULTI = 7, 12
PERF_UPROBE, PERF_URETPROBE = 1, 2
FD_UPROBE, FD_URETPROBE = 4, 5
LINK_INFO_SIZE = 96
_cache: dict = {"at": None, "sites": frozenset()}
_libc = None


def _bpf(cmd: int, attr: bytearray) -> int:
    """bpf(2) con un attr que el núcleo puede reescribir (las salidas de BPF_TASK_FD_QUERY van en él)."""
    global _libc
    from arx.modules import bpflsm
    nr = bpflsm.SYS_BPF.get(platform.machine())
    if nr is None:
        raise OSError(0, "bpf(2) number unknown")
    if _libc is None:
        _libc = ctypes.CDLL(None, use_errno=True)
        _libc.syscall.restype = ctypes.c_long
    buf = (ctypes.c_char * len(attr)).from_buffer(attr)
    r = _libc.syscall(ctypes.c_long(nr), ctypes.c_int(cmd), buf, ctypes.c_uint(len(attr)))
    if r < 0:
        e = ctypes.get_errno()
        raise OSError(e, os.strerror(e))
    return int(r)


def _key(path: str) -> tuple[int, int] | None:
    try:
        st = os.stat(path)
    except OSError:
        return None
    return st.st_dev, st.st_ino


def parse_events(text: str) -> list[tuple[str, int]]:
    """[(ruta, desplazamiento)] de un uprobe_events: «p:grupo/nombre /ruta:0x1234[(0xref)] args…» (r: de vuelta)."""
    out = []
    for line in textlines(text):
        part = line.split()
        if len(part) < 2 or part[0][:2] not in ("p:", "r:") and part[0] not in ("p", "r"):
            continue
        path, sep, off = part[1].rpartition(":")
        if not sep or not path:
            continue
        off = off.split("(", 1)[0]
        try:
            out.append((path, int(off, 16) if off.lower().startswith("0x") else int(off)))
        except ValueError:
            continue
    return out


def from_tracefs(bases=TRACEFS) -> set[tuple[int, int, int]]:
    out: set[tuple[int, int, int]] = set()
    for base in bases:
        try:
            with open(os.path.join(base, "uprobe_events"), encoding="utf-8", errors="replace", newline="\n") as f:
                text = f.read(1 << 20)
        except OSError:
            continue
        for path, off in parse_events(text):
            k = _key(path)
            if k:
                out.add((*k, off))
        break
    return out


def _link_info(fd: int, info: bytearray) -> None:
    attr = bytearray(128)
    struct.pack_into("<IIQ", attr, 0, fd, len(info), ctypes.addressof((ctypes.c_char * len(info)).from_buffer(info)))
    _bpf(BPF_OBJ_GET_INFO_BY_FD, attr)


def link_sites(fd: int) -> set[tuple[int, int, int]]:
    """Los sitios de un enlace de BPF: perf_event con uprobe (6.6+) o uprobe_multi (6.8+). Vacío si es de otra cosa."""
    info = bytearray(LINK_INFO_SIZE)
    _link_info(fd, info)
    kind = struct.unpack_from("<I", info, 0)[0]
    out: set[tuple[int, int, int]] = set()
    if kind == LINK_PERF_EVENT:
        name = ctypes.create_string_buffer(4096)
        info = bytearray(LINK_INFO_SIZE)
        struct.pack_into("<QI", info, 24, ctypes.addressof(name), 4096)
        _link_info(fd, info)
        if struct.unpack_from("<I", info, 16)[0] in (PERF_UPROBE, PERF_URETPROBE):
            off = struct.unpack_from("<I", info, 36)[0]
            k = _key(name.value.decode("utf-8", "surrogateescape"))
            if k:
                out.add((*k, off))
    elif kind == LINK_UPROBE_MULTI:
        count = struct.unpack_from("<I", info, 52)[0]
        if not count:
            return out
        count = min(count, MAX_OFFSETS)
        path = ctypes.create_string_buffer(4096)
        offs = (ctypes.c_uint64 * count)()
        info = bytearray(LINK_INFO_SIZE)
        struct.pack_into("<QQ", info, 16, ctypes.addressof(path), ctypes.addressof(offs))
        struct.pack_into("<II", info, 48, 4096, count)
        _link_info(fd, info)
        k = _key(path.value.decode("utf-8", "surrogateescape"))
        if k:
            out |= {(*k, int(o)) for o in offs}
    return out


def from_links() -> set[tuple[int, int, int]]:
    from arx.modules import bpflsm
    out: set[tuple[int, int, int]] = set()
    cur = 0
    for _ in range(MAX_LINKS):
        try:
            nxt = bpflsm.next_id(BPF_LINK_GET_NEXT_ID, cur)
        except bpflsm.BpfError:
            return out
        if nxt is None:
            return out
        cur = nxt
        attr = bytearray(128)
        struct.pack_into("<I", attr, 0, nxt)
        try:
            fd = _bpf(BPF_LINK_GET_FD_BY_ID, attr)
        except OSError:
            continue           # se fue entre una llamada y otra
        try:
            out |= link_sites(fd)
        except OSError:
            pass               # un tipo de enlace del que este núcleo no da más: no es un uprobe que se pueda ver
        finally:
            os.close(fd)
    return out


def fd_query(pid: int, fd: int) -> tuple[int, int, str, int]:
    """BPF_TASK_FD_QUERY: (programa, tipo, función o fichero, desplazamiento) de ese descriptor perf con programa BPF."""
    name = ctypes.create_string_buffer(4096)
    attr = bytearray(128)
    struct.pack_into("<IIIIQ", attr, 0, pid, fd, 0, 4096, ctypes.addressof(name))
    _bpf(BPF_TASK_FD_QUERY, attr)
    prog, kind, off = struct.unpack_from("<IIQ", attr, 24)
    return prog, kind, name.value.decode("utf-8", "surrogateescape"), off


def task_fd_site(pid: int, fd: int) -> tuple[int, int, int] | None:
    """El sitio del uprobe de ese descriptor perf con programa BPF, o None si no es un uprobe."""
    _prog, kind, name, off = fd_query(pid, fd)
    k = _key(name) if kind in (FD_UPROBE, FD_URETPROBE) else None
    return (*k, off) if k else None


def from_perf_fds(proc: str = PROC) -> set[tuple[int, int, int]]:
    out: set[tuple[int, int, int]] = set()
    seen = 0
    try:
        pids = [int(p) for p in os.listdir(proc) if p.isdigit()]
    except OSError:
        return out
    for pid in pids:
        d = f"{proc}/{pid}/fd"
        try:
            fds = os.listdir(d)
        except OSError:
            continue
        for name in fds:
            seen += 1
            if seen > MAX_FDS:
                return out
            try:
                if os.readlink(f"{d}/{name}") != "anon_inode:[perf_event]":
                    continue
                site = task_fd_site(pid, int(name))
            except (OSError, ValueError):
                continue           # sin programa BPF (ENOENT), o el descriptor ya no está
            if site:
                out.add(site)
    return out


_entries: dict = {}   # (dispositivo, inodo) → frozenset de desplazamientos
ENTRIES_MAX = 64
SHT_SYMTAB, SHT_DYNSYM, SHT_NOTE = 2, 11, 7
STT_FUNC, NT_STAPSDT = 2, 3


def _elf_sections(data: bytes):
    """[(nombre, tipo, dirección, desplazamiento, tamaño, link, entsize)] de un ELF64 little endian; [] si no lo es."""
    if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        return []
    shoff, = struct.unpack_from("<Q", data, 0x28)
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 0x3A)
    if not shoff or shentsize < 64 or shoff + shnum * shentsize > len(data) or shstrndx >= shnum:
        return []
    raw = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * shentsize) for i in range(shnum)]
    names_off, names_size = raw[shstrndx][4], raw[shstrndx][5]
    out = []
    for sh_name, sh_type, _flags, addr, off, size, link, _info, _align, entsize in raw:
        end = data.find(b"\0", names_off + sh_name, names_off + names_size)
        name = data[names_off + sh_name:end].decode("ascii", "replace") if end >= 0 else ""
        out.append((name, sh_type, addr, off, size, link, entsize))
    return out


def _vaddr_to_off(data: bytes) -> list:
    """[(vaddr, filesz, offset)] de los segmentos PT_LOAD: para pasar una dirección a desplazamiento en el fichero."""
    phoff, = struct.unpack_from("<Q", data, 0x20)
    phentsize, phnum = struct.unpack_from("<HH", data, 0x36)
    out = []
    for i in range(phnum):
        p = phoff + i * phentsize
        if p + 56 > len(data):
            break
        p_type, _flags, p_off, p_vaddr, _paddr, p_filesz = struct.unpack_from("<IIQQQQ", data, p)
        if p_type == 1:   # PT_LOAD
            out.append((p_vaddr, p_filesz, p_off))
    return out


def elf_entry_points(data: bytes) -> frozenset:
    """rev-cierre-det10 (A2): los desplazamientos en el fichero donde puede ir un uprobe de verdad: el inicio de cada
    función (STT_FUNC de .symtab y .dynsym) y cada sitio USDT (.note.stapsdt, corregido por .stapsdt.base)."""
    secs = _elf_sections(data)
    if not secs:
        return frozenset()
    loads = _vaddr_to_off(data)

    def off_of(v):
        for vaddr, filesz, off in loads:
            if vaddr <= v < vaddr + filesz:
                return v - vaddr + off
        return None
    vaddrs: set[int] = set()
    for name, sh_type, _addr, off, size, _link, entsize in secs:
        if sh_type in (SHT_SYMTAB, SHT_DYNSYM) and entsize >= 24:
            for p in range(off, min(off + size, len(data)) - 23, entsize):
                _n, info, _other, shndx, value, _size = struct.unpack_from("<IBBHQQ", data, p)
                if info & 0xF == STT_FUNC and shndx and value:
                    vaddrs.add(value)
    base = next((addr for name, _t, addr, *_r in secs if name == ".stapsdt.base"), None)
    for name, sh_type, _addr, off, size, _link, _e in secs:
        if name != ".note.stapsdt" or sh_type != SHT_NOTE:
            continue
        p, end = off, min(off + size, len(data))
        while p + 12 <= end:
            namesz, descsz, ntype = struct.unpack_from("<III", data, p)
            desc = p + 12 + ((namesz + 3) & ~3)
            if ntype == NT_STAPSDT and desc + 24 <= end:
                pc, linkbase, _sem = struct.unpack_from("<QQQ", data, desc)
                vaddrs.add(pc + (base - linkbase) if base is not None and linkbase else pc)
            p = desc + ((descsz + 3) & ~3)
    return frozenset(o for o in (off_of(v) for v in vaddrs) if o is not None)


def entry_points(path: str, key: tuple[int, int]) -> frozenset:
    """Los de elf_entry_points del fichero `path` (lo que de verdad está cargado: /proc/<pid>/map_files/…), por su
    (dispositivo, inodo)."""
    hit = _entries.get(key)
    if hit is not None:
        return hit
    from arx.modules import fusefence
    try:
        with fusefence.proc_open(path) as f:
            data = f.read(1 << 28)
    except OSError:
        return frozenset()
    try:
        got = elf_entry_points(data)
    except (struct.error, ValueError, IndexError):
        got = frozenset()
    while len(_entries) >= ENTRIES_MAX:
        _entries.pop(next(iter(_entries)))
    _entries[key] = got
    return got


def sites(now: float | None = None, fresh: bool = False) -> frozenset:
    """{(dispositivo, inodo, desplazamiento)} de los uprobes registrados, rehecho como mucho cada TTL_S."""
    now = time.monotonic() if now is None else now
    if not sys.platform.startswith("linux"):
        return frozenset()     # ni tracefs ni bpf(2): fuera de Linux no hay uprobes que mirar
    at = _cache["at"]
    if fresh or at is None or not 0 <= now - at < TTL_S:
        found: set[tuple[int, int, int]] = set()
        whole = True
        for src in (from_tracefs, from_links, from_perf_fds):
            try:
                found |= src()
            except Exception as e:  # noqa: BLE001 - una fuente que no se puede leer no deja a las otras sin mirar
                whole = False
                from arx.modules import vitals
                vitals.swallowed("uprobes.sites", e)
        # con una fuente sin leer, la lista vale a medias: se da ahora y se rehace al poco (MISS_S), no en TTL_S
        _cache.update(at=now if whole else now - TTL_S + MISS_S, sites=frozenset(found))
    return _cache["sites"]


def registered(dev: int, ino: int, off: int, now: float | None = None) -> bool:
    """¿Hay un uprobe registrado en ese byte de ese fichero? Si no está en la lista de ahora, se rehace (como mucho
    una vez por MISS_S) y se vuelve a mirar."""
    now = time.monotonic() if now is None else now
    if (dev, ino, off) in sites(now):
        return True
    if _cache["at"] is not None and 0 <= now - _cache["at"] < MISS_S:
        return False
    return (dev, ino, off) in sites(now, fresh=True)
