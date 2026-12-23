"""Arx · cachecheck — lo que el núcleo tiene en memoria de los ficheros que dan root, comparado con el disco (0.1.3).

El núcleo ejecuta y lee los ficheros desde su copia en memoria (la caché de páginas). Arx comprueba que esa copia es la
del disco en los ficheros de los que depende quién es root: los programas que dan poderes y sus bibliotecas, los módulos
de PAM y de NSS, `/etc/passwd`, `/etc/shadow`, sudoers, cron, y los programas y bibliotecas de los procesos de root.

Cómo se compara, por trozos de 64 KiB y solo lo que está en memoria (mincore: lo que no está se leerá del disco):
  · la primera vez que se ve un trozo de una versión de un fichero, contra el disco leído con O_DIRECT; su resumen se
    guarda. Desde ahí cada repaso resume lo que hay en memoria y no toca el disco;
  · O_DIRECT solo cuenta donde va al disco de verdad (`direct_ok`): lo dice el propio sistema de ficheros (una lectura
    desalineada falla) o, en btrfs, el mapa del fichero (extensiones sin comprimir) y una comprobación por sistema de
    ficheros: leído así, un trozo que no estaba en memoria sigue sin estar;
  · donde no va (btrfs comprimido, ZFS, f2fs), lo vuelve a leer: se guarda lo que hay en memoria, se suelta y lo que
    llega ahora es del disco. Si está en uso y no se suelta, el fichero entero se compara una vez con lo que dice su
    paquete (`_packaged`), y desde ahí por sus resúmenes, como los demás.

Una diferencia solo es un veredicto si se repite con el fichero quieto: O_DIRECT lleva antes al disco lo pendiente de
escribir, así que una escritura normal nunca deja las dos copias distintas.

Cuándo: el conjunto entero cada 5 minutos y, en cada barrido, lo que decide quién entra (unos KiB); en cada barrido
también entero mientras estén cargadas las partes del núcleo por las que se ha llegado a escribir en esa copia
(`exposed`); y cada vez que alguien ejecuta un programa que da poderes, ese programa, sus bibliotecas, PAM, NSS y las
cuentas, antes de que le dé tiempo a usarlos (privcontent.after_run).

Qué hace con lo que no casa, en este orden: para a quien lo ejecutó (privwatch), guarda en el vault lo que había en
memoria, lo suelta de la caché y vuelve a comparar. Lo que un proceso tiene en uso no se suelta con pedirlo, así que,
por orden y hasta que quede limpio: se terminan los que Arx acababa de parar por eso; se escribe en el disco lo mismo que
ya hay en él con O_DIRECT, que obliga al núcleo a tirar su copia (`_rewrite`); y se retiran de la memoria esas páginas
(`_retire`), que vale para el ejecutable de un proceso vivo y para cualquier sistema de ficheros. El aviso dice si quedó
limpio.
"""
from __future__ import annotations

import collections
import ctypes
import fcntl
import glob
import hashlib
import mmap
import os
import re
import signal
import stat
import struct
import threading
import time

from arx.i18n import tr
from arx.modules import statsig, vitals
from arx.textio import textlines

PAGE = mmap.PAGESIZE
CHUNK = 1 << 16
FULL_EVERY_S = 300.0
AUTH_GAP_S = 5.0           # las cuentas y sus módulos por cada inicio de sesión: como mucho cada tanto
FILES_MAX = 4096
FILE_MAX = 256 << 20
PASS_BUDGET_S = 1.5        # CPU de un repaso entero: lo que no quepa, el primero en el siguiente
PASS_WALL_S = 5.0          # y reloj (la primera vez lee del disco)
BAD_MAX = 64               # trozos distintos que se detallan de un fichero
RETRY_MAX = 256
RETIRE_MAX = 512           # páginas que se retiran de la memoria por arranque de Arx: cada una no vuelve hasta reiniciar
MADV_HWPOISON = 100
_LIB_DIRS = ("/usr/lib/x86_64-linux-gnu", "/usr/lib/aarch64-linux-gnu", "/usr/lib64", "/usr/lib", "/lib64", "/lib")
# lo que decide quién entra y quién es root: pequeño y leído en cada inicio de sesión
AUTH = ("/etc/passwd", "/etc/group", "/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/etc/sudoers.d/*", "/etc/doas.conf",
        "/etc/sudo.conf", "/etc/nsswitch.conf", "/etc/pam.conf", "/etc/pam.d/*", "/etc/security/*.conf",
        "/etc/ld.so.cache", "/etc/ld.so.preload", "/etc/login.defs", "/etc/environment", "/etc/profile",
        "/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/*", "/root/.ssh/authorized_keys", "/root/.bashrc",
        "/root/.profile", "/etc/crontab", "/etc/cron.d/*", "/var/spool/cron/crontabs/root", "/var/spool/cron/root",
        "/etc/polkit-1/rules.d/*", "/usr/share/polkit-1/rules.d/*")
MODULES = ("/usr/lib/*/security/*.so", "/usr/lib64/security/*.so", "/usr/lib/security/*.so", "/usr/lib/*/libnss_*.so.*",
           "/usr/lib64/libnss_*.so.*", "/usr/libexec/sudo/*.so", "/usr/lib/sudo/*.so")
# los programas que abren una sesión: los ejecuta root, y detrás de ellos se leen las cuentas y PAM
LOGIN_PROGRAMS = ("/usr/sbin/sshd", "/usr/lib/openssh/sshd-session", "/usr/libexec/openssh/sshd-session",
                  "/usr/lib/openssh/sshd-auth", "/usr/libexec/openssh/sshd-auth", "/usr/bin/login", "/usr/sbin/login",
                  "/usr/sbin/runuser", "/usr/bin/runuser", "/usr/sbin/unix_chkpwd", "/usr/sbin/cron", "/usr/sbin/crond")
# por dónde se ha llegado a escribir en la copia en memoria de un fichero ajeno: cifrado del núcleo para programas,
# RxRPC y ESP. Con alguna en uso, el repaso entero va en cada barrido
EXPOSED_MODULES = frozenset({"algif_aead", "algif_skcipher", "af_alg", "rxrpc", "esp4", "esp6"})
EXPOSED_PROTOCOLS = frozenset({"ALG", "RXRPC"})

FS_IOC_FIEMAP = 0xC020660B
FIEMAP_EXTENT_LAST = 0x1
# desconocida, sin asignar, comprimida o codificada, cifrada, sin alinear, dentro de los metadatos
FIEMAP_NOT_PLAIN = 0x2 | 0x4 | 0x8 | 0x80 | 0x100 | 0x200 | 0x400

_lock = threading.RLock()
_files: collections.OrderedDict = collections.OrderedDict()   # (dev, ino) → {stamp, path, sums: {trozo: resumen}}
_dev_direct: dict = {}         # st_dev → ¿O_DIRECT va al disco? (por sistema de ficheros, comprobado)
_deps: dict = {}               # ruta → (firma, bibliotecas)
_ld_cache: list = [None, {}]
_retry: collections.OrderedDict = collections.OrderedDict()   # ruta → (resumen de lo que no casa, su evidencia): por soltar
login_ids: set = set()        # (dev, ino) de los programas que abren sesiones (del barrido: privcontent.offer)
_state = {"full_at": None, "auth_at": 0.0, "todo": [], "files": 0, "bytes": 0, "disk_bytes": 0, "bad": 0, "recovered": 0,
          "unproven": 0, "retired": 0, "last_ms": None, "exposed": False}


# ── mincore: qué hay en memoria ──────────────────────────────────────────────
_libc: list = [None]


def _lib():
    if _libc[0] is None:
        lib = ctypes.CDLL(None, use_errno=True)
        lib.mmap.restype = ctypes.c_void_p
        lib.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_long]
        lib.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        lib.mincore.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_char_p]
        lib.madvise.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
        _libc[0] = lib
    return _libc[0]


def _map(fd: int, size: int):
    lib = _lib()
    addr = lib.mmap(None, size, mmap.PROT_READ, mmap.MAP_SHARED, fd, 0)
    if addr is None or addr == ctypes.c_void_p(-1).value:
        raise OSError(ctypes.get_errno(), "mmap")
    return lib, addr


def resident(fd: int, size: int) -> list[int]:
    """Los trozos (de CHUNK) del fichero con alguna página en memoria. Mapearlo no lee nada."""
    if not size:
        return []
    lib, addr = _map(fd, size)
    try:
        pages = (size + PAGE - 1) // PAGE
        vec = ctypes.create_string_buffer(pages)
        if lib.mincore(addr, size, vec) != 0:
            raise OSError(ctypes.get_errno(), "mincore")
    finally:
        lib.munmap(addr, size)
    per = CHUNK // PAGE
    raw = vec.raw[:pages]
    return [i for i in range((pages + per - 1) // per) if any(b & 1 for b in raw[i * per:(i + 1) * per])]


# ── leer del disco ───────────────────────────────────────────────────────────
class Direct:
    """El mismo fichero, leído sin pasar por la caché."""

    def __init__(self, fd: int):
        self.fd = os.open(f"/proc/self/fd/{fd}", os.O_RDONLY | os.O_DIRECT | os.O_CLOEXEC)
        self.buf = mmap.mmap(-1, CHUNK)   # alineado a página, como pide O_DIRECT

    def misaligned(self) -> bool:
        """¿Admite una lectura desalineada? Entonces la atiende la caché, al menos esa."""
        try:
            return os.preadv(self.fd, [memoryview(self.buf)[:512]], 1) >= 0
        except OSError:
            return False

    def read(self, index: int) -> bytes:
        n = os.preadv(self.fd, [self.buf], index * CHUNK)
        return self.buf[:n]

    def close(self) -> None:
        os.close(self.fd)
        self.buf.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def plain_extents(fd: int, size: int) -> bool:
    """¿Está el fichero en el disco tal cual, en bloques suyos? (FIEMAP: ni comprimido, ni cifrado, ni dentro de los
    metadatos, ni pendiente de asignar)"""
    count, start = 256, 0
    for _ in range(64):
        buf = bytearray(struct.pack("=QQIIII", start, max(1, size - start), 0, 0, count, 0) + b"\0" * (56 * count))
        fcntl.ioctl(fd, FS_IOC_FIEMAP, buf)
        got = struct.unpack_from("=I", buf, 20)[0]
        for i in range(got):
            logical, _phys, length = struct.unpack_from("=QQQ", buf, 32 + i * 56)
            flags = struct.unpack_from("=I", buf, 32 + i * 56 + 40)[0]
            if flags & FIEMAP_NOT_PLAIN:
                return False
            if flags & FIEMAP_EXTENT_LAST:
                return True
            start = logical + length
        if got < count:
            return True    # solo queda un hueco
    return False


def direct_ok(fd: int, st: os.stat_result, d: Direct) -> bool:
    """¿Lo que da `d` es el disco? Donde una lectura desalineada falla, sí (ext4, XFS: solo la hace la caché). Donde
    sale bien (btrfs), solo si el fichero está tal cual en el disco y ese sistema de ficheros ha demostrado que, leído
    así, un trozo que no estaba en memoria sigue sin estar."""
    if not d.misaligned():
        return True
    if _dev_direct.get(st.st_dev) is False or not plain_extents(fd, st.st_size):
        return False
    if _dev_direct.get(st.st_dev) is None:
        away = sorted(set(range((st.st_size + CHUNK - 1) // CHUNK)) - set(resident(fd, st.st_size)))
        if not away and evict(fd, 0, min(CHUNK, st.st_size)):
            away = [0]
        if not away:
            return False   # todo en uso: con este no se puede saber; ya lo dirá otro del mismo sistema de ficheros
        d.read(away[0])
        _dev_direct[st.st_dev] = away[0] not in resident(fd, st.st_size)
    return _dev_direct[st.st_dev]


def evict(fd: int, off: int, length: int) -> bool:
    """Suelta de la caché ese tramo (lo limpio y sin uso). ¿Se fue?"""
    os.posix_fadvise(fd, off, length, os.POSIX_FADV_DONTNEED)
    left = set(resident(fd, os.fstat(fd).st_size))
    return not left & set(range(off // CHUNK, (off + length + CHUNK - 1) // CHUNK))


# ── comparar un fichero ──────────────────────────────────────────────────────
def _sum(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()[:16]


def _raw(st: os.stat_result) -> tuple:
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def _cached(fd: int, index: int) -> bytes:
    return os.pread(fd, CHUNK, index * CHUNK)


def compare(fd: int, path: str) -> dict:
    """{bad: [(trozo, lo que hay en memoria, lo que hay en el disco)], unproven, stat} de un fichero abierto.
    `unproven`: trozos en uso que ni el disco ni el paquete han podido confirmar todavía."""
    st = os.fstat(fd)
    out = {"path": path, "bad": [], "unproven": 0, "stat": st}
    if not stat.S_ISREG(st.st_mode) or not st.st_size or st.st_size > FILE_MAX:
        return out
    stamp, key = statsig.stamp(st), (st.st_dev, st.st_ino)
    with _lock:
        rec = _files.get(key)
        if rec is None or rec["stamp"] != stamp or stamp is None:
            rec = _files[key] = {"stamp": stamp, "path": path, "sums": {}}
        _files.move_to_end(key)
        while len(_files) > FILES_MAX:
            _files.popitem(last=False)
    sums, d, direct, asked = rec["sums"], None, None, {}
    try:
        for i in resident(fd, st.st_size):
            data = _cached(fd, i)
            _state["bytes"] += len(data)
            mark = _sum(data)
            if sums.get(i) == mark:
                continue
            if direct is None:
                try:
                    d = Direct(fd)
                    direct = direct_ok(fd, st, d)
                except (OSError, AttributeError):
                    direct = False
            what, disk = _from_disk(fd, d, i, data) if direct else _reread(fd, i, data)
            if what == "same":
                sums[i] = mark
            elif what == "other" or (what == "in use" and i in sums):
                # «in use» con resumen: ese trozo ya se comprobó y ha cambiado sin que nada lo apuntara
                out["bad"].append((i, data, disk))
            elif what == "in use":
                asked[i] = mark
            else:
                out["unproven"] += 1
            if len(out["bad"]) >= BAD_MAX:
                break
    finally:
        if d is not None:
            d.close()
    if _raw(os.fstat(fd)) != _raw(st):
        out["bad"] = []   # lo están escribiendo: en la vuelta siguiente
        sums.clear()
    elif asked:
        if not rec.get("asked") and _packaged(fd, path, st):
            sums.update(asked)
        else:
            out["unproven"] += len(asked)
        rec["asked"] = True   # una vez por versión del fichero
    return out


def _packaged(fd: int, path: str, st: os.stat_result) -> bool:
    """¿Es lo que hay en memoria de ese fichero, entero, lo que dice su paquete?"""
    from arx.modules import privcontent
    _pkg, want = privcontent._reference(path, st)
    if not want:
        return False
    have = privcontent.digest(fd, tuple({algo for algo, _value in want}), limit=FILE_MAX)
    return bool(have) and any(have.get(algo) == value for algo, value in want)


def _from_disk(fd: int, d: Direct, index: int, data: bytes) -> tuple[str, bytes | None]:
    """(«same», «other» o «moving», lo del disco). Si no casa, otra vez las dos copias: solo cuenta lo que se repite."""
    disk = d.read(index)
    _state["disk_bytes"] += len(disk)
    if disk == data:
        return "same", disk
    for _ in range(2):
        if d.read(index) != disk or _cached(fd, index) != data:
            return "moving", None   # lo están escribiendo
    return "other", disk


def _reread(fd: int, index: int, data: bytes) -> tuple[str, bytes | None]:
    """Donde O_DIRECT no va al disco: se suelta el trozo y lo que llega al volver a leerlo es del disco (y, si era
    otra cosa, ya está arreglado). «in use» si algo lo tiene en uso y no se suelta."""
    os.fdatasync(fd)
    if not evict(fd, index * CHUNK, len(data)):
        return "in use", None
    disk = _cached(fd, index)
    _state["disk_bytes"] += len(disk)
    return ("same" if disk == data else "other"), disk


# ── recuperar ────────────────────────────────────────────────────────────────
def keep_evidence(got: dict) -> str | None:
    """Lo que había en memoria, al vault, antes de soltarlo: el fichero como lo veía el núcleo."""
    from arx.modules.response import quarantine
    whole = os.memfd_create("arx-evidence", getattr(os, "MFD_CLOEXEC", 1))
    try:
        fd, size = got["fd"], got["stat"].st_size
        bad = {i: data for i, data, _disk in got["bad"]}   # las que ya se soltaron al compararlas, de lo guardado
        for i in range((size + CHUNK - 1) // CHUNK):
            os.pwrite(whole, bad.get(i) or _cached(fd, i), i * CHUNK)
        st = got["stat"]
        os.fchmod(whole, 0o600)
        kept = quarantine.quarantine_file(got["path"], remove=False, restorable=False, fd=whole)
        return str(kept) if kept and st else None
    except OSError:
        return None
    finally:
        os.close(whole)


def _stopped(run: dict) -> bool:
    """¿Lo paró Arx por esto (privwatch.content_elevation), y sigue siendo él?"""
    from arx.modules import privwatch
    m = privwatch._marked.get(run["pid"])
    return bool(m) and run.get("birth") is not None and m.get("birth") == run["birth"]


def recover(got: dict, runs=(), enforce: bool = False) -> bool:
    """Suelta de la caché lo que no casa y vuelve a comparar. ¿Quedó limpio? `runs`: lo que Arx acaba de parar por
    ejecutarlo; mientras viva lo tiene en uso, y ya está guardado: se termina (solo con `enforce`)."""
    fd = got["fd"]

    def clean() -> bool:
        for i, _data, _disk in got["bad"]:
            os.posix_fadvise(fd, i * CHUNK, CHUNK, os.POSIX_FADV_DONTNEED)
        again = compare(fd, got["path"])
        return not again["bad"] and not again["unproven"]
    if clean():
        return True
    if not enforce:
        return False
    from arx.modules import procsig
    key = (got["stat"].st_dev, got["stat"].st_ino)
    ended = 0
    for run in runs:
        if _stopped(run) and _maps(run["pid"], key):
            ended += bool(procsig.send(run["pid"], signal.SIGKILL, birth=run["birth"]))
    if ended:
        for _ in range(20):   # su memoria se suelta al terminar de salir
            if clean():
                return True
            time.sleep(0.01)
    return (_rewrite(got) and clean()) or (_retire(got) and clean())


def _maps(pid: int, key: tuple[int, int]) -> bool:
    from arx.modules import fusefence
    try:
        st = fusefence.stat_proc_exe(pid)
        if st is not None and (st.st_dev, st.st_ino) == key:
            return True
        with open(f"/proc/{pid}/maps", "rb") as f:
            return any(int(ln.split()[4]) == key[1] for ln in f if len(ln.split()) > 4)
    except (OSError, ValueError):
        return False


def _rewrite(got: dict) -> bool:
    """Lo último, para lo que muchos procesos tienen en uso (la libc): escribir en el disco, con O_DIRECT, los mismos
    bytes que ya hay en él. El núcleo tira entonces su copia de ese tramo, también la que está en uso, y todos leen la
    del disco. Solo donde O_DIRECT va al disco sin condiciones, con lo leído del disco hace un instante, y nunca el
    ejecutable de un proceso vivo (el núcleo no deja abrirlo para escribir)."""
    fd, st = got["fd"], got["stat"]
    if any(disk is None or len(disk) != len(data) for _i, data, disk in got["bad"]):
        return False
    try:
        with Direct(fd) as probe:
            if probe.misaligned():
                return False
        w = os.open(f"/proc/self/fd/{fd}", os.O_RDWR | os.O_DIRECT | os.O_CLOEXEC)
    except OSError:
        return False
    wrote = False
    try:
        with Direct(fd) as d:
            for i, data, disk in got["bad"]:
                if d.read(i) != disk or _raw(os.fstat(fd))[:3] != _raw(st)[:3]:
                    return False
                for p in range(0, len(disk), PAGE):   # solo las páginas distintas, y enteras: O_DIRECT escribe bloques
                    if data[p:p + PAGE] == disk[p:p + PAGE]:
                        continue
                    if len(disk) - p < PAGE:
                        return False
                    wrote = True
                    if os.pwritev(w, [memoryview(d.buf)[p:p + PAGE]], i * CHUNK + p) != PAGE:
                        return False
        return True
    except OSError:
        return False
    finally:
        try:
            if wrote:   # el contenido es el que era: su fecha, también
                os.utime(w, ns=(st.st_atime_ns, st.st_mtime_ns))
        except OSError as _err:
            vitals.swallowed("cachecheck._rewrite", _err)
        os.close(w)


def _can_retire(sysctl: str = "/proc/sys/vm/memory_failure_recovery") -> bool:
    """¿Sigue adelante el núcleo al retirar una página? Con este ajuste a 0 se pararía entero: entonces, nunca."""
    try:
        with open(sysctl, "rb") as f:
            return f.read(8).strip() == b"1"
    except OSError:
        return False


def _retire(got: dict) -> bool:
    """Retira de la memoria las páginas que no casan, como hace el núcleo con una memoria averiada: las quita de la
    caché y de todos los procesos que las tienen en uso, que siguen y las vuelven a leer del disco. Vale para cualquier
    sistema de ficheros, para el ejecutable de un proceso vivo y para el último trozo de un fichero, y no escribe nada
    en el disco. Cada página retirada (4 KiB) no se usa hasta reiniciar, y el núcleo lo apunta como «Memory failure».

    Solo con páginas ya escritas en el disco y que nadie puede estar cambiando: con una lease de lectura, que el núcleo
    solo concede si nadie tiene el fichero abierto para escribir; quien lo abra mientras tanto espera a que se quite."""
    st, size = got["stat"], got["stat"].st_size
    if not _can_retire():
        return False
    try:
        fd = os.open(f"/proc/self/fd/{got['fd']}", os.O_RDONLY | os.O_CLOEXEC)
    except OSError:
        return False
    leased = False
    try:
        fcntl.fcntl(fd, fcntl.F_SETSIG, signal.SIGURG)   # si alguien lo pide mientras tanto: una señal que no hace nada
        fcntl.fcntl(fd, fcntl.F_SETLEASE, fcntl.F_RDLCK)
        leased = True
        os.fdatasync(fd)
        now = os.fstat(fd)
        if (now.st_size, now.st_mtime_ns) != (size, st.st_mtime_ns):
            return False   # ya es otra versión
        pages = []
        for i, data, disk in got["bad"]:
            have = _cached(fd, i)
            for p in range(0, len(data), PAGE):
                # las que siguen sin ser las del disco; donde el disco no se pudo leer aparte, las que no han cambiado
                page = have[p:p + PAGE]
                if (page != disk[p:p + PAGE]) if disk is not None else (page == data[p:p + PAGE]):
                    pages.append(i * CHUNK + p)
        if _state["retired"] + len(pages) > RETIRE_MAX:
            return False
        _state["retired"] += len(pages)
        _retire_pages(fd, size, pages)
        return True
    except OSError:
        return False
    finally:
        if leased:
            fcntl.fcntl(fd, fcntl.F_SETLEASE, fcntl.F_UNLCK)
        os.close(fd)


def _retire_pages(fd: int, size: int, offsets: list[int]) -> None:
    lib, addr = _map(fd, size)
    try:
        for off in offsets:
            if lib.madvise(addr + off, PAGE, MADV_HWPOISON) != 0:
                raise OSError(ctypes.get_errno(), "madvise")
    finally:
        lib.munmap(addr, size)


# ── qué ficheros ─────────────────────────────────────────────────────────────
def _glob(patterns) -> list[str]:
    out = []
    for p in patterns:
        out += sorted(glob.glob(p)) if "*" in p else [p]
    return out


def _elf_dynamic(path: str) -> tuple[list[str], list[str]]:
    """(DT_NEEDED, DT_RUNPATH/DT_RPATH) de un ELF de 64 bits; vacío si no lo es o no se entiende."""
    try:
        with open(path, "rb") as f:
            head = f.read(64)
            if head[:5] != b"\x7fELF\x02":
                return [], []
            end = "<" if head[5] == 1 else ">"
            phoff, = struct.unpack_from(end + "Q", head, 32)
            phentsize, phnum = struct.unpack_from(end + "HH", head, 54)
            f.seek(phoff)
            table = f.read(min(phentsize * phnum, 1 << 16))
            loads, dyn = [], None
            for i in range(phnum):
                kind, _fl, off, vaddr, _pa, filesz = struct.unpack_from(end + "IIQQQQ", table, i * phentsize)
                if kind == 1:
                    loads.append((vaddr, off, filesz))
                elif kind == 2:
                    dyn = (off, filesz)
            if dyn is None:
                return [], []
            f.seek(dyn[0])
            raw = f.read(min(dyn[1], 1 << 16))
            tags = [struct.unpack_from(end + "qQ", raw, o) for o in range(0, len(raw) - 15, 16)]
            strtab = next((v for t, v in tags if t == 5), None)
            strsz = next((v for t, v in tags if t == 10), 0)
            at = next((off + strtab - va for va, off, n in loads if strtab is not None and va <= strtab < va + n), None)
            if at is None:
                return [], []
            f.seek(at)
            names = f.read(min(strsz, 1 << 20))
    except (OSError, struct.error):
        return [], []

    def text(o: int) -> str:
        return names[o:names.find(b"\0", o)].decode("utf-8", "replace")
    needed = [text(v) for t, v in tags if t == 1]
    paths = [x for t, v in tags if t in (15, 29) for x in text(v).split(":") if x]
    return needed, paths


def _ldconfig() -> dict[str, list[str]]:
    """{biblioteca: rutas} de /etc/ld.so.cache (el formato de glibc desde 2.2)."""
    try:
        st = os.stat("/etc/ld.so.cache")
        if _ld_cache[0] == _raw(st):
            return _ld_cache[1]
        with open("/etc/ld.so.cache", "rb") as f:
            data = f.read(16 << 20)
    except OSError:
        return {}
    out: dict[str, list[str]] = {}
    at = data.find(b"glibc-ld.so.cache1.1")
    if at >= 0:
        try:
            n, = struct.unpack_from("=I", data, at + 20)
            for i in range(min(n, 65536)):
                _fl, key, value = struct.unpack_from("=iII", data, at + 48 + i * 24)
                name = data[at + key:data.find(b"\0", at + key)].decode("utf-8", "replace")
                out.setdefault(name, []).append(data[at + value:data.find(b"\0", at + value)].decode("utf-8", "replace"))
        except struct.error:
            pass
    _ld_cache[:] = [_raw(st), out]
    return out


def libraries(path: str) -> list[str]:
    """Las bibliotecas que carga un programa, y las de esas (como ld.so: su RUNPATH, la caché de ldconfig y los
    directorios de siempre)."""
    out, todo, seen = [], [os.path.realpath(path)], set()
    while todo and len(seen) < 256:
        p = todo.pop()
        if p in seen:
            continue
        seen.add(p)
        try:
            mark = _raw(os.stat(p))
        except OSError:
            continue
        hit = _deps.get(p)
        if hit is None or hit[0] != mark:
            needed, runpath = _elf_dynamic(p)
            origin = os.path.dirname(p)
            dirs = [r.replace("$ORIGIN", origin).replace("${ORIGIN}", origin) for r in runpath]
            found = []
            for name in needed:
                options = [name] if "/" in name else [f"{d}/{name}" for d in dirs] + _ldconfig().get(name, []) + \
                    [f"{d}/{name}" for d in _LIB_DIRS]
                real = next((os.path.realpath(o) for o in options if os.path.exists(o)), None)
                if real:
                    found.append(real)
            hit = (mark, found)
            if len(_deps) > 4096:
                _deps.clear()
            _deps[p] = hit
        out += hit[1]
        todo += hit[1]
    return list(dict.fromkeys(out))


_MAP_RE = re.compile(rb"^[0-9a-f]+-[0-9a-f]+ ..x. \S+ (?!00:00)\S+ [1-9]\d* +(/.+)$", re.M)


def root_programs(proc: str = "/proc") -> list[str]:
    """El programa, el script y las bibliotecas de cada proceso de root de este servidor (no de sus contenedores)."""
    out: dict = {}
    try:
        init, here = os.readlink(f"{proc}/1/ns/mnt"), os.stat("/etc")
        pids = [p for p in os.listdir(proc) if p.isdigit()]
    except OSError:
        return []
    from arx.modules import fusefence, provenance
    for pid in pids:
        try:
            if os.stat(f"{proc}/{pid}").st_uid != 0:
                continue
            exe = os.readlink(f"{proc}/{pid}/exe")
            if os.readlink(f"{proc}/{pid}/ns/mnt") != init:
                etc = fusefence.safe_stat(f"{proc}/{pid}/root/etc")
                if etc is None or etc.st_ino != here.st_ino:
                    continue   # un contenedor: sus rutas no son las de aquí (las de un servicio con ProtectSystem=, sí)
            out[exe] = None
            with open(f"{proc}/{pid}/maps", "rb") as f:
                for m in _MAP_RE.finditer(f.read(4 << 20)):
                    out[os.fsdecode(m.group(1))] = None
        except OSError:
            continue
        if re.match(r"(?:python|perl|ruby|bash|sh|dash)", os.path.basename(exe)):
            script = provenance._script(int(pid))
            if script:
                out[script] = None
    return [p for p in out if not p.endswith(" (deleted)") and not p.startswith(("/dev/", "/memfd:", "/proc/"))]


def local_only(paths, mountinfo: str = "/proc/self/mountinfo") -> list[str]:
    """Las rutas que viven en un sistema de ficheros de este servidor (un NFS o un FUSE colgado no para el barrido)."""
    from arx.modules import privwatch
    kinds = privwatch.LOCAL_FS | {"overlay", "squashfs", "erofs"}
    try:
        with open(mountinfo, encoding="utf-8", errors="surrogateescape", newline="\n") as f:
            rows = [ln.split() for ln in textlines(f.read(1 << 22))]
    except OSError:
        return []
    table = {}
    for r in rows:
        if "-" in r[6:]:
            table[privwatch._unescape_mount(r[4])] = r[r.index("-", 6) + 1]
    out, known = [], {}
    for p in paths:
        d = os.path.dirname(p)
        if d not in known:
            at = p if p in table else d
            while at not in table and at != "/":
                at = os.path.dirname(at)
            known[d] = table.get(at)
        if (table[p] if p in table else known[d]) in kinds:
            out.append(p)
    return out


def auth_files() -> list[str]:
    return _glob(AUTH)


def full_set(privileged) -> list[str]:
    """Todo lo que se repasa cada FULL_EVERY_S."""
    from arx.modules import kcover
    out = [*auth_files(), *_glob(MODULES), *privileged]
    for p in privileged:
        out += libraries(p)
    out += [*kcover.critical_files(), *root_programs()]
    real = dict.fromkeys(os.path.realpath(p) for p in local_only(dict.fromkeys(out)))
    return local_only(real)[:FILES_MAX]


def exposed(modules: str = "/proc/modules", protocols: str = "/proc/net/protocols") -> bool:
    """¿Está cargada alguna de las partes del núcleo de EXPOSED_MODULES, o alguien usa sus protocolos?"""
    for path, names, col in ((modules, EXPOSED_MODULES, None), (protocols, EXPOSED_PROTOCOLS, 2)):
        try:
            with open(path, encoding="ascii", errors="replace", newline="\n") as f:
                rows = [ln.split() for ln in textlines(f.read(1 << 20))]
        except OSError:
            continue
        if any(r and r[0] in names and (col is None or (len(r) > col and r[col] not in ("0", "-1"))) for r in rows):
            return True
    return False


# ── los repasos ──────────────────────────────────────────────────────────────
def _look(path: str, runs=(), enforce=None, fd: int | None = None) -> dict | None:
    """Un fichero: comparar y, si no casa, actuar. Devuelve el hallazgo, o None. `fd`: ya abierto (el que se ejecutó,
    que puede ser el de un contenedor o uno ya sustituido); sigue siendo de quien llama."""
    from arx.modules import fusefence
    fd = os.dup(fd) if fd is not None else fusefence.safe_open(path)
    if fd is None:
        return None
    try:
        got = compare(fd, path)
        _state["files"] += 1
        _state["unproven"] += got["unproven"]
        if not got["bad"]:
            return None
        return _act({**got, "fd": fd}, runs, enforce)
    except OSError:
        return None   # un sistema de ficheros que se fue a medias
    finally:
        os.close(fd)


def _act(got: dict, runs, enforce) -> dict:
    from arx.modules import privwatch
    _state["bad"] += 1
    fn = enforce if enforce is not None else privwatch._state.get("enforce_fn")
    on = bool(fn()) if callable(fn) else bool(fn)
    for run in runs:   # primero, parar (si privcontent no lo hizo ya)
        try:
            privwatch.content_elevation(run["pid"], run["birth"], run.get("program") or got["path"], run["uid"],
                                        run["ts"])
        except Exception as _err:  # noqa: BLE001 - uno que falle no deja sin parar a los demás
            vitals.swallowed("cachecheck._act", _err)
    # lo que sigue sin poder soltarse se guarda una vez, no en cada repaso
    marks = tuple((i, _sum(data)) for i, data, _disk in got["bad"])
    before = _retry.get(got["path"])
    kept = before[1] if before and before[0] == marks and before[1] else keep_evidence(got)
    clean = recover(got, runs, on)
    if clean:
        _state["recovered"] += 1
        _retry.pop(got["path"], None)
    elif got["path"] in _retry or len(_retry) < RETRY_MAX:
        _retry[got["path"]] = (marks, kept)
    return finding(got, kept, clean)


def finding(got: dict, kept: str | None, clean: bool) -> dict:
    path = got["path"]
    index, data, disk = got["bad"][0]
    at = next((k for k, (a, b) in enumerate(zip(data, disk or b"")) if a != b), 0) + index * CHUNK
    detail = tr("{path}: the copy the kernel keeps in memory is not what is on the disk (from byte {at})", path=path, at=at)
    detail += tr(" · Arx dropped that copy and checked it again: it is the disk's") if clean else \
        tr(" · it is still in use and could not be dropped: restart what uses it, or the server")
    return {"kind": "system_binary_modified", "sev": "crit", "detail": detail,
            "why": tr("the kernel runs and reads files from that copy; changing it without touching the disk is what a "
                      "kernel flaw allows. Update the kernel and look at who was on the server"),
            "target": {"path": path, "how": "memory", "offset": at, "chunks": len(got["bad"]), "recovered": clean,
                       **({"evidence": kept} if kept else {})},
            "fp_key": f"system_binary_modified|{path}|memory"}


def _ids(paths) -> set[tuple[int, int]]:
    out = set()
    for p in paths:
        try:
            st = os.stat(p)
            out.add((st.st_dev, st.st_ino))
        except OSError:
            continue
    return out


def after_run(program: str, runs: list[dict], fd: int | None = None) -> list[dict]:
    """Desde el hilo de privcontent: alguien ejecutó `program` (abierto en `fd`), que da poderes. Él y lo que va a leer:
    sus bibliotecas, PAM, NSS y las cuentas."""
    runs = [{**r, "program": program} for r in runs]
    paths = dict.fromkeys([*libraries(program), *_glob(MODULES), *auth_files()])
    paths.pop(program, None)
    out = [_look(program, runs, fd=fd)] + [_look(path, runs) for path in local_only(paths)]
    return [f for f in out if f]


def login(now: float | None = None) -> bool:
    """Se ejecutó un programa que abre sesiones (LOGIN_PROGRAMS): ¿toca mirar lo que lee? Como mucho cada AUTH_GAP_S;
    lo de en medio lo ve el barrido."""
    now = time.monotonic() if now is None else now
    if now - _state["auth_at"] < AUTH_GAP_S:
        return False
    _state["auth_at"] = now
    return True


def sweep(privileged, now: float | None = None) -> list[dict]:
    """Desde el barrido: siempre lo que decide quién entra y lo que quedó por soltar; el conjunto entero cada
    FULL_EVERY_S, o ya si `exposed`. Con tope de CPU: lo que no cupo sigue en el barrido siguiente."""
    now = time.monotonic() if now is None else now
    out, begun, started = [], time.thread_time(), time.monotonic()
    for path in list(dict.fromkeys([*_retry, *auth_files()])):
        f = _look(path)
        if f:
            out.append(f)
    _state["exposed"] = exposed()
    if not _state["todo"] and (_state["full_at"] is None or now - _state["full_at"] >= FULL_EVERY_S or
                               _state["exposed"]):
        _state["full_at"] = now
        _state["todo"] = full_set(privileged)
        login_ids.clear()
        login_ids.update(_ids(LOGIN_PROGRAMS))
    todo = _state["todo"]
    while todo and time.thread_time() - begun < PASS_BUDGET_S and time.monotonic() - started < PASS_WALL_S:
        f = _look(todo.pop(0))
        if f:
            out.append(f)
    _state["last_ms"] = round((time.thread_time() - begun) * 1000, 1)
    return out


def status() -> dict:
    return {**{k: v for k, v in _state.items() if k != "todo"}, "waiting": len(_state["todo"]), "tracked": len(_files),
            "to_drop": len(_retry)}


def reset() -> None:
    """Para las pruebas: todo a cero."""
    with _lock:
        for c in (_files, _dev_direct, _deps, _retry, login_ids):
            c.clear()
    _ld_cache[:] = [None, {}]
    _state.update(full_at=None, auth_at=0.0, todo=[], files=0, bytes=0, disk_bytes=0, bad=0, recovered=0, unproven=0,
                  retired=0, last_ms=None, exposed=False)
