"""Arx · sealedcopy: la copia sellada de un runtime de contenedores, comparada por el gate.

runc y crun ejecutan una copia de sí mismos desde un fichero en memoria sellado (CVE-2019-5736). El escudo del núcleo
(kshield, memexec) la deja pasar si su contenido es el de un runtime verificado. Donde el núcleo sabe resumir ficheros
(bpf_ima_file_hash, Linux 5.18, con IMA) lo hace él; donde no, o si es el runtime de dentro de un contenedor, pregunta aquí
por un anillo y repite la llamada hasta que se le contesta (kshield.copy_verdict).

Aquí un hilo del gate abre ese fichero (el de ese inodo y ese dispositivo), comprueba que está sellado (nadie lo puede
cambiar ya), lo compara byte a byte con los runtimes verificados y apunta el resultado en su propio inodo: lo apuntado se va
con él y no vale para otro. El hilo late dos veces por segundo: sin latido, el núcleo no espera.

Los programas que no van por el gancho sino por la función (hookmode) no tienen el almacén de los inodos: ahí el resultado
se apunta por inodo y dispositivo, con caducidad, y el fichero que se dio por bueno queda abierto aquí hasta que caduca:
mientras lo está, ese número de inodo no puede ser de otro."""
from __future__ import annotations

import ctypes
import fcntl
import mmap
import os
import stat
import struct
import threading
import time

from arx import fdwait
from arx.modules import bpflsm as b
from arx.modules import fusefence, hookmode, vitals

RINGBUF = 27                        # BPF_MAP_TYPE_RINGBUF
F_GET_SEALS = 1034
SEALED = 0x2 | 0x4 | 0x8            # F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE
CHUNK = 1 << 20
FDS_MAX = 1024
BEAT_S = 0.5
RECORD = struct.Struct("<QQQ")      # kshield.COPY_ASK: tgid, inodo, dispositivo << 32 | padre
LRU_HASH = 9                        # BPF_MAP_TYPE_LRU_HASH
KEEP_S, KEEP_MAX, KEYED = 15.0, 32, 1024    # cuánto vale lo apuntado por número, ficheros abiertos a la vez, y su mapa
FRESH_S, KEEP_TOP = 2.0, 256                # lo de hace menos aún no se ha usado: no se suelta por ser muchos, hasta KEEP_TOP
HEAD = struct.Struct("<II")         # cada anotación del anillo: su largo (con dos banderas arriba) y su página


def is_sealed(fd: int) -> bool:
    try:
        return fcntl.fcntl(fd, F_GET_SEALS) & SEALED == SEALED
    except OSError:
        return False


def same_bytes(one: int, other: int, size: int) -> bool:
    at = 0
    while at < size:
        mine = os.pread(one, CHUNK, at)
        if not mine or mine != os.pread(other, CHUNK, at):
            return False
        at += len(mine)
    return True


def open_memory_file(pids, ino: int, dev: int, proc: str = "/proc"):
    """El fichero en memoria con ese inodo y ese dispositivo (MKDEV del núcleo), abierto para leer desde un descriptor de
    uno de esos procesos; None si ninguno lo tiene."""
    def same(st) -> bool:
        return (st.st_ino, os.major(st.st_dev) << 20 | os.minor(st.st_dev)) == (ino, dev)
    for pid in pids:
        try:
            fds = sorted((n for n in os.listdir(f"{proc}/{pid}/fd") if n.isdigit()), key=int)[:FDS_MAX]
        except OSError:
            continue
        for n in reversed(fds):     # lo último que abrió, primero
            try:
                if not same(fusefence.proc_stat(f"{proc}/{pid}/fd/{n}")):
                    continue
                f = fusefence.proc_open(f"{proc}/{pid}/fd/{n}")
            except OSError:
                continue
            if same(os.fstat(f.fileno())):
                return f
            f.close()
    return None


def runtime_key(st: os.stat_result, path: str, exempt: dict) -> bytes | None:
    """Su clave en `exempt` con X_RUNTIME (kshield.exe_key_of): la de lo abierto o, donde el núcleo ve otro dispositivo
    (btrfs), la de su ruta si en ella sigue estando ese mismo fichero. None: no es un runtime verificado."""
    from arx.modules import kshield

    def known(key) -> bool:
        return key is not None and bool(exempt.get(key, 0) & kshield.X_RUNTIME)
    if not stat.S_ISREG(st.st_mode):
        return None
    ns = st.st_ctime_ns
    key = struct.pack("<QIIq", st.st_ino, (os.major(st.st_dev) << 20) | os.minor(st.st_dev), ns % 1_000_000_000,
                      ns // 1_000_000_000)
    if known(key):
        return key
    try:
        real = os.path.realpath(path)
        there = os.stat(real)
    except OSError:
        return None
    if (there.st_dev, there.st_ino, there.st_ctime_ns) != (st.st_dev, st.st_ino, ns):
        return None
    key = kshield.exe_key_of(real)
    return key if known(key) else None


def is_a_runtime(fd: int, paths, exempt: dict) -> bool:
    """¿Es, byte a byte, uno de esos programas, y ese programa un runtime verificado antes y después de leerlo?"""
    size = os.fstat(fd).st_size
    for path in paths:
        try:
            with fusefence.proc_open(path) as ref:
                st = os.fstat(ref.fileno())
                if st.st_size != size or not size:
                    continue
                key = runtime_key(st, path, exempt)
                if key is not None and same_bytes(fd, ref.fileno(), size) and \
                        runtime_key(os.fstat(ref.fileno()), path, exempt) == key:
                    return True
        except OSError:
            continue
    return False


class Answers:
    """Los mapas con los que memexec pregunta, y el hilo que contesta. Los descriptores son suyos: los cierra el propio hilo
    al irse."""

    def __init__(self, shield):
        self.shield = shield
        self.fds: list[int] = []
        self.asked = 0
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._ring = None
        self._wake: tuple[int, ...] = ()
        self._kept: dict[bytes, tuple[int, int]] = {}      # {clave: (descriptor, hasta cuándo)}, del más antiguo al último
        page = mmap.PAGESIZE
        try:
            self.copies_fd = self._keep(b.inode_storage_create(b"arx_ks_copies") if hookmode.inode_storage() else
                                        b.map_create(16, 16, KEYED, b"arx_ks_copies", LRU_HASH))
            self.beat_fd = self._keep(b.map_create(4, 8, 1, b"arx_ks_copybt", b.BPF_MAP_TYPE_ARRAY,
                                                   b.BPF_F_RDONLY_PROG))
            self.ring_fd = self._keep(b.map_create(0, 0, page, b"arx_ks_copyrg", RINGBUF))
            self._ring = (mmap.mmap(self.ring_fd, page, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE),
                          mmap.mmap(self.ring_fd, 3 * page, mmap.MAP_SHARED, mmap.PROT_READ, offset=page))
            self._wake = os.pipe()
        except BaseException:
            self._let_go()
            raise

    def _keep(self, fd: int) -> int:
        self.fds.append(fd)
        return fd

    def fds_dict(self) -> dict:
        return {"copies": self.copies_fd, "copies_beat": self.beat_fd, "copies_ring": self.ring_fd}

    def beat(self) -> None:
        b.map_update(self.beat_fd, struct.pack("<I", 0), struct.pack("<Q", time.monotonic_ns()))

    def alive(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self) -> None:
        """El hilo, si no está."""
        if self.alive() or self._stop.is_set() or not self.fds:
            return
        t = threading.Thread(target=self._run, name="arx-copies", daemon=True)
        try:
            t.start()
        except RuntimeError as err:
            vitals.swallowed("sealedcopy.Answers.start", err)
            return
        self._thread = t

    def _run(self) -> None:
        try:
            while not self._stop.is_set():
                try:
                    self.beat()
                    fdwait.wait([self.ring_fd, self._wake[0]], (), BEAT_S)
                    self.answer()
                    self._expire(time.monotonic_ns())
                except Exception as err:  # noqa: BLE001 - se cuenta, y sigue contestando
                    vitals.swallowed("sealedcopy.Answers._run", err)
                    self._stop.wait(0.05)
        finally:
            if self._stop.is_set():
                self._let_go()

    def questions(self) -> list[tuple[int, int, int]]:
        """Lo preguntado desde la última vez, y leído: [(tgid, inodo, dispositivo << 32 | padre)]."""
        page, (mine, theirs), out = mmap.PAGESIZE, self._ring, []
        pos = struct.unpack_from("<Q", mine, 0)[0]
        end = struct.unpack_from("<Q", theirs, 0)[0]
        while pos < end:
            n = HEAD.unpack_from(theirs, page + pos % page)[0]
            if n & 1 << 31:                    # aún la está escribiendo
                break
            size = n & ~(1 << 30)
            if not n & 1 << 30 and size == RECORD.size:
                out.append(RECORD.unpack_from(theirs, page + pos % page + HEAD.size))
            pos += (size + HEAD.size + 7) & ~7
        head = ctypes.c_uint64.from_buffer(mine)
        head.value = pos
        del head                               # sin esto, el mapa de memoria no se podría cerrar
        return out

    def answer(self) -> None:
        for tgid, ino, rest in self.questions():
            self.asked += 1
            try:
                self.judge([p for p in (tgid, rest & 0xFFFFFFFF) if p > 1], ino, rest >> 32)
            except (OSError, ValueError) as err:       # esa espera acaba sola, y se le aplica la política
                vitals.swallowed("sealedcopy.Answers.answer", err)
            self.beat()

    def judge(self, pids: list[int], ino: int, dev: int, proc: str = "/proc") -> bool | None:
        """¿Es esa copia un runtime verificado? Se compara con el programa que la ejecuta (en su contenedor, si es uno) y
        con los de este equipo, y queda apuntado en su inodo. None: ninguno de esos procesos la tiene."""
        from arx.modules import kshield
        f = open_memory_file(pids, ino, dev, proc)
        if f is None:
            return None
        with f:
            fd = f.fileno()
            paths = [*(f"{proc}/{p}/exe" for p in pids), *(getattr(self.shield, "_runtime_paths", None) or ())]
            ok = is_sealed(fd) and is_a_runtime(fd, paths, self.shield.exempt)
            said = kshield.COPY_OK if ok else kshield.COPY_NO
            if hookmode.inode_storage():
                b.map_update(self.copies_fd, struct.pack("<i", fd), struct.pack("<Q", said))
            else:
                self._note(struct.pack("<QQ", ino, dev), said, fd, time.monotonic_ns())
        return ok

    def _note(self, key: bytes, said: int, fd: int, now: int) -> None:
        """Lo apunta por número. Lo que vale (y solo eso) se queda abierto hasta después de caducar."""
        from arx.modules import kshield
        self._forget(key)
        self._expire(now, room=1)
        until = now + int(KEEP_S * 1e9)
        if said == kshield.COPY_OK:
            self._kept[key] = (os.dup(fd), until)
        b.map_update(self.copies_fd, key, struct.pack("<QQ", said, until))

    def _expire(self, now: int, room: int = 0) -> None:
        fresh = now + int((KEEP_S - FRESH_S) * 1e9)
        for key, (_fd, until) in list(self._kept.items()):
            if now > until or len(self._kept) + room > (KEEP_TOP if until > fresh else KEEP_MAX):
                self._forget(key)

    def _forget(self, key: bytes) -> None:
        """Primero deja de valer, y después se suelta el fichero."""
        if key in self._kept:
            b.map_delete(self.copies_fd, key)
            os.close(self._kept.pop(key)[0])

    def _let_go(self) -> None:
        for key in list(self._kept):
            self._forget(key)
        for m in self._ring or ():
            try:
                m.close()
            except (OSError, ValueError, BufferError):
                pass
        self._ring = None
        fds, self.fds, self._wake = [*self.fds, *self._wake], [], ()
        for fd in fds:
            try:
                os.close(fd)
            except OSError:
                pass

    def close(self) -> None:
        """Se acabó: el hilo cierra lo suyo; si no lo hubo, aquí."""
        self._stop.set()
        t = self._thread
        if t is None or not t.is_alive():
            self._let_go()
            return
        try:
            os.write(self._wake[1], b"x")
        except (OSError, IndexError):      # el hilo ya cerró lo suyo
            pass
        t.join(1.0)
