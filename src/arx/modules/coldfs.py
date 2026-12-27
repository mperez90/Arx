"""Arx · coldfs: los sistemas de ficheros de un disco que no está en marcha, para `arx verify-disk` (0.1.3)

ext2/3/4 se leen de sus bloques (ext4raw). XFS, btrfs y la partición EFI (vfat), con el núcleo del sistema de rescate:

  · a través de un dispositivo loop de solo lectura, así que ningún montaje puede escribir en el disco, tampoco el que
    repasaría un diario pendiente;
  · montados en un directorio nuevo y privado, dentro de un espacio de montajes propio: se desmontan al acabar y, si el
    proceso muere antes, con él;
  · con ro, nodev, nosuid y noexec; XFS con norecovery y btrfs con nologreplay;
  · nunca lo que está montado o en uso.

Todos dan la misma interfaz que Ext4 (root, inode, listdir, read, chunks, target, open): quien lee un disco no sabe de
qué tipo es. `Joined` junta los de un servidor según su /etc/fstab: la raíz, /boot, la partición EFI, los subvolúmenes.
"""
from __future__ import annotations

import ctypes
import errno
import fcntl
import os
import platform
import re
import stat
import struct
import tempfile
import time

from arx.i18n import tr
from arx.modules import ext4raw

SECTOR = 512
MS_RDONLY, MS_NOSUID, MS_NODEV, MS_NOEXEC, MS_REC, MS_PRIVATE = 1, 2, 4, 8, 1 << 14, 1 << 18
MNT_DETACH, UMOUNT_NOFOLLOW = 2, 8
CLONE_NEWNS = 0x20000
LOOP_SET_FD, LOOP_SET_STATUS64, LOOP_CONFIGURE, LOOP_CTL_GET_FREE = 0x4C00, 0x4C04, 0x4C0A, 0x4C82
LO_FLAGS_READ_ONLY, LO_FLAGS_AUTOCLEAR = 1, 4
ESP_GUID = bytes.fromhex("28732ac11ff8d211ba4b00a0c93ec93b")
EXT, KERNEL_READ = ("ext2", "ext3", "ext4"), ("xfs", "btrfs", "vfat")
OPTIONS = {"xfs": ("norecovery,nouuid",), "vfat": ("",),
           "btrfs": ("rescue=nologreplay", "nologreplay", "rescue=nologreplay,degraded")}
MAX_MOUNTS = 64
WORK, WORK_S = "arx-cold-", 60.0         # la carpeta donde se monta, y lo que se espera antes de darla por abandonada


class ColdError(Exception):
    """No se puede leer, con el motivo dicho."""


# ── qué hay en cada partición ─────────────────────────────────────────────────────────────────────────────────────────
def _guid(raw: bytes) -> str:
    a, b, c = struct.unpack_from("<IHH", raw)
    return f"{a:08x}-{b:04x}-{c:04x}-{raw[8:10].hex()}-{raw[10:16].hex()}"


def partitions(fd: int) -> list[dict]:
    """El propio inicio y cada partición de una tabla GPT o MBR: {"off", "size" (0: hasta el final), "n", "partuuid",
    "partlabel", "esp"}."""
    def part(off, size=0, n=0, uuid="", label="", esp=False):
        return {"off": off, "size": size, "n": n, "partuuid": uuid, "partlabel": label, "esp": esp}
    out = [part(0)]
    head = os.pread(fd, 8192, 0)
    for sector in (SECTOR, 4096):
        if head[sector:sector + 8] != b"EFI PART":
            continue
        entries_lba, count, size = struct.unpack_from("<QII", head, sector + 72)
        if 0 < count <= 256 and 128 <= size <= 1024:
            table = os.pread(fd, count * size, entries_lba * sector)
            for i in range(count):
                e = table[i * size:(i + 1) * size]
                if len(e) < 128 or e[:16] == b"\0" * 16:
                    continue
                first, last = struct.unpack_from("<QQ", e, 32)
                out.append(part(first * sector, max(0, last - first + 1) * sector, i + 1, _guid(e[16:32]),
                                e[56:128].decode("utf-16-le", "replace").split("\0")[0], e[:16] == ESP_GUID))
        return out
    if len(head) >= SECTOR and head[510:512] == b"\x55\xaa":
        disk_id, = struct.unpack_from("<I", head, 440)
        for i in range(4):
            ptype = head[446 + i * 16 + 4]
            start, count = struct.unpack_from("<II", head, 446 + i * 16 + 8)
            if ptype and ptype != 0xEE and start:
                out.append(part(start * SECTOR, count * SECTOR, i + 1, f"{disk_id:08x}-{i + 1:02x}", "", ptype == 0xEF))
    return out


def identify(fd: int, off: int) -> dict | None:
    """{"type", "uuid", "label"} de lo que empieza ahí, o None si no se reconoce."""
    def at(n, where):
        return os.pread(fd, n, off + where)

    def text(raw):
        return raw.split(b"\0")[0].decode("utf-8", "replace").rstrip()
    try:
        head = at(4096, 0)
        if len(head) < 1536:
            return None
        if head[:4] == b"XFSB":
            return {"type": "xfs", "uuid": _hex_uuid(head[32:48]), "label": text(head[108:120])}
        if head[:6] == b"LUKS\xba\xbe":
            return {"type": "luks", "uuid": text(head[168:208]), "label": ""}
        if any(head[i * SECTOR:i * SECTOR + 8] == b"LABELONE" for i in range(4)):
            return {"type": "lvm", "uuid": "", "label": ""}
        if head[1024 + 0x38:1024 + 0x3A] == b"\x53\xef":
            return {"type": "ext4", "uuid": _hex_uuid(head[1024 + 0x68:1024 + 0x78]),
                    "label": text(head[1024 + 0x78:1024 + 0x88])}
        if head[510:512] == b"\x55\xaa" and (head[82:90] == b"FAT32   " or head[54:59] in (b"FAT12", b"FAT16")):
            base = 67 if head[82:90] == b"FAT32   " else 39
            serial, = struct.unpack_from("<I", head, base)
            return {"type": "vfat", "uuid": f"{serial >> 16:04X}-{serial & 0xFFFF:04X}", "label": text(head[base + 4:base + 15])}
        sb = at(4096, 0x10000)
        if sb[0x40:0x48] == b"_BHRfS_M":
            return {"type": "btrfs", "uuid": _hex_uuid(sb[0x20:0x30]), "label": text(sb[0x12B:0x12B + 256])}
        if head[:4] == b"\xfc\x4e\x2b\xa9" or at(4, 4096) == b"\xfc\x4e\x2b\xa9":
            return {"type": "raid", "uuid": "", "label": ""}
    except (OSError, struct.error):
        pass
    return None


def _hex_uuid(raw: bytes) -> str:
    h = raw.hex()
    return f"{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:]}"


_ESCAPED = re.compile(r"\\([0-7]{3})")


def fstab(text: str) -> list[dict]:
    """Lo que el servidor monta de sus discos, en orden de profundidad: {"spec", "at", "type", "opts"}."""
    out = []
    for line in text.split("\n"):
        f = line.split()
        if len(f) < 3 or f[0].startswith("#") or not f[1].startswith("/"):
            continue
        if f[2] not in (*EXT, *KERNEL_READ, "auto"):
            continue
        at, spec = (_ESCAPED.sub(lambda m: chr(int(m[1], 8)), x) for x in (f[1], f[0]))
        out.append({"spec": spec.replace('"', ""), "at": at.rstrip("/") or "/", "type": f[2],
                    "opts": f[3].split(",") if len(f) > 3 else []})
    return sorted(out, key=lambda e: e["at"].count("/") if e["at"] != "/" else 0)


# ── los de una carpeta montada, con la misma interfaz que Ext4 ────────────────────────────────────────────────────────

class Folder:
    """Un sistema de ficheros ya montado. Su «inodo» es la ruta desde arriba; quien resuelve los enlaces es quien
    llama, así que aquí ninguno se sigue."""
    root = ""

    def __init__(self, top: str):
        self.top = top

    def _real(self, rel: str) -> str:
        return f"{self.top}/{rel}" if rel else self.top

    def inode(self, rel: str) -> dict:
        st = os.lstat(self._real(rel))
        return {"ino": rel, "mode": st.st_mode, "size": st.st_size, "links": st.st_nlink, "flags": 0,
                "mtime_ns": st.st_mtime_ns, "ctime_ns": st.st_ctime_ns, "nr": st.st_ino,
                "uid": st.st_uid, "gid": st.st_gid}

    def listdir(self, ino: dict, cache: bool = False) -> dict[str, tuple[str, str]]:
        if not stat.S_ISDIR(ino["mode"]):
            return {}
        with os.scandir(self._real(ino["ino"])) as it:
            return {e.name: (self._under(ino, e.name), "link" if e.is_symlink() else
                             "dir" if e.is_dir(follow_symlinks=False) else
                             "file" if e.is_file(follow_symlinks=False) else "?") for e in it}

    @staticmethod
    def _under(ino: dict, name: str) -> str:
        return f"{ino['ino']}/{name}" if ino["ino"] else name

    def child(self, ino: dict, name: str) -> str | None:
        """El «inodo» de `name` en esa carpeta, o None."""
        num = self._under(ino, name)
        return num if stat.S_ISDIR(ino["mode"]) and os.path.lexists(self._real(num)) else None

    def open(self, ino: dict):
        fd = os.open(self._real(ino["ino"]), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        return os.fdopen(fd, "rb", buffering=0)

    def chunks(self, ino: dict, chunk: int = 1 << 20):
        with self.open(ino) as fh:
            while data := fh.read(chunk):
                yield data

    def read(self, ino: dict, limit: int | None = None) -> bytes:
        want = ino["size"] if limit is None else min(limit, ino["size"])
        out = []
        with self.open(ino) as fh:
            while want > 0 and (data := fh.read(min(want, 1 << 20))):
                out.append(data)
                want -= len(data)
        return b"".join(out)

    def target(self, ino: dict) -> bytes:
        return os.fsencode(os.readlink(self._real(ino["ino"])))


class Joined:
    """Varios como uno solo: cada carpeta donde el servidor monta otro lleva a la raíz de ese otro. El «inodo» es
    (cuál, el suyo)."""

    def __init__(self, first):
        self.all = [first]
        self.over: dict = {}
        self.root = (0, first.root)

    def join(self, at: dict, fs) -> None:
        self.all.append(fs)
        self.over[at["ino"]] = (len(self.all) - 1, fs.root)

    def inode(self, num) -> dict:
        while num in self.over:
            num = self.over[num]
        k, n = num
        return {**self.all[k].inode(n), "ino": num}

    def _in(self, ino: dict):
        k, n = ino["ino"]
        return k, self.all[k], {**ino, "ino": n}

    def listdir(self, ino: dict, cache: bool = False) -> dict:
        k, fs, own = self._in(ino)
        return {name: ((k, n), t) for name, (n, t) in fs.listdir(own, cache).items()}

    def child(self, ino: dict, name: str):
        k, fs, own = self._in(ino)
        hit = fs.child(own, name)
        return None if hit is None else (k, hit)

    def open(self, ino: dict):
        _k, fs, own = self._in(ino)
        return fs.open(own)

    def chunks(self, ino: dict, chunk: int = 1 << 20):
        _k, fs, own = self._in(ino)
        return fs.chunks(own, chunk)

    def read(self, ino: dict, limit: int | None = None) -> bytes:
        _k, fs, own = self._in(ino)
        return fs.read(own, limit)

    def target(self, ino: dict) -> bytes:
        _k, fs, own = self._in(ino)
        return fs.target(own)


# ── montar, sin poder escribir ────────────────────────────────────────────────────────────────────────────────────────
def _loop_config(fd: int, off: int, size: int) -> tuple[bytes, bytes]:
    info = struct.pack("<QQQQQIIII", 0, 0, 0, off, size, 0, 0, 0, LO_FLAGS_READ_ONLY | LO_FLAGS_AUTOCLEAR) + bytes(176)
    return struct.pack("<II", fd, 0) + info + bytes(64), info


def attach(fd: int, off: int, size: int) -> tuple[int, str]:
    """(descriptor, ruta) de un loop de solo lectura sobre ese tramo. Se suelta solo cuando nadie lo usa."""
    import fcntl
    try:
        ctl = os.open("/dev/loop-control", os.O_RDWR | os.O_CLOEXEC)
    except OSError as e:
        raise ColdError(tr("this system has no loop devices ({e})", e=e.strerror)) from e
    config, info = _loop_config(fd, off, size)
    try:
        for _ in range(64):
            path = f"/dev/loop{fcntl.ioctl(ctl, LOOP_CTL_GET_FREE)}"
            loop = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
            try:
                try:
                    fcntl.ioctl(loop, LOOP_CONFIGURE, config)
                except OSError as e:
                    if e.errno not in (errno.EINVAL, errno.ENOTTY):
                        raise
                    fcntl.ioctl(loop, LOOP_SET_FD, fd)              # un núcleo anterior al 5.8: en dos pasos
                    fcntl.ioctl(loop, LOOP_SET_STATUS64, info)
                return loop, path
            except OSError as e:
                os.close(loop)
                if e.errno != errno.EBUSY:                          # otro se quedó con él entre medias: el siguiente
                    raise
    finally:
        os.close(ctl)
    raise ColdError(tr("no free loop device"))


def busy(path: str, mine=()) -> bool:
    """¿Está montado, o lo usa otro (LVM, RAID, swap)? El núcleo no da un dispositivo en exclusiva si es así. Una
    imagen, si la usa un loop que lo esté y no es de `mine`."""
    try:
        if stat.S_ISBLK(os.stat(path).st_mode):
            os.close(os.open(path, os.O_RDONLY | os.O_EXCL | os.O_CLOEXEC))
            return False
    except OSError:
        return True
    real = os.path.realpath(path)
    try:
        loops = [n for n in os.listdir("/sys/block") if n.startswith("loop") and f"/dev/{n}" not in mine]
    except OSError:
        return False
    for name in loops:
        try:
            with open(f"/sys/block/{name}/loop/backing_file", encoding="utf-8", errors="surrogateescape",
                      newline="\n") as f:
                if f.read().rstrip("\n") == real and busy(f"/dev/{name}"):
                    return True
        except OSError:
            continue
    return False


def _own_folder(fd: int) -> bool:
    """Marca como en uso una carpeta de trabajo mientras viva quien la abrió. False si ya lo está."""
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return True
    except OSError:
        return False


def _sweep() -> None:
    """Quita las carpetas de trabajo de una lectura cortada. Solo carpetas vacías (`rmdir`): los montajes se fueron con ella."""
    top = tempfile.gettempdir()
    for name in os.listdir(top):
        if not name.startswith(WORK):
            continue
        path = os.path.join(top, name)
        try:
            fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except OSError:
            continue
        try:
            st = os.fstat(fd)
            if st.st_uid == os.geteuid() and abs(time.time() - st.st_mtime) > WORK_S and _own_folder(fd):
                for sub in os.listdir(fd):
                    os.rmdir(sub, dir_fd=fd)
                os.rmdir(path)
        except OSError:
            pass                         # algo que no es una carpeta vacía: no es nuestro resto, no se toca
        finally:
            os.close(fd)


class Mounts:
    """Los montajes de una comprobación. `close()` los deshace todos y vuelve al espacio de montajes de antes."""

    def __init__(self):
        self.libc = None
        self.dirs: list[str] = []
        self.fds: list[int] = []
        self.old = self.base = self.lock = None
        self.loops: dict[tuple, str] = {}

    def _check(self, rc: int) -> None:
        if rc != 0:
            e = ctypes.get_errno()
            raise ColdError(tr("no private mounts here: {e}", e=os.strerror(e)))

    def _enter(self) -> None:
        if self.old is not None:
            return
        if platform.system() != "Linux" or os.geteuid() != 0:
            raise ColdError(tr("it takes root on a Linux system"))
        self.libc = ctypes.CDLL(None, use_errno=True)
        self.libc.mount.argtypes = [ctypes.c_char_p] * 3 + [ctypes.c_ulong, ctypes.c_char_p]
        old = os.open("/proc/thread-self/ns/mnt", os.O_RDONLY | os.O_CLOEXEC)
        if self.libc.unshare(CLONE_NEWNS) != 0:
            e = ctypes.get_errno()
            os.close(old)
            raise ColdError(tr("no private mounts here: {e}", e=os.strerror(e)))
        self.old = old
        try:
            self.cwd = os.getcwd()
        except OSError:
            self.cwd = "/"
        self._check(self.libc.mount(None, b"/", None, MS_REC | MS_PRIVATE, None))
        _sweep()
        self.base = tempfile.mkdtemp(prefix=WORK)
        self.lock = os.open(self.base, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        _own_folder(self.lock)

    def mount(self, devices: list[tuple[int, int, int]], fstype: str, extra: str = "") -> str:
        """Monta el sistema de ficheros de esos (fd, desplazamiento, tamaño) y da la carpeta. Más de uno: btrfs sobre
        varios discos."""
        self._enter()
        if len(self.dirs) >= MAX_MOUNTS:
            raise ColdError(tr("too many file systems"))
        paths = []
        for dev in devices:
            if dev not in self.loops:
                fd, self.loops[dev] = attach(*dev)
                self.fds.append(fd)
            paths.append(self.loops[dev])
        top = os.path.join(self.base, str(len(self.dirs)))
        os.mkdir(top, 0o700)
        fs, flags, err = fstype.encode("ascii"), MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC, 0
        for options in OPTIONS[fstype]:
            data = ",".join(x for x in (options, extra, *(f"device={p}" for p in paths[1:])) if x)
            if self.libc.mount(os.fsencode(paths[0]), os.fsencode(top), fs, flags, os.fsencode(data)) == 0:
                self.dirs.append(top)
                return top
            err = err or ctypes.get_errno()
        os.rmdir(top)
        raise ColdError(tr("this system's kernel cannot read {t}: use a rescue system that can", t=fstype)
                        if err == errno.ENODEV else tr("cannot mount this {t}: {e}", t=fstype, e=os.strerror(err)))

    def close(self) -> None:
        for top in reversed(self.dirs):
            self.libc.umount2(os.fsencode(top), MNT_DETACH | UMOUNT_NOFOLLOW)
            try:
                os.rmdir(top)
            except OSError:
                pass
        for fd in self.fds:
            os.close(fd)
        self.dirs, self.fds, self.loops = [], [], {}
        if self.base:
            try:
                os.rmdir(self.base)
            except OSError:
                pass
        if self.old is not None:
            self.libc.setns(self.old, CLONE_NEWNS)
            os.close(self.old)
            os.chdir(self.cwd)
        if self.lock is not None:
            os.close(self.lock)
        self.old = self.base = self.lock = None


# ── todo lo de un servidor ────────────────────────────────────────────────────────────────────────────────────────────
class Source:
    """Una partición con un sistema de ficheros reconocido."""

    def __init__(self, path: str, fd: int, part: dict, what: dict, first: bool):
        self.path, self.fd, self.part, self.what, self.first = path, fd, part, what, first
        self.used = False

    @property
    def device(self) -> tuple:
        node = self.node()
        return (node, 0) if node != self.path or not self.part["off"] else (node, self.part["off"])

    @property
    def key(self) -> tuple[int, int, int]:
        return self.fd, self.part["off"], self.part["size"]

    def node(self) -> str:
        """El dispositivo de esa partición (para saber si está en uso), o el del disco."""
        if not self.part["off"]:
            return self.path
        try:
            name = os.path.basename(os.path.realpath(self.path))
            for sub in os.listdir(f"/sys/class/block/{name}"):
                try:
                    with open(f"/sys/class/block/{name}/{sub}/start", encoding="ascii", newline="\n") as f:
                        if int(f.read()) * SECTOR == self.part["off"]:
                            return f"/dev/{sub}"
                except (OSError, ValueError):
                    continue
        except OSError:
            pass
        return self.path


class Server:
    """El disco dado y, si hace falta, los demás de esta máquina: busca la raíz y le junta lo que dice su fstab."""

    def __init__(self, path: str):
        self.path, self.mounts = path, Mounts()
        self.fds = [os.open(path, os.O_RDONLY | os.O_CLOEXEC)]
        self.fd = self.fds[0]
        self.sources = self._sources(path, self.fd, True)
        self._rest: list[Source] | None = None
        self.kernel_read: list[dict] = []        # lo que leyó el núcleo del rescate, para decirlo
        self.unread: list[dict] = []

    def _sources(self, path: str, fd: int, first: bool) -> list[Source]:
        out = []
        for part in partitions(fd):
            what = identify(fd, part["off"])
            if what is not None:
                out.append(Source(path, fd, part, what, first))
        return out

    def rest(self) -> list[Source]:
        """Los demás dispositivos de bloques de esta máquina (LVM y RAID activos incluidos), si se dio uno."""
        if self._rest is None:
            self._rest = []
            try:
                mine = os.fstat(self.fd)
                names = sorted(os.listdir("/sys/class/block")) if stat.S_ISBLK(mine.st_mode) else []
            except OSError:
                names = []
            for name in names:
                if re.match(r"(loop|ram|zram|sr|fd)\d", name):
                    continue
                path = f"/dev/{name}"
                try:
                    st = os.stat(path)
                    if not stat.S_ISBLK(st.st_mode) or st.st_rdev == mine.st_rdev:
                        continue
                    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
                    self.fds.append(fd)
                    if (what := identify(fd, 0)) is not None:
                        with_id = {**partitions(fd)[0], **self._part_ids(name)}
                        self._rest.append(Source(path, fd, with_id, what, False))
                except (OSError, struct.error):
                    continue
        return self._rest

    def _on_top(self, path: str) -> bool:
        """¿Es un volumen (LVM, RAID, cifrado abierto) que está sobre el disco dado o sobre una de sus particiones?"""
        mine = os.path.basename(os.path.realpath(self.path))
        todo, seen = [os.path.basename(path)], set()
        while todo and len(seen) < 256:
            name = todo.pop()
            try:
                below = os.listdir(f"/sys/class/block/{name}/slaves")
            except OSError:
                continue
            for b in below:
                if b == mine or os.path.isdir(f"/sys/class/block/{mine}/{b}"):
                    return True
                if b not in seen:
                    seen.add(b)
                    todo.append(b)
        return False

    def _part_ids(self, name: str) -> dict:
        """El PARTUUID y la etiqueta de una partición, de la tabla de su disco."""
        try:
            with open(f"/sys/class/block/{name}/start", encoding="ascii", newline="\n") as f:
                off = int(f.read()) * SECTOR
            fd = os.open("/dev/" + os.path.basename(os.path.dirname(os.path.realpath(f"/sys/class/block/{name}"))),
                         os.O_RDONLY | os.O_CLOEXEC)
        except (OSError, ValueError):
            return {}
        try:
            return next(({k: p[k] for k in ("partuuid", "partlabel", "esp", "n")} for p in partitions(fd)
                         if p["off"] == off), {})
        except (OSError, struct.error):
            return {}
        finally:
            os.close(fd)

    def find(self, entry: dict) -> Source:
        """La partición que nombra una línea de fstab: del disco dado y, si no, de otro, si es una sola."""
        spec, _, value = entry["spec"].partition("=")
        if m := re.match(r"/dev/disk/by-(uuid|label|partuuid|partlabel)/(.+)$", entry["spec"]):
            spec, value = m[1].upper(), m[2]
        keys = {"UUID": "uuid", "LABEL": "label", "PARTUUID": "partuuid", "PARTLABEL": "partlabel"}

        def is_it(s: Source) -> bool:
            if entry["type"] in KERNEL_READ and s.what["type"] != entry["type"]:
                return False
            if spec in keys:
                got = s.what.get(keys[spec]) or s.part.get(keys[spec]) or ""
                return bool(value) and got.lower() == value.lower()
            if s.first and s.part["n"]:                              # /dev/sda2: el nombre es el que tenía allí
                return entry["spec"].startswith("/dev/") and not entry["spec"].startswith("/dev/mapper/") \
                    and bool(re.search(rf"(?<!\d){s.part['n']}$", entry["spec"]))
            try:
                return entry["spec"].startswith("/dev/") and \
                    os.stat(entry["spec"]).st_rdev == os.stat(s.path).st_rdev != 0
            except OSError:
                return False
        hits = [s for s in self.sources if is_it(s)] or [s for s in self.rest() if is_it(s)]
        if not hits:
            raise ColdError(tr("{x} is not here", x=entry["spec"]))
        if len(hits) > 1 and (len({s.what["uuid"] for s in hits}) > 1 or hits[0].what["type"] != "btrfs"):
            raise ColdError(tr("there is more than one {x} here", x=entry["spec"]))
        return hits[0]

    def folder(self, src: Source, extra: str = "") -> Folder:
        """Un XFS, btrfs o vfat, montado para leerlo."""
        group = self._group(src)
        for s in group:
            if busy(s.node(), self.mounts.loops.values()):
                raise ColdError(tr("{x} is in use: check it from a rescue system, or unmount it first", x=s.node()))
        return Folder(self.mounts.mount([s.key for s in group], src.what["type"], extra))

    def _group(self, src: Source) -> list[Source]:
        """Ese, y los demás dispositivos de un btrfs repartido."""
        out = {src.device: src}
        if src.what["type"] == "btrfs":
            for s in self.sources + self.rest():
                if s.what["type"] == "btrfs" and s.what["uuid"] == src.what["uuid"]:
                    out.setdefault(s.device, s)
        return list(out.values())

    def roots(self):
        """(fuente, sistema de ficheros) que pueden ser la raíz: los de este disco y los volúmenes activos encima de él."""
        for s in self.sources + [s for s in self.rest() if self._on_top(s.path)]:
            kind = s.what["type"]
            try:
                if kind == "ext4":
                    yield s, ext4raw.Ext4(s.fd, s.part["off"])
                elif kind == "xfs":
                    yield s, self.folder(s)
                elif kind == "btrfs":
                    yield s, self.folder(s)                          # el subvolumen por omisión
                    top = self.folder(s, "subvolid=5")
                    names = [n for n, (_i, t) in top.listdir(top.inode("")).items() if t == "dir"]
                    for name in sorted(names, key=lambda n: (n not in ("@", "root", "@rootfs"), n)):
                        yield s, Folder(f"{top.top}/{name}")
            except ColdError as e:
                self.unread.append({"at": s.node() if s.part["off"] else s.path, "type": kind, "why": str(e)})
            except (ext4raw.NotExt4, OSError, struct.error, ValueError):
                continue

    def joined(self, disk, root: Source):
        """`disk.fs` con lo que monta su fstab encima. `disk` resuelve las rutas (con los enlaces del propio disco)."""
        self._use(root)
        self.unread = []                         # lo que no se pudo leer buscando la raíz: lo que importe, vuelve a salir
        entries = fstab((disk.read("/etc/fstab", 1 << 20) or b"").decode("utf-8", "surrogateescape"))
        whole = Joined(disk.fs)
        disk.fs = whole
        if root.what["type"] in KERNEL_READ:
            self.kernel_read.append({"at": "/", "type": root.what["type"]})
        seen = {"/"}
        for e in entries:
            if e["at"] in seen or "bind" in e["opts"] or (at := disk.stat(e["at"], follow=True)) is None \
                    or not stat.S_ISDIR(at["mode"]):
                continue
            seen.add(e["at"])
            try:
                src = self.find(e)
            except ColdError as exc:
                self.unread.append({"at": e["at"], "type": e["type"], "why": str(exc)})
                continue
            self._join(whole, e["at"], at, src, e["opts"])
        if not any(p in seen for p in ("/boot/efi", "/efi")):       # la monta systemd por su cuenta, sin fstab
            esp = [s for s in self.sources if s.part["esp"] and s.what["type"] == "vfat" and not s.used]
            for path in ("/boot/efi", "/efi", "/boot"):
                at = disk.stat(path, follow=True) if len(esp) == 1 else None
                if at is not None and path not in seen and stat.S_ISDIR(at["mode"]) and \
                        not set(disk.listdir(path)) - {".", ".."}:
                    self._join(whole, path, at, esp[0], [])
                    break
        return whole

    def _join(self, whole: Joined, path: str, at: dict, src: Source, opts: list[str]) -> None:
        kind = src.what["type"]
        try:
            if kind == "ext4":
                fs = ext4raw.Ext4(src.fd, src.part["off"])
            elif kind in KERNEL_READ:
                fs = self.folder(src, next((o for o in opts if re.match(r"subvol(id)?=", o)), "")
                                 if kind == "btrfs" else "")
            else:
                raise ColdError(tr("it is {t}", t=kind))
            fs.inode(fs.root)
            whole.join(at, fs)
            self._use(src)
            if kind in KERNEL_READ:
                self.kernel_read.append({"at": path, "type": kind})
        except (ColdError, ext4raw.NotExt4, OSError, struct.error, ValueError) as e:
            self.unread.append({"at": path, "type": kind, "why": str(e)})

    def _use(self, src: Source) -> None:
        for s in self._group(src):
            s.used = True

    def needs(self) -> str:
        """Qué hay en el disco dado que hay que activar o abrir antes para llegar a los ficheros."""
        kinds = {s.what["type"] for s in self.sources}
        return next((k for k in ("lvm", "raid", "luks") if k in kinds), "")

    def left(self) -> list[int]:
        """Dónde empiezan, en el disco dado, los sistemas de ficheros que no se han leído."""
        return [s.part["off"] for s in self.sources if not s.used and s.what["type"] in (*EXT, *KERNEL_READ)]

    def close(self) -> None:
        self.mounts.close()
        for fd in self.fds:
            os.close(fd)
        self.fds = []
