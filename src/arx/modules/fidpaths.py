"""Avisos de fanotify que identifican el fichero por su manejador (FAN_REPORT_FID) en lugar de por un descriptor abierto.

Un aviso con descriptor retiene el montaje por el que llegó hasta que se lee y se cierra; con manejador no retiene nada, y el
administrador, o el motor de contenedores con sus montajes temporales, desmonta cuando quiere aunque Arx vaya atrasado.

  · `mark` pone la marca del sistema de ficheros. En btrfs, la de un subvolumen se pide por la raíz superior del volumen: el
    núcleo no la admite por el subvolumen, y una sola cubre todos.
  · `Places` convierte un manejador en la ruta del fichero. Lo busca por una copia separada del montaje (open_tree), de modo que
    tampoco mientras se lee se retiene el original. Como el manejador no dice por qué montaje se escribió, la ruta se busca en
    todos los del mismo volumen, y vale la que cae en lo que se vigila.
"""
from __future__ import annotations

import collections
import contextlib
import ctypes
import errno
import fcntl
import os
import stat
import struct

from arx import cgroupfs, config
from arx.modules import fanfd

MARK_ADD = 0x1
O_PATH = 0o10000000
INFO_FID, INFO_DFID_NAME = 1, 2
BTRFS_TREE_SEARCH = 0xD0009411         # _IOWR(0x94, 17, struct btrfs_ioctl_search_args)
BTRFS_FS_TREE, BTRFS_FIRST_INODE, BTRFS_INODE_ITEM = 5, 256, 1
BTRFS_FID = 0x4d                       # FILEID_BTRFS_WITHOUT_PARENT
_BTRFS_SEARCH = struct.Struct("=7Q4I")
_BTRFS_HEADER = struct.Struct("=3Q2I")
_BTRFS_ITEMS = 104                     # donde empieza lo encontrado: detrás de la clave y sus 32 bytes reservados

Event = collections.namedtuple("Event", "mask pid file dir name")
Found = collections.namedtuple("Found", "fd path st also", defaults=((),))      # `also`: sus demás rutas de ahora


def libc():
    lib = ctypes.CDLL(None, use_errno=True)
    lib.open_by_handle_at.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int]
    return lib


def parse(data: bytes, event: struct.Struct, version: int) -> list[Event]:
    """Los avisos de un grupo con FAN_REPORT_FID: la máscara, quién, el manejador del fichero y, si el grupo los pide (≥ 5.9), el
    de su directorio y el nombre que tenía. Cada manejador va con el fsid delante."""
    out, off = [], 0
    while off + event.size <= len(data):
        length, ver, _, metadata_len, mask, _fd, pid = event.unpack_from(data, off)
        if ver != version or metadata_len < event.size or length < metadata_len or off + length > len(data):
            break
        info, p = data[off + metadata_len:off + length], 0
        file = folder = name = None
        while p + 4 <= len(info):
            kind, _pad, size = struct.unpack_from("=BBH", info, p)
            if size < 4 or p + size > len(info):
                break
            if kind in (INFO_FID, INFO_DFID_NAME) and size >= 20:
                end = p + 20 + struct.unpack_from("=I", info, p + 12)[0]
                if end <= p + size:
                    key = bytes(info[p + 4:end])
                    if kind == INFO_FID:
                        file = key
                    else:
                        folder, name = key, bytes(info[end:p + size]).split(b"\0", 1)[0] or None
            p += size
        out.append(Event(mask, pid, file, folder, name))
        off += length
    return out


def _btrfs_born(fd: int) -> int:
    """La generación de la raíz superior del volumen, que parte de los núcleos compara con la de su manejador. 0 si no se sabe."""
    args = bytearray(4096)
    _BTRFS_SEARCH.pack_into(args, 0, BTRFS_FS_TREE, BTRFS_FIRST_INODE, BTRFS_FIRST_INODE, 0, 2 ** 64 - 1, 0, 2 ** 64 - 1,
                            BTRFS_INODE_ITEM, BTRFS_INODE_ITEM, 1, 0)
    try:
        fcntl.ioctl(fd, BTRFS_TREE_SEARCH, args)
    except OSError:
        return 0
    if struct.unpack_from("=I", args, 64)[0] != 1:
        return 0
    return struct.unpack_from("=Q", args, _BTRFS_ITEMS + _BTRFS_HEADER.size)[0]


def _btrfs_top(lib, mount: str) -> int:
    """Un descriptor de la raíz superior del volumen btrfs montado en `mount`, también si lo montado es un subvolumen."""
    fd = os.open(mount, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        handle = struct.pack("=IiQQI", 20, BTRFS_FID, BTRFS_FIRST_INODE, BTRFS_FS_TREE, _btrfs_born(fd) & 0xFFFFFFFF)
        ctypes.set_errno(0)
        top = lib.open_by_handle_at(fd, handle, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        if top < 0:
            raise OSError(ctypes.get_errno(), "open_by_handle_at")
        return top
    finally:
        os.close(fd)


def _on_mark(lib, fd: int, flags: int, mask: int, mount: str) -> int:
    ctypes.set_errno(0)
    if lib.fanotify_mark(fd, flags, mask, fanfd.AT_FDCWD, os.fsencode(mount)) == 0:
        return 0
    err = ctypes.get_errno() or errno.EINVAL
    if err != errno.EXDEV:
        return err
    try:
        top = _btrfs_top(libc(), mount)
    except (OSError, AttributeError):
        return err
    try:
        ctypes.set_errno(0)
        if lib.fanotify_mark(fd, flags, mask, fanfd.AT_FDCWD, b"/proc/self/fd/%d" % top) == 0:
            return 0
        return ctypes.get_errno() or err
    finally:
        os.close(top)


def mark(lib, fd: int, how: int, mask: int, mount: str) -> int:
    """Pone en el grupo `fd` la marca `how` de `mount`. 0, o el error por el que no se pudo."""
    return _on_mark(lib, fd, MARK_ADD | how, mask, mount)


def unmark(lib, fd: int, how: int, mask: int, mount: str) -> int:
    """Quita esa marca, que en btrfs es la de todo el volumen. 0, o el error."""
    return _on_mark(lib, fd, fanfd.MARK_REMOVE | how, mask, mount)


def volume(mount: str):
    """El volumen de lo montado en `mount`, el mismo para todos los subvolúmenes de un btrfs. None si no se sabe."""
    entry, _real = config.mount_at(mount)
    return entry["dev"] if entry else None


def held(lib, fd: int, how: int, mount: str) -> bool:
    """¿Sigue puesta esa marca? (ver `fanfd.held`)"""
    return _on_mark(lib, fd, fanfd.MARK_REMOVE | how, fanfd.ACCESS, mount) != errno.ENOENT


class _Volume:
    """Un sistema de ficheros marcado: por dónde se abre y qué parte de él está montada ahí."""

    def __init__(self, mount: str):
        self.mount = mount
        entry, _real = config.mount_at(mount)
        self.dev = entry["dev"] if entry else None
        self.root = entry["root"] if entry else "/"
        if self.root != "/":                           # mejor por donde se ve entero: ahí todo lo suyo tiene su ruta
            for e in config.mount_table() or ():
                if e["dev"] == self.dev and e["root"] == "/":
                    on_top, _real = config.mount_at(e["point"])      # lo que se ve ahí, si hay algo montado encima
                    if on_top and (on_top["dev"], on_top["root"]) == (self.dev, "/"):
                        self.mount, self.root = e["point"], "/"
                        break
        self.fsids = {_fsid(mount)}
        if entry and entry.get("fstype") == "btrfs":   # el de un subvolumen no es el del volumen, que es el que trae el aviso
            with contextlib.suppress(OSError, AttributeError):
                top = _btrfs_top(libc(), mount)
                try:
                    self.fsids.add(_fsid(top))
                finally:
                    os.close(top)


def _fsid(where) -> bytes:
    try:
        return struct.pack("=Q", os.statvfs(where).f_fsid & 0xFFFFFFFFFFFFFFFF)
    except OSError:
        return b""


def _inside(path: str, top: str) -> bool:
    return top == "/" or path == top or path.startswith(top + "/")


def _join(top: str, rel: str) -> str:
    return os.path.normpath(top.rstrip("/") + "/" + rel.lstrip("/"))


class Places:
    """De un manejador a la ruta. `wanted(ruta)`: cuánto importa (mayor, antes), para elegir entre los montajes de un volumen.
    `tops()`: las carpetas que importan, para no mirar los demás montajes en cada aviso."""

    def __init__(self, wanted, tops=lambda: ("/",)):
        self.wanted, self.tops = wanted, tops
        self._mounts: list[str] = []
        self._volumes: list[_Volume] = []
        self._open: dict[str, int] | None = None
        self._direct: set[str] = set()    # de los abiertos, los que no son una copia sino el propio montaje
        self.gone = False                 # lo último que se buscó y no se encontró, ¿es que ya no existe?
        self._table = None                # la tabla de montajes de la que salieron `_volumes` y `_points`
        self._points: dict | None = None  # volumen → (lo que importa, lo demás), cada uno [(la parte de él que se monta, dónde)]
        self._lib = None

    def watch(self, mounts: list[str]) -> None:
        self._mounts = list(mounts)
        self._look(config.mount_table())

    def _look(self, table) -> None:
        self._table, self._points = table, None        # las carpetas que importan pueden ser otras
        self._volumes = [_Volume(m) for m in self._mounts]

    @contextlib.contextmanager
    def batch(self):
        """Mientras dure, cada volumen se abre una sola vez; al acabar no queda nada abierto. Si cambiaron los montajes, antes se
        mira otra vez por dónde se abre cada uno: aquel por el que se veía entero puede no estar ya."""
        if self._open is not None:
            yield self
            return
        table = config.mount_table()
        if table is not self._table:
            self._look(table)
        self._open, self._direct = {}, set()
        try:
            yield self
        finally:
            opened, self._open = self._open, None
            for fd in opened.values():
                if fd >= 0:
                    os.close(fd)

    def _door(self, mount: str) -> int:
        """El volumen montado en `mount`, por una copia separada: la que se abre no cuenta para quien lo desmonta. Sin copias
        (antes de 5.2), el propio montaje."""
        fd = self._open.get(mount)
        if fd is not None:
            return fd
        fd = -1
        try:
            copy = cgroupfs.open_tree_clone(mount)
            try:
                fd = os.open(".", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC, dir_fd=copy)
            finally:
                os.close(copy)
        except (OSError, AttributeError):
            with contextlib.suppress(OSError):
                fd = os.open(mount, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
                self._direct.add(mount)
        self._open[mount] = fd
        return fd

    def _places_of(self, dev) -> tuple[list, list]:
        if self._points is None:
            self._points, tops = {}, self.tops()
            for e in self._table or ():
                useful = any(_inside(e["point"], top) or _inside(top, e["point"]) for top in tops)
                self._points.setdefault(e["dev"], ([], []))[0 if useful else 1].append((e["root"], e["point"]))
        return self._points.get(dev, ([], []))

    def _whole(self, vol: _Volume, seen: str, st) -> tuple[str, list[str]]:
        """Lo que por `vol` se ve en `seen`: su ruta desde la raíz del volumen, y la que tiene en ese montaje si está en él."""
        if vol.mount in self._direct:              # por el propio montaje la ruta ya viene entera
            if _inside(seen, vol.mount):
                return _join(vol.root, seen[len(vol.mount):] if vol.mount != "/" else seen), [seen]
            return seen, [seen] if vol.root == "/" else []
        here = _join(vol.root, seen), [_join(vol.mount, seen)]
        if vol.root == "/":
            return here
        if st.st_nlink:
            try:                                   # por la copia, que no lleva lo que haya montado encima
                there = os.stat(seen.lstrip("/") or ".", dir_fd=self._door(vol.mount), follow_symlinks=False)
                inside = (there.st_dev, there.st_ino) == (st.st_dev, st.st_ino)
            except OSError:
                inside = False
        else:                                      # borrado: no lo está si la ruta es la de otra parte montada
            inside = not any(root != "/" and _inside(seen, root) for part in self._places_of(vol.dev) for root, _point in part)
        return here if inside else (seen, [])

    def _names(self, vol: _Volume, seen: str, st) -> list[str]:
        """Las rutas de un fichero que por `vol` se ve en `seen`, la que más importa primero. Ninguna si no está en nada de lo
        montado."""
        whole, best = self._whole(vol, seen, st)
        for part in self._places_of(vol.dev):
            best += [_join(point, whole[len(root):] if root != "/" else whole) for root, point in part if _inside(whole, root)]
            if best:                               # los demás montajes, solo si no hay otra ruta que dar
                break
        return sorted(dict.fromkeys(best), key=self.wanted, reverse=True)

    def find(self, key: bytes | None) -> Found | None:
        """El fichero o la carpeta de un manejador: un descriptor O_PATH (lo cierra quien llama), su ruta de ahora y su ficha.
        None si ya no está (`gone`), o si el núcleo ya no sabe dónde está."""
        self.gone = False
        if not key or len(key) < 16:
            return None
        if self._open is None:
            with self.batch():
                return self.find(key)
        known = [v for v in self._volumes if key[:8] in v.fsids]
        mine = known or self._volumes
        got, missing = None, 0
        for vol in mine:                           # varios: dos copias del mismo volumen comparten identificador
            door = self._door(vol.mount)
            if door < 0:
                continue
            self._lib = self._lib or libc()
            ctypes.set_errno(0)
            fd = self._lib.open_by_handle_at(door, key[8:], O_PATH | os.O_CLOEXEC)
            if fd < 0:
                missing += ctypes.get_errno() == errno.ESTALE
                continue
            new = None
            try:
                st = os.fstat(fd)
                seen = os.readlink(f"/proc/self/fd/{fd}")
                if not st.st_nlink:
                    seen = seen.removesuffix(" (deleted)")
                if seen != "/" or stat.S_ISDIR(st.st_mode):
                    path, *also = self._names(vol, seen, st) or [""]
                    new = Found(fd, path, st, tuple(also))
            except OSError:
                pass
            finally:
                if new is None:
                    os.close(fd)
            if new is None:
                continue
            if got is None or self.wanted(new.path) > self.wanted(got.path):
                got, new = new, got
            if new is not None:
                os.close(new.fd)
        # lo que no es de ningún disco conocido, o de uno que se acaba de desmontar, no se sabe si existe
        self.gone = got is None and 0 < missing == len(known) and config.mount_table() is self._table
        return got
