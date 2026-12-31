"""0.1.3 · Arx — los subvolúmenes de un btrfs, leídos de sus árboles.

En btrfs, el número de disco de `stat` es el del subvolumen, y una instantánea conserva el inodo y la generación de cada
fichero. Aquí se lee qué subvolúmenes hay, de dónde salió cada uno, dónde cuelga y qué inodo tienen: lo que hace falta para
saber si dos inodos iguales son el mismo fichero en dos instantáneas o dos ficheros distintos. Solo lee. Pide root.
"""
from __future__ import annotations

import errno
import fcntl
import functools
import struct
import uuid
from typing import NamedTuple

FS_INFO, TREE_SEARCH, INO_LOOKUP = 0x8400941F, 0xD0009411, 0xD0009412
ROOT_TREE, TOP, FIRST, LAST = 1, 5, 256, (1 << 64) - 256       # el árbol de raíces, el subvolumen de arriba, y los demás
INODE_ITEM, ROOT_ITEM, ROOT_BACKREF = 1, 132, 144
ROOT_INO = 256                                                 # el inodo de la carpeta raíz de cualquier subvolumen
MAX64 = (1 << 64) - 1
SEARCH = struct.Struct("<7Q4I4Q")
FOUND = struct.Struct("<3Q2I")
RESULTS = 4096 - SEARCH.size


class Sub(NamedTuple):
    """A subvolume: its id, its UUID and that of the one it is a snapshot of (b"": none), the transaction it was made in, whether
    it is read-only and whether it is a snapshot. The top one of a disk made by an old mkfs has no UUID, and its snapshots do
    not say where they come from."""
    id: int
    uuid: bytes
    parent: bytes
    born: int
    fixed: bool = False
    copy: bool = False


class Subs(dict[int, Sub]):
    """The subvolumes of one reading, by id, and what is looked up in them: each thing is asked once."""

    def __init__(self, *a):
        super().__init__(*a)
        self._seen: dict[tuple[int, int], Inode | None] = {}

    @functools.cached_property
    def by_uuid(self) -> dict[bytes, Sub]:
        return {s.uuid: s for s in self.values() if s.uuid}

    def inode(self, fd: int, tree: int, ino: int) -> Inode | None:
        if (tree, ino) not in self._seen:
            self._seen[tree, ino] = inode(fd, tree, ino)
        return self._seen[tree, ino]


class Ref(NamedTuple):
    """Dónde cuelga un subvolumen: en cuál, y el inodo de la carpeta que lo tiene."""
    parent: int
    dirid: int
    name: bytes


class Inode(NamedTuple):
    gen: int
    otime: bytes


def fsid(fd: int) -> str:
    """El UUID del btrfs de `fd`, abierto para leer."""
    buf = bytearray(1024)
    fcntl.ioctl(fd, FS_INFO, buf)
    return str(uuid.UUID(bytes=bytes(buf[16:32])))


def search(fd: int, tree: int, first: tuple[int, int, int], last: tuple[int, int, int]):
    """Las entradas de ese árbol entre esas dos claves (objeto, tipo, posición), incluidas las dos, con sus datos."""
    at = first
    while at <= last:
        buf = bytearray(4096)
        SEARCH.pack_into(buf, 0, tree, at[0], last[0], at[2], last[2], 0, MAX64, at[1], last[1], 4096, 0, 0, 0, 0, 0)
        fcntl.ioctl(fd, TREE_SEARCH, buf)
        count = SEARCH.unpack_from(buf)[9]
        if not count:
            return
        pos = SEARCH.size
        for _ in range(count):
            _transid, obj, offset, kind, size = FOUND.unpack_from(buf, pos)
            pos += FOUND.size
            at = (obj, kind, offset)
            if first <= at <= last:
                yield obj, kind, offset, bytes(buf[pos:pos + size])
            pos += size
        obj, kind, offset = at                                 # la clave siguiente a la última
        at = (obj, kind, offset + 1) if offset < MAX64 else (obj, kind + 1, 0) if kind < 255 else (obj + 1, 0, 0)


def subvolumes(fd: int) -> Subs:
    """Los subvolúmenes vivos, por su id."""
    out = Subs()
    for first, last in ((TOP, TOP), (FIRST, LAST)):
        for obj, kind, offset, raw in search(fd, ROOT_TREE, (first, ROOT_ITEM, 0), (last, ROOT_ITEM, MAX64)):
            if kind != ROOT_ITEM or len(raw) < 311 or not struct.unpack_from("<I", raw, 216)[0]:       # sin nombre: borrado
                continue
            own, up = (x if any(x) else b"" for x in (raw[247:263], raw[263:279]))
            # the kernel puts its transaction in the key of a snapshot, and 0 in that of the others
            out[obj] = Sub(obj, own, up, struct.unpack_from("<Q", raw, 303)[0], bool(raw[208] & 1), bool(offset))
    return out


def places(fd: int) -> dict[int, Ref]:
    """Dónde cuelga cada subvolumen, por su id."""
    out = {}
    for obj, kind, offset, raw in search(fd, ROOT_TREE, (FIRST, ROOT_BACKREF, 0), (LAST, ROOT_BACKREF, MAX64)):
        if kind == ROOT_BACKREF and len(raw) >= 18:
            dirid, _seq, size = struct.unpack_from("<QQH", raw)
            out[obj] = Ref(offset, dirid, raw[18:18 + size])
    return out


def inode(fd: int, tree: int, ino: int) -> Inode | None:
    """Ese inodo en ese subvolumen. None: no lo tiene."""
    try:
        for _obj, _kind, _offset, raw in search(fd, tree, (ino, INODE_ITEM, 0), (ino, INODE_ITEM, 0)):
            if len(raw) >= 160:
                return Inode(struct.unpack_from("<Q", raw)[0], raw[148:160])
    except FileNotFoundError:                                  # lo borraron mientras se miraba
        pass
    return None


def path_in(fd: int, tree: int, ino: int) -> bytes | None:
    """La ruta de esa carpeta desde la raíz de su subvolumen, acabada en "/" (b"": es la raíz). None: ya no está."""
    if ino == ROOT_INO:
        return b""
    buf = bytearray(4096)
    struct.pack_into("<2Q", buf, 0, tree, ino)
    try:
        fcntl.ioctl(fd, INO_LOOKUP, buf)
    except FileNotFoundError:
        return None
    return bytes(buf[16:]).split(b"\0", 1)[0]


def origin(subs: Subs, tree: int, gen: int) -> tuple[int | bytes, bool]:
    """(el subvolumen en que nació un inodo de esa generación que hoy está en `tree`, ¿se sabe?). Una instantánea trae lo
    que había hasta su transacción; lo de después es suyo. No se sabe si el subvolumen del que salió ya no está, y entonces
    es su UUID, o b"" si tampoco consta."""
    here = subs.get(tree)
    if here is None:                                           # deleted while it was being looked at
        raise OSError(errno.ESTALE, "the subvolume is not there")
    for _ in range(len(subs) + 1):
        if not (here.parent or here.copy) or gen > here.born:
            return here.id, True
        up = subs.by_uuid.get(here.parent)
        if up is None:
            return here.parent, False
        here = up
    return here.id, False


def same_file(subs: Subs, a: int, b: int, one: Inode, two: Inode) -> bool:
    """¿El inodo `one` del subvolumen `a` y el `two` del `b`, con el mismo número y generación, son el mismo en dos
    instantáneas? Por dónde nació; si no se sabe, por su fecha de creación, que una instantánea también conserva."""
    if one.gen != two.gen:
        return False
    (first, sure1), (second, sure2) = origin(subs, a, one.gen), origin(subs, b, two.gen)
    if first and first == second:
        return True
    return not (sure1 and sure2) and one.otime == two.otime


def descends(subs: Subs, tree: int, of: int) -> bool:
    """¿Es `tree` una instantánea de `of`, directa o de otra suya?"""
    here: Sub | None = subs.get(tree)
    for _ in range(len(subs) + 1):
        here = subs.by_uuid.get(here.parent) if here is not None else None
        if here is None:
            return False
        if here.id == of:
            return True
    return False


def twins(fd: int, subs: Subs, tree: int, ino: int) -> tuple[list[int], list[int]]:
    """Los otros subvolúmenes con ese mismo inodo y esa generación: (los que tienen el mismo, por ser instantáneas; los que
    tienen otro distinto que coincide)."""
    mine = subs.inode(fd, tree, ino)
    if mine is None:
        raise OSError(errno.ESTALE, "the inode is not in its subvolume")
    same, other = [], []
    for sub in subs:
        got = subs.inode(fd, sub, ino) if sub != tree else None
        if got is not None and got.gen == mine.gen:
            (same if same_file(subs, tree, sub, mine, got) else other).append(sub)
    return same, other


def under(fd: int, refs: dict[int, Ref], tree: int, ino: int) -> list[int]:
    """Los subvolúmenes que hay dentro de esa carpeta, a cualquier profundidad."""
    base, out = path_in(fd, tree, ino), []
    if base is None:
        raise OSError(errno.ESTALE, "the folder is not in its subvolume")
    todo = [(sub, ref) for sub, ref in refs.items() if ref.parent == tree]
    for sub, ref in todo:
        at = path_in(fd, tree, ref.dirid) if base else b""
        if at is not None and at.startswith(base):
            out.append(sub)
    for sub in out:                                            # crece mientras se recorre: los de dentro de esos, todos
        out += [x for x, ref in refs.items() if ref.parent == sub and x not in out]
    return out


def around(refs: dict[int, Ref], tree: int) -> list[tuple[int, Ref]]:
    """Los subvolúmenes que encierran a `tree`, él incluido, de dentro afuera, y dónde cuelga cada uno."""
    out: list[tuple[int, Ref]] = []
    while tree in refs and len(out) <= len(refs):
        out.append((tree, refs[tree]))
        tree = refs[tree].parent
    return out
