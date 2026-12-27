"""0.1.3 (A19) · La vista de los ficheros que importan: la misma en marcha y en frío, para poder contrastarlas.

Una vista dice, de cada fichero que cuenta (programas, persistencia, arranque), qué es, su resumen, tamaño, fecha de
cambio, inodo, permisos y dueño; y de cada carpeta mirada, su inodo y su fecha. La hace el mismo código sobre el servidor en
marcha (por el camino normal del sistema) y sobre un disco en frío (`verifydisk.Disk`): no hay dos listas de rutas.

En el servidor sirve para dos cosas, y solo si hay un testigo que las pida (`audit1`):
  · la referencia: se rehace tras un arranque, un cambio de paquetes o `arx accept`. Su resumen va al registro encadenado
    antes que al estado, y el contenido viaja al testigo por diferencias, en páginas dentro del latido;
  · la vista de una auditoría: con un reto de un solo uso, antes y después de que el testigo copie el disco.

`judge` es quien contrasta. Un disco en frío va por detrás de la memoria: solo acusa lo que las dos vistas en marcha
sostienen igual y el disco no puede haber dicho nunca."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import stat
import struct
import sys
import threading
import time
import zlib

from arx import config
from arx.i18n import tr
from arx.modules import rpmdb, verifydisk
from arx.textio import textread

CAP = "audit1"
VERSION = 2                             # de la vista: una de otra forma no se compara, se rehace
KIND = "coldref_sealed"
STATE, MARK, SERVED = "coldref.json", "coldref-mark.json", "coldref-served.json"
FULL, DELTA = "coldref-full.json", "coldref-delta.json"
MARK_PATH = f"/var/lib/arx/{MARK}"       # donde la busca quien lee el disco en frío
MAX_ROWS = 40_000
MAX_RAW = 24 << 20                      # una vista descomprimida
MAX_DIR = 4000                          # más nombres que estos en una carpeta: no se compara (se dice)
BIG = 64 << 20                          # los más grandes se resumen al final, de menor a mayor y con la prioridad más baja
BIG_S, TRY_S = 600.0, 15.0              # lo que se les da entre todos; y desde cuándo se calcula si uno va a caber
KEY_MAX = 4096
PAGE = 640 * 1024
CHECK_EVERY_S = 30.0
SETTLE_S = 120.0
GAP_S = {"base": 3600.0, "": 600.0}     # entre dos referencias, si solo cambió lo aceptado o si cambió lo demás
RETRY_S = 900.0
SCAN_TIMEOUT_S = 1800.0
NOBODY = 65534                          # lo que enseña el núcleo de un dueño que no está en el mapa
ASK_GAP_S = 600.0                       # una auditoría cada diez minutos por testigo
SERVED_MAX = 32
WAIT_S = 600.0                          # antes de volver a mandar una página que el testigo aún no puede tomar
MARGIN_S, MARGIN_BLIND_S = 120, 3600
XFS_MAGIC = 0x58465342
DISK_FS = frozenset({"ext2", "ext3", "ext4", "xfs", "btrfs"})
DAMAGED = (OSError, struct.error, ValueError)
_BOOT = "import sys; sys.path.insert(0, sys.argv[1]); from arx.modules import coldref; coldref._serve()"

PAM_DIRS = ("/usr/lib/x86_64-linux-gnu/security", "/usr/lib/aarch64-linux-gnu/security", "/usr/lib64/security",
            "/usr/lib/security")
HASH_TREES = tuple(sorted({
    "/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin", "/usr/lib/systemd", "/lib/systemd",
    "/usr/libexec", "/etc/systemd", "/etc/pam.d", "/etc/ssh/sshd_config.d", "/var/spool/cron", *PAM_DIRS,
    *(os.path.dirname(g) for g in verifydisk.PERSIST_GLOBS if "*" not in os.path.dirname(g))}))
SECRET = frozenset({"/etc/shadow", "/etc/gshadow", "/etc/shadow-", "/etc/gshadow-"})
HASH_FILES = SECRET | {"/etc/passwd", "/etc/group", "/etc/sudoers", "/etc/ssh/sshd_config", *verifydisk.ALWAYS}
HOME_FILES = (".bashrc", ".bash_profile", ".bash_login", ".profile", ".zshrc", ".zshenv", *verifydisk.HOME_PERSIST)
# (carpeta, cuánto se baja): por orden de importancia, que es el que cuenta si se llega al tope
TREES = (("/", 1), ("/usr", 1), ("/usr/bin", 2), ("/usr/sbin", 2), ("/bin", 2), ("/sbin", 2), ("/etc", 8),
         ("/usr/local", 6), ("/usr/lib", 1), ("/usr/lib/systemd", 6), ("/lib/systemd", 6), ("/usr/libexec", 3),
         *((d, 1) for d in PAM_DIRS), ("/var", 1), ("/var/spool", 1), ("/var/spool/cron", 3), ("/boot", 5),
         ("/usr/lib/x86_64-linux-gnu", 1), ("/usr/lib/aarch64-linux-gnu", 1), ("/usr/lib64", 1),
         ("/usr/lib/modules", 12), ("/lib/modules", 12), ("/opt", 2), ("/tmp", 2), ("/var/tmp", 2))
HOMES_MAX = 2000
# lo que escribe el gestor de paquetes al terminar (o mientras trabaja): su fecha es la de la última actualización
PKG_DB = ("/var/lib/dpkg/status", "/var/lib/dpkg/updates", "/var/lib/dpkg/info",
          *(f"{d}/{n}" for d in rpmdb.DB_DIRS for n in (rpmdb.DB_NAME, f"{rpmdb.DB_NAME}-wal")))
_KINDS = {stat.S_IFREG: "f", stat.S_IFDIR: "d", stat.S_IFLNK: "l", stat.S_IFCHR: "c", stat.S_IFBLK: "b",
          stat.S_IFIFO: "p", stat.S_IFSOCK: "s"}


def under(path: str, tops) -> bool:
    return any(path == t or path.startswith(t.rstrip("/") + "/") for t in tops)


def hashed(path: str) -> bool:
    return path in HASH_FILES or under(path, HASH_TREES) or path.startswith(("/root/", "/home/"))


# ── el resumen de un fichero ─────────────────────────────────────────────────
def _guessable(key: bytes) -> bool:
    """¿Se podrían probar contraseñas contra el resumen del fichero que lleva esta clave? Con un esquema viejo o una sal
    corta, sí. Con una sal de 64 bits o más que no se conoce hay que acertar las dos cosas a la vez."""
    p = key.split(b"$")
    if len(p) < 4 or p[0]:
        return True
    if p[1] in (b"2a", b"2b", b"2x", b"2y"):
        return len(p[-1]) < 53
    return p[1] not in (b"y", b"gy", b"7", b"6", b"5", b"sm3") or len(p[-2]) < 11


_FIELD_END = re.compile(rb"[:\n]")


def without_keys(chunks):
    """Los mismos trozos, con `<key>` en el segundo campo de cada línea si se puede adivinar (o si no cabe en KEY_MAX)."""
    field, key = 0, b""                  # 0: el nombre, 1: la clave, 2: el resto de la línea

    def shown() -> bytes:
        bare = key.lstrip(b"!*")
        return key[:len(key) - len(bare)] + b"<key>" if len(key) >= KEY_MAX or bare and _guessable(bare) else key

    for data in chunks:
        out, i = [], 0
        while i < len(data):
            if field == 2:
                j = data.find(b"\n", i) + 1
                out.append(data[i:j or len(data)])
                field, i = (0, j) if j else (2, len(data))
                continue
            end = _FIELD_END.search(data, i)
            j = end.start() if end else len(data)
            if field:
                key = (key + data[i:j])[:KEY_MAX]
            else:
                out.append(data[i:j])
            if end:
                if field:
                    out.append(shown())
                out.append(end.group())
                field, key, j = field + 1 if end.group() == b":" else 0, b"", j + 1
            i = j
        yield b"".join(out)
    if field == 1:
        yield shown()


def digest(path: str, chunks) -> str:
    h = hashlib.sha256()
    for part in without_keys(chunks) if path in SECRET else chunks:
        h.update(part)
    return h.hexdigest()


class TooLong(OSError):
    """No cabe en el tiempo que queda."""


def _in_time(chunks, size: int, until: float):
    """Los mismos trozos mientras dé tiempo. Uno que a este paso no va a caber se deja pronto: queda para los demás."""
    began, done = time.monotonic(), 0
    for part in chunks:
        yield part
        done += len(part)
        now = time.monotonic()
        if done < size and (now > until or now - began > TRY_S and (now - began) * (size - done) > 2 * (until - now) * done):
            raise TooLong(tr("too large to be read in time"))


# ── de dónde se lee ──────────────────────────────────────────────────────────
def _octal(s: str) -> str:
    for c, v in (("\\040", " "), ("\\011", "\t"), ("\\012", "\n"), ("\\134", "\\")):
        s = s.replace(c, v)
    return s


class Live:
    """El servidor en marcha, por el camino normal del sistema y con lo que tiene montado el proceso 1."""

    def __init__(self, root: str | None = None):
        if root is None:
            root = "/proc/1/root" if sys.platform == "linux" and os.path.isdir("/proc/1/root/etc") else ""
        self.root = root

    def _under(self, path: str) -> str:
        return self.root + path

    @staticmethod
    def _mountinfo():
        """(dónde, tipo, opciones) de cada montaje del proceso 1."""
        try:
            with open("/proc/1/mountinfo", encoding="utf-8", errors="surrogateescape", newline="\n") as f:
                rows = f.read().split("\n")
        except OSError:
            return
        for row in rows:
            left, _, right = row.partition(" - ")
            f = left.split(" ")
            if len(f) > 5 and right:
                yield _octal(f[4]), right.split(" ")[0], f[5].split(",")

    def mounts(self) -> dict[str, str]:
        return {at: kind for at, kind, _opts in self._mountinfo()}

    def owners(self) -> dict:
        """Dónde el dueño que se ve puede no ser el del disco. {} si en ningún sitio. `map`: el mapa de este contenedor, si lo
        es ({"uid": [[dentro, fuera, cuántos]…], "gid": …}); `at`: {montaje de disco: ¿está montado con un mapa suyo?}."""
        try:
            own = {k: [[int(x) for x in row.split()] for row in textread(f"/proc/self/{k}_map").split("\n") if row.strip()]
                   for k in ("uid", "gid")}
        except (OSError, ValueError):
            own = {}
        own = own if any(rows != [[0, 0, 0xFFFFFFFF]] for rows in own.values()) else None
        at = {m: "idmapped" in opts for m, kind, opts in self._mountinfo() if kind in DISK_FS}
        return {"map": own, "at": at} if own or any(at.values()) else {}

    def stat(self, path: str) -> dict | None:
        try:
            st = os.lstat(self._under(path))
        except (FileNotFoundError, NotADirectoryError):
            return None
        return {"mode": st.st_mode, "size": st.st_size, "ctime_ns": st.st_ctime_ns, "nr": st.st_ino, "links": st.st_nlink,
                "uid": st.st_uid, "gid": st.st_gid}

    def names(self, path: str) -> dict:
        with os.scandir(self._under(path)) as it:
            return {e.name: None for e in it}

    def entry(self, path: str, _handle) -> dict | None:
        return self.stat(path)

    def link(self, path: str, _st: dict) -> bytes:
        return os.fsencode(os.readlink(self._under(path)))

    def hash(self, path: str, st: dict, until: float | None = None) -> str | None:
        fd = os.open(self._under(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        with os.fdopen(fd, "rb", buffering=0) as fh:
            before = os.fstat(fd)
            if not stat.S_ISREG(before.st_mode):
                return None
            chunks = iter(lambda: fh.read(1 << 20), b"")
            got = digest(path, chunks if until is None else _in_time(self._dropped(fd, chunks), before.st_size, until))
            after = os.fstat(fd)
        same = (before.st_size, before.st_ctime_ns) == (after.st_size, after.st_ctime_ns) == (st["size"], st["ctime_ns"])
        return got if same else None

    @staticmethod
    def _dropped(fd: int, chunks):
        """Los mismos trozos, soltando de la memoria lo ya leído: un fichero enorme no echa de ella lo que usan los demás."""
        at = 0
        for part in chunks:
            yield part
            if hasattr(os, "posix_fadvise"):
                os.posix_fadvise(fd, at, len(part), os.POSIX_FADV_DONTNEED)
            at += len(part)


class Cold:
    """Un disco en frío (`verifydisk.Disk`)."""

    def __init__(self, disk):
        self.disk, self.fs = disk, disk.fs

    @staticmethod
    def mounts() -> dict[str, str]:
        return {}

    owners = mounts

    @staticmethod
    def _row(ino: dict) -> dict:
        nr = ino.get("nr")
        while nr is None and isinstance(ino["ino"], tuple):
            nr = ino["ino"][-1]
        return {**ino, "nr": ino["ino"] if nr is None else nr}

    def stat(self, path: str) -> dict | None:
        ino = self.disk._resolve(path, follow_last=False)
        return None if ino is None else self._row(ino)

    def names(self, path: str) -> dict:
        ino = self.disk._resolve(path, follow_last=False)
        if ino is None:
            return {}
        if ino.get("flags", 0) & 0x800:
            raise OSError(tr("encrypted folder"))
        return {n: v[0] for n, v in self.fs.listdir(ino).items() if n not in (".", "..")}

    def entry(self, _path: str, handle) -> dict | None:
        return self._row(self.fs.inode(handle))

    def link(self, _path: str, st: dict) -> bytes:
        return self.fs.target(st)

    def hash(self, path: str, st: dict, until: float | None = None) -> str | None:
        chunks = self.fs.chunks(st)
        return digest(path, chunks if until is None else _in_time(chunks, st["size"], until))


# ── la vista ─────────────────────────────────────────────────────────────────
ROW = ("size", "ctime_ns", "nr", "mode", "uid", "gid")      # lo que sigue al tipo y al resumen en cada fila


class _View:
    def __init__(self, src, cache: dict | None):
        self.src, self.cache = src, cache or {}
        self.files: dict[str, list] = {}
        self.dirs: dict[str, list] = {}
        self.bad: dict[str, str] = {}
        self.absent: list[str] = []
        self.cut = False
        self.over = src.mounts()
        self.big: dict[str, tuple[dict, list]] = {}

    def row(self, path: str, st: dict) -> list:
        t = _KINDS.get(stat.S_IFMT(st["mode"]), "?")
        sha = None
        if t == "l" or t == "f" and hashed(path):
            old = self.cache.get(path)
            if old and old[1] and old[0] == t and old[2:] == [st[k] for k in ROW]:
                sha = old[1]
            elif t == "l":
                sha = hashlib.sha256(self.src.link(path, st)).hexdigest()
            elif st["size"] <= BIG:
                sha = self.src.hash(path, st)
        out = [t, sha, 0 if t == "d" else st["size"], *(st[k] for k in ROW[1:])]
        if t == "f" and sha is None and hashed(path) and st["size"] > BIG:
            self.big[path] = st, out
        return out

    def rest(self, low=None) -> None:
        """Los grandes, al final. El que no quepa en BIG_S se queda sin resumen, y la auditoría dice que no lo comparó."""
        todo = sorted((st["size"], p) for p, (st, row) in self.big.items() if self.files.get(p) is row)
        if todo and low:
            low()
        until = time.monotonic() + BIG_S
        for _size, p in todo:
            st, row = self.big[p]
            try:
                row[1] = self.src.hash(p, st, until)
            except TooLong:
                continue
            except DAMAGED as e:
                self.bad[p] = str(e)[:120] or type(e).__name__

    def _covered(self, path: str) -> str | None:
        """El tipo de lo que hay montado ahí (o por encima) si no es un sistema de ficheros de disco."""
        while path not in self.over and path != "/":
            path = os.path.dirname(path)
        fs = self.over.get(path)
        return fs if fs is not None and fs not in DISK_FS else None

    def one(self, path: str) -> None:
        if path in self.files:
            return
        if path in self.over:
            self.bad[path] = f"mount:{self.over[path]}"
            return
        if (fs := self._covered(path)) is not None:
            self.bad[path] = f"mount:{fs}"
            return
        try:
            st = self.src.stat(path)
            if st is None:
                self.absent.append(path)
            else:
                self.files[path] = self.row(path, st)
        except DAMAGED as e:
            self.bad[path] = str(e)[:120]

    def folder(self, path: str, depth: int) -> None:
        if path in self.dirs or path in self.bad or self.cut:
            return
        if (fs := self._covered(path)) is not None:
            self.bad[path] = f"mount:{fs}"
            return
        try:
            for _ in range(3):
                got = self._look(path)
                if got is None:
                    return
                if got[2]:
                    break
        except DAMAGED as e:
            self.bad[path] = str(e)[:120] or type(e).__name__
            return
        rows, me, still, bad = got
        if not still:
            self.bad[path] = "busy"
            return
        if len(self.files) + len(rows) > MAX_ROWS:
            self.cut = True
            return
        self.files.update(rows)
        self.bad.update(bad)
        self.dirs[path] = me
        if depth > 1:
            for sub in sorted(p for p, r in rows.items() if r[0] == "d"):
                self.folder(sub, depth - 1)

    def _look(self, path: str):
        """({ruta: fila}, [ctime, inodo], ¿estable?, {ruta: lo que no se leyó}) o None si no es una carpeta."""
        me = self.src.stat(path)
        if me is None:
            self.absent.append(path)
            return None
        if not stat.S_ISDIR(me["mode"]):
            return None
        names = self.src.names(path)
        if len(names) > MAX_DIR:
            raise OSError(tr("more than {n} names", n=MAX_DIR))
        rows, bad, base = {}, {}, path.rstrip("/")
        for name, handle in sorted(names.items()):
            p = f"{base}/{name}"
            if p in self.over:            # lo que hay montado encima no es lo que hay en el disco
                rows[p] = ["m", None, *[0] * len(ROW)]
                continue
            try:
                st = self.src.entry(p, handle)
                if st is None:
                    continue
                if not st["links"]:
                    raise OSError(tr("deleted while it was read"))
                rows[p] = self.row(p, st)
            except FileNotFoundError:
                continue
            except DAMAGED as e:
                bad[p] = str(e)[:120] or type(e).__name__
                rows[p] = ["?", None, *[0] * len(ROW)]
        end = self.src.stat(path)
        still = end is not None and (end["ctime_ns"], end["nr"]) == (me["ctime_ns"], me["nr"])
        return rows, [me["ctime_ns"], me["nr"]], still, bad


def collect(src, cache: dict | None = None, trees=TREES, low=None) -> dict:
    """La vista de `src` (Live o Cold). `cache`: las filas de otra vista, para no leer otra vez lo que no cambió. `low`: lo
    que baja la prioridad de este proceso antes de los ficheros grandes."""
    from arx import __version__
    v, at = _View(src, cache), time.time()
    for top, depth in trees:
        v.folder(top, depth)
    homes = ["/root"]
    if v._covered("/home") is None:
        try:
            there = sorted(src.names("/home"))
            homes += [f"/home/{n}" for n in there[:HOMES_MAX]]
            if len(there) > HOMES_MAX:
                v.bad["/home"] = tr("more than {n} names", n=HOMES_MAX)
        except FileNotFoundError:
            pass
        except DAMAGED as e:
            v.bad["/home"] = str(e)[:120] or type(e).__name__
    else:
        v.bad["/home"] = f"mount:{v._covered('/home')}"
    for h in homes:
        v.folder(f"{h}/.ssh", 1)
        for n in HOME_FILES:
            v.one(f"{h}/{n}")
    for p in sorted(HASH_FILES):
        v.one(p)
    if v.cut:
        v.bad["/"] = tr("more than {n} files: the rest was not looked at", n=MAX_ROWS)
    v.rest(low)
    try:
        st = src.stat("/etc/machine-id")
        mid = src.hash("/etc/machine-id", st) if st and stat.S_ISREG(st["mode"]) and st["size"] < 4096 else None
    except DAMAGED:
        mid = None
    own, tops = src.owners(), ["/home", "/root", *(t for t, _d in trees if t != "/")]
    if own:
        own["at"] = {m: x for m, x in sorted(own["at"].items()) if m == "/" or under(m, tops)}
    return {"v": VERSION, "arx": __version__, "mid": mid, "pkg": _packages_at(src), "at": round(at, 3),
            "end": round(time.time(), 3), "files": v.files, "dirs": v.dirs, "bad": v.bad, "absent": sorted(set(v.absent)),
            "mounts": {m: f for m, f in sorted(v.over.items()) if under(m, tops)}, "owners": own}


def _packages_at(src) -> int:
    """Cuándo escribió por última vez el gestor de paquetes (ns), o 0."""
    out = 0
    for p in PKG_DB:
        try:
            out = max(out, (src.stat(p) or {}).get("ctime_ns") or 0)
        except DAMAGED:
            continue
    return out


# ── cómo viaja ───────────────────────────────────────────────────────────────
def _raw(view: dict) -> bytes:
    return json.dumps(view, sort_keys=True, separators=(",", ":")).encode("ascii")


def pack(view: dict) -> tuple[str, bytes]:
    """(resumen, comprimida)."""
    raw = _raw(view)
    return hashlib.sha256(raw).hexdigest(), zlib.compress(raw, 6)


def _open(blob: bytes) -> bytes:
    d = zlib.decompressobj()
    raw = d.decompress(blob, MAX_RAW)
    if d.unconsumed_tail or not d.eof:
        raise ValueError("too large")
    return raw


def _int(x) -> bool:
    return isinstance(x, int) and not isinstance(x, bool)


def _sane(v) -> dict:
    """La vista de otro, comprobada: lo que no tiene la forma esperada lanza ValueError."""
    if not isinstance(v, dict) or v.get("v") != VERSION or not isinstance(v.get("at"), (int, float)):
        raise ValueError("view")
    files, dirs, bad = v.get("files"), v.get("dirs"), v.get("bad")
    if not (isinstance(files, dict) and isinstance(dirs, dict) and isinstance(bad, dict)) or len(files) > MAX_ROWS + 5000:
        raise ValueError("view")
    for r in files.values():
        if not (isinstance(r, list) and len(r) == 2 + len(ROW) and isinstance(r[0], str) and (r[1] is None or isinstance(r[1], str))
                and all(map(_int, r[2:]))):
            raise ValueError("row")
    for r in dirs.values():
        if not (isinstance(r, list) and len(r) == 2 and all(map(_int, r))):
            raise ValueError("folder")
    if not all(isinstance(x, str) for x in bad.values()) or not isinstance(v.get("absent"), list):
        raise ValueError("view")
    if own := v.get("owners"):
        at, maps = (own.get("at"), own.get("map")) if isinstance(own, dict) else (None, None)
        if not (isinstance(at, dict) and all(isinstance(x, bool) for x in at.values()) and (maps is None or isinstance(
                maps, dict) and all(isinstance(rows := maps.get(k), list) and len(rows) <= 400 and all(
                    isinstance(r, list) and len(r) == 3 and all(map(_int, r)) for r in rows) for k in ("uid", "gid")))):
            raise ValueError("owners")
    return v


def unpack(blob: bytes, want: str | None = None) -> dict:
    raw = _open(blob)
    if want is not None and hashlib.sha256(raw).hexdigest() != want:
        raise ValueError("digest")
    return _sane(json.loads(raw))


def delta(old: dict, new: dict) -> bytes:
    """Lo que hay que cambiar en `old` para que sea `new`."""
    out = {"top": {k: v for k, v in new.items() if k not in ("files", "dirs")}}
    for part in ("files", "dirs"):
        out[part] = {p: r for p, r in new[part].items() if old[part].get(p) != r}
        out[f"-{part}"] = [p for p in old[part] if p not in new[part]]
    return zlib.compress(_raw(out), 6)


def patched(old: dict, blob: bytes, want: str) -> dict:
    d = json.loads(_open(blob))
    if not isinstance(d, dict) or not isinstance(d.get("top"), dict):
        raise ValueError("delta")
    new = dict(d["top"])
    for part in ("files", "dirs"):
        gone, more = d.get(f"-{part}"), d.get(part)
        if not isinstance(gone, list) or not isinstance(more, dict):
            raise ValueError("delta")
        rows = dict(old[part])
        for p in gone:
            rows.pop(p, None)
        rows.update(more)
        new[part] = rows
    if hashlib.sha256(_raw(new)).hexdigest() != want:
        raise ValueError("digest")
    return _sane(new)


# ── el dueño, cuando el servidor lo ve con otro número ───────────────────────
def _mapped(rows: list):
    return lambda n: next((out + n - a for a, out, many in rows if a <= n < a + many), None)


def _way(seen: dict[tuple[int, int], int], rows: list | None) -> tuple:
    """(del número que se ve al del disco, ¿se vería con su número ese del disco?, ¿lo dice el mapa?)."""
    firm = {x: many for x, many in seen.items() if x[0] != NOBODY}
    if rows:                                 # tal cual, si el núcleo ya traduce al montar, o por el mapa
        ways = [(lambda n: n, [[a, a, many] for a, _out, many in rows]), (_mapped(rows), rows)]
        fits = [sum(many for (n, d), many in firm.items() if way(n) == d) for way, _r in ways]
        if any(fits):
            way, there = ways[fits.index(max(fits))]
            return way, lambda d: any(out <= d < out + many for _a, out, many in there), True
    shifts: dict[int, int] = {0: 0}
    for (n, d), many in firm.items():
        shifts[d - n] = shifts.get(d - n, 0) + many
    shift = max(shifts, key=lambda s: (shifts[s], s == 0, -s))
    return lambda n: n + shift, lambda _d: False, False


def on_disk(view: dict, cold: dict) -> tuple[dict, list[str]]:
    """(la vista con los dueños que tendrían en el disco, las rutas donde eso no se puede saber).

    Dentro de un contenedor, o en un montaje con su propio mapa, el dueño que se ve no es el número que hay en el disco. El
    mapa de un contenedor lo dice la vista; el de un montaje no se puede preguntar en todos los núcleos, y se deduce: el
    que cuadra con más ficheros. Solo ahí un dueño que nunca cuadra con él, y siempre lleva al mismo número, puede ser de
    otro tramo del mapa: se dice, ni limpio ni mentira. Un contenedor dentro de otro solo conoce su propio mapa: si no
    cuadra con ningún fichero, se deduce igual y se dice de todos. Lo que se ve como de nadie no está en el mapa: si el
    dueño del disco sí está, es una diferencia; si no, no se puede saber."""
    own, unsure = view.get("owners") or {}, set()
    at = own.get("at") or {}
    if not own or not at:
        return view, []
    files, by = dict(view["files"]), {}
    for p, r in view["files"].items():
        c, up = cold["files"].get(p), p
        while up not in at and up != "/":
            up = os.path.dirname(up)
        if r[0] in "?m" or up not in at or not (at[up] or own.get("map")):
            continue
        files[p] = list(r)
        by.setdefault(up, []).append((p, c if c and c[0] == r[0] else None))
    for up, rows in by.items():
        for i, k in ((6, "uid"), (7, "gid")):
            pairs = [(p, view["files"][p][i], c[i] if c else None) for p, c in rows]
            seen: dict[tuple[int, int], int] = {}
            for _p, n, d in pairs:
                if d is not None:
                    seen[n, d] = seen.get((n, d), 0) + 1
            way, inside, told = _way(seen, (own.get("map") or {}).get(k))
            if own.get("map") and not told:
                unsure.update(p for p, _n, d in pairs if d is not None)
            used = {way(n) for _p, n, _d in pairs}
            for p, n, d in pairs:
                to = way(n)
                if d is not None and to != d and d not in used and (not inside(d) if n == NOBODY else not told and [
                        x for x in seen if n == x[0] or d == x[1]] == [(n, d)]):
                    to = d
                    unsure.add(p)
                files[p][i] = -1 if to is None else to
    return {**view, "files": files}, sorted(unsure)


# ── el contraste ─────────────────────────────────────────────────────────────
def key_of(what: str, path: str, row: list) -> str:
    return hashlib.sha256(json.dumps([what, path, row[3], row[4]]).encode("ascii")).hexdigest()[:24]


def by_folder(view: dict) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for p in view["files"]:
        out.setdefault(p.rpartition("/")[0], []).append(p)
    return out


def _equal(a: list, b: list) -> bool:
    """¿Es lo mismo, sin mirar su fecha ni su inodo?"""
    return a[0] == b[0] and a[5:] == b[5:] and (a[0] not in "fl" or a[2] == b[2]) and (None in (a[1], b[1]) or a[1] == b[1])


def judge(v1: dict, v2: dict, cold: dict, marked: bool, before=()) -> dict:
    """Lo que dice el servidor en marcha (antes y después de la copia) contra lo que hay en el disco.

    `lies`: las dos vistas en marcha sostienen lo mismo y el disco, que solo puede ir por detrás, no pudo llegar a decir lo
    que dice. `pending`: puede que el disco vaya por detrás; si sale igual en otra auditoría (`before`: las claves de la
    anterior), ya no puede. `moving`: cambió mientras se miraba o justo antes. `skipped`: {ruta: por qué no se comparó}.
    `marked`: el disco lleva la marca que el servidor escribió (y mandó a disco) justo antes de la primera vista."""
    start, last = int(v1["at"] * 1e9), int(v2["at"] * 1e9)
    if marked:
        settled = start - MARGIN_S * 10**9
    else:
        newest = max((r[3] for r in cold["files"].values() if r[3] <= start), default=0)
        settled = min(newest, start) - MARGIN_BLIND_S * 10**9
    out: dict = {"compared": 0, "lies": [], "pending": [], "moving": [], "skipped": {}, "elsewhere": {}, "marked": marked}
    before = set(before) if marked else set()

    def say(where: str, what: str, path: str, disk, live) -> None:
        k = key_of(what, path, disk or live)
        out["lies" if k in before else where].append({"path": path, "what": what, "disk": disk, "live": live, "key": k})

    def ahead(disk_ct: int, live_ct: int) -> bool:
        """El disco cuenta un cambio posterior a lo último que admite el servidor: una copia no va por delante."""
        return marked and live_ct < disk_ct < last

    bad = {**v2["bad"], **v1["bad"], **cold["bad"]}
    on1, on2, off = by_folder(v1), by_folder(v2), by_folder(cold)
    told: set[str] = set()               # carpetas ya dichas enteras: lo de dentro no se repite

    def inside(path: str) -> bool:
        while (up := path.rpartition("/")[0]) and up != path:
            if up in told:
                return True
            path = up
        return "/" in told

    for d in sorted(cold["dirs"]):
        cd, a, b = cold["dirs"][d], v1["dirs"].get(d), v2["dirs"].get(d)
        if d in told or inside(d):
            continue
        base = d.rstrip("/")
        if a is None or b is None:
            told.add(d)
            why = v1["bad"].get(d) or v2["bad"].get(d) or \
                ("absent" if d in v1["absent"] and d in v2["absent"] else "unseen")
            # lo montado encima no está en este disco; si debajo no hay nada, no hay nada que comparar
            out["elsewhere" if why.startswith("mount:") and not off.get(base) else "skipped"][d] = why
            continue
        if cd[1] != a[1] or a[1] != b[1]:
            told.add(d)
            out["skipped"][d] = "other"
            continue
        still = a == b
        for p in sorted({*off.get(base, ()), *on1.get(base, ()), *on2.get(base, ())}):
            c, x, y = cold["files"].get(p), v1["files"].get(p), v2["files"].get(p)
            if "m" in {r[0] for r in (x, y) if r}:
                if c is None or c[0] != "d":
                    out["skipped"][p] = "mount"
                continue                 # una carpeta se dice al llegar a ella
            if "?" in {r[0] for r in (c, x, y) if r}:
                out["skipped"][p] = bad.get(p) or "unread"
                continue
            out["compared"] += 1
            if c is None:
                old = still and x == y and max(a[0], x[3]) < settled
                say("moving" if not old else "lies" if cd[0] == a[0] else "pending", "ghost", p, None, x or y)
            elif x is None and y is None:
                if c[0] == "d":
                    told.add(p)
                old = max(a[0], c[3]) < settled
                sure = still and (ahead(cd[0], a[0]) or cd[0] == a[0] and old)
                say("lies" if sure else "pending" if still and old else "moving", "hidden", p, c, None)
            elif x is None or y is None:
                say("moving", "changed", p, c, x or y)
            elif c[0] == x[0] == y[0] == "d":
                continue                 # de una carpeta se comparan sus nombres
            elif x != y:
                say("moving", "changed", p, c, y)
            elif _equal(c, x) and c[3] <= x[3]:
                if c[0] in "fl" and (c[1] is None) != (x[1] is None) or c[0] == "f" and c[1] is None and hashed(p):
                    out["skipped"][p] = "unhashed"
            elif ahead(c[3], x[3]):
                say("lies", "content", p, c, x)
            elif c[3] == x[3]:
                say("lies" if c[3] < settled else "moving", "content", p, c, x)
            else:
                say("pending" if max(c[3], x[3]) < settled else "moving", "content", p, c, x)
    for d in sorted((set(v1["dirs"]) & set(v2["dirs"])) - set(cold["dirs"])):
        if d in cold["bad"] and d not in told and not inside(d):
            out["skipped"][d] = cold["bad"][d]
            told.add(d)
    for p in sorted(p for p, r in cold["files"].items() if (p.rpartition("/")[0] or "/") not in cold["dirs"] and r[0] != "?"):
        # los sueltos (los de una carpeta personal): no se conoce la fecha de su carpeta
        c, x, y = cold["files"][p], v1["files"].get(p), v2["files"].get(p)
        if p in bad:
            out["skipped"][p] = bad[p]
        elif x is None and y is None:
            if p in v1["absent"] and p in v2["absent"]:
                say("pending" if c[3] < settled else "moving", "hidden", p, c, None)
            else:
                out["skipped"][p] = "unseen"
        elif x is not None and x == y:
            out["compared"] += 1
            if not (_equal(c, x) and c[3] <= x[3]):
                sure = ahead(c[3], x[3]) or c[3] == x[3] and c[3] < settled
                say("lies" if sure else "pending" if max(c[3], x[3]) < settled else "moving", "content", p, c, x)
        else:
            say("moving", "changed", p, c, x or y)
    for p in sorted(set(v1["files"]) & set(v2["files"]) - set(cold["files"]) - set(bad)):
        x, up = v1["files"][p], os.path.dirname(p)
        if up in v1["dirs"] or up in v2["dirs"] or x[0] in "?m" or _elsewhere(p, v1):
            continue
        if gone(cold, p):
            say("pending" if x == v2["files"][p] and x[3] < settled else "moving", "ghost", p, None, x)
        else:
            out["skipped"][p] = "unseen"
    for where, v in (("live", v1), ("disk", cold)):
        if "/" in v["bad"]:
            out["skipped"][f"/ ({where})"] = v["bad"]["/"]
    return out


def _elsewhere(path: str, view: dict) -> bool:
    """¿Está en otro sistema de ficheros, montado encima de una de sus carpetas?"""
    while (up := os.path.dirname(path)) != path:
        if up in view.get("mounts", {}) or (view["files"].get(up) or "-")[0] == "m":
            return True
        path = up
    return False


def gone(view: dict, path: str) -> bool:
    """¿Dice esa vista que ahí no había nada? No es lo mismo que no haberlo mirado."""
    absent, files = view["absent"], view["files"]
    while path != "/":
        if path in absent:
            return True
        up = os.path.dirname(path)
        if up in view["dirs"]:
            return path not in files or files[path][0] not in "d?m"
        if up == "/home":                # de una cuenta que se miró queda siempre algo dicho
            top = path + "/"
            return "/home" not in view["bad"] and "/home" not in absent and not any(
                x.startswith(top) for part in (files, absent, view["bad"], view["dirs"]) for x in part)
        path = up
    return False


def since_ref(ref: dict, cold: dict, blind: list | None = None) -> list[dict]:
    """Lo que cambió desde la referencia en lo que lleva resumen: [{path, what: added|removed|changed, was, disk}]. En
    `blind`, lo que no se pudo comparar con ella."""
    out, blind = [], [] if blind is None else blind
    if "/" in ref["bad"]:
        blind.append("/")
    for p in sorted(set(ref["files"]) | set(cold["files"])):
        if not hashed(p):
            continue
        a, b = ref["files"].get(p), cold["files"].get(p)
        if (a or b)[0] in "?m" or b and b[0] in "?m" or p in cold["bad"]:
            if not (a and a[0] == "m" and (b is None or b[0] == "d")):    # montado encima: no es de este disco
                blind.append(p)
            continue
        if a is None:
            if b[0] != "d":
                if gone(ref, p):
                    out.append({"path": p, "what": "added", "was": None, "disk": b})
                else:
                    blind.append(p)
        elif b is None:
            if a[0] != "d" and not _elsewhere(p, ref):
                if gone(cold, p):
                    out.append({"path": p, "what": "removed", "was": a, "disk": None})
                else:
                    blind.append(p)
        elif a[0] != b[0] or a[5:] != b[5:] or None not in (a[1], b[1]) and a[1] != b[1] or \
                None in (a[1], b[1]) and a[0] == "f" and a[2:4] != b[2:4]:
            out.append({"path": p, "what": "changed", "was": a, "disk": b})
        elif None in (a[1], b[1]) and a[0] == "f":
            blind.append(p)
    return out


def during(path: str, ref: dict, v1: dict, cold: dict) -> bool:
    """¿Seguía como en la referencia al empezar, y es de después lo que trae el disco? Cambió mientras se miraba."""
    a, x, c = ref["files"].get(path), v1["files"].get(path), cold["files"].get(path)
    if a is None or x is None:
        if a is not x or not (os.path.dirname(path) in v1["dirs"] or path in v1["absent"]):
            return False
    elif not _equal(a, x) or None in (a[1], x[1]) and a[2:4] != x[2:4]:
        return False
    return c is None or c[3] >= (v1["at"] - MARGIN_S) * 10**9


# ── el servidor protegido ────────────────────────────────────────────────────
_run_lock = threading.Lock()
_look: dict = {"next": 0.0, "trig": None, "since": 0.0}


def _path(name: str):
    return config.state_dir() / name


def _read(name: str) -> dict:
    try:
        obj = json.loads(textread(_path(name), encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return obj if isinstance(obj, dict) else {}


def _known(url: str) -> dict:
    from arx.modules import witness
    return witness._target_state(url) or {}


def wanted() -> bool:
    """¿Hay algún testigo que sepa guardarla? Sin él no se hace nada."""
    from arx.modules import witness
    return any(_known(t["url"]).get(CAP) for t in witness.settings()["targets"])


def _trigger() -> dict:
    from arx.modules import pkgdb, witness
    try:
        base = os.stat(config.state_dir() / "baseline.json").st_mtime_ns
    except OSError:
        base = 0
    return {"boot": witness._boot_id(), "pkg": pkgdb.generation(), "base": base, "v": VERSION}


def due() -> bool:
    now = time.monotonic()
    if now < _look["next"] or _run_lock.locked():
        return False
    _look["next"] = now + CHECK_EVERY_S
    if not wanted():
        return False
    trig, st = _trigger(), _read(STATE)
    was = st.get("trig") or {}
    if trig == was or trig["pkg"] is None:
        return False
    if trig != _look["trig"]:                      # que termine de cambiar
        _look.update(trig=trig, since=now)
        return False
    only = "base" if was and {**was, "base": 0} == {**trig, "base": 0} else ""
    if now - _look["since"] < SETTLE_S or 0 <= time.time() - float(st.get("at") or 0) < GAP_S[only]:
        return False
    from arx.modules import pkgtx
    return not pkgtx.open_now()


def _why(was: dict, trig: dict) -> str:
    if was.get("v") != VERSION:
        return "first"
    return "boot" if was.get("boot") != trig["boot"] else "packages" if was.get("pkg") != trig["pkg"] else "accepted"


def refresh_safely() -> None:
    """La referencia nueva, desde el guardián."""
    if not _run_lock.acquire(blocking=False):
        return
    try:
        refresh()
    except Exception as err:  # noqa: BLE001 - un fallo aquí no tumba al guardián: se cuenta y se vuelve a intentar
        from arx.modules import vitals
        vitals.swallowed("coldref.refresh", err)
        _look["next"] = time.monotonic() + RETRY_S
    finally:
        _run_lock.release()


def refresh() -> str | None:
    """Rehace la referencia. Su resumen se sella antes de guardarla: el testigo no toma una que no esté en el registro."""
    trig, st = _trigger(), _read(STATE)
    got = _scan({"op": "ref", "old": str(_path(FULL)), "digest": st.get("digest")})
    if _trigger() != trig:
        _look["trig"] = None
        return None
    d, why = got["digest"], _why(st.get("trig") or {}, trig)
    if d != st.get("digest"):
        from arx.modules import response
        info = response.record({"kind": KIND, "sev": "info", "root": d, "prev": st.get("digest"), "why": why, "fp_key": KIND,
                                "detail": tr("the list of the programs and startup files of this server was renewed for the "
                                             "witness ({n} files)", n=got["n"])}, sealed_only=True)
        if isinstance(info, dict) and "seq" not in info:
            raise RuntimeError("not sealed")
        config.write_json(_path(FULL), {"digest": d, "z": got["z"]})
        config.write_json(_path(DELTA), {"digest": d, "base": got["base"], "z": got["delta"]})
    config.write_json(_path(STATE), {"digest": d, "at": time.time(), "why": why, "n": got["n"], "trig": trig})
    from arx.modules import logchain
    logchain.written.set()               # que salga ya, no en el latido siguiente
    return d


def _scan(ask: dict) -> dict:
    """La lectura va en su proceso, en el slice de mantenimiento: ni memoria ni disco a cargo del guardián."""
    import arx
    from arx import runcmd
    root = os.path.dirname(os.path.dirname(os.path.abspath(arx.__file__)))
    env = {k: v for k, v in os.environ.items() if k in ("ARX_LANG", "PATH", "ARX_STATE_DIR")}
    got = runcmd.run([sys.executable, "-I", "-S", "-c", _BOOT, root], timeout=SCAN_TIMEOUT_S, via="maintenance",
                     heavy=True, cwd="/", env=env, capture_output=True, input=json.dumps(ask).encode("ascii"))
    if got.returncode:
        raise RuntimeError(got.stderr[-400:].decode("utf-8", "replace"))
    return json.loads(got.stdout)


def _saved(path, d: str | None) -> dict | None:
    try:
        with open(path, encoding="ascii", newline="\n") as f:
            return unpack(base64.b64decode(json.load(f)["z"]), d)
    except (OSError, ValueError, KeyError, TypeError, zlib.error):
        return None


def _answer(ask: dict, low=None) -> dict:
    old = _saved(ask["old"], ask["digest"]) if ask["op"] == "ref" and ask.get("digest") else None
    view = collect(Live(), cache=old["files"] if old else None, low=low)
    if old and all(view[k] == old[k] for k in view if k not in ("at", "end")):
        view = old                       # no cambió nada: la misma referencia
    if ask["op"] != "ref":
        view["mark"] = ask.get("mark")
    d, z = pack(view)
    diff = delta(old, view) if old and ask["op"] == "ref" else None
    return {"digest": d, "n": len(view["files"]), "z": base64.b64encode(z).decode("ascii"),
            "base": ask.get("digest") if diff else None, "delta": base64.b64encode(diff).decode("ascii") if diff else None}


def _low() -> None:
    """El procesador y el disco, solo cuando nadie más los quiera."""
    from arx.modules import recovery
    os.nice(19)
    recovery._idle_io(0)


def _serve() -> None:
    os.nice(10)
    sys.stdout.write(json.dumps(_answer(json.loads(sys.stdin.buffer.read()), _low)))


# ── la auditoría que pide un testigo ─────────────────────────────────────────
def _is_xfs(fd: int) -> bool:
    import ctypes
    buf = ctypes.create_string_buffer(256)
    libc = ctypes.CDLL(None, use_errno=True)
    return hasattr(libc, "fstatfs") and libc.fstatfs(fd, buf) == 0 and \
        int.from_bytes(buf.raw[:ctypes.sizeof(ctypes.c_long)], sys.byteorder) == XFS_MAGIC


def _xfs_turn() -> float:
    """Cada cuánto lleva XFS a su sitio lo que ya está en su diario, con un poco de holgura."""
    try:
        with open("/proc/sys/fs/xfs/xfssyncd_centisecs", encoding="ascii", newline="\n") as f:
            return min(int(f.read()) / 100, 120) + 5
    except (OSError, ValueError):
        return 35


def _flush(paths=None, sleep=time.sleep) -> None:
    """Lo que falte por escribir de los sistemas de ficheros que se miran, al disco y en su sitio: quien lo lee en frío no
    lee el diario. En XFS `syncfs` solo llega hasta el diario; de ahí a su sitio lo lleva su propio hilo, cada poco."""
    import ctypes
    sync = getattr(ctypes.CDLL(None, use_errno=True), "syncfs", None)
    if sync is None:
        os.sync()
        return
    seen: set[int] = set()
    xfs = False
    for p in paths or (str(config.state_dir()), "/", "/usr", "/etc", "/var", "/boot", "/home", "/root", "/opt", "/tmp", "/var/tmp"):
        try:
            fd = os.open(p, os.O_RDONLY | os.O_CLOEXEC)
        except OSError:
            continue
        try:
            dev = os.fstat(fd).st_dev
            if dev not in seen and sync(fd):
                raise OSError(ctypes.get_errno(), "syncfs", p)
            seen.add(dev)
            xfs = xfs or _is_xfs(fd)
        finally:
            os.close(fd)
    if xfs:
        sleep(_xfs_turn())


def _hex(x, n: int) -> bool:
    return isinstance(x, str) and len(x) == n and not set(x) - set("0123456789abcdef")


def heard(url: str, resp: dict) -> dict:
    """Lo que contesta el testigo. Devuelve lo que hay que recordar de él y, si pide una vista nueva, la empieza."""
    a = resp.get("audit") if isinstance(resp.get("audit"), dict) else {}
    out: dict = {"aud_have": [d for d in (a.get("have") or [])[:16] if _hex(d, 64)] if isinstance(a.get("have"), list) else [],
                 "aud_got": None}
    if "ask" in a:                       # lo que pide ahora, o None: una vista que ya no se pide no se manda más
        q = a["ask"] if isinstance(a["ask"], dict) else {}
        out["aud_ask"] = [q.get("id"), q.get("step")]
    got = a.get("got")
    if isinstance(got, dict) and _hex(got.get("d"), 64) and _int(got.get("i")):
        g = out["aud_got"] = {"d": got["d"], "b": got.get("b") if _hex(got.get("b"), 64) else None, "i": got["i"]}
        if g["i"] < 0:                   # la que se le mandó no le sirve
            out["aud_no"] = [*(_known(url).get("aud_no") or []), [g["d"], g["b"]]][-8:]
    ask = a.get("ask")
    if isinstance(ask, dict) and _hex(ask.get("id"), 32) and ask.get("step") in (1, 2) and take(url, ask["id"], ask["step"]):
        threading.Thread(target=_view_safely, args=(ask["id"], ask["step"]), name="arx-coldref-view", daemon=True).start()
    return out


def take(url: str, rid: str, step: int, now: float | None = None) -> bool:
    """¿Hay que hacer la vista de este reto? Uno repetido, viejo o demasiado seguido no se atiende."""
    now = time.time() if now is None else now
    with config.locked("coldref", timeout=5):
        st = _read(SERVED)
        cur, seen, by = st.get("cur") or {}, st.get("seen") or {}, st.get("by") or {}
        if cur.get("id") == rid:
            if cur.get("url") != url or f"v{step}" in cur or step == 2 and "v1" not in cur:
                return False
            return not 0 <= now - float(cur.get("busy") or 0) < SCAN_TIMEOUT_S and _busy(st, rid, now)
        if step != 1 or rid in seen or 0 <= now - float(by.get(url) or 0) < ASK_GAP_S:
            return False
        if cur and 0 <= now - float(cur.get("at") or 0) < ASK_GAP_S and "v2" not in cur:
            return False                 # la de otro testigo a medias
        seen = dict(sorted({**seen, rid: now}.items(), key=lambda kv: -kv[1])[:SERVED_MAX])
        by = dict(sorted({**by, url: now}.items(), key=lambda kv: -kv[1])[:SERVED_MAX])
        return _busy({"cur": {"id": rid, "url": url, "at": now}, "seen": seen, "by": by}, rid, now)


def _busy(st: dict, rid: str, now: float) -> bool:
    st["cur"]["busy"] = now
    config.write_json(_path(SERVED), st)
    return True


def _view_safely(rid: str, step: int) -> None:
    try:
        view_for(rid, step)
    except Exception as err:  # noqa: BLE001 - el testigo lo da por no contestado y lo dice
        from arx.modules import vitals
        vitals.swallowed("coldref.view", err)
        with config.locked("coldref", timeout=5):
            st = _read(SERVED)
            if (st.get("cur") or {}).get("id") == rid:
                st["cur"].pop("busy", None)
                config.write_json(_path(SERVED), st)


def view_for(rid: str, step: int) -> None:
    mark = _path(MARK)
    if step == 1:                        # la copia que lleve esta marca se hizo después de esta vista
        config.write_json(mark, {"id": rid, "at": time.time()})
        _flush()
    got = _scan({"op": "view", "mark": str(mark)})
    with config.locked("coldref", timeout=5):
        st = _read(SERVED)
        if (st.get("cur") or {}).get("id") != rid:
            return
        st["cur"][f"v{step}"] = {"digest": got["digest"], "z": got["z"]}
        st["cur"].pop("busy", None)
        config.write_json(_path(SERVED), st)
    from arx.modules import logchain
    logchain.written.set()


def block(url: str, tst: dict, room: bool = True) -> dict | None:
    """Lo que va en el latido para este testigo: una página de lo que le falta, o vacío (para que conteste)."""
    if not tst.get(CAP):
        return None
    if not room:
        return {}
    cur, st = _read(SERVED).get("cur") or {}, _read(STATE)
    have, got, off = tst.get("aud_have") or [], tst.get("aud_got") or {}, tst.get("aud_vwait") or ["", 0]
    for what in ("v1", "v2"):
        if cur.get("url") == url and what in cur and time.time() - float(cur.get("at") or 0) < 6 * 3600:
            v = cur[what]
            waits = off[0] == v["digest"] and 0 <= float(off[1]) - time.time() < WAIT_S
            if v["digest"] not in (tst.get("aud_done") or []) and not waits:
                return _page(what, cur["id"], v["digest"], None, v["z"], got)
    d = st.get("digest")
    if not d or d in have or 0 <= float(tst.get("aud_wait") or 0) - time.time() < WAIT_S:
        return {}
    small, no = _read(DELTA), tst.get("aud_no") or []
    if small.get("digest") == d and small.get("base") in have and small.get("z") and [d, small["base"]] not in no:
        return _page("ref", None, d, small["base"], small["z"], got)
    full = _read(FULL)
    if full.get("digest") != d or [d, None] in no:
        return {}                        # ni entera la toma: hasta que haya otra
    return _page("ref", None, d, None, full["z"], got)


def _page(what: str, rid: str | None, d: str, base: str | None, z: str, got: dict) -> dict:
    n = max(1, -(-len(z) // PAGE))
    i = max(0, got.get("i", 0)) if got.get("d") == d and got.get("b") == base else 0
    if i >= n:
        return {}                        # la tiene entera y la está comprobando
    return {"what": what, "id": rid, "digest": d, "base": base, "n": n, "i": i, "z": z[i * PAGE:(i + 1) * PAGE]}


def moved_on(sent: dict | None, tst: dict, new: dict) -> tuple[dict, bool]:
    """(lo que hay que recordar, ¿queda otra página por mandar y el testigo avanza?) tras la respuesta a `sent`."""
    got = new.get("aud_got") or {}
    if not sent or not sent.get("n"):
        return new, False
    view, step = sent["what"] != "ref", sent["what"][1:]
    done = {**new, "aud_done": [*(tst.get("aud_done") or []), sent["digest"]][-8:]}
    over = view and "aud_ask" in new and new["aud_ask"] != [sent["id"], int(step)]
    if got.get("d") != sent["digest"] or got.get("b") != sent["base"]:
        return (done if over else new), False
    if got["i"] >= sent["n"]:
        return (done, True) if view else (new, False)
    if view and (over or got["i"] < 0):  # nadie la espera ya, o no sirve: otra auditoría pedirá la suya
        return done, False
    if got["i"] <= sent["i"] and got["i"] >= 0 and (not view or got["i"] == sent["i"]):
        until = time.time() + WAIT_S - 1
        new = {**new, "aud_vwait": [sent["digest"], until]} if view else {**new, "aud_wait": until}
    return new, got["i"] > sent["i"]
