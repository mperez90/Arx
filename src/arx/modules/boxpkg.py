"""Lo que hay dentro de un contenedor de sistema (LXC, Incus, nspawn), leído desde fuera: a qué contenedor corresponde el
root que apuntó auditd, qué paquete suyo trae un fichero y qué programa arranca una de sus unidades.

Todo se lee en la raíz del contenedor tramo a tramo (fusefence.resolve): un enlace de dentro no sale de ella y lo que sirve
un FUSE no se pregunta. Lo que no se puede leer o no coincide es None: quien llama sigue como si esto no existiera."""
from __future__ import annotations

import base64
import contextlib
import hashlib
import itertools
import os
import re
import sqlite3
import stat
import tempfile
import time

from arx.modules import containers, fusefence

DPKG_INFO = "var/lib/dpkg/info"
APK_DBS = ("lib/apk/db/installed", "usr/lib/apk/db/installed")
APK_DIGESTS = {"Q1": "sha1", "Q2": "sha256"}
UNIT_DIRS = ("etc/systemd/system", "run/systemd/system", "usr/local/lib/systemd/system", "usr/lib/systemd/system",
             "lib/systemd/system")
LISTS_MAX, LIST_MAX_BYTES, UNIT_MAX_BYTES = 6000, 8 << 20, 1 << 18
FILE_MAX_BYTES = 512 << 20
DB_MAX_BYTES = 128 << 20
SQL_STEPS = 200_000           # de mil instrucciones de sqlite cada uno
ENTRIES_MAX = 50_000          # cuántas entradas se miran como mucho buscando un fichero por su inodo
INSTALLING_S = 600.0          # entre que se pone el modo de un fichero y el paquete queda anotado
WAIT_S = 120.0                # hasta cuándo se espera a que el gestor de paquetes de dentro termine de anotarlo
_ID_LINE = re.compile(r"^\s*(\d+)\s+(\d+)\s+(\d+)\s*$")


# ── leer en la raíz del contenedor ───────────────────────────────────────────
def _top(pid: int) -> str:
    return f"{containers.PROC_ROOT}/{pid}/root"


def _open(pid: int, name: str, flags: int = os.O_RDONLY) -> tuple[int, os.stat_result, str] | None:
    """(descriptor, stat, ruta de verdad dentro) de `name` en la raíz de `pid`."""
    got = fusefence.resolve(_top(pid), name, pid=pid)
    if got is None:
        return None
    pfd, st, real = got
    wanted = stat.S_ISDIR(st.st_mode) if flags & os.O_DIRECTORY else stat.S_ISREG(st.st_mode)
    if wanted and real is not None and pfd is not None and getattr(os, "O_PATH", 0):
        fd = fusefence.open_resolved(pfd, flags, pid)
    else:
        if pfd is not None:
            os.close(pfd)
        if not wanted or real is None or getattr(os, "O_PATH", 0):
            return None
        # sin O_PATH (no es Linux) el camino ya resuelto se abre por su nombre
        fd = fusefence.safe_open("/".join((_top(pid), *real)), flags, follow=False)
    if fd is None:
        return None
    now = os.fstat(fd)
    if (now.st_dev, now.st_ino) != (st.st_dev, st.st_ino):
        os.close(fd)
        return None
    return fd, now, "/" + "/".join(real)


def _text(pid: int, name: str, limit: int) -> str | None:
    got = _open(pid, name)
    if got is None:
        return None
    with os.fdopen(got[0], "rb") as f:
        data = f.read(limit + 1) if got[1].st_size <= limit else b""
    return data.decode("utf-8", "surrogateescape") if 0 < len(data) <= limit else None


def _names(pid: int, folder: str) -> list[str]:
    got = _open(pid, folder, os.O_RDONLY | os.O_DIRECTORY)
    if got is None:
        return []
    try:
        return sorted(os.listdir(got[0]))
    except OSError:
        return []
    finally:
        os.close(got[0])


# ── los paquetes de dentro (dpkg) ────────────────────────────────────────────
def _lists(pid: int) -> list[tuple[float, str]]:
    """[(cuándo se anotó, paquete)], del más reciente al más antiguo. El ctime lo pone el núcleo."""
    got = _open(pid, DPKG_INFO, os.O_RDONLY | os.O_DIRECTORY)
    if got is None:
        return []
    out = []
    try:
        for name in os.listdir(got[0])[:4 * LISTS_MAX]:
            if name.endswith(".list"):
                st = os.stat(name, dir_fd=got[0], follow_symlinks=False)
                if stat.S_ISREG(st.st_mode):
                    out.append((st.st_ctime, name[:-5]))
    except OSError:
        return []
    finally:
        os.close(got[0])
    return sorted(out, reverse=True)[:LISTS_MAX]


def _dpkg_says(pid: int, wanted: set[str], near: float | None):
    for at, name in _lists(pid):
        if near is not None and abs(at - near) > INSTALLING_S:
            continue
        text = _text(pid, f"{DPKG_INFO}/{name}.md5sums", LIST_MAX_BYTES)
        for line in text.split("\n") if text and any(w in text for w in wanted) else ():
            digest, _, where = line.partition("  ")
            if where in wanted:
                yield name, "md5", digest


def _dpkg_folders(pid: int, near: float):
    for at, name in _lists(pid):
        if abs(at - near) <= INSTALLING_S:
            for path in (_text(pid, f"{DPKG_INFO}/{name}.list", LIST_MAX_BYTES) or "").split("\n"):
                if path.startswith("/") and path != "/.":
                    yield os.path.dirname(path)


# ── los paquetes de dentro (rpm) ─────────────────────────────────────────────
@contextlib.contextmanager
def _rpm(pid: int):
    """La base de rpm de dentro, abierta sobre una copia (con su diario): la escribe el contenedor, así que ni cambia
    mientras se lee, ni sus vistas o funciones se ejecutan, ni una consulta pasa de un número de pasos."""
    from arx.modules import rpmdb
    got = next((g for d in rpmdb.DB_DIRS if (g := _open(pid, f"{d.strip('/')}/{rpmdb.DB_NAME}"))), None)
    if got is None:
        yield None
        return
    with tempfile.TemporaryDirectory(prefix="arx-boxpkg-") as tmp:
        con, sources = None, [(got[0], ""), *((g[0], "-wal") for g in [_open(pid, got[2] + "-wal")] if g)]
        try:
            for fd, end in sources:
                with open(f"{tmp}/db{end}", "wb") as out:
                    while out.tell() <= DB_MAX_BYTES and (block := os.read(fd, 1 << 20)):
                        out.write(block)
                    if out.tell() > DB_MAX_BYTES:
                        raise OSError("package database too large")
            con = sqlite3.connect(f"{tmp}/db")
            con.execute("PRAGMA trusted_schema = OFF")
            con.execute("PRAGMA query_only = ON")
            steps = iter(range(SQL_STEPS))
            con.set_progress_handler(lambda: next(steps, None) is None, 1000)
            real = con.execute("SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name IN ('Packages', 'Basenames') "
                               "AND sql LIKE 'CREATE TABLE%'").fetchone()[0]
            yield con if real == 2 else None
        finally:
            for fd, _end in sources:
                os.close(fd)
            if con is not None:
                con.close()


def _rpm_says(pid: int, wanted: set[str], near: float | None):
    from arx.modules import rpmdb
    try:
        with _rpm(pid) as con:
            for base in {os.path.basename(w) for w in wanted} if con else ():
                for blob, in con.execute("SELECT blob FROM Packages WHERE hnum IN (SELECT hnum FROM Basenames WHERE key = ?) "
                                         "LIMIT 16", (base,)).fetchall():
                    h = rpmdb.Header(bytes(blob))
                    if near is None or abs((h.int("INSTALLTIME") or 0) - near) <= INSTALLING_S:
                        yield from ((h.name, h.digest_algo(), f.digest) for f in h.files() if f.path.lstrip("/") in wanted)
    except (sqlite3.Error, ValueError, TypeError):
        return


def _rpm_folders(pid: int, near: float):
    from arx.modules import rpmdb
    try:
        with _rpm(pid) as con:
            for blob, in con.execute("SELECT blob FROM Packages ORDER BY hnum DESC LIMIT ?", (LISTS_MAX,)) if con else ():
                h = rpmdb.Header(bytes(blob))
                at = h.int("INSTALLTIME") or 0
                if at < near - INSTALLING_S:
                    return              # hnum crece con cada paquete que se instala
                if at <= near + INSTALLING_S:
                    yield from (os.path.dirname(f.path) for f in h.files())
    except (sqlite3.Error, ValueError, TypeError):
        return


# ── los paquetes de dentro (apk) ─────────────────────────────────────────────
def _apk(pid: int, near: float | None):
    """(paquete, ruta, algoritmo, huella) de cada fichero. La base es un solo fichero que apk reescribe entero en cada
    instalación: `near` es cuándo se reescribió."""
    for db in APK_DBS:
        got = _open(pid, db)
        if got is None:
            continue
        os.close(got[0])
        if near is not None and abs(got[1].st_ctime - near) > INSTALLING_S:
            return
        name = folder = path = ""
        for line in (_text(pid, db, DB_MAX_BYTES) or "").split("\n"):
            key, _, value = line.partition(":")
            if key == "P":
                name = value
            elif key == "F":
                folder = value
            elif key == "R":
                path = f"{folder}/{value}".lstrip("/")
            elif key == "Z" and value[:2] in APK_DIGESTS:
                try:
                    yield name, path, APK_DIGESTS[value[:2]], base64.b64decode(value[2:], validate=True).hex()
                except ValueError:
                    continue
        return


def _apk_says(pid: int, wanted: set[str], near: float | None):
    return ((name, algo, digest) for name, path, algo, digest in _apk(pid, near) if path in wanted)


# ── qué paquete trae un fichero ──────────────────────────────────────────────
def _digest(fd: int, algo: str) -> str | None:
    h, left = hashlib.new(algo, usedforsecurity=False), FILE_MAX_BYTES   # la huella que guarda su gestor de paquetes
    os.lseek(fd, 0, os.SEEK_SET)
    while left > 0 and (block := os.read(fd, 1 << 20)):
        h.update(block)
        left -= len(block)
    return h.hexdigest() if left > 0 else None


def package_of(pid: int, path: str, ident: tuple[int, int] | None = None, near: float | None = None) -> str | None:
    """El paquete del contenedor de `pid` que trae ese fichero, si su contenido es el que anotó su base de paquetes.
    `ident` (dispositivo, inodo): tiene que ser ese fichero. `near`: anotado alrededor de ese momento."""
    got = _open(pid, path)
    if got is None:
        return None
    fd, st, real = got
    try:
        if ident is not None and (st.st_dev, st.st_ino) != ident:
            return None
        rel, digests = real.lstrip("/"), {}
        wanted = {rel, rel.removeprefix("usr/")}      # /bin → usr/bin: el paquete puede decir la antigua
        wanted |= {w.replace("bin/", "sbin/", 1) for w in wanted if w.startswith(("bin/", "usr/bin/"))}   # y sbin → bin
        for name, algo, want in itertools.chain(*(says(pid, wanted, near) for says in (_dpkg_says, _rpm_says, _apk_says))):
            if algo not in digests:
                digests[algo] = _digest(fd, algo)
            end = os.fstat(fd)
            if want and want == digests[algo] and (end.st_size, end.st_mtime_ns, end.st_ctime_ns) \
                    == (st.st_size, st.st_mtime_ns, st.st_ctime_ns):
                return name
        return None
    except (OSError, ValueError):
        return None
    finally:
        os.close(fd)


def _named_by_inode(pid: int, ident: tuple[int, int], near: float) -> str | None:
    """La ruta de ese inodo en las carpetas de los paquetes que se estaban instalando entonces."""
    folders: dict[str, None] = {}
    try:
        folders = dict.fromkeys(itertools.chain(_dpkg_folders(pid, near), _rpm_folders(pid, near),
                                                (f"/{os.path.dirname(p)}" for _n, p, _a, _d in _apk(pid, near))))
    except OSError:
        return None
    left = ENTRIES_MAX
    for folder in folders:
        got = _open(pid, folder or "/", os.O_RDONLY | os.O_DIRECTORY)
        if got is None:
            continue
        try:
            if got[1].st_dev != ident[0]:
                continue
            with os.scandir(got[0]) as it:
                for x in it:
                    left -= 1
                    if left <= 0:
                        return None
                    if x.inode() == ident[1] and x.is_file(follow_symlinks=False):
                        return f"{got[2].rstrip('/')}/{x.name}"
        except OSError:
            continue
        finally:
            os.close(got[0])
    return None


# ── de quién es el root que apuntó auditd ────────────────────────────────────
def uid_map(pid: int) -> list[tuple[int, int, int]]:
    text = containers._read(f"{containers.PROC_ROOT}/{pid}/uid_map", 65536) or ""
    return [(int(m[1]), int(m[2]), int(m[3])) for line in text.split("\n") if (m := _ID_LINE.match(line))]


def root_of(pid: int) -> int | None:
    """La cuenta del host que es el root de dentro del espacio de usuarios de `pid`."""
    return next((host for inside, host, n in uid_map(pid) if inside == 0 and n > 0), None)


def _roots_now() -> dict[str, tuple[int, int, dict]]:
    """{contenedor: (pid, nacimiento, contenedor)}: el proceso más antiguo de cada contenedor de sistema que tiene su
    propio espacio de usuarios."""
    from arx.modules import procsig
    out: dict[str, tuple[int, int, dict]] = {}
    mine = containers._ns(containers.PROC_ROOT, "self", "user")
    try:
        pids = [int(p) for p in os.listdir(containers.PROC_ROOT) if p.isdigit()]
    except OSError:
        return out
    for pid in pids if mine else ():
        born = procsig.birth_of(pid)
        box = containers.identify(containers._cgroup(pid)) if born is not None else None
        if not box or box.get("runtime") not in containers.SYSTEM_CONTAINERS:
            continue
        hit = out.get(box["cgroup"])
        theirs = containers._ns(containers.PROC_ROOT, str(pid), "user")
        if (hit and hit[1] <= born) or not theirs or theirs == mine:
            continue
        real = containers.verify(pid, box)
        if not real or real.get("rootless"):      # los de una cuenta del host los gobierna esa cuenta
            continue
        if procsig.birth_of(pid) == born:
            out[box["cgroup"]] = (pid, born, box)
    return out


def _root(pid: int) -> tuple[int, int | None] | None:
    """(dispositivo, montaje) de la raíz del contenedor; None si no se puede abrir o es la del host."""
    got = _open(pid, "/", os.O_RDONLY | os.O_DIRECTORY)
    if got is None:
        return None
    try:
        host = os.stat("/")
        return None if (got[1].st_dev, got[1].st_ino) == (host.st_dev, host.st_ino) \
            else (got[1].st_dev, fusefence.mnt_id(got[0]))
    finally:
        os.close(got[0])


def _same_mount(pid: int, name: str, mount: int, follow: bool = True) -> tuple[os.stat_result, str] | None:
    """(stat, ruta de verdad dentro) de `name` si está en ese montaje."""
    got = fusefence.resolve(_top(pid), name, pid=pid, follow=follow)
    if got is None:
        return None
    pfd, st, real = got
    if pfd is None:
        return None
    try:
        return (st, "/" + "/".join(real)) if real is not None and fusefence.mnt_id(pfd) == mount else None
    finally:
        os.close(pfd)


def writes_in_its_root(pid: int, path: str) -> bool:
    """¿Está `path` en la raíz propia del contenedor de `pid`, y no en una carpeta o un fichero del host montados dentro? Un
    fichero que ya no está cuenta por su carpeta."""
    top = _root(pid)
    if top is None or top[1] is None or not path.startswith("/"):
        return False
    if _same_mount(pid, os.path.dirname(path), top[1]) is None:
        return False
    return _same_mount(pid, path, top[1], follow=False) is not None or fusefence.last_why() == "missing"


def came_with_its_box(pid: int, exe: str) -> bool:
    """¿El programa que corre `pid` venía con su contenedor? En uno de aplicación, en la imagen: no está en la capa que se
    puede escribir desde dentro ni en un montaje, así que nadie de dentro ha podido ponerlo. En uno de sistema, que no
    tiene imagen, de un paquete suyo. Lo que no se sabe es que no."""
    box = containers.verify(pid, containers.identify(containers._cgroup(pid)))
    top = _root(pid) if box else None
    if top is None or top[1] is None:
        return False
    runs = fusefence.stat_proc_exe(pid)
    if runs is None:
        return False
    there = _same_mount(pid, exe, top[1])
    if there is None or there[1] != exe or (there[0].st_dev, there[0].st_ino) != (runs.st_dev, runs.st_ino):
        return False
    if box.get("runtime") in containers.SYSTEM_CONTAINERS:
        return package_of(pid, exe, (runs.st_dev, runs.st_ino)) is not None
    return containers.drifted(exe, containers.layers(pid, box)[0]) is False


def _is_account(uid: int) -> bool:
    import pwd
    try:
        pwd.getpwuid(uid)
        return True
    except (KeyError, OverflowError):
        return False


def _root_dev(pid: int) -> str | None:
    """El dispositivo de la raíz del contenedor como lo escribe auditd: el del montaje (en btrfs, stat da el del subvolumen)."""
    dev = None
    for line in (containers._read(f"{containers.PROC_ROOT}/{pid}/mountinfo", 4 << 20) or "").split("\n"):
        f = line.split()
        if len(f) > 5 and f[4] == "/":
            major, _, minor = f[2].partition(":")
            dev = f"{int(major):02x}:{int(minor):02x}" if major.isdigit() and minor.isdigit() else None
    return dev


def set_id_in_box(ev: list[str], now: float | None = None) -> dict | None:
    """Un SUID o SGID que puso el root de un contenedor en un fichero suyo: {box, path, package}, o {wait: True} si el
    gestor de paquetes de dentro puede no haber terminado de anotarlo. None: no está probado que sea eso.

    Se sabe por la cuenta (la que es el 0 de dentro en el uid_map del contenedor, y ninguna del host), por el dueño del
    fichero visto desde dentro (una cuenta de ese contenedor: con un montaje que traduce cuentas, auditd apunta la del
    disco) y por el propio fichero, que tiene que estar en el mismo montaje que la raíz de ese contenedor: una carpeta del
    host compartida dentro no lo está. El nombre del programa no cuenta."""
    from arx.modules import pkgtx, procsig, sweepcache
    f = pkgtx.facts(ev)
    uid = str((f or {}).get("sc", {}).get("uid") or "")
    if not f or not uid.isdigit() or int(uid) == 0:
        return None
    files = [p for p in f["paths"] if p.get("nametype") != "PARENT"]
    if len(files) != 1 or not str(files[0].get("inode") or "").isdigit() or _is_account(int(uid)):
        return None
    rec, ino = files[0], int(files[0]["inode"])
    names, ours = [n for n in pkgtx.file_names(ev) if isinstance(n, str) and n.startswith("/")], False
    for pid, born, box in (sweepcache.memo(("box_roots",), _roots_now) or {}).values():
        ids = uid_map(pid)
        if root_of(pid) != int(uid) or rec.get("dev") != _root_dev(pid) or (top := _root(pid)) is None:
            continue
        ident, ours, found = (top[0], ino), True, None
        for name in (*names, None):      # sin nombre, o con el de antes de renombrarlo, se busca por su inodo
            path = name or _named_by_inode(pid, ident, f["at"])
            got = _open(pid, path) if path else None
            if got is None:
                continue
            mount = fusefence.mnt_id(got[0])
            os.close(got[0])
            if (got[1].st_dev, got[1].st_ino) == ident and mount == top[1] \
                    and any(host <= got[1].st_uid < host + n for _in, host, n in ids):
                found = got[2]
                break
        if found and procsig.birth_of(pid) == born:
            package = package_of(pid, found, ident, near=f["at"])
            if package or not _young(f["at"], now):
                return {"box": box, "path": found, "package": package}
    return {"wait": True} if ours and _young(f["at"], now) else None


def _young(at: float, now: float | None) -> bool:
    return 0 <= (time.time() if now is None else now) - at < WAIT_S


# ── el programa de una unidad de dentro ──────────────────────────────────────
def _exec_of(pid: int, unit: str) -> str | None:
    """El único programa del ExecStart de esa unidad del contenedor; None si hay varios, lo cambia un añadido o no se lee."""
    base, at, _ = unit.partition("@")
    names = (unit, f"{base}@.service") if at else (unit,)
    text = next((t for n in names for d in UNIT_DIRS if (t := _text(pid, f"{d}/{n}", UNIT_MAX_BYTES))), None)
    if text is None:
        return None
    for n in (*names, "service"):
        for d in UNIT_DIRS:
            for extra in _names(pid, f"{d}/{n}.d"):
                if extra.endswith(".conf"):
                    more = _text(pid, f"{d}/{n}.d/{extra}", UNIT_MAX_BYTES)
                    if more is None or re.search(r"^\s*(?:ExecStart|RootDirectory|RootImage)\s*=", more, re.M):
                        return None
    if re.search(r"^\s*(?:RootDirectory|RootImage)\s*=", text, re.M):
        return None
    lines = re.findall(r"^\s*ExecStart\s*=[ \t]*(.*)$", text, re.M)
    m = re.match(r"[-@:+!|]*\"?(/[^\s\"]+)", lines[0]) if len(lines) == 1 else None
    return m.group(1) if m else None


def _openrc_exec(pid: int, name: str) -> str | None:
    """El programa de ese servicio de OpenRC (Alpine), si su guion es el que trae un paquete y nada lo cambia."""
    script = f"etc/init.d/{name}"
    text, more = _text(pid, script, UNIT_MAX_BYTES), _text(pid, f"etc/conf.d/{name}", UNIT_MAX_BYTES) or ""
    lines = re.findall(r"^\s*command=[\"']?([^\s\"']*)", text or "", re.M)
    if len(lines) != 1 or not lines[0].startswith("/") or "$" in lines[0] or re.search(r"\bcommand=", more) \
            or not package_of(pid, script):
        return None
    return lines[0]


def runs_its_unit(pid: int, exe: str) -> str | None:
    """La unidad del contenedor cuyo ExecStart es este mismo programa, si `pid` corre en ella y el fichero es el que trae un
    paquete del contenedor. Un intérprete o una consola no valen: lo que hacen lo dice otro fichero."""
    from arx.modules import admins, procsig
    name = os.path.basename(exe)
    if name in admins.SHELLS or re.sub(r"[-.\d]+$", "", name) in admins.INTERPRETERS or name in admins.INTERPRETERS:
        return None
    born = procsig.birth_of(pid)
    line = next((x for x in containers._cgroup(pid).split("\n") if "::" in x), "")
    path = line.split("::", 1)[-1].strip("/")
    box = containers.identify(path)
    if born is None or not box or box.get("runtime") not in containers.SYSTEM_CONTAINERS or not containers.verify(pid, box):
        return None
    m = re.fullmatch(r"system\.slice/(?:[^/]+\.slice/)*([A-Za-z0-9:_.\\@-]+\.service)", path[len(box["cgroup"]):].strip("/"))
    rc = re.fullmatch(r"openrc\.([A-Za-z0-9_.-]+)", path[len(box["cgroup"]):].strip("/"))
    program = _exec_of(pid, m.group(1)) if m else _openrc_exec(pid, rc.group(1)) if rc else None
    running = fusefence.stat_proc_exe(pid) if program else None
    if not program or running is None:
        return None
    got = _open(pid, program)
    if got is None:
        return None
    os.close(got[0])
    ident = (running.st_dev, running.st_ino)
    if got[2] != exe or (got[1].st_dev, got[1].st_ino) != ident or not package_of(pid, program, ident):
        return None
    return (m or rc).group(1) if procsig.birth_of(pid) == born else None
