"""Arx · fusefence: lo que sirve un sistema de ficheros FUSE de un usuario no se toca ni se cree (0.1.2 · límites, L4-7).

El problema. Con `user_allow_other` en /etc/fuse.conf, cualquier usuario monta un FUSE con `-o allow_other` en un
directorio suyo, y entonces root también entra (sin esa opción, el núcleo le niega el paso a root con EACCES, sin
preguntar al demonio). Detrás de cada `stat`, `open`, `read` o búsqueda de nombre en ese montaje hay un proceso del
usuario que contesta lo que quiere y CUANDO quiere. La documentación del núcleo lo dice tal cual
(Documentation/filesystems/fuse.rst, «How do non-privileged mounts work?»): con allow_other, el demonio puede inventarse
dueños y modos (un fichero «de root») y puede dejar colgado a cualquier proceso que entre, root incluido; por eso el
acceso de otros está cerrado por defecto. La espera de una petición FUSE solo la corta una señal fatal (o abortar la
conexión por fusectl): un hilo de Arx que entra se queda dentro, y ningún hilo de Python se puede matar (L4-8).

Lo que se hace aquí, sin preguntar nunca al demonio:
  · la tabla de montajes sale de /proc/self/mountinfo, que el núcleo escribe sin hablar con ningún FUSE: tipo
    (`fuse`, `fuseblk`, `fuse.*`), punto de montaje, dispositivo y las opciones del superbloque (`user_id=`,
    `allow_other`);
  · «de fiar» es un FUSE montado por root (user_id=0) en nuestro espacio de montajes; uno de un usuario con allow_other,
    no (sin allow_other root ni entra). Uno que ya dejó colgado a Arx (`hangguard` lo apunta), tampoco, sea de quien sea;
  · `risky(path)`: ¿pasa la ruta por un montaje que no es de fiar? Por su texto, sin tocarla (antes de cualquier `stat`:
    hasta revalidar un nombre de un directorio FUSE es una petición al demonio);
  · `fd_risky(fd)`: lo mismo para un descriptor ya abierto (O_PATH por un enlace mágico de /proc, que no llama al
    demonio): por el `mnt_id` de /proc/self/fdinfo, que tampoco;
  · `devs()`: los st_dev de los FUSE que no son de fiar (para lo que ya tiene un stat).
Quien lee como root una ruta que pudo poner un usuario (safepath, procid, el análisis estático, la evidencia) pregunta
aquí primero; lo servido por un FUSE de usuario queda «desconocido», nunca «de root» ni «limpio».

Aviso: `user_allow_other` activo es lo que abre esta vía (`conf_allows_other`); `doctor` lo dice y el guardián avisa
cuando aparece un montaje así (`findings`).
"""
from __future__ import annotations

import errno
import os
import select
import stat as _stat
import struct
import sys
import threading
import time
from arx import textio
from arx.textio import kernel_set, textlines

PROC = "/proc"
FUSECTL = "/sys/fs/fuse/connections"
FUSE_CONF = ("/etc/fuse.conf", "/etc/fuse3.conf")
TTL_S = 5.0   # la tabla se relee como mucho cada esto (o al cambiar su contenido: es barata de leer)
TABLE_TRIES = 4   # veces que se vuelve a leer si otro hilo la cambia mientras tanto
_lock = threading.Lock()
# La tabla en vigor es un diccionario que nadie cambia: se pone otro (una lectura no la copia ni la ve a medias)
_cache: dict = {"now": {"at": None, "raw": None, "mounts": (), "untrusted": (), "devs": frozenset(), "by_id": {},
                        "points": frozenset(), "until": 0.0}}
# punto de montaje → (hasta cuándo no se toca, su dispositivo): lo dejó colgado a Arx (hangguard, fsworker). Revisión L4
# (B3): por el MONTAJE, no por el texto de la ruta: si ese montaje desaparece (o en su sitio hay otro), la marca se va
_hung: dict[str, tuple] = {}
HUNG_TTL_S = 24 * 3600.0


def _unescape(s: str) -> str:
    """Los puntos de montaje de mountinfo llevan los blancos y la barra invertida en octal (\\040, \\011, \\012, \\134)."""
    if "\\" not in s:
        return s
    out, i = [], 0
    while i < len(s):
        if s[i] == "\\" and i + 4 <= len(s) and s[i + 1:i + 4].isdigit():
            out.append(chr(int(s[i + 1:i + 4], 8)))
            i += 4
        else:
            out.append(s[i])
            i += 1
    return "".join(out)


def parse(text: str) -> list[dict]:
    """Las líneas de mountinfo: [{id, parent, dev, root, point, fstype, source, opts (del superbloque)}]."""
    out = []
    for line in textlines(text):
        f = line.split()
        try:
            sep = f.index("-")
            major, minor = (int(x) for x in f[2].split(":"))
            out.append({"id": int(f[0]), "parent": int(f[1]), "dev": os.makedev(major, minor), "minor": minor,
                        "root": _unescape(f[3]), "point": _unescape(f[4]), "fstype": f[sep + 1],
                        "source": _unescape(f[sep + 2]) if sep + 2 < len(f) else "",
                        "opts": set((f[sep + 3] if sep + 3 < len(f) else "").split(","))})
        except (ValueError, IndexError):
            continue
    return out


def is_fuse(m: dict) -> bool:
    return m.get("fstype", "").startswith(("fuse.", "fuseblk")) or m.get("fstype") == "fuse"


def owner_of(m: dict) -> int | None:
    """El uid de quien lo montó (la opción `user_id=` que pone fusermount con el uid real de quien lo pidió)."""
    for o in m.get("opts") or ():
        if o.startswith("user_id="):
            try:
                return int(o.split("=", 1)[1])
            except ValueError:
                return None
    return None


def untrusted(m: dict) -> bool:
    """¿Este montaje lo sirve alguien que no es root y root puede entrar (allow_other)? O ¿ya colgó a Arx?"""
    h = _hung.get(m.get("point"))
    if h and h[0] > time.monotonic() and (h[1] is None or h[1] == m.get("dev")):
        return True
    if not is_fuse(m):
        return False
    owner = owner_of(m)
    return "allow_other" in (m.get("opts") or ()) and owner != 0


# El núcleo avisa de cada cambio en la tabla de montajes: /proc/<pid>/mountinfo se puede vigilar con poll(2) y da
# POLLPRI|POLLERR cuando algo se monta o se desmonta (proc(5)). Con ese aviso, un FUSE recién montado se ve en el acto
# y no TTL_S después (la ventana en la que alguien de Arx podría entrar en él sin saberlo).
_watch: dict = {"fd": None, "poll": None, "proc": None}


_wlock = threading.Lock()


def _changed() -> bool:
    """¿Cambió la tabla de montajes desde la última vez? True también si no se puede vigilar (se relee por TTL)."""
    with _wlock:
        return _changed_locked()


def _changed_locked() -> bool:
    w = _watch
    if w["proc"] != PROC or w["poll"] is None:
        if w["fd"] is not None:
            try:
                os.close(w["fd"])
            except OSError:
                pass
        w.update(fd=None, poll=None, proc=PROC)
        try:
            fd = os.open(f"{PROC}/self/mountinfo", os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
            os.read(fd, 1 << 20)   # leer lo arma
            pol = select.poll()
            pol.register(fd, select.POLLPRI | select.POLLERR)
            w.update(fd=fd, poll=pol)
        except (OSError, AttributeError, ValueError):
            return True
        return True
    try:
        if w["poll"].poll(0):
            os.lseek(w["fd"], 0, os.SEEK_SET)
            while os.read(w["fd"], 1 << 20):   # leerlo entero vuelve a armar el aviso
                pass
            return True
    except OSError:
        w.update(poll=None)
        return True
    return False


def _table() -> dict:
    """La tabla en vigor. Se pone una nueva solo en el sitio de la que se leyó al entrar: si otro hilo la cambió entre
    medias (una más nueva, o una marca de colgado), se empieza otra vez con la suya. El juicio (`untrusted`) vale hasta
    `until`: cuando caduca la primera de las marcas de colgado con las que se hizo."""
    changed, new = False, None
    for _ in range(TABLE_TRIES):
        now = time.monotonic()
        with _lock:
            c = _cache["now"]
        changed = (sys.platform.startswith("linux") and _changed()) or changed   # el aviso llega una sola vez
        judged = c["at"] is not None and now < c["until"]
        if judged and 0 <= now - c["at"] < TTL_S and not changed:
            return c
        try:
            with open(f"{PROC}/self/mountinfo", encoding="utf-8", errors="surrogateescape", newline="\n") as f:
                raw = f.read()   # entera (revisión L4, B4: cortarla a 4 MiB dejaba fuera montajes de un nodo grande)
        except OSError:
            raw = ""
        if raw == c["raw"] and judged:
            new = {**c, "at": now}
        else:
            with _lock:
                until = min((u for u, _dev in _hung.values() if u > now), default=float("inf"))
            mounts = tuple(parse(raw))
            bad = tuple(m for m in mounts if untrusted(m))
            new = {"at": now, "raw": raw, "until": until, "mounts": mounts, "untrusted": bad,
                   "devs": frozenset(m["dev"] for m in bad), "by_id": {m["id"]: m for m in mounts},
                   "points": frozenset(m["point"] for m in mounts)}
        with _lock:
            if _cache["now"] is c:
                _cache["now"] = new
                return new
    invalidate()   # no se pudo poner: la siguiente llamada la lee
    return new


def invalidate() -> None:
    with _lock:
        _cache["now"] = {**_cache["now"], "at": None}


def mounts() -> tuple:
    """Todos los montajes; la misma tupla mientras la tabla no cambie."""
    return _table()["mounts"]


def untrusted_mounts() -> tuple:
    return _table()["untrusted"]


def devs() -> frozenset:
    return _table()["devs"]


def under(path: str, point: str) -> bool:
    return path == point or point == "/" or path.startswith(point.rstrip("/") + "/")


def risky(path: str) -> dict | None:
    """El montaje que no es de fiar por el que pasa `path` (un antecesor o el propio), o None. Solo por el texto de la
    ruta normalizada: no toca nada. Quien sigue enlaces por el camino tiene que comprobar también lo que resuelve."""
    if not isinstance(path, str) or not path.startswith("/"):
        return None
    bad = _kept_out()
    if not bad:
        return None
    norm = os.path.normpath(path)
    return next((m for m in bad if under(norm, m["point"])), None)


def resolve_mount(path: str) -> dict | None:
    """El montaje en el que acaba de verdad `path`, siguiendo a mano sus enlaces (también un enlace mágico de /proc,
    cuyo texto da el núcleo sin tocar el destino) y sin mirar nunca dentro de un FUSE: en cuanto un prefijo es un
    montaje FUSE, ese es."""
    if not isinstance(path, str) or not path.startswith("/"):
        return None
    if _magic(path):
        try:
            path = os.readlink(path)
        except OSError:
            return mount_for(path)
    parts, done, links = [x for x in path.split("/") if x], "", 0
    while parts:
        name = parts.pop(0)
        if name in ("", "."):
            continue
        if name == "..":
            done = os.path.dirname(done) if done else ""
            continue
        cand = f"{done}/{name}"
        m = mount_for(cand)
        if m is not None and is_fuse(m):
            return m
        try:
            st = os.lstat(cand)
        except OSError:
            return mount_for(cand)
        if _stat.S_ISLNK(st.st_mode) and links < MAX_LINKS:
            links += 1
            try:
                target = os.readlink(cand)
            except OSError:
                return mount_for(cand)
            parts = [x for x in target.split("/") if x] + parts
            done = "" if target.startswith("/") else done
            continue
        done = cand
    return mount_for(done or "/")


def mount_for(path: str) -> dict | None:
    """El montaje más profundo que contiene la ruta (por su texto normalizado)."""
    if not isinstance(path, str) or not path.startswith("/"):
        return None
    norm = os.path.normpath(path)
    deeper = [m for m in _table()["mounts"] if under(norm, m["point"])]
    return max(deeper, key=lambda m: len(m["point"])) if deeper else None


def mount_by_id(mnt_id) -> dict | None:
    """El montaje con ese mnt_id en la tabla de Arx (sin tocar el sistema de ficheros)."""
    try:
        return _table().get("by_id", {}).get(int(mnt_id))
    except (TypeError, ValueError):
        return None


def mnt_id(fd: int, proc: str | None = None) -> int | None:
    """El número del montaje de un descriptor (textio.fd_mnt_id; con otro /proc, el que diga ese); None fuera de Linux."""
    proc = proc or PROC
    return textio.fd_mnt_id(fd) if proc == "/proc" else textio.mnt_id(f"{proc}/self/fdinfo/{fd}")


def mount_of_fd(fd: int, pid: int | None = None) -> dict | None:
    """El montaje de un descriptor por su `mnt_id`: sin llamar al sistema de ficheros. Si el montaje es de otro espacio de
    montajes (un enlace mágico de un proceso en un contenedor), se busca en el de ese proceso. None: no sale en ninguna
    tabla (`_unlisted`)."""
    mnt = mnt_id(fd)
    if mnt is None:
        return None
    hit = _table().get("by_id", {}).get(mnt)
    if hit is not None or mnt in _kernel_mounts():
        return hit
    if pid and _other_mounts(pid):   # el de un contenedor: su línea, sin releer la tabla de Arx (sus números son otros)
        return _mount_there(mnt, pid)
    invalidate()                     # un montaje recién hecho (la tabla tiene hasta TTL_S): se relee una vez
    hit = _table().get("by_id", {}).get(mnt)
    return hit if hit is not None or not pid else _mount_there(mnt, pid)


# Hay montajes que no salen en la tabla de quien pregunta, y no por eso son de una cuenta:
#   · los que hace el propio núcleo para lo que no tiene ruta (un memfd, una tubería, un socket): por su número, comparado
#     con el de uno de Arx;
#   · los que quedan fuera de la raíz de un proceso enjaulado (chroot) en otro espacio de montajes: su mountinfo no los
#     enseña, pero el disco es el mismo que Arx ve montado en el suyo, y su dispositivo lo da el núcleo sin preguntar a
#     quien lo sirve (statx sin pedir ningún dato). En btrfs ese dispositivo es el del subvolumen: ahí lo dice el tipo
#     de su handle, que también pone el núcleo.
_kernel_ids: list = []
AT_EMPTY_PATH, AT_STATX_DONT_SYNC = 0x1000, 0x4000
STATX_BASIC = 0x7FF                  # lo mismo que da stat
# struct statx: stx_mode, stx_ino, stx_rdev_major y stx_rdev_minor, stx_dev_major y stx_dev_minor
STATX_MODE, STATX_INO, STATX_RDEV, STATX_DEV = 28, 32, 128, 136
BTRFS_HANDLES = (0x4D, 0x4E, 0x4F)   # include/linux/exportfs.h: FILEID_BTRFS_*


def _kernel_mounts() -> frozenset:
    """Los números de los montajes que hace el núcleo para lo que no tiene ruta. No cambian mientras está en marcha."""
    if not _kernel_ids:
        import select
        import socket
        ids = set()
        for make in (lambda: os.memfd_create("arx"), lambda: os.memfd_create("arx", 0x5),      # MFD_CLOEXEC|MFD_HUGETLB
                     os.pipe, lambda: socket.socketpair(), lambda: select.epoll()):
            try:
                got = make()
            except (OSError, AttributeError):      # sin memfd_create, sin páginas grandes o fuera de Linux
                continue
            each = got if isinstance(got, tuple) else (got,)
            ids.add(mnt_id(each[0] if isinstance(each[0], int) else each[0].fileno(), "/proc"))
            for one in each:
                os.close(one) if isinstance(one, int) else one.close()
        _kernel_ids.append(frozenset(ids - {None}))
    return _kernel_ids[0]


_lib: list = []


def _libc():
    if not _lib:
        import ctypes
        _lib.append(ctypes.CDLL(None, use_errno=True))
    return _lib[0]


def _statx(fd: int, mask: int = 0) -> bytes | None:
    """La `struct statx` de un descriptor (también O_PATH), sin preguntar a quien lo sirve; None si el núcleo o la libc no la
    traen."""
    import ctypes
    buf = ctypes.create_string_buffer(256)
    try:
        if _libc().statx(fd, b"", AT_EMPTY_PATH | AT_STATX_DONT_SYNC, mask, buf) != 0:
            return None
    except (OSError, AttributeError):
        return None
    return buf.raw


def disk_of(fd: int) -> int | None:
    """El dispositivo del sistema de ficheros de un descriptor; None si no se sabe (_statx)."""
    got = _statx(fd)
    return None if got is None else os.makedev(*struct.unpack_from("=II", got, STATX_DEV))


def attributes(fd: int) -> tuple[int, int, int, int] | None:
    """(tipo y permisos, inodo, dispositivo, qué dispositivo es si es un nodo) de un descriptor, sin preguntar a quien lo
    sirve. Sin statx, por fstat y solo si nadie puede hacer esperar por él."""
    got = _statx(fd, STATX_BASIC)
    if got is not None:
        return (struct.unpack_from("=H", got, STATX_MODE)[0], struct.unpack_from("=Q", got, STATX_INO)[0],
                os.makedev(*struct.unpack_from("=II", got, STATX_DEV)), os.makedev(*struct.unpack_from("=II", got, STATX_RDEV)))
    try:
        if markable(mount_of_fd(fd)):
            return None
        st = os.fstat(fd)
    except OSError:
        return None
    return st.st_mode, st.st_ino, st.st_dev, st.st_rdev


def _handle_type(fd: int) -> int | None:
    import ctypes
    buf, mnt = ctypes.create_string_buffer(8 + 128), ctypes.c_int(0)
    struct.pack_into("=I", buf, 0, 128)
    try:
        if _libc().name_to_handle_at(fd, b"", buf, ctypes.byref(mnt), AT_EMPTY_PATH) != 0:
            return None
    except (OSError, AttributeError):
        return None
    return struct.unpack_from("=i", buf, 4)[0]


def _unlisted(fd: int) -> dict | None:
    """Qué es el montaje de un descriptor que no sale en ninguna tabla; None si no se puede probar."""
    if mnt_id(fd) in _kernel_mounts():
        return {"fstype": "", "opts": (), "point": None}
    dev = disk_of(fd)
    same = [m for m in _table()["mounts"] if m["dev"] == dev]
    if same:
        return next((m for m in same if untrusted(m)), same[0])
    return {"fstype": "btrfs", "opts": (), "point": None} if _handle_type(fd) in BTRFS_HANDLES else None


def _other_mounts(pid: int) -> bool:
    """¿Vive ese proceso en otro espacio de montajes? Sin poder saberlo, no."""
    try:
        return os.readlink(f"{PROC}/{int(pid)}/ns/mnt") != os.readlink(f"{PROC}/self/ns/mnt")
    except (OSError, ValueError):
        return False


def _mount_there(mnt: int, pid: int) -> dict | None:
    """El montaje con ese mnt_id en la tabla de ese proceso (su línea, sin partir las demás)."""
    try:
        with open(f"{PROC}/{int(pid)}/mountinfo", encoding="utf-8", errors="surrogateescape", newline="\n") as f:
            line = next((x for x in f if x.startswith(f"{mnt} ")), "")
    except (OSError, ValueError):
        return None
    return next(({**m, "foreign_ns": True} for m in parse(line)), None)


# Revisión 0.1.2 (gatefix5): un hilo trabajador del gate (fsworker sin procesos) no entra en ningún FUSE, tampoco en el
# de root; en un sistema de ficheros de red sí (sus esperas ceden a SIGKILL): así el gate siempre puede salir.
_thread = threading.local()


def keep_out(which=None) -> None:
    """Desde ahora, este hilo tampoco entra en los montajes para los que `which(montaje)` es cierto (None: solo quedan
    fuera los que no son de fiar)."""
    _thread.avoid = which


def _avoided(m: dict) -> bool:
    which = getattr(_thread, "avoid", None)
    return which is not None and bool(which(m))


def _kept_out() -> tuple:
    """Los montajes en los que este hilo no entra. Se guardan mientras no cambien la tabla ni lo que evita: un repaso
    pregunta por cada carpeta."""
    t, which = _table(), getattr(_thread, "avoid", None)
    if which is None:
        return t["untrusted"]
    had = getattr(_thread, "bad", None)
    if had is None or had[0] is not t["mounts"] or had[1] is not which:
        had = _thread.bad = (t["mounts"], which, tuple(m for m in t["mounts"] if untrusted(m) or which(m)))
    return had[2]


def worker_thread(on_step=None) -> None:
    """Este hilo es un trabajador de fsworker en el gate: no entra en ningún FUSE y avisa a `on_step` del montaje en el
    que va a entrar (como `_on_step`, pero solo para este hilo)."""
    keep_out(is_fuse)
    _thread.on_step = on_step


def fd_risky(fd: int, pid: int | None = None) -> bool:
    """¿Está este descriptor en un FUSE que no es de fiar? Un FUSE de otro espacio de montajes (montado dentro de un
    espacio de usuario, donde su `user_id=0` es el root de ESE espacio) no lo es nunca. Uno que no sale en ninguna tabla y
    del que no se puede probar qué es (`_unlisted`): por si acaso, sí. Y los que evita este hilo (`keep_out`)."""
    m = mount_of_fd(fd, pid)
    if m is None:
        if mnt_id(fd) is None:
            return False   # sin /proc (fuera de Linux): no hay FUSE que mirar
        m = _unlisted(fd)
        if m is None:
            return True
    if _avoided(m):
        return True
    if m.get("foreign_ns"):
        return is_fuse(m)
    return untrusted(m)


def stat_proc_exe(pid: int) -> os.stat_result | None:
    """El `stat` de lo que ejecuta un proceso (sigue el enlace mágico de /proc/<pid>/exe) sin preguntar a un FUSE que
    no es de fiar: primero O_PATH (no llama al demonio) y su montaje; solo si es de fiar, `fstat`. None si no."""
    o_path = getattr(os, "O_PATH", 0)
    if not o_path:
        try:
            return os.stat(f"{PROC}/{int(pid)}/exe")
        except (OSError, ValueError):
            return None
    try:
        fd = os.open(f"{PROC}/{int(pid)}/exe", o_path | getattr(os, "O_CLOEXEC", 0))
    except (OSError, ValueError):
        return None
    try:
        if fd_risky(fd, pid):
            return None
        return os.fstat(fd)
    except OSError:
        return None
    finally:
        os.close(fd)


# ── abrir sin llegar nunca al demonio de un FUSE que no es de fiar (revisión L4, A1) ─────────────────────────────────
# `risky(ruta)` mira el TEXTO de la ruta; para los enlaces (simbólicos del usuario o mágicos de /proc) está
# `safe_open`, que resuelve tramo a tramo como el núcleo, pero
# mirando el montaje de cada directorio (por su mnt_id, sin preguntar) ANTES de buscar dentro de él y el de cada tramo
# antes de su `fstat`: un enlace simbólico se lee (readlink de un enlace no pregunta al demonio de su destino) y se sigue
# a mano; un enlace mágico (/proc/<pid>/exe, /proc/<pid>/fd/N) se abre con O_PATH (no pregunta) y se mira su montaje.
MAX_LINKS = 40
_MAGIC_RE = None
_on_step = None   # fsworker lo pone: antes de cada llamada que puede esperar a un montaje, de qué montaje se trata


def _step(fd: int, pid: int | None = None) -> None:
    """Avisa (si alguien escucha) del montaje en el que va a entrar la siguiente llamada: si no vuelve, ese es el
    montaje que no contesta, sabido por su mnt_id y no por el texto de la ruta (que pudo cruzar enlaces)."""
    hook = getattr(_thread, "on_step", None) or _on_step
    if hook is not None:
        try:
            hook(mount_of_fd(fd, pid))
        except Exception:  # noqa: BLE001 - avisar nunca impide abrir
            pass


def _magic(path: str):
    global _MAGIC_RE
    import re
    if _MAGIC_RE is None:
        _MAGIC_RE = re.compile(r"/proc/(\d+|self|thread-self)/(?:exe|cwd|root|fd/\d+|map_files/[0-9a-f]+-[0-9a-f]+)")
    return _MAGIC_RE.fullmatch(path)


_why = threading.local()   # por qué safe_open dijo None la última vez en este hilo (last_why)


def _inside(path: str):
    """(la raíz de otro proceso, su pid, lo de dentro) de /proc/<pid>/root/…, o None."""
    head, sep, rest = path.partition("/root/")
    pid = head.removeprefix("/proc/")
    return (head + "/root", int(pid), rest) if sep and pid.isdigit() else None


def _no(why: str):
    _why.v = why
    return None


def _errwhy(e: OSError) -> str:
    return "missing" if e.errno in (errno.ENOENT, errno.ENOTDIR) else "error"


def last_why() -> str | None:
    """Por qué la última `safe_open`/`safe_stat` de este hilo dijo None: "missing" (no existe), "risky" (un FUSE que no
    es de fiar en el camino), "link" (demasiados enlaces o no se sigue), "type" (no es un fichero), "error" o "bad"."""
    return getattr(_why, "v", None)


# La vía corta. Un fichero que se abre por su ruta está casi siempre en un montaje de la tabla de Arx que es de fiar. Desde
# un descriptor de la raíz de ese montaje, openat2 con RESOLVE_NO_XDEV resuelve toda la ruta (también sus enlaces) sin
# salir de él: el núcleo se para con EXDEV antes de entrar en otro, así que lo que devuelve está en el montaje que ya se
# miró y no hace falta preguntar por el de cada tramo. Lo que no se decide así (un enlace que lleva a otro montaje, un
# enlace mágico, un punto con dos montajes encima, un núcleo sin openat2) va tramo a tramo, como siempre.
_KEEP_BASES = frozenset(("/", "/proc", "/sys", "/sys/fs/cgroup", "/run", "/dev", "/usr", "/var", "/etc"))
_bases: list = [(None, {})]   # (la tabla, {punto: su raíz}): se cambian a la vez
_SLOW = object()


class _Base:
    """La raíz de un montaje, abierta con O_PATH. Se cierra cuando nadie la usa: un hilo que resuelve por ella no se
    encuentra con que otro la cerró y su número es ya de otra cosa."""
    __slots__ = ("fd", "mount")

    def __init__(self, fd: int, mount: dict | None):
        self.fd, self.mount = fd, mount

    def __del__(self):
        try:
            os.close(self.fd)
        except Exception:  # noqa: BLE001 - al salir el proceso ya no hay ni os
            pass


def _base(point: str, t: dict, depth: int = 0) -> _Base | None:
    """La raíz del montaje que hay ahora en `point`, o None si no es la de un montaje de fiar de la tabla `t`. Solo se
    quedan abiertas las que nadie desmonta con la máquina en marcha: un descriptor abierto impide desmontar."""
    of, known = _bases[0]
    if of is not t["mounts"]:
        known = {}
        _bases[0] = (t["mounts"], known)
    b = known.get(point)
    if b is None:
        flags = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        if point in _KEEP_BASES:
            b = _Base(os.open(point, flags), None)
        else:                                      # se llega por su carpeta, que está en el montaje de encima
            head, _, name = point.rpartition("/")
            up = _within(head or "/", flags, True, t, depth + 1) if name and depth < MAX_LINKS else _SLOW
            if up is _SLOW:
                return None
            try:
                b = _Base(os.open(name, flags, dir_fd=up[0]), None)
            finally:
                os.close(up[0])
        b.mount = t["by_id"].get(mnt_id(b.fd))
        if b.mount is None or b.mount["point"] != point:
            return None
        if point in _KEEP_BASES:
            known[point] = b
    return None if untrusted(b.mount) or _avoided(b.mount) else b


def _within(path: str, flags: int, follow: bool, t: dict, depth: int = 0):
    """(descriptor abierto con `flags`, su montaje) de una ruta que está entera en un montaje de fiar, o _SLOW. OSError
    si no está o no se puede abrir."""
    from arx.modules import safepath
    call = safepath._openat2_call()
    if call is None:
        return _SLOW
    points, at = t["points"], path
    while at not in points:
        if at == "/":
            return _SLOW
        at = at.rpartition("/")[0] or "/"
    try:
        b = _base(at, t, depth)
    except OSError:
        return _SLOW
    if b is None:
        return _SLOW
    hook = getattr(_thread, "on_step", None) or _on_step
    if hook is not None:
        try:
            hook(b.mount)
        except Exception:  # noqa: BLE001 - avisar nunca impide abrir
            pass
    try:
        return call(b.fd, os.fsencode(path[len(at):].lstrip("/") or "."), flags | (0 if follow else os.O_NOFOLLOW),
                    safepath.RESOLVE_NO_XDEV | safepath.RESOLVE_NO_MAGICLINKS), b.mount
    except OSError as e:
        if e.errno in (errno.ENOENT, errno.ENOTDIR, errno.EACCES):
            raise
        if e.errno in (errno.ENOSYS, errno.E2BIG):
            safepath.no_openat2(e)
        return _SLOW


def _direct(path: str, flags: int, follow: bool):
    """`safe_open` de una ruta normal por la vía corta, o _SLOW."""
    if PROC != "/proc" or not sys.platform.startswith("linux") or "/.." in path:
        return _SLOW
    path, t = os.path.normpath(path), _table()
    if path.startswith("//"):
        return _SLOW
    got = _within(path, os.O_PATH | os.O_CLOEXEC, follow, t)
    if got is _SLOW:
        return _SLOW
    pfd = got[0]
    try:
        if flags & os.O_PATH and follow:
            fd, pfd = pfd, None
            return fd
        st = os.fstat(pfd)
        if _stat.S_ISLNK(st.st_mode):
            return _no("link")
        return _open_checked(pfd, st, flags)
    finally:
        if pfd is not None:
            os.close(pfd)


def safe_open(path: str, flags: int = os.O_RDONLY, follow: bool = True) -> int | None:
    """Un descriptor de `path` abierto con `flags` (O_NONBLOCK y O_NOCTTY siempre), o None si no existe, si el camino
    o el destino es un FUSE que no es de fiar, o si no se puede abrir así. Nunca hace a nadie de Arx esperar a un
    demonio FUSE de un usuario. `follow=False`: un enlace en el último tramo no se sigue (None). Con /proc/<pid>/root/…,
    lo de dentro como lo ve ese proceso: sus enlaces absolutos y sus `..` no salen de su raíz."""
    o_path = getattr(os, "O_PATH", 0)
    cloexec = getattr(os, "O_CLOEXEC", 0)
    flags |= os.O_NONBLOCK | os.O_NOCTTY | cloexec
    _why.v = None
    if not isinstance(path, str) or not path.startswith("/") or "\0" in path:
        return _no("bad")
    if not o_path:   # fuera de Linux no hay FUSE de usuarios que mirar
        try:
            st = os.stat(path, follow_symlinks=follow)
            if _stat.S_ISREG(st.st_mode) and _kernel_guarded(st):
                return _no("guarded")
            if _stat.S_ISREG(st.st_mode) and _in_custody(st, path=path):
                return _no("custody")
            return os.open(path, flags | (0 if follow else getattr(os, "O_NOFOLLOW", 0)))
        except OSError as e:
            return _no(_errwhy(e))
    m = _magic(path)
    if m:
        pid = None if m.group(1) in ("self", "thread-self") else int(m.group(1))
        try:
            pfd = os.open(path, o_path | cloexec)   # el enlace mágico se sigue sin preguntar a nadie
        except OSError as e:
            return _no(_errwhy(e))
        return _reopen(pfd, flags, pid)
    inside = _inside(path)
    if inside is None:
        try:
            fd = _direct(path, flags, follow)
        except OSError as e:
            return _no(_errwhy(e))
        except ValueError:
            return _no("bad")
        if fd is not _SLOW:
            return fd
    top, pid, rest = inside or ("/", None, path)
    got = resolve(top, rest.rstrip("/"), pid=pid, follow=follow)
    return None if got is None else open_resolved(got[0], flags, pid)


def resolve(top: str, name: str, start: str | None = None, pid: int | None = None, follow: bool = True):
    """`name` como lo resuelve un proceso cuya raíz es la carpeta `top` (la suya, `pid`), desde `start` si es relativa:
    (descriptor O_PATH, que cierra quien llama; stat; sus tramos de verdad dentro de `top`, None si se partió de
    `start`). None si no está, no se puede mirar o lo sirve un FUSE que no es de fiar (last_why).

    Tramo a tramo, por descriptores, como el núcleo: un enlace absoluto empieza en `top` y un «..» no sale de ella; y
    el montaje de cada tramo se mira antes de preguntar nada en él."""
    flags = (getattr(os, "O_PATH", 0) or os.O_RDONLY) | os.O_DIRECTORY | getattr(os, "O_CLOEXEC", 0)
    _why.v, root, here = None, None, None
    try:
        root = os.open(top, flags)
        relative = start is not None and not name.startswith("/")
        here = os.open(start, flags) if relative else os.dup(root)
        real: list[str] | None = None if relative else []
        if fd_risky(root, pid) or (relative and fd_risky(here, pid)):
            return _no("risky")       # buscar un nombre dentro de una carpeta ya es preguntar a su demonio
        base = mnt_id(root)            # `root` sigue abierto hasta el final: ese número no puede pasar a otro montaje
        parts, links = name.split("/"), 0
        while True:
            if not parts:
                st, fd, here = os.fstat(here), here, None
                return fd, st, real
            part = parts.pop(0)
            if part in ("", ".") or (part == ".." and _same_dir(here, root)):
                continue
            _step(here, pid)
            fd, st, to = look(part, here, pid, base)
            if to is not None:
                links += 1
                if not to or links > MAX_LINKS or (not parts and not follow):
                    return _no("link")
                parts = to.split("/") + parts
                if to.startswith("/"):
                    os.close(here)
                    here, real = None, []
                    here = os.dup(root)
                continue
            if real is not None:
                real = real[:-1] if part == ".." else [*real, part]
            if not _stat.S_ISDIR(st.st_mode):
                if not parts:
                    return fd, st, real
                if fd is not None:
                    os.close(fd)
                return _no("missing")   # «fichero/…»
            os.close(here)
            here = fd
    except Served:
        return _no("risky")
    except OSError as e:
        return _no(_errwhy(e))
    except ValueError:
        return _no("bad")
    finally:
        for fd in (root, here):
            if fd is not None:
                os.close(fd)


class Served(Exception):
    """Lo sirve un FUSE que no es de fiar: no se le pregunta."""


def _same_dir(a: int, b: int) -> bool:
    x, y = os.fstat(a), os.fstat(b)
    return (x.st_dev, x.st_ino) == (y.st_dev, y.st_ino)


def _same_mount(fd: int, dfd: int, base: int) -> bool:
    """¿Está `fd` en el montaje de la raíz (`base`) o en el de la carpeta de la que sale? Los dos están abiertos y mirados."""
    got = mnt_id(fd)
    return got is not None and (got == base or got == mnt_id(dfd))


def look(name: str, dfd: int, pid: int | None = None, base: int | None = None):
    """(descriptor O_PATH o None, stat, a dónde apunta si es un enlace) de lo que hay en esa carpeta, sin seguirlo.
    `base`: el montaje, ya mirado y con un descriptor abierto en él, de la raíz desde la que se camina; `dfd` también está
    mirado, y lo que sigue en uno de los dos no se vuelve a buscar en la tabla de montajes."""
    extra = getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    if not getattr(os, "O_PATH", 0):
        st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
        if _stat.S_ISLNK(st.st_mode):
            return None, st, os.readlink(name, dir_fd=dfd)
        return os.open(name, os.O_RDONLY | extra, dir_fd=dfd) if _stat.S_ISDIR(st.st_mode) else None, st, None
    fd = os.open(name, os.O_PATH | extra, dir_fd=dfd)
    keep = False
    try:
        if (base is None or not _same_mount(fd, dfd, base)) and fd_risky(fd, pid):   # cruzó a un montaje que no es de fiar: ni su fstat
            raise Served
        _step(fd, pid)
        st = os.fstat(fd)
        if _stat.S_ISLNK(st.st_mode):
            return None, st, os.readlink("", dir_fd=fd)
        keep = True
        return fd, st, None
    finally:
        if not keep:
            os.close(fd)


def _kernel_guarded(st) -> bool:
    """¿Es uno de los ficheros de Arx que el núcleo solo deja abrir al gate (statefile.kernel_guarded)? Por el inodo del
    descriptor O_PATH ya resuelto: un enlace o una ruta cambiada entre medias no lo esquivan."""
    try:
        from arx import statefile
        return statefile.kernel_guarded(st.st_dev, st.st_ino, st.st_mode, st.st_uid)
    except Exception:  # noqa: BLE001 - sin el registro, como siempre
        return False


CLOSED_MARK = "/run/arx/custody.on"     # selfprotect.SOCK's folder and custody.HINT: nothing to load when it is not there
_closed: dict = {"given": None}        # in the worker: the folders in custody, as Arx told it with the request
_asking = threading.local()


def closed_now() -> list[str]:
    """The folders in custody that this process has no business reading. Empty in the gate, which looks after them."""
    if _closed["given"] is not None:
        return _closed["given"]
    if "arx.modules.custody" not in sys.modules and not os.path.exists(CLOSED_MARK):
        return []
    if getattr(_asking, "on", False):       # a file read while asking the gate which folders they are
        return []
    _asking.on = True
    try:
        from arx.modules import custody
        return custody.roots_for_readers()
    except Exception:  # noqa: BLE001 - not known: the kernel decides, as always
        return []
    finally:
        _asking.on = False


def adopt_closed(roots) -> None:
    """In the worker: the folders in custody that Arx knows of."""
    if isinstance(roots, list):
        _closed["given"] = [r for r in roots if isinstance(r, str) and r.startswith("/")]


def _in_custody(st, pfd: int = -1, path: str = "") -> bool:
    """Is that file (an O_PATH descriptor, or a path where there is no /proc) in custody? Arx does not ask the kernel to
    open it: it would be refused, and the refusal is a notice about somebody who tried. Its links are already followed;
    the same path inside a container is another file, and that one is read as always."""
    roots = closed_now()
    if not roots:
        return False
    try:
        at = os.readlink(f"/proc/self/fd/{pfd}") if pfd >= 0 else os.path.realpath(path)
        if not any(at == r or at.startswith(r.rstrip("/") + "/") for r in roots):
            return False
        here = os.stat(at, follow_symlinks=False)
    except OSError:
        return False
    return (here.st_dev, here.st_ino) == (st.st_dev, st.st_ino)


def quiet(fd: int) -> int:
    """El mismo descriptor, sin que leer por él cambie la hora de lectura del fichero (O_NOATIME, puesto ya abierto: si
    no se puede, se lee igual). Esa hora es una prueba, y la de un señuelo es un aviso: la lectura de Arx no la toca.
    Solo pueden el dueño y root."""
    try:
        import fcntl
        fcntl.fcntl(fd, fcntl.F_SETFL, fcntl.fcntl(fd, fcntl.F_GETFL) | os.O_NOATIME)
    except (ImportError, AttributeError, OSError):
        pass
    return fd


def _open_checked(pfd: int, st, flags: int) -> int | None:
    """Lo mismo que hay en `pfd` (su stat, `st`; su montaje ya está mirado), abierto con `flags`."""
    if not flags & getattr(os, "O_PATH", 0):
        mode = st.st_mode
        if not (_stat.S_ISREG(mode) or (_stat.S_ISDIR(mode) and flags & os.O_DIRECTORY)):
            return _no("type")
        if _stat.S_ISREG(mode) and _kernel_guarded(st):
            return _no("guarded")   # B111b: lo que el núcleo guarda para el gate no lo abre nadie más de Arx
        if _stat.S_ISREG(mode) and _in_custody(st, pfd):
            return _no("custody")
        return quiet(os.open(f"/proc/self/fd/{pfd}", flags))
    return os.open(f"/proc/self/fd/{pfd}", flags)


def _reopen(pfd: int, flags: int, pid: int | None) -> int | None:
    """De un O_PATH (cuyo montaje se mira primero) a un descriptor con `flags`. Cierra `pfd`."""
    try:
        risky_ = fd_risky(pfd, pid)
    except OSError as e:
        os.close(pfd)
        return _no(_errwhy(e))
    if risky_:
        os.close(pfd)
        return _no("risky")
    return open_resolved(pfd, flags, pid)


def open_resolved(pfd: int, flags: int, pid: int | None = None) -> int | None:
    """Lo que devolvió `resolve` (un O_PATH con el montaje ya mirado), abierto con `flags`. Cierra `pfd`. Para leer, solo un
    fichero regular o un directorio (abrir un dispositivo ya tiene efecto: /dev/watchdog)."""
    flags |= os.O_NONBLOCK | os.O_NOCTTY | getattr(os, "O_CLOEXEC", 0)
    try:
        _step(pfd, pid)
        return _open_checked(pfd, None if flags & getattr(os, "O_PATH", 0) else os.fstat(pfd), flags)
    except OSError as e:
        return _no(_errwhy(e))
    finally:
        os.close(pfd)


def safe_stat(path: str, follow: bool = True) -> os.stat_result | None:
    """El `stat` de `path` por `safe_open` (O_PATH: sin abrir de verdad ni preguntar a un FUSE que no es de fiar)."""
    o_path = getattr(os, "O_PATH", 0)
    if not o_path:
        try:
            return os.stat(path, follow_symlinks=follow)
        except OSError as e:
            return _no(_errwhy(e))
    fd = safe_open(path, o_path, follow=follow)
    if fd is None:
        return None
    try:
        return os.fstat(fd)
    except OSError as e:
        return _no(_errwhy(e))
    finally:
        os.close(fd)


def proc_stat(path: str) -> os.stat_result:
    """Como `os.stat`, de algo de otro proceso (/proc/<pid>/exe, root, map_files/…, o un fichero de su raíz): lo que
    sirve el FUSE de una cuenta no se pregunta, y es un OSError como cualquier otro que no se puede leer."""
    st = safe_stat(path.rstrip("/"))
    if st is None:
        code = errno.ENOENT if last_why() == "missing" else errno.EACCES
        raise OSError(code, os.strerror(code), path)
    return st


def proc_open(path: str):
    """Como `open(path, "rb")`, igual que `proc_stat`."""
    fd = safe_open(path)
    if fd is None:
        code = errno.ENOENT if last_why() == "missing" else errno.EACCES
        raise OSError(code, os.strerror(code), path)
    return os.fdopen(fd, "rb")


def is_one_of(path: str, ids) -> bool:
    """¿Es `path` (también un enlace mágico de /proc) uno de esos ficheros, {(dispositivo, inodo)}? Sin esperar a quien sirve
    un sistema de ficheros: el que no es de fiar no se pregunta, y uno en red (o cualquier FUSE), solo si alguno de esos
    ficheros está en él."""
    o_path = getattr(os, "O_PATH", 0)
    if not o_path:
        st = safe_stat(path)
        return st is not None and (st.st_dev, st.st_ino) in ids
    fd = safe_open(path, o_path)
    if fd is None:
        return False
    try:
        magic = _magic(path)
        m = mount_of_fd(fd, int(magic.group(1)) if magic and magic.group(1).isdigit() else None)
        if markable(m) and m["dev"] not in {d for d, _ in ids}:
            return False
        st = os.fstat(fd)
        return (st.st_dev, st.st_ino) in ids
    except OSError:
        return False
    finally:
        os.close(fd)


def conf_allows_other(paths=FUSE_CONF) -> str | None:
    """La ruta de la configuración de FUSE que activa `user_allow_other`, o None."""
    for p in paths:
        try:
            with open(p, encoding="utf-8", errors="replace", newline="\n") as f:
                for line in textlines(f.read(65536)):
                    if line.split("#", 1)[0].strip() == "user_allow_other":
                        return p
        except OSError:
            continue
    return None


NETWORK_FS = ("nfs", "cifs", "smb", "9p", "ceph", "glusterfs", "afs", "lustre", "gfs2", "ocfs2", "beegfs", "davfs")


def markable(m: dict | None) -> bool:
    """Revisión L4 ronda 2 (N1): solo un FUSE o un sistema de ficheros de red pueden quedar «colgados» para Arx. Uno
    local (ext4, xfs, btrfs, tmpfs…) nunca: lo lento ahí lo provoca cualquiera (un fichero disperso enorme) y dejar de
    leerlo sería cegar a Arx justo donde actúa (/tmp)."""
    if not m:
        return False
    fstype = str(m.get("fstype") or "")
    return is_fuse(m) or fstype.startswith(NETWORK_FS)


def hung_list() -> list:
    """Los montajes que Arx no lee ahora ([punto, dispositivo, segundos que quedan]): se le pasan al trabajador, que es
    otro proceso (revisión L4 ronda 2, N7)."""
    now = time.monotonic()
    with _lock:
        return [[p, d, round(u - now, 1)] for p, (u, d) in _hung.items() if u > now]


def forget_hung(point: str, dev: int | None = None) -> None:
    """Ese montaje volvió a contestar: se puede entrar otra vez."""
    with _lock:
        if point in _hung and _hung[point][1] == dev:
            del _hung[point]
            _cache["now"] = {**_cache["now"], "at": None}


def adopt_hung(items) -> None:
    """En el trabajador: los montajes colgados que sabe Arx."""
    if not isinstance(items, list):
        return
    now = time.monotonic()
    with _lock:
        for it in items:
            try:
                point, dev, left = str(it[0]), it[1], float(it[2])
            except (TypeError, ValueError, IndexError):
                continue
            old = _hung.get(point)
            _hung[point] = (now + max(0.0, left), dev)
            if old is None or old[1] != dev or old[0] <= now:   # uno que no estaba: la tabla se juzga otra vez
                _cache["now"] = {**_cache["now"], "at": None}


def note_hung(point: str, ttl: float = HUNG_TTL_S, dev: int | None = None) -> None:
    """Este montaje dejó colgado a Arx (hangguard, fsworker): nadie de Arx vuelve a entrar en él durante `ttl`, mientras
    sea ESE montaje (su dispositivo)."""
    if dev is None:
        m = next((x for x in _table()["mounts"] if x["point"] == point), None)
        dev = m["dev"] if m else None
    with _lock:
        _hung[point] = (time.monotonic() + ttl, dev)
        while len(_hung) > 256:
            _hung.pop(next(iter(_hung)))
        _cache["now"] = {**_cache["now"], "at": None}


def connection_dir(m: dict) -> str | None:
    """La carpeta de fusectl de la conexión de un montaje FUSE (/sys/fs/fuse/connections/<menor del dispositivo>)."""
    if not is_fuse(m):
        return None
    d = f"{FUSECTL}/{m.get('minor')}"
    return d if os.path.isdir(d) else None


def waiting(m: dict) -> int | None:
    """Peticiones esperando respuesta del demonio en esa conexión (fusectl `waiting`), o None si no se sabe."""
    d = connection_dir(m)
    if d is None:
        return None
    try:
        with open(f"{d}/waiting", encoding="ascii", newline="\n") as f:
            return int(f.read().strip() or 0)
    except (OSError, ValueError):
        return None


def abort(m: dict) -> bool:
    """Aborta la conexión FUSE de un montaje (fusectl `abort`): toda petición en curso y futura acaba en ENOTCONN y los
    hilos que esperaban vuelven. El montaje queda en su sitio, inservible, hasta que su dueño lo desmonte y lo vuelva a
    montar (`fusermount -u <punto>`): nada se borra. Solo lo usa `hangguard`, con la prueba de que dejó a Arx colgado."""
    d = connection_dir(m)
    if d is None:
        return False
    try:
        kernel_set(f"{d}/abort", 1)
        return True
    except OSError:
        return False


def findings(now: float | None = None) -> list[dict]:
    """Para el guardián: un aviso por cada FUSE de usuario con allow_other que haya ahora (root lo podría leer), y uno
    si la configuración permite montarlos. La huella va por punto de montaje y dueño: el mismo no se repite."""
    from arx.i18n import tr
    out = []
    conf = conf_allows_other()
    for m in untrusted_mounts():
        if not is_fuse(m) or m.get("point") in _hung and owner_of(m) == 0:
            continue
        out.append({"sev": "med", "kind": "fuse_user_mount", "item": m["point"],
                    "detail": tr("the account with uid {uid} mounted a FUSE filesystem ({fstype}) at {point} that root "
                                 "can enter (allow_other)", uid=owner_of(m), fstype=m["fstype"], point=m["point"]),
                    "why": tr("whoever serves a FUSE filesystem chooses what root sees there (owners, contents) and can "
                              "leave a reader waiting forever"),
                    "target": {"path": m["point"], "fstype": m["fstype"], "uid": owner_of(m), "source": m["source"],
                               "conf": conf},
                    "fp_key": f"fuse_user_mount|{m['point']}|{owner_of(m)}"})
    return out
