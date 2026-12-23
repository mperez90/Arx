"""Arx · fsworker: la E/S sobre rutas que puede influir un usuario, en un trabajador desechable con plazo (revisión L4,
A1 y punto 9 de L4-8).

Por qué. Un hilo de Arx que lee un fichero que eligió un atacante (el programa de un proceso, lo que pide el operador
IA, un ejecutable nuevo, el programa de una regla de sudo) puede quedarse esperando para siempre en el núcleo: un FUSE
que no contesta (ni SIGKILL lo saca cuando su demonio ya leyó la petición), un NFS caído, un disco que no responde. Un
hilo de Python no se puede matar. La raíz es no hacer esa E/S en un hilo de Arx: la hace un proceso aparte, de un solo
uso por petición si hace falta, y el hilo de Arx solo espera su respuesta por una tubería CON PLAZO. Si no contesta a
tiempo, el trabajador se mata y se tira (si ni así muere, se abandona: es otro proceso, no un hilo de Arx), el montaje
que lo retuvo se marca (fusefence) y la respuesta es «no se sabe».

Además, dentro del trabajador todo se abre con `fusefence.safe_open` (tramo a tramo, sin llegar nunca al demonio de un
FUSE que no es de fiar): lo normal es que ni siquiera haga falta matarlo.

Operaciones (todas devuelven un dict o None): `stat`, `chain` (stat de la ruta y de todos sus antecesores, para «¿lo
puede reescribir otro?»), `hash` (sha256 o md5 del contenido, con tope), `sample` (cabeza, cola y sha256 entero, para el
análisis estático), `read` (hasta N bytes), `modules` (lo que un guion de Python carga de su directorio).
"""
from __future__ import annotations

import json
import os
import select
import signal
import struct
import subprocess
import sys
import threading
import time

DEADLINE_S = 10.0      # lo más que se espera SIN que el trabajador dé señales (un latido por segundo mientras lee)
MAX_TOTAL_S = 120.0    # lo más que se espera aunque dé señales: lento, no colgado (se tira, sin marcar nada)
HASH_CAP = 256 << 20   # el sha256 entero, como mucho de esto (revisión L4 ronda 2, N1: un disperso de 200 GiB)
HB_S = 1.0
MAX_REPLY = 16 << 20
INPROC = False         # solo las pruebas: la misma lógica en el propio proceso (para poder sustituir piezas)
# Revisión 0.1.2 (gatefix5): arx-gate no crea procesos (gate._forbid_processes y su filtro seccomp). Allí el trabajador
# es un HILO del gate con el mismo plazo y los mismos latidos (forbid_processes): quien pregunta nunca espera más que el
# plazo y el montaje que no contestó se marca, como con un proceso; como mucho MAX_STUCK hilos esperando a
# la vez (los hilos cuentan en el TasksMax de la unidad). El hilo no entra en ningún FUSE (fusefence.worker_thread) y
# las esperas de NFS, CIFS o 9p ceden a SIGKILL: el gate siempre puede salir.
NO_PROCESSES = False
MAX_STUCK = 2
_tl = threading.local()   # en modo hilo: lo que el hilo trabajador va diciendo (montaje, latido) a quien espera
_stuck: list = []
_BOOT = ("import sys; sys.path.insert(0, sys.argv[1]); from arx.modules import fsworker; fsworker._serve()")
_HDR = struct.Struct("!I")


# ── el trabajador ───────────────────────────────────────────────────────────────────────────────────────────────────
def _st(st) -> dict:
    return {"mode": st.st_mode, "uid": st.st_uid, "gid": st.st_gid, "dev": st.st_dev, "ino": st.st_ino,
            "size": st.st_size, "nlink": st.st_nlink, "mtime_ns": st.st_mtime_ns, "ctime_ns": st.st_ctime_ns,
            "blocks": getattr(st, "st_blocks", 0)}


def _real(path: str, follow: bool) -> str | None:
    from arx.modules import fusefence
    fd = fusefence.safe_open(path, getattr(os, "O_PATH", 0) or os.O_RDONLY, follow=follow)
    if fd is None:
        return None
    try:
        return os.readlink(f"/proc/self/fd/{fd}") if os.path.isdir("/proc/self/fd") else os.path.realpath(path)
    except OSError:
        return None
    finally:
        os.close(fd)


def _glob(pattern: str, limit: int) -> list[str]:
    """Lo que casa con un patrón de sudoers (`*`, `?`, `[…]` en cualquier tramo), tramo a tramo, cada carpeta leída por
    su descriptor de safe_open (nunca dentro de un FUSE que no es de fiar). Como glob: sin ocultos salvo que el patrón
    empiece por punto."""
    import fnmatch
    import re as _re
    from arx.modules import fusefence
    wild = _re.compile(r"[*?\[]")
    if not pattern.startswith("/"):
        return []
    found = ["/"]
    parts = [x for x in pattern.split("/") if x]
    for i, part in enumerate(parts):
        nxt = []
        for base in found:
            if not wild.search(part):
                nxt.append(os.path.join(base, part))
                continue
            fd = fusefence.safe_open(base, os.O_RDONLY | os.O_DIRECTORY)
            if fd is None:
                continue
            try:
                names = sorted(os.listdir(fd))
            except OSError:
                names = []
            finally:
                os.close(fd)
            nxt += [os.path.join(base, n) for n in names
                    if fnmatch.fnmatchcase(n, part) and (part.startswith(".") or not n.startswith("."))]
            if len(nxt) > limit * 4:
                break
        found = nxt[:limit * 4]
    return [p for p in found if fusefence.safe_stat(p, follow=False) is not None][:limit]


_IMPORTS = (".py", ".pyc", ".so")
_METADATA = (".dist-info", ".egg-info", ".egg", ".egg-link")
SOURCE_CAP = 4 << 20   # un fichero de Python más grande no se analiza: cuenta todo lo que haya junto a él


def _names(folder: str) -> list[str] | None:
    from arx.modules import fusefence
    fd = fusefence.safe_open(folder, os.O_RDONLY | os.O_DIRECTORY)
    try:
        return sorted(os.listdir(fd)) if fd is not None else None
    except OSError:
        return None
    finally:
        if fd is not None:
            os.close(fd)


def _module(path: str) -> tuple[list, bytes | None]:
    """([ruta, [dev, ino, tamaño, mtime, ctime], sha256], su código si es un .py): los dos, de lo mismo que se leyó."""
    import hashlib
    code = None
    if path.endswith(".py"):
        got, data = _do({"op": "read", "path": path, "limit": SOURCE_CAP + 1})
        if got and len(data) == got["st"]["size"] <= SOURCE_CAP:
            code = data
    st, digest = (got["st"], hashlib.sha256(code).hexdigest()) if code is not None else _digest(path)
    return [path, [st[k] for k in ("dev", "ino", "size", "mtime_ns", "ctime_ns")] if st else None, digest], code


def _package(folder: str, limit: int, seen: set) -> list[str] | None:
    """Los ficheros que se pueden importar de un paquete, con sus subpaquetes (también los que no tienen __init__); None si
    son demasiados. Lo que no se deja listar va con su propio nombre. `seen`: los directorios que no hay que repetir."""
    from arx.modules import fusefence
    out, todo = [], [folder]
    while todo:
        at = todo.pop()
        st = fusefence.safe_stat(at, follow=True)
        key = (st.st_dev, st.st_ino) if st else at
        if key in seen:
            continue
        seen.add(key)
        names = _names(at)
        if names is None:
            out.append(at)
            continue
        for name in names:
            path = os.path.join(at, name)
            if not name.split(".")[0].isidentifier() or name == "__pycache__":
                continue
            if not name.endswith(_IMPORTS) and "." in name:
                continue
            what = _what(path)
            if what == "dir" and "." not in name:
                todo.append(path)
            elif what == "?" or (what == "file" and name.endswith(_IMPORTS)):
                out.append(path)
            _beat()
        if len(out) > limit or len(todo) + len(seen) > limit:
            return None
    return out


def _modules(script: str, libs: list, limit: int) -> list | None:
    """Lo que un guion de Python carga de su propio directorio, que es donde Python busca primero (pyimports): lo que
    importa, él u otro de los que importa; lo que se llama como un módulo de `libs` (los directorios de su biblioteca
    estándar y de los paquetes instalados), lo importe quien lo importe; y todo, si no se sabe qué importa. Si carga puntos
    de entrada, también los metadatos que haya ahí. [[ruta, [dev, ino, tamaño, mtime, ctime], sha256]…] (sin firma ni
    resumen, lo que no se deja leer); None si no se pudo mirar o si son más de `limit`."""
    from arx.modules import fusefence, pyimports
    real = _real(script, True)
    folder = os.path.dirname(real or "")
    names = _names(folder) if real else None
    if names is None:
        return None
    units: dict[str, list[str]] = {}       # el nombre con el que se importa → lo que hay con él
    for name in names:
        stem, path = name.split(".")[0], os.path.join(folder, name)
        if stem.isidentifier() and name != "__pycache__" and path != real and (name.endswith(_IMPORTS) or "." not in name):
            units.setdefault(stem, []).append(path)

    def which(path: str) -> tuple | None:
        st = fusefence.safe_stat(path, follow=True)
        return (st.st_dev, st.st_ino) if st else None
    top = {which(folder)}
    shelves = [d for pat in libs for d in (_glob(pat, 64) if "*" in pat else [pat]) if which(d)]
    known = {n.split(".")[0] for d in shelves if which(d) not in top for n in _names(d) or ()
             if n.endswith(_IMPORTS) or "." not in n}

    def files(stem: str) -> list[str] | None:
        """Los ficheros de ese nombre. Un directorio sin __init__ solo se carga si ninguna biblioteca se llama así."""
        got = []
        for path in units[stem]:
            _beat()
            what = _what(path)
            if what == "?" or (what == "file" and path.endswith(_IMPORTS)):
                got.append(path)
            elif what == "dir" and not path.endswith(_IMPORTS):
                inside = [n for n in _names(path) or () if n.endswith(_IMPORTS)]
                if any(n.startswith("__init__.") for n in inside) or (stem not in known and (inside or stem in asked)):
                    more = _package(path, limit, set(top))
                    if more is None:
                        return None
                    got += more
        return got
    # sin encontrar su biblioteca no se sabe qué nombres se tapan: cuenta todo
    out, taken, asked, every, entry = [], set(), set(), not shelves, False
    learn: list = [_code(real)]            # código por analizar; None, el que no se puede leer
    while True:
        for code in learn:
            got = pyimports.wanted(code) if code is not None else None
            every, entry = every or got is None or got.dynamic, entry or bool(got and got.entry)
            asked |= got.names if got else set()
        learn = []
        if entry and not every:            # los metadatos de aquí dicen qué cargar: con ellos no se sabe qué importa
            for path in [os.path.join(folder, n) for n in names if n.endswith(_METADATA)]:
                every, inside = True, None if path.endswith(".egg") or _what(path) != "dir" else _names(path)
                out += [_module(p)[0] for p in ([path] if inside is None else
                                                [os.path.join(path, n) for n in inside if n == "entry_points.txt"])]
        new = sorted((set(units) if every else set(units) & (known | asked)) - taken)
        if not new:
            return sorted(out, key=lambda m: m[0])
        for stem in new:
            taken.add(stem)
            got = files(stem)
            if got is None or len(out) + len(got) > limit:
                return None
            for path in got:
                mod, code = _module(path)
                out.append(mod)
                if not (path.endswith(".pyc") and path[:-1] in got):      # el .pyc junto a su .py no se usa
                    learn.append(code)
                _beat()


def _code(path: str) -> bytes | None:
    got, data = _do({"op": "read", "path": path, "limit": SOURCE_CAP + 1})
    return data if got and len(data) <= SOURCE_CAP else None


def _what(path: str) -> str | None:
    """"dir", "file", None si no hay nada (tampoco al final de un enlace) o "?" si no se deja mirar."""
    import stat as _stat
    from arx.modules import fusefence
    st = fusefence.safe_stat(path, follow=True)
    if st is None:
        return None if fusefence.last_why() == "missing" else "?"
    return "dir" if _stat.S_ISDIR(st.st_mode) else "file"


def _digest(path: str) -> tuple[dict | None, str | None]:
    """(stat, sha256) de un fichero normal; el resumen, None si pasa de HASH_CAP."""
    got, _data = _do({"op": "hash", "path": path})
    return (got["st"], got.get("hex")) if got else (None, None)


_hb = {"out": None, "t": 0.0}


def _beat() -> None:
    """Un latido hacia Arx (como mucho uno por HB_S): sigue trabajando, no está colgado."""
    box = getattr(_tl, "box", None)
    if box is not None:   # modo hilo (el gate): el latido es la hora, que mira quien espera
        box["beat"] = time.monotonic()
        return
    out = _hb["out"]
    now = time.monotonic()
    if out is not None and now - _hb["t"] >= HB_S:
        _hb["t"] = now
        out.write(b"H \n")
        out.flush()


def _do(req: dict) -> tuple[dict | None, bytes]:
    import hashlib
    import stat as _stat
    from arx.modules import fusefence
    fusefence.adopt_hung(req.get("hung"))
    op, path = req.get("op"), req.get("path")
    follow = bool(req.get("follow", True))
    if op == "stat":
        st = fusefence.safe_stat(path, follow=follow)
        return (_st(st) if st else None), b""
    if op == "realpath":   # la ruta real de lo que hay ahí, por su descriptor O_PATH (sin `realpath`, que hace lstat)
        real = _real(path, follow)
        return ({"path": real} if real else None), b""
    if op == "chain":
        # «¿lo puede reescribir otro?»: el fichero y todos los directorios por encima, por el texto de la ruta (un
        # enlace en el camino se puede cambiar desde su directorio) Y por la ruta real (donde está de verdad)
        out, seen = [], set()
        real = _real(path, True)
        for start in (path, real):
            cur = start
            while cur and cur not in seen:
                seen.add(cur)
                st = fusefence.safe_stat(cur, follow=True)
                out.append([cur, _st(st) if st else None, None if st else fusefence.last_why()])
                if cur == "/":
                    break
                cur = os.path.dirname(cur) or "/"
        return {"chain": out}, b""
    if op == "glob":
        return {"hits": _glob(path, int(req.get("limit") or 256))}, b""
    if op == "modules":
        return {"modules": _modules(path, list(req.get("libs") or ()), int(req.get("limit") or 256))}, b""
    if op == "fqdn":
        import socket
        return {"fqdn": socket.getfqdn(path or "")}, b""
    if op == "resolve":   # revisión L4: la resolución de nombres de netguard (la getaddrinfo de verdad, aquí)
        import socket
        gai = getattr(socket, "_arx_orig_getaddrinfo", socket.getaddrinfo)
        try:
            res = gai(path, req.get("port"), int(req.get("family") or 0), int(req.get("type") or 0),
                      int(req.get("proto") or 0), int(req.get("flags") or 0))
        except socket.gaierror as e:
            return {"gaierror": [e.errno, str(e)]}, b""
        return {"addrs": [[int(f), int(t), int(p), c, list(sa)] for f, t, p, c, sa in res]}, b""
    fd = fusefence.safe_open(path, os.O_RDONLY, follow=follow)
    if fd is None:
        return None, b""
    try:
        st = os.fstat(fd)
        if not _stat.S_ISREG(st.st_mode):
            return None, b""
        limit = int(req.get("limit") or 0)
        if op == "read":
            return {"st": _st(st)}, os.read(fd, max(0, min(limit, MAX_REPLY)))
        if op == "hash":
            limit = min(limit or HASH_CAP, HASH_CAP)
            if st.st_size > limit:
                return {"st": _st(st), "too_big": True}, b""
            h = hashlib.new(req.get("algo") or "sha256")
            total = 0
            while chunk := os.read(fd, 1 << 20):
                total += len(chunk)
                if total > limit:
                    return {"st": _st(st), "too_big": True}, b""
                h.update(chunk)
                _beat()
            return {"st": _st(st), "hex": h.hexdigest(), "size": total}, b""
        if op == "sample":
            # la cabeza y la cola (con lseek: un disperso de 200 GiB no se recorre); el sha256 entero solo hasta
            # HASH_CAP (un malware conocido no pesa más; lo que pase queda «parcial» y sin huella)
            head_n, tail_n = int(req.get("head") or 0), int(req.get("tail") or 0)
            head = os.read(fd, head_n)
            size = st.st_size
            whole = size <= HASH_CAP
            h = hashlib.sha256(head) if whole else None
            tail, total = b"", len(head)
            if whole:
                while chunk := os.read(fd, 1 << 20):
                    h.update(chunk)
                    total += len(chunk)
                    tail = (tail + chunk)[-tail_n:] if tail_n else b""
                    _beat()
            elif tail_n and size > len(head):
                os.lseek(fd, max(len(head), size - tail_n), os.SEEK_SET)
                tail = os.read(fd, tail_n)
                total = size
            return {"st": _st(st), "sha256": h.hexdigest() if h else None, "size": total if whole else size,
                    "head": len(head), "tail": len(tail)}, head + tail
        return None, b""
    finally:
        os.close(fd)


def _serve() -> None:
    """El bucle del trabajador: una petición JSON por línea en stdin; por stdout, «A <ruta>» antes de tocarla y
    «M <montaje>» antes de cada llamada que puede esperar a un montaje (para saber, por su mnt_id, cuál no contestó si
    no vuelve) y la respuesta: «R», cabecera de 4 bytes con el largo del JSON, el JSON y los datos."""
    from arx.modules import fusefence
    out = sys.stdout.buffer
    last = {"id": None}

    def step(m):
        if m and m.get("id") != last["id"]:
            last["id"] = m.get("id")
            out.write(b"M " + json.dumps({k: m.get(k) for k in ("id", "dev", "point", "fstype", "source")}).encode()
                      + b"\n")
            out.flush()

    fusefence._on_step = step
    _hb["out"] = out
    for line in sys.stdin.buffer:
        try:
            req = json.loads(line)
            last["id"] = None
            out.write(b"A " + os.fsencode(str(req.get("path")))[:4096].replace(b"\n", b" ") + b"\n")
            out.flush()
            meta, data = _do(req)
        except Exception as e:  # noqa: BLE001 - una petición mala no tumba al trabajador
            meta, data = {"error": type(e).__name__}, b""
        body = json.dumps({"meta": meta, "len": len(data)}).encode()
        out.write(b"R " + _HDR.pack(len(body)) + body + data)
        out.flush()


# ── el lado de Arx ───────────────────────────────────────────────────────────────────────────────────────────────────
# Varios trabajadores (MAX_WORKERS): uno que espera a un montaje que no contesta no hace esperar a los demás hilos.
MAX_WORKERS = 4
_idle: list = []
_slots = threading.BoundedSemaphore(MAX_WORKERS)
# revisión L4 ronda 3: los nombres, con sus propios trabajadores: una caída de DNS no deja sin E/S de ficheros al análisis
_dns_slots = threading.BoundedSemaphore(MAX_WORKERS)


def _close_idle() -> None:
    """Al salir, los trabajadores en reposo se cierran (y sus tuberías)."""
    while _idle:
        p = _idle.pop()
        for act in (p.stdin.close, p.kill, p.wait, p.stdout.close):
            try:
                act()
            except (OSError, ValueError):
                pass


import atexit  # noqa: E402

atexit.register(_close_idle)


def _spawn():
    import arx
    root = os.path.dirname(os.path.dirname(os.path.abspath(arx.__file__)))
    # ARX_STATE_DIR: el trabajador reconoce los ficheros que el núcleo guarda para el gate en el mismo estado (B111b)
    env = {k: v for k, v in os.environ.items() if k in ("ARX_LANG", "PATH", "ARX_STATE_DIR")}
    return subprocess.Popen([sys.executable, "-I", "-S", "-c", _BOOT, root], stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env, cwd="/", bufsize=0)


def _discard(p, at: str | None, mount: dict | None = None) -> None:
    """El trabajador no contestó: se mata y se tira (si ni SIGKILL lo saca, se abandona: es otro proceso, no un hilo de
    Arx). El montaje en el que entró (el que dijo él por su mnt_id; si no llegó a decirlo, el del texto de la ruta, sin
    tocar el sistema de ficheros) se marca y se dice en el acto."""
    for act in (lambda: p.send_signal(signal.SIGKILL), p.stdin.close, p.stdout.close):
        try:
            act()
        except (OSError, ValueError):
            pass
    _fence(at, mount)


def _fence(at: str | None, mount: dict | None) -> None:
    """El montaje que dejó sin respuesta a un trabajador (proceso o hilo) se marca y se dice."""
    if (not at and not mount) or (at and not at.startswith("/") and not mount):
        return   # un nombre de máquina (resolve), no una ruta: no hay montaje que dejar fuera
    try:
        from arx.modules import fusefence
        m = (fusefence.mount_by_id(mount.get("id")) or mount) if mount else fusefence.mount_for(at)
        # revisión L4 ronda 2 (N1): un sistema de ficheros local nunca queda fuera (solo FUSE o red)
        if m is not None and m.get("point") not in ("/", None) and fusefence.markable(m):
            fusefence.note_hung(m["point"], dev=m.get("dev"))
            _note(at or m["point"], m)
    except Exception:  # noqa: BLE001
        pass


def _note(at: str, m: dict) -> None:
    """Se dice en el diario en el acto (no depende del barrido) y lo recoge hangguard para el registro."""
    try:
        from arx.modules import hangguard
        hangguard.note_worker_hang(at, m)
    except Exception:  # noqa: BLE001
        pass


def _read_exact(fd: int, n: int, deadline: float) -> bytes | None:
    buf = b""
    while len(buf) < n:
        left = deadline - time.monotonic()
        if left <= 0 or not select.select([fd], [], [], left)[0]:
            return None
        chunk = os.read(fd, n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf


def _line(fd: int, deadline: float) -> bytes | None:
    line = b""
    while not line.endswith(b"\n"):
        c = _read_exact(fd, 1, deadline)
        if c is None or len(line) > 8192:
            return None
        line += c
    return line[:-1]


def _exchange(p, req: dict, deadline: float, step_s: float = DEADLINE_S):
    """(meta, datos), ("hung", ruta, montaje) si dejó de dar señales, o ("slow", None, None) si las da pero no acaba
    en MAX_TOTAL_S (lento: se tira sin marcar nada)."""
    at, mount = None, None
    hard = time.monotonic() + max(MAX_TOTAL_S, step_s)
    p.stdin.write(json.dumps(req).encode() + b"\n")
    fd = p.stdout.fileno()
    while True:
        tag = _read_exact(fd, 2, deadline)
        if tag in (b"A ", b"M ", b"H "):
            line = _line(fd, deadline)
            if line is None:
                return ("hung", at, mount)
            if tag == b"A ":
                at = os.fsdecode(line)
            elif tag == b"M ":
                mount = json.loads(line)
            else:   # un latido: trabaja; el plazo se renueva, hasta el total
                deadline = min(hard, time.monotonic() + step_s)
                if time.monotonic() >= hard:
                    return ("slow", None, None)
            continue
        if tag != b"R ":
            return ("hung", at, mount)
        hdr = _read_exact(fd, 4, deadline)
        body = _read_exact(fd, _HDR.unpack(hdr)[0], deadline) if hdr else None
        if body is None:
            return ("hung", at, mount)
        head = json.loads(body)
        n = int(head.get("len") or 0)
        if n > MAX_REPLY:
            return ("hung", None, None)
        data = _read_exact(fd, n, deadline) if n else b""
        if data is None:
            return ("hung", at, mount)
        return head.get("meta"), data


def forbid_processes() -> None:
    """El gate (gatefix5): desde aquí, el trabajador es un hilo con plazo (ver NO_PROCESSES)."""
    global NO_PROCESSES
    NO_PROCESSES = True


def _thread_step(m) -> None:
    """En un hilo trabajador: el montaje en el que va a entrar (si no vuelve, ese es el que no contesta)."""
    box = getattr(_tl, "box", None)
    if box is not None and m:
        box["mount"] = {k: m.get(k) for k in ("id", "dev", "point", "fstype", "source")}


def _call_thread(req: dict, deadline_s: float) -> tuple[dict | None, bytes] | None:
    """`call` en un hilo del propio proceso (el gate): mismo plazo, mismos latidos, el montaje que no contestó fuera."""
    _stuck[:] = [t for t in _stuck if t.is_alive()]
    if len(_stuck) >= MAX_STUCK:
        return None   # ya hay MAX_STUCK hilos esperando a montajes que no contestan
    dns = req.get("op") in ("resolve", "fqdn")
    box = {"beat": time.monotonic(), "mount": None, "out": None, "done": threading.Event()}

    def work():
        from arx.modules import fusefence
        _tl.box = box
        fusefence.worker_thread(on_step=_thread_step)
        try:
            box["out"] = _do(req)
        except Exception as e:  # noqa: BLE001 - una petición mala no tumba al gate
            box["out"] = ({"error": type(e).__name__}, b"")
        finally:
            box["done"].set()

    t = threading.Thread(target=work, name="arx-fsworker", daemon=True)
    try:
        t.start()
    except RuntimeError:   # sin hilos (TasksMax): no se sabe
        return None
    hard = time.monotonic() + max(MAX_TOTAL_S, deadline_s)
    while True:
        now = time.monotonic()
        wait = min(hard, box["beat"] + deadline_s) - now
        if box["done"].wait(max(0.0, min(wait, HB_S))):
            return box["out"]
        now = time.monotonic()
        if now >= hard:   # da señales pero no acaba: lento, se deja sin marcar nada
            _stuck.append(t)
            return None
        if now - box["beat"] >= deadline_s:   # ni una señal en el plazo: colgado
            _stuck.append(t)
            if not dns:
                _fence(req.get("path") if isinstance(req.get("path"), str) else None, box["mount"])
            return None


def call(req: dict, deadline_s: float = DEADLINE_S, anyos: bool = False) -> tuple[dict | None, bytes] | None:
    """La respuesta del trabajador (meta, datos), o None si no contestó a tiempo o no se pudo (entonces «no se sabe»).
    `anyos`: también fuera de Linux en otro proceso (la resolución de nombres se cuelga en cualquier sistema)."""
    if INPROC or (not anyos and not sys.platform.startswith("linux") and os.environ.get("ARX_FSWORKER") != "1"):
        meta, data = _do(req)   # fuera de Linux no hay FUSE de usuarios que esperar: en el propio proceso
        return meta, data
    deadline = time.monotonic() + deadline_s
    path = req.get("path")
    if req.get("op") not in ("resolve", "fqdn"):
        from arx.modules import fusefence
        if isinstance(path, str) and path.startswith("/") and fusefence.risky(path) is not None:
            return None   # revisión L4 ronda 2 (N7): a un montaje que no se lee no se manda a nadie
        if not NO_PROCESSES:
            req = {**req, "hung": fusefence.hung_list()}   # y el trabajador sabe cuáles son (es otro proceso)
    slots = _dns_slots if req.get("op") in ("resolve", "fqdn") else _slots   # ronda 3: la DNS, con sus propios
    if not slots.acquire(timeout=deadline_s):
        return None
    if NO_PROCESSES:
        try:
            return _call_thread(req, deadline_s)
        finally:
            slots.release()
    try:
        p = None
        while _idle:
            cand = _idle.pop()
            if cand.poll() is None:
                p = cand
                break
        if p is None:
            try:
                p = _spawn()
            except OSError:
                return None
        try:
            got = _exchange(p, req, deadline, deadline_s)
        except (OSError, ValueError, struct.error):
            got = ("hung", None, None)
        if len(got) == 3:
            _discard(p, got[1], got[2])
            return None
        _idle.append(p)
        return got
    finally:
        slots.release()


def realpath(path: str, follow: bool = True) -> str | None:
    got = call({"op": "realpath", "path": path, "follow": follow})
    return (got[0] or {}).get("path") if got and got[0] else None


def stat(path: str, follow: bool = True) -> dict | None:
    got = call({"op": "stat", "path": path, "follow": follow})
    return got[0] if got else None


def chain(path: str) -> list | None:
    got = call({"op": "chain", "path": path})
    return (got[0] or {}).get("chain") if got and got[0] else None


def file_hash(path: str, algo: str = "sha256", limit: int = 0, follow: bool = True) -> dict | None:
    got = call({"op": "hash", "path": path, "algo": algo, "limit": limit, "follow": follow})
    return got[0] if got else None


def sample(path: str, head: int, tail: int) -> tuple[dict, bytes] | None:
    got = call({"op": "sample", "path": path, "head": head, "tail": tail, "follow": True}, deadline_s=DEADLINE_S * 3)
    return got if got and got[0] else None


def read(path: str, limit: int, follow: bool = True) -> tuple[dict, bytes] | None:
    got = call({"op": "read", "path": path, "limit": limit, "follow": follow})
    return got if got and got[0] else None


def glob(pattern: str, limit: int = 256) -> list[str] | None:
    """Las rutas que casan con el patrón (hasta `limit`), o None si no se pudo mirar a tiempo."""
    got = call({"op": "glob", "path": pattern, "limit": limit})
    return (got[0] or {}).get("hits") if got and got[0] else None


def modules(script: str, libs: list[str], limit: int = 256) -> list | None:
    """Los módulos que ese guion de Python carga de su directorio (ver _modules), o None si no se sabe."""
    got = call({"op": "modules", "path": script, "libs": libs, "limit": limit})
    return (got[0] or {}).get("modules") if got and got[0] else None
