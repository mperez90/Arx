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
análisis estático), `read` (hasta N bytes), `modules` (lo que Python puede cargar del directorio de un guion: compila
fuentes que puede haber escrito cualquiera, así que va con tope de memoria, en un proceso que no hace nada más, y nunca en
un hilo del gate), `tree` (lo que Python puede cargar de un directorio suyo, con la firma de cada fichero) y `kept` (si cada
bytecode guardado es el de su fuente; como `modules`, con tope y aparte).
"""
from __future__ import annotations

import itertools
import json
import os
import re
import signal
import struct
import subprocess
import sys
import threading
import time

from arx import fdwait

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


def _glob(pattern: str, limit: int) -> tuple[list[str], bool]:
    """Lo que casa con un patrón de sudoers (`*`, `?`, `[…]` en cualquier tramo), tramo a tramo, cada carpeta leída por
    su descriptor de safe_open (nunca dentro de un FUSE que no es de fiar). Como glob: sin ocultos salvo que el patrón
    empiece por punto. (las rutas, si quedó algo por mirar o por contar por ser demasiado)."""
    import fnmatch
    import re as _re
    from arx.modules import fusefence
    wild = _re.compile(r"[*?\[]")
    if not pattern.startswith("/"):
        return [], False
    found, cut = ["/"], False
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
                cut = True
                break
        found = nxt[:limit * 4]
    out = [p for p in found if fusefence.safe_stat(p, follow=False) is not None or fusefence.last_why() == "link"]
    return out[:limit], cut or len(out) > limit


_IMPORTS = (".py", ".pyc", ".so")
_METADATA = (".dist-info", ".egg-info")
_NODE = (".js", ".mjs", ".cjs", ".node", ".ts", ".mts", ".cts")   # y package.json, que dice cuál de ellos se carga
_SITES = ("site-packages", "dist-packages")
MARK = 20                # lo que ocupa la marca de un fichero (_tree)
SOURCE_CAP = 256 << 10   # un fichero de Python más grande no se compila (cuesta memoria): cuenta el bytecode que haya de él
CACHE_CAP = 2 << 20      # y el bytecode más grande no se lee: cuenta el resumen del fichero
UNKNOWN = "?"            # delante del resumen de un bytecode que no se sabe leer: ni es el de su fuente ni deja de serlo
WALK_S = 10.0            # lo más que se tarda en mirar lo que hay junto a un guion
NAMES_CAP = 50_000       # los nombres que se miran, entre todos los directorios, para saber qué puede cargar un guion
MEMORY_CAP = 96 << 20    # lo que ese trabajador puede pedir de más (un módulo de verdad de 256 KB pide menos de 40)
KEPT_SOURCE = 768 << 10  # lo mismo, de lo que hay instalado (_kept): ahí hay fuentes de verdad más grandes
KEPT_CACHE = 4 << 20
KEPT_MEMORY = 160 << 20
_CAPS = {"modules": MEMORY_CAP, "kept": KEPT_MEMORY}     # cada petición de estas, en un proceso nuevo y con su tope


def _bounded(extra: int) -> None:
    """Desde aquí este proceso no puede tener más de `extra` bytes por encima de los que ya tiene: lo que no quepa es un
    MemoryError suyo, y el bytecode que no se pudo comparar cuenta por lo que lleva."""
    if sys.platform.startswith("linux"):
        import resource
        _got, pages = _do({"op": "read", "path": "/proc/self/statm", "limit": 256})
        top = int(pages.split()[0]) * resource.getpagesize() + extra
        resource.setrlimit(resource.RLIMIT_AS, (top, top))


def _names(folder: str) -> list[str] | None:
    """Los nombres de un directorio (hasta NAMES_CAP + 1); None si no se deja listar."""
    from arx.modules import fusefence
    fd = fusefence.safe_open(folder, os.O_RDONLY | os.O_DIRECTORY)
    try:
        if fd is None:
            return None
        with os.scandir(fd) as every:
            return sorted(e.name for e in itertools.islice(every, NAMES_CAP + 1))
    except OSError:
        return None
    finally:
        if fd is not None:
            os.close(fd)


def _module(path: str) -> list:
    """[ruta, [dev, ino, tamaño, mtime, ctime], sha256]: sin firma ni resumen, lo que no se deja leer."""
    st, digest = _digest(path)
    return [path, [st[k] for k in ("dev", "ino", "size", "mtime_ns", "ctime_ns")] if st else None, digest]


def _caches(folder: str, names: list[str], until: float, since: float = 0.0) -> list | None:
    """El bytecode guardado (`folder`/__pycache__) de las fuentes de ese directorio que no es el que sale de compilarlas,
    como lo de _module: Python lo carga en su lugar. Su resumen es el de lo que lleva (pycache.digest), sin la fecha de la
    fuente; el de un Python que no se conoce, el del fichero, con UNKNOWN delante. El que sí lo es no cuenta: Python lo
    escribe solo; con `since`, si ya estaba así en ese momento. None si se hace tarde (`until`) o hay demasiado."""
    from arx.modules import pycache
    out, at, sources = [], os.path.join(folder, "__pycache__"), {n for n in names if n.endswith(".py")}
    inside = _names(at)
    if inside is None:
        return [] if _what(at) in (None, "file") else [[at, None, None]]
    if len(inside) > NAMES_CAP:
        return None
    for name in inside:
        source = name.split(".")[0] + ".py"
        if not name.endswith(".pyc") or source not in sources:
            continue                       # sin su fuente al lado Python no lo mira
        if time.monotonic() > until:
            return None
        path = os.path.join(at, name)
        got, data = _do({"op": "read", "path": path, "limit": CACHE_CAP})   # cortado o sin leer, no se entiende
        src, code = _do({"op": "read", "path": os.path.join(folder, source), "limit": SOURCE_CAP + 1})
        _beat()
        mark = pycache.digest(data)
        _beat()
        if mark and src and len(code) <= SOURCE_CAP and not (since and got["st"]["ctime_ns"] / 1e9 > since) and \
                pycache.compiled_from(code, data, name, mark) is True:
            continue
        mine = _module(path)               # se firma después de leerlo: uno que cambie entre medias no se reconoce
        mine[2] = mine[2] and (mark or (mine[2] if pycache.known(data) else UNKNOWN + mine[2]))
        out.append(mine)
    return out


def _modules(script: str, limit: int, seconds: float = WALK_S, since: float = 0.0) -> list | bool | None:
    """Lo que Python puede cargar del directorio de un guion, que es donde busca primero, lo pida el guion, otro módulo o una
    biblioteca: los ficheros que se importan, los de los directorios con nombre de módulo (tengan __init__ o no), los
    metadatos de paquetes (dicen qué cargar) y el bytecode de todos ellos que no salga de su fuente (_caches).
    [[ruta, [dev, ino, tamaño, mtime, ctime], sha256]…] (sin firma ni resumen, lo que no se deja leer); None si no se pudo
    mirar; False si es más de `limit`, o hay que mirar demasiado (o más de `seconds`) para saberlo."""
    from arx.modules import fusefence
    real = _real(script, True)
    if real is None:
        return None
    top = os.path.dirname(real)
    out, todo, seen, looked, until = [], [top], set(), 0, time.monotonic() + min(seconds, WALK_S)
    while todo:
        at = todo.pop()
        st = fusefence.safe_stat(at, follow=True)
        key = (st.st_dev, st.st_ino) if st else at
        if key in seen:
            continue
        seen.add(key)
        names = _names(at)
        if names is None:
            if at == top:
                return None
            out.append([at, None, None])
            continue
        looked += len(names)
        if looked > NAMES_CAP:
            return False
        root = at == top or at.endswith(".egg")
        for name in names:
            path = os.path.join(at, name)
            if name == "__pycache__":
                kept = _caches(at, names, until, since)
                if kept is None:
                    return False
                out += kept
            elif root and (name.endswith(_METADATA) or name == "EGG-INFO"):
                inside = _names(path)
                if inside and len(inside) > NAMES_CAP:
                    return False
                if inside is None:
                    out.append(_module(path))         # un fichero, o no se deja listar
                elif "entry_points.txt" in inside:
                    out.append(_module(os.path.join(path, "entry_points.txt")))
            elif root and name.endswith((".egg", ".egg-link")):
                if name.endswith("-link"):
                    out.append([path, None, None])    # lo que se carga está en otro directorio
                elif _what(path) == "dir":
                    todo.append(path)
                else:
                    out.append(_module(path))
            elif name.split(".")[0].isidentifier() and path != real and (name.endswith(_IMPORTS) or "." not in name):
                what = _what(path)
                if what == "dir" and "." not in name:
                    todo.append(path)
                elif what == "?" or (what == "file" and name.endswith(_IMPORTS)):
                    out.append(_module(path))
            if len(out) > limit or time.monotonic() > until:
                return False
            _beat()
    return sorted(out, key=lambda m: m[0])


def _node_modules(script: str, homes: list[str], limit: int, seconds: float = WALK_S, each=_module) -> list | bool | None:
    """Lo que Node puede cargar por un guion, como _modules: los ficheros con código y los package.json de su directorio, de
    cada `node_modules` de ahí hacia arriba y de `homes` (los de la cuenta), con todo lo que cuelgue de ellos. `each`: lo que
    se apunta de cada uno."""
    from arx.modules import fusefence
    real = _real(script, True)
    if real is None:
        return None
    top = at = os.path.dirname(real)
    todo, out, seen, looked, until = list(homes), [], set(), 0, time.monotonic() + min(seconds, WALK_S)
    while at != (up := os.path.dirname(at)):
        at = up
        todo.append(os.path.join(at, "node_modules"))
    may_miss = set(todo)
    todo.append(top)
    while todo:
        at = todo.pop()
        st = fusefence.safe_stat(at, follow=True)
        if st is None and at in may_miss and fusefence.last_why() == "missing":
            continue
        key = (st.st_dev, st.st_ino) if st else at
        if key in seen:
            continue
        seen.add(key)
        names = _names(at)
        if names is None:
            if at == top:
                return None
            out.append([at, None, None])
            continue
        looked += len(names)
        if looked > NAMES_CAP:
            return False
        for name in names:
            path = os.path.join(at, name)
            what = _what(path) if path != real else None
            if what == "dir":
                todo.append(path)
            elif what and (name.endswith(_NODE) or name == "package.json"):
                out.append(each(path))
            if len(out) > limit or time.monotonic() > until:
                return False
            _beat()
    return sorted(out, key=lambda m: m[0])


def _photo(script: str, lang: str, homes: list[str], limit: int) -> str | bool | None:
    """Cómo está ahora lo que ese guion puede cargar, en un resumen: la ruta y la firma de cada fichero, sin leer ninguno.
    Sin el bytecode guardado, que Python escribe cuando le parece. False si es demasiado; None si no se pudo mirar."""
    import hashlib
    from arx.modules import fusefence

    def sign(path):
        st = fusefence.safe_stat(path, follow=True)
        return [path, [st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns] if st else None]
    real = _real(script, True)
    got = None if real is None else _node_modules(real, homes, limit, each=sign) if lang == "node" else \
        _tree(os.path.dirname(real), None, limit, caches=False)
    return got if got is None or got is False else \
        hashlib.sha256(repr(sorted(got.items()) if isinstance(got, dict) else got).encode("utf-8", "surrogateescape")).hexdigest()[:32]


def _tree(top: str, only: str | None, limit: int, caches: bool = True) -> dict | bool | None:
    """Lo que Python puede cargar de un directorio de los suyos (o de un zip que esté en su sitio), por entradas: lo que
    cuelga de cada nombre de arriba. {nombre: marcas}, una por fichero (MARK letras: la ruta y su firma), en orden y seguidas.
    Con `only`, los ficheros de esa entrada: [[ruta, a dónde lleva, [dev, ino, tamaño, mtime, ctime], marca]…] (sin firma, el
    directorio que no se deja listar). {} si no está; False si hay más de `limit`; None si no se dejó mirar. Sin `caches`, el
    bytecode de __pycache__ no se mira."""
    import hashlib
    import stat as _stat
    from arx.modules import fusefence

    def sign(st):
        return [st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns]

    def add(entry, path, sig, real=None):
        rel = repr((path[len(top):], sig)).encode("utf-8", "surrogateescape")
        mark = hashlib.blake2b(rel, digest_size=MARK // 2).hexdigest()
        out.setdefault(entry, []).append([path, real or path, sig, mark] if only else mark)
        total[0] += 1

    out, total, first = {}, [0], fusefence.safe_stat(top, follow=True)
    if first is None:
        return {} if fusefence.last_why() == "missing" else None
    if _stat.S_ISREG(first.st_mode):
        add(os.path.basename(top), top, sign(first), _real(top, True))
    todo, seen, names = [(top, "")] if _stat.S_ISDIR(first.st_mode) else [], set(), 0
    while todo:
        at, entry = todo.pop()
        fd = fusefence.safe_open(at, os.O_RDONLY | os.O_DIRECTORY)
        try:
            if fd is None:
                raise OSError("no se abre")
            st = os.fstat(fd)
            if (st.st_dev, st.st_ino) in seen:
                continue
            seen.add((st.st_dev, st.st_ino))
            with os.scandir(fd) as every:
                for e in every:
                    name, path, mine = e.name, os.path.join(at, e.name), entry or e.name
                    names += 1
                    if names > limit * 4 or total[0] > limit:
                        return False
                    if only and mine != only or not entry and name in _SITES:
                        continue
                    link, plain = e.is_symlink(), name.split(".")[0].isidentifier()
                    if name.endswith(_IMPORTS) and (plain or at.endswith(".libs")):
                        st = fusefence.safe_stat(path, follow=True) if link else e.stat(follow_symlinks=False)
                        if st is not None and _stat.S_ISREG(st.st_mode):
                            own = sign(e.stat(follow_symlinks=False)) if link else []
                            add(mine, path, sign(st) + own, _real(path, True) if link and only else None)
                    elif name == "__pycache__" and not caches:
                        continue
                    elif name == "__pycache__" or "." not in name and plain or not entry and name.endswith(".libs"):
                        if e.is_dir(follow_symlinks=False) or link and _what(path) == "dir":
                            todo.append((path, mine))
        except OSError:
            if not entry:
                return None
            add(entry, at, None)
        finally:
            if fd is not None:
                os.close(fd)
        _beat()
    if total[0] > limit:
        return False
    return out if only else {name: "".join(sorted(marks)) for name, marks in out.items()}


def _kept(pairs: list, seconds: float) -> list:
    """De cada [bytecode, su fuente]: [si es lo que sale de compilarla (None, no se sabe), la firma de lo que se leyó]. Los
    que no dio tiempo, no están."""
    from arx.modules import pycache
    out, until = [], time.monotonic() + seconds
    for cache, source in pairs:
        if out and time.monotonic() > until:
            break
        got, data = _do({"op": "read", "path": cache, "limit": KEPT_CACHE + 1})
        src, code = _do({"op": "read", "path": source, "limit": KEPT_SOURCE + 1})
        _beat()
        is_it = pycache.compiled_from(code, data, os.path.basename(cache)) if got and src and \
            len(data) <= KEPT_CACHE and len(code) <= KEPT_SOURCE else None
        st = got["st"] if got else None
        out.append([is_it, [st[k] for k in ("dev", "ino", "size", "mtime_ns", "ctime_ns")] if st else None])
        _beat()
    return out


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
    fusefence.adopt_closed(req.get("closed"))
    op, path = req.get("op"), req.get("path")
    follow = bool(req.get("follow", True))
    if op == "stat":
        st = fusefence.safe_stat(path, follow=follow)
        return (_st(st) if st else None), b""
    if op == "handle":
        from arx.modules import sameinode
        return {"handle": sameinode.handle(path) if fusefence.safe_stat(path, follow=False) else None}, b""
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
        hits, cut = _glob(path, int(req.get("limit") or 256))
        return {"hits": hits, "cut": cut}, b""
    if op == "modules" and req.get("lang") == "node":
        return {"modules": _node_modules(path, [str(h) for h in req.get("homes") or []], int(req.get("limit") or 256),
                                         float(req.get("seconds") or 0.0))}, b""
    if op == "modules":
        return {"modules": _modules(path, int(req.get("limit") or 256), float(req.get("seconds") or 0.0),
                                    float(req.get("since") or 0.0))}, b""
    if op == "photo":
        return {"photo": _photo(path, str(req.get("lang")), [str(h) for h in req.get("homes") or []],
                                int(req.get("limit") or 256))}, b""
    if op == "tree":
        return {"tree": _tree(path, req.get("only"), int(req.get("limit") or 0))}, b""
    if op == "kept":
        return {"kept": _kept(req.get("pairs") or [], float(req.get("seconds") or 0.0))}, b""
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
            if req.get("op") in _CAPS:
                _bounded(_CAPS[req["op"]])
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


def _kill(p) -> None:
    for act in (lambda: p.send_signal(signal.SIGKILL), p.stdin.close, p.stdout.close):
        try:
            act()
        except (OSError, ValueError):
            pass


def _discard(p, at: str | None, mount: dict | None = None) -> None:
    """El trabajador no contestó: se mata y se tira (si ni SIGKILL lo saca, se abandona: es otro proceso, no un hilo de
    Arx). El montaje en el que entró (el que dijo él por su mnt_id; si no llegó a decirlo, el del texto de la ruta, sin
    tocar el sistema de ficheros) se marca y se dice en el acto."""
    _kill(p)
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


class _Reply:
    """Lo que va llegando de un trabajador, leído de una vez: un aviso del núcleo, una lectura, no una por byte."""
    __slots__ = ("fd", "buf")

    def __init__(self, fd: int):
        self.fd, self.buf = fd, b""

    def _more(self, deadline: float) -> bool:
        left = deadline - time.monotonic()
        if left <= 0 or not fdwait.readable(self.fd, left):
            return False
        chunk = os.read(self.fd, 1 << 16)
        self.buf += chunk
        return bool(chunk)

    def exact(self, n: int, deadline: float) -> bytes | None:
        if n > len(self.buf) + (1 << 16):   # una respuesta larga: por trozos, sin copiar lo ya leído en cada uno
            parts, have = [self.buf], len(self.buf)
            while have < n:
                self.buf = b""
                if not self._more(deadline):
                    return None
                parts.append(self.buf)
                have += len(self.buf)
            self.buf = b"".join(parts)
        while len(self.buf) < n:
            if not self._more(deadline):
                return None
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def line(self, deadline: float) -> bytes | None:
        while (end := self.buf.find(b"\n")) < 0:
            if len(self.buf) > 8192 or not self._more(deadline):
                return None
        out, self.buf = self.buf[:end], self.buf[end + 1:]
        return out


def _exchange(p, req: dict, deadline: float, step_s: float = DEADLINE_S):
    """(meta, datos), ("hung", ruta, montaje) si dejó de dar señales, o ("slow", None, None) si las da pero no acaba
    en MAX_TOTAL_S (lento: se tira sin marcar nada)."""
    at, mount = None, None
    hard = time.monotonic() + max(MAX_TOTAL_S, step_s)
    p.stdin.write(json.dumps(req).encode() + b"\n")
    r = _Reply(p.stdout.fileno())
    while True:
        tag = r.exact(2, deadline)
        if tag in (b"A ", b"M ", b"H "):
            line = r.line(deadline)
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
        hdr = r.exact(4, deadline)
        body = r.exact(_HDR.unpack(hdr)[0], deadline) if hdr else None
        if body is None:
            return ("hung", at, mount)
        head = json.loads(body)
        n = int(head.get("len") or 0)
        if n > MAX_REPLY:
            return ("hung", None, None)
        data = r.exact(n, deadline) if n else b""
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
    alone = req.get("op") in _CAPS         # con su tope de memoria: un proceso para él solo, nunca un hilo del gate
    if alone and NO_PROCESSES:
        return None
    deadline = time.monotonic() + deadline_s
    path = req.get("path")
    if req.get("op") not in ("resolve", "fqdn"):
        from arx.modules import fusefence
        if isinstance(path, str) and path.startswith("/") and fusefence.risky(path) is not None:
            return None   # revisión L4 ronda 2 (N7): a un montaje que no se lee no se manda a nadie
        if not NO_PROCESSES:
            # y el trabajador sabe cuáles son (es otro proceso), y qué carpetas están en custodia
            req = {**req, "hung": fusefence.hung_list(), "closed": fusefence.closed_now()}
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
        while _idle and not alone:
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
        if alone:
            _kill(p)
        else:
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


def handle(path: str) -> dict | None:
    """El identificador que da el sistema de ficheros a lo que hay en `path` (sameinode), sin seguir el enlace final."""
    got = call({"op": "handle", "path": path, "follow": False})
    return (got[0] or {}).get("handle") if got and got[0] else None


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


class Hits(list):
    """Las rutas de un patrón; `cut` dice si quedaron más."""
    cut = False


def was_cut(hits) -> bool:
    """¿Quedó algo por mirar? También si no se pudo mirar (None)."""
    return hits is None or bool(getattr(hits, "cut", False))


def glob(pattern: str, limit: int = 256) -> Hits | None:
    """Las rutas que casan con el patrón (hasta `limit`; con `.cut` si había más), o None si no se pudo mirar a tiempo."""
    got = call({"op": "glob", "path": pattern, "limit": limit})
    if not got or not got[0] or got[0].get("hits") is None:
        return None
    out = Hits(got[0]["hits"])
    out.cut = bool(got[0].get("cut"))
    return out


def glob_all(pattern: str, most: int = 8192, limit: int = 1024, until: float | None = None) -> Hits | None:
    """Como glob, sin quedarse en el primer corte: lo que no cabe en una búsqueda se busca carpeta a carpeta, hasta
    `most` rutas o hasta `until` (reloj monótono). `.cut` si aun así quedó algo."""
    if until is not None and time.monotonic() >= until:
        return None
    hits = glob(pattern, limit)
    if hits is None or not was_cut(hits):
        return hits
    parts = pattern.split("/")
    wild = [i for i, x in enumerate(parts) if re.search(r"[*?\[]", _LITERAL.sub("", x))]
    if len(wild) < 2:                      # como mucho una ruta por cada nombre de una carpeta: toda de una vez
        return hits if most <= limit else glob(pattern, most) or hits
    at = wild[0]
    bases = glob_all("/".join(parts[:at + 1]), most, limit, until)
    if bases is None:
        return hits
    out, failed = Hits(), 0
    out.cut = bases.cut
    for base in bases:
        got = glob_all("/".join([_glob_escape(base), *parts[at + 1:]]), most - len(out), limit, until)
        out.cut = out.cut or was_cut(got)
        out += got or ()
        failed += got is None
        if len(out) >= most or failed > MAX_STUCK:     # el que busca no contesta: no se le espera por cada carpeta
            out.cut = True
            break
    return out


_LITERAL = re.compile(r"\[[*?\[]\]")       # un comodín escrito para que valga por sí mismo


def _glob_escape(path: str) -> str:
    return re.sub(r"([*?\[])", r"[\1]", path)


def modules(script: str, limit: int = 256, seconds: float = WALK_S, since: float = 0.0) -> list | bool | None:
    """Lo que Python puede cargar del directorio de ese guion (ver _modules): False si es demasiado, None si no se sabe."""
    got = call({"op": "modules", "path": script, "limit": limit, "seconds": seconds, "since": since})
    return (got[0] or {}).get("modules") if got and got[0] else None


def node_modules(script: str, homes: list[str], limit: int = 256, seconds: float = WALK_S) -> list | bool | None:
    """Lo mismo, de un guion de Node (ver _node_modules)."""
    got = call({"op": "modules", "lang": "node", "path": script, "homes": homes, "limit": limit, "seconds": seconds})
    return (got[0] or {}).get("modules") if got and got[0] else None


def photo(script: str, lang: str, homes: list[str], limit: int = 256) -> str | bool | None:
    """Cómo está ahora lo que ese guion puede cargar, en un resumen (ver _photo)."""
    got = call({"op": "photo", "path": script, "lang": lang, "homes": homes, "limit": limit})
    return (got[0] or {}).get("photo") if got and got[0] else None


def tree(path: str, only: str | None = None, limit: int = 100_000) -> dict | bool | None:
    """Lo que Python puede cargar de uno de sus directorios (ver _tree): False si es demasiado, None si no se sabe."""
    got = call({"op": "tree", "path": path, "only": only, "limit": limit}, deadline_s=DEADLINE_S * 2)
    return (got[0] or {}).get("tree") if got and got[0] else None


def kept(pairs: list, seconds: float = WALK_S) -> list | None:
    """Si cada bytecode guardado es el de su fuente (ver _kept): los que dio tiempo, en orden. None si no se sabe de ninguno."""
    got = call({"op": "kept", "path": pairs[0][0], "pairs": pairs, "seconds": seconds}, deadline_s=DEADLINE_S * 2) \
        if pairs else None
    return (got[0] or {}).get("kept") if got and got[0] else None
