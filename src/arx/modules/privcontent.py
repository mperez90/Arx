"""Arx · privcontent — el contenido de un programa privilegiado, comprobado en cada ejecución (0.1.2).

Un set-uid, un set-gid o un fichero con capacidades da a quien lo ejecuta poderes que no tiene. Arx resume su contenido
cada vez que alguien lo ejecuta, leído como lo lee el núcleo al ejecutarlo (una lectura normal, por la caché de
páginas), y lo compara con el contenido comprobado de ese fichero. La firma de `stat` no ahorra ninguna lectura: solo
dice de qué fichero, y de qué versión suya, es el resumen comprobado.

De dónde sale el contenido comprobado, la primera vez que se ve cada versión de un fichero (al arrancar, en el barrido
siguiente a una actualización o en su primera ejecución):
  · el resumen de su paquete (el `.md5sums` que selló pkgseal, o la cabecera firmada de rpm);
  · si no casa o no es de ningún paquete, el disco, leído sin pasar por la caché (O_DIRECT).

Los veredictos:
  · «ok»: es el comprobado.
  · «memory»: el sistema de ficheros no apuntó ningún cambio y el contenido es otro, o no es el que hay en el disco. Lo
    que corre no es el programa instalado: crítico. A quien no administra se le para el proceso y lo que lanzó (como a
    una escalada sin razón, privwatch); a quien administra y a root, aviso.
  · «package»: no es el de su paquete y el disco no se puede leer sin la caché (btrfs, ZFS, tmpfs). Crítico, aviso.
  · «wait»: se está escribiendo o hay una transacción de paquetes a medias: se vuelve a mirar en el barrido siguiente.
  · «disk»: el disco tiene ese mismo contenido y no es el del paquete (un programa compilado aquí, uno cambiado): lo
    juzgan, como siempre, privwatch.verify_pending y el repaso de binarios críticos.

De dónde salen las ejecuciones: el aviso de fanotify de cada exec (execfanwatch), que trae el fichero abierto aunque el
proceso ya haya terminado, y el del conector cuando el proceso se hace root (privwatch), que llega con el programa ya
cargado. En modo «prevent», además, el gate compara antes de que corra (Gate.handle_privileged) con lo comprobado aquí.

Coste: un resumen por ejecución de esos programas, en un hilo propio: ni el exec ni los lectores del núcleo esperan. Las
ejecuciones del mismo fichero que llegan mientras se resume otro comparten el resumen siguiente, que siempre empieza
DESPUÉS de la última de ellas: no hay ningún intervalo sin comprobar.
"""
from __future__ import annotations

import collections
import hashlib
import os
import re
import stat
import threading
import time

from arx.i18n import tr
from arx.modules import statsig, vitals

CHUNK = 1 << 20
MAX_BYTES = 1 << 30
# lo de un dueño que no es root (un set-uid de otra cuenta): con tope de tamaño y de cuántos a la vez, para que nadie
# retrase lo de root con ficheros propios
OTHERS_MAX_BYTES = 16 << 20
OTHERS_MAX = 32
RUNS_MAX = 256             # ejecuciones de un mismo fichero esperando el mismo resumen (las demás se cuentan)
KNOWN_MAX = 1024
CHANGING_S = 1800.0        # con una transacción de paquetes en curso, lo cambiado hace menos que esto espera
CHANGED_S = 120.0          # y lo cambiado hace un instante, también sin ella (dpkg escribe su resumen al final)
REFS_MAX = 256
RAN_MAX = 1024
RAN_S = 10.0               # lo que se recuerda qué ejecutó un proceso (el conector lo pregunta en milisegundos)

_SHA_RE = re.compile(r"\A[0-9a-f]{64}\Z")

_cond = threading.Condition()
_queue: collections.OrderedDict = collections.OrderedDict()   # (dev, ino) → {fd, st, runs, more}
_ran: collections.OrderedDict = collections.OrderedDict()     # pid → {birth, at, path, st} de su última ejecución
_known: collections.OrderedDict = collections.OrderedDict()   # (dev, ino) → {stamp, sha256, path, how}
_thread: list = [None]
_state = {"runs": 0, "digests": 0, "ok": 0, "memory": 0, "package": 0, "disk": 0, "wait": 0, "unread": 0, "dropped": 0,
          "last_ms": None}


# ── qué es un programa privilegiado ──────────────────────────────────────────
def privileged(st: os.stat_result, fd) -> bool:
    """¿Da poderes a quien lo ejecuta? (set-uid, set-gid ejecutable por su grupo, o capacidades de fichero)"""
    if not stat.S_ISREG(st.st_mode):
        return False
    if st.st_mode & stat.S_ISUID or (st.st_mode & stat.S_ISGID and st.st_mode & stat.S_IXGRP):
        return True
    try:
        return bool(os.getxattr(fd, "security.capability"))
    except (OSError, AttributeError):
        return False


# ── leerlo ───────────────────────────────────────────────────────────────────
def digest(fd: int, algos=("sha256",), limit: int = MAX_BYTES) -> dict[str, str] | None:
    """{algoritmo: resumen} del fichero abierto, leído por la caché y de una sola pasada: todos son de los mismos bytes.
    None si no se puede leer entero."""
    hs = {a: hashlib.new(a, usedforsecurity=False) for a in algos}
    off = 0
    try:
        while True:
            data = os.pread(fd, CHUNK, off)
            if not data:
                break
            off += len(data)
            if off > limit:
                return None
            for h in hs.values():
                h.update(data)
    except OSError:
        return None
    return {a: h.hexdigest() for a, h in hs.items()}


def disk_digest(fd: int, size: int) -> str | None:
    """El sha256 de lo que hay en el DISCO, sin pasar por la caché (O_DIRECT); None si ese sistema de ficheros no lo
    garantiza (cachecheck.direct_ok)."""
    if not hasattr(os, "O_DIRECT") or not size:
        return None
    from arx.modules import cachecheck
    try:
        with cachecheck.Direct(fd) as d:
            if not cachecheck.direct_ok(fd, os.fstat(fd), d):
                return None
            h, off = hashlib.sha256(), 0
            while off < size:
                data = d.read(off // cachecheck.CHUNK)
                if not data:
                    return None
                h.update(data)
                off += len(data)
            return h.hexdigest() if off == size else None
    except OSError:
        return None


def _path(fd: int) -> str:
    try:
        return os.readlink(f"/proc/self/fd/{fd}").removesuffix(" (deleted)")
    except OSError:
        return "?"


def _here(path: str, st: os.stat_result) -> bool:
    """¿Es ese fichero el que hay en esa ruta del host? (el de un contenedor, o uno ya sustituido, no)"""
    try:
        cur = os.stat(path)
    except OSError:
        return False
    return (cur.st_dev, cur.st_ino) == (st.st_dev, st.st_ino)


# ── el juicio ────────────────────────────────────────────────────────────────
def _reference(path: str, st: os.stat_result) -> tuple[str | None, set | None]:
    """(paquete, {(algoritmo, resumen)} que ese paquete dice de ese fichero); None donde no lo hay o no se puede
    probar."""
    if not _here(path, st):
        return None, None
    from arx.modules import provenance
    try:
        pkg = provenance.package_of(path)
        return pkg, (provenance.expected_digests(path, pkg) or None) if pkg else None
    except (provenance.NoAnswer, OSError):
        return None, None


def _changing(st: os.stat_result) -> bool:
    """¿Se acaba de cambiar ese fichero? La base de paquetes se escribe después que él: hasta entonces no se juzga."""
    age = time.time() - st.st_ctime
    if age < CHANGED_S:
        return True
    if age >= CHANGING_S:
        return False
    from arx.modules import response
    return bool(response._package_manager_running())


def _remember(st: os.stat_result, stamp: str | None, sha: str, path: str, how: str) -> None:
    if stamp is None:
        return   # recién cambiado: su firma aún no distingue dos versiones (statsig)
    key = (st.st_dev, st.st_ino)
    with _cond:
        _known[key] = {"stamp": stamp, "sha256": sha, "path": path, "how": how, "root": st.st_uid == 0}
        _known.move_to_end(key)
        while len(_known) > KNOWN_MAX:
            _known.popitem(last=False)


def judge(fd: int) -> dict:
    """{verdict, path, sha256, package, want} de lo que ese fichero abierto tiene ahora mismo."""
    st = os.fstat(fd)
    stamp = statsig.stamp(st)
    with _cond:
        known = _known.get((st.st_dev, st.st_ino))
    same = known is not None and stamp is not None and known["stamp"] == stamp
    got = digest(fd, ("sha256",) if same else ("sha256", "md5"), MAX_BYTES if st.st_uid == 0 else OTHERS_MAX_BYTES)
    _state["digests"] += 1
    if got is None:
        return {"verdict": "unread", "path": _path(fd)}
    sha = got["sha256"]
    if same and known["sha256"] == sha:
        return {"verdict": "ok", "path": known["path"], "sha256": sha}
    path = _path(fd)
    out = {"path": path, "sha256": sha}
    if same:
        if statsig.stamp(os.fstat(fd)) != stamp:
            return {**out, "verdict": "wait"}   # lo reescribieron mientras se leía: es otra versión
        # el sistema de ficheros no apuntó ningún cambio desde que se comprobó, y el contenido es otro
        return {**out, "verdict": "memory", "want": known["sha256"]}
    pkg, want = _reference(path, st)
    out["package"] = pkg
    if want and any(got.get(algo) == value for algo, value in want):
        _remember(st, stamp, sha, path, "package")
        return {**out, "verdict": "ok"}
    disk = disk_digest(fd, st.st_size)
    if disk is not None and disk != sha:
        # las dos lecturas no son del mismo instante: solo cuenta si nadie lo está escribiendo (O_DIRECT lleva antes al
        # disco lo que esté pendiente de escribir)
        again, now = digest(fd), os.fstat(fd)
        if again is None or again["sha256"] != sha or \
                (now.st_size, now.st_mtime_ns, now.st_ctime_ns) != (st.st_size, st.st_mtime_ns, st.st_ctime_ns):
            return {**out, "verdict": "wait"}
        return {**out, "verdict": "memory", "want": disk}
    if want and _changing(st):
        return {**out, "verdict": "wait"}
    if want and disk is None:
        return {**out, "verdict": "package"}
    _remember(st, stamp, sha, path, "disk" if disk is not None else "seen")
    return {**out, "verdict": "disk" if want else "ok"}


def finding(got: dict, who: str | None = None, denied: bool = False) -> dict:
    """El aviso del FICHERO (el de cada proceso lo da privwatch.content_elevation)."""
    path, pkg = got["path"], got.get("package")
    memory = got["verdict"] == "memory"
    if memory:
        detail = tr("{path} is not the program that was checked: the content the kernel runs changed and the file "
                    "system recorded no change", path=path)
        why = tr("this program gives root (or part of it) to whoever runs it, and nobody changes it that way for a "
                 "good reason. Do not use it: update the kernel, reboot and compare it with its package")
    else:
        detail = tr("{path} no longer matches what its package ({pkg}) installed", path=path, pkg=pkg)
        why = tr("this program gives root (or part of it) to whoever runs it; reinstall the package from your "
                 "distribution and find out who changed it")
    if denied:
        detail += tr(" · Arx denied it to {who} before it ran", who=who or "?")
    return {"kind": "system_binary_modified", "sev": "crit", "detail": detail, "why": why,
            "target": {"path": path, "package": pkg, "sha256": got.get("sha256"), "how": got["verdict"],
                       **({"expected": got["want"]} if got.get("want") else {}), **({"denied": True} if denied else {})},
            "fp_key": f"system_binary_modified|{path}" + ("|memory" if memory else "")}


# ── las ejecuciones ──────────────────────────────────────────────────────────
def _submit(fd: int, st: os.stat_result, run: dict | None, login: bool = False) -> bool:
    """A la cola del hilo que resume (se queda con `fd`). Las del mismo fichero que aún no empezó se juntan."""
    key = (st.st_dev, st.st_ino)
    keep = False
    with _cond:
        job = _queue.get(key)
        if job is None:
            if st.st_uid != 0 and sum(1 for j in _queue.values() if j["st"].st_uid != 0) >= OTHERS_MAX:
                _state["dropped"] += 1
            else:
                job = _queue[key] = {"fd": fd, "st": st, "runs": []}
                keep = True
        if job is not None and login:
            job["login"] = True
        if job is not None and run is not None:
            if len(job["runs"]) < RUNS_MAX:
                job["runs"].append(run)
            else:
                _state["dropped"] += 1
        _cond.notify()
    if not keep:
        os.close(fd)
    _start()
    return job is not None


def offer(fd: int, pid: int) -> bool:
    """Del aviso de fanotify de un exec, con el fichero abierto (sigue siendo de quien llama). ¿Era privilegiado?"""
    st = os.fstat(fd)
    if not privileged(st, fd):
        if pid in _ran:
            _ran_other(fd, st, pid)
        from arx.modules import cachecheck
        if (st.st_dev, st.st_ino) in cachecheck.login_ids and cachecheck.login():
            _submit(os.dup(fd), st, None, login=True)   # abre sesiones: lo que lee para decidir quién entra
            return True
        return False
    from arx.modules import privwatch
    path = _path(fd)
    if st.st_uid == 0 and (path if _here(path, st) else _known_path(st)):
        with _cond:
            _ran[pid] = {"birth": None, "at": time.monotonic(), "path": path, "st": st}
            _ran.move_to_end(pid)
            while len(_ran) > RAN_MAX:
                _ran.popitem(last=False)
    born, status = privwatch._stat(pid), privwatch._status(pid)
    if born and pid in _ran:
        _ran[pid]["birth"] = born[1]
    _state["runs"] += 1
    _submit(os.dup(fd), st, {"pid": pid, "birth": born[1] if born else None, "uid": status["uid"][0] if status else None,
                             "ts": time.monotonic_ns()})
    return True


def _ran_other(fd: int, st: os.stat_result, pid: int) -> None:
    """Ese proceso ejecuta ahora otra cosa: lo que ejecutó antes ya no dice nada de él. El cargador del sistema va con
    el programa: su aviso llega detrás del suyo."""
    from arx.modules import execfanwatch
    path = _path(fd)
    if not (st.st_uid == 0 and execfanwatch.is_loader(path) and _here(path, st)):
        with _cond:
            _ran.pop(pid, None)


def _known_path(st: os.stat_result) -> str | None:
    """La ruta en la que se comprobó ese inodo: una actualización acaba de poner otro fichero en ella."""
    with _cond:
        known = _known.get((st.st_dev, st.st_ino))
    return known["path"] if known and known["root"] else None


def ran(pid: int, birth: int, exe: str, wait: float = 0.1) -> os.stat_result | None:
    """El fichero de root, con poderes y en su ruta del host, que ejecutó ese proceso, según el aviso de fanotify: vale
    aunque el proceso ya haya terminado o una actualización acabe de sustituirlo. None si no fue así o `exe` es otro.
    Espera, como mucho `wait`, a que se haya leído lo que el núcleo ya encoló."""
    for again in (False, True):
        with _cond:
            r = _ran.get(pid)
        if r is not None and r["birth"] in (None, birth) and time.monotonic() - r["at"] <= RAN_S:
            return r["st"] if r["path"] == exe else None
        if not again:
            from arx.modules import execfanwatch
            execfanwatch.caught_up(wait, since=time.monotonic())
    return None


def note(pid: int, birth: int, uid: int | None, ts: int, proc: str = "/proc") -> bool:
    """Del conector: ese proceso acaba de tomar los poderes de su programa, que ya está cargado."""
    from arx.modules import fusefence
    fd = fusefence.safe_open(f"{proc}/{pid}/exe")   # nunca espera al demonio de un FUSE ajeno
    if fd is None:
        return False
    st = os.fstat(fd)
    if not privileged(st, fd):   # ya ejecutó otra cosa: su aviso de exec trae el fichero
        os.close(fd)
        return False
    return _submit(fd, st, {"pid": pid, "birth": birth, "uid": uid, "ts": ts or time.monotonic_ns()})


def prime(paths) -> int:
    """Desde el barrido: lo privilegiado que se conoce aquí, comprobado antes de que alguien lo ejecute. Solo se resume
    la versión de un fichero que aún no se ha comprobado."""
    n = 0
    for path in list(dict.fromkeys(paths))[:KNOWN_MAX]:
        try:
            st = os.lstat(path)
            if not privileged(st, path):
                continue
            with _cond:
                known = _known.get((st.st_dev, st.st_ino))
            if known is not None and known["stamp"] == statsig.stamp(st):
                continue
            fd = os.open(path, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
                         | getattr(os, "O_NONBLOCK", 0))
        except OSError:
            continue
        n += _submit(fd, os.fstat(fd), None)
    return n


def refs() -> list[list]:
    """[ruta, firma, sha256] de lo comprobado que es de root y está en su ruta del host: con esto el gate compara antes
    de que corra."""
    with _cond:
        rows = [(k, dict(v)) for k, v in _known.items() if v["root"]]
    out = []
    for (dev, ino), v in rows:
        try:
            st = os.stat(v["path"])
        except OSError:
            continue
        if (st.st_dev, st.st_ino) == (dev, ino) and statsig.stamp(st) == v["stamp"]:
            out.append([v["path"], v["stamp"], v["sha256"]])
    return sorted(out)[:REFS_MAX]


def parse_refs(rows) -> dict[str, tuple[str, str]]:
    """{ruta: (firma, sha256)} de lo que mandó el guardián; lo que no tenga esa forma no entra."""
    out = {}
    for r in rows[:REFS_MAX]:
        if isinstance(r, list) and len(r) == 3 and all(isinstance(x, str) for x in r) and r[0].startswith("/") \
                and _SHA_RE.match(r[2]):
            out[r[0]] = (r[1], r[2])
    return out


# ── el hilo ──────────────────────────────────────────────────────────────────
def _start() -> None:
    t = _thread[0]
    if t is not None and t.is_alive():
        return
    with _cond:
        t = _thread[0]
        if t is not None and t.is_alive():
            return
        t = _thread[0] = threading.Thread(target=_loop, name="arx-privcontent", daemon=True)
        try:
            t.start()
        except RuntimeError as _err:   # sin hilos libres: lo encolado espera, y se reintenta con el siguiente
            _thread[0] = None
            vitals.swallowed("privcontent._start", _err)


def _loop() -> None:
    while True:
        with _cond:
            while not _queue:
                _cond.wait()
        _drain()


def _drain() -> int:
    """Lo encolado hasta ahora. Lo que llegue mientras se resume, aunque sea el mismo fichero, es de la vuelta
    siguiente: su resumen empieza después de su ejecución."""
    with _cond:
        batch = list(_queue.values())
        _queue.clear()
    # lo ejecutado antes que lo del barrido; lo de root primero, y de menor a mayor: un fichero enorme no retrasa a sudo
    batch.sort(key=lambda j: (not j["runs"], j["st"].st_uid != 0, j["st"].st_size))
    swept = [j for j in batch if not j["runs"]]
    for job in batch:
        if len(swept) > 1 and job is swept[0]:
            _ask_owners(swept)
        try:
            _check(job)
        except Exception as _err:  # noqa: BLE001 - uno que falle no deja sin comprobar los demás
            vitals.swallowed("privcontent._drain", _err)
        finally:
            os.close(job["fd"])
    return len(batch)


def _ask_owners(jobs: list[dict]) -> None:
    """De qué paquete es cada uno, en una sola pregunta (pkgdb la guarda): al arrancar son decenas de ficheros."""
    from arx.modules import pkgdb
    try:
        pkgdb.owners([_path(j["fd"]) for j in jobs])
    except Exception as _err:  # noqa: BLE001 - sin respuesta ahora, cada uno preguntará por el suyo
        vitals.swallowed("privcontent._ask_owners", _err)


def _check(job: dict) -> dict:
    start = time.monotonic_ns()
    got = judge(job["fd"])
    verdict = got["verdict"]
    _state[verdict] += 1
    _state["last_ms"] = round((time.monotonic_ns() - start) / 1e6, 3)
    if verdict not in ("memory", "package") and not job["runs"] and not job.get("login"):
        return got
    from arx.modules import cachecheck, privwatch
    if verdict == "memory":   # primero, parar; contarlo, después
        for run in job["runs"]:
            try:
                privwatch.content_elevation(run["pid"], run["birth"], got["path"], run["uid"], run["ts"])
            except Exception as _err:  # noqa: BLE001 - uno que falle no deja sin parar a los demás
                vitals.swallowed("privcontent._check", _err)
    # lo que ese programa va a leer (sus bibliotecas, PAM, las cuentas) y, si no casa, su evidencia y su recuperación
    found = _quiet_look(cachecheck.after_run, got["path"], job["runs"], job["fd"])
    if verdict in ("memory", "package") and not any(f["target"]["path"] == got["path"] for f in found):
        found.insert(0, finding(got))
    for f in found:
        privwatch._push(f)
    return got


def _quiet_look(look, *args) -> list[dict]:
    try:
        return look(*args)
    except Exception as _err:  # noqa: BLE001 - lo ya visto se cuenta igual
        vitals.swallowed("privcontent._quiet_look", _err)
        return []


def status() -> dict:
    with _cond:
        return {**_state, "known": len(_known), "waiting": len(_queue)}


def reset() -> None:
    """Para las pruebas: todo a cero."""
    with _cond:
        for job in _queue.values():
            os.close(job["fd"])
        _queue.clear()
        _known.clear()
        _ran.clear()
        for k in _state:
            _state[k] = None if k == "last_ms" else 0
