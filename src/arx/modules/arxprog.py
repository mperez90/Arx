"""Arx · arxprog — ¿corre este proceso el programa de Arx, y solo ese? (0.1.2, arxid)

selfprotect dice qué procesos lanzó systemd para cada unidad de Arx. Aquí se comprueba lo que corren, con lo que da el
núcleo de cada uno y no con sus nombres:

  · su cuenta: root en los cuatro uid, y nadie lo está depurando;
  · su intérprete: el fichero que ejecuta (dispositivo e inodo), que tiene que ser el mismo que el de quien pregunta. Ese
    inodo no se reutiliza mientras alguien lo ejecuta. Si es otro (Python se actualizó entre el arranque de uno y otro), el
    de su paquete, intacto según el manifiesto sellado;
  · su orden, entera: el intérprete con sus opciones de aislamiento, el programa de Arx en su ruta y los argumentos de su
    unidad, sin nada de más;
  · lo que carga: ni variables que metan código, ni bibliotecas de fuera del sistema que no tenga también quien pregunta;
  · lo que ve: el intérprete, el programa y la biblioteca de Python salen de los mismos ficheros que ve quien pregunta.

Cada función da None si vale o, si no, por qué (corto, para el aviso). GONE: el proceso ya no está. PENDING: aún no se
sabe (el paquete se comprueba en otro hilo). REPLACED, REMOVED: su intérprete se sustituyó o se quitó después de arrancar (replaced_why dice
si fue su paquete).
"""
from __future__ import annotations

import os
import re
import sys
import threading
import time

from arx.modules import vitals
from arx.textio import textlines, textread

GONE, PENDING, REPLACED, REMOVED = "gone", "pending", "replaced", "removed"
PROC = "/proc"
PACKAGED = "/usr/lib/arx/arx.pyz"
# las opciones del intérprete con las que puede ir Arx: solo quitan caminos de carga, y ninguna lleva valor
FLAGS = frozenset({"-I", "-S", "-s", "-E", "-P", "-sP", "-B", "-u"})
ROLES = {"arx.service": (["guard"], ["guard", "--enforce"]), "arx-gate.service": (["gate", "run"],),
         "arx-dnsearly.service": (["service", "dns-watch"],)}
RELAY = ["gate", "relay"]
RELAY_OPTIONS = frozenset({"--set", "--pyz-digest", "--probe-pids"})
INJECT_ENV = re.compile(r"^(?:LD_[A-Z_]+|PYTHON[A-Z_]+|GLIBC_TUNABLES)$")
CODE_PREFIXES = ("/usr/", "/lib/", "/lib64/", "/lib32/")
MAPS_MAX, MOUNTS_MAX = 4 << 20, 16 << 20
_EXEC_LINE = re.compile(r"^ExecStart=(\S.*?) guard( --enforce)?$", re.M)


# ── la orden ─────────────────────────────────────────────────────────────────
def program_of(argv: list[str]) -> tuple[tuple[str, ...], list[str]] | None:
    """(programa, argumentos) de la orden de un intérprete de Python: el programa es («-m», módulo) o (ruta,)."""
    if not argv or not os.path.basename(argv[0]).startswith("python"):
        return None
    i = 1
    while i < len(argv) and argv[i] in FLAGS:
        i += 1
    if argv[i:i + 2] == ["-m", "arx.cli"]:
        return ("-m", "arx.cli"), list(argv[i + 2:])
    if i >= len(argv) or argv[i].startswith("-"):
        return None
    return (argv[i],), list(argv[i + 1:])


def command_of(words: list[str]) -> tuple[tuple[str, ...], list[str]] | None:
    """Lo mismo, de la orden de una unidad: puede empezar por /usr/bin/env, o ser el propio programa (`arx`)."""
    if words[:1] == ["/usr/bin/env"]:
        words = words[1:]
    got = program_of(words)
    if got is None and words and words[0].startswith("/") and os.path.basename(words[0]) == "arx":
        return (words[0],), list(words[1:])
    return got


def _is_arx_path(path: str) -> bool:
    return os.path.isabs(path) and (os.path.basename(path) == "arx" or path.endswith(".pyz"))


def _own_program() -> tuple[tuple[str, ...], list[str]] | None:
    """El programa con el que corre este proceso, si es Arx."""
    got = program_of([os.path.basename(sys.executable or "python3"), *getattr(sys, "orig_argv", [])[1:]])
    if got is None:
        return None
    if got[0][0] == "-m":
        return got
    path = os.path.abspath(got[0][0])
    return ((path,), got[1]) if _is_arx_path(path) else None


def is_role(args: list[str], unit: str) -> bool:
    return args in ROLES.get(unit, ())


def programs() -> frozenset[tuple[str, ...]]:
    """Los programas que son Arx para este proceso. Para un servicio de Arx, solo el suyo (todas las unidades llevan el
    mismo); para una orden de la consola, además, el que dice la unidad instalada."""
    from arx.modules import service
    own = _own_program()
    if own is not None and any(is_role(own[1], u) for u in ROLES) or own is not None and own[1][:2] == RELAY:
        return frozenset({own[0]})
    out = {own[0]} if own is not None else set()
    try:
        m = _EXEC_LINE.search(textread(service.UNIT_PATH))
    except OSError:
        m = None
    got = command_of(m.group(1).split()) if m else None
    if got is not None and (got[0][0] == "-m" or _is_arx_path(got[0][0])):
        out.add(got[0])
    return frozenset(out or {(PACKAGED,)})


def arx_args(argv: list[str] | None) -> list[str] | None:
    """Los argumentos de Arx de esa orden, si es el programa de Arx; None si no."""
    got = program_of(argv or [])
    return got[1] if got is not None and got[0] in programs() else None


def runs_unit(argv: list[str] | None, unit: str) -> bool:
    """¿Es, entera, la orden de esa unidad?"""
    args = arx_args(argv)
    return args is not None and is_role(args, unit)


def is_relay(argv: list[str] | None) -> bool:
    """¿Es, entera, la orden del relevo de una actualización? (`gate relay --set <conjunto> … --pyz-digest <resumen>`)"""
    args = arx_args(argv)
    if args is None or args[:2] != RELAY:
        return False
    rest = args[2:]
    return len(rest) % 2 == 0 and all(o in RELAY_OPTIONS for o in rest[::2]) and "--set" in rest[::2]


# ── el intérprete ────────────────────────────────────────────────────────────
_own_exe: list = []
_verdicts: dict = {}          # (dispositivo, inodo, tamaño, mtime, ctime) → (por qué no, o None; cuándo se comprobó)
_todo: dict = {}              # los que faltan por comprobar en su hilo: {clave: ruta}
_lock = threading.Lock()
VERDICTS_MAX = 16
VERDICT_S = 600.0             # después se comprueba otra vez: la firma de un paquete puede conocerse más tarde


def _exe_stat(pid: int):
    from arx.modules import fusefence
    return fusefence.stat_proc_exe(pid)


def same_exe(pid: int) -> bool:
    """¿Ejecuta el mismo fichero que este proceso?"""
    if not _own_exe:
        me = _exe_stat(os.getpid())
        if me is None:
            return False
        _own_exe.append((me.st_dev, me.st_ino))
    st = _exe_stat(pid)
    return st is not None and (st.st_dev, st.st_ino) == _own_exe[0]


def interpreter_why(pid: int, defer: bool = False, strict: bool = False) -> str | None:
    """Por qué el intérprete de ese proceso no es el de Arx. `defer`: en el gate, lo del paquete se deja para su hilo
    (verify_pending) y mientras tanto es PENDING. `strict`: con el manifiesto ya verificado, no solo sin nada en contra."""
    from arx.modules import procid
    if same_exe(pid):
        return None
    st = _exe_stat(pid)
    link = procid.running_exe(pid)
    if st is None or link is None:
        return GONE if procid._status(pid) is None else "interpreter: it cannot be read"
    path = link.removesuffix(" (deleted)")
    if not os.path.basename(path).startswith("python"):
        return f"interpreter: {path}"
    if link != path:
        exe = f"{PROC}/{pid}/exe"
        return REPLACED if procid._replaced_ok(exe, path, procid.started_at(pid)) else \
            REMOVED if procid._removed_ok(exe, path) else f"interpreter: {path} was removed"
    now = procid.system_file(path)
    if now is None or (now.st_dev, now.st_ino) != (st.st_dev, st.st_ino):
        return f"interpreter: {path} is not the system's"
    return _package_verdict(path, now, strict, defer)


def replaced_why(pid: int, defer: bool = False) -> str | None:
    """De un proceso cuyo intérprete se sustituyó en marcha (REPLACED): None si lo sustituyó su paquete y el de ahora es el
    del paquete; si no, por qué no. O se quitó (REMOVED): None si se quitó su paquete (una subida de la distribución deja
    otro Python y retira el de antes). En un sistema sin base de paquetes que Arx lea no hay a quién preguntar: None."""
    from arx.modules import exeid, pkgdb, procid
    link = procid.running_exe(pid)
    if link is None:
        return GONE
    if pkgdb.backend() == "none":
        return None
    path = link.removesuffix(" (deleted)")
    by = exeid.replaced(f"{PROC}/{pid}/exe", path, procid.started_at(pid), ask=not defer)
    if by is None:
        return PENDING
    if by == exeid.REMOVED:
        return None
    now = procid.system_file(path)
    if by not in (exeid.UPDATED, exeid.COPY):
        return f"interpreter: {path} was {'removed' if now is None else 'replaced'}, and not by its package"
    return f"interpreter: {path} was removed" if now is None else _package_verdict(path, now, False, defer)


def _package_verdict(path: str, now, strict: bool, defer: bool) -> str | None:
    """package_why, guardado por fichero."""
    key = (now.st_dev, now.st_ino, now.st_size, now.st_mtime_ns, now.st_ctime_ns, strict)
    with _lock:
        why, at = _verdicts.get(key, (PENDING, float("-inf")))
        if time.monotonic() - at < VERDICT_S:
            return why
        if defer:
            _todo[key] = path
            return why                       # la de antes, mientras su hilo la repasa
    return _judge(key, path)


def _judge(key: tuple, path: str) -> str | None:
    why = package_why(path, strict=key[-1])
    if why != PENDING:
        with _lock:
            while len(_verdicts) >= VERDICTS_MAX:
                _verdicts.pop(next(iter(_verdicts)))
            _verdicts[key] = (why, time.monotonic())
    return why


def package_why(path: str, strict: bool = False) -> str | None:
    """Por qué ese fichero no es el que instaló su paquete. PENDING: la base no contestó. En un sistema sin base de paquetes
    que Arx lea, vale lo ya comprobado: es del sistema y solo root lo escribe."""
    from arx.modules import pkgdb, pkgseal, procid, provenance
    kind = pkgdb.backend()
    if kind == "none":
        return "interpreter: there is no package database to check it against" if strict else None
    state = procid.package_state(path)
    if state is None:
        return PENDING
    if state != "intact":
        return f"interpreter: {path} " + ("is not from a package" if state == "foreign" else
                                          "is not as its package installed it")
    if kind != "dpkg":
        return None                          # en rpm, «intact» ya es contra una cabecera con la firma comprobada
    try:
        pkg = provenance.package_of(path)
        origin = pkgseal.origin(pkg) if pkg else None
        if origin in ("local", "mismatch"):
            return f"interpreter: nobody signed the package of {path} ({pkg})"
        if strict and not any(pkgseal.manifest_ok(pkg, s) is True for s in provenance._md5sums_files(pkg)
                              if os.path.isfile(s)):
            return PENDING
    except Exception as e:  # noqa: BLE001 - sin respuesta no hay prueba: se vuelve a preguntar
        vitals.swallowed("arxprog.package_why", e)
        return PENDING
    return None


def verify_pending() -> bool:
    """En el gate, en su hilo de las unidades: los intérpretes que faltaban. True si alguno quedó decidido."""
    with _lock:
        todo = dict(_todo)
        _todo.clear()
    from arx.modules import exeid
    done = exeid.ask_pending()
    for key, path in todo.items():
        done = _judge(key, path) != PENDING or done
    return done


# ── lo que carga ─────────────────────────────────────────────────────────────
def _code_maps(pid: int) -> list[tuple[str, tuple[str, str], str]] | None:
    """[(permisos, (dispositivo, inodo), ruta)] de lo ejecutable con fichero. None si no se puede leer."""
    try:
        with open(f"{PROC}/{int(pid)}/maps", encoding="utf-8", errors="replace", newline="\n") as f:
            lines = textlines(f.read(MAPS_MAX))
    except OSError:
        return None
    out = []
    for line in lines:
        p = line.split(None, 5)
        if len(p) == 6 and "x" in p[1] and p[5].startswith("/"):
            out.append((p[1], (p[3], p[4]), p[5].strip()))
    return out


def loaded_why(pid: int, preload: str = "/etc/ld.so.preload") -> str | None:
    """Por qué puede llevar dentro código que no es de Arx: su entorno, o una biblioteca de fuera del sistema (o de
    ld.so.preload) que este proceso no tiene también."""
    try:
        with open(f"{PROC}/{int(pid)}/environ", "rb") as f:
            names = [e.split(b"=", 1)[0].decode("ascii", "replace") for e in f.read().split(b"\0") if e]
    except OSError:
        return GONE
    bad = sorted({n for n in names if INJECT_ENV.match(n)})
    if bad:
        return "environment: " + ", ".join(bad[:4])
    theirs = _code_maps(pid)
    if theirs is None:
        return GONE
    mine = {inode for _perms, inode, _path in _code_maps(os.getpid()) or ()}
    try:
        with open(preload, encoding="utf-8", errors="replace", newline="\n") as f:
            listed = {w for line in textlines(f.read(65536)) for w in re.split(r"[\s:]+", line.split("#", 1)[0]) if w}
    except FileNotFoundError:
        listed = set()
    except OSError:
        return "ld.so.preload cannot be read"
    prefix = (os.path.realpath(sys.base_prefix).rstrip("/") + "/",) if len(sys.base_prefix) > 1 else ()
    for perms, inode, path in theirs:
        if inode in mine or ("memfd:" in path and perms[3:4] == "s"):   # un memfd compartido: los trampolines de libffi
            continue
        real = path.removesuffix(" (deleted)")
        if not real.startswith(CODE_PREFIXES + prefix) or any(os.path.basename(p) == os.path.basename(real) for p in listed):
            return f"code: {real[:160]}"
    return None


# ── lo que ve ────────────────────────────────────────────────────────────────
def _unescape(s: str) -> str:
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), s)


def _mounts(pid: int) -> list[tuple[int, int, str, str, str]] | None:
    """[(id, de encima, dispositivo, raíz dentro de él, punto de montaje)]. None si no se puede leer."""
    try:
        with open(f"{PROC}/{int(pid)}/mountinfo", encoding="utf-8", errors="surrogateescape", newline="\n") as f:
            lines = textlines(f.read(MOUNTS_MAX))
    except OSError:
        return None
    out = []
    for line in lines:
        p = line.split(" ")
        try:
            out.append((int(p[0]), int(p[1]), p[2], _unescape(p[3]), _unescape(p[4])))
        except (ValueError, IndexError):
            continue
    return out


def _under(path: str, top: str) -> bool:
    return top == "/" or path == top or path.startswith(top.rstrip("/") + "/")


def _seen_at(mounts: list, path: str) -> tuple[str, str] | None:
    """(dispositivo, ruta dentro de él) de lo que hay en `path`: el camino del núcleo, de montaje en montaje."""
    ids = {m[0] for m in mounts}
    at = next((m for m in mounts if m[4] == "/" and m[1] not in ids), None) or \
        next((m for m in mounts if m[4] == "/"), None)
    seen = set()
    while at is not None and at[0] not in seen:
        seen.add(at[0])
        on = [m for m in mounts if m[1] == at[0] and m[0] not in seen and _under(path, m[4])]
        if not on:
            return at[2], os.path.normpath(at[3].rstrip("/") + "/" + os.path.relpath(path, at[4]))
        at = min(on, key=lambda m: len(m[4]))
    return None


def code_paths() -> tuple[list[str], list[str]]:
    """(ficheros, carpetas) de donde este proceso carga su código: el intérprete, el programa y la biblioteca de Python."""
    import arx
    files = [os.path.realpath(sys.executable or "/usr/bin/python3")]
    own = _own_program()
    if own is not None and own[0][0] != "-m":
        files.append(os.path.realpath(own[0][0]))
    here = os.path.dirname(os.path.realpath(arx.__file__))
    return files, [os.path.dirname(os.path.realpath(os.__file__))] + ([here] if os.path.isdir(here) else [])


def view_why(pid: int) -> str | None:
    """Por qué ese proceso no carga su código de los mismos ficheros que este (un montaje encima, otra raíz)."""
    mine, theirs = _mounts(os.getpid()), _mounts(pid)
    if theirs is None:
        return GONE
    if mine is None:
        return None
    files, dirs = code_paths()
    for p in files + dirs:
        if _seen_at(mine, p) != _seen_at(theirs, p):
            return f"mounts: it sees another {p}"
    for d in dirs:
        if {m[2:] for m in mine if m[4] != d and _under(m[4], d)} != {m[2:] for m in theirs if m[4] != d and _under(m[4], d)}:
            return f"mounts: something mounted inside {d}"
    return None


# ── todo junto ───────────────────────────────────────────────────────────────
def why_not(pid: int, defer: bool = False, strict: bool = False) -> str | None:
    """Por qué ese proceso no corre el programa de Arx y solo ese (la orden, aparte: runs_unit). None si lo corre."""
    from arx.modules import procid
    st = procid._status(pid)
    if st is None:
        return GONE
    if len(st["uid"]) < 4 or any(st["uid"]):
        return "account: uid " + "/".join(str(u) for u in st["uid"])
    if st["tracerpid"]:
        return f"traced by {st['tracerpid']}"
    if pid == os.getpid():
        return None
    return interpreter_why(pid, defer, strict) or loaded_why(pid) or view_why(pid)


def stat_fields(path: str) -> list[bytes]:
    """Los campos de un /proc/<pid>/stat desde el tercero (el estado): lo de después del nombre, que puede llevar
    cualquier cosa. Se lee de una vez (sin ficheros de Python por medio: el gate lo pregunta en cada vuelta)."""
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
    try:
        raw = os.read(fd, 4096)
    finally:
        os.close(fd)
    return raw[raw.rindex(b")") + 1:].split()


def image(pid: int) -> tuple[str, ...] | None:
    """Dónde puso el núcleo el código, la pila, los argumentos y el entorno de lo que corre: cambia con cada exec."""
    try:
        rest = stat_fields(f"{PROC}/{int(pid)}/stat")
        return tuple(rest[i].decode("ascii") for i in (23, 24, 25, 42, 43, 44, 45, 46, 47, 48))
    except (OSError, ValueError, IndexError):
        return None
