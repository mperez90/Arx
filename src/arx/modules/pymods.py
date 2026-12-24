"""Arx · pymods: los módulos que Python carga de sus propios directorios y que no puso un paquete (0.1.2).

Un fichero en un directorio donde Python busca (`sys.path`) corre dentro de cada programa de Python que lo importe, también
en los de root. Aquí se compara lo que hay con lo que había al sellar la base:

  · Dónde: lo que dice cada Python instalado por un paquete (preguntado con `-I -S`, que no ejecuta nada de esos
    directorios), los directorios que añaden sus `.pth`, y los de los Python que están corriendo para root o para un servicio
    (entornos virtuales, conda, el directorio de su cuenta).
  · Qué: `.py`, `.so` y `.pyc`, y los ficheros que cambian dónde busca un Python (`pyvenv.cfg` y `._pth` junto a él, y el zip
    de la biblioteca estándar). Los `.pth`, `sitecustomize.py` y `usercustomize.py` los sigue integrity.
  · De lo nuevo o cambiado no se dice: lo que un paquete instaló y sigue como lo instaló, y el bytecode que sale de compilar
    su fuente. Lo que pip apuntó en su RECORD, y casa con él, se dice una vez por instalación (medio); lo demás, alto.

Lo que cambia se mira cuando lleva un minuto quieto y ningún gestor de paquetes está a medias. El recorrido va en un hilo
aparte, y lo que hay que leer de cada fichero, en el trabajador de fsworker.
"""
from __future__ import annotations

import base64
import csv
import glob
import hashlib
import json
import os
import re
import threading
import time

from arx import config, runcmd
from arx.i18n import tr
from arx.modules import vitals
from arx.textio import textlines

SET = "python_modules"            # el conjunto de la base con lo aceptado
STORE = "python-modules.json"
KIND = "python_module_new"
EVERY_S = 600.0                   # cada cuánto se mira
AGAIN_S = 60.0                    # y cada cuánto, si algo quedó a medias
SHARE = 400                       # lo que se descansa por cada segundo que costó: menos de un 0,3 % de CPU
QUIET_S = 60.0                    # lo que tiene que llevar sin cambiar para juzgarlo
WAIT_MAX_S = 900.0                # y lo más que se espera a que pare
SPEND_S = 12.0                    # lo que se juzga en cada vuelta: lo que quede, en la siguiente
DIRS_MAX = 96
FILES_MAX = 100_000               # en cada directorio
ENTRY_MAX = 30_000                # y en cada paquete de un directorio
OPEN_MAX = 40                     # avisos sin aceptar a la vez
TOGETHER = 40                     # instalaciones de pip en un aviso
NAMED = 8                         # nombres que se dicen
_ASK = ("import importlib.util as u, json, site, sys\n"
        "print(json.dumps([sys.path, site.getsitepackages(), site.getusersitepackages(), u.MAGIC_NUMBER.hex()]))\n")
_PYTHON = re.compile(r"^(?:platform-)?python3(?:\.\d+)?$")
_WHERE = ("/usr/bin/", "/usr/local/bin/", "/usr/libexec/")
_ELSEWHERE = re.compile(r"(?:^|/)(?:site|user)customize\.py$")

_lock = threading.Lock()
_state: dict = {"next": 0.0, "running": False, "open": None}
_asked: dict[str, tuple] = {}     # lo que dijo cada Python, mientras no cambien él ni lo que mira al arrancar
_wait: dict[tuple, float] = {}    # desde cuándo espera cada entrada
_told: dict[str, tuple] = {}      # lo ya juzgado de una entrada a medias: {marca: veredicto}


def _store():
    return config.state_dir() / STORE


def reset() -> None:
    """Las pruebas: como recién arrancado."""
    _state.update(next=0.0, running=False, open=None)
    for d in (_asked, _wait, _told):
        d.clear()


# ── dónde busca ──────────────────────────────────────────────────────────────
def _sig(path: str) -> list | None:
    from arx.modules import fsworker
    st = fsworker.stat(path)
    return [st["dev"], st["ino"], st["size"], st["mtime_ns"], st["ctime_ns"]] if st else None


def _steers(exe: str) -> list[str]:
    """Los ficheros que, junto a un Python, le cambian dónde busca."""
    at = os.path.dirname(exe)
    return [exe + "._pth", f"{at}/pyvenv.cfg", f"{os.path.dirname(at)}/pyvenv.cfg"]


def _intact(path: str) -> str | None:
    """El paquete que instaló ese fichero, si sigue como lo instaló. NoAnswer si el gestor de paquetes no contesta."""
    from arx.modules import pkgdb, provenance
    pkg = pkgdb.owner(path)
    return pkg if pkg and provenance.intact(path, pkg) is True else None


def interpreters() -> dict[str, dict]:
    """{ruta: {path, site, magic, steers}} de cada Python instalado por un paquete y sin cambiar."""
    from arx.modules import fsworker, procid
    names: dict[str, list[str]] = {}
    for d in _WHERE:
        for path in fsworker.glob(d + "*python3*") or []:
            if _PYTHON.match(os.path.basename(path)) and (real := fsworker.realpath(path)):
                names.setdefault(real, []).append(path)
    out = {}
    for real, every in sorted(names.items()):
        steers = sorted({s for p in (real, *every) for s in _steers(p)})
        key = (repr(_sig(real)), repr([_sig(s) for s in steers]))
        if real not in _asked or _asked[real][0] != key:
            said = None
            if procid.trusted_file(real) is not None and _intact(real) and not any(_sig(s) for s in steers):
                said = _ask(real)
            _asked[real] = (key, said)
        said = _asked[real][1]
        out[real] = {**(said or {"path": [], "site": [], "magic": ""}), "steers": steers}
    for gone in [p for p in _asked if p not in names]:
        _asked.pop(gone)
    return out


def _ask(exe: str) -> dict | None:
    """Lo que dice él: -I y -S, para que no lea el entorno ni ejecute lo que haya en esos directorios."""
    try:
        r = runcmd.run([exe, "-I", "-S", "-c", _ASK], capture_output=True, text=True, timeout=20, cwd="/",
                       env={"PATH": "/usr/bin:/bin", "HOME": _home(0) or "/root", "LC_ALL": "C.UTF-8"})
        path, site, user, magic = json.loads(r.stdout)
        ok = [p for p in (*path, *site, user) if isinstance(p, str) and p.startswith("/")]
        return {"path": list(dict.fromkeys(ok)), "site": [p for p in (*site, user) if p in ok], "magic": str(magic)}
    except Exception as _err:  # noqa: BLE001 - no contesta: se mira donde es costumbre
        vitals.swallowed("pymods._ask", _err)
        return None


def _home(uid) -> str | None:
    import pwd
    try:
        return pwd.getpwuid(int(uid)).pw_dir
    except (KeyError, ValueError, TypeError, OverflowError):
        return None


def _running(proc: str = "/proc") -> set[tuple]:
    """(ejecutable, con qué ruta se le llamó, uid) de cada Python que corre para root o sin sesión de nadie, en el sistema."""
    from arx.modules import containers, privwatch
    out = set()
    try:
        pids = [p for p in os.listdir(proc) if p.isdigit()]
    except OSError:
        return out
    for p in pids:
        try:
            exe = os.readlink(f"{proc}/{p}/exe").removesuffix(" (deleted)")
            if not _PYTHON.match(os.path.basename(exe)):
                continue
            uid = os.stat(f"{proc}/{p}").st_uid
            if uid != 0 and privwatch._loginuid(int(p), proc) is not None or containers.of_process(int(p)):
                continue
            with open(f"{proc}/{p}/cmdline", "rb") as f:
                argv0 = os.fsdecode(f.read(4096).split(b"\0")[0])
            if argv0 and not argv0.startswith("/") and "/" in argv0:
                argv0 = os.path.normpath(os.path.join(os.readlink(f"{proc}/{p}/cwd"), argv0))
        except OSError:
            continue
        out.add((exe, argv0 if argv0.startswith("/") else None, uid))
    return out


def places(pythons: dict[str, dict]) -> dict[str, str]:
    """{directorio, zip o fichero: "system", de un Python instalado, o "program", de uno que corre}, con su ruta real."""
    from arx.modules import fsworker, secretreads
    out: dict[str, str] = {}
    site: list[tuple[str, str]] = []

    def add(path, kind):
        real = fsworker.realpath(path) or path
        if len(out) < DIRS_MAX and real not in out:
            out[real] = kind
            if os.path.basename(real) in fsworker._SITES:
                site.append((real, kind))
    for exe, said in pythons.items():
        for p in said["path"] or secretreads._lib_dirs(exe, None, 0):
            for one in (fsworker.glob(p) or []) if "*" in p else [p]:
                add(one, "system")
    for exe, argv0, uid in sorted(_running(), key=repr):
        for p in secretreads._lib_dirs(exe, argv0, uid):
            for one in fsworker.glob(p) or []:
                add(one, "program")
    for d, _kind in list(site):            # lo que añaden sus .pth: una línea que es una ruta
        for pth in fsworker.glob(f"{glob.escape(d)}/*.pth", limit=256) or []:
            got = fsworker.read(pth, 1 << 16)
            for line in textlines(got[1].decode("utf-8", "replace")) if got else ():
                line = line.strip()
                if line and not line.startswith(("#", "import ", "import\t")):
                    to = os.path.normpath(os.path.join(d, line))
                    if fsworker.stat(to):
                        add(to, "program")
    return out


# ── qué es lo que cambió ─────────────────────────────────────────────────────
def _split(marks: str) -> set[str]:
    from arx.modules.fsworker import MARK
    return {marks[i:i + MARK] for i in range(0, len(marks), MARK)}


def _records(d: str) -> dict[str, tuple]:
    """{ruta: (nombre==versión, sha256, tamaño)} de lo que pip apuntó en cada RECORD de ese directorio."""
    from arx.modules import fsworker
    out: dict[str, tuple] = {}
    for rec in fsworker.glob(f"{glob.escape(d)}/*.dist-info/RECORD", limit=8192) or []:
        name = os.path.basename(os.path.dirname(rec))[:-len(".dist-info")]
        name, _, ver = name.rpartition("-")
        got = fsworker.read(rec, 8 << 20)
        try:
            rows = list(csv.reader(textlines(got[1].decode("utf-8", "replace")))) if got else []
        except csv.Error:
            continue
        for row in rows:
            if len(row) >= 3 and row[1].startswith("sha256="):
                try:
                    sha = base64.urlsafe_b64decode(row[1][7:] + "=" * (-len(row[1][7:]) % 4)).hex()
                except ValueError:
                    continue
                out[os.path.normpath(os.path.join(d, row[0]))] = (f"{name}=={ver}", sha, row[2])
    return out


def _source(path: str) -> str | None:
    """La fuente de un bytecode de `__pycache__`; None si no es uno de esos."""
    at = os.path.dirname(path)
    if os.path.basename(at) != "__pycache__" or not path.endswith(".pyc"):
        return None
    return os.path.join(os.path.dirname(at), os.path.basename(path).split(".")[0] + ".py")


class _Later(Exception):
    """No dio tiempo, o sigue cambiando: se sigue en la siguiente vuelta."""


def _judge(files: list, until: float, by: dict[str, str]) -> None:
    """Pone en _told el veredicto de cada fichero: ("ok",), ("code", sha256 o None, paquete o None) si no es de un paquete o no
    está como lo dejó, ("kept",) el bytecode que no es de su fuente, ("unread", versión) el que no se puede comparar.
    _Later si no dio tiempo."""
    from arx.modules import fsworker, pkgdb
    todo = [f for f in files if f[3] not in _told]
    owners = pkgdb.owners([f[1] for f in todo])
    pairs: dict[str, list] = {}
    for path, real, sig, mark in todo:
        if time.monotonic() > until:
            raise _Later
        pkg = owners.get(real)
        if pkg and _as_installed(real, pkg, sig):
            _told[mark] = ("ok",)
            continue
        source = _source(path)
        if source and fsworker.stat(source):
            head = fsworker.read(path, 4)
            pairs.setdefault(head[1].hex() if head else "", []).append((path, source, sig, mark))
            continue
        if source:
            _told[mark] = ("ok",)          # sin su fuente al lado Python no lo mira
            continue
        got = fsworker.file_hash(path) if sig else None
        if got and [got["st"][k] for k in ("dev", "ino", "size", "mtime_ns", "ctime_ns")] != sig[:5]:
            raise _Later
        _told[mark] = ("code", (got or {}).get("hex"), pkg)
    ours = _magic()
    for magic, every in pairs.items():
        for i in range(0, len(every), 200):
            left = until - time.monotonic()
            if left <= 0:
                raise _Later
            some = every[i:i + 200]
            got = fsworker.kept([[c, s] for c, s, _sig_, _m in some], None if magic == ours else by.get(magic), magic, left)
            for (_path, source, sig, mark), (is_it, seen) in zip(some, got or []):
                if seen is not None and seen != sig[:5]:
                    raise _Later
                _told[mark] = ("ok",) if is_it or is_it is None and _with_its_package(source, sig) else \
                    ("unread", magic) if is_it is None else ("kept",)
            if len(got or []) < len(some):
                raise _Later


def _as_installed(path: str, pkg: str, sig: list | None) -> bool:
    """¿Está como lo dejó su paquete? De uno que no trae resúmenes, si nació al instalarlo."""
    from arx.modules import pkgtx, provenance
    ok = provenance.intact(path, pkg)
    if ok is None and sig and not provenance._md5sums_files(pkg):
        ok = pkgtx.transaction(pkg, sig[4] / 1e9) is not None
    return ok is True


def _magic() -> str:
    import importlib.util
    return importlib.util.MAGIC_NUMBER.hex()


def _with_its_package(source: str, sig: list) -> bool:
    """¿Lo escribió la instalación del paquete de su fuente, que sigue como la dejó?"""
    from arx.modules import pkgtx
    pkg = _intact(source)
    return bool(pkg and pkgtx.transaction(pkg, sig[4] / 1e9) is not None)


# ── los avisos ───────────────────────────────────────────────────────────────
def _digest(parts) -> str:
    return hashlib.sha256(repr(sorted(parts)).encode("utf-8", "surrogateescape")).hexdigest()[:24]


def _names(names: list[str]) -> str:
    more = len(names) - NAMED
    return ", ".join(names[:NAMED]) + (tr(" and {n} more", n=more) if more > 0 else "")


def _finding(sev: str, item: str, detail: str, why: str, paths: list[str]) -> dict:
    return {"sev": sev, "kind": KIND, "set": SET, "item": item, "detail": detail, "why": why,
            "target": {"path": paths[0]} if paths else {}, "fp_key": f"{KIND}|{item}", "paths": paths[:NAMED]}


def _shadowed(path: str, d: str, dirs: list[str]) -> str | None:
    """Lo que ese módulo tapa en otro directorio de los de siempre (la biblioteca estándar, los de un paquete)."""
    from arx.modules import fsworker
    top = path[len(d):].strip("/").split("/")[0].split(".")[0]
    for other in dirs:
        if other != d:
            for name in (f"{other}/{top}", f"{other}/{top}.py"):
                if fsworker.stat(name) and _intact(f"{name}/__init__.py" if not name.endswith(".py") else name):
                    return name
    return None


def _tell(d: str, files: list, known: set[str], dirs: list[str]) -> list[dict]:
    """Los avisos de lo que cambió en un directorio: [[ruta, a dónde lleva, firma, marca]…], ya juzgado."""
    out, records, dists, loose, kept, unread = [], None, {}, [], [], {}
    for path, _real, _sig_, mark in files:
        told = _told.get(mark, ("ok",))
        if told[0] == "code":
            records = _records(d) if records is None else records
            name, sha, _size = records.get(path, (None, None, None))
            if name and sha == told[1] and not told[2]:
                dists.setdefault(name, []).append((path[len(d):], sha))
            else:
                loose.append((path, told[1], told[2]))
        elif told[0] == "kept":
            kept.append(path)
        elif told[0] == "unread":
            unread.setdefault(told[1], []).append(path)
    loose = [x for x in loose if not (_ELSEWHERE.search(x[0]) and os.path.dirname(x[0]) == d)]   # eso lo dice integrity
    new = sorted(f"{name}@{_digest(parts)}" for name, parts in dists.items())
    new = [n for n in new if f"{d}|{n}" not in known]
    for i in range(0, len(new), TOGETHER):
        some = new[i:i + TOGETHER]
        names = [n.partition("@")[0].replace("==", " ") for n in some]
        out.append(_finding("med", f"pip|{d}|" + ",".join(some),
                            tr("Python packages installed with pip in {dir}, after the baseline: {names}", dir=d,
                               names=_names(names)),
                            tr("Python programs of this server load from there, also the ones of root. What is installed "
                               "matches what pip wrote down; whether it is what you asked for, only you know. If it was "
                               "you, accept it (arx accept)"),
                            [f"{d}/{n.partition('@')[0].replace('==', '-')}.dist-info" for n in some]))
    if loose:
        paths = sorted(x[0] for x in loose)
        changed = sorted(p for p, _sha, pkg in loose if pkg)
        hides = next((x for x in (_shadowed(p, d, dirs) for p in paths[:NAMED]) if x), None)
        why = tr("no package installed it, nor pip as it is now, and every Python program that imports it runs it, also the "
                 "ones of root. If it is yours, accept it (arx accept): it is told again only if it changes")
        if changed:
            why += "  · " + tr("Of a package, and not as it installed it: {names}", names=_names(changed))
        if hides:
            why += "  · " + tr("It has the same name as {path}, which is of a package", path=hides)
        out.append(_finding("high", f"loose|{d}|{_digest([(p, s) for p, s, _pkg in loose])}",
                            tr("new or changed Python code in {dir}: {names}", dir=d,
                               names=_names([p[len(d):].strip("/") or p for p in paths])), why, paths))
    if kept:
        out.append(_finding("high", f"kept|{d}|{_digest(kept)}",
                            tr("saved Python bytecode that is not what its source compiles to: {names}",
                               names=_names(sorted(kept))),
                            tr("Python loads it instead of the source if its date matches. Delete it and Python writes it "
                               "again; if it comes back, look for who writes it"), sorted(kept)))
    for magic, paths in sorted(unread.items()):
        out.append(_finding("low", f"unread|{d}|{magic}",
                            tr("in {dir} there is saved Python bytecode ({n}) that Arx cannot compare with its source", dir=d,
                               n=len(paths)),
                            tr("it is of a Python that no package of this server installed, or too big. Arx does not take it as "
                               "good; if that Python is yours, accept it (arx accept)"), sorted(paths)))
    return [f for f in out if f["item"] not in known]


def _known(sets: dict) -> set[str]:
    """Lo aceptado; de cada grupo de instalaciones, también cada una."""
    out = set(sets.get(SET) or ())
    for item in list(out):
        if item.startswith("pip|"):
            d, _, every = item[4:].rpartition("|")
            out |= {f"{d}|{one}" for one in every.split(",")}
    return out


def _first(d: str, tree: dict) -> list[str]:
    """Las entradas de un directorio que no son de un paquete: para decir qué se da por bueno."""
    from arx.modules import fsworker, pkgdb
    one = {}
    for name in sorted(tree)[:2000]:
        if name != "__pycache__":
            path = f"{d}/{name}" if os.path.basename(d) != name else d
            one[path] = fsworker.realpath(path) or path
    owners = pkgdb.owners(one.values())
    return [p for p, real in one.items() if not owners.get(real)]


def look(sets: dict, learning: bool = False, maturing: bool = False, now: float | None = None) -> bool:
    """Una vuelta: compara, y guarda lo visto y lo que haya que decir. True si algo quedó a medias. `learning`: aún se aprende
    la base, y lo que hay es lo normal; `maturing`: lo que instala pip, también."""
    from arx.modules import baseline, fsworker, response
    now = time.time() if now is None else now
    until = time.monotonic() + SPEND_S
    pythons = interpreters()
    by = {p["magic"]: exe for exe, p in pythons.items() if p["magic"]}
    where = places(pythons)
    where.update({s: "system" for p in pythons.values() for s in p["steers"]})
    with config.locked("python_modules"):
        saved = config.read_json(_store(), {}) or {}
        dirs = saved.get("dirs") if isinstance(saved.get("dirs"), dict) else {}
        still = [f for f in saved.get("open") or [] if isinstance(f, dict) and f.get("sev") != "info"
                 and not str(f.get("item")).startswith("crowd|")]      # si sigue siendo así, sale otra vez
        for d in dirs:                     # los de un programa que ahora no corre se siguen mirando
            where.setdefault(d, "program")
        known, fresh, half, adopted, again = _known(sets), [], False, [], set()
        start = learning or SET not in sets
        lost = not start and not dirs
        for d, kind in where.items():
            tree = fsworker.tree(d, limit=FILES_MAX)
            if tree is None:
                vitals.swallowed("pymods.look", ValueError(f"{d}: could not be looked at"))
                continue
            if tree is False:
                fresh.append(_finding("low", f"crowd|{d}", tr("{dir} has more Python files than Arx compares ({n})", dir=d,
                                                              n=FILES_MAX), tr("what changes in it is not told"), [d]))
                continue
            before = dirs.get(d)
            if start or lost or before is None and kind == "program":
                if not learning and tree:
                    adopted += _first(d, tree)
                dirs[d] = tree
                continue
            before = dict(before or {})
            changed: list = []
            for name in sorted(tree):
                if before.get(name) == tree[name]:
                    _wait.pop((d, name), None)
                    continue
                try:
                    files, marks = _entry(d, name, _split(before.get(name, "")), until, by, now)
                    changed += files
                    before[name] = marks or tree[name]
                    _wait.pop((d, name), None)
                except _Later:
                    half = True
            for name in [n for n in before if n not in tree]:
                before.pop(name)
            dirs[d] = before
            fresh += _tell(d, changed, known, [p for p, k in where.items() if k == "system"])
            for f in changed:
                _told.pop(f[3], None)
                again.add(f[0])
        if maturing:
            for f in [f for f in fresh if f["item"].startswith("pip|")]:
                if baseline.accept(SET, f["item"]):
                    fresh.remove(f)
                    response.record({"kind": "adopted_while_maturing", "sev": "info",
                                     "detail": tr("new {kind} adopted while the baseline matures: {item}", kind=KIND,
                                                  item=f["item"][:300])})
        if adopted:
            fresh.append(_finding("med" if lost else "info", f"adopted|{_digest(adopted)}",
                                  tr("Python code that no package installed was already there, and Arx takes it as normal: "
                                     "{names}", names=_names(adopted)),
                                  tr("from now on, Arx tells what changes in the directories Python loads from. Look at them "
                                     "once: if one is not yours, find out who put it there") +
                                  ("  · " + tr("What Arx knew about them was gone, and it starts again") if lost else ""),
                                  adopted))
        items = {f["item"] for f in fresh}
        still = [f for f in still if f.get("item") not in known | items and        # sigue ahí, y no se ha vuelto a juzgar
                 any(p not in again and fsworker.stat(p, follow=False) for p in f.get("paths") or ())]
        every = (still + fresh)[-OPEN_MAX:]
        new = {"dirs": dirs, "open": every}
        if new != saved:
            config.write_json(_store(), new, soft=True)
        if start and not learning:
            baseline.adopt_items(SET, [])
    with _lock:
        _state["open"] = every
    return half


def _entry(d: str, name: str, seen: set[str], until: float, by: dict, now: float) -> tuple[list, str]:
    """Los ficheros de una entrada que no estaban así, ya juzgados, y las marcas de todos. _Later si aún no se puede."""
    from arx.modules import fsworker
    from arx.modules.response import policy
    got = fsworker.tree(d, only=name, limit=ENTRY_MAX)
    if got is None:
        raise _Later
    if got is False:
        return [[f"{d}/{name}", f"{d}/{name}", None, _crowd(d, name)]], ""
    every = got.get(name) or []
    files = [f for f in every if f[3] not in seen]
    since = _wait.setdefault((d, name), time.monotonic())
    last = max((at for f in files if f[2] for at in f[2][4::5]), default=0) / 1e9      # el ctime, y el del enlace
    if time.monotonic() - since < WAIT_MAX_S and (0 <= now - last < QUIET_S or policy._package_manager_running()):
        raise _Later
    _judge(files, until, by)
    return files, "".join(sorted(f[3] for f in every))


def _crowd(d: str, name: str) -> str:
    """Un paquete con más ficheros de los que se comparan: cuenta como código que no se pudo leer."""
    mark = _digest([(d, name)])
    _told[mark] = ("code", None, None)
    return mark


# ── el barrido ───────────────────────────────────────────────────────────────
def sweep(base: dict, sets: dict) -> list[dict]:
    """Lo que hay que decir ahora; y si toca mirar, en un hilo aparte."""
    from arx.modules import baseline, sensors
    if not sensors._is_root():
        return []
    learning = not (base.get("meta") or {}).get("sealed")
    known = _known(sets)
    with _lock:
        if _state["open"] is None:
            saved = config.read_json(_store(), {}) or {}
            _state["open"] = [f for f in saved.get("open") or [] if isinstance(f, dict) and f.get("item")]
        due = not _state["running"] and time.monotonic() >= _state["next"]
        _state["running"] = _state["running"] or due
        said = [{k: v for k, v in f.items() if k != "paths"} for f in _state["open"] if f["item"] not in known]
    if due:
        threading.Thread(target=_go, args=(dict(sets), learning, baseline.in_maturation(base)), name="arx-pymods",
                         daemon=True).start()
    return said


def _go(sets: dict, learning: bool, maturing: bool) -> None:
    began, half = time.monotonic(), False
    if len(_told) > FILES_MAX:
        _told.clear()
    try:
        half = look(sets, learning, maturing)
    except Exception as _err:  # noqa: BLE001 - el gestor de paquetes no contesta, un cerrojo ocupado: en la siguiente
        vitals.swallowed("pymods._go", _err)
        half = True
    spent = time.monotonic() - began
    with _lock:
        _state.update(running=False, next=time.monotonic() + (AGAIN_S if half else max(EVERY_S, spent * SHARE)))
