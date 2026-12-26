"""Arx · pymods: los módulos que Python carga de sus propios directorios y que no puso un paquete (0.1.2).

Un fichero en un directorio donde Python busca (`sys.path`) corre dentro de cada programa de Python que lo importe, también
en los de root. Aquí se compara lo que hay con lo que había al sellar la base:

  · Dónde: lo que recorre cada Python del sistema según dónde está y su versión (la biblioteca estándar, su zip, los
    directorios de paquetes y el de la cuenta de root), lo que dicen su `pyvenv.cfg`, su `._pth` y los `.pth`, y lo mismo
    de los Python que están corriendo para root o para un servicio (entornos virtuales, conda). Se deduce leyendo: no se
    ejecuta ninguno. test_0112_donde_busca_python lo compara con lo que dicen los de verdad.
  · Qué: `.py`, `.so` y `.pyc`, y los ficheros que cambian dónde busca un Python (`pyvenv.cfg` y `._pth` junto a él, y el zip
    de la biblioteca estándar). Los `.pth`, `sitecustomize.py` y `usercustomize.py` los sigue integrity.
  · De lo nuevo o cambiado no se dice: lo que un paquete instaló y sigue como lo instaló, y el bytecode que sale de compilar
    su fuente. Lo que casa con lo que pip apuntó en su RECORD se dice una vez por instalación: medio si se vio correr a pip
    (piprun) o si el RECORD ya estaba al sellar la base; alto si no. Lo demás, alto. Lo que se da por normal se recuerda
    por su contenido: cambiarle el dueño o los permisos, o volver a dejarlo como estaba, no es un cambio.

Lo que cambia se mira cuando lleva un minuto quieto y ningún gestor de paquetes está a medias. El recorrido va en un hilo
aparte, y lo que hay que leer de cada fichero, en el trabajador de fsworker.
"""
from __future__ import annotations

import base64
import csv
import glob
import hashlib
import os
import re
import sys
import threading
import time

from arx import config
from arx.i18n import tr
from arx.modules import piprun, vitals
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
DIRS_MAX = 1024                   # sitios donde mirar, contando los que aún no existen
FILES_MAX = 100_000               # en cada directorio
ENTRY_MAX = 30_000                # y en cada paquete de un directorio
OPEN_MAX = 40                     # avisos sin aceptar a la vez
TOGETHER = 40                     # instalaciones de pip en un aviso
NAMED = 8                         # nombres que se dicen
SUMS_MAX = 40_000                 # ficheros de los que se recuerda el contenido
RUNS = 64                         # las veces que corrió un instalador que se recuerdan
RUN_S = 1800.0                    # lo que puede tardar en escribir lo que instala
_PYTHON = re.compile(r"^(?:platform-)?python3?(?:\.\d+)?t?$")
_VERSION = re.compile(r"(3\.\d+t?)$")
_WHERE = ("/usr/bin/", "/usr/local/bin/", "/usr/libexec/")
_ELSEWHERE = re.compile(r"(?:^|/)(?:site|user)customize\.py$")

_lock = threading.Lock()
_state: dict = {"next": 0.0, "running": False, "open": None, "crowded": False, "cut": False}
_wait: dict[tuple, float] = {}    # desde cuándo espera cada entrada
_told: dict[str, tuple] = {}      # lo ya juzgado de una entrada a medias: {marca: veredicto}


def _store():
    return config.state_dir() / STORE


def reset() -> None:
    """Las pruebas: como recién arrancado."""
    _state.update(next=0.0, running=False, open=None, crowded=False, cut=False)
    for d in (_wait, _told):
        d.clear()


# ── dónde busca ──────────────────────────────────────────────────────────────
def _steers(exe: str) -> list[str]:
    """Los ficheros que, junto a un Python, le cambian dónde busca."""
    at = os.path.dirname(exe)
    return [exe + "._pth", f"{at}/pyvenv.cfg", f"{os.path.dirname(at)}/pyvenv.cfg", f"{at}/pybuilddir.txt",
            f"{at}/Modules/Setup.local"]


def _intact(path: str) -> str | None:
    """El paquete que instaló ese fichero, si sigue como lo instaló. NoAnswer si el gestor de paquetes no contesta."""
    from arx.modules import pkgdb, provenance
    pkg = pkgdb.owner(path)
    return pkg if pkg and provenance.intact(path, pkg) is True else None


def _every(pattern: str) -> list[str]:
    """Lo que casa con el patrón; si no se pudo mirar todo, cuenta como que hay más de lo que se compara."""
    from arx.modules import fsworker
    hits = fsworker.glob_all(pattern, FILES_MAX)
    if hits is not None and fsworker.was_cut(hits):
        _state["cut"] = True
    return hits or []


def interpreters() -> dict[str, list[str]]:
    """{ruta real: los nombres que tiene} de cada Python de los directorios de órdenes del sistema."""
    from arx.modules import fsworker
    out: dict[str, list[str]] = {}
    for d in _WHERE:
        for path in sorted(_every(d + "*python3*")):
            if _PYTHON.match(os.path.basename(path)) and (real := fsworker.realpath(path)):
                out.setdefault(real, []).append(path)
    return out


def _lines(path: str) -> list[str]:
    from arx.modules import fsworker
    got = fsworker.read(path, 1 << 16)
    return [line.strip() for line in textlines(got[1].decode("utf-8", "replace"))] if got else []


def search(exe: str, names, uid) -> tuple[list[str], list[str]]:
    """(dónde busca, los ficheros que se lo cambian) de ese Python, al que se llama por `names`, corriendo para `uid`: los
    sitios que él recorre, existan o no. Sin preguntárselo: por dónde está, por su versión y por esos ficheros."""
    from arx.modules import secretreads
    every = dict.fromkeys(p for p in (exe, *names) if p)
    steers = list(dict.fromkeys(s for p in every for s in _steers(p)))
    ver = next((m.group(1) for p in every if (m := _VERSION.search(os.path.basename(p)))), None)
    at, out = list(dict.fromkeys(os.path.dirname(p) for p in every)), []
    for path in steers:
        if path.endswith("._pth"):
            out += [os.path.normpath(os.path.join(os.path.dirname(path), ln)) for ln in _lines(path)
                    if ln and not ln.startswith(("#", "import "))]
        elif path.endswith("pyvenv.cfg"):
            conf = {k.strip().lower(): v.strip() for k, eq, v in (ln.partition("=") for ln in _lines(path)) if eq}
            if conf.get("home", "").startswith("/"):
                at.append(os.path.normpath(conf["home"]))          # el Python del que salió el entorno
            if ver is None and (m := re.match(r"3\.\d+", conf.get("version") or conf.get("version_info") or "")):
                ver = m.group()
    base = f"python{ver}" if ver else "python3"
    for d in dict.fromkeys(at):
        # su prefijo, y antes su propio directorio, que también mira
        out += [p for near in (f"{d}/{base}", f"{d}/bin/{base}") for p in secretreads._lib_dirs(near, None, uid)]
    if ver:
        num = ver.replace(".", "")
        for prefix in dict.fromkeys(["/usr", "/usr/local", *(p for d in at for p in (os.path.dirname(d), d))]):
            out += [f"{prefix.rstrip('/')}/{lib}/python{n}.zip" for lib in ("lib", "lib64")
                    for n in dict.fromkeys((num, num.rstrip("t")))]
    return list(dict.fromkeys(out)), steers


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


def places(pythons: dict[str, list[str]]) -> dict[str, str]:
    """{directorio, zip o fichero: "system", de un Python del sistema, o "program", de uno que corre}, con su ruta real. Los
    del sistema y los de root, primero: si no caben todos (`_state["crowded"]`), los que faltan son de otras cuentas."""
    from arx.modules import fsworker
    out: dict[str, str] = {}
    site: list[tuple[str, str]] = []

    def add(path, kind):
        real = fsworker.realpath(path) or path
        if real not in out:
            out[real] = kind
            if os.path.basename(real) in fsworker._SITES:
                site.append((real, kind))
    for kind, every in (("system", [(exe, names, 0) for exe, names in sorted(pythons.items())]),
                        ("program", [(exe, [argv0], uid) for exe, argv0, uid in
                                     sorted(_running(), key=lambda r: (r[2] != 0, repr(r)))])):
        for exe, names, uid in every:
            if len(out) > DIRS_MAX:
                break
            dirs, steers = search(exe, names, uid)
            for p in dirs:
                for one in _every(p) if "*" in p else [p]:
                    add(one, kind)
            for p in steers:
                out.setdefault(p, kind)
    asked = 0
    for d, _kind in list(site):            # lo que añaden sus .pth: una línea que es una ruta
        for pth in _every(f"{glob.escape(d)}/*.pth"):
            for line in _lines(pth):
                if line and not line.startswith(("#", "import ", "import\t")):
                    asked += 1
                    to = os.path.normpath(os.path.join(d, line))
                    if asked <= DIRS_MAX and fsworker.stat(to):
                        add(to, "program")
    _state["crowded"] = asked > DIRS_MAX or len(out) > DIRS_MAX or _state["cut"]
    return out


# ── qué es lo que cambió ─────────────────────────────────────────────────────
def _split(marks: str) -> set[str]:
    from arx.modules.fsworker import MARK
    return {marks[i:i + MARK] for i in range(0, len(marks), MARK)}


def _records(d: str) -> tuple[dict[str, tuple], dict[str, tuple]]:
    """({ruta: (nombre==versión, sha256)} de lo que pip apuntó en cada RECORD de ese directorio, {nombre==versión: (ese RECORD,
    cuándo se escribió, su sha256)}). _Later si ahora no se pueden ver todas."""
    from arx.modules import fsworker
    out: dict[str, tuple] = {}
    lists: dict[str, tuple] = {}
    recs = fsworker.glob_all(f"{glob.escape(d)}/*.dist-info/RECORD", FILES_MAX)
    if recs is None or fsworker.was_cut(recs):      # sin todas las listas, lo de un paquete parecería de nadie
        vitals.swallowed("pymods._records", ValueError(f"{d}: could not be looked at"))
        raise _Later
    for rec in recs:
        name = os.path.basename(os.path.dirname(rec))[:-len(".dist-info")]
        name, _, ver = name.rpartition("-")
        got = fsworker.read(rec, 8 << 20)
        try:
            rows = list(csv.reader(textlines(got[1].decode("utf-8", "replace")))) if got else []
        except csv.Error:
            continue
        if got:
            lists[f"{name}=={ver}"] = (rec, got[0]["st"]["ctime_ns"] / 1e9, hashlib.sha256(got[1]).hexdigest())
        for row in rows:
            if len(row) >= 3 and row[1].startswith("sha256="):
                try:
                    sha = base64.urlsafe_b64decode(row[1][7:] + "=" * (-len(row[1][7:]) % 4)).hex()
                except ValueError:
                    continue
                out[os.path.normpath(os.path.join(d, row[0]))] = (f"{name}=={ver}", sha)
    return out, lists


def _ran(runs: list, since: float, records: dict, lists: dict, sums: dict, known: set[str]) -> list[float]:
    """Cuándo corrió un instalador de los que valen: el de un paquete, uno que ya estaba cuando ese directorio se dio por
    normal (`since`), o el que puso allí una instalación que también se vio, o que se aceptó."""
    from arx.modules import fsworker
    good: dict[tuple, bool] = {}
    for _at, exe, born in runs:
        if (exe, born) not in good:
            ok = born is not None and born < since or bool(_intact(exe))
            name, sha = records.get(exe, (None, None))
            if not ok and name:
                was = sums.get(lists[name][0])
                ok = bool(was and was[0] == lists[name][2] and (len(was) > 2 or _normal(sums, known, *lists[name][::2]))
                          and (fsworker.file_hash(exe) or {}).get("hex") == sha)
            good[(exe, born)] = ok
    return [at for at, exe, born in runs if good[(exe, born)]]


def _source(path: str) -> str | None:
    """La fuente de un bytecode de `__pycache__`; None si no es uno de esos."""
    at = os.path.dirname(path)
    if os.path.basename(at) != "__pycache__" or not path.endswith(".pyc"):
        return None
    return os.path.join(os.path.dirname(at), os.path.basename(path).split(".")[0] + ".py")


class _Later(Exception):
    """No dio tiempo, o sigue cambiando: se sigue en la siguiente vuelta."""


def _normal(sums: dict, known: set[str], path: str, sha: str | None) -> bool:
    """¿Es, byte a byte, lo que ya se dio por normal: lo que había al sellar la base, o lo que se aceptó?"""
    was = sums.get(path)
    return bool(sha and was and was[0] == sha and (not was[1] or was[1] in known))


def _judge(files: list, until: float, sums: dict, known: set[str]) -> None:
    """Pone en _told el veredicto de cada fichero: ("ok",), ("code", sha256 o None, paquete o None) si no es de un paquete o no
    está como lo dejó, ("kept",) el bytecode que no es de su fuente, ("unread", sha256 o None) el que no se puede comparar
    porque es de otra versión de Python. _Later si no dio tiempo."""
    from arx.modules import fsworker, pkgdb
    todo = [f for f in files if f[3] not in _told]
    owners = pkgdb.owners([f[1] for f in todo])
    pairs: list = []

    def sha(path, sig):
        got = fsworker.file_hash(path) if sig else None
        if got and [got["st"][k] for k in ("dev", "ino", "size", "mtime_ns", "ctime_ns")] != sig[:5]:
            raise _Later
        return (got or {}).get("hex")
    for path, real, sig, mark in todo:
        if time.monotonic() > until:
            raise _Later
        pkg, source = owners.get(real), _source(path)
        if pkg and _as_installed(real, pkg, sig):
            _told[mark] = ("ok",)
        elif source and fsworker.stat(source):
            pairs.append((path, source, sig, mark, pkg))
        elif source:
            _told[mark] = ("ok",)          # sin su fuente al lado Python no lo mira
        else:
            got = sha(path, sig)
            _told[mark] = ("ok",) if _normal(sums, known, path, got) else ("code", got, pkg)
    for i in range(0, len(pairs), 200):
        left = until - time.monotonic()
        if left <= 0:
            raise _Later
        some = pairs[i:i + 200]
        got = fsworker.kept([[p[0], p[1]] for p in some], left) or []
        for (path, source, sig, mark, pkg), (is_it, seen) in zip(some, got):
            if seen is not None and seen != sig[:5]:
                raise _Later
            if is_it is None and not _with_its_package(source, sig):
                it = sha(path, sig)
                _told[mark] = ("ok",) if _normal(sums, known, path, it) else ("code", it, pkg) if pkg else ("unread", it)
            else:
                _told[mark] = ("kept",) if is_it is False else ("ok",)
        if len(got) < len(some):
            raise _Later


def _as_installed(path: str, pkg: str, sig: list | None) -> bool:
    """¿Está como lo dejó su paquete? De uno que no trae resúmenes, si nació al instalarlo."""
    from arx.modules import pkgtx, provenance
    ok = provenance.intact(path, pkg)
    if ok is None and sig and not provenance._md5sums_files(pkg):
        ok = pkgtx.transaction(pkg, sig[4] / 1e9) is not None
    return ok is True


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


def _tell(d: str, files: list, known: set[str], dirs: list[str], runs: list, since: float,
          sums: dict) -> list[dict]:
    """Los avisos de lo que cambió en un directorio: [[ruta, a dónde lleva, firma, marca]…], ya juzgado. `runs`: cuándo corrió
    un instalador; `since`: cuándo se dio por normal lo que había; `sums`: el contenido de lo ya visto (aquí se le suma lo que
    se dice)."""
    out: list[dict] = []
    told = [(path, sig, _told.get(mark, ("ok",))) for path, _real, sig, mark in files]
    records, lists = _records(d) if any(t[0] == "code" for _p, _s, t in told) else ({}, {})
    dists: dict[str, dict] = {}
    of: dict[str, str] = {}                # la fuente, y a qué instalación pertenece ("" si a ninguna)
    loose, kept = [], []
    for path, sig, what in told:
        if what[0] == "code":
            name, sha = records.get(path, (None, None))
            if name and sha == what[1] and not what[2] and _normal(sums, known, lists[name][0], lists[name][2]):
                continue                   # como lo apuntó una instalación que ya se dio por buena
            if name and sha == what[1] and not what[2]:
                one = dists.setdefault(name, {"parts": [], "other": [], "last": 0.0})
                one["parts"].append((path[len(d):], sha))
                one["last"] = max(one["last"], sig[4] / 1e9)
                of[path] = name
            elif not (_ELSEWHERE.search(path) and os.path.dirname(path) == d):     # eso lo dice integrity
                loose.append((path, what[1], what[2]))
                of[path] = ""
        elif what[0] == "kept":
            kept.append(path)
    each = {name: f"{name}@{_digest(one['parts'])}" for name, one in dists.items()}
    items = {name: item for name, item in each.items() if f"{d}|{item}" not in known}
    alone, other = [], []                  # el bytecode de otra versión: con lo que cambió su fuente, o por su cuenta
    for path, _sig, what in told:
        if what[0] == "unread":
            name = of.get(_source(path) or "")
            (other if name == "" else dists[name]["other"] if name in items else alone).append((path, what[1]))
    ran = _ran(runs, since, records, lists, sums, known) if items else []

    def seen(name):
        at, last = lists[name][1], dists[name]["last"]
        return at < since or any(t - 2 <= min(at, last) and max(at, last) <= t + RUN_S for t in ran)
    for sure in (True, False):
        some_of = sorted(n for n in items if seen(n) is sure)
        for i in range(0, len(some_of), TOGETHER):
            some = some_of[i:i + TOGETHER]
            names = _names([n.replace("==", " ") for n in some])
            if sure:
                detail = tr("Python packages installed with pip in {dir}, after the baseline: {names}", dir=d, names=names)
                why = tr("Python programs of this server load from there, also the ones of root. What is installed matches what "
                         "pip wrote down; whether it is what you asked for, only you know. If it was you, accept it "
                         "(arx accept)")
            else:
                detail = tr("Python packages in {dir} that say pip installed them, and Arx did not see it run: {names}", dir=d,
                            names=names)
                why = tr("they match the list next to them (RECORD), but whoever puts files there can write that list too. "
                         "Python programs of this server load from there, also the ones of root. If it was you, accept it "
                         "(arx accept)")
                if blind := piprun.blind():
                    why += "  · " + tr("Arx does not see here with which arguments each Python starts ({why}): only an installer "
                                       "run by its own name (pip, uv) counts as seen", why=blind)
            out.append(_finding("med" if sure else "high", f"pip|{d}|" + ",".join(items[n] for n in some), detail,
                                why + _uncompared(sum(len(dists[n]["other"]) for n in some)),
                                [f"{d}/{n.replace('==', '-')}.dist-info" for n in some]))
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
                               names=_names([p[len(d):].strip("/") or p for p in paths])), why + _uncompared(len(other)), paths))
    if kept:
        out.append(_finding("high", f"kept|{d}|{_digest(kept)}",
                            tr("saved Python bytecode that is not what its source compiles to: {names}",
                               names=_names(sorted(kept))),
                            tr("Python loads it instead of the source if its date matches. Delete it and Python writes it "
                               "again; if it comes back, look for who writes it"), sorted(kept)))
    if alone:
        paths = sorted(p for p, _sha in alone)
        out.append(_finding("med", f"unread|{d}|{_digest(alone)}",
                            tr("new saved Python bytecode that Arx cannot compare with its source: {names}",
                               names=_names(paths)),
                            tr("its source did not change, and it is of another version of Python than the one Arx runs on, or "
                               "too big. Python loads it instead of the source if its date matches. Delete it and Python writes "
                               "it again; if it was you, accept it (arx accept)"), paths))
    for n, item in each.items():
        _note(sums, lists[n][0], lists[n][2], f"{d}|{item}", seen(n))
        for path, sha in dists[n]["other"]:
            _note(sums, path, sha, f"{d}|{item}")
    for path, sha in [x[:2] for x in loose] + other:
        _note(sums, path, sha, f"loose|{d}|{_digest([(p, s) for p, s, _pkg in loose])}")
    for path, sha in alone:
        _note(sums, path, sha, f"unread|{d}|{_digest(alone)}")
    return [f for f in out if f["item"] not in known]


def _note(sums: dict, path: str, sha: str | None, item: str, seen: bool = False) -> None:
    if sha and (path in sums or len(sums) < SUMS_MAX):
        sums[path] = [sha, item, 1] if seen else [sha, item]


def _uncompared(n: int) -> str:
    return "  · " + tr("{n} of its compiled files (.pyc) are of another version of Python, and Arx cannot compare them with "
                       "their source", n=n) if n else ""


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


def _learn(d: str, tree: dict, sums: dict, began: float, done: str, until: float) -> str | bool:
    """Apunta el contenido de lo que se dio por normal en un directorio (en `began`) y no es de un paquete, mientras siga como
    estaba. Hasta qué entrada llegó: True, a la última."""
    from arx.modules import fsworker
    names = [os.path.basename(p) for p in _first(d, tree)]
    try:
        records, lists = _records(d) if names else ({}, {})
    except _Later:
        return done
    if done == "":
        for rec, at, sha in lists.values():
            if at < began:
                _note(sums, rec, sha, "")
    for name in names:
        if name <= done:
            continue
        if time.monotonic() > until:
            return done
        got = fsworker.tree(d, only=name, limit=ENTRY_MAX)
        was = _split(tree[name]) if name in tree else set()
        for path, _real, sig, mark in (got or {}).get(name) or []:
            ours = path.endswith(".pyc") and f".{sys.implementation.cache_tag}." in os.path.basename(path)
            if sig and mark in was and path not in records and not ours:
                it = fsworker.file_hash(path)
                if it and it["st"]["ctime_ns"] == sig[4]:
                    _note(sums, path, it.get("hex"), "")
        done = name
    return True


def look(sets: dict, learning: bool = False, maturing: bool = False, now: float | None = None) -> bool:
    """Una vuelta: compara, y guarda lo visto y lo que haya que decir. True si algo quedó a medias. `learning`: aún se aprende
    la base, y lo que hay es lo normal; `maturing`: lo que instala pip, también."""
    from arx.modules import baseline, fsworker, response
    now = time.time() if now is None else now
    until = time.monotonic() + SPEND_S
    _state["cut"] = False
    where = places(interpreters())
    with config.locked("python_modules"):
        saved = config.read_json(_store(), {}) or {}
        dirs = saved.get("dirs") if isinstance(saved.get("dirs"), dict) else {}
        still = [f for f in saved.get("open") or [] if isinstance(f, dict) and f.get("sev") != "info"
                 and not str(f.get("item")).startswith("crowd|")]      # si sigue siendo así, sale otra vez
        here = set(where)
        for d in dirs:                     # los de un programa que ahora no corre se siguen mirando
            where.setdefault(d, "program")
        known, fresh, half, adopted, again = _known(sets), [], False, [], set()
        start = learning or SET not in sets
        lost = not start and not dirs
        since = now if start or lost else float(saved.get("since") or 0.0)
        runs = [r for r in saved.get("runs") or [] if isinstance(r, list) and len(r) == 3]
        runs += [r for r in piprun.runs() if r not in runs]
        runs = [r for r in runs if now - r[0] < RUN_S + 2 * WAIT_MAX_S + EVERY_S * 6][-RUNS:]
        sums, taken = ({}, {}) if start or lost else (dict(saved.get("sums") or {}), dict(saved.get("taken") or {}))
        if _state["crowded"]:
            fresh.append(_finding("low", "crowd|dirs", tr("the Pythons that are running load from more directories than Arx "
                                                          "compares ({n})", n=DIRS_MAX),
                                  tr("what changes in the rest is not told"), []))
        for d, kind in where.items():
            began = time.time()
            tree = fsworker.tree(d, limit=FILES_MAX)
            if tree is None:
                vitals.swallowed("pymods.look", ValueError(f"{d}: could not be looked at"))
                continue
            if tree is False:
                fresh.append(_finding("low", f"crowd|{d}", tr("{dir} has more Python files than Arx compares ({n})", dir=d,
                                                              n=FILES_MAX), tr("what changes in it is not told"), [d]))
                continue
            before = dirs.get(d)
            if not tree and d not in here and before is not None and not fsworker.stat(os.path.dirname(d)):
                dirs.pop(d), taken.pop(d, None)       # el programa ya no corre, y su entorno se borró
                continue
            if start or lost or before is None and kind == "program":
                if not learning and tree:
                    adopted += _first(d, tree)
                    taken[d] = [began, ""]
                dirs[d] = tree
                continue
            before = dict(before or {})
            changed: list = []
            for name in sorted(tree):
                if before.get(name) == tree[name]:
                    _wait.pop((d, name), None)
                    continue
                try:
                    files, marks = _entry(d, name, _split(before.get(name, "")), until, now, sums, known)
                    changed += files
                    before[name] = marks or tree[name]
                    _wait.pop((d, name), None)
                except _Later:
                    half = True
            for name in [n for n in before if n not in tree]:
                before.pop(name)
            if changed:
                try:
                    fresh += _tell(d, changed, known, [p for p, k in where.items() if k == "system"], runs,
                                   (taken.get(d) or [since])[0], sums)
                except _Later:
                    half = True            # sigue como cambiado: se juzga otra vez en la siguiente vuelta
                    continue
            dirs[d] = before
            for f in changed:
                _told.pop(f[3], None)
                again.add(f[0])
        for d in [d for d, (_at, done) in taken.items() if done is not True and d in dirs]:
            taken[d] = [taken[d][0], _learn(d, dirs[d], sums, *taken[d], until)]
            half = half or taken[d][1] is not True
        if maturing:
            for f in [f for f in fresh if f["item"].startswith("pip|") and f["sev"] == "med"]:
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
        new = {"dirs": dirs, "open": every, "since": since, "runs": runs, "sums": sums, "taken": taken}
        if new != saved:
            config.write_json(_store(), new, soft=True)
        if start and not learning:
            baseline.adopt_items(SET, [])
    with _lock:
        _state["open"] = every
    return half


def _entry(d: str, name: str, seen: set[str], until: float, now: float, sums: dict,
           known: set[str]) -> tuple[list, str]:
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
    _judge(files, until, sums, known)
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
    piprun.start()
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
