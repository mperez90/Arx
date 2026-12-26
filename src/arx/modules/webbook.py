"""The book of routes: who wrote each executable file of a web root, and when it was first requested.

A script that the web server itself wrote and that someone calls for the first time weeks later is the same fact as one called
the same day. The book keeps it without a deadline, across restarts, bounded and shared out (what one writer or one site fills
does not push out the rest), and sealed like every other state.

What it keeps of a request is only the time of the first one: never the address, the parameters or the count.

An entry: [who, uid, program, written at, first requested at, signature?, born, gone]
  who      «web», «session», «other», «unknown» or «before» (it was there when Arx started looking)
  born     [at, account, risky?] when the web server itself created it; None otherwise
  gone     when it was seen to be no longer on the disk; None while it is there
"""
from __future__ import annotations

import collections
import os
import sys
import threading
import time

from arx import config
from arx.modules import fusefence, vitals, webworkers

BOOK_MAX = 20000
BOOK_EACH = 4000             # of one root and one kind of writer
FRESH_TTL_S = 24 * 3600      # while it is recent every call counts; afterwards, the first one
SAVE_EVERY_S = 300.0
CHECK_PER_SWEEP = 400        # files looked for on the disk per sweep
GONE_KEEP_S = 30 * 86400
QUIET_MAX = 8192
BLANK_S = 600.0              # a root that is empty or missing says nothing about its files until this long

WHO, UID, EXE, AT, FIRST, SIG, BORN, GONE = range(8)

_files = webworkers.Shares(BOOK_MAX, BOOK_EACH)
_quiet: collections.OrderedDict = collections.OrderedDict()    # {(dirección, ¿servida?): None}: ya vista, sin nada que contar
_quiet_for: dict = {"roots": None, "there": None, "puts": 0}
_lock = threading.RLock()
_kept: dict = {"path": None, "dirty": False, "soon": False, "saved": 0.0, "turn": [], "blank": {}}


def _path():
    return config.state_dir() / "webbook.json"


def reset() -> None:
    with _lock:
        _files.clear()
        _quiet.clear()
        _kept.update(path=None, dirty=False, soon=False, saved=0.0, turn=[], blank={})


def _num(v) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def _good(e) -> bool:
    return (isinstance(e, list) and len(e) == 8 and isinstance(e[WHO], str) and (e[AT] is None or _num(e[AT])) and
            (e[FIRST] is None or _num(e[FIRST])) and (e[GONE] is None or _num(e[GONE])) and
            (e[BORN] is None or (isinstance(e[BORN], list) and len(e[BORN]) == 3 and _num(e[BORN][0]))))


def _load() -> None:
    """Con el candado puesto. Una vez por estado: lo que ya se apuntó en memoria manda."""
    path = str(_path())
    if _kept["path"] == path:
        return
    _kept["path"] = path
    got = config.read_json(_path(), {})
    roots = got.get("files") if isinstance(got, dict) else None
    for root, mine in (roots if isinstance(roots, dict) else {}).items():
        for rel, e in (mine if isinstance(mine, dict) else {}).items():
            if _good(e) and root + rel not in _files._who:
                _put(root + rel, root, e)


def _put(path: str, root: str, e: list) -> None:
    if isinstance(e[EXE], str):
        e[EXE] = sys.intern(e[EXE])
    _files.put(path, (root, e), (root, e[WHO], bool(e[SIG])))
    _quiet_for["puts"] += e[WHO] != "before"
    at = path.find("/")
    while _quiet and at >= 0:        # lo que se pide como cualquiera de sus finales se vuelve a mirar
        _quiet.pop((path[at:], True), None)
        _quiet.pop((path[at:], False), None)
        at = path.find("/", at + 1)
    _kept["dirty"] = True


def _root_of(path: str) -> str:
    try:
        from arx.modules import webroots
        return next((r for r in webroots.known_roots() if path.startswith(r.rstrip("/") + "/")), os.path.dirname(path))
    except Exception as _err:  # noqa: BLE001 - sin las raíces, su directorio
        vitals.swallowed("webbook._root_of", _err)
        return os.path.dirname(path)


def wrote(path: str, root: str, who: str | None, uid: int | None, exe: str | None, now: float | None = None,
          sig: bool = False) -> None:
    """Alguien acaba de escribir ese fichero. Si ya se había pedido, consta cuándo; si lo creó el servidor web, también."""
    now = time.time() if now is None else now
    with _lock:
        _load()
        old = _files.get(path)
        first, born = (old[1][FIRST], old[1][BORN]) if old else (None, None)
        if old and old[1][GONE] is not None:
            first = born = None      # volvió: es otro fichero
        _put(path, root, [who or "unknown", uid, exe, round(now), first, bool(sig), born, None])


def born(path: str, user: str | None = None, now: float | None = None, risky: bool = True, root: str | None = None) -> None:
    """Un script que el servidor web acaba de crear."""
    now = time.time() if now is None else now
    with _lock:
        _load()
        old = _files.get(path)
        root = root or (old[0] if old else _root_of(path))
        e = list(old[1]) if old else ["web", None, None, round(now), None, bool(risky), None, None]
        e[WHO], e[SIG], e[BORN], e[GONE] = "web", bool(risky), [now, user, bool(risky)], None
        _put(path, root, e)
        _kept["soon"] = True


def recent(path: str, now: float | None = None) -> tuple | None:
    """(cuándo, cuenta, ¿con firma?) del que creó el servidor web hace menos de FRESH_TTL_S."""
    now = time.time() if now is None else now
    with _lock:
        _load()
        e = _files.get(path)
    b = e[1][BORN] if e else None
    return tuple(b) if b and now - b[0] <= FRESH_TTL_S else None


def asked(path: str, now: float) -> tuple | None:
    """Alguien pide ese fichero: si es la primera vez, consta. Devuelve (cuándo, cuenta, ¿con firma?, ¿tarde?) si lo creó el
    servidor web y esta petición es noticia: todas las del primer día; después, solo la primera, y si sigue siendo suyo."""
    with _lock:
        _load()
        hit = _files.get(path)
        if hit is None:
            return None
        e = hit[1]
        first = e[FIRST] is None
        if first:
            e[FIRST] = round(now)
            _kept["dirty"] = True
        b = e[BORN]
        if b is None:
            return None
        if now - b[0] <= FRESH_TTL_S:
            return (*b, False)
        return (*b, True) if first and e[WHO] == "web" else None


def known(path: str) -> bool:
    with _lock:
        _load()
        return path in _files._who


def quiet(url: str, ok: bool, roots: list[str], there: frozenset) -> bool:
    """¿Se pidió ya esa dirección, con las mismas raíces y los mismos scripts, sin nada que contar en ninguna? Vale hasta
    que se escriba uno de esos ficheros: así una petición repetida no cuesta más cuantos más sitios haya."""
    with _lock:
        if _quiet_for["there"] is not there or _quiet_for["roots"] != roots:
            _quiet.clear()
            _quiet_for.update(roots=list(roots), there=there)
        return (url, ok) in _quiet


def puts() -> int:
    return _quiet_for["puts"]


def is_quiet(url: str, ok: bool, since: int) -> None:
    """`since`: puts() de antes de mirarla. Si entretanto se escribió algo, no consta."""
    with _lock:
        if _quiet_for["puts"] != since:
            return
        while len(_quiet) >= QUIET_MAX:
            _quiet.popitem(last=False)
        _quiet[(url, ok)] = None


def among(paths: list[str]) -> set[str]:
    """Los que constan de esos, de una vez."""
    with _lock:
        _load()
        return {p for p in paths if p in _files._who}


def seen_before(path: str, root: str, now: float) -> None:
    """Se pide uno que ya estaba cuando Arx empezó a mirar."""
    with _lock:
        _load()
        if path not in _files._who:
            _put(path, root, ["before", None, None, None, round(now), False, None, None])


def story(path: str) -> dict | None:
    """Lo que consta de un fichero, para quien lo cuenta."""
    with _lock:
        _load()
        hit = _files.get(path)
    if hit is None:
        return None
    e = hit[1]
    return {"writer": e[WHO], "uid": e[UID], "program": e[EXE], "written": e[AT], "first_request": e[FIRST],
            **({"gone": e[GONE]} if e[GONE] is not None else {})}


def vanished(since: float) -> list[dict]:
    """Los que creó el servidor web, se pidieron y ya no están en el disco desde `since`."""
    with _lock:
        _load()
        return [{"path": p, "root": hit[0], "written": hit[1][BORN][0], "user": hit[1][BORN][1],
                 "first_request": hit[1][FIRST], "gone": hit[1][GONE]}
                for mine in _files._by.values() for p, hit in mine.items()
                if hit[1][GONE] is not None and hit[1][GONE] >= since and hit[1][BORN] and hit[1][FIRST] is not None]


def annotate(findings: list[dict]) -> list[dict]:
    """Añade a los hallazgos de un script quién lo escribió y cuándo se pidió por primera vez."""
    for f in findings:
        if f.get("kind") in ("webshell_file", "web_script_modified", "webshell_invoked") and isinstance(f.get("target"), dict):
            path = f["target"].get("path")
            if isinstance(path, str) and (told := story(path)):
                f["target"]["route"] = told
    return findings


def _blank(root: str, now: float) -> bool:
    """¿Acaba de quedarse vacía (o sin montar) esa raíz, con más de un fichero suyo aquí? Entonces no se han borrado: no
    están ahora. De una que podría no contestar no se deduce nada."""
    if fusefence.risky(root):
        return True
    try:
        with os.scandir(root) as it:
            empty = next(iter(it), None) is None
    except OSError:
        empty = True
    if not empty:
        _kept["blank"].pop(root, None)
        return False
    if sum(len(mine) for share, mine in _files._by.items() if share[0] == root) < 2:
        return False
    return 0 <= now - _kept["blank"].setdefault(root, now) < BLANK_S


def check(now: float | None = None, share: int = CHECK_PER_SWEEP) -> None:
    """Unos cuantos por barrido: los que ya no están. De los que no creó el servidor web no queda nada que contar."""
    now = time.time() if now is None else now
    with _lock:
        _load()
        if not _kept["turn"]:
            _kept["turn"] = list(_files._who)
        turn, _kept["turn"] = _kept["turn"][-share:], _kept["turn"][:-share]
        held = [(p, _files.get(p)) for p in turn]
    blank: dict[str, bool] = {}
    for path, hit in held:
        if hit is None:
            continue
        root, e = hit
        try:
            os.lstat(path)
            gone = False
        except (FileNotFoundError, NotADirectoryError):
            gone = True
        except OSError:
            continue
        if gone:
            if root not in blank:
                blank[root] = _blank(root, now)
            if blank[root]:
                continue
        with _lock:
            now_hit = _files.get(path)
            if now_hit is None or now_hit[1] is not e or not gone:
                continue
            if e[BORN] is None or (e[GONE] is not None and now - e[GONE] > GONE_KEEP_S):
                _files.pop(path)
                _kept["dirty"] = True
            elif e[GONE] is None:
                e[GONE] = round(now)
                _kept["dirty"] = True


def flush(now: float | None = None, force: bool = False) -> bool:
    """Lo deja en el disco: al momento si el servidor web creó algo; lo demás, cada SAVE_EVERY_S."""
    now = time.time() if now is None else now
    with _lock:
        _load()
        if not _kept["dirty"] or not (force or _kept["soon"] or not 0 <= now - _kept["saved"] < SAVE_EVERY_S):
            return False
        out: dict[str, dict] = {}
        for mine in _files._by.values():
            for p, (root, e) in mine.items():
                if p.startswith(root):
                    out.setdefault(root, {})[p[len(root):]] = list(e)
        _kept.update(dirty=False, soon=False, saved=now)
    config.write_json(_path(), {"files": out}, soft=True)
    return True
