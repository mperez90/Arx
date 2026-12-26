"""Pages, JavaScript and application code that change outside a deployment.

What a visitor's browser runs is in files that carry no server-side code, so nothing about them looks like a web shell. What
tells an edit from an intrusion is who writes and what arrives with it: the site's own server process adding a script from an
address the site never used, not a person who logged in, git, rsync, a CI runner or a panel that replaces a whole plugin
(webdeploy tells those from what is on the disk, not from the name of the program).

Two ways in: the write notices of webrce (who, with what program) and a walk that never ends, a part per sweep, for what came
by renaming or while Arx was stopped. Writes are judged by package once they settle. The first lap of a root only learns: which
outside addresses it uses, and how many scripts each page loads. Files are read bounded, never what visitors send or receive.
"""
from __future__ import annotations

import hashlib
import os
import re
import stat
import threading
import time

from arx import config, fsname, fswalk
from arx.modules import fusefence, statsig, vitals, webapps, webdeploy, webroots, webworkers

PAGE_EXT = re.compile(r"\.(?:html?|xhtml|shtml|[cm]?js)$", re.I)
READ_MAX = 512 * 1024
READS = 300                  # files read per sweep, over every root
READ_BYTES = 12 << 20
LOOKS = 3000                 # entries looked at per sweep by the walk
BLOB_MAX = 4 << 20           # and of a file of a repository, to tell whether it is the one of its commit
DEBT_MAX = 40 * LOOKS        # what a sweep went over that number is paid by the next ones
CPU_S = 0.5                  # processor time per sweep for reading and looking
WIDE = 200                   # a folder with this many files and no page is not listed again until it changes
WIDE_MAX = 2000
BLANK_S = 7 * 86400          # a root that is empty or cannot be listed for this long is another site
AWAY_S = 14 * 86400          # a root nobody serves for this long is forgotten
SETTLE_S, SETTLE_MAX_S = 45.0, 300.0
YIELD_S = 1800.0             # a batch longer than a sweep lets the short ones go first for this long
PENDING_MAX, PENDING_EACH = 12000, 4000
PAGES_ROOT, PAGES_MAX = 8000, 30000
ORIGINS_MAX = 512
BULK = webdeploy.BULK        # existing pages rewritten together
USUAL_S = 30 * 86400         # rewriting many pages at once is usual there
PER_SWEEP = 20
SAVE_EVERY_S = 300.0
TELL_EVERY_S = 3600.0
NOTE_EVERY_S = 7 * 86400.0   # and what an update explains
STABLE_S = 86400             # an address that came with an update belongs to its package for this long, then to the site
LATE_MAX = 200               # findings that wait for the next sweep
MADE_MAX = 256               # folders where the site builds files of its own
SKIP_DIRS = frozenset({"node_modules", ".git", ".svn", ".hg", "site-packages", "__pycache__", "bower_components"})

_HOST = r"(?:https?:|wss?:)?\\?/\\?/([a-z0-9][a-z0-9.-]{1,252}\.[a-z0-9-]{2,63}|\d{1,3}(?:\.\d{1,3}){3})(?=[:/\\\"'`?#\s>]|$)"
_LOADS = re.compile(r"(?:<script\b[^>]{0,400}?\bsrc\s*=\s*|<iframe\b[^>]{0,400}?\bsrc\s*=\s*|<form\b[^>]{0,400}?\baction\s*=\s*|"
                    r"\b(?:fetch|importScripts|import|sendBeacon|WebSocket|EventSource|getScript)\s*\(\s*|"
                    r"\.(?:src|action)\s*=\s*|\.open\s*\(\s*[\"'`][A-Z]{3,7}[\"'`]\s*,\s*|\bfrom\s+)\\?[\"'`]?" + _HOST, re.I)
_QUOTED = re.compile(r"[\"'`]" + _HOST, re.I)
_NETWORK = re.compile(r"\b(?:fetch|sendBeacon|XMLHttpRequest|WebSocket|importScripts|createElement\s*\(\s*[\"'`]script|"
                      r"new\s+Image)\b", re.I)
_TAG = re.compile(r"<script\b", re.I)
_TITLE = re.compile(r"<title[^>]{0,200}>([^<]{0,300})", re.I)
_DECODES = r"(?:(?:window|self|globalThis)\s*\.\s*)?(?:atob|unescape|decodeURIComponent|String\s*\.\s*fromCharCode)\s*\("
_RUN = r"\b(?:eval|Function|execScript)\s*\(\s*"
_ODD = re.compile(_RUN + r"(?:" + _DECODES + r"|function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k|[\"'](?:\\x[0-9a-f]{2}){8})|"
                  r"\bdocument\s*\.\s*write(?:ln)?\s*\(\s*(?:unescape|atob|String\s*\.\s*fromCharCode)\s*\(|"
                  r"\bsetTimeout\s*\(\s*atob\s*\(", re.I)
_DECODED = re.compile(r"([A-Za-z_$][\w$]{0,40})\s*\+?=(?!=)[^;=\n]{0,200}?(?:\batob|\bunescape|\bfromCharCode)\s*\(")
_RUNS_VAR = re.compile(r"\b(?:eval|Function|execScript|document\s*\.\s*write(?:ln)?)\s*\(\s*([A-Za-z_$][\w$]{0,40})\s*[),]")
_SPECIAL = re.compile(r"\.(?:example|test|invalid|local|localhost)$|(?:^|\.)w3\.org$|(?:^|\.)schema\.org$|^127\.", re.I)
_COMPILED = re.compile(r"/(?:\.next|\.nuxt|\.svelte-kit|\.output|\.cache|\.parcel-cache|\.vite|__pycache__)/")
_FRONT = re.compile(r"^/(?:[^/]+/)?(?:index|default|home)\.(?:html?|php|jsp)$", re.I)

INO, CTIME, TAGS, ODD, TITLE, MTIME = range(6)
package = webdeploy.package
_lock = threading.RLock()
_pending: dict[tuple, dict] = {}
_state: dict = {"path": None, "roots": {}, "dirty": False, "saved": 0.0, "n": 0, "debt": 0, "count": 0}
_walks: dict[str, dict] = {}
_wide: dict[str, str] = {}      # carpetas grandes sin páginas: {ruta: su huella}
_told: dict[str, tuple] = {}
_read: list[dict] = []         # tandas leídas que aún no se han juzgado
_late: list[dict] = []


def _path():
    return config.state_dir() / "webpages.json"


def reset() -> None:
    with _lock:
        _pending.clear()
        _walks.clear()
        _told.clear()
        _wide.clear()
        _read.clear()
        _late.clear()
        _state.update(path=None, roots={}, dirty=False, saved=0.0, n=0, debt=0, count=0)


def _dict(d):
    return d.items() if isinstance(d, dict) else ()


def _new() -> dict:
    return {"seeded": False, "since": 0, "origins": {}, "pages": {}, "base": {}, "apart": {}, "made": {}}


def _load() -> dict:
    if _state["path"] != str(_path()):
        _walks.clear()
        got = config.read_json(_path(), {})
        its = {}
        for root, s in (got.items() if isinstance(got, dict) else ()):
            if isinstance(s, dict) and isinstance(s.get("pages"), dict) and isinstance(s.get("origins"), list):
                its[root] = {"seeded": bool(s.get("seeded")), "since": int(s.get("since") or 0),
                             "origins": dict.fromkeys(str(o) for o in s["origins"][:ORIGINS_MAX]),
                             "pages": {p: e if len(e) == 6 else [*e, 0] for p, e in s["pages"].items()
                                       if isinstance(e, list) and len(e) in (5, 6)},
                             **{k: float(s[k]) for k in ("blank", "away", "bulk") if isinstance(s.get(k), (int, float))},
                             "base": webdeploy.loaded(s.get("base")),
                             "apart": {p: v for p, v in _dict(s.get("apart")) if isinstance(v, dict) and
                                       all(isinstance(x, (int, float)) for x in v.values())},
                             "made": {d: 1 for d, _one in _dict(s.get("made"))}}
                if isinstance(s.get("repo"), list) and len(s["repo"]) == 3 and isinstance(s["repo"][2], int):
                    its[root]["repo"] = s["repo"]
        _state.update(path=str(_path()), roots=its, dirty=False, saved=0.0, count=sum(len(s["pages"]) for s in its.values()))
    return _state["roots"]


def _save(now: float) -> None:
    if _state["dirty"] and not 0 <= now - _state["saved"] < SAVE_EVERY_S:
        for s in _state["roots"].values():
            webdeploy.prune(s)
        config.write_json(_path(), {r: {**s, "origins": list(s["origins"])} for r, s in _state["roots"].items()}, soft=True)
        _state.update(dirty=False, saved=now)


def _drop(root: str) -> None:
    s = _state["roots"].pop(root, None)
    _walks.pop(root, None)
    if s is not None:
        _state["count"] -= len(s["pages"])
        _state["dirty"] = True


def _kind(rel: str) -> str:
    """La carpeta y el tipo de un fichero con la huella del contenido en el nombre; vacío si no la lleva."""
    d, _s, name = rel.rpartition("/")
    return f"{d}/*.{name.rpartition('.')[2]}" if webdeploy.built_name(name) else ""


def _forget(s: dict, rels) -> None:
    rels = list(rels)
    webdeploy.left(s, rels)
    many: dict[str, int] = {}
    for k in filter(None, map(_kind, rels)):
        many[k] = many.get(k, 0) + 1
    s["made"].update((k, 1) for k, n in many.items() if n >= 2 and len(s["made"]) < MADE_MAX)
    for rel in rels:
        if s["pages"].pop(rel, None) is not None:
            _state["count"] -= 1
            _state["dirty"] = True


# ── lo que dice un fichero ───────────────────────────────────────────────────
def _odd(text: str) -> bool:
    """¿Descifra un texto y lo ejecuta? Un bundle también crea funciones y descodifica caracteres: solo cuenta que lo uno
    vaya a lo otro."""
    if _ODD.search(text):
        return True
    ran: dict[str, list[int]] = {}
    for m in _RUNS_VAR.finditer(text):
        ran.setdefault(m.group(1), []).append(m.start())
    return bool(ran) and any(0 < at - m.end() <= 4000 for m in _DECODED.finditer(text) for at in ran.get(m.group(1), ()))


def read(data: bytes) -> dict:
    """{loads, names, tags, odd, title}: de qué direcciones de fuera carga o a cuáles envía, cuáles nombra junto a una llamada
    de red, cuántos <script> lleva, si esconde código que ejecuta y su título."""
    text = data.decode("utf-8", "replace")
    loads = {h.lower() for h in _LOADS.findall(text)}
    names = {h.lower() for h in _QUOTED.findall(text)} if _NETWORK.search(text) else set()
    title = _TITLE.search(text)
    return {"loads": {h for h in loads if not _SPECIAL.search(h)}, "names": {h for h in names - loads if not _SPECIAL.search(h)},
            "tags": len(_TAG.findall(text)), "odd": _odd(text),
            "title": hashlib.sha256(title.group(1).strip().encode()).hexdigest()[:12] if title else ""}


# ── lo que se escribe ────────────────────────────────────────────────────────
def note(root: str, path: str, st: os.stat_result, who: str | None, uid: int | None, exe: str | None, pid: int, at: int,
         now: float, web_uids=(), code: bool = False) -> None:
    """Alguien acaba de cerrar esa página o ese fichero de código (lo llama el vigía de webrce). No lee nada."""
    rel = path[len(root.rstrip("/")):]
    if webroots.CACHE_DIRS.search(rel) or "/.git/" in rel or (code and webapps.BUILT.search(rel)):
        return
    if who == "web":
        if webapps.deploying(webworkers._cmdline(pid)):
            who = "other"       # lo lanzó la web, pero no es quien atiende a los visitantes: decide lo que cambió
    elif who != "session" and webapps.member(pid):
        who = "web"
    _add(root, rel, {"who": who, "uid": uid, "exe": exe, "code": code,
                     "own": uid in web_uids or st.st_uid in web_uids}, now)


def _add(root: str, rel: str, ev: dict, now: float) -> None:
    with _lock:
        b = _pending.setdefault((root, package(rel)), {"first": now, "last": now, "items": {}, "done": {}})
        b["last"] = now
        old = b["items"].get(rel)
        if old is None:
            if len(b["items"]) >= PENDING_EACH or _state["n"] >= PENDING_MAX:
                return      # la vuelta lo encontrará: su ctime es otro
            _state["n"] += 1
        elif old.get("who") == "web":
            ev = {**ev, "who": "web", "exe": old.get("exe"), "uid": old.get("uid")}   # si la web lo tocó en la tanda, consta
        b["items"][rel] = ev


def _blob(fd: int, st: os.stat_result, data: bytes, n: int) -> bytes | None:
    """El resumen con el que git conoce ese contenido; de un fichero enorme, ninguno."""
    if st.st_size > BLOB_MAX:
        return None
    h = (hashlib.sha256 if n == 64 else hashlib.sha1)(b"blob %d\0" % st.st_size)
    at = 0
    while data:
        h.update(data)
        at += len(data)
        data = os.pread(fd, 1 << 20, at) if at < st.st_size else b""
    return h.digest() if at == st.st_size else None


def _content(path: str, budget: list, commit: int = 0) -> tuple | None:
    """(qué fichero es, qué dice) y, si la web sale de un repositorio, también su resumen."""
    fd = fusefence.safe_open(path, os.O_RDONLY, follow=False)
    if fd is None:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None
        data = os.pread(fd, READ_MAX, 0)
        blob = (_blob(fd, st, data, commit),) if commit else ()
    except OSError:
        return None
    finally:
        os.close(fd)
    budget[0] -= 1
    budget[1] -= len(data) if not commit else max(len(data), min(st.st_size, BLOB_MAX))
    return (st, read(data), *blob)


def _text(rel: str) -> bool:
    return PAGE_EXT.search(rel) is not None or (webroots.SCRIPT_EXT.search(rel) is not None)


def _full(s: dict) -> bool:
    return len(s["pages"]) >= PAGES_ROOT or _state["count"] >= PAGES_MAX


def _spent(budget: list) -> bool:
    return budget[0] <= 0 or budget[1] <= 0 or time.thread_time() >= budget[2]


def _learn(s: dict, rel: str, st: os.stat_result, got: dict | None, trusted: bool = True) -> None:
    got = got or {"loads": (), "names": (), "tags": 0, "odd": False, "title": ""}
    if rel in s["pages"] or not _full(s):
        _state["count"] += rel not in s["pages"]
        s["pages"][rel] = [st.st_ino, st.st_ctime_ns, got["tags"], int(got["odd"]), got["title"], st.st_mtime_ns]
        _state["dirty"] = True
    if trusted:
        for h in sorted({*got["loads"], *got["names"]} - set(s["origins"])):
            if len(s["origins"]) >= ORIGINS_MAX:
                break
            s["origins"][h] = None
            _state["dirty"] = True


# ── la vuelta ────────────────────────────────────────────────────────────────
def _under(rel: str, tops: set) -> bool:
    while rel:
        rel = rel.rpartition("/")[0]
        if rel in tops:
            return True
    return False


def _close(root: str, s: dict, w: dict, now: float) -> None:
    """La vuelta terminó. Lo que no se vio deja de constar, salvo lo que hay bajo una carpeta que no se pudo leer; y de una
    raíz vacía o ilegible (un montaje que aún no está, un despliegue a medias) no se deduce nada."""
    _walks.pop(root)
    if w["blank"]:
        if not 0 <= now - s.setdefault("blank", now) < BLANK_S:
            _forget(s, list(s["pages"]))
            s.update(_new())
            s["blank"] = now
        _state["dirty"] = True
        return
    s.pop("blank", None)
    top = root.rstrip("/")
    unread = {d[len(top):] for d in (*(d for d, _err in w["bad"]), *w["left"])}
    gone = [p for p in s["pages"] if p not in w["seen"] and not (unread and _under(p, unread))]
    _forget(s, gone)
    if not s["seeded"]:
        webdeploy.head(root, s)
        _state["dirty"] = True
    s.update(seeded=True, since=w["start"])
    for pkg, hosts in list(s["apart"].items()):
        for h in [h for h, at in hosts.items() if not 0 <= now - at < STABLE_S]:
            hosts.pop(h)
            if len(s["origins"]) < ORIGINS_MAX:
                s["origins"][h] = None
            _state["dirty"] = True
        if not hosts:
            s["apart"].pop(pkg)


def _folder(root: str, w: dict, looks: list) -> bool:
    """La siguiente carpeta de la vuelta, con lo que cuesta listarla. False cuando no quedan."""
    try:
        d, subs, files = next(w["it"])
    except StopIteration:
        return False
    at = d[len(root.rstrip("/")):]
    if not at:
        w["blank"] = not subs and not files
    keep = []
    for x in subs:
        if x in SKIP_DIRS or webroots.CACHE_DIRS.search(f"{at}/{x}/"):
            continue
        was = _wide.get(f"{d}/{x}")
        if was is not None:
            looks[0] -= 1
            try:
                if statsig.stamp(os.lstat(f"{d}/{x}")) == was:
                    continue
            except OSError:
                pass
            _wide.pop(f"{d}/{x}", None)
        keep.append(x)
    code = webapps.code_in(d)
    subs[:] = keep
    looks[0] -= 4 + len(files) // 8
    w["rest"] = [f"{d}/{f}" for f in files if _text(f"/{f}") or code(f)]
    if len(files) >= WIDE and not subs and not w["rest"] and at:
        try:
            mark = statsig.stamp(os.lstat(d))
        except OSError:
            mark = None
        if mark and len(_wide) < WIDE_MAX:
            _wide[d] = mark
    return True


def _waiting(root: str, rel: str, st: os.stat_result) -> bool:
    """¿Está ya en una tanda ese fichero, tal como es ahora?"""
    k = (root, package(rel))
    with _lock:
        held = [_pending[k]] if k in _pending else []
    if held and rel in held[0]["items"]:
        return True
    return any(b["done"][rel]["st"].st_ctime_ns == st.st_ctime_ns and b["done"][rel]["st"].st_ino == st.st_ino
               for b in (*held, *(b for b in _read if b["key"] == k)) if rel in b["done"])


def _lap(root: str, s: dict, budget: list, looks: list, now: float, uids) -> None:
    """Avanza la vuelta de una raíz: la primera aprende; las demás encuentran lo que cambió sin aviso."""
    w = _walks.get(root)
    if w is None:
        if fusefence.risky(root):
            return
        bad: list = []
        left: list = []
        w = _walks[root] = {"it": fswalk.tree(root, webroots.DIRS_MAX, unreadable=bad, left=left), "bad": bad, "left": left,
                            "start": time.time_ns(), "seen": set(), "rest": [], "blank": True}
    top = root.rstrip("/")
    while looks[0] > 0 and not _spent(budget):
        if not w["rest"]:
            if not _folder(root, w, looks):
                return _close(root, s, w, now)
            continue
        path = w["rest"].pop()
        rel = path[len(top):]
        looks[0] -= 1
        try:
            st = os.lstat(path)
        except OSError:
            continue
        old = s["pages"].get(rel)
        if old is not None:
            w["seen"].add(rel)
        if not stat.S_ISREG(st.st_mode) or (old is not None and old[INO] == st.st_ino and old[CTIME] == st.st_ctime_ns):
            continue
        known = st.st_ctime_ns < (s["since"] if s["seeded"] else w["start"])
        who = None
        if old is None and s["seeded"] and known:      # ya estaba y no constaba: no cupo, o no se podía leer
            if _full(s):
                continue
            who = webworkers.writer_of(st, path, root)
        if (old is None or not s["seeded"]) and known and who != "web":
            got = _content(path, budget) if _text(rel) else (st, None)
            if got:
                _learn(s, rel, *got)
                w["seen"].add(rel)
            continue
        if not _waiting(root, rel, st):
            who = who or webworkers.writer_of(st, path, root)
            _add(root, rel, {"who": who, "uid": st.st_uid, "exe": None, "own": st.st_uid in uids,
                             "code": webapps.code(path) and not webapps.BUILT.search(rel)}, now)


# ── el juicio ────────────────────────────────────────────────────────────────
def _digest(root: str, s: dict, b: dict, budget: list) -> bool:
    """Lee lo que falta de esa tanda. True cuando está entera."""
    top = root.rstrip("/")
    commit = len(s["repo"][1]) if s.get("repo") else 0
    while True:
        with _lock:
            if not b["items"]:
                return True
            if _spent(budget):
                return False
            rel, ev = b["items"].popitem()
            _state["n"] -= 1
        got = _content(top + rel, budget, commit)
        if got is None:
            continue
        st, said, *blob = got
        old = s["pages"].get(rel)
        if old is not None and old[INO] == st.st_ino and old[CTIME] == st.st_ctime_ns:
            continue
        who = ev["who"] or webworkers.writer_of(st, top + rel, root) or ("web" if ev["own"] and ev["exe"] else "unknown")
        b["done"][rel] = {**ev, "who": who, "st": st, "old": old, "said": said if _text(rel) else None,
                          "blob": blob[0] if blob else None}


def _finding(sev: str, detail: str, why: str, root: str, rel: str, item: str, x: dict, **more) -> dict:
    from arx.modules import webrce
    return {"sev": sev, "kind": "web_page_modified", "set": "web_page_modified", "item": item, "detail": detail, "why": why,
            "target": {"path": root.rstrip("/") + rel, "root": root, "user": webrce._user_of(x["uid"]) if x["uid"] is not None
                       else None, "writer": x.get("exe"), "by": x["who"], **more},
            "fp_key": f"web_page_modified|{root}|{item}" + ("|update" if sev == "info" else "")}


def _hosts(x: dict) -> set:
    return x["said"]["loads"] | x["said"]["names"] if x["said"] else set()


def _generated(s: dict, done: dict) -> set[str]:
    """Los ficheros nuevos que la web escribe con la huella del contenido en el nombre, junto a otros iguales: un agregado o
    un trozo de un paquete compilado, no una página que alguien cambió."""
    new = [r for r, x in done.items() if not x["old"] and webdeploy.built_name(r.rsplit("/", 1)[-1])]
    if not new:
        return set()
    like: dict[str, int] = {}
    kinds = {r: _kind(r) for r in new}
    dirs = {r.rpartition("/")[0] for r in new}
    for r in {*s["pages"], *done}:
        if r.rpartition("/")[0] in dirs and (k := _kind(r)):
            like[k] = like.get(k, 0) + 1
    for k, n in like.items():
        if n >= 3 and len(s["made"]) < MADE_MAX:
            s["made"][k] = 1        # aunque la carpeta se vacíe, lo siguiente que salga ahí es lo mismo
    return {r for r, k in kinds.items() if k in s["made"] or like.get(k, 0) >= 3}


def _count(up: dict, what: str, rels: list[str], done: dict) -> int:
    """Cuántos ficheros de los que ya había traen eso, sumando las tandas anteriores del mismo paquete."""
    n, b = sum(1 for r in rels if done[r]["old"]), up["base"]
    if b is None:
        return n
    e = b["new"].get(what)
    if e is None:
        if len(b["new"]) >= webdeploy.HOSTS_MAX:
            return n
        e = b["new"][what] = [0, 0, rels[0]]
    e[0] += n
    return e[0]


def _told_before(up: dict, but=()) -> list[str]:
    """Lo que se avisó cuando ese paquete estaba a medias y que, ahora que está entero, es de la actualización."""
    if not up["full"] or up["base"] is None:
        return []
    return [w for w, e in up["base"]["new"].items()
            if e[1] and w not in but and (up["others"] or webdeploy.alone(up, e[0]))]


def _judge(root: str, s: dict, pkg: str, done: dict, spread: dict, disk, up: dict, now: float = 0.0) -> list[dict]:
    from arx.i18n import tr
    out: list[dict] = []
    top = root.rstrip("/")
    # lo que hizo una persona o el administrador, y lo que el servidor web no pudo crear, no se mira
    mine = {r: x for r, x in done.items() if x["who"] == "web" or (x["who"] in ("other", "unknown") and x["own"])}
    app = {r for r, x in mine.items() if x["who"] == "web" and webapps.unpacked(top + r, root)}
    mine = {r: x for r, x in mine.items() if r not in app}
    web = {r: x for r, x in mine.items() if x["who"] == "web"}
    work = {r for r in mine if _COMPILED.search(r)} | _generated(s, web)      # lo que la web compila al trabajar
    new: dict[str, list] = {}
    built: dict[str, list] = {}
    usual = {*s["origins"], *s["apart"].get(pkg, ())}
    for rel, x in sorted(mine.items()):
        for h in sorted(_hosts(x) - usual):
            (built if rel in work else new).setdefault(h, []).append(rel)
    part = sum(1 for x in web.values() if x["said"] is not None and x["old"]) >= BULK
    expected = tr("if you expected that update there is nothing to do: from now on it is part of what Arx knows of this site. "
                  "If nobody updated anything, look at those files and at who wrote them")
    halfway = tr("other files of the same package are changing too: if it is an update, Arx will say so when it is whole. If "
                 "nobody is updating it, look at that file and at who wrote it: this runs in the browser of every visitor")
    held, told = set(), set()
    brought: dict[str, str] = {}
    for h, rels in new.items():
        by_web = [r for r in rels if r in web]
        x = mine[(by_web or rels)[0]]
        there = spread.setdefault((root, h), {})
        for r in rels:
            there.setdefault(r, bool(mine[r]["old"]))
        same = _count(up, h, rels, mine)
        held.add(h)
        if disk.explained(up, mine, rels, same):
            brought[h] = rels[0]
            continue
        loads = any(h in mine[r]["said"]["loads"] for r in rels)
        odd = any(mine[r]["said"]["odd"] and not (mine[r]["old"] or [0] * 5)[ODD] for r in rels)
        wide = len({package(r) for r, was in there.items() if was}) >= 3 or (len(rels) >= 3 and len(rels) * 2 >= len(done))
        told.update(rels)
        loose = part or webroots.UPLOAD_DIRS.search(rels[0]) is not None
        way = webdeploy.under_way(up, same)
        if up["base"] and h in up["base"]["new"]:
            up["base"]["new"][h][1:] = [1, rels[0]]
        sev = "high" if by_web and (loads or odd) and (wide or not loose) else "med"
        if way and sev == "high":
            sev, up["base"]["new"][h][1:] = "med", [2, by_web[0]]       # si no llega a completarse, sube
        where = fsname.shown(top + rels[0])
        out.append(_finding(
            sev, tr("the web server put {host}, an outside address that this site never used, in {path}", host=h, path=where)
            if by_web else
            tr("{path} now uses {host}, an outside address that this site never used, and no person or deployment wrote it",
               host=h, path=where), halfway if way else
            tr("code or data that goes to an outside address from a page runs in the browser of every visitor: that is how "
               "card numbers and passwords are taken from a site. Look at that file and at who wrote it; if the change is "
               "yours: arx accept"), root, rels[0], h, x, host=h, count=len(rels), sample=[top + r for r in rels[:5]]))
    for h in _told_before(up, new) if done else ():
        if h and h not in usual:
            brought[h] = up["base"]["new"][h][2]
            held.add(h)
    for h in brought:
        if up["base"] and h in up["base"]["new"]:
            up["base"]["new"][h][1] = 0
        if sum(map(len, s["apart"].values())) < ORIGINS_MAX:
            s["apart"].setdefault(pkg, {})[h] = now       # de ese paquete, no de toda la web, hasta que lleve un tiempo ahí
            _state["dirty"] = True
    if brought:
        hosts = sorted(brought)
        rel, where = brought[hosts[0]], fsname.shown(top + (pkg or "/"))
        out.append(_finding(
            "info", tr("an update of {path} brought {host}, an outside address that this site did not use", path=where,
                       host=hosts[0]) if len(hosts) == 1 else
            tr("an update of {path} brought {n} outside addresses that this site did not use: {hosts}", path=where,
               n=len(hosts), hosts=", ".join(hosts[:5]) + ("…" if len(hosts) > 5 else "")),
            expected, root, rel, hosts[0] if len(hosts) == 1 else top + (pkg or "/"), mine.get(rel) or next(iter(done.values())),
            host=hosts[0], count=len(hosts), hosts=hosts[:20], sample=[top + r for r in sorted(set(brought.values()))[:5]]))
    for h, rels in built.items():
        if h in new:
            continue
        held.add(h)         # no se aprende: en una página sí sería nuevo
        out.append(_finding(
            "info", tr("{path}, a file that the site builds by itself, uses {host}, which the site did not use",
                       path=fsname.shown(top + rels[0]), host=h),
            tr("a site that compiles or joins its own files repeats in them what its pages and its settings say. Look at "
               "where that address comes from if you do not know it; if it is yours: arx accept"),
            root, rels[0], h, mine[rels[0]], host=h, count=len(rels), sample=[top + r for r in rels[:5]]))
    ours = [r for r in sorted(web) if r not in told and r not in work and web[r]["said"] is not None]
    odd = [r for r in ours if web[r]["said"]["odd"] and not (web[r]["old"] and web[r]["old"][ODD])]
    if odd:
        same = _count(up, "", odd, web)
        calm = disk.explained(up, mine, odd, same)
        way = webdeploy.under_way(up, same)
        if up["base"] and "" in up["base"]["new"]:
            up["base"]["new"][""][1:] = [0 if calm else 1 + way, next((r for r in odd if web[r]["old"]), odd[0])]
        for rel in odd[:1] if calm else odd:
            old, where = web[rel]["old"], fsname.shown(top + rel)
            out.append(_finding(
                "info", tr("an update brought code that is decoded before it runs: {path}", path=where), expected, root, rel,
                top + rel, web[rel], count=len(odd), sample=[top + r for r in odd[:5]]) if calm else _finding(
                "high" if old and not way else "med",
                tr("the web server wrote hidden code that runs by itself in {path}", path=where), halfway if way else
                tr("the file decodes text and runs it: a page of the site has no reason to hide what it does. Compare it "
                   "with your copy; if the change is yours: arx accept"), root, rel, top + rel, web[rel]))
    elif "" in _told_before(up):
        rel = up["base"]["new"][""][2]
        up["base"]["new"][""][1] = 0
        out.append(_finding(
            "info", tr("an update brought code that is decoded before it runs: {path}", path=fsname.shown(top + rel)), expected,
            root, rel, top + rel, done.get(rel) or next(iter(done.values()))))
    changed = [r for r in ours if web[r]["old"] and r not in odd]
    fronts = [r for r in changed if _FRONT.match(r) and web[r]["old"][TITLE] and web[r]["said"]["title"] != web[r]["old"][TITLE]]
    tags = [r for r in changed if not part and r not in fronts and web[r]["said"]["tags"] > web[r]["old"][TAGS]
            and not webroots.SCRIPT_EXT.search(r)]
    for rels, front in ((fronts, True), (tags, False)):
        if not rels or disk.explained(up, mine, rels, len(rels)):
            continue
        for rel in rels:
            where = fsname.shown(top + rel)
            out.append(_finding(
                "med", tr("the web server replaced the front page of the site: {path}", path=where),
                tr("its title is another one and no deployment did it: a defaced site looks like this. Look at the page; "
                   "if the change is yours: arx accept"), root, rel, top + rel, web[rel]) if front else _finding(
                "med", tr("the web server added a script to an existing page: {path}", path=where),
                tr("a page that the server rewrites on its own, with a script it did not have, can be code put in it by "
                   "someone else. Look at what it loads; if the change is yours: arx accept"), root, rel, top + rel, web[rel]))
    again = [r for r in changed if not web[r]["code"]]
    if len(again) >= BULK:
        usual = 0 <= now - s.get("bulk", -USUAL_S) < USUAL_S
        update = disk.explained(up, mine, again, 0)
        if not update:
            s["bulk"] = now
            _state["dirty"] = True
        if not update and not usual and not any(f["sev"] != "info" for f in out):
            out.append(_finding(
                "med", tr("the web server rewrote {n} pages of {root} and it was not an update", n=len(again),
                          root=fsname.shown(root)),
                tr("many pages changed at once by the server itself, without a panel update or a deployment: see what they "
                   "have in common; if the change is yours: arx accept"), root, again[0], root, web[again[0]],
                count=len(again), sample=[top + r for r in again[:5]]))
    code = sorted(r for r, x in web.items() if x["code"] and r not in told and r not in work)
    if code and not any(f["sev"] != "info" for f in out):
        r, calm = code[0], disk.explained(up, mine, code, 0)
        where = fsname.shown(top + r)
        out.append(_finding(
            "info", tr("an update replaced code of the application: {path}", path=where), expected, root, r, top + r, web[r],
            count=len(code), sample=[top + x for x in code[:5]]) if calm else _finding(
            "med", tr("an application rewrote its own code: {path}", path=where) if web[r]["old"] else
            tr("an application wrote new code for itself: {path}", path=where),
            tr("the program that answers the visitors changed what it runs, and no person or deployment did it: it keeps "
               "running after a restart. Compare it with your copy; if it does this on its own: arx accept"),
            root, r, top + r, web[r], count=len(code), sample=[top + x for x in code[:5]]))
    for rel, x in done.items():      # lo avisado no pasa a ser lo normal por estar ahí
        got = x["said"]
        _learn(s, rel, x["st"], got) if not held or got is None else _learn(
            s, rel, x["st"], {**got, "loads": set(got["loads"]) - held, "names": set(got["names"]) - held})
    return out


def _away(its: dict, roots, now: float) -> None:
    """Las raíces que ya nadie sirve se guardan un tiempo (un servicio parado, un montaje que no está) sin mirarlas."""
    served = set(roots)
    for r, s in its.items():
        if r in served:
            if s.pop("away", None) is not None:
                _state["dirty"] = True
        elif "away" not in s:
            s["away"] = now
            _walks.pop(r, None)
            _state["dirty"] = True
    gone = sorted((r for r, s in its.items() if "away" in s), key=lambda r: its[r]["away"])
    for r in gone:
        if not 0 <= now - its[r]["away"] < AWAY_S or _state["count"] >= PAGES_MAX * 0.9:
            _drop(r)


def _gather(its: dict, budget: list, now: float) -> None:
    """Lee las tandas que ya se asentaron, hasta donde llega el gasto de un barrido."""
    with _lock:      # la que no cabe en un barrido cede el paso a las cortas, hasta que ella lleva mucho esperando
        ready = sorted(((len(b["items"]) > READS and 0 <= now - b["first"] < YIELD_S, b["first"], k) for k, b in _pending.items()
                        if now - b["last"] >= SETTLE_S or now - b["first"] >= SETTLE_MAX_S or now < b["first"]))
    for _long, _first, k in ready:
        s = its.get(k[0])
        if s is None:
            with _lock:
                _state["n"] -= len(_pending.pop(k)["items"])
            continue
        if not s["seeded"]:
            continue      # todavía no se sabe qué es lo normal ahí
        if not _digest(k[0], s, _pending[k], budget):
            break
        with _lock:
            b = _pending[k]
            if b["items"]:
                continue
            _pending.pop(k)
        _read.append({"key": k, "done": b["done"], "quiet": not 0 <= now - b["last"] < SETTLE_S, "up": None})


def _judge_read(its: dict, looks: list, now: float) -> list[dict]:
    """Juzga lo leído. Lo que no cabe en el gasto de un barrido espera al siguiente, sin perder nada."""
    limit = time.thread_time() + CPU_S
    out: list[dict] = []
    spread: dict = {}
    disks: dict[str, webdeploy.Disk] = {}
    _read[:] = [b for b in _read if b["key"][0] in its]
    for b in list(_read):   # primero se apunta todo lo que cambió: lo que explica una tanda puede estar en otra
        root, pkg = b["key"]
        s = its[root]
        if b["up"] is None:
            if disks and time.thread_time() >= limit:
                break
            disk = disks.get(root) or disks.setdefault(root, webdeploy.Disk(root, s, looks, _text))
            _state["dirty"] = True
            try:
                b["up"] = disk.track(pkg, b["done"])
            except Exception as _err:  # noqa: BLE001 - se deja esa tanda y lo que se sabía de su paquete: la vuelta la encontrará
                vitals.swallowed("webpages._judge_read", _err)
                _read.remove(b)
                for k in (pkg, webdeploy.CORE):
                    s["base"].pop(k, None)
                continue
        for rel, x in b["done"].items():
            if x["who"] == "web":
                for h in _hosts(x):
                    if h not in s["origins"]:
                        spread.setdefault((root, h), {})[rel] = bool(x["old"])
    n = 0
    while _read and _read[0]["up"] is not None and (n == 0 or time.thread_time() < limit):
        b, n = _read.pop(0), n + 1
        root, pkg = b["key"]
        disk = disks.get(root) or disks.setdefault(root, webdeploy.Disk(root, its[root], looks, _text))
        try:
            out += _judge(root, its[root], pkg, b["done"], spread, disk, b["up"], now)
            disk.settle(pkg, b["up"], b["quiet"])
        except Exception as _err:  # noqa: BLE001 - una tanda que no se entiende no calla las demás
            vitals.swallowed("webpages._judge", _err)
    return out


def _left_over(root: str, s: dict, budget: list, looks: list, now: float) -> list[dict]:
    """Lo que se avisó a la espera de una actualización que no llegó, si sigue ahí."""
    from arx.i18n import tr
    out: list[dict] = []
    queued = {k[1] for k in (*_pending, *(b["key"] for b in _read)) if k[0] == root}
    disk: list = []

    def unread(pkg: str) -> bool:
        if not disk:
            disk.append(webdeploy.Disk(root, s, looks, _text))
        return disk[0].unread(pkg)
    for what, e in webdeploy.unfinished(s, now, queued.__contains__, unread):
        if _spent(budget):
            break
        e[1], _state["dirty"] = 1, True
        path = root.rstrip("/") + e[2]
        got = _content(path, budget)
        if got is None or not (what in got[1]["loads"] | got[1]["names"] if what else got[1]["odd"]):
            continue
        where, x = fsname.shown(path), {"uid": got[0].st_uid, "who": "web"}
        f = _finding(
            "high", tr("{path} still uses {host}, an outside address that this site never used, and the update it looked part of "
                       "never came", path=where, host=what) if what else
            tr("{path} still has hidden code that runs by itself, and the update it looked part of never came", path=where),
            tr("a few files of that package changed and the rest did not: that is not how an update ends. Look at that file and at "
               "who wrote it, because this runs in the browser of every visitor; if the change is yours: arx accept"),
            root, e[2], what or path, x, **({"host": what} if what else {}))
        f["fp_key"] += "|left"
        out.append(f)
    return out


def _join(found: list[dict]) -> list[dict]:
    """Un fichero que trae muchas direcciones es un aviso con la cuenta, no uno por dirección."""
    from arx.i18n import tr
    out: list[dict] = []
    first: dict[tuple, dict] = {}
    for f in found:
        k = (f["sev"], f["target"]["path"], f["why"]) if f["target"].get("host") else None
        if k is None or k not in first:
            out.append(f)
            if k:
                first[k] = f
            continue
        at = first[k]["target"]
        at["hosts"] = [*at.get("hosts", [at["host"]]), f["target"]["host"]]
    for f in first.values():
        n = len(f["target"].get("hosts") or ()) - 1
        if n >= 1 and f["sev"] != "info":
            f["detail"] = tr("{what} (and {n} more addresses)", what=f["detail"], n=n)
            f["target"]["hosts"] = f["target"]["hosts"][:20]
    return out


def sweep(sets: dict, now: float | None = None, roots: list[str] | None = None, uids=None) -> list[dict]:
    """Un barrido: junta lo que se asentó, lo juzga y avanza un poco la vuelta."""
    now = time.time() if now is None else now
    its = _load()
    roots = webroots.known_roots() if roots is None else roots
    uids = webroots.named_uids() | set(webworkers.site_uids()) if uids is None else uids
    _away(its, roots, now)
    for k in [k for k, (t, every) in _told.items() if not 0 <= now - t < every]:
        _told.pop(k)
    budget, looks = [READS, READ_BYTES, time.thread_time() + CPU_S], [LOOKS - min(_state["debt"], DEBT_MAX)]
    out: list[dict] = []
    for r in roots:
        its.setdefault(r, _new())
    accepted = set(sets.get("web_page_modified") or ())
    for r in roots:
        if its[r]["base"]:
            try:
                out += _left_over(r, its[r], budget, looks, now)
                _state["dirty"] |= webdeploy.prune(its[r], now)
            except Exception as _err:  # noqa: BLE001 - lo pendiente de un paquete no calla lo demás
                vitals.swallowed("webpages._left_over", _err)
    if not _read:
        _gather(its, budget, now)
    if _read:
        out += _judge_read(its, looks, now)
    turn = sorted(roots, key=lambda r: (its[r]["seeded"], its[r]["since"]))
    for r in turn:
        if looks[0] <= 0 or _spent(budget):
            break
        try:
            _lap(r, its[r], budget, looks, now, uids)
        except Exception as _err:  # noqa: BLE001 - ni una web que falla deja sin mirar las siguientes
            _walks.pop(r, None)
            vitals.swallowed("webpages._lap", _err)
    _state["debt"] = max(0, -looks[0])
    _save(now)
    rank = {"high": 0, "med": 1}
    fresh = [f for f in out if f["item"] not in accepted and f["fp_key"] not in _told]
    for f in fresh:
        _told[f["fp_key"]] = (now, NOTE_EVERY_S if f["sev"] == "info" else TELL_EVERY_S)
    fresh = [*(f for f in _late if f["item"] not in accepted), *_join(fresh)]
    fresh.sort(key=lambda f: rank.get(f["sev"], 2))
    _late[:] = fresh[PER_SWEEP:PER_SWEEP + LATE_MAX]
    return fresh[:PER_SWEEP]
