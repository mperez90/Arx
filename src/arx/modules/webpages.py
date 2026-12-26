"""Pages, JavaScript and application code that change outside a deployment.

What a visitor's browser runs is in files that carry no server-side code, so nothing about them looks like a web shell. What
tells an edit from an intrusion is who writes and what arrives with it: the site's own server process adding a script from an
address the site never used, not a person who logged in, git, rsync, a CI runner or a panel that replaces a whole plugin.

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
from arx.modules import fusefence, vitals, webapps, webroots, webworkers

PAGE_EXT = re.compile(r"\.(?:html?|xhtml|shtml|[cm]?js)$", re.I)
READ_MAX = 512 * 1024
READS = 300                  # files read per sweep, over every root
READ_BYTES = 12 << 20
LOOKS = 3000                 # entries looked at per sweep by the walk
SETTLE_S, SETTLE_MAX_S = 45.0, 300.0
PENDING_MAX, PENDING_EACH = 12000, 4000
PAGES_ROOT, PAGES_MAX = 8000, 30000
ORIGINS_MAX = 512
BULK = 20                    # existing pages rewritten together
PER_SWEEP = 20
SAVE_EVERY_S = 300.0
TELL_EVERY_S = 3600.0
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
_RUNS = re.compile(r"\beval\s*\(|\bnew\s+Function\s*\(|\bdocument\.write(?:ln)?\s*\(|\bsetTimeout\s*\(\s*atob", re.I)
_HIDES = re.compile(r"\batob\s*\(|\bfromCharCode\b|\bunescape\s*\(|(?:\\x[0-9a-f]{2}){24}|(?:\b0x[0-9a-f]{2,6}\s*,\s*){24}", re.I)
_SPECIAL = re.compile(r"\.(?:example|test|invalid|local|localhost)$|(?:^|\.)w3\.org$|(?:^|\.)schema\.org$|^127\.", re.I)
_PACKAGE = re.compile(r"^(.*?/(?:plugins|themes|modules|extensions|components|webapps)/[^/]+)/")
_FRONT = re.compile(r"^/(?:[^/]+/)?(?:index|default|home)\.(?:html?|php|jsp)$", re.I)

INO, CTIME, TAGS, ODD, TITLE = range(5)
_lock = threading.RLock()
_pending: dict[tuple, dict] = {}
_state: dict = {"path": None, "roots": {}, "dirty": False, "saved": 0.0, "n": 0}
_walks: dict[str, dict] = {}
_told: dict[str, float] = {}


def _path():
    return config.state_dir() / "webpages.json"


def reset() -> None:
    with _lock:
        _pending.clear()
        _walks.clear()
        _told.clear()
        _state.update(path=None, roots={}, dirty=False, saved=0.0, n=0)


def _load() -> dict:
    if _state["path"] != str(_path()):
        _walks.clear()
        got = config.read_json(_path(), {})
        its = {}
        for root, s in (got.items() if isinstance(got, dict) else ()):
            if isinstance(s, dict) and isinstance(s.get("pages"), dict) and isinstance(s.get("origins"), list):
                its[root] = {"seeded": bool(s.get("seeded")), "since": int(s.get("since") or 0),
                             "origins": dict.fromkeys(str(o) for o in s["origins"][:ORIGINS_MAX]),
                             "pages": {p: e for p, e in s["pages"].items() if isinstance(e, list) and len(e) == 5}}
        _state.update(path=str(_path()), roots=its, dirty=False, saved=0.0)
    return _state["roots"]


def _save(now: float) -> None:
    if _state["dirty"] and not 0 <= now - _state["saved"] < SAVE_EVERY_S:
        config.write_json(_path(), {r: {**s, "origins": list(s["origins"])} for r, s in _state["roots"].items()}, soft=True)
        _state.update(dirty=False, saved=now)


# ── lo que dice un fichero ───────────────────────────────────────────────────
def read(data: bytes) -> dict:
    """{loads, names, tags, odd, title}: de qué direcciones de fuera carga o a cuáles envía, cuáles nombra junto a una llamada
    de red, cuántos <script> lleva, si esconde código que ejecuta y su título."""
    text = data.decode("utf-8", "replace")
    loads = {h.lower() for h in _LOADS.findall(text)}
    names = {h.lower() for h in _QUOTED.findall(text)} if _NETWORK.search(text) else set()
    title = _TITLE.search(text)
    return {"loads": {h for h in loads if not _SPECIAL.search(h)}, "names": {h for h in names - loads if not _SPECIAL.search(h)},
            "tags": len(_TAG.findall(text)), "odd": bool(_RUNS.search(text) and _HIDES.search(text)),
            "title": hashlib.sha256(title.group(1).strip().encode()).hexdigest()[:12] if title else ""}


def package(rel: str) -> str:
    """La parte de la web que se actualiza de una vez: un plugin, un tema, una aplicación o una carpeta."""
    m = _PACKAGE.match(rel)
    return m.group(1) if m else "/".join(rel.split("/")[:-1][:3])


# ── lo que se escribe ────────────────────────────────────────────────────────
def note(root: str, path: str, st: os.stat_result, who: str | None, uid: int | None, exe: str | None, pid: int, at: int,
         now: float, web_uids=(), code: bool = False) -> None:
    """Alguien acaba de cerrar esa página o ese fichero de código (lo llama el vigía de webrce). No lee nada."""
    rel = path[len(root.rstrip("/")):]
    if webroots.CACHE_DIRS.search(rel) or "/.git/" in rel or (code and webapps.BUILT.search(rel)):
        return
    tool = False
    if who != "session":
        tool = webapps.deploying(webworkers._cmdline(pid))
        if who != "web" and not tool and webapps.member(pid):
            who = "web"
    _add(root, rel, {"who": "tool" if tool else who, "uid": uid, "exe": exe, "code": code,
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


def _content(path: str, budget: list) -> tuple[os.stat_result, dict | None] | None:
    fd = fusefence.safe_open(path, os.O_RDONLY, follow=False)
    if fd is None:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None
        data = os.pread(fd, READ_MAX, 0)
    except OSError:
        return None
    finally:
        os.close(fd)
    budget[0] -= 1
    budget[1] -= len(data)
    return st, read(data)


def _text(rel: str) -> bool:
    return PAGE_EXT.search(rel) is not None or (webroots.SCRIPT_EXT.search(rel) is not None)


def _learn(s: dict, rel: str, st: os.stat_result, got: dict | None, trusted: bool = True) -> None:
    got = got or {"loads": (), "names": (), "tags": 0, "odd": False, "title": ""}
    if rel in s["pages"] or (len(s["pages"]) < PAGES_ROOT and
                             sum(len(x["pages"]) for x in _state["roots"].values()) < PAGES_MAX):
        s["pages"][rel] = [st.st_ino, st.st_ctime_ns, got["tags"], int(got["odd"]), got["title"]]
        _state["dirty"] = True
    if trusted:
        for h in sorted({*got["loads"], *got["names"]} - set(s["origins"])):
            if len(s["origins"]) >= ORIGINS_MAX:
                break
            s["origins"][h] = None
            _state["dirty"] = True


# ── la vuelta ────────────────────────────────────────────────────────────────
def _lap(root: str, s: dict, budget: list, looks: list, now: float, uids) -> None:
    """Avanza la vuelta de una raíz: la primera aprende; las demás encuentran lo que cambió sin aviso."""
    w = _walks.get(root)
    if w is None:
        w = _walks[root] = {"it": fswalk.tree(root, webroots.DIRS_MAX), "start": time.time_ns(), "seen": set(), "rest": []}
    top = root.rstrip("/")
    while looks[0] > 0 and budget[0] > 0 and budget[1] > 0:
        if not w["rest"]:
            try:
                d, subs, files = next(w["it"])
            except StopIteration:
                gone = [p for p in s["pages"] if p not in w["seen"]]
                for p in gone:
                    s["pages"].pop(p)
                _state["dirty"] |= bool(gone) or not s["seeded"]
                s.update(seeded=True, since=w["start"])
                _walks.pop(root)
                return
            subs[:] = [x for x in subs if x not in SKIP_DIRS and not webroots.CACHE_DIRS.search(f"{d[len(top):]}/{x}/")]
            looks[0] -= 4
            w["rest"] = [f"{d}/{f}" for f in files if _text(f) or webapps.code(f"{d}/{f}")]
            continue
        path = w["rest"].pop()
        rel = path[len(top):]
        looks[0] -= 1
        try:
            st = os.lstat(path)
        except OSError:
            continue
        w["seen"].add(rel)
        if not stat.S_ISREG(st.st_mode):
            continue
        old = s["pages"].get(rel)
        if old is not None and old[INO] == st.st_ino and old[CTIME] == st.st_ctime_ns:
            continue
        if not s["seeded"] and st.st_ctime_ns < w["start"]:
            got = _content(path, budget) if _text(rel) else (st, None)
            if got:
                _learn(s, rel, *got)
            continue
        if old is None and s["seeded"] and st.st_ctime_ns < s["since"]:
            continue        # ya estaba y no cupo en la memoria
        with _lock:
            waiting = rel in (_pending.get((root, package(rel))) or {"items": ()})["items"]
        if not waiting:
            who = webworkers.writer_of(st, path, root)
            _add(root, rel, {"who": who, "uid": st.st_uid, "exe": None, "code": webapps.code(path), "own": st.st_uid in uids}, now)


# ── el juicio ────────────────────────────────────────────────────────────────
def _digest(root: str, s: dict, b: dict, budget: list) -> bool:
    """Lee lo que falta de esa tanda. True cuando está entera."""
    top = root.rstrip("/")
    while True:
        with _lock:
            if not b["items"]:
                return True
            if budget[0] <= 0 or budget[1] <= 0:
                return False
            rel, ev = b["items"].popitem()
            _state["n"] -= 1
        got = _content(top + rel, budget)
        if got is None:
            continue
        st, said = got
        old = s["pages"].get(rel)
        if old is not None and old[INO] == st.st_ino and old[CTIME] == st.st_ctime_ns:
            continue
        who = ev["who"] or webworkers.writer_of(st, top + rel, root) or ("web" if ev["own"] and ev["exe"] else "unknown")
        b["done"][rel] = {**ev, "who": who, "st": st, "old": old, "said": said if _text(rel) else None}


def _update(s: dict, pkg: str, done: dict) -> str | None:
    """«whole» si la tanda sustituye el paquete entero o trae uno nuevo; «part» si reescribe mucho de él."""
    before = [p for p in s["pages"] if p.startswith(pkg + "/")] if pkg else []
    ours = [r for r, x in done.items() if x["said"] is not None]
    kept = sum(1 for p in before if p in done)
    if len(ours) >= 3 and pkg and (kept >= 0.8 * len(before) if before else True):
        return "whole"
    return "part" if sum(1 for r in ours if done[r]["old"]) >= BULK else None


def _finding(sev: str, detail: str, why: str, root: str, rel: str, item: str, x: dict, **more) -> dict:
    from arx.modules import webrce
    return {"sev": sev, "kind": "web_page_modified", "set": "web_page_modified", "item": item, "detail": detail, "why": why,
            "target": {"path": root.rstrip("/") + rel, "root": root, "user": webrce._user_of(x["uid"]) if x["uid"] is not None
                       else None, "writer": x.get("exe"), "by": x["who"], **more},
            "fp_key": f"web_page_modified|{root}|{item}"}


def _judge(root: str, s: dict, pkg: str, done: dict, spread: dict) -> list[dict]:
    from arx.i18n import tr
    out: list[dict] = []
    top = root.rstrip("/")
    # lo que hizo una persona, una herramienta de despliegue o el administrador; y lo que el servidor web no pudo crear
    mine = {r: x for r, x in done.items() if x["who"] == "web" or (x["who"] in ("other", "unknown") and x["own"])}
    web = {r: x for r, x in mine.items() if x["who"] == "web"}
    whole = _update(s, pkg, web)
    app = {r for r, x in web.items() if webapps.unpacked(top + r, root)}
    new: dict[str, list] = {}
    for rel, x in sorted(mine.items()):
        said = x["said"]
        if said is None or rel in app:
            continue
        for h in sorted((said["loads"] | said["names"]) - set(s["origins"])):
            new.setdefault(h, []).append(rel)
    held = set()
    for h, rels in new.items():
        by_web = [r for r in rels if r in web]
        x = mine[(by_web or rels)[0]]
        spread.setdefault((root, h), set()).add(pkg)
        loads = any(h in mine[r]["said"]["loads"] for r in rels)
        odd = any(mine[r]["said"]["odd"] and not (mine[r]["old"] or [0] * 5)[ODD] for r in rels)
        wide = len(spread[(root, h)]) >= 3 or (len(rels) >= 3 and len(rels) * 2 >= len(done))
        if whole == "whole" and by_web and not odd and not wide:
            continue        # el panel cambió el plugin entero por otra versión
        held.add(h)
        loose = whole == "part" or webroots.UPLOAD_DIRS.search(rels[0]) is not None
        sev = "high" if by_web and (loads or odd) and (wide or not loose) else "med"
        where = fsname.shown(top + rels[0])
        out.append(_finding(
            sev, tr("the web server put {host}, an outside address that this site never used, in {path}", host=h, path=where)
            if by_web else
            tr("{path} now uses {host}, an outside address that this site never used, and no person or deployment wrote it",
               host=h, path=where),
            tr("code or data that goes to an outside address from a page runs in the browser of every visitor: that is how "
               "card numbers and passwords are taken from a site. Look at that file and at who wrote it; if the change is "
               "yours: arx accept"), root, rels[0], h, x, host=h, count=len(rels), sample=[top + r for r in rels[:5]]))
    told = {r for h in held for r in new[h]}
    if whole is None:
        for rel, x in sorted(web.items()):
            said, old = x["said"], x["old"]
            if said is None or rel in told or rel in app:
                continue
            where = fsname.shown(top + rel)
            if said["odd"] and not (old and old[ODD]):
                out.append(_finding(
                    "high" if old else "med", tr("the web server wrote hidden code that runs by itself in {path}", path=where),
                    tr("the file decodes text and runs it: a page of the site has no reason to hide what it does. Compare it "
                       "with your copy; if the change is yours: arx accept"), root, rel, top + rel, x))
            elif old and _FRONT.match(rel) and old[TITLE] and said["title"] != old[TITLE]:
                out.append(_finding(
                    "med", tr("the web server replaced the front page of the site: {path}", path=where),
                    tr("its title is another one and no deployment did it: a defaced site looks like this. Look at the page; "
                       "if the change is yours: arx accept"), root, rel, top + rel, x))
            elif old and said["tags"] > old[TAGS] and not webroots.SCRIPT_EXT.search(rel):
                out.append(_finding(
                    "med", tr("the web server added a script to an existing page: {path}", path=where),
                    tr("a page that the server rewrites on its own, with a script it did not have, can be code put in it by "
                       "someone else. Look at what it loads; if the change is yours: arx accept"), root, rel, top + rel, x))
        again = [r for r, x in web.items() if x["said"] is not None and x["old"] and not x["code"] and r not in app]
        if len(again) >= BULK and not out:
            out.append(_finding(
                "med", tr("the web server rewrote {n} pages of {root} and it was not an update", n=len(again), root=root),
                tr("many pages changed at once by the server itself, without a panel update or a deployment: see what they "
                   "have in common; if the change is yours: arx accept"), root, again[0], root, web[again[0]],
                count=len(again), sample=[top + r for r in again[:5]]))
    code = sorted(r for r, x in web.items() if x["code"] and r not in app and r not in told)
    if code and not out:
        r = code[0]
        out.append(_finding(
            "med", tr("an application rewrote its own code: {path}", path=fsname.shown(top + r)) if web[r]["old"] else
            tr("an application wrote new code for itself: {path}", path=fsname.shown(top + r)),
            tr("the program that answers the visitors changed what it runs, and no person or deployment did it: it keeps "
               "running after a restart. Compare it with your copy; if it does this on its own: arx accept"),
            root, r, top + r, web[r], count=len(code), sample=[top + x for x in code[:5]]))
    for rel, x in done.items():      # lo avisado no pasa a ser lo normal por estar ahí
        got = x["said"]
        _learn(s, rel, x["st"], got) if not held or got is None else _learn(
            s, rel, x["st"], {**got, "loads": set(got["loads"]) - held, "names": set(got["names"]) - held})
    return out


def sweep(sets: dict, now: float | None = None, roots: list[str] | None = None, uids=None) -> list[dict]:
    """Un barrido: junta lo que se asentó, lo juzga y avanza un poco la vuelta."""
    now = time.time() if now is None else now
    its = _load()
    roots = webroots.known_roots() if roots is None else roots
    uids = webroots.named_uids() | set(webworkers.site_uids()) if uids is None else uids
    for r in [r for r in its if r not in roots and not os.path.isdir(r)]:
        its.pop(r)
        _walks.pop(r, None)
        _state["dirty"] = True
    for k in [k for k, t in _told.items() if not 0 <= now - t < TELL_EVERY_S]:
        _told.pop(k)
    budget, looks, out, spread = [READS, READ_BYTES], [LOOKS], [], {}
    for r in roots:
        its.setdefault(r, {"seeded": False, "since": 0, "origins": {}, "pages": {}})
    with _lock:
        ready = sorted(((b["first"], k) for k, b in _pending.items()
                        if now - b["last"] >= SETTLE_S or now - b["first"] >= SETTLE_MAX_S or now < b["first"]))
    done: list[tuple] = []
    for _first, k in ready:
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
        done.append((k, b["done"]))
    accepted = set(sets.get("web_page_modified") or ())
    for (root, pkg), items in done:
        for h in {h for x in items.values() if x["said"] and x["who"] == "web" for h in x["said"]["loads"]}:
            if h not in its[root]["origins"]:
                spread.setdefault((root, h), set()).add(pkg)
    for (root, pkg), items in done:
        try:
            out += _judge(root, its[root], pkg, items, spread)
        except Exception as _err:  # noqa: BLE001 - una tanda que no se entiende no calla las demás
            vitals.swallowed("webpages._judge", _err)
    turn = sorted(roots, key=lambda r: (its[r]["seeded"], its[r]["since"]))
    for r in turn:
        if looks[0] <= 0 or budget[0] <= 0 or budget[1] <= 0:
            break
        _lap(r, its[r], budget, looks, now, uids)
    _save(now)
    fresh = [f for f in out if f["item"] not in accepted and f["fp_key"] not in _told]
    fresh.sort(key=lambda f: f["sev"] != "high")
    for f in fresh[:PER_SWEEP]:
        _told[f["fp_key"]] = now
    return fresh[:PER_SWEEP]
