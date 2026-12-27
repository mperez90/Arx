"""0.1.3 (A19) · Lo que guarda el testigo para auditar el disco de un servidor, y la auditoría.

Por servidor, en `<testigo>/audits/<id>/`: las últimas referencias (`coldref`), que llegan por el latido en páginas y solo se
toman si su resumen está sellado en el registro de ese servidor; y las dos vistas en marcha de la auditoría en curso.

Una auditoría: vista en marcha → copia del disco → otra vista → la copia se lee en frío y se contrasta con las dos vistas
(¿miente el servidor?) y con la última referencia anterior a la duda (¿qué cambió, y desde cuándo?). De dónde sale la copia lo
dice un origen con tres órdenes: `take` (la copia), `look` (leerla) y `done` (deshacerla)."""
from __future__ import annotations

import base64
import hashlib
import json
import secrets
import stat
import threading
import time
import zlib
from pathlib import Path

from arx import config
from arx.i18n import tr
from arx.modules import coldref
from arx.redact import printable
from arx.textio import textread

REFS_MAX = 12
SEALED_MAX = 24
PAGES_MAX = 64
VIEW_WAIT_S = 1200.0
POLL_S = 3.0
SPOKE_S = 900.0             # si no habló de esto en su último cuarto de hora, no se le espera
RECENT_S = 3 * 86400.0      # lo que vale una auditoría para apoyar en ella un reinicio
LIST_MAX = 200
WEEK_S = 7 * 86400.0
AGAIN_S = 86400.0             # tras una auditoría, los avisos que repite ese servidor no piden otra en un día
RETRY_S, TRIES_MAX = 6 * 3600.0, 3
RESTART_S = 1800.0
# una que quedó a medias porque algo cambiaba se repite sola, y estas veces como mucho
REPEAT_S, REPEATS_MAX = 1200.0, 2
RENEW_S = 1800.0            # lo que tarda en llegar la referencia nueva tras una actualización, con margen
UPGRADE_S, AFTER_S = 3600.0, 120.0      # lo que dura una actualización, y lo que escribe después de su base
ACCEPTED_MAX = 2000
PRELOAD = "/etc/ld.so.preload"
GONE = "gone"
SINCE = ("added", "removed", "changed")     # lo que se dice comparando con la referencia
_finishing: set[str] = set()


def folder(base: Path, aid: str) -> Path:
    return Path(base) / "audits" / aid


def load(base: Path, aid: str) -> dict:
    d = config.read_json(folder(base, aid) / "state.json", {})
    return d if isinstance(d, dict) else {}


class edit:
    """El estado de un servidor, leído y guardado bajo su cerrojo (el servicio y la CLI lo escriben los dos)."""

    def __init__(self, base: Path, aid: str):
        self.base, self.aid = Path(base), aid
        self._lock = config.locked(f"audit-{aid[:32]}", timeout=20, where=base)

    def __enter__(self) -> dict:
        self._lock.__enter__()
        try:
            folder(self.base, self.aid).mkdir(mode=0o700, parents=True, exist_ok=True)
            self.st = load(self.base, self.aid)
        except BaseException:
            self._lock.__exit__(None, None, None)
            raise
        return self.st

    def __exit__(self, kind, *rest) -> None:
        try:
            if kind is None:
                config.write_json(folder(self.base, self.aid) / "state.json", self.st)
        finally:
            self._lock.__exit__(kind, *rest)


# ── lo que llega en el latido ────────────────────────────────────────────────
def heed(base: Path, aid: str, line: str, now: float) -> None:
    """Una línea aceptada (y sellada) del registro de ese servidor: el resumen de una referencia, o una duda."""
    if f'"{coldref.KIND}"' not in line:
        return
    try:
        e = json.loads(line)
    except ValueError:
        return
    if isinstance(e, dict) and e.get("kind") == coldref.KIND and coldref._hex(e.get("root"), 64):
        with edit(base, aid) as st:
            sealed = {**(st.get("sealed") or {}), e["root"]: now}
            st["sealed"] = dict(sorted(sealed.items(), key=lambda kv: -kv[1])[:SEALED_MAX])


def suspect(base: Path, aid: str, what: str, now: float) -> dict:
    """Desde cuándo se duda de ese servidor: la referencia que vale es la última anterior. Dura hasta una auditoría limpia.
    Devuelve cómo está puesta su auditoría."""
    with edit(base, aid) as st:
        st.setdefault("doubt", {"at": now, "what": what[:200]})
        if now - float(st.get("good") or 0) > AGAIN_S:
            st.setdefault("wanted", now)
        return st.get("plan") or {}


def due(base: Path, aid: str, weekly: bool, auto: bool) -> str | None:
    """¿Toca auditarlo? Por qué, o None. El intento queda contado: si falla se repite, espaciado y pocas veces."""
    with edit(base, aid) as st:
        now = time.time()
        again = st.get("again") or {}
        if again.get("at") and now >= float(again["at"]):
            tried = int(again.get("tried") or 0) + 1
            st["again"] = {**again, "tried": tried, "at": now + RETRY_S if tried < TRIES_MAX else None}
            return tr("to finish the one before")
        tries, tried = int(st.get("tries") or 0), float(st.get("tried") or 0)
        if now - tried < (RETRY_S if tries < TRIES_MAX else WEEK_S):
            return None
        how = tr("it warned about its kernel") if auto and st.get("wanted") else \
            tr("every week") if weekly and now - float(st.get("good") or 0) > WEEK_S else None
        if how:
            st.update(tried=now, tries=tries + 1 if tries < TRIES_MAX else 1)
        return how


def news(base: Path, aid: str, host: str, boot: str | None, now: float) -> list[tuple[str, str]]:
    """Lo que hay que decir al dueño, una vez: el resultado de una auditoría y si el reinicio pedido se vio."""
    st = load(base, aid)
    if not st.get("tell") and not st.get("restart"):
        return []
    out = []
    with edit(base, aid) as st:
        last = st.get("last") or {}
        if last.get("rid") in (st.pop("tell", None) or []):
            out.append(message(last, host))
        again = st.get("restart") or {}
        if again and boot and boot != again.get("from"):
            last["restart"] = tr("memory           it started again on {d}, asked for from outside: what only lived in the "
                                 "memory of the previous start is gone", d=day(now))
            out.append(("info", tr("it started again, asked for from outside, after its disk was checked: what only lived in "
                                   "memory is gone")))
            st.pop("restart")
        elif again and now - float(again.get("at") or 0) > RESTART_S:
            if now - float(st.get("spoke") or 0) < SPOKE_S:
                text = tr("the restart asked for from outside was not seen: it still says it is in the same start. If it "
                          "ignores the orderly one: arx witness audit {host} --reboot --hard", host=host)
            else:
                text = tr("the restart asked for from outside was not seen: the server has not spoken since. It may be off or "
                          "stopped while starting: look at its console")
            out.append(("med", text))
            st.pop("restart")
    return out


def _good_page(b) -> bool:
    return (isinstance(b, dict) and b.get("what") in ("ref", "v1", "v2") and coldref._hex(b.get("digest"), 64)
            and (b.get("base") is None or coldref._hex(b.get("base"), 64)) and coldref._int(b.get("n"))
            and coldref._int(b.get("i")) and 0 <= b["i"] < b["n"] <= PAGES_MAX and isinstance(b.get("z"), str)
            and len(b["z"]) <= coldref.PAGE and b["z"].isascii())


def on_beat(base: Path, aid: str, block, now: float) -> dict:
    """La página que trae el latido (o ninguna) y lo que se le contesta: qué referencias hay, qué vista se pide y por qué
    página va."""
    with edit(base, aid) as st:
        st["spoke"] = now
        run = st.get("run") or {}
        ask = run.get("ask") if now - float(run.get("asked") or 0) < 2 * VIEW_WAIT_S else None
        got = None
        if _good_page(block):
            got = {"d": block["digest"], "b": block["base"], "i": _page(st, base, aid, block, ask)}
        out = {"have": [r["d"] for r in st.get("refs") or []], "ask": ask, "got": got}
        whole = (st.get("part") or {}).get("i", 0) >= (st.get("part") or {}).get("n", 1)
    if whole:                            # con el estado ya guardado
        _finish_soon(base, aid)
    return out


def _page(st: dict, base: Path, aid: str, b: dict, ask: dict | None) -> int:
    """Cuántas páginas hay de lo que trae `b`, contándola a ella; -1 si no sirve."""
    d, key = b["digest"], [b["what"], b["digest"], b["base"]]
    if [d, b["base"]] in (st.get("no") or []):
        return -1
    if b["what"] == "ref":
        if d not in (st.get("sealed") or {}):
            return 0                     # su línea del registro aún no ha llegado
        if any(r["d"] == d for r in st.get("refs") or []):
            return b["n"]
        if b["base"] and not any(r["d"] == b["base"] for r in st.get("refs") or []):
            return 0
    elif not ask or ask.get("id") != b.get("id") or ask.get("step") != int(b["what"][1]):
        return b["n"] if (st.get("run") or {}).get(b["what"]) == d else -1   # ya no se pide: que no la mande más
    part = st.get("part") or {}
    if part.get("key") != key or part.get("n") != b["n"]:
        part = {"key": key, "n": b["n"], "i": 0}
    if b["i"] == part["i"] < part["n"]:
        config.write_file(folder(base, aid) / f"part-{b['i']}", b["z"])
        part["i"] += 1
    st["part"] = part
    return part["i"]


def _finish_soon(base: Path, aid: str) -> None:
    """Comprobarlo cuesta un segundo: en un hilo, para que el latido no espere."""
    k = f"{base}|{aid}"
    if k in _finishing:
        return
    _finishing.add(k)

    def go():
        try:
            finish(base, aid)
        except Exception as err:  # noqa: BLE001 - el siguiente latido lo vuelve a intentar
            from arx.modules import vitals
            vitals.swallowed("coldaudit.finish", err)
        finally:
            _finishing.discard(k)
    threading.Thread(target=go, name="arx-witness-audit-part", daemon=True).start()


def finish(base: Path, aid: str) -> bool:
    """Lo que llegó entero, comprobado y a su sitio."""
    where, st = folder(base, aid), load(base, aid)
    part = st.get("part") or {}
    if not part or part["i"] < part["n"]:
        return False
    what, d, old = part["key"]
    try:
        blob = base64.b64decode("".join(textread(where / f"part-{i}", encoding="ascii") for i in range(part["n"])),
                                validate=True)
        if old:
            view = coldref.patched(read(base, aid, old), blob, d)
            blob = coldref.pack(view)[1]
        else:
            view = coldref.unpack(blob, d)
        config.write_file(where / f"{d}.z", blob)
        good = True
    except (OSError, ValueError, KeyError, TypeError, AttributeError, zlib.error, RecursionError):
        good = False
    with edit(base, aid) as st:
        if (st.get("part") or {}).get("key") != part["key"]:
            return False
        st.pop("part")
        if not good:
            st["no"] = [*(st.get("no") or []), [d, old]][-8:]
        elif what == "ref":
            at = float((st.get("sealed") or {}).get(d) or time.time())
            rows = sorted([*(st.get("refs") or []), {"d": d, "at": at}], key=lambda r: r["at"])
            first = _reference({**st, "refs": rows})[0] if st.get("doubt") else None
            st["refs"] = [r for r in rows if r in rows[-REFS_MAX:] or r is first]     # la de antes de la duda no se suelta
        elif st.get("run"):
            st["run"][what], st["run"]["ask"] = d, None
        run = st.get("run") or {}
        keep = {f"{r['d']}.z" for r in st.get("refs") or []} | {f"{run.get(k)}.z" for k in ("v1", "v2")}
    for p in where.iterdir():
        if p.name.startswith("part-") or p.name.endswith(".z") and p.name not in keep:
            p.unlink(missing_ok=True)
    return good


def read(base: Path, aid: str, d: str) -> dict:
    return coldref.unpack((folder(base, aid) / f"{d}.z").read_bytes(), d)


# ── la auditoría ─────────────────────────────────────────────────────────────
class AuditError(Exception):
    """La auditoría no se pudo hacer: el porqué, para la persona."""


def _ask(base: Path, aid: str, rid: str, step: int) -> None:
    with edit(base, aid) as st:
        st["run"].update(ask={"id": rid, "step": step}, asked=time.time())


def _wait(base: Path, aid: str, step: int, limit: float, sleep=time.sleep) -> bool:
    until = time.monotonic() + limit
    while time.monotonic() < until:
        if (load(base, aid).get("run") or {}).get(f"v{step}"):
            return True
        sleep(POLL_S)
    return False


def perform(base: Path, aid: str, source, how: str, say=lambda _t: None, wait: float = VIEW_WAIT_S, sleep=time.sleep,
            repeats: bool = False) -> dict:
    """Una auditoría entera. Una a la vez por servidor. Devuelve el resultado, que también queda guardado. `repeats`: ¿puede
    repetirse sola, si queda a medias porque algo cambiaba?"""
    from arx.modules import coldsource
    try:
        lock = config.locked(f"audit-run-{aid[:32]}", timeout=0.2, where=base)
        lock.__enter__()
    except config.LockTimeout:
        raise AuditError(tr("another audit of this server is running")) from None
    try:
        rid = secrets.token_hex(16)
        with edit(base, aid) as st:
            st["run"] = {"rid": rid, "at": time.time(), "how": how}
            speaks = time.time() - float(st.get("spoke") or 0) < SPOKE_S
            if ((st.get("part") or {}).get("key") or [""])[0] in ("v1", "v2"):       # lo que quedara de otra auditoría
                st.pop("part")
        got, err = {}, None
        try:
            live = False
            if speaks:
                say(tr("  asking the running server what it sees (it answers in a few minutes) …"))
                _ask(base, aid, rid, 1)
                live = _wait(base, aid, 1, wait, sleep)
            say(tr("  taking the copy of the disk …"))
            source.take()
            if live and source.apart:    # la copia ya está hecha: cuanto antes la segunda vista, menos habrá cambiado
                _ask(base, aid, rid, 2)
            say(tr("  reading the copy …"))
            got = coldsource.opened(source.look(), rid)
            if live:
                if not source.apart:
                    _ask(base, aid, rid, 2)
                say(tr("  asking the running server again …"))
                _wait(base, aid, 2, wait, sleep)
        except (AuditError, OSError, ValueError) as e:
            err = str(e) or type(e).__name__
        res = conclude(base, aid, rid, got, how, err, repeats)
        try:
            kept = source.done(res["verdict"])
        except (AuditError, OSError, ValueError) as e:
            kept = tr("the copy could not be removed: {e}", e=printable(str(e))[:200])
        if kept:
            with edit(base, aid) as st:
                res["copy"] = st["last"]["copy"] = kept
        return res
    finally:
        lock.__exit__(None, None, None)


def _reference(st: dict) -> tuple[dict | None, bool]:
    """(la última referencia anterior a la duda, ¿lo es de verdad?)."""
    refs = st.get("refs") or []
    if not refs:
        return None, False
    if not (doubt := st.get("doubt")):
        return refs[-1], True
    before = [r for r in refs if r["at"] < doubt["at"]]
    return (before[-1], True) if before else (refs[0], False)


def _dates(base: Path, aid: str, refs: list[dict], rows: list[dict], cold: dict) -> None:
    """Desde cuándo está así cada fila: la primera referencia que ya lo traía igual."""
    left = [r for r in rows if r.get("disk")]
    for ref in reversed(refs):
        if not left:
            return
        try:
            files = coldref.on_disk(read(base, aid, ref["d"]), cold)[0]["files"]
        except (OSError, ValueError, zlib.error):
            return
        left = [r for r in left if (old := files.get(r["path"])) and old[1] == r["disk"][1] and old[5:] == r["disk"][5:]]
        for r in left:
            r["since"] = ref["at"]


def found(rep: dict) -> list[dict]:
    p = rep["persistence"]
    out = [{"what": "package", "path": c["path"], "note": c.get("package")} for c in rep["packages"]["changed"]]
    out += [{"what": "boot", "path": c["image"], "note": c["text"]} for c in rep["boot"]["changed"]]
    out += [{"what": "preload", "path": PRELOAD, "note": str(p["preload"])}] if p["preload"] else []
    return out + [{"what": k, "path": x, "note": None} for k in ("modules", "suid", "pam") for x in p[k]]


def _short(r: dict) -> dict:
    return {k: r.get(k) for k in ("path", "what", "key", "since", "note", "now", "seal") if r.get(k) is not None}


def _own(own: list) -> str:
    return f"{stat.S_IMODE(own[0]):04o} {own[1]}:{own[2]}"


def _seal(what: str, path: str, view: dict, more: dict | None = None, loads: dict | None = None) -> str:
    """La huella entera de esa ruta: tipo, permisos, dueño y resumen. `gone` si ahí no hay nada, y vacía si no se pudo leer. Lo
    que se señala por sí mismo lleva además lo que hay al otro lado de un enlace y las bibliotecas de ld.so.preload."""
    row, m = view["files"].get(path), (more or {}).get(path)
    if row is None and not m:
        return GONE if coldref.gone(view, path) else ""
    kind, sha, own = (row[0], row[1], row[5:]) if row else ("f", None, m[2:])
    sha = "-" if kind in ("d", "p", "s") else sha or (m[0] if m and kind == "f" else None)
    if not sha or kind not in ("f", "l", "d", "p", "s"):
        return ""
    out = f"{kind} {_own(own)} {sha}"
    if kind == "l" and what not in SINCE:
        if not m:
            return ""
        out += f" {_own(m[2:])} {m[0]}"
    if what == "preload":
        if loads is None:
            return ""
        libs = json.dumps(sorted((p, x[:1] + x[2:]) for p, x in loads.items()))
        out += " " + hashlib.sha256(libs.encode("ascii")).hexdigest()
    return out


def _now(path: str, seal: str, view: dict, more: dict) -> str:
    """Un resumen corto de lo que hay ahora en esa ruta del disco."""
    row = view["files"].get(path)
    if seal == GONE or row is None and path not in more:
        return GONE
    what = seal or [row and (*row[:4], *row[5:]), more.get(path)]
    return hashlib.sha256(json.dumps(what).encode("ascii", "backslashreplace")).hexdigest()[:16]


def _renewing(old: dict, v1: dict, cold: dict, more: dict):
    """Tras una actualización, el servidor tarda unos minutos en sellar su lista nueva. Si el disco trae una más reciente que
    `old`, dice de una ruta si cambió con ella: con esa lista aún no se puede comparar."""
    pkg, since, start = cold.get("pkg"), old["at"], v1["at"]
    if not coldref._int(pkg) or not max(since, start - RENEW_S) * 1e9 < pkg:
        return lambda _p: False
    lo, hi = max(since * 1e9, pkg - UPGRADE_S * 1e9), pkg + AFTER_S * 1e9

    def during(path: str) -> bool:
        row, up = cold["files"].get(path), cold["dirs"].get(path.rpartition("/")[0] or "/")
        when = row[3] if row else more[path][1] if path in more else up[0] if up else 0
        return lo < when < hi
    return during


def _translated(view: dict, cold: dict, unsure: set[str]) -> dict:
    out, more = coldref.on_disk(view, cold)
    unsure.update(more)
    return out


def conclude(base: Path, aid: str, rid: str, got: dict, how: str, err: str | None = None,
             repeats: bool = False) -> dict:
    """El resultado: `lies` (el servidor oculta o falsea), `review` (hay cambios que mirar), `incomplete` (algo quedó sin
    mirar: no se dice limpio), `clean` (todo se comparó y nada difiere) o `failed`."""
    st, now = load(base, aid), time.time()
    run, refs = st.get("run") or {}, st.get("refs") or []
    res: dict = {"rid": rid, "at": now, "how": how, "error": err, "lies": [], "changes": [], "found": [], "pending": 0,
                 "moving": 0, "compared": 0, "left": [], "ref": None, "marked": False, "live": False}
    left: list[str] = res["left"]
    if err or not got:
        res.update(verdict="failed", error=err or "?")
        return _keep(base, aid, res, [], st)
    old, usable = None, list(refs)
    while (ref := (told := _reference({**st, "refs": usable}))[0]) and old is None:
        try:
            old = read(base, aid, ref["d"])
        except (OSError, ValueError, zlib.error):
            usable.remove(ref)               # de otro formato, o dañada: vale la que haya antes
    if ref is None:
        left.append(tr("the earlier list of this server cannot be read") if refs else
                    tr("there is no earlier list of this server to compare with"))
    elif not told[1]:
        left.append(tr("the oldest list of this server is later than the first warning"))
    cold, rep = coldref._sane(got["view"]), got["rep"]
    v1 = v2 = None
    try:
        v1, v2 = (read(base, aid, run[k]) for k in ("v1", "v2"))
    except (KeyError, OSError, ValueError, zlib.error):
        left.append(tr("the running server did not say what it sees: whether it hides something was not checked"))
    pending: list[str] = []
    skipped: dict[str, str] = {}
    moving: dict[str, dict] = {}
    known = [v["mid"] for v in ([v1] if v1 and v2 else []) + ([old] if old else []) if v.get("mid")]
    if known and cold.get("mid") and known[0] != cold["mid"]:
        res.update(verdict="failed", error=tr("this disk is not the one of that server (its machine-id is another)"))
        return _keep(base, aid, res, [], st)
    unsure: set[str] = set()
    v1, v2, old = (v and _translated(v, cold, unsure) for v in (v1, v2, old))
    if unsure:
        left.append(tr("the owner cannot be compared where the server shows it under another number: {some}",
                       some=_some(sorted(unsure))))
    if v1 and v2:
        res["marked"] = marked = (got.get("mark") or {}).get("id") == rid
        out = coldref.judge(v1, v2, cold, marked, st.get("pending") or ())
        res.update(live=True, compared=out["compared"], pending=len(out["pending"]), moving=len(out["moving"]))
        _dates(base, aid, refs, out["lies"][:LIST_MAX], cold)
        res["lies"] = [_short(r) for r in out["lies"][:LIST_MAX]]
        pending = [r["key"] for r in out["pending"]][:2000] if marked else []
        if abs(v1["at"] - float(run.get("at") or 0)) > VIEW_WAIT_S + 600:
            left.append(tr("the clock of the server is not the one of this witness: its dates cannot be relied on. Set it "
                           "right and repeat the audit"))
        if not marked:
            left.append(tr("the copy is older than the question to the server: only what had not changed for an hour was "
                           "compared"))
        if out["pending"]:
            left.append(tr("{n} files the disk may not have received yet ({some}): repeat the audit in a quarter of an hour",
                           n=len(out["pending"]), some=_some([r["path"] for r in out["pending"]])))
        moving = {r["path"]: r for r in out["moving"]}
        if moving:
            left.append(tr("{n} files changed while the disk was copied: {some}", n=len(moving), some=_some(sorted(
                moving, key=lambda p: (not coldref.hashed(p), p)))))
        if skipped := out["skipped"]:
            left.append(tr("not compared with what the server says: {some}", some=_some(
                [f"{p} ({w})" for p, w in sorted(skipped.items())])))
    else:
        for p, why in sorted(cold["bad"].items())[:3]:
            left.append(f"{p}: {why}")
    rows, changes, blind, renewed, more = found(rep), [], [], [], got.get("now") or {}
    if old:
        changes = coldref.since_ref(old, cold, blind)
        if v1 and v2:
            rows, changes = ([r for r in part if not (r["path"] in moving and coldref.during(r["path"], old, v1, cold))]
                             for part in (rows, changes))      # ya está dicho entre lo que cambiaba
            if not st.get("doubt") and int((st.get("again") or {}).get("n") or 0) < REPEATS_MAX:
                new = _renewing(old, v1, cold, more)
                renewed = sorted({r["path"] for r in rows + changes if r["what"] != "preload" and new(r["path"])})
                rows, changes = ([r for r in part if r["path"] not in renewed] for part in (rows, changes))
        _dates(base, aid, refs, changes[:LIST_MAX], cold)
        res["ref"] = ref["at"]
    if renewed:
        left.append(tr("{n} files of an update that is not yet in the list the server seals: {some}", n=len(renewed),
                       some=_some(renewed)))
    if blind := [p for p in blind if p not in skipped]:
        left.append(tr("not compared with the earlier list: {some}", some=_some(blind)))
    for r in rows + changes:
        seal = _seal(r["what"], r["path"], cold, more, got.get("loads"))
        r["now"], r["seal"] = _now(r["path"], seal, cold, more), [_seal("added", r["path"], old) if old else "", seal]
    # lo aceptado vale mientras siga igual; lo retirado se vuelve a decir aunque la referencia ya lo traiga
    kept = [e for e in st.get("accepted") or [] if _seal(e["what"], e["path"], cold, more, got.get("loads")) in ("", e["disk"])]
    ended = [e for e in st.get("accepted") or [] if e not in kept]
    known = {akey(e) for e in kept if not e.get("off")}
    rows, changes = ([r for r in part if akey(r) not in known] for part in (rows, changes))
    for e in kept:
        if e.get("off") and e["what"] in SINCE and not any(r["path"] == e["path"] for r in changes):
            if not _seal(e["what"], e["path"], cold, more, got.get("loads")):
                left.append(tr("{p}: its acceptance was withdrawn and it cannot be read now", p=e["path"]))
                continue
            changes.append({"path": e["path"], "what": e["what"], "seal": [e["ref"], e["disk"]],
                            "now": _now(e["path"], e["disk"], cold, more)})
    res["accepted"], res["ended"] = len(known), sorted({e["path"] for e in ended if not e.get("off")})[:LIST_MAX]
    res["found"], res["changes"] = ([_short(r) for r in part[:LIST_MAX]] for part in (rows, changes))
    res["os"], res["packages"] = rep.get("os"), rep["packages"].get("checked")
    left += [tr("cannot be read on the disk: {some}", some=_some([_text(u) for u in rep["unread"]]))] if rep["unread"] else []
    left += [tr("cannot be read inside: {some}", some=_some([_text(u) for u in rep["boot"]["unread"]]))] \
        if rep["boot"]["unread"] else []
    if rep.get("other_filesystems"):
        left.append(tr("other file systems of that disk not looked at: {some}",
                       some=_some([_text(u) for u in rep["other_filesystems"]])))
    if not rep["packages"].get("manager"):
        left.append(tr("no dpkg or rpm database found"))
    res["left"] = [printable(x)[:400] for x in left]
    told = set(st.get("told") or ())
    res["news"] = sum(_key(r) not in told for r in res["found"] + res["changes"])       # solo decide si se avisa otra vez
    res["verdict"] = "lies" if res["lies"] else "review" if rows or changes else "incomplete" if left else "clean"
    return _keep(base, aid, res, pending, st, bool(moving or renewed or res["pending"]), repeats, ended)


def _text(u) -> str:
    return f"{u.get('image') or u.get('path') or '?'} ({u.get('why') or '?'})" if isinstance(u, dict) else str(u)


def _some(rows: list[str], n: int = 5) -> str:
    more = f" (+{len(rows) - n})" if len(rows) > n else ""
    return printable(", ".join(rows[:n]))[:600] + more


def _key(r: dict) -> str:
    return f"{r['what']}|{r.get('now') or ''}|{r['path']}|{r.get('note') or r.get('key') or ''}"[:300]


def _keep(base: Path, aid: str, res: dict, pending: list[str], was: dict, moved: bool = False, repeats: bool = False,
          ended: list[dict] | tuple = ()) -> dict:
    with edit(base, aid) as st:
        st.pop("run", None)
        if ended:
            st["accepted"] = [e for e in st.get("accepted") or [] if e not in ended]
        if res["verdict"] != "failed":
            n = int((st.pop("again", None) or {}).get("n") or 0)
            if moved and n < REPEATS_MAX:
                res["again"] = res["at"] + REPEAT_S if repeats else 0
                st["again"] = {"n": n + 1, "at": res["again"] or None}
        st["last"] = res
        if res["verdict"] != "failed":
            st["pending"] = pending
            st.update(good=res["at"], tries=0)
            st.pop("wanted", None)
            st["told"] = [*dict.fromkeys([*(was.get("told") or []), *map(_key, res["found"] + res["changes"])])][-2000:]
        if res["verdict"] == "clean":
            st.pop("doubt", None)
        if res["verdict"] != "review" or res["news"]:
            st["tell"] = [*(st.get("tell") or []), res["rid"]][-4:]
    return res


# ── aceptar lo que es tuyo ───────────────────────────────────────────────────
def akey(r: dict) -> tuple:
    """Lo que se acepta: esa ruta, por ese motivo, con esa huella exacta (y, si es un cambio, desde esa otra)."""
    ref, disk = r["seal"] if "seal" in r else (r["ref"], r["disk"])
    return r["what"], r["path"], ref if r["what"] in SINCE else "", disk


def _whole(r: dict) -> bool:
    """¿Se leyó y se comparó del todo?"""
    ref, disk = r.get("seal") or ("", "")
    return bool(ref and disk) if r["what"] in SINCE else disk not in ("", GONE)


def _open(st: dict) -> list[dict]:
    """Lo que sigue por comprobar de la última auditoría."""
    last, known = st.get("last") or {}, {akey(e) for e in st.get("accepted") or [] if not e.get("off")}
    return [r for r in (last.get("found") or []) + (last.get("changes") or []) if not r.get("seal") or akey(r) not in known]


def acceptable(st: dict, rid: str, paths: list[str]) -> tuple[list[dict], list[dict]]:
    """(lo que se puede aceptar de esa auditoría, lo que no porque no se leyó o no se comparó del todo)."""
    last = st.get("last") or {}
    if not rid or last.get("rid") != rid:
        raise AuditError(tr("that is not the identifier of the last audit of this server: look at its result again"))
    if last["verdict"] != "review":
        raise AuditError(tr("there is nothing to accept in that audit: {v}", v=words(last["verdict"])))
    if other := sorted(set(paths) - {r["path"] for r in last["found"] + last["changes"]}):
        raise AuditError(tr("that audit says nothing of {some}", some=_some(other)))
    rows = [r for r in _open(st) if not paths or r["path"] in paths]
    good, bad = [r for r in rows if _whole(r)], [r for r in rows if not _whole(r)]
    if bad and (paths or not good):
        raise AuditError(tr("not read or not compared in full, so it is not accepted: {some}", some=_some([r["path"] for r in bad])))
    if not good:
        raise AuditError(tr("all of it was accepted already"))
    return good, bad


def offer(base: Path, aid: str, rid: str, paths: list[str]) -> dict:
    st = load(base, aid)
    good, bad = acceptable(st, rid, paths)
    return {"at": st["last"]["at"], "rows": good, "bad": bad}


def _log(base: Path, aid: str, host: str, text: str, rows: list[dict]) -> None:
    """En el registro del testigo, antes de que valga: sin apuntarlo no se acepta ni se retira nada."""
    at = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime())
    for i in range(0, len(rows), 50):
        part = rows[i:i + 50]
        rec = {"at": at, "agent": aid, "host": host, "sev": "info", "key": None,
               "text": f"{text}: {_some(list(dict.fromkeys(r['path'] for r in part)))}", "rows": [akey(r) for r in part]}
        config.append_line(Path(base) / "events.jsonl", json.dumps(rec), sync=True)


def accept(base: Path, aid: str, host: str, rid: str, seen: list, by: str) -> int:
    """Acepta lo que se enseñó (`seen`, sus claves), si la última auditoría sigue siendo esa."""
    with edit(base, aid) as st:
        want = {tuple(k) for k in seen}
        rows = list({akey(r): r for r in acceptable(st, rid, [])[0] if akey(r) in want}.values())
        if len(rows) != len(want):
            raise AuditError(tr("what that audit says changed meanwhile: look at its result again"))
        had = [e for e in st.get("accepted") or [] if akey(e) not in want]
        if len(had) + len(rows) > ACCEPTED_MAX:
            raise AuditError(tr("there are already {n} accepted changes of this server: withdraw the ones no longer needed", n=len(had)))
        _log(base, aid, host, tr("{who} accepted in the audit {rid}", who=by, rid=rid), rows)
        st["accepted"] = had + [{"what": r["what"], "path": r["path"], "ref": r["seal"][0], "disk": r["seal"][1], "at": time.time(),
                                 "by": by, "rid": rid} for r in rows]
    return len(rows)


def accepted(base: Path, aid: str, paths: list[str]) -> list[dict]:
    """Lo aceptado que sigue valiendo, de esas rutas."""
    return _accepted(load(base, aid), paths)


def _accepted(st: dict, paths: list[str]) -> list[dict]:
    rows = [e for e in st.get("accepted") or [] if not e.get("off") and e["path"] in paths]
    if other := sorted(set(paths) - {e["path"] for e in rows}):
        raise AuditError(tr("nothing accepted of {some}", some=_some(other)))
    return rows


def withdraw(base: Path, aid: str, host: str, paths: list[str], by: str) -> int:
    with edit(base, aid) as st:
        rows = _accepted(st, paths)
        _log(base, aid, host, tr("{who} withdrew what was accepted", who=by), rows)
        for e in rows:
            e["off"] = {"at": time.time(), "by": by}
    return len(rows)


# ── cómo se cuenta ───────────────────────────────────────────────────────────
def day(t: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(t))


def line(r: dict) -> str:
    p = printable(r["path"])[:200]
    if r["what"] == "hidden":
        s = tr("{p}: it is on the disk and the server says it does not exist", p=p)
    elif r["what"] == "ghost":
        s = tr("{p}: the server shows it and it is not on the disk", p=p)
    elif r["what"] == "content":
        s = tr("{p}: the server shows other contents, permissions or owner than the disk", p=p)
    elif r["what"] == "added":
        s = tr("{p}: new since then", p=p)
    elif r["what"] == "removed":
        s = tr("{p}: no longer there", p=p)
    elif r["what"] == "changed":
        s = tr("{p}: changed since then", p=p)
    elif r["what"] == "package":
        s = tr("{p}: not the one its package brought ({n})", p=p, n=printable(r.get("note") or "?")[:80])
    elif r["what"] == "boot":
        s = tr("{p}: starts something no package brought ({n})", p=p, n=printable(r.get("note") or "?")[:200])
    elif r["what"] == "preload":
        s = tr("{p}: loads this into every program: {n}", p=p, n=printable(r.get("note") or "?")[:200])
    else:
        s = tr("{p}: no package installed it", p=p)
    return s + (tr(" (already so on {d})", d=day(r["since"])) if r.get("since") else "")


def _again(res: dict) -> str:
    if res.get("again") is None:
        return ""
    return tr("it is repeated on its own on {d}", d=day(res["again"])) if res["again"] else \
        tr("repeat it in half an hour to finish it")


def seals(r: dict) -> list[str]:
    """Las dos huellas de una fila: la de la referencia y la del disco."""
    ref, disk = (tr("nothing there") if x == GONE else x or tr("not known") for x in r.get("seal") or ("", ""))
    return [tr("reference  {x}", x=ref), tr("disk       {x}", x=disk)]


def words(verdict: str, n: int = 0) -> str:
    if n and verdict == "clean":
        return tr("clean, with accepted changes: {n}", n=n)
    return {"lies": tr("THE SERVER IS LYING"), "review": tr("changes to check"), "failed": tr("not done"),
            "incomplete": tr("nothing found, but not everything was looked at"), "clean": tr("clean")}[verdict]


def message(res: dict, host: str) -> tuple[str, str]:
    """(gravedad, aviso) para el dueño."""
    v = res["verdict"]
    copy = "".join(f" {x[:1].upper()}{x[1:]}." for x in (_again(res), res.get("copy")) if x)
    if v == "lies":
        return "crit", tr("THE SERVER IS LYING: a copy of its disk does not match what it says of itself. {some}. Something "
                          "in its kernel hides it: do not trust any check made from inside. Isolate it (arx witness isolate "
                          "{host} --now), keep the copy, and install it again from clean media.{copy}",
                          some=_some([line(r) for r in res["lies"]], 4), host=host, copy=copy)
    if v == "review":
        rows = res["found"] or res["changes"]
        hard = any(r["what"] in ("package", "boot", "preload", "modules", "pam") for r in res["found"])
        return "high" if hard else "med", tr(
            "the audit of its disk found changes to check: {some}. If you did not make them, treat the server as broken into; if "
            "you did, accept them: arx witness audit {host} --accept {rid}. Everything: arx witness audit {host}{copy}",
            some=_some([line(r) for r in rows], 4), host=host, rid=res["rid"], copy=copy)
    if v == "failed":
        return "med", tr("the audit of its disk could not be done: {e}", e=printable(res.get("error") or "?")[:300].rstrip(".")) + ("." + copy if copy else "")
    if v == "incomplete":
        return "info", tr("the audit of its disk found nothing, but it could not look at everything: {some}",
                          some=_some(res["left"], 3)) + ("." + copy if copy else "")
    return "info", tr("the audit of its disk is clean: {n} files say the same on the disk and in the running server. What only "
                      "lives in memory is not on the disk: arx witness audit {host} --reboot", n=res["compared"],
                      host=host) + (tr(". Changes of it accepted before: {n}", n=res["accepted"]) if res.get("accepted") else "") + copy


def _known(res: dict) -> list[str]:
    """Lo aceptado de ese servidor, con quién y cuándo."""
    rows = res.get("acceptances") or []
    out = [tr("  accepted:")] if rows else []
    for e in rows[-40:]:
        out.append(tr("    · {p}: {who}, {d}", p=printable(e["path"])[:200], who=printable(e["by"])[:80], d=day(e["at"])) + (
            tr(" (withdrawn: {who}, {d})", who=printable(e["off"]["by"])[:80], d=day(e["off"]["at"])) if e.get("off") else ""))
    return out + ([f"    … +{len(rows) - 40}"] if len(rows) > 40 else [])


def report(res: dict, host: str) -> str:
    on = {akey(e) for e in res.get("acceptances") or [] if not e.get("off")}
    out = [tr("▸ audit of the disk of {h} · {t} ({how}): {v}", h=host, t=day(res["at"]), how=res["how"], v=words(res["verdict"], res.get("accepted") or 0))]
    if res.get("error"):
        return "\n".join([*out, "  " + printable(res["error"])[:400], *_known(res)])
    out.append(tr("  identifier       {rid}", rid=res["rid"]))
    out.append(tr("  compared         {n} files with what the running server says", n=res["compared"]) if res["live"]
               else tr("  compared         not with the running server: it did not answer"))
    if res.get("packages") is not None:
        out.append(tr("  packages         {n} files against their database ({os})", n=res["packages"], os=res.get("os") or "?"))
    if res.get("ref"):
        out.append(tr("  reference        the list the server sealed on {d}", d=day(res["ref"])))
    for title, rows, mark in ((tr("it does not match what the server says:"), res["lies"], "✗"),
                              (tr("on the disk:"), res["found"], "✗"),
                              (tr("changed since the reference (check each one is yours):"), res["changes"], "·")):
        if rows:
            out += [f"  {title}", *(f"    {mark} {line(r)}" + (tr(" (accepted)") if r.get("seal") and akey(r) in on else "")
                                    for r in rows[:40])]
            if len(rows) > 40:
                out.append(f"    … +{len(rows) - 40}")
    if res["verdict"] == "review" and any(_whole(r) and akey(r) not in on for r in res["found"] + res["changes"]):
        out.append(tr("  if it is yours   arx witness audit {h} --accept {rid}  (--path PATH for only some)", h=host, rid=res["rid"]))
    if res.get("ended"):
        out.append(tr("  accepted earlier and changed since: {some}", some=_some(res["ended"])))
    out += _known(res)
    if res["left"]:
        out += [tr("  not looked at:"), *(f"    · {x}" for x in res["left"])]
    out += [f"  {x}" for x in (_again(res), res.get("copy")) if x]
    if res.get("restart"):
        out.append("  " + res["restart"])
    elif res["verdict"] != "lies":
        out.append(tr("  memory           not looked at: what only lives there is not on the disk. A restart from outside "
                      "clears it: arx witness audit {h} --reboot", h=host))
    return "\n".join(out)
