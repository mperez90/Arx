"""Arx · ai.decisions: lo que decidiste, recordado por huella de comportamiento (E5)

Cuando deshaces algo que Arx hizo por su cuenta (`arx undo`, `unblock`, `unlock`, soltar un confinamiento, el botón
Revertir), queda anotado aquí con la huella de comportamiento (ai.fingerprint) de lo que se había contenido. Si ese
MISMO comportamiento vuelve, nadie actúa solo, ni la capa determinista ni el operador: se avisa recordando que lo
revertiste. Otro binario, otro origen u otra gravedad es otra huella: un caso nuevo, y se actúa como siempre.

Una reversión caduca a los REVERTED_TTL_DAYS (se revisa, no se olvida en silencio: `arx ai decisions` la lista y la
puedes borrar antes).
"""
from __future__ import annotations

import threading
from datetime import datetime, timedelta, timezone

from arx import config

REVERTED_TTL_DAYS = 90
MAX_ENTRIES = 2000
_lock = threading.Lock()


def _path():
    return config.state_dir() / "decisions.json"


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.isoformat(timespec="seconds")


def _load() -> dict:
    data = config.read_json(_path(), {}) or {}
    data.setdefault("reverted", {})
    return data


def record_reverted(bfp: str | None, by: str, detail: str | None = None, kind: str | None = None,
                    sev: str | None = None, now: datetime | None = None) -> bool:
    """Anota que el usuario revirtió lo hecho sobre la huella `bfp`. False si no hay huella."""
    if not isinstance(bfp, str) or not bfp:
        return False
    now = now or _now()
    with _lock:
        data = _load()
        rev = data["reverted"]
        e = rev.get(bfp) or {"n": 0, "first": _iso(now)}
        e.update(at=_iso(now), by=str(by)[:40], n=int(e.get("n", 0)) + 1,
                 detail=str(detail or e.get("detail") or "")[:300], kind=kind or e.get("kind"),
                 sev=sev or e.get("sev"))
        rev[bfp] = e
        if len(rev) > MAX_ENTRIES:
            for old in sorted(rev, key=lambda k: rev[k].get("at", ""))[:len(rev) - MAX_ENTRIES]:
                rev.pop(old, None)
        config.write_json(_path(), data)
    return True


def reverted(bfp: str | None, now: datetime | None = None) -> dict | None:
    """La reversión vigente de esa huella, o None."""
    if not isinstance(bfp, str) or not bfp:
        return None
    e = _load()["reverted"].get(bfp)
    if not e:
        return None
    try:
        at = datetime.fromisoformat(e["at"])
    except (KeyError, ValueError):
        return None
    if (now or _now()) - at > timedelta(days=REVERTED_TTL_DAYS):
        return None
    return e


def still_reverted(bfp: str | None, sev: str | None, now: datetime | None = None) -> dict | None:
    """¿Respetar la reversión? Sí si existe y la gravedad de ahora no es MAYOR que la de entonces."""
    from arx import notify
    e = reverted(bfp, now)
    if not e:
        return None
    rank = notify.SEV_RANK
    if sev and e.get("sev") and rank.get(sev, 9) < rank.get(e["sev"], 9):
        return None  # más grave que cuando lo revertiste: caso nuevo
    return e


def forget(bfp: str) -> bool:
    with _lock:
        data = _load()
        if data["reverted"].pop(bfp, None) is None:
            return False
        config.write_json(_path(), data)
    return True


def listed(now: datetime | None = None) -> list[dict]:
    out = []
    for bfp, e in sorted(_load()["reverted"].items(), key=lambda kv: kv[1].get("at", ""), reverse=True):
        if reverted(bfp, now):
            out.append({"bfp": bfp, **e})
    return out
