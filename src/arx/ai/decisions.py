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

from arx import redact
from arx import config

REVERTED_TTL_DAYS = 90
RELEASED_TTL_H = 24         # lo que iba en una contención que soltaste entera
RELEASED_PROCS = 256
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
    data.setdefault("learned", {})
    data.setdefault("released", {})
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
        e.update(at=_iso(now), by=redact.cut(by, 40), n=int(e.get("n", 0)) + 1,
                 detail=redact.cut(detail or e.get("detail") or "", 300), kind=kind or e.get("kind"),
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


def record_released(members: list[dict], by: str, now: datetime | None = None) -> int:
    """Lo que reunía una contención que soltaste entera (la de un actor, su congelación). Soltarla no dice que cada cosa
    fuera normal: se recuerda un día, por actor y comportamiento, y con sus procesos (`procs`)."""
    now = now or _now()
    n = 0
    with _lock:
        data = _load()
        rel = data["released"]
        for k in [k for k, e in rel.items() if _over(e, now)]:
            rel.pop(k)
        for m in members:
            if not isinstance(m.get("bfp"), str) or not m["bfp"]:
                continue
            k = f"{m.get('who') or '?'}|{m['bfp']}"
            procs = [list(p) for p in dict.fromkeys(tuple(p) for p in [*((rel.get(k) or {}).get("procs") or []),
                                                                       *(m.get("procs") or [])])]
            rel[k] = {"at": _iso(now), "expires": _iso(now + timedelta(hours=RELEASED_TTL_H)),
                      **({"at_o": o} if (o := _obs_at(now)) else {}), "by": redact.cut(by, 40), "kind": m.get("kind"),
                      "sev": m.get("sev"), "detail": redact.cut(m.get("detail") or "", 300), "procs": procs[-RELEASED_PROCS:]}
            n += 1
        for old in sorted(rel, key=lambda k: rel[k].get("at", ""))[:max(0, len(rel) - MAX_ENTRIES)]:
            rel.pop(old)
        config.write_json(_path(), data)
    return n


def _over(e: dict, now: datetime) -> bool:
    try:
        return _expired(e, now)
    except (KeyError, ValueError, TypeError):
        return True


def released(who: str, bfp: str | None, sev: str | None = None, procs=(), exact: bool = False,
             now: datetime | None = None) -> dict | None:
    """¿Soltaste hoy esto mismo, de ese actor, con todo lo suyo? `exact`: solo si son los mismos procesos (los que se
    sepan); uno nuevo es otra vez. Nunca si ahora es más grave."""
    from arx import notify
    e = _load()["released"].get(f"{who}|{bfp}") if isinstance(bfp, str) and bfp else None
    if not e or _over(e, now or _now()):
        return None
    if notify.SEV_RANK.get(sev, 9) < notify.SEV_RANK.get(e.get("sev"), 9):
        return None
    if exact and not {tuple(p) for p in procs} <= {tuple(p) for p in e.get("procs") or []}:
        return None
    return e


def _released_as(data: dict, bfp: str) -> list[str]:
    return [k for k in data["released"] if k.rpartition("|")[2] == bfp]


def known(bfp: str) -> bool:
    """Is there anything to forget under that fingerprint? (asked before asking for an account)"""
    data = _load()
    return bfp in data["reverted"] or bool(_released_as(data, bfp))


def forget(bfp: str) -> bool:
    with _lock:
        data = _load()
        mine = _released_as(data, bfp)
        if data["reverted"].pop(bfp, None) is None and not mine:
            return False
        for k in mine:
            data["released"].pop(k)
        config.write_json(_path(), data)
    return True


def listed(now: datetime | None = None) -> list[dict]:
    out = []
    for bfp, e in sorted(_load()["reverted"].items(), key=lambda kv: kv[1].get("at", ""), reverse=True):
        if reverted(bfp, now):
            out.append({"bfp": bfp, **e})
    return out


def released_list(now: datetime | None = None) -> list[dict]:
    rel = {k: e for k, e in _load()["released"].items() if not _over(e, now or _now())}
    return [{"who": k.rpartition("|")[0], "bfp": k.rpartition("|")[2], **e}
            for k, e in sorted(rel.items(), key=lambda kv: kv[1].get("at", ""), reverse=True)]


# ── E6 · excepciones aprendidas ──────────────────────────────────────────────
# «Esto es normal», dicho por ti y solo por ti (botón con código, o `arx ai learned add` con la palabra). Una excepción
# es estrecha: la huella de comportamiento entera, nunca un comodín; caduca a los LEARNED_TTL_DAYS; se lista y se borra.
# Regla asimétrica: para AFLOJAR hace falta algo que el atacante no pueda escribir. Una huella cuyo único ancla es un
# nombre, una ruta o una unidad (todo eso lo elige quien ejecuta) no se aprende; endurecer no pide nada.
LEARNED_TTL_DAYS = 90
# Lo que es malicioso por naturaleza nunca se aprende como normal: se acepta caso a caso o se arregla.
NEVER_LEARN = frozenset({
    "reverse_shell", "fileless_exec", "ptrace_attach", "injected_library", "log_tamper", "self_tamper",
    "self_stopped", "kernel_module_hidden", "cryptominer", "attack_tool", "webshell_file", "canary", "uid0_account",
    "mac_weakened", "firewall_reset", "audit_blind", "sensitive_read", "firewall_weakened", "sysctl_weakened",
    "table_emptied", "nft_table_changed",
    "canary_echo", "canary_echo_hijack", "canary_echo_flooded", "canary_key_read",   # 0.1.2 · canarios: nunca normal
    "bot_token_shared",
})
# Anclas que el atacante no fabrica: el contenido (hash) de lo que corre o se toca, la imagen, la llave, el origen o
# el destino de red.
ANCHORS = ("exe_sha256", "path_sha256", "image", "key", "origin", "dest", "module")
WRITABLE = ("/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/", "/run/lock/", "/home/", "/root/")


def learnable(parts: dict) -> str | None:
    """None si esa huella se puede aprender como normal; si no, por qué no."""
    from arx.i18n import tr
    kind = parts.get("kind")
    if kind in NEVER_LEARN:
        return tr("a {kind} is never normal: accept it case by case, or fix it", kind=kind)
    if not any(parts.get(a) for a in ANCHORS):
        return tr("nothing in it identifies the behavior beyond names and paths an attacker can choose: it cannot be "
                  "made a narrow exception")
    exe = parts.get("exe")
    if isinstance(exe, str) and exe.startswith(WRITABLE):
        return tr("it runs from a place others can write ({exe}): not an exception", exe=exe)
    return None


def learn(bfp: str | None, parts: dict, by: str, detail: str | None = None, sev: str | None = None,
          now: datetime | None = None) -> tuple[bool, str | None]:
    """Anota la excepción. (False, motivo) si la huella no se puede aprender."""
    if not isinstance(bfp, str) or not bfp:
        return False, "no fingerprint"
    why = learnable(parts or {})
    if why:
        return False, why
    now = now or _now()
    with _lock:
        data = _load()
        data["learned"][bfp] = {"at": _iso(now), "expires": _iso(now + timedelta(days=LEARNED_TTL_DAYS)),
                                **({"at_o": m} if (m := _obs_at(now)) else {}),
                                "by": redact.cut(by, 40), "detail": redact.cut(detail or "", 300), "kind": parts.get("kind"),
                                "sev": sev, "anchors": sorted(a for a in ANCHORS if parts.get(a))}
        if len(data["learned"]) > MAX_ENTRIES:
            for old in sorted(data["learned"], key=lambda k: data["learned"][k].get("at", ""))[
                    :len(data["learned"]) - MAX_ENTRIES]:
                data["learned"].pop(old, None)
        config.write_json(_path(), data)
    return True, None


def _obs_at(now: datetime) -> dict | None:
    from arx import obstime
    try:
        return obstime.mark_at(now.timestamp())
    except Exception:  # noqa: BLE001
        return None


def _expired(e: dict, now: datetime) -> bool:
    """0.1.2 · estado (revisión R): una excepción aprendida AFLOJA la vigilancia; caduca en cuanto la pared O el tiempo
    observado dicen que pasaron LEARNED_TTL_DAYS (un salto del reloj hacia atrás ya no la alarga)."""
    from arx import obstime
    at = datetime.fromisoformat(e["at"]) if e.get("at") else None
    if at is None:
        return now >= datetime.fromisoformat(e["expires"])
    ttl = (datetime.fromisoformat(e["expires"]) - at).total_seconds()
    return obstime.elapsed_for(e.get("at_o"), (now - at).total_seconds(), ends_loosening=True) >= ttl


def learned(bfp: str | None, sev: str | None = None, now: datetime | None = None) -> dict | None:
    """La excepción vigente de esa huella, si la gravedad de ahora no es mayor que la de entonces."""
    if not isinstance(bfp, str) or not bfp:
        return None
    e = _load()["learned"].get(bfp)
    if not e:
        return None
    try:
        if _expired(e, now or _now()):
            return None
    except (KeyError, ValueError):
        return None
    from arx import notify
    rank = notify.SEV_RANK
    if sev and e.get("sev") and rank.get(sev, 9) < rank.get(e["sev"], 9):
        return None   # más grave que cuando dijiste que era normal: caso nuevo
    return e


def unlearn(bfp: str) -> bool:
    with _lock:
        data = _load()
        if data["learned"].pop(bfp, None) is None:
            return False
        config.write_json(_path(), data)
    return True


def learned_list(now: datetime | None = None) -> list[dict]:
    out = []
    for bfp, e in sorted(_load()["learned"].items(), key=lambda kv: kv[1].get("at", ""), reverse=True):
        try:
            alive = not _expired(e, now or _now())
        except (KeyError, ValueError):
            alive = False
        if alive:
            out.append({"bfp": bfp, **e})
    return out
