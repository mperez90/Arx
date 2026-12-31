"""Arx · console.relay — el lado del AGENTE de la consola ligera (W10, 0.1.0).

Lo que el agente manda a una consola en su latido (además de las líneas del registro, que ya lleva para el
testigo) y lo que hace con las acciones que la consola le devuelve:

  · `summary()`: un resumen acotado (64 KB) y redactado de lo que el registro no trae: pendientes de nivel 2 y
    contenciones activas (con su id, para actuar), sensores en tiempo real, modo, versión, puntuación de
    endurecimiento y si este host acepta acciones de esa consola.
  · `handle(url, actions)`: las acciones que la persona pidió en la consola. Solo si TÚ las activaste en este host
    para esa consola (`arx console actions on`, con tu palabra). Las que aflojan (deshacer, autorizar, silenciar)
    llevan el código TOTP de ESTE host, que se verifica aquí con su secreto (el mismo de Telegram, con su
    antirreplay y su bloqueo): una consola comprometida no puede actuar sin un código fresco. Bloquear un origen
    endurece y no lo pide. El resultado vuelve en el latido siguiente.

Todo lo que sale pasa por `redact.scrub` y `printable`: la consola lo pinta como texto, pero lo que nunca sale no
hay que pintarlo.
"""
from __future__ import annotations

import contextvars
import ipaddress
import json
import re
import threading
import time

from arx import config, memo
from arx.i18n import tr
from arx.redact import printable, scrub

MAX_SUMMARY = 64 * 1024
MAX_ITEMS = 50
MAX_ACTIONS = 5
MAX_RESULTS = 20
MUTE_MAX_H = 24
ACTIONS = ("undo", "authorize", "mute", "block", "hold", "permanent", "share", "lift", "confirm", "contain", "work_close")
# mantener o hacer permanente un bloqueo sin plazo endurece: sin código; levantarlo afloja: con código
NEEDS_CODE = {"undo", "authorize", "mute", "lift"}
_DECISION_REF = re.compile(r"^[0-9A-Za-z_.:@\-]{1,100}$")   # intrusion:<cuenta>, una IP, IP:puerto o una huella
_ID_RE = re.compile(r"^[0-9a-f]{16}$")
_CODE_RE = re.compile(r"[0-9]{6}")   # 0.1.2 (C1): «\d» casa también dígitos Unicode
# lo que cada acción acepta como referencia (lo mismo en la consola y aquí): un id de `arx undo` puede llevar el
# nombre de un fichero en cuarentena, con espacios; nunca caracteres de control
_REFS = {"undo": re.compile(r"^[^\x00-\x1f\x7f]{1,200}$"), "authorize": re.compile(r"^[0-9A-Za-z_-]{1,40}$"),
         "mute": re.compile(r"^\d{1,2}$"), "block": re.compile(r"^[0-9A-Fa-f.:]{2,45}$"),
         "hold": _DECISION_REF, "permanent": _DECISION_REF, "share": _DECISION_REF, "lift": _DECISION_REF,
         "confirm": re.compile(r"^[0-9a-f]{6}$"),
         # 0.1.3 (F5): an account of the server to contain; a work window to close
         "contain": re.compile(r"^[a-z_][a-z0-9_.-]{0,31}\$?$"), "work_close": re.compile(r"^[0-9a-f]{8}$")}


def valid_ref(action: str, ref: str) -> bool:
    rx = _REFS.get(action)
    return bool(rx and isinstance(ref, str) and rx.fullmatch(ref))   # fullmatch: «$» dejaba pasar un \n final

_lock = threading.Lock()


def _state_path():
    return config.state_dir() / "console-relay.json"


def allowed(url: str, cfg: dict | None = None) -> bool:
    """¿Aceptas acciones de esa consola? Solo las URL que activaste tú, una a una."""
    c = ((cfg if cfg is not None else config.load_config()) or {}).get("console") or {}
    return url in (c.get("actions_from") or [])


def _txt(v, n: int = 200) -> str:
    return printable(scrub(str(v if v is not None else "")))[:n]


def _said(v, n: int = 200, cfg: dict | None = None) -> str:
    """A text for the console (not a reference to act on): with ai.anonymize, no origin of a person in clear."""
    from arx.ai import privacy
    return _txt(privacy.for_channel(v, cfg), n)


def _sensors() -> dict:
    out: dict = {}
    for name, fn in (("netnew", lambda: __import__("arx.modules.netnew", fromlist=["x"]).status().get("mode")),
                     ("ransomware", lambda: __import__("arx.modules.ransomware", fromlist=["x"]).status().get("mode")),
                     ("crowdsec", lambda: __import__("arx.modules.crowdsec", fromlist=["x"]).saved_status().get("mode"))):
        try:
            v = fn()
        except Exception:  # noqa: BLE001 - un sensor que no contesta no rompe el resumen
            v = None
        if v:
            out[name] = _txt(v, 32)
    return out


_score = [0.0, None]
SCORE_EVERY_S = 600


def _hardening() -> int | None:
    """La puntuación de endurecimiento, como mucho una vez cada 10 min (lee sysctl y ficheros)."""
    if time.monotonic() - _score[0] < SCORE_EVERY_S and _score[0]:
        return _score[1]
    try:
        from arx.modules import hardening
        sc = hardening.score().get("score")
        _score[1] = int(sc) if isinstance(sc, (int, float)) else None
    except Exception:  # noqa: BLE001
        _score[1] = None
    _score[0] = time.monotonic()
    return _score[1]


USERS_EVERY_S = 600
USERS_MAX = 50
_users_cache = memo.Memo(USERS_EVERY_S, retry=30.0, retry_max=USERS_EVERY_S, stale=True)


def _users() -> list[dict]:
    """0.1.3 (F5): the accounts that can log in or act, with their level and signals (the inventory reads sudo of every
    account: as much as once every 10 min)."""
    def look() -> list[dict]:
        from arx.modules import users
        accts = [a for a in users.inventory(users.context(), note=False) if a["level"] >= 1 or a["signals"]]
        return [{"name": _txt(a["name"], 32), "level": int(a["level"]), "level_name": _txt(a["level_name"], 20),
                 "phrase": _txt(a["phrase"], 160), "because": _said(a["because"], 200),
                 "signals": [_said(s.get("text"), 200) for s in a["signals"][:3]]} for a in accts[:USERS_MAX]]
    return _users_cache.get("users", look, [])   # without the inventory, the rest of the summary


def _windows() -> list[dict]:
    """0.1.3 (F5): the work windows of the last day, with what each one proposes and what was said at once."""
    try:
        from arx.modules import selfprotect, workwin
        ws = (selfprotect.ask_gate({"op": "work_list"}, limit=1 << 18) or {}).get("windows") or []
        rec = workwin.load_state()
    except Exception:  # noqa: BLE001
        return []
    out = []
    for w in ws[:20]:
        items = ((rec.get(str(w.get("id"))) or {}).get("items") or {}).values()
        n = {c: sum(1 for i in items if i.get("cls") == c and not i.get("accepted")) for c in "ABC"}
        out.append({"id": _txt(w.get("id"), 8), "account": _txt(w.get("account"), 32),
                    "since": int(float(w.get("since") or 0)), "until": int(float(w.get("until") or 0)),
                    "reason": _said(w.get("reason"), 200), "closed_by": _txt(w.get("closed_by"), 40),
                    "signals": [_txt(x, 30) for x in ((rec.get(str(w.get("id"))) or {}).get("signals") or [])][:3],
                    "proposed": n["C"], "dangerous": n["B"], "attack": n["A"]})
    return out


def _custody() -> dict | None:
    """0.1.3: what is in custody, who is working in it and what waits for a signature. It is only shown: nothing is
    signed, opened or taken out from the console. None with nothing in custody."""
    try:
        from arx.modules import custody, selfprotect
        if not custody.roots_now():
            return None
        r = selfprotect.ask_gate({"op": "custody_list"}, limit=1 << 20) or {}
        path = {x["id"]: x["path"] for x in r.get("roots") or []}
        return {"closed": bool(r.get("armed")),
                "roots": [{"path": _txt(x.get("path"), 200), "by": _txt(x.get("by"), 32), "since": int(x.get("wall") or 0)}
                          for x in (r.get("roots") or [])[:20]],
                "readers": [{"unit": _txt(x.get("unit"), 80), "path": _txt(path.get(x.get("root")), 200),
                             "on": bool(x.get("running"))} for x in (r.get("readers") or [])[:20]],
                "rooms": [{"id": _txt(x.get("id"), 12), "account": _txt(x.get("account"), 32),
                           "path": _txt(path.get(x.get("root")), 200), "since": int(x.get("wall") or 0),
                           "kib": int(x.get("seen") or 0) // 1024} for x in (r.get("rooms") or [])[:20]],
                "requests": [{"id": _txt(q.get("id"), 12), "by": _txt(q.get("by"), 32), "what": _said(custody.what_text(q.get("kind"), q.get("detail") or {}), 300),
                              "signs": len(q.get("signs") or []), "left": int(q.get("left") or 0)}
                             for q in (r.get("reqs") or []) if q.get("state") == "waiting"][:20]}
    except Exception:  # noqa: BLE001
        return None


def summary(url: str, cfg: dict | None = None) -> dict:
    """El resumen para esa consola. Nunca lanza: lo que no se pueda leer, falta."""
    from arx import __version__
    s: dict = {"v": 1, "version": __version__, "actions": allowed(url, cfg), "at": int(time.time())}
    try:
        from arx.modules import response
        s["pending"] = [{"id": _txt(p.get("id"), 16), "kind": _txt(p.get("kind"), 40), "sev": _txt(p.get("sev"), 8),
                         "detail": _said(p.get("detail"), cfg=cfg), "action": _said(p.get("remediation"), 160, cfg),
                         "at": _txt(p.get("created") or p.get("at"), 32)}
                        for p in response.list_pending()[:MAX_ITEMS]]
        # la referencia ENTERA (un id de cuarentena lleva el nombre del fichero); sin id, su IP o su cuenta
        s["undoable"] = [{"id": _txt(u.get("id") or u.get("ip") or u.get("user"), 200), "kind": _txt(u.get("kind"), 20),
                          "detail": _said(u.get("detail"), cfg=cfg), "until": _txt(u.get("until"), 32),
                          "since": _txt(u.get("since"), 32)}
                         for u in response.undoable()[:MAX_ITEMS]]
        # lo que una intrusión dejó bloqueado sin plazo y espera a que alguien decida (rc7)
        s["decisions"] = [{"group": _txt(e.get("group"), 100), "n": int(e.get("n") or 0),
                           "detail": _said("; ".join(e.get("details") or []), cfg=cfg), "since": _txt(e.get("since"), 32)}
                          for e in response.pending_decisions()[:MAX_ITEMS]]
        s["brake"] = bool(response.breaker_tripped())
    except Exception:  # noqa: BLE001
        pass
    s["hardening"] = _hardening()
    try:
        from arx import notify
        s["muted"] = bool(notify.muted())
    except Exception:  # noqa: BLE001
        pass
    s["sensors"] = _sensors()
    s["users"] = _users()
    s["windows"] = _windows()
    if (held := _custody()) is not None:
        s["custody"] = held
    try:   # 0.1.2 (01-M2): lo que espera una confirmación (lo pedido por otro canal se confirma desde aquí)
        from arx.modules import confirm
        s["loosen"] = "confirm" if confirm.needed(cfg) else "code"
        s["confirm"] = [{"id": _txt(e.get("id"), 12), "what": _said(e.get("what"), cfg=cfg), "via": _txt(e.get("via"), 20),
                         "until": int(float(e.get("until") or 0))} for e in confirm.pending()[:MAX_ITEMS]]
    except Exception:  # noqa: BLE001
        pass
    while len(json.dumps(s)) > MAX_SUMMARY and (s.get("undoable") or s.get("pending") or s.get("decisions")):
        for k in ("undoable", "pending", "decisions"):
            if s.get(k):
                s[k] = s[k][: len(s[k]) // 2]
    return s


# ── acciones ─────────────────────────────────────────────────────────────────
def _load() -> dict:
    d = config.read_json(_state_path(), {}) or {}
    return d if isinstance(d, dict) else {}


def take_results(url: str) -> list[dict]:
    """Los resultados que aún no llegaron a esa consola (se quitan al llevárselos; si el latido falla, vuelven)."""
    with _lock, config.locked("console-relay"):
        d = _load()
        out = (d.get("results") or {}).pop(url, [])
        config.write_json(_state_path(), d)
    return out if isinstance(out, list) else []


def give_back(url: str, results: list[dict]) -> None:
    if not results:
        return
    with _lock, config.locked("console-relay"):
        d = _load()
        box = d.setdefault("results", {}).setdefault(url, [])
        box[:0] = results
        del box[MAX_RESULTS:]
        config.write_json(_state_path(), d)


def _remember(url: str, results: list[dict], done_ids: list[str]) -> None:
    with _lock, config.locked("console-relay"):
        d = _load()
        box = d.setdefault("results", {}).setdefault(url, [])
        box.extend(results)
        del box[:-MAX_RESULTS]
        seen = d.setdefault("seen", [])
        seen.extend(done_ids)
        del seen[:-500]
        config.write_json(_state_path(), d)


_CHAN = contextvars.ContextVar("console_channel", default="console")   # 0.1.3 (F5): «console:<persona>» or the console
_PERSON_RE = re.compile(r"[a-z][a-z0-9_.-]{1,31}")


def _check_code(code: str | None, perm: str) -> str | None:
    """Con cuentas (rc14): la cuenta ligada a la consola necesita `perm` y, si se da `code`, es SU código. Sin
    cuentas: el código del servidor (el de Telegram), solo para lo que lo pide. 0.1.3 (F5): la de la persona que lo
    pidió («console:<persona>»), con su código, nunca el de otra."""
    from arx import accounts
    if accounts.exist():
        why, _name = accounts.channel_check(_CHAN.get(), perm, code)
        return why
    if code is None:
        return None
    from arx.modules import telegram
    if not config.load_secrets().get("telegram_totp"):
        return tr("this host has no TOTP code configured (arx console actions on creates it)")
    return telegram._check_code(code)


def _by() -> str:
    from arx import accounts
    name = accounts.channel_account(_CHAN.get())
    return f"console:{name}" if name else "console"


def _do(action: str, ref: str, not_mine: bool = False) -> tuple[bool, str]:
    from arx.modules import response
    if action == "undo":
        return response.undo(ref)
    if action == "authorize":
        item = response.authorize_pending(ref)
        if not item:
            return False, tr("No pending action with id {target}.", target=ref)
        return True, tr("Authorized: {detail}\n{executed}", detail=item["detail"], executed=item.get("executed", "—"))
    if action == "mute":
        from arx import notify
        try:
            hours = max(1, min(MUTE_MAX_H, int(ref)))
        except ValueError:
            return False, tr("say for how many hours (1-{n})", n=MUTE_MAX_H)
        notify.mute(hours)
        return True, tr("alerts muted for {h} h (critical ones still go out)", h=hours)
    if action == "block":
        try:
            ipaddress.ip_address(ref)
        except ValueError:
            return False, tr("not an IP address: {ip}", ip=ref)
        return response.block_source(ref, _by())
    if action == "hold":
        return response.decide_blocks(ref, "kept", _by())
    if action == "permanent":
        return response.decide_blocks(ref, "permanent", _by())
    if action == "share":
        return response.decide_blocks(ref, "shared", _by())
    if action == "lift":
        return response.lift_blocks(ref, _by())
    if action == "contain":   # 0.1.3 (F5): the default items of the plan, as from the chat
        from arx.modules import contain
        return contain.chat(ref, "console", _by(), config.load_config(), not_mine=not_mine)
    if action == "work_close":   # closing it only hardens
        from arx import accounts
        from arx.modules import workwin
        return workwin.chat_close(ref, accounts.channel_account(_CHAN.get()), _by(), lambda perm: _check_code(None, perm))
    return False, tr("Unknown action.")


def _tell(url: str, action: str, ref: str, ok: bool) -> None:
    """Lo que se aflojó desde la consola, y los bloqueos que pidió (R1), por los canales de ESTE host (en otro hilo: el
    latido no espera). El código TOTP no va atado a una acción: lo que hace la consola se dice por un camino que ella no
    controla."""
    from arx import notify
    try:
        if not notify.channels():
            return
    except Exception:  # noqa: BLE001
        return
    text = tr("🖥 From the console {u}: {a} {r} → {res}. If it wasn't you, turn console actions off on this server: "
              "arx console actions off", u=url, a=action, r=_txt(ref, 120), res=tr("done") if ok else tr("refused"))
    threading.Thread(target=lambda: notify.send(text, budget_s=20), name="arx-console-tell", daemon=True).start()


def handle(url: str, actions, cfg: dict | None = None) -> list[dict]:
    """Ejecuta las acciones que devolvió la consola de `url`. Devuelve los resultados (también quedan guardados
    para el latido siguiente). Revisión 0.1.2: una acción que falla por lo que sea (el disco lleno al apuntar el uso
    de un código, una petición que no se puede guardar) se rechaza y se sigue con las demás: nunca tumba el latido."""
    from arx.ai import privacy
    if not isinstance(actions, list) or not actions:
        return []
    results, done = [], []
    seen = set(_load().get("seen") or [])
    on = allowed(url, cfg)
    for a in actions[:MAX_ACTIONS]:
        if not isinstance(a, dict) or not _ID_RE.fullmatch(str(a.get("id") or "")):
            continue
        aid = str(a["id"])
        if aid in seen or aid in done:
            continue                                    # la misma petición dos veces: una sola ejecución
        done.append(aid)
        person = str(a.get("person") or "")
        tok = _CHAN.set(f"console:{person}" if _PERSON_RE.fullmatch(person) else "console")
        try:
            r = _one(url, a, on, cfg)
            results.append({"id": aid, **r, "msg": privacy.for_channel(r.get("msg"), cfg)})
        except Exception as e:  # noqa: BLE001 - lo que no se pudo hacer, no se hizo: se dice y se sigue
            results.append({"id": aid, "ok": False, "msg": tr("not done ({name})", name=type(e).__name__)})
        finally:
            _CHAN.reset(tok)
    try:
        _remember(url, results, done)
    except OSError:
        pass   # sin disco, el resultado va en este latido y no se repite; las acciones ya no se vuelven a ejecutar
    return results


def _refused(action: str, ref: str, why: str) -> dict:
    from arx.modules import response
    try:
        response.record({"kind": "console_action_refused", "sev": "med", "action": action, "ref": ref,
                         "detail": tr("the console asked to {a} {r}: {why}", a=action, r=ref, why=why)})
    except OSError:
        pass
    return {"ok": False, "msg": why}


def _one(url: str, a: dict, on: bool, cfg: dict | None) -> dict:
    """Una acción de la consola: {ok, msg}."""
    from arx.modules import confirm, response
    action, ref, code = a.get("action"), str(a.get("ref") or ""), str(a.get("code") or "")
    if not on:
        return {"ok": False, "msg": tr("actions from the console are off on this host (arx console actions on, there)")}
    if action not in ACTIONS or not valid_ref(action, ref):
        return {"ok": False, "msg": tr("Unknown action.")}
    if action == "confirm":
        # 0.1.2 (01-M2): la consola confirma lo que se pidió por OTRO canal, con el código de su propia cuenta
        entry = confirm.find(ref)
        if entry is None or entry.get("via") == "console":
            ok, msg = confirm.run(ref, via="console", by=_by())       # dice por qué no, sin gastar un código
        else:
            why = _check_code(code, str(entry.get("perm") or "decide")) if _CODE_RE.fullmatch(code) \
                else tr("This needs your 6-digit code.")
            ok, msg = (False, why) if why else confirm.run(ref, via="console", by=_by())
        return {"ok": bool(ok), "msg": _txt(msg, 400)}
    if action == "contain":   # 0.1.3 (F5): it hardens, but always with the code of whoever does it (decision 4)
        why = _check_code(code, "decide") if _CODE_RE.fullmatch(code) else tr("This needs your 6-digit code.")
        if why:
            return _refused(action, ref, why)
        ok, msg = _do(action, ref, a.get("not_mine") is True)
        _tell(url, action, ref, ok)
        return {"ok": bool(ok), "msg": _txt(msg, 800)}
    if action == "work_close":
        ok, msg = _do(action, ref)
        return {"ok": True, "msg": _txt(msg, 400)} if ok else _refused(action, ref, _txt(msg, 400))
    if action in NEEDS_CODE and confirm.needed(cfg):
        # 0.1.2 (01-M2 y 01-M4): lo que afloja, pedido desde la consola, es una petición que se confirma por otro
        # camino. Por la consola ya no viaja ningún código: ni se pide ni se mira el que llegue
        from arx import accounts
        perm = "maintain" if action == "mute" else "decide"
        why = _check_code(None, perm)
        if why:
            return _refused(action, ref, why)
        if action == "mute":
            try:
                ref = str(max(1, min(MUTE_MAX_H, int(ref))))
            except ValueError:
                return {"ok": False, "msg": tr("say for how many hours (1-{n})", n=MUTE_MAX_H)}
        entry = confirm.request("console", accounts.channel_account(_CHAN.get()), perm, [action, ref],
                                tr("from the console: {a} {r}", a=action, r=ref))
        if entry is None:
            return {"ok": False, "msg": _txt(confirm.not_noted(), 400)}
        return {"ok": True, "msg": _txt(confirm.reply(entry), 400)}
    if action in NEEDS_CODE:
        why = _check_code(code, "maintain" if action == "mute" else "decide") if _CODE_RE.fullmatch(code) \
            else tr("This needs your 6-digit code.")
    else:
        why = _check_code(None, "operate")
    if why:
        return _refused(action, ref, why)
    if action == "block" and not _block_quota(url):
        # R1: pasado su cupo de bloqueos de la hora, la consola no bloquea más hasta que pase; se avisa igual
        _tell(url, action, ref, False)
        return _refused(action, ref, tr("too many blocks asked from this console in the last hour"))
    response.record({"kind": "operator_action", "sev": "info", "action": action, "ref": ref, "by": _by(),
                     "detail": tr("from the console: {a} {r}", a=action, r=ref)})
    try:
        ok, msg = _do(action, ref)
    except Exception as e:  # noqa: BLE001 - una acción rota no tumba el latido
        ok, msg = False, f"{type(e).__name__}"
    if action in NEEDS_CODE or action == "block":   # R1: un bloqueo pedido desde la consola también se avisa
        _tell(url, action, ref, ok)
    return {"ok": bool(ok), "msg": _txt(msg, 400)}


CONSOLE_BLOCKS_PER_H = 20   # R1: bloqueos que una consola puede pedir en una hora


_BLOCKS_MEM: dict[str, list[float]] = {}   # R1: lo mismo en memoria (el disco lleno no quita el tope)


def _block_quota(url: str, now: float | None = None) -> bool:
    """R1: ¿le queda a esta consola cupo de bloqueos en la última hora? Si sí, lo gasta. Se apunta en el estado y en
    la memoria del proceso: sin disco, el bloqueo (que endurece) se hace igual, y el tope sigue contando."""
    now = time.time() if now is None else now
    with _lock:
        mem = [t for t in _BLOCKS_MEM.get(url) or [] if now - t < 3600]
        try:
            with config.locked("console-relay"):
                d = _load()
                box = d.setdefault("blocks", {})
                disk = [float(t) for t in box.get(url) or [] if isinstance(t, (int, float)) and now - float(t) < 3600]
                seen = disk if len(disk) >= len(mem) else mem
                granted = len(seen) < CONSOLE_BLOCKS_PER_H
                seen = seen + [now] if granted else seen
                box[url] = seen
                for u in [u for u, ts in box.items() if not [t for t in ts or [] if now - float(t) < 3600]]:
                    del box[u]
                config.write_json(_state_path(), d)
        except OSError:
            granted = len(mem) < CONSOLE_BLOCKS_PER_H
            seen = mem + [now] if granted else mem
        _BLOCKS_MEM[url] = seen[-CONSOLE_BLOCKS_PER_H:]
        return granted
