"""Arx · confirm — aflojar desde un canal es una petición que se confirma por OTRO camino (revisión 0.1.2, 01-M2, 01-M4)

Hasta la 0.1.1, en Telegram y en la consola web bastaba un código de 6 dígitos para desbloquear una cuenta, aceptar un
hallazgo, pasar a observar, pausar o silenciar: un solo factor (y, sin cuenta ligada, con los permisos del superadmin).
En la consola, además, ese código viajaba en claro hasta el servidor y no iba atado a la acción: una consola
comprometida podía cambiar «silenciar» por «deshacer».

Ahora, lo que AFLOJA pedido desde un canal no se ejecuta: queda apuntado aquí como una petición (qué, quién, por dónde)
y se avisa por todos los canales. Se ejecuta cuando alguien con ese permiso la confirma por un camino DISTINTO del que
la pidió:

    en el servidor            sudo arx confirm <id>          (su cuenta: clave y código, o la firma de su llave)
    por arx remote            ssh arx-admin@servidor confirm <id>
    desde el otro canal       el botón del aviso o /confirm <id> <código> en Telegram; «Confirmar» en la consola

Quien robe el chat y vea un código puede pedir; para que pase necesita además otro canal u otra cuenta. Y la acción que
se confirma es la que apuntó ESTE servidor, no la que diga una consola. Lo que solo endurece (bloquear un origen,
mantener un bloqueo, volver a proteger, terminar una pausa) sigue siendo un toque.

Caduca a los TTL_S (10 min), se confirma una sola vez y lo que se ejecuta sale de una lista cerrada (`OPS`).
`channels.loosen = "code"` en la configuración vuelve al comportamiento anterior (un código y ya): es una decisión del
dueño, y cambiarla pide una cuenta como cualquier otro ajuste.

Revisión 0.1.2 de los revisores (S9): con un gate que comprueba las cuentas, las peticiones viven en SU memoria (las
crea solo el guardián, que es quien lleva Telegram y el relevo de la consola) y no en /var/lib/arx/confirm.json, que
root escribía: plantaba una cuya orden real no era la que decía su texto. Lo que se enseña al confirmar sale de la
orden misma (`describe_op`), no de un texto libre. `channels.loosen = "code"` solo vale si el gate da por buena la
configuración que lo dice (una cuenta la cambió).
"""
from __future__ import annotations

import secrets
import threading
import time

from arx import config
from arx.i18n import tr
from arx.redact import printable

TTL_S = 600
MAX_PENDING = 50
MODES = ("confirm", "code")
OPS = ("unlock", "accept", "authorize", "mode", "pause", "mute", "undo", "lift", "button")
VIAS = ("telegram", "console")
_lock = threading.Lock()


def _path():
    return config.state_dir() / "confirm.json"


def _now() -> float:
    return time.time()


def mode(cfg: dict | None = None) -> str:
    """«confirm» (por defecto) o «code» (lo de antes: basta el código del canal)."""
    c = ((cfg if cfg is not None else config.load_config()) or {}).get("channels") or {}
    return "code" if isinstance(c, dict) and c.get("loosen") == "code" else "confirm"


def needed(cfg: dict | None = None) -> bool:
    """¿Aflojar desde un canal pide confirmación aquí? Con cuentas, salvo que el dueño haya elegido «code» Y el gate
    dé por buena la configuración que lo dice (revisión S9: root lo escribía a mano y los canales aflojaban igual)."""
    from arx import accounts
    if not accounts.exist():
        return False
    return mode(cfg) == "confirm" or not accounts.attested("config")


def describe_op(op: list) -> str:
    """Lo que hace la orden, dicho por la orden misma (nunca un texto que traiga la petición)."""
    op = [str(x) for x in (op or [])]
    name, args = (op[0] if op else ""), op[1:]
    a0 = printable(args[0])[:120] if args else "?"
    if name == "unlock":
        return tr("unlock the account {user}", user=a0)
    if name == "accept":
        return tr("accept the finding {id} as normal", id=a0)
    if name == "authorize":
        return tr("run the pending action {id}", id=a0)
    if name == "mode":
        return tr("switch Arx to observe mode")
    if name == "pause":
        try:
            return tr("a maintenance pause of {m} min", m=int(a0) // 60)
        except ValueError:
            return "?"
    if name == "mute":
        return tr("silence non-critical alerts for {hours} h", hours=a0)
    if name == "undo":
        return tr("undo {ref}", ref=a0)
    if name == "lift":
        return tr("lift the blocks of {ref}", ref=a0)
    if name == "button" and len(args) >= 3:
        from arx.modules import actions
        return actions.describe({"action": args[1], "ref": args[2]})
    return tr("Unknown action.")


def _gate_rules() -> str:
    from arx import accounts
    return accounts.gate_state()


def _ask(req: dict) -> dict | None:
    from arx.modules import selfprotect
    return selfprotect.ask_gate(req, timeout=10)


def _view(e: dict) -> dict:
    return {**e, "what": describe_op(e.get("op") or [])}


def _load() -> list:
    d = config.read_json(_path(), [])
    return [e for e in d if isinstance(e, dict)] if isinstance(d, list) else []


def pending(now: float | None = None) -> list[dict]:
    now = _now() if now is None else now
    if _gate_rules() == "rules":
        r = _ask({"op": "confirm_list"}) or {}
        return [_view(e) for e in r.get("entries") or [] if isinstance(e, dict)]
    return [_view(e) for e in _load() if e.get("state") == "waiting" and float(e.get("until") or 0) > now]


def _record(kind: str, sev: str, detail: str, **extra) -> None:
    try:
        from arx.modules import response
        response.record({"kind": kind, "sev": sev, "detail": detail[:400], **extra})
    except Exception:  # noqa: BLE001 - el registro no decide
        pass


def _notify(text: str, offers: list | None = None) -> None:
    try:
        from arx import notify
        notify.send(text, config.load_config(), actions=offers, budget_s=20)
    except Exception:  # noqa: BLE001 - el aviso no para la petición
        pass


def request(via: str, account: str | None, perm: str, op: list, what: str | None = None,
            now: float | None = None) -> dict | None:
    """Apunta la petición y avisa por todos los canales (con un botón para confirmarla desde el otro). Devuelve la
    entrada, con su id; None si no se pudo apuntar (el gate manda y no la toma, o no contesta: no se hace nada)."""
    now = _now() if now is None else now
    op = [str(x)[:200] for x in op][:5]
    state = _gate_rules()
    if state == "silent":
        return None
    if state == "rules":
        r = _ask({"op": "confirm_put", "via": str(via)[:20], "account": str(account or "")[:32] or None,
                  "perm": perm, "cmd": op})
        if not r or not r.get("ok"):
            return None
        e = r["entry"]
    else:
        e = {"id": secrets.token_hex(3), "at": now, "until": now + TTL_S, "via": str(via)[:20],
             "account": str(account or "")[:32] or None, "perm": perm, "op": op, "state": "waiting"}
        try:
            with _lock, config.locked("confirm"):
                keep = [x for x in _load() if float(x.get("until") or 0) > now - 3600][-MAX_PENDING + 1:]
                config.write_json(_path(), keep + [e])
        except OSError:
            return None
    e = _view(e)
    _record("confirm_requested", "high", tr("asked through {via} (account {a}): {what}. Waiting for a confirmation from "
                                             "somewhere else (id {id})", via=e["via"], a=e.get("account") or "—",
                                             what=e["what"], id=e["id"]), id=e["id"], via=e["via"],
            account=e.get("account"))
    _notify(tr("🔐 Arx: asked through {via}: {what}.\nIt is NOT done yet. Confirm it from somewhere else within 10 min: "
               "on the server  sudo arx confirm {id}  · or the button below, from the other channel.\nIf you did not ask "
               "for it, someone has that channel and one of its codes.", via=e["via"], what=e["what"], id=e["id"]),
            [{"action": "confirm", "ref": e["id"], "perm": perm, "fp": f"confirm:{e['id']}", "sev": "high",
              "kind": "confirm", "detail": e["what"], "ttl_s": TTL_S}])
    return e


def _told_path():
    return config.state_dir() / "confirm_told.json"


def mark_told() -> None:
    """Ya se le explicó al dueño (setup lo dice al configurar el chat): el aviso de la actualización no se repite."""
    try:
        config.write_json(_told_path(), {"at": _now()})
    except OSError:
        pass


def upgrade_notice(cfg: dict | None = None) -> str | None:
    """Decisión a) de la revisión 0.1.2: quien actualiza se entera UNA vez, por sus canales, de que lo que afloja desde
    Telegram o la consola ya no se hace con el código solo, y de cómo volver a eso. Solo con cuentas, con un canal que
    da órdenes (el chat interactivo o una consola con acciones) y con el modo «confirm» en vigor."""
    from arx import accounts, notify
    cfg = cfg if cfg is not None else (config.load_config() or {})
    used = ((cfg.get("notify") or {}).get("telegram_interactive") or (cfg.get("console") or {}).get("actions_from"))
    if not used or not accounts.exist() or not needed(cfg) or _told_path().exists():
        return None
    text = tr("ℹ Arx, from this version: what loosens asked from Telegram or the web console (unlock, accept, observe, "
              "pause, mute, undo, lift, and authorize unless it only blocks) is no longer done with the channel's code "
              "alone. It becomes a request you confirm from somewhere else within 10 min: on the server  sudo arx "
              "confirm <id>  · with arx remote · or from your other channel. Whoever steals the chat and sees a code "
              "can ask, not act. Each channel acts as its own subadmin account (sudo arx account channel). To go back "
              "to «the channel's code is enough» (a step down):  sudo arx config set channels.loosen code")
    if not notify.channels(cfg):
        return None
    res = notify.send(text, cfg) or {}
    if isinstance(res, dict) and not any(v == "ok" for v in res.values()):
        return None      # verificación: ningún canal lo tomó; se intenta en el barrido siguiente
    mark_told()
    return text


def not_noted() -> str:
    return tr("The request could not be noted (Arx's gate is not answering, or the disk is full): nothing was done.")


def reply(e: dict) -> str:
    """Lo que se le contesta a quien pidió."""
    return tr("⏳ Asked, not done yet: {what}.\nConfirm it from somewhere else within 10 min (id {id}): on the server  "
              "sudo arx confirm {id}  · with arx remote · or from your other channel.", what=e["what"], id=e["id"])


def _execute(op: list, by: str, now: float) -> tuple[bool, str]:
    """La lista cerrada de lo que una confirmación ejecuta: lo mismo que haría el comando, con sus salvaguardas."""
    from arx.modules import response
    name, args = (op[0] if op else ""), op[1:]
    if name == "unlock" and len(args) == 1:
        msg = response.unlock_account(args[0])
        if not msg:
            return False, tr("Arx has not locked account {target}.", target=args[0])
        return (not response.revert_failed(msg)), msg
    if name == "accept" and len(args) == 1:
        msg = response.accept(args[0], by=by)
        return (bool(msg) and str(msg).startswith("✓")), msg or tr("No acceptable finding with id {target}.",
                                                                    target=args[0])
    if name == "authorize" and len(args) == 1:
        item = response.authorize_pending(args[0])
        if not item:
            return False, tr("No pending action with id {target}.", target=args[0])
        return True, tr("Authorized: {detail}\n{executed}", detail=item["detail"], executed=item.get("executed", "—"))
    if name == "mode" and args == ["observe"]:
        from arx.modules import telegram
        telegram.set_mode("observe")
        return True, tr("Mode {target}: applies on the next sweep. What is unequivocal (a confirmed intrusion, "
                        "ransomware, a reverse shell, brute force) is still contained; what is only new is just "
                        "alerted.", target="observe")
    if name == "pause" and len(args) == 2:
        from arx.modules import pause
        return pause.start(int(args[0]), args[1], by, now)
    if name == "mute" and len(args) == 1:
        from arx import notify
        notify.mute(int(args[0]), now)
        return True, tr("Non-critical alerts silenced for {hours} h. Critical ones still arrive.", hours=args[0])
    if name == "undo" and len(args) == 1:
        return response.undo(args[0])
    if name == "lift" and len(args) == 1:
        return response.lift_blocks(args[0], by)
    if name == "button" and len(args) == 3:
        # el botón tal como era al pedirlo: si su entrada en actions.json ya dice otra cosa, no se ejecuta
        from arx.modules import actions
        entry = actions.peek(args[0], now) or {}
        if entry.get("action") != args[1] or str(entry.get("ref") or "") != args[2]:
            return False, tr("That button changed after it was asked: nothing was done.")
        return actions.execute(args[0], by=by, code_ok=True, now=now)
    return False, tr("Unknown action.")


def find(cid: str, now: float | None = None) -> dict | None:
    cid = str(cid or "").strip().lower()
    return next((e for e in pending(now) if e.get("id") == cid), None)


def run(cid: str, via: str, by: str, now: float | None = None) -> tuple[bool, str]:
    """Confirma y ejecuta. Quien llama ya autenticó a quien confirma con el permiso de la petición. `via`: por dónde
    confirma («local», «remote», «telegram», «console»): nunca el canal que la pidió. Con el gate mandando, es él quien
    la entrega (una sola vez) a quien trae un pase de ese permiso para ESA petición, o al guardián."""
    from arx import accounts
    now = _now() if now is None else now
    cid = str(cid or "").strip().lower()
    state = _gate_rules()
    if state == "silent":
        return False, accounts.gate_silent_text()
    if state == "rules":
        r = _ask({"op": "confirm_take", "id": cid, "via": str(via)[:20], "grant": accounts._GATE.get("grant")}) or {}
        if not r.get("ok"):
            if r.get("why") == "same":
                return False, tr("A request is confirmed from ANOTHER place than where it was asked ({via}): on the "
                                 "server  sudo arx confirm {id}  · with arx remote · or from your other channel.",
                                 via=r.get("via") or "?", id=cid)
            return False, tr("No request waiting with id {id} (it expires after 10 min).", id=cid[:12])
        e = r["entry"]
    else:
        with _lock, config.locked("confirm"):
            entries = _load()
            e = next((x for x in entries if x.get("id") == cid), None)
            if not e or e.get("state") != "waiting" or float(e.get("until") or 0) <= now:
                return False, tr("No request waiting with id {id} (it expires after 10 min).", id=cid[:12])
            if str(via) == e.get("via"):
                return False, tr("A request is confirmed from ANOTHER place than where it was asked ({via}): on the "
                                 "server  sudo arx confirm {id}  · with arx remote · or from your other channel.",
                                 via=e["via"], id=e["id"])
            e.update(state="confirmed", by=str(by)[:60], confirmed_via=str(via)[:20], confirmed_at=now)
            config.write_json(_path(), entries)    # antes de ejecutar: dos confirmaciones a la vez, una ejecución
    what = describe_op(e.get("op") or [])
    try:
        ok, msg = _execute(list(e.get("op") or []), by, now)
    except Exception as x:  # noqa: BLE001 - una acción rota no deja la petición a medias
        ok, msg = False, type(x).__name__
    _record("confirm_done", "high", tr("{by} confirmed through {via} what was asked through {asked}: {what} → {res}",
                                       by=by, via=via, asked=e.get("via"), what=what,
                                       res=tr("done") if ok else tr("refused")), id=cid, ok=bool(ok), by=by)
    return bool(ok), str(msg)


def cancel(cid: str, by: str, now: float | None = None) -> tuple[bool, str]:
    """Descartar una petición endurece: no pide nada."""
    now = _now() if now is None else now
    cid = str(cid or "").strip().lower()
    if _gate_rules() == "rules":
        r = _ask({"op": "confirm_drop", "id": cid}) or {}
        if not r.get("ok"):
            return False, tr("No request waiting with id {id} (it expires after 10 min).", id=cid[:12])
        e = r["entry"]
    else:
        with _lock, config.locked("confirm"):
            entries = _load()
            e = next((x for x in entries if x.get("id") == cid and x.get("state") == "waiting"), None)
            if not e:
                return False, tr("No request waiting with id {id} (it expires after 10 min).", id=cid[:12])
            e.update(state="cancelled", by=str(by)[:60])
            config.write_json(_path(), entries)
    what = describe_op(e.get("op") or [])
    _record("confirm_cancelled", "med", tr("{by} discarded the request {id}: {what}", by=by, id=cid, what=what))
    return True, tr("discarded: {what}", what=what)


def run_cli(cid: str | None, discard: bool = False) -> int:
    """`arx confirm [<id>] [--discard]`."""
    from arx import accounts
    now = _now()
    if not cid:
        rows = pending(now)
        if not rows:
            print(tr("Nothing is waiting for a confirmation."))
            return 0
        for e in rows:
            print(tr("  {id}  through {via} ({a}), {m} min left: {what}", id=e["id"], via=e.get("via"),
                     a=e.get("account") or "—", m=max(1, int((float(e["until"]) - now) // 60)), what=e.get("what")))
        print(tr("Confirm one:  sudo arx confirm <id>   ·   discard it:  sudo arx confirm <id> --discard"))
        return 0
    e = find(cid, now)
    if e is None:
        print(tr("No request waiting with id {id} (it expires after 10 min).", id=str(cid)[:12]))
        return 1
    if discard:
        ok, msg = cancel(cid, "cli", now)
        print(("✓ " if ok else "⚠ ") + msg)
        return 0 if ok else 1
    print(tr("Asked through {via} ({a}): {what}", via=e.get("via"), a=e.get("account") or "—", what=e.get("what")))
    who = accounts.authorize(str(e.get("perm") or "decide"), f"confirm {e['id']}")
    if who is None:
        return 1
    ok, msg = run(cid, via="remote" if accounts._PRE else "local", by=who, now=_now())
    print(msg if str(msg).startswith(("✓", "⏸", "⚠")) else ("✓ " if ok else "⚠ ") + str(msg))
    return 0 if ok else 1
