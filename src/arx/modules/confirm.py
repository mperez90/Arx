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

Caduca a los TTL_S (10 min), se confirma una sola vez y lo que se ejecuta sale de una lista cerrada (`_OPS`).
`channels.loosen = "code"` en la configuración vuelve al comportamiento anterior (un código y ya): es una decisión del
dueño, y cambiarla pide una cuenta como cualquier otro ajuste.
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
    """¿Aflojar desde un canal pide confirmación aquí? Con cuentas y sin que el dueño haya elegido «code»."""
    from arx import accounts
    return accounts.exist() and mode(cfg) == "confirm"


def _load() -> list:
    d = config.read_json(_path(), [])
    return [e for e in d if isinstance(e, dict)] if isinstance(d, list) else []


def pending(now: float | None = None) -> list[dict]:
    now = _now() if now is None else now
    return [e for e in _load() if e.get("state") == "waiting" and float(e.get("until") or 0) > now]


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


def request(via: str, account: str | None, perm: str, op: list, what: str, now: float | None = None) -> dict:
    """Apunta la petición y avisa por todos los canales (con un botón para confirmarla desde el otro). Devuelve la
    entrada, con su id."""
    now = _now() if now is None else now
    e = {"id": secrets.token_hex(3), "at": now, "until": now + TTL_S, "via": str(via)[:20],
         "account": str(account or "")[:32] or None, "perm": perm, "op": [str(x)[:200] for x in op][:4],
         "what": printable(str(what))[:200], "state": "waiting"}
    with _lock, config.locked("confirm"):
        keep = [x for x in _load() if float(x.get("until") or 0) > now - 3600][-MAX_PENDING + 1:]
        config.write_json(_path(), keep + [e])
    _record("confirm_requested", "high", tr("asked through {via} (account {a}): {what}. Waiting for a confirmation from "
                                             "somewhere else (id {id})", via=e["via"], a=e["account"] or "—",
                                             what=e["what"], id=e["id"]), id=e["id"], via=e["via"], account=e["account"])
    _notify(tr("🔐 Arx: asked through {via}: {what}.\nIt is NOT done yet. Confirm it from somewhere else within 10 min: "
               "on the server  sudo arx confirm {id}  · or the button below, from the other channel.\nIf you did not ask "
               "for it, someone has that channel and one of its codes.", via=e["via"], what=e["what"], id=e["id"]),
            [{"action": "confirm", "ref": e["id"], "perm": perm, "fp": f"confirm:{e['id']}", "sev": "high",
              "kind": "confirm", "detail": e["what"], "ttl_s": TTL_S}])
    return e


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
    if name == "button" and len(args) == 1:
        from arx.modules import actions
        return actions.execute(args[0], by=by, code_ok=True, now=now)
    return False, tr("Unknown action.")


def find(cid: str, now: float | None = None) -> dict | None:
    cid = str(cid or "").strip().lower()
    return next((e for e in pending(now) if e.get("id") == cid), None)


def run(cid: str, via: str, by: str, now: float | None = None) -> tuple[bool, str]:
    """Confirma y ejecuta. Quien llama ya autenticó a quien confirma con el permiso de la petición. `via`: por dónde
    confirma («local», «remote», «telegram», «console»): nunca el canal que la pidió."""
    now = _now() if now is None else now
    cid = str(cid or "").strip().lower()
    with _lock, config.locked("confirm"):
        entries = _load()
        e = next((x for x in entries if x.get("id") == cid), None)
        if not e or e.get("state") != "waiting" or float(e.get("until") or 0) <= now:
            return False, tr("No request waiting with id {id} (it expires after 10 min).", id=cid[:12])
        if str(via) == e.get("via"):
            return False, tr("A request is confirmed from ANOTHER place than where it was asked ({via}): on the server  "
                             "sudo arx confirm {id}  · with arx remote · or from your other channel.", via=e["via"],
                             id=e["id"])
        e.update(state="confirmed", by=str(by)[:60], confirmed_via=str(via)[:20], confirmed_at=now)
        config.write_json(_path(), entries)        # antes de ejecutar: dos confirmaciones a la vez, una ejecución
    try:
        ok, msg = _execute(list(e.get("op") or []), by, now)
    except Exception as x:  # noqa: BLE001 - una acción rota no deja la petición a medias
        ok, msg = False, type(x).__name__
    _record("confirm_done", "high", tr("{by} confirmed through {via} what was asked through {asked}: {what} → {res}",
                                       by=by, via=via, asked=e.get("via"), what=e.get("what"),
                                       res=tr("done") if ok else tr("refused")), id=cid, ok=bool(ok), by=by)
    return bool(ok), str(msg)


def cancel(cid: str, by: str, now: float | None = None) -> tuple[bool, str]:
    """Descartar una petición endurece: no pide nada."""
    now = _now() if now is None else now
    cid = str(cid or "").strip().lower()
    with _lock, config.locked("confirm"):
        entries = _load()
        e = next((x for x in entries if x.get("id") == cid and x.get("state") == "waiting"), None)
        if not e:
            return False, tr("No request waiting with id {id} (it expires after 10 min).", id=cid[:12])
        e.update(state="cancelled", by=str(by)[:60])
        config.write_json(_path(), entries)
    _record("confirm_cancelled", "med", tr("{by} discarded the request {id}: {what}", by=by, id=cid, what=e.get("what")))
    return True, tr("discarded: {what}", what=e.get("what"))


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
