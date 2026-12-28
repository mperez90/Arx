"""Arx · actions — lo que puedes decidir sobre un aviso, con un toque (E7, 0.1.0).

Cada aviso que pide o admite una decisión lleva sus acciones: un botón en Telegram, un enlace firmado por webhook o
un comando en la terminal. Todas pasan por aquí, con las mismas reglas:

  · Una acción es un testigo aleatorio de un solo uso, ligado a ESE aviso y a ESA decisión, que caduca a los
    TOKEN_TTL_S. Pulsar dos veces, reenviar el mensaje o adivinar no hace nada.
  · Aflojar pide tu código TOTP (deshacer una contención, «es normal», autorizar casi cualquier pendiente); endurecer
    no (bloquear el origen, mantener, autorizar un bloqueo o quitar un permiso nuevo): quien te robe el chat puede,
    como mucho, endurecer. Autorizar pide código salvo en la lista cerrada AUTHORIZE_HARDENS: restaurar un fichero
    desde el vault, bloquear una cuenta o congelar un proceso pueden deshacer TU cambio o dejarte fuera.
  · Lo que se ejecuta es lo mismo que en la terminal (`arx undo`, `arx authorize`, `arx accept`, …), con sus
    salvaguardas de siempre, y queda en el registro con quién lo decidió.

Acciones:
  undo       deshacer lo que Arx hizo solo (bloqueo, confinamiento, cuenta, cuarentena)        aflojar · código
  normal     «es normal»: a la base si es un conjunto aprendido; si no, excepción estrecha (E6)  aflojar · código
  authorize  ejecutar el pendiente de nivel 2                                  código, salvo AUTHORIZE_HARDENS
  block      bloquear el origen (IP) con caducidad                                          endurecer
  keep       «bien hecho»: confirma el hallazgo (etiqueta del corpus) y quita los botones   endurecer
  recover    devolver lo que cifró un ransomware desde la última versión de antes (B3)       código: sobrescribe
  hold       mantener sin plazo lo que una intrusión dejó bloqueado (su C2, su origen)           endurecer
  permanent  hacerlo permanente: también vuelve si se pierde el registro de bloqueos              endurecer
  lift       levantarlo                                                                         aflojar · código
"""
from __future__ import annotations

import ipaddress
import secrets
import threading
import time

from arx import config
from arx.i18n import tr

TOKEN_TTL_S = 15 * 60
MAX_TOKENS = 500
LOOSEN = {"undo", "normal", "unlock", "recover", "lift", "confirm", "window_accept", "legit"}   # confirm: 0.1.2 (01-M2)
READ_ONLY = frozenset({"user_card", "window_list", "expired_how"})   # 0.1.3 (F5): they only show (read)
# Pendientes cuya ejecución solo endurece: bloquear un origen o un puerto nuevo (el de SSH y las IP intocables los
# protege response.protected_reason) o quitar SUID/SGID/capacidades a un fichero NUEVO. Todo lo demás pide código:
# restaurar desde el vault (revisión de seguridad de la fase 5: devolvía a authorized_keys la llave que acababas de
# retirar), bloquear o confinar una cuenta, matar y poner en cuarentena, congelar.
AUTHORIZE_HARDENS = frozenset({"listen_ports", "port_scan", "auth_bruteforce", "intel_ip", "credential_guessed",
                               "reverse_shell", "suid_new", "sgid_new", "file_caps_new"})
ACTIONS = ("undo", "normal", "authorize", "block", "keep", "unlock", "shadow", "recover", "hold", "permanent", "share",
           "lift", "pending_undo", "pending_choose", "remote_cancel", "confirm", "contain", "work_close",
           "user_card", "window_list", "window_accept", "legit", "keep_longer", "expired_how")
# 0.1.3 (F3, decision 4): the alerts about an account that can take a server carry «contain the account», always with
# the second factor of whoever presses it
CONTAIN_OFFER = frozenset({"account_level_changed", "account_new_powerful", "work_window_opened", "account_suspicious",
                           "account_unusual",
                           "data_out"})
MAX_TTL_S = 7 * 86400   # rc13: lo que decidió la IA se puede deshacer una semana (el resto, TOKEN_TTL_S)
BLOCKABLE = ("auth_bruteforce", "port_scan", "intel_ip", "login_users", "local_auth_failure", "service_login_new",
             "credential_guessed", "data_out")

_lock = threading.Lock()


def _path():
    return config.state_dir() / "actions.json"


def _load() -> dict:
    data = config.read_json(_path(), {}) or {}
    return data if isinstance(data, dict) else {}


def label(action: str) -> str:
    return {"undo": tr("↩ Undo"), "normal": tr("✓ It is normal"), "authorize": tr("▶ Authorize"),
            "block": tr("⛔ Block the source"), "keep": tr("👍 Well done"), "unlock": tr("↩ Unlock the account"),
            "shadow": tr("🌘 Back to the shadow"), "recover": tr("♻ Recover the files"),
            "hold": tr("⏸ Keep it blocked"), "permanent": tr("🔒 Make it permanent"),
            "share": tr("📣 Ban and warn the network"),
            "lift": tr("↩ Lift the block"), "pending_undo": tr("↩ Undo the AI's decision"),
            "pending_choose": tr("Choose another option"), "remote_cancel": tr("✋ Cancel it"),
            "contain": tr("🧱 Contain the account"), "work_close": tr("✋ Close the window"),
            "user_card": tr("👤 See its card"), "window_list": tr("📋 See the list"),
            "window_accept": tr("✓ Accept all of the list"), "legit": tr("✓ It is legitimate"),
            "keep_longer": tr("⏳ Keep it longer"), "expired_how": tr("📦 Export or mail it")}[action]


def _blockable_ip(ip) -> str | None:
    """Una IP que tiene sentido bloquear (también de la red local: un equipo comprometido de la oficina). Las que
    nunca se bloquean (la del host, tu gestión, las listas de siempre) las filtra luego response.protected_reason."""
    try:
        a = ipaddress.ip_address(str(ip))
    except ValueError:
        return None
    return None if a.is_loopback or a.is_unspecified or a.is_multicast or a.is_link_local else str(a)


def shadow_offer(why: str) -> dict:
    return {"action": "shadow", "ref": "ai", "fp": "ai_shadow", "sev": "info", "kind": "ai_shadow",
            "detail": str(why or "")[:300]}


def intrusion_offers(user: str, detail: str, fps: list[str] | None = None) -> list[dict]:
    """Los botones del aviso de una intrusión contenida: desbloquear la cuenta (pide código) y «hizo bien», que da por
    acertado lo que el operador IA juzgó de esa historia (`fps`: las huellas de sus pasos) para medir su precisión."""
    ctx = {"fp": f"intrusion:{user}", "sev": "crit", "kind": "intrusion", "detail": str(detail or "")[:300]}
    return [{"action": "unlock", "ref": user, **ctx},
            {"action": "keep", "ref": f"intrusion:{user}", "fps": [str(f) for f in (fps or [])][:40], **ctx}]


def block_decision_offers(group: str, detail: str) -> list[dict]:
    """Los botones de lo que una intrusión dejó bloqueado sin plazo (su C2, su origen), si aún espera decisión:
    mantenerlo, hacerlo permanente (los dos endurecen) o levantarlo (afloja: pide código)."""
    from arx.modules import response
    if not any(e["group"] == group for e in response.pending_decisions()):
        return []
    ctx = {"fp": f"blocks:{group}", "sev": "crit", "kind": "block_decisions", "detail": str(detail or "")[:300]}
    return [{"action": a, "ref": group, **ctx} for a in ("hold", "permanent", "share", "lift")]


def offers(finding: dict, outcome: dict) -> list[dict]:
    """Las acciones que admite este aviso, en orden: lo que más probablemente quieras, primero."""
    from arx.ai import decisions
    from arx.ai import fingerprint as bfp
    out: list[dict] = []
    fp = outcome.get("fp")
    t = finding.get("target") if isinstance(finding.get("target"), dict) else {}
    ctx = {"fp": fp, "sev": finding.get("sev"), "kind": finding.get("kind"),
           "detail": str(finding.get("detail") or "")[:300]}
    if outcome.get("pending_id"):
        out.append({"action": "authorize", "ref": outcome["pending_id"],
                    "reversible": bool(outcome.get("reversible")), **ctx})
    if outcome.get("ai_pending_id"):   # 0.1.2 (ia, O-B): lo que propone el operador IA; autorizarlo pide tu código
        out.append({"action": "authorize", "ref": outcome["ai_pending_id"], "reversible": False, **ctx})
    if outcome.get("revert") and fp:
        out.append({"action": "undo", "ref": str(fp)[:10], **ctx})
    if finding.get("set"):
        out.append({"action": "normal", "ref": fp, "set": finding.get("set"), **ctx})
    else:
        try:
            beh = bfp.behavior_of(finding)
        except Exception:  # noqa: BLE001
            beh = None
        if beh and not decisions.learnable(beh["parts"]):
            out.append({"action": "normal", "ref": fp, "bfp": beh["fp"], "parts": beh["parts"], **ctx})
    ip = _blockable_ip(t.get("ip") or str(t.get("user") or "").partition("@")[2])
    if ip and finding.get("kind") in BLOCKABLE and not outcome.get("revert"):
        out.append({"action": "block", "ref": ip, **ctx})
    if finding.get("kind") == "block_decisions":   # el recordatorio semanal: los botones de cada intrusión
        for g in (t.get("groups") or [])[:3]:
            out += block_decision_offers(str(g), str(finding.get("detail") or ""))
        return out
    if fp and finding.get("kind") in ("ransomware", "data_destruction") and t.get("touched"):
        out.insert(0, {"action": "recover", "ref": fp, **ctx})   # B3: lo primero que quieres tras un cifrado
    user = str(t.get("user") or "")
    if user and finding.get("kind") in CONTAIN_OFFER and finding.get("sev") in ("med", "high", "crit") and \
            (finding.get("kind") != "account_level_changed" or int(t.get("level") or 0) > int(t.get("previous") or 0)):
        out.insert(0, {"action": "contain", "ref": user, **ctx})
    if finding.get("kind") == "work_window_opened" and t.get("window"):   # closing it only hardens: no code
        out.insert(1, {"action": "work_close", "ref": str(t["window"]), **ctx})
    if user and finding.get("kind") in CONTAIN_OFFER | {"account_new"}:   # 0.1.3 (F5): its card, to read
        out.append({"action": "user_card", "ref": user, **ctx})
    if user and finding.get("kind") in ("account_suspicious", "account_unusual") and t.get("signals"):   # it loosens: a request, with code
        out.insert(1, {"action": "legit", "ref": f"{user}:{','.join(t['signals'])}", **ctx})
    if finding.get("kind") == "work_window_closed" and t.get("window"):   # see it; accepting comes under what is shown
        from arx.modules import workwin
        if workwin.review_list(str(t["window"]))[0]:
            out.append({"action": "window_list", "ref": str(t["window"]), **ctx})
    if fp and finding.get("sev") in ("high", "crit"):
        out.append({"action": "keep", "ref": fp, "bfp": finding.get("bfp"), **ctx})
    return out


def after(entry: dict) -> list[dict]:
    """The buttons under the answer of a button, about what it has just shown."""
    if entry.get("action") != "window_list":
        return []
    from arx.modules import workwin
    ctx = {k: entry.get(k) for k in ("fp", "sev", "kind", "detail")}
    return [{**ctx, **o} for o in workwin.chat_review_offers(str(entry.get("ref") or ""))]


def grant_action(entry: dict) -> str:
    """What the code of that button is given for, when the gate has to know it (a setting); «» for the rest."""
    from arx.modules import actionlog
    ref = str(entry.get("ref") or "")
    return actionlog.keep_action(int(ref)) if entry.get("action") == "keep_longer" and ref.isdigit() else ""


def issue(offer: dict, now: float | None = None) -> str:
    """Un testigo de un solo uso para esa oferta (22 caracteres: cabe en los 64 bytes de callback_data)."""
    now = time.time() if now is None else now
    token = secrets.token_urlsafe(16)
    with _lock, config.locked("actions"):
        data = _load()
        for k in [k for k, v in data.items() if not isinstance(v, dict) or v.get("expires", 0) < now
                  or v.get("used")]:
            data.pop(k, None)
        if len(data) >= MAX_TOKENS:
            for k in sorted(data, key=lambda k: data[k].get("expires", 0))[:len(data) - MAX_TOKENS + 1]:
                data.pop(k, None)
        ttl = min(MAX_TTL_S, max(60, int(offer.get("ttl_s") or TOKEN_TTL_S)))
        data[token] = {**offer, "issued": now, "expires": now + ttl}
        config.write_json(_path(), data)
    return token


def peek(token: str, now: float | None = None) -> dict | None:
    now = time.time() if now is None else now
    e = _load().get(str(token or ""))
    if not isinstance(e, dict) or e.get("used") or e.get("expires", 0) < now:
        return None
    return e


def needs_code(entry: dict) -> bool:
    """Aflojar pide código; autorizar, también, salvo lo que solo endurece y se puede deshacer. Contener una cuenta,
    siempre (decisión 4)."""
    if entry.get("action") in LOOSEN or entry.get("action") in ("contain", "keep_longer"):
        return True
    if entry.get("action") in ("pending_undo", "pending_choose"):   # rc13: lo calcula ai.pendings al emitirlo
        from arx.ai import pendings
        rid, _, opt = str(entry.get("ref") or "").partition(":")
        return bool(entry.get("code")) or pendings.needs_code(rid, opt or None)
    if entry.get("action") != "authorize":
        return False
    return not (entry.get("reversible") and entry.get("kind") in AUTHORIZE_HARDENS)


def perm_for(entry: dict) -> str:
    """rc14: el permiso de cuenta que pide ese botón. Lo que pide código afloja (decide); el resto endurece (operate).
    0.1.2: confirmar una petición de otro canal pide el permiso de esa petición (pausar es «maintain»)."""
    if entry.get("action") in READ_ONLY:
        return "read"
    if entry.get("action") == "work_close":   # whose window it is decides (workwin.chat_close, when it is done)
        return "read"
    if entry.get("action") == "keep_longer":   # a setting: configure, with the code
        return "configure"
    if entry.get("action") == "confirm":
        from arx import accounts
        return entry.get("perm") if entry.get("perm") in accounts.PERMS else "decide"
    return "decide" if needs_code(entry) else "operate"


def describe(entry: dict) -> str:
    what = {"undo": tr("undo what Arx did"), "normal": tr("treat it as normal"),
            "authorize": tr("run the pending action {id}", id=entry.get("ref")),
            "block": tr("block {ip}", ip=entry.get("ref")), "keep": tr("confirm the finding"),
            "unlock": tr("unlock the account {user}", user=entry.get("ref")),
            "shadow": tr("send the AI operator back to the shadow"),
            "recover": tr("bring back the files the encryptor touched"),
            "hold": tr("keep {ref} blocked with no time limit", ref=entry.get("ref")),
            "permanent": tr("make the blocks of {ref} permanent", ref=entry.get("ref")),
            "share": tr("make the blocks of {ref} permanent and warn the Arx network", ref=entry.get("ref")),
            "lift": tr("lift the blocks of {ref}", ref=entry.get("ref")),
            "pending_undo": tr("undo the AI decision {ref}", ref=entry.get("ref")),
            "remote_cancel": tr("cancel the remote change {ref}", ref=entry.get("ref")),
            "confirm": tr("confirm what was asked through another channel ({ref})", ref=entry.get("ref")),
            "contain": tr("contain the account {user}", user=entry.get("ref")),
            "work_close": tr("close the work window {ref}", ref=entry.get("ref")),
            "user_card": tr("see the card of {user}", user=entry.get("ref")),
            "window_list": tr("see what the window {ref} proposes", ref=str(entry.get("ref") or "").partition(":")[0]),
            "window_accept": tr("accept all that the window {ref} proposes, in the list that was seen",
                                ref=str(entry.get("ref") or "").partition(":")[0]),
            "legit": tr("take the signals of {user} as legitimate", user=str(entry.get("ref") or "").partition(":")[0]),
            "keep_longer": tr("keep the account action log {days} days", days=entry.get("ref")),
            "expired_how": tr("how to export or mail what reached the retention"),
            "pending_choose": tr("choose «{opt}» instead", opt=str(entry.get("text") or entry.get("ref")))}.get(
                entry.get("action"),
                                                                             str(entry.get("action") or "?"))
    return f"{what}: {entry.get('detail') or ''}".strip(": ")


def _take(token: str, now: float) -> dict | None:
    """Lo marca usado ANTES de ejecutar: dos toques a la vez, una sola ejecución."""
    with _lock, config.locked("actions"):
        data = _load()
        e = data.get(token)
        if not isinstance(e, dict) or e.get("used") or e.get("expires", 0) < now:
            return None
        e["used"] = now
        config.write_json(_path(), data)
        return e


def execute(token: str, by: str, code_ok: bool = False, now: float | None = None) -> tuple[bool, str]:
    """Ejecuta la acción del testigo. `code_ok`: el llamador ya comprobó el código TOTP (si hacía falta)."""
    from arx.modules import response
    now = time.time() if now is None else now
    e = peek(token, now)
    if e is None:
        return False, tr("That button expired or was already used. Nothing was done.")
    if needs_code(e) and not code_ok:
        return False, tr("This needs your 6-digit code.")
    e = _take(token, now)
    if e is None:
        return False, tr("That button expired or was already used. Nothing was done.")
    action, ref = e["action"], str(e.get("ref") or "")
    response.record({"kind": "operator_action", "sev": "info", "detail": describe(e), "action": action,
                     "ref": ref, "by": by})
    if action == "undo":
        return response.undo(ref)
    if action == "authorize":
        item = response.authorize_pending(ref)
        if not item:
            return False, tr("No pending action with id {target}.", target=ref)
        return True, tr("Authorized: {detail}\n{executed}", detail=item["detail"], executed=item.get("executed", "—"))
    if action == "block":
        return response.block_source(ref, by)
    if action == "normal":
        if e.get("set"):
            msg = response.accept(ref, by=by)
            return (True, msg) if msg else (False, tr("No acceptable finding with id {target}.", target=ref))
        from arx.ai import decisions
        ok, why = decisions.learn(e.get("bfp"), e.get("parts") or {}, by, detail=e.get("detail"), sev=e.get("sev"))
        if not ok:
            return False, tr("Not learned: {why}", why=why)
        from arx.modules import riskbook
        riskbook.forget(ref, by)
        return True, tr("Learned as normal for {d} days (only this exact behavior). See or remove it:  "
                        "arx ai learned", d=decisions.LEARNED_TTL_DAYS)
    if action == "shadow":   # P0-3: volver a la sombra endurece (el operador hace menos): sin código
        from arx.ai import autonomy
        autonomy.back_to_shadow(by)
        return True, tr("The AI operator is back in the shadow: it records what it would do and does not act on "
                        "what is ambiguous. It will not leave on its own again.")
    if action == "unlock":   # P0-4: el «Revertir» de una intrusión contenida (aflojar: con código)
        msg = response.unlock_account(ref)
        if not msg:
            return False, tr("The account {user} was not locked by Arx.", user=ref)
        return (False, msg) if response.revert_failed(msg) else (True, msg)
    if action == "recover":
        from arx.modules import recovery
        found = recovery.find_incident(ref)
        if not found:
            return False, tr("No ransomware incident with id {target}.", target=ref)
        res = recovery.recover(found[0], found[1])
        response.record({"kind": "ransomware_recovered", "sev": "info", "detail": recovery.summary_text(res),
                         "by": by, "ref": ref, "result": {k: v for k, v in res.items()
                                                        if k not in ("missing_paths", "hourly", "no_version")}})
        return bool(res.get("ok")), recovery.summary_text(res)
    if action == "hold":
        return response.decide_blocks(ref, "kept", by)
    if action == "permanent":
        return response.decide_blocks(ref, "permanent", by)
    if action == "share":
        return response.decide_blocks(ref, "shared", by)
    if action == "lift":
        return response.lift_blocks(ref, by)
    if action == "confirm":   # 0.1.2 (01-M2): lo que se pidió por OTRO canal; aquí llega ya con el código comprobado
        from arx.modules import confirm
        return confirm.run(ref, via=str(by).split(":", 1)[0], by=by, now=now)
    if action == "contain":   # 0.1.3: the code was checked by whoever called (needs_code); the default items applied
        from arx.modules import contain
        return contain.chat(ref, "button", by, config.load_config())
    if action == "user_card":
        from arx.modules import users
        return True, users.chat_user(ref)
    if action == "window_list":
        from arx.modules import workwin
        return True, workwin.chat_review(ref)
    if action == "keep_longer":   # 0.1.3 (F5): it keeps more, nothing goes; through the configuration, as always
        from arx.modules import actionlog
        if not ref.isdigit() or not actionlog.RETENTION_MIN <= int(ref) <= actionlog.RETENTION_MAX:
            return False, tr("Unknown action.")
        return actionlog.keep_longer(int(ref), by)
    if action == "expired_how":   # taking days out of the log needs a pass of an Arx account, on the server
        return True, tr("On the server, with your Arx account:  sudo arx users expired export  (to a file)  ·  sudo arx "
                        "users expired mail --to <address>  ·  or keep them longer:  sudo arx users retention --days N")
    if action == "legit":   # loosens: it comes here once the request was confirmed from somewhere else
        from arx.modules import users
        name, _, codes = ref.partition(":")
        return users.accept_signals(name, codes.split(","), by)
    if action == "window_accept":   # loosens: it comes here once the request was confirmed from somewhere else
        from arx.modules import workwin
        wid, _, witness = ref.partition(":")
        return workwin.accept_all(wid, witness, by)
    if action == "work_close":   # 0.1.3: the gate closes it for the guardian (it only hardens)
        from arx.modules import workwin
        return workwin.chat_close(ref, workwin.account_of(by), by, workwin.may_of(by))
    if action == "remote_cancel":   # cancelar endurece: sin código
        from arx.modules import remote
        return remote.cancel(ref, by)
    if action == "pending_undo":
        from arx.ai import pendings
        return pendings.undo(ref, by)
    if action == "pending_choose":
        from arx.ai import pendings
        rid, _, opt = ref.partition(":")
        return pendings.choose(rid, opt, by)
    if action == "keep":
        if e.get("fps"):   # una intrusión: lo que el operador IA juzgó de esa historia, confirmado (su precisión)
            from arx.ai import corpus
            for fp in e["fps"][:40]:
                try:
                    corpus.label(str(fp), "tp", by="user")
                except Exception:  # noqa: BLE001
                    pass
        if e.get("bfp"):
            from arx.ai import corpus
            try:
                corpus.label_by_behavior(e["bfp"], "tp", by="user")
            except Exception:  # noqa: BLE001
                pass
        return True, tr("Noted: it was right to act.")
    return False, tr("Unknown action.")
