"""Arx · telegram — gobernar Arx desde el móvil sin abrir ningún puerto (§6, D6).

Arx no tiene interfaz gráfica: la consola para todo, y este chat para enterarte y decidir desde
donde estés. Bot propio de cada cliente, por long-polling: el agente solo hace conexiones salientes.

  · Solo manda el chat configurado; a cualquier otro no se le contesta ni se le dice que existe. T1: y dentro de él,
    una persona: el chat privado, o en un grupo quien esté autorizado (con cuentas, cada una con la suya). Los avisos
    pueden ir a un grupo; mandar, no cualquiera de sus miembros.
  · Lo que actúa sobre el servidor exige un código TOTP de un solo uso. La palabra de autorización
    jamás viaja por el chat, y quien robe la cuenta de Telegram no puede hacer nada con ella.
  · Tras 5 códigos fallidos se deja de aceptarlos durante 15 minutos, y se avisa.
  · Si Telegram cae, la defensa local sigue igual.

Lo que se recibe no se interpreta salvo como estos comandos: nunca llega a un actuador por otro
camino. El texto libre va al modelo, que no tiene actuadores.
"""
from __future__ import annotations

import contextvars
import hashlib
import json
import os
import time
import urllib.error
import urllib.request

from arx import __version__, config, notify, obstime, redact, throttle, totp
from arx.i18n import N_, tr

API = "https://api.telegram.org"
POLL_S = 25
MAX_FAILS = 5
LOCKOUT_S = 900
MAX_MUTE_H = notify.MUTE_MAX_H
HELP = (N_("Commands:\n/status · /findings · /pending · /report\n/actions [account]: what an account did\n"
           "/users · /user <account> · /explain <account> · /window [close <id>]\n"
           "/revert <account>: what reverting what it did would do · /revert <account> <fingerprint> <code>: do it\n"
           "/operator: your work windows · /operator close <id>\n"
           "/mute <hours> <code>: silence non-critical alerts\n/resume: end a maintenance pause\n"
           "With your 6-digit code:\n/authorize <id> <code>\n"
           "/unlock <account> <code>\n/accept <id> <code>\n"
           "/mode observe|protect <code>\n/pause <30m-4h> <code>: maintenance pause\n"
           "/contain <account>: what containing it would do · /contain <account> <code>: do it\n"
           "What loosens (unlock, accept, observe, pause, mute) is a request: it is done when you confirm it from "
           "somewhere else (on the server: sudo arx confirm <id>).\n/confirm <id> <code>: confirm here what was asked "
           "from the console\n"
           "Any other text goes to the model, if there is one. It cannot act."))


# Los comandos en español siguen valiendo, sea cual sea el idioma de la salida
_ALIASES = {"/ayuda": "/help", "/estado": "/status", "/hallazgos": "/findings", "/pendientes": "/pending",
            "/informe": "/report", "/callar": "/mute", "/autorizar": "/authorize", "/desbloquear": "/unlock",
            "/aceptar": "/accept", "/modo": "/mode", "/pausa": "/pause", "/pausar": "/pause", "/reanudar": "/resume",
            "/confirmar": "/confirm", "/contener": "/contain", "/acciones": "/actions",
            "/usuarios": "/users", "/usuario": "/user", "/explicar": "/explain", "/ventana": "/window",
            "/revertir": "/revert", "/operador": "/operator"}
_MODES = {"observe": False, "protect": True, "observar": False, "proteger": True}


class Conflict(Exception):
    """Otro programa está leyendo los mensajes de este bot. `webhook`: los desvía a una dirección suya."""
    webhook = False


def _state_path():
    return config.state_dir() / "telegram.json"


def _load() -> dict:
    return config.read_json(_state_path(), {}) or {}


def _save(st: dict) -> None:
    config.write_json(_state_path(), st)


# T1: quién manda en el mensaje o el botón que se atiende ahora: su canal («telegram», el chat privado, o
# «telegram:<id>», una persona con su propia cuenta) y su id de Telegram
_WHO: contextvars.ContextVar[dict | None] = contextvars.ContextVar("arx_telegram_who", default=None)
TOLD_AGAIN_S = 24 * 3600   # a quien no puede mandar se le explica cómo, como mucho una vez al día
SETUP_CODE_TTL_S = 300     # T2: el código de `arx setup` vale estos segundos


def chat_id(cfg: dict) -> str:
    """El chat de Telegram en vigor: el configurado o, si ese grupo pasó a supergrupo, el id nuevo que dio Telegram
    (telegram.json, solo mientras la configuración siga nombrando el de antes)."""
    configured = str((cfg.get("notify") or {}).get("telegram_chat_id") or "")
    m = _load().get("migrated") or {}
    return str(m.get("to")) if isinstance(m, dict) and m.get("from") == configured and m.get("to") else configured


def note_migration(cfg: dict, old, new) -> bool:
    """Telegram dice que el grupo configurado (`old`) es ahora el supergrupo `new` (migrate_to_chat_id en un mensaje
    del grupo, migrate_from_chat_id en el primero del supergrupo, o la respuesta de sendMessage). Arx sigue en el nuevo
    y lo dice una vez. Solo de un grupo básico a un supergrupo, que es lo único que Telegram migra. True si es nuevo."""
    configured = str((cfg.get("notify") or {}).get("telegram_chat_id") or "")
    old, new = str(old or ""), str(new or "")
    if not configured or old != configured or new == configured or not notify.tg_basic_group(configured) \
            or not notify.tg_supergroup(new):
        return False
    st = _load()
    if (st.get("migrated") or {}).get("to") == new:
        return False
    st["migrated"] = {"from": configured, "to": new, "at": time.time()}
    _save(st)
    text = tr("the Telegram group of the alerts became a supergroup: Arx now uses its new id {new}; to keep it in the "
              "configuration:  sudo arx setup", new=new)
    from arx.modules import response
    response.record({"kind": "telegram_migrated", "sev": "high", "detail": text})
    try:   # dicho, en el chat nuevo
        notify.send("ℹ " + text, cfg, budget_s=20)
    except Exception:  # noqa: BLE001 - decirlo no para el canal
        pass
    return True


def _chan() -> str:
    return (_WHO.get() or {}).get("channel") or "telegram"


def _who_id() -> str | None:
    return (_WHO.get() or {}).get("from")


def _people(cfg: dict) -> set[str]:
    """T1: sin cuentas de Arx, los ids de Telegram autorizados a mandar desde un grupo (channels.telegram_people)."""
    raw = (cfg.get("channels") or {}).get("telegram_people") or []
    return {str(x) for x in (raw if isinstance(raw, list) else [raw]) if str(x).isdigit()}


_FORWARD_KEYS = ("forward_origin", "forward_from", "forward_from_chat", "forward_date", "forward_sender_name")


def service_id(uid) -> bool:
    """T1-a: las cuentas de servicio de Telegram nunca son una persona (accounts.TG_SERVICE_IDS): el administrador
    anónimo de un grupo, lo que publica un canal y lo que reenvía el canal enlazado."""
    from arx import accounts
    return str(uid) in accounts.TG_SERVICE_IDS


def _not_a_person(msg: dict | None, frm: dict | None) -> bool:
    """T1-a: un bot, alguien que escribe en nombre de un chat (sender_chat) o lo que reenvía solo el canal enlazado
    (is_automatic_forward), o una cuenta de servicio de Telegram: nunca manda ni se le aconseja cómo."""
    msg, frm = msg or {}, frm or {}
    return bool(frm.get("is_bot") or msg.get("sender_chat") or msg.get("is_automatic_forward")
                or service_id(frm.get("id")))


def _forwarded(msg: dict | None) -> bool:
    """T1-c: un mensaje reenviado no es una orden de quien lo reenvía."""
    return any((msg or {}).get(k) for k in _FORWARD_KEYS)


def _sender(chat: dict, frm: dict | None, cfg: dict, msg: dict | None = None) -> tuple[bool, str, str]:
    """T1: (¿manda?, su canal, su id) para un mensaje o un botón del chat configurado. Un chat privado (y solo si
    Telegram dice que lo es: sin «type», se toma por grupo) manda como siempre (con cuentas, como la cuenta del chat, o
    como la suya si está ligada). En un grupo, solo quien está autorizado: con cuentas, quien tiene su propia cuenta
    ligada («arx account channel telegram <cuenta> --person <id>»); sin cuentas, quien está en
    channels.telegram_people. Nunca un bot ni una cuenta de servicio."""
    from arx import accounts
    if _not_a_person(msg, frm):
        return False, "", ""
    private = chat.get("type") == "private"
    fid = str((frm or {}).get("id") or (chat.get("id") if private else "") or "")   # en un privado, el chat es la persona
    fid = fid if fid.isdigit() and not service_id(fid) else ""
    person = f"telegram:{fid}" if fid else ""
    if private:
        return True, (person if person and accounts.exist() and accounts.channel_account(person) else "telegram"), fid
    if not fid:
        return False, "", ""
    if accounts.exist():
        return accounts.channel_account(person) is not None, person, fid
    return fid in _people(cfg), "telegram", fid


def _how_to_allow(frm: dict | None) -> str:
    """T1/T1-e: lo que se contesta en el grupo, una vez al día, a quien escribe sin poder mandar. Sin ningún id: la
    orden exacta, con el suyo, la ve quien administra en el servidor (arx status)."""
    who = redact.cut(" ".join(str((frm or {}).get(k) or "") for k in ("first_name", "last_name")).strip()
                           or (frm or {}).get("username") or tr("someone"), 60, show=True)
    return tr("{who} cannot give orders to Arx from this group yet: only the alerts come here. Whoever administers the "
              "server sees how to allow it in  arx status", who=who)


def allow_command(fid: str, cfg: dict | None = None) -> str:
    """T1: la orden exacta, en el servidor, para que `fid` mande desde un grupo."""
    from arx import accounts
    if accounts.exist():
        acct = redact.cut(f"telegram-{fid}", 32)
        return (f"sudo arx account invite {acct} --role subadmin --perms read,operate,decide  ·  sudo arx account "
                f"enroll {acct}  ·  sudo arx account channel telegram {acct} --person {fid}")
    cfg = cfg if cfg is not None else (config.load_config() or {})
    ids = ",".join(sorted(_people(cfg) | {str(fid)}, key=lambda x: (not x.isdigit(), int(x) if x.isdigit() else 0, x)))
    return f"sudo arx config set channels.telegram_people {ids}"


ASKED_MAX = 20
ASKED_KEEP_S = 7 * 86400


def asked() -> list[dict]:
    """T1-e: quién escribió en el grupo sin poder mandar (los últimos 7 días): [{id, name, at}]. Para arx status."""
    now = time.time()
    st = _load()
    return [{"id": k, **v} for k, v in (st.get("asked") or {}).items()
            if isinstance(v, dict) and now - float(v.get("at") or 0) < ASKED_KEEP_S][-ASKED_MAX:]


def _tell_once(cfg: dict, chat, frm: dict | None, post, now: float | None) -> int:
    """T1: a quien escribe en el grupo sin poder mandar, se le dice que lo puede autorizar quien administra, una vez al
    día por persona; quién fue, con su id, queda para arx status (nunca en el grupo)."""
    now = time.time() if now is None else now
    fid = str((frm or {}).get("id") or "")
    if not fid.isdigit():
        return 0
    st = _load()
    told = {k: v for k, v in (st.get("told") or {}).items() if isinstance(v, (int, float)) and now - v < TOLD_AGAIN_S}
    name = redact.cut(" ".join(str((frm or {}).get(k) or "") for k in ("first_name", "last_name")).strip()
                            or (frm or {}).get("username") or "", 60, show=True)
    box = {k: v for k, v in (st.get("asked") or {}).items() if isinstance(v, dict)}
    box.pop(fid, None)
    box[fid] = {"name": name, "at": now}
    st["asked"] = dict(list(box.items())[-ASKED_MAX:])
    if fid in told:
        _save(st)
        return 0
    told[fid] = now
    st["told"] = dict(list(told.items())[-256:])
    _save(st)
    _reply(cfg, chat, _how_to_allow(frm), post)
    return 1


def nobody_commands(cfg: dict) -> bool:
    """T1-b: ¿es el chat enlazado un grupo (id negativo) desde el que nadie puede mandar? (sin channels.telegram_people,
    o con cuentas, sin ninguna persona ligada)"""
    from arx import accounts
    n = cfg.get("notify") or {}
    chat = str(chat_id(cfg) or "")
    if not (n.get("telegram_interactive") and chat.startswith("-")):
        return False
    return not (accounts.telegram_people() if accounts.exist() else _people(cfg))


def status_lines(cfg: dict | None = None) -> list[str]:
    """T1-b/T1-e: lo de Telegram para arx status y doctor: si desde el grupo no manda nadie, y quién pidió mandar, con
    la orden exacta."""
    cfg = cfg if cfg is not None else (config.load_config() or {})
    out = []
    if nobody_commands(cfg):
        out.append(tr("Telegram: the alerts go to a group and nobody can give orders from it. To let someone:  {cmd}",
                      cmd=allow_command("<id>", cfg)))
    for a in asked():
        out.append(tr("Telegram: {who} (id {id}) wrote in the group without permission. To let them:  {cmd}",
                      who=a.get("name") or "?", id=a["id"], cmd=allow_command(a["id"], cfg)))
    return out


def tell_nobody_once(cfg: dict) -> bool:
    """T1-b: al arrancar, si desde el grupo enlazado no manda nadie, un aviso alto, una vez por chat."""
    if not nobody_commands(cfg):
        return False
    st = _load()
    chat = str(chat_id(cfg))
    if st.get("told_nobody") == chat:
        return False
    st["told_nobody"] = chat
    _save(st)
    text = tr("Telegram: the alerts go to a group and nobody can give orders from it (after the update, a group needs "
              "each person allowed). To let someone, on the server:  {cmd}", cmd=allow_command("<id>", cfg))
    from arx.modules import response
    response.record({"kind": "telegram_nobody", "sev": "high", "detail": text})
    try:
        notify.send("⚠ " + text, cfg, budget_s=20)
    except Exception:  # noqa: BLE001 - el aviso no para el canal
        pass
    return True


def _post(url: str, payload: dict, timeout: int = 15) -> dict:
    req = urllib.request.Request(url, data=json.dumps(payload).encode(), method="POST",
                                 headers={"Content-Type": "application/json", "User-Agent": f"arx/{__version__}"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 (API fija o de config del operador)
            return json.loads(r.read().decode() or "{}")
    except urllib.error.HTTPError as e:
        if e.code == 409:
            c = Conflict()
            try:
                c.webhook = b"webhook" in e.read(2048).lower()
            except Exception:  # noqa: BLE001 - la explicación es un extra
                pass
            raise c from e
        raise


def enabled(cfg: dict | None = None) -> bool:
    from arx import accounts
    cfg = cfg if cfg is not None else config.load_config()
    n = cfg.get("notify") or {}
    sec = config.load_secrets()
    from arx import notify
    # S6: con el token que avaló una cuenta (si no, el lector no llama a la API con uno vacío). 0.1.3: también si lo
    # guarda el gate y ahora no lo da: el lector espera a que lo dé
    return bool(n.get("telegram_interactive") and n.get("telegram_chat_id")
                and (sec.get("telegram_totp") or accounts.exist()) and (notify.bot_token() or notify.token_waits()))


def _api(cfg: dict, method: str, payload: dict, post=_post, timeout: int = 15) -> dict:
    base = (cfg.get("notify") or {}).get("telegram_api") or API
    from arx import notify
    token = notify.bot_token() or ""
    if not token and notify.token_waits():
        raise OSError(tr("the bot token is kept by Arx's gate, which is not giving it now"))
    return post(f"{base}/bot{token}/{method}", payload, timeout=timeout)


def _reply(cfg: dict, chat_id, text: str, post=_post, keyboard: dict | None = None) -> None:
    from arx.ai import privacy
    text = privacy.for_channel(text, cfg)   # 0.1.3: with ai.anonymize, no origin of a person leaves in clear
    _api(cfg, "sendMessage", {"chat_id": chat_id, "text": redact.cut(text, 3900, free=True),
                              "disable_web_page_preview": True,
                              **({"reply_markup": keyboard} if keyboard else {})}, post)


# ── códigos ──────────────────────────────────────────────────────────────────
# Sin cuentas, el código del servidor: el último usado y los fallos, también en la memoria del proceso (el guardián
# lleva el bot): si el disco no acepta nada, ni el mismo código vale dos veces ni se prueba sin freno (revisión 0.1.2)
_MEM: dict = {"counter": {}, "fails": {}}   # por secreto: un secreto nuevo empieza de cero


def _save_quiet(st: dict) -> bool:
    try:
        _save(st)
        return True
    except OSError:
        return False


def _by() -> str:
    """Quién actúa por el chat, para el registro sellado: la cuenta ligada a Telegram (rc14) o «telegram»."""
    from arx import accounts
    name = accounts.channel_account(_chan())
    return f"telegram:{name}" if name else "telegram"


def _may(perm: str) -> str | None:
    """rc14: None si la cuenta del chat tiene ese permiso (sin cuentas, el chat configurado lo puede todo)."""
    from arx import accounts
    if not accounts.exist():
        return None
    why, _name = accounts.channel_check(_chan(), perm)
    return (tr("Not allowed: {why}.", why=why)) if why else None


def _check_code(code: str, now: float | None = None, perm: str = "decide", action: str = "") -> str | None:
    """None si el código vale; si no, por qué. Un código usado no sirve dos veces. Con cuentas (rc14), el código es
    el de la cuenta ligada al chat y esa cuenta necesita `perm`. El código va con la hora; las esperas, con el tiempo
    observado (arx.throttle)."""
    from arx import accounts
    if accounts.exist():
        why, _name = accounts.channel_check(_chan(), perm, code, now, **({"action": action} if action else {}))
        return (tr("Nothing was done: {why}.", why=why)) if why else None
    seen = obstime.reading() if now is None else now
    now = time.time() if now is None else now
    st = _load()
    # revisión 0.1.2 (01-M1): retroceso exponencial y tope de 100 fallos en 30 días, como en las cuentas (antes: 5
    # intentos cada 15 minutos para siempre)
    secret = config.load_secrets().get("telegram_totp", "")
    key = hashlib.sha256(str(secret).encode()).hexdigest()[:16]
    e = st.get("throttle") if isinstance(st.get("throttle"), dict) else {}
    mem = _MEM["fails"].get(key)
    settled = throttle.rebase(e, seen)
    if mem:
        throttle.rebase(mem, seen)
    block = throttle.blocked(e, seen) or throttle.blocked(mem, seen)
    if block:
        if settled:
            _save_quiet(st)
        return tr("Too many failed codes: none accepted for another {v} min.", v=block[1] // 60 + 1)
    counter = totp.counter_for(code, secret, now)
    if counter is None or counter <= max(int(st.get("last_counter", -1)), int(_MEM["counter"].get(key, -1))):
        throttle.fail(e, seen)
        st["throttle"] = e
        if _save_quiet(st):
            _MEM["fails"].pop(key, None)
        else:                                    # el disco no lo aceptó: se recuerda aquí y el retroceso sigue
            throttle.fail(_MEM["fails"].setdefault(key, {}), seen)
        return tr("Wrong or already used code. Nothing was done.")
    throttle.ok(e)
    _MEM["fails"].pop(key, None)
    _MEM["counter"][key] = max(int(_MEM["counter"].get(key, -1)), counter)   # gastado aquí, se apunte en disco o no
    st["last_counter"], st["throttle"] = counter, e
    if not _save_quiet(st):   # revisión 0.1.2: si no se puede apuntar el uso del código, el código no vale
        return tr("The use of this code could not be recorded (is the disk full?). Nothing was done.")
    return None


def _loosen(op: list, perm: str, what: str, now: float | None, run) -> str:
    """Lo que afloja, pedido desde el chat con el código de su cuenta ya comprobado. Revisión 0.1.2 (01-M2): no se
    ejecuta; queda como una petición que se confirma por otro camino (arx.modules.confirm). Sin cuentas todavía, o si
    el dueño eligió `channels.loosen = code`, se ejecuta como antes."""
    from arx import accounts
    from arx.modules import confirm
    if not confirm.needed():
        return run()
    e = confirm.request("telegram", accounts.channel_account(_chan()), perm, op, what, now)
    return confirm.reply(e) if e else confirm.not_noted()


def _authorize_hardens(pid: str) -> bool:
    """¿Ese pendiente solo endurece y se puede deshacer? (la misma regla que los botones: actions.AUTHORIZE_HARDENS)"""
    from arx.modules import actions, response
    item = next((p for p in response.list_pending() if str(p.get("id")) == str(pid)), None)
    return bool(item) and not actions.needs_code({"action": "authorize", "kind": item.get("kind"),
                                                  "reversible": item.get("reversible")})


# ── comandos ─────────────────────────────────────────────────────────────────
def _estado() -> str:
    from arx.modules import baseline, guard, response

    base = baseline.load()
    pend, locked = response.list_pending(), response.locked_accounts()
    lines = [tr("Arx on guard") if base and base["meta"].get("sealed") else tr("Arx without a sealed baseline"),
             tr("Mode: {v}", v=tr("protect") if guard.mode_seen()
                else tr("observe (the unequivocal is still contained)")),
             tr("Active blocks: {n}", n=len(response._load_blocks())) + (tr(" · ⚠ BRAKE") if response.breaker_tripped() else ""),
             tr("Waiting on your decision: {n}", n=len(pend))]
    quotas = [q for q in response.exhausted_quotas() if q.get("quota") != "total"]
    if quotas:   # B3: los cupos de la red agotados en la última hora
        lines.append(tr("⚠ Hourly quotas used up: ") + ", ".join(
            f"{response.quota_text(q)} ({q['n']}/{q['limit']})" for q in quotas))
    if locked:
        lines.append(tr("Locked accounts: ") + ", ".join(a["user"] for a in locked))
    return "\n".join(lines)


def _hallazgos() -> str:
    from arx.modules import response

    rows = sorted(response.load_findings().items(), key=lambda kv: kv[1].get("last_seen", ""), reverse=True)[:12]
    if not rows:
        return tr("No findings.")
    return "\n".join(f"{fp}  {redact.cut(e.get('detail'), 90, show=True)}" for fp, e in rows)


def _pendientes() -> str:
    from arx.modules import response

    pend, locked = response.list_pending(), response.locked_accounts()
    if not pend and not locked:
        return tr("Nothing is waiting on your decision.")
    lines = [f"{p['id']} [{p.get('sev')}] {redact.cut(p.get('detail'), 90, show=True)}\n  → {p.get('remediation')}" for p in pend]
    if pend:
        lines.append(tr("Authorize with: /authorize <id> <code>"))
    lines += [tr("Locked account: {user}: /unlock {user} <code>", user=a['user']) for a in locked]
    return "\n".join(lines)


def _informe() -> str:
    from arx.modules import forensics, metrics

    m = metrics.compute(7)
    r = forensics.build_report()["summary"]
    return (tr("Last {days_covered} days: {alerts_high} high or critical alerts, {false_positives} "
               "false positives, {unreviewed_high} unreviewed, {automatic_actions} automatic "
               "actions.\nActive containment: {active_containment} · in quarantine: "
               "{quarantined_evidence}\nThe full sealed forensic report: arx forensics, on the "
               "server.",
               days_covered=m['days_covered'], alerts_high=m['alerts_high'],
               false_positives=m['false_positives'], unreviewed_high=m['unreviewed_high'],
               automatic_actions=m['automatic_actions'],
               active_containment=r.get('active_containment', '—'),
               quarantined_evidence=r.get('quarantined_evidence', '—')))


def _m7_day() -> str:
    """M7: lo del día — grupos, adopciones (M3/B77), madurez (M3), salud y recordatorios. Compacto."""
    from datetime import datetime, timedelta, timezone

    from arx import config, notify
    from arx.modules import baseline, guard, metrics, sensors

    from arx.modules.response import netmem
    from arx.modules import logcursor   # 0.1.2 (04-M9): las 24 h desde el final, no el fichero entero
    since = datetime.now(timezone.utc) - timedelta(hours=24)
    groups = adopted_mat = adopted_pkg = 0
    acc_new: dict = {}
    acc_lvl: list = []
    settled, origins = 0, set()
    for e in logcursor.recent(config.state_dir() / "incidents.jsonl", since=since.isoformat()):
        k = e.get("kind")
        groups += k == "incident_group"
        adopted_mat += k == "adopted_while_maturing"
        adopted_pkg += k == "package_update_adopted"
        t = e.get("target") if isinstance(e.get("target"), dict) else {}
        if e.get("finding_kind") in ("auth_bruteforce", "port_scan", "intel_ip") and e.get("tier") == 1 and e.get("revert") \
                and netmem._public_net(t.get("ip")):
            settled += 1
            origins.add(t["ip"])
        if e.get("finding_kind") in ("account_new", "account_new_powerful") and t.get("user"):
            acc_new[str(t["user"])] = t.get("level")
        elif e.get("finding_kind") == "account_level_changed" and t.get("user"):
            acc_lvl.append((str(t["user"]), t.get("previous"), t.get("level")))
    out = [tr("Today: {groups} grouped incident(s); adopted {mat} while maturing, {pkg} by package update.",
              groups=groups, mat=adopted_mat, pkg=adopted_pkg)]
    if settled:   # HTV-B127: los que no avisan uno a uno
        out.append(tr("Attacks from the internet that Arx blocked by itself: {n}, from {ips} address(es).", n=settled,
                      ips=len(origins)))
    if acc_new or acc_lvl:   # 0.1.3 (§9-5): las cuentas nuevas y los cambios de nivel, también los que no se empujaron
        out.append(_accounts_day(acc_new, acc_lvl))
    base = baseline.load()
    if base:
        mt = baseline.maturity(base)
        meta = base.get("meta", {})
        if meta.get("sealed_immature"):
            out.append(tr("⚠ Baseline sealed immature ({pct} %): run arx learn at different hours and then arx learn --seal",
                          pct=mt["pct"]))
        elif not meta.get("sealed"):
            out.append(tr("Baseline maturity: {pct} %", pct=mt["pct"]))
    if base and base.get("meta", {}).get("integrity_pending"):  # grupos de integridad pendientes de aceptar
        out.append(tr("⚠ Integrity groups pending accept (migration): {g} — arx accept",
                      g=", ".join(base["meta"]["integrity_pending"][:6])))
    vs = metrics.verdict_stats() or {}
    asked, valid = vs.get("asked", 0), vs.get("valid", 0)
    rate = round(100 * valid / asked) if asked else None
    watch = guard.watch_status() or {}
    avail = sensors.available() or {}
    files = (watch.get("sensitive_files") or {}).get("mode", "?") if isinstance(
        watch.get("sensitive_files"), dict) else "?"
    out.append(tr("Health: auditd {auditd} · process watch {pw} · sensitive files {files} · valid verdicts {rate}",
                  auditd=tr("on") if avail.get("auditd") else tr("off"),
                  pw=(watch.get("process") or {}).get("capture", {}).get("mode", "?") if isinstance(
                      watch.get("process"), dict) else "?", files=files,
                  rate=f"{rate} %" if rate is not None else tr("n/a")))
    rss, cpu = _arx_rss_mb(), _arx_cpu_s()
    if rss:
        out.append(tr("Arx consumption: {rss} MiB RSS · {cpu} s CPU total", rss=rss, cpu=cpu if cpu is not None else "?"))
    deferred = notify.deferred_count() if hasattr(notify, "deferred_count") else {}
    if deferred:
        out.append(tr("Deferred during quiet hours: {d}",
                      d=", ".join(f"{n} {s}" for s, n in deferred.items())))
    return "\n".join(out)


def _accounts_day(new: dict, changed: list) -> str:
    """Las cuentas del día en una línea: las nuevas y los cambios de nivel (con su nivel), hasta 6 de cada."""
    from arx.modules import users

    def lv(n):
        return users.level_name(n) if isinstance(n, int) and n in users.LEVELS else "?"
    parts = []
    if new:
        names = [f"{redact.cut(u, 32, show=True)} ({lv(n)})" for u, n in list(new.items())[:6]]
        parts.append(tr("new: {names}", names=", ".join(names) + (" …" if len(new) > 6 else "")))
    if changed:
        moves = [f"{redact.cut(u, 32, show=True)} ({lv(a)} → {lv(b)})" for u, a, b in changed[:6]]
        parts.append(tr("level changes: {moves}", moves=", ".join(moves) + (" …" if len(changed) > 6 else "")))
    return tr("Accounts: {parts} (arx users)", parts=" · ".join(parts))


def _arx_cpu_s():
    """Segundos de CPU acumulados por el proceso de Arx (utime+stime), aprox.; None si no se puede."""
    try:
        with open("/proc/self/stat", encoding="utf-8", newline="\n") as f:
            parts = f.read().rsplit(")", 1)[1].split()
        clk = os.sysconf("SC_CLK_TCK") or 100
        return round((int(parts[11]) + int(parts[12])) / clk)
    except (OSError, IndexError, ValueError):
        return None


def _arx_rss_mb():
    """RSS aproximado de Arx (su propio proceso), en MiB; None si no se puede."""
    try:
        with open("/proc/self/status", encoding="utf-8", newline="\n") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    return round(int(line.split()[1]) / 1024)
    except OSError:
        return None
    return None


def daily_text() -> str:
    # HZ#M7-2: lo que pide una decisión (pendientes) va primero, para que no se lo lleve el recorte del final.
    from arx import accounts
    from arx.modules import pause
    head = tr("Daily summary\n") + _pendientes() + "\n\n" + _m7_day()
    for extra in (pause.status_line(), accounts.warning()):   # rc14
        if extra:
            head += "\n\n" + extra
    from arx.modules import guard, hardening
    if guard.mode_seen() is False and (would := hardening.would_have_blocked_text()):
        head += "\n\n" + would   # W6: en observación, lo que habría parado
    text = head + "\n\n" + _informe()  # las estadísticas, al final: son lo primero que se recorta
    if len(text) <= 4096:
        return text
    return redact.cut(text, 4000).rsplit("\n", 1)[0] + "\n\n" + tr("(more on the server: arx status)")


def _ask_model(text: str, cfg: dict) -> str:
    from arx import engine
    from arx.ai import chat
    if not engine.Engine(cfg).providers_in_order():
        return tr("No model configured. ") + tr(HELP)
    # 0.1.0: el chat conoce el estado del servidor (en <telemetry>, como datos) y mira con herramientas de solo
    # lectura; tu texto va fuera del bloque. 0.1.2 (02-H1): gasta del mismo tope duro diario que todo lo demás
    try:
        from arx import accounts
        asker = chat.asker_of(accounts.channel_account(_chan()))
        return chat.answer(text, cfg, asker=asker) or tr("No model provider responded.")
    except engine.BudgetExhausted as e:
        return tr("The AI cannot answer now: {why}", why=str(e))
    except engine.ProviderError:
        return tr("No model provider responded.")


def handle_text(text: str, cfg: dict, now: float | None = None) -> str:
    """La respuesta a un mensaje del dueño. Lo que actúa exige un código válido antes de nada."""
    from arx.modules import response

    parts = text.strip().split()
    if not parts:
        return tr(HELP)
    if len(parts) == 1 and parts[0].isascii() and parts[0].isdigit() and len(parts[0]) == 6 \
            and (waiting := _awaiting(now)):
        return _confirm_with_code(waiting, parts[0], now)
    typed = parts[0].split("@")[0].lower()
    cmd = _ALIASES.get(typed, typed)
    args = parts[1:]
    if cmd in ("/start", "/help"):
        return tr(HELP)
    if (no := _may("read")):
        return no
    if not cmd.startswith("/"):
        return _ask_model(text, cfg)
    if cmd == "/status":
        return _estado()
    if cmd == "/findings":
        return _hallazgos()
    if cmd == "/pending":
        return _pendientes()
    if cmd == "/report":
        return _informe()
    if cmd == "/revert":   # 0.1.3 (F5): the marked of the plan, confirmed by its fingerprint and the code
        from arx.modules import revert
        if args and args[0] in ("approve", "aprobar"):
            if len(args) != 3:
                return tr("Usage: /revert approve <id> <code>")
            problem = _check_code(args[2], now, "decide")
            if problem:
                return problem
            response.record({"kind": "telegram_command", "detail": f"/revert approve {redact.printable(args[1])}",
                             "by": _by()})
            return revert.chat_approve(args[1], _by(), cfg)[1]
        if len(args) == 1 or (len(args) == 2 and args[1].isdigit() and len(args[1]) <= 3):
            return revert.chat_plan(args[0], int(args[1]) if len(args) == 2 else 1, cfg)
        if len(args) != 3:
            return tr("Usage: /revert <account> [<fingerprint> <code>]")
        problem = _check_code(args[2], now, "decide")
        if problem:
            return problem
        response.record({"kind": "telegram_command", "detail": f"/revert {redact.printable(args[0])}", "by": _by()})
        return revert.chat_apply(args[0], args[1], _by(), cfg)[1]
    if cmd == "/users":   # 0.1.3 (F5): the accounts, by level, never a path or an address
        from arx.modules import users
        return users.chat_users()
    if cmd in ("/user", "/explain"):
        from arx.modules import users
        if len(args) != 1:
            return tr("Usage: {cmd} <account>", cmd=typed)
        return users.chat_user(args[0]) if cmd == "/user" else users.chat_explain(args[0])
    if cmd == "/operator":   # 0.1.3 (decision 7): one's own work windows; opening one is from its session
        from arx import accounts
        from arx.modules import selfprotect, workwin
        me = accounts.channel_account(_chan())
        if not args:
            return workwin.chat_mine(me)
        if args[0] not in ("close", "cerrar") or len(args) != 2:
            return workwin.chat_mine(me)
        if (no := _may("window")):
            return no
        mine = {w.get("id") for w in (selfprotect.ask_gate({"op": "work_list"}) or {}).get("windows") or []
                if w.get("account") == me}
        if args[1] not in mine:
            return tr("That work window is not yours: whoever looks after security closes it with  /window close <id>")
        r = selfprotect.ask_gate({"op": "work_close", "id": args[1], "by": _by()}) or {}
        return tr("✓ Work window {id} closed. Its summary goes to whoever looks after security.", id=args[1]) \
            if r.get("ok") else tr("That work window was already closed.")
    if cmd == "/window":   # the work windows; closing one only hardens
        from arx import accounts
        from arx.modules import workwin
        if not args:
            return workwin.chat_windows()
        if args[0] not in ("close", "cerrar") or len(args) != 2:
            return tr("Usage: /window [close <id>]")
        return workwin.chat_close(args[1], accounts.channel_account(_chan()), _by(), _may)[1]
    if cmd == "/actions":   # 0.1.3 (F2): what an account did, by kind; the detail stays on the server
        from arx.modules import actionlog
        return actionlog.chat_text(args[0] if args else None)
    if cmd == "/mute":
        hours = args[0].rstrip("h") if args else ""
        if not (hours.isdigit() and 0 <= int(hours) <= MAX_MUTE_H):
            return tr("Usage: /mute <hours>, up to {MAX_MUTE_H}. /mute 0 turns them back on.",
                      MAX_MUTE_H=MAX_MUTE_H)
        # rc14 (pista D, A2): silenciar debilita: «maintain» y el código. Revisión 0.1.2 (01-L2): también sin
        # cuentas (el código del servidor): quien solo controla el chat no calla las alertas
        if int(hours):
            if len(args) < 2:
                return tr("Usage: /mute <hours> <6-digit code> (silencing alerts needs the code). /mute 0 turns them "
                          "back on.")
            problem = _check_code(args[1], now, "maintain")
            if problem:
                return problem
            response.record({"kind": "telegram_command", "detail": f"/mute {hours}", "by": _by()})

            def mute() -> str:
                notify.mute(int(hours), now)
                return tr("Non-critical alerts silenced for {hours} h. Critical ones still arrive.", hours=hours)
            return _loosen(["mute", hours], "maintain", tr("silence non-critical alerts for {hours} h", hours=hours),
                           now, mute)
        notify.mute(0, now)
        return tr("Alerts on.")
    if cmd == "/resume":   # rc14: terminar la pausa endurece (operate), sin código
        if (no := _may("operate")):
            return no
        from arx.modules import pause
        return pause.end(_by())[1]
    if cmd == "/confirm":   # 0.1.2 (01-M2): confirmar AQUÍ lo que se pidió por otro canal (la consola)
        from arx.modules import confirm
        if len(args) != 2:
            return tr("Usage: /confirm <id> <6-digit code>")
        entry = confirm.find(args[0], now)
        if entry is None or entry.get("via") == "telegram":
            return confirm.run(args[0], via="telegram", by=_by(), now=now)[1]   # dice por qué no, sin gastar un código
        problem = _check_code(args[1], now, str(entry.get("perm") or "decide"))
        if problem:
            return problem
        return confirm.run(args[0], via="telegram", by=_by(), now=now)[1]
    if cmd == "/contain":   # 0.1.3 (F3, decision 4): contain an account from the chat, always with the second factor
        from arx.modules import contain
        if len(args) == 1:
            return contain.telegram(args[0], None, _by(), cfg)
        not_mine = len(args) == 3 and args[2].lower() in ("notmine", "ajena", "noesmia")
        if len(args) not in (2, 3) or (len(args) == 3 and not not_mine):
            return tr("Usage: /contain <account> [<6-digit code> [notmine]]")
        problem = _check_code(args[1], now, "decide")
        if problem:
            return problem
        response.record({"kind": "telegram_command", "detail": f"/contain {redact.printable(args[0])}", "by": _by()})
        return contain.telegram(args[0], args[1], _by(), cfg, not_mine=not_mine)
    if cmd not in ("/authorize", "/unlock", "/accept", "/mode", "/pause"):
        return tr("I don't know that command. ") + tr(HELP)
    if len(args) != 2:
        return tr("Usage: {cmd} <{v}> <6-digit code>",
                  cmd=typed, v=tr("account") if cmd == "/unlock" else "id")
    target, code = args
    if cmd == "/pause":
        from arx.modules import pause
        secs = pause.parse(target)
        if secs is None:
            return tr("Usage: /pause <30m-4h> <code>, between 5 minutes and 4 hours.")
        problem = _check_code(code, now, "maintain")
        if problem:
            return problem
        return _loosen(["pause", str(secs), tr("from Telegram")], "maintain",
                       tr("a maintenance pause of {m} min", m=secs // 60), now,
                       lambda: pause.start(secs, tr("from Telegram"), _by(), now)[1])
    # rc14: «/mode protect» endurece (operate); todo lo demás de aquí afloja (decide). Ambos, con código
    problem = _check_code(code, now, "operate" if cmd == "/mode" and target in _MODES and _MODES[target] else "decide")
    if problem:
        return problem
    response.record({"kind": "telegram_command", "detail": f"{typed} {redact.printable(target)}", "by": _by()})
    if cmd == "/authorize":
        def authorize() -> str:
            item = response.authorize_pending(target)
            return tr("Authorized: {detail}\n{executed}", detail=item['detail'], executed=item.get('executed', '—')) \
                if item else tr("No pending action with id {target}.", target=target)
        if _authorize_hardens(target):     # bloquear, quitar un SUID nuevo…: endurece, va directo
            return authorize()
        # revisión S8: restaurar desde el vault, bloquear una cuenta, matar o congelar: se confirma por otro camino
        return _loosen(["authorize", target], "decide", tr("run the pending action {id}", id=redact.printable(target)),
                       now, authorize)
    if cmd == "/unlock":
        def unlock() -> str:
            done = response.unlock_account(target)
            return tr("Account {target}: {done}", target=target, done=done) if done else \
                tr("Arx has not locked account {target}.", target=target)
        return _loosen(["unlock", target], "decide", tr("unlock the account {user}", user=redact.printable(target)),
                       now, unlock)
    if cmd == "/accept":
        return _loosen(["accept", target], "decide", tr("accept the finding {id} as normal",
                                                        id=redact.printable(target)), now,
                       lambda: response.accept(target, by=_by())
                       or tr("No acceptable finding with id {target}.", target=target))
    if target not in _MODES:
        return tr("Usage: /mode observe|protect <code>")
    if not _MODES[target]:   # rc7: observar no apaga la defensa de lo inequívoco
        def observe() -> str:
            return mode_text(target, set_mode(target))
        return _loosen(["mode", "observe"], "decide", tr("switch Arx to observe mode"), now, observe)
    return mode_text(target, set_mode(target))


# ── botones (E7) ─────────────────────────────────────────────────────────────
AWAIT_CODE_S = 120


def _awaiting(now: float | None = None) -> str | None:
    """El testigo de un botón que espera tu código (si aún está a tiempo)."""
    now = time.time() if now is None else now
    w = _load().get("await") or {}
    alive = isinstance(w, dict) and obstime.alive(w, ttl_max=AWAIT_CODE_S, now=now)   # C2-2: la pared no lo alarga
    if not alive or w.get("who") not in (None, _who_id()):
        return None   # T1: el código lo manda quien tocó el botón, no otro del grupo
    return w.get("token")


def _set_awaiting(token: str | None, now: float | None = None) -> None:
    now = time.time() if now is None else now
    st = _load()
    if token:
        st["await"] = {"token": token, "at": now, "until": now + AWAIT_CODE_S,
                       "plazo": obstime.stamp(AWAIT_CODE_S),
                       **({"who": w} if (w := _who_id()) else {})}
    else:
        st.pop("await", None)
    _save(st)


def _confirm_with_code(token: str, code: str, now: float | None = None) -> str:
    from arx.modules import actions
    entry = actions.peek(token, now)
    what = actions.grant_action(entry) if entry else ""
    problem = _check_code(code, now, actions.perm_for(entry) if entry else "decide", **({"action": what} if what else {}))
    if problem:
        return problem
    _set_awaiting(None, now)
    if entry and (entry.get("action") in actions.LOOSEN - {"confirm"}
                  or entry.get("action") in ("pending_undo", "pending_choose")
                  or (entry.get("action") == "authorize" and actions.needs_code(entry))):
        # 0.1.2 (01-M2, S8): un botón que afloja, con el código ya comprobado, también es una petición; se apunta tal
        # como era (acción y referencia) y al confirmarlo se comprueba que su entrada sigue diciendo lo mismo
        return _loosen(["button", token, str(entry.get("action")), str(entry.get("ref") or "")],
                       actions.perm_for(entry), actions.describe(entry), now,
                       lambda: actions.execute(token, by=_by(), code_ok=True, now=now)[1])
    _ok, msg = actions.execute(token, by=_by(), code_ok=True, now=now)
    return msg


def _on_button(cfg: dict, cq: dict, allowed: str, post=_post, now: float | None = None) -> int:
    """Un toque en un botón. Solo del chat configurado; a cualquier otro, ni respuesta. T1: y de quien puede mandar."""
    msg = cq.get("message") or {}
    chat = (msg.get("chat") or {}).get("id")
    if str(chat) != allowed:
        return 0   # el mismo criterio que los mensajes: solo el chat configurado
    ok, channel, fid = _sender(msg.get("chat") or {}, cq.get("from"), cfg)
    if not ok:   # T1: en un grupo, un botón solo lo toca quien puede mandar
        try:
            _api(cfg, "answerCallbackQuery", {"callback_query_id": cq.get("id")}, post)
        except Exception:  # noqa: BLE001
            pass
        return 0 if _not_a_person(None, cq.get("from")) else _tell_once(cfg, chat, cq.get("from"), post, now)
    who = _WHO.set({"channel": channel, "from": fid})
    try:
        return _on_button_as(cfg, cq, msg, chat, post, now)
    finally:
        _WHO.reset(who)


def _on_button_as(cfg: dict, cq: dict, msg: dict, chat, post, now: float | None) -> int:
    from arx.modules import actions
    try:   # que deje de girar el reloj del botón (y nada más: el resultado va en un mensaje)
        _api(cfg, "answerCallbackQuery", {"callback_query_id": cq.get("id")}, post)
    except Exception:  # noqa: BLE001
        pass
    data = str(cq.get("data") or "")
    token = data[2:] if data.startswith("a:") else ""
    entry, under = actions.peek(token, now), None
    if entry is None:
        answer = tr("That button expired or was already used. Nothing was done.")
    elif (no := _may(actions.perm_for(entry))):
        answer, entry = no, None
    elif actions.needs_code(entry):
        _set_awaiting(token, now)
        answer = tr("To {what}, send your 6-digit code now (2 minutes).", what=actions.describe(entry))
    else:
        try:
            _ok, answer = actions.execute(token, by=_by(), now=now)
            under = notify.keyboard(actions.after(entry), cfg) if _ok else None
        except Exception as e:  # noqa: BLE001 - un botón roto no para el canal
            answer = tr("Could not handle it ({name}).", name=type(e).__name__)
    if entry is not None and msg.get("message_id") is not None and not actions.needs_code(entry):
        try:   # los botones de ese aviso ya no valen: se quitan para que nadie dude
            _api(cfg, "editMessageReplyMarkup", {"chat_id": chat, "message_id": msg["message_id"],
                                                 "reply_markup": {"inline_keyboard": []}}, post)
        except Exception:  # noqa: BLE001
            pass
    _reply(cfg, chat, answer, post, under)
    return 1


# ── modo: el servicio arranca con uno; el dueño puede cambiarlo desde el chat ─
def _mode_path():
    return config.state_dir() / "mode.json"


_PENDING: dict = {}   # un cambio de modo que afloja y esperaba el cerrojo: se reintenta en la vuelta siguiente (Y1)
MODE_LOCK_WAIT_S = 1.0  # el guardián no espera más al cerrojo de mode.json en una vuelta


def set_mode(mode: str) -> str:
    """Escribe el modo y se lo anuncia al gate con el cerrojo de mode.json tomado (W2). «Proteger» solo endurece: si
    otro proceso retiene el cerrojo se escribe igual. «Observar» afloja: entonces queda para la vuelta siguiente del
    guardián (retry_pending_mode). Devuelve «ok», «pending», «refused» (U2: el gate no lo tomó; se mira su respuesta,
    como en config set) o «silent»: el gate manda y no contesta. «Observar» sin que el gate lo tome no vale: el fichero
    vuelve a ser el de antes, como hace config set con lo que afloja."""
    from arx import accounts
    from arx.modules import treeops
    accounts.last_announced("mode", forget=True)
    path, hardens = _mode_path(), bool(_MODES.get(mode))
    try:
        with config.write_lock_or("mode", lambda: hardens, wait=MODE_LOCK_WAIT_S):
            before = config.read_json(path, {})
            config.write_json(path, {"mode": mode, "at": time.time()})
            r = accounts.last_announced("mode")
            if r is None and not hardens and (accounts.gate_silent() or accounts.gate_was_ruling()):
                r = accounts.announce("mode") or {"ok": False, "why": "silent"}
            taken = r is None or bool(r.get("ok"))
            if not taken and not hardens and r.get("why") != "stale":   # con «stale», lo que hay ya es de otro
                with accounts.unannounced():
                    if before:
                        config.write_json(path, before)
                    else:
                        treeops.remove(path)
    except config.LockTimeout:
        _PENDING["mode"] = mode
        return "pending"
    _PENDING.pop("mode", None)
    return "ok" if taken else "silent" if r.get("why") == "silent" else "refused"


def mode_text(mode: str, done: str) -> str:
    """Lo que se le contesta al dueño tras pedir un modo."""
    if done == "refused":
        return tr("Arx's gate did not take the change to mode {target}: nothing changed. Try again", target=mode)
    if done == "silent":
        from arx import accounts
        return tr("Arx's gate stopped answering before taking the change to mode {target}: nothing was changed. Fix it "
                  "and ask again:  {cmd}", target=mode, cmd=accounts.gate_fix())
    if not _MODES.get(mode):
        return tr("Mode {target}: applies on the next sweep. What is unequivocal (a confirmed intrusion, ransomware, a "
                  "reverse shell, brute force) is still contained; what is only new is just alerted.", target=mode)
    return tr("Mode {target}: applies on the next sweep.", target=mode)


def retry_pending_mode() -> None:
    """En cada vuelta del guardián: el cambio de modo que esperaba el cerrojo."""
    mode = _PENDING.get("mode")
    if mode:
        done = set_mode(mode)
        if done in ("refused", "silent"):   # a quien lo pidió se le dijo que valdría en la vuelta siguiente
            from arx import accounts
            accounts._notify(mode_text(mode, done))


def effective_enforce(started_with: bool | None) -> bool:
    from arx.modules import pause
    retry_pending_mode()
    if pause.active():   # rc14: en la pausa de mantenimiento, solo lo inequívoco
        return False
    mode = config.read_json(_mode_path(), {}).get("mode")
    if mode in _MODES:
        if not _MODES[mode]:
            # revisión 0.1.2 (01-H2): mode.json lo puede escribir root. «Observar» afloja: con el gate mandando, solo
            # vale si lo dejó alguien con cuenta (el comando se lo anunció al gate). «Proteger» endurece: siempre
            from arx import accounts
            if not accounts.attested("mode"):
                if accounts.unattested_alarm("mode"):
                    from arx.modules import response
                    response.record({"kind": "self_tamper", "sev": "crit",
                                     "detail": tr("«observe» was written into mode.json without an Arx account: Arx "
                                                  "ignores it and keeps the mode it started with")})
                    try:
                        notify.send(tr("🚨 Arx: someone wrote the mode «observe» by hand, without an Arx account. Arx "
                                       "ignores it."), config.load_config(), budget_s=20)
                    except Exception:  # noqa: BLE001 - el aviso no decide el modo
                        pass
                return bool(started_with)
        return _MODES[mode]
    return bool(started_with)


# ── el bot, leído por otro ───────────────────────────────────────────────────
# Telegram deja leer los mensajes de un bot a un solo programa y corta al otro con un 409. Un corte suelto puede ser de
# Arx mismo (la conexión de antes, que Telegram aún tenía abierta): cuentan CONFLICTS en CONFLICT_WINDOW_S, o tantos en
# CONFLICT_WEEK_S que llegaron con la conexión bien (en el estado: un reinicio no los olvida); un webhook puesto en el bot, a la primera (Arx no usa ninguno). El aviso sale
# por todos los canales, y `arx doctor` lo dice mientras el token sea el mismo (SHARED_KEEP_S desde el último).
CONFLICTS = 3
CONFLICT_WINDOW_S = 600
CONFLICT_DAY_S = 86400
CONFLICT_WEEK_S = 7 * 86400
START_GRACE_S = 90
SHARED_KEEP_S = 7 * 86400
_read_by_other: dict = {"at": [], "clean": [], "webhook": False, "started": None, "ok": False, "token": None}


def _token_mark() -> str:
    """Una huella corta del token, para saber si ya se cambió (nunca el token)."""
    return hashlib.sha256(b"arx-bot:" + (notify.bot_token() or "").encode()).hexdigest()[:10]


def _seen_at(wall: float) -> dict:
    """Cuándo se vio algo: con la pared («last», para contarlo) y con el tiempo observado, que la pared no mueve."""
    return {"last": wall, "seen": obstime.mark()}


def _ago(m: dict, wall: float) -> float:
    """Los segundos desde _seen_at(): los observados; sin marca de esta época, los de la pared."""
    e = obstime.elapsed(m.get("seen"))
    return wall - float(m.get("last") or 0) if e is None else e


def note_poll(outcome: str, now: float | None = None, webhook: bool = False, wall: float | None = None) -> bool:
    """Cómo acabó una lectura («ok», «conflict» o «error»). True si con esta ya está claro que otro lee el bot."""
    wall = (time.time() if now is None else now) if wall is None else wall
    now = time.monotonic() if now is None else now
    r, mark = _read_by_other, _token_mark()
    if r["token"] != mark:   # un token nuevo empieza de cero
        kept = _load().get("polls_cut")
        kept = kept.get("at") if isinstance(kept, dict) and kept.get("token") == mark else None
        r.update(at=[], clean=[m for m in kept or [] if isinstance(m, dict)], webhook=False, started=now, ok=False,
                 token=mark)
    if outcome != "conflict":
        r["ok"] = outcome == "ok"
        return False
    r["at"] = [t for t in r["at"] if now - t < CONFLICT_WINDOW_S] + [now]
    if r["ok"] and now - r["started"] > START_GRACE_S:   # la lectura anterior fue bien: no es la de Arx, a medias
        r["clean"] = [m for m in r["clean"] if 0 <= _ago(m, wall) < CONFLICT_WEEK_S][-CONFLICTS:] + [_seen_at(wall)]
        _save_quiet({**_load(), "polls_cut": {"token": mark, "at": r["clean"]}})
    r["webhook"] = r["webhook"] or webhook
    return webhook or len(r["at"]) >= CONFLICTS or len(r["clean"]) >= CONFLICTS


def shared_token(now: float | None = None) -> dict | None:
    """{since, webhook} si otro lee los mensajes del bot con el token que hay ahora; None si no, o si ya se cambió."""
    st = _load().get("read_by_other")
    now = time.time() if now is None else now
    return st if isinstance(st, dict) and (st.get("token") == _token_mark() or notify.token_waits()) \
        and _ago(st, now) < SHARED_KEEP_S else None


def _note_shared(webhook: bool, now: float | None = None) -> None:
    st = _load()
    old = st.get("read_by_other") if isinstance(st.get("read_by_other"), dict) else {}
    mark, now = _token_mark(), time.time() if now is None else now
    since = old.get("since") if old.get("token") == mark else now
    st["read_by_other"] = {"token": mark, "since": since, **_seen_at(now),
                           "webhook": webhook or bool(old.get("webhook") and old.get("token") == mark)}
    _save(st)


def renew_text() -> str:
    return tr("in Telegram, open @BotFather, send /revoke, choose this bot and paste the new token into  sudo arx setup  "
              "(step 6). Until then, do not send codes in this chat. If you run another Arx with this same bot, give "
              "each server its own")


def findings(now: float | None = None) -> list[dict]:
    """Para el barrido: otro programa lee los mensajes del bot. Un aviso por día mientras siga."""
    now = time.time() if now is None else now
    st = shared_token(now)
    if st is None or _ago(st, now) > CONFLICT_DAY_S:
        return []
    return [{"kind": "bot_token_shared", "sev": "high",
             "detail": tr("another program is reading the messages of Arx's Telegram bot: someone else has its token")
             if not st.get("webhook") else
             tr("someone redirected the messages of Arx's Telegram bot to an address of theirs: they have its token"),
             "why": tr("whoever has the token reads what you write to the bot, codes included, before Arx does. Renew "
                       "it: {how}", how=renew_text()),
             "target": {"channel": "telegram", "webhook": bool(st.get("webhook"))},
             "fp_key": f"bot_token_shared|{st['token']}|{int(now // CONFLICT_DAY_S)}"}]


# ── bucle ────────────────────────────────────────────────────────────────────
def poll_once(cfg: dict, post=_post, now: float | None = None, timeout: int = POLL_S) -> int:
    """Una ronda de long-polling. Devuelve cuántos mensajes atendió."""
    st = _load()
    res = _api(cfg, "getUpdates", {"offset": st.get("offset", 0), "timeout": timeout,
                                   "allowed_updates": ["message", "callback_query"]},
               post, timeout=timeout + 10)
    configured = str((cfg.get("notify") or {}).get("telegram_chat_id"))
    handled = 0
    for up in res.get("result") or []:
        st = _load()
        st["offset"] = int(up.get("update_id", 0)) + 1  # antes de actuar: un mensaje nunca se atiende dos veces
        _save(st)
        allowed = chat_id(cfg)
        m = up.get("message") or {}
        mchat = str((m.get("chat") or {}).get("id"))
        if m.get("migrate_to_chat_id") and mchat == configured:      # el grupo pasa a supergrupo
            note_migration(cfg, mchat, m["migrate_to_chat_id"])
            continue
        if m.get("migrate_from_chat_id") and str(m["migrate_from_chat_id"]) == configured:
            note_migration(cfg, configured, mchat)
            continue
        if up.get("callback_query"):
            try:
                handled += _on_button(cfg, up["callback_query"], allowed, post, now)
            except Exception:  # noqa: BLE001 - un botón roto (o el disco lleno) no para el canal: no se hizo nada
                pass
            continue
        msg = up.get("message") or {}
        chat = (msg.get("chat") or {}).get("id")
        if str(chat) != allowed or not isinstance(msg.get("text"), str):
            continue  # a un desconocido no se le contesta: ni se le confirma que aquí hay un Arx
        live = config.load_config() or cfg
        if _forwarded(msg) or _not_a_person(msg, msg.get("from")):
            continue   # T1-a, T1-c: ni lo reenviado ni lo de un bot o una cuenta de servicio es una orden
        ok, channel, fid = _sender(msg.get("chat") or {}, msg.get("from"), live, msg)
        if not ok:   # T1: en un grupo manda una persona autorizada, no cualquiera de sus miembros
            try:
                handled += _tell_once(cfg, chat, msg.get("from"), post, now)
            except Exception:  # noqa: BLE001 - explicarlo nunca para el canal
                pass
            continue
        who = _WHO.set({"channel": channel, "from": fid})
        try:
            answer = handle_text(msg["text"], live, now)
        except Exception as e:  # un comando roto no puede parar el canal
            answer = tr("Could not handle it ({name}).", name=type(e).__name__)
        finally:
            _WHO.reset(who)
        _reply(cfg, chat, answer, post)
        handled += 1
    return handled


def loop(cfg: dict) -> None:
    """Para un hilo aparte: nada de lo que pase aquí puede afectar a la defensa local. Revisión 0.1.2 (R1): si el offset
    no se puede guardar (disco lleno), `_save` lanza ANTES de atender el mensaje: no se atiende (atenderlo sin apuntarlo
    lo repetía en cada ronda, en bucle) y se espera cada vez más, hasta que vuelva el sitio."""
    warned = False
    fails = 0
    try:
        tell_nobody_once(cfg)   # T1-b: un grupo desde el que no manda nadie, dicho una vez
    except Exception:  # noqa: BLE001 - decirlo nunca para el canal
        pass
    while True:
        try:
            if notify.token_waits() and not notify.bot_token():   # lo guarda el gate: se le vuelve a pedir en un momento
                time.sleep(3)
                continue
            poll_once(cfg)
            fails = 0
            note_poll("ok")
        except Conflict as c:
            if note_poll("conflict", webhook=c.webhook):
                try:
                    _note_shared(c.webhook)
                except OSError:
                    pass   # sin disco: se vuelve a apuntar en el conflicto siguiente
            if not warned:
                print(tr("  ⚠ Another program is reading this bot's messages: Telegram stays for "
                         "outgoing alerts only."))
                warned = True
            time.sleep(60)
        except Exception:
            fails += 1
            note_poll("error")
            time.sleep(min(300, 15 * 2 ** min(fails - 1, 5)))


# ── asistente de `arx setup` ─────────────────────────────────────────────────
def bot_name(token: str, post=_post, base: str = API) -> str | None:
    try:
        r = post(f"{base}/bot{token}/getMe", {}, timeout=15)
    except (urllib.error.URLError, OSError, ValueError, TimeoutError, Conflict):
        return None
    return (r.get("result") or {}).get("username") if r.get("ok") else None


def detect_chat_id(token: str, post=_post, base: str = API, wait_s: int = 90, info: dict | None = None) -> str | None:
    """Espera el primer mensaje que reciba el bot y devuelve su chat_id. T2: en `info`, quién lo escribió y en qué chat
    (nombre, usuario, id, tipo y título), para enseñarlo en la terminal: un número no dice de quién es."""
    deadline = time.monotonic() + wait_s
    while time.monotonic() < deadline:
        try:
            r = post(f"{base}/bot{token}/getUpdates", {"timeout": 10, "allowed_updates": ["message"]}, timeout=20)
        except (urllib.error.URLError, OSError, ValueError, TimeoutError, Conflict):
            return None
        for up in reversed(r.get("result") or []):
            msg = up.get("message") or {}
            chat = (msg.get("chat") or {}).get("id")
            if chat is not None:
                if info is not None:
                    frm, c = msg.get("from") or {}, msg.get("chat") or {}
                    info.update({
                        "name": redact.cut(" ".join(str(frm.get(k) or "") for k in ("first_name", "last_name"))
                                                 .strip(), 60, show=True),
                        "username": redact.cut(frm.get("username") or "", 40, show=True),
                        "from_id": str(frm.get("id") or ""), "type": redact.cut(c.get("type") or "private", 20),
                        "title": redact.cut(c.get("title") or "", 60, show=True)})
                return str(chat)
    return None


def who_text(info: dict) -> str:
    """T2: quién escribió y dónde, para la terminal de `arx setup`."""
    who = info.get("name") or tr("someone")
    if info.get("username"):
        who += f" (@{info['username']})"
    where = tr("a private chat") if info.get("type") == "private" else \
        tr("the group «{t}»", t=info.get("title") or "?")
    return tr("{who}, Telegram user {id}, in {where}", who=who, id=info.get("from_id") or "?", where=where)


def setup_code_problem(sent: str | None, typed: str, elapsed_s: float) -> str | None:
    """T2: None si el código tecleado es el que se mandó y llega a tiempo (SETUP_CODE_TTL_S); si no, por qué."""
    if not sent:
        return tr("   The code could not be sent to that chat.")
    if elapsed_s > SETUP_CODE_TTL_S:
        return tr("   That code expired: it is valid for {m} minutes.", m=SETUP_CODE_TTL_S // 60)
    if str(typed or "").strip() != sent:
        return tr("   The code does not match.")
    return None


def send_setup_code(token: str, chat: str, post=_post, base: str = API) -> str | None:
    """T2: manda a ese chat un código de un solo uso que hay que teclear en la terminal; el código, o None si no se
    pudo mandar. Así el chat que se queda es el de quien está en la terminal, no el de quien escribió al bot a la vez."""
    import secrets
    code = f"{secrets.randbelow(10 ** 6):06d}"
    try:
        r = post(f"{base}/bot{token}/sendMessage",
                 {"chat_id": chat, "text": tr("Arx setup: type this code in the terminal to link this chat: {c}", c=code)},
                 timeout=15)
    except (urllib.error.URLError, OSError, ValueError, TimeoutError, Conflict):
        return None
    return code if isinstance(r, dict) and r.get("ok") else None
