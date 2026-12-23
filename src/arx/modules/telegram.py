"""Arx · telegram — gobernar Arx desde el móvil sin abrir ningún puerto (§6, D6).

Arx no tiene interfaz gráfica: la consola para todo, y este chat para enterarte y decidir desde
donde estés. Bot propio de cada cliente, por long-polling: el agente solo hace conexiones salientes.

  · Solo manda el chat configurado; a cualquier otro no se le contesta ni se le dice que existe.
  · Lo que actúa sobre el servidor exige un código TOTP de un solo uso. La palabra de autorización
    jamás viaja por el chat, y quien robe la cuenta de Telegram no puede hacer nada con ella.
  · Tras 5 códigos fallidos se deja de aceptarlos durante 15 minutos, y se avisa.
  · Si Telegram cae, la defensa local sigue igual.

Lo que se recibe no se interpreta salvo como estos comandos: nunca llega a un actuador por otro
camino. El texto libre va al modelo, que no tiene actuadores.
"""
from __future__ import annotations

import hashlib
import json
import os
import time
import urllib.error
import urllib.request

from arx import __version__, config, notify, redact, throttle, totp
from arx.i18n import N_, tr

API = "https://api.telegram.org"
POLL_S = 25
MAX_FAILS = 5
LOCKOUT_S = 900
MAX_MUTE_H = 72
HELP = (N_("Commands:\n/status · /findings · /pending · /report\n"
           "/mute <hours> <code>: silence non-critical alerts\n/resume: end a maintenance pause\n"
           "With your 6-digit code:\n/authorize <id> <code>\n"
           "/unlock <account> <code>\n/accept <id> <code>\n"
           "/mode observe|protect <code>\n/pause <30m-4h> <code>: maintenance pause\n"
           "What loosens (unlock, accept, observe, pause, mute) is a request: it is done when you confirm it from "
           "somewhere else (on the server: sudo arx confirm <id>).\n/confirm <id> <code>: confirm here what was asked "
           "from the console\n"
           "Any other text goes to the model, if there is one. It cannot act."))


# Los comandos en español siguen valiendo, sea cual sea el idioma de la salida
_ALIASES = {"/ayuda": "/help", "/estado": "/status", "/hallazgos": "/findings", "/pendientes": "/pending",
            "/informe": "/report", "/callar": "/mute", "/autorizar": "/authorize", "/desbloquear": "/unlock",
            "/aceptar": "/accept", "/modo": "/mode", "/pausa": "/pause", "/pausar": "/pause", "/reanudar": "/resume",
            "/confirmar": "/confirm"}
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
    return bool(n.get("telegram_interactive") and n.get("telegram_chat_id")
                and sec.get("telegram_bot_token") and (sec.get("telegram_totp") or accounts.exist()))


def _api(cfg: dict, method: str, payload: dict, post=_post, timeout: int = 15) -> dict:
    base = (cfg.get("notify") or {}).get("telegram_api") or API
    token = config.load_secrets().get("telegram_bot_token", "")
    return post(f"{base}/bot{token}/{method}", payload, timeout=timeout)


def _reply(cfg: dict, chat_id, text: str, post=_post) -> None:
    _api(cfg, "sendMessage", {"chat_id": chat_id, "text": redact.scrub(text)[:3900],
                              "disable_web_page_preview": True}, post)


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
    name = accounts.channel_account("telegram")
    return f"telegram:{name}" if name else "telegram"


def _may(perm: str) -> str | None:
    """rc14: None si la cuenta del chat tiene ese permiso (sin cuentas, el chat configurado lo puede todo)."""
    from arx import accounts
    if not accounts.exist():
        return None
    why, _name = accounts.channel_check("telegram", perm)
    return (tr("Not allowed: {why}.", why=why)) if why else None


def _check_code(code: str, now: float | None = None, perm: str = "decide") -> str | None:
    """None si el código vale; si no, por qué. Un código usado no sirve dos veces. Con cuentas (rc14), el código es
    el de la cuenta ligada al chat y esa cuenta necesita `perm`."""
    from arx import accounts
    now = time.time() if now is None else now
    if accounts.exist():
        why, _name = accounts.channel_check("telegram", perm, code, now)
        return (tr("Nothing was done: {why}.", why=why)) if why else None
    st = _load()
    # revisión 0.1.2 (01-M1): retroceso exponencial y tope de 100 fallos en 30 días, como en las cuentas (antes: 5
    # intentos cada 15 minutos para siempre)
    secret = config.load_secrets().get("telegram_totp", "")
    key = hashlib.sha256(str(secret).encode()).hexdigest()[:16]
    e = st.get("throttle") if isinstance(st.get("throttle"), dict) else {}
    block = throttle.blocked(e, now) or throttle.blocked(_MEM["fails"].get(key), now)
    if block:
        return tr("Too many failed codes: none accepted for another {v} min.", v=block[1] // 60 + 1)
    counter = totp.counter_for(code, secret, now)
    if counter is None or counter <= max(int(st.get("last_counter", -1)), int(_MEM["counter"].get(key, -1))):
        throttle.fail(e, now)
        st["throttle"] = e
        if _save_quiet(st):
            _MEM["fails"].pop(key, None)
        else:                                    # el disco no lo aceptó: se recuerda aquí y el retroceso sigue
            throttle.fail(_MEM["fails"].setdefault(key, {}), now)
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
    e = confirm.request("telegram", accounts.channel_account("telegram"), perm, op, what, now)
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
    return "\n".join(f"{fp}  {redact.printable(e.get('detail'))[:90]}" for fp, e in rows)


def _pendientes() -> str:
    from arx.modules import response

    pend, locked = response.list_pending(), response.locked_accounts()
    if not pend and not locked:
        return tr("Nothing is waiting on your decision.")
    lines = [f"{p['id']} [{p.get('sev')}] {redact.printable(p.get('detail'))[:90]}\n  → {p.get('remediation')}" for p in pend]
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

    from arx.modules import logcursor   # 0.1.2 (04-M9): las 24 h desde el final, no el fichero entero
    since = datetime.now(timezone.utc) - timedelta(hours=24)
    groups = adopted_mat = adopted_pkg = 0
    for e in logcursor.recent(config.state_dir() / "incidents.jsonl", since=since.isoformat()):
        k = e.get("kind")
        groups += k == "incident_group"
        adopted_mat += k == "adopted_while_maturing"
        adopted_pkg += k == "package_update_adopted"
    out = [tr("Today: {groups} grouped incident(s); adopted {mat} while maturing, {pkg} by package update.",
              groups=groups, mat=adopted_mat, pkg=adopted_pkg)]
    base = baseline.load()
    if base:
        mt = baseline.maturity(base)
        meta = base.get("meta", {})
        if meta.get("sealed_immature"):
            out.append(tr("⚠ Baseline sealed immature ({pct} %): keep learning or arx learn --auto", pct=mt["pct"]))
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


def _arx_cpu_s():
    """Segundos de CPU acumulados por el proceso de Arx (utime+stime), aprox.; None si no se puede."""
    try:
        parts = open("/proc/self/stat", encoding="utf-8", newline="\n").read().rsplit(")", 1)[1].split()
        clk = os.sysconf("SC_CLK_TCK") or 100
        return round((int(parts[11]) + int(parts[12])) / clk)
    except (OSError, IndexError, ValueError):
        return None


def _arx_rss_mb():
    """RSS aproximado de Arx (su propio proceso), en MiB; None si no se puede."""
    try:
        for line in open("/proc/self/status", encoding="utf-8", newline="\n"):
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
    return text[:4000].rsplit("\n", 1)[0] + "\n\n" + tr("(more on the server: arx status)")


def _ask_model(text: str, cfg: dict) -> str:
    from arx import engine
    from arx.ai import chat
    if not engine.Engine(cfg).providers_in_order():
        return tr("No model configured. ") + tr(HELP)
    # 0.1.0: el chat conoce el estado del servidor (en <telemetry>, como datos) y mira con herramientas de solo
    # lectura; tu texto va fuera del bloque. 0.1.2 (02-H1): gasta del mismo tope duro diario que todo lo demás
    try:
        from arx import accounts
        asker = chat.asker_of(accounts.channel_account("telegram"))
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
            set_mode(target)
            return tr("Mode {target}: applies on the next sweep. What is unequivocal (a confirmed intrusion, "
                      "ransomware, a reverse shell, brute force) is still contained; what is only new is just alerted.",
                      target=target)
        return _loosen(["mode", "observe"], "decide", tr("switch Arx to observe mode"), now, observe)
    set_mode(target)
    return tr("Mode {target}: applies on the next sweep.", target=target)


# ── botones (E7) ─────────────────────────────────────────────────────────────
AWAIT_CODE_S = 120


def _awaiting(now: float | None = None) -> str | None:
    """El testigo de un botón que espera tu código (si aún está a tiempo)."""
    now = time.time() if now is None else now
    w = _load().get("await") or {}
    return w.get("token") if isinstance(w, dict) and w.get("until", 0) >= now else None


def _set_awaiting(token: str | None, now: float | None = None) -> None:
    now = time.time() if now is None else now
    st = _load()
    if token:
        st["await"] = {"token": token, "until": now + AWAIT_CODE_S}
    else:
        st.pop("await", None)
    _save(st)


def _confirm_with_code(token: str, code: str, now: float | None = None) -> str:
    from arx.modules import actions
    entry = actions.peek(token, now)
    problem = _check_code(code, now, actions.perm_for(entry) if entry else "decide")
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
    """Un toque en un botón. Solo del chat configurado; a cualquier otro, ni respuesta."""
    from arx.modules import actions
    msg = cq.get("message") or {}
    chat = (msg.get("chat") or {}).get("id")
    if str(chat) != allowed:
        return 0   # el mismo criterio que los mensajes: solo el chat configurado
    try:   # que deje de girar el reloj del botón (y nada más: el resultado va en un mensaje)
        _api(cfg, "answerCallbackQuery", {"callback_query_id": cq.get("id")}, post)
    except Exception:  # noqa: BLE001
        pass
    data = str(cq.get("data") or "")
    token = data[2:] if data.startswith("a:") else ""
    entry = actions.peek(token, now)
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
        except Exception as e:  # noqa: BLE001 - un botón roto no para el canal
            answer = tr("Could not handle it ({name}).", name=type(e).__name__)
    if entry is not None and msg.get("message_id") is not None and not actions.needs_code(entry):
        try:   # los botones de ese aviso ya no valen: se quitan para que nadie dude
            _api(cfg, "editMessageReplyMarkup", {"chat_id": chat, "message_id": msg["message_id"],
                                                 "reply_markup": {"inline_keyboard": []}}, post)
        except Exception:  # noqa: BLE001
            pass
    _reply(cfg, chat, answer, post)
    return 1


# ── modo: el servicio arranca con uno; el dueño puede cambiarlo desde el chat ─
def _mode_path():
    return config.state_dir() / "mode.json"


def set_mode(mode: str) -> None:
    with config.locked_briefly("mode"):   # escribir y anunciarlo al gate, en orden entre procesos
        config.write_json(_mode_path(), {"mode": mode, "at": time.time()})


def effective_enforce(started_with: bool | None) -> bool:
    from arx.modules import pause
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
# un día que llegaron con la conexión bien; un webhook puesto en el bot, a la primera (Arx no usa ninguno). El aviso sale
# por todos los canales, y `arx doctor` lo dice mientras el token sea el mismo (SHARED_KEEP_S desde el último).
CONFLICTS = 3
CONFLICT_WINDOW_S = 600
CONFLICT_DAY_S = 86400
START_GRACE_S = 90
SHARED_KEEP_S = 7 * 86400
_read_by_other: dict = {"at": [], "clean": [], "webhook": False, "started": None, "ok": False, "token": None}


def _token_mark() -> str:
    """Una huella corta del token, para saber si ya se cambió (nunca el token)."""
    return hashlib.sha256(b"arx-bot:" + str(config.load_secrets().get("telegram_bot_token") or "").encode()).hexdigest()[:10]


def note_poll(outcome: str, now: float | None = None, webhook: bool = False) -> bool:
    """Cómo acabó una lectura («ok», «conflict» o «error»). True si con esta ya está claro que otro lee el bot."""
    now = time.monotonic() if now is None else now
    r, mark = _read_by_other, _token_mark()
    if r["token"] != mark:   # un token nuevo empieza de cero
        r.update(at=[], clean=[], webhook=False, started=now, ok=False, token=mark)
    if outcome != "conflict":
        r["ok"] = outcome == "ok"
        return False
    r["at"] = [t for t in r["at"] if now - t < CONFLICT_WINDOW_S] + [now]
    if r["ok"] and now - r["started"] > START_GRACE_S:   # la lectura anterior fue bien: no es la de Arx, a medias
        r["clean"] = [t for t in r["clean"] if now - t < CONFLICT_DAY_S] + [now]
    r["webhook"] = r["webhook"] or webhook
    return webhook or len(r["at"]) >= CONFLICTS or len(r["clean"]) >= CONFLICTS


def shared_token(now: float | None = None) -> dict | None:
    """{since, webhook} si otro lee los mensajes del bot con el token que hay ahora; None si no, o si ya se cambió."""
    st = _load().get("read_by_other")
    now = time.time() if now is None else now
    return st if isinstance(st, dict) and st.get("token") == _token_mark() \
        and now - float(st.get("last") or 0) < SHARED_KEEP_S else None


def _note_shared(webhook: bool, now: float | None = None) -> None:
    st = _load()
    old = st.get("read_by_other") if isinstance(st.get("read_by_other"), dict) else {}
    mark, now = _token_mark(), time.time() if now is None else now
    since = old.get("since") if old.get("token") == mark else now
    st["read_by_other"] = {"token": mark, "since": since, "last": now,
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
    if st is None or now - float(st.get("last") or 0) > CONFLICT_DAY_S:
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
    allowed = str((cfg.get("notify") or {}).get("telegram_chat_id"))
    handled = 0
    for up in res.get("result") or []:
        st = _load()
        st["offset"] = int(up.get("update_id", 0)) + 1  # antes de actuar: un mensaje nunca se atiende dos veces
        _save(st)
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
        try:
            answer = handle_text(msg["text"], config.load_config() or cfg, now)
        except Exception as e:  # un comando roto no puede parar el canal
            answer = tr("Could not handle it ({name}).", name=type(e).__name__)
        _reply(cfg, chat, answer, post)
        handled += 1
    return handled


def loop(cfg: dict) -> None:
    """Para un hilo aparte: nada de lo que pase aquí puede afectar a la defensa local. Revisión 0.1.2 (R1): si el offset
    no se puede guardar (disco lleno), `_save` lanza ANTES de atender el mensaje: no se atiende (atenderlo sin apuntarlo
    lo repetía en cada ronda, en bucle) y se espera cada vez más, hasta que vuelva el sitio."""
    warned = False
    fails = 0
    while True:
        try:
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


def detect_chat_id(token: str, post=_post, base: str = API, wait_s: int = 90) -> str | None:
    """Espera el primer mensaje que reciba el bot y devuelve su chat_id."""
    deadline = time.monotonic() + wait_s
    while time.monotonic() < deadline:
        try:
            r = post(f"{base}/bot{token}/getUpdates", {"timeout": 10, "allowed_updates": ["message"]}, timeout=20)
        except (urllib.error.URLError, OSError, ValueError, TimeoutError, Conflict):
            return None
        for up in reversed(r.get("result") or []):
            chat = ((up.get("message") or {}).get("chat") or {}).get("id")
            if chat is not None:
                return str(chat)
    return None
