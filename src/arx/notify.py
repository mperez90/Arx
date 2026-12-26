"""Arx · notify — alertas salientes (Telegram y webhook genérico).

Sin alertas, "Arx te avisa a las 3 a.m." sería un print en un log. Este módulo manda los
hallazgos NUEVOS (no cada barrido) por los canales que el operador configuró en el setup:

  · Telegram: bot token (secrets.json → `telegram_bot_token`) + chat_id (config). Para gobernar
    Arx desde el chat (modules/telegram.py) el bot debe ser solo suyo: Telegram solo deja a un
    programa leer sus mensajes.
  · Webhook: POST JSON {"source": "arx", "host", "text"} a la URL configurada
    (Slack/Discord/n8n/lo que sea detrás).

Todo pasa por el redactor de secretos antes de salir. Un canal caído nunca
detiene la defensa. Transporte inyectable para test (sin red).
"""
from __future__ import annotations

import json
import socket
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

from arx import __version__, config, redact
from arx.i18n import tr
from arx.statelock import serialized

SEV_RANK = {"crit": 0, "high": 1, "med": 2, "low": 3, "info": 4}
_ICON = {"crit": "🔴", "high": "🟠", "med": "🟡", "low": "⚪", "info": "⚪"}


def _post(url: str, payload: dict, timeout: int = 15) -> dict:
    req = urllib.request.Request(
        url, data=json.dumps(payload).encode(), method="POST",
        headers={"Content-Type": "application/json", "User-Agent": f"arx/{__version__}"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 (URL de config del operador)
        body = r.read().decode() or "{}"
    try:
        return json.loads(body)
    except ValueError:
        return {}


def settings(cfg: dict | None = None) -> dict:
    cfg = cfg if cfg is not None else config.load_config()
    return cfg.get("notify") or {}


def bot_token() -> str | None:
    """El token del bot de Telegram, si es el que avaló una cuenta (selfprotect.dest_secret_ok); si no, ninguno."""
    v = config.load_secrets().get("telegram_bot_token")
    if not (isinstance(v, str) and v):
        return None
    from arx.modules import selfprotect
    return v if selfprotect.dest_secret_ok("notify.telegram_bot_token", v) else None


def channels(cfg: dict | None = None) -> list[str]:
    n = settings(cfg)
    out = []
    if n.get("telegram_chat_id") and bot_token():
        out.append("telegram")
    if n.get("webhook_url"):
        out.append("webhook")
    return out


def _mute_path():
    return config.state_dir() / "notify_mute.json"


MUTE_MAX_H = 72   # lo más que se callan los avisos que no son críticos de una vez (/mute)


def mute(hours: int, now: float | None = None) -> None:
    now = time.time() if now is None else now
    from arx import obstime
    hours = max(0, min(int(hours), MUTE_MAX_H))
    config.write_json(_mute_path(), {"at": now, "until": now + hours * 3600,
                                     **({"plazo": obstime.stamp(hours * 3600)} if hours else {})})   # con 0, ya acabó


def muted(now: float | None = None) -> bool:
    now = time.time() if now is None else now
    from arx import obstime
    # C2-2: un silencio de los avisos dura lo que se pidió, aunque se mueva la pared, y nunca más de MUTE_MAX_H
    return obstime.alive(config.read_json(_mute_path(), {}) or {}, ttl_max=MUTE_MAX_H * 3600, now=now)


RETRY_WAITS = (2, 5)  # VPS real: un «Connection reset by peer» suelto perdía la alerta (B42)


def _deliver(fn, deadline: float | None = None) -> None:
    """Un corte transitorio (reset, timeout, 5xx, 429) se reintenta; un 4xx (token o chat mal), no.

    Con plazo, ni otra espera ni otro intento pueden cruzarlo: el llamador necesita tiempo para
    persistir el resultado antes de que systemd termine su unit.
    """
    for wait in (*RETRY_WAITS, None):
        if deadline is not None and time.monotonic() >= deadline:
            raise TimeoutError("notification deadline exceeded")
        try:
            return fn()
        except urllib.error.HTTPError as e:
            if wait is None or (400 <= e.code < 500 and e.code != 429):
                raise
        except (urllib.error.URLError, TimeoutError, OSError):
            if wait is None:
                raise
        if deadline is not None and time.monotonic() + wait >= deadline:
            raise TimeoutError("notification deadline exceeded")
        time.sleep(wait)


MAX_BUTTON_ROWS = 6


def keyboard(offers: list[dict] | None, cfg: dict | None = None) -> dict | None:
    """E7: los botones de Telegram de estas acciones (testigos de un solo uso). Solo si Arx lee el chat (modo
    interactivo): un botón que nadie atiende sería peor que ninguno."""
    if not offers:
        return None
    from arx.modules import actions, telegram
    if not telegram.enabled(cfg):
        return None
    many = len({o.get("fp") for o in offers}) > 1
    rows, row, last_fp = [], [], None
    for o in offers:
        if o.get("fp") != last_fp and row:
            rows.append(row)
            row = []
        last_fp = o.get("fp")
        text = str(o.get("text") or actions.label(o["action"])) + (f" · {redact.cut(o.get('fp') or '', 6)}" if many else "")
        row.append({"text": text, "callback_data": "a:" + actions.issue(o)})
        if len(rows) >= MAX_BUTTON_ROWS:
            break
    if row and len(rows) < MAX_BUTTON_ROWS:
        rows.append(row)
    return {"inline_keyboard": rows} if rows else None


def send(text: str, cfg: dict | None = None, post=None, budget_s: float | None = None,
         actions: list[dict] | None = None) -> dict:
    """Envía `text` (redactado) por todos los canales. Devuelve {canal: ok|error}.

    `budget_s` reparte el tiempo restante entre los canales pendientes; el transporte real recibe
    ese resto como timeout de socket. Así un canal lento no deja al siguiente sin intento ni al
    llamador sin margen para escribir la evidencia.
    """
    post = _post if post is None else post
    n = settings(cfg)
    from arx.ai import privacy
    text = privacy.for_channel(text, cfg)   # 0.1.3: with ai.anonymize, no origin of a person leaves in clear
    text = redact.cut(text, 3900, free=True)  # límite de Telegram: 4096
    host = socket.gethostname()
    results: dict = {}
    failed_with: dict = {}
    pending = channels(cfg)
    deadline = time.monotonic() + max(0.0, budget_s) if budget_s is not None else None
    kb = None
    if actions and "telegram" in pending:
        try:  # E7: los botones son un extra; si no se pueden preparar, el aviso sale igual, sin ellos
            kb = keyboard(actions, cfg)
        except Exception:  # noqa: BLE001
            kb = None
    for index, ch in enumerate(pending):
        channel_deadline = None
        if deadline is not None:
            now = time.monotonic()
            channel_deadline = now + max(0.0, deadline - now) / (len(pending) - index)
        try:
            if ch == "telegram":
                token = bot_token()
                if not token:
                    raise KeyError("telegram_bot_token")
                url = f"{n.get('telegram_api') or 'https://api.telegram.org'}/bot{token}/sendMessage"
                from arx.modules import telegram as _tg   # el chat en vigor: el de un grupo que pasó a supergrupo
                body = {"chat_id": _tg.chat_id({"notify": n}) or n["telegram_chat_id"], "text": f"🛡 Arx · {host}\n{text}",
                        "disable_web_page_preview": True}
                if kb:
                    body["reply_markup"] = kb
            else:
                url = n["webhook_url"]
                body = {"source": "arx", "host": host, "text": text}

            def attempt(body=body, url=url):
                if post is _post:
                    timeout = 15
                    if channel_deadline is not None:
                        timeout = max(0.05, min(15, channel_deadline - time.monotonic()))
                    return post(url, body, timeout=timeout)
                return post(url, body)  # transportes inyectados en pruebas conservan su firma

            try:
                _deliver(attempt, channel_deadline)
            except urllib.error.HTTPError as e:
                moved = _migrated_to(e) if ch == "telegram" and tg_basic_group(body.get("chat_id")) else None
                if moved:   # el grupo pasó a supergrupo: Telegram da el id nuevo; Arx sigue en él
                    from arx.modules import telegram as _tg
                    _tg.note_migration({"notify": n}, n.get("telegram_chat_id"), moved)
                    again = {**body, "chat_id": moved}
                    _deliver(lambda: attempt(again), channel_deadline)
                    results[ch] = "ok"
                    continue
                # Telegram rechaza los botones (400: callback_data, teclado mal formado): el aviso sale sin ellos
                if not (400 <= e.code < 500 and e.code != 429 and "reply_markup" in body):
                    raise
                e.close()
                bare = {k: v for k, v in body.items() if k != "reply_markup"}
                _deliver(lambda: attempt(bare), channel_deadline)
            results[ch] = "ok"
        except (urllib.error.URLError, TimeoutError, OSError, KeyError, ValueError) as e:
            if isinstance(e, urllib.error.HTTPError):
                e.close()
            # el error puede contener la URL con el token del bot → redactar también
            results[ch] = redact.scrub(f"error: {e}")
            failed_with[ch] = type(e).__name__
    _record_results(results, failed_with)
    return results


# Los ids de chat de Telegram: un supergrupo es -100 y el id del canal (por debajo de -10¹²); un grupo básico, negativo
# por encima. Solo un grupo básico pasa a supergrupo.
TG_SUPERGROUP_BELOW = -10 ** 12


def tg_supergroup(cid) -> bool:
    s = str(cid if cid is not None else "")
    return s.startswith("-100") and s[1:].isascii() and s[1:].isdigit() and int(s) < TG_SUPERGROUP_BELOW


def tg_basic_group(cid) -> bool:
    s = str(cid if cid is not None else "")
    return s.startswith("-") and s[1:].isascii() and s[1:].isdigit() and TG_SUPERGROUP_BELOW < int(s) < 0


def _migrated_to(e) -> str | None:
    """El id nuevo que da Telegram en un 400 «group chat was upgraded to a supergroup chat» (parameters.migrate_to_chat_id),
    si es el de un supergrupo; si no, None."""
    if getattr(e, "code", None) != 400:
        return None
    try:
        body = json.loads((e.read() or b"{}").decode("utf-8", "replace"))
    except (OSError, ValueError, AttributeError):
        return None
    new = ((body.get("parameters") or {}) if isinstance(body, dict) else {}).get("migrate_to_chat_id")
    return str(new) if isinstance(new, (int, str)) and not isinstance(new, bool) and tg_supergroup(new) else None


def _status_path():
    return config.state_dir() / "notify_status.json"


@serialized("notify_status", soft=True)
def _record_results(results: dict, failed_with: dict) -> None:
    """Qué pasó en la última entrega de cada canal, para `arx doctor`: ok o el TIPO del error, nunca su texto (puede
    llevar la URL con el token). Escribir esto nunca puede romper un aviso."""
    try:
        status = config.read_json(_status_path(), {}) or {}
        at = datetime.now(timezone.utc).isoformat(timespec="seconds")
        for ch, r in results.items():
            status[ch] = {"at": at, "ok": r == "ok", **({} if r == "ok" else {"error": failed_with.get(ch, "error")})}
        config.write_json(_status_path(), status, soft=True)
    except Exception:  # noqa: BLE001
        pass


def last_results() -> dict:
    """{canal: {"at", "ok", "error"?}} de la última entrega de cada canal."""
    status = config.read_json(_status_path(), {})
    return status if isinstance(status, dict) else {}


def min_sev(cfg: dict | None = None) -> str:
    return settings(cfg).get("min_sev", "high")


def in_quiet_hours(cfg: dict | None = None, now=None) -> bool:
    """M7: ¿estamos en las horas de silencio configuradas (`notify.quiet_hours = "22:00-07:00"`, hora local)?
    Apagado por defecto. Lo que no es crit se guarda para el resumen; el crit sale igual."""
    import datetime as _dt

    window = settings(cfg).get("quiet_hours")
    if not window or not isinstance(window, str):
        return False
    try:
        a, b = window.split("-")
        start = _dt.datetime.strptime(a.strip(), "%H:%M").time()
        end = _dt.datetime.strptime(b.strip(), "%H:%M").time()
    except (ValueError, AttributeError):
        return False
    t = (now or _dt.datetime.now()).time()
    return (start <= t < end) if start <= end else (t >= start or t < end)  # cruza medianoche


def worth_alerting(sev: str | None, cfg: dict | None = None) -> bool:
    if (muted() or in_quiet_hours(cfg)) and sev != "crit":  # /callar y horas de silencio: lo crítico llega siempre
        return False
    return SEV_RANK.get(sev or "info", 9) <= SEV_RANK.get(min_sev(cfg), 1)


def passes_min_sev(sev: str | None, cfg: dict | None = None) -> bool:
    """¿La severidad llega al umbral de alerta, ignorando silencio/horas? (para separar lo diferido de lo que no)."""
    return SEV_RANK.get(sev or "info", 9) <= SEV_RANK.get(min_sev(cfg), 1)


def _deferred_path():
    return config.state_dir() / "deferred-alerts.json"


@serialized("notify_deferred", soft=True)
def defer_findings(items: list) -> None:
    """HZ#M7-1: guarda lo que no se avisa por las horas de silencio, para enviarlo al terminar la ventana y
    contarlo en el resumen. Acotado a 200."""
    cur = config.read_json(_deferred_path(), []) or []
    for f, o in items:
        cur.append({"at": o.get("at") or "", "sev": f.get("sev"), "detail": redact.cut(f.get("detail", ""), 200),
                    "fp": o.get("fp"), **({"who": o["actor"]} if o.get("actor") else {})})
    if len(cur) > 200:   # lo que sobra es de quien más ruido hizo, no lo más antiguo
        from arx.modules import explain
        keep = {id(e) for e in explain.fair_order(cur[::-1], lambda e: e.get("sev"), lambda e: e.get("who") or id(e))[:200]}
        cur = [e for e in cur if id(e) in keep]
    config.write_json(_deferred_path(), cur, soft=True)


@serialized("notify_deferred", soft=True)
def take_deferred() -> list:
    """Devuelve y VACÍA lo diferido (al terminar las horas de silencio)."""
    from arx.modules import treeops
    cur = config.read_json(_deferred_path(), []) or []
    if cur:
        try:
            treeops.remove(_deferred_path(), missing_ok=False)
        except OSError:
            config.write_json(_deferred_path(), [], soft=True)
    return cur


def deferred_count() -> dict:
    """{sev: n} de lo diferido pendiente (para el resumen diario)."""
    out: dict = {}
    for e in config.read_json(_deferred_path(), []) or []:
        out[e.get("sev")] = out.get(e.get("sev"), 0) + 1
    return out


def format_findings(pairs: list[tuple[dict, dict]], assessment: str | None = None) -> str:
    """Mensaje compacto: hallazgo → qué hizo Arx; y, si lo hay, el análisis del motor."""
    lines = []
    for f, o in pairs:
        lines.append(f"{_ICON.get(f.get('sev'), '•')} {f.get('detail')}")
        lines.append(f"   → Tier {o.get('tier')}: {o.get('status')}")
    if assessment:
        lines += ["", tr("Analysis:"), assessment.strip()]
    return "\n".join(lines)
