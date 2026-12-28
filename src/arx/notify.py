"""Arx · notify — alertas salientes (Telegram y webhook genérico).

Sin alertas, "Arx te avisa a las 3 a.m." sería un print en un log. Este módulo manda los
hallazgos NUEVOS (no cada barrido) por los canales que el operador configuró en el setup:

  · Telegram: bot token (`telegram_bot_token`, de secrets.json o del gate) + chat_id (config). Para gobernar
    Arx desde el chat (modules/telegram.py) el bot debe ser solo suyo: Telegram solo deja a un
    programa leer sus mensajes.
  · Webhook: POST JSON {"source": "arx", "host", "text"} a la URL configurada
    (Slack/Discord/n8n/lo que sea detrás).

Todo pasa por el redactor de secretos antes de salir. Un canal caído nunca
detiene la defensa. Transporte inyectable para test (sin red).
"""
from __future__ import annotations

import http.client
import json
import socket
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

from arx import __version__, config, redact
from arx.i18n import tr
from arx.statelock import serialized

BOT_TOKEN = "notify.telegram_bot_token"
WAITING = "waiting"      # el resultado de un canal cuyo aviso quedó guardado: lo envía el guardián (flush_waiting)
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
    """El token del bot de Telegram, si es el que avaló una cuenta (selfprotect.dest_secret_ok); si no, ninguno. Lo
    guarda secrets.json o, con la autoprotección en marcha, el gate (destkeys)."""
    from arx.modules import destkeys
    return destkeys.get(BOT_TOKEN)


def token_waits() -> bool:
    """¿Hay token, pero lo guarda el gate y ahora no lo da? (se reinicia, o este proceso no es el guardián)"""
    from arx.modules import destkeys
    return destkeys.waiting(BOT_TOKEN, configured=True)


def channels(cfg: dict | None = None) -> list[str]:
    n = settings(cfg)
    out = []
    if n.get("telegram_chat_id") and (bot_token() or token_waits()):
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


def _passing(e: BaseException) -> bool:
    """¿Es un fallo que se arregla repitiendo? La red, un 429 o un 5xx; otro 4xx (token o chat mal), no."""
    if isinstance(e, urllib.error.HTTPError):
        return e.code == 429 or e.code >= 500
    return isinstance(e, (OSError, http.client.HTTPException)) and not isinstance(e, http.client.InvalidURL)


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
         actions: list[dict] | None = None, only: str | None = None, keep: bool = False) -> dict:
    """Envía `text` (redactado) por todos los canales. Devuelve {canal: ok|error|waiting}: «waiting», el token del bot
    lo guarda el gate y ahora no lo da; el aviso queda guardado y lo envía el guardián. `only`: solo por ese canal.
    `keep`: el de Telegram que falla por algo pasajero (_passing) se guarda igual.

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
    pending = [ch for ch in channels(cfg) if only in (None, ch)]
    deadline = time.monotonic() + max(0.0, budget_s) if budget_s is not None else None
    for index, ch in enumerate(pending):
        channel_deadline = None
        if deadline is not None:
            now = time.monotonic()
            channel_deadline = now + max(0.0, deadline - now) / (len(pending) - index)
        try:
            if ch == "telegram":
                token = bot_token()
                if not token:
                    if not token_waits():
                        raise KeyError("telegram_bot_token")
                    keep_waiting(text, actions)
                    results[ch], failed_with[ch] = WAITING, WAITING
                    continue
                url = f"{n.get('telegram_api') or 'https://api.telegram.org'}/bot{token}/sendMessage"
                from arx.modules import telegram as _tg   # el chat en vigor: el de un grupo que pasó a supergrupo
                body = {"chat_id": _tg.chat_id({"notify": n}) or n["telegram_chat_id"], "text": f"🛡 Arx · {host}\n{text}",
                        "disable_web_page_preview": True}
                try:  # E7: los botones son un extra; si no se pueden preparar, el aviso sale igual, sin ellos
                    kb = keyboard(actions, cfg) if actions else None
                except Exception:  # noqa: BLE001
                    kb = None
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
        except (urllib.error.URLError, TimeoutError, OSError, KeyError, ValueError, http.client.HTTPException) as e:
            if isinstance(e, urllib.error.HTTPError):
                e.close()
            if keep and ch == "telegram" and _passing(e):
                keep_waiting(text, actions)
                results[ch], failed_with[ch] = WAITING, type(e).__name__
                continue
            # el error puede contener la URL con el token del bot → redactar también
            results[ch] = redact.scrub(f"error: {e}")
            failed_with[ch] = type(e).__name__
    _record_results(results, failed_with)
    return results


def taken(results) -> bool:
    """¿Salió por algún canal, o quedó guardado para salir? (quien lo vuelve a intentar si no)"""
    return isinstance(results, dict) and any(r in ("ok", WAITING) for r in results.values())


# ── los que esperan ──────────────────────────────────────────────────────────
# El token del bot lo guarda el gate. Mientras no lo da (se reinicia, o el aviso es de un proceso de Arx que no es el
# guardián), el aviso queda aquí, ya redactado, y lo envía el guardián en cuanto lo tiene, diciendo desde cuándo esperaba.
# El de la caída del guardián espera aquí también cuando lo que falla es la red (send(keep=True)).
WAITING_MAX = 200
WAITING_KEEP_S = 7 * 86400          # con Telegram ya sin configurar: lo que se guardan
WAITING_PER_PASS = 10               # Telegram admite unos 20 mensajes por minuto en un grupo
WAITING_RETRY_S = (30, 60, 300, 900)
_flush_mem: dict = {"next": float("-inf"), "fails": 0}
_unsaved: list = []                 # los que no cupieron en el disco (un proceso que sigue vivo los envía igual)
_URGENT = ("🔴", "🚨")


def _num(x, top: float = 1e9) -> float:
    """Un número del fichero; 0 si no lo es o se sale."""
    return x if isinstance(x, (int, float)) and not isinstance(x, bool) and 0 <= x <= top else 0


def _waiting_path():
    return config.state_dir() / "waiting-alerts.json"


def _waiting_load() -> dict:
    d = config.read_json(_waiting_path(), {})
    items = d.get("items") if isinstance(d, dict) else None
    return {"items": [e for e in items if isinstance(e, dict) and isinstance(e.get("text"), str)]
            if isinstance(items, list) else [], "dropped": int(_num(d.get("dropped"))) if isinstance(items, list) else 0}


@serialized("notify_waiting", soft=True)
def keep_waiting(text: str, actions: list[dict] | None = None) -> None:
    """Guarda un aviso ya redactado, con lo que ofrecían sus botones. El mismo texto no se repite: se cuenta. De más de
    WAITING_MAX salen los más antiguos que no son críticos, y se dice cuántos."""
    from arx import obstime
    try:
        acts = json.loads(json.dumps([a for a in actions or () if isinstance(a, dict)]))
    except (TypeError, ValueError):
        acts = []
    cur = _waiting_load()
    items = cur["items"]
    same = next((e for e in items if e["text"] == text), None)
    if same is not None:
        same["n"] = max(1, int(_num(same.get("n")))) + 1
        same["plazo"] = obstime.stamp(WAITING_KEEP_S)
        if acts:
            same["actions"] = acts
    else:
        items.append({"at": time.time(), "text": text, "plazo": obstime.stamp(WAITING_KEEP_S),
                      **({"actions": acts} if acts else {})})
    while len(items) > WAITING_MAX:
        items.pop(next((i for i, e in enumerate(items) if not any(u in e["text"] for u in _URGENT)), 0))
        cur["dropped"] += 1
    try:
        saved = config.write_json(_waiting_path(), cur, soft=True)
    except OSError:
        saved = False
    if not saved and len(_unsaved) < WAITING_MAX and same is None:
        _unsaved.append(items[-1])


def waiting_count() -> int:
    """Cuántos avisos esperan a salir por Telegram."""
    return len({e["text"] for e in (*_waiting_load()["items"], *_unsaved)})


def waiting_saved() -> bool:
    """¿Están todos en el disco? (no: alguno solo lo tiene este proceso)"""
    return not _unsaved


@serialized("notify_waiting", soft=True)
def _waiting_sent(texts: set, dropped: int, part: tuple | None = None) -> None:
    """Los que ya salieron se quitan. `part` = (texto, i, n): salió la parte i de n de uno que no cabe en un mensaje; lo
    que falle después sigue por la siguiente."""
    from arx.modules import treeops
    _unsaved[:] = [e for e in _unsaved if e["text"] not in texts]
    cur = _waiting_load()
    if part:
        for e in (*cur["items"], *_unsaved):
            if e["text"] == part[0]:
                e["part"], e["of"] = part[1:]
    left = [e for e in cur["items"] if e["text"] not in texts]
    cur = {"items": left, "dropped": max(0, cur["dropped"] - dropped)}
    try:
        if not left and not cur["dropped"]:
            treeops.remove(_waiting_path(), missing_ok=True)
        else:
            config.write_json(_waiting_path(), cur, soft=True)
    except OSError:
        config.write_json(_waiting_path(), cur, soft=True)


def _pieces(text: str, room: int) -> list[str]:
    """`text` en trozos de hasta `room`, cortado por líneas si se puede."""
    out = []
    while len(text) > room:
        at = text.rfind("\n", room // 2, room + 1)
        cut = at if at > 0 else room
        out.append(text[:cut])
        text = text[cut + (at > 0):]
    return [*out, text]


PART_HEAD = 80     # lo que se deja en cada parte para su cabecera: el corte no depende de ella, y así no cambia


def _waiting_packs(items: list, dropped: int, room: int = 3600) -> list[tuple[str, set, tuple | None]]:
    """Los avisos que esperan, juntados en mensajes que caben: [(texto, los que acaban en él, la parte que es)]. Uno que no
    cabe va en varios (los que aún no salieron: _waiting_sent); uno con botones, en el suyo."""
    out: list = []
    body, mine = "", set()
    for e in items:
        n = max(1, int(_num(e.get("n"))))
        top = f"⏳ {time.strftime('%Y-%m-%d %H:%M', time.gmtime(_num(e.get('at'), 253402300799)))} UTC" + \
            (f" · ×{n}" if n > 1 else "")
        one = top + "\n" + e["text"]
        alone = len(one) > room or bool(e.get("actions"))
        if body and (alone or len(body) + len(one) + 2 > room):
            out.append((body, mine, None))
            body, mine = "", set()
        if len(one) > room:
            parts = _pieces(e["text"], room - PART_HEAD)
            of, gone = len(parts), int(_num(e.get("part"))) if _num(e.get("of")) == len(parts) else 0
            out += [(f"{top} ({i}/{of})\n{p}", {e["text"]} if i == of else set(), None if i == of else (e["text"], i, of))
                    for i, p in enumerate(parts, 1) if i > gone or i == of]
        elif alone:
            out.append((one, {e["text"]}, None))
        else:
            body, mine = (body + "\n\n" if body else "") + one, mine | {e["text"]}
    if body:
        out.append((body, mine, None))
    if out:
        head = tr("These alerts could not go out until now:")
        if dropped:
            head += " " + tr("({n} more did not fit; they are in  sudo arx history)", n=dropped)
        out[0] = (head + "\n\n" + out[0][0], *out[0][1:])
    return out


def flush_waiting(cfg: dict | None = None, post=None, now: float | None = None, budget_s: float | None = None) -> int:
    """En cada barrido del guardián: envía los que esperaban, si ya hay token. Cuántos salieron. Uno sale del
    fichero cuando Telegram lo aceptó. `budget_s`: lo que puede tardar en total (el resto, a la vez siguiente)."""
    end = None if budget_s is None else time.monotonic() + budget_s
    if not _unsaved and not _waiting_path().exists() and not _waiting_load()["items"]:
        return 0
    now = time.monotonic() if now is None else now
    if now < _flush_mem["next"]:
        return 0
    cur = _waiting_load()
    known = {e["text"] for e in cur["items"]}
    items = cur["items"] + [e for e in _unsaved if e["text"] not in known]
    n = settings(cfg)
    if not (n.get("telegram_chat_id") and bot_token()):
        if not (n.get("telegram_chat_id") and token_waits()):   # sin Telegram: no hay por dónde; no se guardan siempre
            from arx import obstime
            over = [(e["text"], obstime.left(e.get("plazo"))) for e in items]
            old = {text for text, s in over if s is not None and s <= 0}    # sin saber cuánto le queda, se guarda
            if old:
                _waiting_sent(old, cur["dropped"])
        return 0
    sent, dropped = 0, cur["dropped"]
    offers = {e["text"]: e["actions"] for e in items if isinstance(e.get("actions"), list)}
    for text, mine, part in _waiting_packs(items, dropped)[:WAITING_PER_PASS]:
        room = 20.0 if end is None else min(20.0, end - time.monotonic())
        if room < 1:
            return sent
        acts = [a for a in offers.get(next(iter(mine)), ()) if isinstance(a, dict)] if len(mine) == 1 else []
        if send(text, cfg, post=post, budget_s=room, only="telegram",
                **({"actions": acts} if acts else {})).get("telegram") != "ok":
            _flush_mem["next"] = now + WAITING_RETRY_S[min(_flush_mem["fails"], len(WAITING_RETRY_S) - 1)]
            _flush_mem["fails"] += 1
            return sent
        _waiting_sent(mine, dropped, part)
        sent, dropped = sent + len(mine), 0
    _flush_mem.update(next=float("-inf"), fails=0)
    return sent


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
