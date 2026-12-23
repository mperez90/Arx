"""Arx · export.formats — un evento `arx.event/1` en cada formato de salida, con el escape que pide cada uno.

El evento ya viene limpio (sin secretos ni controles: schema.clean); aquí se escapa lo que cada formato interpreta:
  · CEF: `|` y `\\` en la cabecera; `=`, `\\` y saltos en las extensiones.
  · syslog: cabecera en ASCII imprimible sin espacios; SD-PARAM con `"`, `\\` y `]` escapados; el mensaje, JSON ASCII.
  · Slack (mrkdwn): `&`, `<`, `>` (así no hay enlaces ni menciones `<!channel>` inyectados).
  · Discord y Teams (Markdown): los caracteres de formato escapados con `\\`; en Discord, ninguna mención se resuelve
    (`allowed_mentions: {parse: []}`), escriba lo que escriba un atacante en una ruta.
  · correo: el asunto sin saltos (EmailMessage además rechaza cabeceras con CR/LF).
"""
from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone

from arx import redact
from arx import __version__
from arx.export.schema import SEV_NUM, hostname

# ── JSON ─────────────────────────────────────────────────────────────────────
def json_line(event: dict) -> bytes:
    """Una línea JSON Lines, ASCII (los no ASCII como \\uXXXX): ningún lector se atraganta con la codificación."""
    return json.dumps(event, ensure_ascii=True, separators=(",", ":"), sort_keys=True).encode() + b"\n"


def _shrink(event: dict, limit: int) -> bytes:
    """El JSON del evento en `limit` bytes como mucho, recortando lo menos importante primero. Nunca JSON roto."""
    body = json.dumps(event, ensure_ascii=True, separators=(",", ":"), sort_keys=True).encode()
    if len(body) <= limit:
        return body
    ev = dict(event)
    for key in ("evidence", "why", "mitre", "target"):
        ev.pop(key, None)
        body = json.dumps(ev, ensure_ascii=True, separators=(",", ":"), sort_keys=True).encode()
        if len(body) <= limit:
            return body
    detail = str(ev.get("detail") or "")
    while detail and len(body) > limit:
        detail = redact.cut(detail, len(detail) // 2)
        ev["detail"] = detail + "…"
        body = json.dumps(ev, ensure_ascii=True, separators=(",", ":"), sort_keys=True).encode()
    if len(body) > limit:   # lo mínimo: quién, qué y cuánto
        body = json.dumps({k: ev.get(k) for k in ("schema", "id", "at", "host", "kind", "sev")},
                          ensure_ascii=True, separators=(",", ":")).encode()
    return body


# ── syslog ───────────────────────────────────────────────────────────────────
FACILITIES = {"kern": 0, "user": 1, "daemon": 3, "auth": 4, "syslog": 5, "authpriv": 10, "local0": 16,
              "local1": 17, "local2": 18, "local3": 19, "local4": 20, "local5": 21, "local6": 22, "local7": 23}
# gravedad de syslog (0 emerg … 7 debug)
SYSLOG_SEV = {"crit": 2, "high": 3, "med": 4, "low": 5, "info": 6}
_PRINTUSASCII = re.compile(r"[^!-~]")
_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


def _header_token(text, limit: int) -> str:
    """Un campo de cabecera de syslog: ASCII imprimible sin espacios, o «-» si queda vacío."""
    t = redact.cut(_PRINTUSASCII.sub("_", str(text or "")), limit)
    return t or "-"


def _pri(event: dict, facility: str) -> int:
    return FACILITIES.get(facility, 4) * 8 + SYSLOG_SEV.get(event.get("sev"), 6)


def _timestamp(event: dict) -> datetime:
    try:
        dt = datetime.fromisoformat(str(event.get("at")))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return datetime.now(timezone.utc)


def _sd_value(v) -> str:
    return str(v).replace("\\", "\\\\").replace('"', '\\"').replace("]", "\\]")


def structured_data(event: dict, pen: int | None) -> str:
    """SD-ELEMENT `arx@<PEN>` solo con un número de empresa propio de IANA; sin él, «-» (RFC 5424, 6.3.2)."""
    if not pen:
        return "-"
    params = {"sev": event.get("sev"), "kind": event.get("kind"), "fp": event.get("fp"), "id": event.get("id"),
              "mitre": ",".join(t["id"] for t in event.get("mitre") or [])}
    body = " ".join(f'{k}="{_sd_value(v)}"' for k, v in params.items() if v not in (None, ""))
    return f"[arx@{int(pen)} {body}]" if body else "-"


def syslog_5424(event: dict, msg: bytes, facility: str = "auth", pen: int | None = None,
                app: str = "arx") -> bytes:
    """`<PRI>1 TIMESTAMP HOSTNAME APP-NAME PROCID MSGID SD MSG` (RFC 5424). MSG en ASCII: sin BOM."""
    ts = _timestamp(event).isoformat(timespec="milliseconds")
    head = (f"<{_pri(event, facility)}>1 {ts} {_header_token(hostname(), 255)} {_header_token(app, 48)} "
            f"{os.getpid()} {_header_token(event.get('kind'), 32)} {structured_data(event, pen)} ")
    return head.encode("ascii") + msg


def syslog_3164(event: dict, msg: bytes, facility: str = "auth", app: str = "arx") -> bytes:
    """El syslog BSD de siempre (RFC 3164), para receptores que no entienden el 5424. Hora local, como manda."""
    dt = _timestamp(event).astimezone()
    ts = f"{_MONTHS[dt.month - 1]} {dt.day:2d} {dt:%H:%M:%S}"
    host = _header_token(hostname().split(".")[0], 255)
    return f"<{_pri(event, facility)}>{ts} {host} {_header_token(app, 32)}[{os.getpid()}]: ".encode("ascii") + msg


# ── CEF ──────────────────────────────────────────────────────────────────────
def _cef_head(text, limit: int = 512) -> str:
    t = str(text if text is not None else "").replace("\\", "\\\\").replace("|", "\\|")
    return redact.cut(t.replace("\r", " ").replace("\n", " "), limit)


def _cef_ext(text, limit: int = 1023) -> str:
    t = str(text).replace("\\", "\\\\").replace("=", "\\=").replace("\r", "\\r").replace("\n", "\\n")
    return redact.cut(t, limit)


def cef(event: dict) -> bytes:
    """`CEF:0|Arx|Arx Core|versión|tipo|nombre|0-10|extensiones`. Nombres de extensión del diccionario de CEF."""
    tgt = event.get("target") or {}
    act = event.get("action") or {}
    ext: list[tuple[str, object]] = []
    try:
        ext.append(("rt", int(_timestamp(event).timestamp() * 1000)))
    except (OverflowError, OSError, ValueError):
        pass
    ext += [("dvchost", hostname()), ("externalId", event.get("id")), ("msg", event.get("detail")),
            ("act", act.get("status") or act.get("result") or act.get("remediation")),
            ("cat", event.get("event"))]
    src = tgt.get("ip") or tgt.get("src") or tgt.get("origin")
    if src:
        ext.append(("src", src))
    if tgt.get("dest") or tgt.get("domain"):
        ext.append(("dhost", tgt.get("dest") or tgt.get("domain")))
    if isinstance(tgt.get("port"), int):
        ext.append(("dpt", tgt["port"]))
    if tgt.get("proto"):
        ext.append(("proto", tgt["proto"]))
    if tgt.get("user") or tgt.get("account"):
        ext.append(("suser", tgt.get("user") or tgt.get("account")))
    if tgt.get("path"):
        ext.append(("filePath", tgt["path"]))
    if tgt.get("exe"):
        ext.append(("sproc", tgt["exe"]))
    if isinstance(tgt.get("pid"), int):
        ext.append(("spid", tgt["pid"]))
    custom = [("fingerprint", event.get("fp")), ("tier", act.get("tier")),
              ("mitre", ",".join(t["id"] for t in event.get("mitre") or []) or None),
              ("container", tgt.get("container")), ("why", event.get("why")), ("unit", tgt.get("unit"))]
    n = 0
    for label, value in custom:
        if value in (None, ""):
            continue
        n += 1
        ext += [(f"cs{n}Label", label), (f"cs{n}", value)]
    body = " ".join(f"{k}={_cef_ext(v)}" for k, v in ext if v not in (None, ""))
    head = "|".join(["CEF:0", "Arx", "Arx Core", _cef_head(__version__, 63), _cef_head(event.get("kind"), 1023),
                     _cef_head(event.get("detail") or event.get("kind"), 512),
                     str(SEV_NUM.get(event.get("sev"), 1))])
    return f"{head}|{body}".encode("utf-8", "backslashreplace")


# ── chats ────────────────────────────────────────────────────────────────────
ICON = {"crit": "🔴", "high": "🟠", "med": "🟡", "low": "⚪", "info": "⚪"}
COLOR = {"crit": 0xD32F2F, "high": 0xF57C00, "med": 0xFBC02D, "low": 0x9E9E9E, "info": 0x9E9E9E}
_MD_SPECIAL = re.compile(r"([\\`*_~|>\[\]()#<@!:-])")


def slack_escape(text) -> str:
    return str(text or "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def md_escape(text) -> str:
    """Markdown de Discord/Teams: cada carácter de formato, escapado. Un nombre de fichero no fabrica un enlace."""
    return _MD_SPECIAL.sub(r"\\\1", str(text or ""))


def _what_done(event: dict) -> str:
    act = event.get("action") or {}
    return str(act.get("status") or act.get("result") or act.get("remediation") or "")


def headline(event: dict) -> str:
    return f"{str(event.get('sev', 'info')).upper()} · {event.get('host')} · {event.get('kind')}"


def plain(event: dict) -> str:
    """Las tres líneas de E7 (qué pasa, qué hice, qué necesito) en texto plano, para correo y resúmenes."""
    lines = [headline(event), str(event.get("detail") or "")]
    if event.get("why"):
        lines.append(f"why: {event['why']}")
    if (done := _what_done(event)):
        lines.append(f"done: {done}")
    if event.get("mitre"):
        lines.append("ATT&CK: " + ", ".join(f"{t['id']} {t['name']}" for t in event["mitre"]))
    if event.get("fp"):
        lines.append(f"details on the host: arx explain {event['fp']}")
    return "\n".join(lines)


def slack(events: list[dict], extra: int = 0) -> dict:
    """Bloques de Slack: uno por evento (como mucho 10) y una línea con los que no caben."""
    blocks: list[dict] = []
    for ev in events[:10]:
        fields = [f"*{slack_escape(headline(ev))}*", slack_escape(ev.get("detail"))]
        if (done := _what_done(ev)):
            fields.append(f"_{slack_escape(done)}_")
        blocks.append({"type": "section", "text": {"type": "mrkdwn", "text": f"{ICON.get(ev.get('sev'), '')} "
                                                   + redact.cut("\n".join(fields), 2900)}})
        ctx = [f"`{slack_escape(ev['fp'])}`" if ev.get("fp") else None,
               ", ".join(slack_escape(t["id"]) for t in ev.get("mitre") or []) or None]
        if any(ctx):
            blocks.append({"type": "context", "elements": [{"type": "mrkdwn", "text": " · ".join(c for c in ctx if c)}]})
    more = extra + max(0, len(events) - 10)
    if more:
        blocks.append({"type": "context", "elements": [{"type": "mrkdwn",
                                                        "text": f"+{more} more · `arx log` on the host"}]})
    fallback = slack_escape(headline(events[0]) + (f" (+{len(events) - 1 + extra})" if len(events) + extra > 1 else ""))
    return {"text": fallback, "blocks": blocks, "unfurl_links": False, "unfurl_media": False}


def discord(events: list[dict], extra: int = 0) -> dict:
    embeds = []
    for ev in events[:10]:
        fields = []
        if (done := _what_done(ev)):
            fields.append({"name": "Action", "value": redact.cut(md_escape(done), 1024), "inline": False})
        if ev.get("mitre"):
            fields.append({"name": "ATT&CK", "value": redact.cut(md_escape(", ".join(t["id"] for t in ev["mitre"])), 1024),
                           "inline": True})
        if ev.get("fp"):
            fields.append({"name": "Details", "value": redact.cut(md_escape(f"arx explain {ev['fp']}"), 1024), "inline": True})
        embed = {"title": redact.cut(md_escape(f"{ICON.get(ev.get('sev'), '')} {headline(ev)}"), 256),
                 "description": redact.cut(md_escape(ev.get("detail")), 4000), "color": COLOR.get(ev.get("sev"), 0x9E9E9E),
                 "fields": fields}
        if ev.get("at"):
            embed["timestamp"] = str(ev["at"])
        embeds.append(embed)
    more = extra + max(0, len(events) - 10)
    return {"username": "Arx", "content": f"+{more} more · `arx log` on the host" if more else "",
            "embeds": embeds, "allowed_mentions": {"parse": []}}


def teams(events: list[dict], extra: int = 0) -> dict:
    """Tarjeta adaptable para los webhooks de Workflows de Teams (los conectores O365 clásicos ya no existen)."""
    body: list[dict] = []
    for ev in events[:10]:
        body.append({"type": "TextBlock", "text": md_escape(f"{ICON.get(ev.get('sev'), '')} {headline(ev)}"),
                     "weight": "Bolder", "wrap": True,
                     "color": "Attention" if ev.get("sev") in ("crit", "high") else "Default"})
        body.append({"type": "TextBlock", "text": redact.cut(md_escape(ev.get("detail")), 2000), "wrap": True})
        facts = [{"title": "Action", "value": redact.cut(md_escape(_what_done(ev)), 500)} if _what_done(ev) else None,
                 {"title": "ATT&CK", "value": md_escape(", ".join(t["id"] for t in ev["mitre"]))}
                 if ev.get("mitre") else None,
                 {"title": "Details", "value": md_escape(f"arx explain {ev['fp']}")} if ev.get("fp") else None]
        if any(facts):
            body.append({"type": "FactSet", "facts": [f for f in facts if f]})
    more = extra + max(0, len(events) - 10)
    if more:
        body.append({"type": "TextBlock", "text": f"+{more} more · arx log on the host", "isSubtle": True})
    return {"type": "message", "attachments": [{
        "contentType": "application/vnd.microsoft.card.adaptive",
        "content": {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard",
                    "version": "1.4", "body": body}}]}


# ── correo ───────────────────────────────────────────────────────────────────
def mail_subject(events: list[dict], extra: int = 0) -> str:
    top = max(events, key=lambda e: SEV_NUM.get(e.get("sev"), 0))
    n = len(events) + extra
    subject = f"[Arx] {headline(top)}: {top.get('detail') or ''}"
    if n > 1:
        subject = f"[Arx] {n} events on {top.get('host')} · worst: {str(top.get('sev')).upper()} {top.get('kind')}"
    return redact.cut(re.sub(r"[\r\n\t]+", " ", subject), 180)


def mail_body(events: list[dict], extra: int = 0) -> str:
    parts = [plain(ev) for ev in events]
    if extra:
        parts.append(f"+{extra} more events: `arx log` on the host.")
    parts.append(f"-- \nArx {__version__} on {hostname()}")
    return "\n\n".join(parts)
