"""Arx · export.sinks — cada destino configurado, listo para entregar una tanda de eventos.

Configuración (`config.json` → `export.sinks`, una lista). Lo secreto (URLs de webhook con su token, contraseñas
SMTP, la clave HMAC) va en `secrets.json` como `export_<nombre>_<campo>`: así el redactor lo tapa en todo lo que Arx
escribe o envía, y `config.json` se puede enseñar.

  {"name": "siem", "type": "syslog", "host": "10.0.0.5", "transport": "tls", "format": "cef", "min_sev": "low"}
  {"name": "file", "type": "json", "path": "/var/log/arx/events.json"}
  {"name": "team", "type": "slack", "min_sev": "high"}                        # export_team_url en secrets
  {"name": "ops",  "type": "webhook", "min_sev": "med"}                       # export_ops_url, export_ops_hmac
  {"name": "mail", "type": "smtp", "host": "smtp.example.com", "from": "arx@example.com", "to": ["ops@example.com"],
   "user": "arx@example.com", "min_sev": "high"}                              # export_mail_password
  {"name": "prom", "type": "prometheus"}
"""
from __future__ import annotations

import json
import re
import time

from arx import config
from arx.export import formats, schema
from arx.export.transports import JsonFile, Permanent, Syslog, post, send_mail, signature

TYPES = ("json", "syslog", "cef", "webhook", "slack", "discord", "teams", "smtp", "prometheus")
CHAT_TYPES = ("slack", "discord", "teams")
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
DEFAULT_MIN_SEV = {"json": "info", "syslog": "info", "cef": "info", "webhook": "med", "slack": "high",
                   "discord": "high", "teams": "high", "smtp": "high", "prometheus": "info"}
SECRET_FIELDS = {"webhook": ("url", "hmac"), "slack": ("url",), "discord": ("url",), "teams": ("url",),
                 "smtp": ("password",)}
MIN_INTERVAL_S = {"slack": 2.0, "discord": 2.0, "teams": 2.0, "webhook": 0.0, "smtp": 0.0}
DIGEST_S = 300.0               # correo: lo alto espera hasta 5 min a juntarse con lo que venga; lo crítico, nada


def secret_key(name: str, field: str) -> str:
    return f"export_{name}_{field}"


def secret(name: str, field: str) -> str | None:
    v = config.load_secrets().get(secret_key(name, field))
    return v if isinstance(v, str) and v else None


def validate(spec: dict) -> list[str]:
    """Lo que está mal en la definición de un destino (vacío si nada)."""
    errs = []
    name, typ = spec.get("name"), spec.get("type")
    if not isinstance(name, str) or not NAME_RE.match(name):
        errs.append("name: 1-32 of a-z 0-9 _ - (starting with a letter or digit)")
    if typ not in TYPES:
        errs.append(f"type: one of {', '.join(TYPES)}")
    if spec.get("min_sev") not in (None, *schema.SEV_ORDER):
        errs.append(f"min_sev: one of {', '.join(schema.SEV_ORDER)}")
    if typ in ("syslog", "cef"):
        if not spec.get("host"):
            errs.append("host: required")
        if spec.get("transport", "udp") not in ("udp", "tcp", "tls"):
            errs.append("transport: udp, tcp or tls")
        if spec.get("format", "cef" if typ == "cef" else "json") not in ("json", "cef"):
            errs.append("format: json or cef")
        if spec.get("rfc", "5424") not in ("5424", "3164"):
            errs.append("rfc: 5424 or 3164")
        if spec.get("facility", "auth") not in formats.FACILITIES:
            errs.append("facility: " + ", ".join(formats.FACILITIES))
        if spec.get("pen") is not None and not (isinstance(spec["pen"], int) and 0 < spec["pen"] < 2 ** 31):
            errs.append("pen: your IANA Private Enterprise Number (an integer)")
    if typ == "json" and spec.get("path") and not str(spec["path"]).startswith("/"):
        errs.append("path: absolute")
    if typ == "smtp":
        for k in ("host", "from"):
            if not spec.get(k):
                errs.append(f"{k}: required")
        if not isinstance(spec.get("to"), list) or not spec["to"] or not all(isinstance(t, str) for t in spec["to"]):
            errs.append("to: a list of addresses")
        if spec.get("security", "starttls") not in ("starttls", "tls", "none"):
            errs.append("security: starttls, tls or none")
    for k in ("kinds", "exclude_kinds"):
        if spec.get(k) is not None and not (isinstance(spec[k], list) and all(isinstance(x, str) for x in spec[k])):
            errs.append(f"{k}: a list of kinds")
    return errs


def specs(cfg: dict | None = None) -> list[dict]:
    """Los destinos bien definidos (lo que no valida se ignora aquí y `arx doctor` lo dice)."""
    cfg = config.load_config() if cfg is None else cfg
    out = []
    seen = set()
    for s in ((cfg.get("export") or {}).get("sinks") or []):
        if isinstance(s, dict) and not validate(s) and s["name"] not in seen and not s.get("disabled"):
            seen.add(s["name"])
            out.append(s)
    return out


def wants(spec: dict, event: dict) -> bool:
    if not schema.passes(event, spec.get("min_sev") or DEFAULT_MIN_SEV.get(spec.get("type"), "info")):
        return False
    kind = event.get("kind")
    if spec.get("kinds") and kind not in spec["kinds"]:
        return False
    return not (spec.get("exclude_kinds") and kind in spec["exclude_kinds"])


class Sink:
    """Un destino. `deliver(events)` entrega la tanda entera o lanza Transient (no avanza nada) o Permanent."""

    batch_whole = True     # Permanent afecta a toda la tanda (chat, correo) o se resuelve evento a evento

    def __init__(self, spec: dict):
        self.spec = spec
        self.name = spec["name"]
        self.type = spec["type"]

    def deliver(self, events: list[dict]) -> None:
        raise NotImplementedError

    def hold(self, events: list[dict], now: float) -> bool:
        """True si conviene esperar a juntar más (correo); el cursor no avanza mientras."""
        return False

    def tick(self, now: float) -> None:
        """Trabajo periódico aunque no haya eventos (Prometheus)."""

    def close(self) -> None:
        pass


class JsonSink(Sink):
    batch_whole = False

    def __init__(self, spec):
        super().__init__(spec)
        self.file = JsonFile(spec.get("path") or "/var/log/arx/events.json",
                             spec.get("max_bytes") or 50 * 1024 * 1024, spec.get("keep") or 5,
                             spec.get("group") or "adm")
        self.fmt = spec.get("format", "json")

    def deliver(self, events):
        lines = [formats.cef(e) + b"\n" if self.fmt == "cef" else formats.json_line(e) for e in events]
        self.file.write(lines)

    def close(self):
        self.file.close()


class SyslogSink(Sink):
    batch_whole = False

    def __init__(self, spec):
        super().__init__(spec)
        transport = spec.get("transport", "udp")
        self.out = Syslog(spec["host"], spec.get("port"), transport, spec.get("framing", "octet"),
                          spec.get("ca"), spec.get("cert"), spec.get("key"), spec.get("pin"), spec.get("server_name"))
        self.fmt = spec.get("format", "cef" if spec["type"] == "cef" else "json")
        self.rfc = str(spec.get("rfc", "5424"))
        self.facility = spec.get("facility", "auth")
        self.limit = int(spec.get("max_bytes") or (2048 if transport == "udp" else 16 * 1024))

    def message(self, event: dict) -> bytes:
        def frame(msg: bytes) -> bytes:
            if self.rfc == "3164":
                return formats.syslog_3164(event, msg, self.facility)
            return formats.syslog_5424(event, msg, self.facility, self.spec.get("pen"))
        overhead = len(frame(b""))
        room = max(256, self.limit - overhead)
        if self.fmt == "cef":
            body = formats.cef(event)
            if len(body) > room:
                slim = {k: v for k, v in event.items() if k not in ("why", "target", "mitre", "evidence")}
                body = formats.cef(slim)
                while len(body) > room and slim.get("detail"):
                    slim["detail"] = str(slim["detail"])[: len(str(slim["detail"])) // 2]
                    body = formats.cef(slim)
            return frame(body[:room])
        return frame(formats._shrink(event, room))

    def deliver(self, events):
        self.out.send([self.message(e) for e in events])

    def close(self):
        self.out.close()


class WebhookSink(Sink):
    """Genérico: un POST por evento con el JSON del esquema; firmado si hay clave (X-Arx-Signature)."""
    batch_whole = False

    def __init__(self, spec):
        super().__init__(spec)
        self.url = secret(self.name, "url") or spec.get("url")
        if not self.url:
            raise Permanent(f"no URL for {self.name} (arx export add … --url-stdin)")

    def deliver(self, events):
        key = secret(self.name, "hmac")
        for e in events:
            body = json.dumps(e, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode()
            headers = {"X-Arx-Event": str(e.get("id") or "test"), "X-Arx-Schema": schema.SCHEMA}
            if key:
                headers["X-Arx-Signature"] = signature(key.encode(), body)
            post(self.url, body, headers, self.spec.get("ca"), self.spec.get("pin"), self.spec.get("proxy"))


class ChatSink(Sink):
    """Slack, Discord o Teams: una tanda de hasta 10 eventos por mensaje y «+N más»; nunca un mensaje por evento."""

    def __init__(self, spec):
        super().__init__(spec)
        self.url = secret(self.name, "url") or spec.get("url")
        if not self.url:
            raise Permanent(f"no URL for {self.name} (arx export add … --url-stdin)")
        self.render = {"slack": formats.slack, "discord": formats.discord, "teams": formats.teams}[spec["type"]]

    def deliver(self, events):
        worst = sorted(events, key=lambda e: -schema.SEV_RANK.get(e.get("sev"), 0))
        shown = sorted(worst[:10], key=lambda e: e.get("seq") or 0)
        payload = self.render(shown, extra=len(events) - len(shown))
        body = json.dumps(payload, ensure_ascii=False).encode()
        post(self.url, body, None, self.spec.get("ca"), self.spec.get("pin"), self.spec.get("proxy"))


class SmtpSink(Sink):
    def __init__(self, spec):
        super().__init__(spec)
        self.digest_s = float(spec.get("digest_s", DIGEST_S))
        self.first_seen: float | None = None

    def hold(self, events, now):
        if not events:
            self.first_seen = None
            return False
        if self.first_seen is None:
            self.first_seen = now
        if any(e.get("sev") == "crit" for e in events) or len(events) >= 50:
            return False
        return now - self.first_seen < self.digest_s

    def deliver(self, events):
        s = self.spec
        worst = sorted(events, key=lambda e: -schema.SEV_RANK.get(e.get("sev"), 0))[:50]
        shown = sorted(worst, key=lambda e: e.get("seq") or 0)
        send_mail(s["host"], s.get("port"), s.get("security", "starttls"), s["from"], s["to"],
                  formats.mail_subject(shown, len(events) - len(shown)),
                  formats.mail_body(shown, len(events) - len(shown)),
                  s.get("user"), secret(self.name, "password"), s.get("ca"))
        self.first_seen = None


def build(spec: dict) -> Sink:
    typ = spec["type"]
    if typ == "json":
        return JsonSink(spec)
    if typ in ("syslog", "cef"):
        return SyslogSink(spec)
    if typ == "webhook":
        return WebhookSink(spec)
    if typ in CHAT_TYPES:
        return ChatSink(spec)
    if typ == "smtp":
        return SmtpSink(spec)
    if typ == "prometheus":
        from arx.export.prom import PromSink
        return PromSink(spec)
    raise Permanent(f"unknown type {typ}")


def min_interval(spec: dict) -> float:
    return float(spec.get("min_interval_s", MIN_INTERVAL_S.get(spec.get("type"), 0.0)))


def monotonic() -> float:
    return time.monotonic()
