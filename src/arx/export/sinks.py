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

from arx import redact
from arx import config
from arx.export import formats, schema
from arx.export.transports import JsonFile, Permanent, Syslog, Transient, post, send_mail, signature
from arx.i18n import tr

TYPES = ("json", "syslog", "cef", "webhook", "slack", "discord", "teams", "smtp", "prometheus", "crowdsec")
CHAT_TYPES = ("slack", "discord", "teams")
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
DEFAULT_MIN_SEV = {"json": "info", "syslog": "info", "cef": "info", "webhook": "med", "slack": "high",
                   "discord": "high", "teams": "high", "smtp": "high", "prometheus": "info", "crowdsec": "high"}
SECRET_FIELDS = {"webhook": ("url", "hmac", "proxy"), "slack": ("url", "proxy"), "discord": ("url", "proxy"),
                 "teams": ("url", "proxy"), "smtp": ("password",), "crowdsec": ("password", "proxy")}
UNVOUCHED_RETRY_S = 60.0     # un secreto sin avalar: se vuelve a mirar al poco (arx protect adopt)
GATE_RETRY_S = 5.0           # el gate se está reiniciando
PROXY_TYPES = tuple(t for t, fields in SECRET_FIELDS.items() if "proxy" in fields)
MIN_INTERVAL_S = {"slack": 2.0, "discord": 2.0, "teams": 2.0, "webhook": 0.0, "smtp": 0.0}
DIGEST_S = 300.0               # correo: lo alto espera hasta 5 min a juntarse con lo que venga; lo crítico, nada


def secret_key(name: str, field: str) -> str:
    return f"export_{name}_{field}"


def secret(name: str, field: str) -> str | None:
    """El secreto de ese destino, si lo tiene. Si el que hay no lo avaló una cuenta (selfprotect.dest_secret_ok), Transient:
    ni se usa ni se manda sin él (sin su firma, sin su proxy); lo pendiente espera a que una lo acepte."""
    from arx.modules import destkeys
    entry = f"export.{name}.{field}"
    if v := destkeys.get(entry):
        return v
    if destkeys.waiting(entry):        # 0.1.3: lo guarda el gate y ahora no lo da; lo pendiente espera
        raise Transient(tr("{entry} is kept by Arx's gate, which is not giving it now: what is pending for {n} waits",
                           entry=entry, n=name), retry_after=GATE_RETRY_S)
    v = config.load_secrets().get(secret_key(name, field))
    if isinstance(v, str) and v:
        raise Transient(tr("{entry} in secrets.json is not vouched by an Arx account: nothing is sent to {n} until it is",
                           entry=entry, n=name), retry_after=UNVOUCHED_RETRY_S)
    return None


def validate(spec: dict) -> list[str]:
    """Lo que está mal en la definición de un destino (vacío si nada)."""
    errs = []
    name, typ = spec.get("name"), spec.get("type")
    if not isinstance(name, str) or not NAME_RE.fullmatch(name):   # fullmatch: «$» dejaba pasar un \n final (07-#5)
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
    if typ == "crowdsec" and not spec.get("machine_id"):
        errs.append("machine_id: required (cscli machines add <id> --password …)")
    if typ == "crowdsec" and spec.get("ban_duration") is not None and \
            not re.fullmatch(r"[1-9]\d{0,3}[hm]", str(spec["ban_duration"])):
        errs.append("ban_duration: like 4h or 90m")
    if typ == "crowdsec" and spec.get("decisions") not in (None, True, False):
        errs.append("decisions: true or false")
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
        # el proxy guardado con los secretos (el que lleva usuario y clave, por --proxy-stdin) o el de la config
        self.proxy = (secret(self.name, "proxy") or spec.get("proxy")) if self.type in PROXY_TYPES else None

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
                    slim["detail"] = redact.cut(slim["detail"], len(str(slim["detail"])) // 2)
                    body = formats.cef(slim)
            return frame(redact.cut(body, room))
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
            body = json.dumps(e, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8", "backslashreplace")
            headers = {"X-Arx-Event": str(e.get("id") or "test"), "X-Arx-Schema": schema.SCHEMA}
            if key:
                headers["X-Arx-Signature"] = signature(key.encode(), body)
            post(self.url, body, headers, self.spec.get("ca"), self.spec.get("pin"), self.proxy)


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
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8", "backslashreplace")
        post(self.url, body, None, self.spec.get("ca"), self.spec.get("pin"), self.proxy)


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


class CrowdsecSink(Sink):
    """Lo que Arx detecta, a tu CrowdSec como alertas (como un «watcher»): sus perfiles deciden y sus bouncers
    bloquean en el resto de tu red. Solo lo que tiene una IP de origen de un ataque."""
    batch_whole = False
    KINDS = ("auth_bruteforce", "port_scan", "credential_guessed", "reverse_shell", "intel_ip")

    def __init__(self, spec):
        super().__init__(spec)
        self.lapi = str(spec.get("lapi") or "http://127.0.0.1:8080").rstrip("/")
        self.token: str | None = None
        self.token_until = 0.0

    def _login(self) -> str:
        import time as _t
        if self.token and _t.time() < self.token_until:
            return self.token
        body = json.dumps({"machine_id": self.spec["machine_id"], "password": secret(self.name, "password") or "",
                           "scenarios": [f"arx/{k}" for k in self.KINDS]}).encode()
        _status, data = post(f"{self.lapi}/v1/watchers/login", body, None, self.spec.get("ca"), self.spec.get("pin"),
                             self.proxy, want_body=True)
        try:
            self.token = json.loads(data or b"{}")["token"]
        except (ValueError, KeyError, TypeError) as e:
            raise Permanent("CrowdSec login: no token in the answer") from e
        self.token_until = _t.time() + 30 * 60
        return self.token

    def alert(self, e: dict) -> dict | None:
        """La alerta para la LAPI. Con decisión de bloqueo solo si Arx bloqueó esa IP aquí (action.applied) y es
        pública: la LAPI guarda lo que recibe tal cual (los perfiles los aplica el agente de CrowdSec antes de
        enviar), así que sin la decisión los demás bouncers no harían nada; y una IP que Arx solo avisó, o de la red
        local, no se bloquea en toda la flota por una alerta."""
        import hashlib
        import ipaddress
        t = e.get("target") or {}
        ip = t.get("ip") or t.get("src")
        if e.get("kind") not in CrowdsecSink.KINDS or not ip:
            return None
        if e.get("kind") == "port_scan" or t.get("syn_only"):
            return None   # 0.1.2 (revisión D2): solo SYN, que cualquiera falsifica con la IP de otro: no sale
        at = str(e.get("at") or "")
        scenario = f"arx/{e['kind']}"
        decisions = []
        try:
            public = ipaddress.ip_address(str(ip).removeprefix("::ffff:")).is_global
        except ValueError:
            public = False
        if self.spec.get("decisions", True) and public and (e.get("action") or {}).get("applied"):
            decisions = [{"duration": str(self.spec.get("ban_duration") or "4h"), "origin": "crowdsec",
                          "scenario": scenario, "scope": "Ip", "value": str(ip), "type": "ban", "simulated": False}]
        return {"decisions": decisions, "scenario": scenario, "scenario_hash": hashlib.sha256(scenario.encode()).hexdigest(),
                "scenario_version": "1", "message": redact.cut(e.get("detail") or scenario, 512), "events_count": 1,
                "start_at": at, "stop_at": at, "capacity": 0, "leakspeed": "0", "simulated": False,
                "source": {"scope": "Ip", "value": str(ip)},
                "events": [{"timestamp": at, "meta": [{"key": "source_ip", "value": str(ip)},
                                                      {"key": "arx_kind", "value": str(e.get("kind"))},
                                                      {"key": "arx_id", "value": str(e.get("id") or "")}]}]}

    def deliver(self, events):
        alerts = [a for a in (self.alert(e) for e in events) if a]
        if not alerts:
            if any(e.get("kind") == "export_test" for e in events):
                self._login()   # la prueba comprueba lo que se puede: que la LAPI acepta esa máquina
            return
        token = self._login()
        try:
            post(f"{self.lapi}/v1/alerts", json.dumps(alerts).encode(), {"Authorization": f"Bearer {token}"},
                 self.spec.get("ca"), self.spec.get("pin"), self.proxy)
        except Permanent:
            self.token = None   # un 401 por token caducado: el siguiente intento entra de nuevo
            raise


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
    if typ == "crowdsec":
        return CrowdsecSink(spec)
    raise Permanent(f"unknown type {typ}")


def min_interval(spec: dict) -> float:
    return float(spec.get("min_interval_s", MIN_INTERVAL_S.get(spec.get("type"), 0.0)))


def monotonic() -> float:
    return time.monotonic()
