"""Arx · export.schema — una línea del registro de incidentes → un evento `arx.event/1`, estable y versionado.

Lo que sale del host es un contrato: los SIEM, las reglas de Wazuh y los paneles se escriben contra estos nombres. Se
añaden campos sin cambiar la versión; quitar o cambiar el sentido de uno la sube (`arx.event/2`).

Todo texto del evento es hostil hasta que se demuestra lo contrario: rutas, nombres de proceso, usuarios y detalles los
puede escribir un atacante. Aquí se redacta (secretos) y se deja imprimible (sin controles); cada formato de salida
escapa luego lo suyo (CEF, syslog, Markdown de Slack/Discord, cabeceras de correo).
"""
from __future__ import annotations

import socket

from arx import __version__, redact
from arx.modules import attack, logchain

SCHEMA = "arx.event/1"
SEV_ORDER = ("info", "low", "med", "high", "crit")
SEV_RANK = {s: i for i, s in enumerate(SEV_ORDER)}
SEV_NUM = {"info": 1, "low": 3, "med": 5, "high": 8, "crit": 10}   # 0-10, como CEF y la mayoría de los SIEM
MAX_TEXT = 1024          # detalle y porqué: lo largo se queda en `arx explain`
MAX_TARGET_KEYS = 24
MAX_TARGET_TEXT = 512

# Lo que viaja del objetivo: identidades y lugares, no contenidos. Lo demás (diffs, extractos) se queda en el host.
TARGET_KEYS = ("user", "uid", "ip", "src", "dest", "domain", "port", "proto", "exposed", "path", "file", "exe",
               "pid", "ppid", "parent", "unit", "service", "container", "image", "runtime", "module", "comm",
               "session", "auid", "origin", "account", "method", "sensor", "group")


def clean(value, limit: int = MAX_TEXT):
    """Texto seguro de sacar: sin secretos, sin controles y acotado. Lo que no es texto se deja como está."""
    if isinstance(value, str):
        text = redact.printable(redact.scrub_free(value))
        return text if len(text) <= limit else redact.cut(text, limit, free=True) + "…"
    return value


def _target(tgt) -> dict:
    if not isinstance(tgt, dict):
        return {}
    out = {}
    for k in TARGET_KEYS:
        v = tgt.get(k)
        if v is None or isinstance(v, (dict, list)):
            continue
        out[k] = clean(v, MAX_TARGET_TEXT) if isinstance(v, str) else v
        if len(out) >= MAX_TARGET_KEYS:
            break
    return out


def sev_of(obj: dict) -> str:
    sev = obj.get("sev")
    return sev if sev in SEV_RANK else "info"


def passes(event: dict, min_sev: str | None) -> bool:
    return SEV_RANK.get(event.get("sev"), 0) >= SEV_RANK.get(min_sev or "info", 0)


_host = [None]


def hostname() -> str:
    if _host[0] is None:
        try:
            from arx.modules import netguard   # revisión L4 ronda 3: getfqdn, con plazo
            _host[0] = netguard.fqdn() or socket.gethostname()
        except OSError:
            _host[0] = socket.gethostname()
    return _host[0]


def event_of(obj: dict, evidence: bool = False, chain_id: str | None = None) -> dict | None:
    """El evento de una línea del registro. None si no es un incidente (un dict sin tipo). `chain_id`: el id de la
    cadena a la que pertenece la línea (solo la primera de cada cadena lo lleva escrito; quien lee lo sigue)."""
    if not isinstance(obj, dict) or not isinstance(obj.get("kind"), str):
        return None
    chain = obj.get(logchain.FIELD) if isinstance(obj.get(logchain.FIELD), dict) else {}
    chain_id = chain.get("id") or chain_id or logchain.head().get("id")
    chain = {**chain, "id": chain_id}
    record = obj["kind"]
    kind = obj.get("finding_kind") if record == "incident" and obj.get("finding_kind") else record
    sev = sev_of(obj)
    tgt = obj.get("target") if isinstance(obj.get("target"), dict) else {}
    ev = {
        "schema": SCHEMA,
        "id": f"{chain.get('id')}:{chain['seq']}" if isinstance(chain.get("seq"), int) else None,
        "seq": chain.get("seq") if isinstance(chain.get("seq"), int) else None,
        "at": obj.get("at"),
        "host": hostname(),
        "agent": {"name": "arx", "version": __version__},
        "event": clean(record, 64),
        "kind": clean(kind, 64),
        "sev": sev,
        "severity": SEV_NUM[sev],
        "detail": clean(obj.get("detail")),
        "why": clean(obj.get("why")),
        "fp": clean(obj.get("fp"), 64),
        "target": _target(tgt),
        "mitre": attack.techniques(kind, tgt),
    }
    if record == "incident":
        ev["action"] = {k: clean(v) for k, v in (
            ("tier", obj.get("tier")), ("remediation", obj.get("remediation")), ("status", obj.get("status")),
            ("reversible", obj.get("reversible")), ("pending_id", obj.get("pending_id"))) if v is not None}
        if obj.get("revert"):
            ev["action"]["applied"] = True      # Arx actuó (bloqueó, contuvo); sin esto, solo avisó o espera
        ev["new"] = bool(obj.get("new"))
        if obj.get("reappeared"):
            ev["reappeared"] = clean(obj.get("reappeared"), 64)
    else:
        extra = {k: clean(obj[k]) for k in ("by", "result", "reverted", "reason", "remediation")
                 if isinstance(obj.get(k), (str, int, float, bool))}
        if extra:
            ev["action"] = extra
    model = obj.get("model")
    if isinstance(model, dict) and (model.get("verdict") or model.get("certainty") is not None):
        ev["ai"] = {k: clean(model.get(k), 64) for k in ("verdict", "certainty", "provider") if model.get(k) is not None}
    if evidence and isinstance(obj.get("evidence"), dict):
        # sin el diff: el contenido de un fichero (una clave en un .env cambiado) no sale del host; queda en `arx explain`
        ev["evidence"] = {k: clean(v) if isinstance(v, str) else v for k, v in obj["evidence"].items()
                          if k not in ("diff", "changes") and isinstance(v, (str, int, float, bool))}
    if chain.get("id"):
        ev["chain"] = clean(chain.get("id"), 64)
    return {k: v for k, v in ev.items() if v not in (None, {}, [])} | {"schema": SCHEMA, "sev": sev}


def test_event() -> dict:
    """Lo que manda `arx export test`: con su propio tipo, para que nadie lo confunda con un incidente."""
    from datetime import datetime, timezone
    return {"schema": SCHEMA, "id": None, "at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "host": hostname(), "agent": {"name": "arx", "version": __version__}, "event": "export_test",
            "kind": "export_test", "sev": "info", "severity": SEV_NUM["info"],
            "detail": "Arx export test: if you can read this, the destination works.", "mitre": []}
