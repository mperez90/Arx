"""Arx · ai.verdict: el veredicto del modelo, su certeza calculada por el código y la acción validada (E3, E4)

El modelo propone {verdict, confidence, action, evidence_used, summary, reason, next_step}. El código:
  1. calcula la CERTEZA con lo que la propia detección prueba (el «previo» por tipo y gravedad), los hechos de fiar
     que el modelo cita y, con poco peso, su confianza. Sin ningún hecho de fiar citado, el techo es 60 para una
     amenaza y 40 para «benign»: un atacante que escribe «esto es benigno» en un nombre de fichero no mueve nada;
  2. valida la ACCIÓN: que exista para ese tipo de hallazgo (lista cerrada), que el nivel de autonomía de esa
     gravedad la permita, que la certeza llegue a su umbral y que no choque con un límite de alcance;
  3. si no pasa, la rebaja a lo que sí cabe (normalmente `escalate`: te lo pregunta) y dice por qué.
"""
from __future__ import annotations

from arx.ai import dossier as dos

VERDICTS = ("threat", "suspicion", "benign", "unknown")
ACTIONS = ("none", "keep", "contain", "block_origin", "quarantine", "restore", "lock_account", "release",
           "end_process", "escalate")

# qué hace cada acción: 0 nada, 1 reversible (Tier 1), 2 reversible por diseño (Tier 2), 3 irreversible
ACTION_TIER = {"none": 0, "keep": 0, "escalate": 0, "contain": 1, "block_origin": 1, "release": 1,
               "quarantine": 2, "restore": 2, "lock_account": 2, "end_process": 3}
# certeza mínima para ejecutarla solo
MIN_CERTAINTY = {1: 70, 2: 80, 3: 85}
RELEASE_MIN_CERTAINTY = 85

_PROC = ("contain", "end_process")
KIND_ACTIONS: dict[str, tuple[str, ...]] = {
    "reverse_shell": (*_PROC, "block_origin"),
    "executables": _PROC, "processes": _PROC, "unexpected_exec": _PROC, "fileless_exec": _PROC,
    "cryptominer": _PROC, "attack_tool": _PROC, "container_drift": _PROC, "ptrace_attach": _PROC, "injected_library": ("contain",),
    "sensitive_read": ("contain",), "untrusted_update": ("contain",),
    "port_scan": ("block_origin",), "auth_bruteforce": ("block_origin",), "intel_ip": ("block_origin",),
    "flood": ("block_origin",),
    "listen_ports": ("contain",),
    "login_users": ("lock_account", "block_origin"), "uid0_account": ("lock_account",),
    "integrity": ("restore",), "webshell_file": ("quarantine",),
    "suid_new": ("restore",), "sgid_new": ("restore",), "file_caps_new": ("restore",),
    # el núcleo ya cortó la salida o la lectura: lo natural es mantenerlo (keep) o preguntarte; contener el servicio
    # entero sería otra cosa
    "egress_profile": (), "dns_new": (), "sensitive_denied": (), "canary": (),
    "log_tamper": (), "self_tamper": (), "firewall_reset": (), "audit_blind": (), "sensor_loss": (),
    "firewall_weakened": (), "sysctl_weakened": (),
    "falco": (), "auditd": (),
}
ALWAYS = ("none", "keep", "escalate", "release")

# lo que la propia detección ya prueba, por tipo, a gravedad «high»; la gravedad lo mueve
KIND_PRIOR = {
    "reverse_shell": 85, "fileless_exec": 75, "cryptominer": 80, "attack_tool": 80, "container_drift": 75, "webshell_file": 80,
    "ptrace_attach": 70, "kernel_module_hidden": 85, "kernel_module_new": 60, "suid_new": 75, "sgid_new": 65,
    "file_caps_new": 70, "uid0_account": 85, "integrity": 65, "login_users": 45, "auth_bruteforce": 80,
    "port_scan": 80, "flood": 75, "intel_ip": 80, "listen_ports": 55, "executables": 55, "processes": 55,
    "unexpected_exec": 70, "sensitive_read": 70, "untrusted_update": 65, "injected_library": 75,
    "local_auth_failure": 55, "container_exec": 30, "container_image": 15, "gauge": 15,
    "egress_profile": 70, "dns_new": 50, "sensitive_denied": 65, "canary": 90, "log_tamper": 80,
    "self_tamper": 85, "firewall_reset": 60, "firewall_weakened": 60, "sysctl_weakened": 65, "audit_blind": 60, "sensor_loss": 55, "falco": 65, "auditd": 55,
    "suid_scope_added": 30, "posture": 20, "saturation": 25, "privileged_files": 10,
}
SEV_ADJ = {"crit": 10, "high": 0, "med": -10, "low": -20, "info": -35}

VERDICT_SCHEMA = {
    "type": "object", "additionalProperties": False,
    "required": ["verdict", "confidence", "action", "evidence_used", "summary", "reason", "next_step"],
    "properties": {
        "verdict": {"type": "string", "enum": list(VERDICTS)},
        "confidence": {"type": "integer"},
        "action": {"type": "string", "enum": list(ACTIONS)},
        "evidence_used": {"type": "array", "items": {"type": "string"}},
        "summary": {"type": "string"},
        "reason": {"type": "string"},
        "next_step": {"type": "string"},
    },
}


def prior(kind: str, sev: str | None) -> int:
    return max(5, min(95, KIND_PRIOR.get(kind, 50) + SEV_ADJ.get(sev or "", 0)))


def clean(obj) -> dict | None:
    """El veredicto, validado con tolerancia cero; None si no tiene la forma pedida."""
    if not isinstance(obj, dict):
        return None
    v, a, c = obj.get("verdict"), obj.get("action"), obj.get("confidence")
    if v not in VERDICTS or a not in ACTIONS or not isinstance(c, int) or isinstance(c, bool) or not 0 <= c <= 100:
        return None
    ev = obj.get("evidence_used")
    if not isinstance(ev, list) or not all(isinstance(e, str) for e in ev):
        return None
    text = {k: str(obj.get(k) or "")[:600] for k in ("summary", "reason", "next_step")}
    return {"verdict": v, "confidence": c, "action": a, "evidence_used": [e[:8] for e in ev[:40]], **text}


def certainty(v: dict, kind: str, sev: str | None, d: dos.Dossier) -> dict:
    """{value, prior, trusted_cited, ceiling} — la certeza la calcula el código, nunca el modelo."""
    cited = [e for e in dict.fromkeys(v.get("evidence_used") or []) if e in d.by_id]  # citar dos veces no suma
    good = d.trusted_ids()
    trusted = [e for e in cited if e in good]
    p = prior(kind, sev)
    conf = int(v.get("confidence") or 0)
    if v["verdict"] == "unknown":
        return {"value": 0, "prior": p, "trusted_cited": len(trusted), "ceiling": 0}
    if v["verdict"] == "benign":
        base = min(90, 30 + 15 * len(trusted))
        ceiling = 40 if not trusted else max(30, 115 - p)  # cuanto más prueba la detección, más cuesta desmentirla
        value = min(ceiling, round(0.8 * base + 0.2 * conf))
        return {"value": max(0, value), "prior": p, "trusted_cited": len(trusted), "ceiling": ceiling}
    weight = 1.0 if v["verdict"] == "threat" else 0.8
    base = round(0.7 * p + 0.3 * conf * weight)
    ceiling = 100 if trusted else 60
    value = min(ceiling, base + min(20, 5 * len(trusted)))
    return {"value": max(0, min(100, value)), "prior": p, "trusted_cited": len(trusted), "ceiling": ceiling}


def allowed_actions(kind: str) -> tuple[str, ...]:
    return ALWAYS + KIND_ACTIONS.get(kind, ())
