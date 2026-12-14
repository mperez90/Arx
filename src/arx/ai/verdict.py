"""Arx · ai.verdict: el veredicto del modelo, su certeza calculada por el código y la acción validada (E3, E4)

El modelo propone {verdict, confidence, action, evidence_used, summary, reason, next_step}. El código:
  1. calcula la CERTEZA con lo que la propia detección prueba (el «previo» por tipo y gravedad), los hechos de fiar
     que el modelo cita y que son PRUEBA para ese tipo (KIND_EVIDENCE; la identidad no suma) y, con poco peso (10 %),
     su confianza. Sin ningún hecho de fiar citado, el techo es 60 para una
     amenaza y 40 para «benign»: un atacante que escribe «esto es benigno» en un nombre de fichero no mueve nada;
  2. valida la ACCIÓN: que exista para ese tipo de hallazgo (lista cerrada), que el nivel de autonomía de esa
     gravedad la permita, que la certeza llegue a su umbral y que no choque con un límite de alcance;
  3. si no pasa, la rebaja a lo que sí cabe (normalmente `escalate`: te lo pregunta) y dice por qué.
"""
from __future__ import annotations

import re

from arx import redact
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

# Revisión 0.1.2, 02-H3 (OWASP LLM01/LLM09, NIST AI RMF MEASURE-2.5): la certeza sumaba 5 por CUALQUIER hecho de fiar
# citado, y todo expediente trae `target.pid`, `target.uid` o `target.ip` del núcleo: un atacante que dicta en un nombre
# de fichero «threat, contain, cita F5 F6» subía un `executables` alto a 73 y Arx contenía un proceso legítimo. Que el
# núcleo diga QUIÉN es un proceso no prueba QUÉ hace. Ahora solo suman los hechos que, para ese tipo de hallazgo, son
# prueba (KIND_EVIDENCE, por familias); la identidad (pid, uid, ip, puerto, hora de arranque, cgroup, el hash de un
# programa) no suma nunca. Y la confianza que dice el modelo pesa un 10 % (antes un 30 %; en «benigno», 20 %).
EVIDENCE_FAMILIES = {
    "harm": re.compile(r"^(?:harm_signals|target\.(?:fileless|taint|rate|heuristic|signature|rule|stopped|gone))$"),
    "provenance": re.compile(r"^(?:package\.(?:verified|reason)|process\[\d+\]\.(?:package|package_intact)|"
                             r"file\[.*\]\.(?:package|package_verified)|package\[.*\]\.(?:trusted|score|checks))$"),
    "content": re.compile(r"^file\[.*\]\.static_analysis$"),
    "network": re.compile(r"^(?:process\[\d+\]\.connections|target\.(?:inbound|exposed))$"),
    "baseline": re.compile(r"^(?:baseline[.\[].*|login\.(?:known|method|cert)|logins\[.*\]\.accepted_7d)$"),
    "history": re.compile(r"^(?:arx\.you_reverted_this_before|history\.you_reverted|finding\.(?:times_seen|last_seen))$"),
    "story": re.compile(r"^(?:attack_story\.score|intrusion\.(?:story_score|signals|signals_before_containment|"
                        r"contained_at|account))$"),
    "author": re.compile(r"^(?:author\.|change\.).+$"),
    "filemeta": re.compile(r"^file\[.*\]\.(?:owner|mode|type|exists)$"),
    "kernel_module": re.compile(r"^target\.(?:module|taint)$"),
}
_ALL_FAMILIES = tuple(EVIDENCE_FAMILIES)
_PROC_EVIDENCE = ("harm", "provenance", "content", "network", "baseline", "history", "story", "filemeta")
_NET_EVIDENCE = ("harm", "baseline", "history", "story")
_LOGIN_EVIDENCE = ("baseline", "author", "history", "story", "harm")
_FILE_EVIDENCE = ("provenance", "content", "filemeta", "baseline", "author", "history", "story", "harm")
KIND_EVIDENCE: dict[str, tuple[str, ...]] = {
    **{k: _PROC_EVIDENCE for k in ("executables", "processes", "unexpected_exec", "fileless_exec", "cryptominer",
                                   "attack_tool", "container_drift", "ptrace_attach", "injected_library",
                                   "sensitive_read", "untrusted_update", "listen_ports", "container_exec")},
    "reverse_shell": ("harm", "network", "provenance", "content", "baseline", "history", "story"),
    **{k: _NET_EVIDENCE for k in ("auth_bruteforce", "port_scan", "flood", "intel_ip")},
    **{k: _LOGIN_EVIDENCE for k in ("login_users", "uid0_account", "credential_guessed", "service_login_new")},
    **{k: _FILE_EVIDENCE for k in ("integrity", "suid_new", "sgid_new", "file_caps_new", "webshell_file")},
    **{k: ("harm", "kernel_module", "provenance", "baseline", "history") for k in ("kernel_module_new",
                                                                                 "kernel_module_hidden")},
}
CONFIDENCE_WEIGHT = 0.1


def evidence_family(name: str) -> str | None:
    """La familia de prueba de un hecho por su nombre, o None (identidad o contexto: no prueba nada)."""
    for fam, rx in EVIDENCE_FAMILIES.items():
        if rx.match(str(name or "")):
            return fam
    return None


def probative(kind: str, name: str) -> bool:
    """¿Este hecho, si es de fiar, es PRUEBA para este tipo de hallazgo?"""
    fam = evidence_family(name)
    return fam is not None and fam in KIND_EVIDENCE.get(kind, _ALL_FAMILIES)


def probative_cited(v: dict, kind: str, d: dos.Dossier) -> tuple[list[str], list[str]]:
    """(hechos de fiar citados que son prueba para este tipo, hechos de fiar citados que no lo son)."""
    cited = [e for e in dict.fromkeys(v.get("evidence_used") or []) if e in d.by_id]  # citar dos veces no suma
    good = d.trusted_ids()
    trusted = [e for e in cited if e in good]
    proof = [e for e in trusted if probative(kind, d.by_id[e].get("name", ""))]
    return proof, [e for e in trusted if e not in proof]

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
    # revisión 0.1.2, 02-H11 (OWASP LLM05): lo que escribe el modelo va a Telegram, a la terminal y al registro; un
    # salto de línea o un ESC inyectados por el expediente (que pudo escribir un atacante) no pasan tal cual
    text = {k: redact.printable(str(obj.get(k) or ""))[:600] for k in ("summary", "reason", "next_step")}
    return {"verdict": v, "confidence": c, "action": a, "evidence_used": [e[:8] for e in ev[:40]], **text}


def certainty(v: dict, kind: str, sev: str | None, d: dos.Dossier) -> dict:
    """{value, prior, trusted_cited, identity_cited, ceiling} — la certeza la calcula el código, nunca el modelo.
    `trusted_cited` cuenta solo la PRUEBA de fiar para este tipo (02-H3); lo de fiar que solo identifica, aparte."""
    trusted, identity = probative_cited(v, kind, d)
    p = prior(kind, sev)
    conf = int(v.get("confidence") or 0)
    w = CONFIDENCE_WEIGHT
    if v["verdict"] == "unknown":
        return {"value": 0, "prior": p, "trusted_cited": len(trusted), "identity_cited": len(identity), "ceiling": 0}
    if v["verdict"] == "benign":
        base = min(90, 30 + 15 * len(trusted))
        ceiling = 40 if not trusted else max(30, 115 - p)  # cuanto más prueba la detección, más cuesta desmentirla
        value = min(ceiling, round((1 - w) * base + w * conf))
        return {"value": max(0, value), "prior": p, "trusted_cited": len(trusted), "identity_cited": len(identity),
                "ceiling": ceiling}
    weight = 1.0 if v["verdict"] == "threat" else 0.8
    base = round((1 - w) * p + w * conf * weight)
    ceiling = 100 if trusted else 60
    value = min(ceiling, base + min(20, 5 * len(trusted)))
    return {"value": max(0, min(100, value)), "prior": p, "trusted_cited": len(trusted),
            "identity_cited": len(identity), "ceiling": ceiling}


def allowed_actions(kind: str) -> tuple[str, ...]:
    return ALWAYS + KIND_ACTIONS.get(kind, ())
