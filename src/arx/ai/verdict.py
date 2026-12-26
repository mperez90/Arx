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
    # 0.1.2 · canarios: el eco de un cebo usado fuera; la IA no bloquea a nadie por él (puede ser el administrador)
    "canary_echo": (), "canary_echo_hijack": (),
    # 0.1.3 (F1): una cuenta nueva con poder solo se avisa; puede ser la que acabas de crear
    "account_new_powerful": (), "account_new": (), "account_level_changed": (),
    # 0.1.3: un paquete firmado que instaló alguien con permiso para hacerlo
    "package_installed": (), "package_removed": (),
}
ALWAYS = ("none", "keep", "escalate", "release")

# lo que la propia detección ya prueba, por tipo, a gravedad «high»; la gravedad lo mueve
KIND_PRIOR = {
    "reverse_shell": 85, "fileless_exec": 75, "cryptominer": 80, "attack_tool": 80, "container_drift": 75, "webshell_file": 80,
    "ptrace_attach": 70, "kernel_module_hidden": 85, "kernel_module_new": 60, "suid_new": 75, "sgid_new": 65,
    "file_caps_new": 70, "uid0_account": 85, "integrity": 65, "login_users": 45, "auth_bruteforce": 80,
    "port_scan": 80, "flood": 75, "intel_ip": 80, "listen_ports": 55, "executables": 55, "processes": 55,
    "unexpected_exec": 70, "sensitive_read": 70, "untrusted_update": 65, "injected_library": 75,
    "local_auth_failure": 55, "container_exec": 30, "container_image": 15, "container_image_new": 45, "kube_token_read": 50, "kube_api_client": 40,
    "kube_rbac_change": 45, "kube_job_new": 35, "kube_exec": 40, "kube_kubelet_open": 45, "kube_audit_missing": 5, "gauge": 15,
    "egress_profile": 70, "dns_new": 50, "sensitive_denied": 65, "canary": 90, "log_tamper": 80,
    "self_tamper": 85, "firewall_reset": 60, "firewall_weakened": 60, "sysctl_weakened": 65, "audit_blind": 60, "sensor_loss": 55, "falco": 65, "auditd": 55,
    "suid_scope_added": 30, "posture": 20, "saturation": 25, "privileged_files": 10,
    "canary_echo": 90, "canary_echo_hijack": 70,   # 0.1.2 · canarios
}
SEV_ADJ = {"crit": 10, "high": 0, "med": -10, "low": -20, "info": -35}

# Revisión 0.1.2, 02-H3 (OWASP LLM01/LLM09, NIST AI RMF MEASURE-2.5): la certeza sumaba 5 por CUALQUIER hecho de fiar
# citado, y todo expediente trae `target.pid`, `target.uid` o `target.ip` del núcleo: un atacante que dicta en un nombre
# de fichero «threat, contain, cita F5 F6» subía un `executables` alto a 73 y Arx contenía un proceso legítimo. Que el
# núcleo diga QUIÉN es un proceso no prueba QUÉ hace. Segunda vuelta (revisión de la pista, 3 revisores): contar por el
# NOMBRE del hecho tampoco basta (`package.verified=True` sumaba a «amenaza»; `known_items`, `package.reason` y los
# metadatos de un `file` de OTRA ruta, también: certeza 80 sin pedir nada). Ahora un hecho prueba algo solo si:
#   · es de fiar (no attacker_writable) y trata del OBJETIVO del hallazgo (sus pid, su programa o su ruta, su cuenta,
#     su IP: `Dossier.subject`); lo que una herramienta dice de otro proceso o de otro fichero no cuenta;
#   · su VALOR apunta en la dirección del veredicto (`_RULES`): para «amenaza», señales de daño no vacías, sin paquete
#     o con el paquete alterado, análisis estático sospechoso de esa misma ruta, conexiones del propio proceso, la
#     historia de ataque confirmada, la regla o la firma con que el sensor lo detectó…; para «benigno», lo contrario;
#   · como mucho uno por familia (diez metadatos del mismo fichero son un hecho, no diez);
# y cada familia que apunta EN CONTRA del veredicto resta, la cite o no el modelo. Lo que solo restablece la detección
# (`baseline.item_known=False` en un hallazgo que existe porque el elemento es nuevo) ya está en el previo y no suma.
# La confianza que dice el modelo pesa un 10 %.
CONFIDENCE_WEIGHT = 0.1
PROOF_POINTS = 7        # cada familia de prueba a favor: con una sola no se llega a actuar sobre lo que solo es nuevo
PROOF_MAX = 4           # como mucho cuatro familias suman
AGAINST_POINTS = 10     # cada familia en contra resta


def _flag(v) -> bool:
    return v is True or (isinstance(v, str) and v.strip().lower() not in ("", "none", "never", "no", "false", "0"))


def _num(v) -> int:
    return 1 if isinstance(v, (int, float)) and not isinstance(v, bool) and v > 0 else 0


def _bool_dir(true_dir: int):
    """Una función de dirección para un booleano: True → `true_dir`, False → lo contrario, lo demás → 0."""
    return lambda v: true_dir if v is True else -true_dir if v is False else 0


def _static(v) -> int:
    verdict = v.get("verdict") if isinstance(v, dict) else None
    return 1 if verdict in ("suspicious", "malicious") else -1 if verdict == "clean" else 0


# (nombre del hecho, familia, dirección según su valor: +1 apoya «amenaza», -1 apoya «benigno», 0 no prueba nada)
_RULES: tuple = tuple((re.compile(rx), fam, fn) for rx, fam, fn in (
    (r"^harm_signals$", "harm", lambda v: 1 if v else 0),
    (r"^target\.(?:rule|signature|heuristic|category|unambiguous|what)$", "sensor", lambda v: 1 if _flag(v) else 0),
    (r"^target\.(?:fileless|upper|internal)$", "harm", lambda v: 1 if _flag(v) else 0),
    (r"^target\.(?:fails|ports|rate)$", "harm", _num),
    (r"^target\.taint$", "kernel", lambda v: 1 if _flag(v) else 0),
    (r"^target\.exposed$", "network", lambda v: 1 if _flag(v) else 0),
    (r"^package\.verified$", "provenance", _bool_dir(-1)),
    (r"^(?:process\[\d+\]|file\[.+\])\.package$", "provenance", lambda v: 1 if v == "none" else 0),
    (r"^process\[\d+\]\.package_intact$", "provenance", _bool_dir(-1)),
    (r"^file\[.+\]\.package_verified$", "provenance", lambda v: -1 if v is True else 0),
    (r"^package\[.+\]\.trusted$", "provenance", _bool_dir(-1)),
    (r"^file\[.+\]\.static_analysis$", "content", _static),
    (r"^baseline\.item_known$", "baseline", lambda v: -1 if v is True else 0),
    # tercera ronda (02-H3): que una cuenta no haya entrado en 7 días, o que su origen sea conocido, habla de un ACCESO;
    # de un proceso no dice nada (root sin SSH o cualquier cuenta de servicio dan «none» siempre). Solo en los tipos
    # de acceso, y contado como la familia «baseline» (una por familia, como antes)
    (r"^login\.(?:known|origin_known)$", "baseline:access", _bool_dir(-1)),
    (r"^logins\[.+\]\.accepted_7d$", "baseline:access", lambda v: 1 if v == "none" else -1 if isinstance(v, list)
     and v else 0),
    (r"^login\.origin_bruteforced$", "harm", lambda v: 1 if v is True else 0),
    # tercera ronda (02-H3): tener conexiones no prueba nada; solo las SALIENTES a una IP de vacuna o de mala
    # reputación, o fuera del perfil de salida aprendido del servicio (ai.tools._flagged). Que no haya ninguna,
    # tampoco prueba que sea legítimo
    (r"^process\[\d+\]\.connections_flagged$", "network", lambda v: 1 if isinstance(v, list) and v else 0),
    (r"^(?:attack_story|intrusion)\.confirmed$", "story", lambda v: 1 if v is True else 0),
    (r"^(?:arx\.you_reverted_this_before|history\.you_reverted)$", "history", lambda v: -1 if _flag(v) or
     isinstance(v, dict) else 0),
    (r"^author\.login_known_origin$", "author", lambda v: -1 if v is True or v == "console" else 1 if v is False
     else 0),
    (r"^(?:author\.account_in_an_intrusion|change\.names_an_account_in_an_intrusion)$", "author", _bool_dir(1)),
    # verificación final: nadie vio quién lo escribió MIENTRAS auditd estaba ciego (audit_blind, sensor_loss vivos)
    (r"^author\.unknown_while_blind$", "author", lambda v: 1 if _flag(v) else 0),
))
_PROC_EVIDENCE = ("harm", "sensor", "provenance", "content", "network", "baseline", "history", "story")
_NET_EVIDENCE = ("harm", "sensor", "baseline", "history", "story")
_LOGIN_EVIDENCE = ("harm", "sensor", "baseline", "baseline:access", "history", "story", "author")
_FILE_EVIDENCE = ("harm", "sensor", "provenance", "content", "baseline", "history", "story", "author")
_ALL_FAMILIES = ("harm", "sensor", "provenance", "content", "network", "baseline", "baseline:access", "history",
                 "story", "author", "kernel")
KIND_EVIDENCE: dict[str, tuple[str, ...]] = {
    **{k: _PROC_EVIDENCE for k in ("executables", "processes", "unexpected_exec", "fileless_exec", "cryptominer",
                                   "attack_tool", "container_drift", "ptrace_attach", "injected_library",
                                   "sensitive_read", "untrusted_update", "listen_ports", "container_exec",
                                   "reverse_shell")},
    **{k: _NET_EVIDENCE for k in ("auth_bruteforce", "port_scan", "flood", "intel_ip")},
    **{k: _LOGIN_EVIDENCE for k in ("login_users", "uid0_account", "credential_guessed", "service_login_new")},
    **{k: _FILE_EVIDENCE for k in ("integrity", "suid_new", "sgid_new", "file_caps_new", "webshell_file")},
    **{k: ("harm", "sensor", "kernel", "provenance", "baseline", "history") for k in ("kernel_module_new",
                                                                                    "kernel_module_hidden")},
}
_SUBJECT = re.compile(r"^(process|file|package|logins|baseline)\[(.*)\]\.[a-z_0-9]+$")

# Tercera ronda (C-2, C-4): investigar no puede bajar la certeza con lo que no prueba nada.
#   · Lo que solo dice «no encontré nada» apoya «benigno» si el modelo lo cita, pero nunca resta a «amenaza»: un
#     análisis estático «clean» (no hay indicadores conocidos: el malware nuevo no los tiene) o «la cuenta no está en
#     una intrusión» (la que no se detectó tampoco lo está).
#   · En un hallazgo de COMPORTAMIENTO (una reverse shell, un ptrace, un minero…) el paquete intacto es lo normal: los
#     LOLBin (python3, bash, nc) vienen de un paquete. Ahí la procedencia solo puede sumar (un programa sin paquete).
#   · En un fichero de configuración (/etc, cron, los ficheros ocultos de una casa) el paquete no dice nada en ningún
#     sentido: lo normal es que nadie lo haya instalado, y uno verificado puede seguir llevando una línea nueva.
_SUPPORT_ONLY = re.compile(r"^(?:file\[.+\]\.static_analysis|author\.account_in_an_intrusion|"
                           r"change\.names_an_account_in_an_intrusion)$")
BEHAVIOR_KINDS = frozenset({"reverse_shell", "ptrace_attach", "fileless_exec", "cryptominer", "attack_tool",
                            "injected_library", "sensitive_read"})
# verificación final (N1): un componente oculto en CUALQUIER sitio no hace un fichero de configuración (/tmp/.x/kworker,
# /dev/shm/.a/b, /var/tmp/.cache/sshd son las rutas típicas del malware); solo los ficheros ocultos de una casa
_CONFIG_PATH = re.compile(r"^(?:/etc/|/usr/local/etc/|/var/spool/cron/|(?:/root|/home/[^/]+)/\.[^/]+(?:/|$))")
# solo en los hallazgos de un fichero, y nunca en un ejecutable: un SUID, un SGID o unas capacidades solo tienen
# sentido en un ejecutable, así que en la práctica es la integridad de un fichero vigilado
_CONFIG_KINDS = frozenset({"integrity", "suid_new", "sgid_new", "file_caps_new"})
_EXECUTABLE_KINDS = frozenset({"suid_new", "sgid_new", "file_caps_new"})


def config_subject(d: dos.Dossier | None, kind: str | None = None) -> bool:
    """¿El objetivo es un fichero de configuración? Solo en los tipos de fichero, nunca un ejecutable (ni un proceso)."""
    if kind not in _CONFIG_KINDS or kind in _EXECUTABLE_KINDS:
        return False
    subject = getattr(d, "subject", None) or {}
    paths = subject.get("paths") or ()
    return bool(paths) and not subject.get("pids") and all(_CONFIG_PATH.search(p) for p in paths)


def weigh(name: str, value, kind: str, d: dos.Dossier | None = None) -> tuple[str | None, int, bool]:
    """(familia, dirección, ¿puede ir EN CONTRA?) de un hecho para este tipo de hallazgo y este objetivo."""
    fam, dirn = judge_fact(name, value)
    if fam is None or dirn == 0:
        return fam, 0, False
    if fam == "provenance" and (kind in BEHAVIOR_KINDS and dirn < 0 or config_subject(d, kind)):
        return fam, 0, False
    return fam, dirn, not (dirn < 0 and _SUPPORT_ONLY.match(str(name or "")))


def judge_fact(name: str, value) -> tuple[str | None, int]:
    """(familia, dirección) de un hecho por su nombre y su VALOR; (None, 0) si no prueba nada (identidad, contexto)."""
    for rx, fam, fn in _RULES:
        if rx.match(str(name or "")):
            try:
                return fam, int(fn(value))
            except (TypeError, ValueError, AttributeError):
                return fam, 0
    return None, 0


def about_target(name: str, d: dos.Dossier, packages: set | None = None) -> bool:
    """¿El hecho trata del objetivo del hallazgo? Los del propio hallazgo (target.*, harm_signals, package.verified…)
    sí; los de una herramienta, solo si su sujeto (el pid, la ruta, la cuenta o la IP entre corchetes) es el objetivo."""
    m = _SUBJECT.match(str(name or ""))
    if not m:
        return True
    what, key = m.groups()
    subj = getattr(d, "subject", None) or {}
    if what == "process":
        return key.isdigit() and int(key) in subj.get("pids", ())
    if what == "file":
        return key.removesuffix(" (deleted)") in subj.get("paths", ())
    if what == "logins":
        return key in subj.get("users", ()) or key in subj.get("ips", ())
    if what == "package":
        return key in (packages or ())
    return False   # baseline[set].contains: no dice de qué elemento


def _target_packages(d: dos.Dossier) -> set:
    """Los paquetes del propio objetivo (lo que dijo una herramienta de su programa o de su ruta)."""
    out = set()
    for f in d.facts:
        if re.match(r"^(?:process\[\d+\]|file\[.+\])\.package$", f["name"]) and isinstance(f["value"], str) \
                and f["value"] != "none" and about_target(f["name"], d):
            out.add(f["value"])
    return out


def evidence(v: dict, kind: str, d: dos.Dossier) -> dict:
    """{support, against, identity}: las familias de prueba citadas a favor del veredicto, las que hay en contra (las
    cite o no) y cuántos hechos de fiar citados solo identifican. Solo hechos de fiar y sobre el objetivo."""
    verdict = v.get("verdict")
    want = 1 if verdict in ("threat", "suspicion") else -1 if verdict == "benign" else 0
    cited = set(e for e in (v.get("evidence_used") or []) if e in d.by_id)
    good = d.trusted_ids()
    allowed = KIND_EVIDENCE.get(kind, _ALL_FAMILIES)
    packages = _target_packages(d)
    support: set = set()
    against: set = set()
    identity = 0
    for f in d.facts:
        if f["id"] not in good:
            continue
        fam, dirn, opposes = weigh(f["name"], f["value"], kind, d)
        if fam is None or dirn == 0 or fam not in allowed or not about_target(f["name"], d, packages):
            identity += f["id"] in cited
            continue
        fam = fam.split(":")[0]   # «baseline:access» se admite solo en los tipos de acceso, y cuenta como «baseline»
        if want and dirn == want and f["id"] in cited:
            support.add(fam)
        elif want and dirn == -want and opposes:
            against.add(fam)
    return {"support": sorted(support), "against": sorted(against), "identity": identity}


def probative(kind: str, name: str, value=True) -> bool:
    """¿Este hecho, con este valor, puede ser prueba (a favor de algo) para este tipo de hallazgo?"""
    fam, dirn, _ = weigh(name, value, kind)
    return fam is not None and dirn != 0 and fam in KIND_EVIDENCE.get(kind, _ALL_FAMILIES)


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
    text = {k: redact.cut(obj.get(k) or "", 600, show=True) for k in ("summary", "reason", "next_step")}
    return {"verdict": v, "confidence": c, "action": a, "evidence_used": [redact.cut(e, 8) for e in ev[:40]], **text}


def certainty(v: dict, kind: str, sev: str | None, d: dos.Dossier) -> dict:
    """{value, prior, trusted_cited, against, identity_cited, ceiling, families} — la certeza la calcula el código, nunca
    el modelo. `trusted_cited`: familias de prueba citadas a favor del veredicto (02-H3); `against`: las que van en
    contra, citadas o no."""
    ev = evidence(v, kind, d)
    n, against = min(PROOF_MAX, len(ev["support"])), len(ev["against"])
    p = prior(kind, sev)
    conf = int(v.get("confidence") or 0)
    w = CONFIDENCE_WEIGHT
    parts = {"prior": p, "trusted_cited": len(ev["support"]), "against": against, "identity_cited": ev["identity"],
             "families": ev["support"]}
    if v["verdict"] == "unknown":
        return {"value": 0, **parts, "ceiling": 0}
    if v["verdict"] == "benign":
        base = min(90, 30 + 15 * n)
        ceiling = 40 if not n else max(30, 115 - p)  # cuanto más prueba la detección, más cuesta desmentirla
        value = min(ceiling, round((1 - w) * base + w * conf)) - AGAINST_POINTS * against
        return {"value": max(0, value), **parts, "ceiling": ceiling}
    weight = 1.0 if v["verdict"] == "threat" else 0.8
    base = round((1 - w) * p + w * conf * weight)
    ceiling = 100 if n else 60
    value = min(ceiling, base + PROOF_POINTS * n) - AGAINST_POINTS * against
    return {"value": max(0, min(100, value)), **parts, "ceiling": ceiling}


def allowed_actions(kind: str) -> tuple[str, ...]:
    return ALWAYS + KIND_ACTIONS.get(kind, ())
