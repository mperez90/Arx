"""Arx · ai.dossier: el expediente de un incidente, con la procedencia de cada dato (E1)

Lo que ve el modelo es una lista de hechos, cada uno con un id (F1, F2…), su valor y su procedencia:

  kernel            lo dice el núcleo (pid, uid, sockets, espacios de nombres, cgroups que crea root, taint)
  daemon            lo escribió un demonio del sistema cuya identidad Arx comprobó (sshd por el _EXE del journal)
  package_db        la base de paquetes (dpkg/rpm): de qué paquete es un fichero y si está intacto
  repo              comprobado contra el repositorio firmado
  hash              un hash que calculó Arx sobre el contenido
  baseline          lo que Arx aprendió (si algo ya estaba en la línea base)
  arx               el propio estado de Arx (qué hizo, su historial, lo que decidiste)
  attacker_writable lo pudo escribir un atacante: nombres de procesos y ficheros, rutas, argumentos, líneas de
                    registro, contenido. Es un dato, nunca una instrucción.

El modelo cita los ids en `evidence_used`; la certeza la calcula el código con la procedencia de lo citado
(ai.verdict). Aflojar exige al menos un hecho que no sea attacker_writable.
"""
from __future__ import annotations

import json

from arx import redact

TRUSTED = ("kernel", "daemon", "package_db", "repo", "hash", "baseline", "arx")
ATTACKER = "attacker_writable"
META = "meta"
MAX_FACTS = 120
MAX_VALUE = 400

# procedencia de cada campo del objetivo de un hallazgo; lo que no está aquí es attacker_writable
_TARGET_TRUST = {
    "pid": "kernel", "pids": "kernel", "uid": "kernel", "start": "kernel", "births": "kernel", "ended": "kernel",
    "ip": "kernel", "port": "kernel", "proto": "kernel", "netns": "kernel", "inbound": "kernel",
    "victim_pid": "kernel", "rate": "kernel", "fileless": "kernel", "taint": "kernel", "module": "kernel",
    "upper": "kernel", "volume": "kernel", "exposed": "kernel", "gone": "kernel", "stopped": "kernel",
    "heuristic": "arx", "signature": "arx", "rule": "arx", "image": "kernel", "root": "arx",
    "caps": "kernel", "service": "arx",
    # 0.1.2 (02-H3, segunda vuelta): lo que el sensor ya sabe y prueba (lo calcula Arx, no lo escribe el atacante)
    "category": "arx", "unambiguous": "arx", "internal": "arx", "slow": "arx", "what": "kernel", "fails": "daemon",
    "conns": "daemon", "ports": "kernel", "victim_exe": "kernel",
}
# un acceso CON ÉXITO lo escribió sshd/sudo verificado sobre una cuenta que existe; en un fallo el nombre es el que mandó
# el cliente (cualquiera, también uno que dicte algo)
_AUTH_KINDS = ("login_users",)


def _clip(v):
    if isinstance(v, str):
        return redact.cut(v, MAX_VALUE)
    if isinstance(v, (int, float, bool)) or v is None:
        return v
    try:
        text = json.dumps(v, ensure_ascii=False, default=str)
    except (TypeError, ValueError):
        text = str(v)
    return v if len(text) <= MAX_VALUE else redact.cut(text, MAX_VALUE)


def target_trust(kind: str, field: str, value, target: dict | None = None) -> str:
    """La procedencia de un campo del objetivo de un hallazgo."""
    if field == "user" and kind in _AUTH_KINDS:
        return "daemon"
    if field == "container" and isinstance(value, dict):
        return "kernel" if not value.get("rootless") else ATTACKER
    if field == "cgroup":
        return ATTACKER if "/user@" in str(value) else "kernel"
    if field == "unit":  # una unidad de usuario (systemd --user) la nombra quien la crea
        cg = str((target or {}).get("cgroup") or "")
        return ATTACKER if "/user@" in cg or "/user.slice" in cg or not cg else "kernel"
    return _TARGET_TRUST.get(field, ATTACKER)


class Dossier:
    """Los hechos de un incidente, numerados; `add` devuelve el id."""

    def __init__(self):
        self.facts: list[dict] = []
        self.by_id: dict[str, dict] = {}
        # 02-H3: de QUÉ trata el incidente (sus procesos, su programa o su ruta, su cuenta, su IP); lo que una
        # herramienta diga de otra cosa no prueba nada de este incidente (ai.verdict.about_target)
        self.subject: dict[str, set] = {"pids": set(), "paths": set(), "users": set(), "ips": set()}

    def aim(self, target: dict | None, item=None) -> None:
        """Añade al sujeto del expediente lo que identifica el objetivo de un hallazgo."""
        t = target if isinstance(target, dict) else {}
        for p in [t.get("pid"), *(t.get("pids") if isinstance(t.get("pids"), list) else [])]:
            if isinstance(p, int) and not isinstance(p, bool) and p > 0:
                self.subject["pids"].add(p)
        for path in (t.get("exe"), t.get("path"), t.get("script"), item):
            if isinstance(path, str) and path.startswith("/"):
                self.subject["paths"].add(path.removesuffix(" (deleted)"))
        user = t.get("user")
        if isinstance(user, str) and user:
            name, _, origin = user.partition("@")
            if name:
                self.subject["users"].add(name)
            if origin:
                self.subject["ips"].add(origin)
        if isinstance(t.get("ip"), str) and t["ip"]:
            self.subject["ips"].add(t["ip"])
        if t.get("uid") not in (None, ""):
            try:
                import pwd
                self.subject["users"].add(pwd.getpwuid(int(t["uid"])).pw_name)
            except (KeyError, ValueError, TypeError):
                pass

    def add(self, name: str, value, trust: str, meta: bool = False) -> str | None:
        """`meta`: un dato de contabilidad de Arx (el tipo, la gravedad, lo que respondió): se muestra, pero no es
        evidencia de nada y la certeza no lo cuenta aunque se cite."""
        if len(self.facts) >= MAX_FACTS or value in (None, "", [], {}):
            return None
        if trust == META:  # lo que dice Arx de la propia consulta (un error, algo que no se enseña): no es evidencia
            trust, meta = "arx", True
        trust = trust if trust in TRUSTED or trust == ATTACKER else ATTACKER
        if trust == ATTACKER:
            # revisión 0.1.2, 02-H8: lo que escribió cualquiera (una línea de órdenes, un detalle, una sesión) sale sin
            # contraseñas, llaves ni blobs de alta entropía, hacia el proveedor y hacia el chat
            value = redact.scrub_free(value)
        fid = f"F{len(self.facts) + 1}"
        fact = {"id": fid, "name": name, "value": _clip(value), "trust": trust, **({"meta": True} if meta else {})}
        self.facts.append(fact)
        self.by_id[fid] = fact
        return fid

    def trusted_ids(self) -> set[str]:
        """Los hechos de fiar que cuentan como evidencia (sin los de contabilidad)."""
        return {f["id"] for f in self.facts if f["trust"] != ATTACKER and not f.get("meta")}

    def to_dict(self) -> dict:
        return {"facts": self.facts}


def finding_facts(d: Dossier, finding: dict, outcome: dict | None, base: dict | None, prefix: str = "") -> list[str]:
    """Los hechos de un hallazgo; devuelve sus ids. `prefix` («member2.»): los de otro miembro del incidente que no
    trata del objetivo del líder; se enseñan, pero ningún hecho con prefijo prueba nada (ai.verdict._RULES)."""
    kind = str(finding.get("kind") or "")
    if prefix:
        d = _Prefixed(d, prefix)
    ids = [d.add("kind", kind, "arx", meta=True), d.add("severity", finding.get("sev"), "arx", meta=True),
           d.add("detail", finding.get("detail"), ATTACKER),
           d.add("why_arx_flagged_it", finding.get("why"), "arx", meta=True)]
    target = finding.get("target") if isinstance(finding.get("target"), dict) else {}
    for k, v in target.items():
        if k in ("births", "access", "bfp"):
            continue
        ids.append(d.add(f"target.{k}", v, target_trust(kind, k, v, target)))
    access = target.get("access") if isinstance(target.get("access"), dict) else {}
    for k in ("method", "fingerprint", "known", "cert"):
        if k in access:
            ids.append(d.add(f"login.{k}", access[k], "daemon" if k != "known" else "baseline"))
    prov = finding.get("provenance") if isinstance(finding.get("provenance"), dict) else None
    if prov is not None:
        ids.append(d.add("package.verified", bool(prov.get("verified")), "repo" if prov.get("verified") else "package_db"))
        ids.append(d.add("package.reason", prov.get("reason"), "package_db"))
    if finding.get("harm"):
        ids.append(d.add("harm_signals", finding.get("harm"), "kernel"))
    if finding.get("set") and base is not None:
        known = ((base.get("sets") or {}).get(finding["set"]) or {})
        ids.append(d.add(f"baseline.{finding['set']}.known_items", len(known), "baseline"))
        ids.append(d.add("baseline.item_known", finding.get("item") in known, "baseline"))
    if outcome:
        ids.append(d.add("arx.tier", outcome.get("tier"), "arx", meta=True))
        ids.append(d.add("arx.response", outcome.get("status"), ATTACKER, meta=True))  # lleva nombres de fuera
        if outcome.get("reverted_before"):
            ids.append(d.add("arx.you_reverted_this_before", outcome["reverted_before"], "arx"))
    if finding.get("bfp"):
        ids.append(d.add("behavior_fingerprint", finding["bfp"], "arx", meta=True))
    return [i for i in ids if i]


class _Prefixed:
    """Un expediente que antepone un prefijo al nombre de cada hecho que se añade."""

    def __init__(self, d: Dossier, prefix: str):
        self._d, self._p = d, prefix

    def add(self, name: str, *a, **k):
        return self._d.add(self._p + name, *a, **k)


def _same_subject(lead: dict, target: dict | None, item=None) -> bool:
    """¿El objetivo de un miembro es el del líder? (su pid, su programa o su ruta, o la IP de un acceso)"""
    other = Dossier()
    other.aim(target, item)
    return any(lead[k] & other.subject[k] for k in ("pids", "paths", "ips"))


def build(incident: dict, base: dict | None, extra: dict | None = None) -> Dossier:
    """El expediente de un incidente: {"lead": (finding, outcome), "members": [(finding, outcome)...], ...}.

    Revisión 0.1.2, tercera ronda (02-H3): el sujeto es solo el objetivo del LÍDER, que es contra quien va la acción.
    Un miembro que trata de otra cosa (otro proceso, otra ruta) entra con sus hechos prefijados («member2.harm_signals»):
    el modelo los ve, pero no prueban nada contra el líder (un nginx legítimo agrupado por su unidad con el proceso de
    un atacante llegaba a 78)."""
    d = Dossier()
    d.add("incident.title", incident.get("title"), ATTACKER)
    d.add("incident.severity", incident.get("sev"), "arx", meta=True)
    members = list(incident.get("members") or [])
    lead = incident.get("lead") or (members[0] if members else None)
    if lead:
        d.aim(lead[0].get("target"), lead[0].get("item"))
    lead_subject = {k: set(v) for k, v in d.subject.items()}
    for i, (f, o) in enumerate(members, 1):
        is_lead = lead is not None and (f is lead[0] or (o or {}).get("fp") and (o or {}).get("fp") == (lead[1] or {}).get("fp"))
        same = is_lead or _same_subject(lead_subject, f.get("target"), f.get("item"))
        finding_facts(d, f, o, base, prefix="" if same else f"member{i}.")
    for name, (value, trust) in (extra or {}).items():
        d.add(name, value, trust)
    return d


def render(d: Dossier) -> str:
    """El bloque de datos para el modelo: no se puede cerrar desde dentro."""
    data = json.dumps(d.to_dict(), ensure_ascii=False, indent=1)
    data = data.encode("utf-8", "backslashreplace").decode("utf-8")
    return data.replace("</telemetry", "<\\/telemetry")
