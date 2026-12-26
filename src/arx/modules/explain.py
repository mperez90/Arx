"""M1 · Alertas que se explican solas + `arx explain <id>` (v0.0.9.1).

Un incidente ya trae lo que B77/B79 calculan (diff, autoría «by», análisis y veredicto del modelo); aquí se
reúne como `evidence`/`model`/`actions` (campos OPCIONALES: los incidentes viejos siguen valiendo), se redacta
(`redact.scrub`) y se acota (16 KB por incidente). La alerta y `arx explain` lo muestran en orden: qué cambió,
quién, por qué importa, qué puedes hacer. Todo esto es texto que un atacante puede escribir (el diff de un
fichero que controla), así que se desinfecta antes de pintarlo (ANSI en la terminal, Markdown/HTML en Telegram).
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta

from arx import redact
from arx.i18n import tr
from arx.textio import textlines

MAX_INCIDENT_BYTES = 16 * 1024
MAX_AUTHORS = 3
MAX_DIFF_LINES_ALERT = 6
MAX_ANALYSIS = 2000
MAX_CHANGES_SHOWN = 20
ALERT_LIMIT = 4096
RELATED_WINDOW = timedelta(minutes=5)

_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")        # control salvo \t y \n
_ANSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")           # secuencias CSI (color, movimiento…)


# ── desinfección (lo escribe un atacante) ────────────────────────────────────
def safe_term(text) -> str:
    """Para la terminal: sin ANSI inyectado ni otros controles (deja \\t y \\n)."""
    s = redact.printable(text)
    return _CONTROL.sub("", _ANSI.sub("", s))


def safe_telegram(text) -> str:
    """Telegram/webhook van en texto PLANO (sin parse_mode): NO se quita nada (borrar «<…>» escondería la carga
    del atacante al humano que lee la alerta), solo se neutralizan los controles como en la terminal (HZ#M1-1)."""
    return safe_term(text)


# ── evidencia por tipo (se construye al registrar, desde el hallazgo) ─────────
def _author(w: dict) -> dict:
    return {k: w.get(k) for k in ("exe", "pid", "uid", "auid", "ses", "at", "gone", "or_exe") if w.get(k) is not None}


def _author_exe(w: dict) -> str:
    """El programa de un autor, y lo que no se sabe de él."""
    exe = str(w.get("exe") or "?")
    if exe == "?":
        return tr("a process that had already ended") if w.get("gone") else tr("a program that is not known")
    return tr("{exe} or {before}", exe=exe, before=w["or_exe"]) if w.get("or_exe") else exe


def evidence_of(finding: dict) -> dict:
    """Lo que demuestra el hallazgo, acotado y redactado, según su tipo. Campos vacíos se omiten."""
    kind = finding.get("kind")
    tgt = finding.get("target") or {}
    ev: dict = {}
    if kind == "integrity":
        ev = {"path": tgt.get("path") or tgt.get("file"),
              "diff": redact.scrub(finding["diff"]) if finding.get("diff") else None,
              "by": [_author(w) for w in (finding.get("by") or [])[:MAX_AUTHORS] if isinstance(w, dict)] or None}
        burst = finding.get("burst")
        if isinstance(burst, dict) and burst.get("n", 1) > 1:  # varios cambios seguidos del mismo fichero: un incidente
            ev.update(count=burst.get("n"), window_s=burst.get("window_s"), phase=burst.get("phase"),
                      omitted=burst.get("omitted") or None,
                      changes=[{k: redact.scrub(str(c.get(k))) if k == "what" else c.get(k) for k in ("at", "sev", "what")}
                               for c in (burst.get("changes") or []) if isinstance(c, dict)] or None)
    elif kind == "login_users":
        user, _, origin = str(tgt.get("user") or finding.get("item") or "").partition("@")
        ev = {"user": user or None, "origin": origin or None,
              "method": finding.get("method"), "fingerprint": finding.get("fingerprint")}
    elif kind in ("executables", "processes", "unexpected_exec", "reverse_shell", "library_profile"):
        prov = finding.get("provenance") or {}
        ev = {"exe": tgt.get("exe") or finding.get("item"), "pid": tgt.get("pid"),
              "parent": tgt.get("parent") or tgt.get("ppid"), "unit": tgt.get("unit"),
              "provenance": prov.get("reason") if isinstance(prov, dict) else None}
    elif kind in ("listen_ports", "port_scan", "auth_bruteforce", "intel_ip", "egress_profile", "dns_profile"):
        ev = {"dest": tgt.get("ip") or tgt.get("dest") or tgt.get("domain"), "port": tgt.get("port"),
              "proto": tgt.get("proto"), "service": tgt.get("unit") or tgt.get("service")}
    return {k: v for k, v in ev.items() if v not in (None, "", [], {})}


# ── acciones disponibles, con su orden exacta ────────────────────────────────
def actions_for(incident: dict) -> list[str]:
    """Las órdenes que la persona puede ejecutar para este incidente, según su tipo y estado."""
    kind = incident.get("finding_kind") or incident.get("kind")
    tgt = incident.get("target") or {}
    fp, pid = incident.get("fp"), incident.get("pending_id")
    status = str(incident.get("status") or "")
    acts: list[str] = []
    if pid:
        acts.append(f"arx authorize {pid}")
    if "locked" in status and (tgt.get("user")):
        acts.append(f"arx unlock {str(tgt['user']).partition('@')[0]}")
    if kind in ("auth_bruteforce", "port_scan", "intel_ip", "reverse_shell") and tgt.get("ip"):
        acts.append(f"arx unblock {tgt['ip']}")  # unblock resuelve por IP exacta
    elif kind == "listen_ports" and fp:
        acts.append(f"arx unblock {fp}")          # un bloqueo de puerto se levanta por su huella, no por «tcp:puerto»
    # `restore` recibe un id de CUARENTENA (qid): solo se ofrece si lo hay. La restauración de integridad va por
    # `arx authorize <pending_id>` (Tier 2), que ya se ofrece arriba (HZ#M1-2).
    if incident.get("qid"):
        acts.append(f"arx restore {incident['qid']}")
    if fp and (incident.get("set") or kind in ("integrity", "login_users", "listen_ports",
                                               "executables", "processes")):
        acts.append(f"arx accept {fp}")
    # sin duplicados, conservando el orden
    seen, out = set(), []
    for a in acts:
        if a not in seen:
            seen.add(a); out.append(a)
    return out


def offered(incident: dict) -> list[str]:
    """Lo que se le ofrece ahora: las órdenes del incidente (las guardadas con él, o las de su tipo) y, si algo de lo
    que Arx hizo por él sigue en vigor, la que lo suelta."""
    acts = list(incident.get("actions") or actions_for(incident))
    if any(a.startswith(("arx unlock ", "arx unblock ", "arx undo ")) for a in acts):
        return acts   # ya dice cómo se suelta
    from arx.modules.response import blocking
    try:
        ref = blocking.undo_ref(str(incident.get("fp") or ""))
    except (OSError, ValueError, TypeError, AttributeError):   # sin permiso para leer el registro: explicar sigue
        ref = None
    return [f"arx undo {ref}", *acts] if ref else acts


# ── búsqueda por id / prefijo ────────────────────────────────────────────────
def _ids(inc: dict) -> set[str]:
    return {str(inc[k]) for k in ("fp", "pending_id") if inc.get(k)}


def find(incidents: list[dict], query: str):
    """(incidente, None) por `fp`/`pending_id` exacto o prefijo único; (None, motivo) si no hay o es ambiguo."""
    q = (query or "").strip()
    if not q:
        return None, tr("give an incident id")
    live = [e for e in incidents if e.get("kind") == "incident" and (e.get("fp") or e.get("pending_id"))]
    exact = [e for e in live if q in _ids(e)]
    if exact:
        return exact[-1], None  # el más reciente con ese id exacto
    pref = [e for e in live if any(i.startswith(q) for i in _ids(e))]
    uniq = {e.get("fp") for e in pref}
    if not pref:
        return None, tr("no incident with id '{q}'", q=q)
    if len(uniq) > 1:
        return None, tr("'{q}' is ambiguous: {n} incidents match", q=q, n=len(uniq))
    return pref[-1], None


def with_operator(incident: dict, incidents: list[dict]) -> dict:
    """El incidente con el último juicio del operador IA sobre él (0.1.0): veredicto, certeza que calculó el código,
    acción decidida, proveedor y modelo que contestaron de verdad. Sin juicio, tal cual."""
    if not incident:
        return incident
    fp = incident.get("fp")
    judged = [e for e in incidents if e.get("kind") == "ai_verdict" and fp and e.get("fp") == fp
              and isinstance(e.get("model"), dict)]
    if not judged:
        return incident
    return {**incident, "model": judged[-1]["model"]}


def _dt(s):
    try:
        return datetime.fromisoformat(str(s))
    except (ValueError, TypeError):
        return None


def related(incidents: list[dict], inc: dict) -> list[dict]:
    """Otros incidentes del mismo `fp`, la misma ruta, o dentro de ±5 min."""
    path = (inc.get("target") or {}).get("path")
    when = _dt(inc.get("at"))
    out = []
    for e in incidents:
        if e is inc or e.get("kind") != "incident" or not (e.get("fp") or e.get("pending_id")):
            continue
        same_fp = inc.get("fp") and e.get("fp") == inc.get("fp")
        if same_fp and e.get("revision"):
            continue  # una actualización del mismo incidente (una ráfaga de cambios): no es otro
        same_path = path and (e.get("target") or {}).get("path") == path
        et = _dt(e.get("at"))
        in_window = when and et and abs(et - when) <= RELATED_WINDOW
        if same_fp or same_path or in_window:
            out.append(e)
    return out


_LIFECYCLE = ("accepted", "authorized", "identity_contained", "identity_refused", "session_closed",
              "own_artifact_adopted", "package_update_adopted", "proposal_change_adopted", "restored")


def history(incidents: list[dict], inc: dict) -> list[dict]:
    """Cuándo apareció este hallazgo y qué se hizo con él (aceptar, autorizar, restaurar)."""
    fp = inc.get("fp")
    item, path, detail = inc.get("item"), (inc.get("target") or {}).get("path"), inc.get("detail")
    out = []
    for e in incidents:
        if fp and e.get("fp") == fp:
            if not e.get("revision"):  # las actualizaciones de una ráfaga van en `evidence.changes`, no en el historial
                out.append(e)
        elif e.get("kind") in _LIFECYCLE:
            d = str(e.get("detail") or "")
            if d and (d == item or d == detail or (path and path in d)):
                out.append(e)
    return out


# ── tope de tamaño del incidente ─────────────────────────────────────────────
def _size(inc: dict) -> int:
    import json
    # una ruta no-UTF8 de un atacante llega con surrogates: medir sin caer (como hace response.record)
    return len(json.dumps(inc, ensure_ascii=False).encode("utf-8", "surrogatepass"))


def cap_incident(inc: dict) -> dict:
    """Recorta un incidente a MAX_INCIDENT_BYTES sin perder lo esencial (recorta el diff y el análisis primero)."""
    if _size(inc) <= MAX_INCIDENT_BYTES:
        return inc
    out = dict(inc)
    ev = dict(out.get("evidence") or {})
    if ev.get("diff"):
        keep = max(0, MAX_INCIDENT_BYTES - _size({k: v for k, v in out.items() if k != "evidence"}) - 512)
        ev["diff"] = ev["diff"][:keep] + tr(" …(diff truncated, see `arx explain`)")
        out["evidence"] = ev
    model = dict(out.get("model") or {})
    if _size(out) > MAX_INCIDENT_BYTES and model.get("analysis"):
        model["analysis"] = model["analysis"][:MAX_ANALYSIS] + "…"
        out["model"] = model
    while _size(out) > MAX_INCIDENT_BYTES and out.get("evidence", {}).get("diff"):
        out["evidence"]["diff"] = out["evidence"]["diff"][: len(out["evidence"]["diff"]) // 2]
    ev = out.get("evidence")
    if _size(out) > MAX_INCIDENT_BYTES and isinstance(ev, dict) and len(ev.get("changes") or []) > 6:
        changes = ev["changes"]  # el primero y los últimos; el recuento (`count`) sigue siendo el exacto
        out["evidence"] = dict(ev, changes=changes[:2] + changes[-4:],
                               omitted=(ev.get("omitted") or 0) + len(changes) - 6)
    # último recurso (HZ#M1-3): si lo grande es detail/why o una ruta del atacante en target/evidence, se recorta
    for key in ("detail", "why"):
        if _size(out) <= MAX_INCIDENT_BYTES:
            break
        if isinstance(out.get(key), str) and len(out[key]) > 256:
            out[key] = out[key][:256] + "…"
    for holder in (out.get("target"), out.get("evidence")):
        if isinstance(holder, dict):
            for k, v in list(holder.items()):
                if _size(out) <= MAX_INCIDENT_BYTES:
                    break
                if isinstance(v, str) and len(v) > 256:
                    holder[k] = v[:256] + "…"
    # si aún se pasa (p. ej. muchísimos autores), se deja lo imprescindible + aviso. Se CONSERVAN los campos que
    # usan accept/authorize/restore/unblock para encontrar el incidente (set, item, status, remediation,
    # reversible, target): sin ellos la acción sugerida no hallaría su objetivo.
    if _size(out) > MAX_INCIDENT_BYTES:
        keep = {k: out.get(k) for k in ("kind", "at", "fp", "pending_id", "sev", "tier", "finding_kind",
                                        "set", "item", "status", "remediation", "reversible", "qid")
                if out.get(k) is not None}
        keep["detail"] = str(out.get("detail", ""))[:256]
        tgt = out.get("target")
        if isinstance(tgt, dict):
            keep["target"] = {k: (v[:256] + "…" if isinstance(v, str) and len(v) > 256 else v)
                              for k, v in tgt.items()}
        keep["evidence"] = {"truncated": tr("incident too large; see `arx explain`")}
        return keep
    return out


# ── alerta (Telegram/webhook) ────────────────────────────────────────────────
def _diff_summary(diff: str, n: int) -> list[str]:
    lines = [ln for ln in textlines(diff) if ln[:1] in "+-" or ln.strip()][:n]
    extra = max(0, len(textlines(diff)) - n)
    if extra:
        lines.append(tr("… (+{n} lines)", n=extra))
    return lines


def alert_text(incident: dict, channel: str = "telegram", limit: int = ALERT_LIMIT) -> str:
    """Mensaje de alerta: primera línea como hoy; luego qué cambió / quién / por qué / qué puedes hacer. Cabe en
    `limit`; si no, recorta el diff y remite a `arx explain`."""
    san = safe_telegram if channel == "telegram" else safe_term
    fp = incident.get("fp") or incident.get("pending_id") or ""
    ev = incident.get("evidence") or {}
    head = f"[{incident.get('sev', '?')}] {san(incident.get('detail', ''))}"
    tail = tr("Full detail:  arx explain {id}", id=str(fp)[:6])
    blocks = [head]
    if (ev.get("count") or 1) > 1:
        n, secs = ev["count"], ev.get("window_s") or 0
        blocks.append(tr("Final state after {n} successive changes in {secs} s", n=n, secs=secs) if ev.get("phase") == "closing"
                      else tr("Severity rose after {n} successive changes in {secs} s", n=n, secs=secs)
                      if ev.get("phase") == "escalated"
                      else tr("{n} successive changes in {secs} s so far", n=n, secs=secs))
    if ev.get("diff"):
        blocks.append(tr("What changed:") + "\n" + "\n".join(san(ln) for ln in _diff_summary(ev["diff"],
                                                                                              MAX_DIFF_LINES_ALERT)))
    if ev.get("by"):
        w = ev["by"][-1]
        blocks.append(tr("Who: {exe} (pid {pid}, uid {uid})", exe=san(_author_exe(w)),
                         pid=w.get("pid", "?"), uid=w.get("uid", "?")))
    rep = (incident.get("target") or {}).get("reputation") if isinstance(incident.get("target"), dict) else None
    if isinstance(rep, dict):   # W11: lo que AbuseIPDB sabe de esa IP (si tienes clave)
        from arx.modules import intel
        blocks.append(san(intel.line(rep) or ""))
    if incident.get("why"):
        blocks.append(tr("Why it matters: {why}", why=san(incident["why"])))
    actions = offered(incident)
    if actions:
        blocks.append(tr("What you can do:") + "\n" + "\n".join(f"  {san(a)}" for a in actions))
    blocks.append(tail)
    msg = "\n\n".join(blocks)
    if len(msg) <= limit:
        return msg
    # no cabe: quitar el diff y dejar el resto + la remisión a explain
    short = [head]
    if ev.get("by"):
        w = ev["by"][-1]
        short.append(tr("Who: {exe} (pid {pid}, uid {uid})", exe=san(_author_exe(w)), pid=w.get("pid", "?"),
                        uid=w.get("uid", "?")))
    if incident.get("why"):
        short.append(tr("Why it matters: {why}", why=san(incident["why"])))
    if actions:
        short.append("\n".join(f"  {san(a)}" for a in actions))
    short.append(tr("(the change is too large for one message) ") + tail)
    msg = "\n\n".join(short)
    return msg[:limit - len(tail) - 2] + "\n" + tail if len(msg) > limit else msg


# ── M2: agrupar incidentes por causa común ───────────────────────────────────
_SEV_ORDER = {"crit": 0, "high": 1, "med": 2, "low": 3, "info": 4}
# Rutas EXACTAS del gestor de paquetes (HZ#M2-2): un /tmp/dpkg o /usr/local/bin/apt NO es una transacción de
# paquetes; su basename «dpkg» no debe titular el grupo como benigno.
_PKG_PATHS = ("/usr/bin/dpkg", "/usr/bin/apt", "/usr/bin/apt-get", "/usr/bin/aptitude",
              "/usr/bin/unattended-upgrade", "/usr/bin/unattended-upgrades")
_BAD_AUID = ("", "?", "-1", "4294967295")


def cause(finding: dict):
    """(tipo, clave) de la causa común para agrupar, o None. Prioridad: paquete > sesión > unidad > ruta."""
    by = finding.get("by") or (evidence_of(finding).get("by") or [])
    for w in by:
        if (w.get("exe") or "") in _PKG_PATHS:  # ruta EXACTA, no el basename (HZ#M2-2)
            return ("package", "dpkg")  # misma transacción de paquetes (autoría B77)
    for w in by:
        auid, ses = str(w.get("auid", "")), str(w.get("ses", ""))
        if auid not in _BAD_AUID and ses and ses not in ("", "?"):
            return ("session", f"{auid}:{ses}")  # misma sesión (auid+ses)
    if finding.get("kind") == "login_users":
        # HZ#M2-3: si el acceso lleva su id de sesión fiable (logind ses == ses de auditoría), se junta con lo que
        # esa sesión escribió; si no, se deja separado (NUNCA juntar por solo el nombre de usuario).
        tgt = finding.get("target") or {}
        auid, ses = str(finding.get("auid") or tgt.get("auid") or ""), str(finding.get("ses") or tgt.get("ses") or "")
        if auid not in _BAD_AUID and ses and ses not in ("", "?"):
            return ("session", f"{auid}:{ses}")
        return ("session", "login:" + str(tgt.get("user") or finding.get("item") or ""))
    tgt = finding.get("target") or {}
    if tgt.get("unit"):
        return ("unit", str(tgt["unit"]))
    if tgt.get("path"):
        return ("path", str(tgt["path"]))
    return None


def _group_title(key, members: list) -> str:
    kind, k = key
    n = len(members)
    if kind == "package":
        return tr("package transaction: {n} change(s)", n=n)
    if kind == "session":
        who = str((members[0][0].get("target") or {}).get("user") or "")
        return tr("session {k}{who}: {n} change(s)", k=k, n=n, who=f" · {who}" if who else "")
    if kind == "unit":
        return tr("unit {k}: {n} change(s)", k=k, n=n)
    if kind == "path":
        return tr("{k}: {n} change(s)", k=k, n=n)
    return str(members[0][0].get("detail", ""))


def group_findings(pairs: list) -> list[dict]:
    """Agrupa (finding, outcome) por causa común. Un grupo = {cause, key, title, sev (la MÁXIMA), members
    (ordenados por severidad, el crit primero)}. Lo que no tiene causa es su propio grupo. Nunca pierde un
    miembro ni baja severidad."""
    buckets: dict = {}
    for i, (f, o) in enumerate(pairs):
        c = cause(f)
        key = c if c else ("single", o.get("fp") or i)
        buckets.setdefault(key, []).append((f, o))
    out = []
    for key, members in buckets.items():
        members.sort(key=lambda p: _SEV_ORDER.get(p[0].get("sev"), 9))
        out.append({"cause": key[0], "key": key[1], "members": members,
                    "sev": members[0][0].get("sev"), "title": _group_title(key, members)})
    out.sort(key=lambda g: _SEV_ORDER.get(g["sev"], 9))
    return out


def fair_order(items: list, sev, who) -> list:
    """Por gravedad y, dentro de ella, por turnos: el primero de cada quien, luego el segundo de cada quien… Donde solo
    cabe una parte (los botones de un aviso, lo que se pregunta al modelo), el ruido de uno no tapa lo de los demás."""
    seen: dict[tuple, int] = {}
    keyed = []
    for i, x in enumerate(items):
        k = (_SEV_ORDER.get(sev(x), 9), str(who(x)))
        seen[k] = seen.get(k, 0) + 1
        keyed.append((k[0], seen[k], i, x))
    keyed.sort(key=lambda t: t[:3])
    return [x for *_k, x in keyed]


def fair_groups(groups: list) -> list:
    """Los grupos de un aviso, por gravedad y por turnos entre quienes los provocan (outcome["actor"])."""
    return fair_order(groups, lambda g: g.get("sev"),
                      lambda g: next((o.get("actor") for _f, o in g.get("members") or [] if o.get("actor")), id(g)))


def group_fps(group: dict) -> list[str]:
    return [o.get("fp") for _f, o in group["members"] if o.get("fp")]


def group_alert(group: dict, channel: str = "telegram", limit: int = ALERT_LIMIT) -> str:
    """Una alerta por grupo: título con la causa, y los miembros (los 10 más graves + recuento) con su id. Un
    crit siempre va primero (ya lo están, ordenados). Cabe en `limit`; si no, lo más grave + arx status."""
    members = group["members"]
    if len(members) == 1:  # un solo miembro: la alerta de siempre
        return alert_text(_incident_from_pair(*members[0]), channel=channel, limit=limit)
    san = safe_telegram if channel == "telegram" else safe_term
    lines = [f"[{group.get('sev', '?')}] {san(group.get('title', ''))}"]
    for f, o in members[:10]:
        fp = str(o.get("fp") or "")[:6]
        lines.append(tr("  [{sev}] {detail}  · id {fp}", sev=f.get("sev", "?"),
                        detail=san(str(f.get("detail", ""))), fp=fp))
    if len(members) > 10:
        lines.append(tr("  … and {n} more — arx status", n=len(members) - 10))
    lines.append(tr("Detail of any:  arx explain <id>"))
    msg = "\n".join(lines)
    if len(msg) <= limit:
        return msg
    short = [lines[0]] + lines[1:6] + [tr("  … ({n} in total) — arx status", n=len(members))]
    return "\n".join(short)[:limit]


NOTIFY_LIMIT = 3900  # notify.send recorta a 3900 (margen de Telegram): se mide contra esto, con el análisis dentro


def batch_alert(groups: list, assessment: str | None = None, channel: str = "telegram",
                limit: int = NOTIFY_LIMIT) -> str:
    """UN mensaje por barrido (HZ#M2-1): los grupos en orden de severidad (grupo de 1 = su bloque M1; grupo de
    más = su bloque compacto) y el análisis del modelo al final. Si no cabe: títulos + miembros más graves +
    recuento + arx status. Cabe en `limit` (medido con el análisis incluido)."""
    san = safe_telegram if channel == "telegram" else safe_term
    tail = ("\n\n" + tr("Engine: {a}", a=san(str(assessment).strip())[:800])) if assessment else ""
    blocks = []
    for g in groups:
        if len(g["members"]) == 1:
            blocks.append(alert_text(_incident_from_pair(*g["members"][0]), channel=channel, limit=limit))
        else:
            blocks.append(group_alert(g, channel=channel, limit=limit))
    full = "\n\n".join(blocks) + tail
    if len(full) <= limit:
        return full
    short = []
    for g in fair_groups(groups):
        title = g.get("title") or (g["members"][0][0].get("detail", "") if g["members"] else "")
        short.append(f"[{g.get('sev', '?')}] {san(str(title))}")
        for f, o in g["members"][:2]:
            short.append(tr("  [{sev}] {detail}  · id {fp}", sev=f.get("sev", "?"),
                            detail=san(str(f.get("detail", ""))), fp=str(o.get("fp") or "")[:6]))
        if len(g["members"]) > 2:
            short.append(tr("  … and {n} more", n=len(g["members"]) - 2))
    body = "\n".join(short)
    room = limit - len(tail) - 20
    if len(body) > room:
        body = body[:room].rsplit("\n", 1)[0] + "\n" + tr("… — arx status")
    return body + tail


def quiet_digest(items: list, channel: str = "telegram", limit: int = NOTIFY_LIMIT) -> str:
    """El compendio de lo diferido durante las horas de silencio (HZ#M7-1): recuento por severidad y los más
    graves con su id."""
    san = safe_telegram if channel == "telegram" else safe_term
    by_sev: dict = {}
    for e in items:
        by_sev[e.get("sev")] = by_sev.get(e.get("sev"), 0) + 1
    counts = ", ".join(f"{n} {s}" for s, n in sorted(by_sev.items(), key=lambda kv: _SEV_ORDER.get(kv[0], 9)))
    lines = [tr("During quiet hours ({counts}):", counts=counts)]
    for e in fair_order(items, lambda e: e.get("sev"), lambda e: e.get("who") or id(e))[:20]:
        lines.append(tr("  [{sev}] {detail}  · id {fp}", sev=e.get("sev", "?"),
                        detail=san(str(e.get("detail", ""))), fp=str(e.get("fp") or "")[:6]))
    if len(items) > 20:
        lines.append(tr("  … and {n} more", n=len(items) - 20))
    return "\n".join(lines)[:limit]


def _incident_from_pair(finding: dict, outcome: dict) -> dict:
    """Un incidente para la alerta a partir del par (hallazgo, desenlace) del barrido, con su evidencia M1."""
    return {"detail": finding.get("detail"), "sev": finding.get("sev"), "why": finding.get("why"),
            "finding_kind": finding.get("kind"), "target": finding.get("target") or {},
            "fp": outcome.get("fp"), "pending_id": outcome.get("pending_id"),
            "reversible": outcome.get("reversible"), "status": outcome.get("status"),
            "set": finding.get("set"), "item": finding.get("item"), "evidence": evidence_of(finding)}


def alert_for(pairs: list, assessment: str | None = None, channel: str = "telegram",
              limit: int = ALERT_LIMIT) -> str:
    """El texto de la alerta de un barrido (M1): por hallazgo, qué cambió / quién / por qué / qué puedes hacer.
    Cabe en `limit`; si no, un resumen de una línea por hallazgo que remite a `arx explain`."""
    san = safe_telegram if channel == "telegram" else safe_term
    blocks = [alert_text(_incident_from_pair(f, o), channel=channel, limit=limit) for f, o in pairs]
    text = "\n\n".join(blocks)
    if assessment:
        text += "\n\n" + tr("Analysis:") + "\n" + san(str(assessment).strip())[:600]
    if len(text) <= limit:
        return text
    short = []
    for f, o in pairs:
        fp = str(o.get("fp") or o.get("pending_id") or "")[:6]
        short.append(tr("[{sev}] {detail}  ·  arx explain {fp}", sev=f.get("sev", "?"),
                        detail=san(str(f.get("detail", ""))), fp=fp))
    return "\n".join(short)[:limit]


# ── render para la terminal / JSON ───────────────────────────────────────────
def render_json(incident: dict, incidents: list[dict]) -> dict:
    return {
        "fp": incident.get("fp"), "at": incident.get("at"), "sev": incident.get("sev"),
        "detail": incident.get("detail"), "kind": incident.get("finding_kind") or incident.get("kind"),
        "why": incident.get("why"), "tier": incident.get("tier"), "status": incident.get("status"),
        "evidence": incident.get("evidence") or {}, "model": incident.get("model") or {},
        "actions": offered(incident),
        "related": [{"fp": r.get("fp"), "at": r.get("at"), "detail": r.get("detail")}
                    for r in related(incidents, incident)],
        "history": [{"kind": h.get("kind"), "at": h.get("at"), "detail": h.get("detail")}
                    for h in history(incidents, incident)],
    }


def _story(incident: dict) -> list[str]:
    """La historia del ataque (intrusion.py) a la que pertenece este hallazgo, o la del propio incidente de historia."""
    from arx.modules import intrusion
    if incident.get("finding_kind") in ("story", "intrusion") and incident.get("story"):
        return list(incident["story"])[1:]
    try:
        hit = intrusion.story_for_fp(str(incident.get("fp") or ""))
    except Exception:  # noqa: BLE001 - explicar nunca falla por la historia
        return []
    return intrusion.story_lines(*hit) if hit else []


def render(incident: dict, incidents: list[dict], color: bool = False) -> str:
    """Texto de `arx explain`: solo lectura, desinfectado, en orden. `color` pinta rutas/órdenes/usuarios."""
    from arx import term

    def paint(kind, s):
        s = safe_term(s)
        if not color:
            return s
        return {"path": term.path, "command": term.command, "user": term.user}.get(kind, lambda x: x)(s)

    ev = incident.get("evidence") or {}
    out = [f"[{incident.get('sev', '?')}] {safe_term(incident.get('detail', ''))}",
           tr("  id {fp} · {at} · tier {tier}", fp=incident.get("fp", "?"), at=incident.get("at", "?"),
              tier=incident.get("tier", "?"))]
    story = _story(incident)
    if story:
        out.append(tr("  part of an attack story:"))
        out += [f"  {safe_term(line)}" for line in story]
    if ev.get("path"):
        out.append(tr("  file: {path}", path=paint("path", ev["path"])))
    if ev.get("diff"):
        out.append(tr("  what changed:"))
        out += [f"    {safe_term(ln)}" for ln in textlines(ev["diff"])[:40]]
    if (ev.get("count") or 1) > 1:
        out.append(tr("  {n} successive changes in {secs} s (the diff above is the latest state):", n=ev["count"],
                      secs=ev.get("window_s") or 0))
        for c in (ev.get("changes") or [])[:MAX_CHANGES_SHOWN]:
            out.append(f"    {safe_term(str(c.get('at', '?')))}  [{safe_term(str(c.get('sev', '?')))}] "
                       f"{safe_term(str(c.get('what', '')))[:120]}")
        hidden = (ev.get("omitted") or 0) + max(0, len(ev.get("changes") or []) - MAX_CHANGES_SHOWN)
        if hidden:
            out.append(tr("    … and {n} more changes in between", n=hidden))
    if ev.get("by"):
        for w in ev["by"]:
            out.append(tr("  who: {exe} (pid {pid}, uid {uid})", exe=paint("path", _author_exe(w)),
                          pid=w.get("pid", "?"), uid=w.get("uid", "?")))
    for key in ("origin", "method", "fingerprint", "exe", "dest", "port", "service", "provenance"):
        if ev.get(key) is not None:
            out.append(f"  {key}: {safe_term(str(ev[key]))}")
    if incident.get("why"):
        out.append(tr("  why it matters: {why}", why=safe_term(incident["why"])))
    model = incident.get("model") or {}
    if model.get("analysis"):
        out.append(tr("  model ({provider}): {verdict} ({confidence})", provider=model.get("provider", "?"),
                      verdict=model.get("verdict", "?"), confidence=model.get("confidence", "?")))
        if model.get("action"):
            out.append(tr("  AI operator: decided «{a}»{how}", a=tr(str(model["action"])),
                          how=tr(" (shadow mode: not executed)") if model.get("shadow")
                          else tr(" (executed)") if model.get("executed") else ""))
        out += [f"    {safe_term(ln)}" for ln in textlines(str(model["analysis"]))[:40]]
    actions = offered(incident)
    if actions:
        out.append(tr("  what you can do:"))
        out += [f"    {paint('command', a)}" for a in actions]
    rel = related(incidents, incident)
    if rel:
        out.append(tr("  related ({n}):", n=len(rel)))
        out += [f"    {r.get('at', '?')}  {safe_term(str(r.get('detail', '')))[:80]}" for r in rel[:8]]
    hist = history(incidents, incident)
    if hist:
        out.append(tr("  history ({n}):", n=len(hist)))
        out += [f"    {h.get('at', '?')}  {h.get('kind', '?')}  {safe_term(str(h.get('detail', '')))[:60]}"
                for h in hist[:8]]
    return "\n".join(out)
