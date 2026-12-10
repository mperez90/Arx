"""Arx · vaccines — canal de vacunas firmado y validado en cada receptor (F17, promesa Core).

Lo que un ataque enseña a un Arx debe proteger a todos, también a los gratuitos (§12.3). Y una
vacuna que llega de fuera es potencialmente hostil hasta demostrar lo contrario (§12.4), porque un
canal así es exactamente lo que un atacante querría controlar:

  · Firma Ed25519 de ASL, clave offline. Sin firma válida, el paquete se descarta SIN ABRIRLO.
  · Serial creciente: repetir un paquete antiguo no deshace una retirada.
  · Validación local: cada Arx la comprueba por sí mismo antes de aplicarla. En Core nada se ejecuta
    (D7): una vacuna son DATOS, y su prueba es declarativa. Una regla debe detectar sus muestras, no
    disparar con sus negativos, aportar algo que hoy no se detecta y no casar con binarios del host.
    Resultado: válida, insuficiente u hostil, con la razón.
  · Despliegue escalonado, retirada firmada y retirada automática si el operador la desmiente.

Fail-open: sin red, sin clave o sin canal, la defensa local sigue igual. Del host no sale nada: es
una descarga y nada más. Lo que se comparte, solo a mano (`arx forensics --indicators`).
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import socket
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone

from arx import __version__, config, consensus
from arx.i18n import tr
from arx.modules import recon, response, sandbox, sensors, statsig
from arx.redact import printable

# D2 (decisión de Mauricio, 2026-12-09): los paquetes se sirven desde el recolector de ASL, por el túnel que ya existe
FEED_URL = "https://telemetry.adsyslabs.com/vaccines/feed.signed.json"
# Clave pública de ASL (hex). La privada vive en el Llavero de Mauricio (arx-vaccines/master), generada el 2026-12-09
# con `tools/vaccines/feed.py keygen --keychain`; nunca sale del Mac ni se muestra.
ASL_PUBKEY = "27f571fdc377b08b6291f42997ce42f31c3686cfbff2aa17a44c9a812f1d4e03"

UPDATE_EVERY_S = 86400
MAX_FEED_BYTES = 2 * 1024 * 1024
MAX_NEW_PER_UPDATE = 20      # anti-abuso: un canal comprometido no reescribe el host de golpe
MAX_IPS = 5000
MAX_HASHES = 20000
MAX_RULES = 50
MAX_SAMPLE = 4096
FP_ROLLBACK = 3              # desmentida tantas veces por el operador, se retira sola
# Canal automático: lo firma el servidor de consenso con una clave que la maestra delega por poco
# tiempo. Lo que llega por él tiene límites que pone cada Arx, no el servidor: si ese servidor cae en
# malas manos, lo peor que puede hacer es poco, a pocos hosts y por pocos días.
AUTO_FEED_URL = ""           # vacía: el canal automático aún no está abierto (no hay servidor)
AUTO_MAX_DELEGATION_DAYS = 30
AUTO_MAX_NEW = 5
AUTO_MAX_ROLLOUT = 25        # % de hosts, como mucho
AUTO_MAX_DAYS = 7            # caducidad máxima de una vacuna automática
AUTO_MAX_IPS = 256
AUTO_MAX_HASHES = 1000
AUTO_MIN_PREFIX = {4: 24, 6: 48}
# Canal de los señuelos (D2, «B»): lo que confirma un señuelo de ASL llega a todos en minutos. Lo firma el NAS con una
# llave que la maestra delega por poco tiempo; cada Arx comprueba las dos firmas y pone sus propios límites: solo IPs
# sueltas y hashes (nada de reglas ni redes), caducidad corta, pocos por paquete, y NUNCA una IP que este host tiene
# por legítima (las suyas, una sesión SSH abierta, un origen de inicio de sesión aprendido).
DECOY_FEED_URL = "https://telemetry.adsyslabs.com/vaccines/decoy.json"
DECOY_EVERY_S = 900
DECOY_MAX_DELEGATION_DAYS = 30
DECOY_MAX_TTL_S = 72 * 3600
DECOY_MAX_IPS = 50
DECOY_MAX_HASHES = 200
HOST_SWEEP_BUDGET_S = 5.0
HOST_SWEEP_FILES = 200
HOST_SWEEP_READ = 128 * 1024
HOST_BIN_DIRS = ("/usr/bin", "/usr/sbin")

_ID_RE = re.compile(r"[A-Za-z0-9._-]{1,64}")
_SHA_RE = re.compile(r"[0-9a-f]{64}")
_QUANT_RE = re.compile(r"\{(\d{1,4})(,(\d{1,4})?)?\}")


def _path():
    return config.state_dir() / "vaccines.json"


def _load() -> dict:
    return config.read_json(_path(), {}) or {}


def _save(st: dict) -> None:
    config.write_json(_path(), st)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.isoformat(timespec="seconds")


def _parse(s) -> datetime | None:
    try:
        return datetime.fromisoformat(str(s))
    except ValueError:
        return None


# ── abrir el paquete: primero la firma, después todo lo demás ─────────────────
def open_feed(raw: bytes, pubkey: str) -> dict | None:
    """El contenido del paquete si la firma es válida; si no, None y no se interpreta nada."""
    return consensus.unseal(raw, pubkey)


def _unsafe_regex(pattern: str) -> str | None:
    """Por qué esta regex podría colgar a Arx. Estas reglas corren en el bucle de guardia sobre
    ficheros que controla el atacante: solo cuantificadores acotados y nunca sobre un grupo."""
    if len(pattern) > 500:
        return tr("too long")
    i, in_class, after_group = 0, False, False
    while i < len(pattern):
        c = pattern[i]
        if c == "\\":
            if pattern[i + 1:i + 2].isdigit():
                return tr("backreference")
            i, after_group = i + 2, False
            continue
        if in_class:
            in_class = c != "]"
            i += 1
            continue
        if c == "[":
            in_class, after_group = True, False
            i += 2 if pattern[i + 1:i + 2] in ("]", "^") else 1
            continue
        if c in "*+":
            return tr("unbounded quantifier")
        if c == "(" and pattern[i + 1:i + 2] == "?" and pattern[i + 2:i + 3] != ":":
            return tr("construct not allowed")
        if c == "{" and (m := _QUANT_RE.match(pattern, i)):
            if m.group(2) and not m.group(3):
                return tr("unbounded quantifier")
            if int(m.group(3) or m.group(1)) > 1024:
                return tr("quantifier too large")
            if after_group:
                return tr("quantifier over a group")
            i, after_group = m.end(), False
            continue
        if c == "?" and after_group:
            return tr("quantifier over a group")
        after_group = c == ")"
        i += 1
    if in_class:
        return tr("unclosed class")
    try:
        re.compile(pattern)
    except re.error as e:
        return tr("does not compile: {e}", e=e)
    return None


_samples_cache: dict[str, tuple] = {}


def _host_samples() -> list[tuple[str, bytes, str]]:
    """Binarios reales del host: (ruta, inicio del fichero, sha256), con presupuesto de tiempo. Lo que no cambió (firma
    de statsig: con ctime y sin fiarse de lo recién escrito) no se vuelve a leer ni a resumir: el canal de los señuelos
    trae un paquete cada pocos minutos y releer 200 binarios cada vez costaba ~0,3 s (0,03 % de CPU en reposo)."""
    out, seen = [], set()
    deadline = time.monotonic() + HOST_SWEEP_BUDGET_S
    for d in HOST_BIN_DIRS:
        try:
            names = sorted(os.listdir(d))
        except OSError:
            continue
        for name in names[:HOST_SWEEP_FILES // len(HOST_BIN_DIRS)]:
            if time.monotonic() > deadline:
                return out
            path = os.path.join(d, name)
            try:
                st = os.stat(path)
            except OSError:
                continue
            if not os.path.isfile(path) or st.st_size > 16 * 1024 * 1024:
                continue
            sig = statsig.sig(st)
            seen.add(path)
            hit = _samples_cache.get(path)
            if hit is not None and hit[0] == sig:
                out.append((path, hit[1], hit[2]))
                continue
            try:
                with open(path, "rb") as f:
                    data = f.read()
            except OSError:
                continue
            sample = (path, data[:HOST_SWEEP_READ], hashlib.sha256(data).hexdigest())
            _samples_cache[path] = (sig, sample[1], sample[2])
            out.append(sample)
    for gone in set(_samples_cache) - seen:
        _samples_cache.pop(gone, None)
    return out


def _already_detected(sample: str) -> bool:
    data = sample.encode("latin-1", "replace")
    return bool(sandbox._rule_hits(data, sample, sandbox.file_type(data), 0.0))


def validate(v: dict, samples: list | None = None) -> tuple[str, str]:
    """(válida|insuficiente|hostil, razón). Nada de lo que dice la vacuna se ejecuta ni se obedece."""
    if not isinstance(v, dict) or not _ID_RE.fullmatch(str(v.get("id", ""))):
        return "hostile", tr("no valid identifier")
    if type(v.get("version")) is not int or v["version"] < 1:
        return "hostile", tr("no valid version")
    if not isinstance(v.get("description"), str) or len(v["description"]) > 2000:
        return "hostile", tr("description missing or oversized")
    iocs = v.get("iocs") or {}
    rules = v.get("rules") or []
    if not isinstance(iocs, dict) or not isinstance(rules, list):
        return "hostile", tr("unexpected structure")
    ips, hashes = iocs.get("ips") or [], iocs.get("sha256") or []
    if not isinstance(ips, list) or not isinstance(hashes, list):
        return "hostile", tr("unexpected structure")
    if len(ips) > MAX_IPS or len(hashes) > MAX_HASHES or len(rules) > MAX_RULES:
        return "hostile", tr("more indicators than a vaccine allows")
    if not (ips or hashes or rules):
        return "insufficient", tr("provides no indicator or rule")
    for ip in ips:
        try:
            net = ipaddress.ip_network(str(ip), strict=False)
        except ValueError:
            return "hostile", tr("invalid IP: {ip}", ip=printable(ip))
        if not net.is_global:
            return "hostile", tr("points to a non-public network: {net}", net=net)
        if net.prefixlen < (16 if net.version == 4 else 32):
            return "hostile", tr("network too broad: {net}", net=net)
    if not all(isinstance(h, str) and _SHA_RE.fullmatch(h) for h in hashes):
        return "hostile", tr("invalid sha256")
    seen_new = False
    for rule in rules:
        if not (isinstance(rule, dict) and _ID_RE.fullmatch(str(rule.get("id", "")))
                and rule.get("verdict") in ("suspicious", "malicious") and isinstance(rule.get("regex"), str)):
            return "hostile", tr("malformed rule")
        problem = _unsafe_regex(rule["regex"])
        if problem:
            return "hostile", tr("rule {id}: {problem}", id=rule['id'], problem=problem)
        good, bad = rule.get("must_match"), rule.get("must_not_match")
        if not (isinstance(good, list) and good and isinstance(bad, list) and bad
                and all(isinstance(s, str) and len(s) <= MAX_SAMPLE for s in good + bad)):
            return "insufficient", tr("rule {id}: no proof (samples and negatives are missing)",
                                      id=rule['id'])
        pattern = re.compile(rule["regex"])
        if not all(pattern.search(s) for s in good):
            return "insufficient", tr("rule {id}: does not detect its own samples", id=rule['id'])
        if any(pattern.search(s) for s in bad):
            return "insufficient", tr("rule {id}: fires on its negatives", id=rule['id'])
        seen_new = seen_new or not all(_already_detected(s) for s in good)
    if rules and not seen_new and not (ips or hashes):
        return "insufficient", tr("adds nothing: what it proves was already detected without it")
    if samples is None and (rules or hashes):
        samples = _host_samples()
    known = {sha for _, _, sha in samples or []}
    if known.intersection(hashes):
        return "hostile", tr("flags a binary on this host as malicious")
    for rule in rules:
        pattern = re.compile(rule["regex"])
        for path, data, _ in samples or []:
            if pattern.search(data.decode("latin-1")):
                return "insufficient", tr("rule {id}: matches {path} on this host",
                                          id=rule['id'], path=printable(path))
    return "valid", tr("passed local validation")


def _host_bucket(vid: str) -> int:
    try:
        with open("/etc/machine-id", encoding="ascii") as f:
            host = f.read().strip()
    except OSError:
        host = socket.gethostname()
    return int(hashlib.sha256(f"{host}|{vid}".encode()).hexdigest(), 16) % 100


# ── actualizar ───────────────────────────────────────────────────────────────
def _fetch(url: str, timeout: int = 15) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": f"arx/{__version__}"})
    with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 (la firma es lo que manda)
        data = r.read(MAX_FEED_BYTES + 1)
    if len(data) > MAX_FEED_BYTES:
        raise ValueError(tr("vaccine package too large"))
    return data


def update(fetch=None, pubkey: str | None = None, cfg: dict | None = None, now: datetime | None = None) -> dict:
    """Descarga, verifica y aplica lo que valide este host. Nunca lanza: fail-open."""
    fetch = fetch or _fetch   # al llamar, no al definir: se puede sustituir (y probar sin red)
    cfg = cfg if cfg is not None else config.load_config()
    now = now or _now()
    key = ASL_PUBKEY if pubkey is None else pubkey
    if cfg.get("vaccines_enabled") is False:
        return {"ok": False, "reason": tr("disabled in the configuration (vaccines_enabled)")}
    if not key:
        return {"ok": False, "unavailable": True,
                "reason": tr("the channel is not open yet: the ASL key is missing")}
    with config.locked("vaccines"):
        st = _load()
        st["last_check"] = _iso(now)
        _save(st)
    try:
        raw = fetch(cfg.get("vaccine_feed_url") or FEED_URL)
    except (urllib.error.URLError, OSError, ValueError, TimeoutError) as e:
        return {"ok": False, "unavailable": True, "reason": tr("no channel right now ({name}); defense carries on the "
                                          "same", name=type(e).__name__)}
    feed = open_feed(raw, key)
    if feed is None:
        response.record({"kind": "vaccine_rejected", "sev": "high",
                         "detail": tr("vaccine package with an invalid signature: discarded "
                                      "unopened")})
        return {"ok": False, "reason": tr("invalid signature: discarded unopened")}
    with config.locked("vaccines"):
        st = _load()
        serial = feed.get("serial")
        if type(serial) is not int:
            return {"ok": False, "reason": tr("package without a valid serial")}
        if serial < st.get("serial", 0):
            response.record({"kind": "vaccine_rejected", "sev": "high",
                             "detail": tr("old package (serial {serial} < {serial2}): possible "
                                          "replay", serial=serial, serial2=st.get('serial'))})
            return {"ok": False, "reason": tr("package older than the one applied: possible replay "
                                              "attack")}
        applied, disabled = st.setdefault("applied", {}), st.setdefault("disabled", {})
        rejected = st.setdefault("rejected", {})
        out = {"ok": True, "serial": serial, "applied": [], "rejected": [], "revoked": [], "waiting": []}
        for vid in feed.get("revoked") or []:
            if isinstance(vid, str) and applied.pop(vid, None) is not None:
                out["revoked"].append(vid)
                response.record({"kind": "vaccine_revoked", "detail": tr("vaccine {vid} withdrawn by ASL",
                                                                         vid=printable(vid))})
        decoy_revoked = [k for k in feed.get("decoy_revoked") or [] if isinstance(k, str)]
        if decoy_revoked:   # una llave del NAS en malas manos: la maestra la retira, y con ella lo que trajo
            st["decoy_revoked"] = sorted(set(st.get("decoy_revoked") or []) | set(decoy_revoked))
            for vid in [vid for vid, a in applied.items() if a.get("channel") == "decoy" and a.get("key") in decoy_revoked]:
                del applied[vid]
                out["revoked"].append(vid)
        revoked_keys = [k for k in feed.get("auto_revoked") or [] if isinstance(k, str)]
        if revoked_keys:
            st["auto_revoked"] = sorted(set(st.get("auto_revoked") or []) | set(revoked_keys))
            for vid in [vid for vid, a in applied.items() if a.get("key") in revoked_keys]:
                del applied[vid]
                out["revoked"].append(vid)
                response.record({"kind": "vaccine_revoked", "detail": tr("vaccine {vid} withdrawn by ASL",
                                                                         vid=printable(vid))})
        samples = None
        vaccines = feed.get("vaccines") if isinstance(feed.get("vaccines"), list) else []
        for v in vaccines:
            vid = str(v.get("id", "")) if isinstance(v, dict) else ""
            known = applied.get(vid) or {}
            version = v.get("version") if isinstance(v, dict) and type(v.get("version")) is int else 0
            if vid in disabled or (known and known.get("version", 0) >= version):
                continue
            if isinstance(v, dict) and type(v.get("rollout", 100)) is int and _host_bucket(vid) >= v.get("rollout", 100):
                out["waiting"].append(vid)
                continue
            if len(out["applied"]) >= MAX_NEW_PER_UPDATE:
                out["waiting"].append(vid)
                continue
            if samples is None:
                samples = _host_samples()
            status, why = validate(v, samples)
            if status != "valid":
                rejected[printable(vid) or "?"] = {"status": status, "reason": why, "at": _iso(now)}
                out["rejected"].append({"id": printable(vid), "status": status, "reason": why})
                response.record({"kind": "vaccine_rejected", "sev": "high" if status == "hostile" else "low",
                                 "detail": tr("vaccine {vid} {status} on this host",
                                              vid=printable(vid), status=status), "result": why})
                continue
            applied[vid] = {"version": v["version"], "description": v["description"], "attack": v.get("attack") or [],
                            "iocs": v.get("iocs") or {}, "rules": v.get("rules") or [], "expires": v.get("expires"),
                            "applied_at": _iso(now)}
            rejected.pop(vid, None)
            out["applied"].append(vid)
            response.record({"kind": "vaccine_applied", "detail": tr("vaccine {vid} v{version} validated "
                                                                     "and applied",
                                                                     vid=vid, version=v['version'])})
        st["serial"], st["issued"] = serial, feed.get("issued")
        _save(st)
    _reset_index()
    return out


def auto_problem(v: dict) -> str | None:
    """Por qué esta vacuna no puede llegar por el canal automático (o None si puede).

    Solo indicadores concretos: una regla es código que casa con texto, y eso lo revisa una persona."""
    if not isinstance(v, dict):
        return tr("unexpected structure")
    if v.get("rules"):
        return tr("the automatic channel carries indicators only, not rules")
    iocs = v.get("iocs") if isinstance(v.get("iocs"), dict) else {}
    ips, hashes = iocs.get("ips") or [], iocs.get("sha256") or []
    if not isinstance(ips, list) or not isinstance(hashes, list):
        return tr("unexpected structure")
    if len(ips) > AUTO_MAX_IPS or len(hashes) > AUTO_MAX_HASHES:
        return tr("more indicators than the automatic channel allows")
    for ip in ips:
        try:
            net = ipaddress.ip_network(str(ip), strict=False)
        except ValueError:
            return tr("invalid IP: {ip}", ip=printable(ip))
        if net.prefixlen < AUTO_MIN_PREFIX[net.version]:
            return tr("network too broad for the automatic channel: {net}", net=net)
    return None


def _delegation(outer: dict, master: str, st: dict, now: datetime) -> tuple[dict | None, str]:
    """La clave automática vigente, si la maestra la firmó, por poco tiempo y sin revocar."""
    d = consensus.unseal(outer.get("delegation") or {}, master)
    if d is None or d.get("kind") != "auto-delegation":  # nunca un paquete de vacunas leído como otra cosa
        return None, tr("invalid delegation signature")
    key, serial = d.get("auto_key"), d.get("serial")
    start, end = consensus._parse(d.get("not_before")), consensus._parse(d.get("not_after"))
    if not (isinstance(key, str) and len(key) == 64 and type(serial) is int and start and end
            and isinstance(d.get("roster"), dict)):
        return None, tr("malformed delegation")
    if end - start > timedelta(days=AUTO_MAX_DELEGATION_DAYS):
        return None, tr("delegation longer than {days} days", days=AUTO_MAX_DELEGATION_DAYS)
    if not start <= now <= end:
        return None, tr("delegation not in force")
    if key in (st.get("auto_revoked") or []):
        return None, tr("automatic key revoked by ASL")
    if serial < st.get("auto_delegation_serial", 0):
        return None, tr("delegation older than the one in force: possible replay")
    return d, ""


def update_auto(fetch=None, pubkey: str | None = None, cfg: dict | None = None,
                now: datetime | None = None) -> dict:
    """El canal automático: lo que el consenso aprobó, con los límites de este host. Nunca lanza."""
    fetch = fetch or _fetch   # al llamar, no al definir: se puede sustituir (y probar sin red)
    cfg = cfg if cfg is not None else config.load_config()
    now = now or _now()
    master = ASL_PUBKEY if pubkey is None else pubkey
    url = cfg.get("vaccine_auto_url") or AUTO_FEED_URL
    if cfg.get("vaccines_enabled") is False or cfg.get("vaccines_auto") is False:
        return {"ok": False, "reason": tr("disabled in the configuration (vaccines_enabled)")}
    if not master or not url:
        return {"ok": False, "unavailable": True, "reason": tr("the automatic channel is not open yet")}
    try:
        raw = fetch(url)
        outer = json.loads(raw)
    except (urllib.error.URLError, OSError, ValueError, TimeoutError) as e:
        return {"ok": False, "unavailable": True, "reason": tr("no channel right now ({name}); defense carries on the "
                                          "same", name=type(e).__name__)}
    with config.locked("vaccines"):
        st = _load()
        d, why = _delegation(outer if isinstance(outer, dict) else {}, master, st, now)
        feed = consensus.unseal(outer.get("feed") or {}, d["auto_key"]) if d else None
        if d and (feed is None or feed.get("kind") != "auto-feed"):
            why = tr("invalid signature: discarded unopened")
        if not d or feed is None or feed.get("kind") != "auto-feed":
            response.record({"kind": "vaccine_rejected", "sev": "high",
                             "detail": tr("automatic channel package rejected: {why}", why=why)})
            return {"ok": False, "reason": why}
        serial = feed.get("serial")
        if type(serial) is not int or serial < st.get("auto_serial", 0):
            response.record({"kind": "vaccine_rejected", "sev": "high",
                             "detail": tr("old package (serial {serial} < {serial2}): possible "
                                          "replay", serial=serial, serial2=st.get("auto_serial"))})
            return {"ok": False, "reason": tr("package older than the one applied: possible replay "
                                              "attack")}
        applied, disabled = st.setdefault("applied", {}), st.setdefault("disabled", {})
        rejected = st.setdefault("rejected", {})
        out = {"ok": True, "serial": serial, "applied": [], "rejected": [], "waiting": []}
        samples = None
        limit = now + timedelta(days=AUTO_MAX_DAYS)
        items = feed.get("items") if isinstance(feed.get("items"), list) else []
        for item in items:
            v, why = consensus.verify_item(item, d["roster"], now)  # el servidor no es de fiar: se recuenta aquí
            if v is None or not _ID_RE.fullmatch(str(v.get("id", ""))):
                response.record({"kind": "vaccine_rejected", "sev": "high",
                                 "detail": tr("automatic channel package rejected: {why}", why=why or "id")})
                continue
            vid = f"auto.{v['id']}"[:64]
            known = applied.get(vid) or {}
            version = v.get("version") if type(v.get("version")) is int else 0
            if vid in disabled or (known and known.get("version", 0) >= version):
                continue
            rollout = v.get("rollout", 100) if type(v.get("rollout", 100)) is int else 0
            if _host_bucket(vid) >= min(rollout, AUTO_MAX_ROLLOUT) or len(out["applied"]) >= AUTO_MAX_NEW:
                out["waiting"].append(vid)
                continue
            problem = auto_problem(v)
            if problem:
                status, reason = "hostile", problem
            else:
                if samples is None:
                    samples = _host_samples()
                status, reason = validate(v, samples)
            if status != "valid":
                rejected[vid] = {"status": status, "reason": reason, "at": _iso(now)}
                out["rejected"].append({"id": vid, "status": status, "reason": reason})
                response.record({"kind": "vaccine_rejected", "sev": "high" if status == "hostile" else "low",
                                 "detail": tr("vaccine {vid} {status} on this host", vid=vid, status=status),
                                 "result": reason})
                continue
            exp = consensus._parse(item["closed"]) + timedelta(days=AUTO_MAX_DAYS)
            applied[vid] = {"version": version, "description": v["description"], "attack": v.get("attack") or [],
                            "iocs": v.get("iocs") or {}, "rules": [], "expires": _iso(min(exp, limit)),
                            "applied_at": _iso(now), "channel": "auto", "key": d["auto_key"]}
            rejected.pop(vid, None)
            out["applied"].append(vid)
            response.record({"kind": "vaccine_applied", "detail": tr("vaccine {vid} v{version} validated and "
                                                                     "applied (automatic channel)",
                                                                     vid=vid, version=version)})
        st["auto_serial"], st["auto_delegation_serial"] = serial, d["serial"]
        _save(st)
    _reset_index()
    return out


# ── el canal de los señuelos ─────────────────────────────────────────────────
def _decoy_delegation(outer: dict, master: str, st: dict, now: datetime) -> tuple[dict | None, str]:
    """La llave del NAS vigente, si la maestra la firmó para ESTO (kind propio), por poco tiempo y sin retirar."""
    d = consensus.unseal(outer.get("delegation") or {}, master)
    if d is None or d.get("kind") != "decoy-delegation":   # nunca otro paquete leído como este
        return None, tr("invalid delegation signature")
    key, serial = d.get("decoy_key"), d.get("serial")
    start, end = consensus._parse(d.get("not_before")), consensus._parse(d.get("not_after"))
    if not (isinstance(key, str) and _SHA_RE.fullmatch(key) and type(serial) is int and start and end):
        return None, tr("malformed delegation")
    if end - start > timedelta(days=DECOY_MAX_DELEGATION_DAYS):
        return None, tr("delegation longer than {days} days", days=DECOY_MAX_DELEGATION_DAYS)
    if not start <= now <= end:
        return None, tr("delegation not in force")
    if key in (st.get("decoy_revoked") or []):
        return None, tr("decoy key revoked by ASL")
    if serial < st.get("decoy_delegation_serial", 0):
        return None, tr("delegation older than the one in force: possible replay")
    return d, ""


def _legit_sources() -> tuple[set[str], list]:
    """Lo que este host tiene por legítimo: sus IP, las sesiones SSH abiertas, quien inició sesión (lo aprendido)."""
    from arx.modules import baseline, response
    ips: set[str] = set(recon.local_ips())
    try:
        ips |= response.ssh_session_peers()
    except Exception:  # noqa: BLE001
        pass
    nets = []
    sets = (baseline.load() or {}).get("sets") or {}
    for item in sets.get("login_users") or {}:
        ips.add(str(item).rsplit("@", 1)[-1])
    for item in sets.get("service_logins") or {}:
        try:
            nets.append(ipaddress.ip_network(str(item).rsplit("@", 1)[-1], strict=False))
        except ValueError:
            continue
    return ips, nets


def _decoy_problem(v: dict) -> str | None:
    if not isinstance(v, dict) or not str(v.get("id", "")).startswith("decoy."):
        return tr("unexpected structure")
    if v.get("rules"):
        return tr("the decoy channel carries addresses and hashes only")
    iocs = v.get("iocs") if isinstance(v.get("iocs"), dict) else {}
    ips, hashes = iocs.get("ips") or [], iocs.get("sha256") or []
    if not isinstance(ips, list) or not isinstance(hashes, list):
        return tr("unexpected structure")
    if len(ips) > DECOY_MAX_IPS or len(hashes) > DECOY_MAX_HASHES:
        return tr("more indicators than the decoy channel allows")
    for ip in ips:
        try:
            net = ipaddress.ip_network(str(ip), strict=False)
        except ValueError:
            return tr("invalid IP: {ip}", ip=printable(ip))
        if net.num_addresses != 1:
            return tr("the decoy channel carries single addresses, not networks: {net}", net=net)
    return None


def update_decoy(fetch=None, pubkey: str | None = None, cfg: dict | None = None,
                 now: datetime | None = None) -> dict:
    """El canal de los señuelos, con los límites de este host. Nunca lanza."""
    fetch = fetch or _fetch   # al llamar, no al definir: se puede sustituir (y probar sin red)
    cfg = cfg if cfg is not None else config.load_config()
    now = now or _now()
    master = ASL_PUBKEY if pubkey is None else pubkey
    url = cfg.get("vaccine_decoy_url") or DECOY_FEED_URL
    if cfg.get("vaccines_enabled") is False or cfg.get("vaccines_decoy") is False:
        return {"ok": False, "reason": tr("disabled in the configuration (vaccines_enabled)")}
    if not master or not url:
        return {"ok": False, "unavailable": True, "reason": tr("the decoy channel is not open yet")}
    with config.locked("vaccines"):
        st = _load()
        st["decoy_last_check"] = _iso(now)
        _save(st)
    try:
        outer = json.loads(fetch(url))
    except (urllib.error.URLError, OSError, ValueError, TimeoutError) as e:
        return {"ok": False, "unavailable": True, "reason": tr("no channel right now ({name}); defense carries on the "
                                                               "same", name=type(e).__name__)}
    with config.locked("vaccines"):
        st = _load()
        d, why = _decoy_delegation(outer if isinstance(outer, dict) else {}, master, st, now)
        feed = consensus.unseal(outer.get("feed") or {}, d["decoy_key"]) if d else None
        if d and (feed is None or feed.get("kind") != "decoy-feed"):
            why = tr("invalid signature: discarded unopened")
        if not d or feed is None or feed.get("kind") != "decoy-feed":
            response.record({"kind": "vaccine_rejected", "sev": "high",
                             "detail": tr("decoy channel package rejected: {why}", why=why)})
            return {"ok": False, "reason": why}
        serial, issued = feed.get("serial"), consensus._parse(feed.get("issued"))
        if type(serial) is not int or serial < st.get("decoy_serial", 0) or issued is None:
            response.record({"kind": "vaccine_rejected", "sev": "high",
                             "detail": tr("old package (serial {serial} < {serial2}): possible "
                                          "replay", serial=serial, serial2=st.get("decoy_serial"))})
            return {"ok": False, "reason": tr("package older than the one applied: possible replay attack")}
        out = {"ok": True, "serial": serial, "applied": [], "rejected": [], "skipped_ips": []}
        if serial == st.get("decoy_serial") or (now - issued).total_seconds() > DECOY_MAX_TTL_S:
            return out   # el mismo de antes, o uno viejo que nadie renovó: nada nuevo
        applied, disabled = st.setdefault("applied", {}), st.setdefault("disabled", {})
        legit_ips, legit_nets = _legit_sources()
        limit = issued + timedelta(seconds=DECOY_MAX_TTL_S)
        samples = None
        for v in (feed.get("vaccines") if isinstance(feed.get("vaccines"), list) else [])[:MAX_NEW_PER_UPDATE]:
            problem = _decoy_problem(v)
            vid = printable(str((v or {}).get("id", "?")))[:64] if isinstance(v, dict) else "?"
            if not problem and vid in disabled:
                continue
            if not problem:
                iocs = dict(v.get("iocs") or {})
                keep = []
                for ip in iocs.get("ips") or []:
                    addr = ipaddress.ip_address(str(ipaddress.ip_network(str(ip), strict=False).network_address))
                    if str(addr) in legit_ips or any(addr.version == n.version and addr in n for n in legit_nets):
                        out["skipped_ips"].append(str(addr))   # legítima AQUÍ: un señuelo no la bloquea en este host
                        continue
                    keep.append(str(addr))
                v = {**v, "iocs": {**iocs, "ips": keep}}
                if samples is None:
                    samples = _host_samples()
                status, reason = validate(v, samples)
            else:
                status, reason = "hostile", problem
            if status != "valid":
                out["rejected"].append({"id": vid, "status": status, "reason": reason})
                if status == "hostile":
                    response.record({"kind": "vaccine_rejected", "sev": "high",
                                     "detail": tr("vaccine {vid} {status} on this host", vid=vid, status=status),
                                     "result": reason})
                continue
            exp = consensus._parse(v.get("expires"))
            applied[vid] = {"version": v.get("version") if type(v.get("version")) is int else 0,
                            "description": str(v.get("description") or "")[:500], "attack": v.get("attack") or [],
                            "iocs": v["iocs"], "rules": [], "expires": _iso(min(exp, limit) if exp else limit),
                            "applied_at": _iso(now), "channel": "decoy", "key": d["decoy_key"]}
            out["applied"].append(vid)
        if out["applied"]:
            response.record({"kind": "vaccine_applied", "detail": tr("decoy channel: {n} vaccine(s) applied ({ids})",
                                                                     n=len(out["applied"]),
                                                                     ids=", ".join(out["applied"])[:200])})
        st["decoy_serial"], st["decoy_delegation_serial"] = serial, d["serial"]
        _save(st)
    _reset_index()
    return out


def decoy_due(now: datetime | None = None) -> bool:
    if not ASL_PUBKEY:   # canal cerrado: ni un hilo por barrido para nada
        return False
    last = _parse(_load().get("decoy_last_check"))
    return last is None or ((now or _now()) - last).total_seconds() >= DECOY_EVERY_S


def update_safely() -> None:
    """Para el hilo de guardia: nada de esto puede tumbar la defensa local."""
    steps = [update, update_auto] if due() else []
    if decoy_due():
        steps.append(update_decoy)
    for step in steps:
        try:
            step()
        except Exception as e:
            response.record({"kind": "vaccine_error", "detail": tr("vaccine update failed ({name})",
                                                                   name=type(e).__name__)})


def due(now: datetime | None = None) -> bool:
    if not ASL_PUBKEY:   # canal cerrado: ni un hilo por barrido para nada
        return False
    last = _parse(_load().get("last_check"))
    return last is None or ((now or _now()) - last).total_seconds() >= UPDATE_EVERY_S


# ── lo que aplica ────────────────────────────────────────────────────────────
_index: dict = {"mtime": None}


def _reset_index() -> None:
    _index["mtime"] = None


def _active() -> dict:
    """Vacunas vigentes, con sus indicadores listos para buscar. Se reconstruye si cambió el fichero."""
    try:
        mtime = statsig.sig(os.stat(_path()))
    except OSError:
        return {"ips": {}, "nets": [], "sha": {}, "rules": []}
    if _index["mtime"] == mtime:
        return _index["data"]
    ips, nets, sha, rules = {}, [], {}, []
    now = _now()
    for vid, v in (_load().get("applied") or {}).items():
        exp = _parse(v.get("expires")) if v.get("expires") else None
        if exp and exp <= now:
            continue
        iocs = v.get("iocs") or {}
        for raw in iocs.get("ips") or []:
            net = ipaddress.ip_network(str(raw), strict=False)
            if net.num_addresses == 1:
                ips[str(net.network_address)] = vid
            else:
                nets.append((net, vid))
        for h in iocs.get("sha256") or []:
            sha[h] = vid
        for r in v.get("rules") or []:
            rules.append((re.compile(r["regex"]), r, vid))
    data = {"ips": ips, "nets": nets, "sha": sha, "rules": rules}
    _index.update(mtime=mtime, data=data)
    return data


def _vaccine_for_ip(ip: str, active: dict) -> str | None:
    if ip in active["ips"]:
        return active["ips"][ip]
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    return next((vid for net, vid in active["nets"] if addr.version == net.version and addr in net), None)


def static_hits(text: str, sha256: str) -> list[dict]:
    """Coincidencias para el análisis estático, con la misma forma que las reglas propias."""
    active = _active()
    hits = []
    if sha256 in active["sha"]:
        vid = active["sha"][sha256]
        hits.append({"rule": f"vaccine-{vid}", "sev": "malicious", "vaccine": vid,
                     "why": tr("its sha256 is that of a known sample (vaccine {vid})", vid=vid)})
    for pattern, rule, vid in active["rules"]:
        if pattern.search(text):
            hits.append({"rule": f"vaccine-{vid}-{rule['id']}", "sev": rule["verdict"], "vaccine": vid,
                         "why": tr("rule of vaccine {vid}: {v}", vid=vid, v=printable(rule['id']))})
    return hits


def findings(known=()) -> list[dict]:
    """IPs de las vacunas conectadas ahora mismo, o tocando puertos de este host."""
    active = _active()
    if not (active["ips"] or active["nets"]):
        return []
    seen = {c.get("remote_ip") for c in recon.collect_connections() if c.get("state") == "ESTABLISHED"}
    seen |= set(sensors._scan_from_nft() or {})
    own = recon.local_ips()
    out = []
    for ip in sorted(i for i in seen if i and i not in own and i not in known):
        vid = _vaccine_for_ip(ip, active)
        if vid:
            out.append({"sev": "high", "kind": "intel_ip", "detail": tr("IP flagged by vaccine {vid}: {ip}",
                                                                        vid=vid, ip=ip),
                        "why": tr("another Arx saw it attack and ASL reviewed it"), "target": {"ip": ip},
                        "set": "intel_allow", "item": ip, "vaccine": vid, "fp_key": f"intel_ip|{ip}"})
    return out


def note_false_positive(vid: str | None) -> bool:
    """El operador desmintió algo de esta vacuna. A la tercera se retira sola (§12.4.5)."""
    if not vid:
        return False
    with config.locked("vaccines"):
        st = _load()
        applied = st.get("applied") or {}
        if vid not in applied:
            return False
        applied[vid]["false_positives"] = applied[vid].get("false_positives", 0) + 1
        gone = applied[vid]["false_positives"] >= FP_ROLLBACK
        if gone:
            st.setdefault("disabled", {})[vid] = {"at": _iso(_now()), "reason": tr("refuted {FP_ROLLBACK} times",
                                                                                   FP_ROLLBACK=FP_ROLLBACK)}
            del applied[vid]
        _save(st)
    _reset_index()
    if gone:
        response.record({"kind": "vaccine_rolled_back", "sev": "high",
                         "detail": tr("vaccine {vid} removed: the operator refuted it "
                                      "{FP_ROLLBACK} times", vid=vid, FP_ROLLBACK=FP_ROLLBACK)})
    return gone


def remove(vid: str) -> bool:
    with config.locked("vaccines"):
        st = _load()
        if vid not in (st.get("applied") or {}):
            return False
        del st["applied"][vid]
        st.setdefault("disabled", {})[vid] = {"at": _iso(_now()), "reason": tr("removed by the operator")}
        _save(st)
    _reset_index()
    response.record({"kind": "vaccine_removed", "detail": tr("vaccine {vid} removed by the operator",
                                                             vid=vid)})
    return True


# ── consola ──────────────────────────────────────────────────────────────────
def run(action: str = "list", vid: str | None = None) -> int:
    if action == "update":
        r = update()
        if not r.get("ok"):
            print(tr("No changes: {reason}", reason=r.get('reason')))
            # sin canal no es un fallo: la defensa local no depende de él
            return 0 if r.get("unavailable") else 1
        print(tr("✓ Package {serial}: {n} applied · {n2} rejected · {n3} removed · {n4} waiting",
                 serial=r['serial'], n=len(r['applied']), n2=len(r['rejected']), n3=len(r['revoked']),
                 n4=len(r['waiting'])))
        for x in r["rejected"]:
            print(f"  ✗ {x['id']}: {x['status']} — {x['reason']}")
        return 0
    if action == "remove":
        if remove(str(vid)):
            print(tr("✓ Vaccine {vid} removed. It will not apply again on its own.", vid=vid))
            return 0
        print(tr("No applied vaccine with id '{vid}'.", vid=printable(vid)))
        return 1
    st = _load()
    applied = st.get("applied") or {}
    print(tr("\n▸ Arx: vaccines"))
    if not ASL_PUBKEY and not applied:
        print(tr("  The channel is not open yet: the ASL public key is missing. Local defense does "
                 "not depend on it.\n"))
        return 0
    print(tr("  package        {serial}  ·  issued {v}  ·  last check {v2}",
             serial=st.get('serial', '—'), v=str(st.get('issued') or '—')[:16],
             v2=str(st.get('last_check') or '—')[:16]))
    if st.get("decoy_serial") or st.get("decoy_last_check"):
        print(tr("  decoys         package {serial}  ·  last check {v}", serial=st.get("decoy_serial", "—"),
                 v=str(st.get("decoy_last_check") or "—")[:16]))
    print(tr("  applied        {n}", n=len(applied)))
    for k, v in applied.items():
        iocs = v.get("iocs") or {}
        print(tr("    {k} v{version}: {n} IPs · {n2} hashes · {n3} rules · {v}",
                 k=k + (tr(" (decoys, until {t})", t=str(v.get("expires") or "")[:16]) if v.get("channel") == "decoy"
                        else ""), version=v.get('version'), n=len(iocs.get('ips') or []),
                 n2=len(iocs.get('sha256') or []), n3=len(v.get('rules') or []),
                 v=printable(v.get('description', ''))[:60]))
    for k, v in (st.get("rejected") or {}).items():
        print(tr("  rejected       {k}: {status}: {reason}",
                 k=k, status=v.get('status'), reason=v.get('reason')))
    for k, v in (st.get("disabled") or {}).items():
        print(tr("  removed        {k}: {reason}", k=k, reason=v.get('reason')))
    print()
    return 0
