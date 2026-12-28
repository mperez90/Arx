"""Arx · intel — reputación de las IP con AbuseIPDB (tu clave) y, solo si lo activas tú, reportar lo que Arx bloqueó.

Consultar (`arx intel abuseipdb --key-stdin`): la IP de un acceso o de un ataque se consulta en AbuseIPDB y su
reputación (porcentaje de confianza de abuso, número de reportes, país, uso) acompaña al aviso y al expediente del
operador IA. Nunca decide sola: un dato de fuera pesa poco. Solo IP públicas, caché de 24 h por IP y un presupuesto
diario (el plan gratuito de AbuseIPDB da 1.000 consultas al día). La defensa nunca espera: las consultas van en un hilo;
el aviso espera como mucho un segundo y medio a que llegue la respuesta.

Reportar (`arx intel abuseipdb --report on`, APAGADO por defecto): lo que Arx bloqueó por fuerza bruta, escaneo o
credencial adivinada se reporta a AbuseIPDB con su categoría y un comentario genérico. Antes de activarlo, Arx te dice
qué sale de tu servidor: la IP atacante, la categoría, la hora y ese comentario; nunca el nombre del servidor, las
cuentas, rutas ni nada tuyo. Lo que reportas pasa a una base pública y afecta a terceros: una IP de un cliente tuyo que
se equivocó de contraseña quedaría marcada. Una IP se reporta como mucho una vez al día.
"""
from __future__ import annotations

import ipaddress
import json
import queue
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from arx import __version__, config
from arx.i18n import tr

API = "https://api.abuseipdb.com/api/v2"
TIMEOUT_S = 4.0
CACHE_TTL_S = 24 * 3600
REPORT_EVERY_S = 24 * 3600
MISS_TTL_S = 15 * 60           # una IP que no se pudo consultar no se vuelve a pedir en cada barrido
KEY_PAUSE_S = 6 * 3600         # 401/403: la clave no vale; reintentar cada pocos segundos solo quema la cuota
RATE_PAUSE_S = 3600            # 429 sin Retry-After
NET_PAUSES = (60, 300, 900, 3600)   # 3 fallos seguidos de red o del servidor: espera creciente
KEY_WARN_EVERY_S = 24 * 3600
DAILY_CHECKS = 500
WAIT_S = 1.5
SECRET = "abuseipdb_key"
HIGH_SCORE = 75
# AbuseIPDB: 4 DDoS · 5 FTP brute force · 14 port scan · 15 hacking · 18 brute force · 21 web app attack · 22 SSH
CATEGORIES = {
    ("auth_bruteforce", "ssh"): (18, 22), ("auth_bruteforce", "ftp"): (5, 18), ("auth_bruteforce", "http"): (18, 21),
    ("auth_bruteforce", "smb"): (18,), ("auth_bruteforce", "pg"): (18,), ("auth_bruteforce", None): (18,),
    ("auth_bruteforce", "form"): (18, 21),
    ("credential_guessed", None): (18, 15), ("port_scan", None): (14,),
}
COMMENT = {"auth_bruteforce": "brute force against {svc}", "credential_guessed": "brute force against {svc}",
           "port_scan": "port scan"}
IP_KINDS = ("auth_bruteforce", "port_scan", "intel_ip", "login_users", "service_login_new", "credential_guessed",
            "reverse_shell", "egress_profile", "data_out")

_lock = threading.Lock()
_jobs: queue.Queue = queue.Queue(maxsize=200)
_worker: list[threading.Thread | None] = [None]
_done = threading.Condition()


def settings(cfg: dict | None = None) -> dict:
    cfg = config.load_config() if cfg is None else cfg
    a = ((cfg.get("intel") or {}).get("abuseipdb") or {}) if isinstance(cfg.get("intel"), dict) else {}
    from arx.modules import destkeys
    return {"enabled": bool(key() or destkeys.waiting("intel.abuseipdb")) and not a.get("off"),
            "report": bool(a.get("report")),
            "daily_checks": int(a.get("daily_checks") or DAILY_CHECKS)}


def key() -> str | None:
    """La llave de AbuseIPDB, si es la que avaló una cuenta (selfprotect.dest_secret_ok); si no, ninguna."""
    from arx.modules import destkeys
    return destkeys.get("intel.abuseipdb")


def public_ip(ip) -> str | None:
    try:
        a = ipaddress.ip_address(str(ip).removeprefix("::ffff:"))
    except ValueError:
        return None
    return str(a) if a.is_global else None


def _state_path():
    return config.state_dir() / "intel.json"


def _load() -> dict:
    st = config.read_json(_state_path(), {}) or {}
    st.setdefault("cache", {})
    st.setdefault("reported", {})
    st.setdefault("day", {})
    st.setdefault("miss", {})
    return st


def pause(now: float | None = None) -> dict | None:
    """La pausa en vigor tras un rechazo (clave, límite de AbuseIPDB o red): {until, why} o None."""
    now = time.time() if now is None else now
    st = _load()
    until = st.get("pause_until")
    if isinstance(until, (int, float)) and until > now:
        return {"until": until, "why": st.get("pause_why") or "net"}
    return None


def clear_pause() -> None:
    """Al guardar una clave nueva: se vuelve a intentar ya."""
    with _lock:
        st = _load()
        for k in ("pause_until", "pause_why", "fails"):
            st.pop(k, None)
        st["miss"] = {}
        config.write_json(_state_path(), st)


def _wait_s(value) -> float | None:
    """Retry-After en segundos (lo que usa AbuseIPDB); acotado a un día."""
    try:
        return max(60.0, min(86400.0, float(value)))
    except (TypeError, ValueError):
        return None


def _failed(ip: str | None, now: float, code: int | None, retry_after=None) -> None:
    """Un fallo de AbuseIPDB. La IP queda un rato sin volver a pedirse; un 401/403 (la clave no vale) o un 429
    (límite) pausan todo; la red o el servidor, tras tres fallos seguidos, con espera creciente."""
    warn = False
    with _lock:
        st = _load()
        if ip:
            st["miss"][ip] = now
            if len(st["miss"]) > 2000:
                for old in sorted(st["miss"], key=st["miss"].get)[:500]:
                    st["miss"].pop(old, None)
        if code in (401, 403):
            st["pause_until"], st["pause_why"] = now + KEY_PAUSE_S, "key"
            last = st.get("key_warned")
            warn = not isinstance(last, (int, float)) or now - last >= KEY_WARN_EVERY_S
            if warn:
                st["key_warned"] = now
        elif code == 429:
            st["pause_until"], st["pause_why"] = now + (_wait_s(retry_after) or RATE_PAUSE_S), "rate"
        else:
            n = int(st.get("fails") or 0) + 1
            st["fails"] = n
            if n >= 3:
                st["pause_until"] = now + NET_PAUSES[min(n - 3, len(NET_PAUSES) - 1)]
                st["pause_why"] = "net"
        config.write_json(_state_path(), st, soft=True)
    if warn:  # una vez al día: sin esto la reputación se apaga en silencio
        from arx.modules import response
        response.record({"kind": "intel_key_rejected", "sev": "med",
                         "detail": tr("AbuseIPDB rejected the key (HTTP {code}): checks paused. Save a valid one "
                                      "with  arx intel abuseipdb --key", code=code)})


def _ok() -> None:
    with _lock:
        st = _load()
        if st.get("fails") or st.get("pause_until"):
            for k in ("pause_until", "pause_why", "fails"):
                st.pop(k, None)
            config.write_json(_state_path(), st, soft=True)


def _skip(st: dict, ip: str, now: float) -> bool:
    """No merece la pena pedirla: en pausa o fallida hace poco."""
    until = st.get("pause_until")
    if isinstance(until, (int, float)) and until > now:
        return True
    m = st["miss"].get(ip)
    return isinstance(m, (int, float)) and 0 <= now - m < MISS_TTL_S


def cached(ip: str, now: float | None = None) -> dict | None:
    now = time.time() if now is None else now
    e = _load()["cache"].get(ip)
    # C2-5: una respuesta guardada «del futuro» (la pared atrás) no vale: se vuelve a preguntar
    return e if isinstance(e, dict) and 0 <= now - e.get("at", 0) < CACHE_TTL_S else None


def _http(method: str, path: str, params: dict) -> dict:
    data = None
    have = key()
    if not have:            # la guarda el gate y ahora no la da: sin ella no se pregunta
        raise OSError("the AbuseIPDB key is not available")
    url = f"{API}/{path}"
    if method == "GET":
        url += "?" + urllib.parse.urlencode(params)
    else:
        data = urllib.parse.urlencode(params, doseq=False).encode()
    req = urllib.request.Request(url, data=data, method=method, headers={
        "Key": have, "Accept": "application/json", "User-Agent": f"arx/{__version__}"})
    with urllib.request.urlopen(req, timeout=TIMEOUT_S) as r:  # noqa: S310 (URL fija, https)
        return json.loads(r.read(256 * 1024) or b"{}")


def check(ip: str, now: float | None = None, http=None) -> dict | None:
    """La reputación de una IP pública (de la caché si es reciente). None si no se puede o no se debe consultar."""
    now = time.time() if now is None else now
    ip = public_ip(ip)
    if not ip or not settings()["enabled"]:
        return None
    hit = cached(ip, now)
    if hit:
        return hit
    day = time.strftime("%Y-%m-%d", time.gmtime(now))
    with _lock:
        st = _load()
        if _skip(st, ip, now):
            return None
        used = int(st["day"].get(day, 0))
        if used >= settings()["daily_checks"]:
            return None   # presupuesto del día gastado: sin reputación, la defensa sigue igual
        st["day"] = {day: used + 1}
        config.write_json(_state_path(), st, soft=True)
    try:
        data = (http or _http)("GET", "check", {"ipAddress": ip, "maxAgeInDays": 90}).get("data") or {}
    except urllib.error.HTTPError as e:
        e.close()
        _failed(ip, now, e.code, e.headers.get("Retry-After") if e.headers else None)
        return None
    except (urllib.error.URLError, OSError, ValueError, TimeoutError):
        _failed(ip, now, None)
        return None
    _ok()
    rep = {"at": now, "score": int(data.get("abuseConfidenceScore") or 0), "reports": int(data.get("totalReports") or 0),
           "country": str(data.get("countryCode") or "")[:2], "usage": str(data.get("usageType") or "")[:40],
           "tor": bool(data.get("isTor"))}
    with _lock:
        st = _load()
        st["miss"].pop(ip, None)
        st["cache"][ip] = rep
        if len(st["cache"]) > 5000:
            for old in sorted(st["cache"], key=lambda k: st["cache"][k].get("at", 0))[:1000]:
                st["cache"].pop(old, None)
        config.write_json(_state_path(), st, soft=True)
    return rep


def _ip_of(finding: dict) -> str | None:
    t = finding.get("target") if isinstance(finding.get("target"), dict) else {}
    ip = t.get("ip") or str(t.get("user") or "").partition("@")[2]
    return public_ip(ip) if ip else None


# ── en segundo plano ─────────────────────────────────────────────────────────
def _work() -> None:
    while True:
        job = _jobs.get()
        try:
            if job[0] == "check":
                check(job[1])
            elif job[0] == "report":
                report(job[1])
        except Exception:  # noqa: BLE001 - un fallo de la red nunca tumba el hilo
            pass
        finally:
            with _done:
                _done.notify_all()


def _enqueue(job: tuple) -> None:
    if _worker[0] is None or not _worker[0].is_alive():
        _worker[0] = threading.Thread(target=_work, name="arx-intel", daemon=True)
        _worker[0].start()
    try:
        _jobs.put_nowait(job)
    except queue.Full:
        pass


def prefetch(findings: list[dict]) -> None:
    """Desde el barrido: las IP de los hallazgos se consultan ya, en otro hilo (el barrido no espera)."""
    try:
        if not settings()["enabled"]:
            return
    except Exception:  # noqa: BLE001
        return
    seen = set()
    st, now = _load(), time.time()
    for f in findings:
        if f.get("kind") in IP_KINDS and (ip := _ip_of(f)) and ip not in seen and not cached(ip) \
                and not _skip(st, ip, now):
            seen.add(ip)
            _enqueue(("check", ip))


def annotate(findings: list[dict], wait_s: float = WAIT_S) -> None:
    """Antes de avisar: la reputación de cada IP, si llegó (se espera como mucho `wait_s` en total)."""
    try:
        if not settings()["enabled"]:
            return
    except Exception:  # noqa: BLE001
        return
    deadline = time.monotonic() + wait_s
    for f in findings:
        ip = _ip_of(f) if f.get("kind") in IP_KINDS else None
        if not ip:
            continue
        rep = cached(ip)
        # fallida hace poco o en pausa: no llegará; el aviso no espera por nada
        while rep is None and time.monotonic() < deadline and not _skip(_load(), ip, time.time()):
            with _done:
                _done.wait(max(0.01, deadline - time.monotonic()))
            rep = cached(ip)
        if rep:
            f.setdefault("target", {})["reputation"] = {k: rep[k] for k in ("score", "reports", "country", "tor")}


def line(rep: dict | None) -> str | None:
    """Una línea para el aviso."""
    if not rep:
        return None
    extra = ", Tor" if rep.get("tor") else ""
    return tr("AbuseIPDB: {score}% abuse confidence, {n} reports{extra}{cc}", score=rep.get("score", 0),
              n=rep.get("reports", 0), extra=extra, cc=f", {rep['country']}" if rep.get("country") else "")


# ── reportar (solo si lo activas) ────────────────────────────────────────────
def categories_of(finding: dict) -> tuple[int, ...] | None:
    kind = finding.get("kind")
    svc = (finding.get("target") or {}).get("service")
    return CATEGORIES.get((kind, svc)) or CATEGORIES.get((kind, None))


def comment_of(finding: dict) -> str:
    """Genérico a propósito: ni el nombre del servidor, ni cuentas, ni rutas."""
    svc = str((finding.get("target") or {}).get("service") or "ssh").upper()
    return "Blocked by Arx (arx security agent): " + COMMENT.get(finding.get("kind"), "attack").format(svc=svc)


def _syn_only(finding: dict) -> bool:
    """0.1.2 · lim-red (L2-10): lo que solo tiene SYN (un escaneo, o una vacuna vista solo en la pista de SYN) lo puede
    mandar cualquiera con la IP de otro. El freno estaba en quien llama (response); aquí también, en el propio sumidero,
    para que ninguna otra vía lo reabra. La misma regla que `response.syn_only`, sin importarlo (ciclo)."""
    t = finding.get("target") if isinstance(finding.get("target"), dict) else {}
    return finding.get("kind") == "port_scan" or (finding.get("kind") == "intel_ip" and bool(t.get("syn_only")))


def queue_report(finding: dict) -> bool:
    """Desde la respuesta, tras bloquear: a la cola, si reportar está activado. Nunca bloquea a quien llama."""
    if _syn_only(finding):
        return False
    try:
        s = settings()
    except Exception:  # noqa: BLE001
        return False
    if not (s["enabled"] and s["report"] and categories_of(finding) and _ip_of(finding)):
        return False
    _enqueue(("report", {"kind": finding.get("kind"), "target": dict(finding.get("target") or {})}))
    return True


def _unmark(ip: str, at: float) -> None:
    with _lock:
        st = _load()
        if st["reported"].get(ip) == at:
            st["reported"].pop(ip, None)
            config.write_json(_state_path(), st, soft=True)


def report(finding: dict, now: float | None = None, http=None) -> bool:
    if _syn_only(finding):   # 0.1.2 · lim-red (L2-10)
        return False
    now = time.time() if now is None else now
    ip, cats = _ip_of(finding), categories_of(finding)
    if not (ip and cats):
        return False
    with _lock:
        st = _load()
        last = st["reported"].get(ip)
        if isinstance(last, (int, float)) and now - last < REPORT_EVERY_S:
            return False
        until = st.get("pause_until")
        if isinstance(until, (int, float)) and until > now:
            return False
        st["reported"][ip] = now
        if len(st["reported"]) > 5000:
            for old in sorted(st["reported"], key=st["reported"].get)[:1000]:
                st["reported"].pop(old, None)
        config.write_json(_state_path(), st, soft=True)
    try:
        (http or _http)("POST", "report", {"ip": ip, "categories": ",".join(str(c) for c in cats),
                                           "comment": comment_of(finding)})
    except urllib.error.HTTPError as e:
        e.close()
        if e.code in (401, 403, 429) or e.code >= 500:   # no llegó: que el siguiente bloqueo pueda reportarla
            _unmark(ip, now)
            _failed(None, now, e.code, e.headers.get("Retry-After") if e.headers else None)
        return False                                      # 422 (ya reportada hace poco, dato no válido): queda
    except (urllib.error.URLError, OSError, ValueError, TimeoutError):
        _unmark(ip, now)
        _failed(None, now, None)
        return False
    _ok()
    from arx.modules import response
    response.record({"kind": "intel_reported", "sev": "info", "detail": tr("reported to AbuseIPDB: {ip}", ip=ip),
                     "target": {"ip": ip, "categories": list(cats)}})
    return True
