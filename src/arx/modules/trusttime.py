"""Arx · trusttime: una hora que el reloj del sistema no puede llevar atrás (0.1.2 · lim-confianza, L3-4).

Qué asegura: que la caducidad de una llave o de una firma se juzga con una hora de fiar, aunque el reloj del sistema
vaya atrás (también por NTP, que va sin autenticar); rpm 4.x ni siquiera mira la caducidad.

La hora de confianza es el MÁXIMO de la del sistema y de las horas FIRMADAS que Arx ha visto (como el «roughtime» de
Google/Cloudflare, pero sin red ni terceros: la fecha firmada de los InRelease de la distribución, la creación de sus
firmas, la emisión de los paquetes de vacunas firmados por la maestra). Nunca baja. Lo que se juzga por caducidad
(las subclaves que se dejan en la base de rpm, la frescura de las revocaciones) usa esta hora, y un reloj del sistema
que va por detrás de lo firmado se dice (`clock_behind`).

Lo que no hace: adelantar la hora más de lo que dicen las firmas (una firma «del futuro», más de un día, no cuenta), ni
fiarse de nada sin firma.

Revisión B2: trusttime.json lo puede borrar root (y con él la marca). La marca también va al registro encadenado
(`trusttime_mark`, cuando sube más de MARK_LOG_S desde la última anotada) y, al arrancar, vale el máximo de las dos; el
fichero lo vigila el gate (un cambio que el guardián no anuncia es un aviso crítico).
"""
from __future__ import annotations

import threading
import time

from arx import config
from arx.i18n import tr

STATE = "trusttime.json"
FUTURE_MAX_S = 86400          # una hora firmada más adelantada que esto respecto al reloj no se cree (se anota aparte)
BEHIND_ALERT_S = 6 * 3600     # el reloj del sistema por detrás de lo firmado más que esto: aviso
MARK_LOG_S = 3600             # la marca va al registro cuando sube al menos esto desde la última anotada
_lock = threading.Lock()
_mem: dict = {"t": None, "path": None, "logged": 0.0}


def _path():
    return config.state_dir() / STATE


def _logged_mark() -> float:
    # revisión de L3 (R1): el MÁXIMO de todas las marcas, no la última (una línea añadida después con una hora menor no
    # baja nada); una «del futuro» respecto a este reloj no cuenta
    try:
        from arx.modules import logchain, response
        objs = logchain.records(response._incidents_path(), ("trusttime_mark",), 16 * 1024 * 1024)
    except Exception:  # noqa: BLE001 - sin registro legible, solo el fichero
        return 0.0
    import time as _time
    limit = _time.time() + FUTURE_MAX_S
    ts = [float(o["t"]) for o in objs if isinstance(o.get("t"), (int, float)) and 0 < o["t"] <= limit]
    return max(ts) if ts else 0.0


def _filed_vouched() -> bool:
    """¿Da el gate por bueno trusttime.json tal como está? (sin gate con cuentas, sí, como siempre). Uno escrito a mano
    con una hora del futuro pondría el suelo de las firmas por delante y todas caducarían."""
    try:
        from arx import accounts
        return bool(accounts.attested("trusttime"))
    except Exception as e:  # noqa: BLE001 - sin poder preguntarlo, no se da por bueno
        from arx.modules import vitals
        vitals.swallowed("trusttime._filed_vouched", e)
        return False


def mark() -> float:
    p = str(_path())
    with _lock:
        if _mem["t"] is not None and _mem["path"] == p:
            return _mem["t"]
    d = config.read_json(_path(), {})
    filed = float(d.get("t") or 0) if isinstance(d, dict) and isinstance(d.get("t"), (int, float)) else 0.0
    if filed and not _filed_vouched():
        filed = 0.0     # lo del fichero, solo si el gate lo da por bueno (lo escribe el guardián): si no, el registro
    logged = _logged_mark()
    with _lock:
        if _mem["t"] is None or _mem["path"] != p:
            _mem.update(t=max(filed, logged), path=p, logged=logged)
        return _mem["t"]


def observe(ts: float | None, source: str) -> bool:
    """Una hora firmada que Arx acaba de verificar (`source`: de dónde). Solo sube la marca; True si la subió."""
    if not isinstance(ts, (int, float)) or ts <= 0:
        return False
    local = time.time()
    if ts > local + FUTURE_MAX_S:
        return False
    cur = mark()
    if ts <= cur:
        pending = _unsaid["data"]
        if pending is not None and config.in_service():   # lo que el gate no tomó la vez anterior
            try:
                _write(pending)
            except OSError:
                pass
        return False
    with _lock:
        _mem["t"] = float(ts)
        log_it = ts - (_mem.get("logged") or 0.0) >= MARK_LOG_S
        if log_it:
            _mem["logged"] = float(ts)
    try:
        # el fichero lo escribe el guardián (y se lo dice al gate); otra orden de arx deja la marca en su memoria y en
        # el registro: un cambio en un fichero vigilado que no hace el guardián es un aviso crítico del gate
        if config.in_service():
            _write({"t": float(ts), "src": str(source)[:80], "seen_at": local})
    except OSError:
        pass
    if log_it:
        try:
            from arx.modules import response
            response.record({"kind": "trusttime_mark", "sev": "info", "t": float(ts), "src": str(source)[:80],
                             "fp_key": "trusttime_mark",
                             "detail": tr("trusted time raised by a signed timestamp ({src})", src=str(source)[:80])})
        except Exception:  # noqa: BLE001 - sin registro, la marca sigue en memoria y en el fichero
            pass
    return True


def _announce() -> None:
    try:
        from arx import accounts
        accounts.announce("trusttime")
    except Exception:  # noqa: BLE001 - sin gate con cuentas no hay a quién decírselo
        pass


_unsaid: dict = {"data": None}


def retry_pending() -> bool | None:
    """Lo que el gate no tomó la vez anterior, otra vez (revisión T1: el barrido lo pide antes de avisar). None si no
    queda nada pendiente; si no, si se escribió."""
    pending = _unsaid["data"]
    if pending is None or not config.in_service():
        return None
    return _write(pending)


def _write(data: dict) -> bool:
    """El fichero, solo si el gate tomó antes la huella de lo que se va a escribir (o no hay gate que mande); si no, queda
    pendiente (la marca sigue en memoria) y se vuelve a intentar en la observación siguiente."""
    try:
        import hashlib
        from arx import accounts
        said = accounts.announce_intent("trusttime", hashlib.sha256(config.serialized(data)).hexdigest())
    except Exception:  # noqa: BLE001 - sin gate con cuentas no hay a quién decírselo
        said = "none"
    if said == "wait":
        _unsaid["data"] = data
        return False
    _unsaid["data"] = None
    config.write_json(_path(), data)
    _announce()
    return True


def now() -> float:
    """La hora con que se juzga una caducidad: nunca antes de lo que ya se vio firmado."""
    return max(time.time(), mark())


def findings() -> list[dict]:
    """El reloj del sistema por detrás de una hora firmada ya vista (manipulado, o un reloj del hardware roto)."""
    behind = mark() - time.time()
    if behind <= BEHIND_ALERT_S:
        return []
    d = config.read_json(_path(), {})
    return [{"sev": "high", "kind": "clock_behind", "item": "clock",
             "detail": tr("the system clock is {h} h behind a signed time Arx already saw ({src})", h=int(behind // 3600),
                          src=str((d or {}).get("src") or "?")),
             "why": tr("Arx judges expiry with the signed time, not this clock"),
             "target": {"behind_s": int(behind)}, "fp_key": "clock_behind"}]
