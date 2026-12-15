"""Arx · trusttime: una hora que el reloj del sistema no puede llevar atrás (0.1.2 · lim-confianza, L3-4).

Límite que cierra: la caducidad de una llave o de una firma solo frena si la hora con que se juzga es de fiar. Un root
(o quien manipule NTP, que va sin autenticar) que retrasa el reloj vuelve a dar por vigente una subclave caducada o una
lista de revocaciones vencida. Y rpm 4.x ni siquiera mira la caducidad.

La hora de confianza es el MÁXIMO de la del sistema y de las horas FIRMADAS que Arx ha visto (como el «roughtime» de
Google/Cloudflare, pero sin red ni terceros: la fecha firmada de los InRelease de la distribución, la creación de sus
firmas, la emisión de los paquetes de vacunas firmados por la maestra). Nunca baja. Lo que se juzga por caducidad
(las subclaves que se dejan en la base de rpm, la frescura de las revocaciones) usa esta hora, y un reloj del sistema
que va por detrás de lo firmado se dice (`clock_behind`).

Lo que no hace: adelantar la hora más de lo que dicen las firmas (una firma «del futuro», más de un día, no cuenta), ni
fiarse de nada sin firma.
"""
from __future__ import annotations

import threading
import time

from arx import config
from arx.i18n import tr

STATE = "trusttime.json"
FUTURE_MAX_S = 86400          # una hora firmada más adelantada que esto respecto al reloj no se cree (se anota aparte)
BEHIND_ALERT_S = 6 * 3600     # el reloj del sistema por detrás de lo firmado más que esto: aviso
_lock = threading.Lock()
_mem: dict = {"t": None, "path": None}


def _path():
    return config.state_dir() / STATE


def mark() -> float:
    p = str(_path())
    with _lock:
        if _mem["t"] is None or _mem["path"] != p:
            d = config.read_json(_path(), {})
            _mem["t"] = float(d.get("t") or 0) if isinstance(d, dict) else 0.0
            _mem["path"] = p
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
        return False
    with _lock:
        _mem["t"] = float(ts)
    try:
        config.write_json(_path(), {"t": float(ts), "src": str(source)[:80], "seen_at": local})
    except OSError:
        pass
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
             "detail": tr("the system clock is {h} h behind a signed time Arx already saw ({src}): expired keys or "
                          "revocations would look valid again", h=int(behind // 3600),
                          src=str((d or {}).get("src") or "?")),
             "why": tr("turning the clock back is how an expired signing key is made to work; Arx judges expiry with "
                       "the signed time, not this clock"),
             "target": {"behind_s": int(behind)}, "fp_key": "clock_behind"}]
