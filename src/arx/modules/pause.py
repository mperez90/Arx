"""Arx · pause: una pausa de mantenimiento con plazo (rc14).

Para trabajar en el servidor (actualizar paquetes, cambiar configuraciones, reiniciar servicios) sin que Arx congele
lo que haces. Durante la pausa Arx:

  · SIGUE mirando y apuntándolo todo en el registro sellado, y sigue latiendo hacia sus testigos;
  · no actúa sobre lo que solo es nuevo o ambiguo (el modo observar) y el operador IA no ejecuta nada;
  · SIGUE conteniendo lo inequívoco (una intrusión confirmada, ransomware, una shell inversa, fuerza bruta);
  · avisa por todos los canales al empezar y al terminar.

Tiene plazo: como mucho MAX_S (4 h). Al vencer, Arx vuelve solo al modo que tenía; nadie tiene que acordarse.
Empezarla afloja (permiso «maintain», con clave y código); terminarla antes (`arx resume`) endurece y no pide nada.
Para apagar Arx de verdad está `arx protect unlock` y la parada del servicio, aparte.
"""
from __future__ import annotations

import re
import threading
import time

from arx import config
from arx.i18n import tr
from arx.modules import treeops

MAX_S = 4 * 3600
MIN_S = 5 * 60
_DUR = re.compile(r"^(\d{1,4})\s*([mh]?)$")
_lock = threading.Lock()


def _path():
    return config.state_dir() / "pause.json"


def parse(text: str) -> int | None:
    """«90», «90m», «2h» → segundos (entre 5 min y 4 h); None si no vale."""
    m = _DUR.match(str(text or "").strip().lower())
    if not m:
        return None
    s = int(m.group(1)) * (3600 if m.group(2) == "h" else 60)
    return s if MIN_S <= s <= MAX_S else None


def _record(kind: str, sev: str, detail: str, **extra) -> None:
    try:
        from arx.modules import response
        response.record({"kind": kind, "sev": sev, "detail": detail[:400], **extra})
    except Exception:  # noqa: BLE001 - el registro no para la pausa
        pass


def _notify(text: str) -> None:
    try:
        from arx import notify
        notify.send(text, config.load_config(), budget_s=20)
    except Exception:  # noqa: BLE001
        pass


def _hhmm(t: float) -> str:
    return time.strftime("%H:%M", time.gmtime(t))


def _live(p: dict, now: float) -> bool:
    """C2-2: ¿sigue la pausa? Con su plazo en tiempo observado (obstime, que guarda su contador en el estado): ningún
    cambio de la pared la alarga ni la acorta. Una marca de otra época (no se sabe cuánto pasó) la da por acabada. Una
    pausa de antes de esto, sin marca: con la pared, pero nunca antes de que empezara ni más de MAX_S."""
    from arx import obstime
    if isinstance(p.get("deadline"), dict):
        left = obstime.remaining(p["deadline"])
        return left is not None and 0 < left <= MAX_S + obstime.ROUNDED
    try:
        until, at = float(p["until"]), float(p.get("at") or 0.0)
    except (KeyError, TypeError, ValueError):
        return False
    return at <= now < until and until - now <= MAX_S


def standing(now: float | None = None) -> bool:
    """¿Hay una pausa sin vencer en el disco? Solo leer: no la cierra ni pregunta por ella."""
    p = config.read_json(_path(), {}) or {}
    return isinstance(p, dict) and bool(p.get("until")) and _live(p, time.time() if now is None else now)


def active(now: float | None = None) -> dict | None:
    """La pausa en curso, o None. Una pausa vencida se cierra aquí (una vez): se apunta y se avisa."""
    now = time.time() if now is None else now
    p = config.read_json(_path(), {}) or {}
    if not isinstance(p, dict) or not p.get("until"):
        return None
    if _live(p, now):
        # revisión 0.1.2 (01-H2): pause.json lo puede escribir root. Con el gate mandando, solo vale la pausa que
        # alguien con «maintain» empezó (su comando se lo anunció al gate); otra se ignora y, si sigue ahí, se avisa
        from arx import accounts
        if accounts.attested("pause", now):
            return p
        if accounts.unattested_alarm("pause", now):
            if accounts.attest_silent():   # O4: no es «a mano», es que el gate no contesta
                _record("self_tamper", "high", tr("Arx's gate is not answering: the maintenance pause it has not seen is "
                                                   "ignored until it is back ({cmd})", cmd=accounts.gate_fix()))
            else:
                _record("self_tamper", "crit", tr("a maintenance pause was written into pause.json without an Arx "
                                                   "account ({by}, until {t} UTC): Arx ignores it and keeps acting",
                                                   by=str(p.get("by") or "?")[:40], t=_hhmm(float(p["until"]))))
                _notify(tr("🚨 Arx: someone wrote a maintenance pause by hand, without an Arx account. Arx ignores it "
                           "and keeps acting. A pause is started with  sudo arx pause  (an account with «maintain»)."))
        return None
    with _lock, config.locked("pause"):
        p = config.read_json(_path(), {}) or {}
        if not p.get("until") or _live(p, now):
            return p if p.get("until") else None
        try:
            treeops.remove(_path())
        except OSError:
            return None   # ya no vale; quien la quite lo registra y lo avisa
    _record("arx_resumed", "info", tr("maintenance pause over: Arx acts again as before"), by="plazo",
            paused_by=p.get("by"))
    _notify(tr("▶ Arx: the maintenance pause is over; it acts again as before."))
    return None


def start(seconds: int, reason: str, by: str, now: float | None = None) -> tuple[bool, str]:
    now = time.time() if now is None else now
    if not MIN_S <= int(seconds) <= MAX_S:
        return False, tr("a pause lasts between 5 minutes and 4 hours")
    reason = " ".join(str(reason or "").split())[:200]
    from arx import obstime
    # la hora de pared, para enseñarla; lo que manda es el plazo en tiempo observado (C2-2)
    p = {"at": now, "until": now + int(seconds), "deadline": obstime.deadline(int(seconds)), "by": str(by)[:80],
         "reason": reason}
    with _lock, config.locked("pause"):
        config.write_json(_path(), p)
    detail = tr("maintenance pause until {t} UTC by {by}: {why}", t=_hhmm(p["until"]), by=by, why=reason or "—")
    _record("arx_paused", "med", detail, by=by, until=p["until"], reason=reason)
    _notify(tr("⏸ Arx: {d}. It keeps watching and still contains the unequivocal; it does not act on what is only "
               "new. If it wasn't you, end it now: /resume here or  arx resume  on the server", d=detail))
    return True, tr("⏸ Paused until {t} UTC (it resumes on its own). Arx keeps watching and recording, and still "
                    "contains a confirmed intrusion, ransomware or a reverse shell; it does not act on what is only "
                    "new. End it earlier with  arx resume", t=_hhmm(p["until"]))


def end(by: str, now: float | None = None) -> tuple[bool, str]:
    """Terminar antes: endurece, no pide nada."""
    if active(now) is None:
        return False, tr("Arx is not paused.")
    with _lock, config.locked("pause"):
        try:
            treeops.remove(_path())
        except OSError as e:
            return False, tr("⚠ The maintenance pause goes on: pause.json could not be removed ({err}).",
                             err=e.strerror or type(e).__name__)
    _record("arx_resumed", "info", tr("maintenance pause ended early by {by}", by=by), by=by)
    _notify(tr("▶ Arx: {by} ended the maintenance pause; it acts again as before.", by=by))
    return True, tr("▶ Pause over: Arx acts again as before.")


def status_line(now: float | None = None) -> str | None:
    p = active(now)
    if not p:
        return None
    return tr("⏸ Maintenance pause until {t} UTC ({by}: {why}) · only the unequivocal is contained · "
              "arx resume", t=_hhmm(float(p["until"])), by=p.get("by") or "?", why=p.get("reason") or "—")
