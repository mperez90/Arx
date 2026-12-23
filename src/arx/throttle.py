"""Arx · throttle — los fallos de autenticación, por quién y por dónde, con retroceso (revisión 0.1.2, 01-M1 y 01-M3)

Hasta la 0.1.1 cada cuenta tenía UN contador: cinco códigos malos desde cualquier canal (Telegram, la consola, `arx
remote`) dejaban a esa cuenta 15 minutos sin poder autenticarse en ningún sitio, la terminal incluida. Quien controlara
un chat dejaba al superadmin sin veto repitiéndolo cada cuarto de hora (PoC A de la auditoría). Y al revés: cinco
intentos cada 15 minutos, para siempre, son ~40 % al año de acertar un código de 6 dígitos.

Aquí el estado es de cada (cuenta, canal): un canal no bloquea a otro. Dentro de un canal:

  · los FREE primeros fallos seguidos no esperan (un dedo torpe). Los que ya se gastaron por otro camino de la misma
    cuenta cuentan aquí (free_spent): son FREE por cuenta, no por contador. La espera sigue siendo de cada canal: solo
    empieza con un fallo suyo, y lo que pase en otro la adelanta (BASE_S), nunca la alarga;
  · cada fallo más dobla la espera: 30 s, 1, 2, 4, 8 min… hasta CAP_S. Nunca un bloqueo fijo: pasada la espera se
    prueba otra vez, y un acierto acaba la racha;
  · no más de WINDOW_MAX fallos en WINDOW_DAYS días, se acierte entre medias o no (NIST SP 800-63B §5.2.2: como mucho
    100 intentos fallidos; OWASP ASVS V2.2.1). Con eso, adivinar un código de 6 dígitos con sus dos vecinos queda en
    3·10⁻⁴ por canal y mes. Al llegar, el canal se cierra para esa cuenta hasta que los fallos salen de la ventana o
    alguien lo reabre en el servidor. La terminal local no tiene este tope (`hard=False`): es la vía del dueño en el servidor, y
    cerrarla lo dejaría fuera.

Funciones puras sobre un dict pequeño (`{"streak": n, "until": t, "days": {"AAAAMMDD": n}}`) que guarda quien llama:
las cuentas en accounts.json, el gate en su memoria, la consola en su fichero.
"""
from __future__ import annotations

import calendar
import time

FREE = 3
BASE_S = 30
CAP_S = 15 * 60
WINDOW_DAYS = 30
WINDOW_MAX = 100
DAY_S = 86400


def wait_after(streak: int) -> int:
    """Segundos de espera tras el fallo número `streak` de una racha."""
    if streak <= FREE:
        return 0
    return int(min(CAP_S, BASE_S * 2 ** min(streak - FREE - 1, 16)))


def _day(t: float) -> str:
    return time.strftime("%Y%m%d", time.gmtime(t))


def _window(entry: dict, now: float) -> dict:
    """Los días de la ventana (los de antes se olvidan aquí: el estado no crece)."""
    days = entry.get("days")
    if not isinstance(days, dict):
        return {}
    first = _day(now - (WINDOW_DAYS - 1) * DAY_S)
    return {d: int(n) for d, n in days.items() if isinstance(d, str) and d >= first and isinstance(n, int) and n > 0}


def recent(entry: dict | None, now: float) -> int:
    """Fallos en los últimos WINDOW_DAYS días."""
    return sum(_window(entry or {}, now).values())


def blocked(entry: dict | None, now: float, hard: bool = True) -> tuple[str, int] | None:
    """None si se puede probar ahora. Si no: («closed», segundos hasta que se reabre solo) o («wait», segundos)."""
    entry = entry or {}
    if hard:
        days = _window(entry, now)
        total = sum(days.values())
        if total >= WINDOW_MAX:
            # se reabre cuando salen de la ventana los días más viejos que sobran
            over, left = total - WINDOW_MAX + 1, CAP_S
            for d in sorted(days):
                over -= days[d]
                if over <= 0:
                    try:
                        start = calendar.timegm(time.strptime(d, "%Y%m%d"))
                    except ValueError:   # un día que no es una fecha (el fichero lo puede escribir cualquiera con root)
                        break
                    left = int(start + WINDOW_DAYS * DAY_S - now) + 1
                    break
            return "closed", max(1, left)
    try:
        until = float(entry.get("until") or 0)
    except (TypeError, ValueError):
        until = 0.0
    if now < until:
        return "wait", int(until - now) + 1
    return None


def free_spent(others, now: float) -> int:
    """Cuántos de los FREE se gastaron ya en `others` (los demás contadores de la cuenta que los comparten): los fallos de
    sus rachas de hoy y de ayer. Más atrás no cuentan: una racha que nadie acabó no los quita para siempre."""
    first, n = _day(now - DAY_S), 0
    for e in others:
        if not isinstance(e, dict):
            continue
        try:
            streak = max(0, int(e.get("streak") or 0))
        except (TypeError, ValueError):
            continue
        n += min(streak, sum(v for d, v in _window(e, now).items() if d >= first))
    return min(FREE, n)


def fail(entry: dict, now: float, spent: int = 0) -> int:
    """Apunta un fallo en `entry` (lo modifica). Devuelve la espera que empieza, en segundos. `spent`: los intentos libres
    que ya se gastaron por otro camino de la misma cuenta (free_spent)."""
    try:
        streak = max(0, int(entry.get("streak") or 0)) + 1
    except (TypeError, ValueError):
        streak = 1
    days = _window(entry, now)
    today = _day(now)
    days[today] = days.get(today, 0) + 1
    wait = wait_after(streak) or (BASE_S if streak + spent > FREE else 0)
    entry.update(streak=streak, until=now + wait if wait else 0, days=days)
    return wait


def ok(entry: dict) -> None:
    """Un acierto: acaba la racha y la espera. Los fallos de la ventana siguen contando."""
    if entry.get("streak") or entry.get("until"):
        entry.update(streak=0, until=0)


def join(entry: dict, other: dict, now: float) -> None:
    """Los fallos de `other`, sumados a `entry` (lo modifica): los días, hasta WINDOW_MAX; la racha y la espera, la mayor
    (la espera, como mucho CAP_S desde ahora)."""
    days = _window(entry, now)
    for d, n in _window(other, now).items():
        days[d] = min(WINDOW_MAX, days.get(d, 0) + n)

    def num(e: dict, key: str) -> float:
        try:
            return max(0.0, float(e.get(key) or 0))
        except (TypeError, ValueError):
            return 0.0
    entry.update(streak=int(min(WINDOW_MAX, max(num(entry, "streak"), num(other, "streak")))),
                 until=max(num(entry, "until"), min(num(other, "until"), now + CAP_S)), days=days)


def clear(entry: dict) -> None:
    """Reabrir a mano (en el servidor, con una cuenta): todo a cero."""
    entry.clear()
