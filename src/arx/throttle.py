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

Funciones puras sobre un dict pequeño (`{"e": época, "streak": n, "until": o, "days": {día: n}}`) que guarda quien llama:
las cuentas en accounts.json, el gate en su estado sellado, la consola en su fichero.

El tiempo de todo esto es el OBSERVADO (arx.obstime): el que ha pasado con la máquina encendida, no la hora de pared.
`now` es una lectura suya, (época, segundos) — obstime.reading(), o la base propia del gate (obstime.Own) —; un número
suelto vale como un reloj sin época (las pruebas). `until` y los días van en segundos y días observados de la época `e`.
Lo que lleva otra época (o ninguna: lo guardado con hora de pared antes de esto) no se puede medir con `now`: una espera
pasa a ser la máxima desde ahora (CAP_S) y los días conservan lo que los separa, con el más nuevo en hoy (`rebase`, que
quien guarda la entrada guarda también: pasa una vez). Sin lectura (None) nada se da por cumplido.
"""
from __future__ import annotations

import calendar
import math
import time
from typing import NamedTuple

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


class Moment(NamedTuple):
    """Una lectura del tiempo observado: la época de su base y los segundos en ella."""
    e: str
    o: float


NOWHERE = "?"      # la época de «no se sabe qué hora es»: nunca es la de nada


def _when(now) -> Moment:
    if now is None:
        return Moment(NOWHERE, 0.0)
    if isinstance(now, (tuple, list)):
        return Moment(str(now[0]), float(now[1]))
    return Moment("", float(now))


def _num(x) -> float:
    """Un número de una entrada (el fichero lo puede escribir cualquiera con root): finito y no negativo, o 0."""
    try:
        v = float(x or 0)
    except (TypeError, ValueError, OverflowError):
        return 0.0
    return v if math.isfinite(v) and v > 0 else 0.0


def _today(now: Moment) -> int:
    return int(now.o // DAY_S)


def _day(o: float) -> str:
    """El día observado de ese segundo, como se guarda."""
    return str(int(o // DAY_S))


def _ordinal(day) -> int | None:
    """El número de día de una clave de `days`; las de antes («AAAAMMDD»), el suyo. None si no es un día."""
    if not isinstance(day, str) or not day.isascii() or not day.isdigit() or len(day) > 8:
        return None
    if len(day) < 8:
        return int(day)
    try:
        return calendar.timegm(time.strptime(day, "%Y%m%d")) // DAY_S
    except (ValueError, OverflowError):
        return None


def _same(entry: dict, now: Moment) -> bool:
    return now.e != NOWHERE and entry.get("e", "") == now.e


def _window(entry, now) -> dict[int, int]:
    """Los días de la ventana, por su número (los de antes se olvidan aquí: el estado no crece). Uno por venir cuenta en
    hoy. De otra época: el más nuevo es hoy y los demás guardan su distancia, sin que ninguno se caiga por eso."""
    entry = entry if isinstance(entry, dict) else {}
    now, box = _when(now), entry.get("days")
    days: dict[int, int] = {}
    for d, n in box.items() if isinstance(box, dict) else ():
        k = _ordinal(d)
        if k is not None and isinstance(n, int) and not isinstance(n, bool) and n > 0:
            days[k] = days.get(k, 0) + n
    if not days:
        return {}
    today, out = _today(now), {}
    first = today - (WINDOW_DAYS - 1)
    same, newest = _same(entry, now), max(days)
    for k, n in days.items():
        if same:
            k = min(k, today)
            if k < first:
                continue
        else:
            k = max(first, k - newest + today)
        out[k] = out.get(k, 0) + n
    return out


def _until(entry, now: Moment) -> float:
    """Hasta cuándo espera, en el tiempo de `now` (0: no espera). Nunca más de CAP_S desde ahora."""
    entry = entry if isinstance(entry, dict) else {}
    until = _num(entry.get("until"))
    if not until:
        return 0.0
    return min(until, now.o + CAP_S) if _same(entry, now) else now.o + CAP_S


def rebase(entry: dict, now) -> bool:
    """La entrada, dicha en el tiempo de `now` (la modifica). True si cambió: quien la guarda tiene que guardarla, o una
    espera de otra época empezaría de nuevo en cada mirada."""
    now = _when(now)
    if not entry or now.e == NOWHERE:
        return False
    if _same(entry, now) and _num(entry.get("until")) <= now.o + CAP_S \
            and all((_ordinal(d) or 0) <= _today(now) for d in entry.get("days") or {}):
        return False
    new = {"until": _until(entry, now)}
    if "days" in entry:
        new["days"] = _keys(_window(entry, now))
    entry.update(new, e=now.e)
    return True


def _keys(days: dict[int, int]) -> dict[str, int]:
    return {str(d): n for d, n in sorted(days.items())}


def recent(entry: dict | None, now) -> int:
    """Fallos en los últimos WINDOW_DAYS días."""
    return sum(_window(entry, now).values())


def blocked(entry: dict | None, now, hard: bool = True) -> tuple[str, int] | None:
    """None si se puede probar ahora. Si no: («closed», segundos hasta que se reabre solo) o («wait», segundos)."""
    now = _when(now)
    if hard:
        days = _window(entry, now)
        total = sum(days.values())
        if total >= WINDOW_MAX:
            # se reabre cuando salen de la ventana los días más viejos que sobran
            over, left = total - WINDOW_MAX + 1, CAP_S
            for d in sorted(days):
                over -= days[d]
                if over <= 0:
                    left = int((d + WINDOW_DAYS) * DAY_S - now.o) + 1
                    break
            return "closed", max(1, left)
    until = _until(entry, now)
    if now.o < until:
        return "wait", int(until - now.o) + 1
    return None


def free_spent(others, now) -> int:
    """Cuántos de los FREE se gastaron ya en `others` (los demás contadores de la cuenta que los comparten): los fallos de
    sus rachas de hoy y de ayer. Más atrás no cuentan: una racha que nadie acabó no los quita para siempre."""
    now = _when(now)
    first, n = _today(now) - 1, 0
    for e in others:
        if isinstance(e, dict):
            n += min(int(_num(e.get("streak"))), sum(v for d, v in _window(e, now).items() if d >= first))
    return min(FREE, n)


def fail(entry: dict, now, spent: int = 0) -> int:
    """Apunta un fallo en `entry` (lo modifica). Devuelve la espera que empieza, en segundos. `spent`: los intentos libres
    que ya se gastaron por otro camino de la misma cuenta (free_spent)."""
    now = _when(now)
    streak = int(_num(entry.get("streak"))) + 1
    days = _window(entry, now)
    today = _today(now)
    days[today] = days.get(today, 0) + 1
    wait = wait_after(streak) or (BASE_S if streak + spent > FREE else 0)
    entry.update(e=now.e, streak=streak, until=now.o + wait if wait else 0, days=_keys(days))
    return wait


def ok(entry: dict) -> None:
    """Un acierto: acaba la racha y la espera. Los fallos de la ventana siguen contando."""
    if entry.get("streak") or entry.get("until"):
        entry.update(streak=0, until=0)


def join(entry: dict, other: dict, now) -> None:
    """Los fallos de `other`, sumados a `entry` (lo modifica): los días, hasta WINDOW_MAX; la racha y la espera, la mayor
    (la espera, como mucho CAP_S desde ahora)."""
    now = _when(now)
    days = _window(entry, now)
    for d, n in _window(other, now).items():
        days[d] = min(WINDOW_MAX, days.get(d, 0) + n)
    _put(entry, other, now, days, WINDOW_MAX)


def top(entry: dict, other: dict, now, streak_max: int = WINDOW_MAX) -> None:
    """Lo mismo contado dos veces (lo que un gate dejó a otro): de cada cosa, la mayor, con los mismos topes que `join` y
    la racha hasta `streak_max`. Modifica `entry`."""
    now = _when(now)
    days = _window(entry, now)
    for d, n in _window(other, now).items():
        days[d] = max(days.get(d, 0), min(WINDOW_MAX, n))
    _put(entry, other, now, days, streak_max)


def _put(entry: dict, other: dict, now: Moment, days: dict[int, int], streak_max: int) -> None:
    streak = max(int(_num(entry.get("streak"))), int(min(streak_max, _num(other.get("streak")))))
    entry.update(until=max(_until(entry, now), _until(other, now)), streak=streak, days=_keys(days), e=now.e)


def fresh(now, streak: int, wait: float) -> dict:
    """Una entrada con esa racha, de hoy, y a la que le queda esa espera (entre 0 y CAP_S)."""
    now = _when(now)
    wait = min(wait, CAP_S)
    return {"e": now.e, "streak": streak, "until": now.o + wait if wait > 0 else 0,
            "days": {_day(now.o): streak} if streak else {}}


def hold(entry: dict, now) -> None:
    """Esa entrada espera lo máximo desde ahora (la modifica)."""
    now = _when(now)
    rebase(entry, now)
    entry.update(e=now.e, until=now.o + CAP_S)


def pause(now, why: str) -> dict:
    """Una espera de CAP_S que no es de ningún fallo (el gate, con un estado que no pudo comprobar), por qué."""
    now = _when(now)
    return {"e": now.e, "until": now.o + CAP_S, "why": why}


def paused(entry, now) -> int:
    """Segundos que le quedan a esa espera (0: ninguno)."""
    now = _when(now)
    until = _until(entry, now)
    return int(until - now.o) + 1 if now.o < until else 0


def clear(entry: dict) -> None:
    """Reabrir a mano (en el servidor, con una cuenta): todo a cero."""
    entry.clear()
