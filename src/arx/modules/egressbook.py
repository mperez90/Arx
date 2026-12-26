"""Arx · egressbook — el cuaderno de la salida: con quién habla cada actor, desde cuándo y cuánto le manda (0.1.2).

Un actor es quien tiene la conexión, con el mismo nombre que en `beacon` (una cuenta, una sesión, un cron, un servicio, una
unidad de usuario, una imagen de contenedor); un destino, su dominio si salió de una respuesta DNS (una API cuyas
direcciones rotan es la misma) o su dirección. De cada par se guarda, en un fichero de estado acotado que sobrevive a los
reinicios de Arx:

  · `uses`: la primera y la última vez (lo que separa un destino nuevo de uno de siempre);
  · `hours`: en qué horas de los dos últimos días habló (lo lee `lasting`);
  · `slots`: en qué medias horas de los diez últimos días, un bit por cada una (lo lee `lasting`);
  · `days`: lo enviado por hora en las últimas 24 y el día más alto (lo lee `volume`);
  · `since`: cuándo se empezó a contar cada cosa que otra versión no contaba (los túneles, los contenedores, el UDP);
  · `listed`: lo aprendido que ya se dio a revisar (lo lee `secondlook`);
  · `busy`: las conexiones de más que cada actor abría mientras se aprendía (lo lee `sensorcap`);
  · `measure`: lo que cada prueba nueva habría dicho con otros umbrales, y cuándo. Son las cifras para elegirlos con el
    tráfico real de cada servidor; no salen de él.
"""
from __future__ import annotations

import threading
import time

FILE = "egress.json"
SAVE_EVERY_S = 600
USES_MAX, USES_PER_WHO = 4096, 256
HOURS_MAX, HOURS_KEEP = 1024, 48
SLOT_S, SLOTS_KEEP, LASTING = 1800, 480, 3
SLOTS_MAX, SLOTS_PER_WHO = 1024, 256
DAYS_MAX = 1024
BUSY_MAX, LISTED_MAX = 256, 4096
MEASURE_MAX, MEASURE_KEEP_S = 256, 60 * 86400
SETTLE_S = 7 * 86400
USE_KEEP_S = 100 * 86400          # más de un trimestre: lo que se hace cada mes no vuelve a ser nuevo
SAID_KEEP_S = 30 * 86400
_lock = threading.RLock()
_book: dict = {"loaded": False, "saved": 0.0}
_PARTS = ("uses", "hours", "slots", "days", "away", "since", "busy", "listed", "measure", "mute")


def _path():
    from arx import config
    return config.state_dir() / FILE


def reset() -> None:
    """Olvida lo cargado (las pruebas; en marcha, nadie)."""
    with _lock:
        _book.clear()
        _book.update(loaded=False, saved=0.0)


def _num(x) -> bool:
    return isinstance(x, (int, float)) and not isinstance(x, bool)


def part(name: str) -> dict:
    """Una parte del cuaderno, cargada del disco la primera vez."""
    with _lock:
        if not _book["loaded"]:
            from arx import config
            data = config.read_json(_path(), {}) or {}
            for p in _PARTS:
                got = data.get(p) if isinstance(data, dict) else None
                _book[p] = {str(k): v for k, v in got.items() if isinstance(v, dict)} if isinstance(got, dict) else {}
            for k in [k for k, u in _book["uses"].items() if not (_num(u.get("first")) and _num(u.get("last")))]:
                _book["uses"].pop(k)
            _book["loaded"] = True
        return _book[name]


def save(now: float | None = None, force: bool = False) -> bool:
    """Al disco, cada SAVE_EVERY_S (o ya con `force`). Si no se puede escribir se cuenta y sigue en memoria: quien llama está
    a punto de decir lo que encontró."""
    from arx import config
    from arx.modules import vitals
    now = time.time() if now is None else now
    with _lock:
        if not _book["loaded"] or (not force and 0 <= now - _book["saved"] < SAVE_EVERY_S):
            return False
        _book["saved"] = now
        data = {"v": 1, "at": round(now), **{p: _book[p] for p in _PARTS}}
        try:
            return config.write_json(_path(), data, soft=True) is not False
        except OSError as err:   # fuera del servicio, `soft` también lanza
            vitals.swallowed("egressbook.save", err)
            return False


def key(who: str, dest: str, port) -> str:
    return f"{who}|{dest}|{port}"


def _trim(table: dict, top: int, last) -> None:
    if len(table) > top:
        for k in sorted(table, key=lambda k: last(table[k]))[:len(table) - top + top // 16]:
            table.pop(k, None)


# ── desde cuándo ─────────────────────────────────────────────────────────────
def began(kind: str, now: float) -> float:
    """Cuándo empezó Arx a contar esa clase de cosas (la primera vez que se pregunta, ahora)."""
    with _lock:
        at = part("since").setdefault(kind, {"at": round(now)}).get("at")
        return float(at) if _num(at) else 0.0


def settling(kind: str, now: float) -> bool:
    """¿Lleva menos de una semana contándola? Entonces lo que ve es lo de siempre. Una semana, que es lo que tarda en verse lo que
    se hace cada semana."""
    return 0 <= now - began(kind, now) < SETTLE_S


def use(who: str, dest: str, port, now: float) -> float:
    """Ese actor habla ahora con ese destino: la primera vez que lo hizo."""
    with _lock:
        table = part("uses")
        k = key(who, dest, port)
        e = table.get(k)
        if e is None or now - e["last"] > USE_KEEP_S or e["first"] > now + 60:
            mine = [x for x, v in table.items() if v.get("who") == who]
            if len(mine) >= USES_PER_WHO:   # uno que habla con miles no echa a los de los demás
                table.pop(min(mine, key=lambda x: table[x]["last"]), None)
            e = table[k] = {"who": who, "first": round(now), "last": round(now)}
            _trim(table, USES_MAX, lambda v: v["last"])
        e["last"] = max(e["last"], round(now))
        return e["first"]


def newcomers(who: str, since: float, lasting: bool = False) -> int:
    """Cuántos destinos estrenó ese actor desde `since` (0: todos los que se le conocen). Con `lasting`, solo aquellos con los que
    habló en LASTING medias horas distintas o más."""
    with _lock:
        its = [k for k, v in part("uses").items() if v.get("who") == who and v["first"] >= since]
        return sum(1 for k in its if _slots_rank(part("slots").get(k) or {})[0]) if lasting else len(its)


def say(items, now: float) -> None:
    """Esos pares («quién|destino|puerto») ya se dijeron."""
    with _lock:
        for k in items:
            who, dest, port = (str(k).rsplit("|", 2) + ["", ""])[:3]
            use(who, dest, port, now)
            part("uses")[key(who, dest, port)]["said"] = round(now)


def said(k: str, now: float) -> bool:
    """¿Se dijo ya ese par en los últimos SAID_KEEP_S? Lo mismo visto por otra prueba, o agrupado con otros, no es nuevo."""
    with _lock:
        at = (part("uses").get(k) or {}).get("said")
        return _num(at) and 0 <= now - at < SAID_KEEP_S


# ── en qué horas ─────────────────────────────────────────────────────────────
def hours(k: str, seen: dict, now: float) -> dict[int, int]:
    """Suma a un par las horas (hora absoluta → minutos con conexiones) que se ven ahora y devuelve las que se recuerdan."""
    this = int(now // 3600)
    with _lock:
        table = part("hours")
        e = table.setdefault(k, {})
        for h, n in seen.items():
            if 0 <= this - int(h) < HOURS_KEEP:
                e[str(int(h))] = max(int(e.get(str(int(h)), 0)), int(n))
        for h in [h for h in e if not h.isdigit() or not 0 <= this - int(h) < HOURS_KEEP]:
            e.pop(h, None)
        _trim(table, HOURS_MAX, lambda v: max((int(h) for h in v), default=0))
        return {int(h): n for h, n in e.items()}


def slots(k: str, seen, now: float) -> list[int]:
    """Suma a un par las medias horas (absolutas) en que se le ve ahora y devuelve, en orden, las que se recuerdan."""
    this = int(now // SLOT_S)
    with _lock:
        table = part("slots")
        e = table.get(k)
        bits = 0
        if e is not None:
            try:                               # el bit 0 es la media hora `at`; el 1, la anterior…
                bits, gone = int(str(e["bits"]), 16), this - int(e["at"])
                bits = 0 if abs(gone) >= SLOTS_KEEP else bits << gone if gone >= 0 else bits >> -gone
            except (KeyError, ValueError, TypeError):
                bits = 0
        for s in seen:
            if 0 <= this - s < SLOTS_KEEP:
                bits |= 1 << (this - s)
        bits &= (1 << SLOTS_KEEP) - 1
        if not bits:
            table.pop(k, None)
            return []
        if e is None:
            mine = [x for x in table if x.startswith(k.split("|", 1)[0] + "|")]
            if len(mine) >= SLOTS_PER_WHO:     # uno que habla con miles no echa a los de los demás
                table.pop(min(mine, key=lambda x: _slots_rank(table[x])), None)
        table[k] = {"at": this, "bits": f"{bits:x}"}
        _trim(table, SLOTS_MAX, _slots_rank)
        return [this - i for i in range(SLOTS_KEEP - 1, -1, -1) if bits >> i & 1]


def _slots_rank(e: dict) -> tuple:
    """Lo que antes sale si falta sitio: lo de una o dos veces, y lo más viejo."""
    try:
        bits = int(str(e["bits"]), 16)
        return bits.bit_count() >= LASTING, int(e["at"]) - ((bits & -bits).bit_length() - 1 if bits else SLOTS_KEEP)
    except (KeyError, ValueError, TypeError):
        return False, 0


# ── lo que se habría dicho ───────────────────────────────────────────────────
def measure(test: str, k: str, marks, now: float, **facts) -> None:
    """Apunta que `test` llega ahora a esos umbrales con ese par (cada uno, su primera vez) y los números de hoy."""
    with _lock:
        table = part("measure")
        for old in [x for x, v in table.items() if now - float(v.get("last") or 0) > MEASURE_KEEP_S]:
            table.pop(old, None)
        if not marks:
            return
        e = table.setdefault(f"{test}|{k}", {"at": {}})
        for m in marks:
            e["at"].setdefault(str(m), round(now))
        e.update(last=round(now), **facts)
        _trim(table, MEASURE_MAX, lambda v: float(v.get("last") or 0))


def report() -> list[dict]:
    """Lo medido, por prueba y par: los umbrales a los que llegó y cuándo, con sus números."""
    with _lock:
        out = []
        for k, v in part("measure").items():
            test, _, rest = k.partition("|")
            out.append({"test": test, "pair": rest, **v})
        return sorted(out, key=lambda e: (e["test"], e["pair"]))
