"""Arx · ai.usage: lo que cuesta el modelo, medido y no estimado (E8)

Cada respuesta trae el `usage` que el proveedor cobra: se suma por día y por modelo. El coste en dinero solo si se
conoce el precio del modelo: el tuyo (`ai.prices`: {modelo: [USD por millón de entrada, de salida(, de caché)]}) o uno
MEDIDO (`MEASURED_PRICES`, con su fecha: Moonshot no publica los suyos donde Arx pueda leerlos; se midieron contra el
saldo real de la cuenta, una llamada con mucha entrada y otra con mucha salida por modelo). Arx no inventa precios, que
cambian: lo tuyo manda y lo medido lleva su fecha en `arx ai spend`. Sin precio, el tope blando se mide en tokens.
La entrada que el proveedor sirvió de su caché se cobra a su precio si se conoce; si no, como entrada (por arriba).

Tope blando (`ai.soft_budget_usd` o `ai.soft_budget_tokens` al día): al superarlo, lo bajo y medio deja de ir al
modelo; lo alto y crítico va siempre. Nunca para la defensa: la capa determinista sigue igual.
Aviso de gasto anómalo: hoy más de ANOMALY_FACTOR veces la media de los días anteriores (con al menos
ANOMALY_MIN_DAYS de historia), una vez al día. Quien provoca alertas para gastar tokens se nota aquí.

Tope DURO (revisión 0.1.2, 02-H1; OWASP LLM10 «consumo no acotado», NIST AI RMF MANAGE-2.4): el tope blando no frenaba
lo alto y crítico, `llm_daily_budget` solo lo gastaba el análisis de texto antiguo y el operador juzgaba cada incidente
grave con hasta 8 pasos del modelo más caro, sin cuenta: cientos de ejecutables distintos en /tmp eran decenas o
centenares de USD al día a cargo de tu clave. Ahora TODA llamada a un proveedor pasa por `Engine._post_counted`, que
pregunta aquí antes (`check_hard`) y apunta aquí después (`record`): llamadas, tokens y USD por día, con topes por
defecto no nulos (`ai.daily_calls`, `ai.daily_tokens`, `ai.daily_usd`). El último CRITICAL_RESERVE de cada tope queda
para el papel «critical» (lo crítico nunca se queda sin modelo porque lo leve lo gastó). Agotado: la petición no sale
(`engine.BudgetExhausted`) y la defensa determinista sigue igual; se dice una vez al día (`hard_notice`).
La cuenta vive en `ai_usage.json` (compartida entre procesos, bajo su cerrojo) y, por si el disco falla, en memoria: se
mira lo mayor de las dos.

Reserva ENTRE PROCESOS (0.1.2 · límites, L4-2). La reserva de la segunda vuelta era atómica dentro de un proceso (un
contador en memoria bajo un `threading.Lock`): el guardián y la CLI (`arx guard --chat`, `arx ai key test`) no se veían las
consultas en vuelo y entre los dos podía pasar una de más; una consulta cuyo proceso moría antes de apuntarla no se
contaba nunca. Ahora una consulta en vuelo es dos cosas a la vez, ambas bajo el cerrojo de `ai_usage.json`:
  · una ranura `.ai_slot.N.lock` con un `flock` que el proceso mantiene mientras la consulta está en el aire. El núcleo
    suelta un `flock` cuando muere su dueño, sin plazos ni pids que se reciclan (un fichero de pid con plazo, la idea de
    partida, cuenta mal a un proceso parado y a un pid reutilizado). Dos hilos del mismo proceso abren cada uno su
    descripción, así que también se excluyen entre sí;
  · una entrada en `inflight` de `ai_usage.json` con su ranura y lo más que puede costar (entrada estimada por lo largo
    de la petición y salida por su `max_tokens`).
Lo gastado de hoy, para decidir, es lo apuntado más lo que está en vuelo en CUALQUIER proceso (llamadas, tokens y USD
estimados): con N consultas concurrentes el tope se pasa como mucho en una, igual que en serie. `record` apunta lo real y
quita la entrada en la misma escritura. Una entrada cuya ranura ya está libre es de un proceso que murió (o que no pudo
apuntar con el disco lleno) antes de `record`: se cuenta como hecha con su estimación (por arriba: el proveedor pudo
cobrarla), nunca se pierde y nunca se cuenta dos veces. Si la reserva no se puede escribir (disco lleno en la CLI, sin
/run en el servicio) la consulta no sale: es el modelo, no la defensa.
"""
from __future__ import annotations

import fnmatch
import json
import os
import threading
import time
from datetime import datetime, timezone

from arx import redact
from arx import config

try:
    import fcntl
except ImportError:   # pragma: no cover - fuera de POSIX no hay flock: la reserva queda en memoria
    fcntl = None

KEEP_DAYS = 35
ANOMALY_FACTOR = 5.0
ANOMALY_MIN_DAYS = 3
# 02-H1: los topes duros por defecto. 2 USD al día es ≈ 25 juicios críticos de Kimi K3.1 Pro en «max» (0,08 USD medidos
# en C2) y sobra para un servidor normal (el señuelo, bajo ataque continuo, gastó menos); 2 M de tokens cubren los
# modelos sin precio conocido (el local incluido); 400 llamadas, cualquier modelo barato que conteste mucho.
HARD_DEFAULTS = {"usd": 2.0, "tokens": 2_000_000, "calls": 400}
CRITICAL_RESERVE = 0.2
RESERVED_ROLES = frozenset({"critical"})
# Segunda vuelta (revisor de seguridad): lo leve compartía con lo alto el 80 % del día y de la hora, y bastaba lo leve
# para dejar sin modelo a lo alto. Tramos: lo que clasifica lo leve («triage»), como mucho el 30 %; lo demás, hasta el
# (1 - reserva); lo crítico, todo.
TRIAGE_SHARE = 0.3
TRIAGE_ROLES = frozenset({"triage"})
# Lo que provoca un solo actor (una cuenta, un servicio, un contenedor, una IP: response.actors) no gasta más que esta
# parte de cada tope, tampoco de la reserva de lo crítico: sus señuelos no dejan sin modelo a los incidentes de los demás.
ACTOR_SHARE = 0.25
# Y todo lo que llega de la red, junto, tampoco pasa de esta (lo crítico, además, la reserva): quien reparte su ataque
# entre muchas direcciones no deja sin modelo a lo que pasa dentro del servidor.
NET_SHARE = 0.5
ACTORS_KEPT = 64          # actores que se cuentan por día (los que más gastaron)
_lock = threading.Lock()
# la cuenta de hoy de ESTE proceso (por si el disco falla) y las llamadas en vuelo (reservadas, aún sin contestar)
_mem: dict = {"day": None, "calls": 0, "tokens": 0, "usd": 0.0, "inflight": 0}
# L4-2: ranuras de consultas en vuelo entre procesos. Más consultas a la vez que ranuras no salen (el tope es por día:
# esperar no pierde nada, y un proceso parado con una reserva cuenta mientras viva, por arriba)
SLOTS = 32
RESERVE_WAIT_S = 10.0     # lo más que se espera al cerrojo de la cuenta para reservar (si no, no sale: falla cerrado)
EST_BYTES_PER_TOKEN = 3   # por arriba: un token son ~4 caracteres en inglés; los bytes no ASCII cuentan más
_local = threading.local()   # la reserva en curso de cada hilo (reservar → preguntar → apuntar → soltar)


def _path():
    return config.state_dir() / "ai_usage.json"


def _mem_key(now: float | None = None) -> tuple[str, str]:
    return _day(now), str(_path())


def _day(now: float | None = None) -> str:
    return datetime.fromtimestamp(time.time() if now is None else now, timezone.utc).strftime("%Y-%m-%d")


# USD por millón (entrada, salida, entrada de caché o None), medidos contra el saldo de la cuenta de Moonshot
MEASURED_PRICES = {"kimi-k3.1-pro": (2.0, 10.0, 0.2), "kimi-k3.1-pro-highspeed": (4.0, 20.0, None),
                   "kimi-k3": (3.0, 15.0, None)}
MEASURED_ON = "2026-12-09"


def price_of(model: str, cfg: dict | None) -> tuple[float, float] | None:
    """USD por millón de tokens (entrada, salida): los de `ai.prices` (admite comodines, «claude-sonnet-*») o, si no,
    los medidos."""
    full = price_full(model, cfg)
    return (full[0], full[1]) if full else None


def price_full(model: str, cfg: dict | None) -> tuple[float, float, float | None, str] | None:
    """(entrada, salida, caché o None, de dónde: «config» o «measured»)."""
    prices = ((cfg or {}).get("ai") or {}).get("prices") or {}
    for pattern, p in prices.items():
        if fnmatch.fnmatch(model or "", pattern) and isinstance(p, (list, tuple)) and len(p) in (2, 3):
            try:
                return float(p[0]), float(p[1]), (float(p[2]) if len(p) == 3 else None), "config"
            except (TypeError, ValueError):
                return None
    m = MEASURED_PRICES.get(model or "")
    return (m[0], m[1], m[2], "measured") if m else None


def cost(model: str, inp: int, out: int, cached: int = 0, cfg: dict | None = None) -> float | None:
    """Lo que costó una respuesta, en USD; None sin precio. La entrada de caché a su precio, o como entrada."""
    p = price_full(model, cfg)
    if not p:
        return None
    cached = max(0, min(int(cached or 0), int(inp)))
    return ((int(inp) - cached) * p[0] + cached * (p[2] if p[2] is not None else p[0]) + int(out) * p[1]) / 1e6


def _blank_day() -> dict:
    return {"calls": 0, "in": 0, "out": 0, "usd": 0.0, "priced": True, "reused": 0, "by_model": {}}


def _write(data: dict) -> None:
    """La cuenta, en el disco o, en el servicio con el disco lleno, en /run/arx (que la CLI también lee): lo que la
    otra parte no ve no es una cuenta compartida. Si no queda en ninguno, lanza."""
    config.write_json_or_run(_path(), data)


def record(prov: str, model: str, inp: int, out: int, role: str | None = None, cached: int = 0,
           cfg: dict | None = None, now: float | None = None) -> None:
    usd = cost(model, inp, out, cached, cfg)
    today = _day(now)
    res = getattr(_local, "res", None)
    if res is not None:
        res["state"] = "record_failed"   # si la escritura no sale, la entrada se queda y se cuenta por su estimación
    counted = []

    def count_in_memory() -> None:
        if counted:
            return
        counted.append(1)
        with _lock:
            if _mem["day"] != _mem_key(now):   # otro día, u otro estado (otro ARX_STATE_DIR): cuenta nueva
                _mem.update(day=_mem_key(now), calls=0, tokens=0, usd=0.0, inflight=0)
            _mem["calls"] += 1
            _mem["tokens"] += int(inp) + int(out)
            _mem["usd"] += usd or 0.0
    # L4-2: el cerrojo de la cuenta, nunca dentro de `_lock` (la reserva toma `_lock` dentro del cerrojo: el orden es
    # siempre cerrojo → `_lock`, o dos hilos se esperarían el uno al otro). La cuenta en memoria sube DENTRO del cerrojo,
    # con la escritura que quita la entrada en vuelo: subida antes, una reserva de otro hilo que entrara entre medias
    # contaba la llamada dos veces (la memoria y la entrada aún en vuelo) y el tope negaba una que cabía (CI, 3.10:
    # con tope 10 salían 9). Si el cerrojo o la escritura fallan, cuenta igual (por arriba: falla cerrado).
    try:
        with config.locked("ai_usage"):   # 02-H1: el guardián y la CLI (`arx guard --chat`) gastan de la misma cuenta
            try:
                _record_in_file(prov, model, inp, out, role, cached, usd, today, res)
            finally:
                count_in_memory()
    finally:
        count_in_memory()
    if res is not None:
        res["state"] = "recorded"


def _record_in_file(prov: str, model: str, inp: int, out: int, role: str | None, cached: int, usd: float | None,
                    today: str, res: dict | None) -> None:
    """Lo apuntado de una llamada que contestó, en la cuenta compartida (con el cerrojo ya tomado)."""
    data = config.read_json(_path(), {}) or {}
    days = data.setdefault("days", {})
    if res is not None:   # L4-2: lo real sustituye a lo reservado, en la misma escritura
        data["inflight"] = [e for e in data.get("inflight") or []
                            if not (isinstance(e, dict) and e.get("id") == res["id"])]
    d = days.setdefault(today, _blank_day())
    d["calls"] += 1
    d["in"] += int(inp)
    d["out"] += int(out)
    if usd is None:
        d["priced"] = False  # algún modelo sin precio: el dinero de hoy es un mínimo
    else:
        d["usd"] = round(d["usd"] + usd, 6)
    m = d["by_model"].setdefault(f"{prov}/{model}", {"calls": 0, "in": 0, "out": 0, "role": role})
    m["calls"] += 1
    m["in"] += int(inp)
    m["out"] += int(out)
    if cached:
        m["cached"] = int(m.get("cached") or 0) + int(cached)
    if usd is not None:
        m["usd"] = round(float(m.get("usd") or 0) + usd, 6)
    if role:   # 02-H1: por papel, para ver qué se come el tope (`arx ai spend`)
        r = d.setdefault("by_role", {}).setdefault(redact.cut(role, 16), {"calls": 0, "tokens": 0})
        r["calls"] += 1
        r["tokens"] += int(inp) + int(out)
    _count_actor(d, (res or {}).get("who"), int(inp) + int(out), usd)
    for old in sorted(days)[:-KEEP_DAYS]:
        days.pop(old, None)
    _write(data)


def note_reuse(now: float | None = None) -> None:
    """Un veredicto reutilizado por huella: una consulta que no se hizo."""
    with config.locked("ai_usage"):   # el mismo cerrojo que `record`: nunca se pisan (revisión de la pista)
        data = config.read_json(_path(), {}) or {}
        d = data.setdefault("days", {}).setdefault(_day(now), {"calls": 0, "in": 0, "out": 0, "usd": 0.0,
                                                               "priced": True, "reused": 0, "by_model": {}})
        d["reused"] += 1
        config.write_json(_path(), data)


def day(now: float | None = None) -> dict:
    return ((config.read_json(_path(), {}) or {}).get("days") or {}).get(_day(now)) or {
        "calls": 0, "in": 0, "out": 0, "usd": 0.0, "priced": True, "reused": 0, "by_model": {}}


# ── el tope duro (02-H1) ─────────────────────────────────────────────────────
def hard_caps(cfg: dict | None) -> dict:
    """{usd, tokens, calls, reserve}: los topes duros de hoy. Lo que no es un número positivo vale el de serie: el tope
    duro no se puede quitar (sí subir), para que un fallo de configuración no deje la clave sin cota."""
    ai = (cfg or {}).get("ai") or {}
    out = {}
    for dim, key in (("usd", "daily_usd"), ("tokens", "daily_tokens"), ("calls", "daily_calls")):
        v = ai.get(key)
        ok = isinstance(v, (int, float)) and not isinstance(v, bool) and v > 0
        out[dim] = (float(v) if dim == "usd" else int(v)) if ok else HARD_DEFAULTS[dim]
    r = ai.get("critical_reserve")
    out["reserve"] = float(r) if isinstance(r, (int, float)) and not isinstance(r, bool) and 0 <= r <= 0.9 \
        else CRITICAL_RESERVE
    return out


def used_today(now: float | None = None) -> dict:
    """{calls, tokens, usd, priced} gastados hoy: lo mayor entre la cuenta compartida y la de este proceso, más lo que
    está en vuelo en cualquier proceso (L4-2: por su estimación), contado ya como hecho."""
    data = config.read_json(_path(), {}) or {}
    live, _dead = _inflight(data)
    return _spent(data, live, now)


def _spent(data: dict, live: list[dict], now: float | None) -> dict:
    d = ((data.get("days") or {}).get(_day(now))) or {}
    out = {"calls": int(d.get("calls") or 0), "tokens": int(d.get("in") or 0) + int(d.get("out") or 0),
           "usd": float(d.get("usd") or 0.0), "priced": bool(d.get("priced", True))}
    with _lock:
        _merge_mem(out, now)
    out["calls"] += len(live)
    out["tokens"] += sum(int(e.get("tokens") or 0) for e in live)
    out["usd"] += sum(float(e.get("usd") or 0.0) for e in live)
    return out


def _merge_mem(out: dict, now: float | None) -> None:
    if _mem["day"] == _mem_key(now):
        out["calls"] = max(out["calls"], _mem["calls"]) + _mem["inflight"]   # inflight: solo sin flock (fuera de POSIX)
        out["tokens"] = max(out["tokens"], _mem["tokens"])
        out["usd"] = max(out["usd"], _mem["usd"])


# ── las consultas en vuelo, entre procesos (L4-2) ────────────────────────────
def _slot_dir() -> str:
    """Revisión L4 (B6): las ranuras viven en /run/arx (tmpfs: con el disco lleno o sin inodos se siguen pudiendo crear,
    y no sobreviven a un reinicio, como los procesos que las tienen). Si no se puede (otra cuenta sin acceso), en el
    estado; cada entrada en vuelo apunta dónde está su ranura, así nadie mira la de otro sitio."""
    d = config.run_dir()
    if d is not None:
        try:
            os.makedirs(d, mode=0o700, exist_ok=True)
            if os.access(d, os.W_OK | os.X_OK):
                return str(d)
        except OSError:
            pass
    return str(config.state_dir())


def _slot_path(n: int, where: str | None = None):
    return os.path.join(where or _slot_dir(), f".ai_slot.{n}.lock")


def _try_slot(n: int, where: str | None = None) -> int | None:
    """El descriptor con la ranura `n` tomada si estaba libre; None si la tiene otro (otro proceso u otro hilo) o no se
    puede abrir."""
    try:
        fd = os.open(_slot_path(n, where), os.O_RDONLY | os.O_CREAT | getattr(os, "O_CLOEXEC", 0)
                     | getattr(os, "O_NOFOLLOW", 0), 0o600)
    except OSError:
        return None
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(fd)
        return None
    return fd


def _free(fd: int) -> None:
    try:
        fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def _inflight(data: dict) -> tuple[list[dict], list[dict]]:
    """(vivas, muertas) de las entradas en vuelo de la cuenta. Viva: su ranura la tiene alguien (o no se puede mirar:
    por arriba, sigue contando). Muerta: su ranura está libre, así que su dueño ya no está y no la apuntó."""
    live, dead = [], []
    for e in data.get("inflight") or []:
        if not (isinstance(e, dict) and type(e.get("slot")) is int and 0 <= e["slot"] < SLOTS):
            continue
        if fcntl is None:
            live.append(e)
            continue
        fd = _try_slot(e["slot"], e.get("where") if isinstance(e.get("where"), str) else None)
        if fd is None:
            live.append(e)
        else:
            _free(fd)
            dead.append(e)
    return live, dead


def _settle(data: dict, dead: list[dict], now: float | None) -> None:
    """Las reservas cuyo proceso murió (o no pudo apuntarlas) se cuentan como hechas, con lo más que podían costar: el
    proveedor pudo cobrarlas. Salen de `inflight` en la misma escritura: una vez."""
    ids = {e.get("id") for e in dead}
    data["inflight"] = [e for e in data.get("inflight") or [] if not (isinstance(e, dict) and e.get("id") in ids)]
    days = data.setdefault("days", {})
    for e in dead:
        key = e.get("day") if e.get("day") in days else _day(now)
        d = days.setdefault(key, _blank_day())
        d["calls"] = int(d.get("calls") or 0) + 1
        d["in"] = int(d.get("in") or 0) + int(e.get("tokens") or 0)
        d["unrecorded"] = int(d.get("unrecorded") or 0) + 1
        _count_actor(d, e.get("who"), int(e.get("tokens") or 0), e.get("usd"))
        if e.get("usd") is None:
            d["priced"] = False
        else:
            d["usd"] = round(float(d.get("usd") or 0.0) + float(e["usd"]), 6)


def estimate(payload: dict, model: str, cfg: dict | None, max_tokens: int | None = None) -> tuple[int, float | None]:
    """(tokens, USD) que como mucho puede costar una petición: la entrada por lo largo de lo que se envía (por arriba) y
    la salida por su `max_tokens`."""
    try:
        size = len(json.dumps(payload, ensure_ascii=False).encode("utf-8", "replace"))
    except (TypeError, ValueError):
        size = 0
    out = max_tokens or 0
    for k in ("max_tokens", "max_completion_tokens", "max_output_tokens"):
        v = (payload or {}).get(k) if isinstance(payload, dict) else None
        if isinstance(v, int) and v > 0:
            out = max(out, v)
    inp = size // EST_BYTES_PER_TOKEN
    return inp + out, cost(model, inp, out, cfg=cfg)


def _key(who: str | None) -> str | None:
    """Con qué nombre se apunta y se busca lo de quien gasta."""
    return redact.cut(who, 80) if who else None


def from_net(who: str | None) -> bool:
    """¿Lo provocó algo de fuera (la red de un origen: response.actor_spender)?"""
    return str(who or "").startswith("ip:")


def net_share(role: str | None, caps: dict) -> float:
    return min(1.0, NET_SHARE + (caps["reserve"] if role in RESERVED_ROLES else 0.0))


def of_net(data: dict, live: list[dict], who: str | None, now: float | None = None) -> dict | None:
    """{calls, tokens, usd} de todo lo que vino hoy de la red, con lo que está en vuelo; None si `who` no es de fuera."""
    if not from_net(who):
        return None
    d = ((data.get("days") or {}).get(_day(now)) or {}).get("net") or {}
    return _with_flying(d, [e for e in live if from_net(e.get("who"))])


def _with_flying(d: dict, mine: list[dict]) -> dict:
    return {"calls": int(d.get("calls") or 0) + len(mine),
            "tokens": int(d.get("tokens") or 0) + sum(int(e.get("tokens") or 0) for e in mine),
            "usd": float(d.get("usd") or 0.0) + sum(float(e.get("usd") or 0.0) for e in mine)}


def of_actor(data: dict, live: list[dict], who: str | None, now: float | None = None) -> dict | None:
    """{calls, tokens, usd} de lo que provocó hoy ese actor, con lo que tiene en vuelo; None si no se sabe quién es."""
    if not (who := _key(who)) or who == "?":
        return None
    d = (((data.get("days") or {}).get(_day(now)) or {}).get("by_actor") or {}).get(who) or {}
    return _with_flying(d, [e for e in live if e.get("who") == who])


def _count_actor(d: dict, who: str | None, tokens: int, usd: float | None) -> None:
    if not (who := _key(who)) or who == "?":
        return
    by = d.setdefault("by_actor", {})
    new = {"calls": 0, "tokens": 0, "usd": 0.0}
    for a in (by.setdefault(who, dict(new)), *((d.setdefault("net", dict(new)),) if from_net(who) else ())):
        a["calls"] += 1
        a["tokens"] += int(tokens)
        a["usd"] = round(a["usd"] + float(usd or 0.0), 6)
    for old in sorted(by, key=lambda k: (k != who, by[k]["tokens"]), reverse=True)[ACTORS_KEPT:]:
        if old != who:
            by.pop(old, None)


def share_of(role: str | None, caps: dict) -> float:
    """La parte de cada tope que puede gastar un papel: lo crítico, todo; lo que clasifica lo leve, TRIAGE_SHARE; lo
    demás, hasta la reserva."""
    if role in RESERVED_ROLES:
        return 1.0
    if role in TRIAGE_ROLES:
        return min(TRIAGE_SHARE, 1.0 - caps["reserve"])
    return 1.0 - caps["reserve"]


def _state(caps: dict, spent: dict, role: str | None, mine: dict | None = None, who: str | None = None,
           net: dict | None = None) -> dict:
    share = share_of(role, caps)
    for name, used, part in (("actor", mine, ACTOR_SHARE), ("net", net, net_share(role, caps))):
        for dim in ("usd", "tokens", "calls") if used is not None else ():
            if used[dim] >= caps[dim] * part:
                return {"allowed": False, "dim": name, "who": who, "used": used[dim], "cap": caps[dim],
                        "limit": caps[dim] * part, "caps": caps, "spent": spent, "role": role, "reserve_spent": False}
    for dim in ("usd", "tokens", "calls"):
        limit = caps[dim] * share
        if spent[dim] >= limit:
            return {"allowed": False, "dim": dim, "used": spent[dim], "cap": caps[dim], "limit": limit,
                    "caps": caps, "spent": spent, "role": role,
                    "reserve_spent": any(spent[x] >= caps[x] for x in ("usd", "tokens", "calls"))}
    return {"allowed": True, "dim": None, "caps": caps, "spent": spent, "role": role}


def hard_state(cfg: dict | None, role: str | None = None, now: float | None = None, who: str | None = None) -> dict:
    """{allowed, dim, used, cap, limit, caps, spent, reserve_spent}: si una llamada de este papel cabe hoy en el tope
    duro (por tramos: `share_of`; y con `who`, en la parte de ese actor y, si es de fuera, en la de toda la red)."""
    mine = net = None
    if who:
        data = config.read_json(_path(), {}) or {}
        live = _inflight(data)[0]
        mine, net = of_actor(data, live, who, now), of_net(data, live, who, now)
    return _state(hard_caps(cfg), used_today(now), role, mine, who, net)


TRANSIENT_DIMS = frozenset({"inflight", "busy", "unaccounted"})


def _refused(caps: dict, spent: dict, role: str | None, dim: str) -> dict:
    return {"allowed": False, "dim": dim, "used": None, "cap": None, "limit": None, "caps": caps, "spent": spent,
            "role": role, "reserve_spent": False}


def reserve(cfg: dict | None, role: str | None = None, now: float | None = None, est_tokens: int = 0,
            est_usd: float | None = 0.0, model: str | None = None, who: str | None = None) -> dict:
    """Reserva, de forma ATÓMICA entre hilos y entre procesos (L4-2), una llamada: comprobar el tope con lo apuntado más
    lo que está en vuelo en cualquier proceso, tomar una ranura y apuntar la reserva es una sola operación bajo el
    cerrojo de la cuenta (revisor de corrección: 8 hilos con tope 10 hacían 16 consultas; entre el guardián y la CLI,
    una de más). Devuelve el estado; si no cabe, no reserva. Quien reserva llama después a `record` (si contestó) y
    siempre a `release`."""
    caps = hard_caps(cfg)
    release(now)   # una reserva de este hilo que quedó sin soltar (no debería): fuera antes de otra
    with _lock:
        if _mem["day"] != _mem_key(now):
            _mem.update(day=_mem_key(now), calls=0, tokens=0, usd=0.0, inflight=0)
    if fcntl is None:   # sin flock no hay reserva entre procesos: la de este proceso, como antes
        spent = used_today(now)
        with _lock:
            st = _state(caps, spent, role)
            if st["allowed"]:
                _mem["inflight"] += 1
                _local.res = {"id": None, "fd": None, "state": "reserved"}
        return st
    try:
        with config.locked("ai_usage", timeout=RESERVE_WAIT_S):
            data = config.read_json(_path(), {}) or {}
            live, dead = _inflight(data)
            if dead:
                _settle(data, dead, now)
            spent = _spent(data, live, now)
            st = _state(caps, spent, role, of_actor(data, live, who, now), who, of_net(data, live, who, now))
            if st["allowed"]:
                where = _slot_dir()
                held = {e["slot"] for e in live if e.get("where", where) == where}
                fd = slot = None
                for n in range(SLOTS):
                    if n in held:
                        continue
                    fd = _try_slot(n, where)
                    if fd is not None:
                        slot = n
                        break
                if fd is None:
                    st = _refused(caps, spent, role, "inflight")
                else:
                    rid = os.urandom(6).hex()
                    data.setdefault("inflight", []).append(
                        {"id": rid, "slot": slot, "where": where, "pid": os.getpid(), "at": round(time.time(), 3),
                         "day": _day(now),
                         "role": redact.cut(role or "", 16), "model": redact.cut(model or "", 80), "tokens": max(0, int(est_tokens)),
                         **({"who": _key(who)} if who else {}),
                         "usd": None if est_usd is None else round(max(0.0, float(est_usd)), 6)})
                    try:
                        _write(data)
                    except OSError:
                        _free(fd)
                        return _refused(caps, spent, role, "unaccounted")
                    _local.res = {"id": rid, "fd": fd, "state": "reserved", "who": _key(who)}
                    return st
            if dead:
                try:
                    _write(data)
                except OSError:
                    pass   # se vuelven a contar en la siguiente: siguen en el fichero y su ranura sigue libre
            return st
    except config.LockTimeout:
        return _refused(caps, {"calls": 0, "tokens": 0, "usd": 0.0, "priced": True}, role, "busy")


def release(now: float | None = None, sent: bool = False) -> None:
    """La llamada reservada terminó (bien o mal): ya no está en vuelo. Si contestó, `record` ya quitó su entrada y apuntó
    lo real. Si no llegó a salir, la entrada se quita sin contarla (una caída de red no gasta el tope). Revisión L4 (M6):
    si SALIÓ y no hubo respuesta útil (`sent`: plazo vencido esperando, conexión cortada, un 5xx), el proveedor pudo
    cobrarla: se cuenta con lo más que podía costar, en la misma escritura que la saca de en vuelo. Si contestó pero no
    se pudo apuntar, la entrada se queda y la siguiente reserva la cuenta por su estimación."""
    res = getattr(_local, "res", None)
    if res is None:
        return
    _local.res = None
    if res.get("fd") is None:   # sin flock (fuera de POSIX)
        with _lock:
            if _mem["day"] == _mem_key(now) and _mem["inflight"] > 0:
                _mem["inflight"] -= 1
        return
    try:
        if res.get("state") == "reserved":
            try:
                with config.locked("ai_usage", timeout=RESERVE_WAIT_S):
                    data = config.read_json(_path(), {}) or {}
                    mine = [e for e in data.get("inflight") or [] if isinstance(e, dict) and e.get("id") == res["id"]]
                    if sent and mine:
                        _settle(data, mine, now)
                        d = data["days"].get(mine[0].get("day")) or data["days"].get(_day(now)) or {}
                        d["unrecorded"] = max(0, int(d.get("unrecorded") or 0) - 1)
                        d["unanswered"] = int(d.get("unanswered") or 0) + 1
                    data["inflight"] = [e for e in data.get("inflight") or []
                                        if not (isinstance(e, dict) and e.get("id") == res["id"])]
                    _write(data)
            except (OSError, config.LockTimeout):
                pass   # se queda: al soltar la ranura, la siguiente reserva la cuenta (por arriba)
    finally:
        _free(res["fd"])


def over_hard_budget(cfg: dict | None, role: str | None = None, now: float | None = None, who: str | None = None) -> bool:
    return not hard_state(cfg, role, now, who)["allowed"]


def number(v) -> str:
    """Un entero con separador de miles: «2.000.000» en español, «2,000,000» en inglés (tercera ronda, O-E)."""
    from arx.i18n import lang
    text = f"{int(v):,}"
    return text.replace(",", ".") if lang() == "es" else text


def money(v) -> str:
    """Un importe en USD con dos decimales, con la coma decimal en español."""
    from arx.i18n import lang
    text = f"{float(v):.2f}"
    return text.replace(".", ",") if lang() == "es" else text


def priced(cfg: dict | None) -> bool:
    """¿Se conoce el precio de todos los modelos configurados? Sin él, el tope en USD no puede actuar y el que manda
    es el de tokens (revisor de operación: con OpenAI o Anthropic sin `ai.prices`, los 2 USD no frenaban nada)."""
    cfg = cfg or {}
    models = {str(m) for m in (cfg.get("providers") or {}).values() if isinstance(m, str) and m}
    for role in ((cfg.get("ai") or {}).get("models") or {}).values():
        if isinstance(role, dict):
            models |= {str(m) for m in role.values() if isinstance(m, str) and m}
    return bool(models) and all(price_full(m, cfg) for m in models)


_HINT = {"usd": "ai.daily_usd", "tokens": "ai.daily_tokens", "calls": "ai.daily_calls"}


def hard_text(st: dict) -> str:
    """La frase del tope duro agotado, para el aviso, el doctor y `arx ai spend`: qué medida se agotó, si aún queda la
    reserva de lo crítico o ya no, y qué ajuste lo sube (revisor de operación)."""
    from arx.i18n import tr
    dim, used, cap = st.get("dim"), st.get("used"), st.get("cap")
    if dim == "inflight":   # L4-2: lo que no sale ahora por no poder apuntarse, no por el tope del día
        return tr("too many AI queries are in flight at once ({n}); this one did not go out", n=SLOTS)
    if dim == "busy":
        return tr("the AI spending account is locked by another Arx process; this query did not go out")
    if dim == "unaccounted":
        return tr("this AI query could not be written to the spending account (is the disk full?), so it did not go "
                  "out: every query is counted before it leaves")
    if dim == "actor":
        return tr("the share of the AI that {who} can use in a day is used up ({pct}% of the daily cap): what it does "
                  "still gets Arx's usual response, and the incidents of others still go to the model",
                  who=who_text(st.get("who")), pct=round(100 * ACTOR_SHARE))
    if dim == "net":
        return tr("the share of the AI for everything that comes from the network is used up today ({pct}% of the daily cap): "
                  "it still gets Arx's usual response, and what happens inside the server still goes to the model",
                  pct=round(100 * float(st.get("limit") or 0) / float(cap)) if cap else round(100 * NET_SHARE))
    shown = {"usd": lambda v: f"{money(v)} USD", "tokens": lambda v: tr("{n} tokens", n=number(v)),
             "calls": lambda v: tr("{n} queries", n=number(v))}.get(dim, str)
    hint = _HINT.get(dim, "ai.daily_usd")
    if st.get("role") in TRIAGE_ROLES and not st.get("reserve_spent"):
        # tercera ronda (O-C): el tramo de lo leve tiene su propio texto; lo alto y lo crítico siguen yendo al modelo
        limit = st.get("limit") if isinstance(st.get("limit"), (int, float)) else cap
        return tr("the AI operator's share for minor incidents is used up today ({used} of {limit}, {pct}% of the daily "
                  "cap); serious and critical incidents still go to the model (to raise it: arx config set {key} …)",
                  used=shown(used), limit=shown(limit), pct=round(100 * float(limit) / float(cap)) if cap else 0,
                  key=hint)
    if st.get("role") not in RESERVED_ROLES and not st.get("reserve_spent"):
        return tr("the AI operator's daily cap is reached ({used} of {cap}); only critical incidents still go to the "
                  "model, from the reserve (to raise it: arx config set {key} …)", used=shown(used), cap=shown(cap),
                  key=hint)
    return tr("the AI operator's daily cap is reached ({used} of {cap}), the reserve for critical incidents too: "
              "nothing more goes to the model today (to raise it: arx config set {key} …)", used=shown(used),
              cap=shown(cap), key=hint)


def who_text(who: str | None) -> str:
    """El actor de la cuenta de gasto, para una persona."""
    from arx.i18n import tr
    if from_net(who):
        ip = str(who)[3:]
        return tr("the network {net}", net=ip) if "/" in ip else tr("the address {ip}", ip=ip)
    from arx.modules import response
    return response.actor_key_text(who)


def over_soft_budget(cfg: dict, now: float | None = None) -> bool:
    ai = (cfg or {}).get("ai") or {}
    d = day(now)
    usd_cap, tok_cap = ai.get("soft_budget_usd"), ai.get("soft_budget_tokens")
    if isinstance(usd_cap, (int, float)) and usd_cap > 0 and d.get("usd", 0) >= usd_cap:
        return True
    return isinstance(tok_cap, (int, float)) and tok_cap > 0 and d.get("in", 0) + d.get("out", 0) >= tok_cap


def anomaly(now: float | None = None) -> dict | None:
    """{today, mean} en tokens si hoy va muy por encima de lo normal; None si no (o sin historia suficiente)."""
    days = (config.read_json(_path(), {}) or {}).get("days") or {}
    today = _day(now)
    past = [v.get("in", 0) + v.get("out", 0) for k, v in sorted(days.items()) if k < today][-7:]
    if len(past) < ANOMALY_MIN_DAYS:
        return None
    mean = sum(past) / len(past)
    t = days.get(today) or {}
    total = t.get("in", 0) + t.get("out", 0)
    return {"today": total, "mean": round(mean)} if mean > 0 and total > ANOMALY_FACTOR * mean else None


def summary(days_back: int = 7, now: float | None = None) -> dict:
    """Totales de los últimos `days_back` días, para `arx ai` y `arx metrics`."""
    days = (config.read_json(_path(), {}) or {}).get("days") or {}
    keys = sorted(days)[-days_back:]
    tot = {"calls": 0, "in": 0, "out": 0, "usd": 0.0, "priced": True, "reused": 0, "days": len(keys)}
    for k in keys:
        v = days[k]
        for f in ("calls", "in", "out", "reused"):
            tot[f] += int(v.get(f) or 0)
        tot["usd"] = round(tot["usd"] + float(v.get("usd") or 0), 6)
        tot["priced"] = tot["priced"] and bool(v.get("priced", True))
    return tot
