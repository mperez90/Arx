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
"""
from __future__ import annotations

import fnmatch
import threading
import time
from datetime import datetime, timezone

from arx import config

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
_lock = threading.Lock()
# la cuenta de hoy de ESTE proceso (por si el disco falla) y las llamadas en vuelo (reservadas, aún sin contestar)
_mem: dict = {"day": None, "calls": 0, "tokens": 0, "usd": 0.0, "inflight": 0}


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


def record(prov: str, model: str, inp: int, out: int, role: str | None = None, cached: int = 0,
           cfg: dict | None = None, now: float | None = None) -> None:
    usd = cost(model, inp, out, cached, cfg)
    today = _day(now)
    with _lock:
        if _mem["day"] != _mem_key(now):   # otro día, u otro estado (otro ARX_STATE_DIR): cuenta nueva
            _mem.update(day=_mem_key(now), calls=0, tokens=0, usd=0.0, inflight=0)
        _mem["calls"] += 1
        _mem["tokens"] += int(inp) + int(out)
        _mem["usd"] += usd or 0.0
        with config.locked("ai_usage"):   # 02-H1: el guardián y la CLI (`arx ai chat`) gastan de la misma cuenta
            data = config.read_json(_path(), {}) or {}
            days = data.setdefault("days", {})
            d = days.setdefault(today, {"calls": 0, "in": 0, "out": 0, "usd": 0.0, "priced": True, "reused": 0,
                                        "by_model": {}})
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
                r = d.setdefault("by_role", {}).setdefault(str(role)[:16], {"calls": 0, "tokens": 0})
                r["calls"] += 1
                r["tokens"] += int(inp) + int(out)
            for old in sorted(days)[:-KEEP_DAYS]:
                days.pop(old, None)
            config.write_json(_path(), data)


def note_reuse(now: float | None = None) -> None:
    """Un veredicto reutilizado por huella: una consulta que no se hizo."""
    with _lock, config.locked("ai_usage"):   # el mismo cerrojo que `record`: nunca se pisan (revisión de la pista)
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
    """{calls, tokens, usd, priced} gastados hoy: lo mayor entre la cuenta compartida y la de este proceso, con las
    llamadas en vuelo de este proceso contadas ya como hechas."""
    d = day(now)
    out = {"calls": int(d.get("calls") or 0), "tokens": int(d.get("in") or 0) + int(d.get("out") or 0),
           "usd": float(d.get("usd") or 0.0), "priced": bool(d.get("priced", True))}
    with _lock:
        _merge_mem(out, now)
    return out


def _merge_mem(out: dict, now: float | None) -> None:
    if _mem["day"] == _mem_key(now):
        out["calls"] = max(out["calls"], _mem["calls"]) + _mem["inflight"]
        out["tokens"] = max(out["tokens"], _mem["tokens"])
        out["usd"] = max(out["usd"], _mem["usd"])


def share_of(role: str | None, caps: dict) -> float:
    """La parte de cada tope que puede gastar un papel: lo crítico, todo; lo que clasifica lo leve, TRIAGE_SHARE; lo
    demás, hasta la reserva."""
    if role in RESERVED_ROLES:
        return 1.0
    if role in TRIAGE_ROLES:
        return min(TRIAGE_SHARE, 1.0 - caps["reserve"])
    return 1.0 - caps["reserve"]


def _state(caps: dict, spent: dict, role: str | None) -> dict:
    share = share_of(role, caps)
    for dim in ("usd", "tokens", "calls"):
        limit = caps[dim] * share
        if spent[dim] >= limit:
            return {"allowed": False, "dim": dim, "used": spent[dim], "cap": caps[dim], "limit": limit,
                    "caps": caps, "spent": spent, "role": role,
                    "reserve_spent": any(spent[x] >= caps[x] for x in ("usd", "tokens", "calls"))}
    return {"allowed": True, "dim": None, "caps": caps, "spent": spent, "role": role}


def hard_state(cfg: dict | None, role: str | None = None, now: float | None = None) -> dict:
    """{allowed, dim, used, cap, limit, caps, spent, reserve_spent}: si una llamada de este papel cabe hoy en el tope
    duro (por tramos: `share_of`)."""
    return _state(hard_caps(cfg), used_today(now), role)


def reserve(cfg: dict | None, role: str | None = None, now: float | None = None) -> dict:
    """Reserva, de forma ATÓMICA, una llamada: comprobar y apuntarla en vuelo es una sola operación bajo el cerrojo
    (revisor de corrección: 8 hilos con tope 10 hacían 16 consultas). Devuelve el estado; si no cabe, no reserva."""
    caps = hard_caps(cfg)
    d = day(now)
    with _lock:
        if _mem["day"] != _mem_key(now):
            _mem.update(day=_mem_key(now), calls=0, tokens=0, usd=0.0, inflight=0)
        spent = {"calls": int(d.get("calls") or 0), "tokens": int(d.get("in") or 0) + int(d.get("out") or 0),
                 "usd": float(d.get("usd") or 0.0), "priced": bool(d.get("priced", True))}
        _merge_mem(spent, now)
        st = _state(caps, spent, role)
        if st["allowed"]:
            _mem["inflight"] += 1
        return st


def release(now: float | None = None) -> None:
    """La llamada reservada terminó (bien o mal): ya no está en vuelo (si contestó, `record` ya la contó)."""
    with _lock:
        if _mem["day"] == _mem_key(now) and _mem["inflight"] > 0:
            _mem["inflight"] -= 1


def over_hard_budget(cfg: dict | None, role: str | None = None, now: float | None = None) -> bool:
    return not hard_state(cfg, role, now)["allowed"]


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
