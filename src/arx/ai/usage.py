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
_lock = threading.Lock()


def _path():
    return config.state_dir() / "ai_usage.json"


def _day(now: float | None = None) -> str:
    return datetime.fromtimestamp(time.time() if now is None else now, timezone.utc).strftime("%Y-%m-%d")


# USD por millón (entrada, salida, entrada de caché o None), medidos contra el saldo de la cuenta de Moonshot
MEASURED_PRICES = {"kimi-k3.1-pro": (2.0, 10.0, None), "kimi-k3.1-pro-highspeed": (4.0, 20.0, None),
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
    with _lock:
        data = config.read_json(_path(), {}) or {}
        days = data.setdefault("days", {})
        d = days.setdefault(_day(now), {"calls": 0, "in": 0, "out": 0, "usd": 0.0, "priced": True, "reused": 0,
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
        for old in sorted(days)[:-KEEP_DAYS]:
            days.pop(old, None)
        config.write_json(_path(), data)


def note_reuse(now: float | None = None) -> None:
    """Un veredicto reutilizado por huella: una consulta que no se hizo."""
    with _lock:
        data = config.read_json(_path(), {}) or {}
        d = data.setdefault("days", {}).setdefault(_day(now), {"calls": 0, "in": 0, "out": 0, "usd": 0.0,
                                                               "priced": True, "reused": 0, "by_model": {}})
        d["reused"] += 1
        config.write_json(_path(), data)


def day(now: float | None = None) -> dict:
    return ((config.read_json(_path(), {}) or {}).get("days") or {}).get(_day(now)) or {
        "calls": 0, "in": 0, "out": 0, "usd": 0.0, "priced": True, "reused": 0, "by_model": {}}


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
