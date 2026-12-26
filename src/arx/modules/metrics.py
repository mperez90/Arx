"""Arx · metrics — cuánto ruido hace Arx en este host (comando `arx metrics`).

La métrica pública de la fase de pruebas es < 0,1 falsos positivos altos por host y día. Sale de
lo que ya está en incidents.jsonl: una alerta alta o crítica cuenta como falso positivo cuando el
operador dice que lo era, con `arx accept` o `arx unlock`. Lo que nadie ha revisado se cuenta
aparte: no se da por bueno ni por malo.

`--json` da solo cifras por tipo de hallazgo, sin rutas, nombres ni IPs, para poder compartirlo.
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

from arx import __version__, config
from arx.i18n import tr

TARGET_FP_PER_DAY = 0.1
_HIGH = ("high", "crit")
VERDICT_STATS_DAYS = 60  # los contadores de veredictos del modelo se guardan por día y se olvidan pasado esto


# ── veredictos del modelo: solo números ──────────────────────────────────────
def verdict_stats_path():
    return config.state_dir() / "verdict_stats.json"


def verdict_stats() -> dict:
    stats = config.read_json(verdict_stats_path(), {})
    return stats if isinstance(stats, dict) else {}


def count_verdicts(provider: str | None, asked: int, valid: int, how: str | None) -> None:
    """Una consulta de veredictos: cuántos se pidieron, cuántos llegaron válidos, de qué proveedor y por qué vía
    («native» o «fallback»; None si no hubo respuesta). Solo cifras: nada de lo que el modelo dijo."""
    now = datetime.now(timezone.utc)
    today = now.date().isoformat()
    oldest = (now - timedelta(days=VERDICT_STATS_DAYS)).date().isoformat()
    with config.locked("verdict-stats"):
        stats = {d: v for d, v in verdict_stats().items() if isinstance(v, dict) and d >= oldest}
        day = stats.setdefault(today, {"asked": 0, "valid": 0, "by_provider": {}, "paths": {}})
        day["asked"] += asked
        day["valid"] += valid
        by = day["by_provider"].setdefault(provider or "none", {"asked": 0, "valid": 0})
        by["asked"] += asked
        by["valid"] += valid
        if how:
            day["paths"][how] = day["paths"].get(how, 0) + 1
        config.write_json(verdict_stats_path(), stats, soft=True)


def _verdict_numbers(days: int, now: datetime) -> dict:
    since = (now - timedelta(days=days)).date().isoformat()
    asked = valid = 0
    by_provider: dict[str, dict] = {}
    paths: dict[str, int] = {}
    for day, v in verdict_stats().items():
        if not isinstance(v, dict) or day < since:
            continue
        asked += int(v.get("asked", 0))
        valid += int(v.get("valid", 0))
        for prov, n in (v.get("by_provider") or {}).items():
            into = by_provider.setdefault(str(prov), {"asked": 0, "valid": 0})
            into["asked"] += int(n.get("asked", 0))
            into["valid"] += int(n.get("valid", 0))
        for how, n in (v.get("paths") or {}).items():
            paths[str(how)] = paths.get(str(how), 0) + int(n)
    return {
        "model_verdicts_asked": asked,
        "model_verdicts_valid": valid,
        "model_verdicts_absent": max(0, asked - valid),
        "model_verdict_valid_rate": round(valid / asked, 3) if asked else None,
        "model_verdicts_by_provider": dict(sorted(by_provider.items())),
        "model_verdict_paths": dict(sorted(paths.items())),
    }


def _events(since: datetime | None = None) -> list[dict]:
    """Los incidentes (desde `since`, leídos desde el final: revisión 0.1.2, 04-M9; antes, el fichero entero)."""
    from arx.modules import logcursor
    return logcursor.recent(config.state_dir() / "incidents.jsonl",
                            since=since.isoformat() if since is not None else None)


def _older_than(since: datetime) -> bool:
    from arx.modules import logcursor
    return logcursor.older_than(config.state_dir() / "incidents.jsonl", since.isoformat())


def _sweep_failures(window: list[dict]) -> int:
    """Revisión 0.1.2, 04-A3: barridos fallidos en la ventana. Cada racha se anota al terminar (`sweep_recovered`, con
    cuántos fueron); la que sigue abierta, la dice el guardián en watch.json."""
    done = sum(int(e.get("failures") or 0) for e in window if e.get("kind") == "sweep_recovered")
    w = config.read_json(config.state_dir() / "watch.json", {})
    ongoing = (((w.get("vitals") or {}).get("sweep") or {}).get("failing") or 0) if isinstance(w, dict) else 0
    return done + int(ongoing)


def _when(e: dict) -> datetime | None:
    try:
        return datetime.fromisoformat(str(e.get("at")))
    except ValueError:
        return None


def compute(days: int = 7, now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    since = now - timedelta(days=days)
    every = [(e, t) for e in _events(since) if (t := _when(e)) is not None]
    window = [e for e, t in every if t >= since]
    first = min((t for _, t in every), default=None)
    if first is not None and _older_than(since):
        first = min(first, since)   # el registro empieza antes de la ventana: la cubre entera
    covered = min(days, max(1.0, (now - first).total_seconds() / 86400)) if first else 0
    new = [e for e in window if e.get("kind") == "incident" and e.get("new")]
    high = [e for e in new if e.get("sev") in _HIGH]
    by_kind: dict[str, int] = {}
    for e in high:
        k = str(e.get("finding_kind") or "sin_tipo")
        by_kind[k] = by_kind.get(k, 0) + 1
    # lo aceptado se compara con lo alto de la ventana: aceptar algo leve no es un falso positivo alto
    accepted = {e.get("detail") for e in window if e.get("kind") == "accepted"}
    fp = sum(e.get("detail") in accepted for e in high)
    unlocked = sum(e.get("kind") == "identity_unlocked" for e in window)
    false_positives = fp + unlocked
    rate = false_positives / covered if covered else 0.0
    unreviewed = max(0, len(high) - fp)
    # con alertas sin revisar, el objetivo solo se cumple si se cumpliría aunque todas fueran falsas
    worst = (false_positives + unreviewed) / covered if covered else 0.0
    within = True if worst < TARGET_FP_PER_DAY else (False if rate >= TARGET_FP_PER_DAY else None)
    return {
        "version": __version__,
        "days_covered": round(covered, 2),
        "findings_new": len(new),
        "alerts_high": len(high),
        "alerts_high_per_day": round(len(high) / covered, 3) if covered else 0.0,
        "false_positives": false_positives,
        "false_positives_per_day": round(rate, 3),
        "unreviewed_high": unreviewed,
        "automatic_actions": sum(1 for e in new if e.get("revert")),
        "accounts_locked_by_model": sum(e.get("kind") == "identity_contained" and bool(e.get("verdict"))
                                        for e in window),
        "high_by_kind": dict(sorted(by_kind.items())),
        # lo que devolvió una persona de la cuarentena y ni su entrada ni el registro dicen por qué tipo salió: aparte,
        # para que by_kind no lo pierda en silencio
        "reverted_untyped": sum(e.get("kind") == "quarantine_restored" and e.get("finding_kinds") == [] for e in window),
        "sweep_failures": _sweep_failures(window),
        **_verdict_numbers(days, now),
        "target_fp_per_day": TARGET_FP_PER_DAY,
        "within_target": within,  # None: depende de las alertas que aún no ha revisado nadie
    }


def by_kind(days: int = 7, now: datetime | None = None) -> dict[str, dict[str, int]]:
    """Por tipo de hallazgo: cuántos se vieron nuevos, cuántos aceptó una persona como normales y cuántas veces deshizo
    lo que Arx había hecho por uno. Solo tipos del catálogo (kinds.py) y cifras; lo que caduca solo o corrige el propio
    operador IA no cuenta."""
    from arx import kinds
    since = (now or datetime.now(timezone.utc)) - timedelta(days=days)
    out: dict[str, dict[str, int]] = {}
    for e in _events(since):
        t = _when(e)
        if t is None or t < since:
            continue
        if e.get("kind") == "incident" and e.get("new"):
            what, of = "seen", [e.get("finding_kind")]
        elif e.get("kind") == "accepted" and e.get("by") != "ai":
            what, of = "accepted", [e.get("finding_kind")]
        elif isinstance(e.get("finding_kinds"), list):
            what, of = "reverted", e["finding_kinds"]
        else:
            continue
        for k in of:
            if isinstance(k, str) and k in kinds.FINDING_KINDS:
                out.setdefault(k, {"seen": 0, "accepted": 0, "reverted": 0})[what] += 1
    return dict(sorted(out.items()))


def ai_metrics(days: int = 7) -> dict:
    """E8: lo que costó y acertó el operador IA (solo números: se puede compartir)."""
    from arx.ai import corpus, usage
    u = usage.summary(days)
    prec = corpus.precision(days=max(days, 30))
    return {"queries": u["calls"], "tokens_in": u["in"], "tokens_out": u["out"], "reused": u["reused"],
            "usd": u["usd"] if u["usd"] else None, "priced": u["priced"],
            "precision": {m: {k: v for k, v in p.items()} for m, p in prec.items()}}


def run(days: int = 7, as_json: bool = False) -> int:
    m = compute(days)
    m["ai_operator"] = ai_metrics(days)
    m["by_kind"] = by_kind(days)
    if as_json:
        print(json.dumps(m, ensure_ascii=False, indent=1))
        return 0
    if not m["days_covered"]:
        print(tr("Nothing to measure yet: Arx has not recorded any event."))
        return 0
    print(tr("\n▸ Arx: noise on this host (last {days_covered} days)",
             days_covered=m['days_covered']))
    print(tr("  new findings          {findings_new}", findings_new=m['findings_new']))
    print(tr("  high or critical      {alerts_high}  ({alerts_high_per_day}/day)",
             alerts_high=m['alerts_high'], alerts_high_per_day=m['alerts_high_per_day']))
    print(tr("  false positives       {false_positives}  ({false_positives_per_day}/day · target < "
             "{TARGET_FP_PER_DAY}/day)",
             false_positives=m['false_positives'], false_positives_per_day=m['false_positives_per_day'],
             TARGET_FP_PER_DAY=TARGET_FP_PER_DAY))
    print(tr("  high, unreviewed      {unreviewed_high}", unreviewed_high=m['unreviewed_high']))
    verdict = {True: tr("yes"), False: "no", None: tr("cannot tell yet: review the alerts")}[m["within_target"]]
    print(tr("  within target         {verdict}", verdict=verdict))
    print(tr("  automatic actions     {automatic_actions}",
             automatic_actions=m['automatic_actions']))
    if m["accounts_locked_by_model"]:
        print(tr("  accounts locked by the model  {accounts_locked_by_model}",
                 accounts_locked_by_model=m['accounts_locked_by_model']))
    if m["reverted_untyped"]:
        print(tr("  put back by you, with no finding type on record  {n}", n=m["reverted_untyped"]))
    if m["model_verdicts_asked"]:
        print(tr("  model verdicts        {valid}/{asked} valid  ({absent} missing)",
                 valid=m['model_verdicts_valid'], asked=m['model_verdicts_asked'],
                 absent=m['model_verdicts_absent']))
    for kind, n in m["high_by_kind"].items():
        print(f"    {kind:<18} {n}")
    ai = m["ai_operator"]
    if ai["queries"] or ai["reused"]:
        print(tr("  AI operator           {q} queries · {t} tokens · {r} reused{money}", q=ai["queries"],
                 t=ai["tokens_in"] + ai["tokens_out"], r=ai["reused"],
                 money=f" · {ai['usd']:.2f} USD" if ai["usd"] else ""))
        for model, p in sorted(ai["precision"].items()):
            print(tr("    {model:<18} precision {p} ({c} confirmed, {f} refuted)", model=model[:18],
                     p=f"{p['precision']}%" if p["precision"] is not None else "—", c=p["confirmed"], f=p["refuted"]))
    print(tr("\n  A false positive only counts if you mark it (arx accept, arx unlock): whatever "
             "you do not review"))
    print(tr("  shows as «unreviewed», not as a hit. To share only the numbers: arx metrics "
             "--json\n"))
    return 0
