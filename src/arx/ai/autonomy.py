"""Arx · ai.autonomy: qué puede hacer el operador solo, por gravedad, y en sombra hasta que tú digas (E4)

Niveles (`ai.level`, por gravedad):
  0 Explica     no ejecuta nada
  1 Consulta    propone; la acción espera tu palabra (`arx authorize`)
  2 Reversible  Tier 1: contener, bloquear el origen, soltar lo que contuvo él
  3 Operador    además Tier 2 reversible por diseño (cuarentena, restaurar, bloquear cuenta) en alto y crítico; lo
                irreversible (terminar un proceso) solo en crítico con certeza ≥ 85

Por defecto `{crit: 3, high: 3, med: 1, low: 0}` y EN SOMBRA (`ai.shadow`, cierto): el operador decide y anota lo que
habría hecho, la capa determinista actúa como siempre. Tras la maduración, `arx ai` enseña su historial y su precisión
y te ofrece salir de la sombra; nunca sale solo.

Límites de alcance (además de las salvaguardas de siempre de `response`):
  · nada de Tier 2 automático sobre un servicio que la base aprendió, sobre una cuenta con una sesión legítima
    verificada, ni sobre lo que `response.protected_reason` protege;
  · `release` (aflojar) solo con un veredicto «benign», evidencia de fiar y certeza ≥ 85;
  · un veredicto y una acción que se contradicen (benign + contener, threat + soltar) se preguntan;
  · como mucho `ai.max_actions_per_hour` acciones automáticas por hora.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from arx import config
from arx.ai import verdict as ver
from arx.i18n import tr

DEFAULT_LEVELS = {"crit": 3, "high": 3, "med": 1, "low": 0, "info": 0}
MAX_ACTIONS_PER_HOUR = 10
HARDENING = ("contain", "block_origin", "quarantine", "restore", "lock_account", "end_process")


def settings(cfg: dict | None) -> dict:
    ai = (cfg or {}).get("ai") or {}
    levels = dict(DEFAULT_LEVELS)
    for sev, lv in (ai.get("level") or {}).items():
        if sev in levels and isinstance(lv, int) and 0 <= lv <= 3:
            levels[sev] = lv
    return {"levels": levels, "shadow": ai.get("shadow", True) is not False,
            "max_actions_per_hour": int(ai.get("max_actions_per_hour") or MAX_ACTIONS_PER_HOUR)}


def _actions_path():
    return config.state_dir() / "ai_actions.json"


def recent_actions(now: datetime | None = None) -> list[str]:
    now = now or datetime.now(timezone.utc)
    cut = now - timedelta(hours=1)
    out = []
    for at in config.read_json(_actions_path(), []) or []:
        try:
            if datetime.fromisoformat(at) > cut:
                out.append(at)
        except (TypeError, ValueError):
            continue
    return out


def note_action(now: datetime | None = None) -> None:
    now = now or datetime.now(timezone.utc)
    config.write_json(_actions_path(), recent_actions(now) + [now.isoformat(timespec="seconds")])


def decide(v: dict, cert: dict, kind: str, sev: str | None, ctx: dict, cfg: dict | None,
           now: datetime | None = None) -> dict:
    """La decisión final sobre la acción que propuso el modelo.

    {action, proposed, tier, execute, would_execute, shadow, why_not}. `ctx`: hechos del contexto que comprueba el
    código (learned_service, live_admin_session, protected).
    """
    s = settings(cfg)
    proposed, action = v["action"], v["action"]
    level = s["levels"].get(sev or "", 0)
    why = None
    value = cert["value"]

    def down(reason: str, to: str = "escalate"):
        nonlocal action, why
        action, why = to, reason

    # Lo que no tiene sentido ni se pregunta: una acción que no existe para este tipo, un veredicto que la contradice o
    # aflojar sin evidencia de fiar. «Preguntarte» solo ofrece lo que el código daría por bueno con tu palabra.
    if action not in ver.allowed_actions(kind):
        down(tr("that action does not exist for this kind of finding"), to="none")
    elif v["verdict"] in ("benign", "unknown") and action in HARDENING:
        down(tr("the verdict and the action contradict each other"), to="none")
    elif v["verdict"] in ("threat", "suspicion") and action == "release":
        down(tr("the verdict and the action contradict each other"), to="none")
    elif action == "release" and (v["verdict"] != "benign" or not cert["trusted_cited"]
                                  or value < ver.RELEASE_MIN_CERTAINTY):
        down(tr("loosening needs trustworthy evidence and certainty ≥ {n}", n=ver.RELEASE_MIN_CERTAINTY), to="none")
    elif action in HARDENING and ctx.get("protected"):
        # lo protegido (root, la última cuenta de administración, el puerto SSH, PID 1, Arx) no se toca, ni con tu
        # palabra: va antes que la certeza y el nivel para que nunca acabe en «preguntarte»
        down(tr("protected: {why}", why=ctx["protected"]), to="keep")
    tier = ver.ACTION_TIER[action]
    if tier >= 1 and why is None:
        if value < ver.MIN_CERTAINTY[tier]:
            down(tr("certainty {v} below the {n} this action needs", v=value, n=ver.MIN_CERTAINTY[tier]))
        elif tier == 3 and (sev != "crit" or level < 3):
            down(tr("irreversible actions only for critical findings at level 3"))
        elif tier == 2 and (level < 3 or sev not in ("crit", "high")):
            down(tr("level {lv} for {sev} does not allow this action on its own", lv=level, sev=sev))
        elif tier == 1 and level < 2:
            down(tr("level {lv} for {sev} does not allow this action on its own", lv=level, sev=sev))
        elif ctx.get("reverted") and action in HARDENING:
            # E5: lo revertiste tú; el operador tampoco vuelve a actuar solo sobre el mismo comportamiento
            down(tr("you reverted this same behavior on {at}: asking you instead", at=str(ctx["reverted"])[:16]))
        elif tier >= 2 and ctx.get("learned_service"):
            down(tr("a service the baseline learned: Tier 2 needs your word"))
        elif action == "lock_account" and ctx.get("live_admin_session"):
            down(tr("the account has a verified live session: locking it needs your word"))
        elif len(recent_actions(now)) >= s["max_actions_per_hour"]:
            down(tr("already {n} automatic actions in the last hour", n=s["max_actions_per_hour"]))
    if level == 0 and action == "escalate":
        action = "none"  # nivel «explica»: ni pregunta
    tier = ver.ACTION_TIER[action]
    would = tier >= 1
    return {"action": action, "proposed": proposed, "tier": tier, "would_execute": would,
            "execute": would and not s["shadow"], "shadow": s["shadow"], "why_not": why}


def impact(action: str, finding: dict) -> str:
    """Qué cambia si se ejecuta, en una frase (lo calcula el código, no el modelo)."""
    t = finding.get("target") if isinstance(finding.get("target"), dict) else {}
    what = t.get("exe") or t.get("path") or t.get("user") or t.get("ip") or finding.get("item") or "?"
    unit = t.get("unit") or ""
    texts = {
        "contain": tr("{what} is suspended or loses its network; {unit} keeps running", what=what,
                      unit=unit or tr("the rest of the server")),
        "block_origin": tr("{ip} cannot reach this server for an hour", ip=t.get("ip") or what),
        "quarantine": tr("{what} is moved to quarantine (arx restore puts it back)", what=what),
        "restore": tr("{what} goes back to its sealed version; the current one is kept in quarantine", what=what),
        "lock_account": tr("account {user} cannot log in and its sessions are closed (arx unlock reverts it)",
                           user=str(t.get("user") or what).partition("@")[0]),
        "end_process": tr("{what} ends: this cannot be undone", what=what),
        "release": tr("Arx lifts what it did on {what}", what=what),
    }
    return texts.get(action, "")
