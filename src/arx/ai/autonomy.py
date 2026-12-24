"""Arx · ai.autonomy: qué puede hacer el operador solo, por gravedad, y en sombra hasta que tú digas (E4)

Niveles (`ai.level`, por gravedad):
  0 Explica     no ejecuta nada
  1 Consulta    propone; la acción espera tu palabra (`arx authorize`)
  2 Reversible  Tier 1: contener, bloquear el origen, soltar lo que contuvo él
  3 Operador    además Tier 2 reversible por diseño (cuarentena, restaurar, bloquear cuenta) en alto y crítico; lo
                irreversible (terminar un proceso) solo en crítico con certeza ≥ 85

Por defecto `{crit: 3, high: 3, med: 1, low: 0}` y EN SOMBRA (`ai.shadow`, cierto) para lo AMBIGUO: el operador
decide y anota lo que habría hecho, y la capa determinista actúa como siempre.

P0-3 (plan definitivo de 0.1.0): la sombra es solo para lo ambiguo.
  · Lo evidente no espera: un incidente con señales claras de daño (las que retienen un proceso) o que es parte de una
    historia de cuenta sobre su umbral (intrusion.py) lo decide el operador fuera de la sombra, con sus niveles y sus
    certezas de siempre.
  · La sombra se levanta sola cuando su precisión medida lo justifica (en el corpus, con lo que tú etiquetas al
    deshacer, aceptar o decir «hizo bien»): ≥ 95 % en ≥ 30 casos, o 14 días sin un solo desacuerdo con al menos 5
    decisiones y 10 acuerdos etiquetados (sin etiquetas no hay prueba). Te avisa, con un botón para volver; si
    vuelves, ya no sale sola.
  · Y vuelve sola si, fuera de ella, su precisión cae (2 desacuerdos, o < 90 % con ≥ 5 casos etiquetados): avisa y
    vuelve a medir desde cero.

Límites de alcance (además de las salvaguardas de siempre de `response`):
  · nada de Tier 2 automático sobre un servicio que la base aprendió, sobre una cuenta con una sesión legítima
    verificada, ni sobre lo que `response.protected_reason` protege;
  · `release` (aflojar) solo con un veredicto «benign», evidencia de fiar y certeza ≥ 85;
  · un veredicto y una acción que se contradicen (benign + contener, threat + soltar) se preguntan;
  · como mucho `ai.max_actions_per_hour` acciones automáticas por hora.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from arx import redact
from arx import config
from arx.ai import verdict as ver
from arx.i18n import tr

DEFAULT_LEVELS = {"crit": 3, "high": 3, "med": 1, "low": 0, "info": 0}
MAX_ACTIONS_PER_HOUR = 10
HARDENING = ("contain", "block_origin", "quarantine", "restore", "lock_account", "end_process")


SHADOW_EXIT_PRECISION = 95
SHADOW_EXIT_CASES = 30
SHADOW_EXIT_DAYS = 14
SHADOW_EXIT_MIN_DECISIONS = 5
SHADOW_EXIT_MIN_AGREED = 10       # el camino de 14 días también pide acuerdos etiquetados: sin etiquetas no hay prueba
SHADOW_RETURN_REFUTED = 2         # fuera de la sombra: dos desacuerdos…
SHADOW_RETURN_PRECISION = 90      # …o menos del 90 % con al menos SHADOW_RETURN_MIN casos, y vuelve sola
SHADOW_RETURN_MIN = 5


def _shadow_path():
    return config.state_dir() / "ai_shadow.json"


def shadow_state() -> dict:
    """{since, left_at, why, returned_at, measure_from, auto_returns}: cuándo empezó la sombra, si salió sola, si
    volviste tú y, si volvió sola, desde cuándo se mide otra vez."""
    return config.read_json(_shadow_path(), {}) or {}


def settings(cfg: dict | None) -> dict:
    ai = (cfg or {}).get("ai") or {}
    levels = dict(DEFAULT_LEVELS)
    for sev, lv in (ai.get("level") or {}).items():
        if sev in levels and isinstance(lv, int) and 0 <= lv <= 3:
            levels[sev] = lv
    st = shadow_state()
    shadow = ai.get("shadow", True) is not False and not (st.get("left_at") and not st.get("returned_at"))
    return {"levels": levels, "shadow": shadow,
            "max_actions_per_hour": int(ai.get("max_actions_per_hour") or MAX_ACTIONS_PER_HOUR)}


def shadow_exit_due(now: datetime | None = None, cfg: dict | None = None) -> str | None:
    """Por qué la sombra puede levantarse ya, o None. Nunca si la configuración la quiere fija (`ai.shadow_auto`
    falso), si ya salió o si volviste tú a ella. Tras una vuelta automática mide desde la vuelta (`measure_from`)."""
    now = now or datetime.now(timezone.utc)
    ai = (cfg or {}).get("ai") or {}
    st = shadow_state()
    if ai.get("shadow", True) is False or ai.get("shadow_auto") is False or st.get("left_at") or st.get("returned_at"):
        return None
    if not st.get("since"):
        st["since"] = now.isoformat(timespec="seconds")
        config.write_json(_shadow_path(), st)
    confirmed, refuted, decisions_n = _cases(now, since=st.get("measure_from"))
    labeled = confirmed + refuted
    if labeled >= SHADOW_EXIT_CASES and 100 * confirmed >= SHADOW_EXIT_PRECISION * labeled:
        return tr("{p} % right in {n} cases you labeled", p=round(100 * confirmed / labeled), n=labeled)
    try:
        since = datetime.fromisoformat(st["since"])
    except (KeyError, TypeError, ValueError):
        return None
    if now - since >= timedelta(days=SHADOW_EXIT_DAYS) and refuted == 0 and decisions_n >= SHADOW_EXIT_MIN_DECISIONS \
            and confirmed >= SHADOW_EXIT_MIN_AGREED:
        return tr("{d} days without a single disagreement ({n} decisions, {a} you confirmed)", d=SHADOW_EXIT_DAYS,
                  n=decisions_n, a=confirmed)
    return None


def _cases(now: datetime, since: str | None = None) -> tuple[int, int, int]:
    """(acuerdos, desacuerdos, decisiones) por CASO desde `since` (o los últimos SHADOW_EXIT_DAYS × 4 días)."""
    from arx.ai import corpus
    labels = corpus.labels()
    # un CASO es un comportamiento (bfp) o un incidente, una vez: un hallazgo que se repite (y sus veredictos
    # reutilizados) no cuenta treinta veces, ni un «hizo bien», que etiqueta todas sus entradas, vale por treinta
    cases: dict[str, dict] = {}
    for e in corpus.entries(SHADOW_EXIT_DAYS * 4, now):
        if since and str(e.get("at", "")) < since:
            continue
        if e.get("reused"):
            continue
        key = str(e.get("bfp") or e.get("id") or "")
        if not key:
            continue
        tag = (labels.get(e.get("id")) or {}).get("label")
        c = cases.setdefault(key, {"decided": False, "agree": None})
        c["decided"] = c["decided"] or (e.get("verdict") in ("threat", "suspicion")
                                        and e.get("decided") not in (None, "none", "keep", "escalate"))
        # como corpus.precision: una amenaza confirmada o refutada; un «benigno» que era amenaza, refutado; un
        # «benigno» que tú también das por falso positivo, de acuerdo
        verdict = e.get("verdict")
        if tag in ("tp", "fp") and verdict in ("threat", "suspicion"):
            c["agree"] = tag == "tp"
        elif tag in ("tp", "fp") and verdict == "benign":
            c["agree"] = tag == "fp"
    confirmed = sum(1 for c in cases.values() if c["agree"] is True)
    refuted = sum(1 for c in cases.values() if c["agree"] is False)
    decisions_n = sum(1 for c in cases.values() if c["decided"])
    return confirmed, refuted, decisions_n


def shadow_return_due(now: datetime | None = None) -> str | None:
    """Fuera de la sombra (porque salió sola): ¿la precisión cayó? Desde que salió: dos desacuerdos, o menos del 90 % con
    al menos SHADOW_RETURN_MIN casos etiquetados. Entonces vuelve sola (y vuelve a medir desde cero)."""
    now = now or datetime.now(timezone.utc)
    st = shadow_state()
    if not st.get("left_at") or st.get("returned_at"):
        return None
    confirmed, refuted, _n = _cases(now, since=st["left_at"])
    labeled = confirmed + refuted
    if refuted >= SHADOW_RETURN_REFUTED or (labeled >= SHADOW_RETURN_MIN
                                            and 100 * confirmed < SHADOW_RETURN_PRECISION * labeled):
        return tr("{r} disagreements in {n} cases labeled since it left the shadow", r=refuted, n=labeled)
    return None


def return_to_shadow(why: str, now: datetime | None = None) -> None:
    """Vuelta automática: a la sombra, y a medir otra vez desde ahora (podrá salir de nuevo si lo vuelve a ganar)."""
    now = now or datetime.now(timezone.utc)
    st = shadow_state()
    st.pop("left_at", None)
    at = now.isoformat(timespec="seconds")
    st.update(since=at, measure_from=at, auto_returns=int(st.get("auto_returns") or 0) + 1,
              last_return_why=why)
    config.write_json(_shadow_path(), st)


def leave_shadow(why: str, now: datetime | None = None) -> None:
    now = now or datetime.now(timezone.utc)
    st = shadow_state()
    st.update(left_at=now.isoformat(timespec="seconds"), why=why)
    config.write_json(_shadow_path(), st)


def back_to_shadow(by: str, now: datetime | None = None) -> None:
    """Tu botón «volver a la sombra»: y ya no sale sola."""
    now = now or datetime.now(timezone.utc)
    st = shadow_state()
    st.update(returned_at=now.isoformat(timespec="seconds"), returned_by=by)
    config.write_json(_shadow_path(), st)


def _actions_path():
    return config.state_dir() / "ai_actions.json"


def recent_actions(now: datetime | None = None, who: str | None = None) -> list[dict]:
    """Las acciones automáticas de la última hora, {at, who}; con `who`, solo las que provocó ese actor."""
    now = now or datetime.now(timezone.utc)
    cut = now - timedelta(hours=1)
    out = []
    for e in config.read_json(_actions_path(), []) or []:
        e = e if isinstance(e, dict) else {"at": e}   # una versión anterior guardaba solo la hora
        try:
            if datetime.fromisoformat(e.get("at")) > cut and (who is None or e.get("who") == who):
                out.append(e)
        except (TypeError, ValueError):
            continue
    return out


def _from_net(who: str | None) -> bool:
    from arx.ai import usage
    return usage.from_net(who)


def actor_cap(per_hour: int) -> int:
    """Cuántas de las acciones de la hora puede provocar un solo actor: un tercio, y al menos una."""
    return max(1, -(-per_hour // 3)) if per_hour > 0 else 0


def net_cap(per_hour: int) -> int:
    """Y cuántas todo lo que viene de la red, junto: la mitad, y al menos una."""
    return max(1, per_hour // 2) if per_hour > 0 else 0


def note_action(now: datetime | None = None, who: str | None = None) -> None:
    now = now or datetime.now(timezone.utc)
    config.write_json(_actions_path(), recent_actions(now) + [{"at": now.isoformat(timespec="seconds"),
                                                               **({"who": who} if who else {})}])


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
            down(tr("you reverted this same behavior on {at}: asking you instead", at=redact.cut(ctx["reverted"], 16)))
        elif tier >= 2 and ctx.get("learned_service"):
            down(tr("a service the baseline learned: Tier 2 needs your word"))
        elif action == "lock_account" and ctx.get("live_admin_session"):
            down(tr("the account has a verified live session: locking it needs your word"))
        elif len(recent_actions(now)) >= s["max_actions_per_hour"]:
            down(tr("already {n} automatic actions in the last hour", n=s["max_actions_per_hour"]))
        elif ctx.get("who") not in (None, "?") and \
                len(recent_actions(now, ctx["who"])) >= actor_cap(s["max_actions_per_hour"]):
            from arx.ai import usage
            down(tr("already {n} automatic actions in the last hour because of {who}",
                    n=actor_cap(s["max_actions_per_hour"]), who=usage.who_text(ctx["who"])))
        elif _from_net(ctx.get("who")) and \
                sum(_from_net(e.get("who")) for e in recent_actions(now)) >= net_cap(s["max_actions_per_hour"]):
            down(tr("already {n} automatic actions in the last hour because of what comes from the network",
                    n=net_cap(s["max_actions_per_hour"])))
    if level == 0 and action == "escalate":
        action = "none"  # nivel «explica»: ni pregunta
    tier = ver.ACTION_TIER[action]
    would = tier >= 1
    # P0-3: lo evidente (señales claras de daño, o una historia de cuenta sobre su umbral) no espera a la sombra
    evident = bool(ctx.get("evident")) and action in HARDENING
    return {"action": action, "proposed": proposed, "tier": tier, "would_execute": would,
            "execute": would and (not s["shadow"] or evident), "shadow": s["shadow"] and not evident,
            "evident": evident, "why_not": why}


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
