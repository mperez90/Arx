"""Arx · lasting — un destino con el que alguien habla a todas horas, tenga el ritmo que tenga (0.1.2).

`beacon` y `flowwatch` buscan un ritmo. Aquí la prueba es la persistencia por sí sola: durante las últimas 24 horas completas
ese actor habló con ese destino en casi todas (COVERAGE), con BEATS_MIN minutos o más, y sin el ciclo de una persona o de un
trabajo diario (cada cuarto del día trae al menos la mitad de su parte); o mantuvo abierta la misma conexión todo ese tiempo.

Lo legítimo también hace eso (una réplica, una cola, un websocket, una API que usan los clientes a todas horas), así que solo
se dice cuando además el destino es raro para ese actor:

  · una dirección que nadie resolvió por DNS;
  · un nombre que parece generado, o una mala reputación;
  · un destino que estrenó cuando Arx ya había aprendido lo suyo, si ese actor no estrena destinos a menudo.

Es medio y no actúa ni cuenta en la historia de la cuenta: `egressbook.measure` guarda, de todo lo que persiste, cuándo habría
pasado la prueba con 6, 12 y 24 horas, para ajustarla con el tráfico real. Lo que `beacon` ya aprendió o aceptó no se repite.
"""
from __future__ import annotations

import time

SET_KEY = "egress_lasting"
WINDOWS = (6, 12, 24)             # se mide con las tres; se dice con la última
COVERAGE = 0.9
BEATS_PER_HOUR = 1                # y de media, al menos un minuto con conexiones por hora
QUARTER_SHARE = 0.5
MANY_NEW = 20                     # quien estrena tantos destinos en una semana (un proxy, un rastreador): que uno sea nuevo no dice nada
NEW_SPAN_S = 7 * 86400
TELL_EVERY_S = 24 * 3600
_state: dict = {"told": {}, "cands": []}


def offer(cands: list[dict]) -> None:
    """Lo que vieron `beacon` y `flowwatch` en su análisis: {who, label, user, uid, dest, ip, port, hours, open_h, literal,
    learns, knew, beats}. Lo recoge `judge` en el mismo barrido."""
    _state["cands"] += cands


def persistence(hours: dict[int, int], now: float, window: int) -> dict | None:
    """{cov, beats, quarter} de las `window` últimas horas completas si pasa la prueba; None si no."""
    last = int(now // 3600) - 1
    n = [int(hours.get(h, 0)) for h in range(last - window + 1, last + 1)]
    beats, cov = sum(n), sum(1 for x in n if x) / window
    if cov < COVERAGE or beats < BEATS_PER_HOUR * window:
        return None
    # con tope por hora: una sola hora muy cargada no hace parecer vacías a las demás
    top = 3 * sorted(n)[window // 2]
    n = [min(x, top) for x in n]
    size = window // 4 or 1
    quarters = [sum(n[i:i + size]) for i in range(0, size * 4, size)]
    quarter = min(quarters) / (sum(quarters) / 4) if sum(quarters) else 0.0
    if quarter < QUARTER_SHARE:
        return None
    return {"cov": round(cov, 2), "beats": beats, "quarter": round(quarter, 2)}


def _merge(cands: list[dict]) -> dict[str, dict]:
    """Un candidato por par: sus direcciones, juntas (una API que rota es un destino)."""
    from arx.modules import egressbook
    out: dict[str, dict] = {}
    for c in cands:
        k = egressbook.key(c["who"], c["dest"], c["port"])
        e = out.get(k)
        if e is None:
            out[k] = {**c, "hours": dict(c.get("hours") or {}), "open_h": c.get("open_h") or 0.0}
            continue
        for h, n in (c.get("hours") or {}).items():
            e["hours"][h] = min(60, e["hours"].get(h, 0) + n)
        e["open_h"] = max(e["open_h"], c.get("open_h") or 0.0)
        for flag in ("literal", "beaconing", "shared"):
            e[flag] = bool(e.get(flag)) or bool(c.get(flag))
    return out


def judge(known=(), accepted=(), since: float | None = None, now: float | None = None) -> tuple[list[dict], list[str]]:
    """(hallazgos, lo que se aprende) de lo ofrecido en este barrido. `accepted`: lo que `beacon` ya aprendió o aceptó;
    `since`: cuándo se empezó a apuntar (lo que ya se hacía entonces no es nuevo)."""
    from arx.i18n import tr
    from arx.modules import beacon, dnswatch, egress, egressbook
    now = time.time() if now is None else now
    cands, _state["cands"] = _state["cands"], []
    known, accepted, told = set(known or ()), set(accepted or ()), _state["told"]
    for k in [k for k, t in told.items() if now - t > TELL_EVERY_S]:
        told.pop(k, None)
    out, learn, inodes = [], [], {}
    for k, c in _merge(cands).items():
        first = egressbook.use(c["who"], c["dest"], c["port"], now)
        hours = egressbook.hours(k, c["hours"], now)
        passed = {w: persistence(hours, now, w) or ({"cov": 1.0, "beats": sum(hours.values()), "quarter": 1.0}
                                                    if c["open_h"] >= w else None) for w in WINDOWS}
        marks = [w for w, got in passed.items() if got]
        if not marks or c.get("shared"):
            continue
        reasons = []
        if c.get("literal"):
            reasons.append("bare")
        if beacon._bad_reputation(c["ip"]):
            reasons.append("reputation")
        if c["dest"] != c["ip"] and dnswatch.dga_like(c["dest"]):
            reasons.append("generated")
        fresh = first >= (since or 0) + NEW_SPAN_S and now - first < 4 * NEW_SPAN_S
        if fresh and not c["learns"] and not c["who"].startswith("container:") and egressbook.newcomers(c["who"], now - NEW_SPAN_S) < MANY_NEW:
            reasons.append("new")
        got = passed[WINDOWS[-1]]
        # lo que ya estaba cuando se empezó a apuntar no es de ahora
        c["knew"] = bool(c.get("knew")) or first <= (since or 0) + 3600
        quiet = k in known or k in accepted or f"{c['who']}|{beacon.ANY}|{c['port']}" in accepted or c.get("beaconing")
        named = not c.get("literal") or c["knew"]
        learns = c["learns"] and named and not {"reputation", "generated"} & set(reasons)
        verdict = "known" if quiet else "short" if not got else "learned" if learns else "told" if reasons else "usual"
        egressbook.measure("lasting", k, marks, now, why=reasons, verdict=verdict, **(got or passed[marks[-1]]),
                           open_h=round(c["open_h"], 1))
        if quiet or not got:
            continue
        if learns:
            learn.append(k)
            continue
        if not reasons or k in told:
            continue
        inodes[k] = c.get("inode")
        why = {"bare": tr("an address nobody looked up by DNS"), "reputation": tr("an address with a bad reputation"),
               "generated": tr("a name that looks machine-generated"), "new": tr("a destination new for it")}
        shown = c["dest"] if c["dest"] == c["ip"] else f"{c['dest']} ({c['ip']})"
        out.append({
            "sev": "med", "kind": "egress_lasting", "set": SET_KEY, "item": k,
            "detail": tr("{who} has been talking to {dst}:{port} at every hour of the last {h}: {why}", who=c["label"],
                         dst=shown, port=c["port"], h=f"{WINDOWS[-1]} h", why="; ".join(why[r] for r in reasons)),
            "why": tr("something that keeps a channel open day and night, without a rhythm, is how a patient implant works; "
                      "a new integration, a queue or a replica does it too. If it is yours: arx accept"),
            "target": {"principal": c["who"], "label": c["label"], "shown": f"{c['dest']}:{c['port']}", "destination": c["dest"],
                       "port": c["port"], "reasons": reasons, "coverage": got["cov"], "beats": got["beats"],
                       "open_hours": round(c["open_h"], 1),
                       **({"user": c["user"], "uid": c["uid"]} if c.get("user") else {})},
            "fp_key": f"egress_lasting|{k}"})
    out = _without_ssh(out, inodes)
    told.update({f["item"]: now for f in out})
    egressbook.save(now)
    return egress.grouped(out, everyone=True), sorted(set(learn))


def _without_ssh(found: list[dict], inodes: dict) -> list[dict]:
    """Un cliente SSH no cuenta: sus túneles los juzga la cobertura de SSH. El programa que tiene cada conexión, de una pasada
    por /proc y solo de lo que se va a decir."""
    from arx.modules import flowwatch
    want = {i for i in (inodes.get(f["item"]) for f in found) if i}
    if not want:
        return found
    pids = flowwatch._owner_pids(want)
    return [f for f in found if not flowwatch._ssh_client(pids.get(inodes.get(f["item"])))]
