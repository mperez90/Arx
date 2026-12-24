"""Arx · lasting — un destino con el que alguien habla a todas horas, tenga el ritmo que tenga (0.1.2).

`beacon` y `flowwatch` buscan un ritmo. Aquí la prueba es la persistencia por sí sola: durante las últimas 24 horas completas
ese actor habló con ese destino en casi todas (COVERAGE), con BEATS_MIN minutos o más, y sin el ciclo de una persona o de un
trabajo diario (cada cuarto del día trae al menos la mitad de su parte); o mantuvo abierta la misma conexión todo ese tiempo.

Lo legítimo también hace eso (una réplica, una cola, un websocket, una API que usan los clientes a todas horas), así que solo
se dice cuando además el destino es raro para ese actor:

  · una dirección que nadie resolvió por DNS;
  · un nombre que parece generado, o una mala reputación;
  · un destino que estrenó cuando Arx ya había aprendido lo suyo, si ese actor no estrena destinos a menudo.

Y lo contrario: quien vuelve a ese destino cada varias horas, o una vez al día, con un intervalo parecido (0.1.3). Un día no da
para verlo: el cuaderno recuerda en qué medias horas habló en los diez últimos, y se mira con SLOW_BEATS veces o más en cinco
días. Con pocas veces el azar también parece un ritmo, así que cuantas menos, más parejo se pide (SLOW_CV: medido con 1500 series
por caso, las llegadas al azar y las de una persona pasan menos del 1 %, y un latido de 3 h a un día con un jitter del 50 %, todas).
Un trabajo a su hora que estrena destino es lo de siempre de un programa nuevo: solo por eso no se dice.

Es medio y no actúa ni cuenta en la historia de la cuenta: `egressbook.measure` guarda, de todo lo que persiste, cuándo habría
pasado la prueba con 6, 12 y 24 horas, para ajustarla con el tráfico real. Lo que `beacon` ya aprendió o aceptó no se repite.
"""
from __future__ import annotations

import math
import time

SET_KEY = "egress_lasting"
WINDOWS = (6, 12, 24)             # se mide con las tres; se dice con la última
COVERAGE = 0.9
BEATS_PER_HOUR = 1                # y de media, al menos un minuto con conexiones por hora
QUARTER_SHARE = 0.5
MANY_NEW, MANY_USED = 20, 40      # quien estrena tantos en una semana, o habla con tantos (un proxy, un monitor): uno más no es noticia
NEW_SPAN_S = 7 * 86400
SLOW_BEATS, SLOW_SPAN = 7, 5 * 48  # veces, y medias horas de la primera a la última
SLOW_EVERY = 4                    # y entre dos, al menos dos horas: con menos lo ve `beacon` en un día
SLOW_CV = ((20, 0.55), (12, 0.4), (0, 0.25))      # (con tantos intervalos, lo que pueden variar)
SLOW_TAIL = 2.5
CLOCK_CV = 0.1                    # a su hora: un cron, un temporizador
_state: dict = {"cands": []}


def offer(cands: list[dict]) -> None:
    """Lo que vieron `beacon`, `flowwatch` y `udpwatch` en su análisis: {who, label, user, uid, dest, ip, port, hours, slots, open_h,
    literal, learns, knew, beats}; y `since`, si se empezó a mirar después que el resto. Lo recoge `judge` en el mismo barrido."""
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


def slow(slots: list[int]) -> dict | None:
    """{every, cv, beats, days} si esas medias horas son las de alguien que vuelve cada varias horas con un intervalo parecido."""
    beats = [s for i, s in enumerate(slots) if not i or s - slots[i - 1] > 1]        # dos seguidas son una vez
    if len(beats) < SLOW_BEATS or beats[-1] - beats[0] < SLOW_SPAN:
        return None
    gaps = sorted(b - a for a, b in zip(beats, beats[1:]))
    n, mean, mid = len(gaps), sum(gaps) / len(gaps), gaps[len(gaps) // 2]
    cv = math.sqrt(sum((g - mean) ** 2 for g in gaps) / n) / mean
    if mid < SLOW_EVERY or cv > next(top for least, top in SLOW_CV if n >= least) or gaps[int((n - 1) * 0.95)] > SLOW_TAIL * mid:
        return None
    return {"every": mid / 2, "cv": round(cv, 2), "beats": len(beats), "days": round((beats[-1] - beats[0]) / 48)}


def _merge(cands: list[dict]) -> dict[str, dict]:
    """Un candidato por par: sus direcciones, juntas (una API que rota es un destino)."""
    from arx.modules import egressbook
    out: dict[str, dict] = {}
    for c in cands:
        k = egressbook.key(c["who"], c["dest"], c["port"])
        e = out.get(k)
        if e is None:
            out[k] = {**c, "hours": dict(c.get("hours") or {}), "slots": set(c.get("slots") or ()), "open_h": c.get("open_h") or 0.0}
            continue
        for h, n in (c.get("hours") or {}).items():
            e["hours"][h] = min(60, e["hours"].get(h, 0) + n)
        e["slots"] |= set(c.get("slots") or ())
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
    known, accepted = beacon.Known(known or ()), beacon.Known(accepted or ())
    out, learn, inodes = [], [], {}
    for k, c in _merge(cands).items():
        start = max(since or 0, c.get("since") or 0)
        first = egressbook.use(c["who"], c["dest"], c["port"], now)
        hours = egressbook.hours(k, c["hours"], now)
        passed = {w: persistence(hours, now, w) or ({"cov": 1.0, "beats": sum(hours.values()), "quarter": 1.0}
                                                    if c["open_h"] >= w else None) for w in WINDOWS}
        beat = slow(egressbook.slots(k, c["slots"], now))
        marks = [w for w, got in passed.items() if got] + (["slow"] if beat else [])
        if not marks or c.get("shared"):
            continue
        reasons = []
        if c.get("literal"):
            reasons.append("bare")
        if beacon._bad_reputation(c["ip"]):
            reasons.append("reputation")
        if c["dest"] != c["ip"] and dnswatch.dga_like(c["dest"]):
            reasons.append("generated")
        fresh = first >= start + NEW_SPAN_S and now - first < 4 * NEW_SPAN_S
        # por UDP, mandar un paquete a muchos no cuesta nada: cuentan los que duran
        many = [egressbook.newcomers(c["who"], when, bool(c.get("udp"))) for when in (now - NEW_SPAN_S, 0)] if fresh else []
        if fresh and not c["learns"] and not c.get("mesh") and not c["who"].startswith("container:") and \
                many[0] < MANY_NEW and many[1] < MANY_USED:
            reasons.append("new")
        got = passed[WINDOWS[-1]]
        clock = bool(beat) and beat["cv"] <= CLOCK_CV and reasons == ["new"]
        slowly = beat if beat and not got and not clock else None
        # lo que ya estaba cuando se empezó a apuntar no es de ahora
        c["knew"] = bool(c.get("knew")) or first <= start + 3600
        quiet = known.like(k) or accepted.like(k) or accepted.like(f"{c['who']}|{beacon.ANY}|{c['port']}") or c.get("beaconing")
        learning = c["learns"]
        if slowly:       # verlo lleva más que aprender: lo que empezó entonces es de entonces, y lo de su primera vuelta ya estaba
            c["knew"] = c["knew"] or first <= start + 1.5 * slowly["every"] * 3600
            learning = learning or first < start + NEW_SPAN_S
        named = not c.get("literal") or c["knew"]
        learns = learning and named and not {"reputation", "generated"} & set(reasons)
        verdict = "known" if quiet else "clock" if clock and not got else "short" if not (got or slowly) else \
            "learned" if learns else "told" if reasons else "usual"
        egressbook.measure("lasting", k, marks, now, why=reasons, verdict=verdict, **(got or beat or passed[marks[-1]]),
                           open_h=round(c["open_h"], 1))
        if quiet or not (got or slowly):
            continue
        if learns:
            learn.append(k)
            continue
        if not reasons or egressbook.said(k, now):
            continue
        inodes[k] = c.get("inode")
        why = {"bare": tr("an address nobody looked up by DNS"), "reputation": tr("an address with a bad reputation"),
               "generated": tr("a name that looks machine-generated"), "new": tr("a destination new for it")}
        shown = c["dest"] if c["dest"] == c["ip"] else f"{c['dest']} ({c['ip']})"
        port = f"{c['port']}/udp" if c.get("udp") else c["port"]
        out.append({
            "sev": "med", "kind": "egress_lasting", "set": SET_KEY, "item": k,
            "detail": tr("{who} goes back to {dst}:{port} about every {h} h, {n} times in {d} days: {why}", who=c["label"], dst=shown,
                         port=port, h=f"{slowly['every']:g}", n=slowly["beats"], d=slowly["days"],
                         why="; ".join(why[r] for r in reasons)) if slowly else
            tr("{who} has been talking to {dst}:{port} at every hour of the last {h}: {why}", who=c["label"],
               dst=shown, port=port, h=f"{WINDOWS[-1]} h", why="; ".join(why[r] for r in reasons)),
            "why": tr("something that asks for orders a few times a day looks like this, and so does the check for updates of a "
                      "program. If it is yours: arx accept") if slowly else
            tr("something that keeps a channel open day and night, without a rhythm, is how a patient implant works; "
               "a new integration, a queue or a replica does it too. If it is yours: arx accept"),
            "target": {"principal": c["who"], "label": c["label"], "shown": f"{c['dest']}:{port}", "destination": c["dest"],
                       "port": c["port"], "reasons": reasons, "beats": (got or slowly)["beats"],
                       **({"every_h": slowly["every"], "days": slowly["days"]} if slowly else
                          {"coverage": got["cov"], "open_hours": round(c["open_h"], 1)}),
                       **({"user": c["user"], "uid": c["uid"]} if c.get("user") else {})},
            "fp_key": f"egress_lasting|{k}"})
    out = _without_ssh(out, inodes)
    egressbook.say([f["item"] for f in out], now)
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
