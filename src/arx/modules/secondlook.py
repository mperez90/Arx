"""Arx · secondlook — lo aprendido se vuelve a mirar (0.1.2).

Lo que un servicio o una cuenta hacía mientras se aprendía se toma por suyo, y por eso no se pregunta cada vez. Aquí se
contrasta después, sin preguntar por lo normal:

  · cada día (y en cuanto llega una vacuna), las direcciones aprendidas se comparan con las vacunas de la red de Arx y con la
    reputación. Una que está en una vacuna sale de lo aprendido de ese servicio y se avisa en alto; una con mala reputación se
    avisa en medio, y sigue aprendida: detrás de una dirección compartida puede haber de todo;
  · al cerrarse el aprendizaje de alguien, un resumen con lo que llama la atención de lo suyo: direcciones que nadie resolvió
    por DNS y nombres que parecen generados. Sigue valiendo; lo revisa una persona y lo acepta.

Lo aceptado no se vuelve a decir. Las consultas a la reputación van con su presupuesto (`intel`) y en su hilo: lo que se
pregunta en una pasada se lee en la siguiente.
"""
from __future__ import annotations

import ipaddress
import time
from typing import NamedTuple

SET_KEY = "learned_odd"
EVERY_S = 86400
AGAIN_S = 900                 # lo que se espera a la respuesta de la reputación
ASK_MAX = 60                  # direcciones que se preguntan en una pasada
IPS_PER_DEST = 4              # de cada destino aprendido (una red y un puerto), las direcciones que se guardan
LIST_MAX = 32
SOURCES = ("beacons", "egress_lasting")   # lo aprendido por actor que no es el perfil de un servicio
_state: dict = {"at": None, "again": None, "vaccines": None}


class Learned(NamedTuple):
    who: str                  # la ruta del servicio, o el actor de `beacon`
    label: str
    dest: str                 # la dirección o el nombre
    port: str
    named: bool               # ¿se sabe que salió de un nombre? (True también si no se puede saber)
    closed: bool              # ¿terminó de aprenderse?
    dest_key: str | None      # su clave en el perfil del servicio

    def item(self) -> str:
        return f"{self.who}|{self.dest}|{self.port}"


def note(d: dict, ip: str, path: str, since: float | None, now: float) -> None:
    """Guarda en un destino que se está aprendiendo la dirección y si se sabe que nadie la resolvió (0) o no (1): se ve en
    este momento, y basta con que alguna vez saliera de un nombre. `since`: desde cuándo se observa el servicio."""
    ips = d.setdefault("ips", {})
    if ips.get(ip) != 1 and (ip in ips or len(ips) < IPS_PER_DEST):
        ips[ip] = 0 if _unnamed(ip, path, since, now) else 1


def _unnamed(ip: str, path: str, since: float | None, now: float) -> bool:
    """¿Se puede afirmar que nadie resolvió esa dirección? Si el DNS se miraba desde que arrancó el servicio; o, en uno que ya
    se observaba, si es nueva para él y el DNS se ha mirado todo el tiempo que se recuerda."""
    from arx.modules import dnstunnel, egress
    if dnstunnel.resolved(ip, now) is not False:
        return False
    if egress.unresolved(ip, path, now, now):
        return True
    begin = now - dnstunnel.RESOLVED_TTL_S + 3600
    return since is not None and since < begin and dnstunnel.watched(begin, now, now)


def _address(text: str) -> bool:
    try:
        return ipaddress.ip_address(text).is_global
    except ValueError:
        return False


def _is_address(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def learned(subjects: dict, sets: dict, meta: dict) -> list[Learned]:
    """Todo lo aprendido que sale a Internet y no aceptó nadie."""
    out = []
    for path, s in subjects.items():
        if not isinstance(s, dict):
            continue
        closed, left = s.get("status") == "watching", set(s.get("excluded") or ())
        for key, d in (s.get("dest") or {}).items():
            if not isinstance(d, dict) or d.get("accepted") or key in left or not isinstance(d.get("ips"), dict):
                continue
            port = key.rsplit("|", 1)[-1]
            out += [Learned(path, str(s.get("unit") or path), ip, port, bool(named), closed, key)
                    for ip, named in d["ips"].items() if _address(ip)]
        ok = set((s.get("accepted") or {}).get("domains") or ())
        out += [Learned(path, str(s.get("unit") or path), dom, "dns", True, closed, None)
                for dom in s.get("domains") or () if isinstance(dom, str) and dom not in ok]
    for which in ("cobred", "egress"):
        adopted, closed = meta.get(f"{which}_adopted") or {}, bool(meta.get(f"{which}_listed"))
        for key in SOURCES:
            for item in adopted.get(key) or ():
                who, dest, port = (str(item).rsplit("|", 2) + ["", ""])[:3]
                if item in (sets.get(key) or ()) and dest and (_address(dest) or not _is_address(dest)):
                    out.append(Learned(who, who.partition(":")[2] or who, dest, port, not _is_address(dest), closed, None))
    return list({x.item(): x for x in out}.values())


def odd(x: Learned) -> bool:
    from arx.modules import dnswatch
    return not x.named if _is_address(x.dest) else dnswatch.dga_like(x.dest)


def _forget(bad: list[Learned]) -> None:
    """Fuera de lo aprendido: si el servicio lo repite, se corta o se avisa como cualquier destino nuevo."""
    from arx import config
    from arx.modules import baseline, profile
    mine = [x for x in bad if x.dest_key]
    if mine:
        with config.locked("profiles"):
            st = profile.load()
            for x in mine:
                s = (st.get("subjects") or {}).get(x.who)
                if s is not None and x.dest_key not in (s.get("excluded") or []):
                    s["excluded"] = sorted({*(s.get("excluded") or []), x.dest_key})
                    if s.get("enforced"):
                        profile._pin(x.who, s)
            profile._save(st)
    items = {x.item() for x in bad if not x.dest_key}
    if items:
        with config.locked("baseline"):
            b = baseline.load()
            if b:
                for key in SOURCES:
                    for item in items & set((b.get("sets") or {}).get(key) or ()):
                        b["sets"][key].pop(item)
                baseline.save(b)


def _bad(items: list[Learned], now: float) -> list[dict]:
    """Los avisos de lo aprendido que está en una vacuna o tiene mala reputación."""
    from arx.i18n import tr
    from arx.modules import egressbook, intel, vaccines
    active, out, gone = vaccines._active(), [], []
    for x in items:
        vid = vaccines._vaccine_for_ip(x.dest, active) if _is_address(x.dest) else None
        score = 0 if vid or not _is_address(x.dest) else int((intel.cached(x.dest, now) or {}).get("score") or 0)
        if not vid and score < intel.HIGH_SCORE:
            continue
        said = egressbook.key(f"learned:{x.who}", x.dest, f"{x.port}{'v' if vid else ''}")
        if egressbook.said(said, now):
            continue
        egressbook.say([said], now)
        if vid:
            gone.append(x)
        out.append({
            "sev": "high" if vid else "med", "kind": "learned_bad", "set": SET_KEY, "item": x.item(),
            "detail": tr("{who} was already talking to {ip}:{port} when Arx learned it, and that address is in the vaccine {vid}",
                         who=x.label, ip=x.dest, port=x.port, vid=vid) if vid else
            tr("{who} was already talking to {ip}:{port} when Arx learned it, and that address has a bad reputation ({score}/100)",
               who=x.label, ip=x.dest, port=x.port, score=score),
            "why": tr("what a service already did is learned as normal, not as good: look at what in it opens that connection") +
            (tr("; it is no longer among what this service may do") if vid else ""),
            "target": {"principal": x.who, "label": x.label, "ip": x.dest, "port": x.port,
                       **({"vaccine": vid} if vid else {"score": score})},
            "fp_key": f"learned_bad|{x.item()}"})
    if gone:
        _forget(gone)
    return out


def _ask(items: list[Learned], now: float) -> int:
    """Pregunta en segundo plano por la reputación de las direcciones que aún no se conocen."""
    from arx.modules import intel
    if not intel.settings()["enabled"]:
        return 0
    ips = [ip for ip in dict.fromkeys(x.dest for x in items if _is_address(x.dest)) if not intel.cached(ip, now)][:ASK_MAX]
    for ip in ips:
        intel._enqueue(("check", ip))
    return len(ips)


def _summary(items: list[Learned], now: float) -> list[dict]:
    """Lo que llama la atención de quienes han terminado de aprender, una vez por cosa y todo junto."""
    import hashlib

    from arx.i18n import tr
    from arx.modules import egress, egressbook
    new = [x for x in items if x.closed and odd(x)]
    table = egressbook.part("listed")
    new = [x for x in new if x.item() not in table]
    if not new:
        return []
    with egressbook._lock:
        for x in new:
            table[x.item()] = {"at": round(now)}
        egressbook._trim(table, egressbook.LISTED_MAX, lambda v: float(v.get("at") or 0))
    shown = [f"{x.label} → {x.dest}" + ("" if x.port == "dns" else f":{x.port}") for x in new]
    joined = egress.SEP.join(x.item() for x in new[:LIST_MAX])
    return [{"sev": "med", "kind": "learned_odd", "set": SET_KEY, "item": joined,
             "detail": tr("Arx finished learning and took as normal {n} things worth a look: {items}", n=len(new),
                          items=", ".join(shown[:12]) + ("…" if len(shown) > 12 else "")),
             "why": tr("addresses nobody looked up by name, or names that look generated. If they are yours, accept them; if you do "
                       "not know one, look at what opens it"),
             "target": {"items": shown[:LIST_MAX], "count": len(new)},
             "fp_key": f"learned_odd|{hashlib.sha256(joined.encode()).hexdigest()[:16]}"}]


def sweep(base: dict, sets: dict, now: float | None = None, subjects: dict | None = None) -> list[dict]:
    """Una pasada, si toca: cada día, al rato de haber preguntado por algo, y cuando cambian las vacunas."""
    from arx.modules import egressbook, profile, vaccines
    now = time.time() if now is None else now
    vaccines._active()
    version, at, again = vaccines._index["mtime"], _state["at"], _state["again"]
    daily = at is None or not 0 <= now - at < EVERY_S
    if not daily and version == _state["vaccines"] and not (again is not None and now >= again):
        return []
    _state.update(again=None, vaccines=version)
    known = set(sets.get(SET_KEY) or ())
    items = [x for x in learned((profile.load().get("subjects") or {}) if subjects is None else subjects, sets,
                                base.get("meta") or {}) if x.item() not in known]
    out = _bad(items, now)
    if daily:
        _state["at"] = now
        out += _summary(items, now)
        if _ask(items, now):
            _state["again"] = now + AGAIN_S
    if out:
        egressbook.save(now, force=True)
    return out
