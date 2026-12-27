"""Arx · relaylog — la segunda firma de la red de Arx y su registro público (0.1.3 · B69).

Lo que publica la red (los paneles, lo aprobado y la foto de elegibles) lo firman dos: la autoridad, que sortea y
cuenta, y el relevo, que solo firma lo que sostienen sus propios datos (los jurados latieron con él, estaban en la foto
de esa hora y sus votos pasaron por él). La maestra delega cada llave por separado; una sola no basta.

Cada firma del relevo es además una entrada de un registro encadenado: h(n) = sha256(etiqueta ‖ h(n-1) ‖ entrada). La
cola del registro viaja dentro de cada índice y su última cabeza en la respuesta de cada latido, así que compararlas no
cuesta ninguna petición. Este host guarda las cabezas que ha visto y comprueba que la nueva las continúa: dos historias
distintas no pueden ser verdad a la vez, y eso se dice.

La segunda firma se exige desde la fecha que diga la maestra (`relay_from`, en la delegación de la red o en la lista de
revocaciones). Esa fecha solo se adelanta y se juzga con la hora de confianza: una vez en vigor, no hay vuelta atrás.
Hasta entonces, un índice sin ella vale igual y lo que diga el relevo no quita nada; el registro ya se comprueba.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import time
import urllib.error
from dataclasses import dataclass, field
from datetime import datetime, timezone

from arx import config, consensus
from arx.i18n import tr

DELEGATION_MAX_DAYS = 30
PAGE = 512                    # entradas por página del registro (el Worker: cosign.js LOG_PAGE)
PAGES_PER_CYCLE = 4
TAIL_MAX = 256                # como mucho, las entradas que se aceptan en una cola (hoy viajan 64)
KEEP_HEADS = 256
KEEP_GAPS = 8
GAP_GRACE_S = 2 * 86400       # un tramo que nadie enseña en este tiempo se dice
GAP_TRIES = 3                 # y uno que no encadena, tras comprobarlo otras tantas veces en ratos distintos
GAP_RETRY_S = 3600
FORGET_S = 390 * 86400        # el relevo guarda 400 días: con más tiempo apagado, no hay con qué comparar
MAX_PAGE_BYTES = 512 * 1024
NAMES = ("network.json", "network-panels.json", "network-pool.json")
FEED_PAGE = re.compile(r"network-([2-9]|[1-9][0-9]|1[0-9][0-9]|2[0-4][0-9]|25[0-6])\.json")   # las páginas del feed


def feed_name(k: int) -> str:
    return "network.json" if k == 1 else f"network-{k}.json"


def known_name(name) -> bool:
    return isinstance(name, str) and (name in NAMES or FEED_PAGE.fullmatch(name) is not None)


@dataclass
class Verdict:
    ok: bool                                   # se puede aplicar
    why: str = ""
    required: bool = False                     # la segunda firma ya hace falta
    signed: bool = False                       # la trae y vale
    out: frozenset = field(default_factory=frozenset)   # casos que el relevo no sostiene (solo con la exigencia)
    only: frozenset | None = None              # si el relevo dice los que sí sostiene, esos y ninguno más

    def leaves_out(self, case_id) -> bool:
        return case_id in self.out or (self.only is not None and case_id not in self.only)


# ── la cadena ────────────────────────────────────────────────────────────────
def genesis(net: str) -> str:
    return hashlib.sha256(f"arx-netlog-v1:{net}".encode()).hexdigest()


def link(prev: str, n: int, name: str, doc: str, at: int) -> str:
    return hashlib.sha256(b"arx-netlog-v1" + bytes.fromhex(prev)
                          + consensus.canonical({"at": at, "doc": doc, "n": n, "name": name})).hexdigest()


def _cases(rows: list) -> frozenset:
    return frozenset(x for x in rows if _hex64(x))


def _hex64(v) -> bool:
    return isinstance(v, str) and len(v) == 64 and all(c in "0123456789abcdef" for c in v)


def _num(v, lo: int = 0, hi: int = 2**48) -> bool:
    return type(v) is int and lo <= v <= hi


def walk(start_n: int, start_h: str, entries) -> dict[int, str] | None:
    """{n: cabeza} de una serie de entradas seguidas a partir de (start_n, start_h), con ella dentro; None si alguna
    no tiene forma o no va seguida."""
    if not _num(start_n) or not _hex64(start_h) or not isinstance(entries, list):
        return None
    heads, n, h = {start_n: start_h}, start_n, start_h
    for e in entries:
        if not isinstance(e, list) or len(e) != 4 or e[0] != n + 1 or not _num(e[0]) or not known_name(e[1]) \
                or not _hex64(e[2]) or not _num(e[3]):
            return None
        n, h = n + 1, link(h, n + 1, e[1], e[2], e[3])
        heads[n] = h
    return heads


# ── el estado ────────────────────────────────────────────────────────────────
def _path():
    return config.state_dir() / "network_log.json"


def load() -> dict:
    st = config.read_json(_path(), {})
    st = st if isinstance(st, dict) else {}
    heads, gaps = st.get("heads"), st.get("gaps")
    st["heads"] = {k: h for k, h in heads.items() if k.isascii() and k.isdigit() and len(k) <= 15 and _hex64(h)} \
        if isinstance(heads, dict) else {}
    st["gaps"] = [g for g in gaps if _gap_ok(g)] if isinstance(gaps, list) else []
    t = st.get("tip")
    if "tip" in st and not (isinstance(t, list) and len(t) == 3 and _point(t[:2]) and _num(t[2])):
        del st["tip"]
    if not isinstance(st.get("fork"), (dict, type(None))):
        del st["fork"]
    if not _num(st.get("delegation_serial", 0)):
        del st["delegation_serial"]
    for k in ("relay_key", "relay_from"):
        if k in st and not (_hex64(st[k]) if k == "relay_key" else _earliest(st[k])):
            del st[k]
    return st


def _point(v) -> bool:
    return isinstance(v, list) and len(v) == 2 and _num(v[0]) and _hex64(v[1])


def _gap_ok(g) -> bool:
    return isinstance(g, dict) and _point(g.get("from")) and _point(g.get("to")) and g["from"][0] < g["to"][0] \
        and _num(g.get("at")) and _num(g.get("tried", 0)) and _num(g.get("tries", 0))


def _save(st: dict) -> None:
    heads = st["heads"]
    if len(heads) > KEEP_HEADS:
        st["heads"] = dict(sorted(heads.items(), key=lambda kv: int(kv[0]))[-KEEP_HEADS:])
    st["gaps"] = st["gaps"][-KEEP_GAPS:]
    config.write_json(_path(), st)


def tip() -> dict | None:
    """La última cabeza comprobada con su cadena, para el latido y para el testigo."""
    st = load()
    t = st.get("tip")
    return {"n": t[0], "head": t[1], "key": str(st.get("relay_key"))[:16]} if isinstance(t, list) and len(t) == 3 else None


def _record(entry: dict) -> None:
    from arx.modules import response
    response.record(entry)


def _fork(st: dict, now: int, n: int, known: str, got: str, proof=None) -> None:
    """Dos cabezas distintas para la misma entrada. Se guarda la prueba y se dice una vez: desde ahí todo lo que sigue es
    distinto también, y se queda así hasta que la maestra delegue otra llave del relevo (`_adopt`)."""
    if st.get("fork"):
        return
    st["fork"] = {"at": now, "n": n, "known": known, "got": got, "signed": [x for x in (st.get("sign"), proof) if x]}
    _record({"kind": "network_log_fork", "sev": "high", "fp_key": f"network_log_fork|{n}|{known}|{got}",
             "detail": tr("the Arx network's public log has two different histories at entry {n} (known here {a}, now "
                          "shown {b}): someone may be showing this server a different network from the one the others "
                          "see. Nothing already applied changes. Compare the entry with another of your servers (arx "
                          "network status) and report it to ASL: both signed heads are kept in {path}",
                          n=n, a=known[:16], b=got[:16], path=str(_path()))})


def _compare(st: dict, now: int, heads: dict[int, str], proof=None) -> bool:
    """Las cabezas nuevas frente a las conocidas. True si ninguna las contradice."""
    good = True
    for n, h in sorted(heads.items()):
        known = st["heads"].get(str(n))
        if known is None:
            st["heads"][str(n)] = h
        elif known != h:
            _fork(st, now, n, known, h, proof)
            good = False
    return good


# ── desde cuándo hace falta ──────────────────────────────────────────────────
def _earliest(*values) -> str | None:
    dates = [d for d in (consensus._parse(v) for v in values if isinstance(v, str)) if d]
    return consensus._iso(min(dates)) if dates else None


def _trusted(now: datetime) -> datetime:
    try:   # un reloj atrasado a propósito no retrasa la exigencia
        from arx.modules import trusttime
        return max(now, datetime.fromtimestamp(trusttime.mark(), timezone.utc))
    except Exception:  # noqa: BLE001
        return now


def _delegated(relay: dict, master: str, net: str, st: dict, vst: dict, now: datetime) -> tuple[dict | None, str]:
    from arx.modules import vaccines
    probe = {k: vst.get(k) for k in ("relay_revoked", "revocations_expires") if vst.get(k)}
    probe["relay_delegation_serial"] = st.get("delegation_serial", 0)
    d, why = vaccines._delegated({"delegation": relay.get("delegation")}, master, probe, now, "relay-delegation",
                                 "relay_key", "relay_revoked", "relay_delegation_serial", DELEGATION_MAX_DAYS,
                                 tr("relay key revoked by ASL"))
    if d and d.get("net") != net:
        return None, tr("invalid delegation signature")
    if d and st.get("relay_key") not in (None, d["relay_key"]) and d["serial"] <= st.get("delegation_serial", 0):
        return None, tr("delegation older than the one in force: possible replay")
    return d, why


def _adopt(st: dict, d: dict) -> None:
    """Una llave nueva del relevo, delegada por la maestra, empieza una historia nueva (p. ej. tras rehacer su base)."""
    if st.get("relay_key") not in (None, d["relay_key"]):
        for k in ("tip", "fork", "sign"):
            st.pop(k, None)
        st["heads"], st["gaps"] = {}, []
    st["relay_key"], st["delegation_serial"] = d["relay_key"], d["serial"]


# ── cada índice ──────────────────────────────────────────────────────────────
def check(outer: dict, name: str, part: str, delegation: dict, master: str, net: str, vst: dict,
          now: datetime) -> Verdict:
    """La segunda firma y el registro de un índice que la autoridad ya firmó (`outer[part]`, con su `delegation`
    abierta). `vst`: el estado de las vacunas (lo retirado por la maestra). Guarda lo que aprende."""
    ts = int(now.timestamp())
    with config.locked("network-log"):
        st = load()
        since = _earliest(st.get("relay_from"), vst.get("relay_from"), delegation.get("relay_from"))
        if since:
            st["relay_from"] = since
        required = bool(since) and consensus._parse(since) <= _trusted(now)
        relay = outer.get("relay")
        if relay is None:
            _save(st)
            why = tr("it lacks the relay's signature, required since {date}", date=(since or "")[:10])
            return Verdict(not required, why if required else "", required)
        sign, why = _signed(relay, outer, name, part, master, net, st, vst, now)
        if sign is None:
            _save(st)
            return Verdict(not required, why, required)
        good = _follow(st, relay["log"], sign, relay["sign"], ts)
        good = good and not st.get("fork")
        _save(st)
    if not required:
        return Verdict(True, "" if good else tr("the network's public log shows two histories"), False, True)
    if not good:
        return Verdict(False, tr("the network's public log shows two histories"), True, True)
    if sign.get("ok") is not True:
        return Verdict(False, tr("the relay's own data does not back it"), True, True)
    out, only = sign.get("out"), sign.get("only")
    return Verdict(True, "", True, True, _cases(out) if isinstance(out, list) else frozenset(),
                   None if only is None else _cases(only) if isinstance(only, list) else frozenset())


def _signed(relay, outer: dict, name: str, part: str, master: str, net: str, st: dict, vst: dict,
            now: datetime) -> tuple[dict | None, str]:
    """La firma del relevo sobre estos bytes, con la cola que la acompaña. (firma, "") o (None, por qué)."""
    bad = tr("the relay's signature is not valid")
    if not isinstance(relay, dict) or not isinstance(relay.get("log"), dict):
        return None, bad
    d, why = _delegated(relay, master, net, st, vst, now)
    if not d:
        return None, why or bad
    sign = consensus.unseal(relay.get("sign") or {}, d["relay_key"])
    try:
        doc = hashlib.sha256(base64.b64decode(outer[part]["payload"], validate=True)).hexdigest()
    except (KeyError, TypeError, ValueError):
        return None, bad
    if not sign or sign.get("ctx") != "arx-relay-sign-v1" or sign.get("net") != net or sign.get("name") != name \
            or sign.get("doc") != doc or not _num(sign.get("at")) or not isinstance(sign.get("log"), dict) \
            or sign["at"] > now.timestamp() + consensus.CLOCK_SKEW_S:
        return None, bad
    log, first = relay["log"], relay["log"].get("from")
    entries = log.get("entries")
    if not isinstance(first, dict) or not isinstance(entries, list) or len(entries) > TAIL_MAX:
        return None, bad
    heads = walk(first.get("n"), first.get("h"), entries)
    if not heads or (first["n"] == 0 and first["h"] != genesis(net)):
        return None, bad
    n = sign["log"].get("n")
    if n != max(heads) or sign["log"].get("head") != heads[n] \
            or not any(e[0] == sign.get("entry") and e[1] == name and e[2] == doc for e in entries):
        return None, bad
    _adopt(st, d)
    return sign, ""


def _follow(st: dict, log: dict, sign: dict, sealed: dict, now: int) -> bool:
    """La cola nueva frente a lo que este host ya conocía. False si se contradicen."""
    heads = walk(log["from"]["n"], log["from"]["h"], log["entries"])
    last = max(heads)
    t = st.get("tip")
    if isinstance(t, list) and len(t) == 3 and t[0] < min(heads):
        if now - t[2] > FORGET_S:   # más tiempo apagado del que el relevo guarda: se empieza de nuevo
            st["heads"], st["gaps"], t = {}, [], None
        else:                        # lo que hay en medio se comprueba con las páginas del registro (`catch_up`)
            st["gaps"].append({"from": [t[0], t[1]], "to": [min(heads), heads[min(heads)]], "at": now, "tries": 0})
    good = _compare(st, now, heads, sealed)
    if not isinstance(t, list) or last >= t[0]:
        if good:
            st["tip"], st["sign"] = [last, heads[last], now], sealed
    return good


def note_head(sealed, net: str, now: float) -> None:
    """La cabeza que trae la respuesta de un latido (otra petición, de otro momento): se compara con las conocidas. Si
    es de más adelante, se guarda y la cola del índice siguiente dirá si es la misma historia. Nunca lanza."""
    if not isinstance(sealed, dict):
        return
    with config.locked("network-log"):
        st = load()
        if not _hex64(st.get("relay_key")):
            return
        o = consensus.unseal(sealed, st["relay_key"])
        if not o or o.get("ctx") != "arx-relay-head-v1" or o.get("net") != net or not _num(o.get("n"), 1) \
                or not _hex64(o.get("head")) or not _num(o.get("at")) or o["at"] > now + consensus.CLOCK_SKEW_S:
            return
        before = json.dumps(st, sort_keys=True)
        _compare(st, int(now), {o["n"]: o["head"]}, sealed)
        if json.dumps(st, sort_keys=True) != before:
            _save(st)


# ── los tramos que faltan ────────────────────────────────────────────────────
def feed_url(url: str, k: int) -> str:
    """…/network.json → …/network-<k>.json, en el mismo sitio que el índice configurado."""
    return f"{url.rsplit('/', 1)[0]}/{feed_name(k)}"


def page_url(url: str, k: int) -> str:
    """…/network.json → …/network-log-<k>.json, en el mismo sitio que el índice configurado."""
    return f"{url.rsplit('/', 1)[0]}/network-log-{k}.json"


def _entries(url: str, net: str, first: int, last: int, fetch) -> tuple[list | None, int]:
    """Las entradas first..last de las páginas del registro, y cuántas páginas costó; None si alguna no está."""
    rows, pages = [], 0
    for k in range((first - 1) // PAGE + 1, (last - 1) // PAGE + 2):
        pages += 1
        try:
            raw = fetch(page_url(url, k))
            page = json.loads(raw) if len(raw) <= MAX_PAGE_BYTES else None
        except (urllib.error.URLError, OSError, ValueError, TimeoutError):
            return None, pages
        if not isinstance(page, dict) or page.get("ctx") != "arx-netlog-page-v1" or page.get("net") != net \
                or page.get("page") != k or not isinstance(page.get("entries"), list):
            return None, pages
        rows += [e for e in page["entries"] if isinstance(e, list) and e and _num(e[0]) and first <= e[0] <= last]
    return rows, pages


def catch_up(url: str, net: str, fetch, now: float | None = None) -> int:
    """Comprueba los tramos del registro que pasaron con este host apagado (o con la cola ya pasada), unas páginas por
    ciclo. Solo pide algo si hay un tramo pendiente. Devuelve cuántos quedan."""
    now = int(time.time() if now is None else now)
    todo = [dict(g) for g in load()["gaps"] if now - int(g.get("tried") or 0) >= GAP_RETRY_S]
    left = PAGES_PER_CYCLE
    for gap in todo:
        (n0, h0), (n1, h1) = gap["from"], gap["to"]
        upto = min(n1, ((n0 // PAGE) + left) * PAGE)
        if left <= 0:
            break
        rows, used = _entries(url, net, n0 + 1, upto, fetch)   # fuera del cerrojo: es la red
        left -= used
        heads = walk(n0, h0, rows) if rows is not None else None
        complete = heads is not None and max(heads) == upto
        with config.locked("network-log"):
            st = load()
            i = next((i for i, g in enumerate(st["gaps"]) if g.get("from") == gap["from"] and g.get("to") == gap["to"]),
                     None)
            if i is None:
                continue
            if complete and upto < n1:                # el resto, en el ciclo siguiente
                _compare(st, now, {n: h for n, h in heads.items() if str(n) in st["heads"]})
                st["gaps"][i]["from"] = [upto, heads[upto]]
            elif complete and heads[n1] == h1:
                _compare(st, now, {n: h for n, h in heads.items() if str(n) in st["heads"]})
                del st["gaps"][i]
            else:
                _unresolved(st, i, now, heads[n1] if complete else None)
            _save(st)
    return len(load()["gaps"])


def _unresolved(st: dict, i: int, now: int, got: str | None) -> None:
    """Un tramo que no se pudo comprobar. Las páginas no van firmadas: una que no encadena puede ser una copia mala, así
    que solo cuenta como otra historia si sigue igual tras varios intentos en ratos distintos."""
    g = st["gaps"][i]
    g["tried"] = now
    g["tries"] = int(g.get("tries") or 0) + (got is not None)
    if got is not None and g["tries"] >= GAP_TRIES:
        del st["gaps"][i]
        _fork(st, now, g["to"][0], g["to"][1], got)
    elif got is None and now - int(g["at"]) >= GAP_GRACE_S:
        del st["gaps"][i]
        _record({"kind": "network_log_fork", "sev": "med", "fp_key": f"network_log_gap|{g['from'][0]}|{g['to'][0]}",
                 "detail": tr("the Arx network's public log does not show entries {a} to {b}, so this server cannot "
                              "check that what it knew continues in what it sees now. Nothing already applied changes. "
                              "Compare with another of your servers (arx network status); if they differ, report it to "
                              "ASL", a=g["from"][0] + 1, b=g["to"][0])})


# ── lo que se enseña ─────────────────────────────────────────────────────────
def status_line(now: datetime | None = None) -> str:
    st = load()
    now = now or datetime.now(timezone.utc)
    t, since = st.get("tip"), consensus._parse(st.get("relay_from")) if st.get("relay_from") else None
    if st.get("fork"):
        return tr("two different histories at entry {n}: see arx status", n=st["fork"].get("n"))
    if not isinstance(t, list) or len(t) != 3:
        return tr("not seen yet")
    text = tr("entry {n} ({h}), checked {t}", n=t[0], h=t[1][:16],
              t=time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(t[2])))
    if since and since <= _trusted(now):
        text += " · " + tr("two signatures required")
    elif since:
        text += " · " + tr("two signatures required from {date}", date=since.strftime("%Y-%m-%d"))
    if st["gaps"]:
        text += " · " + tr("{n} stretch(es) still to check", n=len(st["gaps"]))
    return text
