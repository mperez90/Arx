"""Arx · ownecho — los cebos con eco, con un nombre del dominio del cliente (0.1.3, B67).

Un cebo de eco lleva dentro una dirección que solo existe para él. De serie esa dirección es de la zona de la red de Arx
y el eco lo recoge el relevo. Con `arx canaries own-zone ecos.ejemplo.com` lleva un nombre del cliente
(`db-k3v9….ecos.ejemplo.com`) y el eco lo recoge SU testigo (`arx witness echo on`): es suyo, está fuera de este servidor
y ya le avisa. No hay certificado que pedir ni cuenta que abrir, así que el nombre no sale en ningún registro público:
una sola entrada comodín en su DNS que apunte al testigo.

  · Nada se planta con un nombre que no funciona. `check` resuelve un nombre al azar de la zona, llama a cada puerto como
    lo haría quien usara el cebo y pregunta al testigo si le llegó. Se repite cada CHECK_EVERY_S y, si algo falla, en
    cada vuelta; mientras falla, los cebos nuevos van con la zona del relevo y un hallazgo dice qué falla y qué hacer.
  · El testigo no recibe los nombres de los cebos, solo su resumen (`tid_for`); ni la ruta, ni la cuenta, ni la llave.
  · El intercambio va firmado por la llave del latido (también si la tiene el gate) y sobre el certificado fijado.
"""
from __future__ import annotations

import hashlib
import http.client
import ipaddress
import os
import re
import secrets
import socket
import ssl
import struct
import time
from concurrent.futures import ThreadPoolExecutor

from arx import config
from arx.i18n import tr

# lo que escucha el testigo, sin privilegios: los puertos habituales de cada servicio
PORTS = {"pg": 5432, "es": 9200, "s3": 9000, "kube": 6443, "npm": 4873, "git": 8443}
SERVICES = {"env": ("pg", "es"), "s3": ("s3",), "kube": ("kube",), "npm": ("npm",), "git": ("git",)}
PREFIX = {"env": "db", "s3": "s3", "kube": "k8s", "npm": "npm", "git": "git"}
PATH = "/v1/echo"
CHECK_EVERY_S = 6 * 3600
FAIL_MED_S, FAIL_HIGH_S = 6 * 3600, 24 * 3600
FAIL_RECENT_S = 3600             # se vuelve a mirar en cada ciclo: un fallo más viejo ya no dice cómo está ahora
OUTSIDE_S = 7 * 86400            # un puerto habitual abierto a internet recibe visitas en horas; sin ninguna, se dice
CONNECT_S = 6.0
MAX_ADDRS = 4
MAX_IDS = 80                     # vivos y retirados que escuchan (canaryecho.MAX_TRACKED) y los pendientes
CLIENTS = ("scanner", "aws", "kubectl", "npm", "git", "http", "browser", "postgres", "other", "none")
PG_SSL, PG_GSS, PG_CANCEL = 80877103, 80877104, 80877102
_HEX64 = re.compile(r"[0-9a-f]{64}")
_HID = re.compile(r"[0-9a-f]{32}")
_B32 = "abcdefghijklmnopqrstuvwxyz234567"


# ── nombres ──────────────────────────────────────────────────────────────────
def own_label(kind: str, token: str) -> str:
    """La etiqueta del cebo en la zona propia: corta y corriente, sin relación visible con el token (60 bits)."""
    n = int.from_bytes(hashlib.sha256(b"arx-canary-name-v1|" + token.encode("ascii")).digest()[:8], "big")
    return f"{PREFIX[kind]}-" + "".join(_B32[(n >> (5 * i)) & 31] for i in range(12))


def tid_for(label: str) -> str:
    """Lo único que el testigo guarda de un nombre."""
    return hashlib.sha256(b"arx-canary-own-v1|" + label.lower().encode("utf-8", "replace")).hexdigest()


def pw_digest(password: str) -> str:
    """El resumen de la contraseña de la base de datos: reconoce el cebo cuando el cliente no manda el nombre."""
    return hashlib.sha256(b"arx-canary-pw-v1|" + password.encode("utf-8", "replace")).hexdigest()


def record_for(kind: str, key: bytes, token: str, zone: str) -> dict:
    """Lo que el registro de un cebo guarda de su nombre propio (`echo.own`): la zona y los resúmenes."""
    from arx.modules import canaryecho as ce
    out = {"zone": zone, "tid": tid_for(own_label(kind, token))}
    if kind == "env":
        out["pw"] = pw_digest(ce._cred(key, token, "dbpw", 24, ce._ALNUM))
    return out


def usable(own: dict | None) -> set[str]:
    """Los tipos de cebo cuyo nombre propio funciona: todos sus puertos, comprobados en la última vuelta."""
    if not own or own.get("why") or not own.get("ok_at"):
        return set()
    return {k for k, svcs in SERVICES.items() if all(s in (own.get("ports") or {}) for s in svcs)}


# ── el intercambio con el testigo ────────────────────────────────────────────
def _beat(echo: dict) -> dict:
    """El latido mínimo que lleva el intercambio: lo que el gate exige para firmar, y `echo`."""
    from arx.modules import canaryops, witness
    return {"v": 1, "type": "beat", "state": "running", "why": None, "boot_id": witness._boot_id(), "pid": os.getpid(),
            "started": witness._started(), "entries": [], "source": "cli" if canaryops._cli["on"] else witness._SOURCE[0],
            "echo": echo}


def exchange(target: dict, body: dict) -> tuple[dict | None, str | None]:
    """(respuesta, None) o (None, por qué no). El contador propio (`eseq`) es la hora en ms; si el testigo recuerda una
    mayor (un reloj que retrocedió), dice cuál y se repite una vez por encima."""
    from arx.modules import gatesign, witness
    eseq = int(time.time() * 1000)
    for again in (False, True):
        try:
            sealed = witness._sealed(_beat({**body, "eseq": eseq}), witness._signing_key())
            r = witness.post(target["url"], target["pin"], PATH, sealed)
        except gatesign.Unavailable:
            return None, "no_signature"
        except witness.PinError:
            return None, "pin"
        except (OSError, ValueError, http.client.HTTPException):
            return None, "unreachable"
        last = r.get("last")
        if r.get("_status") == 409 and not again and type(last) is int and 0 < last < 2 ** 53 - 1:
            eseq = last + 1
            continue
        break
    if r.get("_status") == 404:
        return None, "unpaired" if r.get("error") == "unknown agent" else "old"
    if r.get("_status") != 200 or not r.get("ok"):
        return None, "refused"
    if r.get("off"):
        return None, "off"
    r["ports"] = {k: v for k, v in (r.get("ports") if isinstance(r.get("ports"), dict) else {}).items()
                  if k in PORTS and type(v) is int and 0 < v < 65536}
    for f in ("probe", "outside"):
        v = r.get(f) if isinstance(r.get(f), dict) else {}
        r[f] = {k: x for k, x in v.items() if k in PORTS and type(x) is int}
    for f in ("have", "hits", "dropped"):
        r[f] = r[f][:512] if isinstance(r.get(f), list) else []
    if not r["ports"]:
        return None, "no_ports"
    return r, None


# ── la comprobación ──────────────────────────────────────────────────────────
def resolve(name: str) -> list[str]:
    """Las direcciones del nombre (IPv4 primero), como las vería quien usara el cebo desde aquí."""
    try:
        info = socket.getaddrinfo(name, 443, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        return []
    addrs = list(dict.fromkeys(str(i[4][0]) for i in sorted(info, key=lambda i: i[0] != socket.AF_INET)))
    return addrs[:MAX_ADDRS]


def _tls() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE   # no se fía de nada de lo que conteste: quien dice si llegó es el testigo
    return ctx


def knock(addr: str, svc: str, port: int, name: str, timeout: float = CONNECT_S) -> bool:
    """Llama como el programa que usaría el cebo, hasta el saludo TLS con el nombre. True si alguien contestó."""
    try:
        with socket.create_connection((addr, port), timeout=timeout) as s:
            s.settimeout(timeout)
            try:
                if svc == "pg":
                    s.sendall(struct.pack("!ii", 8, PG_SSL))
                    if s.recv(1) != b"S":
                        return True
                with _tls().wrap_socket(s, server_hostname=name):
                    pass
            except (OSError, ValueError):
                pass
            return True
    except OSError:
        return False


def _private(addrs: list[str]) -> bool:
    try:
        return bool(addrs) and not any(ipaddress.ip_address(a.split("%")[0]).is_global for a in addrs)
    except ValueError:
        return False


_RANK = ("unreachable", "pin", "refused", "unpaired", "no_signature", "old", "off", "no_ports", "no_dns", "closed",
         "elsewhere")


def _targets(cfg: dict, first: str | None) -> list[dict]:
    from arx.modules import witness
    ts = [t for t in witness.settings(cfg)["targets"] if t.get("url") and t.get("pin")]
    return sorted(ts, key=lambda t: t["url"] != first)


def check(cfg: dict, zone: str, body: dict, first: str | None = None) -> dict:
    """Una pasada entera: el testigo escucha, el nombre lleva a él y cada puerto le llega. Devuelve lo que se guarda en
    `own` y, en `_resp`, las respuestas del testigo (traen los usos)."""
    out = {"why": "no_witness", "ports": {}, "_resp": []}
    for t in _targets(cfg, first):
        res = _check_one(t, zone, body)
        if not res["why"]:
            return res
        if out["why"] == "no_witness" or _RANK.index(res["why"]) > _RANK.index(out["why"]):
            out = res
    return out


def _check_one(t: dict, zone: str, body: dict) -> dict:
    # un nombre como el de un cebo, de usar y tirar: el comodín del DNS tiene que valer para cualquiera
    label = own_label("env", secrets.token_hex(16))
    name = f"{label}.{zone}"
    out = {"url": t["url"], "name": t.get("name") or t["url"], "probe": name, "ports": {}, "why": None, "_resp": []}
    r, why = exchange(t, {**body, "zone": zone, "probe": tid_for(label)})
    if r is None:
        return {**out, "why": why}
    out["_resp"].append(r)
    out["failed"] = sorted(k for k in (r.get("failed") or {}) if k in PORTS) if isinstance(r.get("failed"), dict) else []
    addrs = resolve(name)
    if not addrs:
        return {**out, "why": "no_dns", "peer": r.get("_peer")}
    out["addr"], out["private"] = ", ".join(addrs), _private(addrs)
    ports = r["ports"]
    with ThreadPoolExecutor(max_workers=12) as ex:
        done = {(s, a): ex.submit(knock, a, s, p, name) for s, p in ports.items() for a in addrs}
    reached = {s for (s, _a), f in done.items() if f.result()}
    r2, why = exchange(t, {**body, "zone": zone, "probe": tid_for(label)})
    if r2 is None:
        return {**out, "why": why}
    out["_resp"].append(r2)
    out["ports"] = {s: p for s, p in ports.items() if s in r2["probe"]}
    out["closed"] = sorted(str(p) for s, p in ports.items() if s not in reached)
    if not any(all(s in out["ports"] for s in svcs) for svcs in SERVICES.values()):
        out["why"] = "elsewhere" if reached - set(out["ports"]) else "closed"
    return out


def reason(own: dict) -> str:
    """Qué falla y qué hacer, en una frase."""
    zone, why = own.get("zone") or "?", own.get("why")
    who = own.get("name") or tr("your witness")
    return {
        "no_witness": lambda: tr("this server has no witness, and it is the witness that listens for these baits. Pair "
                                 "one:  arx witness add"),
        "unreachable": lambda: tr("the witness {who} does not answer: check that it is running and reachable from here "
                                  "(arx witness status)", who=who),
        "pin": lambda: tr("the witness {who} does not show the certificate it was paired with: check it is yours before "
                          "anything else (arx witness status)", who=who),
        "refused": lambda: tr("the witness {who} did not accept the request: check it with  arx witness test", who=who),
        "unpaired": lambda: tr("the witness {who} no longer knows this server: pair it again (arx witness pair there, "
                               "arx witness add here)", who=who),
        "no_signature": lambda: tr("the key that signs for the witness is held by Arx's gate and it did not sign: start "
                                   "Arx (systemctl start arx) and try again"),
        "old": lambda: tr("the witness {who} runs an earlier Arx that cannot listen for baits: update Arx there",
                          who=who),
        "off": lambda: tr("the witness {who} is not listening for baits: on it, run  arx witness echo on", who=who),
        "no_ports": lambda: tr("the witness {who} could not open any of its ports: on it, run  arx witness echo status",
                               who=who),
        "no_dns": lambda: tr("{name} does not resolve: in the DNS of your domain, point *.{zone} to the address of the "
                             "witness ({ip})", name=own.get("probe") or f"*.{zone}", zone=zone,
                             ip=own.get("peer") or "?"),
        "closed": lambda: tr("*.{zone} leads to {addr}, but port(s) {ports} do not answer there: open them in the "
                             "witness's firewall, to everyone", zone=zone, addr=own.get("addr") or "?",
                             ports=", ".join(own.get("closed") or []) or "?"),
        "elsewhere": lambda: tr("*.{zone} leads to {addr}, and something answers there, but it is not the witness {who}: "
                                "correct the DNS entry (or the port forwarding) so it reaches the witness", zone=zone,
                                addr=own.get("addr") or "?", who=who),
    }.get(why, lambda: str(why))()


# ── una vuelta (canaryecho.sync) ─────────────────────────────────────────────
def _refs(st: dict, tracked: dict) -> dict[str, tuple[str, dict]]:
    """tid → (pubid, registro) de los cebos con nombre propio que siguen escuchando."""
    out = {}
    for pubid, t in tracked.items():
        o = t.get("own")
        if isinstance(o, dict) and isinstance(o.get("tid"), str):
            out[o["tid"]] = (pubid, t)
    return out


def _body(ids: list, s: dict, own: dict) -> dict:
    return {"ids": ids[-MAX_IDS:], "trust": [str(t) for t in s["trust"] if not isinstance(t, int)][:64],
            "ack": [h for h in own.get("ack") or [] if isinstance(h, str)][-256:]}


def turn(cfg: dict, s: dict, now: float, force: bool = False, zone: str | None = None) -> dict:
    """Comprobar el nombre si toca, dar al testigo los resúmenes de los cebos (vivos, retirados y por plantar), recoger
    los usos y plantar lo que ya escucha. Nunca lanza por la red. `zone`: probar esa sin plantar nada (antes de
    guardarla)."""
    from arx.modules import canaryecho as ce, response
    canaries = ce._canaries()
    trial = zone is not None
    zone = zone or s["own"]
    out = {"planted": 0, "echoes": 0, "own": {}}
    with config.locked(canaries.LOCK):
        st = ce.load()
        refs = _refs(st, ce._tracked(st, canaries._load(), now))
        own = st.get("own") if isinstance(st.get("own"), dict) else {}
        if zone and own.get("zone") != zone:
            own = {"zone": zone, "ack": own.get("ack") or [], "url": own.get("url")}
        waiting = {}
        for p in (st.get("pending") or []) if zone and not trial else []:
            kr = ce._rec_r(p) if isinstance(p, dict) else None
            if kr is not None:
                waiting[p["pubid"]] = record_for(p["kind"], kr[0], ce.token_of(kr[1]), zone)
        pend = {p["pubid"]: p for p in st.get("pending") or [] if isinstance(p, dict) and p.get("pubid") in waiting}
    if not zone and not refs:
        return out
    ids = [[tid, t.get("kind"), pubid[:16], (t["own"].get("pw") or "")] for tid, (pubid, t) in refs.items()]
    ids += [[o["tid"], pend[pid]["kind"], pid[:16], o.get("pw") or ""] for pid, o in waiting.items()]
    body = _body(ids, s, own)
    if zone and (force or trial or own.get("why") or now - float(own.get("checked_at") or 0) >= CHECK_EVERY_S):
        res = check(cfg, zone, body, own.get("url"))
        got = res.pop("_resp")
        own = {**own, **{k: None for k in ("addr", "private", "peer", "closed", "failed", "probe")}, **res,
               "checked_at": now}
    else:
        got, own = [], {**own}
        if (ts := _targets(cfg, own.get("url"))):
            r, own["why"] = exchange(ts[0], {**body, "zone": zone})
            got = [r] if r else []
        else:
            own["why"] = "no_witness"
    if own.get("why"):
        own["fail_since"], own["failed_at"] = own.get("fail_since") or now, now
    else:
        own["ok_at"], own["fail_since"], own["since"] = now, None, own.get("since") or now
    with config.locked(canaries.LOCK):
        st = ce.load()
        cs = canaries._load()
        refs = _refs(st, ce._tracked(st, cs, now))
        have, new, ack = set(), 0, set()
        for r in got:
            have |= {x for x in r["have"] if isinstance(x, str)}
            ce._note_egress(st, r.get("you"), now)
            new += take(st, r, refs, now, s["trust"], ack)
            for svc, at in r["outside"].items():
                own.setdefault("outside", {})[svc] = max(at, int(own.get("outside", {}).get(svc) or 0))
        if got:
            own["ack"] = sorted(ack)
        out["own"], out["echoes"] = own, new
        if trial:   # solo se guarda lo recogido: la zona sigue siendo la que era hasta que se confirme
            if isinstance(st.get("own"), dict):
                st["own"]["ack"] = own.get("ack") or []
            ce._save(st)
        else:
            st["own"] = own
            left, good = [], usable(own)
            for p in st.get("pending") or []:
                o = waiting.get(p.get("pubid")) if isinstance(p, dict) else None
                kr = ce._rec_r(p) if o else None
                if kr is None or p["kind"] not in good or o["tid"] not in have:
                    left.append(p)
                    continue
                text = ce.content(p["kind"], kr[0], ce.token_of(kr[1]), zone, own["ports"])
                out["planted"] += ce.plant_one(cs, p, text, now, zone=zone, own=o)
            st["pending"] = left
            if out["planted"]:
                canaries._save(cs)
            ce._save(st)
            if out["planted"]:
                ce.watch_paths(cs)
    if new:
        response.record({"kind": "canary_echo_received", "sev": "info",
                         "detail": tr("canary echo: {n} new use(s) of bait credentials", n=new)})
    return out


def take(st: dict, resp: dict, refs: dict, now: float, trust, ack: set) -> int:
    """Los usos que cuenta el testigo, a `hits` (cada `hid` una vez). Lo que llega se trata como dato ajeno."""
    from arx.modules import canaryecho as ce, selfnet
    seen = st.setdefault("seen", {})
    mine = ce._own_ips(st)
    new = []
    for h in resp["hits"]:
        if not isinstance(h, dict) or not (isinstance(h.get("hid"), str) and _HID.fullmatch(h["hid"])):
            continue
        ack.add(h["hid"])
        ref = refs.get(h.get("tid")) if isinstance(h.get("tid"), str) else None
        if ref is None or h["hid"] in seen or type(h.get("at")) is not int:
            continue
        seen[h["hid"]] = now
        hit = {"pubid": ref[0], "hid": h["hid"], "rx": now, "at": min(h["at"], int(now) + 60), "via": "own",
               "client": h.get("client") if h.get("client") in CLIENTS else "other",
               "n": h["n"] if type(h.get("n")) is int and 0 < h["n"] < 10 ** 9 else 1}
        ip = selfnet.canon(h.get("ip")) if isinstance(h.get("ip"), str) else None
        if ip:
            hit["ip"] = ip
        if isinstance(h.get("ua"), str) and h["ua"]:
            hit["ua"] = ce._printable(h["ua"], 100)
        if isinstance(h.get("method"), str) and re.fullmatch(r"[A-Z]{1,10}", h["method"]):
            hit["method"] = h["method"]
        hit["origin"] = ce.origin_of(hit, mine, trust)
        new.append(hit)
    st["hits"] = [h for h in (st.get("hits") or []) + new
                  if now - float(h.get("rx") or 0) <= ce.SEEN_KEEP_S][-ce.HITS_MAX:]
    for d in resp["dropped"]:
        ref = refs.get(d.get("tid")) if isinstance(d, dict) and isinstance(d.get("tid"), str) else None
        if ref and type(d.get("n")) is int and type(d.get("day")) is int and d["n"] > 0:
            st.setdefault("drops", {})[f"{ref[0]}:{d['day']}"] = {"pubid": ref[0], "day": d["day"], "n": d["n"],
                                                                 "at": now, "own": True}
    return len(new)


# ── avisos y estado ──────────────────────────────────────────────────────────
def findings(st: dict, tracked: dict, now: float) -> list[dict]:
    """El nombre propio que dejó de funcionar con cebos que lo llevan, y los puertos a los que nadie de fuera llega."""
    own = st.get("own") if isinstance(st.get("own"), dict) else {}
    n = sum(1 for t in tracked.values() if isinstance(t.get("own"), dict) and not t.get("retired"))
    if not n or not own.get("zone"):
        return []
    zone = own["zone"]
    if own.get("why") and own.get("fail_since"):
        since = float(own["fail_since"])
        age = now - since
        if age <= FAIL_MED_S or now - float(own.get("failed_at") or 0) > FAIL_RECENT_S:
            return []
        sev = "high" if age > FAIL_HIGH_S else "med"
        return [{"sev": sev, "kind": "canary_echo_stale", "target": {"zone": zone, "since": int(since)},
                 "detail": tr("the name of your echo baits ({zone}) has not worked for {h} h", zone=zone,
                              h=int(age // 3600)),
                 "why": tr("{n} bait(s) carry it, and a use of them would not reach you: {reason}. Arx tries again on "
                           "its own; to check now:  sudo arx canaries own-zone", n=n, reason=reason(own)),
                 "fp_key": f"canary_echo_stale|own|{sev}|{int(since)}"}]
    out = own.get("outside") or {}
    deaf = sorted(p for s, p in (own.get("ports") or {}).items() if p == PORTS.get(s) and not out.get(s))
    since = float(own.get("since") or now)
    if deaf and not own.get("private") and now - since > OUTSIDE_S:
        ports = ", ".join(str(p) for p in deaf)
        return [{"sev": "med", "kind": "canary_echo_stale", "target": {"zone": zone, "ports": deaf},
                 "detail": tr("nobody from outside has reached port(s) {ports} of your witness in {d} days",
                              ports=ports, d=int((now - since) // 86400)),
                 "why": tr("this server reaches them, but an open port on the internet gets visits every day: the "
                           "witness's firewall probably lets in only some addresses, and a use of a bait from another "
                           "machine would not be heard. Open them to everyone on {addr}", addr=own.get("addr") or "?"),
                 "fp_key": f"canary_echo_stale|own|outside|{ports}"}]
    return []


def lines(own: dict | None, zone: str | None) -> list[str]:
    """Las líneas del nombre propio en `arx canaries echo` y `arx canaries own-zone`."""
    if not zone:
        return [tr("  own name       no (arx canaries own-zone <zone>: baits with a name of your domain)")]
    own = own if own and own.get("zone") == zone else {}
    if not own.get("checked_at"):
        return [tr("  own name       {zone} · not checked yet", zone=zone)]
    if own.get("why"):
        return [tr("  own name       ⚠ {zone} does not work: {reason}", zone=zone, reason=reason(own))]
    good = usable(own)
    out = [tr("  own name       {zone} → {addr} · witness {who} · checked {when} UTC", zone=zone,
              addr=own.get("addr") or "?", who=own.get("name") or "?", when=_when(own["checked_at"])),
           tr("  its baits      {kinds}", kinds=", ".join(k for k in SERVICES if k in good))]
    bad = [k for k in SERVICES if k not in good]
    if bad:
        shut = own.get("closed") or [str(PORTS[s]) for s in own.get("failed") or []]
        out.append(tr("  ⚠ without it   {kinds}: port(s) {ports} of the witness do not answer", kinds=", ".join(bad),
                      ports=", ".join(shut) or "?"))
    if own.get("private"):
        out.append(tr("  ⚠ {addr} is a private address: only uses from inside your network will be seen",
                      addr=own.get("addr")))
    return out


def _when(ts) -> str:
    from arx.modules import canaryecho as ce
    return ce._when(float(ts))


# ── la orden ─────────────────────────────────────────────────────────────────
def run_check(zone: str | None) -> tuple[int, list[str]]:
    """`arx canaries own-zone [ZONA]`, en el guardián si corre: con una zona, la prueba sin guardarla (la guarda la CLI
    si funciona); sin ella, comprueba la que hay."""
    from arx.modules import canaryecho as ce
    cfg = config.load_config()
    s = ce.settings(cfg)
    if zone is None and not s["own"]:
        return 0, lines(None, None)
    if not ce._lock.acquire(timeout=120):
        return 1, [tr("The echo is busy with another round: try again in a minute")]
    ce._running.set()
    try:
        own = turn(cfg, s, time.time(), force=True, zone=zone)["own"]
    finally:
        ce._running.clear()
        ce._lock.release()
    return (1 if own.get("why") else 0), lines(own, zone or s["own"])


def save_zone(zone: str | None) -> None:
    cfg = config.load_config_disk() or {}
    if not isinstance(cfg.get("canaries"), dict):
        cfg["canaries"] = {}
    if zone:
        cfg["canaries"]["own_zone"] = zone
    else:
        cfg["canaries"].pop("own_zone", None)
    config.save_config(cfg)
