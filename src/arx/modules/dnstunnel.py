"""Arx · dnstunnel — túneles por DNS, DNS de lo que no es un servicio y DNS sobre HTTPS (0.1.2, revisión 0.1.2, 06-H6).

`dnswatch` ve los dominios que consulta cada SERVICIO vigilado. Lo demás (una sesión, un cron, un webshell que corre como
www-data fuera de su perfil, un contenedor) consultaba sin que nadie mirara, y un túnel DNS (iodine, dnscat2, dns2tcp,
los de los kits de C2) saca datos metiéndolos en los nombres que pregunta: miles de subdominios distintos, largos y de
aspecto aleatorio, de un mismo dominio, muchos con tipo TXT o NULL y muchas respuestas NXDOMAIN.

Cómo se ve, sin coste en reposo: una regla de salida registra por NFLOG (grupo 9, con el uid) las consultas UDP al
puerto 53 de TODAS las cuentas, con un límite de tasa en el kernel (como mucho RATE); otra, en la entrada, las respuestas
(para el NXDOMAIN y para saber qué IP salieron de una resolución, lo que usa `beacon`). Se lee el nombre, el tipo y el id
de la consulta; de la respuesta, el código y las direcciones A/AAAA. Nada más.

Por cuenta y dominio registrable, en ventanas de 5 min:
  · subdominios distintos ≥ UNIQUE_MIN, y además alguna de: nombres largos y de alta entropía (los datos codificados en
    base32, base64 o hex), una parte grande de consultas TXT/NULL (el canal de vuelta de un túnel) o muchas NXDOMAIN
    (un generador de dominios o un túnel que pregunta por nombres que no existen);
  · alto si son datos codificados o TXT/NULL; medio si solo es volumen con NXDOMAIN.
Exentos: las listas negras de correo (4.3.2.1.zen.spamhaus.org: un servidor de correo pregunta miles), las consultas de
reputación de antivirus, `in-addr.arpa`, `_acme-challenge` y lo que se aprendió mientras la base maduraba (por cuenta y
dominio, conjunto `dns_tunnel`, también con `arx accept`). Las cuentas de los resolutores locales (systemd-resolve,
unbound, dnsmasq, named) repiten lo de las demás: no son el origen.

DNS sobre HTTPS / TLS: una conexión al 443 o al 853 de un resolutor público conocido desde un programa que no es de ningún
paquete (un implante que esconde su DNS) es medio; un navegador o un resolutor del sistema vienen de un paquete.
"""
from __future__ import annotations

import collections
import math
import socket
import struct
import threading
import time

from arx.modules import dnswatch

PREFIX_Q, PREFIX_R = "arxdnsq:", "arxdnsr:"
RATE = "100/second burst 200 packets"
WINDOW_S = 300
UNIQUE_MIN = 50
LONG_NAME = 50          # longitud media del nombre completo
ENTROPY_MIN = 3.5       # bits por carácter de la parte de subdominio (hex ≈ 4, base32 ≈ 4,6)
TXT_SHARE = 0.3
NX_SHARE = 0.5
PAIRS_MAX = 512         # (cuenta, dominio) en una ventana
NAMES_MAX = 2000        # subdominios distintos que se cuentan por par (más ya no cambia nada)
PENDING_MAX = 4096      # consultas esperando su respuesta
RESOLVED_MAX = 8192     # IP → (dominio, cuándo) de las respuestas
RESOLVED_TTL_S = 24 * 3600
TELL_EVERY_S = 6 * 3600
SET_KEY = "dns_tunnel"
QTYPE_TXT, QTYPE_NULL, QTYPE_A, QTYPE_AAAA = 16, 10, 1, 28
RESOLVER_USERS = frozenset({"systemd-resolve", "systemd-resolved", "unbound", "dnsmasq", "named", "bind", "pdns",
                            "pdns-recursor", "knot-resolver", "knot", "coredns", "_dnsmasq"})
MAIL_USERS = frozenset({"postfix", "exim", "Debian-exim", "exim4", "rspamd", "_rspamd", "amavis", "debian-spamd",
                        "spamd", "opendkim", "opendmarc", "clamav", "mailman", "dovecot"})
# listas negras de correo y reputación por DNS: su forma ES la de un túnel (un hash o una IP al revés como subdominio)
EXEMPT_ZONES = ("spamhaus.org", "spamhaus.net", "spamcop.net", "sorbs.net", "barracudacentral.org", "uribl.com",
                "surbl.org", "mailspike.net", "abuseat.org", "dnswl.org", "junkemailfilter.com", "senderscore.com",
                "spameatingmonkey.net", "nordspam.com", "s5h.net", "hostkarma.junkemailfilter.com", "rspamd.com",
                "sophosxl.net", "mcafee.com", "cymru.com", "shadowserver.org", "abuse.ch", "dnsbl.info",
                "msrbl.net", "psbl.org", "gbudb.net", "blocklist.de", "lashback.com", "interserver.net",
                "dronebl.org", "efnetrbl.org", "zen.spamhaus.org", "dbl.spamhaus.org", "ix.dnsbl.manitu.net",
                "invaluement.com", "mxtoolbox.com", "apews.org", "anonmails.de", "0spam.org")
DOH_RESOLVERS = frozenset({"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112", "9.9.9.11",
                           "208.67.222.222", "208.67.220.220", "94.140.14.14", "94.140.15.15", "45.90.28.0",
                           "45.90.30.0", "185.228.168.9", "76.76.2.0", "76.76.10.0", "2606:4700:4700::1111",
                           "2606:4700:4700::1001", "2001:4860:4860::8888", "2001:4860:4860::8844", "2620:fe::fe",
                           "2620:fe::9", "2620:119:35::35", "2a10:50c0::ad1:ff", "2a07:a8c0::"})
DOH_PORTS = frozenset({443, 853})
DOH_EVERY_S = 300

_lock = threading.Lock()
_pairs: "collections.OrderedDict[tuple, dict]" = collections.OrderedDict()   # (uid, dominio) → estadística de la ventana
_pending: "collections.OrderedDict[tuple, tuple]" = collections.OrderedDict()  # (id, nombre) → (uid, dominio, cuándo)
_resolved: "collections.OrderedDict[str, tuple]" = collections.OrderedDict()   # ip → (dominio, cuándo)
_state = {"queries": 0, "responses": 0, "listening": False, "told": {}}


# ── el paquete DNS ───────────────────────────────────────────────────────────
def _udp(packet: bytes) -> tuple[int, int, bytes] | None:
    """(puerto origen, puerto destino, carga UDP) de un paquete IPv4/IPv6."""
    if not packet:
        return None
    v = packet[0] >> 4
    if v == 4 and len(packet) >= 20 and packet[9] == 17:
        u = (packet[0] & 0x0F) * 4
    elif v == 6 and len(packet) >= 48 and packet[6] == 17:
        u = 40
    else:
        return None
    if len(packet) < u + 8:
        return None
    sport, dport = struct.unpack_from("!HH", packet, u)
    return sport, dport, packet[u + 8:]


def _name(dns: bytes, off: int, depth: int = 0) -> tuple[str | None, int]:
    """(nombre, desplazamiento tras él) con compresión de punteros (acotada)."""
    labels, end, jumps = [], None, 0
    while off < len(dns):
        n = dns[off]
        if n == 0:
            off += 1
            break
        if n & 0xC0 == 0xC0:
            if off + 1 >= len(dns) or jumps > 8:
                return None, len(dns)
            if end is None:
                end = off + 2
            off = ((n & 0x3F) << 8) | dns[off + 1]
            jumps += 1
            continue
        if n & 0xC0 or off + 1 + n > len(dns) or len(labels) >= 127:
            return None, len(dns)
        labels.append(dns[off + 1:off + 1 + n].decode("ascii", "replace").lower())
        off += 1 + n
    return ".".join(labels) or None, (end if end is not None else off)


def query_of(packet: bytes) -> tuple[int, str, int] | None:
    """(id, nombre, tipo) de una consulta DNS (paquete IP entero)."""
    u = _udp(packet)
    if not u or u[1] != 53:
        return None
    dns = u[2]
    if len(dns) < 17 or dns[2] & 0x80 or struct.unpack_from("!H", dns, 4)[0] < 1:
        return None
    name, off = _name(dns, 12)
    if not name or off + 4 > len(dns):
        return None
    return struct.unpack_from("!H", dns, 0)[0], name, struct.unpack_from("!H", dns, off)[0]


def response_of(packet: bytes) -> tuple[int, str, int, list[str]] | None:
    """(id, nombre, rcode, [IP de las respuestas A/AAAA]) de una respuesta DNS."""
    u = _udp(packet)
    if not u or u[0] != 53:
        return None
    dns = u[2]
    if len(dns) < 12 or not dns[2] & 0x80:
        return None
    qid, flags, qd, an = struct.unpack_from("!HHHH", dns, 0)
    if qd < 1:
        return None
    name, off = _name(dns, 12)
    if not name:
        return None
    off += 4
    ips: list[str] = []
    for _ in range(min(an, 32)):
        _n, off = _name(dns, off)
        if off + 10 > len(dns):
            break
        rtype, _cls, _ttl, rdlen = struct.unpack_from("!HHIH", dns, off)
        off += 10
        data = dns[off:off + rdlen]
        off += rdlen
        try:
            if rtype == QTYPE_A and rdlen == 4:
                ips.append(socket.inet_ntop(socket.AF_INET, data))
            elif rtype == QTYPE_AAAA and rdlen == 16:
                ips.append(socket.inet_ntop(socket.AF_INET6, data))
        except (OSError, ValueError):
            continue
    return qid, name, flags & 0x0F, ips


# ── la medida ────────────────────────────────────────────────────────────────
def entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = collections.Counter(text)
    n = len(text)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def exempt(name: str) -> bool:
    """Lo que tiene la forma de un túnel sin serlo: listas negras, reputación, búsquedas inversas, retos ACME."""
    if dnswatch.ignored(name) or name.startswith("_acme-challenge.") or "._domainkey." in name \
            or name.startswith("_dmarc."):
        return True
    if any(name == z or name.endswith("." + z) for z in EXEMPT_ZONES):
        return True
    labels = name.split(".")
    # cuatro etiquetas numéricas delante: una IP al revés, la consulta de una lista negra de correo
    return len(labels) > 5 and all(x.isdigit() and int(x) < 256 for x in labels[:4])


def _user(uid) -> str | None:
    import pwd
    try:
        return pwd.getpwuid(int(uid)).pw_name
    except (KeyError, ValueError, TypeError):
        return None


def note_query(uid, packet: bytes, now: float | None = None) -> tuple | None:
    """Una consulta del NFLOG: se cuenta por (cuenta, dominio registrable) en su ventana."""
    q = query_of(packet)
    if not q:
        return None
    now = time.time() if now is None else now
    qid, name, qtype = q
    with _lock:
        _state["queries"] += 1
        if exempt(name):
            return q
        domain = dnswatch.registrable(name)
        sub = name[:-len(domain)].rstrip(".") if name != domain else ""
        key = (uid, domain)
        p = _pairs.get(key)
        if p is None or now - p["start"] > WINDOW_S:
            if p is None and len(_pairs) >= PAIRS_MAX:
                _pairs.popitem(last=False)
            p = {"start": now, "n": 0, "names": set(), "len": 0, "ent": 0.0, "txt": 0, "nx": 0, "answered": 0,
                 "sample": []}
            _pairs[key] = p
            _pairs.move_to_end(key)
        p["n"] += 1
        if sub and len(p["names"]) < NAMES_MAX and sub not in p["names"]:
            p["names"].add(sub)
            p["len"] += len(name)
            p["ent"] += entropy(sub.replace(".", ""))
            if len(p["sample"]) < 3:
                p["sample"].append(name[:80])
        if qtype in (QTYPE_TXT, QTYPE_NULL):
            p["txt"] += 1
        _pending[(qid, name)] = (uid, domain, now)
        while len(_pending) > PENDING_MAX:
            _pending.popitem(last=False)
    return q


def note_response(packet: bytes, now: float | None = None) -> tuple | None:
    r = response_of(packet)
    if not r:
        return None
    now = time.time() if now is None else now
    qid, name, rcode, ips = r
    with _lock:
        _state["responses"] += 1
        q = _pending.pop((qid, name), None)
        if q:
            p = _pairs.get((q[0], q[1]))
            if p is not None and now - p["start"] <= WINDOW_S:
                p["answered"] += 1
                if rcode == 3:
                    p["nx"] += 1
        dom = dnswatch.registrable(name)
        for ip in ips[:8]:
            _resolved.pop(ip, None)
            _resolved[ip] = (dom, now)
        while len(_resolved) > RESOLVED_MAX:
            _resolved.popitem(last=False)
    return r


def resolved(ip: str, now: float | None = None) -> bool | None:
    """¿Salió esa IP de una respuesta DNS en 24 h? None si no se miran las respuestas (no se sabe)."""
    if not _state["listening"]:
        return None
    now = time.time() if now is None else now
    with _lock:
        hit = _resolved.get(ip)
    return bool(hit) and now - hit[1] <= RESOLVED_TTL_S


def judge(learning: bool, known=(), now: float | None = None) -> tuple[list[dict], list[str]]:
    """(hallazgos, «cuenta|dominio» que se aprenden) de las ventanas cerradas o ya claras."""
    from arx.i18n import tr
    now = time.time() if now is None else now
    known = set(known or ())
    told = _state["told"]
    for k in [k for k, t in told.items() if now - t > TELL_EVERY_S]:
        told.pop(k, None)
    with _lock:
        pairs = [(k, dict(v, names=len(v["names"]))) for k, v in _pairs.items()]
        for k in [k for k, v in _pairs.items() if now - v["start"] > 2 * WINDOW_S]:
            _pairs.pop(k, None)
    out, learn = [], []
    for (uid, domain), p in pairs:
        uniq = p["names"]
        if uniq < UNIQUE_MIN:
            continue
        user = _user(uid) or str(uid)
        if user in RESOLVER_USERS or user in MAIL_USERS:
            continue
        item = f"{user}|{domain}"
        if item in known or f"*|{domain}" in known:
            continue
        mean_len = p["len"] / uniq
        mean_ent = p["ent"] / uniq
        encoded = mean_len >= LONG_NAME and mean_ent >= ENTROPY_MIN
        txt = p["txt"] / max(1, p["n"]) >= TXT_SHARE
        nx = p["answered"] >= 10 and p["nx"] / p["answered"] >= NX_SHARE
        if not (encoded or txt or nx):
            continue
        if learning:
            learn.append(item)
            continue
        if item in told:
            continue
        told[item] = now
        why = [x for x, on in ((tr("long, random-looking names (encoded data)"), encoded),
                               (tr("TXT/NULL queries (the return channel of a tunnel)"), txt),
                               (tr("most answers are NXDOMAIN"), nx)) if on]
        out.append({
            "sev": "high" if (encoded or txt) else "med", "kind": "dns_tunnel", "set": SET_KEY, "item": item,
            "detail": tr("account {user} asked for {n} different names under {domain} in {m} min: {why}", user=user,
                         n=uniq, domain=domain, m=WINDOW_S // 60, why="; ".join(why)),
            "why": tr("data hidden in DNS names goes out through any firewall that lets DNS out: that is a DNS tunnel "
                      "(or a domain generator). Examples: {sample}. If it is yours: arx accept",
                      sample=", ".join(p["sample"])),
            "target": {"user": user, "uid": uid, "domain": domain, "unique": uniq, "queries": p["n"],
                       "mean_len": round(mean_len, 1), "entropy": round(mean_ent, 2),
                       "txt_share": round(p["txt"] / max(1, p["n"]), 2),
                       "nx_share": round(p["nx"] / p["answered"], 2) if p["answered"] else None},
            "fp_key": f"dns_tunnel|{item}"})
    return out, sorted(set(learn))


# ── DNS sobre HTTPS / TLS ────────────────────────────────────────────────────
def doh(learning: bool, known=(), owners=None, package_of=None, recent=None, now: float | None = None) -> list[dict]:
    """Conexiones a un resolutor público por 443/853 desde un programa que no es de ningún paquete. Solo se buscan los
    dueños (cuesta recorrer /proc) si `netnew` recuerda un contacto reciente con uno de esos resolutores."""
    from arx.i18n import tr
    now = time.time() if now is None else now
    if recent is None:
        from arx.modules import netnew
        with netnew._recent_lock:
            recent = {(d, p) for per in netnew._recent.values() for (d, p), t in per.items() if now - t <= 600}
    if not any(d in DOH_RESOLVERS and p in DOH_PORTS for d, p in recent):
        return []
    if owners is None:   # recorrer /proc cuesta: como mucho cada DOH_EVERY_S (un resolutor con DoT habla sin parar)
        if now - _state.get("doh_at", 0.0) < DOH_EVERY_S:
            return []
        _state["doh_at"] = now
        from arx.modules import recon
        owners = recon.connection_owners(all_netns=False)
    if package_of is None:
        from arx.modules import provenance
        package_of = provenance.package_of
    known = set(known or ())
    told = _state["told"]
    out, seen = [], set()
    for c in owners:
        ip, port, exe = str(c.get("remote_ip") or "").removeprefix("::ffff:"), c.get("remote_port"), c.get("exe")
        if ip not in DOH_RESOLVERS or port not in DOH_PORTS or not exe or exe in seen:
            continue
        seen.add(exe)
        try:
            if package_of(exe) or exe.startswith("/snap/"):
                continue
        except Exception:  # noqa: BLE001 - sin respuesta del gestor de paquetes no se acusa a nadie
            continue
        if exe in known or learning or f"doh|{exe}" in told:
            continue
        told[f"doh|{exe}"] = now
        out.append({
            "sev": "med", "kind": "dns_over_https", "set": "doh_clients", "item": exe,
            "detail": tr("{exe} (pid {pid}) talks to the public DNS resolver {ip} over port {port}", exe=exe,
                         pid=c.get("pid"), ip=ip, port=port),
            "why": tr("a program from no package that hides its DNS inside HTTPS or TLS is how implants dodge DNS "
                      "watching; a browser or the system resolver come from a package. If it is yours: arx accept"),
            "target": {"exe": exe, "pid": c.get("pid"), "ip": ip, "port": port},
            "fp_key": f"dns_over_https|{exe}"})
    return out


# ── las reglas ───────────────────────────────────────────────────────────────
def rules_text(present: str, group: int) -> str:
    lines = []
    if f'"{PREFIX_Q}"' not in present:
        lines.append(f"add rule inet arx output udp dport 53 limit rate {RATE} log prefix \"{PREFIX_Q}\" group {group}")
    if f'"{PREFIX_R}"' not in present:
        lines.append(f"add rule inet arx input udp sport 53 limit rate {RATE} log prefix \"{PREFIX_R}\" group {group}")
    return "\n".join(lines) + ("\n" if lines else "")


def status() -> dict:
    return {"queries": _state["queries"], "responses": _state["responses"], "pairs": len(_pairs),
            "resolved": len(_resolved)}
