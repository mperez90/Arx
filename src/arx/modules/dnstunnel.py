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
Exentos: las listas negras de correo conocidas (4.3.2.1.zen.spamhaus.org: un servidor de correo pregunta miles), las
consultas de reputación de antivirus, las zonas que no salen del sitio (`.local`, `cluster.local`, `.svc`, `.consul`,
`.internal`), las búsquedas inversas bien formadas (IPv4 o los 32 nibbles de IPv6), `_acme-challenge`, `_dmarc` y
`<selector>._domainkey` tal cual, y lo que se aprendió mientras la base maduraba (por cuenta y dominio, conjunto
`dns_tunnel`, también con `arx accept`). Las cuentas de los resolutores locales (systemd-resolve, unbound, dnsmasq, named)
repiten lo de las demás y las del correo preguntan miles de listas: se excluyen ya en el núcleo, por uid.

Revisión 0.1.2 (S8, O11): las exenciones van por etiqueta exacta y sin datos de más (un `_acme-challenge.` o un
`1.2.3.4.` delante ya no tapa un túnel); también TCP/53; el límite del núcleo es por cuenta (consultas) y por cgroup
(respuestas), no uno común que cualquiera agota con ruido.

DNS sobre HTTPS / TLS: una conexión al 443 o al 853 de un resolutor público conocido desde un programa que no es un
navegador ni un resolutor de un paquete (curl o python3 con un script, por ejemplo) es medio; se aprende mientras la
base madura y se avisa una vez al día.
"""
from __future__ import annotations

import collections
import ipaddress
import math
import os
import re
import socket
import struct
import threading
import time

from arx.modules import dnswatch, statsig

PREFIX_Q, PREFIX_R = "arxdnsq:", "arxdnsr:"
PREFIX_M = "arxdnsm:"   # ronda 3 (S-N5): las consultas de los resolutores y del correo, con su propio límite
RATE_QUIET = "50/second burst 100 packets"
RATE = "100/second burst 200 packets"             # sin cgroup (antes de 5.13): común para las respuestas
RATE_EACH = "100/second burst 200 packets"        # por cuenta (consultas) o por cgroup (respuestas)
QUIET_SET, RL_SET, RLR_SET = "dns_quiet", "dns_rl", "dns_rlr"
CHAIN = "dnsq"   # las consultas que manda este host
CHAIN_R = f"{CHAIN}r"   # la de las respuestas
OVER = "dns_over"   # el contador de lo que pasa de su límite: no se mira, y `dnsowner` lo dice
RLQ_SET = "dns_rlq"   # verificación final (N5): el límite de cada resolutor y de cada cuenta de correo, por separado
VOLUME_MIN = 200           # verificación final (nuevo 2): nombres únicos de aspecto aleatorio, sea cual sea su longitud
VOLUME_HIGH = 800
EXEMPT_UNIQUE_MAX = 100   # ACME/DMARC/DKIM tal cual por cuenta y dominio en 5 min (Let's Encrypt: 100 nombres por certificado)
WINDOW_S = 300
UNIQUE_MIN = 50
LONG_NAME = 50          # longitud media del nombre completo
ENTROPY_MIN = 3.5       # bits por carácter de la parte de subdominio (hex ≈ 4, base32 ≈ 4,6)
TXT_SHARE = 0.3
NX_SHARE = 0.5
PAIRS_MAX = 512         # (cuenta, dominio) en una ventana
EVICT_TELL = 256        # pares echados de la ventana en una ventana: a partir de aquí se dice (rev-caza-012d, D1)
NAMES_MAX = 2000        # subdominios distintos que se cuentan por par (más ya no cambia nada)
PENDING_MAX = 4096      # consultas esperando su respuesta
ASKED_MAX = 8192        # consultas de este host que esperan su respuesta (las que se adoptan como «resuelto»)
ASKED_TTL_S = 30.0
RESOLVED_MAX = 8192     # IP → (dominio, cuándo) de las respuestas
RESOLVED_TTL_S = 24 * 3600
TELL_EVERY_S = 6 * 3600
SET_KEY = "dns_tunnel"
QTYPE_TXT, QTYPE_NULL, QTYPE_A, QTYPE_AAAA = 16, 10, 1, 28
RESOLVER_USERS = frozenset({"systemd-resolve", "systemd-resolved", "unbound", "dnsmasq", "named", "bind", "pdns",
                            "pdns-recursor", "knot-resolver", "knot", "coredns", "_dnsmasq"})
MAIL_USERS = frozenset({"postfix", "exim", "Debian-exim", "exim4", "rspamd", "_rspamd", "amavis", "debian-spamd",
                        "spamd", "opendkim", "opendmarc", "clamav", "mailman", "dovecot",
                        "mail", "mailnull", "zimbra", "_smtpd", "_smtpq", "opensmtpd", "courier", "cyrus"})   # O11
# listas negras de correo y reputación por DNS: su forma ES la de un túnel (un hash o una IP al revés como subdominio)
EXEMPT_ZONES = ("spamhaus.org", "spamhaus.net", "spamcop.net", "sorbs.net", "barracudacentral.org", "uribl.com",
                "surbl.org", "mailspike.net", "abuseat.org", "dnswl.org", "junkemailfilter.com", "senderscore.com",
                "spameatingmonkey.net", "nordspam.com", "s5h.net", "hostkarma.junkemailfilter.com", "rspamd.com",
                "sophosxl.net", "mcafee.com", "cymru.com", "shadowserver.org", "abuse.ch", "dnsbl.info",
                "msrbl.net", "psbl.org", "gbudb.net", "blocklist.de", "lashback.com", "interserver.net",
                "dronebl.org", "efnetrbl.org", "zen.spamhaus.org", "dbl.spamhaus.org", "ix.dnsbl.manitu.net",
                "invaluement.com", "mxtoolbox.com", "apews.org", "anonmails.de", "0spam.org",
                "httpbl.org", "dan.me.uk", "tornevall.org", "stopforumspam.org", "spamrats.com", "manitu.net",
                "backscatterer.org", "uceprotect.net", "spfbl.net", "wpbl.info", "abusix.zone", "surriel.com",
                "nether.net", "kempt.net", "megarbl.net", "konstant.no", "justspam.org", "inps.de", "v4bl.org",
                "abuse.ro", "unsubscore.com", "drmx.org", "woody.ch", "zapbl.net", "suomispam.net",
                "realtimeblacklist.com", "dnsrbl.org", "trendmicro.com", "bitdefender.net",
                "msbl.org", "virusfree.cz")
# zonas que no salen del sitio: el servidor que contesta es el propio clúster o la red interna
LOCAL_ZONES = (".local", ".localdomain", ".internal", ".lan", ".home.arpa", ".svc", ".consul", ".cluster.local")
# 0.1.2 · lim-red (revisión #9): zonas de proveedores que contesta SIEMPRE el proveedor (sin delegar subzonas a
# clientes): una consulta bajo ellas solo llega a los servidores del proveedor, así que no es un túnel. Los sufijos
# internos de nube que añade la búsqueda de resolv.conf (Azure: <26 aleatorios>.<región>.internal.cloudapp.net) y los
# cubos y distribuciones con nombre aleatorio. Nunca DNS dinámico (algunos delegan subzonas con NS propios)
PROVIDER_ZONES = ("internal.cloudapp.net", "reddog.microsoft.com", "oraclevcn.com", "cloudfront.net", "r2.dev",
                  "r2.cloudflarestorage.com", "amazonaws.com", "core.windows.net", "storage.googleapis.com",
                  "googleusercontent.com")
# los resolutores públicos con DNS sobre HTTPS/TLS (redes: NextDNS, Control D y Mullvad contestan desde un /24)
DOH_NETS = (
    # Cloudflare (1.1.1.1 y familia, cloudflare-dns.com, los de Firefox y Chrome)
    "1.1.1.1/32", "1.0.0.1/32", "1.1.1.2/32", "1.0.0.2/32", "1.1.1.3/32", "1.0.0.3/32", "162.159.36.1/32",
    "162.159.46.1/32", "104.16.248.249/32", "104.16.249.249/32", "162.159.61.3/32", "162.159.61.4/32",
    "172.64.41.3/32", "172.64.41.4/32", "2606:4700:4700::/48", "2606:4700::6810:f8f9/128", "2606:4700::6810:f9f9/128",
    # Google, Quad9, OpenDNS
    "8.8.8.8/32", "8.8.4.4/32", "2001:4860:4860::/48", "9.9.9.9/32", "149.112.112.112/32", "9.9.9.10/32",
    "149.112.112.10/32", "9.9.9.11/32", "149.112.112.11/32", "9.9.9.12/32", "149.112.112.12/32", "2620:fe::/48",
    "208.67.222.222/32", "208.67.220.220/32", "208.67.222.123/32", "208.67.220.123/32", "146.112.41.2/32",
    "2620:119:35::/48", "2620:119:53::/48", "2620:119:fc::/48",
    # AdGuard, CleanBrowsing, NextDNS, Control D, Mullvad
    "94.140.14.14/32", "94.140.15.15/32", "94.140.14.15/32", "94.140.15.16/32", "94.140.14.140/32",
    "94.140.14.141/32", "2a10:50c0::/32", "185.228.168.9/32", "185.228.169.9/32", "185.228.168.10/32",
    "185.228.169.11/32", "185.228.168.168/32", "185.228.169.168/32", "2a0d:2a00::/32", "45.90.28.0/24",
    "45.90.30.0/24", "2a07:a8c0::/29", "76.76.2.0/24", "76.76.10.0/24", "2606:1a40::/32", "194.242.2.0/24",
    "2a07:e340::/32",
    # DNS.SB, Quad101, AliDNS, DNSPod, Yandex, Comodo, dns0.eu, DNS4EU, HE, UncensoredDNS, Digitale Gesellschaft,
    # Applied Privacy, LibreDNS, Wikimedia
    "185.222.222.222/32", "45.11.45.11/32", "2a09::/128", "2a11::/128", "101.101.101.101/32", "101.102.103.104/32",
    "2001:de4::101/128", "223.5.5.5/32", "223.6.6.6/32", "2400:3200::1/128", "2400:3200:baba::1/128",
    "1.12.12.12/32", "120.53.53.53/32", "77.88.8.8/32", "77.88.8.1/32", "77.88.8.88/32", "77.88.8.2/32",
    "2a02:6b8::feed:ff/128", "8.26.56.26/32", "8.20.247.20/32", "193.110.81.0/32", "185.253.5.0/32",
    "2a0f:fc80::/32", "86.54.11.0/24", "2a13:1001::/32", "74.82.42.42/32", "2001:470:20::2/128",
    "91.239.100.100/32", "89.233.43.71/32", "185.95.218.42/32", "185.95.218.43/32", "146.255.56.98/32",
    "116.202.176.26/32", "185.71.138.138/32", "2001:67c:930::1/128")
# lo que habla DoH/DoT por diseño, si viene de un paquete: navegadores y resolutores (curl, python3 o node no: O11, S8)
DOH_CLIENTS = frozenset({"firefox", "firefox-esr", "firefox-bin", "chrome", "chromium", "chromium-browser",
                         "google-chrome", "brave", "brave-browser", "msedge", "opera", "vivaldi-bin",
                         "systemd-resolved", "unbound", "dnsmasq", "stubby", "dnscrypt-proxy", "cloudflared", "kresd",
                         "dnsdist", "AdGuardHome", "coredns", "blocky", "dnsproxy", "routedns", "tailscaled",
                         "warp-svc", "named", "pdns_recursor", "smartdns", "https_dns_proxy", "doh-client",
                         "doh-proxy"})
DOH_TELL_EVERY_S = 24 * 3600
DOH_PORTS = frozenset({443, 853})
DOH_EVERY_S = 300

# 0.1.2 · lim-red (L2-2): la memoria larga. La ventana de 5 min exigía ≥ UNIQUE_MIN nombres distintos: un túnel que saca
# 2 KiB a lo largo de horas (pocos nombres cada vez) no se veía nunca, ni uno que reparte sus nombres entre varios
# dominios. La cota de lo que puede salir por DNS hacia un dominio la da la INFORMACIÓN de sus nombres nuevos (Paxson,
# Christodorescu, Javed y otros, «Practical Comprehensive Bounds on Surreptitious Communication Over DNS», USENIX
# Security 2013): sea cual sea la velocidad, lo que sale se acumula. Por (cuenta, dominio registrable), 24 h en cubos
# de 1 h: nombres nuevos (un filtro de Bloom: una repetición no suma; un falso positivo del filtro solo hace contar de
# menos) y sus bits (longitud × entropía de Shannon del subdominio: en cadenas cortas la subestima, que es lo prudente).
# 2 KiB en base32 son ~63 nombres y ~15 Kbit estimados. Y por cuenta, los bits de las etiquetas aleatorias repartidos
# entre dominios que por separado no llegan (la rotación). Persistida (acotada) y recargada al arrancar.
LONG_HOURS = 24
LONG_PAIRS_MAX = 256
LONG_BLOOM_BITS = 8192
LONG_MED_BITS, LONG_HIGH_BITS, LONG_MIN_NAMES = 12000, 48000, 40
ROT_MED_BITS, ROT_HIGH_BITS, ROT_MED_DOMAINS, ROT_HIGH_DOMAINS, ROT_DOMAIN_MIN_BITS = 24000, 48000, 5, 3, 500
LONG_EVERY_S, LONG_SAVE_EVERY_S, LONG_SAVE_MIN_BITS = 600, 600, 512

_lock = threading.Lock()
_long: "collections.OrderedDict[tuple, dict]" = collections.OrderedDict()   # (uid, dominio) → memoria de 24 h
_uidlong: "collections.OrderedDict[int, dict]" = collections.OrderedDict()   # uid → etiquetas aleatorias de 24 h
_pairs: "collections.OrderedDict[tuple, dict]" = collections.OrderedDict()   # (uid, dominio) → estadística de la ventana
_pending: "collections.OrderedDict[tuple, tuple]" = collections.OrderedDict()  # (id, nombre) → (uid, dominio, cuándo)
# (servidor, puerto de este host, id, nombre) → cuándo: una respuesta solo cuenta como «resuelto» si contesta a una
# consulta que salió de este host (la misma conversación con el mismo servidor)
_asked: "collections.OrderedDict[tuple, float]" = collections.OrderedDict()
_resolved: "collections.OrderedDict[str, tuple]" = collections.OrderedDict()   # ip → (dominio, cuándo)
NAMES_MAX, NAMES_PER_IP = 4096, 8
_names: "collections.OrderedDict[str, dict]" = collections.OrderedDict()      # ip → {nombre entero: cuándo}
PAST_MAX = 8192
_past: "collections.OrderedDict[int, float]" = collections.OrderedDict()      # la huella de (ip, nombre) de los que ya no caben: cuándo
_state = {"queries": 0, "responses": 0, "listening": False, "since": None, "told": {}, "told_doh": {},
          "evicted": [], "evicted_total": 0, "past_lost": float("-inf")}
_doh_nets: list = []


# ── el paquete DNS ───────────────────────────────────────────────────────────
def _udp(packet: bytes) -> tuple[int, int, bytes] | None:
    """(puerto origen, puerto destino, mensaje DNS) de un paquete IPv4/IPv6, por UDP o por TCP (S8: el DNS por TCP/53
    pasaba sin verse; por TCP el mensaje va tras dos bytes de longitud)."""
    if not packet:
        return None
    v = packet[0] >> 4
    if v == 4 and len(packet) >= 20:
        proto, u = packet[9], (packet[0] & 0x0F) * 4
    elif v == 6 and len(packet) >= 40:
        proto, u = packet[6], 40
    else:
        return None
    if proto == 17:
        if len(packet) < u + 8:
            return None
        sport, dport = struct.unpack_from("!HH", packet, u)
        return sport, dport, packet[u + 8:]
    if proto == 6:
        if len(packet) < u + 20:
            return None
        sport, dport = struct.unpack_from("!HH", packet, u)
        doff = (packet[u + 12] >> 4) * 4
        data = packet[u + doff:] if doff >= 20 else b""
        if len(data) < 2 + 12:
            return None
        n = struct.unpack_from("!H", data, 0)[0]
        return sport, dport, data[2:2 + n]
    return None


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


def _addresses(packet: bytes) -> tuple[str, str] | None:
    """(origen, destino) de un paquete IPv4/IPv6."""
    try:
        v = packet[0] >> 4
        if v == 4 and len(packet) >= 20:
            return socket.inet_ntop(socket.AF_INET, packet[12:16]), socket.inet_ntop(socket.AF_INET, packet[16:20])
        if v == 6 and len(packet) >= 40:
            return socket.inet_ntop(socket.AF_INET6, packet[8:24]), socket.inet_ntop(socket.AF_INET6, packet[24:40])
    except (OSError, ValueError, IndexError):
        pass
    return None


def exchange_of(packet: bytes, answer: bool) -> tuple | None:
    """Lo que empareja una consulta con su respuesta: (servidor, puerto de este host, id, nombre)."""
    u, ends = _udp(packet), _addresses(packet)
    if not u or not ends:
        return None
    if answer:
        r = response_of(packet)
        return (ends[0], u[1], r[0], r[1]) if r else None
    q = query_of(packet)
    return (ends[1], u[0], q[0], q[1]) if q else None


def note_asked(packet: bytes, now: float, asked: "collections.OrderedDict[tuple, float]") -> None:
    """Una consulta que sale de este host: su respuesta, cuando llegue, se podrá adoptar."""
    key = exchange_of(packet, answer=False)
    if key is None:
        return
    asked.pop(key, None)
    asked[key] = now
    while len(asked) > ASKED_MAX:
        asked.popitem(last=False)


def was_asked(packet: bytes, now: float, asked: "collections.OrderedDict[tuple, float]") -> bool:
    """¿Contesta esta respuesta a una consulta que salió de este host hace poco? (se consume)"""
    key = exchange_of(packet, answer=True)
    at = asked.pop(key, None) if key is not None else None
    return at is not None and 0 <= now - at <= ASKED_TTL_S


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


def _reverse_ok(name: str) -> bool:
    """Una búsqueda inversa bien formada: hasta 4 octetos en `in-addr.arpa`, hasta 32 nibbles en `ip6.arpa`. Con más
    etiquetas o datos, no: quien tiene delegada la zona inversa de su red recibe lo que se pregunte debajo."""
    if name.endswith(".in-addr.arpa"):
        labels = name[:-len(".in-addr.arpa")].split(".")
        return 1 <= len(labels) <= 4 and all(x.isdigit() and len(x) <= 3 and int(x) < 256 for x in labels)
    labels = name[:-len(".ip6.arpa")].split(".")
    return 1 <= len(labels) <= 32 and all(len(x) == 1 and x in "0123456789abcdef" for x in labels)


def exempt(name: str) -> bool:
    """Lo que tiene la forma de un túnel sin serlo y solo llega a los servidores de su dueño: listas negras y
    reputación conocidas (contesta su dueño), zonas locales y búsquedas inversas bien formadas. Revisión 0.1.2 (S8): el
    prefijo de una IP al revés ya no exime por sí solo, solo bajo una zona de listas negras conocida."""
    if "." not in name or name == "localhost" or name == "cluster.local" or name.endswith(LOCAL_ZONES):
        return True
    if name.endswith((".in-addr.arpa", ".ip6.arpa")):
        return _reverse_ok(name)
    if any(name == z or name.endswith("." + z) for z in cluster_zones()):   # lo contesta el DNS del clúster
        return True
    return any(name == z or name.endswith("." + z) for z in EXEMPT_ZONES + PROVIDER_ZONES)


# 0.1.2 · lim-red (revisión #9): los sufijos de búsqueda (`search`/`domain` de resolv.conf). glibc los añade a un nombre
# que falla (ndots) y systemd-resolved a los de una etiqueta: lo que viaja es «nombre.sufijo», pero lo que pidió la
# aplicación es «nombre». El sufijo lo pone root (o el DHCP del proveedor), no quien consulta: se quita antes de contar
_search = {"at": 0.0, "sig": None, "list": (), "boxes": ()}
RESOLV_FILES = ("/etc/resolv.conf", "/run/systemd/resolve/resolv.conf")


def search_suffixes(now: float | None = None) -> tuple:
    now = time.time() if now is None else now
    if now - _search["at"] < 60:
        return _search["list"]
    _search["at"] = now
    sig, found = [], []
    for path in RESOLV_FILES:
        try:
            st = os.stat(path)
            sig.append((path, statsig.settling(st), st.st_size))
        except OSError:
            continue
    if tuple(sig) == _search["sig"]:
        return _search["list"]
    for path, _m, size in sig:
        if size > 65536:
            continue
        try:
            with open(path, encoding="utf-8", errors="replace", newline="\n") as f:
                for line in f:
                    parts = line.split()
                    if parts and parts[0] in ("search", "domain"):
                        found += [x.strip(".").lower() for x in parts[1:7]]
        except OSError:
            continue
    out = sorted({x for x in found if x.count(".") >= 1 and len(x) <= 253}, key=len, reverse=True)
    _search.update(sig=tuple(sig), list=tuple(out))
    return _search["list"]


# El dominio de un clúster de Kubernetes que no es `cluster.local`: lo dice la configuración de este host. `search` en un pod lo
# añade a cada nombre de fuera (ndots:5)
CLUSTER_FILES = ("/var/lib/kubelet/config.yaml", "/etc/kubernetes/kubelet/config.json",
                 "/etc/kubernetes/kubelet/kubelet-config.json", "/home/kubernetes/kubelet-config.yaml",
                 "/var/lib/kubelet/kubeadm-flags.env", "/etc/default/kubelet", "/etc/sysconfig/kubelet",
                 "/etc/rancher/k3s/config.yaml", "/etc/rancher/rke2/config.yaml", "/etc/systemd/system/k3s.service",
                 "/etc/systemd/system/k3s-agent.service", "/var/snap/microk8s/current/args/kubelet")
_CLUSTER = re.compile(r"""^(?!\s*#).*?\bcluster-?domain["']?[\s:=]+["']?([a-z0-9-]+(?:\.[a-z0-9-]+)+)""", re.I | re.M)
_clusters = {"at": float("-inf"), "list": ()}


def cluster_zones(now: float | None = None) -> tuple:
    from arx.modules import containers
    now = time.monotonic() if now is None else now
    if now - _clusters["at"] >= 60:
        found = set()
        for path in CLUSTER_FILES:
            found.update(x.lower() for x in _CLUSTER.findall(containers._read(path, 65536) or ""))
        _clusters.update(at=now, list=tuple(sorted(found)))
    return _clusters["list"]


def box_search(found) -> None:
    """Los sufijos que el administrador puso a sus contenedores (`dnsowner`)."""
    _search["boxes"] = tuple(sorted((x for x in found if x.count(".") >= 1 and len(x) <= 253), key=len, reverse=True))


def strip_search(name: str, suffixes=None) -> str:
    for suf in (*search_suffixes(), *_search["boxes"]) if suffixes is None else suffixes:
        if name.endswith("." + suf):
            return name[:-len(suf) - 1]
    return name


_VOWELS = frozenset("aeiou")


def random_label(label: str) -> bool:
    """¿Una etiqueta con aspecto de datos codificados (base32, base64, hex), aunque sea corta? Longitud ≥ 10, entropía
    alta y casi sin vocales (o con varias cifras): una palabra o el nombre de un sitio tienen ~40 % de vocales."""
    if len(label) < 10:
        return False
    vowels = sum(c in _VOWELS for c in label) / len(label)
    digits = sum(c.isdigit() for c in label)
    return entropy(label) >= 3.0 and (vowels < 0.2 or (digits >= 2 and vowels < 0.3))


def _plain(labels: list[str]) -> bool:
    """Un nombre de host corriente, sin datos dentro: pocas etiquetas, cortas, sin aspecto aleatorio."""
    if len(labels) > 3:
        return False
    return all(x and len(x) <= 24 and not (len(x) >= 12 and entropy(x) >= 3.3) for x in labels)


def special(name: str) -> bool:
    """`_acme-challenge.<host>`, `_dmarc.<host>` o `<selector>._domainkey.<host>` tal cual: la etiqueta en su sitio
    exacto y lo variable con forma de nombre de host (S8: `_acme-challenge.<datos>.evil.com` ya no es un reto ACME)."""
    labels = name.split(".")
    nd = len(dnswatch.registrable(name).split("."))
    if len(labels) <= nd:
        return False
    if labels[0] in ("_acme-challenge", "_dmarc"):
        return _plain(labels[1:len(labels) - nd]) if len(labels) - nd > 1 else True
    if len(labels) > nd + 1 and labels[1] == "_domainkey":
        return _plain([labels[0], *labels[2:len(labels) - nd]])
    return False


def quiet_uids() -> list[int]:
    """Los uid de los resolutores y del correo que existen: sus consultas no se registran en el núcleo (O11)."""
    from arx.modules import integrity   # ronda 3 (O-N9): las cuentas locales, sin getpwall en cada barrido
    names = RESOLVER_USERS | MAIL_USERS
    return sorted({p.pw_uid for p in integrity.local_accounts() if p.pw_name in names and p.pw_uid != 0})


def _user(uid) -> str | None:
    import pwd
    try:
        return pwd.getpwuid(int(uid)).pw_name
    except (KeyError, ValueError, TypeError):
        return None


def note_sent(packet: bytes, now: float) -> None:
    """Este host lo preguntó: la respuesta que llegue se adopta."""
    with _lock:
        note_asked(packet, now, _asked)


def note_query(uid, packet: bytes, now: float | None = None, quiet: bool = False, sent: bool = True) -> tuple | None:
    """Una consulta del NFLOG: se cuenta por (dueño, dominio registrable) en su ventana. El dueño es una cuenta o lo que diga
    `dnsowner` (un contenedor, un programa sin identificar). `quiet`: de un resolutor o del correo (se juzga solo por la forma
    del dominio). `sent`: la mandó este host."""
    q = query_of(packet)
    if not q:
        return None
    now = time.time() if now is None else now
    qid, name, qtype = q
    bare = strip_search(name)
    with _lock:
        if sent:
            note_asked(packet, now, _asked)
        _state["queries"] += 1
        if exempt(bare):
            return q
        domain = dnswatch.registrable(bare)
        sub = bare[:-len(domain)].rstrip(".") if bare != domain else ""
        key = (uid, domain)
        p = _pairs.get(key)
        if p is None or now - p["start"] > WINDOW_S:
            if p is None and len(_pairs) >= PAIRS_MAX:
                # rev-caza-012d (D1): sale el par con menos nombres distintos y menos consultas (lo que menos dice),
                # como en la memoria de 24 h; un túnel, que usa muchos nombres, conserva su cuenta
                victim = min(_pairs, key=lambda k: (len(_pairs[k]["names"]), _pairs[k]["n"]))
                _pairs.pop(victim, None)
                _state["evicted"].append(now)
                _state["evicted_total"] += 1
                if len(_state["evicted"]) > 4 * EVICT_TELL:
                    del _state["evicted"][:-2 * EVICT_TELL]
            p = {"start": now, "n": 0, "names": set(), "len": 0, "ent": 0.0, "txt": 0, "nx": 0, "answered": 0,
                 "sample": [], "ex": set(), "quiet": quiet}
            _pairs[key] = p
            _pairs.move_to_end(key)
        if special(bare):   # un reto ACME, DMARC o DKIM: no cuenta, hasta los que tendría un certificado de 100 nombres
            ex = p.setdefault("ex", set())
            if bare in ex or len(ex) < EXEMPT_UNIQUE_MAX:
                ex.add(bare)
                return q
        p["n"] += 1
        if sub:
            _long_note(uid, domain, sub, now, quiet)
        if sub and len(p["names"]) < NAMES_MAX and sub not in p["names"]:
            p["names"].add(sub)
            p["len"] += len(bare)
            p["ent"] += entropy(sub.replace(".", ""))
            if any(random_label(x) for x in sub.split(".")):
                p["rand"] = p.get("rand", 0) + 1
            if len(p["sample"]) < 3:
                p["sample"].append(bare[:80])
        if qtype in (QTYPE_TXT, QTYPE_NULL):
            p["txt"] += 1
        _pending[(qid, name)] = (uid, domain, now)
        while len(_pending) > PENDING_MAX:
            _pending.popitem(last=False)
    return q


def _bloom_idx(text: str, nbits: int = LONG_BLOOM_BITS) -> list[int]:
    import hashlib
    h = hashlib.blake2b(text.encode("utf-8", "replace"), digest_size=8).digest()
    return [int.from_bytes(h[i:i + 2], "big") % nbits for i in range(0, 8, 2)]


# 0.1.2 · lim-red (revisión #9): cada filtro de Bloom tiene dos generaciones (la actual y la anterior) y se renueva cada
# LONG_GEN_S o en cuanto la mitad de sus bits está puesta, para que siga distinguiendo lo nuevo de lo ya visto.
# Renovar antes de tiempo solo puede hacer contar DE MÁS.
LONG_GEN_S = 12 * 3600
UID_LONG_MAX, UID_BLOOM_BITS, UID_SAVE_MAX, UID_TOP_MAX = 64, 32768, 16, 16


def _bloom_new(e: dict, nbits: int, gen: int) -> None:
    e["bloom"], e["fill"], e["gen"] = bytearray(nbits // 8), 0, gen


def _bloom_turn(e: dict, now: float, nbits: int) -> None:
    gen = int(now // LONG_GEN_S)
    if e.get("gen") == gen and e.get("fill", 0) < nbits // 2:
        return
    e["old"] = e["bloom"] if e.get("gen") in (gen, gen - 1) else None
    _bloom_new(e, nbits, gen)


def _bloom_seen(e: dict, key: str, nbits: int) -> bool:
    """¿Visto en esta generación o en la anterior? Lo que solo estaba en la anterior pasa a la actual."""
    idx = _bloom_idx(key, nbits)
    if all(e["bloom"][i >> 3] & (1 << (i & 7)) for i in idx):
        return True
    old = e.get("old")
    if old is not None and all(old[i >> 3] & (1 << (i & 7)) for i in idx):
        _bloom_put(e, idx)
        return True
    return False


def _bloom_put(e: dict, idx: list) -> None:
    bloom = e["bloom"]
    for i in idx:
        bit = 1 << (i & 7)
        if not bloom[i >> 3] & bit:
            bloom[i >> 3] |= bit
            e["fill"] = e.get("fill", 0) + 1


def _long_entry(key: tuple, quiet: bool, now: float) -> dict:
    e = _long.get(key)
    if e is None:
        if len(_long) >= LONG_PAIRS_MAX:   # fuera lo de menos bits (y el total por cuenta no depende de esto)
            victim = min(_long, key=lambda k: sum(b[1] for b in _long[k]["h"].values()))
            _long.pop(victim, None)
        e = _long[key] = {"old": None, "nl": 0, "h": {}, "quiet": bool(quiet), "sample": []}
        _bloom_new(e, LONG_BLOOM_BITS, int(now // LONG_GEN_S))
    _bloom_turn(e, now, LONG_BLOOM_BITS)
    return e


def _uid_entry(uid, now: float) -> dict:
    e = _uidlong.get(uid)
    if e is None:
        if len(_uidlong) >= UID_LONG_MAX:
            victim = min(_uidlong, key=lambda k: sum(b[1] for b in _uidlong[k]["h"].values()))
            _uidlong.pop(victim, None)
        e = _uidlong[uid] = {"old": None, "nl": 0, "h": {}, "top": {}}
        _bloom_new(e, UID_BLOOM_BITS, int(now // LONG_GEN_S))
    _bloom_turn(e, now, UID_BLOOM_BITS)
    return e


def _info(e: dict, labels: list[str], nbits: int, only_random: bool = False) -> tuple[float, float]:
    """Los bits que añade un nombre nuevo frente a lo que ya se vio de ese dominio (o de esa cuenta): una compresión
    con diccionario de etiquetas. Una etiqueta nueva cuenta lo que su texto (longitud × entropía); una ya vista, lo que
    cuesta nombrarla entre las conocidas (log2 de cuántas hay), nunca más que deletrearla. Así el sufijo aleatorio que
    se repite en cada nombre (el de una nube, el id de una cuenta) cuenta una vez, y un túnel que combina etiquetas ya
    vistas sigue sumando. Devuelve (bits, bits de etiquetas aleatorias). `only_random`: las demás ni se miran (el total
    por cuenta: nombres baratos no llenan su filtro)."""
    joined = "".join(labels)
    together = len(labels) > 1 and random_label(joined)   # etiquetas cortas que juntas son datos codificados
    bits = rbits = 0.0
    for x in labels:
        rand = together or random_label(x)
        if only_random and not rand:
            continue
        spelled = len(x) * entropy(x)
        if _bloom_seen(e, "l:" + x, nbits):
            b = min(spelled, math.log2(e["nl"] + 2))
        else:
            _bloom_put(e, _bloom_idx("l:" + x, nbits))
            e["nl"] += 1
            b = spelled
        bits += b
        rbits += b if rand else 0.0
    return bits, rbits


def _long_note(uid, domain: str, sub: str, now: float, quiet: bool) -> None:
    """Un nombre de (cuenta, dominio) en la memoria larga, y sus etiquetas aleatorias en el total de la cuenta (con
    `_lock` tomado)."""
    labels = [x for x in sub.split(".") if x]
    if not labels:
        return
    e = _long_entry((uid, domain), quiet, now)
    flat = "".join(labels)
    if len(labels) > 1:   # una sola etiqueta: el nombre ES la etiqueta (no hace falta otra entrada en el filtro)
        if _bloom_seen(e, "n:" + flat, LONG_BLOOM_BITS):
            return
        _bloom_put(e, _bloom_idx("n:" + flat, LONG_BLOOM_BITS))
    elif _bloom_seen(e, "l:" + flat, LONG_BLOOM_BITS):
        return
    bits, rbits = _info(e, labels, LONG_BLOOM_BITS)
    hour = int(now // 3600)
    b = e["h"].setdefault(hour, [0, 0.0, 0.0])
    b[0] += 1
    b[1] += bits
    b[2] += rbits
    if len(e["sample"]) < 3:
        e["sample"].append(f"{sub}.{domain}"[:80])
    for h in [h for h in e["h"] if hour - h >= LONG_HOURS]:
        e["h"].pop(h, None)
    # revisión #9: el total por cuenta, con su propio filtro y sin mínimo por dominio. Un túnel que reparte 17 KiB en
    # 400 dominios (3 nombres en cada uno) no llegaba a nada: ni por dominio ni, al exigir ≥ 500 bits a cada uno, por
    # cuenta; y llenar la memoria de pares echaba lo suyo. Los resolutores y el correo se juzgan solo por dominio
    if quiet:
        return
    u = _uid_entry(uid, now)
    _bits, ur = _info(u, labels, UID_BLOOM_BITS, only_random=True)
    if ur <= 0:
        return
    ub = u["h"].setdefault(hour, [0, 0.0, 0])
    ub[0] += 1
    ub[1] += ur
    if not _bloom_seen(u, "d:" + domain, UID_BLOOM_BITS):
        _bloom_put(u, _bloom_idx("d:" + domain, UID_BLOOM_BITS))
        ub[2] += 1
    top = u["top"]
    top[domain] = top.get(domain, 0.0) + ur
    if len(top) > UID_TOP_MAX:
        top.pop(min(top, key=top.get), None)
    for h in [h for h in u["h"] if hour - h >= LONG_HOURS]:
        u["h"].pop(h, None)


def _long_totals(e: dict, now: float) -> tuple[int, float, float]:
    hour = int(now // 3600)
    names = bits = rbits = 0
    for h, (n, b, r) in e["h"].items():
        if hour - h < LONG_HOURS:
            names, bits, rbits = names + n, bits + b, rbits + r
    return names, bits, rbits


def _judge_long(learning: bool, known: set, now: float, told: dict) -> tuple[list[dict], list[str]]:
    from arx.i18n import tr
    from arx.modules import dnsowner
    if now - _state.get("long_at", 0.0) < LONG_EVERY_S:
        return [], []
    _state["long_at"] = now
    with _lock:
        for k in [k for k, e in _long.items() if not _long_totals(e, now)[0]]:
            _long.pop(k, None)   # nada en 24 h: fuera, filtro incluido
        for k in [k for k, e in _uidlong.items() if not _long_totals(e, now)[0]]:
            _uidlong.pop(k, None)
        snap = [(k, _long_totals(e, now), bool(e["quiet"]), list(e["sample"])) for k, e in _long.items()]
        usnap = [(uid, _long_totals(e, now), dict(e["top"])) for uid, e in _uidlong.items()]
    out, learn = [], []
    loud = {d for (u, d), (n, b, r), q, _s in snap if not q and b >= LONG_MED_BITS / 2}
    said: dict = {}   # uid → {dominio: bits aleatorios} ya dichos (o aceptados) por dominio: no se repiten en el total
    for (uid, domain), (names, bits, rbits), quiet, sample in snap:
        user, key, who = dnsowner.described(uid)
        quiet = quiet or user in RESOLVER_USERS or user in MAIL_USERS
        if quiet and domain in loud:
            continue   # lo de un cliente que el resolutor repite ya lo dice la cuenta del cliente
        item = f"{key}|{domain}"
        if dnsowner.accepted(uid, domain, known):
            said.setdefault(uid, {})[domain] = rbits
            continue
        measure = rbits if quiet else bits   # resolutores y correo: solo por la forma (etiquetas aleatorias)
        if measure < LONG_MED_BITS or names < LONG_MIN_NAMES:
            continue
        said.setdefault(uid, {})[domain] = rbits
        high = measure >= LONG_HIGH_BITS
        if learning and not high:
            learn.append(item)
            continue
        if f"long|{item}" in told:
            continue
        told[f"long|{item}"] = now
        out.append({
            "sev": "high" if high else "med", "kind": "dns_tunnel", "set": SET_KEY, "item": item,
            "detail": tr("{who} sent about {kb} KiB of information hidden in {n} new names under {domain} "
                         "in the last {h} h", who=who, kb=round(measure / 8192, 1), n=names, domain=domain,
                         h=LONG_HOURS),
            "why": tr("a slow DNS tunnel asks few names at a time, but what it carries adds up: Arx keeps a day of "
                      "memory per account and domain and counts the information in the names. Examples: {sample}. "
                      "If it is yours: arx accept", sample=", ".join(sample)),
            "target": {**_target(user, uid), "domain": domain, "long": True, "names": names,
                       "bits": int(measure), "random_bits": int(rbits)},
            "fp_key": f"dns_tunnel|long|{item}"})
    for uid, (_names, total, nd), top in usnap:
        user, key, who = dnsowner.described(uid)
        if user in RESOLVER_USERS or user in MAIL_USERS:
            continue   # el resolutor suma lo de todo el host, y el correo resuelve dominios de spam: solo por dominio
        gone = {d: b for d, b in said.get(uid, {}).items() if b > 0}
        total -= sum(gone.values())
        nd -= len(gone)
        top = {d: b for d, b in top.items() if d not in gone}
        high = total >= ROT_HIGH_BITS and nd >= ROT_HIGH_DOMAINS
        if not (high or (total >= ROT_MED_BITS and nd >= ROT_MED_DOMAINS)):
            continue
        item = f"{key}|*"
        if item in known:
            continue
        if learning and not high:
            learn.append(item)
            continue
        if f"rot|{item}" in told:
            continue
        told[f"rot|{item}"] = now
        top = [d for d, _b in sorted(top.items(), key=lambda x: -x[1])][:8]
        out.append({
            "sev": "high" if high else "med", "kind": "dns_tunnel", "set": SET_KEY, "item": item,
            "detail": tr("{who} spread about {kb} KiB of random-looking names over {n} domains in the last "
                         "{h} h ({domains})", who=who, kb=round(total / 8192, 1), n=nd, h=LONG_HOURS,
                         domains=", ".join(top)),
            "why": tr("a DNS tunnel that rotates its domains stays below every per-domain limit; added up per account, "
                      "the random-looking names are what it carries. If it is yours: arx accept"),
            "target": {**_target(user, uid), "rotating": True, "domains": top, "bits": int(total)},
            "fp_key": f"dns_tunnel|rot|{item}"})
    return out, learn


def _long_path():
    from arx import config
    return config.state_dir() / "dnslong.json"


def _b64(e: dict) -> str:
    """Las dos generaciones de un filtro en una (OR): al recargar no se olvida nada de lo ya contado."""
    import base64
    bloom = bytearray(e["bloom"])
    old = e.get("old")
    if old is not None and len(old) == len(bloom):
        for i, v in enumerate(old):
            bloom[i] |= v
    return base64.b64encode(bytes(bloom)).decode()


def _owner_ok(uid) -> bool:
    from arx.modules import dnsowner
    return type(uid) is int or isinstance(uid, str) and dnsowner.ACTOR.fullmatch(uid) is not None


def _target(user, uid) -> dict:
    """De quién es, en el hallazgo: la cuenta; o, si es un contenedor o nadie lo sabe, ninguna cuenta y su nombre."""
    return {"user": user, "uid": uid} if user is not None else {"user": None, "uid": None, "actor": uid}


def save_long(now: float | None = None) -> bool:
    from arx import config
    now = time.time() if now is None else now
    with _lock:
        rows, urows = [], []
        for (uid, domain), e in _long.items():
            n, b, r = _long_totals(e, now)
            if b >= LONG_SAVE_MIN_BITS and _owner_ok(uid):
                rows.append((b, [uid, domain, _b64(e),
                                 {str(h): [v[0], round(v[1], 1), round(v[2], 1)] for h, v in e["h"].items()},
                                 bool(e["quiet"]), e["sample"][:3], int(e.get("gen") or 0), int(e.get("nl") or 0)]))
        for uid, e in _uidlong.items():
            n, r, nd = _long_totals(e, now)
            if r >= LONG_SAVE_MIN_BITS and _owner_ok(uid):
                urows.append((r, [uid, _b64(e), {str(h): [v[0], round(v[1], 1), v[2]] for h, v in e["h"].items()},
                                  {d: round(x, 1) for d, x in e["top"].items()}, int(e.get("gen") or 0),
                                  int(e.get("nl") or 0)]))
    rows = [r for _b, r in sorted(rows, key=lambda x: -x[0])[:LONG_PAIRS_MAX]]
    urows = [r for _b, r in sorted(urows, key=lambda x: -x[0])[:UID_SAVE_MAX]]
    _state["long_saved"] = now
    return config.write_json(_long_path(), {"v": 2, "at": now, "pairs": rows, "uids": urows},
                             soft=True) is not False


def _hours(hours, now: float, third=float) -> dict:
    hour = int(now // 3600)
    out: dict = {}
    for k, v in hours.items() if isinstance(hours, dict) else ():
        try:
            hh, cnt, bits, extra = int(k), int(v[0]), float(v[1]), third(v[2])
        except (TypeError, ValueError, IndexError):
            continue
        if 0 <= hour - hh < LONG_HOURS and 0 < cnt < 10 ** 6 and 0 <= bits < 10 ** 9 and 0 <= extra < 10 ** 9:
            out[hh] = [cnt, bits, extra]
    return out


def _bloom_of(text, nbits: int):
    import base64
    try:
        bloom = base64.b64decode(str(text), validate=True)
    except (TypeError, ValueError):
        return None
    return bytearray(bloom) if len(bloom) == nbits // 8 else None


def load_long(now: float | None = None) -> int:
    from arx import config
    now = time.time() if now is None else now
    data = config.read_json(_long_path(), {}) or {}
    rows = data.get("pairs") if isinstance(data, dict) else None
    urows = data.get("uids") if isinstance(data, dict) else None
    n = 0
    gen = int(now // LONG_GEN_S)
    with _lock:
        for row in rows[:LONG_PAIRS_MAX] if isinstance(rows, list) else []:
            if not isinstance(row, list) or len(row) not in (6, 8):
                continue
            uid, domain, bloom, hours, quiet, sample = row[:6]
            nl = row[7] if len(row) == 8 and type(row[7]) is int and 0 <= row[7] < 10 ** 7 else 0
            bloom = _bloom_of(bloom, LONG_BLOOM_BITS)
            if not _owner_ok(uid) or not isinstance(domain, str) or len(domain) > 253 or bloom is None:
                continue
            h = {k: v for k, v in _hours(hours, now).items() if v[2] <= v[1]}
            if not h or (uid, domain) in _long:
                continue
            # lo cargado pasa a la generación anterior: se recuerda hasta la próxima renovación, nunca se cuenta dos veces
            e = _long[(uid, domain)] = {"old": bloom, "nl": nl, "h": h, "quiet": bool(quiet),
                                        "sample": [str(x)[:80] for x in sample[:3]] if isinstance(sample, list) else []}
            _bloom_new(e, LONG_BLOOM_BITS, gen)
            n += 1
        for row in urows[:UID_SAVE_MAX] if isinstance(urows, list) else []:
            if not isinstance(row, list) or len(row) != 6:
                continue
            uid, bloom, hours, top, _g, nl = row
            bloom = _bloom_of(bloom, UID_BLOOM_BITS)
            if not _owner_ok(uid) or bloom is None or uid in _uidlong or not isinstance(top, dict):
                continue
            h = _hours(hours, now, third=int)
            if not h:
                continue
            e = _uidlong[uid] = {"old": bloom, "nl": nl if type(nl) is int and 0 <= nl < 10 ** 7 else 0, "h": h,
                                 "top": {str(d)[:253]: float(x) for d, x in list(top.items())[:UID_TOP_MAX]
                                         if isinstance(x, (int, float)) and 0 <= x < 10 ** 9}}
            _bloom_new(e, UID_BLOOM_BITS, gen)
            n += 1
    return n


def answered(qid: int, name: str, rcode: int) -> None:
    """A esa consulta le contestaron: cuenta para la parte de nombres que no existen."""
    with _lock:
        _answered(qid, name, rcode)


def _answered(qid: int, name: str, rcode: int) -> None:
    q = _pending.pop((qid, name), None)
    p = _pairs.get((q[0], q[1])) if q else None
    if p is not None:
        p["answered"] += 1
        if rcode == 3:
            p["nx"] += 1


def note_response(packet: bytes, now: float | None = None) -> tuple | None:
    from arx.modules import tlswire
    r = response_of(packet)
    if not r:
        return None
    now = time.time() if now is None else now
    qid, name, rcode, ips = r
    with _lock:
        _state["responses"] += 1
        _answered(qid, name, rcode)
        if not was_asked(packet, now, _asked):   # nadie de este host lo preguntó: no se adopta
            _state["unasked"] = _state.get("unasked", 0) + 1
            return r
        dom = dnswatch.registrable(name)
        whole = dom if tlswire.desktop_uids() else name   # con un escritorio, solo el dominio
        for ip in ips[:8]:
            _resolved.pop(ip, None)
            _resolved[ip] = (dom, now)
            _name_at(ip, whole, now)
        while len(_resolved) > RESOLVED_MAX:
            _resolved.popitem(last=False)
    return r


def keep(ips, now: float | None = None) -> None:
    """Esas direcciones se siguen usando: su nombre no caduca mientras tanto. nginx o HAProxy resuelven su destino una vez,
    al arrancar, y hablan con él días: sin esto, al día siguiente la misma API era otra (su dirección en vez de su nombre)."""
    now = time.time() if now is None else now
    with _lock:
        for ip in ips:
            hit = _resolved.get(ip)
            if hit is not None and 0 <= now - hit[1] <= RESOLVED_TTL_S:
                _resolved.move_to_end(ip)
                _resolved[ip] = (hit[0], now)


def adopt(ip: str, now: float | None = None) -> None:
    """El nombre de una dirección que solo vio el vigía del DNS desde el arranque (dnsearly), a la memoria de este proceso:
    así dura mientras se use."""
    now = time.time() if now is None else now
    with _lock:
        if ip in _resolved:
            return
    dom = _early(lambda e: e.domain_of(ip, now), None)
    if dom:
        with _lock:
            _resolved.setdefault(ip, (dom, now))
            while len(_resolved) > RESOLVED_MAX:
                _resolved.popitem(last=False)


def _name_at(ip: str, name: str, now: float) -> None:
    """Los últimos nombres enteros con los que este host llegó a esa dirección, NAMES_PER_IP como mucho (0.1.3)."""
    held = _names.pop(ip, None) or {}
    held.pop(name, None)
    held[name] = now
    while len(held) > NAMES_PER_IP:
        _put_past(ip, old := next(iter(held)), held.pop(old))
    _names[ip] = held
    while len(_names) > NAMES_MAX:
        gone, those = _names.popitem(last=False)
        for old, at in those.items():
            _put_past(gone, old, at)


def _put_past(ip: str, name: str, at: float) -> None:
    key = hash((ip, name))
    _past.pop(key, None)
    _past[key] = at
    while len(_past) > PAST_MAX:
        _state["past_lost"] = max(_state["past_lost"], _past.popitem(last=False)[1])


def gave(ip: str, name: str, now: float | None = None) -> bool | None:
    """¿Se preguntó por ese nombre las últimas 24 h y se dio esa dirección, aunque ya no esté en `names_of`? None si no se puede saber:
    la lista de esa dirección está llena y de lo que salió de las listas también se ha perdido algo."""
    from arx.modules import dnswatch, selfnet
    now = time.time() if now is None else now
    ip = selfnet.canon(ip) or str(ip)
    with _lock:
        if any(0 <= now - _past.get(hash((ip, n)), float("-inf")) <= RESOLVED_TTL_S for n in (name, dnswatch.registrable(name))):
            return True
        return None if len(_names.get(ip) or ()) >= NAMES_PER_IP and now - _state["past_lost"] <= RESOLVED_TTL_S else False


def names_of(ip: str, now: float | None = None) -> list[str]:
    """Por qué nombres preguntó este host las últimas 24 h y le dieron esa dirección; el último, al final."""
    from arx.modules import selfnet
    now = time.time() if now is None else now
    ip = selfnet.canon(ip) or str(ip)
    with _lock:
        return [n for n, at in (_names.get(ip) or {}).items() if 0 <= now - at <= RESOLVED_TTL_S]


def domain_of(ip: str, now: float | None = None) -> str | None:
    """El dominio registrable del que salió esa IP en una respuesta DNS de las últimas 24 h (beacon aprende por él: una
    API cuyas IP rotan es el mismo destino)."""
    now = time.time() if now is None else now
    with _lock:
        hit = _resolved.get(ip)
    if hit and now - hit[1] <= RESOLVED_TTL_S:
        return hit[0]
    return _early(lambda e: e.domain_of(ip, now), None)   # lo que vio el vigía del DNS desde el arranque


def _early(fn, default):
    """Lo que dice el vigía del DNS desde el arranque (dnsearly, otro proceso): nunca tumba a quien pregunta."""
    try:
        from arx.modules import dnsearly
        return fn(dnsearly)
    except Exception:  # noqa: BLE001
        return default


# Lo que se vio del DNS sobrevive a un reinicio de Arx (revisión de flakes5, punto 1): las respuestas de las últimas 24 h
# y los tramos en que se miraba, en el estado (0600, de root), y se cargan al arrancar. Tras una actualización o un
# reinicio del servicio, una conexión abierta mientras el Arx de antes miraba se juzga con lo que él vio.
COVERAGE_KEEP_S = RESOLVED_TTL_S + 3600
PERSIST_EVERY_S = 10.0
PERSIST_WHOLE_S = 300.0   # sin nada nuevo, el fichero entero; entre medias, solo su fecha
_coverage: list[list[float]] = []   # [[desde, hasta], …] en que se miraban las respuestas (el último, el de ahora)
_persist: dict = {"at": 0.0, "loaded": False, "said": None, "whole": 0.0}   # y lo último que se escribió entero


def _store_path():
    from arx import config
    return config.state_dir() / "dns_seen.json"


def load(now: float | None = None) -> None:
    """Lo guardado por el Arx de antes (una vez): respuestas en plazo y tramos vigilados."""
    if _persist["loaded"]:
        return
    _persist["loaded"] = True
    from arx import config
    from arx.modules import selfnet
    now = time.time() if now is None else now
    beaten = config.beaten(_store_path())
    data = stretch(config.read_json(_store_path(), {}) or {}, beaten)
    res = data.get("resolved") if isinstance(data.get("resolved"), dict) else {}
    cov = data.get("coverage") if isinstance(data.get("coverage"), list) else []
    rows = []
    for ip, v in res.items():
        if not (isinstance(v, list) and len(v) == 2 and isinstance(v[1], (int, float)) and selfnet.canon(ip) == ip):
            continue
        if 0 <= now - float(v[1]) <= RESOLVED_TTL_S:
            rows.append((float(v[1]), ip, str(v[0])[:253]))
    with _lock:
        for when, ip, dom in sorted(rows)[-RESOLVED_MAX:]:
            if ip not in _resolved:
                _resolved[ip] = (dom, when)
        old = [[float(a), float(b)] for a, b in (x for x in cov if isinstance(x, list) and len(x) == 2)
               if isinstance(a, (int, float)) and isinstance(b, (int, float)) and a <= b <= now
               and now - b <= COVERAGE_KEEP_S]
        _coverage[:0] = sorted(old)[-64:]


def stretch(data: dict, beaten: float | None) -> dict:
    """Lo guardado, con el tramo de ahora hasta el último latido (config.beaten, tomado ANTES de leer el fichero: así
    nunca es de uno más nuevo que lo leído)."""
    cov = data.get("coverage") if isinstance(data, dict) else None
    last = cov[-1] if isinstance(cov, list) and cov else None
    if beaten is not None and isinstance(last, list) and len(last) == 2 and isinstance(last[1], (int, float)):
        last[1] = max(last[1], beaten)
    return data


def persist(now: float | None = None, force: bool = False) -> None:
    """Guarda (como mucho cada PERSIST_EVERY_S, o ya con `force`) lo visto y los tramos; un fallo no para nada. Si solo
    se alargó el tramo de ahora, basta con la fecha del fichero (config.beat); entero, cada PERSIST_WHOLE_S."""
    now = time.time() if now is None else now
    if not force and 0 <= now - _persist["at"] < PERSIST_EVERY_S:
        return
    _persist["at"] = now
    from arx import config
    with _lock:
        res = {ip: [dom, round(t, 3)] for ip, (dom, t) in _resolved.items() if now - t <= RESOLVED_TTL_S}
        cov = [[round(a, 3), round(b, 3)] for a, b in _coverage if now - b <= COVERAGE_KEEP_S]
    said = (res, cov[:-1], cov[-1][0] if cov else None)
    if not force and cov and said == _persist["said"] and 0 <= now - _persist["whole"] < PERSIST_WHOLE_S \
            and config.beat(_store_path(), cov[-1][1]):
        return
    _persist["said"] = None
    try:
        config.write_json(_store_path(), {"resolved": res, "coverage": cov}, soft=True)
        _persist.update(said=said, whole=now)
    except Exception:  # noqa: BLE001 - sin disco, sigue lo de memoria
        pass


def set_listening(on: bool, now: float | None = None) -> None:
    """Se empiezan (o se dejan) de mirar las respuestas DNS: abre (o cierra) un tramo vigilado."""
    now = time.time() if now is None else now
    if on:
        load(now)
    with _lock:
        if on and not _state["listening"]:
            _coverage.append([now, now])
        elif not on and _state["listening"] and _coverage:
            _coverage[-1][1] = max(_coverage[-1][1], now)
    _state["listening"] = bool(on)
    _state["since"] = now if on else None
    if not on:
        persist(now, force=True)


def heartbeat(now: float | None = None) -> None:
    """Se sigue mirando: el tramo de ahora llega hasta `now` (lo llama la escucha, cada vuelta)."""
    if not _state["listening"]:
        return
    now = time.time() if now is None else now
    with _lock:
        if _coverage:
            _coverage[-1][1] = max(_coverage[-1][1], now)
    persist(now)


def listening_since() -> float | None:
    return _state.get("since") if _state["listening"] else None


def coverage_break(ok_until: float | None, now: float | None = None) -> None:
    """El núcleo tiró mensajes del grupo: el tramo de ahora acaba donde se había leído todo (`ok_until`) y sigue otro
    desde `now`. Sin saber hasta dónde, el tramo de ahora no cuenta."""
    if not _state["listening"]:
        return
    now = time.time() if now is None else now
    with _lock:
        if _coverage:
            a, _b = _coverage[-1]
            if ok_until is None or ok_until < a:
                _coverage.pop()
            else:
                _coverage[-1][1] = min(_coverage[-1][1], ok_until)
        _coverage.append([now, now])


def covers(spans, start: float, end: float) -> bool:
    """¿Cubren los tramos (unidos donde se solapan) todo [start, end]?"""
    merged: list[list[float]] = []
    for a, b in sorted((float(a), float(b)) for a, b in spans if a <= b):
        if merged and a <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], b)
        else:
            merged.append([a, b])
    return any(a <= start and end <= b for a, b in merged)


def watched(start: float | None, end: float, now: float | None = None) -> bool:
    """¿Se miraban las respuestas DNS durante todo [start, end]? Los tramos de este proceso (el de ahora llega hasta
    `now` si se sigue mirando) y los del vigía del DNS desde el arranque (dnsearly), unidos. Con `start` None (no se
    sabe desde cuándo), no."""
    if start is None or start > end:
        return False
    now = time.time() if now is None else now
    with _lock:
        spans = [(a, (now if i == len(_coverage) - 1 and _state["listening"] else b))
                 for i, (a, b) in enumerate(_coverage)]
    spans += _early(lambda e: e.spans(now), [])
    return bool(spans) and covers(spans, start, end)


def resolved(ip: str, now: float | None = None) -> bool | None:
    """¿Salió esa IP de una respuesta DNS en 24 h? None si no se miran las respuestas (no se sabe). La IP en su forma
    única: un socket de doble pila (.NET, Java) habla con `::ffff:a.b.c.d`, y la respuesta DNS dio `a.b.c.d` (antes no
    casaban y un agente de CI resuelto de verdad salía como «una dirección que nadie resolvió»). 0.1.2: también lo
    que vio el vigía del DNS desde el arranque (dnsearly), que escucha aunque este proceso no lo haga."""
    now = time.time() if now is None else now
    if not _state["listening"] and not _early(lambda e: e.live(e.store(), now), False):
        return None
    from arx.modules import selfnet
    ip = selfnet.canon(ip) or str(ip)
    with _lock:
        hit = _resolved.get(ip)
    if hit and now - hit[1] <= RESOLVED_TTL_S:
        return True
    return _early(lambda e: e.resolved_at(ip, now), None) is not None   # lo que vio el vigía del DNS (dnsearly)


def judge(learning: bool, known=(), now: float | None = None) -> tuple[list[dict], list[str]]:
    """(hallazgos, «dueño|dominio» que se aprenden) de las ventanas cerradas o ya claras."""
    from arx.i18n import tr
    from arx.modules import dnsowner
    now = time.time() if now is None else now
    known = set(known or ())
    told = _state["told"]
    for k in [k for k, t in told.items() if now - t > TELL_EVERY_S]:
        told.pop(k, None)
    with _lock:
        pairs = [(k, dict(v, names=len(v["names"]), ex=None)) for k, v in _pairs.items()]
        for k in [k for k, v in _pairs.items() if now - v["start"] > 2 * WINDOW_S]:
            _pairs.pop(k, None)
    out, learn = [], []
    loud_domains = {d for (u, d), p in pairs if p["names"] >= UNIQUE_MIN and not p.get("quiet")
                    and (_user(u) or str(u)) not in RESOLVER_USERS | MAIL_USERS}
    for (uid, domain), p in pairs:
        uniq = p["names"]
        if uniq < UNIQUE_MIN:
            continue
        user, key, who = dnsowner.described(uid)
        # ronda 3 (S-N5): un resolutor o el correo ya no se saltan (con `mail()` a x@<datos>.evil.com, postfix resolvía el
        # MX y los datos salían sin registro). Se juzgan solo por la forma del dominio (nombres largos y aleatorios): sus
        # TXT (SPF) y NXDOMAIN (spam con dominios falsos) son lo normal. Lo de un cliente que el resolutor repite ya lo
        # dice la cuenta del cliente.
        quiet = bool(p.get("quiet")) or user in RESOLVER_USERS or user in MAIL_USERS
        if quiet and domain in loud_domains:
            continue
        item = f"{key}|{domain}"
        if dnsowner.accepted(uid, domain, known):
            continue
        mean_len = p["len"] / uniq
        mean_ent = p["ent"] / uniq
        encoded = mean_len >= LONG_NAME and mean_ent >= ENTROPY_MIN
        txt = p["txt"] / max(1, p["n"]) >= TXT_SHARE and not quiet
        nx = p["answered"] >= 10 and p["nx"] / p["answered"] >= NX_SHARE and not quiet
        # verificación final (nuevo 2): muchos nombres únicos de aspecto aleatorio, aunque sean cortos y por A (2000 de
        # ~46 caracteres en 5 min no se veían, ni de una cuenta ni del correo)
        rand = int(p.get("rand") or 0)
        volume = rand >= VOLUME_MIN
        if not (encoded or txt or nx or volume):
            continue
        loud = encoded or txt or rand >= VOLUME_HIGH
        if learning and not loud:   # ronda 3 (S-N3): un túnel codificado, por TXT o masivo nunca en silencio
            learn.append(item)
            continue
        if item in told:
            continue
        told[item] = now
        why = [x for x, on in ((tr("long, random-looking names (encoded data)"), encoded),
                               (tr("TXT/NULL queries (the return channel of a tunnel)"), txt),
                               (tr("most answers are NXDOMAIN"), nx),
                               (tr("{n} different random-looking names", n=rand), volume and not encoded)) if on]
        out.append({
            "sev": "high" if loud else "med", "kind": "dns_tunnel", "set": SET_KEY, "item": item,
            "detail": tr("{who} asked for {n} different names under {domain} in {m} min: {why}", who=who,
                         n=uniq, domain=domain, m=WINDOW_S // 60, why="; ".join(why)),
            "why": tr("data hidden in DNS names goes out through any firewall that lets DNS out: that is a DNS tunnel "
                      "(or a domain generator). Examples: {sample}. If it is yours: arx accept",
                      sample=", ".join(p["sample"])),
            "target": {**_target(user, uid), "domain": domain, "unique": uniq, "queries": p["n"],
                       "mean_len": round(mean_len, 1), "entropy": round(mean_ent, 2),
                       "txt_share": round(p["txt"] / max(1, p["n"]), 2),
                       "nx_share": round(p["nx"] / p["answered"], 2) if p["answered"] else None},
            "fp_key": f"dns_tunnel|{item}"})
    more, more_learn = _judge_long(learning, known, now, told)   # 0.1.2 · lim-red (L2-2)
    out += more
    learn += more_learn
    with _lock:   # D1: los pares que salieron de la ventana en los últimos WINDOW_S; desde EVICT_TELL, se avisa
        _state["evicted"] = [t for t in _state["evicted"] if now - t <= WINDOW_S]
        evicted = len(_state["evicted"])
    if evicted >= EVICT_TELL and "dns_pairs_evicted" not in told:
        told["dns_pairs_evicted"] = now
        out.append({
            "sev": "med", "kind": "dns_window_flushed",
            "detail": tr("{n} account and domain pairs were pushed out of the DNS tunnel window in {m} min (the window "
                         "holds {cap}): someone may be asking for many domains to make room", n=evicted,
                         m=int(WINDOW_S // 60), cap=PAIRS_MAX),
            "why": tr("the pairs that say least go first, so a tunnel keeps its count; so many at once is unusual"),
            "target": {"evicted": evicted}, "fp_key": "dns_window_flushed"})
    if now - _state.get("long_saved", 0.0) >= LONG_SAVE_EVERY_S and (_long or _uidlong):
        try:
            save_long(now)
        except Exception:  # noqa: BLE001 - guardar no impide juzgar
            pass
    return out, sorted(set(learn))


# ── DNS sobre HTTPS / TLS ────────────────────────────────────────────────────
def doh_resolver(ip: str) -> bool:
    """¿Es un resolutor público con DoH/DoT conocido? (por red: algunos contestan desde un /24)"""
    if not _doh_nets:
        _doh_nets.extend(ipaddress.ip_network(n) for n in DOH_NETS)
    try:
        a = ipaddress.ip_address(str(ip).removeprefix("::ffff:"))
    except ValueError:
        return False
    return any(a.version == n.version and a in n for n in _doh_nets)


def _doh_item(exe: str, pid, script_of=None) -> str:
    """Qué se aprende o se acepta: el programa; si es un intérprete, el programa y su script (aceptar python3 no puede
    valer para cualquier script)."""
    from arx.modules import ttp
    if not ttp.INTERPRETERS.match(os.path.basename(exe)):
        return exe
    if script_of is None:
        from arx.modules import provenance
        script_of = provenance._script
    try:
        script = script_of(int(pid)) if pid else None
    except (TypeError, ValueError, OSError):
        script = None
    return f"{exe}|{script or '-'}"


def doh(learning: bool, known=(), owners=None, package_of=None, recent=None, now: float | None = None,
        script_of=None) -> tuple[list[dict], list[str]]:
    """(hallazgos, lo que se aprende) de las conexiones a un resolutor público por 443/853 desde algo que no es un
    navegador ni un resolutor de un paquete. Solo se buscan los dueños (cuesta recorrer /proc) si `netnew` recuerda un
    contacto reciente con uno de esos resolutores. Revisión 0.1.2 (O11, S8): un ejecutable de paquete ya no basta (curl o
    python3 con un script esconden su DNS igual), lo visto mientras la base madura se aprende, y el aviso es diario."""
    from arx.i18n import tr
    now = time.time() if now is None else now
    if recent is None:
        from arx.modules import netnew
        with netnew._recent_lock:
            recent = {(d, p) for per in netnew._recent.values() for (d, p), t in per.items() if now - t <= 600}
    if not any(p in DOH_PORTS and doh_resolver(d) for d, p in recent):
        return [], []
    if owners is None:   # recorrer /proc cuesta: como mucho cada DOH_EVERY_S (un resolutor con DoT habla sin parar)
        if now - _state.get("doh_at", 0.0) < DOH_EVERY_S:
            return [], []
        _state["doh_at"] = now
        from arx.modules import recon
        owners = recon.connection_owners(all_netns=False)
    from arx.modules import exeid, provenance
    package_of = package_of or provenance.package_of
    known = set(known or ())
    told = _state.setdefault("told_doh", {})
    for k in [k for k, t in told.items() if now - t > DOH_TELL_EVERY_S]:
        told.pop(k, None)
    out, learn, seen = [], [], set()
    for c in owners:
        ip, port, exe = str(c.get("remote_ip") or "").removeprefix("::ffff:"), c.get("remote_port"), c.get("exe")
        if port not in DOH_PORTS or not exe or not doh_resolver(ip):
            continue
        if os.path.basename(exe) in DOH_CLIENTS and not exeid.another(c.get("pid"), exe):
            try:
                if package_of(exe) or exe.startswith("/snap/"):
                    continue
            except Exception:  # noqa: BLE001 - sin respuesta del gestor de paquetes no se acusa a nadie
                continue
        item = _doh_item(exe, c.get("pid"), script_of)
        if item in seen:
            continue
        seen.add(item)
        if item in known:
            continue
        if learning:
            learn.append(item)
            continue
        if item in told:
            continue
        told[item] = now
        out.append({
            "sev": "med", "kind": "dns_over_https", "set": "doh_clients", "item": item,
            "detail": tr("{exe} (pid {pid}) talks to the public DNS resolver {ip} over port {port}", exe=exe,
                         pid=c.get("pid"), ip=ip, port=port),
            "why": tr("a program that is not a browser or a packaged resolver and hides its DNS inside HTTPS or TLS is "
                      "how implants dodge DNS watching. If it is yours: arx accept"),
            "target": {"exe": exe, "pid": c.get("pid"), "ip": ip, "port": port, "item": item},
            "fp_key": f"dns_over_https|{item}"})
    return out, sorted(set(learn))


# ── las reglas ───────────────────────────────────────────────────────────────
def rules_text(present: str, group: int, cgroup_key: bool = True, quiet=()) -> str:
    """Lo que falta en la tabla (idempotente; `present` con handles). Las consultas se miran en su propia cadena, para que
    `dnsowner` pueda apartar antes las de un gestor de contenedores. Revisión 0.1.2 (S8, O11): UDP y TCP/53; las
    consultas con un límite POR CUENTA y sin las de los resolutores y el correo (`dns_quiet`, por uid: el stub en `lo`
    cuenta una vez, la del cliente); las respuestas, en la suya, con un límite por cgroup del socket que las recibe (5.13+).
    Unas y otras, si pasan de su límite, contadas en `dns_over` (la que ya no espera nadie no se cuenta: no tiene socket). Si las
    reglas de antes no son estas, se quitan por su handle y se ponen enteras."""
    from arx.modules.netcover import rule_handles
    rules = rule_handles(present, lambda t: any(f'"{x}"' in t for x in (PREFIX_Q, PREFIX_R, PREFIX_M)))
    q = [t for _c, _h, t in rules if PREFIX_Q in t]
    m = [t for _c, _h, t in rules if PREFIX_M in t]
    r = [t for _c, _h, t in rules if PREFIX_R in t]
    o = [(c, h, t) for c, h, t in rule_handles(present, lambda t: f'counter name "{OVER}"' in t) if c in (CHAIN, CHAIN_R)]
    rules += o
    jumps = rule_handles(present, lambda t: f"jump {CHAIN} " in t + " " or f"jump {CHAIN_R} " in t + " ")
    ok = (sorted((c, f"jump {CHAIN_R} " in t + " ") for c, _h, t in jumps) == [("input", True)] * 2 + [("output", False)] * 2
          and all("ct direction reply" in t for c, _h, t in jumps if c == "input")
          and len(q) == 1 and all(f"@{RL_SET} " in t and f"@{QUIET_SET}" in t for t in q)
          and len(m) == 1 and all(f"@{QUIET_SET}" in t and f"@{RLQ_SET} " in t for t in m)
          and sorted(c for c, _h, _t in o) == [CHAIN, CHAIN_R] and all(t.split(" # handle ")[0].endswith(" return") for t in q + m + r)
          and len(r) == 1 and all((f"@{RLR_SET} " in t) == bool(cgroup_key) for t in r))
    lines = [] if ok else [f"delete rule inet arx {c} handle {h}" for c, h, _t in rules + jumps]
    if f"set {QUIET_SET} " not in present:
        lines.append(f"add set inet arx {QUIET_SET} {{ type uid; }}")
        if quiet:
            lines.append(f"add element inet arx {QUIET_SET} {{ {', '.join(str(int(u)) for u in quiet)} }}")
    if f"set {RL_SET} " not in present:
        lines.append(f"add set inet arx {RL_SET} {{ type uid; flags dynamic, timeout; timeout 1m; size 4096; }}")
    if f"set {RLQ_SET} " not in present:
        lines.append(f"add set inet arx {RLQ_SET} {{ type uid; flags dynamic, timeout; timeout 1m; size 1024; }}")
    if cgroup_key and f"set {RLR_SET} " not in present:
        lines.append(f"add set inet arx {RLR_SET} {{ typeof socket cgroupv2 level 2; flags dynamic, timeout; "
                     f"timeout 1m; size 4096; }}")
    if f"counter {OVER} " not in present:
        lines.append(f"add counter inet arx {OVER}")
    if not ok:
        lim_q = f"meta skuid != @{QUIET_SET} update @{RL_SET} {{ meta skuid limit rate {RATE_EACH} }}"
        lim_r = (f"update @{RLR_SET} {{ socket cgroupv2 level 2 limit rate {RATE_EACH} }}" if cgroup_key
                 else f"limit rate {RATE}")
        lines += [f"add chain inet arx {CHAIN}",
                  f"add rule inet arx {CHAIN} {lim_q} log prefix \"{PREFIX_Q}\" group {group} return",
                  f"add rule inet arx {CHAIN} meta skuid @{QUIET_SET} update @{RLQ_SET} {{ meta skuid limit rate {RATE_QUIET} }} "
                  f"log prefix \"{PREFIX_M}\" group {group} return",
                  f"add rule inet arx {CHAIN} counter name {OVER}",
                  f"add chain inet arx {CHAIN_R}",
                  f"add rule inet arx {CHAIN_R} {lim_r} log prefix \"{PREFIX_R}\" group {group} return",
                  f"add rule inet arx {CHAIN_R} {'socket wildcard <= 1 ' if cgroup_key else ''}counter name {OVER}"]
        for match in ("udp dport 53", "tcp dport 53 tcp flags & psh == psh"):
            lines.append(f"add rule inet arx output {match} jump {CHAIN}")
        for match in ("udp sport 53", "tcp sport 53 tcp flags & psh == psh"):   # la respuesta a una consulta de aquí
            lines.append(f"add rule inet arx input ct state established ct direction reply {match} jump {CHAIN_R}")
    return "\n".join(lines) + ("\n" if lines else "")


def status() -> dict:
    from arx.modules import dnsowner
    return {"queries": _state["queries"], "responses": _state["responses"], "pairs": len(_pairs),
            "resolved": len(_resolved), "long": len(_long), "owners": dnsowner.status()}
