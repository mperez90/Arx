"""Arx · ai.privacy: lo que no hace falta que el proveedor sepa (RGPD y prudencia)

Con `ai.anonymize` (desactivado por defecto: más contexto, mejor juicio), antes de enviar el expediente se cambian:
  · los nombres de cuenta del servidor (los de /etc/passwd, salvo root y las de sistema más conocidas, que no
    identifican a nadie) por «user-1», «user-2»…;
  · el nombre del servidor (corto y completo) por «host-1»;
  · las IP internas (RFC 1918, CGNAT, ULA, enlace local) por «ip-int-1»…;
  · las IP PROPIAS del servidor, también las públicas, por «ip-host-1»… (revisión 0.1.2, 02-H11: la IP pública del
    host salía tal cual y, con el nombre ya tapado, lo identificaba igual).
  · los orígenes desde los que entran las personas (0.1.3: por SSH, el correo, una base de datos, la web o cualquier
    otro servicio; los que selló la base y los de los avisos de acceso), también escritos como red, por «net-1»…, con
    su país si Arx ya lo sabe. En los avisos de los canales, por «‹dirección›» (for_channel). Lo decide person_origin,
    y nadie más. Mientras no se sepa desde dónde se entra (el registro no contesta, o aún se está leyendo), se tapa
    toda IP pública.
Las demás IP públicas se quedan: son las del atacante y el modelo las necesita. El mapa vive solo en la memoria del proceso,
para devolver los nombres reales en el texto que contesta el modelo y en los argumentos de las herramientas que pide.
Para no enviar nada fuera, el modelo local (`local`, Ollama o LM Studio) sigue siendo la opción.
"""
from __future__ import annotations

import ipaddress
import re
import socket
import threading

from arx import kinds, memo
from arx.i18n import tr

_KEEP_USERS = {"root", "nobody", "daemon", "www-data", "nginx", "apache", "postgres", "mysql", "sshd", "systemd-network"}
# IPv4 (also inside ::ffff:a.b.c.d, or before the full stop of a sentence) and IPv6, compressed or not; what only looks
# like one (a time, 10:30:00) is left as it is by whoever reads the match
_IP_RE = re.compile(r"((?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?!\w|\.\d)"
                    r"|(?<![\w:.])[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}(?!\w|:|\.\d))(/\d{1,3}(?![\w/]|\.\d))?", re.I)
_HOST_RE = re.compile(r"(?<![\w.@-])[\w-]{1,63}(?:\.[\w-]{1,63}){2,12}(?![\w-])")   # un nombre con algo delante de su dominio
_OF_EVERYBODY = frozenset(("api", "www", "s3", "storage", "raw", "objects", "codeload", "hooks", "content", "graph", "login", "accounts"))
_NAME_ORIGIN = re.compile(r"[A-Za-z0-9](?:[\w-]*\.)+[\w-]{2,}")   # an origin sshd wrote by its name (UseDNS)
ORIGINS_EVERY_S = 600
_origins = memo.Memo(ORIGINS_EVERY_S, retry=30.0)   # not `stale`: what is not known now is unknown, and is hidden
_recent = memo.Memo(5.0)
_warming: threading.Thread | None = None   # reading them for the first time (warm)
NET_MIN = {4: 16, 6: 32}   # a wider network than this in a text (0.0.0.0/0, a provider's) says nothing about a person
SEEN_MAX = 4096
_seen: dict[str, bool] = {}   # what this process saw log in


def _parse_ip(text: str) -> tuple[str, str] | None:
    """(the address in its usual form, what came after it) of a match of _IP_RE, or None if it is not an address."""
    for t in (text, text.rstrip(":")):
        try:
            return str(ipaddress.ip_address(t)), text[len(t):]
        except ValueError:
            continue
    return None


def _norm(origin) -> str | None:
    """An origin of a login as it is compared: its address, its network (a.b.c.0/24) or its name in lower case; None if
    it is the server's own console."""
    o = str(origin or "").strip()
    addr, slash, bits = o.partition("/")
    addr = addr.partition("%")[0]
    if addr.lower().startswith("::ffff:") and "." in addr:
        addr = addr[7:]
    try:
        a = ipaddress.ip_address(addr)
        if a.is_loopback or a.is_unspecified:
            return None
        if not slash:
            return str(a)
        net = ipaddress.ip_network(f"{a}/{bits}", strict=False)
        return str(a) if net.prefixlen == net.max_prefixlen else str(net)
    except ValueError:
        return addr.lower() if not slash and _NAME_ORIGIN.fullmatch(addr) else None


def _normed(origins) -> set[str]:
    return {n for o in origins if (n := _norm(o))}


def _of_item(item) -> str:
    """The origin of an access (ana@203.0.113.7, imap|ana@example.com@203.0.113.0/24): what follows the last «@»."""
    return str(item or "").rpartition("@")[2] if "@" in str(item or "") else ""


def _read_origins() -> set[str]:
    from arx.modules import baseline, response, sensors, users
    journal = users.journal_logins()
    if journal is None and sensors.journald():
        raise OSError("the journal did not answer")   # unknown, not «nobody logs in»: asked again shortly
    found = {i.get("origin") for items in users.merge_logins(journal, users.wtmp_logins()).values() for i in items}
    try:
        sets = (baseline.load() or {}).get("sets") or {}
        found |= {_of_item(k) for name in ("login_users", "service_logins") for k in sets.get(name) or ()}
    except Exception:  # noqa: BLE001 - without a baseline, what the logs say
        pass
    for e in (response.load_findings() or {}).values():
        found |= set(_finding_origins(e))
    return _normed(found)


def _read_recent() -> set[str]:
    from arx import config
    from arx.modules import authsvc, sensors
    found = {_of_item(k) for k in sensors.accepted_logins(since="-20min", strict=True)}
    # the networks each account of the mail, the databases, the web… has logged in from (authsvc)
    learned = config.read_json(authsvc._origins_path(), {}) or {}
    for k, v in learned.items():
        if isinstance(v, dict) and (k == "@smb_ok" or not k.startswith("@")):
            found |= set(v)
    return _normed(found)


def login_origins() -> set[str] | None:
    """Where people log in to this server from, by any service: what its records, the baseline, authsvc and the findings
    of an access say (read once every ORIGINS_EVERY_S, and those of the last minutes on the spot). None if it cannot be
    known now."""
    if _warming is not None and _warming.is_alive():
        return None   # nobody waits for the first reading
    known, recent = _origins.get("all", _read_origins), _recent.get("last", _read_recent)
    return None if known is None or recent is None else known | recent | set(_seen)


def warm(cfg: dict | None) -> None:
    """The origins, read in the background when the guardian starts: its first notice does not wait for the journal."""
    global _warming
    if not anonymizes(cfg) or (_warming is not None and _warming.is_alive()):
        return

    def read():
        _origins.get("all", _read_origins)
        _recent.get("last", _read_recent)
    _warming = threading.Thread(target=read, name="arx-origins", daemon=True)
    _warming.start()


def _finding_origins(f) -> list:
    """The origins a finding of an access carries (kinds, tag «login»); of any other kind, none."""
    if not isinstance(f, dict) or (f.get("finding_kind") or f.get("kind")) not in kinds.tagged("login"):
        return []
    target = f.get("target") if isinstance(f.get("target"), dict) else {}
    return [_of_item(f.get("item")), *(target.get(k) for k in ("origin", "ip", "net"))]


def note_finding(f) -> None:
    """The guardian sees an access, by whatever service: where it came from counts from this moment. Every finding goes
    through here (response.handle), so that a new detector cannot forget it: its kind only has to carry the tag."""
    for o in _finding_origins(f):
        _note(o)


def note_login(item) -> None:
    """The same with only the access (account@origin, from `who` or from sshd)."""
    _note(_of_item(item))


def _note(origin) -> None:
    if (n := _norm(origin)):
        _seen.pop(n, None)
        _seen[n] = True
        while len(_seen) > SEEN_MAX:
            _seen.pop(next(iter(_seen)))


def person_origin(what: str, own=()) -> bool:
    """Does a person log in to this server from this address, or network (as _norm writes them)? The only place that
    decides it, for the model and for the channels. If it cannot be known now, every public one counts. `own`: the
    addresses of the server, which are nobody's origin unless a login came from that very one."""
    origins = login_origins()
    if origins is not None and what in origins:
        return True
    net = ipaddress.ip_network(what, strict=False)
    if any(ipaddress.ip_address(o) in net for o in own):
        return False
    wide = net.prefixlen < NET_MIN[net.version]
    if origins is None:
        return not wide and not net.is_multicast and not _internal(str(net.network_address))
    for o in origins:
        if ("/" in o or "/" in what) and _ip_like(o):
            other = ipaddress.ip_network(o)
            if other.version == net.version and other.overlaps(net) and (other.supernet_of(net) or not wide):
                return True
    return False


def anonymizes(cfg: dict | None) -> bool:
    return bool(((cfg or {}).get("ai") or {}).get("anonymize"))


def _country(ip: str) -> str:
    """« (ES)» if the reputation cache already knows the country of that address."""
    try:
        from arx.modules import intel
        cc = str((intel.cached(ip) or {}).get("country") or "")
    except Exception:  # noqa: BLE001 - without the cache, without the country
        return ""
    return f" ({cc})" if re.fullmatch(r"[A-Z]{2}", cc) else ""


def for_channel(text, cfg: dict | None = None) -> str:
    """What leaves for a channel (Telegram, the webhook, the web console): with `ai.anonymize`, where a person logs in
    from is not in it (its country, if known); the address itself stays on the server (arx findings)."""
    text = str(text if text is not None else "")
    if cfg is None:
        from arx import config
        cfg = config.load_config()
    if not text or not anonymizes(cfg):
        return text

    def hide(m):
        got = _place(m)
        if got is None or not person_origin(got[0], own):
            return m.group(0)
        return tr("‹address›") + _country(got[0]) + got[1]
    own = _own_ips() if _IP_RE.search(text) else set()
    text = _IP_RE.sub(hide, text)
    if _NAME_ORIGIN.search(text):
        for name in _login_names():
            text = re.sub(rf"(?i)(?<![\w.-]){re.escape(name)}(?![\w-])", tr("‹address›"), text)
    return text


def _place(m) -> tuple[str, str] | None:
    """(the address or the network, as _norm writes it; what came after it) of a match of _IP_RE; None if it is neither,
    or it is the loopback."""
    got = _parse_ip(m.group(1))
    if got is None:
        return None
    bits = m.group(2) or ""
    if bits and not got[1] and (net := _norm(got[0] + bits)):
        return net, ""
    norm = _norm(got[0])
    return (norm, got[1] + bits) if norm else None


def _login_names() -> list[str]:
    return sorted((o for o in login_origins() or () if not _ip_like(o)), key=len, reverse=True)


def _ip_like(o: str) -> bool:
    """An address or a network, not a name."""
    try:
        ipaddress.ip_network(o, strict=False)
        return True
    except ValueError:
        return False


def _own_ips() -> set[str]:
    """Las direcciones de este servidor (IPv4 de la tabla de rutas locales e IPv6 de las interfaces), sin loopback."""
    out: set[str] = set()
    try:
        from arx.modules import recon
        out |= set(recon.local_ips())
    except Exception:  # noqa: BLE001 - sin ellas, se tapan las internas como siempre
        pass
    try:
        with open("/proc/net/if_inet6", encoding="ascii", newline="\n") as f:
            for line in f:
                raw = line.split()[0] if line.split() else ""
                if len(raw) == 32:
                    out.add(str(ipaddress.ip_address(int(raw, 16))))
    except (OSError, ValueError):
        pass
    keep = set()
    for ip in out:
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if not a.is_loopback and not a.is_unspecified:
            keep.add(str(a))
    return keep


def _internal(ip: str) -> bool:
    from arx.modules import sensors
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not a.is_loopback and sensors._private(str(a))


class Anonymizer:
    def __init__(self, enabled: bool):
        self.enabled = enabled
        self.fwd: dict[str, str] = {}
        self.back: dict[str, str] = {}
        self._users: list[str] = []
        self._hosts: list[str] = []
        self._own: set[str] = set()
        self._personal: dict[str, str] = {}   # 0.1.3 (F5): a person's own origins, as net-N (with country if known)
        self._names: list[str] = []           # and those written by name
        if enabled:
            self._own = _own_ips()
            self._users = sorted(self._accounts(), key=len, reverse=True)
            host = socket.gethostname()
            from arx.modules import netguard   # revisión L4 ronda 3: getfqdn, con plazo
            self._hosts = sorted({h for h in (host, host.split(".")[0], netguard.fqdn()) if h and len(h) > 2},
                                 key=len, reverse=True)

    @staticmethod
    def _accounts() -> set[str]:
        out = set()
        try:
            with open("/etc/passwd", encoding="utf-8", errors="replace", newline="\n") as f:
                for line in f:
                    name = line.split(":", 1)[0]
                    if name and name not in _KEEP_USERS and len(name) > 2:
                        out.add(name)
        except OSError:
            pass
        return out

    def _token(self, value: str, prefix: str) -> str:
        if value not in self.fwd:
            n = sum(1 for t in self.back if t.startswith(prefix + "-")) + 1
            tok = f"{prefix}-{n}"
            self.fwd[value], self.back[tok] = tok, value
        return self.fwd[value]

    def text(self, s: str) -> str:
        if not self.enabled or not s:
            return s
        s = _IP_RE.sub(self._ip, s)
        s = _HOST_RE.sub(self._customer, s)
        if _NAME_ORIGIN.search(s):
            self.personal(_login_names())
        for o in self._names:
            s = re.sub(rf"(?i)(?<![\w.-]){re.escape(o)}(?![\w-])", lambda m, o=o: self._token(o, "net"), s)
        for h in self._hosts:
            s = re.sub(rf"(?<![\w-]){re.escape(h)}(?![\w-])", lambda m, h=h: self._token(h, "host"), s)
        for u in self._users:
            s = re.sub(rf"(?<![\w.-]){re.escape(u)}(?![\w-])", lambda m, u=u: self._token(u, "user"), s)
        return s

    def _customer(self, m) -> str:
        """In a domain many customers share, what goes before it is the name of this one's bucket or account (0.1.3)."""
        from arx.modules import tlswire
        zone = tlswire.zone_of(m.group().lower())
        if zone is None:
            return m.group()
        own, rest = m.group()[:-len(zone) - 1], m.group()[-len(zone):]
        return m.group() if own.lower() in _OF_EVERYBODY else f"{self._token(own, 'name')}.{rest}"

    def personal(self, ips, info=None) -> None:
        """The public addresses a person logs in from are personal data, not an attacker's: they go to the model as
        net-N (and the country, if Arx already knows it), never in clear. `info(ip)` → {"country": …} or None."""
        for ip in ips or ():
            norm = _norm(ip)
            if norm is None:
                continue
            if not _ip_like(norm):
                if norm not in self._names and norm not in {h.lower() for h in self._hosts}:
                    self._names = sorted([*self._names, norm], key=len, reverse=True)
                continue
            if norm in self._own or _internal(norm.partition("/")[0]):
                continue
            got = (info(norm) if info else None) or {}
            cc = str(got.get("country") or "")
            self._personal[norm] = f" ({cc})" if re.fullmatch(r"[A-Z]{2}", cc) else ""

    def _ip(self, m) -> str:
        got = _parse_ip(m.group(1))
        if got is None:
            return m.group(0)
        norm, rest = got
        ip = m.group(1)[:len(m.group(1)) - len(rest)]
        bits = m.group(2) or ""
        net = _norm(norm + bits) if bits and not rest else None
        if net and "/" in net and norm not in self._own and not _internal(ip):   # written as a network
            if net in self._personal or self._covers(net) or person_origin(net, self._own):
                self._personal.setdefault(net, _country(net))
                return self._token(net, "net") + self._personal[net]
            return m.group(0)
        rest += bits
        if norm in self._personal:
            return self._token(norm, "net") + self._personal[norm] + rest
        if norm in self._own:
            return self._token(ip, "ip-host") + rest
        a = ipaddress.ip_address(norm)
        if a.is_loopback or a.is_unspecified:
            return m.group(0)
        if _internal(ip):
            return self._token(ip, "ip-int") + rest
        if person_origin(norm, self._own):   # whatever the text it is in
            self._personal[norm] = _country(norm)
            return self._token(norm, "net") + self._personal[norm] + rest
        return m.group(0)

    def _covers(self, net: str) -> bool:
        """Is one of the addresses already taken as a person's inside that network?"""
        n = ipaddress.ip_network(net)
        return n.prefixlen >= NET_MIN[n.version] and any(
            ipaddress.ip_address(p) in n for p in self._personal if "/" not in p)

    def restore(self, s):
        """Lo que contesta el modelo (texto, o un JSON de argumentos), con los nombres reales."""
        if not self.enabled or not self.back:
            return s
        if isinstance(s, dict):
            return {k: self.restore(v) for k, v in s.items()}
        if isinstance(s, list):   # las listas de un JSON (evidencias, propuestas) también llevan nombres
            return [self.restore(v) for v in s]
        if not isinstance(s, str):
            return s
        for tok in sorted(self.back, key=len, reverse=True):
            s = re.sub(rf"(?<![\w-]){re.escape(tok)}(?![\w-])", lambda m, t=tok: self.back[t], s)
        return s
