"""Arx · ai.privacy: lo que no hace falta que el proveedor sepa (RGPD y prudencia)

Con `ai.anonymize` (desactivado por defecto: más contexto, mejor juicio), antes de enviar el expediente se cambian:
  · los nombres de cuenta del servidor (los de /etc/passwd, salvo root y las de sistema más conocidas, que no
    identifican a nadie) por «user-1», «user-2»…;
  · el nombre del servidor (corto y completo) por «host-1»;
  · las IP internas (RFC 1918, CGNAT, ULA, enlace local) por «ip-int-1»…;
  · las IP PROPIAS del servidor, también las públicas, por «ip-host-1»… (revisión 0.1.2, 02-H11: la IP pública del
    host salía tal cual y, con el nombre ya tapado, lo identificaba igual).
  · los orígenes desde los que entran las personas (0.1.3: los accesos aceptados de este servidor y los que selló la
    base) por «net-1»…, con su país si Arx ya lo sabe. En los avisos de los canales, por «‹dirección›» (for_channel).
Las demás IP públicas se quedan: son las del atacante y el modelo las necesita. El mapa vive solo en la memoria del proceso,
para devolver los nombres reales en el texto que contesta el modelo y en los argumentos de las herramientas que pide.
Para no enviar nada fuera, el modelo local (`local`, Ollama o LM Studio) sigue siendo la opción.
"""
from __future__ import annotations

import ipaddress
import re
import socket

from arx import memo
from arx.i18n import tr

_KEEP_USERS = {"root", "nobody", "daemon", "www-data", "nginx", "apache", "postgres", "mysql", "sshd", "systemd-network"}
# IPv4 (also inside ::ffff:a.b.c.d, or before the full stop of a sentence) and IPv6, compressed or not; what only looks
# like one (a time, 10:30:00) is left as it is by whoever reads the match
_IP_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?!\w|\.\d)"
                    r"|(?<![\w:.])[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}(?!\w|:|\.\d)", re.I)
_NAME_ORIGIN = re.compile(r"[A-Za-z0-9](?:[\w-]*\.)+[\w-]{2,}")   # an origin sshd wrote by its name (UseDNS)
ORIGINS_EVERY_S = 600
_origins = memo.Memo(ORIGINS_EVERY_S, retry=30.0, stale=True)
_recent = memo.Memo(5.0)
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
    """An origin of a login as it is compared: its address, or its name in lower case; None if it is the server's own
    console."""
    o = str(origin or "").strip().partition("%")[0]
    if o.lower().startswith("::ffff:") and "." in o:
        o = o[7:]
    try:
        a = ipaddress.ip_address(o)
        return None if a.is_loopback or a.is_unspecified else str(a)
    except ValueError:
        return o.lower() if _NAME_ORIGIN.fullmatch(o) else None


def _read_origins() -> set[str]:
    from arx.modules import baseline, users
    found = {i.get("origin") for items in users.merge_logins(users.journal_logins(), users.wtmp_logins()).values()
             for i in items}
    try:
        found |= {str(k).partition("@")[2]
                  for k in ((baseline.load() or {}).get("sets") or {}).get("login_users") or ()}
    except Exception:  # noqa: BLE001 - without a baseline, what the logs say
        pass
    return {n for o in found if (n := _norm(o))}


def _read_recent() -> set[str]:
    from arx.modules import sensors
    return {n for k in sensors.accepted_logins(since="-20min") if (n := _norm(str(k).partition("@")[2]))}


def login_origins() -> set[str]:
    """Where people log in to this server from: the accepted logins of its records and those sealed in the baseline
    (read once every ORIGINS_EVERY_S, and those of the last minutes on the spot)."""
    return _origins.get("all", _read_origins, set()) | _recent.get("last", _read_recent, set()) | set(_seen)


def note_login(item) -> None:
    """The guardian sees a login now (account@origin, from `who` or from sshd): its origin counts from this moment."""
    if (n := _norm(str(item or "").partition("@")[2])):
        _seen.pop(n, None)
        _seen[n] = True
        while len(_seen) > SEEN_MAX:
            _seen.pop(next(iter(_seen)))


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
        got = _parse_ip(m.group(0))
        if got is None or got[0] not in login_origins():
            return m.group(0)
        return tr("‹address›") + _country(got[0]) + got[1]
    text = _IP_RE.sub(hide, text)
    if _NAME_ORIGIN.search(text):
        for name in _login_names():
            text = re.sub(rf"(?i)(?<![\w.-]){re.escape(name)}(?![\w-])", tr("‹address›"), text)
    return text


def _login_names() -> list[str]:
    return sorted((o for o in login_origins() if not _ip_like(o)), key=len, reverse=True)


def _ip_like(o: str) -> bool:
    try:
        ipaddress.ip_address(o)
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
        if _NAME_ORIGIN.search(s):
            self.personal(_login_names())
        for o in self._names:
            s = re.sub(rf"(?i)(?<![\w.-]){re.escape(o)}(?![\w-])", lambda m, o=o: self._token(o, "net"), s)
        for h in self._hosts:
            s = re.sub(rf"(?<![\w-]){re.escape(h)}(?![\w-])", lambda m, h=h: self._token(h, "host"), s)
        for u in self._users:
            s = re.sub(rf"(?<![\w.-]){re.escape(u)}(?![\w-])", lambda m, u=u: self._token(u, "user"), s)
        return s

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
            if norm in self._own or _internal(norm) or ipaddress.ip_address(norm).is_loopback:
                continue
            got = (info(norm) if info else None) or {}
            cc = str(got.get("country") or "")
            self._personal[norm] = f" ({cc})" if re.fullmatch(r"[A-Z]{2}", cc) else ""

    def _ip(self, m) -> str:
        got = _parse_ip(m.group(0))
        if got is None:
            return m.group(0)
        norm, rest = got
        ip = m.group(0)[:len(m.group(0)) - len(rest)]
        if norm in self._personal:
            return self._token(norm, "net") + self._personal[norm] + rest
        if norm in self._own:
            return self._token(ip, "ip-host") + rest
        a = ipaddress.ip_address(norm)
        if a.is_loopback or a.is_unspecified:
            return m.group(0)
        if _internal(ip):
            return self._token(ip, "ip-int") + rest
        if norm in login_origins():   # a person logs in from there, whatever the text it is in
            self._personal[norm] = _country(norm)
            return self._token(norm, "net") + self._personal[norm] + rest
        return m.group(0)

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
