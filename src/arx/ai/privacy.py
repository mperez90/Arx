"""Arx · ai.privacy: lo que no hace falta que el proveedor sepa (RGPD y prudencia)

Con `ai.anonymize` (desactivado por defecto: más contexto, mejor juicio), antes de enviar el expediente se cambian:
  · los nombres de cuenta del servidor (los de /etc/passwd, salvo root y las de sistema más conocidas, que no
    identifican a nadie) por «user-1», «user-2»…;
  · el nombre del servidor (corto y completo) por «host-1»;
  · las IP internas (RFC 1918, CGNAT, ULA, enlace local) por «ip-int-1»…;
  · las IP PROPIAS del servidor, también las públicas, por «ip-host-1»… (revisión 0.1.2, 02-H11: la IP pública del
    host salía tal cual y, con el nombre ya tapado, lo identificaba igual).
Las demás IP públicas se quedan: son las del atacante y el modelo las necesita. El mapa vive solo en la memoria del proceso,
para devolver los nombres reales en el texto que contesta el modelo y en los argumentos de las herramientas que pide.
Para no enviar nada fuera, el modelo local (`local`, Ollama o LM Studio) sigue siendo la opción.
"""
from __future__ import annotations

import ipaddress
import re
import socket

_KEEP_USERS = {"root", "nobody", "daemon", "www-data", "nginx", "apache", "postgres", "mysql", "sshd", "systemd-network"}
_IP_RE = re.compile(r"(?<![\w.:])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])|(?<![\w:])(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{1,4}(?![\w:])",
                    re.I)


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
        for h in self._hosts:
            s = re.sub(rf"(?<![\w-]){re.escape(h)}(?![\w-])", lambda m, h=h: self._token(h, "host"), s)
        for u in self._users:
            s = re.sub(rf"(?<![\w.-]){re.escape(u)}(?![\w-])", lambda m, u=u: self._token(u, "user"), s)
        return s

    def personal(self, ips, info=None) -> None:
        """The public addresses a person logs in from are personal data, not an attacker's: they go to the model as
        net-N (and the country, if Arx already knows it), never in clear. `info(ip)` → {"country": …} or None."""
        for ip in ips or ():
            try:
                norm = str(ipaddress.ip_address(str(ip)))
            except ValueError:
                continue
            if norm in self._own or _internal(norm) or ipaddress.ip_address(norm).is_loopback:
                continue
            got = (info(norm) if info else None) or {}
            cc = str(got.get("country") or "")[:2]
            self._personal[norm] = f" ({cc})" if re.fullmatch(r"[A-Z]{2}", cc) else ""

    def _ip(self, m) -> str:
        ip = m.group(0)
        try:
            norm = str(ipaddress.ip_address(ip))
        except ValueError:
            return ip
        if norm in self._personal:
            return self._token(norm, "net") + self._personal[norm]
        if norm in self._own:
            return self._token(ip, "ip-host")
        return self._token(ip, "ip-int") if _internal(ip) else ip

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
