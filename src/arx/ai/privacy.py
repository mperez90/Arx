"""Arx · ai.privacy: lo que no hace falta que el proveedor sepa (RGPD y prudencia)

Con `ai.anonymize` (desactivado por defecto: más contexto, mejor juicio), antes de enviar el expediente se cambian:
  · los nombres de cuenta del servidor (los de /etc/passwd, salvo root y las de sistema más conocidas, que no
    identifican a nadie) por «user-1», «user-2»…;
  · el nombre del servidor (corto y completo) por «host-1»;
  · las IP internas (RFC 1918, CGNAT, ULA, enlace local) por «ip-int-1»…
Las IP públicas se quedan: son las del atacante y el modelo las necesita. El mapa vive solo en la memoria del proceso,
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
        if enabled:
            self._users = sorted(self._accounts(), key=len, reverse=True)
            host = socket.gethostname()
            self._hosts = sorted({h for h in (host, host.split(".")[0], socket.getfqdn()) if h and len(h) > 2},
                                 key=len, reverse=True)

    @staticmethod
    def _accounts() -> set[str]:
        out = set()
        try:
            with open("/etc/passwd", encoding="utf-8", errors="replace") as f:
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
        s = _IP_RE.sub(lambda m: self._token(m.group(0), "ip-int") if _internal(m.group(0)) else m.group(0), s)
        for h in self._hosts:
            s = re.sub(rf"(?<![\w-]){re.escape(h)}(?![\w-])", lambda m, h=h: self._token(h, "host"), s)
        for u in self._users:
            s = re.sub(rf"(?<![\w.-]){re.escape(u)}(?![\w-])", lambda m, u=u: self._token(u, "user"), s)
        return s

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
