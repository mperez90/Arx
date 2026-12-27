"""`arx authorize-upgrade --check step`: el gancho de dpkg avisa al gate, antes de cada operación, de que ese dpkg va a
empezar, y espera a que lo haya mirado (corevouch.meet).

Corre muchas veces en una misma instalación, así que no carga nada del resto de Arx: solo el socket. El gate reconoce al
gestor por el proceso que pregunta, no por lo que se le manda; y la respuesta no decide nada, solo hay que esperarla. Por
eso basta con que al otro lado haya un proceso de root, sin preguntar a systemd cuál es el del gate."""
from __future__ import annotations

import os
import socket
import struct
import time

GATE_SOCK = "/run/arx/gate.sock"
ASKED_S = 8                     # lo que se hace esperar, como mucho, a un gestor que avisa antes de empezar
ORDER = ["authorize-upgrade", "--check", "step"]
TIMED_OUT = 124                 # como `timeout`: el gancho no vuelve a esperar en esta transacción


def _peer_uid(s: socket.socket) -> int:
    return struct.unpack("3i", s.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1]


def tell(path: str = GATE_SOCK, timeout: float = ASKED_S + 1) -> bool:
    """Se lo dice al gate y espera su línea. False si no hay quien conteste, o no a tiempo."""
    until = time.monotonic() + timeout
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect(path)
            if _peer_uid(s) != 0:
                return False
            s.sendall(b'{"op": "package_step"}\n')
            got = b""
            while not got.endswith(b"\n") and len(got) < 4096:
                s.settimeout(max(until - time.monotonic(), 0.001))
                chunk = s.recv(4096)
                if not chunk:
                    return False
                got += chunk
            return True
    except OSError:
        return False


def run() -> int:
    if os.geteuid() != 0:
        from arx.i18n import tr
        print(tr("This needs root:  sudo arx authorize-upgrade …"))
        return 1
    since = time.monotonic()
    tell()
    return TIMED_OUT if time.monotonic() - since >= ASKED_S else 0
