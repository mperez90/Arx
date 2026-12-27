"""Arx · webports — en qué puertos se sirve la web en esta máquina.

Los de siempre y, además, los TCP en que escuchan de verdad los servidores web conocidos: un nginx en el 8081 o un Caddy en
el 9443 también son la web. Cuenta el programa que corre (de sistema, de root y no escribible por otros:
`weblog._server_binary`), no el nombre que se ponga un proceso. Lo usan webrce (qué conexiones de una dirección son con la
web) y webworkers (quién la atiende).
"""
from __future__ import annotations

import re

USUAL = frozenset({80, 443, 8080, 8443})
# donde suele atender una aplicación: solo dice que quien escucha ahí puede servir webs, no que lo que llegue sea la web
APPS = frozenset({8000, 8008, 8888, 3000, 5000, 9000})
# lo que un proxy (haproxy, envoy, el `stream` de nginx) reparte y no es la web
_OTHER = frozenset({21, 22, 23, 25, 53, 110, 143, 389, 465, 587, 636, 853, 993, 995, 1433, 1521, 1883, 3306, 5432, 5672, 6379,
                    8883, 9042, 9092, 11211, 27017})
_PIDS = re.compile(r"pid=(\d+)")


def listeners(ports=None) -> list[tuple[int, frozenset[int]]]:
    """(puerto, procesos que lo atienden) de cada socket TCP en escucha."""
    from arx.modules import recon
    out = []
    for p in recon.collect_ports() if ports is None else ports:
        port = str(p.get("local") or "").rsplit(":", 1)[-1]
        if str(p.get("proto") or "").startswith("tcp") and port.isdigit():
            out.append((int(port), frozenset(int(x) for x in _PIDS.findall(str(p.get("process") or "")))))
    return out


def served(its=None, proc: str = "/proc", exe_stat=None) -> frozenset[int]:
    """Los puertos en que escucha ahora un servidor web conocido."""
    from arx.modules import weblog
    known: dict[int, bool] = {}

    def server(pid: int) -> bool:
        if pid not in known:
            known[pid] = weblog._server_binary(pid, proc, exe_stat)
        return known[pid]
    return frozenset(port for port, pids in (listeners() if its is None else its)
                     if port not in _OTHER and any(server(pid) for pid in sorted(pids)))


def ports(its=None) -> frozenset[int]:
    """Los puertos de la web: los de siempre y los que atiende un servidor web conocido. Sin poder mirar, los de siempre."""
    from arx.modules import vitals
    try:
        return USUAL | served(its)
    except Exception as _err:  # noqa: BLE001 - quedan los de siempre
        vitals.swallowed("webports", _err)
        return USUAL
