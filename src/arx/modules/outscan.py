"""Arx · outscan: la vista desde fuera (rc10, plan 4b)

Un rootkit puede hacer que el servidor mienta sobre sus puertos a todo lo que corre dentro, Arx incluido. No puede
mentirle a una conexión que llega de otra máquina. El host declara en su latido firmado los puertos TCP en los que
escucha (lo que ve en /proc, más lo que reenvía con DNAT a contenedores); el testigo llama a los 65.535 desde fuera
y avisa de cualquiera que conteste sin estar declarado.

Para no avisar en falso:
  · solo se escanea la dirección desde la que llega el latido cuando el host dice tenerla en una interfaz. Con un NAT
    de por medio los puertos son del router, no del servidor: solo se mira si quien lleva el testigo dice que esa
    dirección es suya (arx witness nat-ok), y no para avisar aquí, sino para que el host sepa cuáles acaban en él
    (natmap);
  · lo que sale se confirma: después de un latido nuevo, se vuelve a llamar a esos puertos, y solo cuenta si siguen
    abiertos y el host sigue sin declararlos;
  · el host no toma por escaneo las llamadas de su propio testigo (sensors.detect_port_scan).

UDP lo cubren los canales de dentro (rootcheck).
"""
from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
import time

from arx import runcmd
from arx.textio import textlines

PROC = "/proc"
DNAT_EVERY_S = 600
SCAN_TIMEOUT_S = 1.0
SCAN_CONCURRENCY = 400
MAX_DECLARED = 4096

_dnat_cache: dict = {"at": None, "ports": set()}


# ── en el host vigilado: lo que declara ──────────────────────────────────────
def _loopback(hexaddr: str) -> bool:
    try:
        if len(hexaddr) == 8:
            return socket.inet_ntop(socket.AF_INET, bytes.fromhex(hexaddr)[::-1]).startswith("127.")
        raw = bytes.fromhex(hexaddr)
        addr = socket.inet_ntop(socket.AF_INET6, b"".join(raw[i:i + 4][::-1] for i in range(0, 16, 4)))
        ip = ipaddress.ip_address(addr)
        return ip.is_loopback or (ip.ipv4_mapped is not None and ip.ipv4_mapped.is_loopback)
    except (ValueError, OSError):
        return False


def proc_listeners(proc: str = PROC) -> set[int] | None:
    """Los puertos TCP en escucha en una dirección que no es la del propio host (127.0.0.0/8, ::1). None sin /proc."""
    out: set[int] = set()
    got = False
    for name in ("tcp", "tcp6"):
        try:
            with open(f"{proc}/net/{name}", encoding="ascii", errors="replace", newline="\n") as f:
                lines = textlines(f.read(64 << 20))[1:]
        except OSError:
            continue
        got = True
        for line in lines:
            parts = line.split()
            if len(parts) < 4 or parts[3] != "0A" or ":" not in parts[1]:
                continue
            addr, _, port = parts[1].rpartition(":")
            if _loopback(addr):
                continue
            try:
                out.add(int(port, 16))
            except ValueError:
                continue
    return out if got else None


_DPORT = re.compile(r"\btcp dport (\{[^}]*\}|[0-9]+(?:-[0-9]+)?)")


def dnat_ports(ruleset: str) -> set[int]:
    """Los puertos TCP que una regla DNAT reenvía (Docker sin docker-proxy, kube-proxy, reenvíos a mano)."""
    out: set[int] = set()
    for line in textlines(ruleset):
        if "dnat" not in line:
            continue
        for m in _DPORT.finditer(line):
            for tok in m.group(1).strip("{} ").split(","):
                lo, _, hi = tok.strip().partition("-")
                try:
                    a, b = int(lo), int(hi or lo)
                except ValueError:
                    continue
                if 0 < a <= b <= 65535 and b - a < 4096:
                    out.update(range(a, b + 1))
    return out


def _dnat_now(now: float) -> set[int]:
    if _dnat_cache["at"] is not None and 0 <= now - _dnat_cache["at"] < DNAT_EVERY_S:
        return _dnat_cache["ports"]
    ports: set[int] = set()
    if runcmd.tool("nft"):
        from arx.modules import nftrules
        ports = dnat_ports(nftrules.host_listing() or "")
    _dnat_cache.update(at=now, ports=ports)
    return ports


def _v6_addrs(proc: str = PROC) -> set[str]:
    """Las IPv6 de las interfaces (fib_trie solo tiene las IPv4), sin las de enlace local ni loopback."""
    out: set[str] = set()
    try:
        with open(f"{proc}/net/if_inet6", encoding="ascii", errors="replace", newline="\n") as f:
            lines = textlines(f.read(1 << 20))
    except OSError:
        return out
    for line in lines:
        parts = line.split()
        if len(parts) < 6 or len(parts[0]) != 32:
            continue
        try:
            ip = ipaddress.IPv6Address(bytes.fromhex(parts[0]))
        except ValueError:
            continue
        if not (ip.is_loopback or ip.is_link_local or ip.is_multicast):
            out.add(str(ip))
    return out


def declared(proc: str = PROC, now: float | None = None) -> dict | None:
    """Lo que va en el latido: los puertos y las direcciones del host (el testigo solo escanea una de ellas)."""
    from arx.modules import recon
    ports = proc_listeners(proc)
    if ports is None:
        return None
    ports |= _dnat_now(time.monotonic() if now is None else now)
    addrs = {ip for ip in recon.local_ips() if not ipaddress.ip_address(ip).is_loopback} | _v6_addrs(proc)
    return {"tcp": sorted(ports)[:MAX_DECLARED], "addrs": sorted(addrs)[:64]}


# ── en el testigo: llamar desde fuera ────────────────────────────────────────
async def _probe(host: str, port: int, sem: asyncio.Semaphore, timeout: float, sources: dict | None = None) -> int | None:
    async with sem:
        try:
            _r, w = await asyncio.wait_for(asyncio.open_connection(host, port), timeout)
        except (OSError, asyncio.TimeoutError, ValueError):
            return None
        if sources is not None:
            sources[port] = (w.get_extra_info("sockname") or (None, 0))[1]
        w.close()
        try:
            await asyncio.wait_for(w.wait_closed(), 0.5)
        except (OSError, asyncio.TimeoutError):
            pass
        return port


def scan(host: str, ports, timeout: float = SCAN_TIMEOUT_S, concurrency: int = SCAN_CONCURRENCY, sources: dict | None = None) -> set[int]:
    """Los puertos TCP de `host` que aceptan una conexión (conectar y cerrar, sin enviar nada). En `sources`, desde qué puerto se llamó a
    cada uno."""
    async def run():
        sem = asyncio.Semaphore(concurrency)
        got = await asyncio.gather(*(_probe(host, p, sem, timeout, sources) for p in ports))
        return {p for p in got if p is not None}
    return asyncio.run(run())


def scannable(addr: str | None, decl: dict | None) -> bool:
    """Solo la dirección desde la que llega el latido, y solo si el host dice tenerla (sin NAT en medio), pública o
    privada (Tailscale, una red interna) pero nunca la propia del testigo."""
    if not addr or not isinstance(decl, dict):
        return False
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    if ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local:
        return False
    if ip.version == 6 and ip.ipv4_mapped is not None:
        addr = str(ip.ipv4_mapped)
    return addr in (decl.get("addrs") or [])


def routed(addr: str | None, decl: dict | None) -> bool:
    """¿Llega el latido desde una dirección pública que el host no tiene? Hay un NAT en medio."""
    if not addr or not isinstance(decl, dict) or scannable(addr, decl):
        return False
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    ip = getattr(ip, "ipv4_mapped", None) or ip
    return ip.is_global and not ip.is_multicast


def clean_declared(raw) -> dict | None:
    """Lo que trae un latido (ya verificado su firma), acotado: nunca se confía en su forma."""
    if not isinstance(raw, dict):
        return None
    tcp = raw.get("tcp")
    addrs = raw.get("addrs")
    if not isinstance(tcp, list) or not isinstance(addrs, list):
        return None
    ports = sorted({p for p in tcp[:MAX_DECLARED] if isinstance(p, int) and 0 < p <= 65535})
    good = []
    for a in addrs[:64]:
        try:
            good.append(str(ipaddress.ip_address(a)))
        except (ValueError, TypeError):
            continue
    return {"tcp": ports, "addrs": good}
