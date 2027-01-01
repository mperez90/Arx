"""Las reglas de descarte que el motor de contenedores pone por cada contenedor y retira con él.

Docker añade en «raw PREROUTING», por cada contenedor, una regla que solo deja llegar a su dirección por su puente, y otra
por cada puerto publicado en el propio equipo. Al parar el contenedor las quita con `iptables`, y el resumen del
cortafuegos contaba reglas de descarte de menos. Aquí se reconoce una regla así por su forma exacta y se comprueba que lo
que protegía ya no existe: ningún espacio de red tiene esa dirección, o nadie atiende ya ese puerto. Lo que no se pueda
comprobar cuenta como que sigue.

Las versiones de nft que no conocen las extensiones de iptables escriben «"xt": null» donde va el puerto. Entonces el puerto
se toma de `iptables-nft-save`, que lee las mismas tablas."""
from __future__ import annotations

import errno
import ipaddress
import os
import re
import subprocess

from arx import runcmd
from arx.modules import vitals

PROC = "/proc"
READ_MAX = 4 << 20       # una tabla mayor no se lee a medias: no se sabe
REFUSED_MAX = 64         # procesos cuyo espacio de red no se deja leer, antes de darlo por no sabido
_ENDED = (errno.ENOENT, errno.ESRCH, errno.ENXIO)
_TCP_LISTEN = b"0A"
SAVE_TIMEOUT_S = 10
_SAVERS = {"ip": "iptables-nft-save", "ip6": "ip6tables-nft-save"}
_PORT_DROP = re.compile(r"-A (\S+) -d ([0-9A-Fa-f:.]+)/(?:32|128) ! -i lo -p (tcp|udp) -m (?:tcp|udp) --dport (\d+) -j DROP")
_SENT_ON = re.compile(r" -j (?:DNAT|REDIRECT)(?: |$)")
_ONE_PORT = re.compile(r" -m (?:tcp|udp) --dport (\d+) ")


class _Unknown(Exception):
    """No se pudo comprobar."""


def _single(value) -> str | None:
    """La dirección, si es una sola y no una red ni un conjunto."""
    if not isinstance(value, str):
        return None
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def token(expr) -> tuple | None:
    """Qué protege una regla de `nft -j` con la forma de las de un contenedor: ("addr", dirección) o
    ("port", protocolo, puerto), con el puerto en None si nft no supo escribirlo. None con cualquier otra forma, también
    con una condición de más."""
    addr = iif = port = proto = l4 = None
    dropped = unread = False
    for e in expr or ():
        if not isinstance(e, dict) or len(e) != 1:
            return None
        if "counter" in e:
            continue
        if "drop" in e:
            dropped = True
            continue
        if "xt" in e and e["xt"] is None and not unread:
            unread = True
            continue
        m = e.get("match")
        left = m.get("left") if isinstance(m, dict) else None
        if not isinstance(left, dict):
            return None
        op, right = m.get("op"), m.get("right")
        pay = left.get("payload") if isinstance(left.get("payload"), dict) else {}
        meta = left.get("meta") if isinstance(left.get("meta"), dict) else {}
        what = (pay.get("protocol"), pay.get("field"))
        if what in (("ip", "daddr"), ("ip6", "daddr")) and op == "==" and addr is None:
            addr = _single(right)
            if addr is None:
                return None
        elif meta.get("key") == "iifname" and op == "!=" and iif is None and isinstance(right, str):
            iif = right
        elif what in (("tcp", "dport"), ("udp", "dport")) and op == "==" and port is None and type(right) is int:
            proto, port = what[0], right
        elif (what == ("ip", "protocol") or meta.get("key") == "l4proto") and op == "==" and isinstance(right, str):
            l4 = right
        else:
            return None
    if not dropped or not addr or not iif:
        return None
    loop = ipaddress.ip_address(addr).is_loopback
    if unread:
        return ("port", l4, None) if port is None and l4 in ("tcp", "udp") and loop and iif == "lo" else None
    if port is None and l4 is None and not loop and iif != "lo":
        return ("addr", addr)
    if port is not None and l4 in (None, proto) and loop and iif == "lo":
        return ("port", proto, port)
    return None


def _saved(family: str, table: str) -> list[str] | None:
    """Las reglas de una tabla como las escribe iptables; None si no se pudieron leer."""
    tool = _SAVERS.get(family)
    if tool is None:
        return None
    try:
        r = runcmd.run([tool, "-t", table], capture_output=True, text=True, timeout=SAVE_TIMEOUT_S, errors="replace",
                       env={"LC_ALL": "C", "LANG": "C"})
    except (OSError, subprocess.TimeoutExpired):
        return None
    return [x for x in (r.stdout or "").split("\n") if x.startswith("-A ")] if r.returncode == 0 else None


def name_ports(chains: dict, saved=None) -> None:
    """Pone en el resumen de cada cadena los puertos que nft no supo escribir. Solo si iptables cuenta las mismas reglas de
    puerto que nft; si no, se quedan sin saber y cuentan como que siguen."""
    for key, c in chains.items():
        boxes = c.get("boxes") or []
        ports = [t for t in boxes if t[0] == "port"]
        if all(t[2] is not None for t in ports):
            continue
        family, table, chain = key.split(" ", 2)
        found = [m for m in map(_PORT_DROP.fullmatch, (saved or _saved)(family, table) or ()) if m and m[1] == chain
                 and _single(m[2]) and ipaddress.ip_address(m[2]).is_loopback]
        if len(found) == len(ports):
            c["boxes"] = [t for t in boxes if t[0] != "port"] + [("port", m[3], int(m[4])) for m in found]


def _read(path: str) -> bytes:
    with open(path, "rb") as f:
        data = f.read(READ_MAX + 1)
    if len(data) > READ_MAX:
        raise _Unknown(path)
    return data


def _local_addresses(net: str) -> set[str]:
    """Las direcciones propias de un espacio de red, de su /proc/<pid>/net."""
    out, candidate = set(), None
    for line in _read(f"{net}/fib_trie").split(b"\n"):
        s = line.strip()
        if s.startswith((b"|--", b"+--")):
            candidate = s[3:].strip()
        elif b"32 host LOCAL" in s and candidate:
            out.add(candidate.decode("ascii", "replace"))
    try:
        v6 = _read(f"{net}/if_inet6")
    except FileNotFoundError:
        os.stat(f"{net}/fib_trie")     # sin IPv6; si es que el proceso acabó, esto también falla
        v6 = b""
    for line in v6.split(b"\n"):
        f = line.split()
        if f:
            try:
                out.add(str(ipaddress.IPv6Address(int(f[0], 16))))
            except ValueError as e:
                raise _Unknown(net) from e
    return out


def _addresses_in_use(proc: str) -> set[str]:
    """Las direcciones de todos los espacios de red con algún proceso, el del host incluido."""
    out, seen, refused, read = set(), set(), 0, 0
    for pid in os.listdir(proc):
        if not pid.isdigit():
            continue
        try:
            ns = os.readlink(f"{proc}/{pid}/ns/net")
        except OSError as e:
            if e.errno in _ENDED:
                continue
            ns, refused = None, refused + 1      # sus tablas se leen igual; solo no se sabe si ya se leyeron
            if refused > REFUSED_MAX:
                raise _Unknown("ns/net") from e
        if ns is not None and ns in seen:
            continue
        try:
            out |= _local_addresses(f"{proc}/{pid}/net")
        except OSError as e:
            if e.errno in _ENDED:
                continue                         # acabó: si queda otro proceso en ese espacio, se lee por él
            raise
        read += 1
        if ns is not None:
            seen.add(ns)
    if not read:
        raise _Unknown(proc)
    return out


def _attended(proc: str, proto: str) -> set[int]:
    """Los puertos que alguien atiende en el espacio de red del host."""
    out = set()
    for name in (proto, proto + "6"):
        try:
            data = _read(f"{proc}/1/net/{name}")
        except FileNotFoundError:
            if name == proto:
                raise
            continue
        for line in data.split(b"\n")[1:]:
            f = line.split()
            if len(f) > 3 and (proto == "udp" or f[3] == _TCP_LISTEN):
                out.add(int(f[1].rpartition(b":")[2], 16))
    return out


def _redirected(listing: dict, port: int) -> bool:
    """¿Queda alguna redirección de ese puerto? Una cuyo puerto no se entiende cuenta como que sí."""
    unread = set()
    for obj in (listing or {}).get("nftables") or ():
        r = obj.get("rule") if isinstance(obj, dict) else None
        expr = [e for e in (r.get("expr") or () if isinstance(r, dict) else ()) if isinstance(e, dict)]
        if isinstance(r, dict) and r.get("table") == "nat" and any("xt" in e and e["xt"] is None for e in expr):
            unread.add(str(r.get("family")))
            continue
        if not any("dnat" in e or "redirect" in e or (isinstance(e.get("xt"), dict) and
                   str(e["xt"].get("name", "")).upper() in ("DNAT", "REDIRECT")) for e in expr):
            continue
        ports = [e["match"].get("right") for e in expr if isinstance(e.get("match"), dict)
                 and isinstance(e["match"].get("left"), dict) and isinstance(e["match"]["left"].get("payload"), dict)
                 and e["match"]["left"]["payload"].get("field") == "dport" and e["match"].get("op") == "=="]
        if len(ports) != 1 or type(ports[0]) is not int or ports[0] == port:
            return True
    for family in sorted(unread):
        lines = _saved(family, "nat")
        if lines is None:
            return True
        for line in lines:
            if _SENT_ON.search(line):
                m = _ONE_PORT.search(line)
                if m is None or int(m[1]) == port:
                    return True
    return False


def gone(tokens, listing: dict, proc: str = PROC) -> set:
    """De esas reglas, las que protegían algo que ya no existe."""
    out: set = set()
    try:
        if any(t[0] == "addr" for t in tokens):
            used = _addresses_in_use(proc)
            out |= {t for t in tokens if t[0] == "addr" and t[1] not in used}
        for proto in sorted({t[1] for t in tokens if t[0] == "port"}):
            busy = _attended(proc, proto)
            out |= {t for t in tokens if t[0] == "port" and t[1] == proto and t[2] is not None
                    and t[2] not in busy
                    and not _redirected(listing, t[2])}
    except _Unknown:
        pass
    except (OSError, ValueError) as e:
        vitals.swallowed("boxrules.gone", e)
    return out


def without(before: dict, after: dict, listing: dict, proc: str = PROC) -> dict:
    """El resumen anterior sin las reglas de contenedores que ya no existen, para volver a comparar."""
    missing = {}
    for key, b in before.items():
        left = list((after.get(key) or {}).get("boxes") or ())
        lost = []
        for t in b.get("boxes") or ():
            if t in left:
                left.remove(t)
            else:
                lost.append(t)
        if lost:
            missing[key] = lost
    ended = gone({t for lost in missing.values() for t in lost}, listing, proc) if missing else set()
    if not ended:
        return before
    out = dict(before)
    for key, lost in missing.items():
        n = sum(t in ended for t in lost)
        out[key] = {**before[key], "rules": before[key]["rules"] - n, "drops": before[key]["drops"] - n}
    return out
