"""Arx · ctdump — los flujos que conntrack conoce, por `/proc/net/nf_conntrack` o por ctnetlink (0.1.2 · lim-red, L2-8).

Para decidir si un destino lo comparte alguien más que el actor (un corte de C2 que no debe tumbar a otro), Arx miraba
los sockets del espacio de red del host y la memoria de conexiones nuevas: no veía los flujos de los contenedores con
su propia red (pasan por FORWARD), ni nada de lo que la memoria olvidó. conntrack ve todo flujo que atraviesa el host.

`/proc/net/nf_conntrack` solo existe con CONFIG_NF_CONNTRACK_PROCFS; donde no, el mismo volcado por netlink
(NETLINK_NETFILTER, subsistema ctnetlink, IPCTNL_MSG_CT_GET con NLM_F_DUMP), solo con la biblioteca estándar. Ambos
exigen root. Acotado: como mucho MAX_FLOWS flujos por llamada.
"""
from __future__ import annotations

import ipaddress
import os
import re
import socket
import struct

PROC = "/proc/net/nf_conntrack"
MAX_FLOWS = 200000
NETLINK_NETFILTER = 12
NFNL_SUBSYS_CTNETLINK, IPCTNL_MSG_CT_GET = 1, 1
NLM_F_REQUEST, NLM_F_DUMP = 0x1, 0x300
NLMSG_ERROR, NLMSG_DONE = 2, 3
NLA_F_NESTED, NLA_TYPE_MASK = 0x8000, 0x3FFF
CTA_TUPLE_ORIG, CTA_TUPLE_REPLY, CTA_STATUS, CTA_PROTOINFO, CTA_MARK = 1, 2, 3, 4, 8
CTA_TUPLE_IP, CTA_TUPLE_PROTO = 1, 2
CTA_IP_V4_SRC, CTA_IP_V4_DST, CTA_IP_V6_SRC, CTA_IP_V6_DST = 1, 2, 3, 4
CTA_PROTO_NUM, CTA_PROTO_SRC_PORT, CTA_PROTO_DST_PORT = 1, 2, 3
CTA_PROTOINFO_TCP, CTA_PROTOINFO_TCP_STATE = 1, 1
IPS_SEEN_REPLY, IPS_ASSURED = 1 << 1, 1 << 2
TCP_STATES = ("NONE", "SYN_SENT", "SYN_RECV", "ESTABLISHED", "FIN_WAIT", "CLOSE_WAIT", "LAST_ACK", "TIME_WAIT",
              "CLOSE", "SYN_SENT2")
PROTOS = {6: "tcp", 17: "udp", 1: "icmp", 58: "icmpv6", 132: "sctp"}

_PROC_LINE = re.compile(r"^\S+\s+\d+\s+(\S+)\s+(\d+)\s+\d+\s+(.*)$")


def _ip(text: str | None) -> str | None:
    """La IPv6 como la escriben inet_ntop y el resto de Arx: /proc/net/nf_conntrack la da entera («2a01:04f8:0000:…»),
    y así no casaba con nada (revisión de detección, en la VM: smbwatch no veía ninguna conexión IPv6)."""
    if not text or ":" not in text:
        return text
    try:
        return socket.inet_ntop(socket.AF_INET6, socket.inet_pton(socket.AF_INET6, text))
    except (OSError, ValueError):
        return text


def parse_proc_line(line: str) -> dict | None:
    """Una línea de /proc/net/nf_conntrack: «ipv4 2 tcp 6 431999 ESTABLISHED src=… dst=… sport=… dport=… src=… …»."""
    m = _PROC_LINE.match(line.strip())
    if not m:
        return None
    proto, rest = m.group(1), m.group(3)
    state = None
    first = rest.split(None, 1)
    if first and "=" not in first[0] and not first[0].startswith("["):
        state = first[0]
    kv: list[tuple[str, str]] = re.findall(r"\b(src|dst|sport|dport|mark)=(\S+)", rest)
    orig, reply, mark = {}, {}, 0
    for k, v in kv:
        if k == "mark":
            mark = int(v) if v.isdigit() else 0
            continue
        target = orig if k not in orig else reply
        target[k] = v
    if "src" not in orig or "dst" not in orig:
        return None
    try:
        return {"proto": proto, "state": state, "src": _ip(orig["src"]), "dst": _ip(orig["dst"]),
                "sport": int(orig.get("sport") or 0), "dport": int(orig.get("dport") or 0),
                "rsrc": _ip(reply.get("src")), "rdst": _ip(reply.get("dst")), "rsport": int(reply.get("sport") or 0),
                "rdport": int(reply.get("dport") or 0), "assured": "[ASSURED]" in rest,
                "replied": "[UNREPLIED]" not in rest, "mark": mark}
    except ValueError:
        return None


def _attrs(data: bytes, off: int = 0, end: int | None = None):
    end = len(data) if end is None else end
    while off + 4 <= end:
        ln, typ = struct.unpack_from("=HH", data, off)
        if ln < 4 or off + ln > end:
            return
        yield typ & NLA_TYPE_MASK, data[off + 4:off + ln]
        off += (ln + 3) & ~3


def _tuple(blob: bytes) -> dict:
    out: dict = {}
    for typ, val in _attrs(blob):
        if typ == CTA_TUPLE_IP:
            for t2, v2 in _attrs(val):
                if t2 in (CTA_IP_V4_SRC, CTA_IP_V4_DST) and len(v2) == 4:
                    out["src" if t2 == CTA_IP_V4_SRC else "dst"] = socket.inet_ntop(socket.AF_INET, v2)
                elif t2 in (CTA_IP_V6_SRC, CTA_IP_V6_DST) and len(v2) == 16:
                    out["src" if t2 == CTA_IP_V6_SRC else "dst"] = socket.inet_ntop(socket.AF_INET6, v2)
        elif typ == CTA_TUPLE_PROTO:
            for t2, v2 in _attrs(val):
                if t2 == CTA_PROTO_NUM and v2:
                    out["proto"] = PROTOS.get(v2[0], str(v2[0]))
                elif t2 in (CTA_PROTO_SRC_PORT, CTA_PROTO_DST_PORT) and len(v2) >= 2:
                    out["sport" if t2 == CTA_PROTO_SRC_PORT else "dport"] = struct.unpack("!H", v2[:2])[0]
    return out


def _line_filter(ports, addrs):
    """Lo que tiene que llevar una línea de /proc para que valga la pena analizarla (0.1.3)."""
    words = [rf"port={int(p)} " for p in ports]
    for a in addrs:
        ip = ipaddress.ip_address(a)
        words += [rf"(?:src|dst)={re.escape(t)} " for t in {str(ip), ip.exploded}]
    return re.compile("|".join(words)).search


def _wire_filter(ports, addrs):
    """Lo mismo con los atributos de un mensaje de netlink, tal como van en sus bytes."""
    marks = [struct.pack("=HH", 6, kind) + struct.pack("!H", int(p)) for p in ports for kind in (CTA_PROTO_SRC_PORT, CTA_PROTO_DST_PORT)]
    for a in addrs:
        raw = ipaddress.ip_address(a).packed
        kinds = (CTA_IP_V4_SRC, CTA_IP_V4_DST) if len(raw) == 4 else (CTA_IP_V6_SRC, CTA_IP_V6_DST)
        marks += [struct.pack("=HH", 4 + len(raw), kind) + raw for kind in kinds]
    return re.compile(b"|".join(map(re.escape, marks))).search


def parse_netlink(data: bytes, wanted=None) -> tuple[list[dict], bool]:
    """(flujos, ¿terminó el volcado?) de un bloque de mensajes ctnetlink."""
    out, done, off = [], False, 0
    while off + 16 <= len(data):
        ln, typ, _flags, _seq, _pid = struct.unpack_from("=IHHII", data, off)
        if ln < 16 or off + ln > len(data):
            break
        body = data[off + 16:off + ln]
        off += (ln + 3) & ~3
        if typ == NLMSG_DONE:
            done = True
            break
        if typ == NLMSG_ERROR:
            done = True
            break
        if (typ >> 8) != NFNL_SUBSYS_CTNETLINK or len(body) < 4:
            continue
        if wanted is not None and not wanted(body):
            continue
        flow: dict = {"assured": False, "replied": False, "mark": 0, "state": None}
        for t, v in _attrs(body, 4):
            if t == CTA_TUPLE_ORIG:
                flow.update(_tuple(v))
            elif t == CTA_TUPLE_REPLY:
                r = _tuple(v)
                flow.update(rsrc=r.get("src"), rdst=r.get("dst"), rsport=r.get("sport", 0), rdport=r.get("dport", 0))
            elif t == CTA_STATUS and len(v) >= 4:
                status = struct.unpack("!I", v[:4])[0]
                flow["assured"], flow["replied"] = bool(status & IPS_ASSURED), bool(status & IPS_SEEN_REPLY)
            elif t == CTA_MARK and len(v) >= 4:
                flow["mark"] = struct.unpack("!I", v[:4])[0]
            elif t == CTA_PROTOINFO:
                for t2, v2 in _attrs(v):
                    if t2 == CTA_PROTOINFO_TCP:
                        for t3, v3 in _attrs(v2):
                            if t3 == CTA_PROTOINFO_TCP_STATE and v3:
                                flow["state"] = TCP_STATES[v3[0]] if v3[0] < len(TCP_STATES) else str(v3[0])
        if "src" in flow and "dst" in flow:
            flow.setdefault("sport", 0)
            flow.setdefault("dport", 0)
            out.append(flow)
    return out, done


def _dump_netlink(timeout: float = 5.0, limit: int = MAX_FLOWS, wanted=None) -> list[dict] | None:
    try:
        s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_NETFILTER)
    except (OSError, AttributeError):
        return None
    out: list[dict] = []
    try:
        s.settimeout(timeout)
        s.bind((0, 0))
        for fam in (socket.AF_INET, socket.AF_INET6):
            msg = struct.pack("=IHHII", 20, (NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_GET,
                              NLM_F_REQUEST | NLM_F_DUMP, fam, 0) + struct.pack("=BBH", fam, 0, 0)
            s.send(msg)
            while len(out) < limit:
                data = s.recv(1 << 16)
                if not data:
                    break
                flows, done = parse_netlink(data, wanted)
                out += flows
                if done:
                    break
    except OSError:
        return out or None
    finally:
        s.close()
    return out[:limit]


def flows(proc: str = PROC, limit: int = MAX_FLOWS, ports=(), addrs=()) -> list[dict]:
    """Todos los flujos de conntrack (acotado a `limit`). [] si no se puede leer (sin root, sin conntrack). Con `ports` o
    `addrs`, solo los que llevan alguno en cualquiera de sus dos sentidos (el resto no se analiza)."""
    some = bool(ports or addrs)
    wanted = _line_filter(ports, addrs) if some else None
    out: list[dict] = []
    limit = max(1, min(int(limit), MAX_FLOWS))
    try:
        with open(proc, encoding="ascii", errors="replace", newline="\n") as f:
            for line in f:
                if wanted is not None and not wanted(line):
                    continue
                fl = parse_proc_line(line)
                if fl:
                    out.append(fl)
                    if len(out) >= limit:
                        break
        return out
    except OSError:
        pass
    if not (hasattr(os, "geteuid") and os.geteuid() == 0):
        return []
    return (_dump_netlink(limit=limit, wanted=_wire_filter(ports, addrs) if some else None) or [])[:limit]
