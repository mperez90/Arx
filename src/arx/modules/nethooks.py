"""Arx · nethooks — lo que actúa sobre la red antes que el cortafuegos (0.1.2).

Un programa XDP o tc ve cada paquete antes que nftables: puede dejarlo pasar, copiarlo o mandarlo a otro sitio sin que las reglas
del servidor, ni las de Arx, lo cuenten. Una tabla de flujos (`flow add`) se salta la cadena forward para lo ya establecido, y una
regla `notrack` deja sin estado lo que las demás reglas miran por su estado. Se apunta en la base lo que hay al empezar, y lo
nuevo avisa.

  · los programas, por netlink y bpf(2), cada 5 minutos (el ritmo medio de rootcheck): XDP, tc, TCX, netkit y los de netfilter;
  · las reglas, del listado que ya hace `tamper` cuando cambia el cortafuegos del servidor: aquí no se lista nada.

Se nombra cada uno por qué es, en qué interfaz (las virtuales, por su familia: veth*, cali*…) y el nombre del programa, sin su id
ni su huella: Cilium compila uno por contenedor. Si Arx ya avisó de ese programa por lo que hace dentro (`rootcheck.check_bpf`),
no se repite."""
from __future__ import annotations

import hashlib
import os
import re
import socket
import struct

from arx.i18n import tr
from arx.modules import vitals
from arx.redact import printable

SET = "net_hooks"
SEP = " + "
SHOWN = 4
_AF_NETLINK = getattr(socket, "AF_NETLINK", 16)
NETLINK_ROUTE = 0
RTM_NEWLINK, RTM_GETLINK, RTM_NEWQDISC, RTM_GETQDISC, RTM_NEWTFILTER, RTM_GETTFILTER = 16, 18, 36, 38, 44, 46
IFLA_IFNAME, IFLA_EXT_MASK, IFLA_XDP, SKIP_STATS = 3, 29, 43, 1 << 3
IFLA_XDP_IDS = (4, 5, 6, 7)              # el programa, o los de driver, genérico y tarjeta si hay varios
TCA_KIND, TCA_OPTIONS = 1, 2
TCA_BPF_NAME, TCA_BPF_ID, TCA_ACT_BPF_NAME, TCA_ACT_BPF_ID = 7, 11, 6, 9
INGRESS, EGRESS = 0xFFFFFFF2, 0xFFFFFFF3  # los dos sitios de clsact
OLD_INGRESS = 0xFFFF0000                 # el del qdisc `ingress`
PLAIN_QDISCS = frozenset(("noqueue", "noop", "mq", "mqprio", "fq", "fq_codel", "codel", "cake", "sfq", "pfifo", "pfifo_fast", "pfifo_head_drop",
                          "bfifo", "tbf", "etf", "pie", "fq_pie", "netem"))
BPF_LINK_GET_FD_BY_ID, BPF_LINK_GET_NEXT_ID = 30, 31
LINK_XDP, LINK_NETFILTER, LINK_TCX, LINK_NETKIT = 6, 10, 11, 13
TCX_EGRESS = 47
NF_HOOKS = ("prerouting", "input", "forward", "output", "postrouting")
MAX_LINKS = 4096
# interfaces que nacen y mueren: cuentan por su familia
_FAMILY = re.compile(r"^(veth|lxc|cali|cilium|docker|podman|br-|virbr|vnet|vxlan|geneve|tap|tun|flannel|cni|weave|kube|eni|gke|azv|ifb|wg|ovs)")
# los programas de una red de contenedores, por cómo se llaman, y quién los pone
ORCHESTRATORS = {"cil_": ("cilium-agent",), "cali": ("calico-node",)}

_now: dict = {"programs": None, "rules": None}     # {lo que hay: gravedad} de cada origen, o None si aún no se miró
_ids: dict = {}                                    # {lo que hay: ids de sus programas}
_late: set = set()                                 # lo que solo tiene programas aún sin juzgar: el gate no había apuntado los suyos
_by: dict = {}                                     # {lo que hay: quién lo cargó, y si es de un paquete}


# ── netlink ──────────────────────────────────────────────────────────────────
def _dump(kind: int, body: bytes, family: int = NETLINK_ROUTE, one: bool = False) -> list[tuple[int, bytes]]:
    """[(tipo, mensaje)] de un volcado de rtnetlink (o de otra familia), o de un solo objeto. OSError si el núcleo no quiere."""
    with socket.socket(_AF_NETLINK, socket.SOCK_RAW, family) as s:
        s.settimeout(3.0)
        s.send(struct.pack("=IHHII", 16 + len(body), kind, 0x1 if one else 0x301, 1, 0) + body)
        out: list[tuple[int, bytes]] = []
        while True:
            data, off = s.recv(1 << 18), 0
            while off + 16 <= len(data):
                size, typ = struct.unpack_from("=IH", data, off)
                if size < 16 or typ == 3:                      # NLMSG_DONE
                    return out
                if typ == 2:
                    raise OSError(-struct.unpack_from("=i", data, off + 16)[0], "rtnetlink")
                out.append((typ, data[off + 16:off + size]))
                off += (size + 3) & ~3
            if one or not data:
                return out


def _attrs(data: bytes) -> dict[int, bytes]:
    from arx.modules import nftnl
    return dict(nftnl._attrs(data))


def _u32(v: bytes | None) -> int:
    return struct.unpack_from("=I", v)[0] if v and len(v) >= 4 else 0


def _text(v: bytes | None) -> str:
    return (v or b"").split(b"\0", 1)[0].decode("utf-8", "replace")


def interfaces() -> dict[int, tuple[str, set[int]]]:
    """{índice: (nombre, ids de sus programas XDP)}."""
    out = {}
    for typ, body in _dump(RTM_GETLINK, struct.pack("=BxHiII", 0, 0, 0, 0, 0) + struct.pack("=HHI", 8, IFLA_EXT_MASK, SKIP_STATS)):
        if typ == RTM_NEWLINK and len(body) >= 16:
            at = _attrs(body[16:])
            xdp = _attrs(at.get(IFLA_XDP, b""))
            out[struct.unpack_from("=i", body, 4)[0]] = (_text(at.get(IFLA_IFNAME)), {n for k in IFLA_XDP_IDS if (n := _u32(xdp.get(k)))})
    return out


def _actions(data: bytes, depth: int = 0):
    """(qué, sus opciones) de las acciones de un filtro que copian el paquete a otra interfaz o le pasan un programa."""
    at = _attrs(data)
    kind = _text(at.get(TCA_KIND))
    if kind in ("mirred", "bpf") and TCA_OPTIONS in at:
        yield kind, _attrs(at[TCA_OPTIONS])
    elif depth < 4:
        for v in at.values():
            if len(v) >= 8:
                yield from _actions(v, depth + 1)


def filters(names: dict[int, str]) -> list[tuple[str, int, int, str]]:
    """[(qué, índice de la interfaz, id del programa, nombre o destino)] de los filtros de tc que ejecutan un programa o copian."""
    places = []
    for typ, body in _dump(RTM_GETQDISC, struct.pack("=BxxxiIII", 0, 0, 0, 0, 0)):
        if typ != RTM_NEWQDISC or len(body) < 20:
            continue
        index, handle = struct.unpack_from("=iI", body, 4)
        kind = _text(_attrs(body[20:]).get(TCA_KIND))
        if kind == "clsact":
            places += [(index, INGRESS, "tc-ingress"), (index, EGRESS, "tc-egress")]
        elif kind == "ingress":
            places.append((index, OLD_INGRESS, "tc-ingress"))
        elif kind and kind not in PLAIN_QDISCS and handle:
            places.append((index, handle, "tc-egress"))
    out = []
    for index, parent, what in places:
        for typ, body in _dump(RTM_GETTFILTER, struct.pack("=BxxxiIII", 0, index, 0, parent, 0)):
            if typ != RTM_NEWTFILTER or len(body) < 20:
                continue
            at = _attrs(body[20:])
            options = at.get(TCA_OPTIONS, b"")
            if _text(at.get(TCA_KIND)) == "bpf":
                own = _attrs(options)
                if TCA_BPF_ID in own or TCA_BPF_NAME in own:
                    out.append((what, index, _u32(own.get(TCA_BPF_ID)), _text(own.get(TCA_BPF_NAME))))
            for kind, opts in _actions(options):
                if kind == "bpf":
                    out.append((what, index, _u32(opts.get(TCA_ACT_BPF_ID)), _text(opts.get(TCA_ACT_BPF_NAME))))
                elif len(opts.get(2, b"")) >= 28 and not (to := names.get(_u32(opts[2][24:]), "?")).startswith("ifb"):   # ifb: limitar el ancho
                    out.append((what + "-copy", index, 0, "→ " + _family(to)))
    return out


# ── bpf(2) ───────────────────────────────────────────────────────────────────
def link_infos() -> list[bytes]:
    """La ficha (struct bpf_link_info) de cada enlace que hay: la misma pasada sirve a la red y a tracehooks."""
    import ctypes

    from arx.modules import rootcheck
    out, cur = [], 0
    for _ in range(MAX_LINKS):
        a = bytearray(16)
        struct.pack_into("<I", a, 0, cur)
        try:
            rootcheck._bpf(BPF_LINK_GET_NEXT_ID, a)
        except OSError:                              # no hay más, o este núcleo no los tiene
            return out
        cur = struct.unpack_from("<I", a, 4)[0]
        a = bytearray(16)
        struct.pack_into("<I", a, 0, cur)
        try:
            fd = rootcheck._bpf(BPF_LINK_GET_FD_BY_ID, a)
        except OSError:                              # se fue entre medias, o es de Arx
            continue
        try:
            info = bytearray(256)
            a = bytearray(16)
            struct.pack_into("<IIQ", a, 0, fd, len(info), ctypes.addressof((ctypes.c_char * len(info)).from_buffer(info)))
            rootcheck._bpf(rootcheck.BPF_OBJ_GET_INFO_BY_FD, a)
        except OSError:
            continue
        finally:
            os.close(fd)
        out.append(bytes(info))
    return out


def links(infos=None) -> list[tuple[str, int, int]]:
    """[(qué, índice de la interfaz, id del programa)] de los programas enganchados a la red con un bpf_link."""
    out = []
    for info in link_infos() if infos is None else infos:
        kind, _id, prog, _pad, one, two = struct.unpack_from("<6I", info, 0)
        if kind == LINK_XDP:
            out.append(("xdp", one, prog))
        elif kind == LINK_TCX:
            out.append(("tc-egress" if two == TCX_EGRESS else "tc-ingress", one, prog))
        elif kind == LINK_NETKIT:
            out.append(("netkit", one, prog))
        elif kind == LINK_NETFILTER:
            out.append(("netfilter-" + (NF_HOOKS[two] if two < len(NF_HOOKS) else str(two)), 0, prog))
    return out


# ── lo que hay ───────────────────────────────────────────────────────────────
def _family(name: str) -> str:
    m = _FAMILY.match(name)
    return f"{m.group(1)}*" if m else name


def scan(told=(), infos=None) -> None:
    """Los programas enganchados a la red ahora. `told`: los ids de los que ya avisó `check_bpf`; `infos`: los enlaces, si ya se pidieron."""
    from arx.modules import rootcheck, selfprotect
    try:
        here = interfaces()
        names = {i: n for i, (n, _x) in here.items()}
        found = [("xdp", i, prog, "") for i, (_n, progs) in here.items() for prog in progs] + filters(names)
    except OSError as err:                           # sin netlink: lo de la vez anterior sigue valiendo
        vitals.swallowed("nethooks.scan", err)
        return
    found += [(what, i, prog, "") for what, i, prog in (links() if infos is None else links(infos))]
    mine = selfprotect.arx_bpf_ids()
    ours, late = rootcheck.of_arx({prog for _w, _i, prog, _n in found if prog and prog not in told} - mine)
    mine |= ours
    known, now, ids = rootcheck._state["bpf_seen"], {}, {}
    for what, index, prog, name in found:
        if prog and (prog in mine or prog in told):
            continue
        info = (known.get(prog) or rootcheck.bpf_prog_info(prog) or {}) if prog else {}
        item = printable(" ".join(x for x in (what, _family(names.get(index, "?")) if index else "", info.get("name") or name or "?") if x))
        now[item] = "med" if what.endswith("-copy") else "high"
        ids.setdefault(item, set()).add(prog)
    _now["programs"] = now
    _late.clear()
    _late.update(i for i, progs in ids.items() if progs <= late)
    _ids.clear()
    _by.clear()
    _ids.update(ids)


def _flowtable_wanted(conf: str = "/etc/firewalld/firewalld.conf") -> bool:
    """¿Pidió alguien a firewalld su tabla de flujos?"""
    from arx.textio import textlines, textread
    try:
        values = [ln.partition("=")[2].strip() for ln in textlines(textread(conf, errors="replace")) if ln.startswith("NftablesFlowtable=")]
    except OSError:
        return False
    return bool(values) and values[-1].lower() not in ("", "off", "no")


def note_rules(listing: dict | None) -> None:
    """Las reglas del cortafuegos del servidor que se saltan a las demás, de un listado de nft en JSON (sin la tabla de Arx)."""
    now: dict[str, str] = {}
    for obj in (listing or {}).get("nftables") or ():
        r = obj.get("rule") if isinstance(obj, dict) else None
        if not isinstance(r, dict) or r.get("family") == "inet" and r.get("table") == "arx":
            continue
        for e in r.get("expr") or ():
            does = next((k for k in ("notrack", "flow", "fwd", "dup") if k in e), None) if isinstance(e, dict) else None
            if does is None or does == "flow" and (e["flow"] or {}).get("op") != "add":
                continue
            if does == "flow" and (r.get("family"), r.get("table")) == ("inet", "firewalld") and _flowtable_wanted():
                continue
            now[printable(f"{does} {r.get('family')} {r.get('table')} {r.get('chain')}")] = "med"
    _now["rules"] = now


def _of_its_network(item: str, known) -> bool:
    """¿Es de la red de contenedores que ya estaba, y lo tiene abierto quien la lleva?"""
    from arx.modules import rootcheck
    return bool(_carriers(item, known, rootcheck.bpf_held))


def its_agents(known) -> set[str]:
    """De quién son los procesos que llevan la red de contenedores que ya estaba."""
    from arx.modules import rawsock, rootcheck
    those, held = [i for i in _now.get("programs") or () if i in (known or ())], None
    pids: set[int] = set()
    for item in those:
        if any(item.rsplit(" ", 1)[-1].startswith(m) for m in ORCHESTRATORS):
            held = rootcheck.bpf_held() if held is None else held
            pids.update(_carriers(item, known, lambda: held))
    return {of["who"] for p in pids if (of := rawsock._owner(p)) and not rawsock._by_hand(of["who"])}


def _carriers(item: str, known, held) -> list[int]:
    """Los procesos que tienen abierto ese programa, si todos son de quien lleva esa red; si no, ninguno."""
    from arx.modules import rootcheck
    name = item.rsplit(" ", 1)[-1]
    mark = next((m for m in ORCHESTRATORS if name.startswith(m)), None)
    if mark is None or not any(str(k).rsplit(" ", 1)[-1].startswith(mark) for k in known):
        return []
    its = held()
    pids = [p for prog in _ids.get(item, ()) for p in its.get(prog, ())]
    return pids if all(rootcheck._read(f"{rootcheck.PROC}/{p}/comm", 64).strip() in ORCHESTRATORS[mark] for p in pids) else []


def _finding(sev: str, items: list[str]) -> dict:
    said = "; ".join(items[:SHOWN]) + (tr(" and {n} more", n=len(items) - SHOWN) if len(items) > SHOWN else "")
    return {"sev": sev, "kind": "firewall_weakened", "target": {"hooks": items[:32]},
            "fp_key": "firewall_weakened|hooks|" + hashlib.sha256("\n".join(items).encode()).hexdigest()[:12],
            "detail": tr("something handles the network before the firewall does: {items}", items=said)}


def findings(sets: dict, learning: bool = False) -> list[dict]:
    """Lo nuevo. Cada origen se apunta en la base la primera vez que se mira (`sets`: los conjuntos de la base)."""
    from arx.modules import baseline, rawsock
    out = []
    for source, now in _now.items():
        known = sets.get(f"{SET}_{source}")
        if now is None:
            continue
        fresh = {i: s for i, s in now.items() if i not in (known or ())}
        if source == "programs" and _late & fresh.keys():
            if known is None:                        # lo que ya estaba se apunta de una vez, sabiendo cuáles son de Arx
                continue
            fresh = {i: s for i, s in fresh.items() if i not in _late}
        if known is None or learning:
            (baseline.adopt_items if known is None else baseline.update_items)(f"{SET}_{source}", fresh)
            if fresh:
                out.append({**_finding("info", sorted(fresh)), "why": tr("it was already there: Arx takes it as normal")})
            continue
        ours = [i for i in fresh if source == "programs" and _of_its_network(i, known)]
        owners = {}
        for i in fresh if source == "programs" else ():
            if i not in ours:
                owners[i] = _by[i] if i in _by else _by.setdefault(i, rawsock.loaded_by(_ids.get(i, set()) - {0}))
        ours += [i for i, (_who, sure) in owners.items() if sure]
        baseline.update_items(f"{SET}_{source}", ours)
        if new := {i: s for i, s in fresh.items() if i not in ours}:
            items = sorted(new)
            who = ", ".join(dict.fromkeys(o for i in items if (o := owners.get(i, ("", False))[0])))
            told = _finding("high" if "high" in new.values() else "med", items)
            if who:
                told = {**told, "detail": told["detail"] + tr(" (loaded by {who})", who=who), "target": {**told["target"], "by": who}}
            out.append({**told, "set": f"{SET}_{source}", "item": SEP.join(items),
                        "why": tr("what it lets through, copies or sends elsewhere is neither cut nor counted by the firewall rules, Arx's "
                                  "included. A container network, a load balancer or a flood filter does it by design: if it is yours, "
                                  "arx accept")})
    return out
