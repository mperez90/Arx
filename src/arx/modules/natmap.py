"""Arx · natmap: a qué puertos de este servidor llega lo de fuera cuando hay un NAT en medio (0.1.3)

Detrás de un NAT (un router, la dirección pública que pone una nube) el servidor no ve qué puertos públicos acaban en él: los reenvía otro.
El testigo sí puede llamar desde fuera, y su dirección se conoce por el latido. Mientras él mire (arx witness nat-ok, en el testigo), una
regla apunta de cada llamada SUYA el puerto del que sale y el puerto de aquí al que llega; el testigo contesta en el latido de siempre qué
puertos le han abierto y desde qué puerto llamó a cada uno. Las dos mitades juntas dicen qué puerto público acaba en cuál de dentro.

La primera mirada entera es lo de siempre; después se avisa de uno nuevo. Una mirada que empezó antes de estar la regla no se juzga, ni
un puerto que podría ser cualquiera de dos: la siguiente lo dirá. No se manda nada nuevo ni se guarda la dirección de nadie."""
from __future__ import annotations

import ipaddress
import struct
import threading
import time

from arx.i18n import tr
from arx.redact import printable

SEEN, CHAIN = "natseen", "natmap"
KEEP_S = 20 * 60              # lo que dura lo apuntado: una mirada tarda tres minutos, y se sabe de ella en el latido siguiente
PORTS_MAX = 256
_lock = threading.Lock()
_state: dict = {"have": None, "since": None}      # las direcciones de la regla puesta, y desde cuándo


def reset() -> None:
    with _lock:
        _state.update(have=None, since=None)


# ── lo que dice el testigo ───────────────────────────────────────────────────
def clean(raw, now: float) -> dict | None:
    """Lo que trae la respuesta a un latido sobre la mirada desde fuera, acotado. None si no hay un NAT en medio."""
    if not isinstance(raw, dict) or raw.get("nat") is not True:
        return None
    out: dict = {"on": raw.get("on") is True}
    look, ago, ports = raw.get("look"), raw.get("ago"), raw.get("ports")
    if out["on"] and all(isinstance(v, (int, float)) and not isinstance(v, bool) and 0 <= v < 1e11 for v in (look, ago)) and isinstance(ports, list):
        good = [[p[0], p[1]] for p in ports[:PORTS_MAX] if isinstance(p, list) and len(p) == 2 and
                all(type(n) is int and 0 <= n <= 65535 for n in p) and p[0]]
        out.update(look=int(look), start=now - ago, ports=good)
    return out


def _watchers() -> list[dict]:
    """Los testigos de ahora que miran a través de un NAT, con su dirección."""
    from arx.modules import witness
    return [t for t in witness.status_targets() if isinstance(t.get("nat"), dict) and t["nat"].get("on") and _addr(t.get("peer"))]


def _addr(raw):
    try:
        ip = ipaddress.ip_address(raw)
    except ValueError:
        return None
    return getattr(ip, "ipv4_mapped", None) or ip


# ── la regla ─────────────────────────────────────────────────────────────────
def rules_text(addrs) -> str:
    """La regla que apunta las llamadas de esas direcciones, antes de que un reenvío de aquí cambie el puerto. Sin ninguna, lo que la quita."""
    lines = ["add table inet arx",
             f"add set inet arx {SEEN} {{ type inet_service . inet_service; flags dynamic, timeout; timeout {KEEP_S // 60}m; size 65536; }}",
             f"flush set inet arx {SEEN}",
             f"add chain inet arx {CHAIN} {{ type filter hook prerouting priority -310; policy accept; }}", f"flush chain inet arx {CHAIN}"]
    if not addrs:
        return "\n".join([*lines, f"delete chain inet arx {CHAIN}", f"delete set inet arx {SEEN}"]) + "\n"
    for fam, version in (("ip", 4), ("ip6", 6)):
        those = sorted(str(a) for a in addrs if a.version == version)
        if those:
            lines.append(f"add rule inet arx {CHAIN} {fam} saddr {{ {', '.join(those)} }} tcp flags & (syn | ack) == syn "
                         f"update @{SEEN} {{ tcp sport . tcp dport }}")
    return "\n".join(lines) + "\n"


def _arrived() -> dict[int, set[int]] | None:
    """{puerto del que salió la llamada: puertos de aquí a los que llegó}. None si la regla no está."""
    from arx.modules import nftnl
    elems = nftnl.set_elements(SEEN)
    if not isinstance(elems, list):
        return None
    out: dict[int, set[int]] = {}
    for e in elems:
        if f := nftnl._fields(e["key"], (2, 2)):
            out.setdefault(struct.unpack("!H", f[0])[0], set()).add(struct.unpack("!H", f[1])[0])
    return out


def pairs(ports, arrived: dict[int, set[int]], listening) -> list[list[int]]:
    """[[puerto público, puerto de aquí]]. Un NAT que cambia también el puerto de origen no deja casar ninguno: entonces el público es 0, y
    los de aquí, los que escuchan de aquellos a los que llegó algo. El testigo puede salir dos veces del mismo puerto: lo que se abrió en el
    propio router no casa con otra llamada que llegó aquí a un puerto cerrado, ni con la de otro puerto público ya explicada."""
    out, matched, listening = [], False, set(listening)
    for public, source in ports:
        here = arrived.get(source) or set()
        matched = matched or bool(here)
        if public in here:
            out.append([public, public])
            continue
        rest = here - {p for p, s in ports if s == source}
        if len(rest) == 1 and rest <= listening:
            out.append([public, *rest])
    if ports and not matched:
        out = [[0, p] for p in sorted({p for s in arrived.values() for p in s} & listening)[:PORTS_MAX]]
    return sorted(out)


def scan(run, now: float | None = None) -> None:
    """Cada minuto: la regla, si algún testigo mira a través de un NAT, y lo que vio cada mirada que acaba. `run` carga un texto de nft."""
    from arx.modules import nftnl, outscan, witness
    now = time.time() if now is None else now
    watchers = _watchers()
    want = frozenset(_addr(t["peer"]) for t in watchers)
    if want != _state["have"] or want and nftnl.has_set(SEEN) is False:      # la tabla se rehízo
        with _lock:
            ok = run(rules_text(want))
            _state.update(have=want if ok or not want else None, since=now if ok and want else None)
        return
    since = _state["since"]
    fresh = [t for t in watchers if (nat := t["nat"]).get("look") is not None and nat["look"] != (t.get("natmap") or {}).get("look") and
             since is not None and since <= nat["start"] <= now < nat["start"] + KEEP_S]
    if not fresh or (arrived := _arrived()) is None or (here := outscan.declared()) is None:
        return
    for t in fresh:
        its = {"look": t["nat"]["look"], "at": t["nat"]["start"], "pairs": pairs(t["nat"]["ports"], arrived, here.get("tcp") or ())}
        witness._update_target(t["url"], natmap=lambda was, its=its: {**its, "learned": (was or {}).get("learned") is True})


# ── lo que se dice ───────────────────────────────────────────────────────────
def _listener(port: int) -> str | None:
    """El programa que escucha en ese puerto."""
    from arx.modules import flowwatch, portwatch, rawsock
    its = {k[3] for k in portwatch.listening() if k[2] == port}
    of = next((o for p in flowwatch._owner_pids(its).values() if (o := rawsock._owner(p))), None) if its else None
    return printable(of["program"]) if of else None


def findings(known, learning: bool = False) -> list[dict]:
    """Un puerto público que acaba aquí y antes no."""
    from arx.modules import baseline, localnet, witness
    out: list[dict] = []
    if known is None:
        return out
    known = set(known)
    for t in _watchers():
        m = t.get("natmap") or {}
        items = {f"nat {pub or 'any'} to {port}": (pub, port) for pub, port in m.get("pairs") or []}
        new = {i: v for i, v in items.items() if i not in known and all(f["item"] != i for f in out)}
        if m and (learning or not m.get("learned")):
            baseline.update_items(localnet.SET, add=sorted(new))
            if not learning:
                # si mientras tanto acabó otra mirada, lo suyo aún no se ha aprendido
                witness._update_target(t["url"], natmap=lambda now, m=m: {**now, "learned": True} if now and now.get("look") == m.get("look") else now)
            continue
        for item, (pub, port) in sorted(new.items()):
            who = _listener(port)
            said = (tr("port {public} of the public address now leads to port {port} of this server", public=pub, port=port) if pub else
                    tr("a port of the public address now leads to port {port} of this server", port=port))
            out.append({"sev": "med", "kind": "nat_port", "set": localnet.SET, "item": item,
                        "detail": said + (tr(", where {who} listens", who=who) if who else ""),
                        "why": tr("somebody added it in the router or in the provider's console, or a program here asked the router for it (UPnP). If nobody "
                                  "did, remove it there and check that program; if it is yours, arx accept"),
                        "target": {"port": port, **({"public_port": pub} if pub else {}), **({"program": who} if who else {})},
                        "fp_key": f"nat_port|{item}"})
    return out


def told(t: dict, now: float | None = None) -> str | None:
    """Lo que se sabe de ese testigo, para arx witness status. None si no hay un NAT en medio."""
    nat, m = t.get("nat"), t.get("natmap") or {}
    if not isinstance(nat, dict):
        return None
    if not nat.get("on"):
        return tr("behind a NAT: which public ports lead here is not looked at. If the public address is yours, on the witness: arx witness nat-ok {host}",
                  host=_host())
    if not m:
        return tr("behind a NAT: the witness has not finished looking from outside yet")
    ago = max(0, int(((time.time() if now is None else now) - float(m.get("at") or 0)) / 60))
    if not m.get("pairs"):
        return tr("behind a NAT with no ports towards here · looked {ago} min ago", ago=ago)
    return tr("behind a NAT · public ports that lead here: {ports} · looked {ago} min ago", ago=ago,
              ports=", ".join(f"{pub or '?'} → {port}" for pub, port in m["pairs"][:20]))


def _host() -> str:
    import socket
    return printable(socket.gethostname())[:40]
