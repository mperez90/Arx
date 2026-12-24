"""Arx · rawsock — qué servicio o contenedor tiene abierto un socket que manda y lee paquetes por su cuenta (0.1.3).

Lo que sale por un socket de paquete (`AF_PACKET`) o por uno crudo (`SOCK_RAW`) lo escribe entero el programa: no abre una conexión
que contar, y el de paquete ni siquiera pasa por el firewall. Hacen falta privilegios, y pocos servicios los usan. Aquí se mira
quién tiene uno:

  · cada minuto, las tablas que el núcleo da de cada espacio de red (`/proc/net/packet`, `raw`, `raw6`), en el host y en los
    contenedores. Lo normal es que estén vacías o con lo de siempre, y entonces es leer tres ficheros;
  · de un socket que no estaba, qué proceso lo tiene y en qué servicio o contenedor corre;
  · lo de la primera semana, y lo que hay mientras se aprende, es lo normal. Después avisa en medio, sin acción.

Los de ICMP (un `ping`, un monitor) no cuentan; ni los de quien lleva la red de este host (el cliente de DHCP, un demonio de VRRP o de
rutas), ni los de una sesión: quien administra captura tráfico para mirar un problema."""
from __future__ import annotations

import os
import threading

from arx.i18n import tr
from arx.redact import printable
from arx.textio import textlines

SET = "raw_sockets"
PINGS = frozenset((1, 58))
FILES = ("packet", "raw", "raw6")
TABLE_MAX = 1 << 20
KNOWN_MAX = 4096
# los servicios cuya tarea es la red de este host: abren estos sockets cuando cambia una interfaz o caduca una concesión
NETWORK = frozenset((
    "systemd-networkd", "NetworkManager", "networking", "ifup@", "dhcpcd", "dhclient", "isc-dhcp-server", "isc-dhcp-server6", "kea-dhcp4-server",
    "dnsmasq", "wpa_supplicant", "hostapd", "lldpd", "keepalived", "vrrpd", "frr", "bird", "quagga", "libvirtd", "virtnetworkd", "arpwatch",
    "suricata", "snort", "zeek", "softflowd", "pmacctd", "ntopng"))
_lock = threading.Lock()
_state: dict = {"now": None, "of": {}}      # lo que hay; {inodo: (quién, cómo se le llama, programa, pid) o None}


def reset() -> None:
    with _lock:
        _state.update(now=None, of={})


# ── lo que da el núcleo ──────────────────────────────────────────────────────
def table(pid="self", proc: str = "/proc") -> dict[int, str]:
    """{inodo: qué es} de los sockets de este tipo en el espacio de red de ese proceso, sin los de ICMP."""
    out: dict[int, str] = {}
    for name in FILES:
        try:
            with open(f"{proc}/{pid}/net/{name}", encoding="ascii", errors="replace", newline="\n") as f:
                lines = textlines(f.read(TABLE_MAX))[1:]
        except OSError:                              # sin IPv6, o el proceso se fue
            continue
        for ln in lines:
            p = ln.split()
            try:
                if name == "packet":
                    out[int(p[8])] = "packet"
                else:
                    proto = int(p[1].rpartition(":")[2], 16)
                    if proto not in PINGS:
                        out[int(p[9])] = f"raw {proto}"
            except (IndexError, ValueError):
                continue
    return out


def _owner(pid: int, proc: str = "/proc") -> tuple[str, str, str, int] | None:
    from arx.modules import imds, netcover
    try:
        with open(f"{proc}/{pid}/cgroup", encoding="utf-8", errors="replace", newline="\n") as f:
            path = f.read(4096).strip().rpartition("::")[2].strip("/")
        with open(f"{proc}/{pid}/comm", encoding="utf-8", errors="replace", newline="\n") as f:
            comm = f.read(64).strip()
        uid = os.stat(f"{proc}/{pid}").st_uid
    except OSError:
        return None
    return (*imds.principal({"uid": uid, "via": "host"}, path, netcover.image_of), comm, pid)


def scan() -> None:
    """Los sockets de ahora, del host y de los contenedores con su red, y de quién es cada uno que no estaba."""
    from arx.modules import flowwatch
    now = table()
    for pid in flowwatch.spaces().values():
        now.update(table(pid))
    known = _state["of"]
    fresh = {i for i in now if i not in known}
    owners = flowwatch._owner_pids(fresh) if fresh else {}
    with _lock:
        for i in [i for i in known if i not in now]:
            known.pop(i)
        for i in fresh:
            if len(known) < KNOWN_MAX:
                known[i] = _owner(owners[i]) if i in owners else None       # None: se cerró antes de saber de quién era
        _state["now"] = now


# ── lo que se dice ───────────────────────────────────────────────────────────
def _counts(who: str) -> bool:
    if who.startswith("unit:"):
        name = who[5:].removesuffix(".service")
        return name not in NETWORK and name.partition("@")[0] + "@" not in NETWORK
    return who.startswith(("image:", "pod:", "container:", "cron:", "user-unit:"))


def findings(known, learning: bool = False, now: float | None = None) -> list[dict]:
    """Quién tiene un socket de estos y no lo tenía."""
    import time

    from arx.modules import baseline, egressbook
    with _lock:
        if _state["now"] is None:
            return []
        here = [(kind, _state["of"].get(i)) for i, kind in _state["now"].items()]
    by: dict[str, dict] = {}
    for kind, owner in here:
        if owner is None or not _counts(owner[0]):
            continue
        e = by.setdefault(owner[0], {"label": owner[1], "program": owner[2], "pid": owner[3], "kinds": set()})
        e["kinds"].add(kind)
    mine, learn, out = set(known or ()), [], []
    learning = learning or egressbook.settling("rawsock", time.time() if now is None else now)
    for who, e in sorted(by.items()):
        fresh = sorted(item for k in e["kinds"] if (item := printable(f"{who} {k}")) not in mine)
        if not fresh:
            continue
        if learning or known is None:
            learn += fresh
            continue
        kinds = sorted(e["kinds"])
        out.append({
            "sev": "med", "kind": "raw_socket", "set": SET, "item": " + ".join(fresh),
            "detail": tr("{who} has a socket that writes its own packets ({kinds}), opened by {program}", who=e["label"],
                         kinds=", ".join(kinds), program=printable(e["program"])),
            "why": tr("what goes out through it is not a connection that can be counted. A sniffer or a hidden channel looks like this, and so "
                      "does a network monitor: if it is yours, arx accept"),
            "target": {"principal": who, "label": e["label"], "program": e["program"], "pid": e["pid"], "sockets": kinds},
            "fp_key": "raw_socket|" + "|".join(fresh)})
    if known is None:
        baseline.adopt_items(SET, learn)             # aunque no haya nada: desde ahora lo que aparezca es nuevo
    elif learn:
        baseline.update_items(SET, learn)
    return out
