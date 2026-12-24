"""Arx · netroles — los servicios cuya tarea es la red o la hora de este host, comprobados contra su paquete (0.1.3).

Un cliente de DHCP abre un socket de paquete, un demonio de rutas uno crudo y el de la hora habla por UDP con direcciones sueltas:
es su trabajo, y no se dice. Que un servicio se llame como uno de ellos no basta: su unidad es la de un paquete, nada cambia lo que
arranca, y el programa que lo hace es el de ese mismo paquete, sin tocar. Se mira lo que corre, no solo su ruta (`exeid`): el fichero
que hay en ella, o el que había antes de actualizar su paquete con el servicio en marcha, si ya se comprobó entonces. Un ayudante
conocido (`dhclient` dentro de NetworkManager) vale con ser de un paquete. En un host sin base de paquetes contra la que mirar, vale el nombre."""
from __future__ import annotations

import os
import threading
import time

NETWORK = frozenset((
    "systemd-networkd", "NetworkManager", "networking", "ifup@", "dhcpcd", "dhcpcd@", "dhclient", "dhclient@", "isc-dhcp-server",
    "isc-dhcp-server6", "kea-dhcp4-server", "dhcpd", "dnsmasq", "wpa_supplicant", "wpa_supplicant@", "hostapd", "hostapd@", "lldpd", "lldpad",
    "keepalived", "vrrpd", "frr", "bird", "quagga", "radvd", "ndppd", "conntrackd", "ptp4l", "ptp4l@", "phc2sys", "phc2sys@", "timemaster",
    "ovs-vswitchd", "openvswitch-switch", "libvirtd", "virtnetworkd", "arpwatch", "arpwatch@", "suricata", "snort", "zeek", "softflowd",
    "pmacctd", "ntopng"))
CLOCKS = frozenset(("systemd-timesyncd", "chrony", "chronyd", "ntp", "ntpd", "ntpsec", "openntpd", "ntpd-rs"))
HELPERS = frozenset(("dhclient", "dhcpcd", "udhcpc", "dnsmasq", "wpa_supplicant", "hostapd", "radvd", "teamd", "pppoe", "avahi-autoipd", "arping"))
KEEP_S = 3600.0
KEPT_MAX = 256
_lock = threading.Lock()
_kept: dict[tuple, tuple[float, bool]] = {}      # (unidad, proceso, lo que corre, los paquetes) → (cuándo, sí o no)
_seen: set[tuple] = set()                        # (proceso, cuándo empezó, lo que corre) comprobados con su fichero en su sitio


def reset() -> None:
    with _lock:
        _kept.clear()
        _seen.clear()


def named(who: str, names: frozenset) -> str | None:
    """La unidad de ese actor («unit:…») si se llama como una de `names`."""
    if not who.startswith("unit:"):
        return None
    base = who[5:].removesuffix(".service")
    return who[5:] if base in names or "@" in base and base.partition("@")[0] + "@" in names else None


def verified(unit: str, pid: int) -> bool | None:
    """¿Ese proceso es el programa del paquete de esa unidad? None si no se puede saber ahora."""
    from arx.modules import fusefence, pkgdb, procid, provenance
    if not provenance.available():
        return True
    exe, runs, born = provenance._exe(pid), fusefence.stat_proc_exe(pid), procid.started_at(pid)
    if not exe or born is None:
        return None
    try:
        packages, now = pkgdb.generation(), time.monotonic()
        this = (pid, born, runs and (runs.st_dev, runs.st_ino))
        key = (unit, *this, exe, packages)
        with _lock:
            hit = _kept.get(key)
        if hit and now - hit[0] < KEEP_S:
            return hit[1]
        got = _of_its_package(unit, pid, exe, this in _seen or _before_arx(born))
    except provenance.NoAnswer:
        return None
    if got:
        with _lock:
            if len(_seen) >= KEPT_MAX:
                _seen.difference_update([s for s in _seen if procid.started_at(s[0]) != s[1]])
            _seen.add(this)
    if got is None or packages is None:              # el gestor acaba de escribir: vale para ahora
        return got
    with _lock:
        if len(_kept) >= KEPT_MAX:
            _kept.clear()
        _kept[key] = (now, got)
    return got


def _before_arx(born: float) -> bool:
    """¿Empezó antes que este proceso? Entonces no se le pudo ver con su fichero en su sitio."""
    from arx.modules import procid
    mine = procid.started_at(os.getpid())
    return mine is None or born <= mine


def _of_its_package(unit: str, pid: int, exe: str, before: bool) -> bool | None:
    """`before`: ¿vale el que había antes de actualizar su paquete?"""
    from arx.modules import exeid, provenance
    its = exeid.of(pid, exe)
    if its is None:
        return None
    if its not in (exeid.SAME, exeid.COPY) and not (its == exeid.UPDATED and before):
        return False
    exe = exe.removesuffix(" (deleted)")
    name = os.path.basename(exe)
    pkg = provenance.package_of(exe)
    if not pkg or provenance._INTERPRETER_RE.match(name) or provenance.intact(exe, pkg) is False:
        return False
    frag, drops = provenance._unit_files(unit)
    whose = provenance.package_of(frag) if frag else None
    if not whose or provenance._risky_dropins(drops):
        return False
    return name in HELPERS or provenance.source_package(whose) == provenance.source_package(pkg)


def all_verified(unit: str, path: str | None) -> bool:
    """¿Lo son todos los procesos de ese servicio?"""
    from arx.modules import profile
    pids = profile._cgroup_pids(path) if path else []
    return 0 < len(pids) <= 16 and all(verified(unit, p) for p in pids)
