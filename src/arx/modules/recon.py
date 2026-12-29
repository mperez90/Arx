"""Arx · recon — reconocimiento inicial del host.

Capa RÁPIDA (determinista, sin LLM): enumera todo el sistema, calcula la
superficie de ataque y produce un plan de defensa base. El motor (LLM) enriquece
este plan después, async y fuera del hot path — aquí queda el "seam" (plan_defense).

Diseñado para Ubuntu Server. Cada colector DEGRADA con elegancia: si un comando o
fichero no existe (otro SO, sin permiso), devuelve None/parcial en vez de romper.
Así el mismo módulo corre parcial en el equipo de desarrollo y completo en destino.
"""
from __future__ import annotations

import glob
import ipaddress
import os
import platform
import re
import shutil
import socket
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from arx import runcmd
from arx.i18n import tr
from arx.modules import pkgdb, sweepcache
from arx.textio import textlines, textread

TIMEOUT = 8  # segundos por comando; los colectores lentos lo suben explícitamente

# ── severidad ────────────────────────────────────────────────────────────────
SEV_ORDER = {"crit": 0, "high": 1, "med": 2, "low": 3, "info": 4}
SEV_COLOR = {"crit": "91;1", "high": "91", "med": "93", "low": "90", "info": "90"}


def sev_label(sev: str) -> str:
    """La etiqueta de una gravedad en el informe, en el idioma de la salida. Revisión 0.1.2, 05-B P3: antes era una
    tabla de módulo donde solo «CRITICAL» pasaba por tr (y al importar); las demás estaban fijas en español y salían así
    también en inglés. Se traduce al escribir."""
    labels = {"crit": tr("CRITICAL"), "high": tr("HIGH"), "med": tr("MEDIUM"), "low": tr("LOW"), "info": tr("INFO")}
    return labels.get(sev, str(sev))


# ── helpers de E/S robustos ──────────────────────────────────────────────────
def _run(args: list[str], timeout: int = TIMEOUT) -> str | None:
    """Ejecuta un comando (sin shell). Devuelve stdout o None ante cualquier fallo."""
    return runcmd.output(args, timeout=timeout, via="maintenance", strip=True)


def _read(path: str) -> str | None:
    try:
        return textread(Path(path), errors="replace")
    except OSError:
        return None


def _has(cmd: str) -> bool:
    return runcmd.tool(cmd) is not None


def _c(text: str, sev: str) -> str:
    """Colorea por severidad solo si la salida es un terminal."""
    if sys.stdout.isatty() and sev in SEV_COLOR:
        return f"\033[{SEV_COLOR[sev]}m{text}\033[0m"
    return text


# ── colectores ───────────────────────────────────────────────────────────────
def collect_os() -> dict:
    d: dict = {
        "hostname": socket.gethostname(),
        "platform": platform.platform(),
        "kernel": platform.release(),
        "arch": platform.machine(),
    }
    osr = _read("/etc/os-release")
    if osr:
        kv = {}
        for line in textlines(osr):
            if "=" in line:
                k, _, v = line.partition("=")
                kv[k] = v.strip().strip('"')
        d["distro"] = kv.get("PRETTY_NAME") or kv.get("NAME")
        d["version"] = kv.get("VERSION_ID")
    up = _read("/proc/uptime")
    if up:
        d["uptime_h"] = round(float(up.split()[0]) / 3600, 1)
    return d


def collect_hardware() -> dict:
    d: dict = {"cpu_count": os.cpu_count()}
    cpuinfo = _read("/proc/cpuinfo")
    if cpuinfo:
        for line in textlines(cpuinfo):
            if line.startswith("model name"):
                d["cpu_model"] = line.split(":", 1)[1].strip()
                break
    mem = _read("/proc/meminfo")
    if mem:
        for line in textlines(mem):
            if line.startswith("MemTotal"):
                d["mem_total_gb"] = round(int(line.split()[1]) / 1024 / 1024, 1)
            elif line.startswith("MemAvailable"):
                d["mem_available_gb"] = round(int(line.split()[1]) / 1024 / 1024, 1)
    try:
        du = shutil.disk_usage("/")
        d["root_disk_gb"] = round(du.total / 1e9, 1)
        d["root_free_gb"] = round(du.free / 1e9, 1)
        d["root_used_pct"] = round(du.used / du.total * 100, 1)
    except OSError:
        pass
    lsblk = _run(["lsblk", "-dno", "NAME,SIZE,TYPE"])
    if lsblk:
        d["block_devices"] = textlines(lsblk)
    if _has("lsusb"):
        usb = _run(["lsusb"])
        if usb:
            d["usb"] = textlines(usb)
    return d


def collect_network() -> dict:
    d: dict = {}
    ipaddr = _run(["ip", "-o", "addr"])
    if ipaddr:
        addrs = []
        for line in textlines(ipaddr):
            f = line.split()
            if len(f) >= 4 and f[2] in ("inet", "inet6"):
                addrs.append(f"{f[1]} {f[3]}")
        d["addresses"] = addrs
    route = _run(["ip", "route"])
    if route:
        d["routes"] = textlines(route)
    resolv = _read("/etc/resolv.conf")
    if resolv:
        d["dns"] = [l.split()[1] for l in textlines(resolv) if l.startswith("nameserver")]
    return d


def _classify_exposure(local: str) -> str:
    """all = escucha en todas las interfaces; local = solo loopback; iface = una IP concreta."""
    host = local.rsplit(":", 1)[0].strip("[]")
    if host in ("0.0.0.0", "*", "::", ""):
        return "all"
    if host in ("127.0.0.1", "::1"):
        return "local"
    return "iface"


def _procfs_host(addr: str) -> str:
    """Hex de /proc/net/* → host clasificable por _classify_exposure."""
    if addr in ("00000000", "0" * 32):
        return "*"
    if addr == "0100007F":  # 127.0.0.1 (v4, little-endian)
        return "127.0.0.1"
    if len(addr) == 32 and addr.endswith("01000000") and set(addr[:24]) == {"0"}:
        return "127.0.0.1"  # ::1 (v6 en palabras little-endian)
    return addr  # interfaz concreta: el hex crudo basta para clasificar


def _parse_procfs_net(text: str, proto: str, listen_state: str, owners: dict[str, str] | None = None) -> list[dict]:
    """Parsea el contenido de un /proc/net/{tcp,tcp6,udp,udp6} ya leído; `owners`, los dueños por inodo."""
    ports: list[dict] = []
    for line in textlines(text)[1:]:
        f = line.split()
        if len(f) < 4 or f[3] != listen_state:
            continue
        addr, _, phex = f[1].rpartition(":")
        try:
            port = int(phex, 16)
        except ValueError:
            continue
        if not port:
            continue
        local = f"{_procfs_host(addr)}:{port}"
        ports.append({"proto": proto, "local": local, "exposed": _classify_exposure(local),
                      "process": (owners or {}).get(f[9], "") if len(f) > 9 else ""})
    return ports


# Un dueño en la salida de `ss -p`. El nombre tiene 15 caracteres como mucho: no cabe en él el final de un dueño y el
# principio de otro, así que lo que sigue a cada uno dice dónde acaba.
_OWNER_RE = re.compile(r'\("(.*?)",pid=(\d+),fd=(\d+)\)(?=,\("|\)$)')


def _plain_name(name: str) -> str:
    """El nombre del proceso sin los caracteres con los que se escribe la lista de dueños."""
    return "".join("?" if c in '",=' or not c.isprintable() else c for c in name)


def _plain_owners(users: str) -> str:
    return _OWNER_RE.sub(lambda m: f'("{_plain_name(m[1])}",pid={m[2]},fd={m[3]})', users)


def _owners_procfs(inodes: set[str]) -> dict[str, str]:
    """{inodo: dueños} de esos sockets según los descriptores de cada proceso, escritos como los escribe `ss -p`:
    `users:(("sshd",pid=812,fd=3),("systemd",pid=1,fd=50))`."""
    found: dict[str, list[str]] = {}
    for pid in sorted(_proc_pids()) if inodes else ():
        fds = _socket_fds(pid) or {}
        for inode in sorted(fds.keys() & inodes):
            name = _plain_name((_read(f"{PROC_ROOT}/{pid}/comm") or "").strip())
            found.setdefault(inode, []).append(f'("{name}",pid={pid},fd={fds[inode]})')
    return {inode: f"users:({','.join(who)})" for inode, who in found.items()}


def _collect_ports_procfs() -> list[dict]:
    """Fallback sin iproute2: lee /proc/net/{tcp,tcp6,udp,udp6} directamente.

    Un agente de seguridad no puede perder un sensor entero porque falte `ss`, ni quedarse sin saber de quién es cada
    puerto porque esta vez no contestara: los dueños se buscan en los descriptores de los procesos.
    """
    read: list[tuple[str, str, str]] = []
    for path, proto, state in (("/proc/net/tcp", "tcp", "0A"),      # 0A = LISTEN
                               ("/proc/net/tcp6", "tcp", "0A"),
                               ("/proc/net/udp", "udp", "07"),       # 07 = no conectado
                               ("/proc/net/udp6", "udp", "07")):
        try:
            text = textread(Path(path))
        except OSError:
            continue
        read.append((text, proto, state))
    rows = (line.split() for text, _, state in read for line in textlines(text)[1:] if f" {state} " in line)
    owners = _owners_procfs({f[9] for f in rows if len(f) > 9})
    return [p for text, proto, state in read for p in _parse_procfs_net(text, proto, state, owners)]


def collect_ports() -> list[dict]:
    """Sockets en escucha (TCP/UDP) con proceso dueño y grado de exposición. Se lee una vez por barrido (la baseline,
    el detector de reverse shell y el de procedencia la piden en el mismo): cada lectura es un proceso `ss`."""
    ports = sweepcache.memo(("recon", "ports"), _collect_ports)
    return [dict(p) for p in ports or []]


_NET_FILES = {"tcp": "/proc/net/tcp", "tcp6": "/proc/net/tcp6", "udp": "/proc/net/udp", "udp6": "/proc/net/udp6"}
# `ss -tulpnH` (un proceso que recorre /proc/*/fd: ~6 ms de CPU por barrido) solo hace falta si cambió lo que escucha. La firma
# son los sockets en escucha de /proc/net con su inodo; mientras sea la misma, la salida de `ss` de antes sigue valiendo, con
# tres cortafuegos: 5 min como mucho, un proceso que nombra y ya no existe (un worker que se reinicia), y cualquier duda sobre
# /proc/net. Un puerto nuevo, o uno que cambia de dueño, cambia el inodo y la firma: se pregunta al instante (B78-b, P2).
PORTS_REFRESH_S = 300
# Un proceso NUEVO que pasa a tener un listener que ya existía (el worker que hereda el socket de su maestro, un servicio que
# arranca con el socket de systemd) no cambia el inodo ni mata a nadie de los que nombra `ss`: antes la lista de dueños podía
# tener hasta 5 min. Ahora, en cada barrido, se mira qué pids hay que no estaban en el anterior y, de esos pocos, si tienen
# algún socket de los que escuchan (leer los descriptores de un proceso son unos microsegundos; `ss` los de todos). Una
# avalancha de procesos nuevos (más de NEW_PIDS_SCAN_MAX) pregunta a `ss` directamente. La lectura completa de cada
# 5 min recoge el resto.
NEW_PIDS_SCAN_MAX = 256
PROC_ROOT = "/proc"
_ports_cache: dict = {}


def _proc_pids() -> set[int]:
    if PROC_ROOT == "/proc":   # 0.1.2 (04-M5): la lista de la pasada única del barrido
        from arx.modules import proctable
        return set(proctable.pids())
    try:
        return {int(n) for n in os.listdir(PROC_ROOT) if n.isdigit()}
    except OSError:
        return set()


def _socket_inodes(pid: int) -> set[str] | None:
    """Los inodos de los sockets que tiene abiertos ese proceso; None si ya no existe o no se puede leer."""
    fds = _socket_fds(pid)
    return None if fds is None else set(fds)


def _socket_fds(pid: int) -> dict[str, int] | None:
    """{inodo: descriptor} de los sockets que tiene abiertos ese proceso (`socket:[1234]` en /proc/<pid>/fd); None si ya no
    existe o no se puede leer."""
    inodes: dict[str, int] = {}
    try:
        with os.scandir(f"{PROC_ROOT}/{pid}/fd") as entries:
            for e in entries:
                try:
                    target = os.readlink(e.path)
                except OSError:
                    continue  # lo cerró mientras tanto
                if target.startswith("socket:[") and target.endswith("]"):
                    inodes.setdefault(target[8:-1], int(e.name))
    except OSError:
        return None
    return inodes


def _new_owner(hit: dict, now_pids: set[int]) -> bool:
    """¿Algún pid nuevo desde la última vez tiene un socket de los que escuchan?"""
    new = now_pids - hit["procs"]
    if not new or not hit["inodes"]:
        return False
    if len(new) > NEW_PIDS_SCAN_MAX:
        return True
    return any(found & hit["inodes"] for found in (_socket_inodes(pid) for pid in sorted(new)) if found)


def _pid_alive(pid: int) -> bool:
    return os.path.exists(f"/proc/{pid}")


def _listen_signature() -> frozenset | None:
    """{(tipo, dirección local, inodo)} de los sockets en escucha (TCP LISTEN, UDP sin conectar); None si /proc/net no se
    puede leer entero (tcp y udp: tcp6 y udp6 pueden no existir sin IPv6)."""
    entries = set()
    for kind, wanted in (("tcp", "0A"), ("tcp6", "0A"), ("udp", "07"), ("udp6", "07")):
        try:
            text = textread(Path(_NET_FILES[kind]))
        except OSError:
            if kind in ("tcp", "udp"):
                return None
            continue
        for line in textlines(text)[1:]:
            f = line.split()
            if len(f) > 9 and f[3] == wanted:
                entries.add((kind, f[1], f[9]))
    return frozenset(entries)


SNMP_FILE = "/proc/net/snmp"


def _curr_estab() -> int | None:
    """`CurrEstab` del MIB de TCP (RFC 1213 tcpCurrEstab: ESTABLISHED y CLOSE-WAIT, IPv4 e IPv6 juntos en Linux) de
    /proc/net/snmp: un número que el kernel ya lleva, sin recorrer las conexiones."""
    try:
        with open(SNMP_FILE, encoding="ascii", errors="replace", newline="\n") as f:
            rows = [line.split() for line in f if line.startswith("Tcp:")]
    except OSError:
        return None
    if len(rows) < 2 or "CurrEstab" not in rows[0]:
        return None
    try:
        return int(rows[1][rows[0].index("CurrEstab")])
    except (ValueError, IndexError):
        return None


def count_established() -> int | None:
    """Conexiones TCP establecidas (IPv4 e IPv6); None si no se puede. Revisión 0.1.2, 04-B5: antes se leía
    /proc/net/tcp{,6} entero en cada barrido (en un servidor web con 10.000 conexiones, ~1 MB de texto que el kernel
    genera y Python parte); ahora el contador del kernel (CurrEstab, que suma también las CLOSE-WAIT: para un rango
    aprendido con margen, lo mismo), y la lectura de antes solo si no está."""
    if Path(_NET_FILES["tcp"]).parent == Path(SNMP_FILE).parent:
        n = _curr_estab()
        if n is not None:
            return n
    total = 0
    for kind in ("tcp", "tcp6"):
        try:
            text = textread(Path(_NET_FILES[kind]))
        except OSError:
            if kind == "tcp":
                return None
            continue
        total += sum(1 for line in textlines(text)[1:] if len(line.split()) > 3 and line.split()[3] == "01")
    return total


def _collect_ports() -> list[dict] | None:
    sig, now = _listen_signature(), time.monotonic()  # la firma, ANTES de preguntar: un cambio durante `ss` se ve en la vez siguiente
    procs = _proc_pids()  # y los pids, por lo mismo: lo que nazca durante `ss` es nuevo en la vez siguiente
    hit = _ports_cache.get("v")
    if sig is not None and hit and hit["sig"] == sig and 0 <= now - hit["at"] < PORTS_REFRESH_S \
            and all(_pid_alive(p) for p in hit["pids"]) and not _new_owner(hit, procs):
        hit["procs"] = procs  # lo ya mirado no se vuelve a mirar
        return [dict(p) for p in hit["ports"]]
    out = _run(["ss", "-tulpnH"]) or _run(["ss", "-tulpn"])
    if not out:
        return _collect_ports_procfs()  # sin ss no significa sin sensor (y lo del respaldo nunca se guarda)
    ports: list[dict] = []
    for line in textlines(out):
        f = line.split()
        if len(f) < 5 or f[0] in ("Netid", "State"):
            continue
        local = f[4]
        proc = _plain_owners(" ".join(f[6:])) if len(f) > 6 else ""
        ports.append(
            {
                "proto": f[0],
                "local": local,
                "exposed": _classify_exposure(local),
                "process": proc,
            }
        )
    if sig is not None:
        _ports_cache["v"] = {"sig": sig, "at": now, "ports": [dict(p) for p in ports], "procs": procs,
                             "inodes": frozenset(entry[2] for entry in sig),
                             "pids": sorted({int(m) for p in ports for m in re.findall(r"pid=(\d+)", p["process"])})}
    return ports


CGROUP_ROOT = "/sys/fs/cgroup"
SERVICES_REFRESH_S = 300
_services_cache: dict = {}


def _populated(path: str) -> bool:
    """¿Corre algo en este cgroup o debajo? `cgroup.events` lo dice (cgroup v2); sin él, los procesos del propio cgroup.
    Desde la copia del árbol (selfprotect._cg_text)."""
    from arx.modules import selfprotect
    try:
        return "populated 1" in selfprotect._cg_text(os.path.join(path, "cgroup.events"))
    except OSError:
        pass
    try:
        return bool(selfprotect._cg_text(os.path.join(path, "cgroup.procs"), 1).strip())
    except OSError:
        return False


def _services_signature() -> frozenset | None:
    """{(servicio, ¿con procesos?)} de la jerarquía cgroup v2: cada `*.service` en cualquier slice, sin descender dentro de un
    servicio ni de un scope. None si esto no es cgroup v2 o no se puede leer."""
    from arx.modules import selfprotect
    if not selfprotect._cg_exists(os.path.join(CGROUP_ROOT, "cgroup.controllers")):
        return None
    found, stack = set(), [CGROUP_ROOT]
    while stack:
        d = stack.pop()
        try:   # desde la copia del árbol: un montaje encima no esconde un servicio
            for name, isdir in selfprotect._cg_list(d):
                if not isdir or name.endswith(".scope"):
                    continue
                if name.endswith(".service"):
                    found.add((name, _populated(os.path.join(d, name))))
                else:
                    stack.append(os.path.join(d, name))  # un slice
        except OSError:
            return None
    return frozenset(found)


def collect_services() -> list[str] | None:
    """Los servicios en marcha según systemd. `systemctl list-units` (un proceso, y trabajo para PID 1) solo cuando cambia el
    conjunto de cgroups de servicios o pasan 5 min: lo que dice es lo de systemd, no lo de los cgroups (los `sshd@<conexión>`
    de Debian 13 están en marcha para systemd con el cgroup vacío). Sin cgroup v2, siempre se le pregunta."""
    sig, now = _services_signature(), time.monotonic()
    hit = _services_cache.get("v")
    if sig is not None and hit and hit["sig"] == sig and 0 <= now - hit["at"] < SERVICES_REFRESH_S:
        return list(hit["names"])
    out = _run(
        ["systemctl", "list-units", "--type=service", "--state=running",
         "--no-legend", "--no-pager"]
    )
    if out is None:
        return None
    names = [l.split()[0] for l in textlines(out) if l.strip()]
    if sig is not None:
        _services_cache["v"] = {"sig": sig, "at": now, "names": list(names)}
    return names


# ── conexiones activas/recientes (procfs, sin dependencias) ──────────────────
_TCP_STATES = {"01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RECV",
               "04": "FIN_WAIT1", "05": "FIN_WAIT2", "06": "TIME_WAIT",
               "07": "CLOSE", "08": "CLOSE_WAIT", "09": "LAST_ACK",
               "0B": "CLOSING"}


def _procfs_ip(hexaddr: str) -> str:
    """Hex de /proc/net/* → IP legible. v4 es little-endian; v6, 4 palabras LE.

    Revisión 0.1.2, 03-H6: una IPv4 que llega a un socket AF_INET6 de doble pila (sshd activado por socket en Ubuntu
    ≥ 22.10, cualquier servicio que escucha en `[::]`) sale en /proc/net/tcp6 como `::ffff:a.b.c.d`. Se devuelve aquí,
    en el único punto por el que entra, como la IPv4 que es: así la comparan bien la sesión del administrador, lo
    propio del host, los cortes de C2 (al set `…4` de nftables, el que casa en el cable) y todo lo demás."""
    import ipaddress
    try:
        if len(hexaddr) == 8:
            return str(ipaddress.IPv4Address(bytes.fromhex(hexaddr)[::-1]))
        if len(hexaddr) == 32:
            raw = bytes.fromhex(hexaddr)
            words = [raw[i:i + 4][::-1] for i in range(0, 16, 4)]
            a = ipaddress.IPv6Address(b"".join(words))
            return str(a.ipv4_mapped) if a.ipv4_mapped is not None else str(a)
    except ValueError:
        pass
    return hexaddr


def _parse_procfs_conns(text: str, proto: str) -> list[dict]:
    """Conexiones (no LISTEN) de un /proc/net/{tcp,tcp6} ya leído.

    Incluye TIME_WAIT: un escaneo connect() deja rastro ~60 s después de cerrar,
    que es lo que permite al detector de escaneo verlo en el siguiente barrido.
    """
    conns: list[dict] = []
    for line in textlines(text)[1:]:
        f = line.split()
        if len(f) < 4 or f[3] == "0A":  # 0A = LISTEN: no es una conexión
            continue
        laddr, _, lphex = f[1].rpartition(":")
        raddr, _, rphex = f[2].rpartition(":")
        try:
            lport, rport = int(lphex, 16), int(rphex, 16)
        except ValueError:
            continue
        rip = _procfs_ip(raddr)
        if rip in ("0.0.0.0", "::"):
            continue
        inode = f[9] if len(f) > 9 else ""  # inode del socket: une la conexión a su proceso
        conns.append({"proto": proto, "local_port": lport, "remote_ip": rip,
                      "remote_port": rport,
                      "state": _TCP_STATES.get(f[3], f[3]), "inode": inode,
                      **({"uid": int(f[7])} if len(f) > 7 and f[7].isdigit() else {})})   # beacon sin cgroup (O10)
    return conns


def collect_connections(all_netns: bool = False) -> list[dict]:
    """Conexiones TCP activas o recientes (cualquier estado salvo LISTEN).

    `all_netns` (W2): también las de los otros espacios de red (contenedores con red bridge, que /proc/net/tcp del
    host no muestra), una lectura por espacio de red y con tope. Cada fila lleva su `netns` y si es ENTRANTE a un
    puerto que escucha en ese mismo espacio (`inbound`): los puertos del host no dicen nada dentro de un contenedor."""
    conns: list[dict] = []
    for path, proto in (("/proc/net/tcp", "tcp"), ("/proc/net/tcp6", "tcp6")):
        try:
            text = textread(Path(path))
        except OSError:
            continue
        conns += _parse_procfs_conns(text, proto)
    if all_netns:
        for ns, pid in other_netns().items():
            for name in ("tcp", "tcp6"):
                try:
                    text = textread(Path(f"{PROC_ROOT}/{pid}/net/{name}"))
                except OSError:
                    continue  # el proceso murió entre medias: ese espacio se lee en el barrido siguiente
                listening = _listen_ports_in(text)
                for c in _parse_procfs_conns(text, name):
                    conns.append({**c, "netns": ns, "inbound": c["local_port"] in listening})
    return conns


NETNS_MAX = 64  # espacios de red ajenos que se leen por barrido como mucho (cada uno: dos lecturas de /proc)


def _netns_of(pid) -> str | None:
    try:
        return os.readlink(f"{PROC_ROOT}/{pid}/ns/net")
    except OSError:
        return None


def other_netns() -> dict[str, int]:
    """Cada espacio de red distinto del de Arx → un pid que vive en él. Una vez por barrido, con tope."""
    def produce() -> dict[str, int]:
        own = _netns_of("self")
        out: dict[str, int] = {}
        try:
            if PROC_ROOT == "/proc":   # 0.1.2 (04-M5)
                from arx.modules import proctable
                names = [str(p) for p in proctable.pids()]
            else:
                names = os.listdir(PROC_ROOT)
        except OSError:
            return out
        for name in names:
            if not name.isdigit():
                continue
            ns = _netns_of(name)
            if ns and own and ns != own and ns not in out:
                out[ns] = int(name)
                if len(out) >= NETNS_MAX:
                    break
        return out
    return sweepcache.memo(("recon", "netns"), produce) or {}


def _listen_ports_in(text: str) -> set[int]:
    ports = set()
    for line in textlines(text)[1:]:
        f = line.split()
        if len(f) > 3 and f[3] == "0A":
            try:
                ports.add(int(f[1].rpartition(":")[2], 16))
            except ValueError:
                continue
    return ports


# W3 (0.1.0): lo que el mismo recorrido de /proc sabe además del dueño de cada socket. Lo usa el detector de reverse
# shells que no depende del nombre del programa: fd 0/1/2 sobre un socket, o un pseudo-terminal maestro con un
# descendiente en /dev/pts (pty.spawn, socat …pty).
_LAST_SCAN: dict = {"stdio": {}, "ptmx": set(), "pts": set()}


def last_socket_scan() -> dict:
    """{"stdio": {pid: {fd: inode}}, "ptmx": {pids con /dev/ptmx}, "pts": {pids con stdio en /dev/pts}} del último
    `_socket_inode_owners()`."""
    return _LAST_SCAN


def _socket_inode_owners() -> dict[str, list[tuple[int, str]]]:
    """Lo de `_walk_socket_owners`, una vez por barrido: la reverse shell, las sesiones SSH que no se frenan (B1) y el
    resto lo comparten: un recorrido de /proc/<pid>/fd por barrido, no uno por cada uno."""
    return sweepcache.memo(("recon", "sockowners"), _walk_socket_owners) or {}


def _walk_socket_owners() -> dict[str, list[tuple[int, str]]]:
    """inode de socket → [(pid, ruta real del ejecutable)] recorriendo /proc/<pid>/fd.

    Es la correlación conexión→proceso sin herramientas externas: cada fd que es un
    `socket:[inode]` ata ese socket al proceso que lo tiene abierto. La ruta sale de
    /proc/<pid>/exe (readlink), nunca del nombre corto que el propio programa elige.
    Un socket puede tener varios dueños: un hijo que lo hereda sigue usando el canal.
    """
    owners: dict[str, list[tuple[int, str]]] = {}
    stdio: dict[int, dict[int, str]] = {}
    ptmx: set[int] = set()
    pts: set[int] = set()
    from arx.modules import proctable   # 0.1.2 (04-M5): pids y ejecutables de la pasada única del barrido
    for pid in proctable.pids():
        name = str(pid)
        link = proctable.exe_link(pid)
        if link is None:
            continue  # hilo del kernel, proceso ya muerto o sin permiso
        exe = link.removesuffix(" (deleted)")
        try:
            fds = os.listdir(f"/proc/{name}/fd")
        except OSError:
            continue
        inodes = set()
        for fd in fds:
            try:
                link = os.readlink(f"/proc/{name}/fd/{fd}")
            except OSError:
                continue
            if link.startswith("socket:["):
                inodes.add(link[8:-1])  # 'socket:[12345]' → '12345'
                if fd in ("0", "1", "2"):
                    stdio.setdefault(pid, {})[int(fd)] = link[8:-1]
            elif link == "/dev/ptmx":
                ptmx.add(pid)
            elif fd in ("0", "1", "2") and link.startswith("/dev/pts/"):
                pts.add(pid)
        for inode in inodes:
            owners.setdefault(inode, []).append((pid, exe))
    _LAST_SCAN.update({"stdio": stdio, "ptmx": ptmx, "pts": pts})
    return owners


def connection_owners(all_netns: bool = False) -> list[dict]:
    """Conexiones TCP con sus procesos dueños, uniendo por inode: una fila por dueño.

    Es la base de la detección de reverse shell (L6): un intérprete que posee un
    socket de red saliente es la anomalía. Sin dueño resoluble, pid/exe quedan None
    (sin root, solo los procesos propios). Los inodos de socket son únicos en todo el
    sistema: con `all_netns`, las conexiones de un contenedor se unen a sus procesos igual.
    """
    owners = _socket_inode_owners()
    conns = collect_connections(all_netns=True) if all_netns else collect_connections()
    missing = {str(c.get("inode")) for c in conns if str(c.get("inode") or "0") != "0"
               and str(c.get("inode")) not in owners}
    if missing:   # G7: el dueño nació a mitad del barrido (no está en la foto): se mira solo lo nuevo
        from arx.modules import proctable
        owners = {**owners, **_owners_among(proctable.new_pids(), missing)}
    out = []
    for c in conns:
        for pid, exe in owners.get(c.get("inode", "")) or [(None, None)]:
            out.append({**c, "pid": pid, "exe": exe})
    return out


def _owners_among(pids, inodes: set[str]) -> dict[str, list[tuple[int, str]]]:
    """inode → [(pid, exe)] de esos sockets, solo entre esos pids (un recorrido acotado de /proc/<pid>/fd)."""
    out: dict[str, list[tuple[int, str]]] = {}
    for pid in pids:
        try:
            exe = os.readlink(f"/proc/{pid}/exe").removesuffix(" (deleted)")
            fds = os.listdir(f"/proc/{pid}/fd")
        except OSError:
            continue
        for fd in fds:
            try:
                link = os.readlink(f"/proc/{pid}/fd/{fd}")
            except OSError:
                continue
            if link.startswith("socket:[") and link[8:-1] in inodes:
                out.setdefault(link[8:-1], []).append((pid, exe))
    return out


def default_gateways(route: str = "/proc/net/route", route6: str = "/proc/net/ipv6_route") -> set[str]:
    """Las puertas de enlace por defecto (IPv4 e IPv6) de las tablas del núcleo. Nunca lanza."""
    out: set[str] = set()
    try:
        with open(route, newline="\n") as f:
            for line in list(f)[1:]:
                parts = line.split()
                if len(parts) > 3 and parts[1] == "00000000" and int(parts[3], 16) & 0x2:   # destino 0/0, RTF_GATEWAY
                    out.add(str(ipaddress.IPv4Address(int(parts[2], 16).to_bytes(4, "little"))))
    except (OSError, ValueError):
        pass
    try:
        with open(route6, newline="\n") as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 10 and parts[0] == "0" * 32 and parts[1] == "00" and parts[4] != "0" * 32:
                    out.add(str(ipaddress.IPv6Address(bytes.fromhex(parts[4]))))
    except (OSError, ValueError):
        pass
    return out


def local_ips(fib_trie: str = "/proc/net/fib_trie", if_inet6: str = "/proc/net/if_inet6") -> set[str]:
    """IPs propias del host: IPv4 (fib_trie, entradas /32 host LOCAL), IPv6 (if_inet6) y loopback.

    Sin esto Arx podría autodenunciarse (healthchecks locales, proxies) o peor:
    bloquear su propia IP de interfaz. Revisión 0.1.2 (07-#4, 03-H14): antes solo IPv4; con una IPv6 global, un proceso
    local que hablaba con la propia dirección salía como reverse shell o escaneo, la IP propia era bloqueable y
    `arx forensics --indicators` podía publicarla como «atacante».
    """
    out = {"127.0.0.1", "::1"}
    try:
        lines = textlines(textread(Path(fib_trie)))
    except OSError:
        lines = []
    candidate = None
    for line in lines:
        s = line.strip()
        if s.startswith(("|--", "+--")):
            candidate = s[3:].strip()
        elif "32 host LOCAL" in s and candidate:
            out.add(candidate)
            candidate = None
    # «dirección índice prefijo ámbito flags interfaz», la dirección en 32 hex sin separadores; todas son propias
    # (también las de enlace local y las que aún están en DAD: son de este host)
    try:
        lines6 = textlines(textread(Path(if_inet6)))
    except OSError:
        lines6 = []
    for line in lines6:
        f = line.split()
        if not f or len(f[0]) != 32:
            continue
        try:
            out.add(str(ipaddress.IPv6Address(bytes.fromhex(f[0]))))
        except ValueError:
            continue
    return out


def collect_packages() -> dict:
    d: dict = {}
    if _has("dpkg-query"):
        try:
            inventory = pkgdb.versions()  # el mismo inventario que usan los demás módulos
        except pkgdb.NoAnswer:
            return d
        if inventory:
            d["manager"] = "dpkg"
            d["count"] = len(inventory)
    return d


# Revisión 0.1.2, 07-#1: se leía solo /etc/ssh/sshd_config, línea a línea, sin `Include` ni la regla de sshd «vale el
# primer valor». Ubuntu ≥ 22.04 y Debian 12/13 traen `Include /etc/ssh/sshd_config.d/*.conf` en la primera línea, y es
# ahí donde se cambia el puerto: `ssh_ports()` devolvía {22} con sshd en el 2222, la sesión del operador no se
# reconocía (su IP quedaba bloqueable), el puerto real no estaba protegido y confinar ssh.service cortaba las sesiones
# abiertas. Ahora manda lo que sshd aplica de verdad (`sshd -T`, con sus Include y sus valores por defecto) y, si no se
# puede preguntar (sin root, sin /run/sshd en la activación por socket), los ficheros con sus Include y la regla del
# primer valor hasta el primer `Match`. Se guarda mientras ningún fichero de la configuración cambie.
SSHD_DEFAULTS = {"permitrootlogin": "prohibit-password", "passwordauthentication": "yes",
                 "kbdinteractiveauthentication": "yes"}
_SSHD_KEYS = ("permitrootlogin", "passwordauthentication", "kbdinteractiveauthentication")
SSHD_CHECK_S = 10.0     # entre dos lecturas de la firma de los ficheros (la piden muchas decisiones seguidas)
_sshd_cache: dict = {"gen": None, "v": None, "checked": None}


def _ssh_port_of(listen: str) -> int | None:
    """El puerto de un `ListenAddress` (`0.0.0.0:22`, `[::]:2222`, `10.0.0.1:2200 rdomain x`); None sin puerto."""
    addr = listen.split()[0] if listen.split() else ""
    if addr.startswith("["):
        host, _, rest = addr[1:].partition("]")
        port = rest[1:] if rest.startswith(":") else ""
    elif addr.count(":") == 1:
        port = addr.partition(":")[2]
    else:
        port = ""
    return int(port) if port.isdigit() and 0 < int(port) < 65536 else None


def _sshd_from_effective(text: str) -> dict:
    d: dict = {"source": "sshd -T", "ports": []}
    for line in textlines(text):
        kw, _, val = line.strip().partition(" ")
        kw, val = kw.lower(), val.strip()
        if kw == "port" and val.isdigit():
            d["ports"].append(int(val))
        elif kw == "listenaddress" and (p := _ssh_port_of(val)):
            d["ports"].append(p)
        elif kw == "challengeresponseauthentication":   # el nombre de antes (OpenSSH < 8.7)
            d.setdefault("kbdinteractiveauthentication", val.lower())
        elif kw in _SSHD_KEYS and kw not in d:
            d[kw] = val.lower()
    return d


def _sshd_walk(path: str, depth: int = 0, seen: set | None = None, unreadable: list | None = None,
               conditional: bool = False):
    """(palabra, valor, ¿condicional?) de sshd_config con sus `Include` en su sitio. Revisión O8: como sshd, un `Match`
    vale hasta el siguiente `Match` o el FINAL DE SU FICHERO (un Match dentro de un drop-in no se come lo que sigue
    del fichero principal); lo que se incluye dentro de un Match es condicional entero. Lo que no se puede leer va a
    `unreadable`."""
    from arx.modules import integrity
    seen = set() if seen is None else seen
    if path in seen or depth > 4 or len(seen) >= 64:
        return
    seen.add(path)
    try:
        with open(path, encoding="utf-8", errors="replace", newline="\n") as f:
            lines = textlines(f.read(1 << 20))
    except FileNotFoundError:
        return
    except OSError:
        if unreadable is not None:
            unreadable.append(path)
        return
    in_match = conditional
    for line in lines:
        m = integrity._DIRECTIVE.match(line)
        if not m or line.lstrip().startswith("#"):
            continue
        kw, val = m.group(1).lower(), m.group(2).strip().strip('"')
        if kw == "match":
            in_match = True
            continue
        if kw == "include":
            for pat in val.split():
                pat = pat if os.path.isabs(pat) else os.path.join(integrity.SSHD_DIR, pat)
                for inc in sorted(glob.glob(pat)):
                    yield from _sshd_walk(inc, depth + 1, seen, unreadable, in_match)
            continue
        yield kw, val, in_match


def _sshd_from_files() -> dict | None:
    from arx.modules import integrity
    d: dict = {"source": "sshd_config", "ports": []}
    listen: list[int] = []
    unreadable: list[str] = []
    if not os.path.exists(integrity.SSHD_CONFIG):
        return None
    for kw, val, conditional in _sshd_walk(integrity.SSHD_CONFIG, unreadable=unreadable):
        if conditional:
            continue   # dentro de un Match: no es global
        if kw == "port":
            for v in val.split():
                if v.isdigit() and 0 < int(v) < 65536:
                    d["ports"].append(int(v))   # Port se acumula: cada línea es un puerto más
        elif kw == "listenaddress" and (p := _ssh_port_of(val)):
            listen.append(p)
        elif kw == "challengeresponseauthentication" and val.split():
            d.setdefault("kbdinteractiveauthentication", val.split()[0].lower())
        elif kw in _SSHD_KEYS and kw not in d:
            d[kw] = val.split()[0].lower() if val.split() else ""   # como sshd: vale el primer valor
    if unreadable:
        return None   # revisión O8: sin poder leerlo entero (sin root; en RHEL es 0600), no se inventan valores
    d["ports"] = (d["ports"] or [22]) + listen
    for kw, default in SSHD_DEFAULTS.items():
        d.setdefault(kw, default)
    return d


def sshd_settings() -> dict | None:
    """La configuración efectiva de sshd que le importa a Arx: {"ports": [...], "permitrootlogin", "passwordauthentication",
    "source"}; None si no hay sshd configurado aquí."""
    from arx.modules import integrity
    now = time.monotonic()
    checked = _sshd_cache["checked"]
    if checked is not None and 0 <= now - checked < SSHD_CHECK_S and _sshd_cache["gen"] is not None:
        return _sshd_cache["v"]
    gen = integrity._generation()
    if _sshd_cache["gen"] == gen:
        _sshd_cache["checked"] = now
        return _sshd_cache["v"]
    text = integrity._sshd_T()
    v = _sshd_from_effective(text) if text is not None else _sshd_from_files()
    if v is not None:
        v["ports"] = sorted(set(v["ports"]))
        if v.get("permitrootlogin") == "without-password":   # el nombre antiguo con el que lo escribe `sshd -T`
            v["permitrootlogin"] = "prohibit-password"
    _sshd_cache.update(gen=gen, v=v, checked=now)
    return v


def clear_sshd_cache() -> None:
    _sshd_cache.update(gen=None, v=None, checked=None)


def collect_ssh() -> dict | None:
    v = sshd_settings()
    if not v:
        return None
    d: dict = {"ports": [str(p) for p in v.get("ports") or []]}
    if v.get("permitrootlogin"):
        d["permit_root_login"] = v["permitrootlogin"]
    if v.get("passwordauthentication"):
        d["password_auth"] = v["passwordauthentication"]
    if v.get("kbdinteractiveauthentication"):
        d["kbd_interactive"] = v["kbdinteractiveauthentication"]
    d["source"] = v.get("source")
    return d


# B49: sistemas de ficheros locales donde un bit SUID da privilegios. Fuera: overlay (contenedores, llenos de
# su/passwd que no son del host), squashfs (snaps, solo lectura), red, FUSE, y todo montaje nosuid o noexec.
SUID_FILESYSTEMS = {"ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "f2fs", "jfs", "reiserfs", "bcachefs", "tmpfs"}
_SUID_SKIP = ("/proc", "/sys", "/run", "/snap", "/var/snap", "/var/lib/docker", "/var/lib/containers", "/var/lib/lxd",
              "/var/lib/incus", "/var/lib/containerd", "/var/lib/rancher/k3s/agent/containerd")
SUID_BUDGET_S = 25
SUID_CACHE_S = 60
_suid_cache: list = []
_sgid_last: list = [None]   # W6: los SGID del último recorrido (el mismo find que el SUID); None si no se supo


def suid_scope(text: str | None = None) -> list[str]:
    """Qué recorre el barrido SUID: siempre «/» (-xdev) y, además, cada sistema de ficheros local distinto,
    sin nosuid ni noexec (antes solo el raíz: un /home, /var u /opt separado quedaba sin mirar)."""
    from arx.modules.execfanwatch import _unescape
    text = (_read("/proc/self/mountinfo") or "") if text is None else text
    rows = []
    for line in textlines(text):
        fields = line.split()
        try:
            sep = fields.index("-")
            rows.append((fields[2], _unescape(fields[4]), fields[5].split(","), fields[sep + 1]))
        except (ValueError, IndexError):
            continue
    devs = {dev for dev, path, _, _ in rows if path == "/"}
    scope = ["/"]
    for dev, path, options, fstype in rows:
        if path == "/" or dev in devs or fstype not in SUID_FILESYSTEMS or "nosuid" in options \
                or "noexec" in options or any(path == p or path.startswith(p + "/") for p in _SUID_SKIP):
            continue
        devs.add(dev)
        scope.append(path)
    return scope


def suid_scan() -> tuple[list[str], list[str]] | None:
    """(alcance recorrido, binarios SUID). Caro: un presupuesto común para todo, y un minuto de caché para
    que la huella y la lista del mismo barrido no recorran el disco dos veces. None si «/» no se pudo."""
    now = time.monotonic()
    if _suid_cache and now - _suid_cache[0] < SUID_CACHE_S:
        return _suid_cache[1]
    deadline, scope, found = now + SUID_BUDGET_S, [], []
    sgid: list | None = []
    for mount in suid_scope():
        left = deadline - time.monotonic()
        if left < 1:
            break  # lo que no cupo queda fuera del alcance esta vez: no se adopta ni se acusa
        # W6: SUID y SGID en la misma pasada por disco (GNU find, con el modo); sin -printf, solo SUID como siempre
        out = _run(["find", mount, "-xdev", "-type", "f", "(", "-perm", "-4000", "-o", "-perm", "-2000", ")",
                    "-printf", "%m\t%p\\0"], timeout=max(1, int(left)))
        if out is not None:
            for line in filter(None, out.split("\0")):  # NUL: un nombre con salto de línea no parte la lista
                mode, _, path = line.partition("\t")
                try:
                    bits = int(mode, 8)
                except ValueError:
                    sgid = None
                    break
                if bits & 0o4000:
                    found.append(path)
                if bits & 0o2000 and sgid is not None:
                    sgid.append(path)
            else:
                scope.append(mount)
                continue
        out = _run(["find", mount, "-xdev", "-perm", "-4000", "-type", "f"], timeout=max(1, int(left)))
        sgid = None
        if out is None:
            if mount == "/":
                return None
            continue
        scope.append(mount)
        found += textlines(out) if out else []
    from arx.modules import containers
    memo: dict = {}      # las raíces de los contenedores en una carpeta de «/» (Incus sin btrfs ni zfs) tampoco son del host
    found, sgid = ([p for p in got if not containers.shut_store(p, memo)] if got is not None else None
                   for got in (found, sgid))
    result = (scope, sorted(set(found)))
    _sgid_last[0] = sorted(set(sgid)) if sgid is not None else None
    _suid_cache[:] = [time.monotonic(), result]
    return result


def last_sgid() -> list[str] | None:
    """Los SGID del último recorrido de suid_scan (None si no se pudieron distinguir)."""
    return _sgid_last[0]


# W6: capacidades de fichero (`setcap cap_setuid+ep /usr/bin/python3` es una puerta trasera de root que no deja bit
# SUID). Se leen del xattr en los directorios de ejecutables: un recorrido de todo el disco en Python costaría demasiado.
CAP_DIRS = ("/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/local/bin", "/usr/local/sbin", "/usr/libexec",
            # W12 (Atomic Red Team, T1548.001 «Provide the SetUID capability to a file»): `cp python3 /tmp/.p; setcap
            # cap_setuid+ep /tmp/.p` es una puerta de root sin bit SUID, y en /tmp no la miraba nadie
            "/tmp", "/var/tmp", "/dev/shm")
CAP_NAMES = ("cap_chown", "cap_dac_override", "cap_dac_read_search", "cap_fowner", "cap_fsetid", "cap_kill",
             "cap_setgid", "cap_setuid", "cap_setpcap", "cap_linux_immutable", "cap_net_bind_service",
             "cap_net_broadcast", "cap_net_admin", "cap_net_raw", "cap_ipc_lock", "cap_ipc_owner", "cap_sys_module",
             "cap_sys_rawio", "cap_sys_chroot", "cap_sys_ptrace", "cap_sys_pacct", "cap_sys_admin", "cap_sys_boot",
             "cap_sys_nice", "cap_sys_resource", "cap_sys_time", "cap_sys_tty_config", "cap_mknod", "cap_lease",
             "cap_audit_write", "cap_audit_control", "cap_setfcap", "cap_mac_override", "cap_mac_admin", "cap_syslog",
             "cap_wake_alarm", "cap_block_suspend", "cap_audit_read", "cap_perfmon", "cap_bpf", "cap_checkpoint_restore")
DANGEROUS_CAPS = {"cap_chown", "cap_dac_override", "cap_dac_read_search", "cap_fowner", "cap_setgid", "cap_setuid",
                  "cap_setpcap", "cap_sys_module", "cap_sys_rawio", "cap_sys_ptrace", "cap_sys_admin", "cap_setfcap",
                  "cap_bpf"}


def decode_caps(raw: bytes) -> list[str]:
    """Las capacidades permitidas de un xattr security.capability (vfs_cap_data v1, v2 o v3)."""
    import struct
    if len(raw) < 12:
        return []
    magic, p0 = struct.unpack_from("<II", raw, 0)
    p1 = struct.unpack_from("<I", raw, 12)[0] if (magic & 0xFF000000) >= 0x02000000 and len(raw) >= 16 else 0
    bits = p0 | p1 << 32
    return [CAP_NAMES[i] if i < len(CAP_NAMES) else f"cap_{i}" for i in range(64) if bits >> i & 1]


def caps_of(path: str) -> str | None:
    """«cap_a,cap_b» de un fichero regular (sin seguir enlaces), o None si no tiene o no se puede leer."""
    if not hasattr(os, "getxattr"):
        return None
    try:
        if not os.path.isfile(path) or os.path.islink(path):
            return None
        caps = decode_caps(os.getxattr(path, "security.capability", follow_symlinks=False))
    except OSError:
        return None
    return ",".join(caps) or None


def file_caps(dirs=CAP_DIRS) -> dict[str, str] | None:
    """{ruta: «cap_a,cap_b»} de los ejecutables con capacidades; None si este sistema no deja leer xattrs."""
    if not hasattr(os, "getxattr"):
        return None
    out: dict[str, str] = {}
    seen: set = set()
    for d in dirs:
        try:
            real = os.path.realpath(d)
            if real in seen:
                continue  # /bin → /usr/bin
            seen.add(real)
            entries = list(os.scandir(d))
        except OSError:
            continue
        for e in entries:
            try:
                if not e.is_file(follow_symlinks=False):
                    continue
                raw = os.getxattr(e.path, "security.capability", follow_symlinks=False)
            except OSError:
                continue
            caps = decode_caps(raw)
            if caps:
                out[e.path] = ",".join(caps)
    return out


def collect_users() -> dict:
    d: dict = {}
    passwd = _read("/etc/passwd")
    if passwd:
        humans = []
        for line in textlines(passwd):
            p = line.split(":")
            if len(p) >= 7:
                try:
                    uid = int(p[2])
                except ValueError:
                    continue
                if 1000 <= uid < 65534:
                    humans.append({"user": p[0], "uid": uid, "home": p[5], "shell": p[6]})
        d["human_users"] = humans
    grp = _read("/etc/group")
    if grp:
        for line in textlines(grp):
            name = line.split(":", 1)[0]
            if name in ("sudo", "admin", "wheel"):
                members = line.split(":")[3].strip()
                if members:
                    d.setdefault("sudo_members", []).extend(members.split(","))
    # SUID: «/» y los demás sistemas de ficheros donde el bit da privilegios, acotado en tiempo (B49)
    scan = suid_scan()
    if scan is not None:
        d["suid_scope"], d["suid_binaries"] = scan
    cron = [p for p in ["/etc/crontab", *glob.glob("/etc/cron.d/*")] if _read(p)]
    if cron:
        d["cron_files"] = cron
    last = _run(["last", "-n", "5", "-w"])
    if last:
        d["recent_logins"] = [l for l in textlines(last)[:5] if l.strip()]
    return d


def collect_containers() -> dict | None:
    if not _has("docker"):
        return None
    ps = _run(["docker", "ps", "--format", "{{.Names}}\t{{.Image}}\t{{.Ports}}"])
    if ps is None:
        return None
    return {"running": textlines(ps) if ps else []}


def collect_firewall() -> dict | None:
    d: dict = {}
    if _has("ufw"):
        out = _run(["ufw", "status"])
        if out:
            d["ufw"] = textlines(out)
    if not d and _has("nft"):
        from arx.modules import nftrules
        out = nftrules.host_listing(timeout=5)
        if out is not None:
            d["nftables_rules"] = len(textlines(out))
    return d or None


def collect() -> dict:
    """Ejecuta todos los colectores y arma el inventario."""
    return {
        "meta": {
            "arx_recon": 1,
            "collected_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        },
        "os": collect_os(),
        "hardware": collect_hardware(),
        "network": collect_network(),
        "ports": collect_ports(),
        "services": collect_services(),
        "packages": collect_packages(),
        "ssh": collect_ssh(),
        "users": collect_users(),
        "containers": collect_containers(),
        "firewall": collect_firewall(),
    }


# ── análisis de superficie (determinista) ────────────────────────────────────
def analyze_surface(inv: dict) -> list[dict]:
    """Hallazgos deterministas. Cada uno: {sev, area, detail, why}."""
    f: list[dict] = []

    exposed = [p for p in inv.get("ports") or [] if p.get("exposed") == "all"]
    for p in exposed:
        f.append(
            {
                "sev": "info",
                "area": tr("perimeter"),
                "detail": tr("{proto} {local} listens on all interfaces ({v})",
                             proto=p['proto'], local=p['local'], v=p['process'] or tr("unknown process")),
                "why": tr("Every exposed port is attack surface; it should be watched and its "
                          "traffic baselined."),
            }
        )

    ssh = inv.get("ssh") or {}
    # 07-#1: ahora es la configuración EFECTIVA (con sus valores por defecto), no solo lo escrito en sshd_config. root
    # con contraseña es lo grave; solo con llave (el valor por defecto de OpenSSH) se dice, sin alarmar
    root_login = str(ssh.get("permit_root_login", "")).lower()
    # revisión D5: alto solo si root entra con contraseña (yes y contraseña o teclado activos); medio, yes solo con
    # llave; bajo, solo con llave por diseño (prohibit-password, el valor por defecto de OpenSSH)
    with_password = "yes" in (str(ssh.get("password_auth", "")).lower(), str(ssh.get("kbd_interactive", "")).lower())
    if root_login in ("yes", "prohibit-password", "without-password", "forced-commands-only"):
        f.append(
            {
                "sev": ("high" if with_password else "med") if root_login == "yes" else "low",
                "area": "ssh",
                "detail": f"PermitRootLogin = {ssh['permit_root_login']}",
                "why": tr("Direct root login widens the impact of leaked credentials or brute "
                          "force."),
            }
        )
    if str(ssh.get("password_auth", "")).lower() == "yes":
        f.append(
            {
                "sev": "med",
                "area": "ssh",
                "detail": "PasswordAuthentication = yes",
                "why": tr("Enables brute force/credential stuffing; keys only is preferable."),
            }
        )

    fw = inv.get("firewall")
    ufw = (fw or {}).get("ufw", [])
    if fw is None or any("inactive" in l.lower() for l in ufw):
        f.append(
            {
                "sev": "med",
                "area": "firewall",
                "detail": tr("Firewall inactive or not detected (ufw/nftables)"),
                "why": tr("Without a firewall, every open port is exposed unfiltered."),
            }
        )

    suid = inv.get("users", {}).get("suid_binaries")
    if suid is not None and len(suid) > 30:
        f.append(
            {
                "sev": "low",
                "area": tr("users"),
                "detail": tr("{n} SUID binaries (review for excess)", n=len(suid)),
                "why": tr("Each SUID is a potential escalation path; set the baseline and watch "
                          "for changes."),
            }
        )

    hw = inv.get("hardware", {})
    if hw.get("root_used_pct", 0) >= 90:
        f.append(
            {
                "sev": "low",
                "area": "hardware",
                "detail": tr("Root disk at {root_used_pct}%", root_used_pct=hw['root_used_pct']),
                "why": tr("A full disk degrades logs and response; it may also be exfiltration/DoS."),
            }
        )

    f.sort(key=lambda x: SEV_ORDER.get(x["sev"], 9))
    return f


# ── plan de defensa base (seam para el LLM) ──────────────────────────────────
def plan_defense(inv: dict, findings: list[dict]) -> list[tuple[str, str]]:
    plan: list[tuple[str, str]] = [
        (tr("sensors"), tr("Enable osquery + auditd + Falco/eBPF: system state, syscalls and "
                        "kernel-level behavior.")),
        ("baseline", tr("Learn what is normal in processes, network, users and schedules "
                        "(conservative window) with boot integrity.")),
    ]
    homes = [u["home"] for u in inv.get("users", {}).get("human_users", [])]
    plan.append(
        ("canarios", tr("Plant honeytokens in {v} places (homes + /root) and watch access with "
                        "inotify.", v=len(homes) + 1))
    )
    plan.append(
        (tr("integrity"), tr("Watch for changes in authorized_keys, sudoers, cron and the SUID set; "
                          "alert on any change."))
    )
    exposed = [p for p in inv.get("ports") or [] if p.get("exposed") == "all"]
    if exposed:
        plan.append(
            (tr("perimeter"), tr("Monitor {n} exposed services; correlate sources and anomalous "
                              "spikes against the baseline.", n=len(exposed)))
        )
    if any(x["area"] == "firewall" for x in findings):
        plan.append(
            ("firewall", tr("Propose a default-deny firewall policy (Tier 2, needs your approval "
                            "as it may be disruptive)."))
        )
    plan.append(
        (tr("engine"), tr("The engine (LLM) will review this inventory asynchronously and refine the "
                     "plan with current threat context."))
    )
    return plan


# ── salida ───────────────────────────────────────────────────────────────────
def _line(label: str, value) -> str:
    return f"  {label:<16} {value}"


def render_console(inv: dict, findings: list[dict], plan: list[tuple[str, str]]) -> None:
    os_ = inv.get("os", {})
    hw = inv.get("hardware", {})
    net = inv.get("network", {})
    ports = inv.get("ports") or []
    users = inv.get("users", {})
    exposed = [p for p in ports if p.get("exposed") == "all"]
    highs = [f for f in findings if f["sev"] in ("crit", "high")]

    print(tr("\n╔═ Arx · initial reconnaissance ") + "═" * 34)
    print(f"║ {os_.get('distro') or os_.get('platform')}  ·  kernel {os_.get('kernel')}  ·  {os_.get('arch')}")
    print(f"║ host {os_.get('hostname')}  ·  uptime {os_.get('uptime_h', '?')} h")
    print("╚" + "═" * 64)

    print(tr("\n▸ Hardware"))
    print(_line("CPU", f"{hw.get('cpu_count')} vCPU · {hw.get('cpu_model', 'n/d')}"))
    print(_line(tr("Memory"), tr("{mem_total_gb} GB ({mem_available_gb} GB free)",
                              mem_total_gb=hw.get('mem_total_gb', '?'),
                              mem_available_gb=hw.get('mem_available_gb', '?'))))
    print(_line(tr("Root disk"), tr("{root_disk_gb} GB · {root_used_pct}% used",
                                  root_disk_gb=hw.get('root_disk_gb', '?'),
                                  root_used_pct=hw.get('root_used_pct', '?'))))

    print(tr("\n▸ Network"))
    for a in net.get("addresses", [])[:6]:
        print(_line("iface", a))
    if net.get("dns"):
        print(_line("DNS", ", ".join(net["dns"])))

    print(tr("\n▸ Listening ports ({n} · {n2} exposed on all interfaces)",
             n=len(ports), n2=len(exposed)))
    for p in ports[:15]:
        tag = _c("EXPUESTO", "high") if p["exposed"] == "all" else ("local" if p["exposed"] == "local" else "iface ")
        print(f"  [{tag}] {p['proto']:<4} {p['local']:<24} {p['process'][:40]}")
    if len(ports) > 15:
        print(tr("  … (+{v} more in the JSON)", v=len(ports) - 15))

    svcs = inv.get("services")
    if svcs is not None:
        print(tr("\n▸ Active services ({n})", n=len(svcs)))
        print("  " + ", ".join(svcs[:12]) + (f" … (+{len(svcs) - 12})" if len(svcs) > 12 else ""))

    print(tr("\n▸ Users and access"))
    print(_line(tr("Humans"), ", ".join(u["user"] for u in users.get("human_users", [])) or "n/d"))
    if users.get("sudo_members"):
        print(_line("sudo", ", ".join(sorted(set(users["sudo_members"])))))
    if users.get("suid_binaries") is not None:
        print(_line("SUID", tr("{n} binaries", n=len(users['suid_binaries']))))

    cont = inv.get("containers")
    if cont:
        print(tr("\n▸ Containers ({n} running)", n=len(cont['running'])))
        for c in cont["running"][:8]:
            print("  " + c)

    print(tr("\n▸ Attack surface: {n} findings ({n2} high priority)",
             n=len(findings), n2=len(highs)))
    for x in findings:
        print(f"  {_c(sev_label(x['sev']).ljust(8), x['sev'])} [{x['area']}] {x['detail']}")
        print(f"           ↳ {x['why']}")
    if not findings:
        print(tr("  (no deterministic findings; the engine will do the fine review)"))

    print(tr("\n▸ Proposed defense plan"))
    for area, action in plan:
        print(f"  • {area:<12} {action}")
    print()


def save_report(inv: dict, findings: list[dict], plan: list[tuple[str, str]], path: str | None) -> Path:
    from arx import config

    report = {**inv, "surface": findings, "defense_plan": [{"area": a, "action": c} for a, c in plan]}
    dest = Path(path) if path else config.state_dir() / f"recon-{inv['os'].get('hostname', 'host')}.json"
    config.write_json(dest, report)
    return dest


# ── entrada ──────────────────────────────────────────────────────────────────
def run(json_path: str | None = None, save: bool = True) -> int:
    inv = collect()
    findings = analyze_surface(inv)
    plan = plan_defense(inv, findings)
    render_console(inv, findings, plan)
    if save:
        dest = save_report(inv, findings, plan, json_path)
        print(tr("▸ Full inventory saved to: {dest}\n", dest=dest))
    return 0
