"""Arx · smbwatch — la fuerza bruta contra Samba que Samba no escribe (campo 0.1.2rc3, H4).

Con su configuración de serie, Samba 4.2x (Debian 13) no escribe ninguna línea de un inicio de sesión fallido: ni en
/var/log/samba ni en el journal. authsvc no tiene nada que leer, y 3.000 contraseñas probadas en una hora pasaban sin
un aviso. Esto lo ve sin configurar nada, en el núcleo (nftables, tabla de Arx), por dos caminos:

  · Los rechazos (R3 de la tercera revisión: SMB2 admite otro SESSION_SETUP en la misma conexión tras un fallo, así que
    una fuerza bruta no necesita una conexión por intento): cadena `smb_out`, desde output. Cada respuesta de Samba a un
    SESSION_SETUP con STATUS_LOGON_FAILURE, en una conexión completa (`ct status assured`: la IP es de verdad), pasa por
    un medidor por destino (`smbc_fail{4,6}`); la IP con más de FAIL_RATE rechazos (ráfaga FAIL_BURST) queda en
    `smbc_failhot{4,6}`. Es la prueba directa: contraseñas que no valen, contadas por el núcleo.
  · Las conexiones (las herramientas de una conexión por intento, también contra cuentas que no existen, que Samba
    convierte en invitado sin un rechazo): cadena `smb_in`, desde input. Cada conexión a los puertos de Samba (`ports`:
    los que escucha smbd y los de smb.conf, además de 139 y 445; N10) desde una IP que no es interna se cuenta UNA vez
    (su `ct id` en `smbc_seen`) cuando habla SMB (su primer mensaje lleva la firma «SMB»; R7: un monitor que solo abre y
    cierra la conexión no cuenta). El medidor por origen (`smbc_new{4,6}`) marca en `smbc_hot{4,6}` la IP que pasa de
    METER_RATE (ráfaga METER_BURST). Un núcleo sin el desplazamiento «ih» de nftables cuenta toda conexión completa.
  · La IP de cada conexión completa (de fuera de las redes internas) queda PEER_MIN minutos en `smbc_peer{4,6}`: un
    rechazo que smbprobe contó dentro de un smbd que ya salió solo vale si su IP está ahí (T1, quinta revisión).

El guardián decide con lo marcado: más de FAIL_RATE rechazos, o VERIFIED_MIN conexiones completas y cerradas en
VERIFY_WINDOW_S (conntrack), o marcada sin pausa HOT_SUSTAINED_S, es una fuerza bruta: `auth_bruteforce` alto sobre SMB,
y Tier 1 la bloquea como cualquier otra.

Lo que no cuenta: las redes internas (la oficina, los contenedores) y el /64 de las interfaces del servidor, sus
propias IP, los monitores que declaró el operador (propuesta smb-monitor:<ip>) y lo que authsvc ya dijo por los
registros. R1: una IP con un cliente de verdad (un inicio de sesión CON CUENTA: el que vio authsvc en el registro de
Samba y confirmó el núcleo, o una sesión que smbstatus da con una cuenta que no es la de invitado) necesita
EXEMPT_FACTOR veces más; una conexión abierta, anónima o sin negociar, no la hace cliente. Y ser cliente nunca anula la
marca sin pausa.

Si un set del medidor se llena (N2) o el núcleo no sabe de `ct id`, las conexiones se cuentan en conntrack directamente
(VERIFIED_MIN cerradas en FAST_WINDOW_S) y se avisa del set lleno.

Qué cuentas se probaron lo escribe Samba con su auditoría: `proposals()` ofrece activarla (y la marca de tiempo de sus
mensajes, sin la que Arx no puede anclarlos: N11).
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import subprocess
import time

from arx import obstime
from arx import config, runcmd
from arx.i18n import N_, tr
from arx.textio import textlines
from arx.statelock import serialized

PORTS = (139, 445)
CHAIN = "smb_in"
CHAIN_OUT = "smb_out"
METER_RATE = "10/minute"     # conexiones SMB sostenidas desde una IP…
METER_BURST = 20             # …o de golpe, antes de marcarla para mirarla
FAIL_RATE = "2/minute"       # rechazos de Samba (contraseña que no vale) sostenidos hacia una IP…
FAIL_BURST = 10              # …o de golpe: S7, quien se equivoca dos o tres veces (Windows prueba cada unidad) no llega
GUEST_RATE = "4/minute"      # S5: sesiones de invitado que da Samba a una IP (con `map to guest = bad password`, cada
GUEST_BURST = 20             # contraseña mala de una cuenta que existe; con «bad user», cada nombre que no existe)
FAIL_HOUR_MIN = 15           # S1: minutos por encima del medidor de rechazos en una hora (≥ 30 rechazos): bloqueo, también
                             # para una IP con clientes de verdad
METER_SIZE = 16384
HOT_SIZE = 4096
HOT_MIN = 2                  # la marca dura 2 min tras la última vez que pasó del medidor: sin pausa = sostenido
SEEN_SIZE = 65536
SEEN_MIN = 15
PEER_MIN = 60                # T1 (quinta revisión): una IP que completó una conexión a Samba, recordada una hora
VERIFIED_MIN = 20            # conexiones completas y ya cerradas: un cliente de verdad no hace esto en minutos
VERIFY_WINDOW_S = 900
FAST_WINDOW_S = 120          # contando en conntrack (sin medidor): VERIFIED_MIN cerradas en este tiempo
EXEMPT_FACTOR = 10
HOT_SUSTAINED_S = 600        # marcada sin pausa 10 min: más de METER_RATE durante todo ese tiempo
FILL_EVERY_S = 300
FILL_RATIO = 0.9
TELL_FULL_S = 3600
IH_RETRY_S = 3600            # sin «@ih» en este núcleo: se vuelve a probar cada hora
DAY_S = 86400
PORTS_MAX = 512              # conexiones recordadas por IP (lo contado)
IPS_MAX = 256
MONITORS_MAX = 64
CANDIDATES_MAX = 16
PORTS_TTL_S = 60
STATUS_TTL_S = 20
CLOSED_STATES = ("FIN_WAIT", "CLOSE_WAIT", "LAST_ACK", "TIME_WAIT", "CLOSE")
INTERNAL = {4: ("10.0.0.0/8", "127.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16"),
            6: ("::1/128", "fc00::/7", "fe80::/10")}
_OLD_SETS = ("smb_new4", "smb_new6", "smb_hot4", "smb_hot6")
_seen: dict[str, dict] = {}    # ip → {(puerto de origen, puerto local): cuándo se vio completa y cerrada}
_obs: dict[str, dict] = {}     # ip → {"hot": desde cuándo, "hot_at", "fail": desde cuándo, "fail_at"}
_probe: dict[str, list] = {}    # ip → [(cuándo, rechazos)] contados dentro de smbd (smbprobe, S4)
_shared: dict[str, list] = {}   # «ip1,ip2» → [(cuándo, rechazos)] de un smbd con clientes de varias IP (T3)
PROBE_RECENT_S = 120
_state: dict = {"fill_at": -1e9, "full_until": 0.0, "told": -1e9, "ports": None, "ports_at": -1e9, "mode": None,
                "ih_at": -1e9, "status": None, "status_at": -1e9}


def ports() -> tuple[int, ...]:
    """N10: los puertos de Samba de este servidor: 139 y 445, los que escucha smbd (su binario, no un proceso que se
    llame así) y los de `smb ports` en smb.conf."""
    now = time.monotonic()
    if _state["ports"] is not None and now - _state["ports_at"] < PORTS_TTL_S:
        return _state["ports"]
    found = set(PORTS)
    try:
        from arx.modules import recon
        for p in recon.collect_ports():
            if not str(p.get("proto") or "").startswith("tcp"):
                continue
            pids = [int(x) for x in re.findall(r'\("(?:smbd|samba)",pid=(\d+)', str(p.get("process") or ""))]
            if pids and any(_is_smbd(pid) for pid in pids):
                port = str(p.get("local") or "").rsplit(":", 1)[-1]
                if port.isdigit():
                    found.add(int(port))
    except Exception:  # noqa: BLE001 - sin la lista de puertos, los de smb.conf y los de siempre
        pass
    found |= set(conf_ports(_read(SMB_CONF) or ""))
    _state["ports"] = tuple(sorted(p for p in found if 0 < p < 65536))[:16]
    _state["ports_at"] = now
    return _state["ports"]


def _is_smbd(pid: int) -> bool:
    from arx.modules import exeid, sensors
    try:
        exe = os.readlink(f"/proc/{pid}/exe")
    except OSError:
        return False
    return exe in sensors.SMBD_EXES and not exeid.another(pid, exe)


def conf_ports(text: str) -> list[int]:
    """`smb ports` de [global] (separados por espacios o comas)."""
    in_global, out = False, []
    for line in textlines(text):
        if _SECTION_RE.match(line):
            in_global = bool(_GLOBAL_RE.match(line))
            continue
        m = re.match(r"^\s*smb\s*ports\s*=\s*(.*?)\s*$", line, re.I) if in_global else None
        if m:
            out = [int(x) for x in re.split(r"[\s,]+", m.group(1)) if x.isdigit()]
    return out


def marker(mode: str = "ih") -> str:
    return f"arx-smb5:{mode}:{METER_RATE}:{METER_BURST}:{FAIL_RATE}:{FAIL_BURST}:{GUEST_RATE}:{GUEST_BURST}:{HOT_MIN}:" \
        f"{','.join(str(p) for p in ports())}"


def served() -> bool:
    """¿Hay Samba en este servidor? Sin él, ni reglas ni lecturas."""
    import sys

    from arx.modules import sensors
    return sys.platform.startswith("linux") and any(os.path.exists(p) for p in sensors.SMBD_EXES)


def ensure_cmds(listing: str, mode: str = "ih") -> list[list[str]]:
    """Lo que falta en la tabla de Arx para los medidores (vacío si ya está como debe). `mode`: «ih» (con la firma SMB
    de los mensajes y los rechazos de Samba) o «plain» (un núcleo sin el desplazamiento «ih»: toda conexión completa)."""
    from arx.modules import response
    T = ["nft", "add", "set", "inet", "arx"]
    cmds: list[list[str]] = []
    present = f"chain {CHAIN} " in listing
    present_out = f"chain {CHAIN_OUT} " in listing
    rebuild = marker(mode) not in listing
    if rebuild:
        if present:
            cmds.append(["nft", "flush", "chain", "inet", "arx", CHAIN])
        if present_out:
            cmds.append(["nft", "flush", "chain", "inet", "arx", CHAIN_OUT])
    for old in _OLD_SETS:   # los de 0.1.2rc (contaban SYN): fuera, una vez vacía la cadena que los usaba
        if f"set {old} " in listing:
            cmds.append(["nft", "delete", "set", "inet", "arx", old])
    if "set smbc_seen " not in listing:
        cmds.append(T + ["smbc_seen", "{", "typeof", "ct", "id;", "size", f"{SEEN_SIZE};", "flags", "dynamic,timeout;",
                         "timeout", f"{SEEN_MIN}m;", "}"])
    for fam, typ in ((4, "ipv4_addr"), (6, "ipv6_addr")):
        for name, size, timeout in ((f"smbc_peer{fam}", SEEN_SIZE, f"{PEER_MIN}m"),
                                    (f"smbc_new{fam}", METER_SIZE, "2m"), (f"smbc_hot{fam}", HOT_SIZE, f"{HOT_MIN}m"),
                                    (f"smbc_fail{fam}", METER_SIZE, "2m"),
                                    (f"smbc_failhot{fam}", HOT_SIZE, f"{HOT_MIN}m"),
                                    (f"smbc_guest{fam}", METER_SIZE, "2m"),
                                    (f"smbc_guesthot{fam}", HOT_SIZE, f"{HOT_MIN}m")):
            if f"set {name} " not in listing:
                cmds.append(T + [name, "{", "type", f"{typ};", "size", f"{size};", "flags", "dynamic,timeout;",
                                 "timeout", f"{timeout};", "}"])
    if not present:
        cmds.append(["nft", "add", "chain", "inet", "arx", CHAIN])
    if f"jump {CHAIN}" not in response._nft_chain(listing, "input"):
        cmds.append(["nft", "add", "rule", "inet", "arx", "input", "jump", CHAIN])
    if mode == "ih":
        if not present_out:
            cmds.append(["nft", "add", "chain", "inet", "arx", CHAIN_OUT])
        if f"jump {CHAIN_OUT}" not in response._nft_chain(listing, "output"):
            cmds.append(["nft", "add", "rule", "inet", "arx", "output", "jump", CHAIN_OUT])
    if rebuild:
        plist = ", ".join(str(p) for p in ports())
        R = ["nft", "add", "rule", "inet", "arx", CHAIN]
        for fam, ip in ((4, "ip"), (6, "ip6")):
            cmds.append(R + [ip, "saddr", "{", ", ".join(INTERNAL[fam]), "}", "return"])
        cmds.append(R + ["tcp", "dport", "!=", "{", plist, "}", "return"])
        cmds.append(R + ["ct", "status", "assured", "ct", "id", "@smbc_seen", "return"])
        # T1: la IP que completó la conexión (lo que una dirección falsificada no puede): smbprobe solo cree a un smbd
        # que ya salió si su cliente está aquí. Regla aparte: con el set lleno, no se salta el medidor de abajo
        for fam, ip, nfp in ((4, "ip", "ipv4"), (6, "ip6", "ipv6")):
            cmds.append(R + ["meta", "nfproto", nfp, "ct", "status", "assured", "update", f"@smbc_peer{fam}", "{", ip,
                             "saddr", "}"])
        smb = ["@ih,40,24", "0x534d42"] if mode == "ih" else []   # «SMB» tras la cabecera NetBIOS y el 0xFE/0xFF
        for fam, ip, nfp in ((4, "ip", "ipv4"), (6, "ip6", "ipv6")):
            cmds.append(R + ["meta", "nfproto", nfp, "ct", "status", "assured", *smb, "add", "@smbc_seen", "{", "ct",
                             "id", "}", "update", f"@smbc_new{fam}", "{", ip, "saddr", "limit", "rate", "over",
                             METER_RATE, "burst", str(METER_BURST), "packets", "}", "update", f"@smbc_hot{fam}", "{",
                             ip, "saddr", "}"] + (["comment", f'"{marker(mode)}"'] if fam == 4 else []))
        if mode == "ih":
            O = ["nft", "add", "rule", "inet", "arx", CHAIN_OUT]
            for fam, ip in ((4, "ip"), (6, "ip6")):
                cmds.append(O + [ip, "daddr", "{", ", ".join(INTERNAL[fam]), "}", "return"])
            cmds.append(O + ["tcp", "sport", "!=", "{", plist, "}", "return"])
            # SMB2: firma 0xFE «SMB», Status = STATUS_LOGON_FAILURE (0xC000006D, en little endian), Command =
            # SESSION_SETUP (1): la respuesta de Samba a una contraseña que no vale
            for fam, ip, nfp in ((4, "ip", "ipv4"), (6, "ip6", "ipv6")):
                cmds.append(O + ["meta", "nfproto", nfp, "ct", "status", "assured", "@ih,32,32", "0xfe534d42",
                                 "@ih,96,32", "0x6d0000c0", "@ih,128,16", "0x0100", "update", f"@smbc_fail{fam}", "{",
                                 ip, "daddr", "limit", "rate", "over", FAIL_RATE, "burst", str(FAIL_BURST), "packets",
                                 "}", "update", f"@smbc_failhot{fam}", "{", ip, "daddr", "}"])
            # S5: Status = 0, Command = SESSION_SETUP y SessionFlags = IS_GUEST (en 4 + 64 + 2 bytes): una sesión de
            # invitado que Samba dio en lugar de un rechazo
            for fam, ip, nfp in ((4, "ip", "ipv4"), (6, "ip6", "ipv6")):
                cmds.append(O + ["meta", "nfproto", nfp, "ct", "status", "assured", "@ih,32,32", "0xfe534d42",
                                 "@ih,96,32", "0x0", "@ih,128,16", "0x0100", "@ih,560,16", "0x0100", "update",
                                 f"@smbc_guest{fam}", "{", ip, "daddr", "limit", "rate", "over", GUEST_RATE, "burst",
                                 str(GUEST_BURST), "packets", "}", "update", f"@smbc_guesthot{fam}", "{", ip, "daddr",
                                 "}"])
    return cmds


def ensure(listing: str | None = None, run=None, now: float | None = None) -> bool:
    """Los medidores en su sitio: con la firma SMB y los rechazos («ih») si el núcleo lo admite; si no, toda conexión
    completa («plain»), y se vuelve a probar «ih» cada IH_RETRY_S."""
    from arx.modules import response
    run = run or (lambda c: response._run_nft_cmds(c, own=True))
    if listing is None:
        listing = response._table_listing()
    if not listing:
        return False
    mono = time.monotonic() if now is None else now
    modes = ["ih", "plain"] if _state.get("mode") != "plain" or mono - _state["ih_at"] >= IH_RETRY_S else ["plain"]
    for mode in modes:
        cmds = ensure_cmds(listing, mode)
        if not cmds:
            _state["mode"] = mode
            return True
        if mode == "ih" and _state.get("mode") == "plain":
            _state["ih_at"] = mono
        if run(cmds):
            _state["mode"] = mode
            return True
        if mode == "ih":
            _state["ih_at"] = mono
            listing = response._table_listing() or listing
    return False


def _ips(els, cap: int = HOT_SIZE) -> list[str]:
    out = []
    if not isinstance(els, list):
        return out
    for e in els[:cap]:
        key = e.get("key")
        try:
            if key and len(key) in (4, 16):
                out.append(str(ipaddress.ip_address(key)))
        except ValueError:
            continue
    return out


def hot(read=None) -> list[str]:
    """Las IP que el medidor de conexiones del núcleo tiene marcadas ahora."""
    from arx.modules import nftnl
    read = read or nftnl.set_elements
    return [ip for fam in (4, 6) for ip in _ips(read(f"smbc_hot{fam}"))]


def failing(read=None) -> list[str]:
    """Las IP a las que Samba rechaza contraseñas por encima de FAIL_RATE, según el núcleo."""
    from arx.modules import nftnl
    read = read or nftnl.set_elements
    return [ip for fam in (4, 6) for ip in _ips(read(f"smbc_failhot{fam}"))]


def guests(read=None) -> list[str]:
    """S5: las IP a las que Samba da sesiones de invitado por encima de GUEST_RATE, según el núcleo."""
    from arx.modules import nftnl
    read = read or nftnl.set_elements
    return [ip for fam in (4, 6) for ip in _ips(read(f"smbc_guesthot{fam}"))]


def peers(read=None) -> set[str]:
    """T1: las IP que completaron una conexión a Samba en la última hora (el núcleo, `smbc_peer`)."""
    from arx.modules import nftnl
    read = read or nftnl.set_elements
    return {ip for fam in (4, 6) for ip in _ips(read(f"smbc_peer{fam}"), SEEN_SIZE)}


def fill(read=None) -> dict[str, tuple[int, int]]:
    """{set: (elementos, tamaño)} de los sets del medidor que están casi llenos (FILL_RATIO)."""
    from arx.modules import nftnl
    read = read or nftnl.set_elements
    out = {}
    for name, size in (("smbc_seen", SEEN_SIZE), ("smbc_peer4", SEEN_SIZE), ("smbc_peer6", SEEN_SIZE),
                       ("smbc_new4", METER_SIZE), ("smbc_new6", METER_SIZE),
                       ("smbc_hot4", HOT_SIZE), ("smbc_hot6", HOT_SIZE), ("smbc_fail4", METER_SIZE),
                       ("smbc_fail6", METER_SIZE), ("smbc_guest4", METER_SIZE), ("smbc_guest6", METER_SIZE)):
        els = read(name)
        if isinstance(els, list) and len(els) >= FILL_RATIO * size:
            out[name] = (len(els), size)
    return out


def own_nets(own: set[str]) -> list:
    """N3: el /64 de cada IPv6 global del servidor (su red local, aunque no sea privada)."""
    out = []
    for ip in own:
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if a.version == 6 and a.is_global:
            out.append(ipaddress.ip_network(f"{a}/64", strict=False))
    return out


def observe(flows: list[dict], ips: set[str] | None, local: set[str]) -> tuple[dict, dict]:
    """({ip: {(sport, dport)}} de las conexiones a Samba completas (ASSURED) y ya cerradas, {ip: {(sport, dport)}} de las
    que siguen abiertas), de esas IP (o de todas, con None) hacia este servidor."""
    closed: dict[str, set] = {}
    opened: dict[str, set] = {}
    want = set(ports())
    for fl in flows:
        src = str(fl.get("src") or "").removeprefix("::ffff:")
        if (ips is not None and src not in ips) or fl.get("proto") != "tcp" or fl.get("dport") not in want \
                or not fl.get("assured") or (local and str(fl.get("dst") or "").removeprefix("::ffff:") not in local):
            continue
        key = (int(fl.get("sport") or 0), int(fl.get("dport") or 0))
        if fl.get("state") in CLOSED_STATES:
            closed.setdefault(src, set()).add(key)
        elif fl.get("state") == "ESTABLISHED":
            opened.setdefault(src, set()).add(key)
    return closed, opened


def completed(flows: list[dict], ips: set[str], local: set[str]) -> dict[str, set[int]]:
    """{ip: puertos de origen} de las conexiones a Samba de esas IP completas y ya cerradas."""
    return {ip: {k[0] for k in keys} for ip, keys in observe(flows, ips, local)[0].items()}


def _skip(ip: str, own: set[str], logged: set[str], nets: list | None = None) -> bool:
    from arx.modules import authsvc
    if ip in own or ip in logged or authsvc._internal(ip, own):   # (también su /64: authsvc)
        return True
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return True
    return any(a in n for n in (nets if nets is not None else own_nets(own)))


def _in(ip: str, nets: list) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a in n for n in nets)


# ── R1: quién es cliente ──────────────────────────────────────────────────────
_ANON = {"", "nobody", "guest", "anonymous", "nfsnobody"}


def _guest_account() -> str:
    m = re.search(r"^\s*guest\s*account\s*=\s*(\S+)", _read(SMB_CONF) or "", re.I | re.M)
    return m.group(1).lower() if m else "nobody"


def parse_status(text: str) -> dict[str, set[str]]:
    """{ip: cuentas} de las sesiones de `smbstatus -b` (JSON de Samba ≥ 4.16, o su tabla de texto)."""
    out: dict[str, set[str]] = {}
    try:
        j = json.loads(text)
    except ValueError:
        j = None
    if isinstance(j, dict):
        for sess in (j.get("sessions") or {}).values():
            if not isinstance(sess, dict):
                continue
            ip = str(sess.get("remote_machine") or "").strip("[]")
            if sess.get("uid") in (65534, "65534"):
                continue
            out.setdefault(ip, set()).add(str(sess.get("username") or "").lower())
        return out
    for line in textlines(text):
        m = re.match(r"^\s*\d+\s+(\S+)\s+\S+\s+(\S+)\s+\(ip(?:v4|v6):", line)
        if m:
            out.setdefault(m.group(2).strip("[]"), set()).add(m.group(1).lower())
    return out


def account_sessions(run=None, now: float | None = None) -> dict[str, set[str]]:
    """{ip: cuentas} con una sesión de Samba abierta CON CUENTA (ni anónima ni de invitado), según smbstatus. Se
    pregunta solo cuando hay que decidir, y como mucho cada STATUS_TTL_S."""
    mono = time.monotonic() if now is None else now
    if _state["status"] is not None and mono - _state["status_at"] < STATUS_TTL_S:
        return _state["status"]
    run = run or runcmd.run
    tool = runcmd.tool("smbstatus") or "/usr/bin/smbstatus"
    text = ""
    for argv in ([tool, "-b", "--json"], [tool, "-b"]):
        try:
            r = run(argv, capture_output=True, text=True, timeout=15)
        except (OSError, subprocess.TimeoutExpired):
            continue
        if r.returncode == 0 and (r.stdout or "").strip():
            text = r.stdout
            break
    anon = _ANON | {_guest_account()}
    got = {ip: users - anon for ip, users in parse_status(text).items()}
    _state.update(status={ip: u for ip, u in got.items() if u}, status_at=mono)
    return _state["status"]


# ── R7: los monitores que declaró el operador ─────────────────────────────────
MONITORS = "smb-monitors.json"


def _monitors_path():
    return config.state_dir() / MONITORS


def monitors() -> list[str]:
    st = config.read_json(_monitors_path(), {}) or {}
    return [str(x) for x in (st.get("monitors") or [])][:MONITORS_MAX]


def monitor_nets() -> list:
    out = []
    for m in monitors():
        try:
            out.append(ipaddress.ip_network(ipaddress.ip_address(m)))   # S6: direcciones sueltas
        except ValueError:
            continue
    return out


@serialized("smbwatch_monitors")
def _note_candidate(ip: str, now: float) -> None:
    """Una IP que se dijo solo por sus conexiones (sin un rechazo de Samba): si es un monitor, se puede declarar."""
    st = config.read_json(_monitors_path(), {}) or {}
    cand = {k: v for k, v in (st.get("candidates") or {}).items() if now - float(v) < DAY_S * 7}
    cand[ip] = now
    while len(cand) > CANDIDATES_MAX:
        cand.pop(min(cand, key=cand.get))
    st["candidates"] = cand
    try:
        config.write_json(_monitors_path(), st)
    except OSError:
        pass


def _fill_check(now: float, read) -> list[dict]:
    if now - _state["fill_at"] < FILL_EVERY_S:
        return []
    _state["fill_at"] = now
    full = fill(read)
    if not full:
        return []
    _state["full_until"] = now + 2 * FILL_EVERY_S
    if now - _state["told"] < TELL_FULL_S:
        return []
    _state["told"] = now
    what = ", ".join(f"{n} {c}/{z}" for n, (c, z) in sorted(full.items()))
    return [{"sev": "med", "kind": "saturation",
             "detail": tr("Samba connection counter almost full ({what}): Arx counts Samba connections from the "
                          "kernel's connection table until it empties", what=what),
             "why": tr("many addresses completing connections at once fill the counter; Arx keeps counting from the "
                       "connection table meanwhile"),
             "target": {"service": "smb", "sets": sorted(full)},
             "fp_key": "saturation|smbwatch"}]


def _continuous(obs: dict, key: str, on: bool, now: float) -> float | None:
    """Desde cuándo está marcada sin pausa (vista en cada barrido, sin huecos de más que su caducidad), o None."""
    if not on:
        obs[key] = None
        return None
    if not obs.get(key) or now - float(obs.get(key + "_at") or 0) > HOT_MIN * 60 + 60:
        obs[key] = now
    obs[key + "_at"] = now
    return obs[key]


def _GUEST_WHY() -> str:
    return tr("the kernel counted the guest sessions Samba gave instead of a refusal (map to guest): wrong passwords of "
              "existing accounts, or names that do not exist")


def _PROBE_WHY() -> str:
    return tr("Samba's refusals were counted inside smbd, where they are decided, whatever way its answers travel")


def _probe_counts(now: float, probe_fn=None, read=None) -> tuple[dict, dict]:
    """({ip: (rechazos en PROBE_RECENT_S, en una hora)}, lo mismo de cada «ip1,ip2»: un proceso smbd con clientes de
    varias IP, T3), contados dentro de smbd (smbprobe)."""
    if probe_fn is None:
        from arx.modules import smbprobe
        got = smbprobe.take(set(ports()), assured=lambda: peers(read)) if smbprobe.ensure() else ({}, {})
    else:
        got = probe_fn()
    ips, shared = got if isinstance(got, tuple) else (got, {})
    res = []
    for mem, new in ((_probe, ips), (_shared, shared)):
        for key, n in (new or {}).items():
            mem.setdefault(key, []).append((now, int(n)))
        out = {}
        for key in list(mem):
            mem[key] = [(t, n) for t, n in mem[key] if now - t < 3600][-512:]
            if not mem[key]:
                del mem[key]
                continue
            out[key] = (sum(n for t, n in mem[key] if now - t < PROBE_RECENT_S), sum(n for _t, n in mem[key]))
        while len(mem) > IPS_MAX:
            mem.pop(next(iter(mem)))
        res.append(out)
    return res[0], res[1]


def sweep(now: float | None = None, flows=None, read=None, local=None, accepted=None, logged=None,
          ensure_fn=None, status_fn=None, probe_fn=None) -> list[dict]:
    """Los medidores en su sitio, lo que marcó el núcleo (o, sin medidor, lo contado en conntrack) y la decisión."""
    from arx.modules import authsvc, ctdump, recon, response
    if not served() or not (response._is_linux_root() and response._nft_available()):
        return []
    now = obstime.steady() if now is None else now   # C2-4: ventanas de recuento sin saltos de la pared
    metered = bool((ensure_fn or ensure)())
    out = _fill_check(now, read) if metered else []
    by_ct = not metered or now < _state["full_until"]
    nft_hot = set(hot(read)) if metered else set()
    fail_hot = set(failing(read)) if metered else set()
    failing_nft = set(fail_hot)
    guest_hot = set(guests(read)) if metered else set()
    probe, shared = _probe_counts(now, probe_fn, read)
    if probe_fn is None:   # el aviso de un smbd principal que no se admite (smbprobe.main_trust)
        from arx.modules import smbprobe
        out += smbprobe.findings()
    fail_hot |= {ip for ip, (recent, _hour) in probe.items() if recent >= FAIL_BURST} | guest_hot
    long_fail = {ip for ip, (_recent, hour) in probe.items() if hour >= FAIL_HOUR_MIN * 2}
    for ip in [k for k, v in _seen.items() if not any(now - t <= VERIFY_WINDOW_S for t in v.values())]:
        del _seen[ip]
    for ip in [k for k in _obs if k not in nft_hot and k not in fail_hot and k not in _seen and
               not (_obs[k].get("fail_min"))]:
        del _obs[ip]
    shared_due = {k: v for k, v in shared.items() if v[0] >= FAIL_BURST or v[1] >= FAIL_HOUR_MIN * 2}
    if not nft_hot and not fail_hot and not long_fail and not by_ct and not shared_due:
        return out
    own = set(recon.local_ips()) if local is None else set(local)
    logged = authsvc.fired_ips("smb", now) if logged is None else set(logged)
    nets, mons = own_nets(own), monitor_nets()
    for key, (recent, hour) in shared_due.items():   # T3: se avisa, sin bloquear a ninguna
        ips = [ip for ip in key.split(",") if not _skip(ip, own, logged, nets)]
        if ips:
            out.append(finding_shared(ips, max(recent, hour)))
    # R7: un monitor declarado no cuenta por sus conexiones; sus rechazos, sí
    marked = {ip for ip in nft_hot if not _in(ip, mons)} | set(fail_hot) | long_fail
    marked = {ip for ip in marked if not _skip(ip, own, logged, nets)}
    if by_ct:
        flows = ctdump.flows() if flows is None else flows
        for ip, keys in observe(flows, None, own)[0].items():
            if _skip(ip, own, logged, nets) or _in(ip, mons):
                continue
            mem = _seen.setdefault(ip, {})
            for k in keys:
                mem.setdefault(k, now)
            if sum(1 for t in mem.values() if now - t <= FAST_WINDOW_S) >= VERIFIED_MIN:
                marked.add(ip)
    if not marked:
        return out
    accepted = authsvc.accepted_smb(now) if accepted is None else set(accepted)
    flows = ctdump.flows() if flows is None else flows
    closed, _opened = observe(flows, marked, own)
    status = None
    for ip in marked:
        obs = _obs.setdefault(ip, {})
        monitor = _in(ip, mons)
        hot_since = _continuous(obs, "hot", ip in nft_hot and not monitor, now)
        fail_since = _continuous(obs, "fail", ip in fail_hot, now)
        minute = int(now // 60)
        fmin = [m for m in (obs.get("fail_min") or []) if minute - m < 60]
        if ip in fail_hot and minute not in fmin:
            fmin.append(minute)
        obs["fail_min"] = fmin
        mem = _seen.setdefault(ip, {})
        for k in closed.get(ip, set()):
            mem.setdefault(k, now)
        for k in [k for k, t in mem.items() if now - t > VERIFY_WINDOW_S]:
            del mem[k]
        while len(mem) > PORTS_MAX:
            mem.pop(next(iter(mem)))
        # marcada sin pausa: más de su medidor durante HOT_SUSTAINED_S, sea quien sea (R1: un cliente no lo anula)
        if fail_since is not None and now - fail_since >= HOT_SUSTAINED_S:
            out.append(finding_fails(ip, minutes=int((now - fail_since) // 60)))
            continue
        if hot_since is not None and now - hot_since >= HOT_SUSTAINED_S:
            out.append(finding(ip, len(mem), minutes=int((now - hot_since) // 60)))
            if fail_since is None:
                _note_candidate(ip, now)
            continue
        due_conns = len(mem) >= VERIFIED_MIN and not monitor
        if fail_since is None and not due_conns and \
                max(2 * len(fmin), probe.get(ip, (0, 0))[1]) < FAIL_HOUR_MIN * 2:
            continue
        if status is None:
            status = (status_fn or account_sessions)()
        client = ip in accepted or bool(status.get(ip))   # R1: un inicio de sesión con cuenta, no una conexión abierta
        hour_fails = max(2 * len(fmin), probe.get(ip, (0, 0))[1])   # rechazos en la última hora
        src = _PROBE_WHY() if ip in probe else (_GUEST_WHY() if ip in guest_hot and ip not in failing_nft else "")
        if fail_since is not None or hour_fails >= FAIL_HOUR_MIN * 2:
            if fail_since is not None and not client:
                out.append(finding_fails(ip, source=src))
            elif hour_fails >= FAIL_HOUR_MIN * 2:   # S1: con pausas o sin ellas, lo que suma en una hora bloquea
                out.append(finding_fails(ip, hour=hour_fails, source=src))
            else:   # S1: con clientes de verdad detrás, se avisa siempre; se bloquea si sigue sumando
                out.append(finding_fails(ip, client=True, source=src))
        elif due_conns and len(mem) >= VERIFIED_MIN * (EXEMPT_FACTOR if client else 1):
            out.append(finding(ip, len(mem)))
            if fail_since is None:
                _note_candidate(ip, now)
    while len(_seen) > IPS_MAX:
        _seen.pop(next(iter(_seen)))
    while len(_obs) > IPS_MAX:
        _obs.pop(next(iter(_obs)))
    return out


def finding(ip: str, n: int, minutes: int = 0) -> dict:
    if minutes:
        detail = tr("{ip} kept completing connections to Samba (SMB) for {m} minutes, more than {rate}, with no login "
                    "accepted from there: one connection per password tried", ip=ip, m=minutes, rate=METER_RATE)
    else:
        detail = tr("{n} connections to Samba (SMB) from {ip} completed and closed within minutes, with no login "
                    "accepted from there: one connection per password tried", n=n, ip=ip)
    return {"sev": "high", "kind": "auth_bruteforce", "detail": detail,
            "why": tr("brute force against SMB: the kernel counted the connections (complete TCP handshakes, which a "
                      "forged address cannot do)"),
            "target": {"ip": ip, "service": "smb", "fails": n, "user": "?", "kernel": True},
            "fp_key": f"auth_bruteforce|smb-conn|{ip}"}


def finding_fails(ip: str, minutes: int = 0, hour: int = 0, client: bool = False, source: str = "") -> dict:
    if minutes:
        detail = tr("Samba refused passwords from {ip} for {m} minutes, more than {rate}: a password tried again and "
                    "again", ip=ip, m=minutes, rate=FAIL_RATE)
    elif hour:
        detail = tr("Samba refused at least {n} passwords from {ip} in the last hour, with pauses or without: it keeps "
                    "trying", n=hour, ip=ip)
    elif client:
        detail = tr("Samba refused more than {burst} passwords from {ip} in a short time; logins with an account are "
                    "also accepted from there", burst=FAIL_BURST, ip=ip)
    else:
        detail = tr("Samba refused more than {burst} passwords from {ip} in a short time: a brute force against SMB",
                    burst=FAIL_BURST, ip=ip)
    why = source or tr("the kernel counted Samba's refusals (STATUS_LOGON_FAILURE) on complete connections, also when "
                       "several passwords go through the same connection")
    target = {"ip": ip, "service": "smb", "fails": hour or FAIL_BURST, "user": "?", "kernel": True}
    if client:
        target["client"] = True   # policy: se avisa sin bloquear (sus usuarios de verdad se quedarían fuera)
    return {"sev": "high", "kind": "auth_bruteforce", "detail": detail, "why": why, "target": target,
            "fp_key": f"auth_bruteforce|smb-fail{'-client' if client else ''}|{ip}"}


def finding_shared(ips: list[str], n: int) -> dict:
    """T3: rechazos contados dentro de un smbd que atiende a clientes de varias IP (multicanal): no se sabe cuál."""
    return {"sev": "high", "kind": "auth_bruteforce",
            "detail": tr("Samba refused {n} passwords in one smbd process that can serve a client's connections "
                         "from several addresses (now {ips}): it is not known which address sent them", n=n,
                         ips=", ".join(ips)),
            "why": tr("Samba's refusals were counted inside smbd, by process: with multichannel, one process serves "
                      "a client's connections from several addresses"),
            "target": {"ip": ips[0], "ips": ips, "service": "smb", "fails": n, "user": "?", "kernel": True,
                       "shared": True},
            "fp_key": f"auth_bruteforce|smb-fail-shared|{','.join(ips)}"}


# ── la propuesta: que Samba diga qué cuentas se probaron ──────────────────────
# Preparada para proposals.py (la pista «respuesta» lo está cambiando; se engancha cuando entre):
#   · all_proposals():        + smbwatch.proposals()
#   · run("list"):            applied += smbwatch.applied()
#   · run("apply"/"revert"):  si pid in smbwatch.PIDS → smbwatch.apply(pid) / smbwatch.revert(pid)
PID = "smb-auth-audit"
PIDS = (PID,)
SMB_CONF = "/etc/samba/smb.conf"
AUDIT = "auth_audit:3"
STATE = "smb-audit.json"
_MARK = "# Arx: login auditing approved by the operator. Undo it with: arx proposals revert smb-auth-audit"
_GLOBAL_RE = re.compile(r"^\s*\[global\]\s*$", re.I)
_SECTION_RE = re.compile(r"^\s*\[[^\]]+\]\s*$")
_LEVEL_RE = re.compile(r"^(\s*(?:log|debug)\s*level\s*=\s*)(.*?)\s*$", re.I)
_STAMP_RE = re.compile(r"^(\s*(?:debug\s*timestamp|timestamp\s*logs)\s*=\s*)(.*?)\s*$", re.I)
TITLE = N_("Samba: write every login attempt, with the time and source of each message, so Arx knows which accounts "
           "were tried (log level = 1 auth_audit:3)")


def _state_path():
    return config.state_dir() / STATE


def _read(path: str) -> str | None:
    try:
        with open(path, encoding="utf-8", errors="replace", newline="\n") as f:
            return f.read(1 << 20)
    except OSError:
        return None


def audited(text: str) -> bool:
    """¿Escribe ya Samba sus inicios de sesión? auth_audit o auth_json_audit en el log level de [global], o un nivel
    global de 3 o más (que ya escribe los fallos y los aciertos)."""
    in_global = False
    for line in textlines(text):
        if _SECTION_RE.match(line):
            in_global = bool(_GLOBAL_RE.match(line))
            continue
        m = _LEVEL_RE.match(line) if in_global else None
        if not m:
            continue
        words = m.group(2).split()
        if any(re.fullmatch(r"auth_(?:json_)?audit:[2-9]\S*", w) for w in words):
            return True
        if words and words[0].isdigit() and int(words[0]) >= 3:
            return True
    return False


def stamped(text: str) -> bool:
    """N11: ¿escribe Samba la cabecera de cada mensaje (`debug timestamp`, sí por defecto)? Sin ella no hay nada con
    lo que anclar un mensaje de autenticación, y Arx no lee su texto."""
    in_global, ok = False, True
    for line in textlines(text):
        if _SECTION_RE.match(line):
            in_global = bool(_GLOBAL_RE.match(line))
            continue
        m = _STAMP_RE.match(line) if in_global else None
        if m:
            ok = m.group(2).strip().lower() not in ("no", "false", "0", "off")
    return ok


# S4/S5 (cuarta revisión): lo que se cambia de una línea que ya está (lo de serie es lo seguro): `map to guest = bad
# password` convierte una contraseña mala de una cuenta que existe en una sesión de invitado (sin un rechazo que
# contar): «bad user» (lo de Debian y Ubuntu); SMB1 (desactivado de serie desde Samba 4.11): SMB2_02
_GUEST_RE = re.compile(r"^(\s*map\s*to\s*guest\s*=\s*)(.*?)\s*$", re.I)
_MINPROTO_RE = re.compile(r"^(\s*(?:server\s*)?min\s*protocol\s*=\s*)(.*?)\s*$", re.I)
_SMB1 = ("core", "coreplus", "lanman1", "lanman2", "nt1")
_FIXES = (("guest", _GUEST_RE, lambda v: v.replace(" ", "").lower() == "badpassword", "bad user"),
          ("smb1", _MINPROTO_RE, lambda v: v.strip().lower() in _SMB1, "SMB2_02"))


def _global_values(text: str, rx) -> list[str]:
    in_global, out = False, []
    for line in textlines(text):
        if _SECTION_RE.match(line):
            in_global = bool(_GLOBAL_RE.match(line))
            continue
        m = rx.match(line) if in_global else None
        if m:
            out.append(m.group(2))
    return out


def needs(text: str) -> list[str]:
    """Lo que le falta a smb.conf para que Arx lea y cuente los inicios de sesión: «audit» (la auditoría), «stamp»
    (N11: la cabecera de cada mensaje), «guest» (S5: `map to guest = bad password`) y «smb1» (S4: SMB1 habilitado)."""
    out = [w for w, ok in (("audit", audited(text)), ("stamp", stamped(text))) if not ok]
    for name, rx, bad, _new in _FIXES:
        if any(bad(v) for v in _global_values(text, rx)):
            out.append(name)
    return out


MONITOR_PREFIX = "smb-monitor:"


def owns(pid: str) -> bool:
    """¿Es una propuesta de smbwatch? (proposals.py despacha por aquí)."""
    return str(pid) in PIDS or str(pid).startswith(MONITOR_PREFIX)


def applied(conf: str = SMB_CONF) -> list[str]:
    audit = [PID] if (config.read_json(_state_path(), {}) or {}).get("applied") and _MARK in (_read(conf) or "") \
        else []
    return audit + [MONITOR_PREFIX + m for m in monitors()]


def _monitor_proposals() -> list[dict]:
    """R7: las IP que smbwatch dijo solo por sus conexiones (sin un rechazo de Samba): si alguna es un monitor de la
    casa que habla SMB a menudo, el operador la declara y deja de contar."""
    st = config.read_json(_monitors_path(), {}) or {}
    have = set(monitors())
    out = []
    for ip in sorted(st.get("candidates") or {}):
        if ip in have:
            continue
        out.append({"id": MONITOR_PREFIX + ip, "kind": "posture",
                    "title": tr("Samba: {ip} is a monitor of yours (it opens many connections with no failed login): "
                                "Arx stops counting its connections", ip=ip),
                    "why": tr("Arx said it opens connections to Samba very often; failed logins from it are still "
                              "counted and blocked"),
                    "notes": [tr("undo with:  arx proposals revert {pid}", pid=MONITOR_PREFIX + ip)]})
    return out


def proposals(conf: str = SMB_CONF) -> list[dict]:
    text = _read(conf)
    if not served() or text is None:
        return []
    mons = _monitor_proposals()
    if applied(conf)[:1] == [PID]:
        return mons
    want = needs(text)
    if not want:
        return mons
    if "guest" in want or "smb1" in want:
        why = tr("with map to guest = bad password a wrong password of an existing account becomes a guest session, and "
                 "SMB1 is the oldest and weakest dialect: Arx turns both to what Samba does by default, so every wrong "
                 "password is refused and counted")
    elif want == ["stamp"]:
        why = tr("Samba writes its messages without their header (debug timestamp = no): with it, Arx reads which "
                 "accounts were tried, besides blocking a brute force by its connections")
    else:
        why = tr("with its configuration Samba does not write failed logins: Arx blocks a brute force by its "
                 "connections; with this, it also names the accounts that were tried")
    lines = ([f"log level … {AUDIT}"] if "audit" in want else []) + (["debug timestamp = yes"] if "stamp" in want else []) \
        + (["map to guest = bad user"] if "guest" in want else []) + (["server min protocol = SMB2_02"]
                                                                      if "smb1" in want else [])
    return [{"id": PID, "kind": "posture", "title": tr(TITLE), "why": why,
             "notes": [tr("in [global] of {conf}: {lines}; undo with:  arx proposals revert {pid}", conf=conf,
                          lines=" · ".join(lines), pid=PID)]}] + mons


def edited(text: str) -> tuple[str, list] | None:
    """(smb.conf con lo que falta, [la línea de antes de cada cambio, o None si se añadió]) o None si no hay [global].
    Samba no admite comentarios al final de una línea: la marca va en la suya, justo delante de cada línea que cambia."""
    want = needs(text)
    lines = textlines(text, keepends=True)
    start = next((i for i, ln in enumerate(lines) if _GLOBAL_RE.match(ln)), None)
    if start is None:
        return None
    end = next((i for i in range(start + 1, len(lines)) if _SECTION_RE.match(lines[i])), len(lines))
    olds: list = []
    new_lines = lines[:start + 1]
    level_done = "audit" not in want
    for i in range(start + 1, end):
        ln = lines[i]
        m = _LEVEL_RE.match(ln)
        if m and not level_done:
            olds.append(ln if ln.endswith("\n") else ln + "\n")
            new_lines += [f"   {_MARK}\n", f"{m.group(1)}{m.group(2)} {AUDIT}\n"]
            level_done = True
            continue
        t = _STAMP_RE.match(ln)
        if t and "stamp" in want and t.group(2).strip().lower() in ("no", "false", "0", "off"):
            olds.append(ln if ln.endswith("\n") else ln + "\n")
            new_lines += [f"   {_MARK}\n", f"{t.group(1)}yes\n"]
            continue
        fixed = False
        for name, rx, bad, value in _FIXES:
            f = rx.match(ln)
            if f and name in want and bad(f.group(2)):
                olds.append(ln if ln.endswith("\n") else ln + "\n")
                new_lines += [f"   {_MARK}\n", f"{f.group(1)}{value}\n"]
                fixed = True
                break
        if not fixed:
            new_lines.append(ln)
    if not level_done:
        new_lines[start + 1:start + 1] = [f"   {_MARK}\n", f"   log level = 1 {AUDIT}\n"]
        olds.insert(0, None)
    return "".join(new_lines + lines[end:]), olds


def restored(text: str, old) -> str:
    """smb.conf como estaba: fuera cada marca, y la línea que la sigue vuelve a ser la de antes (o se quita). `old`: la
    lista de `edited` (o una sola línea, del estado de antes de N11)."""
    olds = list(old) if isinstance(old, list) else [old]
    out, after_mark, k = [], False, 0
    for ln in textlines(text, keepends=True):
        if _MARK in ln:
            after_mark = True
            continue
        if after_mark:
            after_mark = False
            prev = olds[k] if k < len(olds) else None
            k += 1
            if prev is not None:
                out.append(prev)
            continue
        out.append(ln)
    return "".join(out)


def _write(path: str, text: str) -> None:
    """Escritura atómica con los permisos de siempre; lo que escribe Arx por una propuesta aprobada no es un cambio
    ajeno para la vigilancia de integridad (como el drop-in de sshd)."""
    tmp = f"{path}.arx-new"
    st = os.stat(path)
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(text)
    os.chmod(tmp, st.st_mode & 0o7777)
    try:
        os.chown(tmp, st.st_uid, st.st_gid)
    except OSError:
        pass
    try:
        from arx.modules import integrity
        integrity.register_own(path, text)
    except Exception:  # noqa: BLE001 - sin poder anotarlo, la vigilancia lo dirá
        pass
    os.replace(tmp, path)


def _check(conf: str, run=None) -> bool:
    """testparm acepta el fichero y lee su log level (testparm solo enseña el nivel global, no el de cada clase: lo que
    se escribió lo dice el propio fichero)."""
    run = run or runcmd.run
    tp = runcmd.tool("testparm") or "/usr/bin/testparm"
    try:
        r = run([tp, "-s", "--parameter-name=log level", conf], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return False
    level = textlines((r.stdout or "").strip())
    return r.returncode == 0 and bool(level) and level[-1].split()[:1] != [] and level[-1].split()[0].isdigit() \
        and not needs(_read(conf) or "")


def _reload(run=None) -> bool:
    run = run or runcmd.run
    for argv in (["smbcontrol", "smbd", "reload-config"], ["systemctl", "reload", "smbd"]):
        try:
            if run(argv, capture_output=True, text=True, timeout=30).returncode == 0:
                return True
        except (OSError, subprocess.TimeoutExpired):
            continue
    return False


@serialized("smbwatch_monitors")
def _monitor_apply(pid: str, add: bool) -> str:
    from arx.modules import response
    raw = str(pid)[len(MONITOR_PREFIX):]
    try:
        ip = str(ipaddress.ip_address(raw))   # S6: una dirección suelta, nunca una red (ni 0.0.0.0/0)
    except ValueError:
        return tr("unknown proposal {pid}", pid=pid)
    net = ip
    st = config.read_json(_monitors_path(), {}) or {}
    have = [str(x) for x in (st.get("monitors") or [])]
    if add:
        if ip not in (st.get("candidates") or {}):   # S6: solo lo que se propuso (dicho solo por sus conexiones)
            return tr("not applied: {ip} is not among the addresses Arx proposes as monitors", ip=ip)
        if ip not in have:
            have = (have + [ip])[-MONITORS_MAX:]
        (st.get("candidates") or {}).pop(ip, None)
    else:
        if ip not in have and net not in have:
            return tr("proposal {pid} is not applied", pid=pid)
        have = [x for x in have if x not in (ip, net)]
    st["monitors"] = have
    config.write_json(_monitors_path(), st)
    response.record({"kind": "proposal_applied" if add else "proposal_reverted",
                     "detail": tr("Samba monitor declared: {ip}", ip=ip) if add else
                     tr("Samba monitor no longer declared: {ip}", ip=ip)})
    return tr("done: Arx no longer counts the connections of {ip} to Samba (its failed logins still count). Undo with:  "
              "arx proposals revert {pid}", ip=ip, pid=pid) if add else \
        tr("undone: Arx counts the connections of {ip} to Samba again", ip=ip)


def apply(pid: str = PID, conf: str = SMB_CONF, run=None) -> str:
    from arx.modules import response
    if str(pid).startswith(MONITOR_PREFIX):
        return _monitor_apply(pid, True)
    text = _read(conf)
    if pid != PID or text is None:
        return tr("unknown proposal {pid}", pid=pid)
    if not needs(text):
        return tr("Samba already writes its logins: nothing to change")
    got = edited(text)
    if got is None:
        return tr("not applied: {conf} has no [global] section", conf=conf)
    new, old = got
    _write(conf, new)
    if not _check(conf, run):
        _write(conf, text)
        return tr("not applied: Samba does not accept it (testparm). It was left as it was")
    config.write_json(_state_path(), {"applied": True, "old": old})
    reloaded = _reload(run)
    response.record({"kind": "proposal_applied", "detail": tr(TITLE), "result": f"log level … {AUDIT}"})
    return tr("done: Samba writes every login attempt from now on. Undo with:  arx proposals revert {pid}", pid=PID) + \
        ("" if reloaded else tr(". Note: could not reload Samba, do it by hand"))


@serialized("smbwatch")
def revert(pid: str = PID, conf: str = SMB_CONF, run=None) -> str:
    from arx.modules import response
    if str(pid).startswith(MONITOR_PREFIX):
        return _monitor_apply(pid, False)
    st = config.read_json(_state_path(), {}) or {}
    text = _read(conf)
    if pid != PID or text is None or _MARK not in text:
        return tr("proposal {pid} is not applied", pid=pid)
    _write(conf, restored(text, st.get("old")))
    config.write_json(_state_path(), {"applied": False})
    reloaded = _reload(run)
    response.record({"kind": "proposal_reverted", "detail": tr(TITLE)})
    return tr("undone: {title}", title=tr(TITLE)) + ("" if reloaded else tr(". Note: could not reload Samba, do it by "
                                                                          "hand"))
