"""Arx · netnew — cada conexión saliente NUEVA despierta al guardián (W4, 0.1.0).

Hasta ahora, una reverse shell o un C2 que no ejecuta nada (un intérprete que ya corría abre un socket) se veía en el
barrido siguiente, hasta 30 s después. Los servicios ya tienen su perfil de salida en el kernel (lo nuevo se corta y se
avisa en 2 s); esto cubre todo lo demás (sesiones, contenedores, procesos sueltos):

  · una regla en la cadena de salida de Arx registra por NFLOG (grupo 8, prefijo `arxnew:`) la PRIMERA conexión
    nueva de cada USUARIO a cada destino (usuario . dirección . puerto) en 10 minutos: el kernel deduplica con el
    conjunto `seen_new` (con caducidad) y limita la tasa de cada cuenta (sensorcap: 20 por segundo, ráfaga de 50), así
    que una tormenta de conexiones a sitios conocidos no cuesta nada y la de una cuenta no calla a las demás. Con el usuario en la clave (lab de red: con solo el
    destino y una hora, una segunda reverse shell al mismo C2 esperaba al barrido), un webshell de www-data hacia un
    destino que root ya había contactado despierta igual;
  · un hilo lee esos avisos y despierta el barrido (`wake("conn")`), que mira entonces las conexiones con su dueño
    (reverse shells, mineros, C2) en vez de esperar a su turno;
  · lo que llega se cuenta (destinos nuevos por minuto) para `arx doctor`; no se guarda nada del contenido;
  · y se recuerda, en memoria y 24 h, qué CUENTA habló con qué destino (dirección y puerto, de las cabeceras: el
    paquete que registra es el SYN, sin datos). Cuando una intrusión se confirma, sus destinos son el C2 que hay que
    cortar (señuelo, 9-dic: el cron del bot llamaba a su servidor cada 30 min y nada lo cortaba).

Sin NFLOG (un kernel sin nfnetlink_log, un contenedor sin permisos) todo sigue como antes, por barrido.
"""
from __future__ import annotations

import errno
import socket
import struct
import subprocess
import threading
import time
from collections import OrderedDict

from arx import runcmd
from arx.modules import dnswatch, egress

GROUP = 8
PREFIX = "arxnew:"
# el aviso de un corte de salida (profile.py: un servicio vigilado sale fuera de lo permitido). Lo deja una regla sin
# veredicto delante de la que corta; aquí solo despierta al vigía de salida, que lee entonces sus conjuntos (antes
# los leía cada 2 s: un 0,1 % de CPU en reposo)
EGRESS_PREFIX = "arxegr:"
EGRESS_RATE = "5/second burst 10 packets"
SEEN_TTL = "10m"
SYN_ONLY = "tcp flags & (fin | syn | rst | ack) == syn"   # H7: el primer paquete de una conexión que se abre
OLD_SETS = ("seen_out4", "seen_out6")    # los de 0.1.0rc2 (solo destino, una hora): se retiran al instalar
WAKE_GAP_S = 5.0          # como mucho un despertar cada 5 s (y solo del barrido ligero: guard.LIGHT_WAKES)

_state = {"mode": "off", "events": 0, "error": None, "last": None}
# M7 (revisión de la pista de respuesta): desde cuándo registra la regla solo el SYN (antes de eso, lo anotado pudo ser
# la retransmisión de una conexión entrante). None: no se sabe; 0.0: la regla ya estaba al arrancar sin otra noticia
_syn = {"since": None}


def syn_since() -> float | None:
    return _syn["since"]
_stop = threading.Event()
NFULA_UID = 11
COPY_RANGE = 64          # cabeceras IP y TCP: dirección y puerto, nunca contenido (es el SYN)
KEEP_S = 24 * 3600
MAX_UIDS, MAX_PER_UID = 256, 512
_recent: "OrderedDict[int, OrderedDict[tuple[str, int], float]]" = OrderedDict()
_recent_lock = threading.Lock()


_TCP_FIN, _TCP_SYN, _TCP_RST, _TCP_ACK = 0x01, 0x02, 0x04, 0x10


def _pure_syn(payload: bytes | None) -> bool | None:
    """H7: ¿el paquete es el SYN que abre una conexión (sin ACK, FIN ni RST)? None si no se puede saber (sin cabecera
    TCP completa en lo copiado). Lo registraba también una regla anterior sin el SYN (la retransmisión de una conexión
    entrante que conntrack ya no tenía); hasta que se cambia, el lector lo descarta."""
    if not payload:
        return None
    v = payload[0] >> 4
    if v == 4 and len(payload) >= 20 and payload[9] == 6:
        off = (payload[0] & 0x0F) * 4
    elif v == 6 and len(payload) >= 40 and payload[6] == 6:
        off = 40
    else:
        return None
    if len(payload) < off + 14:
        return None
    flags = payload[off + 13]
    return flags & (_TCP_FIN | _TCP_SYN | _TCP_RST | _TCP_ACK) == _TCP_SYN


def _dest(payload: bytes | None) -> tuple[str | None, int | None]:
    """(dirección, puerto TCP) de destino de las cabeceras de un paquete IPv4/IPv6."""
    if not payload:
        return None, None
    v = payload[0] >> 4
    try:
        if v == 4 and len(payload) >= 20:
            ihl = (payload[0] & 0x0F) * 4
            daddr = socket.inet_ntop(socket.AF_INET, payload[16:20])
            port = struct.unpack("!H", payload[ihl + 2:ihl + 4])[0] if payload[9] == 6 and len(payload) >= ihl + 4 \
                else None
            return daddr, port
        if v == 6 and len(payload) >= 40:
            daddr = socket.inet_ntop(socket.AF_INET6, payload[24:40])
            port = struct.unpack("!H", payload[42:44])[0] if payload[6] == 6 and len(payload) >= 44 else None
            return daddr, port
    except (OSError, ValueError, struct.error):
        pass
    return None, None


def scan(data: bytes) -> tuple[list[tuple[int | None, str | None, int | None]], int]:
    """De un datagrama de NFLOG: (uid, destino, puerto) de cada aviso de conexión nueva, y cuántos avisos de corte de
    salida trae."""
    out, cuts, off = [], 0, 0
    while off + 16 <= len(data):
        length, mtype = struct.unpack_from("=IH", data, off)
        if length < 16 or off + length > len(data):
            break
        if mtype == (dnswatch.NFNL_SUBSYS_ULOG << 8) | dnswatch.NFULNL_MSG_PACKET:
            ours, uid, payload = False, None, None
            a = off + 20
            while a + 4 <= off + length:
                alen, atype = struct.unpack_from("=HH", data, a)
                if alen < 4:
                    break
                body, t = data[a + 4:a + alen], atype & 0x7FFF
                if t == dnswatch.NFULA_PREFIX and body.startswith(PREFIX.encode()):
                    ours = True
                elif t == dnswatch.NFULA_PREFIX and body.startswith(EGRESS_PREFIX.encode()):
                    cuts += 1
                elif t == NFULA_UID and len(body) >= 4:
                    uid = struct.unpack("!I", body[:4])[0]
                elif t == dnswatch.NFULA_PAYLOAD:
                    payload = body
                a += (alen + 3) & ~3
            if ours and _pure_syn(payload) is not False:
                out.append((uid, *_dest(payload)))
        off += (length + 3) & ~3
    return out, cuts


def events(data: bytes) -> list[tuple[int | None, str | None, int | None]]:
    """(uid, destino, puerto) de cada aviso de conexión nueva de Arx en un datagrama de NFLOG."""
    return scan(data)[0]


_egress_listeners: list = []


def on_egress(callback) -> None:
    """Quien quiere saber al momento de un corte de salida (el vigía de profile.py). Una vez."""
    if callback not in _egress_listeners:
        _egress_listeners.append(callback)


def pushing() -> bool:
    """¿Llegan los avisos de corte por NFLOG? (si no, el vigía de salida vuelve a mirar cada 2 s)"""
    return _state["mode"] == "on"


# 0.1.2 (contención-identidad, verificación S-S1/O-O6): la PRIMERA vez que cada cuenta habló con cada destino (lo de
# arriba guarda la última). Distingue lo que la aplicación ya usaba antes de un ataque de lo que apareció con él.
# Verificación final B: por cuenta (uid → (destino, puerto) → [primera, última]), con tope por cuenta y caducidad. Antes
# era un FIFO global: una cuenta que abriera miles de destinos borraba el historial de las demás. Dentro de una cuenta
# se olvida antes lo que lleva más tiempo sin usarse, nunca lo que sigue usando.
_first: "OrderedDict[int, OrderedDict[tuple[str, int], list[float]]]" = OrderedDict()
MAX_FIRST_PER_UID = MAX_PER_UID
FIRST_KEEP_S = 7 * 24 * 3600     # sin usarlo en una semana, ya no es «lo de siempre» de la cuenta


# 0.1.2 · lim-red (L2-8): la memoria de «cuenta → destino» (de cuándo es cada destino para cada cuenta: lo que separa el
# canal de un atacante de lo que la aplicación ya usaba) se perdía al reiniciar Arx. Se guarda en disco, acotada (las
# cuentas y destinos usados más recientemente) y validada al recargar.
SAVE_UIDS, SAVE_RECENT, SAVE_FIRST = 64, 64, 128


def _memory_path():
    from arx import config
    return config.state_dir() / "netnew.json"


def save_memory(now: float | None = None) -> bool:
    from arx import config
    now = time.time() if now is None else now
    with _recent_lock:
        recent = {str(u): [[d, p, round(t, 1)] for (d, p), t in list(per.items())[-SAVE_RECENT:]
                           if now - t <= KEEP_S]
                  for u, per in list(_recent.items())[-SAVE_UIDS:]}
        first = {str(u): [[d, p, round(h[0], 1), round(h[1], 1)] for (d, p), h in list(per.items())[-SAVE_FIRST:]
                          if now - h[1] < FIRST_KEEP_S]
                 for u, per in list(_first.items())[-SAVE_UIDS:]}
    ok = config.write_json(_memory_path(), {"v": 1, "at": now, "recent": recent, "first": first,
                                            **({"syn_since": _syn["since"]} if _syn["since"] else {})}, soft=True)
    return ok is not False


def _valid(daddr, port) -> bool:
    import ipaddress
    try:
        ipaddress.ip_address(daddr)
    except (TypeError, ValueError):
        return False
    return type(port) is int and 0 < port < 65536


def load_memory(now: float | None = None) -> int:
    from arx import config
    now = time.time() if now is None else now
    data = config.read_json(_memory_path(), {}) or {}
    if not isinstance(data, dict):
        return 0
    n = 0
    try:
        since = float(data.get("syn_since") or 0)
    except (TypeError, ValueError):
        since = 0.0
    if 0 < since <= now + 60:
        _syn["since"] = since if not _syn["since"] else min(since, _syn["since"])
    with _recent_lock:
        for u, rows in (data.get("first") or {}).items() if isinstance(data.get("first"), dict) else ():
            if not str(u).isdigit() or not isinstance(rows, list):
                continue
            per = _first.setdefault(int(u), OrderedDict())
            for row in rows[:SAVE_FIRST]:
                if not (isinstance(row, list) and len(row) == 4 and _valid(row[0], row[1])):
                    continue
                try:
                    t0, t1 = float(row[2]), float(row[3])
                except (TypeError, ValueError):
                    continue
                if 0 < t0 <= t1 <= now + 60 and now - t1 < FIRST_KEEP_S and (row[0], row[1]) not in per:
                    per[(row[0], row[1])] = [t0, t1]
                    n += 1
        for u, rows in (data.get("recent") or {}).items() if isinstance(data.get("recent"), dict) else ():
            if not str(u).isdigit() or not isinstance(rows, list):
                continue
            per = _recent.setdefault(int(u), OrderedDict())
            for row in rows[:SAVE_RECENT]:
                if not (isinstance(row, list) and len(row) == 3 and _valid(row[0], row[1])):
                    continue
                try:
                    t = float(row[2])
                except (TypeError, ValueError):
                    continue
                if 0 < t <= now + 60 and now - t <= KEEP_S and (row[0], row[1]) not in per:
                    per[(row[0], row[1])] = t
                    n += 1
        for m in (_recent, _first):
            for u in [u for u, per in m.items() if not per]:
                m.pop(u, None)
    return n


def first_seen(uid: int, daddr: str, port: int, now: float | None = None) -> float | None:
    now = time.time() if now is None else now
    with _recent_lock:
        hit = (_first.get(uid) or {}).get((daddr, port))
        return hit[0] if hit and now - hit[1] < FIRST_KEEP_S else None


def remember(uid: int | None, daddr: str | None, port: int | None, now: float | None = None) -> None:
    if uid is None or not daddr or not port:
        return
    now = time.time() if now is None else now
    with _recent_lock:
        firsts = _first.pop(uid, None) or OrderedDict()
        hit = firsts.pop((daddr, port), None)
        if hit is None or now - hit[1] >= FIRST_KEEP_S:
            hit = [now, now]
        else:
            hit = [min(hit[0], now), max(hit[1], now)]
        firsts[(daddr, port)] = hit
        while len(firsts) > MAX_FIRST_PER_UID:
            firsts.popitem(last=False)
        _first[uid] = firsts
        while len(_first) > MAX_UIDS:
            _first.popitem(last=False)
        per = _recent.pop(uid, None) or OrderedDict()
        per.pop((daddr, port), None)
        per[(daddr, port)] = now
        while len(per) > MAX_PER_UID:
            per.popitem(last=False)
        _recent[uid] = per
        while len(_recent) > MAX_UIDS:
            _recent.popitem(last=False)


# ── explorar desde dentro (rc9): una cuenta que abre conexiones nuevas a muchas máquinas, o a muchos puertos de una
# misma máquina, en poco tiempo, está buscando a quién saltar (en pruebas: el bot de `test` probaba contraseñas
# contra la red privada y llevaba una lista de 89.856 IP). Solo cuentas con shell de entrada, nunca root ni un servicio
# sin shell (un Prometheus raspa muchos destinos): lo decide la historia de la cuenta (intrusion.py), no esto solo.
SWEEP_WINDOW_S = 120
SWEEP_HOSTS = 15          # máquinas distintas en la ventana
SWEEP_PORTS = 20          # puertos distintos de una misma máquina en la ventana
_swept: dict[int, float] = {}   # uid → cuándo se avisó (uno por cuenta y ventana)
ADMIN_PORTS = frozenset({22, 23, 139, 445, 3389, 5985, 5986, 3306, 5432, 6379, 1433, 27017})
SWEEP_INTERNAL = 5        # máquinas internas distintas en puertos de administración para que sea grave


def _internal(addr: str) -> bool:
    import ipaddress
    try:
        a = ipaddress.ip_address(addr)
    except ValueError:
        return False
    return a.is_private and not a.is_loopback


def _serves(uid: int, proc: str = "/proc") -> bool:
    """¿Es esa cuenta la de un servidor (sus conexiones las puede elegir un usuario de fuera)? Solo si un proceso suyo
    que vive en la unidad de un servicio (no cron ni atd: el bot del señuelo corría desde cron) y lleva más de 10 min
    tiene un socket en escucha. Un oyente que abre la propia cuenta comprometida (un `nc -l`) no la rebaja. También si
    algún proceso suyo vive en un contenedor (su uid es el del host, pero no es esa cuenta)."""
    import os as _os
    import re as _re
    listen = set()
    for path in (f"{proc}/net/tcp", f"{proc}/net/tcp6"):
        try:
            with open(path, encoding="ascii", errors="replace", newline="\n") as f:
                next(f, None)
                for line in f:
                    p = line.split()
                    if len(p) > 9 and p[3] == "0A" and p[7] == str(uid):
                        listen.add(p[9])
        except OSError:
            continue
    try:
        names = _os.listdir(proc)
        uptime = float(open(f"{proc}/uptime", newline="\n").read().split()[0])
        tick = _os.sysconf("SC_CLK_TCK")
    except (OSError, ValueError):
        return False
    for name in names:
        if not name.isdigit():
            continue
        try:
            if _os.stat(f"{proc}/{name}").st_uid != uid:
                continue
            with open(f"{proc}/{name}/cgroup", encoding="utf-8", errors="replace", newline="\n") as f:
                cg = f.read()
        except OSError:
            continue
        if "docker-" in cg or "containerd" in cg or "libpod-" in cg or "/kubepods" in cg:
            return True
        unit = _re.search(r"system\.slice/(?:[^/]+\.slice/)?([^/\n]+)\.service", cg)
        if not listen or not unit or unit.group(1) in ("cron", "crond", "atd"):
            continue
        try:
            with open(f"{proc}/{name}/stat", encoding="ascii", errors="replace", newline="\n") as f:
                age = uptime - int(f.read().rsplit(")", 1)[1].split()[19]) / tick
            fds = {_os.readlink(f"{proc}/{name}/fd/{fd}")[8:-1] for fd in _os.listdir(f"{proc}/{name}/fd")}
        except (OSError, ValueError, IndexError):
            continue
        if age > 600 and fds & listen:
            return True
    return False


def sweeps(now: float | None = None) -> list[dict]:
    """Los hallazgos de exploración desde dentro de este momento (uno por cuenta y ventana)."""
    import pwd
    from arx.i18n import tr
    now = time.time() if now is None else now
    out = []
    with _recent_lock:
        snapshot = {u: [(k, t) for k, t in per.items() if now - t <= SWEEP_WINDOW_S] for u, per in _recent.items()}
    for uid, recent in snapshot.items():
        if not recent or uid == 0 or now - _swept.get(uid, 0) < SWEEP_WINDOW_S:
            continue
        hosts = {d for (d, _p), _t in recent}
        per_host: dict[str, set] = {}
        for (d, p), _t in recent:
            per_host.setdefault(d, set()).add(p)
        top_host, top_ports = max(per_host.items(), key=lambda kv: len(kv[1]))
        if len(hosts) < SWEEP_HOSTS and len(top_ports) < SWEEP_PORTS:
            continue
        try:
            pw = pwd.getpwuid(uid)
        except KeyError:
            continue
        if not pw.pw_shell or pw.pw_shell.endswith(("nologin", "false")):
            continue
        _swept[uid] = now
        sample = sorted(hosts)[:8]
        inside = {d for (d, p), _t in recent if p in ADMIN_PORTS and _internal(d)}
        # Alto (una señal grave en la historia de la cuenta) solo contra puertos de administración (SSH, SMB, RDP,
        # WinRM, bases de datos) de la red INTERNA y desde una cuenta que no es un servidor: es el bot del señuelo
        # probando contraseñas en la red privada. Lo demás, medio (débil): una aplicación que abre las URL que le da
        # un usuario de fuera (webhooks, vistas previas) no puede servir para contener a su cuenta (revisión de rc9).
        strong = len(inside) >= SWEEP_INTERNAL and not _serves(uid)
        out.append({
            "sev": "high" if strong else "med", "kind": "outbound_sweep",
            "set": "outbound_sweepers", "item": pw.pw_name,
            "detail": tr("account {user} opened new connections to {h} machines (and {p} ports of {top}) in {s} s: "
                         "it is looking for where to jump ({sample})", user=pw.pw_name, h=len(hosts),
                         p=len(top_ports), top=top_host, s=SWEEP_WINDOW_S, sample=", ".join(sample)),
            "why": tr("no account of a person connects to dozens of machines or ports in two minutes: that is a scan or "
                      "a password sprayer running under it (lateral movement)"),
            "target": {"user": pw.pw_name, "uid": uid, "hosts": len(hosts), "ports": len(top_ports),
                       "sample": sample},
            "fp_key": f"outbound_sweep|{pw.pw_name}"})
    return out


# ── 0.1.2 · cobertura-red (revisión 0.1.2, 06-H12): SSH saliente ──────────────
# Dos movimientos laterales con pocas máquinas, que se miran aparte: una cuenta de persona que en 10 min abre
# SSH a 3 o más máquinas INTERNAS distintas (prueba llaves o contraseñas robadas en la red privada) y una cuenta de
# servicio (www-data, postgres…) que abre SSH a cualquier sitio: un servidor web no hace SSH, quien lo hace es el
# intruso que ya ejecuta como él. Lo que se vio mientras Arx aprendía (un jenkins que despliega por SSH, un backup) es lo
# normal y no se avisa; lo demás se acepta con `arx accept` (conjuntos `ssh_out` y `ssh_lateral`). Root nunca: su SSH es
# de administración y su historia no se contiene.
SSH_PORTS = frozenset({22, 2222})
SSH_WINDOW_S = 600
SSH_PORT_TTL_S = 7 * 86400
_ssh_ports: dict[tuple[int, int], float] = {}   # (uid, puerto) → cuándo lo usó el cliente SSH (revisión S13)
_ssh_owner = {"at": 0.0}
SSH_INTERNAL_HOSTS = 3
_ssh_told: dict[str, float] = {}   # «uid|regla» → cuándo se avisó (una vez por cuenta y ventana)


def _account(uid: int) -> tuple[str, str] | None:
    """(nombre, «service» | «person») de una cuenta que no es root, o None."""
    import pwd
    try:
        pw = pwd.getpwuid(uid)
    except KeyError:
        return None
    if uid == 0:
        return None
    nologin = not pw.pw_shell or pw.pw_shell.endswith(("nologin", "false", "/sync"))
    return pw.pw_name, ("service" if uid < 1000 or nologin else "person")


def note_ssh_port(uid: int, port: int, now: float | None = None) -> None:
    """El puerto en el que habló el cliente SSH de una cuenta (`-p 2200`, o lo que tiene abierto ahora)."""
    if port in SSH_PORTS or not 0 < int(port) < 65536:
        return
    now = time.time() if now is None else now
    _ssh_ports[(int(uid), int(port))] = now
    if len(_ssh_ports) > 4096:
        for k in sorted(_ssh_ports, key=_ssh_ports.get)[:1024]:
            _ssh_ports.pop(k, None)


def _ssh_owner_ports(now: float, owners=None, identity=None) -> None:
    """Revisión S13: cada 5 min, los puertos de las conexiones que tiene abiertas el cliente SSH de verdad (por la
    identidad del fichero): un `Port 2200` del ~/.ssh/config no sale en la línea de órdenes."""
    if owners is None and now - _ssh_owner["at"] < 300:
        return
    _ssh_owner["at"] = now
    if owners is None:
        try:
            from arx.modules import recon
            owners = recon.connection_owners(all_netns=False)
        except Exception:  # noqa: BLE001
            return
    if identity is None:
        from arx.modules.sensors import ssh_identity as identity
    for c in owners:
        if c.get("exe") and c.get("uid") is not None and c.get("remote_port") and c.get("state") == "ESTABLISHED" \
                and identity(str(c["exe"])):
            note_ssh_port(c["uid"], c["remote_port"], now)


def _ssh_ports_of(uid: int, now: float) -> set[int]:
    return set(SSH_PORTS) | {p for (u, p), t in _ssh_ports.items() if u == uid and now - t <= SSH_PORT_TTL_S}


def ssh_lateral(learning: bool, known_out=(), known_lateral=(), now: float | None = None,
                admins=None, window: bool = False) -> tuple[list[dict], list[str], list[str]]:
    """(hallazgos, cuentas de servicio que se aprenden, cuentas de persona que se aprenden). `learning`: la base aún
    madura (se aprende sin avisar). `admins`: las cuentas de administración (no se miran para la regla de personas)."""
    from arx.i18n import tr
    now = time.time() if now is None else now
    known_out, known_lateral = set(known_out or ()), set(known_lateral or ())
    try:
        _ssh_owner_ports(now)
    except Exception:  # noqa: BLE001 - sin los puertos de ahora, los de siempre
        pass
    with _recent_lock:
        snap = {u: [(d, p) for (d, p), t in per.items() if p in _ssh_ports_of(u, now) and now - t <= SSH_WINDOW_S]
                for u, per in _recent.items()}
    out, learn_out, learn_lat = [], [], []
    for uid, dests in snap.items():
        acct = _account(uid) if dests else None
        if not acct:
            continue
        user, kind = acct
        hosts = sorted({d for d, _p in dests})
        if kind == "service":
            if user in known_out:
                continue
            # verificación final (N3): en la ventana de 7 días tras actualizar, una cuenta de servicio que sale por SSH
            # (y no lo hacía antes: no está en la base) se dice, no se aprende en silencio
            if learning and not window:
                learn_out.append(user)
                continue
            if now - _ssh_told.get(f"{uid}|out", 0) < SSH_WINDOW_S:
                continue
            _ssh_told[f"{uid}|out"] = now
            out.append({
                "sev": "high", "kind": "ssh_lateral", "set": "ssh_out", "item": user,
                "detail": tr("service account {user} opened SSH connections to {hosts}", user=user,
                             hosts=", ".join(hosts[:6])),
                "why": tr("a service account (a web server, a database) does not log into other machines: whoever does "
                          "it is running as that service. If it is a deployment or a backup of yours: arx accept"),
                "target": {"user": user, "uid": uid, "hosts": hosts[:16], "rule": "service"},
                "fp_key": f"ssh_lateral|out|{user}"})
            continue
        inside = [h for h in hosts if _internal(h)]
        if len(inside) < SSH_INTERNAL_HOSTS or user in known_lateral or user in set(admins or ()):
            continue
        if learning:
            learn_lat.append(user)
            continue
        if now - _ssh_told.get(f"{uid}|lat", 0) < SSH_WINDOW_S:
            continue
        _ssh_told[f"{uid}|lat"] = now
        out.append({
            "sev": "med", "kind": "ssh_lateral", "set": "ssh_lateral", "item": user,
            "detail": tr("account {user} opened SSH to {n} internal machines in {m} min: {hosts}", user=user,
                         n=len(inside), m=SSH_WINDOW_S // 60, hosts=", ".join(inside[:6])),
            "why": tr("jumping from machine to machine inside the network is how an intruder spreads; an administrator "
                      "does it too, so it counts in that account's story and contains nothing by itself"),
            "target": {"user": user, "uid": uid, "hosts": inside[:16], "rule": "internal"},
            "fp_key": f"ssh_lateral|internal|{user}"})
    for k in [k for k, t in _ssh_told.items() if now - t > 4 * SSH_WINDOW_S]:
        _ssh_told.pop(k, None)
    return out, sorted(set(learn_out)), sorted(set(learn_lat))


def destinations(uid: int, since: float) -> list[tuple[str, int]]:
    """Los destinos (dirección, puerto) a los que habló la cuenta `uid` desde `since`."""
    return [(h, p) for h, p, _t in destinations_at(uid, since)]


def destinations_at(uid: int, since: float) -> list[tuple[str, int, float]]:
    """Lo mismo, con la última vez de cada uno."""
    cut = max(since, time.time() - KEEP_S)
    with _recent_lock:
        return [(k[0], k[1], t) for k, t in (_recent.get(uid) or {}).items() if t >= cut]


def seed_from_kernel(listing: dict | None = None, now: float | None = None) -> int:
    """Lo que el núcleo aún recuerda (los conjuntos `seen_new`, 10 min) al arrancar: tras una actualización, la memoria
    de «cuenta → destino» no empieza vacía. Devuelve cuántos."""
    import json
    now = time.time() if now is None else now
    n = 0
    for sset in ("seen_new4", "seen_new6"):
        data = listing
        if data is None:
            try:
                r = runcmd.run(["nft", "-j", "list", "set", "inet", "arx", sset], capture_output=True, text=True,
                                   timeout=10)
                data = json.loads(r.stdout or "{}") if r.returncode == 0 else {}
            except (OSError, subprocess.TimeoutExpired, ValueError):
                data = {}
        for obj in (data or {}).get("nftables") or []:
            for e in ((obj.get("set") or {}).get("elem") or []) if isinstance(obj, dict) else []:
                elem = e.get("elem") if isinstance(e, dict) and "elem" in e else {"val": e}
                val = elem.get("val") if isinstance(elem, dict) else None
                parts = (val or {}).get("concat") if isinstance(val, dict) else None
                if not (isinstance(parts, list) and len(parts) == 3):
                    continue
                uid, daddr, port = parts
                if isinstance(uid, int) and isinstance(daddr, str) and isinstance(port, int):
                    left = elem.get("expires") if isinstance(elem.get("expires"), (int, float)) else 0
                    remember(uid, daddr, port, now - max(0, 600 - left))
                    n += 1
        if listing is not None:
            break
    return n


def shared(daddr: str, port: int, uid: int, since: float) -> bool:
    """¿Habló también OTRA cuenta con ese destino? (infraestructura común: un espejo, un DNS, un servicio de la casa)"""
    with _recent_lock:
        return any(u != uid and per.get((daddr, port), 0) >= since for u, per in _recent.items())


def rules_text(present: str, cgroup_key: bool = True) -> str:
    """Lo que falta en la tabla de Arx para el registro de conexiones nuevas (idempotente). `present`: la tabla con
    handles (`nft -a list table inet arx`): las reglas y conjuntos de antes (solo destino, sin el SYN, con un límite de
    todo el servidor) se retiran por su handle."""
    from arx.modules import sensorcap
    from arx.modules.netcover import rule_handles
    lines = []
    logs = rule_handles(present, lambda t: f'prefix "{PREFIX}"' in t or "jump cap_new" in t)
    ok = sensorcap.present(present, "new") and sum(c == "output" and "jump cap_new" in t and "tcp flags" in t
                                                   for c, _h, t in logs) == 2 \
        and sum(c == "cap_new" for c, _h, _t in logs) == 2
    if not ok:
        lines += [f"delete rule inet arx {c} handle {h}" for c, h, _t in logs if c == "output"]
    for old in OLD_SETS:
        if f"set {old} " in present:
            lines.append(f"delete set inet arx {old}")
    final = []
    for fam, sset in (("ip", "seen_new4"), ("ip6", "seen_new6")):
        if f"set {sset} " not in present:
            lines.append(f"add set inet arx {sset} {{ typeof meta skuid . {fam} daddr . tcp dport; "
                         f"flags timeout, dynamic; timeout {SEEN_TTL}; size {sensorcap.CAPS['new'].size}; }}")
        final.append(f"meta nfproto {'ipv4' if fam == 'ip' else 'ipv6'} update @{sset} "
                     f"{{ meta skuid . {fam} daddr . tcp dport }} log prefix \"{PREFIX}\" group {GROUP}")
    if ok:
        return "\n".join(lines) + ("\n" if lines else "")
    # los límites ANTES de anotar el destino: lo que llega en plena tormenta no queda como «visto» sin haberse registrado
    # (se registrará cuando baje). H7 (campo de rc3): solo el SYN de una conexión que ABRE este host. Con `ct state new`
    # solo, tras un bloqueo de Arx conntrack perdía el flujo de una conexión ENTRANTE y la retransmisión de sshd (root,
    # hacia el puerto efímero del atacante) entraba a mitad de camino como «nueva» (nf_conntrack_tcp_loose): la caza con
    # IA la contó como un C2 de root
    lines += sensorcap.chain("new", final, cgroup_key)
    for fam, sset in (("ip", "seen_new4"), ("ip6", "seen_new6")):
        lines.append(f"add rule inet arx output ct state new meta l4proto tcp {SYN_ONLY} meta skuid . {fam} daddr . "
                     f"tcp dport != @{sset} jump cap_new")
    return "\n".join(lines) + "\n"


def parse(data: bytes) -> int:
    """Cuántos avisos de conexión nueva trae un datagrama de NFLOG."""
    return len(events(data))


def _subscribe() -> socket.socket:
    """Revisión G1, como dnswatch: el enlace del grupo y el modo piden ACK (un EPERM porque otro socket ya lo tiene
    lanza, en vez de dejar este sordo)."""
    sock = dnswatch._new_socket(1024 * 1024)   # G-N1: el buffer grande, antes de enlazar el grupo
    try:
        sock.bind((0, 0))
        attr = dnswatch._attr
        # el manejador de NFLOG por familia ya lo enlaza dnswatch (y enlazarlo otra vez no cambia nada)
        for fam in (socket.AF_INET, socket.AF_INET6):
            dnswatch._config(sock, fam, 0, attr(dnswatch.NFULA_CFG_CMD, struct.pack("=B", dnswatch.CMD_PF_BIND)))
        # las cabeceras (dirección y puerto) del SYN que se registra: ningún contenido de nadie
        dnswatch.bind_and_mode(sock, GROUP, struct.pack("!IBB", COPY_RANGE, 2, 0))
    except BaseException:
        sock.close()
        raise
    sock.settimeout(1.0)
    return sock


def install() -> bool:
    from arx.modules import response
    if not response._nft_setup():
        return False
    try:
        present = runcmd.run(["nft", "-a", "list", "table", "inet", "arx"], capture_output=True, text=True,
                                 timeout=15).stdout
    except (OSError, subprocess.TimeoutExpired):
        return False
    from arx.modules import netcover
    cgroups = netcover.unified_cgroups()
    text = rules_text(present, cgroups)
    adds_syn = SYN_ONLY in text
    if not adds_syn and _syn["since"] is None:
        _syn["since"] = 0.0   # la regla con el SYN ya estaba
    if not text:
        return True

    def load(what: str) -> bool:
        return response.own_change(lambda: runcmd.run(["nft", "-f", "-"], input=what, capture_output=True, text=True,
                                                      timeout=15)).returncode == 0
    try:
        ok = load(text) or (cgroups and load(rules_text(present, False)))   # sin `socket cgroupv2` (antes de 5.13)
    except (OSError, subprocess.TimeoutExpired):
        return False
    if ok and adds_syn and not _syn["since"]:
        _syn["since"] = time.time()   # desde ahora, lo anotado es el SYN de una conexión que abre este host
    return ok


# Revisión 0.1.2, 04-A2: un error que se repite esperaba 0,5 s y volvía a intentar con el mismo socket, para siempre.
# Ahora ENOBUFS (mensajes tirados; el socket sigue bien) se cuenta; lo demás espera con retroceso exponencial y al
# tercero seguido se rehace la suscripción. Cada vuelta (el recv despierta cada segundo) deja el latido para el guardián.
STALE_S = 120.0
RECREATE_AFTER = 3
_gen = [0]
_thread: list = [None]
_wake_fn: list = [None]
_sock: list = [None]   # el socket suscrito ahora (restart lo cierra antes de suscribir otro: G1)


_sub_lock = threading.RLock()   # G-N8: como en dnswatch, el hilo y el relanzado de vitals no se cruzan


def _resubscribe(sock, gen: int | None = None):
    """Cierra el viejo y suscribe uno nuevo, en ese orden (G1). None si no se pudo: «sordo», y vitals lo ve. Con `gen`,
    solo si esa generación sigue siendo la de ahora (G-N8)."""
    with _sub_lock:
        if gen is not None and _gen[0] != gen:
            if _sock[0] is not sock:
                dnswatch._close(sock)
            return None
        dnswatch._close(sock)
        try:
            new = _subscribe()
        except (OSError, AttributeError) as e:
            _state.update(deaf=True, error=f"{type(e).__name__}: {e}"[:120])
            _sock[0] = None
            return None
        _state.update(deaf=False)
        _sock[0] = new
        return new


def _listen(sock: socket.socket, wake, gen: int | None = None) -> None:
    gen = _gen[0] if gen is None else gen   # sin generación: la de ahora (las pruebas lo llaman así)
    last_wake: float | None = None   # no 0.0: el reloj monótono empieza en el arranque y una VM recién encendida
                                     # (o un runner de CI) se saltaba el primer aviso
    fails = 0
    while not _stop.is_set() and _gen[0] == gen:
        _state["beat"] = time.monotonic()
        try:
            if sock is None:
                raise OSError(errno.EBADF, "no subscription")
            data = sock.recv(1 << 16)
            fails = 0
        except socket.timeout:
            continue
        except OSError as e:
            if e.errno in (errno.ENOBUFS, 105):   # 105: ENOBUFS de Linux (las pruebas lo usan literal)
                _state["lost"] = int(_state.get("lost") or 0) + 1
                continue
            fails += 1
            _state.update(error=type(e).__name__, errors=int(_state.get("errors") or 0) + 1)
            time.sleep(min(30.0, 0.5 * 2 ** (fails - 1)))
            if (sock is None or fails % RECREATE_AFTER == 0) and _gen[0] == gen:
                sock = _resubscribe(sock, gen)
            continue
        evs, cuts = scan(data)
        if cuts:
            for cb in list(_egress_listeners):
                try:
                    cb()
                except Exception:  # noqa: BLE001 - un oyente roto no para la escucha
                    pass
        n = len(evs)
        if not n:
            continue
        for uid, daddr, port in evs:
            remember(egress.owner_uid(uid) if uid is not None else None, daddr, port)
        _state["events"] += n
        _state["last"] = time.time()
        now = time.monotonic()
        if wake and (last_wake is None or now - last_wake >= WAKE_GAP_S):
            last_wake = now
            wake("conn")
    if _gen[0] == gen:
        _state["mode"] = "off"
    if _sock[0] is not sock:
        dnswatch._close(sock)


def health() -> dict:
    t = _thread[0]
    beat = _state.get("beat")
    return {"alive": t is not None and t.is_alive() and _state.get("mode") == "on" and not _state.get("deaf"),
            "idle_s": None if beat is None else time.monotonic() - beat, "stale_s": STALE_S,
            "error": _state.get("error"), "deaf": bool(_state.get("deaf"))}


def restart(wake=None) -> bool:
    """El socket viejo se cierra ANTES de suscribir otro (G1)."""
    with _sub_lock:   # G-N8
        _gen[0] += 1
        _state["mode"] = "restarting"
        dnswatch._close(_sock[0])
        _sock[0] = None
        return start(wake if wake is not None else _wake_fn[0])


def start(wake) -> bool:
    """Desde el guardián (root, con nftables). False si no se puede: queda el barrido."""
    if _state["mode"] == "on" and _thread[0] is not None and _thread[0].is_alive():
        return True
    _wake_fn[0] = wake
    with _sub_lock:
        return _start_locked(wake)


def _start_locked(wake) -> bool:
    try:
        if not install():
            _state.update(mode="unavailable", error="nft")
            return False
        sock = _subscribe()
    except (OSError, AttributeError) as e:
        # G-N1: las reglas están puestas y lo que falla es la suscripción (ENOBUFS, sin ACK, el grupo de otro programa):
        # queda pedido, vitals lo reintenta y doctor lo dice
        failed = isinstance(e, OSError) and dnswatch._is_root()
        _state.update(mode="failed" if failed else "unavailable", error=f"{type(e).__name__}: {e}"[:120],
                      deaf=failed)
        return False
    _sock[0] = sock
    _stop.clear()
    _state.update(mode="on", error=None, deaf=False)
    try:
        seed_from_kernel()
    except Exception:  # noqa: BLE001 - sin semilla, la memoria empieza vacía como antes
        pass
    _state["beat"] = time.monotonic()
    t = threading.Thread(target=_listen, args=(sock, wake, _gen[0]), name="arx-netnew", daemon=True)
    _thread[0] = t
    t.start()
    return True


def status() -> dict:
    return dict(_state)
