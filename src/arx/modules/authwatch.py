"""0.1.3 · B51: las contraseñas que rechazan las bases de datos, contadas en el núcleo por lo que contestan.

Redis no escribe un acceso fallido en ningún registro; MySQL 8 no lo hace con su configuración de serie, y PostgreSQL no
dice la dirección si no se le pide. Pero lo que contestan a una contraseña mala es siempre lo mismo, en claro y al
principio de un paquete:
  · MySQL y MariaDB (protocolo cliente/servidor, ERR_Packet): 3 bytes de longitud, 1 de secuencia y 0xFF con el código;
    durante el acceso la secuencia es 2 o más. 1045 (ER_ACCESS_DENIED_ERROR) y 1698 (…_NO_PASSWORD_ERROR). Si acaba en
    «(using password: NO)», nadie probó una contraseña (un «ping» de mysqladmin): se mira aparte y no se cuenta;
  · PostgreSQL (protocolo 3, ErrorResponse): «E», la longitud, «SFATAL», «VFATAL» y «C28P01» (invalid_password). Con el
    servidor en otro idioma, «S» cambia y no casa: ahí queda su registro (authsvc);
  · Redis 6.2, 7.0 y 8.0 (acl.c): «-WRONGPASS invalid username-password pair or user is disabled.».

Una cadena propia de la tabla de Arx mira la salida de esos puertos y cuenta, por dirección de destino y en ventanas de
10 minutos. No se mira el contenido de ninguna consulta: solo esos primeros bytes. Y solo existe si una de esas bases de
datos escucha para alguien de fuera (en 127.0.0.1 no hay nada que contar). Lo que llega a esa cadena es la respuesta del
servidor a una conexión completa: la dirección no se puede falsificar.

Con TLS la respuesta va cifrada: para eso están las propuestas `mysql-login-log` y `pg-login-log`, que hacen que la base
de datos escriba sus fallos (los lee `authlogs` o `authsvc`).

Una dirección que ya trabajaba con la base de datos (el servidor de la aplicación, la copia de cada noche) y a la que
alguien cambió la contraseña no ataca a nadie: se dice, y no se bloquea. Se conoce por lo que el servidor solo contesta a
quien ya entró.
"""
from __future__ import annotations

import os
import subprocess
import sys
import time

from arx import config, obstime, runcmd
from arx.i18n import tr
from arx.statelock import serialized

CHAIN = "svc_out"
NOPW = "svc_nopw"      # a donde va el rechazo de MySQL: cuenta los que llevaban contraseña
NOPW_TAIL = "{ 0x643a204e, 0x3a204e4f, 0x204e4f29 }"   # «d: N», «: NO» y « NO)»
NOPW_LEN = (109, 261)  # lo que puede medir ese paquete, cabeceras incluidas: el núcleo lee hasta el byte 255
VERSION = "arx-svc2"
WINDOW_MIN = 10
SETS_SIZE = 8192
OK_SIZE = 4096
LIMIT = 20
KNOWN_DAYS = 30
KNOWN_MAX = 2048
DAY_S = 86400
PORTS_TTL_S = 60
PROBE_TTL_S = 600
SERVICES = {   # servicio → (sufijo del set, binarios que escuchan)
    "mysql": ("my", ("/usr/sbin/mariadbd", "/usr/sbin/mysqld", "/usr/libexec/mariadbd", "/usr/libexec/mysqld")),
    "redis": ("rd", ("/usr/bin/redis-server", "/usr/bin/redis-check-rdb", "/usr/bin/valkey-server",
                     "/usr/bin/valkey-check-rdb")),   # en Debian, redis-server es un enlace a redis-check-rdb
    "pg": ("pg", ()),   # su ruta lleva la versión: PG_GLOBS
}
PG_GLOBS = ("/usr/lib/postgresql/*/bin/postgres", "/usr/pgsql-*/bin/postgres", "/usr/bin/postgres")
MYSQL_PID, PG_PID = "mysql-login-log", "pg-login-log"
TITLES = {MYSQL_PID: "MySQL writes its failed logins, with their address",
          PG_PID: "PostgreSQL writes the address of each connection"}
_state: dict = {"ports": None, "ports_at": -1e9, "probe": {}, "probe_at": -1e9}


def _state_path():
    return config.state_dir() / "authwatch.json"


def _applied_path():
    return config.state_dir() / "authwatch-applied.json"


# --- las reglas ---

def ports(now: float | None = None) -> dict[str, set[int]]:
    """Los puertos de cada base de datos abiertos a alguien de fuera, por su binario. Una lectura por minuto."""
    import glob

    from arx.modules import authlogs
    now = time.monotonic() if now is None else now
    if _state["ports"] is None or now - _state["ports_at"] >= PORTS_TTL_S:
        got = {}
        for svc, (_suffix, exes) in SERVICES.items():
            exes = exes or tuple(sorted(p for pat in PG_GLOBS for p in glob.glob(pat)))
            if any(os.path.exists(e) for e in exes) and (found := authlogs.listening(exes)):
                got[svc] = found
        _state.update(ports=got, ports_at=now)
    return _state["ports"]


def marker(want: dict[str, set[int]]) -> str:
    return VERSION + "".join(f":{s}={','.join(str(p) for p in sorted(want[s]))}" for s in sorted(want))


def _payload(doff: int, off: int, bits: int) -> str:
    """Los bits `off`… de lo que lleva el paquete. Desde la cabecera TCP (`@th`) y con su tamaño fijado (`doff`): el
    desplazamiento desde el contenido (`@ih`) no existe en los núcleos 5.14 (Rocky 9)."""
    return f"@th,{doff * 32 + off},{bits}"


def _failed(svc: str, doff: int) -> list[list[str]]:
    """Cómo empieza un rechazo de ese servicio (una regla por alternativa)."""
    def at(off, bits):
        return _payload(doff, off, bits)
    if svc == "mysql":
        return [[at(24, 8), ">", "1", at(32, 24), "{", "0xff1504,", "0xffa206", "}"]]
    if svc == "redis":
        return [[at(0, 48), "0x2d57524f4e47"]]                              # «-WRONG»
    return [[at(0, 8), "0x45", at(160, 40), "0x3238503031"]]                # «E» … «28P01»


def _worked(svc: str, doff: int) -> list[list[str]]:
    """Lo que el servidor solo contesta a quien ya entró."""
    def at(off, bits):
        return _payload(doff, off, bits)
    if svc == "mysql":   # la respuesta corta a una orden: longitud de un byte, secuencia 1, y no es un error
        return [[at(8, 24), "0x1", at(0, 8), "<", "0x40", at(32, 8), "!=", "0xff"]]
    if svc == "redis":   # «$5», «:1», «*2»: datos (a quien no entró, Redis solo le da errores)
        return [[at(0, 8), "{", "0x24,", "0x2a,", "0x3a", "}", at(8, 8), "0x30-0x39"]]
    return [[at(0, 40), "0x5200000008", at(40, 32), "0x0"],                 # AuthenticationOk
            [at(0, 8), "{", "0x31,", "0x32,", "0x43,", "0x44,", "0x54", "}", at(8, 16), "0x0"]]   # 1 2 C D T


def _nopw_cmds() -> list[list[str]]:
    """El rechazo de MySQL que acaba en «password: NO)» vuelve sin contarse; el resto suma. nftables no lee desde el
    final del paquete: cada regla mira cuatro bytes en un sitio fijo y sirve para tres longitudes."""
    R = ["nft", "add", "rule", "inet", "arx", NOPW]
    cmds = [R + ["meta", "length", f"{a}-{a + 2}", f"@nh,{(a - 4) * 8},32",
                 *NOPW_TAIL.split(" "), "return"] for a in range(NOPW_LEN[0], NOPW_LEN[1], 3)]
    return cmds + [R + ["meta", "nfproto", nfp, "add", f"@svc_my{fam}", "{", ip, "daddr", "counter", "}"]
                   for fam, ip, nfp in ((4, "ip", "ipv4"), (6, "ip6", "ipv6"))]


def ensure_cmds(listing: str, want: dict[str, set[int]]) -> list[list[str]]:
    """Lo que falta en la tabla de Arx (vacío si ya está como debe). Sin nada que mirar, la cadena queda vacía."""
    from arx.modules import response
    from arx.modules.smbwatch import INTERNAL
    present = f"chain {CHAIN} " in listing
    body = response._nft_chain(listing, CHAIN) if present else ""
    if not want:
        return [["nft", "flush", "chain", "inet", "arx", CHAIN]] if body.strip() else []
    cmds: list[list[str]] = []
    rebuild = f'"{marker(want)}"' not in body
    if present and rebuild:
        cmds.append(["nft", "flush", "chain", "inet", "arx", CHAIN])
    for fam, typ in ((4, "ipv4_addr"), (6, "ipv6_addr")):
        for name, size, minutes in [(f"svc_{SERVICES[s][0]}{fam}", SETS_SIZE, WINDOW_MIN) for s in sorted(want)] + \
                [(f"svc_ok{fam}", OK_SIZE, 24 * 60)]:
            if f"set {name} " not in listing:
                cmds.append(["nft", "add", "set", "inet", "arx", name, "{", "type", f"{typ};", "size", f"{size};",
                             "flags", "dynamic,timeout;", "timeout", f"{minutes}m;", "}"])
    if not present:
        cmds.append(["nft", "add", "chain", "inet", "arx", CHAIN])
    if f"jump {CHAIN}" not in response._nft_chain(listing, "output"):
        cmds.append(["nft", "add", "rule", "inet", "arx", "output", "jump", CHAIN])
    if not rebuild:
        return cmds
    if "mysql" in want:
        cmds.append(["nft", "flush" if f"chain {NOPW} " in listing else "add", "chain", "inet", "arx", NOPW])
        cmds += _nopw_cmds()
    R = ["nft", "add", "rule", "inet", "arx", CHAIN]
    every = sorted({p for s in want.values() for p in s})
    # la marca va en la primera regla: si la tanda se corta a medias (va en una sola transacción) no queda
    cmds.append(R + ["tcp", "sport", "!=", "{", ", ".join(map(str, every)), "}", "return", "comment",
                     f'"{marker(want)}"'])
    for fam, ip in ((4, "ip"), (6, "ip6")):
        cmds.append(R + [ip, "daddr", "{", ", ".join(INTERNAL[fam]), "}", "return"])
    cmds.append(R + ["ct", "state", "!=", "established", "return"])
    fams = ((4, "ip", "ipv4"), (6, "ip6", "ipv6"))
    for svc in sorted(want):
        head = ["tcp", "sport", "{", ", ".join(map(str, sorted(want[svc]))), "}"]
        for doff in (5, 8):   # sin opciones, o con la marca de tiempo: las dos cabeceras de un paquete con datos
            for match in _failed(svc, doff):
                if svc == "mysql":
                    cmds.append(R + [*head, "tcp", "doff", str(doff), "meta", "length", "<", "400", *match, "goto", NOPW])
                    continue
                for fam, ip, nfp in fams:
                    # «add» y no «update»: la ventana no se alarga con cada fallo, y el contador sigue sumando
                    cmds.append(R + ["meta", "nfproto", nfp, *head, "tcp", "doff", str(doff), "meta", "length", "<",
                                     "400", *match, "add", f"@svc_{SERVICES[svc][0]}{fam}", "{", ip, "daddr",
                                     "counter", "}", "return"])
    for fam, ip, nfp in fams:   # quien ya se conoce no paga las comparaciones de abajo en cada respuesta
        cmds.append(R + ["meta", "nfproto", nfp, ip, "daddr", f"@svc_ok{fam}", "return"])
    for svc in sorted(want):
        head = ["tcp", "sport", "{", ", ".join(map(str, sorted(want[svc]))), "}"]
        for doff in (5, 8):
            for match in _worked(svc, doff):
                for fam, ip, nfp in fams:
                    cmds.append(R + ["meta", "nfproto", nfp, *head, "tcp", "doff", str(doff), *match, "add",
                                     f"@svc_ok{fam}", "{", ip, "daddr", "}", "return"])
    return cmds


def ensure(want: dict[str, set[int]], listing: str | None = None, run=None) -> bool:
    from arx.modules import response
    if listing is None:
        listing = response._table_listing()
    if not listing:
        return False
    cmds = ensure_cmds(listing, want)
    return not cmds or bool((run or (lambda c: response._run_nft_cmds(c, own=True)))(cmds))


# --- el barrido ---

def _counts(svc: str, read) -> dict[str, int]:
    """{dirección: rechazos en la ventana}. En Redis, varios en un mismo paquete: por sus bytes (64 cada uno)."""
    import ipaddress
    out: dict[str, int] = {}
    for fam in (4, 6):
        els = read(f"svc_{SERVICES[svc][0]}{fam}")
        for e in els if isinstance(els, list) else ():
            key, counter = e.get("key"), e.get("counter")
            if not key or len(key) not in (4, 16) or not counter:
                continue
            total, packets = counter
            if svc == "redis":
                packets = max(packets, (total - 60 * packets) // 64)
            out[str(ipaddress.ip_address(key))] = int(packets)
    return out


def known() -> set[str]:
    """Las direcciones que en los últimos 30 días trabajaron con una base de datos de este servidor."""
    st = config.read_json(_state_path(), {}) or {}
    now = obstime.steady()
    book = st.get("known") if isinstance(st.get("known"), dict) else {}
    return {ip for ip, t in book.items() if isinstance(t, (int, float)) and now - t <= KNOWN_DAYS * DAY_S}


@serialized("authwatch", soft=True)
def sweep(now: float | None = None, want=None, read=None, ensure_fn=None, own=None, learning: bool | None = None) -> list[dict]:
    from arx.modules import authlogs, authsvc, nftnl, recon, response, smbwatch
    if want is None:
        if not sys.platform.startswith("linux") or not (response._is_linux_root() and response._nft_available()):
            return []
        want = ports()
    present = bool(want) or CHAIN in (response._table_listing() or "")
    if not present or not (ensure_fn or ensure)(want) or not want:
        return []
    now = obstime.steady() if now is None else now
    read = read or nftnl.set_elements
    st = config.read_json(_state_path(), {}) or {}
    book = {ip: t for ip, t in (st.get("known") or {}).items() if now - t <= KNOWN_DAYS * DAY_S}
    said = {k: t for k, t in (st.get("said") or {}).items() if now - t <= WINDOW_MIN * 60}
    dirty = len(book) != len(st.get("known") or {}) or len(said) != len(st.get("said") or {})
    fails = {svc: _counts(svc, read) for svc in want}
    worked = {ip for fam in (4, 6) for ip in smbwatch._ips(read(f"svc_ok{fam}"), OK_SIZE)}
    own = own if own is not None else (recon.local_ips() if any(fails.values()) else set())
    out: list[dict] = []
    elsewhere: set[str] | None = None
    for svc, counts in fails.items():
        logged = authlogs.fired(svc) if svc == "mysql" and counts else set()
        for ip, n in counts.items():
            if n < LIMIT or authsvc._internal(ip, own):
                continue
            key = f"{svc}|{ip}"
            if key in said:
                if ip in worked and ip not in book and f"in|{key}" not in said:
                    said[f"in|{key}"], dirty = now, True
                    out.append(_guessed(svc, ip, n))
                continue
            said[key], dirty = now, True
            if ip not in logged:
                cold = False
                if ip not in book:
                    # aquí no se ve con cuántas cuentas prueba: recién instalado, solo se bloquea si consta por otro lado
                    learning = authsvc.logins_unknown() if learning is None else learning
                    if learning:
                        elsewhere = authlogs._failed_elsewhere(now) if elsewhere is None else elsewhere
                        cold = ip not in elsewhere
                out.append(finding(svc, ip, n, client="learning" if cold else ip in book))
    for ip in worked:
        if ip not in book and any(c.get(ip, 0) >= LIMIT for c in fails.values()):
            continue   # entró tras una ráfaga: no por eso es de la casa
        if now - book.get(ip, -1e12) >= DAY_S:
            if ip not in book and len(book) >= KNOWN_MAX:
                book.pop(min(book, key=book.get))
            book[ip], dirty = now, True
    if dirty:
        config.write_json(_state_path(), {"known": book, "said": said}, soft=True)
    return out


def finding(svc: str, ip: str, n: int, client: bool | str = False) -> dict:
    from arx.modules import authlogs
    name = authlogs.label(svc)
    if client == "learning":
        why = tr("many wrong passwords from an address nobody is known to log in from yet: Arx is still learning who uses "
                 "this server, so it is not blocked. If it is a program of yours, give it the new password")
    elif client:
        why = tr("that computer normally works with this database: its password was probably changed and a program there "
                 "still has the old one. It is not blocked: check its configuration")
    else:
        why = tr("brute force against {service}: nobody legitimate fails this often from one place", service=name) + \
            ". " + tr("A database should not be open to the internet: let only the computers that use it reach its port")
    return {"sev": "med" if client else "high", "kind": "auth_bruteforce",
            "detail": tr("{fails} failed logins to {service} from {ip}", fails=n, service=name, ip=ip), "why": why,
            "target": {"ip": ip, "user": "?", "service": svc, "fails": n, "kernel": True,
                       **({"client": client} if client else {})},
            "fp_key": f"auth_bruteforce|{svc}{'-client' if client else ''}|{ip}"}


def _guessed(svc: str, ip: str, n: int) -> dict:
    from arx.modules import authlogs, authsvc
    return {"sev": "crit", "kind": "credential_guessed",
            "detail": tr("{ip} is working inside {service} right after {n} failed logins from there", ip=ip,
                         service=authlogs.label(svc), n=n),
            "why": tr("a password that was guessed: whoever tried it is now inside with that account. "
                      "Change that password and close its sessions"),
            "target": {"ip": ip, "user": "?", "service": svc, "origin": authsvc.origin_net(ip), "fails": n,
                       "kernel": True},
            "fp_key": f"credential_guessed|{svc}|?|{ip}"}


# --- las propuestas: que la base de datos escriba sus fallos ---

_MYSQL = ["mysql", "--protocol=socket", "--connect-timeout=5", "-N", "-B", "-e"]
_PSQL = ["runuser", "-u", "postgres", "--", "psql", "-X", "-w", "-A", "-t", "-c"]
_STEPS = {   # propuesta → (cliente, cómo se pregunta, cómo se pone, cómo se quita, la línea a mano)
    MYSQL_PID: (_MYSQL, "SELECT @@GLOBAL.log_error_verbosity", ("SET PERSIST log_error_verbosity = 3",),
                ("SET GLOBAL log_error_verbosity = 2", "RESET PERSIST log_error_verbosity"),
                "log_error_verbosity = 3"),
    PG_PID: (_PSQL, "SHOW log_connections", ("ALTER SYSTEM SET log_connections = 'on'", "SELECT pg_reload_conf()"),
             ("ALTER SYSTEM RESET log_connections", "SELECT pg_reload_conf()"), "log_connections = on"),
}


def _sql(argv: list[str], sql: str, run=None) -> str | None:
    """Lo que contesta la base de datos por su socket local, o None si no se pudo preguntar."""
    if run is None and not runcmd.tool(argv[0]):
        return None
    try:
        r = (run or runcmd.run)([*argv, sql], capture_output=True, text=True, errors="replace", timeout=15)
    except (OSError, subprocess.SubprocessError):
        return None
    return r.stdout.strip() if r.returncode == 0 else None


def _exposed() -> dict[str, set[int]]:
    from arx.modules import response
    return ports() if sys.platform.startswith("linux") and response._is_linux_root() else {}


def needs(run=None, want=None) -> list[str]:
    """Las propuestas que tienen sentido aquí: la base de datos está abierta y hoy no escribe sus fallos con su IP."""
    want = _exposed() if want is None else want
    out = []
    if want.get("mysql") and any(os.path.exists(p) for p in SERVICES["mysql"][1] if p.endswith("/mysqld")
                                 and "mariadb" not in os.path.realpath(p)):   # MariaDB ya los escribe de serie
        if _sql(_STEPS[MYSQL_PID][0], _STEPS[MYSQL_PID][1], run) in ("1", "2", None):
            out.append(MYSQL_PID)
    if want.get("pg") and _sql(_STEPS[PG_PID][0], _STEPS[PG_PID][1], run) in ("off", ""):
        out.append(PG_PID)
    return out


def owns(pid: str) -> bool:
    return pid in _STEPS


def applied() -> list[str]:
    st = config.read_json(_applied_path(), {}) or {}
    return [p for p in _STEPS if st.get(p)]


def proposals(run=None, want=None) -> list[dict]:
    now = time.monotonic()
    if run is None and now - _state["probe_at"] < PROBE_TTL_S:
        want_pids = _state["probe"]
    else:
        want_pids = needs(run, want)
        if run is None:
            _state.update(probe=want_pids, probe_at=now)
    have = applied()
    return [{"id": pid, "kind": "posture", "title": tr(TITLES[pid]),
             "why": tr("a wrong password that arrives encrypted cannot be counted from outside: with this the database "
                       "writes it with its address, and Arx blocks whoever keeps trying"),
             "notes": [tr("it sets {line}; undo with:  arx proposals revert {pid}", line=_STEPS[pid][4], pid=pid)]}
            for pid in want_pids if pid not in have]


def _all(argv, sqls, run) -> bool:
    return all(_sql(argv, sql, run) is not None for sql in sqls)


@serialized("authwatch")
def apply(pid: str, run=None) -> str:
    from arx.modules import response
    if pid not in _STEPS:
        return tr("unknown proposal {pid}", pid=pid)
    argv, _ask, do, undo, line = _STEPS[pid]
    if not _all(argv, do, run):
        for sql in undo:   # a medias no se queda
            _sql(argv, sql, run)
        return tr("not applied: the database did not let Arx in through its local socket. By hand: write {line} in its "
                  "configuration and restart it", line=line)
    st = config.read_json(_applied_path(), {}) or {}
    config.write_json(_applied_path(), {**st, pid: True})
    _state["probe_at"] = -1e9
    response.record({"kind": "proposal_applied", "detail": tr(TITLES[pid]), "result": line})
    return tr("done: {title}. Undo with:  arx proposals revert {pid}", title=tr(TITLES[pid]), pid=pid)


@serialized("authwatch")
def revert(pid: str, run=None) -> str:
    from arx.modules import response
    st = config.read_json(_applied_path(), {}) or {}
    if pid not in _STEPS or not st.get(pid):
        return tr("proposal {pid} is not applied", pid=pid)
    argv, _ask, _do, undo, line = _STEPS[pid]
    if not _all(argv, undo, run):
        return tr("not undone: the database did not let Arx in through its local socket. By hand: remove {line} from "
                  "its configuration and restart it", line=line)
    config.write_json(_applied_path(), {k: v for k, v in st.items() if k != pid})
    _state["probe_at"] = -1e9
    response.record({"kind": "proposal_reverted", "detail": tr(TITLES[pid])})
    return tr("undone: {title}", title=tr(TITLES[pid]))
