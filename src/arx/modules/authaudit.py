"""Accesos sin journald (B63): los que el propio núcleo entrega por el canal de lectura de la auditoría.

Sin journald, `sshd`, `sudo` y `su` solo dejan su línea en un fichero de syslog, que rellena cualquiera que hable con
syslog. Los mismos programas mandan además cada intento a la auditoría del núcleo, y ese envío pide CAP_AUDIT_WRITE: el
núcleo pone delante el pid y el uid de quien lo manda. De ahí salen los accesos y los fallos, con el binario de ese pid
comprobado y el origen leído de su conexión.

Formatos (registros de usuario, `msg='…'`):
- Linux 5.10-6.12, kernel/audit.c `audit_log_common_recv_msg`: `pid=N uid=N auid=N ses=N [subj=…] msg='…'`.
- Linux-PAM 1.4-1.7, libpam/pam_audit.c: `op=PAM:authentication grantors=… acct="…" exe="…" hostname=… addr=…
  terminal=… res=success|failed` (USER_AUTH) y `op=PAM:session_open …` (USER_START).
- OpenSSH 8.7-10.0, audit-linux.c: `op=login acct="…"|id=N exe="…" hostname=… addr=… terminal=… res=…` (USER_LOGIN). Una
  cuenta que no existe va como «(invalid user)», «(unknown user)» o «(unknown)».
- OpenSSH de CentOS Stream 9 (openssh-7.6p1-audit.patch): además `op=password|pubkey|pubkey_auth|…` (USER_AUTH).
- libaudit 3.0-4.0, `audit_encode_nv_string`: un valor con espacios o comillas va en hexadecimal y sin comillas.
"""
from __future__ import annotations

import ctypes
import os
import re
import socket
import struct
import threading
import time

from arx.modules import auditnl, exeid, vitals
from arx.textio import textread

USER_AUTH, USER_START, USER_LOGIN = 1100, 1105, 1112
TYPES = (USER_AUTH, USER_START, USER_LOGIN)
PROC = "/proc"
QUEUE_MAX = 5000          # sucesos por barrido; lo que no cabe se cuenta
PEERS_MAX = 4096          # conexiones recordadas (pid → origen)
SOURCES_MAX = 4096        # direcciones con su cuenta de intentos
SOURCE_S = 120.0          # sin nada nuevo en este tiempo, la cuenta de una dirección empieza de cero
TCP_TTL_S = 1.0           # /proc/net/tcp se lee como mucho una vez por segundo
STATUS_S = 60.0
FILE_WAIT_S = 20.0        # un acceso del fichero espera esto a que la auditoría lo confirme
NO_PORT = 100000          # sin puerto a la vista, la conexión se nombra con su pid por encima de cualquier puerto
_SO_ATTACH_FILTER = 26
_HEX_RE = re.compile(r"^(?:[0-9A-Fa-f]{2}){1,256}$")
_HEAD_RE = re.compile(r"^pid=(\d{1,10}) uid=(\d{1,10}) auid=(\d{1,10})[^']{0,600} msg='")
_NOBODY = {"(invalid user)", "(unknown user)", "(unknown)", "?", ""}
_PASSWORD_OPS = {"PAM:authentication", "password", "challenge-response"}
_KEY_OPS = {"pubkey_auth", "pubkey", "hostbased_auth", "hostbased"}

_state: dict = {"armed": False, "thread": None, "sock": None, "queue": [], "lost": 0, "heard": None, "wake": None,
                "status_at": None, "enabled": False, "lock": threading.Lock()}
_peers: dict[tuple, tuple] = {}    # (pid, comienzo) → (ip, puerto)
_tcp: dict = {"at": None, "inodes": {}}
_methods: dict[tuple, tuple] = {}  # (cuenta, ip) → (método, cuándo): cómo pasó la autenticación de esa conexión
_file: list[tuple] = []            # accesos del fichero que la auditoría aún no ha confirmado
_heard: dict[tuple, tuple] = {}    # (cuenta, ip, puerto) → (acceso, cuándo): los que sí contó la auditoría
_sources: dict[str, dict] = {}     # ip → sus intentos por clase
_told: dict[tuple, list] = {}      # (clase, ip, puerto) → [cuántas, acceso]: lo ya contado que journald puede repetir
_back: dict = {"at": None}         # desde cuándo vuelve a contestar journald
TOLD_MAX = 20000
BACK_S = 300.0                     # lo atrasado de journald llega en las primeras lecturas
_LINE_RE = re.compile(r"^(Accepted|Failed|Invalid user) .* from ([0-9a-fA-F.:]{2,45}) port (\d{1,5})(?: ssh2(?:: .*)?)?\s*$")


def reset() -> None:
    stop()
    _state.update(armed=False, queue=[], lost=0, heard=None, wake=None, status_at=None, enabled=False)
    _tcp.update(at=None, inodes={})
    _back["at"] = None
    for d in (_peers, _methods, _sources, _file, _heard, _told):
        d.clear()


def fields(body: str) -> dict | None:
    """Los campos de un registro de usuario: los que pone el núcleo (`pid`, `uid`, `auid`) y los del mensaje. Lo que
    escribe quien manda el registro va tras `msg='` y nunca pisa a los del núcleo."""
    m = _HEAD_RE.match(body)
    if not m:
        return None
    out: dict = {}
    for word in body[m.end():].rstrip().removesuffix("'").split(" "):
        name, sep, value = word.partition("=")
        if not sep or name in out:
            continue
        if len(value) >= 2 and value[0] == value[-1] == '"':
            value = value[1:-1]
        elif name == "acct" and _HEX_RE.match(value):
            value = bytes.fromhex(value).decode("utf-8", "replace")
        out[name] = value
    out.update(pid=int(m.group(1)), uid=int(m.group(2)), auid=int(m.group(3)))
    return out


def _program(pid: int) -> str | None:
    """`ssh`, `sudo` o `su` si ese pid corre de verdad el binario de este servidor; None si no (otra cosa con el mismo
    nombre, el de un contenedor, o un proceso que ya no está)."""
    from arx.modules import sensors
    try:
        exe = os.readlink(f"{PROC}/{pid}/exe")
    except OSError:
        return None
    if _pid_ns(pid) != _pid_ns(1):
        return None            # el sshd de un contenedor habla de sus cuentas, no de las de este servidor
    if exe in sensors._LOCAL_AUTH_EXES:
        kind = sensors._LOCAL_AUTH_EXES[exe]
    elif exe in (sensors.sshd_exes_filter() or ()):
        kind = "ssh"
    else:
        return None
    return None if exeid.another(pid, exe, PROC) else kind


def _pid_ns(pid: int) -> str | None:
    try:
        return os.readlink(f"{PROC}/{pid}/ns/pid")
    except OSError:
        return None


def _began(pid: int) -> str | None:
    try:
        return textread(f"{PROC}/{pid}/stat", errors="replace").rpartition(")")[2].split()[19]
    except (OSError, IndexError):
        return None


def _inodes() -> dict[str, tuple]:
    from arx.modules import recon
    now = time.monotonic()
    if _tcp["at"] is None or now - _tcp["at"] >= TCP_TTL_S:
        got = {}
        for name in ("tcp", "tcp6"):
            try:
                text = textread(f"{PROC}/net/{name}")
            except OSError:
                continue
            for c in recon._parse_procfs_conns(text, name):
                if c.get("inode") not in ("", "0"):
                    got[c["inode"]] = (str(c["remote_ip"]).removeprefix("::ffff:"), int(c["remote_port"]))
        _tcp.update(at=now, inodes=got)
    return _tcp["inodes"]


def _peer(pid: int) -> tuple | None:
    """(ip, puerto) del otro extremo de la conexión que atiende ese sshd, según el núcleo."""
    me = (pid, _began(pid))        # con su comienzo: el pid de una conexión que acabó lo tendrá otra
    if me[1] and me in _peers:
        return _peers[me]
    links = []
    try:
        for fd in os.listdir(f"{PROC}/{pid}/fd"):
            try:
                link = os.readlink(f"{PROC}/{pid}/fd/{fd}")
            except OSError:
                continue
            if link.startswith("socket:["):
                links.append(link[8:-1])
    except OSError:
        return None
    for fresh in (False, True):
        if fresh:
            if _tcp["at"] is not None and time.monotonic() - _tcp["at"] < 0.05:
                break
            _tcp["at"] = None      # una conexión de hace un instante aún no estaba en la lectura guardada
        known = _inodes()
        for inode in links:
            if inode in known:
                _peers[me] = known[inode]
                while len(_peers) > PEERS_MAX:
                    _peers.pop(next(iter(_peers)))
                return known[inode]
    return None


def note(typ: int, body: str) -> bool:
    """Un registro de la auditoría. True si era de los que se usan."""
    f = fields(body)
    if f is None or f["uid"] != 0 and typ != USER_AUTH:
        return False
    kind = _program(f["pid"])
    ev = None
    if kind in ("sudo", "su"):
        if typ == USER_AUTH and f.get("op") == "PAM:authentication" and f.get("res") == "failed":
            ev = {"kind": kind, "acct": f.get("acct") or "", "uid": f["uid"]}
    elif kind == "ssh" and f["uid"] == 0:
        peer = _peer(f["pid"])
        ip = peer[0] if peer else _address(f.get("addr"))
        if ip:
            ev = {"kind": "ssh", "typ": typ, "op": f.get("op") or "", "ok": f.get("res") == "success",
                  "acct": f.get("acct") or "", "id": f.get("id"), "ip": ip, "pid": f["pid"],
                  "port": peer[1] if peer else NO_PORT + f["pid"], "at": time.monotonic()}
    if ev is None:
        return False
    with _state["lock"]:
        if len(_state["queue"]) < QUEUE_MAX:
            _state["queue"].append(ev)
        else:
            _state["lost"] += 1
        if kind == "ssh":
            _state["heard"] = time.monotonic()
    if _state["wake"] is not None and (kind != "ssh" or typ != USER_AUTH and ev["ok"]):
        _state["wake"]("login")   # un acceso o un fallo de sudo se mira ya; los fallos de fuera, en su barrido
    return True


def _address(text) -> str | None:
    import ipaddress
    try:
        return str(ipaddress.ip_address(str(text or ""))).removeprefix("::ffff:")
    except ValueError:
        return None


# --- de los registros a las líneas que ya se saben leer ---

def _account(ev: dict) -> str | None:
    name = ev["acct"]
    if not name and str(ev.get("id") or "").isdigit():
        import pwd
        try:
            name = pwd.getpwuid(int(ev["id"])).pw_name
        except (KeyError, OverflowError):
            return None
    return name if name and not re.search(r"[\x00-\x20\x7f]", name) else None


def _ssh_line(ev: dict) -> tuple | None:
    """(línea, acceso) como la escribiría sshd, o None si ese registro no añade nada a los anteriores.

    Un mismo intento deja uno, dos o tres registros según cómo se compiló sshd (PAM, `op=password`, `op=login`): se
    cuenta cada clase aparte y el intento es la que más lleva, así ninguna mezcla cuenta dos veces."""
    ip, port, now = ev["ip"], ev["port"], ev["at"]
    if ev["ok"]:
        user = _account(ev)
        if ev["typ"] == USER_AUTH:
            if user and user not in _NOBODY:
                how = "password" if ev["op"] in _PASSWORD_OPS else "publickey" if ev["op"] in _KEY_OPS else None
                if how:
                    _methods[(user, ip)] = (how, now)
                    while len(_methods) > SOURCES_MAX:
                        _methods.pop(next(iter(_methods)))
            return None
        if ev["typ"] == USER_START and ev["op"] != "PAM:session_open" or not user or user in _NOBODY:
            return None
        s = _source(ip, now)
        if port in s["in"]:
            return None        # la misma conexión: la sesión de PAM y la de la terminal
        s["in"] = [*s["in"][-63:], port]
        how, at = _methods.pop((user, ip), (None, 0.0))
        how = how if how and now - at <= SOURCE_S else "publickey"
        return (f"Accepted {how} for {user} from {ip} port {port} ssh2",
                {"user": user, "origin": ip, "port": port, "method": how, "key_type": None, "fingerprint": None,
                 "cert": None, "vouched": True})
    if ev["typ"] == USER_START:
        return None
    s = _source(ip, now)
    raw = ev["acct"]
    if ev["typ"] == USER_LOGIN:
        if raw in _NOBODY:
            if port not in s["bad"]:       # sshd lo dice una vez al saber que la cuenta no existe, y otra por intento
                s["bad"] = [*s["bad"][-63:], port]
                return f"Invalid user {raw or '?'} from {ip} port {port}", None
        s["login"] += 1
    elif ev["op"] == "PAM:authentication":
        s["pam"] += 1
    elif ev["op"] in _PASSWORD_OPS:
        s["pass"] += 1
    elif ev["op"] in _KEY_OPS:
        s["key"][ev["op"]] = s["key"].get(ev["op"], 0) + 1   # la firma y el método se dicen por separado
    else:
        return None
    words, keys = max(s["pam"], s["pass"]), max(s["key"].values(), default=0)
    if words > s["words"]:
        s["words"], how = words, "password"
    elif max(keys, s["login"] - s["words"]) > s["keys"]:
        s["keys"], how = max(keys, s["login"] - s["words"]), "publickey"
    else:
        return None
    name = raw.replace("\n", " ").replace("\r", " ")[:128] or "?"
    bad = "invalid user " if port in s["bad"] or raw in _NOBODY else ""
    return f"Failed {how} for {bad}{name} from {ip} port {port} ssh2", None


def _source(ip: str, now: float) -> dict:
    s = _sources.pop(ip, None)
    if s is None or now - s["t"] > SOURCE_S:
        s = {"login": 0, "pam": 0, "pass": 0, "key": {}, "words": 0, "keys": 0, "bad": [], "in": []}
    s["t"] = now
    _sources[ip] = s           # al final: la primera es siempre la más antigua
    while len(_sources) > SOURCES_MAX:
        _sources.pop(next(iter(_sources)))
    return s


def _local(ev: dict) -> tuple | None:
    """(programa, línea) de un fallo de sudo o su, como lo escribe cada uno."""
    import pwd
    if ev["kind"] == "sudo":       # sudo pide la contraseña de quien lo usa: `acct` es esa cuenta
        user = _account(ev)
        return ("sudo", f"{user} : 1 incorrect password attempt ; TTY=? ; PWD=? ; USER=root ; COMMAND=?") if user else None
    try:
        user = pwd.getpwuid(ev["uid"]).pw_name
    except (KeyError, OverflowError):
        return None
    to = _account(ev)
    return ("su", f"FAILED SU (to {to}) {user} on none") if to else None


def take() -> dict | None:
    """{"ssh": [(línea, acceso)], "local": [(programa, línea)]} desde la última vez; None si por aquí no llega nada (la
    auditoría está apagada, o los sshd de este servidor no le escriben) y hay que leer el fichero."""
    if not _state["armed"] or not (start() and enabled()):
        return None
    with _state["lock"]:
        got, _state["queue"] = _state["queue"], []
        lost, _state["lost"] = _state["lost"], 0
    if lost:
        vitals.swallowed("authaudit.take", OverflowError(f"{lost} records did not fit"))
    out: dict = {"ssh": [], "local": []}
    for ev in got:
        if ev["kind"] == "ssh":
            if (line := _ssh_line(ev)) is not None:
                out["ssh"].append(line)
                _tell(*line, ev)
        elif (line := _local(ev)) is not None:
            out["local"].append(line)
    return out if _state["heard"] is not None else None


def _tell(line: str, access: dict | None, ev: dict) -> None:
    _back["at"] = None
    what = "Accepted" if access else "Invalid user" if line.startswith("Invalid") else "Failed"
    key = (what, ev["ip"], ev["port"] if ev["port"] < NO_PORT else None)
    n, _a = _told.pop(key, (0, None))
    _told[key] = [n + 1, access]
    while len(_told) > TOLD_MAX:
        _told.pop(next(iter(_told)))


def untold(lines: list[str], now: float | None = None) -> list[str]:
    """Las líneas de journald sin las que la auditoría ya contó mientras journald no contestaba: al volver, lo lee todo
    desde donde se quedó. Cada una se descuenta una vez. Un acceso con llave del que aún no se sabía la huella pasa: la
    trae esta línea."""
    if not _told:
        return lines
    now = time.monotonic() if now is None else now
    if _back["at"] is None:
        _back["at"] = now
    elif now - _back["at"] > BACK_S:
        _told.clear()
        return lines
    out = []
    for line in lines:
        m = _LINE_RE.match(line)
        key = (m.group(1), m.group(2).removeprefix("::ffff:"), int(m.group(3))) if m else None
        if key not in _told and m:
            key = (*key[:2], None)     # la auditoría no vio el puerto de esa conexión
        if key not in _told:
            out.append(line)
            continue
        entry = _told[key]
        entry[0] -= 1
        if entry[0] <= 0:
            del _told[key]
        a = entry[1]
        if a and a["method"] == "publickey" and not a.get("fingerprint"):
            out.append(line)
    return out


def with_file(got: list[tuple], accepted: list[dict], now: float | None = None) -> list[dict]:
    """Los accesos que cuenta el fichero (`parse_accepted` de cada línea) junto a los de la auditoría. Los que son el
    mismo le ponen la huella de la llave, que la auditoría no trae; devuelve los que nadie más confirma pasado un rato:
    los pudo escribir cualquiera, o la auditoría perdió el suyo, así que se cuentan sin avalar."""
    now = time.monotonic() if now is None else now
    _file.extend((a, now) for a in accepted)
    for a in [a for _line, a in got if a]:
        _heard[(a["user"], a["origin"], a["port"])] = (a, now)
    for a, at in list(_file):
        mate = next((h for (user, ip, port), (h, _t) in _heard.items() if (user, ip) == (a["user"], a["origin"])
                     and (port == a["port"] or port > 65535)), None)
        if mate is not None:
            if a["method"] == mate["method"]:
                mate.update({k: a.get(k) for k in ("key_type", "fingerprint", "cert")})
            _file.remove((a, at))
    for key in [k for k, (_a, at) in _heard.items() if now - at > SOURCE_S] + list(_heard)[:-SOURCES_MAX]:
        _heard.pop(key, None)
    late = [a for a, at in _file if now - at > FILE_WAIT_S]
    _file[:] = [(a, at) for a, at in _file if now - at <= FILE_WAIT_S][-SOURCES_MAX:]
    return late


# --- el hilo ---

def _filter() -> bytes:
    """Un filtro del núcleo para el socket: solo los tipos de registro que se usan. En un servidor con muchas reglas de
    auditoría, lo demás ni llega aquí."""
    def ins(code, jt, jf, k):
        return struct.pack("=HBBI", code, jt, jf, k)
    n = len(TYPES)
    prog = [ins(0x28, 0, 0, 4)]                    # ldh [4]: nlmsg_type (en el orden de bytes de la máquina)
    prog += [ins(0x15, n - i, 0, socket.htons(t)) for i, t in enumerate(TYPES)]
    return b"".join([*prog, ins(0x06, 0, 0, 0), ins(0x06, 0, 0, 0xFFFFFFFF)])


def _open() -> socket.socket:
    s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, auditnl.NETLINK_AUDIT)
    try:
        prog = _filter()
        buf = ctypes.create_string_buffer(prog, len(prog))
        s.setsockopt(socket.SOL_SOCKET, _SO_ATTACH_FILTER,
                     struct.pack("@HP", len(prog) // 8, ctypes.addressof(buf)))
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
        s.settimeout(5.0)
        s.bind((0, 1 << (auditnl.AUDIT_NLGRP_READLOG - 1)))
    except OSError:
        s.close()
        raise
    return s


def _run(sock) -> None:
    while True:
        if _state["sock"] is not sock:
            sock.close()           # lo cierra quien lo lee: nadie más puede tenerlo a medias
            return
        try:
            data = sock.recv(1 << 16)
        except TimeoutError:
            continue
        except OSError as err:
            vitals.swallowed("authaudit._run", err)     # ENOBUFS: se perdieron registros; lo siguiente sí llega
            time.sleep(0.2)
            continue
        for typ, _serial, body in auditnl.parse_stream(data):
            if typ.isdigit() and int(typ) in TYPES:
                note(int(typ), body)


def arm(wake=None) -> None:
    """El guardián residente quiere los accesos por aquí cuando no haya journald. Una orden suelta no abre nada."""
    _state["armed"], _state["wake"] = True, wake


def start() -> bool:
    t = _state["thread"]
    if t is not None and t.is_alive() and _state["sock"] is not None:
        return True
    if not hasattr(socket, "AF_NETLINK"):
        return False
    try:
        sock = _open()
    except OSError:
        return False
    _state["sock"] = sock
    _state["thread"] = threading.Thread(target=vitals.keep, args=(_run, sock), name="arx-authaudit", daemon=True)
    _state["thread"].start()
    return True


def stop() -> None:
    """Se deja de escuchar (volvió journald): el hilo cierra lo suyo y acaba."""
    _state["sock"] = _state["thread"] = _state["heard"] = None
    with _state["lock"]:
        _state["queue"] = []


def running() -> bool:
    return _state["sock"] is not None


def enabled() -> bool:
    """¿Deja pasar el núcleo los registros de los programas? (con la auditoría apagada los descarta)"""
    now = time.monotonic()
    if _state["status_at"] is None or now - _state["status_at"] >= STATUS_S:
        got = auditnl.status() or {}
        _state.update(status_at=now, enabled=bool(got.get("enabled")))
        if not _state["enabled"]:
            _state["heard"] = None
    return _state["enabled"]
