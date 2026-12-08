"""Arx · authsvc: fuerza bruta contra otros servicios que SSH (W7, 0.1.0)

SSH no es la única puerta: la autenticación básica de una web, un FTP o una carpeta de Samba también se prueban por
fuerza bruta. Cada fuente es el log que el propio servicio escribe, leído de forma incremental (cursores en un solo
fichero, que solo se reescribe si algo cambió):

  · nginx / Apache: respuestas 401 por IP (formato combined/common, el de por defecto);
  · vsftpd: `FAIL LOGIN: Client "<ip>"` (el último de la línea: el usuario lo manda el cliente);
  · Samba: solo la auditoría JSON (`log level = 1 auth_json_audit:3`). La de texto no: el usuario y la estación los
    manda el atacante y podrían colar otra «remote host [...]» en la misma línea.

Una ráfaga desde una IP es `auth_bruteforce` (como SSH): Tier 1 bloquea esa IP, de forma temporal. Nunca una IP propia
ni interna: detrás de un proxy inverso todas las peticiones llegan desde él, y bloquearlo tiraría la web entera.
Límite: PostgreSQL y MySQL no escriben la IP en la línea del fallo con su configuración por defecto: fuera.

Y los accesos con ÉXITO (W7, segunda parte): quién entra en cada servicio y desde dónde. El origen (la red /24 en IPv4,
/48 en IPv6) de cada cuenta y servicio se aprende mientras la base madura; después, uno nuevo es un aviso medio
(`service_login_new`). Si esa misma IP acababa de fallar varias veces, es una credencial adivinada
(`credential_guessed`, crítico): se bloquea la IP como en la fuerza bruta y se avisa. Fuentes de éxito: la web (2xx/3xx
con usuario de autenticación básica), vsftpd (`OK LOGIN`), Samba (auditoría JSON, `NT_STATUS_OK`) y PostgreSQL con
`log_connections = on` (la IP y la cuenta en dos líneas del mismo pid).
"""
from __future__ import annotations

import glob
import json
import os
import re
import time

from arx import config
from arx.i18n import tr

WINDOW_S = 600
READ_MAX = 4 * 1024 * 1024
LOGS_MAX = 32
THRESHOLD = {"http": 20, "ftp": 6, "smb": 8, "pg": 8}
SOURCES = {
    "http": ("/var/log/nginx/*access*.log", "/var/log/apache2/*access*.log", "/var/log/httpd/*access_log"),
    "ftp": ("/var/log/vsftpd.log",),
    "smb": ("/var/log/samba/log.smbd", "/var/log/samba/log.samba"),
    "pg": ("/var/log/postgresql/postgresql-*.log",),
}
GUESSED_AFTER = 5          # fallos de esa IP en la ventana antes del éxito: credencial adivinada…
GUESSED_USERS = 3          # …o menos fallos pero probando varias cuentas (nadie legítimo se equivoca de cuenta tanto)
ORIGINS_MAX = 64           # orígenes recordados por cuenta y servicio
ACCOUNTS_MAX = 2000
_HTTP_OK_RE = re.compile(r"^([0-9a-fA-F.:]+) \S+ (\S{1,64}) \[[^\]]{1,64}\] \"[^\"]{0,8192}\" [23]\d\d ")
_FTP_OK_RE = re.compile(r"\[pid \d+\] \[(.{0,64})\] OK LOGIN: Client \"(?:::ffff:)?([0-9a-fA-F.:]+)\"\s*$")
_PG_RECV_RE = re.compile(r"\[(\d+)\][^\n]*LOG:\s+connection received: host=([0-9a-fA-F.:]+)")
_PG_AUTH_RE = re.compile(r"\[(\d+)\][^\n]*LOG:\s+connection authorized: user=(\S{1,64})")
_PG_FAIL_RE = re.compile(r"\[(\d+)\][^\n]*FATAL:\s+password authentication failed for user \"(.{1,64})\"")
_HTTP_RE = re.compile(r"^([0-9a-fA-F.:]+) \S+ (\S{1,64}) \[[^\]]{1,64}\] \"[^\"]{0,8192}\" 401 ")
_FTP_RE = re.compile(r"\[pid \d+\] \[(.{0,64})\] FAIL LOGIN: Client \"(?:::ffff:)?([0-9a-fA-F.:]+)\"\s*$")
_SMB_FAIL = {"NT_STATUS_WRONG_PASSWORD", "NT_STATUS_NO_SUCH_USER", "NT_STATUS_LOGON_FAILURE",
             "NT_STATUS_ACCOUNT_LOCKED_OUT", "NT_STATUS_ACCOUNT_DISABLED"}
_SMB_ADDR_RE = re.compile(r"^ipv[46]:(.+):\d+$")


def _cursor_path():
    return config.state_dir() / "authsvc-cursors.json"


def _window_path():
    return config.state_dir() / "sensor-window-authsvc.json"


def _new_lines(paths: list[str], cursors: dict) -> tuple[list[tuple[str, str]], bool]:
    """(ruta, línea) añadidas desde la última vez; la primera vez de cada log arranca al final. ¿Cambió algún cursor?"""
    out, changed = [], False
    for path in paths:
        try:
            st = os.stat(path)
        except OSError:
            continue
        cur = cursors.get(path)
        if cur and cur.get("ino") == st.st_ino and cur.get("off") == st.st_size:
            continue  # nada nuevo: ni se abre
        changed = True
        if cur is None:
            cursors[path] = {"ino": st.st_ino, "off": st.st_size}
            continue
        off = cur.get("off", 0) if cur.get("ino") == st.st_ino and st.st_size >= cur.get("off", 0) else 0
        try:
            with open(path, "rb") as f:
                f.seek(off)
                data = f.read(READ_MAX)
        except OSError:
            continue
        cut = data.rfind(b"\n") + 1
        cursors[path] = {"ino": st.st_ino, "off": off + cut}
        out += [(path, line) for line in data[:cut].decode("utf-8", "replace").splitlines()]
    return out, changed


def _parse(service: str, line: str, pg_hosts: dict | None = None) -> tuple[str, str] | None:
    """(ip, usuario) de un fallo de autenticación, o None."""
    if service == "pg":
        m = _PG_FAIL_RE.search(line)
        ip = (pg_hosts or {}).get(m.group(1)) if m else None
        return (ip, m.group(2)) if ip else None
    if service == "http":
        m = _HTTP_RE.match(line)
        # sin credenciales («-») es el reto de siempre (Basic, Digest, un cliente WebDAV antes de cada petición):
        # fallo es una credencial que se probó y no valió
        return (m.group(1), m.group(2)) if m and m.group(2) != "-" else None
    if service == "ftp":
        m = _FTP_RE.search(line)
        return (m.group(2), m.group(1)) if m else None
    brace = line.find("{")
    if brace < 0 or '"Authentication"' not in line:
        return None
    try:
        a = json.loads(line[brace:]).get("Authentication") or {}
    except (ValueError, AttributeError):
        return None
    m = _SMB_ADDR_RE.match(str(a.get("remoteAddress") or ""))
    if a.get("status") not in _SMB_FAIL or not m:
        return None
    return m.group(1).strip("[]"), str(a.get("clientAccount") or "?")[:64]


def _parse_ok(service: str, line: str, pg_hosts: dict) -> tuple[str, str] | None:
    """(ip, usuario) de un acceso con éxito, o None. PostgreSQL: la IP llega en «connection received» y la cuenta en
    «connection authorized» del mismo pid; `pg_hosts` las une."""
    if service == "http":
        m = _HTTP_OK_RE.match(line)
        return (m.group(1), m.group(2)) if m and m.group(2) != "-" else None
    if service == "ftp":
        m = _FTP_OK_RE.search(line)
        return (m.group(2), m.group(1)) if m else None
    if service == "pg":
        m = _PG_RECV_RE.search(line)
        if m:
            pg_hosts[m.group(1)] = m.group(2)
            if len(pg_hosts) > 4096:
                pg_hosts.pop(next(iter(pg_hosts)))
            return None
        m = _PG_AUTH_RE.search(line)
        ip = pg_hosts.get(m.group(1)) if m else None
        return (ip, m.group(2)) if ip else None
    brace = line.find("{")
    if brace < 0 or '"Authentication"' not in line:
        return None
    try:
        a = json.loads(line[brace:]).get("Authentication") or {}
    except (ValueError, AttributeError):
        return None
    m = _SMB_ADDR_RE.match(str(a.get("remoteAddress") or ""))
    if a.get("status") != "NT_STATUS_OK" or not m or not a.get("clientAccount"):
        return None
    return m.group(1).strip("[]"), str(a.get("clientAccount"))[:64]


def origin_net(ip: str) -> str | None:
    """La red de origen que se aprende: /24 en IPv4, /48 en IPv6 (una IP dinámica cambia dentro de ella)."""
    import ipaddress
    try:
        a = ipaddress.ip_address(ip.removeprefix("::ffff:"))
    except ValueError:
        return None
    return str(ipaddress.ip_network(f"{a}/{24 if a.version == 4 else 48}", strict=False))


def _origins_path():
    return config.state_dir() / "authsvc-origins.json"


def _internal(ip: str, own: set[str]) -> bool:
    import ipaddress

    from arx.modules import sensors
    if ip in own:
        return True
    try:
        a = ipaddress.ip_address(ip.removeprefix("::ffff:"))
    except ValueError:
        return True  # lo que no es una IP no se bloquea
    return a.is_loopback or sensors._private(str(a))


def scan(now: float | None = None, sources: dict | None = None, learning: bool | None = None,
         known: set | None = None) -> list[dict]:
    """Fuerza bruta y accesos con éxito desde orígenes nuevos. `learning`: la base aún madura (se aprende sin avisar);
    `known`: los «servicio|cuenta@red» que la base ya acepta (arx accept)."""
    from arx.modules import recon
    now = time.time() if now is None else now
    sources = SOURCES if sources is None else sources
    if learning is None or known is None:
        learning, known = _base_state()
    cursors = config.read_json(_cursor_path(), {}) or {}
    origins = config.read_json(_origins_path(), {}) or {}
    origins_changed = False
    pg_hosts: dict = {}
    # ventana de inicio fijo: renovarla con cada fallo la hacía eterna (20 fallos en horas acababan bloqueando)
    win = {k: v for k, v in (config.read_json(_window_path(), {}) or {}).items()
           if now - v.get("start", v.get("t", 0)) <= WINDOW_S}
    own = None
    fired, touched = [], False
    for service, patterns in sources.items():
        paths = sorted({p for pat in patterns for p in glob.glob(pat)})[:LOGS_MAX]
        lines, changed = _new_lines(paths, cursors)
        touched = touched or changed
        for _path, line in lines:
            ok = _parse_ok(service, line, pg_hosts)
            if ok:
                ip, user = ok
                if own is None:
                    own = recon.local_ips()
                if _internal(ip, own):
                    continue
                f, origins_changed = _success(service, ip, user, origins, win, now, learning, known,
                                              origins_changed)
                if f:
                    fired.append(f)
                    touched = True
                continue
            got = _parse(service, line, pg_hosts)
            if not got:
                continue
            ip, user = got
            if own is None:
                own = recon.local_ips()
            if _internal(ip, own):
                continue
            key = f"{service}|{ip}"
            e = win.setdefault(key, {"start": now, "t": now, "fails": 0, "users": {}})
            e["t"], e["fails"] = now, e["fails"] + 1
            if len(e["users"]) < 50 or user in e["users"]:
                e["users"][user] = e["users"].get(user, 0) + 1
            touched = True
            if e["fails"] >= THRESHOLD[service] and not e.get("fired"):
                e["fired"] = True
                top = max(e["users"], key=e["users"].get)
                fired.append({
                    "sev": "high", "kind": "auth_bruteforce",
                    "detail": tr("{fails} failed logins to {service} from {ip} (most tried user: {user})",
                                 fails=e["fails"], service=service.upper(), ip=ip, user=top),
                    "why": tr("brute force against {service}: nobody legitimate fails this often from one place",
                              service=service.upper()),
                    "target": {"ip": ip, "user": top, "service": service},
                    "fp_key": f"auth_bruteforce|{service}|{ip}"})
    if touched:
        config.write_json(_cursor_path(), cursors)
        config.write_json(_window_path(), win)
    if origins_changed:
        config.write_json(_origins_path(), origins)
    return fired


def _base_state() -> tuple[bool, set]:
    from arx.modules import baseline
    base = baseline.load() or {}
    sealed = bool((base.get("meta") or {}).get("sealed"))
    learning = not sealed or baseline.in_maturation(base)
    return learning, set(((base.get("sets") or {}).get("service_logins") or {}).keys())


def _success(service: str, ip: str, user: str, origins: dict, win: dict, now: float, learning: bool, known: set,
             changed: bool) -> tuple[dict | None, bool]:
    """Un acceso con éxito. Devuelve (hallazgo o None, si cambió lo aprendido)."""
    net = origin_net(ip)
    if net is None:
        return None, changed
    acct = f"{service}|{user}"
    item = f"{acct}@{net}"
    seen = origins.setdefault(acct, {})
    w = win.get(f"{service}|{ip}") or {}
    failed = w.get("fails", 0)
    if failed >= GUESSED_AFTER or (failed >= GUESSED_USERS and len(w.get("users") or {}) >= GUESSED_USERS):
        win.pop(f"{service}|{ip}", None)   # un éxito tras la ráfaga: un aviso, no uno por petición
        return {"sev": "crit", "kind": "credential_guessed",
                "detail": tr("{user} logged into {service} from {ip} right after {n} failed attempts from there",
                             user=user, service=service.upper(), ip=ip, n=failed),
                "why": tr("a password that was guessed: whoever tried it is now inside with that account"),
                "target": {"ip": ip, "user": user, "service": service, "origin": net},
                "fp_key": f"credential_guessed|{service}|{user}|{ip}"}, changed
    if net in seen or item in known:
        return None, changed
    if len(seen) >= ORIGINS_MAX:
        seen.pop(min(seen, key=seen.get))
    if len(origins) > ACCOUNTS_MAX:
        origins.pop(next(iter(origins)))
    seen[net] = now
    if learning:
        return None, True   # mientras madura la base: se aprende sin avisar
    return {"sev": "med", "kind": "service_login_new", "set": "service_logins", "item": item,
            "detail": tr("{user} logged into {service} from a new place: {ip} ({net})", user=user,
                         service=service.upper(), ip=ip, net=net),
            "why": tr("this account never logged into this service from that network before"),
            "target": {"ip": ip, "user": user, "service": service, "origin": net},
            "fp_key": f"service_login_new|{item}"}, True
