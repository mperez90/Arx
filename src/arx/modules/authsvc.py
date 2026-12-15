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

PostgreSQL es el caso difícil: su log de texto escribe TAL CUAL el usuario, la base y application_name, que elige quien
se conecta, también con saltos de línea en el prefijo `%u@%d` (revisión de seguridad de la fase 5: con un usuario
«x LOG:  connection received: host=<IP>» Arx bloqueaba la IP que el atacante quisiera). Por eso:
  · cada línea se parte por su estructura (marca de tiempo, [pid], quién, gravedad) y el mensaje entero tiene que ser
    el esperado y cuadrar con el prefijo; lo que aparezca dentro de un campo del cliente no cuenta;
  · la IP de un pid sale solo de su «connection received» (antes de que el cliente mande nada), una vez: uno repetido
    en la misma autenticación es una línea fabricada, se anula esa IP y se avisa (`log_injection`);
  · como mucho un fallo y un éxito por conexión (un backend que falla, termina);
  · antes de BLOQUEAR, el núcleo tiene que confirmar que esa IP y su puerto hablaron de verdad con este servidor
    (/proc/net/tcp, TIME_WAIT incluido); si no, se avisa sin actuar;
  · con `jsonlog` (PostgreSQL 15+) no hace falta nada de esto: cada línea trae su `remote_host` y los campos van
    escapados.
MySQL no escribe la IP en la línea del fallo con su configuración por defecto: fuera.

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
    # Debian/Ubuntu (pg_ctlcluster); RHEL y derivados (logging_collector en el directorio de datos); jsonlog
    "pg": ("/var/log/postgresql/postgresql-*.log", "/var/log/postgresql/*.json",
           "/var/lib/pgsql/data/log/postgresql-*.log", "/var/lib/pgsql/*/data/log/postgresql-*.log",
           "/var/lib/pgsql/data/log/*.json", "/var/lib/pgsql/*/data/log/*.json",
           "/var/lib/postgresql/*/main/log/*.json"),
}
GUESSED_AFTER = 5          # fallos de esa IP en la ventana antes del éxito: credencial adivinada…
GUESSED_USERS = 3          # …o menos fallos pero probando varias cuentas (nadie legítimo se equivoca de cuenta tanto)
ORIGINS_MAX = 64           # orígenes recordados por cuenta y servicio
ACCOUNTS_MAX = 2000
_HTTP_OK_RE = re.compile(r"^([0-9a-fA-F.:]+) \S+ (\S{1,64}) \[[^\]]{1,64}\] \"[^\"]{0,8192}\" [23]\d\d ")
_FTP_OK_RE = re.compile(r"\[pid \d+\] \[(.{0,64})\] OK LOGIN: Client \"(?:::ffff:)?([0-9a-fA-F.:]+)\"\s*$")
# PostgreSQL (texto): «<%m o %t> [<%p>(-<%l>)] <lo demás del prefijo> <GRAVEDAD>:  <mensaje>»
_PG_HEAD_RE = re.compile(r"^\d{4}-\d\d-\d\d[ T]\d\d:\d\d:\d\d(?:\.\d{1,6})?(?: [A-Za-z0-9+:_/-]{1,32})? "
                         r"\[(\d{1,10})(?:-\d{1,12})?\] ")
_PG_SEV_RE = re.compile(r"(?:^| )(LOG|FATAL):  ")
_PG_RECV_MSG = re.compile(r"connection received: host=([0-9a-fA-F.:]{2,45})(?: port=(\d{1,5}))?")
_PG_FAIL_MSG = re.compile(r'password authentication failed for user "(.{1,64})"')
_PG_AUTH_MSG = re.compile(r"connection authorized: user=(.{1,64}?) database=.*")
PG_BIND_TTL_S = 90         # authentication_timeout (60 s por defecto) y margen: lo que tarda una autenticación
PG_STATE_MAX = 4096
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


def pg_line(line: str) -> dict | None:
    """Una línea del log de PostgreSQL: {"kind": recv|fail|auth|other, "pid", …} o None (continuación, otra cosa).

    Texto: se prueban los cortes posibles entre el prefijo y la gravedad, en orden, y vale el primero cuyo mensaje es
    ENTERO el esperado y cuadra con el prefijo (en un fallo y en un acceso, el prefijo `%u@…` empieza por la cuenta del
    mensaje; al recibir la conexión aún no hay cuenta). Lo que el cliente escribe en su usuario, su base o su
    application_name no puede pasar por otra línea: el mensaje de verdad va detrás y rompe el encaje, y la cuenta del
    prefijo no la elige quien se conecta con otra.
    jsonlog: los campos van aparte y escapados."""
    if line.startswith("{"):
        try:
            j = json.loads(line)
        except ValueError:
            return None
        if not isinstance(j, dict) or not isinstance(j.get("pid"), int):
            return None
        msg, sev, host = str(j.get("message") or ""), j.get("error_severity"), str(j.get("remote_host") or "")
        port = j.get("remote_port")
        base = {"pid": str(j["pid"]), "ip": host or None, "port": str(port) if isinstance(port, int) else None,
                "json": True}
        if sev == "FATAL" and (m := _PG_FAIL_MSG.fullmatch(msg)):
            return {**base, "kind": "fail", "user": str(j.get("user") or m.group(1))[:64]}
        if sev == "LOG" and msg.startswith("connection authorized: ") and j.get("user"):
            return {**base, "kind": "auth", "user": str(j["user"])[:64]}
        return {**base, "kind": "other"}
    m = _PG_HEAD_RE.match(line)
    if not m:
        return None
    pid, rest = m.group(1), line[m.end():]
    for sm in _PG_SEV_RE.finditer(rest):
        who, sev, msg = rest[:sm.start()].strip(" "), sm.group(1), rest[sm.end():]
        if sev == "LOG":
            if (r := _PG_RECV_MSG.fullmatch(msg)) and who in ("", "[unknown]@[unknown]", "@"):
                return {"pid": pid, "kind": "recv", "ip": r.group(1), "port": r.group(2)}
            if (a := _PG_AUTH_MSG.fullmatch(msg)) and (who == "" or who.startswith(a.group(1) + "@")):
                return {"pid": pid, "kind": "auth", "user": a.group(1)}
        elif (f := _PG_FAIL_MSG.fullmatch(msg)) and (who == "" or who.startswith(f.group(1) + "@")):
            return {"pid": pid, "kind": "fail", "user": f.group(1)}
    return {"pid": pid, "kind": "other"}


def _pg_state_path():
    return config.state_dir() / "authsvc-pg.json"


def _pg_event(pg: dict, line: str, now: float, injected: list) -> tuple[str, str, str, str | None] | None:
    """("fail"|"ok", ip, usuario, puerto) de una línea de PostgreSQL, uniendo cada pid con su «connection received».
    `pg` es el estado (persistente: la conexión y su fallo pueden caer en barridos distintos). Una conexión recibida
    dos veces en la misma autenticación es una línea fabricada: esa IP se anula y se anota en `injected`."""
    e = pg_line(line)
    if not e or e["kind"] == "other":
        return None
    binds = pg.setdefault("pids", {})
    for k in [k for k, v in binds.items() if now - v.get("t", 0) > PG_BIND_TTL_S]:
        binds.pop(k, None)
    pid = e["pid"]
    if e.get("json"):
        if e["kind"] in ("fail", "auth") and e.get("ip"):
            return ("fail" if e["kind"] == "fail" else "ok"), e["ip"], e["user"], e.get("port")
        return None
    b = binds.get(pid)
    if e["kind"] == "recv":
        if b is not None:   # el de verdad sale una vez, antes de que el cliente mande nada
            if not b.get("void"):
                injected.append({"pid": pid, "ips": sorted({str(b.get("ip")), e["ip"]})})
            binds[pid] = {"t": b.get("t", now), "void": True}
            return None
        if len(binds) >= PG_STATE_MAX:
            binds.pop(next(iter(binds)))
        binds[pid] = {"ip": e["ip"], "port": e.get("port"), "t": now}
        return None
    if b is None or b.get("void") or b.get("used"):
        return None          # sin su conexión, anulada, o ya tuvo su fallo o su acceso: un backend termina
    b["used"] = True
    return ("fail" if e["kind"] == "fail" else "ok"), b["ip"], e["user"], b.get("port")


def tcp_peer_seen(ip: str, port: str | None) -> bool:
    """¿Ve el núcleo (ahora, o en TIME_WAIT: ~60 s tras cerrar) una conexión con esa IP y ese puerto remoto?"""
    from arx.modules import recon
    if not port:
        return False
    try:
        rport = int(port)
    except ValueError:
        return False
    want = ip.removeprefix("::ffff:")
    try:
        conns = recon.collect_connections()
    except Exception:  # noqa: BLE001
        return False
    return any(c.get("remote_port") == rport and str(c.get("remote_ip") or "").removeprefix("::ffff:") == want
               for c in conns)


def _parse(service: str, line: str) -> tuple[str, str] | None:
    """(ip, usuario) de un fallo de autenticación, o None. PostgreSQL va por `_pg_event`."""
    if service == "pg":
        return None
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


def _parse_ok(service: str, line: str) -> tuple[str, str] | None:
    """(ip, usuario) de un acceso con éxito, o None. PostgreSQL va por `_pg_event` (la IP llega en «connection
    received» y la cuenta en «connection authorized» del mismo pid)."""
    if service == "http":
        m = _HTTP_OK_RE.match(line)
        return (m.group(1), m.group(2)) if m and m.group(2) != "-" else None
    if service == "ftp":
        m = _FTP_OK_RE.search(line)
        return (m.group(2), m.group(1)) if m else None
    if service == "pg":
        return None          # va por `_pg_event`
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
    pg = config.read_json(_pg_state_path(), {}) or {}
    pg_changed, injected = False, []
    # ventana de inicio fijo: renovarla con cada fallo la hacía eterna (20 fallos en horas acababan bloqueando)
    win = {k: v for k, v in (config.read_json(_window_path(), {}) or {}).items()
           if now - v.get("start", v.get("t", 0)) <= WINDOW_S}
    own = None
    fired, touched = [], False
    for service, patterns in sources.items():
        paths = sorted({p for pat in patterns for p in glob.glob(pat)})[:LOGS_MAX]
        if service == "http":   # 0.1.2 · lim-red (L2-3): el núcleo dirá quién escribió este tramo de cada registro
            from arx.modules import weblog
            weblog.watch(paths)
            for p in paths:
                weblog.note_read(p, now)
        lines, changed = _new_lines(paths, cursors)
        touched = touched or changed
        if service == "http":   # B1: la capa 7 del freno de inundaciones cuenta las mismas líneas, sin releerlas
            from arx.modules import flood
            from arx.modules import webrce   # 0.1.2 · cobertura-red (06-H10): webshells en uso, 404, ataques
            for _path, line in lines:
                flood.http_line(line, now)
                webrce.http_line(line, now, log=_path)
        for log_path, line in lines:
            port = None
            if service == "pg":
                ev = _pg_event(pg, line, now, injected)
                pg_changed = True
                if ev is None:
                    continue
                what, ip, user, port = ev
                ok = (ip, user) if what == "ok" else None
                got = (ip, user) if what == "fail" else None
            else:
                ok = _parse_ok(service, line)
                got = None if ok else _parse(service, line)
            if ok:
                ip, user = ok
                if own is None:
                    own = recon.local_ips()
                if _internal(ip, own):
                    continue
                f, origins_changed = _success(service, ip, user, origins, win, now, learning, known,
                                              origins_changed)
                if f:
                    if service == "pg" and not tcp_peer_seen(ip, port):
                        f["target"]["unverified"] = True
                    fired.append(f)
                    touched = True
                continue
            if not got:
                continue
            ip, user = got
            if own is None:
                own = recon.local_ips()
            if _internal(ip, own):
                continue
            key = f"{service}|{ip}"
            e = win.setdefault(key, {"start": now, "t": now, "fails": 0, "users": {}})
            if service == "http":
                e["log"] = log_path
            e["t"], e["fails"] = now, e["fails"] + 1
            if len(e["users"]) < 50 or user in e["users"]:
                e["users"][user] = e["users"].get(user, 0) + 1
            if port:
                e["ports"] = (e.get("ports") or [])[-15:] + [port]
            touched = True
            if e["fails"] >= THRESHOLD[service] and not e.get("fired"):
                e["fired"] = True
                top = max(e["users"], key=e["users"].get)
                # PostgreSQL: lo que se bloquea lo confirma el núcleo (una conexión de esa IP y ese puerto), no el log
                unverified = service == "pg" and not any(tcp_peer_seen(ip, p) for p in reversed(e.get("ports") or []))
                not_blocked = None
                web_log = False
                if service == "http":   # 0.1.2 · cobertura-red (S3): el registro web, con las mismas condiciones
                    from arx.modules import webrce
                    not_blocked = webrce.block_reason(ip, e.get("log"), status=None, claimed=e["fails"])
                    unverified = unverified or not_blocked is not None
                    web_log = webrce.forgeable_log(e.get("log"))   # L2-3
                fired.append({
                    "sev": "high", "kind": "auth_bruteforce",
                    "detail": tr("{fails} failed logins to {service} from {ip} (most tried user: {user})",
                                 fails=e["fails"], service=service.upper(), ip=ip, user=top),
                    "why": tr("brute force against {service}: nobody legitimate fails this often from one place",
                              service=service.upper()),
                    "target": {"ip": ip, "user": top, "service": service, "fails": e["fails"],   # 02-H3
                               **({"unverified": True} if unverified else {}),
                               **({"not_blocked": not_blocked} if not_blocked else {}),
                               **({"web_log": True} if service == "http" and web_log else {})},
                    "fp_key": f"auth_bruteforce|{service}|{ip}"})
    for inj in injected:
        fired.append({
            "sev": "high", "kind": "log_injection",
            "detail": tr("fake line in the PostgreSQL log: connection {pid} appeared twice, from {ips}; that address "
                         "is ignored", pid=inj["pid"], ips=" and ".join(inj["ips"])),
            "why": tr("someone wrote lines into the log (a user, database or application name with line breaks) to "
                      "make Arx blame or block an address of their choice: nothing from them is acted upon"),
            "target": {"service": "pg", "pid": inj["pid"], "claimed": inj["ips"]},
            "fp_key": f"log_injection|pg|{inj['pid']}|{'|'.join(inj['ips'])}"})
    if pg_changed:
        config.write_json(_pg_state_path(), pg, soft=True)
    if touched:
        config.write_json(_cursor_path(), cursors, soft=True)
        config.write_json(_window_path(), win, soft=True)
    if origins_changed:
        config.write_json(_origins_path(), origins, soft=True)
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
                "target": {"ip": ip, "user": user, "service": service, "origin": net, "fails": failed},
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
