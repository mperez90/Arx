"""0.1.3 · B51: accesos fallidos en el correo, las bases de datos, la VPN y los formularios de la web.

`authsvc` lee la web (401), FTP, Samba y PostgreSQL. Aquí van los demás servicios que piden una contraseña a cualquiera
que llegue, con una tabla (`SERVICES`): qué binarios escriben el registro, en qué ficheros, y qué función entiende una
línea. El bloqueo va por el mismo camino que el de SSH (un `auth_bruteforce` con su IP, juzgado por la política).

De dónde sale cada formato (código fuente de cada versión):
  · Dovecot 2.3.16 (Rocky 9), 2.3.21 (Ubuntu 24.04) y 2.4.1 (Debian 13): `login_log_format` y client-common.c. La
    línea es «imap-login: MOTIVO: user=<…>, method=…, rip=…, lip=…»; el fallo, «(auth failed, N attempts in M secs)»;
  · Postfix 3.5.25, 3.8.6 y 3.10.5: smtpd_sasl_glue.c, «warning: NOMBRE[IP]: SASL PLAIN authentication failed: …»;
  · Exim 4.97 y 4.98: smtp_in.c, «NOMBRE authenticator failed for (helo) [IP]: 535 …»;
  · MariaDB 10.5.27, 10.11.8 y 11.8.3, y MySQL 8.0.40: «Access denied for user 'X'@'HOST' (using password: YES)».
    MariaDB lo escribe de serie; MySQL con `log_error_verbosity = 3` (authwatch lo propone, y mira la red mientras);
  · OpenVPN 2.5.11, 2.6.9 y 2.6.14: ssl_verify.c, «[cn/]IP:puerto TLS Auth Error: Auth Username/Password verification
    failed for peer». Es de después del saludo TLS: esa dirección contestó de verdad. WireGuard no tiene contraseñas.

Reglas para no equivocarse de persona:
  · en cada línea hay algo que escribe el cliente (la cuenta): la dirección se busca donde solo escribe el servidor (la
    última «rip=», lo de después de la última comilla, el principio de la línea), nunca en medio;
  · una IP solo se bloquea si el núcleo la vio conectada de verdad a los puertos de ese servicio; si no, se avisa;
  · desde una red en la que alguien ya entró bien en ese servicio (la oficina, el móvil de siempre) no se bloquea: un
    programa de correo con la contraseña de antes se equivoca cada minuto y no ataca a nadie;
  · abrir y cerrar el puerto (una monitorización), o hablar con el servicio sin probar una contraseña, no cuenta.
"""
from __future__ import annotations

import glob
import os
import re
import time

from arx import config, obstime
from arx.i18n import tr
from arx.modules import authsvc
from arx.statelock import serialized

WINDOW_S = authsvc.WINDOW_S
LIMIT = 20                 # fallos en la ventana desde una IP
LIMIT_MANY = 10            # correo: si son contra dos cuentas o más (nadie se equivoca de cuenta tantas veces)
LIMIT_CLIENT = 60          # desde una red en la que ya se entró bien: se dice, sin bloquear
SLOW_S = 86400             # y despacio: en un día, contra varias cuentas
SLOW_LIMIT = 100
SLOW_USERS = 5
CLIENT_USERS = 5           # …o si desde ahí se prueban tantas cuentas (un equipo de la oficina que ataca)
GUESSED_ONE = 10           # un acceso tras tantos fallos de esa misma cuenta: adivinada
ATTEMPTS_MAX = 50          # intentos que puede contar una sola línea (una conexión)
USERS_MAX = 50
WIN_MAX = 4096             # direcciones en la ventana
NETS_MAX = 16              # redes recordadas por cuenta
ACCOUNTS_MAX = 5000
QUEUE_MAX = 5000           # líneas del journal por barrido y servicio
PEERS_TTL_S = 5.0

_IP = r"[0-9a-fA-F.:]{2,45}"
# «Dec 26 10:00:00 host etiqueta[pid]: » o «2026-12-26T10:00:00.123456+00:00 host etiqueta[pid]: »
_SYSLOG_RE = re.compile(r"^(?:[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT[0-9:.+Z-]{8,24}) \S{1,255} "
                        r"([A-Za-z0-9/_.-]{1,64})(?:\[\d{1,10}\])?: ")
_DOVECOT_HEAD_RE = re.compile(r"^(?:imap|pop3|submission|managesieve|imap-urlauth)-login: ")
_DOVECOT_FAIL_RE = re.compile(r"\(auth failed, (\d{1,6}) attempts? in ")
_POSTFIX_FAIL_RE = re.compile(r"^warning: [A-Za-z0-9._-]{1,255}\[(" + _IP + r")\](?::(\d{1,5}))?: "
                              r"SASL [A-Za-z0-9_-]{1,32} authentication failed: ")
_POSTFIX_OK_RE = re.compile(r"^[0-9A-Za-z]{4,24}: client=[A-Za-z0-9._-]{1,255}\[(" + _IP + r")\](?::(\d{1,5}))?, "
                            r"sasl_method=[A-Za-z0-9_-]{1,32}, sasl_username=")
_POSTFIX_NOT_A_GUESS = ("Connection lost to authentication server", "Temporary authentication failure")
_EXIM_RE = re.compile(r"^(?:[A-Za-z0-9._-]{1,255} )?(?:\([^()\s]{0,300}\) )?\[(" + _IP + r")\](?::(\d{1,5}))?[ :]")
_EXIM_DATE_RE = re.compile(r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d{1,6})? (?:[+-]\d{4} )?(?:\[\d{1,10}\] )?")
_MYSQL_TAIL_RE = re.compile(r"'@'([^'@\s]{1,255})' \(using password: (YES|NO)\)\s*$")
_MYSQL_MARK = "Access denied for user '"
_MYSQL_WHOLE_RE = re.compile(r"'@'[^'@\s]{1,255}'(?: to database '[^']{0,256}')?\s*$")
_VPN_DATE_RE = re.compile(r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d ")
# el nombre del certificado (lo firma la autoridad de la casa) puede ir delante: «cn/IP:puerto»
_VPN_PEER_RE = re.compile(r"^(?:[^/\s]{1,64}/)?(" + _IP + r") (?:peer-id=\d{1,10} )?")
_VPN_FAIL = "TLS Auth Error: Auth Username/Password verification failed for peer"
_VPN_OK_RE = re.compile(r"^TLS: Username/Password authentication succeeded for username '(.{1,128})'(?: \[CN SET\])?"
                        r"\s*$")

TAINTED = ("tainted", "", "", None, 0)   # una línea partida: alguien metió un salto en su nombre de cuenta


def _user(raw: str) -> str:
    return raw[:128]


def dovecot_line(msg: str) -> tuple | None:
    """(qué, ip, cuenta, puerto, intentos) de un «…-login:» de Dovecot, sin la etiqueta de syslog."""
    if not _DOVECOT_HEAD_RE.match(msg):
        return None
    head, sep, rest = msg.partition(": user=<")   # lo primero lo escribe Dovecot; la cuenta va detrás
    if not sep:
        return None
    before, sep, after = rest.rpartition(", rip=")   # y la dirección, tras la cuenta: la última
    if not sep:
        return None
    ip = after.split(",", 1)[0].strip()
    user = _user(before.split(">", 1)[0])
    m = _DOVECOT_FAIL_RE.search(head)
    if m:
        return "fail", ip, user, None, max(1, min(int(m.group(1)), ATTEMPTS_MAX))
    if head.endswith((": Login", ": Logged in")):
        return "ok", ip, user, None, 1
    return None


def postfix_line(msg: str) -> tuple | None:
    m = _POSTFIX_FAIL_RE.match(msg)
    if m:
        why, sep, user = msg[m.end():].rpartition(", sasl_username=")
        if (why if sep else msg[m.end():]).startswith(_POSTFIX_NOT_A_GUESS):
            return None
        return "fail", m.group(1), _user(user.strip()) if sep and user.strip() != "(unavailable)" else "", m.group(2), 1
    m = _POSTFIX_OK_RE.match(msg)
    return ("ok", m.group(1), _user(msg[m.end():].split(", ", 1)[0].strip()), m.group(2), 1) if m else None


def exim_line(msg: str) -> tuple | None:
    before, sep, rest = msg.partition(" authenticator failed for ")
    if not sep or " " in _EXIM_DATE_RE.sub("", before):   # delante solo va el nombre del autenticador
        return None
    m = _EXIM_RE.match(rest)
    if not m or ": 535 " not in rest:   # 435: el autenticador no pudo comprobarlo (no es una contraseña mala)
        return None
    _b, sep, user = rest.rpartition(" (set_id=")
    return "fail", m.group(1), _user(user.rstrip().removesuffix(")")) if sep else "", m.group(2), 1


def mail_line(line: str, tagged: bool = True) -> tuple | None:
    """Una línea de correo: del journal (`tagged` False: el mensaje solo) o de un fichero."""
    if " authenticator failed for " in line:
        got = exim_line(line)
        if got:
            return got
    if tagged:
        m = _SYSLOG_RE.match(line)
        if not m:
            return None
        tag, msg = m.group(1), line[m.end():]
        if tag == "dovecot":
            return dovecot_line(msg)
        if tag.startswith("postfix") and tag.endswith("/smtpd"):
            return postfix_line(msg)
        return None
    return dovecot_line(line) or postfix_line(line)


def mysql_line(line: str, tagged: bool = True) -> tuple | None:
    """Un «Access denied». La cuenta la escribe el cliente: el equipo se lee desde el final. Sin contraseña (un «ping»
    de mysqladmin, un cliente que pregunta) no es una contraseña probada."""
    _head, sep, rest = line.partition(_MYSQL_MARK)
    if not sep:
        return TAINTED if "(using password: " in line and _MYSQL_TAIL_RE.search(line[-320:]) else None
    m = _MYSQL_TAIL_RE.search(rest[-320:])
    if not m:
        # «… Access denied for user 'x'@'h'» sin más (cuenta bloqueada) es entera; sin cerrar, viene partida
        return None if _MYSQL_WHOLE_RE.search(rest[-640:]) else TAINTED
    if m.group(2) == "NO":
        return None
    return "fail", m.group(1), _user(rest[:len(rest) - (len(rest[-320:]) - m.start())]), None, 1


def vpn_line(line: str, tagged: bool = True) -> tuple | None:
    msg = _VPN_DATE_RE.sub("", line, count=1)
    m = _VPN_PEER_RE.match(msg)
    if not m:
        return None
    ip, port = m.group(1), None
    if "." in ip and ":" in ip:   # IPv4 con su puerto; en IPv6, OpenVPN no lo escribe
        ip, _s, port = ip.rpartition(":")
    rest = msg[m.end():]
    if rest.startswith(_VPN_FAIL):
        return "fail", ip, "", port, 1
    ok = _VPN_OK_RE.match(rest)
    return ("ok", ip, _user(ok.group(1)), port, 1) if ok else None


def _S(label, parse, writers, files, syslog, words, listeners):
    return {"label": label, "parse": parse, "writers": writers, "files": files, "syslog": syslog, "words": words,
            "listeners": listeners}


# writers: binarios cuyas líneas del journal se leen · files: registros propios · syslog: los que escribe rsyslog
# (solo sin journal: con él, la misma línea se contaría dos veces) · words: lo que tiene que llevar una línea para guardarla ·
# listeners: binarios que escuchan (para que el núcleo confirme la conexión)
SERVICES = {
    "mail": _S("mail", mail_line,
               ("/usr/lib/dovecot/log", "/usr/libexec/dovecot/log", "/usr/lib/postfix/sbin/smtpd",
                "/usr/libexec/postfix/smtpd"),
               ("/var/log/exim4/mainlog", "/var/log/exim/main.log"),
               ("/var/log/mail.log", "/var/log/maillog"),
               ("auth failed", "authentication failed", "Login: user=", "Logged in: user=", "sasl_method="),
               ("/usr/sbin/dovecot", "/usr/lib/postfix/sbin/master", "/usr/libexec/postfix/master", "/usr/sbin/exim4",
                "/usr/sbin/exim")),
    "mysql": _S("MySQL/MariaDB", mysql_line,
                ("/usr/sbin/mariadbd", "/usr/sbin/mysqld", "/usr/libexec/mariadbd", "/usr/libexec/mysqld"),
                ("/var/log/mysql/error.log", "/var/log/mysql/mysqld.log", "/var/log/mariadb/mariadb.log",
                 "/var/log/mysqld.log"), (), ("Access denied for user", "(using password: "),
                ("/usr/sbin/mariadbd", "/usr/sbin/mysqld", "/usr/libexec/mariadbd", "/usr/libexec/mysqld")),
    "vpn": _S("OpenVPN", vpn_line, ("/usr/sbin/openvpn",),
              ("/var/log/openvpn/*.log", "/var/log/openvpn.log"), (), ("Username/Password",), ("/usr/sbin/openvpn",)),
}
WRITER = {exe: name for name, s in SERVICES.items() for exe in s["writers"]}
CLOSED = {"SYN_SENT", "SYN_RECV", "SYN_SENT2", "LISTEN"}

_queue: dict[str, list[str]] = {}
_peers: dict = {"at": None, "ports": {}, "flows": []}


def label(service: str) -> str:
    return {"form": tr("a web form"), "redis": "Redis", "pg": "PostgreSQL"}.get(service) or \
        (SERVICES[service]["label"] if service in SERVICES else service.upper())


# --- el journal ---

def writers() -> list[str]:
    """Los binarios de la tabla que hay en este servidor (los demás no entran en el filtro del journal)."""
    return [exe for exe in WRITER if os.path.exists(exe)]


def wanted(exe: str, msg) -> bool:
    """¿Se guarda esta línea? (en el hilo que lee el journal: unas comparaciones y nada más)"""
    name = WRITER.get(exe)
    return name is not None and isinstance(msg, str) and any(w in msg for w in SERVICES[name]["words"])


def put(exe: str, msg: str) -> None:
    if wanted(exe, msg):
        q = _queue.setdefault(WRITER[exe], [])
        if len(q) < QUEUE_MAX:
            q.append(msg.rstrip("\n"))


def take() -> dict[str, list[str]]:
    got = dict(_queue)
    _queue.clear()
    return got


# --- lo que vio el núcleo ---

def listening(exes, proto: str = "tcp") -> set[int]:
    """Los puertos en los que escucha uno de esos binarios (el binario, no el nombre del proceso) para alguien de
    fuera."""
    from arx.modules import exeid, recon
    out: set[int] = set()
    for p in recon.collect_ports():
        if not str(p.get("proto") or "").startswith(proto):
            continue
        host, _s, port = str(p.get("local") or "").rpartition(":")
        if not port.isdigit() or host.strip("[]").split("%")[0].startswith(("127.", "::1")):
            continue
        for pid in {int(x) for x in re.findall(r"pid=(\d+)", str(p.get("process") or ""))}:
            try:
                exe = os.readlink(f"/proc/{pid}/exe").removesuffix(" (deleted)")
            except OSError:
                continue
            if exe in exes and not exeid.another(pid, exe):
                out.add(int(port))
                break
    return out


def seen(service: str, ip: str, port=None) -> bool:
    """¿Vio el núcleo a esa IP hablar en los dos sentidos con un puerto de ese servicio? Una conexión TCP completa, o un
    flujo de conntrack confirmado (ASSURED). En UDP basta con que se le contestara: el núcleo no lo confirma hasta los
    dos segundos, y OpenVPN solo escribe un rechazo tras cerrar el TLS con el cliente. Una lectura por barrido."""
    from arx.modules import ctdump, recon
    now = time.monotonic()
    if _peers["at"] is None or now - _peers["at"] >= PEERS_TTL_S:
        _peers.update(at=now, ports={}, flows={})
    if service not in _peers["ports"]:
        exes = SERVICES[service]["listeners"]
        ports = {"tcp": listening(exes), "udp": listening(exes, "udp") if service == "vpn" else set()}
        got: dict[str, set] = {}
        for c in recon.collect_connections() if ports["tcp"] else ():
            if c.get("local_port") in ports["tcp"] and str(c.get("state")) not in CLOSED:
                got.setdefault(str(c.get("remote_ip") or "").removeprefix("::ffff:"), set()).add(c.get("remote_port"))
        every = ports["tcp"] | ports["udp"]
        for f in ctdump.flows(ports=tuple(every)) if every else ():
            if f.get("replied" if f.get("proto") == "udp" else "assured") and f.get("dport") in ports.get(str(f.get("proto")), ()):
                got.setdefault(str(f.get("src") or "").removeprefix("::ffff:"), set()).add(f.get("sport"))
        _peers["ports"][service], _peers["flows"][service] = ports, got
    return ip.removeprefix("::ffff:") in _peers["flows"][service]


# --- los formularios de la web ---

FORM_LIMIT = 20
FORM_LIMIT_XMLRPC = 60     # WordPress: también lo usan programas de verdad, varias veces por minuto
FORM_SAME = 0.9            # parte de las respuestas iguales a la del fallo
FORM_SIZE_SLACK = 64       # bytes que cambia la misma página (el nombre escrito, un testigo)
FORMS_MAX = 4096
_FORM_WORDS = r"(?:log[-_]?in|sign[-_]?in|log[-_]?on|do_?login|user_?login|wp-login\.php|xmlrpc\.php|acceso|acceder|" \
              r"entrar|iniciar[-_]?sesion|anmelden|connexion|accedi|inloggen)"
_FORM_STRONG_RE = re.compile(r"(?:^|[/_.-])" + _FORM_WORDS + r"(?:$|[/_.-])", re.I)
_FORM_WEAK_RE = re.compile(r"(?:^|[/_.-])(?:auth|authenticate|sessions?|users?|account)(?:$|[/_.-])", re.I)
_FORM_NOT_RE = re.compile(r"(?:^|[/_.-])(?:log[-_]?out|sign[-_]?out|refresh|renew|token|verify|check|ping|status|heartbeat|"
                          r"keep-?alive)(?:$|[/_.-])", re.I)
_FORM_TAIL_RE = re.compile(r'^(\S{1,2048})[^"]{0,6200} HTTP/[0-9.]{1,3}" (\d{3}) (\d{1,12}|-)')
_REFUSED = {400, 401, 403, 422}
_forms: dict[tuple[str, str], dict] = {}
_others: dict[str, int] = {}


def form_reset() -> None:
    _forms.clear()
    _others.clear()


def form_path(url: str) -> tuple[str, bool] | None:
    """(ruta, si su nombre es claramente el de un acceso) o None si esa ruta no es de acceso."""
    if "://" in url[:12]:
        url = "/" + url.split("://", 1)[1].partition("/")[2]
    path = url.split("?", 1)[0][:200].rstrip("/") or "/"
    tail = "/".join(path.rsplit("/", 3)[1:])
    if _FORM_NOT_RE.search(tail):
        return None
    if _FORM_STRONG_RE.search(tail):
        return path, True
    return (path, False) if _FORM_WEAK_RE.search(tail) else None


def form_line(line: str, now: float, log: str | None = None) -> None:
    """Una línea del registro de acceso (las mismas que ya lee authsvc). Lo que se cuenta: los POST de una IP a la misma
    ruta de acceso y con qué contestó la web. El cuerpo no se ve ni hace falta."""
    i = line.find('] "POST ')
    if i < 0:
        ip = line[:46].partition(" ")[0]
        if ip in _others:
            _others[ip] += 1
        return
    m = _FORM_TAIL_RE.match(line[i + 8:i + 8 + 8400])
    if not m:
        return
    ip = line[:46].partition(" ")[0]
    status, size = int(m.group(2)), int(m.group(3)) if m.group(3) != "-" else 0
    got = form_path(m.group(1))
    if got is None or (status == 401 and " - - [" not in line[:i + 1]):   # con usuario HTTP lo cuenta authsvc
        if ip in _others:
            _others[ip] += 1
        return
    path, strong = got
    key = (ip, path)
    e = _forms.get(key)
    if e is None or now - e["start"] > WINDOW_S:
        if e is None and len(_forms) >= FORMS_MAX:
            _forms.pop(next(iter(_forms)))   # el que se empezó antes
        _forms.pop(key, None)
        e = _forms[key] = {"start": now, "n": 0, "kinds": [], "log": log, "strong": strong, "fired": False,
                           "others0": _others.setdefault(ip, 0)}
        if len(_others) > 2 * FORMS_MAX:
            live = {k[0] for k in _forms}
            for gone in [x for x in _others if x not in live]:
                _others.pop(gone)
    e["log"] = log
    if e["fired"] and not e.get("in") and _form_got_in(e, status):
        e["in"] = True
    e["n"] += 1
    for k in e["kinds"]:
        if k[0] == status and abs(k[1] - size) <= max(FORM_SIZE_SLACK, k[1] // 50):
            k[2] += 1
            return
    if len(e["kinds"]) < 8:
        e["kinds"].append([status, size, 1])


def _form_got_in(e: dict, status: int) -> bool:
    """Tras la ráfaga, ¿es esta respuesta la de haber entrado? (no un freno, 429 o 403, ni un error del servidor)"""
    fail = max(e["kinds"], key=lambda k: k[2])[0]
    if fail in _REFUSED:
        return 200 <= status < 400
    return fail == 200 and status in (302, 303)


def _says_failed(path: str) -> bool:
    """WordPress (wp-login.php): vuelve a enseñar el formulario (200) si la contraseña es mala y redirige (302) si es
    buena. Es el único de los que contestan siempre 200 o una redirección en el que la respuesta lo dice."""
    return path.lower().endswith("wp-login.php")


def _form_fired(e: dict, ip: str, path: str) -> str:
    """«sure»: la web contestó que ninguno entró. «unsure»: la misma respuesta muchas veces, que no dice si se entró.
    Vacío: nada que contar."""
    if e["fired"] or e["n"] < FORM_LIMIT or not e["kinds"]:
        return ""
    if path.lower().endswith("xmlrpc.php") and e["n"] < FORM_LIMIT_XMLRPC:
        return ""
    status, _size, same = max(e["kinds"], key=lambda k: k[2])
    if same < FORM_SAME * e["n"]:
        return ""
    if status in _REFUSED:
        # en una ruta que no es claramente de acceso (/api/users, /account), 403 y 422 son también las de un formulario
        # mal relleno o un permiso que falta: ahí solo cuenta la que dice que no se entró
        return "sure" if e["strong"] or status == 401 else ""
    if status == 200 and _says_failed(path):
        return "sure"
    if not e["strong"] or status not in (200, 302, 303):
        return ""
    # con 200 o una redirección, la respuesta no dice si se entró (en WordPress 302 es haber entrado, salvo con un
    # complemento que también redirige al fallar): una oficina entera que entra por la mañana desde una
    # dirección pide además la portada, los estilos, las páginas; quien prueba contraseñas solo manda el formulario
    return "unsure" if _others.get(ip, 0) - e["others0"] < e["n"] // 2 else ""


def _failed_elsewhere(now: float) -> set[str]:
    """Las direcciones de las que consta, por otro servicio, que prueban contraseñas: ya se dijo de ellas, o fallaron
    con muchas cuentas distintas. Solo las que el núcleo vio hablar con este servidor."""
    st = config.read_json(_state_path(), {}) or {}
    origins = st.get("origins") if isinstance(st.get("origins"), dict) else {}
    out = set()
    for key, w in (st.get("win") or {}).items():
        if not isinstance(w, dict) or now - w.get("start", 0) > WINDOW_S or not w.get("seen") or w.get("tainted") \
                or w.get("named"):
            continue
        service, ip = key.split("|", 1)
        if w.get("fired") == "brute" or len(w.get("users") or {}) >= SLOW_USERS and \
                not _known_net(service, ip, authsvc.origin_net(ip), origins):
            out.add(ip)
    # PostgreSQL y Samba no: sus líneas las puede escribir el cliente, y ahí no consta si el núcleo lo vio
    return out.union(*(authsvc.fired_ips(s, now) for s in authsvc.THRESHOLD if s not in ("pg", "smb")))


def forms_sweep(now: float, own: set[str]) -> list[dict]:
    out: list[dict] = []
    elsewhere: set[str] | None = None
    for (ip, path), e in list(_forms.items()):
        if now - e["start"] > WINDOW_S and e.get("in") is not True:
            _forms.pop((ip, path), None)
    said = {k: _form_fired(e, *k) for k, e in _forms.items()}
    certain = {k[0] for k, e in _forms.items() if "sure" in (said[k], e["fired"])}
    for (ip, path), e in list(_forms.items()):
        new = said[ip, path]
        if new or e["fired"] == "unsure":   # lo que no se sabía puede saberse después, por otra señal del mismo origen
            if (new or e["fired"]) == "unsure" and not authsvc._internal(ip, own):
                elsewhere = _failed_elsewhere(now) if elsewhere is None else elsewhere
                if ip in elsewhere or ip in certain:
                    new = "sure"
        if new:
            e["fired"] = new
            if authsvc._internal(ip, own):
                continue
            out.append(_form_finding(ip, path, e))
        if e.get("in") is True:
            e["in"] = "told"
            if authsvc._internal(ip, own):
                continue
            sure = e["fired"] == "sure"
            out.append({
                "sev": "crit" if sure else "high", "kind": "credential_guessed",
                "detail": tr("after {n} failed attempts at the form {path}, {ip} got the answer of a successful login",
                             n=e["n"] - 1, path=path[:120], ip=ip),
                "why": tr("a password that was guessed: whoever tried it is now inside with that account. "
                          "Change that password and close its sessions") if sure else
                tr("the answer of that page changed after many equal ones: a password may have been guessed. Check who "
                   "signed in from there and, if it was nobody of yours, change that password and close its sessions"),
                "target": {"ip": ip, "user": "?", "service": "form", "path": path[:200], "fails": e["n"] - 1,
                           "origin": authsvc.origin_net(ip), **({} if sure else {"client": "unsure"}),
                           **_web_brakes(ip, e)},
                "fp_key": f"credential_guessed|form|{path[:120]}|{ip}"})
    return out


def _web_brakes(ip: str, e: dict) -> dict:
    """Los mismos frenos que la fuerza bruta de la web (401): quién escribe el registro, la CDN, lo que vio el núcleo."""
    from arx.modules import webrce
    why = webrce.block_reason(ip, e.get("log"), status=None, claimed=e["n"])
    return {**({"unverified": True, "not_blocked": why} if why else {}),
            **({"web_log": True} if webrce.forgeable_log(e.get("log")) else {})}


def _form_finding(ip: str, path: str, e: dict) -> dict:
    sure = e["fired"] == "sure"
    return {
        "sev": "high" if sure else "med", "kind": "auth_bruteforce",
        "detail": tr("{n} attempts at the login form {path} from {ip} in a few minutes, all answered the same way",
                     n=e["n"], path=path[:120], ip=ip),
        "why": tr("passwords are being tried against a form of your website: nobody signs in to the same page so many "
                  "times in a row. Turn on a second factor there and check that no account got in") if sure else
        tr("the same login page was sent many times in a row, and its answer does not say whether those logins failed. "
           "It may be somebody trying passwords or a program that signs in often, so the address is not blocked: "
           "check that no account got in"),
        "target": {"ip": ip, "user": "?", "service": "form", "path": path[:200], "fails": e["n"],
                   **({} if sure else {"client": "unsure"}), **_web_brakes(ip, e)},
        "fp_key": f"auth_bruteforce|form{'' if sure else '-client'}|{ip}"}


# --- el barrido ---

def _state_path():
    return config.state_dir() / "authlogs.json"


def _known_net(service: str, ip: str, net: str | None, origins: dict) -> bool:
    """¿Ha entrado bien alguien desde ahí en ese servicio? MySQL no escribe los accesos buenos: eso lo sabe la red."""
    if service == "mysql":
        from arx.modules import authwatch
        return ip in authwatch.known()
    return net is not None and net in (origins.get("@nets") or {}).get(service, {})


def _learn(service: str, ip: str, user: str, origins: dict, now: float) -> bool:
    """La red desde la que entró esa cuenta. Devuelve si cambió algo que haya que guardar (una vez al día basta)."""
    net = authsvc.origin_net(ip)
    if net is None:
        return False
    changed = False
    for book, cap in ((origins.setdefault(f"{service}|{user}", {}), NETS_MAX),
                      (origins.setdefault("@nets", {}).setdefault(service, {}), ACCOUNTS_MAX)):
        if now - float(book.get(net) or 0) >= 86400 or net not in book:
            changed = True
            if net not in book and len(book) >= cap:
                book.pop(min(book, key=book.get))
            book[net] = now
    if changed and len(origins) > ACCOUNTS_MAX:
        gone = min((k for k in origins if not k.startswith("@")), key=lambda k: max(origins[k].values(), default=0))
        origins.pop(gone)
    return changed


def _guessed(service: str, ip: str, user: str, w: dict, net: str | None, origins: dict) -> bool:
    """¿Es este acceso el final de una ráfaga? No lo es si la cuenta ya entraba desde esa red (cambió la contraseña y la
    puso bien a la enésima), ni si quien entra es otra cuenta que no falló (la oficina entera tras una dirección)."""
    users = w.get("users") or {}
    if net in origins.get(f"{service}|{user}", {}) or _known_net(service, ip, net, origins) or user not in users:
        return False
    return users[user] >= GUESSED_ONE or len(users) >= authsvc.GUESSED_USERS and w.get("fails", 0) >= LIMIT_MANY


def _verdict(service: str, w: dict, known: bool, origins: dict) -> str | None:
    """«brute» (a la política, como SSH), «client» (se dice sin bloquear) o None."""
    fails, users = w.get("fails", 0), len(w.get("users") or {})
    if known:
        return "client" if fails >= LIMIT_CLIENT or (users >= CLIENT_USERS and fails >= LIMIT) else None
    if service == "mail" and users >= 2 and fails >= LIMIT_MANY:
        return "brute"
    if fails < LIMIT:
        return None
    # una sola cuenta, y de alguien que ya entraba (el móvil, en otra red, con la contraseña de antes): primero se dice
    if service != "mysql" and users == 1 and fails < LIMIT_CLIENT and origins.get(f"{service}|{next(iter(w['users']))}"):
        return "client"
    return "brute"


def _slow(book: dict, key: str, n: int, user: str, now: float) -> dict | None:
    """Los fallos de un día desde una dirección, para quien va despacio. Devuelve su cuenta cuando pasa del límite: hace
    falta que sean varias cuentas (un programa olvidado insiste meses con la misma)."""
    d = book.get(key)
    if d is None or now - d["start"] > SLOW_S:
        if d is None and len(book) >= WIN_MAX:
            book.pop(min(book, key=lambda k: (book[k]["fails"], book[k]["start"])))
        d = book[key] = {"start": now, "fails": 0, "users": {}}
    d["fails"] += n
    if user and (user in d["users"] or len(d["users"]) < USERS_MAX):
        d["users"][user] = d["users"].get(user, 0) + n
    return d if d["fails"] >= SLOW_LIMIT and len(d["users"]) >= SLOW_USERS and not d.get("fired") else None


def finding(service: str, ip: str, w: dict, verdict: str, cold: bool = False) -> dict:
    """`cold`: es de los que se bloquearían, pero Arx aún no sabe quién entra aquí normalmente."""
    from arx.modules import sensors
    users = w.get("users") or {}
    top = max(users, key=users.get) if users else ""
    name = label(service)
    if top:
        detail = tr("{fails} failed logins to {service} from {ip} (most tried user: {user})", fails=w["fails"],
                    service=name, ip=ip, user=sensors.user_label(top))
    else:
        detail = tr("{fails} failed logins to {service} from {ip}", fails=w["fails"], service=name, ip=ip)
    why = tr("many wrong passwords from an address nobody is known to log in from yet: Arx is still learning who uses "
             "this server, so it is not blocked. If it is a program of yours, give it the new password") if cold else \
        tr("many wrong passwords from a network where somebody normally logs in: a program with an old password, or a "
           "computer there that is trying them. It is not blocked, so nobody in that place is left out: find which "
           "computer it is") if verdict == "client" else \
        tr("brute force against {service}: nobody legitimate fails this often from one place", service=name)
    return {"sev": "med" if verdict == "client" else "high", "kind": "auth_bruteforce", "detail": detail, "why": why,
            "target": {"ip": ip, "user": top or "?", "service": service, "fails": w["fails"],
                       **({"client": "learning" if cold else True} if verdict == "client" else {}),
                       **({} if w.get("seen") else {"unverified": True})},
            "fp_key": f"auth_bruteforce|{service}{'-client' if verdict == 'client' else ''}|{ip}"}


def _named(service: str, host: str, w: dict) -> dict:
    """MySQL con resolución de nombres: la línea trae un nombre, no una dirección. No se resuelve (lo elige quien
    ataca); se dice con el nombre."""
    return {"sev": "high", "kind": "auth_bruteforce",
            "detail": tr("{fails} failed logins to {service} from {ip}", fails=w["fails"], service=label(service),
                         ip=host[:120]),
            "why": tr("the server writes the name of that computer and not its address, so it cannot be blocked from "
                      "here: with skip-name-resolve the address is written"),
            "target": {"host": host[:120], "user": "?", "service": service, "fails": w["fails"], "unverified": True},
            "fp_key": f"auth_bruteforce|{service}-host|{host[:120]}"}


@serialized("authlogs", soft=True)
def scan(now: float | None = None, services: dict | None = None, journal: dict | None = None,
         on_journal: bool | None = None, own: set[str] | None = None, learning: bool | None = None) -> list[dict]:
    """Un barrido: lo del journal, lo nuevo de los ficheros, y lo que la web fue contando de sus formularios."""
    from arx.modules import recon, sensors
    now = obstime.steady() if now is None else now
    services = SERVICES if services is None else services
    queued = take() if journal is None else journal
    on_journal = sensors.journal_on() if on_journal is None else on_journal
    st = config.read_json(_state_path(), {}) or {}
    cursors = st.get("cursors") if isinstance(st.get("cursors"), dict) else {}
    origins = st.get("origins") if isinstance(st.get("origins"), dict) else {}
    win = {k: v for k, v in (st.get("win") or {}).items()
           if isinstance(v, dict) and now - v.get("start", 0) <= WINDOW_S}
    dirty = len(win) != len(st.get("win") or {})
    day = {k: v for k, v in (st.get("day") or {}).items() if isinstance(v, dict) and now - v.get("start", 0) <= SLOW_S}
    out: list[dict] = []
    if _forms:
        own = recon.local_ips() if own is None else own
        out += forms_sweep(now, own)
    for service, spec in services.items():
        paths = sorted({p for pat in (*spec["files"], *(() if on_journal else spec["syslog"]))
                        for p in glob.glob(pat)})[:authsvc.LOGS_MAX]
        lines, changed = authsvc._new_lines(paths, cursors) if paths else ([], False)
        dirty = dirty or changed
        events = [(spec["parse"], ln, False) for ln in queued.get(service, ())] + \
            [(spec["parse"], ln, True) for _p, ln in lines]
        if not events:
            continue
        own = recon.local_ips() if own is None else own
        internal: dict[str, bool] = {}
        touched: set[str] = set()
        tainted = False
        for parse, ln, tagged in events:
            ev = parse(ln, tagged)
            if ev is None:
                continue
            what, ip, user, port, n = ev
            if what == "tainted":
                tainted = True
                continue
            ip = ip.removeprefix("::ffff:")
            named = authsvc.origin_net(ip) is None
            if ip not in internal:
                internal[ip] = not named and authsvc._internal(ip, own)
            if internal[ip] or (named and service != "mysql"):
                continue
            key = f"{service}|{ip}"
            net = None if named else authsvc.origin_net(ip)
            if what == "ok":
                w = win.get(key) or {}
                if _guessed(service, ip, user, w, net, origins):
                    win.pop(key, None)
                    dirty = True
                    out.append({
                        "sev": "crit", "kind": "credential_guessed",
                        "detail": tr("{user} logged into {service} from {ip} right after {n} failed attempts from there",
                                     user=user, service=label(service), ip=ip, n=w["fails"]),
                        "why": tr("a password that was guessed: whoever tried it is now inside with that account. "
                                  "Change that password and close its sessions"),
                        "target": {"ip": ip, "user": user, "service": service, "origin": net, "fails": w["fails"],
                                   **({} if w.get("seen") or seen(service, ip, port) else {"unverified": True})},
                        "fp_key": f"credential_guessed|{service}|{user}|{ip}"})
                elif user and seen(service, ip, port):   # solo se aprende lo que el núcleo confirma
                    dirty = _learn(service, ip, user, origins, now) or dirty
                continue
            w = win.get(key)
            if w is None:
                if len(win) >= WIN_MAX:
                    win.pop(min(win, key=lambda k: (bool(win[k].get("fired")), win[k].get("fails", 0),
                                                    win[k].get("start", 0))))
                w = win[key] = {"start": now, "fails": 0, "users": {}}
            w["fails"] += n
            if named:
                w["named"] = True
            if user and (user in w["users"] or len(w["users"]) < USERS_MAX):
                w["users"][user] = w["users"].get(user, 0) + n
            _slow(day, key, n, user, now)
            touched.add(key)
        dirty = dirty or bool(touched)
        for key in touched:
            w, ip = win.get(key), key.split("|", 1)[1]
            if w is None:
                continue
            if tainted:
                w["tainted"] = True
            if not w.get("named") and not w.get("seen") and seen(service, ip):
                w["seen"] = True   # basta con una vez en la ventana: puede haberse cerrado al llegar al tope
            known = not w.get("named") and _known_net(service, ip, authsvc.origin_net(ip), origins)
            verdict = _verdict(service, w, known, origins)
            if verdict is None and not known and not w.get("named") and (d := _slow(day, key, 0, "", now)):
                if not w.get("seen") and d.get("told"):
                    continue
                d["fired" if w.get("seen") else "told"], verdict = True, "brute"
                w = {**d, **{k: w[k] for k in ("seen", "tainted") if k in w}}
            cold = False
            if verdict == "brute" and not w.get("named") and len(w.get("users") or {}) < CLIENT_USERS:
                # recién instalado no se sabe todavía quién entra bien desde dónde: el correo de una oficina con la
                # contraseña cambiada es igual que un ataque a una cuenta. Contra muchas cuentas ya no se parece
                learning = authsvc.logins_unknown() if learning is None else learning
                verdict, cold = ("client", True) if learning else (verdict, False)
            if verdict is None or w.get("fired") in (verdict, "brute") or (w.get("fired") and not w.get("seen")):
                continue
            if w.get("named"):
                w["fired"] = "brute"
                out.append(_named(service, ip, w))
                continue
            f = finding(service, ip, w, verdict, cold)
            if w.get("tainted"):
                f["target"]["unverified"] = True
            # sin confirmar todavía: se avisa, y si el núcleo la ve más tarde en la ventana se dice otra vez
            w["fired"] = verdict if w.get("seen") or w.get("tainted") else "unseen"
            out.append(f)
    if dirty:
        config.write_json(_state_path(), {"cursors": cursors, "win": win, "origins": origins, "day": day}, soft=True)
    return out


def fired(service: str, now: float | None = None) -> set[str]:
    """Las IP de las que el registro ya dijo algo en esta ventana (authwatch no lo repite)."""
    now = obstime.steady() if now is None else now
    win = (config.read_json(_state_path(), {}) or {}).get("win") or {}
    return {k.split("|", 1)[1] for k, w in win.items() if k.startswith(f"{service}|") and w.get("fired")
            and now - w.get("start", 0) <= WINDOW_S}
