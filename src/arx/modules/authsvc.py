"""Arx · authsvc: fuerza bruta contra otros servicios que SSH (W7, 0.1.0)

SSH no es la única puerta: la autenticación básica de una web, un FTP o una carpeta de Samba también se prueban por
fuerza bruta. Cada fuente es el log que el propio servicio escribe, leído de forma incremental (cursores en un solo
fichero, que solo se reescribe si algo cambió):

  · nginx / Apache: respuestas 401 por IP (formato combined/common, el de por defecto);
  · vsftpd: `FAIL LOGIN: Client "<ip>"` (el último de la línea: el usuario lo manda el cliente);
  · Samba: la auditoría JSON (`log level = 1 auth_json_audit:3`) y la línea «Auth:» de texto, la que escribe con su
    configuración de serie (Ubuntu y Debian: `log file = /var/log/samba/log.%m`, un fichero por cliente). En el texto el
    dominio, la cuenta y la estación los manda quien se conecta: cada marca del servidor («] at [», «] status [»,
    «] remote host [»…) tiene que salir UNA vez y en su orden, o la línea se podría leer de dos formas y se descarta
    entera. El nombre del fichero (`%m`) tampoco se cree: la IP sale de la línea. Si smbd escribe en el journal
    (`logging = systemd`), lo que llega de su binario de verdad por el seguidor de sensors cuenta igual.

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
El correo, MySQL y MariaDB, Redis, la VPN y los formularios de la web van en `authlogs` y `authwatch` (0.1.3).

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
import stat
import time

from arx import obstime
from arx import config
from arx.i18n import tr
from arx.modules import statsig
from arx.textio import textlines
from arx.statelock import serialized

WINDOW_S = 600
READ_MAX = 4 * 1024 * 1024
LOGS_MAX = 32
THRESHOLD = {"http": 20, "ftp": 6, "smb": 8, "pg": 8}
SOURCES = {
    "http": ("/var/log/nginx/*access*.log", "/var/log/apache2/*access*.log", "/var/log/httpd/*access_log"),
    "ftp": ("/var/log/vsftpd.log",),
    # todos los ficheros de Samba (con `log.%m`, uno por cliente; sin él, log.smbd o log.samba): lo de cada línea
    # decide, no el nombre
    "smb": ("/var/log/samba/log.*",),
    # Debian/Ubuntu (pg_ctlcluster); RHEL y derivados (logging_collector en el directorio de datos); jsonlog
    "pg": ("/var/log/postgresql/postgresql-*.log", "/var/log/postgresql/*.json",
           "/var/lib/pgsql/data/log/postgresql-*.log", "/var/lib/pgsql/*/data/log/postgresql-*.log",
           "/var/lib/pgsql/data/log/*.json", "/var/lib/pgsql/*/data/log/*.json",
           "/var/lib/postgresql/*/main/log/*.json"),
}
# H10 (campo rc3): nginx escribe `$remote_user` con lo que mande el cliente en la cabecera Authorization, aunque la ruta
# no pida contraseña: «admin» en «/» (pública, 200) salía como un acceso desde un sitio nuevo (y tras unos 401, como
# una credencial adivinada, crítico). Un 2xx/3xx con usuario solo es un acceso si la cuenta está en un fichero de
# contraseñas de la configuración de la web, o si la ruta está bajo un prefijo que pidió contraseña (un 401 sin ella).
WEB_CONFIGS = ("/etc/nginx/nginx.conf", "/etc/nginx/conf.d/*.conf", "/etc/nginx/sites-enabled/*",
               "/etc/apache2/apache2.conf", "/etc/apache2/sites-enabled/*", "/etc/apache2/conf-enabled/*",
               "/etc/httpd/conf/httpd.conf", "/etc/httpd/conf.d/*.conf")
_USER_FILE_RE = re.compile(r"""^[ \t]*(?:auth_basic_user_file|AuthUserFile)[ \t]+("[^"\n]+"|'[^'\n]+'|[^;\s]+)""",
                           re.I | re.M)
# la ruta, también en forma absoluta («GET http://srv/intranet/ HTTP/1.1», A4 de la revisión)
_HTTP_PATH_RE = re.compile(r'^[0-9a-fA-F.:]+ \S+ \S{1,64} \[[^\]]{1,64}\] "[A-Z]{3,10} '
                           r'(?:[A-Za-z][A-Za-z0-9+.-]{0,10}://[^/ "]{1,255})?(/[^ "?]{0,2048})')
WEB_FILES_MAX = 32
PREFIXES_MAX = 256
_web_users_mem: dict = {"sig": None, "users": None}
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
_HTTP_CHALLENGE_RE = re.compile(r"^[0-9a-fA-F.:]+ \S+ - \[[^\]]{1,64}\] \"[^\"]{0,8192}\" 401 ")
_FTP_RE = re.compile(r"\[pid \d+\] \[(.{0,64})\] FAIL LOGIN: Client \"(?:::ffff:)?([0-9a-fA-F.:]+)\"\s*$")
_SMB_FAIL = {"NT_STATUS_WRONG_PASSWORD", "NT_STATUS_NO_SUCH_USER", "NT_STATUS_LOGON_FAILURE",
             "NT_STATUS_ACCOUNT_LOCKED_OUT", "NT_STATUS_ACCOUNT_DISABLED"}
_SMB_ADDR_RE = re.compile(r"^ipv[46]:(.+):(\d{1,5})$")
# Samba en texto: las marcas que escribe el servidor, en su orden. Entre ellas, lo del cliente (dominio y cuenta tras
# «user», la estación) y lo del servidor (la hora, el método, el estado, la dirección).
_SMB_MARKS = ("] user [", "] at [", "] with [", "] status [", "] workstation [", "] remote host [")
_SMB_TAILS = ("] mapped to [", "] became [")
_SMB_LOCAL = "]. local host ["
_SMB_STATUS_RE = re.compile(r"^NT_STATUS_[A-Z_]{2,48}$")
# la cabecera de cada mensaje de Samba en un fichero: «[2026/12/17 03:59:09.503525,  2] auth/auth_log.c:858(…)»
_SMB_HEAD_RE = re.compile(r"^\[(\d{4})/(\d\d)/(\d\d) (\d\d):(\d\d):(\d\d)(?:\.\d{1,6})?, +\d+")
# lo que no es el registro vivo de un cliente: lo que rotan logrotate o el propio Samba (`max log size`: log.X.old)
# A1 (revisión): la cabecera que escribe Samba delante de cada mensaje de autenticación, en la columna 0 (lo de dentro
# de un mensaje siempre empieza por dos espacios: lo que mande un cliente nunca llega a la columna 0)
_SMB_AUTH_HEAD_RE = re.compile(r"^\[\d{4}/\d\d/\d\d \d\d:\d\d:\d\d(?:\.\d{1,6})?,[^\]\n]{0,200}\] \S{0,200}"
                               r"(?:auth/auth_log|audit_logging/audit_logging)\.c:\d+\("
                               r"(?:log_authentication_event_human_readable|log_json|audit_log_json)\)\s*$")
_SMB_CONT = " +>"   # Samba parte cada mensaje en trozos de 4095 bytes: así acaba un trozo que sigue en la línea siguiente
SMB_FILES_MAX = 20000      # ficheros de Samba que se miran (uno por cliente que se conectó alguna vez)
SMB_CURSOR_KEEP_S = 7 * 86400   # el cursor de un cliente callado tanto tiempo se olvida (si vuelve, se lee por su hora)
FRESH_SLACK_S = 7200       # al leer un fichero nuevo por la hora de sus líneas: margen (cambio de hora, reloj)


def _cursor_path():
    return config.state_dir() / "authsvc-cursors.json"


def _window_path():
    return config.state_dir() / "sensor-window-authsvc.json"


def _read_from(path: str, off: int, whole: bool = False) -> tuple[bytes, int]:
    """(bytes completos desde `off`, hasta dónde llegan). `whole`: un fichero ya cerrado (rotado), también su última
    línea sin salto."""
    try:
        with open(path, "rb") as f:
            f.seek(off)
            data = f.read(READ_MAX)
    except OSError:
        return b"", off
    cut = len(data) if whole and len(data) < READ_MAX else data.rfind(b"\n") + 1
    return data[:cut], off + cut


def _rotated_rest(path: str, cur: dict, cursors: dict, consumed: set) -> bytes:
    """Lo que quedaba por leer del registro de antes de una rotación (logrotate lo deja en `.1`; Samba, al llegar a su
    `max log size`, en `.old`): sin esto, las líneas entre el último barrido y la rotación no se contaban. El rotado
    queda con su cursor al final (no se vuelve a leer como un fichero nuevo)."""
    ino = cur.get("ino")
    if ino in consumed:
        return b""
    for rot in (path + ".old", path + ".1"):
        try:
            st = os.stat(rot)
        except OSError:
            continue
        if st.st_ino == ino:
            consumed.add(ino)
            cursors[rot] = {"ino": st.st_ino, "off": st.st_size, "m": int(st.st_mtime)}
            if st.st_size > int(cur.get("off") or 0):
                return _read_from(rot, int(cur.get("off") or 0), whole=True)[0]
            return b""
    return b""


def _smb_stamp(line: str) -> float | None:
    """La hora (local del servidor, como la escribe Samba) de una cabecera de mensaje de Samba, o None."""
    m = _SMB_HEAD_RE.match(line)
    if not m:
        return None
    try:
        return time.mktime(tuple(int(x) for x in m.groups()) + (0, 0, -1))
    except (OverflowError, ValueError):
        return None


def _since(lines: list[str], cutoff: float) -> list[str]:
    """De un fichero que no tenía cursor (un cliente nuevo, o uno callado cuyo cursor se olvidó): solo los mensajes de
    después de `cutoff` por la hora de su cabecera. Lo de antes de la primera cabecera no tiene hora: fuera."""
    out, keep = [], False
    for line in lines:
        ts = _smb_stamp(line)
        if ts is not None:
            keep = ts >= cutoff
        if keep:
            out.append(line)
    return out


def _hold(data: bytes) -> int:
    """Samba: cuántos bytes del tramo leído están completos. Un mensaje cuya cabecera es la última línea, o cuyo último
    trozo acaba en « +>» (sigue en la línea siguiente), espera al barrido siguiente entero."""
    lines = data.split(b"\n")[:-1]
    pos = [0]
    for ln in lines:
        pos.append(pos[-1] + len(ln) + 1)
    last = next((i for i in range(len(lines) - 1, -1, -1) if lines[i][:1] == b"["), None)
    if last is None:
        return len(data)
    tail = lines[last + 1:]
    if not tail or tail[-1].endswith(b" +>"):
        return pos[last]
    return len(data)


def _compressed(path: str) -> bool:
    """¿Es un fichero comprimido (por su contenido, no por su nombre: «x.gz» lo puede elegir un cliente)?"""
    try:
        with open(path, "rb") as f:
            head = f.read(6)
    except OSError:
        return True
    return head.startswith((b"\x1f\x8b", b"\xfd7zXZ", b"BZh", b"\x28\xb5\x2f\xfd"))


def _new_lines(paths: list[str], cursors: dict, fresh_since: float | None = None,
               stamped: bool = False) -> tuple[list[tuple[str, str]], bool]:
    """(ruta, línea) añadidas desde la última vez; ¿cambió algún cursor? Un registro que se ve por primera vez arranca
    al final, salvo con `fresh_since` (la hora del barrido anterior de un directorio que ya se miraba: el fichero es de
    un cliente nuevo, o de uno callado cuyo cursor se olvidó): entonces se lee, y con `stamped` solo lo de después de
    esa hora según la cabecera de cada mensaje. Un fichero nuevo con el inodo de otro que ya tenía cursor es ese mismo
    renombrado (una rotación): sigue donde iba, se llame como se llame (M3: el nombre lo puede elegir un cliente)."""
    out, changed = [], False
    by_ino = {int(v["ino"]): v for k, v in cursors.items() if not k.startswith("@") and isinstance(v, dict)
              and isinstance(v.get("ino"), int)}
    consumed: set = set()
    for path in paths:
        try:
            st = os.stat(path)
        except OSError:
            continue
        cur = cursors.get(path)
        if cur and cur.get("ino") == st.st_ino and cur.get("off") == st.st_size:
            continue  # nada nuevo: ni se abre
        changed = True
        if cur is None and st.st_ino in by_ino:   # renombrado (rotado): donde iba, o al final si ya se leyó lo suyo
            prev = by_ino[st.st_ino]
            cur = {"ino": st.st_ino, "off": st.st_size if st.st_ino in consumed else int(prev.get("off") or 0)}
            consumed.add(st.st_ino)
        if cur is None and fresh_since is None:
            cursors[path] = {"ino": st.st_ino, "off": st.st_size, "m": int(st.st_mtime)}
            continue
        rest = b""
        if cur is None:
            off = max(0, st.st_size - READ_MAX)
        elif cur.get("ino") == st.st_ino and st.st_size >= int(cur.get("off") or 0):
            off = int(cur.get("off") or 0)
        else:
            off = 0
            if cur.get("ino") != st.st_ino:
                rest = _rotated_rest(path, cur, cursors, consumed)
        data, end = _read_from(path, off)
        if stamped:   # Samba: un mensaje a medio escribir espera entero
            keep = _hold(data)
            end -= len(data) - keep
            data = data[:keep]
        cursors[path] = {"ino": st.st_ino, "off": end, "m": int(st.st_mtime)}
        lines = smb_split(rest + data) if stamped else textlines((rest + data).decode("utf-8", "replace"))
        if cur is None and stamped:
            lines = _since(lines, fresh_since - FRESH_SLACK_S)
        out += [(path, line) for line in lines]
    return out, changed


def _dir_ok(path: str, me: int) -> bool:
    try:
        st = os.stat(path)
    except OSError:
        return False
    return st.st_uid == me and not st.st_mode & 0o022


def _smb_paths(patterns, cursors: dict, now: float) -> tuple[list[str], float | None]:
    """Los registros de Samba que se leen y la hora del último barrido en que cambió alguno (None la primera vez:
    entonces todo arranca al final). Un fichero sin cursor es de un cliente que apareció después de esa hora, o de uno
    callado que vuelve: sus líneas de antes de esa hora no se cuentan otra vez.
      · B2: solo los de la cuenta con la que corre Arx (root), sin escritura de grupo ni de otros, en un directorio igual;
      · M3: lo comprimido se reconoce por su contenido, no por su nombre (el nombre NetBIOS lo elige el cliente: «x.gz»
        o «x.old» también son clientes); lo más reciente primero, hasta SMB_FILES_MAX; un cliente callado más de
        SMB_CURSOR_KEEP_S pierde su cursor y no se vuelve a abrir hasta que escriba algo."""
    me = os.geteuid() if hasattr(os, "geteuid") else 0
    found, dirs = [], {}
    for pat in patterns:
        for p in glob.glob(pat):
            try:
                st = os.lstat(p)
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode) or st.st_uid != me or st.st_mode & 0o022:
                continue
            d = os.path.dirname(p)
            if d not in dirs:
                dirs[d] = _dir_ok(d, me)
            if not dirs[d]:
                continue
            quiet = now - st.st_mtime > SMB_CURSOR_KEEP_S
            if p not in cursors and (quiet or _compressed(p)):
                continue
            found.append((st.st_mtime, p))
    found.sort(reverse=True)
    paths = [p for _m, p in found[:SMB_FILES_MAX]]
    mark = cursors.get("@smb") if isinstance(cursors.get("@smb"), dict) else None
    fresh = float(mark["t"]) if mark and isinstance(mark.get("t"), (int, float)) else None
    live = set(paths)
    import fnmatch
    for k in [k for k, v in cursors.items() if not k.startswith("@") and any(fnmatch.fnmatch(k, pat) for pat in patterns)
              and (k not in live or now - float((v or {}).get("m") or now) > SMB_CURSOR_KEEP_S)]:
        del cursors[k]   # se escribe con el siguiente cambio
    return paths, fresh


def smb_text(line: str) -> dict | None:
    """Una línea «Auth:» de Samba en texto: {status, ip, user, became} o None. Cada marca del servidor sale UNA vez y
    en su orden (si no, lo que mandó el cliente en su cuenta o su estación traía otra y la línea se podría leer de dos
    formas). La cuenta es la que pidió el cliente; `became`, la que le dio el servidor al entrar."""
    s = line.strip()
    if not s.startswith("Auth: [") or s.count("Auth: [") != 1 or s.count(_SMB_LOCAL) != 1:
        return None
    pos = []
    for mark in _SMB_MARKS:
        if s.count(mark) != 1:
            return None
        pos.append(s.index(mark))
    tails = [t for t in _SMB_TAILS if t in s]
    if len(tails) != 1 or s.count(tails[0]) != 1:
        return None
    pos += [s.index(tails[0]), s.index(_SMB_LOCAL)]
    if pos != sorted(pos) or not s.endswith("]"):
        return None
    marks = [*_SMB_MARKS, tails[0]]
    field = {m: s[pos[i] + len(m):pos[i + 1]] for i, m in enumerate(marks)}
    status = field["] status ["]
    addr = _SMB_ADDR_RE.match(field["] remote host ["])
    if not _SMB_STATUS_RE.match(status) or not addr:
        return None
    import ipaddress
    try:
        ip = str(ipaddress.ip_address(addr.group(1).strip("[]")))
    except ValueError:
        return None
    who = field["] user ["].split("]\\[")
    became = None
    if tails[0] == "] became [":
        b = field["] became ["].split("] [", 1)[0].split("]\\[")
        became = b[1][:64] if len(b) == 2 else None
    return {"status": status, "ip": ip, "user": who[1][:64] if len(who) == 2 else "?", "became": became,
            "port": addr.group(2)}


def smb_head(line: str) -> bool:
    """La cabecera con la que Samba abre un mensaje de autenticación (auth_log.c o la auditoría JSON), en la columna 0:
    lo que pone el cliente en su cuenta o su estación nunca llega ahí (Samba sangra cada línea de un mensaje)."""
    return bool(_SMB_AUTH_HEAD_RE.match(line))


SMB_CHUNK = 4095          # bytes de un trozo de Samba (FORMAT_BUFR_SIZE - 1), con su sangría
SMB_JOINED = 4090         # un mensaje de este tamaño o más se unió de trozos: solo lo provoca un campo del cliente
_SMB_AWAIT = "\x00"       # marca interna: un trozo cuyo « +>» llega en una línea posterior (N7)
SMB_PENDING_LINES = 64    # líneas que espera la continuación de un trozo antes de darlo por perdido


def smb_split(raw: bytes) -> list[str]:
    """N1 y N7 (revisión de detección): las líneas de un registro de Samba, cortadas como las corta Samba (solo en
    «\n»: U+2028, U+0085 o \x1c dentro de una estación o de una cuenta no parten nada). Si otro proceso smbd escribió
    en el mismo log.%m entre un trozo de 4095 bytes y su « +>», su escritura queda pegada detrás del trozo: se separa
    (el trozo, marcado como pendiente de su « +>», y lo pegado como su propia línea), y la cabecera que traía vuelve a
    estar en la columna 0."""
    out = []
    for ln in textlines(raw):
        while len(ln) > SMB_CHUNK and ln[:2] == b"  " and ln[SMB_CHUNK:] != _SMB_CONT.encode():
            out.append(ln[:SMB_CHUNK].decode("utf-8", "replace") + _SMB_AWAIT)
            ln = ln[SMB_CHUNK:]
        out.append(ln.decode("utf-8", "replace"))
    return out


def smb_messages(lines: list[str]) -> list[str]:
    """A1 (revisión): de las líneas de un registro de Samba, los mensajes de autenticación que se pueden juzgar. Cada uno
    tiene que venir justo detrás de la cabecera de auth_log.c (columna 0): Samba escribe la cabecera y la primera línea
    de cada mensaje de una vez (writev), así que nada de otro proceso cabe entre ellas. Sus trozos (« +>» al final, y
    dos espacios al principio del siguiente) se unen antes de juzgar: un cliente que manda una cuenta de 4 KB con una
    línea «Auth:» dentro ya no deja esa línea suelta en el último trozo, y una estación de 5 KB ya no parte la línea de
    verdad. Lo que escribe otra parte de Samba (la cuenta del cliente sin escapar en un DEBUG de auth.c, con saltos de
    línea) no viene de esa cabecera: no se cuenta.
    N7: entre un trozo y su continuación cabe la escritura de otro proceso smbd con el mismo log.%m (otra cabecera con
    su primera línea, o un « +>» que llega después): el trozo espera su continuación mientras tanto. Un mensaje unido de
    trozos solo lo provoca un campo enorme del cliente: authsvc lo trata aparte (SMB_JOINED)."""
    out: list[str] = []
    head: str | None = None          # «auth» / «other»: la línea anterior fue una cabecera
    pend: list | None = None         # [texto, «cont»|«mark», líneas que lleva esperando]
    for line in lines:
        if pend is not None:
            pend[2] += 1
            if pend[2] > SMB_PENDING_LINES:
                pend = None
        if _SMB_HEAD_RE.match(line):
            head = "auth" if smb_head(line) else "other"
            continue
        if line == _SMB_CONT or line == _SMB_CONT.strip():
            if pend is not None and pend[1] == "mark":
                pend[1] = "cont"
            head = None
            continue
        if not line.startswith("  "):
            head = None
            continue
        if head is not None:
            first, head = head == "auth", None
            if not first:
                continue
            text = line
        elif pend is not None and pend[1] == "cont":
            text, pend = pend[0] + line[2:], None
        else:
            continue
        if text.endswith(_SMB_CONT):
            pend = [text[:-len(_SMB_CONT)], "cont", 0]
        elif text.endswith(_SMB_AWAIT):
            pend = [text[:-1], "mark", 0]
        else:
            out.append(text)
    return out


def smb_event(line: str) -> tuple[str, str, str, str | None] | None:
    """(«fail»|«ok», ip, cuenta, puerto) de un mensaje de autenticación de Samba (auditoría JSON o texto), o None. Un
    acceso sin cuenta (sesión anónima o de invitado) no es el de nadie."""
    brace = line.find("{")
    if brace >= 0 and '"Authentication"' in line:
        try:
            a = json.loads(line[brace:]).get("Authentication") or {}
        except (ValueError, AttributeError):
            return None
        m = _SMB_ADDR_RE.match(str(a.get("remoteAddress") or ""))
        if not m:
            return None
        ip, port, user = m.group(1).strip("[]"), m.group(2), str(a.get("clientAccount") or "")[:64]
        if a.get("status") in _SMB_FAIL:
            return "fail", ip, user or "?", port
        if a.get("status") == "NT_STATUS_OK" and user:
            return "ok", ip, user, port
        return None
    t = smb_text(line)
    if not t:
        return None
    if t["status"] in _SMB_FAIL:
        return "fail", t["ip"], t["user"] or "?", t["port"]
    if t["status"] == "NT_STATUS_OK" and t["user"] not in ("", "?") and t["became"]:
        return "ok", t["ip"], t["user"], t["port"]
    return None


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


_ct_mem: dict = {"at": -1e9, "peers": None}
CT_CACHE_S = 5.0


def _smb_peers() -> set[tuple[str, int]]:
    """(ip, puerto) de las conexiones a Samba (sus puertos: N10) que conntrack vio completas (ASSURED), una vez por
    barrido."""
    now = time.monotonic()
    if _ct_mem["peers"] is not None and now - _ct_mem["at"] < CT_CACHE_S:
        return _ct_mem["peers"]
    from arx.modules import ctdump
    try:
        flows = ctdump.flows()
    except Exception:  # noqa: BLE001 - sin conntrack, nada confirmado
        flows = []
    from arx.modules import smbwatch
    ports = set(smbwatch.ports())
    peers = {(str(f.get("src") or "").removeprefix("::ffff:"), int(f.get("sport") or 0)) for f in flows
             if f.get("proto") == "tcp" and f.get("dport") in ports and f.get("assured")}
    _ct_mem.update(at=now, peers=peers)
    return peers


_pg_mem: dict = {"at": -1e9, "peers": None}
PG_AGAIN_S = 1.0


def _pg_peers(want: tuple[str, int]) -> bool:
    """¿Vio conntrack completa esa conexión con PostgreSQL? Quien cierra primero es el cliente, y entonces al servidor no
    le queda ningún socket. Si no está en lo leído, se lee otra vez (una por segundo como mucho)."""
    from arx.modules import authwatch, ctdump
    now = time.monotonic()
    age = now - _pg_mem["at"]
    if _pg_mem["peers"] is None or age >= CT_CACHE_S or (want not in _pg_mem["peers"] and age >= PG_AGAIN_S):
        try:
            ports = authwatch.ports().get("pg") or {5432}
            flows = ctdump.flows(ports=tuple(ports))
        except Exception:  # noqa: BLE001 - sin conntrack, nada confirmado
            ports, flows = set(), []
        _pg_mem.update(at=now, peers={(str(f.get("src") or "").removeprefix("::ffff:"), int(f.get("sport") or 0))
                                      for f in flows if f.get("proto") == "tcp" and f.get("dport") in ports
                                      and f.get("assured")})
    return want in _pg_mem["peers"]


def _peer_seen(service: str, ip: str, port) -> bool:
    """¿Confirma el núcleo que esa IP, con ese puerto, habló de verdad con este servidor?"""
    if service == "smb":
        try:
            if (ip.removeprefix("::ffff:"), int(port or 0)) in _smb_peers():
                return True
        except ValueError:
            return False
    if tcp_peer_seen(ip, port):
        return True
    return service == "pg" and str(port or "").isdigit() and _pg_peers((ip.removeprefix("::ffff:"), int(port)))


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
    ev = smb_event(line)
    return (ev[1], ev[2]) if ev and ev[0] == "fail" else None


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
    ev = smb_event(line)
    return (ev[1], ev[2]) if ev and ev[0] == "ok" else None


def _read_small(path: str, limit: int = 1 << 20) -> str:
    try:
        with open(path, encoding="utf-8", errors="replace", newline="\n") as f:
            return f.read(limit)
    except OSError:
        return ""


def web_users(configs=WEB_CONFIGS) -> set[str] | None:
    """Las cuentas de los ficheros de contraseñas (`auth_basic_user_file`, `AuthUserFile`) de la configuración de nginx y
    Apache, o None si la configuración no nombra ninguno (o no se lee). En caché mientras no cambie ningún fichero."""
    cfgs = sorted({p for pat in configs for p in glob.glob(pat)})[:WEB_FILES_MAX]
    found: list[str] = []
    for c in cfgs:
        base = "/etc/nginx" if c.startswith("/etc/nginx") else "/etc/httpd" if c.startswith("/etc/httpd") else \
            "/etc/apache2"
        for m in _USER_FILE_RE.finditer(_read_small(c)):
            f = m.group(1).strip("\"'")
            found.append(f if f.startswith("/") else os.path.join(base, f))
    files = sorted(set(found))[:WEB_FILES_MAX]
    sig = [(p, statsig.settling_at(p)) for p in cfgs + files]
    if _web_users_mem["sig"] == sig:
        return _web_users_mem["users"]
    users: set[str] | None = None
    for p in files:
        text = _read_small(p)
        if text:
            users = (users or set()) | {ln.split(":", 1)[0] for ln in textlines(text)
                                        if ":" in ln and not ln.lstrip().startswith("#")}
    _web_users_mem.update(sig=sig, users=users)
    return users


def http_prefix(line: str) -> str | None:
    """«/documentos» de «GET /documentos/a.pdf»; «/» de la raíz. None si la línea no trae una petición legible."""
    m = _HTTP_PATH_RE.match(line)
    if not m:
        return None
    seg = m.group(1).lstrip("/").split("/", 1)[0]
    return "/" + seg if seg else "/"


def _http_access(user: str, prefix: str | None, users: set[str] | None, prefixes: dict) -> bool:
    """¿Es de verdad un acceso con contraseña? (H10)"""
    return (users is not None and user in users) or (prefix is not None and prefix in prefixes)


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
    if a.is_loopback or sensors._private(str(a)):
        return True
    from arx.modules import smbwatch   # N3: el /64 de las IPv6 del servidor es su red, como una privada
    return a.version == 6 and any(a in n for n in smbwatch.own_nets(own))


@serialized("authsvc", soft=True)
def scan(now: float | None = None, sources: dict | None = None, learning: bool | None = None,
         known: set | None = None) -> list[dict]:
    """Fuerza bruta y accesos con éxito desde orígenes nuevos. `learning`: la base aún madura (se aprende sin avisar);
    `known`: los «servicio|cuenta@red» que la base ya acepta (arx accept)."""
    from arx.modules import recon
    now = obstime.steady() if now is None else now   # C2-4: ventanas de recuento sin saltos de la pared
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
    prefixes = origins.get("@http_prefixes") if isinstance(origins.get("@http_prefixes"), dict) else {}
    users = web_users() if "http" in sources else None
    if users is not None:   # H10: lo aprendido de quien no tiene cuenta en la web (una cabecera de más) se olvida;
        # M2 (revisión): solo lo que nunca entró por una ruta con contraseña (los ficheros vistos son prueba a favor,
        # no en contra: «ana» puede estar en otro fichero o en LDAP)
        ev_ = origins.get("@http_ev") if isinstance(origins.get("@http_ev"), dict) else {}
        for acct in [a for a in origins if a.startswith("http|") and a[5:] not in users and a not in ev_]:
            del origins[acct]
            origins_changed = True
    for service, patterns in sources.items():
        fresh = None
        if service == "smb":   # H4 (campo rc3): un fichero por cliente, y uno nuevo se lee desde el principio
            paths, fresh = _smb_paths(patterns, cursors, now)
        else:
            paths = sorted({p for pat in patterns for p in glob.glob(pat)})[:LOGS_MAX]
        if service == "http":   # 0.1.2 · lim-red (L2-3): el núcleo dirá quién escribió este tramo de cada registro
            from arx.modules import weblog
            weblog.watch(paths)
            weblog.acquaint()
            for p in paths:
                weblog.note_read(p, now)
        lines, changed = _new_lines(paths, cursors, fresh_since=fresh, stamped=service == "smb")
        if service == "smb" and changed:
            cursors["@smb"] = {"t": now}   # la hora con la que se leerá un fichero que aparezca después
        if service == "smb":   # A1: solo los mensajes de autenticación que vienen de su cabecera, con sus trozos unidos
            by_path: dict[str, list[str]] = {}
            for pth, ln in lines:
                by_path.setdefault(pth, []).append(ln)
            lines = [(pth, msg) for pth, ls in by_path.items() for msg in smb_messages(ls)]
        touched = touched or changed
        if service == "smb" and sources is SOURCES:   # smbd en el journal (`logging = systemd`), por el seguidor
            from arx.modules import sensors
            got = sensors.take_smb_lines()
            lines += [("journal", line) for line in got]
        if service == "http":   # B1: la capa 7 del freno de inundaciones cuenta las mismas líneas, sin releerlas
            from arx.modules import authlogs, flood
            from arx.modules import webrce   # 0.1.2 · cobertura-red (06-H10): webshells en uso, 404, ataques
            for _path, line in lines:
                flood.http_line(line, now)
                webrce.http_line(line, now, log=_path)
                authlogs.form_line(line, now, _path)   # 0.1.3 · B51: los formularios de acceso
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
            elif service == "smb":
                sev_ = smb_event(line)
                if sev_ is None:
                    continue
                what, ip, user, port = sev_
                if what == "ok" and len(line.encode("utf-8", "replace")) >= SMB_JOINED:
                    # N7: un mensaje unido de trozos solo lo provoca un campo enorme del cliente: como acceso no cuenta
                    # (ni exime ni enseña un sitio); como fallo, como cualquier otro (bloquea si el núcleo lo confirma)
                    continue
                ok = (ip, user) if what == "ok" else None
                got = (ip, user) if what == "fail" else None
            else:
                ok = _parse_ok(service, line)
                got = None if ok else _parse(service, line)
            if service == "http":
                prefix = http_prefix(line)
                if prefix and (got or _HTTP_CHALLENGE_RE.match(line)):
                    # A4 (revisión): un 401, con o sin usuario, prueba que esa ruta pide contraseña
                    if prefix not in prefixes and len(prefixes) >= PREFIXES_MAX:
                        prefixes.pop(min(prefixes, key=prefixes.get))
                    origins_changed = origins_changed or prefix not in prefixes
                    prefixes[prefix] = now
                if ok and not _http_access(ok[1], prefix, users, prefixes):
                    ok = None   # H10: un usuario en una ruta que nunca pidió contraseña: ni acceso ni fallo
            if ok:
                ip, user = ok
                if own is None:
                    own = recon.local_ips()
                if _internal(ip, own):
                    continue
                # N1: PostgreSQL y Samba: lo que se aprende (el sitio desde el que entra una cuenta) y lo que exime a
                # una IP de smbwatch lo confirma el núcleo (esa IP y ese puerto, en una conexión que se completó); lo
                # que no confirma solo avisa
                confirmed = service not in ("pg", "smb") or _peer_seen(service, ip, port)
                f, origins_changed = _success(service, ip, user, origins, win, now, learning, known,
                                              origins_changed, learn=confirmed)
                if service == "smb" and confirmed and (f is None or f.get("kind") != "credential_guessed"):
                    ok_ips = origins.setdefault("@smb_ok", {})   # smbwatch: una IP con sesión aceptada no es
                    if len(ok_ips) >= SMB_OK_MAX and ip not in ok_ips:   # una fuerza bruta por sus conexiones
                        ok_ips.pop(min(ok_ips, key=ok_ips.get))
                    ok_ips[ip] = now
                    origins_changed = True
                if service == "http":   # M2: esta cuenta entró por una ruta con contraseña (no por una cabecera)
                    ev_ = origins.setdefault("@http_ev", {})
                    if len(ev_) >= ACCOUNTS_MAX and f"http|{user}" not in ev_:
                        ev_.pop(min(ev_, key=ev_.get))
                    origins_changed = origins_changed or f"http|{user}" not in ev_
                    ev_[f"http|{user}"] = now
                if f:
                    if not confirmed:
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
                from arx.modules import sensors
                e["fired"] = True
                top = max(e["users"], key=e["users"].get)
                # PostgreSQL y Samba: lo que se bloquea lo confirma el núcleo (una conexión de esa IP y ese puerto que
                # llegó a completarse), no el registro, que el cliente puede influir (A1: si no, solo se avisa; la
                # fuerza bruta contra Samba la bloquea también smbwatch por sus conexiones)
                unverified = service in ("pg", "smb") and \
                    not any(_peer_seen(service, ip, p) for p in reversed(e.get("ports") or []))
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
                                 fails=e["fails"], service=service.upper(), ip=ip, user=sensors.user_label(top)),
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
    if prefixes:
        origins["@http_prefixes"] = prefixes
    if pg_changed:
        config.write_json(_pg_state_path(), pg, soft=True)
    if touched:
        config.write_json(_cursor_path(), cursors, soft=True)
        config.write_json(_window_path(), win, soft=True)
    if origins_changed:
        config.write_json(_origins_path(), origins, soft=True)
    return fired


SMB_OK_MAX = 1024
SMB_OK_S = 86400


def accepted_smb(now: float | None = None) -> set[str]:
    """Las IP con un inicio de sesión aceptado en Samba en las últimas 24 h (si Samba escribe sus inicios de sesión)."""
    now = obstime.steady() if now is None else now   # C2-4: ventanas de recuento sin saltos de la pared
    ok = (config.read_json(_origins_path(), {}) or {}).get("@smb_ok") or {}
    return {ip for ip, t in ok.items() if isinstance(t, (int, float)) and now - t <= SMB_OK_S}


def fired_ips(service: str, now: float | None = None) -> set[str]:
    """Las IP de las que ya se avisó por fuerza bruta contra ese servicio en la ventana actual (por los registros)."""
    now = obstime.steady() if now is None else now   # C2-4: ventanas de recuento sin saltos de la pared
    win = config.read_json(_window_path(), {}) or {}
    return {k.split("|", 1)[1] for k, v in win.items() if k.startswith(f"{service}|") and isinstance(v, dict)
            and v.get("fired") and now - float(v.get("start", v.get("t", 0)) or 0) <= WINDOW_S}


def logins_unknown() -> bool:
    """¿Está Arx aún aprendiendo quién entra en este servidor? Una sola vez: volver a sellar no lo olvida."""
    from arx.modules import baseline
    return _base_state()[0] and not ((baseline.load() or {}).get("meta") or {}).get("logins_known")


def _base_state() -> tuple[bool, set]:
    from arx.modules import baseline
    base = baseline.load() or {}
    sealed = bool((base.get("meta") or {}).get("sealed"))
    learning = not sealed or baseline.in_maturation(base)
    return learning, set(((base.get("sets") or {}).get("service_logins") or {}).keys())


def _success(service: str, ip: str, user: str, origins: dict, win: dict, now: float, learning: bool, known: set,
             changed: bool, learn: bool = True) -> tuple[dict | None, bool]:
    """Un acceso con éxito. Devuelve (hallazgo o None, si cambió lo aprendido). Sin `learn` (N1: el núcleo no confirmó
    la conexión), un sitio nuevo se avisa pero no se aprende."""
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
                "why": tr("a password that was guessed: whoever tried it is now inside with that account. "
                          "Change that password and close its sessions"),
                "target": {"ip": ip, "user": user, "service": service, "origin": net, "fails": failed},
                "fp_key": f"credential_guessed|{service}|{user}|{ip}"}, changed
    if net in seen or item in known:
        return None, changed
    if not learn:
        if learning:
            return None, changed
        return {"sev": "med", "kind": "service_login_new", "set": "service_logins", "item": item,
                "detail": tr("{user} logged into {service} from a new place: {ip} ({net})", user=user,
                             service=service.upper(), ip=ip, net=net),
                "why": tr("this account never logged into this service from that network before"),
                "target": {"ip": ip, "user": user, "service": service, "origin": net},
                "fp_key": f"service_login_new|{item}"}, changed
    if len(seen) >= ORIGINS_MAX:
        seen.pop(min(seen, key=seen.get))
    if len(origins) > ACCOUNTS_MAX:
        oldest = next((k for k in origins if not k.startswith("@")), None)   # lo de «@» no es una cuenta
        if oldest is not None:
            origins.pop(oldest)
    seen[net] = now
    if learning:
        return None, True   # mientras madura la base: se aprende sin avisar
    return {"sev": "med", "kind": "service_login_new", "set": "service_logins", "item": item,
            "detail": tr("{user} logged into {service} from a new place: {ip} ({net})", user=user,
                         service=service.upper(), ip=ip, net=net),
            "why": tr("this account never logged into this service from that network before"),
            "target": {"ip": ip, "user": user, "service": service, "origin": net},
            "fp_key": f"service_login_new|{item}"}, True
