"""Arx · redact — redactor de secretos.

Limpia secretos ANTES de que salgan a logs, incidentes o a un prompt del LLM. Cubre
las API keys del usuario, la license key y el activation_id. Estrategia: reemplazo por
coincidencia EXACTA de los secretos conocidos (cero falsos positivos — no toca hashes
SHA de la baseline) + unos pocos patrones de prefijo de llave por si aparece uno que no
está en la config.

Revisión 0.1.2, 02-H8 (OWASP LLM02 «revelación de información sensible», RGPD art. 25): lo que escribe cualquiera en
la línea de órdenes o en un registro salía tal cual hacia el proveedor del modelo y, por el chat, hacia cualquier cuenta
con permiso de chat: `mysql -u root -pS3cr3t`, `curl -H "Authorization: Bearer …"`, `PGPASSWORD=…`. Ahora `scrub`
quita también, por su FORMA, lo que solo puede ser una credencial (pocos falsos positivos, como las reglas de gitleaks y
trufflehog de las que salen): prefijos de llaves conocidas (AWS, GitHub, GitLab, Slack, Stripe, Google, npm, Hugging
Face, Telegram, JWT), bloques de clave privada, la cabecera Authorization, usuario:clave en una URL, asignaciones cuyo
nombre dice que es un secreto (`password=`, `token=`, `api_key:`…; con «:» solo si el valor no es una palabra: como
gitleaks, «passwd: password updated» no es un secreto) y las opciones de clave de las herramientas habituales (`-p` de
mysql, `sshpass -p`, `curl -u user:clave`, `-U user%clave`, `-pass pass:`). El nombre y el esquema se quedan
(«Authorization: Bearer «redacted»»): el modelo sabe que había una credencial sin verla.
`scrub_free` añade, para el texto libre que pudo escribir un atacante (líneas de órdenes, detalles, sesiones: lo que el
expediente marca `attacker_writable`), los blobs largos de alta entropía que no son rutas; los hex de un hash (entropía
≤ 4 bits por carácter) se quedan, porque son evidencia.
"""
from __future__ import annotations

import bisect
import math
import re

from arx import config
from arx.i18n import tr

def redacted() -> str:
    """El texto que sustituye a un secreto, en el idioma de ahora (no en el del primer import: traducir al
    importar congelaba el idioma del proceso entero antes de leer la configuración)."""
    return tr("«redacted»")

# Prefijos de llave habituales, como red de seguridad ante secretos no registrados (02-H8: los de gitleaks con pocos
# falsos positivos, por su prefijo y su longitud).
_PREFIX_PATTERNS = [
    re.compile(r"sk-ant-[A-Za-z0-9_\-]{12,}"),
    re.compile(r"sk-[A-Za-z0-9_\-]{16,}"),
    re.compile(r"polar_[A-Za-z0-9_\-]{12,}"),
    re.compile(r"\b(?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16}\b"),                  # AWS access key id
    re.compile(r"\bgh[pousr]_[0-9A-Za-z]{36,255}\b"),                                   # GitHub
    re.compile(r"\bgithub_pat_\w{82}\b"),
    re.compile(r"\bglpat-[\w-]{20,}"),                                                   # GitLab
    re.compile(r"\bxox[abposer]-[0-9A-Za-z-]{10,}"),                                     # Slack
    re.compile(r"hooks\.slack\.com/(?:services|workflows|triggers)/[A-Za-z0-9+/]{20,}"),
    re.compile(r"\b[sr]k_(?:live|test|prod)_[0-9A-Za-z]{10,99}\b"),                      # Stripe
    re.compile(r"\bAIza[\w-]{35}"),                                                       # Google
    re.compile(r"\bnpm_[A-Za-z0-9]{36}\b"),
    re.compile(r"\bhf_[A-Za-z]{34}\b"),                                                   # Hugging Face
    re.compile(r"\bdop_v1_[a-f0-9]{64}\b"),                                               # DigitalOcean
    re.compile(r"\bSG\.[\w-]{22}\.[\w-]{43}\b"),                                          # SendGrid
    re.compile(r"\b\d{5,16}:AA[A-Za-z0-9_-]{33}\b"),                                     # bot de Telegram
    re.compile(r"\bey[A-Za-z0-9_-]{17,}\.ey[A-Za-z0-9_/\\-]{17,}\.[A-Za-z0-9_/\\-]{10,}"),  # JWT
]
# Un bloque de clave privada, entero o cortado (el expediente acota cada valor a 400 caracteres). Con su END más
# próximo (≤ 16 KiB) o, si no lo hay, hasta donde siga el cuerpo en base64; en tiempo lineal: un texto con miles de
# BEGIN sin END no puede volverlo cuadrático (`_private_keys`)
_PK_BEGIN = re.compile(r"-----BEGIN[ A-Z0-9_-]{0,40}PRIVATE KEY(?: BLOCK)?-----")
_PK_END = re.compile(r"-----END[ A-Z0-9_-]{0,40}PRIVATE KEY(?: BLOCK)?-----")
_PK_BODY = re.compile(r"[A-Za-z0-9+/=\s\\]*")
# Lo que va entre el nombre y el valor: comillas (también escapadas, dentro de un JSON) y el separador
_Q = r"\\?[\"']?"
# Authorization: el nombre y el esquema se quedan; la credencial, no
_AUTH_HEADER = re.compile(r"(?i)\b((?:proxy-)?authorization" + _Q + r"\s*[:=]\s*" + _Q + r"\s*"
                          r"((?:bearer|basic|token|digest|negotiate|ntlm|apikey|sso-key|key)\s+)?)"
                          r"([^\s\"'\\,;]{4,})")
# usuario:clave@ en una URL (y una llave sola como usuario: https://ghp_x@github.com)
_URL_USERINFO = re.compile(r"(?i)\b([a-z][a-z0-9+.-]{1,15}://)([^/\s:@'\"\\]*):([^/\s@'\"\\]+)@")
_URL_TOKEN = re.compile(r"(?i)\b([a-z][a-z0-9+.-]{1,15}://)([A-Za-z0-9_-]{20,})@")
# nombre=valor (o «nombre: valor») cuyo nombre dice que es un secreto. `pwd` solo con prefijo (MYSQL_PWD): «PWD=/root»
# está en cada línea de sudo
_SECRET_NAME = (r"(?:passw(?:or)?d|passphrase|secret|token|api[_-]?key|apikey|access[_-]?key|secret[_-]?key|"
                r"private[_-]?key|auth[_-]?key|client[_-]?secret|credentials?|[A-Za-z0-9]+_pwd)")
_ASSIGN = re.compile(r"(?i)(?<![A-Za-z0-9_.-])([A-Za-z0-9_.-]{0,40}?" + _SECRET_NAME + r"(?![A-Za-z0-9_])" + _Q +
                     r"\s*(:=|=>|=|:)\s*" + _Q + r")(\"[^\"\n]{1,200}\"|'[^'\n]{1,200}'|[^\s\"'\\&;,<>)\]}]{1,200})")
# --password X, --token=X, --api-key X…
_FLAG = re.compile(r"(?i)(?<![\w-])(--?(?:[a-z0-9]+-)*(?:passw(?:or)?d|passphrase|secret|token|api-?key|access-?key|"
                   r"auth-?token|client-secret)(?:=|\s+))(\"[^\"\n]{1,200}\"|'[^'\n]{1,200}'|[^\s\"'-][^\s\"']{0,199})")
# las herramientas de siempre: -pCLAVE de mysql/mariadb, sshpass -p, curl -u usuario:clave, -U usuario%clave, openssl
_MYSQL = re.compile(r"\b(?:mysql|mysqldump|mysqladmin|mysqlimport|mysqlcheck|mysqlshow|mysqlslap|mariadb"
                    r"(?:-dump|-admin|-import|-check|-show|-slap)?)\b[^\n|;&]{0,2000}")
_MYSQL_P = re.compile(r"(\s-p)(?=[^\s])(\"[^\"\n]*\"|'[^'\n]*'|[^\s]+)")
_SSHPASS = re.compile(r"(\bsshpass\s+(?:-\w\s+)*-p\s*)(\S+)")
_USER_PASS = re.compile(r"((?<!\S)(?:-u|--user|--proxy-user)(?:=|\s+)" + _Q + r"[^\s:'\"\\]{1,64}:)([^\s'\"\\]{1,200})")
_USER_PCT = re.compile(r"((?<!\S)(?:-U|--user(?:name)?)(?:=|\s+)" + _Q + r"[^\s%'\"\\]{1,64}%)([^\s'\"\\]{1,200})")
_OPENSSL = re.compile(r"(-pass(?:in|out)?\s+pass:)(\S+)")
# lo que, escrito como valor, no es un secreto (con «:», un valor que solo tiene letras tampoco: «passwd: password
# updated» de la propia herramienta)
_NOT_SECRET = {"", "none", "null", "nil", "true", "false", "yes", "no", "on", "off", "required", "optional", "unset",
               "redacted", "hidden", "xxx", "xxxx", "***", "****", "changeme", "example", "<redacted>"}
_WORDISH = re.compile(r"^[A-Za-z_.-]+$")
_PATHISH = re.compile(r"^(?:/|~/|\./)[\w.@+-]*(?:/[\w.@+-]*)*$")   # una ruta (un fichero de claves) no es la clave
# un blob de alta entropía (scrub_free)
_BLOB = re.compile(r"(?<![A-Za-z0-9+/=_.-])[A-Za-z0-9+/_-]{32,}={0,2}(?![A-Za-z0-9+/=_.-])")
BLOB_MIN_ENTROPY = 4.2   # bits por carácter: un hex (un hash) no pasa de 4; una llave en base64, ~5


def known_secrets() -> list[str]:
    """Valores exactos a redactar: secretos de config + llave/activation_id de licencia."""
    vals: list[str] = []
    for v in config.load_secrets().values():
        if isinstance(v, str) and len(v) >= 6:
            vals.append(v)
    try:
        from arx import license as lic  # import perezoso: evita ciclo en el arranque

        st = lic.load()
        for k in ("key", "activation_id"):
            v = st.get(k)
            if isinstance(v, str) and len(v) >= 6:
                vals.append(v)
    except Exception:
        pass
    # los más largos primero: evita redacciones parciales solapadas
    return sorted(set(vals), key=len, reverse=True)


def _value_ok(value: str, colon: bool) -> bool:
    """¿Este valor de una asignación es (o puede ser) un secreto? Sin comillas, sin variables, sin marcadores."""
    v = value.strip("\"'")
    if v.lower() in _NOT_SECRET or v.startswith(("$", "%", "<", "{{", "«")) or v == redacted() or len(v) < 3:
        return False
    if _PATHISH.match(v):
        return False
    if colon and (_WORDISH.match(v) or len(v) < 6):
        return False
    return True


def _auth(m: re.Match) -> str:
    value = m.group(3)
    if not m.group(2) and (len(value) < 8 or _WORDISH.match(value)):   # «authorization: denied» no es una credencial
        return m.group(0)
    return m.group(1) + redacted()


def _assign(m: re.Match) -> str:
    if not _value_ok(m.group(3), m.group(2) == ":"):
        return m.group(0)
    q = m.group(3)[0] if m.group(3)[:1] in "\"'" else ""
    return f"{m.group(1)}{q}{redacted()}{q}"


def _keep_first(m: re.Match) -> str:
    v = m.group(m.lastindex)
    if not _value_ok(v, False):
        return m.group(0)
    return m.group(1) + redacted()


def _mysql(m: re.Match) -> str:
    return _MYSQL_P.sub(lambda p: p.group(1) + redacted(), m.group(0))


def _private_keys(text: str) -> str:
    if "PRIVATE KEY" not in text:
        return text
    ends = [m.end() for m in _PK_END.finditer(text)]
    out, pos = [], 0
    for m in _PK_BEGIN.finditer(text):
        if m.start() < pos:
            continue
        k = bisect.bisect_left(ends, m.end())
        stop = ends[k] if k < len(ends) and ends[k] - m.end() <= 16384 else _PK_BODY.match(text, m.end()).end()
        out += [text[pos:m.start()], redacted()]
        pos = stop
    out.append(text[pos:])
    return "".join(out)


def structural(text: str) -> str:
    """Lo que solo por su forma es una credencial (02-H8). Lo usa `scrub`; aparte, para probarlo sin secretos guardados."""
    for pat in _PREFIX_PATTERNS:
        text = pat.sub(redacted(), text)
    text = _private_keys(text)
    text = _AUTH_HEADER.sub(_auth, text)
    text = _URL_USERINFO.sub(lambda m: f"{m.group(1)}{m.group(2)}:{redacted()}@", text)
    text = _URL_TOKEN.sub(lambda m: f"{m.group(1)}{redacted()}@", text)
    text = _MYSQL.sub(_mysql, text)
    for pat in (_SSHPASS, _USER_PASS, _USER_PCT, _OPENSSL, _FLAG):
        text = pat.sub(_keep_first, text)
    return _ASSIGN.sub(_assign, text)


def scrub(text: str) -> str:
    if not text:
        return text
    for sec in known_secrets():
        text = text.replace(sec, redacted())
    return structural(text)


def entropy(s: str) -> float:
    """Entropía de Shannon en bits por carácter."""
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in (s.count(x) for x in set(s)))


def _blob(m: re.Match) -> str:
    tok = m.group(0)
    core = tok.rstrip("=")
    if tok.startswith(("/", "~")) or not (any(c.isupper() for c in core) and any(c.islower() for c in core)
                                         and any(c.isdigit() for c in core)):
        return tok   # una ruta, o algo sin la mezcla de una llave aleatoria
    return redacted() if entropy(core) >= BLOB_MIN_ENTROPY else tok


def scrub_free(text):
    """`scrub` y además los blobs largos de alta entropía: para el texto libre que pudo escribir un atacante y va al
    modelo o al chat (02-H8). Acepta también listas y diccionarios (valores de un expediente)."""
    if isinstance(text, str):
        return _BLOB.sub(_blob, scrub(text)) if text else text
    if isinstance(text, dict):
        return {k: scrub_free(v) for k, v in text.items()}
    if isinstance(text, (list, tuple)):
        return [scrub_free(v) for v in text]
    return text


def printable(text) -> str:
    """Datos del host (rutas, usuarios, salidas de sensores) → texto seguro de mostrar.

    Quien controla un nombre de fichero controla estos bytes: un salto de línea inyectaría
    líneas falsas en la salida, un ESC manejaría el terminal y un byte no UTF-8 tumbaría a
    Arx al codificarlo. Se escapan los no imprimibles; el texto normal queda intacto.
    """
    text = str(text)
    if text.isprintable():
        return text
    return "".join(c if c.isprintable()
                   else c.encode("unicode_escape", "backslashreplace").decode("ascii")
                   for c in text)

