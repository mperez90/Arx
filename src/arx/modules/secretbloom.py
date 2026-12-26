"""Arx · secretbloom: la redacción por pertenencia (0.1.3).

Qué hace: una contraseña que aparece en un texto sin nombre, sin herramienta y sin entrada estándar delante (un
`echo`, un mensaje de error, una línea de un registro) no tiene forma de secreto; redact.scrub no la reconoce. Pero si es
una de las que el propio servidor guarda (un .env, wp-config.php, my.cnf, .pgpass, las credenciales de la nube o de
Docker, un docker-compose, las variables de una unidad), Arx la conoce: al aprender, recorre esos sitios, toma los
valores cuyo nombre dice que son secretos y guarda de cada uno solo su HMAC (con una llave local) en un filtro de Bloom.
Antes de que un texto vaya al modelo o a un registro, cada palabra que casa con el filtro se oculta.

  · Del secreto no se guarda nada: el filtro son bits (HMAC-SHA256 con una llave propia, secret-bloom.key, K índices por valor);
    sin la llave no se puede ni probar un candidato contra él.
  · Falsos positivos: con M_BITS y K, y lleno (MAX_VALUES), uno de cada doscientos millones de palabras al azar.
  · No tapa evidencia: no entran direcciones, dominios, rutas, los nombres de lo que hay en el servidor (cuentas,
    procesos, unidades, paquetes) ni palabras de configuración (`_keep`). Si el nombre de la clave solo lo sugiere
    (`SESSION_COOKIE`), o el fichero no es de root, solo lo que tiene mezcla de contraseña.
  · Coste: casar es O(1) por palabra (K bits); aprender, una pasada acotada (MAX_FILES, MAX_FILE_BYTES, PASS_S) cada
    EVERY_S, en su hilo, y cada fichero leído por fsworker.
"""
from __future__ import annotations

import base64
import glob
import hmac
import json
import os
import re
import secrets
import stat
import struct
import threading
import time

from arx import config, memo

FILTER, KEY_FILE = "secret-bloom.bin", "secret-bloom.key"
KEY_LEN = 32
MARK = 8                     # de qué llave es un filtro: el principio de un HMAC suyo, que no dice nada de ella
MAGIC = b"ARXB"
M_BITS = 1 << 21                 # 256 KiB de bits
K = 7
MIN_LEN = 8                      # una palabra común no es un secreto que guardar
MAX_FILES = 8000                 # de cada tipo
MAX_FILE_BYTES = 256 * 1024
MAX_DEPTH = 4                    # carpetas que abarca un `**`
MAX_VALUES = 20_000              # en todo el filtro; los de root, primero
PER_FILE = 200
PER_OWNER = 2000                 # de los ficheros de una cuenta que no es root
PASS_S = 120.0                   # lo que dura una pasada, como mucho
EVERY_S = 6 * 3600
RETRY_S = 3600
UNIT_DIRS = ("/etc/systemd/system", "/run/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system")
# los sitios donde un servidor guarda contraseñas y llaves en claro (globs; ~ son las casas de las cuentas y la de root)
SOURCES = {
    "ini": ("/etc/mysql/debian.cnf", "/etc/mysql/*.cnf", "/etc/mysql/*/*.cnf", "~/.my.cnf", "~/.aws/credentials",
            "~/.s3cfg"),
    "chap": ("/etc/ppp/chap-secrets", "/etc/ppp/pap-secrets"),
    "pgpass": ("~/.pgpass",),
    "docker": ("~/.docker/config.json",),
    "env": ("/etc/environment", "/etc/default/*", "/srv/**/.env", "/var/www/**/.env", "/opt/**/.env", "~/**/.env"),
    "php": ("/var/www/**/wp-config.php", "/srv/**/wp-config.php", "/var/www/**/config.php"),
    "compose": ("/srv/**/docker-compose*.y*ml", "/opt/**/docker-compose*.y*ml", "~/**/docker-compose*.y*ml",
                "/srv/**/compose.y*ml", "/opt/**/compose.y*ml"),
    "unit": ("/etc/systemd/system/*.service", "/etc/systemd/system/*.service.d/*.conf"),
}
_ASSIGN = re.compile(r"""^\s*(?:export\s+|-\s+)?["']?([A-Za-z_][A-Za-z0-9_.\-]*)["']?\s*[=:]\s*(.+?)\s*$""")
_PHP = re.compile(r"""define\(\s*['"]([A-Z_]+)['"]\s*,\s*['"]([^'"]+)['"]\s*\)""")
_UNIT_ENV = re.compile(r"""Environment\s*=\s*(.+)""")
_PLACEHOLDER = re.compile(r"""^(?:\$\{?[A-Za-z_]|%\(|<[^>]+>$|\{\{|changeme$|password$|secret$|xxx+$|\*+$)""", re.I)
_WORD = re.compile(r"""[^\s'"`=:,;<>()\[\]{}|&]{%d,}""" % MIN_LEN)


def _path() -> str:
    return str(config.state_dir() / FILTER)


def _key(create: bool = False) -> bytes | None:
    """La llave del HMAC: un fichero propio del directorio de estado (0600). Solo quien construye el filtro la crea."""
    path = config.state_dir() / KEY_FILE
    key = _read_key(path)
    if key is None and create:
        with config.locked("secret-bloom"):
            key = _read_key(path)
            if key is None:
                key = secrets.token_bytes(KEY_LEN)
                config.write_file(path, key, 0o600)
    return key


def _read_key(path) -> bytes | None:
    """La llave guardada; None si no está o quedó a medio escribir."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except FileNotFoundError:
        return None
    try:
        raw = os.read(fd, 2 * KEY_LEN)
    finally:
        os.close(fd)
    return raw if len(raw) == KEY_LEN else None


class Bloom:
    def __init__(self, key: bytes, bits: bytearray | None = None, count: int = 0):
        self.key, self.bits, self.count = key, bits if bits is not None else bytearray(M_BITS // 8), count

    def _idx(self, value: str) -> list[int]:
        d = hmac.digest(self.key, value.encode("utf-8", "surrogatepass"), "sha256")
        return [struct.unpack_from("<I", d, 4 * i)[0] % M_BITS for i in range(K)]

    def add(self, value: str) -> None:
        for i in self._idx(value):
            self.bits[i >> 3] |= 1 << (i & 7)
        self.count += 1

    def __contains__(self, value: str) -> bool:
        return all(self.bits[i >> 3] >> (i & 7) & 1 for i in self._idx(value))

    def dumps(self) -> bytes:
        return self.head(self.key) + struct.pack("<IIQ", M_BITS, K, self.count) + bytes(self.bits)

    @staticmethod
    def head(key: bytes) -> bytes:
        """Con lo que empieza el fichero de un filtro hecho con esa llave."""
        return MAGIC + hmac.digest(key, b"arx secret-bloom", "sha256")[:MARK]

    @classmethod
    def loads(cls, key: bytes, raw: bytes) -> "Bloom":
        head = cls.head(key)
        if raw[:len(head)] != head:
            raise ValueError("bloom")
        m, k, count = struct.unpack_from("<IIQ", raw, len(head))
        at = len(head) + 16
        if m != M_BITS or k != K or len(raw) != at + m // 8:
            raise ValueError("bloom")
        return cls(key, bytearray(raw[at:]), count)


def _strength(name: str) -> int:
    """2 si ese nombre dice que lo que lleva es un secreto, 1 si solo lo sugiere, 0 si no."""
    from arx import redact
    return redact._strength(redact._name_parts(name))


def _secretish(name: str) -> bool:
    return _strength(name) >= 1


def _clean(value: str) -> str | None:
    v = value.strip().strip(",").strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
        v = v[1:-1]
    v = v.split(" #", 1)[0].strip()
    if len(v) < MIN_LEN or _PLACEHOLDER.search(v) or v.startswith(("/", "http://", "https://")):
        return None
    return v


def values_in(kind: str, text: str) -> list[tuple[str, int]]:
    """Los valores secretos de un fichero de ese tipo (por el nombre de su clave, o por su sitio), cada uno con lo
    seguro que es que lo sea (`_strength`; por su sitio, 2)."""
    out: list[tuple[str, int]] = []
    if kind == "pgpass":
        for line in text.split("\n"):
            parts = line.split(":")
            if len(parts) >= 5 and not line.lstrip().startswith("#"):
                v = _clean(":".join(parts[4:]))
                if v:
                    out.append((v, 2))
        return out
    if kind == "docker":
        try:
            auths = (json.loads(text) or {}).get("auths") or {}
        except ValueError:
            return out
        for a in auths.values():
            try:
                user_pw = base64.b64decode(str((a or {}).get("auth") or "")).decode("utf-8", "replace")
            except ValueError:
                continue
            v = _clean(user_pw.partition(":")[2])
            if v:
                out.append((v, 2))
        return out
    if kind == "php":
        for name, value in _PHP.findall(text):
            if (sure := _strength(name)) and (v := _clean(value)):
                out.append((v, sure))
        return out
    if kind == "unit":
        for m in _UNIT_ENV.finditer(text):
            for item in re.findall(r"""("[^"]*"|\S+)""", m.group(1)):
                name, _, value = item.strip('"').partition("=")
                if (sure := _strength(name)) and (v := _clean(value)):
                    out.append((v, sure))
        return out
    if kind == "chap":   # cliente servidor secreto [direcciones]
        for line in text.split("\n"):
            parts = re.findall(r"""("[^"]*"|\S+)""", line)
            if len(parts) >= 3 and not parts[0].startswith("#") and (v := _clean(parts[2])):
                out.append((v, 2))
        return out
    for line in text.split("\n"):
        if line.lstrip().startswith(("#", ";", "[")):
            continue
        m = _ASSIGN.match(line)
        if m and (sure := _strength(m.group(1))) and (v := _clean(m.group(2))):
            out.append((v, sure))
    return out


# lo que un aviso tiene que poder decir aunque alguien lo use de contraseña
_EVIDENCE = re.compile(r"""^(?:\d{1,3}(?:\.\d{1,3}){3}(?::\d+|/\d+)?|[0-9a-f]*:[0-9a-f:]+(?:%\w+)?(?:/\d+)?|[a-z][a-z0-9+.-]*://.*"""
                       r"""|[\w-]+(?:\.[\w-]+)*\.[A-Za-z]{2,}|\d+)$""", re.I)
_HEX = re.compile(r"^(?:0x)?[0-9A-Fa-f]+$")
_COMMON = frozenset("""administrator anonymous authenticated caching_sha2_password cleartext database debian-sys-maint
    default_password development disabled elasticsearch encrypted environment grafana homeassistant interactive localhost
    localdomain mariadb mongodb mysql_native_password nextcloud optional password passwords postgres postgresql production
    rabbitmq required scram-sha-256 sha512_crypt sha256_password staging superuser unix_socket username wordpress
    access account admin administrador administradora administracion alloweduser aplicacion application apache authentication
    authorization backup basedatos cache celery changeme client cliente clientes community compose config configuracion
    configuration connection container contrasena contraseña cookie cookies cpanel credentials customer customers default
    defecto demo deploy desarrollo directory django docker drupal email empresa enabled entorno example ejemplo external
    fastapi filesystem flask frontend backend gateway gitlab github guest hostname identity informix integration internal
    internet interno invitado jenkins joomla kafka kerberos keycloak kibana kubernetes laravel library localuser logging
    magento manager master memcache memcached memory metrics minio monitor monitoring mosquitto mysql network nginx nodejs
    nothing notification oauth opensearch openssl operator oracle owner persistent plaintext platform portal prestashop
    primary private privado produccion project prometheus proyecto public publico pruebas prueba readonly readwrite redis
    register registry replica replication replicator root sample samesite sandbox secondary secret secreto secure security
    seguridad server service services servicio servicios servidor session sessions sesion shared sistema sqlite sqlserver
    storage strict symfony system systemd temporal temporary test tester testing tienda token tokens tomcat traefik
    unknown update user users usuario usuarios vault virtual visitor webmaster webserver website windows worker workers
    zabbix""".split())
_CLASSES = (re.compile("[a-z]"), re.compile("[A-Z]"), re.compile("[0-9]"), re.compile("[^A-Za-z0-9]"))


def _accounts() -> set[str]:
    from arx.modules import users
    try:
        return {a["name"].lower() for a in users.read_passwd()}
    except Exception:  # noqa: BLE001 - sin la lista de cuentas valen las demás reglas
        return set()


def _names() -> set[str]:
    """Cómo se llama lo que hay en el servidor: cuentas, procesos, unidades y paquetes. Un aviso los tiene que decir."""
    from arx.modules import pkgdb, proctable
    out = _accounts()
    for pid in proctable.pids():
        try:
            with open(f"/proc/{pid}/comm", encoding="utf-8", errors="replace", newline="\n") as f:
                out.add(f.read(64).strip().lower())
        except OSError:
            continue
    for d in UNIT_DIRS:
        try:
            units = os.listdir(d)
        except OSError:
            continue
        for u in units:
            stem = u.rpartition(".")[0] or u
            out.update((u.lower(), stem.lower(), stem.partition("@")[0].lower()))
    try:
        for p in pkgdb.installed_versions():
            out.update((p.lower(), p.partition(":")[0].lower()))
    except Exception:  # noqa: BLE001 - el gestor no contesta: valen los demás nombres
        pass
    out.discard("")
    return out


def _common(low: str) -> bool:
    """¿Son solo palabras corrientes? También con un número detrás, repetidas o unidas (`production1`, `testtest`)."""
    words = [w for w in re.split(r"[\W\d_]+", low) if w]
    return bool(words) and all(w in _COMMON or len(w) % 2 == 0 and w[:len(w) // 2] * 2 == w and w[:len(w) // 2] in _COMMON
                               for w in words) and len(re.findall(r"\d", low)) <= 4


def _mixed(value: str) -> bool:
    """¿Tiene la mezcla de una contraseña?"""
    classes = sum(1 for c in _CLASSES if c.search(value))
    return classes >= 3 or classes == 2 and len(value) >= 12 and bool(re.search("[0-9]", value))


def _keep(value: str, text: str, path: str, owned_by_root: bool, names: set[str], strength: int = 2) -> bool:
    """Si ese valor entra en el filtro: taparlo no puede quitar de un aviso una dirección, un nombre ni una palabra.
    `strength`: lo seguro que deja el nombre de su clave que es un secreto (`_strength`)."""
    low = value.lower()
    if _EVIDENCE.match(value) or "/" in value and value.startswith(("/", "./", "~/")) or _common(low):
        return False
    if low in names and not _mixed(value):
        return False
    if low in (p.lower() for p in path.split("/")):
        return False
    for line in text.split("\n"):   # `user=tienda` y `password=tienda`: es el nombre de algo
        m = _ASSIGN.match(line) if value in line else None
        if m and not _secretish(m.group(1)) and _clean(m.group(2)) == value:
            return False
    if not owned_by_root and _HEX.match(value):
        return False                # una huella, un identificador: de root se cree; de una cuenta, no
    return owned_by_root and strength >= 2 or _mixed(value)


def _homes() -> list[str]:
    """La de root y las de las cuentas; con `.cut` si no están todas."""
    from arx.modules import fsworker
    found = fsworker.glob_all("/home/*")
    out = fsworker.Hits(["/root", *(found or ())])
    out.cut = fsworker.was_cut(found)
    return out


def _patterns(patterns, homes: list[str]) -> list[str]:
    """Los patrones sin `~` ni `**`: uno por casa y uno por profundidad."""
    out = []
    for pat in patterns:
        for p in [glob.escape(h) + pat[1:] for h in homes] if pat.startswith("~") else [pat]:
            head, deep, tail = p.partition("/**/")
            out += [head + "/*" * n + "/" + tail for n in range(MAX_DEPTH + 1)] if deep else [p]
    return out


def _files(patterns, root: str, stop: float) -> tuple[list[str], bool]:
    """(los ficheros que casan, si se miró todo)."""
    from arx.modules import fsworker
    found: dict[str, None] = {}
    homes = _homes() if any(p.startswith("~") for p in patterns) else []
    whole = not getattr(homes, "cut", False)
    for p in _patterns(patterns, homes):
        hits = fsworker.glob_all(root + p, MAX_FILES + 1, until=stop)
        whole = whole and not fsworker.was_cut(hits)
        found.update(dict.fromkeys(hits or ()))
        if len(found) > MAX_FILES:
            return list(found)[:MAX_FILES], False
    return list(found), whole


def harvest(root: str = "") -> tuple[set[str], dict]:
    """Los valores secretos de los sitios conocidos (bajo `root`, para las pruebas), y cuántos de cada tipo; con
    «partial» si no dio tiempo a todo."""
    from arx.modules import fsworker
    stop = time.monotonic() + PASS_S
    names = _names()
    mine: list[str] = []
    others: list[str] = []
    per_owner: dict[int, int] = {}
    stats: dict = {}
    for kind, pats in SOURCES.items():
        files, whole = _files(pats, root, stop)
        for f in files:
            got = fsworker.read(f, MAX_FILE_BYTES, follow=False) if time.monotonic() < stop else None
            if got is None:
                whole = whole and time.monotonic() < stop    # uno que no se deja leer (un enlace, ya no está) no cuenta
                continue
            st, data = got[0].get("st") or {}, got[1]
            if not stat.S_ISREG(st.get("mode") or 0):
                continue
            uid = st.get("uid")
            text = data.decode("utf-8", "replace")
            sure: dict[str, int] = {}
            for v, n in values_in(kind, text)[:PER_FILE]:
                sure[v] = max(n, sure.get(v, 0))
            vals = [v for v, n in sure.items() if _keep(v, text, f[len(root):], uid == 0, names, n)]
            if uid != 0:
                vals = vals[:max(0, PER_OWNER - per_owner.get(uid, 0))]
                per_owner[uid] = per_owner.get(uid, 0) + len(vals)
            if vals:
                stats[kind] = stats.get(kind, 0) + len(vals)
                (mine if uid == 0 else others).extend(vals)
        if not whole:
            stats["partial"] = True
    return set(list(dict.fromkeys(mine + others))[:MAX_VALUES]), stats


def build(root: str = "", key: bytes | None = None, before: Bloom | None = None) -> tuple[Bloom, dict]:
    """(el filtro de una pasada, sus cuentas). Si quedó a medias, encima de lo que ya sabía el de antes (`before`),
    mientras quepa: lleno, se empieza otra vez con lo de esta pasada."""
    key = key or _key(create=True)
    vals, stats = harvest(root)
    bloom = Bloom(key)
    if before is not None and before.key == key and stats.get("partial"):
        fresh = [v for v in vals if v not in before]
        if before.count + len(fresh) <= MAX_VALUES:
            bloom, vals = Bloom(key, bytearray(before.bits), before.count), fresh
    for v in sorted(vals):
        bloom.add(v)
    return bloom, stats


def update(root: str = "") -> dict:
    """El filtro de ahora. {«count», tipos…}. Si la pasada quedó a medias, lo que ya sabía el de antes se queda."""
    bloom, stats = build(root, before=load())
    config.write_file(_path(), bloom.dumps(), 0o600)
    return {"count": bloom.count, **stats}


_run_lock = threading.Lock()
_tried = [0.0]    # cuándo empezó la última pasada de este proceso (reloj monótono)


def due(now: float | None = None) -> bool:
    """Si toca otra pasada: no hay filtro, o es de hace EVERY_S; tras una que falló, no antes de RETRY_S."""
    mono = time.monotonic()
    if _tried[0] and mono - _tried[0] < RETRY_S:
        return False
    try:
        age = (time.time() if now is None else now) - os.stat(_path()).st_mtime
        key = _key()
        with open(_path(), "rb") as f:
            if key is None or f.read(len(MAGIC) + MARK) != Bloom.head(key):
                return True         # sin su llave, o hecho con otra, el filtro no sirve
    except OSError:
        return True
    return not 0 <= age < EVERY_S


def update_safely() -> bool:
    if not _run_lock.acquire(blocking=False):
        return False
    try:
        _tried[0] = time.monotonic()
        update()
    except Exception:  # noqa: BLE001 - sin filtro nuevo sigue el de antes; un fallo aquí no tumba al guardián
        return False
    finally:
        _run_lock.release()
    return True


_loaded = memo.Memo(ttl=86400.0, size=2)   # el filtro de ahora, por la firma de su fichero


def _read_bloom(path: str):
    """El filtro del fichero, o UNKNOWN si no se pudo leer (se vuelve a intentar). Uno que no es de esta llave, None."""
    key = _key()
    if key is None:
        return memo.UNKNOWN
    with open(path, "rb") as f:
        raw = f.read()
    try:
        return Bloom.loads(key, raw)
    except (ValueError, struct.error):
        return None


def load() -> Bloom | None:
    """El filtro guardado (releído solo si cambió), o None si no hay."""
    path = _path()
    try:
        st = os.stat(path)
    except OSError:
        return None
    return _loaded.get((path, st.st_mtime_ns, st.st_size, st.st_ino), lambda: _read_bloom(path))


_RUN = re.compile(r"\S{%d,400}" % MIN_LEN)
_INNER = re.compile(r"""['"`=:,;<>()\[\]{}|&]""")
_EDGE = "'\"`,;.!?()[]{}<>"


def scrub(text: str, bloom: Bloom | None = None) -> str:
    """Cada palabra del texto que es un secreto que guarda el servidor, oculta (redact.redacted())."""
    if not text:
        return text
    bloom = bloom if bloom is not None else load()
    if bloom is None or not bloom.count:
        return text
    from arx import redact
    seen: dict[str, bool] = {}

    def known(c: str) -> bool:
        if c not in seen:
            seen[c] = len(c) >= MIN_LEN and c in bloom
        return seen[c]

    def first(w: str, cands) -> str:
        return next((w.replace(c, redact.redacted()) for c in cands if known(c)), w)

    def word(m: re.Match) -> str:
        # la palabra entera y sus trozos entre «@» (usuario:clave@host en una URL). El tramo de una ruta no se mira
        # suelto: es el nombre de un fichero
        w = m.group(0)
        return first(w, (w, w.rstrip(".!?"), w.strip("*_"), *w.split("@")))

    def run(m: re.Match) -> str:
        # una contraseña con separadores dentro (`a:b=c`): la tira entera, sin sus bordes y tras su `nombre=`
        w = m.group(0)
        core = w.strip(_EDGE)
        if _INNER.search(core):
            tails = [core[x.end():].strip(_EDGE) for x in list(re.finditer("[=:]", core))[:4]]
            w = first(w, (core, w.strip("'\"`"), *tails, *(t.rsplit("@", 1)[0] for t in tails if "@" in t)))
        return _WORD.sub(word, w)
    return _RUN.sub(run, text)
