"""Arx · secretbloom: la redacción por pertenencia (0.1.3, prototipo de imposibles/09, I1).

Qué hace: una contraseña que aparece en un texto sin nombre, sin herramienta y sin entrada estándar delante (un
`echo`, un mensaje de error, una línea de un registro) no tiene forma de secreto; redact.scrub no la reconoce. Pero si es
una de las que el propio servidor guarda (un .env, wp-config.php, my.cnf, .pgpass, las credenciales de la nube o de
Docker, un docker-compose, el Environment= de una unidad), Arx la conoce: al aprender, recorre esos sitios, toma los
valores cuyo nombre dice que son secretos y guarda de cada uno solo su HMAC (con una llave local) en un filtro de Bloom.
Antes de que un texto vaya al modelo o a un registro, cada palabra que casa con el filtro se oculta.

  · Del secreto no se guarda nada: el filtro son bits (HMAC-SHA256 con una llave de secrets.json, K índices por valor);
    sin la llave no se puede ni probar un candidato contra él.
  · Falsos positivos: con M_BITS y K, con diez mil secretos, uno de cada doscientos millones de palabras al azar; y una
    palabra común no entra (MIN_LEN, y nada que sea una variable o un marcador).
  · Coste: casar es O(1) por palabra (K bits); aprender, una pasada acotada por sitio (MAX_FILES, MAX_FILE_BYTES).
"""
from __future__ import annotations

import base64
import glob
import hashlib
import hmac
import json
import os
import re
import secrets
import struct

from arx import config

FILTER = "secret-bloom.bin"
MAGIC = b"ARXB"
M_BITS = 1 << 21                 # 256 KiB de bits
K = 7
MIN_LEN = 8                      # una palabra común no es un secreto que guardar
MAX_FILES = 2000
MAX_FILE_BYTES = 256 * 1024
MAX_DEPTH = 4
# los sitios donde un servidor guarda contraseñas y llaves en claro (globs; ~ son las casas de las cuentas y la de root)
SOURCES = {
    "ini": ("/etc/mysql/debian.cnf", "/etc/mysql/*.cnf", "/etc/mysql/*/*.cnf", "~/.my.cnf", "~/.aws/credentials",
            "~/.s3cfg", "/etc/ppp/chap-secrets"),
    "pgpass": ("~/.pgpass",),
    "docker": ("~/.docker/config.json",),
    "env": ("/srv/**/.env", "/var/www/**/.env", "/opt/**/.env", "~/**/.env", "/etc/default/*", "/etc/environment"),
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


def _key() -> bytes:
    """La llave del HMAC: en secrets.json (como las demás llaves locales); se crea la primera vez."""
    sec = config.load_secrets()
    k = sec.get("bloom_key")
    if not isinstance(k, str) or len(k) != 64:
        k = secrets.token_hex(32)
        sec["bloom_key"] = k
        config.save_secrets(sec)
    return bytes.fromhex(k)


class Bloom:
    def __init__(self, key: bytes, bits: bytearray | None = None, count: int = 0):
        self.key, self.bits, self.count = key, bits if bits is not None else bytearray(M_BITS // 8), count

    def _idx(self, value: str) -> list[int]:
        d = hmac.new(self.key, value.encode("utf-8", "surrogatepass"), hashlib.sha256).digest()
        return [struct.unpack_from("<I", d, 4 * i)[0] % M_BITS for i in range(K)]

    def add(self, value: str) -> None:
        for i in self._idx(value):
            self.bits[i >> 3] |= 1 << (i & 7)
        self.count += 1

    def __contains__(self, value: str) -> bool:
        return all(self.bits[i >> 3] >> (i & 7) & 1 for i in self._idx(value))

    def dumps(self) -> bytes:
        return MAGIC + struct.pack("<IIQ", M_BITS, K, self.count) + bytes(self.bits)

    @classmethod
    def loads(cls, key: bytes, raw: bytes) -> "Bloom":
        if raw[:4] != MAGIC:
            raise ValueError("bloom")
        m, k, count = struct.unpack_from("<IIQ", raw, 4)
        if m != M_BITS or k != K or len(raw) != 20 + m // 8:
            raise ValueError("bloom")
        return cls(key, bytearray(raw[20:]), count)


def _secretish(name: str) -> bool:
    from arx import redact
    return redact._strength(redact._name_parts(name)) >= 1


def _clean(value: str) -> str | None:
    v = value.strip().strip(",").strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
        v = v[1:-1]
    v = v.split(" #", 1)[0].strip()
    if len(v) < MIN_LEN or _PLACEHOLDER.search(v) or v.startswith(("/", "http://", "https://")):
        return None
    return v


def values_in(kind: str, text: str) -> list[str]:
    """Los valores secretos de un fichero de ese tipo (por el nombre de su clave, o por su sitio)."""
    out = []
    if kind == "pgpass":
        for line in text.splitlines():
            parts = line.split(":")
            if len(parts) >= 5 and not line.lstrip().startswith("#"):
                v = _clean(":".join(parts[4:]))
                if v:
                    out.append(v)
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
                out.append(v)
        return out
    if kind == "php":
        for name, value in _PHP.findall(text):
            if _secretish(name) and (v := _clean(value)):
                out.append(v)
        return out
    if kind == "unit":
        for m in _UNIT_ENV.finditer(text):
            for item in re.findall(r"""("[^"]*"|\S+)""", m.group(1)):
                name, _, value = item.strip('"').partition("=")
                if _secretish(name) and (v := _clean(value)):
                    out.append(v)
        return out
    if kind == "chap":
        return out
    for line in text.splitlines():
        if line.lstrip().startswith(("#", ";", "[")):
            continue
        m = _ASSIGN.match(line)
        if m and _secretish(m.group(1)) and (v := _clean(m.group(2))):
            out.append(v)
    return out


def _homes() -> list[str]:
    out = ["/root"]
    try:
        out += [os.path.join("/home", d) for d in sorted(os.listdir("/home"))]
    except OSError:
        pass
    return out


def _files(patterns, root: str = "") -> list[str]:
    seen, out = set(), []
    for pat in patterns:
        pats = [pat.replace("~", h, 1) for h in _homes()] if pat.startswith("~") else [pat]
        for p in pats:
            for f in glob.iglob(root + p, recursive=True):
                rel = f[len(root):] if root else f
                if rel.count("/") > MAX_DEPTH + 3 or f in seen or not os.path.isfile(f) or os.path.islink(f):
                    continue
                seen.add(f)
                out.append(f)
                if len(out) >= MAX_FILES:
                    return out
    return out


def harvest(root: str = "") -> tuple[set[str], dict]:
    """Los valores secretos de los sitios conocidos (bajo `root`, para las pruebas) y cuántos de cada tipo."""
    found: set[str] = set()
    stats: dict[str, int] = {}
    for kind, pats in SOURCES.items():
        for f in _files(pats, root):
            try:
                with open(f, "rb") as fh:
                    text = fh.read(MAX_FILE_BYTES).decode("utf-8", "replace")
            except OSError:
                continue
            vals = values_in("pgpass" if f.endswith(".pgpass") else kind, text)
            if vals:
                stats[kind] = stats.get(kind, 0) + len(vals)
                found.update(vals)
    return found, stats


def build(root: str = "", key: bytes | None = None) -> tuple[Bloom, dict]:
    key = key or _key()
    bloom = Bloom(key)
    vals, stats = harvest(root)
    for v in sorted(vals):
        bloom.add(v)
    return bloom, stats


def save(bloom: Bloom, path: str | None = None) -> None:
    path = path or _path()
    tmp = f"{path}.{os.getpid()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, bloom.dumps())
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)


def update(root: str = "") -> dict:
    """Al aprender (o en el repaso diario): el filtro de ahora. {«count», tipos…}."""
    bloom, stats = build(root)
    save(bloom)
    _cache.update(sig=None)
    return {"count": bloom.count, **stats}


_cache: dict = {"sig": None, "bloom": None}


def load() -> Bloom | None:
    """El filtro guardado (releído solo si cambió), o None si no hay."""
    path = _path()
    try:
        st = os.stat(path)
    except OSError:
        return None
    sig = (st.st_mtime_ns, st.st_size, st.st_ino)
    if _cache["sig"] == sig:
        return _cache["bloom"]
    try:
        with open(path, "rb") as f:
            bloom = Bloom.loads(_key(), f.read())
    except (OSError, ValueError):
        return None
    _cache.update(sig=sig, bloom=bloom)
    return bloom


def scrub(text: str, bloom: Bloom | None = None) -> str:
    """Cada palabra del texto que es un secreto que guarda el servidor, oculta (redact.redacted())."""
    if not text:
        return text
    bloom = bloom if bloom is not None else load()
    if bloom is None or not bloom.count:
        return text
    from arx import redact

    def one(m: re.Match) -> str:
        w = m.group(0)
        # la palabra entera y sus trozos entre «@» y «/» (usuario:clave@host en una URL; una llave base64 puede llevar
        # «/», por eso la palabra entera va primero)
        for cand in (w, w.rstrip(".!?"), w.strip("*_"), *re.split(r"[@/]", w)):
            if len(cand) >= MIN_LEN and cand in bloom:
                return w.replace(cand, redact.redacted())
        return w
    return _WORD.sub(one, text)
