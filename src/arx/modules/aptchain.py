"""Arx · aptchain: lo que firmó la distribución, de InRelease al fichero instalado (0.1.2 · lim-confianza, L3-1).

Hasta 0.1.1.1 la integridad de un paquete Debian se juzgaba con su `.md5sums` (y los Conffiles de
`/var/lib/dpkg/status`): ficheros que escribe root. Un root que cambia `/usr/sbin/sshd` y reescribe su línea en el
`.md5sums` (T1554) quedaba «intacto»; peor, un `.deb` fabricado con el nombre y la VERSIÓN del de Debian contaba como
de un repositorio firmado, porque solo se miraba que esa versión existiera en algún índice.

La cadena que de verdad firmó la distribución (apt-secure(8)):

    InRelease (firmado; la llave, en un llavero que Arx FIJÓ, no el que haya hoy en disco)
      └─ SHA256 del índice Packages de cada componente y arquitectura
           └─ SHA256 del .deb de cada (paquete, versión, arquitectura)
                └─ control.tar: md5sums (lo que dpkg copia tal cual a /var/lib/dpkg/info/P.md5sums: comprobado
                   byte a byte en Debian 12) o, si el paquete no lo trae, los ficheros de data.tar

Este módulo recorre esa cadena en Python puro (arx.openpgp), sin gpgv, sqv ni apt-get (son de root y podrían mentir),
y dice para un paquete instalado: «signed» (su manifiesto instalado es el del .deb que firmó la distribución),
«mismatch» (la distribución firmó OTRO contenido para esa versión: fabricado o editado), «local» (ningún índice
firmado sirve esa versión) o None (no se puede probar ahora: falta el .deb o el índice; nunca es «firmado»).

De dónde sale el .deb, sin confiar en ninguno de esos sitios (su sha256 manda): la caché de apt, el `pkgdebs` de Arx
(el gancho de dpkg enlaza ahí los .deb que dpkg va a instalar: `apt` los borra al terminar, Keep-Downloaded-Packages
0) o el propio espejo, con un presupuesto de bytes.
"""
from __future__ import annotations

import glob
import gzip
import contextlib
import hashlib
import io
import lzma
import os
import re
import stat
import tarfile
import threading
import urllib.parse
import urllib.request
import zlib

from arx import config, openpgp
from arx.modules import statsig, treeops
from arx.textio import textlines

LISTS = "/var/lib/apt/lists"
CACHE = "/var/cache/apt/archives"
SOURCES = ("/etc/apt/sources.list",)
SOURCES_DIR = "/etc/apt/sources.list.d"
TRUSTED = ("/etc/apt/trusted.gpg",)
TRUSTED_DIR = "/etc/apt/trusted.gpg.d"
DPKG_INFO = "/var/lib/dpkg/info"
MAX_INDEX = 512 * 1024 * 1024
MAX_DEB = 1024 * 1024 * 1024        # se lee por trozos: solo acota el tiempo
MAX_CONTROL = 16 * 1024 * 1024
MAX_DATA_UNPACKED = 1024 * 1024 * 1024   # lo que se descomprime de un data.tar para hashear (sin md5sums o conffiles)
ZSTD_WINDOW_LOG = 25    # revisión de L3 (R4): ventana zstd de 32 MiB como mucho (dpkg-deb usa 8 MiB); una «bomba» de
                        # 18 KB con ventana de 256 MiB se llevaba 1,1 GB de memoria
DOWNLOAD_TIMEOUT_S = 60
# Un .deb que el espejo no da a Arx (un repositorio con credenciales, como ESM de Ubuntu Pro): lo baja apt, que es el
# dueño de sus fuentes y de sus credenciales (Arx no las lee), a un directorio temporal de _apt, sin instalar nada
APT_GET = "/usr/bin/apt-get"
APT_USER = "_apt"
APT_TMP = "/var/tmp"                # donde _apt llega (el estado de Arx es solo de root): un directorio propio y suyo
APT_DL_LIMIT_KBPS = 2048            # ritmo: Acquire::http(s)::Dl-Limit
APT_DL_TIMEOUT_S = 600
APT_ERROR_MAX = 160                 # lo que se guarda de por qué no se pudo (pasado por redact)
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_lock = threading.Lock()
_release_cache: dict = {}
_index_cache: dict = {}


def _sig(path: str) -> tuple | None:
    try:
        st = os.stat(path)
    except OSError:
        return None
    return (st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def _sha256_file(path: str, limit: int) -> tuple[str, int] | None:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0))
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > limit:
            return None
        h, n = hashlib.sha256(), 0
        while chunk := os.read(fd, 1 << 20):
            h.update(chunk)
            n += len(chunk)
        return h.hexdigest(), n
    finally:
        os.close(fd)


# ── nombres de apt ──────────────────────────────────────────────────────────
_QUOTE = set('\\|{}[]<>"^~_=!@#$%^&*')


def uri_to_filename(uri: str) -> str:
    """Lo que hace apt (apt-pkg/contrib/strutl.cc, URItoFileName): sin esquema, usuario ni clave; se citan los
    caracteres raros (también «_» y «~») como %xx y las barras pasan a «_»."""
    p = urllib.parse.urlsplit(uri)
    host = p.hostname or ""
    if p.port:
        host += f":{p.port}"
    rest = host + p.path
    out = []
    for ch in rest:
        if ch in _QUOTE or ord(ch) <= 0x20 or ord(ch) >= 0x7F:
            out.append("%%%02x" % ord(ch))
        else:
            out.append(ch)
    return "".join(out).replace("/", "_")


def _unquote_rel(name: str) -> str:
    return "/".join(urllib.parse.unquote(part) for part in name.split("_"))


# ── fuentes y llaveros ──────────────────────────────────────────────────────
def _read_text(path: str, limit: int = 1 << 20) -> str:
    with open(path, encoding="utf-8", errors="replace", newline="\n") as fh:
        return fh.read(limit)


def sources() -> list[dict]:
    """Las fuentes «deb» habilitadas: [{uris, suites, components, signed_by, trusted}]. One-line y deb822."""
    out = []
    files = list(SOURCES) + sorted(glob.glob(f"{SOURCES_DIR}/*.list"))
    for f in files:
        try:
            text = _read_text(f)
        except OSError:
            continue
        for line in textlines(text):
            line = line.split("#", 1)[0].strip()
            m = re.match(r"^deb\s+(?:\[([^\]]*)\]\s+)?(\S+)\s+(\S+)\s*(.*)$", line)
            if not m:
                continue
            opts = dict(re.findall(r"([\w-]+)=(\S+)", m.group(1) or ""))
            out.append({"uris": [m.group(2)], "suites": [m.group(3)], "components": m.group(4).split(),
                        "signed_by": opts.get("signed-by", "").split(","), "trusted": opts.get("trusted") == "yes",
                        "file": f})
    for f in sorted(glob.glob(f"{SOURCES_DIR}/*.sources")):
        try:
            text = _read_text(f)
        except OSError:
            continue
        for stanza in re.split(r"\n\s*\n", text):
            fields: dict[str, str] = {}
            key = None
            for raw in textlines(stanza):
                if raw.startswith("#"):
                    continue
                if raw[:1] in (" ", "\t") and key:
                    fields[key] += "\n" + raw.strip()
                    continue
                k, sep, v = raw.partition(":")
                if sep:
                    key = k.strip().lower()
                    fields[key] = v.strip()
            types = fields.get("types", "").split()
            if "deb" not in types or fields.get("enabled", "yes").lower() == "no":
                continue
            sb = fields.get("signed-by", "")
            out.append({"uris": fields.get("uris", "").split(), "suites": fields.get("suites", "").split(),
                        "components": fields.get("components", "").split(),
                        "signed_by": [] if "BEGIN PGP" in sb else sb.split(),
                        "inline_key": sb if "BEGIN PGP" in sb else "",
                        "trusted": fields.get("trusted", "").lower() == "yes", "file": f})
    return out


def keyring_files() -> list[str]:
    """Los llaveros en los que apt confía para algo: los globales (trusted.gpg, trusted.gpg.d) y los Signed-By."""
    out = [f for f in TRUSTED if os.path.isfile(f)]
    out += sorted(glob.glob(f"{TRUSTED_DIR}/*.gpg") + glob.glob(f"{TRUSTED_DIR}/*.asc"))
    for s in sources():
        out += [p for p in s.get("signed_by") or [] if p.startswith("/") and os.path.isfile(p)]
    seen, uniq = set(), []
    for f in out:
        if f not in seen:
            seen.add(f)
            uniq.append(f)
    return uniq


_keyring_cache: dict = {}
KEYRING_CACHE_MAX = 64


def keyring_fprs(path: str) -> list[str]:
    """Las huellas de un llavero sin criptografía (revisión M4)."""
    try:
        with open(path, "rb") as fh:
            if os.fstat(fh.fileno()).st_size > openpgp.MAX_KEYRING:
                return []
            return openpgp.keyring_fprs(fh.read(openpgp.MAX_KEYRING + 1))
    except (OSError, openpgp.Error, ValueError, IndexError):
        return []


def keyring_certs(path: str, want: set | None = None) -> list[openpgp.Cert]:
    """Las llaves de un llavero, con caché por la firma del fichero (statsig.settling) (revisión M4: leerlo en cada pasada era
    criptografía de más; uno inflado, media hora de CPU). `want`: solo esas huellas."""
    try:
        with open(path, "rb") as fh:
            st = os.fstat(fh.fileno())
            key = (path, statsig.settling(st), tuple(sorted(want)) if want is not None else None)
            hit = _keyring_cache.get(key)
            if hit is not None:
                return list(hit)
            if st.st_size > openpgp.MAX_KEYRING:
                return []
            data = fh.read(openpgp.MAX_KEYRING + 1)
        certs = openpgp.read_keyring(data, want=want)
    except (OSError, openpgp.Error, ValueError, IndexError):
        return []
    if len(_keyring_cache) >= KEYRING_CACHE_MAX:
        _keyring_cache.clear()
    _keyring_cache[key] = tuple(certs)
    return certs


def mirror_uris(uri: str) -> list[str]:
    """`mirror+file:///etc/apt/mirrors/debian.list` → las URL de esa lista (apt-transport-mirror)."""
    if not uri.startswith("mirror+file:") and not uri.startswith("mirror:"):
        return [uri]
    path = urllib.parse.urlsplit(uri.split("+", 1)[-1]).path
    try:
        lines = textlines(_read_text(path, 1 << 24))
    except OSError:
        return []
    return [ln.split()[0] for ln in lines if ln.strip() and not ln.startswith("#") and "://" in ln.split()[0]]


# ── Release / InRelease ─────────────────────────────────────────────────────
class Release:
    def __init__(self, path: str, prefix: str, fields: dict, sha256: dict, signer: openpgp.Verified):
        self.path, self.prefix, self.fields, self.sha256, self.signer = path, prefix, fields, sha256, signer


def parse_release(text: str) -> tuple[dict, dict]:
    fields: dict[str, str] = {}
    sums: dict[str, tuple[str, int]] = {}
    section = None
    for line in textlines(text):
        if line[:1] in (" ", "\t"):
            if section == "sha256":
                parts = line.split()
                if len(parts) == 3 and _HEX64.match(parts[0]) and parts[1].isdigit():
                    sums[parts[2]] = (parts[0], int(parts[1]))
            continue
        k, sep, v = line.partition(":")
        if not sep:
            section = None
            continue
        section = k.strip().lower()
        fields[section] = v.strip()
    return fields, sums


def release_files() -> list[str]:
    return sorted(glob.glob(f"{LISTS}/*_InRelease") + glob.glob(f"{LISTS}/*_Release"))


def load_release(path: str, certs: list[openpgp.Cert]) -> Release | None:
    """El InRelease (o Release + Release.gpg) verificado con `certs`; None si no lo firmó ninguno. En caché por la
    firma del fichero y el conjunto de llaves."""
    # revisión M1: la llave tiene que estar viva a la hora de confianza (como gpgv para apt), no solo a la fecha que dice
    # la firma; revisión B4: Signed-By de la fuente restringe con qué llaves vale ese índice
    alive = _trusted_now()
    allowed = signed_by_fprs(os.path.basename(path).rsplit("_", 1)[0] + "_")
    use = [c for c in certs if allowed is None or c.fpr in allowed or any(sk.key.fpr in allowed for sk in c.subkeys)]
    key = (path, _sig(path), _sig(path + ".gpg") if path.endswith("_Release") else None,
           tuple(sorted(c.fpr for c in use)), int(alive // 3600))
    with _lock:
        hit = _release_cache.get(path)
        if hit and hit[0] == key:
            return hit[1]
    rel = None
    try:
        with open(path, "rb") as fh:
            raw = fh.read(openpgp.MAX_INPUT + 1)
        if path.endswith("_InRelease"):
            got = openpgp.verify_cleartext(raw, use, alive_at=alive)
            text, who = got if got else (None, None)
        else:
            with open(path + ".gpg", "rb") as fh:
                sig = fh.read(1 << 20)
            who = openpgp.verify_detached(sig, raw, use, alive_at=alive)
            text = raw.decode("utf-8", "replace") if who else None
        if text is not None and who is not None:
            fields, sums = parse_release(text)
            try:   # L3-4: la hora firmada de la distribución sube la hora de confianza (trusttime)
                from arx.modules import trusttime
                trusttime.observe(who.created, f"InRelease {os.path.basename(path)}")
            except Exception:  # noqa: BLE001
                pass
            prefix = os.path.basename(path).rsplit("_", 1)[0] + "_"
            rel = Release(path, prefix, fields, sums, who)
    except OSError:
        return None                  # no se pudo leer: nada que recordar, se vuelve a leer la vez siguiente
    with _lock:
        _release_cache[path] = (key, rel)
    return rel


def _trusted_now() -> float:
    try:
        from arx.modules import trusttime
        return trusttime.now()
    except Exception:  # noqa: BLE001
        import time
        return time.time()


def signed_by_fprs(prefix: str) -> set | None:
    """Las huellas con que puede firmar el índice de ese prefijo de lists si su fuente dice Signed-By (llaveros o
    huellas), o None si no lo dice (vale cualquiera de las fijadas, como en apt)."""
    out: set = set()
    restricted = False
    for s in sources():
        for uri in s.get("uris") or []:
            for suite in s.get("suites") or []:
                if uri_to_filename(uri.rstrip("/") + "/dists/" + suite + "/") != prefix:
                    continue
                if s.get("inline_key"):
                    restricted = True
                    try:
                        out.update(openpgp.keyring_fprs(s["inline_key"]))
                    except openpgp.Error:
                        pass
                for item in s.get("signed_by") or []:
                    item = item.strip()
                    if not item:
                        continue
                    restricted = True
                    if item.startswith("/"):
                        out.update(keyring_fprs(item))
                    else:
                        out.add(item.rstrip("!").upper())
    if not restricted:
        return None
    # una huella de subclave en Signed-By también vale: se compara con la primaria que la lleva al verificar
    return out


def index_files(rel: Release) -> list[tuple[str, str]]:
    """[(ruta del fichero de lists, ruta relativa en el Release)] de los índices Packages de ese Release cuyo sha256
    coincide con el firmado. Un índice que apt guardó comprimido con lz4 (Acquire::GzipIndexes en contenedores) no
    se puede comprobar aquí: no sale."""
    out = []
    base = os.path.dirname(rel.path)
    for f in sorted(glob.glob(os.path.join(base, glob.escape(rel.prefix) + "*Packages*"))):
        relpath = _unquote_rel(os.path.basename(f)[len(rel.prefix):])
        if not re.search(r"(?:^|/)binary-[^/]+/Packages(?:\.(?:gz|xz))?$", relpath):
            continue
        want = rel.sha256.get(relpath)
        if not want:
            continue
        sig = _sig(f)
        with _lock:
            hit = _index_cache.get(f)
        if hit and hit[0] == (sig, want):
            if hit[1]:
                out.append((f, relpath))
            continue
        got = _sha256_file(f, MAX_INDEX)
        ok = bool(got) and got[0] == want[0] and got[1] == want[1]
        with _lock:
            _index_cache[f] = ((sig, want), ok)
        if ok:
            out.append((f, relpath))
    return out


INDEX_BLOCK = 1 << 20
_FIELDS = frozenset({"architecture", "version", "sha256", "size", "filename"})


def _open_index(path: str):
    return (gzip.open if path.endswith(".gz") else lzma.open if path.endswith(".xz") else open)(path, "rb")


def _index_entries(fh, names: set[bytes]):
    """(nombre, sus demás líneas) de cada paquete de `names`. Del resto solo se busca dónde empieza el siguiente: un índice
    de una distribución son 50 MB."""
    rest, more = b"\n", True
    while more:
        block = fh.read(INDEX_BLOCK)
        data, more = rest + block, bool(block)
        cut = data.rfind(b"\n\n") + 1 if more else len(data)       # por una línea vacía: ninguna entrada queda partida
        data, rest = data[:cut + 1], data[cut:]
        if not cut:
            continue
        for m in _PACKAGE.finditer(data):
            if (name := m[1].strip()) not in names:
                continue
            end = min((e for sep in (b"\n\n", b"\nPackage: ") if (e := data.find(sep, m.end())) >= 0), default=len(data))
            yield name.decode("utf-8", "replace"), data[m.end() + 1:end].decode("utf-8", "replace")


_PACKAGE = re.compile(rb"\nPackage: ([^\n]*)")


def deb_records(index_path: str, wanted: set[tuple[str, str, str]], known: set | None = None) -> dict:
    """{(paquete, arq, versión): {sha256, size, filename}} de un índice Packages, solo de lo que se busca. `known`: se le
    añaden los nombres buscados que el índice trae (en cualquier versión)."""
    out: dict = {}
    try:
        with _open_index(index_path) as fh:
            for name, text in _index_entries(fh, {str(w[0]).encode("utf-8", "replace") for w in wanted}):
                if known is not None:
                    known.add(name)
                cur = {}
                for line in text.split("\n"):
                    k, sep, v = line.partition(": ")
                    if sep and (kl := k.lower()) in _FIELDS:         # las que siguen a otra empiezan por un espacio
                        cur[kl] = v.strip()
                k = (name, cur.get("architecture"), cur.get("version"))
                if k in wanted and cur.get("filename") and _HEX64.match(cur.get("sha256") or ""):
                    out[k] = {"sha256": cur["sha256"], "size": int(cur.get("size") or 0), "filename": cur["filename"]}
    except (OSError, EOFError, lzma.LZMAError, zlib.error, ValueError):
        return {}
    return out


# Los formatos de firma de un índice que Arx no admite: v3 (RFC 4880 §5.2.2, solo por compatibilidad), un resumen
# débil (MD5, SHA-1, RIPEMD-160) o un algoritmo de llave que no comprueba (DSA, ElGamal)
_WEAK_HASHES = {1: "MD5", 2: "SHA-1", 3: "RIPEMD-160"}
_OTHER_ALGOS = {16: "ElGamal", 17: "DSA", 20: "ElGamal"}


def signature_format(sig_packets: bytes) -> str | None:
    """Si TODAS las firmas de `sig_packets` son de un formato que Arx no admite: cuál («v3», «hash:SHA-1»,
    «algo:DSA»…). None si alguna es de un formato que sí (lo que falle entonces es otra cosa) o si no hay firmas."""
    found = []
    try:
        for t, body in openpgp.packets(sig_packets):
            if t != 2 or not body:
                continue
            if body[0] == 3:
                found.append("v3")
            elif body[0] in (4, 6) and len(body) > 3:
                if body[3] in _WEAK_HASHES:
                    found.append("hash:" + _WEAK_HASHES[body[3]])
                elif body[2] in _OTHER_ALGOS:
                    found.append("algo:" + _OTHER_ALGOS[body[2]])
                else:
                    return None
            else:
                found.append(f"v{body[0]}")
    except openpgp.Error:
        return None
    return found[0] if found else None


def _release_signatures(path: str) -> bytes:
    """Las firmas de un InRelease (el bloque armado) o del Release.gpg de un Release."""
    try:
        if path.endswith("_InRelease"):
            with open(path, "rb") as fh:
                raw = fh.read(openpgp.MAX_INPUT + 1)
            m = re.search(rb"-----BEGIN PGP SIGNATURE-----.*?-----END PGP SIGNATURE-----", raw, re.S)
            return openpgp.dearmor(m.group(0).decode("ascii", "replace"), "SIGNATURE") if m else b""
        with open(path + ".gpg", "rb") as fh:
            sig = fh.read(1 << 20)
        return openpgp.dearmor(sig.decode("ascii", "replace"), "SIGNATURE") if sig[:5] == b"-----" else sig
    except (OSError, openpgp.Error, ValueError):
        return b""


def unverified_release(path: str) -> Release | None:
    """El Release de `path` SIN verificar su firma: solo para saber qué paquetes sirve un índice que no se pudo
    comprobar (nunca para dar nada por firmado)."""
    try:
        with open(path, "rb") as fh:
            raw = fh.read(openpgp.MAX_INPUT + 1)
        text = openpgp.split_cleartext(raw)[0] if path.endswith("_InRelease") else raw.decode("utf-8", "replace")
    except (OSError, openpgp.Error, ValueError):
        return None
    fields, sums = parse_release(text)
    return Release(path, os.path.basename(path).rsplit("_", 1)[0] + "_", fields, sums, None)


def repo_of(prefix: str) -> str:
    """El repositorio de un prefijo de lists, como lo escribe la fuente («URI suite»), o el prefijo."""
    for s in sources():
        for uri in s.get("uris") or []:
            for suite in s.get("suites") or []:
                cands = [uri.rstrip("/") + "/dists/" + suite + "/"]
                if suite.endswith("/"):   # un repositorio plano («deb URI /»: pkgs.k8s.io)
                    cands.append(uri.rstrip("/") + "/" + suite.strip("/") + ("/" if suite.strip("/") else ""))
                if prefix in {uri_to_filename(c) for c in cands}:
                    return f"{uri.rstrip('/')} {suite}"
    return prefix


def signed_records(certs: list[openpgp.Cert], wanted: set[tuple[str, str, str]], known: set | None = None,
                   unsupported: dict | None = None) -> dict:
    """{(paquete, arq, versión): [registro con «release» (el prefijo de lists) y «signer»]} de todos los índices
    firmados por `certs`. `known`: los nombres buscados que algún índice firmado trae, en cualquier versión (sin eso no
    se puede decir «ningún repositorio firmado sirve esta versión»: puede que su repositorio no se pueda comprobar).
    `unsupported`: {prefijo: {"why", "repo", "pkgs"}} de los índices firmados en un formato que Arx no admite, con lo
    de `wanted` que sirven (sin dar nada por firmado)."""
    out: dict = {}
    for rp in release_files():
        rel = load_release(rp, certs)
        if rel is None:
            why = signature_format(_release_signatures(rp)) if unsupported is not None else None
            if why:
                raw = unverified_release(rp)
                served = sorted({k for f, _r in (index_files(raw) if raw else [])
                                 for k in deb_records(f, wanted, None)})
                unsupported[raw.prefix if raw else rp] = {"why": why, "repo": repo_of(raw.prefix if raw else rp),
                                                          "pkgs": [list(k) for k in served]}
            continue
        for f, _relpath in index_files(rel):
            for k, r in deb_records(f, wanted, known).items():
                out.setdefault(k, []).append({**r, "release": rel.prefix, "signer": rel.signer.primary})
    return out


# ── el .deb ─────────────────────────────────────────────────────────────────
def ar_members(data: bytes) -> list[tuple[str, bytes]]:
    if data[:8] != b"!<arch>\n":
        raise ValueError("not an ar archive")
    out, i = [], 8
    while i + 60 <= len(data):
        h = data[i:i + 60]
        if h[58:60] != b"`\n":
            raise ValueError("bad ar header")
        name = h[:16].decode("ascii", "replace").strip().rstrip("/")
        size = int(h[48:58].decode("ascii").strip() or "0")
        i += 60
        if i + size > len(data):
            raise ValueError("truncated ar member")
        out.append((name, data[i:i + size]))
        i += size + (size & 1)
    return out


def _stdlib_zstd():
    """compression.zstd (Python 3.14) si está; si no, None (y se usa arx.zstd, en Python puro)."""
    try:
        from compression import zstd as czstd  # type: ignore[import-not-found]
        return czstd
    except ImportError:
        return None


def _decompress(name: str, blob: bytes, limit: int) -> bytes | None:
    """Un miembro comprimido del .deb, en proceso (revisión C3: nunca `dpkg-deb`, que reabría el fichero por su ruta
    y es un binario del sistema que se está juzgando), con tope de salida (un control.tar de 1 MiB que se infla a 1 GiB
    no llega a memoria). zstd con el de Python 3.14 o el propio (arx.zstd)."""
    try:
        if name.endswith(".tar"):
            return blob if len(blob) <= limit else None
        if name.endswith(".gz"):
            d = zlib.decompressobj(16 + zlib.MAX_WBITS)
            out = d.decompress(blob, limit + 1)
        elif name.endswith(".xz"):
            d = lzma.LZMADecompressor()
            out = d.decompress(blob, max_length=limit + 1)
        elif name.endswith(".zst"):
            czstd = _stdlib_zstd()
            if czstd is not None:
                out = czstd.ZstdDecompressor(options={czstd.DecompressionParameter.window_log_max: ZSTD_WINDOW_LOG}) \
                    .decompress(blob, max_length=limit + 1)
            else:
                from arx import zstd
                out = zstd.decompress(blob, max_out=limit)
        else:
            return None
        return out if len(out) <= limit else None
    except Exception:  # noqa: BLE001 - cualquier fallo al descomprimir (también ZstdError): no se entiende
        return None


_MD5_LINE = re.compile(r"^([0-9a-f]{32})  ([^\n]+)$")


def parse_md5sums(text: str) -> dict[str, str] | None:
    """El único lector de un `.md5sums` (revisión A2: dos lectores distintos, uno con la primera línea de una ruta y
    otro con la última, dejaban colar una línea duplicada). Estricto: «md5  ruta» relativa, sin «./», sin «..», sin
    rutas repetidas. None si algo no es así."""
    out: dict[str, str] = {}
    for line in text.split("\n"):
        if not line:
            continue
        m = _MD5_LINE.match(line)
        if not m:
            return None
        rel = m.group(2)
        if rel.startswith(("/", "./")) or ".." in rel.split("/") or rel in out:
            return None
        out[rel] = m.group(1)
    return out


_md5sums_map = parse_md5sums   # el nombre de antes


class _Hashing:
    """Todo lo que se lee del .deb pasa por aquí y entra en su sha256: lo que se extrae son esos mismos bytes."""

    def __init__(self, fh):
        self.fh, self.h, self.n = fh, hashlib.sha256(), 0

    def read(self, n: int) -> bytes:
        b = self.fh.read(n)
        self.h.update(b)
        self.n += len(b)
        return b


class _Member(io.RawIOBase):
    """Un miembro del ar, leído en flujo a través de _Hashing (sin volver a buscar en el fichero)."""

    def __init__(self, src: _Hashing, size: int):
        self.src, self.left = src, size

    def readable(self) -> bool:
        return True

    def readinto(self, b) -> int:
        n = min(len(b), self.left)
        if n <= 0:
            return 0
        data = self.src.read(n)
        b[:len(data)] = data
        self.left -= len(data)
        return len(data)

    def drain(self) -> None:
        while self.left > 0:
            got = self.src.read(min(self.left, 1 << 20))
            if not got:
                raise EOFError("truncated ar member")
            self.left -= len(got)


def _control_files(name: str, blob: bytes) -> dict[str, bytes] | None:
    """control, md5sums, conffiles y los guiones de un control.tar. Puede lanzar TarError."""
    from arx.modules import pkgscripts
    raw = _decompress(name, blob, MAX_CONTROL)
    if raw is None:
        return None
    out: dict[str, bytes] = {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as t:
        for m in t.getmembers():
            nm = m.name.lstrip("./")
            if m.isfile() and nm in ("control", "md5sums", "conffiles", *pkgscripts.NAMES):
                f = t.extractfile(m)
                out[nm] = f.read(MAX_CONTROL) if f else b""
    return out


def _deb_control(fh) -> dict[str, bytes] | None:
    """Lo de control.tar (_control_files) de un .deb abierto, sin leer más allá. None si no se entiende."""
    try:
        if fh.read(8) != b"!<arch>\n":
            return None
        for _ in range(4):
            hdr = fh.read(60)
            name, size = hdr[:16].decode("ascii", "replace").strip().rstrip("/"), int(hdr[48:58].decode("ascii").strip())
            if size < 0:
                return None
            if name.startswith("control.tar"):
                return _control_files(name, fh.read(size)) if size <= MAX_CONTROL else None
            fh.seek(size + size % 2, 1)
    except (OSError, EOFError, lzma.LZMAError, tarfile.TarError, ValueError):
        pass
    return None


def deb_name(fh) -> str | None:
    """El paquete que dice ser un .deb abierto (el campo Package de su control), sin leer más que su control.tar."""
    got = _deb_control(fh)
    for line in textlines((got or {}).get("control", b"").decode("utf-8", "replace")):
        k, sep, v = line.partition(":")
        if sep and k.strip().lower() == "package":
            return v.strip() or None
    return None


def deb_files(path: str) -> set[str] | None:
    """Los ficheros que dice traer un .deb, sin leer más que su control.tar: para saber si interesa comprobarlo
    (deb_manifest). None si no se entiende o no trae md5sums."""
    try:
        with open(path, "rb") as fh:
            got = _deb_control(fh)
    except OSError:
        return None
    try:
        md5 = parse_md5sums(got["md5sums"].decode("utf-8", "replace")) if got and "md5sums" in got else None
        return None if md5 is None else \
            set(md5) | {ln.split()[-1].lstrip("/") for ln in textlines(got.get("conffiles", b"").decode("utf-8", "replace"))
                        if ln.strip()}
    except ValueError:
        return None


def deb_manifest(path: str, need_conffiles: bool = True) -> dict | None:
    """Lo que trae un .deb, leído UNA vez (revisión C3): {sha256, package, version, architecture, md5sums_raw (los bytes
    del md5sums de control.tar, o None), md5sums: {ruta: md5}, conffiles: {ruta: md5}, conffile_names, scripts: {guion: sha256}}. Todo lo
    devuelto sale de los mismos bytes que dan el sha256: quien lo compara con el firmado sabe que habla de eso. None si
    no se entiende."""
    from arx.modules import pkgscripts
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0))
    except OSError:
        return None
    try:
        with os.fdopen(fd, "rb") as fh:
            st = os.fstat(fh.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_DEB:
                return None
            src = _Hashing(fh)
            if src.read(8) != b"!<arch>\n":
                return None
            out: dict = {"conffiles": {}}
            files: dict[str, bytes] = {}
            md5 = None
            conf: list[str] = []
            first = True
            hashed = None
            while True:
                hdr = src.read(60)
                if not hdr:
                    break
                if len(hdr) < 60 or hdr[58:60] != b"`\n":
                    return None
                name = hdr[:16].decode("ascii", "replace").strip().rstrip("/")
                size = int(hdr[48:58].decode("ascii").strip() or "0")
                if first and name != "debian-binary":
                    return None
                first = False
                mem = _Member(src, size)
                if name.startswith("control.tar"):
                    if size > MAX_CONTROL:
                        return None
                    got = _control_files(name, src.read(size))
                    mem.left = 0
                    if got is None:
                        return None
                    files.update(got)
                    if "md5sums" in files:
                        md5 = parse_md5sums(files["md5sums"].decode("utf-8", "replace"))
                        if md5 is None:
                            return None
                    for ln in textlines(files.get("conffiles", b"").decode("utf-8", "replace")):
                        parts = ln.split()
                        if parts and parts[0] != "remove-on-upgrade":
                            conf.append(parts[-1].lstrip("/"))
                elif name.startswith("data.tar") and (md5 is None or (conf and need_conffiles)):
                    hashed = _hash_data(name, mem, None if md5 is None else set(conf))
                mem.drain()
                if size % 2:
                    src.read(1)
            if "control" not in files:
                return None
            out["sha256"] = src.h.hexdigest()
            for line in textlines(files["control"].decode("utf-8", "replace")):
                k, sep, v = line.partition(":")
                if sep and k.strip().lower() in ("package", "version", "architecture"):
                    out[k.strip().lower()] = v.strip()
            if md5 is None and hashed is None:
                return None
            if hashed is not None:
                if md5 is None:
                    md5 = {k: v for k, v in hashed.items() if k not in conf}
                out["conffiles"] = {c: hashed[c] for c in conf if c in hashed}
            out["md5sums"] = md5
            out["md5sums_raw"] = files.get("md5sums")
            out["conffile_names"] = conf
            out["scripts"] = {k: hashlib.sha256(files[k]).hexdigest() for k in pkgscripts.NAMES if k in files}
            return out
    except (OSError, EOFError, lzma.LZMAError, tarfile.TarError, ValueError, UnicodeDecodeError):
        return None


def _hash_data(name: str, mem: _Member, only: set | None) -> dict | None:
    """{ruta: md5} de los ficheros regulares de data.tar (o solo de `only`), de los bytes que ya pasan por el sha256."""
    try:
        if name.endswith(".zst"):
            czstd = _stdlib_zstd()
            if czstd is not None:
                fobj = czstd.ZstdFile(io.BufferedReader(mem),
                                      options={czstd.DecompressionParameter.window_log_max: ZSTD_WINDOW_LOG})
            else:   # en flujo, con solo la ventana en memoria (arx.zstd)
                from arx import zstd
                fobj = zstd.Reader(io.BufferedReader(mem), max_out=MAX_DATA_UNPACKED, window_max=1 << ZSTD_WINDOW_LOG)
            mode = "r|"
        else:
            fobj = io.BufferedReader(mem)
            mode = {"gz": "r|gz", "xz": "r|xz", "tar": "r|", "bz2": "r|bz2"}.get(name.rsplit(".", 1)[-1])
            if mode is None:
                return None
        out, total = {}, 0
        with tarfile.open(fileobj=fobj, mode=mode) as t:
            for m in t:
                if not m.isfile():
                    continue
                nm = m.name.lstrip("./")
                if only is not None and nm not in only:
                    continue
                total += m.size
                if total > MAX_DATA_UNPACKED:
                    return None
                f = t.extractfile(m)
                h = hashlib.md5()   # el resumen que guarda dpkg: aquí solo se compara con él
                while f and (chunk := f.read(1 << 20)):
                    h.update(chunk)
                out[nm] = h.hexdigest()
                if only is not None and len(out) >= len(only):
                    break   # R4: ya están los conffiles: el resto pasa en crudo por el sha256, sin descomprimir
        return out
    except (OSError, EOFError, lzma.LZMAError, zlib.error, tarfile.TarError, ValueError):
        return None
    except Exception as e:  # noqa: BLE001 - compression.zstd.ZstdError
        if type(e).__name__ == "ZstdError":
            return None
        raise


def deb_filename(pkg: str, version: str, arch: str) -> str:
    """El nombre con que apt guarda un .deb en su caché (la época con «%3a»)."""
    return f"{pkg}_{version.replace(':', '%3a')}_{arch}.deb"


def local_debs(pkg: str, version: str, arch: str) -> list[str]:
    """Los .deb candidatos de esa versión en la caché de apt y en el `pkgdebs` de Arx (lo que enlazó el gancho)."""
    name = deb_filename(pkg, version, arch)
    out = [os.path.join(CACHE, name)]
    spool = config.state_dir() / "pkgdebs"
    out += sorted(glob.glob(os.path.join(str(spool), "*_" + glob.escape(name))))
    return [p for p in out if os.path.isfile(p)]


def download(urls: list[str], filename: str, want_sha: str, want_size: int, dest: str,
             budget: list[int] | None = None) -> str | None:
    """Baja el .deb del espejo y solo lo deja si su sha256 es el firmado. `budget`: [bytes que quedan] (se gasta)."""
    if budget is not None and want_size > budget[0]:
        return None
    for base in urls:
        url = base.rstrip("/") + "/" + filename.lstrip("/")
        if not url.startswith(("http://", "https://")):
            continue
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Arx"})
            with urllib.request.urlopen(req, timeout=DOWNLOAD_TIMEOUT_S) as r, config.writing(dest) as out:
                h, n = hashlib.sha256(), 0
                while chunk := r.read(1 << 20):
                    n += len(chunk)
                    if n > want_size or n > MAX_DEB:
                        raise ValueError("bigger than signed")
                    h.update(chunk)
                    out.write(chunk)
                if budget is not None:
                    budget[0] -= n
                if n != want_size or h.hexdigest() != want_sha:
                    raise ValueError("not the signed one")
            return dest
        except (OSError, ValueError, TimeoutError):
            continue
    return None


def apt_download(pkg: str, version: str, arch: str, want_sha: str, want_size: int, dest: str,
                 budget: list[int] | None = None, why: list | None = None,
                 timeout: float | None = None) -> str | None:
    """El .deb de esa versión, bajado por apt (`apt-get download`, con sus fuentes y sus credenciales: Arx no las ve) a un
    directorio temporal que escriben sus métodos como _apt; solo queda en `dest` (una copia de root, hecha desde el
    mismo descriptor con que se comprueba) si su tamaño y su sha256 son los firmados. Con tope de tamaño (el firmado y
    `budget`) y de ritmo (APT_DL_LIMIT_KBPS). `why`: [por qué no], ya pasado por redact (la salida de apt puede llevar
    una URL con credenciales). En el slice de mantenimiento (runcmd, via «maintenance»: ni la memoria ni la CPU del
    guardián). `timeout`: lo que le queda a la pasada (como mucho APT_DL_TIMEOUT_S)."""
    import shutil
    import subprocess
    import tempfile

    from arx import runcmd

    def fail(reason: str) -> None:
        if why is not None:
            from arx import redact
            why[:] = [redact.scrub(" ".join(str(reason).split()))[:APT_ERROR_MAX]]
        return None
    if want_size > MAX_DEB or (budget is not None and want_size > budget[0]):
        return fail("over the download budget")
    if not os.access(APT_GET, os.X_OK):
        return fail("no apt-get")
    try:
        tmp = tempfile.mkdtemp(prefix="arx-apt-", dir=APT_TMP)
    except OSError as e:
        return fail(f"temporary directory: {e.strerror or e}")
    try:
        try:
            import pwd
            os.chown(tmp, pwd.getpwnam(APT_USER).pw_uid, 0)   # sus métodos (http, https) escriben ahí como _apt
        except (KeyError, OSError, ImportError):
            pass
        os.chmod(tmp, 0o700)
        limit = str(APT_DL_LIMIT_KBPS)
        cmd = [APT_GET, "-q", "-o", f"Acquire::http::Dl-Limit={limit}", "-o", f"Acquire::https::Dl-Limit={limit}",
               "-o", f"APT::Sandbox::User={APT_USER}", "download",
               f"{pkg}={version}" if arch == "all" else f"{pkg}:{arch}={version}"]
        limit_s = APT_DL_TIMEOUT_S if timeout is None else max(1.0, min(float(timeout), APT_DL_TIMEOUT_S))
        try:
            r = runcmd.run(cmd, cwd=tmp, capture_output=True, timeout=limit_s, stdin=subprocess.DEVNULL,
                           env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}, via="maintenance")
        except (OSError, subprocess.SubprocessError) as e:
            return fail(f"apt-get: {type(e).__name__}")
        got = [n for n in os.listdir(tmp) if n.endswith(".deb")]
        if r.returncode != 0 or len(got) != 1:
            err = [ln for ln in r.stderr.decode("utf-8", "replace").split("\n") if ln.strip()]
            return fail(f"apt-get {r.returncode}: {(err[-1] if err else '')}")
        try:
            fd = os.open(os.path.join(tmp, got[0]), os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0))
        except OSError as e:
            return fail(f"the .deb: {e.strerror or e}")
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_size != want_size:
                return fail("not the signed size")
            if budget is not None:
                budget[0] -= st.st_size
            part = str(treeops.temp_for(dest, os.path.basename(dest) + ".part"))
            h, n = hashlib.sha256(), 0
            try:
                with contextlib.suppress(FileNotFoundError):
                    treeops.remove(part, missing_ok=False)                 # el de un corte de antes
                with open(part, "wb", opener=lambda p, f: os.open(p, f | os.O_EXCL, 0o600)) as out:
                    while chunk := os.read(fd, 1 << 20):
                        n += len(chunk)
                        if n > want_size:
                            break
                        h.update(chunk)
                        out.write(chunk)
                if n != want_size or h.hexdigest() != want_sha:
                    treeops.remove(part, missing_ok=False)
                    return fail("not the signed sha256")
                os.replace(part, dest)
            except OSError as e:                    # el disco lleno, un .part que no se deja quitar
                with contextlib.suppress(OSError):
                    treeops.remove(part, missing_ok=False)
                return fail(f"the copy: {e.strerror or e}")
            return dest
        finally:
            os.close(fd)
    finally:
        shutil.rmtree(tmp, True)


def release_urls(prefix: str) -> list[str]:
    """Las URL base del repositorio cuyo prefijo de lists es `prefix` (para bajar un .deb que no está en caché)."""
    out = []
    for s in sources():
        for uri in s.get("uris") or []:
            for suite in s.get("suites") or []:
                if uri_to_filename(uri.rstrip("/") + "/dists/" + suite + "/") == prefix:
                    out += mirror_uris(uri)
    return out


# ── el paquete instalado ────────────────────────────────────────────────────
def installed_md5sums(pkg: str, arch: str) -> tuple[bytes | None, str | None]:
    for p in (f"{DPKG_INFO}/{pkg}:{arch}.md5sums", f"{DPKG_INFO}/{pkg}.md5sums"):
        try:
            with open(p, "rb") as f:
                return f.read(MAX_CONTROL), p
        except OSError:
            continue
    return None, None


def compare(manifest: dict, installed: bytes | None, conffiles_status: dict | None = None) -> str:
    """«signed» si el manifiesto instalado es el del .deb; «mismatch» si no. Revisión A2: si el .deb trae md5sums, dpkg lo
    copia tal cual, así que se compara BYTE A BYTE (ni una línea de más, ni duplicada, ni reordenada); si no lo trae
    (dpkg lo genera), con el lector estricto. Y los Conffiles del estado, contra los del .deb."""
    if installed is None:
        return "mismatch"
    raw = manifest.get("md5sums_raw")
    if raw is not None:
        if installed != raw:
            return "mismatch"
    else:
        have = parse_md5sums(installed.decode("utf-8", "replace"))
        want = manifest.get("md5sums") or {}
        conf = set(manifest.get("conffile_names") or [])
        if have is None:
            return "mismatch"
        for rel, digest in have.items():
            if want.get(rel) != digest and not (rel in conf and manifest.get("conffiles", {}).get(rel) == digest):
                return "mismatch"
        if any(rel not in have for rel in want if rel not in conf):
            return "mismatch"
    for rel, digest in (conffiles_status or {}).items():
        exp = manifest.get("conffiles", {}).get(rel.lstrip("/"))
        if exp is not None and exp != digest:
            return "mismatch"
    return "signed"
