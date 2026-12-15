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
import hashlib
import io
import lzma
import os
import re
import stat
import subprocess
import tarfile
import threading
import urllib.parse
import urllib.request

from arx import config, openpgp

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
DOWNLOAD_TIMEOUT_S = 60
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
def sources() -> list[dict]:
    """Las fuentes «deb» habilitadas: [{uris, suites, components, signed_by, trusted}]. One-line y deb822."""
    out = []
    files = list(SOURCES) + sorted(glob.glob(f"{SOURCES_DIR}/*.list"))
    for f in files:
        try:
            text = open(f, encoding="utf-8", errors="replace").read()
        except OSError:
            continue
        for line in text.splitlines():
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
            text = open(f, encoding="utf-8", errors="replace").read()
        except OSError:
            continue
        for stanza in re.split(r"\n\s*\n", text):
            fields: dict[str, str] = {}
            key = None
            for raw in stanza.splitlines():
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


def keyring_certs(path: str) -> list[openpgp.Cert]:
    try:
        with open(path, "rb") as fh:
            data = fh.read(openpgp.MAX_INPUT + 1)
        return openpgp.read_keyring(data)
    except (OSError, openpgp.Error, ValueError, IndexError):
        return []


def mirror_uris(uri: str) -> list[str]:
    """`mirror+file:///etc/apt/mirrors/debian.list` → las URL de esa lista (apt-transport-mirror)."""
    if not uri.startswith("mirror+file:") and not uri.startswith("mirror:"):
        return [uri]
    path = urllib.parse.urlsplit(uri.split("+", 1)[-1]).path
    try:
        lines = open(path, encoding="utf-8", errors="replace").read().splitlines()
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
    for line in text.splitlines():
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
    key = (path, _sig(path), _sig(path + ".gpg") if path.endswith("_Release") else None,
           tuple(sorted(c.fpr for c in certs)))
    with _lock:
        hit = _release_cache.get(path)
        if hit and hit[0] == key:
            return hit[1]
    rel = None
    try:
        with open(path, "rb") as fh:
            raw = fh.read(openpgp.MAX_INPUT + 1)
        if path.endswith("_InRelease"):
            got = openpgp.verify_cleartext(raw, certs)
            text, who = got if got else (None, None)
        else:
            with open(path + ".gpg", "rb") as fh:
                sig = fh.read(1 << 20)
            who = openpgp.verify_detached(sig, raw, certs)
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
        rel = None
    with _lock:
        _release_cache[path] = (key, rel)
    return rel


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


def _open_index(path: str):
    if path.endswith(".gz"):
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    if path.endswith(".xz"):
        return lzma.open(path, "rt", encoding="utf-8", errors="replace")
    return open(path, encoding="utf-8", errors="replace")


def deb_records(index_path: str, wanted: set[tuple[str, str, str]]) -> dict:
    """{(paquete, arq, versión): {sha256, size, filename}} de un índice Packages, solo de lo que se busca."""
    names = {w[0] for w in wanted}
    out: dict = {}
    cur: dict = {}
    keep = False

    def close():
        if keep and cur.get("sha256") and cur.get("filename"):
            k = (cur.get("package"), cur.get("architecture"), cur.get("version"))
            if k in wanted and _HEX64.match(cur["sha256"]):
                out[k] = {"sha256": cur["sha256"], "size": int(cur.get("size") or 0), "filename": cur["filename"]}

    try:
        with _open_index(index_path) as fh:
            for line in fh:
                if line == "\n":
                    close()
                    cur, keep = {}, False
                    continue
                if line.startswith("Package: "):
                    close()
                    name = line[9:].strip()
                    cur, keep = {"package": name}, name in names
                    continue
                if not keep or line[:1] in (" ", "\t"):
                    continue
                k, sep, v = line.partition(": ")
                if sep:
                    kl = k.lower()
                    if kl in ("architecture", "version", "sha256", "size", "filename"):
                        cur[kl] = v.strip()
            close()
    except (OSError, EOFError, lzma.LZMAError, ValueError):
        return {}
    return out


def signed_records(certs: list[openpgp.Cert], wanted: set[tuple[str, str, str]]) -> dict:
    """{(paquete, arq, versión): [registro con «release» (el prefijo de lists) y «signer»]} de todos los índices
    firmados por `certs`."""
    out: dict = {}
    for rp in release_files():
        rel = load_release(rp, certs)
        if rel is None:
            continue
        for f, _relpath in index_files(rel):
            for k, r in deb_records(f, wanted).items():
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


def _decompress_member(name: str, blob: bytes, deb_path: str | None, which: str) -> bytes | None:
    if name.endswith(".tar"):
        return blob
    if name.endswith(".gz"):
        return gzip.decompress(blob)
    if name.endswith(".xz"):
        return lzma.decompress(blob)
    if name.endswith(".zst"):
        try:   # Python 3.14
            from compression import zstd  # type: ignore[import-not-found]
            return zstd.decompress(blob)
        except ImportError:
            pass
        if deb_path:   # dpkg-deb lleva libzstd (Ubuntu); su integridad la juzga el propio manifiesto de dpkg
            try:
                r = subprocess.run(["dpkg-deb", "--ctrl-tarfile" if which == "control" else "--fsys-tarfile",
                                    deb_path], capture_output=True, timeout=120)
                return r.stdout if r.returncode == 0 else None
            except (OSError, subprocess.TimeoutExpired):
                return None
    return None


def _md5sums_map(text: str) -> dict[str, str] | None:
    out = {}
    for line in text.splitlines():
        if not line.strip():
            continue
        digest, sep, rel = line.partition("  ")
        if not sep or not re.fullmatch(r"[0-9a-f]{32}", digest) or not rel:
            return None
        out[rel.lstrip("./")] = digest
    return out


class _Window(io.RawIOBase):
    """Un trozo [inicio, inicio+tamaño) de un fichero abierto, como fichero de solo lectura (tarfile en modo flujo)."""

    def __init__(self, fh, start: int, size: int):
        self.fh, self.pos, self.end = fh, start, start + size

    def readable(self) -> bool:
        return True

    def readinto(self, b) -> int:
        n = min(len(b), self.end - self.pos)
        if n <= 0:
            return 0
        self.fh.seek(self.pos)
        data = self.fh.read(n)
        b[:len(data)] = data
        self.pos += len(data)
        return len(data)


def _ar_index(fh) -> tuple[str, list[tuple[str, int, int]]]:
    """(sha256 del fichero entero, [(miembro, desplazamiento, tamaño)]) leyendo por trozos: un .deb grande (un núcleo,
    firmware) nunca entra entero en la memoria del guardián."""
    h = hashlib.sha256()
    magic = fh.read(8)
    if magic != b"!<arch>\n":
        raise ValueError("not an ar archive")
    h.update(magic)
    members, pos = [], 8
    while True:
        hdr = fh.read(60)
        if not hdr:
            break
        if len(hdr) < 60 or hdr[58:60] != b"`\n":
            raise ValueError("bad ar header")
        h.update(hdr)
        name = hdr[:16].decode("ascii", "replace").strip().rstrip("/")
        size = int(hdr[48:58].decode("ascii").strip() or "0")
        pos += 60
        members.append((name, pos, size))
        left = size + (size & 1)
        while left > 0:
            chunk = fh.read(min(left, 1 << 20))
            if not chunk:
                if left == 1 and size & 1:
                    break
                raise ValueError("truncated ar member")
            h.update(chunk)
            left -= len(chunk)
        pos += size + (size & 1)
    return h.hexdigest(), members


def deb_manifest(path: str, need_conffiles: bool = True) -> dict | None:
    """Lo que trae un .deb: {sha256, package, version, architecture, md5sums: {ruta: md5}, conffiles: {ruta: md5}}.
    Sin md5sums en control, se calculan de data.tar (como hace dpkg al desempaquetar). None si no se entiende."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0))
    except OSError:
        return None
    try:
        with os.fdopen(fd, "rb") as fh:
            st = os.fstat(fh.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_DEB:
                return None
            sha, members = _ar_index(fh)
            out: dict = {"sha256": sha}
            ctl = next((m for m in members if m[0].startswith("control.tar")), None)
            dat = next((m for m in members if m[0].startswith("data.tar")), None)
            if ctl is None or dat is None or members[0][0] != "debian-binary" or ctl[2] > MAX_CONTROL:
                return None
            fh.seek(ctl[1])
            raw = _decompress_member(ctl[0], fh.read(ctl[2]), path, "control")
            if raw is None or len(raw) > MAX_CONTROL:
                return None
            files: dict[str, bytes] = {}
            with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as t:
                for m in t.getmembers():
                    nm = m.name.lstrip("./")
                    if m.isfile() and nm in ("control", "md5sums", "conffiles"):
                        f = t.extractfile(m)
                        files[nm] = f.read(MAX_CONTROL) if f else b""
            ctrl = files.get("control", b"").decode("utf-8", "replace")
            for line in ctrl.splitlines():
                k, sep, v = line.partition(":")
                if sep and k.strip().lower() in ("package", "version", "architecture"):
                    out[k.strip().lower()] = v.strip()
            md5 = _md5sums_map(files["md5sums"].decode("utf-8", "replace")) if "md5sums" in files else None
            if "md5sums" in files and md5 is None:
                return None
            conf = []
            for ln in files.get("conffiles", b"").decode("utf-8", "replace").splitlines():
                parts = ln.split()
                if parts and parts[0] != "remove-on-upgrade":
                    conf.append(parts[-1].lstrip("/"))
                elif len(parts) > 1:
                    continue
            out["conffiles"] = {}
            if md5 is None or (conf and need_conffiles):
                hashed = _hash_data(dat[0], fh, dat[1], dat[2], path, None if md5 is None else set(conf))
                if hashed is None:
                    if md5 is None:
                        return None
                else:
                    if md5 is None:
                        md5 = {k: v for k, v in hashed.items() if k not in conf}
                    out["conffiles"] = {c: hashed[c] for c in conf if c in hashed}
            out["md5sums"] = md5
            out["conffile_names"] = conf
            return out
    except (OSError, EOFError, lzma.LZMAError, tarfile.TarError, ValueError, UnicodeDecodeError):
        return None


def _hash_data(name: str, fh, offset: int, size: int, deb_path: str, only: set | None) -> dict | None:
    """{ruta: md5} de los ficheros regulares de data.tar (o solo de `only`), descomprimiendo en flujo."""
    proc = None
    try:
        if name.endswith(".zst"):
            try:
                from compression import zstd  # type: ignore[import-not-found]   # Python 3.14
                fobj = zstd.ZstdFile(io.BufferedReader(_Window(fh, offset, size)))
            except ImportError:
                proc = subprocess.Popen(["dpkg-deb", "--fsys-tarfile", deb_path], stdout=subprocess.PIPE,
                                        stderr=subprocess.DEVNULL)
                fobj = proc.stdout
            mode = "r|"
        else:
            fobj = io.BufferedReader(_Window(fh, offset, size))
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
        return out
    except (OSError, EOFError, lzma.LZMAError, tarfile.TarError, ValueError):
        return None
    finally:
        if proc is not None:
            try:
                proc.kill()
                proc.wait(timeout=5)
            except (OSError, subprocess.TimeoutExpired):
                pass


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
        tmp = dest + ".part"
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Arx"})
            with urllib.request.urlopen(req, timeout=DOWNLOAD_TIMEOUT_S) as r, \
                    open(tmp, "wb", opener=lambda p, f: os.open(p, f, 0o600)) as out:
                h, n = hashlib.sha256(), 0
                while chunk := r.read(1 << 20):
                    n += len(chunk)
                    if n > want_size or n > MAX_DEB:
                        raise ValueError("bigger than signed")
                    h.update(chunk)
                    out.write(chunk)
            if budget is not None:
                budget[0] -= n
            if n == want_size and h.hexdigest() == want_sha:
                os.replace(tmp, dest)
                return dest
        except (OSError, ValueError, TimeoutError):
            pass
        try:
            os.unlink(tmp)
        except OSError:
            pass
    return None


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
    """«signed» si el manifiesto instalado es el del .deb; «mismatch» si no. Las rutas del .md5sums instalado tienen
    que estar todas, con su md5, y no puede faltar ninguna del .deb (salvo conffiles, que dpkg no lista ahí)."""
    want = manifest.get("md5sums") or {}
    have = _md5sums_map((installed or b"").decode("utf-8", "replace")) if installed is not None else {}
    if have is None:
        return "mismatch"
    conf = set(manifest.get("conffile_names") or [])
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
