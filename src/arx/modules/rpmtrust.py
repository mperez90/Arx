"""Arx · rpmtrust: ¿de dónde vino un paquete rpm, y sigue intacto? (W9, 0.1.0)

Lo que en Debian contestan apt-cache policy y los .md5sums de dpkg, aquí:
  · ORIGEN FIRMADO: la cabecera instalada lleva la firma del distribuidor (RSAHEADER); de ella sale el id de la llave.
    Cuenta como firmado si esa llave es la de un repositorio habilitado con `gpgcheck=1` (sus `gpgkey=` de
    /etc/yum.repos.d) y está importada en la base de rpm. Un rpm suelto (`rpm -i --nosignature`, uno construido a
    mano) no lleva firma, o la lleva de una llave que ningún repositorio usa.
  · INTEGRIDAD: el digest de cada fichero (sha256 en EL9+) está en la cabecera; se compara en proceso, como `rpm -V`.
"""
from __future__ import annotations

import base64
import configparser
import glob
import hashlib
import os
import re
import struct

from arx.i18n import tr
from arx.modules import rpmdb

REPO_DIRS = ("/etc/yum.repos.d",)
DNF_CONF = ("/etc/dnf/dnf.conf", "/etc/yum.conf")
KEY_MAX = 1024 * 1024


# ── llaves públicas (OpenPGP) ────────────────────────────────────────────────
def _dearmor(text: str) -> bytes | None:
    m = re.search(r"-----BEGIN PGP PUBLIC KEY BLOCK-----(.*?)-----END PGP PUBLIC KEY BLOCK-----", text, re.S)
    if not m:
        return None
    body = m.group(1).strip().split("\n\n", 1)
    data = body[1] if len(body) == 2 else body[0]
    lines = [ln.strip() for ln in data.splitlines() if ln.strip() and not ln.startswith("=")]
    try:
        return base64.b64decode("".join(lines), validate=False)
    except (ValueError, TypeError):
        return None


def keyids(blob: bytes) -> set[str]:
    """Los id de llave (16 hex) de cada clave primaria y subclave de un bloque de llaves públicas."""
    out, pos = set(), 0
    while pos < len(blob):
        try:
            tag_byte = blob[pos]
            if not tag_byte & 0x80:
                break
            if tag_byte & 0x40:
                tag = tag_byte & 0x3F
                l0 = blob[pos + 1]
                if l0 < 192:
                    ln, hdr = l0, 2
                elif l0 < 224:
                    ln, hdr = ((l0 - 192) << 8) + blob[pos + 2] + 192, 3
                elif l0 == 255:
                    ln, hdr = struct.unpack_from(">I", blob, pos + 2)[0], 6
                else:
                    break
            else:
                tag = (tag_byte >> 2) & 0x0F
                lt = tag_byte & 3
                hdr = 1 + {0: 1, 1: 2, 2: 4}.get(lt, 0)
                if hdr == 1:
                    break
                ln = int.from_bytes(blob[pos + 1:pos + hdr], "big")
            body = blob[pos + hdr:pos + hdr + ln]
            if tag in (6, 14) and body:
                version = body[0]
                if version == 4:
                    fp = hashlib.sha1(b"\x99" + struct.pack(">H", len(body)) + body).digest()
                    out.add(fp[-8:].hex())
                elif version in (5, 6):
                    fp = hashlib.sha256(bytes([0x9A if version == 5 else 0x9B]) + struct.pack(">I", len(body))
                                        + body).digest()
                    out.add(fp[:8].hex())
            pos += hdr + ln
        except (IndexError, struct.error):
            break
    return out


def _key_files(spec: str) -> list[str]:
    out = []
    for url in re.split(r"[\s,]+", spec or ""):
        if url.startswith("file://"):
            out.append(url[len("file://"):])
    return out


def repo_keys() -> dict[str, list[str]]:
    """{id de llave: [repositorios habilitados con gpgcheck=1 que la usan]}."""
    default_gpgcheck = "1"
    for conf in DNF_CONF:
        cp = configparser.ConfigParser(interpolation=None, strict=False)
        try:
            cp.read(conf)
        except configparser.Error:
            continue
        if cp.has_section("main") and cp.has_option("main", "gpgcheck"):
            default_gpgcheck = cp.get("main", "gpgcheck").strip()
            break
    out: dict[str, list[str]] = {}
    for d in REPO_DIRS:
        for path in sorted(glob.glob(os.path.join(d, "*.repo"))):
            cp = configparser.ConfigParser(interpolation=None, strict=False)
            try:
                cp.read(path)
            except configparser.Error:
                continue
            for section in cp.sections():
                enabled = cp.get(section, "enabled", fallback="1").strip()
                gpgcheck = cp.get(section, "gpgcheck", fallback=default_gpgcheck).strip()
                if enabled not in ("1", "true", "yes") or gpgcheck not in ("1", "true", "yes"):
                    continue
                for kf in _key_files(cp.get(section, "gpgkey", fallback="")):
                    try:
                        with open(kf, encoding="ascii", errors="replace") as f:
                            text = f.read(KEY_MAX)
                    except OSError:
                        continue
                    blob = _dearmor(text)
                    for kid in keyids(blob or b""):
                        out.setdefault(kid, []).append(section)
    return out


def imported_keys(db: rpmdb.Db | None = None) -> set[str]:
    """Las llaves importadas en la base de rpm (`gpg-pubkey-<id corto>`): los 8 últimos hex de su id."""
    db = db or rpmdb.db()
    if db is None:
        return set()
    out = set()
    for name, _arch, evr, _src in _all_including_pubkeys(db):
        if name == "gpg-pubkey":
            out.add(evr.split(":")[-1].split("-")[0].lower())
    return out


def _all_including_pubkeys(db: rpmdb.Db):
    def run(con):
        rows = []
        for (hnum,) in con.execute("SELECT hnum FROM Packages"):
            h = db._header(con, hnum)
            if h is not None:
                rows.append((h.name, h.str("ARCH") or "", h.evr(), h.str("SOURCERPM") or ""))
        return rows
    return db._query(run)


# ── origen e integridad ──────────────────────────────────────────────────────
def signed_origin(pkg: str, installed_only: bool = False) -> tuple[bool, str]:
    """(firmado por un repositorio, por qué). Ver el módulo."""
    db = rpmdb.db()
    if db is None:
        return False, tr("there is no rpm database here")
    h = db.header_of(pkg.partition(":")[0])
    if h is None:
        return False, tr("rpm does not know this package")
    signer = h.signer()
    if not signer:
        return False, tr("the installed package carries no signature (a local build, or installed with --nosignature)")
    repos = repo_keys()
    imported = imported_keys(db)
    if signer in repos and signer[-8:] in imported:
        return True, tr("signed with key {k} ({repos})", k=signer, repos=", ".join(sorted(set(repos[signer]))[:3]))
    if signer[-8:] in imported:
        return False, tr("signed with key {k}, imported by hand: no enabled repository with gpgcheck uses it", k=signer)
    return False, tr("signed with key {k}, which this system does not trust", k=signer)


def verify_package(pkg: str, root: str = "") -> tuple[list[str], list[str]] | None:
    db = rpmdb.db()
    if db is None:
        return None
    h = db.header_of(pkg.partition(":")[0])
    if h is None:
        return None
    return rpmdb.verify(h, root=root)


def intact(path: str, pkg: str, variants=None) -> bool | None:
    """¿El fichero es el que instaló rpm? None si la cabecera no lo describe (o no es un fichero regular)."""
    db = rpmdb.db()
    if db is None:
        return None
    h = db.header_of(pkg.partition(":")[0])
    if h is None:
        return None
    wanted = set(variants(path) if variants else [path])
    algo = h.digest_algo()
    for f in h.files():
        if f.path in wanted and f.digest:
            current = rpmdb._digest(path, algo)
            return None if current is None else current == f.digest
    return None


# ── pruebas de confianza de una versión instalada (trust.assess en un host rpm) ─
def installed_at(pkg: str):
    """Cuándo se instaló (INSTALLTIME de la cabecera), o None."""
    from datetime import datetime, timezone
    db = rpmdb.db()
    h = db.header_of(pkg.partition(":")[0]) if db else None
    t = h.int("INSTALLTIME") if h else None
    return datetime.fromtimestamp(t, timezone.utc) if t else None


def scripts(pkg: str) -> dict[str, str]:
    db = rpmdb.db()
    h = db.header_of(pkg.partition(":")[0]) if db else None
    return h.scripts() if h else {}


def official_copy(pkg: str, version: str, arch: str, workdir: str, run) -> str | None:
    """Baja el .rpm oficial de esa versión con dnf (que no confía en nada que no venga de un repositorio) y comprueba
    su firma con rpmkeys. Devuelve la ruta, o None si no se pudo."""
    name = pkg.partition(":")[0]
    nevra = f"{name}-{version.split(':')[-1]}.{arch}"
    rc, _ = run(workdir, ["dnf", "-q", "download", "--destdir", workdir, nevra])
    files = [n for n in os.listdir(workdir) if n.endswith(".rpm")]
    if rc != 0 or not files:
        return None
    path = os.path.join(workdir, files[0])
    rc, out = run(workdir, ["rpmkeys", "--checksig", path])
    if rc != 0 or not re.search(r"\b(digests\s+)?signatures\s+OK\b", out):
        return None
    return path


def compare_with_official(rpm_path: str, budget_s: float = 240.0) -> tuple[list[str], int, bool]:
    """(lo que difiere, cuántos comparados, completo) entre lo instalado y los digests de la cabecera FIRMADA del
    paquete oficial (no la base local, que un root puede rehacer)."""
    import stat as _stat
    import time as _time
    h = rpmdb.rpm_file_header(rpm_path)
    algo = h.digest_algo()
    deadline = _time.monotonic() + budget_s
    differ, compared = [], 0
    for f in h.files():
        if _time.monotonic() > deadline:
            return differ, compared, False
        if f.flags & (rpmdb.FILE_CONFIG | rpmdb.FILE_GHOST | rpmdb.FILE_DOC) or not _stat.S_ISREG(f.mode):
            continue
        try:
            st = os.lstat(f.path)
        except FileNotFoundError:
            continue   # puede no instalarse (--nodocs, otro idioma): lo dice la integridad local con su estado
        except OSError:
            differ.append(f.path)
            continue
        if not _stat.S_ISREG(st.st_mode):
            differ.append(f.path)
            continue
        compared += 1
        if rpmdb._digest(f.path, algo) != f.digest:
            differ.append(f.path)
    return differ, compared, True
