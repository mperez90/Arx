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
import fnmatch
import glob
import hashlib
import os
import re
import struct

from arx.i18n import tr
from arx.modules import rpmdb
from arx.textio import textlines
from arx.statelock import serialized

# dnf4 y dnf5; el segundo trae los de la distribución en /usr/share y aplica encima los cambios de repos.override.d
REPO_DIRS = ("/etc/yum.repos.d", "/etc/distro.repos.d", "/usr/share/dnf5/repos.d")
OVERRIDE_DIRS = ("/etc/dnf/repos.override.d", "/usr/share/dnf5/repos.override.d")
DNF_CONF = ("/etc/dnf/dnf.conf", "/etc/yum.conf")
KEY_MAX = 1024 * 1024


# ── llaves públicas (OpenPGP) ────────────────────────────────────────────────
def _dearmor(text: str) -> bytes | None:
    m = re.search(r"-----BEGIN PGP PUBLIC KEY BLOCK-----(.*?)-----END PGP PUBLIC KEY BLOCK-----", text, re.S)
    if not m:
        return None
    body = m.group(1).strip().split("\n\n", 1)
    data = body[1] if len(body) == 2 else body[0]
    lines = [ln.strip() for ln in textlines(data) if ln.strip() and not ln.startswith("=")]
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


_BASEARCH = {"i386": "i386", "i486": "i386", "i586": "i386", "i686": "i386", "armv7l": "armhfp", "armv7hl": "armhfp",
             "armv6l": "armhfp", "ppc64le": "ppc64le", "ppc64": "ppc64", "s390x": "s390x", "x86_64": "x86_64",
             "aarch64": "aarch64", "riscv64": "riscv64"}
DNF_VAR_DIRS = ("/usr/share/dnf5/vars.d", "/etc/dnf/vars", "/etc/yum/vars")
OS_RELEASE = "/etc/os-release"


def _releasever() -> str | None:
    """Lo que dnf llama $releasever: la versión con que el paquete de la distribución provee
    `system-release(releasever)` («9» en Rocky 9, «41» en Fedora); si no, el VERSION_ID de os-release."""
    try:
        db = rpmdb.db()
        v = db.provided_version("system-release(releasever)") if db else None
    except (rpmdb.NoAnswer, rpmdb.HeaderError):
        v = None
    if v:
        return v
    try:
        with open(OS_RELEASE, encoding="utf-8", errors="replace", newline="\n") as f:
            for line in f:
                k, _, val = line.strip().partition("=")
                if k == "VERSION_ID" and val:
                    return val.strip('"')
    except OSError:
        pass
    return None


def dnf_vars() -> dict[str, str]:
    """Las variables de dnf para expandir un `gpgkey=` (las de Fedora y EPEL llevan $releasever y $basearch)."""
    machine = os.uname().machine
    out = {"arch": machine, "basearch": _BASEARCH.get(machine, machine)}
    rel = _releasever()
    if rel:
        out["releasever"] = rel
        out["releasever_major"], _, out["releasever_minor"] = rel.partition(".")
    for d in DNF_VAR_DIRS:  # /etc/dnf/vars manda, como en dnf (también sobre releasever)
        for path in sorted(glob.glob(os.path.join(d, "*"))):
            name = os.path.basename(path)
            if not re.fullmatch(r"[A-Za-z0-9_]{1,64}", name):
                continue
            try:
                with open(path, encoding="utf-8", errors="replace", newline="\n") as f:
                    value = textlines(f.read(256).strip())[0] if os.path.isfile(path) else ""
            except (OSError, IndexError):
                continue
            if value and re.fullmatch(r"[A-Za-z0-9._+-]{1,64}", value):
                out[name] = value
    return out


def _expand(text: str, variables: dict[str, str]) -> str:
    return re.sub(r"\$\{?([A-Za-z0-9_]+)\}?", lambda m: variables.get(m.group(1), m.group(0)), text)


def _key_files(spec: str, variables: dict[str, str] | None = None) -> list[str]:
    out = []
    for url in re.split(r"[\s,]+", spec or ""):
        if url.startswith("file://"):
            path = _expand(url[len("file://"):], variables or {})
            if "$" not in path and ".." not in path.split("/"):  # una variable sin valor no se abre a ciegas
                out.append(path)
    return out


def _ini(path: str) -> configparser.ConfigParser | None:
    cp = configparser.ConfigParser(interpolation=None, strict=False)
    try:
        with open(path, encoding="utf-8", errors="replace", newline="\n") as f:     # un nombre en otra codificación no quita las claves
            cp.read_file(f)
    except FileNotFoundError:
        pass
    except (configparser.Error, OSError):
        return None
    return cp


def _on(value: str) -> bool:
    return value.strip().lower() in ("1", "true", "yes", "on")


def _by_name(dirs) -> list[str]:
    """Los `*.repo` de esas carpetas, por orden de nombre; de los que se llaman igual, el de la primera."""
    found: dict[str, str] = {}
    for d in dirs:
        for path in glob.glob(os.path.join(d, "*.repo")):
            found.setdefault(os.path.basename(path), path)
    return [found[n] for n in sorted(found)]


def enabled_repos(variables: dict[str, str] | None = None) -> list[dict]:
    """Los repositorios habilitados como los ve dnf: {"id", "path", "gpgcheck", "checked", "gpgkey"}. De un id repetido vale el
    primero, y al final se le aplican los cambios de OVERRIDE_DIRS (cada sección es un patrón de id)."""
    variables = dnf_vars() if variables is None else variables
    default = None
    sources = []
    for conf in DNF_CONF:
        if (cp := _ini(conf)) is None:
            continue
        if default is None and cp.has_option("main", "gpgcheck"):
            default = cp.get("main", "gpgcheck")
        sources += [(conf, s, cp) for s in cp.sections() if s != "main"]
    for d in REPO_DIRS:
        for path in sorted(glob.glob(os.path.join(d, "*.repo"))):
            sources += [(path, s, cp) for cp in (_ini(path),) if cp for s in cp.sections()]
    repos: dict[str, tuple[str, dict]] = {}
    for path, section, cp in sources:
        repos.setdefault(_expand(section, variables), (path, dict(cp.items(section))))
    for path in _by_name(OVERRIDE_DIRS):
        for section in (cp := _ini(path)) and cp.sections() or ():
            for name in fnmatch.filter(repos, _expand(section, variables)):
                repos[name][1].update(cp.items(section))
    out = []
    for name, (path, o) in repos.items():
        if _on(o.get("enabled", "1")):
            check = o.get("gpgcheck", default or "1").strip()
            out.append({"id": name, "path": path, "gpgcheck": check, "checked": _on(check), "gpgkey": o.get("gpgkey", "")})
    return out


def repo_keys() -> dict[str, list[str]]:
    """{id de llave: [repositorios habilitados con gpgcheck=1 que la usan]}."""
    out: dict[str, list[str]] = {}
    variables = dnf_vars()
    for r in enabled_repos(variables):
        for kf in _key_files(r["gpgkey"], variables) if r["checked"] else ():
            try:
                with open(kf, encoding="ascii", errors="replace", newline="\n") as f:
                    text = f.read(KEY_MAX)
            except OSError:
                continue
            for kid in keyids(_dearmor(text) or b""):
                out.setdefault(kid, []).append(r["id"])
    return out


def repo_key_files() -> list[str]:
    """Los ficheros de llave (`gpgkey=file://…`) de los repositorios habilitados con gpgcheck=1."""
    variables = dnf_vars()
    return [f for f in dict.fromkeys(f for r in enabled_repos(variables) if r["checked"] for f in _key_files(r["gpgkey"], variables))
            if os.path.isfile(f)]


def unsigned_repos() -> list[dict]:
    """Los repositorios habilitados sin gpgcheck (L3-4): lo que venga de ellos se instala sin comprobar firma."""
    return [{"what": f"[{r['id']}] gpgcheck={r['gpgcheck']}", "where": r["path"]} for r in enabled_repos() if not r["checked"]]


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
def _headers(pkg: str) -> list:
    """Las cabeceras instaladas de un paquete (varias: dos kernels, x86_64 e i686). Sin respuesta de la base, ninguna."""
    try:
        db = rpmdb.db()
        return db.headers_of(pkg.partition(":")[0]) if db else []
    except (rpmdb.NoAnswer, rpmdb.HeaderError):
        return []


def signed_origin(pkg: str, installed_only: bool = False) -> tuple[bool, str]:
    """(firmado por un repositorio, por qué). Ver el módulo. Con varias versiones instaladas, todas."""
    try:
        db = rpmdb.db()
    except rpmdb.NoAnswer:
        db = None
    if db is None:
        return False, tr("there is no rpm database here")
    headers = _headers(pkg)
    if not headers:
        return False, tr("rpm does not know this package")
    try:
        repos, imported = repo_keys(), imported_keys(db)
    except (rpmdb.NoAnswer, rpmdb.HeaderError):
        return False, tr("rpm does not know this package")
    verdicts = [_signed_header(h, repos, imported) for h in headers]
    return next((v for v in verdicts if not v[0]), verdicts[0])


# ── la firma de la cabecera, comprobada (0.1.2 · lim-confianza, L3-1) ─────────
# Hasta 0.1.1.1 se miraba solo el id de la llave que dice la firma (un subpaquete que cualquiera copia) y los digests de
# la base, que root reescribe: una cabecera fabricada con el id de la llave de Rocky y los digests de su sshd pasaba por
# firmada e intacta. Ahora la firma se comprueba sobre la región inmutable con las llaves de los repositorios FIJADAS
# (pkgseal), y solo los digests de una cabecera verificada dicen si un fichero es el que instaló rpm.
_verified_cache: dict = {}
VERIFIED_CACHE_MAX = 8192


def repo_certs() -> list:
    """Las llaves de los repositorios que Arx fijó (sus `gpgkey=file://` y las aceptadas de la base de rpm). Dentro de una
    pasada de pkgseal, en su hilo, las de esa pasada (rev-pkgtofu2, N4: en el primer sello aún no hay sello guardado)."""
    from arx.modules import pkgseal
    certs = pkgseal.pass_certs()
    return certs if certs is not None else pkgseal.anchor_certs(pkgseal.load())


def file_verified(path: str, certs: list | None = None):
    """La cabecera de un .rpm, si la firma un repositorio de este servidor: rpmdb.Header, o None. Sus digests son los de lo que
    pone ese paquete."""
    from arx import openpgp
    from arx.modules import rpmdb
    try:
        signs, h = rpmdb.rpm_file_headers(path)
        region = h.signed_region()
        sigs = signs.header_signatures()
    except (OSError, rpmdb.HeaderError):
        return None
    if region is None or not sigs:
        return None
    certs = repo_certs() if certs is None else certs
    return h if any(openpgp.verify_bytes(s, region, certs, v3=True) is not None for s in sigs) else None


def header_verified(h, certs: list | None = None):
    """La firma de la cabecera instalada (RSAHEADER, o EdDSA en el mismo sitio), comprobada: openpgp.Verified o None
    (sin firma, sin región, firmada por una llave no fijada o que no cuadra)."""
    from arx import openpgp
    region = h.signed_region()
    sigs = h.header_signatures()     # punto 7 (b): RPMTAG_OPENPGP de rpm 6 (v4 y v6) o RSAHEADER/DSAHEADER
    if region is None or not sigs:
        return None
    digest = hashlib.sha256(region).hexdigest()
    certs = repo_certs() if certs is None else certs
    key = (digest, hashlib.sha256(b"".join(sigs)).hexdigest(), tuple(sorted(c.fpr for c in certs)))
    if key in _verified_cache:
        return _verified_cache[key]
    stored = h.str("SHA256HEADER")
    v = None
    if not stored or stored == digest:   # el resumen que guardó rpm, si lo hay, tiene que ser el de esta región
        for sig in sigs:
            v = openpgp.verify_bytes(sig, region, certs, v3=True)   # rpm acepta las v3 RSA (pkgs.k8s.io)
            if v is not None:
                break
    if len(_verified_cache) >= VERIFIED_CACHE_MAX:
        _verified_cache.clear()
    _verified_cache[key] = v
    return v


def _pinned_ids(certs: list) -> set[str]:
    out = set()
    for c in certs:
        out.add(c.key.keyid.lower())
        out.update(sk.key.keyid.lower() for sk in c.subkeys)
    return out


def _signed_header(h, repos: dict, imported: set) -> tuple[bool, str]:
    signer = h.signer()
    if not signer:
        return False, tr("the installed package carries no signature (a local build, or installed with --nosignature)")
    certs = repo_certs()
    pinned = signer.lower() in _pinned_ids(certs)
    if certs and header_verified(h, certs) is not None:
        # comprobada contra una llave fijada (las de los repositorios con gpgcheck; también v6 / RPMTAG_OPENPGP)
        return True, tr("signed with key {k} ({repos})", k=signer,
                        repos=", ".join(sorted(set(repos.get(signer) or []))[:3]) or "—")
    if signer in repos and pinned and header_verified(h, certs) is None:
        return False, tr("its signature claims key {k} but does not verify: the installed header was forged or "
                         "changed", k=signer)
    if signer in repos and signer[-8:] in imported:
        if not pinned:
            # revisión A4: sin la llave fijada todavía (antes de la primera pasada de pkgseal) no se puede comprobar:
            # «sin comprobar», nunca «falsificada»; se sigue como antes por el id de la llave
            return True, tr("signed with key {k} ({repos}); signature not checked yet (the key is not pinned)",
                            k=signer, repos=", ".join(sorted(set(repos[signer]))[:3]))
        return True, tr("signed with key {k} ({repos})", k=signer, repos=", ".join(sorted(set(repos[signer]))[:3]))
    if signer[-8:] in imported:
        return False, tr("signed with key {k}, imported by hand: no enabled repository with gpgcheck uses it", k=signer)
    return False, tr("signed with key {k}, which this system does not trust", k=signer)


# H12 (campo rc3): el paquete de Arx no lo firma un repositorio de la distribución, y sin el de Arx (ARX_FROM=release)
# su cabecera no se podía comprobar con ninguna llave fijada: «no se toma por intacto», en alto. Su prueba es la
# declaración firmada por su mantenedor (relsig): el resumen de la región inmutable de la cabecera de cada .rpm.
SELF_PKG = "arx"
SELF_TTL_S = 6 * 3600
_self_mem: dict = {}
_SELF_HW = [True]


def _self_statement(version: str):
    """(«found»|«absent»|«unknown», declaración). Solo lo que Pages contestó se recuerda (SELF_TTL_S); que no se pudiera
    preguntar se vuelve a intentar la vez siguiente."""
    import time

    from arx import relsig
    now = time.monotonic()
    hit = _self_mem.get(version)
    if hit is not None and 0 <= now - hit[0] < SELF_TTL_S:
        return hit[1]
    got = relsig.statement_status(version, fetch=True)
    if got[0] != "unknown":
        if len(_self_mem) > 16:
            _self_mem.clear()
        _self_mem[version] = (now, got)
    return got


def self_header(h) -> str | None:
    """La cabecera instalada de Arx contra la declaración firmada de su versión: «signed» (es la de un .rpm que la
    declaración nombra), «unsigned» (esa versión no tiene declaración: una candidata o una compilación propia) o None
    (la tiene y no es esta cabecera, o no se puede comprobar)."""
    from arx import relsig
    try:
        region, version = h.signed_region(), h.str("VERSION")
    except (AttributeError, rpmdb.HeaderError):
        return None
    if region is None or not version:
        return None
    # R2 (tercera revisión): el .rpm que publica Arx va firmado con la llave de su repositorio (la que Arx lleva
    # dentro): instalado desde la publicación, sin el repositorio de dnf, su cabecera se comprueba con ella
    try:   # S3 (cuarta revisión): solo sin llave del mantenedor fijada; con ella, manda su declaración
        from arx import repoindex
        if not relsig.enforced() and header_verified(h, certs=repoindex.certs()) is not None:
            return "signed"
    except Exception:  # noqa: BLE001
        pass
    status, st = _self_statement(version)
    if status == "absent":
        return "unsigned"   # A3 (revisión): solo si Pages dijo que esa versión no tiene declaración
    if st is None:
        return None
    parsed = relsig.parse_statement(st[0])
    try:
        keys = relsig.load_maintainers()
    except Exception:  # noqa: BLE001
        keys = []
    if parsed is None or not keys or relsig.verify_signature(parsed[1], st[1], keys, hardware=_SELF_HW[0]) is None:
        return None
    digest = hashlib.sha256(region).hexdigest()
    return "signed" if any(isinstance(a, dict) and a.get("header_sha256") == digest
                           for a in parsed[0]["artifacts"].values()) else None


# N8 (revisión): una candidata (una versión que su mantenedor no publicó) no tiene firma con la que comprobar su cabecera.
# Como el `.md5sums` de un .deb, se sella al primer uso: el resumen de su región firmada, en el estado de Arx y anotado en
# el registro encadenado (manda lo anotado). Sus ficheros se comparan con los digests de esa cabecera; una cabecera de la
# misma versión que ya no es la sellada es una cabecera reescrita.
SELF_SEAL = "self-rpm.json"
SEAL_KIND = "self_rpm_sealed"
_seal_mem: dict = {}


def _logged_seal(version: str) -> str | None:
    """El primer sello anotado de esa versión en el registro encadenado, o None."""
    from arx.modules import logchain, response
    if version in _seal_mem:
        return _seal_mem[version]
    try:
        recs = logchain.records(response._incidents_path(), (SEAL_KIND,), 32 * 1024 * 1024)
    except Exception:  # noqa: BLE001 - sin registro legible: la copia del estado
        return None
    got = next((str(r.get("sha256")) for r in recs if r.get("version") == version and r.get("sha256")), None)
    if got is not None:
        _seal_mem[version] = got
    return got


@serialized("rpmtrust")
def self_seal(h) -> str | None:
    """«same» (la cabecera instalada de Arx es la que se selló la primera vez que se vio esa versión), «sealed» (se
    sella ahora) o «changed» (otra cabecera para la misma versión, o una copia del sello que no es la anotada); None si
    la cabecera no se puede leer."""
    import time

    from arx import config
    from arx.i18n import tr
    try:
        region, version = h.signed_region(), h.str("VERSION")
    except (AttributeError, rpmdb.HeaderError):
        return None
    if region is None or not version:
        return None
    digest = hashlib.sha256(region).hexdigest()
    path = config.state_dir() / SELF_SEAL
    st = config.read_json(path, {}) or {}
    copy = st.get("sha256") if st.get("version") == version else None
    logged = _logged_seal(version)
    if logged is not None and copy is not None and logged != copy:
        return "changed"
    anchor = logged or copy
    if anchor is None:
        try:
            config.write_json(path, {"version": version, "sha256": digest, "at": int(time.time())})
            from arx.modules import response
            response.record({"kind": SEAL_KIND, "version": version, "sha256": digest,
                             "detail": tr("Arx sealed the rpm header of its build {ver}: its files are compared with "
                                          "it from now on", ver=version)})
            _seal_mem[version] = digest
        except Exception:  # noqa: BLE001 - sin poder sellar: no hay contra qué comparar todavía
            return None
        return "sealed"
    return "same" if anchor == digest else "changed"


def verify_package(pkg: str, root: str = "") -> tuple[list[str], list[str]] | None:
    """(cambiados, que faltan) de todas sus versiones instaladas; None si no se puede saber."""
    return verify_package_why(pkg, root)[0]


def verify_package_why(pkg: str, root: str = "") -> tuple[tuple[list[str], list[str]] | None, str | None]:
    """(lo de `verify_package`, por qué no se pudo probar): «unverified» si hay cabecera pero su firma no se comprobó
    (sus digests los escribe root: `rpm -V` leería esos mismos); «unreadable» si la base no se pudo leer. El de Arx,
    también con la declaración de su mantenedor (H12); «self_unsigned» si su versión no está publicada (una candidata):
    sus ficheros se comparan con la cabecera que Arx selló la primera vez (N8); «self_header_changed» si esa cabecera
    ya no es la sellada."""
    try:
        db = rpmdb.db()
        headers = db.headers_of(pkg.partition(":")[0]) if db else []
    except (rpmdb.NoAnswer, rpmdb.HeaderError):
        return None, "unreadable"
    if not headers:
        return None, "unreadable"
    unsure = [h for h in headers if header_verified(h) is None]
    cause = None
    if unsure:
        mine = [self_header(h) for h in unsure] if pkg.partition(":")[0] == SELF_PKG else [None]
        if "unsigned" in mine and all(m in ("signed", "unsigned") for m in mine):
            # A3 y N8 (revisión): una candidata: sus ficheros, contra la cabecera que Arx selló al verla por primera vez
            seals = [self_seal(h) for h, m in zip(unsure, mine) if m == "unsigned"]
            if any(x == "changed" for x in seals):
                return None, "self_header_changed"
            if any(x is None for x in seals):
                return None, "unverified"
            cause = "self_unsigned"
        elif not all(m == "signed" for m in mine):
            return None, "unverified"
    changed, missing = [], []

    def alt(path):   # revisión A3: solo cabeceras con firma comprobada pueden excusar un fichero que difiere
        d = rpmdb.db()
        return [o for o in (d.headers_listing(path) if d else []) if header_verified(o) is not None]
    try:
        for h in headers:
            c, m = rpmdb.verify(h, root=root, alt=alt)
            changed += [p for p in c if p not in changed]
            missing += [p for p in m if p not in missing]
    except (rpmdb.HeaderError, OSError):
        return None, "unreadable"
    return (changed, missing), cause


def intact(path: str, pkg: str, variants=None) -> bool | None:
    """¿El fichero es el que instaló rpm? None si ninguna versión instalada lo describe, no es un fichero regular o
    no se puede leer la base: lo que no se puede probar nunca es «cambiado»."""
    wanted = set(variants(path) if variants else [path])
    try:
        for h in _headers(pkg):
            algo = h.digest_algo()
            for f in h.files():
                if f.path in wanted and f.digest:
                    if header_verified(h) is None:
                        return None   # 0.1.2 (L3-1): digests sin firma comprobada no prueban nada
                    if not f.vflags & rpmdb.VERIFY_DIGEST:
                        return None  # %verify(not md5): el paquete no promete su contenido
                    current = rpmdb._digest(path, algo)
                    if current is None:
                        return None
                    if current != f.digest and f.state != 0:
                        # revisión A3: FILESTATES no se cree; vale si otra cabecera firmada describe lo que hay
                        d = rpmdb.db()
                        for o in (d.headers_listing(f.path) if d else []):
                            if o is h or header_verified(o) is None:
                                continue
                            if any(g.path == f.path and g.state == 0 and g.digest
                                   and rpmdb._digest(path, o.digest_algo()) == g.digest for g in o.files()):
                                return True
                    return current == f.digest
    except (rpmdb.HeaderError, OSError):
        return None
    return None


def mode_shipped(path: str, pkg: str, variants=None) -> bool | None:
    """¿Los permisos del fichero, con sus bits SUID y SGID, son los de la cabecera firmada de su paquete? None si no se sabe."""
    wanted = set(variants(path) if variants else [path])
    try:
        now = os.lstat(path).st_mode & 0o7777
        for h in _headers(pkg):
            for f in h.files():
                if f.path in wanted and f.digest:
                    return None if header_verified(h) is None else (f.mode & 0o7777) == now
    except (rpmdb.HeaderError, OSError):
        return None
    return None


def expected_digests(path: str, pkg: str, variants=None) -> set[tuple[str, str]] | None:
    """{(algoritmo, resumen)} que las cabeceras firmadas instaladas dicen de ese fichero; None si ninguna lo dice o su
    firma no se comprobó (como `intact`, sin leer el fichero)."""
    wanted = set(variants(path) if variants else [path])
    out: set[tuple[str, str]] = set()
    try:
        for h in _headers(pkg):
            algo = h.digest_algo()
            for f in h.files():
                if f.path in wanted and f.digest and f.vflags & rpmdb.VERIFY_DIGEST and f.state == 0 \
                        and header_verified(h) is not None:
                    out.add((algo, f.digest))
    except (rpmdb.HeaderError, OSError):
        return None
    return out or None


# ── pruebas de confianza de una versión instalada (trust.assess en un host rpm) ─
def installed_at(pkg: str):
    """Cuándo se instaló (INSTALLTIME de la cabecera), o None."""
    from datetime import datetime, timezone
    times = [t for t in (h.int("INSTALLTIME") for h in _headers(pkg)) if t]
    return datetime.fromtimestamp(max(times), timezone.utc) if times else None


def scripts(pkg: str) -> dict[str, str]:
    """Los scriptlets de la versión instalada más reciente."""
    headers = sorted(_headers(pkg), key=lambda h: h.int("INSTALLTIME") or 0)
    try:
        return headers[-1].scripts() if headers else {}
    except rpmdb.HeaderError:
        return {}


def official_copy(pkg: str, version: str, arch: str, workdir: str, run) -> str | None:
    """Baja el .rpm oficial de esa versión con dnf (que no confía en nada que no venga de un repositorio) y comprueba
    su firma con rpmkeys. Devuelve la ruta, o None si no se pudo."""
    name = pkg.partition(":")[0]
    nevra = f"{name}-{version.split(':')[-1]}.{arch}"
    rc, _ = run(workdir, ["dnf", "-q", "download", "--destdir", workdir, nevra])
    files = [n for n in os.listdir(workdir) if n.endswith(".rpm")]
    if rc != 0 or len(files) != 1:
        return None
    # con un nombre fijo: el que trae el repositorio sale en la salida de rpmkeys (un «x signatures OK.rpm» pasaría)
    path = os.path.join(workdir, "official.rpm")
    try:
        os.rename(os.path.join(workdir, files[0]), path)
    except OSError:
        return None
    rc, out = run(workdir, ["rpmkeys", "--checksig", path])
    if rc != 0 or not re.search(r"\b(digests\s+)?signatures\s+OK\b", out):
        return None
    return path


def compare_with_official(rpm_path: str, budget_s: float = 240.0) -> tuple[list[str], int, bool]:
    """(lo que difiere, cuántos comparados, completo) entre lo instalado y los digests de la cabecera FIRMADA del
    paquete oficial (la referencia, no la base local)."""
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
