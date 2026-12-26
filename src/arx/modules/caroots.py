"""Arx · caroots: qué autoridades de certificación acepta este servidor

Quien está en la lista de raíces puede firmar un certificado para cualquier nombre, y todo lo que hable TLS desde aquí
(apt, pip, git, un pago) lo dará por bueno. Se mira por significado y no por fichero: `ca-certificates.crt` se rehace
con cada actualización y no dice nada; lo que cuenta es QUÉ autoridad hay ahora que antes no había, de quién dice ser,
hasta cuándo, y quién la puso.

De dónde: los directorios de donde se compone la lista (/usr/local/share/ca-certificates, /etc/pki/ca-trust/source,
/etc/ca-certificates/trust-source), la lista ya compuesta, los enlaces por resumen de /etc/ssl/certs (los que consulta
OpenSSL) y los almacenes de Java (JKS y PKCS#12).

Cada autoridad nueva se juzga una vez:

  · está en un fichero intacto de un paquete de un repositorio firmado (ca-certificates): se incorpora, sin decirlo;
  · la trae un paquete que no es de un repositorio firmado, o se escribió durante una instalación: media;
  · la escribió la sesión de una cuenta de Arx con su ventana de trabajo abierta: leve, una vez, con la cuenta;
  · nada de eso: alta.

Un certificado de confianza que no es una autoridad (el autofirmado de un servicio) solo suplanta sus propios nombres:
medio, y nada si son los de este servidor. Un almacén de Java que aparece entero (un JDK recién puesto) no cambia en
quién confían los que ya había: leve, una vez.

Coste: un `stat` por directorio y por fichero propio en cada barrido; se vuelve a leer lo que cambió, y todo cada hora.
"""
from __future__ import annotations

import base64
import binascii
import glob
import hashlib
import os
import re
import socket
import stat as statmod
import struct
import time
from datetime import datetime, timezone
from urllib.parse import unquote_to_bytes

from arx import runcmd
from arx.i18n import tr
from arx.modules import fusefence, statsig

SET = "ca_roots"
SOURCES = ("/usr/local/share/ca-certificates", "/etc/pki/ca-trust/source", "/etc/ca-certificates/trust-source")
DENIED = ("blocklist", "blacklist")                  # lo que hay ahí se niega, no se acepta
BUNDLES = ("/etc/ssl/certs/ca-certificates.crt", "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
           "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ca-certificates/extracted/tls-ca-bundle.pem")
HASHED = ("/etc/ssl/certs",)
JAVA = ("/etc/ssl/certs/java/cacerts", "/etc/pki/ca-trust/extracted/java/cacerts",
        "/etc/ca-certificates/extracted/java-cacerts.jks", "/usr/lib/jvm/*/lib/security/cacerts",
        "/usr/lib/jvm/*/jre/lib/security/cacerts", "/usr/java/*/lib/security/cacerts", "/opt/*/lib/security/cacerts",
        "/opt/*/jre/lib/security/cacerts")
PACKAGED = ("/usr/share/ca-certificates", "/usr/share/pki/ca-trust-source")   # lo que traen los paquetes
FULL_S = 3600.0
FILES_MAX, FILE_MAX, DEPTH = 2000, 8 << 20, 3
WAIT_S = 90.0                # lo que se espera a que cierre una instalación o llegue el registro de quién escribió
SPOKEN = 6                   # autoridades que se nombran una a una; de ahí en adelante, juntas
_HASH_LINK = re.compile(r"[0-9a-f]{8}\.\d{1,3}")
_PEM = re.compile(rb"-----BEGIN (?:TRUSTED |X509 )?CERTIFICATE-----([A-Za-z0-9+/=\s]+)-----END ")
_P11 = re.compile(rb'^value: "((?:%[0-9a-fA-F]{2}|[^"%\n])+)"', re.M)

HOSTS, RESOLV = "/etc/hosts", "/etc/resolv.conf"
_state: dict = {"quick": None, "full": 0.0, "seen": {}, "bad": {}, "gone": {}, "verdict": {}, "wait": {}, "names": {}}
_files: dict = {}            # {ruta: (firma, [certificados] | None)}


# ── el certificado ───────────────────────────────────────────────────────────
def _tlv(b: bytes, i: int, end: int) -> tuple[int, int, int]:
    """(etiqueta, inicio del contenido, fin) del elemento DER en `i`. ValueError si no cabe."""
    if i + 2 > end:
        raise ValueError("der")
    tag, n = b[i], b[i + 1]
    i += 2
    if n & 0x80:
        k = n & 0x7F
        if not 1 <= k <= 4 or i + k > end:
            raise ValueError("der")
        n = int.from_bytes(b[i:i + k], "big")
        i += k
    if i + n > end:
        raise ValueError("der")
    return tag, i, i + n


def _kids(b: bytes, i: int, end: int) -> list[tuple[int, int, int]]:
    out = []
    while i < end:
        t = _tlv(b, i, end)
        out.append(t)
        i = t[2]
    return out


_NAMES = {b"\x55\x04\x03": "CN", b"\x55\x04\x0a": "O", b"\x55\x04\x0b": "OU"}


def _name(b: bytes, s: int, e: int) -> str:
    got: dict[str, str] = {}
    for _t, rs, re_ in _kids(b, s, e):
        for _t2, as_, ae in _kids(b, rs, re_):
            kv = _kids(b, as_, ae)
            if len(kv) == 2 and (key := _NAMES.get(b[kv[0][1]:kv[0][2]])):
                raw = b[kv[1][1]:kv[1][2]]
                text = raw.decode("utf-16-be" if kv[1][0] == 0x1E else "utf-8", "replace")
                got.setdefault(key, "".join(c if c.isprintable() else "?" for c in text)[:80])
    cn, org = got.get("CN") or got.get("OU"), got.get("O")
    return f"{cn} ({org})" if cn and org and org not in cn else cn or org or "?"


def _when(b: bytes, tag: int, s: int, e: int) -> float | None:
    text = b[s:e].decode("ascii", "replace").rstrip("Z")
    if tag == 0x17 and len(text) >= 10:
        text = ("19" if text[:2] >= "50" else "20") + text
    try:
        return datetime.strptime(text[:14].ljust(14, "0"), "%Y%m%d%H%M%S").replace(tzinfo=timezone.utc).timestamp()
    except ValueError:
        return None


def parse(der: bytes) -> dict | None:
    """Lo que dice un certificado: huella, de quién es, quién lo firmó, hasta cuándo y si es una autoridad."""
    try:
        _t, s, e = _tlv(der, 0, len(der))
        der = der[:e]
        tbs = _kids(der, s, e)[0]
        parts = _kids(der, tbs[1], tbs[2])
        v3 = parts[0][0] == 0xA0
        parts = parts[1:] if v3 else parts
        issuer, dates, subject = parts[2], _kids(der, parts[3][1], parts[3][2]), parts[4]
        same = der[issuer[1]:issuer[2]] == der[subject[1]:subject[2]]
        ca, dns = None, []
        for tag, xs, xe in parts[6:]:
            if tag != 0xA3:
                continue
            for _t2, es, ee in _kids(der, *_kids(der, xs, xe)[0][1:]):
                ext = _kids(der, es, ee)
                oid, val = der[ext[0][1]:ext[0][2]], ext[-1]
                if oid == b"\x55\x1d\x13":                     # basicConstraints
                    inner = _kids(der, *_tlv(der, val[1], val[2])[1:])
                    ca = bool(inner and inner[0][0] == 1 and der[inner[0][1]] != 0)
                elif oid == b"\x55\x1d\x11":                   # los nombres para los que vale
                    dns = [der[a:z].decode("ascii", "replace")[:120] for t, a, z in
                           _kids(der, *_tlv(der, val[1], val[2])[1:]) if t == 0x82][:20]
        return {"fp": hashlib.sha256(der).hexdigest(), "name": _name(der, *subject[1:]), "issuer": _name(der, *issuer[1:]),
                "until": _when(der, *dates[1]), "ca": same if ca is None else ca, "self": same, "dns": dns}
    except (ValueError, IndexError):
        return None


# ── los almacenes ────────────────────────────────────────────────────────────
def _jks(b: bytes) -> list[bytes]:
    """Los certificados de confianza de un almacén JKS."""
    out, i = [], 12
    version, count = struct.unpack_from(">II", b, 4)
    for _ in range(min(count, 5000)):
        kind, n = struct.unpack_from(">IH", b, i)
        i += 6 + n + 8
        chain = 1
        if kind == 1:                                          # una llave privada con su cadena: no da confianza
            i += 4 + struct.unpack_from(">I", b, i)[0]
            chain = struct.unpack_from(">I", b, i)[0]
            i += 4
        elif kind != 2:
            raise ValueError("jks")
        for _c in range(chain):
            if version == 2:
                i += 2 + struct.unpack_from(">H", b, i)[0]
            size = struct.unpack_from(">I", b, i)[0]
            i += 4
            if i + size > len(b):
                raise ValueError("jks")
            if kind == 2:
                out.append(b[i:i + size])
            i += size
    return out


_CERT_BAG = bytes.fromhex("2a864886f70d01091601")
_ENCRYPTED = bytes.fromhex("06092a864886f70d010706")


def _pkcs12(b: bytes) -> list[bytes]:
    """Los certificados de un PKCS#12 que no van cifrados (así los guarda Java desde la versión 18)."""
    out: list[bytes] = []

    def walk(s: int, e: int, depth: int) -> None:
        kids = _kids(b, s, e)
        if len(kids) == 2 and kids[0][0] == 6 and b[kids[0][1]:kids[0][2]] == _CERT_BAG:
            _t, vs, ve = _tlv(b, kids[1][1], kids[1][2])
            out.append(b[vs:ve])
            return
        for tag, ks, ke in kids:
            if tag & 0x20 and depth < 24:
                walk(ks, ke, depth + 1)
            elif tag == 4 and ke - ks > 64 and b[ks] == 0x30 and depth < 24:
                try:
                    walk(ks, ke, depth + 1)
                except ValueError:
                    pass                                        # bytes que no son DER

    walk(0, len(b), 0)
    return out


def _openssl(path: str) -> list[bytes] | None:
    """Los de un PKCS#12 cifrado con la clave que todo el mundo usa para este almacén; None si no se abre con ella."""
    for extra in ([], ["-legacy"]):
        out = runcmd.output(["openssl", "pkcs12", "-in", path, "-passin", "pass:changeit", "-nokeys", *extra],
                            timeout=15, need_binary=True)
        if out and "BEGIN CERTIFICATE" in out:
            return _texts(out.encode())
    return None


def _texts(b: bytes) -> list[bytes]:
    out = []
    for m in _PEM.finditer(b):
        try:
            out.append(base64.b64decode(b"".join(m.group(1).split())))
        except (binascii.Error, ValueError):
            pass
    out += [d for m in _P11.finditer(b) if (d := unquote_to_bytes(m.group(1)))[:1] == b"\x30"]
    return out


def read(path: str, java: bool = False) -> list[dict] | None:
    """Los certificados que hay en un fichero; None si es un almacén que no se pudo leer."""
    fd = fusefence.safe_open(path)
    if fd is None:
        return []
    try:
        st = os.fstat(fd)
        if not statmod.S_ISREG(st.st_mode) or st.st_size > FILE_MAX:
            return None if java else []
        sig = statsig.sig(st)
        hit = _files.get(path)
        if hit and hit[0] == sig:
            return hit[1]
        with os.fdopen(os.dup(fd), "rb") as f:
            data = f.read(FILE_MAX + 1)
    except OSError:
        return None if java else []
    finally:
        os.close(fd)
    ders: list[bytes] | None
    try:
        if data[:4] == b"\xfe\xed\xfe\xed":
            ders = _jks(data)
        elif b"-----BEGIN" in data or b"[p11-kit-object" in data:
            ders = _texts(data)
        elif java:
            ders = _pkcs12(data)
            if not ders and _ENCRYPTED in data:
                ders = _openssl(path)
        else:
            ders = [data] if data[:1] == b"\x30" else []
    except (ValueError, struct.error, IndexError):
        ders = None if java else []
    got = None if ders is None else [c for d in ders if (c := parse(d))]
    if len(_files) > 4 * FILES_MAX:
        _files.clear()
    _files[path] = (sig, got)
    return got


# ── qué se acepta ahora ──────────────────────────────────────────────────────
def _walk(top: str) -> tuple[list[str], list[str]]:
    dirs, files, todo = [], [], [(top, 0)]
    while todo:
        d, depth = todo.pop()
        try:
            with os.scandir(d) as it:
                entries = sorted(it, key=lambda e: e.name)[:FILES_MAX]
        except OSError:
            continue
        dirs.append(d)
        for e in entries:
            if e.is_dir(follow_symlinks=False):
                if depth < DEPTH and e.name not in DENIED:
                    todo.append((e.path, depth + 1))
            elif len(files) < FILES_MAX:
                files.append(e.path)
    return dirs, files


def _stores() -> list[str]:
    seen, out = set(), []
    for pat in JAVA:
        for p in sorted(glob.glob(pat)) if "*" in pat else [pat]:
            real = os.path.realpath(p)
            if real not in seen and os.path.isfile(real):
                seen.add(real)
                out.append(real)
    return out[:64]


def _sig(paths) -> tuple:
    out = []
    for p in paths:
        st = fusefence.safe_stat(p)
        out.append((p, statsig.sig(st) if st else None))
    return tuple(out)


def _quick(stores: list[str]) -> tuple:
    """Lo barato de cada barrido: los directorios, lo que hay en los propios y las listas compuestas."""
    paths: list[str] = []
    for top in SOURCES:
        dirs, files = _walk(top)
        paths += dirs + files
    return _sig([*paths, *BUNDLES, *HASHED, *stores])


def look(stores: list[str]) -> tuple[dict[str, dict], dict[str, tuple]]:
    """({huella: {…certificado, `paths`}}, {almacén ilegible: su firma})."""
    seen: dict[str, dict] = {}
    bad: dict[str, tuple] = {}

    def add(path: str, certs: list[dict] | None, java: bool = False) -> None:
        if certs is None:
            bad[path] = _sig([path])
            return
        for c in certs:
            if not c["ca"] and not c["self"]:
                continue                                        # un certificado intermedio o de servidor suelto: no da confianza
            cur = seen.setdefault(c["fp"], {**c, "paths": [], "only_java": True})
            if path not in cur["paths"] and len(cur["paths"]) < 12:
                cur["paths"].append(path)
            cur["only_java"] = cur["only_java"] and java

    for top in SOURCES:
        for p in _walk(top)[1]:
            add(p, read(p))
    done = set()
    for p in BUNDLES:
        real = os.path.realpath(p)
        if real not in done:
            done.add(real)
            add(p, read(p))
    for d in HASHED:
        try:
            names = sorted(os.listdir(d))
        except OSError:
            continue
        for n in [n for n in names if _HASH_LINK.fullmatch(n)][:FILES_MAX]:
            real = os.path.realpath(f"{d}/{n}")
            if real not in done:
                done.add(real)
                add(real, read(real))
    for p in stores:
        add(p, read(p, java=True), java=True)
    return seen, bad


# ── quién la puso ────────────────────────────────────────────────────────────
def _packaged(fps: set[str]) -> dict[str, list[str]]:
    """{huella: ficheros de los directorios de los paquetes que la llevan}."""
    out: dict[str, list[str]] = {}
    for top in PACKAGED:
        for p in _walk(top)[1]:
            for c in read(p) or []:
                if c["fp"] in fps:
                    out.setdefault(c["fp"], []).append(p)
    return out


def _ctime(path: str) -> float | None:
    st = fusefence.safe_stat(path)
    return st.st_ctime if st else None


def _own_file(paths: list[str]) -> list[str]:
    """Los ficheros donde alguien la puso: no las listas que se componen a partir de ellos."""
    made = {*BUNDLES, *(os.path.realpath(b) for b in BUNDLES), *JAVA[:3]}
    return [p for p in paths if p not in made] or paths


def _window(paths: list[str]) -> dict | None:
    """La ventana de trabajo de la cuenta de Arx cuya sesión escribió uno de esos ficheros; {} si puede haberla y aún
    no se sabe (el registro de quién escribió llega después)."""
    from arx.modules import sensors, workwin
    wins = [w for w in workwin.windows() or [] if isinstance(w.get("since"), (int, float))]
    maybe = None
    for p in paths:
        at = _ctime(p)
        near = [w for w in wins if at and w["since"] <= at <= float(w.get("until") or 0) + 1]
        if not near:
            continue
        maybe = {}
        for who in reversed(sensors.authors_of(p)):
            for w in near:
                if (str(who.get("auid")), str(who.get("ses"))) == (str(w.get("loginuid")), str(w.get("ses"))) and \
                        w["since"] <= float(who.get("at") or 0) <= float(w.get("until") or 0) + 1:
                    return w
            break                                               # solo cuenta quien escribió lo que hay ahora
    return maybe


def _writer(paths: list[str]) -> str | None:
    from arx.modules import sensors
    for p in paths:
        who = sensors.authors_of(p)
        if who:
            return str(who[-1].get("exe") or "") or None
    return None


def origin(c: dict, packaged: dict[str, list[str]]) -> tuple[str, str | None]:
    """(`package`, nombre) si la trae un paquete firmado; (`unsigned`, nombre) si uno que no; (`window`, cuenta);
    (`wait`, None) si todavía no se puede decir; (`unknown`, None)."""
    from arx.modules import pkgdb, pkgtx, provenance
    unsigned = None
    own = _own_file(c["paths"])
    for p in dict.fromkeys([*packaged.get(c["fp"], ()), *own]):
        pkg = pkgdb.owner(p)
        if not pkg or p in BUNDLES:
            continue
        whole = provenance.intact(p, pkg)
        if whole and pkgtx.verified_owner(p):
            return "package", pkg
        if whole is not False:
            unsigned = unsigned or pkg
    if pkgtx.open_now():
        return "wait", None
    if unsigned:
        return "unsigned", unsigned
    w = _window(own)
    if w:
        return "window", str(w.get("account") or "?")
    times = [t for p in own if (t := _ctime(p))]
    for name, ws in pkgtx.windows().items():
        if any(x.get("t1") and x["t0"] <= int(t) <= x["t1"] + 1 for x in ws for t in times):
            return "unsigned", name
    return ("wait" if w == {} else "unknown"), None


# ── lo que se dice ───────────────────────────────────────────────────────────
def _label(c: dict) -> str:
    until = time.strftime("%Y-%m-%d", time.gmtime(c["until"])) if c.get("until") else "?"
    return tr("{name}, valid until {until}", name=c["name"], until=until)


def _text(path: str) -> str:
    fd = fusefence.safe_open(path)
    if fd is None:
        return ""
    try:
        return os.read(fd, 1 << 18).decode("utf-8", "replace")
    except OSError:
        return ""
    finally:
        os.close(fd)


def _own_names() -> set[str]:
    """Cómo se llama este servidor, también con su dominio (lo que contesta `hostname -f`): el de /etc/hosts y los dominios de
    resolv.conf. Se leen de ahí: preguntarlo pararía el barrido mientras no conteste el DNS, y la respuesta sería de otro.
    Solo cuentan los nombres que empiezan por el suyo."""
    host = socket.gethostname().lower()
    short = host.split(".")[0]
    names = {host, short, "localhost", *(f"{short}.{d}" for d in ("local", "localdomain", "lan"))}
    for path, wanted in ((HOSTS, None), (RESOLV, ("search", "domain"))):
        for line in _text(path).split("\n"):
            words = line.split("#", 1)[0].lower().split()
            if wanted is None:
                names |= {w for w in words[1:] if short and w.split(".")[0] == short}
            elif words and words[0] in wanted:
                names |= {f"{short}.{w.strip('.')}" for w in words[1:]}
    return names


def _ours(c: dict) -> bool:
    """El certificado autofirmado de este mismo servidor: solo se suplantaría a sí mismo."""
    names = {n.lower() for n in c["dns"]} or {c["name"].split(" (")[0].lower()}
    return names <= _own_names()


def _finding(c: dict, how: str, who: str | None) -> dict:
    where = _own_file(c["paths"])[0]
    short = c["fp"][:16]
    if not c["ca"]:
        sev, text = "med", tr("this server now trusts the self-signed certificate {ca}, in {path} (SHA-256 {fp}…)",
                              ca=_label(c), path=where, fp=short)
        why = tr("it is not an authority: it only vouches for its own names ({names})",
                 names=", ".join(c["dns"][:5]) or c["name"])
    else:
        sev = "high"
        text = tr("this server now trusts a new certificate authority: {ca}, in {path} (SHA-256 {fp}…)",
                  ca=_label(c), path=where, fp=short)
        why = tr("whoever holds the key of a trusted authority can sign a certificate for any name, and programs here "
                 "(package managers, git, payment clients) will accept it without a warning")
    if how == "window":
        sev, note = "low", tr("added by {account} in a work window", account=who)
    elif how == "unsigned":
        sev, note = "med", tr("the package {pkg} brought it, and it does not come from a signed repository, or it was "
                              "written while it was being installed", pkg=who)
    else:
        exe = _writer([where])
        note = tr("no package brought it and no work window covers it") + \
            (tr(" (written by {exe})", exe=exe) if exe else "")
    if c.get("until") and c["until"] < time.time():
        sev, note = "low", note + "; " + tr("it has already expired")
    return {"sev": sev, "kind": "ca_root_new", "set": SET, "item": c["fp"], "detail": text, "why": f"{why}; {note}",
            "target": {"path": where, "fingerprint": c["fp"], "name": c["name"]}, "fp_key": f"ca_root_new|{c['fp']}"}


def _store_finding(path: str, certs: list[dict]) -> dict:
    names = ", ".join(c["name"] for c in certs[:SPOKEN])
    return {"sev": "low", "kind": "ca_root_new", "detail": tr(
        "a Java trust store that was not there before, {path}, accepts {n} authorities this server's own list does not "
        "have: {names}", path=path, n=len(certs), names=names),
        "why": tr("only the programs that run with that Java use it; what it already brought is taken as its normal "
                  "list, and what is added later is reported one by one"),
        "target": {"path": path}, "fp_key": f"ca_root_new|store|{path}"}


def _bad_finding(path: str) -> dict:
    return {"sev": "med", "kind": "ca_root_new", "set": SET, "item": f"unread:{path}", "detail": tr(
        "the Java trust store {path} changed and Arx can no longer read which authorities it accepts", path=path),
        "why": tr("its password is not the usual one or its format is not known; list it with  keytool -list -cacerts "
                  " and compare"),
        "target": {"path": path}, "fp_key": f"ca_root_new|unread|{path}"}


def _gone_finding(names: list[str]) -> dict:
    return {"sev": "low", "kind": "ca_root_gone", "detail": tr(
        "this server no longer trusts {n} certificate authority(ies) it used to: {names}", n=len(names),
        names=", ".join(names[:SPOKEN])),
        "why": tr("no package update did it; programs that relied on them will reject those certificates"),
        "target": {}, "fp_key": "ca_root_gone|" + hashlib.sha256("|".join(sorted(names)).encode("utf-8", "surrogateescape")).hexdigest()[:16]}


def _adopted(seen: dict) -> list[dict]:
    """Lo que ya había al empezar a mirar es lo normal; lo que no trae ningún paquete se nombra una vez."""
    packaged = _packaged(set(seen))
    own = sorted(c["name"] for fp, c in seen.items() if c["ca"] and not c["only_java"] and fp not in packaged)
    if not own or not packaged:
        return []
    return [{"sev": "info", "kind": "ca_root_new", "detail": tr(
        "{n} certificate authority(ies) that no package brought were already trusted here and count as normal: {names}",
        n=len(own), names=", ".join(own[:SPOKEN])),
        "why": tr("an organisation's own authority is usual; one that nobody recognises is worth removing"),
        "target": {}, "fp_key": "ca_root_new|adopted"}]


# ── el barrido ───────────────────────────────────────────────────────────────
def _by_package(now: float) -> bool:
    """¿Ha pasado hace poco una instalación o actualización? (lo que quita una actualización de la lista no se cuenta)"""
    from arx.modules import pkgtx
    return pkgtx.open_now() or any(now - float(w.get("t1") or w.get("t0") or 0) < 2 * FULL_S
                                   for ws in pkgtx.windows().values() for w in ws)


def sweep(base: dict, sets: dict) -> list[dict]:
    from arx.modules import baseline, sensors
    if not sensors._is_root():
        return []
    learning = not (base.get("meta") or {}).get("sealed")
    known = sets.get(SET)
    now = time.monotonic()
    stores = _stores()
    quick = _quick(stores)
    if quick != _state["quick"] or now - _state["full"] >= FULL_S or _state["quick"] is None:
        _state["seen"], _state["bad"] = look(stores)
        _state.update(quick=quick, full=now)
    seen, bad = _state["seen"], _state["bad"]
    marks = {f"store:{p}" for p in stores}
    if known is None or learning:
        items = {*seen, *marks, *(f"unread:{p}" for p in bad)}
        if known is None:
            baseline.adopt_items(SET, sorted(items))
            return _adopted(seen)
        baseline.update_items(SET, add=sorted(items - set(known)))
        return []
    return _judge(set(known), seen, bad, marks, now)


def _judge(known: set[str], seen: dict, bad: dict, marks: set[str], now: float) -> list[dict]:
    from arx.modules import baseline
    out, add, drop = [], set(), set()
    fresh_stores = marks - known
    for mark in sorted(fresh_stores):
        path = mark[6:]
        # dos almacenes puestos a la vez (el del paquete y el de una aplicación) traen casi lo mismo: cada uno dice lo suyo. Una
        # autoridad que está además en un sitio ya conocido se juzga abajo, por ese sitio
        mine = [c for fp, c in seen.items() if c["only_java"] and path in c["paths"] and fp not in known
                and all(f"store:{p}" in fresh_stores for p in c["paths"])]
        if mine:
            out.append(_store_finding(path, mine))
            add |= {c["fp"] for c in mine}
        add |= {mark, *([f"unread:{path}"] if path in bad else [])}
    new = {fp: c for fp, c in seen.items() if fp not in known and fp not in add}
    todo = {fp for fp in new if fp not in _state["verdict"]}
    packaged = _packaged(todo) if todo else {}
    for fp, c in sorted(new.items()):
        if fp in todo:
            how, who = origin(c, packaged)
            if how == "wait":
                if now - _state["wait"].setdefault(fp, now) < WAIT_S:
                    continue
                how = "unknown"
            _state["wait"].pop(fp, None)
            if how == "package" or (not c["ca"] and _ours(c)):
                add.add(fp)
                continue
            found = _finding(c, how, who)
            if how == "window":                                 # se dice una vez, con la cuenta, y es de la base
                add.add(fp)
                out.append(found)
                continue
            _state["verdict"][fp] = found
        out.append(_state["verdict"][fp])
    for fp in [fp for fp in _state["verdict"] if fp not in new]:
        _state["verdict"].pop(fp, None)                         # aceptada o retirada
    out += [_bad_finding(p) for p in bad if f"unread:{p}" not in known | add]
    # lo que ya no está, visto dos veces seguidas: una lista a medio escribir no es una retirada
    gone = {i for i in known if len(i) == 64 and i not in seen} | \
           {i for i in known if i.startswith("store:") and i not in marks} | \
           {i for i in known if i.startswith("unread:") and i[7:] not in bad}
    if gone:
        drop = {i for i in gone if now - _state["gone"].setdefault(i, now) >= 60}
        names = [_state["names"].get(i, i[:16]) for i in sorted(drop) if len(i) == 64] if drop else []
        if names and not bad and not _by_package(time.time()):
            out.append(_gone_finding(names))
    _state["gone"] = {i: t for i, t in _state["gone"].items() if i in gone and i not in drop}
    _state["names"] = {fp: c["name"] for fp, c in seen.items()} | \
                      {i: _state.get("names", {}).get(i, i[:16]) for i in _state["gone"] if len(i) == 64}
    if add or drop:
        baseline.update_items(SET, add=sorted(add), remove=sorted(drop))
    return out
