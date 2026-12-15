"""Arx · relsig: la declaración de publicación firmada por el mantenedor, fuera de GitHub (0.1.2 · lim-confianza, L3-4).

Límite que cierra: GitHub era el punto único. Quien se hiciera con la cuenta (o con un token) aprobaba él mismo el
environment de publicación (el revisor obligatorio es la misma persona), la CI firmaba con la subclave del repositorio y
apt/dnf instalaban lo que fuera en todos los servidores.

La regla de las dos personas con una sola persona (y sin confiar en GitHub para la segunda): además de la firma de la CI,
cada versión estable lleva una DECLARACIÓN (`release.json`) con los resúmenes de lo que se publica, firmada por el
mantenedor con una llave FIDO2 (`ssh-keygen -Y sign -n arx-release`, sk-ssh-ed25519: cada firma exige TOCAR la llave
física; la privada no sale de ella). Como el paquete es reproducible, el mantenedor lo construye en su máquina desde el
commit etiquetado y firma lo que él mismo calculó: no lo que le enseñe GitHub.

  · la CI no publica una versión cuya declaración no verifique con las llaves del mantenedor de la versión ANTERIOR
    (cambiar las llaves en el mismo tag no autoriza nada) ni cuyos resúmenes no sean los de lo que ella construyó;
  · cada Arx instalado lleva las llaves del mantenedor (`/usr/lib/arx/keys/maintainers`) y no deja instalar sobre sí un
    Arx cuya declaración no verifique (dpkg-guard antes de desempaquetar; el guardián antes de apartarse): ni con la
    cuenta de GitHub, ni con la subclave de la CI, ni con un .deb fabricado a mano;
  · cambiar las llaves del mantenedor exige una declaración de rotación firmada por una llave vigente (como la raíz de
    TUF): el fichero nuevo de llaves solo cuenta si lo firma una de las de antes.

Resúmenes que no cambian al firmar: del .deb, el de sus miembros (sin los `_arx*` que se añaden después: deb(5)); del
.rpm, el de la región inmutable de su cabecera y el del contenido (la firma de rpmsign va fuera de ambos).
"""
from __future__ import annotations

import hashlib
import json
import os
import re

NAMESPACE = "arx-release"
CTX = "arx-release-v1"
ROTATION_CTX = "arx-maintainers-v1"
MAINTAINERS = "/usr/lib/arx/keys/maintainers"
MAX_STATEMENT = 256 * 1024
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


def canonical(obj: dict) -> bytes:
    return json.dumps(obj, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode("ascii")


# ── las llaves del mantenedor (formato allowed_signers sin principal: «tipo base64 [comentario]») ──
def read_maintainers(text: str) -> list[str]:
    """Los base64 de las llaves del fichero (solo las que sshsig sabe verificar)."""
    from arx import sshsig
    out = []
    for line in (text or "").splitlines():
        parts = line.split("#", 1)[0].split()
        if len(parts) >= 2 and parts[0] in sshsig.KEY_TYPES:
            out.append(parts[1])
    return out


def load_maintainers(path: str | None = None) -> list[str]:
    try:
        with open(path or MAINTAINERS, encoding="ascii", errors="replace") as f:
            return read_maintainers(f.read(64 * 1024))
    except OSError:
        return []


def enforced(path: str | None = None) -> bool:
    """Las declaraciones se exigen en cuanto el paquete instalado trae al menos una llave del mantenedor."""
    return bool(load_maintainers(path))


def verify_signature(message: bytes, signature: str, keys: list[str], namespace: str = NAMESPACE,
                     hardware: bool = True) -> str | None:
    """La llave (base64) con que se firmó `message`, o None. `hardware`: solo valen llaves FIDO2 con toque."""
    from arx import sshsig
    for k in keys:
        ok, _why, info = sshsig.verify(signature, message, k, namespace)
        if ok and (info.get("hardware") or not hardware):
            return k
    return None


def rotate_ok(new_text: str, sig_text: str, current_keys: list[str], hardware: bool = True) -> bool:
    """¿El fichero de llaves nuevo lo firmó una llave vigente? (contexto propio: una declaración de versión no vale)"""
    msg = canonical({"ctx": ROTATION_CTX, "sha256": hashlib.sha256(new_text.encode()).hexdigest()})
    return verify_signature(msg, sig_text, current_keys, hardware=hardware) is not None


# ── resúmenes estables de los artefactos ──────────────────────────────────────
def deb_digest(path: str) -> str | None:
    """sha256 de los miembros del .deb (nombre, tamaño y contenido), sin los `_…` que se añaden tras firmar."""
    try:
        with open(path, "rb") as f:
            if f.read(8) != b"!<arch>\n":
                return None
            h = hashlib.sha256(b"arx-deb-v1")
            while True:
                hdr = f.read(60)
                if not hdr:
                    break
                if len(hdr) < 60 or hdr[58:60] != b"`\n":
                    return None
                name = hdr[:16].decode("ascii", "replace").strip().rstrip("/")
                size = int(hdr[48:58].decode("ascii").strip() or "0")
                data = f.read(size)
                if len(data) != size:
                    return None
                if size % 2:
                    f.read(1)
                if name.startswith("_"):
                    continue
                h.update(name.encode() + b"\0" + str(size).encode() + b"\0")
                h.update(hashlib.sha256(data).digest())
            return h.hexdigest()
    except (OSError, ValueError):
        return None


def deb_member(path: str, name: str) -> bytes | None:
    try:
        with open(path, "rb") as f:
            if f.read(8) != b"!<arch>\n":
                return None
            while True:
                hdr = f.read(60)
                if len(hdr) < 60:
                    return None
                mname = hdr[:16].decode("ascii", "replace").strip().rstrip("/")
                size = int(hdr[48:58].decode("ascii").strip() or "0")
                if mname == name:
                    return f.read(min(size, MAX_STATEMENT))
                f.seek(size + (size & 1), os.SEEK_CUR)
    except (OSError, ValueError):
        return None


def rpm_digests(path: str) -> dict | None:
    """{header_sha256, payload_sha256} de un .rpm (región inmutable y PAYLOADDIGEST, que rpmsign no toca)."""
    try:
        from arx.modules import rpmdb
        h = rpmdb.rpm_file_header(path)
        region = h.signed_region()
        payload = h._raw(5092)   # RPMTAG_PAYLOADDIGEST (array de cadenas hex)
        if region is None:
            return None
        pd = payload[0] if isinstance(payload, list) and payload else (payload if isinstance(payload, str) else "")
        return {"header_sha256": hashlib.sha256(region).hexdigest(), "payload_sha256": str(pd or "")}
    except Exception:  # noqa: BLE001
        return None


def file_sha256(path: str) -> str | None:
    try:
        with open(path, "rb") as f:
            h = hashlib.sha256()
            while chunk := f.read(1 << 20):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def build(version: str, commit: str, files: dict[str, str], maintainers_text: str) -> dict:
    """La declaración de una versión: {nombre del artefacto: ruta}."""
    arts: dict = {}
    for name, path in files.items():
        if name.endswith(".deb"):
            d = deb_digest(path)
            if not d:
                raise ValueError(f"{name}: not a .deb")
            arts[name] = {"deb_sha256": d}
        elif name.endswith(".rpm"):
            d = rpm_digests(path)
            if not d:
                raise ValueError(f"{name}: not an .rpm with an immutable header")
            arts[name] = d
        else:
            d = file_sha256(path)
            if not d:
                raise ValueError(f"{name}: unreadable")
            arts[name] = {"sha256": d}
    return {"ctx": CTX, "version": str(version), "commit": str(commit), "artifacts": arts,
            "maintainers_sha256": hashlib.sha256(maintainers_text.encode()).hexdigest()}


def parse_statement(raw: bytes) -> tuple[dict, bytes] | None:
    """(declaración, sus bytes canónicos) si tiene forma; None si no."""
    if not raw or len(raw) > MAX_STATEMENT:
        return None
    try:
        st = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(st, dict) or st.get("ctx") != CTX or not isinstance(st.get("artifacts"), dict) \
            or not isinstance(st.get("version"), str):
        return None
    return st, canonical(st)


def matches(st: dict, path: str) -> str | None:
    """El nombre del artefacto de la declaración que es este fichero, o None."""
    if path.endswith(".deb"):
        d = deb_digest(path)
        return next((n for n, a in st["artifacts"].items() if isinstance(a, dict) and d and a.get("deb_sha256") == d),
                    None)
    if path.endswith(".rpm"):
        d = rpm_digests(path)
        return next((n for n, a in st["artifacts"].items() if isinstance(a, dict) and d
                     and a.get("header_sha256") == d["header_sha256"] and a.get("payload_sha256") == d["payload_sha256"]),
                    None)
    d = file_sha256(path)
    return next((n for n, a in st["artifacts"].items() if isinstance(a, dict) and d and a.get("sha256") == d), None)


def verify_package(path: str, statement: bytes, signature: str, keys: list[str] | None = None,
                   version: str | None = None, hardware: bool = True) -> tuple[bool, str]:
    """(vale, por qué no) de un paquete de Arx contra una declaración firmada por el mantenedor. `hardware=False` solo
    para el laboratorio (llaves de fichero): en producción solo vale una llave FIDO2 con toque."""
    keys = load_maintainers() if keys is None else keys
    if not keys:
        return False, "no maintainer key"
    parsed = parse_statement(statement)
    if parsed is None:
        return False, "malformed statement"
    st, msg = parsed
    if verify_signature(msg, signature, keys, hardware=hardware) is None:
        return False, "statement not signed by a maintainer key"
    if version is not None and not _same_version(st["version"], version):
        return False, "statement is for another version"
    if matches(st, path) is None:
        return False, "the package is not one the maintainer signed"
    return True, ""


def _same_version(a: str, b: str) -> bool:
    try:
        from arx.modules import upgrade_permit
        return upgrade_permit.same_version(a, b)
    except Exception:  # noqa: BLE001
        return a == b


def embedded(path: str) -> tuple[bytes, str] | None:
    """La declaración que lleva dentro un .deb (miembro `_arx-release`: JSON con «statement» y «sig»)."""
    raw = deb_member(path, "_arx-release")
    if not raw:
        return None
    try:
        d = json.loads(raw)
        return canonical(d["statement"]), str(d["sig"])
    except (ValueError, KeyError, TypeError):
        return None


# ── la declaración de una versión, para un .rpm (o un .deb sin ella dentro) ───
RELEASES_URL = "https://mperez90.github.io/Arx/releases/"
FETCH_TIMEOUT_S = 8


def _cache_dir():
    from arx import config
    return config.state_dir() / "release-statements"


def statement_for(version: str, fetch: bool = True) -> tuple[bytes, str] | None:
    """(declaración, firma) de una versión: de la caché de Arx o de Pages (donde la publica la CI). Lo que se baja no se
    cree por venir de ahí: quien llama lo verifica con las llaves del mantenedor. None si no la hay."""
    if not re.fullmatch(r"[0-9][0-9A-Za-z.~+:-]{0,40}", str(version or "")):
        return None
    d = _cache_dir()
    p, ps = d / f"{version}.json", d / f"{version}.json.sig"
    try:
        return p.read_bytes()[:MAX_STATEMENT], ps.read_text(encoding="ascii")[:16384]
    except OSError:
        pass
    if not fetch:
        return None
    import urllib.request
    try:
        got = []
        for name in (f"{version}.json", f"{version}.json.sig"):
            req = urllib.request.Request(RELEASES_URL + name, headers={"User-Agent": "arx"})
            with urllib.request.urlopen(req, timeout=FETCH_TIMEOUT_S) as r:   # https fijo; se verifica después
                got.append(r.read(MAX_STATEMENT + 1))
        if len(got[0]) > MAX_STATEMENT or parse_statement(got[0]) is None:
            return None
        os.makedirs(d, mode=0o700, exist_ok=True)
        p.write_bytes(got[0])
        ps.write_bytes(got[1][:16384])
        return got[0], got[1][:16384].decode("ascii", "replace")
    except Exception:  # noqa: BLE001 - sin red o sin declaración: None (quien llama decide, cerrado)
        return None

