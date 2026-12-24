"""Arx · relsig: la declaración de publicación firmada por el mantenedor, fuera de GitHub (0.1.2 · lim-confianza, L3-4).

Qué asegura: que publicar una versión no dependa solo de GitHub (cuenta, token, environment y CI): hace falta además la
firma del mantenedor, fuera de GitHub.

La regla de las dos personas con una sola persona (y sin confiar en GitHub para la segunda): además de la firma de la CI,
cada versión estable lleva una DECLARACIÓN (`release.json`) con los resúmenes de lo que se publica, firmada por el
mantenedor con una llave FIDO2 (`ssh-keygen -Y sign -n arx-release`, sk-ssh-ed25519: cada firma exige TOCAR la llave
física; la privada no sale de ella). Como el paquete es reproducible, el mantenedor lo construye en su máquina desde el
commit etiquetado y firma lo que él mismo calculó: no lo que le enseñe GitHub.

  · la CI no publica una versión cuya declaración no verifique con las llaves del mantenedor de la versión ANTERIOR
    (cambiar las llaves en el mismo tag no autoriza nada) ni cuyos resúmenes no sean los de lo que ella construyó;
  · cada Arx instalado lleva las llaves del mantenedor (`/usr/lib/arx/keys/maintainers`) y no deja instalar sobre sí un
    Arx cuya declaración no verifique: ni con la cuenta de GitHub, ni con la subclave de la CI, ni con un .deb fabricado
    a mano. Lo decide el guardián antes de apartarse, con su propia copia del paquete (upgrade_permit.snapshot), y de esa
    copia sale el programa que espera el relevo; dpkg-guard hace la misma pregunta antes de desempaquetar, para decirlo
    cuanto antes: nada cuenta con que haya corrido;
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
from arx.textio import textlines, textread
from arx.modules import treeops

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
    for line in textlines((text or "")):
        parts = line.split("#", 1)[0].split()
        if len(parts) >= 2 and parts[0] in sshsig.KEY_TYPES:
            out.append(parts[1])
    return out


def _read_text(path) -> str | None:
    try:
        with open(path, encoding="ascii", errors="replace", newline="\n") as f:
            return f.read(64 * 1024)
    except OSError:
        return None


def load_maintainers(path: str | None = None) -> list[str]:
    """Las llaves que valen. Con `path`, las de ese fichero; sin él, las FIJADAS (revisión A5): el fichero del paquete
    lo puede borrar o cambiar root, y entonces cualquier .deb fabricado pasaba por firmado."""
    if path is not None:
        return read_maintainers(_read_text(path) or "")
    return pinned()["keys"]


def enforced(path: str | None = None) -> bool:
    """Las declaraciones se exigen en cuanto hay una llave del mantenedor fijada (o el paquete trae una)."""
    return bool(load_maintainers(path))


# ── las llaves fijadas al primer uso (revisión A5) ────────────────────────────
# Como el sello de los paquetes: la primera vez que un Arx instalado ve llaves en /usr/lib/arx/keys/maintainers las
# copia a su estado (maintainers.pinned) y las anota en el registro encadenado (`maintainers_pinned`, con su texto). Desde
# ahí manda lo anotado: si el fichero del paquete desaparece o cambia sin una rotación firmada por una de las fijadas
# (maintainers.sig, que trae el paquete), es un aviso crítico y se siguen exigiendo las fijadas. El anclaje se repite cada
# semana (la retención no se lo lleva).
PINNED = "maintainers.pinned"
ROTATION_SIG = MAINTAINERS + ".sig"
PIN_RESEAL_S = 7 * 86400
_pin_mem: dict = {}


def _pinned_path():
    from arx import config
    return config.state_dir() / PINNED


def _logged_pin() -> dict | None:
    """Revisión de L3 (R1): no «la última línea»: manda la PRIMERA fijación del registro y cada rotación después tiene que
    traer su firma de una llave de la cadena hasta ahí (se vuelve a comprobar aquí). Una fijación posterior con otro
    texto, o una rotación sin firma válida, es un registro incoherente: {"text": lo que vale, "incoherent": True}."""
    from arx.modules import logchain, response
    log = str(response._incidents_path())
    if log in _pin_mem:
        return _pin_mem[log]
    recs = logchain.records(response._incidents_path(), ("maintainers_pinned", "maintainers_rotated"),
                            32 * 1024 * 1024)
    text, incoherent, at = None, False, None
    for r in recs:
        t = r.get("text")
        if not isinstance(t, str):
            continue
        if text is None:
            if r.get("kind") == "maintainers_pinned":
                text, at = t, r.get("at")
            else:
                incoherent = True            # una rotación sin fijación delante
            continue
        if r.get("kind") == "maintainers_pinned":
            if t != text:
                incoherent = True            # «fijado» otra vez con otro texto: alguien escribió el registro
            else:
                at = r.get("at")
        elif rotate_ok(t, str(r.get("sig") or ""), read_maintainers(text), hardware=_ROT_HW[0]):
            text, at = t, r.get("at")
        else:
            incoherent = True
    _pin_mem[log] = {"text": text, "at": at, **({"incoherent": True} if incoherent else {})} if text else None
    return _pin_mem[log]


_ROT_HW = [True]    # las rotaciones, con llave FIDO2 (las pruebas usan llaves de fichero)


def _record_pin(kind: str, text: str, detail: str, sev: str = "info", sig: str | None = None) -> None:
    from arx.modules import response
    entry = {"kind": kind, "sev": sev, "text": text, "sha256": hashlib.sha256(text.encode()).hexdigest(),
             "keys": len(read_maintainers(text)), "fp_key": kind, "detail": detail,
             **({"sig": sig} if sig else {})}   # R1: la rotación lleva su firma (se vuelve a comprobar al leerla)
    try:
        response.record(entry)
    except Exception:  # noqa: BLE001 - sin registro, sigue en memoria y en el fichero
        pass
    from arx.modules import response as _r
    prev = _pin_mem.get(str(_r._incidents_path())) or {}
    _pin_mem[str(_r._incidents_path())] = {"text": text, "at": None, "mem": True,
                                           **({"incoherent": True} if prev.get("incoherent") else {})}
    _write_copy(text)


# la copia que un gate que manda aún no reconoció (no escrita) y la que había en disco cuando quedó pendiente (S3: solo
# esa, la anterior conocida, no cuenta como manipulada mientras tanto)
_unsaid_copy: dict = {"text": None, "prev": None}


def retry_pending() -> bool | None:
    """La copia que el gate no tomó la vez anterior, otra vez (revisión T1: el barrido la pide antes de avisar). None si
    no queda nada pendiente; si no, si se escribió."""
    text = _unsaid_copy["text"]
    if text is None:
        return None
    _write_copy(text)
    return _unsaid_copy["text"] is None


def _copy_waits(p, text: str) -> None:
    if _unsaid_copy["text"] is None:   # la del disco, la de cuando quedó pendiente (no la de cada reintento)
        _unsaid_copy["prev"] = _read_text(p)
    _unsaid_copy["text"] = text


def _write_copy(text: str) -> None:
    """La copia fijada (maintainers.pinned) la escribe el guardián, y se lo dice al gate: un cambio en un fichero vigilado
    que no hace el guardián es un aviso crítico. Otra orden de arx se queda con el registro y su memoria."""
    from arx import config
    if not config.in_service():
        return
    p = _pinned_path()
    try:
        from arx import accounts
        digest = hashlib.sha256(text.encode("ascii")).hexdigest()
        # antes, la huella: el gate lo reconoce aunque el anuncio de después llegue tarde. Si un gate que manda no la
        # toma, no se escribe: queda pendiente y lo vuelve a intentar la consulta siguiente (pinned)
        if accounts.announce_intent("maintainers", digest) == "wait":
            _copy_waits(p, text)
            return
        try:
            config.write_file(p, text)
        except OSError as e:   # la de antes sigue entera; la nueva queda pendiente, como la que el gate no tomó
            _copy_waits(p, text)
            config.say_unwritten(p, e)
            return
        _unsaid_copy.update(text=None, prev=None)
        accounts.announce("maintainers", sha256=digest)
    except Exception:  # noqa: BLE001 - el registro manda; el fichero es una copia
        pass


def pinned(record: bool = True) -> dict:
    """{keys, state, why}: las llaves que se exigen. state: none (ni fijadas ni en el paquete), fresh (fijadas ahora),
    ok, rotated (cambio firmado por una fijada) o tampered (el fichero del paquete o la copia no son lo anotado)."""
    from arx.i18n import tr
    disk = _read_text(MAINTAINERS)
    disk_keys = read_maintainers(disk or "")
    try:
        logged = _logged_pin()
    except Exception:  # noqa: BLE001 - sin registro legible: la copia, si la hay
        logged = None
    copy = _read_text(_pinned_path())
    pending = _unsaid_copy["text"]
    if pending is not None:   # lo que el gate no tomó la vez anterior: otra vez, antes de comparar
        _write_copy(pending)
        copy = _read_text(_pinned_path())
    anchor = (logged or {}).get("text") or None
    if anchor is None and copy and read_maintainers(copy):
        anchor = copy          # anotado, pero el registro ya no lo tiene a mano (lo dice la verificación del registro)
    if anchor is None:
        if not disk_keys:
            return {"keys": [], "state": "none", "why": None}
        if record:
            _record_pin("maintainers_pinned", disk, tr("the Arx maintainer keys were pinned ({n}): from now on only "
                                                       "a rotation signed by one of them changes them",
                                                       n=len(disk_keys)))
        return {"keys": disk_keys, "state": "fresh", "why": None}
    keys = read_maintainers(anchor)
    if copy is None and logged and logged.get("text") and not logged.get("incoherent"):
        _write_copy(logged["text"])   # fijadas por otra orden de arx: el guardián deja la copia
    why = None
    state = "ok"
    if logged and logged.get("incoherent"):
        state, why = "tampered", "the chained log holds pins or rotations that do not follow from the first one"
    waiting = _unsaid_copy["text"] is not None and _unsaid_copy["text"] == logged.get("text") \
        and copy == _unsaid_copy["prev"] if logged else False   # la nueva, sin escribir: en disco sigue la anterior
    if copy is not None and logged and copy != logged.get("text") and not waiting:
        state, why = "tampered", "the pinned copy is not the one in the chained log"
    if disk != anchor:
        sig = _read_text(ROTATION_SIG) or ""
        if disk and disk_keys and rotate_ok(disk, sig, keys, hardware=_ROT_HW[0]):
            if record:
                _record_pin("maintainers_rotated", disk, tr("the Arx maintainer keys were rotated with a signature "
                                                            "from a pinned key"), sig=sig)
            return {"keys": disk_keys, "state": "rotated", "why": None}
        state, why = "tampered", ("the maintainer keys file disappeared" if not disk_keys else
                                  "the maintainer keys file changed without a rotation signed by a pinned key")
    elif record and logged and not logged.get("mem") and _older_than(logged.get("at"), PIN_RESEAL_S):
        _record_pin("maintainers_pinned", anchor, tr("the Arx maintainer keys stay pinned ({n})", n=len(keys)))
    return {"keys": keys, "state": state, "why": why}


def _older_than(at, seconds: float) -> bool:
    import time
    from datetime import datetime
    try:
        return time.time() - datetime.fromisoformat(str(at)).timestamp() > seconds
    except (TypeError, ValueError):
        return True


def findings() -> list[dict]:
    """Para el guardián: las llaves del mantenedor cambiadas o borradas sin rotación firmada (crítico, cada barrido)."""
    from arx.i18n import tr
    st = pinned()
    if st["state"] != "tampered":
        return []
    return [{"sev": "crit", "kind": "maintainers_tampered", "item": "maintainers",
             "detail": tr("the Arx maintainer keys were changed or removed without a rotation signed by a pinned key "
                          "({why}): Arx keeps requiring the pinned ones", why=st["why"]),
             "why": tr("without them, a forged Arx package would install over this one as if the maintainer had "
                       "signed it"),
             "target": {"file": MAINTAINERS}, "fp_key": "maintainers_tampered"}]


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
                h.update(os.fsencode(name) + b"\0" + str(size).encode() + b"\0")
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


def _kind(path: str) -> str | None:
    """«deb», «rpm» u otro (None): del nombre, o de la copia de una sola lectura del paquete (revisión gatepin N4: su
    ruta es la de un memfd, sin extensión)."""
    try:
        from arx.modules import upgrade_permit
        snap = upgrade_permit.snap_of(path)
        if snap is not None:
            return snap.kind
    except Exception:  # noqa: BLE001
        pass
    return "deb" if path.endswith(".deb") else "rpm" if path.endswith(".rpm") else None


def matches(st: dict, path: str) -> str | None:
    """El nombre del artefacto de la declaración que es este fichero, o None."""
    kind = _kind(path)
    if kind == "deb":
        d = deb_digest(path)
        return next((n for n, a in st["artifacts"].items() if isinstance(a, dict) and d and a.get("deb_sha256") == d),
                    None)
    if kind == "rpm":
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


_STATEMENT_HW = [True]   # lo que se guarda en la caché, firmado con una llave FIDO2 (las pruebas usan llaves de fichero)


def statement_for(version: str, fetch: bool = True) -> tuple[bytes, str] | None:
    """(declaración, firma) de una versión: de la caché de Arx o de Pages (donde la publica la CI). Lo que se baja no se
    cree por venir de ahí: quien llama lo verifica con las llaves del mantenedor. None si no la hay."""
    return statement_status(version, fetch)[1]


def statement_status(version: str, fetch: bool = True) -> tuple[str, tuple[bytes, str] | None]:
    """(«found» | «absent» | «unknown», (declaración, firma) o None). «absent»: Pages contestó que esa versión no tiene
    declaración (404) y el índice firmado del repositorio (repoindex, N4) dice que no está publicada; «unknown»: no se
    pudo preguntar, o el índice no se pudo verificar (sin red, Pages bloqueado, una respuesta que no es una
    declaración) o no se preguntó (`fetch=False` sin nada en la caché). A3 (revisión): solo «absent» permite decir que
    una versión no está firmada; lo demás no prueba nada.
    B3 (revisión): a la caché va solo lo que verifica con las llaves del mantenedor fijadas; lo que no, se devuelve (quien
    llama lo verifica y lo rechaza) pero no se guarda. Una copia de la caché que no verifica (o a la que le falta su firma) es como
    no tenerla: se vuelve a bajar y, sin preguntar, no se sabe."""
    if not re.fullmatch(r"[0-9][0-9A-Za-z.~+:-]{0,40}", str(version or "")):
        return "unknown", None
    d = _cache_dir()
    p, ps = d / f"{version}.json", d / f"{version}.json.sig"
    try:
        cached = p.read_bytes()[:MAX_STATEMENT], textread(ps, encoding="ascii", errors="replace")[:16384]
    except OSError:
        cached = None
    if cached is not None and _verifies(*cached):
        return "found", cached
    if not fetch:
        return "unknown", None
    import urllib.error
    import urllib.request
    got = []
    try:
        for name in (f"{version}.json", f"{version}.json.sig"):
            req = urllib.request.Request(RELEASES_URL + name, headers={"User-Agent": "arx"})
            with urllib.request.urlopen(req, timeout=FETCH_TIMEOUT_S) as r:   # https fijo; se verifica después
                got.append(r.read(MAX_STATEMENT + 1))
    except urllib.error.HTTPError as e:
        if e.code != 404 or got:
            return "unknown", None
        # N4 (revisión): un 404 lo puede fingir root (/etc/hosts y una CA propia); «absent» solo si el índice firmado
        # del repositorio de Arx dice que esa versión no está publicada
        from arx import repoindex
        return ("absent" if repoindex.published(version) is False else "unknown"), None
    except Exception:  # noqa: BLE001 - sin red: no se sabe
        return "unknown", None
    if len(got[0]) > MAX_STATEMENT or parse_statement(got[0]) is None:
        return "unknown", None
    pair = got[0], got[1][:16384].decode("ascii", "replace")
    if _verifies(*pair):
        try:
            from arx import config
            os.makedirs(d, mode=0o700, exist_ok=True)
            config.write_file(p, pair[0])
            config.write_file(ps, got[1][:16384])
        except OSError:
            pass
    return "found", pair


def _verifies(raw: bytes, sig: str) -> bool:
    parsed = parse_statement(raw)
    if parsed is None:
        return False
    try:
        keys = load_maintainers()
    except Exception:  # noqa: BLE001
        keys = []
    return bool(keys) and verify_signature(parsed[1], sig, keys, hardware=_STATEMENT_HW[0]) is not None
