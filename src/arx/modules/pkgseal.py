"""Arx · pkgseal: los manifiestos de paquete, sellados fuera del alcance de root (0.1.2 · lim-confianza, L3-1, L3-4).

Qué asegura (L3-1, también L1-12): que lo instalado es lo que firmó la distribución, sin fiarse de `.md5sums`, los
Conffiles de `/var/lib/dpkg/status` ni `dpkg.log` (ficheros que escribe root): un fichero de paquete se juzga contra el
.deb firmado (MITRE T1554).

Dos piezas, como debsums --generate=keep y los registros de transparencia, pero sin creer a nada que escriba root:
  · la PRUEBA (aptchain): el manifiesto instalado de cada paquete se compara con el del .deb cuyo sha256 está en un
    índice firmado por una llave fijada (InRelease → Packages → .deb → control.tar). «signed», «mismatch», «local»;
  · el SELLO: la huella (sha256) del `.md5sums` y de los Conffiles de cada paquete, con la versión y el nivel, en
    `pkgseal.json`; su resumen va al registro encadenado (logchain: llave que avanza, testigo, ancla externa). Root
    puede escribir el fichero; no puede reescribir el sello de una época pasada sin que se note.

Lo que se dice (hallazgos persistentes, en cada barrido mientras dure):
  · manifest_mismatch (crit): la distribución firmó otro contenido para esa versión (un paquete fabricado o un
    manifiesto editado);
  · pkg_script_changed: los guiones instalados (los que dpkg o rpm ejecutan como root en la próxima transacción) no
    son los del paquete firmado (crit), o cambiaron sin que se reinstalara el paquete (high; ver pkgscripts);
  · manifest_tamper (crit): el manifiesto cambió sin que cambiara la versión, ni lo instaló el gestor ni es el firmado;
  · repo_key_untrusted (high, L3-4): una llave nueva en los llaveros de apt que no trajo un paquete verificado; Arx no
    la usa para verificar;
  · repo_unauthenticated (high, L3-4): una fuente `trusted=yes` o apt configurado para aceptar lo que no está firmado.

Primera vez (TOFU, como un ancla de SSH): lo instalado se sella tal cual («tofu») y se verifica en segundo plano, lo más
sensible primero, con un presupuesto de descarga por día. Desde ahí, cada transacción se juzga contra lo firmado con el
.deb que acaba de usar dpkg (el gancho lo enlaza en `pkgdebs` antes de desempaquetar).

En rpm no hace falta sello de manifiestos: la cabecera instalada lleva la firma de la distribución (rpmsig la comprueba
contra las llaves fijadas). Aquí solo se fijan las llaves (anchors) para las dos familias.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import threading
import time

from arx import archivekeys, config
from arx.i18n import tr
from arx.modules import pkgscripts
from arx.textio import textlines
from arx.modules import treeops

STATUS = "/var/lib/dpkg/status"
_REAL_STATUS = STATUS
STATE = "pkgseal.json"
SPOOL = "pkgdebs"
DOWNLOAD_BUDGET = 256 * 1024 * 1024     # bytes al día para bajar .deb que no están en ninguna caché
VERIFY_PER_RUN = 64                     # paquetes verificados por pasada (el resto, en la siguiente)
SPOOL_MAX_AGE_S = 86400
SPOOL_MAX_BYTES = 512 * 1024 * 1024    # M3: lo que puede ocupar pkgdebs (lo más viejo sale primero)
PENDING_MAX_S = 24 * 3600               # A1: más que esto sin poder verificar es un hallazgo
KEYRING_FILES_MAX = 128                 # M4: llaveros que se miran por pasada
REVERIFY_PER_RUN = 8                    # R1: paquetes «firmados» que se vuelven a probar contra su .deb por pasada
_rv_started = [False]                   # la primera pasada de este proceso: lo sensible, todo
# H6 (campo rc3, u24): una pasada a mitad de una transacción de dpkg veía el `.md5sums` nuevo con la versión vieja de
# status (lo nuevo está aún en updates/) y daba un `manifest_tamper` crítico falso. Se espera a que dpkg termine: su
# cerrojo retenido por un gestor de paquetes de verdad, su diario updates/ sin aplicar o una acción abierta en dpkg.log.
# Como mucho BUSY_MAX_S: un cerrojo retenido sin fin no deja los paquetes sin juzgar.
DPKG_LOCKS = ("/var/lib/dpkg/lock-frontend", "/var/lib/dpkg/lock")
UPDATES_DIR = "/var/lib/dpkg/updates"
BUSY_MAX_S = 1800
_busy_since = [0.0]
_busy_wall = [0.0]   # N12: la hora (del reloj) en que se vio a dpkg a medias por primera vez
# H12 (campo rc3): el paquete de Arx no viene de la distribución. Sin su repositorio (ARX_FROM=release, un .deb a mano)
# se quedaba «pendiente» para siempre y salía en alto a las 24 h. Se verifica con la declaración firmada por su
# mantenedor (relsig): la que lleva dentro el .deb, o la de su versión en Pages. Una versión sin declaración (una
# candidata o una compilación propia) se dice en bajo, tal cual.
SELF = "arx"
SELF_RECHECK_S = 24 * 3600              # una versión sin declaración se vuelve a mirar una vez al día
SELF_DOWNLOAD_MAX = 64 * 1024 * 1024
SELF_RELEASE_URL = "https://github.com/mperez90/Arx/releases/download/v{version}/{name}"
_SELF_HW = [True]                       # solo llaves FIDO2 con toque (las pruebas usan llaves de fichero)
EVERY_S = 6 * 3600                      # repaso aunque dpkg no haya cambiado (verificar lo pendiente)
# lo más sensible se verifica primero (la puerta de entrada y lo que juzga a los demás)
PRIORITY = ("openssh-server", "openssh-client", "sudo", "login", "passwd", "libpam-modules", "libpam-runtime",
            "libc6", "libc-bin", "systemd", "dpkg", "apt", "coreutils", "util-linux", "procps", "bash", "dash",
            "openssl", "libssl3", "libssl3t64", "cron", "debian-archive-keyring", "ubuntu-keyring", "gnupg", "gpgv",
            "sqv", "python3", "arx")
_lock = threading.Lock()
_run_lock = threading.Lock()
_last = [0.0, None]          # (cuándo, generación)
_mem: dict = {"sig": None, "store": None, "sha": None}
_coming: dict[str, float] = {}      # en el gate: {huella que el guardián va a escribir: hasta cuándo vale (monotonic)}
_vouched: dict = {"sha256": None}   # en el gate: la huella del pkgseal.json que adoptó del guardián (vouch)
_used_debs: set = set()
_anchor_mem: dict = {"key": None, "certs": ()}


def _path():
    return config.state_dir() / STATE


def spool_dir():
    return config.state_dir() / SPOOL


def load() -> dict:
    p = _path()
    try:
        st = os.stat(p)
        sig = (st.st_ino, st.st_size, st.st_mtime_ns)
    except OSError:
        return {}
    with _lock:
        if _mem["sig"] == sig and _mem["store"] is not None:
            return _mem["store"]
        vouched = _vouched["sha256"] is not None or bool(_coming)
    got = _load_printed(p) if vouched else None
    if got is not None:
        with _lock:
            _mem.update(sig=got[0], store=got[2], sha=got[1])
        return got[2]
    d = config.read_json(p, {})
    d = d if isinstance(d, dict) else {}
    with _lock:
        _mem.update(sig=sig, store=d, sha=None)
    return d


def _load_printed(p) -> tuple | None:
    """En el gate, con una huella adoptada: el sello y su huella, de los MISMOS bytes: (firma, sha256, contenido). None si
    no se lee como JSON (entonces, config.read_json, como siempre)."""
    try:
        fd = os.open(p, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        with os.fdopen(fd, "rb", closefd=False) as f:
            raw = f.read()
        d = json.loads(raw.decode("utf-8"))
    except (OSError, ValueError, UnicodeDecodeError):
        return None
    finally:
        os.close(fd)
    if not isinstance(d, dict):
        return None
    return (st.st_ino, st.st_size, st.st_mtime_ns), hashlib.sha256(raw).hexdigest(), d


def vouch(sha256: str | None) -> None:
    """En el gate: la huella del pkgseal.json que el guardián anunció al escribirlo y el gate adoptó (revisión C2). El
    último sello del registro que conoce el gate es el que leyó al arrancar (last_seal); lo que el guardián selló después
    lo atestigua esa huella: el fichero con esos bytes vale (bound: «ok»), sin volver a leer el registro."""
    ok = isinstance(sha256, str) and re.fullmatch(r"[0-9a-f]{64}", sha256) is not None
    with _lock:
        _vouched["sha256"] = sha256 if ok else None
        if not ok:
            _coming.clear()
        elif sha256 in _coming:              # esa ya está, y las que se anunciaron antes que ella ya no vienen
            for h in list(_coming)[:list(_coming).index(sha256) + 1]:
                del _coming[h]
        _mem.update(sig=None, store=None, sha=None)
        _bind.update(key=None)


def coming(sha256: str, for_s: float) -> None:
    """En el gate: la huella del pkgseal.json que el guardián va a escribir. Vale desde que el fichero tiene esos bytes,
    sin esperar a que el gate lo adopte (vouch): entre lo uno y lo otro no es un sello reescrito."""
    with _lock:
        _coming.pop(sha256, None)
        _coming[sha256] = time.monotonic() + for_s
        while len(_coming) > COMING_MAX:
            del _coming[next(iter(_coming))]


def _told(sha256: str | None) -> bool:
    """¿Esos bytes son los que el gate adoptó, o los que el guardián acaba de anunciar? Con `_lock`."""
    return sha256 is not None and (sha256 == _vouched["sha256"] or time.monotonic() < _coming.get(sha256, 0.0))


def root_of(store: dict) -> str:
    body = {k: store.get(k) for k in ("anchors", "pkgs", "tampered")}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


RETRY_UNSAID_S = 60.0       # lo que no se pudo escribir porque el gate no tomó su huella, se reintenta tan pronto
RETRY_UNSAID_MAX_S = 3600.0  # y, si sigue sin tomarla, cada vez más tarde (S2: una primera pasada son minutos)
_unsaid = [0.0, 0]          # [monotonic desde el que la pasada vuelve a tocar (0: nada pendiente), vueltas seguidas]


def _save(store: dict, said: bool = False) -> bool:
    """Escribe el sello si el gate tomó antes su huella (o no hay gate que mande; `said`: ya se le dijo). Si no, no
    escribe: la pasada vuelve en RETRY_UNSAID_S. Devuelve si se escribió."""
    if not said and not _may_write("pkgseal", hashlib.sha256(config.serialized(store)).hexdigest()):
        return False
    config.write_json(_path(), store)
    with _lock:
        _mem.update(sig=None, store=None, sha=None)
        _bind.update(key=None)
    _announce("pkgseal")
    return True


def _may_write(key: str, digest: str) -> bool:
    """La huella de lo que se va a escribir, al gate primero: «wait» = no escribir ahora. La pasada vuelve en
    RETRY_UNSAID_S, y el doble cada vez que el gate sigue sin tomarla, hasta RETRY_UNSAID_MAX_S (revisión S2); si dura,
    lo dice un hallazgo propio (accounts.untaken_findings)."""
    if _announce_intent(key, digest) == "wait":
        _put_off(_unsaid[1])
        return False
    _unsaid[1] = 0
    return True


def _put_off(turns: int) -> None:
    """La pasada, otra vez en RETRY_UNSAID_S, y el doble por cada una de las `turns` seguidas que ya se aplazaron."""
    _unsaid[1] = turns + 1
    _unsaid[0] = time.monotonic() + min(RETRY_UNSAID_MAX_S, RETRY_UNSAID_S * 2 ** min(turns, 16))


def _announce(key: str, sha256: str | None = None) -> None:
    """Revisión C2: el guardián le dice al gate que ese fichero de estado lo acaba de escribir él (un cambio que nadie
    anuncia es un aviso crítico del gate), con la huella de lo que escribió."""
    try:
        from arx import accounts
        accounts.announce(key, sha256=sha256)
    except Exception:  # noqa: BLE001 - sin gate con cuentas no hay a quién decírselo
        pass


def _announce_intent(key: str, sha256: str) -> str:
    """Y antes de escribirlo, la huella de lo que va a escribir: el gate lo reconoce aunque el anuncio de después llegue
    tarde (un guardián ocupado, un fsync del directorio que tarda mientras dpkg vuelca a disco)."""
    try:
        from arx import accounts
        return accounts.announce_intent(key, sha256)
    except Exception:  # noqa: BLE001 - sin gate con cuentas no hay a quién decírselo
        return "none"


# ── el sello, atado al registro (revisión C2) ─────────────────────────────────
# pkgseal.json lo puede reescribir root (con la raíz recalculada) o borrar (y con él, las llaves fijadas: el siguiente
# paso las volvía a tomar del disco, las suyas incluidas). Su raíz tiene que ser la del último `pkg_manifest_sealed`
# del registro encadenado (sellado, con el testigo y el ancla externa): si no lo es, o falta habiéndolo, es un aviso
# crítico, nada se juzga con él y NUNCA se vuelve a tomar nada «al primer uso».
_bind: dict = {"key": None, "value": None}
_seal_mem: dict = {}            # {registro: último sello}: lo que ESTE proceso escribió manda sobre lo que diga el disco
SEAL_SCAN_MAX = 64 * 1024 * 1024
RESEAL_S = 86400                # el sello se repite cada día aunque no cambie (la retención no se lo lleva)


def _seal_from(obj: dict) -> dict:
    anchors = obj.get("anchors")
    distro = obj.get("distro")
    revoked, subs = obj.get("revoked"), obj.get("revoked_subs")
    return {"root": obj.get("root"), "prev": obj.get("prev"),
            "anchors": sorted(a for a in anchors if isinstance(a, str)) if isinstance(anchors, list) else None,
            "distro": sorted(d for d in distro if isinstance(d, str)) if isinstance(distro, list) else None,
            "revoked": sorted(r for r in revoked if isinstance(r, str)) if isinstance(revoked, list) else None,
            "revoked_subs": sorted(r for r in subs if isinstance(r, str)) if isinstance(subs, list) else None}


def last_seal() -> dict | None:
    """El último `pkg_manifest_sealed` del registro, o None. Lo que escribió este proceso (el guardián) manda: una línea
    que root añada después, con la llave de la cadena leída del estado, no cambia lo que el guardián sabe que selló;
    al arrancar se busca en el registro (actual y apartados, del más nuevo al más viejo)."""
    from arx.modules import response
    log = response._incidents_path()
    with _lock:
        if str(log) in _seal_mem:
            hit = _seal_mem[str(log)]
            return dict(hit) if hit else None
    seal = _scan_seal(log)
    with _lock:
        _seal_mem.setdefault(str(log), seal)
        hit = _seal_mem[str(log)]
    return dict(hit) if hit else None


def _scan_seal(log) -> dict | None:
    from arx.modules import logchain
    obj = logchain.last_record(log, "pkg_manifest_sealed", SEAL_SCAN_MAX)
    return _seal_from(obj) if obj else None


def _remember_seal(entry: dict, saved: bool = False, first: bool = False) -> None:
    """`saved`: el fichero ya tiene esa raíz; desde ahí la anterior deja de valer (un fichero vuelto atrás un paso no
    pasa por un corte entre el registro y el fichero). `first`: este proceso va a escribir el primero de este host, y
    hasta que lo escriba no falta ninguno. Solo está en su memoria: una línea del registro no lo dice."""
    from arx.modules import response
    with _lock:
        _seal_mem[str(response._incidents_path())] = {**_seal_from(entry), "saved": saved, "first": first}
        _bind.update(key=None)


def _say_seal(entry: dict) -> bool:
    """El sello, al registro. False si la línea no quedó sellada (el gate no sella ahora, o el disco reposa): el fichero
    no se escribe, porque al arrancar solo cuenta lo sellado, y un fichero con una raíz que ninguna línea sellada nombra
    parece reescrito. Vale el sello de antes, y la pasada vuelve. La línea no espera en la cola: sellada más tarde, el
    registro nombraría una raíz que el disco aún no tiene."""
    from arx.modules import response
    log = str(response._incidents_path())
    before = last_seal()
    _remember_seal(entry, first=judge()[1] == "fresh")
    info = response.record(entry, sealed_only=True)
    if not isinstance(info, dict) or "seq" in info:
        _note_line(True)
        return True
    with _lock:
        _seal_mem[log] = before
        _bind.update(key=None)
    if info.get("gate"):
        _note_line(False)
    return False


def _note_line(sealed: bool) -> None:
    """Que el gate lleve rato sin sellar la línea del sello también se dice (accounts.untaken_findings)."""
    try:
        from arx import accounts
        accounts.note_untaken("pkgseal (incidents.jsonl)", sealed)
    except Exception:  # noqa: BLE001 - sin cuentas no hay a quién decírselo
        pass


_aside: dict = {"store": None}   # lo hallado en una pasada cuyo sello aún no se pudo escribir: se avisa igual


def _set_aside(store: dict) -> dict:
    _aside["store"] = store
    return {"pkgs": len(packages(store)), "unsaid": True}


def bound(store: dict | None = None) -> str:
    """«fresh» (nunca sellado: el primer uso vale), «ok» (la raíz es la sellada) o «tampered» (reescrito o borrado:
    nada se juzga con él y nada se vuelve a tomar al primer uso). Sin `store`, el del disco (judge)."""
    if store is None:
        return judge()[1]
    with _lock:
        if store and store is _mem["store"] and _told(_mem.get("sha")):
            return "ok"   # en el gate: los bytes que el guardián anunció al escribirlos (vouch)
    seal = last_seal()
    key = (store.get("root"), bool(store), json.dumps(seal, sort_keys=True))
    with _lock:
        if _bind["key"] == key:
            return _bind["value"]
    if seal is None:
        # sin sello en el registro: primera vez solo si tampoco hay rastro de una pasada anterior (el sello en el
        # fichero o la copia de las llaves fijadas); si el registro se borró, eso lo dice logchain (y el testigo)
        kept = (config.state_dir() / "pkgseal-keys.gpg").exists()
        value = "tampered" if (store.get("sealed") or kept) else "fresh"
    elif not store and seal.get("first"):
        value = "fresh"   # el primer sello, entre su línea y su fichero: aún no hay nada escrito que comparar
    elif store.get("root") in ({seal.get("root")} | (set() if seal.get("saved") else {seal.get("prev")})) \
            and store.get("root") == root_of(store) \
            and (seal.get("anchors") is None or store.get("root") != seal.get("root")
                 or sorted((store.get("anchors") or {}).keys()) == seal["anchors"]):
        value = "ok"
    else:
        value = "tampered"
    with _lock:
        _bind.update(key=key, value=value)
    return value


COMING_MAX = 8                  # anuncios de pkgseal.json sin adoptar que el gate recuerda a la vez
LOOK_AGAIN_S = 60.0             # con el mismo fichero sin atar, el registro no se relee más a menudo que esto
_look: dict = {"key": None, "at": 0.0}


def judge() -> tuple[dict, str]:
    """(el sello del disco, lo que dice de él `bound`). Otro proceso (el guardián) pudo sellar mientras este juzgaba:
    antes de decir «tampered» se vuelve a leer el fichero y, si este proceso no selló nada, también el último sello del
    registro."""
    from arx.modules import response
    store = load()
    value = bound(store)
    if value != "tampered":
        return store, value
    log = str(response._incidents_path())
    key, now = (log, store.get("root")), time.monotonic()
    with _lock:
        if _look["key"] != key or now - _look["at"] >= LOOK_AGAIN_S:
            _look.update(key=key, at=now)
            hit = _seal_mem.get(log)
            if _vouched["sha256"] is None and not (hit and "saved" in hit):
                _seal_mem.pop(log, None)
    store = load()
    return store, bound(store)


def _unconfirmed(store: dict) -> bool:
    """¿La raíz de este fichero, que no es la del último sello, la nombra una línea que el guardián escribió sin sellar
    (el gate estaba parado) y que sigue a ese sello? Entonces nada dice que lo reescribiera otro: tampoco se da por
    bueno, y se verifica todo de nuevo, pero se avisa como lo que es."""
    from arx.modules import logchain, response
    root = store.get("root")
    if not isinstance(root, str) or root != root_of(store):
        return False
    try:
        lines = logchain.unsealed_since(response._incidents_path(), "pkg_manifest_sealed")
    except Exception:  # noqa: BLE001 - sin poder leer el registro no hay nada que lo explique
        return False
    seal = last_seal() or {}
    at = next((i for i, o in enumerate(lines) if o.get("root") == root
               and _seal_from(o)["anchors"] == sorted(store.get("anchors") or {})), None)
    if at is None:
        return False
    want = lines[at].get("prev")
    for o in lines[at + 1:]:          # con varias seguidas, cada una nombra la anterior hasta el último sello
        if want == seal.get("root"):
            break
        if o.get("root") == want:
            want = o.get("prev")
    return want == seal.get("root")


def pinned_fprs(store: dict | None = None) -> set[str]:
    """Las huellas fijadas que valen: las del fichero si está atado al registro; si no, las del último sello."""
    store, value = judge() if store is None else (store, bound(store))
    if value == "tampered":
        return set((last_seal() or {}).get("anchors") or [])
    return set((store.get("anchors") or {}).keys())


# ── /var/lib/dpkg/status ────────────────────────────────────────────────────
_LIVE = ("installed", "unpacked", "half-configured", "triggers-awaited", "triggers-pending")


def read_status(path: str | None = None, states: tuple = _LIVE) -> dict:
    """{«nombre:arq»: {name, arch, version, conffiles: {ruta: md5}}} de lo instalado (Status: install ok installed,
    o a medio configurar: el fichero ya está en el disco)."""
    try:
        with open(path or STATUS, encoding="utf-8", errors="replace", newline="\n") as fh:
            text = fh.read()
    except OSError:
        return {}
    out = {}
    for stanza in text.split("\n\n"):
        f: dict[str, str] = {}
        key = None
        for line in textlines(stanza):
            if line[:1] in (" ", "\t") and key:
                f[key] += "\n" + line.strip()
                continue
            k, sep, v = line.partition(":")
            if sep:
                key = k.strip().lower()
                f[key] = v.strip()
        st = f.get("status", "").split()
        if not f.get("package") or len(st) < 3 or st[2] not in states:
            continue
        conf = {}
        for line in textlines(f.get("conffiles", "")):
            parts = line.split()
            if len(parts) >= 2 and re.fullmatch(r"[0-9a-f]{32}", parts[1]) and "obsolete" not in parts[2:]:
                conf[parts[0]] = parts[1]
        arch = f.get("architecture", "")
        out[f"{f['package']}:{arch}"] = {"name": f["package"], "arch": arch, "version": f.get("version", ""),
                                        "conffiles": conf, "state": st[2]}
    return out


def _digest(data: bytes | None) -> str | None:
    return hashlib.sha256(data).hexdigest() if data is not None else None


def _conf_digest(conf: dict) -> str:
    return hashlib.sha256(json.dumps(conf, sort_keys=True).encode()).hexdigest()


# ── llaves fijadas (L3-4) ───────────────────────────────────────────────────
def _backend() -> str:
    try:
        from arx.modules import pkgdb
        return pkgdb.backend()
    except Exception:  # noqa: BLE001
        return "none"


def current_anchors() -> dict:
    """{huella de primaria: [llaveros donde está]} de lo que apt (o dnf/rpm: los gpgkey de los repositorios con
    gpgcheck) tiene hoy en disco."""
    from arx.modules import aptchain
    if _backend() == "rpm":
        from arx.modules import rpmtrust
        files = rpmtrust.repo_key_files()
    else:
        files = aptchain.keyring_files()
    out: dict[str, list[str]] = {}
    for f in files[:KEYRING_FILES_MAX]:
        for fpr in aptchain.keyring_fprs(f):   # M4: las huellas, sin criptografía (la firma se mira al verificar)
            out.setdefault(fpr, []).append(f)
    return out


def revoked_fprs(store: dict | None = None) -> set[str]:
    """rev-firmas (H1): las llaves fijadas que Arx ha visto revocadas, del estado y del último sello del registro (si
    root quita la revocación del disco y borra la copia, el registro la conserva). Nunca se olvidan."""
    store = load() if store is None else store
    return set(store.get("revoked_keys") or {}) | set((last_seal() or {}).get("revoked") or [])


def revoked_sub_fprs(store: dict | None = None) -> set[str]:
    """rev-firmas2: las subllaves de las llaves fijadas que Arx ha visto revocadas (estado y último sello), como
    revoked_fprs. Nunca se olvidan."""
    store = load() if store is None else store
    return set(store.get("revoked_subkeys") or {}) | set((last_seal() or {}).get("revoked_subs") or [])


def anchor_certs(store: dict, pinned: set[str] | None = None, revoked: bool = False) -> list:
    """Sin `revoked`, sin las llaves que Arx vio revocadas (revoked_fprs) ni las que lo están: con una llave revocada
    no se verifica nada nuevo (tampoco lo firmado con una fecha de antes de la revocación). Con él, todas.
    rev-firmas2: y una subllave que Arx vio revocada (revoked_sub_fprs) no firma nada, aunque el disco ya no lo diga."""
    import dataclasses
    certs = _anchor_certs(store, pinned)
    if revoked:
        return certs
    gone, subs = revoked_fprs(store), revoked_sub_fprs(store)
    out = []
    for c in certs:
        if c.revoked_at is not None or c.fpr in gone:
            continue
        if any(s.key.fpr in subs and s.revoked_at is None for s in c.subkeys):
            c = dataclasses.replace(c, subkeys=[dataclasses.replace(s, revoked_at=0, revoked_soft=False)
                                                if s.key.fpr in subs and s.revoked_at is None else s
                                                for s in c.subkeys])
        out.append(c)
    return out


def _anchor_certs(store: dict, pinned: set[str] | None = None) -> list:
    """Las llaves con que Arx comprueba los índices: solo las fijadas, con lo que digan los llaveros donde se fijaron y
    la copia que guarda Arx JUNTOS (revisión M1: root podía dejar en el disco una copia vieja de la llave sin la
    revocación o con otra caducidad; así no se pierde ninguna revocación y manda la autofirma más nueva). Un llavero que
    hoy trae OTRA llave con la misma huella no existe (la huella es el sha1 de la llave)."""
    from arx import openpgp
    pinned = pinned_fprs(store) if pinned is None else pinned
    blobs = []
    files = sorted({f for fpr, info in (store.get("anchors") or {}).items() if fpr in pinned
                    for f in info.get("files") or []})
    for f in files[:KEYRING_FILES_MAX]:
        try:
            with open(f, "rb") as fh:
                if os.fstat(fh.fileno()).st_size <= openpgp.MAX_KEYRING:
                    blobs.append(fh.read(openpgp.MAX_KEYRING + 1))
        except OSError:
            continue
    trusted = None
    try:
        with open(config.state_dir() / "pkgseal-keys.gpg", "rb") as fh:
            blobs.append(fh.read(openpgp.MAX_KEYRING + 1))
            trusted = len(blobs) - 1   # cuarta revisión de L3 (B2): la copia de Arx manda si el disco trae basura
    except OSError:
        pass
    key = (tuple(sorted(pinned)), tuple(hashlib.sha256(b).hexdigest() for b in blobs))
    with _lock:
        if _anchor_mem.get("key") == key:
            return list(_anchor_mem["certs"])
    certs = openpgp.merge_certs(blobs, want=set(pinned), trusted=trusted)
    with _lock:
        _anchor_mem.update(key=key, certs=tuple(certs))
    return certs


def _keep_keys_load() -> list:
    from arx import openpgp
    try:
        return openpgp.read_keyring((config.state_dir() / "pkgseal-keys.gpg").read_bytes())
    except (OSError, openpgp.Error, ValueError):
        return []


def _copy_blocks() -> dict:
    """{huella: bytes de esa llave} de la copia de Arx (pkgseal-keys.gpg): lo que se fijó de la base de rpm sigue ahí
    aunque root la quite de la base."""
    from arx import openpgp, pgpkeys
    try:
        with open(config.state_dir() / "pkgseal-keys.gpg", "rb") as fh:
            data = fh.read(openpgp.MAX_KEYRING + 1)
    except OSError:
        return {}
    out: dict = {}
    fpr = None
    try:
        for tag, body, raw in pgpkeys.raw_packets(data):
            if tag == 6:
                try:
                    fpr = openpgp._pubkey(body, strict=False).fpr
                except openpgp.Error:
                    fpr = None
            if fpr:
                out[fpr] = out.get(fpr, b"") + raw
    except (pgpkeys.PGPError, IndexError):
        return out
    return out


def _preserved(want: set | None = None) -> bytes:
    """rev-firmas (H1) y rev-firmas2: de la copia de Arx, lo que no puede perderse aunque el disco ya no lo traiga: por
    llave, solo lo que verifica contra su primaria y decide (openpgp.decisive: la revocación, la autofirma más nueva de
    cada identidad y la directa; de cada subllave revocada, la subllave, su unión y su revocación). Lo que alguien añada
    sin la llave privada no verifica: ni entra ni desaloja nada. La copia nunca retrocede."""
    from arx import openpgp
    try:
        with open(config.state_dir() / "pkgseal-keys.gpg", "rb") as fh:
            data = fh.read(openpgp.MAX_KEYRING + 1)
    except OSError:
        return b""
    # rev-firmas2 (2.ª): con la copia igual que la pasada anterior, ninguna cuenta criptográfica otra vez
    key = (hashlib.sha256(data).digest(), tuple(sorted(want)) if want is not None else None)
    with _lock:
        if _decisive_mem.get("key") == key:
            return _decisive_mem["out"]
    out = openpgp.decisive(data[:openpgp.MAX_KEYRING], want)
    with _lock:
        _decisive_mem.update(key=key, out=out)
    return out


_decisive_mem: dict = {}


def _keep_keys(files: list[str], extra: list[bytes] | None = None, want: set | None = None) -> None:
    """Copia de los llaveros fijados (binarios, concatenados) en el estado de Arx: si root borra o cambia uno, Arx sigue
    pudiendo comprobar con la llave que fijó. `extra`: llaves que no están en ningún fichero (las de la base de rpm).
    rev-firmas (H1): con lo que la copia de antes no puede perder (_preserved), DELANTE; rev-firmas2: cada llavero del
    disco, normalizado antes de entrar (solo los grupos de `want`, paquetes enteros: uno cortado al final no se traga lo
    de detrás) y la copia entera, hasta MAX_KEYRING (lo que no cabe del disco se queda fuera, nunca lo conservado)."""
    from arx import openpgp
    blobs = []
    for f in files:
        try:
            with open(f, "rb") as fh:
                raw = fh.read(openpgp.MAX_INPUT)
            blobs.append(openpgp.dearmor(raw.decode("ascii", "replace"), "PUBLIC KEY BLOCK")
                         if raw[:5] == b"-----" else raw)
        except (OSError, openpgp.Error):
            continue
    blobs += [b for b in extra or [] if b]
    if blobs:
        p = config.state_dir() / "pkgseal-keys.gpg"
        kept = _preserved(want)
        data = kept
        # rev-firmas2 (2.ª): por llave y por fichero, un grupo del disco que con lo conservado pasara de los topes de
        # _cert (como en merge_certs) no entra: la copia nunca lleva más de MAX_SIGS_PER_CERT + MAX_REVOCATIONS firmas
        # por llave, y lo que añada alguien no deja la llave fijada sin valer
        have = {fpr: g for fpr, g in openpgp.key_groups(kept)}
        for b in blobs:
            for fpr, g in openpgp.key_groups(b, want):
                trial = (have.get(fpr) or g[:1]) + g[1:]
                if openpgp._over_caps(trial):
                    continue
                enc = openpgp.encode_group(g)
                if len(data) + len(enc) > openpgp.MAX_KEYRING:
                    continue
                data += enc
                have[fpr] = trial
        digest = hashlib.sha256(data).hexdigest()
        try:   # lo mismo que ya hay: ni se reescribe (cada pasada lo cambiaba de inodo y el gate tenía que mirarlo)
            with open(p, "rb") as fh:
                if hashlib.sha256(fh.read(len(data) + 1)).hexdigest() == digest:
                    _announce("pkgseal-keys", digest)   # y se vuelve a decir: pone al día al gate si un anuncio se perdió
                    return
        except OSError:
            pass
        if not _may_write("pkgseal-keys", digest):
            return
        config.write_file(p, data)
        _announce("pkgseal-keys", digest)


# rev-pkgtofu2 (observación): una llave que espera a que su paquete se verifique se ve al momento en `arx status`, y si
# sigue esperando tras la SIGUIENTE pasada completa, aviso medio. Por qué una: cada pasada fija las llaves antes de
# verificar los paquetes, y lo de una transacción se verifica en la pasada que la ve, el primero y sin tope si su .deb
# está a mano (el depósito del gancho de dpkg, la caché de apt). Un paquete de llaves que llega con su llave nueva queda
# verificado en esa pasada y su llave se fija al empezar la siguiente; si tras esa sigue sin poder comprobarse, no es la
# espera normal y se dice. Una pasada es completa si no dejó para luego nada de una transacción (`left` = 0).
KEYRING_WAIT_PASSES = 1
_pass = threading.local()      # en el hilo de una pasada: las llaves de esa pasada (rpmtrust.repo_certs; N4)


def pass_certs() -> list | None:
    """Las llaves de la pasada en curso, si este hilo está en una (rpmtrust las usa en vez de las del sello guardado)."""
    return getattr(_pass, "certs", None)


def _keys_step(store: dict, anchors: dict, pkgs: dict, disk: dict, distros: tuple, initial: bool, now: float,
               events: list) -> tuple[dict, dict]:
    """Las llaves de esta pasada: (fijadas, por mirar). Revisión de pkgtofu:
      · las oficiales de la distribución (archivekeys, dentro del paquete firmado de Arx; también las de Arx) se fijan
        en cualquier pasada, no solo en el primer sello (H5): pro attach, una llave nueva de la distribución;
      · las de un llavero de un paquete de llaves de la distribución esperan (keyring_wait) a que ese paquete quede
        verificado contra una llave oficial y el fichero sea el que trajo; si no puede ser (fichero cambiado, una ruta
        puesta a mano, un paquete que nadie firmó), quedan por mirar; y si espera demasiado, se dice (H2);
      · solo se fija sin aviso lo que trae un paquete de llaves de la distribución (KEYRING_PACKAGES) verificado por un
        firmante de la distribución; lo de cualquier otro paquete, aunque lo firme la distribución (debian-keyring,
        distribution-gpg-keys: llaves de otros como datos), queda por mirar con «via», como el de terceros
        (rev-pkgtofu2, N1);
      · lo demás queda por mirar: «first» si ya estaba en el primer sello (aviso medio), y una entrada que ya está por
        mirar no se reescribe (H1: ni pierde «first» ni su fecha)."""
    anchors = dict(anchors or {})
    waiting = dict(store.get("keyring_wait") or {})
    untrusted = dict(store.get("untrusted_keys") or {})
    cur = int(store.get("full_passes") or 0)
    for fpr, files in disk.items():
        if fpr in anchors:
            if sorted(anchors[fpr].get("files") or []) != sorted(files):
                anchors[fpr] = {**anchors[fpr], "files": sorted(set(files) | set(anchors[fpr].get("files") or []))}
            continue
        if archivekeys.official(fpr, distros):
            anchors[fpr] = {"files": files, "how": "official", "since": int(now)}
            waiting.pop(fpr, None)
            untrusted.pop(fpr, None)
            if not initial:
                events.append(tr("official key {fpr} pinned ({label})", fpr=fpr[-16:],
                                 label=archivekeys.label(fpr) or "?"))
            continue
        owner, official_origin = _key_package(files, pkgs, anchors, distros)
        if owner and official_origin:
            anchors[fpr] = {"files": files, "how": f"package:{owner}", "since": int(now)}
            waiting.pop(fpr, None)
            untrusted.pop(fpr, None)
            if not initial:
                events.append(tr("key {fpr} added by the verified package {pkg}", fpr=fpr[-16:], pkg=owner))
            continue
        old = untrusted.get(fpr) or waiting.get(fpr) or {}
        keep = {"since": old.get("since", int(now)), **({"first": True} if initial or old.get("first") else {})}
        distro_owned = any(archivekeys.keyring_package(_package_name(f), distros) for f in files)
        if not owner and fpr not in untrusted and (distro_owned or _package_pending(files, pkgs)) \
                and not _keyring_failed(files, pkgs, distros, initial):
            # su paquete aún no se ha verificado (el de la distribución, o uno instalado en esta misma transacción): se
            # ve en `arx status` y, tras la pasada completa siguiente, aviso medio (KEYRING_WAIT_PASSES)
            waiting[fpr] = {"files": files, **keep, "pass": int((waiting.get(fpr) or {}).get("pass", cur))}
            continue
        waiting.pop(fpr, None)
        # H1: una entrada que ya estaba por mirar conserva «first» y su fecha
        untrusted[fpr] = {**(untrusted.get(fpr) or {}), "files": files, **keep, **({"via": owner} if owner else {})}
    store["keyring_wait"] = {k: v for k, v in waiting.items() if k in disk and k not in anchors}
    return anchors, {k: v for k, v in untrusted.items() if k not in anchors}


def _sealed_distro(store: dict, distros: tuple, how: str, rid: str | None, present: tuple, initial: bool,
                   accepted: set, now: float) -> tuple:
    """La distribución con cuyas listas se fija (rev-pkgtofu2, N3): la del primer sello, guardada en el sello y en el
    registro. Si después las llaves y os-release dicen otra (o una más), no se fija nada nuevo por la lista de la otra y
    se dice (alto) hasta que alguien con cuenta acepte el cambio; con llaves oficiales de varias distribuciones, la del
    sello, nunca la del ID. Que haya llaves oficiales de varias, se dice (medio)."""
    prev = store.get("distro") or {}
    sealed = tuple(sorted((last_seal() or {}).get("distro") or prev.get("sealed") or ()))
    new = tuple(sorted(distros))
    changed = None
    if not sealed or initial:
        sealed = new
    elif new != sealed:
        if not set(new) <= set(sealed) and f"distro_change|{'+'.join(new)}" not in accepted:
            old = prev.get("changed") or {}
            changed = {"to": list(new), "since": old.get("since", int(now)) if old.get("to") == list(new) else int(now)}
            distros = tuple(d for d in distros if d in sealed) or sealed
        else:
            sealed = new   # menos distribuciones (más estricto), o un cambio aceptado con cuenta
    store["distro"] = {"use": list(distros), "how": how, "id": rid, "sealed": list(sealed),
                       **({"changed": changed} if changed else {}),
                       **({"mixed": list(present)} if len(present) > 1 else {})}
    return tuple(distros)


def _package_name(path: str) -> str | None:
    """El paquete dueño de un llavero (sin la arquitectura), de la base de paquetes; None si nadie o no se sabe."""
    from arx.modules import provenance
    try:
        owner = provenance.package_of(path)
    except Exception:  # noqa: BLE001 - sin respuesta, no se da por de la distribución
        return None
    return owner.split(":", 1)[0] if owner else None


def _distro_signer(fpr: str | None, anchors: dict, distros: tuple) -> bool:
    """¿Esa llave firma por la distribución? Una oficial (archivekeys), o una fijada como oficial o por un paquete de
    llaves de la distribución (la rotación)."""
    if not fpr:
        return False
    if archivekeys.official(fpr, distros):
        return True
    how = str((anchors.get(fpr) or {}).get("how") or "")
    return how == "official" or (how.startswith("package:")
                                 and archivekeys.keyring_package(how.split(":", 2)[1], distros))


def _package_signers(owner: str, pkgs: dict) -> tuple[bool, list[str]]:
    """(¿verificado contra la firma?, quién firmó). dpkg: su registro del sello «signed» y las llaves de los índices que
    lo sirven; rpm: la cabecera instalada, verificada con las llaves fijadas (rpmtrust)."""
    if _backend() == "rpm":
        from arx.modules import rpmtrust
        signers = []
        try:
            for h in rpmtrust._headers(owner):
                v = rpmtrust.header_verified(h)
                if v is None:
                    return False, []
                signers.append(getattr(v, "primary", None))
        except Exception:  # noqa: BLE001 - sin poder leer la base, no se da por verificado
            return False, []
        return bool(signers), [s for s in signers if s]
    rec = _record_for({"pkgs": pkgs}, owner)
    if not rec or rec.get("lvl") != "signed":
        return False, []
    return True, list(rec.get("by") or [])


def _file_from_package(path: str, owner: str) -> bool | None:
    """¿El llavero es el que trajo su paquete? dpkg: su .md5sums sellado o, si es un conffile, el md5 de los Conffiles
    sellados (los /etc/apt/trusted.gpg.d/*.asc de debian-archive-keyring lo son); rpm: el resumen de la cabecera
    verificada. None si el paquete no lo describe (una ruta puesta a mano en su lista) o no se puede probar."""
    from arx.modules import provenance
    if _backend() == "rpm":
        from arx.modules import rpmtrust
        try:
            return rpmtrust.intact(path, owner)
        except Exception:  # noqa: BLE001
            return None
    try:
        ok = provenance.intact(path, owner)
    except Exception:  # noqa: BLE001
        ok = None
    if ok is not None:
        return ok
    st = _status_for(owner)
    conf = (st or {}).get("conffiles") or {}
    want = next((v for k, v in conf.items() if k == path or "/" + k.lstrip("/") == path), None)
    if want is None or conffiles_ok(owner) is not True:
        return None
    try:
        with open(path, "rb") as fh:
            return hashlib.md5(fh.read()).hexdigest() == want
    except OSError:
        return None


def _key_package(files: list[str], pkgs: dict, anchors: dict, distros: tuple) -> tuple[str | None, bool]:
    """(el paquete verificado que trae ese llavero tal cual, ¿es un paquete de llaves de la distribución que firmó la
    distribución?). Sin paquete verificado o con el fichero cambiado, (None, False). rev-pkgtofu2 (N1): que lo firme la
    distribución no basta; también firma paquetes que llevan llaves de otros como datos."""
    from arx.modules import provenance
    for f in files:
        try:
            owner = provenance.package_of(f)
        except Exception:  # noqa: BLE001 - sin respuesta de la base no se adopta nada
            owner = None
        if not owner:
            continue
        verified, signers = _package_signers(owner, pkgs)
        if not verified or _file_from_package(f, owner) is not True:
            continue
        keyring = archivekeys.keyring_package(owner.split(":", 1)[0], distros)
        official_origin = keyring and (any(_distro_signer(s, anchors, distros) for s in signers)
                                       if signers else True)   # un sello de antes, sin «by»: su paquete de llaves
        return owner, official_origin
    return None, False


def _package_pending(files: list[str], pkgs: dict) -> bool:
    """¿Algún llavero es de un paquete instalado que el sello aún no ha juzgado (recién instalado: se verifica en esta
    misma pasada)? En rpm no hay pendiente: la cabecera se verifica o no."""
    if _backend() == "rpm":
        return False
    for f in files:
        name = _package_name(f)
        if name is None:
            continue
        rec = next((r for k, r in pkgs.items() if k.split(":", 1)[0] == name), None)
        if rec is None or rec.get("lvl") in ("pending", "tofu"):
            return True
    return False


def _keyring_failed(files: list[str], pkgs: dict, distros: tuple = (), initial: bool = False) -> bool:
    """¿El paquete de llaves dueño de esos llaveros ya no va a poder dar por buena la llave? Sin dueño; un paquete con
    su manifiesto distinto del firmado («bad»); uno que nadie firmó («local», «mismatch»…); verificado pero con el
    fichero cambiado; o un fichero que su paquete no describe (ni en su .md5sums ni en sus Conffiles sellados: una ruta
    puesta a mano en su lista). Entonces lo que esperaba queda por mirar (H2). En rpm, en el primer sello, una cabecera
    que aún no se pudo comprobar espera una pasada (rev-pkgtofu2, N4), a la vista y con su aviso si sigue."""
    for f in files:
        name = _package_name(f)
        if name is None:
            return True
        if _backend() == "rpm":
            verified, _signers = _package_signers(name, pkgs)
            if not verified or _file_from_package(f, name) is not True:
                if initial and archivekeys.keyring_package(name, distros):
                    continue
                return True   # en rpm no hay «pendiente»: la cabecera se verifica o no
            continue
        rec = next((r for k, r in pkgs.items() if k.split(":", 1)[0] == name), None)
        if rec is None:
            continue          # aún sin sellar: espera
        if rec.get("bad") or rec.get("lvl") not in ("signed", "tofu", "pending"):
            return True
        if rec.get("lvl") == "signed" and _file_from_package(f, name) is not True:
            return True
    return False


def _apt_insecure() -> list[dict]:
    """Lo que hace que apt acepte lo que no está firmado (o congelado): fuentes trusted=yes y opciones de apt.conf."""
    from arx.modules import aptchain
    out = []
    for s in aptchain.sources():
        if s.get("trusted"):
            out.append({"what": "trusted=yes", "where": s.get("file"), "uris": s.get("uris")})
    import glob
    for f in ["/etc/apt/apt.conf", *sorted(glob.glob("/etc/apt/apt.conf.d/*"))]:
        try:
            with open(f, encoding="utf-8", errors="replace", newline="\n") as fh:
                text = fh.read(1 << 20)
        except OSError:
            continue
        for opt in ("AllowInsecureRepositories", "AllowDowngradeToInsecureRepositories", "AllowUnauthenticated",
                    "Check-Valid-Until"):
            for m in re.finditer(r"%s\s+\"?(true|1|yes|false|0|no)\"?" % re.escape(opt), text, re.I):
                val = m.group(1).lower() in ("true", "1", "yes")
                if (opt == "Check-Valid-Until") != val:   # Check-Valid-Until false es lo peligroso
                    out.append({"what": f"{opt}={'true' if val else 'false'}", "where": f})
    return out


# ── el paso ─────────────────────────────────────────────────────────────────
def packages(store: dict) -> dict:
    """Los registros de los paquetes de un sello (sin el de los guiones que no son de ninguno instalado con dpkg)."""
    return {k: r for k, r in (store.get("pkgs") or {}).items() if k != pkgscripts.SEAL_KEY and isinstance(r, dict)}


_deb_scripts: dict = {}     # (nombre, arquitectura) → los guiones del .deb firmado que se comparó en esta pasada


def _compare(m: dict, data: bytes | None, s: dict) -> str:
    """aptchain.compare, y de paso los guiones que trae ese mismo .deb (los juzga _judge_scripts)."""
    from arx.modules import aptchain
    if isinstance(m.get("scripts"), dict):
        _deb_scripts[(s["name"], s["arch"])] = m["scripts"]
    return aptchain.compare(m, data, s["conffiles"])


def _judge_scripts(rec: dict, cur: dict | None, deb: dict | None, lvl: str | None, now: float) -> None:
    """Los guiones instalados contra los del .deb firmado (la prueba) o, sin él, contra los sellados. Los que cuadran con
    lo firmado se sellan; una versión que solo conoce Launchpad no da por bueno un cambio (como el manifiesto, T5)."""
    if cur is None:
        return
    changed = pkgscripts.differ(rec.get("scr") or {}, cur)
    if deb is not None and not (lvl == "launchpad" and changed):
        wrong = pkgscripts.differ(deb, cur)
        if not wrong:
            rec["scr"] = cur
            rec.pop("scr_bad", None)
            return
        rec["scr_bad"] = {"names": wrong, "proved": True, "st": pkgscripts.state_of(cur), "at": int(now)}
    elif changed:
        rec["scr_bad"] = {"names": changed, "st": pkgscripts.state_of(cur), "at": int(now)}


def _scripts_step(pkgs: dict, inst: dict, todo: list, gone: dict, status_path: str | None) -> dict:
    """Lee los guiones instalados, sella los de lo nuevo y pone el primero en la cola lo que cambió sin cambiar de
    versión. Devuelve {clave: guiones de ahora}. Los de un paquete quitado sin purgar (dpkg corre su `postrm` al
    purgarlo) se comparan con los que tenía instalado."""
    from arx.modules import aptchain
    here = pkgscripts.present(aptchain.DPKG_INFO)
    out = {}
    for key, s in inst.items():
        cur = out[key] = pkgscripts.installed(s["name"], s["arch"], here)
        rec = pkgs[key]
        bad = rec.get("scr_bad") or {}
        if not isinstance(rec.get("scr"), dict):
            pkgs[key] = {**rec, "scr": cur}
        elif rec["scr"] != cur:
            if key not in todo:
                todo.insert(0, key)
        elif bad and not (bad.get("proved") and bad.get("st") == pkgscripts.state_of(cur)):
            pkgs[key] = {k: v for k, v in rec.items() if k != "scr_bad"}      # volvió a como estaba
    old = (gone.get(pkgscripts.SEAL_KEY) or {}).get("rc") or {}
    rc = {}
    for key, s in read_status(status_path, ("config-files",)).items():
        cur = pkgscripts.installed(s["name"], s["arch"], here)
        was = old.get(key) or {}
        base = was.get("scr") if was.get("ver") == s["version"] else (gone.get(key) or {}).get("scr")
        if not cur:
            continue
        if not isinstance(base, dict):
            rc[key] = {"ver": s["version"], "scr": cur}
            continue
        names = [n for n in cur if base.get(n) != cur[n]]
        rc[key] = {"ver": s["version"], "scr": base,
                   **({"scr_bad": {"names": sorted(names), "st": pkgscripts.state_of(cur)}} if names else {})}
    if rc:
        pkgs[pkgscripts.SEAL_KEY] = {"ver": "", "lvl": "scripts", "rc": rc}
    return out


def _rpm_scripts_step(pkgs: dict, before: dict, certs: list) -> None:
    got = pkgscripts.rpm_sweep(before.get("rpm") or {}, certs)
    if got is None:             # la base no contestó: se queda lo de antes
        if before:
            pkgs[pkgscripts.SEAL_KEY] = before
        return
    now, bad = got
    pkgs[pkgscripts.SEAL_KEY] = {"ver": "", "lvl": "scripts", "rpm": now, **({"rpm_bad": bad} if bad else {})}


def _scr_item(key: str, rec: dict) -> str:
    return f"scripts|{key}|{rec.get('ver')}|{(rec.get('scr_bad') or {}).get('st')}"


def script_finding(key: str, ver, names: list, proved: bool, item: str) -> dict:
    what = ", ".join(names)[:120]
    if proved:
        detail = tr("package {pkg} {ver}: its installed scripts ({names}) are not the ones in the package the "
                    "distribution signed", pkg=key, ver=ver, names=what)
    else:
        detail = tr("package {pkg} {ver}: its installed scripts ({names}) changed without the package being installed "
                    "again", pkg=key, ver=ver, names=what)
    return {"sev": "crit" if proved else "high", "kind": "pkg_script_changed", "set": "pkg_trust", "item": item,
            "detail": detail,
            "why": tr("the package manager runs them as root the next time it upgrades, removes or configures that "
                      "package. Before that, put the originals back with  apt-get download  and  dpkg-deb -e  (or  dnf "
                      "reinstall ); if you edited them yourself:  sudo arx accept"),
            "target": {"package": key, "version": ver}, "fp_key": f"pkg_script_changed|{key}"}


def _script_findings(store: dict, known: set) -> list[dict]:
    pkgs = store.get("pkgs") or {}
    extra = pkgs.get(pkgscripts.SEAL_KEY) or {}
    out = []
    for key, rec in [*packages(store).items(), *(extra.get("rc") or {}).items()]:
        bad = rec.get("scr_bad")
        if bad and _scr_item(key, rec) not in known:
            out.append(script_finding(key, rec.get("ver"), bad.get("names") or [], bool(bad.get("proved")),
                                      _scr_item(key, rec)))
    for b in extra.get("rpm_bad") or []:
        item = f"scripts|{b.get('nevra')}|{b.get('why')}|{b.get('d')}"
        if item not in known:
            out.append(script_finding(b.get("nevra"), "", [tr("rpm scriptlets and triggers")],
                                      b.get("why") != "changed", item))
    return out


def scripts_before_transaction(info: str | None = None) -> list[dict]:
    """Lo que pregunta el gancho de dpkg antes de cada operación: los guiones que ya no son los sellados, de los paquetes
    que siguen en la versión sellada. No comprueba firmas (dpkg espera): eso, la próxima pasada. No decide nada."""
    from arx.modules import aptchain
    store = load()
    if bound(store) == "tampered":
        return []
    if STATUS == _REAL_STATUS and dpkg_busy(locks=()) == "updates":
        return []     # una transacción cortada: los guiones ya son los nuevos y status aún no lo dice
    here = pkgscripts.present(info or aptchain.DPKG_INFO)
    known, out = _accepted(), []
    rc = ((store.get("pkgs") or {}).get(pkgscripts.SEAL_KEY) or {}).get("rc") or {}
    for states, recs in ((_LIVE, packages(store)), (("config-files",), rc)):
        for key, s in read_status(None, states).items():
            rec = recs.get(key) or {}
            if rec.get("ver") != s["version"] or not isinstance(rec.get("scr"), dict):
                continue
            cur = pkgscripts.installed(s["name"], s["arch"], here)
            names = pkgscripts.differ(rec["scr"], cur) if states is _LIVE else \
                [n for n in cur if rec["scr"].get(n) != cur[n]]
            item = _scr_item(key, {"ver": s["version"], "scr_bad": {"st": pkgscripts.state_of(cur)}})
            if names and item not in known:
                out.append(script_finding(key, s["version"], names, False, item))
    return out


def _record_for(store: dict, pkg: str) -> dict | None:
    pkgs = store.get("pkgs") or {}
    if pkg in pkgs:
        return pkgs[pkg]
    name, _, arch = pkg.partition(":")
    if arch:
        return None
    hits = [v for k, v in pkgs.items() if k.split(":", 1)[0] == name]
    return hits[0] if len(hits) == 1 else None


def dpkg_busy(updates: str = UPDATES_DIR, locks=DPKG_LOCKS) -> str | None:
    """¿Está dpkg a mitad de una transacción? Por qué («updates», «lock», «dpkg.log») o None."""
    try:
        if any(n.isdigit() for n in os.listdir(updates)):
            return "updates"
    except OSError:
        pass
    try:
        from arx.modules.response import policy
        if policy._package_manager_running(locks=locks):
            return "lock"
    except Exception:  # noqa: BLE001 - sin /proc/locks legible, lo dicen los otros dos
        pass
    try:
        from arx.modules import pkgtx
        if pkgtx.open_now():
            return "dpkg.log"
    except Exception:  # noqa: BLE001
        pass
    return None


def _unsettled(gen0, status_path: str | None) -> bool:
    """¿Cambió la base de dpkg desde el principio de la pasada, o está a medias ahora? Con otro status (un árbol de
    prueba), solo lo primero: el dpkg de esta máquina no es el suyo."""
    if status_path is not None:
        return False
    try:
        from arx.modules import pkgdb
        if pkgdb.generation() != gen0:
            return True
    except Exception:  # noqa: BLE001
        return True
    return STATUS == _REAL_STATUS and dpkg_busy() is not None


def due(now: float | None = None) -> bool:
    if _backend() not in ("dpkg", "rpm"):
        return False
    now = time.monotonic() if now is None else now
    if _unsaid[0] and now >= _unsaid[0]:
        return True   # lo que el gate no tomó la vez anterior
    try:
        from arx.modules import pkgdb
        gen = pkgdb.generation()
    except Exception:  # noqa: BLE001
        gen = None
    cap = _deferred_cap()
    capped = cap is not None and time.time() >= cap
    capped_or = capped or _scripts_moved(now)
    if not (_last[1] != gen or not _last[0] or now - _last[0] >= EVERY_S or capped_or):
        return False
    if _backend() == "dpkg" and dpkg_busy():
        if cap is not None:
            return capped   # N12: lo ya aplazado no espera además aquí: su plazo cuenta desde la primera vez
        if not _busy_since[0]:
            _busy_since[0], _busy_wall[0] = now, time.time()
        if now - _busy_since[0] < BUSY_MAX_S:
            return False   # H6: dpkg a medias; la pasada, cuando termine
    else:
        _busy_wall[0] = 0.0
    _busy_since[0] = 0.0
    return True


SCRIPTS_LOOK_S = 60.0
SCRIPTS_STAMP, SCRIPTS_SAID = "pkg-scripts.stamp", "pkg-scripts.said"
_scr_look: list = [0.0, None, False]    # última mirada, la firma de los guiones en la última pasada, ¿han cambiado?


def _scripts_moved(now: float) -> bool:
    """¿Ha cambiado algún guion de dpkg desde la última pasada? Como mucho una mirada por minuto (un listado y un stat por
    guion): editar uno en el sitio no mueve la base."""
    if _backend() != "dpkg" or _scr_look[1] is None:
        return False
    if now - _scr_look[0] >= SCRIPTS_LOOK_S:
        from arx.modules import aptchain
        _scr_look[0] = now
        _scr_look[2] = pkgscripts.signature(aptchain.DPKG_INFO) != _scr_look[1]
    return _scr_look[2]


def _scripts_stamp(started_ns: int) -> None:
    """La hora de la última mirada, para el gancho de dpkg (packaging/dpkg-guard): solo pregunta a Arx si hay un guion
    posterior."""
    base = config.run_dir()
    if base is None:
        return
    try:
        path = base / SCRIPTS_STAMP
        config.write_file(path, "")
        os.utime(path, ns=(started_ns, started_ns))
    except Exception:  # noqa: BLE001 - sin la marca, el gancho no pregunta y lo mira la pasada del servicio
        pass


def hook_scripts() -> list[dict]:
    """El gancho de dpkg: lo que hay que decir ahora de los guiones que están a punto de correr (una vez cada cosa)."""
    started = time.time_ns()
    found = scripts_before_transaction()
    if not found:
        _scripts_stamp(started)
        return []
    base = config.run_dir()
    said_path = base / SCRIPTS_SAID if base is not None else None
    try:
        said = json.loads(said_path.read_bytes()) if said_path is not None else []
        said = said if isinstance(said, list) else []
    except (OSError, ValueError):
        said = []
    new = [f for f in found if f["item"] not in said]
    if new and said_path is not None:
        with contextlib.suppress(Exception):
            config.write_file(said_path, json.dumps((said + [f["item"] for f in new])[-500:]))
    if not new:
        _scripts_stamp(started)     # todo lo que hay está dicho: hasta que cambie otro guion no se vuelven a leer
    return new


def _deferred_cap() -> float | None:
    """N12: cuándo vence el plazo del paquete aplazado más antiguo (hora del reloj), o None si no hay ninguno."""
    try:
        pkgs = (load() or {}).get("pkgs") or {}
    except Exception:  # noqa: BLE001
        return None
    ts = [float(r["deferred_since"]) for r in pkgs.values() if isinstance(r, dict) and r.get("deferred_since")]
    return min(ts) + BUSY_MAX_S if ts else None


def update_safely(record=None, wait: float = 0.0) -> bool:
    """Una pasada, si no va otra (`wait`: segundos que espera a que acabe la que va, y entonces hace la suya con lo de
    ahora). Devuelve si pasó."""
    if not (_run_lock.acquire(timeout=wait) if wait > 0 else _run_lock.acquire(blocking=False)):
        return False
    try:
        from arx.modules import pkgdb
        _last[1] = pkgdb.generation()
        _last[0] = time.monotonic()
        _unsaid[0] = 0.0
        from arx.modules import aptchain
        started = time.time_ns()
        _scr_look[:] = [_last[0], pkgscripts.signature(aptchain.DPKG_INFO) if _backend() == "dpkg" else None, False]
        res = update(record=record)
        if _scr_look[1] is not None and not res.get("unsaid"):
            _scripts_stamp(started)
        if res.get("left"):     # una transacción grande: lo que quedó, en un minuto (no en seis horas)
            _last[0] = time.monotonic() - EVERY_S + 60
    except Exception:  # noqa: BLE001 - un fallo aquí no tumba al guardián; lo dice vitals por el hilo
        pass
    finally:
        _run_lock.release()
    return True


def update(record=None, now: float | None = None, download: bool = True, status_path: str | None = None) -> dict:
    """Una pasada: fija las llaves, sella lo nuevo y verifica lo pendiente. Devuelve un resumen."""
    from arx.modules import aptchain
    now = time.time() if now is None else now
    if record is None:
        from arx.modules import response
        record = response.record
    store, state = judge()
    store = dict(store)
    if state == "tampered":
        # C2: el sello no es el que dice el registro (reescrito o borrado). Se dice en crítico (lo recoge findings) y
        # se rehace SOLO con lo que se pueda probar contra la firma: nada vuelve a «tofu», y las llaves son las huellas
        # del último sello (de la copia de Arx o de los llaveros de apt: la huella es el sha1 de la llave)
        seal = last_seal() or {}
        fprs = set(seal.get("anchors") or [])
        store = {"v": 1, "sealed": True, "tampered": {"at": int(now), "root": seal.get("root"),
                                                       "found": store.get("root"),
                                                       **({"unsealed": True} if _unconfirmed(store) else {})},
                 "anchors": {}, "pkgs": {}}
        disk_now = current_anchors()
        store["anchors"] = {c.fpr: {"files": disk_now.get(c.fpr, []), "how": "sealed", "since": int(now)}
                            for c in _keep_keys_load() if c.fpr in fprs}
        for fpr in fprs - set(store["anchors"]):
            if fpr in disk_now:
                store["anchors"][fpr] = {"files": disk_now[fpr], "how": "sealed", "since": int(now)}
    first = state == "fresh"
    store["sealed"] = True
    store.setdefault("v", 1)
    anchors = dict(store.get("anchors") or {})
    pkgs = dict(store.get("pkgs") or {})
    events = []
    # 1) llaves
    disk = current_anchors()
    keep_first = None
    initial = first and not anchors   # C2: solo la primera vez de verdad (nunca tras un sello borrado o reescrito)
    accepted = _accepted()
    distros, dhow, rid = archivekeys.resolve(disk, _backend())
    distros = _sealed_distro(store, distros, dhow, rid, archivekeys.present(disk, _backend()), initial, accepted, now)
    # N4: en rpm, lo que se verifica en esta pasada (la cabecera de un paquete de llaves), con sus llaves: las fijadas
    # y las oficiales que hay en el disco (en el primer sello aún no hay sello guardado). En dpkg no hace falta: los
    # paquetes se juzgan con los registros del sello
    pre = {**anchors, **{f: {"files": fs} for f, fs in disk.items() if archivekeys.official(f, distros)}}
    _pass.certs = anchor_certs({"anchors": pre}, set(pre)) if _backend() == "rpm" else None
    try:
        anchors, untrusted_now = _keys_step(store, anchors, pkgs, disk, distros, initial, now, events)
    finally:
        _pass.certs = None
    for fpr in [*untrusted_now, *(store.get("keyring_wait") or {})]:
        if f"key|{fpr}" in accepted and fpr in disk:   # `arx accept` con cuenta: pasa a fijada
            anchors[fpr] = {"files": disk[fpr], "how": "accepted", "since": int(now)}
            (store.get("keyring_wait") or {}).pop(fpr, None)
    untrusted = {k: v for k, v in untrusted_now.items() if k in disk and k not in anchors}
    material: dict = {}
    if _backend() == "rpm":
        # L3-4: en rpm lo que decide es la base (rpm --import); una llave importada a mano que ningún repositorio con
        # gpgcheck usa (ni aceptó una cuenta) firma paquetes que rpm instalará: se dice, y Arx no la usa. Las que dnf
        # importa en el primer sello (gpgkey=https:// de docker-ce, pkgs.k8s.io…) ya estaban: por mirar, medio (H1).
        # rev-pkgtofu2 (N2): aceptada con cuenta, se fija, y su material va a la copia de Arx (pkgseal-keys.gpg): no
        # está en ningún fichero, y sin fijarla las cabeceras que firma (kubelet de pkgs.k8s.io) no se verificaban
        try:
            from arx.modules import repokeys
            before = store.get("untrusted_keys") or {}
            for nvr, k in repokeys.imported():
                if getattr(k, "material", None) and k.fpr in anchors:
                    material[k.fpr] = k.material
                if k.fpr in anchors or archivekeys.official(k.fpr, distros):
                    continue
                if f"key|{k.fpr}" in accepted:
                    anchors[k.fpr] = {"files": [f"rpmdb:{nvr}"], "how": "accepted", "since": int(now)}
                    untrusted.pop(k.fpr, None)
                    if getattr(k, "material", None):
                        material[k.fpr] = k.material
                    continue
                if k.fpr not in untrusted:
                    old = before.get(k.fpr) or {}
                    untrusted[k.fpr] = {"files": [f"rpmdb:{nvr}"], "since": old.get("since", int(now)),
                                        **({"first": True} if initial or old.get("first") else {})}
        except Exception:  # noqa: BLE001 - sin respuesta de rpm, nada nuevo que decir
            pass
    kept = _copy_blocks() if any(f.startswith("rpmdb:") for a in anchors.values() for f in a.get("files") or []) \
        else {}
    extra = [material.get(fpr) or kept.get(fpr) for fpr, a in sorted(anchors.items())
             if any(f.startswith("rpmdb:") for f in a.get("files") or [])]
    files_now = sorted({f for a in anchors.values() for f in a.get("files") or [] if not f.startswith("rpmdb:")})
    if initial:
        # la copia de las llaves, DESPUÉS del sello en el registro: una copia sin sello es rastro de un sello borrado
        # (bound la da por manipulada). Escrita antes, una primera pasada cortada (el guardián reiniciado al poner la
        # autoprotección, una actualización) dejaba la copia sin sello y el guardián siguiente daba el crítico
        keep_first = (files_now, extra, set(anchors))
    else:
        _keep_keys(files_now, extra, set(anchors))
    store["untrusted_keys"] = untrusted
    store["anchors"] = anchors
    if _backend() == "rpm":
        from arx.modules import rpmtrust
        store["insecure"] = rpmtrust.unsigned_repos()
    else:
        store["insecure"] = _apt_insecure()
    # 2) paquetes
    inst = read_status(status_path)
    todo = []
    lists = _lists_sig()
    relook = lists != store.get("lists")    # M2: con índices nuevos, lo «local» se vuelve a mirar (una versión que
    store["lists"] = lists                  # hoy no sirve nadie puede servirla mañana un repositorio firmado)
    began = _first_sealed(pkgs)
    for key, s in inst.items():
        data, _p = aptchain.installed_md5sums(s["name"], s["arch"])
        md5d, cfd = _digest(data), _conf_digest(s["conffiles"])
        rec = pkgs.get(key)
        if rec is None:
            pkgs[key] = {"ver": s["version"], "md5": md5d, "cf": cfd, "lvl": "tofu" if first else "pending",
                         "at": int(now), **({"first": True} if first else {})}
            if not first and state != "tampered":
                pkgs[key]["txn"] = True     # A1: instalado ahora; dpkg usó un .deb que Arx tiene que poder ver
                todo.insert(0, key)
            else:
                todo.append(key)
        elif rec.get("ver") == s["version"] and rec.get("md5") == md5d and rec.get("cf") == cfd:
            if not rec.get("first") and (rec.get("lvl") == "tofu" or (rec.get("lvl") == "local" and rec.get("at") == began
                                         and not any(rec.get(k) for k in ("bad", "changed", "txn", "prev")))):
                # del primer sello, hecho por una versión que no lo anotaba
                rec = pkgs[key] = {**rec, "first": True}
            if (rec.get("bad") or {}).get("kind") == "tamper":   # se volvió a dejar como estaba: lo dicho, dicho está
                rec = dict(rec)
                rec.pop("bad", None)
                pkgs[key] = rec
            if rec.get("lvl") in ("tofu", "pending") or (relook and rec.get("lvl") in ("local", "launchpad")) or \
                    (rec.get("lvl") == "self_unsigned" and now - float(rec.get("tried") or 0) >= SELF_RECHECK_S):
                todo.append(key)
        elif rec.get("ver") == s["version"]:
            if _reinstalled(s, rec):
                pkgs[key] = _another_build(s, rec, md5d, cfd, now, _bad_item(key, rec) in accepted)
            else:
                # el manifiesto cambió sin cambiar la versión: solo vale si es el del .deb firmado
                rec = dict(rec)
                rec["changed"] = {"md5": md5d, "cf": cfd, "at": int(now)}
                pkgs[key] = rec
            todo.insert(0, key)
        else:
            pkgs[key] = _another_build(s, rec, md5d, cfd, now, _bad_item(key, rec) in accepted)
            todo.insert(0, key)
    removed = {k: pkgs.pop(k) for k in [k for k in pkgs if k not in inst]}
    if quit_ := packages({"pkgs": removed}):   # lo que se supo de ellos: su purga puede llegar mucho después
        left = {k: r for k, r in (store.get("left") or {}).items() if k not in quit_}
        left.update({k: {"ver": r.get("ver"), "signed": _came_signed(r)} for k, r in quit_.items()})
        store["left"] = dict(list(left.items())[-MAX_LEFT:])
    scr_now = _scripts_step(pkgs, inst, todo, removed, status_path) if _backend() == "dpkg" else {}
    _deb_scripts.clear()
    # 3) verificar (lo cambiado primero, luego lo sensible)
    prio = {n: i for i, n in enumerate(PRIORITY)}

    moved = {k for k, cur in scr_now.items() if pkgs[k].get("scr") != cur}   # guiones cambiados

    def order(k):
        """Lo cambiado primero; luego lo que ya tiene su .deb a mano (no cuesta descarga), lo sensible y lo que hace
        más que no se intenta (así lo que no se puede verificar no deja sin turno al resto)."""
        r, s = pkgs[k], inst[k]
        hot = 0 if (r.get("changed") or r.get("lvl") == "pending" or k in moved) else 1
        local = 0 if aptchain.local_debs(s["name"], s["version"], s["arch"]) else 1
        return (hot, local, prio.get(k.split(":", 1)[0], len(prio)), r.get("tried") or 0)
    if relook or first or state == "tampered":
        # punto 7 (a): lo que hoy está en un índice firmado se anota (sha256, tamaño): cuando el espejo lo borre (salió
        # otra versión), el .deb se puede buscar en los archivos históricos y probar con lo que Arx VIO firmado
        _witness(pkgs, inst, anchor_certs(store, set(anchors)), now)
    # revisión de L3 (R1): el sello puede estar reescrito con un pkg_manifest_sealed añadido después (root tiene la llave
    # de ahora): lo «firmado» se vuelve a probar contra su .deb, lo más sensible al arrancar y lo demás poco a poco
    rv = [k for k, r in pkgs.items() if k in inst and r.get("lvl") in ("signed", "launchpad") and k not in set(todo)]
    rv.sort(key=lambda k: (0 if (not _rv_started[0] and k.split(":", 1)[0] in PRIORITY) else 1, pkgs[k].get("rv") or 0))
    for k in rv[:REVERIFY_PER_RUN if _rv_started[0] else max(REVERIFY_PER_RUN, len(PRIORITY))]:
        pkgs[k] = {**pkgs[k], "rv": int(now)}
        todo.append(k)
    _rv_started[0] = True
    todo.sort(key=order)
    # revisión de L3 (R2): lo de una transacción con su .deb a mano (el depósito o la caché de apt) se verifica entero,
    # sin el tope por pasada (no cuesta descarga); el tope es para lo que hay que bajar
    hot_local = [k for k in todo if (pkgs[k].get("txn") or pkgs[k].get("changed") or k in moved)
                 and aptchain.local_debs(inst[k]["name"], inst[k]["version"], inst[k]["arch"])]
    rest = [k for k in todo if k not in set(hot_local)]
    left = sum(1 for k in rest[VERIFY_PER_RUN:] if pkgs[k].get("txn") or pkgs[k].get("changed") or k in moved)
    todo = hot_local + rest[:VERIFY_PER_RUN]
    _revocations(store, anchors, now)   # rev-firmas (H1): una llave fijada revocada no verifica nada nuevo
    certs = anchor_certs(store, set(anchors))   # las de esta pasada (ya atadas: fijadas, selladas o aceptadas)
    if _backend() == "rpm":
        _rpm_scripts_step(pkgs, removed.get(pkgscripts.SEAL_KEY) or {}, certs)
    _snap_certs[0] = certs
    _snap_left[0] = SNAPSHOT_PER_RUN
    _apt_left[0] = APT_PER_RUN
    _apt_until[0] = time.monotonic() + APT_PASS_MAX_S
    _apt_ok[0] = status_path is None and STATUS == _REAL_STATUS and download
    _nodeb.clear()
    wanted = {(inst[k]["name"], inst[k]["arch"], inst[k]["version"]) for k in todo}
    known: set = set()
    unsupported: dict = {}   # índices firmados en un formato que Arx no admite (se dice el repositorio, no el paquete)
    records = aptchain.signed_records(certs, wanted, known, unsupported) if todo and certs else {}
    if todo and certs:
        store["indexes_unsupported"] = unsupported
    served_by = {tuple(k): prefix for prefix, u in unsupported.items() for k in u.get("pkgs") or []}
    budget = _budget(store, now)
    verified = mismatched = 0
    before_recs = {k: pkgs[k] for k in todo}
    try:
        from arx.modules import pkgdb
        gen0 = pkgdb.generation()
    except Exception:  # noqa: BLE001
        gen0 = None
    for key in todo:
        s = inst[key]
        lvl, deb = _verify_one(s, records.get((s["name"], s["arch"], s["version"])), download, budget,
                               s["name"] in known, certs, pkgs[key].get("seen"))
        if s["name"] == SELF and lvl in (None, "local"):   # H12: sin un índice firmado que lo sirva, con su firma
            lvl, deb = _verify_self(s, download, budget, pkgs[key])
        rec = dict(pkgs[key])
        rec["tried"] = int(now)
        changed = rec.pop("changed", None)
        if lvl == "unavailable" and s["name"] in _nodeb:   # sin su .deb ni por apt: «sin comprobar», en el estado
            rec["nodeb"] = _nodeb[s["name"]]
        else:
            rec.pop("nodeb", None)
        if lvl is None and (s["name"], s["arch"], s["version"]) in served_by:
            rec["idx"] = served_by[(s["name"], s["arch"], s["version"])]   # lo dice el aviso del índice, no el paquete
        else:
            rec.pop("idx", None)
        if lvl == "launchpad" and changed:
            # tercera revisión de L3 (T5): un manifiesto que cambió tras sellarse, sin cambiar de versión, solo se da
            # por bueno si es una reinstalación del .deb FIRMADO (lo que apt puede volver a bajar de un índice). Lo que
            # solo Launchpad conoce (una versión que ningún índice sirve) no se reinstala con apt: que hoy case con lo
            # de Launchpad no blanquea el cambio (sería lo que hace quien rehízo el .md5sums para esconder un binario)
            rec["bad"] = {"kind": "tamper", "md5": changed["md5"], "via": "launchpad", "at": int(now)}
        elif lvl in ("signed", "launchpad"):
            if changed:
                rec.update(md5=changed["md5"], cf=changed["cf"])
            rec.update(lvl=lvl, deb=deb, at=int(now))
            if s["name"] in KEEP_FILES:   # rev-firmas (H3): lo que se compara cuando sigue en marcha tras actualizarse
                data, _p = aptchain.installed_md5sums(s["name"], s["arch"])
                sums = aptchain.parse_md5sums((data or b"").decode("utf-8", "replace")) or {}
                files = {f: sums[f] for f in KEEP_FILES[s["name"]] if f in sums}
                if files:
                    rec["files"] = files
            # quién firmó los índices que sirven ese .deb: una llave que trae este paquete solo se fija sin aviso si lo
            # firmó la distribución (revisión de pkgtofu)
            by = sorted({r["signer"] for r in records.get((s["name"], s["arch"], s["version"])) or []
                         if r.get("signer") and r.get("sha256") in (None, deb)})
            if by:
                rec["by"] = by
            else:
                rec.pop("by", None)
            # 0.1.3 (U2): con qué llave (la primaria que firmó su índice); el juicio de los set-uid solo acepta las de
            # la distribución. Launchpad (TLS, el ancla de Canonical) no tiene llave; un archivo histórico, tampoco aquí
            signer = "launchpad" if lvl == "launchpad" else next(
                (r.get("signer") for r in records.get((s["name"], s["arch"], s["version"])) or []
                 if r.get("sha256") == deb and r.get("signer")), None)
            if signer:
                rec["signer"] = signer
            else:
                rec.pop("signer", None)
            rec.pop("bad", None)
            rec.pop("txn", None)
            verified += 1
        elif lvl == "mismatch":
            # cambiado sin cambiar de versión y distinto de lo firmado: reescrito a mano (probado contra el .deb)
            rec["bad"] = {"kind": "tamper" if changed else "mismatch", "proved": True,
                          "md5": changed["md5"] if changed else rec.get("md5"), "deb": deb, "at": int(now)}
            if not changed:
                rec["lvl"] = "mismatch"
            rec.pop("txn", None)
            mismatched += 1
        elif lvl == "unsigned":   # H12: Arx de una versión sin declaración firmada (candidata o compilación propia)
            rec.pop("txn", None)
            if changed:
                rec["bad"] = {"kind": "tamper", "md5": changed["md5"], "at": int(now)}
            else:
                rec["lvl"] = "self_unsigned"
                if (rec.get("bad") or {}).get("kind") == "unverified":
                    rec.pop("bad", None)
        elif lvl == "local":
            rec.pop("txn", None)
            if changed:
                rec["bad"] = {"kind": "tamper", "md5": changed["md5"], "at": int(now)}
            else:
                rec["lvl"] = "local"
                if rec.get("prev_lvl") == "signed":   # lo que era de la distribución, sustituido por algo sin firma
                    rec["bad"] = {"kind": "unsigned", "md5": rec.get("md5"), "at": int(now)}
        else:   # sin prueba posible ahora
            if changed:
                rec["bad"] = {"kind": "tamper", "md5": changed["md5"], "at": int(now)}
            elif lvl == "unavailable" and rec.get("txn") and rec.get("lvl") == "pending":
                # A1: una versión nueva (o un paquete nuevo) sin el .deb que usó dpkg (el gancho lo enlaza antes de
                # desempaquetar), sin él en la caché y sin poder bajarlo: nada prueba que el manifiesto sea el firmado
                rec["bad"] = {"kind": "unverified", "md5": rec.get("md5"), "at": int(now),
                              **({"nospace": True} if aptchain.deb_filename(s["name"], s["version"], s["arch"])
                                 in _skipped() else {})}
        _judge_scripts(rec, scr_now.get(key), _deb_scripts.pop((s["name"], s["arch"]), None), lvl, now)
        pkgs[key] = rec
    # H6: si dpkg empezó otra transacción mientras se verificaba (la base cambió o está a medias), un manifiesto
    # «cambiado sin cambiar de versión» de esta pasada puede ser solo lo que dpkg aún no terminó: no se dice todavía;
    # la pasada se repite en cuanto dpkg acabe (con `left`, en un minuto)
    deferred = [k for k in todo if (pkgs[k].get("bad") or {}).get("kind") in ("tamper", "mismatch")
                and (pkgs[k].get("bad") or {}).get("at") == int(now)
                and (before_recs[k].get("bad") or {}).get("kind") not in ("tamper", pkgs[k]["bad"]["kind"])
                or (pkgs[k].get("scr_bad") or {}).get("at") == int(now) and not before_recs[k].get("scr_bad")]
    redeferred: set = set()
    if deferred and _unsettled(gen0, status_path):
        # A2 (revisión): cada paquete se aplaza como mucho BUSY_MAX_S desde la primera vez (dpkg «a medias» para siempre
        # lo puede fingir root: un updates/0000, un apt parado con SIGSTOP); pasado ese tiempo se dice, con el motivo
        for k in deferred:
            since = float(before_recs[k].get("deferred_since") or (min(_busy_wall[0], now) if _busy_wall[0] else now))
            if now - since < BUSY_MAX_S:
                pkgs[k] = {**before_recs[k], "deferred_since": since}
                redeferred.add(k)
                left += 1
            else:
                pkgs[k] = {**pkgs[k], **({"bad": {**pkgs[k]["bad"], "busy": True}} if pkgs[k].get("bad") else {})}
                pkgs[k].pop("deferred_since", None)
    for k in todo:   # juzgado (o sin nada que aplazar): el plazo empieza de nuevo la próxima vez
        if "deferred_since" in pkgs[k] and k not in redeferred:
            pkgs[k] = {kk: vv for kk, vv in pkgs[k].items() if kk != "deferred_since"}
    for key, rec in pkgs.items():
        bad = rec.get("bad")
        if bad and _bad_item(key, rec) in accepted:   # aceptado con cuenta: ese contenido pasa a ser el sellado
            rec = dict(rec)
            rec.pop("bad", None)
            if bad.get("md5"):
                rec["md5"] = bad["md5"]
            rec["lvl"] = "accepted"
            pkgs[key] = rec
        if rec.get("scr_bad") and key in scr_now and _scr_item(key, rec) in accepted:
            pkgs[key] = {**{k: v for k, v in rec.items() if k != "scr_bad"}, "scr": scr_now[key]}
    said = store.get("tampered")
    if isinstance(said, dict) and said.get("unsealed") and said.get("at") != int(now) and left == 0 \
            and all(r.get("tried") for r in pkgs.values() if r.get("lvl") == "pending"):
        # todo se volvió a mirar contra la firma: lo que no se pudo probar lo dice ya su propio aviso
        del store["tampered"]
    store["pkgs"] = pkgs
    store["budget"] = budget
    if left == 0:   # una pasada completa: nada de una transacción quedó para luego (KEYRING_WAIT_PASSES)
        store["full_passes"] = int(store.get("full_passes") or 0) + 1
    store["root"] = root_of(store)
    before = load() or {}
    old_root = before.get("root") if state != "tampered" else None
    sealed_distro = sorted((store.get("distro") or {}).get("sealed") or [])
    sealed_revoked = sorted(store.get("revoked_keys") or {})
    sealed_subs = sorted(store.get("revoked_subkeys") or {})
    if store["root"] != old_root or first or now - (store.get("sealed_at") or 0) >= RESEAL_S \
            or (last_seal() or {}).get("distro") != sealed_distro \
            or sorted((last_seal() or {}).get("revoked") or []) != sealed_revoked \
            or sorted((last_seal() or {}).get("revoked_subs") or []) != sealed_subs:
        # C2: primero el registro (con la raíz nueva, la de antes y las huellas fijadas), después el fichero: un corte
        # entre los dos deja un fichero con la raíz anterior, que el registro también nombra
        store["sealed_at"] = int(now)
        turns = _unsaid[1]
        if not _may_write("pkgseal", hashlib.sha256(config.serialized(store)).hexdigest()):
            # el gate no tomó la huella: ni registro ni fichero (el registro nombraría una raíz que el disco no tiene)
            return _set_aside(store)
        entry = {"kind": "pkg_manifest_sealed", "sev": "info", "root": store["root"], "prev": old_root,
                 "anchors": sorted(anchors), "distro": sealed_distro, "revoked": sealed_revoked,
                 "revoked_subs": sealed_subs,
                 "packages": len(packages(store)),
                 "signed": sum(1 for r in pkgs.values() if r.get("lvl") == "signed"),
                 "fp_key": "pkg_manifest_sealed",
                 "detail": tr("package manifests sealed: {n} packages, {s} verified against the distribution's "
                              "signature", n=len(packages(store)), s=sum(1 for r in pkgs.values() if r.get("lvl") == "signed"))
                 + ("; " + "; ".join(events) if events else "")}
        if not _say_seal(entry):
            _put_off(turns)
            return _set_aside(store)
        _save(store, said=True)
        _remember_seal(entry, saved=True)
        if keep_first is not None:
            _keep_keys(*keep_first)
    elif store != before and not _save(store):
        return _set_aside(store)
    _aside["store"] = None
    # R2: lo que aún espera a verificarse (una transacción sin probar) no sale nunca del depósito
    keep_names = {aptchain.deb_filename(inst[k]["name"], inst[k]["version"], inst[k]["arch"])
                  for k, r in pkgs.items() if k in inst and r.get("lvl") == "pending" and not r.get("bad")}
    _clean_spool(now, set(_used_debs), keep_names)
    _used_debs.clear()
    try:
        from arx.modules import snapshot
        snapshot.clear()
    except Exception:  # noqa: BLE001
        pass
    return {"packages": len(packages(store)), "verified": verified, "mismatch": mismatched, "anchors": len(anchors),
            "untrusted_keys": len(untrusted), "left": left}


def _another_build(s: dict, rec: dict, md5: str | None, cf: str | None, now: float, accepted: bool = False) -> dict:
    """El registro de un paquete que el gestor acaba de instalar encima del que había en `rec`: por verificar.

    `prev` es lo último que se supo comprobar. Si lo que había seguía por verificar, o es una versión sin firma que ya se
    avisó y nadie aceptó (`accepted`), lo anterior es lo que `rec` tenía por anterior: dos cambios seguidos son uno."""
    unsettled = rec.get("lvl") == "pending" or not accepted and (rec.get("bad") or {}).get("kind") == "unsigned"
    if unsettled and rec.get("prev_lvl"):
        before = {k: rec[k] for k in ("prev", "prev_lvl", "prev_files") if k in rec}
    else:
        before = {"prev": rec.get("ver"), "prev_lvl": rec.get("lvl"), **({"prev_files": rec["files"]} if rec.get("files") else {})}
    return {"ver": s["version"], "md5": md5, "cf": cf, "lvl": "pending", "at": int(now), "txn": True, **before}


def _reinstalled(s: dict, rec: dict) -> bool:
    """¿La lista de sumas de ahora la escribió el gestor en una transacción de ese paquete (instalar otra vez la misma
    versión, con otro contenido)? Se juzga entonces como una versión nueva. Lo que ya estaba verificado contra la firma
    no pasa por aquí: su versión solo puede traer lo firmado, lo instale quien lo instale."""
    if rec.get("lvl") in ("signed", "launchpad", "mismatch") or (rec.get("bad") or {}).get("kind") not in (None, "unverified") \
            or (rec.get("lvl") == "pending" and rec.get("prev_lvl") in ("signed", "launchpad")):
        return False
    from arx.modules import aptchain, pkgdb, pkgtx
    try:
        if _backend() == "rpm":
            at = pkgdb.installed_at(s["name"])
        else:
            _data, path = aptchain.installed_md5sums(s["name"], s["arch"])
            at = os.stat(path).st_ctime if path else None    # el ctime no lo elige quien reescribe el fichero
        tx = pkgtx.transaction(s["name"], at) if at else None
    except Exception:  # noqa: BLE001 - sin poder saberlo, como un cambio que nadie explica
        return False
    return tx is not None and tx["t1"] is not None and tx["kind"] in pkgtx._PUTS


def _revocations(store: dict, anchors: dict, now: float) -> None:
    """rev-firmas (H1): las llaves fijadas revocadas (en el disco, en la copia de Arx o en el último sello del
    registro) quedan en store["revoked_keys"] para siempre; `removed`: el llavero del disco ya no trae la revocación."""
    from arx import openpgp
    have = dict(store.get("revoked_keys") or {})
    every = anchor_certs(store, set(anchors), revoked=True)
    for c in every:
        if c.revoked_at is not None and c.fpr not in have:
            have[c.fpr] = {"since": int(now), "at": int(c.revoked_at), "soft": bool(c.revoked_soft)}
    for fpr in (last_seal() or {}).get("revoked") or []:
        have.setdefault(fpr, {"since": int(now), "from": "seal"})
    for fpr, info in have.items():   # ¿lo dice aún el disco? (root pudo quitar la revocación del llavero)
        on_disk = None
        for f in (anchors.get(fpr) or {}).get("files") or []:
            if f.startswith("rpmdb:"):
                continue
            try:
                with open(f, "rb") as fh:
                    got = openpgp.read_keyring(fh.read(openpgp.MAX_KEYRING + 1), want={fpr})
            except (OSError, openpgp.Error, ValueError):
                continue
            on_disk = bool(on_disk) or any(c.revoked_at is not None for c in got)
        if on_disk is False:
            have[fpr] = {**info, "removed": True}
    if have:
        store["revoked_keys"] = have
    subs = dict(store.get("revoked_subkeys") or {})   # rev-firmas2: las subllaves revocadas, igual
    for c in every:
        for sk in c.subkeys:
            if sk.revoked_at is not None and sk.key.fpr not in subs:
                subs[sk.key.fpr] = {"key": c.fpr, "since": int(now), "at": int(sk.revoked_at),
                                    "soft": bool(sk.revoked_soft)}
    for fpr in (last_seal() or {}).get("revoked_subs") or []:
        subs.setdefault(fpr, {"since": int(now), "from": "seal"})
    if subs:
        store["revoked_subkeys"] = subs


def waiting_lines(store: dict | None = None) -> list[str]:
    """Lo que `arx status` dice al momento de las llaves que esperan a que su paquete se verifique (rev-pkgtofu2) y de
    los paquetes que siguen sin comprobar contra su .deb porque ni el espejo ni apt lo dieron."""
    store = load() if store is None else store
    out = []
    for fpr, info in sorted((store.get("keyring_wait") or {}).items()):
        files = ", ".join(info.get("files") or [])[:160]
        out.append(tr("package key    {fpr} waits for its package to be verified ({files}); until then Arx does not "
                      "use it", fpr=fpr[-16:], files=files))
    for prefix, u in sorted((store.get("indexes_unsupported") or {}).items()):
        if isinstance(u, dict):
            out.append(tr("package index  {repo}: signed in a format Arx does not accept ({why}); what it installs is "
                          "not checked against it", repo=u.get("repo") or prefix, why=u.get("why") or "?"))
    nodeb = sorted((k, r.get("nodeb")) for k, r in (store.get("pkgs") or {}).items()
                   if isinstance(r, dict) and r.get("nodeb") and r.get("lvl") in ("tofu", "pending"))
    if nodeb:
        out.append(tr("packages       {n} not checked against their .deb yet: neither the mirror nor apt gave it "
                      "({why}): {pkgs}", n=len(nodeb), why=str(nodeb[0][1])[:120],
                      pkgs=", ".join(k for k, _w in nodeb[:8]) + (" …" if len(nodeb) > 8 else "")))
    return out


def _lists_sig() -> str:
    from arx.modules import aptchain
    h = hashlib.sha256()
    for f in aptchain.release_files():
        try:
            st = os.stat(f)
            h.update(os.fsencode(f"{f}\0{st.st_size}\0{st.st_mtime_ns}\n"))
        except OSError:
            continue
    return h.hexdigest()


def _witness(pkgs: dict, inst: dict, certs: list, now: float) -> None:
    from arx.modules import aptchain
    if not certs:
        return
    wanted = {(v["name"], v["arch"], v["version"]) for v in inst.values()}
    try:
        recs = aptchain.signed_records(certs, wanted)
    except Exception:  # noqa: BLE001
        return
    for key, s in inst.items():
        rec = pkgs.get(key)
        hits = recs.get((s["name"], s["arch"], s["version"])) or []
        if rec is None or not hits or (rec.get("seen") or {}).get("ver") == s["version"]:
            continue
        r = hits[0]
        pkgs[key] = {**rec, "seen": {"ver": s["version"], "sha256": r["sha256"], "size": r["size"], "at": int(now)}}


def _accepted() -> set[str]:
    try:
        from arx.modules import baseline
        return set(((baseline.load() or {}).get("sets") or {}).get("pkg_trust") or {})
    except Exception:  # noqa: BLE001
        return set()


def _bad_item(key: str, rec: dict) -> str:
    bad = rec.get("bad") or {}
    return f"{bad.get('kind') or rec.get('lvl')}|{key}|{rec.get('ver')}|{bad.get('md5') or rec.get('md5')}"


def _budget(store: dict, now: float) -> list[int]:
    b = store.get("budget")
    day = int(now // 86400)
    if not isinstance(b, list) or len(b) != 2 or b[0] != day:
        return [day, DOWNLOAD_BUDGET]
    return b


SNAPSHOT_PER_RUN = 8          # paquetes por pasada que se buscan en los archivos históricos (red: lo sensible antes)
_snap_left = [SNAPSHOT_PER_RUN]


def _from_snapshot(s: dict, download: bool, budget: list[int], seen: dict | None = None) -> tuple[str, str] | None:
    from arx.modules import aptchain, snapshot
    if not download or _snap_left[0] <= 0 or not snapshot_enabled():
        return None
    _snap_left[0] -= 1
    data, _p = aptchain.installed_md5sums(s["name"], s["arch"])
    tmpdir = config.state_dir() / "pkgdebs-dl"
    try:
        os.makedirs(tmpdir, mode=0o700, exist_ok=True)
    except OSError:
        return None
    left = [budget[1]]
    got = None
    launchpad = False
    try:
        if seen and seen.get("ver") == s["version"]:
            # lo VIO firmado: basta con el .deb de donde siga (snapshot.debian.org, la biblioteca de Launchpad)
            path = snapshot.fetch_seen(s["name"], s["version"], s["arch"], seen, left, str(tmpdir))
            got = (path, seen["sha256"]) if path else None
        if got is None:
            got = snapshot.verify(s["name"], s["version"], s["arch"], _snap_certs[0] or [], left, str(tmpdir))
        if got is None:
            # Ubuntu, sobre todo ubuntu-ports (que snapshot.ubuntu.com no sirve): Launchpad por TLS, el ancla de
            # Canonical. Otro nivel: «launchpad», no «signed»
            lp = snapshot.verify_launchpad(s["name"], s["version"], s["arch"], left, str(tmpdir))
            if lp is not None:
                got, launchpad = lp, True
    except Exception:  # noqa: BLE001 - la red o un archivo histórico raro no tumban la pasada
        got = None
    budget[1] = left[0]
    if not got:
        return None
    path, sha = got
    try:
        m = aptchain.deb_manifest(path)
        if m and m["sha256"] == sha:
            lvl = _compare(m, data, s)
            return ("launchpad" if launchpad and lvl == "signed" else lvl), sha
    finally:
        try:
            treeops.remove(path, missing_ok=False)
        except OSError:
            pass
    return None


_snap_certs: list = [None]


def snapshot_enabled() -> bool:
    """`pkgseal.snapshot`: preguntar a snapshot.debian.org / Launchpad / snapshot.ubuntu.com por las versiones que ya no
    están en ningún índice. Revisión de L3 (R9): opción explícita (por omisión, no): esas consultas dicen a terceros qué
    versiones tiene instaladas este servidor. Sin ella, eso sigue sellado al primer uso y arx doctor lo dice."""
    try:
        v = ((config.load_config() or {}).get("pkgseal") or {}).get("snapshot", False)
    except Exception:  # noqa: BLE001
        v = False
    return v is True


def _verify_one(s: dict, recs: list | None, download: bool, budget: list[int],
                known: bool = True, certs: list | None = None, seen: dict | None = None) -> tuple[str | None,
                                                                                               str | None]:
    """(nivel, sha256 del .deb) de un paquete instalado contra lo firmado: signed, mismatch, local (los índices firmados
    traen el paquete, pero no esta versión), unavailable (esta versión está firmada pero su .deb no está a mano ni se
    pudo bajar) o None (no se sabe: su repositorio no está entre los índices que se pueden comprobar)."""
    from arx.modules import aptchain
    if not recs:
        # revisión de L3 (punto 7 a): una versión que ya no está en los índices de hoy (instalada antes de Arx, o
        # superada), contra el índice firmado de SU momento (snapshot.debian.org; Launchpad + snapshot.ubuntu.com)
        if download and certs is not None and snapshot_enabled() and _snap_left[0] <= 0:
            return None, None   # los archivos históricos, en la pasada siguiente (no «local» por falta de turno)
        got = _from_snapshot(s, download, budget, seen) if certs is not None else None
        if got is not None:
            return got
        # (lo vio el laboratorio de CI) sin índices comprobables para su repositorio, «local» lo dejaba todo suelto
        # (openssh-server incluido, y sus sesiones confinadas): solo se dice si el paquete está en un índice firmado
        return ("local" if known else None), None
    shas = {r["sha256"] for r in recs}
    data, _p = aptchain.installed_md5sums(s["name"], s["arch"])
    cands = aptchain.local_debs(s["name"], s["version"], s["arch"])
    for deb in cands:
        m = aptchain.deb_manifest(deb)
        if m and m["sha256"] in shas:
            if str(deb).startswith(str(spool_dir())):
                _used_debs.add(str(deb))   # M3: ya cumplió; sale del depósito en esta pasada
            return _compare(m, data, s), m["sha256"]
    if not download:
        return "unavailable", None
    tmpdir = config.state_dir() / "pkgdebs-dl"
    try:
        os.makedirs(tmpdir, mode=0o700, exist_ok=True)
    except OSError:
        return "unavailable", None
    left = [budget[1]]
    tries = [lambda r, dest: aptchain.download(aptchain.release_urls(r["release"]), r["filename"], r["sha256"],
                                               r["size"], dest, left)]
    if _apt_left[0] > 0 and time.monotonic() < _apt_until[0] and _may_spawn():
        # lo que el espejo no da (un repositorio con credenciales, como ESM): que lo baje apt, que es su dueño
        tries.append(lambda r, dest: _apt_once(s, r, dest, left))
    for attempt in tries:
        for r in recs[:1] if attempt is not tries[0] else recs:
            dest = str(tmpdir / f"{r['sha256']}.deb")
            got = attempt(r, dest)
            budget[1] = left[0]
            if not got:
                continue
            try:
                m = aptchain.deb_manifest(got)
                if m and m["sha256"] == r["sha256"]:
                    _nodeb.pop(s["name"], None)
                    return _compare(m, data, s), m["sha256"]
            finally:
                try:
                    treeops.remove(got, missing_ok=False)
                except OSError:
                    pass
    return "unavailable", None


# rev-firmas (H3): de estos paquetes, el md5 de estos ficheros de la versión verificada se guarda en su registro (y el de
# la anterior, al actualizarse): un kubelet que sigue en marcha con su binario ya sustituido se compara con él
KEEP_FILES = {"kubelet": ("usr/bin/kubelet",)}


def previous_file(pkg: str, path: str) -> tuple[str, str] | None:
    """(md5, versión) de `path` en la versión ANTERIOR de `pkg`, si esa versión estaba verificada contra la firma; None
    si no. Para un programa que sigue corriendo con el fichero de antes de una actualización."""
    rec, valid = _judged(pkg)
    if not rec or not valid or rec.get("prev_lvl") != "signed":
        return None
    md5 = (rec.get("prev_files") or {}).get(path.lstrip("/"))
    return (md5, str(rec.get("prev") or "?")) if md5 else None


APT_PER_RUN = 8                 # paquetes por pasada que se piden a apt (`apt-get download`) cuando el espejo no los da
_apt_left = [APT_PER_RUN]
APT_PASS_MAX_S = 900.0          # rev-firmas2: y en total, como mucho esto por pasada (un espejo lento no la alarga una hora)
_apt_until = [0.0]
_nodeb: dict = {}               # paquete → por qué no se pudo tener su .deb (ya pasado por redact), para el estado


_apt_ok = [False]               # esta pasada es la del dpkg de esta máquina (update lo dice)


def _may_spawn() -> bool:
    """¿Se le puede pedir a apt? En el guardián (el gate no lanza procesos), como root y con el dpkg de esta máquina."""
    try:
        from arx.modules import pkgdb
        return _apt_ok[0] and not pkgdb.NO_PROCESSES and hasattr(os, "geteuid") and os.geteuid() == 0
    except Exception:  # noqa: BLE001
        return False


def _apt_once(s: dict, r: dict, dest: str, left: list[int]) -> str | None:
    from arx.modules import aptchain
    _apt_left[0] -= 1
    why: list = []
    got = aptchain.apt_download(s["name"], s["version"], s["arch"], r["sha256"], r["size"], dest, left, why,
                                timeout=_apt_until[0] - time.monotonic())
    if not got:
        _nodeb[s["name"]] = why[0] if why else "?"
    return got


def _self_statement(version: str, download: bool, rec: dict) -> tuple[str, tuple[bytes, str] | None]:
    """(«found»|«absent»|«unknown», declaración) de esa versión de Arx: de la caché o de Pages. Que Pages dijera que no
    la tiene (404) se recuerda SELF_RECHECK_S (lo dice `rec`); que no se pudiera preguntar, no se recuerda: no prueba
    nada (A3 de la revisión)."""
    from arx import relsig
    status, st = relsig.statement_status(version, fetch=False)
    if (status == "found" and relsig._verifies(*st)) or not download:
        return status, st   # una copia de la caché que no verifica se vuelve a bajar (B3)
    told = rec.get("self") if isinstance(rec.get("self"), dict) else {}
    if told.get("ver") == version and told.get("status") == "absent" and \
            time.time() - float(told.get("at") or 0) < SELF_RECHECK_S:
        return "absent", None
    return relsig.statement_status(version, fetch=True)


def _self_download(st: tuple[bytes, str], s: dict, keys: list, budget: list[int]) -> str | None:
    """El .deb de esa versión de Arx que nombra su declaración, de la publicación en GitHub; solo se queda si es el que
    firmó el mantenedor. Ruta del fichero (quien llama lo borra) o None."""
    import urllib.request

    from arx import relsig
    parsed = relsig.parse_statement(st[0])
    if parsed is None:
        return None
    names = [n for n in parsed[0]["artifacts"] if re.fullmatch(r"arx_[0-9A-Za-z.~+%-]{1,60}_(?:all|" + re.escape(
        s["arch"]) + r")\.deb", str(n))]
    tmpdir = config.state_dir() / "pkgdebs-dl"
    try:
        os.makedirs(tmpdir, mode=0o700, exist_ok=True)
    except OSError:
        return None
    for name in names[:2]:
        dest = str(tmpdir / f"self-{hashlib.sha256(name.encode()).hexdigest()[:16]}.deb")
        url = SELF_RELEASE_URL.format(version=s["version"], name=name)
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Arx"})
            with urllib.request.urlopen(req, timeout=30) as r, config.writing(dest) as out:
                n = 0
                while chunk := r.read(1 << 20):
                    n += len(chunk)
                    if n > min(SELF_DOWNLOAD_MAX, budget[1]):
                        raise OSError("too big")
                    out.write(chunk)
            budget[1] -= n
        except Exception:  # noqa: BLE001 - sin red o sin la publicación: se intenta en la pasada siguiente
            with contextlib.suppress(OSError):
                treeops.remove(dest, missing_ok=False)
            continue
        if relsig.verify_package(dest, st[0], st[1], keys=keys, version=s["version"], hardware=_SELF_HW[0])[0]:
            return dest
        with contextlib.suppress(OSError):
            treeops.remove(dest, missing_ok=False)
    return None


def _sha256_of(path: str) -> str | None:
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            while chunk := f.read(1 << 20):
                h.update(chunk)
    except OSError:
        return None
    return h.hexdigest()


def _self_by_sums(s: dict, data, download: bool, budget: list[int]) -> tuple[str | None, str | None] | None:
    """R2 (tercera revisión): sin declaración del mantenedor, el SHA256SUMS de la publicación de esa versión en GitHub,
    firmado con la llave del repositorio que Arx lleva dentro (repoindex.release_sums). Un .deb cuyas sumas cuadran es
    el publicado: su manifiesto, contra lo instalado. None si esa versión no tiene sumas firmadas (una candidata, o sin
    red); «unavailable» si las tiene pero su .deb no está a mano ni se pudo bajar."""
    import urllib.request

    from arx import repoindex
    from arx.modules import aptchain
    sums = repoindex.release_sums(s["version"], fetch=download)
    if not sums:
        return None
    names = [n for n in sums if re.fullmatch(r"arx(?:_[0-9A-Za-z.~+%-]{1,60})?_(?:all|" + re.escape(s["arch"])
                                             + r")\.deb", n)]
    wanted = {sums[n]: n for n in names}
    def same(m):   # S2 (cuarta revisión): SHA256SUMS no nombra la versión; el .deb sí, y tiene que ser la instalada
        return m and m.get("package") == s["name"] and m.get("version") == s["version"] and \
            m.get("architecture") in ("all", s["arch"])
    for deb in aptchain.local_debs(s["name"], s["version"], s["arch"]):
        if _sha256_of(str(deb)) in wanted:
            m = aptchain.deb_manifest(deb)
            if same(m):
                return _compare(m, data, s), m["sha256"]
    if not download or not names:
        return "unavailable", None
    tmpdir = config.state_dir() / "pkgdebs-dl"
    try:
        os.makedirs(tmpdir, mode=0o700, exist_ok=True)
    except OSError:
        return "unavailable", None
    for name in names[:2]:
        dest = str(tmpdir / f"self-{hashlib.sha256(name.encode()).hexdigest()[:16]}.deb")
        url = repoindex.RELEASE_URL.format(tag=str(s["version"]).replace("~", "")) + name
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Arx"})
            with urllib.request.urlopen(req, timeout=30) as r, config.writing(dest) as out:
                n = 0
                while chunk := r.read(1 << 20):
                    n += len(chunk)
                    if n > min(SELF_DOWNLOAD_MAX, budget[1]):
                        raise OSError("too big")
                    out.write(chunk)
            budget[1] -= n
            if _sha256_of(dest) == sums[name] and same(m := aptchain.deb_manifest(dest)):
                return _compare(m, data, s), m["sha256"]
        except Exception:  # noqa: BLE001 - sin red: se intenta en la pasada siguiente
            pass
        finally:
            with contextlib.suppress(OSError):
                treeops.remove(dest, missing_ok=False)
    return "unavailable", None


def _verify_self(s: dict, download: bool, budget: list[int], rec: dict) -> tuple[str | None, str | None]:
    """H12: (nivel, sha256 del .deb) del paquete de Arx contra la declaración firmada por su mantenedor. «signed» o
    «mismatch» (contra un .deb que la declaración nombra), «unsigned» (Pages dice que esa versión no tiene declaración:
    una candidata o una compilación propia), «unavailable» (la tiene, pero su .deb no está a mano ni se pudo bajar) o
    None (no se sabe: sin red, o un .deb que traía declaración y no verificó, o una versión que ya la tuvo; queda
    pendiente, como cualquier paquete sin verificar). A3 (revisión): «unsigned» solo con el 404 de Pages."""
    from arx import relsig
    from arx.modules import aptchain
    try:
        keys = relsig.load_maintainers()
    except Exception:  # noqa: BLE001
        keys = []
    data, _p = aptchain.installed_md5sums(s["name"], s["arch"])
    status, st, asked, claimed = "unknown", None, False, False
    for deb in aptchain.local_debs(s["name"], s["version"], s["arch"]):
        cand = relsig.embedded(str(deb))
        claimed = claimed or cand is not None
        if cand is None:
            if not asked:
                (status, st), asked = _self_statement(s["version"], download, rec), True
            cand = st
        if cand is None or not keys:
            continue
        if relsig.verify_package(str(deb), cand[0], cand[1], keys=keys, version=s["version"],
                                 hardware=_SELF_HW[0])[0]:
            m = aptchain.deb_manifest(deb)
            if m:
                if str(deb).startswith(str(spool_dir())):
                    _used_debs.add(str(deb))
                rec["self"] = {"ver": s["version"], "at": int(time.time()), "status": "found"}
                return _compare(m, data, s), m["sha256"]
    if not asked:
        status, st = _self_statement(s["version"], download, rec)
    if status != "found" and not keys:   # S3: con llave del mantenedor fijada, manda su declaración
        by_sums = _self_by_sums(s, data, download, budget)   # R2: lo publicado con SHA256SUMS firmado
        if by_sums is not None:
            if by_sums[0] != "unavailable":
                rec["self"] = {"ver": s["version"], "at": int(time.time()), "status": "found"}
            return by_sums
    told = rec.get("self") if isinstance(rec.get("self"), dict) else {}
    had = told.get("ver") == s["version"] and told.get("status") == "found"
    if status != "unknown":
        rec["self"] = {"ver": s["version"], "at": int(time.time()), "status": "found" if had else status}
    if status == "absent" and not claimed and not had:
        return "unsigned", None
    if status != "found":
        return None, None   # no se sabe: pendiente (un .deb con una declaración que no verifica tampoco es «sin firma»)
    if not keys or not download:
        return "unavailable", None
    got = _self_download(st, s, keys, budget)
    if got is None:
        return "unavailable", None
    try:
        m = aptchain.deb_manifest(got)
        return (_compare(m, data, s), m["sha256"]) if m else ("unavailable", None)
    finally:
        with contextlib.suppress(OSError):
            treeops.remove(got, missing_ok=False)


def _skipped() -> set:
    """Los .deb que el gancho de dpkg no pudo guardar por falta de sitio (pkgdebs/.skipped)."""
    try:
        with open(spool_dir() / ".skipped", encoding="utf-8", errors="replace", newline="\n") as f:
            return {ln.strip().split("_", 1)[-1] for ln in textlines(f.read(1 << 20)) if ln.strip()}
    except OSError:
        return set()


def _clean_spool(now: float, used: set | None = None, keep: set | None = None) -> None:
    """Fuera de pkgdebs lo que ya se usó para verificar (revisión M3), lo de más de un día y, si aún pasa de
    SPOOL_MAX_BYTES, lo más viejo. Nunca lo que aún espera a verificarse (`keep`: nombres de .deb; revisión R2: recortar
    eso daba por «sin probar», en crítico, una subida grande y legítima)."""
    d = spool_dir()
    try:
        names = os.listdir(d)
    except OSError:
        return
    left = []
    for n in names:
        p = os.path.join(d, n)
        if keep and n.split("_", 1)[-1] in keep:
            continue
        if n.startswith("."):
            continue
        try:
            # la hora del enlace va en el nombre (un enlace duro conserva el mtime del .deb, de hace meses)
            born = int(n.split("_", 1)[0]) if n.split("_", 1)[0].isdigit() else os.lstat(p).st_ctime
            if now - born > SPOOL_MAX_AGE_S or (used and p in used):
                treeops.remove(p, missing_ok=False)
            else:
                left.append((born, p, os.lstat(p).st_size))
        except (OSError, ValueError):
            continue
    total = sum(x[2] for x in left)
    for _born, p, size in sorted(left):
        if total <= SPOOL_MAX_BYTES:
            break
        try:
            treeops.remove(p, missing_ok=False)
            total -= size
        except OSError:
            continue


# ── lo que preguntan los demás ──────────────────────────────────────────────
_status_mem: dict = {"sig": None, "data": {}}


def _status_cached() -> dict:
    try:
        st = os.stat(STATUS)
        sig = (st.st_ino, st.st_size, st.st_mtime_ns)
    except OSError:
        return {}
    with _lock:
        if _status_mem["sig"] == sig:
            return _status_mem["data"]
    data = read_status()
    with _lock:
        _status_mem.update(sig=sig, data=data)
    return data


def _status_for(pkg: str) -> dict | None:
    data = _status_cached()
    if pkg in data:
        return data[pkg]
    if ":" in pkg:
        return None
    hits = [v for v in data.values() if v["name"] == pkg]
    return hits[0] if len(hits) == 1 else None


def _judged(pkg: str) -> tuple[dict | None, bool]:
    """(registro del paquete, ¿el sello vale?). Un sello reescrito o borrado (C2) no juzga nada."""
    store, value = judge()
    if value == "tampered":
        return None, False
    return _record_for(store, pkg), True


def unconfirmed() -> bool:
    """¿El sello no vale solo porque su línea se escribió con el gate parado? (lo dice `findings`: pkg_seal_unconfirmed)"""
    store, value = judge()
    return value == "tampered" and _unconfirmed(store)


def manifest_ok(pkg: str, md5sums_path: str | None = None) -> bool | None:
    """¿Se puede juzgar con el `.md5sums` de ese paquete? True: es el que Arx selló; False: no (la distribución firmó
    otro, cambió sin cambiar la versión, el sello no es el del registro o una versión nueva que nada pudo probar);
    None: Arx aún no lo ha juzgado (antes de la primera pasada, en rpm, o una transacción de hace segundos): quien llama
    sigue como antes, y la próxima pasada lo juzga contra lo firmado. Lo pendiente nunca es True (revisión A1)."""
    rec, valid = _judged(pkg)
    if not valid:
        return False
    if rec is None:
        return None
    bad = rec.get("bad") or {}
    if rec.get("lvl") == "mismatch" or bad.get("kind") == "unverified":
        return False
    if not md5sums_path:
        return None if rec.get("lvl") == "pending" else True
    try:
        with open(md5sums_path, "rb") as fh:
            cur = _digest(fh.read())
    except OSError:
        return None
    if bad.get("kind") in ("mismatch", "tamper") and cur == bad.get("md5"):
        return False
    if cur == rec.get("md5"):
        return None if rec.get("lvl") == "pending" else True
    st = _status_for(pkg)
    if st is not None and st["version"] == rec.get("ver"):
        return False   # la misma versión con otro manifiesto: no se juzga con él (la pasada dirá si es firmado)
    return None


FIRST_SEAL_MIN = 20   # el primer sello anota de golpe todo el sistema, con la misma hora


MAX_LEFT = 512        # paquetes quitados de los que se recuerda de dónde venían


def _came_signed(rec: dict) -> bool | None:
    """¿Vino ese paquete de un repositorio firmado, sin nada en contra? None si aún no se había comprobado."""
    if rec.get("bad") or rec.get("scr_bad") or rec.get("changed"):
        return False
    if rec.get("lvl") in ("signed", "launchpad"):
        return True
    if rec.get("lvl") in ("tofu", "local") and rec.get("first") and not rec.get("txn") and not rec.get("prev"):
        return True   # ya estaba así al sellar este host (from_the_start)
    return None if rec.get("lvl") == "pending" else False


def was_signed(name: str, ver: str) -> bool | None:
    """Lo mismo, de un paquete que se acaba de quitar (o se está quitando) en esa versión. None: no se sabe."""
    store = load()
    if bound(store) == "tampered":
        return False
    said = [r.get("signed") for k, r in (store.get("left") or {}).items()
            if k.split(":", 1)[0] == name and r.get("ver") == ver and k not in (store.get("pkgs") or {})]
    said += [_came_signed(r) for k, r in packages(store).items() if k.split(":", 1)[0] == name and r.get("ver") == ver]
    return None if not said or None in said and False not in said else all(said)


def _first_sealed(pkgs: dict) -> int | None:
    """La hora del primer sello en un registro que no lo anotaba: la más antigua, si la comparten muchos paquetes."""
    ats = [r.get("at") for r in pkgs.values() if isinstance(r, dict) and isinstance(r.get("at"), int)]
    return min(ats) if ats and ats.count(min(ats)) >= FIRST_SEAL_MIN else None


def from_the_start(pkg: str) -> bool:
    """¿El paquete sigue tal cual estaba al sellar este host por primera vez (misma versión, mismo manifiesto, mismos
    conffiles, sin nada en contra)? Un host al día de ayer tiene paquetes cuya versión los índices de hoy ya no listan:
    dpkg o passwd con una actualización pendiente no son por eso un .deb suelto. Lo que entre después de Arx no pasa por
    aquí: su registro nace «pending» y solo vale lo que diga la firma."""
    rec, valid = _judged(pkg)
    if not valid or not rec or not rec.get("first") or rec.get("lvl") not in ("tofu", "local"):
        return False
    if any(rec.get(k) for k in ("bad", "changed", "txn", "prev")):
        return False
    st = _status_for(pkg)
    if st is None or st.get("version") != rec.get("ver") or _conf_digest(st["conffiles"]) != rec.get("cf"):
        return False
    from arx.modules import aptchain
    data, _p = aptchain.installed_md5sums(st["name"], st["arch"])
    return _digest(data) == rec.get("md5")


def conffiles_ok(pkg: str) -> bool | None:
    """Lo mismo para los Conffiles del estado de dpkg (los md5 con que provenance juzga un fichero de configuración)."""
    rec, valid = _judged(pkg)
    if not valid:
        return False
    st = _status_for(pkg)
    if rec is None or st is None:
        return None
    if rec.get("lvl") == "mismatch" or (rec.get("bad") or {}).get("kind") == "unverified":
        return False
    cur = _conf_digest(st["conffiles"])
    if cur == rec.get("cf"):
        return None if rec.get("lvl") == "pending" else True
    return False if st["version"] == rec.get("ver") else None


def level(pkg: str) -> str | None:
    """El nivel con que está sellado el paquete («signed», «launchpad», «tofu», «pending», «local», «mismatch»,
    «accepted»…), o None si no lo está o el sello no vale."""
    rec, valid = _judged(pkg)
    return rec.get("lvl") if rec and valid else None


def origin(pkg: str) -> str | None:
    """«signed» (verificado contra la firma), «local» (ningún índice firmado sirve esa versión), «mismatch» o None
    (sin verificar todavía, o con un sello que no es el del registro). Habla de la versión que juzgó: con otra instalada
    (una actualización de hace segundos), None hasta la pasada siguiente."""
    rec, valid = _judged(pkg)
    if not rec or not valid:
        return None
    st = _status_for(pkg)
    if st is not None and st.get("version") != rec.get("ver"):
        return None
    if (rec.get("bad") or {}).get("kind") in ("mismatch", "unverified"):
        return "mismatch" if rec["bad"]["kind"] == "mismatch" else None
    lvl = rec.get("lvl")
    if lvl == "self_unsigned":   # H12: Arx sin declaración firmada: ningún índice firmado lo sirve
        return "local"
    return lvl if lvl in ("signed", "launchpad", "local", "mismatch") else None


def self_unsigned_finding(version, item: str | None = None) -> dict:
    """H12: Arx instalado de una versión sin declaración firmada por su mantenedor (bajo: es lo que es una candidata)."""
    return {"sev": "low", "kind": "self_unsigned_build", "set": "pkg_trust", "item": item or f"self_unsigned|{version}",
            "detail": tr("Arx {ver} comes from a package whose version its maintainer did not publish (the signed "
                         "index of Arx's repository says so: a release candidate or a build of your own); Arx "
                         "compares its files with what it sealed when it first ran this build", ver=version),
            "why": tr("published versions carry their maintainer's signature and Arx verifies them against it"),
            "target": {"package": SELF, "version": version}, "fp_key": f"self_unsigned_build|{version}"}


def findings(known=None) -> list[dict]:
    """Lo que sigue mal según el sello (cada barrido, mientras dure). `known`: lo aceptado (sets.pkg_trust)."""
    disk, value = judge()
    store = _aside["store"] or disk       # lo de la última pasada, aunque su sello aún no se haya podido escribir
    known = _accepted() if known is None else set(known)
    out = []
    tampered = store.get("tampered") if isinstance(store.get("tampered"), dict) else None
    if tampered is None and value == "tampered":
        seal = last_seal() or {}
        tampered = {"at": "now", "root": seal.get("root"), "found": disk.get("root"), "unsealed": _unconfirmed(disk)}
    if tampered is not None and tampered.get("unsealed"):
        item = f"seal_unconfirmed|{tampered.get('at')}"
        if item not in known:
            out.append({"sev": "med", "kind": "pkg_seal_unconfirmed", "set": "pkg_trust", "item": item,
                        "detail": tr("the package manifest seal is still to be confirmed: its line in the log was "
                                     "written while Arx's gate was stopped, so it is not sealed. Arx is verifying "
                                     "every package again against the signature"),
                        "why": tr("Arx only trusts a seal that the chained log names in a sealed line; until the check "
                                  "ends it judges nothing with this one. There is nothing to do: the notice closes by "
                                  "itself, and a package that does not match gets its own"),
                        "target": {"file": str(_path())}, "fp_key": "pkg_seal_unconfirmed"})
    elif tampered is not None:
        item = f"seal_tampered|{tampered.get('at')}"
        if item not in known:
            out.append({"sev": "crit", "kind": "pkg_seal_tampered", "set": "pkg_trust", "item": item,
                        "detail": tr("the package manifest seal is not the one in the chained log (rewritten or "
                                     "deleted): Arx judges nothing with it and verifies every package again against "
                                     "the signature"),
                        "why": tr("only root can rewrite Arx's state, and only Arx writes it"),
                        "target": {"file": str(_path())}, "fp_key": "pkg_seal_tampered"})
    out += _script_findings(store, known)
    pending_old = []
    for key, rec in packages(store).items():
        if rec.get("lvl") == "pending" and not rec.get("bad") and not rec.get("idx") \
                and isinstance(rec.get("at"), (int, float)) and time.time() - rec["at"] > PENDING_MAX_S:
            pending_old.append(key)
        bad = rec.get("bad") or {}
        item = _bad_item(key, rec)
        if item in known:
            continue
        if rec.get("lvl") == "self_unsigned" and not bad:
            out.append(self_unsigned_finding(rec.get("ver"), item))
            continue
        if bad.get("kind") == "unsigned":
            out.append({"sev": "high", "kind": "pkg_replaced_unsigned", "set": "pkg_trust", "item": item,
                        "detail": tr("package {pkg} came from the distribution's signed repository and is now {ver}, "
                                     "a version no signed repository offers", pkg=key, ver=rec.get("ver")),
                        "why": tr("a signed package swapped for an unsigned one is how a backdoored build gets in; "
                                  "if you built it yourself: arx accept"),
                        "target": {"package": key, "version": rec.get("ver")}, "fp_key": f"pkg_unsigned|{key}"})
            continue
        if rec.get("lvl") == "mismatch" or bad.get("kind") == "mismatch":
            out.append({"sev": "crit", "kind": "manifest_mismatch", "set": "pkg_trust", "item": item,
                        "detail": tr("package {pkg} {ver}: what is installed is not what the distribution signed for "
                                     "that version (a forged package or an edited checksum list)",
                                     pkg=key, ver=rec.get("ver")),
                        "why": tr("its checksums differ from those of the .deb whose hash the signed index lists "
                                  "(T1554: a replaced program that hides behind its package)"),
                        "target": {"package": key, "version": rec.get("ver")}, "fp_key": f"manifest_mismatch|{key}"})
        elif bad.get("kind") == "unverified":
            # R2: si el gancho no pudo guardar el .deb por falta de sitio, se dice en alto (no es la huella de un ataque)
            out.append({"sev": "high" if bad.get("nospace") else "crit", "kind": "unverified_change", "set": "pkg_trust", "item": item,
                        "detail": tr("package {pkg} changed to {ver} and Arx could not get the .deb dpkg used (not "
                                     "in its spool, not in apt's cache, not downloadable) to check it against the "
                                     "distribution's signature", pkg=key, ver=rec.get("ver")),
                        "why": tr("a version written into dpkg's status by hand with a rewritten checksum list "
                                  "looks like this; until it is verified, its checksums prove nothing"),
                        "target": {"package": key, "version": rec.get("ver")}, "fp_key": f"unverified_change|{key}"})
        elif bad.get("kind") == "tamper":
            out.append({"sev": "crit", "kind": "manifest_tamper", "set": "pkg_trust", "item": item,
                        "detail": tr("package {pkg}: its checksum list or its configuration file hashes changed "
                                     "without the package changing version", pkg=key),
                        "why": tr("dpkg rewrites them only when it unpacks the package again; by hand, it is how a "
                                  "replaced program hides (T1554)"),
                        "target": {"package": key, "version": rec.get("ver")}, "fp_key": f"manifest_tamper|{key}"})
    if pending_old:
        item = f"pending|{len(pending_old)}|{min((store['pkgs'][k].get('at') or 0) for k in pending_old)}"
        if item not in known:
            out.append({"sev": "high", "kind": "pkg_unverified", "set": "pkg_trust", "item": item,
                        "detail": tr("{n} packages have waited more than {h} h to be verified against the "
                                     "distribution's signature: {pkgs}", n=len(pending_old), h=PENDING_MAX_S // 3600,
                                     pkgs=", ".join(sorted(pending_old)[:12])),
                        "why": tr("until then their checksum lists prove nothing; Arx needs their .deb (apt's cache, "
                                  "its spool or the mirror)"),
                        "target": {"packages": sorted(pending_old)[:50]}, "fp_key": "pkg_unverified"})
    for fpr, info in sorted((store.get("revoked_keys") or {}).items()):
        item = f"key_revoked|{fpr}"
        if item in known or not isinstance(info, dict):
            continue
        files = ", ".join(((store.get("anchors") or {}).get(fpr) or {}).get("files") or [])[:160] or "—"
        n = sum(1 for r in (store.get("pkgs") or {}).values() if isinstance(r, dict) and fpr in (r.get("by") or []))
        out.append({"sev": "high", "kind": "pkg_key_revoked", "set": "pkg_trust", "item": item,
                    "detail": tr("the pinned package key {fpr} ({files}) is revoked{removed}: Arx verifies nothing new "
                                 "with it; the {n} packages verified with it before keep their verification",
                                 fpr=fpr[-16:], files=files, n=n,
                                 removed=tr(" (and the keyring on disk no longer carries the revocation)")
                                 if info.get("removed") else ""),
                    "why": tr("whoever publishes that repository revoked it. Install its new key and accept it with your "
                              "account; if it was revoked because it was compromised, reinstall what it verified from "
                              "the repository signed with the new key"),
                    "target": {"key": fpr, "files": files}, "fp_key": f"pkg_key_revoked|{fpr}"})
    for prefix, u in sorted((store.get("indexes_unsupported") or {}).items()):
        if not isinstance(u, dict):
            continue
        why = str(u.get("why") or "?")
        names = sorted({str(k[0]) for k in u.get("pkgs") or [] if k})
        # rev-firmas2: lo aceptado vale para los paquetes que se enseñaron al aceptarlo; uno que no estaba (y que ese
        # índice, sin comprobar, dice servir: no sale entre los paquetes sin verificar) vuelve a avisar
        head = f"index|{prefix}|{why}|"
        covered = {n for k in known if isinstance(k, str) and k.startswith(head) for n in k[len(head):].split(",")}
        if names and set(names) <= covered or not names and any(isinstance(k, str) and k.startswith(head)
                                                                 for k in known):
            continue
        item = head + ",".join(names)
        what = tr("OpenPGP v3 signatures") if why == "v3" else \
            tr("signatures with {h}", h=why.partition(":")[2]) if why.startswith("hash:") else \
            tr("{a} signatures", a=why.partition(":")[2]) if why.startswith("algo:") else why
        out.append({"sev": "med", "kind": "pkg_index_unsupported", "set": "pkg_trust", "item": item,
                    "detail": tr("the index of {repo} is signed with {what}, a format Arx does not accept: Arx does "
                                 "not check against it what that repository installs{pkgs}", repo=u.get("repo") or prefix,
                                 what=what, pkgs=(" (" + ", ".join(names[:8])
                                                  + (tr(" and {n} more", n=len(names) - 8) if len(names) > 8 else "")
                                                  + ")" if names else "")),
                    "why": tr("Arx accepts index signatures in the current OpenPGP format (v4 or v6, with SHA-2). Use "
                              "a release of that repository signed that way (pkgs.k8s.io: a Kubernetes release stream "
                              "that is still supported), or accept it with your account: arx accept"),
                    "target": {"repo": u.get("repo") or prefix, "packages": names[:50]},
                    "fp_key": f"pkg_index_unsupported|{prefix}"})
    for fpr, info in (store.get("untrusted_keys") or {}).items():
        if f"key|{fpr}" in known:
            continue
        files = ", ".join(info.get("files") or [])[:200]
        if info.get("first"):   # ya estaba entre las llaves de confianza al instalar Arx y no es de la distribución
            out.append({"sev": "med", "kind": "repo_key_untrusted", "set": "pkg_trust", "item": f"key|{fpr}",
                        "detail": tr("a key that was already among the package manager's trusted keys when Arx was "
                                     "installed and is not the distribution's: {fpr} ({files})", fpr=fpr[-16:],
                                     files=files),
                        "why": tr("Arx does not use it to verify anything until someone with an account accepts it "
                                  "(a third-party repository you added, or a key planted before installing Arx)"),
                        "target": {"key": fpr}, "fp_key": f"repo_key_untrusted|{fpr}"})
            continue
        if info.get("via"):     # la trae un paquete verificado, pero de un repositorio que no es de la distribución
            out.append({"sev": "med", "kind": "repo_key_untrusted", "set": "pkg_trust", "item": f"key|{fpr}",
                        "detail": tr("a new key brought by the package {pkg}, from a repository that is not the "
                                     "distribution's: {fpr} ({files})", pkg=info["via"], fpr=fpr[-16:], files=files),
                        "why": tr("Arx does not use it to verify anything until someone with an account accepts it "
                                  "(usually the rotation of that repository's key)"),
                        "target": {"key": fpr}, "fp_key": f"repo_key_untrusted|{fpr}"})
            continue
        out.append({"sev": "high", "kind": "repo_key_untrusted", "set": "pkg_trust", "item": f"key|{fpr}",
                    "detail": tr("a new key in apt's trusted keyrings that no verified package brought: {fpr} ({files})",
                                 fpr=fpr[-16:], files=files),
                    "why": tr("whoever adds a key there can sign packages apt will install; Arx does not use it to "
                              "verify anything until you accept it"),
                    "target": {"key": fpr}, "fp_key": f"repo_key_untrusted|{fpr}"})
    passes = int(store.get("full_passes") or 0)
    for fpr, info in (store.get("keyring_wait") or {}).items():
        if f"key|{fpr}" in known or passes - int(info.get("pass", passes)) <= KEYRING_WAIT_PASSES:
            continue
        out.append({"sev": "med", "kind": "repo_key_untrusted", "set": "pkg_trust", "item": f"key|{fpr}",
                    "detail": tr("a key in the keyring of an installed package that still could not be checked after a "
                                 "full pass: {fpr} ({files})", fpr=fpr[-16:],
                                 files=", ".join(info.get("files") or [])[:200]),
                    "why": tr("its package has not been verified against a signed index yet; Arx does not use it to "
                              "verify anything until then, or until someone with an account accepts it"),
                    "target": {"key": fpr}, "fp_key": f"repo_key_untrusted|{fpr}"})
    d = store.get("distro") or {}
    ch = d.get("changed") if isinstance(d.get("changed"), dict) else None
    if ch and f"distro_change|{'+'.join(ch.get('to') or [])}" not in known:
        out.append({"sev": "high", "kind": "pkg_distro_changed", "set": "pkg_trust",
                    "item": f"distro_change|{'+'.join(ch.get('to') or [])}",
                    "detail": tr("the distribution changed since the first seal: from {old} to {new} (official keys "
                                 "present and os-release); Arx keeps the official keys of {old} and pins nothing from "
                                 "the list of {new}", old=", ".join(d.get("sealed") or []) or "—",
                                 new=", ".join(ch.get("to") or []) or "—"),
                    "why": tr("a server does not change distribution; os-release and the keyrings are edited by root. "
                              "If you did change it, accept it with an account:  sudo arx accept"),
                    "fp_key": f"pkg_distro_changed|{'+'.join(ch.get('to') or [])}"})
    mixed = d.get("mixed") if isinstance(d.get("mixed"), list) else None
    if mixed and f"distro_mixed|{'+'.join(mixed)}" not in known:
        out.append({"sev": "med", "kind": "pkg_distro_mixed", "set": "pkg_trust",
                    "item": f"distro_mixed|{'+'.join(mixed)}",
                    "detail": tr("the keyrings hold official keys of several distributions: {all}; Arx uses those of "
                                 "{use}", all=", ".join(mixed), use=", ".join(d.get("use") or []) or "—"),
                    "why": tr("a server has those of its own distribution; the others stay to be reviewed (a source "
                              "added by hand, or keys left there to pass for another distribution)"),
                    "fp_key": f"pkg_distro_mixed|{'+'.join(mixed)}"})
    if d and not archivekeys.known_id(d.get("id")) and f"distro|{d.get('id')}" not in known:
        out.append({"sev": "med", "kind": "pkg_distro_unknown", "set": "pkg_trust", "item": f"distro|{d.get('id')}",
                    "detail": tr("the distribution (ID={id} in os-release) is not one Arx knows: the official keys "
                                 "of {use} are used ({how})", id=d.get("id") or "—", use=", ".join(d.get("use") or []),
                                 how=tr("by the keys present") if d.get("how") == "keys" else
                                 tr("by its package manager; the keys of a derivative stay to be reviewed")),
                    "why": tr("Arx does not decide by that file alone (root edits it): it goes by the official keys "
                              "present and the package manager"),
                    "fp_key": f"pkg_distro_unknown|{d.get('id')}"})
    for ins in store.get("insecure") or []:
        item = f"insecure|{ins.get('where')}|{ins.get('what')}"
        if item in known:
            continue
        out.append({"sev": "high", "kind": "repo_unauthenticated", "set": "pkg_trust", "item": item,
                    "detail": tr("apt accepts what nobody signed: {what} in {where}", what=ins.get("what"),
                                 where=ins.get("where")),
                    "why": tr("packages from there install without a signature check"),
                    "target": {"file": ins.get("where")}, "fp_key": f"repo_unauthenticated|{ins.get('where')}|"
                                                                   f"{ins.get('what')}"})
    return out
