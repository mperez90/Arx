"""Arx · config — configuración y secretos del host.

Producción: /etc/arx (root, 0700) con config.json y secrets.json a 0600.
Desarrollo/sin permiso: ~/.arx.

Reglas de seguridad:
  · La palabra de autorización NUNCA se guarda en claro — solo salt + hash scrypt.
  · Las claves de API se leen primero de entorno (ARX_<PROV>_API_KEY) y, si no,
    de secrets.json — así se puede operar sin escribir la clave a disco.
  · Toda escritura de estado es ATÓMICA (temporal + rename) y nace con 0600: un corte
    a mitad no deja JSON corrupto, y un secreto nunca existe ni un instante legible.
  · `locked()` serializa a los escritores concurrentes (servicio `guard` + CLI); es reentrante en el mismo hilo y
    nunca espera sin límite (revisión 0.1.2, 04-M2/03-H7).
  · Un fichero de estado corrupto no es un fichero vacío: se aparta, se recupera su copia `.bak` y se avisa
    (`state_corrupt`); con el disco lleno el servicio no muere: anota que no pudo escribir y avisa una vez (04-A1/M8).
"""
from __future__ import annotations

import contextlib
import errno
import hashlib
import json
import os
import re
import secrets
import threading
import time
from pathlib import Path

from arx.i18n import tr

try:
    import fcntl
except ImportError:  # no-POSIX: sin bloqueo entre procesos (Arx apunta a Linux/macOS)
    fcntl = None


def _first_writable(candidates: list[Path], private: bool) -> Path:
    for p in candidates:
        try:
            p.mkdir(parents=True, exist_ok=True)
            if private:
                try:
                    p.chmod(0o700)
                except OSError:
                    pass
            return p
        except OSError:
            continue
    # Nunca caer al directorio actual: ahí acabarían secretos en sitios imprevisibles.
    raise SystemExit(tr("Arx cannot find a writable directory for its state ({v}). Use "
                        "ARX_CONFIG_DIR / ARX_STATE_DIR.", v=', '.join(map(str, candidates))))


# Lo ya resuelto, por (qué, variable de entorno, usuario). `arx profile` en u24: resolver el directorio en cada uso era
# un 25 % de la CPU del barrido (Path.home() bajo systemd, sin HOME, consulta la base de usuarios cada vez), más un
# mkdir y un chmod. Se vuelve a resolver si cambia la variable o si el directorio ya no existe.
_dirs: dict[tuple, Path] = {}
# Los directorios de ARX_STATE_DIR / ARX_CONFIG_DIR que este proceso ya usó. Si después desaparecen CON la carpeta de
# encima, alguien quitó todo el árbol (una desinstalación, el temporal de una prueba que acabó): lo que llegue tarde
# (un hilo, lo que se guarda al salir) no lo vuelve a crear entero. Solo se rehace el último tramo, como siempre que
# se borra el directorio mismo. Aparte de `_dirs`, que se puede vaciar para volver a resolver.
_used_env_dirs: set[str] = set()


def _env_dir(env: str) -> Path:
    p = Path(env)
    if str(p) in _used_env_dirs and not p.parent.is_dir():
        raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), str(p.parent))
    p = _first_writable([p], True)
    _used_env_dirs.add(str(p))
    return p


def _resolved(kind: str, env_name: str, system: str, home_tail: tuple) -> Path:
    env = os.environ.get(env_name)
    key = (kind, env, os.geteuid() if hasattr(os, "geteuid") else None)
    hit = _dirs.get(key)
    if hit is not None and hit.is_dir():
        return hit
    if env:
        p = _env_dir(env)
    else:
        try:  # el del sistema primero: Path.home() solo si no se puede
            p = _first_writable([Path(system)], True)
        except SystemExit:
            p = _first_writable([Path.home().joinpath(*home_tail)], True)
    _dirs[key] = p
    return p


def config_dir() -> Path:
    """Preferencia: $ARX_CONFIG_DIR → /etc/arx (root) → ~/.arx (dev/sin permiso)."""
    return _resolved("config", "ARX_CONFIG_DIR", "/etc/arx", (".arx",))


def config_path() -> Path:
    return config_dir() / "config.json"


def secrets_path() -> Path:
    return config_dir() / "secrets.json"


def existing_state_dir() -> Path | None:
    """El directorio de estado si ya existe, sin crearlo (para quien solo mira algo de él)."""
    env = os.environ.get("ARX_STATE_DIR")
    for p in ([Path(env)] if env else [Path("/var/lib/arx"), Path.home() / ".arx" / "state"]):
        if p.is_dir():
            return p
    return None


def state_dir() -> Path:
    """Estado operativo (inventario, baseline, incidentes). Separado de la config.

    Producción: /var/lib/arx (root). Desarrollo/sin permiso: ~/.arx/state.
    """
    return _resolved("state", "ARX_STATE_DIR", "/var/lib/arx", (".arx", "state"))


# ── E/S de estado: atómica, privada y con bloqueo ────────────────────────────
# Revisión 0.1.2, 04-M8: tras un corte de luz `read_json` devolvía {} ante un JSON corrupto, en silencio. Con
# `active_blocks.json` Arx olvidaba sus bloqueos; con `baseline.json`, tres días reaprendiendo; con `findings.json`, una
# tormenta de avisos repetidos. Ahora «ausente» y «corrupto» son cosas distintas: lo corrupto se aparta como
# `<fichero>.corrupt-<fecha>` (para quien quiera mirarlo), se vuelve a la copia `.bak` de la escritura anterior si la
# hay, y se anota para que el guardián lo diga (`state_corrupt`, alto). Solo con los ficheros de Arx (su estado y su
# configuración): un fichero de respuestas de otro no se mueve de su sitio.
BACKUP_NAMES = frozenset({"baseline.json", "active_blocks.json", "findings.json", "accounts.json", "config.json"})
# secrets.json NO lleva copia: tras rotar una clave o un secreto de autenticador, la copia guardaría el viejo en disco
# hasta la escritura siguiente (que en secretos puede no llegar nunca)
CORRUPT_KEEP = 3          # copias `.corrupt-*` que se guardan de cada fichero (las más nuevas)
CORRUPT_EVENTS_MAX = 64
_corrupt_events: list[dict] = []   # lo que este proceso encontró corrupto (el guardián lo recoge en cada barrido)
_events_lock = threading.Lock()


def _managed(path: Path) -> bool:
    """¿Es un fichero de Arx (estado o configuración)? Solo con ellos se aparta lo corrupto y se recupera la copia."""
    try:
        parent = path.parent.resolve()
    except OSError:
        return False
    for kind, env, system, tail in (("state", "ARX_STATE_DIR", "/var/lib/arx", (".arx", "state")),
                                    ("config", "ARX_CONFIG_DIR", "/etc/arx", (".arx",))):
        try:
            if parent == _resolved(kind, env, system, tail).resolve():
                return True
        except (OSError, SystemExit):
            continue
    return False


def _parse(raw: bytes):
    """El JSON de unos bytes; ValueError si no lo es (también un fichero vacío: la huella típica de un corte)."""
    return json.loads(raw)


# ── el cargador estricto de lo que vigila el gate ────────────────────────────
# Revisión de cuentasfix4: config.json, mode.json, pause.json, accounts.json, secrets.json y remote.json se leen con las
# mismas reglas en el gate, el guardián y la CLI: sin claves repetidas (en JSON valdría la última), sin números de más
# de NUMBER_CHARS_MAX caracteres y sin pasar de su tamaño (STRICT_CAPS) ni de STRICT_MIB en memoria una vez leídos. Lo
# que no las cumple se rechaza igual en los tres, como un fichero dañado. Arx nunca escribe uno que no las cumpla.
STRICT_CAPS = {"accounts.json": 8 << 20, "secrets.json": 1 << 20, "config.json": 512 << 10, "remote.json": 1 << 20,
               "mode.json": 64 << 10, "pause.json": 64 << 10}
STRICT_MIB = 64
NUMBER_CHARS_MAX = 64


class TooLarge(ValueError):
    """Un fichero de STRICT_CAPS más grande de lo que Arx lee (o de lo que ocuparía en memoria)."""

    def __init__(self, size: int):
        super().__init__(f"{size} bytes")
        self.size = size


def _pairs_once(pairs) -> dict:
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError("repeated key")
        out[k] = v
    return out


def _number(kind):
    def parse(text: str):
        if len(text) > NUMBER_CHARS_MAX:
            raise ValueError("number")
        return kind(text)
    return parse


_INT, _FLOAT = _number(int), _number(float)


def loads_strict(text: str):
    """JSON sin claves repetidas ni números de más de NUMBER_CHARS_MAX caracteres (también en las versiones de Python sin
    tope de cifras al leer un entero)."""
    return json.loads(text, object_pairs_hook=_pairs_once, parse_int=_INT, parse_float=_FLOAT)


def mib_estimate(raw: bytes) -> float:
    """Lo que ocupará en memoria, como mucho, un JSON una vez leído: sus bytes, su texto, sus cadenas, cada valor y
    1 MiB de margen. En ASCII cada carácter es un byte en el texto y en las cadenas; si no, hasta cuatro en cada uno."""
    values = raw.count(b",") + raw.count(b":") + raw.count(b"[") + raw.count(b"{") + 1
    return ((3 if raw.isascii() else 10) * len(raw) + 96 * values) / (1 << 20) + 1.0


def strict_cap(path) -> int | None:
    return STRICT_CAPS.get(Path(path).name)


def fits(path, raw: bytes) -> bool:
    """¿Cabe en lo que Arx lee de ese fichero? (siempre, si no es de STRICT_CAPS)"""
    cap = strict_cap(path)
    return cap is None or (len(raw) <= cap and mib_estimate(raw) <= STRICT_MIB)


UTF8_BOM = b"\xef\xbb\xbf"


def parse_strict(path, raw: bytes, size: int | None = None):
    """Un fichero de STRICT_CAPS ya leído: TooLarge si no cabe; ValueError si no es JSON estricto (o está vacío). La
    marca BOM de UTF-8 al principio se quita (un editor la pone y no cambia nada de lo que dice); UTF-16 no se lee."""
    if not fits(path, raw) or (size is not None and size > (strict_cap(path) or size)):
        raise TooLarge(max(len(raw), size or 0))
    return loads_strict(raw[len(UTF8_BOM):].decode("utf-8") if raw.startswith(UTF8_BOM) else raw.decode("utf-8"))


def _parse_for(path, raw: bytes, size: int | None = None):
    return parse_strict(path, raw, size) if strict_cap(path) is not None else _parse(raw)


def _read_bounded(path, cap_of=None) -> tuple[bytes, int]:
    """Los bytes de un fichero, sin pasar del tope de `cap_of` (o de `path`) más uno, y su tamaño. OSError si no se lee."""
    cap = strict_cap(cap_of or path)
    with open(path, "rb") as f:
        raw = f.read() if cap is None else f.read(cap + 1)
        return raw, os.fstat(f.fileno()).st_size


def read_strict(path):
    """Un fichero de STRICT_CAPS con el cargador estricto, sin tocar el disco (el gate): lo que no cumple lanza
    (TooLarge, o ValueError); ausente o ilegible por permisos, {}."""
    path = Path(path)
    raw, size = None, None
    if _overlay:
        raw = _overlaid(path)
    if raw is None and not _degrade[0] and _run_has_overlays():
        raw = _run_overlaid(path)
    if raw is None:
        try:
            raw, size = _read_bounded(path)
        except OSError:
            return {}
    return parse_strict(path, raw, size)


def read_json(path: Path, default=None):
    """Lee JSON. Ausente (o ilegible por permisos) → `default` (copia nueva). Corrupto → si es un fichero de Arx, se
    aparta, se devuelve su copia `.bak` (que vuelve a su sitio) y queda anotado para el guardián; si no hay copia sana,
    `default`, también anotado."""
    path = Path(path)
    if _overlay:
        raw = _overlaid(path)
        if raw is not None:
            return _parse_for(path, raw)
    if not _degrade[0] and _run_has_overlays():
        # R-N6: la CLI ve lo que el servicio no pudo escribir (está en /run/arx mientras el disco no tenga sitio)
        raw = _run_overlaid(path)
        if raw is not None:
            try:
                return _parse_for(path, raw)
            except ValueError:
                pass
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
    except OSError:
        return {} if default is None else default
    cap = strict_cap(path)
    try:
        st = os.fstat(fd)
        with os.fdopen(fd, "rb", closefd=False) as f:
            raw = f.read() if cap is None else f.read(cap + 1)   # lo vigilado, con tope: ver STRICT_CAPS
    except OSError:
        return {} if default is None else default
    finally:
        os.close(fd)
    try:
        return _parse_for(path, raw, st.st_size)
    except (ValueError, RecursionError):
        pass
    return _recover_corrupt(path, st, raw, {} if default is None else default)


# Revisión de la pista (R6, decisión G2): volver al `.bak` no vale para todo.
#   · accounts.json NO se restaura solo: la copia anterior puede traer una cuenta que se acababa de borrar o el hash de
#     una clave revocada. Tampoco se aparta (U1, cuentasfix4): se queda donde está y se falla cerrado
#     (`accounts.lost()`: nada se autoriza, como en rc14 B3); el aviso es crítico y dice cómo recuperarlo (revert, desde
#     la foto del gate, o a mano).
#   · config.json sí, pero sin retroceder: si hay cuentas, manda el modo cuentas (`accounts_since`), y la palabra de
#     autorización (`auth_word`) no vuelve.
#   · el aviso no se pierde si quien lo encuentra es la CLI: deja un marcador en el directorio de estado que el guardián
#     recoge (y el guardián busca además copias `*.corrupt-*` nuevas).
NO_AUTO_RESTORE = frozenset({"accounts.json"})
CORRUPT_MARKER_PREFIX = ".corrupt-event-"


def _restorable(path: Path, restored):
    """Lo que puede volver de la copia: nada para lo que da acceso; config.json, con sus invariantes."""
    if path.name in NO_AUTO_RESTORE:
        return None
    if path.name == "config.json" and isinstance(restored, dict):
        try:
            acc = json.loads((path.parent / "accounts.json").read_bytes())
        except (OSError, ValueError):
            acc = None
        has_accounts = isinstance(acc, dict) and bool(acc.get("accounts"))
        if has_accounts or restored.get("accounts_since"):
            restored = dict(restored)
            restored.pop("auth_word", None)
            restored.setdefault("accounts_since", time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
    return restored


# 0.1.2 (verificación, accounts.json): el `.bak` es la versión anterior a la última escritura; si esa fue una
# revocación, la revive. Para que quien la restaure a mano sepa qué trae, Arx guarda en el directorio de estado (otro
# sitio que /etc/arx) un resumen de las cuentas tal como las dejó la última vez: nombres, rol, estado, permisos y una
# huella corta de la clave (nunca la clave ni su hash). El aviso compara la copia con ese resumen.
ACCOUNTS_SUMMARY = "accounts-summary.json"


def _account_summary(d) -> dict:
    accts = (d or {}).get("accounts") if isinstance(d, dict) else None
    out = {}
    for name, a in (accts or {}).items() if isinstance(accts, dict) else ():
        if not isinstance(a, dict):
            continue
        pw = a.get("pw")
        keys = sorted(k.get("blob") for k in (a.get("keys") or []) if isinstance(k, dict) and isinstance(k.get("blob"), str))
        seed = a.get("seed")
        out[str(name)] = {"role": a.get("role"), "status": a.get("status"), "perms": sorted(a.get("perms") or []),
                          "key": hashlib.sha256(json.dumps(pw).encode()).hexdigest()[:12] if pw else None,
                          # Y4: también la huella de sus llaves y de su semilla (sin ellas)
                          "keys": hashlib.sha256(json.dumps(keys).encode()).hexdigest()[:12] if keys else None,
                          "seed": hashlib.sha256(json.dumps(seed, sort_keys=True).encode()).hexdigest()[:12]
                          if seed else None}
    return out


def _remember_accounts(data) -> None:
    """Solo si cambió algo de lo que resume (un código TOTP aceptado también escribe accounts.json: no reescribe esto)."""
    try:
        path = state_dir() / ACCOUNTS_SUMMARY
        summary = _account_summary(data)
        old = read_json(path, {})
        if isinstance(old, dict) and old.get("accounts") == summary:
            return
        write_json(path, {"at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "accounts": summary})
    except (OSError, SystemExit, TypeError, ValueError):
        pass   # sin resumen, el aviso dice que no hay con qué comparar


def accounts_bak_diff(path: Path) -> dict:
    """Qué traería volver a `accounts.json.bak`, comparado con lo último que Arx escribió."""
    bak = Path(path).with_name(Path(path).name + ".bak")
    out: dict = {"bak": None, "known": None}
    try:
        st = os.stat(bak)
        b = _account_summary(_parse(bak.read_bytes()))
        out["bak"] = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(st.st_mtime))
    except (OSError, ValueError):
        return out
    try:
        known = read_json(state_dir() / ACCOUNTS_SUMMARY, {})
        k = known.get("accounts") if isinstance(known, dict) else None
        out["known"] = known.get("at") if isinstance(k, dict) else None
    except (OSError, SystemExit):
        k = None
    if not isinstance(k, dict):
        return out
    out["revived"] = sorted(n for n in b if n not in k)
    out["missing"] = sorted(n for n in k if n not in b)
    out["key"] = sorted(n for n in b if n in k and b[n]["key"] != k[n]["key"])
    out["role"] = sorted(n for n in b if n in k and (b[n]["role"], b[n]["status"], b[n]["perms"])
                         != (k[n]["role"], k[n]["status"], k[n]["perms"]))
    return out


_kept_told: set = set()


def _keep_in_place(path: Path, st: os.stat_result, raw: bytes, default):
    """U1 (cuentasfix4): accounts.json no se aparta nunca. Se queda donde está (el gate lo tiene por desconocido mientras
    no se lea), no se autoriza nada con él y se avisa una vez por contenido; `arx protect revert` lo rehace desde la foto
    del gate (guardando antes una copia) o se arregla a mano."""
    ident = f"{path.name}@{st.st_ino}-{st.st_size}-{st.st_mtime_ns}"
    if ident in _kept_told:
        return default
    _kept_told.add(ident)
    ev = {"path": str(path), "aside": ident, "kept": True, "size": max(len(raw), st.st_size), "restored": False,
          "at": time.time(), "fail_closed": True}
    if path.name == "accounts.json":
        ev["bak_diff"] = accounts_bak_diff(path)
    _note_corrupt(ev)
    if not _degrade[0]:
        _leave_marker(ev)
    return default


def keep_copy(path) -> Path | None:
    """Una copia aparte (`<fichero>.corrupt-<fecha>`, 0600) de lo que hay antes de reescribirlo desde la foto del gate."""
    path = Path(path)
    aside = path.with_name(f"{path.name}.corrupt-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}")
    try:
        with open(path, "rb") as src:
            fd = os.open(aside, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0), 0o600)
            with os.fdopen(fd, "wb") as dst:
                for chunk in iter(lambda: src.read(1 << 20), b""):
                    dst.write(chunk)
                dst.flush()
                os.fsync(dst.fileno())
    except OSError:
        return None
    _trim_corrupt(path)
    return aside


def _recover_corrupt(path: Path, st: os.stat_result, raw: bytes, default):
    if not _managed(path):
        return default
    if path.name in NO_AUTO_RESTORE:
        return _keep_in_place(path, st, raw, default)
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    aside = path.with_name(f"{path.name}.corrupt-{stamp}")
    moved = False
    try:
        now = os.stat(path)
        # solo si sigue siendo el fichero corrupto que se leyó: otro proceso pudo escribir uno bueno entre medias
        if (now.st_dev, now.st_ino, now.st_size, now.st_mtime_ns) == (st.st_dev, st.st_ino, st.st_size,
                                                                        st.st_mtime_ns):
            os.replace(path, aside)
            moved = True
            _fsync_dir(path.parent)
    except OSError:
        moved = False
    if not moved:
        try:   # otro lo apartó o lo reescribió ya: lo de ahora, si es legible
            return _parse_for(path, *_read_bounded(path))
        except (OSError, ValueError, RecursionError):
            return default
    _trim_corrupt(path)
    restored = None
    bak = path.with_name(path.name + ".bak")
    try:
        restored = _restorable(path, _parse_for(path, *_read_bounded(bak, cap_of=path)))
    except (OSError, ValueError, RecursionError):
        restored = None
    if restored is not None:
        try:
            write_json(path, restored)
        except OSError:
            pass   # sin poder devolverla a su sitio (disco lleno): se usa igual, y la siguiente escritura la deja
    ev = {"path": str(path), "aside": str(aside), "size": max(len(raw), st.st_size), "restored": restored is not None,
          "at": time.time(), "fail_closed": path.name in NO_AUTO_RESTORE}
    if path.name == "accounts.json":
        ev["bak_diff"] = accounts_bak_diff(path)
    _note_corrupt(ev)
    if not _degrade[0]:
        _leave_marker(ev)
    return restored if restored is not None else default


def _leave_marker(ev: dict) -> None:
    """La CLI no vive para avisar: deja el evento en el directorio de estado; el guardián lo recoge."""
    try:
        sdir = state_dir()
        name = f"{CORRUPT_MARKER_PREFIX}{int(ev['at'] * 1000)}-{secrets.token_hex(3)}.json"
        tmp = sdir / f".{name}.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(ev, f)
        os.replace(tmp, sdir / name)
    except (OSError, SystemExit):
        pass


def take_corrupt_markers() -> list[dict]:
    """Los eventos que dejaron otros procesos (la CLI); se borran al recogerlos."""
    out = []
    try:
        sdir = state_dir()
        names = [n for n in os.listdir(sdir) if n.startswith(CORRUPT_MARKER_PREFIX) and n.endswith(".json")]
    except (OSError, SystemExit):
        return out
    for n in sorted(names)[:CORRUPT_EVENTS_MAX]:
        p = sdir / n
        try:
            ev = json.loads(p.read_bytes())
            if isinstance(ev, dict):
                out.append(ev)
        except (OSError, ValueError):
            pass
        with contextlib.suppress(OSError):
            p.unlink()
    return out


def _trim_corrupt(path: Path) -> None:
    """Las copias corruptas de un fichero, acotadas: un fallo que se repite no llena el disco."""
    try:
        olds = sorted(p for p in path.parent.iterdir() if p.name.startswith(path.name + ".corrupt-"))
    except OSError:
        return
    for p in olds[:-CORRUPT_KEEP]:
        with contextlib.suppress(OSError):
            p.unlink()


def _note_corrupt(ev: dict) -> None:
    with _events_lock:
        if len(_corrupt_events) < CORRUPT_EVENTS_MAX:
            _corrupt_events.append(ev)


def take_corrupt_events() -> list[dict]:
    """Lo encontrado corrupto desde la última llamada (el guardián lo convierte en `state_corrupt`)."""
    with _events_lock:
        out, _corrupt_events[:] = list(_corrupt_events), []
    return out


# Lo último que ESTE proceso escribió en cada fichero (huella del contenido y firma del fichero tras escribirlo). El barrido
# reescribía cinco ficheros de estado cada 30 s con fsync aunque nada hubiera cambiado (B78-b, P4): si lo que se va a escribir
# es lo que ya hay, y el fichero sigue siendo el que dejamos nosotros, no se toca el disco.
WRITE_MEMORY_MAX = 256
_last_written: dict[str, tuple[bytes, tuple | None]] = {}
# revisión de cuentasfix2 (V4): lo que este proceso escribió en los ficheros que se anuncian al gate, para mandárselo tal
# cual (el gate decide con eso, sin volver a leer el fichero). Se olvida al anunciarlo, y lo escrito
# hace más de WRITTEN_FRESH_S (lo que dura el pase de una orden) ya no es de la orden que anuncia.
ANNOUNCED_NAMES = ("accounts.json", "secrets.json", "config.json", "mode.json", "pause.json", "remote.json")
WRITTEN_FRESH_S = 120.0
_written_raw: dict[str, tuple[bytes, float]] = {}


def _file_sig(path: Path) -> tuple | None:
    """Lo que dice que el fichero sigue siendo el que este proceso escribió. Con modo, dueño y dispositivo: el kernel
    reutiliza un número de inodo al momento y fecha con su reloj grueso, así que otro fichero con el mismo texto puesto
    en su sitio dentro del mismo tic tenía la misma firma, y un 0644 ajeno pasaba por el 0600 propio."""
    try:
        st = os.stat(path)
    except OSError:
        return None
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns, st.st_mode, st.st_uid, st.st_gid)


# `arx profile` (rc12): quién escribe qué fichero de estado (cada escritura real despierta al gate y hace fsync)
_write_observers: list = []

# Revisión 0.1.2, 04-A1: con /var/lib/arx lleno, la primera escritura fuera de un `try` mataba al servicio; systemd lo
# rearrancaba, el arranque volvía a escribir y volvía a morir: un bucle cada 10 s, ciego y sin un aviso.
# Revisión de la pista (R1, R2, G2): degradar TODAS las escrituras en silencio fue peor: el contador de códigos TOTP,
# los fallos de una cuenta, el offset de Telegram o los hallazgos ya vistos dejaban de guardarse y el llamador seguía
# como si nada (un código reutilizable, un mensaje atendido en bucle, el mismo aviso en cada barrido). Ahora:
#   · `write_json` LANZA por defecto, también en el servicio: si se olvida clasificar una llamada sale una excepción
#     visible (`_quietly` la cuenta), nunca un fallo silencioso;
#   · solo degrada quien lo declara (`soft=True`) y solo en el servicio (`degrade_when_unwritable`): devuelve False,
#     y lo que no se pudo escribir queda en una capa en memoria que `read_json` devuelve mientras el fichero siga siendo
#     el que había (así, con el disco lleno, lo ya visto no se repite y los contadores siguen contando);
#   · el fallo se anota por ruta (`unwritable()`) y el guardián lo avisa (`disk_full`).
# La CLI (sin el modo servicio) sigue fallando a la vista siempre.
UNWRITABLE_ERRNOS = frozenset({errno.ENOSPC, errno.EDQUOT, errno.EROFS})
_degrade = [False]
_unwritable: dict = {"errno": None, "path": None, "since": None, "last": None, "fails": 0, "recovered": None}
_unwritable_paths: dict[str, dict] = {}   # ruta → {"since", "last", "fails", "errno"}: lo que aún no se pudo escribir
UNWRITABLE_PATHS_MAX = 256
# La capa en memoria de lo `soft` que no cupo: ruta → (bytes del JSON, firma del fichero cuando falló)
OVERLAY_MAX_BYTES = 64 << 20
_overlay: dict[str, tuple[bytes, tuple | None]] = {}
# R-N3 (0.1.2): un cerrojo por fichero (por franjas: memoria fija) que comparten write_json y el volcado de la capa. Sin
# él, una escritura de otro hilo entre la lectura de la capa y el volcado se perdía (el volcado escribía lo de antes)
_WRITE_STRIPES = tuple(threading.RLock() for _ in range(64))


# 0.1.2 · apagado: el gate sigue vivo hasta el final de un apagado. Mientras se desmontan los sistemas de ficheros, lo
# que escribiría en el disco espera en memoria (lo `soft`, en la capa de siempre; lo demás no se escribe y lo dice con
# EROFS) y se escribe si el apagado se cancela o se queda a medias. /run no cuenta: se desmonta lo último.
_rest = {"on": False}


def disk_rest(on: bool) -> int:
    """Pone o quita el reposo del disco de este proceso. Al quitarlo, escribe lo que esperaba; devuelve cuántos."""
    _rest["on"] = bool(on)
    return 0 if on else flush_overlays()


def disk_resting() -> bool:
    return _rest["on"]


def _rests(path) -> bool:
    return _rest["on"] and not str(path).startswith("/run/")


def _write_lock(key: str) -> threading.RLock:
    return _WRITE_STRIPES[hash(key) % len(_WRITE_STRIPES)]


def degrade_when_unwritable(on: bool = True) -> None:
    """El servicio: una escritura `soft` que no cabe (disco lleno, cuota, sistema de ficheros de solo lectura) devuelve
    False y queda en memoria, en vez de lanzar. Las demás lanzan siempre."""
    _degrade[0] = bool(on)
    if on:
        adopt_run_overlays()


def in_service() -> bool:
    return _degrade[0]


def note_unwritable(path, err: OSError) -> bool:
    """Anota un fallo de escritura por falta de sitio (lo usan también el registro y las ventanas). True si el fallo es
    de los que cuentan como «disco lleno»."""
    if getattr(err, "errno", None) not in UNWRITABLE_ERRNOS:
        return False
    now = time.time()
    key = str(path)
    with _events_lock:
        e = _unwritable_paths.get(key)
        if e is None:
            if len(_unwritable_paths) >= UNWRITABLE_PATHS_MAX:
                _unwritable_paths.pop(next(iter(_unwritable_paths)))
            e = _unwritable_paths[key] = {"since": now, "fails": 0}
        e.update(last=now, errno=err.errno, fails=int(e["fails"]) + 1)
        if _unwritable["since"] is None:
            _unwritable.update(since=now, recovered=None)
        _unwritable.update(errno=err.errno, path=key, last=now, fails=int(_unwritable["fails"]) + 1)
    return True


def _note_written(path=None) -> None:
    """Esa ruta ya se escribió: deja de contar como no escrita. «Disco lleno» acaba cuando no queda ninguna (vitals
    añade la histéresis: sitio de sobra y nada nuevo que falle)."""
    if _unwritable["since"] is None and not _unwritable_paths:
        return
    with _events_lock:
        if path is not None:
            _unwritable_paths.pop(str(path), None)
        else:
            _unwritable_paths.clear()
        if not _unwritable_paths and _unwritable["since"] is not None:
            _unwritable.update(since=None, recovered=time.time())


def forget_unwritable(older_than_s: float, now: float | None = None) -> list[str]:
    """Olvida las rutas que llevan `older_than_s` sin volver a fallar (nadie las ha vuelto a escribir: un fichero que
    solo se escribe una vez). Lo decide vitals, con sitio de sobra. Devuelve las olvidadas."""
    now = time.time() if now is None else now
    with _events_lock:
        gone = [k for k, e in _unwritable_paths.items() if now - float(e.get("last") or 0) >= older_than_s]
        for k in gone:
            _unwritable_paths.pop(k, None)
        if not _unwritable_paths and _unwritable["since"] is not None:
            _unwritable.update(since=None, recovered=now)
    return gone


def unwritable() -> dict:
    """{"errno", "path", "since", "last", "fails", "recovered", "paths"}: `since` no es None mientras quede alguna ruta
    sin poder escribirse."""
    with _events_lock:
        out = dict(_unwritable)
        out["paths"] = {k: dict(v) for k, v in _unwritable_paths.items()}
    return out


def _remember_unwritten(key: str, raw: bytes, path: Path) -> None:
    sig = _file_sig(path)
    evicted = []
    with _events_lock:
        _overlay.pop(key, None)
        _overlay[key] = (raw, sig)
        while sum(len(v[0]) for v in _overlay.values()) > OVERLAY_MAX_BYTES and len(_overlay) > 1:
            old = next(iter(_overlay))
            _overlay.pop(old)
            evicted.append(old)
    for old in evicted:
        _run_forget(old)
    _run_mirror(key, raw, sig)


def write_json_or_run(path: Path, data) -> bool:
    """Verificación final N3: estricta en el disco y, si no cabe (disco lleno, en el servicio), estricta en /run/arx: la
    copia en memoria (tmpfs) tiene que quedar o lanza. True si quedó en el disco; False si espera en /run (y en la capa
    en memoria, que la escribe en el disco en cuanto cabe). Para lo que no puede esperar a que haya sitio pero tampoco
    puede hacerse sin registro (bloquear una cuenta)."""
    path = Path(path)
    try:
        return write_json(path, data)
    except OSError as e:
        if not (_degrade[0] and getattr(e, "errno", None) in UNWRITABLE_ERRNOS):
            raise
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8", "backslashreplace")
        key, sig = str(path), _file_sig(path)
        if not _run_mirror(key, raw, sig):
            raise
        with _events_lock:
            _overlay.pop(key, None)
            _overlay[key] = (raw, sig)
        return False


def _forget_overlay(key: str) -> None:
    """Lo del disco vuelve a mandar: fuera de la capa en memoria y de su copia en /run."""
    with _events_lock:
        had = _overlay.pop(key, None)
    if had is not None:
        _run_forget(key)


def _overlaid(path: Path):
    """Lo que un `soft` no pudo escribir, si el fichero sigue siendo el de entonces (si otro lo cambió, manda el disco)."""
    key = str(path)
    hit = _overlay.get(key)
    if hit is None:
        return None
    if hit[1] != _file_sig(path):
        _forget_overlay(key)
        return None
    return hit[0]


# R-N6 (0.1.2): la capa en memoria moría con el servicio (un fallo con el disco lleno perdía, entre otras cosas, el
# registro de un proceso retenido o un aislamiento: sin dueño) y la CLI no la veía (`arx unblock` no encontraba un
# bloqueo nuevo). Ahora cada entrada tiene una copia en /run/arx/overlay (tmpfs: en memoria, no en el disco lleno, 0700
# root): el servicio la recupera al volver a arrancar y la CLI la lee. Lo que la capa protege y sobrevive a un reinicio
# (el bloqueo de una cuenta) no depende de esto: se escribe en disco antes de actuar (response.lock_account).
RUN_OVERLAY_MAX_BYTES = 16 << 20   # /run es pequeño (un 10 % de la RAM): lo que no quepa se queda solo en memoria
# Verificación final N2: solo estos ficheros (`soft`, del directorio de estado) tienen copia en /run, y solo de ellos se
# lee o se adopta una. Una copia de otro (accounts.json, config, secretos, la cadena del registro, un permiso, la línea
# base…) no la escribió Arx: se descarta y se avisa. Un `soft` nuevo del directorio de estado que no esté aquí sigue
# en memoria, sin copia en /run (se degrada, no se abre nada).
RUN_OVERLAY_NAMES = frozenset({
    "findings.json", "active_blocks.json", "net_strikes.json", "pending_tier2.json", "tier1_actions.json",
    "own-identity-writes.json", "block-decisions.json", "ssh-peers.json", "watch.json", "guard_mode.json",
    "ai_notices.json", "ai_health_notice.json", "daily_report.json", "llm_usage.json", "learn-auto.json",
    "maturation-hwm.json", "export.json", "export_prom.json", "authsvc-cursors.json", "authsvc-origins.json",
    "authsvc-pg.json", "integrity_bursts.json", "canaries.json", "crowdsec.json", "exfil.json",
    "gate_files_cursor.json", "intel.json", "verdict_stats.json", "audit-deferred.json", "rpm-ops.json",
    "profiles.json", "ransomware-touched.json", "rootcheck.json", "profile-gate-last.json", "profile-last.json",
    "audit-tail.json", "cfg-writers.json", "sensor_cursors.json", "tamper-journald.json", "trust.json",
    "webroots.json", "witness_state.json", "deferred-alerts.json", "notify_status.json", "telemetry.json",
    "ai_usage.json",   # 0.1.2 · límites (L4-2): la cuenta del modelo, compartida con la CLI también con el disco lleno
})
RUN_OVERLAY_PREFIXES = ("sensor-window-", "tier1_actions-")
_run_rejected: list[dict] = []   # copias de /run descartadas (las recoge vitals y las avisa)


def _run_allowed(key: str) -> bool:
    p = Path(key)
    name = p.name
    if not (name in RUN_OVERLAY_NAMES or (name.startswith(RUN_OVERLAY_PREFIXES) and name.endswith(".json"))):
        return False
    try:
        return p.parent.resolve() == state_dir().resolve()
    except (OSError, SystemExit):
        return False


def _run_reject(f: Path, key: str) -> None:
    with contextlib.suppress(OSError):
        os.unlink(f)
    with _events_lock:
        if len(_run_rejected) < 32:
            _run_rejected.append({"path": key, "at": time.time()})


def take_run_rejected() -> list[dict]:
    with _events_lock:
        out, _run_rejected[:] = list(_run_rejected), []
    return out


def run_dir() -> Path | None:
    """$ARX_RUN_DIR; con $ARX_STATE_DIR (pruebas, instalaciones a medida), dentro de él; si no, /run/arx (root)."""
    env = os.environ.get("ARX_RUN_DIR")
    if env:
        return Path(env)
    if os.environ.get("ARX_STATE_DIR"):
        try:
            return state_dir() / ".run"
        except (OSError, SystemExit):   # también el árbol quitado entero (_env_dir): sin él, como sin sitio
            return None
    return Path("/run/arx")


def _run_overlay_dir() -> Path | None:
    d = run_dir()
    return None if d is None else d / "overlay"


def _run_file(key: str) -> Path | None:
    d = _run_overlay_dir()
    return None if d is None else d / (hashlib.sha256(key.encode("utf-8", "surrogateescape")).hexdigest()[:32]
                                       + ".json")


def _run_mirror(key: str, raw: bytes, sig: tuple | None) -> bool:
    """True si la copia quedó en /run."""
    f = _run_file(key)
    if f is None or len(raw) > RUN_OVERLAY_MAX_BYTES or not _run_allowed(key):
        return False
    try:
        f.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        _run_seen.pop(str(f.parent), None)
        used = sum(p.stat().st_size for p in f.parent.iterdir() if p.name != f.name)
        if used + len(raw) > RUN_OVERLAY_MAX_BYTES:
            return False
        head = json.dumps({"path": key, "sig": list(sig) if sig is not None else None}).encode() + b"\n"
        tmp = f.with_name(f".{f.name}.{os.getpid()}.{secrets.token_hex(4)}")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(head + raw)
            os.replace(tmp, f)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
            raise
    except OSError:
        return False
    return True


def _run_forget(key: str) -> None:
    f = _run_file(key)
    if f is not None:
        with contextlib.suppress(OSError):
            os.unlink(f)


def _run_read(f: Path) -> tuple[str, tuple | None, bytes] | None:
    try:
        st = os.lstat(f)
        if not (st.st_mode & 0o170000 == 0o100000) or (hasattr(os, "geteuid") and st.st_uid != os.geteuid()):
            return None   # solo un fichero normal del mismo dueño (root): nada que otro haya dejado ahí
        data = f.read_bytes()
        head, raw = data.split(b"\n", 1)
        meta = json.loads(head)
        sig = tuple(meta["sig"]) if isinstance(meta.get("sig"), list) else None
        return str(meta["path"]), sig, raw
    except (OSError, ValueError, KeyError, TypeError):
        return None


_run_seen: dict = {}   # directorio → (cuándo se miró, si existe): un `stat` cada 2 s como mucho, no uno por lectura


def _run_has_overlays() -> bool:
    d = _run_overlay_dir()
    if d is None:
        return False
    key, now = str(d), time.monotonic()
    hit = _run_seen.get(key)
    if hit is not None and now - hit[0] < 2.0:
        return hit[1]
    there = os.path.isdir(d)
    if len(_run_seen) > 64:
        _run_seen.clear()
    _run_seen[key] = (now, there)
    return there


def _run_overlaid(path: Path) -> bytes | None:
    """La copia en /run de lo que el servicio no pudo escribir en `path`, si el fichero sigue siendo el de entonces."""
    if not _run_allowed(str(path)):
        return None   # N2: de un fichero que no está en la lista no se lee nunca una copia de /run
    f = _run_file(str(path))
    got = _run_read(f) if f is not None else None
    if got is None or got[0] != str(path):
        return None
    if got[1] != _file_sig(path):
        return None   # el fichero cambió después: manda el disco (el servicio la borra al recuperarla)
    return got[2]


def adopt_run_overlays() -> int:
    """Al arrancar el servicio: lo que la vez anterior no pudo escribir vuelve a la capa en memoria (y se escribe en
    cuanto quepa). Lo que el disco ya cambió desde entonces se descarta."""
    d = _run_overlay_dir()
    if d is None:
        return 0
    n = 0
    try:
        files = [p for p in d.iterdir() if p.suffix == ".json" and not p.name.startswith(".")]
    except OSError:
        return 0
    for f in files:
        got = _run_read(f)
        if got is None:
            continue
        key, sig, raw = got
        if not _run_allowed(key) or f.name != _run_file(key).name:
            _run_reject(f, key)   # N2: no la dejó Arx (otra ruta, o un nombre que no corresponde): fuera, y se avisa
            continue
        if sig != _file_sig(Path(key)) or key in _overlay:
            if key not in _overlay:
                with contextlib.suppress(OSError):
                    os.unlink(f)
            continue
        with _events_lock:
            _overlay[key] = (raw, sig)
        n += 1
    return n


def flush_overlays() -> int:
    """Lo que esperaba en memoria, a disco, cuando vuelve a caber (lo llama el guardián en cada vuelta). Solo lo que el
    disco aún no ha cambiado; devuelve cuántos ficheros quedaron escritos."""
    if not _overlay:
        return 0
    done = 0
    for key in list(_overlay):
        wrote = False
        with _write_lock(key):   # R-N3: nadie escribe ese fichero mientras; y solo si la capa sigue siendo la misma
            hit = _overlay.get(key)
            if hit is None or _overlaid(Path(key)) is None:
                continue
            try:
                data = _parse(hit[0])
            except ValueError:
                continue
            if _overlay.get(key) is not hit or hit[1] != _file_sig(Path(key)):
                continue   # alguien escribió entre medias (este mismo hilo, desde un observador): manda lo suyo
            try:
                ok, wrote = _write_json_locked(Path(key), data, soft=True)
            except OSError:
                continue
            done += ok
        if wrote:
            _notify_written(Path(key))
    return done


def has_overlay(path) -> bool:
    """¿Hay en memoria una versión de este fichero más nueva que la del disco? (para quien cachea por firma)"""
    return _overlaid(Path(path)) is not None


def _fsync_dir(directory: Path) -> None:
    """El nombre nuevo, en disco: tras `os.replace`, sin esto un corte puede devolver el fichero anterior (o ninguno)
    aunque los datos ya estuvieran escritos. POSIX solo garantiza el renombrado con el fsync del directorio; ext4 y XFS
    lo cumplen así; btrfs registra el renombrado en el fsync del propio fichero y acepta también el del directorio. Donde
    un sistema de ficheros no lo admita (EINVAL en alguno de red o FUSE) no es un error de Arx."""
    try:
        fd = os.open(directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0))
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _keep_backup(path: Path) -> None:
    """La versión que se va a sustituir queda como `<fichero>.bak` (un enlace al mismo inodo: sin copiar datos). Si el
    fichero no existe o el sistema de ficheros no admite enlaces, no hay copia."""
    tmp = path.with_name(f".{path.name}.bak.{os.getpid()}.{secrets.token_hex(4)}")
    try:
        os.link(path, tmp, follow_symlinks=False)
    except (OSError, NotImplementedError):
        return
    try:
        os.replace(tmp, path.with_name(path.name + ".bak"))
    except OSError:
        with contextlib.suppress(OSError):
            os.unlink(tmp)


def write_json(path: Path, data, soft: bool = False, despite_rest: bool = False) -> bool:
    """Escritura atómica: temporal 0600 en el mismo dir → fsync → rename → fsync del directorio. Si el contenido es el
    que este proceso dejó y el fichero no ha cambiado desde entonces (otro proceso, la CLI, pudo tocarlo), no se
    escribe. Los ficheros críticos (BACKUP_NAMES) guardan antes la versión anterior como `.bak`.

    Devuelve True si el fichero quedó con `data`. Si no cabe (disco lleno, cuota, solo lectura) LANZA, salvo con
    `soft=True` en el servicio: entonces devuelve False y `data` queda en memoria (read_json la devuelve) hasta que una
    escritura salga bien o el fichero cambie. `soft` es para lo que puede esperar: memoria de lo ya visto, contadores
    que se rehacen, cachés. Lo que protege (un código de un solo uso, un offset que evita repetir una orden, un permiso
    que se gasta) nunca es `soft`: si no se guarda, quien llama no debe seguir. `despite_rest`: también con el disco
    en reposo (lo poco que no puede esperar: el contador de un código de un solo uso)."""
    path = Path(path)
    with _write_lock(str(path)):
        ok, wrote = _write_json_locked(path, data, soft, despite_rest)
    if wrote:
        _notify_written(path)
    return ok


def written_content(path):
    """Lo que este proceso escribió en `path` (de ANNOUNCED_NAMES) desde que lo anunció por última vez, hace menos de
    WRITTEN_FRESH_S, ya leído como JSON; None si nada."""
    got = _written_raw.get(str(Path(path)))
    if got is None or not 0 <= time.monotonic() - got[1] <= WRITTEN_FRESH_S:
        return None
    try:
        return _parse(got[0])
    except ValueError:
        return None


def forget_written(path) -> None:
    _written_raw.pop(str(Path(path)), None)


def written_sha256(path) -> str | None:
    """La huella (sha256) de lo último que este proceso escribió en `path` con write_json, si lo recuerda y el fichero
    sigue siendo ese (si otro lo cambió después, no se da una huella vieja)."""
    prev = _last_written.get(str(Path(path)))
    if not prev or prev[1] is None or prev[1] != _file_sig(Path(path)):
        return None
    return prev[0].hex()


def _notify_written(path: Path) -> None:
    for obs in list(_write_observers):
        try:
            obs(path)
        except Exception:  # noqa: BLE001 - observar nunca rompe una escritura
            pass


_ORPHAN_TMP = re.compile(r"^\..+\.(\d+)\.[0-9a-f]{8}\.tmp$")


def clean_orphan_temps(dirs=None) -> int:
    """Borra los temporales de escritura (`.<fichero>.<pid>.<hex>.tmp`) cuyo proceso ya no vive: los deja una salida a
    mitad de una escritura. Devuelve cuántos."""
    n = 0
    for d in dirs if dirs is not None else (state_dir(),):
        try:
            names = os.listdir(d)
        except OSError:
            continue
        for name in names:
            m = _ORPHAN_TMP.match(name)
            if not m:
                continue
            pid = int(m.group(1))
            if pid == os.getpid():
                continue
            try:
                os.kill(pid, 0)
                continue                        # su proceso sigue: la escritura puede estar en curso
            except ProcessLookupError:
                pass
            except OSError:
                continue                        # existe (sin permiso para señalarlo): no es huérfano
            with contextlib.suppress(OSError):
                os.unlink(os.path.join(d, name))
                n += 1
    return n


def quiesce_writes(budget: float, stripes=None) -> None:
    """Para salir con os._exit: toma (como mucho en `budget` segundos) los cerrojos de escritura de este proceso y el
    del registro encadenado, y los deja tomados. Lo que se estaba escribiendo termina; lo nuevo espera a la salida."""
    end = time.monotonic() + max(0.0, budget)
    for lock in _WRITE_STRIPES if stripes is None else stripes:
        left = end - time.monotonic()
        if left <= 0 or not lock.acquire(timeout=left):
            break
    try:
        cm = locked("logchain", timeout=max(0.05, end - time.monotonic()))
        cm.__enter__()                          # se queda tomado: el proceso sale con él
    except Exception as _err:  # noqa: BLE001 - sin el cerrojo, se sale igual
        from arx.modules import vitals
        vitals.swallowed("config.quiesce_writes", _err)


def serialized(data) -> bytes:
    """Los bytes exactos que write_json escribe para `data` (quien anuncia antes la huella de lo que va a escribir)."""
    text = json.dumps(data, ensure_ascii=False)
    try:
        return text.encode("utf-8")
    except UnicodeEncodeError:  # ruta no UTF-8 de un atacante: se escapa (ida y vuelta exacta)
        return json.dumps(data).encode("ascii")


def _write_json_locked(path: Path, data, soft: bool, despite_rest: bool = False) -> tuple[bool, bool]:
    """write_json con el cerrojo de ese fichero ya tomado. Devuelve (quedó con `data`, se escribió ahora)."""
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp")
    # sin sangría: en Python ≤ 3.12 `indent` obliga al codificador en Python puro (el doble de lento en u24, con el
    # estado escrito en cada barrido); sin ella, el de C en todas las versiones. `jq .` lo lee igual
    raw = serialized(data)
    key, digest = str(path), hashlib.sha256(raw).digest()
    if not fits(path, raw):
        # Arx no escribe lo que luego no leería (STRICT_CAPS): ni él mismo ni el gate lo aceptarían
        raise OSError(errno.EFBIG, "larger than Arx reads back", key)
    if _rests(path) and not despite_rest:
        if not soft:
            raise OSError(errno.EROFS, "disk at rest during a shutdown", key)
        _remember_unwritten(key, raw, path)
        return True, False
    prev = _last_written.get(key)
    if prev is not None and prev[0] == digest and prev[1] is not None and prev[1] == _file_sig(path):
        if _overlay:   # lo del disco vuelve a ser lo de ahora: lo que esperaba en memoria ya no vale
            _forget_overlay(key)
        return True, False
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(raw)
                f.flush()
                os.fsync(f.fileno())
            first = False
            if path.name in BACKUP_NAMES:
                # 0.1.2 (verificación, accounts.json): la primera escritura también deja copia (tras `account init`
                # no había `.bak` y la única salida a un fichero dañado era empezar de cero)
                first = not os.path.lexists(path) and not os.path.lexists(path.with_name(path.name + ".bak"))
                _keep_backup(path)
            os.replace(tmp, path)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
            raise
    except OSError as e:
        if note_unwritable(path, e) and soft and _degrade[0]:
            _remember_unwritten(key, raw, path)
            return False, False
        raise
    _fsync_dir(path.parent)
    if first:
        _copy_backup(path)
    if path.name == "accounts.json":
        _remember_accounts(data)
    _note_written(path)
    if _overlay:
        _forget_overlay(key)
    if key not in _last_written and len(_last_written) >= WRITE_MEMORY_MAX:
        _last_written.pop(next(iter(_last_written)))  # acotado: lo más antiguo se olvida y se vuelve a escribir una vez
    _last_written[key] = (digest, _file_sig(path))
    if path.name in ANNOUNCED_NAMES:
        _written_raw[key] = (raw, time.monotonic())
    return True, True


# ── el cerrojo de estado ─────────────────────────────────────────────────────
# Revisión 0.1.2 (04-M2, 03-H7). Dos defectos del `flock` de antes:
#   · No era reentrante: `flock` va por descripción de fichero abierto, y cada `locked()` abría el suyo, así que una
#     llamada anidada en el MISMO hilo se esperaba a sí misma para siempre (comprobado). Ahora cada hilo lleva la
#     cuenta de lo que ya tiene (threading.local): anidar solo sube el contador; el `flock` se suelta al salir del
#     último. Entre hilos sigue siendo exclusivo (cada hilo abre su propia descripción) y entre procesos también.
#   · Esperaba sin límite: un `arx …` de la CLI parado con Ctrl+Z (SIGSTOP) mientras tenía el cerrojo dejaba al
#     guardián colgado hasta que el watchdog de systemd lo mataba, y al volver, igual. `flock` no tiene plazo; el patrón
#     correcto (sin señales, que en un proceso con hilos son de todos) es `LOCK_EX | LOCK_NB` con reintentos y una
#     espera creciente acotada (5 ms → 50 ms), hasta el plazo. Al vencer, `LockTimeout` dice quién lo tiene
#     (/proc/locks) y en qué estado está.
#
# API (para quien mueva escrituras bajo el cerrojo, p. ej. la pista «estado» con response):
#   with config.locked():                      # «state», el de siempre; espera como mucho LOCK_WAIT_S
#   with config.locked("logchain", timeout=5)  # otro nombre, otro plazo (None = LOCK_WAIT_S)
#   config.holds("state") → bool               # ¿lo tiene ya este hilo? (para afirmar precondiciones)
# Reglas: no lanzar subprocesos lentos con el cerrojo tomado (lo retiene todo el mundo); anidar nombres distintos
# siempre en el mismo orden (state → logchain) para no cruzarse con otro hilo; `LockTimeout` es un OSError
# (TimeoutError): quien ya trata OSError lo trata.
LOCK_WAIT_S = 120.0
_LOCK_POLL_MIN_S = 0.005
_LOCK_POLL_MAX_S = 0.05
_held = threading.local()


class LockTimeout(TimeoutError):
    """No se obtuvo el cerrojo en el plazo."""


WRITE_LOCK_WAIT_S = 10.0


@contextlib.contextmanager
def write_lock_or(name: str, hardens, wait: float | None = None):
    """El cerrojo de un fichero que se escribe y se anuncia al gate (config.json, mode.json), esperado como mucho
    WRITE_LOCK_WAIT_S (Y1). Si otro proceso lo retiene más: lo que solo endurece se escribe igual (no depende del
    orden: el gate lo toma del disco por su cuenta); lo demás, LockTimeout (la orden lo dice; el guardián lo deja para la
    vuelta siguiente). `hardens`: una función que lo decide, llamada solo si hace falta."""
    with contextlib.ExitStack() as stack:
        try:
            stack.enter_context(locked(name, timeout=WRITE_LOCK_WAIT_S if wait is None else wait))
        except LockTimeout:
            if not hardens():
                raise LockTimeout(tr("another Arx process is changing {file} right now: nothing was written. Try "
                                     "again in a moment", file=f"{name}.json")) from None
        yield


def _held_locks() -> dict:
    d = getattr(_held, "locks", None)
    if d is None:
        d = _held.locks = {}
    return d


def holds(name: str = "state") -> bool:
    return (str(state_dir()), name) in _held_locks()


def _holder(fd: int) -> dict | None:
    """Quién tiene el `flock` de este fichero según /proc/locks: {"pid", "comm", "state", "start"}; None si no se sabe."""
    try:
        st = os.fstat(fd)
        want = f"{os.major(st.st_dev):02x}:{os.minor(st.st_dev):02x}:{st.st_ino}"
        with open("/proc/locks", encoding="ascii", errors="replace") as f:
            for line in f:
                parts = line.split()
                if "FLOCK" in parts and want in parts:
                    pid = parts[parts.index(want) - 1]
                    info = _proc_state(pid)
                    return {"pid": pid, **(info or {})}
    except (OSError, ValueError):
        pass
    return None


def _proc_state(pid) -> dict | None:
    try:
        with open(f"/proc/{pid}/stat", encoding="utf-8", errors="replace") as s:
            text = s.read()
        rest = text[text.rindex(")") + 2:].split()
        return {"comm": text[text.index("(") + 1:text.rindex(")")], "state": rest[0], "start": rest[19]}
    except (OSError, ValueError, IndexError):
        return None


def _lock_holder(fd: int) -> str:
    """«pid 123 (arx, parado)»; vacío si no se sabe."""
    h = _holder(fd)
    if not h:
        return ""
    if not h.get("comm"):
        return tr("pid {pid}", pid=h["pid"])
    if h.get("state") in ("T", "t"):
        return tr("pid {pid} ({comm}, stopped)", pid=h["pid"], comm=h["comm"])
    return tr("pid {pid} ({comm})", pid=h["pid"], comm=h["comm"])


# R10 (revisión de la pista): con un `arx` parado (Ctrl+Z) que tiene el cerrojo, cada llamada esperaba sus 120 s; con
# unos cuantos hallazgos por barrido, el watchdog de systemd mataba al guardián y al volver pasaba lo mismo. Vencido el
# plazo por un titular PARADO, se recuerda: mientras siga siendo ese proceso y siga parado, la espera es casi cero.
STOPPED_HOLDER_WAIT_S = 0.2
_stopped_holders: dict[str, dict] = {}


def _still_stopped(name: str) -> bool:
    h = _stopped_holders.get(name)
    if not h:
        return False
    now = _proc_state(h["pid"])
    if now and now.get("state") in ("T", "t") and now.get("start") == h.get("start"):
        return True
    _stopped_holders.pop(name, None)
    return False


def _acquire(fd: int, timeout: float, name: str) -> None:
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        _stopped_holders.pop(name, None)
        return
    except BlockingIOError:
        pass
    if _still_stopped(name):
        timeout = min(timeout, STOPPED_HOLDER_WAIT_S)
    deadline = time.monotonic() + max(0.0, timeout)
    delay = _LOCK_POLL_MIN_S
    while True:
        now = time.monotonic()
        if now >= deadline:
            h = _holder(fd)
            if h and h.get("state") in ("T", "t"):
                _stopped_holders[name] = h
            who = _lock_holder(fd)
            raise LockTimeout(errno.ETIMEDOUT, tr("Arx's {name} lock is still held after {s} s{who}", name=name,
                                                  s=round(timeout, 1), who=f" ({who})" if who else ""))
        time.sleep(min(delay, deadline - now))
        delay = min(delay * 2, _LOCK_POLL_MAX_S)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            _stopped_holders.pop(name, None)
            return
        except BlockingIOError:
            continue


@contextlib.contextmanager
def locked(name: str = "state", timeout: float | None = None):
    """Bloqueo exclusivo entre procesos y entre hilos sobre un fichero de estado (`flock`), reentrante en el mismo hilo
    y con espera máxima (`timeout`, por defecto LOCK_WAIT_S; al vencer, `LockTimeout`). rc12: abierto solo para leer
    (`flock` no necesita más): abierto para escribir, cada cierre era un «cerrado tras escribir» que despertaba al gate,
    que vigila los discos de datos contra ransomware (la mitad de lo que Arx escribía en reposo)."""
    if fcntl is None:
        yield
        return
    held = _held_locks()
    sdir = state_dir()
    key = (str(sdir), name)
    entry = held.get(key)
    if entry is not None:   # ya es de este hilo: solo se anida
        entry[1] += 1
        try:
            yield
        finally:
            entry[1] -= 1
        return
    fd = os.open(sdir / f".{name}.lock", os.O_RDONLY | os.O_CREAT | getattr(os, "O_CLOEXEC", 0), 0o600)
    try:
        _acquire(fd, LOCK_WAIT_S if timeout is None else timeout, name)
    except BaseException:
        os.close(fd)
        raise
    held[key] = [fd, 1]
    try:
        yield
    finally:
        # `released()` pudo cambiar el descriptor (soltar y volver a tomar) o no haber podido retomarlo: se suelta el
        # que haya ahora, nunca uno ya cerrado (su número pudo pasar a otro fichero)
        cur = held.pop(key, None)
        if cur is not None:
            try:
                fcntl.flock(cur[0], fcntl.LOCK_UN)
            finally:
                os.close(cur[0])


@contextlib.contextmanager
def released(name: str = "state"):
    """Revisión 0.1.2, 04-M2 (pista estado): suelta un momento el cerrojo que este hilo tiene UNA vez, para una acción
    lenta (un `nft`, `systemctl daemon-reload`, `usermod`), y lo vuelve a tomar al salir (con el plazo de siempre).
    Antes `handle` retenía el cerrojo durante toda la acción y la CLI, Telegram y la consola esperaban hasta 30 s por
    cada una. Quien lo usa debe releer lo que cambia después (lo que leyó antes puede haber cambiado). Si el hilo no lo
    tiene, o lo tiene anidado (no se sabe qué protege el nivel de fuera), no suelta nada."""
    if fcntl is None:
        yield
        return
    held = _held_locks()
    sdir = state_dir()
    key = (str(sdir), name)
    entry = held.get(key)
    if entry is None or entry[1] != 1:
        yield
        return
    held.pop(key, None)
    try:
        fcntl.flock(entry[0], fcntl.LOCK_UN)
    finally:
        os.close(entry[0])
    try:
        yield
    finally:
        fd = os.open(sdir / f".{name}.lock", os.O_RDONLY | os.O_CREAT | getattr(os, "O_CLOEXEC", 0), 0o600)
        try:
            _acquire(fd, LOCK_WAIT_S, name)
        except BaseException:
            os.close(fd)
            raise
        held[key] = [fd, 1]


def load_config() -> dict:
    return read_json(config_path())


CREDENTIAL_KEYS = ("auth_word", "accounts_since")


def save_config(d: dict) -> None:
    """Tras cambiar algo que da o quita acceso, se escribe dos veces: así el `.bak` ya es la versión nueva, y un
    fichero dañado justo después no devuelve la palabra o el modo de antes (revisión G2)."""
    path = config_path()

    def hardens() -> bool:
        from arx.modules import selfprotect
        return not selfprotect.config_suspicious(read_json(path, {}), d)
    with write_lock_or("config", hardens):   # escribir y anunciarlo al gate (el observador de write_json), en orden
        before = read_json(path, {}) if path.exists() else {}
        write_json(path, d)
        if any((before or {}).get(k) != d.get(k) for k in CREDENTIAL_KEYS):
            _copy_backup(path)


def _copy_backup(path: Path) -> None:
    """El `.bak` como copia aparte (no un enlace al mismo inodo: una edición en el sitio dañaría los dos)."""
    try:
        raw = Path(path).read_bytes()
        bak = Path(path).with_name(Path(path).name + ".bak")
        tmp = bak.with_name(f".{bak.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(raw)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, bak)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
            raise
        _fsync_dir(bak.parent)
    except OSError:
        pass


def load_secrets() -> dict:
    return read_json(secrets_path())


def save_secrets(d: dict) -> None:
    write_json(secrets_path(), d)
    try:   # el redactor relee los secretos ya, no al cabo de un segundo (0.1.2, 02-H8)
        from arx import redact
        redact.invalidate_known()
    except Exception:  # noqa: BLE001
        pass


# ── palabra de autorización (solo hash) ──────────────────────────────────────
def hash_word(word: str) -> dict:
    salt = secrets.token_bytes(16)
    h = hashlib.scrypt(word.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return {"algo": "scrypt", "n": 2**14, "r": 8, "p": 1, "salt": salt.hex(), "hash": h.hex()}


def read_masked(prompt: str) -> str:
    """rc14: un secreto escrito o pegado se ve como «***» (un asterisco por carácter), nunca en claro. Sin terminal,
    la primera línea de la entrada estándar (scripts). Borrar con la tecla de retroceso funciona; Ctrl+C cancela."""
    import sys
    stdin = sys.stdin
    if stdin is None or not stdin.isatty():
        try:
            print(prompt, end="", flush=True)
            line = stdin.readline() if stdin is not None else ""
            print()
            return line.strip()
        except (EOFError, OSError):
            return ""
    try:
        import termios
        import tty
    except ImportError:   # sin termios: sin eco, como siempre
        import getpass
        return getpass.getpass(prompt).strip()
    fd = stdin.fileno()
    old = termios.tcgetattr(fd)
    out, chars = sys.stdout, []
    out.write(prompt)
    out.flush()
    try:
        tty.setraw(fd)
        while True:
            ch = os.read(fd, 1).decode("utf-8", "ignore")
            if ch in ("\r", "\n"):
                break
            if ch == "\x03":
                raise KeyboardInterrupt
            if ch == "\x04" and not chars:
                break
            if ch in ("\x7f", "\x08"):
                if chars:
                    chars.pop()
                    out.write("\b \b")
            elif ch and ch.isprintable():
                chars.append(ch)
                out.write("*")
            out.flush()
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old)
        out.write("\r\n")
        out.flush()
    return "".join(chars).strip()


def read_word(prompt: str) -> str:
    """La palabra de autorización: sin eco en una terminal; sin terminal (un script, `ssh host arx …`), la primera línea
    de la entrada estándar, sin el aviso de getpass ni una traza si no llega nada (antes: EOFError a la cara)."""
    import getpass
    import sys
    try:
        if sys.stdin is not None and sys.stdin.isatty():
            return getpass.getpass(prompt).strip()
        print(prompt, end="", flush=True)
        line = sys.stdin.readline() if sys.stdin is not None else ""
        print()
        return line.strip()
    except (EOFError, KeyboardInterrupt, OSError):
        print()
        return ""


def verify_word(word: str, stored: dict) -> bool:
    if not stored or stored.get("algo") != "scrypt":
        return False
    h = hashlib.scrypt(
        word.encode(), salt=bytes.fromhex(stored["salt"]),
        n=stored["n"], r=stored["r"], p=stored["p"], dklen=32,
    )
    return secrets.compare_digest(h.hex(), stored["hash"])


# ── claves de API ─────────────────────────────────────────────────────────────
def get_api_key(provider: str) -> str | None:
    env = os.environ.get(f"ARX_{provider.upper()}_API_KEY")
    return env if env else load_secrets().get(provider)


def redact(key: str | None) -> str:
    if not key:
        return "—"
    return f"{'•' * 8}{key[-4:]}" if len(key) > 4 else "•" * len(key)

