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
import marshal
import os
import re
import secrets
import stat
import threading
import time
from pathlib import Path

from arx.i18n import tr
from arx import textio
from arx.textio import textlines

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
    if hit is not None and os.path.isdir(hit):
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


def _standing(kind: str, env_name: str, system: str, existing) -> Path:
    """El directorio en uso, sin crearlo y sin lanzar: el ya resuelto si sigue ahí, el que exista o, si falta, dónde
    estaría (como root, siempre el del sistema). Para quien solo compara rutas (treeops): escribir en otro sitio no
    depende de que ese directorio esté."""
    env = os.environ.get(env_name)
    euid = os.geteuid() if hasattr(os, "geteuid") else None
    hit = _dirs.get((kind, env, euid))
    if hit is not None and hit.is_dir():
        return hit
    if env or euid == 0:
        return Path(env or system)
    return existing() or Path(system)


def standing_config_dir() -> Path:
    return _standing("config", "ARX_CONFIG_DIR", "/etc/arx", existing_config_dir)


def standing_state_dir() -> Path:
    return _standing("state", "ARX_STATE_DIR", "/var/lib/arx", existing_state_dir)


def config_dir() -> Path:
    """Preferencia: $ARX_CONFIG_DIR → /etc/arx (root) → ~/.arx (dev/sin permiso)."""
    return _resolved("config", "ARX_CONFIG_DIR", "/etc/arx", (".arx",))


def closed_to_us() -> str | None:
    """La carpeta del Arx de este servidor (/etc/arx, /var/lib/arx) que esta cuenta no puede leer, o None. Con las
    variables de entorno, la de Arx es otra y no se mira."""
    if not hasattr(os, "geteuid") or os.geteuid() == 0:
        return None
    for env, system in (("ARX_CONFIG_DIR", "/etc/arx"), ("ARX_STATE_DIR", "/var/lib/arx")):
        if not os.environ.get(env) and os.path.isdir(system) and not os.access(system, os.R_OK | os.X_OK):
            return system
    return None


def config_path() -> Path:
    return config_dir() / "config.json"


def secrets_path() -> Path:
    return config_dir() / "secrets.json"


def existing_config_dir() -> Path | None:
    """El directorio de configuración si ya existe, sin crearlo."""
    env = os.environ.get("ARX_CONFIG_DIR")
    for p in ([Path(env)] if env else [Path("/etc/arx"), Path.home() / ".arx"]):
        if p.is_dir():
            return p
    return None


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


# El guardián relee en cada barrido ficheros que casi nunca cambian: los mismos bytes dan siempre los mismos valores, así
# que se analizan una vez. Se compara el contenido entero, no su fecha, y cada lectura recibe su propia copia. Solo entra lo
# que se lee dos veces igual, y nunca un fichero de STRICT_CAPS (entre ellos, los que llevan secretos).
PARSED_MIN, PARSED_MAX, PARSED_TOTAL = 4 << 10, 2 << 20, 6 << 20
_parsed: dict[tuple[str, bytes], bytes] = {}
_parsed_once: dict[tuple[str, int, int], None] = {}
_parsed_lock = threading.Lock()


def _parsed_as(kind: str, raw: bytes, parse):
    """`parse()`, recordado por el contenido de `raw`. Lo que `parse` lanza no se recuerda."""
    if not PARSED_MIN <= len(raw) <= PARSED_MAX:
        return parse()
    key = (kind, raw)
    kept = _parsed.get(key)
    if kept is not None:
        return marshal.loads(kept)
    value = parse()
    once = (kind, len(raw), hash(raw))
    with _parsed_lock:
        if once not in _parsed_once:
            _parsed_once[once] = None
            while len(_parsed_once) > 64:
                del _parsed_once[next(iter(_parsed_once))]
            return value
        del _parsed_once[once]
        try:
            _parsed[key] = marshal.dumps(value)
        except ValueError:      # demasiado anidado para guardarlo: se analiza cada vez
            return value
        while sum(len(k[1]) + len(v) for k, v in _parsed.items()) > PARSED_TOTAL:
            del _parsed[next(iter(_parsed))]
    return value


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
    return parse_strict(path, raw, size) if strict_cap(path) is not None else \
        _parsed_as("json", raw, lambda: _parse(raw))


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
    if path.name in SEALED_NAMES:
        from arx import stateseal   # base-firmada: en el guardián, lo que casa con el manifiesto (o la última buena)
        got = stateseal.read(path)
        if got is stateseal.DEFAULT:
            return {} if default is None else default
        if got is not None:
            try:
                return _parse_for(path, got)
            except (ValueError, RecursionError):
                return {} if default is None else default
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
        if path.name in SEALED_NAMES:
            from arx import stateseal
            stateseal.seen(path, None)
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
    if path.name in SEALED_NAMES:
        from arx import stateseal   # una orden: de esta huella parte lo que escriba (el gate la comprueba)
        stateseal.seen(path, raw)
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
        if not create_once(aside, path.read_bytes()):
            return None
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
            try:
                os.replace(path, aside)
            except PermissionError as e:
                # en un árbol de Arx, a una orden el núcleo no le deja mover lo que está (sería quitarlo de su
                # sitio): la copia apartada se escribe aparte, y lo bueno de su .bak lo sustituye abajo
                if e.errno != errno.EPERM:
                    raise
                write_file(aside, raw)
            moved = True
            _fsync_dir(path.parent)
    except OSError as err:
        if moved:   # apartado está; tras un corte puede volver a su sitio, y se aparta otra vez
            from arx.modules import vitals
            vitals.swallowed("config._recover_corrupt", err)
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
        write_file(sdir / f"{CORRUPT_MARKER_PREFIX}{int(ev['at'] * 1000)}-{secrets.token_hex(3)}.json", json.dumps(ev))
    except (OSError, SystemExit):
        pass


def take_corrupt_markers() -> list[dict]:
    """Los eventos que dejaron otros procesos (la CLI); se borran al recogerlos."""
    from arx.modules import treeops
    out = []
    if not treeops.may_tidy():   # los recoge el guardián; una orden que los leyera los contaría sin poder quitarlos
        return out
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
            treeops.remove(p, missing_ok=False)
    return out


def _trim_corrupt(path: Path) -> None:
    """Las copias corruptas de un fichero, acotadas: un fallo que se repite no llena el disco."""
    from arx.modules import treeops
    if not treeops.may_tidy():   # las recorta el guardián
        return
    try:
        olds = sorted(p for p in path.parent.iterdir() if p.name.startswith(path.name + ".corrupt-"))
    except OSError:
        return
    for p in olds[:-CORRUPT_KEEP]:
        with contextlib.suppress(OSError):
            treeops.remove(p, missing_ok=False)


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


# Un latido («sigo aquí, y lo último que guardé sigue valiendo») no necesita escribir otra vez el fichero entero y llevarlo
# al disco: basta con su fecha. Va en milisegundos enteros, que es lo que la distingue de la que deja una escritura, una
# copia o una restauración (los relojes del núcleo dan nanosegundos).
_BEAT_NS = 1_000_000


def beat(path, at: float) -> bool:
    """La fecha de `path` pasa a ser `at`, si sigue siendo lo último que este proceso escribió ahí. False: hay que
    escribirlo entero."""
    path = Path(path)
    prev = _last_written.get(str(path))
    if prev is None or prev[1] is None or prev[1] != _file_sig(path) or _rests(path):
        return False
    ms = int(at * 1000)
    ns = (ms if ms % 1000 else ms - 1) * _BEAT_NS   # nunca un segundo justo: es lo que da un disco que no guarda más
    try:
        os.utime(path, ns=(ns, ns), follow_symlinks=False)
    except OSError:
        return False
    sig = _file_sig(path)
    if sig is None or sig[:2] != prev[1][:2] or sig[3] != ns:
        return False   # otro lo cambió por medio, o este disco no guarda la fecha tan fina
    _last_written[str(path)] = (prev[0], sig)
    return True


def beaten(path) -> float | None:
    """Cuándo fue el último latido de `path` (beat), o None si lo último fue una escritura."""
    try:
        ns = os.lstat(path).st_mtime_ns
    except OSError:
        return None
    return ns / 1e9 if ns % _BEAT_NS == 0 and ns % 1_000_000_000 else None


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
# EROFS; lo que no cabe en memoria, en RestSpool) y se escribe cuando el apagado se cancela, también después de
# alcanzar shutdown.target. /run no cuenta: se desmonta lo último. El disco vuelve solo con los directorios donde escribe
# Arx tal como estaban en este arranque (places_away): tras desmontarlos, en su sitio queda el directorio del disco raíz,
# y ahí no se escribe nada; el reposo sigue hasta que vuelven a estar montados.
_rest = {"on": False, "held": None}


def disk_rest(on: bool) -> int:
    """Pone o quita el reposo del disco de este proceso. Al quitarlo, si sus directorios siguen siendo los de este
    arranque, escribe lo que esperaba y devuelve cuántos; si no, el reposo sigue (rest_held dice desde cuándo) y quien lo
    quería quitar lo vuelve a pedir más tarde."""
    if on:
        _rest.update(on=True, held=None)
        return 0
    if _rest["on"] and places_away():
        if _rest["held"] is None:
            _rest["held"] = time.monotonic()
        return 0
    _rest.update(on=False, held=None)
    return flush_overlays()


def disk_resting() -> bool:
    return _rest["on"]


# Con el disco en reposo, en los procesos de servicio (el guardián y el vigía), nada escribe en los directorios de Arx
# por ningún camino: un gancho de auditoría (sys.addaudithook) niega con EROFS crear, abrir para escribir, renombrar,
# enlazar, borrar o cambiar ficheros bajo ellos, como un sistema de ficheros de solo lectura. Así ninguna parte que
# escriba por su cuenta (la reserva de disco, las copias para recuperar lo cifrado, un cerrojo) lo hace en el directorio
# del disco raíz que queda en su sitio tras desmontarlo. El directorio de ejecución (/run) no cuenta, y lo que debe
# escribirse aunque el disco repose lo pide así (write_json con despite_rest).
_REST_EVENTS = frozenset({"open", "os.mkdir", "os.rename", "os.link", "os.symlink", "os.remove", "os.rmdir",
                          "os.truncate", "os.chmod", "os.chown", "os.utime", "shutil.copyfile", "shutil.copymode",
                          "shutil.copystat", "shutil.copytree", "shutil.rmtree", "shutil.move", "sqlite3.connect"})
_WRITE_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND
_READ_MODES = frozenset({"r", "rb", "rt"})
_rest_guard = {"on": False, "roots": ()}
_despite = threading.local()


_DIR_FD_AT = {"os.mkdir": ((0, 2),), "os.remove": ((0, 1),), "os.rmdir": ((0, 1),), "os.chmod": ((0, 2),),
              "os.chown": ((0, 3),), "os.utime": ((0, 3),), "os.symlink": ((1, 2),),
              "os.rename": ((0, 2), (1, 3)), "os.link": ((0, 2), (1, 3))}


def _rest_paths(event: str, args: tuple) -> list:
    """Las rutas que ese evento escribiría, con el descriptor de directorio al que son relativas si lo hay: [(ruta,
    dir_fd)] (vacío si no escribe)."""
    args = tuple(args)
    if event == "open":
        path, mode, flags = (args + (None, None, None))[:3]
        writes = (isinstance(flags, int) and flags & _WRITE_FLAGS) or \
            (isinstance(mode, str) and any(c in mode for c in "wax+"))
        return [(path, None)] if writes else []
    if event in _DIR_FD_AT:
        out = []
        for i, j in _DIR_FD_AT[event]:
            if i < len(args):
                fd = args[j] if j < len(args) else None
                out.append((args[i], fd if isinstance(fd, int) and fd >= 0 else None))
        return out
    if event == "sqlite3.connect":
        return [(args[0], None)] if args else []
    if event in ("shutil.copyfile", "shutil.copytree", "shutil.move"):
        return [(a, None) for a in args[:2]]
    return [(args[0], None)] if args else []


def _absolute(path, dir_fd: int | None) -> str | None:
    """La ruta entera: relativa a un descriptor de directorio, lo que dice /proc/self/fd de él."""
    if isinstance(path, int) or path is None:
        return None
    try:
        p = os.fsdecode(path)
    except (TypeError, ValueError):
        return None
    if dir_fd is not None and not os.path.isabs(p):
        try:
            base = os.readlink(f"/proc/self/fd/{dir_fd}")
        except OSError:
            return None
        return os.path.normpath(os.path.join(base, p))
    return os.path.abspath(p)


def _under_rest(p: str) -> bool:
    roots = _rest_guard["roots"]
    if not any(p == r or p.startswith(r + os.sep) for r in roots):
        return False
    run = run_dir()
    return not (run is not None and (p == str(run) or p.startswith(str(run) + os.sep)))


_judging = threading.local()
_cover_judged: dict = {"at": float("-inf"), "away": []}


def _cover_check(event: str, args: tuple) -> None:
    """Con el disco en marcha, antes de escribir en un directorio de Arx: si ya no está como era (otro sistema de
    ficheros encima, otro directorio del mismo montado encima, o desmontado), se juzga en el momento (places_away: lo
    de encima, quitado de delante en el espacio de montajes del proceso). Si sigue fuera, no se escribe: lo que se
    escribiría en su lugar no llega ahí ni en el rato hasta la vuelta siguiente del proceso. Un juicio de hace menos de
    un segundo solo sirve para negar otra vez sin preguntar a systemd: un «fuera» nuevo se juzga siempre. Lo que se
    escribe relativo a un descriptor de directorio, además, tiene que ir a su directorio de este arranque: se mira
    después del juicio (_fd_in_place)."""
    if getattr(_judging, "on", False):
        return
    _cover_targets([(p, fd) for p, fd in ((_absolute(x, fd), fd) for x, fd in _rest_paths(event, args))
                    if p is not None and _under_rest(p)])


def _cover_targets(targets: list) -> None:
    """[(ruta, descriptor o None)] en los directorios de Arx: primero el juicio de los directorios (lo de encima,
    quitado de delante, o negado si no se puede) y, con ellos ya como en este arranque, cada descriptor."""
    if not targets:
        return
    raw = _raw_away()
    hit = [p for p, _fd in targets if _within(p, raw)]
    if hit:
        now = time.monotonic()
        if now - _cover_judged["at"] < 1.0 and all(_within(p, _cover_judged["away"]) for p in hit):
            raise OSError(errno.EROFS, "Arx's directory is not the one of this boot", hit[0])
        _judging.on = True
        try:
            away = places_away()
        finally:
            _judging.on = False
        _cover_judged.update(at=time.monotonic(), away=list(away))
        for p in hit:
            if _within(p, away):
                raise OSError(errno.EROFS, "Arx's directory is not the one of this boot", p)
    for p, fd in targets:
        if fd is not None and not _fd_in_place(fd, p):
            raise OSError(errno.EROFS, "the directory descriptor is not Arx's directory of this boot", p)


def _within(p: str, roots) -> bool:
    return any(p == r or p.startswith(r.rstrip(os.sep) + os.sep) for r in roots or ())


def mnt_id(fd: int) -> int | None:
    """El identificador del montaje de un descriptor (textio.fd_mnt_id). None si no se puede saber."""
    return textio.fd_mnt_id(fd)


def _fd_in_place(fd: int, path: str) -> bool:
    """¿El descriptor `fd` (el directorio donde se escribe `path`, o el fichero ya abierto) está en el directorio de
    este arranque? En el montaje que tiene ahora el directorio de `path` (ya juzgado: lo de encima, quitado de delante)
    y en su sistema de ficheros; y, si ese directorio está en el montaje de su directorio de Arx, en lo recordado de
    él: el mismo dispositivo y, de su sistema de ficheros, el mismo directorio (place_src). Uno abierto antes sobre lo
    que se quitó de delante, no. Sin poder saber el montaje (sin /proc), por el dispositivo."""
    try:
        st = os.fstat(fd)
        here = os.open(os.path.dirname(path) or os.sep, getattr(os, "O_PATH", os.O_RDONLY)
                       | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0))
    except OSError:
        return False
    try:
        if os.fstat(here).st_dev != st.st_dev:
            return False
        a, b = mnt_id(fd), mnt_id(here)
        if a is not None and b is not None and a != b:
            return False
    finally:
        os.close(here)
    place = next((r for r in _rest_guard["roots"] if _within(path, [r])), None)
    want = (_places["ref"] or {}).get(place) if place is not None else None
    if not isinstance(want, dict) or want.get("dev") is None:
        return True
    pm, _real = mount_at(place)
    if pm is not None and b is not None and pm["id"] != b:
        # dentro del directorio de Arx, solo lo que /etc/fstab declara ahí (y ya se aceptó)
        return inner_accepted(next((m for m in (mount_table() or []) if m["id"] == b), None))
    if st.st_dev != want["dev"]:
        try:
            fsid = int(os.fstatvfs(fd).f_fsid)
        except (OSError, AttributeError, ValueError):
            fsid = 0
        if not (want.get("fsid") and fsid == want["fsid"]):
            return False
    if not want.get("src"):
        return True
    got = _fd_src(fd)
    if got is None:
        return True
    rel = os.path.relpath(os.path.dirname(path), place)
    expect = os.path.normpath(want["src"] if rel == "." else os.path.join(want["src"], rel))
    return (got if stat.S_ISDIR(st.st_mode) else os.path.dirname(got)) == expect


def _fd_src(fd: int) -> str | None:
    """place_src de un descriptor: la raíz de su montaje (por su mnt_id) más su ruta (/proc/self/fd)."""
    mid = mnt_id(fd)
    table = mount_table()
    if mid is None or not table:
        return None
    try:
        real = os.readlink(f"/proc/self/fd/{fd}")
    except OSError:
        return None
    if real.endswith(" (deleted)"):
        real = real[:-len(" (deleted)")]
    return _src_of(next((m for m in table if m["id"] == mid), None), real)


def _rest_audit(event: str, args: tuple) -> None:
    if event not in _REST_EVENTS:
        return
    if event == "open" and not _rest["on"] and len(args) == 3 and type(args[2]) is int \
            and not args[2] & _WRITE_FLAGS and (args[1] is None or args[1] in _READ_MODES):
        return                    # abrir para leer, casi todo lo que se abre: con el disco en marcha no hay nada que mirar
    if getattr(_despite, "on", False) or not _rest_guard["roots"]:
        return
    if not _rest["on"]:
        _cover_check(event, args)
        return
    for path, dir_fd in _rest_paths(event, args):
        p = _absolute(path, dir_fd)
        if p is not None and _under_rest(p):
            raise OSError(errno.EROFS, "the disk is at rest", p)
    held = _places.get("held") or []
    flags = args[2] if event == "open" and len(args) > 2 else None
    if isinstance(flags, int) and flags & getattr(os, "O_PATH", 0):
        return   # un O_PATH no lee nada (place_src)
    if event == "open" and held and not _rest_paths(event, args):
        p = _absolute(args[0] if args else None, None)
        if p is not None and any(p == h or p.startswith(h + os.sep) for h in held):
            raise OSError(errno.EACCES, "something is mounted over Arx's directory", p)


def write_check(path, dir_fd: int | None = None) -> None:
    """Para quien escribe por descriptores (safepath, la cuarentena, las copias de recuperación, la exportación): la
    barrera, aquí (el evento «open» de Python no lleva el descriptor). Con el disco en reposo, nada en los directorios
    de Arx; si no, lo mismo que antes de cada escritura (_cover_check), también con el descriptor del directorio donde
    va. Lanza OSError (EROFS)."""
    if not _rest_guard["on"] or getattr(_despite, "on", False):
        return
    p = _absolute(path, None)
    if p is None or not _under_rest(p):
        return
    if _rest["on"]:
        raise OSError(errno.EROFS, "the disk is at rest", p)
    if getattr(_judging, "on", False):
        return
    _cover_targets([(p, dir_fd)])


def rest_check(path) -> None:
    """Como write_check, sin descriptor."""
    write_check(path)


def enforce_rest(roots: list[str] | None = None) -> None:
    """En un proceso de servicio: con el disco en reposo, nada escribe en los directorios de Arx (ver arriba). Una vez
    por proceso; `roots`, los directorios (por defecto, los recordados con remember_places)."""
    _rest_guard["roots"] = tuple(os.path.abspath(r) for r in (roots if roots is not None else
                                                              (_places["ref"] or {}).keys()))
    if not _rest_guard["on"]:
        _rest_guard["on"] = True
        import sys
        sys.addaudithook(_rest_audit)


@contextlib.contextmanager
def rest_exempt():
    """Lo que debe escribirse aunque el disco repose (el contador de un código, con el directorio de estado montado)."""
    prev = getattr(_despite, "on", False)
    _despite.on = True
    try:
        yield
    finally:
        _despite.on = prev


def rest_held() -> float | None:
    """Cuántos segundos lleva el disco sin poder volver porque sus directorios no son los de este arranque; None si no."""
    held = _rest.get("held")
    return None if not _rest["on"] or held is None else max(0.0, time.monotonic() - held)


# Los directorios donde escribe Arx (el de estado y el de registro) y el sistema de ficheros donde estaban en este
# arranque: su dispositivo y su f_fsid (en ext4 y btrfs sale de su UUID: el mismo aunque al volver a montarlo cambie el
# dispositivo, como un loop). De un directorio que no existe, el de su antecesor más cercano. «Fuera» es que ya no
# está en ese sistema de ficheros (se desmontó y en su sitio queda el directorio del disco raíz); un directorio borrado
# o sustituido en el mismo sistema de ficheros no está fuera: es otra cosa (places_check), y Arx sigue escribiendo. El
# gate la toma al arrancar y la deja en /run (PLACES_FILE), con el sistema de ficheros de / y la cuenta de soft-reboots
# del gestor: el guardián y el vigía usan esa, y un gate que vuelve a arrancar mientras el disco no ha vuelto, también
# (si / o esa cuenta cambiaron, ya no vale: es otro arranque).
PLACES_FILE = "disk-places.json"
# el documento lleva su esquema; con el de ahora, sus líneas de /etc/fstab (inner) siempre van, y
# el gate ancla en el núcleo la huella de lo que escribió (selfprotect.places_verdict)
PLACES_SCHEMA = 2
_places: dict = {"ref": None, "mounts": [], "judge": None, "covered": [], "stale": [], "expected": [], "inner": [],
                 "written": None, "inherited": set()}
# mounts: las unidades de montaje que los cubrían, en marcha en ese arranque; judge: quien decide, de los que ya no están
# en su sistema de ficheros, cuáles se desmontaron de verdad (una de esas unidades ya no está en marcha) y cuáles tienen
# otro sistema de ficheros montado encima (las unidades siguen en marcha); covered: estos últimos, para avisar


def log_dir() -> Path:
    return Path(os.environ.get("ARX_LOG_DIR") or "/var/log/arx")


def _fs_id(path) -> dict | None:
    """{dev, fsid, ino, src}: el sistema de ficheros donde está `path` (o su antecesor más cercano que exista), el inodo
    del propio directorio (None si no existe) y qué directorio de ese sistema de ficheros es (place_src: el mismo en
    cualquier espacio de montajes; None si no se puede saber)."""
    p = os.path.abspath(str(path))
    own = True
    while True:
        try:
            st = os.stat(p)
            try:
                fsid = int(os.statvfs(p).f_fsid)
            except (OSError, AttributeError, ValueError):
                fsid = 0
            src = place_src(p)
            if src is not None and not own:
                src = os.path.normpath(os.path.join(src, os.path.relpath(os.path.abspath(str(path)), p)))
            return {"dev": st.st_dev, "fsid": fsid, "ino": st.st_ino if own else None, "src": src}
        except OSError:
            parent = os.path.dirname(p)
            if parent == p:
                return None
            p, own = parent, False


def _same_fs(now: dict | None, want: dict | None) -> bool:
    if not isinstance(now, dict) or not isinstance(want, dict):
        return False
    return now.get("dev") == want.get("dev") or (bool(want.get("fsid")) and now.get("fsid") == want.get("fsid"))


def _same_place(now: dict | None, want: dict | None) -> bool:
    """¿El mismo sistema de ficheros y, de él, el mismo directorio (place_src)? Lo segundo, si se sabe de los dos."""
    if not _same_fs(now, want):
        return False
    a, b = now.get("src"), want.get("src")
    return a is None or b is None or a == b


def place_paths() -> list[str]:
    """El directorio de estado, el de registro (este, también si aún no existe: se mira dónde estaría) y el de
    configuración (las cuentas y lo que decide)."""
    out = []
    d = existing_state_dir()
    if d is not None:
        out.append(str(d))
    out.append(str(log_dir()))
    c = existing_config_dir()
    if c is not None and str(c) not in out:
        out.append(str(c))
    return out


def remember_places(ref: dict | None = None, mounts: list | None = None, expected: list | None = None,
                    inner: list | None = None) -> dict:
    """Los directorios donde escribe este proceso, tal como están ahora, o `ref` (los que dejó el gate); `mounts`, las
    unidades de montaje que los cubrían y estaban en marcha (las que el gate vuelve a pedir si se desmontan);
    `expected`, los montajes que /etc/fstab declaraba para ellos y aún no estaban (uno de red, uno con nofail): los
    únicos que, si llegan, se siguen; `inner`, las líneas de /etc/fstab con su punto dentro de ellos al arrancar
    (lo de dentro que se acepta: una línea añadida después no cuenta)."""
    _places["inner"] = [x for x in (fstab_line(m) for m in (inner or [])) if x is not None]
    _places["ref"] = {k: dict(v) if isinstance(v, dict) else v for k, v in ref.items()} if ref else \
        {p: _fs_id(p) for p in place_paths()}
    _places["inherited"] = set(ref or ())      # los que apuntó otro proceso, sin comparar aún con lo de ahora
    _places["mounts"] = [str(u) for u in (mounts or [])]
    _places["expected"] = [(fstab_line(m) or {"point": str(m.get("point"))}) if isinstance(m, dict)
                           else {"point": str(m)} for m in (expected or []) if _point_of(m)]
    _places["stale"] = []
    return dict(_places["ref"])


FSTAB_LINE_KEYS = ("point", "spec", "type", "opts")


def fstab_line(m, depth: int = 0) -> dict | None:
    """Una línea de /etc/fstab tal como se recuerda: {point, spec, type, opts} en texto y, la de un bind, `cover`: la
    línea (o {"point": "/"}, la raíz) del sistema de ficheros donde está su origen, igual. None si no lo es."""
    if not isinstance(m, dict) or not str(m.get("point") or "").startswith("/"):
        return None
    out = {k: str(m.get(k) or "") for k in FSTAB_LINE_KEYS if k != "opts" or m.get("opts")}
    cover = m.get("cover")
    if depth < 4 and isinstance(cover, dict):
        got = fstab_line(cover, depth + 1)
        if got is not None:
            out["cover"] = got
    return out


MOUNTINFO = "/proc/self/mountinfo"
HOST_MOUNTINFO = "/proc/1/mountinfo"
_ESC = re.compile(r"\\([0-7]{3})")


def _unescape(x: str) -> str:
    return _ESC.sub(lambda m: chr(int(m.group(1), 8)), x)


def parse_mountinfo(text: str) -> list[dict]:
    """Las líneas de un mountinfo: {id, parent, dev, root, point, opts, fstype, source, super} (super: las opciones del
    sistema de ficheros, en texto)."""
    out = []
    for line in textlines(text):
        parts = line.split()
        if len(parts) < 7 or "-" not in parts[6:]:
            continue
        sep = parts.index("-", 6)
        major, _, minor = parts[2].partition(":")
        try:
            dev = os.makedev(int(major), int(minor))
            mid, parent = int(parts[0]), int(parts[1])
        except (ValueError, OverflowError):
            continue
        rest = parts[sep + 1:]
        out.append({"id": mid, "parent": parent, "dev": dev, "root": _unescape(parts[3]), "point": _unescape(parts[4]),
                    "opts": parts[5], "fstype": rest[0] if rest else "", "source": _unescape(rest[1]) if len(rest) > 1 else "",
                    "super": rest[2] if len(rest) > 2 else ""})
    return out


class _MountWatch:
    """La tabla de montajes de este proceso, leída otra vez solo cuando cambia (el núcleo lo dice con POLLPRI en su
    mountinfo): mirarla antes de cada escritura no cuesta leerla cada vez."""

    def __init__(self, path: str) -> None:
        self.path, self.fd, self.table, self.lock = path, None, None, threading.Lock()

    def get(self) -> list[dict] | None:
        import select
        with self.lock:
            try:
                if self.fd is None:
                    self.fd = os.open(self.path, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
                    self.table = None
                changed = self.table is None
                if not changed:
                    p = select.poll()
                    p.register(self.fd, select.POLLPRI | select.POLLERR)
                    changed = bool(p.poll(0))
                if changed:
                    os.lseek(self.fd, 0, os.SEEK_SET)
                    chunks = []
                    while True:
                        got = os.read(self.fd, 1 << 16)
                        if not got:
                            break
                        chunks.append(got)
                    self.table = parse_mountinfo(b"".join(chunks).decode("utf-8", "replace"))
                return self.table
            except (OSError, AttributeError, ValueError):
                if self.fd is not None:
                    with contextlib.suppress(OSError):
                        os.close(self.fd)
                self.fd, self.table = None, None
                return None


_own_mounts = _MountWatch(MOUNTINFO)
_host_mounts = _MountWatch(HOST_MOUNTINFO)


def mount_table(info: str | None = None) -> list[dict] | None:
    """Los montajes que ve este proceso (o los de `info`, p. ej. /proc/1/mountinfo). None si no se puede leer."""
    if info is None or info == MOUNTINFO:
        return _own_mounts.get()
    if info == _host_mounts.path:
        return _host_mounts.get()
    try:
        with open(info, encoding="utf-8", errors="replace", newline="\n") as f:
            return parse_mountinfo(f.read())
    except OSError:
        return None


def mount_at(path, host: bool = False, info: str | None = None) -> tuple[dict | None, str | None]:
    """El montaje por el que se llega ahora a `path` (de mountinfo, por el mnt_id de un descriptor O_PATH: el de
    arriba de verdad, también si lo de encima está montado en un antecesor) y la ruta resuelta. Con `host`, en el
    espacio de montajes de PID 1 (su mountinfo, o `info`). (None, None) si no se puede saber."""
    flags = getattr(os, "O_PATH", 0) | getattr(os, "O_CLOEXEC", 0)
    if not getattr(os, "O_PATH", 0):
        return None, None
    where = os.path.normpath("/" + str(path).lstrip("/"))
    try:
        fd = os.open(("/proc/1/root" + where) if host else where, flags)
    except OSError:
        return None, None
    try:
        mid = mnt_id(fd)
        real = os.readlink(f"/proc/self/fd/{fd}")
    except OSError:
        return None, None
    finally:
        os.close(fd)
    table = mount_table((info or HOST_MOUNTINFO) if host else None)
    if mid is None or not table:
        return None, None
    if real.endswith(" (deleted)"):
        real = real[:-len(" (deleted)")]
    return next((m for m in table if m["id"] == mid), None), real


def lock_devs(st_dev: int, where) -> set[int]:
    """Los dispositivos con los que /proc/locks puede nombrar un fichero: el que da stat y el de su sistema de ficheros
    (el que escribe el núcleo). En btrfs son distintos, porque cada subvolumen da el suyo en stat. `where`: la ruta o un
    descriptor. Un dispositivo de bloques (mayor distinto de 0) es siempre el mismo en los dos y no se pregunta más."""
    devs = {st_dev}
    if os.major(st_dev) == 0:
        if isinstance(where, int):
            mid = mnt_id(where)
            m = next((t for t in mount_table() or () if t["id"] == mid), None) if mid is not None else None
        else:
            m = mount_at(where)[0]
        if m is not None:
            devs.add(m["dev"])
    return devs


def place_src(path, host: bool = False, info: str | None = None) -> str | None:
    """Qué directorio de su sistema de ficheros se ve en `path`: la raíz del montaje por el que se llega (su «root» en
    mountinfo) más lo que queda de la ruta. Es el mismo en cualquier espacio de montajes (el del gate, el del guardián
    y el de PID 1) y cambia si encima se monta otro directorio, también del mismo sistema de ficheros (un bind). None
    si no se puede saber."""
    m, real = mount_at(path, host, info)
    return _src_of(m, real)


def _src_of(m: dict | None, real: str | None) -> str | None:
    if m is None or real is None:
        return None
    root, point = m["root"], m["point"]
    if root.endswith("//deleted"):
        root = root[:-len("//deleted")]
    if real != point and not real.startswith(point.rstrip("/") + "/"):
        return None
    rel = os.path.relpath(real, point)
    return os.path.normpath(root if rel == "." else os.path.join(root, rel))


def top_mount(path, table: list[dict] | None = None, host: bool = False) -> dict | None:
    """El montaje donde está `path`: el de mount_at si se sabe; si no, en `table`, el de punto más largo que lo cubre
    y, de los apilados en ese punto, el de arriba (el que no tiene otro encima)."""
    got, _real = mount_at(path, host)
    if got is not None:
        return got
    if not table:
        return None
    p = os.path.normpath("/" + str(path).lstrip("/"))
    best = [m for m in table if p == m["point"] or m["point"] == "/" or p.startswith(m["point"].rstrip("/") + "/")]
    if not best:
        return None
    longest = max(len(m["point"]) for m in best)
    stack = [m for m in best if len(m["point"]) == longest]
    under = {m["parent"] for m in stack}
    tops = [m for m in stack if m["id"] not in under]
    return (tops or stack)[-1]


def places_expected() -> list[dict]:
    """Los montajes esperados: [{point, spec, type}] (de /etc/fstab: ver selfprotect.fstab_to_come)."""
    return [dict(m) if isinstance(m, dict) else {"point": m} for m in (_places.get("expected") or [])
            if _point_of(m)]


def places_inner() -> list[dict]:
    """Las líneas de /etc/fstab con su punto dentro de los directorios de Arx, como estaban al arrancar."""
    return [dict(m) for m in (_places.get("inner") or [])]


def arrived(point: str) -> None:
    """Un montaje esperado que ya llegó: desde ahora, lo que se monte ahí es como cualquier otro."""
    _places["expected"] = [m for m in (_places.get("expected") or []) if _point_of(m) != point]


def _point_of(m) -> str | None:
    return m.get("point") if isinstance(m, dict) else (m if isinstance(m, str) else None)


def mount_point(path, info: str = "/proc/self/mountinfo") -> str | None:
    """El punto de montaje del sistema de ficheros donde está `path` (o su antecesor más cercano que exista), visto
    por este proceso: el más largo de los que lo cubren con su mismo dispositivo. None si no se puede saber."""
    p = os.path.abspath(str(path))
    while True:
        try:
            dev = os.stat(p).st_dev
            break
        except OSError:
            parent = os.path.dirname(p)
            if parent == p:
                return None
            p = parent
    try:
        with open(info, encoding="utf-8", errors="replace", newline="\n") as f:
            lines = textlines(f.read())
    except OSError:
        return None
    best = None
    for line in lines:
        parts = line.split()
        if len(parts) < 5:
            continue
        major, _, minor = parts[2].partition(":")
        try:
            if os.makedev(int(major), int(minor)) != dev:
                continue
        except (ValueError, OverflowError):
            continue
        mp = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), parts[4])
        if (p == mp or mp == "/" or p.startswith(mp.rstrip("/") + "/")) and (best is None or len(mp) >= len(best)):
            best = mp
    return best


def places_ref() -> dict:
    """Los directorios recordados y su identidad (ver remember_places)."""
    return dict(_places["ref"] or {})


def mark_stale(paths: list[str]) -> None:
    """Directorios que el sistema (PID 1) ve en su sistema de ficheros recordado y este proceso no: su espacio de
    montajes es de antes de que volvieran a montarse. Hasta que vuelva a arrancar, fuera."""
    _places["stale"] = sorted(set(_places.get("stale") or []) | {str(p) for p in paths})


def places_stale() -> list[str]:
    return list(_places.get("stale") or [])


def places_mounts() -> list[str]:
    return list(_places["mounts"])


def forget_places() -> None:
    _places.update(ref=None, mounts=[], judge=None, covered=[], stale=[], expected=[], held=[], inherited=set())


def set_places_judge(judge) -> None:
    """`judge(paths) -> (fuera, encima, llegados)`: de los directorios que ya no están en su sistema de ficheros, los
    que se desmontaron de verdad (o que este proceso no puede ver como eran), los que tenían otro sistema de ficheros
    montado encima que no se esperaba, y aquellos a los que llegó un montaje esperado (ver remember_places)."""
    _places["judge"] = judge


def take_covered() -> list[str]:
    """Los directorios con otro sistema de ficheros encima que no se esperaba, vistos desde la última vez (nunca se
    toman: ver _judged)."""
    out, _places["covered"] = list(_places["covered"]), []
    return out


def _raw_away() -> list[str]:
    """De los directorios recordados, los que no están como eran: en otro sistema de ficheros, con otro directorio
    del mismo montado encima (otro place_src: lo decide el montaje por el que se llega, no el dispositivo), o con
    algo montado dentro (inner_foreign)."""
    ref = _places["ref"]
    if not ref:
        return []
    table = mount_table()
    away, stood = [], {}   # (los directorios de Arx comparten casi todo el camino: cada uno se mira una vez por llamada)
    for path, want in ref.items():
        if not isinstance(want, dict):
            continue
        route = _route(path, stood) if table is not None else None   # (después de la tabla: lo que cambie entre medias se ve luego)
        seen = _in_place.get(path)
        if route is not None and seen is not None and seen[0] is table and seen[1] is want and seen[2] == route:
            continue
        _in_place.pop(path, None)
        if not _same_place(_fs_id(path), want) or inner_foreign(path, table):
            away.append(path)
        elif route is not None:
            _in_place[path] = (table, want, route)
    return away


# lo que ya se juzgó «en su sitio»: por directorio, la tabla de montajes con la que se miró, lo que se recordaba de él y
# los directorios por los que se llega. Con los tres iguales, la respuesta es la misma; con cualquiera distinto (o que no
# se pueda leer) se juzga entero. «Fuera de su sitio» no se guarda nunca.
_in_place: dict = {}


def _route(path, stood: dict | None = None) -> tuple | None:
    """Los directorios por los que se llega a `path`, de él a la raíz: (dispositivo, inodo) de cada uno. None si alguno
    falta, es un enlace o no se puede mirar. `stood`: lo que ya se miró en esta misma llamada."""
    p = os.path.normpath(os.path.abspath(str(path)))
    if stood is not None and p in stood:
        return stood[p]
    got = None
    try:
        st = os.lstat(p)
    except (OSError, ValueError):
        st = None
    if st is not None and stat.S_ISDIR(st.st_mode):
        parent = os.path.dirname(p)
        rest = () if parent == p else _route(parent, stood)
        got = None if rest is None else ((st.st_dev, st.st_ino), *rest)
    if stood is not None:
        stood[p] = got
    return got


# lo montado dentro de un directorio de Arx que /etc/fstab declara ahí (fstab_matches: su origen y su tipo): es de este
# arranque, como un montaje esperado en la raíz. Por su identidad entera (mnt_id, punto, origen y tipo): un número que el
# núcleo dé después a otro montaje no lo hereda
_inner: dict = {"accepted": set(), "lock": threading.Lock()}


def _inner_key(m: dict) -> tuple:
    return (m.get("id"), m.get("point"), m.get("source"), m.get("fstype"))


def accept_inner(m: dict) -> None:
    """Lo montado dentro que /etc/fstab declara en ese punto (lo comprueba quien juzga): de este arranque."""
    with _inner["lock"]:
        _inner["accepted"].add(_inner_key(m))


def inner_accepted(m: dict | None) -> bool:
    with _inner["lock"]:
        return m is not None and _inner_key(m) in _inner["accepted"]


def inner_foreign(path, table: list[dict] | None = None, own: bool = True) -> list[dict]:
    """Los montajes con su punto dentro de `path` (no en `path` mismo), salvo los que /etc/fstab declara ahí y ya se
    aceptaron (accept_inner; con `own` falso, la tabla de otro espacio de montajes, todos). Del de arriba al de abajo,
    para quitarlos en ese orden."""
    if table is None:
        table = mount_table()
    if not table:
        return []
    inside = os.path.normpath(str(path)).rstrip("/") + "/"
    got = [m for m in table if m["point"].startswith(inside) and not (own and inner_accepted(m))]
    return list(reversed(got))


def _judged(raw: list[str]) -> list[str]:
    """De `raw`, los que están fuera: desmontados de verdad, o con otro sistema de ficheros encima que no se esperaba y
    que este proceso no pudo quitarse de delante. Lo de encima nunca se toma como suyo (queda en `covered` para
    avisar); un montaje esperado que llega, sí: desde entonces es su directorio."""
    judge = _places["judge"]
    if not raw or judge is None:
        return raw
    try:
        got = judge(raw)
        away, covered = got[0], got[1]
        arrived = got[2] if len(got) > 2 else []
    except Exception:  # noqa: BLE001 - sin poder decidirlo, fuera (el disco reposa: nada se escribe en su lugar)
        return raw
    ref = _places["ref"] or {}
    for path in arrived:
        if path in ref:
            ref[path] = _fs_id(path)
    for path in covered:
        if path in ref and path not in _places["covered"]:
            _places["covered"].append(path)
    # con otro encima que este proceso no pudo quitarse de delante: tampoco se lee de ahí (ver _rest_audit)
    _places["held"] = [p for p in raw if p in away and p in covered]
    return [p for p in raw if p in away]


def places_differ() -> list[str]:
    """De los directorios recordados, los que este proceso no ve en el sistema de ficheros recordado (sin juzgar por
    qué: ver places_away)."""
    return _raw_away()


def places_known() -> bool:
    return bool(_places["ref"])


def places_away() -> list[str]:
    """De los directorios recordados, los que ya no están en el sistema de ficheros de este arranque porque se
    desmontaron (ver set_places_judge)."""
    raw = _raw_away()
    if not raw:
        _places["held"] = []
    return _judged(raw)


def places_held() -> list[str]:
    """Los directorios con otro sistema de ficheros encima que este proceso no pudo quitarse de delante: ni se lee ni
    se escribe ahí."""
    return list(_places.get("held") or [])


def places_check() -> dict:
    """{"away": [...], "covered": [...], "gone": [...], "replaced": [...], "swapped": [...]}: desmontados; con otro
    sistema de ficheros encima (ya tomados como los de ahora); y, de los que siguen en su sistema de ficheros, los que ya
    no existen, los que son otro directorio (otro inodo) desde la última vez y los que ya lo eran la primera vez que este
    proceso los mira (cambiaron antes de que arrancara). Lo borrado o sustituido se recuerda como está ahora: se dice una
    vez."""
    out: dict = {"away": places_away(), "covered": take_covered(), "gone": [], "replaced": [], "swapped": []}
    ref = _places["ref"]
    if not ref:
        return out
    for path, want in ref.items():
        if not isinstance(want, dict) or path in out["away"]:
            continue
        now = _fs_id(path)
        if not _same_place(now, want):
            continue
        ino = now.get("ino")
        if want.get("ino") is not None and ino is None:
            out["gone"].append(path)
        elif want.get("ino") is not None and ino != want.get("ino"):
            out["swapped" if path in _places["inherited"] else "replaced"].append(path)
        _places["inherited"].discard(path)
        want["ino"] = ino
    return out


def take_moved() -> list[str]:
    """En el gate: los directorios que siguen en su sistema de ficheros y son otro (otro inodo) que el recordado. Desde
    ahora se recuerdan como están: se dicen una vez, y lo que el gate deja en /run ya no nombra el de antes. Uno que ahora
    no existe se queda como estaba."""
    out = []
    ref = _places["ref"] or {}
    for path, want in list(ref.items()):
        if not isinstance(want, dict) or want.get("ino") is None:
            continue
        try:
            if os.stat(path).st_ino == want["ino"]:
                continue
        except OSError:
            continue
        now = _fs_id(path)
        if not _same_place(now, want) or now.get("ino") in (None, want["ino"]):
            continue
        ref[path] = {**want, "ino": now["ino"]}
        out.append(path)
    return out


def _root_id() -> dict | None:
    got = _fs_id("/")
    return None if got is None else {"dev": got["dev"], "fsid": got["fsid"]}


def publish_places(soft: int | None = None, before=None) -> bool:
    """En el gate: deja en /run la identidad de los directorios de este arranque, con la de / y la cuenta de soft-reboots
    del gestor (de root, sin acceso para nadie más). Lo mismo que ya está no se reescribe. `before(huella)`, antes de
    escribirlo (el gate la ancla en el núcleo: places_written)."""
    d = run_dir()
    ref = _places["ref"]
    if d is None or not ref:
        return False
    raw = json.dumps({"places": ref, "mounts": _places["mounts"], "expected": _places.get("expected") or [],
                      "inner": _places.get("inner") or [], "root": _root_id(), "soft": soft,
                      "schema": PLACES_SCHEMA}).encode("utf-8")
    if len(raw) > PLACES_MAX:
        return False                # nadie lo leería (_places_raw): se queda lo que hay
    digest = hashlib.sha256(raw).digest()
    if places_file_digest() == digest:
        _places["written"] = digest
        return True
    if before is not None:
        before(digest)
    try:
        d.mkdir(mode=0o700, parents=True, exist_ok=True)
        write_file(d / PLACES_FILE, raw)
    except NotDurable:
        pass                    # el fichero ya es el nuevo; en /run (en memoria) no hace falta que llegue al disco
    except OSError:
        return False
    _places["written"] = digest
    return True


def places_written() -> bytes | None:
    """La huella (sha256) de lo último que este gate dejó en /run (publish_places)."""
    got = _places.get("written")
    return got if isinstance(got, bytes) else None


def places_keep(digest) -> None:
    """Lo de /run ya es lo de este arranque, tal como está (el gate lo comprobó): su huella es la de lo escrito."""
    if isinstance(digest, bytes):
        _places["written"] = digest


PLACES_MAX = 65536            # lo que se lee, y se escribe, como mucho en PLACES_FILE


def places_file_state() -> tuple[bytes | None, str | None]:
    """(lo que hay en /run (PLACES_FILE), None), o (None, por qué no): "gone", no está; "foreign", no es un fichero
    normal del mismo dueño sin escritura para nadie más; "large", pasa de PLACES_MAX; "unread", no se pudo leer ahora."""
    d = run_dir()
    if d is None:
        return None, "unread"
    try:
        fd = os.open(d / PLACES_FILE, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0) |
                     getattr(os, "O_NONBLOCK", 0))
    except OSError as e:
        return None, {errno.ENOENT: "gone", errno.ELOOP: "foreign", errno.ENXIO: "foreign"}.get(e.errno, "unread")
    try:
        st = os.fstat(fd)
        if st.st_mode & 0o170000 != 0o100000 or (hasattr(os, "geteuid") and st.st_uid != os.geteuid()) or \
                st.st_mode & 0o022:
            return None, "foreign"
        if st.st_size > PLACES_MAX:
            return None, "large"
        return os.read(fd, PLACES_MAX), None
    except OSError:
        return None, "unread"
    finally:
        os.close(fd)


def _places_raw() -> bytes | None:
    """Lo que hay en /run, si vale (places_file_state)."""
    return places_file_state()[0]


def drop_places() -> None:
    """Al quitar Arx, ya sin gate ni conjunto que lo ancle: lo que dejó en /run es de la instalación que se va. La que
    venga en este mismo arranque toma los directorios que ella cree."""
    d = run_dir()
    if d is not None:
        with contextlib.suppress(OSError):
            os.unlink(d / PLACES_FILE)


def places_file_digest() -> bytes | None:
    """La huella de lo que hay ahora en /run (None si no hay nada que valga)."""
    raw = _places_raw()
    return None if raw is None else hashlib.sha256(raw).digest()


def published_places(soft: int | None = None) -> dict | None:
    """La identidad que dejó el gate en /run, si es un fichero normal del mismo dueño (root), tiene la forma de siempre y
    es de este arranque: el mismo sistema de ficheros en / y, si se sabe, la misma cuenta de soft-reboots."""
    doc = published_doc(soft)
    return None if doc is None else doc["places"]


def published_doc(soft: int | None = None) -> dict | None:
    """{"places", "mounts", "expected", "inner", "schema", "digest"} de lo que dejó el gate en /run (ver
    published_places). `inner` es None en uno de antes (sin esquema); `digest`, la huella de lo leído."""
    raw = _places_raw()
    if raw is None:
        return None
    try:
        got = json.loads(raw.decode("utf-8", "replace"))
    except ValueError:
        return None
    if not isinstance(got, dict):
        return None
    if got.get("root") is not None and not _same_fs(_root_id(), got.get("root")):
        return None
    if soft is not None and isinstance(got.get("soft"), int) and got["soft"] != soft:
        return None
    places = got.get("places")
    if not isinstance(places, dict) or not places:
        return None
    out = {}
    for path, want in places.items():
        if not isinstance(path, str) or not (want is None or (isinstance(want, dict) and all(
                isinstance(want.get(k), int) for k in ("dev", "fsid")) and
                (want.get("ino") is None or isinstance(want.get("ino"), int)) and
                (want.get("src") is None or isinstance(want.get("src"), str)))):
            return None
        out[path] = want
    mounts = got.get("mounts")
    mounts = [m for m in mounts if isinstance(m, str) and m.endswith(".mount")] if isinstance(mounts, list) else []
    expected = got.get("expected")
    expected = [fstab_line(m) if isinstance(m, dict) else {"point": m}
                for m in expected if str(_point_of(m) or "").startswith("/")] if isinstance(expected, list) else []
    inner = got.get("inner")
    inner = [x for x in (fstab_line(m) for m in inner) if x is not None] if isinstance(inner, list) else None
    schema = got.get("schema") if isinstance(got.get("schema"), int) and not isinstance(got.get("schema"), bool) \
        else None
    return {"places": out, "mounts": mounts, "expected": expected, "inner": inner, "schema": schema,
            "digest": hashlib.sha256(raw).digest()}


def _rests(path) -> bool:
    return _rest["on"] and not str(path).startswith("/run/")


# Lo que un proceso aparta durante el reposo del disco y ya no le cabe en memoria va, en orden, a un fichero de su
# directorio de ejecución (/run/arx: tmpfs, no retiene nada de lo que se desmonta), hasta REST_SPOOL_MAX_BYTES. Quien lo
# aparta lo escribe en orden cuando vuelve el disco; también lo que dejó ahí un arranque anterior del mismo proceso.
REST_SPOOL_MAX_BYTES = 8 << 20


class RestSpool:
    """Líneas JSON en `run_dir()/name`, en orden de llegada y con un tope de bytes. Solo se lee un fichero normal del
    mismo dueño (root); lo que quien las lee no pudo escribir vuelve al fichero, delante de lo que llegue después."""

    def __init__(self, name: str, max_bytes: int | None = None) -> None:
        self.name = name
        self.max_bytes = max_bytes
        self._size: dict = {}           # ruta → bytes que lleva (se mira una vez por ruta)
        self._done: dict = {}           # ruta → (inodo, bytes del principio ya leídos y aún sin borrar)
        self._lock = threading.Lock()

    def path(self) -> Path | None:
        d = run_dir()
        return None if d is None else d / self.name

    def _cap(self) -> int:
        return REST_SPOOL_MAX_BYTES if self.max_bytes is None else self.max_bytes

    def add(self, obj) -> bool:
        """Una línea más. False si no cabe o no se pudo escribir (quien llama lo cuenta)."""
        p = self.path()
        if p is None:
            return False
        line = (json.dumps(obj, ensure_ascii=False, default=str) + "\n").encode("utf-8", "backslashreplace")
        with self._lock:
            key = str(p)
            size = self._size.get(key)
            if size is None:
                try:
                    size = os.lstat(p).st_size
                except OSError:
                    size = 0
            if size + len(line) > self._cap():
                self._size[key] = size
                return False
            try:
                p.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                append_line(p, line)
            except OSError:
                return False
            self._size[key] = size + len(line)
            return True

    def pending(self) -> bool:
        p = self.path()
        if p is None:
            return False
        try:
            st = os.lstat(p)
            return st.st_size > self._read_already(p, st)
        except OSError:
            return False

    def _read(self, p: Path) -> bytes:
        """El fichero entero, si es un fichero normal del mismo dueño (root); si no, nada."""
        try:
            fd = os.open(p, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
        except OSError:
            return b""
        try:
            st = os.fstat(fd)
            if st.st_mode & 0o170000 != 0o100000 or (hasattr(os, "geteuid") and st.st_uid != os.geteuid()):
                return b""
            chunks = []
            while True:
                got = os.read(fd, 1 << 20)
                if not got:
                    break
                chunks.append(got)
            return b"".join(chunks)[self._read_already(p, st):]
        finally:
            os.close(fd)

    @staticmethod
    def _parse(raw: bytes) -> list:
        out = []
        for line in textlines(raw):
            try:
                out.append(json.loads(line))
            except ValueError:
                continue
        return out

    def peek(self) -> list:
        """Lo apartado, en orden, sin quitarlo (se quita con keep una vez escrito). Una línea que no se lee se salta."""
        p = self.path()
        if p is None:
            return []
        with self._lock:
            return self._parse(self._read(p))

    def keep(self, items: list) -> bool:
        """Deja en el fichero solo `items` (lo que aún no se pudo escribir), o lo borra si no queda nada."""
        p = self.path()
        if p is None:
            return False
        if items:
            with self._lock:
                self._size.pop(str(p), None)
                return self._write(p, self._lines(items))
        with self._lock:
            self._all_read(p)
        self._drop(p)
        return True

    def _all_read(self, p: Path) -> None:
        with contextlib.suppress(OSError):
            st = os.lstat(p)
            self._done[str(p)] = st.st_ino, st.st_size

    def _read_already(self, p: Path, st: os.stat_result) -> int:
        """Lo del principio de ese fichero que ya se dio; de otro fichero con su nombre, o de uno más corto, nada."""
        ino, size = self._done.get(str(p), (None, 0))
        return size if ino == st.st_ino and size <= st.st_size else 0

    def _drop(self, p: Path) -> None:
        """Borra el fichero si desde _all_read no llegó nada más. Sin el cerrojo mientras el gate contesta: quien aparta algo no
        espera. Si no se puede, lo leído no se vuelve a dar (_done) y se borra la próxima vez."""
        from arx.modules import treeops
        def do() -> None:
            with self._lock:
                st = os.lstat(p)
                if (st.st_ino, st.st_size) == self._done.get(str(p)):
                    os.unlink(p)
                    self._done.pop(str(p), None)
                    self._size.pop(str(p), None)
        try:
            treeops.remove(p, do=do)
        except OSError as err:
            from arx.modules import vitals
            vitals.swallowed("config.RestSpool", err)

    def take(self) -> list:
        """Lo apartado, en orden, y el fichero vacío. Una línea que no se lee se salta."""
        p = self.path()
        if p is None:
            return []
        with self._lock:
            raw = self._read(p)
            self._all_read(p)
        self._drop(p)
        return self._parse(raw)

    @staticmethod
    def _lines(items: list) -> bytes:
        return b"".join((json.dumps(x, ensure_ascii=False, default=str) + "\n").encode("utf-8", "backslashreplace")
                        for x in items)

    def _write(self, p: Path, data: bytes) -> bool:
        try:
            p.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            write_file(p, data)
            self._size[str(p)] = len(data)
            self._done.pop(str(p), None)
            return True
        except OSError:
            return False

    def give_back(self, items: list, cap: bool = False) -> bool:
        """Lo que no se pudo escribir (o lo que esperaba en memoria) va al principio del fichero, en su orden. Con `cap`,
        solo si todo cabe en el tope. True si quedó en él."""
        if not items:
            return True
        p = self.path()
        if p is None:
            return False
        data = self._lines(items)
        with self._lock:
            after = self._read(p)
            if cap and len(data) + len(after) > self._cap():
                return False
            return self._write(p, data + after)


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
    if _write_failures and path is not None:
        with _events_lock:
            _write_failures.pop(str(path), None)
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


_write_failures: dict[str, dict] = {}   # ruta → {"errno", "since", "last", "fails", "told"}: lo que no es «disco lleno»
WRITE_FAILURES_MAX = 64
WRITE_TELL_AGAIN_S = 3600


def _note_soft_failure(path: Path, err: OSError, waits: bool = True) -> None:
    """M5 (revisión): un fallo de escritura que no es «disco lleno» (EIO de un disco que falla, EPERM de un chattr +i)
    también lo ve vitals (`write_failures`), con su antigüedad; se dice al empezar y otra vez cada hora mientras siga, y
    se olvida en cuanto ese fichero se escribe bien."""
    now = time.time()
    key, code = str(path), getattr(err, "errno", None)
    with _events_lock:
        e = _write_failures.get(key)
        if e is None:
            if len(_write_failures) >= WRITE_FAILURES_MAX:
                _write_failures.pop(next(iter(_write_failures)))
            e = _write_failures[key] = {"since": now, "fails": 0, "told": None}
        e.update(errno=code, last=now, fails=int(e["fails"]) + 1, waits=waits)
        tell = e["told"] is None or now - float(e["told"]) >= WRITE_TELL_AGAIN_S
        if tell:
            e["told"] = now
    if tell:
        from arx.i18n import tr
        name = errno.errorcode.get(code or 0, type(err).__name__)
        if waits:
            print(tr("  ⚠ {path} could not be written ({err}): it waits in memory and is written on the next turn",
                     path=path.name, err=name), flush=True)
        else:
            print(tr("  ⚠ {path} is not safe on the disk ({err})", path=path.name, err=name), flush=True)


def write_failures() -> dict[str, dict]:
    """Lo que no se pudo escribir por algo que no es el disco lleno, y aún no se ha escrito bien."""
    with _events_lock:
        return {k: dict(v) for k, v in _write_failures.items()}


def forget_failures() -> None:
    """Para las pruebas: nada pendiente de escribir ni ningún fallo apuntado."""
    with _events_lock:
        _unwritable.update(errno=None, path=None, since=None, last=None, fails=0, recovered=None)
        _unwritable_paths.clear()
        _write_failures.clear()


_only_memory: set[str] = set()   # lo que espera sin copia en ningún sitio: si este proceso muere, se pierde


def only_in_memory(path) -> bool:
    """¿Lo último de este fichero está solo en la memoria de este proceso (ni en el disco ni su copia en /run)?"""
    return str(path) in _only_memory and _overlaid(Path(path)) is not None


def _remember_unwritten(key: str, raw: bytes, path: Path) -> None:
    sig = _file_sig(path)
    evicted = []
    with _events_lock:
        _overlay.pop(key, None)
        _overlay[key] = (raw, sig)
        while sum(len(v[0]) for v in _overlay.values()) > OVERLAY_MAX_BYTES and len(_overlay) > 1:
            # lo que Arx tiene contenido (sin ello no sabría deshacerlo) sale el último
            old = next((k for k in _overlay if os.path.basename(k) != "active_blocks.json"), next(iter(_overlay)))
            _overlay.pop(old)
            _only_memory.discard(old)
            evicted.append(old)
    for old in evicted:
        _run_forget(old)
    if _run_mirror(key, raw, sig):
        _only_memory.discard(key)
    else:
        _only_memory.add(key)


def remove_state(path) -> None:
    """Quita un fichero del estado. Lo que decide (SEALED_NAMES), como cualquier escritura suya: el guardián, en su
    barrido y anunciado; una orden, anunciado antes."""
    path = Path(path)
    if path.name in SEALED_NAMES:
        from arx import stateseal
        if stateseal.remove(path):
            return
    from arx.modules import treeops
    treeops.remove(path)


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
            _only_memory.discard(key)
        return False


def _forget_overlay(key: str) -> None:
    """Lo del disco vuelve a mandar: fuera de la capa en memoria y de su copia en /run."""
    with _events_lock:
        had = _overlay.pop(key, None)
        _only_memory.discard(key)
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
    "own-identity-writes.json", "block-decisions.json", "watch.json", "guard_mode.json",
    "ai_notices.json", "ai_health_notice.json", "daily_report.json", "llm_usage.json",
    "export.json", "export_prom.json", "authsvc-cursors.json",
    "authsvc-pg.json", "authlogs.json", "authwatch.json",
    "crowdsec.json",
    "gate_cursor.json", "gate_files_cursor.json", "verdict_stats.json", "audit-deferred.json", "rpm-ops.json",
    "ransomware-touched.json", "rootcheck.json", "profile-gate-last.json", "profile-last.json",
    "audit-tail.json", "sensor_cursors.json", "tamper-journald.json",
    "witness_state.json", "waiting-alerts.json", "notify_status.json",
    "telemetry.json",
    "riskbook.json",
    "ai_usage.json",   # 0.1.2 · límites (L4-2): la cuenta del modelo, compartida con la CLI también con el disco lleno
})
# 0.1.3 (base-firmada): los ficheros del estado que deciden (statefile, decides="seal" o "cache"): solo valen con la huella
# que el gate tiene en su manifiesto (stateseal). Lo recalculable (CACHE_NAMES), si no casa, se tira; lo demás vuelve a su
# última buena. Ninguno tiene copia en /run.
CACHE_NAMES = frozenset({
    "ai_verdicts.json", "cryptprobe.json", "intel.json", "selfnet.json", "smbprobe.json", "trust.json",
})
SEALED_NAMES = CACHE_NAMES | frozenset({
    "access-book.json", "authsvc-origins.json", "baseline.json", "box-programs.json", "canaries.json",
    "cfg-writers.json", "decided_marks.json", "decisions.json", "deferred-alerts.json", "dns-told.json",
    "dns_seen.json",
    "dnslong.json", "egress.json", "exfil.json", "flow_openings.json", "human_cleared.json", "image-loads-seen.json",
    "integrity_bursts.json", "learn-auto.json", "localnet.json", "maturation-hwm.json", "netmemory.json",
    "netnew.json", "nft_table.json", "notify_mute.json", "own-artifacts.json", "past.json", "pkg-accounts.json",
    "pkg-story.json", "profiles.json", "python-modules.json", "ransom-canaries.json", "secret-readers.json",
    "smb-monitors.json", "ssh-peers.json", "sshd_accepted.json", "unit-powers-accepted.json", "unit-powers-seen.json",
    "users-known.json", "users-tx.json", "webapps.json", "webbook.json", "webpages.json", "webroots-lap.json",
    "webroots-signed.json", "webroots.json", "witness_pause.json", "work-windows.json",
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
        write_file(f, head + raw)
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
    disco aún no ha cambiado; devuelve cuántos ficheros quedaron escritos. Antes, lo que decide (stateseal: un anuncio
    al gate por vuelta, si algo cambió)."""
    done = 0
    if _degrade[0]:
        from arx import stateseal
        try:
            done += stateseal.flush()
        except Exception as e:  # noqa: BLE001 - lo que decide sigue en memoria; la vuelta siguiente lo reintenta
            from arx.modules import vitals
            vitals.swallowed("config.flush_overlays.stateseal", e)
    if not _overlay:
        return done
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
    lo cumplen así; btrfs registra el renombrado en el fsync del propio fichero y acepta también el del directorio. Lanza si
    no se pudo: quien lo pidió no puede decir que está guardado. Donde un sistema de ficheros no lo admita (EINVAL en alguno
    de red o FUSE) no es un fallo."""
    fd = os.open(directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0))
    try:
        sync_dirfd(fd)
    finally:
        os.close(fd)


def sync_dirfd(fd: int) -> None:
    try:
        os.fsync(fd)
    except OSError as e:
        if e.errno != errno.EINVAL:
            raise


_secret_lock = threading.Lock()


class NotDurable(OSError):
    """El fichero ya es el nuevo, pero su nombre no se pudo llevar al disco: un corte puede devolver el de antes. Ya está dicho
    (`note_unwritable`): quien tenga otra cosa que cuadra con lo nuevo sigue adelante; deshacerla la descuadraría."""


class NotYet(PermissionError):
    """Lo de Arx que este proceso aún no puede cambiar (hold_writes): no es un fallo del disco; quien escribe lo repite."""


_hold: list = [None]


def hold_writes(closed) -> None:
    """En el gate: `closed()` es cierto mientras aún no consta en el conjunto que guarda los árboles de Arx. Hasta entonces, poner
    algo encima de un fichero de esos árboles ni se intenta: NotYet, y se escribe en la vuelta siguiente. None lo quita."""
    _hold[0] = closed


def _may_replace(path: Path) -> None:
    from arx.modules import treeops
    closed = _hold[0]
    if treeops.left_to_the_next(path) and os.path.lexists(path):
        raise NotYet(errno.EPERM, "this guardian is already leaving", str(path))
    if closed is None or not os.path.lexists(path):
        return
    p = os.path.abspath(path)
    if any(p.startswith(f"{t}/") for t in (standing_state_dir(), standing_config_dir())) and closed():
        raise NotYet(errno.EPERM, "the gate is not registered yet", p)


def write_all(fd: int, data: bytes) -> None:
    """Todo `data`: `os.write` puede quedarse corto sin lanzar (el disco se llena a mitad), y lo dice la escritura siguiente."""
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view):]


def about(err: OSError, path) -> OSError:
    """El mismo error, con el nombre del fichero que se quería escribir y no el de su temporal: es lo que lee una persona."""
    err.filename, err.filename2 = str(path), None
    return err


def say_unwritten(path, err: OSError) -> None:
    """Lo que no quedó seguro en el disco y quien escribe no puede devolver como fallo: lo dice el guardián (vitals)."""
    if not note_unwritable(path, err):
        _note_soft_failure(Path(path), err, waits=False)


def not_durable(path, err: OSError) -> NotDurable:
    return NotDurable(err.errno, f"written, but not yet safe on the disk: {os.strerror(err.errno or 0)}", str(path))


def _settle_name(path: Path) -> None:
    """El nombre que se acaba de poner, en el disco. Si no se pudo, `NotDurable`, y lo dice el guardián."""
    try:
        _fsync_dir(path.parent)
    except OSError as e:
        say_unwritten(path, e)
        raise not_durable(path, e) from e


def _temp_path(path: Path) -> Path:
    """Dónde nace el temporal de una escritura de `path`: en un árbol de Arx, en su .arx-tmp (de ahí solo sale por el
    rename encima, y borrarlo ahí no pide nada); si no, o si ese .arx-tmp está en otro sistema de ficheros (un montaje
    dentro del árbol: el rename no cruzaría), junto a él."""
    from arx.modules import treeops
    name = f".{path.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp"
    tmp = treeops.temp_for(path, name)
    if tmp.parent != path.parent:
        try:
            if os.stat(tmp.parent).st_dev != os.stat(path.parent).st_dev:
                return path.with_name(name)
        except OSError:
            return path.with_name(name)
    return tmp


def _drop_temp(tmp: Path) -> None:
    """Quita un temporal propio que no llegó a su sitio (en un .arx-tmp, sin pedir nada; junto al fichero, como siempre)."""
    from arx.modules import treeops
    with contextlib.suppress(OSError):
        treeops.remove(tmp, missing_ok=True)


def _whole_temp(path: Path, data: bytes | str, mode: int, beside: bool = False) -> Path:
    """Un temporal (_temp_path; `beside`: junto a `path`) con todo `data` ya en el disco. Si algo falla lanza y no queda
    nada de él."""
    tmp = path.with_name(_temp_path(path).name) if beside else _temp_path(path)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0), 0o600)
    try:
        try:
            write_all(fd, data.encode("utf-8") if isinstance(data, str) else data)
            os.fchmod(fd, mode)
            os.fsync(fd)
        finally:
            os.close(fd)
    except BaseException as e:
        _drop_temp(tmp)
        if isinstance(e, OSError):
            about(e, path)
        raise
    return tmp


@contextlib.contextmanager
def writing(path, mode: int = 0o600):
    """Como `write_file`, para lo que llega por trozos (una descarga): da el fichero temporal abierto y, al salir del bloque,
    lo lleva al disco y lo pone en su sitio. Si el bloque lanza, `path` sigue como estaba y del temporal no queda nada."""
    path = Path(path)
    _may_replace(path)
    tmp = _whole_temp(path, b"", mode)
    try:
        with open(tmp, "r+b") as f:
            yield f
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        _drop_temp(tmp)
        raise
    _settle_name(path)
    _note_written(path)


def write_file(path, data: bytes | str, mode: int = 0o600) -> None:
    """Lo que Arx guarda y no es JSON (una firma, una caché, un cursor, una lista para nft), como `write_json`: temporal en el
    mismo directorio → fsync → rename → fsync del directorio. Nunca hay un instante con medio contenido; si algo falla lanza, y
    lo de antes sigue entero (con `NotDurable`, el fichero ya es el nuevo)."""
    path = Path(path)
    _may_replace(path)
    tmp = _whole_temp(path, data, mode)
    try:
        os.replace(tmp, path)
    except OSError as e:
        _drop_temp(tmp)
        raise about(e, path)
    _settle_name(path)
    _note_written(path)


def create_once(path, data: bytes | str, mode: int = 0o600) -> bool:
    """Lo que se crea una sola vez (un secreto propio): entero o nada, y sin pisar el que otro proceso acabe de dejar (False:
    vale el suyo)."""
    path = Path(path)
    tmp = _whole_temp(path, data, mode)
    try:
        try:
            os.link(tmp, path)
        except FileExistsError:
            return False
        except OSError as e:
            if e.errno not in (errno.EPERM, errno.EOPNOTSUPP, errno.ENOSYS, errno.EMLINK):
                raise about(e, path)
            if not _first(tmp, path):   # un sistema de ficheros sin enlaces duros
                return False
    finally:
        _drop_temp(tmp)
    _settle_name(path)
    return True


def _first(tmp: Path, path: Path) -> bool:
    """`tmp` pasa a ser `path` si no hay nada con ese nombre. Mirar y poner, de uno en uno: con el cerrojo del directorio, que en ese
    sistema de ficheros toman todos los procesos de Arx que crean algo ahí."""
    fd = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0))
    try:
        if fcntl is not None:
            _acquire(fd, WRITE_LOCK_WAIT_S, path.name)
        if os.path.lexists(path):
            return False
        os.replace(tmp, path)
        return True
    finally:
        os.close(fd)


def secret_once(path, size: int = 32, text: bool = True) -> bytes:
    """Un secreto propio de este host: se crea una vez (0600) y no sale de él. En hexadecimal si `text`, o en bruto. Si lo que
    hay no lo tiene entero, no hay nada que salvar: con medio secreto no se firma ni se cifra. Se aparta, se dice
    (`state_corrupt`) y se crea otro. Lanza el OSError si no se pudo leer o dejar en el disco."""
    path = Path(path)
    with _secret_lock:
        for _ in range(3):
            try:
                with open(path, "rb") as f:
                    st, raw = os.fstat(f.fileno()), f.read(4096)
            except FileNotFoundError:
                fresh = secrets.token_bytes(size)
                if create_once(path, fresh.hex() + "\n" if text else fresh):
                    return fresh
                continue                       # otro proceso lo creó a la vez: vale el suyo
            try:
                got = bytes.fromhex(raw.decode("ascii").strip()) if text else raw
            except ValueError:
                got = b""
            if len(got) == size:
                return got
            now = os.stat(path)
            if (now.st_dev, now.st_ino) != (st.st_dev, st.st_ino):
                continue                       # otro proceso lo cambió entre medias
            aside = path.with_name(f"{path.name}.corrupt-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}")
            os.replace(path, aside)
            _trim_corrupt(path)
            ev = {"path": str(path), "aside": str(aside), "size": len(raw), "restored": False, "at": time.time(), "fail_closed": False}
            _note_corrupt(ev)
            if not _degrade[0]:
                _leave_marker(ev)
    raise OSError(errno.EAGAIN, os.strerror(errno.EAGAIN), str(path))


def append_line(path, line: bytes | str, mode: int = 0o600, sync: bool = False) -> None:
    """Una línea más (o varias) en un registro, enteras: si no caben, el fichero vuelve a lo que medía (media línea se comería la
    siguiente) y lanza. Con `sync`, además quedan en el disco antes de volver."""
    raw = (line.encode("utf-8", "backslashreplace") if isinstance(line, str) else line).rstrip(b"\n") + b"\n"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0), mode)
    try:
        size, done = os.fstat(fd).st_size, 0
        try:
            while done < len(raw):
                done += os.write(fd, raw[done:])
            if sync:
                os.fsync(fd)
        except OSError:
            if done and os.fstat(fd).st_size == size + done:   # si otro escribió detrás, no se le quita lo suyo
                os.ftruncate(fd, size)
            raise
    finally:
        os.close(fd)


def _keep_backup(path: Path) -> None:
    """La versión que se va a sustituir queda como `<fichero>.bak` (un enlace al mismo inodo: sin copiar datos). Si el
    fichero no existe o el sistema de ficheros no admite enlaces, no hay copia. En un árbol de Arx, una copia nacida en
    su .arx-tmp (a .arx-tmp no entra nada por un enlace: lo que se borra ahí solo puede ser un temporal)."""
    from arx.modules import treeops
    if treeops.tmp_dir(path) is not None:
        if os.path.lexists(path):
            _copy_backup(path)
        return
    tmp = path.with_name(f".{path.name}.bak.{os.getpid()}.{secrets.token_hex(4)}")
    try:
        os.link(path, tmp, follow_symlinks=False)
    except (OSError, NotImplementedError):
        return
    try:
        os.replace(tmp, path.with_name(path.name + ".bak"))
    except OSError:
        with contextlib.suppress(OSError):
            treeops.remove(tmp, missing_ok=False)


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
    if isinstance(data, dict) and IN_FORCE_MARK in data:
        raise InForceNotSavable(f"config.write_json: {path.name}: this is the configuration in force (load_config); "
                                "edit what is on disk instead (load_config_disk)")
    unsafe = None
    with _write_lock(str(path)):
        with (rest_exempt() if despite_rest else contextlib.nullcontext()):
            try:
                ok, wrote = _write_json_locked(path, data, soft, despite_rest)
            except NotDurable as e:   # el fichero ya es otro: quien lo vigila lo tiene que saber, aunque no se dé por guardado
                ok, wrote, unsafe = False, True, e
    if wrote:
        _notify_written(path)
    if unsafe is not None:
        raise unsafe
    return ok


class Prepared:
    """Un JSON ya entero en el disco (su temporal, con fsync) que aún no ocupa su sitio: `commit` lo pone (rename y fsync
    del directorio, con lo que apunta write_json), `discard` lo quita. Para quien tiene que saber que el estado cabe ANTES
    de hacer lo que el estado describe (el registro: la línea solo se añade si su estado ya está preparado)."""

    def __init__(self, path: Path, tmp: Path, raw: bytes):
        self.path, self.tmp, self.raw = path, tmp, raw

    def commit(self, sync: bool = True) -> None:
        """`sync=False`: sin el fsync del directorio. Tras un corte puede volver el fichero de antes: solo para quien sabe
        seguir desde él y sincroniza el directorio antes de lo que ya no se podría rehacer."""
        key = str(self.path)
        with _write_lock(key):
            try:
                os.replace(self.tmp, self.path)
            except OSError as e:
                _drop_temp(self.tmp)
                raise about(e, self.path)
            try:
                if sync:
                    _fsync_dir(self.path.parent)
            except OSError as e:
                _last_written.pop(key, None)
                raise not_durable(key, e) from e
            _note_written(self.path)
            if _overlay:
                _forget_overlay(key)
            _last_written[key] = (hashlib.sha256(self.raw).digest(), _file_sig(self.path))
        _notify_written(self.path)

    def discard(self) -> None:
        _drop_temp(self.tmp)


def prepare_json(path, data) -> Prepared:
    """El estado `data` de `path`, preparado (Prepared). Si no cabe (el disco lleno, más de lo que Arx lee) LANZA, y nada
    queda: quien llama no hace lo que ese estado iba a describir."""
    path = Path(path)
    raw = serialized(data)
    if not fits(path, raw):
        raise OSError(errno.EFBIG, "larger than Arx reads back", str(path))
    if _rests(path):
        raise OSError(errno.EROFS, "disk at rest during a shutdown", str(path))
    return Prepared(path, _whole_temp(path, raw, 0o600), raw)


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
    from arx.modules import treeops
    n = 0
    if dirs is None:   # los temporales de los árboles nacen en su .arx-tmp
        dirs = [state_dir()] + [Path(r) / treeops.TMP_NAME for r in treeops.trees()]
    for d in dirs:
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
                treeops.remove(os.path.join(d, name), missing_ok=False)
                n += 1
    return n


def settle_writes(budget: float, stripes=None) -> None:
    """Espera (como mucho `budget` segundos) a que termine cada escritura de este proceso que ya estaba en curso, sin parar las
    siguientes."""
    end = time.monotonic() + max(0.0, budget)
    for lock in _WRITE_STRIPES if stripes is None else stripes:
        if not lock.acquire(timeout=max(0.0, end - time.monotonic())):
            return
        lock.release()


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
    """write_json con el cerrojo de ese fichero ya tomado. Devuelve (quedó con `data`, se escribió ahora). Lo que decide
    (SEALED_NAMES, base-firmada): el guardián lo deja en memoria hasta su barrido (stateseal.flush, que lo anuncia al
    gate antes de los rename); una orden lo anuncia antes de su rename y lo confirma después. Sin gate que gobierne, como
    siempre."""
    path = Path(path)
    if path.name in SEALED_NAMES:
        from arx import stateseal
        seal = stateseal.staging(path, serialized(data))
        if seal is stateseal.STAGED:
            return True, False
        if seal is not None:
            with seal:
                return _write_json_core(path, data, soft, despite_rest)
    return _write_json_core(path, data, soft, despite_rest)


def _write_json_core(path: Path, data, soft: bool, despite_rest: bool = False) -> tuple[bool, bool]:
    from arx.modules import treeops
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
        _may_replace(path)
        tmp = _whole_temp(path, raw, 0o600)
        try:
            first = False
            if path.name in BACKUP_NAMES:
                # 0.1.2 (verificación, accounts.json): la primera escritura también deja copia (tras `account init`
                # no había `.bak` y la única salida a un fichero dañado era empezar de cero)
                first = not os.path.lexists(path) and not os.path.lexists(path.with_name(path.name + ".bak"))
                _keep_backup(path)
            try:
                os.replace(tmp, path)
            except OSError as e:
                if e.errno != errno.EXDEV:
                    raise
                # otro sistema de ficheros montado dentro del árbol: el temporal, junto al fichero, como antes
                treeops.remove(tmp, missing_ok=False)
                tmp = _whole_temp(path, raw, 0o600, beside=True)
                os.replace(tmp, path)
        except BaseException:
            with contextlib.suppress(OSError):
                treeops.remove(tmp, missing_ok=False)
            raise
    except OSError as e:
        if note_unwritable(path, e) and soft and _degrade[0]:
            _remember_unwritten(key, raw, path)
            return False, False
        if soft and _degrade[0]:
            # H17 (campo rc3): lo que puede esperar tampoco se pierde por un fallo de otro tipo (el gate reiniciándose
            # tras una actualización: «persist_watch_status falló (OSError)»): queda en memoria y la vuelta siguiente
            # del guardián (flush_overlays) lo vuelve a escribir
            _remember_unwritten(key, raw, path)
            _note_soft_failure(path, e)
            return False, False
        raise
    if first:
        _copy_backup(path)
    if path.name == "accounts.json":
        _remember_accounts(data)
    try:
        _fsync_dir(path.parent)
    except OSError as e:
        # no se da por guardado ni por escrito: se vuelve a escribir entero la vez siguiente, aunque sea lo mismo
        _last_written.pop(key, None)
        if path.name in ANNOUNCED_NAMES:
            _written_raw[key] = (raw, time.monotonic())
        waits = soft and _degrade[0]
        if waits:
            _remember_unwritten(key, raw, path)
        if not note_unwritable(path, e):
            _note_soft_failure(path, e, waits=bool(waits))
        if waits:
            return False, True
        raise not_durable(key, e) from e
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
        want = {f"{os.major(d):02x}:{os.minor(d):02x}:{st.st_ino}" for d in lock_devs(st.st_dev, fd)}
        with open("/proc/locks", encoding="ascii", errors="replace", newline="\n") as f:
            for line in f:
                parts = line.split()
                at = next((i for i, p in enumerate(parts) if p in want), None)
                if "FLOCK" in parts and at:
                    pid = parts[at - 1]
                    info = _proc_state(pid)
                    return {"pid": pid, **(info or {})}
    except (OSError, ValueError):
        pass
    return None


def _proc_state(pid) -> dict | None:
    try:
        with open(f"/proc/{pid}/stat", encoding="utf-8", errors="replace", newline="\n") as s:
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


def _lock_path(sdir: Path, name: str) -> Path:
    """El fichero del cerrojo: en el directorio de estado; con el disco en reposo, en el de ejecución (crear el cerrojo
    también es escribir en el disco)."""
    if _rests(sdir):
        d = run_dir()
        if d is not None:
            try:
                (d / "locks").mkdir(mode=0o700, parents=True, exist_ok=True)
                return d / "locks" / f".{name}.lock"
            except OSError:
                pass
    return sdir / f".{name}.lock"


@contextlib.contextmanager
def locked(name: str = "state", timeout: float | None = None, where: Path | str | None = None, soft: bool = False):
    """Bloqueo exclusivo entre procesos y entre hilos sobre un fichero de estado (`flock`), reentrante en el mismo hilo
    y con espera máxima (`timeout`, por defecto LOCK_WAIT_S; al vencer, `LockTimeout`). rc12: abierto solo para leer
    (`flock` no necesita más): abierto para escribir, cada cierre era un «cerrado tras escribir» que despertaba al gate,
    que vigila los discos de datos contra ransomware (la mitad de lo que Arx escribía en reposo). `where`: el directorio
    de otro estado (el del testigo) en vez del de Arx; el mismo para todos los procesos que escriben ese estado. `soft`:
    para lo que se escribe con soft=True, si ni el fichero del cerrojo se puede crear (sin sitio, solo lectura), sigue
    sin él: la escritura de después tampoco podrá hacerse."""
    if fcntl is None:
        yield
        return
    held = _held_locks()
    sdir = Path(where) if where is not None else state_dir()
    key = (str(sdir), name)
    entry = held.get(key)
    if entry is not None:   # ya es de este hilo: solo se anida
        entry[1] += 1
        try:
            yield
        finally:
            entry[1] -= 1
        return
    try:
        fd = os.open(_lock_path(sdir, name), os.O_RDONLY | os.O_CREAT | getattr(os, "O_CLOEXEC", 0), 0o600)
    except OSError:
        if not soft:
            raise
        yield
        return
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
        fd = os.open(_lock_path(sdir, name), os.O_RDONLY | os.O_CREAT | getattr(os, "O_CLOEXEC", 0), 0o600)
        try:
            _acquire(fd, LOCK_WAIT_S, name)
        except BaseException:
            os.close(fd)
            raise
        held[key] = [fd, 1]


_config_kept: dict = {"v": None}


IN_FORCE_MARK = "__arx_en_vigor__"   # en lo que devuelve load_config(): config.json nunca lo lleva (save_config lo niega)
_in_force: dict = {"hook": None}


class InForceNotSavable(ValueError):
    """Se intentó guardar la configuración EN VIGOR (lo de load_config): se edita lo que hay en el disco
    (load_config_disk), o lo aflojado a mano y lo que el gate aún no tomó acabarían escritos como si fueran nuevos."""
_in_force_busy = threading.local()


def set_in_force(hook) -> None:
    """Quién dice lo que está en vigor en este proceso: el gate pone el suyo (lo que tiene avalado); en los demás, por
    omisión, se le pregunta al gate (selfprotect.client_in_force). None: el de por omisión."""
    _in_force["hook"] = hook


def _default_in_force(raw: dict) -> dict:
    if not (config_dir() / "accounts.json").exists():
        return raw                   # sin cuentas: el disco, como siempre
    from arx.modules import selfprotect
    return selfprotect.client_in_force(raw)


def load_config() -> dict:
    """La configuración EN VIGOR: con cuentas, lo que el gate tiene avalado más lo que endurece config.json (lo que
    nadie avaló no manda en ningún proceso); sin cuentas, config.json. Para leer el fichero tal cual (editarlo, el
    propio gate, setup), load_config_disk."""
    raw = load_config_disk()
    if not isinstance(raw, dict) or getattr(_in_force_busy, "v", False):
        return raw
    _in_force_busy.v = True
    try:
        hook = _in_force["hook"]
        got = hook(raw) if hook is not None else None
        if not isinstance(got, dict):        # sin gancho, o el de un gate que ya acabó: lo de por omisión
            got = _default_in_force(raw)
    finally:
        _in_force_busy.v = False
    got = dict(got if isinstance(got, dict) else raw)
    if got:
        got[IN_FORCE_MARK] = True    # sobrevive a dict(), copy, deepcopy y {**x}: save_config lo reconoce
    return got


def load_config_disk() -> dict:
    """config.json tal cual está en el disco. Con otro sistema de ficheros encima del directorio de configuración que
    este proceso no pudo quitarse de delante (places_held), lo último que leyó de él, no lo de encima."""
    held = _places.get("held") or []
    if held_path(config_path()) and _config_kept["v"] is not None:
        return dict(_config_kept["v"])
    got = read_json(config_path())
    if isinstance(got, dict) and IN_FORCE_MARK in got:
        got = {k: v for k, v in got.items() if k != IN_FORCE_MARK}
        if not _in_force.get("told_mark"):
            _in_force["told_mark"] = True
            import sys as _sys
            print(tr("⚠ config.json has the key {k}, which Arx keeps for itself: it is ignored", k=IN_FORCE_MARK),
                  file=_sys.stderr, flush=True)
    if isinstance(got, dict) and not held:
        _config_kept["v"] = dict(got)
    return got


class HeldUnreadable(OSError):
    """En un directorio de Arx retenido (otro encima que el proceso no pudo quitarse de delante): no se lee. Es «no
    legible», nunca «no está»."""


def held_path(path) -> bool:
    """¿Está `path` en un directorio de Arx retenido (places_held)? Ahí no se lee ni se escribe."""
    held = _places.get("held") or []
    if not held:
        return False
    p = os.path.abspath(str(path))
    return any(p == h or p.startswith(h + os.sep) for h in held)


def read_after_places(path, default=None):
    """Para lo que se compara al arrancar, ya juzgados los directorios (gate_places/wait_places/enforce_rest): como
    read_json, pero en un directorio retenido lanza HeldUnreadable (EACCES) en vez de dar `default`, que diría que el
    fichero no está."""
    if held_path(path):
        raise HeldUnreadable(errno.EACCES, "Arx's directory is held: another filesystem is over it", str(path))
    return read_json(path, default)


def config_after_places(load=None, fallback=None):
    """La configuración con la que sigue un servicio una vez juzgados sus directorios: la de `load` (load_config si no
    se da; el gate puede dar su cargador). Con el directorio de configuración retenido, la última leída de él (nunca la
    de encima); sin ninguna, lo que dé el cargador sin poder leer (ahí, EACCES) y, si no da nada, `fallback`."""
    held = held_path(config_path())
    if held and _config_kept["v"] is not None:
        return dict(_config_kept["v"])
    try:
        got = (load or load_config_disk)()   # retenido y sin nada leído antes: lo que el cargador haga con lo que no se lee
    except OSError:                     # también HeldUnreadable: sin poder leerla, la última leída o `fallback`
        got = dict(_config_kept["v"]) if _config_kept["v"] is not None else None
    if isinstance(got, dict) and got and not held and IN_FORCE_MARK not in got:
        _config_kept["v"] = dict(got)   # lo del disco: lo en vigor se pone encima al leerlo (load_config)
    if load is None and isinstance(got, dict) and got:
        got = load_config()
    return got or fallback


CREDENTIAL_KEYS = ("auth_word", "accounts_since")


_config_before: dict = {"v": None}   # config.json justo antes de la última escritura de este proceso


def config_before() -> dict | None:
    """config.json tal como estaba justo antes de que este proceso lo escribiera la última vez (save_config)."""
    v = _config_before["v"]
    return dict(v) if isinstance(v, dict) else None


def save_config(d: dict) -> None:
    """Tras cambiar algo que da o quita acceso, se escribe dos veces: así el `.bak` ya es la versión nueva, y un
    fichero dañado justo después no devuelve la palabra o el modo de antes (revisión G2)."""
    if isinstance(d, dict) and IN_FORCE_MARK in d:
        raise InForceNotSavable("config.save_config: this is the configuration in force (load_config); edit what is "
                                "on disk instead (load_config_disk)")
    path = config_path()

    def hardens() -> bool:
        from arx.modules import selfprotect
        return not selfprotect.config_suspicious(read_json(path, {}), d)
    with write_lock_or("config", hardens):   # escribir y anunciarlo al gate (el observador de write_json), en orden
        before = read_json(path, {}) if path.exists() else {}
        _config_before["v"] = before if isinstance(before, dict) else {}   # para anunciar qué cambió en las listas
        write_json(path, d)
        if any((before or {}).get(k) != d.get(k) for k in CREDENTIAL_KEYS):
            _copy_backup(path)


def _copy_backup(path: Path) -> None:
    """El `.bak` como copia aparte (no un enlace al mismo inodo: una edición en el sitio dañaría los dos)."""
    bak = Path(path).with_name(Path(path).name + ".bak")
    try:
        write_file(bak, Path(path).read_bytes())
    except OSError as e:
        say_unwritten(bak, e)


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


def read_secret(prompt: str, from_stdin: bool = False) -> str:
    """0.1.2: un secreto que escribe la persona (un código de emparejamiento, un token, una clave de licencia) nunca va
    en la línea de órdenes, que ve cualquiera en /proc/<pid>/cmdline y que auditd guarda: la primera línea de la
    entrada estándar (`from_stdin`, o sin terminal) o, en la terminal, escrito como «***»."""
    import sys
    if from_stdin and sys.stdin is not None:
        try:
            return sys.stdin.readline().strip()
        except (EOFError, OSError):
            return ""
    return read_masked(prompt)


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
    """La llave del proveedor: la del entorno, o la de secrets.json si es la que avaló una cuenta (si no, ninguna)."""
    env = os.environ.get(f"ARX_{provider.upper()}_API_KEY")
    if env:
        return env
    from arx.modules import destkeys
    return destkeys.get(f"ai.{provider}")      # 0.1.3: la guarda el gate, si está en marcha


def has_api_key(provider: str) -> bool:
    """¿Hay llave de ese proveedor? Sin pedirla: con la autoprotección la guarda el gate y solo la da a quien la usa."""
    from arx.modules import destkeys
    return bool(os.environ.get(f"ARX_{provider.upper()}_API_KEY")) or destkeys.known(f"ai.{provider}")


def redact(key: str | None) -> str:
    if not key:
        return "—"
    return f"{'•' * 8}{key[-4:]}" if len(key) > 4 else "•" * len(key)

