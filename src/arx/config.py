"""Arx · config — configuración y secretos del host.

Producción: /etc/arx (root, 0700) con config.json y secrets.json a 0600.
Desarrollo/sin permiso: ~/.arx.

Reglas de seguridad:
  · La palabra de autorización NUNCA se guarda en claro — solo salt + hash scrypt.
  · Las claves de API se leen primero de entorno (ARX_<PROV>_API_KEY) y, si no,
    de secrets.json — así se puede operar sin escribir la clave a disco.
  · Toda escritura de estado es ATÓMICA (temporal + rename) y nace con 0600: un corte
    a mitad no deja JSON corrupto, y un secreto nunca existe ni un instante legible.
  · `locked()` serializa a los escritores concurrentes (servicio `guard` + CLI).
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import secrets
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


def _resolved(kind: str, env_name: str, system: str, home_tail: tuple) -> Path:
    env = os.environ.get(env_name)
    key = (kind, env, os.geteuid() if hasattr(os, "geteuid") else None)
    hit = _dirs.get(key)
    if hit is not None and hit.is_dir():
        return hit
    if env:
        p = _first_writable([Path(env)], True)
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


def state_dir() -> Path:
    """Estado operativo (inventario, baseline, incidentes). Separado de la config.

    Producción: /var/lib/arx (root). Desarrollo/sin permiso: ~/.arx/state.
    """
    return _resolved("state", "ARX_STATE_DIR", "/var/lib/arx", (".arx", "state"))


# ── E/S de estado: atómica, privada y con bloqueo ────────────────────────────
def read_json(path: Path, default=None):
    """Lee JSON; ante fichero ausente o corrupto devuelve `default` (copia nueva)."""
    try:
        return json.loads(Path(path).read_text())
    except (OSError, ValueError):
        return {} if default is None else default


# Lo último que ESTE proceso escribió en cada fichero (huella del contenido y firma del fichero tras escribirlo). El barrido
# reescribía cinco ficheros de estado cada 30 s con fsync aunque nada hubiera cambiado (B78-b, P4): si lo que se va a escribir
# es lo que ya hay, y el fichero sigue siendo el que dejamos nosotros, no se toca el disco.
WRITE_MEMORY_MAX = 256
_last_written: dict[str, tuple[bytes, tuple | None]] = {}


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


def write_json(path: Path, data) -> None:
    """Escritura atómica: temporal 0600 en el mismo dir → fsync → rename. Si el contenido es el que este proceso dejó y el
    fichero no ha cambiado desde entonces (otro proceso, la CLI, pudo tocarlo), no se escribe."""
    path = Path(path)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp")
    # sin sangría: en Python ≤ 3.12 `indent` obliga al codificador en Python puro (el doble de lento en u24, con el
    # estado escrito en cada barrido); sin ella, el de C en todas las versiones. `jq .` lo lee igual
    text = json.dumps(data, ensure_ascii=False)
    try:
        raw = text.encode("utf-8")
    except UnicodeEncodeError:  # ruta no UTF-8 de un atacante: se escapa (ida y vuelta exacta)
        raw = json.dumps(data).encode("ascii")
    key, digest = str(path), hashlib.sha256(raw).digest()
    prev = _last_written.get(key)
    if prev is not None and prev[0] == digest and prev[1] is not None and prev[1] == _file_sig(path):
        return
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise
    if key not in _last_written and len(_last_written) >= WRITE_MEMORY_MAX:
        _last_written.pop(next(iter(_last_written)))  # acotado: lo más antiguo se olvida y se vuelve a escribir una vez
    _last_written[key] = (digest, _file_sig(path))
    for obs in list(_write_observers):
        try:
            obs(path)
        except Exception:  # noqa: BLE001 - observar nunca rompe una escritura
            pass


@contextlib.contextmanager
def locked(name: str = "state"):
    """Bloqueo exclusivo entre procesos sobre un fichero de estado (`flock`). rc12: abierto solo para leer (`flock` no
    necesita más): abierto para escribir, cada cierre era un «cerrado tras escribir» que despertaba al gate, que vigila
    los discos de datos contra ransomware (la mitad de lo que Arx escribía en reposo)."""
    if fcntl is None:
        yield
        return
    fd = os.open(state_dir() / f".{name}.lock", os.O_RDONLY | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def load_config() -> dict:
    return read_json(config_path())


def save_config(d: dict) -> None:
    write_json(config_path(), d)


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
