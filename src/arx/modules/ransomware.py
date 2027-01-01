"""Arx · ransomware — cifrado masivo de tus datos, parado en segundos (W6, 0.1.0).

Qué se mira: un mismo proceso (o una misma sesión que lanza un proceso por fichero) que reescribe muchos ficheros
en poco tiempo, en varios directorios de las raíces de datos, y cuyo contenido, muestreado, parece cifrado: entropía
alta y ninguna cabecera de formato comprimido conocido. Un `gzip -r`, una copia o un `tar` no lo son: o su contenido
es legible o lleva la cabecera de su formato.

Captura: un grupo fanotify de NOTIFICACIÓN (`FAN_CLOSE_WRITE`) sobre los sistemas de ficheros que contienen las
raíces de datos. Marca de sistema de ficheros (por superbloque), no de montaje: el servicio corre en su propio espacio
de montajes (ProtectKernelTunables…) y una marca de montaje solo vería lo que pasa dentro de él. Nunca retiene nada:
el kernel no espera a Arx. Por evento solo se resuelve la ruta (y si no es de una raíz, se olvida).

Respuesta (con --enforce): el vigía congela al momento el proceso, lo que ya lanzó y su scope (SIGSTOP por
nacimiento y cgroup congelado: un SIGCONT de un cómplice no lo despierta) y el barrido lo registra como contención
de nivel 1, que se deshace con `arx undo` o el botón. Sin --enforce, solo el aviso. Lo que confirmaste como normal
(una copia de seguridad cifrada: restic, borg) por su huella (E6), o lo que la base aprendió como escritor masivo,
no se toca.

Raíces de datos: /home, /srv, /var/www, /data, /mnt, /media, las carpetas compartidas de Samba (`path =`), las
exportaciones NFS y las raíces web aprendidas, más `ransomware.roots` en la configuración.
"""
from __future__ import annotations

import collections
import ctypes
import math
import itertools
import json
import os
import re
import select
import signal
import stat
import struct
import threading
import time
import zlib

from arx.i18n import tr
from arx.modules import collect, fanfd, fidpaths, fusefence, statsig, vitals
from arx.modules.procring import CONTAINER_ENGINES
from arx.textio import textlines
from arx.statelock import serialized

FAN_CLASS_NOTIF, FAN_CLOEXEC, FAN_NONBLOCK = 0x0, 0x1, 0x2
FAN_CLOSE_WRITE = 0x00000008
FAN_OPEN = 0x00000020
FAN_Q_OVERFLOW = 0x00004000
FAN_MARK_ADD, FAN_MARK_REMOVE, FAN_MARK_FLUSH, FAN_MARK_MOUNT, FAN_MARK_FILESYSTEM = 0x1, 0x2, 0x80, 0x10, 0x100
AT_FDCWD = -100
FANOTIFY_METADATA_VERSION = 3
_EVENT = struct.Struct("=IBBHQii")

DEFAULT_ROOTS = ("/home", "/srv", "/var/www", "/data", "/mnt", "/media", "/var/samba")
WINDOW_S = 20.0           # la ventana en la que se cuentan las escrituras de un proceso
MIN_FILES = 40            # ficheros distintos reescritos en la ventana
MIN_DIRS = 3              # en al menos tantos directorios
SAMPLE = 8                # cuántos se leen para juzgar el contenido
SAMPLE_BYTES = 4096
MIN_SAMPLE_BYTES = 512    # por debajo la entropía no dice nada
ENTROPY_MIN = 7.2         # bits por byte; lo cifrado ronda 7,95
ENCRYPTED_SHARE = 0.75    # de lo muestreado legible
COOLDOWN_S = 120.0        # un proceso ya juzgado no se vuelve a juzgar enseguida
MAX_TRACKED = 2048        # procesos y sesiones seguidos a la vez (cota de memoria)
PER_KEY = 512
MARK_EVERY_S = 300
POLL_MS = 500
CANARY_CHECK_S = 2.0       # cada cuánto se mira si los cebos cambiaron (un stat del registro)
PENDING_MAX = 50
PROC_TTL_S = 5.0          # quién es un pid, sin releer /proc en cada escritura (un servidor de ficheros escribe miles)
PROC_CACHE_MAX = 1024

# Cabeceras de formatos que son densos por naturaleza (su entropía alta no es cifrado).
MAGIC = (
    (0, b"\x1f\x8b"), (0, b"PK\x03\x04"), (0, b"PK\x05\x06"), (0, b"7z\xbc\xaf\x27\x1c"), (0, b"\xfd7zXZ\x00"),
    (0, b"\x28\xb5\x2f\xfd"), (0, b"BZh"), (0, b"\x89PNG"), (0, b"\xff\xd8\xff"), (0, b"GIF8"), (0, b"%PDF"),
    (4, b"ftyp"), (0, b"Rar!"), (0, b"SQLite format 3"), (0, b"OggS"), (0, b"RIFF"), (0, b"\x04\x22\x4d\x18"),
    (0, b"\x7fELF"), (0, b"fLaC"), (0, b"ID3"), (0, b"\x1a\x45\xdf\xa3"), (0, b"wOFF"), (0, b"wOF2"),
    (0, b"\x00\x00\x00\x0cjP"), (0, b"II*\x00"), (0, b"MM\x00*"), (0, b"\xd0\xcf\x11\xe0"),
    (0, b"PAR1"), (0, b"ARROW1"), (0, b"Obj\x01"), (0, b"ORC"), (0, b"\x89HDF\r\n\x1a\n"),     # tablas: Parquet, Arrow, Avro…
)
COMMON_EXT = {"", ".txt", ".log", ".json", ".xml", ".csv", ".html", ".htm", ".php", ".js", ".css", ".md", ".py",
              ".jpg", ".jpeg", ".png", ".gif", ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".odt",
              ".ods", ".zip", ".gz", ".tgz", ".bz2", ".xz", ".zst", ".7z", ".tar", ".mp3", ".mp4", ".mov", ".sql",
              ".bak", ".tmp", ".part", ".db", ".sqlite", ".conf", ".ini", ".yml", ".yaml", ".svg", ".webp"}
_EXT_RE = re.compile(r"(\.[A-Za-z0-9_-]{1,16})$")

# rc8 · el fichero DESTRUIDO, desde el primero: lo que su extensión promete al principio y ya no está. El cifrado
# intermitente, solo de la cabecera o por porcentaje (BlackCat, Kyber, Qilin, Orova) burla la entropía, pero empieza por
# el principio del fichero: la firma de su formato desaparece. (offset, firma); vale cualquiera de la lista.
_OLE = (0, b"\xd0\xcf\x11\xe0")   # Office antiguo, y el OOXML guardado con contraseña (un contenedor OLE cifrado)
_PK = ((0, b"PK\x03\x04"), (0, b"PK\x05\x06"), (0, b"PK\x07\x08"))
EXT_MAGIC: dict[str, tuple] = {
    ".pdf": ("pdf",), ".docx": (*_PK, _OLE), ".xlsx": (*_PK, _OLE), ".pptx": (*_PK, _OLE), ".docm": (*_PK, _OLE),
    ".xlsm": (*_PK, _OLE), ".odt": _PK, ".ods": _PK, ".odp": _PK, ".odg": _PK, ".zip": _PK, ".jar": _PK,
    ".epub": _PK, ".doc": (_OLE,), ".xls": (_OLE,), ".ppt": (_OLE,), ".msg": (_OLE,),
    ".jpg": ((0, b"\xff\xd8\xff"),), ".jpeg": ((0, b"\xff\xd8\xff"),), ".png": ((0, b"\x89PNG"),),
    ".gif": ((0, b"GIF8"),), ".bmp": ((0, b"BM"),), ".tif": ((0, b"II*\x00"), (0, b"MM\x00*")),
    ".tiff": ((0, b"II*\x00"), (0, b"MM\x00*")), ".webp": ((0, b"RIFF"),), ".psd": ((0, b"8BPS"),),
    ".gz": ((0, b"\x1f\x8b"),), ".tgz": ((0, b"\x1f\x8b"),), ".bz2": ((0, b"BZh"),), ".xz": ((0, b"\xfd7zXZ\x00"),),
    ".zst": ((0, b"\x28\xb5\x2f\xfd"),), ".7z": ((0, b"7z\xbc\xaf\x27\x1c"),), ".rar": ((0, b"Rar!"),),
    ".mp4": ((4, b"ftyp"),), ".m4a": ((4, b"ftyp"),), ".mov": ((4, b"ftyp"), (4, b"moov"), (4, b"wide"), (4, b"mdat")),
    ".wav": ((0, b"RIFF"),), ".avi": ((0, b"RIFF"),), ".flac": ((0, b"fLaC"),), ".ogg": ((0, b"OggS"),),
    ".mkv": ((0, b"\x1a\x45\xdf\xa3"),), ".webm": ((0, b"\x1a\x45\xdf\xa3"),),
    ".sqlite": ((0, b"SQLite format 3"),), ".sqlite3": ((0, b"SQLite format 3"),),
}
DESTROYED_WINDOW_S = 10.0
DESTROYED_MIN = 2          # dos ficheros destruidos por el mismo proceso en 10 s; o uno y otra señal (un cebo)
DESTROYED_LOOSE_MIN = 3    # tercera ronda (S15): tres del sistema sobrescritos por un programa de ningún paquete
HEAD_BYTES = 1024          # un PDF puede llevar basura antes de «%PDF» (la norma permite 1 KB)
# Sin su firma, ¿qué hay en su lugar? En los primeros 64 bytes: lo cifrado (aunque sea solo la cabecera, o a saltos de
# 16 como BlackCat) es binario y variado: ≤ 0,77 de caracteres de texto y ≥ 5,3 bits por byte (al azar: ≤ 0,64 y
# ≥ 5,4). Una página de error HTML o un JSON guardados como .pdf, base64, hex: texto (~1,0). Ceros: 0 bits.
HEAD_PROBE = 64
HEAD_TEXT_MAX = 0.85
HEAD_ENTROPY_MIN = 4.5


def _kernel_guarded(path: str) -> bool:
    """B111b: los ficheros de Arx que el núcleo guarda para el gate no se leen ni para juzgarlos (statefile)."""
    try:
        from arx import statefile
        return statefile.guarded_path(path)
    except Exception:  # noqa: BLE001
        return False


def _open_quiet(path: str) -> int:
    """Para leer, sin seguir un enlace ni esperar en un FIFO, y sin cambiar la hora de lectura (fusefence.quiet)."""
    from arx.modules import fusefence
    return fusefence.quiet(os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)))


def destroyed(path: str) -> bool | None:
    """True si el fichero ya no empieza como promete su extensión y lo que hay parece cifrado (destruido); False si
    empieza bien; None si no se sabe (otra extensión, vacío, ilegible o sin firma pero sin aspecto de cifrado)."""
    if not EXT_MAGIC.get(_promised_ext(path)) or _kernel_guarded(path):
        return None
    try:
        fd = _open_quiet(path)
    except OSError:
        return None
    try:
        head = os.read(fd, HEAD_BYTES)
    except OSError:
        return None
    finally:
        os.close(fd)
    return destroyed_head(path, head)


def destroyed_head(path: str, head: bytes) -> bool | None:
    """Lo mismo que `destroyed`, con la cabecera ya leída (el gate la lee del descriptor de su evento)."""
    sigs = EXT_MAGIC.get(_promised_ext(path))
    if not sigs or len(head) < 8:
        return None   # sin firma que prometer, o vacío o a medio escribir: no prueba nada
    if sigs == ("pdf",):
        broken = b"%PDF" not in head[:HEAD_BYTES]
    else:
        broken = not any(head[off:off + len(sig)] == sig for off, sig in sigs)
    if not broken:
        return False
    if known_format(head) or any(head[sig[0]:sig[0] + len(sig[1])] == sig[1] for sigs_ in EXT_MAGIC.values()
                                 for sig in sigs_ if isinstance(sig, tuple)):
        return None   # un fichero de verdad de otro formato (un .jpg que es WebP): extensión equivocada, no cifrado
    probe = head[:HEAD_PROBE]
    if len(probe) < HEAD_PROBE // 2:
        return None
    text = sum(32 <= b < 127 or b in (9, 10, 13) for b in probe) / len(probe)
    return True if text < HEAD_TEXT_MAX and entropy(probe) >= HEAD_ENTROPY_MIN else None


def scrambled(path: str, data: bytes) -> bool:
    """¿Lo escrito (sus primeros SAMPLE_BYTES) es un documento destruido o algo cifrado? Para el gate."""
    if destroyed_head(path, data[:HEAD_BYTES]):
        return True
    return len(data) >= MIN_SAMPLE_BYTES and entropy(data) >= ENTROPY_MIN and not known_format(data)


# B3: lo que tocó cada cifrador señalado, desde el principio de su ventana hasta que se le para: la lista que usa
# `arx recover`. En memoria mientras escribe y, en cada barrido y al señalarlo, en el estado (las últimas TOUCHED_KEEP).
TOUCHED_MAX = 20000
TOUCHED_KEEP = 20
TOUCHED_FOR_S = 3600
_touched: dict[str, dict] = {}      # ref → {since, paths, at}
_touched_by: dict[str, str] = {}    # clave del vigía (pid:… o cg:…) o del gate (rush:…) → ref
_touched_near: dict[str, str] = {}  # la sesión en la que lo vio el gate → ref

# La última escritura vista en cada raíz (FAN_CLOSE_WRITE) y desde cuándo se vigila: la copia horaria de recuperación
# se salta una raíz en la que no se escribió nada desde la versión anterior (señuelo, rc9: rehacer miles de enlaces cada
# hora en un recurso quieto era la mitad de la CPU media de Arx).
_writes: dict[str, float] = {}
_watch: dict = {"since": None, "roots": ()}


def watched_since(roots, at: float) -> None:
    _watch.update(since=at, roots=tuple(roots))


def wrote(path: str, roots, at: float | None = None) -> None:
    at = time.time() if at is None else at
    for r in roots:
        if path == r or path.startswith(r.rstrip("/") + "/"):
            _writes[r] = at


def quiet_since(root: str, t: float) -> bool:
    """¿Se vigila esta raíz desde antes de `t` y no se escribió nada en ella después? Sin vigilancia, nunca."""
    since = _watch.get("since")
    if since is None or since >= t or root not in _watch.get("roots", ()) or _state.get("mode") == "off":
        return False
    return _writes.get(root, 0.0) < t


_state = {"mode": "off", "fd": -1, "roots": [], "marks": [], "failed": [], "events": 0, "matched": 0,
          "overflow": 0, "flagged": 0, "frozen": 0, "errors": 0}
_lock = threading.Lock()
_pending: list[dict] = []
_known: set[str] = set()          # escritores masivos que la base ya conoce («unidad|ejecutable»)
_stop = threading.Event()
_reader: list = [None]            # el hilo que lee el grupo
LET_GO_S = 1.0                    # lo que el guardián que se va espera a que acabe ese hilo
_baited: dict[int, dict] = {}      # pid → {at, dirs}: cuándo y en qué directorios abrió un cebo; 10 min de memoria
BAIT_MEMORY_S = 600.0


def _signal(pid: int, sig) -> bool:
    try:
        os.kill(pid, sig)
        return True
    except OSError:
        return False


def bait(pid: int, now: float | None = None, path: str | None = None) -> None:
    """Ese proceso abrió un cebo (lo dice el vigía de cebos): un solo fichero destruido después ya basta, y uno cifrado
    escrito en el mismo directorio del cebo también."""
    t = time.monotonic() if now is None else now
    rec = _baited.setdefault(int(pid), {"at": t, "dirs": set()})
    rec["at"] = t
    if path:
        rec["dirs"].add(os.path.dirname(os.path.normpath(path)))
    for k in [k for k, v in _baited.items() if t - v["at"] > BAIT_MEMORY_S]:
        _baited.pop(k, None)


def _gathered(what, *args) -> None:
    """Lo que se apunta de quien junta datos; un fallo ahí no le quita al vigía su aviso."""
    try:
        what(*args)
    except Exception as err:  # noqa: BLE001
        vitals.swallowed("ransomware._gathered", err)


def canary_touched(pid: int, now: float | None = None, directory: str | None = None) -> bool:
    """¿Abrió un cebo hace poco? Con `directory`: ¿uno de ese directorio?"""
    rec = _baited.get(int(pid))
    if rec is None or ((time.monotonic() if now is None else now) - rec["at"]) > BAIT_MEMORY_S:
        return False
    return directory is None or os.path.normpath(directory) in rec["dirs"]


# ── raíces de datos ──────────────────────────────────────────────────────────
def _read(path: str, limit: int = 1 << 20) -> str:
    try:
        with open(path, encoding="utf-8", errors="replace", newline="\n") as f:
            return f.read(limit)
    except OSError:
        return ""


def samba_paths(text: str | None = None) -> list[str]:
    text = _read("/etc/samba/smb.conf") if text is None else text
    return [m.group(1).strip() for m in re.finditer(r"(?im)^\s*path\s*=\s*(/\S[^\n;#]*)", text)]


def nfs_exports(text: str | None = None) -> list[str]:
    text = _read("/etc/exports") if text is None else text
    return [line.split()[0] for line in textlines(text) if line.strip().startswith("/")]


def data_roots(cfg: dict | None = None) -> list[str]:
    """Las raíces de datos de este host que existen, sin repetidas ni anidadas (la más corta cubre)."""
    from arx import config
    cfg = config.load_config() if cfg is None else cfg
    extra = ((cfg.get("ransomware") or {}).get("roots") or []) if isinstance(cfg.get("ransomware"), dict) else []
    web: list[str] = []
    try:
        from arx.modules import webroots
        web = webroots.roots()
    except Exception:  # noqa: BLE001
        pass
    cands = [*DEFAULT_ROOTS, *samba_paths(), *nfs_exports(), *web, *(r for r in extra if isinstance(r, str))]
    out: list[str] = []
    for c in sorted({os.path.normpath(c) for c in cands if c.startswith("/") and os.path.isdir(c)}, key=len):
        if c in ("/", "/proc", "/sys", "/dev", "/run", "/tmp", "/var/tmp"):
            continue
        if not any(c == r or c.startswith(r + "/") for r in out):
            out.append(c)
    return out


def _mount_of(path: str, mounts: list[str]) -> str:
    best = "/"
    for m in mounts:
        if (path == m or path.startswith(m.rstrip("/") + "/")) and len(m) > len(best):
            best = m
    return best


def _mount_points() -> list[str]:
    out = []
    for line in textlines(_read("/proc/self/mountinfo")):
        parts = line.split()
        if len(parts) > 4:
            out.append(parts[4].replace("\\040", " "))
    return out


def watch_mounts(roots: list[str]) -> list[str]:
    """Los puntos de montaje a marcar: el sistema de ficheros de cada raíz y los locales montados debajo (un disco de
    datos en /srv/datos); en red o FUSE no (ahí no hay nada que este kernel vea escribir). Uno por sistema de ficheros:
    dos montajes del mismo no duplican eventos."""
    from arx.modules import ransomcanary
    mounts = _mount_points()
    types = ransomcanary.mount_types()
    below = {m for m in mounts for r in roots
             if m.startswith(r.rstrip("/") + "/") and types.get(os.path.normpath(m)) in ransomcanary.LOCAL_FS}
    wanted, devs = [], set()
    for m in sorted({_mount_of(r, mounts) for r in roots} | below):
        try:
            dev = os.stat(m).st_dev
        except OSError:
            continue
        if dev not in devs:
            devs.add(dev)
            wanted.append(m)
    return wanted


# ── el contenido ─────────────────────────────────────────────────────────────
def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = collections.Counter(data)
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def known_format(data: bytes) -> bool:
    return any(data[off:off + len(sig)] == sig for off, sig in MAGIC) or zlib_header(data)


def zlib_header(data: bytes) -> bool:
    """¿Empieza un flujo zlib (RFC 1950)? Los dos primeros bytes: deflate, ventana de hasta 32 KB, sin diccionario, y entre los
    dos un múltiplo de 31. Uno de cada 2000 ficheros cifrados los lleva por azar: además, lo que sigue se descomprime."""
    if not (len(data) >= 2 and data[0] & 0x0F == 8 and data[0] >> 4 <= 7 and not data[1] & 0x20
            and (data[0] << 8 | data[1]) % 31 == 0):
        return False
    try:
        zlib.decompressobj().decompress(data, 1 << 16)
    except zlib.error:
        return False
    return True


def looks_encrypted(path: str) -> bool | None:
    """True si lo que hay al principio parece cifrado; False si no; None si no se puede leer o es pequeño."""
    if _kernel_guarded(path):
        return None
    try:
        fd = _open_quiet(path)
    except OSError:
        return None
    try:
        data = os.read(fd, SAMPLE_BYTES)
    except OSError:
        return None
    finally:
        os.close(fd)
    if len(data) < MIN_SAMPLE_BYTES:
        return None
    return entropy(data) >= ENTROPY_MIN and not known_format(data)


def _ext(path: str) -> str:
    m = _EXT_RE.search(os.path.basename(path))
    return m.group(1).lower() if m else ""


LEGIT_CRYPTO_EXT = frozenset({".gpg", ".pgp", ".asc", ".age", ".aes", ".kdbx", ".p7m", ".jwe", ".sig"})


def _promised_ext(path: str) -> str:
    """La extensión que promete un formato: la última, o la de dentro si la última no promete nada (un cifrador que
    añade la suya y renombra antes de que nadie mire: foto.jpg.lockd, contrato.pdf.id-1A2B.[correo].locked)."""
    ext = _ext(path)
    if ext in EXT_MAGIC or ext in LEGIT_CRYPTO_EXT:
        return ext   # copia.tar.gz.gpg, fotos.zip.age: lo cifró a propósito una herramienta tuya, no promete nada
    parts = os.path.basename(path).lower().split(".")[1:-1]
    for p in reversed(parts[-4:]):
        if f".{p}" in EXT_MAGIC:
            return f".{p}"
    return ext


def judge(paths: list[str], sample: int = SAMPLE) -> dict:
    """El veredicto sobre las rutas reescritas: muestreo (las últimas primero), extensión común nueva y lo que ya no
    está donde se escribió (cifrado y renombrado)."""
    recent = list(dict.fromkeys(reversed(paths)))
    picked = recent[:sample]
    verdicts = [looks_encrypted(p) for p in picked]
    readable = [v for v in verdicts if v is not None]
    enc = sum(1 for v in readable if v)
    gone = sum(1 for p in picked if not os.path.lexists(p))
    exts = collections.Counter(_ext(p) for p in recent)
    top, n_top = exts.most_common(1)[0] if exts else ("", 0)
    new_ext = top if top not in COMMON_EXT and n_top >= 0.6 * len(recent) else None
    return {"sampled": len(readable), "encrypted": enc, "gone": gone, "new_ext": new_ext,
            "encrypted_share": (enc / len(readable)) if readable else 0.0}


def verdict(judged: dict) -> bool:
    """¿Cifrado? Lo muestreado legible parece cifrado; o casi todo desapareció tras escribirse con una extensión nueva
    común (cifrar y renombrar)."""
    if judged["sampled"] >= 3 and judged["encrypted_share"] >= ENCRYPTED_SHARE:
        return True
    return judged["sampled"] < 3 and judged["gone"] >= 3 and bool(judged["new_ext"]) and judged["encrypted"] >= 1


# ── quién escribe ────────────────────────────────────────────────────────────
def _proc(pid: int) -> dict:
    out: dict = {"pid": pid}
    try:
        out["exe"] = os.readlink(f"/proc/{pid}/exe").removesuffix(" (deleted)")
    except OSError:
        pass
    st = fusefence.stat_proc_exe(pid)   # el fichero que corre, por su inodo (la ruta puede ser la de otro espacio de montajes)
    if st:
        out["exe_id"] = [st.st_dev, st.st_ino]
    raw = _read(f"/proc/{pid}/stat", 4096)
    try:
        fields = raw.rsplit(")", 1)[1].split()
        out["ppid"], out["start"] = int(fields[1]), int(fields[19])
    except (IndexError, ValueError):
        pass
    cg = textlines(_read(f"/proc/{pid}/cgroup", 4096).strip())
    path = cg[-1].split(":", 2)[-1] if cg else ""
    out["cgroup"] = path
    unit = next((p for p in reversed(path.split("/")) if p.endswith((".service", ".scope"))), None)
    if unit:
        out["unit"] = unit
    try:
        out["uid"] = os.stat(f"/proc/{pid}").st_uid
    except OSError:
        pass
    m = re.search(r"^Uid:\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)", _read(f"/proc/{pid}/status", 8192), re.M)
    if m:   # real, efectivo, guardado y de ficheros: smbd escribe como el usuario con el efectivo
        out["uids"] = sorted({int(x) for x in m.groups()})
    return out


MAX_FDS = 4096


def _loginuid(pid: int) -> int | None:
    """La sesión de la que viene (loginuid), o None (un servicio)."""
    try:
        v = int(_read(f"/proc/{pid}/loginuid", 32).strip())
    except ValueError:
        return None
    return None if v in (-1, 4294967295) else v


def _holds_under(pid, dirs: set[str]) -> bool:
    """¿Tiene ahora abierto algo en esos directorios? (un cifrador trabaja fichero a fichero: casi siempre sí)"""
    if not isinstance(pid, int) or not dirs:
        return False
    try:
        fds = os.listdir(f"/proc/{pid}/fd")
    except OSError:
        return False
    prefixes = tuple(d.rstrip("/") + "/" for d in dirs)
    for fd in fds[:MAX_FDS]:
        try:
            if os.readlink(f"/proc/{pid}/fd/{fd}").startswith(prefixes):
                return True
        except OSError:
            continue
    return False


def attribution(info: dict, paths: list[str]) -> str | None:
    """¿Puede quien cerró los ficheros ser quien los escribió? None: sí. Si no, por qué dudar.

    fanotify atribuye FAN_CLOSE_WRITE a quien suelta la ÚLTIMA referencia del fichero, no a quien escribió: un
    descriptor pasado por SCM_RIGHTS (al socket del journal o de D-Bus, abiertos a cualquiera) y cerrado allí sale
    como de journald o de dbus-daemon. Sin esta comprobación, un usuario sin privilegios hacía que Arx, como root,
    congelara el registro del sistema (revisión de seguridad de la fase 5). Se cree al proceso si es un demonio que
    nunca se congela solo (no), si es dueño de lo escrito, si es root desde una sesión (puede escribir lo de
    cualquiera) o si tiene ahora mismo abierto algo en esos directorios."""
    from arx.modules import response
    # revisión 0.1.2, 03-H1: el demonio de verdad (su identidad), no algo que se llame journald desde /tmp
    base = response.protected_daemon(info.get("exe"), info.get("pid"))
    if base:
        return tr("{base} is a critical process: it is never frozen on its own", base=base)
    owners: collections.Counter = collections.Counter()
    for p in list(dict.fromkeys(reversed(paths)))[:64]:
        try:
            owners[os.lstat(p).st_uid] += 1
        except OSError:
            continue
    if not owners:
        return None   # todo renombrado o borrado: nada con qué comparar; queda lo demás de la respuesta
    owner = owners.most_common(1)[0][0]
    uids = set(info.get("uids") or ([info["uid"]] if isinstance(info.get("uid"), int) else []))
    if owner in uids:
        return None
    if 0 in uids and str(info.get("unit") or "").endswith(".scope"):
        return None
    if _holds_under(info.get("pid"), {os.path.dirname(p) for p in paths}):
        return None
    return tr("the process that closed these files ({exe}, uid {uid}) does not own them (uid {owner}) and has none "
              "of them open: a descriptor passed from another process is reported as its own, so the writer may "
              "be someone else", exe=info.get("exe") or "?", uid=",".join(str(u) for u in sorted(uids)) or "?",
              owner=owner)


def _session_key(info: dict) -> str | None:
    """Una sesión o un scope que lanza un proceso por fichero (un script con `openssl enc`): se cuenta junto. Un
    servicio no: smbd, nginx o php-fpm tienen un proceso por cliente, y cada uno se cuenta por su pid."""
    unit = info.get("unit") or ""
    return info.get("cgroup") if unit.endswith(".scope") else None


# ── el seguimiento ───────────────────────────────────────────────────────────
class Tracker:
    """Ventanas de escrituras por proceso y por sesión. Sin E/S: la usan el vigía y las pruebas."""

    def __init__(self, now=time.monotonic):
        self.now = now
        self.by: collections.OrderedDict[str, collections.deque] = collections.OrderedDict()
        self.flagged: dict[str, float] = {}

    def add(self, key: str, path: str) -> list[str] | None:
        """Apunta una escritura. Devuelve las rutas de la ventana si esa clave cruzó el umbral (una vez por
        COOLDOWN_S)."""
        t = self.now()
        q = self.by.get(key)
        if q is None:
            q = self.by[key] = collections.deque(maxlen=PER_KEY)
            while len(self.by) > MAX_TRACKED:
                self.by.popitem(last=False)
        else:
            self.by.move_to_end(key)
        q.append((t, path))
        while q and t - q[0][0] > WINDOW_S:
            q.popleft()
        if len(q) < MIN_FILES:
            return None
        paths = [p for _t, p in q]
        if len(set(paths)) < MIN_FILES or len({os.path.dirname(p) for p in paths}) < MIN_DIRS:
            return None
        if t - self.flagged.get(key, -1e18) < COOLDOWN_S:
            return None
        self.flagged[key] = t
        return paths


# ── 0.1.2 · cobertura-kernel (H7): borradores ─────────────────────────────────
# Revisión 0.1.2, anexo 06, H7: `destroyed()` solo miraba las raíces de datos y nadie veía BORRAR. Un borrador
# (AcidPour, AwfulShred, el `rm -rf` de un intruso) no cifra: borra en masa o machaca el sistema. Dos vías nuevas:
#   · FAN_DELETE | FAN_MOVED_FROM en un grupo propio con FAN_REPORT_FID (núcleo ≥ 5.1; con el nombre, ≥ 5.9): a quien
#     borra lo nombra el kernel (al revés que FAN_CLOSE_WRITE, que nombra a quien suelta el fichero). Cuarenta borrados
#     en tres directorios en 20 s sin crear nada, de datos de OTRA cuenta o en dos árboles distintos de las raíces (el
#     `rm -rf` de tu propio proyecto no es eso), se congela como el ransomware; desde la sesión de quien administra,
#     aviso; lo que hace un paquete, lo aprendido (`arx accept`: borg prune, restic forget) y el propio Arx, nada.
#   · ficheros del SISTEMA (/etc, /boot, /usr/lib/systemd) que ya no son lo que eran: texto convertido en datos al azar,
#     un ELF o un núcleo sin su cabecera. Dos del mismo proceso en 10 s (fuera de una transacción de paquetes) se
#     congelan: es un borrador machacando el sistema antes de reiniciarlo.
SYSTEM_ROOTS = ("/etc", "/boot", "/usr/lib/systemd", "/lib/systemd")
FAN_REPORT_FID, FAN_REPORT_DIR_FID, FAN_REPORT_NAME = 0x200, 0x400, 0x800
FAN_MOVED_FROM, FAN_MOVED_TO, FAN_CREATE, FAN_DELETE = 0x40, 0x80, 0x100, 0x200
FAN_ONDIR = 0x40000000
DELETE_MIN = 40
DELETE_DIRS = 3
DELETE_WINDOW_S = 20.0
DELETE_PATHS_MAX = 1024
WRITES_READ = 24576          # lo que se lee de una vez del grupo de escrituras: unos 250 avisos, y los demás grupos no esperan
SYSTEM_ENTROPY_MIN = 7.5
# lo binario y denso que vive en /etc, /boot y /usr/lib/systemd por su naturaleza (además de MAGIC)
SYSTEM_MAGIC = (b"070701", b"070702", b"\xfe\xed\xfe\xed", b"\x30\x82", b"hsqs", b"KSLPHHRH",
                b"\x8c\xff\x7c\xf9", b"\x8a\xff\x7c\xf9", b"\x5d\x00\x00", b"\x02\x21\x4c\x18", b"TZif",
                b"FILE", b"\x05\x02", b"glibc-ld.so", b"ld.so-", b"LUKS", b"\x89HDF")


def system_roots() -> list[str]:
    """Las raíces del sistema que existen aquí (lo que no se puede mirar, fuera: nunca impide marcar los datos)."""
    out = []
    for r in SYSTEM_ROOTS:
        try:
            if os.path.isdir(r) and not os.path.islink(r):
                out.append(r)
        except Exception:  # noqa: BLE001
            continue
    return out


def under_system(path: str) -> bool:
    return any(path == r or path.startswith(r + "/") for r in SYSTEM_ROOTS)


# lo que vive bajo /etc legítimamente aleatorio o comprimido: objetos de git (etckeeper), credenciales de systemd, las
# llaves de cryptsetup (revisión 0.1.2, S16)
SYSTEM_SKIP = ("/.git/", "/etc/credstore", "/etc/cryptsetup-keys.d/", "/etc/keys/", "/etc/luks/")
# vaciar estos (truncate -s0, > fichero) es destruir el sistema (S15)
SYSTEM_EMPTY_IS_DESTROYED = re.compile(r"^/(?:boot/(?:vmlinuz|initrd|initramfs|grub2?/grub\.cfg)|(?:usr/)?lib/systemd/"
                                       r"systemd$|etc/(?:passwd|shadow|group|gshadow|fstab|sudoers|hosts|os-release|"
                                       r"ld\.so\.conf|nsswitch\.conf|ssh/sshd_config|pam\.d/))")
ZEROS_MIN = 64
ZLIB_HEADERS = (b"\x78\x01", b"\x78\x5e", b"\x78\x9c", b"\x78\xda")


def _openpgp(head: bytes) -> bool:
    """Un paquete OpenPGP de verdad (un llavero de apt): la etiqueta, su longitud y una versión válida; un solo byte
    0x99 al principio de datos al azar no lo es."""
    if len(head) < 6:
        return False
    tag = head[0]
    if tag in (0x98, 0x94):
        return head[2] in (3, 4, 5, 6)
    if tag in (0x99, 0x95):
        return head[3] in (3, 4, 5, 6)
    if tag in (0xC6, 0xC5):
        off = 2 if head[1] < 192 else 3 if head[1] < 224 else 6
        return len(head) > off and head[off] in (4, 5, 6)
    return False


def _repeating(head: bytes, longest: int = 16) -> bool:
    n = len(head)
    return any(head == (head[:p] * (n // p + 1))[:n] for p in range(1, longest + 1))


INFLATE_MAX = 1 << 16   # lo más que se descomprime para mirar (coste acotado)


def _plausible(out: bytes) -> bool:
    """Lo descomprimido parece algo (un cpio, un núcleo, texto…) y no bytes al azar comprimidos para disfrazarse."""
    if not out:
        return False
    sample = out[:SAMPLE_BYTES]
    return known_format(sample) or sample.startswith((b"070701", b"070702")) or entropy(sample) < SYSTEM_ENTROPY_MIN


def _inflates(head: bytes, wbits: int) -> bool:
    import zlib
    try:
        return _plausible(zlib.decompressobj(wbits).decompress(head, INFLATE_MAX))
    except zlib.error:
        return False


def _unxz(head: bytes) -> bool:
    import lzma
    try:
        return _plausible(lzma.LZMADecompressor().decompress(head, INFLATE_MAX))
    except lzma.LZMAError:
        return False


_PT_OK = frozenset(range(0, 8))


def _elf_ok(head: bytes) -> bool:
    """Verificación final (N3): la cabecera ELF entera y sus cabeceras de programa coherentes, no solo «\x7fELF» y
    tres bytes de identidad."""
    if len(head) < 64 or head[4] not in (1, 2) or head[5] not in (1, 2) or head[6] != 1:
        return False
    e = "<" if head[5] == 1 else ">"
    wide = head[4] == 2
    e_type, _machine, e_version = struct.unpack_from(e + "HHI", head, 16)
    e_phoff = struct.unpack_from(e + ("Q" if wide else "I"), head, 32 if wide else 28)[0]
    e_ehsize, e_phentsize, e_phnum = struct.unpack_from(e + "HHH", head, 52 if wide else 40)
    want_eh, want_ph = (64, 56) if wide else (52, 32)
    if e_type not in (1, 2, 3, 4) or e_version != 1 or e_ehsize != want_eh:
        return False
    if e_phnum == 0:
        return e_type == 1                       # un objeto reubicable (un módulo .ko) no tiene cabeceras de programa
    if e_phentsize != want_ph or e_phnum > 128 or e_phoff < want_eh or e_phoff + e_phnum * want_ph > len(head):
        return False
    for i in range(e_phnum):
        p_type = struct.unpack_from(e + "I", head, e_phoff + i * want_ph)[0]
        if p_type not in _PT_OK and not 0x60000000 <= p_type <= 0x7FFFFFFF:
            return False
    return True


_PE_MACHINES = frozenset({0x14C, 0x8664, 0xAA64, 0x1C0, 0x1C4, 0x5032, 0x5064, 0x200, 0xEBC})


def _pe_ok(head: bytes) -> bool:
    """Verificación final (N3): un PE de verdad (los .efi de /boot): su «PE», una máquina conocida, la cabecera opcional
    PE32/PE32+ y una tabla de secciones con nombres de sección."""
    if len(head) < 0x40:
        return False
    e = int.from_bytes(head[0x3C:0x40], "little")
    if not 0x40 <= e <= len(head) - 24 or head[e:e + 4] != b"PE\0\0":
        return False
    machine, nsec = struct.unpack_from("<HH", head, e + 4)
    opt = struct.unpack_from("<H", head, e + 20)[0]
    if machine not in _PE_MACHINES or not 1 <= nsec <= 96 or e + 24 + 2 > len(head):
        return False
    magic = struct.unpack_from("<H", head, e + 24)[0]
    base = {0x10B: 0x60, 0x20B: 0x70}.get(magic)
    # la cabecera opcional: la fija más 8 bytes por directorio de datos (el stub EFI de un vmlinuz de arm64 trae menos)
    if base is None or not base <= opt <= base + 16 * 8 or (opt - base) % 8:
        return False
    table = e + 24 + opt
    for i in range(min(nsec, (len(head) - table) // 40)):
        name = head[table + 40 * i:table + 40 * i + 8].rstrip(b"\0")
        if not name or not all(33 <= c < 127 for c in name):
            return False
    return table + 40 <= len(head)


# ── 0.1.2 · lim-kernel (L1-6): una firma corta no avala lo que va detrás ─────────────────────────────────────────
# DER (\x30\x82), lzma (\x5d\x00\x00), TZif, cpio, un almacén de Java… servían de disfraz: «TZif» delante de bytes al azar
# encima de /etc/passwd contaba como un fichero de zona horaria y no como destruido. Ahora cada firma de SYSTEM_MAGIC solo
# vale si la estructura que anuncia se sostiene (sus contadores, sus longitudes, lo que descomprime); lo que no tiene
# validador solo vale si lo que sigue a la firma no es azar.
def _der_ok(head: bytes, size: int | None) -> bool:
    """Un DER de verdad: SEQUENCE con longitud de dos bytes que cuadra con el tamaño del fichero (un certificado o una
    llave es un solo SEQUENCE) y, dentro, otro elemento ASN.1 bien formado."""
    if len(head) < 8:
        return False
    total = 4 + int.from_bytes(head[2:4], "big")
    if size is not None and total != size:
        return False
    tag, ln = head[4], head[5]
    if tag not in (0x30, 0x02, 0xA0, 0x06, 0x31, 0x04):
        return False
    if ln & 0x80:
        n = ln & 0x7F
        if not 1 <= n <= 2 or len(head) < 6 + n:
            return False
        inner = int.from_bytes(head[6:6 + n], "big")
        return 0 < inner <= total - 6 - n
    return ln <= total - 6


def _lzma_alone_ok(head: bytes) -> bool:
    """lzma «alone» (.lzma): un byte de propiedades válido (lc/lp/pb < 225), un diccionario de 4 KiB a 1,5 GiB, y que lo
    que descomprime (con tope de memoria: un diccionario al azar de 4 GiB no se reserva) sea algo."""
    import lzma
    if len(head) < 13 or head[0] >= 225:
        return False
    dict_size = int.from_bytes(head[1:5], "little")
    if not 4096 <= dict_size <= 3 << 29:
        return False
    try:
        return _plausible(lzma.LZMADecompressor(format=lzma.FORMAT_ALONE, memlimit=1 << 26).decompress(head,
                                                                                                    INFLATE_MAX))
    except (lzma.LZMAError, MemoryError):
        return False


def _tzif_ok(head: bytes, size: int | None) -> bool:
    """La cabecera de tzfile(5): versión, 15 bytes reservados a cero y seis contadores coherentes con el tamaño."""
    if len(head) < 44 or head[4] not in (0, 0x32, 0x33, 0x34) or any(head[5:20]):
        return False
    isut, isstd, leap, times, types, chars = struct.unpack(">6I", head[20:44])
    if types == 0 or chars == 0 or isut not in (0, types) or isstd not in (0, types) or types > 256:
        return False
    body = times * 5 + types * 6 + chars + leap * 8 + isstd + isut
    return size is None or 44 + body <= size


def _cpio_ok(head: bytes) -> bool:
    """cpio «newc»: los 104 bytes que siguen a la firma son números en hexadecimal ASCII."""
    hexd = b"0123456789abcdefABCDEF"
    return len(head) >= 110 and all(c in hexd for c in head[6:110])


def _jks_ok(head: bytes) -> bool:
    if len(head) < 16:
        return False
    version, count, tag = struct.unpack(">III", head[4:16])
    return version in (1, 2) and count < 100000 and (count == 0 or tag in (1, 2))


def _squashfs_ok(head: bytes) -> bool:
    if len(head) < 32:
        return False
    block_size = struct.unpack_from("<I", head, 12)[0]
    comp, block_log, _flags, _ids, major = struct.unpack_from("<HHHHH", head, 20)
    return 4096 <= block_size <= 1 << 20 and block_size == 1 << block_log and 1 <= comp <= 6 and major == 4


def _hwdb_ok(head: bytes, size: int | None) -> bool:
    """El hwdb.bin de udev (firma «KSLPHHRH»): su cabecera dice el tamaño del propio fichero."""
    if len(head) < 24:
        return False
    file_size = struct.unpack_from("<Q", head, 16)[0]
    return size is None or file_size == size


def _selinux_ok(head: bytes) -> bool:
    """Una política de SELinux: tras la firma, la longitud y el texto «SE Linux» (o «XenFlask»)."""
    if len(head) < 16:
        return False
    n = struct.unpack_from("<I", head, 4)[0]
    return 8 <= n <= 16 and head[8:8 + n] in (b"SE Linux", b"XenFlask", b"SELinux")


def _ldcache_ok(head: bytes, size: int | None) -> bool:
    """/etc/ld.so.cache: el formato nuevo («glibc-ld.so.cache1.1») y el viejo («ld.so-1.7.0») con su número de
    bibliotecas coherente con el tamaño."""
    if head.startswith(b"glibc-ld.so.cache1.1") and len(head) >= 28:
        n = struct.unpack_from("<I", head, 20)[0]
        return n < 1 << 20 and (size is None or 48 + n * 24 <= size)
    if head.startswith(b"ld.so-1.7.0") and len(head) >= 16:
        n = struct.unpack_from("<I", head, 12)[0]
        return n < 1 << 20 and (size is None or 16 + n * 12 <= size)
    return False


def _luks_ok(head: bytes) -> bool:
    if len(head) < 48 or head[4:6] != b"\xba\xbe" or head[6:8] not in (b"\x00\x01", b"\x00\x02"):
        return False
    name = head[8:40].split(b"\0", 1)[0]
    return bool(name) and all(32 < c < 127 for c in name)


def _hdf5_ok(head: bytes) -> bool:
    return len(head) >= 9 and head[:8] == b"\x89HDF\r\n\x1a\n" and head[8] in (0, 1, 2, 3)


def _rest_not_random(head: bytes, skip: int) -> bool:
    rest = head[skip:]
    return len(rest) < MIN_SAMPLE_BYTES // 2 or entropy(rest) < SYSTEM_ENTROPY_MIN


def system_magic_ok(head: bytes, path: str, size: int | None = None) -> bool | None:
    """¿La firma de SYSTEM_MAGIC con la que empieza `head` se sostiene? None si no empieza por ninguna."""
    if size is None:
        try:
            size = os.stat(path).st_size
        except OSError:
            size = None
    if head.startswith(b"\x30\x82"):
        return _der_ok(head, size)
    if head.startswith(b"\x5d\x00\x00"):
        return _lzma_alone_ok(head)
    if head.startswith(b"TZif"):
        return _tzif_ok(head, size)
    if head.startswith((b"070701", b"070702")):
        return _cpio_ok(head)
    if head.startswith(b"\xfe\xed\xfe\xed"):
        return _jks_ok(head)
    if head.startswith(b"hsqs"):
        return _squashfs_ok(head)
    if head.startswith(b"KSLPHHRH"):
        return _hwdb_ok(head, size)
    if head.startswith((b"\x8c\xff\x7c\xf9", b"\x8a\xff\x7c\xf9")):
        return _selinux_ok(head)
    if head.startswith((b"glibc-ld.so", b"ld.so-")):
        return _ldcache_ok(head, size)
    if head.startswith(b"LUKS"):
        return _luks_ok(head)
    if head.startswith(b"\x89HDF"):
        return _hdf5_ok(head)
    if head.startswith(b"\x02\x21\x4c\x18"):
        return path.startswith("/boot/")      # lz4 antiguo: los initramfs
    for magic in SYSTEM_MAGIC:
        if head.startswith(magic):
            return _rest_not_random(head, len(magic) + 16)
    return None


def _structured(head: bytes, path: str) -> bool | None:
    """Tercera ronda (S15): la cabecera de un formato no basta, también su estructura. True si de verdad es ELF, PE
    (MZ con su «PE»), gzip, zlib o xz (se descomprime un trozo); False si lo dice al principio y no lo es (un prefijo
    \x78\x9c o MZ delante de bytes al azar); None si no es ninguno de esos. zstd y lz4 (sin descompresor en la biblioteca
    estándar) solo valen en /boot (los initramfs)."""
    if head.startswith(b"\x7fELF"):
        return _elf_ok(head) and not path.startswith("/etc/")   # un ELF en /etc no es de ningún paquete
    if head.startswith(b"MZ"):
        return _pe_ok(head) and not path.startswith("/etc/")
    if head.startswith(b"\x1f\x8b"):
        return _inflates(head, 31)
    if head.startswith(ZLIB_HEADERS):
        return _inflates(head, 15)
    if head.startswith(b"\xfd7zXZ\x00"):
        return _unxz(head)
    if head.startswith((b"\x28\xb5\x2f\xfd", b"\x04\x22\x4d\x18")):
        return path.startswith("/boot/")
    return None


def destroyed_system(path: str, head: bytes | None = None) -> bool | None:
    """¿Un fichero del sistema convertido en datos al azar, en ceros o vaciado? True si lo leído (4 KB) es denso como lo
    cifrado o aleatorio sin la cabecera de ningún formato que viva ahí, si es todo ceros (shred -z, dd if=/dev/zero), o
    si es uno de los que no pueden quedar vacíos y está vacío; None si no se sabe (pequeño, ilegible)."""
    if head is None:
        if _kernel_guarded(path):
            return None
        try:
            fd = _open_quiet(path)
        except OSError:
            return None
        try:
            head = os.read(fd, SAMPLE_BYTES)
        except OSError:
            return None
        finally:
            os.close(fd)
    if not head:
        return True if SYSTEM_EMPTY_IS_DESTROYED.match(path) else None
    if len(head) >= ZEROS_MIN and head.count(0) * 100 >= len(head) * 99:
        return True   # ceros (shred -z, dd if=/dev/zero), también con un byte suelto entre ellos (tercera ronda, S15)
    if len(head) < MIN_SAMPLE_BYTES:
        return None
    if _repeating(head):
        return True   # un patrón fijo (b"A" * 4096, un bloque de 16 bytes repetido): ningún fichero del sistema es eso
    shape = _structured(head, path)
    if shape is True:
        return False
    if shape is None:
        magic = system_magic_ok(head, path)   # L1-6: una firma corta solo vale con su estructura
        if magic is True:
            return False
        if magic is None and (known_format(head) or _openpgp(head) or b"HdrS" in head[0x200:0x210]):
            return False
    text = sum(32 <= b < 127 or b in (9, 10, 13) for b in head) / len(head)
    if text >= HEAD_TEXT_MAX:
        return False
    return True if entropy(head) >= SYSTEM_ENTROPY_MIN else None


def parse_fid(data: bytes) -> list[tuple[int, int, bytes | None, bytes | None]]:
    """(máscara, pid, directorio, nombre) de cada evento de un grupo con FAN_REPORT_FID: el directorio es el fsid y el
    file_handle del registro FID/DFID (lo que identifica al directorio); el nombre, si el grupo lo pide (≥ 5.9)."""
    out, off = [], 0
    while off + _EVENT.size <= len(data):
        length, version, _, metadata_len, mask, _fd, pid = _EVENT.unpack_from(data, off)
        if (version != FANOTIFY_METADATA_VERSION or metadata_len < _EVENT.size or length < metadata_len
                or off + length > len(data)):
            break
        info, p, key, name = data[off + metadata_len:off + length], 0, None, None
        while p + 4 <= len(info):
            itype, _pad, ilen = struct.unpack_from("=BBH", info, p)
            if ilen < 4 or p + ilen > len(info):
                break
            if itype in (1, 2, 3) and key is None and ilen >= 20:
                hbytes = struct.unpack_from("=I", info, p + 12)[0]
                key = bytes(info[p + 4:p + 12]) + bytes(info[p + 12:p + 20 + hbytes])
                if itype == 2:
                    name = bytes(info[p + 20 + hbytes:p + ilen]).split(b"\0", 1)[0] or None
            p += ilen
        out.append((mask, pid, key, name))
        off += length
    return out


DELETE_BUCKET_S = 5.0
FLAGGED_MAX = 4096
# 0.1.2 · lim-kernel (L1-6): el presupuesto lento. Un borrador que va despacio (menos de 40 en 20 s) no cruzaba nunca la
# ventana corta. Cada clave lleva además una cuenta que decae a la mitad cada SLOW_HALF_S: borrar a un ritmo sostenido de
# unos 2-3 ficheros por minuto (o 200 de golpe en una hora) la lleva a SLOW_MIN, y desde ahí se juzga igual que lo
# rápido (los mismos directorios, las mismas clases, el mismo congelar). Por debajo de eso, borrar un millón de ficheros
# llevaría años: las copias llegan antes.
SLOW_HALF_S = 3600.0
SLOW_MIN = 200
SLOW_DIRS_MAX = 32
BUCKET_DIRS_MAX = DELETE_MIN  # los directorios que se apuntan, con su cuenta, en cada cubo de la ventana


GIT_CLEARS = {"clean", "rm"}   # las órdenes de git que borran ficheros porque alguien lo pide
GIT_VALUED = {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env"}
GIT_PACKS_MAX = 64
_LOOSE = re.compile(r"[0-9a-f]{38}(?:[0-9a-f]{24})?")   # SHA-1 o SHA-256, sin los dos del directorio


def git_command(argv: list[str]) -> str:
    """La orden de git de esa línea (`git -C /etc gc --auto` → «gc»), saltando sus opciones generales; «» si no hay."""
    i = 1
    while i < len(argv) and argv[i].startswith("-"):
        i += 2 if argv[i] in GIT_VALUED else 1
    return argv[i] if i < len(argv) else ""


GIT_RUNS_MAX = 256
_git_runs: collections.OrderedDict = collections.OrderedDict()   # pid -> {"exe", "command", "start", "proc", "ended"}


def observe_exec(pid: int, proc: str = "/proc") -> None:
    """Del hilo del conector, por cada exec: se apunta el git que arranca, porque `git prune` acaba antes de que se lean
    sus borrados. Solo si el fichero que corre es el que este servidor tiene en esa ruta."""
    from arx.modules import born, exeid
    _git_runs.pop(pid, None)   # ese pid ya es otra cosa
    try:
        exe = os.readlink(f"{proc}/{pid}/exe")
    except OSError:
        return
    if not exe.endswith("/git") or exeid.of(pid, exe, proc) != exeid.SAME:
        return
    command = git_command(_read(f"{proc}/{pid}/cmdline", 4096).split("\0"))
    if not command or command in GIT_CLEARS:
        return
    while len(_git_runs) >= GIT_RUNS_MAX:
        _git_runs.popitem(last=False)
    _git_runs[pid] = {"exe": exe, "command": command, "start": born._start_ticks(pid, proc), "proc": proc, "ended": None}


def observe_exit(pid: int) -> None:
    run = _git_runs.get(pid)
    if run is not None:
        run["ended"] = time.monotonic()


def git_run(pid: int) -> dict | None:
    """El git apuntado con ese pid, si acaba de acabar. Su final lo dice el conector o, si ese aviso no llegó, que el
    proceso ya no esté."""
    from arx.modules import born
    run = _git_runs.get(pid)
    if run is None:
        return None
    if run["ended"] is None:
        now = born._start_ticks(pid, run["proc"])
        if now is None:
            run["ended"] = time.monotonic()
        elif run["start"] is not None and now != run["start"]:
            _git_runs.pop(pid, None)   # el mismo número, otro proceso
            return None
    if run["ended"] is not None and time.monotonic() - run["ended"] > PROC_TTL_S:
        return None
    return run


def git_objects(path: str) -> str:
    """El almacén de objetos de un repositorio (`objects/`, con su HEAD y su config al lado) en el que está ese
    directorio; «» si en ninguno."""
    from arx.modules import fusefence
    parts = path.split("/")
    for i, name in enumerate(parts):
        if name == "objects" and i > 1:
            found = [fusefence.safe_stat("/".join([*parts[:i], f])) for f in ("HEAD", "config")]
            if all(st and stat.S_ISREG(st.st_mode) for st in found):
                return "/".join(parts[:i + 1])
    return ""


def git_indexes(objects: str) -> list[int]:
    """Los índices de los packs de ese almacén, abiertos: los cierra quien los pide."""
    from arx.modules import fusefence
    where, fds = objects + "/pack", []
    try:
        names = [] if fusefence.risky(where) else sorted(n for n in os.listdir(where) if n.endswith(".idx"))
        if len(names) > GIT_PACKS_MAX:   # los últimos escritos: lo que se borra ahora acaba de entrar en uno
            names.sort(key=lambda n: -os.lstat(f"{where}/{n}").st_mtime)
    except OSError:
        names = []
    for n in names[:GIT_PACKS_MAX]:
        pack = fusefence.safe_stat(f"{where}/{n[:-4]}.pack")
        fd = fusefence.safe_open(f"{where}/{n}") if pack and stat.S_ISREG(pack.st_mode) else None
        if fd is not None:
            fds.append(fd)
    return fds


def in_index(fd: int, oid: bytes) -> bool:
    """¿Tiene ese índice de pack (versión 2: gitformat-pack(5)) ese objeto? Búsqueda binaria, sin cargarlo."""
    try:
        head = os.pread(fd, 8 + 1024, 0)
        if len(head) != 1032 or head[:8] != b"\xfftOc\0\0\0\2":
            return False
        fan = struct.unpack(">256I", head[8:])
        lo, hi = fan[oid[0] - 1] if oid[0] else 0, fan[oid[0]]
        while lo < hi:
            mid = (lo + hi) // 2
            got = os.pread(fd, len(oid), 1032 + mid * len(oid))
            if got == oid:
                return True
            lo, hi = (mid + 1, hi) if got < oid else (lo, mid)
    except OSError:
        pass
    return False


class Deletes:
    """Borrados por clave (proceso, y además su sesión o cgroup y su cuenta: `xargs -n39 rm` reparte el trabajo en
    procesos de 39) en una ventana de DELETE_WINDOW_S, con contadores O(1) en cubos de DELETE_BUCKET_S (revisión 0.1.2,
    O4: antes se rehacían listas de hasta 2048 elementos en cada evento, 170 µs). Sin E/S: la usan el vigía y las
    pruebas. `add` devuelve la clave que cruzó el umbral (DELETE_MIN borrados netos en DELETE_DIRS directorios) y sus
    directorios, una vez por COOLDOWN_S; lo ya señalado no hace ningún trabajo (S15/O13: el cooldown, lo primero).
    Neto: lo borrado (DELETE y MOVED_FROM) menos los renombrados DENTRO de las raíces, min(MOVED_FROM, MOVED_TO).
    Tercera ronda (S15): un MOVED_TO que llega de fuera de las raíces (su MOVED_FROM se descarta antes) ya no resta:
    renombrar desde /var/tmp a la carpeta víctima no compensa nada.
    Quien juzga (Watch.judge_deletes) deshace la señal con `reopen` y solo la vuelve a poner (`flag`) si hubo aviso: sin él
    se sigue contando y se juzga otra vez a los DELETE_MIN siguientes (`hold`); lo reconocido se descuenta (`forget`)."""

    def __init__(self, now=time.monotonic):
        self.now = now
        self.by: collections.OrderedDict[str, collections.deque] = collections.OrderedDict()
        self.flagged: collections.OrderedDict[str, float] = collections.OrderedDict()
        self._dirs: dict[str, set] = {}   # la unión de directorios de la ventana, mientras no cambie
        self._tot: dict[str, list] = {}   # [borrados, salidas por renombrado, llegadas] de la ventana, al día
        # L1-6: [instante, borrados, salidas, llegadas (las tres con decaimiento), {directorio: [borrados, salidas, instante]},
        # el primer evento] por clave
        self.slow: collections.OrderedDict[str, list] = collections.OrderedDict()
        self.wait: collections.OrderedDict[str, int] = collections.OrderedDict()   # borrados que faltan para volver a juzgar
        self._hit: tuple | None = None    # (clave que cruzó, {clave: (señal que tenía, su cuenta lenta, su espera)}) del último cruce

    def _slow(self, key: str, t: float, gone: bool, moved_from: bool, dirkey: bytes) -> tuple[str, set] | None:
        """El presupuesto lento de una clave (ver SLOW_MIN): decae, suma y dice si cruzó."""
        st = self.slow.get(key)
        if st is None:
            st = self.slow[key] = [t, 0.0, 0.0, 0.0, {}, t]
            while len(self.slow) > MAX_TRACKED * 3:
                self.slow.popitem(last=False)
        else:
            self.slow.move_to_end(key)
            k = 0.5 ** (max(0.0, t - st[0]) / SLOW_HALF_S)
            st[1] *= k
            st[2] *= k
            st[3] *= k
            st[0] = t
            if st[1] < 1.0:
                st[4].clear()
                st[5] = t
        if gone:
            st[1] += 1.0
            if moved_from:
                st[2] += 1.0
            c = st[4].get(dirkey)
            if c is None and len(st[4]) < SLOW_DIRS_MAX:
                c = st[4][dirkey] = [0.0, 0.0, t]
            if c is not None:
                k = 0.5 ** (max(0.0, t - c[2]) / SLOW_HALF_S)
                c[:] = [c[0] * k + 1.0, c[1] * k + (1.0 if moved_from else 0.0), t]
        else:
            st[3] += 1.0
        if gone and st[1] - min(st[2], st[3]) >= SLOW_MIN and len(st[4]) >= DELETE_DIRS:
            return key, set(st[4])
        return None

    def first_at(self, key: str) -> float | None:
        """Cuándo (en el reloj de `now`) empezó lo que cuenta la ventana de esa clave: su primer cubo o, sin ventana, el primer
        evento de su cuenta lenta. None si nada."""
        q = self.by.get(key)
        if q:
            return q[0][5] if len(q[0]) > 5 else q[0][0] * DELETE_BUCKET_S
        st = self.slow.get(key)
        return st[5] if st else None

    def slow_net(self, key: str) -> int:
        st = self.slow.get(key)
        return int(st[1] - min(st[2], st[3])) if st else 0

    def forget_unlisted(self, keys, own: str) -> None:
        """Descuenta de la cuenta lenta de esas claves lo que `own`, la del proceso, sumó en directorios que ya no cupieron en su
        lista (SLOW_DIRS_MAX): no se sabe cuáles eran, y no se le cargan a los que quedan."""
        st = self.slow.get(own)
        if st is None:
            return
        rest = [max(0.0, st[i + 1] - sum(c[i] * 0.5 ** (max(0.0, st[0] - c[2]) / SLOW_HALF_S) for c in st[4].values()))
                for i in (0, 1)]
        for key in {own, *keys}:
            x = self.slow.get(key)
            if x is not None:
                x[1], x[2], x[3] = max(0.0, x[1] - rest[0]), max(0.0, x[2] - rest[1]), max(0.0, x[3] - rest[1])

    def _bucket(self, key: str, t: float) -> collections.deque:
        q = self.by.get(key)
        if q is None:
            q = self.by[key] = collections.deque()
            self._tot[key] = [0, 0, 0]
            while len(self.by) > MAX_TRACKED * 3:
                old = self.by.popitem(last=False)[0]
                self._dirs.pop(old, None)
                self._tot.pop(old, None)
        else:
            self.by.move_to_end(key)
        slot = int(t // DELETE_BUCKET_S)
        if not q or q[-1][0] != slot:
            q.append([slot, 0, 0, 0, {}, t])   # {directorio: [borrados, salidas]}; t: el primer evento (first_at)
            while q and (slot - q[0][0]) * DELETE_BUCKET_S >= DELETE_WINDOW_S:
                x = q.popleft()
                tot = self._tot[key]
                tot[0] -= x[1]
                tot[1] -= x[2]
                tot[2] -= x[3]
            self._dirs.pop(key, None)
        return q

    def net(self, key: str) -> int:
        tot = self._tot.get(key)
        return tot[0] - min(tot[1], tot[2]) if tot else 0

    def flag(self, keys) -> None:
        """Señaladas: durante COOLDOWN_S no hacen ningún trabajo."""
        t = self.now()
        for key in keys:
            self.flagged[key] = t
            self.flagged.move_to_end(key)
            self.slow.pop(key, None)
            self.wait.pop(key, None)
        while len(self.flagged) > FLAGGED_MAX:
            self.flagged.popitem(last=False)

    def reopen(self, via: str) -> tuple:
        """Deshace la señal del último cruce de esa clave, con su cuenta lenta y su espera, y dice las claves que señaló."""
        hit, self._hit = self._hit, None
        if hit is None or hit[0] != via:
            return ()
        for key, (flag, slow, wait) in hit[1].items():
            if flag is None:
                self.flagged.pop(key, None)
            else:
                self.flagged[key] = flag
            if slow is not None:
                self.slow[key] = slow
            if wait is not None:
                self.wait[key] = wait      # las otras claves siguen esperando lo suyo: no se juzga una por borrado
        return tuple(hit[1])

    def hold(self, keys, via: str, dirkeys) -> None:
        """Juzgado sin aviso: `via`, y las otras claves del mismo cruce que no tienen más directorios que esos, se juzgan otra vez
        tras DELETE_MIN borrados más. Lo contado sigue contando."""
        for key in keys:
            dirs = {d for x in self.by.get(key, ()) for d in x[4]}
            fast = self.net(key) >= DELETE_MIN and len(dirs) >= DELETE_DIRS
            if not (fast or self.slow_net(key) >= SLOW_MIN) or key != via and not dirs <= dirkeys:
                continue                           # por debajo del umbral ya no hay nada que esperar
            self.wait[key] = DELETE_MIN
            self.wait.move_to_end(key)
        while len(self.wait) > MAX_TRACKED * 3:
            self.wait.popitem(last=False)

    def forget(self, keys, via: str, dirkeys) -> None:
        """Descuenta de esas claves lo que `via` borró en esos directorios."""
        for key in sorted(keys, key=lambda k: k == via):       # `via`, la última: las otras se descuentan según ella
            mine = {x[0]: x[4] for x in self.by.get(via, ())}
            for b in self.by.get(key, ()):
                for d in dirkeys:
                    c, m = b[4].get(d), mine.get(b[0], {}).get(d)
                    if not c or not m:
                        continue
                    gone, out = min(c[0], m[0]), min(c[1], m[1])
                    back = min(out, b[3])
                    c[0], c[1] = c[0] - gone, c[1] - out
                    if c[0] <= 0:
                        del b[4][d]
                    tot = self._tot[key]
                    for i, x in enumerate((gone, out, back)):
                        b[i + 1] -= x
                        tot[i] -= x
            self._dirs.pop(key, None)
            st, ref = self.slow.get(key), (self.slow.get(via) or [0, 0, 0, 0, {}])[4]
            for d in dirkeys if st else ():
                c, m = st[4].get(d), ref.get(d)
                if not c or not m:
                    continue
                now = [x * 0.5 ** (max(0.0, st[0] - c[2]) / SLOW_HALF_S) for x in c[:2]]
                part = min(1.0, m[0] / c[0]) if c[0] else 1.0
                gone, out = now[0] * part, now[1] * part
                st[1], st[2], st[3] = max(0.0, st[1] - gone), max(0.0, st[2] - out), max(0.0, st[3] - out)
                if part >= 1.0:
                    del st[4][d]
                else:
                    c[:] = [now[0] - gone, now[1] - out, st[0]]

    def add(self, keys, mask: int, dirkey: bytes | None) -> tuple[str, set] | None:
        if dirkey is None or mask & FAN_ONDIR:
            return None
        t = self.now()
        gone = bool(mask & (FAN_DELETE | FAN_MOVED_FROM))
        hit = None
        for key in keys:
            if t - self.flagged.get(key, -1e18) < COOLDOWN_S:
                continue
            q = self._bucket(key, t)
            b = q[-1]
            # lo que de verdad desaparece: un renombrado (MOVED_FROM + MOVED_TO) suma lo mismo a los dos lados, así que
            # intercalar uno cada 9 borrados ya no tapa nada (S15); un `mv` de un árbol entero se queda en cero
            tot = self._tot[key]
            if gone:
                b[1] += 1
                tot[0] += 1
                if mask & FAN_MOVED_FROM:
                    b[2] += 1
                    tot[1] += 1
                c = b[4].get(dirkey)
                if c is None and len(b[4]) < BUCKET_DIRS_MAX:
                    c = b[4][dirkey] = [0, 0]
                    self._dirs.pop(key, None)
                if c is not None:
                    c[0] += 1
                    c[1] += bool(mask & FAN_MOVED_FROM)
            else:
                b[3] += 1
                tot[2] += 1
            slow = self._slow(key, t, gone, bool(mask & FAN_MOVED_FROM), dirkey)
            wait = self.wait.get(key)
            if wait is not None and gone:
                wait -= 1
                if wait > 0:
                    self.wait[key] = wait
                else:
                    del self.wait[key]
            if wait:
                continue
            if hit is None and slow is not None:
                hit = (*slow, "slow")
            if not gone or hit is not None or tot[0] - min(tot[1], tot[2]) < DELETE_MIN:
                continue
            dirs = self._dirs.get(key)
            if dirs is None:
                dirs = self._dirs[key] = set().union(*(x[4] for x in q))
            if len(dirs) >= DELETE_DIRS:
                hit = (key, dirs)
        if hit:
            self._hit = (hit[0], {key: (self.flagged.get(key), self.slow.get(key), self.wait.get(key)) for key in keys})
            self.flag(keys)   # lo mismo, contado por el proceso, la sesión y la cuenta: un solo aviso
        return hit


_TRANSIENT = re.compile(r"(?:^|/)run-[A-Za-z0-9_.-]+\.(?:service|scope)(?:/|$)")


def _writable(exe: str) -> bool:
    """¿Lo puede cambiar alguien que no es root (el fichero o su directorio)?"""
    try:
        st, dst = os.stat(exe), os.stat(os.path.dirname(exe) or "/")
    except OSError:
        return False
    return st.st_uid != 0 or bool(st.st_mode & 0o022) or dst.st_uid != 0 or \
        bool(dst.st_mode & 0o002 and not dst.st_mode & 0o1000)


def _in_a_container(cgroup: str) -> bool:
    return bool(re.search(r"(?:docker|libpod|crio|containerd|lxc|machine\.slice|kubepods)", cgroup))


def shared_trees(roots) -> list[str]:
    """Lo que se comparte entre cuentas por diseño (Samba, NFS): borrar ahí lo de otro no es «datos de otra cuenta»."""
    return [p for p in samba_paths() + nfs_exports() if p.startswith("/")]


def _session_class(lu: int | None, pid: int | None = None, cgroup: str | None = None) -> str:
    """admin / nonadmin (comprobado) / unknown / service, como lo decide el núcleo (privwatch.session_class): también
    una sesión que se hizo root con un su/sudo autenticado es de administración (tercera ronda, S6). `cgroup`: el de
    un proceso que ya terminó."""
    try:
        from arx.modules import privwatch
        return privwatch.session_class(pid, lu) if cgroup is None else privwatch.session_class(pid, lu, cgroup=cgroup)
    except Exception:  # noqa: BLE001
        return "service" if lu is None else "unknown"


def tree_of(path: str, roots) -> str:
    """El árbol de una raíz de datos al que pertenece una ruta: /home/ana, /srv/web, /var/www/tienda."""
    for r in sorted(roots, key=len, reverse=True):
        if path == r:
            return r
        if path.startswith(r.rstrip("/") + "/"):
            return r.rstrip("/") + "/" + path[len(r.rstrip("/")) + 1:].split("/")[0]
    return path


# ── el vigía ─────────────────────────────────────────────────────────────────
def parse(data: bytes) -> list[tuple[int, int, int]]:
    out, off = [], 0
    while off + _EVENT.size <= len(data):
        length, version, _, metadata_len, mask, fd, pid = _EVENT.unpack_from(data, off)
        if (version != FANOTIFY_METADATA_VERSION or metadata_len < _EVENT.size or length < metadata_len
                or off + length > len(data)):
            break
        out.append((mask, fd, pid))
        off += length
    return out


def under(path: str, roots: list[str]) -> bool:
    return any(path == r or path.startswith(r + "/") for r in roots)


def set_known(items) -> None:
    global _known
    _known = set(items or ())


def take() -> list[dict]:
    with _lock:
        out, _pending[:] = list(_pending), []
    flush_touched()
    return out


def _touched_path():
    from arx import config
    return config.state_dir() / "ransomware-touched.json"


def start_touched(keys, since: float, paths: list[str], beside=()) -> str:
    """Abre la lista de lo tocado por un cifrador recién señalado (sus claves de pid y de sesión la siguen). Si alguna de ellas
    ya tiene la suya, de hace nada, es el mismo caso visto por otro lado (el gate y el vigía): se completa esa. `beside`: claves que solo sirven
    para eso (una sesión entera escribe más cosas que las del caso: no la siguen)."""
    import hashlib
    keys, beside = {k for k in keys if k}, set(beside)
    with _lock:
        same = [_touched_by.get(k) for k in sorted(keys | beside)] + [_touched_near.get(k) for k in sorted(keys)]
        ref = next((r for r in same if r in _touched and since <= _touched[r]["at"] + COOLDOWN_S), None)
        if ref is None:
            ref = hashlib.sha256(f"{sorted(keys)}|{since}".encode()).hexdigest()[:12]
            _touched[ref] = {"since": since, "paths": [], "at": time.time()}
        e = _touched[ref]
        e["since"], e["at"], before = min(e["since"], since), time.time(), set(e["paths"])
        e["paths"] = list(dict.fromkeys([*e["paths"], *paths]))[:TOUCHED_MAX]
        if not before.issuperset(paths):
            e["grew"] = e["at"]
        _touched_by.update(dict.fromkeys(keys, ref))
        _touched_near.update(dict.fromkeys(beside, ref))
    return ref


def note_touched(key: str, path: str) -> None:
    ref = _touched_by.get(key)
    if not ref:
        return
    e = _touched.get(ref)
    if not e or time.time() - e["at"] > TOUCHED_FOR_S:
        _touched_by.pop(key, None)
        return
    if not e["paths"] or e["paths"][-1] != path:
        e["grew"] = time.time()
        if len(e["paths"]) < TOUCHED_MAX:
            e["paths"].append(path)


def note_bare(key: str, n: int | None) -> None:
    """Del trabajo `key`, cuántos ficheros se fueron sin copia y no están en la lista: el total hasta ahora."""
    with _lock:
        e = _touched.get(_touched_by.get(key) or "")
        if e and isinstance(n, int) and n > e.setdefault("bare", {}).get(key, 0):
            e["bare"][key], e["grew"] = n, time.time()


def _more_of(e: dict) -> dict:
    """Cuándo creció la lista por última vez (`grew`) y cuántos se fueron sin copia y no están en ella (`bare`)."""
    bare = sum((e.get("bare") or {}).values())
    return {**({"grew": e["grew"]} if e.get("grew") else {}), **({"bare": bare} if bare else {})}


@serialized("ransomware_touched", soft=True)
def flush_touched() -> None:
    from arx import config
    with _lock:
        if not _touched:
            return
        saved = config.read_json(_touched_path(), {}) or {}
        for ref, e in _touched.items():
            saved[ref] = {"since": e["since"], "paths": list(dict.fromkeys(e["paths"]))[:TOUCHED_MAX], "at": e["at"],
                          **_more_of(e)}
        for ref in sorted(saved, key=lambda r: saved[r].get("at") or 0)[:-TOUCHED_KEEP]:
            saved.pop(ref, None)
        for ref in [r for r, e in _touched.items() if time.time() - e["at"] > TOUCHED_FOR_S]:
            _touched.pop(ref, None)
        for by in (_touched_by, _touched_near):
            for k in [k for k, ref in by.items() if ref not in _touched]:
                by.pop(k, None)
        config.write_json(_touched_path(), saved, soft=True)


def touched(ref: str) -> dict:
    """{since, paths, grew, bare} de lo que tocó el cifrador de esa referencia (de memoria o del estado)."""
    from arx import config
    if not ref:
        return {}
    e = _touched.get(ref)
    if e:
        return {"since": e["since"], "paths": list(e["paths"]), **_more_of(e)}
    return (config.read_json(_touched_path(), {}) or {}).get(ref) or {}


def finding_of(info: dict, paths: list[str], judged: dict, frozen: bool | None = None, touched_ref: str | None = None,
               since: float | None = None) -> dict:
    exe = info.get("exe") or "?"
    unit = info.get("unit") or ""
    dirs = len({os.path.dirname(p) for p in paths})
    n = len(set(paths))
    if judged.get("destroyed"):
        detail = tr("ransomware: {exe} (pid {pid}) destroyed {n} file(s) in {s} s: they no longer start like their "
                    "format (the encryption starts at the beginning of the file){bait}", exe=exe, pid=info.get("pid"),
                    n=judged["destroyed"], s=int(DESTROYED_WINDOW_S),
                    bait=tr(", after opening a bait file") if judged.get("canary") else "")
    else:
        detail = tr("mass encryption of data: {exe} (pid {pid}) rewrote {n} files in {d} directories in {s} s; "
                    "{e} of {k} sampled look encrypted", exe=exe, pid=info.get("pid"), n=n, d=dirs, s=int(WINDOW_S),
                    e=judged["encrypted"], k=judged["sampled"])
    if judged.get("new_ext"):
        detail += tr(" · new extension {x}", x=judged["new_ext"])
    target = {k: info[k] for k in ("pid", "start", "exe", "unit", "uid", "cgroup", "attribution") if k in info}
    if info.get("attribution"):
        detail += " · ⚠ " + str(info["attribution"])
    target.update(path=paths[-1], count=n, dirs=dirs, ext=judged.get("new_ext"))
    if touched_ref:
        target.update(touched=touched_ref, since=since)
    for k in ("stopped", "family", "scope", "scope_frozen"):
        if k in info:
            target[k] = info[k]
    return {"kind": "ransomware", "sev": "crit", "set": "bulk_writers", "item": f"{unit or '-'}|{exe}",
            "fp_key": f"ransomware|{unit}|{exe}", "detail": detail, "harm": True, "target": target,
            "why": tr("many of your files rewritten at once with content that looks encrypted: this is what ransomware "
                      "does; every second counts")}


# FP (podman sin root): el almacén de capas del motor de contenedores sin root, por quién lo borra y por lo que es
DOCKER_ENGINES = ("dockerd", "containerd")        # Docker sin root (dockerd-rootless): los dos corren con el uid de la cuenta
# las carpetas internas de containers/storage (no los volúmenes: son datos de la persona) y la marca de que lo es
STORE_INNER = ("overlay", "overlay-layers", "overlay-images", "overlay-containers", "vfs", "vfs-layers", "vfs-images",
               "vfs-containers", "libpod")
STORE_INDEX = b"layers.json"
STORE_INDEXES = ("overlay-layers", "vfs-layers")
STORE_FORM = tuple(f"{d}/{STORE_INDEX.decode()}" for d in STORE_INDEXES)
DOCKER_INNER = ("overlay2", "fuse-overlayfs", "vfs", "image", "containers", "buildkit", "containerd", "network", "tmp")
DOCKER_FORM = ("engine-id", "network/files/local-kv.db", "containerd/daemon/io.containerd.metadata.v1.bolt/meta.db")
STORES_MAX = 64
STORE_SEEN_S = 3600.0         # lo que vale haber visto el índice de un almacén que ya no está
SUBUID = "/etc/subuid"
STORAGE_CONF = ("/etc/containers/storage.conf", "/usr/share/containers/storage.conf")
DOCKER_CONF = "/etc/docker/daemon.json"
_STORE_PATH = re.compile(r"""^\s*(rootless_storage_path|graphroot)\s*=\s*(?:"([^"\\]+)"|'([^']+)')\s*(?:#.*)?$""")
_REMAPPED = re.compile(r"[0-9]+\.[0-9]+", re.ASCII)   # con userns-remap, Docker guarda en <data-root>/<uid>.<gid>


def _declared_docker() -> list[str]:
    """Dónde dice root que guarda el Docker del sistema (data-root de daemon.json; `graph`, su nombre de antes), y dentro, el
    almacén de cada reparto de identidades. Solo de un fichero que nadie más que root pueda cambiar."""
    from arx.modules import secretreads
    try:
        if not secretreads._only_root(DOCKER_CONF):
            return []
        with open(DOCKER_CONF, encoding="utf-8", errors="replace", newline="\n") as f:
            conf = json.loads(f.read(1 << 18))
    except (OSError, ValueError, RecursionError):
        return []
    path = (conf.get("data-root") or conf.get("graph")) if isinstance(conf, dict) else None
    if not isinstance(path, str) or not path.startswith("/") or "\0" in path or os.path.normpath(path).strip("/") == "":
        return []
    path = os.path.normpath(path)
    try:
        with os.scandir(path) as it:
            inside = [e.path for e in itertools.islice(it, 256) if _REMAPPED.fullmatch(e.name)]
    except OSError:
        inside = []
    return [path, *sorted(inside)]


def _declared_stores(uid: int) -> list[str]:
    """Dónde dice root en storage.conf que van los almacenes: el del motor de root (graphroot, si `uid` es 0) o los de las
    cuentas sin root (rootless_storage_path), con $HOME, $USER y $UID de esa cuenta según el sistema, nunca según su entorno.
    Solo de un fichero que nadie más que root pueda cambiar."""
    import pwd
    from arx.modules import secretreads
    out: list[str] = []
    key = "graphroot" if uid == 0 else "rootless_storage_path"
    conf = next((c for c in STORAGE_CONF if os.path.lexists(c)), None)   # el de /etc tapa al del paquete, como hace el motor
    for conf in [conf] if conf else []:
        try:
            if not secretreads._only_root(conf):
                continue
            with open(conf, encoding="utf-8", errors="replace", newline="\n") as f:
                text = f.read(1 << 18)
            who = pwd.getpwuid(uid)
        except (OSError, KeyError, OverflowError, TypeError):
            continue
        table = ""
        for line in text.split("\n"):
            if line.lstrip().startswith("["):
                table = line.split("#", 1)[0].strip()[1:].removesuffix("]").strip().strip("\"'")
                continue
            m = _STORE_PATH.match(line) if table == "storage" else None
            if not m or m[1] != key:
                continue
            known = {"HOME": who.pw_dir, "USER": who.pw_name, "UID": str(uid)}
            path = re.sub(r"\$(?:\{(\w+)\}|(\w+))", lambda v: known.get(v[1] or v[2], v[0]), m[2] or m[3])
            if path.startswith("/") and "$" not in path and os.path.normpath(path) != "/":
                out.append(os.path.normpath(path))
    return list(dict.fromkeys(out))


def _by_root_links(path: str) -> str | None:
    """La ruta de verdad, si los enlaces por los que pasa los puso root; None si alguno es de otro."""
    at = ""
    for part in path.strip("/").split("/"):
        at += "/" + part
        try:
            st = os.lstat(at)
        except OSError:
            break
        if stat.S_ISLNK(st.st_mode) and st.st_uid != 0:
            return None
    return os.path.realpath(path)


def _engine_inner(uid: int, stores=None, docker: bool = False) -> list[str]:
    """Las carpetas internas de sus almacenes (_engine_places), todas juntas."""
    return [d for _graph, inner in _engine_places(uid, stores, docker) for d in inner]


def _engine_places(uid: int, stores=None, docker: bool = False) -> list[tuple[str, list[str]]]:
    """[(almacén, sus carpetas internas)]: las carpetas internas del almacén del motor sin root de esa cuenta: las de containers/storage en su sitio de
    siempre (~/.local/share/containers/storage, con su caché) o en el que declara root (_declared_stores), si son suyas y
    el almacén tiene su forma (el layers.json de sus capas). El graphroot de su propio storage.conf lo escribe la cuenta: no
    cuenta. `stores`: los almacenes cuyo índice se vio cambiar hace poco, con su dueño (Watch._store_seen): valen para uno que
    ya no está. `docker`: las de Docker sin root, en ~/.local/share/docker. Del motor de root (uid 0), solo donde lo declara un
    fichero de root: data-root de daemon.json (_declared_docker) o graphroot de storage.conf; su sitio de siempre no está entre
    los datos que se vigilan. [] si no hay."""
    import pwd
    try:
        home = pwd.getpwuid(uid).pw_dir
    except (KeyError, OverflowError, TypeError):
        return []
    if docker and uid == 0:
        roots = [g for g in (_by_root_links(p) for p in _declared_docker()) if g and _owned(g, 0, False)]
        formed = any(os.path.isfile(os.path.join(g, f)) for g in roots for f in DOCKER_FORM)
        return [(g, [os.path.join(g, d) for d in DOCKER_INNER]) for g in roots] if formed else []
    if docker:
        graph = (_by_root_links(os.path.join(home, ".local", "share", "docker")) or "") if home.startswith("/") else ""
        if not graph or not _owned(graph, uid, False) or not any(os.path.isfile(os.path.join(graph, f)) for f in DOCKER_FORM):
            return []
        return [(graph, [os.path.join(graph, d) for d in DOCKER_INNER])]
    places = [(p, "") for p in _declared_stores(uid)]
    if home.startswith("/") and uid != 0:
        data = os.path.join(home, ".local", "share", "containers")
        places.append((os.path.join(data, "storage"), data))
    out: list[tuple[str, list[str]]] = []
    for graph, data in places:
        graph, data = _by_root_links(graph) or "", (_by_root_links(data) or "") if data else ""
        at, owner = (stores or {}).get(graph) or (None, None)
        seen = at is not None and time.monotonic() - at < STORE_SEEN_S and owner == uid
        if not graph or not all(_owned(p, uid, seen) for p in (graph, data) if p):
            continue
        if not (seen or any(os.path.isfile(os.path.join(graph, f)) for f in STORE_FORM)):
            continue
        out.append((graph, [os.path.join(graph, d) for d in STORE_INNER] + ([os.path.join(data, "cache")] if data else [])))
    return out


def _owned(path: str, uid: int, gone_ok: bool) -> bool:
    try:
        return os.lstat(path).st_uid == uid
    except FileNotFoundError:
        return gone_ok
    except OSError:
        return False


def _subuid_ranges(uid: int) -> list[tuple[int, int]]:
    """[(primero, cuántos)] de los uid subordinados de esa cuenta (/etc/subuid, de root y que solo root escribe): los
    de los ficheros de sus contenedores sin root. [] si no tiene o el fichero no es de fiar."""
    import pwd
    try:
        name = pwd.getpwuid(uid).pw_name
    except (KeyError, OverflowError, TypeError):
        name = None
    try:
        st = os.stat(SUBUID)
        if st.st_uid != 0 or st.st_mode & 0o022:
            return []
        with open(SUBUID, encoding="utf-8", errors="replace", newline="\n") as f:
            text = f.read(1 << 20)
    except OSError:
        return []
    out = []
    for line in text.split("\n"):
        parts = line.strip().split(":")
        if len(parts) != 3 or parts[0] not in {str(uid), name} - {None}:
            continue
        try:
            first, n = int(parts[1]), int(parts[2])
        except ValueError:
            continue
        if first > 0 and n > 0:
            out.append((first, n))
    return out


def _subordinate(owner: int, ranges: list[tuple[int, int]]) -> bool:
    """¿Es `owner` uno de esos uid subordinados, y no el de una cuenta de verdad (un rango mal puesto)?"""
    import pwd
    if not any(first <= owner < first + n for first, n in ranges):
        return False
    try:
        pwd.getpwuid(owner)
    except KeyError:
        return True
    except (OverflowError, TypeError):
        return False
    return False


def _engine_exe(info: dict) -> bool:
    """¿El que borra es el motor de contenedores (CONTAINER_ENGINES) de su paquete, de root o de una cuenta, y el fichero
    que corre es ese, por su inodo? Una ruta que dice /usr/bin/podman puede ser otro fichero montado encima en un
    espacio de montajes de la propia cuenta."""
    exe, uid, ident = str(info.get("exe") or ""), info.get("uid"), info.get("exe_id")
    if os.path.basename(exe) not in CONTAINER_ENGINES or not exe.startswith("/") or not isinstance(uid, int):
        return False
    if not (isinstance(ident, (list, tuple)) and len(ident) == 2):
        return False
    run = (info.get("pid"), info.get("start"), *ident) if all(isinstance(info.get(k), int)
                                                                       for k in ("pid", "start")) else None
    if run in _engines:              # ese mismo proceso, ya comprobado: su fichero puede haberse actualizado desde entonces
        return True
    try:
        st = os.stat(exe)
    except OSError:
        return False
    if [st.st_dev, st.st_ino] != list(ident):
        return False
    from arx.modules import secretreads
    try:
        ok = bool(secretreads._signed(exe))   # de un paquete de un repositorio firmado, y como lo instaló
    except Exception as _err:  # noqa: BLE001 - el gestor de paquetes no contesta: no se exime
        vitals.swallowed("ransomware.engine_exe", _err)
        return False
    if ok and run:
        _engine_known(run)
    return ok


# los motores ya comprobados, mientras viva ese proceso: (pid, nacimiento, disco, inodo). Un paquete que se actualiza cambia el
# fichero del disco y no el que corre: lo que se comprobó al arrancar sigue valiendo para él
ENGINES_MAX = 64
_engines: dict[tuple, None] = {}
_engines_read: list[bool] = [False]


def _engine_alive(run: tuple) -> bool:
    from arx.modules import procring
    st = fusefence.stat_proc_exe(run[0])
    return bool(st) and [st.st_dev, st.st_ino] == list(run[2:]) and (procring._stat(run[0]) or (0, None))[1] == run[1]


def _engine_known(run: tuple) -> None:
    if len(_engines) >= ENGINES_MAX:   # los que ya salieron, primero
        for old in [r for r in list(_engines) if not _engine_alive(r)] or list(_engines)[:1]:
            _engines.pop(old, None)
    _engines[run] = None


def engines_keep(read) -> dict:
    """Lo que el guardián guarda de ellos con el estado de los vigías, para el arranque siguiente de Arx en este mismo arranque del
    equipo; la primera vez, antes, recupera lo que guardó el anterior (`read`) de los que siguen vivos."""
    from arx.modules import actionlog
    boot = actionlog.boot_id()
    if not _engines_read[0]:
        _engines_read[0] = True
        old = (read() or {}).get("engines")
        old = old if isinstance(old, dict) and boot != "?" and old.get("boot") == boot else {}
        run = old.get("run")
        for row in run[:ENGINES_MAX] if isinstance(run, list) else ():
            if isinstance(row, list) and len(row) == 4 and all(isinstance(x, int) for x in row) and _engine_alive(tuple(row)):
                _engine_known(tuple(row))
    return {"boot": boot, "run": [list(r) for r in list(_engines)]}


def meet_engines(limit: int = 4) -> None:
    """Comprueba los motores recién ejecutados (procring) cuando arrancan, con su fichero aún en el disco."""
    from arx.modules import procring
    while procring.engines_run and limit > 0:
        limit -= 1
        _engine_exe(procring.engines_run.popleft())


def engines_running() -> None:
    """Lo mismo con los que ya corrían al empezar."""
    from arx.modules import procring
    for pid in [p for p in os.listdir("/proc") if p.isdigit()]:
        if os.path.basename(procring._exe(int(pid)) or "") in CONTAINER_ENGINES:
            _engine_exe(_proc(int(pid)))


def _owner_of(path: str, seen: dict[str, int]) -> int | None:
    """De quién es ese directorio o, si ya no está, de quién era: lo que se vio mientras se borraba o, sin eso, el del primero
    de encima que sigue ahí, si solo él escribe en él. None si no se sabe."""
    try:
        return os.lstat(path).st_uid
    except FileNotFoundError:
        pass
    except OSError:
        return None
    if path in seen:
        return seen[path]
    while path != "/":
        path = os.path.dirname(path)
        try:
            st = os.lstat(path)
        except FileNotFoundError:
            continue
        except OSError:
            return None
        return None if st.st_mode & 0o022 else st.st_uid
    return None


def engine_store_dirs(info: dict, dirs: list[str], owners: dict[str, int] | None = None, stores=None) -> list[str]:
    """FP (podman sin root): de esos directorios, los del almacén de capas y contenedores del motor sin root de esa
    cuenta, si es él quien borra (_engine_exe): las carpetas internas de su almacén (_engine_places) y, en lo demás del
    mismo almacén, los directorios cuyo dueño es uno de sus uid subordinados (los de las capas), nunca los de su propio
    uid. Los volúmenes son datos: cuentan siempre, como todo lo que hay fuera del almacén, sea de quien sea. Los que se
    devuelven no cuentan en el juicio; lo demás que borre sí, y lo mismo borrado por otro programa, también.
    Del motor de root, solo las carpetas internas del almacén que un fichero de root declara.
    `owners`: el dueño visto de cada directorio mientras se borraba, para los que ya no están; `stores`: _engine_places."""
    if not dirs or not _engine_exe(info):
        return []
    uid = info["uid"]
    places = _engine_places(uid, stores, os.path.basename(info["exe"]) in DOCKER_ENGINES)
    ranges = [] if uid == 0 else None            # los uid subordinados son de las cuentas sin root
    mine = []
    for d in dirs:
        if any(d == v or d.startswith(v + "/") for v in (os.path.join(graph, "volumes") for graph, _ in places)):
            continue
        if any(d == i or d.startswith(i + "/") for _, inner in places for i in inner):
            mine.append(d)
            continue
        if not any(d.startswith(graph + "/") for graph, _ in places):
            continue
        ranges = _subuid_ranges(uid) if ranges is None else ranges
        if not ranges:
            continue
        owner = _owner_of(d, owners or {})
        if owner is not None and owner != uid and _subordinate(owner, ranges):
            mine.append(d)
    return mine


def engine_store_cleanup(info: dict, dirs: list[str]) -> bool:
    """¿Es todo lo de esos directorios el motor limpiando su propio almacén? (engine_store_dirs)"""
    return bool(dirs) and len(engine_store_dirs(info, dirs)) == len(dirs)


class Watch:
    wr_fd, _held_fid, _temps, places = -1, (), (), None     # sin el grupo con identificador (antes de 5.1)
    def __init__(self, roots: list[str], wake=None, enforce=None):
        self.roots = roots
        self.wake = wake
        self.enforce = enforce or (lambda: False)
        self.tracker = Tracker()
        self._destroyed: dict[str, collections.deque] = {}
        self.fd = -1
        self._who: dict[int, tuple[float, dict]] = {}
        self.canary_ids: set[tuple[int, int]] = set()
        self._canary_sig: tuple | None = None
        self._table: list | None = None           # los montajes la última vez que se miró
        self._wanted: list[str] = []              # los discos que se querían marcar la última vez
        self._held: list[tuple[str, int]] = []    # los que se marcaron, y cómo
        self._temp = False                        # ¿marcados los temporales? (`mark_temp`)
        self._temps: list[str] = []               # cuáles
        self.wr_fd = -1                           # el grupo de escrituras con identificador: no retiene ningún montaje
        self._held_fid: list[str] = []            # los discos marcados en él
        self.del_fd = -1                          # 0.1.2 (H7): el grupo de borrados (FAN_REPORT_FID)
        self.deletes = Deletes()
        self.places = fidpaths.Places(self._rank, lambda: self.roots + system_roots())   # de un identificador a su ruta
        self._inside: collections.OrderedDict = collections.OrderedDict()   # directorio → ¿en las raíces?
        self._dir_paths: collections.OrderedDict = collections.OrderedDict()
        self._system_hits: dict[int, collections.deque] = {}
        self._dir_shared: set[bytes] = set()      # de esos, los que su grupo puede escribir
        self._dir_owners: dict[bytes, int] = {}   # el dueño de cada directorio de _dir_paths, visto al resolverlo
        self._stores: collections.OrderedDict = collections.OrderedDict()   # almacén de capas → (cuándo, de quién)

    def _rank(self, path: str) -> int:
        """Entre las rutas de un mismo fichero montado en varios sitios: la del sistema, que se juzga con menos, y si no, la de una raíz
        de datos."""
        return 2 if under_system(path) else 1 if under(path, self.roots) else 0

    def mark_canaries(self, libc) -> int:
        """rc8: una marca de inodo FAN_OPEN en cada cebo, en ESTE grupo: la apertura de un cebo para leer llega en la
        misma cola y en orden con las escrituras que la siguen (factura.pdf.locked justo después), sin esperar al
        barrido del guardián. Las marcas de inodo viejas se vacían antes (las de los cebos borrados ya las quitó el
        kernel); las del sistema de ficheros no se tocan."""
        from arx.modules import ransomcanary
        ctypes.set_errno(0)
        libc.fanotify_mark(self.fd, FAN_MARK_FLUSH, 0, AT_FDCWD, None)
        ids = set()
        for c in ransomcanary.load():
            try:
                key = ransomcanary.identity(c)   # sus números de ahora: con los que llega su apertura
                if key and libc.fanotify_mark(self.fd, FAN_MARK_ADD, FAN_OPEN, AT_FDCWD, os.fsencode(c["path"])) == 0:
                    ids.add(key)
            except (KeyError, TypeError, ValueError):
                continue
        self.canary_ids = ids
        _state["canary_marks"] = len(ids)
        return len(ids)

    def _disks_moved(self, libc) -> bool:
        """¿Cambió algún disco de los que se vigilan? Uno nuevo, o uno que se desmontó (el núcleo le quitó sus marcas y las de
        sus cebos) aunque ya esté otra vez, él u otro, en el mismo sitio. Solo se mira cuando cambian los montajes."""
        from arx import config

        table = config.mount_table()
        if table is None or table is self._table:
            return False
        first, self._table = self._table is None, table
        if self._temp:
            self._temp = None   # los temporales que se vigilaban, también otra vez
        return not first and (watch_mounts(self.roots + system_roots()) != self._wanted
                              or not all(fanfd.held(libc, self.fd, how, m) for m, how in self._held)
                              or not all(fidpaths.held(libc, self.wr_fd, FAN_MARK_FILESYSTEM, m) for m in self._held_fid))

    def _canaries_moved(self) -> bool:
        from arx.modules import ransomcanary
        try:
            st = os.stat(ransomcanary._path())
            sig = (st.st_ino, st.st_mtime_ns, st.st_size, ransomcanary.mounts_seen[0])
        except OSError:
            sig = None
        if sig == self._canary_sig:
            return False
        self._canary_sig = sig
        return True

    def _requester_key(self, cgroup: str) -> str | None:
        """La sesión de quien pidió la unidad transitoria de ese cgroup (kexec.requester_of), con caché por cgroup."""
        cache = self.__dict__.setdefault("_req_cache", collections.OrderedDict())
        if cgroup in cache:
            return cache[cgroup]
        m = _TRANSIENT.search(cgroup)
        unit = m.group(0).strip("/").rsplit("/", 1)[-1] if m else ""
        from arx.modules import selfprotect
        try:
            born = selfprotect._cg_stat(f"{selfprotect.CGROUP_ROOT}/{cgroup}").st_ctime
        except OSError:
            born = None
        try:
            from arx.modules import kexec
            r = kexec.requester_of(unit, born)
        except Exception:  # noqa: BLE001
            r = None
        key = f"{r.get('loginuid')}|{r.get('cgroup')}|{r.get('uid')}" if r else None
        cache[cgroup] = key
        while len(cache) > 512:
            cache.popitem(last=False)
        return key

    def _who_is(self, pid: int, proc) -> dict:
        """Para contar por sesión basta saber quién es el pid hace unos segundos. Para juzgar y congelar, `note`
        lee /proc de nuevo: congelar va por pid, nacimiento y ejecutable, nunca por algo de caché."""
        now = self.tracker.now()
        hit = self._who.get(pid)
        if hit and 0 <= now - hit[0] < PROC_TTL_S:
            return hit[1]
        info = proc(pid)
        if len(self._who) >= PROC_CACHE_MAX:
            old = [k for k, (t, _i) in self._who.items() if now - t >= PROC_TTL_S] or list(self._who)[:PROC_CACHE_MAX // 4]
            for k in old:
                self._who.pop(k, None)
        self._who[pid] = (now, info)
        return info

    def _libc(self):
        libc = ctypes.CDLL(None, use_errno=True)
        libc.fanotify_init.argtypes = [ctypes.c_uint, ctypes.c_uint]
        libc.fanotify_mark.argtypes = [ctypes.c_int, ctypes.c_uint, ctypes.c_uint64, ctypes.c_int, ctypes.c_char_p]
        return libc

    def mark(self, libc) -> None:
        # 0.1.2 (H7): también donde viven /etc, /boot y /usr/lib/systemd (lo que un borrador machaca antes de reiniciar)
        wanted = watch_mounts(self.roots + system_roots())
        self._locate(wanted)
        self.mark_deletes(libc)
        marked, failed, held = [], [], []
        t_mark = time.time()
        by_fid = [m for m in wanted if self.wr_fd >= 0
                  and fidpaths.mark(libc, self.wr_fd, FAN_MARK_FILESYSTEM, FAN_CLOSE_WRITE, m) == 0]
        volumes = {fidpaths.volume(m) for m in by_fid} - {None}
        for m in wanted:
            if m in by_fid or fidpaths.volume(m) in volumes:      # el volumen entero, también por otro de sus subvolúmenes
                marked.append(m)
                for how in (h for mount, h in self._held if mount == m):   # ya no hace falta la que iba con descriptor
                    libc.fanotify_mark(self.fd, FAN_MARK_REMOVE | how, FAN_CLOSE_WRITE, AT_FDCWD, os.fsencode(m))
                continue
            ok = False
            for how in (FAN_MARK_FILESYSTEM, FAN_MARK_MOUNT):   # el de montaje, solo en un kernel anterior a 4.20
                ctypes.set_errno(0)
                if libc.fanotify_mark(self.fd, FAN_MARK_ADD | how, FAN_CLOSE_WRITE, AT_FDCWD, os.fsencode(m)) == 0:
                    marked.append(m if how == FAN_MARK_FILESYSTEM else f"{m} (mount)")
                    held.append((m, how))
                    ok = True
                    break
            if not ok:
                failed.append({"path": m, "errno": ctypes.get_errno()})
        _state.update(marks=marked, failed=failed)
        self._wanted, self._held, self._held_fid = wanted, held, by_fid
        # desde la PRIMERA marca sin fallos, toda escritura de estas raíces pasa por handle(); re-marcar (montajes
        # nuevos) no lo mueve. Con un montaje sin marcar, nada se da por quieto
        if failed:
            _watch.update(since=None, roots=())
        elif _watch.get("since") is None or _watch.get("roots") != tuple(self.roots):
            watched_since(self.roots, t_mark)

    def _locate(self, wanted: list[str]) -> None:
        if self.places is not None:
            self.places.watch([*wanted, *self._temps])
            # lo que no se supo situar, o quedaba fuera, se mira otra vez: con otro montaje puede estar ya dentro
            for key in [k for k, v in self._inside.items() if not v]:
                del self._inside[key]
            for key in [k for k, path in self._dir_paths.items() if not self._is_watched(path)]:
                del self._dir_paths[key]
            for seen in (self._dir_owners.keys(), self._dir_shared):
                for key in [k for k in seen if k not in self._dir_paths]:
                    self._dir_owners.pop(key, None)
                    self._dir_shared.discard(key)

    def mark_temp(self, libc) -> None:
        """Los temporales que viven en su propio sistema de ficheros, solo mientras alguien recorre datos de otros: ahí se
        suele dejar el archivo antes de mandarlo."""
        want = collect.wants_temp()
        if want == self._temp:
            return
        self._temp = want
        devs, temps = set(), []
        for m in watch_mounts(self.roots + system_roots()):
            devs.add(("vol", fidpaths.volume(m)))
            try:
                devs.add(os.stat(m).st_dev)
            except OSError:
                pass
        for m in ("/tmp", "/var/tmp", "/dev/shm"):
            try:
                if os.stat(m).st_dev in devs or not os.path.ismount(m) or \
                        ("vol", fidpaths.volume(m) or m) in devs:
                    continue               # ya lo cubre la marca de los datos
            except OSError:
                continue
            if want and self.wr_fd >= 0 and fidpaths.mark(libc, self.wr_fd, FAN_MARK_FILESYSTEM, FAN_CLOSE_WRITE, m) == 0:
                temps.append(m)
                continue
            if not want and self.wr_fd >= 0:
                fidpaths.unmark(libc, self.wr_fd, FAN_MARK_FILESYSTEM, FAN_CLOSE_WRITE, m)
            libc.fanotify_mark(self.fd, (FAN_MARK_ADD if want else FAN_MARK_REMOVE) | FAN_MARK_FILESYSTEM, FAN_CLOSE_WRITE, AT_FDCWD,
                               os.fsencode(m))
        if temps != list(self._temps):
            self._temps = temps
            self._locate(self._wanted)

    def mark_deletes(self, libc) -> None:
        """Las marcas de sistema de ficheros del grupo de borrados (las raíces de datos y las del sistema; lo de fuera se
        descarta en `_outside` con una caché por directorio, antes de contar)."""
        if self.del_fd < 0:
            return
        marked = []
        for m in watch_mounts(self.roots + system_roots()):   # `rm -rf /etc /usr` también (S15)
            # sin FAN_CREATE: en el sistema de ficheros raíz (journald, apt, Docker) son la inmensa mayoría de los
            # eventos y cada uno cuesta leerlo; lo que un proceso escribe ya lo cuenta el grupo de FAN_CLOSE_WRITE
            if fidpaths.mark(libc, self.del_fd, FAN_MARK_FILESYSTEM, FAN_DELETE | FAN_MOVED_FROM | FAN_MOVED_TO, m) == 0:
                marked.append(m)
        _state["delete_marks"] = marked

    def dir_path(self, key: bytes) -> str | None:
        """La ruta del directorio de un aviso con identificador, en caché."""
        hit = self._dir_paths.get(key)
        if hit is not None:
            return hit or None
        path, found = "", self.places.find(key) if self.places is not None else None
        if found is not None:
            os.close(found.fd)
            path = found.path
            self._dir_owners[key] = found.st.st_uid
            (self._dir_shared.add if found.st.st_mode & 0o020 else self._dir_shared.discard)(key)
        self._dir_paths[key] = path
        while len(self._dir_paths) > DELETE_PATHS_MAX:
            old = self._dir_paths.popitem(last=False)[0]
            self._dir_owners.pop(old, None)
            self._dir_shared.discard(old)
        return path or None

    def _owners_seen(self, dirkeys) -> dict[str, int]:
        """Directorio → su dueño, visto mientras se borraba (al resolver su primer evento). De uno que se volvió a crear, el
        último que se resolvió."""
        keys = set(dirkeys)
        return {p: self._dir_owners[k] for k, p in self._dir_paths.items() if p and k in keys and k in self._dir_owners}

    def _store_seen(self, key: bytes) -> None:
        """Un evento del índice de capas (layers.json): ese directorio es de un almacén de containers/storage. Se recuerda con
        su dueño, porque quitar el almacén entero se lleva también el índice."""
        path = self.dir_path(key) or ""
        graph, _, last = path.rpartition("/")
        if graph and last in STORE_INDEXES and key in self._dir_owners:
            self._stores.pop(graph, None)
            self._stores[graph] = (time.monotonic(), self._dir_owners[key])
            while len(self._stores) > STORES_MAX:
                self._stores.popitem(last=False)

    def _is_watched(self, path: str | None) -> bool:
        """¿Esa carpeta está en las raíces de datos o en el sistema?"""
        return bool(path) and bool(under(path, self.roots) or under_system(path))

    def _outside(self, key: bytes) -> bool:
        """¿Ese directorio queda fuera de las raíces de datos y del sistema? (se resuelve una vez y se recuerda: lo de fuera no cuesta
        nada más en cada evento)"""
        hit = self._inside.get(key)
        if hit is None:
            hit = self._inside[key] = self._is_watched(self.dir_path(key))
            while len(self._inside) > DELETE_PATHS_MAX * 4:
                self._inside.popitem(last=False)
        return not hit

    def _keys_of(self, pid: int, proc) -> tuple:
        """El proceso, su sesión o unidad (cgroup), la persona (loginuid) y su cuenta salvo root (que agregaría todos
        los servicios del sistema en uno). Va en la caché de `_who_is`: nada de /proc en cada evento."""
        info = self._who_is(pid, proc)
        keys = info.get("_keys")
        if keys is None:
            keys = [f"p:{pid}"]
            if info.get("cgroup"):
                keys.append(f"c:{info['cgroup']}")
            lu = info["loginuid"] = info["loginuid"] if "loginuid" in info else _loginuid(pid)
            if lu is not None:
                keys.append(f"l:{lu}")
            if isinstance(info.get("uid"), int) and info["uid"] != 0:
                keys.append(f"u:{info['uid']}")
            if _TRANSIENT.search(info.get("cgroup") or ""):
                # tercera ronda (S15): una unidad transitoria por cada 39 borrados (systemd-run) ya no escapa: todas las
                # transitorias de la misma cuenta en la ventana cuentan juntas (también las de root). 0.1.2 · lim-kernel
                # (L1-6): si se sabe quién la pidió (el systemd-run de su exec), cuentan juntas las de ESE solicitante
                # (su sesión), no las de toda la cuenta; si no se sabe, como antes
                keys.append(f"t:{self._requester_key(info.get('cgroup') or '') or info.get('uid')}")
            keys = info["_keys"] = tuple(keys)
        return keys

    def _git_upkeep(self, pid: int, proc, key: bytes, name: bytes | None, packs: dict) -> bool:
        """¿Es el git de un paquete ordenando su almacén (`git gc` borra los objetos sueltos que ya están en un pack; quien
        escribe uno, su temporal)? Se mira una vez por directorio y por proceso. Si el proceso ya no está (vive
        milisegundos), lo dice lo borrado (un temporal de git, o un objeto que sigue en un pack) o lo que se vio de él al
        arrancar (`observe_exec`). Lo que no se sepa (el
        gestor de paquetes no contesta) cuenta como cualquier borrado."""
        cache = self.__dict__.setdefault("_git_dirs", collections.OrderedDict())
        objects = cache.get(key)
        if objects is None:
            objects = cache[key] = git_objects(self.dir_path(key) or "")
            while len(cache) > DELETE_PATHS_MAX * 4:
                cache.popitem(last=False)
        if not objects:
            return False
        info = self._who_is(pid, proc)
        if not info.get("exe"):
            return self._git_spare(objects, self.dir_path(key) or "", os.fsdecode(name or b""), packs) or \
                self._git_ended(pid)
        if "_git" not in info:
            info["_git"] = self._packaged_git(pid, info["exe"])
        return info["_git"]

    @staticmethod
    def _git_spare(objects: str, path: str, name: str, packs: dict) -> bool:
        if name.startswith("tmp_obj_"):
            return True
        two = os.path.basename(path)
        if os.path.dirname(path) != objects or not re.fullmatch("[0-9a-f]{2}", two) or not _LOOSE.fullmatch(name):
            return False
        if objects not in packs:
            packs[objects] = git_indexes(objects)
        return any(in_index(fd, bytes.fromhex(two + name)) for fd in packs[objects])

    @staticmethod
    def _git_ended(pid: int) -> bool:
        """¿Era el git de un paquete, visto al arrancar? (`git prune` borra lo que ningún pack tiene.)"""
        run = git_run(pid)
        if run is None:
            return False
        if "packaged" not in run:
            from arx.modules import provenance
            try:
                run["packaged"] = bool(provenance.package_of(run["exe"]))
            except Exception:  # noqa: BLE001 - sin respuesta del gestor de paquetes: cuenta
                return False
        return run["packaged"]

    def _package_work(self, pid: int, proc, key: bytes) -> bool:
        """¿Es el gestor de paquetes (o un guion suyo) quitando ficheros de los directorios del sistema? Es su trabajo:
        no se suma a la sesión de quien lo lanzó. Se mira una vez por proceso, mientras vive."""
        info = self._who_is(pid, proc)
        if info.get("uid") != 0 or not isinstance(info.get("start"), int):
            return False
        if "_pkg" not in info:
            from arx.modules import procring
            info["_pkg"] = procring.under_manager(pid, info.get("ppid"))
        return info["_pkg"] and under_system(self.dir_path(key) or "")

    def _engine_work(self, pid: int, proc, key: bytes) -> bool:
        """¿Es el motor de contenedores en las carpetas internas de su almacén? Es su trabajo: no se suma. Se mira una vez
        por proceso y lectura (_who_is), y solo de un motor."""
        info = self._who_is(pid, proc)
        if "_store" not in info:
            who = info
            if not info.get("exe"):              # ya salió: el de su exec
                from arx.modules import procring
                who = {**(procring.name_of(pid) or {}), "pid": pid}
            exe = os.path.basename(str(who.get("exe") or ""))
            info["_store"] = tuple(d + "/" for d in _engine_inner(who["uid"], self._stores, exe in DOCKER_ENGINES)) \
                if exe in CONTAINER_ENGINES and _engine_exe(who) else ()
        return bool(info["_store"]) and ((self.dir_path(key) or "") + "/").startswith(info["_store"])

    @staticmethod
    def _packaged_git(pid: int, exe: str) -> bool:
        if os.path.basename(exe) != "git":
            return False
        command = git_command(_read(f"/proc/{pid}/cmdline", 4096).split("\0"))
        if not command or command in GIT_CLEARS:
            return False
        from arx.modules import exeid
        try:
            return bool(exeid.package(pid, exe))
        except Exception:  # noqa: BLE001 - sin respuesta del gestor de paquetes: cuenta
            return False

    def handle_deletes(self, data: bytes, proc=None, admins=None) -> None:
        proc, packs = proc or _proc, {}
        try:
            self._count_deletes(data, proc, admins, packs)
        finally:
            for fd in itertools.chain.from_iterable(packs.values()):
                os.close(fd)

    def _count_deletes(self, data: bytes, proc, admins, packs: dict) -> None:
        notices = list(parse_fid(data))
        with self.places.batch():         # las carpetas nuevas, todas con los discos abiertos una vez; el juicio, ya cerrados
            for mask, pid, key, _name in notices:
                if not mask & FAN_Q_OVERFLOW and pid != os.getpid() and key is not None:
                    self._outside(key)
        for mask, pid, key, name in notices:
            if mask & FAN_Q_OVERFLOW:
                _state["delete_overflow"] = _state.get("delete_overflow", 0) + 1   # se tiraron borrados: se cuenta
                continue
            if pid == os.getpid() or key is None or self._outside(key):
                continue
            if name == STORE_INDEX:
                self._store_seen(key)
            if self._git_upkeep(pid, proc, key, name, packs) or self._package_work(pid, proc, key) \
                    or self._engine_work(pid, proc, key):
                continue
            hit = self.deletes.add(self._keys_of(pid, proc), mask, key)
            if hit:
                self.judge_deletes(pid, hit[1], proc, admins, via=hit[0], slow=len(hit) > 2)

    def judge_deletes(self, pid: int, dirkeys, proc=None, admins=None, via: str = "", slow: bool = False) -> dict | None:
        """Revisión 0.1.2 (O3, S15): un borrado masivo de datos de OTRA cuenta (fuera de los árboles compartidos: Samba,
        NFS, directorios g+w) o en dos árboles de las raíces. Se congela solo la sesión de quien se comprobó que no
        administra; root o un servicio sin sesión solo avisan, salvo que algo más lo corrobore (un cebo tocado, un
        programa que no es de ningún paquete o corre desde /tmp o /dev/shm, ficheros del sistema machacados a la vez);
        una sesión de administración, informativo; una desconocida, medio. El `rm -rf` de lo propio, nada.
        Sin aviso no queda señalado nada (Deletes.reopen): lo que siga borrando se cuenta y se vuelve a juzgar."""
        keys, judged, f = self.deletes.reopen(via) or (via,), set(dirkeys), None
        try:
            f = self._judge_deletes(pid, judged, keys, proc or _proc, admins, via, slow)
        finally:
            self.deletes.flag(keys) if f else self.deletes.hold(keys, via, judged)
        return f

    def _judge_deletes(self, pid: int, dirkeys: set, keys: tuple, proc, admins, via: str, slow: bool) -> dict | None:
        from arx.modules import procring, response
        at = {}
        for key in dirkeys:
            p = self.dir_path(key)
            if p and (under(p, self.roots) or under_system(p)):
                at[key] = p
        dirs = sorted(set(at.values()))
        if len(dirs) < DELETE_DIRS:
            return None
        info = proc(pid)
        read, seen = self._who.get(pid) or (None, {})
        own = self.deletes.first_at(f"p:{pid}")     # cuándo empezó él, no su sesión
        first = self.deletes.first_at(via) if own is None else own
        if read is None or read < (self.tracker.now() - DELETE_WINDOW_S if first is None else first) - PROC_TTL_S:
            seen = {}                              # lo que se leyó de ese número antes de estos borrados: puede ser de otro
        gone = bool(seen.get("exe")) and (not info.get("exe") or info.get("start") != seen.get("start"))
        sure = info.get("start") in (None, seen.get("start")) if gone else True   # ¿o el número lo tiene ya otro proceso?
        if gone:
            # ya terminó (un `rm` dura milisegundos): quién era lo dice lo que se leyó de él al contar sus borrados
            info = {k: v for k, v in seen.items() if not k.startswith("_")}
        elif not info.get("exe"):
            # ni entonces se le pudo leer: lo dice su exec, el del que tenía ese número cuando empezó a borrar
            seen = procring.name_of(pid, at=None if own is None else time.time() - (self.deletes.now() - own))
            if seen:
                info = {**info, **{k: seen[k] for k in ("exe", "uid", "exe_id") if seen.get(k) is not None},
                        **{k: seen[k] for k in ("ppid", "start") if k not in info and k in seen}, "gone": True}
        was = self._owners_seen(dirkeys)
        counted = via in (self.deletes.slow if slow else self.deletes.by)
        inner = set(engine_store_dirs(info, dirs, owners=was, stores=self._stores)) if sure else set()
        if inner:   # el motor de contenedores sin root, de su paquete, en las carpetas internas de su almacén: no cuentan
            self.deletes.forget(keys, via, [k for k, p in at.items() if p in inner])
            self.deletes.forget_unlisted(keys, f"p:{pid}")
            dirs = [d for d in dirs if d not in inner]
            if len(dirs) < DELETE_DIRS:
                return None
        # tercera ronda (S15): escribir la mitad de lo que borra ya no evita el juicio (antes, escribir n/2 ficheros
        # de basura lo tapaba); lo que además cifra lo juzga también la vía del cifrado, con otra huella
        n, least = max(0, self.deletes.slow_net(via) if slow else self.deletes.net(via)), SLOW_MIN if slow else DELETE_MIN
        if inner and counted and n < least:
            return None
        n = n or least
        uids = set(info.get("uids") or ([info["uid"]] if isinstance(info.get("uid"), int) else []))
        shared, owners = None, set()
        common = {self._dir_paths.get(k) for k in dirkeys & self._dir_shared}
        for d in dirs:
            try:
                st = os.lstat(d)
                owner, common_d = st.st_uid, bool(st.st_mode & 0o020)
            except FileNotFoundError:              # ya no está: el que tenía mientras se borraba
                owner, common_d = was.get(d), d in common
            except OSError:
                continue
            if owner is None or owner in uids or common_d:
                continue
            shared = shared_trees(self.roots) if shared is None else shared
            if not any(d == s_ or d.startswith(s_.rstrip("/") + "/") for s_ in shared):
                owners.add(owner)
        trees = {tree_of(d, self.roots) for d in dirs if not under_system(d)}
        system = sorted({next(r for r in SYSTEM_ROOTS if d == r or d.startswith(r + "/")) for d in dirs
                         if under_system(d)})
        others = bool(owners - uids)
        if not (others or len(trees) >= 2 or system):   # `rm -rf /etc` cuenta aunque /etc no sea una raíz de datos
            return None
        if system and not (others or len(trees) >= 2) and response._package_manager_running():
            return None
        exe = info.get("exe") or ""
        if (response._is_own_process(pid) or os.path.basename(exe) in response._PROTECTED_DAEMONS
                or procring.package_manager(pid) or procring.ancestry(pid, info.get("ppid") or 0, time.time())):
            return None
        tree = (system or sorted(trees))[0]
        item = f"{info.get('unit') or '-'}|{exe or '?'}|{tree}"
        if item in _known:
            return None
        lu = info.get("loginuid") if gone else _loginuid(pid)
        cls = _session_class(lu, pid, info.get("cgroup") or "") if gone else _session_class(lu, pid)
        corroborated = bool(system) or self._corroborated(pid, exe, info, cls)   # el sistema borrado ya lo es
        freeze = cls == "nonadmin" or (cls in ("service", "unknown") and corroborated)
        if freeze and self.enforce() and isinstance(info.get("start"), int) and exe:
            try:
                from arx.modules import execwatch
                ev = {"pid": pid, "exe": exe, "start": info["start"]}
                if execwatch.freeze(ev):
                    info.update(stopped=True, family=ev.get("family") or [])
                    for k in ("scope", "scope_frozen"):
                        if k in ev:
                            info[k] = ev[k]
                    _state["frozen"] += 1
            except Exception:  # noqa: BLE001 - el barrido registra igual
                _state["errors"] += 1
        sev = "info" if cls == "admin" else "crit" if freeze else "med" if cls == "unknown" else "high"
        f = {"kind": "data_destruction", "sev": sev, "set": "bulk_writers", "item": item,
             "detail": (tr("{exe} (pid {pid}) deleted {n} files in {d} directories over the last hour, slowly, while "
                           "writing little or nothing ({dirs})", exe=exe or "?", pid=pid, n=n, d=len(dirs),
                           dirs=", ".join(sorted(dirs)[:4])) if slow else
                        tr("{exe} (pid {pid}) deleted {n} files in {d} directories in {s} s while writing little or "
                           "nothing ({dirs})", exe=exe or "?", pid=pid, n=n, d=len(dirs), s=int(DELETE_WINDOW_S),
                           dirs=", ".join(sorted(dirs)[:4])))
             + (tr(" · from an administrator's session") if cls == "admin" else ""),
             "why": tr("deleting other accounts' data, or across several data folders, without creating anything is what "
                       "a wiper does; a backup tool pruning its repository: arx accept"),
             "harm": True,
             "target": {**{k: info[k] for k in ("pid", "start", "exe", "unit", "uid", "cgroup", "stopped", "family",
                                                 "scope", "scope_frozen") if k in info},
                        "dirs": sorted(dirs)[:16], "count": n, "loginuid": lu, "session": cls, "tree": tree,
                        "corroborated": corroborated, "counted_by": via, "admin": cls == "admin",
                        **({"slow": True} if slow else {})},
             "fp_key": f"data_destruction|{item}"}
        with _lock:
            _pending.append(f)
            del _pending[:-PENDING_MAX]
        if self.wake:
            self.wake("wiper")
        return f

    def _package_says_changed(self, path: str) -> bool:
        """Verificación final (N3): un binario de un paquete fuera de /etc (en /etc casi todo son conffiles que el
        administrador edita) que ya no es el que instaló su paquete (md5sums / rpm -V), aunque su estructura lo
        disimule. Acotado: como mucho 8 comprobaciones cada 10 s, y en caché por la firma del fichero (statsig)."""
        if path.startswith("/etc/"):
            return False
        try:
            st = os.stat(path)
        except OSError:
            return False
        cache = self.__dict__.setdefault("_pkg_cache", {})
        key = (path, statsig.settling(st))
        if key in cache:
            return cache[key]
        now = time.monotonic()
        budget = self.__dict__.setdefault("_pkg_budget", collections.deque(maxlen=8))
        if len(budget) == budget.maxlen and now - budget[0] < 10.0:
            return False
        budget.append(now)
        try:
            from arx.modules import provenance
            pkg = provenance.package_of(path)
            changed = bool(pkg) and provenance.intact(path, pkg) is False
        except Exception:  # noqa: BLE001 - sin respuesta del gestor de paquetes: no cuenta
            changed = False
        if len(cache) > 512:
            cache.clear()
        cache[key] = changed
        return changed

    def _loose_writer(self, pid: int) -> bool:
        """¿El que escribe es un programa de ningún paquete, desde un sitio temporal o que cualquiera puede cambiar?
        (en caché por programa: no se pregunta al gestor de paquetes en cada escritura)"""
        try:
            exe = os.readlink(f"/proc/{pid}/exe").removesuffix(" (deleted)")
        except OSError:
            return False
        from arx.modules import exeid
        if exe.startswith(("/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/", "/memfd:")) or _writable(exe) \
                or exeid.another(pid, exe):
            return True
        cache = self.__dict__.setdefault("_loose_cache", {})
        hit = cache.get(exe)
        now = time.monotonic()
        if hit is not None and now - hit[0] < 600:
            return hit[1]
        try:
            from arx.modules import provenance
            loose = not provenance.package_of(exe)
        except Exception:  # noqa: BLE001 - sin respuesta del gestor de paquetes: no cuenta
            loose = False
        if len(cache) > 256:
            cache.clear()
        cache[exe] = (now, loose)
        return loose

    def _of_its_box(self, pid: int, path: str) -> bool:
        """¿Es un programa que venía con su contenedor escribiendo en la raíz de ese contenedor? Es a un contenedor lo que un
        programa de un paquete al host: su apk o su dpkg cambian el /etc de dentro. En una carpeta del host, no."""
        from arx.modules import boxpkg, containers
        try:
            exe, st = os.readlink(f"{containers.PROC_ROOT}/{pid}/exe"), fusefence.stat_proc_exe(pid)
            if st is None or exe.startswith(("/tmp/", "/var/tmp/", "/dev/shm/", "/run/", "/memfd:")):
                return False
            cache = self.__dict__.setdefault("_box_cache", {})
            key = (pid, exe, st.st_dev, st.st_ino, st.st_ctime_ns)
            now = time.monotonic()
            hit = cache.get(key)
            if hit is None or now - hit[0] > (600 if hit[1] else 5):
                if len(cache) > 256:
                    cache.clear()
                hit = cache[key] = (now, boxpkg.came_with_its_box(pid, exe))
            return hit[1] and boxpkg.writes_in_its_root(pid, path)
        except (OSError, ValueError):
            return False

    def _corroborated(self, pid: int, exe: str, info: dict | None = None, cls: str = "") -> bool:
        """Algo más que el borrado: un cebo tocado, un programa desde un sitio temporal o que cualquiera puede cambiar,
        ficheros del sistema machacados por ese mismo proceso hace poco, o un programa de ningún paquete. Tercera ronda
        (O3): lo último no corrobora para root, un servicio o un contenedor (restic, rclone o kopia sueltos en
        /usr/local/bin, el busybox de una imagen); solo para una sesión de una cuenta normal."""
        if canary_touched(pid):
            return True
        if not exe or exe.startswith(("/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/", "/memfd:")) or _writable(exe):
            return True
        if self._system_hits.get(pid):
            return True
        info = info or {}
        uids = set(info.get("uids") or ([info["uid"]] if isinstance(info.get("uid"), int) else []))
        if cls == "service" or 0 in uids or _in_a_container(info.get("cgroup") or ""):
            return False
        try:
            from arx.modules import exeid
            return not exeid.package(pid, exe)
        except Exception:  # noqa: BLE001 - sin respuesta del gestor de paquetes: no corrobora
            return False

    def _system_hit(self, pid: int, path: str, proc=None) -> dict | None:
        """(H7) Un fichero del sistema machacado; dos del mismo proceso en 10 s, fuera de un paquete, se congelan.
        Tercera ronda (S15): de un programa que no es de ningún paquete (o desde un sitio temporal o que cualquiera
        puede cambiar), DESTROYED_LOOSE_MIN ficheros del sistema sobrescritos en 10 s cuentan sea cual sea su contenido
        (un prefijo zlib o MZ, un byte no nulo entre ceros o un patrón ya no lo esquivan)."""
        from arx.modules import procring, response
        if any(x in path for x in SYSTEM_SKIP):
            return None
        bad = destroyed_system(path) is True or self._package_says_changed(path)
        if not bad and (not self._loose_writer(pid) or self._of_its_box(pid, path)):
            return None
        t = self.tracker.now()
        q = self._system_hits.setdefault(pid, collections.deque(maxlen=32))
        q.append((t, path, bad))
        while q and t - q[0][0] > DESTROYED_WINDOW_S:
            q.popleft()
        paths = list(dict.fromkeys(x[1] for x in q))
        destroyed = [x[1] for x in q if x[2]]
        loose = len(set(destroyed)) < DESTROYED_MIN
        if (len(set(destroyed)) < DESTROYED_MIN and len(paths) < DESTROYED_LOOSE_MIN) or \
                t - self.tracker.flagged.get(f"sys:{pid}", -1e18) < COOLDOWN_S:
            return None
        info = (proc or _proc)(pid)
        exe = info.get("exe") or ""
        if (response._is_own_process(pid) or os.path.basename(exe) in response._PROTECTED_DAEMONS
                or procring.package_manager(pid) or procring.ancestry(pid, info.get("ppid") or 0, time.time())
                or response._package_manager_running()):
            return None
        self.tracker.flagged[f"sys:{pid}"] = t
        lu = _loginuid(pid)
        cls = _session_class(lu, pid)
        if cls == "admin":   # etckeeper, r10k, una llave LUKS nueva: lo de quien administra no se congela (S16)
            return None
        # verificación final (N5): sin contenido destruido, lo de un programa sin paquete en el sistema (consul-template,
        # confd, vault agent, kubeadm, k3s, rke2 desde /usr/local/bin) es un aviso alto para root y los servicios; solo
        # quien escaló sin razón o no administra (comprobado) se congela por eso
        hold = not loose or cls == "nonadmin"
        if hold and self.enforce() and isinstance(info.get("start"), int) and exe:
            try:
                from arx.modules import execwatch
                ev = {"pid": pid, "exe": exe, "start": info["start"]}
                if execwatch.freeze(ev):
                    info.update(stopped=True, family=ev.get("family") or [])
                    for k in ("scope", "scope_frozen"):
                        if k in ev:
                            info[k] = ev[k]
                    _state["frozen"] += 1
            except Exception:  # noqa: BLE001
                _state["errors"] += 1
        f = {"kind": "data_destruction", "sev": "crit" if hold else "high", "harm": hold,
             "detail": (tr("{exe} (pid {pid}) overwrote {n} system files in {s} s and it is not a program of any "
                           "package: {paths}", exe=exe or "?", pid=pid, n=len(paths), s=int(DESTROYED_WINDOW_S),
                           paths=", ".join(paths[:4])) if loose else
                        tr("{exe} (pid {pid}) overwrote system files with random data or zeros, or emptied them: "
                           "{paths}", exe=exe or "?", pid=pid, paths=", ".join(paths[:4]))),
             "why": tr("a configuration file or a program turned into random bytes, zeros or nothing is a wiper "
                       "preparing the server not to boot again; no update writes that"),
             "target": {**{k: info[k] for k in ("pid", "start", "exe", "unit", "uid", "cgroup", "stopped", "family",
                                                 "scope", "scope_frozen") if k in info}, "paths": paths[:16]},
             "fp_key": f"data_destruction|system|{exe}"}
        with _lock:
            _pending.append(f)
            del _pending[:-PENDING_MAX]
        if self.wake:
            self.wake("wiper")
        return f

    def handle(self, efd: int, pid: int, mask: int = FAN_CLOSE_WRITE) -> None:
        try:
            path = os.readlink(f"/proc/self/fd/{efd}")
            if mask & FAN_OPEN and not mask & FAN_CLOSE_WRITE:
                st = os.fstat(efd)
                if pid != os.getpid() and (st.st_dev, st.st_ino) in self.canary_ids:
                    bait(pid, path=path)   # leyó un cebo: lo que cifre a su lado ya basta
                    _gathered(collect.baited, pid, path)   # 0.1.3: y si abre los de varias carpetas, recorre los datos
                    _state["baited"] = _state.get("baited", 0) + 1
                return
            if mask & FAN_CLOSE_WRITE:
                _gathered(collect.wrote, efd, pid, path)   # 0.1.3: un archivo o un volcado, por cómo empieza
        except OSError:
            return
        finally:
            os.close(efd)
        self._written(pid, path, mask)

    def _written(self, pid: int, path: str, mask: int = FAN_CLOSE_WRITE) -> None:
        """Un fichero que se cerró después de escribirlo, ya con su ruta."""
        _state["events"] += 1
        if not under(path, self.roots):
            if mask & FAN_CLOSE_WRITE and pid != os.getpid() and under_system(path):
                try:
                    self._system_hit(pid, path)   # 0.1.2 (H7): /etc, /boot y /usr/lib/systemd machacados
                except Exception:  # noqa: BLE001
                    _state["errors"] += 1
            return
        wrote(path, self.roots)
        if pid == os.getpid():
            return
        self.note(pid, path)

    def _place(self, event) -> str | None:
        """La ruta de ahora del fichero que se escribió; la que tenía, si ya no está o el núcleo no sabe dónde. Vacía si no se
        puede saber; None si ya no existen ni él ni su carpeta."""
        found = self.places.find(event.file)
        gone = not found.st.st_nlink if found is not None else self.places.gone
        try:
            if found is not None:
                for path in (found.path, *found.also):       # se juzga por una; cambió cada raíz en la que está
                    wrote(path, self.roots)
                if found.st.st_nlink > 1 and event.name:      # con varios nombres, el que se escribió
                    found = found._replace(path=self._same_in(event, found.st) or found.path)
                if found.st.st_size >= collect.PACK_MIN and event.pid != os.getpid():
                    _gathered(self._packed, found, event.pid)
                if found.path and (found.st.st_nlink or not event.name):
                    return found.path
            folder = self.dir_path(event.dir) if event.dir and event.name else None
            if folder:
                return os.path.join(folder, os.fsdecode(event.name))
            return None if gone else ""
        finally:
            if found is not None:
                os.close(found.fd)

    def _same_in(self, event, st) -> str:
        """La ruta por la carpeta y el nombre del aviso, si ahí sigue estando ese mismo fichero."""
        folder = self.places.find(event.dir)
        if folder is None:
            return ""
        try:
            there = os.stat(event.name, dir_fd=folder.fd, follow_symlinks=False)
            same = (there.st_dev, there.st_ino) == (st.st_dev, st.st_ino)
            return os.path.join(folder.path, os.fsdecode(event.name)) if same and folder.path else ""
        except OSError:
            return ""
        finally:
            os.close(folder.fd)

    def _packed(self, found, pid: int) -> None:
        """Un archivo o un volcado, por cómo empieza. Lo que no se deja leer no lo es para quien mira."""
        try:
            fd = os.open(f"/proc/self/fd/{found.fd}", os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
        except OSError:
            return
        try:
            collect.wrote(fd, pid, found.path)
        finally:
            os.close(fd)

    def handle_writes(self, data: bytes) -> None:
        """Lo que trajo el grupo de escrituras. Primero la ruta de todo, y con los discos ya cerrados, el juicio."""
        written = []
        with self.places.batch():
            for event in fidpaths.parse(data, _EVENT, FANOTIFY_METADATA_VERSION):
                if event.mask & FAN_Q_OVERFLOW:
                    _state["overflow"] += 1
                    _watch.update(since=None)   # se tiraron escrituras: ninguna raíz se da por quieta
                elif event.file is not None:
                    path = self._place(event)
                    if not path:
                        _state["unplaced"] = _state.get("unplaced", 0) + 1
                        if path is not None:
                            _watch.update(since=None)   # algo cambió y no se sabe dónde
                    else:
                        written.append((event.pid, path))
        for pid, path in written:
            try:
                self._written(pid, path)
            except Exception:  # noqa: BLE001 - un evento raro no para el vigía
                _state["errors"] += 1

    def note(self, pid: int, path: str, proc=None) -> None:
        """Una escritura de una raíz de datos: a su ventana, y a juicio si cruzó el umbral (una vez)."""
        proc = proc or _proc
        _state["matched"] += 1
        note_touched(f"pid:{pid}", path)
        if self._destroyed_hit(pid, path, proc):
            return
        hit, key = self.tracker.add(f"pid:{pid}", path), f"pid:{pid}"
        if hit is None and f"pid:{pid}" not in self.tracker.flagged:
            sess = _session_key(self._who_is(pid, proc))
            if sess:
                note_touched(f"cg:{sess}", path)
                hit, key = self.tracker.add(f"cg:{sess}", path), f"cg:{sess}"
        if hit is not None:
            q = self.tracker.by.get(key)
            first = q[0][0] if q else self.tracker.now()
            self._since = time.time() - (self.tracker.now() - first)
            self._keys = {key}
            info = proc(pid)              # fresco: lo que se juzga y se congela
            self._who[pid] = (self.tracker.now(), info)
            sess = _session_key(info)
            if sess:   # juzgado por su pid: su sesión no lo vuelve a juzgar (ni al revés), un aviso
                self.tracker.flagged[f"cg:{sess}"] = self.tracker.flagged.get(f"pid:{pid}", self.tracker.now())
            self.tracker.flagged.setdefault(f"pid:{pid}", self.tracker.now())
            self._keys = {*self._keys, f"pid:{pid}", *([f"cg:{sess}"] if sess else [])}
            self.analyze(pid, info, hit)

    def _destroyed_hit(self, pid: int, path: str, proc) -> bool:
        """rc8: el formato destruido, desde el primer fichero. Dos del mismo proceso en 10 s (o uno y un cebo que ese
        proceso tocó) bastan: no se espera a los 40 de la ventana de volumen."""
        # quien ya abrió un cebo y escribe algo cifrado en ESE directorio (factura.pdf.locked junto al cebo), aunque
        # sea con otra extensión, también. En otro directorio no: una copia de seguridad (restic, Duplicati) lee los
        # cebos con todo lo demás y escribe su repositorio cifrado en otra parte
        if destroyed(path) is not True and not (canary_touched(pid, directory=os.path.dirname(path))
                                                and looks_encrypted(path)):
            return False
        key, t = f"pid:{pid}", self.tracker.now()
        q = self._destroyed.setdefault(key, collections.deque(maxlen=64))
        q.append((t, path))
        while q and t - q[0][0] > DESTROYED_WINDOW_S:
            q.popleft()
        baited = canary_touched(pid)
        if len({p for _t, p in q}) < DESTROYED_MIN and not baited:
            return False
        if t - self.tracker.flagged.get(key, -1e18) < COOLDOWN_S:
            return True   # ya juzgado: lo demás lo cuenta la ventana de siempre
        self.tracker.flagged[key] = t
        paths = [p for _t, p in q]
        early = self._early_stop(pid, paths)   # cada milisegundo es un fichero: parar antes de leer /proc y juzgar
        info: dict = {}
        try:
            info = proc(pid)
            self._who[pid] = (t, info)
            self._since = time.time() - (t - q[0][0])
            self._keys = {key}
            judged = {**judge(paths), "destroyed": len(set(paths)), "canary": bool(baited)}
            self.analyze(pid, info, paths, judged)
        finally:
            if early and not info.get("stopped"):   # al final no se congela (conocido, dudoso, aceptado): sigue,
                from arx.modules import kbrake      # primero fuera del freno del núcleo
                kbrake.request_thaw([pid])
                _signal(pid, signal.SIGCONT)
                from arx.modules import response
                response.drop_stop_intents({pid: None})   # 0.1.2 · estado: soltado, fuera su intención
        return True

    def _early_stop(self, pid: int, paths: list[str]) -> bool:
        """SIGSTOP en el instante de la decisión, con lo barato de `attribution`: nunca a Arx, a init ni a un demonio
        protegido, y solo si es dueño de lo que destruyó (un descriptor pasado a journald o a D-Bus sale como suyo).
        Congelarlo con su familia, o soltarlo, lo decide `analyze` después."""
        if not self.enforce() or pid in (os.getpid(), 1):
            return False
        try:
            exe = os.readlink(f"/proc/{pid}/exe")
            with open(f"/proc/{pid}/status", encoding="ascii", errors="replace", newline="\n") as f:
                status = [line.split() for line in f]
        except OSError:
            return False
        uids = next((parts[1:5] for parts in status if parts[:1] == ["Uid:"]), [])
        tgid = next((parts[1] for parts in status if parts[:1] == ["Tgid:"] and len(parts) > 1), "")
        # solo un proceso, nunca el número de uno de sus hilos: /proc/<tid> existe aunque no se liste, y kill() a un TID
        # para el proceso ENTERO. Si era un hilo del propio Arx, Arx quedaba parado sin nadie que lo reanudara (en la
        # CI, un hilo de la suite con el TID 5151 de una prueba la dejó colgada). El pid de fanotify es siempre el del
        # proceso: lo que no lo es no se para aquí (lo decide `analyze`, con su identidad)
        if tgid != str(pid):
            return False
        from arx.modules import procid, response
        # 03-H1: por su identidad, sin la prueba del paquete (es el instante de la decisión)
        if procid.protected(exe, pid, verify_package=False) or response._is_own_process(pid):
            return False
        owners = set()
        for p in paths[-4:]:
            try:
                owners.add(os.lstat(p).st_uid)
            except OSError:
                continue
        if not owners or not owners <= {int(u) for u in uids if u.isdigit()}:
            return False
        from arx.modules import procsig
        birth = procsig.birth_of(pid)
        tok = response.hot_stop_intent(pid, birth, exe.removesuffix(" (deleted)"), "ransomware")   # 0.1.2 · estado
        if _signal(pid, signal.SIGSTOP):
            _state["early"] = _state.get("early", 0) + 1
            return True
        if tok:
            response._drop_intent(tok)
        return False

    def analyze(self, pid: int, info: dict, paths: list[str], judged: dict | None = None) -> None:
        judged = judged or judge(paths)
        if not (judged.get("destroyed") or verdict(judged)):
            return
        _state["flagged"] += 1
        since = getattr(self, "_since", None) or time.time() - WINDOW_S
        ref = start_touched(getattr(self, "_keys", None) or {f"pid:{pid}"}, since, paths)
        item = f"{info.get('unit') or '-'}|{info.get('exe') or '?'}"
        known = item in _known
        doubt = attribution(info, paths)
        if doubt:
            info["attribution"] = doubt   # nada se congela solo: lo decide una persona (Tier 2), o nadie si es crítico
            _state["doubted"] = _state.get("doubted", 0) + 1
        if not known and not doubt and self.enforce() and isinstance(info.get("start"), int) and info.get("exe"):
            try:
                from arx.modules import execwatch, response
                f = finding_of(info, paths, judged)
                if not response._learned_exception(f) and not response._is_own_process(pid):
                    ev = {"pid": pid, "exe": info["exe"], "start": info["start"]}
                    if execwatch.freeze(ev):
                        info.update(stopped=True, family=ev.get("family") or [])
                        for k in ("scope", "scope_frozen"):
                            if k in ev:
                                info[k] = ev[k]
                        _state["frozen"] += 1
            except Exception:  # noqa: BLE001 - el barrido contiene igual con lo que haya
                _state["errors"] += 1
        if known:
            return
        with _lock:
            _pending.append(finding_of(info, paths, judged, touched_ref=ref, since=since))
            del _pending[:-PENDING_MAX]
        flush_touched()
        if self.wake:
            self.wake("ransomware")

    def _round(self, libc, poll) -> None:
        """Una vuelta: espera a que haya algo, vuelve a marcar cuando toca y mira lo que llegó."""
        try:
            ready = poll.poll(POLL_MS)
        except OSError:
            _state["errors"] += 1
            time.sleep(0.1)
            return
        now = time.monotonic()
        due = now - self._marked_at >= MARK_EVERY_S
        look = due or now - self._canary_at >= CANARY_CHECK_S
        if look and self._disks_moved(libc):   # antes de volver a marcar, que borraría la diferencia
            due, self._canary_sig = True, None
            _watch.update(since=None)          # lo escrito mientras estuvo sin marca no se vio
        if due:
            self._marked_at = now
            self.mark(libc)
        self.mark_temp(libc)
        meet_engines()
        if look:
            self._canary_at = now
            if self._canaries_moved():
                self.mark_canaries(libc)
        if not ready:
            return
        if self.del_fd >= 0 and any(fd == self.del_fd for fd, _ev in ready):
            try:
                from arx.modules import privwatch
                self.handle_deletes(os.read(self.del_fd, 65536), admins=privwatch._state.get("admins"))
            except BlockingIOError:
                pass
            except Exception:  # noqa: BLE001 - un evento raro no para el vigía
                _state["errors"] += 1
            if all(fd == self.del_fd for fd, _ev in ready):
                return
        written = b""
        if self.wr_fd >= 0:       # se lee antes que las aperturas de los cebos y se mira después: la que las precedió ya se sabe
            try:
                written = os.read(self.wr_fd, WRITES_READ)
            except BlockingIOError:
                pass
            except OSError:
                _state["errors"] += 1
        try:
            self._round_open()
        finally:
            if written and not _stop.is_set():
                self.handle_writes(written)

    def _round_open(self) -> None:
        """Lo que trajo el grupo con descriptores: las aperturas de los cebos, y las escrituras de los discos sin identificador."""
        try:
            data, _emptied = fanfd.read(self.fd, events=fanfd.NOTICES)
        except BlockingIOError:
            return
        except OSError:
            _state["errors"] += 1
            time.sleep(0.1)
            return
        for mask, efd, pid in parse(data):
            if mask & FAN_Q_OVERFLOW:
                _state["overflow"] += 1
                _watch.update(since=None)   # se tiraron escrituras: ninguna raíz se da por quieta
            if efd >= 0:
                try:
                    self.handle(efd, pid, mask)
                except Exception:  # noqa: BLE001 - un evento raro no para el vigía
                    _state["errors"] += 1

    def run(self, libc) -> None:
        try:
            self._disks_moved(libc)   # los montajes de antes de marcar
            self.mark(libc)
            if not _state["marks"]:
                _state["mode"] = "unavailable"
                return
            poll = select.poll()
            poll.register(self.fd, select.POLLIN)
            for fd in (self.del_fd, self.wr_fd):
                if fd >= 0:
                    poll.register(fd, select.POLLIN)
            self._marked_at = self._canary_at = time.monotonic()
            if self._canaries_moved():
                self.mark_canaries(libc)
            try:
                engines_running()
            except Exception as err:  # noqa: BLE001 - sin ellos se comprueba al juzgar
                vitals.swallowed("ransomware.engines_running", err)
            while not _stop.is_set():
                try:
                    self._round(libc, poll)
                except Exception as err:  # noqa: BLE001 - una vuelta rara no para el vigía
                    _state["errors"] += 1
                    vitals.swallowed("ransomware.run", err)
                    time.sleep(0.1)
        except Exception:   # no llegó a empezar: lo cuenta vitals.thread_died
            _state["mode"] = "failed"
            raise
        finally:
            _state["mode"] = "off" if _stop.is_set() else _state["mode"]
            fanfd.retire(self.fd)
            fanfd.release(self.fd)
            for fd in (self.del_fd, self.wr_fd):
                if fd >= 0:
                    try:
                        os.close(fd)
                    except OSError:
                        pass


def _by_fid(libc, also: int = 0) -> tuple[int, str]:
    """Un grupo de avisos con identificador en vez de descriptor, y cuánto trae cada uno: el directorio y el nombre (y `also`), o
    solo el identificador."""
    for how, mode in ((FAN_REPORT_DIR_FID | FAN_REPORT_NAME | also, "dir_fid"), (FAN_REPORT_FID, "fid")):
        try:
            fd = libc.fanotify_init(FAN_CLASS_NOTIF | FAN_CLOEXEC | FAN_NONBLOCK | how, os.O_RDONLY | os.O_CLOEXEC)
        except (OSError, AttributeError):
            fd = -1
        if fd >= 0:
            return fd, mode
    return -1, "unavailable"


def start(wake=None, enforce=None, cfg: dict | None = None) -> str:
    """on / unavailable / off (sin raíces de datos)."""
    if _state["mode"] == "on":
        return "on"
    if not (hasattr(os, "geteuid") and os.geteuid() == 0):
        _state["mode"] = "unavailable"
        return "unavailable"
    roots = data_roots(cfg)
    _state["roots"] = roots
    if not roots:
        _state["mode"] = "off"
        return "off"
    w = Watch(roots, wake, enforce)
    try:
        libc = w._libc()
        flags = os.O_RDONLY | getattr(os, "O_LARGEFILE", 0) | os.O_CLOEXEC
        w.fd = libc.fanotify_init(FAN_CLASS_NOTIF | FAN_CLOEXEC | FAN_NONBLOCK, flags)
    except (OSError, AttributeError):
        w.fd = -1
    if w.fd < 0:
        _state["mode"] = "unavailable"
        return "unavailable"
    # los grupos de escrituras y de borrados. Con el nombre de cada fichero (≥ 5.9) o solo lo que lo identifica (≥ 5.1); antes,
    # las escrituras van con descriptor y los borrados no se ven
    w.wr_fd, _state["write_mode"] = _by_fid(libc, FAN_REPORT_FID)
    w.del_fd, _state["delete_mode"] = _by_fid(libc)
    if w.wr_fd < 0:
        _state["write_mode"] = "fd"
    _stop.clear()
    _state.update(mode="on", fd=w.fd)
    _reader[0] = threading.Thread(target=w.run, args=(libc,), name="arx-ransomware", daemon=True)
    _reader[0].start()
    return "on"


def stop() -> None:
    _stop.set()


def let_go(timeout: float = LET_GO_S) -> bool:
    """El guardián que se va: suelta el grupo y espera, con tope, a que acabe su lector. Cada aviso de fanotify trae un
    descriptor abierto en nombre del guardián, también el de las llaves que reescribe el gate, y desde que deja su
    registro en el núcleo ya no puede abrirlas."""
    t = _reader[0]
    _stop.set()
    if t is None or not t.is_alive():
        return True
    if _state["mode"] == "on" and _state["fd"] >= 0:
        fanfd.retire(_state["fd"])      # despierta al lector: lee fin de fichero
    t.join(timeout)
    return not t.is_alive()


def status() -> dict:
    return {k: (list(v) if isinstance(v, list) else v) for k, v in _state.items() if k != "fd"}
