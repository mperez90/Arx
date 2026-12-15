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
import os
import re
import select
import signal
import struct
import threading
import time

from arx.i18n import tr
from arx.modules import fanfd

FAN_CLASS_NOTIF, FAN_CLOEXEC, FAN_NONBLOCK = 0x0, 0x1, 0x2
FAN_CLOSE_WRITE = 0x00000008
FAN_OPEN = 0x00000020
FAN_Q_OVERFLOW = 0x00004000
FAN_MARK_ADD, FAN_MARK_FLUSH, FAN_MARK_MOUNT, FAN_MARK_FILESYSTEM = 0x1, 0x80, 0x10, 0x100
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
HEAD_BYTES = 1024          # un PDF puede llevar basura antes de «%PDF» (la norma permite 1 KB)
# Sin su firma, ¿qué hay en su lugar? En los primeros 64 bytes: lo cifrado (aunque sea solo la cabecera, o a saltos de
# 16 como BlackCat) es binario y variado: ≤ 0,77 de caracteres de texto y ≥ 5,3 bits por byte (al azar: ≤ 0,64 y
# ≥ 5,4). Una página de error HTML o un JSON guardados como .pdf, base64, hex: texto (~1,0). Ceros: 0 bits.
HEAD_PROBE = 64
HEAD_TEXT_MAX = 0.85
HEAD_ENTROPY_MIN = 4.5


def destroyed(path: str) -> bool | None:
    """True si el fichero ya no empieza como promete su extensión y lo que hay parece cifrado (destruido); False si
    empieza bien; None si no se sabe (otra extensión, vacío, ilegible o sin firma pero sin aspecto de cifrado)."""
    if not EXT_MAGIC.get(_promised_ext(path)):
        return None
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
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
_touched_by: dict[str, str] = {}    # clave del vigía (pid:… o cg:…) → ref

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


def canary_touched(pid: int, now: float | None = None, directory: str | None = None) -> bool:
    """¿Abrió un cebo hace poco? Con `directory`: ¿uno de ese directorio?"""
    rec = _baited.get(int(pid))
    if rec is None or ((time.monotonic() if now is None else now) - rec["at"]) > BAIT_MEMORY_S:
        return False
    return directory is None or os.path.normpath(directory) in rec["dirs"]


# ── raíces de datos ──────────────────────────────────────────────────────────
def _read(path: str, limit: int = 1 << 20) -> str:
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read(limit)
    except OSError:
        return ""


def samba_paths(text: str | None = None) -> list[str]:
    text = _read("/etc/samba/smb.conf") if text is None else text
    return [m.group(1).strip() for m in re.finditer(r"(?im)^\s*path\s*=\s*(/\S[^\n;#]*)", text)]


def nfs_exports(text: str | None = None) -> list[str]:
    text = _read("/etc/exports") if text is None else text
    return [line.split()[0] for line in text.splitlines() if line.strip().startswith("/")]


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
    for line in _read("/proc/self/mountinfo").splitlines():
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
    return any(data[off:off + len(sig)] == sig for off, sig in MAGIC)


def looks_encrypted(path: str) -> bool | None:
    """True si lo que hay al principio parece cifrado; False si no; None si no se puede leer o es pequeño."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NOATIME", 0)
                     | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        try:   # O_NOATIME solo vale para el dueño o root
            fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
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
    raw = _read(f"/proc/{pid}/stat", 4096)
    try:
        fields = raw.rsplit(")", 1)[1].split()
        out["ppid"], out["start"] = int(fields[1]), int(fields[19])
    except (IndexError, ValueError):
        pass
    cg = _read(f"/proc/{pid}/cgroup", 4096).strip().splitlines()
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


def start_touched(keys, since: float, paths: list[str]) -> str:
    """Abre la lista de lo tocado por un cifrador recién señalado (sus claves de pid y de sesión la siguen)."""
    import hashlib
    ref = hashlib.sha256(f"{sorted(keys)}|{since}".encode()).hexdigest()[:12]
    with _lock:
        _touched[ref] = {"since": since, "paths": list(dict.fromkeys(paths))[:TOUCHED_MAX], "at": time.time()}
        for k in keys:
            if k:
                _touched_by[k] = ref
    return ref


def note_touched(key: str, path: str) -> None:
    ref = _touched_by.get(key)
    if not ref:
        return
    e = _touched.get(ref)
    if not e or time.time() - e["at"] > TOUCHED_FOR_S:
        _touched_by.pop(key, None)
        return
    if len(e["paths"]) < TOUCHED_MAX and (not e["paths"] or e["paths"][-1] != path):
        e["paths"].append(path)


def flush_touched() -> None:
    from arx import config
    with _lock:
        if not _touched:
            return
        saved = config.read_json(_touched_path(), {}) or {}
        for ref, e in _touched.items():
            saved[ref] = {"since": e["since"], "paths": list(dict.fromkeys(e["paths"]))[:TOUCHED_MAX], "at": e["at"]}
        for ref in sorted(saved, key=lambda r: saved[r].get("at") or 0)[:-TOUCHED_KEEP]:
            saved.pop(ref, None)
        for ref in [r for r, e in _touched.items() if time.time() - e["at"] > TOUCHED_FOR_S]:
            _touched.pop(ref, None)
        config.write_json(_touched_path(), saved, soft=True)


def touched(ref: str) -> dict:
    """{since, paths} de lo que tocó el cifrador de esa referencia (de memoria o del estado)."""
    from arx import config
    if not ref:
        return {}
    e = _touched.get(ref)
    if e:
        return {"since": e["since"], "paths": list(e["paths"])}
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


class Watch:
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
                if libc.fanotify_mark(self.fd, FAN_MARK_ADD, FAN_OPEN, AT_FDCWD, os.fsencode(c["path"])) == 0:
                    ids.add((int(c["dev"]), int(c["ino"])))
            except (KeyError, TypeError, ValueError):
                continue
        self.canary_ids = ids
        _state["canary_marks"] = len(ids)
        return len(ids)

    def _canaries_moved(self) -> bool:
        from arx.modules import ransomcanary
        try:
            st = os.stat(ransomcanary._path())
            sig = (st.st_ino, st.st_mtime_ns, st.st_size)
        except OSError:
            sig = None
        if sig == self._canary_sig:
            return False
        self._canary_sig = sig
        return True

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
        wanted = watch_mounts(self.roots)
        marked, failed = [], []
        t_mark = time.time()
        for m in wanted:
            ok = False
            for how in (FAN_MARK_FILESYSTEM, FAN_MARK_MOUNT):   # el de montaje, solo en un kernel anterior a 4.20
                ctypes.set_errno(0)
                if libc.fanotify_mark(self.fd, FAN_MARK_ADD | how, FAN_CLOSE_WRITE, AT_FDCWD, os.fsencode(m)) == 0:
                    marked.append(m if how == FAN_MARK_FILESYSTEM else f"{m} (mount)")
                    ok = True
                    break
            if not ok:
                failed.append({"path": m, "errno": ctypes.get_errno()})
        _state.update(marks=marked, failed=failed)
        # desde la PRIMERA marca sin fallos, toda escritura de estas raíces pasa por handle(); re-marcar (montajes
        # nuevos) no lo mueve. Con un montaje sin marcar, nada se da por quieto
        if failed:
            _watch.update(since=None, roots=())
        elif _watch.get("since") is None or _watch.get("roots") != tuple(self.roots):
            watched_since(self.roots, t_mark)

    def handle(self, efd: int, pid: int, mask: int = FAN_CLOSE_WRITE) -> None:
        try:
            path = os.readlink(f"/proc/self/fd/{efd}")
            if mask & FAN_OPEN and not mask & FAN_CLOSE_WRITE:
                st = os.fstat(efd)
                if pid != os.getpid() and (st.st_dev, st.st_ino) in self.canary_ids:
                    bait(pid, path=path)   # leyó un cebo: lo que cifre a su lado ya basta
                    _state["baited"] = _state.get("baited", 0) + 1
                return
        except OSError:
            return
        finally:
            os.close(efd)
        _state["events"] += 1
        if not under(path, self.roots):
            return
        wrote(path, self.roots)
        if pid == os.getpid():
            return
        self.note(pid, path)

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
        return True

    def _early_stop(self, pid: int, paths: list[str]) -> bool:
        """SIGSTOP en el instante de la decisión, con lo barato de `attribution`: nunca a Arx, a init ni a un demonio
        protegido, y solo si es dueño de lo que destruyó (un descriptor pasado a journald o a D-Bus sale como suyo).
        Congelarlo con su familia, o soltarlo, lo decide `analyze` después."""
        if not self.enforce() or pid in (os.getpid(), 1):
            return False
        try:
            exe = os.readlink(f"/proc/{pid}/exe")
            with open(f"/proc/{pid}/status", encoding="ascii", errors="replace") as f:
                uids = next((line.split()[1:5] for line in f if line.startswith("Uid:")), [])
        except OSError:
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
        if _signal(pid, signal.SIGSTOP):
            _state["early"] = _state.get("early", 0) + 1
            return True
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

    def run(self, libc) -> None:
        try:
            self.mark(libc)
            if not _state["marks"]:
                _state["mode"] = "unavailable"
                return
            poll = select.poll()
            poll.register(self.fd, select.POLLIN)
            marked_at = canary_at = time.monotonic()
            if self._canaries_moved():
                self.mark_canaries(libc)
            while not _stop.is_set():
                try:
                    ready = poll.poll(POLL_MS)
                except OSError:
                    _state["errors"] += 1
                    time.sleep(0.1)
                    continue
                now = time.monotonic()
                if now - marked_at >= MARK_EVERY_S:
                    self.mark(libc)   # montajes nuevos (un disco de datos que se monta después)
                    marked_at = now
                if now - canary_at >= CANARY_CHECK_S:
                    canary_at = now
                    if self._canaries_moved():
                        self.mark_canaries(libc)
                if not ready:
                    continue
                try:
                    data = os.read(self.fd, 65536)
                except BlockingIOError:
                    continue
                except OSError:
                    _state["errors"] += 1
                    time.sleep(0.1)
                    continue
                for mask, efd, pid in parse(data):
                    if mask & FAN_Q_OVERFLOW:
                        _state["overflow"] += 1
                        _watch.update(since=None)   # se tiraron escrituras: ninguna raíz se da por quieta
                    if efd >= 0:
                        try:
                            self.handle(efd, pid, mask)
                        except Exception:  # noqa: BLE001 - un evento raro no para el vigía
                            _state["errors"] += 1
        finally:
            _state["mode"] = "off" if _stop.is_set() else _state["mode"]
            fanfd.retire(self.fd)
            fanfd.release(self.fd)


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
    _stop.clear()
    _state.update(mode="on", fd=w.fd)
    threading.Thread(target=w.run, args=(libc,), name="arx-ransomware", daemon=True).start()
    return "on"


def stop() -> None:
    _stop.set()


def status() -> dict:
    return {k: (list(v) if isinstance(v, list) else v) for k, v in _state.items() if k != "fd"}
