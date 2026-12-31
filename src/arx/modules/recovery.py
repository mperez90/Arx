"""Arx · recovery: lo que un cifrador alcanzó a reescribir, de vuelta con un toque (B3, 0.1.0)

El vigía de ransomware congela al cifrador en segundos, pero lo que ya reescribió (decenas de ficheros) se perdía si no
había copia. Aquí, cada hora, una versión de cada raíz de datos, la más barata que permita su sistema de ficheros:

  · btrfs: una instantánea de solo lectura del subvolumen que la contiene, en
    `<subvolumen>/.arx-snapshots/` (solo root). Coste: metadatos.
  · ZFS: `zfs snapshot <dataset>@arx-…`; se leen en `<montaje>/.zfs/snapshot/`.
  · LVM thin: `lvcreate -s` del volumen fino (con su activación omitida); para leerla se activa y se monta en solo
    lectura un momento. Si el pool pasa del 80 %, no se hace y se avisa.
  · Copias protegidas, donde no hay nada de eso (ext4, XFS sobre una partición: lo normal en un VPS): un espejo
    incremental en `/var/lib/arx/recovery/` (solo root), con enlaces duros para lo que no cambió y reflink donde el
    sistema lo permite. Con presupuesto, uno para todas las raíces: como mucho `recovery.copies_max_gb` (20 por defecto) y
    nunca más del 10 % del disco que las guarda; la mitad se reparte por igual y la otra es de quien la necesite. Lo que
    no cabe, no se copia y se dice. Ficheros de más de 512 MB, tampoco. El repositorio de otro programa de copias (borg,
    restic, kopia, rsnapshot), lo último y solo en la mitad del sitio; las copias de Arx que haya dentro, no.

Se guardan 24 horarias y una diaria de los últimos 7 días.

`arx recover <id>` (o el botón «Recuperar» del aviso) toma la lista de ficheros que tocó ESE cifrador (la guarda el
vigía mientras escribe) y devuelve cada uno desde la última versión ANTERIOR al ataque: si renombró (`.docx` →
`.docx.locked`), el original vuelve a su nombre. Lo cifrado no se borra: se mueve a `<montaje>/.arx-recovery/<id>/`
(mismo disco, sin copiar), como evidencia. Solo con el cifrador parado (congelado o muerto). Todo como root, sin
seguir enlaces que haya puesto un usuario (safepath) y solo dentro de la raíz de datos.

Una raíz demasiado grande para el presupuesto de copias se dice, con cuánto haría falta. Junto a esto: B4
(autoprotección) y las copias fuera del servidor.
"""
from __future__ import annotations

import calendar
import contextlib
import errno
import fcntl
import hashlib
import json
import os
import re
import secrets
import sqlite3
import stat
import subprocess
import threading
import time
from pathlib import Path

from arx import config, fswalk, runcmd
from arx.i18n import tr
from arx.modules import filecopy, firstcopy, fusefence, snapkeep
from arx.textio import textlines
from arx.modules import treeops

EVERY_S = 3600
MAX_IDLE_SKIPS = 2
KEEP_HOURLY = 24
KEEP_DAILY = 7
SNAP_DIR = ".arx-snapshots"
EVIDENCE_DIR = ".arx-recovery"
PREFIX = "arx-"
COPIES_MAX_GB = 20
COPIES_DISK_SHARE = 0.10
FILE_MAX = 512 << 20
WALK_MAX = 200_000
LATE_MAX = 1000                  # carpetas de repositorios que se dejan para el final; las demás, en su turno
OVER = 1.25                      # tan por encima del presupuesto (se bajó, o es de una versión anterior), se quitan versiones
INDEX_DB = "index.db"            # el índice de una versión de copias (rel → metadatos), en el disco: no en memoria
INDEX_BATCH = 1000              # filas del índice por escritura
RACY_S = 60.0                   # un fichero tocado tan cerca de una versión pudo cambiar después con la misma fecha (lo
#                                 escrito por mmap la pone al ensuciar la página, no al escribir): no basta su fecha
RECOUNT_S = 86400               # lo que ocupan las copias, contado otra vez como mucho una vez al día si falta sitio
THIN_FULL = 80.0                # % ocupado: ni una instantánea más en un pool fino, y las de más de un día empiezan a irse
THIN_TIGHT = 95.0              # y aquí se van también las del último día, menos la última; en ZFS, hasta aquí se hacen
CMD_TIMEOUT_S = 120
OWN_FSID = ("btrfs", "zfs", "ext4", "ext3")      # sistemas cuyo f_fsid va escrito en el disco
XFS_IOC_FSGEOMETRY_V1 = 0x80705864               # _IOR('X', 100, struct xfs_fsop_geom_v1): el UUID, en [64:80]
AWAY_S = 86400                  # lo que se espera a un volumen que no está montado, si en su carpeta aparecen ficheros
TICK_LOCK_S = 60.0              # lo que espera una vuelta a que otro proceso suelte las versiones
DROP_LOCK_S = 5.0               # y lo que espera una petición de quitarlas
NUDGE_S = 30.0                 # entre dos vueltas adelantadas, como mínimo
GROWING_S = 10.0               # si la lista de un caso creció hace menos, quien los cambia sigue
SAFETY_S = 2.0                 # una versión hecha en los 2 s antes del primer fichero cifrado no cuenta
FICLONE = 0x40049409
COPY_MODE = 0o1600             # de los ficheros de las copias; el bit de más, para keepguard (keepguard.MARK_MODE)
_name_re = re.compile(r"^arx-(\d{8}T\d{6})$")
_key_re = re.compile(r"[0-9a-f]{12}")                      # la carpeta de copias de una raíz (_rootkey)
_REPO_FILES = ("config", "kopia.repository.f")            # lo que dice que una carpeta es un repositorio (_repository)
_rotated_re = re.compile(r"/(?:alpha|beta|gamma|delta|hourly|daily|weekly|monthly|yearly)\.\d+$")   # rsnapshot


def _state_path():
    return config.state_dir() / "recovery.json"


def _copies_root():
    return config.state_dir() / "recovery"


def _load() -> dict:
    d = config.read_json(_state_path(), {}) or {}
    d.setdefault("roots", {})
    return d


def _save(d: dict) -> None:
    config.write_json(_state_path(), d)


def _run(argv: list[str], timeout: int = CMD_TIMEOUT_S) -> tuple[int, str]:
    try:
        r = runcmd.run(argv, capture_output=True, text=True, timeout=timeout, env={"LC_ALL": "C"})
        return r.returncode, (r.stdout or "") + (r.stderr or "")
    except (OSError, subprocess.TimeoutExpired) as e:
        return 127, type(e).__name__


def settings(cfg: dict | None) -> dict:
    r = (cfg or {}).get("recovery") or {}
    gb = r.get("copies_max_gb")
    return {"enabled": r.get("enabled", True) is not False,
            "copies": r.get("copies", True) is not False,
            "copies_max_gb": gb if isinstance(gb, (int, float)) and not isinstance(gb, bool) and gb >= 0
            else COPIES_MAX_GB}


# ── dónde vive cada raíz ─────────────────────────────────────────────────────
def mounts(text: str | None = None) -> list[dict]:
    """Los montajes (/proc/self/mountinfo): punto, tipo y origen."""
    if text is None:
        try:
            with open("/proc/self/mountinfo", encoding="utf-8", errors="replace", newline="\n") as f:
                text = f.read()
        except OSError:
            return []
    out = []
    for line in textlines(text):
        left, sep, right = line.partition(" - ")
        a, b = left.split(), right.split()
        if not sep or len(a) < 5 or len(b) < 2:
            continue
        out.append({"mount": a[4].replace("\\040", " "), "root": a[3], "fstype": b[0], "source": b[1]})
    return out


def mount_of(path: str, table: list[dict]) -> dict | None:
    best = None
    for m in table:
        mp = m["mount"]
        if (path == mp or path.startswith(mp.rstrip("/") + "/")) and (best is None or len(mp) > len(best["mount"])):
            best = m
    return best


def _btrfs_subvolume(path: str, mount: str) -> str | None:
    """El subvolumen que contiene `path`: el antepasado más cercano con inodo 256 (BTRFS_FIRST_FREE_OBJECTID)."""
    p = path
    while True:
        try:
            if os.stat(p).st_ino == 256:
                return p
        except OSError:
            return None
        if p == mount or p == "/":
            return None
        p = os.path.dirname(p)


def _is_lvm(source: str, sys_block: str = "/sys/block") -> bool:
    """¿Es un volumen lógico de LVM? Por el device-mapper (dm-N con uuid «LVM-…»), sin lanzar `lvs`: en un disco
    normal, lanzarlo cada ciclo y por raíz era el mayor gasto de CPU en reposo (perfil de campo, 9-dic)."""
    try:
        name = os.path.basename(os.path.realpath(source))
        if not name.startswith("dm-"):
            return False
        with open(os.path.join(sys_block, name, "dm", "uuid"), encoding="ascii", errors="replace", newline="\n") as f:
            return f.read().startswith("LVM-")
    except OSError:
        return False


def _lv_device(root: str, source: str, sys_dev: str = "/sys/dev/block") -> str:
    """El dispositivo de un volumen con su nombre de ahora: en la tabla de montajes sigue el que tenía al montarlo, y con
    `lvrename` o `vgrename` ese ya no existe."""
    try:
        n = os.stat(root).st_dev
        with open(os.path.join(sys_dev, f"{os.major(n)}:{os.minor(n)}", "dm", "name"), encoding="ascii", newline="\n") as f:
            name = f.read().strip()
    except (OSError, ValueError):
        return source
    return f"/dev/mapper/{name}" if name and "/" not in name else source


_backends: dict = {}
BACKEND_TTL_S = 6 * 3600


def _backend_cached(root: str, cfg: dict | None, now: float) -> dict:
    """El ciclo de versiones no vuelve a detectar el sistema de ficheros de cada raíz cada 5 min: el mismo montaje da
    el mismo resultado durante 6 h (un montaje nuevo o cambiado se detecta en el acto)."""
    table = mounts()
    m = mount_of(root, table)
    key = (root, m and m["mount"], m and m["source"], m and m["fstype"], settings(cfg)["copies"])
    hit = _backends.get(key)
    if hit and now - hit[0] < BACKEND_TTL_S:
        return hit[1]
    b = backend_for(root, cfg, table)
    if not b.get("unsure"):
        _backends[key] = (now, b)
    return b


def _look_again(root: str, cfg: dict | None, now: float) -> dict:
    """Vuelve a detectarlo: el volumen ya no se llama como se apuntó."""
    for key in [k for k in _backends if k[0] == root]:
        del _backends[key]
    return _backend_cached(root, cfg, now)


def _settled_backend(b: dict, back: dict | None) -> dict:
    """Si LVM no contestó no se sabe qué volumen es: sigue siendo el apuntado, y no uno sin instantáneas."""
    return {**b, **back} if b.get("unsure") and (back or {}).get("kind") == "lvm-thin" else b


def backend_for(root: str, cfg: dict | None = None, table: list[dict] | None = None, which=None) -> dict:
    """{root, kind, …}: «btrfs», «zfs», «lvm-thin», «copies» o None (con `why`). La presencia de btrfs, zfs y lvs, por
    runcmd.tool (las carpetas del sistema), como cuando se lanzan."""
    which = which or runcmd.tool
    s = settings(cfg)
    m = mount_of(root, mounts() if table is None else table)
    if not m:
        return {"root": root, "kind": None, "why": tr("no mount found")}
    out = {"root": root, "mount": m["mount"], "fstype": m["fstype"], "source": m["source"]}
    if m["fstype"] == "btrfs" and which("btrfs"):
        sub = _btrfs_subvolume(root, m["mount"])
        if sub:
            return {**out, "kind": "btrfs", "subvol": sub}
    if m["fstype"] == "zfs" and which("zfs"):
        return {**out, "kind": "zfs", "dataset": m["source"]}
    dev = _lv_device(root, m["source"]) if m["fstype"] in ("ext4", "xfs", "ext3") else ""
    if dev.startswith("/dev/") and _is_lvm(dev) and which("lvs"):
        rc, txt = _run(["lvs", "--noheadings", "--separator", "|", "-o", "lv_attr,vg_name,lv_name,pool_lv",
                        dev], timeout=20)
        parts = txt.strip().split("|") if rc == 0 else []
        if len(parts) == 4 and parts[0].strip().startswith("V") and parts[3].strip():
            return {**out, "kind": "lvm-thin", "vg": parts[1].strip(), "lv": parts[2].strip(),
                    "pool": parts[3].strip()}
        if rc != 0:
            out["unsure"] = True
    if s["copies"]:
        return {**out, "kind": "copies"}
    return {**out, "kind": None, "why": tr("no snapshot filesystem and copies are off")}


def _rootkey(root: str) -> str:
    return hashlib.sha256(os.fsencode(root)).hexdigest()[:12]


def _stamp(now: float) -> str:
    return time.strftime("%Y%m%dT%H%M%S", time.gmtime(now))


def _dated(name: str) -> bool:
    """¿Es el nombre de una versión de Arx? Con una fecha que exista: `arx-20261399T000000` lo puso otro."""
    try:
        return bool(_name_re.match(name)) and _at(name) > 0
    except (ValueError, OverflowError):
        return False


# ── hacer y borrar versiones ─────────────────────────────────────────────────
def _snap_dir(b: dict) -> str:
    return os.path.join(b["subvol"], SNAP_DIR)


def _full(b: dict) -> float | None:
    """El % ocupado de donde viven las instantáneas de `b`: el pool fino; en ZFS, el pool o la cuota (que también las cuenta)
    que esté más llena. None si no se sabe, o si no son instantáneas de esas."""
    try:
        if b.get("kind") == "lvm-thin":
            rc, txt = _run(["lvs", "--noheadings", "-o", "data_percent", f"{b['vg']}/{b['pool']}"], timeout=20)
            return float(txt.strip() or 0) if rc == 0 else None
        if b.get("kind") == "zfs":
            parts = b["dataset"].split("/")
            rc, txt = _run(["zfs", "list", "-H", "-p", "-o", "used,available,quota",
                            *("/".join(parts[:i + 1]) for i in range(len(parts)))], timeout=20)
            if rc != 0:
                return None
            most = 0.0
            for i, line in enumerate(txt.strip("\n").split("\n")):
                used, free, quota = (int(x) if x.isdigit() else 0 for x in line.split("\t"))
                total = quota or (used + free if i == 0 else 0)
                most = max(most, 100.0 * used / total if total else 0.0)
            return round(most, 2)
    except (ValueError, KeyError):
        pass
    return None


def take(b: dict, now: float, cfg: dict | None = None) -> tuple[str | None, str | None]:
    """(nombre de la versión, error)."""
    name = PREFIX + _stamp(now)
    kind = b.get("kind")
    if kind == "btrfs":
        try:
            snapkeep.btrfs_take(b["subvol"], _snap_dir(b), name)
        except OSError as e:
            return None, e.strerror or type(e).__name__
        return name, None
    if kind == "zfs":
        p = _full(b)
        if p is not None and p >= THIN_TIGHT:
            return None, tr("the ZFS pool, or its quota, is {p} % full: no snapshot (it would fill it)", p=f"{p:g}")
        rc, txt = _run(["zfs", "snapshot", f"{b['dataset']}@{name}"])
        if rc != 0:
            return None, txt.strip()[:200]
        return name, None if snapkeep.hold(_run, b["dataset"], [name]) else tr("ZFS did not let Arx hold it")
    if kind == "lvm-thin":
        p = _full(b)
        if p is not None and p >= THIN_FULL:
            return None, tr("the thin pool is {p} % full: no snapshot (it would fill it)", p=f"{p:g}")
        used, k = snapkeep.thin(_run, b["vg"]) or {}, 0
        while name in used and k < 60:       # otro volumen del grupo tiene ya una de este segundo
            k += 1
            name = PREFIX + _stamp(now + k)
        rc, txt = _run(["lvcreate", "-q", "-s", "-pr", "-n", name, f"{b['vg']}/{b['lv']}"])
        return (name, None) if rc == 0 else (None, txt.strip()[:200])
    if kind == "copies":
        try:
            return copy_version(b, name, cfg)
        except (OSError, sqlite3.Error) as e:   # a medias no vale: fuera, y se dice por qué en el estado y en el aviso
            treeops.rmtree(_copies_root() / _rootkey(b["root"]) / (name + ".part"), ignore_errors=True)
            return None, tr("the copy could not be written to the disk ({err})",
                            err=getattr(e, "strerror", None) or type(e).__name__)
    return None, b.get("why") or tr("no backend")


def drop(b: dict, name: str) -> bool:
    kind = b.get("kind")
    if not _dated(name):
        return False
    _stay()
    if kind == "btrfs":
        try:
            snapkeep.btrfs_drop(_snap_dir(b), name)
        except OSError:
            return False
        return True
    if kind == "zfs":
        snapkeep.held.free(b, name)
        snapkeep.release(_run, f"{b['dataset']}@{name}")
        return snapkeep.remove(_run, ["zfs", "destroy", f"{b['dataset']}@{name}"], "busy")
    if kind == "lvm-thin":
        snapkeep.held.free(b, name)
        return snapkeep.remove(_run, ["lvremove", "-q", "-y", f"{b['vg']}/{name}"], "in use")
    if kind == "copies":
        return _drop_copy(_copies_root() / _rootkey(b["root"]), name)
    return False


def existing(b: dict):
    """Las versiones que siguen ahí de verdad, y de una instantánea también su número (snapkeep): alguien pudo borrarlas,
    o el sistema de ficheros se rehízo, y el estado no lo sabe. Una lectura por backend: un directorio, o un `lvs` para
    todo el grupo. None si no se pudo saber (un `lvs` que tarda, un error de E/S): eso NO es «no queda ninguna»
    (revisión de código: se olvidaban y nadie las podaba)."""
    kind = b.get("kind")
    try:
        if kind == "btrfs":
            return {n: i for n, i in snapkeep.listed(_snap_dir(b)).items() if _dated(n)}
        if kind == "zfs":
            return {n: i for n, i in snapkeep.listed(os.path.join(b["mount"], ".zfs", "snapshot")).items()
                    if _dated(n)}
        if kind == "copies":
            base = _copies_root() / _rootkey(b["root"])
            return {n for n in os.listdir(base) if _dated(n)
                    and ((base / n / INDEX_DB).is_file() or (base / n / "index.json").is_file())}
    except FileNotFoundError:
        return set()   # el directorio de versiones ya no está: de verdad no queda ninguna
    except OSError:
        return None
    if kind == "lvm-thin":
        lvs = snapkeep.thin(_run, b["vg"])
        if lvs is None or b["lv"] not in lvs:       # el volumen se llama ahora de otra manera (lvrename)
            return None
        # de otro volumen del grupo no es una versión de este; sin origen (se quitó el suyo), solo si se apuntó como suya
        noted = {v["name"] for v in (_load()["roots"].get(b["root"]) or {}).get("versions") or []} \
            if any(not v["origin"] for v in lvs.values()) else ()
        return {n: f"{v['id']}{'r' if v['ro'] else 'w'}" for n, v in lvs.items()
                if _dated(n) and (v["origin"] == b["lv"] or (not v["origin"] and n in noted))}
    return set()


def fs_id(b: dict) -> str:
    """La identidad del sistema de ficheros de la raíz: si cambia (se rehízo, se montó otro), sus versiones no valen. El número
    que él mismo guarda, donde lo tiene: el del dispositivo cambia de un arranque a otro. El de xfs va aparte (`_fs_uuid`):
    esto lo lee también una versión anterior."""
    head = f"{b.get('kind')}|{b.get('source')}|"
    try:
        if b.get("fstype") in OWN_FSID:
            n = getattr(os.statvfs(b["root"]), "f_fsid", 0)
            if n:
                return f"{head}={n:x}"
        return f"{head}{os.stat(b['root']).st_dev}"
    except OSError:
        return f"{head}?"


def _fs_uuid(b: dict) -> str | None:
    """El que un xfs guarda en su cabecera (su `f_fsid` es el número del dispositivo). "" si no es xfs o no lo tiene; None si
    esta vez no se pudo leer."""
    if b.get("fstype") != "xfs":
        return "" if b.get("fstype") else None
    try:
        fd = os.open(b["root"], os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            buf = bytearray(112)
            fcntl.ioctl(fd, XFS_IOC_FSGEOMETRY_V1, buf)
        finally:
            os.close(fd)
    except OSError as e:
        return "" if e.errno == errno.ENOTTY else None
    return buf[64:80].hex() if any(buf[64:80]) else ""


def _old_fs_id(b: dict) -> str:
    """Como se apuntaba antes de guardar el número propio."""
    try:
        return f"{b.get('kind')}|{b.get('source')}|{os.stat(b['root']).st_dev}"
    except OSError:
        return ""


def _same_fs(was: str | None, b: dict, uuid=None) -> bool | None:
    """¿Es el sistema de ficheros que se apuntó? El número que él guarda basta: el nombre del dispositivo cambia al arrancar
    con otro disco, y con `lvrename`. De uno apuntado solo con el del dispositivo, que cambia de un arranque a otro, vale el
    nombre del volumen (el de /dev/mapper es fijo). `uuid`: [el del xfs, el `fs` con el que se apuntó]; decide mientras `fs`
    siga siendo ese (una versión anterior no lo lleva al día). None: esta vez no se puede saber."""
    ident = fs_id(b)
    if was and isinstance(uuid, list) and len(uuid) == 2 and uuid[0] and uuid[1] == was:
        now = _fs_uuid(b)
        if now is None:
            return True if was == ident else None
        if now or b.get("fstype") != "xfs":
            return now == uuid[0] and was.partition("|")[0] == ident.partition("|")[0]
        # un xfs que ya no da el suyo (el núcleo no lo dice, o está a ceros): por `fs`, como el que nunca lo dio
    if was and was != ident and ident.endswith("|?"):
        return None
    if not was or was in (ident, _old_fs_id(b)):
        return bool(was)
    num = was.rpartition("|")[2]
    if num.isdigit() and str(b.get("source")).startswith("/dev/mapper/"):
        return was.rpartition("|")[0] == ident.rpartition("|")[0]
    return num.startswith("=") and num == ident.rpartition("|")[2] and was.partition("|")[0] == ident.partition("|")[0]


def keep(names_at: list[tuple[str, float]], now: float, until: dict[str, float] | None = None) -> set[str]:
    """Las que se quedan: las KEEP_HOURLY más recientes y la primera de cada uno de los últimos KEEP_DAILY días. Una que
    siguió valiendo sin cambios (`until`: hasta cuándo) cuenta en todos los días en que valió."""
    ordered = sorted(names_at, key=lambda x: x[1], reverse=True)
    out = {n for n, _t in ordered[:KEEP_HOURLY]}
    days: dict[str, str] = {}
    for n, t in sorted(names_at, key=lambda x: x[1]):
        end = max(t, min(float((until or {}).get(n) or 0), now))
        t = max(t, now - KEEP_DAILY * 86400) if end > t else t
        while t <= end:
            if now - t <= KEEP_DAILY * 86400:
                days.setdefault(time.strftime("%Y%m%d", time.gmtime(t)), n)
            t = min(t + 86400, end) if t < end else end + 1
    return out | set(days.values())


# ── copias protegidas ────────────────────────────────────────────────────────
class _Leaving(Exception):
    """El guardián se va: lo que se estaba haciendo se deja donde está (la vez siguiente quita lo que quede a medias)."""


LET_GO_S = 3.0                 # lo que el guardián que se va espera a que este hilo deje de escribir
_go = threading.Event()        # el guardián se va: ni una escritura más en las versiones
_turn = threading.Lock()       # la tiene el hilo mientras hace, quita o apunta versiones


def _stay() -> None:
    if _go.is_set():
        raise _Leaving


def let_go(timeout: float = LET_GO_S) -> bool:
    """El guardián que se va: el hilo de las versiones deja lo que esté haciendo, y no empieza nada más. Espera, con tope,
    a que ya no escriba: desde que el guardián deja su registro en el núcleo, el árbol de las copias es de otro."""
    _go.set()
    _rush.set()
    _wake.set()
    if not _turn.acquire(timeout=timeout):
        return False
    _turn.release()
    return True


def _reflink_or_copy(src_fd: int, dst_fd: int, still: bool = False) -> None:
    """El mismo contenido, con sus huecos. `still`: el origen no cambia mientras se lee."""
    try:
        fcntl.ioctl(dst_fd, FICLONE, src_fd)
        return
    except OSError:
        pass
    if not filecopy.data(src_fd, dst_fd, still, late=_go.is_set):
        raise _Leaving


def _attrs_of(path: str, st: os.stat_result) -> str | None:
    """Los atributos de un fichero, empaquetados; None si no se pudo saber (o ya no es el mismo)."""
    try:
        fd = fusefence.quiet(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC))
    except OSError:
        return None
    try:
        now = os.fstat(fd)
        return filecopy.packed(filecopy.read(fd)) if (now.st_dev, now.st_ino) == (st.st_dev, st.st_ino) else None
    finally:
        os.close(fd)


class _Count:
    """Lo que no se pudo mirar, contado (y no guardado: la memoria no crece con lo que falle)."""

    def __init__(self):
        self.n = 0

    def append(self, _item) -> None:
        self.n += 1


def _spool(base) -> Path:
    return Path(base) / f".walk-{os.getpid()}-{secrets.token_hex(4)}"


def _leftovers(base) -> None:
    """Lo que dejó una copia cortada a mitad (un guardián muerto): la versión a medias. La cola de su recorrido no deja
    nada (no tiene nombre desde que se abre)."""
    try:
        names = os.listdir(base)
    except OSError:
        return
    for n in names:
        if n.endswith(".part"):
            treeops.rmtree(Path(base) / n, ignore_errors=True, each=lambda _f: _stay())


def _store_bytes(base) -> int | None:
    """Lo que ocupan ya las copias de esa raíz, entero (o las copias se saldrían del presupuesto). Las versiones comparten
    ficheros por enlaces duros, todos dentro de las copias: cada uno cuenta su tamaño entre sus enlaces, sin apuntar qué
    inodos se vieron (la memoria no crece con las copias). Versión a versión, cada una con su cola; None si alguna no
    se pudo recorrer entera (entonces no se sabe cuánto queda)."""
    total, left = 0.0, _Count()
    try:
        names = os.listdir(base)
    except FileNotFoundError:
        return 0
    except OSError:
        return None
    for n in names:
        # las rutas de una versión son más largas que las de su origen: el doble de cola, o una versión que se pudo
        # hacer no se podría contar (y sin contarla no hay otra, ni se rota)
        for _d, e in fswalk.spooled(Path(base) / n, _spool(Path(base).parent), unreadable=left,
                                    max_bytes=2 * fswalk.SPOOL_MAX):
            try:
                st = e.stat(follow_symlinks=False)
            except OSError:
                continue
            total += st.st_size / max(1, st.st_nlink)
        if left.n:
            return None
    return int(round(total))


def _store_note(base) -> Path:
    return Path(base).parent / f"{Path(base).name}.store.json"


def _names(base) -> list[str]:
    return sorted(n for n in os.listdir(base) if _name_re.match(n))


def _taken(base, short: bool = False) -> int | None:
    """`_store_bytes`, sin recorrer todas las versiones cada vez: lo contado se apunta, y al hacer o quitar una versión se
    suma lo que se copió o se resta lo que solo estaba en ella. Vale mientras las versiones que hay sean las apuntadas;
    si no, y si falta sitio (`short`) y hace un día que no se cuenta, se cuentan todas."""
    try:
        names = _names(base)
    except FileNotFoundError:
        return 0
    except OSError:
        return None
    d = config.read_json(_store_note(base), {}) or {}
    got, at = d.get("bytes"), d.get("counted")
    if d.get("names") == names and type(got) is int and got >= 0 and isinstance(at, (int, float)) \
            and not (short and not 0 <= time.time() - at < RECOUNT_S):
        return got
    total = _store_bytes(base)
    if total is not None:
        _note_taken(base, names, total, time.time())
    return total


def _note_taken(base, names: list[str], total: int, counted: float) -> None:
    try:
        config.write_json(_store_note(base), {"names": names, "bytes": max(0, int(total)), "counted": counted})
    except OSError as e:
        config.say_unwritten(_store_note(base), e)      # sin apuntar, la vez siguiente se cuentan


def _drop_copy(base: Path, name: str) -> bool:
    """Fuera una versión de copias, y lo que solo estaba en ella, restado de lo que ocupan. Primero pierde su nombre: a
    medio quitar ya no es una versión, y lo que quede lo quita `_leftovers`."""
    d = config.read_json(_store_note(base), {}) or {}
    noted = isinstance(d.get("names"), list) and name in d["names"] and type(d.get("bytes")) is int
    rest = [n for n in d["names"] if n != name] if noted else []
    at = base / (name + ".part")
    try:           # si se corta aquí, las que hay no son las apuntadas y se vuelven a contar
        os.rename(base / name, at)
    except OSError:
        at = base / name
        if noted:
            _note_taken(base, rest, d["bytes"], d.get("counted") or 0)
    freed = 0

    def last_link(f) -> None:
        nonlocal freed
        _stay()
        st = os.lstat(f)
        freed += st.st_size if st.st_nlink == 1 else 0
    gone = treeops.rmtree(at, ignore_errors=True, each=last_link)            # tiene la forma del árbol que copia
    if noted and gone:
        _note_taken(base, rest, d["bytes"] - freed, d.get("counted") or 0)
    return gone or at.suffix == ".part"


class _Index:
    """El índice de una versión de copias (rel → metadatos): en el disco (INDEX_DB, sqlite, se pregunta fila a fila) o,
    el de una versión de antes, index.json entero."""

    ROW = ("size", "mtime_ns", "mode", "uid", "gid")

    def __init__(self, vdir):
        self.db, self.legacy = None, None
        self.meta: dict = {}          # de la versión: cuándo se hizo, cuántos ficheros vio y si no faltó nada
        p = Path(vdir) / INDEX_DB
        if p.is_file():
            try:
                self.db = sqlite3.connect(p.absolute().as_uri() + "?mode=ro", uri=True)   # solo para leer
                self.db.execute("PRAGMA query_only = 1")
                self.db.execute("PRAGMA cache_size = -2048")
            except sqlite3.Error:
                self.db = None
                return
            try:
                self.meta = dict(self.db.execute("SELECT k, v FROM v WHERE k NOT LIKE '#%'"))
                self.ROW = (*_Index.ROW, "ctime_ns", "ino")
            except sqlite3.Error:      # el de una versión de antes: sin eso
                self.meta = {}
            ask = ", ".join(self.ROW)                                 # nombres de aquí, no de fuera
            if self.meta.get("attrs"):       # «» sin atributos; NULL, no se pudo saber
                self.ROW = (*self.ROW, "attrs")
                ask += ", CASE WHEN f.attrs = 0 THEN '' ELSE (SELECT v FROM v WHERE k = '#' || f.attrs) END"
            self.ask = f"SELECT {ask} FROM f WHERE rel = ?"
            return
        try:
            with open(Path(vdir) / "index.json", encoding="utf-8", newline="\n") as f:
                self.legacy = json.load(f)
        except (OSError, ValueError):
            self.legacy = None

    def get(self, rel: str) -> dict | None:
        if self.db is not None:
            try:
                row = self.db.execute(self.ask, (os.fsencode(rel),)).fetchone()
            except sqlite3.Error:
                return None
            out = dict(zip(self.ROW, row)) if row else None
            if out and out.get("attrs", "") is None:
                del out["attrs"]
            return out
        return (self.legacy or {}).get(rel) if isinstance(self.legacy, dict) else None

    def seen(self, rel: str) -> tuple[tuple | None, bool]:
        """(tamaño, mtime, ctime, inodo) del fichero que se vio ahí al hacer la versión, y si está en ella (o se quedó
        fuera)."""
        key = (os.fsencode(rel),)
        row = self.db.execute("SELECT size, mtime_ns, ctime_ns, ino FROM f WHERE rel = ?", key).fetchone()
        if row:
            return row, True
        return self.db.execute("SELECT size, mtime_ns, ctime_ns, ino FROM o WHERE rel = ?", key).fetchone(), False

    def close(self) -> None:
        if self.db is not None:
            self.db.close()
            self.db = None


def _i64(n: int | None) -> int | None:
    """Un inodo de 64 bits en el entero con signo de sqlite."""
    return n - (1 << 64) if n is not None and n >= 1 << 63 else n


class _IndexWriter:
    """El índice de la versión que se está haciendo, por tandas en el disco."""

    def __init__(self, path):
        self.db = sqlite3.connect(str(path))
        self.db.execute("PRAGMA journal_mode = OFF")
        self.db.execute("PRAGMA synchronous = OFF")
        self.db.execute("CREATE TABLE f (rel BLOB PRIMARY KEY, size INTEGER, mtime_ns INTEGER, mode INTEGER, "
                        "uid INTEGER, gid INTEGER, ctime_ns INTEGER, ino INTEGER, attrs INTEGER) WITHOUT ROWID")
        # lo que se vio y no está en la versión (no cabía, muy grande), y lo de la versión entera
        self.db.execute("CREATE TABLE o (rel BLOB PRIMARY KEY, size INTEGER, mtime_ns INTEGER, ctime_ns INTEGER, "
                        "ino INTEGER) WITHOUT ROWID")
        # los atributos (ACL, etiquetas) son los mismos en miles de ficheros: cada juego, una vez, en `v` con «#» y su número
        self.db.execute("CREATE TABLE v (k TEXT PRIMARY KEY, v) WITHOUT ROWID")
        self.attrs: set[int] = set()
        self.batch: list = []
        self.left: list = []
        self.n = 0

    def _attrs_id(self, text: str | None) -> tuple[int | None, int]:
        """(el número de ese juego de atributos, los bytes que ocupa si es nuevo)."""
        if not text:
            return (None if text is None else 0), 0
        num = 1 + (int.from_bytes(hashlib.sha256(text.encode()).digest()[:8], "big") >> 2)      # 0 es «ninguno»
        if num in self.attrs:
            return num, 0
        new = self.db.execute("INSERT OR IGNORE INTO v VALUES (?, ?)", (f"#{num}", text)).rowcount == 1
        if len(self.attrs) >= 1024:
            self.attrs.clear()
        self.attrs.add(num)
        return num, len(text) if new else 0

    def add(self, rel: str, meta: dict, attrs: str | None = None) -> int:
        """Devuelve lo que ocupan sus atributos, si nadie los tenía iguales."""
        num, extra = self._attrs_id(attrs)
        self.batch.append((os.fsencode(rel), meta["size"], meta["mtime_ns"], meta["mode"], meta["uid"], meta["gid"],
                           meta.get("ctime_ns"), _i64(meta.get("ino")), num))
        self.n += 1
        if len(self.batch) >= INDEX_BATCH:
            self.flush()
        return extra

    def out(self, rel: str, st: os.stat_result) -> None:
        self.left.append((os.fsencode(rel), st.st_size, st.st_mtime_ns, st.st_ctime_ns, _i64(st.st_ino)))
        if len(self.left) >= INDEX_BATCH:
            self.flush()

    def about(self, **meta) -> None:
        self.db.executemany("INSERT OR REPLACE INTO v VALUES (?, ?)", list(meta.items()))

    def flush(self) -> None:
        if self.batch:
            self.db.executemany("INSERT OR REPLACE INTO f VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", self.batch)
            self.batch.clear()
        if self.left:
            self.db.executemany("INSERT OR REPLACE INTO o VALUES (?, ?, ?, ?, ?)", self.left)
            self.left.clear()

    def close(self) -> None:
        self.flush()
        self.db.commit()
        self.db.close()


def _ceiling(root_dir, max_gb: float) -> int:
    """Lo más que pueden ocupar todas las copias, haya el sitio libre que haya."""
    try:
        st = os.statvfs(root_dir)
    except OSError:
        return 0
    return int(min(max_gb * (1 << 30), st.f_blocks * st.f_frsize * COPIES_DISK_SHARE))


def _disk_budget(root_dir, max_gb: float) -> int:
    try:
        st = os.statvfs(root_dir)
    except OSError:
        return 0
    return int(min(_ceiling(root_dir, max_gb), st.f_bavail * st.f_frsize * 0.5))


def _stores() -> list[Path]:
    """La carpeta de copias de cada raíz, también de las que ya no se vigilan."""
    top = _copies_root()
    try:
        return sorted(top / n for n in os.listdir(top) if _key_re.fullmatch(n))
    except OSError:
        return []


def _limit(b: dict, cfg: dict | None) -> int:
    """Hasta dónde pueden llegar las copias de esa raíz: el presupuesto es uno, y a cada una de las otras (`peers`) se le
    descuenta lo que ocupa o, si es más, su parte de la mitad que se reparte por igual: la primera en copiarse no deja a
    las demás sin sitio."""
    own = _copies_root() / _rootkey(b["root"])
    budget = _disk_budget(own, settings(cfg)["copies_max_gb"])
    peers = {_rootkey(p) for p in b.get("peers") or ()} - {own.name}
    share = budget // (2 * (len(peers) + 1))
    others = dict.fromkeys(peers, share)
    for base in _stores():
        if base.name != own.name:
            held = _taken(base)
            others[base.name] = max(others.get(base.name, 0), budget // (len(peers) + 1) if held is None else held)
    return max(0, budget - sum(others.values()) - firstcopy.taken())


def _to_disk(path) -> None:
    """Lo que falte por escribir del sistema de ficheros de `path`, de una vez (syncfs): miles de fsync, uno por fichero, tardan
    mucho más. Lanza si el disco no lo tomó."""
    import ctypes
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
    try:
        sync = getattr(ctypes.CDLL(None, use_errno=True), "syncfs", None)
        if sync is None:
            os.sync()
        elif sync(fd) != 0:
            err = ctypes.get_errno()
            raise OSError(err, os.strerror(err), str(path))
    finally:
        os.close(fd)


def _mine() -> set:
    """Una raíz que contiene las copias (/var compartido) no se copia a sí misma."""
    try:
        own = os.stat(_copies_root())
        return {(own.st_dev, own.st_ino)}
    except OSError:
        return set()


def _arx_copies(d: str) -> bool:
    """¿Es la carpeta de copias de un Arx, dentro de una copia del servidor (rsnapshot, un rsync, otro disco)?"""
    return d.endswith("/var/lib/arx/recovery")


def _repository(d: str, name: str) -> bool:
    """¿Dice ese fichero que `d` es el repositorio de un programa de copias? Cada uno, por lo que él mismo pone ahí."""
    if name == "kopia.repository.f":
        return True
    if name != "config" or not os.path.isdir(d + "/data"):
        return False
    if all(os.path.isdir(f"{d}/{n}") for n in ("index", "keys", "snapshots")):     # restic
        return True
    try:
        fd = fusefence.quiet(os.open(d + "/config", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC))
    except OSError:
        return False
    try:
        return os.read(fd, 12) == b"[repository]"                                  # borg
    except OSError:
        return False
    finally:
        os.close(fd)


def _files(root: str, unreadable: _Count):
    """(ruta, ruta dentro de la raíz, stat, si es de un repositorio de copias) de cada cosa de la raíz que no es una carpeta;
    None en vez del stat si no es un fichero o ya no está. Memoria acotada sea cual sea el árbol: lo pendiente del
    recorrido, en un fichero. Los repositorios de otros programas de copias, al final: lo suyo ya es una copia, y suele
    ser mucho más que los datos."""
    top = root.rstrip("/") + "/"
    repos: set[str] = set()
    late: list[str] = []

    def enter(d: str) -> bool:
        if _arx_copies(d):
            return False
        if d != root and len(late) < LATE_MAX and (os.path.dirname(d) in repos or _rotated_re.search(d)):
            late.append(d)
            return False
        return True

    def walk(start: str, ask):
        return fswalk.spooled(start, _spool(_copies_root()), skip=(SNAP_DIR, EVIDENCE_DIR, ".zfs"),
                              unreadable=unreadable, skip_ids=_mine(), enter=ask)

    def one(p: str, e, last: bool):
        try:
            st = e.stat(follow_symlinks=False)
        except OSError:
            st = None
        return p, p[len(top):] if p.startswith(top) else os.path.relpath(p, root), \
            st if st is not None and stat.S_ISREG(st.st_mode) else None, last

    for d, e in walk(root, enter):
        _stay()
        if e.name in _REPO_FILES and d != root and len(repos) < LATE_MAX and _repository(d, e.name):
            repos.add(d)
        yield one(e.path, e, False)
    for d in late:
        for _dir, e in walk(d, lambda x: not _arx_copies(x)):
            _stay()
            yield one(e.path, e, True)


def _settled(ctime_ns: int, started: float, ended: float) -> bool:
    """¿Tan lejos de cuando se hizo esa versión que otro cambio después no podría llevar la misma fecha?"""
    lo, hi = min(started, ended), max(started, ended)      # el reloj pudo ir hacia atrás mientras se hacía
    return not (lo - RACY_S) * 1e9 <= ctime_ns <= (hi + RACY_S) * 1e9


def _copy_size(path: str) -> int | None:
    """Lo que ocupa el fichero de una copia; None si no está o no es un fichero."""
    try:
        st = os.lstat(path)
    except OSError:
        return None
    return st.st_size if stat.S_ISREG(st.st_mode) else None


def _when(vdir: Path, name: str, meta: dict) -> tuple[float, float] | None:
    """Entre qué horas se leyó lo de esa versión (las de antes no lo dicen: su nombre y su índice)."""
    try:
        if meta:
            return float(meta["started"]), float(meta["ended"])
        ended = max(p.stat().st_mtime for p in (vdir / INDEX_DB, vdir / "index.json") if p.is_file())
        return float(calendar.timegm(time.strptime(name, PREFIX + "%Y%m%dT%H%M%S"))), ended
    except (KeyError, TypeError, ValueError, OSError):
        return None


def still_same(b: dict, name: str, cfg: dict | None = None) -> bool:
    """¿Tiene ahora la raíz lo mismo que cuando se hizo esa versión (la última)? Cada fichero, con su tamaño, sus fechas
    (la de cambio la pone el núcleo), su inodo y los mismos en total; la versión los tiene, enteros, y no le faltó nada
    que ahora se pudiera copiar. Ante la duda, o si no se puede mirar, no: se hace otra (y take() dice lo que pase)."""
    try:
        return _stands(b, name, cfg)
    except (OSError, sqlite3.Error):
        return False


def _short(meta: dict) -> bool:
    return meta.get("miss") is not None or meta.get("miss_late") is not None


def _stands(b: dict, name: str, cfg: dict | None) -> bool:
    base = _copies_root() / _rootkey(b["root"])
    if _names(base)[-1:] != [name]:
        return False
    prev, data = _Index(base / name), f"{base / name}/data/"
    try:
        meta = prev.meta
        when = _when(base / name, name, meta) if meta.get("whole") == 1 else None
        if when is None:
            return False
        if _short(meta):                       # algo no cupo: ¿cabría ahora?
            used, budget = _taken(base, short=True), _limit(b, cfg)
            if used is None or any(meta.get(k) is not None and used + meta[k] <= most
                                   for k, most in (("miss", budget), ("miss_late", budget // 2))):
                return False
        walked, n, bad = 0, 0, _Count()
        for _p, rel, st, _late in _files(b["root"], bad):
            walked += 1
            if walked > WALK_MAX:
                return False
            if st is None:
                continue
            n += 1
            if n > meta["files"] or not _settled(st.st_ctime_ns, *when):
                return False
            row, kept = prev.seen(rel)
            if row != (st.st_size, st.st_mtime_ns, st.st_ctime_ns, _i64(st.st_ino)) \
                    or kept and _copy_size(data + rel) != st.st_size:
                return False
        return n == meta["files"] and not bad.n
    finally:
        prev.close()


def _same_bytes(sfd: int, path: str) -> bool:
    """¿Lo que se lee del descriptor es lo de esa copia? El descriptor queda otra vez al principio."""
    try:
        cfd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return False
    try:
        while True:
            _stay()
            a, c = os.read(sfd, 1 << 20), os.read(cfd, 1 << 20)
            if a != c:
                return False
            if not a:
                return True
    finally:
        os.close(cfd)
        os.lseek(sfd, 0, os.SEEK_SET)


def _link(src: str, dst: str, unmarked: bool) -> None:
    os.link(src, dst)
    if unmarked:
        os.chmod(dst, COPY_MODE)


def copy_version(b: dict, name: str, cfg: dict | None = None) -> tuple[str | None, str | None]:
    """Una versión incremental de la raíz: lo que no cambió (tamaño, fechas e inodo; si solo cambió su ficha, lo mismo
    dentro) se enlaza de la anterior; lo nuevo se copia (reflink si se puede), como root y 0600, con sus metadatos en el
    índice. Dentro del presupuesto."""
    s = settings(cfg)
    root = b["root"]
    base = _copies_root() / _rootkey(root)
    os.makedirs(base, mode=0o700, exist_ok=True)
    os.chmod(_copies_root(), 0o700)
    before = _names(base)
    _leftovers(base)
    started = time.time()
    prev = _Index(base / before[-1]) if before else None
    budget = _limit(b, cfg)
    used = _taken(base, short=prev is not None and _short(prev.meta))
    if used is None:
        if prev is not None:
            prev.close()
        return None, tr("what the copies already take up could not be counted: no new version")
    when = _when(base / before[-1], before[-1], prev.meta) if prev is not None else None
    tmp = base / (name + ".part")
    treeops.rmtree(tmp, ignore_errors=True)
    os.makedirs(tmp / "data", mode=0o700)
    index = _IndexWriter(tmp / INDEX_DB)
    new_bytes, wrote, seen, files, skipped, failed, over = 0, 0, 0, 0, 0, 0, False
    miss: dict[bool, int] = {}       # lo menos que necesitaba lo que no cupo: de los datos y de los repositorios de copias
    unreadable = _Count()            # carpetas que no se pudieron listar: la copia no se queda a medias sin decirlo
    from arx.modules import custody
    held = custody.within(root)      # lo que está en custodia no se copia: el núcleo tampoco lo dejaría leer
    to, was = f"{tmp}/data/", f"{base / before[-1]}/data/" if before else ""
    unmarked = prev is not None and prev.meta.get("marked") != 1      # la hizo un Arx que no ponía el bit de keepguard
    made = None                      # la última carpeta hecha: los ficheros de una vienen seguidos

    def fit(attrs: str | None) -> str | None:      # los atributos, en lo que quede del presupuesto
        return attrs and filecopy.within(attrs, min(budget - used - new_bytes, filecopy.MAX))

    try:
        for p, rel, st, late in _files(root, unreadable):
            seen += 1
            if seen > WALK_MAX:
                over = True          # una carpeta que no deja de llenarse tampoco deja la copia sin terminar
                break
            if st is None:
                continue
            if held and f"{p}/".startswith(held):
                index.out(rel, st)
                continue
            files += 1
            if st.st_size > FILE_MAX:
                skipped += 1
                index.out(rel, st)
                continue
            meta = {"size": st.st_size, "mtime_ns": st.st_mtime_ns, "mode": st.st_mode & 0o7777, "uid": st.st_uid,
                    "gid": st.st_gid, "ctime_ns": st.st_ctime_ns, "ino": st.st_ino}
            dst, row = to + rel, len(os.fsencode(rel))      # `row`: lo que ocupa en el índice
            old = prev.get(rel) if prev is not None else None
            alike = bool(old) and old.get("size") == st.st_size and old.get("mtime_ns") == st.st_mtime_ns \
                and _copy_size(was + rel) == st.st_size      # si la de antes no está entera, se copia de nuevo
            known = alike and when is not None and _settled(st.st_ctime_ns, *when) and (
                st.st_ctime_ns < when[0] * 1e9 if old.get("ctime_ns") is None
                else (old["ctime_ns"], old["ino"]) == (st.st_ctime_ns, _i64(st.st_ino)))
            try:
                parent = os.path.dirname(dst)
                if parent != made:
                    os.makedirs(parent, mode=0o700, exist_ok=True)
                    made = parent
                if known:
                    _link(was + rel, dst, unmarked)
                    attrs = old.get("attrs")
                    if filecopy.partial(attrs):       # puede que ahora haya sitio, o que ya se deje leer
                        now = _attrs_of(p, st)
                        attrs = attrs if now is None else now
                    new_bytes += row + index.add(rel, meta, fit(attrs))
                    continue
                need = st.st_size + row
                fits = used + new_bytes + need <= (budget // 2 if late else budget)
                if not fits and not alike:
                    skipped += 1
                    miss[late] = min(miss.get(late, need), need)
                    index.out(rel, st)
                    continue
                sfd = fusefence.quiet(os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC))
                try:
                    fst = os.fstat(sfd)
                    # el MISMO fichero que vio lstat: O_NOFOLLOW solo guarda el último tramo, y un directorio del
                    # camino cambiado entre medias daría otro contenido con el dueño de este (revisión de seguridad)
                    if not stat.S_ISREG(fst.st_mode) or (fst.st_dev, fst.st_ino) != (st.st_dev, st.st_ino):
                        skipped += 1
                        failed += 1
                        continue
                    if alike and _same_bytes(sfd, was + rel):      # la misma fecha y otra ficha: lo que manda es lo que hay dentro
                        _link(was + rel, dst, unmarked)
                        new_bytes += row + index.add(rel, meta, fit(filecopy.packed(filecopy.read(sfd))))
                        continue
                    if not fits:
                        skipped += 1
                        miss[late] = min(miss.get(late, need), need)
                        index.out(rel, st)
                        continue
                    dfd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
                    try:
                        _reflink_or_copy(sfd, dfd)
                        os.fchmod(dfd, COPY_MODE)
                        wrote += os.fstat(dfd).st_size
                        attrs = filecopy.packed(filecopy.read(sfd))
                    finally:
                        os.close(dfd)
                finally:
                    os.close(sfd)
                new_bytes += need
                new_bytes += index.add(rel, meta, fit(attrs))
            except OSError:
                skipped += 1
                failed += 1
                continue
        index.about(started=started, ended=time.time(), files=files, marked=1, attrs=1, miss=miss.get(False),
                    miss_late=miss.get(True),
                    whole=int(not (over or failed or unreadable.n)))
    finally:
        index.close()
        if prev is not None:
            prev.close()
    if skipped and not index.n:      # vacía: ni es una versión ni la siguiente se compara con ella
        treeops.rmtree(tmp, ignore_errors=True)
        return None, tr("nothing fits the copies budget ({gb} GB)", gb=s["copies_max_gb"])
    _to_disk(tmp)          # todo lo copiado, antes de que la versión tenga su nombre: con él, se da por buena
    _stay()
    os.rename(tmp, base / name)
    try:
        config._fsync_dir(base)
    except OSError as e:
        config.say_unwritten(base / name, e)
    if not failed:         # un fichero a medio copiar ocupa y no se sumó: entonces, la vez siguiente se cuentan todas
        d = config.read_json(_store_note(base), {}) or {}
        _note_taken(base, sorted([*before, name]), used + wrote + os.stat(base / name / INDEX_DB).st_size,
                    d.get("counted") or 0)
    why = tr("{n} file(s) left out (budget, size or count)", n=skipped) if skipped else None
    if over:
        more = tr("more than {n} files: the rest is not in this version", n=WALK_MAX)
        why = f"{why}; {more}" if why else more
    if unreadable.n:
        more = tr("{n} folder(s) not walked (too many or unreadable): what is inside them is not in this version",
                  n=unreadable.n)
        why = f"{why}; {more}" if why else more
    return name, why


def _forgotten(known: dict[str, set[str]], now: float) -> None:
    """Fuera las versiones que ya nadie rota y tienen más de KEEP_DAILY días: de una raíz que ya no se vigila, o que el
    estado no nombra (se rehízo el disco, se perdió el estado). `known`: las que nombra, por carpeta."""
    old = PREFIX + _stamp(now - KEEP_DAILY * 86400)
    for base in _stores():
        try:
            names = _names(base)
        except OSError:
            continue
        for n in names:
            if n < old and n not in known.get(base.name, ()):
                _drop_copy(base, n)


def _slim(b: dict, versions: list[dict], n_roots: int, cfg: dict | None, now: float, bye=None) -> None:
    """Las copias ocupan mucho más que el presupuesto (se bajó, o las hizo un Arx que lo contaba por raíz): fuera las
    versiones más viejas de esta raíz (`bye`), si pasa de su parte; las del último día y la última se quedan."""
    base = _copies_root() / _rootkey(b["root"])
    most = _ceiling(base, settings(cfg)["copies_max_gb"])
    others = [_taken(o) for o in _stores() if o.name != base.name]
    own = _taken(base)
    if own is None or None in others or own + sum(others) <= OVER * most:
        return
    for v in sorted(versions, key=lambda v: v["at"])[:-1]:
        if own + sum(others) <= most or own <= most // n_roots or now - max(v["at"], v.get("until") or 0) < 86400:
            return
        if bye is not None:
            bye([v])
        elif drop(b, v["name"]):
            versions.remove(v)
        own = _taken(base)
        if own is None:
            return


# ── el ciclo ─────────────────────────────────────────────────────────────────
SNAPS = ("btrfs", "zfs", "lvm-thin")
_BACK = ("root", "kind", "mount", "fstype", "subvol", "dataset", "vg", "lv")


def _store_of(b: dict | None) -> str | None:
    """Dónde están las instantáneas de una raíz: dos raíces del mismo volumen comparten las suyas."""
    kind = (b or {}).get("kind")
    where = {"btrfs": "subvol", "zfs": "dataset", "lvm-thin": "lv"}.get(kind)
    return f"{kind}|{b.get('vg') or ''}|{b.get(where)}" if where else None


def _at(name: str) -> float:
    return float(calendar.timegm(time.strptime(name, PREFIX + "%Y%m%dT%H%M%S")))


def _bye(d: dict, r: dict, b: dict, gone: list[dict], roots) -> None:
    """Fuera esas versiones de una raíz. Antes de empezar se apunta cuáles (`dropping`): una que falte y no esté ahí no la quitó
    Arx, y las que tenga abiertas el gate las suelta al leerlo (snapkeep.Held). La que también es de otra raíz vigilada del mismo
    volumen se queda para ella."""
    if not gone:
        return
    store = _store_of(b)
    shared = {v["name"] for o in roots if o != b["root"] for v in (d["roots"].get(o) or {}).get("versions", [])
              if store and _store_of(d["roots"][o].get("back")) == store}
    r["dropping"] = sorted({v["name"] for v in gone})
    _save(d)
    for v in gone:
        if v["name"] in shared or drop(b, v["name"]):
            r["versions"].remove(v)
    _not_dropped(r)


def _make_room(d: dict, b: dict, now: float, roots) -> tuple[int, float | None]:
    """Las instantáneas no dejan irse lo que se borra o se reescribe: si donde viven falta sitio, fuera las más viejas, de una en una
    y mirando otra vez tras cada una. (cuántas, % ocupado). La última se queda siempre; las del último día, hasta THIN_TIGHT: si a
    mitad de un cifrado se llena el pool, la última puede llevar ya dentro algo cifrado."""
    store, gone, p = _store_of(b), 0, _full(b)
    if store is None or p is None or p < THIN_FULL:
        return 0, p
    peers = [o for o in roots if _store_of((d["roots"].get(o) or {}).get("back")) == store]
    ordered = sorted({v["name"]: v["at"] for o in peers for v in d["roots"][o].get("versions", [])}.items(),
                     key=lambda x: x[1])
    for name, at in ordered[:-1]:
        if p is None or p < THIN_FULL or (p < THIN_TIGHT and now - at < 86400):
            break
        for o in peers:                    # la de un volumen compartido se va con la última raíz que la tenga
            r = d["roots"][o]
            _bye(d, r, {**b, "root": o}, [v for v in r.get("versions", []) if v["name"] == name], roots)
        if any(v["name"] == name for o in peers for v in d["roots"][o].get("versions", [])):
            break                          # no se dejó quitar
        gone += 1
        if b["kind"] == "zfs":             # ZFS devuelve el sitio poco a poco
            _run(["zpool", "wait", "-t", "free", b["dataset"].split("/")[0]], timeout=20)
        p = _full(b)
    return gone, p


def _not_dropped(r: dict) -> None:
    """Las que se iban a quitar y siguen ahí vuelven a guardarse como las demás. Quedan en `tried` hasta la vuelta siguiente: una
    orden que se dio por perdida puede acabar después."""
    left = {v["name"] for v in r.get("versions") or ()} & set(r.get("dropping") or ())
    if left:
        r["dropping"] = [n for n in r["dropping"] if n not in left]
        r["tried"] = sorted(left)


def _specs(b: dict, r: dict, cache: dict) -> dict:
    """{volumen: snapkeep.dm_specs} del grupo de una raíz de LVM, si alguna de sus versiones no lleva aún lo suyo o cambió el nombre
    del grupo. Una vez por vuelta y grupo."""
    if b.get("kind") != "lvm-thin" or all((v.get("dm") or {}).get("name") == snapkeep.dm_name(b["vg"], v["name"])
                                          for v in r["versions"]):
        return {}
    if b["vg"] not in cache:
        cache[b["vg"]] = snapkeep.dm_specs(_run, b["vg"])
    return cache[b["vg"]]


def _renamed(r: dict, b: dict, there, cache: dict) -> list[str]:
    """Devuelve su nombre a las instantáneas de Arx que ahora tienen otro: son las mismas, por su número o su uuid, y en ZFS también
    por cuándo se hicieron (los números se reutilizan)."""
    gone = [v for v in r.get("versions") or () if v["name"] not in there
            and v["name"] not in (*(r.get("dropping") or ()), *(r.get("tried") or ()))]
    done = []
    if gone and b.get("kind") == "zfs":
        try:
            now = snapkeep.listed(os.path.join(b["mount"], ".zfs", "snapshot"))
        except OSError:
            return []
        for v in gone:
            for n in [n for n, i in now.items() if v.get("id") and i == v["id"]]:
                rc, txt = _run(["zfs", "get", "-Hp", "-o", "value", "creation", f"{b['dataset']}@{n}"], 20)
                if rc == 0 and txt.strip().isdigit() and abs(int(txt) - _at(v["name"])) <= 120 \
                        and _run(["zfs", "rename", f"{b['dataset']}@{n}", f"{b['dataset']}@{v['name']}"])[0] == 0:
                    done.append(v["name"])
    elif any(v.get("dm") for v in gone) and b.get("kind") == "lvm-thin":
        if b["vg"] not in cache:
            cache[b["vg"]] = snapkeep.dm_specs(_run, b["vg"])
        name = {s["uuid"]: n for n, s in cache[b["vg"]].items()}
        for v in gone:
            n = name.get((v.get("dm") or {}).get("uuid"))
            if n and _run(["lvrename", "-q", b["vg"], n, v["name"]])[0] == 0:
                done.append(v["name"])
        if done:
            cache.pop(b["vg"])
    return done


def _not_open(d: dict, roots, day: str) -> list[dict]:
    """Las de ZFS o LVM que el guardián no pudo abrir con su volumen montado: se dice una vez al día por raíz."""
    names: dict[str, list] = {}
    for key, spec in list(snapkeep.held.missing.items()):
        if spec["root"] in roots and not d["roots"].get(spec["root"], {}).get("away") and \
                os.path.isdir("/sys/module/zfs" if key[0] == "zfs" else "/sys/module/dm_thin_pool"):
            names.setdefault(spec["root"], []).append((spec["version"], spec["why"]))
    return [{"sev": "med", "kind": "recovery",
             "detail": tr("Arx could not open {n} recovery version(s) of {root} to hold them: {names} ({err})", n=len(got),
                          root=root, names=", ".join(sorted(n for n, _ in got)[-5:]), err=got[-1][1]),
             "why": tr("while Arx has a version open, the system does not let anyone remove it. Look at the state of that volume "
                       "(zpool status, lvs); Arx keeps trying, and makes a new version if one is gone"),
             "target": {"root": root}, "fp_key": f"recovery|open|{root}|{day}"} for root, got in names.items()]


def hold() -> None:
    """Abiertas las versiones de ZFS y LVM que dice el estado, si cambió (el guardián, en cada vuelta)."""
    snapkeep.held.follow(str(_state_path()))


def _of_another(r: dict, b: dict, there) -> tuple[list[dict], bool]:
    """Las versiones de una raíz cuyo sistema de ficheros no es el apuntado: las que tenga ese (el estado se perdió, o el
    volumen se volvió a montar de otra forma). Y si se quedan sin ninguna las que había."""
    if b.get("kind") not in SNAPS:
        return [], False
    before = {v["name"]: v for v in r.get("versions") or []}
    has = [before.get(n) or {"name": n, "at": _at(n), "started": _at(n)} for n in sorted(there or ())]
    return has, bool(before) and not has and (r.get("back") or {}).get("kind", b["kind"]) in SNAPS


def _still_there(r: dict, b: dict, there) -> list[str]:
    """Quita de lo apuntado lo que ya no está o es otra cosa con el mismo nombre. Devuelve las que no quitó Arx."""
    ids = there if isinstance(there, dict) else {}
    stay, lost = [], []
    for v in r.get("versions", []):
        now_id = ids.get(v["name"])
        if v["name"] not in there or (v.get("id") and now_id and now_id != v["id"]):
            if v["name"] not in (*(r.get("dropping") or ()), *(r.get("tried") or ())):
                lost.append(v["name"])
            continue
        if now_id and not v.get("id"):
            # las de un Arx anterior se podían escribir: de solo lectura desde ahora
            if b.get("kind") == "lvm-thin" and now_id.endswith("w") \
                    and _run(["lvchange", "-q", "-pr", f"{b['vg']}/{v['name']}"])[0] == 0:
                now_id = now_id[:-1] + "r"
            v["id"] = now_id
        stay.append(v)
    r["versions"] = stay
    return lost


_alone_now = [False]


@contextlib.contextmanager
def _alone(timeout: float):
    """Quién toca las versiones y su estado, de uno en uno (el guardián y `arx recover --drop`, que puede ser otro proceso).
    Da False si otro sigue con ellas."""
    if _alone_now[0]:
        yield False
        return
    lock = config.locked("recovery", timeout=timeout, soft=True)
    try:
        lock.__enter__()
    except config.LockTimeout:
        yield False
        return
    _alone_now[0] = True
    try:
        yield True
    finally:
        _alone_now[0] = False
        lock.__exit__(None, None, None)


def _in(path: str, top: str) -> bool:
    return path == top or path.startswith(top.rstrip("/") + "/")


def _is_away(r: dict, b: dict, now: float) -> bool:
    """¿Falta el volumen donde estaba esta raíz? Sin montar (un disco que no arrancó, un `zpool export`), la carpeta es la del
    volumen de encima: sus versiones no se han perdido, están con él. Lo suyo se deja como está hasta que vuelva; si en la
    carpeta hay ficheros y ha pasado un día, los datos viven ahora ahí."""
    was, at = (r.get("back") or {}).get("mount"), b.get("mount")
    if not was or at == was or not _in(b["root"], was) or (at and not _in(was, at)) \
            or any(m["mount"] == was for m in mounts()):
        return False
    if now - float(r.setdefault("away", now)) < AWAY_S:
        return True
    try:
        with os.scandir(b["root"]) as it:
            return next(it, None) is None
    except OSError:
        return True


def _long_unread(r: dict, b: dict, now: float) -> list[dict]:
    """Un volumen que lleva AWAY_S sin poder identificarse: mientras, no se hacen versiones de él. Se dice una vez."""
    since = r.get("unread")
    if isinstance(since, bool) or not isinstance(since, (int, float)) or since > now:
        since = r["unread"] = now
    if now - since < AWAY_S or r.get("unread_said"):
        return []
    r["unread_said"] = True
    root = b["root"]
    return [{"sev": "med", "kind": "recovery",
             "detail": tr("Arx has not been able to identify the volume at {root} for a day, so it is making no recovery versions "
                          "of it", root=root),
             "why": tr("the system gives an error when Arx asks it which file system that is. Look at the state of the disk "
                       "(dmesg, smartctl). The versions it already has stay where they are, and Arx goes on by itself as soon "
                       "as the volume can be identified"),
             "target": {"root": root, "backend": b.get("kind")}, "fp_key": f"recovery|unread|{root}|{int(since)}"}]


def _known_again(r: dict) -> bool:
    """Ya no está sin identificar. Devuelve si lo estaba."""
    r.pop("unread_said", None)
    return r.pop("unread", None) is not None


def tick(roots: list[str], cfg: dict | None = None, now: float | None = None) -> list[dict]:
    """Una versión por raíz cada EVERY_S y la poda. Devuelve avisos (una vez al día por raíz y causa)."""
    if not settings(cfg)["enabled"]:
        return []
    with _alone(TICK_LOCK_S) as mine:
        return _tick(roots, cfg, time.time() if now is None else now) if mine else []


def _tick(roots: list[str], cfg: dict | None, now: float) -> list[dict]:
    d = _load()
    out = []
    backs = {root: _settled_backend(_backend_cached(root, cfg, now), (d["roots"].get(root) or {}).get("back"))
             for root in roots}
    copied = [root for root in backs if backs[root].get("kind") == "copies"]
    _tools[0] = any(b.get("kind") in ("zfs", "lvm-thin") for b in backs.values())
    made: dict[str, tuple] = {}      # las instantáneas de esta vuelta, por volumen
    seen: dict[str, object] = {}     # lo que hay en cada uno
    told: set[tuple] = set()
    groups: dict[str, dict] = {}     # lo de device-mapper, por grupo de LVM
    day = time.strftime("%Y-%m-%d", time.gmtime(now))
    out += _not_open(d, backs, day)

    def there_in(b: dict):
        key = _store_of(b)
        if key is None:
            return existing(b)
        if key not in seen:
            seen[key] = existing(b)
        return seen[key]

    def prune(r: dict, b: dict) -> None:
        kept = keep([(v["name"], v["at"]) for v in r["versions"]], now,
                    {v["name"]: v["until"] for v in r["versions"] if v.get("until")})
        _bye(d, r, b, [v for v in r["versions"] if v["name"] not in kept], roots)

    roomy: set = set()                     # los volúmenes donde ya se miró en esta vuelta si falta sitio
    for root in roots:
        _stay()
        r = d["roots"].setdefault(root, {"versions": []})
        b = backs[root]
        if _is_away(r, b, now):
            r["error"] = tr("the volume that was at {m} is not mounted: its versions wait for it", m=r["back"]["mount"])
            _known_again(r)
            continue
        if r.pop("away", None):
            r["error"] = None
        if b.get("kind") == "lvm-thin" and there_in(b) is None:
            b = backs[root] = _settled_backend(_look_again(root, cfg, now), r.get("back"))
        if b.get("kind") == "copies":
            b = {**b, "peers": [p for p in copied if p != root]}
        ident = fs_id(b)
        known = _same_fs(r.get("fs"), b, r.get("fs_uuid"))
        if known is None:   # ni es otro ni se sabe que sea el mismo: lo apuntado se queda como está hasta la vuelta siguiente
            r["error"] = tr("the volume at {root} could not be identified this time: its versions stay as they are until it "
                            "can be", root=root)
            out += _long_unread(r, b, now)
            continue
        if _known_again(r):
            r["error"] = None
        if known:
            r["fs"] = ident
        if r.get("fs") != ident:   # otro sistema de ficheros (o el primero): lo de antes no es de este
            has, left = _of_another(r, b, there_in(b))
            if left:
                out.append({"sev": "med", "kind": "recovery",
                            "detail": tr("{root} is on another volume now, and the recovery versions Arx kept of it are not "
                                         "there", root=root),
                            "why": tr("a disk made again, a restore or a rollback does this. If it was not you, look at who "
                                      "administered the server; Arx starts again with a new version"),
                            "target": {"root": root, "backend": b.get("kind")}, "fp_key": f"recovery|moved|{root}|{day}"})
            r.update(versions=has, fs=ident, last_try=0)
            r.pop("dropping", None)
        if uuid := _fs_uuid(b):
            r["fs_uuid"] = [uuid, ident]
        elif not known or (r.get("fs_uuid") or [None])[-1] != ident or (uuid == "" and b.get("fstype") != "xfs"):
            r.pop("fs_uuid", None)   # el de un xfs que esta vez no lo da vale para cuando lo vuelva a dar
        r["back"] = {k: b[k] for k in _BACK if b.get(k) is not None}
        had = bool(r.get("versions"))
        there = there_in(b) if had else set()
        back = _renamed(r, b, there, groups) if there is not None else []
        if back:
            seen.pop(_store_of(b), None)
            there = there_in(b)
            out.append({"sev": "high", "kind": "recovery",
                        "detail": tr("{n} recovery version(s) of {root} had been given another name, and Arx gave them theirs back: "
                                     "{names}", n=len(back), root=root, names=", ".join(back[-5:])),
                        "why": tr("nothing is lost: they are the same snapshots. Nobody needs to rename them, so look at who was "
                                  "administering the server"),
                        "target": {"root": root, "backend": b.get("kind")}, "fp_key": f"recovery|renamed|{root}|{back[-1]}"})
        lost = _still_there(r, b, there) if there is not None else []   # sin poder listar, lo anotado se queda
        if lost and (_store_of(b), *lost) not in told:       # las de un volumen compartido, una vez
            told.add((_store_of(b), *lost))
            out.append({"sev": "high", "kind": "recovery",
                        "detail": tr("{n} recovery version(s) of {root} are gone or changed, and it was not Arx: {names}",
                                     n=len(lost), root=root, names=", ".join(lost[-5:])),
                        "why": tr("they are what brings the files back after an encryption, and an encryptor removes them "
                                  "first. Arx makes a new one at once; look at who was administering the server and at what "
                                  "is writing in that folder"),
                        "target": {"root": root, "backend": b.get("kind")}, "fp_key": f"recovery|lost|{root}|{lost[-1]}"})
        if there is not None:
            r.pop("tried", None)
            _not_dropped(r)
        specs = _specs(b, r, groups)
        for v in r["versions"] if specs else ():
            v.update({"dm": specs[v["name"]]} if v["name"] in specs else {})
        if b.get("kind") == "zfs" and r["versions"]:
            snapkeep.hold(_run, b["dataset"], [v["name"] for v in r["versions"]])
        vanished = bool(lost) or (had and not r["versions"])   # las borraron o se rehízo el disco: otra en el acto (lab B3)
        # una vez por hora, haya versiones o no: sin ninguna porque no se pudo (no cabe, el pool lleno) se recorría la
        # raíz entera cada 5 min (revisión de código)
        if not vanished and now - float(r.get("last_try") or 0) < EVERY_S:
            continue
        r["last_try"] = now
        r["kind"] = b.get("kind")
        _save(d)   # antes de empezar: si el guardián muere a mitad, no la repite nada más volver
        # se poda se haga o no una nueva: con el pool lleno no se hace, y son las viejas las que ocupan
        if b.get("kind"):
            prune(r, b)
            if _store_of(b) not in roomy:
                roomy.add(_store_of(b))
                early, p = _make_room(d, b, now, roots)
                if early:
                    seen.pop(_store_of(b), None)
                    out.append({"sev": "low", "kind": "recovery",
                                "detail": tr("{n} old recovery version(s) of {root} removed before their time: the storage they share "
                                             "with your files was too full ({p} % now)", n=early, root=root,
                                             p="?" if p is None else f"{p:g}"),
                                "why": tr("a snapshot keeps the space of what is deleted or rewritten. Arx removes the oldest "
                                          "ones first and always keeps the latest; free some space, or make the pool bigger"),
                                "target": {"root": root, "backend": b.get("kind")}, "fp_key": f"recovery|room|{root}|{day}"})
        last = (r.get("versions") or [{}])[-1]
        if b.get("kind") == "copies" and last.get("started") and not vanished \
                and int(r.get("idle_run") or 0) < MAX_IDLE_SKIPS:
            from arx.modules import ransomware
            # un fichero que nunca se cierra (una base de datos) no avisa al cerrarse: como mucho MAX_IDLE_SKIPS horas
            # seguidas sin copia nueva (revisión de rc10)
            if ransomware.quiet_since(root, max(float(last["started"]), float(last.get("until") or 0))):
                r["idle_skips"] = int(r.get("idle_skips") or 0) + 1   # nada escrito desde la anterior: la misma vale
                r["idle_run"] = int(r.get("idle_run") or 0) + 1
                continue
        r["idle_run"] = 0
        t0 = time.monotonic()
        store = _store_of(b)
        try:
            same = b.get("kind") == "copies" and bool(last.get("name")) and still_same(b, last["name"], cfg)
            made_now = None if same or store in made else take(b, now, cfg) if b.get("kind") else (None, b.get("why"))
        except _Leaving:               # no se hizo, y no porque algo lo tumbara: la hace el siguiente nada más empezar
            r["last_try"] = 0
            _save(d)
            raise
        if same:      # todo sigue como en la última versión: esa vale, y se apunta hasta cuándo
            last["until"] = now
            name, err = last["name"], last.get("why")
        elif store in made:
            name, err = made[store]
        else:
            name, err = made_now
            if store:
                made[store] = (name, err)
                seen.pop(store, None)
                _strays(d, b, there_in(b), now)
        if name and not same:
            # una copia se hace fichero a fichero: vale desde que TERMINA (lo que cifraran durante el recorrido no es
            # «de antes»); una instantánea es atómica, vale desde que empieza
            at = now + (time.monotonic() - t0 if b.get("kind") == "copies" else 0.0)
            ids = there_in(b) if store else None
            num = ids.get(name) if isinstance(ids, dict) else None
            new = {"name": name, "at": at, "started": now, **({"id": num} if num else {}), **({"why": err} if err else {})}
            if b.get("kind") == "lvm-thin":
                if name not in groups.get(b["vg"], ()):
                    groups[b["vg"]] = snapkeep.dm_specs(_run, b["vg"])
                new.update({"dm": groups[b["vg"]][name]} if name in groups[b["vg"]] else {})
            r["versions"] = [*(v for v in r.get("versions", []) if v["name"] != name), new][-200:]
            r["last"] = now
            prune(r, b)
        if b.get("kind") == "copies":
            _slim(b, r["versions"], len(copied), cfg, now, lambda gone, r=r, b=b: _bye(d, r, b, gone, roots))
        r["error"] = err
        if err and r.get("warned") != f"{day}|{err[:60]}":
            r["warned"] = f"{day}|{err[:60]}"
            out.append({"sev": "low" if name else "med", "kind": "recovery",
                        "detail": tr("versions of {root} for ransomware recovery: {err}", root=root, err=err),
                        "why": tr("without a recent version, what an encryptor reaches before it is frozen is lost"),
                        "target": {"root": root, "backend": b.get("kind")}, "fp_key": f"recovery|{root}|{day}"})
    for root in [o for o in d["roots"] if o not in backs]:      # ya no se vigila: lo viejo, fuera
        r = d["roots"][root]
        if _store_of(r.get("back")):
            _bye(d, r, r["back"], [v for v in r.get("versions", []) if now - v["at"] > KEEP_DAILY * 86400], roots)
    _forgotten({_rootkey(root): {v["name"] for v in d["roots"][root].get("versions", [])} for root in roots}, now)
    firstcopy.prune(now)
    _save(d)
    return out


def _strays(d: dict, b: dict, there, now: float) -> None:
    """Fuera las instantáneas de Arx de más de KEEP_DAILY días que ya ninguna raíz apunta (_forgotten, para las copias)."""
    known = {v["name"] for r in d["roots"].values() for v in r.get("versions", [])}
    for n in there or ():
        if n not in known and now - _at(n) > KEEP_DAILY * 86400:
            drop(b, n)


def drop_asked(asks: list[dict]) -> list[str] | None:
    """Las versiones que pidió quitar una cuenta (`arx recover --drop`; lo autorizó el gate): {root, name}, o todas las de la
    raíz con el nombre «all». None si ahora mismo se está haciendo una: hay que volver a pedirlo."""
    with _alone(DROP_LOCK_S) as mine:
        return _drop_asked(asks) if mine else None


def _drop_asked(asks: list[dict]) -> list[str]:
    d, every = _load(), []
    for ask in asks:
        done: list[str] = []         # de esta petición: dos volúmenes tienen versiones con el mismo nombre
        root, name = ask.get("root"), ask.get("name")
        r = d["roots"].get(root)
        b = (r or {}).get("back")
        if not b:
            continue
        store = _store_of(b)
        # la de un volumen compartido, para todas las suyas; y apuntado en todas antes de quitar la primera: el gate suelta la que
        # ya no es de ninguna
        every_root = [other for o, other in d["roots"].items()
                      if o == root or (store and _store_of(other.get("back")) == store)]
        for other in every_root:
            other["dropping"] = sorted({v["name"] for v in other.get("versions", []) if name in ("all", v["name"])})
        _save(d)
        for other in every_root:
            for v in [v for v in other.get("versions", []) if v["name"] in other["dropping"]]:
                if v["name"] in done or drop(b, v["name"]):
                    other["versions"].remove(v)
                    done += [v["name"]] if v["name"] not in done else []
            _not_dropped(other)
        if name == "all" and store:
            done += [n for n in existing(b) or () if drop(b, n)]      # y las que ya no apuntaba
        every += done
        _save(d)
    return every


def versions(root: str) -> list[dict]:
    return sorted(((_load()["roots"].get(root) or {}).get("versions") or []), key=lambda v: v["at"])


# ── recuperar ────────────────────────────────────────────────────────────────
def original_name(path: str, new_ext: str | None) -> str:
    """El nombre de antes de que el cifrador le añadiera su extensión (`x.docx.locked` → `x.docx`)."""
    if new_ext and path.endswith(new_ext) and len(path) > len(new_ext):
        return path[: -len(new_ext)]
    return path


class _View:
    """Una versión abierta para leer: la ruta de cada fichero dentro de ella. Las de LVM y ZFS se montan aparte y se desmontan: en
    `.zfs/snapshot` no se ve por dentro la que Arx tiene abierta."""

    def __init__(self, b: dict, name: str):
        self.b, self.name, self.mnt = b, name, None
        self.index = {}   # o _Index (copias)
        self.dm = None    # la de LVM que se activó aquí

    def __enter__(self):
        kind = self.b["kind"]
        if kind == "lvm-thin":
            dev = self._device()
            self.mnt = os.path.join(snapkeep.mounts_dir(), self.name)
            os.makedirs(self.mnt, mode=0o700, exist_ok=True)
            opts = "ro,nouuid,norecovery" if self.b.get("fstype") == "xfs" else "ro,noload"
            if _run(["mount", "-o", opts, dev, self.mnt])[0] != 0:
                self._off()
                raise OSError(errno.EIO, "mount")
        if kind == "zfs":
            point = os.path.join(snapkeep.mounts_dir(), self.name)
            try:
                os.makedirs(point, mode=0o700, exist_ok=True)
                snapkeep.zfs_mount(f"{self.b['dataset']}@{self.name}", point)
                self.mnt = point
            except OSError:         # sin permiso para montar: por `.zfs/snapshot`
                pass
        if kind == "copies":
            self.index = _Index(_copies_root() / _rootkey(self.b["root"]) / self.name)
        return self

    def _device(self) -> str:
        """El dispositivo de la de LVM, activada si no lo estaba. Con sus datos de device-mapper, sin tocar los enlaces de
        /dev/disk; una de antes de tenerlos, con LVM."""
        spec = next((v.get("dm") for v in versions(self.b.get("root")) if v["name"] == self.name), None)
        if spec:
            dev, made = snapkeep.dm_on(spec)
            self.dm = spec if made else {}
            return snapkeep.dm_path(dev)
        if _run(["lvchange", "-q", "-ay", "-K", f"{self.b['vg']}/{self.name}"])[0] != 0:
            raise OSError(errno.EIO, "lvchange")
        return f"/dev/{self.b['vg']}/{self.name}"

    def _off(self) -> None:
        if self.dm is None:
            _run(["lvchange", "-q", "-an", f"{self.b['vg']}/{self.name}"])
        elif self.dm:
            snapkeep.dm_off(self.dm)

    def __exit__(self, *exc):
        if isinstance(self.index, _Index):
            self.index.close()
        if self.mnt:
            if self.b["kind"] == "zfs":
                snapkeep.unmount(self.mnt)
            else:
                _run(["umount", self.mnt])
                self._off()
            try:
                treeops.rmdir(self.mnt)
            except OSError:
                pass
        return False

    def source(self, path: str) -> tuple[str, dict | None] | None:
        """(ruta para leer, metadatos o None si se toman de la propia copia) del fichero `path` en esta versión."""
        kind, root = self.b["kind"], self.b["root"]
        if kind == "copies":
            rel = os.path.relpath(path, root)
            meta = self.index.get(rel)
            src = _copies_root() / _rootkey(root) / self.name / "data" / rel
            return (str(src), meta) if meta and src.is_file() else None
        if kind == "btrfs":
            base, top = os.path.join(_snap_dir(self.b), self.name), self.b["subvol"]
        elif kind == "zfs":
            base, top = self.mnt or os.path.join(self.b["mount"], ".zfs", "snapshot", self.name), self.b["mount"]
        elif kind == "lvm-thin":
            base, top = self.mnt, self.b["mount"]
        else:
            return None
        rel = os.path.relpath(path, top)
        if rel.startswith(".."):
            return None
        src = os.path.join(base, rel)
        # un enlace de la instantánea (un directorio del usuario cambiado por un enlace antes de la versión) llevaría
        # fuera de ella, al sistema vivo: lo que se restaura sale SOLO de la instantánea (revisión de seguridad). Es de
        # solo lectura: resuelto aquí, no cambia antes de abrirlo
        real, root = os.path.realpath(src), os.path.realpath(base)
        if real != src.rstrip("/") and not real.startswith(root.rstrip("/") + "/"):
            return None
        try:
            return (real, None) if stat.S_ISREG(os.lstat(real).st_mode) else None
        except OSError:
            return None


def _restore_one(src: str, meta: dict | None, dest: str, left: dict[str, int] | None = None) -> bool:
    """Copia `src` a `dest` sin seguir enlaces de usuario en el camino (fichero temporal y renombrado), con su dueño, modo,
    fecha, ACL, etiquetas y huecos. En `left` se suma lo que no se pudo poner: el fichero vuelve igual."""
    from arx.modules import safepath
    try:
        config.rest_check(dest)        # va relativo a un descriptor: la barrera del reposo, aquí
    except OSError:
        return False
    parent = safepath.open_parent(dest)
    if parent is None:
        return False
    dfd_dir, name = parent
    tmp = f".{name}.arx-restore-{os.getpid()}"
    try:
        config.write_check(dest, dfd_dir)   # y el directorio abierto es el de ahora
        sfd = os.open(src, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        os.close(dfd_dir)
        return False
    try:
        st = os.fstat(sfd)
        if not stat.S_ISREG(st.st_mode):
            return False
        attrs = filecopy.read(sfd) if meta is None else \
            filecopy.unpacked(meta["attrs"]) if isinstance(meta.get("attrs"), str) else None      # None: no se sabe
        meta = meta or {"mode": st.st_mode & 0o7777, "uid": st.st_uid, "gid": st.st_gid, "mtime_ns": st.st_mtime_ns}
        dfd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dfd_dir)
        try:
            _reflink_or_copy(sfd, dfd, still=True)
            os.fchown(dfd, int(meta.get("uid", 0)), int(meta.get("gid", 0)))
            lost, mode = [] if attrs is None else filecopy.put(dfd, attrs), int(meta.get("mode", 0o600))
            if mode & 0o6000:
                lost.append("setuid/setgid")
            if attrs and filecopy.ACL in attrs and filecopy.ACL in lost:
                mode = filecopy.plain_mode(mode, attrs[filecopy.ACL])
            os.fchmod(dfd, mode & 0o1777)   # nunca setuid/setgid de vuelta
            mt = int(meta.get("mtime_ns") or st.st_mtime_ns)
            os.utime(dfd, ns=(mt, mt))
            os.fsync(dfd)
        finally:
            os.close(dfd)
        os.rename(tmp, name, src_dir_fd=dfd_dir, dst_dir_fd=dfd_dir)
        config.sync_dirfd(dfd_dir)
        if left is not None:
            for n in lost:
                left[n] = left.get(n, 0) + 1
        return True
    except OSError:
        try:
            os.unlink(tmp, dir_fd=dfd_dir)
        except OSError:
            pass
        return False
    finally:
        os.close(sfd)
        os.close(dfd_dir)


def _root_dir(path: str) -> bool:
    """¿Un directorio de verdad (no un enlace), de root y que solo root puede escribir?"""
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISDIR(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o022


def evidence_base(b: dict) -> str:
    """Dónde va lo cifrado: en btrfs, el MISMO subvolumen que el fichero (entre subvolúmenes, rename da EXDEV y no se
    restauraba nada: revisión de código); en los demás, su montaje."""
    if b.get("kind") == "btrfs" and b.get("subvol"):
        return b["subvol"]
    return b.get("mount") or "/"


def evidence_dir(mount: str, fp: str) -> str | None:
    """`<montaje>/.arx-recovery/<id>`, creado por root, 0700, comprobado nivel a nivel: si alguien puso ahí un enlace o
    un directorio suyo (un montaje escribible por todos), no se usa."""
    top = os.path.join(mount, EVIDENCE_DIR)
    one = os.path.join(top, re.sub(r"[^A-Za-z0-9_-]", "", str(fp))[:16] or "x")
    for d in (top, one):
        try:
            os.mkdir(d, 0o700)
        except FileExistsError:
            pass
        except OSError:
            return None
        if not _root_dir(d):
            return None
    return one


def _to_evidence(path: str, evidence: str, mount: str) -> bool:
    """Lo cifrado, fuera de la vista y sin copiar: renombrado al directorio de evidencia del mismo disco."""
    from arx.modules import safepath
    rel = os.path.relpath(path, mount)
    if rel.startswith(".."):
        return False
    dst = os.path.join(evidence, rel)
    try:   # dentro de un directorio de root 0700: nadie más puede poner enlaces ahí
        config.rest_check(dst)         # y con el disco en reposo, nada en los directorios de Arx
        config.rest_check(path)
        os.makedirs(os.path.dirname(dst), mode=0o700, exist_ok=True)
    except OSError:
        return False
    parent = safepath.open_parent(path)
    if parent is None:
        return False
    fd, name = parent
    try:
        st = os.stat(name, dir_fd=fd, follow_symlinks=False)
        if not stat.S_ISREG(st.st_mode):
            return False
        os.rename(name, dst, src_dir_fd=fd)
        return True
    except (OSError, TypeError, NotImplementedError):
        return False
    finally:
        os.close(fd)


def _alive(target: dict) -> bool:
    """¿Sigue el cifrador corriendo (ni congelado ni muerto)?"""
    pid = target.get("pid")
    if not isinstance(pid, int) or pid <= 0:
        return False
    try:
        with open(f"/proc/{pid}/stat", encoding="ascii", errors="replace", newline="\n") as f:
            fields = f.read().rsplit(")", 1)[1].split()
        if isinstance(target.get("start"), int) and int(fields[19]) != target["start"]:
            return False   # otro proceso con ese pid
        return fields[0] not in ("T", "t", "Z", "X")
    except (OSError, IndexError, ValueError):
        return False


def _put_back(got: tuple[str, dict | None], path: str, dest: str, evidence: str, mnt: str, dirs: set, left: dict) -> bool | None:
    """Lo de ahora, a la carpeta de lo cifrado, y el fichero a su sitio. None si lo de ahora no se pudo mover: no se pisa."""
    for cur in dict.fromkeys([path, dest]):
        if os.path.lexists(cur):
            if not _to_evidence(cur, evidence, mnt):
                return None
            dirs.add(evidence)
    return _restore_one(got[0], got[1], dest, left)


def recover(fp: str, target: dict, cfg: dict | None = None, roots: list[str] | None = None) -> dict:
    """Devuelve lo que tocó el cifrador de la incidencia `fp`. {ok, restored, missing, evidence, versions, attrs, why, hourly
    (lo que salió de una versión periódica y de cuándo es: lo cambiado después no está; `hourly_n` son todos y `hourly_at` sus
    horas), no_version, bare (los que se fueron sin copia y no están en la lista) y unread (las raíces cuyo volumen no se pudo
    identificar esta vez, con `unread_n` ficheros sin devolver: sus versiones no se han mirado)}."""
    from arx.modules import ransomware
    if _alive(target):
        return {"ok": False, "why": tr("the encryptor is still running: contain it first (arx authorize) or stop it")}
    touched = ransomware.touched(target.get("touched") or "")
    paths = touched.get("paths") or ([target["path"]] if target.get("path") else [])
    since = float(touched.get("since") or target.get("since") or time.time())
    if not target.get("pid") and 0 <= time.time() - float(touched.get("grew") or 0) < GROWING_S:      # no hay pid al que mirar
        return {"ok": False, "why": tr("files of this case are still being changed: wait until that ends, or stop it, and run "
                                       "this again")}
    if not paths:
        return {"ok": False, "why": tr("this incident has no list of files to bring back")}
    roots = roots or ransomware.data_roots(cfg)
    restored, missing, evidence_dirs, used, checked, backs, unput = [], [], set(), {}, {}, {}, {}
    hourly, without, unread, unread_n = [], [], set(), 0
    table, first, noted = mounts(), firstcopy.rows(), _load()["roots"]
    for path in dict.fromkeys(paths):
        root = next((r for r in sorted(roots, key=len, reverse=True) if path == r or path.startswith(r + "/")), None)
        if not root:
            missing.append(path)
            continue
        if root not in backs:
            backs[root] = _settled_backend(backend_for(root, cfg, table), (noted.get(root) or {}).get("back"))
        b = backs[root]
        orig = original_name(path, target.get("ext"))
        saved = {cand: first[cand] for cand in (orig, path) if cand in first}
        if not b.get("kind") and not saved:
            missing.append(path)
            without.append(path)
            continue
        if root not in checked:   # solo las que siguen ahí y son de este sistema de ficheros
            ok = _same_fs((noted.get(root) or {}).get("fs"), b, (noted.get(root) or {}).get("fs_uuid"))
            if ok is None:
                unread.add(root)
            there = existing(b) if ok else set()
            if there is None:   # sin poder listar: lo anotado (si falta de verdad, la vista fallará y se dirá)
                there = {v["name"] for v in versions(root)}
            checked[root] = [v for v in versions(root) if v["name"] in there]
        vs = [v for v in checked[root] if v["at"] < since - SAFETY_S]
        v = vs[-1] if vs else None
        # lo guardado justo antes del cambio (firstcopy) es más de ahora que la versión horaria
        near = next(((c, m) for c, rows in saved.items()
                     if (m := firstcopy.pick(rows, v["at"] if v else 0.0, since))), None)
        if v is None and near is None:
            missing.append(path)
            if root in unread:
                unread_n += 1
            else:
                without.append(path)
            continue
        mnt = evidence_base(b)
        evidence = evidence_dir(mnt, fp)
        if evidence is None:   # sin un sitio seguro para lo cifrado, no se sobrescribe nada
            missing.append(path)
            continue
        try:
            back, dest = False, orig
            if near:
                dest, label = near[0], tr("saved just before the change")
                back = _put_back((near[1]["src"], near[1]), path, dest, evidence, mnt, evidence_dirs, unput)
            if back is False and v is not None:      # no había, o no se dejó leer: la de la hora
                with _View(b, v["name"]) as view:
                    got = next(((c, g) for c in dict.fromkeys([orig, path]) if (g := view.source(c))), None)
                    if got:
                        dest, label = got[0], v["name"]
                        back = _put_back(got[1], path, dest, evidence, mnt, evidence_dirs, unput)
                        if back:
                            hourly.append({"path": dest, "at": v["at"]})
                    elif near is None:      # se creó después de esa versión
                        without.append(path)
        except OSError:
            back = False
        if back:
            restored.append(dest)
            used.setdefault(root, set()).add(label)
        else:
            missing.append(path)
            unread_n += root in unread
    return {"ok": bool(restored), "restored": len(restored), "missing": len(missing), "missing_paths": missing[:20],
            "evidence": sorted(evidence_dirs), "versions": {r: ", ".join(sorted(v)) for r, v in used.items()},
            "attrs": unput, "hourly": hourly[:20], "no_version": without[:20], "hourly_n": len(hourly),
            "hourly_at": sorted({h["at"] for h in hourly}), "bare": touched.get("bare") or 0,
            "unread": sorted(unread) if unread_n else [], "unread_n": unread_n}


def find_incident(ref: str, tail_bytes: int = 8 << 20) -> tuple[str, dict] | None:
    """(fp, objetivo) del último incidente con ficheros que devolver cuyo id empieza por `ref`: un cifrado, o una destrucción
    de la que se apuntó qué ficheros."""
    from arx.modules import response
    if not ref or not re.fullmatch(r"[0-9a-fA-F]{4,64}", ref):
        return None
    try:
        with open(response._incidents_path(), "rb") as f:
            f.seek(0, os.SEEK_END)
            f.seek(max(0, f.tell() - tail_bytes))
            lines = textlines(f.read().decode("utf-8", "replace"))
    except OSError:
        return None
    for line in reversed(lines):
        try:
            e = json.loads(line)
        except ValueError:
            continue
        if (e.get("finding_kind") == "ransomware" or (e.get("finding_kind") == "data_destruction"
                                                      and recoverable(e.get("target") or {}))) \
                and str(e.get("fp") or "").startswith(ref.lower()):
            return str(e["fp"]), e.get("target") or {}
    return None


def recoverable(target: dict) -> bool:
    return bool(target.get("touched"))


def summary_text(res: dict) -> str:
    bare = tr("; {n} more went without a copy and are not in the list", n=res["bare"]) if res.get("bare") else ""
    waits, none = res.get("unread_n") or 0, res.get("missing", 0) - (res.get("unread_n") or 0)
    again = tr("; {n} file(s) were not brought back because the volume at {roots} could not be identified this time: its "
               "versions have not been looked at. Run this again in a few minutes", n=waits,
               roots=", ".join(res["unread"])) if waits else ""
    if not res.get("ok"):
        if waits and not none:
            return tr("nothing was brought back yet") + again + bare
        return res.get("why") or tr("nothing could be brought back ({m} file(s) without a version from before the "
                                    "attack)", m=none) + again + bare
    out = tr("{n} file(s) brought back from the version {v}", n=res["restored"],
             v=", ".join(sorted(set((res.get("versions") or {}).values()))) or "?")
    if res.get("hourly_n"):
        at = [time.strftime("%Y-%m-%d %H:%M", time.gmtime(t)) for t in res.get("hourly_at") or []]
        out += tr("; {n} of them as they were at {at} UTC, without what was written after", n=res["hourly_n"],
                  at=", ".join(at if len(at) < 5 else [*at[:2], "…", at[-1]]))
    if none:
        out += tr("; {m} without a version from before the attack (written within the last hour, or out of "
                  "budget)", m=none)
    out += again + bare
    if res.get("evidence"):
        out += tr("; what was encrypted is kept, out of sight, in {d}", d=", ".join(res["evidence"]))
    if res.get("attrs"):
        out += tr("; these attributes could not be put back (files): {names}",
                  names=", ".join(f"{n} ({k})" for n, k in sorted(res["attrs"].items())[:8]))
    return out


_wake = threading.Event()
_rush = threading.Event()      # lo pidió una cuenta, que espera: sin esperar a que termine lo que corre
_owed: list[dict] = []         # lo que pidió y aún no se pudo quitar
BUSY = "busy"
_ask = [True]                  # ¿puede tener el gate algo que quitar? Al arrancar, se le pregunta
_tools = [False]               # hay versiones que solo guarda su herramienta (ZFS, LVM): se mira cuando corre una
_ours = [0.0]                  # hasta cuándo un programa de esos puede ser el que lanzó Arx
SNAP_TOOLS = frozenset({"lvm", "lvremove", "lvchange", "lvrename", "lvconvert", "vgremove", "vgchange", "dmsetup", "zfs",
                        "zpool"})


def saw(pid: int) -> None:
    """Un programa que acaba de empezar (execwatch): si es de los que quitan instantáneas, se miran en segundos."""
    if not _tools[0] or _wake.is_set() or time.monotonic() < _ours[0]:
        return
    try:
        with open(f"/proc/{int(pid)}/comm", encoding="utf-8", errors="replace", newline="\n") as f:
            if f.read(32).strip() in SNAP_TOOLS:
                _wake.set()
    except OSError:
        pass


def asked() -> None:
    """El gate tiene versiones que una cuenta pidió quitar (guard)."""
    _ask[0] = True
    _rush.set()
    _wake.set()


def ask_drop(root: str, name: str) -> str | None:
    """`arx recover --drop`: la petición, con el pase de la cuenta. None si está hecha o la hará el guardián; si no, por qué."""
    from arx import accounts
    from arx.modules import selfprotect
    r = selfprotect.ask_gate({"op": "version_drop", "root": root, "name": name, "grant": (accounts._GATE or {}).get("grant")})
    if isinstance(r, dict):
        return None if r.get("ok") else str(r.get("why") or "grant")
    return BUSY if drop_asked([{"root": root, "name": name}]) is None else None      # sin gate, nadie más las guarda


def _drops() -> None:
    from arx.modules import selfprotect
    if _ask[0]:
        _ask[0] = False              # antes de preguntar: lo que llegue mientras tanto se vuelve a mirar
        got = selfprotect.ask_gate({"op": "version_drops"})
        if isinstance(got, dict) and got.get("ok"):
            _owed.extend(a for a in got.get("drops") or () if isinstance(a, dict))
        else:
            _ask[0] = True           # no contestó: en la vuelta siguiente
    if _owed:
        asks = list(_owed)
        _owed.clear()
        if drop_asked(asks) is None:
            _owed.extend(asks)


def run_tick_thread(roots_fn, cfg_fn, on_findings, every_s: float = 300.0):
    """El hilo que hace las versiones: con la prioridad más baja de CPU y de disco (no se nota en el servidor)."""

    def loop():
        try:
            tid = threading.get_native_id()
            os.setpriority(os.PRIO_PROCESS, tid, 19)
            _idle_io(tid)
        except (OSError, AttributeError):
            pass
        while True:
            with _turn:
                if _go.is_set():
                    return
                _ours[0] = float("inf")
                try:
                    if _ask[0] or _owed:
                        _drops()
                    found = tick(roots_fn(), cfg_fn())
                    if found:
                        on_findings(found)
                except _Leaving:
                    return
                except Exception:  # noqa: BLE001 - las versiones son un extra: nunca tumban al guardián
                    pass
                _ours[0] = time.monotonic() + 2.0
            if _wake.wait(min(NUDGE_S, every_s) if _owed else every_s):
                # que termine lo que corre, y sin seguirle el paso
                _rush.wait(max(3.0, NUDGE_S - (time.monotonic() - _ours[0])))
                _rush.clear()
                _wake.clear()
    t = threading.Thread(target=loop, name="arx-recovery", daemon=True)
    t.start()
    return t


def _idle_io(tid: int) -> None:
    """ioprio_set(IOPRIO_WHO_PROCESS, tid, IDLE): el disco solo cuando nadie más lo quiere."""
    import ctypes
    import platform
    nr = {"x86_64": 251, "aarch64": 30, "arm64": 30}.get(platform.machine())
    if nr is None:
        return
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall(nr, 1, tid, 3 << 13)


def status(roots: list[str]) -> list[dict]:
    d = _load()
    out = []
    for root in roots:
        r = d["roots"].get(root) or {}
        vs = r.get("versions") or []
        out.append({"root": root, "kind": r.get("kind"), "versions": len(vs),
                    "last": max((v["at"] for v in vs), default=None), "error": r.get("error"),
                    "checked": max(vs, key=lambda v: v["at"]).get("until") if vs else None})
    return out

