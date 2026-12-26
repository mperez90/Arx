"""Did this program come with the container's image, when the store has no layer of its own to look in?

With overlay the answer is a look at the writable layer. With btrfs and zfs every container is a copy of its image in which
image files and later ones are side by side, and with a plain copy (vfs, native) as well. Two things still tell them apart:

  · the date: a snapshot keeps the change time (ctime) that each file got when the image was unpacked, and nobody inside a
    container can set a ctime. What changed after the container was created was not in the image. It is used only when the
    first program of the container is itself older than the container: if it is not, the store does not keep the dates.
  · the digest: what a program of an image was the first time it ran. The same name with another content is another program.

Each program is looked at once in its life, by the sweep that already goes over them; nothing is walked and nothing is run.
"""
from __future__ import annotations

import datetime
import re
import time

from arx import config
from arx.memo import UNKNOWN, Memo
from arx.modules import containers, fsworker, fusefence, vitals
from arx.textio import textlines

SNAPSHOTS = ("btrfs", "zfs", "fuse.fuse-overlayfs")   # copias que conservan las fechas de la imagen
KEPT_MAX = 4096              # programas recordados, entre todas las imágenes
KEPT_EACH = 512              # y de una imagen: a partir de ahí lo nuevo queda sin decidir (y se dice más alto)
DIGESTS_PER_SWEEP = 20
DIGEST_SECONDS = 5.0         # y lo que se dedica a resumir en cada barrido
UP_MAX = 32                  # padres que se siguen para llegar al primer proceso del contenedor

_digests = Memo(ttl=86400, retry=60, size=KEPT_MAX)      # (dev, ino, ctime, tamaño) → resumen
_left = {"n": DIGESTS_PER_SWEEP, "until": float("inf")}
_store: dict = {"kept": None, "dirty": False}
_stats = {"by_date": 0, "by_digest": 0, "learned": 0, "undecided": 0, "full": 0}
_running: set[str] = set()   # las imágenes con algo en marcha


def _path():
    return config.state_dir() / "box-programs.json"


def reset() -> None:
    _digests.forget()
    _store.update(kept=None, dirty=False)
    for k in _stats:
        _stats[k] = 0
    begin()


def status() -> dict:
    return dict(_stats)


# ── la fecha ─────────────────────────────────────────────────────────────────
def epoch(text) -> float | None:
    """«2026-12-26T10:11:12.123456789Z» (o con +02:00) en segundos."""
    m = re.match(r"^(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d:\d\d)(\.\d+)? ?(Z|[+-]\d\d:?\d\d)?", str(text or ""))
    if not m:
        return None
    zone = m.group(4) or "Z"
    zone = "+00:00" if zone == "Z" else zone if ":" in zone else zone[:3] + ":" + zone[3:]
    try:
        base = datetime.datetime.fromisoformat(f"{m.group(1)}T{m.group(2)}{zone}").timestamp()
    except ValueError:
        return None
    return base + float(m.group(3) or 0) if base > 0 else None    # la fecha cero de Go: no la hay


def _root_fs(pid: int) -> str:
    kind = ""
    for line in textlines(containers._read(f"{containers.PROC_ROOT}/{pid}/mountinfo", 1 << 20) or ""):
        head, _, tail = line.partition(" - ")
        f, t = head.split(), tail.split()
        if len(f) >= 5 and f[4] == "/" and t:
            kind = t[0]                       # si hay varias, la última es la que se ve
    return kind


def _inner(pid: int) -> int | None:
    for line in textlines(containers._read(f"{containers.PROC_ROOT}/{pid}/status") or ""):
        if line.startswith("NSpid:"):
            last = line.split()[-1]
            return int(last) if last.isdigit() else None
    return None


def _first(pid: int, box: dict) -> int | None:
    """El primer proceso de ese contenedor: subiendo por los padres o, si lo lanzaron desde fuera, por su cgroup."""
    from arx.modules import selfprotect
    cur: int | None = pid
    for _ in range(UP_MAX):
        if cur is None or cur <= 1:
            break
        own = containers.identify(containers._cgroup(cur))
        if own is None or own["id"] != box["id"]:
            break
        if _inner(cur) == 1:
            return cur
        cur = containers._ppid(cur)
    for sub in ("", "/container"):
        try:                                  # desde la copia del árbol
            raw = selfprotect._cg_text(f"{containers.CGROUP_FS}/{str(box.get('cgroup')).strip('/')}{sub}/cgroup.procs",
                                       1 << 16)
        except OSError:
            continue
        for p in raw.split()[:64]:
            if p.isdigit() and int(p) > 0 and _inner(int(p)) == 1:
                return int(p)
    return None


def by_date(pid: int, box: dict, exe: str) -> bool | None:
    """¿Es ese programa posterior a su contenedor? None si la fecha no lo dice. No espera a nadie: solo pregunta fechas."""
    if _root_fs(pid) not in SNAPSHOTS:
        return None
    if containers.mounted(pid, box, exe):
        return False                          # de un montaje de solo lectura: nadie de dentro lo ha puesto
    made = containers.created(box)
    st = fusefence.stat_proc_exe(pid) if made else None
    if st is None or not st.st_nlink:         # borrado: su fecha es la del borrado
        return None
    first = _first(pid, box)
    ref = fusefence.stat_proc_exe(first) if first else None
    if ref is None or not ref.st_nlink or ref.st_ctime >= made:
        return None
    return st.st_ctime > made


# ── el resumen ───────────────────────────────────────────────────────────────
def begin(running=()) -> None:
    """Empieza un barrido: los resúmenes que se pueden calcular en él. `running`: las imágenes que corrían en el anterior."""
    _running.clear()
    _running.update(running)
    _left.update(n=DIGESTS_PER_SWEEP, until=time.monotonic() + DIGEST_SECONDS)


def _digest(pid: int) -> tuple[str | None, bool]:
    """(resumen de lo que ejecuta, ¿es todo lo que se va a saber?)."""
    path = f"{fusefence.PROC}/{int(pid)}/exe"
    st = fusefence.stat_proc_exe(pid)
    if st is not None and not st.st_nlink:
        return None, True
    key = (st.st_dev, st.st_ino, st.st_ctime_ns, st.st_size) if st is not None else None
    if key is None and fusefence.last_why() == "missing":
        return None, True

    def compute():
        if _left["n"] <= 0 or time.monotonic() > _left["until"]:
            late.append(1)
            return UNKNOWN
        _left["n"] -= 1
        got = fsworker.file_hash(path)
        return (got or {}).get("hex") or UNKNOWN
    late: list = []
    if key is None:                           # un FUSE que no es de fiar: solo el trabajador aparte, con su plazo
        out = compute()
        return (None if out is UNKNOWN else out), not late
    if _left["n"] <= 0:
        return None, False                    # sin gastar el reintento de la memoria
    out = _digests.get(key, compute)
    return out, not late


def _kept() -> dict:
    if _store["kept"] is None:
        raw = config.read_json(_path(), {})
        rows = raw.get("programs") if isinstance(raw, dict) else None
        _store["kept"] = {k: [str(v[0]), str(v[1])] for k, v in (rows if isinstance(rows, dict) else {}).items()
                          if isinstance(k, str) and isinstance(v, list) and len(v) == 2}
    return _store["kept"]


def _keep(key: str, digest: str, box: dict) -> bool:
    kept = _kept()
    if key not in kept:
        mine = key.partition("|")[0] + "|"
        if sum(1 for k in kept if k.startswith(mine)) >= KEPT_EACH:
            _stats["full"] += 1
            return False
        if len(kept) >= KEPT_MAX:             # se olvida lo más antiguo: de una que ya no corre o, si no la hay, de la que más ocupa
            count: dict[str, int] = {}
            for k in kept:
                count[k.partition("|")[0]] = count.get(k.partition("|")[0], 0) + 1
            gone = [i for i in count if i not in _running] if _running else []
            big = max(gone or count, key=lambda i: count[i]) + "|"
            kept.pop(next(k for k in kept if k.startswith(big)))
    kept[key] = [digest, str(box.get("id") or "")[:12]]
    _store["dirty"] = True
    return True


def by_digest(pid: int, box: dict, image: str, exe: str) -> tuple[bool | None, bool]:
    """(¿es otro que el que esa imagen ejecutó la primera vez?, ¿es definitivo?). None: es la primera, o no se sabe."""
    digest, done = _digest(pid)
    if not digest:
        return None, done
    key = f"{image}|{exe}"
    if _running:
        _running.add(image)
    had = _kept().get(key)
    if had is None:
        if _keep(key, digest, box):
            _stats["learned"] += 1
        return None, True
    if had[0] == digest:
        return False, True
    if containers.fixed_image(image) or had[1] == str(box.get("id") or "")[:12]:
        return True, True
    _stats["learned"] += _keep(key, digest, box)     # la misma etiqueta con otro contenido: una versión nueva de la imagen
    return None, True


def decide(pid: int, box: dict, image: str, exe: str) -> tuple[bool | None, str | None, bool]:
    """(¿no venía en la imagen?, por qué se sabe, ¿es definitivo?) de lo que la capa escribible no pudo decir."""
    if containers.entering(pid):
        return None, None, False              # aún no tiene la raíz del contenedor
    late = by_date(pid, box, exe)
    if late is not None:
        _stats["by_date"] += 1
        return late, "date", True
    before = _stats["learned"]
    other, done = by_digest(pid, box, image, exe)
    if other is not None:
        _stats["by_digest"] += 1
        return other, "digest", True
    if done and _stats["learned"] == before:
        _stats["undecided"] += 1
    return None, None, done


def flush() -> None:
    """Al acabar el barrido: lo aprendido, al disco."""
    if not _store["dirty"]:
        return
    try:
        config.write_json(_path(), {"v": 1, "programs": _kept()})
        _store["dirty"] = False
    except OSError as err:                    # en memoria sigue: se vuelve a intentar en el siguiente
        vitals.swallowed("boxident.flush", err)
