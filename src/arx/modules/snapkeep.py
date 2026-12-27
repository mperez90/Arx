"""Arx · snapkeep: las instantáneas de recuperación, hechas, contadas y quitadas por el propio guardián.

  · btrfs: con los ioctl del núcleo, desde el proceso del guardián (un programa que lanzara no está en el conjunto del gate, que
    es quien las guarda: keepguard).
  · ZFS: cada una lleva un `hold` de Arx, y con él `zfs destroy` responde «dataset is busy». Se suelta para la poda y cuando el
    guardián se para con permiso; al volver, se pone otra vez.
  · LVM fino: se hacen de solo lectura y con la activación omitida.

Cada instantánea tiene un número que da su sistema de ficheros (el subvolumen, el objset, el volumen fino): si una con el mismo
nombre tiene otro, es otra."""
from __future__ import annotations

import errno
import fcntl
import os
import re
import struct
import time

from arx import runcmd
from arx.textio import textlines

SNAP_CREATE_V2 = 0x50009417
SNAP_DESTROY = 0x5000940F
RDONLY = 1 << 1                    # BTRFS_SUBVOL_RDONLY
TAG = "arx"                        # el hold de ZFS
_own_re = re.compile(r"@arx-\d{8}T\d{6}$")
STUB = 2                           # el inodo de un subvolumen que, en una instantánea del de fuera, se queda en un hueco
_DIR = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)


# ── btrfs ────────────────────────────────────────────────────────────────────
def _open_store(path: str) -> int:
    """La carpeta de las instantáneas, sin seguir un enlace y solo si es de root y de nadie más."""
    fd = os.open(path, _DIR)
    st = os.fstat(fd)
    if st.st_uid != os.geteuid() or st.st_mode & 0o022:
        os.close(fd)
        raise OSError(errno.EPERM, "not a folder of root", path)
    return fd


def btrfs_take(subvol: str, store: str, name: str) -> None:
    """Una instantánea de solo lectura de `subvol` en `store`/`name`. Lanza OSError."""
    try:
        os.mkdir(store, 0o700)
    except FileExistsError:
        pass
    d = _open_store(store)
    try:
        if os.fstat(d).st_mode & 0o077:
            os.fchmod(d, 0o700)
        s = os.open(subvol, _DIR)
        try:
            fcntl.ioctl(d, SNAP_CREATE_V2, bytearray(struct.pack("<qQQ32x4040s", s, 0, RDONLY, os.fsencode(name))))
        finally:
            os.close(s)
    finally:
        os.close(d)


def btrfs_drop(store: str, name: str) -> None:
    d = _open_store(store)
    try:
        fcntl.ioctl(d, SNAP_DESTROY, bytearray(struct.pack("<q4088s", 0, os.fsencode(name))))
    finally:
        os.close(d)


def listed(path: str) -> dict[str, str]:
    """{nombre: su número} de las instantáneas que hay en un directorio (btrfs o `.zfs/snapshot`)."""
    with os.scandir(path) as it:
        return {e.name: str(e.inode()) for e in it if e.inode() != STUB}


# ── ZFS ──────────────────────────────────────────────────────────────────────
_left = [False]                    # el guardián se va: ya no se pone ninguno
_holding: set[str] = set()         # las que este guardián sabe que llevan su hold (dataset@versión)


def hold(run, dataset: str, names) -> bool:
    """El hold de Arx en esas versiones, en las que falte."""
    want = [f"{dataset}@{n}" for n in names]
    want = [s for s in want if s not in _holding]
    if not want or _left[0]:
        return True
    rc, txt = run(["zfs", "holds", "-H", *want])
    have = {f[0] for f in (ln.split("\t") for ln in textlines(txt)) if len(f) > 1 and f[1] == TAG} if rc == 0 else set()
    miss = [s for s in want if s not in have]
    if miss and run(["zfs", "hold", TAG, *miss])[0] != 0:
        return False
    _holding.update(want)
    return True


def release(run, snap: str, timeout: float = 120) -> bool:
    """Fuera el hold de una; ya no estaba, vale igual. Si no se pudo, sigue apuntada: se intentará otra vez."""
    rc, txt = run(["zfs", "release", TAG, snap], timeout)
    if rc != 0 and "no such tag" not in txt and "does not exist" not in txt:
        return False
    _holding.discard(snap)
    return True


def let_go(run, timeout: float = 10.0) -> bool:
    """El guardián se para con permiso: fuera sus hold, para que sin Arx todo se pueda quitar como siempre."""
    _left[0] = True
    until = time.monotonic() + timeout
    while _holding and time.monotonic() < until:
        some, ok = sorted(_holding)[:100], False
        if run(["zfs", "release", TAG, *some], max(1, int(until - time.monotonic())))[0] == 0:
            _holding.difference_update(some)
            continue
        for s in some:                # una que falle no deja puestas las demás
            if time.monotonic() >= until:
                break
            ok = release(run, s, max(1, int(until - time.monotonic()))) or ok
        if not ok:
            break
    return not _holding


def free_all(run, timeout: float = 60.0) -> list[str]:
    """Al desinstalar: fuera los hold de Arx de toda la máquina, también los que dejó puestos un guardián que no llegó a
    soltarlos. Devuelve las instantáneas que siguen retenidas."""
    if not os.path.isdir("/sys/module/zfs") or not runcmd.tool("zfs"):
        return []
    until = time.monotonic() + timeout
    rc, txt = run(["zfs", "list", "-H", "-t", "snapshot", "-o", "name,userrefs"], int(timeout))
    rows = [ln.split("\t") for ln in textlines(txt)] if rc == 0 else []
    held = [f[0] for f in rows if len(f) == 2 and f[1].strip() != "0" and _own_re.search(f[0])]
    left = []
    for i in range(0, len(held), 100):
        some = held[i:i + 100]
        if run(["zfs", "release", TAG, *some], max(1, int(until - time.monotonic())))[0] != 0:
            left += [s for s in some if time.monotonic() >= until
                     or not release(run, s, max(1, int(until - time.monotonic())))]
    return left


# ── LVM fino ─────────────────────────────────────────────────────────────────
def thin(run, vg: str) -> dict[str, dict] | None:
    """{volumen: {id, origin, ro}} de un grupo; None si no se pudo saber."""
    rc, txt = run(["lvs", "--noheadings", "--separator", "|", "-o", "lv_name,thin_id,origin,lv_attr", vg], 20)
    if rc != 0:
        return None
    out = {}
    for ln in textlines(txt):
        f = [x.strip() for x in ln.split("|")]
        if len(f) == 4:
            out[f[0]] = {"id": f[1], "origin": f[2], "ro": f[3][1:2] in ("r", "R")}
    return out
