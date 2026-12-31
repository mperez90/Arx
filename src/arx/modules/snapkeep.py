"""Arx · snapkeep: las instantáneas de recuperación, hechas, contadas y quitadas por el propio guardián.

  · btrfs: con los ioctl del núcleo, desde el proceso del guardián (un programa que lanzara no está en el conjunto del gate, que
    es quien las guarda: keepguard).
  · ZFS: cada una lleva un `hold` de Arx, y con él `zfs destroy` responde «dataset is busy». Se suelta para la poda y cuando el
    guardián se para con permiso; al volver, se pone otra vez.
  · LVM fino: se hacen de solo lectura y con la activación omitida.
  · Las de ZFS y las de LVM, además, las tienen abiertas el guardián y el gate, cada uno por su lado (Held): con una referencia en el
    núcleo, `zfs destroy`, `zfs rollback` a otra anterior, `zpool export`, `lvremove` y `vgchange -an` responden que está en uso, los
    pida quien los pida. Lo que no es de Arx en el mismo pool sigue igual. La poda, `arx recover --drop` y la parada con permiso
    las sueltan antes.

Cada instantánea tiene un número que da su sistema de ficheros (el subvolumen, el objset, el volumen fino): si una con el mismo
nombre tiene otro, es otra."""
from __future__ import annotations

import contextlib
import ctypes
import errno
import fcntl
import os
import re
import struct
import tempfile
import threading
import time

from arx import config, runcmd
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
    let = held.let_go(min(2.0, timeout))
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
    # su hilo está abriendo una y el disco tarda: lo que quede de plazo, que después de salir nadie desactiva las de LVM
    return (let or held.let_go(until - time.monotonic())) and not _holding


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


def dm_specs(run, vg: str) -> dict[str, dict]:
    """{volumen: lo que hace falta para activarlo sin LVM}: su nombre y su uuid en device-mapper, los del pool, su número en él
    y su tamaño en sectores. Vacío si no se pudo saber."""
    rc, txt = run(["lvs", "--noheadings", "--separator", "|", "--units", "s", "--nosuffix", "-o",
                   "lv_name,vg_uuid,lv_uuid,thin_id,lv_size,pool_lv", vg], 20)
    rows = [f for f in ([x.strip() for x in ln.split("|")] for ln in textlines(txt)) if len(f) == 6] if rc == 0 else []
    uuid = {f[0]: "LVM-" + (f[1] + f[2]).replace("-", "") for f in rows}
    return {f[0]: {"name": dm_name(vg, f[0]), "uuid": uuid[f[0]], "pool": uuid[f[5]] + "-tpool", "id": int(f[3]),
                   "size": int(f[4])}
            for f in rows if f[3].isdigit() and f[4].isdigit() and f[5] in uuid}


# ── device-mapper, con sus ioctl ─────────────────────────────────────────────
DM_CONTROL = "/dev/mapper/control"
DM_CREATE, DM_REMOVE, DM_SUSPEND, DM_STATUS, DM_LOAD, DM_TABLE = 3, 4, 6, 7, 9, 12
DM_READONLY, DM_SUSPENDED, DM_TABLE_FLAG, DM_ACTIVE = 1, 1 << 1, 1 << 4, 1 << 5
DM_QUIET = (0x4 | 0x8 | 0x10 | 0x40) << 16     # sin enlaces de udev por su contenido: by-uuid sigue siendo del original
DM_SIZE = 16384


def dm_name(vg: str, lv: str) -> str:
    return vg.replace("-", "--") + "-" + lv.replace("-", "--")


def _dm(nr: int, name: str = "", uuid: str = "", dev: int = 0, flags: int = 0, event: int = 0, count: int = 0,
        data: bytes = b"") -> bytearray:
    """Una orden a device-mapper (struct dm_ioctl, versión 4). Lanza OSError."""
    b = bytearray(struct.pack("<10IQ128s129s7x", 4, 0, 0, DM_SIZE, 312, count, 0, flags, event, 0, dev, os.fsencode(name),
                              os.fsencode(uuid)))
    b += data + bytes(DM_SIZE - len(b) - len(data))
    fd = os.open(DM_CONTROL, os.O_RDWR | getattr(os, "O_CLOEXEC", 0))
    try:
        fcntl.ioctl(fd, 0xC138FD00 | nr, b)
    finally:
        os.close(fd)
    return b


def _dm_dev(uuid: str) -> int | None:
    """El dispositivo que tiene ese uuid; None si no hay ninguno."""
    try:
        return struct.unpack_from("<Q", _dm(DM_STATUS, uuid=uuid), 40)[0]
    except OSError as e:
        if e.errno == errno.ENXIO:
            return None
        raise


def _dm_target(spec: dict) -> str:
    pool = _dm_dev(spec["pool"])
    if pool is None:
        raise OSError(errno.ENODEV, "thin pool", spec["name"])
    return f"{os.major(pool)}:{os.minor(pool)} {spec['id']}"


def _dm_rows(dev: int) -> list[tuple[str, list[str]]]:
    """La tabla de un dispositivo: el tipo de cada tramo y sus parámetros. Lanza OSError."""
    b = _dm(DM_TABLE, dev=dev, flags=DM_TABLE_FLAG)
    base, n = struct.unpack_from("<II", b, 16)
    out, at = [], base
    for _ in range(n):
        if not base <= at <= len(b) - 40:         # no cupo entera: lo leído basta
            break
        out.append((bytes(b[at + 24:at + 40]).split(b"\0")[0].decode("ascii", "replace"),
                    bytes(b[at + 40:]).split(b"\0")[0].decode("ascii", "replace").split()))
        at = base + struct.unpack_from("<I", b, at + 20)[0]
    return out


def _dm_is(dev: int, target: str) -> bool:
    """¿Su tabla es la de ese volumen fino, y ninguna otra cosa?"""
    return _dm_rows(dev) == [("thin", target.split())]


def _number(text: str) -> int:
    major, minor = text.strip().split(":")
    return os.makedev(int(major), int(minor))


def _who_is(number: str) -> str:
    """El uuid en device-mapper de «mayor:menor», que no cambia si se desactiva y se activa; o el número, si no tiene."""
    try:
        with open(f"/sys/dev/block/{number}/dm/uuid", encoding="ascii", errors="replace", newline="\n") as f:
            return f.read().strip() or number
    except OSError:
        return number


def _above(dev: int) -> list[tuple[int, str]]:
    """(dispositivo, nombre) de los que usan ese."""
    base, out = f"/sys/dev/block/{os.major(dev)}:{os.minor(dev)}/holders", []
    for name in os.listdir(base):
        with contextlib.suppress(OSError, ValueError):       # se quitó mientras se miraba
            with open(f"{base}/{name}/dev", encoding="ascii", newline="\n") as f:
                number = _number(f.read())
            label = name
            with contextlib.suppress(OSError), open(f"{base}/{name}/dm/name", encoding="utf-8", errors="replace", newline="\n") as f:
                label = f.read().strip() or name
            out.append((number, label))
    return out


def _dm_table(dev: int, spec: dict, target: str) -> None:
    par = os.fsencode(target) + b"\0"
    par += bytes(-len(par) % 8)
    _dm(DM_LOAD, dev=dev, flags=DM_READONLY, count=1,
        data=struct.pack("<QQiI16s", 0, spec["size"], 0, 0, b"thin") + par)
    _dm(DM_SUSPEND, dev=dev, flags=DM_READONLY, event=DM_QUIET)        # sin DM_SUSPEND_FLAG: que siga


def _by_content(dev: int) -> bool:
    """¿Tiene ese dispositivo los enlaces de udev del sistema de ficheros que lleva dentro, que son los del original?"""
    try:
        with open(f"/run/udev/data/b{os.major(dev)}:{os.minor(dev)}", encoding="utf-8", errors="replace", newline="\n") as f:
            return any(ln.startswith(("S:disk/by-uuid/", "S:disk/by-label/")) for ln in f)
    except OSError:
        return False


LVM_LOCKS = "/run/lock/lvm"


@contextlib.contextmanager
def _lvm_idle():
    """¿No hay ninguna orden de LVM cambiando un grupo de volúmenes? Mientras dura, ninguna empieza: cada una bloquea el fichero
    de su grupo (V_nombre), y quien solo lee lo comparte."""
    fds, idle = [], True
    try:
        try:
            names = sorted(n for n in os.listdir(LVM_LOCKS) if n.startswith("V_"))
        except OSError:                           # sin carpeta, ninguna orden ha corrido desde el arranque
            names = []
        for n in names:
            try:
                fds.append(os.open(os.path.join(LVM_LOCKS, n), os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK))
                fcntl.flock(fds[-1], fcntl.LOCK_SH | fcntl.LOCK_NB)
            except BlockingIOError:
                idle = False
                break
            except OSError:                       # acabó mientras se miraba
                continue
        yield idle
    finally:
        for fd in fds:
            os.close(fd)


def _awake(dev: int) -> None:
    """Una instantánea que ya estaba: en marcha (una orden de LVM que no terminó la deja suspendida, y leer de ella no acabaría) y
    sin los enlaces del original, que le pone udev cuando es LVM quien la reanuda (vgrename). Con una orden de LVM en marcha no se
    toca: si la tiene suspendida, es porque aún está cambiando algo debajo (BlockingIOError)."""
    def flags() -> int:
        return struct.unpack_from("<I", _dm(DM_STATUS, dev=dev), 28)[0]
    now = flags()
    if not now & DM_ACTIVE:                       # aún sin tabla
        return
    until = time.monotonic() + 2                  # una orden que está en ello
    while now & DM_SUSPENDED and time.monotonic() < until:
        time.sleep(0.1)
        now = flags()
    if not now & DM_SUSPENDED and not _by_content(dev):
        return
    with _lvm_idle() as idle:
        now = flags()
        if not idle:
            if now & DM_SUSPENDED:
                raise BlockingIOError(errno.EAGAIN, "an LVM command is changing it")
            return
        if not now & DM_SUSPENDED:
            _dm(DM_SUSPEND, dev=dev, flags=DM_SUSPENDED)
        _dm(DM_SUSPEND, dev=dev, flags=DM_READONLY, event=DM_QUIET)


def dm_on(spec: dict) -> tuple[int, bool]:
    """(el dispositivo de una instantánea de LVM, si se activó ahora). Lanza OSError."""
    if not os.path.isdir("/sys/module/dm_thin_pool"):
        raise OSError(errno.ENODEV, "dm_thin_pool")
    target = _dm_target(spec)
    dev = _dm_dev(spec["uuid"])
    if dev is not None:
        _awake(dev)
        return dev, False
    try:
        dev = struct.unpack_from("<Q", _dm(DM_CREATE, name=spec["name"], uuid=spec["uuid"]), 40)[0]
    except OSError as e:
        dev = _dm_dev(spec["uuid"]) if e.errno == errno.EBUSY else None      # otro de Arx, a la vez
        if dev is None:
            raise
        return dev, False
    try:
        _dm_table(dev, spec, target)
    except OSError:
        dm_off(spec)
        raise
    return dev, True


def dm_off(spec: dict) -> bool:
    """Desactivada, si nadie la tiene abierta."""
    try:
        _dm(DM_REMOVE, uuid=spec["uuid"], event=DM_QUIET)
        return True
    except OSError:
        return False


def all_off(roots: dict) -> None:
    """Al desinstalar: desactivadas las de LVM."""
    for key, spec in to_hold(roots).items():
        if key[0] == "lvm":
            dm_off(spec)


def dm_path(dev: int) -> str:
    return f"/dev/dm-{os.minor(dev)}"


# ── montar una de ZFS ────────────────────────────────────────────────────────
MS_RDONLY, MS_NOSUID, MS_NODEV, MS_NOEXEC, MNT_DETACH = 1, 2, 4, 8, 2


def zfs_mount(snap: str, point: str) -> None:
    """La instantánea, de solo lectura, en esa carpeta. Lanza OSError."""
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.mount(os.fsencode(snap), os.fsencode(point), b"zfs",
                  ctypes.c_ulong(MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC), None) != 0:
        n = ctypes.get_errno()
        raise OSError(n, os.strerror(n), snap)


def mounts_dir() -> str:
    """Donde se monta una versión: fuera de los directorios de Arx (en /run), que lo montado dentro de ellos es «algo encima» para
    el gate y el sistema, también si lo monta otro proceso de Arx (la consola, arx recover)."""
    return os.path.join(str(config.run_dir() or "/run/arx"), "recovery-mnt")


def unmount(point: str) -> bool:
    return ctypes.CDLL(None, use_errno=True).umount2(os.fsencode(point), MNT_DETACH) == 0


# ── tenerlas abiertas ────────────────────────────────────────────────────────
def to_hold(roots: dict) -> dict[tuple, dict]:
    """{clave: cómo se abre} de las versiones de ZFS y de LVM que dice recovery.json, menos las que se van a quitar."""
    out: dict[tuple, dict] = {}
    for root, r in roots.items():
        b, leaving = r.get("back") or {}, set(r.get("dropping") or ())
        for v in r.get("versions") or ():
            if v["name"] in leaving or not v.get("id"):
                continue
            if b.get("kind") == "zfs":
                snap = f"{b['dataset']}@{v['name']}"
                out["zfs", snap, v["id"]] = {"root": root, "version": v["name"], "snap": snap, "id": v["id"],
                                             "dir": os.path.join(b["mount"], ".zfs", "snapshot")}
            elif b.get("kind") == "lvm-thin" and v.get("dm"):
                out["lvm", v["dm"]["uuid"]] = {**v["dm"], "root": root, "version": v["name"]}
    return out


class Held:
    """Las instantáneas que este proceso tiene abiertas. De ZFS, su directorio raíz, montada un momento en una carpeta propia y
    desmontada con él abierto: así `zfs unmount` y `zfs rename` del dataset siguen valiendo. De LVM, su dispositivo."""
    EVERY_S = 20.0                 # con alguna de LVM, o alguna sin abrir, cada cuánto se repasa aunque nada cambie

    def __init__(self):
        self.have: dict[tuple, tuple[int, int | None]] = {}      # clave → (descriptor, dispositivo de LVM)
        self.missing: dict[tuple, dict] = {}
        self.lock = threading.RLock()
        self.sign, self.at, self.busy = None, 0.0, False
        self.specs: dict[tuple, dict] = {}
        self.pools: dict[str, tuple] = {}         # pool → de qué volúmenes se compone
        self.odd: dict[tuple, tuple[float, bool]] = {}       # lo raro → (desde cuándo, si se dijo)

    def due(self, path: str) -> bool:
        """¿Toca mirar lo que dice ese recovery.json? Si toca, quien pregunta llama después a `renew`."""
        try:
            st = os.stat(path)
            sign = (st.st_ino, st.st_mtime_ns, st.st_size)
        except OSError:
            sign = None
        now = time.monotonic()
        again = (self.missing or self.devices()) and now >= self.at + self.EVERY_S
        if self.busy or (sign == self.sign and not again):
            return False
        self.sign, self.at, self.busy = sign, now, True
        return True

    def renew(self, path: str) -> list[dict]:
        """Lo que dice ese recovery.json, abierto. Devuelve lo que `sync`."""
        try:
            got = config.read_json(path, None)
            roots = got.get("roots") if isinstance(got, dict) else None
            if not isinstance(roots, dict):       # no se pudo leer: lo que hay se queda
                self.sign = None
                return []
            return self.sync(to_hold(roots))
        finally:
            self.busy = False

    def follow(self, path: str, told=None, strange=None) -> None:
        """Lo que dice ese recovery.json, si toca, en un hilo: montar o abrir un dispositivo puede esperar al disco. `told(spec)`
        por cada una de LVM a la que hubo que devolver su tabla; `strange(d)` por cada cosa rara debajo o al lado de ellas."""
        if self.due(path):
            try:
                threading.Thread(target=self._once, args=(path, told, strange), name="arx-hold", daemon=True).start()
            except RuntimeError:                  # no caben más hilos: a la próxima
                self.sign, self.busy = None, False

    def _once(self, path: str, told, strange=None) -> None:
        from arx.modules import vitals
        try:
            for spec in self.renew(path):
                if told is not None:
                    told(spec)
            if strange is not None:
                for d in self.look_around():
                    strange(d)
        except Exception as e:
            vitals.counted("snapkeep.Held", e)

    def sync(self, wanted: dict[tuple, dict]) -> list[dict]:
        """Exactamente esas; las que no se pudo, en `missing`. Devuelve las de LVM a las que hubo que devolver su tabla."""
        back = []
        with self.lock:
            for key in [k for k in self.have if k not in wanted]:
                self._close(key)
            self.specs = dict(wanted)
            missing = {}
            for key, spec in wanted.items():
                if _left[0]:
                    break
                try:
                    if key[0] == "zfs":
                        if key not in self.have:
                            self.have[key] = (self._zfs(spec), None)
                    elif self._lvm(key, spec):
                        back.append(spec)
                except OSError as e:
                    self._close(key)
                    missing[key] = {**spec, "why": e.strerror or type(e).__name__}
            self.missing = missing
        return back

    @staticmethod
    def _zfs(spec: dict) -> int:
        def there() -> bool:
            try:
                return listed(spec["dir"]).get(spec["version"]) == spec["id"]
            except FileNotFoundError:             # el dataset está sin montar: vale su nombre
                return True
        if not os.path.isdir("/sys/module/zfs"):
            raise OSError(errno.ENODEV, "zfs")
        base = mounts_dir()
        os.makedirs(base, mode=0o700, exist_ok=True)
        point = tempfile.mkdtemp(prefix="version-", dir=base)
        try:
            zfs_mount(spec["snap"], point)
            try:
                fd = os.open(point, _DIR)
            finally:
                unmount(point)
        finally:
            with contextlib.suppress(OSError):
                os.rmdir(point)
        if not there():                           # con ella abierta, ya no puede pasar a ser otra
            os.close(fd)
            raise OSError(errno.ESTALE, "another snapshot", spec["snap"])
        return fd

    def _lvm(self, key: tuple, spec: dict) -> bool:
        """La abre si no lo estaba, y mira que su tabla sea la suya. True si se la devolvió."""
        had = self.have.get(key)
        try:
            dev, _made = dm_on(spec)
        except BlockingIOError:                   # una orden de LVM en marcha: la que ya se tenía sigue abierta
            if had is None:
                raise
            return False
        if had is None or had[1] != dev:
            fd = os.open(dm_path(dev), os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0))
            if os.fstat(fd).st_rdev != os.makedev(os.major(dev), os.minor(dev)):
                os.close(fd)
                raise OSError(errno.ESTALE, "another device", spec["name"])
            self._close(key)
            self.have[key] = (fd, dev)
        target = _dm_target(spec)
        for _ in range(4):                        # recién creada por otro de Arx, aún sin tabla
            if _dm_is(dev, target):
                return False
            time.sleep(0.05)
        _dm_table(dev, spec, target)
        return True

    def look_around(self) -> list[dict]:
        """Lo que ninguna orden de LVM hace con el pool de una versión abierta y ya se vio en la vuelta anterior: que pase a
        componerse de otros volúmenes, o que otro dispositivo sea la misma versión. Crecer, moverse de disco o pasar a RAID
        cambian lo de debajo, no qué volúmenes son. Solo se dice, una vez mientras dure."""
        with self.lock:
            mine = [(self.specs[k], dev) for k, (_fd, dev) in list(self.have.items()) if dev is not None and k in self.specs]
        found: dict[tuple, dict] = {}
        pools: dict[str, tuple] = {}
        for uuid in {spec["pool"] for spec, _dev in mine}:
            with contextlib.suppress(OSError):
                pool = _dm_dev(uuid)
                rows = _dm_rows(pool) if pool is not None else []
                if not rows or rows[0][0] != "thin-pool" or len(rows[0][1]) < 2:
                    continue
                parts = tuple(_who_is(x) for x in rows[0][1][:2])
                here = [spec for spec, _dev in mine if spec["pool"] == uuid]
                pools[uuid] = self.pools.get(uuid, parts)
                if parts != pools[uuid]:
                    found[("pool", uuid, *parts)] = {"what": "pool", "root": here[0]["root"], "name": ", ".join(parts)}
                where = f"{os.major(pool)}:{os.minor(pool)}"
                own = {(spec["id"], dev) for spec, dev in mine if spec["pool"] == uuid}
                for dev, name in _above(pool):
                    for kind, args in _dm_rows(dev):
                        for spec in here:
                            if kind == "thin" and args[:2] == [where, str(spec["id"])] and (spec["id"], dev) not in own:
                                found["thin", spec["uuid"], name] = {"what": "volume", "root": spec["root"],
                                                                     "name": spec["version"], "other": name}
        now = time.monotonic()
        out = [d for k, d in found.items() if k in self.odd and not self.odd[k][1] and now - self.odd[k][0] >= self.EVERY_S / 2]
        self.odd = {k: (self.odd.get(k, (now, False))[0], d in out or self.odd.get(k, (now, False))[1]) for k, d in found.items()}
        self.pools = pools
        return out

    def _close(self, key: tuple) -> None:
        got = self.have.pop(key, None)
        if got is not None:
            os.close(got[0])

    def free(self, back: dict, name: str) -> None:
        """Suelta la que se va a quitar."""
        with self.lock:
            snap = f"{back.get('dataset')}@{name}"
            for key in [k for k in self.have if k[0] == back["kind"] == "zfs" and k[1] == snap]:
                self._close(key)
            if back["kind"] == "lvm-thin":
                dev = None
                with contextlib.suppress(OSError):
                    dev = struct.unpack_from("<Q", _dm(DM_STATUS, name=dm_name(back["vg"], name)), 40)[0]
                for key in [k for k, got in self.have.items() if dev is not None and got[1] == dev]:
                    self._close(key)

    def let_go(self, timeout: float = 2.0) -> bool:
        """Todas, y desactivadas las de LVM que no tenga abiertas nadie más. False si en ese tiempo no se pudo."""
        if not self.lock.acquire(timeout=max(0.0, timeout)):
            return False
        try:
            for key in list(self.have):
                self._close(key)
                if key[0] == "lvm":
                    dm_off({"uuid": key[1]})
            return True
        finally:
            self.lock.release()

    def devices(self) -> tuple[int, ...]:
        """Los dispositivos de las de LVM, para el mapa del núcleo (keepguard)."""
        return tuple(sorted(dev for _fd, dev in list(self.have.values()) if dev is not None))

    def zfs(self) -> bool:
        """¿Hay abierta alguna de ZFS? Su pool sigue en uso aunque el dataset esté sin montar."""
        return any(key[0] == "zfs" for key in list(self.have))


held = Held()                      # las de este proceso: el guardián y el gate tienen cada uno la suya
WAIT_S = 15.0                      # lo que el gate tarda, con margen, en ver que una se va a quitar y soltarla
_patient = [True]


def remove(run, argv: list[str], busy: str) -> bool:
    """La orden que quita una versión, repetida mientras responda que está en uso: el gate la suelta en su vuelta siguiente. Si
    una agota la espera, las demás no la repiten hasta que otra salga bien."""
    until = time.monotonic() + (WAIT_S if _patient[0] else 0)
    while True:
        rc, txt = run(argv)
        if rc == 0:
            _patient[0] = True
            return True
        if busy not in txt:
            return False
        if time.monotonic() >= until:
            _patient[0] = False
            return False
        time.sleep(0.5)
