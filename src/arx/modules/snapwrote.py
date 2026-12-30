"""Lo que un snap firmado deja en el servidor: sus programas, y lo que snapd escribe en /etc para montarlos y arrancarlos.

Un programa de /snap/X/N es de la tienda si lo que hay montado ahí es, entero y de solo lectura, el fichero X_N.snap, y su
suma es la de una snap-revision firmada (`snapseal`). Un fichero de /etc es de snapd si no dice más que lo que él escribe
para ese snap; una línea de más, y se mira como cualquier otro.

La firma dice quién publicó el snap. Si la tienda ha verificado a ese editor, o alguien lo aceptó aquí para ese snap
(`unit_images`), lo suyo vale lo que un paquete de un repositorio firmado. Si no, todo lo que trae se cuenta junto y se acepta
una vez. Un snap se actualiza solo varias veces al mes: la revisión siguiente de uno conocido no es una noticia.
"""

from __future__ import annotations

import base64
import hashlib
import os
import re
import stat
import threading
import time
from collections import namedtuple

from arx import fswalk
from arx.i18n import tr
from arx.modules import fusefence, safepath, snapseal, statsig

UNITS = "/etc/systemd/system"
RULES = "/etc/udev/rules.d"
MOUNTS = "/proc/self/mountinfo"
SET = "snap_sellers"                    # en la línea base: los editores de los snaps que ya estaban
SLICE_S, WAIT_S = 0.25, 10.0            # lo que se suma de un tirón: quien no puede esperar, y quien sí
HOLD_S = 600.0                          # lo que se espera a la suma de una revisión antes de darla por no probada
KEPT, WALK_MAX, FIND_S = 256, 20_000, 300.0

Place = namedtuple("Place", "site snap rev rest")
_INSTANCE = r"[a-z0-9-]+(?:_[a-z0-9]{1,10})?"
_NAME, _REV = re.compile(_INSTANCE), re.compile(r"[1-9][0-9]*")
_lock = threading.Lock()
_images: dict[str, list[str]] = {}
_done: dict[tuple[str, str], tuple] = {}         # (snap, revisión) → (cómo estaba el fichero, de quién es o False)
_sums: dict[tuple[str, str], tuple] = {}         # …y la suma a medias: (cómo estaba, hash, hasta dónde, desde cuándo)
_found: dict[tuple[int, str], tuple[float, str | None]] = {}


def accept(images: dict | None) -> None:
    """Los editores aceptados en la línea base: {«snap:<id>»: [editor]} (`knownunits._pairs`)."""
    global _images
    _images = dict(images or {})


def trusted(seller) -> bool:
    return isinstance(seller, snapseal.Seller) and seller.known(_images)


# ── los programas ───────────────────────────────────────────────────────────
def place(path: str) -> Place | None:
    """/snap/X/N/lo/demás, en partes. None: no está en un snap."""
    for site in snapseal.SITES:
        if path.startswith(site + "/"):
            snap, _, rest = path[len(site) + 1:].partition("/")
            rev, _, rest = rest.partition("/")
            if _NAME.fullmatch(snap) and _REV.fullmatch(rev) and rest:
                return Place(site, snap, rev, rest)
    return None


def _rows() -> list[list[str]]:
    try:
        with open(MOUNTS, encoding="utf-8", errors="surrogateescape", newline="\n") as f:
            return [line.split() for line in f]
    except OSError:
        return []


def mounted(snap: str, rev: str, site: str) -> bool:
    """¿Es ese .snap, entero y de solo lectura, lo que se ve en /snap/X/N?"""
    base, image = f"{site}/{snap}/{rev}", f"{snapseal.SNAPS}/{snap}_{rev}.snap"
    row = next((r for r in reversed(_rows()) if len(r) > 9 and r[4] == base), None)
    try:
        if row is None or "ro" not in row[5].split(",") or row[row.index("-") + 1] != "squashfs" or row[3] != "/":
            return False
        st, back = os.stat(base), os.lstat(image)
        if row[2] != f"{os.major(st.st_dev)}:{os.minor(st.st_dev)}" or os.major(st.st_dev) != snapseal.LOOP_MAJOR or \
                not stat.S_ISREG(back.st_mode):
            return False
        name = os.path.basename(os.path.realpath(f"{snapseal.SYS}/dev/block/{row[2]}"))
        disk = snapseal.Snaps
        return re.fullmatch(r"loop[0-9]+", name) is not None and disk._attr(name, "ro") == "1" and \
            disk._attr(name, "loop/offset") == "0" and disk._attr(name, "loop/sizelimit") == "0" and \
            disk._attr(name, "loop/backing_file") == image and \
            disk._behind(name, st.st_dev) == (back.st_dev, back.st_ino)
    except (OSError, ValueError, IndexError):
        return False


def image(snap: str, rev: str, wait: bool = True) -> snapseal.Seller | bool | None:
    """De quién es esa revisión, por la suma de su fichero. False: no es de la tienda. None: aún se está sumando."""
    from arx.modules import fusefence
    key = (snap, rev)
    fd = fusefence.safe_open(f"{snapseal.SNAPS}/{snap}_{rev}.snap")
    if fd is None:
        return False
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return False
        now = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
        with _lock:
            was = _done.get(key)
            if was and was[0] == now:
                # la suma vale mientras nadie escriba; lo que firma la tienda, y si verificó a su editor, se lee cada vez
                return _signed(was[1], snap, rev, st.st_size)
            one = _sums.pop(key, None)
        if one is None or one[0] != now:
            # si el fichero cambia mientras se suma, el plazo sigue siendo el primero
            one = (now, hashlib.sha3_384(), 0, one[3] if one else time.monotonic())
        _, total, at, since = one
        end = time.monotonic() + (WAIT_S if wait else SLICE_S)
        while at < st.st_size and time.monotonic() < end:
            if not (block := os.pread(fd, snapseal.CHUNK, at)):
                break
            total.update(block)
            at += len(block)
        after = os.fstat(fd)
        same = (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns) == now
        if at < st.st_size or not same:
            if time.monotonic() - since > HOLD_S:
                return False
            with _lock:
                _sums[key] = (now, total, at, since)
            return None
        digest = base64.urlsafe_b64encode(total.digest()).decode().rstrip("=")
        if not statsig.racy(statsig.sig(st)):          # recién escrito: otra escritura podría no cambiarle la fecha
            with _lock:
                while len(_done) >= KEPT:
                    _done.pop(next(iter(_done)))
                _done[key] = (now, digest)
        return _signed(digest, snap, rev, st.st_size)
    except OSError:
        return False
    finally:
        os.close(fd)


def _signed(digest: str, snap: str, rev: str, size: int) -> snapseal.Seller | bool:
    got = snapseal._revision(digest)
    if got is None or (got[0].name, got[1], got[2]) != (snap.partition("_")[0], int(rev), size):
        return False
    return got[0]


def program(path: str, wait: bool = True) -> snapseal.Seller | bool | None:
    """De quién es ese programa de un snap. False: no es de un snap, o no se puede probar. None: aún se está sumando."""
    at = place(path)
    if at is None:
        return False
    try:
        if os.path.realpath(path) != path:
            return False
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode) or st.st_dev != os.stat(f"{at.site}/{at.snap}/{at.rev}").st_dev:
            return False
    except (OSError, ValueError):
        return False
    return image(at.snap, at.rev, wait) if mounted(at.snap, at.rev, at.site) else False


def summed(path: str) -> bool:
    """¿Terminó la suma del snap de ese programa? Lo que dijo program() es entonces la respuesta, y no un plazo agotado."""
    at = place(path)
    if at is None or not mounted(at.snap, at.rev, at.site):
        return False
    with _lock:
        return (at.snap, at.rev) in _done


def of_pid(pid: int, wait: bool = True) -> snapseal.Seller | bool | None:
    """De quién es el snap del que sale el programa de ese proceso, se vea en la ruta que se vea: dentro de su caja,
    /usr/bin/python3 es el de su snap base."""
    if (ran := fusefence.stat_proc_exe(pid)) is None:
        return False
    dev = ran.st_dev
    if os.major(dev) != snapseal.LOOP_MAJOR:
        return False
    for row in _rows():
        if len(row) > 9 and row[2] == f"{os.major(dev)}:{os.minor(dev)}" and row[3] == "/" and (at := place(row[4] + "/.")):
            return image(at.snap, at.rev, wait) if mounted(at.snap, at.rev, at.site) else False
    return False


def serves(pid: int, unit: str) -> tuple[snapseal.Seller | bool | None, str]:
    """(de quién es el servicio de snap en el que corre ese proceso, su snap): la unidad no dice más que lo que escribe
    snapd, nada cambia lo que ejecuta, y el programa es de ese snap o de otro de fiar (su snap base)."""
    from arx.modules import provenance
    m = snapseal.UNIT.fullmatch(f"/etc/systemd/system/{unit}")
    if m is None or m.group(5) != "service":
        return False, ""
    snap = m.group(1) + (m.group(2) or "")
    frag, drops = provenance._unit_files(unit)
    if frag != f"{UNITS}/{unit}" or provenance._risky_dropins(drops):
        return False, snap
    seller, runs = wrote(frag), of_pid(pid)
    if not seller or not runs:
        return (None if seller is None and runs is not False or runs is None and seller is not False else False), snap
    return seller if runs.item == seller.item or trusted(runs) else False, snap


def said(seller, path: str) -> str:
    """Quién publica el snap de ese programa, para el que lo lee."""
    at = place(path)
    snap = at.snap if at else seller.name
    if seller.sure:
        return tr("signed and intact: snap {snap}, published by {who}, an account the store has verified", snap=snap,
                  who=seller.user)
    if trusted(seller):
        return tr("signed and intact: snap {snap}, published by {who}, accepted on this server", snap=snap, who=seller.user)
    return tr("snap {snap} is signed and intact, but the store has not verified the account that publishes it ({who})",
              snap=snap, who=seller.user)


def proof(seller: snapseal.Seller, path: str) -> dict:
    return {"verified": trusted(seller), "package": f"snap:{seller.name}", "origin": seller.user, "snap": seller.name,
            "reason": said(seller, path)}


def runs(pid: int, script: str | None) -> bool:
    """¿El guion que interpreta ese proceso es de un snap de fiar?"""
    if not script:
        return False
    if place(script):
        return trusted(program(script))
    if trusted(of_pid(pid)):                 # su /usr es el de su snap base, que nadie puede escribir
        got, ran = safepath.stat_as(f"/proc/{pid}/root", script), fusefence.stat_proc_exe(pid)
        return bool(got) and ran is not None and got[0].st_dev == ran.st_dev
    return False


def verified(path: str) -> dict | None:
    """Lo que dice `provenance` de un programa de un snap. None: no está en un snap, o no se puede probar que lo sea."""
    if place(path) is None:
        return None
    seller = program(path)
    if seller is None:
        return {"verified": False, "reason": tr("Arx is still checking the snap it comes from")}
    if not seller:
        return None
    return proof(seller, path)


def find(ino: int, comm: str) -> str | None:
    """El programa de un snap con servicio que tiene ese inodo (los bits que guarda el núcleo) y ese nombre, cuando el
    proceso ya terminó."""
    from arx.modules import rawdisk
    mask = (1 << rawdisk.INO_BITS) - 1
    now, key = time.monotonic(), (ino, comm)
    if (was := _found.get(key)) and now < was[0]:
        return was[1]
    left, hits = WALK_MAX, set()
    for base in sorted(_served()):
        for top, dirs, files in fswalk.tree(base):
            left -= len(files) + len(dirs)
            for name in files:
                if name[:15] == comm:
                    try:
                        if os.lstat(f"{top}/{name}").st_ino & mask == ino:
                            hits.add(f"{top}/{name}")
                    except OSError:
                        continue
            if left <= 0:
                break
        if left <= 0:
            break
    got = hits.pop() if len(hits) == 1 else None       # dos snaps con el mismo: no se sabe cuál fue
    if len(_found) >= KEPT:
        _found.clear()
    _found[key] = (now + FIND_S, got)
    return got


def _served() -> set[str]:
    """Las carpetas de los snaps que tienen un servicio."""
    out = set()
    for path in _listdir(UNITS):
        m = snapseal.UNIT.fullmatch(f"/etc/systemd/system/{path}")
        if m and m.group(5) == "service":
            for site in snapseal.SITES:
                try:
                    rev = os.path.basename(os.readlink(f"{site}/{m.group(1)}{m.group(2) or ''}/current"))
                except OSError:
                    continue
                if _REV.fullmatch(rev):
                    out.add(os.path.realpath(f"{site}/{m.group(1)}{m.group(2) or ''}/{rev}"))
    return out


def _listdir(path: str) -> list[str]:
    try:
        return os.listdir(path)
    except OSError:
        return []


# ── lo que escribe snapd ────────────────────────────────────────────────────
_WANTS = ("snapd.mounts.target", "multi-user.target", "sysinit.target")
_STARTS = ("multi-user.target.wants", "sockets.target.wants", "timers.target.wants", "default.target.wants")
_OPTION = re.compile(r"nodev|ro|x-gdu\.hide|x-gvfs-hide|noatime|nosuid|allow_other|context=system_u:object_r:snappy_snap_t:s0")
_MOUNT = {("Unit", "Description"): r".*", ("Unit", "Documentation"): r".*", ("Unit", "X-Snappy"): r"yes",
          ("Unit", "DefaultDependencies"): r"yes|no", ("Mount", "Type"): r"squashfs|fuse\.squashfuse",
          ("Mount", "LazyUnmount"): r"yes|no", ("Mount", "ReadWriteOnly"): r"yes|no",
          **{("Unit", k): r"(?:(?:snapd\.mounts(?:-pre)?|local-fs|local-fs-pre|zfs-mount|zfs)\.(?:target|service)\s*)+"
             for k in ("After", "Before", "Wants")}}
_TIMER = {("Unit", "Description"): r".*", ("Unit", "Requires"): r"snap-[\w.\\-]+\.mount",
          ("Unit", "After"): r"snap-[\w.\\-]+\.mount", ("Unit", "X-Snappy"): r"yes", ("Timer", "OnCalendar"): r".*",
          ("Install", "WantedBy"): r"timers\.target"}
_RULE = re.compile(
    r'(?:SUBSYSTEMS?|KERNELS?|DRIVERS?|ACTION|DEVPATH|NAME|TAGS?|ATTRS?\{[\w./-]+\}|ENV\{[\w.]+\}|SYMLINK|TEST(?:\{[0-7]+\})?)'
    r'(?:==|!=)"[^"$%`]*"'
    r'|TAG\+="snap_\w+"|ENV\{(?:ID_|\.MM_|OFONO_)\w+\}="[^"$%`]*"|(?:LABEL|GOTO)="\w+"'
    r'|RUN\+="(?:/usr)?/lib(?:exec)?/snapd/snap-device-helper(?: (?:\$env\{ACTION\}|%E\{ACTION\}|add|remove|change) snap_\w+ '
    r'\$devpath \$major:\$minor)?"')
_GAP = re.compile(r"\s*(?:,\s*)?")
_RULE_NAME = re.compile(rf"70-snap\.({_INSTANCE})\.rules")


def _escaped(text: str) -> str:
    return text.replace("-", "\\x2d")


def _mount_name(name: str) -> tuple[str, str, str] | None:
    """`snap-X-N.mount` → (sitio, snap, revisión)."""
    for site in snapseal.SITES:
        head = "-".join(_escaped(p) for p in site[1:].split("/")) + "-"
        if name.startswith(head) and name.endswith(".mount"):
            snap, there, rev = name[len(head):-len(".mount")].rpartition("-")
            snap = snap.replace("\\x2d", "/").replace("-", "\0").replace("/", "-")
            if there and _NAME.fullmatch(snap) and _REV.fullmatch(rev):
                return site, snap, rev
    return None


def _mount(name: str, text: str, wait: bool) -> snapseal.Seller | bool | None:
    """Una unidad de montaje que solo monta su .snap en su sitio."""
    from arx.modules import unitcheck
    if (of := _mount_name(name)) is None:
        return False
    site, snap, rev = of
    seen: dict[str, int] = {}
    for section, key, value in unitcheck.directives(text):
        if (section, key) == ("Mount", "What"):
            fits = value == f"{snapseal.SNAPS}/{snap}_{rev}.snap"
        elif (section, key) == ("Mount", "Where"):
            fits = value == f"{site}/{snap}/{rev}"
        elif (section, key) == ("Mount", "Options"):
            fits = all(_OPTION.fullmatch(o) for o in value.split(","))
        elif (section, key) == ("Install", "WantedBy"):
            fits = all(v in _WANTS for v in value.split())
        else:
            fits = re.fullmatch(_MOUNT.get((section, key), r"(?!)"), value) is not None
        if not fits:
            return False
        if section == "Mount":
            seen[key] = seen.get(key, 0) + 1
    return image(snap, rev, wait) if seen.get("What") == seen.get("Where") == seen.get("Type") == 1 else False


def _revision_now(snap: str) -> str:
    """La revisión en uso de ese snap; vacío si no está."""
    for site in snapseal.SITES:
        try:
            rev = os.path.basename(os.readlink(f"{site}/{snap}/current"))
        except OSError:
            continue
        if _REV.fullmatch(rev):
            return rev
    return ""


def _current(snap: str, wait: bool) -> snapseal.Seller | bool | None:
    return image(snap, rev, wait) if (rev := _revision_now(snap)) else False


def _timer(name: str, text: str, wait: bool) -> snapseal.Seller | bool | None:
    from arx.modules import unitcheck
    m = re.fullmatch(rf"snap\.({_INSTANCE})\.([A-Za-z0-9-]+)\.timer", name)
    if m is None:
        return False
    unit = 0
    for section, key, value in unitcheck.directives(text):
        if (section, key) == ("Timer", "Unit"):
            unit += 1
            if value != name.removesuffix(".timer") + ".service":
                return False
        elif not re.fullmatch(_TIMER.get((section, key), r"(?!)"), value):
            return False
    return _current(m.group(1), wait) if unit == 1 else False


def _rules(name: str, text: str, wait: bool) -> snapseal.Seller | bool | None:
    """Reglas de udev que solo marcan los aparatos de ese snap."""
    m = _RULE_NAME.fullmatch(name)
    if m is None or not text.startswith("# This file is automatically generated.\n") or "\\\n" in text:
        return False
    for line in text.split("\n"):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        at = 0
        while at < len(line):
            got = _RULE.match(line, at)
            if got is None:
                return False
            at = _GAP.match(line, got.end()).end()
    return _current(m.group(1), wait)


def wrote(path: str, wait: bool = True) -> snapseal.Seller | bool | None:
    """De quién es el snap para el que snapd escribió ese fichero o enlace de /etc. False: no dice solo eso. None: aún se
    está sumando el snap."""
    from arx.modules import unitcheck
    if _of_file(path) is None:
        return False
    folder, name = os.path.split(path)
    try:
        if os.path.islink(path):
            target, wants = os.readlink(path), os.path.basename(folder)
            fits = wants in {f"{w}.wants" for w in _WANTS} if name.endswith(".mount") else wants in _STARTS
            if os.path.dirname(folder) != UNITS or target != f"{UNITS}/{name}" or not fits or os.path.islink(target):
                return False
            return wrote(target, wait)
        if os.path.realpath(path) != path or folder not in (UNITS, RULES):
            return False
        st = os.lstat(path)
        if st.st_uid or stat.S_IMODE(st.st_mode) & 0o022 or (text := unitcheck.read(path)) is None:
            return False
    except (OSError, ValueError):
        return False
    if folder == RULES:
        return _rules(name, text, wait)
    if name.endswith(".mount"):
        return _mount(name, text, wait)
    if name.endswith(".timer"):
        return _timer(name, text, wait)
    got = snapseal.unit(path, text)
    if not got:
        return False
    snap = _of_file(path)[0]
    if got is True:                                   # un socket: lo que arranca es su servicio
        return _current(snap, wait)
    rev = [v.rpartition("/")[2] for s, k, v in unitcheck.directives(text) if (s, k) == ("Service", "WorkingDirectory")]
    seller = image(snap, rev[-1], wait) if rev and _REV.fullmatch(rev[-1]) else False
    return seller if not seller or seller.item == got.item else False


def _of_file(path: str) -> tuple[str, str] | None:
    """De qué snap sería ese fichero por su nombre, y su revisión si la lleva."""
    name = os.path.basename(path)
    if of := _mount_name(name):
        return of[1], of[2]
    m = _RULE_NAME.fullmatch(name) or re.fullmatch(rf"snap\.({_INSTANCE})\.[A-Za-z0-9.-]+\.(?:service|socket|timer)", name)
    return (m.group(1), "") if m else None


def _present(snap: str, rev: str = "") -> bool:
    """¿Está ese snap (esa revisión)? Montado o guardado."""
    if rev:
        return os.path.lexists(f"{snapseal.SNAPS}/{snap}_{rev}.snap") or \
            any(r[4:5] == [f"{site}/{snap}/{rev}"] for r in _rows() for site in snapseal.SITES)
    return any(os.path.lexists(f"{site}/{snap}/current") for site in snapseal.SITES)


def _without(snap: str, unit: str) -> bool:
    """¿Dejó de traer ese servicio la revisión en uso de un snap de fiar?"""
    rev, app = _revision_now(snap), unit.split(".")[2:3]
    if not rev or not app or not trusted(image(snap, rev)):
        return False
    site = next((s for s in snapseal.SITES if mounted(snap, rev, s)), None)
    try:
        with open(f"{site}/{snap}/{rev}/meta/snap.yaml", encoding="utf-8", newline="\n") as f:
            text = f.read(1 << 20)
    except (OSError, ValueError):
        return False
    return "\napps:" in text and re.search(rf"^\s+[\"']?{re.escape(app[0])}[\"']?\s*:", text, re.M) is None


def settled(path: str, before: dict | None, after: dict | None) -> bool:
    """Para `integrity.drift`: ¿lo que cambió ahí es solo snapd poniendo, o quitando, una revisión de un snap de fiar?"""
    if (of := _of_file(path)) is None:
        return False
    snap, rev = of
    if after is None:
        # el montaje de una revisión que ya no está, de un snap que sigue: es lo que queda de cada actualización
        return _present(snap) and (not _present(snap, rev) if rev else _without(snap, os.path.basename(path)))
    seller = wrote(path)          # None (aún se suma): sale como hallazgo, y `absorb` lo deja para el barrido siguiente
    if not (trusted(seller) or _learned(seller)):
        return False
    if before is None and rev and snap not in _had:
        _arrived.setdefault(snap, (seller, rev))
    return True


# ── lo que se cuenta ────────────────────────────────────────────────────────
_sellers: set[str] = set()                         # los editores de los snaps que ya estaban
_had: set[str] = set()                             # los snaps que ya estaban
_arrived: dict[str, tuple[snapseal.Seller, str]] = {}
_absent: dict[str, float] = {}                     # snap que no está en uso → desde cuándo
_known: dict[tuple[str, str], snapseal.Seller] = {}
REFRESH_S = 300.0                                  # mientras snapd cambia de revisión, el snap no está en uso


def _learned(seller) -> bool:
    return isinstance(seller, snapseal.Seller) and seller.item in _sellers


def _published(snap: str, rev: str) -> snapseal.Seller | None:
    if (got := _known.get((snap, rev))) is None:
        try:
            size = os.stat(f"{snapseal.SNAPS}/{snap}_{rev}.snap").st_size
        except OSError:
            return None
        if got := snapseal.published(snap.partition("_")[0], int(rev), size):
            if len(_known) >= KEPT:
                _known.clear()
            _known[snap, rev] = got
    return got


def begin(base: dict) -> None:
    """Al empezar el barrido: a quién se aceptó y qué snaps ya estaban en la línea base."""
    from arx.modules import knownunits
    global _sellers, _had
    sets = base.get("sets") or {}
    accept(knownunits._pairs(sets.get("unit_images"), " "))
    here = {(at.snap, at.rev) for p in sets.get("executables") or () if (at := place(p))}
    for path in base.get("integrity_files") or {}:
        if path.startswith(UNITS + "/") and path.endswith(".mount") and (of := _mount_name(os.path.basename(path))):
            here.add(of[1:])
    _had = {snap for snap, _rev in here}
    _arrived.clear()
    _sellers = set(sets.get(SET) or ())
    # el editor de un snap que ya estaba se apunta una vez: si el snap cambia de manos, es otro
    ids = {i.partition(" ")[0] for i in _sellers}
    _learn({got.item for one in here if (got := _published(*one)) and got.item.partition(" ")[0] not in ids}, base)


def _learn(new: set[str], base: dict) -> None:
    from arx.modules import baseline
    new = {i for i in new if i not in _sellers}
    if not new:
        return
    sets = base.setdefault("sets", {})
    if SET in sets:
        baseline.update_items(SET, add=sorted(new))
    else:
        baseline.adopt_items(SET, sorted(new))
    sets.setdefault(SET, {}).update(dict.fromkeys(sorted(new), 1))
    _sellers.update(new)


def _origin(f: dict) -> tuple[snapseal.Seller | bool | None, str, str]:
    """(de quién es lo que cuenta ese hallazgo, su snap, su revisión)."""
    item, kind = str(f.get("item") or ""), f.get("kind")
    if f.get("set") != kind or kind not in ("executables", "services", "integrity", "listen_ports"):
        return False, "", ""
    if kind == "listen_ports":
        return _listens(f.get("target") or {})
    if kind == "executables":
        return (program(item), at.snap, at.rev) if (at := place(item)) else (_inside(item), "", "")
    if kind == "services":
        if not item.startswith("snap.") or "/" in item:
            return False, "", ""
        item = f"{UNITS}/{item}"
    elif (f.get("target") or {}).get("path") != item:
        return False, "", ""
    of = _of_file(item)
    return (wrote(item), *of) if of else (False, "", "")


def _all(sellers) -> snapseal.Seller | bool | None:
    """Uno solo, si todos los procesos son del mismo. None: falta alguno por comprobar."""
    got = set(sellers)
    if not got or False in got or len(got - {None}) > 1:
        return False
    return None if None in got else got.pop()


def _inside(item: str) -> snapseal.Seller | bool | None:
    """Un programa que solo corre dentro de la caja de un snap, con la ruta que tiene allí."""
    from arx.modules import response
    if not item.startswith("/"):
        return False
    got = {of_pid(p) for p in response._pids_for_exe(item)}
    if not got or False in got:
        return False
    return None if None in got else next(iter(got)) if all(map(trusted, got)) else False


def _listens(target: dict) -> tuple[snapseal.Seller | bool | None, str, str]:
    from arx.modules import provenance, sensors
    if not target.get("port") or target.get("gone"):
        return False, "", ""
    who = []
    for pid in provenance._listener_pids(str(target.get("proto")), int(target["port"]), target.get("exposed")):
        unit = sensors._unit_of_pid(str(pid)) or ""
        who.append(serves(pid, unit) if unit.startswith("snap.") else (False, ""))
        if who[-1][0] is False:
            return False, "", ""
    return (_all(s for s, _snap in who), who[0][1], "") if who else (False, "", "")


def _port(f: dict, snap: str, base: dict) -> str:
    """Apunta el puerto de un servicio de snap de fiar. «tell»: hay que contarlo; «quiet»: ya se contó, o se aprende;
    «later»: aún no se sabe."""
    from arx.modules import baseline, pkgstory
    item, name = str(f["item"]), f"snap:{snap}"
    if pkgstory._known_port(f):
        return "quiet"
    v, by = pkgstory._port(f["target"], [name])
    if v != "ok":                                     # entre dos miradas cambió quién escucha
        return "later"
    if (not (base.get("meta") or {}).get("sealed") or baseline.in_maturation(base)) and baseline.accept("listen_ports", item):
        return "tell" if pkgstory._exposed(item) else "quiet"
    pkgstory.keep(lambda: pkgstory._keep_port(item, {**by, "packages": [name]}, time.time()))
    return "tell"


_PART = {"services": "services", "executables": "programs", "listen_ports": "ports"}


def absorb(findings: list[dict], base: dict) -> list[dict]:
    """Los hallazgos del barrido, con lo que trae cada snap firmado contado una vez."""
    from arx.modules import baseline, pkgstory
    sets = base.get("sets") or {}
    out: list[dict] = []
    fresh: dict[str, dict] = {}
    others: dict[str, dict] = {}
    gone: dict[str, list[dict]] = {}
    adopt: dict[str, list[str]] = {}
    was = {(p.snap, p.rest) for p in map(place, sets.get("executables") or ()) if p}

    def story(snap: str, seller: snapseal.Seller, rev: str) -> dict:
        one = fresh.setdefault(snap, {"seller": seller, "rev": rev, "services": [], "programs": [], "ports": []})
        one["rev"] = one["rev"] or rev or _revision_now(snap)
        return one
    for snap, (seller, rev) in _arrived.items():
        if seller.sure or not trusted(seller):
            story(snap, seller, rev)
    _arrived.clear()
    for f in findings:
        if (snap := _went(f)) is not None:
            gone.setdefault(snap, []).append(f)
            continue
        seller, snap, rev = _origin(f)
        kind, item = f.get("kind"), f.get("item")
        if seller is None:
            f["postponed"] = True
        if not isinstance(seller, snapseal.Seller):
            out.append(f)
            continue
        if kind == "executables" and not snap:       # de la caja de un snap: en el servidor esa ruta es otra cosa
            continue
        if not trusted(seller) and not _learned(seller):
            one = others.setdefault(seller.item, {"seller": seller, "snap": snap, "rev": rev, "own": [], "rest": []})
            one["own" if kind == "executables" else "rest"].append(f)
            one["rev"] = one["rev"] or rev
            continue
        if kind == "integrity":                      # se terminó de sumar después de mirarlo: el barrido siguiente lo adopta
            f["postponed"] = True
            out.append(f)
            continue
        if kind == "executables" and pkgstory._harm(item, f):
            out.append(f)
            continue
        if kind == "listen_ports":
            said_port = _port(f, snap, base) if trusted(seller) else ""
            tell = said_port == "tell"
            if said_port == "later":
                f["postponed"] = True
            if said_port in ("", "later"):
                out.append(f)
        else:
            adopt.setdefault(kind, []).append(item)
            tell = kind == "services" or (snap, place(item).rest) not in was and not _learned(seller)
        if tell and (seller.sure or not trusted(seller)):
            story(snap, seller, rev)[_PART[kind]].append(item)
    for key, items in adopt.items():
        old = [p for p in sets.get(key) or () if key == "executables" and _outdated(p, items)]
        baseline.update_items(key, add=items, remove=old)
        kept = sets.setdefault(key, {})
        for p in old:
            kept.pop(p, None)
        kept.update(dict.fromkeys(items, 1))
    out += _news(fresh)
    _learn({one["seller"].item for one in fresh.values()}, base)
    for one in others.values():
        out += _unproven(one)
    for snap in [s for s in _absent if _present(s)]:
        del _absent[snap]
    for snap, lost in gone.items():
        out += _farewell(snap, lost, base)
    return out


def _went(f: dict) -> str | None:
    """El snap que se quitó o se desactivó entero, si eso es lo que explica que falte ese fichero."""
    path = str(f.get("item") or "")
    if f.get("kind") != "integrity" or f.get("set") != "integrity" or (f.get("target") or {}).get("path") != path or \
            os.path.lexists(path) or (of := _of_file(path)) is None or _present(of[0]):
        return None
    return of[0]


def _forget_ports(snap: str) -> None:
    from arx.modules import pkgstory
    ports = pkgstory._load()["ports"]
    for item in [i for i, rec in ports.items() if rec.get("packages") == [f"snap:{snap}"]]:
        del ports[item]


def _farewell(snap: str, lost: list[dict], base: dict) -> list[dict]:
    """Todo lo que falta de un snap que ya no está en uso, contado una vez."""
    from arx.modules import baseline, burst, pkgstory
    now = time.monotonic()
    if now - _absent.setdefault(snap, now) < REFRESH_S and \
            any(re.fullmatch(rf"{re.escape(snap)}_[1-9][0-9]*\.snap", n) for n in _listdir(snapseal.SNAPS)):
        return []                                    # su fichero sigue: snapd puede estar cambiando de revisión
    paths = sorted(str(f["item"]) for f in lost)
    baseline.adopt_integrity_files({}, drop=paths)
    for path in paths:
        (base.get("integrity_files") or {}).pop(path, None)
        burst.forget(path)
    _absent.pop(snap, None)
    pkgstory.keep(lambda: _forget_ports(snap))
    revs = sorted({of[1] for p in paths if (of := _of_file(p)) and of[1]}, key=int)
    services = sorted({n for p in paths if (n := os.path.basename(p)).startswith("snap.") and n.endswith(".service")})
    name = snap.partition("_")[0]
    guards = name in pkgstory.PROTECTORS or name == "canonical-livepatch"
    detail = tr("snap {snap} was removed or disabled", snap=f"{snap} {', '.join(revs)}".strip())
    if services:
        detail += ": " + tr("with it went {names}", names=_left(services, []))
    why = tr("only what belonged to the snap went with it; anything else that is missing has its own alert")
    if guards:
        why = tr("{names} protects or logs this server: check that somebody here wanted to remove it", names=name) + " · " + why
    return [{"sev": "med" if guards else "low", "kind": pkgstory.KIND_GONE, "detail": detail[:400], "why": why,
             "target": {"packages": {f"snap:{snap}": ", ".join(revs)}, "services": services, "ports": [], "files": paths[:40],
                        "accounts": [], "by": ""},
             "fp_key": f"{pkgstory.KIND_GONE}|snap|{snap}|{','.join(revs)}"}]


def _outdated(path: str, news: list[str]) -> bool:
    """¿Es de una revisión que ya no está, de un snap que ahora ejecuta otra?"""
    at = place(path)
    return at is not None and any((p := place(n)) and (p.snap, p.rest) == (at.snap, at.rest) for n in news) and \
        not _present(at.snap, at.rev)


def _left(services: list[str], programs: list[str], ports=()) -> str:
    from arx.modules import pkgstory
    left = []
    if services:
        left.append(tr("service {names}", names=pkgstory._join([s.removesuffix(".service") for s in services])))
    if ports:
        left.append(tr("local port {names}", names=pkgstory._join([pkgstory._port_text(p) for p in ports])))
    if programs:
        left.append(tr("program {names}", names=pkgstory._join(programs)))
    return ", ".join(left)


def _news(fresh: dict[str, dict]) -> list[dict]:
    """Un aviso por snap; los que solo acompañan (su snap base), con el primero."""
    some = [snap for snap, one in fresh.items() if one["services"] or one["programs"] or one["ports"]] or list(fresh)[:1]
    extra = [f"{snap} {one['rev']}".strip() for snap, one in fresh.items() if snap not in some]
    return [_told(snap, fresh[snap], extra if snap == some[0] else []) for snap in some]


def _told(snap: str, one: dict, extra: list[str]) -> dict:
    from arx.modules import pkgstory
    seller, name = one["seller"], f"{snap} {one['rev']}".strip()
    out = [p for p in one["ports"] if pkgstory._exposed(p)]
    left = _left(one["services"], one["programs"], [p for p in one["ports"] if p not in out])
    if _learned(seller) or snap in _had:
        detail = tr("snap {snap}, which was already here, has something new", snap=name)
    else:
        detail = tr("snap {snap} is new on this server (signed by the store, published by {who})", snap=name, who=seller.user)
    detail += f": {left}" if left else ""
    if extra:
        detail += " · " + tr("with it came {names}", names=pkgstory._join(extra))
    if out:
        detail = tr("port {names} is now open to the network", names=pkgstory._join([pkgstory._port_text(p) for p in out])) + \
            " · " + detail
    tool = seller.name in pkgstory.NETWORK_TOOLS
    why = tr("everything it left on the server belongs to the snap and is intact; whatever did not match has its own alert")
    if tool:
        why = tr("{names} gives remote access or carries traffic elsewhere: check that somebody here wanted it",
                 names=seller.name) + " · " + why
    elif out:
        why = tr("anyone who reaches this server on the network can reach it: if it should not be so, close the port or "
                 "limit it in its configuration") + " · " + why
    return {"sev": "high" if out and tool else "med" if out or tool else "low", "kind": pkgstory.KIND, "detail": detail[:400],
            "why": why,
            "target": {"packages": {f"snap:{snap}": one["rev"]}, "accounts": [], "services": one["services"],
                       "ports": one["ports"], "programs": one["programs"][:40], "by": ""},
            "fp_key": f"{pkgstory.KIND}|snap|{snap}|{seller.item}|{left}|{','.join(out)}"}


def _unproven(one: dict) -> list[dict]:
    """Lo de un editor sin verificar: cada programa conserva su aviso, que es lo que se contiene, y lo demás va con el
    primero. Todo se acepta de una vez, con el editor."""
    from arx.modules import pkgstory
    seller, own, rest = one["seller"], one["own"], one["rest"]
    # lo que se puede contener va delante: un programa, y si no, un servicio
    rest = sorted(rest, key=lambda f: f["kind"] != "services")
    lead = own or rest[:1]
    services = [f["item"] for f in rest if f["kind"] == "services"]
    files = [f["item"] for f in rest if f["kind"] == "integrity"]
    ports = [f["item"] for f in rest if f["kind"] == "listen_ports"]
    what = _left(services, [], [p for p in ports if not pkgstory._exposed(p)])
    if out := [p for p in ports if pkgstory._exposed(p)]:
        what += (", " if what else "") + tr("port {names} open to the network",
                                            names=pkgstory._join([pkgstory._port_text(p) for p in out]))
    if files:
        what += (", " if what else "") + tr("{n} files in /etc", n=len(files))
    note = tr("snap {snap} is signed by the store, but the store has not verified the account that publishes it ({who})",
              snap=f"{one['snap']} {one['rev']}".strip(), who=seller.user)
    told = []
    for i, f in enumerate(lead):
        at = place(f["item"])
        told.append({**f, "detail": f"{f['detail']} · {note}" + (f": {what}" if what and not i else "") if own else
                    f"{note}: {what}", "set": "unit_images", "item": seller.item,
                    "why": tr("anyone can publish a snap; if this server needs it, accept it once and its next revisions "
                              "are known too"),
                    "fp_key": f"{f['kind']}|snap|{seller.item}" + (f"|{at.rest}" if at else "")})
    return told
