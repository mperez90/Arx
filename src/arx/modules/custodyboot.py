"""Arx · custody from the start of the server (0.1.3).

What the kernel keeps closed for the gate does not survive a restart. `arx-early-custody.service` closes it again as soon as
the local disks are mounted, before the services of the server start, from the list that the gate keeps next to its state
(`custody-boot.json`). It loads only the programs of custodybook, leaves them pinned in `bpflsm.EARLY_CUSTODY` and ends; the
gate takes them from there when it starts (custodybook.Book), without letting them go in between.

The list only decides what is CLOSED: who can read, work or sign is known to the gate alone. Without anything in custody
there is no list, and systemd does not start the unit. Whatever fails here, the server goes on starting, and the gate closes
what is in custody when it arrives, as always.
"""
from __future__ import annotations

import contextlib
import errno
import gc
import json
import os
import stat
import sys

from arx.fswalk import clean_path
from arx.i18n import set_from_disk, set_lang, tr

UNIT = "arx-early-custody.service"
UNIT_PATH = f"/etc/systemd/system/{UNIT}"
LIST = "custody-boot.json"
LIST_MAX = 4 << 20                      # bytes of the list that are read
MOST_S = 10                             # what the start of the server can wait for it
LOADED_ONLY = "/etc/systemd/system/multi-user.target.wants/arx-gate.service"


def unit_text(exec_start: str) -> str:
    return f"""[Unit]
Description=Arx - close what is in custody before the services of the server start
# After the local disks and before sysinit.target, which every ordinary service waits for. Nothing requires it: if it
# fails or takes too long, the server goes on starting, and the gate closes what is in custody when it arrives.
DefaultDependencies=no
After=local-fs.target
Before=sysinit.target arx-gate.service shutdown.target
Conflicts=shutdown.target
# Written by the gate while there is something in custody; and only if there is a gate to take it.
ConditionPathExists=/var/lib/arx/{LIST}
ConditionPathExists={LOADED_ONLY}

[Service]
Type=oneshot
# Once per start of the server: without this, whatever starts sysinit.target again would run it again.
RemainAfterExit=yes
ExecStart={exec_start} gate custody-close
TimeoutStartSec={MOST_S}
TimeoutStopSec=2
UnsetEnvironment=LD_PRELOAD LD_LIBRARY_PATH PYTHONPATH PYTHONHOME PYTHONSTARTUP
LimitCORE=0
LimitMEMLOCK=infinity
NoNewPrivileges=true

[Install]
WantedBy=sysinit.target
"""


def install_unit(exec_start: str) -> bool:
    """Writes and enables the unit if it is missing or not the current one. True: it is in place."""
    from pathlib import Path

    from arx.modules import service
    if not (service._systemd_available() and service._is_root()):
        return False
    text = unit_text(exec_start)
    try:
        current = Path(UNIT_PATH).read_bytes().decode("utf-8", "replace")
    except OSError:
        current = None
    if current != text:
        done, failed = service.place_units({UNIT_PATH: text})
        if failed:
            service.say_not_written(failed)
            return False
        service._seal_extra(done, add=True)
    service.systemctl("enable", UNIT, check=False)
    return True


# ── the list ─────────────────────────────────────────────────────────────────
def list_path():
    """Where it is, without making the folder: after an uninstall there is none. None: there is no folder."""
    from arx import config
    d = config.existing_state_dir()
    return None if d is None else d / LIST


def save(roots, keys) -> None:
    """What has to be closed at the next start: the folders (custodybook.Root) and the keys that they have by the name of
    their disk (Book.named)."""
    from arx import config
    config.write_json(config.state_dir() / LIST, {"v": 1, "roots": [list(r) for r in roots], "keys": [list(k) for k in keys]})


def forget() -> None:
    path = list_path()
    if path is not None:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(path)


def _int(x, low: int, high: int) -> bool:
    return type(x) is int and low <= x < high


def load(path=None) -> tuple[list, list]:
    """(folders, named keys) of the list. ValueError or OSError if it is not a list that only root can have written."""
    from arx.modules import custodybook as cb
    path = path or list_path()
    if path is None:
        raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), LIST)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o022 or st.st_size > LIST_MAX:
            raise ValueError("custody list")
        with os.fdopen(os.dup(fd), "rb") as f:
            d = json.loads(f.read(LIST_MAX + 1))
    finally:
        os.close(fd)
    rows, keys = (d.get("roots"), d.get("keys")) if isinstance(d, dict) and d.get("v") == 1 else (None, None)
    if not isinstance(rows, list) or not isinstance(keys, list) or not 0 < len(rows) <= cb.MAX_ROOTS:
        raise ValueError("custody list")
    roots, ids = [], set()
    for r in rows:
        if not (isinstance(r, list) and len(r) == 6):
            raise ValueError("custody list")
        i, dev, ino, at, is_dir, fs = r
        if not (_int(i, 1, cb.TMP_BIT) and _int(dev, 0, 1 << 32) and _int(ino, 0, 1 << 64) and clean_path(at) == at
                and at != "/" and type(is_dir) is bool and isinstance(fs, str) and len(fs) < 200) or i in ids:
            raise ValueError("custody list")
        ids.add(i)
        roots.append(cb.Root(i, dev, ino, at, is_dir, fs))
    named = []
    for k in keys:
        if not (isinstance(k, list) and len(k) == 4 and _int(k[0], 0, 1 << 64) and _int(k[1], 0, 1 << 32)
                and k[1] & cb.NAME_BIT and _int(k[2], 0, 1 << 32) and _int(k[3], 0, cb.TMP_BIT)):
            raise ValueError("custody list")
        if not k[3] or k[3] in ids:
            named.append(tuple(k))
    return roots, _first_ones(roots, named, cb.MAX_ROOTS * 4)


def _first_ones(roots, named: list, most: int) -> list:
    """`named`, up to `most`: first which disks there is something in, and the folders themselves; then what else each
    folder closes, by turns."""
    own, nth, turn = {r.id: r.ino for r in roots}, {}, {}
    for k in sorted(named, key=lambda k: own.get(k[3]) != k[0]):
        nth[k[3]] = nth.get(k[3], -1) + 1
        turn[k] = nth[k[3]] if k[3] else -1 if not k[0] else most
    return sorted(named, key=turn.__getitem__)[:most]


# ── the unit ─────────────────────────────────────────────────────────────────
class _Set:
    """The place of the pins, as custodybook expects it: nobody else has a hand on its maps yet."""

    def __init__(self, path: str):
        self.path = path

    def guard_ids(self, _ids: dict) -> None:
        pass

    def forget_ids(self, _names) -> None:
        pass


class _Keeper:
    sec_state = "kernel"

    def __init__(self, path: str):
        self.sec = _Set(path)


def waits_for_its_disk(path: str, mountinfo: str = "/proc/self/mountinfo") -> bool:
    """Is that path in a place that systemd mounts the first time somebody goes in? Looking inside would mount it now, and
    wait for it."""
    top, kind = "", ""
    with open(mountinfo, encoding="utf-8", errors="surrogateescape", newline="\n") as f:
        for line in f.read().split("\n"):
            left, sep, right = line.partition(" - ")
            part = left.split(" ")
            if not sep or len(part) < 5:
                continue
            at = part[4]
            for code, char in (("\\040", " "), ("\\011", "\t"), ("\\012", "\n"), ("\\134", "\\")):
                at = at.replace(code, char)
            if len(at) >= len(top) and (path == at or path.startswith(at.rstrip("/") + "/")):
                top, kind = at, right.split(" ")[0]
    return kind == "autofs"


def _book(path: str):
    from arx.modules import custodybook as cb

    class Early(cb.Book):
        def _locate(self, r, known):
            if waits_for_its_disk(r.path):
                raise cb.Refused(tr("{p} is not mounted yet", p=r.path), errno.ENOENT)
            return super()._locate(r, known)

        def _check(self, _fd, _r):
            return None                       # the gate makes its test reading when it arrives
    return Early(_Keeper(path))


def close(roots, named) -> dict:
    """Closes it and leaves it pinned for the gate. {id: why} of the ones that are not there now."""
    from arx.modules import bpflsm as b
    ok, why = b.available()                   # before there is anything of Arx in the kernel
    if not ok:
        raise OSError(why)
    path = b.EARLY_CUSTODY
    os.mkdir(path, 0o700)
    book = None
    try:
        book = _book(path)
        book.recall(named)
        book.set_roots(roots)
        away = book.absent()
    finally:
        some = book is not None and book.active()
        if book is not None:
            book.handover()
        if not some:
            b.drop_early_custody()            # nothing decides: nothing is left behind
    return away


RUNS = ("*.service", "*.socket", "*.mount", "*.swap")         # the units that execute something themselves
ASK_UNITS = 250                                               # in each question to systemd, which has its own time limit
EARLY_TARGETS = {"sysinit.target", "local-fs.target", "local-fs-pre.target", "swap.target", "cryptsetup.target"}


def ran_before() -> tuple[list[str], list[str]] | None:
    """(The units that began before what is in custody was closed at this start of the server, and that are not of the system,
    of a package or of Arx; those of which that could not be found out now). Nothing to say when it was not closed by its
    unit on the way to sysinit.target. None: systemd does not answer. Without running anything, since it is the gate who
    asks."""
    from arx import sdbus
    from arx.modules import earlyunits, tpmlock

    def ask(units, *props) -> list | None:
        """[the properties of each unit]."""
        out: list = []
        for at in range(0, len(units), ASK_UNITS):
            got = sdbus.ask([(sdbus.unit_path(u), sdbus.UNIT_IFACE, p) for u in units[at:at + ASK_UNITS] for p in props])
            if got is None:
                return None
            out += [got[i:i + len(props)] for i in range(0, len(got), len(props))]
        return out
    times = ask([UNIT, "sysinit.target"], "ActiveEnterTimestampMonotonic", "InactiveEnterTimestampMonotonic")
    if times is None:
        return None
    (closed, stopped), (ready, _never) = times
    if not closed or stopped or not ready or closed > ready:
        return [], []                         # it did not close, or later, or this is not its first time
    units = sdbus.list_units(RUNS)
    if units is None:
        return None
    units = sorted({u for u in units if u not in (UNIT, tpmlock.UNIT)})
    began = ask(units, "InactiveExitTimestampMonotonic")
    if began is None:
        return None
    before = [u for u, (at,) in zip(units, began) if at and at < closed]
    # systemd keeps only the last time: what belongs there and has begun again since may have run before as well
    again = [u for u, (at,) in zip(units, began) if at and at > ready]
    # a disk that was already mounted, or a swap already on: systemd makes a unit for it, without a file, and starts nothing
    disks = [u for u in (*before, *again) if u.endswith((".mount", ".swap"))]
    files = ask(disks, "FragmentPath")
    if files is None:
        return None
    seen_only = {u for u, (file,) in zip(disks, files) if not file}
    before, again = ([u for u in some if u not in seen_only] for some in (before, again))
    told = ask([*before, *again], "After", "WantedBy", "RequiredBy")
    if told is None:
        return None
    seen = set()
    for u, (after, wanted, required) in zip([*before, *again], told):
        waits, early = {*(after or ())}, EARLY_TARGETS & {*(wanted or ()), *(required or ())}
        if UNIT not in waits and (u in before or early and "sysinit.target" not in waits):
            seen.add(u)
    if not seen:
        return [], []
    known, unsure = earlyunits.look(seen)
    return sorted(seen - known - unsure), sorted(unsure)


def run_unit() -> int:
    """`arx gate custody-close`, by arx-early-custody.service. Always 0: the start of the server does not depend on this."""
    from arx.modules import bpflsm as b
    gc.disable()                              # it lives for a second
    set_lang("en")                            # what is not there now is not said here: its translation would only take time
    try:
        if b.secret_sets() or b.early_custody():
            return 0                          # the gate of this start is or was here: it is its business now
        if not stat.S_ISREG(os.stat(LOADED_ONLY).st_mode):
            return 0                          # masked: nobody would take it
        roots, named = load()
        close(roots, named)                   # what is on a disk that is not there yet is closed when it is mounted
    except Exception as e:  # noqa: BLE001 - the gate closes it when it arrives
        set_from_disk()
        print(tr("▸ custody: not closed before the services start ({e}); the gate closes it when it arrives",
                 e=str(e)[:300] or type(e).__name__), file=sys.stderr, flush=True)
    return 0
