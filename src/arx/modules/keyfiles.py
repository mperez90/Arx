"""Arx 0.1.2 · the gate's key files written apart, and the one a new key replaces, with the pinned set that guards them
(bpflsm.SecretGuard: only the registered gate opens what it lists).

The only place where a key file leaves the set or stops being held:
  · Apart: a new file under a name nobody guesses (O_EXCL), held in the set while it is still empty (the signer's
    `guard`), written, and put at its path (rename, or link when nothing may be replaced). On leaving, always in this
    order: its identity (taken while it was open), its name removed if it did not reach its path, the descriptor closed,
    and only then out of the set (it did not reach its path) or no longer held (it did: the set keeps it as the named
    key file, with no instant outside it).
  · retire: the file a key just replaced, overwritten with zeros, its identity taken, the descriptor closed, then out of
    the set.
A hold is let go only here, by its owner; nothing else lets it go (not the time, not the file losing its name: while
the gate keeps the file open, the set keeps it)."""
from __future__ import annotations

import errno
import os
import secrets

NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
CLOEXEC = getattr(os, "O_CLOEXEC", 0)
OWNER = "gatesign"


def _settle(sec, key) -> None:
    from arx.modules import bpflsm
    if isinstance(sec, bpflsm.SecretGuard):
        sec.settle_file(key[0], key[1], owner=OWNER)


def _release(sec, key) -> None:
    from arx.modules import bpflsm
    if isinstance(sec, bpflsm.SecretGuard):
        sec.release_file(key[0], key[1], owner=OWNER)
    elif sec is not None:
        sec.set_files({f for f in sec.files if (f[0], f[1]) != (key[0], key[1])})


def _counted(where: str, err: BaseException) -> None:
    try:
        from arx.modules import vitals
        vitals.counted(where, err)
    except Exception:  # noqa: BLE001 - contar nunca es lo que falla
        pass


class Apart:
    """with Apart(path, guard, sec, old) as w: write into w.fd, then w.place() (rename) or w.place(link=True). `guard(fd,
    old, path=)` holds the empty file in the set and returns its key in the set (None without a set); `sec`, the set."""

    def __init__(self, path, guard=None, sec=None, old: int | None = None, suffix: str = "new"):
        self.path, self.guard, self.sec, self.old, self.suffix = path, guard, sec, old, suffix
        self.fd = self.tmp = self.key = None
        self.ident: tuple[int, int] | None = None
        self.placed = self.linked = False

    def __enter__(self) -> "Apart":
        d = self.path.parent
        for _ in range(4):
            tmp = d / f".{self.path.name}.{secrets.token_hex(8)}.{self.suffix}"
            try:
                self.fd = os.open(tmp, os.O_RDWR | os.O_CREAT | os.O_EXCL | NOFOLLOW | CLOEXEC, 0o600)
                self.tmp = tmp
                break
            except FileExistsError:
                continue
        if self.fd is None:
            raise FileExistsError(errno.EEXIST, "no new name for the key file", str(self.path))
        try:
            st = os.fstat(self.fd)
            self.ident = (st.st_dev, st.st_ino)
            if self.guard is not None:
                self.key = self.guard(self.fd, self.old, path=self.path)
        except BaseException:
            self._leave()
            raise
        return self

    def place(self, link: bool = False) -> None:
        """At its path: rename (it replaces what is there), or link (FileExistsError if something is there)."""
        if link:
            os.link(self.tmp, self.path)
            self.linked = True
        else:
            os.rename(self.tmp, self.path)
        self.placed = True

    def _leave(self) -> None:
        if not self.placed or self.linked:
            try:
                os.unlink(self.tmp)          # sin nombre aparte: nadie lo abre ya por esa ruta
            except OSError:
                pass
        os.close(self.fd)                    # cerrado antes de que salga del conjunto
        if self.key is None or self.sec is None:
            return
        try:
            if self.placed:
                _settle(self.sec, self.key)  # el conjunto lo sigue guardando: ya es el fichero de la llave
            else:
                _release(self.sec, self.key)
        except Exception as err:  # noqa: BLE001 - lo retenido se queda retenido (el lado seguro)
            _counted("keyfiles.Apart", err)

    def __exit__(self, et, ev, tb) -> bool:
        self._leave()
        return False


def retire(fd: int, sec=None, d=None, dir_sync=None, later=None) -> None:
    """The file a key just replaced: when the new name is on disk (`dir_sync(d)`), overwritten with zeros, its identity
    taken, the descriptor closed and only then out of the set. What fails does not undo the new key (already in its
    place): it is counted and, with `later(fd, d)`, tried again with the same descriptor (still guarded meanwhile)."""
    from arx.modules import bpflsm
    try:
        if d is not None and dir_sync is not None:
            dir_sync(d)
        n = os.fstat(fd).st_size
        if n:
            os.pwrite(fd, bytes(n), 0)
            os.fsync(fd)
        st = os.fstat(fd)
        key = (bpflsm.kernel_dev_of(fd, st.st_dev), st.st_ino) if sec is not None else None
    except Exception as err:  # noqa: BLE001
        _counted("logchain._retire", err)
        if later is not None:
            later(fd, d)
            return
        key = None
    os.close(fd)
    if key is not None and sec.lists(key[0], key[1]):
        try:
            _release(sec, key)
        except Exception as err:  # noqa: BLE001 - lo que no se pudo soltar se queda en el conjunto
            _counted("keyfiles.retire", err)
