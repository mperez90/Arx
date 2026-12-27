"""Arx · firstcopy: la versión de un fichero justo antes de que la cambie quien ya parece un cifrador.

La versión horaria (recovery) puede tener una hora. Entre la primera señal y el momento en que se para a un proceso, lo que
va a cambiar se guarda antes: el gate recibe un permiso (FAN_OPEN_PERM) por cada apertura en las carpetas donde anda, y lo
suyo se contesta cuando el fichero ya está guardado (un reflink donde los hay; si no, una copia con tope de tamaño).

- Quien leyó un cebo: lo que abre para escribir en esa carpeta y, si crea `x.docx.locked` o `x.docx.tmp`, el `x.docx` de al lado.
- Quien ya destruyó un documento (al segundo se le para): todo lo que abre ahí y en las carpetas vecinas; también otro
  proceso del mismo programa lanzado por el mismo padre (uno por fichero).

Solo hay marcas mientras dura la sospecha, en carpetas de datos (ransomware.data_roots), y a quien no es el sospechoso se le contesta en el acto. La copia la hace otro
hilo con un plazo: sin tiempo o sin sitio se deja pasar y se cuenta. Lo guardado está en `recovery/first`, dentro de lo que
el núcleo guarda, y sale del mismo presupuesto (`recovery.copies_max_gb`)."""

from __future__ import annotations

import fcntl
import json
import os
import queue
import select
import stat
import threading
import time

from arx import config
from arx.modules import fanfd, filecopy, treeops

DIR = "first"
WAIT_S = 0.25                    # lo más que espera una apertura
READER_S, DESTROYER_S = 15.0, 120.0   # lo que dura la sospecha desde lo último que hizo: leer un cebo, destruir un documento
DIRS_MAX, READER_DIRS = 32, 4    # carpetas marcadas a la vez por sospechoso, y por quien solo leyó un cebo
SUSPECTS_MAX = 64
FILE_MAX = 64 << 20              # sin reflink; con él, el tope es el de cada proceso (PROC_BYTES)
PROC_BYTES, PROC_FILES = 512 << 20, 500          # por proceso
MINUTE_BYTES = 1 << 30                           # entre todos, por minuto
SHARE = 0.10                     # del presupuesto de las copias
KEEP_S = 7 * 86400
AROUND_S = 20.0                  # lo guardado antes de lo primero que se vio destruido, del mismo ataque
ORPHAN_S = 600                   # un fichero sin su ficha (el gate se cortó entre los dos)
QUEUE_MAX = 32
STUCK_S = 0.03                   # el bucle no leyó lo que espera desde hace esto
FAN_MARK_ADD, FAN_MARK_REMOVE, FAN_MARK_ONLYDIR = 0x1, 0x2, 0x8
MASK = 0x00010000 | 0x08000000   # FAN_OPEN_PERM | FAN_EVENT_ON_CHILD
AT_FDCWD = -100


def top():
    return config.state_dir() / "recovery" / DIR


def _parent_of(pid: int) -> int:
    try:
        with open(f"/proc/{pid}/stat", encoding="ascii", errors="replace", newline="\n") as f:
            return int(f.read().rsplit(")", 1)[1].split()[1])
    except (OSError, ValueError, IndexError):
        return 0


def _exe(pid: int) -> str:
    try:
        return os.readlink(f"/proc/{pid}/exe")
    except OSError:
        return ""


def beside(name: str) -> str | None:
    """`x.docx` de `x.docx.locked`, `x.docx.tmp` o `.x.docx.Ab12`: el que va a sustituir quien crea ese nombre."""
    base = os.path.splitext(name)[0].removeprefix(".")
    return base if base and base != name else None


class First:
    """La parte del gate. `take` la llama el bucle, y no lee del disco; lo demás es del hilo `arx-gate-first`."""

    def __init__(self, libc, fd: int, reply, intent, cfg=None, avoid=lambda: (), parse=None):
        self.libc, self.fd, self.reply, self.intent = libc, fd, reply, intent
        self.cfg, self.avoid, self.parse = cfg, avoid, parse     # avoid(): donde el grupo ya tiene otras marcas
        self.roots: list[str] = []               # las carpetas de datos (Gate.mark_data)
        self.suspects: dict[int, dict] = {}      # pid → {start, reads, dirs, at, bytes, files}
        self.parents: dict[tuple, dict] = {}     # (padre, programa) → el sospechoso
        self.dirs: set[str] = set()              # carpetas marcadas
        self.last = float("-inf")                # cuándo se quitó la última marca: puede quedar algo suyo en la cola
        self.waiting: dict[int, list] = {}       # descriptor del evento → [plazo, ¿contestado ya, sin esperar al hilo?]
        self.saved: dict[tuple, str] = {}        # (dev, ino, tamaño, fecha) → dónde se guardó (la poda lo quita)
        self.counts = {"saved": 0, "late": 0, "full": 0, "big": 0, "error": 0}
        self.lock = threading.Lock()
        self.jobs: queue.Queue = queue.Queue()
        self.thread = self.guard = None
        self.reads, self.aside = 0, []           # lecturas del bucle, y lo que `_unstick` leyó por él
        self.minute, self.minute_bytes, self.room, self.n = 0.0, 0, 0, 0

    # señales
    def reader(self, pid: int, start, d: str, now: float | None = None) -> None:
        """Leyó el cebo de `d` (también lo hacen una copia de seguridad o un grep: lo que lean no espera a nada)."""
        s = self._suspect(pid, start, False, now)
        self._mark(s, d)

    def destroyer(self, pid: int, start, path: str, now: float | None = None) -> None:
        s = self._suspect(pid, start, True, now)
        self._mark(s, os.path.dirname(path))
        if s is not None:
            self._put(("near", pid, start, os.path.dirname(path)))

    def _suspect(self, pid: int, start, reads: bool, now: float | None) -> dict | None:
        now = time.monotonic() if now is None else now
        if start is None or not self._on():
            return None
        s = self.suspects.get(pid)
        if s is None or s["start"] != start:
            if len(self.suspects) >= SUSPECTS_MAX:
                self.suspects.pop(min(self.suspects, key=lambda k: self.suspects[k]["at"]), None)
            s = self.suspects[pid] = {"start": start, "reads": False, "dirs": [], "at": now, "bytes": 0, "files": 0}
        s["reads"], s["at"] = s["reads"] or reads, now
        if reads:
            parent = _parent_of(pid)
            if parent > 1:
                self.parents[(parent, _exe(pid))] = s
        return s

    def _on(self) -> bool:
        from arx.modules import recovery
        return bool(recovery.settings(self.cfg)["enabled"])

    def _mark(self, s: dict | None, d: str) -> None:
        if s is None or self._theirs(d) or not any(d == r or d.startswith(r.rstrip("/") + "/") for r in self.roots):
            return
        with self.lock:
            if d in s["dirs"]:
                return
            if d not in self.dirs and self.libc.fanotify_mark(self.fd, FAN_MARK_ADD | FAN_MARK_ONLYDIR, MASK, AT_FDCWD,
                                                              os.fsencode(d)) != 0:
                return
            self.dirs.add(d)
            s["dirs"] = [*s["dirs"], d][-(DIRS_MAX if s["reads"] else READER_DIRS):]
            self._sweep()
        if self.parse is not None and (self.guard is None or not self.guard.is_alive()):
            self.guard = threading.Thread(target=self._unstick, name="arx-gate-unstick", daemon=True)
            self.guard.start()

    def _theirs(self, d: str) -> bool:
        return any(d == a or d.startswith(a.rstrip("/") + "/") for a in self.avoid())

    def _sweep(self) -> None:
        """Fuera las marcas de las carpetas en las que ya no anda ningún sospechoso (con el cerrojo)."""
        for d in self.dirs - {d for s in self.suspects.values() for d in s["dirs"]}:
            self.dirs.discard(d)
            self.last = time.monotonic()
            if not self._theirs(d):          # la marca de otro que llegó después la quita él
                self.libc.fanotify_mark(self.fd, FAN_MARK_REMOVE | FAN_MARK_ONLYDIR, MASK, AT_FDCWD, os.fsencode(d))

    # el bucle
    def busy(self) -> bool:
        """¿Hay algo que mirar en cada vuelta (`tick`)?"""
        return bool(self.dirs or self.waiting or self.suspects)

    def due(self) -> float | None:
        """Los segundos que faltan para contestar a lo que espera; None si no espera nada. El bucle no duerme más que eso:
        con el disco parado, nadie más lo despierta."""
        if not self.waiting:
            return None
        with self.lock:
            ends = [t for t, late in self.waiting.values() if not late]
        return max(0.0, min(ends) - time.monotonic()) + 0.001 if ends else None

    def lately(self) -> bool:
        """¿Puede venir de estas marcas una apertura? Si no, es de un fichero sensible."""
        return bool(self.dirs) or time.monotonic() - self.last < 5.0

    def take(self, efd: int, pid: int) -> bool:
        """¿Se queda esta apertura (y el descriptor)? Solo la de un sospechoso, y si el hilo da abasto."""
        if not self.suspects:
            return False
        s = self.suspects.get(pid) or self._sibling(pid)
        if s is None or (not s["reads"] and self.intent(pid) == "read"):
            return False
        until = time.monotonic() + WAIT_S
        with self.lock:
            if len(self.waiting) >= QUEUE_MAX or any(late for _t, late in self.waiting.values()):
                self.counts["late"] += 1         # el hilo no da abasto, o está parado en un disco que no contesta
                return False
            self.waiting[efd] = [until, False]
        self._put(("open", efd, pid, s))
        return True

    def _sibling(self, pid: int) -> dict | None:
        if not self.parents:
            return None
        return self.parents.get((_parent_of(pid), _exe(pid)))

    def read(self, ready: bool) -> tuple[bytes, bool]:
        """Los avisos del grupo, para el bucle (`ready`: había alguno). Con marcas puestas, `_unstick` pudo llevárselos."""
        self.reads += 1
        if not self.dirs:
            return fanfd.read(self.fd) if ready else (b"", False)
        with self.lock:
            return fanfd.read(self.fd) if select.select([self.fd], [], [], 0)[0] else (b"", False)

    def left(self) -> list:
        """Lo que leyó `_unstick` y es del bucle: va antes que lo que lea ahora."""
        if not self.aside:
            return []
        with self.lock:
            out, self.aside = self.aside, []
            return out

    def _unstick(self) -> None:
        """Mientras hay marcas: si el propio gate abre algo en una de esas carpetas, quien le contesta es su bucle, que puede
        ser quien espera. Lo que nadie lee en STUCK_S se lee aquí: lo del gate se permite, y lo demás se deja al bucle."""
        while self.dirs:
            before = self.reads
            time.sleep(STUCK_S)
            try:
                with self.lock:
                    if not self.dirs or self.reads != before or not select.select([self.fd], [], [], 0)[0]:
                        continue
                    mine = []
                    for mask, efd, pid in self.parse(fanfd.read(self.fd)[0]):
                        (mine if efd >= 0 and pid == os.getpid() else self.aside).append((mask, efd, pid))
                    for _mask, efd, _pid in mine:
                        try:
                            self.reply(efd, True)
                        finally:
                            os.close(efd)
            except Exception:  # noqa: BLE001 - sin este hilo, el propio gate podría esperarse a sí mismo
                self.counts["error"] += 1

    def _put(self, job) -> None:
        self.jobs.put(job)
        if self.thread is None or not self.thread.is_alive():
            self.thread = threading.Thread(target=self._work, name="arx-gate-first", daemon=True)
            self.thread.start()

    def tick(self, now: float | None = None) -> None:
        """Contesta lo que pasó de su plazo y quita las marcas de quien ya no es sospechoso."""
        now = time.monotonic() if now is None else now
        with self.lock:
            for efd, w in self.waiting.items():
                if not w[1] and now > w[0]:
                    w[1] = True
                    self.counts["late"] += 1
                    self.reply(efd, True)
            for pid in [p for p, s in self.suspects.items() if now - s["at"] > (DESTROYER_S if s["reads"] else READER_S)]:
                gone = self.suspects.pop(pid)
                self.parents = {k: s for k, s in self.parents.items() if s is not gone}
            self._sweep()

    def close(self) -> None:
        """El gate suelta el grupo: contestado lo que esperaba, y nada más que guardar."""
        self.suspects, self.parents = {}, {}
        self.tick(float("inf"))
        for _mask, efd, _pid in self.left():
            if efd >= 0:
                self.reply(efd, True)
                os.close(efd)

    def _done(self, efd: int) -> None:
        with self.lock:
            late = self.waiting.pop(efd)[1]
            if not late:
                self.reply(efd, True)
        os.close(efd)

    # el hilo
    def _work(self) -> None:
        while True:
            try:
                job = self.jobs.get()
                try:
                    if job[0] == "near":
                        self._near(*job[1:])
                    elif job[0] == "open":
                        self._open(*job[1:])
                finally:
                    if job[0] == "open":
                        self._done(job[1])
            except Exception as err:  # noqa: BLE001 - guardar nunca retiene ni niega una apertura
                from arx.modules import vitals
                vitals.swallowed("firstcopy.First._work", err)
                self.counts["error"] += 1

    def _near(self, pid: int, start, d: str) -> None:
        """Las carpetas de al lado y las de dentro: por ahí sigue quien recorre un árbol."""
        s = self.suspects.get(pid)
        if s is None or s["start"] != start:
            return
        for where in (d, os.path.dirname(d)):
            with os.scandir(where) as it:
                for i, e in enumerate(it):
                    if i >= 1000 or len(s["dirs"]) >= DIRS_MAX:
                        return
                    if e.is_dir(follow_symlinks=False) and not e.name.startswith("."):
                        self._mark(s, e.path)

    def _open(self, efd: int, pid: int, s: dict) -> None:
        with self.lock:
            until, late = self.waiting[efd]
        st = os.fstat(efd)
        if late or not stat.S_ISREG(st.st_mode):
            return
        path = os.readlink(f"/proc/self/fd/{efd}")
        if path.endswith(" (deleted)"):
            return
        s["at"] = time.monotonic()
        if st.st_size:
            self._save(efd, st, path, pid, s, efd, until)
            return
        name = beside(os.path.basename(path))    # un fichero nuevo: el que va a sustituir
        if name:
            other = os.path.join(os.path.dirname(path), name)
            try:
                fd = os.open(other, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
            except OSError:
                return
            try:
                st = os.fstat(fd)
                if stat.S_ISREG(st.st_mode) and st.st_size:
                    self._save(fd, st, other, pid, s, efd, until)
            finally:
                os.close(fd)

    def _save(self, fd: int, st, path: str, pid: int, s: dict, efd: int, until: float) -> None:
        from arx.modules import ransomware, recovery
        if path.startswith(str(config.state_dir()) + "/"):
            return
        key = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)
        if key in self.saved and os.path.lexists(self.saved[key]):
            return
        if ransomware.destroyed_head(path, os.pread(fd, ransomware.HEAD_BYTES, 0)) is True:
            return                               # ya no es el original
        if not self._fits(st.st_size, s):
            self.counts["full"] += 1
            return
        base = top()
        self.n += 1
        at = time.time()
        out = base / f"{int(at * 1000):x}-{pid:x}-{self.n:x}"
        dfd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        good = False
        try:
            os.fchmod(dfd, recovery.COPY_MODE)
            why = self._copy(fd, dfd, st.st_size, efd, until)
            if why:
                self.counts[why] += 1
                return
            meta = {"path": path, "at": at, "pid": pid, "size": st.st_size, "mode": st.st_mode & 0o7777, "uid": st.st_uid,
                    "gid": st.st_gid, "mtime_ns": st.st_mtime_ns,
                    "attrs": filecopy.packed(filecopy.read(fd))}
            with open(f"{out}.json", "x", encoding="utf-8") as f:
                os.fchmod(f.fileno(), recovery.COPY_MODE)
                json.dump(meta, f)
            good = True
        finally:
            os.close(dfd)
            if not good:
                treeops.remove(out)
        if len(self.saved) > 4096:
            self.saved.clear()
        self.saved[key] = str(out)
        s["bytes"] += st.st_size
        s["files"] += 1
        self.minute_bytes += st.st_size
        self.room -= st.st_size
        self.counts["saved"] += 1

    def _copy(self, fd: int, dfd: int, size: int, efd: int, until: float) -> str | None:
        """None si quedó entero con el sospechoso esperando; si no, por qué no."""
        from arx.modules import recovery
        try:
            fcntl.ioctl(dfd, recovery.FICLONE, fd)
        except OSError:
            if size > FILE_MAX:
                return "big"
            if not filecopy.data(fd, dfd, late=lambda: time.monotonic() > until):
                return "late"
        with self.lock:
            return "late" if self.waiting[efd][1] else None      # contestado a mitad: pudo cambiar mientras se copiaba

    def _fits(self, size: int, s: dict) -> bool:
        from arx.modules import recovery
        now = time.monotonic()
        if now - self.minute > 60 or not self.minute:
            self.minute, self.minute_bytes = now, 0
            base = top()
            os.makedirs(base, mode=0o700, exist_ok=True)
            self.room = int(recovery._disk_budget(base, recovery.settings(self.cfg)["copies_max_gb"]) * SHARE) - taken()
        return s["bytes"] + size <= PROC_BYTES and s["files"] < PROC_FILES and self.minute_bytes + size <= MINUTE_BYTES \
            and size <= self.room


# ── el guardián y `arx recover` ───────────────────────────────────────────────
def _entries():
    try:
        with os.scandir(top()) as it:
            return [(e.name, e.stat(follow_symlinks=False)) for e in it]
    except OSError:
        return []


def taken() -> int:
    return sum(st.st_size for _n, st in _entries())


def prune(now: float) -> int:
    """Fuera lo de hace más de KEEP_S, y lo que se quedó sin ficha."""
    rows = {n: st.st_mtime for n, st in _entries()}
    old = {n for n, at in rows.items() if now - at > KEEP_S
           or (not n.endswith(".json") and f"{n}.json" not in rows and now - at > ORPHAN_S)}
    for n in old:
        try:
            treeops.remove(top() / n)
        except OSError:
            pass
    return len(old)


def rows() -> dict[str, list[dict]]:
    """Lo guardado, por la ruta de cada fichero y por orden: {path: [{at, src, mode…}]}."""
    out: dict[str, list[dict]] = {}
    for n, _st in _entries():
        if n.endswith(".json"):
            m = config.read_json(top() / n, None)
            if isinstance(m, dict) and isinstance(m.get("path"), str) and isinstance(m.get("at"), (int, float)):
                out.setdefault(m["path"], []).append({**m, "src": str(top() / n.removesuffix(".json"))})
    for one in out.values():
        one.sort(key=lambda m: m["at"])
    return out


def pick(saved: list[dict], after: float, since: float) -> dict | None:
    """La de justo antes del cambio: posterior a la versión horaria (`after`) y, de las de este ataque (desde `since`), la
    primera, que las siguientes pueden ser ya de lo cambiado; si no hay, la última de antes."""
    new = [m for m in saved if m["at"] > after and os.path.isfile(m["src"])]
    return next((m for m in new if m["at"] >= since - AROUND_S), new[-1] if new else None)
