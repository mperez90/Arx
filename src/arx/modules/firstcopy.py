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

import collections
import contextlib
import fcntl
import json
import mmap
import os
import queue
import stat
import threading
import time

from arx import config
from arx.modules import filecopy, treeops

DIR = "first"
WAIT_S = 0.25                    # lo más que espera una apertura
READER_S, DESTROYER_S = 15.0, 120.0   # lo que dura la sospecha desde lo último que hizo: leer un cebo, destruir un documento
GOING_MAX, GOING_WAIT_S, GOING_S = 256, 0.025, 30.0   # borrados por guardar a la vez; lo que espera el que borra; copiar uno
HELD_MAX = 128 << 20              # lo apartado a la vez de ficheros a los que les quitan contenido (cut)
DIRS_MAX, READER_DIRS = 32, 4    # carpetas marcadas a la vez por sospechoso, y por quien solo leyó un cebo
SUSPECTS_MAX = 64
FILE_MAX = 64 << 20              # sin reflink; con él, el tope es el de cada proceso (PROC_BYTES)
PROC_BYTES, PROC_FILES = 512 << 20, 5000         # por proceso
MINUTE_BYTES = 1 << 30                           # entre todos, por minuto
SHARE = 0.10                     # del presupuesto de las copias
KEEP_S = 7 * 86400
AROUND_S = 20.0                  # lo guardado antes de lo primero que se vio destruido, del mismo ataque
ORPHAN_S = 600                   # un fichero sin su ficha (el gate se cortó entre los dos)
QUEUE_MAX = 32
ENDS_MAX = 4096                   # de cuántas rutas se recuerda si se pudieron guardar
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

    def __init__(self, libc, fd: int, reply, intent, cfg=None, avoid=lambda: (), marking=lambda: None):
        self.libc, self.fd, self.reply, self.intent = libc, fd, reply, intent
        self.cfg, self.avoid = cfg, avoid        # avoid(): donde el grupo ya tiene otras marcas
        self.marking = marking                   # antes de marcar: quien contesta lo propio con el bucle ocupado (gateown)
        self.roots: list[str] = []               # las carpetas de datos (Gate.mark_data)
        self.suspects: dict[int, dict] = {}      # pid → {start, reads, dirs, at, bytes, files}
        self.parents: dict[tuple, dict] = {}     # (padre, programa) → el sospechoso
        self.dirs: set[str] = set()              # carpetas marcadas
        self.last = float("-inf")                # cuándo se quitó la última marca: puede quedar algo suyo en la cola
        self.waiting: dict[int, list] = {}       # descriptor del evento → [plazo, ¿contestado ya, sin esperar al hilo?]
        self.saved: dict[tuple, str] = {}        # (dev, ino, tamaño, fecha) → dónde se guardó (la poda lo quita)
        self.ends: collections.OrderedDict = collections.OrderedDict()     # ruta → (cuándo, dónde quedó o None si no se pudo)
        self.counts = {"saved": 0, "late": 0, "full": 0, "big": 0, "error": 0}
        self.lock = threading.RLock()             # el bucle, el hilo de guardar y el de la ráfaga (rushguard)
        self.jobs: queue.Queue = queue.Queue()
        self.held = 0                            # bytes apartados por `cut`, aún sin guardar
        self.thread = None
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
            with contextlib.suppress(RuntimeError):   # sin hilo, solo esta carpeta
                self._put(("near", pid, start, os.path.dirname(path)))

    def burst(self, pid: int, start, path: str | None, now: float | None = None) -> dict | None:
        """Va deprisa por documentos anteriores a él (rushguard.BurstGate): lo que abra para escribir en la carpeta de `path`
        se guarda antes; lo que solo lea, no espera."""
        s = self._suspect(pid, start, False, now, wide=True)
        if path is not None:
            self._mark(s, os.path.dirname(path))
        return s

    def was(self, path: str) -> str | None:
        """Lo que se guardó de `path` antes de que lo tocara quien ahora está bajo sospecha."""
        with self.lock:
            return next((s["was"][path] for s in self.suspects.values() if path in s["was"]), None)

    def kept(self, path: str, at: int) -> bool | None:
        """¿Se guardó `path` cuando se fue a tocar, hacia `at` (ns)? None: no se sabe, o aún está en ello."""
        with self.lock:
            when, out = self.ends.get(path, (0, None))
        return None if when < at - AROUND_S * 10**9 else out is not None

    def _end(self, path: str, out: str | None) -> None:
        """Cómo acabó el intento de guardar `path`. Vale el primero: lo que venga justo después ya no es el original."""
        now = time.time_ns()
        with self.lock:
            if now - self.ends.get(path, (0, None))[0] > AROUND_S * 10**9:
                self.ends[path] = now, out
                self.ends.move_to_end(path)
                while len(self.ends) > ENDS_MAX:
                    self.ends.popitem(last=False)

    def going(self, fd: int, path: str, pid: int, s: dict) -> bool:
        ok = self._going(fd, path, pid, s)
        if not ok:
            self._end(path, None)
        return ok

    def _going(self, fd: int, path: str, pid: int, s: dict) -> bool:
        """Lo abierto en `fd` está a punto de irse de su carpeta: se guarda (y se cierra) en cuanto se pueda, que abierto no
        se pierde. False si hay ya demasiados esperando."""
        until = time.monotonic() + GOING_WAIT_S
        while self.jobs.qsize() >= GOING_MAX:
            if time.monotonic() > until:
                self.counts["late"] += 1
                return False
            time.sleep(0.001)
        try:
            self._put(("going", fd, path, pid, s, os.fstat(fd), None))
        except RuntimeError:                     # sin hilo que lo guarde (falta memoria): sigue siendo de quien llama
            self.counts["error"] += 1
            return False
        return True

    def cut(self, fd: int, path: str, pid: int, s: dict, until: float) -> bool:
        ok = self._cut(fd, path, pid, s, until)
        if not ok:
            self._end(path, None)
        return ok

    def _cut(self, fd: int, path: str, pid: int, s: dict, until: float) -> bool:
        """A lo abierto en `fd` le van a quitar contenido, y quien lo pide espera con el fichero cogido: se aparta entero antes
        de `until` y se guarda después. Se lee por mmap (en XFS leerlo de otra forma esperaría a quien lo tiene) y lo escribe
        el núcleo: si aun así mengua a mitad, es un error de write, no una señal."""
        st = os.fstat(fd)
        if not st.st_size:
            self._end(path, "")
            return True
        with self.lock:
            if st.st_size > FILE_MAX or self.held + st.st_size > HELD_MAX:
                self.counts["big" if st.st_size > FILE_MAX else "late"] += 1
                return False
            self.held += st.st_size
        apart, given = None, False
        try:
            try:
                apart = os.open(top(), os.O_TMPFILE | os.O_RDWR | os.O_CLOEXEC, 0o600)
            except OSError:                      # un sistema de ficheros sin O_TMPFILE
                apart = os.memfd_create("arx-first", os.MFD_CLOEXEC)
            with mmap.mmap(fd, st.st_size, prot=mmap.PROT_READ) as m, memoryview(m) as view:
                at = 0
                while at < st.st_size:
                    if time.monotonic() > until:
                        self.counts["late"] += 1
                        return False
                    at += os.write(apart, view[at:at + (1 << 20)])
            if os.fstat(fd).st_size == st.st_size:
                self._put(("going", apart, path, pid, s, st, filecopy.read(fd)))
                given = True
        except RuntimeError:                     # sin hilo que lo guarde
            self.counts["error"] += 1
        finally:
            if not given:                        # entregado, lo cierra y lo descuenta el hilo
                if apart is not None:
                    os.close(apart)
                with self.lock:
                    self.held -= st.st_size
        return given

    def _suspect(self, pid: int, start, reads: bool, now: float | None, wide: bool = False) -> dict | None:
        with self.lock:
            return self._suspect_locked(pid, start, reads, now, wide)

    def _suspect_locked(self, pid: int, start, reads: bool, now: float | None, wide: bool) -> dict | None:
        now = time.monotonic() if now is None else now
        if start is None or not self.on():
            return None
        s = self.suspects.get(pid)
        if s is None or s["start"] != start:
            if len(self.suspects) >= SUSPECTS_MAX:
                self.suspects.pop(min(self.suspects, key=lambda k: self.suspects[k]["at"]), None)
            s = self.suspects[pid] = {"start": start, "reads": False, "wide": False, "dirs": [], "at": now, "bytes": 0, "files": 0,
                                      "was": {}}
        s["reads"], s["at"] = s["reads"] or reads, now
        s["wide"] = s["wide"] or reads or wide
        if reads or wide:
            parent = _parent_of(pid)
            if parent > 1:
                self.parents[(parent, _exe(pid))] = s
        return s

    def on(self) -> bool:
        from arx.modules import recovery
        return bool(recovery.settings(self.cfg)["enabled"])

    def _mark(self, s: dict | None, d: str) -> None:
        if s is None or self._theirs(d) or not any(d == r or d.startswith(r.rstrip("/") + "/") for r in self.roots):
            return
        self.marking()
        with self.lock:
            if d in s["dirs"]:
                return
            if d not in self.dirs and self.libc.fanotify_mark(self.fd, FAN_MARK_ADD | FAN_MARK_ONLYDIR, MASK, AT_FDCWD,
                                                              os.fsencode(d)) != 0:
                return
            self.dirs.add(d)
            s["dirs"] = [*s["dirs"], d][-(DIRS_MAX if s["wide"] else READER_DIRS):]
            self._sweep()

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
        try:
            self._put(("open", efd, pid, s))
        except RuntimeError:                     # sin hilo que lo guarde: la contesta el bucle, como cualquiera
            self.counts["error"] += 1
            with self.lock:
                del self.waiting[efd]
            return False
        return True

    def _sibling(self, pid: int) -> dict | None:
        if not self.parents:
            return None
        return self.parents.get((_parent_of(pid), _exe(pid)))

    def _put(self, job) -> None:
        """Primero el hilo, y luego el encargo: sin hilo (RuntimeError) no hay encargo, y lo abierto sigue siendo de quien
        llama."""
        with self.lock:
            if self.thread is None or not self.thread.is_alive():
                thread = threading.Thread(target=self._work, name="arx-gate-first", daemon=True)
                thread.start()
                self.thread = thread
        self.jobs.put(job)

    def tick(self, now: float | None = None) -> None:
        """Contesta lo que pasó de su plazo y quita las marcas de quien ya no es sospechoso."""
        now = time.monotonic() if now is None else now
        with self.lock:
            for efd, w in self.waiting.items():
                if not w[1] and now > w[0]:
                    w[1] = True
                    self.counts["late"] += 1
                    self.reply(efd, True)
            for pid in [p for p, s in self.suspects.items() if now - s["at"] > (DESTROYER_S if s["wide"] else READER_S)]:
                gone = self.suspects.pop(pid)
                self.parents = {k: s for k, s in self.parents.items() if s is not gone}
            self._sweep()

    def close(self) -> None:
        """El gate suelta el grupo: contestado lo que esperaba, y nada más que guardar."""
        self.suspects, self.parents = {}, {}
        self.tick(float("inf"))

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
                    elif job[0] == "going":
                        fd, path, pid, s, st, attrs = job[1:]
                        self._save(fd, st, path, pid, s, None, time.monotonic() + GOING_S, attrs)
                finally:
                    if job[0] == "open":
                        self._done(job[1])
                    elif job[0] == "going":
                        os.close(job[1])
                        if job[6] is not None:   # lo que apartó `cut`
                            with self.lock:
                                self.held -= job[5].st_size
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

    def _save(self, fd: int, st, path: str, pid: int, s: dict, efd: int | None, until: float,
              attrs=None) -> None:
        try:
            self._save_now(fd, st, path, pid, s, efd, until, attrs)
        except Exception:
            self._end(path, None)
            raise

    def _save_now(self, fd: int, st, path: str, pid: int, s: dict, efd: int | None, until: float, attrs) -> None:
        from arx.modules import custody, ransomware, recovery
        if path.startswith(str(config.state_dir()) + "/") or custody.covers(path, real=True):
            return
        key = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)
        if key in self.saved and os.path.lexists(self.saved[key]):
            self._end(path, self.saved[key])
            s["was"].setdefault(path, self.saved[key])
            return
        if ransomware.destroyed_head(path, os.pread(fd, ransomware.HEAD_BYTES, 0)) is True:
            return                               # ya no es el original
        if not self._fits(st.st_size, s):
            self.counts["full"] += 1
            self._end(path, None)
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
                self._end(path, None)
                return
            meta = {"path": path, "at": at, "pid": pid, "size": st.st_size, "mode": st.st_mode & 0o7777, "uid": st.st_uid,
                    "gid": st.st_gid, "mtime_ns": st.st_mtime_ns,
                    "attrs": filecopy.packed(filecopy.read(fd) if attrs is None else attrs)}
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
        self._end(path, str(out))
        s["was"].setdefault(path, str(out))      # lo primero que guardó de él: lo de antes de tocarlo
        s["bytes"] += st.st_size
        s["files"] += 1
        self.minute_bytes += st.st_size
        self.room -= st.st_size
        self.counts["saved"] += 1

    def _copy(self, fd: int, dfd: int, size: int, efd: int | None, until: float) -> str | None:
        """None si quedó entero con el sospechoso esperando; si no, por qué no."""
        from arx.modules import recovery
        try:
            fcntl.ioctl(dfd, recovery.FICLONE, fd)
        except OSError:
            if size > FILE_MAX:
                return "big"
            if not filecopy.data(fd, dfd, late=lambda: time.monotonic() > until):
                return "late"
        if efd is None:                          # abierto y ya fuera de su carpeta: nadie espera
            return None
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
