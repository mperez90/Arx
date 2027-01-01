"""Arx · gaterounds: los repasos de marcas del gate, en un hilo aparte del que contesta al núcleo (0.1.2).

El bucle del gate tiene a alguien esperando en cada evento: un exec, la apertura de un cebo. Repasar (los ficheros
sensibles, los cebos, los discos de datos, las carpetas de los scripts, las zonas y sus directorios) es leer árboles, y
lo que tarda lo pone cada sistema de ficheros. Aquí van todos, en su hilo: el bucle los pide (`ask`) y sigue contestando.

Lo que sirve un FUSE de un usuario no se toca (fusefence: se mira en la tabla de montajes, antes de entrar), y en las
zonas, ningún FUSE: ahí monta quien quiere, y una espera suya no la corta ni SIGKILL. Si aun así un paso no vuelve en
STUCK_S (un disco de red que no contesta), se dice cuál, su montaje queda fuera si es de los que pueden colgarse, y otro
hilo sigue con lo demás; el que espera, cuando vuelva, se va sin tocar nada. Con WAITING_MAX esperando, el que sigue solo
entra en los discos de la máquina, y lo dice; en cuanto vuelve uno, otra vez todo.
"""
from __future__ import annotations

import os
import threading
import time

from arx import fdwait
from arx.i18n import tr
from arx.modules import turns, vitals

PIECES = ("data", "files", "privileged", "canaries", "authorship", "memory", "zones")   # y en este orden: lo que nadie espera, primero
STUCK_S = 20.0       # un solo paso (una carpeta, una ruta) sin volver en esto
WAITING_MAX = 3      # hilos que pueden quedarse esperando a la vez: con más, el que sigue solo entra en discos locales
AGAIN_S = 300.0      # lo que dejó a un hilo esperando sin que se sepa su montaje no se vuelve a pedir en esto
IDLE_S = 5.0         # sin nada pedido, cada cuánto se mira si toca el repaso entero


class Superseded(BaseException):
    """Este hilo se quedó esperando y otro siguió con los repasos: lo que vea ya no vale. No es un error de lo que estaba
    mirando: quien recoge los de cada ruta (`except Exception`) no lo recoge, y el hilo acaba."""


class Rounds:
    """El hilo de los repasos (`arx-gate-rounds`). `g`, el Gate: sus mark_* y sus carpetas nuevas se llaman solo desde
    aquí en cuanto arranca."""

    def __init__(self, g):
        self.g = g
        self.lock = threading.Lock()
        self.asked: set[str] = set()
        self.held: dict[str, float] = {}         # repaso → hasta cuándo no se pide (dejó un hilo esperando)
        self.thread: threading.Thread | None = None
        self.waiting: list[threading.Thread] = []
        self.away: dict = {}                     # hilo que espera → (su repaso, su montaje si no es de una cuenta)
        self.local = False                       # este hilo no entra en montajes de red ni en FUSE: no queda otro después
        self.stopped = False                     # y tampoco vuelve: no hay repasos
        self.piece: str | None = None            # lo que se está repasando…
        self.path: str | None = None             # …la ruta en la que va…
        self.beat_at = 0.0                       # …y desde cuándo
        self.tops_at = 0.0                       # cuándo se miró por última vez que las raíces son las de antes
        self.first = threading.Event()           # el primer repaso, hecho
        self._first_left: set[str] = set()
        self.zones_new = False                   # hay zonas nuevas: el bucle pone al día el mapa del núcleo
        self.wake_r, self.wake_w = self._pipe()  # despierta a este hilo
        self.tell_r, self.tell_w = self._pipe()  # despierta al bucle (el primer repaso, zonas nuevas)

    @staticmethod
    def _pipe() -> tuple[int, int]:
        r, w = os.pipe()
        for fd in (r, w):
            os.set_blocking(fd, False)
        return r, w

    @staticmethod
    def _poke(fd: int) -> None:
        try:
            os.write(fd, b"x")
        except OSError:   # llena (ya está despierto) o cerrada
            pass

    @staticmethod
    def drain(fd: int) -> None:
        try:
            while os.read(fd, 4096):
                pass
        except OSError:
            pass

    # desde el bucle
    def start(self, *what: str) -> None:
        """Arranca con su primer repaso; `first` queda puesto cuando acaba (o cuando se da por colgado)."""
        self._first_left = set(what)
        with self.lock:
            self.asked |= set(what)
        self._spawn()

    def ask(self, *what: str) -> None:
        with self.lock:
            self.asked |= set(what)
        self._poke(self.wake_w)

    def took_zones(self) -> bool:
        """¿Hay zonas nuevas desde la última vez que se preguntó?"""
        new, self.zones_new = self.zones_new, False
        return new

    # desde el vigía
    def check(self, now: float | None = None) -> bool:
        """Cada segundo: si un paso no vuelve en STUCK_S (o el hilo murió), otro sigue con lo demás. True si lo hay."""
        if self.g.stop.is_set() or self.thread is None:
            return False
        now = time.monotonic() if now is None else now
        self._back()
        piece, path = self.piece, self.path
        if self.thread.is_alive():
            if piece is None or now - self.beat_at < STUCK_S:
                self.stopped = False
                return False
            if len(self.waiting) >= WAITING_MAX:
                if not self.stopped:
                    self.stopped = True
                    self._say_less("rounds_stopped", path or piece)
                turns.mark("rounds")          # ya está dicho, y por qué: su edad no es otro aviso
                return False
            self.waiting.append(self.thread)
            self._say(piece, path, now)
            if len(self.waiting) >= WAITING_MAX:
                self._say_less("rounds_local", path or piece)
        self.stopped = False
        with self.lock:
            if piece is not None:
                self.asked.add(piece)
        return self._spawn()

    @property
    def state(self) -> str:
        """«stopped», no hay repasos; «local», solo de los discos de la máquina; vacío, todos."""
        return "stopped" if self.stopped else "local" if len(self.waiting) >= WAITING_MAX else ""

    def _back(self) -> None:
        """Los que esperaban y ya volvieron: su montaje contesta otra vez, y se le ponen sus marcas."""
        from arx.modules import fusefence
        for t in [t for t in self.waiting if not t.is_alive()]:
            piece, mount = self.away.pop(t, (None, None))
            if mount is not None:
                fusefence.forget_hung(mount["point"], mount.get("dev"))
                self.ask(piece)
        self.waiting = [t for t in self.waiting if t.is_alive()]

    def _spawn(self) -> bool:
        self.piece = None
        t = threading.Thread(target=self._run, name="arx-gate-rounds", daemon=True)
        old, self.thread = self.thread, t     # antes de arrancar: el de antes deja de ser el bueno en este instante
        try:
            t.start()
        except RuntimeError as e:             # sin hilos (TasksMax): el vigía lo intenta en el segundo siguiente
            self.thread = old if old is not None else t
            vitals.swallowed("gaterounds.Rounds._spawn", e)
            turns.failed("rounds", e)
            return False
        turns.essential("rounds", t)
        return True

    def _say(self, piece: str, path: str | None, now: float) -> None:
        """Un paso que no vuelve: se dice una vez, y su montaje (si es FUSE o de red) queda fuera de los siguientes."""
        from arx.modules import fusefence
        mount = fusefence.mount_for(path) if path else None
        fenced = mount is not None and mount.get("point") != "/" and fusefence.markable(mount)
        if fenced:
            fusefence.note_hung(mount["point"], dev=mount.get("dev"))
            if not fusefence.is_fuse(mount) or fusefence.owner_of(mount) == 0:
                self.away[self.thread] = (piece, mount)
        else:
            self.held[piece] = now + AGAIN_S
        g = self.g
        g.counts["rounds_stuck"] += 1
        what = path or piece
        g._not_marked(what, tr("the file system does not answer"))
        print(tr("⚠ gate: a file system does not answer ({path}); the gate goes on deciding and looks at the rest",
                 path=what), flush=True)
        g.queue.append({"at": time.time(), "action": "rounds_stuck", "path": str(what),
                        "mount": mount.get("point") if fenced else None, "fstype": (mount or {}).get("fstype")})
        g.written.set()

    def _say_less(self, action: str, path) -> None:
        """Se repasa menos de lo que se debe: una vez, y queda en el estado."""
        n = len(self.waiting) + self.stopped
        print(tr("⚠ gate: {n} file systems do not answer; until one does, the gate looks after no marks", n=n)
              if self.stopped else
              tr("⚠ gate: {n} file systems do not answer; until one does, the gate looks after the marks of the disks of "
                 "this machine only", n=n), flush=True)
        self.g.queue.append({"at": time.time(), "action": action, "n": n, "path": str(path)})
        self.g.written.set()

    # en el hilo
    def _where_not(self, piece: str):
        """Los montajes en los que no entra este hilo en ese repaso (fusefence.keep_out)."""
        from arx.modules import fusefence
        if self.local:
            return fusefence.markable
        return self._in_a_zone if piece in ("memory", "zones", "new") else None

    def _in_a_zone(self, mount: dict) -> bool:
        """Un FUSE, salvo el que tiene dentro una carpeta que se añadió a las zonas: esa se eligió."""
        from arx.modules import fusefence
        return fusefence.is_fuse(mount) and not any(fusefence.under(d, mount["point"]) for d in self.g.chosen_dirs())

    def _reach(self) -> None:
        """¿Hasta dónde llega este hilo? Al volver a llegar a todo, se repasa todo."""
        local = len(self.waiting) >= WAITING_MAX
        if self.local and not local:
            self.ask(*PIECES)
        self.local = local

    def beat(self, path=None) -> None:
        """Un paso más, y dónde. En el hilo que dejó de ser el bueno, Superseded: no sigue."""
        me = threading.current_thread()
        if me is self.thread:
            self.path, self.beat_at = (None if path is None else str(path)), time.monotonic()
            turns.mark("rounds")              # un árbol grande lleva su tiempo: cada paso cuenta
        elif me in self.waiting:
            raise Superseded()

    def _run(self) -> None:
        g, me = self.g, threading.current_thread()
        while self.thread is me and not g.stop.is_set():
            self._reach()
            fds = [f for f in (self.wake_r, g.dirwatch_fd) if f >= 0]
            try:
                ready = fdwait.wait(fds, (), 0.0 if self.asked else 0.5 if g.rewalk_due else IDLE_S)[0]
            except (OSError, ValueError) as e:   # el gate suelta sus grupos; si no es eso, deja de dar vueltas y se dice
                if g.stop.wait(0.2):
                    return
                turns.failed("rounds", e)
                continue
            self.drain(self.wake_r)
            if g.dirwatch_fd >= 0 and g.dirwatch_fd in ready and not self._do("new", g._dirwatch_read):
                return
            with self.lock:
                todo, self.asked = self.asked, set()
            for piece in PIECES:
                if piece in todo and self.held.get(piece, 0.0) <= time.monotonic() \
                        and not self._do(piece, self._round_of(piece)):
                    return
            turns.mark("rounds")
            now = time.monotonic()
            if self.held.get("zones", 0.0) > now:
                continue
            if g.tops and now - self.tops_at >= IDLE_S:
                self.tops_at = now
                if not self._do("zones", g.look_at_tops):
                    return
            if g._walk_due() and not self._do("zones", g._walk_dirs):
                return

    def _round_of(self, piece: str):
        g = self.g
        return {"data": g.mark_data, "files": g.mark_files, "canaries": g.mark_canaries, "zones": g.mark_zones,
                "memory": lambda: g.mark_zones(tree=False),
                "privileged": g.mark_privileged, "authorship": lambda: g.authorship is not None and g.authorship.sync()}[piece]

    def _do(self, piece: str, fn) -> bool:
        """Un repaso. False si, mientras tanto, otro hilo siguió por este (o el gate se va)."""
        from arx.modules import fusefence
        g, me = self.g, threading.current_thread()
        zones, tops = g.zones, g.top_ids
        self.path, self.beat_at, self.piece = None, time.monotonic(), piece
        fusefence.keep_out(self._where_not(piece))
        try:
            fn()
        except Superseded:
            return False
        except Exception as e:  # noqa: BLE001 - un repaso que falla no para los demás: se cuenta y se repite
            vitals.counted("gaterounds.Rounds._do", e)
            g.counts["path_errors"] += 1
        if self.thread is not me or g.stop.is_set():
            return False
        tell = g.zones is not zones or g.top_ids != tops
        if tell:
            self.zones_new = True
        self.piece = None                        # con lo que encontró ya apuntado: quien lo vea libre, lo ve
        if piece in self._first_left:
            self._first_left.discard(piece)
            if not self._first_left:
                self.first.set()
                tell = True
        if tell:
            self._poke(self.tell_w)
        return True

    def close(self, wait: float = 0.3) -> None:
        """El gate se va: el hilo que esté entre pasos acaba ya; al que espera a un disco no se le espera."""
        self._poke(self.wake_w)
        t = self.thread
        if t is not None and t is not threading.current_thread() and t.is_alive():
            t.join(wait)
        if t is None or not t.is_alive():
            for fd in (self.wake_r, self.wake_w, self.tell_r, self.tell_w):
                try:
                    os.close(fd)
                except OSError:
                    pass
            self.wake_r = self.wake_w = self.tell_r = self.tell_w = -1
