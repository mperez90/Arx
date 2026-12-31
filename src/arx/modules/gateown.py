"""Arx · gateown — lo que abre el propio gate, contestado también con su bucle ocupado (0.1.3).

Con una ventana de cuenta abierta, el gate recibe un permiso por cada apertura en las carpetas de los scripts de los
servicios (opwrites); con un sospechoso de cifrar, en las carpetas de datos donde anda (firstcopy). Los contesta su
bucle, que también hace otras cosas entre lectura y lectura: si una de ellas abre un fichero de esas carpetas (o espera a
un hilo suyo que lo abre), la respuesta la tiene que dar el mismo que la espera.

Mientras hay marcas de esas, un hilo mira cada LOOK_S si el bucle lleva AWAY_S sin volver a su cola con avisos en ella
(STUCK_S las dos cosas con un sospechoso, que cada apertura suya espera poco): los lee, contesta «permitir» a los del
propio gate, como hace el bucle, y deja los demás, en su orden, para la vuelta siguiente.
Este hilo no abre nada, y sin marcas no existe.
"""
from __future__ import annotations

import errno
import os
import select
import threading
import time

from arx.modules import fanfd, vitals

LOOK_S = 0.1
AWAY_S = 0.3
STUCK_S = 0.03
LATE_MAX = 8192        # avisos apartados: cada uno lleva un descriptor. Con más, se quedan en la cola del núcleo


class Own:
    def __init__(self, gate, parse, permission: int):
        self.gate, self.parse, self.permission = gate, parse, permission
        self.lock = threading.Lock()       # nunca se abre un fichero con él cogido
        self.late: list[tuple] = []        # (máscara, descriptor, pid) leídos aquí, para el bucle
        self.away: float | None = None     # desde cuándo está el bucle fuera de su cola; None: esperando en ella
        self.wanted = 0.0                  # hasta cuándo hace falta aunque aún no haya marcas (se están poniendo)
        self.thread: threading.Thread | None = None

    # el bucle
    def enter(self) -> list[tuple]:
        """Al volver a la cola: lo apartado, que va antes que lo que quede en ella. Sin nada, el bucle espera en ella."""
        with self.lock:
            late, self.late = self.late, []
            self.away = time.monotonic() if late else None
            return late

    def leave(self) -> None:
        self.away = time.monotonic()

    def read(self) -> tuple[bytes, bool]:
        """Los avisos que hay en la cola. El descriptor del grupo espera si no hay ninguno, y el hilo pudo llevárselos
        después de que el bucle los viera: entonces, nada (están apartados, para la vuelta siguiente)."""
        with self.lock:
            fd = self.gate.fd
            while fd >= 0 and select.select([fd], [], [], 0)[0]:
                data, emptied = fanfd.read(fd)
                if data or emptied:                    # si no, uno de un fichero que no se puede abrir: detrás puede haber más
                    return data, emptied
            return b"", False

    def settle(self, tracker) -> None:
        """Fin de un lote: el rastreador sigue ocupado si mientras tanto se apartó algo."""
        with self.lock:
            tracker.busy = bool(self.late)

    # el hilo
    def start(self, for_s: float = 30.0) -> None:
        """Antes de poner una marca: que ya esté en marcha."""
        with self.lock:
            self.wanted = max(self.wanted, time.monotonic() + for_s)
            if self.thread is not None:
                return
            self.thread = threading.Thread(target=self._run, name="arx-gateown", daemon=True)
            try:
                self.thread.start()
            except RuntimeError as err:
                self.thread = None
                vitals.swallowed("gateown.Own.start", err)

    def close(self) -> int:
        """El gate suelta el grupo: lo apartado, contestado. Devuelve el descriptor del grupo, que ya no es de nadie más."""
        with self.lock:
            late, self.late = self.late, []
            for mask, efd, _pid in late:
                if efd < 0:
                    continue
                try:
                    if mask & self.permission:
                        self.gate._reply(efd, True)
                except Exception as err:  # noqa: BLE001 - soltar el grupo contesta igual
                    vitals.swallowed("gateown.Own.close", err)
                finally:
                    os.close(efd)
            fd, self.gate.fd = self.gate.fd, -1
            return fd

    def _suspect(self) -> bool:
        first = self.gate.first
        return first is not None and bool(first.dirs)

    def _needed(self) -> bool:
        tracker = self.gate.authorship
        return self.gate.fd >= 0 and (bool(tracker is not None and tracker.marked) or self._suspect()
                                      or time.monotonic() < self.wanted)

    def _run(self) -> None:
        while True:
            pause = LOOK_S
            try:
                with self.lock:
                    if not self._needed():
                        self.thread = None
                        return
                self.look()
                pause = STUCK_S if self._suspect() else LOOK_S
            except Exception as err:  # noqa: BLE001 - una vuelta que falla no quita la siguiente
                vitals.swallowed("gateown.Own.look", err)
            time.sleep(pause)

    def look(self) -> int:
        """Una mirada. Devuelve cuántos avisos propios contestó."""
        answered = 0
        with self.lock:
            fd, away = self.gate.fd, self.away
            if fd < 0 or away is None or time.monotonic() - away < (STUCK_S if self._suspect() else AWAY_S) or len(self.late) >= LATE_MAX:
                return 0
            if not select.select([fd], [], [], 0)[0]:
                return 0
            tracker = self.gate.authorship
            busy = tracker is not None and tracker.busy
            if tracker is not None:
                tracker.busy = True        # antes de leer: opwrites.Tracker.settled mira la cola y después esto
            try:
                data, _emptied = fanfd.read(fd)
                for mask, efd, pid in self.parse(data):
                    if efd < 0 or pid != self.gate.pid:
                        self.late.append((mask, efd, pid))
                        continue
                    try:
                        if mask & self.permission:
                            self.gate._reply(efd, True)
                            answered += 1
                    finally:
                        os.close(efd)
            except OSError as err:
                if err.errno not in (errno.EAGAIN, errno.EINTR):
                    raise
            finally:
                if tracker is not None:
                    tracker.busy = busy or bool(self.late)
        return answered
