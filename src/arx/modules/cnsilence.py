"""Arx · cnsilence — ¿sigue contando el núcleo los procesos que nacen? (0.1.2)

Arx sabe de cada proceso por el conector del núcleo, con dos lectores: el de los exec (`execwatch`) y el de las credenciales
(`privwatch`). Un lector al que no le llega nada no sabe si es que no nace nadie o que no se lo cuentan. Aquí se comprueba:

  · con BEAT_S sin avisos se mira el último pid que dio el núcleo (/proc/loadavg). Si es el de antes, no nació nadie;
  · si es otro, el lector crea un hilo suyo: el núcleo avisa de él antes de que `start` vuelva. Si el aviso llega, oye (lo de
    antes fue un fork que no llegó a completarse, que gasta un pid);
  · si no llega, se piden los avisos otra vez, cada vez con más insistencia y con una conexión nueva, hasta que vuelven;
    mientras tanto se repasa en /proc lo que nació desde el último, y se dice una vez por episodio.

Con el lector oyendo, un proceso vivo de cuyo nacimiento no llegó aviso se ve porque no está en el libro (`born.missed`)
cuando ya se leyó todo lo que había en la cola: se juzga en ese momento, y se dice (`Unseen`).
"""
from __future__ import annotations

import os
import select
import threading
import time

from arx.i18n import tr

BEAT_S = 5.0
TRIES_S = (0.2, 0.3, 0.5)     # las veces que un lector se prueba, y lo que espera cada una (sin memoria libre, un aviso se pierde)
LOOK_S = 15.0                 # cada cuánto se busca en /proc lo que nació sin aviso
LOOK_SHARE = 100              # y como mucho una centésima parte del tiempo, si hay tantos procesos que mirar cuesta
SETTLE_S = 1.0                # entre que un proceso se ve en /proc y su aviso sale
EPISODE_S = 600.0             # lo que vuelve a pasar antes de esto es el mismo episodio
ASK_MAX = 1 << 16             # veces que se piden los avisos de una vez, como mucho
NAMES = 5
INIT_PID_NS = 0xEFFFFFFC      # el espacio de pids del sistema: solo a ese le cuenta el núcleo los nacimientos

_lock = threading.Lock()
_tries = [0]                  # los hilos que crearon los lectores para probarse: gastan pid, y no son de nadie más
_ep: dict = {}
_un: dict = {}


def reset() -> None:
    with _lock:
        _ep.clear()
        _un.clear()


def clock() -> float:
    """Segundos desde el arranque, contando la suspensión: el reloj con el que /proc dice cuándo nació cada proceso."""
    boot = getattr(time, "CLOCK_BOOTTIME", None)
    return time.monotonic() if boot is None else time.clock_gettime(boot)


def last_pid() -> int | None:
    """El último pid que dio el núcleo (también a un hilo), o None si no se sabe."""
    try:
        with open("/proc/loadavg", encoding="ascii", newline="\n") as f:
            return int(f.read().split()[4])
    except (OSError, ValueError, IndexError):
        return None


def given() -> int | None:
    """Los pids que el núcleo ha dado, sin contar los de las pruebas de los lectores: si no cambia, no nació nadie."""
    pid = last_pid()
    return None if pid is None else pid - _tries[0]


def _pid_max() -> int:
    try:
        with open("/proc/sys/kernel/pid_max", encoding="ascii", newline="\n") as f:
            return max(1, int(f.read()))
    except (OSError, ValueError):
        return 1 << 22


def _told_here() -> bool:
    """¿Le cuenta este núcleo los procesos a Arx? No, por diseño, desde otro espacio de pids que el del sistema ni si se
    compiló sin esos avisos."""
    try:
        if os.stat("/proc/self/ns/pid").st_ino != INIT_PID_NS:
            return False
        with open("/proc/net/connector", encoding="ascii", errors="replace", newline="\n") as f:
            return "cn_proc" in f.read()
    except OSError:
        return True


def _waiting(sock, seconds: float = 0.0) -> bool:
    """¿Hay algo que leer (o un error que recoger) en esa conexión?"""
    p = select.poll()
    p.register(sock, select.POLLIN)
    return bool(p.poll(seconds * 1000))


class Ear:
    """El oído de un lector. `ask(sock, veces)`: pide los avisos por esa conexión; `subscribe()`: una nueva, ya pedidos;
    `review(desde)`: repasa lo que nació desde ese instante (`clock`) y devuelve cuántos seguían vivos."""

    def __init__(self, name: str, ask, subscribe, review):
        self.name, self.ask, self.subscribe, self.review = name, ask, subscribe, review
        self.at = self.checked = self.noted = clock()   # el último aviso, la última comprobación y cuándo se leyó `pid`
        self.pid = given()                   # hasta dónde se sabe que oía
        self.ever = False                    # ¿le llegó algún aviso?
        self.deaf = False
        self.asks = 1

    def heard(self) -> None:
        """Llegó algo (o el núcleo dijo que tiró avisos: también es oír)."""
        self.at = clock()
        self.ever = True
        if self.deaf:
            self._back()
        if self.at - self.noted >= BEAT_S:
            self.pid, self.noted = given(), self.at

    def quiet(self, sock):
        """No llegó nada en un rato. Devuelve la conexión por la que seguir: la misma, o una nueva."""
        now = clock()
        if now - max(self.at, self.checked) < BEAT_S * 0.9:
            return sock
        self.checked = now
        pid = given()
        if not self.deaf:
            if pid is None or pid == self.pid:
                return sock
            if self._answers(sock) or not (self.ever or _told_here()):
                self.pid = pid
                return sock
            self._lost()
        elif pid != self.pid:
            self.pid = pid
            self._check()
        try:
            self.ask(sock, self.asks)
            if self._answers(sock):
                return sock
        except OSError:
            pass
        self.asks = min(self.asks * 16, ASK_MAX)
        try:
            new = self.subscribe()
        except (OSError, AttributeError):
            return sock
        try:
            sock.close()
        except OSError:
            pass
        return new

    def _answers(self, sock) -> bool:
        """¿Le llega el nacimiento de un hilo suyo? Sin sitio para crearlo no se puede saber, y se da por bueno."""
        for wait in TRIES_S:
            try:
                threading.Thread(target=int, name="arx-cn-probe", daemon=True).start()
            except RuntimeError:
                return True
            with _lock:
                _tries[0] += 1
            if _waiting(sock, wait):
                return True
        return False

    def _lost(self) -> None:
        with _lock:
            self.deaf = True
            if not _ep or (_ep["until"] is not None and clock() - _ep["until"] > EPISODE_S):
                _ep.clear()
                _ep.update(since=self.at, wall=time.time() - (clock() - self.at), pid=self.pid, born=0, checked=0, times=0,
                           readers=[], deaf=set())
            _ep["times"] += 1
            _ep["until"] = None
            _ep["deaf"].add(self.name)
            if self.name not in _ep["readers"]:
                _ep["readers"].append(self.name)
        self._check()

    def _back(self) -> None:
        self.deaf, self.asks = False, 1
        with _lock:
            _ep["deaf"].discard(self.name)
            if not _ep["deaf"]:
                _ep["until"] = clock()
        self._check()

    def _check(self) -> None:
        """Lo que nació desde el último aviso, repasado: al darse cuenta, mientras dure y al volver a oír."""
        n, pid = self.review(_ep["since"]), given()
        with _lock:
            _ep["checked"] = max(_ep["checked"], int(n or 0))
            if pid is not None and _ep["pid"] is not None:
                _ep["born"] = max(_ep["born"], (pid - _ep["pid"]) % _pid_max())
            _ep["new"] = True


class Unseen:
    """Lo que vive y nació sin aviso, con el lector oyendo."""

    def __init__(self):
        self.at, self.every, self.pid = time.monotonic(), LOOK_S, None
        self.found: dict[int, int] = {}
        self.told: dict[int, int] = {}

    def look(self, sock) -> list[int]:
        """Los pids que se acaban de confirmar (cada proceso, una vez)."""
        from arx.modules import born
        now = time.monotonic()
        if self.found:
            if now - self.at < SETTLE_S or _waiting(sock):   # lo que falta puede estar aún en la cola
                return []
            again, first = born.missed(), self.found
            self.found = {}
            out = sorted(p for p, start in first.items() if again.get(p) == start)
            self.told.update({p: first[p] for p in out})
            _note(out)
            return out
        if now - self.at < self.every:
            return []
        self.at, pid = now, given()
        if pid is not None and pid == self.pid:   # no nació nadie desde la vez anterior
            return []
        self.pid = pid
        missed = born.missed()
        self.told = {p: s for p, s in self.told.items() if missed.get(p) == s}
        self.found = {p: s for p, s in missed.items() if p not in self.told}
        self.every = max(LOOK_S, LOOK_SHARE * (time.monotonic() - now))
        return []


def _note(pids: list[int]) -> None:
    if not pids:
        return
    names = []
    for pid in pids[:NAMES]:
        try:
            names.append(f"{os.readlink(f'/proc/{pid}/exe')} (pid {pid})")
        except OSError:
            names.append(f"pid {pid}")
    with _lock:
        if not _un or clock() - _un["last"] > EPISODE_S:
            _un.clear()
            _un.update(wall=time.time(), n=0, names=[])
        _un["last"] = clock()
        _un["n"] += len(pids)
        _un["names"] = (_un["names"] + names)[:NAMES]
        _un["new"] = True


def findings() -> list[dict]:
    """Para el barrido: el episodio de silencio abierto o recién cerrado, y lo que nació sin aviso."""
    from arx import redact
    with _lock:
        ep = {k: v for k, v in _ep.items() if k != "deaf"} if _ep and (_ep.pop("new", False) or _ep["until"] is None) else None
        un = dict(_un) if _un.pop("new", False) else None
    out = []
    if ep:
        at = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(ep["wall"]))
        if ep["until"] is None:
            detail = tr("the kernel has not told Arx about new processes since {at} UTC; Arx keeps asking for it", at=at)
        else:
            detail = tr("the kernel did not tell Arx about new processes for {s} s, from {at} UTC; it does again",
                        s=round(ep["until"] - ep["since"]), at=at)
        detail += " · " + tr("{n} pid(s) given meanwhile (threads count); the {m} process(es) still running were checked",
                             n=ep["born"], m=ep["checked"])
        out.append({"sev": "high", "kind": "sensor_loss", "fp_key": f"sensor_loss|proc-connector|{int(ep['wall'])}",
                    "detail": detail,
                    "why": tr("only root can ask the kernel to stop telling about processes, and a server has no use for it: "
                              "look at what ran at that time"),
                    "target": {"readers": ep["readers"], "times": ep["times"], "born": ep["born"], "checked": ep["checked"]}})
    if un:
        out.append({"sev": "med", "kind": "sensor_loss", "fp_key": f"sensor_loss|proc-unseen|{int(un['wall'])}",
                    "detail": tr("{n} process(es) started without the kernel telling Arx, and were checked when found: {names}",
                                 n=un["n"], names=redact.printable(", ".join(un["names"]))[:600]),
                    "why": tr("the kernel tells about every process that starts: one it did not tell about is worth a look"),
                    "target": {"born": un["n"]}})
    return out


def silent_s() -> float | None:
    """Cuánto lleva algún lector sin oír, o None si oyen todos."""
    with _lock:
        return clock() - _ep["since"] if _ep and _ep["until"] is None else None


def status() -> dict:
    with _lock:
        return {"deaf": sorted(_ep.get("deaf") or ()), "times": int(_ep.get("times") or 0), "unseen": int(_un.get("n") or 0)}
