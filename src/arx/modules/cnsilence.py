"""Arx · cnsilence — ¿sigue contando el núcleo los procesos que nacen? (0.1.2)

Arx sabe de cada proceso por el conector del núcleo, con dos lectores: el de los exec (`execwatch`) y el de las credenciales
(`privwatch`). Un lector al que no le llega nada no sabe si es que no nace nadie o que no se lo cuentan. Aquí se comprueba:

  · con BEAT_S sin avisos se mira cuántos procesos e hilos han nacido (`procid.births`). Si son los de antes, no nació nadie;
  · si son más, el lector crea un hilo suyo: el núcleo avisa de él antes de que `start` vuelva. Si el aviso llega, oye (al núcleo
    le faltó sitio para el de antes);
  · si no llega, se piden los avisos otra vez, cada vez con más insistencia y con una conexión nueva, hasta que vuelven;
    mientras tanto se repasa en /proc lo que nació desde el último, y se dice una vez por episodio.

Con el lector oyendo, un proceso vivo de cuyo nacimiento no llegó aviso se ve porque no está en el libro (`born.missed`)
cuando ya se leyó todo lo que había en la cola: se juzga en ese momento, y se dice (`Unseen`).
"""
from __future__ import annotations

import ctypes
import os
import select
import socket
import struct
import threading
import time

from arx.i18n import tr
from arx.modules import procid

BEAT_S = 5.0
TRIES_S = (0.2, 0.3, 0.5)     # las veces que un lector se prueba, y lo que espera cada una (sin memoria libre, un aviso se pierde)
LOOK_S = 15.0                 # cada cuánto se busca en /proc lo que nació sin aviso
LOOK_SHARE = 100              # y como mucho una centésima parte del tiempo, si hay tantos procesos que mirar cuesta
SETTLE_S = 1.0                # entre que un proceso se ve en /proc y su aviso sale
EPISODE_S = 600.0             # lo que vuelve a pasar antes de esto es el mismo episodio
ASK_MAX = 1 << 16             # veces que se piden los avisos de una vez, como mucho
NAMES = 5
INIT_PID_NS = 0xEFFFFFFC      # el espacio de pids del sistema: solo a ese le cuenta el núcleo los nacimientos

SO_ATTACH_FILTER = 26
NOTICE = 76                   # un aviso: nlmsghdr (16), cn_msg (20) y proc_event (40)
FORK, EXIT = 0x1, 0x80000000

_lock = threading.Lock()
_tries = [0]                  # los hilos que crearon los lectores para probarse: también cuentan, y no son de nadie más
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


def births() -> int | None:
    """Los que han nacido, sin contar las pruebas de los lectores: si no cambia, no nació nadie. None si no se sabe."""
    n = procid.births()
    return None if n is None else n - _tries[0]


def processes_filter(pid: int) -> bytes:
    """El filtro (BPF clásico) que deja fuera los avisos de hilos que nacen o acaban: a nadie en Arx le hacen falta y son
    más de la mitad. Pasa todo lo demás: los procesos, las otras clases de aviso, la respuesta del núcleo, lo que no tenga la
    forma exacta de un aviso suelto, y los hilos de `pid`, que es con lo que un lector comprueba que oye."""
    def ins(code: int, k: int = 0, jt: int = 0, jf: int = 0) -> bytes:
        return struct.pack("=HBBI", code, jt, jf, k)

    def raw(v: int) -> int:           # el filtro lee cada palabra en orden de red, y estas van en el de la máquina
        return struct.unpack("!I", struct.pack("=I", v))[0]

    load, size, same, same_x, tax, ret = 0x20, 0x80, 0x15, 0x1D, 0x07, 0x06
    drop, keep = 20, 21
    return b"".join((
        ins(size), ins(same, NOTICE, 0, keep - 2),
        ins(load, 0), ins(same, raw(NOTICE), 0, keep - 4),
        ins(load, 16), ins(same, raw(1), 0, keep - 6),         # CN_IDX_PROC
        ins(load, 20), ins(same, raw(1), 0, keep - 8),         # CN_VAL_PROC
        ins(load, 36), ins(same, raw(FORK), 5, 0), ins(same, raw(EXIT), 0, keep - 11),
        ins(load, 52), ins(tax), ins(load, 56), ins(same_x, 0, keep - 15, drop - 15),
        ins(load, 64), ins(same, raw(pid), keep - 17, 0), ins(tax), ins(load, 60), ins(same_x, 0, keep - 20, drop - 20),
        ins(ret, 0), ins(ret, 0xFFFFFFFF)))


def only_processes(sock) -> bool:
    """Pone ese filtro en la conexión, antes de pedir los avisos. Si el núcleo no lo acepta, llegan todos, como sin él."""
    try:
        if not _told_here():
            return False
        prog = processes_filter(os.getpid())
        buf = ctypes.create_string_buffer(prog, len(prog))
        sock.setsockopt(socket.SOL_SOCKET, SO_ATTACH_FILTER, struct.pack("@HP", len(prog) // 8, ctypes.addressof(buf)))
        return True
    except (OSError, AttributeError):
        return False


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
        self.at = self.checked = self.noted = clock()   # el último aviso, la última comprobación y cuándo se leyó `n`
        self.n = births()                    # hasta dónde se sabe que oía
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
            self.n, self.noted = births(), self.at

    def quiet(self, sock):
        """No llegó nada en un rato. Devuelve la conexión por la que seguir: la misma, o una nueva."""
        now = clock()
        if now - max(self.at, self.checked) < BEAT_S * 0.9:
            return sock
        self.checked = now
        n = births()
        if not self.deaf:
            if n is None or n == self.n:
                return sock
            if not (self.ever or _told_here()) or self._answers(sock):
                self.n = n
                return sock
            self._lost()
        elif n != self.n:
            self.n = n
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
            with _lock:
                _tries[0] += 1       # antes de crearlo: el otro lector no lo toma por uno de verdad
            try:
                threading.Thread(target=int, name="arx-cn-probe", daemon=True).start()
            except RuntimeError:
                with _lock:
                    _tries[0] -= 1
                return True
            if _waiting(sock, wait):
                return True
        return False

    def _lost(self) -> None:
        with _lock:
            self.deaf = True
            if not _ep or (_ep["until"] is not None and clock() - _ep["until"] > EPISODE_S):
                _ep.clear()
                _ep.update(since=self.at, wall=time.time() - (clock() - self.at), n=self.n, born=0, checked=0, times=0,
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
        alive, n = self.review(_ep["since"]), births()
        with _lock:
            _ep["checked"] = max(_ep["checked"], int(alive or 0))
            if n is not None and _ep["n"] is not None:
                _ep["born"] = max(_ep["born"], n - _ep["n"])
            _ep["new"] = True


class Unseen:
    """Lo que vive y nació sin aviso, con el lector oyendo."""

    def __init__(self):
        self.at, self.every, self.n = time.monotonic(), LOOK_S, None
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
        self.at, n = now, births()
        if n is not None and n == self.n:         # no nació nadie desde la vez anterior
            return []
        self.n = n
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
        detail += " · " + tr("{n} process(es) and thread(s) started meanwhile; the {m} process(es) still running were checked",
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
