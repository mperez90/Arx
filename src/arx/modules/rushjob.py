"""Quién escribió lo que quedó ilegible en una ráfaga (rushguard), y si lo que había antes está guardado.

Cifrar lo propio y borrar el original (`gpg -c x && rm x`, `openssl enc -out x.enc`) deja lo mismo que un cifrador. Lo que los
distingue de verdad es que se pueda volver atrás: si lo escribió un programa de un paquete sin tocar y de cada fichero que se
le vio cambiar hay copia, no hace falta parar a nadie. En cuanto falta una copia, o el programa no es de ningún paquete, sí.

`wrote` va en el bucle del gate (un readlink y dos stat por escritor); lo que espera, `settled`, en un hilo aparte."""
from __future__ import annotations

import collections
import contextlib
import os
import re
import threading
import time

from arx.modules import exeid, fusefence, kshield, provenance

SYSTEM = ("/usr/", "/bin/", "/sbin/", "/lib")
WRITERS_MAX = 4096
COPY_S = 1.0                      # lo que se espera a que se acabe de guardar algo sin nada en la cola
COPIES_S = 5.0                    # y con ella llena
LAUNCH_S = 1.5                    # lo que se mira a quien lanza el que los borra, si no se sabe quién escribe
WHO_S = 5.0
SAVED, UNKNOWN, STOP = "saved", "unknown", "stop"


def _name(exe: str) -> str:
    return re.sub(r"[\d.]+$", "", os.path.basename(exe))


class Jobs:
    def __init__(self, first, roots, package=None):
        self.first, self.roots = first, roots      # roots(): las carpetas que se miran
        self.package = package or self._package
        self.writers: collections.OrderedDict = collections.OrderedDict()      # (dev, ino) → (cuándo, quién lo cerró)
        self.closed: collections.deque = collections.deque(maxlen=512)         # (cuándo, ruta, quién)
        self.seen: collections.OrderedDict = collections.OrderedDict()         # (pid, programa) → (cuándo, quién)
        self.sealed: dict[tuple, bool] = {}
        self.lock = threading.Lock()

    # en el bucle del gate
    def wrote(self, efd: int, path: str, pid: int) -> None:
        if not any(path.startswith(r.rstrip("/") + "/") for r in self.roots()):
            return
        st, who = os.fstat(efd), self.who(pid)
        with self.lock:
            self.writers[(st.st_dev, st.st_ino)] = time.time_ns(), who
            self.writers.move_to_end((st.st_dev, st.st_ino))
            while len(self.writers) > WRITERS_MAX:
                self.writers.popitem(last=False)
            self.closed.append((time.monotonic(), path, who))

    def who(self, pid: int) -> dict:
        """Qué corre ese proceso: {pid, exe, key, sys, code}. `sys`: está en las carpetas del sistema, y también todo su código.
        `code`: es una shell o un intérprete, y lo que hace lo dice otro. Sin `exe`: ya acabó."""
        from arx.modules import admins, rushguard
        ended = {"pid": pid, "exe": None, "key": None, "sys": False, "code": False}
        try:
            exe = os.readlink(f"/proc/{pid}/exe")
        except OSError:
            return ended
        now = time.monotonic()
        with self.lock:
            at, who = self.seen.get((pid, exe), (0.0, None))
        if who is not None and now - at < WHO_S:
            return who
        who = {"pid": pid, "exe": exe, "key": None, "sys": False, "code": _name(exe) in admins.SHELLS | admins.INTERPRETERS}
        with contextlib.suppress(OSError):
            st = fusefence.stat_proc_exe(pid)
            who["key"] = self._key(st) if st else None
            who["sys"] = st is not None and exe.startswith(SYSTEM) and rushguard.clean(pid)
        if not who["sys"]:
            try:                                   # ¿no lo es, o acabó mientras se miraba?
                os.readlink(f"/proc/{pid}/exe")
            except OSError:
                return ended
        with self.lock:
            self.seen[(pid, exe)] = (now, who)
            while len(self.seen) > 512:
                self.seen.popitem(last=False)
        return who

    @staticmethod
    def _key(st) -> tuple:
        return st.st_dev, st.st_ino, st.st_mtime_ns, st.st_ctime_ns

    # lo que decide
    def doubt(self, files: list[dict], pid: int) -> bool:
        """¿Puede que baste con avisar? Lo que ya se sabe que no, no espera a nada."""
        if not files or any(self._kept(f) is False or not f["near"] for f in files if f["tried"]):
            return False
        if any(w["exe"] and (w["code"] or not w["sys"]) for w in map(self._writer, files) if w):
            return False
        gone = [self.who(f["pid"]) for f in files if not f["exe"]]                 # si ya acabó, lo mirará `settled`
        return all(f["exe"].startswith(SYSTEM) for f in files if f["exe"]) and all(self._fine(w) for w in gone if w["exe"])

    def settled(self, files: list[dict], parents: list[int]) -> tuple[str, str | None]:
        """(SAVED, programa): de todo lo que se le vio cambiar hay copia, y lo escribe un programa de un paquete. UNKNOWN: hay
        copia, y no se vio lo bastante de quien escribe para saber qué es. STOP: lo demás."""
        tried, began = [f for f in files if f["tried"]], time.monotonic()
        while tried:
            kept = [self._kept(f) for f in tried]
            if all(kept):
                break
            if False in kept or time.monotonic() - began > (COPIES_S if self.first.jobs.qsize() else COPY_S):
                return STOP, None
            time.sleep(0.02)
        for exe, runs in {(f["exe"], f["runs"]) for f in files if f["exe"]}:       # lo que corría, según el núcleo
            if not runs or kshield.exe_key_of(exe) != runs or not self._sealed(None, exe):
                return STOP, None
        for f in files:                            # el que borra solo tiene que ser del sistema; el que escribe, saberse cuál
            if not f["exe"]:
                who = self.who(f["pid"])
                if who["exe"] and not (self._fine(who) and self._sealed(who["pid"], who["exe"], who["key"])):
                    return STOP, None
        writers = [self._writer(f) for f in tried]
        if writers and all(w and w["exe"] for w in writers):
            exe = self._trusted(writers)
            return (SAVED, exe) if exe else (STOP, None)
        return self._launched([w for w in writers if w and w["exe"]], parents, {os.path.dirname(f["near"]) for f in tried if f["near"]})

    def _launched(self, known: list[dict], parents: list[int], folders: set[str]) -> tuple[str, str | None]:
        """Lo que la shell abre para otro (`openssl enc < x > x.enc`) se cierra cuando ese acaba, y ya no se le puede preguntar
        qué es: se mira a los que se van lanzando y se casa cada uno con lo que cierre."""
        from arx.modules import rushguard
        began, seen, heads = time.monotonic(), {}, {}
        while True:
            for pid in self._kids(parents):
                who = self.who(pid)
                if who["exe"] and not (who["code"] and pid in seen):
                    seen[pid] = who
            with self.lock:
                closed = [c for c in self.closed if c[0] >= began and os.path.dirname(c[1]) in folders]
            good, lost, script = list(known), 0, False
            for at, path, who in closed:
                if (at, path) not in heads:
                    heads[at, path] = False
                    with contextlib.suppress(OSError), open(path, "rb") as f:
                        heads[at, path] = rushguard.noise(f.read(rushguard.SAMPLE))
                if not heads[at, path]:
                    continue
                script = script or bool(who["exe"] and who["code"])      # lo escribe él mismo, no uno que lanzó
                who = who if who["exe"] else seen.get(who["pid"])
                if who is None or who["code"]:
                    lost += 1
                else:
                    good.append(who)
            if any(not w["sys"] for w in good):
                return STOP, None
            fresh = len(good) - len(known)
            if fresh >= 2 and lost * 2 <= fresh:
                exe = self._trusted(good)
                return (SAVED, exe) if exe else (STOP, None)
            if time.monotonic() - began > LAUNCH_S:          # quedaban pocos, o tarda en cada uno: con lo que se vio
                exe = self._trusted(good) if good else None
                if exe and lost * 2 <= len(good):
                    return SAVED, exe
                return (STOP if script or (good and not exe) else UNKNOWN), None
            time.sleep(0.001)

    @staticmethod
    def _kids(parents: list[int]) -> list[int]:
        out, level = [], list(parents)
        for _ in range(2):                         # y los de un ( … ) o un tubo
            found = []
            for pid in level:
                with contextlib.suppress(OSError, ValueError), \
                        open(f"/proc/{pid}/task/{pid}/children", encoding="ascii", newline="\n") as f:
                    found += [int(p) for p in f.read().split()][:32]
            out += found
            level = found
        return out

    def _writer(self, f: dict) -> dict | None:
        with contextlib.suppress(OSError):
            st = os.stat(f["near"] or f["path"], follow_symlinks=False)
            with self.lock:
                at, who = self.writers.get((st.st_dev, st.st_ino), (0, None))
            return who if st.st_mtime_ns <= at else None       # escrito después: es otro fichero, con el inodo de aquel
        return None

    def _kept(self, f: dict) -> bool | None:
        return False if f["kept"] is False or f["fail"] else self.first.kept(f["path"], f["at"])

    @staticmethod
    def _fine(who: dict) -> bool:
        return bool(who["exe"]) and who["sys"]

    def _trusted(self, writers: list[dict]) -> str | None:
        for w in {w["exe"]: w for w in writers}.values():
            if w["code"] or not self._fine(w) or not self._sealed(w["pid"], w["exe"], w["key"]):
                return None
        return writers[-1]["exe"]

    def _sealed(self, pid: int | None, exe: str, key: tuple | None = None) -> bool:
        """¿Es de un paquete y está como lo instaló? Con `key`, y es lo mismo que corría. Sin que cambie mientras se mira."""
        st = fusefence.safe_stat(exe)
        now = self._key(st) if st else None
        if now is None or (key is not None and key != now):
            return False
        if (exe, now) not in self.sealed:
            good = bool(self.package(pid, exe))
            st = fusefence.safe_stat(exe)
            if st is None or self._key(st) != now:
                return False
            if len(self.sealed) >= 256:
                self.sealed.clear()
            self.sealed[exe, now] = good
        return self.sealed[exe, now]

    @staticmethod
    def _package(pid: int | None, exe: str) -> bool:
        pkg = exeid.package(pid, exe)
        return bool(pkg) and provenance.intact(exe, pkg) is not False
