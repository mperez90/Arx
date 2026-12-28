"""Arx · unitprogs: lo que ha ejecutado cada servicio, juzgado (0.1.2).

El núcleo deja un nudo por cada programa, guion o biblioteca que una unidad ejecuta y que aún no está comprobado (unitchain).
Aquí, en un hilo del gate, se juzga cada uno, y la cadena de un proceso vale si valen todos los suyos:

  · lo primero que arranca una unidad: además, sin nada en su entorno que cargue código, salvo que lo ponga la unidad;
  · un programa o una biblioteca: de un paquete comprobado y como lo instaló, o aceptado con ese contenido;
  · un intérprete vale por su guion, que tiene que ser el fichero que abrió (lo dice el núcleo) y estar comprobado. El código
    en la línea de órdenes (-c, -e) solo si lo escribe el fichero de la propia unidad; por la entrada estándar, nunca;
  · un programa que hace lo que le digan sus argumentos (dd, cat, perf, bpftrace…), si se los da la unidad o un guion
    comprobado, no la configuración de otro programa;
  · un contenedor: el que arrancó su motor, de una imagen aceptada, y con los ficheros de la imagen, no con lo que se le montó
    o se le cambió después.

Los nudos se juzgan según llegan. Quien pide leer la memoria del núcleo antes de que lo suyo esté juzgado espera detenido, y
pasa delante. Lo comprobado se apunta en el núcleo: la próxima vez no deja nudo.
"""
from __future__ import annotations

import functools
import glob
import hashlib
import itertools
import os
import re
import select
import stat
import struct
import threading
import time
from collections import namedtuple

from arx.modules import bpflsm as b
from arx.modules import bpfring, snapseal, unitchain, unithome, vitals

# por qué no vale. El número va al núcleo (`settled`): solo se añade por el final
CODES = ("", "unpackaged", "changed", "unsigned", "replaced", "swapped", "inline", "stdin", "args", "lost", "touched", "edited",
         "moved", "entered", "image", "drift", "unknown", "unit", "pending", "env", "publisher", "mounted")
# de quién salen los argumentos de lo que lance: del propio programa, de un guion comprobado o del fichero de la unidad
PROGRAM, SCRIPT, UNIT = 0, 1, 2
Verdict = namedtuple("Verdict", "ok code path item by script", defaults=("", "", "", PROGRAM, None))
#                    `item`: lo que se acepta; `script`: (su clave en `progs`, su versión)
UNASKED = Verdict(False, "pending")        # no se pudo preguntar a systemd: se vuelve a mirar
File = namedtuple("File", "ok code path item flags key ver", defaults=("", "", "", 0, b"", 0))

ALIVE_S = 20.0                     # lo que el núcleo deja esperar sin noticias del gate
ANSWER_S = 8.0                     # lo más que espera uno; después es que no
UNIT_S = 4.0                       # de eso, a que se sepa si su unidad es conocida
YES_S, NO_S, LATE_S = 600.0, 60.0, 2.0
FIRST_AGAIN_S, AGAIN_S, TRIES_MAX = 0.02, 30.0, 14
ASKED_S = 1.0                      # y si alguien espera, como mucho esto entre una vez y otra
BATCH = 32                         # nudos por vuelta, entre pregunta y pregunta
ROUND_S = 60.0
SAME_ASK_S = 1.0                   # soltado hace menos: es la misma llamada, que se repite
TOLD_NS = 1_000_000                # lo que tarda como mucho en llegar el aviso de una escritura ya apuntada
FINAL_MAX, PROGS_MAX = 8192, 12288

# hacen lo que digan sus argumentos: leer y escribir donde sea, o cargar lo que se les dé
_TOOLS = re.compile(r"dd|cat|tac|head|tail|od|cp|mv|install|tee|shred|split|csplit|nl|cut|paste|sort|uniq|sed|grep|egrep|fgrep|"
                    r"xxd|hexdump|hd|strings|objdump|objcopy|readelf|cmp|diff|tar|cpio|zip|gzip|xz|zstd|rsync|scp|sftp|ssh|socat|"
                    r"nc(?:\..+)?|ncat|netcat|curl|wget|busybox|toybox|perf(?:[_-].+)?|strace|ltrace|crash|trace-cmd|stap.*|ply|"
                    r"sysdig|csysdig|makedumpfile|gcore|devmem2?|tc|ip|xdp-loader|"
                    r"env|nice|ionice|nohup|timeout|xargs|parallel|find|flock|setsid|chrt|taskset|stdbuf|script|sudo|su|"
                    r"runuser|setpriv|capsh|chroot|unshare|nsenter|start-stop-daemon|run-parts|systemd-run")
_RUNNERS = re.compile(r"env|nice|ionice|nohup|timeout|xargs|parallel|find|flock|setsid|chrt|taskset|stdbuf|script|sudo|su|runuser|"
                      r"setpriv|capsh|chroot|unshare|nsenter|start-stop-daemon|run-parts")       # lanzan lo que dicen los suyos
_KITS = re.compile(r"/bcc/(?:tools|examples)/|-bpfcc$|/bpftrace/tools/|\.bt$")                    # guiones que miran lo que se les diga
# el gate los necesita para contestar: lo que no se sepa aún de ellos es un no, nunca una espera
_NEEDED = re.compile(r"arx(?:[@-].*)?\.service|dbus(?:-broker)?\.service|systemd-journald(?:@.*)?\.service")
_PCP = re.compile(r"/pmdas/bpftrace/pmdabpftrace\.python$")      # da a bpftrace el programa por la entrada estándar


def _env_files(path: str) -> list[str]:
    """Los ficheros de variables de una unidad, que admiten comodines (systemd.exec): los lee en ese orden."""
    return sorted(glob.glob(path)) if glob.has_magic(path) else [path]


def _programmable(path: str) -> bool:
    from arx.modules import secretreads
    name = os.path.basename(path)
    return bool(secretreads._lang(path) or _TOOLS.fullmatch(name) or name.startswith(("bpftrace", "bpftool")) or
                _KITS.search(path))


def what_runs(path: str, argv: list[str], cwd: str | None) -> dict:
    """Lo que hace ese programa según sus argumentos: {tool}, {runner}, {inline}, {script: ruta, own: ¿con más opciones que
    cargan código?} o {} si no se sabe (la entrada estándar, una consola)."""
    from arx.modules import secretreads
    name = os.path.basename(path)
    if name.startswith("bpftool"):
        rest = [a for a in argv[1:] if not a.startswith("-")]
        at = next((i + 1 for i in range(len(rest) - 1) if rest[i] in ("load", "loadall", "loader", "register")), None)
        return {"harmless": True} if at is None else {"script": secretreads._abs(rest[at], cwd)} if at < len(rest) else {}
    if name.startswith("bpftrace"):
        i = 1
        while i < len(argv) and argv[i].startswith("-") and argv[i] != "-":
            if argv[i] in ("-e", "--execute"):
                return {"inline": True}
            i += 2 if argv[i] in ("-B", "-f", "-o", "-I", "-p", "-c", "--include", "--no-feature") else 1
        script = secretreads._abs(argv[i], cwd) if i < len(argv) else None
        return {"script": script} if script else {}
    if _RUNNERS.fullmatch(name):
        return {"runner": True}
    lang = secretreads._lang(path)
    if lang is None:
        return {"tool": True}
    if lang == "any":                                 # awk y el cargador: lo que carguen lo dice el núcleo; los demás, no
        return {"tool": True} if re.fullmatch(r"[gmn]?awk|ld[-.].*", name) else {}
    got = secretreads.parse(path, argv, cwd)
    if got.get("inline"):
        return {"inline": True}
    if not got.get("script"):
        return {}
    return {"script": got["script"], **({"own": True} if got.get("code") or got.get("jars") else {})}


class Programs:
    """El hilo que juzga. `units`: knownunits.Units, que dice si se conoce la unidad de cada uno."""

    def __init__(self, homes, units, tell=None):
        self.homes, self.units, self.tell = homes, units, tell
        self.snaps = getattr(units, "snaps", None)    # snapseal.Snaps
        self.accepted: dict[str, set[str]] = {}       # ruta → sha256 aceptados
        self.images: dict[str, set[str]] = {}         # registro/repositorio → digest con que se aceptó
        self.coming: dict[str, str] = {}              # ruta → md5, de los .deb comprobados que se están instalando
        self.heard = False                            # ¿dijo ya el guardián qué hay aceptado?
        self.silent = False                           # ¿dejó systemd sin contestar una pregunta en esta vuelta?
        self.want: dict[str, float] = {}              # lo que no se sabe por estar dpkg a medias, y cuándo se miró: se le pide al guardián
        self.later: dict[tuple, tuple[float, int, tuple]] = {}   # fichero → (cuándo se miró sin saberse, cuántas veces, con qué)
        self.queue: dict[int, tuple[float, int]] = {} # nudo → (cuándo mirarlo, cuántas veces ya)
        self.asking: dict[int, tuple[int, float]] = {}   # hilo → (su proceso, desde cuándo espera)
        self.passed: dict[int, tuple[int, float, float]] = {}    # hilo al que se soltó → (su proceso, desde cuándo, cuándo)
        self.free: set[int] | None = None             # los cgroups de lo que no espera nunca
        self.final: dict[int, Verdict] = {}
        self.known: dict[bytes, File] = {}            # lo que hay en `progs`, con su ruta
        self.boxes: dict[int, dict] = {}
        self.said: dict[tuple[int, int], Verdict] = {}   # (pid, nacimiento) → lo último que se le contestó
        self.told_images: set[str] = set()
        self.news: list = []
        self.lock = threading.Lock()
        self.ring: bpfring.Ring | None = None
        self.rfd = self.wfd = -1
        self.next_round = self.next_alive = 0.0
        self.lost = self.skipped = 0
        self.written: set[bytes] = set()              # lo comprobado en lo que se ha escrito, sin mirar aún quién lo tenía
        self.tainted: dict[tuple[int, int], str] = {} # (pid, nacimiento) → el fichero que tenía cargado
        self.clock = _clock()
        self.stepped = 0                              # cuándo se cambió la hora por última vez (ns, monotónico)
        self.stop_ev = threading.Event()
        self.thread: threading.Thread | None = None
        self.stuck = 0                                # el nudo que no se pudo decidir en la última vuelta de `judge`
        self.behind: dict[int, set[int]] = {}         # nudo sin decidir → los que salieron de él y esperan a que se decida

    # ── lo que piden los demás ──
    def told(self, accepted, images, coming) -> None:
        """Del guardián: lo aceptado {ruta: [sha256]}, las imágenes {repositorio: [digest]} y lo que trae un .deb comprobado
        {ruta: md5}. None: como estaba."""
        with self.lock:
            self.news.append((_lists(accepted), _lists(images), _texts(coming)))
        self._wake()

    def wanted(self) -> list[str]:
        """Lo que solo puede decir el .deb que dpkg está instalando."""
        return sorted(self.want)[:256]

    def reason(self, pid: int) -> Verdict | None:
        """Lo último que se le contestó a ese proceso, si fue que no."""
        mine = self.homes.of(pid) if self.homes is not None else None
        for (p, birth), got in reversed(list(self.said.items())):
            if p == pid and (mine is None or birth == mine["birth"]):
                return got
        return None

    def standing(self, pid: int, mine: dict) -> Verdict | None:
        """Lo que ya se sabe de lo que ha ejecutado ese proceso, sin juzgar nada ni preguntarlo. Se puede llamar desde otro
        hilo. None: aún no se sabe."""
        if mine["flags"] & unitchain.H_TOUCHED:
            return Verdict(False, "touched")
        if (pid, mine["birth"]) in self.tainted or mine["flags"] & unitchain.H_EDITED:
            return Verdict(False, "edited", self.tainted.get((pid, mine["birth"]), ""))
        if not mine["node"]:
            return Verdict(False, "lost") if mine["box"] else Verdict(True)
        if (got := self.final.get(mine["node"])) is not None:
            return got
        raw = self.homes.settled(mine["node"])
        if raw is None:
            return None
        return Verdict(True, "", raw["path"]) if raw["ok"] else \
            Verdict(False, CODES[raw["code"]] if raw["code"] < len(CODES) else "unknown", raw["path"])

    def _wake(self) -> None:
        with self.lock:
            if self.wfd >= 0:
                try:
                    os.write(self.wfd, b"1")
                except OSError:                       # llena: ya hay algo que mirar
                    pass

    # ── el hilo ──
    def start(self) -> bool:
        fds = self.homes.map_fds
        self.ring = bpfring.Ring(unitchain.RING, fds=(fds["uring"], fds["ulost"]))
        try:
            self.rfd, self.wfd = os.pipe()
            os.set_blocking(self.rfd, False)
            os.set_blocking(self.wfd, False)
            self.thread = threading.Thread(target=self._run, name="arx-programs", daemon=True)
            self.thread.start()
        except (OSError, RuntimeError):               # ni descriptores ni hilos: quien llama lo repite
            self.ring.close()
            raise
        return True

    def stop(self, wait: float = 1.0) -> None:
        """Antes de cerrar `homes`: nadie se queda esperando."""
        self.stop_ev.set()
        self._wake()
        if self.thread is not None:
            self.thread.join(wait)

    def _run(self) -> None:
        poll = select.poll()
        poll.register(self.ring.fileno(), select.POLLIN)
        poll.register(self.rfd, select.POLLIN)
        begin = self._begin
        try:
            while not self.stop_ev.is_set():
                try:
                    if begin is not None:
                        begin()
                        begin = None
                    self.turn()
                    if poll.poll(self._wait() * 1000):
                        self._drain()
                except Exception as err:  # noqa: BLE001 - se cuenta, y se vuelve a mirar todo
                    if self.stop_ev.is_set():
                        break
                    vitals.counted("unitprogs.Programs", err)
                    begin = begin or self._sweep
                    self.stop_ev.wait(1.0)
        finally:
            self._leave()

    def _begin(self) -> None:
        """Lo que dejó el gate anterior: lo comprobado, a quién se le escribió encima, sus nudos y quien esperaba."""
        if self.snaps is not None:
            self.snaps.observe()
        for key, raw in self.homes.progs().items():
            flags, path = struct.unpack_from("<I", raw, 0)[0], raw[unitchain.P_NAME:].split(b"\0", 1)[0]
            if flags & unitchain.P_SEAL:              # lo lleva snapseal
                continue
            if flags & unitchain.P_OK and 0 < len(path) < len(raw) - unitchain.P_NAME - 1:
                self.known[key] = File(True, "", os.fsdecode(path), "", flags & ~unitchain.P_OK, key,
                                       struct.unpack_from("<Q", raw, 16)[0])
            else:                                     # a medias, o sin su ruta entera: que se vuelva a comprobar
                self.homes.distrust(key)
        self.tainted = {(pid, birth): "" for pid, birth in self.homes.marks().items()}
        self._drain()
        last, done = self.homes.taint()
        if last != done and not self.written:         # se leyó el aviso y no dio tiempo a mirar a quién le tocaba
            since = done + self.clock
            disks = self.snaps.since(since) if self.snaps is not None else []
            for pid, m in self.homes.all().items():
                if (got := _changed_since(pid, since) or _on_disks(pid, disks)) is not None:
                    self.tainted[(pid, m["birth"])] = got
            self._mark()
            self.homes.untaint(last)
        self._free()
        self._sweep()

    def _leave(self) -> None:
        """Nadie espera ya. Lo apuntado en `asks` se queda: a esos el núcleo les dice que no una vez, y lo borra."""
        try:
            self.homes.alive(0)
            for pid in {pid for pid, _birth in self.homes.asks().values()}:
                unithome.resume(pid)
        except OSError as err:
            vitals.counted("unitprogs.Programs._leave", err)
        with self.lock:
            fds, self.rfd, self.wfd = (self.rfd, self.wfd), -1, -1
        for fd in fds:
            os.close(fd)
        self.ring.close()

    def _sweep(self) -> None:
        now = time.monotonic()
        for n in self.homes.nodes():
            self.queue.setdefault(n, (now, 0))
        for tid, (pid, _birth) in self.homes.asks().items():
            self.asking.setdefault(tid, (pid, now))

    def _drain(self) -> None:
        try:
            os.read(self.rfd, 4096)
        except OSError:
            pass
        now = time.monotonic()
        for raw in self.ring.drain():
            kind, pid, node = struct.unpack_from("<IIQ", raw)
            if kind == unitchain.KIND_WRITTEN:
                self.written.add(raw[8:24])
            elif kind == unitchain.KIND_NODE:
                self.queue.setdefault(node, (now, 0))
            elif kind == unitchain.KIND_ASK:
                was = self.passed.pop(node, None)     # la que se repite sigue contando desde la primera vez
                self.asking.setdefault(node, (pid, was[1] if was and was[0] == pid and now - was[2] < SAME_ASK_S else now))

    def _wait(self) -> float:
        now = time.monotonic()
        due = [self.next_round, self.next_alive, *(at for at, _n in self.queue.values())]
        if self.asking:
            due.append(now + FIRST_AGAIN_S)
        return max(0.0, min(due) - now)

    def turn(self) -> None:
        now, self.silent = time.monotonic(), False
        with self.lock:
            news, self.news = self.news, []
        new = False
        for accepted, images, coming in news:
            if accepted is not None and (accepted, images or {}, True) != (self.accepted, self.images, self.heard):
                self.accepted, self.images, self.heard, new = accepted, images or {}, True, True
            if coming is not None and coming != self.coming:
                self.coming, new = coming, True
        if new:                                       # el guardián lo repite cada minuto aunque no cambie nada
            self._again()
        if (step := _clock()) != self.clock and abs(step - self.clock) > 50_000_000:       # 50 ms
            self.stepped = time.monotonic_ns()
        self.clock = step
        if now >= self.next_alive:
            self.homes.alive(ALIVE_S)
            self.next_alive = now + ALIVE_S / 2
        if (lost := self.ring.lost()) != self.lost or self.homes.skipped() != self.skipped:
            self.lost, self.skipped = lost, self.homes.skipped()
            self._sweep()
            self.written |= {k for k in self.known if self.homes.prog(k) is None}
            self.written |= self.snaps.fallen() if self.snaps is not None else set()
        self._spread()
        if now >= self.next_round:
            self.next_round = now + ROUND_S
            self._round()
        self._answers()
        for n in sorted(n for n, (at, _t) in self.queue.items() if at <= now)[:BATCH]:
            self._look(n)

    def _look(self, n: int) -> None:
        _at, tries = self.queue.pop(n, (0.0, 0))
        if self.judge(n) is None:
            if self.stuck != n:                       # falta uno de más arriba: se decide él, una vez, y no cada uno de los suyos
                self.behind.setdefault(self.stuck, set()).add(n)
                self.queue.setdefault(self.stuck, (time.monotonic() + FIRST_AGAIN_S, 1))
                return
            self.queue[n] = (time.monotonic() + min(AGAIN_S, FIRST_AGAIN_S * 2 ** tries), min(tries + 1, TRIES_MAX))

    def _decided(self, n: int) -> None:
        """Ya no hay que mirarlo; los que esperaban por él, sí."""
        self.queue.pop(n, None)
        now = time.monotonic()
        for one in self.behind.pop(n, ()):
            self.queue.setdefault(one, (now, 0))

    def _again(self) -> None:
        """Ha llegado algo nuevo del guardián: lo que se negó por no estar aceptado se vuelve a juzgar cuando lo pida."""
        now = time.monotonic()
        self.queue = {n: (now, 0) for n in [*self.queue, *itertools.chain.from_iterable(self.behind.values())]}
        self.behind = {}
        self.homes.unrule()

    def _spread(self) -> None:
        """Se escribió en algo comprobado: quien lo tenga cargado ejecuta ya otra cosa, y se marca. Hasta entonces, todos
        preguntan."""
        last, done = self.homes.taint()
        if last == done and not self.written:
            return
        if last != done and (left := last + TOLD_NS - time.monotonic_ns()) > 0:      # el núcleo lo apunta antes de avisar
            time.sleep(min(left, TOLD_NS) / 1e9)
            self._drain()
        written, self.written = self.written, set()
        try:
            for _ in range(4):                        # lo que nazca de uno mientras se mira sale en la siguiente
                have = set(self.tainted)
                every = self.homes.all()
                for key in written:
                    ino, dev = struct.unpack_from("<QI", key)
                    disks = self.snaps.disks(key) if self.snaps is not None else []
                    for pid, m in every.items():
                        if (pid, m["birth"]) in self.tainted:
                            continue
                        if got := _mapped(pid, ino, None if m["box"] else dev) or [p for p in [_on_disks(pid, disks)] if p]:
                            self.tainted[(pid, m["birth"])] = got[0]
                self._mark(every)
                if set(self.tainted) <= have:
                    break
            for key in written:
                self.known.pop(key, None)
                if self.snaps is not None:
                    self.snaps.forget(key)
            self.homes.untaint(last)
        except OSError:                               # no caben más marcas: siguen preguntando todos
            self.written |= written
            raise

    def _mark(self, every: dict[int, dict] | None = None) -> None:
        """En el núcleo, los que siguen en marcha de los que ejecutan algo escrito después, y ninguno más."""
        every = self.homes.all() if every is None else every
        self.tainted = {k: p for k, p in self.tainted.items() if (every.get(k[0]) or {}).get("birth") == k[1]}
        have, want = self.homes.marks(), dict(self.tainted.keys())
        for pid in have.keys() - want.keys():
            self.homes.unmark(pid)
        for pid, birth in want.items():
            if have.get(pid) != birth:
                self.homes.mark(pid, birth)

    def _free(self) -> None:
        want = {i for i, name in list(self.units.names.items()) if _NEEDED.fullmatch(name)}
        if want != self.free:
            self.homes.nowait(want)
            self.free = want

    def _round(self) -> None:
        """Cada minuto, fuera lo de quien ya no está: nudos, respuestas y ficheros que nadie usa."""
        every = list(self.homes.all().values())
        used = {m[k] for m in every for k in ("node", "cur")}
        parents: set[int] = set()
        for n in self.homes.nodes():
            if n in used:
                parents |= self._parents(n)
        recent = time.monotonic_ns() - int(ROUND_S * 1e9)
        gone = [n for n in self.homes.nodes() if n not in used and n not in parents and n < recent]
        self.homes.forget_nodes(gone)
        for n in gone:
            self._decided(n)
        for n in gone:
            self.queue.pop(n, None)
        there = set(self.homes.nodes())
        self.behind = {n: left for n, them in self.behind.items() if (left := them & there)}
        self.queue = {n: v for n, v in self.queue.items() if n >= unitchain.SEEDED_MAX or n in self.behind}
        self.homes.forget_nodes([n for n in self.homes.settled_ids() if n not in used and n not in parents and n < recent], True)
        self.homes.unrule(every=False)
        self._mark()
        self._free()
        self.final = {n: v for n, v in self.final.items() if n in used or n in parents or n >= recent}
        boxes = {m["box"] for m in every}
        self.boxes = {i: x for i, x in self.boxes.items() if i in boxes}
        here = {(pid, m["birth"]) for pid, m in self.homes.all().items()}
        self.said = {k: v for k, v in list(self.said.items())[-512:] if k in here or v.ok is False}
        there = self.homes.progs()
        if len(there) > PROGS_MAX:                    # los más antiguos, menos los guiones que alguien está ejecutando
            keep = {m["skey"] for m in every} | {v.script[0] for v in self.final.values() if v.script} | \
                {k for k, raw in there.items() if raw[0] & unitchain.P_SEAL}
            old = sorted(there.keys() - keep, key=lambda k: struct.unpack_from("<Q", there[k], 16)[0])
            for key in old[:len(there) // 2]:
                self.homes.distrust(key)
                there.pop(key)
        self.known = {k: f for k, f in self.known.items() if k in there}
        now = time.monotonic()
        self.want = {p: at for p, at in self.want.items() if now - at < ROUND_S}
        self.later = {k: v for k, v in self.later.items() if now - v[0] < 2 * AGAIN_S}
        self.passed = {t: p for t, p in self.passed.items() if now - p[2] < SAME_ASK_S}

    def _parents(self, n: int) -> set[int]:
        out: set[int] = set()
        while n and n not in out and len(out) < 512:
            out.add(n)
            rec = self.homes.node(n)
            if rec is None:
                break
            out.add(rec["launcher"])
            n = rec["parent"]
        return out

    # ── quien espera ──
    def _answers(self) -> None:
        for tid, (pid, since) in list(self.asking.items()):
            try:
                if not self._answer(pid, since):
                    continue
            except OSError as err:                    # terminó mientras se miraba, o un mapa lleno: que no se quede parado
                vitals.counted("unitprogs.Programs._answer", err)
                if time.monotonic() - since < ANSWER_S and self.homes.of(pid) is not None:
                    continue
            self.asking.pop(tid, None)
            self.passed[tid] = (pid, since, time.monotonic())
            self.homes.answered(tid)
            unithome.resume(pid)

    def _answer(self, pid: int, since: float) -> bool:
        """¿Se le puede soltar ya? Un no se escribe en el núcleo; el sí lo decide él, con lo ya juzgado, al repetirse la
        llamada."""
        mine = self.homes.of(pid)
        if mine is None:
            return True
        self._drain()                                 # lo que se escribió antes de que preguntara
        self._spread()
        waited, taint = time.monotonic() - since, self.homes.taint()[0]
        got = self.chain(pid, mine, waited)
        if got is None and waited < ANSWER_S:
            return False
        if late := got is None or (got.ok and waited >= ANSWER_S):
            got = Verdict(False, "pending")
        self.said.pop((pid, mine["birth"]), None)
        self.said[(pid, mine["birth"])] = got
        if not got.ok:
            for last in (False, True):
                try:
                    self.homes.rule(pid, mine, LATE_S if late else NO_S, taint)
                    break
                except OSError:                       # no caben más: los que siguieran hacen falta, lo vuelven a preguntar
                    if last:
                        raise
                    self.homes.unrule()
        return True

    def chain(self, pid: int, mine: dict, waited: float = ANSWER_S) -> Verdict | None:
        """¿Puede ese proceso, por de dónde viene y por lo que ha ejecutado su cadena? None: aún no se sabe."""
        if mine["flags"] & unitchain.H_TOUCHED:
            return Verdict(False, "touched")
        if (pid, mine["birth"]) in self.tainted:
            return Verdict(False, "edited", self.tainted[(pid, mine["birth"])])
        if mine["flags"] & unitchain.H_EDITED or self._edited(mine):
            return Verdict(False, "edited", self._script_of(mine))
        if any(mine["skey"]) and not mine["flags"] & unitchain.H_READ:
            return Verdict(False, "swapped", self._script_of(mine))        # su guion no es el fichero que abrió
        if not 0 < mine["home"] < unitchain.STRAY:
            return Verdict(False, "unit")
        known = self.units.standing(mine["home"], mine["launch"], ask=waited < 2 * FIRST_AGAIN_S)
        if known is None and waited < UNIT_S:
            return None
        if not known:
            return Verdict(False, "unit")
        if mine["box"]:
            if not mine["node"]:
                return Verdict(False, "lost")
        elif not self._inside(pid, mine["home"]):
            return Verdict(False, "moved")
        if not mine["node"]:
            return Verdict(True)
        return self.judge(mine["node"], pid)

    def _edited(self, mine: dict) -> bool:
        def changed(key: bytes, ver: int) -> bool:
            now = self.homes.prog(key)
            return any(key) and (now is None or now[1] != ver)
        if changed(mine["skey"], mine["sver"]):
            return True
        cur = self._final(mine["cur"]) if mine["cur"] else None
        return bool(cur and cur.script and changed(*cur.script))

    def _script_of(self, mine: dict) -> str:
        got = self.known.get(mine["skey"]) if any(mine["skey"]) else self.final.get(mine["cur"])
        return got.path if got else ""

    @staticmethod
    def _inside(pid: int, home: int) -> bool:
        from arx.modules import containers
        path = next((ln[3:] for ln in containers._cgroup(pid).split("\n") if ln.startswith("0::")), "")
        parts = path.strip("/").split("/")
        return any(b.cgroup_id("/".join(parts[:i])) == home for i in range(len(parts), 0, -1))

    # ── los nudos ──
    def judge(self, ident: int, pid: int | None = None) -> Verdict | None:
        """La cadena que acaba en ese nudo: lo que falte por juzgar, de la raíz hacia acá. None: algo no se sabe aún."""
        todo, at, base = [], ident, None
        while at:
            if at == unitchain.LOST:
                base = Verdict(False, "lost")
                break
            if (base := self._final(at)) is not None:
                break
            if at < unitchain.SEEDED_MAX:
                if (base := self._seeded(at, pid)) is None:
                    self.stuck = at
                    return None
                break
            rec = self.homes.node(at)
            if rec is None:
                base = self._final(at) or Verdict(False, "lost")
                break
            todo.append((at, rec))
            at = 0 if rec["flags"] & unitchain.F_ENTER else rec["parent"]
        for n, rec in reversed(todo):
            if base is None or base.ok:
                got = self._own(n, rec, pid)
                if got is None:
                    self.stuck = n
                    return None
            else:
                got = base                            # lo que salió de uno que no vale, tampoco
            self.homes.settle(n, got.ok, got.by if got.ok else CODES.index(got.code), got.path, got.script)
            if len(self.final) >= FINAL_MAX:
                self.final.pop(next(iter(self.final)))
            self.final[n] = base = got
            self._decided(n)
        return base or Verdict(True)

    def _seeded(self, at: int, pid: int | None) -> Verdict | None:
        """Lo que ya corría cuando Arx empezó a apuntar, en un contenedor: el nudo es su cgroup, y cuenta el contenedor."""
        box = self._box({"box": at, "tgid": pid or 0, "flags": unitchain.F_INIT}, pid)
        if box is None:
            return None
        got = box if isinstance(box, Verdict) else Verdict(True)
        self.homes.settle(at, got.ok, got.by if got.ok else CODES.index(got.code), got.path)
        self.final[at] = got
        self._decided(at)
        return got

    def _final(self, n: int) -> Verdict | None:
        got = self.final.get(n)
        if got is None and (raw := self.homes.settled(n)) is not None:       # de un gate anterior
            script = (raw["skey"], raw["sver"]) if any(raw["skey"]) else None
            got = Verdict(True, "", raw["path"], "", raw["code"], script) if raw["ok"] else \
                Verdict(False, CODES[raw["code"]] if raw["code"] < len(CODES) else "unknown", raw["path"])
            self.final[n] = got
        return got

    def _own(self, n: int, rec: dict, pid: int | None) -> Verdict | None:
        """Este nudo, por sí solo."""
        box = None
        if rec["box"]:
            box = self._box(rec, pid)
            if box is None or isinstance(box, Verdict):
                return box
        if rec["flags"] & unitchain.F_LIB:
            got = self._file(rec, rec["name"], rec["file"], box)
            return None if got is None else Verdict(got.ok, got.code, got.path, got.item)
        shebang = bool(rec["flags"] & unitchain.F_SHEBANG)
        prog = self._file(rec, rec["interp"] if shebang else rec["name"], rec["file"], box)
        if prog is None or not prog.ok:
            return None if prog is None else Verdict(False, prog.code, prog.path, prog.item)
        if rec["flags"] & unitchain.F_FIRST and not (env := self._loaded(rec) or Verdict(True)).ok:
            return None if env is UNASKED else env
        by = self._given(rec)
        if shebang:
            if rec["script"] is None or rec["flags"] & unitchain.F_CHAIN:
                return Verdict(False, "unknown", rec["name"])
            if _RUNNERS.fullmatch(os.path.basename(prog.path)):      # `#!/usr/bin/env python3`: lo abrirá el que env ejecute
                got = self._file(rec, rec["name"], rec["script"], box)
                return None if got is None else Verdict(got.ok, got.code, got.path, got.item)
            if self.homes.opened(n, rec["script"]["ino"], rec["script"]["dev"]) is None:
                return None if self._starting(rec) else Verdict(False, "swapped", rec["name"])
            return self._script(rec, rec["name"], rec["script"], box, by)
        if not _programmable(prog.path):
            return Verdict(True, "", prog.path)
        return self._told_to(n, rec, prog, box, by)

    def _loaded(self, rec: dict) -> Verdict | None:
        """Lo del entorno de lo que arranca una unidad que carga código en él y no lo pone la unidad, ni un EnvironmentFile suyo
        comprobado: lo puso alguien en systemd (set-environment, DefaultEnvironment). None: nada. UNASKED: systemd no contestó,
        y no se le pregunta más en esta vuelta (cada espera cuenta contra lo que tarda en darse al hilo por parado)."""
        from arx import sdbus
        from arx.modules import kdumpid, knownunits, secretreads
        env = rec["env"]
        if rec["env_cut"] and self._alive(rec):
            env = _environ(rec["tgid"]) or env
        bad = [e for e in env if kdumpid.BAD_ENV.match(e) or e.partition("=")[0] in secretreads._ENV]
        if not bad:
            return None
        unit = self.units.names.get(rec["home"], "")
        got = {}
        if unit.endswith(".service"):
            got = None if self.silent else sdbus.show_raw((unit,), ("Environment", "EnvironmentFiles"), "org.freedesktop.systemd1.Service")
            if got is None:
                self.silent = True
                return UNASKED
        shown = got.get(unit, {})
        bad = {e.partition("=")[0] for e in bad if e not in (shown.get("Environment") or ())}
        for path in [p for f in shown.get("EnvironmentFiles") or () if f for p in _env_files(str(f[0]).lstrip("-"))]:
            raw = knownunits._bytes(path)
            text = (raw or b"").decode("utf-8", "replace")
            if not (here := {n for n in bad if re.search(rf"(?m)^[ \t]*{re.escape(n)}[ \t]*=", text)}):
                continue
            sums = knownunits.sums(raw)
            if knownunits.origin({path: knownunits.Piece((path,), lambda s=sums: s, path)}, self.accepted, self.coming,
                                 fresh=True)[path][0] is not True:
                return Verdict(False, "env", f"{sorted(here)[0]} ({path})", f"{path} sha256:{sums[0]}")
            bad -= here
        return Verdict(False, "env", sorted(bad)[0]) if bad else None

    def _told_to(self, n: int, rec: dict, prog: File, box: dict | None, by: int) -> Verdict | None:
        """Un programa que hace lo que le digan: qué le han dicho, y quién."""
        got = what_runs(prog.path, rec["argv"], self._cwd(rec))
        fine = Verdict(True, "", prog.path)
        if got.get("harmless"):
            return fine
        if got.get("runner") or got.get("tool"):
            if by == PROGRAM and not got.get("runner"):
                return Verdict(False, "args", prog.path)
            return fine._replace(by=by)
        if got.get("script") and not (rec["cut"] and got["script"] == rec["argv"][-1]):
            return self._opened(n, rec, got, box, by)
        if by == UNIT:                                # el código lo escribe el fichero de la unidad
            return fine._replace(by=UNIT)
        if not got and _PCP.search((self._final(rec["launcher"]) or fine).path) and prog.path.endswith("/bpftrace"):
            return fine
        return Verdict(False, "inline" if got.get("inline") else "stdin", prog.path)

    def _opened(self, n: int, rec: dict, got: dict, box: dict | None, by: int) -> Verdict | None:
        """El guion que se le dio a un intérprete: el fichero que abrió, según el núcleo."""
        from arx.modules import fusefence
        where, fid, there = self._root(rec, box), None, False
        views = [where + got["script"]]
        if not box and rec["file"]["dev"] >> 20 == snapseal.LOOP_MAJOR and self.snaps is not None:       # con la raíz de su snap
            views += [f"/proc/{rec['tgid']}/root{got['script']}"] * self._alive(rec) + \
                self.snaps.places(rec["file"]["dev"] & 0xFFFFF, got["script"])
        for view in views:
            try:
                st = fusefence.proc_stat(view)
            except OSError:
                continue
            dev, there = b.kernel_dev(st.st_dev), True
            fid = self.homes.opened(n, st.st_ino, dev)
            if fid is None and box is None:
                real = _dev_of(view)
                fid = self.homes.opened(n, st.st_ino, real) if real is not None and real != dev else None
            if fid is not None:
                break
        if not there:
            return Verdict(False, "unknown", got["script"])
        if fid is None:
            if self._starting(rec):                   # el intérprete está empezando: aún no lo ha abierto
                return None
            return Verdict(False, "swapped", got["script"])
        if got.get("own") and by != UNIT:             # con opciones que cargan más código
            return Verdict(False, "args", got["script"])
        return self._script(rec, got["script"], fid, box, by)

    def _script(self, rec: dict, path: str, fid: dict, box: dict | None, by: int) -> Verdict | None:
        got = self._file(rec, path, fid, box)
        if got is None:
            return None
        if got.ok and _KITS.search(got.path) and by == PROGRAM:
            return Verdict(False, "args", got.path)
        return Verdict(got.ok, got.code, got.path, got.item, SCRIPT, (got.key, got.ver) if got.ok and got.key else None)

    def _starting(self, rec: dict) -> bool:
        """¿Sigue vivo y acaba de hacer ese exec? (quien pide algo ya pasó de ahí)."""
        return rec["tgid"] not in {pid for pid, _since in self.asking.values()} and self._alive(rec) and time.monotonic_ns() - rec["at"] < 5 * 10 ** 9

    def _alive(self, rec: dict) -> bool:
        mine = self.homes.of(rec["tgid"])
        return mine is not None and mine["birth"] == rec["birth"]

    def _given(self, rec: dict) -> int | None:
        """Quién le dio los argumentos: la unidad, un guion comprobado u otro programa."""
        if rec["flags"] & unitchain.F_ENTER:
            return PROGRAM
        if rec["flags"] & unitchain.F_FIRST:
            return UNIT
        if rec["flags"] & unitchain.F_SCRIPTED:
            return SCRIPT
        if not rec["launcher"]:
            return PROGRAM
        got = self._final(rec["launcher"])
        return got.by if got is not None and got.ok else PROGRAM

    def _cwd(self, rec: dict) -> str | None:
        if not self._alive(rec):
            return None
        try:
            return os.readlink(f"/proc/{rec['tgid']}/cwd")
        except OSError:
            return None

    # ── un fichero ──
    @staticmethod
    def _root(rec: dict, box: dict | None) -> str:
        return f"/proc/{box['pid']}/root" if box else ""

    def _file(self, rec: dict, path: str, fid: dict | None, box: dict | None) -> File | None:
        """¿Está comprobado el fichero `fid`, que se usó con el nombre `path`? Si lo está, queda en `progs`."""
        if fid is None:
            return File(False, "unknown", path)
        key = b.file_key(fid["dev"], fid["ino"], fid["gen"])
        have = self.known.get(key)
        if have is not None and have.flags & unitchain.P_BOX == (unitchain.P_BOX if box else 0):
            now = self.homes.prog(key)
            if now is not None and now == (have.flags | unitchain.P_OK, have.ver):
                return have
        # lo que aún no se sabe no se vuelve a leer por cada programa que lo use: se espera, o hasta que diga algo el guardián
        this, facts = (key, fid["ct"], path, rec["box"]), (self.accepted, self.images, self.coming, self.heard)
        at, tries, had = self.later.get(this, (0.0, 0, ()))
        wait = min(ASKED_S if self.asking else AGAIN_S, FIRST_AGAIN_S * 2 ** max(0, tries - 1))
        if tries and had == facts and time.monotonic() - at < wait:
            return None
        got = self._look_at(rec, path, fid, key, box)
        self.later.pop(this, None)
        if got is None and fid["dev"] >> 20 != snapseal.LOOP_MAJOR:      # lo de un snap depende también de su proceso
            if len(self.later) >= FINAL_MAX:
                self.later.pop(next(iter(self.later)))
            self.later[this] = (time.monotonic(), min(tries + 1, TRIES_MAX) if had == facts else 1, facts)
        return got

    def _look_at(self, rec: dict, path: str, fid: dict, key: bytes, box: dict | None) -> File | None:
        where, live = self._root(rec, box), not box and self._alive(rec)
        names = [path] if path.startswith("/") else []
        if live and not rec["flags"] & unitchain.F_LIB and fid == rec["file"]:
            names.append(f"/proc/{rec['tgid']}/exe")
        elif live and not names:
            names += _mapped(rec["tgid"], fid["ino"], fid["dev"])
        if not box and self.snaps is not None and fid["dev"] >> 20 == snapseal.LOOP_MAJOR:       # con otra raíz, o ya terminó
            names += [p for n in names[:1] for p in self.snaps.places(fid["dev"] & 0xFFFFF, n)]
            names += [f"/proc/{rec['tgid']}/root{n}" for n in names[:1] if live]
        for name in names:
            got = self._check(where, name, fid, key, box, fid.get("at", rec["at"]), rec["tgid"] if live else None)
            if got is not False:
                return got
        return File(False, "replaced", path)

    def _check(self, where: str, name: str, fid: dict, key: bytes, box: dict | None, at: int,
               pid: int | None = None) -> File | None | bool:
        """El fichero que hay en `name`, si es `fid`, que se usó en el instante `at`. False: no lo es."""
        from arx.modules import fusefence
        fd = fusefence.safe_open(where + name)
        if fd is None:
            return False
        try:
            st = os.fstat(fd)
            if st.st_ino != fid["ino"] or not stat.S_ISREG(st.st_mode):
                return False
            real = name if box else _real(fd, name)
            if box:
                if fid["dev"] != box["dev"]:
                    return File(False, "drift", real)          # de un volumen, no de la imagen
            elif b.kernel_dev_of(fd, st.st_dev) != fid["dev"] or b.file_generation_or_none(fd) not in (None, fid["gen"]):
                return False
            elif self.snaps is not None and fid["dev"] >> 20 == snapseal.LOOP_MAJOR and \
                    (site := self.snaps.program(fd, real, at, pid)) is not False:
                if site is None:
                    return None
                got = self._content(fd, site, None, snap=lambda: snapseal.seller(site) or False)
                return got and got._replace(flags=unitchain.P_ARGS if _programmable(site) or _PCP.search(site) else 0)
            ct, seen = divmod(st.st_ctime_ns, 10 ** 9), self.homes.seen(key)
            if not (seen is not None and seen <= at + 1000) and (ct != fid["ct"] or at <= self.stepped):
                return File(False, "swapped", real)            # puede haber cambiado desde que se usó: ni el núcleo ni su ctime
            ver = time.monotonic_ns()
            self.homes.watch(key, ct, ver)                     # desde aquí, si alguien lo abre para escribir, el núcleo lo sabe
            got = File(False, "changed", real) if _written(fd) else self._content(fd, real, box)
            if got and got.code == "unpackaged" and not box and self.snaps is not None and fid["dev"] >> 20 == snapseal.LOOP_MAJOR and \
                    (site := self.snaps.mounted(fid["dev"] & 0xFFFFF)):
                got = got._replace(code="mounted", path=site)
            if got is None or not got.ok or divmod(os.fstat(fd).st_ctime_ns, 10 ** 9) != ct:
                self.homes.distrust(key)
                return got if got is None or not got.ok else None
            flags = (unitchain.P_ARGS if _programmable(real) or _PCP.search(real) else 0) | (unitchain.P_BOX if box else 0)
            if not self.homes.trust(key, ct, ver, flags, real):
                return None
            self.known[key] = got = got._replace(flags=flags, key=key, ver=ver)
            return got
        finally:
            os.close(fd)

    def _content(self, fd: int, real: str, box: dict | None, snap=None) -> File | None:
        """¿Es lo que tiene que ser, leído ahora? Con dpkg a medias, un no puede ser un aún no."""
        from arx.modules import containers, knownunits
        if box:
            drift = containers.drifted(real, box["upper"])
            return File(True, "", real) if drift is False else File(False, "drift", real)
        sums = functools.cache(lambda: _digests(fd))
        one = knownunits.Piece((real,), sums, real, snap=snap)
        ok, why = knownunits.origin({real: one}, self.accepted, self.coming, fresh=True, images=self.images)[real]
        if ok:
            return File(True, "", real)
        if ok is None:
            self.want[real] = time.monotonic()
            return None
        if not self.heard:                                     # puede estar aceptado: falta que lo diga el guardián
            return None
        return File(False, why, real, f"{real} sha256:{sums()[0]}")

    # ── un contenedor ──
    def _box(self, rec: dict, pid: int | None = None) -> dict | Verdict | None:
        """{pid, upper, dev} si es un contenedor de una imagen aceptada y a este proceso lo arrancó su motor; si no, por qué no."""
        from arx.modules import containers, fusefence
        if not rec["flags"] & unitchain.F_INIT:
            return Verdict(False, "entered")
        have = self.boxes.get(rec["box"])
        if have is None or not _exists(have["pid"]):
            for one in (pid, rec["tgid"], *(p for p, m in self.homes.all().items() if m["box"] == rec["box"])):
                if one is not None and (box := containers.of_process(one)) and self._inside(one, rec["box"]):
                    break
            else:
                return Verdict(False, "moved")
            try:
                dev = b.kernel_dev(fusefence.proc_stat(f"/proc/{one}/root").st_dev)
            except OSError:
                return None
            upper, layers_ = containers.layers(one, box)
            have = {"pid": one, "upper": upper, "dev": dev, "ref": containers.registry_ref(box, layers_)}
            self.boxes[rec["box"]] = have
        ref = have["ref"]
        if ref is None:
            return Verdict(False, "image")
        digests = self.images.get(ref["repo"])
        if digests is None or not (ref["digest"] in digests or ref["pulled"]):
            if not self.heard:
                return None
            return Verdict(False, "image", ref["repo"], f"{ref['repo']} {ref['digest']}")
        if ref["digest"] not in digests and ref["digest"] not in self.told_images:
            self.told_images.add(ref["digest"])
            if self.tell is not None:
                self.tell("self_image_new", image=ref["repo"], digest=ref["digest"])
        return have


# ── utilidades ───────────────────────────────────────────────────────────────
def _lists(d) -> dict[str, set[str]] | None:
    return {str(k): {str(x) for x in v} for k, v in list(d.items())[:4096] if isinstance(v, list)} if isinstance(d, dict) else None


def _texts(d) -> dict[str, str] | None:
    return {str(k): str(v) for k, v in list(d.items())[:4096]} if isinstance(d, dict) else None


def _clock() -> int:
    """Cuánto va la hora por delante del reloj monotónico (ns): cambia si alguien la pone."""
    return time.time_ns() - time.monotonic_ns()


def _environ(pid: int) -> list[str]:
    try:
        with open(f"/proc/{pid}/environ", "rb") as f:
            return [os.fsdecode(e) for e in f.read(1 << 20).split(b"\0") if e]
    except OSError:
        return []


def _exists(pid: int) -> bool:
    from arx.modules import fusefence
    return fusefence.safe_stat(f"/proc/{pid}/root") is not None


def _dev_of(path: str) -> int | None:
    """El dispositivo de su superbloque, el que ve el núcleo (en btrfs no es el de stat)."""
    from arx.modules import fusefence
    fd = fusefence.safe_open(path)
    if fd is None:
        return None
    try:
        return b.kernel_dev_of(fd)
    finally:
        os.close(fd)


def _real(fd: int, name: str) -> str:
    """La ruta de verdad de lo que está abierto."""
    try:
        return os.readlink(f"/proc/self/fd/{fd}").removesuffix(" (deleted)")
    except OSError:
        return os.path.realpath(name)


def _mapped(pid: int, ino: int, dev: int | None = None) -> list[str]:
    """Con qué ruta tiene cargado ese proceso ese inodo. `dev`: None, en un contenedor (según el núcleo, sale el de su capa o
    el de debajo)."""
    where = None if dev is None else f"{dev >> 20:02x}:{dev & 0xFFFFF:02x}"
    try:
        with open(f"/proc/{pid}/maps", encoding="utf-8", errors="surrogateescape", newline="\n") as f:
            return list(dict.fromkeys(p[5].rstrip("\n").removesuffix(" (deleted)") for ln in f
                                      if len(p := ln.split(None, 5)) == 6 and p[4] == str(ino) and p[5].startswith("/")
                                      and where in (None, p[3])))
    except OSError:
        return []


def _on_disks(pid: int, minors: list[int]) -> str | None:
    """Algo que ese proceso tiene cargado de uno de esos discos loop. None: nada."""
    if not minors:
        return None
    where = {f"{snapseal.LOOP_MAJOR:02x}:{n:02x}" for n in minors}
    try:
        with open(f"/proc/{pid}/maps", encoding="utf-8", errors="surrogateescape", newline="\n") as f:
            return next((p[5].rstrip("\n").removesuffix(" (deleted)") for ln in f
                         if len(p := ln.split(None, 5)) == 6 and p[3] in where), None)
    except OSError:
        return None


def _changed_since(pid: int, since: int) -> str | None:
    """Algo que ese proceso tiene cargado para ejecutar y cambió después de esa hora (ns). None: nada."""
    from arx.modules import fusefence
    try:
        with open(f"/proc/{pid}/maps", encoding="utf-8", errors="surrogateescape", newline="\n") as f:
            rows = {(p[3], p[4]): (p[0], p[5]) for ln in f
                    if len(p := ln.rstrip("\n").split(None, 5)) == 6 and "x" in p[1] and p[5].startswith("/")}
    except OSError:
        return None
    for span, path in rows.values():
        try:
            if fusefence.proc_stat(f"/proc/{pid}/map_files/{span}").st_ctime_ns > since:
                return path.removesuffix(" (deleted)")
        except OSError:
            continue
    return None


def _written(fd: int) -> bool:
    """¿Lo tiene alguien abierto para escribir? Un arrendamiento de lectura solo se concede si no."""
    import fcntl
    try:
        fcntl.fcntl(fd, fcntl.F_SETLEASE, fcntl.F_RDLCK)
        fcntl.fcntl(fd, fcntl.F_SETLEASE, fcntl.F_UNLCK)
    except BlockingIOError:
        return True
    except OSError:                                   # este sistema de ficheros no los da
        return False
    return False


def _digests(fd: int) -> tuple[str, str]:
    sha, md5 = hashlib.sha256(), hashlib.md5(usedforsecurity=False)
    os.lseek(fd, 0, os.SEEK_SET)
    while chunk := os.read(fd, 1 << 20):
        sha.update(chunk)
        md5.update(chunk)
    return sha.hexdigest(), md5.hexdigest()
