"""Arx · resumeguard — lo que Arx tiene parado sigue parado hasta que Arx lo suelte (A36)

SIGSTOP para un proceso, y SIGCONT lo reanuda: quien tenga su misma cuenta, o un depurador, puede mandárselo. Donde hay un
congelador de cgroup eso no basta para que vuelva a correr; esto vale también donde no lo hay. Dos partes:

`Still`, lo del núcleo: un mapa de lo retenido ({tgid: nacimiento}) y tres programas que niegan (EPERM) a cualquiera
SIGCONT hacia ello (task_kill y file_send_sigiotask) y engancharse a ello para depurarlo (ptrace_access_check). Con el
LSM `bpf` van a sus ganchos; sin él, a las mismas funciones security_* como fmod_ret, que no pide nada en `lsm=`. Quien lo
intentó queda apuntado. SIGKILL y lo demás llegan como siempre: se puede terminar un proceso retenido, y systemd para su
servicio: la señal con la que lo termina se queda pendiente mientras está parado, y el gate acaba con él sin que vuelva a
correr, para que ni parar el servicio ni apagar el equipo esperen a su plazo. Lo que reanuda el propio núcleo (un temporizador del proceso, su grupo huérfano) no pasa por ningún permiso: un
tracepoint avisa por el ringbuf urgente y el gate lo vuelve a parar en el acto.

`Held`, qué se retiene: lo que el gate paró (took) y lo que dicen los bloqueos activos (suspensiones y confinamientos),
que un hilo propio sigue mientras haya algo; en reposo no despierta. Lo que detuvo una persona no está en los bloqueos y
no se toca. Para soltar, el camino de siempre (kbrake.request_thaw): el gate quita la marca, reanuda y confirma.
"""
from __future__ import annotations

import os
import signal
import struct
import threading
import time

from arx.i18n import tr
from arx.modules import bpflsm as b
from arx.modules import bpfring, vitals

HOOKS = {"kill": "task_kill", "sigio": "file_send_sigiotask", "trace": "ptrace_access_check"}
BPF_MODIFY_RETURN = 26             # el attach_type de fmod_ret (5.7+)
SIGCONT = 18                       # los números de las señales en Linux
PTRACE_MODE_REALCREDS = 0x10       # ptrace(2) y process_vm_*: con las credenciales de verdad; /proc, con las de ficheros
MAX_HELD = 4096
VALUE = struct.Struct("<QQIIQ")    # nacimiento (ticks), negados, el último que lo intentó (tgid y uid) y negados a pid 1
ROUND_S = 2.0                      # con algo retenido, cada cuánto se repasa; sin nada, ninguna vuelta
# las señales con las que se termina un servicio (su KillSignal=): HUP, INT, QUIT, USR1, USR2, TERM, WINCH, PWR y las de tiempo
# real (RTMIN+3 y vecinas). Solo se miran cuando pid 1, o el systemd de la cuenta, acaba de mandar el SIGCONT que va detrás
ENDING = sum(1 << (s - 1) for s in (1, 2, 3, 10, 12, 15, 28, 30, *range(34, 65)))
MANAGERS = ("/usr/lib/systemd/systemd", "/lib/systemd/systemd")
ALONE_S = 600.0                    # lo que el gate paró y ningún bloqueo recogió: hasta cuándo se retiene
AGAIN_SAID = 3                     # reanudado por el propio núcleo tantas veces: se dice
KEY, REC = -4, -24                 # pila: la clave, y el registro del aviso (tipo, tgid, nacimiento)


def possible() -> str | None:
    """None si este equipo puede retener en el núcleo; si no, por qué."""
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        return tr("needs root")
    if not os.path.exists(b.BTF_PATH):
        return tr("this kernel has no BTF or no bpf() for this machine")
    return None


def offsets(btf: b.BTF) -> dict | None:
    out = {"tgid": btf.member("task_struct", "tgid"), "group_leader": btf.member("task_struct", "group_leader"),
           "birth": btf.member("task_struct", "start_boottime") or btf.member("task_struct", "real_start_time")}
    return None if any(v is None for v in out.values()) else out


def _find(off: dict, held_fd: int) -> list:
    """r7 = la tarea de destino: r8 = su entrada en el mapa, si es ese mismo proceso; si no, a «allow»."""
    return [b.ldx_w(1, 7, off["tgid"]), b.stx_w(10, 1, KEY), b.ld_map_fd(1, held_fd), b.mov_reg(2, 10),
            b.add_imm(2, KEY), b.call(b.HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, "allow"), b.mov_reg(8, 0),
            b.ldx_dw(1, 7, off["group_leader"]), ("jeq_imm", 1, 0, "allow"), b.ldx_dw(1, 1, off["birth"]),
            b.insn(0x37, 1, 0, 0, b.NSEC_PER_TICK), b.ldx_dw(2, 8, 0), ("jne_reg", 1, 2, "allow")]


def deny_program(kind: str, off: dict, held_fd: int) -> bytes:
    """task_kill(p, info, sig, cred), file_send_sigiotask(tsk, fown, sig) y ptrace_access_check(child, mode). Los dos
    primeros, solo con SIGCONT; el tercero, solo al engancharse. pid 1 (systemd manda SIGCONT tras cada SIGTERM) recibe
    la misma respuesta, y se cuenta aparte."""
    out = [b.mov_reg(6, 1)]
    if kind == "trace":
        out += [b.ldx_dw(2, 6, 8), b.mov_reg(3, 2), b.and_imm(3, b.PTRACE_MODE_ATTACH), ("jeq_imm", 3, 0, "allow"),
                b.and_imm(2, PTRACE_MODE_REALCREDS), ("jeq_imm", 2, 0, "allow")]
    else:
        out += [b.ldx_dw(2, 6, 16), ("jne32_imm", 2, SIGCONT, "allow")]
    out += [b.ldx_dw(7, 6, 0), ("jeq_imm", 7, 0, "allow"), *_find(off, held_fd),
            b.call(b.HELPER_PID_TGID), b.rsh_imm(0, 32), ("jeq_imm", 0, 1, "first"), b.stx_w(8, 0, 16),
            b.call(b.HELPER_UID_GID), b.stx_w(8, 0, 20),
            b.mov_imm(1, 1), b.atomic_add_dw(8, 1, 8),
            "deny", b.mov_imm(0, -b.EPERM), b.exit_(),
            "first", b.mov_imm(1, 1), b.atomic_add_dw(8, 1, 24), b.mov_imm(0, -b.EPERM), b.exit_(),
            "allow", b.mov_imm(0, 0), b.exit_()]
    return b.assemble(out)


def told_program(off: dict, held_fd: int, ring_fd: int, lost_fd: int) -> bytes:
    """signal_generate(sig, info, task, group, result), tracepoint crudo: SIGCONT ya entregado a algo retenido."""
    from arx.modules import kshield
    probe = kshield._pr
    out = [b.mov_reg(6, 1), b.ldx_dw(2, 6, 0), ("jne32_imm", 2, SIGCONT, "allow"),
           b.ldx_dw(7, 6, 16), ("jeq_imm", 7, 0, "allow"),
           *probe(KEY, 4, 7, off["tgid"]), ("jne_imm", 0, 0, "allow"),
           b.ld_map_fd(1, held_fd), b.mov_reg(2, 10), b.add_imm(2, KEY), b.call(b.HELPER_MAP_LOOKUP),
           ("jeq_imm", 0, 0, "allow"), b.ldx_dw(8, 0, 0),
           b.ldx_w(1, 10, KEY), b.stx_w(10, 1, REC + 4), b.st_w(10, REC, bpfring.KIND_RESUMED), b.stx_dw(10, 8, REC + 8),
           *bpfring.emit(ring_fd, lost_fd, REC, 16),
           "allow", b.mov_imm(0, 0), b.exit_()]
    return b.assemble(out)


class Still:
    """En arx-gate: carga y engancha. Si no se puede, BpfError. Como el freno, fuera del hilo que contesta al núcleo."""

    def __init__(self, on_resumed=None, btf_path: str = b.BTF_PATH, lsm: bool | None = None):
        with open(btf_path, "rb") as f:
            btf = b.BTF(f.read())
        self.off = offsets(btf)
        self.lsm = ("bpf" in b.lsm_list()) if lsm is None else lsm
        ids = {k: btf.find(btf.KIND_FUNC, ("bpf_lsm_" if self.lsm else "security_") + h) for k, h in HOOKS.items()}
        if self.off is None or ids["kill"] is None:
            raise b.BpfError(0, tr("this kernel's BTF lacks what keeping stopped processes stopped needs"))
        self.missing = sorted(k for k, v in ids.items() if v is None)
        self.fds: list[int] = []
        self.links: dict[str, int] = {}
        how = {} if self.lsm else {"prog_type": b.BPF_PROG_TYPE_TRACING, "attach_type": BPF_MODIFY_RETURN}
        try:
            self.held_fd = b.map_create(4, VALUE.size, MAX_HELD, b"arx_still")
            self.fds.append(self.held_fd)
            for kind, tid in ids.items():
                if tid is None:
                    continue
                fd, _log = b.prog_load(deny_program(kind, self.off, self.held_fd), tid, f"arx_still_{kind}".encode("ascii"), **how)
                self.fds.append(fd)
                self.links[kind] = b.attach(fd)
            self.told = self._told(on_resumed) if on_resumed is not None else None
        except BaseException:
            self.close()
            raise

    def _told(self, on_resumed) -> str | None:
        """El aviso de lo que reanuda el núcleo. None si queda puesto; si no, por qué (lo ve el repaso, en ROUND_S)."""
        from arx.modules import kshield
        ring, disp = bpfring.urgent()
        if disp is None:
            return bpfring.why() or "no ringbuf"
        fd = kshield._raw_load(told_program(self.off, self.held_fd, ring.fd, ring.lost_fd), b"arx_still_told")
        self.fds.append(fd)
        disp.on(bpfring.KIND_RESUMED, lambda raw: on_resumed(*struct.unpack_from("<IQ", raw, 4)))
        self.links["told"] = kshield._raw_attach(fd, "signal_generate")
        return None

    def mark(self, pid: int, birth: int) -> None:
        b.map_update(self.held_fd, struct.pack("<I", pid), VALUE.pack(birth, 0, 0, 0, 0))

    def unmark(self, pid: int) -> None:
        b.map_delete(self.held_fd, struct.pack("<I", pid))

    def denied(self) -> dict[int, tuple[int, int, int, int]]:
        """{pid: (veces negadas, el último tgid que lo intentó, su uid, veces negadas a pid 1)}, de lo retenido con alguna."""
        out = {}
        for k, v in b.map_items(self.held_fd, 4, VALUE.size).items():
            _birth, n, by, uid, first = VALUE.unpack(v[:VALUE.size])
            if n or first:
                out[struct.unpack("<I", k)[0]] = (n, by, uid, first)
        return out

    def close(self) -> None:
        links, self.links = list(self.links.values()), {}
        fds, self.fds = self.fds, []
        b.close_fds(fds, links=links)


def held_by_blocks(blocks) -> dict[int, tuple[int | None, str | None, float, float]]:
    """{pid: (nacimiento o None, su programa, desde cuándo, cuándo se paró)} de lo que los bloqueos activos tienen parado.
    «Desde cuándo» cuenta también el momento en que el bloqueo pasó a esperar a una persona, que no para nada."""
    from arx.modules.response import _base
    out: dict[int, tuple[int | None, str | None, float, float]] = {}
    for x in blocks if isinstance(blocks, list) else []:
        rv = x.get("revert") if isinstance(x, dict) else None
        if not isinstance(rv, dict) or x.get("intent"):
            continue
        pids = rv.get("pids") if rv.get("tool") == "sigstop" else rv.get("stopped") if rv.get("tool") == "confine" else None
        births = rv.get("births") if isinstance(rv.get("births"), dict) else {}
        exes = rv.get("stopped_exes") if isinstance(rv.get("stopped_exes"), dict) else {}
        times = []
        for v in (x.get("applied_t") or x.get("applied_at"), x.get("held_at")):
            when = _base._parse_dt(v) if isinstance(v, str) else None
            times.append(float(v) if isinstance(v, (int, float)) else when.timestamp() if when else 0.0)
        at = max(times)
        for pid in pids if isinstance(pids, list) else []:
            if isinstance(pid, int) and pid > 1 and pid != os.getpid():
                birth = births.get(str(pid))
                exe = exes.get(str(pid)) or rv.get("exe")
                if pid not in out or at >= out[pid][2]:
                    out[pid] = (birth if isinstance(birth, int) else None, exe if isinstance(exe, str) else None, at, times[0])
    return out


def _exe(pid: int) -> str | None:
    try:
        return os.readlink(f"/proc/{pid}/exe").removesuffix(" (deleted)")
    except OSError:
        return None


def _ending(pid: int) -> bool:
    """¿Tiene pendiente una señal con la que se termina un servicio? Parado, no la atiende."""
    try:
        with open(f"/proc/{pid}/status", "rb") as f:
            return any(int(line.split()[1], 16) & ENDING for line in f if line.startswith((b"SigPnd:", b"ShdPnd:")))
    except (OSError, ValueError, IndexError):
        return False


def _session_manager(pid: int) -> bool:
    """¿Es el systemd de la sesión de una cuenta (`systemd --user`), hijo de pid 1?"""
    if pid <= 1 or _exe(pid) not in MANAGERS:
        return False
    try:
        with open(f"/proc/{pid}/stat", "rb") as f:
            return f.read().rsplit(b")", 1)[1].split()[1] == b"1"
    except (OSError, IndexError):
        return False


class Held:
    """Lo retenido ahora. `tell(registro)`: a la cola de avisos del gate; `alive(pid)`: su nacimiento o None;
    `state(pid)`: su estado (`T` si está parado)."""

    def __init__(self, make_still, tell, alive, state, blocks=None, start: bool = True):
        self.tell, self.alive, self.state = tell, alive, state
        self.blocks = blocks or self._blocks
        self.lock = threading.Lock()
        self.held: dict[int, dict] = {}
        self.released: dict[tuple[int, int], float] = {}
        self.want: dict = {}          # held_by_blocks de la última lectura
        self.left: dict[tuple[int, int], float] = {}   # lo que ya corría en la primera lectura: cuándo paró el bloqueo leído
        self.pending = False          # hay algo en los bloqueos que todavía no se pudo retener
        self.blocks_changed = True
        self.first = True             # la primera lectura: lo que ya está parado, nada más
        self.published: list[int] | None = None
        self.wake, self.over = threading.Event(), threading.Event()
        self.worker = None
        self.still = make_still(self.resumed)
        if start:
            self.publish()
            self.worker = threading.Thread(target=self._loop, name="arx-still", daemon=True)
            self.worker.start()
            self.wake.set()

    @staticmethod
    def _blocks() -> list:
        from arx.modules.response import blocking
        return blocking._load_blocks()

    # ── del hilo que contesta al núcleo: marcar y soltar, sin tocar ficheros ──
    def took(self, pid: int, birth: int | None) -> None:
        """El gate acaba de parar este proceso."""
        if birth is None or pid <= 1:
            return
        with self.lock:
            rec = self.held.get(pid)
            if rec is None or rec["birth"] != birth:
                self._mark(pid, birth, block=False)
        self.wake.set()

    def _mark(self, pid: int, birth: int, block: bool) -> None:
        if pid not in self.held and len(self.held) >= MAX_HELD:
            return
        self.still.mark(pid, birth)
        self.released.pop((pid, birth), None)
        self.held[pid] = {"birth": birth, "block": block, "since": time.monotonic(), "denied": 0, "first": 0, "again": 0,
                          "stopped": False, "said": False}

    def _unmark(self, pid: int) -> None:
        if self.held.pop(pid, None) is not None:
            self.still.unmark(pid)

    def let_go(self, pid: int, birth: int | None = None, at: float | None = None) -> bool:
        """Deja de retenerlo (con `birth`, solo si es ese). True si lo estaba: quien llama lo reanuda."""
        with self.lock:
            rec = self.held.get(pid)
            now = self.alive(pid) if birth is None else birth
            if now is not None:
                self.released[(pid, now)] = max(self.released.get((pid, now), 0.0), at or time.time())
                while len(self.released) > MAX_HELD:
                    self.released.pop(next(iter(self.released)))
            if rec is None or (birth is not None and rec["birth"] != birth):
                return False
            self._unmark(pid)
        self.wake.set()
        return True

    def look(self) -> None:
        """Los bloqueos cambiaron."""
        self.blocks_changed = True
        self.wake.set()

    def resumed(self, pid: int, birth: int) -> None:
        """El núcleo entregó un SIGCONT a algo retenido: parado otra vez."""
        with self.lock:
            rec = self.held.get(pid)
            if rec is not None and rec["birth"] == birth and self.state(pid) not in ("T", "t", "Z", "X", ""):
                self._stop(pid, rec)

    def _stop(self, pid: int, rec: dict) -> None:
        from arx.modules import procsig
        if procsig.send(pid, signal.SIGSTOP, birth=rec["birth"]) and rec["stopped"]:
            rec["again"] += 1

    # ── del hilo propio ──
    def _loop(self) -> None:
        while not self.over.is_set():
            self.wake.wait(ROUND_S if self.held or self.pending else None)
            self.wake.clear()
            if self.over.is_set():
                break
            try:
                self.round()
            except Exception as err:  # noqa: BLE001 - se cuenta, y la vuelta siguiente lo intenta otra vez
                vitals.counted("resumeguard.Held._loop", err)
                self.over.wait(ROUND_S)

    def round(self) -> None:
        if self.blocks_changed:
            self.blocks_changed = False
            try:
                self.want = held_by_blocks(self.blocks())
            except BaseException:
                self.blocks_changed = True
                raise
            self.pending = True
        try:
            if self.pending:
                self._follow(self.want)
                self.first = False
            self._check()
            self.publish()
        except BaseException:
            self.pending = True           # la vuelta siguiente lo intenta otra vez, cambien o no los bloqueos
            raise

    @staticmethod
    def _asked() -> list[dict]:
        from arx.modules import kbrake
        return kbrake.pending_thaws(set())

    def _let_go_since(self, asked: list[dict], pid: int, birth: int, since: float) -> bool:
        """¿Se pidió soltarlo después de que se parara?"""
        return self.released.get((pid, birth), -1.0) >= since or any(
            e.get("pid") == pid and e.get("start") in (None, birth) and float(e.get("at") or 0) >= since for e in asked)

    def _follow(self, want: dict) -> None:
        asked, fresh, left, self.pending = self._asked(), [], {}, False
        for pid, (birth, exe, at, stopped) in want.items():
            now = self.alive(pid)
            if now is None or (birth is not None and now != birth):
                continue
            with self.lock:
                rec = self.held.get(pid)
                if rec is not None and rec["birth"] == now:
                    rec["block"] = True
                    continue
            state = self.state(pid)
            if self._let_go_since(asked, pid, now, at) or state in ("Z", "X", "") or (
                    birth is None and (exe is None or _exe(pid) != exe)):
                continue
            # lo que se sabe cuál es y corre, se vuelve a parar. Sin su nacimiento, solo se retiene lo que ya está parado; y lo
            # que corría al arrancar el gate se deja hasta que se pare, o hasta que un bloqueo posterior lo pare
            if state not in ("T", "t"):
                if birth is None:
                    continue
                if self.first or stopped <= self.left.get((pid, now), -1.0):
                    left[(pid, now)] = stopped if self.first else self.left[(pid, now)]
                    self.pending = True
                    continue
            fresh.append((pid, now, at))
        self.left = left
        for pid, rec in list(self.held.items()):
            if pid not in want and rec["block"]:
                with self.lock:           # su bloqueo terminó: quien lo quitó decide si sigue
                    self._unmark(pid)
        if not fresh:
            return
        self.publish(p for p, _birth, _at in fresh)   # antes de marcar: quien lo vaya a reanudar ya sabe que espera
        asked = self._asked()
        with self.lock:
            for pid, birth, at in fresh:
                if pid not in self.held and not self._let_go_since(asked, pid, birth, at):
                    self._mark(pid, birth, block=True)

    def _check(self) -> None:
        from arx.modules import procsig
        asked = None
        denied = self.still.denied() if self.held else {}
        news, again = [], []
        for pid in list(self.held):
            now, state = self.alive(pid), self.state(pid)
            with self.lock:
                rec = self.held.get(pid)
                if rec is None:
                    continue
                if now != rec["birth"] or (not rec["block"] and time.monotonic() - rec["since"] > ALONE_S):
                    self._unmark(pid)
                    continue
                if state in ("T", "t"):
                    rec["stopped"] = True
                elif state not in ("Z", "X", ""):
                    self._stop(pid, rec)
                n, by, uid, first = denied.get(pid, (0, 0, 0, 0))
                ended = (first > rec["first"] or n > rec["denied"] and _session_manager(by)) and _ending(pid)
                rec["first"] = first
                if ended:                 # se para su servicio, o la sesión de su cuenta: termina ya, sin volver a correr
                    procsig.send(pid, signal.SIGKILL, birth=rec["birth"])
                    rec["denied"] = n
                elif n > rec["denied"]:
                    asked = self._asked() if asked is None else asked
                    if not any(e.get("pid") == pid and e.get("start") in (None, now)
                               and float(e.get("at") or 0) >= time.time() - 2 * ROUND_S for e in asked):
                        news.append((pid, n - rec["denied"], by, uid))
                    rec["denied"] = n
                if rec["again"] >= AGAIN_SAID and not rec["said"]:
                    rec["said"] = True
                    again.append((pid, rec["again"]))
        if news:
            self.tell({"at": time.time(), "action": "resume_denied", "n": sum(x[1] for x in news),
                       "pids": sorted(x[0] for x in news)[:16], "by": news[-1][2], "uid": news[-1][3]})
        for pid, n in again:
            self.tell({"at": time.time(), "action": "resume_again", "n": n, "pids": [pid]})

    def publish(self, more=()) -> None:
        """Lo retenido, en su fichero: quien vaya a reanudar uno sabe que tiene que pedirlo y esperar."""
        from arx import config
        from arx.modules import kbrake
        pids = sorted({*self.held, *more})
        if pids != self.published and config.write_json(kbrake.still_path(), pids) is not False:
            self.published = pids

    def close(self) -> None:
        self.over.set()
        self.wake.set()
        if self.worker is not None:
            self.worker.join(timeout=5)
        with self.lock:
            self.held.clear()
        self.still.close()
        try:
            self.publish()
        except OSError:
            pass


def thaw(held: Held, pid: int, birth: int | None, at: float | None = None) -> None:
    """Lo que alguien pidió soltar: fuera la marca, y reanudado aquí mismo (quien lo pidió también lo hará)."""
    from arx.modules import procsig
    now = held.alive(pid)
    if now is not None and birth in (None, now) and held.let_go(pid, now, at):
        procsig.send(pid, signal.SIGCONT, birth=now)
