"""Arx · sysctlguard: el programa de sysctl de Arx en la raíz de cgroup2.

Un programa BPF_CGROUP_SYSCTL ve cada lectura y escritura de /proc/sys de los procesos de su cgroup y de los de dentro
antes de que ocurra. El de Arx, en la raíz, decide sobre tres claves (`KEYS`); las demás, y las lecturas, pasan:

  · `kernel.ftrace_enabled` se queda en 1 y `net.core.bpf_jit_enable` en 1 o 2 (los valores de ftguard.SWITCHES), también
    con la ventana de una cuenta;
  · `kernel.sysrq` puede perder funciones, no ganar otras que las de la base (las que tenía cuando se creó el conjunto).
    Con la ventana de una cuenta, cualquier valor; lo que se le dé entonces queda en la base.

Vive en el conjunto fijado (bpflsm, SEC_SYSCTL) y usa sus mapas: `occupied` (con el conjunto vacante deja pasar todo),
`knobs` y `tries`. Va enganchado sin enlace, así que sigue decidiendo mientras el gate vuelve; quitarlo es cosa del gate
registrado (bpflsm.sec_bpf_program). Hasta que el gate tiene su conjunto, uno provisional con mapas propios.

Donde no se puede poner (un servidor sin cgroup2), las dos primeras las guarda bpflsm.sec_switch_program: solo el gate abre
esos ficheros para escribir.

`SysctlGuard` lo tiene el gate (ftguard.Guard.cg): lo pone antes de su primer programa LSM, en cada vuelta mira que sigue
enganchado y el último (cada programa ve lo que dejó escrito el anterior), y quita los ajenos que cambian lo que se escribe o
que no dejan que las claves valgan lo que deben. De los ajenos cuenta lo que hacen, no de quién son: bpflsm.sec_prog_program
no da a nadie más uno que llame a bpf_sysctl_set_new_value, y los que solo miran se pueden poner (systemd-networkd lleva
uno, `sysctl_monitor`).
"""
from __future__ import annotations

import collections
import contextlib
import ctypes
import errno
import os
import struct
import threading
import time

from arx.i18n import tr
from arx.modules import bpflsm as b
from arx.modules import ftguard, procsys, vitals

PROG_TYPE = 23                    # BPF_PROG_TYPE_CGROUP_SYSCTL
HELPER_NAME, HELPER_NEW_VALUE = 101, 103        # bpf_sysctl_get_name, bpf_sysctl_get_new_value
F_MULTI = 2                       # BPF_F_ALLOW_MULTI: varios programas en el mismo cgroup
LINK_TYPE_CGROUP = 3
BPF_PROG_GET_NEXT_ID, BPF_LINK_GET_FD_BY_ID, BPF_LINK_GET_NEXT_ID, BPF_LINK_DETACH = 11, 30, 31, 34
MAX_PROGS = 64                    # los que caben en un cgroup (BPF_CGROUP_MAX_PROGS)
NAME = b"arx_sysctl"
SYSRQ_KEY = "kernel/sysrq"
KEYS = (ftguard.FTRACE_KEY, ftguard.JIT_KEY, SYSRQ_KEY)      # su orden es el «destino» que se anota en `tries`
OPENED = 8                        # y con esto sumado, la que alguien quiso abrir para escribir (sec_switch_program)
SYSRQ_ALL = 0x1FF                 # lo que vale kernel.sysrq = 1: todas las funciones
OWN_MAPS = ("tries", "occupied", "knobs")
WAIT_S, WAIT_MAX_S = 2.0, 300.0   # tras un fallo, la espera hasta volver a probar (se dobla)
JUDGE_EVERY_S = 60.0              # mientras un programa de los que ya había cambie lo que se escribe, cada cuánto se mira
JUDGE_TRIES = 3
UNKNOWN = 1                       # en KNOB_NEW_VALUE mientras se averigua: ninguna llamada lleva ese número (caería dentro de
#                                   __bpf_call_base, desde donde se cuentan)


def _imm64(dst: int, value: int) -> bytes:
    return b.insn(0x18, dst, 0, 0, b._s32(value & 0xFFFFFFFF)) + b.insn(0, 0, 0, 0, b._s32(value >> 32))


def _word(text: bytes) -> int:
    return int.from_bytes(text[:8].ljust(8, b"\0"), "little")


def _sysrq_value(knobs_fd: int) -> list:
    """r7 = los 8 primeros bytes escritos en kernel.sysrq: un decimal de una a tres cifras (sin ceros delante), con o sin
    salto de línea, cuyas funciones están todas en la base; si no, solo hasta `until` (r8 no se toca). Sigue en «allow» o
    en «bad»."""
    out = [b.st_w(10, -20, b.KNOB_SYSRQ), b.ld_map_fd(1, knobs_fd), b.mov_reg(2, 10), b.add_imm(2, -20),
           b.call(b.HELPER_MAP_LOOKUP), ("jeq_imm", 0, 0, "allow"),
           b.ldx_w(5, 0, 0), b.stx_w(10, 5, -24), b.ldx_dw(9, 0, 8),       # [r10-24] = la base; r9 = hasta cuándo
           b.mov_imm(4, 0), b.mov_reg(3, 7)]                                # r4 = el número; r3 = lo que queda por leer
    for i in range(3):
        out += [b.mov_reg(1, 3), b.and_imm(1, 0xFF),
                ("jeq_imm", 1, 0, "q_end" if i else "q_win"), ("jeq_imm", 1, 10, "q_nl" if i else "q_win"),
                b.add_imm(1, -48), ("jgt_imm", 1, 9, "q_win")]
        if i == 1:
            out += [("jeq_imm", 4, 0, "q_win")]                             # un cero delante: otra base
        out += [b.insn(0x27, 4, 0, 0, 10), b.insn(0x0F, 4, 1), b.rsh_imm(3, 8)]
    return out + [
        ("jeq_imm", 3, 0, "q_end"), ("jeq_imm", 3, 10, "q_end"), ("ja", "q_win"),
        "q_nl", b.rsh_imm(3, 8), ("jne_imm", 3, 0, "q_win"),
        "q_end", ("jne_imm", 4, 1, "q_bits"), b.mov_imm(4, SYSRQ_ALL),
        "q_bits", b.ldx_w(1, 10, -24), b.insn(0xA7, 1, 0, 0, -1), b.insn(0x5F, 4, 1),     # las que no están en la base
        ("jeq_imm", 4, 0, "allow"),
        "q_win", b.call(b.HELPER_KTIME), ("jgt_reg", 9, 0, "allow"),
        b.mov_imm(7, b.SYSRQ_MARK), ("ja", "note")]


def program(off: dict, m: dict) -> bytes:
    """El programa. ctx: struct bpf_sysctl {write, file_pos}. Devuelve 1 (sigue) o 0 (EPERM)."""
    out = [b.mov_reg(6, 1), b.ldx_w(1, 6, 0), ("jeq_imm", 1, 0, "allow"),                 # leer
           *[b.st_dw(10, at, 0) for at in (-120, -112, -104, -96)],
           b.mov_reg(1, 6), b.mov_reg(2, 10), b.add_imm(2, -120), b.mov_imm(3, 32), b.mov_imm(4, 0), b.call(HELPER_NAME),
           b.ldx_dw(7, 10, -120), b.ldx_dw(8, 10, -112), b.ldx_dw(9, 10, -104)]
    for i, key in enumerate(KEYS):
        name = key.encode("ascii")                   # caben en 24 bytes con su cero: la palabra que falta va a cero
        for reg, at in ((7, 0), (8, 8), (9, 16)):
            out += [_imm64(1, _word(name[at:at + 8])), ("jne_reg", reg, 1, f"k{i}")]
        out += [b.mov_imm(8, i), ("ja", "value"), f"k{i}"]
    out += [("ja", "allow"), "value", *b._sec_vacant(m["occupied"], "allow"),
            b.st_dw(10, -136, 0), b.mov_reg(1, 6), b.mov_reg(2, 10), b.add_imm(2, -136), b.mov_imm(3, 8),
            b.call(HELPER_NEW_VALUE), b.ldx_dw(7, 10, -136)]
    for i, key in enumerate(KEYS):
        if key not in ftguard.SWITCHES:
            continue
        out += [("jne_imm", 8, i, f"v{i}")]
        for v in ftguard.SWITCHES[key]:
            out += [("jeq_imm", 7, ord(v), "allow"), ("jeq_imm", 7, ord(v) | 0x0A00, "allow")]      # con salto de línea
        out += [("ja", "switch"), f"v{i}"]
    return b.assemble([
        *out, *_sysrq_value(m["knobs"]),
        "switch", b.mov_imm(7, b.SWITCH_MARK),
        "note", b.st_w(10, -16, 0),
        b.call(b.HELPER_CURRENT_TASK), b.mov_reg(3, 0), b.add_imm(3, off["tgid"]),
        b.mov_reg(1, 10), b.add_imm(1, -16), b.mov_imm(2, 4), b.call(b.HELPER_PROBE_READ_KERNEL),
        *b._note_try(m["tries"], -16, comm=off["comm"]),
        b.mov_imm(0, 0), b.exit_(),
        "allow", b.mov_imm(0, 1), b.exit_()])


def reference() -> bytes:
    """Un programa que solo llama a bpf_sysctl_set_new_value: de él sale el número que esa llamada lleva en este núcleo. No se
    engancha a nada."""
    return b.assemble([b.st_dw(10, -8, 0), b.mov_reg(2, 10), b.add_imm(2, -8), b.mov_imm(3, 2), b.call(b.SET_NEW_VALUE),
                       b.mov_imm(0, 1), b.exit_()])


# ── el núcleo ────────────────────────────────────────────────────────────────
def load(off: dict, m: dict) -> int:
    return b.prog_load(program(off, m), 0, NAME, prog_type=PROG_TYPE, attach_type=b.BPF_CGROUP_SYSCTL)[0]


def attach(cg_fd: int, prog_fd: int, flags: int = F_MULTI) -> None:
    b._sys(b.BPF_PROG_ATTACH, b._attr([(0, "I", cg_fd), (4, "I", prog_fd), (8, "I", b.BPF_CGROUP_SYSCTL),
                                       (12, "I", flags)]))


def detach(cg_fd: int, prog_fd: int) -> None:
    b._sys(b.BPF_PROG_DETACH, b._attr([(0, "I", cg_fd), (4, "I", prog_fd), (8, "I", b.BPF_CGROUP_SYSCTL)]))


def attached(cg_fd: int) -> tuple[int, list[int]]:
    """(cómo admite otros ese cgroup, los ids de sus programas de sysctl en el orden en que corren)."""
    ids = (ctypes.c_uint32 * MAX_PROGS)()
    buf = ctypes.create_string_buffer(b._attr([(0, "I", cg_fd), (4, "I", b.BPF_CGROUP_SYSCTL),
                                               (16, "Q", ctypes.addressof(ids)), (24, "I", MAX_PROGS)]), 128)
    b._sys(b.BPF_PROG_QUERY, buf)
    flags, n = struct.unpack_from("<I", buf.raw, 12)[0], struct.unpack_from("<I", buf.raw, 24)[0]
    return flags, [int(x) for x in list(ids)[:min(n, MAX_PROGS)]]


def prog_fd(prog_id: int) -> int:
    return b._sys(b.BPF_PROG_GET_FD_BY_ID, b._attr([(0, "I", prog_id)]))


def all_progs() -> list[int]:
    """Los ids de todos los programas BPF del núcleo."""
    out, at = [], 0
    while (at := b.next_id(BPF_PROG_GET_NEXT_ID, at)) is not None:
        out.append(at)
    return out


def describe(fd: int) -> dict:
    """Quién es un programa: {type, id, name, tag, uid}."""
    raw = b.obj_info(fd, b.PROG_INFO_SIZE)
    return {"type": struct.unpack_from("<I", raw, 0)[0], "id": struct.unpack_from("<I", raw, 4)[0],
            "tag": b.prog_tag(raw).hex(), "uid": struct.unpack_from("<I", raw, 48)[0],
            "name": raw[64:80].split(b"\0", 1)[0].decode("ascii", "replace")}


def link_of(prog_id: int) -> int | None:
    """Un descriptor del enlace de cgroup que lleva ese programa, o None si va enganchado sin enlace."""
    at: int | None = 0
    while (at := b.next_id(BPF_LINK_GET_NEXT_ID, at or 0)) is not None:
        try:
            fd = b._sys(BPF_LINK_GET_FD_BY_ID, b._attr([(0, "I", at)]))
        except OSError:
            continue
        keep = False
        try:
            raw = b.obj_info(fd, 64)
            keep = struct.unpack_from("<I", raw, 0)[0] == LINK_TYPE_CGROUP and \
                struct.unpack_from("<I", raw, 8)[0] == prog_id
            if keep:
                return fd
        except OSError:
            continue
        finally:
            if not keep:
                b._close_quiet(fd)
    return None


def _quiet_detach(cg_fd: int, fd: int, where: str) -> bool:
    """Quita del cgroup un programa que ya puede no estar (ENOENT). False si el núcleo no lo dejó."""
    try:
        detach(cg_fd, fd)
    except OSError as e:
        if e.errno != errno.ENOENT:
            vitals.swallowed(where, e)
            return False
    return True


def release_pinned(path: str) -> None:
    """Antes de quitar un conjunto fijado: su programa de sysctl deja el cgroup (va sin enlace: soltar el fichero no lo
    quita)."""
    from arx.modules import selfprotect
    try:
        fd = b.obj_get(path)
    except OSError as e:
        if e.errno != errno.ENOENT:
            vitals.swallowed("sysctlguard.release_pinned", e)
        return
    try:
        root = selfprotect._cg_root()
        if root is not None:
            _quiet_detach(root.fd, fd, "sysctlguard.release_pinned")
    finally:
        b._close_quiet(fd)


def _held_by_set(ids: list[int], but: str | None) -> int | None:
    """El programa de sysctl enganchado de un conjunto fijado y ocupado (que no sea `but`), si lo hay."""
    from arx.modules import selfprotect
    for path in b.secret_sets():
        if path == but:
            continue
        try:
            fd = b.obj_get(os.path.join(path, b.SEC_SYSCTL))
        except OSError:
            continue
        try:
            pid = describe(fd)["id"]
            if pid in ids and selfprotect._set_occupied(path):
                return pid
        except OSError as e:
            vitals.swallowed("sysctlguard._held_by_set", e)
        finally:
            b._close_quiet(fd)
    return None


def _closed_by_set(but: str | None) -> str | None:
    """El conjunto fijado y ocupado (que no sea `but`) cuyo gate aún no ha dicho que otros pueden poner programas de sysctl
    (KNOB_OPEN_TO_ALL), si lo hay: hasta que lo diga o se vaya, ponerlos solo lo deja a los suyos."""
    from arx.modules import selfprotect
    for path in b.secret_sets():
        if path == but:
            continue
        try:
            fd = b.obj_get(os.path.join(path, "knobs"), b.BPF_F_RDONLY)
        except OSError:
            continue                                     # de una versión sin ese mapa
        try:
            raw = b._elem(b.BPF_MAP_LOOKUP_ELEM, fd, struct.pack("<I", b.KNOB_OPEN_TO_ALL), bytes(16))
            if not struct.unpack_from("<I", raw or bytes(4))[0] and selfprotect._set_occupied(path):
                return path
        except OSError as e:
            if e.errno != errno.ENOENT:                  # (un mapa de antes, sin esa entrada)
                vitals.swallowed("sysctlguard._closed_by_set", e)
        finally:
            b._close_quiet(fd)
    return None


def sweep() -> None:
    """Al quitar Arx: los programas de sysctl de Arx que no lleva ningún conjunto ocupado dejan el cgroup."""
    from arx.modules import selfprotect
    root = selfprotect._cg_root()
    if root is None:
        return
    keep = _held_by_set(ids := attached(root.fd)[1], None)
    for i in ids:
        if i == keep:
            continue
        fd = prog_fd(i)
        try:
            if describe(fd)["name"] == NAME.decode():
                _quiet_detach(root.fd, fd, "sysctlguard.sweep")
        finally:
            b._close_quiet(fd)


def sysrq_mask(value: str | None) -> int | None:
    """Las funciones que da ese valor de kernel.sysrq (1 = todas), o None si no es un número."""
    if value is None or not value.isascii() or not value.isdigit():
        return None
    n = int(value) & 0xFFFFFFFF
    return SYSRQ_ALL if n == 1 else n


_offsets: list[dict | None] = [None]


def offsets(btf_path: str | None = None) -> dict:
    """tgid y comm de task_struct (de la BTF del núcleo, una vez por proceso)."""
    if _offsets[0] is None:
        btf = b.kernel_btf(btf_path)
        off = {k: btf.member("task_struct", k) for k in ("tgid", "comm")}
        if None in off.values():
            raise b.BpfError(errno.EOPNOTSUPP, "task_struct")
        _offsets[0] = off
    return _offsets[0]


# ── el del gate ──────────────────────────────────────────────────────────────
# ── qué hacen los programas de sysctl de otros (sec_prog_program) ──
def _set_knob(fds: dict, knob: int, value: int) -> None:
    b.map_update(fds["knobs"], struct.pack("<I", knob), struct.pack("<IIQ", value, 0, 0))


def read_knob(fds: dict, knob: int) -> int:
    """El primer número de esa casilla de `knobs`; 0 si no está."""
    try:
        return struct.unpack_from("<I", b._elem(b.BPF_MAP_LOOKUP_ELEM, fds["knobs"], struct.pack("<I", knob), b"\0" * 16))[0]
    except OSError as e:
        if e.errno != errno.ENOENT:
            raise
        return 0


def judge(fds: dict, fd: int) -> tuple[int, bool] | None:
    """Qué hace ese programa, que se acaba de pedir con `fd` (sec_prog_program lo dejó en `judged`): (su última llamada,
    ¿cambia lo que escriben los demás?). None si no se miró: no es de sysctl."""
    try:
        raw = b._elem(b.BPF_MAP_LOOKUP_ELEM, fds["judged"], struct.pack("<I", 0), b"\0" * 16)
    except OSError as e:
        vitals.swallowed("sysctlguard.judge", e)
        return None
    first, does, pid = struct.unpack_from("<III", raw)
    return (first, bool(does)) if pid == describe(fd)["id"] else None


def changes(fds: dict, prog_id: int) -> bool:
    """¿Cambia ese programa lo que escriben los demás? Uno que ya no está, no; uno de sysctl que no se pudo mirar, sí."""
    for _ in range(JUDGE_TRIES):         # `judged` guarda solo el último: otro hilo del gate pudo pedir uno entre medias
        try:
            fd = prog_fd(prog_id)
        except OSError as e:
            if e.errno != errno.ENOENT:
                vitals.swallowed("sysctlguard.changes", e)
            return e.errno != errno.ENOENT
        try:
            if (got := judge(fds, fd)) is not None:
                return got[1]
            kind = describe(fd)["type"]
            if kind not in (PROG_TYPE, b.PROG_TYPE_EXT):
                return False
        finally:
            b._close_quiet(fd)
    return kind == PROG_TYPE             # uno que sustituye a otro y no se miró: el otro no es de sysctl


def new_value_number(fds: dict) -> int:
    """El número que lleva bpf_sysctl_set_new_value en este núcleo: el de la llamada de `reference`, que se carga para eso
    (quien llama, dentro de selfprotect.creating_bpf)."""
    fd = b.prog_load(reference(), 0, b"arx_reference", prog_type=PROG_TYPE, attach_type=b.BPF_CGROUP_SYSCTL)[0]
    try:
        got, tries = judge(fds, fd), JUDGE_TRIES
        while got is None and (tries := tries - 1):         # entre medias, alguien pidió otro: el suyo, otra vez
            b._close_quiet(prog_fd(describe(fd)["id"]))
            got = judge(fds, fd)
    finally:
        b._close_quiet(fd)
    if got is None or not got[0]:
        raise b.BpfError(errno.ENODATA, "l_prog")
    return got[0]


def expect(fds: dict) -> bool:
    """Antes de enganchar l_prog en un conjunto que aún no sabe ese número: con UNKNOWN, los programas que solo miran se
    cargan mientras tanto (el de systemd-networkd, al arrancar); lo que se cargue entonces lo repasa `prime`. True si hay
    que llamarla."""
    try:
        if fds.get("knobs") is None or fds.get("judged") is None or read_knob(fds, b.KNOB_NEW_VALUE) not in (0, UNKNOWN):
            return False
        _set_knob(fds, b.KNOB_NEW_VALUE, UNKNOWN)
        return True
    except OSError as e:
        vitals.swallowed("sysctlguard.expect", e)
        return False


def prime(fds: dict) -> None:
    """Con l_prog recién enganchado y ANTES que l_bpf: apunta el número y, si ninguno de los programas que hay cambia lo que
    escriben los demás, deja que cualquiera con permiso ponga uno. Así el conjunto nunca niega al que solo mira. Si algo
    falla, sin número (todos cuentan) hasta que lo averigüe el gate (SysctlGuard._open_to_all)."""
    try:
        if fds.get("l_prog") is not None:
            _set_knob(fds, b.KNOB_NEW_VALUE, new_value_number(fds))
            if not any(changes(fds, i) for i in all_progs()):       # después del número: los de antes de él salen aquí
                _set_knob(fds, b.KNOB_OPEN_TO_ALL, 1)
            return
    except OSError as e:
        vitals.swallowed("sysctlguard.prime", e)
    try:
        if read_knob(fds, b.KNOB_NEW_VALUE) == UNKNOWN:
            b.map_delete(fds["knobs"], struct.pack("<I", b.KNOB_NEW_VALUE))
    except OSError as e:
        vitals.swallowed("sysctlguard.prime", e)


class SysctlGuard:
    """`state`: «on» (el suyo, enganchado y el último), «held» (el de un conjunto que otro proceso de Arx sujeta aún),
    «none» (este servidor no tiene cgroup2), «error» (`why`) u «off» (la autoprotección está apagada)."""

    def __init__(self, root=None, proc: str = "/proc"):
        self._root, self.proc = root, proc
        self.creating = contextlib.nullcontext      # el gate pone Keeper.creating: sus objetos nacen guardados
        self.state, self.why = "off", None
        self.fd: int | None = None                  # su programa, enganchado
        self.id: int | None = None
        self.tag: str | None = None
        self.maps: dict[str, int] | None = None     # los del provisional
        self.sec = None                             # el conjunto cuyos mapas usa
        self.held: int | None = None                # el programa del conjunto que sujeta otro («held»)
        self.base: int | None = None
        self.until = 0                              # hasta cuándo dura la ventana (CLOCK_MONOTONIC del núcleo)
        self.others: dict[int, dict] = {}           # los programas ajenos de la raíz, con lo que se sabe de ellos
        self._known = self._opened = None           # el conjunto que ya sabe qué mirar, y el que ya deja poner otros
        self._judge_next = 0.0
        self._seen: dict[int, int] = {}
        self._tries: list[dict] = []
        self._asked = None                          # el último conjunto con el que se probó
        self._told: tuple | None = None             # (conjunto, KNOB_OPEN) que se le escribió
        self._next, self._wait = 0.0, 0.0
        self._events: collections.deque = collections.deque(maxlen=64)
        self._lock = threading.RLock()

    # lo que usa el gate
    def round(self, wanted: bool = True, sec=None) -> list[dict]:
        """Al arrancar y en cada vuelta. `sec`: el conjunto fijado del gate, si ya está registrado en él. Devuelve los
        eventos nuevos."""
        with self._lock:
            if not wanted:
                self.leave()
            elif time.monotonic() >= self._next or sec is not self._asked:
                self._asked = sec
                try:
                    self._round(sec)
                    self._next = self._wait = 0.0
                except (OSError, ValueError) as e:
                    self.state, self.why = "error", f"{type(e).__name__}: {str(e)[:200]}"
                    self._wait = min(WAIT_MAX_S, 2 * self._wait or WAIT_S)
                    self._next = time.monotonic() + self._wait
            self._tell_open(sec)
            return [self._events.popleft() for _ in range(len(self._events))]

    def _tell_open(self, sec) -> None:
        """Con el programa de sysctl sin poner (un servidor sin cgroup2, o un fallo), quien guarda las claves es l_switch, que
        no mira qué se escribe; puesto, el de sysctl."""
        want = int(self.state in ("none", "error"))
        if sec is None or not sec.fds or sec.fds.get("knobs") is None or self._told == (sec, want):
            return
        try:
            b.map_update(sec.fds["knobs"], struct.pack("<I", b.KNOB_OPEN), struct.pack("<IIQ", want, 0, 0))
            self._told = (sec, want)
        except OSError as e:
            vitals.swallowed("sysctlguard.SysctlGuard._tell_open", e)

    def window(self, until_ns: int) -> None:
        """La ventana de una cuenta: hasta `until_ns` (CLOCK_MONOTONIC de este proceso; 0 la cierra), kernel.sysrq admite
        cualquier valor. Al cerrarse, lo que se le dio queda en la base."""
        with self._lock:
            self._keep_base()
            self.until = max(0, int(until_ns) - b.timens_monotonic_offset_ns()) if until_ns else 0
            try:
                self._write_knob()
            except OSError as e:
                vitals.swallowed("sysctlguard.SysctlGuard.window", e)

    def leave(self) -> None:
        """El gate se va, o la autoprotección se apaga: el programa que no está fijado en un conjunto deja el cgroup; el
        que lo está sigue con él."""
        with self._lock:
            ftguard.set_unblock(None)
            fd, self.fd, self.id = self.fd, None, None
            if fd is not None:
                pin = self._pin()
                cg = self._cg()
                if cg is not None and not (pin and os.path.exists(pin)):
                    _quiet_detach(cg.fd, fd, "sysctlguard.SysctlGuard.leave")
                b._close_quiet(fd)
            self._drop_maps()
            self.sec, self.base, self.until, self.held, self.others = None, None, 0, None, {}
            self.state, self.why, self._known, self._opened = "off", None, None, None

    def own_fds(self) -> list[int]:
        """Sin cerrojo: lo pide quien está creando otros objetos (Keeper.creating), y este los crea con el suyo tomado."""
        fd, maps = self.fd, self.maps
        return ([fd] if fd is not None else []) + list((maps or {}).values())

    def attempts(self) -> list[dict]:
        """Lo negado por el provisional (lo del fijado lo cuenta su conjunto)."""
        with self._lock:
            self._drain()
            out, self._tries = self._tries, []
            return out

    def _drain(self) -> None:
        if self.maps:
            with contextlib.suppress(OSError):
                self._tries += b.drain_tries(self.maps["tries"], self._seen)[0]

    def status(self) -> dict:
        with self._lock:
            return {"state": self.state, "why": self.why, "sysrq": self.base,
                    "guarded": self.sec.fds.get("l_bpf") is not None and self._judges()
                    if self.sec is not None and self.sec.fds else None,
                    "others": [{k: v for k, v in o.items() if k != "pending"} for _i, o in sorted(self.others.items())]}

    # una vuelta
    def _cg(self):
        if self._root is not None:
            return self._root()
        from arx.modules import selfprotect
        return selfprotect._cg_root()

    def _pin(self) -> str | None:
        path = getattr(self.sec, "path", None)
        return os.path.join(path, b.SEC_SYSCTL) if path else None

    def _round(self, sec) -> None:
        cg = self._cg()
        if cg is None:
            self.state, self.why = "none", None
            return
        ftguard.set_unblock(self.unblock)
        ids = attached(cg.fd)[1]
        if self.sec is not None and not self.sec.fds:
            self.sec = None                  # su conjunto ya no está: con mapas propios otra vez
            self._own_maps()
            self._put(cg)
        new = sec if sec is not None and sec is not self.sec and \
            all(sec.fds.get(n) is not None for n in OWN_MAPS) else None
        if new is not None or self.fd is None:
            # otro conjunto de Arx, ocupado, ya decide aquí (y solo quien esté registrado en él cambia los programas)
            self.held = _held_by_set(ids, getattr(new, "path", None))
            if self.held is not None:
                self.state, self.why = "held", None
                self._look(cg, ids)
                return
            closed = _closed_by_set(getattr(new, "path", None))
            if closed is not None:           # ni probarlo: se mira otra vez en la vuelta siguiente
                self.state, self.why = "error", f"{os.path.basename(closed)}: its gate has not opened it yet"
                self._look(cg, ids)
                return
            if new is not None:
                self._use(cg, new)
            else:
                self._own_maps()
                self._put(cg)
        elif self.id not in ids:
            self._events.append({"what": "lost", "key": NAME.decode(), "phase": "round"})
            self.until = 0                   # lo que valga kernel.sysrq ahora no entra en la base
            self._write_knob()
            self._put(cg)
        elif ids[-1] != self.id:
            self._put(cg)                    # otra vez el último
        self.state, self.why = "on", None
        self._open_to_all()
        self._look(cg, attached(cg.fd)[1])
        if self.base is None:
            self._start_base()               # no se pudo leer al empezar
            self._write_knob()
        if self.until:
            self._keep_base()
            self._write_knob()

    def _own_maps(self) -> None:
        if self.maps is not None:
            return
        maps: dict[str, int] = {}
        try:
            with self.creating():
                for name in OWN_MAPS:
                    ks, vs, n, kname = b.SEC_MAP_SPECS[name]
                    maps[name] = b.map_create(ks, vs, n, kname,
                                              flags=b.BPF_F_RDONLY_PROG if name in b.SEC_RDONLY_PROG else 0)
                b.map_update(maps["occupied"], struct.pack("<I", 0), struct.pack("<I", b.SET_SCHEMA))
                b.seed_tries(maps["tries"])
        except BaseException:
            for fd in maps.values():
                b._close_quiet(fd)
            raise
        self.maps, self._seen = maps, {}
        self._start_base()
        self._write_knob()

    def _drop_maps(self) -> None:
        maps, self.maps = self.maps, None
        for fd in (maps or {}).values():
            b._close_quiet(fd)

    def _maps(self) -> dict | None:
        return self.sec.fds if self.sec is not None else self.maps

    def _put(self, cg) -> None:
        """Carga el programa con sus mapas y lo engancha el último; el que hubiera suyo se quita después."""
        with self.creating():
            fd = load(offsets(), self._maps())
            try:
                who = describe(fd)
                self._attach(cg, fd)
                try:
                    if (pin := self._pin()) is not None:
                        b.replace_pin(fd, pin)
                except BaseException:
                    _quiet_detach(cg.fd, fd, "sysctlguard.SysctlGuard._put")
                    raise
            except BaseException:
                b._close_quiet(fd)
                raise
        old, self.fd, self.id, self.tag = self.fd, fd, who["id"], who["tag"]
        if old is not None:
            _quiet_detach(cg.fd, old, "sysctlguard.SysctlGuard._put")
            b._close_quiet(old)

    def _attach(self, cg, fd: int) -> None:
        try:
            attach(cg.fd, fd)
        except OSError as e:
            flags, ids = attached(cg.fd)
            if e.errno != errno.EPERM or flags & F_MULTI or not ids:
                raise
            for pid in ids:                  # un cgroup que no admite otro programa junto al que tiene
                self._evict(cg.fd, pid, "", "exclusive")
            attach(cg.fd, fd)

    def _use(self, cg, sec) -> None:
        """El conjunto del gate: sus mapas, con la base que ya lleve (o la de ahora), y el programa fijado en él. El que
        llevara el conjunto lo quita después `_look`."""
        was = self.sec
        self.sec = sec
        try:
            if not self._still_open():
                self._knob(b.KNOB_OPEN_TO_ALL, 0)
            self._start_base()
            self._write_knob()
            self._put(cg)
        except BaseException:
            self.sec = was
            raise
        self._drain()
        self._drop_maps()
        self._judge_next = 0.0

    def _still_open(self) -> bool:
        """¿Se queda abierto a los programas de otros este conjunto, que ya lo estaba (prime, o el gate anterior)? Pudo estar
        vacante: solo si, mirados ahora con el número que lleva, ninguno de los que hay cambia lo que escriben los demás."""
        try:
            if not self._judges() or read_knob(self.sec.fds, b.KNOB_NEW_VALUE) in (0, UNKNOWN):
                return False
            self._known = self.sec
            if not read_knob(self.sec.fds, b.KNOB_OPEN_TO_ALL) or any(self._changes(i) for i in all_progs()):
                return False
        except OSError as e:
            vitals.swallowed("sysctlguard.SysctlGuard._still_open", e)
            return False
        self._opened = self.sec
        return True

    # kernel.sysrq
    def _start_base(self) -> None:
        """La base: la del conjunto; en uno nuevo, la que ya llevara este gate o lo que vale ahora. La ventana, la de este
        gate."""
        with contextlib.suppress(OSError):
            raw = b._elem(b.BPF_MAP_LOOKUP_ELEM, self._maps()["knobs"], struct.pack("<I", b.KNOB_SYSRQ), b"\0" * 16)
            self.base = struct.unpack_from("<I", raw)[0]
            return
        if self.base is None:
            self.base = sysrq_mask(procsys.read(SYSRQ_KEY))

    def _keep_base(self) -> None:
        """Con la ventana abierta, o recién acabada (sin ella no se pudo cambiar), lo que vale ahora entra en la base."""
        if not self.until:
            return
        got = sysrq_mask(procsys.read(SYSRQ_KEY))
        if got is not None and self.base is not None:
            self.base |= got
        if self.until <= time.monotonic_ns() - b.timens_monotonic_offset_ns():
            self.until = 0

    def _write_knob(self) -> None:
        maps = self._maps()
        if maps is not None and self.base is not None and maps.get("knobs") is not None:
            b.map_update(maps["knobs"], struct.pack("<I", b.KNOB_SYSRQ), struct.pack("<IIQ", self.base, 0, self.until))

    # los de otros
    def _judge(self, fd: int) -> tuple[int, bool] | None:
        return judge(self.sec.fds, fd)

    def _judges(self) -> bool:
        """¿Está l_prog en el conjunto? Entonces se sabe qué hace cada programa."""
        return self.sec is not None and all(self.sec.fds.get(n) is not None for n in ("l_prog", "judged", "knobs"))

    def _open_to_all(self) -> None:
        """Dice al conjunto qué número lleva bpf_sysctl_set_new_value en este núcleo (el de la llamada de `reference`, que se
        carga para eso) y, si ninguno de los programas que ya hay la hace, que cualquiera con permiso puede poner uno.
        Mientras alguno la haga, se vuelve a mirar cada JUDGE_EVERY_S."""
        if not self._judges() or self._opened is self.sec or time.monotonic() < self._judge_next:
            return
        self._judge_next = time.monotonic() + JUDGE_EVERY_S
        try:
            if self._known is not self.sec:
                with self.creating():
                    number = new_value_number(self.sec.fds)
                self._knob(b.KNOB_NEW_VALUE, number)
                self._known = self.sec
            if not any(self._changes(i) for i in all_progs()):
                self._knob(b.KNOB_OPEN_TO_ALL, 1)
                self._opened = self.sec
        except OSError as e:
            vitals.swallowed("sysctlguard.SysctlGuard._open_to_all", e)

    def _knob(self, knob: int, value: int) -> None:
        _set_knob(self.sec.fds, knob, value)

    def _changes(self, prog_id: int) -> bool:
        return changes(self.sec.fds, prog_id)

    def _look(self, cg, ids: list[int]) -> None:
        """Los ajenos de la raíz. Los de Arx de antes, fuera. De los demás, el que cambia lo que escriben otros se quita y se
        dice, sea de quien sea; el que solo mira (el `sysctl_monitor` de systemd-networkd) se apunta y se queda. Hasta que el
        gate tiene su conjunto no se sabe qué hacen: quedan pendientes, y el de Arx, detrás de ellos."""
        theirs = [i for i in ids if i not in (self.id, self.held)]
        for gone in set(self.others) - set(theirs):
            del self.others[gone]
        for i in [i for i in theirs if self.others.get(i, {"pending": True})["pending"]]:
            try:
                fd = prog_fd(i)
            except OSError:
                continue
            try:
                who = describe(fd)
                if self.state == "on" and (who["tag"] == self.tag or who["name"] == NAME.decode()):
                    if _quiet_detach(cg.fd, fd, "sysctlguard.SysctlGuard._look"):
                        continue                 # el de un gate anterior sin conjunto que lo lleve
            except OSError as e:
                vitals.swallowed("sysctlguard.SysctlGuard._look", e)
                continue
            finally:
                b._close_quiet(fd)
            known = self.sec is not None and (self._known is self.sec or not self._judges())
            self.others[i] = {**who, "pending": not known}
            if known and (not self._judges() or self._changes(i)):
                self.others[i]["pending"] = True         # si no se deja quitar, otra vez en la vuelta siguiente
                if self._evict(cg.fd, i, "", "changes"):
                    del self.others[i]

    def _evict(self, cg_fd: int, prog_id: int, where: str, why: str, key: str | None = None) -> bool:
        """Quita de un cgroup un programa de sysctl ajeno (y su enlace, si va por enlace), y lo cuenta."""
        try:
            fd = prog_fd(prog_id)
        except OSError as e:
            vitals.swallowed("sysctlguard.SysctlGuard._evict", e)
            return False
        try:
            who = describe(fd)
            _take(cg_fd, fd, prog_id)
        except OSError as e:
            vitals.swallowed("sysctlguard.SysctlGuard._evict", e)
            return False
        finally:
            b._close_quiet(fd)
        self._events.append({"what": "evicted", "key": key or NAME.decode(), "prog": who, "cgroup": "/" + where,
                             "why": why, "phase": "round"})
        return True

    def unblock(self, key: str) -> bool:
        """El núcleo no deja escribir el valor de ese interruptor: los programas de sysctl ajenos de los cgroups de este
        proceso, fuera de uno en uno hasta que lo deje. El que se quitó sin ser él vuelve a su sitio si iba sin enlace;
        los que van por enlace, los últimos. True si quedó puesto."""
        good = ftguard.SWITCHES[key][0]
        with self._lock:
            root = self._cg()
            if root is None:
                return False
            for linked in (False, True):
                for rel in cgroup_chain(self.proc):
                    try:
                        cg_fd = root._dir(rel)
                    except OSError:
                        continue
                    try:
                        if self._unblock_in(cg_fd, rel, key, good, linked):
                            return True
                    except OSError as e:
                        vitals.swallowed("sysctlguard.SysctlGuard.unblock", e)
                    finally:
                        b._close_quiet(cg_fd)
        return False

    def _unblock_in(self, cg_fd: int, rel: str, key: str, good: str, linked: bool) -> bool:
        flags, ids = attached(cg_fd)
        for i in sorted(set(ids) - {self.id, self.held}):
            lfd = link_of(i)
            if lfd is not None:
                b._close_quiet(lfd)
            if (lfd is not None) != linked:
                continue
            back = prog_fd(i)
            try:
                if not self._evict(cg_fd, i, rel, "blocks", key):
                    continue
                if procsys.write(key, good).ok:
                    return True
                if not linked:
                    self._events.pop()
                    attach(cg_fd, back, flags)
            finally:
                b._close_quiet(back)
        return False


def _said(key: str, why: str) -> str:
    """`why`, y lo que pone ese valor al arrancar; si no es ninguno de esos sitios, qué hacer con el programa que lo cambia."""
    return f"{why}; {ftguard.set_at_boot(key) or tr('if that program is yours, take that setting out of it')}"


def denied_finding(e: dict) -> dict:
    """El hallazgo de un intento negado por el programa de sysctl o por el que guarda quién lo cambia (`self_denied` con
    SWITCH_MARK, SYSRQ_MARK o CGBPF_MARK)."""
    sig, at = e.get("sig"), e.get("target")
    out = {"kind": "self_tamper", "sev": "crit",
           "target": {"pid": e.get("sender"), "exe": e.get("exe"), "comm": e.get("comm")},
           "fp_key": f"self_tamper|kernel|{e.get('exe')}|{sig}"}
    if sig == b.CGBPF_MARK and at == b.SET_NEW_VALUE:
        what = tr("load or open a sysctl program that changes what others write")
        why = tr("while self-protection is on, a program like that is only for Arx's gate; those that only look can be used")
    elif sig == b.CGBPF_MARK and at != b.BPF_PROG_DETACH:
        out["sev"] = "med"
        what = tr("put a sysctl program on a cgroup")
        why = tr("Arx lets others be put once it has checked that no sysctl program of this server changes what others write; "
                 "until then, only its own")
    elif sig == b.CGBPF_MARK:
        what = tr("remove a sysctl program from a cgroup")
        why = tr("only Arx's gate removes the sysctl programs of the cgroups while self-protection is on")
    elif sig == b.SYSRQ_MARK:
        out["sev"] = "high"
        what = tr("give kernel.sysrq functions it did not have on this server")
        why = tr("if it was you: sudo arx protect unlock, change it, and Arx keeps the new value")
    elif isinstance(at, int) and OPENED <= at < OPENED + len(KEYS):
        key = ftguard.dotted(KEYS[at - OPENED])
        out.update(sev="high", fp_key=f"{out['fp_key']}|open|{key}")
        what = tr("open {key} to write", key=key)
        why = _said(KEYS[at - OPENED], tr("on this server only Arx's gate writes it, and it keeps it at 1"))
    else:
        key = ftguard.dotted(KEYS[at]) if isinstance(at, int) and 0 <= at < len(KEYS) else "?"
        out["fp_key"] += f"|{key}"
        what = tr("change {key}", key=key)
        why = _said(key.replace(".", "/"), tr("Arx's kernel programs need it at 1"))
    return {**out, "why": why,
            "detail": tr("the kernel stopped {comm} (pid {pid}, uid {uid}) when it tried to {what} ({n} time(s))",
                         comm=e.get("comm") or "?", pid=e.get("sender"), uid="?" if e.get("uid") is None else e["uid"],
                         what=what, n=e.get("n"))}


def _take(cg_fd: int, fd: int, prog_id: int) -> None:
    try:
        detach(cg_fd, fd)
        return
    except OSError as e:
        if e.errno != errno.ENOENT:
            raise
    lfd = link_of(prog_id)
    if lfd is None:
        return
    try:
        b._sys(BPF_LINK_DETACH, b._attr([(0, "I", lfd)]))
    finally:
        b._close_quiet(lfd)


def cgroup_chain(proc: str = "/proc") -> list[str]:
    """El cgroup de este proceso y los de encima, hasta la raíz («»)."""
    try:
        with open(f"{proc}/self/cgroup", encoding="utf-8", errors="replace", newline="\n") as f:
            rel = next((line.rstrip("\n")[3:] for line in f if line.startswith("0::")), "").strip("/")
    except OSError:
        rel = ""
    parts = rel.split("/") if rel else []
    return ["/".join(parts[:n]) for n in range(len(parts), -1, -1)]
