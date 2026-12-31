"""0.1.3: lo que el gate niega en el núcleo, fijado (bpffs) para que siga mientras él se reinicia, se actualiza o vuelve.

Los programas del freno de emergencia (kbrake), de los poderes (kguard), de los ficheros valiosos (kshield) y de los módulos
y el BPF (modguard) vivían con el proceso del gate. Aquí está lo que comparten para no irse con él:

  - un latido, el mismo para todos (`arx_kept_hb`): el gate lo escribe cada segundo en un solo mapa;
  - la última pregunta antes de negar (`refuse`): con el gate al día se niega como siempre; sin él, lo que no depende de una
    lista se niega hasta que el latido caduca (bpflsm.GATE_GRACE_S), lo que sí depende deja pasar a quien nació después de
    la última vuelta del gate, y a nadie se le hace esperar a un gate que no está; caducado, nada niega;
  - lo decidido sin gate (`arx_kept_log`), que el siguiente lee y cuenta una vez;
  - los nombres (`Shelf`): cada enlace es `k_<módulo>_<gancho>` en el directorio del conjunto fijado de la autoprotección,
    que ya solo deja tocar el gate registrado. El gate nuevo engancha lo suyo, pone sus listas y solo entonces toma los
    nombres: lo de antes se suelta en ese momento, y en medio nunca falta quien niegue.

Quien vuelve (`arx_kept_heir`): el gate registrado se apunta ahí y lo que dejó el anterior ya no le niega nada a él, ni lo
apunta. Lo lleva `Handover`: apuntarse, heredar a quien estaba frenado, tomar los nombres, contar una vez lo que pasó y, al
irse, dejarlo o quitarlo todo.

Sin un cuaderno abierto (`current`), los programas salen byte a byte como sin este módulo.
"""

from __future__ import annotations

import errno
import os
import struct
import threading
import time

from arx.i18n import tr
from arx.modules import bpflsm as b
from arx.modules import vitals

ORPHAN_S = 10                       # sin latido más de esto, el gate no está (es el WatchdogSec de su unidad)
ORPHAN_NS = ORPHAN_S * 1_000_000_000
HB_NAME, LOG_NAME, HEIR_NAME = b"arx_kept_hb", b"arx_kept_log", b"arx_kept_heir"
MAX_LOG, MAX_HEIRS = 1024, 8
ANY = 0xFFFFFFFFFFFFFFFF            # «mayor cgroup visto» mientras no se ha mirado: ninguno es más nuevo
DENIED = 1 << 31                    # en la clave del registro: se negó (si no, se dejó pasar)
PREFIX = "k_"
MAPS = "k_m_"                       # los mapas que lee el gate siguiente
MAP_NAMES = ("hb", "log", "heir", "tgid", "cg")
MAX_SETS = 8                        # juegos de mapas a la vez: el de siempre (k_m_hb…) y los numerados (k_m_1_hb…)
OUT = "arx-out-"                    # carpeta de paso de lo que se suelta al irse (let_go)
NEW = "_new"                        # el nombre de paso, hasta que toma el suyo
FROZEN, FILES, POWER, MODULE, BPF, PINS, ASKED = range(1, 8)       # qué se decidió; solo se añade al final
KNOWN, LISTED, WAITS = "known", "listed", "waits"
SWEEP = (".", "system.slice", "user.slice", "machine.slice")   # dónde nacen los cgroups de los servicios y las sesiones
SWEEP_EVERY_S = 5.0

current: "Book | None" = None       # el del gate de este proceso


def fds() -> dict:
    """Los mapas del cuaderno abierto; vacío si no hay (los programas salen sin nada de esto)."""
    return current.fds if current is not None else {}


def _at(fd: int, slot: int, tag: str, out: str) -> list:
    """r0 = la entrada `slot` del latido."""
    return [b.st_w(10, -4, slot), b.ld_map_fd(1, fd), b.mov_reg(2, 10), b.add_imm(2, -4), b.call(b.HELPER_MAP_LOOKUP),
            ("jeq_imm", 0, 0, out)]


def refuse(verdict: list, what: int, kind: str = KNOWN, known=(), allow: str = "allow", tag: str = "kp",
           quiet=None) -> list:
    """Lo último de un programa que va a negar: `verdict` deja la respuesta en r0 y aquí se sale. `kind`, qué se hace sin
    gate: KNOWN, se niega; LISTED, también, salvo a un cgroup nacido después de su última vuelta; WAITS (`verdict` hace
    esperar al proceso), pasa. `known`: pares (registro, valor) que, de cumplirse, lo hacen KNOWN. `quiet(salida)`:
    instrucciones que, sin gate, pueden saltar a `salida` para dejar pasar sin apuntarlo. Lo que pasa va a `allow`, con r6-r9
    como estaban; la pila [-56, 0) se gasta."""
    maps = fds()
    if not maps:
        return [*verdict, b.exit_()]
    hb, log, home = maps["hb"], maps["log"], current.cgroup
    note, passed, total, new, orphan = (f"{tag}_{n}" for n in ("note", "pass", "total", "new", "orphan"))
    return [
        *_at(hb, 0, tag, allow),
        b.ldx_dw(1, 0, 0), b.stx_dw(10, 1, -48), b.ldx_dw(1, 0, 8), b.stx_dw(10, 1, -56),
        b.call(b.HELPER_KTIME), b.ldx_dw(1, 10, -48), b.sub_reg(0, 1),
        b.ld_imm64(2, b.GATE_GRACE_NS), ("jgt_reg", 0, 2, allow),
        b.ld_imm64(2, ORPHAN_NS), ("jgt_reg", 0, 2, orphan),
        *verdict, b.exit_(),
        orphan,
        *current.heirs(allow),
        *(quiet(allow) if quiet is not None else []),
        b.call(b.HELPER_CGROUP_ID), b.stx_dw(10, 0, -24),
        b.st_w(10, -16, b._s32(what | DENIED)),
        *[("jeq_imm", r, v, note) for r, v in known],
        *([b.ldx_dw(1, 10, -56), ("jgt_reg", 0, 1, passed)] if kind == LISTED else []),
        *([b.ld_imm64(1, home), ("jeq_reg", 0, 1, allow)] if kind == LISTED and home else []),   # el sitio del gate
        *([("ja", passed)] if kind == WAITS else [("ja", note)]),
        *([] if kind == KNOWN else [passed, b.st_w(10, -16, what)]),
        note,
        b.call(b.HELPER_UID_GID), b.stx_w(10, 0, -12),
        b.call(b.HELPER_KTIME), b.stx_dw(10, 0, -32), b.st_dw(10, -40, 1),
        b.ld_map_fd(1, log), b.mov_reg(2, 10), b.add_imm(2, -24), b.call(b.HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, new),
        b.mov_imm(1, 1), b.atomic_add_dw(0, 1, 0), b.ldx_dw(1, 10, -32), b.stx_dw(0, 1, 8), ("ja", total),
        new,
        b.ld_map_fd(1, log), b.mov_reg(2, 10), b.add_imm(2, -24), b.mov_reg(3, 10), b.add_imm(3, -40),
        b.mov_imm(4, 1), b.call(b.HELPER_MAP_UPDATE),                        # BPF_NOEXIST; lleno, queda el total
        total,
        *_at(hb, 1, tag, allow),
        b.mov_imm(1, 1), b.ldx_w(2, 10, -16),
        *([("jset_imm", 2, DENIED, tag + "_no")] if kind != WAITS else []),
        *([b.atomic_add_dw(0, 1, 8), ("ja", allow)] if kind != KNOWN else [("ja", allow)]),
        *([tag + "_no", b.atomic_add_dw(0, 1, 0), *verdict, b.exit_()] if kind != WAITS else [])]


def only_alive(verdict: list, allow: str = "allow", tag: str = "kl") -> list:
    """Como `refuse`, para lo que solo tiene sentido mientras el gate trabaja: sin él, pasa y no se apunta."""
    maps = fds()
    if not maps:
        return [*verdict, b.exit_()]
    return [*_at(maps["hb"], 0, tag, allow), b.ldx_dw(1, 0, 0), b.stx_dw(10, 1, -48),
            b.call(b.HELPER_KTIME), b.ldx_dw(1, 10, -48), b.sub_reg(0, 1),
            b.ld_imm64(2, ORPHAN_NS), ("jgt_reg", 0, 2, allow), *verdict, b.exit_()]


def _slot(n: int) -> bytes:
    return struct.pack("<I", n)


class Book:
    """El latido y el registro de este gate, y a quién deja paso lo suyo cuando él no esté. Latido: entrada 0, solo del gate: {cuándo latió, el mayor cgroup que ha visto}; entrada
    1, solo del núcleo: {negado sin gate, dejado pasar sin gate}."""

    def __init__(self) -> None:
        self.fds: dict[str, int] = {}
        self.high, self.offset, self.released = ANY, b.timens_monotonic_offset_ns(), False
        self.lock = threading.Lock()
        self._main = threading.Event()
        self.cgroup, self.task = _own_service(), _task_offsets()
        self.last = 0.0
        self.trouble: str | None = None
        try:
            self.fds["hb"] = b.map_create(4, 16, 2, HB_NAME, b.BPF_MAP_TYPE_ARRAY)
            self.fds["log"] = b.map_create(16, 16, MAX_LOG, LOG_NAME)
            if self.task:
                self.fds["heir"] = b.map_create(16, 4, MAX_HEIRS, HEIR_NAME)
            self.beat()
        except BaseException:
            self.close()
            raise

    def own_fds(self) -> list[int]:
        return list(self.fds.values())

    def heirs(self, allow: str) -> list:
        """Sin gate: a quien ya está apuntado para sustituirlo, nada. Usa [-48, -32) y r0-r3."""
        if "heir" not in self.fds:
            return []
        return [*b.current_ident(self.task, -48, True), *b.is_ident(self.fds["heir"], -48, allow)]

    def _write(self, when: int) -> None:
        b.map_update(self.fds["hb"], _slot(0), struct.pack("<QQ", when, self.high))

    def beat(self) -> None:
        """Vivo. Lo llama el bucle del gate cada segundo; suelto (`release`), no vuelve a latir."""
        with self.lock:
            if self.fds and not self.released:
                self._write(time.monotonic_ns() - self.offset)
                self.last = time.monotonic()

    def beat_due(self) -> None:
        """Desde los bucles del gate, en cada vuelta: una escritura por segundo."""
        if time.monotonic() - self.last >= 1.0:
            self.beat()

    def start_beating(self, every: float = 1.0, most: float = 120.0) -> threading.Thread:
        """Mientras el gate arranca (aún sin bucle), late un hilo; el bucle lo releva (`main_beats`). Con tope: un arranque
        colgado no lo mantiene."""
        def run() -> None:
            end = time.monotonic() + most
            while time.monotonic() < end and not self._main.wait(every):
                try:
                    self.beat()
                except Exception as _err:  # noqa: BLE001 - una vuelta que falla no deja sin latido a las demás
                    vitals.swallowed("kept.Book.start_beating", _err)
        t = threading.Thread(target=run, name="arx-kept", daemon=True)
        t.start()
        return t

    def main_beats(self) -> None:
        self._main.set()

    def seen_up_to(self, cgroup: int) -> None:
        """El mayor cgroup que existía en la última vuelta: los del núcleo solo crecen, y uno mayor nació después."""
        if cgroup > 0 and cgroup != self.high:
            self.high = int(cgroup)

    def leave(self) -> None:
        """El gate se va y otro vuelve: lo fijado sigue desde ya sin él (sin esperar a que falte el latido)."""
        self._main.set()
        with self.lock:
            if self.fds and not self.released:
                self.released = True
                self._write(max(0, time.monotonic_ns() - self.offset - ORPHAN_NS - 1))

    def release(self) -> None:
        """Nada niega desde ahora (parada con permiso, solo observar)."""
        self._main.set()
        with self.lock:
            if self.fds:
                self.released = True
                self._write(b.BEAT_RELEASED)

    def close(self) -> None:
        self._main.set()
        with self.lock:
            got, self.fds = self.fds, {}
        for fd in got.values():
            try:
                os.close(fd)
            except OSError:
                pass


def _own_service() -> int:
    """El id del cgroup del servicio en que corre este gate (systemd puede volver a usarlo para el siguiente); 0 si no es
    el de un servicio: el de una sesión es de cualquiera."""
    try:
        with open("/proc/self/cgroup", encoding="ascii", errors="replace", newline="\n") as f:
            at = next((ln[3:] for ln in f.read(8192).split("\n") if ln.startswith("0::")), "")
        return b.cgroup_id(at) or 0 if at.endswith(".service") else 0
    except (OSError, ValueError):
        return 0


def _task_offsets() -> dict | None:
    """Dónde está en task_struct lo que identifica a un proceso; None si no se sabe (nadie se apunta: lo de los nombres de
    PIN_DIR no se deja entonces sin gate)."""
    try:
        btf = b.kernel_btf(b.BTF_PATH)
        got = {"group_leader": btf.member("task_struct", "group_leader")}
        for name in ("start_boottime", "real_start_time"):
            try:
                got["start"] = btf.member("task_struct", name)
                break
            except (KeyError, ValueError, OSError):
                continue
        return got if len(got) == 2 and all(isinstance(v, int) for v in got.values()) else None
    except (KeyError, ValueError, OSError):
        return None


def open_book() -> "Book | None":
    """El cuaderno de este proceso; None si el núcleo no deja (entonces, como sin este módulo)."""
    global current
    if current is None and hasattr(os, "geteuid") and os.geteuid() == 0 and os.path.exists(b.BTF_PATH):
        try:
            current = Book()
        except (OSError, ValueError):
            current = None
    return current


def close_book() -> None:
    global current
    book, current = current, None
    if book is not None:
        book.close()


def lapsed(now: float | None = None) -> bool:
    """¿Lleva este gate sin latir lo bastante para que el núcleo lo dé por ausente? Con un segundo de margen."""
    book = current
    return book is not None and bool(book.fds) and \
        (time.monotonic() if now is None else now) - book.last >= ORPHAN_S - 1


def beat_due() -> str | None:
    """El latido, desde el bucle del gate. Por qué no se pudo; None si va bien o no hay cuaderno."""
    if current is None:
        return None
    current.main_beats()
    try:
        current.beat_due()
        current.trouble = None
    except OSError as e:
        current.trouble = f"{type(e).__name__}: {str(e)[:160]}"
    return current.trouble


def newest_cgroup(whole: bool = False) -> int:
    """El mayor id de cgroup que hay: el inodo de su carpeta. Mira donde nacen los servicios y las sesiones; con `whole`,
    todo el árbol (al irse en orden). 0 si no se pudo mirar."""
    from arx.modules import selfprotect
    top = 0
    todo = [*SWEEP] if not whole else ["."]
    while todo:
        at = todo.pop()
        try:
            rows = selfprotect._cg_entries(b.CGROUP_ROOT if at == "." else os.path.join(b.CGROUP_ROOT, at))
        except (OSError, selfprotect.NoTree):
            continue
        for name, is_dir, ino in rows:
            if is_dir:
                top = max(top, int(ino))
                if whole or (at == "user.slice" and name.startswith("user-")):
                    todo.append(name if at == "." else os.path.join(at, name))
    return top


def pin_name(module: str, hook: str) -> str:
    """bpffs no admite puntos."""
    return PREFIX + module + "_" + "".join(c if c.isalnum() else "_" for c in hook)


def left_in(path: str) -> list[str]:
    """Lo que hay fijado con estos nombres en ese conjunto; vacío si no se puede mirar."""
    try:
        return sorted(n for n in os.listdir(path) if n.startswith(PREFIX))
    except OSError:
        return []


def drop(path: str, names=None) -> list[str]:
    """Quita esos nombres (todos los de aquí, sin decir cuáles). Primero los enlaces; los mapas, después. Lo que sigue
    puesto al acabar (vacío: nada). Lanza OSError (EPERM) si el núcleo no deja: solo el gate registrado."""
    names = left_in(path) if names is None else list(names)
    for n in sorted(names, key=lambda n: n.startswith(MAPS)):
        try:
            os.unlink(os.path.join(path, n))
        except FileNotFoundError:
            pass
    return [n for n in left_in(path) if n in names]


def let_go(links, base: str | None) -> None:
    """Cierra enlaces sin esperar a que el núcleo los desenganche: fijados con un nombre de paso, el cierre es inmediato y
    al quitar el nombre los suelta él en segundo plano. `base`: el bpffs; el nombre va en una carpeta propia, porque en el
    conjunto ya no puede quitar nada quien ha dejado de estar registrado en él. Sin dónde fijarlos, se cierran como siempre."""
    links, slow, room = list(links), [], None
    if base and links:
        room = os.path.join(base, f"{OUT}{os.getpid()}-{os.urandom(6).hex()}")
        try:
            os.mkdir(room, 0o700)
        except OSError:
            room = None
    for i, fd in enumerate(links):
        name = os.path.join(room, str(i)) if room else None
        try:
            if name is None:
                raise OSError
            b.obj_pin(fd, name)
        except OSError:
            slow.append(fd)
            continue
        os.close(fd)
        try:
            os.unlink(name)
        except OSError:
            pass
    if room:
        try:
            os.rmdir(room)
        except OSError:
            pass
    if slow:
        b.close_links(slow)


def sweep_out(base: str) -> None:
    """Lo que un gate cortado a mitad de `let_go` dejara en su carpeta de paso, fuera."""
    try:
        rooms = [os.path.join(base, n) for n in os.listdir(base) if n.startswith(OUT)]
    except OSError:
        return
    for room in rooms:
        try:
            for n in os.listdir(room):
                os.unlink(os.path.join(room, n))
            os.rmdir(room)
        except OSError:
            continue


def _no(e: OSError) -> bool:
    """¿Lo ha negado un programa del núcleo (aún no es el gate registrado)? Lo de bpf(2) llega como BpfError, con su errno."""
    return e.errno in (errno.EPERM, errno.EACCES)


def shape_of(name: str) -> tuple[int, int, int] | None:
    return {"hb": (4, 16, 2), "log": (16, 16, MAX_LOG), "heir": (16, 4, MAX_HEIRS), "tgid": (4, 16, None),
            "cg": (8, 24, None)}.get(name)


def map_sets(path: str) -> list[str]:
    """Los juegos de mapas que hay ahí, por su principio: el de siempre (MAPS) y, detrás y por orden, los numerados: los de un
    gate que llegó con enlaces de otro aún puestos."""
    found = set()
    for n in left_in(path):
        number, _, name = n.removeprefix(MAPS).rpartition("_") if n.startswith(MAPS) else ("x", "", "")
        if name in MAP_NAMES and (not number or (number.isascii() and number.isdigit())):
            found.add(int(number or 0))
    return [f"{MAPS}{n}_" if n else MAPS for n in sorted(found)]


def programs_in(path: str) -> list[str]:
    """Los enlaces (los nombres que no son de un mapa) que hay fijados ahí."""
    return [n for n in left_in(path) if not n.startswith(MAPS)]


def open_left(path: str) -> dict[str, dict[str, int]]:
    """Los mapas que dejaron fijados ahí los gates anteriores, para leerlos y apuntarse: {juego: {nombre: descriptor}}, solo
    los que tienen la forma que este gate sabe leer. OSError (EPERM) si aún no se está registrado."""
    out: dict[str, dict[str, int]] = {}
    seen: set[int] = set()       # un gate que se fue a mitad de cambiarles el nombre deja el mismo mapa con dos: cuenta una vez
    try:
        for juego in map_sets(path):
            got = out.setdefault(juego, {})
            for name in MAP_NAMES:
                try:
                    fd = b.obj_get(os.path.join(path, juego + name), 0)
                except OSError as e:
                    if e.errno != errno.ENOENT:
                        raise
                    continue
                try:
                    i = b.map_info(fd)
                    ok = i["id"] not in seen and \
                        all(want in (None, has) for want, has in zip(shape_of(name), (i["key"], i["value"], i["max"])))
                except (OSError, KeyError):
                    ok = False
                if ok:
                    seen.add(i["id"])
                    got[name] = fd
                else:
                    os.close(fd)
    except BaseException:
        for fd in [fd for got in out.values() for fd in got.values()]:
            os.close(fd)
        raise
    return out


def read_left(fds_: dict[str, int], empty: bool = False) -> dict | None:
    """Lo que decidió el núcleo sin gate: {denied, passed, rows: [{cgroup, what, denied, uid, n, at_ns}]}; None sin ellos.
    `empty`: lo leído se quita de ahí, porque esos mapas siguen en uso y otro gate los volvería a leer."""
    if "hb" not in fds_ or "log" not in fds_:
        return None
    total = b._elem(b.BPF_MAP_LOOKUP_ELEM, fds_["hb"], _slot(1), bytes(16))
    denied, passed = struct.unpack("<QQ", total or bytes(16))
    rows, found = [], b.map_items(fds_["log"], 16, 16, MAX_LOG)
    if empty:
        b.map_update(fds_["hb"], _slot(1), bytes(16))
    for k, v in found.items():
        if empty:
            b.map_delete(fds_["log"], k)
        (cg, what, uid), (n, at) = struct.unpack("<QII", k), struct.unpack("<QQ", v)
        rows.append({"cgroup": cg, "what": what & ~DENIED, "denied": bool(what & DENIED), "uid": uid, "n": n, "at_ns": at})
    return {"denied": denied, "passed": passed, "rows": rows}


def beat_of(fd: int) -> tuple[int, int]:
    """La entrada del gate en un latido: (cuándo latió, el mayor cgroup que había visto)."""
    return struct.unpack("<QQ", b._elem(b.BPF_MAP_LOOKUP_ELEM, fd, _slot(0), bytes(16)) or bytes(16))


def in_force(when: int) -> bool:
    """¿Sigue negando lo que tiene este latido? Ni suelto ni caducado."""
    return when < b.BEAT_RELEASED and time.monotonic_ns() - b.timens_monotonic_offset_ns() - when <= b.GATE_GRACE_NS


def still_denying(path: str) -> bool:
    """¿Niega todavía lo que dejaron ahí los gates que ya no están? Basta un latido sin caducar ni suelto. Si alguno no se
    deja leer, sí."""
    return bool(programs_in(path)) and any_in_force(path, map_sets(path))


def any_in_force(path: str, sets: list[str]) -> bool:
    for juego in sets:
        try:
            fd = b.obj_get(os.path.join(path, juego + "hb"), b.BPF_F_RDONLY)
        except OSError as e:
            if e.errno != errno.ENOENT:
                return True
            continue
        try:
            if in_force(beat_of(fd)[0]):
                return True
        except OSError:
            return True
        finally:
            os.close(fd)
    return False


def object_id(fd: int) -> int | None:
    """El id del enlace o del mapa; None si ese descriptor ya no es ninguno."""
    try:
        with open(f"/proc/self/fdinfo/{fd}", encoding="ascii", errors="replace", newline="\n") as f:
            text = f.read(4096)
    except OSError:
        return None
    for line in text.split("\n"):
        if line.startswith(("link_id:", "map_id:")):
            value = line.split(":", 1)[1].strip()
            return int(value) if value.isdigit() else None
    return None


class Shelf:
    """Los nombres de este gate en el conjunto. `want`: {nombre: descriptor}; los módulos de `settled` ya han dicho todo lo
    suyo, y lo que quede de ellos de un gate anterior se quita (lo de los demás espera, y caduca solo)."""

    def __init__(self) -> None:
        self.path: str | None = None
        self.done: dict[str, int] = {}       # nombre → id del objeto que lo tiene
        self.why: str | None = None
        self.closed = False                  # el gate se va y no deja nada: ni un nombre más

    def sync(self, path: str | None, want: dict[str, int], settled, ident) -> bool:
        """Deja fijado lo de `want`, cada nombre de una vez (el de antes sigue hasta el cambio). ¿Cambió algo? `ident(fd)`:
        el id del objeto. OSError (EPERM) si el núcleo aún no lo deja."""
        if path != self.path:
            self.path, self.done = path, {}
        if not path:
            return False
        changed = False
        for name, fd in want.items():
            if self.closed:
                return changed
            oid = ident(fd)
            if oid is None or self.done.get(name) == oid:
                continue
            step = os.path.join(path, name + NEW)
            try:
                os.unlink(step)
            except FileNotFoundError:
                pass
            b.obj_pin(fd, step)
            if ident(fd) != oid:             # lo cerró otro hilo mientras tanto: ese descriptor ya es otra cosa
                os.unlink(step)
                continue
            os.replace(step, os.path.join(path, name))
            self.done[name], changed = oid, True
        heads = tuple(PREFIX + m + "_" for m in settled)
        gone = [n for n in left_in(path) if n not in want and n.startswith(heads)] if heads else []
        if gone:
            drop(path, gone)
            changed = True
        for n in [n for n in self.done if n not in want and n.startswith(heads or ("\0",))]:
            self.done.pop(n)
        return changed

    def clear(self) -> list[str]:
        """Todo fuera; lo que quedó puesto (vacío: nada)."""
        path, self.path, self.done = self.path, None, {}
        return drop(path) if path else []


WHOLE_EVERY_S = 60.0                # lo que hay en el directorio, entero, aunque nada de aquí haya cambiado
TELL_AFTER_S = 90.0                 # si algo no llega a cargar, lo del gate anterior se cuenta igual
LINEAGE_WAIT_S = 330.0              # más que lo que tarda en caducar lo del gate anterior
LEAVE_WAIT_S = 0.3                  # lo que la salida espera a la vuelta que otro hilo tenga a medias
COVER_WAIT_S = 20.0                 # la cobertura espera al linaje solo esto; después carga sin él y se rehace
MODULES = ("guard", "vault", "mod", "brake")
ALL_OFF = ("window", "off", "remove", "alone")              # salidas con permiso: nada se queda


class Handover:
    """De un gate al siguiente, dentro del conjunto fijado de la autoprotección (`Keeper.sec`)."""

    def __init__(self, keeper) -> None:
        self.keeper = keeper
        self.brake = lambda: (None, False)          # → (el freno, ¿ha dicho ya todo lo suyo?): lo pone el gate
        self.shelf = Shelf()
        self.turn = threading.RLock()
        self.over = False
        self.why: str | None = None
        self.born = time.monotonic()
        self.claimed: str | None = None             # en qué conjunto se ha apuntado
        self.left: dict[str, dict[str, int]] = {}   # los mapas de los gates anteriores, abiertos hasta contarlos
        self.maps_at: str | None = MAPS             # con qué nombres van los mapas de este (None: no caben más juegos)
        self.heir_since = 0.0
        self.took_brake = False
        self.settled: set[str] = set()
        self.sig, self.whole_at, self.swept = None, 0.0, 0.0

    def path(self) -> str | None:
        sec = getattr(self.keeper, "sec", None)
        return sec.path if sec is not None and getattr(sec, "pinned", False) and sec.path else None

    # ── volver ──
    def _listed(self, ids: dict) -> None:
        """Estos mapas, en la lista del conjunto. Si no caben (uno heredado, de una versión con menos sitio), el Keeper hace
        sitio en su vuelta (`_make_room`) y la siguiente de aquí lo pone todo en el conjunto nuevo."""
        try:
            self.keeper.sec.guard_ids(ids)
        except OSError as e:
            if e.errno in (errno.E2BIG, errno.ENOSPC):
                self.keeper.ids_full = True
            raise

    def claim(self) -> bool:
        """Este gate, ya registrado en el conjunto, se apunta en lo que dejó el anterior: desde aquí no le niega nada. Una
        vez por conjunto. ¿Apuntado (o no había nada)?"""
        path = self.path()
        if path is None or self.over:
            return False
        with self.turn:
            if self.claimed == path:
                return True
            try:
                left = open_left(path)
                for got in left.values():
                    if "heir" in got:
                        self._join(got["heir"])
                ids = {f"{MAPS}old_{juego}{n}": b.map_info(fd)["id"] for juego, got in left.items()
                       for n, fd in got.items()}
                if ids:
                    self._listed(ids)                # siguen siendo solo del registrado hasta que se cuenten
            except OSError as e:
                self.why = "waiting: not registered in the set yet" if _no(e) else f"{type(e).__name__}: {str(e)[:160]}"
                return False
            self._forget_left()
            sweep_out(os.path.dirname(path))
            number = 1 + max((int(j.removeprefix(MAPS).rstrip("_") or 0) for j in left), default=0)
            self.maps_at = f"{MAPS}{number}_" if len(left) < MAX_SETS else None
            self.claimed, self.left, self.heir_since = path, left, time.monotonic()
            self.took_brake, self.sig, self.why = False, None, None
            return True

    def _join(self, fd: int) -> None:
        """Este gate, entre los que sustituyen al dueño de ese mapa. Lleno de gates que ya no están, se vacía antes."""
        me = b.ident_key(*self.keeper._me())
        try:
            b.map_update(fd, me, struct.pack("<I", 1))
        except OSError as e:
            if e.errno not in (errno.E2BIG, errno.ENOSPC):
                raise
            for k in b.map_items(fd, 16, 4, MAX_HEIRS):
                b.map_delete(fd, k)
            b.map_update(fd, me, struct.pack("<I", 1))

    def _forget_left(self) -> None:
        for fd in [fd for got in self.left.values() for fd in got.values()]:
            try:
                os.close(fd)
            except OSError:
                pass
        self.left = {}

    def lineage_waits(self, most: float = LINEAGE_WAIT_S) -> bool:
        """¿Hay que esperar para tocar PIN_DIR? Lo que dejó el gate anterior lo sigue guardando y este aún no se ha apuntado."""
        if time.monotonic() - self.born > most or self.over or fds() == {}:
            return False
        try:
            sets = [self.path()] if self.path() else b.secret_sets()
        except OSError:
            return False
        return any(p != self.claimed and any(n.startswith(pin_name("guard", "pin_")) for n in left_in(p)) and
                   still_denying(p) for p in sets)

    # ── tener ──
    def _want(self) -> tuple[dict[str, int], set[str], tuple]:
        """Lo que este gate tiene enganchado y debe seguir sin él; qué módulos ya han dicho todo lo suyo; y de quién es."""
        k, want, settled = self.keeper, {}, set()
        kc, mg = getattr(k, "kc", None), getattr(k, "mg", None)
        brake, told = self.brake()
        vault = getattr(kc, "valuable", None)
        # lo recién cargado toma su nombre con sus listas ya puestas: hasta entonces sigue lo del gate anterior
        guard = kc is not None and getattr(k, "kc_ready", None) is kc and getattr(k, "_accounts_set", False)
        safe = getattr(kc, "valuable_told", False)
        mod = mg is not None and getattr(k, "mg_ready", None) is mg and not getattr(mg, "frozen", False)
        for module, links in (("guard", kc.kept_links() if guard else {}),
                              ("vault", dict(getattr(vault, "named", None) or {}) if safe else {}),
                              ("mod", dict(getattr(mg, "named", None) or {}) if mod else {}),
                              ("brake", dict(getattr(brake, "links", None) or {}))):
            want.update({pin_name(module, hook): fd for hook, fd in links.items() if isinstance(fd, int) and fd >= 0})
        if kc is not None:
            settled |= {"guard"} if guard and not self.lineage_waits() else set()
            settled |= {"vault"} if safe else set()
        elif getattr(k, "kc_mode", None) == "off":
            settled |= {"guard", "vault"}
        if mod or getattr(k, "mg_mode", None) == "off":
            settled.add("mod")
        if told:
            settled.add("brake")
        return want, settled, (kc, vault, mg, brake)

    def tick(self, now: float | None = None) -> bool:
        """Una vuelta: apuntarse, heredar, tomar los nombres y contar. Barata si nada ha cambiado. ¿Cambió algo?"""
        book = current
        if book is None or self.over:
            return False
        now = time.monotonic() if now is None else now
        if now - self.swept >= SWEEP_EVERY_S:
            self.swept = now
            book.seen_up_to(newest_cgroup())
        path = self.path()
        if path is None:
            self.claimed = self.sig = None
            return False
        if not self.claim():
            return False
        with self.turn:
            if self.over:
                return False
            brake = self.brake()[0]
            if brake is not None and not self.took_brake:      # antes de mirar si ya está todo lo suyo: cuenta lo heredado
                for got in reversed(self.left.values()):       # lo del último gate es lo más nuevo: lo de antes solo añade
                    if "tgid" in got or "cg" in got:
                        brake.inherit(got.get("tgid"), got.get("cg"))
                self.took_brake = True
            want, settled, owners = self._want()
            if owners[3] is not brake:                         # cambió entre medias: en la vuelta siguiente
                return False
            maps = dict(book.fds)
            if brake is not None:
                maps.update({"tgid": brake.tgid_fd, "cg": brake.cg_fd})
            sig = (path, tuple(sorted(want.items())), tuple(sorted(maps.items())), frozenset(settled), owners)
            changed = False
            if self.sig is None or sig[:4] != self.sig[:4] or any(a is not c for a, c in zip(owners, self.sig[4])) or \
                    now - self.whole_at >= WHOLE_EVERY_S:
                try:
                    changed = self._put(path, maps, want, settled)
                except OSError as e:
                    self.sig = None
                    self.why = "waiting: not registered in the set yet" if _no(e) else \
                        f"{type(e).__name__}: {str(e)[:160]}"
                    return False
                finally:
                    if self.shelf.closed:                      # la salida no esperó a esta vuelta: lo que ha puesto, fuera
                        self._drop_anyway(path)
                self.sig, self.whole_at, self.settled = sig, now, settled
            if self.left and (settled >= set(MODULES) or now - self.heir_since >= TELL_AFTER_S):
                self._tell()
            return changed

    def _put(self, path: str, maps: dict[str, int], want: dict[str, int], settled: set[str]) -> bool:
        """Toma los nombres. Mientras quede un enlace de otro gate, sus mapas siguen con los suyos (el que venga detrás se
        apunta en ellos, los hereda y los cuenta) y los de este van con otros; sin ninguno, los de este pasan a los de
        siempre y los demás se quitan. ¿Cambió algo?"""
        mine = self.shelf.done if self.shelf.path == path else {}
        others = [n for n in programs_in(path) if n not in mine]
        at = self.maps_at if others else MAPS
        theirs = [j for j in map_sets(path) if j + "hb" not in mine] if others else []
        if theirs and all(os.path.exists(os.path.join(path, j + "hb")) for j in theirs) and not any_in_force(path, theirs):
            settled = set(MODULES)                # caducó: ya no guarda nada, y no hay que esperar a cargar lo mismo
        if at is None and not settled >= set(MODULES):
            self.why = "waiting: too many gates left something in the set"
            return False
        changed = self._sync(path, at or MAPS, maps if want or not others else {}, want, settled)
        if at != MAPS and not [n for n in programs_in(path) if n not in self.shelf.done]:
            at, changed = MAPS, self._sync(path, MAPS, maps, want, settled) or changed
        gone = [n for n in left_in(path) if n.startswith(MAPS) and n not in {(at or MAPS) + m for m in maps}]
        if at is not None and at != MAPS:         # el freno de este ya lleva lo que aquellos tenían parado, y lo que soltó
            brake = "brake" in settled or any(n.startswith(pin_name("brake", "")) for n in want)
            gone = [n for n in gone if brake and n.endswith(("_tgid", "_cg"))]
        else:
            self.maps_at = MAPS
        if gone:
            drop(path, gone)
            changed = True
            for n in gone:
                self.shelf.done.pop(n, None)
        if self.maps_at == MAPS:                  # sin nombre ni enlace, esos ids ya no guardan nada
            now = {MAPS + m for m in maps}
            self._forget_ids(lambda n: n not in now and not (self.left and n.startswith(MAPS + "old_")))
        self.why = None
        return changed

    def _forget_ids(self, which) -> None:
        sec = self.keeper.sec
        sec.forget_ids([n for n in list(sec.ids) if n.startswith(MAPS) and which(n)])

    def _sync(self, path: str, at: str, maps: dict[str, int], want: dict[str, int], settled: set[str]) -> bool:
        named = {at + n: fd for n, fd in maps.items()}
        if named:
            self._listed({n: b.map_info(fd)["id"] for n, fd in named.items()})
        return self.shelf.sync(path, {**named, **want}, settled, object_id)

    def _tell(self) -> None:
        """Un solo aviso con lo que el núcleo decidió mientras no había gate, de todos los que faltaron; y los mapas de
        aquellos, cerrados (los que siguen fijados, a cero: ya está contado)."""
        total: dict = {"denied": 0, "passed": 0, "rows": []}
        pinned = map_sets(self.claimed) if self.maps_at != MAPS and self.claimed else []
        for juego, fds_ in self.left.items():
            try:
                got = read_left(fds_, empty=juego in pinned)
            except OSError:
                continue
            if got:
                total = {"denied": total["denied"] + got["denied"], "passed": total["passed"] + got["passed"],
                         "rows": total["rows"] + got["rows"]}
        self._forget_left()
        if self.maps_at == MAPS:
            try:
                self._forget_ids(lambda n: n.startswith(MAPS + "old_"))
            except OSError:
                pass
        if total["denied"] or total["passed"]:
            self.keeper.kept_told(total)

    # ── irse ──
    def drop_all(self) -> list[str]:
        """Lo fijado, fuera ya (la protección apagada con el gate en marcha). Lo que quedó puesto."""
        with self.turn:
            path = self.path()
            self.sig = self.claimed = None
            try:
                rest = self.shelf.clear() if self.shelf.path else (drop(path) if path else [])
            except OSError as e:
                self.why = f"{type(e).__name__}: {str(e)[:160]}"
                return left_in(path) if path else []
            self.why = tr("still pinned: {names}", names=", ".join(rest)) if rest else None
            return rest

    @staticmethod
    def _drop_anyway(path: str | None) -> list[str]:
        try:
            return drop(path) if path else []
        except OSError:
            return left_in(path)

    def leave(self, reason: str | None) -> list[str]:
        """El gate se va. Con permiso: nada fijado, y nada niega. Si no: sigue sin él hasta que vuelva o caduque. Lo que
        quedó puesto sin deber. Una vuelta a medias en otro hilo no retiene la salida: el latido se escribe igual."""
        if self.over:
            return []
        self.over = True                             # la vuelta siguiente ya no toca nada
        mine = self.turn.acquire(timeout=LEAVE_WAIT_S)
        try:
            path, book = self.path(), current
            rest: list[str] = []
            if reason in ALL_OFF:
                self.shelf.closed = True
                if book is not None:
                    try:
                        book.release()               # aunque algún nombre no se dejara quitar, ya no niega
                    except OSError as e:
                        self.why = f"{type(e).__name__}: {str(e)[:160]}"
                rest = self.drop_all() if mine else self._drop_anyway(path)
            elif book is not None:
                try:
                    book.seen_up_to(newest_cgroup(whole=True))
                    book.leave()
                except OSError as e:
                    self.why = f"{type(e).__name__}: {str(e)[:160]}"
                if path is not None and self.claimed == path:
                    b.set_aside(lambda links: let_go(links, os.path.dirname(path)))
            if mine:
                self._forget_left()
            return rest
        finally:
            if mine:
                self.turn.release()

    def status(self) -> dict:
        """Qué sigue en pie sin el gate: {on, why, hooks, modules, seconds}."""
        names = [n for n in list(self.shelf.done) if not n.startswith(MAPS)]
        why = self.why or (current.trouble if current is not None else None)
        if not names and why is None:
            why = "no maps" if current is None else "no pinned set" if self.path() is None else "starting"
        return {"on": bool(names), "why": why, "hooks": len(names), "seconds": b.GATE_GRACE_S,
                "modules": sorted({n.split("_")[1] for n in names})}


def failing(st) -> bool:
    """¿No sigue nada porque algo falló (y no porque aún esté cargando, o porque aquí no toque)?"""
    why = str(st.get("why") or "") if isinstance(st, dict) and not st.get("on") else ""
    return bool(why) and why not in ("no maps", "no pinned set", "starting") and not why.startswith("waiting")


def describe(st) -> str:
    """Lo de `status`, dicho para quien mira el estado."""
    st = st if isinstance(st, dict) else {}
    why = str(st.get("why") or "")
    told = {"no maps": tr("this kernel does not give the gate the maps for it"),
            "no pinned set": tr("the self-protection set is not pinned"),
            "starting": tr("the gate is still loading them")}.get(why, why[:200])
    if not st.get("on"):
        return tr("nothing: {why}", why=told or tr("the gate is not running"))
    names = {"guard": tr("privileges and Arx's own objects"), "vault": tr("valuable folders"),
             "mod": tr("kernel modules and BPF"), "brake": tr("what was stopped for ransomware")}
    text = tr("{n} programs stay in the kernel for up to {s} s while it comes back: {what}", n=int(st.get("hooks") or 0),
              s=int(st.get("seconds") or 0), what=", ".join(names[m] for m in st.get("modules") or () if m in names))
    return text + (tr(" (not up to date: {why})", why=told) if told else "")


def rows_of(got: dict, names: dict[int, str], most: int = 12, own=()) -> dict:
    """Lo leído (`read_left`), con el nombre de cada servicio o sesión que se conoce: lo del aviso. `own`, los cgroups de
    los servicios de Arx: que pregunten por sus propios objetos BPF (ASKED) no se cuenta; lo demás suyo, sí."""
    seen: dict[tuple, int] = {}
    rows = list(got.get("rows") or ())
    asked = sum(int(r["n"]) for r in rows if r["denied"] and r["what"] == ASKED and r["cgroup"] in own)
    if asked:
        rows = [r for r in rows if not (r["denied"] and r["what"] == ASKED and r["cgroup"] in own)]
        got = {**got, "denied": max(0, int(got.get("denied") or 0) - asked)}
    for r in rows:
        key = (bool(r["denied"]), int(r["what"]), names.get(r["cgroup"]) or f"uid {r['uid']}")
        seen[key] = seen.get(key, 0) + int(r["n"])
    top = sorted(seen.items(), key=lambda kv: (not kv[0][0], -kv[1]))[:most]
    return {"denied": int(got.get("denied") or 0), "passed": int(got.get("passed") or 0),
            "rows": [{"denied": d, "what": w, "who": who, "n": n} for (d, w, who), n in top]}


def finding(e: dict) -> dict:
    """Lo que el núcleo decidió mientras no había gate, en un solo hallazgo: medio si negó algo; si solo dejó pasar, informe."""
    label = {FROZEN: tr("writes of what was stopped for ransomware"), FILES: tr("changes in valuable folders"),
             POWER: tr("privileges"), MODULE: tr("kernel modules"), BPF: tr("BPF programs"),
             PINS: tr("Arx's own pinned objects"), ASKED: tr("requests for Arx's BPF objects by their id")}

    def those(denied: bool) -> str:
        return ", ".join(f"{r.get('who')}: {label.get(r.get('what'), '?')} ×{int(r.get('n') or 0)}"
                         for r in e.get("rows") or () if bool(r.get("denied")) is denied)
    denied, passed = int(e.get("denied") or 0), int(e.get("passed") or 0)
    parts = []
    if denied:
        parts.append(tr("while the gate was not running, the kernel refused {n} attempts by itself ({who})", n=denied,
                        who=those(True) or "?"))
    if passed:
        parts.append(tr("while the gate was not running, the kernel let through {n} requests that only the gate decides "
                        "({who})", n=passed, who=those(False) or "?"))
    return {"sev": "med" if denied else "info", "kind": "kernel_kept", "set": "kernel_kept", "item": "gate",
            "detail": "; ".join(parts),
            "why": tr("what the gate protects stays in the kernel while it restarts, and this is what happened meanwhile. If "
                      "you do not know who tried it, look at that service or account; why the gate stopped is in "
                      "journalctl -u arx-gate"),
            "target": {"denied": denied, "passed": passed, "rows": list(e.get("rows") or ())},
            "fp_key": f"kernel_kept|{int(float(e.get('at') or 0))}"}


def hush(path: str) -> bool:
    """Lo que los gates que ya no están dejaron fijado ahí deja de negar ya. ¿Se escribió en todos sus latidos? (Solo el
    registrado, o con el conjunto vacante.)"""
    said = []
    for juego in map_sets(path):
        try:
            fd = b.obj_get(os.path.join(path, juego + "hb"), 0)
        except OSError:
            said.append(False)
            continue
        try:
            b.map_update(fd, _slot(0), struct.pack("<QQ", b.BEAT_RELEASED, 0))
            said.append(True)
        except OSError:
            said.append(False)
        finally:
            os.close(fd)
    return bool(said) and all(said)


def clear_pins(wait: float = 2.0) -> list[str]:
    """Sin gate y con el conjunto ya quitado: lo que quedara en PIN_DIR, fuera, y comprobado. Lo que guardaba esos nombres se
    suelta en segundo plano: se insiste un momento. Lo que sigue puesto (vacío: nada)."""
    from arx.modules import kshield, unithome
    end = time.monotonic() + wait
    unithome.let_go()                      # antes de soltar lo que les contesta
    sweep_out(b.pin_root())
    while True:
        store = kshield.PinStore(create=False)
        store.clear()
        try:
            left = sorted(os.listdir(store.base))
        except OSError:
            return []
        if not left or time.monotonic() >= end:
            return left
        time.sleep(0.05)
