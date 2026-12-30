"""Arx · el relevo del gate durante una actualización del paquete (0.1.2, gatepin).

En una transacción del paquete de Arx el gate y el guardián se paran antes de que cambie el archivo (/usr/lib/arx/arx.pyz:
un zipapp se vuelve a abrir en cada import perezoso). Los conjuntos fijados de la autoprotección (sus secretos y el
backend del gate, que el núcleo sigue aplicando) no se quedan sin nadie: el guardián, antes de irse, lanza este proceso
(una unidad transitoria, arx-gate-relay.service, fuera de la transacción del apagado como el gate), espera a que tenga
todo su código cargado en memoria y lo registra en cada conjunto suyo que se quedaría vacante (solo en los que el núcleo
guarda de verdad). Desde ahí:

  · los conjuntos siguen ocupados: nadie de fuera quita ni mueve lo fijado (el backend incluido) ni pide sus mapas;
    el propio conjunto guarda al relevo (task_kill, ptrace y los ficheros de su cgroup y del de encima);
  · late por el gate: el núcleo sigue negando con la última política;
  · lo que el núcleo niega se apunta en el registro del gate (gate_events.jsonl), como cualquier negación;
  · sin gate que conteste, atiende las órdenes de las cuentas (abrir la ventana, el permiso de retirada) con los
    secretos que sujeta, con el mismo verificador que el gate (selfprotect.Keeper), en su propio socket;
  · cuando arranca el gate nuevo, lo comprueba: el criterio del relevo del guardián (el proceso principal de
    arx-gate.service, sin nada ajeno en su unidad ni en su memoria), su intérprete (el mismo fichero que el del relevo,
    o el de su paquete con el manifiesto sellado) y su .pyz (sha256 calculado aquí, contra el del paquete que el
    guardián aceptó para apartarse). Sin esa prueba no le pasa nada: sigue sujetando y lo avisa en crítico. Con ella,
    el gate prueba el conjunto con el núcleo (sin registrar y registrado: RELAY_CONTRACT), lo adopta con lo negado
    mientras tanto, y el relevo sale;
  · si nadie se presenta en RELAY_LATE_S, lo avisa él mismo (diario y notificación) y el guardián en crítico; sigue
    manteniendo la protección.

Se va sin pasar el conjunto solo por lo que dejaría irse al guardián: el final de un apagado (PID 1 ya es
systemd-shutdown, o un soft-reboot en su fase final), quitar Arx con permiso, la ventana de una cuenta (también la que
abre en él) o la protección apagada al arrancar; antes deja de latir. Una parada sin razón se niega y se cuenta, y se
vuelve a decidir mientras siga pidiéndose.
"""
from __future__ import annotations

import contextlib
import errno
import hashlib
import importlib
import json
import os
import signal
import struct
import sys
import time

UNIT = "arx-gate-relay.service"
STATE = "/run/arx/gate-relay.json"
FAKE_STATE = "/run/arx/gate-sets-not-arx.json"
RELAY_LATE_S = 600.0         # sin gate nuevo en este tiempo: crítico (el relevo y el guardián); el relevo sigue
POLL_S = 1.0                 # latido, lo negado y el gate nuevo, cada segundo (como el gate vivo)
REGISTER_WAIT_S = 20.0       # el guardián registra al relevo en cuanto contesta READY
HANDOVER_WAIT_S = 15.0       # el gate adopta el conjunto y en su repaso (2 s) quita al relevo de «who»
ACCOUNTS_RETRY_S = 10.0      # lo de las cuentas que no se pudo leer o atender
ACCOUNTS_TRIES = 5
VERIFY_RETRY_S = 10.0        # un gate rechazado se vuelve a mirar pasado este tiempo (o si cambia de proceso)
CREATE_TIMEOUT_S = 40.0      # lo más que espera el guardián a systemd-run (hasta READY)
REDECIDE_S = 60.0            # una parada negada se vuelve a decidir (cada 2 s) mientras dure esto
STALL_S = 120.0              # revisión N3: el bucle principal sin dar una vuelta en este tiempo: el vigía lo saca
# los ficheros de su cgroup que mandan sobre él sin pasar por task_kill (el núcleo manda la señal), y los del de encima
CG_FILES = ("cgroup.kill", "cgroup.freeze", "memory.max", "memory.high", "memory.swap.max", "pids.max", "cpu.max",
            "cpu.weight", "cpu.idle")
CG_PARENT_FILES = ("cgroup.kill", "cgroup.freeze")

# Lo que el relevo usa después de que el paquete cambie el archivo: cargado antes de contestar READY (preload).
PRELOAD = ("arx.config", "arx.i18n", "arx.locale_es", "arx.runcmd", "arx.modules.vitals", "arx.sdbus", "arx.relsig",
           "arx.sshsig", "arx.notify", "arx.accounts",
           "arx.modules.bpflsm", "arx.modules.selfprotect", "arx.modules.gate", "arx.modules.provenance",
           "arx.modules.pkgdb", "arx.modules.pkgseal", "arx.modules.aptchain", "arx.modules.fsworker",
           "arx.modules.statsig", "arx.modules.upgrade_permit", "arx.modules.service", "arx.modules.rpmtrust",
           "arx.modules.rpmdb", "arx.modules.arxprog", "arx.modules.unitcheck", "arx.modules.procid",
           "arx.modules.exeid", "arx.modules.pkgtx", "arx.modules.procsig")


def read_state(path: str = STATE) -> dict:
    try:
        with open(path, encoding="utf-8", newline="\n") as f:
            got = json.load(f)
        return got if isinstance(got, dict) else {}
    except (OSError, ValueError):
        return {}


def write_state(st: dict, path: str = STATE) -> None:
    from arx import config
    with contextlib.suppress(OSError):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        config.write_file(path, json.dumps(st))


_held: dict = {}            # el archivo con el que arrancó este proceso, abierto: {ruta: descriptor}


def _entries(files: dict) -> dict:
    """El índice de un zip sin la ruta desde la que se leyó (el primer campo; una carpeta sin entrada propia no trae nada)."""
    return {k: tuple(v)[1:] if v else None for k, v in files.items()}


def hold_archive(loader=None) -> bool:
    """El gate puede seguir en marcha con el paquete ya cambiado (hasta que el guardián nuevo esté registrado): lo que
    importe entonces sale del archivo con el que arrancó, que queda abierto, y no del que ocupa su sitio, cuyo índice
    es otro. False si Arx no corre desde un zipapp, o si el archivo ya no es el que se leyó al arrancar."""
    import zipimport
    loader = loader if loader is not None else globals().get("__loader__")
    path = getattr(loader, "archive", None)
    files = zipimport._zip_directory_cache.get(path) if isinstance(loader, zipimport.zipimporter) else None
    if not files:
        return False
    if path in _held:
        return True
    read = zipimport._get_data
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
    mine = f"/proc/self/fd/{fd}" if os.path.isdir("/proc/self/fd") else f"/dev/fd/{fd}"
    try:
        same = _entries(zipimport._read_directory(mine)) == _entries(files)
    except (ImportError, OSError):
        same = False
    if not same:
        os.close(fd)
        return False
    st = os.fstat(fd)
    ours = (st.st_dev, st.st_ino)

    def held(archive, entry):
        if archive == path:
            with contextlib.suppress(OSError):   # un hijo que cerró sus descriptores: el de la ruta, como siempre
                st = os.fstat(fd)
                if (st.st_dev, st.st_ino) == ours:
                    return read(mine, entry)
        return read(archive, entry)

    zipimport._get_data = held
    _held[path] = fd
    return True


def preload(cfg: dict | None = None) -> None:
    """Todo lo que usa el relevo, cargado ya: los módulos de Arx y lo que ellos importan al usarse por primera vez.
    Después, guard_imports() hace que un import de Arx que faltara falle (ImportError) en vez de leer el archivo nuevo
    con el índice del viejo."""
    for name in PRELOAD:
        importlib.import_module(name)
    # y el resto de Arx: lo que esos módulos importan al usarse por primera vez no se puede enumerar a mano
    import pkgutil

    import arx
    for info in pkgutil.walk_packages(arx.__path__, "arx."):
        if info.name.startswith(("arx.__main__", "arx.cli_")) or info.name in sys.modules:
            continue
        with contextlib.suppress(Exception):
            importlib.import_module(info.name)
    from arx.i18n import tr
    from arx.modules import selfprotect
    tr("{who} tried to run a file from a writable place ({zone})", who="-", zone="-")
    tr("▸ {unit}: holding Arx's self-protection set and the gate's kernel protection until the new gate starts",
       unit=UNIT)
    with contextlib.suppress(Exception):
        selfprotect._systemd_show("arx-gate.service", ("MainPID",))
    with contextlib.suppress(Exception):
        selfprotect.unit_foreign("arx-gate.service")
    with contextlib.suppress(Exception):
        selfprotect._gate_tampered(os.getpid())
    with contextlib.suppress(Exception):
        decide(selfprotect.StopPolicy(cfg or {}, unit=UNIT))   # lo que decide una parada (apagado, paquete, ventana)


class _NoLateImports:
    """sys.meta_path: un módulo de Arx que no se cargó antes de que el paquete cambiara el archivo no se carga."""

    def find_spec(self, name, path=None, target=None):
        if name == "arx" or name.startswith("arx."):
            raise ImportError(f"{UNIT}: {name} was not loaded before the package changed")
        return None


def guard_imports() -> None:
    if not any(isinstance(f, _NoLateImports) for f in sys.meta_path):
        sys.meta_path.insert(0, _NoLateImports())


def _tops() -> list[str]:
    """Los tmpfs de escritura para todos (donde vigila el backend): para dar la ruta de lo negado, que trae el inodo."""
    out = []
    try:
        with open("/proc/self/mounts", encoding="utf-8", errors="replace", newline="\n") as f:
            for line in f:
                p = line.split()
                if len(p) >= 3 and p[2] == "tmpfs":
                    with contextlib.suppress(OSError):
                        if os.stat(p[1]).st_mode & 0o002:
                            out.append(p[1])
    except OSError:
        pass
    return out[:16]


def file_digest(path: str, algo: str) -> str | None:
    """El resumen de un fichero, calculado en este proceso (sin trabajador: uno lanzado ahora sería código del archivo
    nuevo, revisión M3)."""
    try:
        h = hashlib.new({"sha256": "sha256", "md5": "md5", "sha1": "sha1", "sha512": "sha512",
                         "sha384": "sha384", "sha224": "sha224"}[algo])
    except (KeyError, ValueError):
        return None
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
    except OSError:
        return None
    return h.hexdigest()


def runs_arx(pid: int) -> str | None:
    """¿Corre el gate nuevo solo el programa de Arx (arxprog.why_not: su cuenta, su intérprete, lo que carga y lo que ve)?
    El intérprete, el mismo fichero que el del relevo, o el de su paquete con el manifiesto que Arx selló y verificó. None
    si vale; «no proof: …» si aún no hay con qué probarlo."""
    from arx.modules import arxprog
    why = arxprog.why_not(pid, strict=True)
    if why == arxprog.PENDING:
        return "no proof: the package of its interpreter is not verified yet"
    if why in (arxprog.REPLACED, arxprog.REMOVED):
        return "no proof: its interpreter was replaced after it started"
    return why


def parse_digest(spec: str | None) -> tuple[str, str] | str:
    """`--pyz-digest`: «algoritmo:resumen» del paquete aceptado, o «none:por qué»."""
    algo, _, val = str(spec or "none:missing").partition(":")
    if algo == "none" or not val:
        return (val or "missing").replace("_", " ")
    return algo, val.lower()


def _boottime() -> float:
    return time.clock_gettime(getattr(time, "CLOCK_BOOTTIME", time.CLOCK_MONOTONIC))


def file_ident(path: str) -> tuple | None:
    """Lo que cambia si cambia el fichero: dispositivo, inodo, tamaño, mtime y ctime en ns (el ctime lo pone el núcleo
    en cada cambio, también al restaurar el mtime)."""
    try:
        st = os.stat(path)
    except OSError:
        return None
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns


def _started_boot(pid: int) -> float | None:
    """Cuándo arrancó el proceso, en segundos del reloj de arranque (el de /proc/<pid>/stat), no en hora de pared."""
    from arx.modules import selfprotect
    st = selfprotect._stat(pid)
    if not st:
        return None
    try:
        tck = os.sysconf("SC_CLK_TCK")
    except (ValueError, OSError):
        tck = 100
    return st[1] / float(tck or 100)


def code_ok(pid: int, expect, seen: tuple | None = None) -> str | None:
    """¿El proceso corre el programa de Arx del paquete aceptado, intacto? None si sí; si no, por qué («no proof: …»
    cuando falta con qué probarlo: entonces tampoco pasa). El .pyz, con el resumen calculado aquí contra el del paquete
    que el guardián aceptó (`expect`); lo demás, runs_arx; y el .pyz no cambió después de que arrancara el
    proceso: `seen` = (identidad del fichero, desde cuándo la ve el relevo sin cambios, en el reloj de arranque). Revisión
    N4: por identidad y reloj de arranque, nunca el ctime contra la hora de pared (la pone root)."""
    from arx.modules import arxprog, selfprotect, service
    got = selfprotect._exe_argv(pid)
    ran = arxprog.program_of(got[1]) if got else None
    if ran is None or ran[0] != (service.PACKAGED_PYZ,) or not arxprog.is_role(ran[1], "arx-gate.service"):
        return "program"
    why = runs_arx(pid)
    if why:
        return why
    if not isinstance(expect, tuple):
        return f"no proof: {expect}"
    before = file_ident(service.PACKAGED_PYZ)
    got = file_digest(service.PACKAGED_PYZ, expect[0])
    if got is None or before is None:
        return "program"
    if got != expect[1]:
        return "program changed: not the one in the package that was accepted"
    if file_ident(service.PACKAGED_PYZ) != before:
        return "program changed while it was being checked"
    started = _started_boot(pid)
    if not seen or seen[0] != before or started is None:
        return "no proof: the program was not watched from before the gate started"
    if started < seen[1]:
        # lo que vio cambiar el relevo es posterior al arranque del gate; si es lo primero que vio, no se sabe
        return "program changed after the gate started" if len(seen) > 2 and seen[2] else \
            "no proof: the gate started before the relay was watching its program"
    return None


def verify_gate(pid: int, expect, seen: tuple | None = None) -> str | None:
    """El gate nuevo, con el criterio del relevo del guardián (_try_handover) y su código (code_ok)."""
    from arx.modules import selfprotect as sp
    if "arx-gate.service" in sp._ambiguous or sp._forged.get("arx-gate.service"):
        return "unverified"
    if not sp._looks_like_arx(pid, "arx-gate.service"):
        return "program"
    dropins, execs = sp.unit_foreign("arx-gate.service")
    if dropins or execs:
        return "foreign"
    tampered = sp._gate_tampered(pid)
    if tampered:
        return tampered
    return code_ok(pid, expect, seen)


def final_shutdown() -> bool:
    """¿El final de un apagado? PID 1 ya es systemd-shutdown, o un soft-reboot en su fase final (systemd «stopping»
    con su trabajo). Antes de eso el relevo sigue: si el apagado se cancela, no hay nada que devolver."""
    from arx.modules import selfprotect
    return selfprotect.pid1_shutting_down() or selfprotect.soft_reboot_ending()


def decide(policy) -> str | None:
    """Por qué puede irse el relevo sin pasar el conjunto (lo mismo que dejaría irse al guardián: StopPolicy.decide,
    con la ventana y los permisos de su propio verificador: revisión N2), salvo: un apagado solo al final
    (final_shutdown) y una actualización nunca (para eso está). Una transacción que QUITA Arx (ninguna versión que
    instalar) con el permiso de retirada, sí."""
    why = policy.decide()
    if why == "shutdown":
        return "shutdown" if final_shutdown() else None
    if why != "package":
        return why
    from arx.modules import upgrade_permit
    try:
        if upgrade_permit.transaction_packages(strict=True):
            return None
    except Exception:  # noqa: BLE001 - lo que no se puede leer no lo deja irse
        return None
    return "remove"


class Hold:
    """Un conjunto que el relevo sujeta: sus descriptores (para escribir: registrado, el conjunto se los da)."""

    def __init__(self, path: str):
        self.path = path
        self.who = self.occ = self.files = self.hb = self.denied = self.by = None
        self.kept: list[tuple[int, int]] = []        # latidos de lo demás fijado (kept): (descriptor, su mayor cgroup)
        self.offset = 0
        self.owed: dict = {}
        self.cg_keys: list[bytes] = []
        self.guarded = False
        self.dir_fd: int | None = None
        self.links: list[int] = []

    def open(self) -> None:
        from arx.modules import bpflsm, kept
        self.who = bpflsm.obj_get(os.path.join(self.path, "who"))
        self.occ = bpflsm.obj_get(os.path.join(self.path, "occupied"))
        self.files = bpflsm.obj_get(os.path.join(self.path, "files"))
        if os.path.exists(os.path.join(self.path, "g_link")):
            self.hb = bpflsm.gate_map_fd(self.path, b"arx_gate_hb", 0)
            self.denied = bpflsm.gate_map_fd(self.path, b"arx_denied", 0)
            if self.hb is None or self.denied is None:
                raise OSError("gate maps")
            self.by = bpflsm.gate_map_fd(self.path, bpflsm.BY_MAP, 0)   # sin él (un gate anterior), no se sabe la cuenta
        for juego in kept.map_sets(self.path):  # lo demás que dejó fijado el gate, y otro antes de él: lo que aún niega
            with contextlib.suppress(OSError):
                fd = bpflsm.obj_get(os.path.join(self.path, juego + "hb"), 0)
                try:
                    when, high = kept.beat_of(fd)
                except OSError:
                    when, high = bpflsm.BEAT_RELEASED, 0
                if kept.in_force(when):
                    self.kept.append((fd, high))
                else:                           # caducado o suelto: latir por él lo haría negar otra vez
                    os.close(fd)
        self.offset = bpflsm.timens_monotonic_offset_ns()
        self.guarded = all(os.path.exists(os.path.join(self.path, n)) for n in ("l_kill", "l_ptrace"))
        # pinguard: el directorio (O_PATH: el montaje de bpffs sigue aunque lo desmonten por encima) y los enlaces
        # fijados (si alguien pone otra cosa en su sitio, el programa no se suelta), sujetos mientras dure el relevo
        self.dir_fd = bpflsm.set_dir_fd(self.path)
        for n in bpflsm.SEC_LINKS:
            with contextlib.suppress(OSError):
                self.links.append(bpflsm.obj_get(os.path.join(self.path, n)))

    def guard_cgroup(self, cgroup: str) -> int:
        """Los ficheros de su cgroup (y cgroup.kill/freeze del de encima) entre los del conjunto: solo el gate
        registrado los abre. `systemctl kill -s KILL`, congelarlo o ponerle límites van por ahí y no por task_kill.
        Devuelve cuántos no pudo meter (lo dice el estado del relevo)."""
        from arx.modules import bpflsm, selfprotect
        base = os.path.join(selfprotect.CGROUP_ROOT, cgroup.lstrip("/"))
        names = [os.path.join(base, n) for n in CG_FILES] + \
            [os.path.join(os.path.dirname(base), n) for n in CG_PARENT_FILES]
        missing = 0
        for p in names:
            try:
                st = selfprotect._cg_stat(p, ns=False)   # desde la raíz abierta: un montaje encima no cambia cuáles son
                key = bpflsm.file_key(bpflsm.kernel_dev(st.st_dev), st.st_ino)
                bpflsm.map_update(self.files, key, struct.pack("<I", 1))
                self.cg_keys.append(key)
            except OSError:
                missing += 1
        return missing

    def unguard_cgroup(self) -> None:
        """Sus ficheros fuera de la lista (con el descriptor que tiene: el núcleo lo dio a un registrado y sigue
        valiendo). El inodo se reutilizaría para otro fichero."""
        from arx.modules import bpflsm
        for key in self.cg_keys:
            with contextlib.suppress(OSError):
                bpflsm.map_delete(self.files, key)
        self.cg_keys = []

    def beat(self) -> None:
        from arx.modules import bpflsm
        if self.hb is not None:
            bpflsm.map_update(self.hb, struct.pack("<I", 0), struct.pack("<Q", time.monotonic_ns() - self.offset))
        if self.kept:                       # sin caducar, y sabiendo que no hay gate: a nadie se le hace esperarlo
            from arx.modules import kept
            when = max(0, time.monotonic_ns() - self.offset - kept.ORPHAN_NS - 1)
            for fd, high in self.kept:
                bpflsm.map_update(fd, struct.pack("<I", 0), struct.pack("<QQ", when, high))

    def release_backend(self) -> None:
        """El programa fijado deja de negar ya (nadie se queda para apuntarlo)."""
        from arx.modules import bpflsm
        if self.hb is not None:
            with contextlib.suppress(OSError):
                bpflsm.map_update(self.hb, struct.pack("<I", 0), struct.pack("<Q", bpflsm.BEAT_RELEASED))
        for fd, _high in self.kept:
            with contextlib.suppress(OSError):
                bpflsm.map_update(fd, struct.pack("<I", 0), struct.pack("<QQ", bpflsm.BEAT_RELEASED, 0))

    def registered(self, key: bytes) -> bool:
        """¿Sigue esa entrada en «who»? Solo «no» si el núcleo dice que no está (ENOENT)."""
        from arx.modules import bpflsm
        try:
            return bpflsm._elem(bpflsm.BPF_MAP_LOOKUP_ELEM, self.who, key, b"\0" * 4) is not None
        except OSError as e:
            return getattr(e, "errno", None) != errno.ENOENT

    def close(self) -> None:
        for fd in (self.who, self.occ, self.files, self.hb, self.denied, self.by, self.dir_fd,
                   *(fd for fd, _high in self.kept), *self.links):
            if isinstance(fd, int) and fd >= 0:
                with contextlib.suppress(OSError):
                    os.close(fd)
        self.who = self.occ = self.files = self.hb = self.denied = self.by = self.dir_fd = None
        self.links, self.kept = [], []


class Relay:
    """El relevo registrado en sus conjuntos, con `key` = su entrada en «who» (la misma en todos)."""

    def __init__(self, paths, key: bytes, state: dict, expect=None):
        paths = [paths] if isinstance(paths, str) else list(paths)
        self.holds = [Hold(p) for p in paths]
        self.key, self.state, self.expect = key, state, expect
        self.total = 0
        self.units: dict[str, int] = {}
        self.first = self.last = None
        self.stops = 0
        self.rejected: dict[tuple, float] = {}
        self.alarmed: set[str] = set()
        self.tops = _tops()
        self.cgroup = None
        self.keeper = None
        self.cfg: dict = {}
        self.pyz_seen: tuple | None = None       # N4: (identidad del .pyz, desde cuándo sin cambios: reloj de
        #                                            arranque, ¿lo vio cambiar el relevo?)
        self.probes: list[int] = []
        self.told: dict[tuple, str] = {}          # N2: a qué gate se le dijo que el relevo atiende las cuentas
        self.before: tuple | None = None          # el gate que ya corría al empezar el relevo: (pid, comienzo)
        self.accounts_next: float | None = None   # cuándo toca (otra vez) lo de las cuentas; None: no las atiende
        self.accounts_tries = 0

    # compatibilidad con un solo conjunto (pruebas y el estado)
    @property
    def path(self) -> str:
        return self.holds[0].path

    def hold(self) -> None:
        from arx.modules import selfprotect
        for h in self.holds:
            h.open()
        self.cgroup = selfprotect._proc_cgroup(os.getpid())
        missing = 0
        for h in self.holds:
            if self.cgroup:
                missing += h.guard_cgroup(self.cgroup)
            h.beat()
        if missing:
            self.state["cg_missing"] = missing   # ficheros de su cgroup fuera del conjunto: el guardián lo dice
        if not all(h.guarded for h in self.holds):
            self.state["unguarded"] = True   # el núcleo no aceptó la guarda del relevo (L6): el guardián lo dice

    def beat(self) -> None:
        for h in self.holds:
            with contextlib.suppress(OSError):
                h.beat()

    def observe_pyz(self) -> None:
        """N4: la identidad del .pyz instalado, cada vuelta; si cambia, desde ahora (reloj de arranque)."""
        from arx.modules import service
        ident = file_ident(service.PACKAGED_PYZ)
        if ident is None:
            self.pyz_seen = None
        elif self.pyz_seen is None or self.pyz_seen[0] != ident:
            self.pyz_seen = (ident, _boottime(), self.pyz_seen is not None)   # (…, ¿lo vio cambiar?)

    def ask_local(self, req: dict, **_kw) -> dict | None:
        """N2: la ventana y los permisos del propio relevo, de su verificador en memoria (no por un socket)."""
        k = self.keeper
        op = req.get("op")
        if k is None or op not in ("status", "permit_check"):
            return None
        with k.state_lock:
            return k._dispatch(op, dict(req), os.getpid())

    def auth_for_gate(self) -> dict:
        """N6: los contadores de códigos y los fallos de su verificador, para el gate al que pasa el conjunto."""
        k = self.keeper
        if k is None:
            return {}
        with k.state_lock:
            return json.loads(json.dumps({x: k.auth.get(x) or {} for x in ("counters", "fails", "sk_counters")},
                                         default=str))

    def tell_gate(self, pid: int, start: int, why: str) -> None:
        """N2: al gate al que no le pasa el conjunto, que las cuentas las atiende el relevo (una vez por proceso y
        motivo)."""
        from arx.modules import selfprotect
        if self.told.get((pid, start)) == why:
            return
        r = selfprotect.ask_gate({"op": "relay_rejected", "path": self.holds[0].path, "why": why[:160]},
                                 timeout=2.0)
        if r and r.get("ok"):
            self.told[(pid, start)] = why

    def stalled(self, secs: float) -> None:
        """N3: el bucle principal no avanza. El vigía lo dice (sin esperar al diario), suelta el backend y sus ficheros
        de cgroup y deja el estado; su entrada en «who» se queda (el conjunto sigue guardando los secretos; el guardián
        lo dice en crítico). Después el proceso sale."""
        from arx.i18n import tr
        text = tr("🔴 {unit}: its main loop did not advance for {s} s; it leaves in order (the kernel lets go of the "
                  "gate's protection; the secrets stay guarded)", unit=UNIT, s=int(secs))
        self.state.update(phase="stalled", why=f"stalled {int(secs)} s", at=time.time())
        with contextlib.suppress(Exception):
            write_state(self.state)
        for h in self.holds:
            with contextlib.suppress(Exception):
                h.release_backend()
            with contextlib.suppress(Exception):
                h.unguard_cgroup()
        with contextlib.suppress(Exception):
            os.set_blocking(2, False)
            os.write(2, (text + "\n").encode("utf-8", "replace"))
        import threading
        t = threading.Thread(target=lambda: self._notify(text), daemon=True)
        t.start()
        t.join(5.0)

    def _notify(self, text: str) -> None:
        with contextlib.suppress(Exception):
            from arx import notify
            notify.send(text, self.cfg)

    def drain(self) -> int:
        """Lo negado desde la última vez, al registro del gate (el guardián lo lee de ahí). Cuántos intentos."""
        from arx.i18n import tr
        from arx.modules import bpflsm, gate
        names = None
        evs = []
        now = time.time()
        for h in self.holds:
            if h.denied is None:
                continue
            got = bpflsm.take_denials(h.denied, h.by, h.owed)
            if got and names is None:
                names = gate._cgroup_names()
            for d in got:
                w = gate.kernel_who((names or {}).get(d["cgroup"]) or "?", d.get("uid"))
                who = w.get("unit") or f"uid {w.get('uid')}"
                evs.append({"at": now, "path": None, "ino": d["ino"], "pid": None, "who": w,
                            "why": tr("{who} tried to run a file from a writable place ({zone})", who=who,
                                      zone="tmpfs") + tr(" · denied in the kernel while the gate was being replaced"),
                            "action": "denied", "mode": "prevent", "count": d["n"], "backend": "bpf-lsm",
                            "relay": True, "tops": list(self.tops)})
                self.total += d["n"]
                self.units[who] = self.units.get(who, 0) + d["n"]
                self.first = self.first or now
                self.last = now
        if evs:
            gate._append_events(gate._kernel_paths(evs))
        return sum(e["count"] for e in evs)

    def gap(self) -> dict:
        """Lo que se le pasa al gate nuevo: lo negado durante el hueco y las paradas negadas."""
        return {"n": self.total, "units": dict(sorted(self.units.items(), key=lambda kv: -kv[1])[:8]),
                "first": self.first, "last": self.last, "since": self.state.get("since"), "stops": self.stops}

    def registered(self) -> bool:
        return self.holds[0].registered(self.key)

    def primary(self) -> Hold:
        """El conjunto que adopta el gate: el que tiene su backend fijado, o el que guarda el fichero de los secretos,
        o el más nuevo. Los demás (si los hay) quedan ocupados por el gate (se le registra) sin que los adopte."""
        from arx.modules import bpflsm, selfprotect
        for h in self.holds:
            if os.path.exists(os.path.join(h.path, "g_link")):
                return h
        ident = selfprotect._totp_ident()
        if ident is not None:
            for h in self.holds:
                with contextlib.suppress(OSError):
                    if bpflsm.file_listed(h.files, ident[0], ident[1]):
                        return h
        return max(self.holds, key=lambda h: h.path)

    def alarm(self, why: str, text: str) -> None:
        """Un aviso crítico del propio relevo (una vez por motivo): su diario y, si hay, la notificación de Arx. Lo dice
        también el guardián (relay_findings), si corre."""
        self.state.setdefault("alarms", [])
        if why in self.alarmed:
            return
        self.alarmed.add(why)
        self.state["alarms"] = sorted(self.alarmed)
        # revisión N3 (observación): el diario y la notificación, en un hilo aparte; con la red caída la notificación
        # tarda hasta minutos, y el bucle que vigila el vigía no la espera
        import threading

        def say():
            with contextlib.suppress(Exception):
                print(text, flush=True)
            self._notify("🔴 " + text)
        threading.Thread(target=say, name="arx-relay-alarm", daemon=True).start()

    def handover(self, pid: int) -> bool:
        """Pasa el conjunto principal al gate comprobado con el contrato de los dos (selfprotect.hand_set: el gate lo
        prueba con el núcleo sin registrar y registrado) y espera a que lo adopte (su repaso quita al relevo de «who»).
        Los demás conjuntos quedan ocupados por el gate. True si lo adoptó."""
        from arx.modules import bpflsm, selfprotect
        main = self.primary()
        self.drain()
        self.state["phase"] = "handing"      # desde que el gate lo adopta, el conjunto (y lo que guarda) es suyo
        write_state(self.state)
        r = selfprotect.hand_set(main.path, main.who, pid, extra={"gap": self.gap(), "auth": self.auth_for_gate(),
                                                                  "probes": list(self.probes)})
        if not r.get("ok"):
            self.state["phase"] = "holding"
            self.state["why"] = f"handover: {r.get('why') or 'refused'}"
            return False
        end = time.monotonic() + HANDOVER_WAIT_S
        while time.monotonic() < end:         # lo que niegue el núcleo desde aquí lo lee el gate al adoptarlo
            if not main.registered(self.key):
                break
            self.beat()
            time.sleep(0.2)
        if main.registered(self.key):
            self.state["phase"] = "holding"
            return False
        st = selfprotect._stat(pid)
        gate_key = bpflsm.who_key(pid, bpflsm.ROLE_GATE, st[1]) if st else None
        for h in self.holds:
            h.unguard_cgroup()
            if h is main:
                continue
            with contextlib.suppress(OSError):
                if gate_key is not None:
                    bpflsm.map_update(h.who, gate_key, struct.pack("<I", 1))
                h.release_backend()
                bpflsm.map_delete(h.who, self.key)
        return True

    def leave(self, why: str) -> None:
        """Se va sin pasar el conjunto (una salida aceptada): deja de latir, se quita de «who» y, si no queda nadie,
        vacante (el siguiente lo descarta). Lo dice el guardián (fase «left»)."""
        from arx.modules import bpflsm
        self.drain()
        for h in self.holds:
            h.release_backend()
            h.unguard_cgroup()
            with contextlib.suppress(OSError):
                bpflsm.map_delete(h.who, self.key)
                if not bpflsm.map_items(h.who, 16, 4, bpflsm.MAX_WHO):
                    bpflsm.map_delete(h.occ, struct.pack("<I", 0))
                    if why == "remove":
                        # quitando Arx: el conjunto vacante se descarta ya (no se queda listando un fichero de secretos
                        # que el paquete va a borrar)
                        bpflsm.discard_set(h.path)
        self.state.update(phase="left", why=why, at=time.time(), gap=self.gap())
        write_state(self.state)

    def close(self) -> None:
        for h in self.holds:
            if h.cg_keys and h.files is not None:
                h.unguard_cgroup()
            h.close()
        if self.keeper is not None:
            srv = getattr(self.keeper, "_server", None)
            with contextlib.suppress(Exception):
                srv.close()
            from arx.modules import selfprotect
            with contextlib.suppress(OSError):
                os.unlink(selfprotect.RELAY_SOCK)

    def note_gate_before(self) -> None:
        """El gate de antes de la actualización, si aún corre: no es el nuevo que el relevo espera."""
        from arx.modules import selfprotect
        with contextlib.suppress(Exception):
            pid = selfprotect._main_pid("arx-gate.service")
            st = selfprotect._stat(pid) if pid else None
            if st:
                self.before = (pid, st[1])

    def gate_before_runs(self) -> bool:
        from arx.modules import selfprotect
        if self.before is None:
            return False
        st = selfprotect._stat(self.before[0])
        if st and st[1] == self.before[1]:
            return True
        self.before = None
        return False

    def accounts_turn(self, now: float) -> None:
        """Las cuentas, cuando no queda gate que las atienda: mientras corre el de antes, él contesta y sus secretos son
        suyos. Con lo que falte por leer (el TPM no contestó), otra vez cada ACCOUNTS_RETRY_S, y el estado lo dice."""
        if self.accounts_next is None or now < self.accounts_next:
            return
        if self.gate_before_runs():
            self.state["accounts"] = "gate"
            return
        self.accounts_next = now + ACCOUNTS_RETRY_S
        k = self.keeper
        if k is None:
            if self.accounts_tries < ACCOUNTS_TRIES:
                self.accounts_tries += 1
                self.serve_accounts()
            return
        if k.totp_wait:
            with contextlib.suppress(Exception), k.state_lock:
                k._auth_recheck_at = 0.0
                k._recheck_auth()
                k._load_held()
        self.state["accounts"] = "waiting" if k.totp_wait else "ready"

    def serve_accounts(self) -> None:
        """Sin gate que conteste, las órdenes de las cuentas (selfprotect.RELAY_OPS) con el verificador del gate y los
        secretos que el conjunto guarda (el núcleo deja al relevo registrado abrirlos)."""
        from arx.modules import selfprotect
        try:
            selfprotect._PREPARED["totp_key"] = selfprotect.totp_data_key(create=False)
            k = selfprotect.Keeper(self.cfg, watch_path=None)
            k.ops = selfprotect.RELAY_SERVED
            k.proof_sets = [h.path for h in self.holds]   # el reto solo con la guarda de ioctl y bloqueos en todos
            if not k.serve(selfprotect.RELAY_SOCK):
                raise OSError("socket")
            self.keeper = k
            self.state["accounts"] = "waiting" if k.totp_wait else "ready"
        except Exception as e:  # noqa: BLE001 - sin esto el relevo sigue sujetando; lo dice
            self.state["accounts"] = f"unavailable: {type(e).__name__}"

    def step(self, now: float) -> str | None:
        """Un repaso: latido, lo negado, su cgroup y el gate nuevo. «done» si lo pasó."""
        from arx.i18n import tr
        from arx.modules import selfprotect
        self.beat()
        with contextlib.suppress(OSError):
            self.drain()
        if not self.registered():
            # otro proceso registrado (el gate nuevo adoptado por otro camino) quitó al relevo: ya no guarda nada
            return "done"
        if self.keeper is not None:           # lo que hizo su verificador (una ventana, un permiso): al registro
            with contextlib.suppress(Exception):
                from arx.modules import gate
                evs = self.keeper.poll()
                if evs:
                    gate._append_events(evs)
        self.accounts_turn(now)
        cg = selfprotect._proc_cgroup(os.getpid())
        if self.cgroup and cg and cg != self.cgroup:
            self.alarm("moved", tr("🔴 {unit}: someone moved Arx's relay out of its unit ({cg}) while it holds the "
                                   "protection of an update", unit=UNIT, cg=cg))
        pid = selfprotect._main_pid("arx-gate.service")
        st = selfprotect._stat(pid) if pid else None
        if pid and st:
            key = (pid, st[1])
            if now - self.rejected.get(key, -1e9) >= VERIFY_RETRY_S:
                why = verify_gate(pid, self.expect, self.pyz_seen)
                if why is None:
                    if self.handover(pid):
                        return "done"
                    if str(self.state.get("why") or "").startswith("handover: no answer"):
                        return None          # aún no contesta (arranca): otra vez en 1 s
                    self.rejected[key] = now  # lo rechazó (otro conjunto, el contrato…): otra vez en VERIFY_RETRY_S
                    if key == self.before:
                        return None
                    self.tell_gate(pid, st[1], str(self.state.get("why") or "handover"))
                    return None
                self.rejected[key] = now
                if key == self.before:
                    return None              # el de antes de la actualización: se espera al que arranque después
                self.tell_gate(pid, st[1], why)
                if self.state.get("why") != why:
                    print(tr("⚠ {unit}: the gate that started ({pid}) was not handed the set: {why}", unit=UNIT,
                             pid=pid, why=why), flush=True)
                self.state.update(why=why, gate=pid)
                if why.startswith(("no proof", "program changed", "interpreter", "environment", "code", "mounts")):
                    self.alarm("proof", tr("🔴 Arx's relay does not hand the protection to the gate that started after "
                                           "the update: {why}. It keeps holding it", why=why))
        return None


def run(paths, pyz_digest: str | None = None, probes: list | None = None) -> int:
    """`arx gate relay --set <conjunto> [--set …] --pyz-digest <alg:resumen> [--probe-pids …]` (lo lanza el guardián con
    systemd-run). `probes`: los hijos con que el guardián probó los conjuntos (sus negativas no son intentos: se lo dice
    al gate al pasarle el conjunto)."""
    from arx import config
    from arx.i18n import tr
    from arx.modules import bpflsm, gate, selfprotect, vitals
    vitals.tune_malloc(arenas=1)
    gate.secure_memory(UNIT)   # antes de cargar nada: la llave de datos y los secretos que sirve (serve_accounts)
    paths = [paths] if isinstance(paths, str) else list(paths)
    cfg = config.load_config() or {}
    preload(cfg)
    from arx.modules import fsworker
    fsworker.forbid_processes()      # los resúmenes, en un hilo de este proceso: el archivo de Arx puede ser ya otro
    me = os.getpid()
    st = selfprotect._stat(me)
    if st is None or not paths:
        return 1
    key = bpflsm.who_key(me, bpflsm.ROLE_RELAY, st[1])
    state = {"pid": me, "start": st[1], "set": paths[0], "sets": paths, "since": time.time(), "phase": "loading"}
    write_state(state)
    term: list[float] = []
    signal.signal(signal.SIGTERM, lambda *_a: term.append(time.monotonic()))
    signal.signal(signal.SIGINT, lambda *_a: term.append(time.monotonic()))
    signal.signal(signal.SIGIO, signal.SIG_IGN)      # nada suyo la usa: no lo termina
    gate._sd_notify("READY=1")
    relay = Relay(paths, key, state, parse_digest(pyz_digest))
    relay.cfg = cfg
    relay.probes = list(probes or [])[:32]
    relay.observe_pyz()
    relay.note_gate_before()
    # revisión N2: la ventana y los permisos, los de su propio verificador (no se pregunta a sí mismo por el socket ni
    # al gate al que no ha pasado el conjunto)
    policy = selfprotect.StopPolicy(cfg, unit=UNIT, ask=relay.ask_local)
    end = time.monotonic() + REGISTER_WAIT_S
    try:
        probe = Hold(paths[0])
        probe.who = bpflsm.obj_get(os.path.join(paths[0], "who"), bpflsm.BPF_F_RDONLY)
        while not probe.registered(key):
            if time.monotonic() > end:
                state.update(phase="failed", why="not registered")
                write_state(state)
                probe.close()
                return 1
            time.sleep(0.05)
        probe.close()
        relay.hold()
    except OSError as e:
        state.update(phase="failed", why=f"hold: {type(e).__name__}: {str(e)[:120]}")
        write_state(state)
        relay.close()
        return 1
    relay.accounts_next = time.monotonic()
    relay.accounts_turn(relay.accounts_next)
    guard_imports()
    state.update(phase="holding", held=time.time())
    write_state(state)
    print(tr("▸ {unit}: holding Arx's self-protection set and the gate's kernel protection until the new gate starts",
             unit=UNIT), flush=True)
    if isinstance(relay.expect, str):
        relay.alarm("proof", tr("🔴 Arx's relay has nothing to check the new gate against ({why}): it will not hand the "
                                "protection to it, and keeps holding it", why=relay.expect))
    redecide_until = 0.0
    last_decide = 0.0
    progress = [time.monotonic()]
    leaving = __import__("threading").Lock()
    watch = start_watch(relay, progress, leaving)
    try:
        while True:
            now = time.monotonic()
            progress[0] = now
            if final_shutdown():
                with leaving:
                    relay.leave("shutdown")
                return 0
            if term or (now < redecide_until and now - last_decide >= 2.0):
                fresh = bool(term)
                term.clear()
                last_decide = now
                why = None
                with contextlib.suppress(Exception):
                    why = decide(policy)
                if why:
                    with leaving:
                        relay.leave(why)
                    print(tr("▸ {unit}: leaving ({why}) without handing the set over; the kernel lets go of the gate's "
                             "protection", unit=UNIT, why=why), flush=True)
                    return 0
                if fresh:
                    relay.stops += 1
                    state["stops"] = relay.stops
                    redecide_until = now + REDECIDE_S
                    print(tr("⚠ {unit}: a stop without a reason was refused", unit=UNIT), flush=True)
            got = None
            try:
                got = relay.step(now)
            except Exception as e:  # noqa: BLE001 - el relevo no se cae por un repaso: lo dice y sigue latiendo
                state["why"] = f"{type(e).__name__}: {str(e)[:120]}"
            if got == "done":
                state.update(phase="done", at=time.time(), gap=relay.gap())
                write_state(state)
                print(tr("▸ {unit}: the new gate took the set over", unit=UNIT), flush=True)
                return 0
            late = time.time() - float(state["since"]) > RELAY_LATE_S
            if late:
                relay.alarm("late", tr("🔴 {unit}: no verified gate after {s} s; Arx's protection stays in the kernel "
                                       "and its relay keeps holding it ({why})", unit=UNIT, s=int(RELAY_LATE_S),
                                       why=state.get("why") or tr("no gate")))
            state.update(late=late, beat=time.time(), n=relay.total, stops=relay.stops)
            write_state(state)
            time.sleep(POLL_S)
    finally:
        watch.set()
        relay.close()


def start_watch(relay: Relay, progress: list, leaving, poll: float = POLL_S, stall: float = STALL_S,
                exit_fn=os._exit):
    """Revisión N3: en un hilo aparte del bucle que comprueba y avisa, el latido, la identidad del .pyz (N4), el final
    de un apagado (sale en el acto, sin esperar el plazo de systemd) y el vigía: si el bucle principal no da una vuelta
    en `stall` segundos, lo dice y sale en orden (Relay.stalled). Devuelve el evento que lo para."""
    import threading

    from arx.modules import vitals
    stop = threading.Event()

    def loop():
        while not stop.wait(poll):
            relay.beat()
            with contextlib.suppress(Exception):
                relay.observe_pyz()
            try:
                down = final_shutdown()
            except Exception:  # noqa: BLE001
                down = False
            if down:
                got = leaving.acquire(timeout=2.0)
                try:
                    with contextlib.suppress(Exception):
                        relay.leave("shutdown")
                finally:
                    if got:
                        leaving.release()
                exit_fn(0)
                return
            idle = time.monotonic() - progress[0]
            if idle > stall:
                if leaving.acquire(timeout=2.0):
                    try:
                        relay.stalled(idle)
                    finally:
                        leaving.release()
                else:
                    relay.stalled(idle)
                exit_fn(3)
                return
    threading.Thread(target=vitals.keep, args=(loop,), name="arx-relay-watch", daemon=True).start()
    return stop
