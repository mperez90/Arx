"""Arx · el relevo del gate durante una actualización del paquete (0.1.2, gatepin).

En una transacción del paquete de Arx el gate y el guardián se paran antes de que cambie el archivo (/usr/lib/arx/arx.pyz:
un zipapp se vuelve a abrir en cada import perezoso). El conjunto fijado de la autoprotección (sus secretos y el
backend del gate, que el núcleo sigue aplicando) no se queda sin nadie: el guardián, antes de irse, lanza este proceso
(una unidad transitoria, arx-gate-relay.service), espera a que tenga todo su código cargado en memoria y lo registra en
el conjunto. Desde ahí:

  · el conjunto sigue ocupado: nadie de fuera quita ni mueve lo fijado (el backend incluido) ni pide sus mapas;
  · late por el gate: el núcleo sigue negando con la última política;
  · lo que el núcleo niega se apunta en el registro del gate (gate_events.jsonl), como cualquier negación;
  · cuando arranca el gate nuevo, lo comprueba con el criterio del relevo del guardián (el proceso principal de
    arx-gate.service, sin nada ajeno en su unidad ni en su memoria) y además que su intérprete y su programa son los
    del paquete, intactos; lo registra, le pasa el conjunto con lo negado mientras tanto, y sale;
  · si nadie se presenta en RELAY_LATE_S, el guardián lo avisa en crítico y el relevo sigue manteniendo la protección.

Se va sin pasar el conjunto solo por lo mismo que dejaría irse al guardián (un apagado, quitar Arx con permiso, la
ventana de una cuenta o la protección apagada al arrancar); antes deja de latir, para que el núcleo no siga negando sin
nadie que lo apunte. Una parada sin razón se niega y se cuenta (va con lo que se le pasa al gate nuevo).
"""
from __future__ import annotations

import contextlib
import errno
import importlib
import json
import os
import re
import signal
import struct
import sys
import time

UNIT = "arx-gate-relay.service"
STATE = "/run/arx/gate-relay.json"
RELAY_LATE_S = 600.0         # sin gate nuevo en este tiempo: crítico (lo dice el guardián); el relevo sigue
POLL_S = 1.0                 # latido, lo negado y el gate nuevo, cada segundo (como el gate vivo)
REGISTER_WAIT_S = 20.0       # el guardián registra al relevo en cuanto contesta READY
HANDOVER_WAIT_S = 15.0       # el gate adopta el conjunto y en su repaso (2 s) quita al relevo de «who»
VERIFY_RETRY_S = 10.0        # un gate rechazado se vuelve a mirar pasado este tiempo (o si cambia de proceso)
CREATE_TIMEOUT_S = 40.0      # lo más que espera el guardián a systemd-run (hasta READY)

# Lo que el relevo usa después de que el paquete cambie el archivo: cargado antes de contestar READY (preload).
PRELOAD = ("arx.config", "arx.i18n", "arx.locale_es", "arx.runcmd", "arx.modules.vitals", "arx.sdbus", "arx.relsig",
           "arx.sshsig",
           "arx.modules.bpflsm", "arx.modules.selfprotect", "arx.modules.gate", "arx.modules.provenance",
           "arx.modules.pkgdb", "arx.modules.pkgseal", "arx.modules.aptchain", "arx.modules.fsworker",
           "arx.modules.statsig", "arx.modules.upgrade_permit", "arx.modules.service", "arx.modules.rpmtrust",
           "arx.modules.rpmdb")


def read_state(path: str = STATE) -> dict:
    try:
        with open(path, encoding="utf-8") as f:
            got = json.load(f)
        return got if isinstance(got, dict) else {}
    except (OSError, ValueError):
        return {}


def write_state(st: dict, path: str = STATE) -> None:
    with contextlib.suppress(OSError):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = f"{path}.{os.getpid()}"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(st, f)
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)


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
    from arx.modules import provenance, selfprotect, service
    tr("{who} tried to run a file from a writable place ({zone})", who="-", zone="-")
    with contextlib.suppress(Exception):
        selfprotect._systemd_show("arx-gate.service", ("MainPID",))
    with contextlib.suppress(Exception):
        selfprotect.unit_foreign("arx-gate.service")
    with contextlib.suppress(Exception):
        selfprotect._gate_tampered(os.getpid())
    with contextlib.suppress(Exception):
        pkg = provenance.package_of(service.PACKAGED_PYZ)
        if pkg:
            provenance.intact(service.PACKAGED_PYZ, pkg)
        exe = os.readlink("/proc/self/exe")
        epkg = provenance.package_of(exe)
        if epkg:
            provenance.intact(exe, epkg)
    with contextlib.suppress(Exception):
        decide(selfprotect.StopPolicy(cfg or {}, unit=UNIT))   # lo que decide una parada (apagado, paquete, ventana)
    tr("▸ {unit}: holding Arx's self-protection set and the gate's kernel protection until the new gate starts",
       unit=UNIT)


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
        with open("/proc/self/mounts", encoding="utf-8", errors="replace") as f:
            for line in f:
                p = line.split()
                if len(p) >= 3 and p[2] == "tmpfs":
                    with contextlib.suppress(OSError):
                        if os.stat(p[1]).st_mode & 0o002:
                            out.append(p[1])
    except OSError:
        pass
    return out[:16]


def _boot_wall() -> float | None:
    try:
        with open("/proc/stat") as f:
            for line in f:
                if line.startswith("btime "):
                    return float(line.split()[1])
    except (OSError, ValueError):
        return None
    return None


def code_ok(pid: int, unproven: list | None = None) -> str | None:
    """¿El proceso corre el programa de Arx del paquete, intacto? None si sí; si no, por qué. El intérprete y el
    archivo .pyz, contra el resumen que guardó su paquete (dpkg; en rpm, la cabecera firmada), con el mismo juicio que
    usa Arx para sus propios ficheros (provenance.intact): cambiado es «no»; lo que no se puede probar (un paquete rpm
    sin firma comprobada, un manifiesto aún sin sellar que no es el de antes) no lo frena, pero va a `unproven` y el gate
    nuevo lo dice. Y el archivo no cambió después de que arrancara el proceso."""
    from arx.modules import provenance, selfprotect, service
    argv = selfprotect._arx_argv(pid)
    if not argv or service.PACKAGED_PYZ not in argv:
        return "program"
    try:
        exe = os.readlink(f"/proc/{int(pid)}/exe")
    except OSError:
        return "exe"
    for path, what in ((exe, "interpreter"), (service.PACKAGED_PYZ, "program")):
        pkg = provenance.package_of(path)
        if not pkg:
            return f"{what} without a package: {path}"
        ok = provenance.intact(path, pkg)
        if ok is False:
            return f"{what} changed: {path}"
        if ok is None and unproven is not None:
            unproven.append(path)
    st = selfprotect._stat(pid)
    boot = _boot_wall()
    try:
        changed = os.stat(service.PACKAGED_PYZ).st_ctime
    except OSError:
        return "program"
    if st is None or boot is None or changed > boot + st[1] / 100.0 + 1.0:
        return "program changed after the gate started"
    return None


def verify_gate(pid: int, unproven: list | None = None) -> str | None:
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
    return code_ok(pid, unproven)


def decide(policy) -> str | None:
    """Por qué puede irse el relevo sin pasar el conjunto (lo mismo que dejaría irse al guardián: StopPolicy.decide),
    salvo una actualización: para eso está. Una transacción que QUITA Arx (ninguna versión que instalar) con el permiso
    de retirada, sí."""
    why = policy.decide()
    if why != "package":
        return why
    from arx.modules import upgrade_permit
    try:
        if upgrade_permit.transaction_packages(strict=True):
            return None
    except Exception:  # noqa: BLE001 - lo que no se puede leer no lo deja irse
        return None
    return "remove"


class Relay:
    """El relevo registrado en un conjunto (`path`), con `key` = su entrada en «who»."""

    def __init__(self, path: str, key: bytes, state: dict):
        self.path, self.key, self.state = path, key, state
        self.who = self.occ = self.hb = self.denied = self.files = None
        self.cg_keys: list[bytes] = []
        self.offset = 0
        self.total = 0
        self.units: dict[str, int] = {}
        self.first = self.last = None
        self.stops = 0
        self.rejected: dict[tuple, float] = {}
        self.unproven: list[str] = []
        self.tops = _tops()

    def hold(self) -> None:
        """Los descriptores (para escribir: registrado, el conjunto se los da) y el primer latido."""
        from arx.modules import bpflsm
        self.who = bpflsm.obj_get(os.path.join(self.path, "who"))
        self.occ = bpflsm.obj_get(os.path.join(self.path, "occupied"))
        self.files = bpflsm.obj_get(os.path.join(self.path, "files"))
        self.guard_cgroup()
        if os.path.exists(os.path.join(self.path, "g_link")):
            self.hb = bpflsm.gate_map_fd(self.path, b"arx_gate_hb", 0)
            self.denied = bpflsm.gate_map_fd(self.path, b"arx_denied", 0)
            if self.hb is None or self.denied is None:
                raise OSError("gate maps")
        self.offset = bpflsm.timens_monotonic_offset_ns()
        self.beat()

    def guard_cgroup(self) -> None:
        """cgroup.kill y cgroup.freeze de su unidad, entre los ficheros del conjunto (nadie más que el gate registrado
        los abre): `systemctl kill -s KILL` escribe en cgroup.kill y ese SIGKILL no pasa por task_kill."""
        from arx.modules import bpflsm, selfprotect
        base = os.path.join("/sys/fs/cgroup", selfprotect._unit_cgroup(UNIT).lstrip("/"))
        self.cg_keys = []
        for name in ("cgroup.kill", "cgroup.freeze"):
            with contextlib.suppress(OSError):
                st = os.stat(os.path.join(base, name))
                key = bpflsm.file_key(bpflsm.kernel_dev(st.st_dev), st.st_ino)
                bpflsm.map_update(self.files, key, struct.pack("<I", 1))
                self.cg_keys.append(key)

    def unguard_cgroup(self) -> None:
        """Antes de dejar el conjunto: sus ficheros fuera de la lista (el inodo se reutilizaría para otro fichero)."""
        from arx.modules import bpflsm
        for key in getattr(self, "cg_keys", []):
            with contextlib.suppress(OSError):
                bpflsm.map_delete(self.files, key)
        self.cg_keys = []

    def beat(self) -> None:
        from arx.modules import bpflsm
        if self.hb is not None:
            bpflsm.map_update(self.hb, struct.pack("<I", 0), struct.pack("<Q", time.monotonic_ns() - self.offset))

    def release_backend(self) -> None:
        """El programa fijado deja de negar ya (nadie se queda para apuntarlo)."""
        from arx.modules import bpflsm
        if self.hb is not None:
            with contextlib.suppress(OSError):
                bpflsm.map_update(self.hb, struct.pack("<I", 0), struct.pack("<Q", bpflsm.BEAT_RELEASED))

    def drain(self) -> int:
        """Lo negado desde la última vez, al registro del gate (el guardián lo lee de ahí). Cuántos intentos."""
        from arx.i18n import tr
        from arx.modules import bpflsm, gate
        if self.denied is None:
            return 0
        got = bpflsm.take_denials(self.denied)
        if not got:
            return 0
        names = gate._cgroup_names()
        evs = []
        now = time.time()
        for d in got:
            name = names.get(d["cgroup"]) or "?"
            um = re.fullmatch(r"user-(\d+)\.slice", name)
            w = {"kind": "session", "uid": int(um.group(1)), "rule": "bpf-lsm"} if um else \
                {"kind": "service", "unit": name, "rule": "bpf-lsm"}
            who = w.get("unit") or f"uid {w.get('uid')}"
            evs.append({"at": now, "path": None, "ino": d["ino"], "pid": None, "who": w,
                        "why": tr("{who} tried to run a file from a writable place ({zone})", who=who, zone="tmpfs")
                        + tr(" · denied in the kernel while the gate was being replaced"),
                        "action": "denied", "mode": "prevent", "count": d["n"], "backend": "bpf-lsm",
                        "relay": True, "tops": list(self.tops)})
            self.total += d["n"]
            self.units[who] = self.units.get(who, 0) + d["n"]
            self.first = self.first or now
            self.last = now
        gate._append_events(gate._kernel_paths(evs))
        return sum(d["n"] for d in got)

    def gap(self) -> dict:
        """Lo que se le pasa al gate nuevo: lo negado durante el hueco y las paradas negadas."""
        return {"n": self.total, "units": dict(sorted(self.units.items(), key=lambda kv: -kv[1])[:8]),
                "first": self.first, "last": self.last, "since": self.state.get("since"), "stops": self.stops,
                "unproven": list(self.unproven)[:4]}

    def registered(self, key: bytes | None = None) -> bool:
        """¿Sigue su entrada en «who»? Solo «no» si el núcleo dice que no está (ENOENT): con un error cualquiera, sí (el
        relevo no se va por un fallo de lectura)."""
        from arx.modules import bpflsm
        try:
            return bpflsm._elem(bpflsm.BPF_MAP_LOOKUP_ELEM, self.who, key or self.key, b"\0" * 4) is not None
        except OSError as e:
            return getattr(e, "errno", None) != errno.ENOENT

    def handover(self, pid: int) -> bool:
        """Registra al gate comprobado, le pasa el conjunto y espera a que lo adopte (su repaso quita al relevo de
        «who»). True si lo adoptó."""
        from arx.modules import bpflsm, selfprotect
        st = selfprotect._stat(pid)
        if st is None:
            return False
        bpflsm.map_update(self.who, bpflsm.who_key(pid, bpflsm.ROLE_GATE, st[1]), struct.pack("<I", 1))
        ids = {}
        for name in bpflsm.SEC_MAPS:
            fd = bpflsm.obj_get(os.path.join(self.path, name), bpflsm.BPF_F_RDONLY)
            try:
                ids[name] = bpflsm.map_info(fd)["id"]
            finally:
                os.close(fd)
        self.drain()
        self.state["phase"] = "handing"      # desde que el gate lo adopta, el conjunto (y lo que guarda) es suyo
        write_state(self.state)
        r = selfprotect.ask_gate({"op": "secrets_handover", "path": self.path, "ids": ids, "gap": self.gap()},
                                 timeout=5.0)
        if r is None:
            self.state["phase"] = "holding"
            return False             # aún no contesta (arranca): se vuelve a pedir en el repaso siguiente
        end = time.monotonic() + HANDOVER_WAIT_S
        while time.monotonic() < end:         # lo que niegue el núcleo desde aquí lo lee el gate al adoptarlo
            if not self.registered():
                break
            self.beat()
            time.sleep(0.2)
        if self.registered():
            self.state["phase"] = "holding"
            return False
        # ya del gate: sus ficheros de cgroup, fuera de la lista (con el descriptor que tiene desde que sujeta el
        # conjunto: el núcleo lo dio a un registrado y sigue valiendo)
        self.unguard_cgroup()
        return True

    def leave(self, why: str) -> None:
        """Se va sin pasar el conjunto (una parada aceptada): deja de latir, se quita de «who» y, si no queda nadie,
        vacante (el siguiente lo descarta)."""
        from arx.modules import bpflsm
        self.drain()
        self.release_backend()
        self.unguard_cgroup()
        with contextlib.suppress(OSError):
            bpflsm.map_delete(self.who, self.key)
            if not bpflsm.map_items(self.who, 16, 4, bpflsm.MAX_WHO):
                bpflsm.map_delete(self.occ, struct.pack("<I", 0))
        self.state.update(phase="left", why=why, at=time.time(), gap=self.gap())
        write_state(self.state)

    def close(self) -> None:
        for fd in (self.who, self.occ, self.hb, self.denied, self.files):
            if isinstance(fd, int) and fd >= 0:
                with contextlib.suppress(OSError):
                    os.close(fd)

    def step(self, now: float) -> str | None:
        """Un repaso: latido, lo negado y el gate nuevo. «done» si lo pasó."""
        from arx.i18n import tr
        from arx.modules import selfprotect
        with contextlib.suppress(OSError):
            self.beat()
        with contextlib.suppress(OSError):
            self.drain()
        if not self.registered():
            # otro proceso registrado (el gate nuevo adoptado por otro camino) quitó al relevo: ya no guarda nada
            return "done"
        pid = selfprotect._main_pid("arx-gate.service")
        st = selfprotect._stat(pid) if pid else None
        if pid and st:
            key = (pid, st[1])
            if now - self.rejected.get(key, -1e9) >= VERIFY_RETRY_S:
                unproven: list = []
                why = verify_gate(pid, unproven)
                if why is None:
                    self.unproven = unproven
                    if self.handover(pid):
                        return "done"
                    return None              # comprobado pero aún sin contestar o sin adoptar: otra vez en 1 s
                self.rejected[key] = now
                if self.state.get("why") != why:
                    print(tr("⚠ {unit}: the gate that started ({pid}) was not handed the set: {why}", unit=UNIT,
                             pid=pid, why=why), flush=True)
                self.state.update(why=why, gate=pid)
        return None


def run(path: str) -> int:
    """`arx gate relay --set <conjunto>` (lo lanza el guardián con systemd-run)."""
    from arx import config
    from arx.i18n import tr
    from arx.modules import bpflsm, gate, selfprotect
    cfg = config.load_config() or {}
    preload(cfg)
    me = os.getpid()
    st = selfprotect._stat(me)
    if st is None:
        return 1
    key = bpflsm.who_key(me, bpflsm.ROLE_RELAY, st[1])
    state = {"pid": me, "start": st[1], "set": path, "since": time.time(), "phase": "loading"}
    write_state(state)
    policy = selfprotect.StopPolicy(cfg, unit=UNIT)
    term = []
    signal.signal(signal.SIGTERM, lambda *_a: term.append(time.monotonic()))
    signal.signal(signal.SIGINT, lambda *_a: term.append(time.monotonic()))
    gate._sd_notify("READY=1")
    relay = Relay(path, key, state)
    end = time.monotonic() + REGISTER_WAIT_S
    try:
        relay.who = bpflsm.obj_get(os.path.join(path, "who"), bpflsm.BPF_F_RDONLY)
        while not relay.registered():
            if time.monotonic() > end:
                state.update(phase="failed", why="not registered")
                write_state(state)
                return 1
            time.sleep(0.05)
        os.close(relay.who)
        relay.who = None
        relay.hold()
    except OSError as e:
        state.update(phase="failed", why=f"hold: {type(e).__name__}: {str(e)[:120]}")
        write_state(state)
        relay.close()
        return 1
    guard_imports()
    state.update(phase="holding", held=time.time())
    write_state(state)
    print(tr("▸ {unit}: holding Arx's self-protection set and the gate's kernel protection until the new gate starts",
             unit=UNIT), flush=True)
    try:
        while True:
            now = time.monotonic()
            if term:
                term.clear()
                why = None
                with contextlib.suppress(Exception):
                    why = decide(policy)
                if why:
                    relay.leave(why)
                    print(tr("▸ {unit}: leaving ({why}) without handing the set over; the kernel lets go of the gate's "
                             "protection", unit=UNIT, why=why), flush=True)
                    return 0
                relay.stops += 1
                state["stops"] = relay.stops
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
            if late and not state.get("late"):
                print(tr("⚠ {unit}: no verified gate after {s} s; Arx's protection stays in the kernel", unit=UNIT,
                         s=int(RELAY_LATE_S)), flush=True)
            state.update(late=late, beat=time.time(), n=relay.total, stops=relay.stops)
            write_state(state)
            time.sleep(POLL_S)
    finally:
        relay.close()
