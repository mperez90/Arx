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
import re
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
VERIFY_RETRY_S = 10.0        # un gate rechazado se vuelve a mirar pasado este tiempo (o si cambia de proceso)
CREATE_TIMEOUT_S = 40.0      # lo más que espera el guardián a systemd-run (hasta READY)
REDECIDE_S = 60.0            # una parada negada se vuelve a decidir (cada 2 s) mientras dure esto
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


def _same_file(a: str, b: str) -> bool:
    try:
        sa, sb = os.stat(a), os.stat(b)
    except OSError:
        return False
    return (sa.st_dev, sa.st_ino) == (sb.st_dev, sb.st_ino)


def interpreter_ok(exe: str) -> str | None:
    """El intérprete del gate nuevo: el mismo fichero que el del relevo (no cambió durante la transacción), o su resumen
    (calculado aquí) es el de su paquete y ese manifiesto es el que Arx selló y verificó (pkgseal). None si vale."""
    if _same_file(exe, sys.executable) or _same_file(exe, "/proc/self/exe"):
        return None
    from arx.modules import pkgseal, provenance
    pkg = provenance.package_of(exe)
    if not pkg:
        return f"no proof: the interpreter {exe} is not from a package"
    for sums in provenance._md5sums_files(pkg):
        if not os.path.isfile(sums):
            continue
        if pkgseal.manifest_ok(pkg, sums) is not True:
            return f"no proof: the manifest of {pkg} is not verified yet"
        from arx.modules import aptchain
        with open(sums, encoding="utf-8", errors="replace") as f:
            parsed = aptchain.parse_md5sums(f.read()) or {}
        for rel in {p.lstrip("/") for p in provenance._variants(exe)}:
            if rel in parsed:
                return None if file_digest(exe, "md5") == parsed[rel] else f"interpreter changed: {exe}"
    return f"no proof: no manifest for {exe}"


def parse_digest(spec: str | None) -> tuple[str, str] | str:
    """`--pyz-digest`: «algoritmo:resumen» del paquete aceptado, o «none:por qué»."""
    algo, _, val = str(spec or "none:missing").partition(":")
    if algo == "none" or not val:
        return (val or "missing").replace("_", " ")
    return algo, val.lower()


def code_ok(pid: int, expect) -> str | None:
    """¿El proceso corre el programa de Arx del paquete aceptado, intacto? None si sí; si no, por qué («no proof: …»
    cuando falta con qué probarlo: entonces tampoco pasa). El .pyz, con el resumen calculado aquí contra el del paquete
    que el guardián aceptó (`expect`); el intérprete, interpreter_ok; y el .pyz no cambió después de que arrancara el
    proceso."""
    from arx.modules import selfprotect, service
    argv = selfprotect._arx_argv(pid)
    if not argv or service.PACKAGED_PYZ not in argv:
        return "program"
    try:
        exe = os.readlink(f"/proc/{int(pid)}/exe")
    except OSError:
        return "exe"
    why = interpreter_ok(exe)
    if why:
        return why
    if not isinstance(expect, tuple):
        return f"no proof: {expect}"
    got = file_digest(service.PACKAGED_PYZ, expect[0])
    if got is None:
        return "program"
    if got != expect[1]:
        return "program changed: not the one in the package that was accepted"
    st = selfprotect._stat(pid)
    boot = _boot_wall()
    try:
        changed = os.stat(service.PACKAGED_PYZ).st_ctime
    except OSError:
        return "program"
    if st is None or boot is None or changed > boot + st[1] / 100.0 + 1.0:
        return "program changed after the gate started"
    return None


def verify_gate(pid: int, expect) -> str | None:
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
    return code_ok(pid, expect)


def final_shutdown() -> bool:
    """¿El final de un apagado? PID 1 ya es systemd-shutdown, o un soft-reboot en su fase final (systemd «stopping»
    con su trabajo). Antes de eso el relevo sigue: si el apagado se cancela, no hay nada que devolver."""
    from arx.modules import selfprotect
    if selfprotect.pid1_shutting_down():
        return True
    try:
        from arx import sdbus
        jobs = selfprotect.systemd_jobs() or []
        return any(u == "soft-reboot.target" and k == "start" for u, k in jobs) and \
            sdbus.system_state() == "stopping"
    except Exception:  # noqa: BLE001
        return False


def decide(policy) -> str | None:
    """Por qué puede irse el relevo sin pasar el conjunto (lo mismo que dejaría irse al guardián: StopPolicy.decide,
    que pregunta la ventana al gate o, sin él, a este mismo relevo), salvo: un apagado solo al final (final_shutdown) y
    una actualización nunca (para eso está). Una transacción que QUITA Arx (ninguna versión que instalar) con el
    permiso de retirada, sí."""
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
        self.who = self.occ = self.files = self.hb = self.denied = None
        self.offset = 0
        self.cg_keys: list[bytes] = []
        self.guarded = False

    def open(self) -> None:
        from arx.modules import bpflsm
        self.who = bpflsm.obj_get(os.path.join(self.path, "who"))
        self.occ = bpflsm.obj_get(os.path.join(self.path, "occupied"))
        self.files = bpflsm.obj_get(os.path.join(self.path, "files"))
        if os.path.exists(os.path.join(self.path, "g_link")):
            self.hb = bpflsm.gate_map_fd(self.path, b"arx_gate_hb", 0)
            self.denied = bpflsm.gate_map_fd(self.path, b"arx_denied", 0)
            if self.hb is None or self.denied is None:
                raise OSError("gate maps")
        self.offset = bpflsm.timens_monotonic_offset_ns()
        self.guarded = all(os.path.exists(os.path.join(self.path, n)) for n in ("l_kill", "l_ptrace"))

    def guard_cgroup(self, cgroup: str) -> None:
        """Los ficheros de su cgroup (y cgroup.kill/freeze del de encima) entre los del conjunto: solo el gate
        registrado los abre. `systemctl kill -s KILL`, congelarlo o ponerle límites van por ahí y no por task_kill."""
        from arx.modules import bpflsm
        base = os.path.join("/sys/fs/cgroup", cgroup.lstrip("/"))
        names = [os.path.join(base, n) for n in CG_FILES] + \
            [os.path.join(os.path.dirname(base), n) for n in CG_PARENT_FILES]
        for p in names:
            with contextlib.suppress(OSError):
                st = os.stat(p)
                key = bpflsm.file_key(bpflsm.kernel_dev(st.st_dev), st.st_ino)
                bpflsm.map_update(self.files, key, struct.pack("<I", 1))
                self.cg_keys.append(key)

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

    def release_backend(self) -> None:
        """El programa fijado deja de negar ya (nadie se queda para apuntarlo)."""
        from arx.modules import bpflsm
        if self.hb is not None:
            with contextlib.suppress(OSError):
                bpflsm.map_update(self.hb, struct.pack("<I", 0), struct.pack("<Q", bpflsm.BEAT_RELEASED))

    def registered(self, key: bytes) -> bool:
        """¿Sigue esa entrada en «who»? Solo «no» si el núcleo dice que no está (ENOENT)."""
        from arx.modules import bpflsm
        try:
            return bpflsm._elem(bpflsm.BPF_MAP_LOOKUP_ELEM, self.who, key, b"\0" * 4) is not None
        except OSError as e:
            return getattr(e, "errno", None) != errno.ENOENT

    def close(self) -> None:
        for fd in (self.who, self.occ, self.files, self.hb, self.denied):
            if isinstance(fd, int) and fd >= 0:
                with contextlib.suppress(OSError):
                    os.close(fd)
        self.who = self.occ = self.files = self.hb = self.denied = None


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

    # compatibilidad con un solo conjunto (pruebas y el estado)
    @property
    def path(self) -> str:
        return self.holds[0].path

    def hold(self) -> None:
        from arx.modules import selfprotect
        for h in self.holds:
            h.open()
        self.cgroup = selfprotect._proc_cgroup(os.getpid())
        for h in self.holds:
            if self.cgroup:
                h.guard_cgroup(self.cgroup)
            h.beat()
        if not all(h.guarded for h in self.holds):
            self.state["unguarded"] = True   # el núcleo no aceptó la guarda del relevo (L6): el guardián lo dice

    def beat(self) -> None:
        for h in self.holds:
            with contextlib.suppress(OSError):
                h.beat()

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
            got = bpflsm.take_denials(h.denied)
            if got and names is None:
                names = gate._cgroup_names()
            for d in got:
                name = (names or {}).get(d["cgroup"]) or "?"
                um = re.fullmatch(r"user-(\d+)\.slice", name)
                w = {"kind": "session", "uid": int(um.group(1)), "rule": "bpf-lsm"} if um else \
                    {"kind": "service", "unit": name, "rule": "bpf-lsm"}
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
                    if bpflsm.file_key(ident[0], ident[1]) in bpflsm.map_items(h.files, 16, 4, bpflsm.MAX_SEC_FILES):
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
        print(text, flush=True)
        with contextlib.suppress(Exception):
            from arx import notify
            notify.send("🔴 " + text, self.cfg)

    def handover(self, pid: int) -> bool:
        """Pasa el conjunto principal al gate comprobado con el contrato de los dos (selfprotect.hand_set: el gate lo
        prueba con el núcleo sin registrar y registrado) y espera a que lo adopte (su repaso quita al relevo de «who»).
        Los demás conjuntos quedan ocupados por el gate. True si lo adoptó."""
        from arx.modules import bpflsm, selfprotect
        main = self.primary()
        self.drain()
        self.state["phase"] = "handing"      # desde que el gate lo adopta, el conjunto (y lo que guarda) es suyo
        write_state(self.state)
        r = selfprotect.hand_set(main.path, main.who, pid, extra={"gap": self.gap()})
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

    def serve_accounts(self) -> None:
        """Sin gate que conteste, las órdenes de las cuentas (selfprotect.RELAY_OPS) con el verificador del gate y los
        secretos que el conjunto guarda (el núcleo deja al relevo registrado abrirlos)."""
        from arx.modules import selfprotect
        try:
            selfprotect._PREPARED["totp_key"] = selfprotect.totp_data_key(create=False)
            k = selfprotect.Keeper(self.cfg, watch_path=None)
            k.ops = selfprotect.RELAY_OPS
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
        cg = selfprotect._proc_cgroup(os.getpid())
        if self.cgroup and cg and cg != self.cgroup:
            self.alarm("moved", tr("🔴 {unit}: someone moved Arx's relay out of its unit ({cg}) while it holds the "
                                   "protection of an update", unit=UNIT, cg=cg))
        pid = selfprotect._main_pid("arx-gate.service")
        st = selfprotect._stat(pid) if pid else None
        if pid and st:
            key = (pid, st[1])
            if now - self.rejected.get(key, -1e9) >= VERIFY_RETRY_S:
                why = verify_gate(pid, self.expect)
                if why is None:
                    if self.handover(pid):
                        return "done"
                    if str(self.state.get("why") or "").startswith("handover: no answer"):
                        return None          # aún no contesta (arranca): otra vez en 1 s
                    self.rejected[key] = now  # lo rechazó (otro conjunto, el contrato…): otra vez en VERIFY_RETRY_S
                    return None
                self.rejected[key] = now
                if self.state.get("why") != why:
                    print(tr("⚠ {unit}: the gate that started ({pid}) was not handed the set: {why}", unit=UNIT,
                             pid=pid, why=why), flush=True)
                self.state.update(why=why, gate=pid)
                if why.startswith(("no proof", "program changed", "interpreter changed")):
                    self.alarm("proof", tr("🔴 Arx's relay does not hand the protection to the gate that started after "
                                           "the update: {why}. It keeps holding it", why=why))
        return None


def run(paths, pyz_digest: str | None = None) -> int:
    """`arx gate relay --set <conjunto> [--set …] --pyz-digest <alg:resumen>` (lo lanza el guardián con systemd-run)."""
    from arx import config
    from arx.i18n import tr
    from arx.modules import bpflsm, gate, selfprotect
    paths = [paths] if isinstance(paths, str) else list(paths)
    cfg = config.load_config() or {}
    preload(cfg)
    me = os.getpid()
    st = selfprotect._stat(me)
    if st is None or not paths:
        return 1
    key = bpflsm.who_key(me, bpflsm.ROLE_RELAY, st[1])
    state = {"pid": me, "start": st[1], "set": paths[0], "sets": paths, "since": time.time(), "phase": "loading"}
    write_state(state)
    policy = selfprotect.StopPolicy(cfg, unit=UNIT)
    term: list[float] = []
    signal.signal(signal.SIGTERM, lambda *_a: term.append(time.monotonic()))
    signal.signal(signal.SIGINT, lambda *_a: term.append(time.monotonic()))
    gate._sd_notify("READY=1")
    relay = Relay(paths, key, state, parse_digest(pyz_digest))
    relay.cfg = cfg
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
    relay.serve_accounts()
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
    try:
        while True:
            now = time.monotonic()
            if final_shutdown():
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
        relay.close()
