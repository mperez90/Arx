"""Arx · selfprotect: nadie, ni root, mata, para o traza a Arx sin la palabra (B4, 0.1.0)

Tres paredes, de la más barata a la del núcleo:

  · systemd: `RefuseManualStop=yes` en un drop-in de arx.service: `systemctl stop|restart arx` se niega para todos.
    Solo lo quita `arx protect off` (con tu palabra), o el paquete al actualizarse (y lo vuelve a poner).
  · El guardián decide su SIGTERM: solo se va si es un apagado del sistema, una actualización del paquete de Arx en
    curso o una ventana abierta con tu palabra. Si no, lo anota, avisa y sigue.
  · El núcleo (eBPF-LSM, donde el LSM `bpf` está activo: Debian 13 y RHEL 9 lo traen; Ubuntu lo añade al arranque):
    nadie fuera de Arx le manda una señal ni se le adjunta con ptrace. systemd conserva lo que necesita: su SIGTERM
    (el guardián decide), todo al gate (si se cuelga debe poder reiniciarlo) y todo al guardián durante un apagado o
    si lleva más de 14 min sin barrer (su vigía tiene que poder reiniciarlo). Lo carga y lo mantiene arx-gate.

La palabra: `arx protect unlock|off` la manda al gate por un socket de root (/run/arx/gate.sock); el gate la verifica
con la huella que cargó al arrancar y abre la ventana en el núcleo. El guardián solo acepta una ventana abierta con la
MISMA palabra que tenía él al arrancar: quien cambie la palabra en la configuración y reinicie el gate no le abre nada.

Sin el LSM `bpf`, lo dice (`arx protect`, `arx doctor`): quedan las dos primeras paredes y el aviso de cada intento.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import signal
import socket
import struct
import subprocess
import threading
import time

from arx import config
from arx.i18n import tr

DROPIN = "/etc/systemd/system/arx.service.d/50-arx-protect.conf"
DROPIN_TEXT = ("# Arx self-protection (B4): `systemctl stop|restart arx` is refused. To lift it:  arx protect off\n"
               "[Unit]\nRefuseManualStop=yes\n")
# 0.1.2: el vigía del DNS desde el arranque (arx-dnsearly.service) se protege igual que el guardián
DROPIN_DNS = "/etc/systemd/system/arx-dnsearly.service.d/50-arx-protect.conf"
DROPIN_DNS_TEXT = ("# Arx self-protection (B4): `systemctl stop|restart arx-dnsearly` is refused. To lift it:  arx protect "
                   "off\n[Unit]\nRefuseManualStop=yes\n")
# las unidades de Arx que el núcleo protege y su papel (el vigía del DNS, como el guardián: systemd le manda SIGTERM y
# él decide; lo demás, solo en un apagado)
PROTECTED_UNITS = (("arx.service", 1), ("arx-gate.service", 2), ("arx-dnsearly.service", 1))
SOCK_DIR = "/run/arx"
SOCK = "/run/arx/gate.sock"
CGROUP = "/sys/fs/cgroup/system.slice"
CGROUP_ROOT = "/sys/fs/cgroup"
UNLOCK_MAX_MIN = 30
# lo más que se lee de una petición al socket del gate. Antes 4 KiB: el estado del guardián (hasta 4096 pids
# escalados, 1024 sesiones y, desde gatefix, quién administra) no cabía y llegaba cortado, sin poder leerse
REQUEST_MAX = 1 << 20
REQUEST_DEADLINE_S = 5.0     # lo que puede tardar en llegar una petición entera
STALE_GUARD_S = 14 * 60
SHUTDOWN_TARGETS = re.compile(r"\b(?:shutdown|reboot|poweroff|halt|kexec|final|soft-reboot)\.target\b")
PKG_TOOLS = ("dpkg", "rpm", "dnf", "dnf-3", "dnf5", "yum", "microdnf", "apt", "apt-get", "unattended-upgr",
             "unattended-upgrade", "packagekitd")


def settings(cfg: dict | None) -> dict:
    p = (cfg or {}).get("protect") or {}
    return {"enabled": p.get("enabled") is True}


def _accounts_print(snap: dict | None) -> str | None:
    from arx import accounts
    return accounts.snapshot_print(snap)


def word_print(stored: dict | None) -> str | None:
    """Una huella de la palabra guardada (su hash scrypt), para comparar sin moverla."""
    if not isinstance(stored, dict) or not stored.get("hash"):
        return None
    return hashlib.sha256(json.dumps(stored, sort_keys=True).encode()).hexdigest()[:16]


# ── quién es Arx ─────────────────────────────────────────────────────────────
def _descendants(d: str) -> int | None:
    """Cuántos cgroups cuelgan de `d` (cgroup.stat); None si no se sabe (cgroup v1, un árbol de prueba)."""
    try:
        with open(os.path.join(d, "cgroup.stat")) as f:
            for line in f:
                if line.startswith("nr_descendants "):
                    return int(line.split()[1])
    except (OSError, ValueError, IndexError):
        return None
    return None


def _procs_of(unit: str, root: str = CGROUP) -> list[int]:
    """Los procesos de la unidad y de sus cgroups de dentro. rc12: el gate lo pide cada 2 s y os.walk listaba los ~35
    ficheros de control de cada cgroup (0,7-0,9 ms); cgroup.stat dice si hay cgroups dentro, y casi nunca los hay."""
    out: list[int] = []
    stack = [os.path.join(root, unit)]
    while stack:
        d = stack.pop()
        try:
            with open(os.path.join(d, "cgroup.procs")) as f:
                out += [int(x) for x in f.read().split() if x.isdigit()]
        except OSError:
            pass
        if _descendants(d) == 0:
            continue
        try:
            with os.scandir(d) as it:
                stack += [e.path for e in it if e.is_dir(follow_symlinks=False)]
        except OSError:
            continue
    return out


CGFILES_EVERY_S = 60.0
_cgfiles_cache: dict = {"key": None, "at": 0.0, "value": None}


def _cgfiles_key(root: str) -> tuple | None:
    """Qué cgroup es cada unidad (su inodo, que cambia si systemd la recrea); None si alguna tiene cgroups dentro o no
    se sabe: entonces se recorre siempre (uno de dentro recreado tendría ficheros nuevos con la misma cuenta)."""
    key = []
    for unit, _role in PROTECTED_UNITS:
        d = os.path.join(root, unit)
        try:
            ino = os.stat(d).st_ino
        except OSError:
            ino = None
        if ino is not None and _descendants(d) != 0:
            return None
        key.append((unit, ino))
    return tuple(key)


def arx_cgfiles(root: str = CGROUP, now: float | None = None) -> dict[int, int]:
    """{inodo: rol} de los ficheros de control (kill, freeze, procs, threads) de los cgroups de Arx (también los de
    dentro) y de kill/freeze de system.slice, que los contiene a todos. rc12: el gate lo pide cada 2 s con la
    autoprotección puesta; los mismos cgroups (sin nada dentro) no se recorren otra vez antes de CGFILES_EVERY_S."""
    now = time.monotonic() if now is None else now
    key = _cgfiles_key(root)
    c = _cgfiles_cache
    if key is not None and key == c["key"] and c["value"] is not None and 0 <= now - c["at"] < CGFILES_EVERY_S:
        return dict(c["value"])
    value = _arx_cgfiles(root)
    c.update(key=key, at=now, value=dict(value))
    return value


def _arx_cgfiles(root: str) -> dict[int, int]:
    from arx.modules import bpflsm
    out: dict[int, int] = {}
    for unit, role in PROTECTED_UNITS:
        role = bpflsm.ROLE_GATE if role == 2 else bpflsm.ROLE_GUARD
        for dirpath, _dirs, files in os.walk(os.path.join(root, unit)):
            for name in bpflsm.CG_FILES:
                if name in files:
                    try:
                        out[os.stat(os.path.join(dirpath, name)).st_ino] = role
                    except OSError:
                        continue
    for name in ("cgroup.kill", "cgroup.freeze"):
        try:
            out.setdefault(os.stat(os.path.join(root, name)).st_ino, bpflsm.ROLE_GUARD)
        except OSError:
            continue
    return out


def arx_procs(root: str = CGROUP) -> dict[int, int]:
    """{tgid: rol} de los procesos de Arx (el guardián y lo que lanza, y el vigía del DNS, rol 1; el gate, rol 2)."""
    from arx.modules import bpflsm
    out = {}
    for unit, role in PROTECTED_UNITS:
        out.update({p: bpflsm.ROLE_GATE if role == 2 else bpflsm.ROLE_GUARD for p in _procs_of(unit, root)})
    return out


# ── en el gate ───────────────────────────────────────────────────────────────
FCAPS_STATE = "kcover-fcaps.json"
RUNTIMES_STATE = "kshield-runtimes.json"   # verificación de dd5b203: los runtimes aprendidos por self_clone
class Backoff:
    """Reintentar una carga con espera creciente (revisión 0.1.2, S25: kguard, modguard y bindtrace se reintentaban cada
    2 s con un parseo de BTF de 0,13 s de CPU): 2 s, 4 s, 8 s… hasta una hora; un acierto lo deja a cero."""

    def __init__(self, first: float = 2.0, cap: float = 3600.0, now=time.monotonic):
        self.first, self.cap, self.now = first, cap, now
        self.delay, self.next_at, self.failures = 0.0, 0.0, 0

    def ready(self) -> bool:
        return self.now() >= self.next_at

    def failed(self) -> None:
        self.failures += 1
        self.delay = min(self.cap, max(self.first, self.delay * 2))
        self.next_at = self.now() + self.delay

    def ok(self) -> None:
        self.delay, self.next_at, self.failures = 0.0, 0.0, 0


class Keeper:
    """Lo que hace el gate: los programas del núcleo, la lista de procesos de Arx, la ventana y el socket."""

    def __init__(self, cfg: dict | None, watch_path=None):
        self.cfg = cfg or {}
        self.word = (self.cfg.get("auth_word") or None)   # la de ESTE arranque: cambiarla después no abre nada
        from arx import accounts                          # rc14: y las cuentas de ESTE arranque, igual
        try:
            self.accts = accounts.snapshot()
        except Exception:  # noqa: BLE001
            self.accts = {"accounts": {}, "secrets": {}}
        self.acct_counters: dict = {}
        self.acct_fails: dict = {}   # rc14: 5 fallos, 15 min sin probar esa cuenta (como en la terminal)
        self.sg = None
        self.why: str | None = None
        self.unlocked_until = 0.0              # reloj de pared, para contestar
        self.last_window = 0.0                 # cuándo se cerró (o se cierra) la última ventana
        self.shutdown = False
        self.watch_path = watch_path
        self.events: list[dict] = []
        self.lock = threading.Lock()
        self._server: socket.socket | None = None
        self.mg = None                          # rc10: el guardián de módulos (modguard), con su propia ventana
        self.mg_why: str | None = None
        self.mod_unlocked_until = 0.0
        self.extra_fds = None                   # lo que el gate añade: los descriptores BPF del freno y del backend
        self.bt = None                          # rc11: quién hizo bind a cada puerto (bindtrace, B93)
        self.bt_why: str | None = None
        self.kc = None                          # 0.1.2 · cobertura-kernel: setuid, memoria, discos, agentes (kguard)
        self.zfs_devices: list[str] | None = None   # gatefix3: los discos de ZFS, del guardián (el gate no lanza zpool)
        self.kc_why: str | None = None
        self.kc_thread = None
        self.retry = {"bindtrace": Backoff(), "modguard": Backoff(), "kcover": Backoff(), "lineage": Backoff()}
        self.kc_sync_lock = threading.Lock()
        self.lin = None                         # 0.1.2 · lim-kernel: el linaje (marcas que el núcleo hereda en fork)
        self.lin_why: str | None = None

    def sync(self, cfg: dict | None = None) -> None:
        """Pone o quita los programas según la configuración; deja al día quién es Arx y el permiso de systemd."""
        from arx.modules import bpflsm
        from arx.modules.selfprofile import section
        if cfg is not None:
            self.cfg = cfg
        with section("keeper.arx_procs"):
            procs = arx_procs()   # una vez por repaso: la usan el guardián de módulos y la autoprotección
        with section("keeper.binds"):
            self._sync_binds()
        with section("keeper.modules"):
            self._sync_modules(procs)
        with section("keeper.lineage"):
            self._sync_lineage()
        with section("keeper.kcover"):
            from arx.modules import kguard
            if (kguard.settings(self.cfg)["mode"] == "off" and self.kc is None) or self._session_maps() is None:
                self._sync_kcover()   # barato: dice por qué no; con el hilo arx-kcover, lo hace él (O13)
            if getattr(self, "kc_thread", None) is None and self.lin is not None:
                self._lineage_tick()   # sin el hilo arx-kcover (sin LSM bpf), las marcas se atienden aquí
        want = settings(self.cfg)["enabled"]
        if not want and self.sg is not None and self.unlocked_until <= time.time():
            # revisión de código: root editaba config.json y, a los 2 s, podía matar al guardián. Apagarla es
            # `arx protect off`, que abre antes la ventana con tu palabra; sin ella, la configuración no la quita
            with self.lock:
                self.events.append({"at": time.time(), "action": "self_config_off_refused"})
            want = True
        if not want:
            if self.sg is not None:
                self.sg.close()
                self.sg = None
            self.why = tr("off (arx protect on)")
            return
        if self.sg is None:
            ok, why = bpflsm.available()
            if not ok:
                self.why = why
                return
            try:
                self.sg = bpflsm.SelfGuard()
                self.why = None
                print(tr("▸ gate: self-protection in the kernel (bpf-lsm): nobody outside Arx can kill or trace it"),
                      flush=True)
            except (OSError, ValueError) as e:
                self.why = f"{type(e).__name__}: {str(e)[:300]}"
                print(tr("⚠ gate: self-protection could not load ({e})", e=self.why), flush=True)
                return
        try:
            with section("keeper.procs"):
                self.sg.protect(procs)
            with section("keeper.cgfiles"):
                self.sg.protect_files(arx_cgfiles())
            with section("keeper.allow_systemd"):
                self.sg.allow_systemd(self.shutdown or self._guard_stale())
        except OSError as e:
            self.why = f"{type(e).__name__}: {str(e)[:200]}"

    def _sync_binds(self) -> None:
        """Quién hizo bind a cada puerto (solo apunta, nunca niega): lo pregunta el guardián cuando un oyente nuevo se
        quedó sin dueño (B93). Sus descriptores los protege el guardián de módulos como los demás de Arx."""
        from arx.modules import bindtrace, bpflsm
        if not bindtrace.settings(self.cfg)["enabled"]:
            if self.bt is not None:
                self.bt.close()
                self.bt = None
            self.bt_why = tr("off in the configuration (ports.bind_trace)")
            return
        if self.bt is not None:
            return
        ok, why = bpflsm.available()
        if not ok:
            self.bt_why = why
            return
        if not self.retry["bindtrace"].ready():
            return
        try:
            self.bt = bindtrace.BindTrace()
            self.retry["bindtrace"].ok()
            self.bt_why = None
            print(tr("▸ gate: port binds traced in the kernel (bpf-lsm): a listener that closes at once still has an "
                     "owner"), flush=True)
        except (OSError, ValueError) as e:
            self.retry["bindtrace"].failed()
            self.bt_why = f"{type(e).__name__}: {str(e)[:300]}"
            print(tr("⚠ gate: the bind trace could not load ({e})", e=self.bt_why), flush=True)

    def _session_maps(self):
        """Los mapas de quién administra (kguard.SessionMaps), compartidos por kguard y por la carga de BPF de modguard;
        los mantiene el hilo arx-kcover. None si no hay LSM bpf."""
        if getattr(self, "maps", None) is not None:
            return self.maps
        from arx.modules import bpflsm, kguard
        ok, _why = bpflsm.available()
        if not ok:
            return None
        try:
            self.maps = kguard.SessionMaps()
            # gatefix: sin lanzar procesos (el gate no puede preguntar a sudo); lo de sudoers lo dice el guardián
            self.accounts = kguard.Accounts(local_only=True)
        except (OSError, ValueError):
            self.maps = None
            return None
        try:   # O7: las fcaps de la vez anterior, desde el minuto 0 (cada fichero se comprueba otra vez aquí)
            saved = config.read_json(config.state_dir() / FCAPS_STATE, None)
            self.fcap_paths = [p for p in (saved or {}).get("paths") or [] if isinstance(p, str)][:kguard.FCAPS_MAX]
            if saved is None:
                # 0.1.2 · lim-kernel (L1-7): el primer arranque (aún sin barrido del guardián) ya no deja el mapa vacío:
                # las capacidades que root dejó en los directorios del sistema antes de instalar Arx, las mismas que la
                # base aprendería. El guardián las sustituye por las comprobadas contra su paquete en cuanto barre
                from arx.modules import kcover, procid
                self.fcap_paths = [p for p in kcover._walk_caps() if procid.trusted_file(p) is not None]
            self.maps.set_fcaps(kguard.fcap_keys(self.fcap_paths))
        except (OSError, ValueError, AttributeError):
            self.fcap_paths = []
        self._start_fast()
        return self.maps

    def _sync_lineage(self) -> None:
        """0.1.2 · lim-kernel (L1-3, L1-8, L1-9): los tracepoints del linaje, con o sin LSM bpf (solo BTF y root). Se
        cargan antes que la cobertura del núcleo: credforge comparte su cuenta de credenciales."""
        if self.lin is not None or not self.retry["lineage"].ready():
            return
        if not (os.path.exists("/sys/kernel/btf/vmlinux") and hasattr(os, "geteuid") and os.geteuid() == 0):
            self.lin_why = tr("needs root and BTF")
            return
        from arx.modules import bpflsm, kshield
        try:
            # revisión de L1 (#11): clavado en bpffs, un reinicio o una actualización del gate no deja hueco
            self.lin = kshield.Lineage(store=kshield.PinStore())
            self.retry["lineage"].ok()
            self.lin_why = "; ".join(f"{k}: {v[:120]}" for k, v in self.lin.why.items()) or None
            self._lin_at = {"prune": time.monotonic()}
            print(tr("▸ gate: process lineage in the kernel: {parts}", parts=", ".join(sorted(self.lin.loaded))),
                  flush=True)
            if self.lin.reused:
                print(tr("▸ gate: the lineage continues from the previous gate (pinned in bpffs){gap}",
                         gap="" if self.lin.continuous else tr(": its tracepoints had been released, credforge "
                                                               "starts afresh")), flush=True)
            elif self.lin.seeded:
                print(tr("▸ gate: {n} process(es) already running in containers or chroots were marked from /proc",
                         n=self.lin.seeded), flush=True)
        except (OSError, ValueError, bpflsm.BpfError) as e:
            self.retry["lineage"].failed()
            self.lin_why = f"{type(e).__name__}: {str(e)[:300]}"
            print(tr("⚠ gate: the process lineage could not load ({e})", e=self.lin_why), flush=True)
            if not kshield.nested_pidns():   # lo clavado por un gate anterior no se queda huérfano
                kshield.PinStore(create=False).clear()

    def _lineage_tick(self) -> None:
        """Lo que escapó de un contenedor (al momento, con su contador) y, cada 30 s, las marcas de procesos muertos."""
        lin = self.lin
        if lin is None:
            return
        try:
            esc = lin.escapes()
            now = time.monotonic()
            at = getattr(self, "_lin_at", None) or {"prune": now}
            if now - at.get("prune", now) >= 30.0:
                at["prune"] = now
                lin.prune()
            self._lin_at = at
        except OSError:
            return
        if esc:
            with self.lock:
                self.events += [{"at": time.time(), "action": "kshield_escape", **e, "exe": _exe(e["pid"]),
                                 "comm": _comm(e["pid"])} for e in esc]

    CANARY_EVERY_S = 600

    def _shield_verify(self, kc, now: float) -> None:
        """Revisión de L1 (punto 5a): cada 30 s, los enlaces esperados vivos y con su programa; cada 10 min, un canario
        de verdad de credforge (si está armado y niega): un hijo del gate con una identidad legítima falsa abre un
        fichero y el núcleo tiene que negárselo. Va en el estado («escudo N/N verificado») y en el latido del testigo."""
        try:
            v = kc.verify()
        except Exception:  # noqa: BLE001
            return
        prev = getattr(self, "shield_verified", None) or {}
        canary = prev.get("canary")
        if now - prev.get("canary_at", -1e9) >= self.CANARY_EVERY_S and getattr(kc, "armed", False) and \
                "credexec" in getattr(kc, "enforcing", set()) and self.lin is not None:
            from arx.modules import kshield
            canary = kshield.canary(self.lin)
            prev["canary_at"] = now
        self.shield_verified = {**v, "canary": canary, "canary_at": prev.get("canary_at", -1e9), "at": time.time()}

    def _learn_self_clones(self, kc, events) -> None:
        """Revisión de L1 (#3): un memfd negado que era la copia sellada de sí mismo de un runtime que Arx no conocía (un
        runc con otra ruta u otro nombre): su resumen entra en `hashes` y la próxima vez pasa. Se dice."""
        shield = getattr(kc, "shield", None)
        if shield is None:
            return
        learned = False
        for ev in events:
            try:
                digest = bytes.fromhex(ev.get("self_clone") or "")
            except ValueError:
                continue
            if len(digest) == 32:
                shield.add_hash(digest)   # el hallazgo (bajo) sale del propio registro (kshield.findings_for)
                # verificación de dd5b203: y su programa, por su clave (vale sin bpf_ima_file_hash, y tras reiniciar el
                # gate: se guarda en su estado)
                if isinstance(ev.get("self_clone_exe"), str) and shield.learn_runtime(ev["self_clone_exe"]):
                    learned = True
        if learned:
            try:
                config.write_json(config.state_dir() / RUNTIMES_STATE, {"runtimes": dict(shield.learned_rt)})
            except OSError:
                pass
            self._shield_refresh()

    def _valuable_sync(self, kc) -> None:
        """Revisión de L1 (punto 5c): los árboles valiosos de la configuración (kernel.valuable), al núcleo."""
        from arx.modules import kshield
        try:
            v = kshield.valuable_settings(config.load_config())
            kc.set_valuable(v["trees"], v["budget"], v["window_s"])
        except Exception:  # noqa: BLE001
            pass

    def _valuable_tick(self, kc) -> None:
        try:
            got = kc.valuable_attempts()
        except Exception:  # noqa: BLE001
            return
        if got:
            with self.lock:
                self.events += [{"at": time.time(), "action": "valuable_brake", **a, "user": _user(a["uid"])}
                                for a in got]

    def _classify_root(self, kc) -> None:
        """Revisión de L1 (punto 5b): una vez por armado sin continuidad, el root que ya corría y no se explica."""
        if getattr(self, "_root_checked", None) is kc or not getattr(kc, "armed", False):
            return
        self._root_checked = kc
        if getattr(kc, "continued", False):
            return   # la identidad legítima viene del gate anterior: no hubo TOFU
        from arx.modules import kshield
        try:   # sin journalctl aquí (el gate no lanza procesos: gatefix); el journal lo mira el guardián
            found = kshield.unexplained_root(journal=lambda pid: False)
        except Exception:  # noqa: BLE001
            return
        if found:
            with self.lock:
                self.events += [{"at": time.time(), "action": "root_unexplained", **f} for f in found]

    def _lineage_reply(self) -> dict:
        """Para el guardián: lo marcado como de contenedor por el núcleo. «ok» solo si el linaje SIGUE contenedores de
        verdad (cargado el tracepoint del exec y con la raíz del host; no dentro de un contenedor con su espacio de
        pids): con «ok», el respaldo por el conector de procesos de lim-red (ctrescape.kernel_lineage_active) se calla."""
        lin = self.lin
        tracks = lin is not None and bool(getattr(lin, "loaded", {}).get("exec")) and \
            "containers" not in (getattr(lin, "why", None) or {})
        return {"ok": tracks, "contained": lin.contained()[:8192] if tracks else []}

    def _lin_counters(self) -> dict:
        lin = self.lin
        if lin is None:
            return {}
        try:
            return lin.counters()
        except Exception:  # noqa: BLE001
            return {}

    def _hold_op(self, req: dict) -> dict:
        """Del guardián (L1-8): marcar lo que va a retener ANTES del SIGSTOP, pedir su familia (lo que lanzó, aunque
        haya quedado huérfano) y soltar la marca."""
        lin = self.lin
        if lin is None:
            return {"ok": False, "why": self.lin_why or "no lineage"}
        try:
            if req.get("op") == "hold_mark":
                procs = [(int(p), 0) for p in list(req.get("pids") or [])[:4096] if isinstance(p, int) and p > 1]
                hid = lin.hold_mark(procs)
                if not hid:   # en un espacio de pids anidado: los pids de aquí no son los del núcleo
                    return {"ok": False, "why": lin.why.get("containers") or "nested"}
                return {"ok": True, "id": hid}
            hid = req.get("id")
            if not isinstance(hid, int):
                return {"ok": False, "why": "id"}
            if req.get("op") == "hold_family":
                return {"ok": True, "family": [[p, b_] for p, b_ in lin.hold_family(hid)][:4096]}
            lin.hold_clear(hid)
            return {"ok": True}
        except (OSError, ValueError) as e:
            return {"ok": False, "why": f"{type(e).__name__}"}

    def _start_fast(self) -> None:
        if getattr(self, "kc_thread", None) is None:
            self._kc_at = {"accounts": 0.0, "mounted": 0.0}
            self.kc_thread = threading.Thread(target=self._kc_loop, name="arx-kcover", daemon=True)
            self.kc_thread.start()

    def _sync_kcover(self) -> None:
        """0.1.2 · cobertura-kernel (kguard): los ganchos y la política. Corre en el hilo arx-kcover cada 2 s (revisión
        0.1.2, O13: el parseo de BTF y el verificador no van en el hilo del gate que contesta a fanotify), y en el
        principal solo si no hay ese hilo (sin LSM bpf, o apagado). Quién administra y los discos montados los pone al
        día ese mismo hilo; lo que apuntan lo lee cada 200 ms (en reposo, una consulta a un array) y para al momento lo
        que toca; sus descriptores los protege el guardián de módulos."""
        with self.kc_sync_lock:
            self._sync_kcover_locked()

    def _sync_kcover_locked(self) -> None:
        from arx.modules import bpflsm, kguard
        st = kguard.settings(self.cfg)
        mode = "strict" if st["mode"] == "enforce" and st["strict"] else st["mode"]
        rank = {"off": 0, "observe": 1, "enforce": 2, "strict": 3}   # bloque 11: kernel.strict también es más duro
        prev = getattr(self, "kc_mode", None)
        if prev is not None and rank[mode] < rank[prev] and self.mod_unlocked_until <= time.time():
            # como el guardián de módulos: aflojarlo es abrir antes la ventana con una cuenta de Arx
            # (`arx protect modules unlock`); editar config.json como root no lo quita
            with self.lock:
                self.events.append({"at": time.time(), "action": "self_kcover_config_refused", "want": mode})
            mode = prev
        self.kc_mode = mode
        if mode == "off":
            if self.kc is not None:
                kc, self.kc = self.kc, None
                kc.close()
            self.kc_why = tr("off in the configuration (kernel.guard)")
            return
        if self.kc is None:
            ok, why = bpflsm.available()
            if not ok:
                self.kc_why = why
                return
            maps = self._session_maps()
            if maps is None or not self.retry["kcover"].ready():
                return
            try:
                self.kc = kguard.KernelCover(maps=maps, lineage=self.lin)
                self.retry["kcover"].ok()
                self._shield_refresh()
                self.kc_why = "; ".join(f"{k}: {v[:120]}" for k, v in self.kc.why.items()) or None
                print(tr("▸ gate: kernel cover (bpf-lsm): {hooks}", hooks=", ".join(sorted(self.kc.loaded))),
                      flush=True)
                nolu = sorted(h for h, m in self.kc.modes.items() if m == "nolu")
                if nolu:   # bloque 10: sin loginuid, esos ganchos solo apuntan; que se sepa
                    print(tr("⚠ gate: the kernel cover runs without the login session on this kernel ({hooks}): it "
                             "only records, it refuses nothing", hooks=", ".join(nolu)), flush=True)
            except (OSError, ValueError) as e:
                self.retry["kcover"].failed()
                self.kc_why = f"{type(e).__name__}: {str(e)[:300]}"
                print(tr("⚠ gate: the kernel cover could not load ({e})", e=self.kc_why), flush=True)
                return
        try:
            self.kc.set_policy(kguard.CREDENTIAL_HOOKS + kguard.SHIELD_HOOKS + kguard.STRICT_HOOKS if mode == "strict"
                               else kguard.CREDENTIAL_HOOKS + kguard.SHIELD_HOOKS if mode == "enforce" else ())
        except OSError as e:
            self.kc_why = f"{type(e).__name__}: {str(e)[:200]}"

    def _shield_refresh(self) -> None:
        """0.1.2 · lim-kernel: las excepciones de kshield por ejecutable (runtimes, agentes, herramientas de disco y de
        eBPF, lo aprendido que mande el guardián), los resúmenes de los runtimes, el swap y los cgroups de Arx; y lo que
        se niega además a los servicios (--enforce con la base madura; /dev/mem sin CONFIG_STRICT_DEVMEM)."""
        kc = self.kc
        if kc is None or getattr(kc, "shield", None) is None:
            return
        from arx.modules import kshield
        if not getattr(kc.shield, "_rt_loaded", False):
            # verificación de dd5b203: los runtimes aprendidos antes de este arranque (refresh vuelve a comprobar cada
            # uno: el mismo fichero, de root, con su cadena de directorios de root)
            kc.shield._rt_loaded = True
            saved = config.read_json(config.state_dir() / RUNTIMES_STATE, None) or {}
            rt = saved.get("runtimes") if isinstance(saved, dict) else None
            if isinstance(rt, dict):
                kc.shield.learned_rt = {str(p): str(k) for p, k in list(rt.items())[:32]
                                        if isinstance(p, str) and isinstance(k, str)}
        try:
            kc.shield.refresh(getattr(self, "shield_learned", None), suid_pairs=getattr(self, "shield_pairs", None))
            kc.set_shield_flags(bool(getattr(self, "shield_strict", False)), kshield.strict_devmem() is False)
        except OSError as e:
            self.kc_why = f"{type(e).__name__}: {str(e)[:200]}"

    def set_kernel_state(self, sessions, marked, fcaps=None, admins=None, nonadmins=None, zfs=None, exempt=None,
                         strict_services=None, suid_pairs=None) -> None:
        """Del guardián (por el socket, solo arx.service): las sesiones que se hicieron root con un su/sudo/doas/pkexec
        autenticado (rutas de su cgroup de sesión), los procesos que escalaron sin razón, los programas con
        cap_setuid/cap_setgid de fichero aprendidos (bloque 7: el gate comprueba él mismo la capacidad en cada uno) y
        (gatefix) quién administra y quién no, por uid, calculado allí con `sudo -n -l -U`, que el gate no puede lanzar,
        y (gatefix3) los discos de los pools de ZFS, que allí dice `zpool`: el gate no lanza procesos."""
        if isinstance(zfs, list):
            devs = sorted({d for d in zfs[:256] if _zfs_dev_ok(d)})
            self.zfs_at = time.monotonic()   # caduca como lo de quién administra (kguard.TOLD_TTL_S sin noticias)
            if devs != self.zfs_devices:
                self.zfs_devices = devs
                at = getattr(self, "_kc_at", None)
                if isinstance(at, dict):
                    at["mounted"] = -1e9   # los discos montados, otra vez en la vuelta siguiente
        maps = self._session_maps()
        if maps is None:
            return
        if (admins is not None or nonadmins is not None) and getattr(self, "accounts", None) is not None:
            self.accounts.tell(admins if isinstance(admins, list) else [],
                               nonadmins if isinstance(nonadmins, list) else [])
        ids = set()
        for path in list(sessions or [])[:1024]:
            if isinstance(path, str) and re.fullmatch(r"user\.slice/user-\d+\.slice/[A-Za-z0-9@_.:-]+\.scope", path):
                try:
                    ids.add(os.stat(os.path.join(CGROUP_ROOT, path)).st_ino)
                except OSError:
                    continue
        try:
            maps.set_sessions(ids)
            maps.set_marked(int(p) for p in list(marked or [])[:4096] if isinstance(p, int))
            if fcaps is not None:
                from arx.modules import kguard
                paths = [p for p in list(fcaps)[:kguard.FCAPS_MAX] if isinstance(p, str)]
                maps.set_fcaps(kguard.fcap_keys(paths))
                if paths != getattr(self, "fcap_paths", None):
                    self.fcap_paths = paths
                    try:   # para el minuto 0 del próximo arranque: el gate vuelve a comprobar cada fichero al leerlo
                        config.write_json(config.state_dir() / FCAPS_STATE, {"paths": paths})
                    except OSError:
                        pass
        except OSError:
            pass
        # 0.1.2 · lim-kernel: lo aprendido (ruta → bits de kshield.X_*; el gate vuelve a comprobar cada fichero) y si
        # los servicios no aprendidos también se niegan (con --enforce y la base madura)
        changed = False
        if isinstance(exempt, dict):
            learned = {p: int(v) for p, v in list(exempt.items())[:256] if isinstance(p, str) and isinstance(v, int)}
            changed = learned != getattr(self, "shield_learned", None)
            self.shield_learned = learned
        if isinstance(strict_services, bool):
            changed = changed or strict_services != getattr(self, "shield_strict", False)
            self.shield_strict = strict_services
        if isinstance(suid_pairs, list):   # revisión de L1 (#9): pares (set-uid, biblioteca) aceptados
            pairs = [str(x) for x in suid_pairs[:256]]
            changed = changed or pairs != getattr(self, "shield_pairs", None)
            self.shield_pairs = pairs
        if changed:
            self._shield_refresh()

    def _zfs_now(self) -> list[str]:
        """Los discos de ZFS que dijo el guardián, si los dijo hace menos de kguard.TOLD_TTL_S (lo manda al menos cada
        minuto): un guardián parado no deja una lista vieja para siempre."""
        from arx.modules import kguard
        at = getattr(self, "zfs_at", None)
        if at is None or time.monotonic() - at > kguard.TOLD_TTL_S:
            return []
        return list(self.zfs_devices or [])

    def _kc_loop(self) -> None:
        """Cada 200 ms, los contadores del núcleo; si cambiaron, lo apuntado (parado si toca) como eventos del gate. Cada
        segundo, quién administra (y AL MOMENTO cada sesión nueva: inotify en user.slice y /run/systemd/users, y cada
        loginuid desconocido que sale en un registro); cada 2 s, cargar o poner al día la cobertura del núcleo (O13); los
        discos montados cada 30 s."""
        from arx.modules import kguard
        watch = kguard.SliceWatch()
        while True:
            fresh = watch.wait(kguard.POLL_S)   # O1: una sesión nueva, al momento (inotify), no en la vuelta siguiente
            got, loads = [], []
            try:
                now = time.monotonic()
                if fresh and getattr(self, "accounts", None) is not None:
                    self.accounts.seen |= fresh
                    self._kc_at["accounts"] = -1e9
                if now - self._kc_at.get("sync", -1e9) >= 2.0:
                    self._kc_at["sync"] = now
                    self._sync_kcover()
                at, maps, kc = self._kc_at, self.maps, self.kc
                if maps is not None and now - at["accounts"] >= 1.0:
                    at["accounts"] = now
                    from arx.modules import kcover
                    sig = kcover.pkgdb_signature()
                    if getattr(self, "fcap_paths", None):
                        # O7: al terminar una transacción de dpkg/rpm, el inodo nuevo de cada fcap entra ya, no a los
                        # 60-90 s del barrido del guardián. L1-7: cada segundo (la clave lleva el ctime: un chmod o un
                        # enlace de root la cambia y, comprobada otra vez la capacidad, vuelve a valer al momento)
                        maps.set_fcaps(kguard.fcap_keys(self.fcap_paths))
                    # revisión de L1 (#3): las excepciones de kshield, al momento si cambió la base de paquetes o se
                    # actualizó un runtime conocido (antes, hasta 30 s sin poder arrancar contenedores)
                    shield = getattr(kc, "shield", None) if kc is not None else None
                    if shield is not None and (sig != at.get("pkgdb_shield") or shield.stale()):
                        at["pkgdb_shield"] = sig
                        self._shield_refresh()
                    at["pkgdb"] = sig
                    admins_, nonadmins, changed = self.accounts.refresh()
                    if changed or not getattr(self, "_accounts_set", False):
                        maps.set_accounts(admins_, nonadmins, getattr(self.accounts, "last_slices", None))
                        self._accounts_set = True
                self._lineage_tick()
                if kc is not None:
                    if now - at["mounted"] >= 30.0:
                        at["mounted"] = now
                        kc.set_mounted(kguard.mounted_devs(zfs_devices=self._zfs_now()))
                        kc.set_sensitive_gids(kguard.sensitive_gids())   # un grupo docker que aparece (punto 3)
                        self._valuable_sync(kc)
                        self._shield_refresh()
                        self._shield_verify(kc, now)
                    seq = kc.seq()
                    if seq != kc.last_seq:
                        kc.last_seq = seq
                        got = [kguard.act(ev) for ev in kc.drain()]
                        self._learn_self_clones(kc, got)
                    self._classify_root(kc)
                    self._valuable_tick(kc)
                mg = self.mg
                if mg is not None and mg.bpf_loads:   # H11: una carga de BPF no espera a los 2 s del repaso
                    mseq = mg.seq()
                    if mseq != mg.last_seq:
                        mg.last_seq = mseq
                        loads = mg.loads()
            except Exception:  # noqa: BLE001 - este hilo nunca tumba el gate
                continue
            unknown = {e.get("loginuid") for e in got + loads if e.get("class") == "unknown"} - {None}
            if unknown and getattr(self, "accounts", None) is not None:
                self.accounts.seen |= unknown   # se comprueban en la vuelta siguiente: lo que venga después ya se sabe
            if got or loads:
                with self.lock:
                    self.events += [{"at": time.time(), "action": "kcover", **ev} for ev in got]
                    for a in loads:
                        who = a.get("loginuid") if a.get("loginuid") is not None else a.get("uid")
                        self.events.append({"at": time.time(), "action": "kernel_code", **a, "exe": _exe(a["pid"]),
                                            "user": _user(who)})

    def _bind_owner(self, proto, port, any_age: bool = False) -> dict:
        from arx.modules import bindtrace
        if self.bt is None:
            return {"ok": False, "why": self.bt_why}
        try:
            rec = self.bt.owner(str(proto), int(port), fresh_s=float("inf") if any_age else bindtrace.FRESH_S)
        except (TypeError, ValueError):
            return {"ok": False, "why": "bad request"}
        if rec is None:
            return {"ok": True, "owner": None}
        rec = bindtrace.describe(rec)
        rec["arx"] = rec["pid"] in arx_procs()
        rec["user"] = _user(rec["session_uid"] if rec.get("session_uid") is not None else rec.get("uid"))
        return {"ok": True, "owner": rec}

    def _sync_modules(self, procs: dict[int, int] | None = None) -> None:
        """El guardián de módulos: nadie mete código en el kernel desde una sesión sin tu palabra, y nadie fuera de Arx
        pide los programas de Arx por su id. Independiente de `protect` (es defensa, no autoprotección)."""
        from arx.modules import bpflsm, modguard
        mode = modguard.settings(self.cfg)["guard"]
        rank = {"off": 0, "observe": 1, "enforce": 2}
        prev = getattr(self, "mg_mode", None)
        if prev is not None and rank[mode] < rank[prev] and self.mod_unlocked_until <= time.time():
            # aflojarlo es `arx protect modules guard …`, que abre antes la ventana con tu palabra; editar
            # config.json como root no lo quita
            with self.lock:
                self.events.append({"at": time.time(), "action": "self_modules_config_refused", "want": mode})
            mode = prev
        self.mg_mode = mode
        if mode == "off":
            if self.mg is not None:
                self.mg.close()
                self.mg = None
            self.mg_why = tr("off in the configuration (modules.guard)")
            return
        if self.mg is None:
            ok, why = bpflsm.available()
            if not ok:
                self.mg_why = why
                return
            if not self.retry["modguard"].ready():
                return
            try:
                self.mg = modguard.ModGuard(maps=self._session_maps())
                self.retry["modguard"].ok()
                self.mg_why = None
                print(tr("▸ gate: module guard in the kernel (bpf-lsm): no kernel code from a session without your "
                         "word, nobody takes Arx's programs"), flush=True)
            except (OSError, ValueError) as e:
                self.retry["modguard"].failed()
                self.mg_why = f"{type(e).__name__}: {str(e)[:300]}"
                print(tr("⚠ gate: the module guard could not load ({e})", e=self.mg_why), flush=True)
                return
        from arx.modules.selfprofile import section
        try:
            until = self.mod_unlocked_until
            with section("modules.set"):
                self.mg.set(mode == "enforce", modguard.user_slice_id(),
                            time.monotonic_ns() + int((until - time.time()) * 1e9) if until > time.time() else 0)
            with section("modules.procs"):
                self.mg.protect(arx_procs() if procs is None else procs)
            with section("modules.fds"):
                fds = self.mg.own_fds() + (list(self.sg.fds) if self.sg is not None else []) + \
                    (self.bt.own_fds() if self.bt is not None else []) + \
                    (self.kc.own_fds() if self.kc is not None else []) + \
                    (list(self.lin.fds) if getattr(self, "lin", None) is not None else []) + \
                    (list(self.maps.fds) if getattr(self, "maps", None) is not None else [])
                if self.extra_fds is not None:
                    try:
                        fds += list(self.extra_fds() or [])
                    except Exception:  # noqa: BLE001
                        pass
            with section("modules.ids"):
                self.mg.protect_ids(fds)
            with section("modules.publish"):
                _publish_ids(self.mg.prog_ids)     # solo los de programas: check_bpf enumera programas
        except OSError as e:
            self.mg_why = f"{type(e).__name__}: {str(e)[:200]}"

    def _guard_stale(self) -> bool:
        """¿Lleva el guardián más de 14 min sin barrer? Entonces su vigía de systemd (15 min) tiene que poder con él."""
        if not self.watch_path:
            return False
        try:
            return time.time() - os.stat(self.watch_path).st_mtime > STALE_GUARD_S
        except OSError:
            return False

    def poll(self) -> list[dict]:
        """Los intentos nuevos, como eventos del gate (con el nombre de quien lo intentó, leído ahora)."""
        out = []
        if self.sg is not None:
            try:
                got = self.sg.attempts()
            except OSError:
                got = []
            for a in got:
                out.append({"at": time.time(), "action": "self_denied", "sender": a["sender"],
                            "comm": a.get("comm") or _comm(a["sender"]), "exe": _exe(a["sender"]), "uid": a.get("uid"),
                            "sig": a["sig"], "n": a["n"], "target": a["target"]})
        if self.mg is not None or self.kc is not None:
            try:
                got = self.mg.attempts() if self.mg is not None else []
            except OSError:
                got = []
            try:   # revisión de L1 (#11): lo clavado del linaje, igual que los objetos BPF de Arx
                got += self.kc.pin_attempts() if self.kc is not None else []
            except (OSError, AttributeError):
                pass
            for a in got:
                who = a.get("session_uid") if a.get("session_uid") is not None else a.get("uid")
                out.append({"at": time.time(), "action": "kernel_code", **a, "exe": _exe(a["pid"]),
                            "comm": a.get("comm") or _comm(a["pid"]), "user": _user(who)})
        with self.lock:
            out += self.events
            self.events = []
        return out

    # el socket
    def serve(self) -> bool:
        """Un socket de root en /run/arx (0700): la palabra entra por aquí, nunca por un fichero."""
        try:
            os.makedirs(SOCK_DIR, mode=0o700, exist_ok=True)
            os.chmod(SOCK_DIR, 0o700)
            try:
                os.unlink(SOCK)
            except FileNotFoundError:
                pass
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.bind(SOCK)
            os.chmod(SOCK, 0o600)
            s.listen(4)
        except OSError as e:
            self.why = self.why or f"socket: {type(e).__name__}"
            return False
        self._server = s
        threading.Thread(target=self._accept, name="arx-gate-protect", daemon=True).start()
        return True

    def _accept(self) -> None:
        while True:
            try:
                c, _ = self._server.accept()
            except OSError:
                return
            try:
                c.settimeout(5)
                self._handle(c)
            except Exception:  # noqa: BLE001 - un cliente roto no tumba al gate
                pass
            finally:
                c.close()

    def _handle(self, c: socket.socket) -> None:
        pid = _peer_pid(c)
        # gatefix (revisión): sin copiar lo leído en cada trozo (bytearray) y con un plazo para TODA la petición, no
        # por trozo: un cliente que manda un byte cada 4 s no retiene el hilo del socket del gate
        data = bytearray()
        until = time.monotonic() + REQUEST_DEADLINE_S
        while not data.endswith(b"\n") and len(data) < REQUEST_MAX:
            left = until - time.monotonic()
            if left <= 0:
                break
            c.settimeout(left)
            try:
                chunk = c.recv(65536)
            except socket.timeout:
                break
            if not chunk:
                break
            data += chunk
        try:
            req = json.loads(bytes(data).decode("utf-8", "replace") or "{}")
        except ValueError:
            req = {}
        op = req.get("op")
        if op == "unlock" and self.accts.get("accounts"):   # rc14: con cuentas, solo una cuenta abre (la palabra no)
            reply = self._unlock_account(req, pid)
        elif op == "unlock" and req.get("scope") == "modules":
            reply = self._unlock_modules(str(req.get("word") or ""), req.get("minutes"), pid)
        elif op == "lock" and req.get("scope") == "modules":
            self.mod_unlocked_until = 0.0
            self._sync_modules()
            reply = {"ok": True}
        elif op == "refresh" and self.accts.get("accounts"):   # rc14: adoptar un cambio de cuentas
            reply = self._refresh_accounts(req, pid)
        elif op == "adopt_accounts":   # rc14: migrar de la palabra a cuentas con el gate en marcha
            reply = self._adopt_accounts(str(req.get("word") or ""), pid)
        elif op == "kcover_state" and pid in _procs_of("arx.service"):   # 0.1.2: sesiones de su/sudo, escaladas
            self.set_kernel_state(req.get("sessions"), req.get("marked"), req.get("fcaps"), req.get("admins"),
                                  req.get("nonadmins"), req.get("zfs"), exempt=req.get("exempt"),
                                  strict_services=req.get("strict_services"), suid_pairs=req.get("suid_pairs"))
            reply = {"ok": True}
        elif op in ("hold_mark", "hold_family", "hold_clear") and pid in _procs_of("arx.service"):
            reply = self._hold_op(req)   # 0.1.2 · lim-kernel (L1-8)
        elif op == "lineage" and pid in _procs_of("arx.service"):   # 0.1.2 · lim-kernel (L1-9)
            reply = self._lineage_reply()
        elif op == "bind_owner":
            reply = self._bind_owner(req.get("proto"), req.get("port"), bool(req.get("any_age")))
        elif op == "unlock":
            reply = self._unlock(str(req.get("word") or ""), req.get("minutes"), pid)
        elif op == "lock":
            reply = self._unlock_until(0.0, pid, "lock")
        elif op == "shutdown" and pid in _procs_of("arx.service"):
            self.shutdown = True
            if self.sg is not None:
                self.sg.allow_systemd(True)
            reply = {"ok": True}
        else:
            reply = {"ok": True, "loaded": self.sg is not None, "why": self.why, "shutdown": self.shutdown,
                     "unlocked_until": self.unlocked_until if self.unlocked_until > time.time() else 0,
                     "last_window": self.last_window, "word": word_print(self.word),
                     "accounts": _accounts_print(self.accts),
                     "modguard": self.mg is not None, "modguard_why": self.mg_why,
                     "modguard_bpf_hook": bool(self.mg is not None and self.mg.bpf_hook),
                     "bindtrace": self.bt is not None, "bindtrace_why": self.bt_why,
                     "kcover": sorted(self.kc.loaded) if self.kc is not None else None, "kcover_why": self.kc_why,
                     "kcover_modes": dict(self.kc.modes) if self.kc is not None else {},
                     "kcover_enforcing": sorted(getattr(self.kc, "enforcing", ()) or ()) if self.kc is not None
                     else [],
                     "lineage": sorted(self.lin.loaded) if self.lin is not None else None, "lineage_why": self.lin_why,
                     "lineage_partial": dict(self.lin.why) if self.lin is not None else {},
                     "lineage_pinned": bool(getattr(self.lin, "pinned", False)),
                     "inner_runtimes": [{k: v for k, v in r.items() if k != "key"}
                                        for r in (getattr(getattr(self.kc, "shield", None), "inner", None) or [])][:16],
                     "lineage_continued": bool(getattr(self.kc, "continued", False)) if self.kc is not None else False,
                     "lineage_counters": self._lin_counters(),
                     "kcover_missing": self.kc.missing() if self.kc is not None else {},
                     "shield_verified": getattr(self, "shield_verified", None),
                     "shield_sleepable": dict(getattr(self.kc, "sleepable", {}) or {}) if self.kc is not None else {},
                     "kcover_accounts": self._accounts_status(),
                     "mod_unlocked_until": self.mod_unlocked_until if self.mod_unlocked_until > time.time() else 0}
        c.sendall((json.dumps(reply) + "\n").encode())

    def _accounts_status(self) -> dict | None:
        """Quién administra en los mapas del núcleo (gatefix): cuántas cuentas, y cuántas dijo el guardián."""
        acc = getattr(self, "accounts", None)
        if acc is None:
            return None
        known = dict(getattr(acc, "known", None) or {})
        return {"admins": sum(1 for v in known.values() if v), "nonadmins": sum(1 for v in known.values() if v is False),
                "unknown": sum(1 for v in known.values() if v is None),
                "from_guard": len(getattr(acc, "told", None) or {})}

    def _adopt_accounts(self, word: str, pid) -> dict:
        """rc14: el gate arrancó sin cuentas (protegía la palabra) y ya existe el superadmin. Solo la palabra de SU
        arranque hace que adopte las cuentas de ahora: quien escribe accounts.json como root no abre nada con eso."""
        from arx import accounts
        if self.accts.get("accounts"):
            return {"ok": False, "why": "has_accounts"}
        if not word or not config.verify_word(word, self.word or {}):
            with self.lock:
                self.events.append({"at": time.time(), "action": "self_unlock_refused", "peer": pid,
                                    "comm": _comm(pid) if pid else None})
            return {"ok": False, "why": "word"}
        snap = accounts.snapshot()
        if not snap.get("accounts"):
            return {"ok": False, "why": "no_accounts"}
        self.accts = snap
        with self.lock:
            self.events.append({"at": time.time(), "action": "self_accounts_adopted", "peer": pid,
                                "accounts": sorted(snap["accounts"])})
        return {"ok": True}

    def _refresh_accounts(self, req: dict, pid) -> dict:
        """rc14 (B1): tras cambiar cuentas (una clave nueva, un permiso, una cuenta borrada), quien lo hizo, con las
        credenciales de la foto de antes, hace que el gate adopte la de ahora. Sin eso, una clave cambiada no abriría
        hasta la siguiente apertura válida de otra cuenta. No abre ninguna ventana."""
        from arx import accounts
        name = str(req.get("account") or "")[:32]
        problem = accounts.check_against(self.accts, name, str(req.get("key") or ""), str(req.get("code") or ""),
                                         "maintain", self.acct_counters, fails=self.acct_fails)
        if problem:
            return {"ok": False, "why": problem}
        try:
            disk = accounts.snapshot()
        except Exception:  # noqa: BLE001
            return {"ok": False, "why": "snapshot"}
        # revisión de pista D (HZ#3): el refresh solo adopta cuentas que la foto ya tenía (claves, TOTP, permisos o
        # papeles nuevos de esas); nunca añade una. Una cuenta nueva entra con la siguiente apertura válida.
        known = set(self.accts.get("accounts") or {})
        self.accts = {"accounts": {n: a for n, a in (disk.get("accounts") or {}).items() if n in known},
                      "secrets": {n: v for n, v in (disk.get("secrets") or {}).items() if n in known}}
        with self.lock:
            self.events.append({"at": time.time(), "action": "self_accounts_adopted", "peer": pid,
                                "accounts": sorted(self.accts.get("accounts") or {}), "by": name})
        return {"ok": True}

    def _unlock_account(self, req: dict, pid) -> dict:
        """rc14: la ventana (o la de módulos) con una cuenta: el gate comprueba su clave y su código contra la foto de
        su arranque, con su propio contador; y solo entonces adopta las cuentas de ahora (las cambiaste con una de
        antes). Con cuentas, la palabra ya no abre nada."""
        from arx import accounts
        name = str(req.get("account") or "")[:32]
        disk = accounts.snapshot()   # revisión de pista D (HZ#4): se comprueba y se adopta la MISMA lectura
        problem = accounts.check_against(self.accts, name, str(req.get("key") or ""), str(req.get("code") or ""),
                                         "maintain", self.acct_counters, disk=disk, fails=self.acct_fails)
        if problem:
            with self.lock:
                self.events.append({"at": time.time(), "action": "self_unlock_refused", "peer": pid,
                                    "comm": _comm(pid) if pid else None, "account": name, "why": problem})
            return {"ok": False, "why": problem}
        self.accts = disk
        if req.get("scope") == "modules":
            from arx.modules import modguard
            try:
                minutes = max(1, min(modguard.UNLOCK_MAX_MIN, int(req.get("minutes") or 10)))
            except (TypeError, ValueError):
                minutes = 10
            self.mod_unlocked_until = time.time() + 60 * minutes
            self._sync_modules()
            with self.lock:
                self.events.append({"at": time.time(), "action": "self_modules_unlock", "peer": pid,
                                    "until": self.mod_unlocked_until, "account": name})
            return {"ok": True, "until": self.mod_unlocked_until}
        try:
            minutes = max(1, min(UNLOCK_MAX_MIN, int(req.get("minutes") or 5)))
        except (TypeError, ValueError):
            minutes = 5
        return self._unlock_until(time.time() + 60 * minutes, pid, "unlock", account=name)

    def _unlock(self, word: str, minutes, pid) -> dict:
        if not word or not config.verify_word(word, self.word or {}):
            # la palabra de config.json, cambiada después del arranque: la de antes la abre una vez y se adopta la
            # nueva (quien cambia config.json como root no abre nada con eso). Se avisa bajo, no como un intento
            try:
                current = (config.load_config() or {}).get("auth_word")
            except Exception:  # noqa: BLE001
                current = None
            stale = bool(word and current and current != self.word and config.verify_word(word, current))
            with self.lock:
                self.events.append({"at": time.time(), "action": "self_unlock_stale" if stale else "self_unlock_refused",
                                    "peer": pid, "comm": _comm(pid) if pid else None})
            return {"ok": False, "why": "stale_word" if stale else "word"}
        try:
            minutes = max(1, min(UNLOCK_MAX_MIN, int(minutes or 5)))
        except (TypeError, ValueError):
            minutes = 5
        return self._unlock_until(time.time() + 60 * minutes, pid, "unlock")

    def _unlock_modules(self, word: str, minutes, pid) -> dict:
        from arx.modules import modguard
        if not word or not config.verify_word(word, self.word or {}):
            with self.lock:
                self.events.append({"at": time.time(), "action": "self_unlock_refused", "peer": pid,
                                    "comm": _comm(pid) if pid else None})
            return {"ok": False, "why": "word"}
        try:
            minutes = max(1, min(modguard.UNLOCK_MAX_MIN, int(minutes or 10)))
        except (TypeError, ValueError):
            minutes = 10
        self.mod_unlocked_until = time.time() + 60 * minutes
        self._sync_modules()
        with self.lock:
            self.events.append({"at": time.time(), "action": "self_modules_unlock", "peer": pid,
                                "until": self.mod_unlocked_until})
        return {"ok": True, "until": self.mod_unlocked_until}

    def _unlock_until(self, until: float, pid, what: str, account: str | None = None) -> dict:
        self.unlocked_until = until
        self.last_window = until or time.time()
        if self.sg is not None:
            self.sg.unlock(time.monotonic_ns() + int(max(0.0, until - time.time()) * 1e9) if until else 0)
        if what == "unlock":   # también se adopta la palabra de ahora (la cambiaste con la de antes)
            try:
                self.word = (config.load_config() or {}).get("auth_word") or self.word
            except Exception:  # noqa: BLE001
                pass
        with self.lock:
            self.events.append({"at": time.time(), "action": f"self_{what}", "peer": pid, "until": until,
                                **({"account": account} if account else {})})
        return {"ok": True, "until": until}

    def close(self) -> None:
        if self.kc is not None:
            kc, self.kc = self.kc, None
            kc.close()
        if getattr(self, "lin", None) is not None:
            lin, self.lin = self.lin, None
            lin.close()
        if getattr(self, "maps", None) is not None:
            maps, self.maps = self.maps, None
            maps.close()
        if self.bt is not None:
            self.bt.close()
            self.bt = None
        if self.mg is not None:
            self.mg.close()
            self.mg = None
        if self.sg is not None:
            self.sg.close()
            self.sg = None
        if self._server is not None:
            try:
                self._server.close()
            except OSError:
                pass


def _user(uid) -> str | None:
    import pwd
    try:
        return pwd.getpwuid(int(uid)).pw_name if uid is not None else None
    except (KeyError, ValueError, TypeError):
        return None


IDS_FILE = "arx-bpf-ids.json"


PUBLISH_EVERY_S = 60.0
_published: dict = {"ids": None, "at": 0.0}


def _zfs_dev_ok(d) -> bool:
    """Un disco de un pool de ZFS que manda el guardián: una ruta de /dev ya normalizada (sin «..», «//» ni nada que
    salga de /dev) que hoy es un dispositivo de bloques."""
    import stat as st
    if not isinstance(d, str) or not d.startswith("/dev/") or len(d) >= 256 or "\0" in d or os.path.normpath(d) != d:
        return False
    try:
        return st.S_ISBLK(os.stat(d).st_mode)
    except (OSError, ValueError):
        return False


def _publish_ids(ids, now: float | None = None) -> None:
    """Los ids de los programas y mapas de Arx, para que las comprobaciones de Arx no los pidan (lo negaría el núcleo
    a la CLI, que no es un proceso del servicio). rc12: los mismos ids no se reescriben cada 2 s (0,3 ms): al cambiar,
    al momento; si no, una vez por minuto (por si alguien borró el fichero)."""
    now = time.monotonic() if now is None else now
    ids = frozenset(int(i) for i in ids)
    if ids == _published["ids"] and 0 <= now - _published["at"] < PUBLISH_EVERY_S:
        return
    try:
        config.write_json(config.state_dir() / IDS_FILE, sorted(ids))
        _published.update(ids=ids, at=now)
    except OSError:
        pass


def arx_bpf_ids() -> set[int]:
    try:
        return {int(i) for i in config.read_json(config.state_dir() / IDS_FILE, []) or []}
    except (TypeError, ValueError):
        return set()


def _peer_pid(c: socket.socket) -> int | None:
    try:
        raw = c.getsockopt(socket.SOL_SOCKET, getattr(socket, "SO_PEERCRED", 17), struct.calcsize("3i"))
        return struct.unpack("3i", raw)[0]
    except OSError:
        return None


def _comm(pid) -> str | None:
    try:
        with open(f"/proc/{int(pid)}/comm") as f:
            return f.read().strip()[:32]
    except (OSError, TypeError, ValueError):
        return None


def _exe(pid) -> str | None:
    try:
        return os.readlink(f"/proc/{int(pid)}/exe")[:200]
    except (OSError, TypeError, ValueError):
        return None


# ── clientes: la CLI y el guardián ───────────────────────────────────────────
def ask_gate(req: dict, timeout: float = 3.0, path: str = SOCK) -> dict | None:
    """Pregunta al gate; None si no contesta, o si quien contesta no es el gate (un socket plantado)."""
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect(path)
            peer = _peer_pid(s)
            if peer is None or peer not in _procs_of("arx-gate.service"):
                return None
            s.sendall((json.dumps(req) + "\n").encode())
            data = b""
            while not data.endswith(b"\n") and len(data) < 8192:
                chunk = s.recv(4096)
                if not chunk:
                    break
                data += chunk
        return json.loads(data.decode("utf-8", "replace"))
    except (OSError, ValueError):
        return None


def adopt_accounts(word: str | None, cfg: dict | None = None) -> str | None:
    """rc14: tras crear el superadmin con la palabra, el gate en marcha las adopta con esa misma palabra. Devuelve un
    aviso si no pudo (el gate parado: las adopta al arrancar; o lo pedirá `arx protect unlock`)."""
    cfg = cfg if cfg is not None else config.load_config()
    if not settings(cfg)["enabled"] or not word:
        return None
    r = ask_gate({"op": "adopt_accounts", "word": word})
    if r is None or r.get("ok") or r.get("why") == "has_accounts":
        return None
    return tr("⚠ Self-protection did not take the accounts yet ({why}): the first  arx protect unlock  will ask for the "
              "previous authorization word once.", why=r.get("why") or "?")


def gate_without_accounts() -> bool:
    """¿El gate en marcha protege todavía con la palabra aunque ya hay cuentas? (una migración a medias)"""
    from arx import accounts
    if not accounts.exist():
        return False
    st = ask_gate({"op": "status"})
    return bool(st) and not st.get("accounts") and bool(st.get("word"))


def window_open() -> bool:
    st = ask_gate({"op": "status"}) or {}
    return bool(st.get("unlocked_until")) and float(st["unlocked_until"]) > time.time()


PLANNED_STOP = "/run/arx/planned-stop"


def shutting_down(run=subprocess.run) -> bool:
    """¿Hay un apagado o un reinicio en curso? (los trabajos de systemd)"""
    try:
        r = run(["systemctl", "list-jobs", "--no-legend", "--no-pager"], capture_output=True, text=True, timeout=5)
        return bool(SHUTDOWN_TARGETS.search(r.stdout or ""))
    except (OSError, subprocess.TimeoutExpired):
        return False


_PKG_FILE = re.compile(r"^arx[-_][0-9A-Za-z.+~:_-]*\.(?:rpm|deb)$")


def _holds_arx_package(proc: str, pid: str) -> bool:
    """¿Tiene abierto un paquete de Arx (.rpm/.deb)? `dnf upgrade` instala con librpm dentro de su proceso, sin «arx» en
    sus argumentos, pero el fichero del paquete está abierto mientras corre su %pre (revisión de código: con la
    protección puesta, `dnf upgrade` no podía actualizar Arx)."""
    try:
        fds = os.listdir(f"{proc}/{pid}/fd")
    except OSError:
        return False
    for fd in fds[:4096]:
        try:
            target = os.readlink(f"{proc}/{pid}/fd/{fd}")
        except OSError:
            continue
        if target.startswith("/") and _PKG_FILE.match(os.path.basename(target)):
            return True
    return False


def package_transaction(proc: str = "/proc") -> bool:
    """¿Se está instalando, actualizando o quitando el paquete de Arx ahora? (un gestor de paquetes con «arx» en sus
    argumentos, o con un paquete de Arx abierto). Quien sea root puede instalar otro paquete llamado arx: eso es una
    actualización, y se juzga como tal."""
    try:
        pids = [p for p in os.listdir(proc) if p.isdigit()]
    except OSError:
        return False
    for p in pids:
        try:
            with open(f"{proc}/{p}/cmdline", "rb") as f:
                argv = [a.decode("utf-8", "replace") for a in f.read().split(b"\0") if a]
        except OSError:
            continue
        if not argv:
            continue
        names = {os.path.basename(a) for a in argv[:2]}
        if not names & set(PKG_TOOLS):
            continue
        if any(re.search(r"(?:^|[/_\s])arx(?:[_.\s-]|$)", a) for a in argv[1:]) or _holds_arx_package(proc, p):
            return True
    return False


class StopPolicy:
    """El SIGTERM del guardián: se va solo con un apagado, una actualización de Arx o la ventana que abre el gate con tu
    palabra (el gate la comprueba con la de SU arranque y solo adopta una nueva tras abrir con la anterior). Si no, se
    anota, se avisa y se sigue."""

    def __init__(self, cfg: dict | None, record=None, shutdown=None, live_settings: bool = False):
        """`shutdown`: cómo saber si hay un apagado en curso (por defecto, los trabajos de systemd con `systemctl`; el
        vigía del DNS, que no lanza procesos, pregunta por el socket de systemd). `live_settings`: la protección puesta
        DESPUÉS de arrancar también cuenta (quitarla en el disco no la quita: solo la ventana de una cuenta)."""
        self.cfg = cfg or {}
        self.shutdown = shutdown
        self.live_settings = live_settings
        self.word = word_print((self.cfg or {}).get("auth_word"))
        try:
            from arx import accounts
            self.accts = accounts.snapshot_print(accounts.snapshot())
        except Exception:  # noqa: BLE001
            self.accts = None
        self.record = record
        self.refused = 0
        self.why_refused: str | None = None

    def decide(self) -> str | None:
        """Por qué puede irse («shutdown», «package», «unlocked», «off»), o None."""
        self.why_refused = None
        enabled = settings(self.cfg)["enabled"]
        if not enabled and self.live_settings:
            try:
                enabled = settings(config.load_config())["enabled"]
            except Exception:  # noqa: BLE001
                enabled = False
        if not enabled:
            return "off"
        if (self.shutdown or shutting_down)():
            ask_gate({"op": "shutdown"})
            return "shutdown"
        if os.path.exists(PLANNED_STOP) and package_transaction():
            # el preinst de una actualización de Arx (deja la marca justo antes de parar). rc14: bajar de versión es
            # librarse de Arx sin pararlo a mano: solo con el permiso de una cuenta para ESA versión, también si el
            # paquete viejo no sabe nada de permisos (la versión se lee del paquete, no de su nombre)
            self.why_refused = self._downgrade_without_permit()
            if self.why_refused is None:
                return "package"
            # sin permiso: solo la ventana de una cuenta (arx protect unlock), que ya deja parar Arx, la deja pasar
        st = ask_gate({"op": "status"})
        if st and st.get("unlocked_until") and float(st["unlocked_until"]) > time.time() \
                and (st.get("word") in self._words() or (st.get("accounts") and st.get("accounts") in self._accts())):
            return "unlocked"
        return None

    def _downgrade_without_permit(self) -> str | None:
        """Por qué no se deja parar para esta transacción (una versión menor sin permiso), o None. Revisión rc14 (pista
        D, B4): lo que no se puede leer falla CERRADO; la salida es la ventana de una cuenta (arx protect unlock)."""
        try:
            from arx.modules import upgrade_permit as up
            targets = up.transaction_targets(strict=True)
            for v in targets:
                if up.is_downgrade(v):
                    ok, why = up.check("downgrade", v)
                    if not ok:
                        return why
        except Exception as e:  # noqa: BLE001
            return tr("could not read the Arx package being installed ({name}): open the window first  arx protect "
                      "unlock", name=type(e).__name__)
        return None

    def _accts(self) -> set:
        """La huella de las cuentas de su arranque y la de ahora (como con la palabra)."""
        out = {self.accts}
        try:
            from arx import accounts
            out.add(accounts.snapshot_print(accounts.snapshot()))
        except Exception:  # noqa: BLE001
            pass
        return {x for x in out if x}

    def _words(self) -> set:
        """La huella de la palabra de su arranque y la de la configuración de ahora: tras cambiarla, el gate abre con
        la de antes y adopta la nueva (revisión de código: el guardián seguía negando la parada)."""
        out = {self.word}
        try:
            out.add(word_print((config.load_config() or {}).get("auth_word")))
        except Exception:  # noqa: BLE001
            pass
        return out

    def on_term(self, signum, frame) -> None:
        why = self.decide()
        if why:
            self.left = why   # por qué se fue (el vigía del DNS lo dice en su diario)
            raise SystemExit(0)
        self.refused += 1
        if self.record and self.why_refused:   # una bajada de versión sin permiso: ya se apuntó y se avisó
            return
        if self.record:
            try:
                self.record({"kind": "self_tamper", "sev": "high",
                             "detail": tr("someone tried to stop Arx without an Arx account (SIGTERM from systemd: "
                                          "systemctl stop or kill): Arx keeps guarding"),
                             "why": tr("stopping the guard is what an intruder does first; to stop it on purpose: "
                                       "arx protect unlock (with an account)")})
            except Exception:  # noqa: BLE001
                pass

    def install(self) -> None:
        signal.signal(signal.SIGTERM, self.on_term)


# ── el drop-in de systemd ────────────────────────────────────────────────────
def dropins() -> dict[str, str]:
    """{ruta: texto} de los drop-ins de la autoprotección."""
    return {DROPIN: DROPIN_TEXT, DROPIN_DNS: DROPIN_DNS_TEXT}


def _dropins_wanted() -> dict[str, str]:
    """Los drop-ins que tocan: el del guardián siempre; el del vigía del DNS, si su unidad está instalada."""
    from arx.modules import dnsearly
    out = {DROPIN: DROPIN_TEXT}
    if os.path.exists(dnsearly.UNIT_PATH):
        out[DROPIN_DNS] = DROPIN_DNS_TEXT
    return out


def write_dropin() -> bool:
    try:
        from arx.modules import safepath
        for path, text in _dropins_wanted().items():
            os.makedirs(os.path.dirname(path), mode=0o755, exist_ok=True)
            if safepath.replace_file(path, text.encode(), 0o644) != "ok":
                return False
    except OSError:
        return False
    return _daemon_reload()


def remove_dropin() -> bool:
    removed, ok = False, True
    for path in dropins():
        try:
            os.unlink(path)
            removed = True
        except FileNotFoundError:
            continue   # no estaba
        except OSError:
            ok = False
    return (_daemon_reload() if removed else True) and ok


def _daemon_reload() -> bool:
    try:
        return subprocess.run(["systemctl", "daemon-reload"], capture_output=True, timeout=60).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def status(cfg: dict | None) -> dict:
    """Para `arx protect` y `arx doctor`."""
    from arx.modules import bpflsm
    st = ask_gate({"op": "status"}) or {}
    ok, why = bpflsm.available()
    return {"enabled": settings(cfg)["enabled"], "dropin": os.path.exists(DROPIN), "kernel": bool(st.get("loaded")),
            "kernel_why": st.get("why") or (None if ok else why), "gate": bool(st),
            "unlocked_until": st.get("unlocked_until") or 0}


def findings(events: list[dict]) -> list[dict]:
    """Los intentos que negó el núcleo y las ventanas abiertas, como hallazgos del guardián."""
    out = []
    for e in events:
        a = e.get("action")
        if a == "self_denied":
            what = tr("trace Arx") if e.get("sig") == 255 else tr("freeze or kill Arx through its cgroup") \
                if e.get("sig") == 254 else tr("send signal {s} to Arx", s=e.get("sig"))
            out.append({"sev": "crit", "kind": "self_tamper",
                        "detail": tr("the kernel stopped {comm} (pid {pid}, uid {uid}) when it tried to {what} "
                                     "({n} time(s))", comm=e.get("comm") or "?", pid=e.get("sender"),
                                     uid=e.get("uid") if e.get("uid") is not None else "?", what=what, n=e.get("n")),
                        "why": tr("killing or tracing the guard is how an intruder blinds it; nobody legitimate does "
                                  "it without the word"),
                        "target": {"pid": e.get("sender"), "exe": e.get("exe"), "comm": e.get("comm")},
                        "fp_key": f"self_tamper|kernel|{e.get('exe')}|{e.get('sig')}"})
        elif a == "self_unlock_refused":
            out.append({"sev": "high", "kind": "self_tamper",
                        "detail": tr("a wrong authorization word to unlock Arx's self-protection (from {comm})",
                                     comm=e.get("comm") or "?"),
                        "why": tr("someone is trying to stop Arx"), "target": {"pid": e.get("peer")},
                        "fp_key": f"self_tamper|word|{int(float(e.get('at') or 0)) // 600}"})
        elif a == "self_unlock_stale":
            out.append({"sev": "low", "kind": "self_tamper",
                        "detail": tr("the new authorization word was used to unlock Arx's self-protection, which still "
                                     "holds the word from when it started"),
                        "why": tr("use the previous word once: Arx then takes the new one"),
                        "fp_key": f"self_tamper|stale|{int(float(e.get('at') or 0)) // 600}"})
        elif a == "self_config_off_refused":
            out.append({"sev": "high", "kind": "self_tamper",
                        "detail": tr("Arx's configuration says self-protection off, without the word: it stays on"),
                        "why": tr("editing the configuration is how an intruder would switch it off; on purpose: "
                                  "arx protect off (with your word)"),
                        "fp_key": f"self_tamper|config_off|{int(float(e.get('at') or 0)) // 3600}"})
        elif a == "self_modules_config_refused":
            out.append({"sev": "high", "kind": "self_tamper",
                        "detail": tr("Arx's configuration says the module guard «{m}», without the word: it stays as it "
                                     "was", m=e.get("want")),
                        "why": tr("editing the configuration is how an intruder would open the kernel; on purpose: "
                                  "arx protect modules guard … (with your word)"),
                        "fp_key": f"self_tamper|modules_config|{int(float(e.get('at') or 0)) // 3600}"})
        elif a == "self_kcover_config_refused":   # 0.1.2 · cobertura-kernel
            out.append({"sev": "high", "kind": "self_tamper",
                        "detail": tr("Arx's configuration says the kernel cover «{m}», without an Arx account: it stays "
                                     "as it was", m=e.get("want")),
                        "why": tr("editing the configuration is how an intruder would stop the kernel from refusing "
                                  "escalations; on purpose: open the window first (arx protect modules unlock)"),
                        "fp_key": f"self_tamper|kcover_config|{int(float(e.get('at') or 0)) // 3600}"})
        elif a == "self_modules_unlock":
            out.append({"sev": "info", "kind": "self_unlocked",
                        "detail": tr("kernel modules can be loaded from a session with your word until {t} UTC",
                                     t=time.strftime("%H:%M", time.gmtime(float(e.get("until") or 0)))),
                        "fp_key": f"modules_unlocked|{int(float(e.get('at') or 0))}"})
        elif a == "self_accounts_adopted":   # rc14: la migración de la palabra a cuentas, o un cambio de cuentas
            names = ", ".join(e.get("accounts") or [])
            out.append({"sev": "info" if e.get("by") else "med", "kind": "self_accounts",
                        "detail": tr("Arx's self-protection took the account changes made by {by} (accounts: {names})",
                                     by=e["by"], names=names) if e.get("by") else
                        tr("Arx's self-protection now works with the Arx accounts ({names}); the authorization word "
                           "no longer opens it", names=names),
                        "fp_key": f"self_accounts|{int(float(e.get('at') or 0))}"})
        elif a == "self_unlock":
            until = time.strftime("%H:%M", time.gmtime(float(e.get("until") or 0)))
            out.append({"sev": "info", "kind": "self_unlocked",
                        "detail": tr("Arx's self-protection opened by the account {a} until {t} UTC", a=e["account"],
                                     t=until) if e.get("account") else
                        tr("Arx's self-protection opened with your word until {t} UTC", t=until),
                        "fp_key": f"self_unlocked|{int(float(e.get('at') or 0))}"})
    return out


# ── arx protect ──────────────────────────────────────────────────────────────
def register(sub) -> None:
    p = sub.add_parser("protect", help=tr("self-protection: nobody, not even root, stops, kills or traces Arx without "
                                          "the word"))
    s = p.add_subparsers(dest="protect_cmd")
    s.add_parser("status", help=tr("what protects Arx now"))
    s.add_parser("on", help=tr("turn it on (hardening: no word)"))
    s.add_parser("off", help=tr("turn it off (asks for your word)"))
    pm = s.add_parser("modules", help=tr("the module guard: only signed kernel modules, none from a session without "
                                         "your word (status, unlock, lock, signed, guard)"))
    pm.add_argument("action", nargs="?", default="status", choices=["status", "unlock", "lock", "signed", "guard"])
    pm.add_argument("value", nargs="?", help=tr("signed: auto|on|off · guard: enforce|observe|off"))
    pm.add_argument("--minutes", type=int, default=10)
    pu = s.add_parser("unlock", help=tr("open it for a while, to stop or restart Arx (asks for your word)"))
    pu.add_argument("--minutes", type=int, default=5)
    s.add_parser("lock", help=tr("close the window now"))


def modules_cmd(cfg: dict, args) -> int:
    from arx.modules import modguard
    act, val = args.action, (args.value or "").lower()
    if act == "status":
        st, s = modguard.status(cfg), modguard.settings(cfg)
        print(tr("▸ Arx: kernel modules"))
        signed = st["signed"]
        print(tr("  only signed    {v}", v=tr("yes: a module built outside the distribution is refused") if signed else
                 tr("not available on this kernel") if signed is None else tr("no ({m})", m=s["signed_only"])))
        if signed is False and s["signed_only"] != "off":
            for x in modguard.blockers()[:6]:
                print(tr("    would stop loading: {x}", x=x))
        print(tr("  guard          {v}", v=(tr("{m}: no kernel code from a session without your word; Arx's programs "
                                              "cannot be taken", m=s["guard"]) if st["guard"] else
                                         tr("not active: {why}", why=st["guard_why"] or tr("the gate is not running")))))
        if st["window"]:
            print(tr("  window         open until {t} UTC", t=time.strftime("%H:%M", time.gmtime(st["window"]))))
        print(tr("  port binds     {v}", v=tr("traced: a listener that closes at once still has an owner") if st["binds"]
                 else tr("not traced: {why}", why=st["binds_why"] or tr("the gate is not running"))))
        from arx.modules import kguard   # 0.1.2 · cobertura-kernel
        kc = st.get("kcover")
        enf = st.get("kcover_enforcing") or []
        want = kguard.settings(cfg)["mode"]
        mode = want if want != "enforce" or enf else tr("enforce configured, observe in effect")
        print(tr("  kernel cover   {v}", v=tr("{m}: {hooks}", m=mode,
                                              hooks=kguard.describe(kc, st.get("kcover_modes"), enf,
                                                                    st.get("kcover_missing"),
                                                                    st.get("shield_verified")))
                 if kc else tr("not active: {why}", why=st.get("kcover_why") or tr("the gate is not running"))))
        return 0
    if act == "lock":
        r = ask_gate({"op": "lock", "scope": "modules"})
        print(tr("✓ Window closed.") if r and r.get("ok") else tr("The gate did not answer."))
        return 0 if r else 1
    if act == "signed" and val == "on" or act == "guard" and val == "enforce":
        key = "signed_only" if act == "signed" else "guard"
        cfg.setdefault("modules", {})[key] = val
        config.save_config(cfg)
        if act == "signed":
            st = modguard.apply_signed(cfg)
            print(tr("✓ Only signed kernel modules from now on (until the next boot it cannot be undone; Arx applies it "
                     "again at every boot).") if st["state"] == "on" else tr("Could not: {e}", e=st.get("why")))
            return 0 if st["state"] == "on" else 1
        print(tr("✓ Module guard: enforce."))
        return 0
    if act in ("signed", "guard") and val not in (("auto", "off") if act == "signed" else ("observe", "off")):
        print(tr("Use: arx protect modules signed auto|on|off · arx protect modules guard enforce|observe|off"))
        return 2
    from arx import accounts
    creds = accounts.authorize_creds("maintain", f"protect modules {act}")
    if creds is None:
        return 1
    minutes = max(1, min(modguard.UNLOCK_MAX_MIN, getattr(args, "minutes", 10) or 10))
    req = {"op": "unlock", "scope": "modules", "minutes": minutes if act == "unlock" else 2}
    req.update({"word": creds[1]} if creds[0] == "word" else {"account": creds[0], "key": creds[1], "code": creds[2]})
    r = ask_gate(req)
    if r is not None and not r.get("ok"):
        print(tr("Wrong word. Nothing changed."))
        return 1
    if act == "unlock":
        if not r:
            print(tr("The gate did not open the window (is arx-gate running?)."))
            return 1
        print(tr("✓ For {m} min a session can load kernel modules (signed ones). It closes by itself; to close it now: "
                 "arx protect modules lock", m=minutes))
        return 0
    key = "signed_only" if act == "signed" else "guard"
    cfg.setdefault("modules", {})[key] = val
    config.save_config(cfg)
    print(tr("✓ {k}: {v}.", k=key, v=val) + (tr(" «Only signed» stays on until the next boot.") if act == "signed" and
                                          modguard.sig_enforced() else ""))
    return 0


def run(args) -> int:
    cfg = config.load_config()
    cmd = getattr(args, "protect_cmd", None) or "status"
    if cmd == "modules":
        return modules_cmd(cfg, args)
    if cmd == "status":
        st = status(cfg)
        print(tr("▸ Arx: self-protection"))
        print(tr("  state          {v}", v=tr("on") if st["enabled"] else tr("off (arx protect on)")))
        print(tr("  systemctl stop {v}", v=tr("refused (drop-in)") if st["dropin"] else tr("allowed")))
        print(tr("  kernel         {v}", v=tr("bpf-lsm: nobody outside Arx can kill or trace it") if st["kernel"] else
                 tr("not active: {why}", why=st["kernel_why"] or tr("the gate is not running"))))
        if st["unlocked_until"]:
            print(tr("  window         open until {t} UTC", t=time.strftime("%H:%M", time.gmtime(st["unlocked_until"]))))
        return 0
    if cmd == "on":
        cfg.setdefault("protect", {})["enabled"] = True
        config.save_config(cfg)
        # el guardián instala su política de SIGTERM al arrancar: se reinicia ANTES de que el drop-in lo impida
        subprocess.run(["systemctl", "try-restart", "arx.service"], capture_output=True, timeout=120)
        subprocess.run(["systemctl", "try-restart", "arx-gate.service"], capture_output=True, timeout=120)
        ok = write_dropin()
        print(tr("✓ Self-protection on: systemctl stop/restart arx is refused, the guard only leaves on a shutdown, an "
                 "Arx update or your word, and where the kernel allows it nobody outside Arx can kill or trace it.")
              if ok else tr("⚠ Self-protection on, but the systemd drop-in could not be written."))
        return 0 if ok else 1
    if cmd == "lock":
        r = ask_gate({"op": "lock"})
        print(tr("✓ Window closed.") if r and r.get("ok") else tr("The gate did not answer."))
        return 0 if r else 1
    from arx import accounts
    if gate_without_accounts():   # rc14: migración a medias: la palabra de su arranque, una vez, y adopta las cuentas
        print(tr("Self-protection started before the Arx accounts existed: it still holds the authorization word. "
                 "Type that previous word once and it takes the accounts."))
        r = ask_gate({"op": "adopt_accounts", "word": config.read_word(tr("Previous authorization word: "))})
        if not r or not r.get("ok"):
            print(tr("Wrong word. Nothing changed."))
            return 1
        print(tr("✓ Self-protection now works with the Arx accounts."))
    creds = accounts.authorize_creds("maintain" if cmd == "unlock" else "configure", f"protect {cmd}")
    if creds is None:
        return 1
    minutes = max(1, min(UNLOCK_MAX_MIN, getattr(args, "minutes", 5) or 5))
    req = {"op": "unlock", "minutes": minutes if cmd == "unlock" else 10}
    req.update({"word": creds[1]} if creds[0] == "word" else {"account": creds[0], "key": creds[1], "code": creds[2]})
    r = ask_gate(req)
    if r is not None and not r.get("ok"):   # el gate decide con la palabra de su arranque
        print(tr("Arx's self-protection still holds the word from when it started: use the previous word once and it "
                 "takes the new one. Nothing changed.") if r.get("why") == "stale_word"
              else tr("Wrong word. Nothing changed."))
        return 1
    if cmd == "unlock":
        if not r or not r.get("ok"):
            print(tr("The gate did not open the window (is arx-gate running?)."))
            return 1
        remove_dropin()   # la ventana deja parar con systemctl; al cerrarla, se vuelve a poner
        print(tr("✓ Open for {m} min: you can stop or restart Arx now (systemctl stop|restart arx). It closes by "
                 "itself; to close it now:  arx protect lock", m=minutes))
        return 0
    cfg.setdefault("protect", {})["enabled"] = False
    config.save_config(cfg)
    remove_dropin()
    print(tr("✓ Self-protection off. Arx can be stopped like any service; it still reports who stops it."))
    return 0


def keep_dropin(cfg_at_start: dict | None) -> list[dict]:
    """En cada barrido del guardián: con la protección puesta (según la configuración con la que ARRANCÓ: cambiarla en
    disco no la quita) y sin ventana abierta, el drop-in está; si alguien lo quitó, vuelve y se avisa."""
    if not settings(cfg_at_start)["enabled"] or all(os.path.exists(p) for p in _dropins_wanted()):
        return []
    st = ask_gate({"op": "status"}) or {}
    if st.get("unlocked_until") and float(st["unlocked_until"]) > time.time():
        return []   # la ventana de tu palabra: se vuelve a poner al cerrarse
    ok = write_dropin()
    if st.get("last_window") and time.time() - float(st["last_window"]) < 3600:
        return []   # lo quitó tu ventana (arx protect unlock), que ya se cerró: vuelve sin aviso
    return [{"sev": "high", "kind": "self_tamper",
             "detail": tr("the systemd drop-in that stops `systemctl stop arx` was removed without the word: {v}",
                          v=tr("put back") if ok else tr("could not be put back")),
             "why": tr("removing it is the first step to stop Arx"),
             "fp_key": f"self_tamper|dropin|{int(time.time()) // 3600}"}]
