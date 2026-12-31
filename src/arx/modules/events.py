"""Arx · events: avisar de un cambio en segundos, no en el barrido siguiente (M5, v0.0.9.1)

Hasta 0.0.9 todo iba por sondeo cada 30 s: un cambio en sudoers, cron o systemd tardaba hasta un barrido en verse.
Aquí, inotify vigila los DIRECTORIOS de lo que vigila la integridad (nunca menos que el barrido) y el estado de dpkg;
ante un cambio llama a `on_event(motivo)`, y guard adelanta el barrido. El barrido sigue: es la red de seguridad.

Fuentes (`available()`): inotify (integridad) y dpkg (fin de una transacción, por inotify en /var/lib/dpkg). Sin inotify,
o si una vigilancia no se pudo poner, se dice (`status`) y guard no alarga el barrido: el sondeo de siempre lo mira todo.

Cuidado con el ruido: en un directorio compartido (/etc, ~/.ssh) solo cuentan los nombres vigilados; en uno propio de
la configuración (sudoers.d, cron.d, las unidades de systemd) cuenta cualquiera. Un directorio que aún no existe se
vigila desde su antepasado más cercano, y al aparecer se pone su vigilancia (lo mismo con un subdirectorio nuevo, un
`*.d` de systemd). Las ráfagas (un `apt upgrade` toca cientos de ficheros) se juntan: un aviso por ráfaga.
"""
from __future__ import annotations

import ctypes
import os
import struct
import sys
import threading
import time
from typing import Callable

from arx import fdwait
from arx.modules import vitals

LATENCY_BUDGET_S = 5.0   # de un cambio a la acción, como mucho (plan maestro §2)
BACKUP_SWEEP_S = 300     # el barrido, como red de seguridad, cuando los eventos cubren la vía rápida (M5.3)
COALESCE_S = 0.3         # una ráfaga de cambios es un solo aviso
MAX_REASONS = 20         # motivos por aviso (el resto se cuenta)
# Durante una transacción de dpkg (status se reescribe a cada paso, y el paquete toca unidades y configuración), un
# aviso por cambio sería un barrido por segundo durante todo el `apt upgrade`. Se espera a que dpkg calle (5 s), y como
# mucho 30 s: un `apt` largo no puede tapar un cambio, y el barrido normal sigue a su ritmo.
DPKG_QUIET_S = 5.0
DPKG_HOLD_MAX_S = 30.0
# rehacer la lista de certificados la borra y la escribe entera, fichero a fichero: se avisa al acabar, una vez
CERTS_DIR = "/etc/ssl/certs"
CERTS_QUIET_S = 1.5
CERTS_HOLD_MAX_S = 10.0

IN_MODIFY, IN_ATTRIB, IN_CLOSE_WRITE = 0x2, 0x4, 0x8
IN_MOVED_FROM, IN_MOVED_TO, IN_CREATE, IN_DELETE = 0x40, 0x80, 0x100, 0x200
IN_OPEN, IN_DELETE_SELF, IN_MOVE_SELF = 0x20, 0x400, 0x800
IN_Q_OVERFLOW, IN_IGNORED = 0x4000, 0x8000
IN_ONLYDIR, IN_DONT_FOLLOW, IN_ISDIR = 0x01000000, 0x02000000, 0x40000000
WATCH_MASK = (IN_MODIFY | IN_ATTRIB | IN_CLOSE_WRITE | IN_MOVED_FROM | IN_MOVED_TO | IN_CREATE | IN_DELETE
              | IN_DELETE_SELF | IN_MOVE_SELF | IN_ONLYDIR | IN_DONT_FOLLOW)
ANCESTOR_MASK = IN_CREATE | IN_MOVED_TO | IN_ONLYDIR | IN_DONT_FOLLOW  # solo para ver nacer lo que falta
# cada fichero vigilado, también por su inodo: un enlace duro desde otro directorio (`ln /etc/passwd /var/tmp/p` y
# escribir por ahí) solo avisa al directorio del enlace usado, nunca a /etc (RV de Q, M5.3)
FILE_MASK = IN_MODIFY | IN_ATTRIB | IN_CLOSE_WRITE | IN_DELETE_SELF | IN_MOVE_SELF | IN_DONT_FOLLOW
_EVENT = struct.Struct("iIII")  # wd, mask, cookie, len (struct inotify_event)

DPKG_DIR = "/var/lib/dpkg"
DPKG_NAMES = frozenset({"status"})  # dpkg reescribe status (status-new → status) al cerrar cada paso

# directorios que son configuración por entero: cualquier fichero nuevo en ellos cuenta
_WHOLE = ("/etc/sudoers.d", "/etc/cron.d", "/var/spool/cron/crontabs", "/etc/cron.hourly", "/etc/cron.daily",
          "/etc/cron.weekly", "/etc/cron.monthly", "/etc/apt/sources.list.d", "/etc/apt/apt.conf.d",
          "/etc/apt/trusted.gpg.d", "/etc/apt/keyrings", "/etc/profile.d", "/etc/ld.so.conf.d",
          # W0 (0.1.0): persistencias nuevas
          "/etc/systemd/user", "/etc/update-motd.d", "/etc/pam.d", "/etc/udev/rules.d", "/etc/modules-load.d",
          "/etc/modprobe.d", "/var/spool/cron/atjobs", "/var/spool/at", "/etc/ssh/sshd_config.d",
          "/etc/initramfs-tools/hooks", "/etc/initramfs-tools/conf.d", "/etc/dracut.conf.d",
          # W9: RHEL, Fedora, Amazon Linux
          "/etc/yum.repos.d", "/etc/distro.repos.d", "/usr/share/dnf5/repos.d", "/etc/dnf/repos.override.d",
          "/usr/share/dnf5/repos.override.d", "/etc/pki/rpm-gpg", "/etc/dnf/plugins", "/etc/dnf/libdnf5-plugins",
          "/etc/dnf/libdnf5-plugins/actions.d", "/var/spool/cron",
          # W12: las reglas y los plugins de auditd
          "/etc/audit/rules.d", "/etc/audit/plugins.d",
          # 0.1.2: los parámetros del núcleo en el próximo arranque
          "/etc/sysctl.d", "/run/sysctl.d", "/usr/local/lib/sysctl.d", "/usr/lib/sysctl.d",
          # 0.1.3: las autoridades de certificación que se añaden a mano
          "/usr/local/share/ca-certificates", "/etc/pki/ca-trust/source/anchors",
          "/etc/ca-certificates/trust-source/anchors", "/etc/ssl/certs")


def _libc():
    if not sys.platform.startswith("linux"):
        return None
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        libc.inotify_init1.argtypes = [ctypes.c_int]
        libc.inotify_add_watch.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]
        return libc
    except (OSError, AttributeError):
        return None


def available() -> dict:
    """Qué fuentes de eventos hay en este host."""
    ino = _libc() is not None
    return {"inotify": ino, "sdbus": False, "dpkg": ino and os.path.isdir(DPKG_DIR)}


class DirChanges:
    """¿Cambió algo de lo que hay en unas carpetas? Con inotify y sin esperar: preguntarlo es una lectura, sin hilo ni
    vuelta propia. `blind`: alguna de las que hay no se puede vigilar (sin inotify, o sin sitio para otra vigilancia)."""
    MASK = IN_ATTRIB | IN_MOVED_FROM | IN_MOVED_TO | IN_CREATE | IN_DELETE | IN_DELETE_SELF | IN_MOVE_SELF | IN_ONLYDIR

    def __init__(self):
        self.libc, self.fd, self.wds, self.blind = _libc(), -1, frozenset(), False
        if self.libc is not None:
            self.fd = self.libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)

    def watch(self, paths) -> bool:
        """Vigila también esas carpetas (la que ya lo está, igual). True si alguna es nueva: lo mirado antes de vigilarla
        puede haber cambiado ya."""
        wds, blind = set(), self.fd < 0
        for p in paths if self.fd >= 0 else ():
            wd = self.libc.inotify_add_watch(self.fd, os.fsencode(p), self.MASK)
            if wd >= 0:
                wds.add(wd)
            elif os.path.isdir(p):
                blind = True
        new, self.wds, self.blind = bool(wds - self.wds), self.wds | wds, blind
        return new

    def changed(self) -> bool:
        """True si hubo algo desde la última vez (también si se perdieron avisos: el desbordamiento es otro aviso)."""
        any_ = False
        while self.fd >= 0:
            try:
                data = os.read(self.fd, 65536)
            except OSError:            # nada más que leer
                break
            if not data:
                break
            any_ = True
        return any_

    def close(self) -> None:
        if self.fd >= 0:
            os.close(self.fd)
            self.fd = -1


def _whole_dirs() -> list[str]:
    from arx.modules import integrity
    import glob
    out = list(_WHOLE) + [*integrity._SYSTEMD_DIRS, *integrity._GENERATOR_DIRS]
    for d in integrity._SYSTEMD_DIRS:  # drop-ins y enlaces que habilitan: cada `*.d`, `*.wants`, `*.requires`
        out += glob.glob(f"{d}/*.d") + glob.glob(f"{d}/*.wants") + glob.glob(f"{d}/*.requires")
    return out


def watch_spec(include_dpkg: bool = True) -> dict[str, frozenset | None]:
    """Directorio → nombres que cuentan (None: cualquiera). Derivado de `integrity.groups()`: cada fichero
    vigilado tiene su directorio vigilado; en los compartidos, solo sus nombres."""
    from arx.modules import integrity
    import glob
    spec: dict[str, set | None] = {d: None for d in _whole_dirs()}
    homes = ["/root", *glob.glob("/home/*")]
    for h in homes:  # ~/.ssh puede no existir todavía: se vigila igual (desde su antepasado)
        spec.setdefault(f"{h}/.ssh", set())
    for paths in integrity.groups().values():
        for p in paths:
            d, name = os.path.split(p)
            if d in spec and spec[d] is None:
                continue
            spec.setdefault(d, set())
            spec[d].add(name)  # type: ignore[union-attr]
    for d in [d for d, names in spec.items() if names is not None]:
        if d.endswith("/.ssh"):
            spec[d] |= {"authorized_keys", "authorized_keys2"}  # type: ignore[operator]
    if include_dpkg and os.path.isdir(DPKG_DIR):
        spec[DPKG_DIR] = set(DPKG_NAMES)
    return {d: (None if names is None else frozenset(names)) for d, names in spec.items()}


def watch_files() -> list[str]:
    """Los ficheros de la integridad que existen ahora (para vigilarlos también por inodo)."""
    from arx.modules import integrity
    from arx import config
    from arx.modules import unitpowers
    accepted = str(config.state_dir() / unitpowers.MARK)      # lo aceptado llega al núcleo sin esperar al barrido
    return sorted({p for paths in integrity.groups().values() for p in paths if os.path.lexists(p)}
                  | ({accepted} if os.path.lexists(accepted) else set()))


def integrity_watch_paths() -> list[str]:
    """Los directorios que inotify vigila por la integridad."""
    return sorted(d for d in watch_spec(include_dpkg=False))


# ── el vigilante ──────────────────────────────────────────────────────────────
_live: list = []  # vigilantes en marcha (para `_simulate_change`)
_live_lock = threading.Lock()


class _Watcher:
    def __init__(self, on_event: Callable[[str], None], sources: dict, spec: dict | None,
                 files: list[str] | None = None):
        self.on_event, self.sources = on_event, sources
        self.spec, self.files = spec, files
        self.fwds: dict[int, str] = {}  # wd → fichero vigilado por inodo
        self.fd: int | None = None
        self.wds: dict[int, tuple[str, frozenset | None, str | None]] = {}  # wd → (dir, nombres, hijo esperado)
        self.failed: list[str] = []
        self.counts = {"events": 0, "notices": 0, "overflow": 0, "rescans": 0}
        self.rpipe, self.wpipe = os.pipe()
        self.injected: list[str] = []
        self.lock = threading.Lock()
        self.arm_lock = threading.Lock()  # arm() lo llaman el hilo de eventos (reescaneo) y guard (check)
        self.ids: dict[str, tuple[int, int]] = {}  # directorio vigilado → (st_dev, st_ino) al armarlo
        self.stopping = False
        self.thread: threading.Thread | None = None
        self.last_dpkg: float | None = None  # último paso de dpkg visto (monotonic)
        self.last_certs: float | None = None

    # -- vigilancias --
    def _add(self, path: str, mask: int) -> int | None:
        libc = _libc()
        if mask & IN_ONLYDIR and os.path.islink(path):
            # Un directorio enlazado (/home/u → u.guest en Lima; homes en autofs): IN_DONT_FOLLOW lo rechazaría y un
            # solo fallo deja toda la vigilancia «no sana» (cada barrido entero). Se vigila su destino: la identidad
            # (dev, ino) de `ids` sigue el enlace, así que si cambia de destino `check` rearma; y los eventos solo
            # despiertan el barrido, que es quien lee los ficheros.
            mask &= ~IN_DONT_FOLLOW
        wd = libc.inotify_add_watch(self.fd, os.fsencode(path), mask) if libc and self.fd is not None else -1
        return wd if wd >= 0 else None

    def arm(self) -> list[str]:
        with self.arm_lock:
            return self._arm()

    def _arm(self) -> list[str]:
        """Pone (o repone) las vigilancias del `spec` actual. Lo que no existe se vigila desde su antepasado.
        Devuelve los motivos de lo que ya había en un directorio que se empieza a vigilar ahora: un `mkdir x.d` seguido
        de un fichero dentro puede ganar la carrera a la vigilancia nueva (lab de Q: el drop-in caía al barrido)."""
        spec = self.spec if self.spec is not None else watch_spec(include_dpkg=self.sources.get("dpkg", False))
        if not self.sources.get("inotify", False) and not (self.sources.get("dpkg") and DPKG_DIR in spec):
            return []
        if not self.sources.get("inotify", False):
            spec = {DPKG_DIR: spec[DPKG_DIR]}
        if not self.sources.get("dpkg", False):
            spec.pop(DPKG_DIR, None)
        failed, seen = [], {(d, c) for d, _, c in self.wds.values()}
        armed = {d for d, _, c in self.wds.values() if c is None}
        found: list[str] = []
        for d, names in sorted(spec.items()):
            if os.path.isdir(d):
                wd = self._add(d, WATCH_MASK)
                if wd is None:
                    failed.append(d)
                else:
                    self.wds[wd] = (d, names, None)
                    try:
                        st = os.stat(d)
                        self.ids[d] = (st.st_dev, st.st_ino)
                    except OSError:
                        pass
                    if d not in armed and self.counts["rescans"]:  # nuevo tras el arranque: lo que ya trae
                        try:
                            found += [f"integrity:{os.path.join(d, n)}" for n in os.listdir(d)
                                      if names is None or n in names]
                        except OSError:
                            pass
                continue
            # aún no existe: el antepasado más cercano avisa cuando nazca el siguiente tramo
            child, parent = d, os.path.dirname(d)
            while parent and parent != child and not os.path.isdir(parent):
                child, parent = parent, os.path.dirname(parent)
            if (parent, os.path.basename(child)) in seen:
                continue
            wd = self._add(parent, ANCESTOR_MASK)
            if wd is None:
                failed.append(d)
            else:
                prev = self.wds.get(wd)
                if prev is None or prev[2] is not None:  # no tapar la vigilancia completa de un directorio vigilado
                    self.wds[wd] = (parent, prev[1] if prev else frozenset(), os.path.basename(child))
        if self.sources.get("inotify", False):
            files = self.files if self.files is not None else (watch_files() if self.spec is None else [])
            for f in files:
                wd = self._add(f, FILE_MASK)
                if wd is not None and wd not in self.wds:
                    self.fwds[wd] = f
                elif wd is None and os.path.lexists(f):
                    failed.append(f)
        self.failed = failed
        return found

    # -- bucle --
    def start(self) -> None:
        libc = _libc()
        if libc is not None and (self.sources.get("inotify") or self.sources.get("dpkg")):
            fd = libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
            self.fd = fd if fd >= 0 else None
            if self.fd is None:
                self.failed = ["inotify_init1"]
        self.arm()
        self.thread = threading.Thread(target=vitals.keep, args=(self._loop,), name="arx-events", daemon=True)
        self.thread.start()

    def _read(self) -> tuple[list[str], bool]:
        """(motivos, hace falta reponer vigilancias) de lo que haya en el fd de inotify."""
        reasons, rescan = [], False
        try:
            buf = os.read(self.fd, 65536)  # type: ignore[arg-type]
        except (BlockingIOError, InterruptedError):
            return reasons, rescan
        off = 0
        while off + _EVENT.size <= len(buf):
            wd, mask, _cookie, n = _EVENT.unpack_from(buf, off)
            name = buf[off + _EVENT.size: off + _EVENT.size + n].split(b"\0", 1)[0].decode("utf-8", "replace")
            off += _EVENT.size + n
            self.counts["events"] += 1
            if mask & IN_Q_OVERFLOW:  # se perdieron eventos: que el barrido lo mire todo, y reponer vigilancias
                self.counts["overflow"] += 1  # (un `*.d` nacido en el desbordamiento no tendría la suya: RV de Q)
                reasons.append("overflow")
                rescan = True
                continue
            if wd in self.fwds:  # el fichero mismo, por cualquier enlace
                f = self.fwds[wd]
                if mask & IN_IGNORED:
                    self.fwds.pop(wd, None)
                if mask & (IN_IGNORED | IN_DELETE_SELF | IN_MOVE_SELF):
                    rescan = True  # sustituido (rename encima) o borrado: vigilar el inodo nuevo
                reasons.append(f"integrity:{f}")
                continue
            entry = self.wds.get(wd)
            if entry is None:
                continue
            d, names, child = entry
            if mask & (IN_IGNORED | IN_DELETE_SELF | IN_MOVE_SELF):  # el directorio vigilado se fue: reponer
                self.wds.pop(wd, None) if mask & IN_IGNORED else None
                rescan = True
                reasons.append(f"gone:{d}")
                continue
            if child is not None:  # vigilancia de antepasado: solo cuenta que nazca lo esperado
                if name == child:
                    rescan = True
                    reasons.append(f"created:{os.path.join(d, name)}")
                continue
            if mask & IN_ISDIR and mask & (IN_CREATE | IN_MOVED_TO):
                rescan = True  # un `*.d` o `*.wants` nuevo, un ~/.ssh: también hay que vigilarlo
            if names is not None and name not in names:
                continue
            if d == DPKG_DIR:
                self.last_dpkg = time.monotonic()
            if d == CERTS_DIR:
                self.last_certs = time.monotonic()
            reasons.append(("dpkg:" if d == DPKG_DIR else "integrity:") + os.path.join(d, name))
        return reasons, rescan

    def _due(self, first: float, pending: list[str] | tuple = ()) -> float:
        """Cuándo avisar de lo pendiente desde `first`: tras juntar la ráfaga y, si dpkg está en marcha, cuando calle. Si solo
        han cambiado los certificados, cuando callen ellos; cualquier otro cambio no espera por ellos."""
        due = first + COALESCE_S
        if self.last_dpkg is not None:
            due = max(due, min(self.last_dpkg + DPKG_QUIET_S, first + DPKG_HOLD_MAX_S))
        if self.last_certs is not None and pending and all(r.partition(":")[2].startswith(CERTS_DIR + "/") for r in pending):
            due = max(due, min(self.last_certs + CERTS_QUIET_S, first + CERTS_HOLD_MAX_S))
        return due

    def _loop(self) -> None:
        pending: list[str] = []
        first: float | None = None
        due: float | None = None
        while not self.stopping:
            fds = [self.rpipe] + ([self.fd] if self.fd is not None else [])
            timeout = None if due is None else max(0.0, due - time.monotonic())
            try:
                ready = fdwait.wait(fds, (), timeout)[0]
            except (OSError, ValueError):
                break
            if self.rpipe in ready:
                try:
                    os.read(self.rpipe, 4096)
                except OSError:
                    pass
                with self.lock:
                    pending += [f"integrity:{p}" for p in self.injected]
                    self.injected.clear()
            if self.fd is not None and self.fd in ready:
                reasons, rescan = self._read()
                pending += reasons
                if rescan:
                    self.counts["rescans"] += 1
                    try:
                        pending += self.arm()
                    except Exception:  # noqa: BLE001 - sin reponer, el barrido sigue cubriendo
                        pass
            if pending:
                first = first if first is not None else time.monotonic()
                due = self._due(first, pending)
            if due is not None and time.monotonic() >= due:
                notice = "; ".join(sorted(set(pending))[:MAX_REASONS])
                extra = len(set(pending)) - MAX_REASONS
                pending, first, due = [], None, None
                self.counts["notices"] += 1
                try:
                    self.on_event(notice + (f"; +{extra}" if extra > 0 else ""))
                except Exception:  # noqa: BLE001 - un fallo de quien escucha no para la vigilancia
                    pass

    def inject(self, path: str) -> None:
        with self.lock:
            self.injected.append(path)
        try:
            os.write(self.wpipe, b"\0")
        except OSError:
            pass

    def stop(self) -> None:
        self.stopping = True
        try:
            os.write(self.wpipe, b"\0")
        except OSError:
            pass
        if self.thread is not None:
            self.thread.join(timeout=2)
        for fd in (self.fd, self.rpipe, self.wpipe):
            if fd is not None:
                try:
                    os.close(fd)  # cerrar el fd de inotify libera todas sus vigilancias
                except OSError:
                    pass
        self.fd = None

    def check(self) -> tuple[bool, list[str]]:
        """(sana, motivos). Lo que inotify no avisa: un bind mount encima de un directorio vigilado (la vigilancia
        sigue en el inodo tapado) o un directorio cambiado por otro. Un `stat` por directorio (microsegundos); si
        algo cambió, se rearma y se devuelve el motivo, para que el barrido lo mire entero (RV de Q, M5.3)."""
        changed = []
        for d, ident in list(self.ids.items()):
            try:
                st = os.stat(d)
                now = (st.st_dev, st.st_ino)
            except OSError:
                now = None
            if now != ident:
                changed.append(f"changed-under:{d}")
                self.ids.pop(d, None)
        if changed:
            self.counts["rescans"] += 1
            try:
                self.arm()
            except Exception:  # noqa: BLE001 - sin rearmar: no sana, el barrido de 30 s cubre
                self.failed = self.failed + ["rearm"]
        return self.status()["healthy"] and not changed, changed

    def status(self) -> dict:
        ok = (self.sources.get("inotify", False) and self.fd is not None and not self.failed
              and self.thread is not None and self.thread.is_alive())
        return {"sources": dict(self.sources), "watches": len(self.wds), "files": len(self.fwds),
                "failed": list(self.failed),
                "healthy": bool(ok), **self.counts}


def start(on_event: Callable[[str], None], sources: dict | None = None, spec: dict | None = None,
          files: list[str] | None = None) -> _Watcher:
    """Arranca la vigilancia. No bloquea: un hilo llama a `on_event(motivo)` ante cada ráfaga de cambios. Con una
    fuente que falta, arranca lo que pueda y lo dice en `status`."""
    have = available()
    use = {k: bool(have.get(k)) and (sources is None or bool(sources.get(k, False))) for k in have}
    w = _Watcher(on_event, use, spec, files)
    w.start()
    with _live_lock:
        _live.append(w)
    return w


def stop(handle: _Watcher | None) -> None:
    """Para la vigilancia y libera las marcas de inotify."""
    if handle is None:
        return
    handle.stop()
    with _live_lock:
        if handle in _live:
            _live.remove(handle)


def status(handle: _Watcher | None) -> dict:
    return handle.status() if handle is not None else {"sources": available(), "healthy": False, "watches": 0}


def check(handle: _Watcher | None) -> tuple[bool, list[str]]:
    """¿Se puede fiar el barrido a los eventos ahora mismo? (sana, motivos para barrer entero ya)."""
    return handle.check() if handle is not None else (False, [])


def _simulate_change(path: str) -> None:
    """Gancho de prueba: como si inotify hubiera visto cambiar `path` en todos los vigilantes en marcha."""
    with _live_lock:
        live = list(_live)
    for w in live:
        w.inject(path)
