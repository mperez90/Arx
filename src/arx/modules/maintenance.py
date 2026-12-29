"""Arx · auxiliares de mantenimiento fuera del presupuesto de memoria del guardián.

Dentro de ``arx.service``, APT/dpkg nace directamente en un scope hermano de
``arx-maintenance.slice``. Crear el proceso dentro de Arx y moverlo después dejaría
una ventana de OOM y no resolvería el límite jerárquico de su memcg.

Si systemd no puede crear ese scope, la operación queda indisponible: nunca se
reintenta dentro de Arx. Las CLI independientes conservan la ejecución directa.
"""
from __future__ import annotations

import itertools
import os
import subprocess
import threading
import time

from arx import runcmd
from arx.textio import textlines

SLICE = "arx-maintenance.slice"
CGROUP = "/proc/self/cgroup"
CGROUP_ROOT = "/sys/fs/cgroup"
LOCK_WAIT_S = 5
STOP_TIMEOUT_S = 5
CLEANUP_WAIT_S = 5
_HEAVY = {
    "apt", "apt-get", "apt-cache", "apt-helper", "dpkg", "dpkg-deb",
    "dpkg-query", "dpkg-split", "dpkg-trigger",
    "rpm",   # B110: `rpm -V arx`, la autocomprobación en un host rpm
}
# No se vuelca os.environ en propiedades systemd: podría contener secretos. Estas
# variables bastan para conservar la resolución, el idioma analizado y el modo apt.
_ENV_KEYS = {
    "PATH", "LANG", "LANGUAGE", "LC_ALL", "DEBIAN_FRONTEND", "DEBIAN_PRIORITY",
    "APT_CONFIG", "DPKG_ADMINDIR", "DPKG_ROOT",
}
_heavy_lock = threading.Lock()
# Las consultas cortas de solo lectura tienen su propia ranura: no esperan detrás de un dpkg --verify, una
# descarga o una comparación de minutos. Como mucho dos auxiliares a la vez en el slice (en d13, veinte).
_query_lock = threading.Lock()
_QUERY_DPKG = {"-S", "--search", "-L", "--listfiles", "-s", "--status", "-l", "--list", "-W", "--show"}
_counter = itertools.count()


class MaintenanceUnavailable(OSError):
    """El daemon no pudo crear el entorno aislado; el auxiliar no se ejecutó."""


class SlotBusy(MaintenanceUnavailable):
    """Otro auxiliar ocupaba su ranura: transitorio. Nunca es una respuesta del sistema de paquetes."""


class NoAnswer(Exception):
    """El sistema de paquetes no contestó (ranura ocupada, sin aislamiento, sin tiempo o con error).

    No es un «no»: quien decide la confianza no puede convertirlo en «no es de ningún paquete» ni en «apt no
    lo conoce», ni guardarlo en caché. No hereda de OSError para que ningún `except OSError` se lo trague."""


def _in_arx_service() -> bool:
    """La unidad final del cgroup v2, no una coincidencia textual en otra jerarquía."""
    try:
        with open(CGROUP, encoding="utf-8", newline="\n") as fh:
            for line in fh:
                if not line.startswith("0::"):
                    continue
                parts = line.strip()[3:].strip("/").split("/")
                if parts and parts[-1] == "arx.service":
                    return True
    except OSError:
        pass
    return False


_own_lock = threading.Lock()


def _is_heavy(argv: list[str]) -> bool:
    return bool(argv) and os.path.basename(str(argv[0])) in _HEAVY


def _slot(argv: list[str]) -> threading.Lock:
    name = os.path.basename(str(argv[0]))
    if name in ("dpkg-query", "apt-cache") or (name == "dpkg" and len(argv) > 1 and argv[1] in _QUERY_DPKG):
        return _query_lock
    return _heavy_lock


EXPAND_SINCE = 254   # systemd-run entiende --expand-environment= desde esta versión
_run_version: list = [None, 0]   # [firma del fichero, versión] del systemd-run del sistema: cambia con su paquete


def _runner_version(runner: str) -> int:
    """La versión de ese systemd-run, preguntada una vez por fichero; 0 si no se supo (y se vuelve a preguntar)."""
    from arx import runcmd
    try:
        st = os.stat(runner)
        sig = (runner, st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)
        if _run_version[0] == sig:
            return _run_version[1]
        out = runcmd.run([runner, "--version"], capture_output=True, text=True, timeout=10).stdout or ""
        words = out.split()   # «systemd 257 (257.13-1~deb13u1)»
        version = int(words[1].split(".")[0].split("~")[0]) if len(words) > 1 and words[0] == "systemd" else 0
    except (OSError, ValueError, subprocess.SubprocessError):
        return 0
    if version:
        _run_version[:] = [sig, version]
    return version


def _literal(runner: str, argv: list[str]) -> list[str]:
    """Lo que hay que pedir a systemd-run para que pase esa orden tal cual. Un formato de dpkg-query («${Package}») se
    escribe como una variable de entorno, y las versiones recientes de systemd-run las sustituyen también con --scope."""
    if not any("$" in str(a) for a in argv) or _runner_version(runner) < EXPAND_SINCE:
        return []
    return ["--expand-environment=no"]


def _scope_launch(argv: list[str], cwd: str | None, env: dict | None) -> tuple[list[str], str]:
    from arx import runcmd
    runner = runcmd.tool("systemd-run")   # el del sistema, no el primero del PATH del servicio
    if not runner:
        raise MaintenanceUnavailable("systemd-run is unavailable inside arx.service")
    # 0.1.2 · apagado: con el disco en reposo (un apagado en curso, o los directorios de Arx aún sin volver a montarse
    # tras uno cancelado) no se crea ningún scope: la operación espera a que vuelva el disco.
    from arx import config
    if config.disk_resting():
        raise MaintenanceUnavailable("the disk is at rest (a shutdown, or Arx's directories not mounted yet)")
    if cwd is None:
        try:
            cwd = os.getcwd()
        except OSError:
            cwd = "/"
    cwd = os.path.abspath(cwd)
    scope = f"arx-maint-{os.getpid()}-{time.monotonic_ns()}-{next(_counter)}.scope"
    launch = [
        runner, "--system", "--scope", "--quiet", "--collect",
        f"--unit={scope}", f"--slice={SLICE}", f"--working-directory={cwd}",
        # se para con el guardián (PartOf=), sin pedir su arranque ni esperar su turno: con BindsTo= y After=, un
        # trabajo pendiente sobre arx.service (una parada o un reinicio que el guardián niega) dejaba esperando cada
        # consulta al sistema de paquetes, o systemd la rechazaba. Los de un guardián que murió sin que systemd lo
        # parase los quita el siguiente al arrancar (stop_left)
        "--property=PartOf=arx.service", "--property=TimeoutStopSec=15",
    ]
    # En la línea de órdenes solo lo que no es secreto (_ENV_KEYS, LC_*): la ve cualquiera en /proc/<pid>/cmdline y
    # auditd la guarda. Lo demás del entorno preparado (el proxy del sistema, que puede llevar usuario y clave) lo hereda
    # lo que se lanza en el scope del propio systemd-run, que lo ejecuta con su entorno (Popen, launcher_env)
    source = os.environ if env is None else env
    for key, value in source.items():
        if (key in _ENV_KEYS or key.startswith("LC_")) and isinstance(value, str) \
                and "\0" not in value and "=" not in key and key not in _NOTIFY_KEYS:
            launch.append(f"--setenv={key}={value}")
    return [*launch, *_literal(runner, argv), "--", *argv], scope


def _kill_cgroup(scope: str) -> bool:
    """Sin D-Bus todavía podemos matar el cgroup completo; matar solo systemd-run no basta. Por la copia del árbol
    (selfprotect._cg_put): un montaje encima de la ruta no se lleva la orden."""
    from arx.modules import selfprotect
    try:
        selfprotect._cg_put(os.path.join(CGROUP_ROOT, SLICE, scope, "cgroup.kill"), "1")
        return True
    except OSError:
        return False


class MaintenanceProcess:
    """Popen con identidad del scope y limpieza del árbol completo en salidas anómalas."""

    def __init__(self, raw, argv: list[str], scope: str | None = None,
                 serialized: bool = False, lock: threading.Lock | None = None):
        self._raw = raw
        self._argv = argv
        self._scope = scope
        self._serialized = serialized
        self._lock = lock or _heavy_lock
        self._released = not serialized
        self._scope_stopped = False
        self._closed = False

    def __getattr__(self, name):
        return getattr(self._raw, name)

    @property
    def args(self):
        return self._argv

    @property
    def returncode(self):
        return self._raw.returncode

    def _release(self) -> None:
        if not self._released:
            self._released = True
            self._lock.release()
        self._reap()

    def _reap(self) -> None:
        """M4 (revisión): al acabar, lo que el ayudante dejó vivo en su scope (un demonio que arrancó un postinst por su
        cuenta) se mata: un scope de mantenimiento no sobrevive a su orden. Sin lanzar nada: el cgroup del scope."""
        from arx.i18n import tr
        from arx.modules import selfprotect, vitals
        if not self._scope or self._scope_stopped:
            return
        try:   # desde la copia del árbol: un cgroup.procs tapado no hace pasar el scope por vacío
            alive = selfprotect._cg_text(os.path.join(CGROUP_ROOT, SLICE, self._scope, "cgroup.procs"), 1 << 20).split()
        except selfprotect.NoTree:
            # sin la copia del árbol no se sabe si quedó algo: se dice, y se para el scope entero (systemd)
            vitals.report({"sev": "med", "kind": "self_tamper",
                           "detail": tr("the maintenance scope {scope} could not be looked at ({why}): it is stopped "
                                        "whole", scope=self._scope, why=selfprotect.cg_tree_why() or "?"),
                           "why": tr("what is left in it is read from a checked copy of the cgroup tree, never by its "
                                     "path"), "fp_key": f"self_tamper|maint|{self._scope}"})
            self._scope_stopped = self._stop_scope()
            return
        except OSError:
            self._scope_stopped = True   # ya no existe (--collect lo quitó al quedarse vacío)
            return
        if alive:
            self._scope_stopped = _kill_cgroup(self._scope)

    def _stop_scope(self) -> bool:
        if not self._scope:
            return True
        if self._scope_stopped:
            return True
        try:
            result = runcmd.run(
                ["systemctl", "stop", self._scope], capture_output=True,
                text=True, timeout=STOP_TIMEOUT_S, check=False)
            stopped = getattr(result, "returncode", 1) == 0
        except (OSError, subprocess.TimeoutExpired):
            stopped = False
        if not stopped:
            stopped = _kill_cgroup(self._scope)
        self._scope_stopped = stopped
        return stopped

    def poll(self):
        result = self._raw.poll()
        if result is not None:
            self._release()
        return result

    def wait(self, timeout: float | None = None):
        try:
            result = self._raw.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            self._stop_scope()
            raise
        except BaseException:
            self.close()
            raise
        self._release()
        return result

    def communicate(self, input=None, timeout: float | None = None):
        try:
            result = self._raw.communicate(input=input, timeout=timeout)
        except subprocess.TimeoutExpired:
            self._stop_scope()
            raise
        except BaseException:
            self.close()
            raise
        self._release()
        return result

    def terminate(self) -> None:
        self._stop_scope()
        self._raw.terminate()

    def kill(self) -> None:
        self._stop_scope()
        self._raw.kill()

    def close(self) -> None:
        """Cerrar un stream antes de EOF no puede dejar tar/dpkg vivo ni la cola bloqueada."""
        if self._closed:
            return
        self._closed = True
        try:
            if self._raw.poll() is None:
                self._stop_scope()
                try:
                    self._raw.kill()
                except OSError:
                    pass
            try:
                self._raw.wait(timeout=CLEANUP_WAIT_S)
            except subprocess.TimeoutExpired:
                self._stop_scope()
                try:
                    self._raw.kill()
                except OSError:
                    pass
                try:
                    self._raw.wait(timeout=1)
                except (OSError, subprocess.TimeoutExpired):
                    pass
        except OSError:
            self._stop_scope()
        finally:
            for stream in (self._raw.stdin, self._raw.stdout, self._raw.stderr):
                try:
                    if stream is not None:
                        stream.close()
                except OSError:
                    pass
            self._release()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        if exc_type is not None:
            self.close()
            return False
        try:
            return self._raw.__exit__(exc_type, exc, tb)
        finally:
            self._release()


_NOTIFY_KEYS = ("NOTIFY_SOCKET", "WATCHDOG_PID", "WATCHDOG_USEC")


def _launcher_env() -> dict:
    """El entorno de systemd-run: el de Arx sin el socket de notificación del servicio. Con él, cada systemd-run --scope
    le hablaba a systemd en nombre de arx.service y el diario se llenaba de «Got notification message from PID …, but
    reception only permitted for main PID» (soak de 0.1.0rc4 en Ubuntu: 197 en una hora de actualizaciones)."""
    return {k: v for k, v in os.environ.items() if k not in _NOTIFY_KEYS}


def Popen(argv: list[str], cwd: str | None = None, env: dict | None = None, heavy: bool = False,
          **kwargs) -> MaintenanceProcess:
    """Popen sin shell; en el daemon, el argv pesado va detrás de systemd-run. `heavy`: un trabajo largo del propio Arx,
    con el mismo aislamiento y su propio turno."""
    if kwargs.get("shell"):
        raise ValueError("maintenance helpers never use a shell")
    isolated = _in_arx_service() and (heavy or _is_heavy(argv))
    # el programa, por su ruta en SYSTEM_PATH y con el entorno mínimo (runcmd.prepare): también tras systemd-run, que
    # buscaría un nombre suelto en su propio PATH
    from arx import runcmd
    exe, env = runcmd.prepare(argv, env) if "executable" not in kwargs else (kwargs.pop("executable"), env)
    if isolated:
        launch, scope = _scope_launch([exe or argv[0], *argv[1:]], cwd, env)
    else:
        launch, scope = list(argv), None
        if exe is not None:
            kwargs["executable"] = exe
    lock = _own_lock if heavy else _slot(argv)
    if isolated:
        if not lock.acquire(timeout=LOCK_WAIT_S):
            raise SlotBusy("another APT/dpkg helper still owns the maintenance slot")
    try:
        # systemd-run, con el entorno ya preparado (lo hereda lo que lanza en el scope); sin él, el del servicio sin
        # su socket de notificación
        launcher_env = (env if env is not None else _launcher_env()) if isolated else env
        raw = subprocess.Popen(launch, cwd=None if isolated else cwd, env=launcher_env, **kwargs)
    except BaseException as exc:
        if isolated:
            lock.release()
            if isinstance(exc, OSError):
                raise MaintenanceUnavailable(f"could not create {scope}: {exc}") from exc
        raise
    if isolated:
        _tell(raw, scope)
    return MaintenanceProcess(raw, list(argv), scope=scope, serialized=isolated, lock=lock)


def _tell(raw: subprocess.Popen, scope: str) -> None:
    """Es de Arx y lo sigue siendo si el guardián se reinicia con él en marcha (systemd-run --scope se convierte en la
    orden: mismo pid, mismo comienzo)."""
    try:
        from arx.modules import selfprotect
        selfprotect.tell_launched(raw.pid, scope)
    except Exception as _err:  # noqa: BLE001 - apuntarlo nunca impide usarlo
        from arx.modules import vitals
        vitals.swallowed("maintenance._tell", _err)


def run(argv: list[str], input=None, capture_output: bool = False,
        timeout: float | None = None, check: bool = False,
        cwd: str | None = None, env: dict | None = None, heavy: bool = False,
        **kwargs) -> subprocess.CompletedProcess:
    """CompletedProcess con el argv original y timeout que detiene también el scope. R6 (revisión de detección): en
    modo texto, la salida se lee en bytes y se decodifica sin convertir un «\r» suelto en «\n» (como runcmd)."""
    text = runcmd._text_mode(kwargs)
    if text is not None and isinstance(input, str):
        input = input.encode(*text)
    if capture_output:
        kwargs.setdefault("stdout", subprocess.PIPE)
        kwargs.setdefault("stderr", subprocess.PIPE)
    if input is not None:
        kwargs.setdefault("stdin", subprocess.PIPE)
    proc = Popen(argv, cwd=cwd, env=env, **({"heavy": True} if heavy else {}), **kwargs)
    try:
        stdout, stderr = proc.communicate(input=input, timeout=timeout)
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
        except OSError:
            pass
        try:
            stdout, stderr = proc.communicate(timeout=CLEANUP_WAIT_S)
        except Exception:
            stdout, stderr = None, None
        finally:
            proc.close()
        raise subprocess.TimeoutExpired(argv, timeout, output=stdout, stderr=stderr) from None
    except BaseException:
        proc.close()
        raise
    if text is not None:
        stdout, stderr = (x.decode(*text) if isinstance(x, (bytes, bytearray)) else x for x in (stdout, stderr))
    if proc._scope and proc.returncode == 1 and _scope_not_created(stderr):
        # systemd-run sale con 1 sin ejecutar nada si no pudo crear el scope: el mismo 1 que un
        # «dpkg-query -S: no es de ningún paquete». Una respuesta negativa tiene que venir del auxiliar.
        raise MaintenanceUnavailable(f"could not create {proc._scope}: {_first_line(stderr)}")
    if check and proc.returncode:
        raise subprocess.CalledProcessError(proc.returncode, argv, output=stdout, stderr=stderr)
    return subprocess.CompletedProcess(argv, proc.returncode, stdout, stderr)


def _first_line(text) -> str:
    if isinstance(text, bytes):
        text = text.decode("utf-8", "replace")
    return textlines((text or "").strip())[0][:200] if (text or "").strip() else ""


def _scope_not_created(stderr) -> bool:
    """Los errores de systemd-run empiezan por «Failed to»; los de dpkg/apt, por «dpkg…:», «E:» o «W:»."""
    return _first_line(stderr).startswith("Failed to ")


def stop_left() -> list[str]:
    """Al arrancar el guardián: los scopes que dejó en marcha otro anterior (los de este llevan su pid en el nombre)."""
    return stop_all(keep=f"arx-maint-{os.getpid()}-")


def stop_all(keep: str | None = None) -> list[str]:
    """Detiene scopes internos que hubieran sobrevivido a una versión anterior o a un fallo (menos los que empiezan por
    `keep`)."""
    try:
        result = runcmd.run(
            ["systemctl", "list-units", "--type=scope", "--all", "--plain", "--no-legend"],
            capture_output=True, text=True, timeout=10, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return []
    names = []
    if result.returncode == 0:
        for line in textlines(result.stdout):
            fields = line.split()
            if fields and fields[0].startswith("arx-maint-") and fields[0].endswith(".scope") \
                    and not (keep and fields[0].startswith(keep)):
                names.append(fields[0])
    for name in names:
        try:
            runcmd.run(["systemctl", "stop", name], capture_output=True,
                           text=True, timeout=10, check=False)
        except (OSError, subprocess.TimeoutExpired):
            pass
    return names
