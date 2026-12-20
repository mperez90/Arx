"""Arx · runcmd: el sitio por el que Arx lanza un programa y espera a que termine (revisión 0.1.2, 05-B R5).

`run()` es `subprocess.run` con dos reglas:
  · el plazo es obligatorio, va por nombre (`timeout=`) y es un número: un programa que no contesta no deja a Arx
    esperando (tests/test_0112_refactors_runcmd.py lo comprueba en cada llamada);
  · `via="maintenance"` lo lanza en el scope de mantenimiento (`maintenance.run`: APT y dpkg fuera del presupuesto de
    memoria del guardián), como antes hacía la llamada directa a ese módulo.
  · un programa del sistema nombrado sin ruta (`["sudo", …]`, `["nft", …]`) se busca SOLO en SYSTEM_PATH, nunca en el
    PATH del proceso, y se lanza por esa ruta (`executable=`; el argv no cambia) con un entorno mínimo: PATH fijo y
    LC_ALL=C, nada más del proceso. Si quien llama da su `env`, se respeta con el PATH fijo. Si no está en ninguna de
    esas carpetas, falla como un programa que no está (FileNotFoundError). Revisión de 0.1.3 F1: en el servicio, el
    PATH de systemd pone /usr/local/sbin delante, y en Debian /usr/local es del grupo staff: un `sudo` dejado ahí lo
    habría ejecutado Arx como root. Con una ruta (sys.executable, /usr/bin/…) nada de esto cambia.
No cambia nada más: ni la entrada, ni los descriptores, ni lo que hace con un plazo vencido (lo de `subprocess.run`:
mata al hijo y lo recoge; o lo de `maintenance.run`). Llama a `subprocess.run` en cada llamada, no guarda una
referencia: así lo ve la barrera de procesos del gate (que no lanza ninguno) y lo sustituyen las pruebas.

Lo que vive más que una llamada (un seguidor del journal, un trabajador con tuberías, un hijo con límites) usa Popen en
su módulo; la misma prueba lleva la lista cerrada de esos sitios.
"""
from __future__ import annotations

import os
import shutil
import subprocess


VIAS = ("direct", "maintenance")
SYSTEM_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"   # donde están los programas del sistema (sin /usr/local ni el del proceso)


def tool(name: str) -> str | None:
    """La ruta absoluta del programa del sistema `name`, buscado solo en SYSTEM_PATH; None si no está. (Sin
    shutil.which: lo que una prueba ponga en su lugar no cambia qué se ejecuta.)"""
    if not isinstance(name, str) or not name or "/" in name or name in (".", ".."):
        return None
    for d in SYSTEM_PATH.split(":"):
        path = os.path.join(d, name)
        if os.path.isfile(path) and os.access(path, os.X_OK):
            return path
    return None


def system_env(env: dict | None = None) -> dict:
    """El entorno de un programa del sistema: PATH fijo y LC_ALL=C, nada del proceso (ni LD_*, ni PYTHON*, ni el PATH
    del servicio). Con el `env` de quien llama, ese, con el PATH fijo."""
    if env is None:
        return {"PATH": SYSTEM_PATH, "LC_ALL": "C"}
    return {**env, "PATH": SYSTEM_PATH}


def prepare(argv, env: dict | None = None) -> tuple[str | None, dict | None]:
    """(executable, env) con que lanzar `argv`. Un nombre sin ruta: su ruta en SYSTEM_PATH (si no está, la de la primera
    carpeta, que falla como un programa que no está; nunca se busca en el PATH del proceso) y `system_env`. Con una ruta,
    (None, env): nada cambia."""
    if isinstance(argv, (list, tuple)) and argv and isinstance(argv[0], str) and argv[0] and "/" not in argv[0]:
        exe = tool(argv[0]) or os.path.join(SYSTEM_PATH.split(":", 1)[0], argv[0])
        return exe, system_env(env)
    return None, env


def run(argv, *, timeout, via: str = "direct", **kw) -> subprocess.CompletedProcess:
    """`subprocess.run(argv, timeout=timeout, **kw)` (o `maintenance.run`), con las mismas excepciones."""
    if via not in VIAS:
        raise ValueError(f"runcmd: unknown via {via!r}")
    if timeout is None:
        raise TypeError("runcmd: timeout is required")
    kw["timeout"] = timeout
    if via == "maintenance":
        from arx.modules import maintenance
        return maintenance.run(argv, **kw)   # maintenance.Popen hace lo mismo con el nombre (también tras systemd-run)
    if "executable" not in kw:
        exe, env = prepare(argv, kw.get("env"))
        if exe is not None:
            kw["executable"], kw["env"] = exe, env
    return subprocess.run(argv, **kw)


def output(argv, *, timeout, via: str = "direct", strip: bool = False, need_binary: bool = False,
           errors: str = "replace", **kw) -> str | None:
    """La salida (texto; lo que no es UTF-8 se sustituye, `errors`) de una orden que terminó con 0; None si no está
    (`need_binary`), no se pudo lanzar, no terminó a tiempo o salió con otro código."""
    if need_binary and not shutil.which(argv[0]):   # solo un atajo: lo que se ejecuta lo decide run() (SYSTEM_PATH)
        return None
    try:
        r = run(argv, timeout=timeout, via=via, capture_output=True, text=True, errors=errors, **kw)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if r.returncode != 0:
        return None
    return r.stdout.strip() if strip else r.stdout
