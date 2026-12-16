"""Arx · runcmd: el sitio por el que Arx lanza un programa y espera a que termine (revisión 0.1.2, 05-B R5).

`run()` es `subprocess.run` con dos reglas:
  · el plazo es obligatorio y va por nombre (`timeout=`): un programa que no contesta no deja a Arx esperando. Un sitio
    que de verdad no puede tener plazo pasa `FOREVER`, y una prueba (tests/test_0112_refactors_runcmd.py) lleva la
    lista cerrada de esos sitios;
  · `via="maintenance"` lo lanza en el scope de mantenimiento (`maintenance.run`: APT y dpkg fuera del presupuesto de
    memoria del guardián), como antes hacía la llamada directa a ese módulo.
No cambia nada más: ni la entrada, ni el entorno, ni los descriptores, ni lo que hace con un plazo vencido (lo de
`subprocess.run`, o lo de `maintenance.run`). Llama a `subprocess.run` en cada llamada, no guarda una referencia: así
lo ve la barrera de procesos del gate (que no lanza ninguno) y lo sustituyen las pruebas.

Lo que vive más que una llamada (un seguidor del journal, un trabajador con tuberías, un hijo con límites) usa Popen en
su módulo; la misma prueba lleva la lista cerrada de esos sitios.
"""
from __future__ import annotations

import shutil
import subprocess


class _Forever:
    __slots__ = ()

    def __repr__(self) -> str:
        return "runcmd.FOREVER"


FOREVER = _Forever()
VIAS = ("direct", "maintenance")


def run(argv, *, timeout, via: str = "direct", **kw) -> subprocess.CompletedProcess:
    """`subprocess.run(argv, timeout=timeout, **kw)` (o `maintenance.run`), con las mismas excepciones."""
    if via not in VIAS:
        raise ValueError(f"runcmd: unknown via {via!r}")
    if timeout is not FOREVER:
        kw["timeout"] = timeout
    if via == "maintenance":
        from arx.modules import maintenance
        return maintenance.run(argv, **kw)
    return subprocess.run(argv, **kw)


def output(argv, *, timeout, via: str = "direct", strip: bool = False, need_binary: bool = False, **kw) -> str | None:
    """La salida (texto) de una orden que terminó con 0; None si no está (`need_binary`), no se pudo lanzar, no terminó
    a tiempo o salió con otro código."""
    if need_binary and not shutil.which(argv[0]):
        return None
    try:
        r = run(argv, timeout=timeout, via=via, capture_output=True, text=True, **kw)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if r.returncode != 0:
        return None
    return r.stdout.strip() if strip else r.stdout
