"""Arx · runcmd: el sitio por el que Arx lanza un programa y espera a que termine (revisión 0.1.2, 05-B R5).

`run()` es `subprocess.run` con dos reglas:
  · el plazo es obligatorio, va por nombre (`timeout=`) y es un número: un programa que no contesta no deja a Arx
    esperando (tests/test_0112_refactors_runcmd.py lo comprueba en cada llamada);
  · `via="maintenance"` lo lanza en el scope de mantenimiento (`maintenance.run`: APT y dpkg fuera del presupuesto de
    memoria del guardián), como antes hacía la llamada directa a ese módulo.
No cambia nada más: ni la entrada, ni el entorno, ni los descriptores, ni lo que hace con un plazo vencido (lo de
`subprocess.run`, o lo de `maintenance.run`). Llama a `subprocess.run` en cada llamada, no guarda una referencia: así
lo ve la barrera de procesos del gate (que no lanza ninguno) y lo sustituyen las pruebas.

Lo que vive más que una llamada (un seguidor del journal, un trabajador con tuberías, un hijo con límites) usa Popen en
su módulo; la misma prueba lleva la lista cerrada de esos sitios.
"""
from __future__ import annotations

import locale
import shutil
import subprocess


VIAS = ("direct", "maintenance")


def run(argv, *, timeout, via: str = "direct", **kw) -> subprocess.CompletedProcess:
    """`subprocess.run(argv, timeout=timeout, **kw)` (o `maintenance.run`), con las mismas excepciones."""
    if via not in VIAS:
        raise ValueError(f"runcmd: unknown via {via!r}")
    if timeout is None:
        raise TypeError("runcmd: timeout is required")
    kw["timeout"] = timeout
    if via == "maintenance":
        from arx.modules import maintenance
        return maintenance.run(argv, **kw)
    text = None if "input" in kw else _text_mode(kw)   # lo que se le pasa (un guion de nft) lo escribió Arx
    if text is None:
        return subprocess.run(argv, **kw)
    enc, errs = text
    r = subprocess.run(argv, **kw)
    for name in ("stdout", "stderr"):
        val = getattr(r, name, None)
        if isinstance(val, (bytes, bytearray)):
            setattr(r, name, bytes(val).decode(enc, errs))
    return r


def _text_mode(kw: dict) -> tuple[str, str] | None:
    """N1 (revisión de detección): con `text=True`, subprocess convierte cada «\r» suelto de la salida en «\n», y la
    salida de un programa lleva lo que escribió otro (el nombre de un proceso, un cgroup, una línea de log). Se lee en
    bytes y se decodifica aquí, sin tocar los saltos de línea; quien la corta en líneas usa textio.textlines."""
    text = bool(kw.pop("text", False)) | bool(kw.pop("universal_newlines", False))
    enc, errs = kw.pop("encoding", None), kw.pop("errors", None)
    if not (text or enc or errs):
        return None
    return enc or locale.getpreferredencoding(False), errs or "strict"


def output(argv, *, timeout, via: str = "direct", strip: bool = False, need_binary: bool = False,
           errors: str = "replace", **kw) -> str | None:
    """La salida (texto; lo que no es UTF-8 se sustituye, `errors`) de una orden que terminó con 0; None si no está
    (`need_binary`), no se pudo lanzar, no terminó a tiempo o salió con otro código."""
    if need_binary and not shutil.which(argv[0]):
        return None
    try:
        r = run(argv, timeout=timeout, via=via, capture_output=True, text=True, errors=errors, **kw)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if r.returncode != 0:
        return None
    return r.stdout.strip() if strip else r.stdout
