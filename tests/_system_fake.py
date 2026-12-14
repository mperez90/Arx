"""Ayuda de las pruebas (0.1.2, 03-H1): los binarios de los directorios del sistema se dan por los del propio sistema
(de root, intactos según su paquete, el mismo fichero que corre), como en un servidor de verdad, y cada proceso se juzga
por la ruta que da la prueba (no por el /proc del equipo que la corre). La prueba de identidad de verdad, con ficheros
y un /proc de mentira, está en test_0112_contencion_identidad_procesos."""
import os
from unittest import mock

from arx.modules import procid


def _trusted(path):
    if isinstance(path, str) and path.startswith(procid.SYSTEM_DIRS) and not path.endswith(" (deleted)") \
            and not any(part.startswith(".") for part in path.split("/") if part):
        return os.stat("/")
    return None


def system_binaries(test) -> None:
    for name, value in (("trusted_file", _trusted), ("_same_inode", lambda pid, st: True),
                        ("package_state", lambda path: "intact"), ("running_exe", lambda pid: None)):
        p = mock.patch.object(procid, name, value)
        p.start()
        test.addCleanup(p.stop)
