#!/usr/bin/env python3
"""La suite de Arx con un directorio temporal propio, que se borra al terminar, y que falla si las pruebas dejan algo
en él (una prueba que crea un temporal lo borra ella: addCleanup(shutil.rmtree, d, True) o TemporaryDirectory).

Por qué un lanzador y no un gancho dentro de unittest: `tempfile` fija su directorio la primera vez que se usa, y las
pruebas lanzan procesos hijos (`python -m arx.cli …`) y crean temporales al importarse. Solo un TMPDIR puesto ANTES de
arrancar el intérprete lo cubre todo; y el `finally` de aquí lo borra aunque la suite falle o se interrumpa. El
directorio por ejecución se crea DENTRO del temporal del sistema (no en una ruta fija: en macOS un fichero nuevo hereda
el grupo de su directorio, y /private/tmp es del grupo 0).

Además, dentro de la ejecución, lo que una prueba cambie de ARX_STATE_DIR / ARX_CONFIG_DIR / ARX_WITNESS_DIR /
ARX_RUN_DIR se deshace al acabar ella: si no, la prueba siguiente que no se aísla hereda un directorio que la anterior
ya borró y Arx lo vuelve a crear (así quedaban directorios huérfanos). Las que no se aíslan escriben en uno de esta
ejecución, que también se borra.

Uso:  python3 scripts/run_tests.py [opciones de unittest, p. ej. -v]
      ARX_TESTS_KEEP_TMP=1 deja el directorio para mirar qué quedó.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ENV_DIRS = ("ARX_STATE_DIR", "ARX_CONFIG_DIR", "ARX_WITNESS_DIR", "ARX_RUN_DIR")
DEFAULT = "arx-default"   # lo que usan las pruebas que no se aíslan (no cuenta como resto)


class _EnvResult(unittest.TextTestResult):
    def startTest(self, test):
        self._env = {k: os.environ.get(k) for k in ENV_DIRS}
        super().startTest(test)

    def stopTest(self, test):
        super().stopTest(test)
        for k, v in getattr(self, "_env", {}).items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


def _inner(argv: list[str]) -> int:
    runner = unittest.TextTestRunner(resultclass=_EnvResult, verbosity=2 if "-v" in argv else 1)
    prog = unittest.main(module=None, argv=["run_tests", "discover", "-s", "tests", *[a for a in argv if a != "-v"]],
                         testRunner=runner, exit=False)
    return 0 if prog.result.wasSuccessful() else 1


def main(argv: list[str]) -> int:
    if argv[:1] == ["--inner"]:
        return _inner(argv[1:])
    base = tempfile.mkdtemp(prefix="arx-tests-")
    default = os.path.join(base, DEFAULT)
    env = {**os.environ, "TMPDIR": base, "TEMP": base, "TMP": base,
           "ARX_STATE_DIR": os.path.join(default, "state"), "ARX_CONFIG_DIR": os.path.join(default, "config")}
    keep = bool(os.environ.get("ARX_TESTS_KEEP_TMP"))
    try:
        r = subprocess.run([sys.executable, os.path.abspath(__file__), "--inner", *argv], cwd=ROOT, env=env)
        left = sorted(n for n in os.listdir(base) if n != DEFAULT)
        if left:
            print(f"\n✗ la suite dejó {len(left)} entrada(s) en el temporal ({base}); cada prueba debe borrar lo "
                  f"suyo. Las primeras: {left[:15]}", file=sys.stderr)
            return r.returncode or 3
        return r.returncode
    finally:
        if not keep:
            shutil.rmtree(base, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
