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

Pruebas privadas. Parte de la suite vive en un repositorio privado con la misma forma que este (tests/, lab/,
tools/…). Si está (ARX_PRIVATE_TESTS, o si no un directorio hermano ../arx-pruebas), la ejecución las incluye: se
monta en el temporal de la ejecución un árbol con este repositorio (enlaces) y lo privado encima (copias), y las
pruebas se cargan desde ahí; el directorio de trabajo sigue siendo este repositorio. Cada prueba ve las rutas de
siempre (`dirname(__file__)/../src`, las fijaciones de tests/, los datos), el mismo sys.path y las mismas fijaciones;
nada se escribe en este repositorio y el árbol se borra con el temporal. Si no está, corre la suite pública sola y lo
dice.

Uso:  python3 scripts/run_tests.py [opciones de unittest, p. ej. -v]
      ARX_TESTS_KEEP_TMP=1 deja el directorio para mirar qué quedó.
      ARX_PRIVATE_TESTS=<dir>        las privadas de ese directorio (si no tiene tests/, falla)
      ARX_PRIVATE_TESTS=off          solo la suite pública, aunque exista ../arx-pruebas
      ARX_PRIVATE_TESTS_REQUIRED=1   falla si no hay pruebas privadas (lo usa la CI donde son obligatorias)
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
TREE = "arx-tree"         # el árbol público + privado de esta ejecución (tampoco cuenta como resto)
PRIVATE_ENV = "ARX_PRIVATE_TESTS"
PRIVATE_SIBLING = "arx-pruebas"
OFF = ("off", "none", "0", "no")
# lo que nunca se lleva al árbol: cachés de compilación (se rehacen en el temporal) y lo del sistema
SKIP = {"__pycache__", ".pytest_cache", ".ruff_cache", ".DS_Store"}
# de la raíz del repositorio privado solo se superponen las rutas que también son de este (el resto es suyo)
PRIVATE_TOP_SKIP = {".git", ".github", ".gitignore", "README.md"}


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
    start = "tests"
    if argv[:1] == ["--start"]:
        start, argv = argv[1], argv[2:]
    runner = unittest.TextTestRunner(resultclass=_EnvResult, verbosity=2 if "-v" in argv else 1)
    prog = unittest.main(module=None, argv=["run_tests", "discover", "-s", start, *[a for a in argv if a != "-v"]],
                         testRunner=runner, exit=False)
    return 0 if prog.result.wasSuccessful() else 1


def private_dir(environ=os.environ, root: str = ROOT) -> tuple[str | None, bool]:
    """(directorio privado, pedido a mano). None si se apagó con ARX_PRIVATE_TESTS=off."""
    v = environ.get(PRIVATE_ENV, "").strip()
    if v.lower() in OFF:
        return None, True
    if v:
        return os.path.abspath(v), True
    return os.path.join(os.path.dirname(root), PRIVATE_SIBLING), False


class Conflict(Exception):
    pass


def _merge(dst: str, pub: str | None, priv: str | None, top: bool = False) -> int:
    """dst = pub con priv encima: lo público por enlace simbólico, lo privado por copia (así un `__file__` resuelto
    con realpath sigue dentro del árbol). Un directorio en los dos se mezcla; un fichero en los dos es un error (la
    misma ruta no puede ser pública y privada a la vez). Devuelve cuántos ficheros privados se copiaron."""
    os.makedirs(dst, exist_ok=True)
    pub_names = set(os.listdir(pub)) if pub else set()
    priv_names = set(os.listdir(priv)) if priv else set()
    if top:
        priv_names -= PRIVATE_TOP_SKIP
        priv_names = {n for n in priv_names if not n.startswith(".")}
    copied = 0
    for name in sorted((pub_names | priv_names) - SKIP):
        target = os.path.join(dst, name)
        p = os.path.join(pub, name) if name in pub_names else None
        q = os.path.join(priv, name) if name in priv_names else None
        if p and q:
            if not (os.path.isdir(p) and os.path.isdir(q)):
                raise Conflict(q)
            copied += _merge(target, p, q)
        elif p:
            os.symlink(p, target)
        elif os.path.isdir(q) and not os.path.islink(q):
            copied += _merge(target, None, q)
        else:
            shutil.copy2(q, target, follow_symlinks=True)
            copied += 1
    return copied


def build_tree(dst: str, priv: str, root: str = ROOT) -> int:
    """El árbol de la ejecución con las pruebas privadas: `root` entero (enlaces) y `priv` encima (copias)."""
    return _merge(dst, root, priv, top=True)


def main(argv: list[str]) -> int:
    if argv[:1] == ["--inner"]:
        return _inner(argv[1:])
    priv, explicit = private_dir()
    has_priv = bool(priv) and os.path.isdir(os.path.join(priv, "tests"))
    if priv and explicit and not has_priv:
        print(f"✗ {PRIVATE_ENV}={priv}: no hay un directorio tests/ ahí", file=sys.stderr)
        return 2
    if not has_priv and os.environ.get("ARX_PRIVATE_TESTS_REQUIRED", "").strip() not in ("", *OFF):
        print(f"✗ faltan las pruebas privadas ({PRIVATE_ENV} o ../{PRIVATE_SIBLING}) y aquí son obligatorias",
              file=sys.stderr)
        return 2
    base = tempfile.mkdtemp(prefix="arx-tests-")
    default = os.path.join(base, DEFAULT)
    env = {**os.environ, "TMPDIR": base, "TEMP": base, "TMP": base,
           "ARX_STATE_DIR": os.path.join(default, "state"), "ARX_CONFIG_DIR": os.path.join(default, "config")}
    keep = bool(os.environ.get("ARX_TESTS_KEEP_TMP"))
    try:
        start = []
        if has_priv:
            # las pruebas, desde el árbol; el directorio de trabajo, el de siempre (el repositorio)
            tree = os.path.join(base, TREE)
            start = ["--start", os.path.join(tree, "tests")]
            try:
                n = build_tree(tree, priv)
            except Conflict as e:
                print(f"✗ la misma ruta es pública y privada: {e}", file=sys.stderr)
                return 2
            print(f"▸ suite pública + privada ({n} ficheros privados de {priv})", file=sys.stderr, flush=True)
        else:
            why = "apagadas" if explicit else f"no hay {priv}"
            print(f"▸ suite pública sola (pruebas privadas: {why})", file=sys.stderr, flush=True)
        r = subprocess.run([sys.executable, os.path.abspath(__file__), "--inner", *start, *argv], cwd=ROOT, env=env)
        left = sorted(n for n in os.listdir(base) if n not in (DEFAULT, TREE))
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
