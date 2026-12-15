#!/usr/bin/env python3
"""CI (GitHub Actions): ¿hay pruebas privadas en esta ejecución?

El paso anterior de cada job descarga el repositorio privado de pruebas en ./arx-pruebas, solo en push y
workflow_dispatch de este repositorio y con el secreto ARX_PRIVATE_TESTS_KEY (una llave de despliegue de solo
lectura); nunca en pull_request. Aquí:
  · si está: ARX_PRIVATE_TESTS=<ruta> para los pasos siguientes (scripts/run_tests.py las incluye) o, con --overlay,
    sus ficheros se copian encima de este checkout desechable (los labs y las pruebas del Worker se lanzan por su
    ruta de siempre). Nunca pisa un fichero de aquí: la misma ruta en los dos sitios es un error;
  · si no está: la suite pública sola, y se dice. En una etiqueta vX.Y.Z, cuando el repositorio ya está partido
    (tests/PRIVATE_TESTS.md), es un error: una versión no sale sin toda la suite.

Uso (en la CI):  python3 scripts/ci_private_tests.py [--overlay]
"""
from __future__ import annotations

import filecmp
import os
import shutil
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DIR = "arx-pruebas"
MARKER = os.path.join("tests", "PRIVATE_TESTS.md")
SKIP = {"__pycache__", ".DS_Store"}
TOP_SKIP = {"README.md"}


def overlay(priv: str, root: str = ROOT) -> int:
    """Copia los ficheros de priv encima de root (misma ruta relativa). Devuelve cuántos copió."""
    n = 0
    for d, dirs, files in os.walk(priv):
        rel_d = os.path.relpath(d, priv)
        dirs[:] = sorted(x for x in dirs if x not in SKIP and not (rel_d == "." and x.startswith(".")))
        for f in sorted(files):
            if f in SKIP or (rel_d == "." and (f in TOP_SKIP or f.startswith("."))):
                continue
            src, dst = os.path.join(d, f), os.path.normpath(os.path.join(root, rel_d, f))
            if os.path.lexists(dst):
                if os.path.isfile(dst) and filecmp.cmp(src, dst, shallow=False):
                    continue
                raise SystemExit(f"::error::{os.path.relpath(dst, root)} está aquí y en {DIR}: la misma ruta no "
                                 "puede ser pública y privada")
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.copy2(src, dst)
            n += 1
    return n


def main(argv: list[str]) -> int:
    if os.environ.get("GITHUB_ACTIONS") != "true":
        print("solo para la CI (copia ficheros encima del checkout); en local: scripts/run_tests.py", file=sys.stderr)
        return 2
    priv = os.path.join(ROOT, DIR)
    tag = os.environ.get("GITHUB_REF", "").startswith("refs/tags/v")
    split = os.path.exists(os.path.join(ROOT, MARKER))
    if os.path.isdir(priv) and os.listdir(priv):
        if "--overlay" in argv:                       # ya están en su sitio: nadie más tiene que montarlas
            extra = f"; {overlay(priv)} ficheros privados encima del checkout"
        else:
            with open(os.environ["GITHUB_ENV"], "a", encoding="utf-8") as f:
                f.write(f"ARX_PRIVATE_TESTS={priv}\n")
            extra = ""
        print(f"::notice::pruebas privadas: sí ({DIR}{extra})")
        return 0
    if tag and split:
        print("::error::una etiqueta de versión necesita las pruebas privadas (secreto ARX_PRIVATE_TESTS_KEY y el "
              "repositorio privado)")
        return 1
    level = "warning" if split else "notice"
    print(f"::{level}::pruebas privadas: no (pull_request, fork o sin el secreto): solo la suite pública")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
