"""Lo primero que ejecuta arx.pyz (packaging/build-pyz.py): lo que corre muchas veces y necesita poco sale por su propio
camino, sin cargar la línea de órdenes entera; todo lo demás, a arx.cli."""
from __future__ import annotations

import sys


def entry() -> None:
    from arx import pkgstep
    if sys.argv[1:] == pkgstep.ORDER:
        raise SystemExit(pkgstep.run())
    from arx import cli
    cli.entry()
