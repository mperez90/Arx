"""Lo primero que ejecuta arx.pyz (packaging/build-pyz.py): lo que corre muchas veces y necesita poco sale por su propio
camino, sin cargar la línea de órdenes entera; todo lo demás, a arx.cli."""
from __future__ import annotations

import sys

TPM_LOCK = ["gate", "tpm-lock"]     # arx-tpm-lock.service: el arranque del servidor espera por ella


def entry() -> None:
    from arx import pkgstep
    if sys.argv[1:] == pkgstep.ORDER:
        raise SystemExit(pkgstep.run())
    if sys.argv[1:] == TPM_LOCK:
        from arx import state_migrate
        from arx.modules import tpmlock
        state_migrate.ensure()               # como arx.cli.entry
        raise SystemExit(tpmlock.run_unit())
    from arx import cli
    cli.entry()
