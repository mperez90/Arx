"""Lo primero que ejecuta arx.pyz (packaging/build-pyz.py): lo que corre muchas veces y necesita poco sale por su propio
camino, sin cargar la línea de órdenes entera; todo lo demás, a arx.cli."""
from __future__ import annotations

import sys

TPM_LOCK = ["gate", "tpm-lock"]     # arx-tpm-lock.service: el arranque del servidor espera por ella
CUSTODY_CLOSE = ["gate", "custody-close"]     # arx-early-custody.service: likewise
CUSTODY_READY = ["custody", "__ready", "--"]   # y la unidad: corre dentro del servicio que arranca y gasta de lo suyo


def entry() -> None:
    from arx import pkgstep
    if sys.argv[1:] == pkgstep.ORDER:
        raise SystemExit(pkgstep.run())
    if sys.argv[1:] == TPM_LOCK:
        from arx import state_migrate
        from arx.modules import tpmlock
        state_migrate.ensure()               # como arx.cli.entry
        raise SystemExit(tpmlock.run_unit())
    if sys.argv[1:] == CUSTODY_CLOSE:
        from arx.modules import custodyboot
        raise SystemExit(custodyboot.run_unit())
    if sys.argv[1:4] == CUSTODY_READY and len(sys.argv) == 5:
        from arx.modules import custodyready
        raise SystemExit(custodyready.ready(sys.argv[4]))
    from arx import cli
    cli.entry()
