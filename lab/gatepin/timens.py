#!/usr/bin/env python3
"""Dentro de la VM, como root, en un espacio de nombres de tiempo con el reloj monótono desplazado (lo lanza run.sh con
`unshare --time --monotonic 1000 --fork`): un backend del gate creado aquí, con su latido, niega de verdad a un
servicio que ejecuta desde /dev/shm (G5: el latido va en el reloj de bpf_ktime_get_ns, sin el desplazamiento).
Uso: timens.py <cgroup id del servicio>; deja /run/imp-timens.ready y espera 30 s."""
import os
import sys
import time

sys.path.insert(0, "/usr/lib/arx/arx.pyz")
from arx.modules import bpflsm as b  # noqa: E402

print("  desplazamiento del reloj monótono en este espacio:", b.timens_monotonic_offset_ns() // 10 ** 9, "s", flush=True)
e = b.Enforcer()
e.set_zones([os.stat("/dev/shm").st_dev])
e.protect({int(sys.argv[1]): "imp-svc.service"})
open("/run/imp-timens.ready", "w").close()
end = time.time() + 30
while time.time() < end:
    e.beat()
    time.sleep(1)
e.close()
