#!/usr/bin/env python3
"""Dentro de la VM, como root y fuera de Arx (lo lanza run.sh durante una actualización del paquete): durante N segundos
intenta quitar o mover lo fijado en cada conjunto de la autoprotección (el enlace del backend del gate incluido).
Con el relevo sujetando el conjunto, el núcleo lo niega siempre. Escribe «intentos / quitados»."""
import glob
import os
import sys
import time

out, end = sys.argv[1], time.time() + float(sys.argv[2])
tries = removed = 0
while time.time() < end:
    for d in glob.glob("/sys/fs/bpf/arx-sec-*"):
        for name in ("g_link", "who", "occupied"):
            p = os.path.join(d, name)
            if not os.path.exists(p):
                continue
            for op in (lambda: os.rename(p, p + ".x"), lambda: os.unlink(p)):
                tries += 1
                try:
                    op()
                    removed += 1
                except OSError:
                    pass
    time.sleep(0.05)
with open(out, "w") as f:
    f.write(f"{tries} {removed}\n")
