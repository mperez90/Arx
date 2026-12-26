#!/usr/bin/env python3
"""Lab 0.1.2 · lo que el gate sabe de las unidades de Arx, con el systemd de verdad.

El gate pregunta cada 2 s solo las marcas (selfprotect._unit_marks) y lo demás cuando cambian. Aquí, con dos unidades de
usar y tirar en el sitio de las de Arx:
  1. en reposo no se pide nada entero, y lo que cuesta una vuelta de cada manera;
  2. cada cambio (arrancar, parar, morir, reiniciarse, otro drop-in, recarga y reejecución de systemd) está en la caché
     a la vuelta siguiente, con lo mismo que dice `systemctl show`;
  3. muchas señales seguidas de otras unidades no dejan al gate sin respuesta.

Uso:  sudo python3 lab/lim-varios/gate_units_lab.py /ruta/al/repo
Debe salir:  ── N pasan, 0 fallan
"""
import os
import subprocess
import sys
import time

REPO = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), "..", ".."))
os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(REPO, "src"))

from arx import sdbus  # noqa: E402
from arx.modules import selfprotect  # noqa: E402

A, B = "arx-lab-uno.service", "arx-lab-dos.service"
results = []


def check(name, ok, extra=""):
    results.append(bool(ok))
    print(("  ✓ " if ok else "  ✗ ") + name + (f"  ({extra})" if extra else ""), flush=True)


def ctl(*args) -> str:
    return subprocess.run(["systemctl", *args], capture_output=True, text=True, timeout=60).stdout


def put(path: str, text: str) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)


def shown(unit: str, prop: str) -> str:
    return ctl("show", "-p", prop, "--value", unit).strip()


def known(unit: str, prop: str) -> str:
    return str(selfprotect._systemd_show(unit, (prop,)).get(prop, "—"))


def settle(unit: str, want: str) -> None:
    end = time.monotonic() + 20
    while time.monotonic() < end and shown(unit, "ActiveState") != want:
        time.sleep(0.1)


def cost(fn, n: int) -> float:
    """Milisegundos de CPU de este proceso por vuelta."""
    t = time.process_time()
    for _ in range(n):
        fn()
    return (time.process_time() - t) * 1000 / n


def main() -> int:
    whole = []
    real = selfprotect._refresh_units

    def counted(units=None):
        whole.append(units)
        return real(units)

    selfprotect._UNITS = (A, B)
    selfprotect._identity_units = lambda: (A, B)
    selfprotect._followed_units = lambda: (A, B)
    selfprotect._refresh_units = counted
    selfprotect._unit_cache["on"] = True
    for unit in (A, B):
        put(f"/run/systemd/system/{unit}", "[Service]\nExecStart=/bin/sleep 3600\nRestart=on-failure\nRestartSec=300ms\n")
    ctl("daemon-reload")
    ctl("start", A, B)
    try:
        print("1 · en reposo")
        marks = selfprotect._unit_marks((A, B))
        check("systemd contesta a las marcas", marks is not None and all(m is not None for m in marks[1:]), str(marks))
        check("y dice cuándo leyó las unidades", bool(marks and marks[0]), f"systemd {ctl('--version').split()[1]}")
        selfprotect._keep_units()
        time.sleep(0.5)
        selfprotect._keep_units()
        whole.clear()
        light = cost(selfprotect._keep_units, 30)
        check("treinta vueltas sin nada nuevo no piden nada entero", not whole, f"{len(whole)} enteras")
        full = cost(lambda: real((A, B)), 10)
        check("y cada una cuesta menos que pedirlo entero", light < full,
              f"{light:.2f} ms por vuelta, {full:.2f} entero: {light / 20:.3f} % y {full / 20:.3f} % de una CPU cada 2 s")
        check("lo confirmado no caduca", selfprotect.unit_cache_stale() == [])

        print("2 · cada cambio, a la vuelta siguiente")

        def same(what, *props, unit=A):
            before = len(whole)
            selfprotect._keep_units()
            pairs = [(known(unit, p), shown(unit, p)) for p in props]
            check(what, all(a == b for a, b in pairs) and len(whole) > before, ", ".join(a for a, _ in pairs)[:90])

        old = shown(A, "MainPID")
        ctl("restart", A)
        same("reiniciada", "MainPID", "ActiveState", "InvocationID")
        check("y es otro proceso", known(A, "MainPID") not in (old, "0", "—"))
        ctl("stop", A)
        settle(A, "inactive")
        same("parada", "MainPID", "ActiveState")
        ctl("start", A)
        same("arrancada", "MainPID", "ActiveState")
        times = shown(A, "NRestarts")
        ctl("kill", "-s", "KILL", A)
        end = time.monotonic() + 20
        while time.monotonic() < end and (shown(A, "NRestarts") == times or shown(A, "ActiveState") != "active"):
            time.sleep(0.1)
        same("muerta y levantada por systemd", "MainPID", "NRestarts")
        put(f"/run/systemd/system/{A}.d/50-lab.conf", "[Service]\nEnvironment=ARX_LAB=1\n")
        ctl("daemon-reload")
        same("otro drop-in y recarga", "DropInPaths", "MainPID")
        selfprotect._keep_units()
        whole.clear()
        selfprotect._keep_units()
        check("y después vuelve a estar en reposo", not whole)
        selfprotect._unit_full["marks"] = (None, *selfprotect._unit_full["marks"][1:])
        ask = sdbus.ask
        sdbus.ask = lambda questions, *a: [None, *got[1:]] if (got := ask(questions, *a)) else got
        selfprotect._keep_units()
        whole.clear()
        ctl("daemon-reload")
        selfprotect._keep_units()
        sdbus.ask = ask
        check("una recarga se sabe también por su señal, sin esa marca", bool(whole))
        ctl("daemon-reexec")
        end, up = time.monotonic() + 20, False
        while time.monotonic() < end and not up:
            selfprotect._keep_units()
            up = selfprotect._unit_marks((A, B)) is not None
        check("systemd reejecutado: vuelve a contestar, con lo mismo", up and selfprotect.unit_cache_stale() == []
              and all(known(A, p) == shown(A, p) for p in ("MainPID", "ActiveState")))

        print("3 · mientras cambian otras")
        for i in range(0, 200, 20):
            for j in range(i, i + 20):
                subprocess.run(["systemd-run", "--quiet", "--collect", "--no-block", f"--unit=arx-lab-otra-{j}", "/bin/true"],
                               capture_output=True, timeout=30)
        slow = time.monotonic()
        selfprotect._keep_units()
        slow = time.monotonic() - slow
        check("doscientas unidades de una vez: contesta", selfprotect.unit_cache_stale() == [], f"{slow:.2f} s")
        whole.clear()
        for _ in range(5):
            selfprotect._keep_units()
        check("y sus señales no hacen pedir lo de Arx entero", len(whole) <= 1, f"{len(whole)} enteras")
    finally:
        ctl("stop", A, B)
        for unit in (A, B):
            for p in (f"/run/systemd/system/{unit}.d/50-lab.conf", f"/run/systemd/system/{unit}"):
                if os.path.exists(p):
                    os.unlink(p)
            if os.path.isdir(f"/run/systemd/system/{unit}.d"):
                os.rmdir(f"/run/systemd/system/{unit}.d")
        ctl("daemon-reload")
    print(f"── {sum(results)} pasan, {len(results) - sum(results)} fallan")
    return 0 if results and all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
