#!/usr/bin/env python3
"""Lab 0.1.2 · revisión L4 ronda 2: lo que solo se ve DENTRO de la unidad de systemd de Arx.

Los demás labs corren como root fuera de la unidad; el servicio corre con las propiedades de arx.service (ReadOnlyPaths=
/sys, su propio espacio de montajes en propagación «slave»…). Este lab saca esas propiedades de `service.unit_text` (las
mismas que instala Arx) y ejecuta cada comprobación con `systemd-run` y esas propiedades:

  N2. abortar por fusectl la conexión FUSE de una cuenta que no contesta (antes: /sys de solo lectura, fallaba);
  N3. tapar un fichero de un sistema de ficheros de solo lectura: lo tapado lo ve TODO el sistema, no solo el servicio,
      y destaparlo lo devuelve también fuera;
  N1. un fichero disperso de 200 GiB en /tmp no deja /tmp fuera para Arx;
  Y.  el programa yara, encerrado como lo lanza arx scan, juzga también dentro de la unidad (sus espacios de nombres,
      su raíz propia y su filtro de llamadas no los niegan las propiedades del servicio).

Uso:  sudo python3 lab/lim-varios/unit_lab.py /ruta/al/repo
Debe salir:  ── N pasan, 0 fallan
"""
import ctypes
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

REPO = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), "..", ".."))
SRC = os.path.join(REPO, "src")
sys.path.insert(0, SRC)
sys.path.insert(0, os.path.join(REPO, "lab", "lim-varios"))
WORK = tempfile.mkdtemp(prefix="arx-unit-lab-", dir="/var/tmp")
results = []
SKIP = {"ExecStart", "ExecStopPost", "Type", "Restart", "RestartSec", "TimeoutStopSec", "WatchdogSec", "NotifyAccess"}


def check(name, ok, extra=""):
    results.append(bool(ok))
    print(("  ✓ " if ok else "  ✗ ") + name + (f"  ({extra})" if extra else ""), flush=True)


def unit_props() -> list[str]:
    from arx.modules import service
    sec = service.unit_text("/usr/bin/arx guard").split("[Service]", 1)[1].split("[Install]", 1)[0]
    out = []
    for line in sec.splitlines():
        if "=" in line and not line.startswith("#") and line.split("=", 1)[0] not in SKIP:
            out += ["-p", line.strip()]
    return out


def in_unit(code: str, timeout=120) -> dict:
    """Ejecuta `code` (Python) dentro de una unidad transitoria con las propiedades de arx.service; su última línea de
    salida es un JSON."""
    path = os.path.join(WORK, f"in-{time.monotonic_ns()}.py")
    with open(path, "w") as f:
        f.write(f"import sys, os, json\nsys.path.insert(0, {SRC!r})\nos.environ['ARX_LANG']='es'\n"
                f"os.environ['ARX_STATE_DIR']={os.path.join(WORK, 'state')!r}\n"
                f"os.environ['ARX_RUN_DIR']={os.path.join('/run', 'arx-unit-lab')!r}\n" + code)
    r = subprocess.run(["systemd-run", "--quiet", "--wait", "--pipe", "--collect", *unit_props(), sys.executable,
                        path], capture_output=True, text=True, timeout=timeout)
    lines = [ln for ln in r.stdout.splitlines() if ln.startswith("{")]
    if not lines:
        print("   (salida)", r.stdout[-400:], r.stderr[-400:])
        return {}
    return json.loads(lines[-1])


def run(path: str) -> str:
    """Ejecutar `path` FUERA del servicio (desde el espacio de montajes de este lab, el del sistema)."""
    try:
        r = subprocess.run([path], capture_output=True, text=True, timeout=10)
        return r.stdout + r.stderr
    except OSError as e:
        return f"no se ejecuta: {e.strerror}"


def main() -> int:
    if os.geteuid() != 0 or not shutil.which("systemd-run"):
        print("necesita root y systemd")
        return 2
    os.makedirs(os.path.join(WORK, "state"), exist_ok=True)
    libc = ctypes.CDLL(None, use_errno=True)

    print("N2 · dentro de la unidad, abortar el FUSE de una cuenta que no contesta")
    import fuse_lab as L
    point = os.path.join(WORK, "m")
    os.makedirs(point)
    fd, stop = L.mount_hang(point)
    stuck = subprocess.Popen([sys.executable, "-c", f"import os; os.stat({point + '/x'!r})"])
    time.sleep(1)
    got = in_unit("from arx.modules import fusefence\n"
                  f"m=[x for x in fusefence.untrusted_mounts() if x['point']=={point!r}][0]\n"
                  "print(json.dumps({'waiting': fusefence.waiting(m), 'aborted': fusefence.abort(m)}))\n")
    check("fusectl escribible dentro del servicio: la conexión se aborta", got.get("aborted") is True, str(got))
    try:
        stuck.wait(5)
        check("y lo que estaba colgado en ese FUSE vuelve", True)
    except subprocess.TimeoutExpired:
        check("y lo que estaba colgado en ese FUSE vuelve", False)
        stuck.kill()
    stop.set()
    libc.umount2(point.encode(), 2)
    os.close(fd)

    print("N3 · tapar en solo lectura: lo ve todo el sistema")
    ro = os.path.join(WORK, "ro")
    os.makedirs(ro)
    subprocess.run(["mount", "-t", "tmpfs", "-o", "size=4m", "tmpfs", ro], check=True)
    evil = os.path.join(ro, "evil")
    with open(evil, "w") as f:
        f.write("#!/bin/sh\necho MALWARE\n")
    os.chmod(evil, 0o755)
    subprocess.run(["mount", "-o", "remount,ro", ro], check=True)
    got = in_unit("from arx.modules import response\n"
                  f"st=os.stat({evil!r})\n"
                  f"print(json.dumps({{'overmount': response._overmount({evil!r}, st)}}))\n")
    check("_overmount dentro de la unidad", got.get("overmount") is True, str(got))
    outside = run(evil)
    check("fuera del servicio ya no se ejecuta (tapado en el espacio de PID 1)", "MALWARE" not in outside,
          outside.strip()[:80])
    got = in_unit("from arx.modules import response\n"
                  f"print(json.dumps({{'unovermount': response._unovermount({evil!r})}}))\n")
    outside = run(evil)
    check("destapado desde la unidad: fuera vuelve el original", got.get("unovermount") is True
          and "MALWARE" in outside, str(got))
    subprocess.run(["umount", "-l", ro])

    print("N1 · un disperso de 200 GiB en /tmp no deja /tmp fuera")
    big, other = "/tmp/arx-unit-lab-sparse", "/tmp/arx-unit-lab-other"
    with open(big, "wb") as f:
        f.write(b"\x7fELF" + b"\0" * 60)
        f.truncate(200 << 30)
    with open(other, "w") as f:
        f.write("#!/bin/sh\necho hola\n")
    got = in_unit("import time\nfrom arx.modules import fusefence, sandbox, safepath\n"
                  f"t0=time.monotonic(); rep=sandbox.analyze({big!r}); dt=time.monotonic()-t0\n"
                  f"fd=safepath.open_regular({other!r})\n"
                  f"print(json.dumps({{'dt': dt, 'verdict': rep.get('verdict'), "
                  f"'risky': fusefence.risky({other!r}), 'open': fd is not None}}))\n")
    check("el análisis del disperso vuelve enseguida, sin veredicto «limpio»", got.get("dt", 99) < 20
          and got.get("verdict") != "clean", str(got)[:120])
    check("y /tmp se sigue leyendo (no queda «colgado»)", got.get("risky") is None and got.get("open") is True)
    for p in (big, other):
        os.unlink(p)

    print("Y · el programa yara, encerrado (espacios propios, su raíz, su filtro), también dentro de la unidad")
    if not shutil.which("yara"):
        check("el programa yara está instalado (sin él no se prueba)", False)
    else:
        conf = os.path.join(WORK, "config")
        os.makedirs(conf, exist_ok=True)
        rules = os.path.join(WORK, "lab.yar")
        with open(rules, "w") as f:
            f.write('rule LabUnidad { strings: $a = "cadena-del-lab-de-la-unidad" condition: $a }\n')
        got = in_unit(f"os.environ['ARX_CONFIG_DIR']={conf!r}\n"
                      "from arx.modules import yara\n"
                      f"yara.import_path({rules!r})\n"
                      "hits = yara._system_yara(b'hola cadena-del-lab-de-la-unidad adios')\n"
                      "print(json.dumps({'hits': [h['rule'] for h in hits or []], 'last': yara.last(), "
                      "'why': yara.confinement_problem()}))\n")
        check("dentro de arx.service juzga el programa yara (no el motor propio)",
              got.get("hits") == ["yara:LabUnidad"] and (got.get("last") or {}).get("engine") == "system",
              str(got)[:200])
        check("y doctor lo ve igual (nada impide su encierro ahí)", got.get("why") is None, str(got.get("why")))

    ok, bad = sum(results), len(results) - sum(results)
    print(f"── {ok} pasan, {bad} fallan", flush=True)
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    try:
        code = main()
    finally:
        shutil.rmtree(WORK, ignore_errors=True)
        shutil.rmtree("/run/arx-unit-lab", ignore_errors=True)
    os._exit(code)
