#!/usr/bin/env python3
"""Lab 0.1.2 · límites (L4-7 y L4-8): un FUSE de usuario con allow_other que no contesta, contra Arx, en un núcleo real.

Necesita root y /dev/fuse (una VM desechable: no toca nada fuera de un directorio temporal propio). Un demonio FUSE
mínimo escrito aquí mismo (protocolo del núcleo, sin libfuse) contesta el INIT y después NUNCA contesta nada: cualquier
`stat`, búsqueda de nombre u `open` dentro se queda esperando. Se monta como lo montaría un usuario con
`user_allow_other` (user_id=1000, allow_other), y se comprueba:

  A. el peligro es real: un `stat` dentro se queda colgado (un proceso aparte, que luego muere con SIGKILL);
  B. lo que Arx lee como root no entra: safepath (estricto y no estricto, también por un enlace del usuario hacia su
     FUSE), procid, el análisis estático, un enlace mágico /proc/self/fd/N, contestan al momento «no»/«desconocido»;
  C. fusefence ve el montaje (de quién es, allow_other) y el guardián lo avisaría;
  D. hangguard ve un hilo atrapado en el FUSE, aborta esa conexión (fusectl) y el hilo vuelve con ENOTCONN.

Uso:  sudo python3 lab/lim-varios/fuse_lab.py /ruta/al/repo
Debe salir:  ── N pasan, 0 fallan
"""
import ctypes
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import time

REPO = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(REPO, "src"))
os.environ.setdefault("ARX_LANG", "es")
WORK = tempfile.mkdtemp(prefix="arx-fuse-lab-")
os.environ["ARX_STATE_DIR"] = os.path.join(WORK, "state")
os.environ["ARX_CONFIG_DIR"] = os.path.join(WORK, "conf")
os.makedirs(os.environ["ARX_STATE_DIR"], exist_ok=True)

FUSE_INIT, FUSE_INTERRUPT = 26, 36
IN_HDR = struct.Struct("<IIQQIIIHH")
OUT_HDR = struct.Struct("<IiQ")
results = []


def check(name, ok, extra=""):
    results.append(bool(ok))
    print(("  ✓ " if ok else "  ✗ ") + name + (f"  ({extra})" if extra else ""), flush=True)


def daemon(fd: int, stop: threading.Event):
    """Contesta INIT y nada más (lo demás se lee y se queda sin respuesta para siempre)."""
    while not stop.is_set():
        try:
            buf = os.read(fd, 1 << 20)
        except OSError:
            return
        if len(buf) < IN_HDR.size:
            continue
        _ln, opcode, unique, _node, _uid, _gid, _pid, _ext, _pad = IN_HDR.unpack_from(buf)
        if opcode == FUSE_INIT:
            major, minor, readahead, _flags = struct.unpack_from("<IIII", buf, IN_HDR.size)
            body = struct.pack("<IIIIHHIIHHII", 7, 31, readahead, 0, 16, 12, 65536, 1, 0, 0, 0, 0) + bytes(24)
            os.write(fd, OUT_HDR.pack(OUT_HDR.size + len(body), 0, unique) + body)
        # el resto: sin respuesta (también los FUSE_INTERRUPT)


def mount_hang(point: str) -> tuple[int, threading.Event]:
    fd = os.open("/dev/fuse", os.O_RDWR)
    libc = ctypes.CDLL(None, use_errno=True)
    opts = f"fd={fd},rootmode=40000,user_id=1000,group_id=1000,allow_other".encode()
    if libc.mount(b"hangfs", point.encode(), b"fuse.hangfs", 0, opts) != 0:
        raise OSError(ctypes.get_errno(), "mount")
    stop = threading.Event()
    threading.Thread(target=daemon, args=(fd, stop), daemon=True, name="lab-fuse-daemon").start()
    time.sleep(0.3)
    return fd, stop


def quick(fn, limit=2.0):
    """(resultado, segundos) de fn en un hilo; si no vuelve en `limit`, ("colgado", limit)."""
    out = {}
    t = threading.Thread(target=lambda: out.update(r=fn()), daemon=True)
    t0 = time.monotonic()
    t.start()
    t.join(limit)
    return (out.get("r") if not t.is_alive() else "colgado"), time.monotonic() - t0


def main() -> int:
    if os.geteuid() != 0 or not os.path.exists("/dev/fuse"):
        print("necesita root y /dev/fuse")
        return 2
    from arx.modules import fusefence, hangguard, procid, safepath, sandbox
    point = os.path.join(WORK, "m")
    home = os.path.join(WORK, "home")
    os.makedirs(point)
    os.makedirs(home)
    fd, stop = mount_hang(point)
    try:
        print("A · el peligro es real")
        p = subprocess.Popen([sys.executable, "-c", f"import os; os.stat({point + '/x'!r})"])
        try:
            p.wait(3)
            check("un stat dentro del FUSE se queda esperando", False, "volvió")
        except subprocess.TimeoutExpired:
            check("un stat dentro del FUSE se queda esperando", True)
            p.kill()
            try:
                p.wait(3)
                check("ni SIGKILL lo saca (la petición ya la leyó el demonio: espera no interrumpible)", False,
                      "murió")
            except subprocess.TimeoutExpired:
                check("ni SIGKILL lo saca (la petición ya la leyó el demonio: espera no interrumpible)", True)

        print("B · lo que Arx lee como root no entra")
        fusefence.invalidate()
        for name, fn in (
                ("safepath.open_regular (estricto)", lambda: safepath.open_regular(point + "/x")),
                ("safepath.open_regular (no estricto)", lambda: safepath.open_regular(point + "/x", strict=False)),
                ("safepath.open_parent", lambda: safepath.open_parent(point + "/d/x")),
                ("procid.trusted_file", lambda: procid.trusted_file(point + "/x")),
        ):
            r, dt = quick(fn)
            check(f"{name}: no, al momento", r is None, f"{dt * 1000:.0f} ms")
        os.symlink(point, os.path.join(home, ".config"))   # un enlace del usuario hacia su FUSE
        r, dt = quick(lambda: safepath.open_regular(os.path.join(home, ".config", "x"), strict=False))
        check("un enlace del usuario hacia su FUSE no se cruza", r is None, f"{dt * 1000:.0f} ms")
        r, dt = quick(lambda: sandbox.analyze(point + "/x"))
        check("el análisis estático: «desconocido», sin leer", isinstance(r, dict) and r.get("verdict") == "unknown",
              f"{dt * 1000:.0f} ms")
        pfd = os.open(point, getattr(os, "O_PATH"))   # O_PATH de la raíz del montaje: no pregunta al demonio
        r, dt = quick(lambda: safepath.open_source(f"/proc/self/fd/{pfd}"))
        check("un enlace mágico a un descriptor en el FUSE: no se abre (por su mnt_id)", r is None, f"{dt * 1000:.0f} ms")
        os.close(pfd)

        print("C · fusefence lo ve")
        mounts = [m for m in fusefence.untrusted_mounts() if m["point"] == point]
        check("montaje de uid 1000 con allow_other", bool(mounts) and fusefence.owner_of(mounts[0]) == 1000)
        check("el guardián lo avisaría", any(f["kind"] == "fuse_user_mount" for f in fusefence.findings()))

        print("D · hangguard saca al hilo atrapado")
        caught = {}

        def victim():
            try:
                os.stat(point + "/y")
                caught["r"] = "volvió sin error"
            except OSError as e:
                caught["r"] = e.errno

        t = threading.Thread(target=victim, name="lab-victim", daemon=True)
        t.start()
        hangguard.HANG_S = 2.0
        hangguard.LEDGER = os.path.join(WORK, "hung.json")
        found = []
        for _ in range(8):
            found += [f for f in hangguard.scan() if f["target"]["thread"] == "lab-victim"]
            if found:
                break
            time.sleep(1)
        check("detecta el hilo esperando al FUSE", bool(found), found[0]["target"]["wait"] if found else "")
        check("y aborta esa conexión", bool(found) and found[0]["target"]["aborted"])
        t.join(5)
        import errno
        check("el hilo vuelve (ENOTCONN)", not t.is_alive() and caught.get("r") == errno.ENOTCONN, str(caught.get("r")))
        check("el montaje queda fuera para Arx", fusefence.risky(point + "/z") is not None)
        try:
            p.wait(5)
            check("y el proceso de A, imposible de matar, por fin muere (al abortar la conexión)", True)
        except subprocess.TimeoutExpired:
            check("y el proceso de A, imposible de matar, por fin muere (al abortar la conexión)", False)
    finally:
        stop.set()
        libc = ctypes.CDLL(None, use_errno=True)
        libc.umount2(point.encode(), 2)   # MNT_DETACH
        os.close(fd)
        shutil.rmtree(WORK, ignore_errors=True)
    ok, bad = sum(results), len(results) - sum(results)
    print(f"── {ok} pasan, {bad} fallan")
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
