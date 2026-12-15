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
  E. (revisión L4) nombres de montaje con espacio, salto de línea y «\\134»; un enlace simbólico o un enlace mágico hacia
     el FUSE: el análisis estático, admins, la huella de la IA y el trabajador contestan al momento sin entrar.
  F. (revisión L4) un hilo que entró por un ENLACE (o un enlace mágico) se atribuye al FUSE por su descriptor, no por
     el texto de la ruta, y se aborta.
  G. (revisión L4) un FUSE de root que no contesta: el trabajador desechable se tira a su plazo y el montaje queda fuera;
     un hilo de Arx atrapado ahí no se aborta enseguida (es de root), pero sí pasado ROOT_FUSE_ABORT_S.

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


def mount_hang(point: str, uid: int = 1000) -> tuple[int, threading.Event]:
    fd = os.open("/dev/fuse", os.O_RDWR)
    libc = ctypes.CDLL(None, use_errno=True)
    opts = f"fd={fd},rootmode=40000,user_id={uid},group_id={uid},allow_other".encode()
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


MOUNTED: list[str] = []


def fresh(name: str, uid: int = 1000) -> str:
    point = os.path.join(WORK, name)
    os.makedirs(point)
    mount_hang(point, uid)
    MOUNTED.append(point)
    from arx.modules import fusefence
    fusefence.invalidate()
    return point


def caught_by_hangguard(fn, thread: str, want_abort: bool = True, tries: int = 8):
    """Lanza fn en un hilo con ese nombre y espera a que hangguard lo vea; (hallazgo, hilo, resultado)."""
    from arx.modules import hangguard
    out = {}

    def run():
        try:
            fn()
            out["r"] = "volvió"
        except OSError as e:
            out["r"] = e.errno
    t = threading.Thread(target=run, name=thread, daemon=True)
    t.start()
    found = []
    for _ in range(tries):
        found += [f for f in hangguard.scan() if f["target"]["thread"] == thread]
        if found and (found[-1]["target"]["aborted"] or not want_abort):
            break
        time.sleep(1)
    return (found[-1] if found else None), t, out


def review_cases() -> None:
    import errno
    from arx.ai import fingerprint
    from arx.modules import admins, fsworker, fusefence, hangguard, sandbox
    hangguard.HANG_S = 2.0
    hangguard.LEDGER = os.path.join(WORK, "hung.json")

    print("E · nombres raros, enlaces y enlaces mágicos hacia el FUSE")
    weird = fresh("con espacio\ny\\134barra")
    check("nombre con espacio, salto de línea y «\\134» literal: fusefence lo ve", fusefence.risky(weird + "/x") is not None)
    lnk = os.path.join(WORK, "evil-link")
    os.symlink(weird + "/payload", lnk)
    for name, fn, want in (
            ("sandbox.analyze por el enlace: «desconocido»", lambda: sandbox.analyze(lnk).get("verdict"), "unknown"),
            ("admins: lo de un FUSE de usuario cuenta como reescribible", lambda: admins._others_can_write(lnk), True),
            ("huella de la IA por el enlace: sin huella", lambda: fingerprint._hash_path(lnk, True), None),
            ("trabajador: stat por el enlace, «no se sabe»", lambda: fsworker.stat(lnk), None),
    ):
        r, dt = quick(fn, 3.0)
        check(f"{name}, al momento", r == want, f"{r!r} {dt * 1000:.0f} ms")
    pfd = os.open(weird, getattr(os, "O_PATH"))
    magic = f"/proc/{os.getpid()}/fd/{pfd}"
    r, dt = quick(lambda: fusefence.safe_open(magic), 3.0)
    check("enlace mágico /proc/<pid>/fd/N hacia el FUSE: safe_open no lo abre", r is None, f"{dt * 1000:.0f} ms")
    r, dt = quick(lambda: fsworker.sample(magic, 64, 64), 3.0)
    check("ni el trabajador", r is None, f"{dt * 1000:.0f} ms")

    print("F · el hilo que entró por un enlace se atribuye al FUSE y se aborta")
    via = fresh("via-link")
    lnk2 = os.path.join(WORK, "enlace")
    os.symlink(via, lnk2)
    f, t, out = caught_by_hangguard(lambda: os.stat(lnk2 + "/x"), "lab-link")
    check("detectado y atribuido al montaje del FUSE (no al de la ruta del enlace)",
          bool(f) and f["target"]["mount"] == via, f["target"]["mount"] if f else "no detectado")
    check("abortado y el hilo vuelve", bool(f) and f["target"]["aborted"] and (t.join(5) or not t.is_alive())
          and out.get("r") in (errno.ENOTCONN, errno.ECONNABORTED), str(out.get("r")))
    via2 = fresh("via-magic")
    pfd2 = os.open(via2, getattr(os, "O_PATH"))
    magic2 = f"/proc/{os.getpid()}/fd/{pfd2}"
    f, t, out = caught_by_hangguard(lambda: os.open(magic2 + "/x", os.O_RDONLY), "lab-magic")
    check("por un enlace mágico: atribuido al FUSE", bool(f) and f["target"]["mount"] == via2,
          f["target"]["mount"] if f else "no detectado")
    check("y abortado", bool(f) and f["target"]["aborted"] and (t.join(5) or not t.is_alive()), str(out.get("r")))

    print("G · un FUSE de root que no contesta")
    rootfs = fresh("rootfs", uid=0)
    check("un FUSE de root es de fiar para fusefence (no se esquiva)", fusefence.risky(rootfs + "/x") is None)
    fsworker.DEADLINE_S = 2.0
    t0 = time.monotonic()
    r = fsworker.call({"op": "stat", "path": rootfs + "/x"}, deadline_s=2.0)
    check("el trabajador se tira a su plazo («no se sabe»)", r is None and time.monotonic() - t0 < 4,
          f"{time.monotonic() - t0:.1f} s")
    check("y ese montaje queda fuera para Arx", fusefence.risky(rootfs + "/y") is not None)
    check("se dijo en el acto (hangguard lo apuntó)", any(e["target"]["wait"] == "worker" for e in hangguard._events))
    rootfs2 = fresh("rootfs2", uid=0)
    hangguard.ROOT_FUSE_ABORT_S = 3600.0
    f, t, out = caught_by_hangguard(lambda: os.stat(rootfs2 + "/x"), "lab-root", want_abort=False, tries=4)
    check("un hilo atrapado en el FUSE de root: detectado, sin abortar enseguida",
          bool(f) and f["target"]["mount"] == rootfs2 and not f["target"]["aborted"])
    hangguard.ROOT_FUSE_ABORT_S = 2.0
    found = []
    for _ in range(6):
        found += [x for x in hangguard.scan() if x["target"]["thread"] == "lab-root" and x["target"]["aborted"]]
        if found:
            break
        time.sleep(1)
    t.join(5)
    check("pasado ROOT_FUSE_ABORT_S, se aborta y el hilo vuelve", bool(found) and not t.is_alive(), str(out.get("r")))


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
        review_cases()
    finally:
        stop.set()
        libc = ctypes.CDLL(None, use_errno=True)
        libc.umount2(point.encode(), 2)   # MNT_DETACH
        os.close(fd)
        for c in os.listdir("/sys/fs/fuse/connections"):   # lo que quede de E-G
            try:
                with open(f"/sys/fs/fuse/connections/{c}/abort", "w") as f:
                    f.write("1")
            except OSError:
                pass
        for m in MOUNTED:
            libc.umount2(m.encode(), 2)
        shutil.rmtree(WORK, ignore_errors=True)
    ok, bad = sum(results), len(results) - sum(results)
    print(f"── {ok} pasan, {bad} fallan")
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
