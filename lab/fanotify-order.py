#!/usr/bin/env python3
"""Lab (como root, en un Linux con fanotify de permiso): por qué el gate abre su grupo de PERMISO el último.

Revisión 0.1.2, gatefix. Un proceso con un grupo de permiso y otro de notificación con marca de sistema de ficheros
muere con un permiso sin contestar (alguien abrió un fichero marcado y espera). El núcleo suelta los descriptores del
proceso del número más alto al más bajo, y soltar un grupo espera (fsnotify_destroy_group) a cada tarea que aguarda un
permiso con una marca suya fijada. Si el de permiso se suelta el último, esa espera no termina nunca: el proceso queda en
D y quien abrió el fichero también (así se colgaba arx-gate con `arx protect on`).

  1. el núcleo: permiso con el número más bajo → bloqueo (se deshace matando a quien espera, que sí se puede matar);
     permiso con el más alto → sale al momento y la apertura pasa;
  2. Arx: los grupos los abre `gate.Gate.open()` de este árbol y se marcan como los marca el gate (datos con marca de
     sistema de ficheros en el de notificación, el fichero en el de permiso). Muere con SIGKILL, y con SIGTERM pasando
     por su manejador (Gate.release): siempre sale limpio y la apertura pendiente pasa;
  3. la actualización desde un gate anterior a 0.1.2 (packaging/gate-rescue.py, el que ejecutan el preinst y el %pre):
     A) con una copia de su grupo de permiso (pidfd_getfd) contesta por él lo que espera en la cola y también lo que
     leyó sin contestar: sale limpio y la apertura pasa; B) sin esa copia (EPERM con la autoprotección de 0.1.1.1),
     mata solo a quien lo retiene en fsnotify_destroy_group y lo anota: sale; y B nunca mata a quien espera a OTRO
     producto con grupo de permiso que tarda en contestar (aunque fije la marca del gate viejo mientras tanto),
     tampoco si el /proc de ese producto no se puede leer.

Todo en un tmpfs propio (/mnt/arx-fanotify-order) que se desmonta al acabar.
  sudo python3 lab/fanotify-order.py
"""
import ctypes
import os
import signal
import struct
import subprocess
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
os.environ.setdefault("ARX_LANG", "es")

MNT = "/mnt/arx-fanotify-order"
FAN_CLASS_CONTENT, FAN_CLASS_NOTIF, FAN_CLOEXEC = 0x4, 0x0, 0x1
FAN_OPEN_PERM, FAN_CLOSE_WRITE = 0x00010000, 0x8
FAN_MARK_ADD, FAN_MARK_FILESYSTEM = 0x1, 0x100
AT_FDCWD = -100
PASS = FAIL = 0


def check(name: str, ok: bool) -> None:
    global PASS, FAIL
    print(f"  {'✓' if ok else '✗'} {name}", flush=True)
    if ok:
        PASS += 1
    else:
        FAIL += 1


def libc():
    lc = ctypes.CDLL(None, use_errno=True)
    lc.fanotify_init.argtypes = [ctypes.c_uint, ctypes.c_uint]
    lc.fanotify_mark.argtypes = [ctypes.c_int, ctypes.c_uint, ctypes.c_uint64, ctypes.c_int, ctypes.c_char_p]
    return lc


def raw_listener(order: str, ready: int, read_one: bool = False) -> None:
    lc = libc()
    groups = []
    for kind in (("perm", "notif") if order == "low" else ("notif", "perm")):
        groups.append((kind, lc.fanotify_init((FAN_CLASS_CONTENT if kind == "perm" else FAN_CLASS_NOTIF) | FAN_CLOEXEC,
                                              os.O_RDONLY)))
    g = dict(groups)
    assert min(g.values()) >= 0, ctypes.get_errno()
    assert lc.fanotify_mark(g["notif"], FAN_MARK_ADD | FAN_MARK_FILESYSTEM, FAN_CLOSE_WRITE, AT_FDCWD,
                            MNT.encode()) == 0
    assert lc.fanotify_mark(g["perm"], FAN_MARK_ADD, FAN_OPEN_PERM, AT_FDCWD, (MNT + "/secret").encode()) == 0
    os.write(ready, f"{g['perm']} {g['notif']}\n".encode())
    if read_one:         # lo lee y no lo contesta (un gate que muere a mitad de decidir)
        os.read(g["perm"], 4096)
    while True:          # no contesta nunca: así muere un gate con un permiso pendiente
        time.sleep(3600)


def arx_listener(handler: bool, ready: int) -> None:
    from arx.modules import gate
    g = gate.Gate({}, mode="observe")
    g.open()
    assert g.libc.fanotify_mark(g.bait_fd, gate.FAN_MARK_FILESYSTEM_ADD, gate.FAN_CLOSE_WRITE, AT_FDCWD,
                                MNT.encode()) == 0
    assert g.libc.fanotify_mark(g.fd, gate.FAN_MARK_ADD, gate.FAN_OPEN_PERM, AT_FDCWD, (MNT + "/secret").encode()) == 0
    if handler:
        gate._stop_on_signals(g)
    os.write(ready, f"{g.fd} {g.bait_fd}\n".encode())
    if handler:     # como run_service: el bucle no contesta (está «ocupado») hasta que le piden parar
        while not g.stop.wait(0.2):
            pass
        g.release()
        os._exit(0)
    while True:
        time.sleep(3600)


def state(pid: int) -> str:
    """El de la última tarea viva: un líder zombi con otro hilo aún saliendo no ha terminado."""
    try:
        tids = os.listdir(f"/proc/{pid}/task")
    except OSError:
        return "gone"
    out = "Z"
    for t in tids:
        try:
            with open(f"/proc/{pid}/task/{t}/stat") as f:
                s = f.read().rsplit(")", 1)[1].split()[0]
        except OSError:
            continue
        if s not in ("Z", "X"):
            out = s
    return out


def stack(pid: int) -> str:
    lines = []
    for t in os.listdir(f"/proc/{pid}/task") if os.path.isdir(f"/proc/{pid}/task") else []:
        try:
            with open(f"/proc/{pid}/task/{t}/stack") as f:
                top = [x.split()[1] for x in f.read().splitlines()[:2] if len(x.split()) > 1]
            lines.append(f"{t}: {' ← '.join(top)}")
        except OSError:
            continue
    return "; ".join(lines)


def run(name: str, listener, sig: int) -> tuple[bool, bool]:
    """(¿salió solo?, ¿pasó la apertura?)."""
    r, w = os.pipe()
    lp = os.fork()
    if lp == 0:
        os.close(r)
        try:
            listener(w)
        finally:
            os._exit(1)
    os.close(w)
    fds = os.read(r, 64).decode().split()
    os.close(r)
    op = os.fork()
    if op == 0:
        try:
            os.close(os.open(MNT + "/secret", os.O_RDONLY))
            os._exit(0)
        except OSError:
            os._exit(2)
    time.sleep(0.5)
    waiting = state(op) == "D"
    os.kill(lp, sig)
    t0 = time.monotonic()
    while time.monotonic() - t0 < 5 and state(lp) not in ("Z", "gone"):
        time.sleep(0.05)
    clean = state(lp) in ("Z", "gone")
    took = time.monotonic() - t0
    detail = ""
    if not clean:
        detail = f" · colgado: {stack(lp)}"
        os.kill(op, signal.SIGKILL)   # la espera del que abre se puede matar: eso suelta al proceso colgado
        t1 = time.monotonic()
        while time.monotonic() - t1 < 10 and state(lp) not in ("Z", "gone"):
            time.sleep(0.05)
        detail += " · liberado al matar al que esperaba" if state(lp) in ("Z", "gone") else " · SIGUE COLGADO"
    _, st = os.waitpid(op, 0)
    os.waitpid(lp, 0)
    passed = os.WIFEXITED(st) and os.WEXITSTATUS(st) == 0
    print(f"    {name}: grupos (permiso, notificación) = ({fds[0]}, {fds[1]}); esperaba: {waiting}; "
          f"{signal.Signals(sig).name} → {'sale' if clean else 'NO sale'} en {took:.2f} s; apertura "
          f"{'pasa' if passed else 'no pasa'}{detail}", flush=True)
    return clean, passed


def _rescue_module():
    import importlib.util
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "packaging", "gate-rescue.py")
    spec = importlib.util.spec_from_file_location("gate_rescue", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.LOG = "/nonexistent/arx-lab/gate-upgrade.jsonl"   # el lab no escribe en /var/lib/arx
    return mod


def other_product(ready: int, delay: float = 4.0) -> None:
    """Otro producto con grupo de permiso (como fapolicyd o un antivirus en acceso) que contesta tarde."""
    lc = libc()
    g = lc.fanotify_init(FAN_CLASS_CONTENT | FAN_CLOEXEC, os.O_RDONLY)
    assert g >= 0 and lc.fanotify_mark(g, FAN_MARK_ADD, FAN_OPEN_PERM, AT_FDCWD, (MNT + "/other").encode()) == 0
    os.write(ready, b"ok\n")
    ev, resp = struct.Struct("=IBBHQii"), struct.Struct("=iI")
    while True:
        data = os.read(g, 4096)
        time.sleep(delay)
        off = 0
        while off + ev.size <= len(data):
            length, _v, _r, _m, _mask, efd, _pid = ev.unpack_from(data, off)
            off += length
            if efd >= 0:
                os.write(g, resp.pack(efd, 1))
                os.close(efd)


def rescue_run(name: str, read_one: bool, use_getfd: bool, target: str = "secret", hide_other: bool = False,
               other_ns: bool = False) -> dict:
    """Un gate «viejo» (permiso en el número más bajo) con una apertura esperando; se para con gate-rescue.rescue.
    Con target «other», quien espera lo hace a otro producto (que contesta a los 4 s), no al gate."""
    gr = _rescue_module()
    prod = None
    if target == "other":
        r0, w0 = os.pipe()
        prod = os.fork()
        if prod == 0:
            os.close(r0)
            try:
                other_product(w0)
            finally:
                os._exit(1)
        os.close(w0)
        os.read(r0, 8)
        os.close(r0)
    r, w = os.pipe()
    lp = os.fork()
    if lp == 0:
        os.close(r)
        try:
            raw_listener("low", w, read_one=read_one)
        finally:
            os._exit(1)
    os.close(w)
    os.read(r, 64)
    os.close(r)
    op = os.fork()
    if op == 0:
        try:
            path = MNT + "/" + target
            if other_ns:
                # su propio espacio de montajes, donde «secret» es en realidad el fichero del otro producto: resuelta
                # desde aquí, la ruta sería la del gate; resuelta como la ve él, la del otro producto
                lc = libc()
                os.unshare(os.CLONE_NEWNS)
                lc.mount(None, b"/", None, 0x4000 | 0x40000, None)          # MS_REC | MS_PRIVATE
                if lc.mount((MNT + "/other").encode(), (MNT + "/secret").encode(), None, 0x1000, None) != 0:  # MS_BIND
                    os._exit(3)
                path = MNT + "/secret"
            os.close(os.open(path, os.O_RDONLY))
            os._exit(0)
        except OSError:
            os._exit(2)
    time.sleep(0.5)
    waiting = state(op) == "D"
    if hide_other and prod is not None:
        # el /proc del otro producto, ilegible para este proceso (una LSM, deny_ptrace): como EACCES al leerlo
        real = gr.fanotify_groups

        def hidden(pid):
            if pid == prod:
                raise gr.Unknown("/proc/%d/fd: Permission denied (lab)" % pid)
            return real(pid)
        gr.fanotify_groups = hidden
    t0 = time.monotonic()
    res = gr.rescue(lp, lambda: os.kill(lp, signal.SIGTERM), use_getfd=use_getfd, exit_s=20, stuck_s=1.0)
    took = time.monotonic() - t0
    if not res["exited"]:            # que el lab no deje nada colgado
        os.kill(op, signal.SIGKILL)
    _, st = os.waitpid(op, 0)
    os.waitpid(lp, 0)
    if prod is not None:
        os.kill(prod, signal.SIGKILL)
        os.waitpid(prod, 0)
    res.update(waiting=waiting, passed=os.WIFEXITED(st) and os.WEXITSTATUS(st) == 0,
               opener_killed=os.WIFSIGNALED(st) and os.WTERMSIG(st) == signal.SIGKILL, opener=op)
    print(f"    {name}: esperaba: {waiting}; vía {res['how']}"
          f"{' (pidfd_getfd: errno ' + str(res.get('getfd_errno')) + ')' if res.get('getfd_errno') else ''}; "
          f"sale: {res['exited']} en {took:.2f} s; permitidos: {res['allowed']}; matados: "
          f"{[k['pid'] for k in res['killed']]}; respetados: {res.get('spared', 0)}; apertura "
          f"{'pasa' if res['passed'] else 'no pasa'}", flush=True)
    return res


def main() -> int:
    if os.geteuid() != 0:
        print("como root")
        return 2
    os.makedirs(MNT, exist_ok=True)
    subprocess.run(["mount", "-t", "tmpfs", "-o", "size=4m,mode=0700", "arx-fanotify-order", MNT], check=True)
    try:
        for name in ("secret", "other"):
            with open(MNT + "/" + name, "w") as f:
                f.write("x")
        print("\n▸ el núcleo suelta del descriptor más alto al más bajo")
        clean, _ = run("permiso abajo", lambda w: raw_listener("low", w), signal.SIGKILL)
        check("con el permiso en el número más bajo, la salida se bloquea (lo que le pasaba al gate)", not clean)
        clean, passed = run("permiso arriba", lambda w: raw_listener("high", w), signal.SIGKILL)
        check("con el permiso en el número más alto, sale al momento y la apertura pasa", clean and passed)
        print("\n▸ los grupos del gate de este árbol (gate.Gate.open)")
        for sig in (signal.SIGKILL, signal.SIGTERM):
            clean, passed = run(f"Gate, sin manejador, {signal.Signals(sig).name}",
                                lambda w: arx_listener(False, w), sig)
            check(f"muere con {signal.Signals(sig).name} y un permiso pendiente: sale limpio, la apertura pasa",
                  clean and passed)
        clean, passed = run("Gate con su manejador de SIGTERM (Gate.release)", lambda w: arx_listener(True, w),
                            signal.SIGTERM)
        check("SIGTERM: contesta lo pendiente y suelta los grupos en orden", clean and passed)
        print("\n▸ actualizar desde un gate anterior a 0.1.2 (packaging/gate-rescue.py, preinst y %pre)")
        res = rescue_run("A, apertura en cola", read_one=False, use_getfd=True)
        check("A: contesta por el gate viejo; sale limpio, la apertura pasa y no se mata a nadie",
              res["waiting"] and res["how"] == "A" and res["exited"] and res["passed"] and not res["killed"])
        res = rescue_run("A, apertura leída y sin contestar", read_one=True, use_getfd=True)
        check("A: también lo que el gate leyó y no contestó (por número de descriptor)",
              res["waiting"] and res["how"] == "A" and res["exited"] and res["passed"] and not res["killed"])
        res = rescue_run("B, sin copia del grupo", read_one=False, use_getfd=False)
        check("B: mata solo a quien lo retiene (y lo anota) y el gate viejo sale",
              res["waiting"] and res["how"] == "B" and res["exited"] and res["opener_killed"]
              and [k["pid"] for k in res["killed"]] == [res["opener"]])
        res = rescue_run("B, quien espera a otro producto (4 s)", read_one=False, use_getfd=False, target="other")
        check("B: a quien espera a otro producto no lo toca; el gate viejo sale cuando ese contesta",
              res["waiting"] and res["how"] == "B" and res["exited"] and res["passed"] and not res["killed"]
              and res.get("spared", 0) >= 1)
        res = rescue_run("B, otro producto con su /proc ilegible", read_one=False, use_getfd=False, target="other",
                         hide_other=True)
        check("B: con el /proc del otro producto ilegible, «no se sabe» (nunca «no hay otro»): no lo toca",
              res["waiting"] and res["how"] == "B" and res["exited"] and res["passed"] and not res["killed"])
        res = rescue_run("B, en otro espacio de montajes la ruta del gate es el fichero del otro producto",
                         read_one=False, use_getfd=False, target="other", other_ns=True)
        check("B: la ruta se resuelve como la ve quien espera (sus montajes): no lo toca",
              res["waiting"] and res["how"] == "B" and res["exited"] and res["passed"] and not res["killed"])
    finally:
        subprocess.run(["umount", "-l", MNT])
        try:
            os.rmdir(MNT)
        except OSError:
            pass
    print(f"\nfanotify-order: {PASS} ok, {FAIL} fallos")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
