"""El vigía de lab/host-watch.sh, en un proceso que lo tiene todo cargado y su registro ya abierto: mientras mira no
ejecuta ni abre nada del disco, así que sigue contando aunque el host entero se quede esperando.

Cada segundo mira si ejecutar un programa sigue terminando (lo prueba otro hilo), si los antepasados de quien lanzó el
laboratorio siguen en marcha y si hay red. Si ejecutar deja de terminar, apunta en qué punto del núcleo espera cada hilo
parado y cada hilo del gate, y lo saca de en medio (primero SIGKILL; si no, el cgroup.kill de arx.slice) para que quien
lanzó el laboratorio pueda acabar y enseñarlo.    python3 -I lab/host_watch.py DIR
"""
import os
import re
import signal
import socket
import subprocess
import sys
import threading
import time

STUCK_S = 20.0       # ejecutar /bin/true tarda más que esto: el host está esperando a alguien
NET_S = 30.0         # sin conectar con la red más que esto
CG = "/sys/fs/cgroup"
ran = [time.monotonic()]
net = [time.monotonic(), ""]


def read(path):
    try:
        with open(path, errors="replace") as f:
            return f.read()
    except OSError as e:
        return "(%s)" % e.strerror


def try_exec():
    while True:
        try:
            pid = os.posix_spawn("/bin/true", ["true"], {})
            os.waitpid(pid, 0)
            ran[0] = time.monotonic()
        except OSError as e:
            net[1] = "exec: %s" % e
        time.sleep(1)


def try_net():
    while True:
        try:
            socket.create_connection(("api.github.com", 443), 8).close()
            net[0] = time.monotonic()
        except OSError as e:
            net[1] = str(e)
        time.sleep(3)


def out(log, text):
    os.write(log, (text.rstrip("\n") + "\n").encode())


def cgroup(pid):
    m = re.search(r"^0::(/\S*)", read("/proc/%s/cgroup" % pid), re.M)
    return m.group(1) if m else ""


def pids():
    return [int(p) for p in os.listdir("/proc") if p.isdigit()]


def arx():
    return [p for p in pids() if "/arx.slice" in cgroup(p) or "/arx-gate" in cgroup(p) or "/arx.service" in cgroup(p)]


def threads(log):
    """Los hilos del gate y los de quien espera en el núcleo, con su pila y su llamada."""
    ours = set(arx())
    for pid in pids():
        for tid in sorted(os.listdir("/proc/%d/task" % pid)) if os.path.isdir("/proc/%d/task" % pid) else ():
            base = "/proc/%d/task/%s" % (pid, tid)
            stat = read(base + "/stat").rpartition(")")[2].split()
            stack = read(base + "/stack")
            if not stat or not (pid in ours or stat[0] == "D" or "fanotify" in stack):
                continue
            calls = " < ".join(re.findall(r"\] (?:\? )?([\w.]+)\+", stack)[:9])
            out(log, "  %d/%s %s [%s] llamada %s\n      %s" % (
                pid, tid, read(base + "/comm").strip(), stat[0], " ".join(read(base + "/syscall").split()[:3]), calls))


def rescue(log):
    for pid in arx():
        if "/arx-gate" not in cgroup(pid):
            continue
        try:
            os.kill(pid, signal.SIGKILL)
            out(log, "  SIGKILL al gate %d" % pid)
        except OSError as e:
            out(log, "  SIGKILL al gate %d: %s" % (pid, e.strerror))
    time.sleep(3)
    for where in ("arx.slice", "system.slice/arx-gate.service") if time.monotonic() - ran[0] > STUCK_S else ():
        try:
            with open("%s/%s/cgroup.kill" % (CG, where), "w") as f:
                f.write("1")
            out(log, "  cgroup.kill de %s" % where)
        except OSError as e:
            out(log, "  cgroup.kill de %s: %s" % (where, e.strerror))


def frozen(cg, thaw=False):
    got = []
    while cg and cg != "/":
        if read(CG + cg + "/cgroup.freeze").strip() == "1":
            got.append(cg)
            if thaw:
                try:
                    with open(CG + cg + "/cgroup.freeze", "w") as f:
                        f.write("0")
                except OSError:
                    pass
        cg = os.path.dirname(cg)
    return got


def details(log, since):
    for cmd in ("tail -n 12 /var/lib/arx/incidents.jsonl | cut -c1-3000",
                "ps -eo pid,ppid,stat,user,comm,args --forest | cut -c1-180 | tail -n 70",
                "nft list table inet arx | head -60", "dmesg -T | tail -n 15",
                "journalctl -u arx -u arx-gate --since @%d -o short-precise -n 60 --no-pager | cut -c1-260" % since):
        try:
            r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=20, errors="replace")
            out(log, r.stdout)
        except subprocess.TimeoutExpired:
            out(log, "  (no contestó: %s)" % cmd[:40])


def main():
    where, since, n = sys.argv[1], int(time.time()), 0
    log = os.open(where + "/watch.log", os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    who = {int(p): read("/proc/%s/comm" % p).strip() for p in read(where + "/pids").split()}
    subprocess.run(["true"], check=True)       # todo lo que usa, ya cargado
    for f in (try_exec, try_net):
        threading.Thread(target=f, daemon=True).start()
    while True:
        time.sleep(1)
        now, why, stuck = time.monotonic(), [], False
        if now - ran[0] > STUCK_S:
            stuck = True
            why.append("ejecutar un programa lleva %d s sin terminar" % (now - ran[0]))
        for p, comm in list(who.items()):
            if not os.path.isdir("/proc/%d" % p):
                del who[p]
                if comm.startswith("Runner.") or comm == "hosted-compute-":   # los demás acaban con su paso
                    why.append("%s (%d) ya no está" % (comm, p))
                continue
            if read("/proc/%d/stat" % p).rpartition(")")[2].split()[:1] == ["T"]:
                why.append("%s (%d) parado" % (comm, p))
            why += ["%s congelado" % c for c in frozen(cgroup(p))]
        if now - net[0] > NET_S and not stuck:
            why.append("sin red: " + net[1])
        if not why:
            continue
        n += 1
        if n <= 20:
            out(log, "══ %s %s" % (time.strftime("%T"), "; ".join(why)))
        if stuck:
            if n <= 3:
                threads(log)
            rescue(log)
            time.sleep(5)
            out(log, "  después: ejecutar %s" % ("vuelve a terminar" if time.monotonic() - ran[0] < STUCK_S else "sigue sin terminar"))
        if n <= 3:
            details(log, since)
        for p in who:
            frozen(cgroup(p), thaw=True)
            try:
                os.kill(p, signal.SIGCONT)
            except OSError:
                pass
        if any(w.startswith("sin red") for w in why):
            subprocess.run(["nft", "delete", "table", "inet", "arx"], capture_output=True, timeout=20)
            net[0] = time.monotonic()


if __name__ == "__main__":
    main()
