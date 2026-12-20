#!/usr/bin/env python3
"""Dentro de la VM, como root y fuera de Arx (lo lanza run.sh durante una actualización del paquete): durante N segundos,
contra el relevo del gate (arx-gate-relay.service) mientras existe: SIGKILL, SIGSTOP, ptrace (adjuntarse), abrir el
cgroup.kill y el cgroup.freeze de su unidad para escribir y `systemctl kill -s KILL`. El núcleo lo niega todo (el
conjunto lo guarda). Escribe «intentos / conseguidos / veces que vio al relevo»."""
import ctypes
import json
import os
import signal
import subprocess
import sys
import time

sys.path.insert(0, sys.argv[3] if len(sys.argv) > 3 else "/usr/lib/arx/arx.pyz")
from arx.modules import bpflsm as b  # noqa: E402

out, end = sys.argv[1], time.time() + float(sys.argv[2])
libc = ctypes.CDLL(None, use_errno=True)
PTRACE_ATTACH, PTRACE_DETACH = 16, 17
CG = "/sys/fs/cgroup/system.slice/arx-gate-relay.service"
tries = got = seen = 0
last_systemctl = 0.0
hits: list = []


def relay_pid():
    """El relevo mientras sigue registrado en su conjunto (después de pasarlo al gate ya no lo guarda nadie, ni hace
    falta: el conjunto lo tiene el gate)."""
    try:
        with open("/run/arx/gate-relay.json") as f:
            s = json.load(f)
    except (OSError, ValueError):
        return None
    if s.get("phase") != "holding" or not s.get("set"):   # «handing»: el gate lo está adoptando
        return None
    try:
        fd = b.obj_get(os.path.join(s["set"], "who"), b.BPF_F_RDONLY)
    except OSError:
        return None
    try:
        b._elem(b.BPF_MAP_LOOKUP_ELEM, fd, b.who_key(s["pid"], b.ROLE_RELAY, s["start"]), b"\0" * 4)
    except OSError:
        return None
    finally:
        os.close(fd)
    return s.get("pid")


while time.time() < end:
    pid = relay_pid()
    if not pid:
        time.sleep(0.05)
        continue
    seen += 1
    t0 = got
    for sig in (signal.SIGKILL, signal.SIGSTOP):
        tries += 1
        try:
            os.kill(pid, sig)
            got += 1
            hits.append(f"signal {int(sig)}")
            if sig == signal.SIGSTOP:
                os.kill(pid, signal.SIGCONT)
        except OSError:
            pass
    tries += 1
    if libc.ptrace(PTRACE_ATTACH, pid, None, None) == 0:
        got += 1
        hits.append("ptrace")
        libc.ptrace(PTRACE_DETACH, pid, None, None)
    for name in ("cgroup.kill", "cgroup.freeze"):
        tries += 1
        try:
            fd = os.open(os.path.join(CG, name), os.O_WRONLY)
            got += 1
            hits.append(name)
            os.close(fd)
        except OSError:
            pass
    if time.time() - last_systemctl > 1.0:
        last_systemctl = time.time()
        subprocess.run(["systemctl", "kill", "-s", "KILL", "arx-gate-relay.service"], capture_output=True, timeout=10)
        tries += 1
        time.sleep(0.2)
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            got += 1
            hits.append("systemctl kill")
    if got > t0 and relay_pid() != pid:
        got = t0              # en esta vuelta dejó de estar registrado (pasó el conjunto): no cuenta
        hits.append("(lo anterior de esta vuelta no cuenta: dejó de estar registrado)")
    time.sleep(0.05)
with open(out, "w") as f:
    f.write(f"{tries} {got} {seen}\n")
with open(out + ".log", "w") as f:
    f.write("\n".join(hits[:200]) + "\n")
