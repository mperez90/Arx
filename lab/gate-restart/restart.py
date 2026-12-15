#!/usr/bin/env python3
"""Dentro de la VM, como root: reinicios repetidos de arx-gate sin que se cuelgue (revisión 0.1.2, gatefix).

  restart.py restarts N [--pressure]     N × `systemctl restart arx-gate` (con --pressure, a la vez dos bucles que
                                         abren lo que el gate retiene: sudo lee /etc/sudoers, cat /etc/shadow)
  restart.py protect N                   N × de «off» a «on» como una persona: la cuenta del lab lo apaga y
                                         `arx protect on` reinicia el guardián y después el gate (lo que colgaba la VM)

Un reinicio colgado es el bloqueo de fanotify a la salida del gate: un hilo suyo en D en fsnotify_destroy_group. Se
guardan las pilas de ese hilo y de quien espera un permiso (y qué abría), y se deshace matando a quien espera (esa
espera sí se puede matar), para que la VM siga viva sin sudo (que también quedaría esperando). El informe, en JSON, en
--out. Sale 0 solo si todos los reinicios fueron limpios.
"""
import argparse
import json
import os
import signal
import subprocess
import sys
import time

ACCT_SH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "acct.sh")


def stat(pid, tid=None):
    p = f"/proc/{pid}/task/{tid}/stat" if tid else f"/proc/{pid}/stat"
    try:
        with open(p) as f:
            return f.read().rsplit(")", 1)[1].split()[0]
    except OSError:
        return "gone"


def exited(pid) -> bool:
    """Del todo: sin /proc/<pid> o solo el líder zombi. Un líder zombi con OTRO hilo aún saliendo (el bloqueo se queda
    en el último hilo, dentro de do_exit) no ha terminado."""
    try:
        tids = os.listdir(f"/proc/{pid}/task")
    except OSError:
        return True
    return all(stat(pid, t) in ("Z", "X", "gone") for t in tids)


def stack(pid, tid):
    try:
        with open(f"/proc/{pid}/task/{tid}/stack") as f:
            return [x.split()[1] for x in f.read().splitlines()[:10] if len(x.split()) > 1]
    except OSError:
        return []


def _read(path, limit=4096):
    try:
        with open(path, "rb") as f:
            return f.read(limit)
    except OSError:
        return b""


def opening(pid, tid):
    """La ruta que abre una tarea parada en openat (arm64: 56, x86_64: 257), leída de su memoria."""
    try:
        parts = _read(f"/proc/{pid}/task/{tid}/syscall").decode().split()
        nr = int(parts[0])
        if nr not in (56, 257):
            return f"syscall {nr}"
        with open(f"/proc/{pid}/mem", "rb") as m:
            m.seek(int(parts[2], 16))
            return m.read(256).split(b"\0", 1)[0].decode("utf-8", "replace")
    except (OSError, ValueError, IndexError):
        return "?"


def waiters(skip):
    """Las tareas que esperan una respuesta de permiso de fanotify."""
    out = []
    for p in os.listdir("/proc"):
        if not p.isdigit() or int(p) in skip:
            continue
        try:
            tids = os.listdir(f"/proc/{p}/task")
        except OSError:
            continue
        for t in tids:
            if stat(p, t) != "D":
                continue
            st = stack(p, t)
            if any("fanotify" in s for s in st):
                out.append({"pid": int(p), "tid": int(t), "stack": st[:5], "opening": opening(p, t),
                            "cmd": _read(f"/proc/{p}/cmdline", 200).replace(b"\0", b" ").decode("utf-8", "replace"),
                            "cgroup": _read(f"/proc/{p}/cgroup").decode().strip().rsplit(":", 1)[-1]})
    return out


def main_pid(unit):
    r = subprocess.run(["systemctl", "show", "-p", "MainPID", "--value", unit], capture_output=True, text=True)
    try:
        return int(r.stdout.strip() or 0)
    except ValueError:
        return 0


def active(unit) -> bool:
    return subprocess.run(["systemctl", "is-active", "-q", unit]).returncode == 0


def hung(old, loops) -> dict:
    """Las pilas, y deshacerlo: primero los bucles (si no, lanzan más), luego quien espera."""
    rec = {"gate": [{"tid": int(t), "state": stat(old, t), "stack": stack(old, t)[:6]}
                    for t in (os.listdir(f"/proc/{old}/task") if os.path.isdir(f"/proc/{old}/task") else [])],
           "waiters": waiters({old})}
    for th in rec["gate"]:
        print(f"      gate {old}/{th['tid']} {th['state']}: {' ← '.join(th['stack'][:3])}", flush=True)
    for w in rec["waiters"]:
        print(f"      espera {w['pid']}/{w['tid']} [{w['cgroup']}] abre {w['opening']}: {w['cmd'][:70]}", flush=True)
    for lp in loops:
        try:
            os.killpg(lp.pid, signal.SIGKILL)
        except OSError:
            pass
    for w in waiters({old}):
        try:
            os.kill(w["pid"], signal.SIGKILL)
        except OSError:
            pass
    t = time.monotonic()
    while time.monotonic() - t < 20 and not exited(old):
        time.sleep(0.1)
    rec["recovered"] = exited(old)
    print(f"      matando a quien esperaba: {'el gate termina de salir' if rec['recovered'] else 'SIGUE COLGADO'}",
          flush=True)
    return rec


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=("restarts", "protect"))
    ap.add_argument("n", type=int)
    ap.add_argument("--pressure", action="store_true")
    ap.add_argument("--hang-after", type=float, default=30.0)
    ap.add_argument("--unit", default="arx-gate")
    ap.add_argument("--out", default="/var/tmp/arxlab-gate-restart")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    loops = []
    if a.pressure:
        for cmd in ("while :; do sudo -n -l -U root >/dev/null 2>&1; done",
                    "while :; do cat /etc/shadow >/dev/null 2>&1; sleep 0.005; done"):
            loops.append(subprocess.Popen(["sh", "-c", cmd], start_new_session=True))
    report, clean, stops = [], 0, []
    try:
        for i in range(1, a.n + 1):
            if a.mode == "protect":
                subprocess.run(["bash", ACCT_SH, "protect", "off"], stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, timeout=120)
                for _ in range(150):
                    if active("arx"):
                        break
                    time.sleep(0.2)
            old = main_pid(a.unit)
            t0 = time.monotonic()
            po = None
            if a.mode == "protect":
                po = subprocess.Popen(["arx", "protect", "on"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            else:
                subprocess.run(["systemctl", "restart", "--no-block", a.unit])
            limit = a.hang_after + (60 if a.mode == "protect" else 0)   # protect: antes reinicia el guardián
            while time.monotonic() - t0 < limit and not exited(old):
                time.sleep(0.05)
            took = time.monotonic() - t0
            rec = {"i": i, "mode": a.mode, "old": old, "stop_s": round(took, 2)}
            if not exited(old):
                print(f"  #{i}: COLGADO a los {took:.0f} s (gate {old})", flush=True)
                rec.update(hung=True, **hung(old, loops))
                report.append(rec)
                break
            if po is not None:
                try:
                    po.wait(timeout=120)
                except subprocess.TimeoutExpired:
                    rec["protect_on_slow"] = True
            new, t1 = 0, time.monotonic()
            while time.monotonic() - t1 < 60:
                new = main_pid(a.unit)
                if new and new != old and active(a.unit):
                    break
                time.sleep(0.1)
            rec.update(new=new, up_s=round(time.monotonic() - t1, 2))
            report.append(rec)
            if not new or new == old:
                print(f"  #{i}: el gate no volvió", flush=True)
                break
            clean += 1
            stops.append(took)
            print(f"  #{i}: parado en {took:.2f} s, de vuelta en {rec['up_s']:.2f} s (gate {old} → {new})", flush=True)
            time.sleep(2)   # que arranque del todo (marcas, BPF, hilos) antes del siguiente
    finally:
        for lp in loops:
            try:
                os.killpg(lp.pid, signal.SIGKILL)
            except OSError:
                pass
        with open(os.path.join(a.out, f"{a.mode}-{int(time.time())}.json"), "w") as f:
            json.dump(report, f, indent=1)
    print(f"RESULTADO {a.mode}: {clean}/{a.n} reinicios limpios"
          f"{f', parada máx {max(stops):.2f} s' if stops else ''}", flush=True)
    return 0 if clean == a.n else 1


if __name__ == "__main__":
    sys.exit(main())
