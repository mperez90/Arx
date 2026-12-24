"""Arx · gateexit: cómo acabó el gate anterior, según el diario de systemd.

El guardián ve que el gate que contesta es otro y pregunta aquí por el que se fue: si acabó por su cuenta, porque dejó de
latir, por falta de memoria o por una señal fuera de una parada pedida a systemd. Lo último se avisa como crítico, con los últimos
intentos sobre los procesos de Arx que negó el núcleo.

Solo cuentan las entradas que escribió systemd (_PID=1), entre el arranque del gate anterior y el del que contesta."""
from __future__ import annotations

import collections
import json
import signal
import time

from arx import runcmd
from arx.i18n import tr
from arx.textio import textlines

UNIT = "arx-gate.service"
EXITED = "98e322203f7a4ed290d09fe03c09fe15"      # «Main process exited»: EXIT_CODE y EXIT_STATUS
FAILED = "d9b373ed55a64feb8242e02dbe79a49c"      # «Failed with result»: UNIT_RESULT
BY_SIGNAL = ("killed", "dumped")
SLACK_S = 2.0               # el reloj del gate y el del diario no se leen a la vez
RECENT_S = 900
_tries: collections.deque = collections.deque(maxlen=8)


def note(e: dict) -> None:
    """Un intento sobre Arx que negó el núcleo (`self_denied`): quién puede ser, si después el gate acaba por una señal."""
    if e.get("sender"):
        _tries.append((float(e.get("at") or time.time()), str(e.get("comm") or "?"), int(e["sender"]), e.get("exe")))


def last_exit(since: float, until: float) -> dict | None:
    """{code, status, result} del último final del proceso principal del gate entre esas horas; None si no se sabe."""
    if runcmd.tool("journalctl") is None:
        return None
    try:
        r = runcmd.run(["journalctl", "--no-pager", "-q", "-o", "json", "-n", "40", f"--since=@{int(since)}", "_PID=1",
                        f"UNIT={UNIT}", f"MESSAGE_ID={EXITED}", f"MESSAGE_ID={FAILED}"], timeout=20, capture_output=True,
                       text=True)
    except (OSError, ValueError, runcmd.subprocess.SubprocessError):
        return None
    out: dict | None = None
    for line in textlines(r.stdout or ""):
        try:
            d = json.loads(line)
            at = int(d["__REALTIME_TIMESTAMP"]) / 1e6
        except (ValueError, KeyError, TypeError):
            continue
        if not since - SLACK_S <= at <= until + SLACK_S:
            continue
        if d.get("MESSAGE_ID") == EXITED and str(d.get("EXIT_STATUS", "")).isdigit():
            out = {"code": str(d.get("EXIT_CODE")), "status": int(d["EXIT_STATUS"]), "result": None}
        elif d.get("MESSAGE_ID") == FAILED and out is not None:
            out["result"] = str(d.get("UNIT_RESULT") or "") or None
    return out


def _signal(n: int) -> str:
    try:
        return signal.Signals(n).name
    except ValueError:
        return str(n)


def finding(started: float, previous: float) -> dict | None:
    """El hallazgo de un gate que acabó por una señal, o None si acabó de otra forma o no se sabe."""
    got = last_exit(previous, started)
    if got is None or got["code"] not in BY_SIGNAL or got["result"] in ("watchdog", "oom-kill", "timeout"):
        return None
    name, now = _signal(got["status"]), time.time()
    who = list(dict.fromkeys(f"{comm} (pid {pid}{', ' + exe if exe else ''})" for at, comm, pid, exe in _tries
                             if 0 <= now - at <= RECENT_S))
    return {"sev": "crit", "kind": "self_tamper", "item": UNIT,
            "detail": tr("Arx's gate ended by the signal {sig}, outside a stop ordered through systemd; it is running again", sig=name)
            + (tr(". What the kernel stopped against Arx just before: {who}", who="; ".join(who)) if who else ""),
            "why": tr("the kernel keeps signals from outside away from Arx's processes: look at who had root then, and at "
                      "journalctl -u arx-gate"),
            "target": {"unit": UNIT, "signal": name},
            "fp_key": f"self_tamper|gate_signal|{started}"}
