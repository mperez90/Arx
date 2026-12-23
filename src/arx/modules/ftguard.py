"""Arx · ftguard: los interruptores del núcleo que usan los programas de Arx, en 1.

Los programas de Arx en el núcleo se cargan y corren con `net.core.bpf_jit_enable` y `kernel.ftrace_enabled` en 1. Arx
los mantiene así:

  · antes de cargar un programa (`loadable`, que llama bpflsm._sys), mira los que ese programa usa; el que no lo está,
    lo pone (procsys) y lo vuelve a leer. Si no queda puesto, ese programa no se carga (`SwitchOff`): el gate sigue con
    fanotify y lo dice en crítico, con el comando;
  · al arrancar el gate y en cada vuelta (`Guard`), lo mismo.

Lo que Arx pone o no puede poner sale como evento del gate (`kernel_switch`), y el guardián lo convierte en hallazgo
(`findings`). `arx status`, `arx protect` y `arx doctor` dicen cómo está cada uno (`problems`).
"""
from __future__ import annotations

import collections
import errno
import threading
import time

from arx.i18n import tr
from arx.modules import bpflsm, procsys

JIT_KEY = "net/core/bpf_jit_enable"
FTRACE_KEY = "kernel/ftrace_enabled"
# clave → los valores que valen; el primero es el que Arx pone
SWITCHES = {JIT_KEY: ("1", "2"), FTRACE_KEY: ("1",)}
# los tipos de programa que se enganchan a una función del núcleo (los de tracepoint no usan ftrace_enabled)
FUNCTION_TYPES = (bpflsm.BPF_PROG_TYPE_LSM, bpflsm.BPF_PROG_TYPE_TRACING)
FAILED_S = 1.0          # lo que vale un «no se pudo»: una carga prueba varias variantes seguidas
AGAIN_S = 60.0          # lo repuesto se cuenta como mucho una vez en este tiempo (con cuántas veces)
STILL_S = 3600.0        # lo que sigue sin poder ponerse se repite cada hora
ACTION = "kernel_switch"

_lock = threading.RLock()
_failed: dict[str, tuple[float, "SwitchOff"]] = {}
_log: collections.deque = collections.deque(maxlen=64)


class SwitchOff(bpflsm.BpfError):
    """Un programa que no se carga porque el interruptor `key` no está puesto (`now`) y no se pudo poner (`why`, los
    motivos de procsys.Wrote)."""

    def __init__(self, key: str, now: str | None, why: str):
        super().__init__(errno.EPERM if why == "refused" else errno.EOPNOTSUPP,
                         f"{dotted(key)}={now if now is not None else '?'} ({why})")
        self.key, self.now, self.why = key, now, why


def dotted(key: str) -> str:
    return key.replace("/", ".")


def command(key: str) -> str:
    return f"sudo sysctl -w {dotted(key)}={SWITCHES[key][0]}"


def needed(prog_type: int) -> tuple[str, ...]:
    """Los interruptores que usa un programa de ese tipo."""
    return (JIT_KEY, FTRACE_KEY) if prog_type in FUNCTION_TYPES else (JIT_KEY,)


def switch_on(key: str, phase: str = "load") -> None:
    """Deja puesto ese interruptor, o SwitchOff. Un núcleo que no tiene la clave no la necesita."""
    good = SWITCHES[key]
    with _lock:
        now, why = procsys.probe(key)
        if now in good or why == "missing":
            _failed.pop(key, None)
            return
        last = _failed.get(key)
        if last is not None and time.monotonic() - last[0] < FAILED_S:
            raise SwitchOff(key, now, last[1].why)
        r = procsys.write(key, good[0])
        off = None if r.ok else SwitchOff(key, r.value, r.why or "kept")
        _log.append({"at": time.time(), "key": key, "was": now, "now": r.value, "ok": r.ok,
                     "why": off.why if off is not None else None, "phase": phase})
        if off is None:
            _failed.pop(key, None)
            return
        _failed[key] = (time.monotonic(), off)
        raise off


def loadable(attr: bytes) -> None:
    """Antes de BPF_PROG_LOAD (`attr`, el bpf_attr: su primer campo es el tipo): los interruptores que usa ese programa,
    puestos; si uno no queda puesto, SwitchOff y no se carga."""
    for key in needed(int.from_bytes(attr[:4], "little")):
        switch_on(key)


class Guard:
    """El del gate: los interruptores puestos desde antes de su primer programa, y en cada vuelta."""

    def __init__(self):
        self.on = False                       # sin programas de Arx en este núcleo, no toca nada
        self.now: dict[str, dict] = {}        # clave → {value, ok, why}
        self._said: dict[str, dict] = {}      # clave → lo último que se contó

    def start(self, wanted: bool = True) -> bool:
        """Al arrancar, antes de cargar nada: primero el del compilador, después el de las funciones. True si los dos
        están puestos (o este núcleo no los usa)."""
        self.on = bool(wanted) and bpflsm.available()[0]
        self._look("start")
        return self.ok()

    def round(self, wanted: bool = True) -> list[dict]:
        """Una vuelta: repone lo que haga falta y devuelve los eventos nuevos (los de las cargas, también)."""
        if wanted != self.on:
            self.now = {}
            self.on = bool(wanted) and bpflsm.available()[0]
        self._look("round")
        return self.drain()

    def _look(self, phase: str) -> None:
        if not self.on:
            return
        for key in SWITCHES:
            try:
                switch_on(key, phase)
                self.now[key] = {"value": procsys.read(key), "ok": True, "why": None}
            except SwitchOff as e:
                self.now[key] = {"value": e.now, "ok": False, "why": e.why}

    def ok(self) -> bool:
        return all(v["ok"] for v in self.now.values())

    def why(self) -> str | None:
        """Por qué no se carga nada (el primero que no quedó puesto), o None."""
        bad = next((k for k, v in self.now.items() if not v["ok"]), None)
        return None if bad is None else str(SwitchOff(bad, self.now[bad]["value"], self.now[bad]["why"]).strerror)

    def drain(self) -> list[dict]:
        """Los eventos para el gate. Lo repuesto, cada vez (juntando las de un minuto, con cuántas); lo que no se pudo
        poner, la primera vez, si cambia y cada hora."""
        with _lock:
            got = [_log.popleft() for _ in range(len(_log))]
        out, now = [], time.monotonic()
        for e in got:
            said = self._said.setdefault(e["key"], {"ok_at": None, "n": 0, "bad": None, "bad_at": None})
            if e["ok"]:
                said["n"] += 1
                said["last"], said["bad"] = e, None
                continue
            if said["bad"] != (e["now"], e["why"]) or now - said["bad_at"] >= STILL_S:
                said["bad"], said["bad_at"] = (e["now"], e["why"]), now
                out.append({**e, "n": 1})
        for said in self._said.values():
            if said["n"] and (said["ok_at"] is None or now - said["ok_at"] >= AGAIN_S):
                out.append({**said["last"], "n": said["n"]})
                said["n"], said["ok_at"] = 0, now
        return out

    def status(self) -> dict | None:
        """Para el estado del gate: {clave: {value, ok, why}}, o None si aquí no se usan."""
        return {dotted(k): dict(v) for k, v in self.now.items()} if self.on else None


_local = Guard()


def local_findings() -> list[dict]:
    """Los de las cargas de este proceso, fuera del gate (el guardián también carga alguno)."""
    return findings(_local.drain())


def _why_text(why: str | None) -> str:
    return {"readonly": tr("/proc/sys is read-only here"), "refused": tr("the kernel refused the write"),
            "broken": tr("this kernel no longer accepts it until the server restarts"),
            "kept": tr("the value did not change")}.get(why or "", why or "?")


def problems(st: dict | None) -> list[tuple[str, str]]:
    """[(texto, qué hacer)] de lo que no está puesto, según el estado del gate (`switches`)."""
    out = []
    for name, v in sorted(((st or {}).get("switches") or {}).items()):
        if isinstance(v, dict) and not v.get("ok"):
            key = name.replace(".", "/")
            out.append((tr("{key} is {value} and Arx could not set it to 1 ({why}): its kernel programs are not loaded",
                           key=name, value=v.get("value") if v.get("value") is not None else "?",
                           why=_why_text(v.get("why"))),
                        tr("restart the server") if v.get("why") == "broken" or key not in SWITCHES else command(key)))
    return out


def status_lines(st: dict | None) -> list[str]:
    """Lo mismo, para `arx status` y `arx protect status`."""
    return [tr("  kernel switch  ✗ {what}: {todo}", what=what, todo=todo) for what, todo in problems(st)]


def findings(events: list[dict]) -> list[dict]:
    """Los hallazgos de los eventos `kernel_switch` del gate."""
    out = []
    for e in events:
        key = str(e.get("key") or "")
        if key not in SWITCHES:
            continue
        name, was = dotted(key), e.get("was") if e.get("was") is not None else "?"
        target = {"key": name, "was": e.get("was"), "now": e.get("now"), "phase": e.get("phase")}
        if e.get("ok"):
            out.append({"kind": "kernel_switch", "sev": "high", "item": name, "target": target,
                        "detail": tr("{key} was {was}: Arx set it back to 1 (times: {n})", key=name, was=was,
                                     n=e.get("n") or 1),
                        "why": tr("Arx's kernel programs need it at 1; look at who changes it (sysctl, /etc/sysctl.d)"),
                        "fp_key": f"kernel_switch|{name}|restored"})
        else:
            out.append({"kind": "kernel_switch", "sev": "crit", "item": name, "target": {**target, "why": e.get("why")},
                        "detail": tr("{key} is {value} and Arx could not set it to 1 ({why}): its kernel programs are "
                                     "not loaded", key=name, value=e.get("now") if e.get("now") is not None else "?",
                                     why=_why_text(e.get("why"))),
                        "why": tr("the gate goes on with fanotify; to load them again: {cmd}",
                                  cmd=tr("restart the server") if e.get("why") == "broken" else command(key)),
                        "fp_key": f"kernel_switch|{name}|off|{e.get('why')}"})
    return out
