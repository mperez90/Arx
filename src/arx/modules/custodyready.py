"""The start of a service that reads a folder in custody.

systemd makes a new control group each time a service starts, and the gate has to know it before the service opens its
first file. A drop-in of Arx in the unit asks the gate for it and waits for the answer: `ExecCondition=` runs before every
other command of the unit and inside its control group. It never keeps the service from starting: without an answer the
service starts and the folder stays closed to it.

What it uses counts against the limits of that service, so the wait loads nothing else of Arx (arx.launch)."""
from __future__ import annotations

import contextlib
import glob
import json
import os
import socket
import struct
import sys
import time

NAME = "90-arx-custody.conf"
DIR = "/etc/systemd/system"
WAIT_S = 20.0
AGAIN_S = 0.25
GATE_SOCK = "/run/arx/gate.sock"
REPLY_S = 5.0
HEAD = "# Arx: this service reads a folder in custody. Before it starts, Arx notes its control group.\n"


def _text(argv) -> str:
    # «+»: with all privileges and outside the unit's own view of the disk. «-»: whatever it answers, the service starts.
    return HEAD + "[Service]\nExecCondition=-+" + " ".join(argv) + " custody __ready -- %n\n"


def text() -> str:
    from arx.modules import service
    return _text(service.arx_command())


def _known() -> set[str]:
    """Every text Arx writes there, whichever way it was installed."""
    from arx.modules import arxprog
    out = {_text(["/usr/bin/arx"])}
    for py in {"/usr/bin/python3", sys.executable or "/usr/bin/python3"}:
        out.add(_text([py, "-I", "-S", arxprog.PACKAGED]))
    with contextlib.suppress(OSError, ValueError):
        out.add(text())
    return out


def path_of(unit: str) -> str:
    return os.path.join(DIR, unit + ".d", NAME)


def is_own(path: str, content) -> bool:
    """Is it the drop-in of Arx, in its place and word for word?"""
    folder = os.path.dirname(path)
    if os.path.basename(path) != NAME or os.path.dirname(folder) != DIR or not folder.endswith(".service.d"):
        return False
    if isinstance(content, bytes):
        try:
            content = content.decode("utf-8")
        except UnicodeDecodeError:
            return False
    return content in _known()


def _ours() -> set[str]:
    from arx.modules import integrity
    return {p for p in integrity.own_artifacts() if os.path.basename(p) == NAME}


def _drop(paths, left: list) -> None:
    from arx.modules import integrity, service
    for p in sorted(paths):
        integrity.retire_own(p)
        service._taken(p, left)
        service._taken(os.path.dirname(p), left, rmdir=True)


def _reads(path: str) -> str | None:
    try:
        with open(path, encoding="utf-8", newline="\n") as f:
            return f.read(65536)
    except (OSError, UnicodeDecodeError):
        return None


def _plan() -> tuple[set[str], set[str]]:
    """The drop-ins to write and the ones to remove. Without an answer of the gate, none."""
    from arx.modules import custody, selfprotect
    ours = _ours()
    if not ours and not os.path.exists(os.path.join(os.path.dirname(selfprotect.SOCK), custody.HINT)):
        return set(), set()
    got = selfprotect.ask_gate({"op": "custody_list"}, limit=1 << 20)
    if not isinstance(got, dict) or not got.get("ok") or not isinstance(got.get("readers"), list):
        return set(), set()
    want, body = {path_of(r["unit"]) for r in got["readers"]}, text()
    return {p for p in want if p not in ours or _reads(p) != body}, ours - want


def pending() -> bool:
    """Is there a drop-in to write or to remove?"""
    return any(_plan())


def keep() -> list[str]:
    """The drop-in in the units that read a folder in custody, and in no other. It costs nothing where there is no custody.
    Without an answer of the gate nothing changes. Returns what could not be done."""
    from arx.modules import integrity, selfprotect
    write, gone = _plan()
    body, left, changed = text(), [], False
    for p in sorted(write):
        try:
            os.makedirs(os.path.dirname(p), mode=0o755, exist_ok=True)
            integrity.place_own(p, body)
            changed = True
        except OSError as e:
            left.append(f"{p}: {e}")
    if gone:
        _drop(gone, left)
        changed = True
    if changed and not selfprotect._daemon_reload():
        left.append("systemctl daemon-reload")
    return left


def release_all() -> list[str]:
    """All of them out: Arx is being removed."""
    left: list[str] = []
    _drop(_ours(), left)
    return left


def ask(unit: str, path: str = GATE_SOCK, timeout: float = REPLY_S) -> dict | None:
    """The answer of the gate, or None. Only root writes in the folder of its socket, and all that the answer decides is how
    long to wait: who answers has to be root, and that is enough."""
    until = time.monotonic() + timeout
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect(path)
            if struct.unpack("3i", s.getsockopt(socket.SOL_SOCKET, getattr(socket, "SO_PEERCRED", 17), 12))[1] != 0:
                return None
            s.sendall(json.dumps({"op": "custody_ready", "unit": unit}).encode() + b"\n")
            got = b""
            while not got.endswith(b"\n") and len(got) < 65536:
                s.settimeout(max(until - time.monotonic(), 0.001))
                chunk = s.recv(4096)
                if not chunk:
                    break
                got += chunk
        reply = json.loads(got)
    except (OSError, ValueError):
        return None
    return reply if isinstance(reply, dict) else None


def closed() -> bool:
    """Is the kernel keeping a folder closed, whether or not the gate answers?"""
    return bool(glob.glob("/sys/fs/bpf/arx-sec-*/cu_*") or glob.glob("/sys/fs/bpf/arx-early-custody/cu_*"))


def _most(unit: str) -> float:
    """What can be waited: never more than a third of the time that systemd gives the service to start."""
    from arx import sdbus
    try:
        given = int((sdbus.show(unit, ("TimeoutStartUSec",)) or {}).get("TimeoutStartUSec") or 0) / 1e6
    except (OSError, ValueError):
        given = 0.0
    return min(WAIT_S, given / 3) if given > 0 else WAIT_S


def ready(unit: str) -> int:
    """Asked by the unit itself, before it starts: waits until the gate has noted its control group. Always 0."""
    start, most = time.monotonic(), None
    while True:
        got = ask(unit) or {}
        if (got.get("ok") and (got.get("armed") or not got.get("active"))) or got.get("why") == "unit":
            return 0
        if not closed():
            return 0
        most = _most(unit) if most is None else most
        if time.monotonic() - start >= most:
            return 0
        time.sleep(AGAIN_S)
