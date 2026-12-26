"""Arx · imaplan — que el núcleo apunte lo que se ejecuta desde el arranque (0.1.3, A20)

IMA, en el núcleo de casi todas las distribuciones, guarda el resumen de cada programa que arranca, en una lista a la que
solo se puede añadir. Sin una política no apunta nada. Con ella, una revisión de lo que ya corría (rootpast) puede decir si
un programa es el que se ejecutó. Es una propuesta: nada se aplica solo.

La política va en /etc/ima/ima-policy, que systemd entrega al núcleo como primera cosa al arrancar. Mide lo que se ejecuta
y los módulos; `ima_policy=tcb` en la línea de arranque mide además cada fichero que lee root, y esa lista vive en memoria
del núcleo hasta reiniciar: en un servidor con registros que crecen no deja de crecer. No se toca el cargador.
"""
from __future__ import annotations

import os
import time

from arx import config
from arx.i18n import tr
from arx.modules import bootlock

PID = "boot:ima-measure"
IMA_DIR = "/sys/kernel/security/ima"
COUNT = IMA_DIR + "/runtime_measurements_count"
SYSTEMD_RUN = "/run/systemd/system"


def _policy_path() -> str:
    from arx.modules import imapast
    return imapast.ETC_POLICY


def _entry() -> dict:
    e = (config.read_json(bootlock._state_path(), {}) or {}).get("ima")
    return e if isinstance(e, dict) else {}


def _save(entry: dict) -> None:
    with config.locked("hardening"):
        st = config.read_json(bootlock._state_path(), {}) or {}
        st["ima"] = entry
        config.write_json(bootlock._state_path(), st)


def measuring() -> bool:
    """¿Apunta ya el núcleo lo que se ejecuta? (algo más que su propio arranque)"""
    try:
        return int((bootlock._read(COUNT, 64) or "0").strip()) > 1
    except ValueError:
        return False


def _loads_policy() -> bool:
    """¿Arranca con un systemd que entrega la política al núcleo?"""
    from arx import runcmd
    if not os.path.isdir(SYSTEMD_RUN) or not runcmd.tool("systemctl"):
        return False
    code, out = bootlock._cmd(["systemctl", "--version"])
    return code == 0 and "+IMA" in out.split()


def applied() -> list[str]:
    return [PID] if _entry().get("applied") else []


def status() -> str | None:
    e = _entry()
    if not e.get("applied"):
        return None
    if e.get("boot_id") and e.get("boot_id") == bootlock._boot_id():
        return tr("takes effect after the next reboot")
    if measuring():
        return tr("active since this boot")
    return tr("this boot did not take it: the kernel did not accept {path}", path=_policy_path())


def _cannot() -> str | None:
    """Por qué no se puede aquí, o None."""
    if bootlock._in_container():
        return tr("this is a container; the host decides how the kernel boots")
    if not os.path.isdir(IMA_DIR):
        return tr("this kernel has no IMA")
    if measuring():
        return tr("the kernel already keeps that record")
    if os.path.lexists(_policy_path()):
        return tr("{path} already exists and is not Arx's", path=_policy_path())
    if not _loads_policy():
        return tr("the systemd of this server does not load an IMA policy")
    return None


def proposals() -> list[dict]:
    if not bootlock._linux() or applied() or _cannot():
        return []
    return [{"id": PID, "kind": "boot",
             "title": tr("a record, kept by the kernel, of every program that runs from boot (IMA)"),
             "why": tr("the kernel keeps the digest of every program that starts, in a list that can only grow. With it, "
                       "Arx can tell whether what is running is what was started, also for what ran before Arx did"),
             "notes": [tr("what changes: Arx writes {path}; it takes effect after a reboot. Nothing is blocked: it only "
                          "records", path=_policy_path()),
                       tr("what it costs: the first time a program starts it is read once more (0.16 ms measured for 66 KiB, "
                          "19 ms for 8 MiB); after that, nothing measurable. The record takes about 70 KiB after boot"),
                       tr("undo: arx proposals revert {pid}, then reboot", pid=PID)],
             "blocked": None}]


def apply(pid: str = PID) -> str:
    from arx.modules import imapast, integrity, response
    if pid != PID:
        return tr("unknown proposal {pid}", pid=pid)
    if applied():
        return tr("proposal {pid} is already applied", pid=PID)
    why = _cannot()
    if why:
        return tr("not applied: {why}", why=why)
    path = _policy_path()
    os.makedirs(os.path.dirname(path), 0o755, exist_ok=True)
    owner = (0, 0) if hasattr(os, "geteuid") and os.geteuid() == 0 else None
    integrity.place_own(path, imapast.proposed_policy(), 0o644, owner)
    _save({"applied": True, "at": time.time(), "boot_id": bootlock._boot_id()})
    response.record({"kind": "proposal_applied", "detail": PID, "result": path})
    return tr("done: {path} is written and takes effect after the next reboot. Undo with:  arx proposals revert {pid}",
              path=path, pid=PID)


def revert(pid: str = PID) -> str:
    from arx.modules import imapast, integrity, response
    if pid != PID or not applied():
        return tr("proposal {pid} is not applied", pid=pid)
    path = _policy_path()
    text = bootlock._read(path)
    if text is not None and text != imapast.proposed_policy().strip():
        return tr("could not undo {pid}: {path} is no longer the one Arx wrote. Review it and remove it by hand",
                  pid=PID, path=path)
    integrity.retire_own(path)
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    _save({"applied": False, "reverted_at": time.time()})
    response.record({"kind": "proposal_reverted", "detail": PID})
    return tr("undone: {path} is removed; the running kernel keeps the record until the next reboot", path=path)
