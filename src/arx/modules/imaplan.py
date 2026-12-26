"""Arx · imaplan — que el núcleo apunte lo que se ejecuta (0.1.3, A20)

IMA, en el núcleo de casi todas las distribuciones, guarda el resumen de cada programa que arranca, en una lista a la que
solo se puede añadir. Sin una política no apunta nada. Con ella, una revisión de lo que corre (rootpast) puede decir si un
programa es el que se arrancó. Es una propuesta: nada se aplica solo.

La política la entrega al núcleo el propio servicio de Arx (`arx service restore`, la unidad que ya pone el cortafuegos al
arrancar) escribiéndola en /sys/kernel/security/ima/policy, si una persona la aceptó y no hay otra. No se escribe nada que lea
el arranque: ni /etc/ima, ni la línea del núcleo, ni una unidad. Al desinstalar no queda nada que quitar.

Un intento por arranque, apuntado antes de hacerlo: si el núcleo no la acepta (la quiere firmada, ya tiene una), Arx sigue
igual, `arx doctor` y `arx proposals` dicen por qué, y no se vuelve a intentar hasta el siguiente arranque.

Mide lo que se ejecuta y los módulos. `ima_policy=tcb` mide además cada fichero que lee root, y esa lista vive en memoria del
núcleo hasta reiniciar: en un servidor con registros que crecen no deja de crecer.
"""
from __future__ import annotations

import errno
import hashlib
import os
import signal
import subprocess
import time

from arx import config, runcmd
from arx.i18n import tr
from arx.modules import bootlock

PID = "boot:ima-measure"
IMA_DIR = "/sys/kernel/security/ima"
CMDLINE = "/proc/cmdline"
# lo que mide o exige el propio núcleo por la arquitectura (arranque seguro): se conserva al cargar otra política
ARCH_FUNCS = ("KEXEC_KERNEL_CHECK", "KEXEC_INITRAMFS_CHECK", "KEXEC_CMDLINE", "MODULE_CHECK")
SERVICE_WAIT_S = 2.0   # lo que espera al cerrojo la unidad que arranca antes que la red: si no, arx-revive lo intenta después
NOT_FROM_HERE = (errno.EROFS, errno.EACCES, errno.EPERM)   # un proceso de Arx confinado: lo hace el servicio


# ── lo decidido y lo que pasó en este arranque ───────────────────────────────
def _entry() -> dict:
    e = (config.read_json(bootlock._state_path(), {}) or {}).get("ima")
    return e if isinstance(e, dict) else {}


def _update(**kw) -> dict:
    """Cambia la entrada y la devuelve; un valor None quita la clave."""
    with config.locked("hardening"):
        st = config.read_json(bootlock._state_path(), {}) or {}
        old = st.get("ima")
        e = {**(old if isinstance(old, dict) else {}), **kw}
        st["ima"] = e = {k: v for k, v in e.items() if v is not None}
        config.write_json(bootlock._state_path(), st)
    return e


def _this_boot(e: dict | None = None) -> dict:
    """El intento de este arranque ({} si no lo ha habido)."""
    b = (_entry() if e is None else e).get("boot")
    now = bootlock._boot_id()
    return b if isinstance(b, dict) and now and b.get("id") == now else {}


def _claim() -> bool:
    """Apunta que se va a intentar. False si en este arranque ya se intentó (o no se sabe qué arranque es)."""
    now = bootlock._boot_id()
    if not now:
        return False
    with config.locked("hardening"):
        if _this_boot():
            return False
        _update(boot={"id": now, "state": "trying", "at": time.time()})
    return True


def loaded_here() -> float | None:
    """Si Arx entregó la política en este arranque, cuándo (CLOCK_BOOTTIME, el reloj con que el núcleo dice cuándo empezó cada
    proceso). None si no fue Arx."""
    b = _this_boot()
    at = b.get("mono")
    return float(at) if b.get("state") == "loaded" and isinstance(at, (int, float)) else None


def applied() -> list[str]:
    return [PID] if _entry().get("applied") else []


def _said(why: list | None) -> str:
    code, what = (list(why or []) + ["", ""])[:2]
    return {"container": lambda: tr("this is a container; the host decides how the kernel boots"),
            "no_ima": lambda: tr("this kernel has no IMA"),
            "recording": lambda: tr("the kernel already keeps that record"),
            "other": lambda: tr("this server already has its own IMA policy ({where})", where=what),
            "closed": lambda: tr("the kernel already took a policy in this boot and does not take another"),
            "signed": lambda: tr("this kernel only takes a policy signed with a key it trusts"),
            "no_effect": lambda: tr("the kernel took it but records nothing"),
            "interrupted": lambda: tr("the attempt was interrupted")}.get(
                str(code), lambda: tr("the kernel did not accept it ({err})", err=what or code or "?"))()


def refused() -> str | None:
    """Aceptada por una persona y no tomada por el núcleo en este arranque: por qué. None en otro caso."""
    e = _entry()
    b = _this_boot(e)
    if not e.get("applied") or b.get("state") not in ("refused", "trying"):
        return None
    return _said(b.get("why") if b["state"] == "refused" else ["interrupted"])


def status() -> str | None:
    """Para `arx proposals`: en marcha, pendiente del servicio, o por qué este arranque no la tomó."""
    e = _entry()
    if not e.get("applied"):
        return None
    if why := refused():
        return tr("this boot did not take it: {why}. Arx tries once per boot", why=why)
    if loaded_here() is not None:
        return tr("active since this boot")
    return tr("Arx's service gives it to the kernel the next time it starts")


# ── ¿se puede aquí? ──────────────────────────────────────────────────────────
def _foreign_policy() -> str | None:
    """Dónde hay una política de otro, que no se pisa."""
    from arx.modules import imapast
    words = (bootlock._read(CMDLINE) or "").split()
    if any(w.startswith("ima_policy=") or w == "ima_tcb" for w in words):
        return "ima_policy="
    if os.path.lexists(imapast.ETC_POLICY):
        return imapast.ETC_POLICY
    text = bootlock._read(IMA_DIR + "/policy")
    if any(r.get("func") not in ARCH_FUNCS for r in imapast.parse_rules(text or "")):
        return IMA_DIR + "/policy"
    return None


def _cannot() -> list | None:
    """Por qué no se puede aquí ([código, detalle], en _said), o None."""
    from arx.modules import imapast
    if bootlock._in_container():
        return ["container"]
    if not os.path.isdir(IMA_DIR):
        return ["no_ima"]
    if imapast.has_programs():
        return ["recording"]
    if where := _foreign_policy():
        return ["other", where]
    if not os.path.exists(IMA_DIR + "/policy"):
        return ["closed"]
    return None


# ── entregarla al núcleo ─────────────────────────────────────────────────────
def _count() -> int:
    try:
        return int(bootlock._read(IMA_DIR + "/runtime_measurements_count", 64) or 0)
    except ValueError:
        return 0


def _write(text: str) -> None:
    """Las reglas, de una en una (el núcleo toma una por escritura) y en una sola apertura: las aplica juntas al cerrar, o
    ninguna si alguna no le vale. Una parada del servicio espera a que estén todas: cerrar antes aplicaría solo las primeras."""
    rules = [ln.encode("ascii") + b"\n" for ln in text.split("\n") if ln and not ln.startswith("#")]
    before = signal.pthread_sigmask(signal.SIG_BLOCK, (signal.SIGTERM, signal.SIGINT, signal.SIGHUP))
    try:
        fd = os.open(IMA_DIR + "/policy", os.O_WRONLY | os.O_CLOEXEC)
        try:
            for ln in rules:
                os.write(fd, ln)
        finally:
            os.close(fd)
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, before)


def _takes_effect(before: int) -> bool:
    """¿Apunta ahora un programa que arranca? El núcleo no dice al cerrar si aplicó las reglas."""
    argv = runcmd.tool("true")
    if argv:
        try:
            runcmd.run([argv], capture_output=True, timeout=10)
        except (OSError, subprocess.SubprocessError):
            pass
    return _count() > before


def _load(final: bool = True, wait: float | None = None) -> dict:
    """El intento de este arranque, si no se ha hecho ya, y su resultado. `final` False: quien lo pide puede ser un proceso de
    Arx confinado; si no puede abrir el fichero, el intento no se gasta y lo hace el servicio. `wait`: la espera máxima al
    cerrojo, que se tiene de principio a fin (lo que se apunta al acabar no espera a nadie)."""
    with config.locked("hardening", timeout=wait):
        return _attempt(final)


def _attempt(final: bool) -> dict:
    from arx.modules import imapast
    if not _claim():
        return _this_boot()
    text, boot = imapast.proposed_policy(), {"id": bootlock._boot_id(), "at": time.time()}
    try:
        why = _cannot()
        if why is None:
            before = _count()
            try:
                _write(text)
            except OSError as e:
                if not final and e.errno in NOT_FROM_HERE and e.filename:   # con nombre: no se pudo ni abrir
                    _update(boot=None)
                    return {}
                why = ["signed"] if e.errno == errno.EACCES and not e.filename else \
                    ["errno", errno.errorcode.get(e.errno or 0, "?")]
            else:
                why = None if _takes_effect(before) else ["no_effect"]
    except Exception as e:  # noqa: BLE001 - se dice, y no se repite en este arranque
        why = ["error", type(e).__name__]
    if why:
        boot.update(state="refused", why=why)
    else:
        boot.update(state="loaded", mono=_boottime(), sha256=hashlib.sha256(text.encode()).hexdigest())
    return _update(boot=boot)["boot"]


def _boottime() -> float:
    from arx import obstime
    return obstime.boot_now()


def load_due() -> None:
    """Desde el servicio (al arrancar, y arx-revive si entonces no se pudo): la entrega si una persona la aceptó y en este
    arranque no se ha intentado. Si no, solo lee un fichero pequeño."""
    e = _entry()
    if not e.get("applied") or _this_boot(e) or not bootlock._linux():
        return
    try:
        _load(wait=SERVICE_WAIT_S)
    except config.LockTimeout:
        return   # otro proceso de Arx está cambiando algo del arranque: el intento sigue sin gastar


# ── la propuesta ─────────────────────────────────────────────────────────────
def proposals() -> list[dict]:
    if not bootlock._linux() or applied() or _this_boot() or _cannot():
        return []
    return [{"id": PID, "kind": "boot",
             "title": tr("a record, kept by the kernel, of every program that starts (IMA)"),
             "why": tr("the kernel keeps the digest of every program that starts, in a list that can only grow. With it, "
                       "Arx can tell whether what is running as root is what was started"),
             "notes": [tr("what changes: Arx's service gives the kernel the list of what to record, now and each time the "
                          "server starts. No reboot, and nothing of the boot configuration is touched. Nothing is blocked: "
                          "it only records. The kernel takes one such list per boot"),
                       tr("what it costs: the first time a program starts it is read once more (0.16 ms measured for 66 KiB, "
                          "19 ms for 8 MiB); after that, nothing measurable. The record takes about 70 KiB after boot"),
                       tr("undo: arx proposals revert {pid}; the running kernel keeps the record until the next reboot",
                          pid=PID)],
             "blocked": None}]


def apply(pid: str = PID) -> str:
    from arx.modules import response
    if pid != PID:
        return tr("unknown proposal {pid}", pid=pid)
    if applied():
        return tr("proposal {pid} is already applied", pid=PID)
    if not _this_boot() and (why := _cannot()):
        return tr("not applied: {why}", why=_said(why))
    _update(applied=True, at=time.time(), reverted_at=None)   # antes de tocar el núcleo: un corte deja dicho qué se quiso
    _load(final=False)
    response.record({"kind": "proposal_applied", "detail": PID, "result": _this_boot().get("state") or "pending"})
    if why := refused():
        return tr("accepted, but this boot did not take it: {why}. Everything stays as it was, and Arx tries once more the "
                  "next time the server starts. Undo with:  arx proposals revert {pid}", why=why, pid=PID)
    if loaded_here() is not None:
        return tr("done: from now on the kernel records every program that starts. Undo with:  arx proposals revert {pid}",
                  pid=PID)
    return tr("done: Arx's service gives it to the kernel within a few minutes. Undo with:  arx proposals revert {pid}",
              pid=PID)


def revert(pid: str = PID) -> str:
    from arx.modules import response
    if pid != PID or not applied():
        return tr("proposal {pid} is not applied", pid=pid)
    _update(applied=None, at=None, reverted_at=time.time())
    response.record({"kind": "proposal_reverted", "detail": PID})
    return tr("undone: the next time the server starts, Arx gives the kernel nothing; the running kernel keeps the record "
              "until then")
