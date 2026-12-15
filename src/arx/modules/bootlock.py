"""Arx · bootlock — el lockdown del núcleo en modo «integrity», como propuesta al operador (decisión 0.1.2).

Arx no lo activa de serie: es un parámetro de arranque (`lockdown=integrity`), cambia lo que root puede hacer con el
núcleo en marcha y algunas cosas dejan de funcionar. Se ofrece en `arx proposals` cuando este servidor lo puede llevar,
con lo que cambia, lo que deja de funcionar AQUÍ y cómo deshacerlo; solo lo aplica el operador, con su palabra:

  · qué cambia: desde el arranque siguiente, ni root cambia el núcleo en marcha: solo cargan módulos y núcleos firmados
    y la memoria del núcleo no se escribe desde el espacio de usuario. Lo de Arx en el núcleo sigue igual.
  · qué deja de funcionar: hibernar (suspender a disco), los ajustes de tuned en los registros del procesador (MSR) y
    cualquier módulo sin firma (los de DKMS sin firmar: ZFS, VirtualBox, controladores de terceros). Con un módulo sin
    firma cargado ahora no se aplica: al reiniciar ya no cargaría.
  · cómo se deshace: `arx proposals revert boot:lockdown-integrity` y reiniciar.

Dónde se escribe: en Debian y Ubuntu, un fichero propio en /etc/default/grub.d y `update-grub`; en la familia RHEL
(Fedora, Amazon Linux), `grubby --update-kernel=ALL --args`. Con otro cargador de arranque no se ofrece (la puntuación
de endurecimiento dice cómo hacerlo a mano). Lo que cambia en la línea de arranque por la propuesta aprobada (el
fichero de GRUB que reescribe grubby, /proc/cmdline tras reiniciar) no es un aviso de integridad: se adopta en silencio
si la única diferencia es ese parámetro y en el sentido que se aprobó (expected_boot_change).
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import time

from arx import config
from arx.i18n import tr

PID = "boot:lockdown-integrity"
PARAM = "lockdown=integrity"
LOCKDOWN = "/sys/kernel/security/lockdown"
SYS_MODULE = "/sys/module"
CMDLINE = "/proc/cmdline"
BOOT_ID = "/proc/sys/kernel/random/boot_id"
GRUB_DEFAULT = "/etc/default/grub"
GRUB_D = "/etc/default/grub.d"
GRUB_DROPIN = "/etc/default/grub.d/90-arx-lockdown.cfg"
GRUB_CFGS = ("/boot/grub/grub.cfg", "/boot/grub2/grub.cfg")
TUNED_PID = "/run/tuned/tuned.pid"
RESUME = "/sys/power/resume"
CONTAINER_MARKS = ("/.dockerenv", "/run/.containerenv", "/run/systemd/container")
CMD_TIMEOUT_S = 180
DROPIN_TEXT = ("# Arx: proposal approved by the operator (kernel lockdown, integrity mode).\n"
               f"# Undo it with: arx proposals revert {PID}\n"
               f'GRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX {PARAM}"\n')
# el parámetro como palabra de la línea (sin `lockdown=integrityX`), con el espacio que lo separa, o pegado a la comilla
_TOKEN = re.compile(r"(?:(?<=\s)|(?<=[\"'=])|^)lockdown=integrity(?=[\s\"']|$)")
_STRIP = re.compile(r"\s+lockdown=integrity(?=[\s\"']|$)|(?:(?<=[\"'=])|^)lockdown=integrity(?:\s+|(?=[\"']|$))")


def _read(path: str, limit: int = 65536) -> str | None:
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read(limit).strip()
    except OSError:
        return None


def _cmd(argv: list[str]) -> tuple[int, str]:
    """(código, salida) de un programa del sistema con plazo; (-1, "") si no se pudo lanzar o no acabó."""
    try:
        r = subprocess.run(argv, capture_output=True, text=True, errors="replace", timeout=CMD_TIMEOUT_S)
    except (OSError, subprocess.TimeoutExpired):
        return -1, ""
    return r.returncode, (r.stdout or "") + (r.stderr or "")


def _state_path():
    return config.state_dir() / "hardening.json"


def _entry() -> dict:
    e = (config.read_json(_state_path(), {}) or {}).get("lockdown")
    return e if isinstance(e, dict) else {}


def current() -> str | None:
    """El modo de lockdown en marcha («none», «integrity», «confidentiality»); None si este núcleo no lo tiene."""
    m = re.search(r"\[(\w+)\]", _read(LOCKDOWN) or "")
    return m.group(1) if m else None


def _linux() -> bool:
    return sys.platform.startswith("linux")


def _in_container() -> bool:
    return any(os.path.exists(p) for p in CONTAINER_MARKS)


def backend() -> str | None:
    """Cómo escribe Arx la línea de arranque aquí: «grubby» (familia RHEL), «grub.d» (Debian, Ubuntu) o None."""
    if shutil.which("grubby"):
        return "grubby"
    if shutil.which("update-grub") and os.path.isfile(GRUB_DEFAULT):
        return "grub.d"
    return None


def unsigned_modules() -> list[str]:
    """Los módulos cargados sin una firma que este núcleo acepte (marca «E» en /sys/module/<m>/taint)."""
    try:
        names = sorted(os.listdir(SYS_MODULE))
    except OSError:
        return []
    out = []
    for name in names:
        if "E" in (_read(os.path.join(SYS_MODULE, name, "taint"), 64) or ""):
            out.append(name)
    return out


def _hibernation_in_use() -> bool:
    if re.search(r"(?:^|\s)resume=\S", _read(CMDLINE) or ""):
        return True
    r = _read(RESUME, 64)
    return bool(r) and r not in ("0:0", "0")


def _tuned_running() -> bool:
    return os.path.exists(TUNED_PID)


def _boot_id() -> str:
    return _read(BOOT_ID, 64) or ""


def applied() -> list[str]:
    return [PID] if _entry().get("applied") else []


def status() -> str | None:
    """Para `arx proposals`: aplicada y en marcha, pendiente de reiniciar, o un arranque que no la tomó."""
    e = _entry()
    if not e.get("applied"):
        return None
    mode = current()
    if mode in ("integrity", "confidentiality"):
        return tr("active since this boot")
    if e.get("boot_id") and e.get("boot_id") == _boot_id():
        return tr("takes effect after the next reboot")
    return tr("this boot did not take it: check that the server boots with the GRUB that Arx updated")


def _blocked(unsigned: list[str]) -> str | None:
    if not unsigned:
        return None
    return tr("these loaded modules have no signature and would not load after a reboot: {mods}",
              mods=", ".join(unsigned[:8]) + (" …" if len(unsigned) > 8 else ""))


def proposals() -> list[dict]:
    """La propuesta, si este servidor la puede llevar: Linux fuera de un contenedor, un núcleo con lockdown sin activar,
    GRUB que Arx sabe actualizar y nada aplicado aún."""
    if not _linux() or applied() or current() != "none" or _in_container():
        return []
    how = backend()
    if how is None:
        return []
    notes = [tr("what changes: {param} is added to the kernel command line ({how}); it takes effect after a reboot",
                param=PARAM, how="grubby" if how == "grubby" else GRUB_DROPIN + " + update-grub"),
             tr("what stops working: hibernation, tuned's processor tuning (MSR writes) and kernel modules without "
                "a signature")]
    if _hibernation_in_use():
        notes.append(tr("in use here: hibernation (resume= is set)"))
    if _tuned_running():
        notes.append(tr("in use here: tuned"))
    notes.append(tr("undo: arx proposals revert {pid}, then reboot", pid=PID))
    return [{"id": PID, "kind": "boot", "title": tr("kernel lockdown in integrity mode (boot parameter {param})",
                                                     param=PARAM),
             "why": tr("from the next boot not even root can change the running kernel: only signed modules and "
                       "kernels load, and kernel memory cannot be written from user space"),
             "notes": notes, "blocked": _blocked(unsigned_modules())}]


# ── GRUB de Debian y Ubuntu: un fichero propio en /etc/default/grub.d ────────
def _grub_cfg_has() -> bool | None:
    """¿Lleva el menú generado el parámetro en alguna línea de núcleo? None si no hay menú que leer."""
    for path in GRUB_CFGS:
        text = _read(path, 8 * 1024 * 1024)
        if text is not None:
            return any(_TOKEN.search(ln) for ln in text.splitlines() if ln.strip().startswith("linux"))
    return None


def _grubd_on() -> bool:
    from arx.modules import integrity, safepath
    try:
        os.makedirs(GRUB_D, 0o755, exist_ok=True)
    except OSError:
        return False
    integrity.register_own(GRUB_DROPIN, DROPIN_TEXT)   # antes de escribir: el aviso inmediato ya lo ve como de Arx
    owner = (0, 0) if hasattr(os, "geteuid") and os.geteuid() == 0 else None
    if safepath.replace_file(GRUB_DROPIN, DROPIN_TEXT.encode(), 0o644, owner=owner) != "ok":
        integrity.retire_own(GRUB_DROPIN)
        return False
    if _cmd(["update-grub"])[0] != 0 or _grub_cfg_has() is not True:
        _grubd_off()
        return False
    return True


def _grubd_off() -> bool:
    from arx.modules import integrity
    integrity.retire_own(GRUB_DROPIN)   # antes de borrar: su desaparición no es un aviso
    try:
        os.unlink(GRUB_DROPIN)
    except FileNotFoundError:
        pass
    except OSError:
        return False
    return _cmd(["update-grub"])[0] == 0


# ── grubby (RHEL, Rocky, Alma, Fedora, Amazon Linux) ─────────────────────────
def _grubby_default_has() -> bool:
    code, out = _cmd(["grubby", "--info=DEFAULT"])
    return code == 0 and any(ln.startswith("args=") and _TOKEN.search(ln) for ln in out.splitlines())


def _grubby_on() -> bool:
    if _cmd(["grubby", "--update-kernel=ALL", f"--args={PARAM}"])[0] == 0 and _grubby_default_has():
        return True
    _grubby_off()
    return False


def _grubby_off() -> bool:
    return _cmd(["grubby", "--update-kernel=ALL", f"--remove-args={PARAM}"])[0] == 0 and not _grubby_default_has()


def _save(entry: dict) -> None:
    st = config.read_json(_state_path(), {}) or {}
    st["lockdown"] = entry
    config.write_json(_state_path(), st)


def apply(pid: str = PID) -> str:
    from arx.modules import response
    if pid != PID:
        return tr("unknown proposal {pid}", pid=pid)
    if applied():
        return tr("proposal {pid} is already applied", pid=PID)
    mode = current()
    if not _linux() or mode is None:
        return tr("not applied: this kernel has no lockdown")
    if mode != "none":
        return tr("not applied: the kernel already runs in lockdown ({mode})", mode=mode)
    if _in_container():
        return tr("not applied: this is a container; the host decides how the kernel boots")
    how = backend()
    if how is None:
        return tr("not applied: Arx writes the boot line only with GRUB (update-grub or grubby)")
    blocked = _blocked(unsigned_modules())
    if blocked:
        return tr("not applied: {why}", why=blocked)
    with config.locked("hardening"):
        if not (_grubby_on() if how == "grubby" else _grubd_on()):
            return tr("not applied: the boot loader did not take {param}. It was left as it was", param=PARAM)
        _save({"applied": True, "via": how, "at": time.time(), "boot_id": _boot_id()})
    response.record({"kind": "proposal_applied", "detail": PARAM, "result": how})
    return tr("done: {param} is on the kernel command line and takes effect after the next reboot. Undo with:  "
              "arx proposals revert {pid}", param=PARAM, pid=PID)


def revert(pid: str = PID) -> str:
    from arx.modules import response
    e = _entry()
    if pid != PID or not e.get("applied"):
        return tr("proposal {pid} is not applied", pid=pid)
    with config.locked("hardening"):
        if not (_grubby_off() if e.get("via") == "grubby" else _grubd_off()):
            return tr("could not undo {pid}: the boot loader did not take the change. Remove {param} from the kernel "
                      "command line by hand", pid=PID, param=PARAM)
        _save({"applied": False, "via": e.get("via"), "reverted_at": time.time()})
    response.record({"kind": "proposal_reverted", "detail": PARAM})
    return tr("undone: {param} is off the kernel command line; the running kernel keeps it until the next reboot",
              param=PARAM)


# ── integridad: lo que cambia en la línea de arranque por la propuesta aprobada ──
def _strip(line) -> str:
    return _STRIP.sub("", str(line))


def expected_boot_change(group: str, added, removed) -> bool:
    """¿Es este cambio del grupo «boot» exactamente el de la propuesta aprobada? Solo el parámetro, en el sentido que
    se aprobó: añadido mientras está aplicada, quitado después de deshacerla. Cualquier otra diferencia en las mismas
    líneas, o el sentido contrario, se avisa como siempre."""
    if group != "boot" or not (added or removed):
        return False
    e = _entry()
    if not e:
        return False
    if sorted(_strip(i) for i in added) != sorted(_strip(i) for i in removed):
        return False
    has_added = any(_TOKEN.search(str(i)) for i in added)
    has_removed = any(_TOKEN.search(str(i)) for i in removed)
    if e.get("applied"):
        return has_added and not has_removed
    return e.get("reverted_at") is not None and has_removed and not has_added
