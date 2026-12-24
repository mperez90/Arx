"""Arx · bootlock — el lockdown del núcleo en modo «integrity», como propuesta al operador (decisión 0.1.2).

Arx no lo activa de serie: es un parámetro de arranque (`lockdown=integrity`), cambia lo que root puede hacer con el
núcleo en marcha y algunas cosas dejan de funcionar. Se ofrece en `arx proposals` cuando este servidor lo puede llevar,
con lo que cambia, lo que deja de funcionar AQUÍ y cómo deshacerlo; solo lo aplica el operador, con su palabra:

  · qué cambia: desde el arranque siguiente, ni root cambia el núcleo en marcha: solo cargan módulos y núcleos firmados
    y la memoria del núcleo no se escribe desde el espacio de usuario. Lo de Arx en el núcleo sigue igual.
  · qué deja de funcionar: hibernar (suspender a disco), kdump (los volcados de un núcleo caído), los ajustes de tuned
    en los registros del procesador (MSR), las herramientas que usan /dev/mem, los puertos de E/S o los registros PCI
    directamente, y cualquier módulo sin firma (los de DKMS sin firmar: ZFS, VirtualBox, controladores de terceros).
    Con un módulo sin firma cargado ahora no se aplica: al reiniciar ya no cargaría. Mientras está aplicada, un módulo
    sin firma instalado para un núcleo que puede arrancar es un aviso alto (findings), antes de reiniciar.
  · cómo se deshace: `arx proposals revert boot:lockdown-integrity` y reiniciar.

Dónde se escribe: en Debian y Ubuntu, un fichero propio en /etc/default/grub.d y `update-grub`; en la familia RHEL
(Fedora, Amazon Linux), `grubby --update-kernel=ALL --args`. Con otro cargador de arranque no se ofrece (la puntuación
de endurecimiento dice cómo hacerlo a mano). Lo que cambia en la línea de arranque por la propuesta aprobada (el
fichero de GRUB que reescribe grubby, /proc/cmdline tras reiniciar) no es un aviso de integridad, una sola vez: al
aplicar o deshacer se guarda la transición exacta de cada fichero (resumen antes → después) y, para /proc/cmdline, solo
el parámetro en el sentido aprobado y solo en el arranque siguiente; se adopta una vez y se borra (expected_boot_change).
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
import time

from arx import config, fswalk, runcmd
from arx.i18n import tr
from arx.modules import statsig
from arx.textio import textlines
from arx.statelock import serialized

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
KEXEC_CRASH = "/sys/kernel/kexec_crash_loaded"
KDUMP_UNITS = ("kdump.service", "kdump-tools.service")
MODULES_DIR = "/lib/modules"
BOOT_DIR = "/boot"
EXTRA_DIRS = ("updates", "extra", "weak-updates")   # lo que no viene con el núcleo (DKMS, kmod de terceros)
SIG_MAGIC = b"~Module signature appended~\n"
DECOMPRESS_MAX = 256 * 1024 * 1024
SCAN_EVERY_S = 300.0
EXPECT_TTL_S = 14 * 86400.0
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
        with open(path, encoding="utf-8", errors="replace", newline="\n") as f:
            return f.read(limit).strip()
    except OSError:
        return None


def _cmd(argv: list[str], admin: bool = False) -> tuple[int, str]:
    """(código, salida) de un programa del sistema con plazo; (-1, "") si no se pudo lanzar o no acabó. `admin`: lo que
    reescribe el arranque (update-grub, grubby), como lo lanzaría la distribución: con su idioma (los títulos del menú
    de GRUB) y el PATH de servicio (runcmd.admin_env)."""
    try:
        r = runcmd.run(argv, capture_output=True, text=True, errors="replace", timeout=CMD_TIMEOUT_S,
                       **({"env": runcmd.admin_env()} if admin else {}))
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
    if runcmd.tool("grubby"):
        return "grubby"
    if runcmd.tool("update-grub") and os.path.isfile(GRUB_DEFAULT):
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


def _unit_active(unit: str) -> bool:
    if not runcmd.tool("systemctl"):
        return False
    try:
        return runcmd.run(["systemctl", "is-active", "--quiet", unit], capture_output=True, timeout=5).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _kdump_in_use() -> bool:
    """Un núcleo de volcado cargado ahora, o el servicio de kdump (RHEL) o kdump-tools (Debian, Ubuntu) en marcha."""
    return _read(KEXEC_CRASH, 16) == "1" or any(_unit_active(u) for u in KDUMP_UNITS)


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
             tr("what stops working: hibernation, kdump crash dumps, tuned's processor tuning (MSR writes), tools that "
                "use /dev/mem, I/O ports or PCI registers directly, and kernel modules without a signature")]
    if _hibernation_in_use():
        notes.append(tr("in use here: hibernation (resume= is set)"))
    if _kdump_in_use():
        notes.append(tr("in use here: kdump"))
    if _tuned_running():
        notes.append(tr("in use here: tuned"))
    on_disk = sorted({os.path.basename(m) for ms in unsigned_installed().values() for m in ms})
    if on_disk:
        notes.append(tr("installed without a signature (they would not load after the reboot): {mods}",
                        mods=", ".join(on_disk[:8]) + (" …" if len(on_disk) > 8 else "")))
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
            return any(_TOKEN.search(ln) for ln in textlines(text) if ln.strip().startswith("linux"))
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
    if _cmd(["update-grub"], admin=True)[0] != 0 or _grub_cfg_has() is not True:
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
    return _cmd(["update-grub"], admin=True)[0] == 0


# ── grubby (RHEL, Rocky, Alma, Fedora, Amazon Linux) ─────────────────────────
def _grubby_default_has() -> bool:
    code, out = _cmd(["grubby", "--info=DEFAULT"])
    return code == 0 and any(ln.startswith("args=") and _TOKEN.search(ln) for ln in textlines(out))


def _grubby_on() -> bool:
    if _cmd(["grubby", "--update-kernel=ALL", f"--args={PARAM}"], admin=True)[0] == 0 and _grubby_default_has():
        return True
    _grubby_off()
    return False


def _grubby_off() -> bool:
    return _cmd(["grubby", "--update-kernel=ALL", f"--remove-args={PARAM}"], admin=True)[0] == 0 and \
        not _grubby_default_has()


@serialized("hardening")
def _save(entry: dict) -> None:
    st = config.read_json(_state_path(), {}) or {}
    st["lockdown"] = entry
    config.write_json(_state_path(), st)


def _boot_files() -> list[str]:
    """Los ficheros de la línea de arranque que vigila la integridad y que el cargador puede reescribir al aplicar o
    deshacer (sin /proc/cmdline, que cambia al reiniciar, ni el fichero propio de Arx, que ya es suyo)."""
    from arx.modules import integrity
    return [p for p in integrity.groups().get("boot", []) if p not in (CMDLINE, GRUB_DROPIN)]


def _states(paths) -> dict:
    from arx.modules import integrity
    return {p: integrity.state(p, "boot") for p in paths}


def _token_only(added, removed, direction: str | None) -> bool:
    """¿La diferencia entre las líneas es solo el parámetro, en ese sentido («add» o «remove»)?"""
    if not (added or removed) or sorted(_strip(i) for i in added) != sorted(_strip(i) for i in removed):
        return False
    has_added = any(_TOKEN.search(str(i)) for i in added)
    has_removed = any(_TOKEN.search(str(i)) for i in removed)
    return (has_added and not has_removed) if direction == "add" else \
        (has_removed and not has_added) if direction == "remove" else False


def _transitions(before: dict, after: dict, direction: str) -> dict:
    """{ruta: {from, to}} de lo que el cargador cambió, solo si cambió exactamente el parámetro en ese sentido."""
    out = {}
    for path, a in after.items():
        b = before.get(path)
        if not a or not b or a.get("sha") == b.get("sha") or not (a.get("ok") and b.get("ok")):
            continue
        new, old = {str(x) for x in a.get("canon") or ()}, {str(x) for x in b.get("canon") or ()}
        if _token_only(tuple(new - old), tuple(old - new), direction):
            out[path] = {"from": b.get("sha"), "to": a.get("sha"), "at": time.time()}
    return out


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
        files = _boot_files()
        before = _states(files)
        if not (_grubby_on() if how == "grubby" else _grubd_on()):
            return tr("not applied: the boot loader did not take {param}. It was left as it was", param=PARAM)
        boot = _boot_id()
        _save({"applied": True, "via": how, "at": time.time(), "boot_id": boot,
               "expect": _transitions(before, _states(files), "add"),
               "expect_cmdline": {"dir": "add", "boot_id": boot, "at": time.time()}})
    response.record({"kind": "proposal_applied", "detail": PARAM, "result": how})
    return tr("done: {param} is on the kernel command line and takes effect after the next reboot. Undo with:  "
              "arx proposals revert {pid}", param=PARAM, pid=PID)


def revert(pid: str = PID) -> str:
    from arx.modules import response
    e = _entry()
    if pid != PID or not e.get("applied"):
        return tr("proposal {pid} is not applied", pid=pid)
    with config.locked("hardening"):
        files = _boot_files()
        before = _states(files)
        if not (_grubby_off() if e.get("via") == "grubby" else _grubd_off()):
            return tr("could not undo {pid}: the boot loader did not take the change. Remove {param} from the kernel "
                      "command line by hand", pid=PID, param=PARAM)
        boot = _boot_id()
        # la vuelta atrás del cmdline solo si este arranque lo llevaba (si aún no se había reiniciado, no cambia)
        cmd = {"dir": "remove", "boot_id": boot, "at": time.time()} if _TOKEN.search(_read(CMDLINE) or "") else None
        _save({"applied": False, "via": e.get("via"), "reverted_at": time.time(),
               "expect": _transitions(before, _states(files), "remove"), **({"expect_cmdline": cmd} if cmd else {})})
    response.record({"kind": "proposal_reverted", "detail": PARAM})
    return tr("undone: {param} is off the kernel command line; the running kernel keeps it until the next reboot",
              param=PARAM)


# ── integridad: lo que cambia en la línea de arranque por la propuesta aprobada, una sola vez ──
def _strip(line) -> str:
    return _STRIP.sub("", str(line))


def expected_boot_change(path: str, group: str, before: dict | None, after: dict | None, added, removed) -> bool:
    """¿Es este cambio del grupo «boot» el que dejó la propuesta al aplicarla o deshacerla? Un fichero, solo con la
    transición exacta que se guardó (su resumen antes → después); /proc/cmdline, solo el parámetro en el sentido
    aprobado y solo en el primer arranque después. Cada expectativa vale UNA vez: se consume al mirarla, coincida o no.
    Lo demás (otra diferencia en las mismas líneas, el sentido contrario, una retirada posterior) se avisa como siempre."""
    if group != "boot" or after is None:
        return False
    with config.locked("hardening"):
        st = config.read_json(_state_path(), {}) or {}
        e = st.get("lockdown")
        if not isinstance(e, dict):
            return False
        if path == CMDLINE:
            exp = e.get("expect_cmdline")
            if not isinstance(exp, dict) or exp.get("boot_id") == _boot_id():
                return False   # aún en el arranque en que se aprobó: la línea en marcha no ha cambiado
            e.pop("expect_cmdline", None)
            ok = _token_only(added, removed, exp.get("dir"))
        else:
            exp = (e.get("expect") or {}).pop(path, None)
            if not isinstance(exp, dict):
                return False
            ok = (before or {}).get("sha") == exp.get("from") and after.get("sha") == exp.get("to")
        config.write_json(_state_path(), st)
    return ok


def settle() -> None:
    """Tras cada comparación de integridad: la expectativa de /proc/cmdline vale solo para el primer arranque después
    de aprobar o deshacer (si en él no cambió, se borra igual), y las de ficheros caducan a los EXPECT_TTL_S."""
    with config.locked("hardening"):
        st = config.read_json(_state_path(), {}) or {}
        e = st.get("lockdown")
        if not isinstance(e, dict):
            return
        changed = False
        exp = e.get("expect_cmdline")
        if isinstance(exp, dict) and exp.get("boot_id") != _boot_id():
            e.pop("expect_cmdline", None)
            changed = True
        files = e.get("expect") if isinstance(e.get("expect"), dict) else {}
        old = [p for p, x in files.items() if not isinstance(x, dict) or time.time() - float(x.get("at") or 0) > EXPECT_TTL_S]
        for p in old:
            files.pop(p, None)
            changed = True
        if changed:
            config.write_json(_state_path(), st)


# ── módulos sin firma para el núcleo del próximo arranque ────────────────────
_sig_cache: dict = {}
_scan: dict = {"at": None, "out": {}}


def _tail_of_stream(chunks) -> bytes:
    tail, total = b"", 0
    for c in chunks:
        total += len(c)
        if total > DECOMPRESS_MAX:
            raise ValueError("too big")
        tail = (tail + c)[-len(SIG_MAGIC):]
    return tail


def _read_chunks(f, size: int = 1 << 20):
    while True:
        c = f.read(size)
        if not c:
            return
        yield c


def _decompressed_tail(path: str) -> bytes | None:
    """El final del módulo descomprimido (.ko.xz, .ko.gz, .ko.zst): la firma va dentro, antes de comprimir."""
    import gzip
    import lzma
    if path.endswith(".xz"):
        d = lzma.LZMADecompressor()
        with open(path, "rb") as f:
            return _tail_of_stream(d.decompress(c, max_length=-1) for c in _read_chunks(f))
    if path.endswith(".gz"):
        with gzip.open(path, "rb") as f:
            return _tail_of_stream(_read_chunks(f))
    if path.endswith(".zst"):
        try:
            from compression import zstd   # Python 3.14
            with zstd.open(path, "rb") as f:
                return _tail_of_stream(_read_chunks(f))
        except ImportError:
            pass
        exe, env = runcmd.prepare(["zstd"])   # el del sistema y con el entorno mínimo, como runcmd.run
        if not os.path.exists(exe):
            return None
        p = subprocess.Popen(["zstd", "-dcq", "--", path], executable=exe, env=env, stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL)
        try:
            return _tail_of_stream(_read_chunks(p.stdout))
        finally:
            p.kill()
            p.wait(timeout=5)
    return None


def module_signed(path: str) -> bool | None:
    """¿Lleva el módulo una firma añadida? None si no se puede saber (formato que no se sabe abrir)."""
    try:
        st = os.stat(path)
    except OSError:
        return None
    key = (path, statsig.settling(st))
    if key in _sig_cache:
        return _sig_cache[key]
    try:
        if path.endswith(".ko"):
            with open(path, "rb") as f:
                f.seek(max(0, st.st_size - len(SIG_MAGIC)))
                tail = f.read()
        else:
            tail = _decompressed_tail(path)
    except Exception:  # noqa: BLE001 - ilegible o con otro formato: no se sabe
        tail = None
    res = None if tail is None else tail == SIG_MAGIC
    if len(_sig_cache) > 4096:
        _sig_cache.clear()
    _sig_cache[key] = res
    return res


def _bootable_kernels() -> list[str]:
    """Las versiones de núcleo instaladas que pueden arrancar (con /boot/vmlinuz-<versión> y sus módulos)."""
    try:
        vers = sorted(os.listdir(MODULES_DIR))
    except OSError:
        return []
    return [v for v in vers if os.path.exists(os.path.join(BOOT_DIR, f"vmlinuz-{v}"))]


def unsigned_installed() -> dict[str, list[str]]:
    """{versión: [rutas]} de los módulos de fuera del núcleo (DKMS, kmod) instalados sin firma para un núcleo que puede
    arrancar. Lo de dentro del núcleo lo firma la distribución."""
    out: dict[str, list[str]] = {}
    for ver in _bootable_kernels():
        for sub in EXTRA_DIRS:
            for root, _dirs, files in fswalk.tree(os.path.join(MODULES_DIR, ver, sub)):
                for name in sorted(files):
                    if re.search(r"\.ko(?:\.(?:xz|gz|zst))?$", name):
                        path = os.path.join(root, name)
                        if module_signed(path) is False:
                            out.setdefault(ver, []).append(path)
    return out


def findings(now: float | None = None) -> list[dict]:
    """Para el guardián, mientras la propuesta está aplicada: un aviso alto por cada núcleo que puede arrancar con módulos
    instalados sin firma (un DKMS nuevo, p. ej. ZFS), ANTES de reiniciar: con lockdown=integrity no cargarían. Se mira
    cada SCAN_EVERY_S; la huella va por núcleo y por los módulos que faltan."""
    if not applied():
        return []
    now = time.time() if now is None else now
    if _scan["at"] is None or not 0 <= now - _scan["at"] < SCAN_EVERY_S:
        _scan["at"], _scan["out"] = now, unsigned_installed()
    out = []
    for ver, paths in sorted(_scan["out"].items()):
        names = sorted({os.path.basename(p) for p in paths})
        out.append({"sev": "high", "kind": "boot_module_unsigned", "item": ver,
                    "detail": tr("kernel {ver} has modules without a signature ({mods}): with {param} they will not "
                                 "load after the next reboot", ver=ver, param=PARAM,
                                 mods=", ".join(names[:8]) + (" …" if len(names) > 8 else "")),
                    "why": tr("the boot line approved in arx proposals only loads signed modules; if one of these is "
                              "needed to boot (a ZFS root, a storage or network driver), sign it or undo the proposal "
                              "(arx proposals revert {pid}) before rebooting", pid=PID),
                    "target": {"kernel": ver, "modules": paths[:32]},
                    "fp_key": f"boot_module_unsigned|{ver}|{'|'.join(names)}"})
    return out
