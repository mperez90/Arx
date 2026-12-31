"""Arx · quitar Arx y todo lo que guarda: `sudo arx uninstall` (y, en Debian, `apt purge arx`, por el gancho de dpkg).

En este orden, para que un corte en cualquier punto deje lo estricto:
  1. el permiso de quitar Arx, comprobado (con cuentas, el de una cuenta: sudo arx authorize-upgrade --remove);
  2. el registro sellado, cerrado («Arx desinstalado por …»), y avisados el testigo y los canales;
  3. los servicios de Arx, parados (el gate, al irse con el permiso, quita su conjunto fijado);
  4. la configuración, las cuentas, los secretos y el estado, borrados;
  5. los conjuntos fijados y sus anclas que queden en bpffs, quitados;
  6. el contador de Arx en el TPM, borrado: lo último.
Mientras quede el contador, una instalación nueva lo ve (las 12 palabras o --start-over). Sin él y sin nada de Arx, una
primera vez. `apt remove` y `dnf remove` (con permiso) conservan el estado, las cuentas y el contador.
"""
from __future__ import annotations

import os
import time

from arx import config, fswalk
from arx.i18n import tr
from arx.modules import vitals
from arx.modules import treeops

GATE_GONE_WAIT_S = 30.0
DENIED = 3            # como `authorize-upgrade --check`: lo único que hace abortar al paquete


def _unfinished_by() -> str | None:
    """Quién empezó el borrado que quedó a medias (su marca), o None si no hay ninguno."""
    from arx import config
    try:
        with open(os.path.join(str(config.state_dir()), UNFINISHED_MARK), encoding="utf-8", newline="\n") as f:
            who = f.read(200).split(" ", 1)[0].strip()
    except OSError:
        return None
    return who[:40] or "root"


def _permit(ctx: dict) -> str | None:
    from arx.modules import upgrade_permit as up
    started = _unfinished_by()
    if started is not None and not _gate_answers():
        # un borrado a medias, ya con los servicios parados: el permiso se comprobó al empezarlo, y sin gate nadie
        # puede comprobar otro (lo que queda es la huella que impide una primera vez libre)
        ctx["by"], ctx["resumed"] = started, True
        return None
    ok, msg = up.check("remove", None, background=ctx["package"])
    if not ok:
        ctx["denied"] = True
        return msg or tr("arx: removing Arx needs a permit:  sudo arx authorize-upgrade --remove")
    p = up.permitted("remove") or {}
    ctx["by"] = str(p.get("by") or "root")
    return None


def _close_log(ctx: dict) -> str | None:
    from arx import notify
    from arx.modules import response, witness
    detail = tr("Arx uninstalled by {by}: its configuration, accounts, state and TPM counter are deleted; what is "
                "installed on this server after this is a new installation", by=ctx["by"])
    extra = {}
    if ctx.get("resumed"):
        # quién lo empezó lo dice la marca (la puede escribir root): «según lo apuntado»; quién lo termina, este proceso
        extra = {"finished_by": _who_runs()}
        detail = tr("an uninstall of Arx left half done (started by {by}, according to what was noted) was finished "
                    "now by {who}: its configuration, accounts, state and TPM counter are deleted", by=ctx["by"],
                    who=extra["finished_by"])
    try:
        response.record({"kind": "arx_uninstalled", "sev": "crit", "detail": detail, "by": ctx["by"], **extra})
    except Exception as e:  # noqa: BLE001 - sin cerrar el registro no se sigue
        vitals.swallowed("uninstall._close_log.record", e)
        return tr("the sealed log could not be closed ({e})", e=type(e).__name__)
    cfg = config.load_config() or {}
    try:
        witness.beat_once(cfg, state="stopped", why=detail[:200], timeout=witness.FINAL_TIMEOUT_S)
    except Exception as e:  # noqa: BLE001 - un testigo que no contesta no impide quitar Arx
        vitals.swallowed("uninstall._close_log.witness", e)
    try:
        notify.send("🚨 Arx: " + detail + ".", cfg, budget_s=20.0)
    except Exception as e:  # noqa: BLE001 - un canal que no contesta tampoco
        vitals.swallowed("uninstall._close_log.notify", e)
    return None


def _who_runs() -> str:
    """Quien repite la orden: su uid, su auid (la sesión con que entró, de /proc/self/loginuid) y su terminal."""
    try:
        with open("/proc/self/loginuid", encoding="ascii", newline="\n") as f:
            auid = f.read(16).strip()
    except OSError:
        auid = "-"
    auid = "-" if auid in ("", "4294967295") else auid
    tty = "-"
    for fd in (0, 1, 2):
        try:
            tty = os.ttyname(fd)
            break
        except OSError:
            continue
    return f"uid {os.getuid()}, auid {auid[:12]}, {tty[:40]}"


def _gate_answers() -> bool:
    from arx.modules import selfprotect
    return selfprotect.ask_gate({"op": "status"}) is not None


def _stop(ctx: dict) -> str | None:
    from arx.modules import service
    _mark, why = _write_mark(ctx)       # desde aquí, sin servicios, un corte se termina repitiendo la orden
    if why:
        return why
    before = os.environ.get("ARX_PKG_SCRIPT")
    os.environ["ARX_PKG_SCRIPT"] = "1"            # como el script del paquete: el gate también se para
    try:
        rc = service.uninstall()
    finally:
        if before is None:
            os.environ.pop("ARX_PKG_SCRIPT", None)
        else:
            os.environ["ARX_PKG_SCRIPT"] = before
    if rc == service.UNINSTALL_PROTECTED:
        ctx["denied"] = True
        return tr("Arx's self-protection is on: open it first (sudo arx protect unlock)")
    end = time.monotonic() + GATE_GONE_WAIT_S
    while _gate_answers():
        if time.monotonic() > end:
            return tr("Arx's gate is still running: look at  systemctl status arx-gate")
        time.sleep(0.5)
    _free_versions()
    return None


def _free_versions() -> None:
    """Las versiones de ZFS y de LVM se quedan, sin lo que las retiene: sin Arx, nadie más lo soltaría."""
    from arx.modules import recovery, snapkeep
    try:
        snapkeep.all_off(recovery._load()["roots"])
        left = snapkeep.free_all(recovery._run)
    except Exception:
        config.log.warning("uninstall: versiones de ZFS o LVM sin soltar", exc_info=True)
        return
    for name in left[:20]:
        print("  " + tr("ZFS still holds a version of Arx. To let it go:  sudo zfs release {tag} {name}",
                        tag=snapkeep.TAG, name=name))


def _dirs() -> list:
    out = []
    for d in (config.config_dir(), config.state_dir()):
        p = os.path.realpath(str(d))
        if p in ("/", os.path.realpath(os.path.expanduser("~"))) or p in out:
            continue
        out.append(p)
    return out


UNFINISHED_MARK = "uninstall-unfinished"   # en el directorio de estado: mientras dura el borrado, cuenta como huella


def _write_mark(ctx: dict) -> tuple[str, str | None]:
    """(ruta, por qué no) de la marca de un borrado a medias: quién lo empezó. Desde que se paran los servicios."""
    from arx import config
    mark = os.path.join(str(config.state_dir()), UNFINISHED_MARK)
    if os.path.exists(mark):
        return mark, None
    try:
        config.write_file(mark, f"{ctx.get('by')} {time.time():.0f}\n")
    except OSError as e:
        return mark, tr("{d} could not be deleted ({e})", d=os.path.dirname(mark), e=e.strerror or type(e).__name__)
    return mark, None


def _is_trace(name: str) -> bool:
    """¿Es un fichero que dice que aquí hubo Arx con cuentas o un gate (accounts.governed_traces, _gate_was_here)?"""
    return name in ("accounts.json", "config.json", "accounts-summary.json") or name.startswith(("incidents", "gate-")) \
        or name.endswith((".tpmkey", ".tpmkey.new"))


def _trace_rank(path: str) -> tuple:
    """Lo que no es huella, primero; de las huellas, la configuración y las cuentas, lo último."""
    name = os.path.basename(path)
    if not _is_trace(name):
        return (0, path)
    last = ("incidents", "gate-", ".tpmkey", "accounts-summary.json", "config.json", "accounts.json")
    return (1, next((i for i, k in enumerate(last) if name.startswith(k) or name.endswith(k) or name == k), 0), path)


def _state(ctx: dict) -> str | None:
    """La configuración, las cuentas, los secretos y el estado, borrados en un orden que un corte deja siempre una
    huella: primero una marca que cuenta como huella, luego lo que no lo es, luego las huellas y la marca, lo último."""
    dirs = [d for d in ctx.get("dirs") or [] if os.path.isdir(d)]
    if not dirs:
        return None
    mark, why = _write_mark(ctx)
    if why:
        return why
    files = []
    # /var y /private/var son lo mismo: se compara la carpeta de verdad (y el nombre: un enlace a la marca no es la marca)
    mark_at = (os.path.realpath(os.path.dirname(mark)), os.path.basename(mark))
    for d in dirs:
        for root, _subdirs, names in fswalk.tree(d, limit=1 << 62):   # entero
            here = os.path.realpath(root)
            files += [os.path.join(root, n) for n in names if (here, n) != mark_at]
    for f in [*sorted(files, key=_trace_rank), mark]:
        try:
            treeops.remove(f, missing_ok=False)
        except FileNotFoundError:
            pass
        except OSError as e:
            return tr("{d} could not be deleted ({e})", d=f, e=e.strerror or type(e).__name__)
    for d in dirs:
        if treeops.rmtree(d, ignore_errors=True):
            continue
        try:                       # el porqué: lo que quede dentro, o lo que diga el núcleo de la carpeta
            treeops.rmdir(d)
        except FileNotFoundError:
            pass
        except OSError as e:
            return tr("{d} could not be deleted ({e})", d=d, e=e.strerror or type(e).__name__)
    return None


def _sets(ctx: dict) -> str | None:
    from arx.modules import bpflsm
    try:
        left = bpflsm.secret_sets()
    except Exception as e:  # noqa: BLE001 - sin bpffs (otro sistema) no hay conjuntos
        vitals.swallowed("uninstall._sets", e)
        return None
    for p in left:
        try:
            from arx.modules import kept
            kept.hush(p)
            bpflsm.discard_set(p)
        except OSError as e:
            return tr("the pinned set {p} could not be removed ({e})", p=p, e=e.strerror or type(e).__name__)
    try:
        from arx.modules import kept
        held = kept.clear_pins()
        if held:
            return tr("still pinned in the kernel: {names}; a restart of the server clears it", names=", ".join(held))
    except Exception as e:  # noqa: BLE001
        vitals.swallowed("uninstall._sets.kshield", e)
    try:                                   # lo de arx-tpm-lock: su programa de sysctl en la raíz, y su mapa y su guarda
        from arx.modules import tpmlock
        tpmlock.release_sysctl(None)
        tpmlock._drop()
    except Exception as e:  # noqa: BLE001
        vitals.swallowed("uninstall._sets.tpmlock", e)
    try:                                   # lo que arx-early-custody dejó cerrado y ningún gate recogió, y su lista
        from arx.modules import custodyboot
        bpflsm.drop_early_custody()
        custodyboot.forget()
    except OSError as e:
        return tr("the pinned set {p} could not be removed ({e})", p=bpflsm.EARLY_CUSTODY, e=e.strerror or type(e).__name__)
    return None


def _counter(ctx: dict) -> str | None:
    from arx import tpmseal
    try:
        if tpmseal.available() and tpmseal._device():
            tpmseal.half_remove()           # la mitad del valor de autorización que guarda el TPM, antes del contador
        tpmseal.nv_remove()
    except (OSError, tpmseal.TPMError) as e:
        return tr("the TPM did not delete Arx's counter ({e}); run  sudo arx uninstall  again", e=e)
    return None


STEPS = ("permit", "close_log", "stop", "state", "sets", "counter")   # en este orden; el contador, lo último


def run(package: bool = False) -> int:
    """0 si se quitó todo; DENIED sin permiso; 1 si un paso no se pudo hacer (lo de después, sin hacer)."""
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        print(tr("This needs root:  sudo arx uninstall"))
        return 1
    ctx = {"package": package, "by": "root", "dirs": _dirs()}
    for name in STEPS:
        why = globals()["_" + name](ctx)      # por su nombre: las pruebas sustituyen cada paso
        if why:
            print("⚠ " + why)
            if name != "permit":
                print(tr("  Nothing after that was done; the TPM counter is still there, so a new installation asks "
                         "for the 12 words. Fix it and run  sudo arx uninstall  again."))
            return DENIED if ctx.get("denied") else 1
    if not package:
        print(tr("✓ Arx's configuration, accounts, state and TPM counter are deleted. Now remove the package:  sudo "
                 "apt purge arx  (or dnf remove arx)"))
    return 0
