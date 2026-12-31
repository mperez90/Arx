"""Arx · tpmlock: la mitad del valor de autorización que guarda el TPM, leída y cerrada pronto en el arranque.

`arx-tpm-lock.service` corre antes de sysinit.target (y del gate): lee la mitad del índice NV y la cierra (tpmseal), y
deja lo que el gate necesita en un mapa BPF fijado: el resultado y el valor de las dos mitades. El gate, ya con su
guarda cargada, lo toma, lo pone a ceros y quita el mapa. Sin TPM, o con un TPM que no contesta: no hace nada.
"""
from __future__ import annotations

import json
import os
import re
import struct
import time

from arx.i18n import tr
from arx.modules import vitals

# con el prefijo de los conjuntos (bpflsm.PIN_PREFIX), sin ser un directorio (secret_sets no lo cuenta): en cuanto hay un
# conjunto con su gate vivo, nadie más crea en bpffs un nombre así (bpflsm.sec_name_program)
PIN = "/sys/fs/bpf/arx-sec-tpm-half"
MAP_NAME = b"arx_tpm_half"
# lo que dio half_start, por su número (1…); «next»: lo que deja el gate que sale en un soft-reboot para el siguiente (el
# valor cubierto con la mitad del disco, tpmseal.half_wrap: el índice sigue cerrado y systemd no guarda nada)
STATES = ("ok", "created", "locked", "replaced", "gone", "next")
VALUE = 1 + 32 + 34       # el resultado y, con «ok» o «created», la mitad del TPM y el nombre del índice (no el valor:
                          # sin la mitad del disco no sirve, y el gate lo deriva y lo comprueba)
UNIT = "arx-tpm-lock.service"
UNIT_PATH = f"/etc/systemd/system/{UNIT}"


PROG_PIN, LINK_PIN, COUNT_PIN = PIN + "-prog", PIN + "-link", PIN + "-count"
# el programa de sysctl de Arx (sysctlguard.program), puesto por arx-tpm-lock en la raíz de cgroups: con
# kernel.ftrace_enabled a 0 los programas de trampolín no corren (tampoco la guarda de una sola apertura), así que nadie lo
# pone a 0 hasta que el gate tiene el suyo. Fijado aquí para que el gate lo suelte (release_sysctl)
SYSCTL_PIN = PIN + "-sysctl"
CGROUP_ROOTS = ("/sys/fs/cgroup", "/sys/fs/cgroup/unified")
EPERM = 1


def once_program(map_id: int, map_id_off: int, count_fd: int, map_arg: int = 0) -> bytes:
    """security_bpf_map: un descriptor de ESE mapa (por su id, de cualquier forma: el pin, su id, un iterador) se da UNA
    vez; las demás se niegan y se cuentan (en el mapa de la cuenta, su clave 0). `map_arg`: dónde va el mapa entre los
    argumentos del gancho (por su nombre en el BTF: map_arg)."""
    from arx.modules import bpflsm as b
    return b.assemble([
        b.mov_reg(6, 1),
        b.ldx_dw(1, 6, 8 * map_arg),           # struct bpf_map *
        ("jeq_imm", 1, 0, "allow"),
        b.ldx_w(8, 1, map_id_off),
        ("jne_imm", 8, map_id, "allow"),
        b.st_w(10, -4, 0),
        b.ld_map_fd(1, count_fd), b.mov_reg(2, 10), b.add_imm(2, -4),
        b.call(b.HELPER_MAP_LOOKUP),
        ("jeq_imm", 0, 0, "allow"),
        b.ldx_dw(1, 0, 0),
        b.mov_reg(2, 1), b.add_imm(2, 1),
        b.stx_dw(0, 2, 0),                     # una apertura más
        ("jeq_imm", 1, 0, "allow"),            # la primera
        b.mov_imm(0, -EPERM),
        b.exit_(),
        "allow",
        b.mov_imm(0, 0),
        b.exit_(),
    ])


BPF_MODIFY_RETURN = 26
FTRACE_ENABLED = "/proc/sys/kernel/ftrace_enabled"


def _ftrace_on(path: str = FTRACE_ENABLED) -> bool:
    """¿Llama el núcleo a los programas de trampolín? Con kernel.ftrace_enabled=0, ni el gancho LSM ni BPF_MODIFY_RETURN
    corren (el programa sigue enganchado y no decide nada). Sin el fichero (un núcleo sin ftrace), el trampolín se
    parchea sin él: sí."""
    try:
        with open(path, encoding="ascii", newline="\n") as f:
            return f.read().strip() != "0"
    except FileNotFoundError:
        return True
    except OSError as e:
        vitals.swallowed("tpmlock._ftrace_on", e)
        return False


LSM_HOOK, FMOD_HOOK = "bpf_lsm_bpf_map", "security_bpf_map"


def map_arg(btf, func: str) -> int | None:
    """Dónde va `map` entre los argumentos de esa función según el BTF del núcleo (sin el sufijo para el verificador)."""
    from arx.modules import kbrake
    params = kbrake.func_params(btf, func) or []
    return params.index("map") if "map" in params else None


def _hook(btf) -> tuple[int, int | None, int | None, int] | None:
    """(id en el BTF, tipo de programa, tipo de enganche, argumento del mapa) para la guarda: el gancho LSM de bpf(2)
    con bpf en lsm=; sin él, security_bpf_map por BPF_MODIFY_RETURN (el mismo programa: lo que devuelve, 0 o -EPERM, es
    lo que da la función). None si el núcleo no tiene ninguno de los dos con su argumento `map`."""
    from arx.modules import bpflsm as b
    from arx.modules import hookmode
    if hookmode.mode() == hookmode.LSM:
        hook, arg = btf.find(b.BTF.KIND_FUNC, LSM_HOOK), map_arg(btf, LSM_HOOK)
        if hook is not None and arg is not None:
            return hook, None, None, arg
    hook, arg = btf.find(b.BTF.KIND_FUNC, FMOD_HOOK), map_arg(btf, FMOD_HOOK)
    return (hook, b.BPF_PROG_TYPE_TRACING, BPF_MODIFY_RETURN, arg) if hook is not None and arg is not None else None


def guard_possible() -> bool:
    """¿Admite este núcleo la guarda de una sola apertura (bpf-lsm, o BPF_MODIFY_RETURN sobre security_bpf_map)?"""
    from arx.modules import bpflsm as b
    try:
        btf = b.kernel_btf()
        return btf.member("bpf_map", "id") is not None and _hook(btf) is not None and _ftrace_on()
    except (OSError, ValueError) as e:
        vitals.swallowed("tpmlock.guard_possible", e)
        return False


def _guard(map_fd: int) -> bool:
    """El programa de una sola apertura sobre el mapa recién hecho, con su cuenta, y los tres clavados. False si no se
    pudo (sin bpf-lsm en este núcleo): entonces la unidad no deja nada y el gate lee el índice él mismo."""
    from arx.modules import bpflsm as b
    fds = []
    try:
        btf = b.kernel_btf()
        hook, off = _hook(btf), btf.member("bpf_map", "id")
        if hook is None or off is None:
            return False
        count = b.map_create(4, 8, 1, b"arx_tpm_half_n", kind=b.BPF_MAP_TYPE_ARRAY)
        fds.append(count)
        prog, _log = b.prog_load(once_program(b.map_info(map_fd)["id"], off, count, hook[3]), hook[0], b"arx_tpm_once",
                                 prog_type=hook[1], attach_type=hook[2])
        fds.append(prog)
        link = b.attach(prog)
        fds.append(link)
        if not _ftrace_on():
            raise OSError(0, "kernel.ftrace_enabled is 0: the guard would not run")
        for fd, path in ((count, COUNT_PIN), (prog, PROG_PIN), (link, LINK_PIN)):
            b.obj_pin(fd, path)
        return True
    except (OSError, ValueError) as e:
        vitals.swallowed("tpmlock._guard", e)
        for path in (COUNT_PIN, PROG_PIN, LINK_PIN):
            try:
                os.unlink(path)
            except OSError:
                pass
        return False
    finally:
        for fd in fds:
            os.close(fd)


def _cg_root():
    """La raíz de cgroup2 (o la unified/ de un árbol híbrido), abierta; None si no hay."""
    from arx import cgroupfs
    for path in CGROUP_ROOTS:
        try:
            return cgroupfs.Root(path)
        except OSError:
            continue
    return None


def sysctl_guard() -> bool:
    """El programa de sysctl de Arx, el mismo del gate (sysctlguard.load), con mapas propios, en la raíz de cgroups y
    fijado: hasta que el gate pone el suyo, nadie escribe en kernel.ftrace_enabled ni en net.core.bpf_jit_enable otro
    valor que el bueno (leer pasa siempre, y escribir el bueno también: el sysctl.d de la distribución). True si quedó."""
    from arx.modules import bpflsm as b
    from arx.modules import sysctlguard as sg
    root = _cg_root()
    if root is None:
        return False
    maps: dict[str, int] = {}
    try:
        for name in sg.OWN_MAPS:
            ks, vs, n, kname = b.SEC_MAP_SPECS[name]
            maps[name] = b.map_create(ks, vs, n, kname, flags=b.BPF_F_RDONLY_PROG if name in b.SEC_RDONLY_PROG else 0)
        b.map_update(maps["occupied"], struct.pack("<I", 0), struct.pack("<I", b.SET_SCHEMA))   # ocupado: decide
        b.seed_tries(maps["tries"])
        fd = sg.load(sg.offsets(), maps)
        try:
            sg.attach(root.fd, fd)
            try:
                b.obj_pin(fd, SYSCTL_PIN)
            except OSError:
                sg.detach(root.fd, fd)
                raise
        finally:
            os.close(fd)
        return True
    except (OSError, ValueError) as e:
        vitals.swallowed("tpmlock.sysctl_guard", e)
        return False
    finally:
        for fd in maps.values():
            os.close(fd)
        root.close()


def sysctl_held(exit_us: int | None = None) -> bool:
    """¿Sigue puesto en la raíz el programa de sysctl de arx-tpm-lock, y es el suyo (cargado antes de que ella saliera)?"""
    from arx.modules import bpflsm as b
    from arx.modules import sysctlguard as sg
    root = _cg_root()
    if root is None:
        return False
    try:
        fd = b.obj_get(SYSCTL_PIN)
    except OSError:
        root.close()
        return False
    try:
        raw = b.obj_info(fd, 128)
        prog_id, load_ns = struct.unpack_from("<I", raw, 4)[0], struct.unpack_from("<Q", raw, 40)[0]   # bpf_prog_info
        if exit_us is not None and load_ns // 1000 > exit_us:
            return False                      # hecho después de que saliera la unidad: no es el suyo
        return prog_id in sg.attached(root.fd)[1]
    except (OSError, ValueError, struct.error) as e:
        vitals.swallowed("tpmlock.sysctl_held", e)
        return False
    finally:
        os.close(fd)
        root.close()


def release_sysctl(gate_id: int | None) -> bool:
    """El gate, con el suyo ya puesto en la raíz (`gate_id`, comprobado aquí antes de soltar nada), quita el de
    arx-tpm-lock; con None (protect off, la retirada), lo quita sin más. True si había uno y salió."""
    from arx.modules import bpflsm as b
    from arx.modules import sysctlguard as sg
    if not os.path.lexists(SYSCTL_PIN):
        return False
    root = _cg_root()
    if root is None:
        return False
    try:
        if gate_id is not None and int(gate_id) not in sg.attached(root.fd)[1]:
            return False                      # sin el del gate puesto, el de arx-tpm-lock se queda
        fd = b.obj_get(SYSCTL_PIN)
        try:
            sg.detach(root.fd, fd)
        except OSError as e:
            vitals.swallowed("tpmlock.release_sysctl.detach", e)   # ya no estaba puesto
        finally:
            os.close(fd)
        os.unlink(SYSCTL_PIN)
        return True
    except (OSError, ValueError) as e:
        vitals.swallowed("tpmlock.release_sysctl", e)
        return False
    finally:
        root.close()


def leave(state: str, h: bytes | None, name: bytes | None) -> bool:
    """Deja en el mapa fijado el resultado y, si los hay, la mitad del TPM y el nombre del índice. False si no se pudo
    (sin bpffs: el gate lo lee él mismo, y lo verá cerrado: lo dice)."""
    from arx.modules import bpflsm
    if state not in STATES:
        return False
    full = h is not None and len(h) == 32 and name is not None and len(name) == 34
    value = struct.pack("<B", STATES.index(state) + 1) + (h + name if full else b"\0" * 66)
    fd = -1
    try:
        for path in (PIN, PROG_PIN, LINK_PIN, COUNT_PIN):
            try:
                os.unlink(path)             # lo de un arranque anterior que no se tomó: se sustituye
            except FileNotFoundError:
                pass
        fd = bpflsm.map_create(4, VALUE, 1, MAP_NAME, kind=bpflsm.BPF_MAP_TYPE_ARRAY)
        bpflsm.map_update(fd, struct.pack("<I", 0), value)
        if not _guard(fd):
            return False                    # sin la guarda de una sola apertura, nada en bpffs
        bpflsm.obj_pin(fd, PIN)
        return True
    except (OSError, ValueError) as e:
        vitals.swallowed("tpmlock.leave", e)
        return False
    finally:
        if fd >= 0:
            os.close(fd)


def _unit_exit_us() -> int | None:
    """Cuándo salió arx-tpm-lock en este arranque (µs del reloj monótono, lo dice PID 1); 0 si no corrió, None si systemd
    no contesta."""
    return _mono("ExecMainExitTimestampMonotonic", UNIT)


def _remade(exit_us: int | None) -> bool:
    """¿Falta la guarda, o se hizo después de que saliera la unidad? (alguien la rehízo)"""
    from arx.modules import bpflsm
    try:
        pfd = bpflsm.obj_get(PROG_PIN)
    except OSError:
        return True
    try:
        os.stat(LINK_PIN)
        load_ns = struct.unpack_from("<Q", bpflsm.obj_info(pfd, 128), 40)[0]   # bpf_prog_info.load_time
    except OSError:
        return True
    finally:
        os.close(pfd)
    return exit_us is None or load_ns // 1000 > exit_us


def _drop() -> None:
    for path in (PIN, PROG_PIN, LINK_PIN, COUNT_PIN):
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass
        except OSError as e:
            vitals.swallowed("tpmlock._drop", e)


def present() -> bool:
    """¿Hay algo fijado con los nombres de la unidad temprana? (sin abrirlo: la guarda contaría la apertura)"""
    return any(os.path.lexists(p) for p in (PIN, PROG_PIN, LINK_PIN, COUNT_PIN))


def left_by_gate() -> bool:
    """¿Lo que hay es lo que dejó el gate anterior al salir (y no otro mapa de la unidad temprana)? Lo lee, lo pone a
    ceros y lo quita, como `take`: se pregunta cuando el valor ya llegó por systemd y este sobra."""
    from arx import tpmseal
    got = None
    try:
        got = take()
    except tpmseal.SealUnavailable:
        pass                                # sin saber de cuándo es, no se da por suyo
    finally:
        _drop()
    return got is not None and got[0] == "next"


def take() -> tuple[str, bytes | None, bytes | None] | None:
    """(resultado, mitad o None, nombre o None) de lo que dejó la unidad; puesto a ceros y quitado, con su guarda.
    None si no hay nada. («read», None, None) si alguien lo abrió antes que el gate (la guarda niega esta apertura) o
    rehízo la guarda: se trata como un índice ya leído en este arranque. Si systemd no dice cuándo salió la unidad,
    SealUnavailable con el mapa sin abrir (la apertura es una sola): se pide otra vez."""
    from arx import tpmseal
    from arx.modules import bpflsm
    if not present():
        return None
    exit_us = _unit_exit_us()
    if exit_us is None:
        raise tpmseal.SealUnavailable("systemd does not answer yet when the early read of the TPM half ended")
    gate_us = _mono("InactiveEnterTimestampMonotonic", "arx-gate.service")
    if gate_us is None:
        raise tpmseal.SealUnavailable("systemd does not answer yet when the gate before this one ended")
    try:
        fd = bpflsm.obj_get(PIN)            # esta apertura es la que cuenta la guarda: la primera, o se niega
    except OSError as e:
        if getattr(e, "errno", None) != EPERM:
            return None                     # no hay mapa (sin la unidad, o sin bpf-lsm: el gate lee él mismo)
        _drop()
        return "read", None, None
    held = True
    try:
        raw = bpflsm._elem(bpflsm.BPF_MAP_LOOKUP_ELEM, fd, struct.pack("<I", 0), b"\0" * VALUE)[:VALUE]
        bpflsm.map_update(fd, struct.pack("<I", 0), b"\0" * VALUE)
        # lo que dejó el gate al salir, con la guarda de su salida; lo de la unidad temprana, con la de la suya
        by_gate = raw[:1] == bytes([STATES.index("next") + 1])
        since = (max(exit_us, gate_us) if by_gate else exit_us) or None
        held = not _remade(since) and _ftrace_on() and sysctl_held(since)
    except OSError as e:
        vitals.swallowed("tpmlock.take", e)
        raw = b""
    finally:
        os.close(fd)
        _drop()
    if not held:
        return "read", None, None           # sin la guarda corriendo (rehecha, o el trampolín parado), como ya leído
    if len(raw) != VALUE or not 1 <= raw[0] <= len(STATES):
        return None
    state, h, name = STATES[raw[0] - 1], raw[1:33], raw[33:67]
    if state in ("ok", "created", "next") and any(h):
        return state, h, name
    return state, None, None


def run_unit() -> int:
    """Lo que hace arx-tpm-lock.service: leer y cerrar, y dejarlo al gate. Siempre 0 (nunca para el arranque)."""
    from arx import tpmseal
    try:
        if not tpmseal.available():
            return 0
        if not _ftrace_on():
            print(tr("arx-tpm-lock: kernel.ftrace_enabled is 0 in this boot: the programs that would guard the TPM half "
                     "do not run, so it is left to Arx's gate"), flush=True)
            return 0
        if not guard_possible():
            return 0                        # sin la guarda de una sola apertura: lo lee el gate él mismo
        if not sysctl_guard():
            return 0                        # sin poder fijar ftrace_enabled hasta el gate: tampoco
        if not _ftrace_on():                # lo puso a 0 alguien antes de que se pusiera el de sysctl
            release_sysctl(None)
            return 0
        state = tpmseal.half_start(create=False)
    except (OSError, ValueError, tpmseal.TPMError) as e:
        if _leave_read():
            return 0
        print(tr("arx-tpm-lock: the TPM did not answer ({e}); Arx's gate tries again when it starts", e=str(e)[:160]),
              flush=True)
        return 0
    if state == "unused":
        release_sysctl(None)                # nada que cerrar: el índice lo crea el gate, si la protección está puesta
        return 0
    if state == "locked":
        return 0                            # otro llegó antes en este arranque: el gate lo verá y lo dirá
    leave(state, tpmseal._half.get("h"), tpmseal._half.get("name"))
    tpmseal._half.update(auth=None, h=None, name=None)
    return 0


def _leave_read() -> bool:
    """El TPM dejó de contestar con la mitad ya leída: se cierra el índice (con sus intentos) y se deja al gate, que
    comprueba el valor contra lo apuntado y el testigo. False si no se llegó a leer nada."""
    from arx import tpmseal
    kept = list(tpmseal._read.values())     # solo el índice apuntado (half_start): sin volver a preguntar cuál es, que
    tpmseal._read.clear()                   # lo apuntado también lo abre el TPM
    if not kept:
        return False
    name, h = kept[-1]
    for wait in (*LOCK_WAITS, None):
        try:
            tpmseal.half_lock()
            break
        except (OSError, ValueError, tpmseal.TPMError) as e:
            vitals.swallowed("tpmlock._leave_read", e)      # lo cierra el gate, o la guardiana
            if wait is not None:
                time.sleep(wait)
    return leave("ok", h, name)


# lo que PID 1 apunta al empezar y al terminar de arrancar una unidad (SD_MESSAGE_UNIT_STARTING, _STARTED; también el
# de initrd): una unidad que empezó antes que arx-tpm-lock cuenta aunque termine después
STARTED_MSGS = ("7d4958e842da4a758f6c1cdc7b36dcc5", "39f53479d3a045ac8e11786248231fbf")
BEFORE_MAX = 400
UNIT_NAME_MAX = 255
ASK_WAITS = (0.2, 0.5)       # systemd sin contestar: otra vez, con poca espera
LOCK_WAITS = (0.5, 1.0, 2.0)


def _mono(prop: str, unit: str) -> int | None:
    """Una marca de tiempo del reloj monótono (µs) que da PID 1 de una unidad: 0 si no la tiene, None si systemd no
    contesta (con sus intentos). Por su socket; con systemctl, solo mientras el gate aún puede lanzar procesos."""
    from arx import sdbus
    from arx.modules import pkgdb, service
    for wait in (*ASK_WAITS, None):
        try:
            text = (sdbus.show(unit, (prop,)) or {}).get(prop)
            if text is None and not pkgdb.NO_PROCESSES:
                r = service.systemctl("show", "-p", prop, "--value", unit, capture_output=True, text=True, check=False)
                text = str(r.stdout or "") if r.returncode == 0 else None
            if text is not None:
                return int(text.strip() or "0")
        except (OSError, ValueError) as e:
            vitals.swallowed("tpmlock._mono", e)
        if wait is not None:
            time.sleep(wait)
    return None


INITRD_TARGETS = ("initrd.target", "initrd-switch-root.target")


def _first_sysinit(seen: list[tuple[int, str]]) -> int | None:
    """Cuándo llegó este arranque a sysinit.target por primera vez, según el diario. El initrd tiene el suyo: cuenta el
    primero después de él. None si el diario ya no lo guarda, o si hubo initrd con systemd y no dice cuándo acabó."""
    from arx import sdbus
    left = max((when for when, unit in seen if unit in INITRD_TARGETS), default=0)
    if not left and sdbus.manager_property("InitRDTimestampMonotonic"):
        return None
    return min((when for when, unit in seen if unit == "sysinit.target" and when > left), default=None)


# Lo que PID 1 dice antes de que haya diario va al registro del núcleo, sin campos: «Starting NOMBRE - descripción...».
_SAID = re.compile(r"(?:Starting|Started|Finished|Mounting|Mounted|Listening on|Activating swap|Activated swap) "
                   r"(\S+\.(?:service|socket|mount|swap))(?: - .*|\.*)")


def _record(line: str) -> tuple[int, str, bool] | None:
    """(cuándo, unidad, si solo está en el registro del núcleo) de un registro del diario; None si no dice ninguna."""
    try:
        rec = json.loads(line)
        if rec.get("_TRANSPORT") == "kernel":
            said = _SAID.fullmatch(str(rec.get("MESSAGE") or "").strip()) if rec.get("SYSLOG_PID") == "1" else None
            when = rec.get("_SOURCE_MONOTONIC_TIMESTAMP") or rec.get("__MONOTONIC_TIMESTAMP")
            return (int(when or 0), said[1], True) if said else None
        return int(rec.get("__MONOTONIC_TIMESTAMP") or 0), str(rec.get("UNIT") or ""), False
    except (ValueError, TypeError, AttributeError):
        return None


def started() -> tuple[list[str] | None, list[str]]:
    """Las unidades que empezaron a arrancar en este arranque antes de llegar a sysinit.target (el diario de PID 1,
    initrd incluido), por su nombre; None si arx-tpm-lock no corrió en este arranque o no hay diario. Lo que corre
    antes de que ella cierre el índice pudo leerlo; hasta sysinit.target, y no hasta que ella sale, para que lo que
    arranca a la vez que ella cuente siempre, y no según quién llegue antes. Un dispositivo, un target, una slice o lo que
    solo activa a otra no ejecutan nada: no cuentan (lo que activan sale con su nombre). Tras un soft-reboot el índice
    sigue cerrado y PID 1 da la hora de la última vez: cuenta lo de antes de la primera, que está en el diario.
    Aparte, las que PID 1 solo dijo en el registro del núcleo, antes de que hubiera diario: cuántas son cambia de un
    arranque a otro con lo que tarde el diario en estar."""
    import subprocess

    from arx import runcmd
    from arx.modules import custodyboot, earlyunits, selfprotect
    if not _mono("ExecMainStartTimestampMonotonic", UNIT):
        return None, []
    again = bool(selfprotect._soft_count())
    cut = _mono("ActiveEnterTimestampMonotonic", "sysinit.target")
    tool = runcmd.tool("journalctl")
    if not cut or not tool:
        return None, []
    try:
        out = runcmd.run([tool, "-b", "-o", "json", "--no-pager", "_PID=1",
                          *(f"MESSAGE_ID={m}" for m in STARTED_MSGS), "+", "_TRANSPORT=kernel", "SYSLOG_IDENTIFIER=systemd",
                          "--output-fields=UNIT,MESSAGE,SYSLOG_PID,_TRANSPORT,_SOURCE_MONOTONIC_TIMESTAMP,"
                          "__MONOTONIC_TIMESTAMP"],
                         capture_output=True, text=True, check=False, timeout=20).stdout or ""
    except (OSError, ValueError, subprocess.SubprocessError) as e:
        vitals.swallowed("tpmlock.started", e)
        return None, []
    seen = [r for r in map(_record, out.split("\n")) if r and r[1] and r[0] > 0]
    if again and not (cut := _first_sysinit([(when, unit) for when, unit, early in seen if not early])):
        return None, []

    def names(early: bool) -> set[str]:
        return {unit[:UNIT_NAME_MAX] for when, unit, e in seen
                if e is early and when < cut and unit not in (UNIT, custodyboot.UNIT) and not unit.endswith(earlyunits.QUIET)}
    told = names(False)
    return sorted(told)[:BEFORE_MAX], sorted(names(True) - told)[:BEFORE_MAX]


def unit_text(exec_start: str) -> str:
    return f"""[Unit]
Description=Arx - read and close the TPM half of its authorization value, once per boot
# As early as the state directory is there, before sysinit.target and the gate: what reads the index before this
# leaves no trace in the TPM.
DefaultDependencies=no
After=local-fs.target
Before=sysinit.target arx-gate.service shutdown.target
Conflicts=shutdown.target
ConditionPathExists=|/dev/tpmrm0
ConditionPathExists=|/dev/tpm0

[Service]
Type=oneshot
# Once per start of the server: without this, whatever starts sysinit.target again would run it again.
RemainAfterExit=yes
ExecStart={exec_start} gate tpm-lock
UnsetEnvironment=LD_PRELOAD LD_LIBRARY_PATH PYTHONPATH PYTHONHOME PYTHONSTARTUP
LimitCORE=0
NoNewPrivileges=true

[Install]
WantedBy=sysinit.target
"""


def install_unit(exec_start: str) -> bool:
    """Escribe y sella la unidad si falta o cambió (con la del gate). Solo root con systemd."""
    from pathlib import Path

    from arx.modules import service
    if not (service._systemd_available() and service._is_root()):
        return False
    text = unit_text(exec_start)
    try:
        current = Path(UNIT_PATH).read_bytes().decode("utf-8")
    except OSError:
        current = None
    if current != text:
        done, failed = service.place_units({UNIT_PATH: text})
        if failed:
            service.say_not_written(failed)
            return False
        service._seal_extra(done, add=True)
    service.systemctl("enable", UNIT, check=False)
    return True


GATE_PENDING = ("error", "held", "denied")    # half_prepare: el gate aún no la ha leído, y la vuelve a pedir


def gate_reads() -> str:
    """¿Le queda al gate leer la mitad del TPM en este arranque? «waits» (lo dice él), «silent» (está en marcha y aún no
    contesta) o «no». Mientras le quede, quien no es el gate no cierra el índice: sin leerla, no la tendría hasta otro
    arranque."""
    from arx import sdbus
    from arx.modules import selfprotect
    st = selfprotect.gate_status()
    if isinstance(st, dict):
        said = st.get("tpm_half")
        state = said.get("state") if isinstance(said, dict) else ""
        if state == "denied" and not said.get("taking_over"):
            return "no"                         # el relevo no llega ya: la tendrá en otro arranque
        return "waits" if state is None or state in GATE_PENDING else "no"
    unit = sdbus.show("arx-gate.service", ("ActiveState",))
    return "no" if unit is not None and unit.get("ActiveState") in ("inactive", "failed", "deactivating") else "silent"


def close_when_read(sleep=time.sleep) -> None:
    """La guardiana, en su hilo: el índice que sigue abierto se cierra en cuanto el gate ya no lo necesita, o si en
    SILENT_S el gate no contesta nada. Con el TPM sin contestar, otra vez."""
    from arx import tpmseal
    silent = 0.0
    while tpmseal.half_record_path().exists():
        reads = gate_reads()
        silent = silent + CLOSE_LOOK_S if reads == "silent" else 0.0
        if reads == "no" or silent > SILENT_S:
            try:
                if tpmseal.available():
                    tpmseal.half_lock()
                return                          # cerrado; o sin TPM, o lo abre solo el gate
            except (OSError, ValueError, tpmseal.TPMError) as e:
                vitals.swallowed("tpmlock.close_when_read", e)
        sleep(CLOSE_LOOK_S)


CLOSE_LOOK_S = 30.0
SILENT_S = 120.0


def doctor_line() -> str | None:
    """Para arx doctor: si el índice sigue abierto en este arranque (lo cierra al mirarlo, si al gate no le queda
    leerlo), o None si va bien."""
    from arx import tpmseal
    try:
        if not tpmseal.available() or not tpmseal.half_record_path().exists():
            return None
        before = tpmseal.half_lock_state()
    except (OSError, ValueError, tpmseal.TPMError):
        return None
    if before == "open" and gate_reads() == "no":
        try:
            tpmseal.half_lock()
        except (OSError, ValueError, tpmseal.TPMError):
            return None
        return tr("the TPM half of Arx's authorization value was still open in this boot: closed now (is "
                  "arx-tpm-lock.service enabled?)")
    return None

