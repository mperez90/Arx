"""Arx · kexec — dos órdenes que se miran en cada exec del sistema (0.1.2 · cobertura-kernel: H7 y H8).

Revisión 0.1.2, anexo 06:
  · H8 (T1070.006): `touch -r/-d/-t` pone a un fichero la fecha que uno quiera. Quien planta un programa o una
    persistencia le da la fecha de sus vecinos para que `ls -lt` no lo delate. Un administrador lo hace a veces; un
    servicio, un cron o una cuenta que no administra, casi nunca.
  · H7 (T1489): antes de borrar o cifrar, el malware para los servicios que tienen ficheros abiertos (bases de datos,
    copias de seguridad, el propio Arx): `systemctl stop|disable|mask|kill` de cinco o más unidades en un minuto, desde
    algo que no es un paquete ni una sesión de administración.

El exec lo avisa el conector de procesos (execwatch): aquí solo se lee el ejecutable (un readlink) y, si es uno de los
dos, su línea de órdenes, su sesión (loginuid) y su cgroup, en el mismo instante (lo que se lanza vive milisegundos).
El juicio va en el barrido (kcover.judge_execs), nunca en el hilo del conector.
"""
from __future__ import annotations

import collections
import getopt
import os
import re
import threading
import time
from arx.textio import textlines

WATCHED = ("touch", "systemctl")
SUDO = ("sudo", "sudo-rs")
MAX = 512
_lock = threading.Lock()
# una cola por orden (revisión 0.1.2, S21): mil `touch` no echan de la cola los `systemctl stop` que importan; lo que no
# cabe se cuenta
_seen: dict[str, collections.deque] = {w: collections.deque(maxlen=MAX) for w in WATCHED}
_state = {"execs": 0, "kept": 0, "dropped": 0}
_enforce: list = [None]   # si se puede actuar ahora (lo pone execwatch al arrancar)
# 0.1.2 · lim-kernel (L1-6): quién lanzó cada unidad transitoria. systemd crea `run-uN.service` desde pid 1 y no guarda
# a quien la pidió; el `systemd-run` que la pide sí se ve aquí, en su exec (cuenta, sesión, cgroup). ransomware lo cruza
# con el momento en que nace el cgroup de la unidad. Sin ese cruce (otro cliente de D-Bus, varias peticiones a la vez de
# sesiones distintas), se sigue sumando por cuenta: repartir el borrado en unidades no escapa.
RUNS_MAX = 256
_BY_PID = re.compile(r"run-p(\d+)-i(\d+)(?:\.service)?")   # el nombre que pone systemd-run (≥ 257): su pid y el inodo de su pidfd
_RUN0_OPTIONS = ("hVu:g:D:i", ["help", "version", "no-ask-password", "machine=", "unit=", "property=", "description=", "slice=",
                               "slice-inherit", "user=", "group=", "nice=", "chdir=", "via-shell", "login", "setenv=",
                               "background=", "pty", "pty-late", "pipe", "shell-prompt-prefix=", "lightweight=", "area=",
                               "empower", "same-root-dir"])
_runs: collections.deque = collections.deque(maxlen=RUNS_MAX)
# L1-11: la expansión de `systemctl stop '<patrón>'` en el instante del exec (las unidades aún existen), en un hilo
# aparte (nunca en el del conector), con tope de hilos a la vez
_EXPANDING = threading.BoundedSemaphore(4)


def set_enforce(fn) -> None:
    _enforce[0] = fn


def _read(path: str, limit: int = 4096) -> bytes:
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
    except OSError:
        return b""
    try:
        return os.read(fd, limit)
    except OSError:
        return b""
    finally:
        os.close(fd)


def observe_exec(pid: int, proc: str = "/proc", now: float | None = None) -> dict | None:
    """Del hilo del conector, por cada exec. Devuelve lo apuntado (para las pruebas) o None."""
    _state["execs"] += 1
    try:
        exe = os.readlink(f"{proc}/{pid}/exe").removesuffix(" (deleted)")
    except OSError:
        return None
    base = os.path.basename(exe)
    if base == "systemd-run":
        _note_run(pid, proc, now)
        # revisión de L1 (#20): sin volver aquí. «sudo systemd-run …» es la orden de un sudo ya root y también pasa
        # por sudo_child_exec (abajo), como cualquier otra
    if base not in WATCHED and base not in SUDO:
        from arx.modules import privwatch
        if privwatch._sudo_root:   # 0.1.2 (S6): mientras viva un sudo ya root, ¿es este su orden autorizada?
            raw = _read(f"{proc}/{pid}/stat").decode("utf-8", "replace")
            try:
                privwatch.sudo_child_exec(pid, int(raw.rsplit(")", 1)[1].split()[1]))
            except (IndexError, ValueError):
                pass
        return None
    argv = _read(f"{proc}/{pid}/cmdline", 2048).decode("utf-8", "replace").rstrip("\0").split("\0")[:24]
    if base in SUDO:   # H1 (CVE-2025-32463): sudo -R, ya con su línea de órdenes; lo juzga privwatch al momento
        from arx.modules import privwatch
        try:
            privwatch.sudo_exec(pid, argv, _enforce[0])
        except Exception:  # noqa: BLE001 - el hilo del conector no se para por esto
            pass
        return None
    raw = _read(f"{proc}/{pid}/stat").decode("utf-8", "replace")
    try:
        fields = raw.rsplit(")", 1)[1].split()
        ppid, start = int(fields[1]), int(fields[19])
    except (IndexError, ValueError):
        ppid, start = None, None
    try:
        lu = int(_read(f"{proc}/{pid}/loginuid", 32).strip() or b"-1")
    except ValueError:
        lu = -1
    cg = next((ln[3:].strip().strip("/") for ln in textlines(_read(f"{proc}/{pid}/cgroup").decode("utf-8", "replace")) if ln.startswith("0::")), "")
    try:
        uid = os.stat(f"{proc}/{pid}").st_uid
    except OSError:
        uid = None
    pexe, pargv = "", []
    if ppid:
        try:
            pexe = os.readlink(f"{proc}/{ppid}/exe").removesuffix(" (deleted)")
        except OSError:
            pass
        pargv = _read(f"{proc}/{ppid}/cmdline", 1024).decode("utf-8", "replace").rstrip("\0").split("\0")[:6]
    from arx.modules import procring
    pkg = None
    try:   # un script de mantenimiento de un paquete (dpkg) o una transacción de rpm: lo hace el paquete
        pkg = (procring.ancestry(pid, ppid, time.time()) if ppid else None) or \
            ({"manager": ppid} if ppid and procring.package_manager(ppid) else None)
    except Exception:  # noqa: BLE001
        pkg = None
    rec = {"pid": pid, "start": start, "exe": exe, "argv": argv, "ppid": ppid, "parent_exe": pexe,
           "parent_argv": pargv, "loginuid": None if lu in (-1, 0xFFFFFFFF) else lu, "uid": uid, "cgroup": cg,
           "package": bool(pkg), "at": time.time() if now is None else now}
    if base == "touch":
        try:   # sus ficheros pueden ir relativos: dónde estaba (para saber qué ruta tocó, O12)
            rec["cwd"] = os.readlink(f"{proc}/{pid}/cwd")
        except OSError:
            pass
    elif base == "systemctl":
        _expand_now(rec)
    with _lock:
        q = _seen[base]
        if len(q) == q.maxlen:
            _state["dropped"] += 1
        q.append(rec)
    _state["kept"] += 1
    return rec


def _run0_args(argv: list[str]) -> tuple[str | None, str | None]:
    """(unidad que nombra, cuenta que pide) de una orden de run0: ahí `-u` es la cuenta, y sin ella es root."""
    try:
        opts = getopt.getopt(argv[1:], *_RUN0_OPTIONS)[0]
    except getopt.GetoptError:
        return None, None
    said = dict(opts)
    user = [v for k, v in opts if k in ("-u", "--user")]
    return said.get("--unit"), user[-1] if user else "root"


def _pidfd_inode(pid: int) -> int | None:
    """El número con el que el núcleo distingue a ese proceso de cualquier otro de este arranque, aunque repita pid."""
    try:
        fd = os.pidfd_open(pid)
    except (OSError, AttributeError):
        return None
    try:
        return os.fstat(fd).st_ino
    except OSError:
        return None
    finally:
        os.close(fd)


def _note_run(pid: int, proc: str, now: float | None) -> None:
    argv = _read(f"{proc}/{pid}/cmdline", 2048).decode("utf-8", "replace").rstrip("\0").split("\0")[:32]
    unit = account = None
    run0 = os.path.basename(argv[0]) == "run0"      # el mismo programa, con otro nombre
    if run0:
        unit, account = _run0_args(argv)
    else:
        for i, a in enumerate(argv[1:], 1):
            if a.startswith("--unit="):
                unit = a.split("=", 1)[1]
            elif a in ("-u", "--unit") and i + 1 < len(argv):
                unit = argv[i + 1]
    try:
        lu = int(_read(f"{proc}/{pid}/loginuid", 32).strip() or b"-1")
    except ValueError:
        lu = -1
    cg = next((ln[3:].strip().strip("/") for ln in textlines(_read(f"{proc}/{pid}/cgroup").decode("utf-8", "replace")) if ln.startswith("0::")), "")
    try:
        uid = os.stat(f"{proc}/{pid}").st_uid
    except OSError:
        uid = None
    ino = _pidfd_inode(pid)
    with _lock:
        _runs.append({"at": time.time() if now is None else now, "pid": pid, "unit": unit, "uid": uid, "ino": ino,
                      "loginuid": None if lu in (-1, 0xFFFFFFFF) else lu, "cgroup": cg,
                      **({"run0": account} if run0 else {})})


def requester_of(unit: str, born: float | None, slack: float = 3.0) -> dict | None:
    """Quién pidió la unidad transitoria `unit` (nacida en `born`, reloj de pared): el systemd-run que la nombró con
    --unit, o el que ella misma dice en el nombre que le puso; sin eso, el único (o todos de la misma sesión) que corrió en
    los `slack` segundos de antes. None si no se sabe."""
    with _lock:
        runs = list(_runs)
    named = [r for r in runs if r.get("unit") and (r["unit"] == unit or f"{r['unit']}.service" == unit)]
    if named:
        return named[-1]
    own = _BY_PID.fullmatch(unit)
    if own:
        pid, ino = int(own.group(1)), int(own.group(2))
        return next((r for r in reversed(runs) if r["pid"] == pid and r.get("ino") in (None, ino)), None)
    if born is None:
        return None
    near = [r for r in runs if not r.get("unit") and born - slack <= r["at"] <= born + 0.5]
    who = {(r.get("loginuid"), r.get("cgroup"), r.get("uid")) for r in near}
    return near[-1] if len(who) == 1 else None


def _expand_now(rec: dict) -> None:
    """L1-11: si es una parada con patrón, lo que alcanza AHORA (antes de que systemctl lo pare)."""
    argv = rec.get("argv") or []
    words = [a for a in argv[1:] if not a.startswith("-")]
    if len(words) < 2 or not any(c in "*?[" for w in words[1:] for c in w):
        return
    if not _EXPANDING.acquire(blocking=False):
        return   # demasiadas a la vez: el barrido lo calculará con lo que quede

    def work():
        try:
            from arx.modules import kcover
            out = {}
            for w in words[1:]:
                if any(c in "*?[" for c in w):
                    out[w] = sorted(kcover._units_matching(w))[:256]
            with _lock:
                rec["expanded"] = out
        except Exception:  # noqa: BLE001 - sin expansión, el barrido hace la suya
            pass
        finally:
            _EXPANDING.release()
    threading.Thread(target=work, name="arx-kexec-expand", daemon=True).start()


def drain() -> list[dict]:
    with _lock:
        out = [r for q in _seen.values() for r in q]
        for q in _seen.values():
            q.clear()
    return sorted(out, key=lambda r: r.get("at") or 0)


def status() -> dict:
    return dict(_state)
