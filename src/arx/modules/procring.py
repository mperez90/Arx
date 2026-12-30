"""Arx · procring — qué procesos son del script de mantenimiento de un paquete, visto en tiempo real.

auditd dice quién escribió un fichero y de quién es hijo (el `ppid`), pero cuando Arx barre, 30 s después, ese proceso y su
padre llevan tiempo muertos: la ascendencia no se puede reconstruir a posteriori. Aquí se guarda al momento, en un anillo
acotado, solo lo que sirve para eso:

  · un `exec` cuyo padre es `/usr/bin/dpkg` y que ejecuta `/var/lib/dpkg/info/<P>.{pre,post}{inst,rm}` (o
    `/var/lib/dpkg/tmp.ci/…`, con el paquete que dpkg pone en `DPKG_MAINTSCRIPT_PACKAGE`): el script de mantenimiento de P;
  · un proceso que nace de uno del anillo, o un `exec` cuyo padre ya está en él: lo que lanza ese script (y lo que lanza
    eso). El aviso de nacimiento trae padre e hijo, así que no hace falta que siga vivo para apuntarlo;
  · la herramienta que arma la imagen de arranque (`mkinitramfs`), la lance quien la lance, y lo que cuelga de
    ella. No es un script de mantenimiento: `ancestry` no la cuenta; `image_build` dice qué programas hubo en medio.

Nada más: ni los demás hijos de dpkg ni lo que cuelgue de cualquier otro proceso del host. Lo alimenta el lector del
conector de `privwatch` (nacimientos, `exec` y salidas, en el orden y con el instante del kernel), que no espera detrás del
trabajo de cada `exec`; sin ese lector, el hilo de `execwatch`, antes de su trabajo lento.

`ancestry(pid, ppid, instante)` contesta, para lo que auditd vio escribir, si el padre era un proceso del anillo vivo en ese
instante: desde su exec (con 2 s de margen de reloj hacia atrás) hasta su salida, sin margen. Notas:
  · Si el kernel tira eventos del conector (ENOBUFS en una avalancha), puede haber tirado una salida: todo lo que el anillo
    daba por vivo se da por salido en ese instante (`lost()`), y lo que escriban después sus hijos ya no se prueba. Es un
    falso positivo posible bajo carga, nunca un falso negativo.
  · El script mismo se lee de /proc en su `exec`: si ya no está, no figura, y lo que cuelgue de él no se prueba.
  · El anillo vive en el proceso: tras un reinicio de Arx no hay nada de antes (lo que esperaba en `pkgtx` sí se guarda).
  · Lo que los hijos de un script de mantenimiento cambien de contenido o permisos lo juzga además la comprobación de
    integridad.
"""
from __future__ import annotations

import collections
import itertools
import os
import re
import struct
import threading
import time

from arx.modules import fusefence, procnames

DPKG = "/usr/bin/dpkg"
RPM = "/usr/bin/rpm"
# W9: rpm (o dnf con librpm) escribe cada scriptlet en /var/tmp/rpm-tmp.XXXXXX y lo ejecuta con /bin/sh
_RPM_SCRIPT = re.compile(r"^/var/tmp/rpm-tmp\.[A-Za-z0-9]{6,}$")
_RPM_PARENT_COMMS = (*procnames.RPM_FRONTENDS, "rpm")
# Quién hace de verdad una transacción de rpm, por lo que ejecuta (el «comm» lo elige cualquiera: un script llamado
# dnf). Los binarios propios, y dnf4/yum: un Python que corre su script de sistema.
MANAGER_EXES = ("/usr/bin/rpm", "/usr/bin/dnf5", "/usr/libexec/packagekitd", "/usr/bin/microdnf")
MANAGER_SCRIPTS = ("/usr/bin/dnf", "/usr/bin/dnf-3", "/usr/bin/dnf4", "/usr/bin/yum", "/usr/bin/dnf-automatic")
_PYTHON_EXE = re.compile(r"^/usr/(?:bin/python3(?:\.\d+)?|libexec/platform-python(?:3(?:\.\d+)?)?)$")
TTL_S = 3600          # cuánto se recuerda un proceso; una transacción larga, o un evento que espera, caben de sobra
MAX_ENTRIES = 8192    # cada nacimiento dentro de un script cuenta
SLACK_S = 2.0         # solo hacia atrás desde el exec: el instante de Arx y el del kernel no son el mismo reloj
OLDEST_LOOKED = 64    # de cuántos de los más viejos se busca uno que ya salió, para hacer sitio
MAX_DEPTH = 16        # cada subshell es un nivel
CN_IDX_PROC = 1
FORK, EXEC, PTRACE, EXIT = 0x1, 0x2, 0x100, 0x80000000
_SCRIPT = re.compile(r"^/var/lib/dpkg/(?:info/(?P<pkg>[A-Za-z0-9][A-Za-z0-9+.:_-]*)\.(?:preinst|postinst|prerm|postrm)"
                     r"|tmp\.ci/(?:preinst|postinst|prerm|postrm))$")

_lock = threading.Lock()
_ring: dict = {}      # (pid, nacimiento) → entrada
_by_pid: dict = {}    # pid → [claves], las más recientes al final
# FP (podman sin root): el nombre de TODO lo que se ejecuta, para quien pregunte después por un proceso de vida corta
# (un borrado en masa que se juzga en el barrido, con el proceso ya salido): pid → [(nacimiento, exe, uid, ppid, at,
# salida)]. Un readlink y un stat por exec, en el hilo del conector
# Quién arma la imagen de arranque en Debian y Ubuntu: un guion de la distribución, que corre una shell.
_IMAGE_TOOL = re.compile(r"^(?:/usr)?/sbin/mkinitramfs$")
_SHELL = re.compile(r"^(?:/usr)?/bin/(?:da|ba)sh$")
NAMES_TTL_S = 600
NAMES_MAX = 8192
_names: dict = {}
BIRTHS_MAX = 4096
_born: dict[int, int] = {}      # proceso → quién lo creó, de los últimos que han nacido
TRACERS_MAX = 1024
OWN_MAX = 256                   # hijos a los que se enganchó que se recuerdan de cada uno
_tracers: dict[int, dict] = {}  # quien se ha enganchado a otros → {"own": {hijo: segundo}, "other": los segundos, "cgroup"}
engines_run: collections.deque = collections.deque(maxlen=64)   # los motores de contenedores recién ejecutados (ransomware.meet_engines)


def clear() -> None:
    with _lock:
        _ring.clear()
        _by_pid.clear()
        _names.clear()
        _born.clear()
        _tracers.clear()
        engines_run.clear()


# ── lo que se lee de /proc (aparte, para poder simularlo) ────────────────────
def _read(path: str, limit: int) -> bytes:
    """Sin la pila de io de Python: se lee el stat de cada exec del host (laboratorio de saturación)."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
    except OSError:
        return b""
    try:
        return os.read(fd, limit)
    except OSError:
        return b""
    finally:
        os.close(fd)


def _stat(pid: int) -> tuple[int, int] | None:
    """(ppid, nacimiento)."""
    try:
        fields = _read(f"/proc/{pid}/stat", 4096).rsplit(b")", 1)[1].split()
        return int(fields[1]), int(fields[19])
    except (IndexError, ValueError):
        return None


def _exe(pid: int) -> str | None:
    try:
        return os.readlink(f"/proc/{pid}/exe").removesuffix(" (deleted)")
    except OSError:
        return None


def _another(pid: int, exe: str) -> bool:
    from arx.modules import exeid
    return exeid.another(pid, exe)


def _argv(pid: int) -> list[str]:
    return _read(f"/proc/{pid}/cmdline", 2048).decode("utf-8", "replace").split("\0")[:6]


def _script_of(argv: list[str]) -> str | None:
    """El guion que corre una shell con esos argumentos («/bin/sh -e /ruta/guion …»); None si no es eso (`sh -c …`)."""
    for arg in argv[1:3]:
        if arg.startswith("/"):
            return arg
        if not re.fullmatch(r"-[efux]+", arg):
            return None
    return None


def package_manager(pid) -> bool:
    """¿Es ese proceso un gestor de paquetes rpm de verdad (rpm, dnf5, PackageKit, microdnf, o dnf4/yum: Python con su
    script de sistema)? Por su ejecutable y sus argumentos, nunca por su nombre."""
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return False
    if pid <= 1:
        return False
    exe = _exe(pid) or ""
    if (exe in MANAGER_EXES or _PYTHON_EXE.match(exe)) and _another(pid, exe):
        return False
    if exe in MANAGER_EXES:
        return True
    if _PYTHON_EXE.match(exe):
        return any(a in MANAGER_SCRIPTS for a in _argv(pid)[1:4])  # «python3 -s /usr/bin/dnf …»
    return False


def under_manager(pid: int, ppid: int | None) -> bool:
    """¿Es ese proceso de root el gestor de paquetes (dpkg, rpm o dnf) o desciende de uno ahora mismo? Un guion de
    mantenimiento y lo que lanza viven mientras su gestor los espera."""
    node, up = pid, ppid
    for _ in range(MAX_DEPTH):
        if (_exe(node) == DPKG and not _another(node, DPKG)) or package_manager(node):
            return True
        if not isinstance(up, int) or up <= 1:
            return False
        node, up = up, (_stat(up) or (None,))[0]
    return False


def _env_package(pid: int) -> str | None:
    for item in _read(f"/proc/{pid}/environ", 65536).split(b"\0"):
        if item.startswith(b"DPKG_MAINTSCRIPT_PACKAGE="):
            return item.split(b"=", 1)[1].decode("utf-8", "replace") or None
    return None


# ── el anillo ─────────────────────────────────────────────────────────────────
def _forget(key: tuple) -> None:
    entry = _ring.pop(key, None)
    if entry:
        keys = _by_pid.get(entry["pid"], [])
        if key in keys:
            keys.remove(key)
        if not keys:
            _by_pid.pop(entry["pid"], None)


def _store(entry: dict, now: float) -> None:
    with _lock:
        while _ring and now - next(iter(_ring.values()))["at"] > TTL_S:   # van por orden de llegada
            _forget(next(iter(_ring)))
        key = (entry["pid"], entry["start"])
        _forget(key)
        _ring[key] = entry
        _by_pid.setdefault(entry["pid"], []).append(key)
        while len(_ring) > MAX_ENTRIES:
            # primero lo que ya salió: de lo que sigue vivo (un script que lanza miles de programas) aún cuelga lo que venga
            oldest = itertools.islice(_ring.items(), OLDEST_LOOKED)
            _forget(next((k for k, e in oldest if e["exit"] is not None), next(iter(_ring))))


def _alive_entry(pid: int) -> dict | None:
    """La entrada más reciente de ese pid que no ha salido (dentro del cerrojo)."""
    for key in reversed(_by_pid.get(pid, [])):
        entry = _ring.get(key)
        if entry and entry["exit"] is None:
            return entry
    return None


def _comm(pid: int) -> str:
    return _read(f"/proc/{pid}/comm", 64).decode("utf-8", "replace").strip()


def observe_fork(parent: int, pid: int, now: float | None = None) -> None:
    """Un proceso nace: se guarda si su padre es del anillo y sigue vivo (los avisos llegan en orden)."""
    try:
        with _lock:
            above = _alive_entry(parent)
        if above is None:
            if pid in _by_pid:
                observe_exit(pid, now)   # ese número es ya de otro proceso
            return
        now = time.time() if now is None else now
        observe_exit(pid, now)
        _store({"pid": pid, "start": f"fork:{now}", "ppid": parent, "at": now, "exit": None, "kind": "desc",
                "parent": (above["pid"], above["start"]), "pkg": above["pkg"], "script": above["script"],
                "exe": None, "argv": []}, now)
    except Exception:  # noqa: BLE001 - como observe_exec
        return


def feed(data: bytes, births_only: bool = False) -> None:
    """Los avisos de un datagrama del conector, con el instante que les puso el kernel (CLOCK_MONOTONIC)."""
    try:
        shift, off = time.time() - time.monotonic(), 0
        while off + 16 <= len(data):
            length = struct.unpack_from("=I", data, off)[0]
            if length < 16 or off + length > len(data):
                return
            body = data[off + 16:off + length]
            off += (length + 3) & ~3
            if len(body) < 44 or struct.unpack_from("=I", body, 0)[0] != CN_IDX_PROC:
                continue
            what, _cpu, ts = struct.unpack_from("=IIQ", body, 20)
            at = ts / 1e9 + shift
            if what == FORK and len(body) >= 52:
                _thread, parent, tid, tgid = struct.unpack_from("=IIII", body, 36)
                if tid == tgid:   # un hilo no es un proceso
                    _note_birth(parent, tgid)
                    observe_fork(parent, tgid, at)
            elif what == PTRACE and len(body) >= 52:
                _thread, victim, _tid, tracer = struct.unpack_from("=IIII", body, 36)
                if tracer:        # 0: se suelta
                    observe_attach(tracer, victim, at)
            elif births_only:
                continue
            elif what == EXEC:
                observe_exec(struct.unpack_from("=I", body, 40)[0], at)
            elif what == EXIT:
                tid, tgid = struct.unpack_from("=II", body, 36)
                if tid == tgid:
                    observe_exit(tgid, at)
    except Exception:  # noqa: BLE001 - como observe_exec
        return


def _note_birth(parent: int, pid: int) -> None:
    with _lock:
        _born.pop(pid, None)
        _born[pid] = parent
        while len(_born) > BIRTHS_MAX:
            del _born[next(iter(_born))]


def observe_attach(tracer: int, victim: int, at: float) -> None:
    """Un proceso se engancha a otro con ptrace: se apunta si es hijo suyo y dónde vive quien lo hace. auditd lo cuenta después,
    cuando los dos pueden haber salido ya."""
    with _lock:
        parent = _born.get(victim)
    if parent is None:
        parent = (_stat(victim) or (None,))[0]
    cgroup = next((line[3:].strip("/") for line in _read(f"/proc/{tracer}/cgroup", 4096).decode("utf-8", "replace").split("\n")
                   if line.startswith("0::")), "")
    with _lock:
        row = _tracers.pop(tracer, None) or {"own": {}, "other": set(), "cgroup": ""}
        _tracers[tracer] = row
        row["cgroup"] = cgroup or row["cgroup"]
        row["own"] = {pid: s for pid, s in row["own"].items() if pid != victim and at - s <= NAMES_TTL_S}
        row["other"].difference_update([s for s in row["other"] if at - s > NAMES_TTL_S])
        if parent == tracer:
            row["own"][victim] = int(at)
            while len(row["own"]) > OWN_MAX:
                del row["own"][next(iter(row["own"]))]
        else:
            row["other"].add(int(at))
        while len(_tracers) > TRACERS_MAX:
            del _tracers[next(iter(_tracers))]


def attached(tracer: int, at: float | None, victim: int | None = None) -> tuple[bool, str]:
    """(¿era hijo suyo ese al que se enganchó alrededor de ese instante?, el cgroup de quien lo hizo). Sin saber cuál (`victim`, con el
    número de fuera de los contenedores), solo si todos los de ese instante lo eran."""
    with _lock:
        row = _tracers.get(tracer)
        if row is None or at is None:
            return False, ""
        near = range(int(at) - 1, int(at) + 2)
        if victim is not None:
            return row["own"].get(victim) in near, row["cgroup"]
        return any(s in near for s in row["own"].values()) and not any(s in near for s in row["other"]), row["cgroup"]


# los motores de contenedores sin root (ransomware.engine_store_dirs): de estos se anota también qué fichero corre
CONTAINER_ENGINES = ("podman", "buildah", "dockerd", "containerd")


def _note_name(pid: int, ppid: int, start: int, now: float) -> None:
    """El nombre de lo que se acaba de ejecutar (FP, podman sin root): name_of."""
    exe = _exe(pid)
    if not exe:
        return
    try:
        uid = os.stat(f"/proc/{pid}").st_uid
    except OSError:
        uid = None
    st = fusefence.stat_proc_exe(pid) if os.path.basename(exe) in CONTAINER_ENGINES else None
    ident = [st.st_dev, st.st_ino] if st else None        # el fichero que corre, por su inodo
    with _lock:
        if len(_names) >= NAMES_MAX:
            for old in [p for p, rows in _names.items() if rows and now - rows[-1][4] > NAMES_TTL_S][:NAMES_MAX // 4] \
                    or list(_names)[:NAMES_MAX // 4]:
                _names.pop(old, None)
        rows = [r for r in _names.get(pid, []) if now - r[4] <= NAMES_TTL_S and r[0] != start][-3:]
        rows.append([start, exe, uid, ppid, now, None, ident])
        _names[pid] = rows
        if ident:
            engines_run.append({"pid": pid, "start": start, "exe": exe, "uid": uid, "exe_id": ident})


def name_of(pid: int, at: float | None = None) -> dict | None:
    """{exe, uid, ppid, start, gone, exe_id} del proceso que tenía ese número en `at`, aunque ya haya salido: lo que se vio en su
    exec, como mucho NAMES_TTL_S atrás. Sin `at`, el último que lo tuvo (vivo, o salido hace menos de NAMES_TTL_S).
    None si no se vio."""
    now = time.time()
    with _lock:
        for start, exe, uid, ppid, born, gone, ident in reversed(_names.get(pid, [])):
            if now - born > NAMES_TTL_S and (gone is None or now - gone > NAMES_TTL_S):
                continue
            if at is None or (born - SLACK_S <= at and (gone is None or at <= gone + SLACK_S)):
                return {"exe": exe, "uid": uid, "ppid": ppid, "start": start, "gone": gone is not None,
                        **({"exe_id": ident} if ident else {})}
            if at is not None:
                continue
    return None


def observe_exec(pid: int, now: float | None = None) -> None:
    """Un `exec` del kernel: su nombre (name_of), y se guarda si es el script de mantenimiento de un paquete (hijo de dpkg)
    o si cuelga de uno."""
    try:
        now = time.time() if now is None else now
        with _lock:
            born = _alive_entry(pid)
        st = _stat(pid)
        if st:
            _note_name(pid, *st, now)
        if born and born["parent"]:   # ya figura desde que nació: ahora, qué programa corre
            born["exe"], born["argv"] = _exe(pid), _argv(pid)[:3]
            return
        if not st:
            return
        ppid, start = st
        with _lock:
            parent = _alive_entry(ppid)
        if parent:
            _store({"pid": pid, "start": start, "ppid": ppid, "at": now, "exit": None, "kind": "desc",
                    "parent": (parent["pid"], parent["start"]), "pkg": parent["pkg"], "script": parent["script"],
                    "exe": _exe(pid), "argv": _argv(pid)[:3]}, now)
            return
        if _exe(ppid) != DPKG or _another(ppid, DPKG):
            # rpm: el padre es rpm o dnf (python con librpm) y el hijo, la shell con el scriptlet temporal
            argv = _argv(pid)
            tool = _script_of(argv)
            if tool and _IMAGE_TOOL.match(tool):
                _store({"pid": pid, "start": start, "ppid": ppid, "at": now, "exit": None, "kind": "image",
                        "parent": None, "pkg": None, "script": tool, "exe": _exe(pid), "argv": argv[:3]}, now)
                return
            script = next((a for a in argv[1:3] if _RPM_SCRIPT.match(a)), None)
            if script and package_manager(ppid):
                _store({"pid": pid, "start": start, "ppid": ppid, "at": now, "exit": None, "kind": "script",
                        "parent": None, "pkg": "", "script": script, "exe": _exe(pid), "argv": argv[:3],
                        "manager": ppid}, now)  # rpm no dice de qué paquete es: sí qué proceso hizo la transacción
            return
        argv = _argv(pid)
        script = next((a for a in argv[:3] if _SCRIPT.match(a)), None)
        if not script:
            return
        pkg = _SCRIPT.match(script).group("pkg") or _env_package(pid)
        if not pkg:
            return
        _store({"pid": pid, "start": start, "ppid": ppid, "at": now, "exit": None, "kind": "script", "parent": None,
                "pkg": pkg.partition(":")[0], "script": script, "exe": _exe(pid), "argv": argv[:3]}, now)
    except Exception:  # noqa: BLE001 - este camino es el del hilo del conector: nunca lo para
        return


def observe_exit(pid: int, now: float | None = None) -> None:
    """Un proceso del anillo sale: su número deja de ser suyo desde ese instante."""
    try:
        now = time.time() if now is None else now
        with _lock:
            for row in _names.get(pid, ())[-1:]:
                if row[5] is None:
                    row[5] = now
            for key in _by_pid.get(pid, ()):
                entry = _ring.get(key)
                if entry and entry["exit"] is None:
                    entry["exit"] = now
    except Exception:  # noqa: BLE001
        return


def lost(now: float | None = None) -> None:
    """El kernel tiró eventos del conector: puede ser una salida. Nada de lo que se daba por vivo se prueba desde ahora."""
    try:
        now = time.time() if now is None else now
        with _lock:
            _born.clear()
            _tracers.clear()
            for entry in _ring.values():
                if entry["exit"] is None:
                    entry["exit"] = now
    except Exception:  # noqa: BLE001
        return


def _covering(pid: int, at: float) -> dict | None:
    """La entrada de ese pid que estaba viva en `at`."""
    best = None
    for key in _by_pid.get(pid, ()):
        e = _ring.get(key)
        # El margen de reloj solo va del lado del nacimiento (un evento de justo antes del exec que Arx apuntó). Del lado
        # de la salida, ninguno: muerto el script, sus descendientes pasan a init, así que un `ppid` igual a su número
        # después de su salida solo puede ser un pid reutilizado (HZ de Q sobre 2b0dd18).
        if e and e["at"] - SLACK_S <= at and (e["exit"] is None or at <= e["exit"]):
            if best is None or e["at"] > best["at"]:
                best = e
    return best


def ran(exe: str, since: float) -> bool:
    """¿Lo ejecutó desde `since` el script de mantenimiento de un paquete, o algo que cuelga de uno?"""
    try:
        with _lock:
            return any(e.get("exe") == exe and e["at"] >= since and e["pkg"] is not None for e in _ring.values())
    except Exception:  # noqa: BLE001
        return False


def ancestry(pid: int, ppid: int, at: float) -> dict | None:
    """{"package", "script"} si el proceso `pid`, hijo de `ppid`, escribió en `at` siendo descendiente de un script de
    mantenimiento de dpkg (visto en tiempo real); None si no se puede probar."""
    try:
        with _lock:
            own = _covering(pid, at)
            if own and own["ppid"] != ppid:
                return None  # el número de este proceso lo llevaba otro, con otro padre
            node, depth = _covering(ppid, at), 0
            while node and depth < MAX_DEPTH:
                if node["kind"] == "script":
                    return {"package": node["pkg"], "script": node["script"], "manager": node.get("manager")}
                node, depth = _ring.get(node["parent"]), depth + 1
    except Exception:  # noqa: BLE001
        return None
    return None


def image_build(pid: int, ppid: int, at: float) -> dict | None:
    """Si el proceso `pid`, hijo de `ppid`, trabajaba en `at` para la herramienta que arma la imagen de arranque:
    {"scripts": los guiones que hubo en medio, "ran": ellos, ella y las shells que los corren, "alive": si ella aún corre}.
    None si no se puede probar, también si en medio hay algo que no es un guion con su ruta."""
    try:
        with _lock:
            own = _covering(pid, at)
            if own and own["ppid"] != ppid:
                return None
            node, depth, ran, scripts = _covering(ppid, at), 0, [], []
            while node and depth < MAX_DEPTH:
                if node["argv"]:              # sin argumentos solo nació: corre lo mismo que su padre
                    exe = node["exe"]
                    if not exe:
                        return None           # ejecutó algo y ya no se pudo leer qué
                    script = _script_of(node["argv"]) if _SHELL.match(exe) else None
                    if not script:
                        return None
                    ran += [exe, script]
                    if _IMAGE_TOOL.match(script):
                        return {"scripts": scripts, "ran": ran, "alive": node["exit"] is None}
                    scripts.append(script)
                node, depth = _ring.get(node["parent"]), depth + 1
    except Exception:  # noqa: BLE001
        return None
    return None
