"""Arx · pkgtx — ¿esta escritura en un fichero de identidad es de una actualización de paquete?

Piloto d13 (2026-11-22 06:27, unattended-upgrades de sudo): auditd vio nueve escrituras en `/etc/sudoers` y
`/etc/sudoers.d` y cada una salió como un high. Las hicieron `/usr/bin/dpkg` (desplegando `README`) y el `chown` y el
`chmod` del postinst de sudo, hijos suyos, sin sesión de login (auid sin poner). Era sudo, firmado, actualizándose.

Una escritura se explica por una transacción de paquete solo si TODO esto es cierto:
  · dpkg es el auténtico (su md5 contra el del paquete, y de un repositorio firmado): sin él, ni sus hijos ni su
    `dpkg.log` valen, porque un dpkg cambiado escribiría las líneas que quisiera;
  · cada fichero tocado es de un paquete cuya versión instalada viene de un repositorio firmado (no un `.deb` local
    ni un repositorio `trusted=yes`: B43, HZ#7) y ese paquete está EN TRANSACCIÓN según `dpkg.log` cuando se escribió;
  · lo escribió el propio dpkg, o un hijo de sus scripts: una herramienta de un paquete firmado y sin alterar, root y
    sin sesión (una sesión de login nunca se atribuye a un paquete).

Una transacción todavía abierta (sin su línea final) no se da por buena a ciegas: el evento ESPERA a que cierre, 5 min
como mucho contados desde el evento, y se decide entonces con la ventana ya cerrada; sin cierre, high. Lo que espera se
guarda en disco (un reinicio de Arx no lo pierde) y tiene tope (el exceso es high, no se descarta).

Lo que no cumpla algo de eso sigue siendo un high. La ventana de un evento es la de SU paquete (el dueño del fichero),
nunca la unión de los paquetes que haya en transacción: de `upgrade P` hasta que dpkg deja P «unpacked» en la versión
nueva, y de `configure P` hasta su «status installed».

La ventana, con su tamaño real: en el dpkg.log del piloto d13 (65 ventanas cerradas de 28 paquetes) dura 1 s de mediana
y 13 s como máximo (`trigproc` de initramfs-tools); las dos de sudo, 1 s cada una. Lo que cambie de contenido o de
permisos lo juzga además la comprobación de integridad, que compara con la base sellada y solo da por buena la escritura
si TODOS los autores son dpkg. Además:
  · A un hijo se le atribuye por la ventana y por ser una herramienta firmada (auditd solo trae su ppid y el proceso ya
    no existe cuando Arx barre).
  · `dpkg.log` va en segundos enteros: la ventana es el segundo entero de sus líneas (hasta 2 s de dpkg.log contado por
    exceso); un dpkg alterado no vale (se comprueba antes).
  · Un hijo con sesión de login (el chown y el chmod del postinst en un `sudo apt upgrade` a mano, auid=0 ses=432 en d13)
    solo se atribuye si se PRUEBA su ascendencia: hijo → script de mantenimiento del paquete dueño del fichero → dpkg,
    visto en tiempo real por `procring` (alimentado por el conector de procesos de `execwatch`). Sin esa prueba (el padre
    murió antes de que se le leyera, Arx se reinició, el kernel tiró el evento) queda high. El propio dpkg se explica,
    tenga o no sesión. Con la prueba, la herramienta sigue teniendo que ser de un paquete firmado y sin alterar, root, y
    el fichero del paquete cuyo script escribe; la ventana de `dpkg.log` sigue mandando.
  · Un fichero que el paquete deja de traer ya no consta como suyo cuando Arx barre: queda high.
"""
from __future__ import annotations

import collections
import os
import re
import stat
import time

from arx.modules import integrity, pkgdb, procnames, procring, provenance, sensors, statsig
from arx.textio import textlines

DPKG_LOGS = ("/var/log/dpkg.log.1", "/var/log/dpkg.log")
# W9: en un host rpm, el registro de dnf (dnf4: EL9/EL10, Amazon Linux 2023). Cada ejecución de dnf empieza con
# «--- logging initialized ---»; cada paquete deja su línea de fin («Installed», «Upgraded», «Reinstalled»…).
DNF_LOGS = ("/var/log/dnf.rpm.log.1", "/var/log/dnf.rpm.log")
RPM = "/usr/bin/rpm"
_DNF_START = ("Upgrade", "Install", "Reinstall", "Downgrade", "Erase", "Obsolete")
_DNF_END = ("Installed", "Upgraded", "Reinstalled", "Downgraded", "Erased", "Obsoleted", "Cleanup")
MANAGER_COMMS = procnames.RPM_FRONTENDS
TAIL_BYTES = 4 << 20       # de cada log, solo el final: una transacción reciente está ahí
DEFER_MAX_S = 300          # lo que cae en una transacción aún abierta espera su cierre esto, desde el evento; luego, high
MAX_DEFERRED = 64          # eventos esperando: el exceso es high, no se descarta
INODES_MAX = 256           # inodos con nombre recordados: lo que un fd escribe luego no trae nombre
INODE_TTL_S = 60.0
INODE_NAMES = 4            # nombres por inodo (se reutiliza al borrar y crear)
_DPKG_SUFFIXES = (".dpkg-new", ".dpkg-tmp", ".dpkg-old", ".dpkg-dist", ".dpkg-bak")
_UNSET = ("4294967295", "-1", "unset")

# Cada acción de dpkg.log y la línea de estado que la termina (la de `upgrade` es la de la versión NUEVA: la vieja
# también sale como «unpacked» a mitad de camino).
SETTLE_S = 30.0            # lo que apt puede tardar en ver lo que dpkg acaba de instalar
_TRIGGERS = ("triggers-awaited", "triggers-pending")   # su guion acabó; lo que falta son los disparadores de otro
_ENDS = {"install": ("unpacked",), "upgrade": ("unpacked",), "configure": ("installed", *_TRIGGERS),
         "trigproc": ("installed", *_TRIGGERS), "remove": ("config-files", "not-installed"), "purge": ("not-installed",)}
# las que dejan ficheros nuevos (dpkg.log, dnf y el plugin de auditoría de rpm)
_PUTS = frozenset({"install", "upgrade", "reinstall", "downgrade", "installed", "update"})
# y las que se los llevan
_TAKES = frozenset({"remove", "purge", "erase", "erased", "obsolete", "obsoleted"})
_BY_VERSION = ("unpacked", "installed", *_TRIGGERS)  # los demás estados terminales no repiten la versión

_windows_cache: dict = {"sig": None, "windows": {}}
_running: dict = {"at": float("-inf"), "yes": False}
_DEFERRED_STATE = "audit-deferred.json"
_deferred: list = []  # [{"at", "records"}]
_deferred_loaded = [False]
_inodes: collections.OrderedDict = collections.OrderedDict()  # (dev, inodo) → [(instante, ruta)]


def clear_cache() -> None:
    _windows_cache.update(sig=None, windows={})
    _running.update(at=float("-inf"), yes=False)
    _ops.clear()
    _ops_loaded[0] = False
    _inodes.clear()
    _deferred.clear()
    _deferred_loaded[0] = False


# ── transacciones: dpkg.log ──────────────────────────────────────────────────
def _to_epoch(text: str) -> float | None:
    """`2026-11-22 06:26:49` (dpkg escribe la hora local) → segundos."""
    try:
        return time.mktime(time.strptime(text, "%Y-%m-%d %H:%M:%S"))
    except (ValueError, OverflowError):
        return None


def _logs() -> tuple:
    return DNF_LOGS if pkgdb.backend() == "rpm" else DPKG_LOGS


def _nevra(text: str) -> tuple[str, str] | None:
    """«openssh-server-9.9p1-16.el9_9.rocky.0.1.aarch64» → («openssh-server», «9.9p1-16.el9_9.rocky.0.1»)."""
    base, dot, _arch = text.rpartition(".")
    parts = (base if dot else text).rsplit("-", 2)
    if len(parts) != 3 or not parts[0]:
        return None
    return parts[0], f"{parts[1].split(':')[-1]}-{parts[2]}"


def _parse_dnf(lines: list[str]) -> dict[str, list[dict]]:
    """{paquete: [{t0, t1, ver, kind}]}: la ventana va del inicio de esa ejecución de dnf (o de su línea de inicio)
    hasta la línea de fin del paquete."""
    out: dict[str, list[dict]] = {}
    run_start = seen = None
    for line in lines:
        parts = line.split(None, 3)
        if len(parts) < 3:
            continue
        t = _to_epoch_iso(parts[0])
        if t is None:
            continue
        if "logging initialized" in line:
            run_start = t
            continue
        if len(parts) < 4 or not parts[2].endswith(":"):
            continue
        action, nevra = parts[2][:-1], parts[3].strip()
        parsed = _nevra(nevra)
        if not parsed:
            continue
        name, ver = parsed
        seen = t
        if action in _DNF_START:
            out.setdefault(name, []).append({"t0": run_start if run_start is not None else t, "t1": None,
                                             "ver": ver, "kind": action.lower()})
        elif action in _DNF_END:
            for w in reversed(out.get(name, ())):
                if w["t1"] is None:
                    w["t1"] = t
                    break
            else:  # un «Installed» sin línea de inicio (dnf4 no la escribe en una instalación nueva)
                out.setdefault(name, []).append({"t0": run_start if run_start is not None else t, "t1": t,
                                                 "ver": ver, "kind": action.lower()})
    return _last_seen(out, seen)


def _to_epoch_iso(text: str) -> float | None:
    from datetime import datetime
    try:
        return datetime.strptime(text, "%Y-%m-%dT%H:%M:%S%z").timestamp()
    except ValueError:
        return None


def _signature() -> tuple:
    out = []
    for path in _logs():
        try:
            out.append((path, statsig.sig(os.stat(path))))
        except OSError:
            out.append((path, None))
    return tuple(out)


def _tail_lines(path: str) -> list[str]:
    try:
        with open(path, "rb") as f:
            size = f.seek(0, os.SEEK_END)
            start = max(0, size - TAIL_BYTES)
            f.seek(start)
            data = f.read()
    except OSError:
        return []
    if start:
        data = data[data.find(b"\n") + 1:]  # la primera línea del final puede venir cortada
    return textlines(data.decode("utf-8", "replace"))


_QUITS = frozenset({"remove", "purge"})   # las acciones de dpkg que quitan un paquete


def _parse(lines: list[str]) -> dict[str, list[dict]]:
    """{paquete: [{t0, t1, ver, kind}]}: cada acción abre una ventana y su línea de estado final la cierra. Si dpkg se
    interrumpió, esa línea no llega nunca: la cierra el arranque del dpkg siguiente (corre uno a la vez), y `seen` dice
    hasta cuándo se supo de él (ver `_end`)."""
    out: dict[str, list[dict]] = {}
    left: list[dict] = []   # las abiertas por esta ejecución de dpkg
    seen = None
    for line in lines:
        parts = line.split()
        if len(parts) < 4:
            continue
        kind = parts[2]
        at = _to_epoch(f"{parts[0]} {parts[1]}")
        if kind == "startup" and at is not None:
            for w in left:
                if w["t1"] is None:
                    w.update(t1=max(w["t0"], min(at, seen + DEFER_MAX_S)), cut=True, seen=max(w["t0"], seen))
            left = []
        seen = seen if at is None else at
        if len(parts) < 5:
            continue
        if kind in _ENDS:
            t = at
            if t is None:
                continue
            name = parts[3].partition(":")[0]
            puts = kind in ("install", "upgrade") and len(parts) >= 6
            ver = parts[5] if puts else parts[4]
            out.setdefault(name, []).append({"t0": t, "t1": None, "ver": ver, "kind": kind,
                                             **({"old": parts[4]} if puts else {}),
                                             **({"arch": parts[3].partition(":")[2]} if kind in ("configure", *_QUITS) else {})})
            left.append(out[name][-1])
        elif kind == "status" and len(parts) >= 6:
            t = at
            if t is None:
                continue
            state, name, ver = parts[3], parts[4].partition(":")[0], parts[5]
            for w in reversed(out.get(name, ())):
                if w["t1"] is None and state in _ENDS[w["kind"]] and (state not in _BY_VERSION or ver == w["ver"]):
                    w["t1"] = t
                    break
    return _last_seen(out, seen)


def _last_seen(found: dict[str, list[dict]], seen: float | None) -> dict[str, list[dict]]:
    for ws in found.values():
        for w in ws:
            if w["t1"] is None:
                w["seen"] = w["t0"] if seen is None else max(w["t0"], seen)
    return found


def _end(w: dict) -> float | None:
    """Cuándo acaba una ventana: su línea final o, si no la tiene, None solo mientras un gestor de paquetes de verdad
    tenga el cerrojo de la base. Sin él, la transacción se cortó: vale hasta un rato después de la última línea del
    registro (lo que pudo escribir antes de cortarse), no para siempre."""
    if w["t1"] is not None:
        return w["t1"]
    now = time.monotonic()
    if not 0 <= now - _running["at"] < 1.0:   # muchas ventanas en una pregunta, una sola mirada a /proc/locks
        from arx.modules.response import policy
        _running.update(at=now, yes=policy._package_manager_running())
    if _running["yes"]:
        return None
    return float(w.get("seen", w["t0"])) + DEFER_MAX_S


# ── transacciones de rpm por su plugin de auditoría (W9) ─────────────────────
# rpm-plugin-audit (de serie en RHEL, Rocky, Alma, Fedora y Amazon Linux) deja un SOFTWARE_UPDATE por paquete al
# CERRAR cada transacción, con el pid del proceso que la hizo: dnf4, dnf5, rpm o PackageKit. Es la fuente común (dnf5,
# el de Fedora 41+, no escribe dnf.rpm.log). El fin es exacto y el principio no se dice: lo que escribió ESE proceso
# (o un scriptlet que él lanzó) en la media hora anterior es de la transacción; sin pid que lo ligue, solo los 5 min
# anteriores. Mientras el gestor siga vivo, lo suyo espera (sin fin todavía, nada lo explica aún).
RPM_OPS_STATE = "rpm-ops.json"
RPM_OPS_MAX = 4000
RPM_OPS_TTL_S = 14 * 86400
TX_LEAD_S = 1800.0
TX_LEAD_NOPID_S = 300.0
DEFER_ALIVE_MAX_S = 1800   # lo que escribe un gestor aún vivo espera su transacción hasta esto
_SW_RE = re.compile(r'\bsw="([^"]{1,300})"')
_OP_FIELDS = re.compile(r"\b(op|gpg_res|key_enforce|res|auid|pid)=([^\s']+)")
_ops: list = []
_ops_loaded = [False]


def _ops_path():
    from arx import config
    return config.state_dir() / RPM_OPS_STATE


def _load_ops() -> list:
    if not _ops_loaded[0]:
        _ops_loaded[0] = True
        from arx import config
        data = config.read_json(_ops_path(), []) or []
        _ops[:] = [o for o in data if isinstance(o, dict) and isinstance(o.get("at"), (int, float))
                   and isinstance(o.get("name"), str) and isinstance(o.get("pid"), int)]
    return _ops


def note_rpm_ops(lines: list[str]) -> bool:
    """Apunta las operaciones de paquetes que rpm dejó en el log de auditd. True si había alguna nueva."""
    ops = _load_ops()
    seen = {o.get("serial") for o in ops[-512:]}
    new = False
    for line in lines:
        if not line.startswith("type=SOFTWARE_UPDATE") or "sw_type=rpm" not in line or 'root_dir="/"' not in line:
            continue  # otra raíz (la de una imagen que se construye) no es este host
        e, sw = sensors._AUDIT_EVENT.search(line), _SW_RE.search(line)
        fields = dict(_OP_FIELDS.findall(line))
        parsed = _nevra(sw.group(1)) if sw else None
        if not e or not parsed or fields.get("res") != "success" or e.group(0) in seen:
            continue
        try:
            pid = int(fields.get("pid", "0"))
        except ValueError:
            continue
        seen.add(e.group(0))
        ops.append({"at": float(e.group(1)), "serial": e.group(0), "pid": pid, "op": fields.get("op", ""),
                    "name": parsed[0], "ver": parsed[1], "gpg": fields.get("gpg_res"), "auid": fields.get("auid")})
        new = True
    if new:
        horizon = time.time() - RPM_OPS_TTL_S
        ops[:] = [o for o in ops if o["at"] >= horizon][-RPM_OPS_MAX:]
        from arx import config
        try:
            config.write_json(_ops_path(), ops, soft=True)
        except OSError:
            pass
    return new


def _ops_windows() -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {}
    for o in _load_ops():
        out.setdefault(o["name"], []).append({"t0": o["at"] - TX_LEAD_S, "t1": o["at"], "ver": o.get("ver", ""),
                                              "kind": o.get("op", ""), "pid": o["pid"], "auid": o.get("auid")})
    return out


def windows() -> dict[str, list[dict]]:
    rpm = pkgdb.backend() == "rpm"
    ops = _load_ops() if rpm else []
    sig = (_signature(), len(ops), ops[-1].get("serial") if ops else None)
    if _windows_cache["sig"] != sig:
        lines: list[str] = []
        for path in _logs():
            lines += _tail_lines(path)
        found = _parse_dnf(lines) if rpm else _parse(lines)
        for name, ws in (_ops_windows() if rpm else {}).items():
            found.setdefault(name, []).extend(ws)
        _windows_cache.update(sig=sig, windows=found)
    return _windows_cache["windows"]


def open_now(now: float | None = None) -> bool:
    """¿Hay en dpkg.log (o en el de dnf) una acción de paquete empezada hace menos de DEFER_MAX_S que aún no ha
    cerrado? (H6, campo rc3: lo que lee dpkg a medias no se juzga)"""
    now = time.time() if now is None else now
    return any(w.get("t1") is None and "pid" not in w and 0 <= now - float(w.get("t0") or 0) < DEFER_MAX_S
               for ws in windows().values() for w in ws)


def transaction(name: str, ts: float, pids=None) -> dict | None:
    """La ventana del paquete que cubre el instante `ts` (el segundo entero de su línea final: dpkg.log no tiene más
    resolución), o None. Una ventana cerrada que cubre gana; si solo hay una abierta (`t1` None: sin línea final), esa.
    Las de rpm por auditd (con `pid`) cubren la media hora anterior solo si el pid de quien escribió es el suyo
    (`pids`); sin pid que lo ligue, los 5 min anteriores."""
    open_one = None
    for w in reversed(windows().get(name.partition(":")[0], ())):
        t0 = w["t0"]
        if "pid" in w and not (pids and w["pid"] in pids):
            t0 = w["t1"] - TX_LEAD_NOPID_S
        if t0 > ts:
            continue
        end = _end(w)
        if end is None:
            open_one = open_one or w
        elif w["t1"] is None:                 # cortada: cubre lo que hizo antes de cortarse, y ya no espera nada
            if ts < end:
                return {**w, "t1": end, "cut": True}
        elif ts < w["t1"] + 1.0:
            return w
    return open_one


def first_setup(name: str, window: dict) -> bool:
    """¿Es `window` parte de una instalación nueva del paquete, y no de una actualización? Lo es su `install`, y también el
    `configure` que la termina: ahí corre el postinst, que es quien pone muchos permisos. La línea de `configure` es igual
    en los dos casos, así que lo dice la última vez que se pusieron los ficheros."""
    if window["kind"] in ("install", "installed"):
        return True
    if window["kind"] != "configure":
        return False
    put = None
    for w in windows().get(name.partition(":")[0], ()):
        if w["kind"] in _PUTS and w["t0"] <= window["t0"] and (put is None or w["t0"] >= put["t0"]):
            put = w
    return put is not None and put["kind"] == "install" and put["ver"] == window["ver"]


def changed_since(name: str, ts: float) -> bool | None:
    """¿Cambió de versión ese paquete después de `ts`? None si el registro no dice nada de él desde entonces. Volver a
    instalar la misma no es un cambio: deja los mismos ficheros."""
    last, said = None, None
    for w in sorted(windows().get(name.partition(":")[0], ()), key=lambda w: w["t0"]):
        if w["kind"] not in _PUTS:
            continue
        if (w["t1"] or w["t0"]) > ts:
            said = said or w["kind"] != "reinstall" and w.get("old", last) != w["ver"]
        last = w["ver"]
    return said


def removed_since(program: str, ts: float) -> bool:
    """¿Se quitó después de `ts` el paquete de ese programa, que ya no está? Al quitarse, la base ya no dice de quién era su
    ruta: se busca por el nombre, el del programa o el que lleva en Debian y Ubuntu (python3.12, python3.12-minimal). En rpm,
    también si cambió de versión el de su rama (python3), que se lleva el de antes."""
    base = re.match(r"[a-z+]+\d*", program)
    found, own = windows(), {program, program + "-minimal"}
    ways = [(w, _TAKES) for name in own for w in found.get(name, ())]
    if base is not None and base[0] not in own and pkgdb.backend() == "rpm":
        ways += [(w, _PUTS - {"reinstall", "reinstalled"}) for w in found.get(base[0], ())]
    return any(w["t1"] is not None and w["t1"] > ts and w["kind"] in kinds for w, kinds in ways)


def _impostor(sc: dict) -> bool:
    """¿El proceso del evento sigue vivo, con el mismo nombre, y NO es un gestor de paquetes de verdad?"""
    try:
        alive_as = procring._comm(int(sc.get("pid")))
    except (TypeError, ValueError):
        return False
    if not alive_as:
        return False  # ya salió (o el número no se lee): no se puede saber así
    return alive_as == sc.get("comm") and not procring.package_manager(sc.get("pid"))


def _manager_alive(pid, comm: str | None = None) -> bool:
    """¿Sigue vivo ese gestor de paquetes? Su transacción aún no ha cerrado. Tiene que serlo de verdad (por su
    ejecutable y sus argumentos: un script llamado «dnf» no lo es) y, con `comm`, llamarse igual que cuando escribió
    (un número que ya lleva otro no cuenta). Es lo que alarga la espera a media hora: nunca por el nombre solo."""
    if not procring.package_manager(pid):
        return False
    if comm is None:
        return True
    try:
        return procring._comm(int(pid)) == comm
    except (TypeError, ValueError):
        return False


def in_transaction(name: str, ts: float) -> bool:
    return transaction(name, ts) is not None


# ── lo que espera a que cierre una transacción ──────────────────────────────
def _deferred_path():
    from arx import config
    return config.state_dir() / _DEFERRED_STATE


def _load_deferred() -> None:
    if _deferred_loaded[0]:
        return
    _deferred_loaded[0] = True
    from arx import config
    data = config.read_json(_deferred_path(), []) or []
    _deferred[:] = [d for d in data if isinstance(d, dict) and isinstance(d.get("at"), (int, float))
                    and isinstance(d.get("records"), list) and all(isinstance(r, str) for r in d["records"])]
    for d in _deferred:  # los nombres que los descriptores de ese evento tenían: la memoria de inodos no sobrevive al reinicio
        for item in d.get("inodes") or []:
            if isinstance(item, list) and len(item) == 3 and all(isinstance(x, str) for x in item):
                _inodes[(item[0], item[1])] = [(d["at"], item[2])]
    while len(_inodes) > INODES_MAX:
        _inodes.popitem(last=False)


def take_deferred() -> list[list[str]]:
    """Lo que esperaba, para volver a juzgarlo; vacía la lista (`defer` lo devuelve si sigue esperando)."""
    _load_deferred()
    out = [d["records"] for d in _deferred]
    _deferred.clear()
    return out


def defer(records: list[str], at: float) -> bool:
    """Deja el evento esperando. False si ya no cabe (el llamador lo da por no explicado)."""
    _load_deferred()
    if len(_deferred) >= MAX_DEFERRED:
        return False
    entry = {"at": at, "records": list(records), "inodes": []}
    f = facts(records)
    for p in (f or {}).get("paths", ()):
        if p.get("nametype") != "PARENT" and p.get("name") in (None, "", "(null)") and p.get("inode"):
            known = [path for when, path in _inodes.get((p.get("dev"), p["inode"]), ()) if 0 <= at - when <= INODE_TTL_S]
            if known:
                entry["inodes"].append([str(p.get("dev")), str(p["inode"]), known[-1]])
    _deferred.append(entry)
    return True


def save_deferred() -> None:
    from arx import config
    try:
        config.write_json(_deferred_path(), _deferred, soft=True)
    except OSError:
        pass  # sin disco lo que espera sigue en memoria


# ── lo que dice auditd de un evento ──────────────────────────────────────────
def facts(records: list[str]) -> dict | None:
    """Los campos de un evento (SYSCALL + CWD + PATH…) que sirven para atribuirlo."""
    sc, cwd, at, paths = {}, "", None, []
    for line in records:
        e = sensors._AUDIT_EVENT.search(line)
        if e and at is None:
            at = float(e.group(1))
        fields = {k: sensors._audit_value(k, v) for k, v in sensors._AUDIT_FIELD.findall(line)}
        if line.startswith("type=SYSCALL"):
            sc = fields
        elif line.startswith("type=CWD"):
            cwd = fields.get("cwd", "")
        elif line.startswith("type=PATH"):
            paths.append(fields)
    if not sc or at is None:
        return None
    return {"at": at, "sc": sc, "cwd": cwd, "paths": paths}


def _absolute(name: str, cwd: str) -> str:
    return os.path.normpath(name if name.startswith("/") or not cwd else os.path.join(cwd, name))


def remember(events: list[list[str]]) -> None:
    """Los nombres de los inodos que los eventos nombran: un `fchown`/`fchmod` sobre un descriptor no trae nombre
    (`name=(null)`), solo el inodo, y el nombre lo dijo el evento que lo creó o abrió, a veces en el barrido anterior."""
    for records in events:
        f = facts(records)
        if not f:
            continue
        for p in f["paths"]:
            name = p.get("name")
            if not name or name == "(null)" or p.get("nametype") == "PARENT" or not p.get("inode"):
                continue
            key = (p.get("dev"), p["inode"])
            names: list = []
            parent = None if name.startswith("/") else _parent_dir(f)
            full = os.path.normpath(os.path.join(parent, name)) if parent else _absolute(name, f["cwd"])
            for at, path in sorted(_inodes.pop(key, []) + [(f["at"], full)]):
                if not names or names[-1][1] != path:  # una racha del mismo nombre cuenta desde la primera vez
                    names.append((at, path))
            _inodes[key] = names[-INODE_NAMES:]
    while len(_inodes) > INODES_MAX:
        _inodes.popitem(last=False)


_watched_cache: dict = {"at": 0.0, "map": {}}


def _dev(st_dev: int) -> str:
    return f"{os.major(st_dev):02x}:{os.minor(st_dev):02x}"


def _watched_inodes() -> dict:
    """{(dev, inodo): ruta} de los ficheros de identidad vigilados y de sus directorios (cada 60 s). Con él se nombra
    lo que auditd ve sin una ruta útil: un `fchownat` de librpm relativo a un descriptor de directorio (el nombre es
    relativo al directorio, no al cwd) o un `chmod` por /proc/self/fd/N (systemd-tmpfiles). W9, Rocky 9."""
    now = time.monotonic()
    if now - _watched_cache["at"] < 60 and _watched_cache["map"]:
        return _watched_cache["map"]
    out = {}
    for path in sensors.IDENT_WATCH:
        for p in {path, os.path.dirname(path.rstrip("/"))}:
            try:
                st = os.stat(p)
            except OSError:
                continue
            out[(_dev(st.st_dev), str(st.st_ino))] = p
    _watched_cache.update(at=now, map=out)
    return out


def _parent_dir(f: dict) -> str | None:
    """El directorio del evento según su registro PARENT, por su INODO: el directorio vigilado con ese inodo o, si su
    nombre es absoluto, ese nombre solo si sigue siendo ese inodo. El nombre solo no vale: con un *at relativo a un
    descriptor de directorio el kernel apunta ahí el cwd, y con un nombre relativo («sudoers.d/») el tramo relativo."""
    for p in f["paths"]:
        if p.get("nametype") != "PARENT":
            continue
        ident = (p.get("dev"), p.get("inode"))
        known = _watched_inodes().get(ident)
        if known:
            return known
        name = p.get("name") or ""
        if name.startswith("/") and not name.startswith("/proc/"):
            try:
                st = os.stat(name)
            except OSError:
                return None
            return name if (_dev(st.st_dev), str(st.st_ino)) == ident else None
    return None


def _files(f: dict) -> list[str] | None:
    """Los ficheros que tocó el evento (no los directorios padre), con ruta absoluta; None si alguno no se sabe."""
    out = []
    for p in f["paths"]:
        if p.get("nametype") == "PARENT":
            continue
        name = p.get("name")
        if name and (name.startswith("/proc/self/fd/") or re.match(r"^/proc/\d+/fd/\d+$", name)):
            # por un descriptor: el inodo dice qué fichero era (si es uno vigilado)
            known = _watched_inodes().get((p.get("dev"), p.get("inode")))
            if not known:
                return None
            out.append(known)
            continue
        if name and not name.startswith("/") and name != "(null)":
            parent = _parent_dir(f)
            if parent:  # el directorio que el PARENT prueba, más el último tramo del nombre (los *at de librpm)
                out.append(os.path.normpath(os.path.join(parent, os.path.basename(name.rstrip("/")))))
                continue
        if name == "(null)" or not name:
            # el nombre más reciente que se le conoció a ese inodo hasta este evento (un inodo se reutiliza); si no,
            # el del fichero o directorio vigilado con ese inodo (un fchown de librpm sobre /etc/sudoers.d, Rocky 9)
            known = [path for at, path in _inodes.get((p.get("dev"), p.get("inode")), ())
                     if 0 <= f["at"] - at <= INODE_TTL_S]
            watched = _watched_inodes().get((p.get("dev"), p.get("inode")))
            if not known and not watched:
                return None
            out.append(known[-1] if known else watched)
        else:
            out.append(_absolute(name, f["cwd"]))
    return out or None


def _stem(path: str) -> str:
    """El fichero que dpkg está dejando en su sitio: `README.dpkg-new` es `README`. rpm escribe `sudoers;6936e1a4`
    y lo renombra al final: es `sudoers`."""
    m = re.match(r"^(.+);[0-9a-f]{8}$", path)
    if m:
        return m.group(1)
    for suffix in _DPKG_SUFFIXES:
        if path.endswith(suffix) and len(path) > len(suffix) and not path.endswith("/" + suffix):
            return path[:-len(suffix)]
    return path


# ── el criterio de «lo escribió un paquete firmado» (el mismo para el sensor y para la integridad) ──────────────
def verified_owner(path: str) -> str | None:
    """El paquete dueño de `path` si dpkg es el auténtico y el paquete y dpkg vienen de un repositorio firmado
    (la versión INSTALADA de ambos: un .deb local con nombre de repositorio no basta, HZ#7); si no, None."""
    pkg = pkgdb.owner(path)
    tool, tool_pkg = _manager()
    if not pkg or provenance.intact(tool, tool_pkg) is not True:
        return None
    if provenance.signed_origin(tool_pkg, installed_only=True)[0] and \
            provenance.signed_origin(pkg, installed_only=True)[0]:
        return pkg
    return None


def _manager() -> tuple[str, str]:
    """El gestor de paquetes de este host, que tiene que ser el auténtico: dpkg, o rpm (dnf escribe con librpm)."""
    return (RPM, "rpm") if pkgdb.backend() == "rpm" else (integrity.DPKG, "dpkg")


class Checker:
    """Las comprobaciones de un barrido, una vez por ruta y no una vez por evento."""

    def __init__(self):
        self._owner: dict[str, str | None] = {}
        self._tool: dict[str, bool] = {}
        self._signed: dict[str, bool] = {}
        self._dpkg: bool | None = None

    def dpkg_ok(self) -> bool:
        if self._dpkg is None:
            try:
                tool, tool_pkg = _manager()
                self._dpkg = (provenance.intact(tool, tool_pkg) is True
                              and bool(provenance.signed_origin(tool_pkg, installed_only=True)[0]))
            except Exception:  # noqa: BLE001 - sin respuesta de dpkg no se rebaja nada
                self._dpkg = False
        return self._dpkg

    def owner(self, path: str) -> str | None:
        if path not in self._owner:
            try:
                self._owner[path] = verified_owner(path)
            except Exception:  # noqa: BLE001
                self._owner[path] = None
        return self._owner[path]

    def signed(self, pkg: str) -> bool:
        """¿Viene de un repositorio firmado la versión INSTALADA de `pkg`?"""
        if pkg not in self._signed:
            try:
                self._signed[pkg] = bool(provenance.signed_origin(pkg, installed_only=True)[0])
            except Exception:  # noqa: BLE001
                self._signed[pkg] = False
        return self._signed[pkg]

    def was_signed(self, pkg: str, window: dict) -> bool:
        """¿Venía de un repositorio firmado un paquete que esa ventana quitó? Lo que se comprobó mientras estaba o, si no
        dio tiempo, que un repositorio firmado sirva justo esa versión."""
        try:
            from arx.modules import pkgseal, users
            said = pkgseal.was_signed(pkg, str(window.get("ver")))
            if said is None and window.get("arch") and pkgdb.backend() != "rpm":
                said = users._in_lists({"name": pkg, "version": window["ver"], "arch": window["arch"]})
            return said is True
        except Exception:  # noqa: BLE001 - sin saberlo, no se explica nada
            return False

    def settling(self, pkg: str, window: dict) -> bool:
        """apt aún no da por firmado un paquete recién configurado, y un repositorio firmado sirve justo esa versión: se
        pregunta otra vez en el barrido siguiente, un rato como mucho. Lo que las listas no sirven no espera."""
        if not window.get("arch") or window["t1"] is None or not 0 <= time.time() - window["t1"] < SETTLE_S:
            return False
        try:
            from arx.modules import pkgseal, users
            return pkgdb.backend() != "rpm" and pkgseal.origin(pkg) not in ("mismatch", "local") and users._in_lists(
                {"name": pkg, "version": window["ver"], "arch": window["arch"]}) is True
        except Exception:  # noqa: BLE001 - sin saberlo, no se espera
            return False

    def tool(self, exe: str) -> bool:
        """¿Es `exe` un binario de un paquete firmado, sin alterar? (un hijo de un script de mantenimiento)"""
        if exe not in self._tool:
            ok = False
            try:
                pkg = pkgdb.owner(exe) if exe.startswith("/") else None
                ok = bool(pkg and provenance.intact(exe, pkg) is True
                          and provenance.signed_origin(pkg, installed_only=True)[0])
            except Exception:  # noqa: BLE001
                ok = False
            self._tool[exe] = ok
        return self._tool[exe]


def judge(records: list[str], checker: Checker | None = None) -> tuple[str, dict | None]:
    """("explained", veredicto) · ("pending", {"at"}) si todo cuadra pero el paquete dueño sigue en transacción (hay que
    esperar a que cierre) · ("unexplained", None). Ante cualquier duda, no explicado: sigue siendo un high."""
    try:
        return _judge(records, checker or Checker())
    except Exception:  # noqa: BLE001 - un fallo aquí nunca esconde un evento
        return "unexplained", None


def explain(records: list[str], checker: Checker | None = None) -> dict | None:
    """El veredicto si el evento ya es una escritura de una transacción de paquete cerrada; si no, None."""
    state, verdict = judge(records, checker)
    return verdict if state == "explained" else None


def _judge(records: list[str], checker: Checker) -> tuple[str, dict | None]:
    f = facts(records)
    if not f or f["sc"].get("success") != "yes":
        return "unexplained", None
    files = _files(f)
    if not files or not checker.dpkg_ok():
        return "unexplained", None
    sc = f["sc"]
    exe = sc.get("exe", "")
    lineage, sessionless = None, True
    rpm_host = pkgdb.backend() == "rpm"
    if exe == integrity.DPKG and not rpm_host:
        writer = "dpkg"
    elif rpm_host and (exe == RPM or (sc.get("comm") in MANAGER_COMMS and checker.tool(exe)
                                      and sc.get("uid") == "0")):
        # rpm, o dnf (python con librpm): el gestor mismo, tenga o no sesión, como dpkg. Que el «comm» sea dnf lo
        # puede imitar un root: si el proceso sigue vivo con ese nombre y no es un gestor de verdad (por su ejecutable
        # y su script), no lo es. Si ya salió, la ventana de ese paquete y que el fichero quede intacto mandan
        if _impostor(sc):
            return "unexplained", None
        writer = "dpkg"
    else:
        if sc.get("uid") != "0" or sc.get("euid", sc.get("uid")) != "0" or not checker.tool(exe):
            return "unexplained", None
        # un hijo es del paquete si se prueba su ascendencia (script de mantenimiento lanzado por dpkg, visto en tiempo
        # real: vale también con la sesión de login de quien lanzó el apt); si no, solo sin sesión (la ventana decide)
        lineage = _lineage(sc, f["at"])
        sessionless = sc.get("auid") in _UNSET and sc.get("ses") in _UNSET
        if lineage is None and not sessionless:
            return "unexplained", None
        writer = "script"
    owners: dict[str, dict] = {}
    stems = []
    pending = alive = accounts = False
    for path in files:
        stem = _stem(path)
        pkg = checker.owner(stem)
        if not pkg and lineage is not None and exe == TMPFILES and _any_window(f["at"]):
            # systemd-tmpfiles lanzado por el scriptlet de un paquete (probado) dentro de una transacción: aprovisiona
            # lo que pide su configuración (los ficheros de /root en Rocky 9), aunque no sean de ningún paquete
            owners.setdefault("systemd-tmpfiles", {"ver": "-", "t1": 0})
            if stem not in stems:
                stems.append(stem)
            continue
        if not pkg and lineage is not None and exe in ACCOUNT_TOOLS and _ACCOUNT_FILE.match(path):
            # la herramienta de cuentas que lanzó el script del paquete: que esté dentro de su transacción se decide
            # aquí; qué cuentas quedaron, `pkgaccounts`
            mine, wait = _account_windows(lineage, f["at"], checker)
            if wait:
                pending = True
                alive = alive or rpm_host
            elif not mine:
                return "unexplained", None
            owners.update(mine)
            accounts = True
            stem = _ACCOUNT_FILE.match(path).group("file") or path
            if stem not in stems:
                stems.append(stem)
            continue
        if not pkg:
            return "unexplained", None
        if lineage is not None and lineage["package"] and pkg.partition(":")[0] != lineage["package"] \
                and not sessionless:
            return "unexplained", None  # con sesión solo vale lo del paquete cuyo script lo escribe
        # (un scriptlet de rpm no dice de qué paquete es: vale el dueño del fichero en su ventana de dnf)
        link = {int(sc["pid"])} if writer == "dpkg" and str(sc.get("pid", "")).isdigit() else set()
        if lineage is not None and lineage.get("manager"):
            link.add(int(lineage["manager"]))
        window = transaction(pkg, f["at"], pids=link)
        if not window:
            # en rpm el fin de la transacción lo dice el plugin de auditoría al cerrarla: mientras el gestor siga vivo,
            # espera (en dpkg la ventana abierta ya lo dice)
            if rpm_host and ((writer == "dpkg" and _manager_alive(sc.get("pid"), sc.get("comm")))
                             or (lineage is not None and _manager_alive(lineage.get("manager")))):
                pending, alive = True, True
                continue
            return "unexplained", None
        # sin línea final no se sabe cuándo acaba; si se cortó, tampoco acabó: ninguna de las dos explica nada
        pending = pending or window["t1"] is None or bool(window.get("cut"))
        owners.setdefault(pkg.partition(":")[0], window)
        if stem not in stems:
            stems.append(stem)
    if pending:
        return "pending", {"at": f["at"], **({"max": DEFER_ALIVE_MAX_S} if alive else {})}
    names = sorted(owners)
    return "explained", {"packages": names, "package": ", ".join(names), "files": stems, "writer": writer,
                         "proof": "ancestry" if lineage is not None else ("dpkg" if writer == "dpkg" else "window"),
                         "version": ", ".join(owners[n]["ver"] for n in names),
                         "key": "|".join(f"{n}|{owners[n]['ver']}" for n in names),
                         **({"accounts": True, "auid": sc.get("auid"),
                             "quits": all(w.get("kind") in _QUITS for w in owners.values())} if accounts else {})}


# Las herramientas con las que un paquete crea (o borra, al purgarlo) su cuenta de sistema, y los ficheros que escriben (con sus temporales:
# `passwd+`, `passwd-`, `passwd.1234`, `passwd.lock`, y el nombre al azar de systemd-sysusers)
ACCOUNT_TOOLS = frozenset(d + t for d in ("/usr/sbin/", "/usr/bin/", "/sbin/") for t in (
    "useradd", "groupadd", "usermod", "groupmod", "chage", "chfn", "chpasswd", "gpasswd", "passwd", "systemd-sysusers",
    "userdel", "groupdel"))
_ACCOUNT_FILE = re.compile(r"^(?:(?P<file>/etc/(?:passwd|group|shadow|gshadow|subuid|subgid))(?:[+-]|\.lock|\.\d+)?"
                           r"|/etc/\.pwd\.lock|/etc/\.#(?:passwd|group|shadow|gshadow)[A-Za-z0-9]{6,20})$")
MAX_TX_PACKAGES = 60       # un scriptlet de rpm no dice de qué paquete es: se miran todos los de su transacción


def _from_signed(name: str, w: dict, checker: Checker) -> bool:
    return checker.was_signed(name, w) if w["kind"] in _QUITS else checker.signed(name)


def _account_windows(lineage: dict, at: float, checker: Checker) -> tuple[dict, bool]:
    """({paquete: ventana}, ¿sigue abierta?) de la transacción cuyo script lanzó la herramienta de cuentas. Vacío si no
    se sabe cuál es, si se cortó, o si algún paquete no viene de un repositorio firmado."""
    if lineage["package"]:
        name = lineage["package"]
        w = transaction(name, at)
        if not w or w.get("cut"):
            return {}, False
        if w["t1"] is None:
            return {}, True
        if _from_signed(name, w, checker):
            return {name: w}, False
        return {}, w["kind"] not in _QUITS and checker.settling(name, w)
    manager = lineage.get("manager")
    mine = {name: w for name, ws in windows().items() for w in ws
            if manager and w.get("pid") == int(manager) and w["t0"] <= at < w["t1"] + 1.0}
    if not mine:
        return {}, _manager_alive(manager)
    if len(mine) > MAX_TX_PACKAGES or not all(_from_signed(n, w, checker) for n, w in mine.items()):
        return {}, False
    return mine, False


TMPFILES = "/usr/bin/systemd-tmpfiles"


def manager_in_transaction(records: list[str], checker: Checker | None = None) -> bool:
    """¿Lo hizo el propio gestor de paquetes (dpkg; en rpm, rpm o dnf de verdad) dentro de una transacción abierta?
    Para lo que no trae ruta: dpkg pone el SUID con fchmod sobre el descriptor de su `.dpkg-new` (soak de 0.1.0rc4 en
    Debian 13, libc6 por unattended-upgrades: «SUID set on ? by /usr/bin/dpkg»). El fichero final lo juzga después el
    recorrido de SUID contra la base y los paquetes."""
    f = facts(records)
    if not f or f["sc"].get("success") != "yes":
        return False
    sc, checker = f["sc"], checker or Checker()
    exe = sc.get("exe", "")
    if pkgdb.backend() == "rpm":
        manager = exe == RPM or (sc.get("comm") in MANAGER_COMMS and sc.get("uid") == "0" and checker.tool(exe)
                                 and not _impostor(sc))
    else:
        manager = exe == integrity.DPKG
    return manager and sc.get("uid") == "0" and _any_window(f["at"])


def touched_directory(records: list[str]) -> bool | None:
    """¿Lo que tocó el evento eran directorios? Por el modo que el núcleo apuntó de cada ruta (`mode=042750`), que es el
    del momento; None si el evento no lo trae."""
    f = facts(records)
    kinds = [stat.S_ISDIR(int(p["mode"], 8)) for p in (f or {}).get("paths", ())
             if p.get("nametype") != "PARENT" and re.fullmatch(r"[0-7]{5,7}", p.get("mode") or "")]
    return all(kinds) if kinds else None


def _any_window(at: float) -> bool:
    """¿Hay una transacción de paquetes que cubra ese instante (de cualquier paquete)?"""
    for ws in windows().values():
        for w in ws:
            if w["t0"] <= at:
                end = _end(w)
                if end is None or at < end + 1.0:
                    return True
    return False


def _lineage(sc: dict, at: float) -> dict | None:
    try:
        return procring.ancestry(int(sc["pid"]), int(sc["ppid"]), at)
    except (KeyError, ValueError):
        return None


def file_names(records: list[str]) -> list[str]:
    """Los ficheros que tocó el evento con su nombre, también los que auditd no nombra (un `fchown` sobre un descriptor
    solo trae el inodo: el nombre lo dijo el evento que lo abrió). Para el texto de la alerta."""
    try:
        f = facts(records)
        out = []
        for p in (f or {}).get("paths", ()):
            if p.get("nametype") == "PARENT":
                continue
            names = _files({"at": f["at"], "cwd": f["cwd"], "paths": [p]})
            if names:
                out.append(names[0])
        return out
    except Exception:  # noqa: BLE001 - el texto es ayuda, nunca bloquea
        return []
