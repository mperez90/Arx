"""El motor del nodo que se actualizó: k3s saca su programa a una carpeta con el nombre de su contenido, así que cada versión
corre desde una ruta nueva. Aquí se comprueba que lo que corre es eso y quién puso la versión nueva.

Todo tiene que estar probado: es el proceso principal de la unidad del motor, salió del envoltorio de siempre justo después
de que alguien lo cambiara, y lo cambió una persona que administra este servidor desde su sesión, o la sesión de una ventana
de trabajo que lo incluye. Lo que no se sabe es que no: el aviso sigue siendo el de cualquier programa sin probar."""
from __future__ import annotations

import os
import re
import stat

# envoltorio: (sus versiones, cómo se llama la carpeta de cada una, el programa que lleva el aviso, cuánto puede tardar en
# sacarla). Lo último que hace el motor cambia la carpeta y ya nada más lo hace: k3s le pone su nombre; rke2, que la saca de
# una imagen que puede tener que descargar, crea en ella lo que va detrás de los programas.
ENGINES = {
    "k3s": ("/var/lib/rancher/k3s/data", r"[0-9a-f]{64}", "bin/k3s", 600.0),
    "rke2": ("/var/lib/rancher/rke2/data", r"v[0-9][A-Za-z0-9_.-]*-[0-9a-f]{12}", "bin/containerd", 3600.0),
}
PARTS_MAX = 2000         # ficheros de una versión del motor que se miran
WRITTEN_S = 30.0         # entre la última escritura apuntada y el último cambio del fichero
WRAPPER_MAX = 256 << 20
NO_LOGIN = ("", "?", "-1", "unset", "4294967295", "None")


_seen: dict[str, set[str]] = {}      # programa de una versión de un motor → las unidades desde las que corre en este barrido
_proved: dict[str, dict] = {}        # motor → lo probado de él en este barrido (sus programas preguntan uno a uno)


def _version_of(path: str) -> tuple[str, str] | None:
    """(motor, carpeta de su versión) si ese fichero vive en una."""
    for name, (data, version, *_rest) in ENGINES.items():
        if path.startswith(data + "/"):
            folder = path[len(data) + 1:].split("/", 1)[0]
            return (name, f"{data}/{folder}") if re.fullmatch(version, folder) else None
    return None


def forget_seen() -> None:
    _seen.clear()
    _proved.clear()


def _unit(pid: int) -> str:
    """El servicio desde el que corre. runc entra en el cgroup del contenedor antes de darle paso: entonces, el de quien lo
    lanzó."""
    from arx.modules import containers, provenance
    if containers.of_process(pid):
        pid = provenance._ppid(pid) or 0
    return ((provenance.unit_of(pid) if pid > 1 else None) or ("", ""))[1]


def saw(path: str, pid: int) -> None:
    """La muestra vio correr ese programa: desde qué unidad. Muchos acaban antes de que nadie pregunte por ellos, y del que
    acabó antes de saberse desde dónde corría no se apunta nada."""
    if _version_of(path):
        unit = _unit(pid)
        if unit or os.path.exists(f"/proc/{pid}"):
            _seen.setdefault(path, set()).add(unit)


def ident_of(path: str) -> list[int] | None:
    """Ese fichero y no otro ni otro contenido: [inodo, tamaño, ctime]; el ctime lo pone el núcleo en cada cambio. Sin su
    número de dispositivo, que en btrfs y zfs cambia al reiniciar sin que nadie lo toque."""
    try:
        st = os.lstat(path)
    except OSError:
        return None
    return [st.st_ino, st.st_size, st.st_ctime_ns] if stat.S_ISREG(st.st_mode) else None


def _known(exe: str, ident: list[int]) -> dict | None:
    """Lo ya probado de ese mismo fichero: la sesión que lo puso se cierra y él sigue siendo el que era."""
    from arx.modules import response
    for e in response.load_findings().values():
        up = e.get("engine_update")
        if isinstance(up, dict) and up.get("exe") == exe and up.get("ident") == ident:
            return up
    return None


def _ran_before() -> set[str]:
    """Los programas que Arx ya conocía aquí: los normales, los que ya corrían cuando llegó y nadie ha aceptado todavía, y los
    de otra actualización ya probada."""
    from arx.modules import baseline, response, rootpast
    out = set(((baseline.load() or {}).get("sets") or {}).get("executables") or ()) | rootpast.pending_paths()
    return out | {str(e["engine_update"].get("exe")) for e in response.load_findings().values()
                  if isinstance(e.get("engine_update"), dict)}


def _main_of(exe: str, pids: list[int]) -> tuple[str, str] | None:
    """(unidad, programa de su ExecStart) si uno de esos procesos corre ese fichero y es el principal de una unidad, o lo
    lanzó el principal, que corre el del ExecStart."""
    from arx import sdbus
    from arx.modules import corevouch, fusefence, provenance
    file = os.stat(exe, follow_symlinks=False)
    for pid in pids:
        unit = provenance.unit_of(pid)
        got = sdbus.show(unit[1], ("MainPID", "ExecStart")) if unit else None
        runs = fusefence.stat_proc_exe(pid) if got else None
        starts = corevouch._EXEC.findall(str(got.get("ExecStart") or "")) if got else ()
        if runs is None or (runs.st_dev, runs.st_ino) != (file.st_dev, file.st_ino) or len(starts) != 1:
            continue
        main = int(got.get("MainPID") or 0)
        if main == pid:
            return unit[1], starts[0][0]
        if main > 1 and provenance._ppid(pid) == main and provenance.unit_of(main) == unit:
            runs, file_of_unit = fusefence.stat_proc_exe(main), os.stat(starts[0][0])
            if runs is not None and (runs.st_dev, runs.st_ino) == (file_of_unit.st_dev, file_of_unit.st_ino):
                return unit[1], starts[0][0]
    return None


def _word(engine: str, home: str) -> str:
    """Lo que el envoltorio de esa versión lleva dentro: en k3s, la huella de lo que saca; en rke2, la versión de su imagen."""
    name = os.path.basename(home)
    return name.rpartition("-")[0] if engine == "rke2" else name


def _parts(folder: str, lead: str, since: int, done: int) -> dict[str, list[int]]:
    """{ruta: identidad} de los demás programas que el motor sacó con esa versión: ficheros de root que nadie más puede
    cambiar, y que nadie ha tocado desde que terminó de sacarla."""
    from arx import fswalk
    from arx.modules import kshield
    out: dict[str, list[int]] = {}
    left = PARTS_MAX
    for where, _dirs, files in fswalk.tree(folder, PARTS_MAX):
        for name in files:
            left -= 1
            if left < 0:
                return out
            path = f"{where}/{name}"
            ident = ident_of(path)
            if path != lead and ident and since <= ident[2] <= done and os.lstat(path).st_mode & 0o111 \
                    and kshield._trusted_chain(path):
                out[path] = ident
    return out


def _names(wrapper: str, word: str) -> bool:
    """¿Lleva dentro el envoltorio el nombre de esa versión?"""
    want, tail, left = word.encode(), b"", WRAPPER_MAX
    with open(wrapper, "rb") as f:
        while left > 0 and (block := f.read(1 << 20)):
            if want in tail + block:
                return True
            tail, left = block[-len(want):], left - len(block)
    return False


def _writer(path: str, st: os.stat_result) -> dict | None:
    """Quién puso el fichero que hay ahora, si todo lo escrito en él es de una misma sesión de entrada."""
    from arx.modules import sensors
    sensors.poll_writers()
    wrote = [w for w in sensors.authors_of(path) if str(w.get("ino") or st.st_ino) == str(st.st_ino)]
    if not wrote or abs(st.st_ctime - float(wrote[-1].get("at") or 0)) > WRITTEN_S:
        return None
    if any(str(w.get(k)) in NO_LOGIN for w in wrote for k in ("auid", "ses")) or any(w.get("cg") or w.get("box") for w in wrote):
        return None
    return wrote[-1] if len({(str(w["auid"]), str(w["ses"])) for w in wrote}) == 1 else None


def _allowed(path: str, w: dict) -> tuple[str, str | None] | None:
    """(cuenta, id de la ventana de trabajo o None) si esa sesión es la de quien administra el servidor, o la de una ventana
    de trabajo que estaba abierta entonces y que incluye el fichero."""
    from arx.modules import intrusion, webworkers, workwin
    auid, ses, at = str(w["auid"]), str(w["ses"]), float(w["at"])
    user = workwin._unix_user(auid)
    if user is None:
        return None
    if webworkers._person_session(f"user.slice/user-{auid}.slice/session-{ses}.scope") \
            and intrusion.privilege(user) in ("root", "admin"):
        return user, None
    for win in workwin.windows() or ():
        if (str(win.get("loginuid")), str(win.get("ses"))) == (auid, ses) \
                and float(win.get("since") or at + 1) <= at <= float(win.get("until") or 0) \
                and workwin._in_scope({"target": {"path": path}}, win.get("scope") or {}, []):
            return user, str(win.get("id"))
    return None


def update_of(exe: str, pids: list[int]) -> dict | None:
    """{exe, ident, unit, wrapper, account, window, at, parts} si ese programa nuevo es el motor del nodo recién actualizado por
    quien puede hacerlo; None si algo no se cumple o no se puede saber."""
    from arx.modules import kshield
    engine, home = _version_of(exe) or ("", "")
    _data, _version, lead, limit = ENGINES.get(engine) or ("",) * 4
    ident = ident_of(exe) if engine and exe == f"{home}/{lead}" else None
    if ident is None or exe not in kshield.engine_owned([exe]):
        return None
    if known := _known(exe, ident):
        return known
    if not any((v := _version_of(x)) and v[0] == engine and x == f"{v[1]}/{lead}" for x in _ran_before() if x != exe):
        return None                     # nunca corrió aquí: es una instalación, no una actualización
    try:
        main = _main_of(exe, pids)
        if not main or os.path.basename(main[1]) != engine or not kshield._trusted_chain(main[1]):
            return None
        wrapper = os.lstat(main[1])
        done = os.lstat(home).st_ctime_ns
        if not (wrapper.st_ctime_ns <= ident[2] <= done <= wrapper.st_ctime_ns + int(limit * 1e9)):
            return None
        w = _writer(main[1], wrapper)
        who = _allowed(main[1], w) if w else None
        if not who or not _names(main[1], _word(engine, home)) or ident_of(exe) != ident \
                or os.lstat(main[1]).st_ctime_ns != wrapper.st_ctime_ns:
            return None
        parts = _parts(home, exe, wrapper.st_ctime_ns, done)
    except (OSError, ValueError, TypeError):
        return None
    return {"exe": exe, "ident": ident, "unit": main[0], "wrapper": main[1], "account": who[0], "window": who[1],
            "at": float(w["at"]), "parts": parts}


def part_of(exe: str, pids: list[int]) -> dict | None:
    """La actualización ya probada (`update_of`) que trajo ese programa, si sigue siendo el mismo fichero y solo se le ha visto
    correr dentro de la unidad del motor. Si no se le vio desde ningún sitio, no se sabe, y entonces no."""
    from arx.modules import response
    engine, home = _version_of(exe) or ("", "")
    if not engine:
        return None
    lead = f"{home}/{ENGINES[engine][2]}"
    up = _proved.get(lead)
    if not up or up["ident"] != ident_of(lead):
        up = update_of(lead, response._pids_for_exe(lead))
        if not up:
            return None
        _proved[lead] = up
    units = _seen.get(exe, set()) | {_unit(p) for p in pids if os.path.exists(f"/proc/{p}")}
    return up if exe != lead and (up.get("parts") or {}).get(exe) == ident_of(exe) is not None and units == {up["unit"]} else None


def one_alert(findings: list[dict]) -> list[dict]:
    """Los programas que vinieron con la versión nueva van contados en el aviso de su motor. Si ese aviso no está, se quedan."""
    from arx.modules import response
    parts = {f["engine_part"] for f in findings if f.get("engine_part")}
    if not parts:
        return findings
    told = {str(e["engine_update"].get("exe")) for e in (*findings, *response.load_findings().values())
            if isinstance(e.get("engine_update"), dict)}
    return [f for f in findings if f.get("engine_part") not in parts & told]
