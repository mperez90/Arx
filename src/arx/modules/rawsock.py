"""Arx · rawsock — quién tiene abierto un socket que manda y lee paquetes por su cuenta (0.1.3).

Lo que sale por un socket de paquete (`AF_PACKET`) o por uno crudo (`SOCK_RAW`) lo escribe entero el programa: no abre una conexión
que contar, y el de paquete ni siquiera pasa por el firewall. Hacen falta privilegios, y pocos servicios los usan. Aquí se mira
quién tiene uno:

  · cada minuto, las tablas que el núcleo da de cada espacio de red (`/proc/net/packet`, `raw`, `raw6`), en el host y en los
    contenedores. Lo normal es que estén vacías o con lo de siempre, y entonces es leer tres ficheros;
  · de un socket que no estaba, qué proceso lo tiene y en qué servicio o contenedor corre. Si nadie lo tiene, se busca otra vez, cada
    vez con más espera, y si sigue sin dueño también se dice;
  · lo de la primera semana, y lo que hay mientras se aprende, es lo normal. Después avisa en medio, sin acción.

Quien administra captura tráfico para mirar un problema: lo de una sesión no se dice mientras alguien está con ello. Sí cuando el
programa se quedó solo (sin terminal y sin nadie de su sesión por encima) o lleva LONG_S abierto. Los de ICMP (un `ping`, un
monitor) no cuentan, ni los servicios que llevan la red de este host, comprobados contra su paquete (`netroles`)."""
from __future__ import annotations

import os
import threading
import time

from arx.i18n import tr
from arx.redact import printable
from arx.textio import textlines

SET = "raw_sockets"
PINGS = frozenset((1, 58))
FILES = ("packet", "raw", "raw6")
TABLE_MAX = 1 << 20
KNOWN_MAX = 4096
NOBODY = "nobody"             # un socket que ningún proceso enseña como suyo
LOOKS = 5                     # las veces que se busca antes de decirlo: al verlo y al cabo de 1, 3, 7 y 15 min
AGAIN_MAX_S = 3600
ALONE_S = 300                 # solo durante este tiempo: cerrar una sesión tarda un momento en llevarse lo suyo
LONG_S = 12 * 3600
DOUBT_S = 1800                # el tiempo sin poder comprobar de quién es el programa de un servicio de la red antes de decirlo
_lock = threading.Lock()
# lo que hay; {inodo: de quién es}; {inodo: (veces, cuándo toca otra)}; {servicio sin comprobar: desde cuándo}
_state: dict = {"now": None, "of": {}, "lost": {}, "doubt": {}}


def reset() -> None:
    with _lock:
        _state.update(now=None, of={}, lost={}, doubt={})


# ── lo que da el núcleo ──────────────────────────────────────────────────────
def table(pid="self", proc: str = "/proc") -> dict[int, str]:
    """{inodo: qué es} de los sockets de este tipo en el espacio de red de ese proceso, sin los de ICMP."""
    out: dict[int, str] = {}
    for name in FILES:
        try:
            with open(f"{proc}/{pid}/net/{name}", encoding="ascii", errors="replace", newline="\n") as f:
                lines = textlines(f.read(TABLE_MAX))[1:]
        except OSError:                              # sin IPv6, o el proceso se fue
            continue
        for ln in lines:
            p = ln.split()
            try:
                if name == "packet":
                    out[int(p[8])] = "packet"
                else:
                    proto = int(p[1].rpartition(":")[2], 16)
                    if proto not in PINGS:
                        out[int(p[9])] = f"raw {proto}"
            except (IndexError, ValueError):
                continue
    return out


def _cgroup(pid: int, proc: str) -> str:
    with open(f"{proc}/{pid}/cgroup", encoding="utf-8", errors="replace", newline="\n") as f:
        return f.read(4096).strip().rpartition("::")[2].strip("/")


def _stat(pid: int, proc: str) -> tuple[int, int, float]:
    """(su padre, su terminal, segundos desde el arranque del sistema en que nació)."""
    with open(f"{proc}/{pid}/stat", encoding="utf-8", errors="replace", newline="\n") as f:
        p = f.read(4096).rpartition(")")[2].split()
    return int(p[1]), int(p[4]), int(p[19]) / (os.sysconf("SC_CLK_TCK") or 100)


def _owner(pid: int, proc: str = "/proc") -> dict | None:
    from arx.modules import imds, netcover
    try:
        path = _cgroup(pid, proc)
        with open(f"{proc}/{pid}/comm", encoding="utf-8", errors="replace", newline="\n") as f:
            comm = f.read(64).strip()
        uid, born = os.stat(f"{proc}/{pid}").st_uid, _stat(pid, proc)[2]
    except (OSError, ValueError, IndexError):
        return None
    try:
        exe = os.readlink(f"{proc}/{pid}/exe").removesuffix(" (deleted)")
    except OSError:
        exe = comm
    who, label = imds.principal({"uid": uid, "via": "host"}, path, netcover.image_of)
    return {"who": who, "label": label, "program": comm, "pid": pid, "exe": exe, "path": path, "born": born, "alone": None, "uid": uid}


def _alone(pid: int, path: str, proc: str = "/proc") -> bool:
    """¿Se quedó solo? Sin terminal, y por encima solo procesos de su sesión hasta el primero del sistema: quien lo lanzó ya no está."""
    try:
        for up in range(64):
            parent, tty, _born = _stat(pid, proc)
            if not up and tty:
                return False
            if parent <= 1:
                return True
            if _cgroup(parent, proc) != path:        # quien la abrió (el servidor SSH, un gestor de sesiones) sigue ahí
                return False
            pid = parent
    except (OSError, ValueError, IndexError):
        return False
    return False


def _gone(of: dict, proc: str = "/proc") -> bool:
    """¿Terminó el proceso que lo tenía? Quien se hace demonio abre, se bifurca y termina: el socket es ahora de su hijo."""
    try:
        return _stat(of["pid"], proc)[2] != of["born"]
    except (OSError, ValueError, IndexError):
        return True


def _by_hand(who: str) -> bool:
    return who.startswith(("session:", "uid:"))


def scan(now: float | None = None) -> None:
    """Los sockets de ahora, del host y de los contenedores con su red, y de quién es cada uno que no estaba."""
    from arx.modules import flowwatch
    at = time.monotonic() if now is None else now
    here = table()
    for pid in flowwatch.spaces().values():
        here.update(table(pid))
    known, lost = _state["of"], _state["lost"]
    with _lock:
        for i in [i for i, of in known.items() if i not in here or _gone(of)]:
            known.pop(i)
    asked = {i for i in here if i not in known and at >= lost.get(i, (0, at))[1]}
    owners = flowwatch._owner_pids(asked) if asked else {}
    with _lock:
        for i in [i for i in lost if i not in here]:
            lost.pop(i)
        for i in asked:
            of = _owner(owners[i]) if i in owners else None
            if of is not None and len(known) < KNOWN_MAX:
                lost.pop(i, None)
                known[i] = of
            elif of is not None:
                lost[i] = (0, at + AGAIN_MAX_S)
            elif i in lost or len(lost) < KNOWN_MAX:                      # se cierra enseguida, o va de camino de un proceso a otro
                n = lost.get(i, (0, at))[0] + 1
                lost[i] = (n, at + min(AGAIN_MAX_S, 60 * 2 ** (n - 1)) - 5)
        for of in known.values():
            if _by_hand(of["who"]):
                of["alone"] = (of["alone"] if of["alone"] is not None else at) if _alone(of["pid"], of["path"]) else None
        _state.update(now=here, at=at)


# ── lo que se dice ───────────────────────────────────────────────────────────
def _uptime() -> float:
    try:
        with open("/proc/uptime", encoding="ascii", newline="\n") as f:
            return float(f.read().split()[0])
    except (OSError, ValueError, IndexError):
        return 0.0


def _counts(of: dict, at: float) -> bool:
    who = of["who"]
    if _by_hand(who):
        return of["alone"] is not None and at - of["alone"] >= ALONE_S or _uptime() - of["born"] >= LONG_S
    return who.startswith(("unit:", "image:", "pod:", "container:", "cron:", "user-unit:"))


def _its_job(ofs: list[dict]) -> tuple[bool | None, dict]:
    """¿Es uno de los servicios que llevan la red de este host, en cada proceso que tiene uno? None si no se puede comprobar ahora. Y
    el proceso del que se habla: el primero que no lo es."""
    from arx.modules import netroles
    unit = netroles.named(ofs[0]["who"], netroles.NETWORK)
    if not unit:
        return False, ofs[0]
    got = [(netroles.verified(unit, of["pid"]), of) for of in ofs]
    return next((g for want in (False, None) for g in got if g[0] is want), (True, ofs[0]))


def findings(known, learning: bool = False, now: float | None = None) -> list[dict]:
    """Quién tiene un socket de estos y no lo tenía."""
    from arx.modules import baseline, egressbook
    with _lock:
        if _state["now"] is None:
            return []
        at, here = _state.get("at") or 0.0, [(kind, _state["of"].get(i)) for i, kind in _state["now"].items()]
        lost = sorted({_state["now"][i] for i, (n, _next) in _state["lost"].items() if n >= LOOKS and i in _state["now"]})
    by: dict[str, dict] = {}
    for kind, of in here:
        if of is None or not _counts(of, at):
            continue
        # lo de una sesión va con su programa: aceptar uno no vale para lo que esa cuenta abra después
        name = f"{of['who']} {of['exe']}" if _by_hand(of["who"]) else of["who"]
        e = by.setdefault(name, {"kinds": set(), "by": {}})
        e["kinds"].add(kind)
        e["by"].setdefault(of["pid"], of)
    mine, learn, out = set(known or ()), [], []
    settling = egressbook.settling("rawsock", time.time() if now is None else now)
    doubt, _state["doubt"] = _state["doubt"], {}
    for name, e in sorted(by.items()):
        fresh = sorted(item for k in e["kinds"] if (item := printable(f"{name} {k}")) not in mine)
        if not fresh:
            continue
        job, of = _its_job(list(e["by"].values()))
        if job:
            continue
        if job is None:
            _state["doubt"][name] = doubt.get(name, at)
        # lo que alguien dejó corriendo y se fue no es lo de siempre de este servidor, por mucho que Arx acabe de llegar
        if learning or known is None or settling and not _by_hand(of["who"]):
            learn += fresh if job is False else []
            continue
        kinds = sorted(e["kinds"])
        if job is None:                                                   # se sabrá en la próxima; si no, también se dice
            if at - _state["doubt"][name] >= DOUBT_S and (item := printable(f"{name} unchecked")) not in mine:
                out.append({**_told([item], tr("{who} has a socket that writes its own packets ({kinds}), and it could not be checked that "
                                               "{program} is the program of its package", who=of["label"], kinds=", ".join(kinds),
                                               program=printable(of["program"])), _target(of, kinds)), "sev": "low"})
            continue
        out.append(_told(fresh, tr("{who} has a socket that writes its own packets ({kinds}), opened by {program}", who=of["label"],
                                   kinds=", ".join(kinds), program=printable(of["program"])), _target(of, kinds)))
    if lost and not learning and (fresh := [i for k in lost if (i := f"{NOBODY} {k}") not in mine]):
        out.append(_told(fresh, tr("there is an open socket that writes its own packets ({kinds}) and no process shows it as its own",
                                   kinds=", ".join(lost)), {"sockets": lost}))
    if known is None:
        baseline.adopt_items(SET, learn)             # aunque no haya nada: desde ahora lo que aparezca es nuevo
    elif learn:
        baseline.update_items(SET, learn)
    return out


def _target(of: dict, kinds: list[str]) -> dict:
    return {"principal": of["who"], **{k: of[k] for k in ("label", "program", "exe", "pid")},
            **({"uid": of["uid"]} if of.get("uid") is not None else {}), "sockets": kinds}


def _told(items: list[str], detail: str, target: dict) -> dict:
    return {"sev": "med", "kind": "raw_socket", "set": SET, "item": " + ".join(items), "detail": detail,
            "why": tr("what goes out through it is not a connection that can be counted. A sniffer or a hidden channel looks like this, and so "
                      "does a network monitor: if it is yours, arx accept"),
            "target": target, "fp_key": "raw_socket|" + "|".join(items)}
