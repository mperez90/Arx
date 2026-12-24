"""Arx · tablewatch — la tabla de Arx en nftables, vigilada al momento (0.1.2).

Recargar el firewall del host (`systemctl restart nftables`, un `nft flush ruleset`) se lleva también la tabla de Arx. El
núcleo avisa de cada cambio al grupo NFNLGRP_NFTABLES con quién lo confirmó: un hilo escucha, y si toca lo que corta a los
servicios vigilados (`cutchain`, con la lista de cada uno) lo compara con lo que tiene que haber y lo repone en ese momento.
Después despierta al guardián, que repone lo demás (bloqueos, lo que se anota) y lo cuenta:

  · una recarga de quien gestiona el firewall (nftables.service, firewalld, ufw, con su unidad y su programa tal como los puso
    su paquete) es informativa;
  · cualquier otra cosa es un aviso alto, con quién fue si se pudo saber.

Si es otro el que cambia cualquier otra cosa de la tabla (una cadena, una regla, un conjunto), se compara entera en ese momento con lo
que Arx escribió (`tablestate`).

Los avisos del núcleo pueden perderse o no estar: cada POLL_S se pregunta además si la tabla y la cadena siguen como estaban.
Mientras no cambie la generación de nftables, es una petición netlink de unas decenas de microsegundos.
"""
from __future__ import annotations

import calendar
import collections
import os
import re
import select
import struct
import subprocess
import threading
import time

from arx import runcmd
from arx.modules import cutchain, execfanwatch, vitals
from arx.textio import textlines

POLL_S = 5.0
POLL_ALONE_S = 2.0             # sin los avisos del núcleo
BUSY, BUSY_S, BUSY_GAP_S = 20, 60.0, 2.0   # tantas reposiciones en ese tiempo: a partir de ahí, con una pausa entre una y otra
STALE_S = 60.0
CAUSE_S = 60.0
ENDED_S = 10.0                 # lo que pudo tardar en verse (y en reponerse) lo que cambió una orden que ya terminó
AUTHOR_S = 0.25                # quién confirmó un cambio llega después de los avisos del cambio: hasta unas decenas de ms
CAUSE_WAIT_S = 0.6             # y quien pregunta por la causa puede haberlo visto antes que el vigía
RELOADS = 6                    # cambios de una recarga normal del firewall en un barrido (`restart` para y arranca: dos)
_SUBSYS, _INET = 10, 1
# lo que se toca: la tabla (0 es también apagarla), una cadena, una regla de la cadena del corte, y lo que se quita: un set, un
# elemento (de lo que carga un servicio)
_TOUCHES: dict = {0: None, 2: None, 3: (cutchain.CHAIN,), 5: None, 6: (cutchain.CHAIN,), 8: (cutchain.CHAIN,), 11: None,
                  14: (*cutchain.LOADED, *cutchain.BARRED)}
_ABOUT = (0, 2, 3, 5, 6, 8, 9, 11)   # y lo que cambia cómo es la tabla: ella, sus cadenas, sus reglas y sus conjuntos
_CHAINS = (3, 5)               # en los avisos de cadenas el nombre es el tercer atributo (el segundo es su handle)
# quien gestiona el firewall del host: su recarga vacía las tablas de todos
FIREWALL_UNITS = frozenset({"nftables.service", "firewalld.service", "ufw.service", "netfilter-persistent.service",
                            "iptables.service", "ip6tables.service", "shorewall.service", "ferm.service"})
_state: dict = {"mode": "off", "beat": None, "error": None, "count": 0}
_seen: list = [None]           # la marca con la que se vio entera la cadena, si alguien la usa: si luego no está, la quitaron
_events: collections.deque = collections.deque(maxlen=64)
_told: list = [None, 0.0]      # el servicio del firewall que fue la última vez, y cuándo se contó
_lately: collections.deque = collections.deque(maxlen=16)   # (cuándo, quién) de cada cambio en lo de Arx, se repusiera aquí o no
_changed: collections.deque = collections.deque(maxlen=16)  # y de cada cambio en cualquier otra parte de su tabla que no hizo Arx
_about = [False]               # se leyó uno de esos, y falta por llegar quién fue
_thread: list = [None]
_gen = [0]
_stop = threading.Event()
_lock = threading.Lock()


# ── los avisos del núcleo ────────────────────────────────────────────────────
def _names(data: bytes, off: int, end: int, second: int) -> tuple[bytes, bytes]:
    """(la tabla, la cadena o el set) de un aviso: los atributos 1 y `second`."""
    out: dict[int, bytes] = {}
    while off + 4 <= end and len(out) < 2:
        alen, atype = struct.unpack_from("=HH", data, off)
        if alen < 4:
            break
        if atype & 0x3FFF in (1, second):
            out[atype & 0x3FFF] = data[off + 4:off + alen].split(b"\0", 1)[0]
        off += (alen + 3) & ~3
    return out.get(1, b""), out.get(second, b"")


def _in_arx(data: bytes):
    """(qué se cambió, la cadena o el set) de lo que toca un bloque de avisos en la tabla de Arx; (None, "") si no se entiende."""
    off = 0
    while off + 20 <= len(data):
        ln, mtype = struct.unpack_from("=IH", data, off)
        if ln < 16 or off + ln > len(data):
            yield None, ""
            return
        what = mtype & 0xFF
        if mtype >> 8 == _SUBSYS and (what in _TOUCHES or what in _ABOUT) and data[off + 16] == _INET:
            table, name = _names(data, off + 20, off + ln, 3 if what in _CHAINS else 2)
            if table == b"arx":
                yield what, name.decode("ascii", "replace")
        off += (ln + 3) & ~3


def touched(data: bytes) -> bool:
    """¿Toca este bloque de avisos algo de la tabla de Arx que haga falta para cortar: la tabla, la cadena del corte o sus
    reglas; o quita una cadena, un set o algo de la lista de un servicio?"""
    return any(what is None or what in _TOUCHES and (_TOUCHES[what] is None or name in _TOUCHES[what]) for what, name in _in_arx(data))


def author(pid: int, name: str, proc: str = "/proc") -> dict:
    """Quién confirmó un cambio, leído en cuanto llega su aviso (un `nft` dura milisegundos): su nombre, su programa, su unidad
    o su sesión, la cuenta con la que se entró y quién lo lanzó."""
    out: dict = {"pid": pid, "name": name}
    if not pid:
        return out

    def read(what: str, of: int = pid) -> str:
        try:
            with open(f"{proc}/{of}/{what}", "rb") as f:
                return f.read(4096).decode("utf-8", "replace")
        except OSError:   # ya terminó
            return ""
    try:
        out["exe"] = os.readlink(f"{proc}/{pid}/exe")
    except OSError:   # ya terminó
        pass
    cg = next((ln[3:].strip("/") for ln in textlines(read("cgroup")) if ln.startswith("0::")), "")
    if not cg:   # ya terminó: donde hizo su exec
        cg = execfanwatch.recent(pid) or ""
    if cg:
        out["cgroup"] = cg
        m = re.search(r"([^/]+\.(?:service|scope))(?:/|$)", cg)
        if m:
            out["unit"] = m.group(1)
    uid = read("loginuid").strip() or (re.match(r"user\.slice/user-(\d+)\.slice/", cg) or ("", ""))[1]
    if uid.isdigit() and int(uid) != 0xFFFFFFFF:
        from arx.modules import egress
        out["user"] = egress.account(int(uid))
    try:
        parent = int(read("stat").rsplit(")", 1)[1].split()[1])
        out["parent"] = read("comm", parent).strip()
    except (IndexError, ValueError):
        pass
    return out


def _drain(sock, pending: bool = False) -> tuple[bool, list[dict], bool]:
    """(¿hay que mirar?, quién confirmó cada cambio en lo de Arx, ¿falta por llegar el último?) de los avisos que esperan. Quién va
    en un aviso aparte, detrás de los de su cambio. `pending`: el de un cambio ya leído."""
    from arx.modules import egress, tamper
    look, who = False, []
    while True:
        try:
            data = sock.recv(1 << 18)
        except BlockingIOError:
            data = b""
        except OSError:   # ENOBUFS: el núcleo tiró avisos. No se sabe qué había en ellos
            look = pending = _about[0] = True
            continue
        if not data:
            if who:
                _lately.append((time.time(), who))
            return look, who, pending
        if touched(data):
            look = pending = True
        _about[0] = _about[0] or any(what is None or what in _ABOUT for what, _name in _in_arx(data))
        if (pending or _about[0]) and (gens := tamper.parse_newgen(data)):
            by = [w for _g, pid, name in gens if pid != os.getpid() and not egress.own((w := author(pid, name)).get("cgroup"))]
            if by and _about[0]:
                _changed.append((time.time(), by))   # los `nft` de Arx no cuentan
            who += by if pending else ()
            pending = _about[0] = False


def _late(sock) -> tuple[bool, list[dict]]:
    """(¿hay que mirar otra vez?, quién confirmó un cambio ya leído) si su aviso aún no había llegado."""
    poll, end, look = select.poll(), time.monotonic() + AUTHOR_S, False
    poll.register(sock, select.POLLIN)
    while (left := end - time.monotonic()) > 0 and poll.poll(left * 1000):
        more, who, pending = _drain(sock, True)
        look = look or more
        if who or not pending:
            return look, who
    return look, []


# ── reponer ──────────────────────────────────────────────────────────────────
def repair(who=(), late=None) -> dict | None:
    """Mira si en el núcleo falta la tabla o la lista de algún servicio, o si la cadena del corte no está como se escribió, y lo
    repone. Lo que hizo, o None si no hay nada que contar (o no se pudo saber: queda el barrido): la cadena de otra versión, o
    la que aún no se había visto puesta, se escribe sin más. `late`: quién fue, preguntado cuando ya está repuesto."""
    from arx.modules import profile, response
    with _lock:
        t0 = time.monotonic()
        here = response._table_by_netlink()
        want = profile.enforced_now()
        chain, mark = cutchain.state() if want else "whole", cutchain.tag()
        if not want or chain == "whole":
            _seen[0] = mark if want else None
        loose = cutchain.unloaded(want) if want and chain is not None else []
        if here is None or chain is None or loose is None or (here and chain == "whole" and not loose):
            return None
        emptied = not here or chain != "whole"
        news = not here or chain == "changed" or chain == "other" and _seen[0] == mark
        # un servicio que acaba de arrancar aún está cargando su lista: se carga igual, pero no es noticia
        gone = [p for p in loose if want[p]["known"]] if loose else []
        back = cutchain.put_back(want if emptied else {p: want[p] for p in loose}) if want else None
        left = (cutchain.unloaded(want) or []) if want and not back else []
        left = [p for p in left if profile._cgroup_exists(p)]   # uno que paró entre medias no cuenta
        if back and emptied:
            _seen[0] = cutchain.tag()
        if not news and not gone:
            return None
        ms = round((time.monotonic() - t0) * 1000)
        event = {"at": time.time(), "table": not here, "who": [*who, *(late() if late else ())][:4],
                 "services": sorted(want) if news else gone, "left": left, "ms": ms}
        _events.append(event)
        _state["count"] += 1
        return event


def _subscribe():
    from arx.modules import dnsearly
    return dnsearly._changes_socket()


def _check(sock, wait: float) -> tuple[bool, list[dict], bool]:
    """Espera a un aviso (o a que toque mirar) y dice si hay algo que mirar, quién lo cambió y si eso falta por llegar."""
    from arx.modules import response
    if sock is None:
        _stop.wait(wait)
    else:
        poll = select.poll()
        poll.register(sock, select.POLLIN)
        if poll.poll(wait * 1000):
            return _drain(sock)
    return response._table_by_netlink() is False or _seen[0] is not None and cutchain.intact() is False, [], False


def lately(now: float | None = None) -> list[dict]:
    """Quién, que no sea Arx, cambió algo de su tabla en el último minuto: lo último, primero."""
    now = time.time() if now is None else now
    return [w for at, who in reversed(_changed) if 0 <= now - at <= CAUSE_S for w in who]


def _compare(pause=time.sleep) -> bool:
    """Otro cambió la tabla de Arx: ¿sigue siendo la que escribió? True si el guardián tiene algo que hacer o que contar."""
    from arx.modules import response, tablestate
    from arx.modules.response import nft
    try:
        here = response._table_by_netlink()
        if here is not None and not (here and nft._tracking["ok_until"]):
            return True   # la vaciaron: es otra tabla, y antes de compararla la monta el guardián (y dice quién fue)
        return tablestate.check(lately(), pause) is not None
    except Exception as err:  # noqa: BLE001 - lo mira otra vez el barrido
        vitals.swallowed("tablewatch._compare", err)
        return False


def _loop(wake, gen: int, sock) -> None:
    recent: collections.deque = collections.deque(maxlen=BUSY)
    compared = None
    more = [False]   # al preguntar quién fue se leyó otro cambio

    def late() -> list[dict]:
        more[0], who = _late(sock)
        return who

    def pause(seconds: float) -> None:
        """Espera sin dejar de cuidar el corte."""
        end = time.monotonic() + seconds
        while (left := end - time.monotonic()) > 0:
            look, who, pending = _check(sock, left)
            if look and repair(who, late if pending else None) is not None:
                wake("table")
    try:
        while not _stop.is_set() and _gen[0] == gen:
            _state["beat"] = time.monotonic()
            look, who, pending = (True, [], False) if more[0] else _check(sock, POLL_S if sock is not None else POLL_ALONE_S)
            more[0] = False
            if _stop.is_set() or _gen[0] != gen:
                continue
            done = look and repair(who, late if pending else None) is not None
            if look and pending and not done:   # lo repuso otro antes (el barrido): quién fue, para quien pregunte por la causa
                late()
            if _changed and _changed[-1][0] != compared:   # el corte, ya repuesto; ahora, lo demás
                compared = _changed[-1][0]
                done = _compare(pause) or done
            if not done:
                continue
            wake("table")
            now = time.monotonic()
            if len(recent) == BUSY and now - recent[0] < BUSY_S:   # alguien la vacía sin parar: se repone, pero respirando
                _stop.wait(BUSY_GAP_S)
            recent.append(now)
    except Exception as err:  # noqa: BLE001 - el vigía de hilos (vitals) lo relanza, y queda el barrido
        vitals.swallowed("tablewatch._loop", err)
        if _gen[0] == gen:
            _state.update(mode="failed", error=type(err).__name__)
    finally:
        if sock is not None:
            sock.close()


def start(wake) -> bool:
    """Arranca el vigía si el núcleo contesta por netlink."""
    from arx.modules import response
    if _state["mode"] == "on" and _thread[0] is not None and _thread[0].is_alive():
        return True
    if not (hasattr(os, "geteuid") and os.geteuid() == 0) or response._table_by_netlink() is None:
        _state["mode"] = "unavailable"
        return False
    _state.update(mode="on", error=None, beat=time.monotonic())
    _stop.clear()
    sock = _subscribe()
    _state["push"] = sock is not None
    t = threading.Thread(target=_loop, args=(wake, _gen[0], sock), name="arx-tablewatch", daemon=True)
    _thread[0] = t
    t.start()
    return True


def stop() -> None:
    _stop.set()


def health() -> dict:
    """Para el vigía de hilos del guardián (vitals)."""
    t, beat = _thread[0], _state.get("beat")
    return {"alive": t is not None and t.is_alive() and _state.get("mode") == "on",
            "idle_s": None if beat is None else time.monotonic() - beat, "stale_s": STALE_S, "error": _state.get("error")}


def restart(wake) -> bool:
    _gen[0] += 1
    _state["mode"] = "restarting"
    return start(wake)


def status() -> dict:
    return {k: v for k, v in _state.items() if k != "beat"}


# ── lo que se cuenta ─────────────────────────────────────────────────────────
def _packaged(path: str) -> bool:
    """¿Es ese fichero de un paquete, y está como él lo puso?"""
    from arx.modules import provenance
    pkg = provenance.package_of(path)
    return bool(pkg) and provenance.intact(path, pkg) is True


def _as_installed(unit: str, exes: set[str]) -> bool:
    """¿Es de verdad quien gestiona el firewall del host? Su unidad, la que puso su paquete, sin cambiar y sin nada encima que
    cambie lo que ejecuta; y los programas suyos que tocaron nftables (los que se alcanzaron a ver), igual. El nombre solo no
    dice nada: cualquiera con root escribe una unidad."""
    from arx.modules import provenance
    try:
        fragment, dropins = provenance._unit_files(unit)
        return bool(fragment) and _packaged(os.path.realpath(fragment)) and not provenance._risky_dropins(dropins) and \
            all(_packaged(os.path.realpath(e)) for e in exes)
    except Exception as err:  # noqa: BLE001 - lo que no se puede comprobar no se da por bueno
        vitals.swallowed("tablewatch._as_installed", err)
        return False


_EXEC = re.compile(r"start_time=\[([^\]]*)\] ; stop_time=\[([^\]]*)\] ; pid=(\d+)")
_STAMP = re.compile(r"(?:[A-Z][a-z]{2} )?(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) UTC")


def _stamp(text: str) -> float | None:
    m = _STAMP.fullmatch(text.strip())
    try:
        return calendar.timegm(time.strptime(m.group(1), "%Y-%m-%d %H:%M:%S")) if m else None
    except ValueError:
        return None


def _was_it(line: str, seen: dict[int, float]) -> bool:
    """¿Corría esa orden de la unidad cuando se vio el cambio de ese pid? systemd recuerda el pid de cada orden, y el número lo
    puede llevar después otro proceso: vale si empezó antes y no había terminado, o acababa de hacerlo."""
    for start, stop, pid in _EXEC.findall(line):
        at, began, ended = seen.get(int(pid)), _stamp(start), _stamp(stop)
        if at is not None and began is not None and began <= at and \
                (stop.strip() == "n/a" or ended is not None and at < ended + 1 + ENDED_S):
            return True
    return False


def _ran_by(seen: dict[int, float]) -> str | None:
    """El servicio del firewall que lanzó alguno de esos procesos, según systemd. `seen`: {pid: cuándo se vio su cambio}."""
    try:
        r = runcmd.run(["systemctl", "show", "-p", "Id,ExecStart,ExecReload,ExecStop", *sorted(FIREWALL_UNITS)],
                       capture_output=True, text=True, timeout=10, env={"TZ": "UTC", "LC_ALL": "C"})
    except (OSError, subprocess.TimeoutExpired):
        return None
    unit, mine = None, False   # un bloque por unidad, separados por una línea vacía; dentro, el orden lo elige systemd
    for line in (*textlines(r.stdout or ""), ""):
        name, _, value = line.partition("=")
        if name == "Id":
            unit = value.strip()
        elif name:
            mine = mine or _was_it(value, seen)
        elif mine:
            return unit
    return None


def _culprits(events: list[dict], ran_by=None) -> tuple[list[str], str | None]:
    """(quiénes, el servicio del firewall si fue él) de lo que pasó."""
    who = [w for e in events for w in e["who"] if w.get("name")]
    seen = [w for w in who if w.get("cgroup")]
    unit = next((w["unit"] for w in seen if w["cgroup"] == f"system.slice/{w.get('unit')}" and w["unit"] in FIREWALL_UNITS), None)
    blind: dict[int, float] = {}
    for e in events:
        blind.update({w["pid"]: max(e["at"], blind.get(w["pid"], 0.0)) for w in e["who"] if w.get("name") and not w.get("cgroup")})
    unit = unit or ((ran_by or _ran_by)(blind) if blind else None)
    if unit and all(w["cgroup"] == f"system.slice/{unit}" for w in seen) and _as_installed(unit, {w["exe"] for w in who if w.get("exe")}):
        return [unit], unit   # él y nadie más
    out = []
    for w in who:
        extra = [x for x in (w.get("user"), w.get("unit"), w.get("parent")) if x]
        text = f"{w['name']} (pid {w['pid']}{', ' + ', '.join(extra) if extra else ''})"
        if text not in out:
            out.append(text)
    return out, None


def cause(ran_by=None, now: float | None = None) -> str | None:
    """El servicio del firewall que acaba de vaciar la tabla de Arx, si fue él (lo usa quien repone los bloqueos, antes o
    después de que se cuente en este mismo barrido). Quien pregunta puede haberlo visto antes que el vigía: se le espera un poco."""
    at, end = time.time() if now is None else now, time.monotonic() + (CAUSE_WAIT_S if _state["mode"] == "on" else 0)
    while True:
        unit, told = _told
        new = [{"at": t, "who": who} for t, who in list(_lately) if t > told and 0 <= at - t <= CAUSE_S or t > at]
        if _events or new:
            return _culprits(list(_events) or new, ran_by)[1]
        if 0 <= at - told <= CAUSE_S or time.monotonic() >= end:
            return unit if 0 <= at - told <= CAUSE_S else None
        time.sleep(0.02)


def findings(ran_by=None) -> list[dict]:
    """Lo repuesto desde el barrido anterior, en un aviso; y lo que esos servicios abrieron mientras faltaba y sigue abierto."""
    from arx.i18n import tr
    from arx.modules import profile
    events = [_events.popleft() for _ in range(len(_events))]
    if not events:
        return []
    who, unit = _culprits(events, ran_by)
    _told[:] = [unit, time.time()]
    services = sorted({p for e in events for p in e["services"]})
    left = events[-1]["left"]
    by = ", ".join(who[:4]) or tr("someone with root (it could not be seen who)")
    names = ", ".join(p.rsplit("/", 1)[-1] for p in (left or services)[:6]) + ("…" if len(left or services) > 6 else "")
    if left:
        detail = tr("{who} removed or changed Arx's nftables rules and the cut of {units} could not be put back yet", who=by, units=names)
    elif services:
        detail = tr("{who} removed or changed Arx's nftables rules; the cut of the watched services ({units}) was back in {ms} ms",
                    who=by, units=names, ms=max(e["ms"] for e in events))
    else:
        detail = tr("{who} removed Arx's nftables table: the guard puts it back", who=by)
    calm = unit and len(events) <= RELOADS   # recargarlo es normal; sin parar, no
    # la huella dice quién y cómo quedó: un servicio que no para, un proceso suelto del que solo se sabe el nombre y un corte que
    # aún falta son avisos distintos
    key = unit or ",".join(sorted({w.get("user") or w["name"] for e in events for w in e["who"]}))
    key += (", busy" if unit and not calm else "") + (", pending" if left else "")
    out = [{"sev": "info" if calm and not left else "high", "kind": "table_emptied", "detail": detail,
            "why": tr("reloading the host firewall empties every table, also Arx's: nothing to do") if calm else
            tr("touching Arx's rules needs root and leaves the watched services without their cut; if it was not you or your "
               "firewall tool, look at that session"),
            "target": {"by": who[:4], "times": len(events), "services": services[:32], "left": left[:32],
                       **({"unit": unit} if calm else {})},
            "fp_key": f"table_emptied|{key}"}]
    return out + profile.opened_outside(services)
