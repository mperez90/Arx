"""Arx · tablewatch — la tabla de Arx en nftables, vigilada al momento (0.1.2).

Recargar el firewall del host (`systemctl restart nftables`, un `nft flush ruleset`) se lleva también la tabla de Arx. El
núcleo avisa de cada cambio al grupo NFNLGRP_NFTABLES con quién lo confirmó: un hilo escucha, y si toca lo que corta a los
servicios vigilados (`cutchain`, con la lista de cada uno) lo compara con lo que tiene que haber y lo repone en ese momento.
Después despierta al guardián, que repone lo demás (bloqueos, lo que se anota) y lo cuenta:

  · una recarga de quien gestiona el firewall (nftables.service, firewalld, ufw, con su unidad y su programa tal como los puso
    su paquete) es informativa;
  · cualquier otra cosa es un aviso alto, con quién fue si se pudo saber.

Los avisos del núcleo pueden perderse o no estar: cada POLL_S se pregunta además si la tabla y la cadena siguen como estaban.
Mientras no cambie la generación de nftables, es una petición netlink de unas decenas de microsegundos.
"""
from __future__ import annotations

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
RELOADS = 6                    # cambios de una recarga normal del firewall en un barrido (`restart` para y arranca: dos)
_SUBSYS, _INET = 10, 1
# lo que se toca: la tabla (0 es también apagarla), una cadena, una regla de la cadena del corte, y lo que se quita: un set, un
# elemento (de lo que carga un servicio)
_TOUCHES: dict = {0: None, 2: None, 3: (cutchain.CHAIN,), 5: None, 6: (cutchain.CHAIN,), 8: (cutchain.CHAIN,), 11: None,
                  14: (*cutchain.LOADED, *cutchain.BARRED)}
_CHAINS = (3, 5)               # en los avisos de cadenas el nombre es el tercer atributo (el segundo es su handle)
# quien gestiona el firewall del host: su recarga vacía las tablas de todos
FIREWALL_UNITS = frozenset({"nftables.service", "firewalld.service", "ufw.service", "netfilter-persistent.service",
                            "iptables.service", "ip6tables.service", "shorewall.service", "ferm.service"})
_state: dict = {"mode": "off", "beat": None, "error": None, "count": 0}
_seen: list = [None]           # la marca con la que se vio entera la cadena, si alguien la usa: si luego no está, la quitaron
_events: collections.deque = collections.deque(maxlen=64)
_told: list = [None, 0.0]      # el servicio del firewall que fue la última vez, y cuándo se contó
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


def touched(data: bytes) -> bool:
    """¿Toca este bloque de avisos algo de la tabla de Arx que haga falta para cortar: la tabla, la cadena del corte o sus
    reglas; o quita una cadena, un set o algo de la lista de un servicio?"""
    off = 0
    while off + 20 <= len(data):
        ln, mtype = struct.unpack_from("=IH", data, off)
        if ln < 16 or off + ln > len(data):
            return True   # un bloque que no se entiende: se mira
        what = mtype & 0xFF
        if mtype >> 8 == _SUBSYS and what in _TOUCHES and data[off + 16] == _INET:
            table, name = _names(data, off + 20, off + ln, 3 if what in _CHAINS else 2)
            if table == b"arx" and (_TOUCHES[what] is None or name.decode("ascii", "replace") in _TOUCHES[what]):
                return True
        off += (ln + 3) & ~3
    return False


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
    if not cg:   # ya terminó: el de su exec, si era de un servicio
        cg = (execfanwatch.recent(pid) or {}).get("unit") or ""
    if cg:
        out["cgroup"] = cg
        m = re.search(r"([^/]+\.(?:service|scope))(?:/|$)", cg)
        if m:
            out["unit"] = m.group(1)
    uid = read("loginuid").strip()
    if uid.isdigit() and int(uid) != 0xFFFFFFFF:
        from arx.modules import egress
        out["user"] = egress.account(int(uid))
    try:
        parent = int(read("stat").rsplit(")", 1)[1].split()[1])
        out["parent"] = read("comm", parent).strip()
    except (IndexError, ValueError):
        pass
    return out


def _drain(sock) -> tuple[bool, list[dict]]:
    """(¿hay que mirar?, quién confirmó cada cambio) de los avisos que esperan."""
    from arx.modules import egress, tamper
    look, who = False, []
    while True:
        try:
            data = sock.recv(1 << 18)
        except BlockingIOError:
            return look, who
        except OSError:   # ENOBUFS: el núcleo tiró avisos. No se sabe qué había en ellos
            look = True
            continue
        if not data:
            return look, who
        look = touched(data) or look
        if look:   # el aviso de quién va el último de cada cambio; los `nft` de Arx no cuentan
            who += [w for _g, pid, name in tamper.parse_newgen(data) if pid != os.getpid() and
                    not egress.own((w := author(pid, name)).get("cgroup"))]


# ── reponer ──────────────────────────────────────────────────────────────────
def repair(who=()) -> dict | None:
    """Mira si en el núcleo falta la tabla o la lista de algún servicio, o si la cadena del corte no está como se escribió, y lo
    repone. Lo que hizo, o None si no hay nada que contar (o no se pudo saber: queda el barrido): la cadena de otra versión, o
    la que aún no se había visto puesta, se escribe sin más."""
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
        event = {"at": time.time(), "table": not here, "who": list(who)[:4], "services": sorted(want) if news else gone,
                 "left": left, "ms": round((time.monotonic() - t0) * 1000)}
        _events.append(event)
        _state["count"] += 1
        return event


def _subscribe():
    from arx.modules import dnsearly
    return dnsearly._changes_socket()


def _check(sock, wait: float) -> tuple[bool, list[dict]]:
    """Espera a un aviso (o a que toque mirar) y dice si hay algo que mirar y quién lo cambió."""
    from arx.modules import response
    if sock is None:
        _stop.wait(wait)
    else:
        poll = select.poll()
        poll.register(sock, select.POLLIN)
        if poll.poll(wait * 1000):
            return _drain(sock)
    return response._table_by_netlink() is False or _seen[0] is not None and cutchain.intact() is False, []


def _loop(wake, gen: int, sock) -> None:
    recent: collections.deque = collections.deque(maxlen=BUSY)
    try:
        while not _stop.is_set() and _gen[0] == gen:
            _state["beat"] = time.monotonic()
            look, who = _check(sock, POLL_S if sock is not None else POLL_ALONE_S)
            if not look or _stop.is_set() or _gen[0] != gen:
                continue
            if repair(who) is None:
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


def _ran_by(pids: set[int]) -> str | None:
    """El servicio del firewall que lanzó alguno de esos procesos, según systemd (guarda el pid de cada orden de una unidad
    aunque ya haya terminado)."""
    try:
        r = runcmd.run(["systemctl", "show", "-p", "Id,ExecStart,ExecReload,ExecStop", *sorted(FIREWALL_UNITS)],
                       capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return None
    unit, mine = None, False   # un bloque por unidad, separados por una línea vacía; dentro, el orden lo elige systemd
    for line in (*textlines(r.stdout or ""), ""):
        name, _, value = line.partition("=")
        if name == "Id":
            unit = value.strip()
        elif name:
            mine = mine or any(int(p) in pids for p in re.findall(r"\bpid=(\d+)", value) if int(p))
        elif mine:
            return unit
    return None


def _culprits(events: list[dict], ran_by=None) -> tuple[list[str], str | None]:
    """(quiénes, el servicio del firewall si fue él) de lo que pasó."""
    who = [w for e in events for w in e["who"] if w.get("name")]
    unit = next((w["unit"] for w in who if w.get("cgroup") == f"system.slice/{w.get('unit')}" and w["unit"] in FIREWALL_UNITS), None)
    blind = {w["pid"] for w in who if not w.get("cgroup")}
    unit = unit or ((ran_by or _ran_by)(blind) if blind else None)
    if unit and _as_installed(unit, {w["exe"] for w in who if w.get("exe") and w.get("unit") == unit}):
        return [unit], unit
    out = []
    for w in who:
        extra = [x for x in (w.get("user"), w.get("unit"), w.get("parent")) if x]
        text = f"{w['name']} (pid {w['pid']}{', ' + ', '.join(extra) if extra else ''})"
        if text not in out:
            out.append(text)
    return out, None


def cause(ran_by=None, now: float | None = None) -> str | None:
    """El servicio del firewall que acaba de vaciar la tabla de Arx, si fue él (lo usa quien repone los bloqueos, antes o
    después de que se cuente en este mismo barrido)."""
    if _events:
        return _culprits(list(_events), ran_by)[1]
    unit, at = _told
    return unit if 0 <= (time.time() if now is None else now) - at <= CAUSE_S else None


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
    out = [{"sev": "info" if calm and not left else "high", "kind": "table_emptied", "detail": detail,
            "why": tr("reloading the host firewall empties every table, also Arx's: nothing to do") if calm else
            tr("touching Arx's rules needs root and leaves the watched services without their cut; if it was not you or your "
               "firewall tool, look at that session"),
            "target": {"by": who[:4], "times": len(events), "services": services[:32], "left": left[:32],
                       **({"unit": unit} if calm else {})},
            "fp_key": f"table_emptied|{calm or ','.join(sorted({w.get('user') or w['name'] for e in events for w in e['who']}))}"}]
    return out + profile.opened_outside(services)
