"""Arx · tablewatch — la tabla de Arx en nftables, vigilada al momento (0.1.2).

Recargar el firewall del host (`systemctl restart nftables`, un `nft flush ruleset`) se lleva también la tabla de Arx. El
núcleo avisa de cada cambio al grupo NFNLGRP_NFTABLES con quién lo confirmó: un hilo escucha, y si lo quitado es de Arx mira
qué falta y repone en ese momento lo que corta a los servicios vigilados (`cutchain`, con la lista de cada uno). Después
despierta al guardián, que repone lo demás (bloqueos, lo que se anota) y lo cuenta:

  · una recarga de quien gestiona el firewall (nftables.service, firewalld, ufw) es informativa;
  · cualquier otra cosa es un aviso alto, con quién fue si se pudo saber.

Los avisos del núcleo pueden perderse o no estar: cada POLL_S se pregunta además si la tabla sigue ahí, y sin avisos, si la
cadena sigue entera. En reposo es una petición netlink de unas decenas de microsegundos.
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
from arx.modules import cutchain, vitals
from arx.textio import textlines

POLL_S = 5.0
POLL_ALONE_S = 2.0             # sin los avisos del núcleo
BUSY, BUSY_S, BUSY_GAP_S = 20, 60.0, 2.0   # tantas reposiciones en ese tiempo: a partir de ahí, con una pausa entre una y otra
STALE_S = 60.0
CAUSE_S = 60.0
RELOADS = 6                    # cambios de una recarga normal del firewall en un barrido (`restart` para y arranca: dos)
_SUBSYS, _INET = 10, 1
# lo que se quita: la tabla, una cadena, una regla (de la cadena del corte), un set, un elemento (de lo que carga un servicio)
_REMOVES: dict = {2: None, 5: None, 8: (cutchain.CHAIN,), 11: None, 14: cutchain.LOADED}
# quien gestiona el firewall del host: su recarga vacía las tablas de todos
FIREWALL_UNITS = frozenset({"nftables.service", "firewalld.service", "ufw.service", "netfilter-persistent.service",
                            "iptables.service", "ip6tables.service", "shorewall.service", "ferm.service"})
_state: dict = {"mode": "off", "beat": None, "error": None, "count": 0}
_events: collections.deque = collections.deque(maxlen=64)
_told: list = [None, 0.0]      # el servicio del firewall que fue la última vez, y cuándo se contó
_thread: list = [None]
_gen = [0]
_stop = threading.Event()
_lock = threading.Lock()


# ── los avisos del núcleo ────────────────────────────────────────────────────
def _names(data: bytes, off: int, end: int) -> dict[int, bytes]:
    """Los dos primeros atributos de texto de un aviso (la tabla, y la cadena o el set)."""
    out: dict[int, bytes] = {}
    while off + 4 <= end and len(out) < 2:
        alen, atype = struct.unpack_from("=HH", data, off)
        if alen < 4:
            break
        if atype & 0x3FFF in (1, 2):
            out[atype & 0x3FFF] = data[off + 4:off + alen].split(b"\0", 1)[0]
        off += (alen + 3) & ~3
    return out


def removed(data: bytes) -> bool:
    """¿Quita este bloque de avisos algo de la tabla de Arx que haga falta para cortar: la tabla, una cadena, un set, una
    regla de la cadena del corte o la lista de un servicio?"""
    off = 0
    while off + 20 <= len(data):
        ln, mtype = struct.unpack_from("=IH", data, off)
        if ln < 16 or off + ln > len(data):
            return True   # un bloque que no se entiende: se mira
        if mtype >> 8 == _SUBSYS and mtype & 0xFF in _REMOVES and data[off + 16] == _INET:
            got, only = _names(data, off + 20, off + ln), _REMOVES[mtype & 0xFF]
            if got.get(1) == b"arx" and (only is None or got.get(2, b"").decode("ascii", "replace") in only):
                return True
        off += (ln + 3) & ~3
    return False


def author(pid: int, name: str, proc: str = "/proc") -> dict:
    """Quién confirmó un cambio, leído en cuanto llega su aviso (un `nft` dura milisegundos): su programa, su unidad o su
    sesión, la cuenta con la que se entró y quién lo lanzó."""
    out: dict = {"pid": pid, "name": name}
    if not pid:
        return out

    def read(what: str, of: int = pid) -> str:
        try:
            with open(f"{proc}/{of}/{what}", "rb") as f:
                return f.read(4096).decode("utf-8", "replace")
        except OSError:   # ya terminó
            return ""
    cg = next((ln[3:].strip("/") for ln in textlines(read("cgroup")) if ln.startswith("0::")), "")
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
    from arx.modules import tamper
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
        look = removed(data) or look
        if look:   # el aviso de quién va el último de cada cambio
            who += [author(pid, name) for _g, pid, name in tamper.parse_newgen(data) if pid != os.getpid()]


# ── reponer ──────────────────────────────────────────────────────────────────
def repair(who=()) -> dict | None:
    """Mira si en el núcleo falta la tabla, la cadena del corte o la lista de algún servicio, y lo repone. Lo que hizo, o None
    si no faltaba nada (o no se pudo saber: queda el barrido)."""
    from arx.modules import profile, response
    with _lock:
        t0 = time.monotonic()
        here = response._table_by_netlink()
        want = profile.enforced_now()
        whole = cutchain.intact() if want else True
        loose = cutchain.unloaded(want) if want and whole is not None else []
        if here is None or whole is None or loose is None or (here and whole and not loose):
            return None
        emptied = not here or not whole
        # un servicio que acaba de arrancar aún está cargando su lista: se carga igual, pero no es noticia
        gone = [p for p in loose if want[p]["known"]] if loose else []
        back = cutchain.put_back(want if emptied else {p: want[p] for p in loose}) if want else None
        left = (cutchain.unloaded(want) or []) if want and not back else []
        left = [p for p in left if profile._cgroup_exists(p)]   # uno que paró entre medias no cuenta
        if not emptied and not gone:
            return None
        event = {"at": time.time(), "table": not here, "who": list(who)[:4], "services": sorted(want) if emptied else gone,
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
        return response._table_by_netlink() is False or cutchain.intact() is False, []
    poll = select.poll()
    poll.register(sock, select.POLLIN)
    if poll.poll(wait * 1000):
        return _drain(sock)
    return response._table_by_netlink() is False, []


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
def _ran_by(pids: set[int]) -> str | None:
    """El servicio del firewall que lanzó alguno de esos procesos, según systemd (guarda el pid de cada orden de una unidad
    aunque ya haya terminado)."""
    try:
        r = runcmd.run(["systemctl", "show", "-p", "Id,ExecStart,ExecReload,ExecStop", *sorted(FIREWALL_UNITS)],
                       capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return None
    unit = None
    for line in textlines(r.stdout or ""):
        name, _, value = line.partition("=")
        if name == "Id":
            unit = value.strip()
        elif any(int(p) in pids for p in re.findall(r"\bpid=(\d+)", value) if int(p)):
            return unit
    return None


def _culprits(events: list[dict], ran_by=None) -> tuple[list[str], str | None]:
    """(quiénes, el servicio del firewall si fue él) de lo que pasó."""
    who = [w for e in events for w in e["who"] if w.get("name")]
    for w in who:
        if w.get("unit") in FIREWALL_UNITS and str(w.get("cgroup") or "").startswith("system.slice/"):
            return [w["unit"]], w["unit"]
    blind = {w["pid"] for w in who if not w.get("cgroup")}
    unit = (ran_by or _ran_by)(blind) if blind else None
    if unit:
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
        detail = tr("{who} removed Arx's nftables rules and the cut of {units} could not be put back yet", who=by, units=names)
    elif services:
        detail = tr("{who} removed Arx's nftables rules; the cut of the watched services ({units}) was back in {ms} ms",
                    who=by, units=names, ms=max(e["ms"] for e in events))
    else:
        detail = tr("{who} removed Arx's nftables table: the guard puts it back", who=by)
    calm = unit and len(events) <= RELOADS   # recargarlo es normal; sin parar, no
    out = [{"sev": "info" if calm and not left else "high", "kind": "table_emptied", "detail": detail,
            "why": tr("reloading the host firewall empties every table, also Arx's: nothing to do") if calm else
            tr("removing Arx's rules needs root and leaves the watched services without their cut; if it was not you or your "
               "firewall tool, look at that session"),
            "target": {"by": who[:4], "times": len(events), "services": services[:32], "left": left[:32],
                       **({"unit": unit} if calm else {})},
            "fp_key": f"table_emptied|{calm or ','.join(sorted({w.get('user') or w['name'] for e in events for w in e['who']}))}"}]
    return out + profile.opened_outside(services)
