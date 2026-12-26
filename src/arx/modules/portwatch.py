"""Vigía de puertos TCP: lo que empieza a escuchar, visto en segundos aunque cierre antes del barrido siguiente.

El barrido (cada 30 s, antes si arranca un programa) compara los puertos en escucha con la línea base. Un oyente que
abre y cierra entre dos barridos, desde un proceso que ya corría (sin exec que despierte a Arx), no salía en ninguno: es
como se esconde una bind shell. Cada PORTWATCH_S se pregunta al núcleo por los sockets TCP en LISTEN (sock_diag, el
mismo mecanismo que `ss`, filtrado en el núcleo: el coste no crece con las conexiones). Lo nuevo que no está en la línea
base se apunta con su dueño en ese momento (pid, ejecutable, usuario, unit o contenedor) y despierta al guardián. Si
en el barrido el puerto sigue abierto, lo trata el camino de siempre; si ya cerró, el guardián lo avisa con lo apuntado.

W4 (0.1.0): también UDP (sockets sin conectar, el «escuchar» de UDP). Los de clientes (DNS, NTP) usan puertos
efímeros y quedan fuera con la misma regla que la línea base; el cliente DHCP (68, 546) también.
0.1.3: con los programas de `origin`, el núcleo cuenta quién pone cada socket a la escucha y quién lo tiene ahora: el
dueño sale de una pasada por el núcleo y no de recorrer /proc/*/fd, se dice quién lo abrió si ya lo tiene otro, y consta
también el que abre y cierra entre dos vueltas.
Sin sock_diag (núcleo sin el módulo), el vigía no arranca y todo sigue como antes; `status()` lo dice.
"""
from __future__ import annotations

import os
import socket
import struct
import threading
import time

PORTWATCH_S = 2.0
PENDING_MAX = 64
FD_SCAN_MAX = 8192          # procesos que se miran como mucho para encontrar al dueño de un socket
PROC_ROOT = "/proc"
NETLINK_SOCK_DIAG = 4
SOCK_DIAG_BY_FAMILY = 20
NLM_F_REQUEST, NLM_F_DUMP = 0x1, 0x300
NLMSG_ERROR, NLMSG_DONE = 2, 3
TCP_LISTEN = 10
UDP_UNCONNECTED = 7         # TCP_CLOSE: un socket UDP sin conectar es el que «escucha»
UDP_CLIENT_PORTS = {68, 546}  # el cliente DHCP abre y cierra en sus renovaciones: no es un servicio

_state: dict = {"mode": "off", "error": None}
_stop = threading.Event()  # espera propia, no time.sleep: se puede parar, y no comparte reloj con nadie
_known: set[str] = set()
_pending: list[dict] = []
_lock = threading.Lock()


def _query(family: int, proto: int = socket.IPPROTO_TCP, state: int = TCP_LISTEN) -> list[tuple[str, int, int, int]]:
    """(host local, puerto, uid, inodo) de los sockets de una familia en ese estado (TCP en LISTEN por defecto)."""
    s = socket.socket(socket.AF_NETLINK, socket.SOCK_DGRAM, NETLINK_SOCK_DIAG)
    try:
        s.settimeout(2)
        req = struct.pack("=BBBxI", family, proto, 0, 1 << state) + b"\0" * 48
        s.send(struct.pack("=LHHLL", 16 + len(req), SOCK_DIAG_BY_FAMILY, NLM_F_REQUEST | NLM_F_DUMP, 1, 0) + req)
        out = []
        while True:
            data = s.recv(1 << 16)
            if not data:
                return out
            off = 0
            while off + 16 <= len(data):
                ln, typ = struct.unpack_from("=LH", data, off)
                if typ == NLMSG_DONE or ln < 16:
                    return out
                if typ == NLMSG_ERROR:
                    raise OSError("sock_diag")
                body = data[off + 16:off + ln]
                if len(body) >= 72:
                    fam, port = body[0], struct.unpack_from("!H", body, 4)[0]
                    uid, inode = struct.unpack_from("=II", body, 64)
                    host = socket.inet_ntop(fam, body[8:12] if fam == socket.AF_INET else body[8:24])
                    out.append((host, port, uid, inode))
                off += (ln + 3) & ~3
    finally:
        s.close()


def listening() -> dict[tuple, int]:
    """{(host, puerto, inodo): uid} de todo lo TCP en escucha, IPv4 e IPv6."""
    return {(h, p, i): u for fam in (socket.AF_INET, socket.AF_INET6) for h, p, u, i in _query(fam)}


def listening_udp() -> dict[tuple, int]:
    """{("udp", host, puerto, inodo): uid} de los sockets UDP sin conectar; {} si el núcleo no responde."""
    try:
        return {("udp", h, p, i): u for fam in (socket.AF_INET, socket.AF_INET6)
                for h, p, u, i in _query(fam, socket.IPPROTO_UDP, UDP_UNCONNECTED)}
    except (OSError, AttributeError):  # sin sock_diag para UDP (o fuera de Linux): TCP sigue
        return {}


def udp_item(host: str, port: int) -> str | None:
    """'udp 53 all', o None si es de un cliente (puerto efímero, DHCP)."""
    from arx.modules import baseline, recon
    if port in UDP_CLIENT_PORTS:
        return None
    local = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    return baseline.port_item("udp", local, recon._classify_exposure(local))


def item(host: str, port: int) -> str:
    from arx.modules import recon
    local = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    return f"tcp {port} {recon._classify_exposure(local)}"


def _process(pid: int) -> dict:
    """Lo que se apunta del dueño de un socket: su programa, su cgroup y su contenedor."""
    info = {"pid": int(pid), "exe": _link(f"{PROC_ROOT}/{pid}/exe") or "?"}
    try:
        with open(f"{PROC_ROOT}/{pid}/cgroup", encoding="utf-8", newline="\n") as f:
            info["cgroup"] = f.read(512).strip().rsplit("::", 1)[-1][:200]
    except OSError:
        pass
    from arx.modules import containers, exeid
    box = containers.of_pid(int(pid))
    if box:
        info["container"] = box
    elif exeid.another(int(pid), info["exe"], PROC_ROOT):
        info["other"] = True    # lo que corre no es el fichero que hay en esa ruta: lo que se sepa de ella no vale
    return info


def _owner(inode: int) -> dict:
    """El proceso que tiene ese socket: lo dice el núcleo de una pasada (origin) o, donde no se pueda, se busca en
    /proc/*/fd (acotado). Se busca solo para lo nuevo y desconocido."""
    from arx.modules import origin
    held = origin.owners([inode])
    if held is not None:
        for who in held.get(inode, ()):
            info = _process(who["pid"])
            if _born(who["pid"]) == who["start"]:   # leído todo del mismo proceso, no de otro que heredó su pid
                return info
        return {}
    target = f"socket:[{inode}]"
    try:
        pids = [n for n in os.listdir(PROC_ROOT) if n.isdigit()][:FD_SCAN_MAX]
    except OSError:
        return {}
    for pid in pids:
        try:
            with os.scandir(f"{PROC_ROOT}/{pid}/fd") as fds:
                if not any(_link(e.path) == target for e in fds):
                    continue
        except OSError:
            continue
        return _process(int(pid))
    return {}


def _born(pid: int) -> int | None:
    from arx.modules import execwatch
    st = execwatch._stat(pid)
    return st[1] if st else None


def _own_probe(inode: int, uid: int) -> bool:
    """¿Es un socket de prueba del bind a todos los puertos de este mismo proceso (rootcheck.check_ports)? (B93)"""
    if uid != 0:
        return False
    try:
        from arx.modules import rootcheck
        return rootcheck.own_probe(inode)
    except Exception:  # noqa: BLE001
        return False


def _bind_owner(proto: str, port: int) -> dict | None:
    """Pregunta al gate quién hizo el último bind a ese puerto (hace menos de 30 s); None si no lo sabe."""
    try:
        from arx.modules import selfprotect
        r = selfprotect.ask_gate({"op": "bind_owner", "proto": proto, "port": int(port)}, timeout=1.0)
    except Exception:  # noqa: BLE001
        return None
    owner = (r or {}).get("owner") if (r or {}).get("ok") else None
    return owner if isinstance(owner, dict) and isinstance(owner.get("pid"), int) else None


def _opened(rec: dict | None) -> dict | None:
    """Lo que consta de quien puso un socket a la escucha (bindtrace.LISTENS), con su programa y su unidad."""
    if not rec:
        return None
    from arx.modules import bindtrace, egress, origin
    out = bindtrace.describe(rec)
    out["exe"] = origin.program_of(rec["pid"], rec["start"], rec["ktime"])   # el de cuando lo abrió, no el de ahora
    out["arx"] = out.get("unit") in egress.OWN_UNITS
    return out


def _another(opened: dict | None, owners: dict[int, str]) -> dict | None:
    """Quien puso el socket a la escucha, si no es quien lo tiene (`owners`: pid → programa). Que systemd lo abra y se lo dé
    a su servicio, o que un servicio se bifurque y siga con el mismo programa, es lo normal: no se dice."""
    if not opened or opened["pid"] in owners or opened["pid"] == 1 or not opened.get("exe"):
        return None
    # actualizado el paquete, a uno de los dos le queda « (deleted)»: es el mismo programa
    if opened["exe"].removesuffix(" (deleted)") in {e.removesuffix(" (deleted)") for e in owners.values()}:
        return None
    return {k: opened.get(k) for k in ("pid", "exe", "comm", "uid", "unit", "ago_s", "alive")}


def opener_of(port: int, pids: list[int]) -> dict | None:
    """Quién abrió ese puerto TCP, si no fue ninguno de los que lo tienen ahora."""
    from arx.modules import bindtrace
    rec = bindtrace.LISTENS.on_port(port)
    return _another(_opened(rec), {p: str(_process(p).get("exe") or "") for p in pids}) if rec else None


def say_opener(finding: dict, by: dict | None) -> None:
    """Quién abrió el puerto, en el hallazgo que lo cuenta."""
    if not isinstance(by, dict):
        return
    from arx import redact
    from arx.i18n import tr
    finding["target"]["opened_by"] = by
    finding["detail"] = f"{finding.get('detail', '')} · " + tr(
        "the socket was opened by another process: {exe} (pid {pid}, uid {uid})",
        exe=redact.printable(str(by.get("exe") or f"[{by.get('comm') or '?'}]"))[:200], pid=by.get("pid", "?"),
        uid=by.get("uid", "?"))


def _from_bind(bound: dict) -> dict:
    """Lo del bind con los nombres de un dueño visto en /proc: el guardián lo trata igual (y sabe de dónde viene)."""
    info = {"pid": bound["pid"], "exe": str(bound.get("exe") or f"[{bound.get('comm') or '?'}]")[:300],
            "bind": {k: bound.get(k) for k in ("comm", "ago_s", "alive", "unit", "user", "family", "lasted_s") if k in bound}}
    if bound.get("unit"):
        from arx.modules import selfprotect
        slice_ = "arx.slice" if selfprotect._cg_isdir(f"{selfprotect.CGROUP_ROOT}/arx.slice/{bound['unit']}") \
            else "system.slice"
        info["cgroup"] = f"/{slice_}/{bound['unit']}"
    elif bound.get("session_uid") is not None:
        info["cgroup"] = f"/user.slice/user-{int(bound['session_uid'])}.slice"
    return info


def _link(path: str) -> str | None:
    try:
        return os.readlink(path)
    except OSError:
        return None


def set_known(items) -> None:
    """Lo que la línea base ya conoce (el guardián lo pone en cada barrido): eso no se apunta."""
    global _known
    _known = set(items or ())


ACTIONS_MAX = 256
_actions: list[dict] = []


def _note_action(rec: dict, proto: str) -> None:
    """0.1.3 (F2): the new listener for the per-account action log, with the login identity of the process that holds
    it (read pinned by a pidfd while it listens), apart from what the guard takes."""
    from arx.modules import sessexec
    pid = rec.get("pid")
    ident = sessexec.identity(pid) if isinstance(pid, int) else None
    if rec.get("opener_start") is not None and (ident or {}).get("start") != rec["opener_start"]:
        from arx.modules import origin
        ran = origin.execs_of(pid, rec["opener_start"])    # ya terminó: ese pid puede ser ahora de otro
        ident = {"loginuid": ran[-1]["auid"], "ses": ran[-1]["ses"], "start": rec["opener_start"]} if ran else None
    cg = str(rec.get("cgroup") or "")
    unit = cg.rsplit("/", 1)[-1] if cg.endswith(".service") else None
    item = {**{k: rec.get(k) for k in ("at", "item", "host", "port", "uid", "pid", "exe", "container")},
            "proto": proto, "unit": unit, "loginuid": (ident or {}).get("loginuid"), "ses": (ident or {}).get("ses"),
            "start": (ident or {}).get("start"), "pinned": bool(ident and ident.get("pinned"))}
    with _lock:
        _actions.append(item)
        del _actions[:-ACTIONS_MAX]


def take_actions() -> list[dict]:
    with _lock:
        out, _actions[:] = list(_actions), []
    return out


def take() -> list[dict]:
    with _lock:
        out, _pending[:] = list(_pending), []
    return out


def _note(rec: dict, proto: str, wake) -> None:
    with _lock:
        _pending.append(rec)
        del _pending[:-PENDING_MAX]
    _note_action(rec, proto)
    if wake:
        wake("port")


def _brief(gone: list[dict], seen: set, wake, now: float | None) -> None:
    """Los que se abrieron y se cerraron entre dos vueltas. En un puerto efímero de loopback no llama nadie de fuera (así
    se hablan entre sí las partes de un mismo programa): esos no se apuntan."""
    from arx.modules import baseline
    lo, hi = baseline._ephemeral_range()
    for g in gone:
        it, fleeting = item(g["addr"], g["port"]), lo <= g["port"] <= hi
        if g["inode"] in seen or it in _known or (fleeting and it.endswith(" local")):
            continue
        who = _opened(g)
        if who["arx"]:
            continue
        _note({"at": (time.time() if now is None else now), "item": it, "host": g["addr"], "port": g["port"], "uid": g["uid"],
               "opener_start": g["start"], **({"fleeting": True} if fleeting else {}), **_from_bind(who)}, "tcp", wake)


def poll(prev: dict | None, wake=None, now: float | None = None) -> dict:
    """Una pasada: apunta lo nuevo y desconocido respecto a `prev`. Devuelve lo de ahora (el `prev` de la siguiente)."""
    from arx.modules import bindtrace, origin
    origin.pump()
    gone = bindtrace.LISTENS.closed()        # antes de preguntar: lo que se cierre después, en la vuelta siguiente
    cur = {**listening(), **listening_udp()}
    if prev is None:
        return cur
    if gone:
        _brief(gone, {key[-1] for key in prev}, wake, now)
    for key in cur.keys() - prev.keys():
        if len(key) == 4:  # UDP
            _proto, host, port, inode = key
            it = udp_item(host, port)
        else:
            host, port, inode = key
            it = item(host, port)
        if it is None or it in _known:
            continue
        if len(key) == 4 and _own_probe(inode, cur[key]):
            continue
        rec = {"at": time.time() if now is None else now, "item": it, "host": host, "port": port,
               "uid": cur[key], **_owner(inode)}
        opened = None if len(key) == 4 else _opened(bindtrace.LISTENS.opener(inode))
        if "pid" not in rec:
            # el socket se cerró antes de verle dueño: quién lo puso a la escucha o hizo el bind, apuntado en el kernel
            # (bindtrace, B93)
            bound = opened or _bind_owner("udp" if len(key) == 4 else "tcp", port)
            if bound and bound.get("arx"):
                continue  # lo abrió y cerró un proceso de Arx (el kernel lo apuntó; Arx está protegido de los demás)
            if bound:
                rec.update(_from_bind(bound))
                if opened:
                    rec["opener_start"] = opened["start"]
        elif other := _another(opened, {rec["pid"]: str(rec.get("exe") or "")}):
            rec["opened_by"] = other
        _note(rec, "udp" if len(key) == 4 else "tcp", wake)
    return cur


# Revisión 0.1.2, 04-A2: un OSError pasajero (ENOBUFS, ENOMEM en sock_diag) terminaba el hilo para siempre y nadie lo
# relanzaba: las bind shells efímeras quedaban invisibles hasta reiniciar Arx. Ahora un error pasajero espera (retroceso
# exponencial) y vuelve a intentarlo; tras OSERROR_GIVE_UP seguidos el hilo se para, y el guardián lo relanza (vitals).
# Cada vuelta deja su latido: un hilo vivo pero colgado también se ve.
OSERROR_GIVE_UP = 8
STALE_S = max(120.0, 20 * PORTWATCH_S)
_gen = [0]
_thread: list = [None]


def _loop(wake, gen: int | None = None) -> None:
    gen = _gen[0] if gen is None else gen   # sin generación: la de ahora (las pruebas lo llaman así)
    prev = None
    fails = 0
    while not _stop.is_set() and _gen[0] == gen:
        _state["beat"] = time.monotonic()
        try:
            prev = poll(prev, wake)
            fails = 0
        except OSError as e:
            fails += 1
            _state.update(error=type(e).__name__, errors=int(_state.get("errors") or 0) + 1)
            if fails >= OSERROR_GIVE_UP:
                _state.update(mode="unavailable")
                return
            _stop.wait(min(60.0, PORTWATCH_S * 2 ** fails))
            continue
        except Exception as e:  # noqa: BLE001 - un fallo del vigía no tumba al guardián: se queda en el barrido
            _state.update(mode="failed", error=type(e).__name__)
            return
        _stop.wait(PORTWATCH_S)
    if _gen[0] == gen:
        _state.update(mode="off")


def health() -> dict:
    """Para el vigía de hilos del guardián (vitals)."""
    t = _thread[0]
    beat = _state.get("beat")
    return {"alive": t is not None and t.is_alive() and _state.get("mode") == "on",
            "idle_s": None if beat is None else time.monotonic() - beat, "stale_s": STALE_S,
            "error": _state.get("error")}


def restart(wake) -> bool:
    """Un hilo nuevo (el viejo, si sigue colgado, sale en cuanto despierte: ya no es su generación)."""
    _gen[0] += 1
    _state["mode"] = "restarting"
    return start(wake)


def start(wake) -> bool:
    """Arranca el vigía en un hilo si el núcleo responde a sock_diag."""
    if _state["mode"] == "on" and _thread[0] is not None and _thread[0].is_alive():
        return True
    if not (hasattr(os, "geteuid") and os.geteuid() == 0):  # sin root no se ve de quién es cada socket
        _state.update(mode="unavailable", error="not root")
        return False
    try:
        listening()
    except OSError as e:
        _state.update(mode="unavailable", error=type(e).__name__)
        return False
    _state.update(mode="on", error=None, beat=time.monotonic())
    _stop.clear()
    t = threading.Thread(target=_loop, args=(wake, _gen[0]), name="arx-portwatch", daemon=True)
    _thread[0] = t
    t.start()
    return True


def stop() -> None:
    _stop.set()


def status() -> dict:
    return dict(_state)
