"""De quién es cada consulta DNS (0.1.3). `dnstunnel` juzga por (dueño, dominio); aquí se decide el dueño.

Una consulta que sale por el puerto 53 lleva la cuenta de quien la manda, y ese no es siempre quien la pidió:
- **Los contenedores** con su propia red salen por lo que se reenvía: dos reglas (`rules_text`) mandan al mismo grupo NFLOG lo que
  entra por sus interfaces, con un límite por contenedor y otro para todos; lo que se queda sin mirar se cuenta (`status`). Los que
  el host no ve pasar (macvlan, ipvlan, sin root) y los que preguntan dentro de su propia red (el DNS de Docker, 127.0.0.11) los
  mira el gate en el cgroup de cada uno (`dnsasked`).
- **Un resolutor local** (systemd-resolved, nscd, sssd, dnsmasq, unbound…) pregunta en nombre de otro. Lo que le piden queda en
  `asked`: por su puerto 53, porque se ve pasar; por varlink, D-Bus o el socket de nscd, porque lo apunta el gate. Cuando reenvía,
  la consulta espera HOLD_S y se busca quién la pidió antes. Sin nadie, es de «un programa sin identificar» y se juzga solo por la
  forma de los nombres: nunca se le carga al resolutor.
- **Un gestor de contenedores** reenvía desde el host, como root, lo que le piden los suyos. Las reglas lo distinguen por el cgroup
  de su servicio (`relay_plan`). Donde el núcleo no sabe mirarlo (antes de 5.13), o mientras la regla no está al día, decide si en
  ese momento llegaba un contenedor (`gap`).

Los contenedores nuevos los anuncia el núcleo (`cgnames`, un cgroup que nace): sin gestor no se recorre nada cada poco.

Dueños: un uid; `image:…`, `container:…`, `pod:…` o `network:…` (un contenedor); `unowned:<por quién pasó>`."""
from __future__ import annotations

import base64
import collections
import errno
import os
import re
import struct
import threading
import time

from arx.modules import dnstunnel, vitals
from arx.textio import textlines

PREFIX_BOX, PREFIX_BOX_R = "arxdnsb:", "arxdnsc:"
PREFIX_RELAY = "arxdnsf:"   # lo que manda el servicio de un gestor de contenedores
TAG = "arxdnsbox-v2"
RL_BOX = "dns_rlbox"
RATE_BOX = "50/second burst 200 packets"       # por contenedor
RATE_BOXES = "300/second burst 600 packets"    # entre todos
SEEN, KEPT = "dnsbox_seen", "dnsbox_kept"      # los dos contadores: la resta es lo que quedó sin mirar

UNOWNED = "unowned:"
ACTOR = re.compile(r"(?:image|container|pod|network|unowned|cron|unit|session|user-unit|uid):[^\x00-\x1f]{1,200}")
HELPERS = frozenset({"nscd", "nsncd", "sssd", "libvirt-dnsmasq", "lxc-dnsmasq", "dnscrypt-proxy", "_dnscrypt-proxy", "stubby",
                     "pihole", "adguardhome"})   # también reenvían lo que otros piden
HOLD_S = 1.0             # lo que tarda en llegar del gate quién lo pidió
SLACK_S = 0.25           # los relojes del núcleo y de este proceso, y dos paquetes casi a la vez
CLOSE_S = 5.0            # el resolutor pregunta al primero que se lo pide; a los siguientes les contesta de memoria
ASKED_S = 120.0
NAMES_MAX, OWNERS_MAX, PARENTS_MAX, WAIT_MAX = 8192, 4, 8192, 2048
PULL_EVERY_S, PULL_BOXES_S, GATE_AGAIN_S, PULLS_MAX = 1.0, 2.0, 30.0, 8
NET_AGAIN_S = 2.0        # como mucho cada tanto se vuelven a mirar las redes por una dirección nueva
NET_WAIT_S = 6.0         # lo que se espera a saber de quién es: un contenedor que arranca tarda en tener su red a la vista
NEWS_S, NEWS_AGAIN_S = 2.0, 5.0
IDLE_S = 60.0            # sin gestor de contenedores y sin avisos del núcleo: cada cuánto se mira si hay alguno
LIGHT_S, SOON_S = 0.2, 0.5   # tras un aviso: cada cuánto se atiende otro, y cuándo se mira entero el contenedor (ya con procesos)
TWICE_S, TWICE_MAX = 3.0, 4096
DRAIN_S = 1.0            # lo que tarda en leerse lo que ya esperaba en la cola
GONE_S = 60.0            # el cgroup de uno que ya se fue: sus registros pueden llegar después
BOXES_MAX = 64
READ_MAX = 256 * 1024
PORTS_CROWD = (25, 53)   # correo (listas negras) y resolutores: preguntan por cuenta de otros
UDP_BOUND, TCP_LISTEN = "07", "0A"
DOCKER_SOCK = "/run/docker.sock"
MANAGER_PATHS = (DOCKER_SOCK, "/run/containerd/containerd.sock", "/run/crio/crio.sock", "/run/containers")
EMBEDDED = "0B00007F"    # 127.0.0.11, el DNS de Docker dentro de cada red
DOCKERS = ("system.slice/docker.service", "system.slice/snap.docker.dockerd.service")
RELAYS = (*DOCKERS, "system.slice/containerd.service", "system.slice/podman.service")
RELAY_PIDS = (("/run/docker.pid", "dockerd"), ("/run/containers/networks/aardvark-dns/aardvark.pid", "aardvark-dns"))
_SERVICE = re.compile(r"(?:[\w.@-]+\.slice/){1,3}(?:[\w.@-]+\.service|run-[\w.@-]+\.scope)")   # nunca la sesión de una persona
_RELAY_MARK = re.compile(r'comment "arxdnsf (\d+)"')

_lock = threading.RLock()
_counting = threading.RLock()   # quien cuenta y quien rehace la tabla son hilos distintos


class _Ask:
    """Alguien pidió un nombre. `counted`: ya está sumado a su cuenta."""
    __slots__ = ("owner", "at", "counted")

    def __init__(self, owner, at: float, counted: bool):
        self.owner, self.at, self.counted = owner, at, counted


def _fresh() -> dict:
    return {"asked": collections.OrderedDict(),    # nombre → [_Ask], el más antiguo primero
            "parents": collections.OrderedDict(),  # «evil.com» de «x.evil.com» → su _Ask (un resolutor que pregunta por partes)
            "wait": collections.deque(),           # consultas de un resolutor que esperan a saber de quién son
            "answers": {},                         # (id, nombre) → la que espera, para apuntarle su respuesta
            "forwarders": frozenset(),             # uids que preguntan por otros
            "also": frozenset(),                   # uids que preguntan por ellos y por otros (root, el dueño de un contenedor)
            "root_forwards": False, "helper_root": False, "embedded": False,
            "boxes": {}, "ids": {}, "crowd": frozenset(), "relays": frozenset(), "left_out": 0,
            "since": 0, "pulled": float("-inf"), "pulled_at": float("-inf"), "gate_down": float("-inf"), "sent": None,
            "clients_ok": False, "boxes_ok": False, "gate_why": {}, "lost": 0, "lost_from": 0.0, "lost_until": 0.0,
            "news": {}, "news_at": float("-inf"), "net_at": float("-inf"), "looked": float("-inf"),
            "checked": None, "gap": None, "gaps": collections.deque(maxlen=64),   # tramos en que llegaba un contenedor
            "clean": False,                        # la última mirada no trajo nada nuevo
            "manager": True, "woken": False, "light_at": float("-inf"), "heavy_at": float("-inf"),
            "young": {},                           # contenedores recién nacidos, aún sin procesos: ruta → (dueño, id, cuándo)
            "gone": {},                            # id de cgroup → (dueño, desde cuándo falta)
            "told": None,                          # los últimos que se le dijeron al gate
            "marks": {}, "marks_from": None, "marks_at": float("-inf"), "relay_due": True,
            "shared": frozenset(),                 # cuentas con las que salen los contenedores que usan la red del host
            "twice": collections.OrderedDict(),    # (dueño, id, nombre) → (por dónde se vio, cuándo)
            "owned": 0, "unowned": 0, "box_queries": 0,
            "counts": {}, "over": 0}               # los contadores leídos, y lo que contaron antes de empezar de cero


_state = _fresh()


def reset() -> None:
    with _lock:
        _state.clear()
        _state.update(_fresh())


# ── quién pidió cada nombre ──────────────────────────────────────────────────
def remember(name: str, owner, at: float, counted: bool) -> None:
    name = name.strip(".").lower()
    if not name or len(name) > 253:
        return
    asked, parents = _state["asked"], _state["parents"]
    ask = _Ask(owner, at, counted)
    asks = asked.pop(name, [])
    asks = [a for a in asks if a.owner != owner and at - a.at <= ASKED_S][-(OWNERS_MAX - 1):] + [ask]
    asks.sort(key=lambda a: a.at)
    asked[name] = asks
    while len(asked) > NAMES_MAX:
        asked.popitem(last=False)
    labels = name.split(".")
    for i in range(max(1, len(labels) - 8), len(labels) - 1):
        up = ".".join(labels[i:])
        parents.pop(up, None)
        parents[up] = ask
    while len(parents) > PARENTS_MAX:
        parents.popitem(last=False)


def _find(name: str, at: float, parts: bool = False) -> tuple[_Ask, bool] | None:
    """(quién pidió ese nombre antes de `at`, si fue el nombre entero). `parts`: vale también haber pedido uno que cuelga de él."""
    for x in dict.fromkeys((name, dnstunnel.strip_search(name))):
        asks = [a for a in _state["asked"].get(x, ()) if -SLACK_S <= at - a.at <= ASKED_S]
        if asks:
            close = [a for a in asks if at - a.at <= CLOSE_S]
            return (close[0] if close else asks[-1]), True
    up = _state["parents"].get(name) if parts else None
    return (up, False) if up is not None and -SLACK_S <= at - up.at <= ASKED_S else None


# ── lo que llega por NFLOG ───────────────────────────────────────────────────
def _loop(packet: bytes) -> bool:
    if packet[0] >> 4 == 4:
        return packet[16] == 127
    return packet[24:40] == b"\0" * 15 + b"\1"


def _quiet(owner) -> bool:
    return isinstance(owner, str) and (owner.startswith((UNOWNED, "network:")) or owner in _state["crowd"])


def note(uid, packet: bytes, now: float | None = None, quiet: bool = False, relay: bool = False) -> None:
    """Una consulta que manda este host. `relay`: la manda el servicio de un gestor de contenedores (lo dice la regla)."""
    now = time.time() if now is None else now
    q = dnstunnel.query_of(packet)
    if not q:
        return
    with _lock:
        if relay or uid in _state["forwarders"] or uid in _state["also"] or uid == 0 and _coming():
            dnstunnel.note_sent(packet, now)       # su respuesta puede llegar antes de saber de quién es
            _hold(uid, q, packet, now, quiet, relay=relay)
            return
        dnstunnel.note_query(uid, packet, now, quiet=quiet)
        remember(q[1], uid, now, True)


def _coming() -> bool:
    """¿Está llegando un contenedor? Aún no se sabe si algo de este host pregunta por él."""
    return _state["woken"] or _state["gap"] is not None


def note_box(iif, mac, packet: bytes, now: float | None = None) -> None:
    """Una consulta de un contenedor, vista al pasar por el host."""
    from arx.modules import boxnet
    now = time.time() if now is None else now
    links = boxnet._state["links"].get(iif)
    who = boxnet.who(links["name"], mac) if links and mac else None
    if who and not who[0].startswith("network:"):
        _of_box(who[0], packet, now)
    elif mac and (who or not links) and (q := dnstunnel.query_of(packet)):
        with _lock:                                # su dirección o su red son nuevas: se decide tras volver a mirarlas
            _hold(who[0] if who else "container", q, packet, now, False, (iif, mac))
    # si no, no es de un contenedor (una máquina virtual en ese puente)


def _of_box(owner: str, packet: bytes, now: float, seen_by: str = "host") -> None:
    q = dnstunnel.query_of(packet)
    if not q:
        return
    with _lock:
        twice = _state["twice"]
        before = twice.get((owner, q[0], q[1]))    # recién nacido, lo ven a la vez el gate y las reglas del host
        if before and before[0] != seen_by and abs(now - before[1]) <= TWICE_S:
            return
        twice[(owner, q[0], q[1])] = (seen_by, now)
        while len(twice) > TWICE_MAX:
            twice.popitem(last=False)
        _state["box_queries"] += 1
        if owner in _state["relays"]:
            _hold(owner, q, packet, now, False)
            return
        dnstunnel.note_query(owner, packet, now, quiet=_quiet(owner), sent=False)
        remember(q[1], owner, now, True)


def note_answer(packet: bytes) -> None:
    """La respuesta a un contenedor: dice si el nombre existe; sus direcciones no se adoptan, que no las pidió este host."""
    r = dnstunnel.response_of(packet)
    if r:
        _answered(r)


def note_response(packet: bytes, now: float | None = None) -> None:
    """La respuesta a una consulta de este host."""
    r = dnstunnel.note_response(packet, now)
    if not r:
        return
    with _lock:
        held = _state["answers"].get((r[0], r[1]))
        if held is not None:
            held["rcode"] = r[2]
        if _state["forwarders"] and r[2] == 0 and (hit := _find(r[1], time.time() if now is None else now)):
            for target in _aliases(packet):        # el resolutor seguirá el alias: el nombre lo puso quien contestó
                if target not in _state["asked"]:
                    remember(target, hit[0].owner, hit[0].at, True)


def _answered(r: tuple) -> None:
    with _lock:
        held = _state["answers"].get((r[0], r[1]))
        if held is not None:
            held["rcode"] = r[2]
        dnstunnel.answered(r[0], r[1], r[2])       # el DNS de Docker la reenvía con su mismo número: puede ser de las dos


def _aliases(packet: bytes) -> list[str]:
    """Los nombres a los que apuntan los CNAME de una respuesta."""
    u = dnstunnel._udp(packet)
    if not u or len(u[2]) < 12:
        return []
    dns, out = u[2], []
    an = struct.unpack_from("!H", dns, 6)[0]
    name, off = dnstunnel._name(dns, 12)
    off += 4
    for _ in range(min(an, 16)):
        name, off = dnstunnel._name(dns, off)
        if name is None or off + 10 > len(dns):
            break
        rtype, _cls, _ttl, rdlen = struct.unpack_from("!HHIH", dns, off)
        if rtype == 5:
            target, _end = dnstunnel._name(dns, off + 10)
            if target:
                out.append(target)
        off += 10 + rdlen
    return out


# ── las que esperan ──────────────────────────────────────────────────────────
def _hold(via, q: tuple, packet: bytes, at: float, quiet: bool, net=None, relay: bool = False) -> None:
    held = {"via": via, "q": q, "packet": packet, "at": at, "quiet": quiet, "rcode": None, "net": net, "relay": relay}
    _state["wait"].append(held)
    _state["answers"][(q[0], q[1])] = held
    while len(_state["wait"]) > WAIT_MAX:
        _decide(_state["wait"].popleft())


def _fallback(held: dict):
    """De quién es lo que nadie consta que pidiera."""
    via = held["via"]
    if isinstance(via, str):
        return UNOWNED + via
    if held["relay"] or via in _state["forwarders"]:
        return UNOWNED + (dnstunnel._user(via) or str(via))
    missed = _state["lost_from"] - SLACK_S <= held["at"] <= _state["lost_until"]
    docker = not _marked(held["at"]) and (_arriving(held["at"]) or
                                          _state["embedded"] and (missed or not _state["boxes_ok"]))   # también por el stub local
    helper = _state["root_forwards"] or _state["helper_root"] and (missed or not _state["clients_ok"])
    if via in _state["shared"] and (missed or not _state["boxes_ok"] or _state["left_out"]):
        return UNOWNED + (dnstunnel._user(via) or str(via))    # puede ser de un contenedor que sale con esa cuenta
    if via == 0 and (docker or helper and not _loop(held["packet"])):
        return UNOWNED + "root"
    return via


def _marked(at: float) -> bool:
    """¿Decían ya entonces las reglas qué manda Docker? Lo demás de root es suyo."""
    return _state["marks_from"] is not None and at >= _state["marks_from"]


def _arriving(at: float) -> bool:
    """¿Llegaba entonces un contenedor, sin que se supiera aún qué pregunta? Las suyas puede hacerlas Docker, como root."""
    if _state["gap"] is not None and at >= _state["gap"] - SLACK_S:
        return True
    return any(a - SLACK_S <= at <= b + HOLD_S for a, b in _state["gaps"])     # la última puede salir cuando ya se fue


def _at_net(net: tuple):
    """(quién, cómo se le llama) está en esa interfaz con esa dirección; None: no es un contenedor; (): la interfaz ya no está."""
    from arx.modules import boxnet
    links = boxnet._state["links"].get(net[0])
    return boxnet.who(links["name"], net[1]) if links else ()


def _decide(held: dict) -> None:
    qid, name, _qtype = held["q"]
    if _state["answers"].get((qid, name)) is held:
        _state["answers"].pop((qid, name))
    if held["net"]:
        who = _at_net(held["net"])
        if who is None:                            # no era de un contenedor
            return
        if who and who[0] not in _state["relays"]:
            _of_box(who[0], held["packet"], held["at"])
            if held["rcode"] is not None:
                dnstunnel.answered(qid, name, held["rcode"])
            return
        held["via"] = who[0] if who else held["via"]
    via = held["via"]
    hit = _find(name, held["at"], parts=isinstance(via, str) or via in _state["forwarders"])
    if hit and hit[0].counted:                     # quien la pidió ya la tiene en su cuenta
        _state["owned"] += 1
        return
    if hit:
        owner, quiet = hit[0].owner, _quiet(hit[0].owner)
        hit[0].counted = hit[1]
        _state["owned"] += 1
    else:
        owner = _fallback(held)
        quiet = held["quiet"] if owner == via else True
        _state["owned" if owner == via else "unowned"] += 1
        remember(name, owner, held["at"], True)    # si pasa por otro resolutor, que no cuente dos veces
    if isinstance(owner, int) and (dnstunnel._user(owner) or "") in dnstunnel.MAIL_USERS:
        quiet = True
    dnstunnel.note_query(owner, held["packet"], held["at"], quiet=quiet, sent=False)
    if held["rcode"] is not None:
        dnstunnel.answered(qid, name, held["rcode"])


def settle(now: float | None = None, ask=None) -> None:
    """Pregunta al gate quién pidió qué, si hace falta, y decide las consultas que ya esperaron HOLD_S."""
    now = time.time() if now is None else now
    wait = _state["wait"]
    mono, boxes = time.monotonic(), sorted(_state["boxes"])
    since = mono - _state["pulled"]
    stale = _state["sent"] != boxes and (boxes or _state["told"] != [] or _over())    # sin nada que decir, el gate ya lo sabe
    if since >= PULL_EVERY_S and (stale or wait and now - wait[0]["at"] >= HOLD_S) or \
            boxes and since >= PULL_BOXES_S:
        _pull(ask or _ask_gate, mono, now)
    if mono - _state["net_at"] >= NET_AGAIN_S and any(h["net"] for h in wait):
        from arx.modules import boxnet
        _state.update(net_at=mono, looked=now)
        boxnet.look()
    if _state["gap"] is not None and _state["clean"] and (_state["sent"] == boxes or not boxes) and \
            all(n > 1 for n, _at in _state["news"].values()):
        _state["gaps"].append((_state["gap"], now))
        _state["gap"] = None
    down = not _state["clients_ok"] and not _state["boxes_ok"]
    with _lock:
        due, later = [], []                        # una que aún espera no retiene a las siguientes
        for held in wait:
            (due if _due(held, now, down) else later).append(held)
        if due:
            wait.clear()
            wait.extend(later)
        for held in due:
            _decide(held)


def _due(held: dict, now: float, down: bool) -> bool:
    """¿Ya se puede decir de quién es, o no merece esperar más?"""
    age = now - held["at"]
    if age < HOLD_S or held["via"] == 0 and not held["relay"] and not _marked(held["at"]) and _state["checked"] is not None and _state["checked"] < held["at"] and age < NET_WAIT_S:
        return False                               # de root: puede ser de Docker por un contenedor que aún no se ha visto
    if held["net"] and age < NET_WAIT_S:
        if _state["looked"] < held["at"]:
            return False
        who = _at_net(held["net"])
        if who and who[0].startswith("network:"):
            return False
    return down or held["at"] + HOLD_S / 2 <= _state["pulled_at"] or age >= 3 * HOLD_S


# ── lo que sabe el gate ──────────────────────────────────────────────────────
def _ask_gate(req: dict) -> dict | None:
    from arx.modules import selfprotect
    return selfprotect.ask_gate(req, timeout=1.0)


def _pull(ask, mono: float, now: float) -> None:
    if mono - _state["gate_down"] < GATE_AGAIN_S:
        return
    before = max(_state["pulled_at"], now - ASKED_S)
    _state.update(pulled=mono, pulled_at=now)
    boxes = sorted(_state["boxes"])
    for _ in range(PULLS_MAX):
        req = {"op": "dns_asked", "since": _state["since"]}
        if _state["sent"] != boxes:
            req["boxes"] = boxes
            req["over"] = _over()
        got = ask(req)
        if not isinstance(got, dict) or not got.get("ok"):
            why = got.get("why") if isinstance(got, dict) else None
            _state.update(gate_down=mono, clients_ok=False, boxes_ok=False, sent=None,
                          gate_why={"gate": str(why or "no answer")[:200]})
            return
        _state["sent"] = _state["told"] = boxes
        shift = time.time() - time.monotonic()
        with _lock:
            for ev in got.get("events") or []:
                try:
                    _event(ev, ev["at"] / 1e9 + shift)
                except (KeyError, TypeError, ValueError, IndexError, struct.error) as err:
                    vitals.swallowed("dnsowner.event", err)
        lost, last = int(got.get("lost") or 0), int(got.get("last") or 0)
        if lost > (_state["lost"] if last >= _state["since"] else 0):    # faltan registros; si el gate empezó de nuevo, su cuenta también
            if before > _state["lost_until"]:
                _state["lost_from"] = before
            _state["lost_until"] = now
        told = int(got.get("boxes") or 0) + int(got.get("gone") or 0)
        _state.update(since=last, clients_ok=bool(got.get("clients")), lost=lost,
                      boxes_ok=bool(got.get("can_box")) and told >= len(boxes), gate_why=got.get("why") or {})
        if told < len(boxes) and "boxes" not in req:
            _state["sent"] = None                  # el gate volvió a empezar: se le dicen otra vez
        if not got.get("more"):
            return


def _event(ev: dict, at: float) -> None:
    cg = ev.get("cgroup")
    owner = _state["ids"].get(cg) or _state["gone"].get(cg, (None,))[0]
    if "packet" in ev:
        packet = base64.b64decode(ev["packet"])
        if dnstunnel.query_of(packet):
            _of_box(owner or UNOWNED + "container", packet, at, "gate")
        else:
            note_answer(packet)
        return
    uid = ev.get("uid")
    for name in ev.get("names") or []:
        name = str(name).strip(".").lower()
        who, counted = owner if owner is not None else uid, False
        if owner is None and (uid in _state["forwarders"] or uid == 0 and _state["helper_root"]):
            hit = _find(name, at)                  # nscd o sssd preguntan a systemd-resolved por quien se lo pidió a ellos
            if hit:
                if hit[0].owner == uid:
                    continue
                who, counted = hit[0].owner, hit[0].counted
            elif uid != 0:
                who = UNOWNED + (dnstunnel._user(uid) or str(uid))
        remember(name, who, at, counted)


# ── quién pregunta por otros, cada minuto ────────────────────────────────────
def _bound(path: str, state: str) -> list[tuple[str, int, int]]:
    """[(dirección en hexadecimal, puerto, uid)] de los sockets de esa tabla de /proc que escuchan."""
    from arx.modules import containers
    out = []
    for line in textlines(containers._read(path, READ_MAX) or "")[1:]:
        f = line.split()
        if len(f) > 7 and f[3] == state and f[2].endswith(":0000"):
            addr, _, port = f[1].partition(":")
            try:
                out.append((addr, int(port, 16), int(f[7])))
            except ValueError:
                continue
    return out


def _is_loop(addr: str) -> bool:
    return addr.endswith("7F") and len(addr) == 8 or addr == "0" * 24 + "01000000"


def _running() -> dict[str, tuple[int, str]]:
    """{cgroup del contenedor: (un proceso suyo, su espacio de red)}."""
    from arx.modules import containers
    out: dict = {}
    seen: set = set()
    for pid in os.listdir(containers.PROC_ROOT):
        if not pid.isdigit():
            continue
        text = containers._cgroup(int(pid))
        if not text or text in seen:
            continue
        seen.add(text)
        box = containers.identify(text)
        if not box or box["cgroup"] in out:
            continue
        try:
            out[box["cgroup"]] = (int(pid), os.readlink(f"{containers.PROC_ROOT}/{pid}/ns/net"))
        except OSError:                            # terminó entre medias
            continue
    return out


def _uids_of(pid: int) -> set[int]:
    """La cuenta de ese proceso de un contenedor, y root: lo demás que arranque dentro puede ser de cualquiera de las dos."""
    from arx.modules import containers
    try:
        return {0, os.stat(f"{containers.PROC_ROOT}/{pid}").st_uid}
    except OSError:                                # terminó entre medias
        return {0}


def _cgroup_ids(box: str, most: int = 64) -> list[int]:
    """Los ids del cgroup de un contenedor y de los de dentro, desde la copia del árbol."""
    from arx.modules import selfprotect
    root = f"{selfprotect.CGROUP_ROOT}/{box}"
    out, todo = [selfprotect._cg_stat(root).st_ino], [root]
    while todo and len(out) < most:
        for path, ino in _inside(todo.pop(0)):
            out.append(ino)
            todo.append(path)
    return out[:most]


def _inside(path: str, sure: bool = False) -> list[tuple[str, int]]:
    """[(ruta, id)] de los cgroups que cuelgan de ese. `sure`: que no se haya podido mirar no es lo mismo que no haber nada."""
    from arx.modules import selfprotect
    try:
        return sorted((f"{path}/{name}", ino) for name, isdir, ino in selfprotect._cg_entries(path) if isdir)
    except OSError as err:                         # terminó entre medias
        if sure and err.errno not in (errno.ENOENT, errno.ENOTDIR, errno.ENODEV):
            raise
        return []


def _scopes() -> set[str]:
    """Los cgroups de contenedor que hay ahora donde los pone cada gestor, sin recorrer los procesos."""
    from arx.modules import containers, selfprotect
    root = selfprotect.CGROUP_ROOT
    tops = [f"{root}/{t}" for t in ("system.slice", "machine.slice", "docker", "libpod_parent")]
    for user, _ino in _inside(f"{root}/user.slice", True):
        uid = user.rpartition("/user-")[2].removesuffix(".slice")
        if uid.isdigit():                          # sin root: los de cada cuenta
            tops += [f"{user}/user@{uid}.service/{t}" for t in ("user.slice", "app.slice")]
    found = {p[len(root) + 1:] for t in tops for p, _ino in _inside(t, True)}
    return {p for p in found if containers.identify(p)}


def born(rel: str) -> None:
    """Un cgroup que nace (`cgnames`, desde su hilo; "": se perdió algún aviso): si es de un contenedor o de un gestor, despierta."""
    from arx.modules import containers
    name = rel.rpartition("/")[2]
    if any(name == p.rpartition("/")[2] for p in RELAYS):
        _state.update(manager=True, relay_due=True)
    elif rel and not containers.identify(rel):
        return
    _state["woken"] = True
    _ring_bell()


_bell: list[int] = []


def bell() -> int:
    """El extremo que se puede leer cuando algo despierta a quien escucha."""
    if not _bell:
        _bell.extend(os.pipe())
        for fd in _bell:
            os.set_blocking(fd, False)
    return _bell[0]


def _ring_bell() -> None:
    if _bell:
        try:
            os.write(_bell[1], b"!")
        except OSError:                            # llena: ya está avisado
            pass


def hush() -> None:
    try:
        os.read(bell(), 4096)
    except OSError:
        pass


def pause() -> float:
    """Lo que puede esperar quien escucha antes de volver a mirar."""
    return LIGHT_S if _state["woken"] else 1.0


def _watched() -> bool:
    """¿Avisa el núcleo de los contenedores que nacen?"""
    from arx.modules import cgnames
    return cgnames._state["thread"] is not None and cgnames._state["born"] is born


def _newborn(paths: list[str], mono: float) -> None:
    """Los recién nacidos se le dicen al gate antes de tener procesos: así ve también lo primero que preguntan."""
    from arx.modules import boxnet, selfprotect
    young, boxes, ids = dict(_state["young"]), dict(_state["boxes"]), dict(_state["ids"])
    for p in paths:
        if len(boxes) >= BOXES_MAX:
            break
        try:
            ino, owner = selfprotect._cg_stat(f"{selfprotect.CGROUP_ROOT}/{p}").st_ino, boxnet.owner_at(p)[0]
        except OSError:                            # ya se fue
            continue
        young[p], boxes[p], ids[ino] = (owner, ino, mono), owner, owner
    with _lock:
        _state.update(young=young, boxes=boxes, ids=ids, pulled=float("-inf"))


def arrived(mono: float | None = None, now: float | None = None) -> bool:
    """¿Hay un contenedor nuevo? Se dice dos veces: al verlo, y NEWS_AGAIN_S después, ya con su red puesta."""
    mono = time.monotonic() if mono is None else mono
    now = time.time() if now is None else now
    old = _state["news"]
    woken = _state["woken"] and mono - _state["light_at"] >= LIGHT_S
    if woken:
        _state.update(woken=False, light_at=mono)
    elif mono - _state["news_at"] < NEWS_S:
        return False
    elif not old and _state["gap"] is None and not _state["manager"]:
        if _watched():
            _state.update(news_at=mono, checked=now)   # el núcleo habría avisado
            return False
        if mono - _state["news_at"] < IDLE_S and not any(os.path.exists(p) for p in MANAGER_PATHS):
            return False
    try:
        news = {p: old.get(p, (0, mono)) for p in _scopes()}
    except OSError as err:                         # no se pudo mirar: vale lo de la vez anterior
        vitals.swallowed("dnsowner.scopes", err)
        _state.update(news_at=mono, clean=False)
        return False
    came = False
    if os.path.exists(DOCKER_SOCK):                # uno que llegó y se fue entre dos miradas solo deja el aviso de su red
        from arx.modules import boxnet
        try:
            came = boxnet.link_came()
        except OSError as err:
            vitals.swallowed("dnsowner.links", err)
    fresh = [p for p in news if p not in old]
    if _state["gap"] is None and (came or fresh):
        _state["gap"] = float("-inf") if _state["checked"] is None else _state["checked"]
    _state.update(news=news, news_at=mono, checked=now, clean=not came and news.keys() == old.keys())
    if fresh:
        _newborn(fresh, mono)
    if woken:
        _state["news_at"] = mono - NEWS_S + SOON_S
        return False
    if mono - _state["heavy_at"] < NEWS_S:
        return False
    due = [p for p, (times, at) in news.items() if times == 0 or times == 1 and mono - at >= NEWS_AGAIN_S]
    for p in due:
        news[p] = (news[p][0] + 1, mono)
    if due:
        _state["heavy_at"] = mono
    return bool(due)


def look() -> None:
    """Qué cuentas y qué contenedores preguntan por otros, y qué contenedores no pasan por las reglas del host."""
    from arx.modules import boxnet, containers, integrity
    names = dnstunnel.RESOLVER_USERS | HELPERS
    fwd = {p.pw_uid for p in integrity.local_accounts() if p.pw_name in names and p.pw_uid != 0}
    held = {uid for t in ("udp", "udp6") for _a, port, uid in _bound(f"{containers.PROC_ROOT}/net/{t}", UDP_BOUND) if port == 53}
    root_helper = any(os.path.exists(x) for x in ("/run/nscd/socket", "/var/run/nscd/socket", "/var/lib/sss/pipes/nss"))
    here = os.readlink(f"{containers.PROC_ROOT}/self/ns/net")
    cables = {ln["nsid"] for ln in boxnet._state["links"].values() if boxnet._cable(ln)}
    seen_here = {ns for ns, (n, *_x) in boxnet._state["who"].items() if n in cables}
    service = {u for u in held if 0 < u < 1000 or 61184 <= u <= 65519}    # el resto, cuentas de personas: responden de lo suyo
    also, boxes, ids, crowd, relays, embedded, tables = held - service - {0}, {}, {}, set(), set(), False, {}
    shared: set[int] = set()
    running = _running()
    for box, (pid, ns) in sorted(running.items()):
        try:
            owner = boxnet._owner(pid)[0]
            for n in _cgroup_ids(box):
                ids[n] = owner
        except OSError:
            continue
        if ns == here:                             # lo que manda sale por las reglas del host, con la cuenta de cada proceso suyo
            shared |= _uids_of(pid)
        if ns not in tables:
            net = f"{containers.PROC_ROOT}/{pid}/net"
            tables[ns] = ([] if ns == here else
                          [x for t in ("udp", "udp6") for x in _bound(f"{net}/{t}", UDP_BOUND)],
                          [] if ns == here else [x for t in ("tcp", "tcp6") for x in _bound(f"{net}/{t}", TCP_LISTEN)])
        udp, tcp = tables[ns]
        inner = any(a == EMBEDDED for a, _p, _u in udp + tcp)
        embedded = embedded or inner
        if any(port in PORTS_CROWD and not _is_loop(a) for a, port, _u in udp + tcp):
            crowd.add(owner)
        if any(port == 53 and not _is_loop(a) for a, port, _u in udp):
            relays.add(owner)
        if ns not in seen_here or inner:
            boxes[box] = owner
        if ns not in seen_here:                    # lo que manda sale con una cuenta del host
            m = re.search(r"(?:^|/)user-(\d+)\.slice(?:/|$)", box)
            if m:
                also.add(int(m[1]))
    mono = time.monotonic()
    young = {p: y for p, y in _state["young"].items() if mono - y[2] < NEWS_AGAIN_S and p not in running}
    for p, (owner, ino, _at) in young.items():     # nacieron y aún no tienen procesos
        boxes[p] = ids[ino] = owner
    kept = dict(sorted(boxes.items())[:BOXES_MAX])
    docker = os.path.exists(DOCKER_SOCK)
    also |= shared
    if 0 in held or root_helper or embedded or docker:
        also.add(0)
    gone = {n: x for n, x in _state["gone"].items() if mono - x[1] < GONE_S and n not in ids}
    gone.update((n, (owner, mono)) for n, owner in _state["ids"].items() if n not in ids)
    dnstunnel.box_search(_search_of(running))
    with _lock:
        _state.update(forwarders=frozenset(fwd | service), also=frozenset(also), root_forwards=0 in held,
                      helper_root=root_helper, embedded=embedded, boxes=kept, left_out=len(boxes) - len(kept), ids=ids,
                      crowd=frozenset(crowd), relays=frozenset(relays), sent=None, young=young, gone=gone, manager=docker,
                      shared=frozenset(shared))
    _count()


def _search_of(boxes) -> set[str]:
    """Los sufijos de búsqueda que el administrador dio a cada contenedor de Docker, de su configuración en el host. El resolv.conf de
    dentro no vale: lo puede escribir el propio contenedor."""
    import json
    from arx.modules import containers
    out: set[str] = set()
    for box in boxes:
        got = containers.identify(box) or {}
        if got.get("runtime") != "docker":
            continue
        try:
            conf = json.loads(containers._read(f"{containers.DOCKER_ROOT}/{got['id']}/hostconfig.json", READ_MAX) or "{}")
        except ValueError:
            continue
        found = conf.get("DnsSearch") if isinstance(conf, dict) else None
        out.update(str(x).strip(".").lower() for x in (found if isinstance(found, list) else [])[:6])
    return out


COUNTED = ((SEEN, KEPT), (dnstunnel.OVER,))


def _unseen(counts: dict[str, int]) -> int:
    return max(0, counts.get(SEEN, 0) - counts.get(KEPT, 0)) + counts.get(dnstunnel.OVER, 0)


def _over() -> int:
    """Lo que pasó de su límite sin mirarse, consultas y respuestas: lo de los contenedores y lo de este host."""
    with _counting:
        return _state["over"] + _unseen(_state["counts"])


def _set_apart(names) -> None:
    """Lo que llevaban esos contadores se guarda aparte: los que vengan empiezan de cero."""
    with _counting:
        _state["over"] += _unseen({n: _state["counts"].pop(n) for n in names if n in _state["counts"]})


def new_counters(present: str) -> None:
    """Antes de poner las reglas en una tabla a la que le faltan los contadores."""
    for group in COUNTED:
        if any(f"counter {n} " not in present for n in group):
            _set_apart(group)


def remade(load) -> bool:
    """`load` pone la tabla de nuevo y dice si entró: lo que llevaban los contadores hasta ese momento no se pierde."""
    with _counting:
        _count()
        if not (done := load()):
            return done
        for group in COUNTED:
            _set_apart(group)
        return done


def _count() -> None:
    with _counting:
        _read_counters()


def _read_counters() -> None:
    from arx.modules import nftnl
    got = nftnl.counters()
    if not isinstance(got, dict):
        return
    old, new = _state["counts"], {}
    for group in COUNTED:
        had = {n: old[n] for n in group if n in old}
        now = {n: got[n][1] for n in group if n in got}
        if len(now) < len(group):
            now = had                              # sin su regla no hay nada que leer: vale lo que contó
        elif any(now[n] < c for n, c in had.items()):
            _state["over"] += _unseen(had)         # la tabla se volvió a poner: su cuenta empieza de cero
        new.update(now)
    _state["counts"] = new


# ── las reglas ───────────────────────────────────────────────────────────────
def rules_text(present: str, group: int) -> str:
    """Las consultas de los contenedores que este host reenvía o contesta, y sus respuestas. Solo lo que entra por sus interfaces
    (`box_if`, de `volume`): en un router, lo de las otras máquinas no es de este host."""
    from arx.modules.netcover import rule_handles
    from arx.modules.volume import BOX_IF
    if f"set {BOX_IF} " not in present or "chain forward " not in present:
        return ""
    old = [(c, h, t) for c, h, t in rule_handles(present, lambda t: 'comment "arxdnsbox' in t)]
    if len(old) == 8 and all(f'comment "{TAG}"' in t for _c, _h, t in old) and "chain dnsbox " in present:
        return ""
    lines = [f"delete rule inet arx {c} handle {h}" for c, h, _t in old]
    if f"set {RL_BOX} " not in present:
        lines.append(f"add set inet arx {RL_BOX} {{ type ether_addr; flags dynamic, timeout; timeout 1m; size 4096; }}")
    lines += [f"add counter inet arx {n}" for n in (SEEN, KEPT, dnstunnel.OVER) if f"counter {n} " not in present]
    lines += ["add chain inet arx dnsbox", "flush chain inet arx dnsbox", "add chain inet arx dnsboxr",
              "flush chain inet arx dnsboxr",
              f"add rule inet arx dnsbox counter name {SEEN} update @{RL_BOX} {{ ether saddr limit rate {RATE_BOX} }} "
              f"limit rate {RATE_BOXES} counter name {KEPT} log prefix \"{PREFIX_BOX}\" group {group}",
              f"add rule inet arx dnsboxr limit rate {RATE_BOXES} log prefix \"{PREFIX_BOX_R}\" group {group} return",
              f"add rule inet arx dnsboxr counter name {dnstunnel.OVER}"]
    for chain, side, port, to in (("forward", "iifname", "dport", "dnsbox"), ("input", "iifname", "dport", "dnsbox"),
                                  ("forward", "oifname", "sport", "dnsboxr"), ("output", "oifname", "sport", "dnsboxr")):
        for match in (f"udp {port} 53", f"tcp {port} 53 tcp flags & psh == psh"):
            lines.append(f"add rule inet arx {chain} {side} @{BOX_IF} {match} jump {to} comment \"{TAG}\"")
    return "\n".join(lines) + "\n"


def relay_paths() -> dict[str, int]:
    """{cgroup: id} de los servicios en marcha que mandan al DNS lo que les piden los contenedores."""
    from arx.modules import containers, exfil
    paths = list(RELAYS)
    for path, comm in RELAY_PIDS:
        pid = _pid_in(path, comm)
        cg = (textlines(containers._cgroup(pid)) or [""])[-1].split("::", 1)[-1].strip("/") if pid else ""
        if _SERVICE.fullmatch(cg):
            paths.append(cg)
    inos = {p: exfil.cgroup_ino(p) for p in dict.fromkeys(paths)}
    return {p: i for p, i in inos.items() if i is not None}


def _pid_in(path: str, comm: str) -> int | None:
    from arx.modules import containers
    text = (containers._read(path, 32) or "").strip()
    if text.isdigit() and (containers._read(f"{containers.PROC_ROOT}/{text}/comm", 64) or "").strip() == comm:
        return int(text)
    return None


def relay_plan(present: str, paths: dict[str, int], group: int) -> tuple[str, dict[str, str]]:
    """(lo común, {servicio: su orden, vacía si ya está}). La regla va delante de las de `dnstunnel` y no vuelve a ellas: lo que
    pasa de su límite tampoco se le cuenta a root. nft la guarda con el id del cgroup: si el servicio vuelve a arrancar, se rehace."""
    from arx.modules.dnstunnel import CHAIN, OVER, RATE_EACH
    from arx.modules.exfil import level_of
    from arx.modules.netcover import rule_handles
    if f"chain {CHAIN} " not in present:
        return "", {}
    lines, have = [], set()
    for c, h, t in rule_handles(present, lambda t: _RELAY_MARK.search(t) is not None):
        ino = int(_RELAY_MARK.search(t)[1])
        if ino in paths.values() and ino not in have:
            have.add(ino)
        else:
            lines.append(f"delete rule inet arx {c} handle {h}")
    if not any(c == f"{CHAIN}f" for c, _h, _t in rule_handles(present, lambda t: f'counter name "{OVER}"' in t)):
        lines += [f"add chain inet arx {CHAIN}f", f"flush chain inet arx {CHAIN}f",
                  f"add rule inet arx {CHAIN}f limit rate {RATE_EACH} log prefix \"{PREFIX_RELAY}\" group {group} return",
                  f"add rule inet arx {CHAIN}f counter name {OVER}"]
    per = {p: "" if ino in have else f'insert rule inet arx {CHAIN} socket cgroupv2 level {level_of(p)} "{p}" goto {CHAIN}f '
                                     f'comment "arxdnsf {ino}"\n' for p, ino in paths.items()}
    return "\n".join(lines) + ("\n" if lines else ""), per


def marked(marks: dict[str, int], now: float | None = None) -> None:
    """Qué servicios distinguen ya las reglas. Entre la última vez que estaba al día y ahora, no se sabía."""
    now = time.time() if now is None else now
    from arx.modules import containers
    pid = _pid_in(*RELAY_PIDS[0])
    if pid:
        cg = (textlines(containers._cgroup(pid)) or [""])[-1].split("::", 1)[-1].strip("/")
        ok = any(cg == p or cg.startswith(p + "/") for p in marks)
    else:
        ok = any(p in marks for p in DOCKERS)
    known = now + DRAIN_S                          # lo que ya esperaba en la cola pasó antes que la regla
    with _lock:
        if marks != _state["marks"]:
            _state["gaps"].append((_state["marks_at"], known))
            _state["marks_from"] = None
        _state.update(marks=dict(marks), marks_at=now,
                      marks_from=None if not ok else known if _state["marks_from"] is None else _state["marks_from"])


def unmarked() -> None:
    """Las reglas se han vuelto a poner: las de los servicios, también."""
    _state.update(marks={}, marks_from=None, relay_due=True)


# ── cómo se dice ─────────────────────────────────────────────────────────────
def described(owner) -> tuple[str | None, str, str]:
    """(la cuenta, si lo es; cómo se aprende; cómo se le llama)."""
    from arx.i18n import tr
    if not isinstance(owner, str):
        user = dnstunnel._user(owner) or str(owner)
        return user, user, tr("account {user}", user=user)
    kind, _, name = owner.partition(":")
    if kind == "unowned":
        return None, "unowned", tr("a program Arx could not identify, through {via},", via=name)
    if kind == "image":
        return None, owner, tr("container image {name}", name=name)
    if kind == "network":
        return None, owner, tr("the containers of the network {name}", name=name)
    if kind == "pod":
        return None, owner, tr("Kubernetes pod {name}", name=name)
    return None, owner, tr("container {name}", name=name)


def accepted(owner, domain: str, known) -> bool:
    items = {f"{described(owner)[1]}|{domain}", f"*|{domain}"}
    if isinstance(owner, str) and owner.startswith(UNOWNED):
        items.add(f"{owner[len(UNOWNED):]}|{domain}")   # aprendido cuando se cargaba a quien reenvía
    return not items.isdisjoint(known)


def status() -> dict:
    s = _state
    return {"waiting": len(s["wait"]), "asked": len(s["asked"]), "owned": s["owned"], "unowned": s["unowned"],
            "box_queries": s["box_queries"], "over": _over(), "inside": len(s["boxes"]),
            "left_out": s["left_out"], "clients": s["clients_ok"], "boxes": s["boxes_ok"], "why": s["gate_why"], "lost": s["lost"]}
