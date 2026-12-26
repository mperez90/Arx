"""Programas de acceso remoto y túneles de desarrollo (0.1.3).

Un programa que llama a su proveedor y espera deja entrar en el servidor sin abrir ningún puerto. Se le reconoce por tres
cosas, y basta una: lo que es (su paquete, o lo que lleva escrito dentro el programa), a quién llama (el nombre de su saludo TLS o
QUIC, o el que se resolvió) y su forma (mantiene una conexión con fuera y a la vez entra en la puerta de este mismo servidor).

Se mira una vez por minuto, y solo lo que dura: una conexión que no estaba en la pasada anterior no se sigue. Un programa se lee
una vez por versión, entero y en otro hilo, y el de un paquete sin tocar no se lee: ya se sabe cuál es."""
from __future__ import annotations

import collections
import ipaddress
import os
import re
import threading
import time
from typing import NamedTuple

from arx.i18n import N_, tr
from arx.redact import printable

SET = "remote_access"
KIND = "remote_access"
GO_START = bytes.fromhex("3077af0c9274080241e1c107e6d618e6")   # con lo que Go marca dónde empieza la lista de módulos de un programa
GO_MODULES_MAX = 1 << 18
CHUNK = 1 << 20
TURN_S = 2.0                  # lo que se lee de un programa antes de seguir con otro
READS_EACH = 64               # programas que se piden leer por pasada
WAIT_PASSES = 10              # lo que se espera a saber cuál es uno que no se acaba de leer
KEPT_MAX = 1024
TABLE_MAX = 1 << 20
HITS_MAX = 512
CALLS_MAX = 256
CALL_S = 3600
SOCKETS_MAX = 4096
DESKS = frozenset((3389, *range(5900, 5904)))
TMP = ("/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/", "/run/shm/", "/run/lock/", "/memfd:")
WRAPPERS = frozenset(("sh", "bash", "dash", "ash", "busybox", "autossh", "tini", "dumb-init"))
CLOCKS = frozenset(("cron.service", "crond.service", "cronie.service", "atd.service"))
UNKNOWN = "tunnel"            # tiene la forma, y no se sabe cuál es


class Tool(NamedTuple):
    label: str
    names: tuple = ()         # así se llama su programa
    go: tuple = ()            # el módulo principal de su programa, si es de Go
    dep: tuple = ()           # o una biblioteca suya, dentro de otro
    marks: tuple = ()         # lo que lleva escrito: basta un grupo, y de él todo
    hosts: tuple = ()         # a dónde llama el programa (no su web): el nombre o lo que cuelga; «x*.dominio», lo que empieza por x;
                              # «nombre:puerto», solo por ese puerto


class Is(NamedTuple):
    """Cuál es un programa."""
    tool: str
    own: bool = True          # lo es él, o solo lleva dentro su biblioteca


LATER = Is("", False)         # aún no se ha leído


TOOLS = {
    "cloudflared": Tool("Cloudflare Tunnel", ("cloudflared",), ("github.com/cloudflare/cloudflared/cmd/cloudflared", "github.com/cloudflare/cloudflared"),
                        hosts=("argotunnel.com", "cftunnel.com", "api.trycloudflare.com")),
    "vscode-tunnel": Tool("VS Code tunnel", ("code-tunnel", "code-tunnel-insiders", "devtunnel"), marks=((b"tunnels.api.visualstudio.com",),),
                          hosts=("tunnels.api.visualstudio.com",)),
    "ngrok": Tool("ngrok", ("ngrok",), ("go.ngrok.com/cmd/ngrok", "github.com/inconshreveable/ngrok"),
                  ("golang.ngrok.com/ngrok", "golang.ngrok.com/ngrok/v2"), hosts=("ngrok-agent.com", "connect*.ngrok.com", "tunnel*.ngrok.com")),
    "tmate": Tool("tmate", ("tmate",), marks=((b"tmate-server-host", b"tmate-server-port"),), hosts=("ssh.tmate.io",)),
    "anydesk": Tool("AnyDesk", ("anydesk",), marks=((b"AnyDesk", b"anynet"),), hosts=("net.anydesk.com",)),
    "rustdesk": Tool("RustDesk", ("rustdesk",), marks=((b"librustdesk.so",), (b"rs-ny.rustdesk.com",)),
                     hosts=("rs-*.rustdesk.com", "relay*.rustdesk.com")),
    "teamviewer": Tool("TeamViewer", ("teamviewerd", "teamviewer"), marks=((b"configdl.teamviewer.com", b"dyngate"),),
                       hosts=("router*.teamviewer.com", "master*.teamviewer.com")),
    "tailscale": Tool("Tailscale", ("tailscaled",), ("tailscale.com/cmd/tailscaled",),
                      hosts=("controlplane.tailscale.com", "derp*.tailscale.com")),
    "netbird": Tool("NetBird", ("netbird",), ("github.com/netbirdio/netbird/client",)),
    "zerotier": Tool("ZeroTier", ("zerotier-one",), marks=((b"ZeroTier One", b"zerotier-one"),)),
    "frp": Tool("frp", ("frpc",), ("github.com/fatedier/frp/cmd/frpc",), ("github.com/fatedier/frp",)),
    "chisel": Tool("chisel", ("chisel",), ("github.com/jpillora/chisel",), ("github.com/jpillora/chisel",)),
    "gost": Tool("gost", ("gost",), ("github.com/go-gost/gost/cmd/gost", "github.com/ginuerzh/gost/cmd/gost")),
    "ligolo": Tool("Ligolo-ng", ("ligolo-agent",), ("github.com/nicocha30/ligolo-ng/cmd/agent", "github.com/tnpitsecurity/ligolo-ng/cmd/agent")),
    "inlets": Tool("inlets", ("inlets", "inlets-pro"), ("github.com/inlets/inlets", "github.com/inlets/inlets-pro")),
    "zrok": Tool("zrok", ("zrok",), ("github.com/openziti/zrok/cmd/zrok",)),
    "bore": Tool("bore", ("bore",), marks=((b"bore.pub",),), hosts=("bore.pub:7835",)),
    "playit": Tool("playit", ("playit",), marks=((b"api.playit.gg",),), hosts=("api.playit.gg", "control.playit.gg")),
    "sshx": Tool("sshx", ("sshx",), marks=((b"https://sshx.io",),)),
    "ssh-relay": Tool("SSH relay", hosts=("serveo.net:22", "localhost.run:22", "a.pinggy.io", "free.pinggy.io", "pro.pinggy.io", "a.pinggy.online")),
    "localtunnel": Tool("localtunnel", ("localtunnel",), hosts=("localtunnel.me",)),
}
_NAMED = {n: k for k, t in TOOLS.items() for n in t.names}
_GO = {p: k for k, t in TOOLS.items() for p in t.go}
_DEP = {p: k for k, t in TOOLS.items() for p in t.dep}
_MARKS = [(k, group) for k, t in TOOLS.items() for group in t.marks]
_LONGEST = max(len(GO_START) + 5, *(len(m) for _k, group in _MARKS for m in group))
WHY = {
    "place": N_("its program is in a folder for temporary files, or its file is no longer there"),
    "name": N_("its file has the name of another program"),
    "account": N_("it runs as the account of a service"),
    "service": N_("a service started it that is another program"),
    "box": N_("it runs inside a container that is made for something else"),
}

_lock = threading.Lock()
_hits: collections.deque = collections.deque(maxlen=HITS_MAX)     # saludos a uno de esos sitios, por buscar de quién son
_read: collections.OrderedDict = collections.OrderedDict()        # {firma de un programa: cuál es, o None}
_mine: collections.OrderedDict = collections.OrderedDict()        # {proceso y fichero: cuál es}
_jobs: collections.OrderedDict = collections.OrderedDict()        # {fichero: lo que se lleva leído de él y quién lo ejecuta}
_state: dict = {}


def reset() -> None:
    with _lock:
        _hits.clear()
        _read.clear()
        _mine.clear()
        _jobs.clear()
        _state.clear()
        _state.update(passes=0, seen=set(), of={}, by={}, shape={}, found={}, calls={}, waits={}, left=False, reading=False, at=0.0)


reset()


def tool_of(host: str, port: int | None = None) -> str | None:
    """¿De cuál es ese nombre, en ese puerto? None si de ninguno, o si es su web."""
    host = str(host or "").lower().rstrip(".")
    if not host:
        return None
    for key, tool in TOOLS.items():
        for said in tool.hosts:
            h, _x, only = said.partition(":")
            if only and only != str(port):
                continue
            head, star, rest = h.partition("*")
            if star:
                if host.endswith(rest) and host.startswith(head):
                    return key
            elif host == h or host.endswith("." + h):
                return key
    return None


def _watch(hit: dict) -> None:
    """Un saludo que se acaba de ver: se apunta si llama a uno de estos, y de quién es se busca en la siguiente pasada."""
    key = tool_of(hit["said"], hit["dport"]) or _called(hit["name"], hit["state"], hit["dst"], hit["dport"], hit["at"])
    if key:
        with _lock:
            _hits.append({k: hit[k] for k in ("who", "box", "src", "sport", "dst", "dport", "quic", "at")} | {"tool": key})


def _called(name: str, state: str, dst: str, dport: int, now: float) -> str | None:
    """A cuál llama esa conexión. Si no se sabe por qué nombre, vale lo que se preguntó de esa dirección cuando todo es del mismo:
    en una compartida, los demás nombres son de otros."""
    from arx.modules import dnstunnel
    if state in ("asked", "unknown"):
        return tool_of(name, dport)
    those = {tool_of(n, dport) for n in dnstunnel.names_of(dst, now)}
    return those.pop() if len(those) == 1 else None


def follow() -> None:
    from arx.modules import tlswire
    if _watch not in tlswire._watchers:
        tlswire._watchers.append(_watch)


# ── las conexiones ──────────────────────────────────────────────────────────────────────────────────────────────────

def _ip(text: str) -> str:
    raw = bytes.fromhex(text)
    raw = b"".join(raw[i:i + 4][::-1] for i in range(0, len(raw), 4))
    if len(raw) == 16 and raw.startswith(bytes(10) + b"\xff\xff"):
        raw = raw[12:]
    return str(ipaddress.ip_address(raw))


def table(pid, proto: str, proc: str = "/proc") -> list[dict]:
    """Los sockets de ese protocolo en el espacio de red de un proceso, como los enseña el núcleo; de TCP, los que abrió él."""
    out, listens = [], set()
    for tail in (proto, proto + "6"):
        try:
            with open(f"{proc}/{pid}/net/{tail}", "rb") as f:
                rows = f.read(TABLE_MAX).split(b"\n")[1:]
        except OSError:
            continue
        for row in rows:
            p = row.split()
            try:
                (src, sport), (dst, dport) = (x.decode("ascii").split(":") for x in p[1:3])
                e = {"src": _ip(src), "sport": int(sport, 16), "dst": _ip(dst), "dport": int(dport, 16), "uid": int(p[7]),
                     "inode": int(p[9]), "proto": proto}
                state = int(p[3], 16)
            except (ValueError, IndexError):
                continue                       # la última línea puede llegar cortada
            if proto == "tcp" and state == 10:
                listens.add(e["sport"])
            elif e["inode"] and (proto == "udp" or state in (1, 2, 4, 5, 8)):
                out.append(e)
    return [e for e in out if proto == "udp" or e["sport"] not in listens]


def _outside(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def _inside(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_loopback
    except ValueError:
        return False


def _here(proc: str = "/proc") -> list[dict]:
    """Los sockets que hablan con otro ahora mismo, del host y de los contenedores; de un contenedor, con el proceso por el que se vio."""
    from arx.modules import flowwatch
    out = [{**e, "box": None} for e in flowwatch.dump_out() if e.get("inode")]
    held = {e["inode"] for e in out}
    out += [{**e, "box": None} for e in table("self", "udp", proc) if e["inode"] not in held]
    for pid in flowwatch.spaces().values():
        out += [{**e, "box": pid} for proto in ("tcp", "udp") for e in table(pid, proto, proc)]
    return out


# ── qué programa es ─────────────────────────────────────────────────────────────────────────────────────────────────

def _of_go(info: bytes) -> Is | None:
    """Cuál es, por la lista de módulos que Go escribe en cada programa."""
    dep = None
    for line in info.split(b"\n")[:4096]:
        p = line.split(b"\t")
        if len(p) < 2 or p[0] not in (b"path", b"dep"):
            continue
        name = p[1].decode("ascii", "replace")
        if p[0] == b"path":
            if name in _GO:
                return Is(_GO[name], True)
        elif dep is None:
            dep = _DEP.get(name)
    return Is(dep, False) if dep else None


class _Look:
    """La lectura de un programa, que se deja a medias y se sigue por donde iba."""

    def __init__(self):
        self.at, self.tail, self.found, self.got = 0, b"", set(), None
        self.marks = {m for _k, group in _MARKS for m in group}

    def step(self, fd: int) -> bool:
        """Otro bloque. ¿Está ya? Lo que sea, en `got`."""
        if not self.at and os.pread(fd, 4, 0) != b"\x7fELF":
            return True
        self._over_a_hole(fd)
        block = os.pread(fd, CHUNK, self.at)
        if not block:
            tool = next((k for k, group in _MARKS if self.found.issuperset(group)), None)
            self.got = Is(tool, True) if tool else None
            return True
        data = self.tail + block
        go = data.find(GO_START + b"path\t")
        if go >= 0:
            self.got = _of_go(os.pread(fd, GO_MODULES_MAX, self.at - len(self.tail) + go + len(GO_START)))
            return True
        self.found |= {m for m in self.marks if m in data}
        self.marks -= self.found
        self.at += len(block)
        self.tail = data[-_LONGEST:]
        return False

    def _over_a_hole(self, fd: int) -> None:
        """Lo que el fichero no tiene escrito no se lee: ahí no hay más que ceros."""
        try:
            at = os.lseek(fd, self.at, os.SEEK_DATA)
        except (OSError, AttributeError):          # no hay nada más, o ese sistema de ficheros no lo dice
            return
        if at > self.at:
            self.at, self.tail = at, b""


def contents(fd: int) -> Is | None:
    """Cuál es, por lo que lleva dentro su fichero, se llame como se llame."""
    look = _Look()
    while not look.step(fd):
        pass
    return look.got


def _program(of: dict, budget: list) -> Is | None:
    """Cuál de estos programas es ese proceso; None si ninguno, y LATER si aún no se ha leído."""
    from arx.modules import fusefence, rawsock, statsig
    st = fusefence.stat_proc_exe(of["pid"])
    if st is None:
        return None
    sig, whose, file = statsig.sig(st), (of["pid"], of["born"]), (st.st_dev, st.st_ino)
    with _lock:
        if sig in _read:
            _read.move_to_end(sig)
            return _read[sig]
        if whose + file in _mine:                  # le cambian la fecha mientras corre: sigue siendo el que se leyó
            return _mine[whose + file]
    if rawsock._as_shipped(of):
        tool = _NAMED.get(os.path.basename(of["exe"]).lower())
        return Is(tool, True) if tool else None
    if budget[0] > 0:
        budget[0] -= 1
        _ask(whose, file)
    return LATER


def _ask(whose: tuple, file: tuple) -> None:
    """Que se lea ese programa, en su propio hilo: quien pregunta es el que escucha las conexiones, y no espera."""
    with _lock:
        job = _jobs.setdefault(file, {"whose": {}, "look": _Look(), "sig": None, "as": None})
        job["whose"][whose] = None
        start, _state["reading"] = not _state["reading"], True
    if start:
        try:
            _start()
        except RuntimeError:                       # sin sitio para otro hilo: en la siguiente pasada
            with _lock:
                _state["reading"] = False


def _start() -> None:
    threading.Thread(target=_work, name="arx-programs", daemon=True).start()


def _work() -> None:
    """Lee lo que esté pedido, por turnos, y termina."""
    from arx.modules import vitals
    while True:
        try:
            if not _next():
                return
        except Exception as e:  # noqa: BLE001 - lo pedido sigue apuntado: se vuelve a él
            vitals.swallowed("remoteaccess.work", e)
            time.sleep(TURN_S)


def _next() -> bool:
    """El turno del primero que espera. ¿Había alguno? Sin ninguno, el hilo se da por terminado con el candado tomado."""
    from arx.modules import vitals
    with _lock:
        file, job = next(iter(_jobs.items()), (None, None))
        if job is None:
            _state["reading"] = False
            return False
    try:
        done = _turn(file, job)
    except Exception as e:  # noqa: BLE001 - uno que no se deja leer no deja sin leer a los demás
        vitals.swallowed("remoteaccess.read", e)
        done = True
    with _lock:
        if _jobs.get(file) is job:
            _jobs.move_to_end(file)
            if done:
                del _jobs[file]
    return True


def _turn(file: tuple, job: dict) -> bool:
    """Lee un rato de ese programa. ¿Está ya? Solo queda como sabido lo que se leyó entero sin que cambiara."""
    from arx.modules import statsig
    fd = _open(file, job)
    if fd is None:
        return True
    try:
        if job["sig"] is None:
            st = os.fstat(fd)
            job["sig"], job["as"] = statsig.sig(st), (st.st_size, st.st_mtime_ns, st.st_ctime_ns)
        until = time.monotonic() + TURN_S
        while True:
            start = time.monotonic()
            if job["look"].step(fd):
                break
            end = time.monotonic()
            if end >= until:
                return False
            time.sleep(min((end - start) * (1 + (job["look"].at >> 28)), 1.0))     # la mitad del tiempo, para los demás; de uno enorme, más
        st = os.fstat(fd)
        same = job["sig"] == statsig.sig(st)
        still = job["as"] == (st.st_size, st.st_mtime_ns, st.st_ctime_ns)
    finally:
        os.close(fd)
    got = job["look"].got
    with _lock:
        if same:
            _read[job["sig"]] = got
        if got or still:                           # con una fecha futura su firma no vale nunca: para quien lo corre, sí
            _mine.update({whose + file: got for whose in job["whose"]})
        for kept in (_read, _mine):
            while len(kept) > KEPT_MAX:
                kept.popitem(last=False)
    return True


def _open(file: tuple, job: dict) -> int | None:
    """El fichero, por el primero de los que lo ejecutan que siga ahí."""
    from arx.modules import fusefence
    with _lock:
        pids = [pid for pid, _born in job["whose"]]
    for pid in pids:
        fd = fusefence.safe_open(f"/proc/{pid}/exe")
        if fd is None:
            continue
        st = os.fstat(fd)
        if (st.st_dev, st.st_ino) == file:
            return fd
        os.close(fd)
    return None


def _doors() -> set[int]:
    from arx.modules import revert
    return {22, *DESKS, *revert._ssh_ports()}


def _shell_inside(pid: int, proc: str = "/proc") -> bool:
    """¿Tiene un intérprete de órdenes con un terminal suyo?"""
    from arx.modules import admins
    try:
        with open(f"{proc}/{pid}/task/{pid}/children", encoding="ascii", newline="\n") as f:
            kids = f.read(4096).split()
    except (OSError, ValueError):
        return False
    for kid in kids[:64]:
        try:
            with open(f"{proc}/{kid}/stat", encoding="utf-8", errors="replace", newline="\n") as f:
                head, _x, rest = f.read(4096).rpartition(")")
            p = rest.split()
            if p[3] == kid and p[4] != "0" and head.partition("(")[2] in admins.SHELLS:
                return True
        except (OSError, IndexError):
            continue
    return False


def _serves(pid: int) -> bool:
    """¿Recibe conexiones ese proceso? Un proxy también habla a la vez con fuera y con la puerta de este servidor."""
    from arx.modules import portwatch, rawsock
    return bool({int(i) for (_h, _p, i), _u in portwatch.listening().items() if str(i).isdigit()} & set(rawsock._sockets_of(pid)))


def scan(now: float | None = None) -> None:
    """Quién mantiene una conexión con uno de estos servicios, o tiene su forma."""
    from arx.modules import flowwatch, rawsock, tlswire
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        return
    follow()
    now = time.time() if now is None else now
    here = {e["inode"]: e for e in _here()}
    with _lock:
        hits = list(_hits)
        _hits.clear()
        before, of, by = _state["seen"], _state["of"], _state["by"]
    for h in hits:
        inode = _whose(h, here)
        if inode is None:
            _call(h)
        else:
            by[inode] = h["tool"]
    long = [e for i, e in here.items() if (i in before or i in by) and (e["proto"] == "udp" or _outside(e["dst"]))][:SOCKETS_MAX]
    doors = _doors()
    near = [e for e in here.values() if e["proto"] == "tcp" and e["dport"] in doors and _inside(e["dst"])][:SOCKETS_MAX]
    for i in [i for i, o in of.items() if i not in here or o is None or rawsock._gone(o)]:
        del of[i]
    for i in [i for i in by if i not in here]:
        del by[i]
    for inode, pid in flowwatch._owner_pids({e["inode"] for e in (*long, *near)} - set(of)).items():
        of[inode] = rawsock._owner(pid)
    pids: dict[int, dict] = {}
    for e in long:
        o = of.get(e["inode"])
        if o is None or o["pid"] == os.getpid():
            continue
        p = pids.setdefault(o["pid"], {"of": o, "tool": None, "calls": None, "out": False})
        p["out"] |= _outside(e["dst"])
        if e["inode"] not in by and _outside(e["dst"]):      # se decide una vez por conexión
            name = tlswire.name_of(e["sport"], e["dst"], e["dport"], e["src"] if e["box"] else "", now, seen=True)
            by[e["inode"]] = _called(*(name or ("", "none")), e["dst"], e["dport"], now)
        p["calls"] = p["calls"] or by.get(e["inode"])
    entering = {o["pid"] for e in near if (o := of.get(e["inode"]))}
    budget, shape, found, waits = [READS_EACH], {}, {}, {}
    for pid, p in pids.items():
        o = p["of"]
        got, key = _program(o, budget), (pid, o["born"])
        if got is LATER:
            waits[key], got = _state["waits"].get(key, 0) + 1, None
        tool, own = got if isinstance(got, Is) else (got, True)
        wait = 0 < waits.get(key, 0) <= WAIT_PASSES
        if p["out"] and (pid in entering or not tool and not p["calls"] and _bad(o, "") and _shell_inside(pid)):
            shape[key] = _state["shape"].get(key, 0) + 1
        shaped = key in shape and (rawsock._as_shipped(o) is False or shape[key] > 1 and not _serves(pid))
        if tool or p["calls"] or shaped:
            found[key] = {"of": o, "tool": tool or p["calls"] or UNKNOWN, "is": bool(tool), "own": own, "wait": wait, "shape": shaped, "at": now}
    with _lock:
        _state["calls"] = {k: v for k, v in _state["calls"].items() if 0 <= now - v["at"] < CALL_S}
        passes = _state["passes"] + 1
        left = passes <= WAIT_PASSES + 1 and any(n <= WAIT_PASSES for n in waits.values())     # de los que ya estaban al empezar
        _state.update(seen=set(here), shape=shape, found=found, waits=waits, left=left, passes=passes, at=now)


def _whose(h: dict, here: dict) -> int | None:
    """El socket de ese saludo, si sigue abierto."""
    proto = "udp" if h["quic"] else "tcp"
    for inode, e in here.items():
        if e["sport"] != h["sport"] or e["proto"] != proto or bool(e["box"]) != h["box"]:
            continue
        if proto == "tcp" and (e["dst"], e["dport"]) != (h["dst"], h["dport"]) or h["box"] and proto == "tcp" and e["src"] != h["src"]:
            continue
        if not h["box"] and e["uid"] != h["who"]:
            continue
        return inode
    return None


def _call(h: dict) -> None:
    """Llamó y ya cerró: queda a nombre de la cuenta o del contenedor."""
    from arx.modules import boxnet
    if h["box"]:
        got = boxnet.who(*h["who"])
        if not got:
            return
        who, label, uid = *got, None
    else:
        uid = h["who"]
        name = _account(uid)
        who, label = f"uid:{name}", tr("the account {name}", name=name)
    with _lock:
        calls = _state["calls"]
        calls[(who, h["tool"])] = {"label": label, "uid": uid, "at": h["at"]}
        while len(calls) > CALLS_MAX:
            calls.pop(next(iter(calls)))


# ── dónde está ──────────────────────────────────────────────────────────────────────────────────────────────────────

def _account(uid) -> str:
    import pwd
    try:
        return pwd.getpwuid(int(uid)).pw_name
    except (KeyError, ValueError, TypeError, OverflowError):
        return str(uid)


def _of_a_service(uid) -> bool:
    """¿Es la cuenta de un servicio, con la que no entra nadie?"""
    import pwd
    if uid is None or uid == 0:
        return False
    try:
        shell = pwd.getpwuid(int(uid)).pw_shell
    except (KeyError, ValueError, TypeError, OverflowError):
        return False
    return int(uid) < 1000 or os.path.basename(shell) in ("nologin", "false", "sync")


def _main(of: dict) -> bool:
    """¿Es el programa de su servicio? También cuando lo lanza el guion con el que arranca."""
    from arx import sdbus
    from arx.modules import rawsock
    unit = of["who"][5:]
    if any(w in unit.lower() for t in TOOLS.values() for w in t.names):
        return True
    got = sdbus.show(os.path.basename(of["path"].rstrip("/")) if of["path"].endswith(".service") else unit, ("MainPID",)) or {}
    main, pid = str(got.get("MainPID") or ""), of["pid"]
    for _ in range(4):
        if str(pid) == main:
            return True
        try:
            pid = rawsock._stat(pid)[0]
            with open(f"/proc/{pid}/comm", encoding="utf-8", errors="replace", newline="\n") as f:
                if f.read(64).strip() not in WRAPPERS:
                    return False
        except (OSError, ValueError, IndexError):
            return False
    return False


def _first(pid: int) -> bool:
    """¿Es el primer proceso de su contenedor?"""
    try:
        with open(f"/proc/{pid}/status", encoding="utf-8", errors="replace", newline="\n") as f:
            return any(line.startswith("NSpid:") and line.split()[-1] == "1" for line in f.read(8192).split("\n"))
    except OSError:
        return False


def _boxed(of: dict) -> bool:
    return of["who"].startswith(("image:", "pod:", "container:"))


def _bad(of: dict, tool: str, own: bool = True) -> str:
    """Por qué no es de quien administra; "" si puede serlo. Con `own` falso, solo lleva dentro la biblioteca de `tool`: se llama
    como lo que es."""
    exe, base = of["exe"], os.path.basename(of["exe"]).lower()
    if exe.startswith(TMP) or not _boxed(of) and exe.startswith("/") and not os.path.lexists(exe):
        return "place"
    if own and tool in TOOLS and TOOLS[tool].names and not any(n in base for n in (*TOOLS[tool].names, tool, *_aka(tool))):
        return "name"
    if _boxed(of):
        said = of["who"].lower()
        return "" if not own or tool in TOOLS and any(n in said for n in (*TOOLS[tool].names, tool)) or _first(of["pid"]) else "box"
    if of["who"].startswith("unit:") and of["who"][5:] not in CLOCKS:
        return "" if _main(of) else "service"
    return "account" if _of_a_service(of["uid"]) else ""


def _aka(tool: str) -> tuple:
    return {"vscode-tunnel": ("code",), "ligolo": ("agent",), "zerotier": ("zerotier",)}.get(tool, ())


def _steady(path: str) -> str:
    """La ruta sin lo que cambia al actualizar: la versión, el número de la entrega o la huella."""
    return re.sub(r"(?<=/)[0-9a-z]{32}(?=-)|\d+(?:\.\d+)+|[0-9a-f]{8,}|(?<=/)\d+(?=/)", "*", path)


def findings(known, learning: bool = False, now: float | None = None) -> list[dict]:
    """Los programas de acceso remoto que no estaban. El de un paquete, puesto por quien administra, se dice una vez y queda en
    lo normal."""
    from arx.modules import baseline, rawsock
    with _lock:
        if _state["passes"] < 2:              # hacen falta dos pasadas para saber lo que dura
            return []
        found, calls, left = list(_state["found"].values()), dict(_state["calls"]), _state["left"]
    mine, learn, out, told = set(known or ()), [], [], set()
    quiet = learning or known is None
    rows = []
    for f in found:
        of, tool = f["of"], f["tool"]
        told.update(((of["who"], tool), (f"uid:{_account(of['uid'])}", tool)))
        by_hand = of["who"].startswith(("session:", "uid:", "user-unit:"))
        item = printable(f"{of['who']} {tool}" + (f" {_steady(of['exe'])}" if by_hand else ""))
        if item not in mine:
            rows.append((item, _bad(of, tool if f["is"] else "", f["own"]), f))
    for item, bad, f in sorted(rows, key=lambda r: (r[0], not r[1], r[2]["of"]["pid"])):     # de los iguales, se dice el peor
        of, tool = f["of"], f["tool"]
        if item in mine or f["wait"] and not bad:                 # se dice, o se da por normal, cuando se sepa qué es
            continue
        mine.add(item)
        sev = "high" if bad else "info" if f["is"] and (rawsock._as_shipped(of) or _boxed(of)) else "med"
        if sev != "high" and (quiet or sev == "info"):
            learn.append(item)
            if quiet:
                continue
        out.append(_told(item, sev, of, tool, bad, f["shape"]))
    for (who, tool), c in sorted(calls.items()):
        item = printable(f"{who} {tool}")
        if (who, tool) in told or item in mine:
            continue
        bad = "account" if _of_a_service(c["uid"]) else ""
        if not bad and any(tool in i.split(" ")[1:2] for i in known or ()):      # el que ya es normal aquí, al arrancar o al parar
            continue
        if quiet and not bad:
            learn.append(item)
            continue
        out.append(_told(item, "high" if bad else "med", {"who": who, "label": c["label"], "uid": c["uid"]}, tool, bad, False))
    if known is None:
        if not left:                              # lo que falta por leer también estaba ya: lo normal se toma entero
            baseline.adopt_items(SET, learn)
    elif learn:
        baseline.update_items(SET, learn)
    return out


def _told(item: str, sev: str, of: dict, tool: str, bad: str, shape: bool) -> dict:
    label, who, program = TOOLS[tool].label if tool in TOOLS else "", printable(of["label"]), printable(of.get("exe") or "")
    if not program:
        said = tr("{who} called {tool}, a service that gives access to this server from outside", who=who, tool=label)
    elif label:
        said = tr("{who} runs {tool} ({program}), which gives access to this server from outside without opening a port",
                  who=who, tool=label, program=program)
    else:
        said = tr("{who} runs {program}, which keeps a connection to the outside open and through it enters this same server",
                  who=who, program=program)
    if shape and label:
        said += ". " + tr("Somebody is entering this server through it now")
    if bad:
        said += ". " + tr("Also, {reason}", reason=tr(WHY[bad]))
    why = tr("it was installed from its package and is now in the list of what is normal here: if nobody of yours did it, remove it") \
        if sev == "info" else tr("whoever controls the other end can enter this server past its firewall: if it is yours, arx accept; "
                                 "if not, stop the program and find out who put it there")
    return {"sev": sev, "kind": KIND, "set": SET, "item": item, "detail": said, "why": why, "fp_key": f"{KIND}|{item}",
            "target": {"principal": of["who"], "tool": tool, **{k: of[k] for k in ("label", "program", "exe", "pid", "uid") if of.get(k) is not None}}}
