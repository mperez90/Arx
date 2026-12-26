"""Arx · kubenode — lo que pasa en un nodo de Kubernetes, visto desde el propio nodo (0.1.3, B56).

Sin credenciales de la API y sin llamarla:

- quién abre el token de servicio de cada pod. Los volúmenes donde el kubelet los deja son tmpfs propios: una marca de
  fanotify por volumen, y solo llega un aviso cuando alguien abre algo de ahí;
- quién habla con la API y con el kubelet, de los flujos que conntrack ya tiene;
- cómo está puesto el kubelet;
- en un nodo de control, qué roles, trabajos y órdenes dentro de un pod se crean, del registro de auditoría de la API.

Lo que se ve mientras se aprende queda como habitual (`kube_*` en la base); después, lo que no estaba avisa.
"""
from __future__ import annotations

import calendar
import collections
import gzip
import json
import os
import re
import select
import stat
import threading
import time
import zlib

from arx import config, redact
from arx.i18n import tr
from arx.modules import containers, fanfd, filewatch, fusefence, vitals
from arx.textio import textlines

TOKENS, CLIENTS, CHANGES, POSTURE = "kube_token_readers", "kube_clients", "kube_changes", "kube_posture"
SINCE = "kube_since"             # meta: cuándo empezó a mirarse esto con esta base
STATE = "kube-audit.json"
PROC = "/proc"
KUBELET_DIRS = ("/var/lib/kubelet", "/var/lib/k0s/kubelet", "/var/snap/microk8s/common/var/lib/kubelet")
KUBECONFIGS = ("/etc/kubernetes/kubelet.conf", "/var/lib/kubelet/kubeconfig", "/etc/rancher/k3s/k3s.yaml", "/etc/rancher/rke2/rke2.yaml",
               "/var/lib/k0s/kubelet.conf", "/var/snap/microk8s/current/credentials/kubelet.config")
KUBELET_CONFIGS = ("/var/lib/kubelet/config.yaml", "/etc/kubernetes/kubelet/kubelet-config.json", "/etc/kubernetes/kubelet/config.json")
# las distribuciones de un solo binario guardan aquí lo que pasan a la API y al kubelet (k3s borra su línea de órdenes)
BUNDLE_TEXTS = ("/etc/rancher/k3s/config.yaml", "/etc/systemd/system/k3s.service", "/etc/systemd/system/k3s.service.env",
                "/var/snap/microk8s/current/args/kube-apiserver", "/var/snap/microk8s/current/args/kubelet")
BUNDLE_DIR = "/etc/rancher/k3s/config.yaml.d"
KUBELET_ARGS = "/var/snap/microk8s/current/args/kubelet"   # este es entero del kubelet; en los de k3s, solo sus kubelet-arg
KUBELETS = frozenset({"kubelet", "k3s", "k0s", "kubelite"})
KUBELET_PORTS = (10250, 10255)
FAN_OPEN, FAN_Q_OVERFLOW = 0x20, 0x4000
FAN_MARK_ADD, FAN_MARK_FILESYSTEM = 0x1, 0x100
FAN_INIT = 0x1 | 0x2 | 0x20      # CLOEXEC, NONBLOCK, UNLIMITED_MARKS; clase de aviso (no de permiso)
EVENTS_MAX, EXECS_MAX, VOLUMES_MAX = 4096, 4096, 2048
SAME_PID_S = 10                  # más tarde, ese pid podría ser ya de otro
YOUNG_S = 900                    # el arranque de un contenedor: lo que hace una carga nueva en ese rato es su costumbre
FLOWS_EVERY_S = 60
TELL_EVERY_S = 24 * 3600
AUDIT_MAX = 32 << 20             # cuánto del registro de auditoría se lee por barrido
_TICK = os.sysconf("SC_CLK_TCK")

_VOLUME = re.compile(r"/pods/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/volumes/kubernetes\.io~(?:projected|secret)/[^/]+$")
_INTERPRETER = re.compile(r"^(?:python|perl|ruby|node|nodejs|php|sh|bash|dash|ash|zsh|ksh|busybox|toybox|lua)[\d.]*$")

_events: collections.deque = collections.deque(maxlen=EVENTS_MAX)
_execs: collections.deque = collections.deque(maxlen=EXECS_MAX)      # quién era cada pid, aunque ya haya muerto
_audit_ids: collections.deque = collections.deque(maxlen=4096)       # una petición larga deja dos líneas
_state: dict = {"fd": -1, "mode": "off", "volumes": {}, "marked": set(), "told": {}, "flows_at": None, "lost": 0, "errors": 0}


def reset() -> None:
    _events.clear()
    _execs.clear()
    _audit_ids.clear()
    _state.update(fd=-1, mode="off", volumes={}, marked=set(), told={}, flows_at=None, lost=0, errors=0)


def status() -> dict:
    return {"mode": _state["mode"], "volumes": len(_state["marked"]), "lost": _state["lost"], "errors": _state["errors"]}


def is_node() -> bool:
    return any(os.path.isdir(d) for d in KUBELET_DIRS)


def _text(path: str, limit: int = 1 << 20) -> str:
    fd = fusefence.safe_open(path, os.O_RDONLY | os.O_NONBLOCK, follow=True)
    if fd is None:
        return ""
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return ""
        return f.read(limit).decode("utf-8", "replace")


# ── el token de servicio ────────────────────────────────────────────────────
def volumes(text: str | None = None) -> dict[int, tuple[str, str]]:
    """{dispositivo: (uid del pod, dónde está montado)} de los volúmenes con secretos que montó el kubelet."""
    if text is None:
        try:
            with open(f"{PROC}/self/mountinfo", encoding="utf-8", errors="surrogateescape", newline="\n") as f:
                text = f.read()
        except OSError:
            return {}
    out: dict[int, tuple[str, str]] = {}
    for line in textlines(text):
        left, sep, right = line.partition(" - ")
        f = left.split(" ")
        if not sep or len(f) < 5 or right.split(" ")[0] != "tmpfs":
            continue
        m = _VOLUME.search(f[4])
        major, _, minor = f[2].partition(":")
        if m and major.isdigit() and minor.isdigit() and len(out) < VOLUMES_MAX:
            out[os.makedev(int(major), int(minor))] = (m.group(1), containers._unescape(f[4]))
    return out


def mark(libc, fd: int) -> None:
    """Vigila los volúmenes que aún no lo están. Se marca por el directorio ya abierto y comprobado, no por su nombre."""
    now = volumes()
    _state["volumes"] = {dev: uid for dev, (uid, _path) in now.items()}
    _state["marked"] = {k for k in _state["marked"] if k[0] in now and now[k[0]][0] == k[1]}
    for dev, (uid, path) in now.items():
        if (dev, uid) in _state["marked"]:
            continue
        try:
            d = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except OSError:
            continue
        try:
            if os.fstat(d).st_dev == dev and libc.fanotify_mark(fd, FAN_MARK_ADD | FAN_MARK_FILESYSTEM, FAN_OPEN, d, None) == 0:
                _state["marked"].add((dev, uid))
            else:
                _state["errors"] += 1
        finally:
            os.close(d)


def start() -> bool:
    if not is_node() or _state["mode"] != "off":
        return _state["mode"] == "on"
    try:
        libc = filewatch._libc()
        fd = libc.fanotify_init(FAN_INIT, os.O_RDONLY | getattr(os, "O_LARGEFILE", 0) | os.O_CLOEXEC)
    except (OSError, AttributeError):
        fd = -1
    if fd < 0:
        _state["mode"] = "unavailable"
        return False
    _state.update(fd=fd, libc=libc, mode="on")
    mark(libc, fd)
    threading.Thread(target=vitals.keep, args=(_listen, fd), name="arx-kubenode", daemon=True).start()
    return True


def _listen(fd: int) -> None:
    poller = select.poll()
    poller.register(fd, select.POLLIN)
    while _state["fd"] == fd:
        if not poller.poll(1000):
            continue
        try:
            data, _empty = fanfd.read(fd)
        except BlockingIOError:
            continue
        for mask, efd, pid in filewatch.parse(data):
            if mask & FAN_Q_OVERFLOW:
                _state["lost"] += 1
            if efd < 0:
                continue
            try:
                opened(efd, pid)
            except Exception as err:  # noqa: BLE001 - un aviso raro no para la escucha
                vitals.swallowed("kubenode.opened", err)
            finally:
                os.close(efd)


def who(pid: int) -> dict:
    """Quién es ese pid ahora mismo; sin `exe` si ya no está."""
    base = f"{PROC}/{pid}"
    out: dict = {"pid": pid}
    try:
        out["exe"] = os.readlink(f"{base}/exe").removesuffix(" (deleted)")
    except OSError:
        return out
    fields = (containers._read(f"{base}/stat") or "").rpartition(")")[2].split()
    status = containers._read(f"{base}/status") or ""
    ids = {ln.split(":")[0]: ln.split()[1:] for ln in textlines(status) if ln.startswith(("NSpid:", "Uid:"))}
    out.update(start=int(fields[19]) if len(fields) > 19 and fields[19].isdigit() else None,
               cgroup=containers._read(f"{base}/cgroup") or "",
               argv=[a for a in (containers._read(f"{base}/cmdline", 4096) or "").split("\0") if a][:6],
               nspid=(ids.get("NSpid") or [""])[-1], uid=int((ids.get("Uid") or ["0"])[0]))
    return out


def opened(efd: int, pid: int, now: float | None = None) -> None:
    """Un aviso: alguien abrió un fichero de uno de esos volúmenes."""
    if pid == os.getpid():
        return
    try:
        name = os.path.basename(os.readlink(f"/proc/self/fd/{efd}").removesuffix(" (deleted)"))
    except OSError:
        return
    if name == "token":
        note(_state["volumes"].get(os.fstat(efd).st_dev), pid, now)


def note(pod: str | None, pid: int, now: float | None = None) -> None:
    if not pod:
        return
    ev = {"pod": pod, "at": time.time() if now is None else now, **who(pid)}
    cg = str(ev.get("cgroup") or "")
    if os.path.basename(ev.get("exe") or "") in KUBELETS and not containers.identify(cg) and "user.slice" not in cg:
        return   # quien escribe el token
    _events.append(ev)


def note_exec(pid: int, ev: dict | None = None) -> None:
    """Desde el aviso de cada exec: un `cat` puede haber terminado cuando se lee su apertura. `ev`: lo que ya se sabe de él si
    es de un servicio, por si ha terminado antes de llegar aquí."""
    if _state["mode"] != "on":
        return
    try:
        rec = who(pid)
        if ev and (not rec.get("exe") or rec.get("start") != ev.get("start")):
            rec = {"pid": pid, "exe": ev.get("exe"), "start": ev.get("start"), "argv": list(ev.get("argv") or []), "nspid": "",
                   "uid": ev.get("uid"), "cgroup": f"0::/system.slice/{ev['unit']}\n"}
        if rec.get("exe"):
            _execs.append({**rec, "seen": time.time()})
    except Exception as err:  # noqa: BLE001 - el hilo de los exec no se para por esto
        vitals.swallowed("kubenode.note_exec", err)


def _resolved(ev: dict) -> dict:
    if ev.get("exe"):
        return ev
    hit = next((e for e in reversed(_execs) if e["pid"] == ev["pid"] and -5 <= ev["at"] - e["seen"] <= 3600), None)
    return {**hit, "pod": ev["pod"], "at": ev["at"], "sure": ev["at"] - hit["seen"] <= SAME_PID_S} if hit else ev


def _where(text: str) -> str:
    """La ruta de /proc/<pid>/cgroup con la que se dice quién es: la de v2 o, si ahí no hay nada, la de systemd en v1."""
    from arx.modules import ctrescape
    path = ctrescape._cgroup_path(text)
    if not path:
        path = ctrescape._cgroup_name("\n".join(ln for ln in textlines(text) if not ln.startswith("0::")))
    return (path or "").strip("/")


def _elsewhere(key: str, prog: str, known) -> bool:
    """¿Consta ya ese mismo programa del mismo servicio, tarea o imagen como lector de otra carga (una copia de seguridad, un
    agente)? Una cuenta o una sesión no vale, ni un intérprete con la orden en la línea: eso puede ser cualquier cosa."""
    if not key.startswith(("unit:", "cron:", "image:", "pod:")) or re.search(r" -\w$", prog) or _INTERPRETER.match(os.path.basename(prog)):
        return False
    return any(i.endswith(f"|{key}|{prog}") for i in known)


def program(exe: str, argv: list[str]) -> str:
    """El programa como se apunta: un intérprete, con lo que interpreta (python3 a secas valdría para cualquier cosa)."""
    name = os.path.basename(exe)
    out = exe
    if name in ("busybox", "toybox") and argv:
        out += " " + os.path.basename(argv[0])
        argv = argv if os.path.basename(argv[0]) in ("sh", "ash") else []
    if _INTERPRETER.match(name) and len(argv) > 1:
        word = argv[1]
        out += " " + (word[:2] if word.startswith("-") and not word.startswith("--") else word[:120])
    return _clean(out)


def _clean(text: str) -> str:
    return redact.printable(str(text)).replace("|", "/").replace(" + ", " ")[:240]


def _uptime() -> float:
    try:
        return float((containers._read(f"{PROC}/uptime") or "").split()[0])
    except (ValueError, IndexError):
        return 0.0


class _Boxes:
    """Los contenedores de este barrido: cuándo nació cada uno, su proceso principal y su capa."""

    def __init__(self, rows: list[dict]):
        self.rows: dict[str, list[dict]] = {}
        for d in rows:
            self.rows.setdefault(str(d["box"].get("id")), []).append(d)
        self.up = _uptime()

    def born(self, cid: str) -> int | None:
        starts = [d["start"] for d in self.rows.get(cid, ()) if d.get("start") is not None]
        return min(starts) if starts else None

    def main(self, cid: str) -> dict | None:
        rows = [d for d in self.rows.get(cid, ()) if d.get("start") is not None]
        return min(rows, key=lambda d: (d["start"], d["pid"])) if rows else None

    def starting(self, cid: str, start: int | None = None) -> bool:
        """¿Está arrancando el contenedor (o lo estaba cuando nació ese proceso)?"""
        b = self.born(cid)
        if b is None:
            return False
        return (start - b) / _TICK <= YOUNG_S if start is not None else self.up > 0 and self.up - b / _TICK <= YOUNG_S


def _pod(uid: str, boxes: _Boxes) -> str | None:
    """La carga dueña de un token: «espacio/carga», o su imagen si el nodo no guarda registros de los pods."""
    name = containers.pod_of(f"/kubepods/pod{uid}")
    if name and not name.startswith("pod-"):
        return f"pod:{name}"
    for rows in boxes.rows.values():
        if containers.pod_uid(str(rows[0]["box"].get("cgroup") or "")) == uid and (img := containers.image_name(rows[0]["box"])):
            return f"image:{img}"
    return None


def _is_main(ev: dict, box: dict, boxes: _Boxes) -> bool:
    if ev.get("nspid") == "1":
        return True
    main = boxes.main(str(box.get("id")))
    return bool(main and main["exe"] == ev["exe"] and ev.get("argv") and containers._cmdline(main["pid"])[:6] == ev["argv"])


def _tell(item: str, now: float) -> bool:
    told = _state["told"]
    if len(told) > 4096:
        for k in [k for k, t in told.items() if now - t >= TELL_EVERY_S]:
            told.pop(k)
    if now - told.get(item, -TELL_EVERY_S) < TELL_EVERY_S:
        return False
    told[item] = now
    return True


def judge_tokens(known, learning: bool, boxes: _Boxes, fresh, waiting: set[str], now: float) -> tuple[list[dict], set[str]]:
    from arx.modules import imds, netcover
    out, learn = [], set()
    for ev in [_events.popleft() for _ in range(len(_events))]:
        ev = _resolved(ev)
        owner = _pod(ev["pod"], boxes)
        if owner is None:
            continue
        mine = [i for i in known if i.startswith(f"{owner}|")]
        if not ev.get("exe"):
            item = f"{owner}|?"
            if not learning and not mine and _tell(item, now):
                out.append(_token_finding(item, owner, ev, tr("a program that had already ended"), None, False))
            continue
        box = containers.identify(ev["cgroup"]) or {}
        same = containers.pod_uid(ev["cgroup"]) == ev["pod"]
        if same and _is_main(ev, box, boxes):
            continue
        prog = program(ev["exe"], ev.get("argv") or [])
        if same:
            item, where = f"{owner}|{prog}", tr("inside the pod itself")
        else:
            key, where = imds.principal({"uid": ev.get("uid")}, _where(ev["cgroup"]), netcover.image_of)
            key = _clean(key)
            item, where = f"{owner}|{key}|{prog}", tr("from outside the pod: {who}", who=where)
        if item in known or item in learn:
            continue
        cid = str(box.get("id"))
        repo = containers.image_name(box) if box else None
        row = (boxes.rows.get(cid) or [{}])[0]
        first = not mine and boxes.starting(cid, ev.get("start")) and repo not in waiting
        drift = bool(row and containers.drifted(ev["exe"], row.get("upper")))
        if learning or same and repo and (first or fresh(repo, row.get("image"))) or \
                not same and not drift and ev.get("sure", True) and _elsewhere(key, prog, known):
            learn.add(item)
            continue
        if not ev.get("sure", True):      # quien tuvo ese pid hace un rato: se avisa sin decir que fue él
            item, prog, drift = f"{owner}|?", tr("a program that had already ended"), False
            if item in known:
                continue
        if _tell(item, now):
            out.append(_token_finding(item, owner, ev, where, prog, drift))
    return out, learn


def _token_finding(item: str, owner: str, ev: dict, where: str, prog: str | None, drift: bool) -> dict:
    why = [tr("whoever holds that token acts in the cluster as the pod does; its application reads it when it starts, not another program")]
    if drift:
        why.append(tr("and the program that read it does not come in the image: it was put there afterwards"))
    return {"sev": "high" if drift else "med", "kind": "kube_token_read", "set": TOKENS, "item": item,
            "detail": tr("the service token of {pod} was read by {program}, which had never done it ({where})",
                         pod=owner.partition(":")[2], program=prog or "?", where=where),
            "why": "; ".join(why),
            "target": {"pod": owner, "pod_uid": ev["pod"], "pid": ev.get("pid"), "start": ev.get("start"), "exe": ev.get("exe") or "",
                       "container": containers.identify(ev.get("cgroup") or "") or {}},
            "fp_key": f"kube_token_read|{item}"}


# ── quién habla con la API y con el kubelet ─────────────────────────────────
def api_address(rows: list[dict]) -> tuple[set[str], int | None]:
    """(direcciones de la API, su puerto si no es el 443), de la configuración del kubelet y del entorno de un contenedor."""
    import ipaddress
    addrs, port = set(), None
    for path in KUBECONFIGS:
        m = re.search(r"^\s*server:\s*[\"']?https://(\[[0-9a-fA-F:]+\]|[^\s:/\"']+)(?::(\d+))?", _text(path), re.M)
        if not m:
            continue
        port = int(m.group(2) or 443)
        try:
            ip = ipaddress.ip_address(m.group(1).strip("[]"))
            if not ip.is_loopback:
                addrs.add(str(ip))
        except ValueError:
            pass
        break
    for d in rows[:64]:
        env = containers._read(f"{PROC}/{d['pid']}/environ") or ""
        m = re.search(r"(?:^|\0)KUBERNETES_SERVICE_HOST=([^\0]+)", env)
        if m:
            try:
                addrs.add(str(ipaddress.ip_address(m.group(1))))
                break
            except ValueError:
                continue
    return addrs, None if port == 443 else port


def _net(ip: str) -> str:
    import ipaddress
    a = ipaddress.ip_address(ip)
    return str(ipaddress.ip_network(f"{ip}/{24 if a.version == 4 else 64}", strict=False))


def talkers(flows: list[dict], addrs: set[str], port: int | None, own: set[str]) -> dict[tuple[str, str], int]:
    """{(origen, «api» | «kubelet»): flujos}."""
    out: collections.Counter = collections.Counter()
    for f in flows:
        if f.get("proto") != "tcp" or f["src"] in own:
            continue
        ports = {f.get("dport"), f.get("rsport")}
        if ports & set(KUBELET_PORTS):
            out[(f["src"], "kubelet")] += 1
        elif {f.get("dst"), f.get("rsrc")} & addrs or port in ports:
            out[(f["src"], "api")] += 1
    return dict(out)


def judge_clients(seen: dict, known, learning: bool, boxes: _Boxes, fresh, waiting: set[str], now: float) -> tuple[list[dict], set[str]]:
    from arx.modules import netcover
    out, learn = [], set()
    for (src, what), _n in sorted(seen.items()):
        name = netcover.image_of(src)
        if not name and what == "api":
            continue
        inside = bool(name)
        try:
            key = _clean(name if name and name.startswith("pod:") else f"image:{name}") if name else f"net:{_net(src)}"
        except ValueError:
            continue
        item = f"{key}|{what}"
        if item in known or item in learn:
            continue
        summary = containers.by_ip(src) or {}
        cid = str(summary.get("id") or "")
        repo = containers.repository(summary.get("image") or "")
        row = (boxes.rows.get(cid) or [{}])[0]
        first = not any(i.startswith(f"{key}|") for i in known) and boxes.starting(cid) and repo not in waiting
        if learning or inside and (first or repo and fresh(repo, row.get("image"))):
            learn.add(item)
            continue
        if not _tell(item, now):
            continue
        label = key.partition(":")[2]
        if what == "api":
            detail = tr("{who} talks to the Kubernetes API, which it had never done", who=label)
            why = tr("with the token of its pod, what runs there can read or change what its role allows; if the application now needs it, accept it")
        elif inside:
            detail = tr("{who} connects to a kubelet, which it had never done", who=label)
            why = tr("the kubelet runs commands in the pods of its node: only the API and the monitoring need to talk to it")
        else:
            detail = tr("connections to the kubelet from a network that had never made them: {net}", net=label)
            why = tr("only the API and the monitoring need to talk to the kubelet; a new control plane node is the usual reason")
        out.append({"sev": "med" if inside else "info", "kind": "kube_api_client", "set": CLIENTS, "item": item, "detail": detail,
                    "why": why, "target": {"src": src, "to": what, "pod": key, "container_id": cid}, "fp_key": f"kube_api_client|{item}"})
    return out, learn


# ── cómo está puesto el kubelet ─────────────────────────────────────────────
def _yaml(text: str) -> dict[str, str]:
    """{«authentication.anonymous.enabled»: «true»}: solo claves anidadas por su sangría, que es lo que escribe kubeadm."""
    out, path = {}, []
    for line in textlines(text):
        m = re.match(r"^( *)([A-Za-z0-9_-]+):(?:\s+(.*?))?\s*(?:#.*)?$", line)
        if not m:
            continue
        depth = len(m.group(1))
        path = [p for p in path if p[0] < depth] + [(depth, m.group(2))]
        if m.group(3):
            out[".".join(k for _d, k in path)] = m.group(3).strip("\"'")
    return out


def _flat(d, prefix: str = "") -> dict[str, str]:
    out: dict[str, str] = {}
    for k, v in d.items() if isinstance(d, dict) else ():
        if isinstance(v, dict):
            out.update(_flat(v, f"{prefix}{k}."))
        else:
            out[prefix + str(k)] = str(v).lower() if isinstance(v, bool) else str(v)
    return out


_KUBELET_ARG = re.compile(r"--kubelet-arg[\"']?[=\s\\]+[\"']?([\w-]+=[^\s\"']*)")


def _kubelet_args(argv: list[str]) -> str:
    """Una por línea, las opciones del kubelet de una distribución de un solo binario: en los mismos ficheros están las de la
    API, que se llaman igual. En orden: si se repite una, vale la última."""
    out = []
    for path in _bundle_paths():
        text = _text(path)
        if path == KUBELET_ARGS:
            out += textlines(text)
        elif path.endswith(".yaml"):
            inside = False
            for line in textlines(text):
                if line.lstrip().startswith("#"):
                    continue
                m = re.match(r"^([\w-]+)\+?:\s*(.*)$", line)
                if m:
                    inside, line = m.group(1) == "kubelet-arg", m.group(2)
                if inside:
                    out += re.findall(r"[\w-]+=[^\s\"',\]]*", line.partition(" #")[0])
        else:
            out += _KUBELET_ARG.findall(text)
    return "\n".join(out + _KUBELET_ARG.findall("\n".join(argv)))


def _settings(argv: list[str], bundle: str) -> dict[str, str]:
    """Lo que manda en ese kubelet. `bundle`: sus opciones que no están en la línea de órdenes, una por línea."""
    flags = "\n".join(argv) + "\n" + bundle

    def flag(name: str) -> str | None:
        got = re.findall(rf"^\s*(?:--?)?{name}(?:=|\s+(?!-))[\"']?([^\s\"']+)", flags, re.M)
        return got[-1] if got else None
    path = flag("config") if os.path.basename((argv or [""])[0].split(" ")[0]) != "k3s" else None    # ahí, el suyo
    got: dict[str, str] = {}
    for p in (path,) if path and path.startswith("/") else KUBELET_CONFIGS:
        text = _text(p)
        if text.lstrip().startswith("{"):
            try:
                got = _flat(json.loads(text))
            except ValueError:
                pass
        elif text:
            got = _yaml(text)
        if got:
            break
    for name, key in (("anonymous-auth", "authentication.anonymous.enabled"), ("authorization-mode", "authorization.mode"),
                      ("read-only-port", "readOnlyPort")):
        if value := flag(name):
            got[key] = value   # la línea de órdenes manda sobre el fichero
    return got


def posture(got: dict[str, str], known) -> list[dict]:
    anyone = got.get("authentication.anonymous.enabled") == "true"
    allowed = got.get("authorization.mode") == "AlwaysAllow"
    out = []
    if allowed:
        out.append(("always-allow+anonymous" if anyone else "always-allow", "high" if anyone else "med",
                    tr("the kubelet of this node obeys whoever reaches its port 10250, without asking who it is") if anyone else
                    tr("the kubelet of this node lets anyone with a certificate of the cluster run commands in its pods"),
                    tr("set authorization.mode: Webhook and authentication.anonymous.enabled: false in the kubelet configuration, and restart it")))
    if got.get("readOnlyPort", "0") not in ("0", ""):
        out.append(("read-only-port", "med", tr("the kubelet of this node tells its pods and their environment on port {port}, without a password",
                                                port=_clean(got["readOnlyPort"])),
                    tr("set readOnlyPort: 0 in the kubelet configuration, and restart it")))
    return [{"sev": sev, "kind": "kube_kubelet_open", "set": POSTURE, "item": item, "detail": detail, "why": why, "target": {},
             "fp_key": f"kube_kubelet_open|{item}"} for item, sev, detail, why in out if item not in known]


# ── el registro de auditoría de la API ──────────────────────────────────────
def _option(argv: list[str], name: str) -> str | None:
    for i, a in enumerate(argv):
        if a in (f"--{name}", f"-{name}") and i + 1 < len(argv):
            return argv[i + 1]
        if a.startswith((f"--{name}=", f"-{name}=")):
            return a.partition("=")[2]
    return None


def _bundle_paths() -> list[str]:
    paths = list(BUNDLE_TEXTS)
    try:
        paths[1:1] = [os.path.join(BUNDLE_DIR, n) for n in sorted(os.listdir(BUNDLE_DIR))[:32] if n.endswith(".yaml")]
    except OSError:
        pass
    return paths


def _bundle() -> str:
    return "\n".join(t for p in _bundle_paths() if (t := _text(p)))


def processes() -> dict[str, tuple[int, list[str]]]:
    """{«api» | «kubelet»: (pid, línea de órdenes)} de este nodo; un binario que hace de todo cuenta como los dos."""
    from arx.modules import proctable
    out: dict[str, tuple[int, list[str]]] = {}
    for pid in proctable.pids():
        name = os.path.basename((proctable.exe_link(pid) or "").removesuffix(" (deleted)"))
        if name not in KUBELETS and name != "kube-apiserver":
            continue
        argv = containers._cmdline(pid)
        words = " ".join(argv).split()
        if name == "kube-apiserver" or name == "kubelite" or name == "k3s" and "server" in words[1:3]:
            out.setdefault("api", (pid, argv))
        if name == "kubelet" or name in ("k3s", "kubelite") and set(words[1:3]) & {"server", "agent"} or name == "kubelite":
            out.setdefault("kubelet", (pid, argv))
    return out


def audit_log(argv: list[str], bundle: str) -> str | None:
    """Dónde escribe la API su registro; None si no lo hace (sin una política no escribe nada)."""
    got = {}
    for flag in ("audit-log-path", "audit-policy-file"):
        m = re.search(rf"{flag}[=\s]\s*([^\s\"']+)", bundle)
        got[flag] = _option(argv, flag) or (m.group(1) if m else None)
    path = got["audit-log-path"]
    return path if path and path.startswith("/") and got["audit-policy-file"] else None


_WANTED = re.compile(rb'"resource":\s*"(?:roles|clusterroles|rolebindings|clusterrolebindings|jobs|cronjobs)"'
                     rb'|"subresource":\s*"(?:exec|attach|portforward)"')
_RBAC = frozenset({"roles", "clusterroles", "rolebindings", "clusterrolebindings"})
_OWN = re.compile(r"^system:(?:apiserver|kube-controller-manager|serviceaccount:kube-system:[a-z0-9-]+-controller)$")
# lo que k3s vuelve a aplicar de sí mismo, desde el propio nodo, cada vez que arranca o cambia de versión: se anota sin alarma
_K3S = ("system:k3s-supervisor", ("127.0.0.1", "::1"), re.compile(
    r"^(?:cluster)?role(?:binding)? (?:kube-system/)?(?:(?:system:)?k3s-[a-z0-9-]+|clustercidrs-node|kube-apiserver-kubelet-admin|helm-kube-system-[a-z0-9-]+)$"))


_TURNED = re.compile(r"-(\d{4}-\d\d-\d\dT\d\d-\d\d-\d\d)(\.\d+)?")


def _follow(path: str) -> list[bytes]:
    """Lo escrito desde la última vez; la primera, nada (empieza por el final). Si el registro ha rotado, antes acaba el
    apartado, que está en el mismo directorio con el mismo número de fichero, y lee los que se apartaron después de él."""
    st = config.state_dir() / STATE
    old = config.read_json(st, {})
    fd = fusefence.safe_open(path, os.O_RDONLY | os.O_NONBLOCK, follow=True)
    if fd is None:
        return []
    left, out, now = AUDIT_MAX, [], time.time()
    info = os.fstat(fd)
    ino, off = old.get("ino"), int(old.get("off") or 0)
    try:
        if ino is None:
            off = info.st_size
        elif ino != info.st_ino:
            for part, number, at in _apart(path, ino, off, info.st_ino, old.get("at")):
                lines, moved, done = _rotated(part, at, left)
                out += lines
                left -= moved - at
                if not done or left <= 0:       # lo demás, en el siguiente
                    config.write_json(st, {"ino": number, "off": moved, "at": _turned(os.path.basename(part), now)})
                    return out
            off = 0
        elif off > info.st_size:
            off = 0
        lines, off = _read_lines(fd, off, max(left, 1 << 16))
        out += lines
    finally:
        os.close(fd)
    if (info.st_ino, off) != (old.get("ino"), old.get("off")):
        config.write_json(st, {"ino": info.st_ino, "off": off, "at": now})
    return out


def _turned(name: str, mtime: float) -> float:
    """Cuándo se apartó ese fichero: lo dice su nombre (la API lo escribe en UTC); si no, su fecha."""
    m = _TURNED.search(name)
    try:
        return calendar.timegm(time.strptime(m.group(1), "%Y-%m-%dT%H-%M-%S")) + float(m.group(2) or 0) if m else mtime
    except ValueError:
        return mtime


def _apart(path: str, ino: int, off: int, current: int, at: float | None) -> list[tuple[str, int, int]]:
    """[(fichero apartado, su número, desde dónde)], del más antiguo al último: el que se estaba leyendo y los posteriores.
    Comprimido es otro fichero, con otro número: entonces el que se leía es el primero que se apartó después de `at`, la
    última vez que se avanzó en él."""
    folder, name = os.path.split(path)
    stem, ext = os.path.splitext(name)
    later = re.compile(rf"(?:{re.escape(stem)}-\d[\dT.:-]*{re.escape(ext)}|{re.escape(name)}[.-]\d+)(?:\.gz)?")
    try:
        names = sorted(os.listdir(folder), reverse=True)[:256]
    except OSError:
        return []
    seen, mine = [], None
    for n in names:
        s = fusefence.safe_stat(os.path.join(folder, n), follow=False)
        if s is None or not stat.S_ISREG(s.st_mode) or s.st_ino == current:
            continue
        if s.st_ino == ino:
            mine = (s.st_mtime_ns, n, ino)
        elif later.fullmatch(n):
            seen.append((s.st_mtime_ns, n, s.st_ino))
    if mine is None:
        after = sorted((_turned(n, t / 1e9), n, i) for t, n, i in seen)
        after = [(n, i) for t, n, i in after if at is not None and t >= at]     # sin `at` no se sabe cuáles se habían leído ya
        return [(os.path.join(folder, n), i, 0 if k else off) for k, (n, i) in enumerate(after)]
    return [(os.path.join(folder, n), i, off if i == ino else 0) for _t, n, i in sorted([mine, *(x for x in seen if x > mine)])]


def _rotated(path: str, off: int, left: int) -> tuple[list[bytes], int, bool]:
    fd = fusefence.safe_open(path, os.O_RDONLY | os.O_NONBLOCK, follow=False)
    if fd is None:
        return [], off, True
    try:
        if path.endswith(".gz"):
            with os.fdopen(os.dup(fd), "rb") as raw, gzip.GzipFile(fileobj=raw) as z:
                lines, end = _read_lines(lambda n, pos: z.read(n) if z.seek(pos) == pos else b"", off, left)
            return lines, end, end - off < left
        lines, end = _read_lines(fd, off, left)
        return lines, end, end >= os.fstat(fd).st_size or end == off
    except (EOFError, zlib.error, gzip.BadGzipFile):      # a medio comprimir: en el siguiente
        return [], off, False
    finally:
        os.close(fd)


def _read_lines(src, off: int, limit: int) -> tuple[list[bytes], int]:
    """Las líneas enteras que interesan desde `off`, y hasta dónde se ha leído. `src`: un descriptor, o (cuánto, desde
    dónde) → bytes."""
    read = src if callable(src) else lambda n, pos: os.pread(src, n, pos)
    out, rest, end = [], b"", off
    while end - off < limit:
        block = read(1 << 20, end + len(rest))
        if not block:
            break
        whole, nl, tail = (rest + block).rpartition(b"\n")
        if not nl:
            rest = tail
            if len(rest) > 4 << 20:   # una línea sin fin no es un aviso
                end, rest = end + len(rest), b""
            continue
        out += [ln for ln in whole.split(b"\n") if _WANTED.search(ln)]
        end, rest = end + len(whole) + 1, tail
    return out, end


def change_of(line: bytes) -> dict | None:
    """{class, user, verb, what, admin} de una línea de auditoría que llegó a hacerse; None si no interesa."""
    try:
        e = json.loads(line)
        ref, user = e["objectRef"], str(e["user"]["username"])
        code = int((e.get("responseStatus") or {}).get("code") or 0)
    except (ValueError, KeyError, TypeError, AttributeError):
        return None
    if not isinstance(ref, dict) or e.get("stage") not in ("ResponseStarted", "ResponseComplete") or not (200 <= code < 300 or code == 101):
        return None
    if _OWN.match(user) or e.get("auditID") in _audit_ids:
        return None
    res, sub, verb = str(ref.get("resource")), ref.get("subresource"), str(e.get("verb"))
    if res in _RBAC and not sub and verb in ("create", "update", "patch"):
        kind = "rbac"
    elif res in ("jobs", "cronjobs") and not sub and verb == "create":
        kind = "jobs"
    elif res == "pods" and sub in ("exec", "attach", "portforward"):
        kind, res = "exec", str(sub)
    else:
        return None
    _audit_ids.append(e.get("auditID"))
    body = e.get("requestObject")
    role = body.get("roleRef") if isinstance(body, dict) else None
    ips = e.get("sourceIPs")
    return {"class": kind, "user": _clean(user), "verb": verb, "from": _clean(ips[0]) if isinstance(ips, list) and ips else "",
            "what": _clean(f"{res.removesuffix('s') if kind != 'exec' else res} {ref.get('namespace') + '/' if ref.get('namespace') else ''}"
                           f"{ref.get('name') or '*'}"),
            "admin": isinstance(role, dict) and role.get("name") == "cluster-admin",
            "untold": res.endswith("bindings") and not isinstance(role, dict)}       # la política no guarda qué rol da


_KINDS = {"rbac": "kube_rbac_change", "jobs": "kube_job_new", "exec": "kube_exec"}


def judge_changes(changes: list[dict], known, learning: bool) -> tuple[list[dict], set[str]]:
    groups: dict[tuple[str, str], list[dict]] = {}
    learn: set[str] = set()
    for c in changes:
        usual = f"{c['class']}|{c['user']}"
        robot = c["user"].startswith("system:serviceaccount:")
        c["item"] = usual if robot else f"{usual}|{c['what']}"
        if learning:
            learn |= {usual, c["item"]}
        elif c["item"] not in known:
            groups.setdefault((c["class"], c["user"]), []).append(c)
    out = []
    for (kind, user), rows in groups.items():
        items, whats = sorted({c["item"] for c in rows}), sorted({c["what"] for c in rows})
        nobody = user in ("system:anonymous", "system:unauthenticated")
        robot = user.startswith("system:serviceaccount:")
        admin = any(c["admin"] for c in rows)
        # de una persona: si ya consta algo suyo de la misma clase en ese espacio de nombres, otro nombre no es otra cosa
        near = {f"{kind}|{user}|{w.rpartition('/')[0]}/" if "/" in w else None for w in whats}
        usual = f"{kind}|{user}" in known or not robot and None not in near and all(any(k.startswith(n) for k in known) for n in near)
        own = user == _K3S[0] and not admin and all(c["from"] in _K3S[1] and _K3S[2].match(c["what"]) for c in rows)
        sev = "high" if nobody or admin and robot else "info" if own or kind != "rbac" and usual else "med"
        what = ", ".join(whats[:6]) + (f" (+{len(whats) - 6})" if len(whats) > 6 else "")
        origin = next((c["from"] for c in rows if c["from"]), "?")
        if kind == "rbac":
            detail = tr("{user} changed who can do what in the cluster: {what} (from {origin})", user=user, what=what, origin=origin)
            why = [tr("a role or a binding stays after whoever made it is gone; check that you know this one")]
            if any(c["untold"] for c in rows):
                why.append(tr("the audit log does not say which role it grants: with level Request for roles and bindings in its policy, it does"))
        elif kind == "jobs":
            detail = tr("{user} created jobs in the cluster: {what} (from {origin})", user=user, what=what, origin=origin)
            why = [tr("a job runs a container by itself, and a scheduled one does it again and again")]
        else:
            detail = tr("{user} entered pods of the cluster: {what} (from {origin})", user=user, what=what, origin=origin)
            why = [tr("a command inside a pod acts with everything that the pod has")]
        if nobody:
            why.append(tr("and the API accepted it from someone who did not say who it was"))
        elif robot:
            why.append(tr("it is the account of an application, and it had not done this while Arx was learning"))
        if admin:
            why.append(tr("what it grants is cluster-admin: everything"))
        out.append({"sev": sev, "kind": _KINDS[kind], "set": CHANGES, "item": " + ".join(items), "detail": detail, "why": "; ".join(why),
                    "target": {"user": user, "objects": whats[:32], "from": origin}, "fp_key": f"{_KINDS[kind]}|{'+'.join(items)}"})
    return out, learn


def audit(procs: dict, bundle: str, known, known_posture, learning: bool) -> tuple[list[dict], set[str]]:
    if "api" not in procs:
        return [], set()
    pid, argv = procs["api"]
    path = audit_log(argv, bundle)
    if path is None:
        if "audit" in known_posture:
            return [], set()
        return [{"sev": "info", "kind": "kube_audit_missing", "set": POSTURE, "item": "audit",
                 "detail": tr("the Kubernetes API of this node keeps no audit log, so roles, jobs and commands in pods cannot be followed"),
                 "why": tr("first write the policy file (level Metadata, and Request for roles and bindings) and create the folder of the log; if the API runs as a pod "
                           "(kubeadm), mount both in /etc/kubernetes/manifests/kube-apiserver.yaml, or it will not start; and then add "
                           "--audit-policy-file and --audit-log-path=/var/log/kubernetes/audit.log (in k3s, as kube-apiserver-arg in "
                           "/etc/rancher/k3s/config.yaml)"),
                 "target": {}, "fp_key": "kube_audit_missing|audit"}], set()
    return judge_changes([c for ln in _follow(f"{PROC}/{pid}/root{path}") if (c := change_of(ln))], known, learning)


# ── el barrido ──────────────────────────────────────────────────────────────
def _learning(base: dict) -> bool:
    from datetime import datetime, timedelta, timezone

    from arx.modules import baseline
    meta = base.get("meta") or {}
    since = baseline._parse(meta.get(SINCE))
    if not meta.get("sealed") or baseline.in_maturation(base) or since is None:
        return True
    return baseline._maturation_hwm(datetime.now(timezone.utc)) - since <= timedelta(days=baseline.COBRED_LEARN_DAYS)


def sweep(base: dict, sets: dict, fresh, now: float | None = None) -> tuple[list[dict], dict[str, set[str]]]:
    """(hallazgos, {conjunto: lo que se aprende})."""
    if not is_node():
        return [], {}
    from arx.modules import baseline, ctdump, newimage, recon, sensors
    now = time.time() if now is None else now
    if not (base.get("meta") or {}).get(SINCE):
        baseline.mark_cobred_since(SINCE)
    learning = _learning(base)
    waiting = newimage.waiting(base)
    rows = sensors.container_processes()
    boxes = _Boxes(rows)
    out: list[dict] = []
    learned: dict[str, set[str]] = {}

    def part(key: str, fn) -> None:
        try:
            found, learn = fn()
        except Exception as err:  # noqa: BLE001 - una parte rota no deja a las demás sin ver
            vitals.swallowed("kubenode.sweep", err)
            return
        out.extend(found)
        if learn:
            learned.setdefault(key, set()).update(learn)

    if _state["mode"] == "off":
        start()          # el kubelet se instaló después de arrancar Arx
    elif _state["mode"] == "on":
        mark(_state["libc"], _state["fd"])
    part(TOKENS, lambda: judge_tokens(sets.get(TOKENS) or {}, learning, boxes, fresh, waiting, now))

    def clients():
        if _state["flows_at"] is not None and 0 <= now - _state["flows_at"] < FLOWS_EVERY_S:
            return [], set()
        _state["flows_at"] = now
        addrs, port = api_address(rows)
        got = ctdump.flows(limit=50000, ports=(*KUBELET_PORTS, *((port,) if port else ())), addrs=sorted(addrs))
        return judge_clients(talkers(got, addrs, port, recon.local_ips()), sets.get(CLIENTS) or {}, learning, boxes, fresh, waiting, now)

    part(CLIENTS, clients)
    procs, bundle, held = processes(), _bundle(), sets.get(POSTURE) or {}
    if "kubelet" in procs:
        argv = procs["kubelet"][1]
        part(POSTURE, lambda: (posture(_settings(argv, _kubelet_args(argv)), held), set()))
    part(CHANGES, lambda: audit(procs, bundle, sets.get(CHANGES) or {}, held, learning))
    return out, learned
