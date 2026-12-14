"""Arx · ctrescape — contenedores que pueden escapar, que lo intentan o que ya lo hicieron (0.1.2, revisión 0.1.2, 06-H3).

Un contenedor es una caja solo si se le dejó serlo. Con `--privileged`, el espacio de pids del host, el socket de Docker
montado, la raíz, /proc o /sys del host dentro, o capacidades como CAP_SYS_ADMIN, salir es una orden (`nsenter -t 1
-m -u -i -n -p -- sh`, `docker -H unix:///var/run/docker.sock run -v /:/host …`, montar el disco del host). Hasta 0.1.1
Arx leía `Privileged` del config de Docker y no lo usaba (`containers.py`). Aquí, para todos los runtimes y sin hablar
con ninguno (sus sockets equivalen a root):

  1. `container_risky` (medio, una vez por contenedor): lo que se le concedió, leído del propio kernel en /proc del
     contenedor (capacidades efectivas, seccomp, AppArmor/SELinux, espacios de nombres compartidos con el host y
     montajes: raíz, /proc, /sys escribible y sockets de runtime del host) y, en Docker, de su HostConfig. Lo que ya
     corría mientras la base aprendía es del administrador (conjunto `container_risky`). Un drift DENTRO de un
     contenedor así sube a crítico (sensors.detect_container_drift): desde ahí, un binario soltado es un paso del
     escape.
  2. `container_breakout_tool` (alto): dentro de un contenedor se ejecuta nsenter, unshare, mount, chroot, capsh o un
     cliente de runtime (docker, crictl, ctr, nerdctl, podman, kubectl, runc). Lo ve el hilo de exec al instante.
  3. `container_escape` (crítico): un proceso del cgroup de un contenedor que vive en el espacio de montaje del host, o
     con la raíz del host: ya está fuera. Con `--enforce`, el contenedor se congela entero (como `docker pause`) y su
     programa queda como evidencia; en Kubernetes, sin red y el proceso suspendido (el kubelet mataría lo congelado).
     Lo que algún controlador hace por diseño (un driver CSI que monta con `nsenter -t 1 -m`) se aprende por imagen
     mientras la base madura (conjunto `container_escape`).
  4. `ctr_runtime_socket` (alto): un proceso de un contenedor conectado al socket del runtime del host (lo dice el
     núcleo: sock_diag de UNIX con el par de cada conexión aceptada por dockerd/containerd/crio/podman). Portainer,
     Traefik o watchtower lo hacen por diseño: se aprenden igual (conjunto `ctr_runtime_socket`).
"""
from __future__ import annotations

import collections
import os
import re
import socket
import struct
import threading
import time

from arx.modules import containers

PROC = "/proc"
# CAP_DAC_READ_SEARCH 2 (leer cualquier fichero del host: shocker), CAP_NET_ADMIN 12 no (VPN y CNI la usan),
# CAP_SYS_MODULE 16, CAP_SYS_RAWIO 17, CAP_SYS_PTRACE 19, CAP_SYS_ADMIN 21, CAP_PERFMON 38, CAP_BPF 39
DANGEROUS_CAPS = {2: "DAC_READ_SEARCH", 16: "SYS_MODULE", 17: "SYS_RAWIO", 19: "SYS_PTRACE", 21: "SYS_ADMIN",
                  38: "PERFMON", 39: "BPF"}
PRIVILEGED_MIN_CAPS = 38          # con casi todas las capacidades a la vez es --privileged (o lo mismo a mano)
RUNTIME_SOCKETS = frozenset({"docker.sock", "containerd.sock", "crio.sock", "podman.sock", "cri-dockerd.sock",
                             "dockershim.sock", "kubelet.sock", "buildkitd.sock"})
SENSITIVE_HOST_DIRS = ("/", "/etc", "/root", "/home", "/var/lib/docker", "/var/lib/containerd", "/var/lib/kubelet",
                       "/var/run", "/run", "/boot", "/dev", "/usr", "/lib/modules", "/var/log")
BREAKOUT_TOOLS = re.compile(r"^(?:nsenter|unshare|mount|chroot|capsh|pivot_root|switch_root|docker|dockerd|crictl|ctr|"
                            r"nerdctl|podman|kubectl|runc|crun|kubeadm|debugfs|insmod|modprobe|cdk|deepce\.sh)$")
CHECKS_PER_S = 200
EVENTS_MAX = 256
RISKY_CACHE_MAX = 512

_events: collections.deque = collections.deque(maxlen=EVENTS_MAX)
_budget = {"t": 0.0, "n": 0}
_risky_cache: dict[str, dict] = {}
_lock = threading.Lock()
_host: dict = {}


# ── lo que se lee del host una vez ───────────────────────────────────────────
def _ns(pid, name: str, proc: str = PROC) -> str | None:
    try:
        return os.readlink(f"{proc}/{pid}/ns/{name}")
    except OSError:
        return None


def host_ns(proc: str = PROC) -> dict:
    """Los espacios de nombres del init del host (el de nuestro espacio de pids) y su raíz."""
    if _host.get("proc") != proc:
        _host.clear()
        _host["proc"] = proc
        for name in ("mnt", "pid", "net", "ipc", "uts", "cgroup", "user"):
            _host[name] = _ns(1, name, proc)
        try:
            st = os.stat(f"{proc}/1/root/")
            _host["root"] = (st.st_dev, st.st_ino)
        except OSError:
            _host["root"] = None
        _host["devs"] = _host_devs(proc)
    return _host


def _host_devs(proc: str) -> dict:
    """{punto de montaje: major:minor} de lo que monta el host en /, /proc y /sys."""
    out = {}
    for line in _read(f"{proc}/1/mountinfo", 1 << 20).splitlines():
        f = line.split(" - ", 1)[0].split()
        if len(f) >= 5 and f[4] in ("/", "/proc", "/sys"):
            out.setdefault(f[4], f[2])
    return out


def _read(path: str, limit: int = 65536) -> str:
    try:
        with open(path, "rb") as fh:
            return fh.read(limit).decode("utf-8", "replace")
    except OSError:
        return ""


# ── 1 · lo que se le concedió ────────────────────────────────────────────────
def _caps(status: str) -> int | None:
    for line in status.splitlines():
        if line.startswith("CapEff:"):
            try:
                return int(line.split()[1], 16)
            except (ValueError, IndexError):
                return None
    return None


def _field(status: str, name: str) -> str | None:
    for line in status.splitlines():
        if line.startswith(name + ":"):
            return line.split(":", 1)[1].strip()
    return None


def _unescape(s: str) -> str:
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), s)


def grants(pid: int, proc: str = PROC, host: dict | None = None) -> list[str]:
    """Lo que hace peligroso al contenedor de `pid`, leído del kernel: una lista de motivos cortos y estables."""
    host = host or host_ns(proc)
    out: list[str] = []
    status = _read(f"{proc}/{pid}/status")
    caps = _caps(status)
    if caps is not None:
        if bin(caps).count("1") >= PRIVILEGED_MIN_CAPS:
            out.append("privileged")
        else:
            out += [f"cap:{name}" for bit, name in sorted(DANGEROUS_CAPS.items()) if caps >> bit & 1]
    if _field(status, "Seccomp") == "0":
        out.append("seccomp:unconfined")
    label = _read(f"{proc}/{pid}/attr/current", 512).strip("\0\n ")
    if label == "unconfined" and _read("/sys/module/apparmor/parameters/enabled", 8).strip() == "Y":
        out.append("apparmor:unconfined")
    elif ":spc_t:" in label or ":unconfined_t:" in label:
        out.append("selinux:unconfined")
    for name, why in (("pid", "pidns:host"), ("net", "netns:host"), ("ipc", "ipcns:host")):
        mine = _ns(pid, name, proc)
        if mine and host.get(name) and mine == host[name]:
            out.append(why)
    devs = host.get("devs") or {}
    for line in _read(f"{proc}/{pid}/mountinfo", 1 << 20).splitlines():
        head, _, tail = line.partition(" - ")
        f, t = head.split(), tail.split()
        if len(f) < 6 or not t:
            continue
        dev, root, mp, opts = f[2], _unescape(f[3]), _unescape(f[4]), f[5].split(",")
        if mp == "/":
            continue
        base = os.path.basename(root) or os.path.basename(mp)
        if base in RUNTIME_SOCKETS or os.path.basename(mp) in RUNTIME_SOCKETS:
            out.append(f"socket:{os.path.basename(mp) if os.path.basename(mp) in RUNTIME_SOCKETS else base}")
        elif t[0] == "proc" and dev == devs.get("/proc"):
            out.append("mount:host-proc")
        elif t[0] == "sysfs" and "rw" in opts:
            out.append("mount:sys-rw")
        elif dev == devs.get("/") and root in SENSITIVE_HOST_DIRS:
            out.append(f"mount:host{root if root != '/' else '-root'}{'' if 'rw' in opts else ':ro'}")
    return sorted(set(out))


def _docker_flags(box: dict) -> list[str]:
    """En Docker, lo que dice su HostConfig (más preciso que el kernel para `--privileged` y las opciones)."""
    import json
    if box.get("runtime") != "docker" or not re.fullmatch(r"[0-9a-f]{64}", str(box.get("id") or "")):
        return []
    try:
        c = json.loads(_read(os.path.join(containers.DOCKER_ROOT, box["id"], "hostconfig.json"),
                             containers.CONFIG_MAX_BYTES) or "{}")
    except ValueError:
        return []
    if not isinstance(c, dict):
        return []
    out = []
    if c.get("Privileged"):
        out.append("privileged")
    if str(c.get("PidMode") or "") == "host":
        out.append("pidns:host")
    if str(c.get("NetworkMode") or "") == "host":
        out.append("netns:host")
    for cap in c.get("CapAdd") or []:
        name = str(cap).upper().removeprefix("CAP_")
        if name in DANGEROUS_CAPS.values() or name == "ALL":
            out.append(f"cap:{name}")
    for opt in c.get("SecurityOpt") or []:
        o = str(opt).replace("=", ":")
        if o in ("apparmor:unconfined", "seccomp:unconfined", "label:disable"):
            out.append(o if o != "label:disable" else "selinux:unconfined")
    return out


def risky(pid: int, box: dict, proc: str = PROC) -> list[str]:
    """Los motivos de un contenedor (una vez por contenedor: lo concedido no cambia en su vida)."""
    cid = str(box.get("id") or "")
    hit = _risky_cache.get(cid)
    if hit is not None:
        return hit["why"]
    why = sorted(set(grants(pid, proc) + _docker_flags(box)))
    if len(_risky_cache) >= RISKY_CACHE_MAX:
        _risky_cache.pop(next(iter(_risky_cache)))
    _risky_cache[cid] = {"why": why, "pid": pid}
    return why


def escalate(sev: str, box: dict | None) -> str:
    """El drift dentro de un contenedor que puede escapar sube a crítico (se congela con --enforce)."""
    if not box or sev in ("crit", "info", "low"):
        return sev
    hit = _risky_cache.get(str(box.get("id") or ""))
    strong = {"privileged", "pidns:host", "cap:SYS_ADMIN", "cap:SYS_MODULE", "mount:host-root", "mount:host-proc"}
    if hit and (set(hit["why"]) & strong or any(w.startswith("socket:") for w in hit["why"])):
        return "crit"
    return sev


# ── 2 y 3 · al instante, desde el hilo de exec ───────────────────────────────
def escaped(pid: int, proc: str = PROC, host: dict | None = None) -> str | None:
    """¿Está fuera? «mnt» si comparte el espacio de montaje del host, «root» si su raíz es la del host."""
    host = host or host_ns(proc)
    mnt = _ns(pid, "mnt", proc)
    if mnt and host.get("mnt") and mnt == host["mnt"]:
        return "mnt"
    try:
        st = os.stat(f"{proc}/{pid}/root/")
        if host.get("root") and (st.st_dev, st.st_ino) == host["root"]:
            return "root"
    except OSError:
        return None
    return None


def on_exec(pid: int, proc: str = PROC, now: float | None = None) -> dict | None:
    """Para el hilo de exec: un exec dentro de un contenedor que es una herramienta de escape, o de un proceso que ya
    está fuera. Acotado por segundo; nada aquí actúa (lo juzga el barrido)."""
    now = time.monotonic() if now is None else now
    if now - _budget["t"] >= 1.0:
        _budget.update(t=now, n=0)
    if _budget["n"] >= CHECKS_PER_S:
        return None
    _budget["n"] += 1
    box = containers.identify(_read(f"{proc}/{pid}/cgroup"))
    if not box or box.get("runtime") in containers.SYSTEM_CONTAINERS:
        return None
    box = containers.verify(pid, box, proc)
    if not box:
        return None
    try:
        exe = os.readlink(f"{proc}/{pid}/exe").removesuffix(" (deleted)")
    except OSError:
        return None
    out = escaped(pid, proc)
    tool = BREAKOUT_TOOLS.match(os.path.basename(exe))
    if not out and not tool:
        return None
    argv = [a for a in _read(f"{proc}/{pid}/cmdline", 4096).split("\0") if a][:16]
    ev = {"pid": pid, "exe": exe, "argv": argv, "box": box, "escaped": out, "tool": bool(tool), "at": time.time()}
    try:
        from arx.modules import execwatch
        st = execwatch._stat(pid)
        if st:
            ev["start"] = st[1]
    except Exception:  # noqa: BLE001
        pass
    _events.append(ev)
    return ev


def drain() -> list[dict]:
    out = []
    while _events:
        out.append(_events.popleft())
    return out


# ── 4 · el socket del runtime ────────────────────────────────────────────────
NETLINK_SOCK_DIAG = 4
SOCK_DIAG_BY_FAMILY = 20
UDIAG_SHOW_NAME, UDIAG_SHOW_PEER = 0x1, 0x4
UNIX_DIAG_NAME, UNIX_DIAG_PEER = 0, 2
TCP_ESTABLISHED = 1


def unix_peers(dump=None) -> dict[int, tuple[str, int]]:
    """{inodo del cliente: (nombre del socket del runtime, inodo del lado del servidor)} de las conexiones aceptadas
    por un socket de runtime en el espacio de red de Arx (el del host). Por sock_diag: el núcleo dice el par."""
    data = dump() if dump else _unix_dump()
    out: dict[int, tuple[str, int]] = {}
    off = 0
    while off + 16 <= len(data):
        length, mtype = struct.unpack_from("=IH", data, off)
        if length < 16 or off + length > len(data):
            break
        if mtype == SOCK_DIAG_BY_FAMILY and length >= 16 + 16:
            _fam, _typ, state, _pad, ino = struct.unpack_from("=BBBBI", data, off + 16)
            name, peer, a = None, None, off + 32
            while a + 4 <= off + length:
                alen, atype = struct.unpack_from("=HH", data, a)
                if alen < 4:
                    break
                body = data[a + 4:a + alen]
                if atype == UNIX_DIAG_NAME:
                    name = body.split(b"\0", 1)[0].decode("utf-8", "replace") if body[:1] != b"\0" else None
                elif atype == UNIX_DIAG_PEER and len(body) >= 4:
                    peer = struct.unpack("=I", body[:4])[0]
                a += (alen + 3) & ~3
            if state == TCP_ESTABLISHED and name and peer and os.path.basename(name) in RUNTIME_SOCKETS:
                out[peer] = (os.path.basename(name), ino)
        off += (length + 3) & ~3
    return out


def _unix_dump() -> bytes:
    req = struct.pack("=BBHIIIII", socket.AF_UNIX, 0, 0, 1 << TCP_ESTABLISHED, 0,
                      UDIAG_SHOW_NAME | UDIAG_SHOW_PEER, 0xFFFFFFFF, 0xFFFFFFFF)
    msg = struct.pack("=IHHII", 16 + len(req), SOCK_DIAG_BY_FAMILY, 0x1 | 0x300, 1, 0) + req
    chunks = []
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_SOCK_DIAG) as s:
        s.settimeout(2.0)
        s.send(msg)
        for _ in range(256):
            data = s.recv(1 << 16)
            chunks.append(data)
            if not data or struct.unpack_from("=H", data, 4)[0] in (2, 3):   # error o fin
                break
            if any(struct.unpack_from("=H", data, o + 4)[0] == 3 for o in _offsets(data)):
                break
    return b"".join(chunks)


def _offsets(data: bytes):
    off = 0
    while off + 16 <= len(data):
        length = struct.unpack_from("=I", data, off)[0]
        if length < 16:
            return
        yield off
        off += (length + 3) & ~3


def _socket_inodes(pid: int, proc: str = PROC) -> set[int]:
    out = set()
    try:
        for fd in os.listdir(f"{proc}/{pid}/fd")[:4096]:
            try:
                link = os.readlink(f"{proc}/{pid}/fd/{fd}")
            except OSError:
                continue
            if link.startswith("socket:["):
                out.add(int(link[8:-1]))
    except (OSError, ValueError):
        pass
    return out


# ── el barrido ───────────────────────────────────────────────────────────────
def _image(d: dict) -> str:
    return str(d.get("image") or f"{(d.get('box') or {}).get('runtime')}:{str((d.get('box') or {}).get('id'))[:12]}")


def sweep(learning: bool, sets: dict, proc: str = PROC, procs=None, peers=None) -> tuple[list[dict], dict]:
    """(hallazgos, {conjunto: imágenes que se aprenden}). `procs`: sensors.container_processes()."""
    from arx.i18n import tr
    if procs is None:
        from arx.modules import sensors
        procs = sensors.container_processes(proc)
    known_risky = set(sets.get("container_risky") or ())
    known_escape = set(sets.get("container_escape") or ())
    known_sock = set(sets.get("ctr_runtime_socket") or ())
    learn: dict[str, list[str]] = {"container_risky": [], "container_escape": [], "ctr_runtime_socket": []}
    out: list[dict] = []
    host = host_ns(proc)
    by_box: dict[str, dict] = {}
    for d in procs:
        by_box.setdefault(str(d["box"].get("id")), d)
    # 1 · riesgo, una vez por contenedor
    for cid, d in by_box.items():
        why = risky(d["pid"], d["box"], proc)
        image = _image(d)
        if not why or image in known_risky:
            continue
        if learning:
            learn["container_risky"].append(image)
            continue
        out.append({
            "sev": "med", "kind": "container_risky", "set": "container_risky", "item": image,
            "detail": tr("container {cid} ({image}) can reach the host: {why}", cid=cid[:12], image=image,
                         why=", ".join(why)),
            "why": tr("privileged, sharing the host's processes, with the runtime's socket or the host's disk inside: "
                      "one command takes an intruder from the container to the host. If it was deployed like this on "
                      "purpose: arx accept"),
            "target": {"container": d["box"], "image": image, "grants": why},
            "fp_key": f"container_risky|{cid[:12]}|{','.join(why)}"})
    # 2 y 3 · lo que vio el hilo de exec, y lo que ya está fuera en este barrido
    seen_escape: set = set()
    candidates = list(drain())
    for d in procs:
        where = escaped(d["pid"], proc, host)
        if where:
            candidates.append({"pid": d["pid"], "exe": d.get("exe"), "box": d["box"], "escaped": where,
                               "tool": False, "image": d.get("image"), "start": d.get("start")})
    for ev in candidates:
        box = ev["box"]
        image = ev.get("image") or _image({"box": box, "image": (by_box.get(str(box.get("id"))) or {}).get("image")})
        if ev.get("escaped"):
            key = (str(box.get("id")), ev.get("exe"))
            if key in seen_escape or image in known_escape:
                continue
            seen_escape.add(key)
            if learning:
                learn["container_escape"].append(image)
                continue
            out.append({
                "sev": "crit", "kind": "container_escape", "set": "container_escape", "item": image,
                "detail": tr("a process of container {cid} ({image}) is outside it, in the host's {what}: {exe} "
                             "(pid {pid})", cid=str(box.get("id"))[:12], image=image,
                             what=tr("mount namespace") if ev["escaped"] == "mnt" else tr("root directory"),
                             exe=ev.get("exe"), pid=ev.get("pid")),
                "why": tr("from there it sees and changes the host's files as the host: a container escape (nsenter, "
                          "a mounted host disk, a runtime socket). With --enforce the container is frozen whole"),
                "target": {"exe": ev.get("exe"), "pids": [ev["pid"]], "container": box, "image": image,
                           "cgroup": box.get("cgroup"), "escaped": ev["escaped"],
                           **({"births": {str(ev["pid"]): ev["start"]}} if ev.get("start") else {})},
                "fp_key": f"container_escape|{str(box.get('id'))[:12]}|{ev.get('exe')}"})
        elif ev.get("tool") and image not in known_escape:
            if learning:
                learn["container_escape"].append(image)
                continue
            out.append({
                "sev": "high", "kind": "container_breakout_tool", "set": "container_escape", "item": image,
                "detail": tr("inside container {cid} ({image}) someone ran {exe}: {argv}", cid=str(box.get("id"))[:12],
                             image=image, exe=os.path.basename(str(ev.get("exe"))),
                             argv=" ".join(ev.get("argv") or [])[:160]),
                "why": tr("namespace tools, mount, chroot or a container runtime client inside a container are the "
                          "steps of an escape to the host; an application does not need them. If this image does it "
                          "by design: arx accept"),
                "target": {"exe": ev.get("exe"), "pids": [ev["pid"]], "container": box, "image": image},
                "fp_key": f"container_breakout_tool|{str(box.get('id'))[:12]}|{os.path.basename(str(ev.get('exe')))}"})
    # 4 · el socket del runtime, solo en los contenedores que lo tienen montado
    with_socket = {cid: d for cid, d in by_box.items()
                   if any(w.startswith("socket:") for w in (_risky_cache.get(cid) or {}).get("why", []))}
    if with_socket:
        try:
            pairs = unix_peers(peers)
        except OSError:
            pairs = {}
        if pairs:
            for d in procs:
                cid = str(d["box"].get("id"))
                if cid not in with_socket:
                    continue
                hit = _socket_inodes(d["pid"], proc) & set(pairs)
                image = _image(d)
                if not hit or image in known_sock:
                    continue
                if learning:
                    learn["ctr_runtime_socket"].append(image)
                    continue
                sock = pairs[min(hit)][0]
                out.append({
                    "sev": "high", "kind": "ctr_runtime_socket", "set": "ctr_runtime_socket", "item": image,
                    "detail": tr("{exe} in container {cid} ({image}) is talking to the host's {sock}", exe=d.get("exe"),
                                 cid=cid[:12], image=image, sock=sock),
                    "why": tr("whoever talks to the container runtime's socket can start a privileged container with "
                              "the host's disk inside: it is root on the host. Some tools do it by design (Portainer, "
                              "Traefik): if this one is yours, arx accept"),
                    "target": {"exe": d.get("exe"), "pids": [d["pid"]], "container": d["box"], "image": image,
                               "socket": sock},
                    "fp_key": f"ctr_runtime_socket|{cid[:12]}|{d.get('exe')}"})
                with_socket.pop(cid, None)
    return out, {k: sorted(set(v)) for k, v in learn.items() if v}
