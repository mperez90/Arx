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

from arx.modules import containers, fusefence
from arx.textio import textlines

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
        _host["mounts"] = _host_mounts(proc)
    return _host


def _host_mounts(proc: str) -> list[tuple[str, str, str]]:
    """(major:minor, raíz dentro del sistema de ficheros, punto de montaje) de cada montaje del host (S10: /var en
    otra partición; el /run del host, que es un tmpfs)."""
    out = []
    for line in textlines(_read(f"{proc}/1/mountinfo", 1 << 20)):
        f = line.split(" - ", 1)[0].split()
        if len(f) >= 5:
            out.append((f[2], _unescape(f[3]), _unescape(f[4])))
    return out


def host_path(dev: str, root: str, mounts: list) -> str | None:
    """La ruta en el host de lo que un contenedor monta (su dispositivo y su raíz), por los montajes del host."""
    best = None
    for hdev, hroot, hmp in mounts or ():
        if hdev != dev:
            continue
        if root == hroot or root.startswith(hroot.rstrip("/") + "/"):
            if best is None or len(hroot) > len(best[0]):
                best = (hroot, hmp)
    if best is None:
        return None
    rest = root[len(best[0].rstrip("/")):] if best[0] != "/" else root
    return (best[1].rstrip("/") + "/" + rest.lstrip("/")).rstrip("/") or "/"


_sockets: dict = {"at": 0.0, "paths": frozenset()}
RUNTIME_DAEMONS = re.compile(r"^(?:dockerd|containerd|crio|podman|cri-dockerd|buildkitd|kubelet|k3s(?:-server|-agent)?|"
                             r"rke2|containerd-stargz-grpc)$")


def runtime_socket_paths(proc: str = PROC, now: float | None = None) -> frozenset:
    """Las rutas de los sockets en los que escucha un runtime (S10: un dockerd con `-H unix:///srv/api.sock` no se
    llama docker.sock). Por sock_diag (los que escuchan) y los descriptores de los demonios; cada 10 min."""
    now = time.monotonic() if now is None else now
    if now - _sockets["at"] < 600 and _sockets["at"]:
        return _sockets["paths"]
    _sockets["at"] = now
    paths: set[str] = set()
    try:
        listening = _unix_listening()
        if listening:
            for name in os.listdir(proc):
                if name.isdigit() and RUNTIME_DAEMONS.match(_read(f"{proc}/{name}/comm", 64).strip()):
                    for ino in _socket_inodes(int(name), proc):
                        if ino in listening:
                            paths.add(listening[ino])
    except OSError:
        pass
    _sockets["paths"] = frozenset(paths)
    return _sockets["paths"]


def _unix_listening(dump=None) -> dict[int, str]:
    """{inodo: ruta} de los sockets UNIX con nombre que escuchan."""
    data = dump() if dump else _unix_dump(state=10)
    out: dict[int, str] = {}
    for off in _offsets(data):
        length, mtype = struct.unpack_from("=IH", data, off)
        if mtype != SOCK_DIAG_BY_FAMILY or length < 32:
            continue
        ino = struct.unpack_from("=I", data, off + 20)[0]
        a = off + 32
        while a + 4 <= off + length:
            alen, atype = struct.unpack_from("=HH", data, a)
            if alen < 4:
                break
            body = data[a + 4:a + alen]
            if atype == UNIX_DIAG_NAME and body[:1] not in (b"", b"\0"):
                out[ino] = body.split(b"\0", 1)[0].decode("utf-8", "replace")
            a += (alen + 3) & ~3
    return out


def _host_devs(proc: str) -> dict:
    """{punto de montaje: major:minor} de lo que monta el host en /, /proc y /sys."""
    out = {}
    for line in textlines(_read(f"{proc}/1/mountinfo", 1 << 20)):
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
    for line in textlines(status):
        if line.startswith("CapEff:"):
            try:
                return int(line.split()[1], 16)
            except (ValueError, IndexError):
                return None
    return None


def _field(status: str, name: str) -> str | None:
    for line in textlines(status):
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
    mounts = host.get("mounts") or []
    try:
        own_sockets = runtime_socket_paths(proc)
    except Exception:  # noqa: BLE001
        own_sockets = frozenset()
    for line in textlines(_read(f"{proc}/{pid}/mountinfo", 1 << 20)):
        head, _, tail = line.partition(" - ")
        f, t = head.split(), tail.split()
        if len(f) < 6 or not t:
            continue
        dev, root, mp, opts = f[2], _unescape(f[3]), _unescape(f[4]), f[5].split(",")
        if mp == "/":
            continue
        base = os.path.basename(root) or os.path.basename(mp)
        where = host_path(dev, root, mounts) if t[0] not in ("proc", "sysfs", "cgroup", "cgroup2") else None
        if base in RUNTIME_SOCKETS or os.path.basename(mp) in RUNTIME_SOCKETS:
            out.append(f"socket:{os.path.basename(mp) if os.path.basename(mp) in RUNTIME_SOCKETS else base}")
        elif where and where in own_sockets:   # S10: el socket de un runtime con otro nombre
            out.append(f"socket:{os.path.basename(where)}")
        elif t[0] == "proc" and dev == devs.get("/proc"):
            out.append("mount:host-proc")
        elif t[0] == "sysfs" and "rw" in opts:
            out.append("mount:sys-rw")
        elif where in ("/run", "/var/run"):   # S10: el /run del host (un tmpfs) con todos sus sockets
            out.append(f"mount:host-run{'' if 'rw' in opts else ':ro'}")
        elif (dev == devs.get("/") and root in SENSITIVE_HOST_DIRS) or (where and where in SENSITIVE_HOST_DIRS):
            what = root if dev == devs.get("/") and root in SENSITIVE_HOST_DIRS else where
            out.append(f"mount:host{what if what != '/' else '-root'}{'' if 'rw' in opts else ':ro'}")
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
    _risky_cache[cid] = {"why": why, "pid": pid, "image": box.get("image")}
    return why


def escalate(sev: str, box: dict | None, volume: str | None = None) -> str:
    """El drift dentro de un contenedor que puede escapar sube a crítico (se congela con --enforce). Revisión 0.1.2 (O3):
    no lo que corre desde un volumen (el workspace de un runner de CI con el socket montado: medio, como antes), ni en
    un contenedor que el administrador aceptó así (conjunto `container_risky`)."""
    if not box or sev in ("crit", "info", "low") or volume:
        return sev
    hit = _risky_cache.get(str(box.get("id") or ""))
    if not hit:
        return sev
    try:
        _item, names = keys({"box": box, "image": hit.get("image")})
    except Exception:  # noqa: BLE001
        names = set()
    if names & set(_state.get("accepted") or ()):
        return sev
    return "crit" if strong(hit["why"]) else sev


_STRONG = frozenset({"privileged", "pidns:host", "cap:SYS_ADMIN", "cap:SYS_MODULE", "mount:host-root", "mount:host-proc"})


def strong(why) -> bool:
    """¿Basta uno de esos motivos para actuar sobre el servidor con una sola orden?"""
    return any(w in _STRONG or w.startswith(("socket:", "mount:host-run")) for w in why)


# ── 2 y 3 · al instante, desde el hilo de exec ───────────────────────────────
def escaped(pid: int, proc: str = PROC, host: dict | None = None) -> str | None:
    """¿Está fuera? «mnt» si comparte el espacio de montaje del host, «root» si su raíz es la del host."""
    host = host or host_ns(proc)
    mnt = _ns(pid, "mnt", proc)
    if mnt and host.get("mnt") and mnt == host["mnt"]:
        return "mnt"
    try:
        st = fusefence.proc_stat(f"{proc}/{pid}/root")
        if host.get("root") and (st.st_dev, st.st_ino) == host["root"]:
            return "root"
    except OSError:
        return None
    return None


def _born_box(pid: int) -> str | None:
    try:
        from arx.modules import born
        return born.box_of(pid)
    except Exception:  # noqa: BLE001
        return None


# Revisión #12 (coordinado con L1-9): el linaje en el núcleo (kshield, BPF en el fork y el exec, en el gate) es la vía
# principal; este linaje por el conector de procesos es el respaldo donde aquel no carga (sin BTF, sin raw tracepoints,
# o sin el gate). Se pregunta al gate una vez por minuto.
KERNEL_LINEAGE_EVERY_S = 60
_kernel_lineage = {"at": -1e9, "on": False}


def kernel_lineage_active(now: float | None = None, refresh: bool = True) -> bool:
    """¿Tiene el gate el linaje del núcleo? `refresh=False` (el hilo de exec): lo último que dijo, sin preguntar (una
    pregunta al gate puede tardar y ese hilo no espera a nadie)."""
    now = time.monotonic() if now is None else now
    if not refresh or now - _kernel_lineage["at"] < KERNEL_LINEAGE_EVERY_S:
        return _kernel_lineage["on"]
    _kernel_lineage["at"] = now
    try:
        from arx.modules import selfprotect
        r = selfprotect.ask_gate({"op": "lineage"}, timeout=2.0) or {}
    except Exception:  # noqa: BLE001
        r = {}
    _kernel_lineage["on"] = bool(r.get("ok"))
    return _kernel_lineage["on"]


def _start_of(pid: int, proc: str = PROC) -> int | None:
    stat = _read(f"{proc}/{pid}/stat", 1024)
    try:
        return int(stat.rsplit(")", 1)[1].split()[19])
    except (IndexError, ValueError):
        return None


def lineage_escapes(proc: str = PROC, host: dict | None = None, boxed=None) -> list[dict]:
    """0.1.2 · lim-red (L2-12): procesos que NACIERON en un contenedor (born: el contenedor de nacimiento se hereda en
    cada fork) y viven en el espacio de pids Y en el de montaje del host. Ningún proceso del contenedor llega ahí sin
    setns (nsenter, o la llamada a mano): con un doble fork y fuera de su cgroup, ya no comparte nada más con él. La
    marca solo vale para ESE proceso (pid e inicio): un número reutilizado no hereda nada."""
    from arx.modules import born
    host = host or host_ns(proc)
    if not host.get("pid") or not host.get("mnt"):
        return []
    if boxed is None:
        boxed = born.boxed()
    out = []
    for pid in list(boxed)[:4096]:
        if _ns(pid, "pid", proc) != host["pid"] or _ns(pid, "mnt", proc) != host["mnt"]:
            continue
        try:
            exe = os.readlink(f"{proc}/{pid}/exe").removesuffix(" (deleted)")
        except OSError:
            continue
        if RUNTIME_HELPERS.match(os.path.basename(exe)):
            continue
        start = _start_of(pid, proc)
        box_id = born.birth_box(pid, start)
        if not box_id:
            continue
        left = containers.identify(_read(f"{proc}/{pid}/cgroup")) is None   # además, fuera de su cgroup
        out.append({"pid": pid, "exe": exe, "box": {"id": box_id}, "escaped": "lineage_born", "tool": False,
                    "start": start, "drift": left})
    return out


def _runtime_clone(pid: int, exe: str, proc: str, host: dict) -> bool:
    """¿Es la copia en memoria que runc hace de sí mismo al crear un contenedor o al entrar en él? Ya está en el cgroup
    del contenedor y aún no en su espacio de montaje. No basta su nombre: la lanza el propio runc, que está en el host y
    fuera de todo contenedor. Si sigue fuera pasados ESCAPE_MIN_AGE_S, lo ve el barrido como a cualquier otro."""
    if not _CLONE.match(exe):
        return False
    try:
        ppid = int(_field(_read(f"{proc}/{pid}/status"), "PPid") or 0)
        if ppid <= 1 or not OCI_RUNTIMES.match(os.path.basename(
                os.readlink(f"{proc}/{ppid}/exe").removesuffix(" (deleted)"))):
            return False
    except (OSError, ValueError):
        return False
    cg = _read(f"{proc}/{ppid}/cgroup")
    return bool(cg) and containers.identify(cg) is None and _born_box(ppid) is None and \
        bool(host.get("pid")) and _ns(ppid, "pid", proc) == host["pid"] and _ns(ppid, "mnt", proc) == host["mnt"]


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
    if not box:
        # 0.1.2 · lim-red (L2-12): ya fuera de su cgroup, pero nacido en un contenedor y en el pid y el montaje del host:
        # se anota al instante (su exec) para el barrido. Solo de respaldo (revisión #12): con el linaje del núcleo, no
        b = None if kernel_lineage_active(refresh=False) else _born_box(pid)
        for ev in lineage_escapes(proc, boxed={pid: b} if b else {}):
            ev["at"] = time.time()
            _events.append(ev)
            return ev
        return None
    if box.get("runtime") in containers.SYSTEM_CONTAINERS:
        return None
    box = containers.verify(pid, box, proc)
    if not box:
        return None
    try:
        exe = os.readlink(f"{proc}/{pid}/exe").removesuffix(" (deleted)")
    except OSError:
        return None
    host = host_ns(proc)
    out = escaped(pid, proc, host)
    if out and _runtime_clone(pid, exe, proc, host):
        return None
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


# ── 0.1.2 · lim-kernel (L1-9): el linaje del núcleo ──────────────────────────
# Un proceso que ejecutó algo dentro de un contenedor (o de un chroot) lleva una marca que el núcleo hereda en cada fork
# (kshield, tracepoints): salir de su cgroup, hacer doble fork o entrar en todos los espacios del host no se la quita.
# Lo que ejecuta con la raíz del host teniéndola es un escape probado, haya drift o no. Para distinguir el nsenter de
# serie de un driver CSI (mount, iscsiadm, mkfs en el host) del que abre una shell del host, cuenta QUÉ ejecuta fuera:
# una shell, un intérprete o una herramienta de red sube a crítico y se congela; lo demás, alto y se aprende por imagen.
HOST_SHELLS = re.compile(r"^(?:sh|bash|dash|zsh|ksh|mksh|ash|fish|busybox|python[\d.]*|perl[\d.]*|ruby[\d.]*|node|"
                         r"php[\d.]*|lua[\d.]*|tclsh[\d.]*|nc|ncat|netcat|socat|telnet|curl|wget|ssh|scp|sshd|"
                         r"crontab|at|systemd-run|chroot|nsenter|unshare|setsid|nohup|script|expect)$")
HOST_WRAPPERS = frozenset(("nsenter", "unshare", "chroot", "setsid", "nohup"))
_cg_paths: dict = {}


def cgroup_path_of(cg_id: int, root: str = "/sys/fs/cgroup", depth: int = 8) -> str | None:
    """La ruta (relativa) del cgroup con ese id (su número de inodo), o None si ya no existe. Con caché. Desde la copia
    del árbol (selfprotect.cg_path_of_id): un montaje encima de una carpeta no la cambia por otra."""
    from arx.modules import selfprotect
    return selfprotect.cg_path_of_id(cg_id, root, depth, _cg_paths)


def note_lineage(events, proc: str = PROC) -> int:
    """Del gate (acción kshield_escape): lo que ejecutó con la raíz del host llevando la marca de contenedor, a la cola
    del barrido (que tiene el contexto: imágenes aprendidas, drift, congelar). Devuelve cuántos entraron."""
    n = 0
    for e in events or ():
        pid = e.get("pid")
        if not isinstance(pid, int) or pid <= 1:
            continue
        path = cgroup_path_of(int(e.get("cgroup") or 0))
        box = containers.identify(path) if path else None
        exe = str(e.get("exe") or "")
        ev = {"pid": pid, "exe": exe, "box": box or {"id": f"cgroup-{e.get('cgroup')}", "cgroup": path},
              "escaped": "lineage" if e.get("full") else "lineage_root", "tool": False, "at": time.time(),
              "host_shell": bool(HOST_SHELLS.match(os.path.basename(exe))), "lineage": True}
        try:
            from arx.modules import execwatch
            st = execwatch._stat(pid)
            if st:
                ev["start"] = st[1]
        except Exception:  # noqa: BLE001
            pass
        _events.append(ev)
        n += 1
    return n


def lineage_findings(events) -> list[dict]:
    """Para gate.findings: el escape se apunta al momento y lo juzga el barrido (no hay hallazgo aquí)."""
    note_lineage(events)
    return []


CGROUP_FS = "/sys/fs/cgroup"


def _cgroup_id(cg_text: str, root: str | None = None) -> int | None:
    """El id (inodo) del cgroup v2 que dice /proc/<pid>/cgroup, o None."""
    from arx.modules import selfprotect
    path = _cgroup_path(cg_text)
    if path is None:
        return None
    try:
        return selfprotect._cg_stat(os.path.join(root or CGROUP_FS, path)).st_ino
    except OSError:
        return None


def _cgroup_path(cg_text: str) -> str | None:
    return next((ln[3:].strip().strip("/") for ln in textlines((cg_text or "")) if ln.startswith("0::")), None)


SIBLINGS_MAX = 64


def _cgroup_has_own_mnt(path: str, host_mnt: str, proc: str = PROC) -> bool:
    """¿Algún proceso de ese cgroup (v2) vive en un espacio de montaje que no es el del host? El de un contenedor: sus
    demás procesos siguen en el suyo aunque uno haya entrado en el del host. Un servicio en su chroot, no."""
    from arx.modules import selfprotect
    try:   # desde la copia del árbol: un cgroup.procs tapado no lo hace pasar por un servicio del host
        text = selfprotect._cg_text(os.path.join(CGROUP_FS, path, "cgroup.procs"), 1 << 16)
    except OSError:
        text = ""
    for tok in text.split()[:SIBLINGS_MAX]:
        if tok.isdigit():
            mnt = _ns(int(tok), "mnt", proc)
            if mnt and mnt != host_mnt:
                return True
    return False


def host_chroot(pid: int, mark: dict, cg_text: str, proc: str = PROC, host: dict | None = None) -> bool:
    """¿Se da por una jaula chroot del propio host? (`host_chroot_state` == «chroot»)."""
    return host_chroot_state(pid, mark, cg_text, proc, host) == "chroot"


def host_chroot_state(pid: int, mark: dict, cg_text: str, proc: str = PROC, host: dict | None = None) -> str | None:
    """¿Un proceso marcado que vive en una jaula chroot del propio host? Muchos servicios se encierran así sin espacio
    de montaje propio (dhcpcd y su separación de privilegios en /usr/lib/dhcpcd, named, postfix, ntpd): el núcleo los
    marca por su raíz ajena y comparten el espacio de montaje del host desde siempre, así que estar en él no es salir.

    «chroot» (no es un escape) si se da todo esto: comparte el espacio de pids del host (el de un contenedor no se deja
    nunca: lo que venga de uno sigue en él), su raíz no es la del host (con ella, está fuera), Arx no lo vio nacer en un
    contenedor (born) y hay un dato que lo confirma. Cuando la marca trae su cgroup: el mismo donde el núcleo lo marcó
    (salir de él es lo que hace quien escapó) y sin procesos en otro espacio de montaje (los demás de un contenedor
    siguen en el suyo). Sin él (cgroup v1, o una marca sembrada sin cgroup): born lo vio nacer, escuchando desde antes y
    sin avisos perdidos, así que si hubiera nacido de un contenedor lo diría.
    «unconfirmed» si parece una jaula del host pero ese dato falta (Arx no escuchaba cuando nació): se avisa, con lo que
    es, para aceptarlo en un paso. None si no lo parece."""
    host = host or host_ns(proc)
    if not host.get("pid") or _ns(pid, "pid", proc) != host["pid"]:
        return None
    try:
        st = fusefence.proc_stat(f"{proc}/{pid}/root")
    except OSError:
        return None
    if not host.get("root") or (st.st_dev, st.st_ino) == host["root"]:
        return None
    try:
        from arx.modules import born
        start = _start_of(pid, proc)
        if born.birth_box(pid, start):
            return None
    except Exception:  # noqa: BLE001 - sin el libro de nacimientos no se exime a nadie
        return None
    marked = int(mark.get("cgroup") or 0)
    if marked > 1:
        if _cgroup_id(cg_text) != marked:
            return None
        path = _cgroup_path(cg_text)
        if path and host.get("mnt") and _cgroup_has_own_mnt(path, host["mnt"], proc):
            return None
        return "chroot"
    return "chroot" if born.watched_birth(pid, start) else "unconfirmed"


def _cgroup_name(cg_text: str) -> str | None:
    """La ruta del cgroup para decírsela a una persona: la de v2 o, en v1, la de systemd (name=systemd)."""
    path = _cgroup_path(cg_text)
    if path is not None:
        return path or "/"
    for ln in textlines((cg_text or "")):
        parts = ln.split(":", 2)
        if len(parts) == 3 and "name=systemd" in parts[1].split(","):
            return parts[2].strip().strip("/") or "/"
    return None


def lineage_candidates(marks, proc: str = PROC, host: dict | None = None, in_box=None) -> list[dict]:
    """Del barrido: los procesos marcados por el núcleo que hoy están fuera (raíz o espacio de montaje del host) y ya
    no cuelgan del cgroup de un contenedor (lo que sí cuelga lo ve la regla de siempre). Aunque no hayan ejecutado nada
    después de salir (un setns desde Python) y aunque Arx no viera la salida del cgroup (estaba parado)."""
    host = host or host_ns(proc)
    in_box = set(in_box or ())
    out = []
    for m in list(marks or ())[:8192]:
        pid = m.get("pid")
        if not isinstance(pid, int) or pid <= 1 or pid in in_box:
            continue
        where = escaped(pid, proc, host)
        if not where:
            continue
        cg_text = _read(f"{proc}/{pid}/cgroup")
        if containers.identify(cg_text):
            continue
        state = host_chroot_state(pid, m, cg_text, proc, host) if where == "mnt" else None
        if state == "chroot":
            continue
        try:
            exe = os.readlink(f"{proc}/{pid}/exe").removesuffix(" (deleted)")
        except OSError:
            continue
        path = cgroup_path_of(int(m.get("cgroup") or 0))
        box = containers.identify(path) if path else None
        ev = {"pid": pid, "exe": exe, "box": box or {"id": f"cgroup-{m.get('cgroup')}", "cgroup": path},
              "escaped": "lineage", "tool": False, "lineage": True,
              "host_shell": bool(HOST_SHELLS.match(os.path.basename(exe)))}
        if state == "unconfirmed":
            # parece un servicio en su chroot, pero Arx no escuchaba cuando nació: se dice lo que es, y lo que se acepta
            # es ese programa en esa jaula y ese cgroup (nada más)
            try:
                jail = os.readlink(f"{proc}/{pid}/root")
            except OSError:
                jail = "?"
            cg_name = _cgroup_name(cg_text) or "?"
            ev.update(escaped="lineage_chroot", chroot=jail,
                      box={"id": "chroot", "cgroup": cg_name}, image=f"chroot|{cg_name}|{jail}|{exe}")
        try:
            from arx.modules import execwatch
            st = execwatch._stat(pid)
            if st:
                ev["start"] = st[1]
        except Exception:  # noqa: BLE001
            pass
        out.append(ev)
    return out


def _gate_lineage() -> list[dict]:
    try:
        from arx.modules import selfprotect
        r = selfprotect.ask_gate({"op": "lineage"}, timeout=2.0) or {}
    except Exception:  # noqa: BLE001
        return []
    return list(r.get("contained") or []) if r.get("ok") else []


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
            if state == TCP_ESTABLISHED and name and peer and (os.path.basename(name) in RUNTIME_SOCKETS
                                                               or name in _sockets["paths"]):
                out[peer] = (os.path.basename(name), ino)
        off += (length + 3) & ~3
    return out


def _unix_dump(state: int = TCP_ESTABLISHED) -> bytes:
    req = struct.pack("=BBHIIIII", socket.AF_UNIX, 0, 0, 1 << state, 0,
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
ESCAPE_MIN_AGE_S = 5     # `runc init` entra en el cgroup del contenedor antes de tener su espacio de montaje (O2)
OCI_RUNTIMES = re.compile(r"^(?:runc|crun|youki)$")
_CLONE = re.compile(r"^/memfd:(?:runc|crun|youki)_cloned:")
RUNTIME_HELPERS = re.compile(r"^(?:runc|crun|youki|runsc|conmon|containerd-shim[\w-]*|docker-init|tini)$")
_state: dict = {"accepted": set()}


def _image(d: dict) -> str:
    """La imagen; sin ella, el runtime y el id; de un cgroup que ningún runtime reclama, su ruta (B109: «None:…»)."""
    box = d.get("box") or {}
    if d.get("image"):
        return str(d["image"])
    if box.get("runtime"):
        return f"{box['runtime']}:{str(box.get('id'))[:12]}"
    return str(box.get("cgroup") or box.get("id"))


def keys(d: dict) -> tuple[str, set]:
    """(lo que se aprende o se acepta, todo lo que lo reconoce). Revisión 0.1.2 (O2): el repositorio de la imagen sin
    tag ni digest (no cambia con un `helm upgrade`, Watchtower o `compose pull`); si no se sabe, el id de la imagen.
    Lo aprendido antes (por id) sigue valiendo."""
    image = _image(d)
    try:
        repo = containers.image_name(d.get("box"))
    except Exception:  # noqa: BLE001 - sin el repositorio, el id
        repo = None
    return (repo or image), {image, *([repo] if repo else [])}


_latest: dict[str, str] = {}   # repositorio → último id de imagen visto corriendo


def latest_id(repo: str) -> str | None:
    return _latest.get(repo)


def _known_image(known, item: str, image_id) -> bool:
    """¿Se vio esta imagen (repositorio o id) mientras la base maduraba? Sin la función, no: una shell en el host
    desde una imagen de la que no se sabe nada se congela."""
    if not callable(known):
        return False
    try:
        return bool(known(item, image_id))
    except Exception:  # noqa: BLE001
        return False


def _fresh(d: dict, first) -> bool:
    """¿La gracia de imagen? Ronda 3 (O-N2): solo un id nuevo de un repositorio ya conocido (`first(repo, id)`, la de
    netcover); un repositorio que nunca se vio no tiene gracia."""
    if not callable(first):
        return False
    item, _names = keys(d)
    image = _image(d)
    if item == image:
        return False   # sin repositorio conocido no hay «versión nueva» de nada
    try:
        return bool(first(item, image))
    except Exception:  # noqa: BLE001
        return False


def _age(start, proc: str = PROC) -> float | None:
    """Segundos de vida de un proceso por su inicio en ticks desde el arranque (/proc/<pid>/stat, campo 22)."""
    try:
        up = float(_read(f"{proc}/uptime", 64).split()[0])
        return up - int(start) / os.sysconf("SC_CLK_TCK")
    except (ValueError, IndexError, TypeError, OSError):
        return None


def _comm(pid, proc: str = PROC) -> str:
    return _read(f"{proc}/{pid}/comm", 64).strip()


def sweep(learning: bool, sets: dict, proc: str = PROC, procs=None, peers=None, images: dict | None = None,
          moved=None, lineage=None, known=None) -> tuple[list[dict], dict]:
    """(hallazgos, {conjunto: imágenes que se aprenden}). `procs`: sensors.container_processes(); `images`: la primera
    vez que se vio correr cada imagen (gracia de imagen); `moved`: procesos que salieron del cgroup de su contenedor;
    `known(repo, image_id)`: ¿se vio esa imagen mientras la base maduraba? (revisión de L1, #10)."""
    from arx.i18n import tr
    if procs is None:
        from arx.modules import sensors
        procs = sensors.container_processes(proc)
    if moved is None:
        try:
            from arx.modules import sensors
            moved = sensors.moved_out_of_containers(proc)
        except Exception:  # noqa: BLE001
            moved = []
    known_risky = set(sets.get("container_risky") or ())
    known_escape = set(sets.get("container_escape") or ())
    known_sock = set(sets.get("ctr_runtime_socket") or ())
    _state["accepted"] = known_risky
    learn: dict[str, list[str]] = {"container_risky": [], "container_escape": [], "ctr_runtime_socket": []}
    out: list[dict] = []
    host = host_ns(proc)
    by_box: dict[str, dict] = {}
    drift_boxes: set[str] = set()
    for d in procs:
        by_box.setdefault(str(d["box"].get("id")), d)
        item, _n = keys(d)
        if item != _image(d):
            _latest[item] = _image(d)
        if d.get("drift") and not d.get("admin"):
            drift_boxes.add(str(d["box"].get("id")))
    # 1 · riesgo, una vez por contenedor
    for cid, d in by_box.items():
        why = risky(d["pid"], {**d["box"], "image": d.get("image")}, proc)
        item, names = keys(d)
        if not why or names & known_risky:
            continue
        if learning or _fresh(d, images):   # O2: lo que despliega una versión nueva en sus primeros minutos
            learn["container_risky"].append(item)
            continue
        out.append({
            "sev": "med", "kind": "container_risky", "set": "container_risky", "item": item,
            "detail": tr("container {cid} ({image}) can reach the host: {why}", cid=cid[:12], image=item,
                         why=", ".join(why)),
            "why": tr("privileged, sharing the host's processes, with the runtime's socket or the host's disk inside: "
                      "one command takes an intruder from the container to the host. If it was deployed like this on "
                      "purpose: arx accept"),
            "target": {"container": d["box"], "image": item, "grants": why},
            "fp_key": f"container_risky|{cid[:12]}|{','.join(why)}"})
    seen_escape: set = set()
    # S10: un release_agent de cgroup v1 que apunta a un programa que no es de un paquete (el escape clásico de un
    # contenedor privilegiado: el núcleo lo ejecuta como root en el host)
    for cid, d in by_box.items():
        why = set((_risky_cache.get(cid) or {}).get("why") or ())
        if not why & {"privileged", "cap:SYS_ADMIN"}:
            continue
        for path, value in release_agents(d["pid"], proc):
            if (str(cid), "release_agent") in seen_escape:
                break
            seen_escape.add((str(cid), "release_agent"))
            drift_boxes.add(str(cid))
            out.append({
                "sev": "crit", "kind": "container_escape", "set": "container_escape", "item": keys(d)[0],
                "detail": tr("container {cid} ({image}) set a cgroup release_agent the host kernel runs as root: "
                             "{value} ({path})", cid=cid[:12], image=keys(d)[0], value=value[:160], path=path),
                "why": tr("the kernel runs that program on the host, as root, when the cgroup empties: a container "
                          "escape. With --enforce the container is frozen whole"),
                "target": {"exe": value.split()[0] if value.split() else value, "pids": [d["pid"]],
                           "container": d["box"], "image": keys(d)[0], "cgroup": d["box"].get("cgroup"),
                           "escaped": "helper", "drift": True},
                "fp_key": f"container_escape|{cid[:12]}|release_agent"})
    # 2 y 3 · lo que vio el hilo de exec, lo que ya está fuera en este barrido y lo que salió de su cgroup
    candidates = list(drain())
    for d in procs:
        where = escaped(d["pid"], proc, host)
        if not where:
            continue
        age = _age(d.get("start"), proc) if d.get("start") is not None else None
        if (age is not None and age < ESCAPE_MIN_AGE_S) or _comm(d["pid"], proc).startswith("runc:"):
            continue   # O2: `runc init` aún sin su espacio de montaje; si sigue fuera, lo ve el barrido siguiente
        base = os.path.basename(str(d.get("exe") or ""))
        candidates.append({"pid": d["pid"], "exe": d.get("exe"), "box": d["box"], "escaped": where,
                           "tool": False, "image": d.get("image"), "start": d.get("start"),
                           "drift": bool(d.get("drift")),
                           # revisión de L1 (#10): una shell que ya vive en el host, como la que marca el núcleo (sin
                           # los envoltorios de paso: el nsenter de un driver que aún no ha ejecutado lo suyo)
                           "host_shell": bool(HOST_SHELLS.match(base)) and base not in HOST_WRAPPERS})
    for m in moved or ():
        age = _age(m.get("start"), proc) if m.get("start") is not None else None
        if age is None or age >= ESCAPE_MIN_AGE_S:
            candidates.append({**m, "escaped": "cgroup", "tool": False})
            drift_boxes.add(str((m.get("box") or {}).get("id")))   # salir a mano del cgroup ya es un acto hostil
    # 0.1.2 · lim-kernel (L1-9): lo que el núcleo marcó al ejecutar dentro y hoy está fuera, aunque haya salido de su
    # cgroup, haya hecho doble fork o no haya ejecutado nada después
    seen_pids = {c.get("pid") for c in candidates}
    for c in lineage_candidates(_gate_lineage() if lineage is None else lineage, proc, host,
                                {d["pid"] for d in procs} | seen_pids):
        candidates.append(c)
    try:   # revisión #12: lo que hoy está en un contenedor, sembrado (un exec que el tope no miró sigue con linaje)
        from arx.modules import born
        born.seed((d["pid"], str(d["box"].get("id") or ""), d.get("start")) for d in procs)
    except Exception:  # noqa: BLE001
        pass
    # 0.1.2 · lim-red (L2-12), solo de respaldo: fuera de todo, pero nacido en su contenedor; con el linaje del núcleo
    # (L1-9, arriba: la vía principal) cargado y siguiendo contenedores, no se mira. Lo que vean los dos es UN candidato
    # (el deduplicado por pid e inicio de abajo)
    for o in [] if kernel_lineage_active() else lineage_escapes(proc, host):
        age = _age(o.get("start"), proc) if o.get("start") is not None else None
        if age is None or age >= ESCAPE_MIN_AGE_S:
            ref = next((d for d in procs if str(d["box"].get("id", "")).startswith(o["box"]["id"][:12])), None)
            candidates.append({**o, "box": (ref or {}).get("box") or o["box"], "image": (ref or {}).get("image")})
            drift_boxes.add(str(((ref or {}).get("box") or o["box"]).get("id")))
    candidates.sort(key=lambda ev: ev.get("escaped") != "cgroup")   # lo más grave primero: no lo tapa otro igual
    # revisión #12: un mismo proceso (pid e inicio) visto por varias vías (el hilo de exec, el barrido, el linaje del
    # núcleo o el de respaldo) es UN candidato: el primero (lo más grave va antes), con lo que sumen los demás (el drift,
    # y el contenedor con nombre si el primero solo traía su cgroup)
    once: dict = {}
    unique = []
    for ev in candidates:
        pid = ev.get("pid")
        ident = (pid, ev.get("start") if ev.get("start") is not None else _start_of(pid, proc)) \
            if isinstance(pid, int) else (id(ev), None)
        kept = once.get(ident)
        if kept is None:
            once[ident] = ev
            unique.append(ev)
            continue
        if ev.get("drift") and not kept.get("drift"):
            kept["drift"] = True
        if str((kept.get("box") or {}).get("id", "")).startswith("cgroup-") and \
                not str((ev.get("box") or {}).get("id", "")).startswith("cgroup-"):
            kept["box"], kept["image"] = ev["box"], ev.get("image") or kept.get("image")
    candidates = unique
    for ev in candidates:
        box = ev["box"]
        ref = by_box.get(str(box.get("id"))) or {}
        item, names = keys({"box": box, "image": ev.get("image") or ref.get("image")})
        exe = str(ev.get("exe") or "")
        if RUNTIME_HELPERS.match(os.path.basename(exe)):
            continue
        if ev.get("escaped"):
            key = (str(ev.get("image") if ev["escaped"] == "lineage_chroot" else box.get("id")), exe,
                   ev["escaped"] == "cgroup")
            if key in seen_escape:
                continue
            seen_escape.add(key)
            # O2: congelar solo con drift (lo soltado en el contenedor, o un proceso suyo que no venía en la imagen) o
            # si salió de su cgroup a mano; sin eso (el nsenter de serie de un driver CSI), alto, aviso y se aprende
            drift = bool(ev.get("drift")) or str(box.get("id")) in drift_boxes or ev["escaped"] in ("cgroup", "helper")
            shell = bool(ev.get("host_shell")) and not drift
            if shell:
                # revisión de L1 (#10): una shell o un intérprete en el host desde un contenedor es crítico siempre; se
                # congela si la imagen es nueva (no se vio mientras la base maduraba ni se aceptó su escape); si se vio
                # o se aceptó, crítico sin congelar (el nsenter con sh de un driver de almacenamiento). Aceptar el
                # escape de la imagen no calla la shell: se acepta aparte («imagen|shell:bash»)
                shell_key = f"{item}|shell:{os.path.basename(exe)}"
                if shell_key in known_escape:
                    continue
                seen_before = bool(names & known_escape) or _known_image(known, item, ev.get("image")
                                                                         or ref.get("image"))
                drift = not seen_before
            elif not drift and names & known_escape:
                continue
            # verificación final (N3): un escape, aun sin drift, no se aprende en silencio (alto, sin congelar: se acepta
            # con arx accept si es un driver de almacenamiento o de red)
            what = {"mnt": tr("mount namespace"), "root": tr("root directory"),
                    "cgroup": tr("cgroups (it moved itself out of the container)"),
                    "helper": tr("kernel helper (release_agent)"),
                    "lineage": tr("root and namespaces (the kernel tracked it from inside the container)"),
                    "lineage_root": tr("root filesystem (it mounted the host's disk from inside the container)"),
                    # el respaldo de lim-red (L2-12) con su propia clave: no pisa el texto del linaje del núcleo
                    "lineage_born": tr("process and mount namespaces; it was born in the container (its parent's "
                                       "fork, as the kernel reported it), whatever it did afterwards")
                    }.get(ev["escaped"], ev["escaped"])
            jailed = ev["escaped"] == "lineage_chroot"
            out.append({
                "sev": "crit" if drift or shell else "high", "kind": "container_escape", "set": "container_escape",
                "item": f"{item}|shell:{os.path.basename(exe)}" if shell else item,
                "detail": tr("{exe} (pid {pid}) runs locked in a chroot of the host ({root}), in cgroup {cgroup}. The "
                             "kernel marked it for that root, and it started before Arx was watching, so its birth "
                             "cannot show that it did not come from a container", exe=exe, pid=ev.get("pid"),
                             root=ev.get("chroot") or "?", cgroup=box.get("cgroup") or "?")
                if jailed else
                tr("a process of container {cid} ({image}) is outside it, in the host's {what}: {exe} "
                             "(pid {pid})", cid=str(box.get("id"))[:12], image=item, what=what, exe=exe,
                             pid=ev.get("pid"))
                if box.get("runtime") or ev.get("image") or ref.get("image") else
                # B109: un cgroup que ningún runtime reclama (o que ya no existe): lo que se sabe es lo del núcleo
                tr("a process the kernel saw run inside a container or a chroot (cgroup {cgroup}) is outside it, in "
                   "the host's {what}: {exe} (pid {pid})", cgroup=box.get("cgroup") or str(box.get("id")), what=what,
                   exe=exe, pid=ev.get("pid")),
                "why": (tr("a service that locks itself in a chroot (dhcpcd, named, postfix) looks like this when it "
                           "started before Arx was watching. If this one is yours: arx accept (it accepts only this "
                           "program, in this chroot and this cgroup)")
                        if jailed else
                        tr("from there it sees and changes the host's files as the host: a container escape (nsenter, "
                           "a mounted host disk, a runtime socket). With --enforce the container is frozen whole")
                        if drift else
                        tr("a shell or an interpreter running on the host from inside a container is how an escape "
                           "is used. Its image was already running while the baseline matured (or its escape was "
                           "accepted) and nothing was dropped in the container, so it is not frozen. If this image "
                           "does it by design: arx accept")
                        if shell else
                        tr("from there it sees and changes the host's files as the host. It runs what came in its image "
                           "and nothing was dropped in the container: some storage and network drivers do it by "
                           "design, so it is not frozen. If this image does it on purpose: arx accept")),
                "target": {"exe": exe, "pids": [ev["pid"]] if ev.get("pid") else [], "container": box, "image": item,
                           "cgroup": box.get("cgroup"), "escaped": ev["escaped"], "drift": drift,
                           **({"births": {str(ev["pid"]): ev["start"]}} if ev.get("start") else {})},
                "fp_key": f"container_escape|{item}" if jailed else f"container_escape|{str(box.get('id'))[:12]}|{exe}"})
        elif ev.get("tool") and not names & known_escape:
            if learning:
                learn["container_escape"].append(item)
                continue
            out.append({
                "sev": "high", "kind": "container_breakout_tool", "set": "container_escape", "item": item,
                "detail": tr("inside container {cid} ({image}) someone ran {exe}: {argv}", cid=str(box.get("id"))[:12],
                             image=item, exe=os.path.basename(exe), argv=" ".join(ev.get("argv") or [])[:160]),
                "why": tr("namespace tools, mount, chroot or a container runtime client inside a container are the "
                          "steps of an escape to the host; an application does not need them. If this image does it "
                          "by design: arx accept"),
                "target": {"exe": exe, "pids": [ev["pid"]], "container": box, "image": item},
                "fp_key": f"container_breakout_tool|{str(box.get('id'))[:12]}|{os.path.basename(exe)}"})
    # 4 · el socket del runtime, solo en los contenedores que lo tienen montado (o /run del host entero)
    with_socket = {cid: d for cid, d in by_box.items()
                   if any(w.startswith(("socket:", "mount:host-run"))
                          for w in (_risky_cache.get(cid) or {}).get("why", []))}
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
                item, names = keys(d)
                if not hit or names & known_sock:
                    continue
                if learning or _fresh(d, images):
                    learn["ctr_runtime_socket"].append(item)
                    continue
                sock = pairs[min(hit)][0]
                out.append({
                    "sev": "high", "kind": "ctr_runtime_socket", "set": "ctr_runtime_socket", "item": item,
                    "detail": tr("{exe} in container {cid} ({image}) is talking to the host's {sock}", exe=d.get("exe"),
                                 cid=cid[:12], image=item, sock=sock),
                    "why": tr("whoever talks to the container runtime's socket can start a privileged container with "
                              "the host's disk inside: it is root on the host. Some tools do it by design (Portainer, "
                              "Traefik): if this one is yours, arx accept"),
                    "target": {"exe": d.get("exe"), "pids": [d["pid"]], "container": d["box"], "image": item,
                               "socket": sock},
                    "fp_key": f"ctr_runtime_socket|{cid[:12]}|{d.get('exe')}"})
                with_socket.pop(cid, None)
    return out, {k: sorted(set(v)) for k, v in learn.items() if v}


def release_agents(pid: int, proc: str = PROC) -> list[tuple[str, str]]:
    """(ruta, valor) de los release_agent de las jerarquías cgroup v1 que ve el contenedor de `pid`, cuando apuntan a
    un programa que no es de un paquete (systemd pone el suyo en un host con cgroup v1: ese no)."""
    from arx.modules import tamper
    out = []
    for line in textlines(_read(f"{proc}/{pid}/mountinfo", 1 << 20)):
        head, _, tail = line.partition(" - ")
        f, t = head.split(), tail.split()
        if len(f) < 5 or not t or t[0] != "cgroup":
            continue
        path = f"{proc}/{pid}/root{_unescape(f[4])}/release_agent"
        try:
            with fusefence.proc_open(path) as fh:
                value = fh.read(4096).decode("utf-8", "replace").strip()
        except OSError:
            continue
        if value and tamper._program_risk(value if value.startswith("|") else "|" + value) == "crit":
            out.append((_unescape(f[4]) + "/release_agent", value))
    return out[:4]
