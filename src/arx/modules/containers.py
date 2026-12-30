"""¿Es de un contenedor? Atribución de un proceso a su contenedor Docker, solo leyendo /proc y el estado de dockerd.

Un puerto nuevo en un servidor con Docker es casi siempre un despliegue (`docker run -p`, `compose up`): lo abre
`docker-proxy`, hijo de dockerd, o un proceso del propio contenedor si usa la red del host. Tratarlo como un programa
que abre un puerto por su cuenta (alto, y bloquearlo) era el falso positivo principal de un host Docker (laboratorio de
campo, 2026-11-30). Con la atribución, el hallazgo dice qué contenedor y qué imagen, y se avisa sin bloquear.

La atribución exige las dos mitades: el proceso es de Docker (docker-proxy hijo de un dockerd de docker.service, o un
proceso dentro del cgroup de un contenedor) Y ese contenedor existe en el estado de dockerd. Si falta una, None: el
hallazgo sigue como antes. Nada aquí llama al daemon ni ejecuta nada; las lecturas están acotadas.

0.1.0 (W2): `identify()` reconoce el contenedor de CUALQUIER proceso por la ruta de su cgroup, en todos los runtimes
habituales (Docker, Podman con y sin root, containerd/CRI de Kubernetes, CRI-O, nerdctl, LXC/LXD/Incus y nspawn), sin
ejecutar nada ni hablar con ningún runtime (sus sockets equivalen a root). Lo usan la respuesta (nunca sacar un proceso
de su contenedor; congelar el contenedor entero), la base por imagen y la detección de drift.
"""
from __future__ import annotations

import json
import errno
import os
import re
import stat

from arx import redact
from arx.memo import UNKNOWN, Memo
from arx.modules import fusefence, proctable, statsig
from arx.textio import textlines

PROC_ROOT = "/proc"
DOCKER_ROOT = "/var/lib/docker/containers"
CONFIG_MAX_BYTES = 1 << 20   # un config.v2.json normal son unos KB; más es raro y no se lee entero
CONTAINERS_MAX = 512          # cuántos contenedores se miran como mucho por búsqueda
_CG_RE = re.compile(r"(?:/docker-|/docker/)([0-9a-f]{64})(?:\.scope)?(?:/|$)")
_DOCKERD_CG_RE = re.compile(r"(?:^|/)docker\.service(?:/|$)")
_ID_RE = re.compile(r"^[0-9a-f]{64}$")
_cache: dict[str, tuple[tuple, dict | None]] = {}  # id → (firma del fichero, resumen)


# runtime → regex sobre la ruta del cgroup; el primer grupo no vacío es el id. El conmon de Podman y de CRI-O vive en su
# propio scope fuera del contenedor (libpod-conmon-…, crio-conmon-…): no es el contenedor. Con cgroupfs no hay «.scope».
_BOX_RES = (
    ("docker", re.compile(r"(?:^|/)docker-([0-9a-f]{64})\.scope(?=/|$)|(?:^|/)docker/([0-9a-f]{64})(?=/|$)")),
    ("podman", re.compile(r"(?:^|/)libpod-([0-9a-f]{64})(?:\.scope)?(?=/|$)")),
    ("containerd", re.compile(r"(?:^|/)cri-containerd-([0-9a-f]{64})\.scope(?=/|$)")),
    ("crio", re.compile(r"(?:^|/)crio-([0-9a-f]{64})(?:\.scope)?(?=/|$)")),
    # un pod sin cgroup propio (creado con crictl, sin kubelet): CRI-O no le dice a su runtime dónde ponerlo, y el runtime
    # le da un scope con su propio nombre y el id
    ("crio", re.compile(r"(?:^|/)(?:crun|runc)-([0-9a-f]{64})\.scope(?=/|$)")),
    ("nerdctl", re.compile(r"(?:^|/)nerdctl-([0-9a-f]{64})\.scope(?=/|$)")),
    ("kubepods", re.compile(r"(?:^|/)kubepods[a-z/._-]*?/pod[0-9a-f_-]{8,}(?:\.slice)?/([0-9a-f]{64})(?=/|$)")),
    ("lxc", re.compile(r"(?:^|/)lxc\.payload\.([A-Za-z0-9_.-]{1,64})(?=/|$)")),
    ("nspawn", re.compile(r"(?:^|/)machine-(?!qemu)([A-Za-z0-9_.\\-]{1,64})\.scope(?=/|$)")),
)
# dónde guarda cada motor las imágenes y las raíces de sus contenedores
STORES = ("/var/lib/docker", "/var/lib/containerd", "/var/lib/containers", "/var/lib/incus", "/var/lib/lxd", "/var/lib/lxc",
          "/var/snap/lxd/common/lxd", "/var/lib/rancher/k3s/agent/containerd", "/var/lib/rancher/rke2/agent/containerd")


def shut_store(path: str, memo: dict | None = None) -> bool:
    """¿Es un fichero del almacén de un motor de contenedores al que ninguna cuenta del host llega? Lo dicen las carpetas
    que hay por encima, no la ruta: alguna solo la atraviesan root o el usuario de un contenedor. Un set-uid ahí es de
    la imagen (su, passwd) y en el host no lo puede ejecutar nadie. `memo`: carpetas ya miradas en esta pasada."""
    store = next((s for s in STORES if path.startswith(s + "/")), None)
    if store is None or "/../" in path:
        return False
    memo = {} if memo is None else memo
    d = os.path.dirname(path)
    while len(d) >= len(store):
        if d not in memo:
            try:
                st = os.lstat(d)
                memo[d] = stat.S_ISDIR(st.st_mode) and not st.st_mode & 0o001 and \
                    (st.st_gid == 0 or not st.st_mode & 0o010) and (st.st_uid == 0 or st.st_uid >= 1 << 16)
            except OSError:
                memo[d] = False
        if memo[d]:
            return True
        d = os.path.dirname(d)
    return False


SYSTEM_CONTAINERS = ("lxc", "nspawn")  # un sistema entero dentro: sin base por imagen; Arx corre dentro mejor


def _crio_has(cid: str) -> bool:
    """¿Está ese contenedor en el almacén de CRI-O? Un scope «runc-<id>» lo crea runc para cualquiera que lo llame."""
    return stored({"runtime": "crio", "id": cid}) is not None


def identify(cgroup: str) -> dict | None:
    """{runtime, id, cgroup} del contenedor al que pertenece esta ruta de cgroup (v2, o el texto entero de
    /proc/<pid>/cgroup), o None. `cgroup` es la ruta del contenedor (sin lo que cuelga de él): la que se congela.

    Relativo a Arx: si el propio Arx corre dentro de un contenedor (con cgroupns=host, que ve las rutas del host), ese
    contenedor es su «host»: sus procesos no son de otro contenedor, y solo cuenta lo que esté anidado dentro."""
    own = own_root()
    for line in textlines((cgroup or "")) or [""]:
        path = line.split("::", 1)[1] if "::" in line else line
        start = 0
        if own and (path.strip("/") + "/").startswith(own + "/"):
            start = path.find(own) + len(own)
        for runtime, rx in _BOX_RES:
            m = rx.search(path, start)
            if m:
                cid = next(g for g in m.groups() if g)
                if runtime == "crio" and m.group(0).lstrip("/").startswith("runc-") and not _crio_has(cid):
                    continue
                if runtime == "lxc" and (instance(cid) or {}).get("app"):
                    runtime = "incus"          # una imagen de aplicación (OCI) en Incus: no es un sistema entero
                return {"runtime": runtime, "id": cid,
                        "cgroup": path[:m.end()].strip("/")}
    return None


_own: list = []


def own_root() -> str:
    """La ruta del contenedor en el que corre el propio Arx ("" en el host). Una vez por proceso."""
    if not _own:
        _own.append("")
        text = _read(f"{PROC_ROOT}/self/cgroup", 65536) or ""
        _own[0] = (identify(text) or {}).get("cgroup", "")
    return _own[0]


# ── LXD e Incus ──────────────────────────────────────────────────────────────
# Dónde deja cada uno la ficha de una instancia (backup.yaml). El LXD del paquete snap monta sus almacenes en su propio
# espacio de montajes: se llega por la raíz de su demonio.
INSTANCES = (("/var/lib/incus/containers", None), ("/var/lib/lxd/containers", None),
             ("/var/snap/lxd/common/lxd/containers", "/var/snap/lxd/common/lxd.pid"))
_INSTANCE_RE = re.compile(r"^(?!\.)[A-Za-z0-9_.-]{1,64}$")
_CARD_RE = re.compile(r"^    (image\.os|image\.release|volatile\.base_image|volatile\.container\.oci): *(.+)$")
_instances = Memo(ttl=300, retry=30, size=CONTAINERS_MAX)


def instance(name: str) -> dict | None:
    """{image, base, app, created} de una instancia de LXD o de Incus, o None si no es de ninguno de los dos."""
    if not _INSTANCE_RE.match(str(name or "")):
        return None
    return _instances.get(name, lambda: _instance_now(name) or UNKNOWN)


def _instance_now(name: str) -> dict | None:
    for base, pidfile in INSTANCES:
        tops = [""]
        if pidfile and (daemon := (_read(pidfile, 32) or "").strip()).isdigit():
            tops.append(f"{PROC_ROOT}/{daemon}/root")
        text = next((t for top in tops if (t := _read(f"{top}{base}/{name}/backup.yaml", CONFIG_MAX_BYTES))), None)
        if not text:
            continue
        card, created_at, section, part = {}, None, "", ""
        for line in textlines(text):
            if line[:1].strip():
                section = line.strip()
                part = ""
            elif section not in ("container:", "instance:"):
                continue
            elif re.match(r"^  [^ -]", line):
                part = line.strip()
                if part.startswith("created_at:"):
                    created_at = part.partition(":")[2].strip().strip("\"'")
            elif part == "config:" and (m := _CARD_RE.match(line)):
                card[m.group(1)] = m.group(2).strip().strip("\"'")
        words = [card.get("image.os", ""), card.get("image.release", "")]
        return {"image": redact.printable("/".join(w for w in words if w).lower())[:128] or None,
                "base": card.get("volatile.base_image") or None,
                "app": card.get("volatile.container.oci") == "true",
                "created": created_at}
    return None


DOCKER_LAYERDB = "/var/lib/docker/image/overlay2/layerdb/mounts"
DOCKER_OVERLAY = "/var/lib/docker/overlay2"
_upper_cache: dict[str, tuple[str | None, str]] = {}  # id del contenedor → (upperdir, clave de imagen)


def _root_overlay(pid: int) -> dict:
    """Opciones de la raíz overlay del proceso, de /proc/<pid>/mountinfo: {upperdir, lowerdir} o {} si no es overlay
    (fuse-overlayfs, un contenedor sin overlay: el drift queda «desconocido», nunca se inventa)."""
    for line in textlines((_read(f"{PROC_ROOT}/{pid}/mountinfo", 1 << 20) or "")):
        parts = line.split(" - ", 1)
        head = parts[0].split()
        if len(parts) != 2 or len(head) < 5 or head[4] != "/":
            continue
        tail = parts[1].split()
        if not tail or tail[0] != "overlay" or len(tail) < 3:
            continue
        opts = dict(o.split("=", 1) for o in tail[2].split(",") if "=" in o)
        return {"upperdir": opts.get("upperdir", ""), "lowerdir": opts.get("lowerdir", "")}
    return {}


def entering(pid: int) -> bool:
    """¿Tiene ese proceso todavía la raíz del servidor? (quien arranca el contenedor entra en su cgroup antes que en su raíz)"""
    from arx.modules import fusefence
    st, host = fusefence.safe_stat(f"{PROC_ROOT}/{int(pid)}/root"), os.stat("/")
    if st is None:                             # ya no está: no dice cómo es el contenedor; en un FUSE, es la suya
        return fusefence.last_why() != "risky"
    return (st.st_dev, st.st_ino) == (host.st_dev, host.st_ino)


def layers(pid: int, box: dict) -> tuple[str | None, str]:
    """(capa escribible del contenedor en el host, clave de su imagen). La capa escribible es donde aparece todo lo que
    el contenedor crea o modifica: un ejecutable ahí NO venía en la imagen (drift). La clave de imagen es el id de
    imagen de Docker o, si no, una huella de sus capas de solo lectura."""
    hit = _upper_cache.get(box["id"])
    if hit:
        return hit
    ov = _root_overlay(pid)
    upper = ov.get("upperdir") or ""
    if box.get("runtime") == "docker" and not upper.startswith("/"):
        mount_id = (_read(os.path.join(DOCKER_LAYERDB, box["id"], "mount-id"), 256) or "").strip()
        upper = os.path.join(DOCKER_OVERLAY, mount_id, "diff") if re.fullmatch(r"[0-9a-f]{64}", mount_id) else ""
    if not upper.startswith("/"):              # overlay por FUSE: el montaje no lo dice, el almacén sí
        upper = _stored_layer(box) or ""
    image = ""
    if box.get("runtime") == "docker":
        image = (_docker_image_id(box["id"]) or "")[:19]
    if not image and ov.get("lowerdir"):
        import hashlib
        image = "lower:" + hashlib.sha256(os.fsencode(ov["lowerdir"])).hexdigest()[:12]
    image = image or image_ref(box) or ""
    out = (upper if upper.startswith("/") else None, image or f"{box.get('runtime')}:{box['id'][:12]}")
    if out[0] is None and entering(pid):
        return out                             # aún sin su raíz: lo que se vea después es lo que se recuerda
    if len(_upper_cache) >= CONTAINERS_MAX:
        _upper_cache.pop(next(iter(_upper_cache)))
    _upper_cache[box["id"]] = out
    return out


def _docker_config(cid: str) -> dict:
    if not _ID_RE.match(cid):
        return {}
    try:
        c = json.loads(_read(os.path.join(DOCKER_ROOT, cid, "config.v2.json"), CONFIG_MAX_BYTES) or "")
    except ValueError:
        return {}
    return c if isinstance(c, dict) else {}


def _docker_image_id(cid: str) -> str | None:
    image = _docker_config(cid).get("Image")
    return str(image) if isinstance(image, str) and image.startswith("sha256:") else None


_NOT_THERE = (errno.ENOENT, errno.ENOTDIR, errno.ELOOP)


def _beneath(upper: str, path: str) -> tuple[int, str] | None:
    """(fd del directorio, último nombre) de `path` dentro de la capa `upper`, recorrido componente a componente SIN
    seguir enlaces: dentro de la capa, un directorio cambiado por un enlace (`/opt/x` → `/etc`) apuntaría al HOST si
    se siguiera. El que llama cierra el fd. None: ahí no está. Lo que no se pudo mirar, OSError."""
    parts = path.split("/")[1:]
    if not upper.startswith("/") or not path.startswith("/") or not all(parts) or any(p in (".", "..") for p in parts):
        return None
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(upper, flags)
    for name in parts[:-1]:
        try:
            nxt = os.open(name, flags, dir_fd=fd)
        except OSError as err:
            os.close(fd)
            if err.errno in _NOT_THERE:
                return None
            raise
        os.close(fd)
        fd = nxt
    return fd, parts[-1]


def drifted(path: str, upper: str | None) -> bool | None:
    """¿El ejecutable `path` (ruta DENTRO del contenedor) está en la capa escribible? None si no se sabe."""
    if not upper or not path.startswith("/") or ".." in path.split("/"):
        return None
    try:
        hit = _beneath(upper, path)
    except OSError:
        return None
    if hit is None:
        return False  # algún directorio de la ruta no está en la capa (o es un enlace): no es de la capa
    fd, name = hit
    try:
        import stat
        return stat.S_ISREG(os.stat(name, dir_fd=fd, follow_symlinks=False).st_mode)
    except OSError as err:
        return False if err.errno in _NOT_THERE else None
    finally:
        os.close(fd)


def open_in_layer(upper: str | None, path: str) -> int | None:
    """Un fd de solo lectura del ejecutable soltado, leído de la capa escribible sin seguir enlaces (evidencia de un
    proceso que ya terminó). None si no está o no es un fichero normal. El que llama lo cierra.

    Revisión 0.1.2, 03-H4: un proceso del contenedor con CAP_MKNOD (Docker la da por defecto) puede dejar en su capa,
    con el nombre de lo que ejecutó, un nodo de dispositivo: el `open()` de Arx (root en el host, fuera del cgroup de
    dispositivos del contenedor) abría el dispositivo del HOST (un /dev/watchdog lo arma y reinicia la máquina). Ahora
    O_PATH + fstat antes de abrir de verdad, y la ruta no sale de la capa (openat2 con RESOLVE_BENEATH donde existe)."""
    if not upper or not upper.startswith("/") or not path.startswith("/") or ".." in path.split("/"):
        return None
    from arx.modules import safepath
    root = upper.rstrip("/")
    got = safepath.open_regular(root + path, beneath=root)
    return got[0] if got else None


def addresses(pid: int) -> list[str]:
    """Las IP propias del espacio de red del proceso, si NO es el del propio Arx (un contenedor con red bridge, CNI…).
    Con red de host comparten el del host: [] (aislar «su» IP sería aislar el host)."""
    try:
        if os.readlink(f"{PROC_ROOT}/{pid}/ns/net") == os.readlink(f"{PROC_ROOT}/self/ns/net"):
            return []
    except OSError:
        return []
    out, candidate = [], None
    for line in textlines((_read(f"{PROC_ROOT}/{pid}/net/fib_trie", 1 << 20) or "")):
        s = line.strip()
        if s.startswith(("|--", "+--")):
            candidate = s[3:].strip()
        elif "32 host LOCAL" in s and candidate:
            if not candidate.startswith("127.") and candidate not in out:
                out.append(candidate)
            candidate = None
    for line in textlines((_read(f"{PROC_ROOT}/{pid}/net/if_inet6", 65536) or "")):
        f = line.split()
        if len(f) < 6 or f[5] == "lo" or len(f[0]) != 32:
            continue
        addr = ":".join(f[0][i:i + 4] for i in range(0, 32, 4))
        try:
            import ipaddress
            a = ipaddress.IPv6Address(addr)
        except ValueError:
            continue
        if not (a.is_link_local or a.is_loopback) and str(a) not in out:
            out.append(str(a))
    return out[:8]


# ── ¿de verdad es un contenedor? (revisión de seguridad de la fase 1) ───────
# Las rutas que crea root (system.slice, machine.slice, kubepods, /docker/<id>) se creen por su nombre. En el subárbol
# DELEGADO de un usuario (user@UID.service, o un cgroup que no es de root) cualquiera crea un scope llamado
# «docker-<64 hex>.scope» con `systemd-run --user --scope` y sin root: su implante pasaba por contenedor, salía de la
# comparación del host y Arx se negaba a contenerlo. Ahí un contenedor se cree solo con pruebas que no da un nombre:
# su propio espacio de nombres de usuario y de montaje, y otra raíz (Podman sin root siempre los crea).
CGROUP_FS = "/sys/fs/cgroup"
_DELEGATED_RE = re.compile(r"(?:^|/)user@\d+\.service(?:/|$)")


def delegated(box: dict) -> bool:
    cg = str(box.get("cgroup") or "")
    if _DELEGATED_RE.search(cg):
        return True
    from arx.modules import selfprotect
    try:   # desde la copia del árbol (la del guardián): un montaje encima de la ruta no lo hace parecer delegado
        return selfprotect._cg_stat(f"{CGROUP_FS}/{cg}").st_uid != 0
    except OSError:
        return False


def _ns(proc_root: str, who: str, name: str) -> str | None:
    try:
        return os.readlink(f"{proc_root}/{who}/ns/{name}")
    except OSError:
        return None


def verify(pid: int, box: dict | None, proc_root: str | None = None) -> dict | None:
    """`box` si es un contenedor de verdad, marcado `rootless` si vive en un subárbol delegado; None si no."""
    if not box:
        return None
    if not delegated(box):
        return box
    root = proc_root or PROC_ROOT
    for name in ("user", "mnt"):
        mine, theirs = _ns(root, "self", name), _ns(root, str(pid), name)
        if not mine or not theirs or mine == theirs:
            return None
    try:
        a, b = fusefence.proc_stat(f"{root}/{pid}/root"), os.stat(f"{root}/self/root/")
    except OSError:
        return None
    if (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino):
        return None  # `unshare -Urm` sin otra raíz: un proceso del host con disfraz
    return {**box, "rootless": True}


# ── ejecutar desde un montaje escribible (volumen, bind mount, emptyDir, tmpfs) ─
# Lo que se ejecuta desde un montaje escribible que no es la raíz del contenedor (`curl -o /data/x; /data/x` tras un
# RCE, en un volumen) tampoco venía en la imagen: se juzga aquí, aparte del drift por capa escribible. Los montajes de un contenedor no cambian mientras vive: se leen una vez por contenedor.
_PSEUDO_FS = {"proc", "sysfs", "cgroup", "cgroup2", "devpts", "mqueue", "securityfs", "debugfs", "tracefs", "bpf",
              "fusectl", "configfs", "pstore", "binfmt_misc", "autofs", "hugetlbfs", "nsfs", "devtmpfs"}
_mounts_cache: dict[str, list[tuple[str, bool]]] = {}


def _unescape(s: str) -> str:
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), s)


def _mounts(pid: int, box: dict) -> list[tuple[str, bool]]:
    hit = _mounts_cache.get(box["id"])
    if hit is not None:
        return hit
    out = []
    for line in textlines((_read(f"{PROC_ROOT}/{pid}/mountinfo", 1 << 20) or "")):
        head, _, tail = line.partition(" - ")
        f, t = head.split(), tail.split()
        if len(f) < 6 or not t or t[0] in _PSEUDO_FS:
            continue
        mp, opts = _unescape(f[4]), f[5].split(",")
        if mp == "/":
            continue
        out.append((mp, "rw" in opts and "noexec" not in opts))
    if len(_mounts_cache) >= CONTAINERS_MAX:
        _mounts_cache.pop(next(iter(_mounts_cache)))
    _mounts_cache[box["id"]] = out
    return out


def mounted(pid: int, box: dict, path: str) -> bool:
    """¿Vive `path` (ruta de dentro) en un montaje que no es la raíz del contenedor?"""
    return any(path == mp or path.startswith(mp.rstrip("/") + "/") for mp, _w in _mounts(pid, box))


def volume_of(pid: int, box: dict, path: str) -> str | None:
    """El montaje escribible (que no es la raíz del contenedor) donde vive `path` (ruta de dentro), o None."""
    if not path.startswith("/"):
        return None
    best = None
    for mp, writable in _mounts(pid, box):
        if path == mp or path.startswith(mp.rstrip("/") + "/"):
            if best is None or len(mp) > len(best[0]):
                best = (mp, writable)
    return best[0] if best and best[1] else None


def of_process(pid: int) -> dict | None:
    """El contenedor de un proceso cualquiera (no solo de uno que escucha), o None si corre en el host."""
    return verify(pid, identify(_cgroup(pid)))


def labelled(box: dict) -> dict:
    """{id, name, image, runtime}: cómo se nombra ese contenedor en un aviso (describe). En Kubernetes, por su carga."""
    cid = str(box.get("id") or "")
    name = pod_of(box.get("cgroup") or "")
    if not name and box.get("runtime") == "docker":
        name = (_summary(cid) or {}).get("name")
    elif not name and (rec := stored(box)):
        name = next((n for n in rec.get("names") or () if isinstance(n, str) and n), None)
    return {"id": cid, "name": name or (cid if box.get("runtime") in SYSTEM_CONTAINERS else cid[:12]), "image": image_name(box),
            "runtime": box.get("runtime")}


def any_running() -> bool:
    """¿Corre ahora algún contenedor de un motor de imágenes (Docker, Podman, containerd, CRI-O)? Sin poder leer /proc, sí."""
    try:
        pids = [int(p) for p in os.listdir(PROC_ROOT) if p.isdigit()]
    except OSError:
        return True
    # casi todos los procesos comparten unos pocos cgroups: cada texto se juzga una vez
    texts = {(proctable.cgroup_text(pid) if PROC_ROOT == "/proc" else _cgroup(pid)) or "" for pid in pids}
    return any(box and box["runtime"] not in SYSTEM_CONTAINERS for box in map(identify, texts))


def in_systems(exe: str) -> list[tuple[int, int, dict]]:
    """[(pid, nacimiento, contenedor)] de lo que corre ese programa dentro de un contenedor de sistema (LXC, nspawn)."""
    from arx.modules import sweepcache
    return list((sweepcache.memo(("in_systems",), _in_systems_now) or {}).get(exe, ()))


def _in_systems_now() -> dict[str, list[tuple[int, int, dict]]]:
    """Lo mismo de todos los programas, en un solo recorrido."""
    from arx.modules import procsig
    out: dict[str, list[tuple[int, int, dict]]] = {}
    try:
        pids = [int(p) for p in os.listdir("/proc") if p.isdigit()]
    except OSError:
        return out
    for pid in pids:
        born = procsig.birth_of(pid)
        box = identify(_cgroup(pid)) if born is not None else None
        if not box or box.get("runtime") not in SYSTEM_CONTAINERS:
            continue
        exe, box = procsig.exe_of(pid), verify(pid, box)
        if exe and box and box.get("runtime") in SYSTEM_CONTAINERS and procsig.birth_of(pid) == born:
            out.setdefault(exe, []).append((pid, born, box))
    return out


def _read(path: str, limit: int = 65536) -> str | None:
    try:
        with open(path, "rb") as f:
            return f.read(limit).decode("utf-8", "replace")
    except OSError:
        return None


def _cgroup(pid: int) -> str:
    return _read(f"{PROC_ROOT}/{pid}/cgroup") or ""


def _cmdline(pid: int) -> list[str]:
    raw = _read(f"{PROC_ROOT}/{pid}/cmdline") or ""
    return [a for a in raw.split("\0") if a]


def _ppid(pid: int) -> int | None:
    stat = _read(f"{PROC_ROOT}/{pid}/stat") or ""
    try:
        return int(stat[stat.rindex(")") + 2:].split()[1])
    except (ValueError, IndexError):
        return None


def _summary(cid: str) -> dict | None:
    """Nombre, imagen y red de un contenedor, de su config.v2.json (escrito por dockerd, legible solo por root)."""
    if not _ID_RE.match(cid):
        return None
    path = os.path.join(DOCKER_ROOT, cid, "config.v2.json")
    try:
        st = os.stat(path)
    except OSError:
        return None
    sig = statsig.sig(st)
    hit = _cache.get(cid)
    if hit and hit[0] == sig:
        return hit[1]
    out = None
    if st.st_size <= CONFIG_MAX_BYTES:
        try:
            c = json.loads(_read(path, CONFIG_MAX_BYTES) or "")
        except ValueError:
            c = None
        if isinstance(c, dict):
            cfg = c.get("Config") if isinstance(c.get("Config"), dict) else {}
            host = c.get("HostConfig") if isinstance(c.get("HostConfig"), dict) else {}
            nets = (c.get("NetworkSettings") or {}).get("Networks") if isinstance(c.get("NetworkSettings"), dict) else {}
            ips = sorted({str(n.get("IPAddress")) for n in (nets or {}).values()
                          if isinstance(n, dict) and n.get("IPAddress")})
            out = {"id": cid[:12],
                   "name": redact.printable(str(c.get("Name") or "").lstrip("/"))[:64],
                   "image": redact.printable(str(cfg.get("Image") or ""))[:128],
                   "ips": ips,
                   "host_network": str(host.get("NetworkMode") or "") == "host",
                   "privileged": bool(host.get("Privileged"))}
    if len(_cache) >= CONTAINERS_MAX:
        _cache.pop(next(iter(_cache)))
    _cache[cid] = (sig, out)
    return out


def _by_ip(ip: str) -> dict | None:
    try:
        ids = os.listdir(DOCKER_ROOT)[:CONTAINERS_MAX]
    except OSError:
        return None
    for cid in ids:
        s = _summary(cid)
        if s and ip in s["ips"]:
            return s
    return None


def by_ip(ip: str) -> dict | None:
    """El contenedor de una IP: Docker (config.v2.json) o un pod/contenedor de CRI (revisión O13)."""
    return _by_ip(ip) or _cri_by_ip(ip)


_cri_ips: dict = {"at": 0.0, "map": {}}


def _cri_by_ip(ip: str, procs=None, now: float | None = None) -> dict | None:
    """Revisión 0.1.2 (O13): la IP de un pod de Kubernetes, de containerd o de CRI-O (sin config.v2.json), por los
    procesos de los contenedores y las direcciones de su espacio de red; {id, image (repositorio), pod}. Cada minuto."""
    import time as _time
    now = _time.monotonic() if now is None else now
    if procs is not None or now - _cri_ips["at"] >= 60 or not _cri_ips["at"]:
        if procs is None:
            from arx.modules import sensors
            procs = sensors.container_processes()
        found, seen = {}, set()
        for d in procs:
            box = d.get("box") or {}
            cid = str(box.get("id") or "")
            if box.get("runtime") == "docker" or cid in seen:
                continue
            seen.add(cid)
            for a in addresses(int(d["pid"])):
                found[a] = {"id": cid[:12], "image": image_name(box) or "", "key": d.get("image") or "",
                            "pod": pod_of(str(box.get("cgroup") or "")), "ips": [a]}
            if len(seen) >= CONTAINERS_MAX:
                break
        _cri_ips.update(at=now, map=found)
    return _cri_ips["map"].get(ip)


def _arg(argv: list[str], name: str) -> str | None:
    for i, a in enumerate(argv):
        if a == name and i + 1 < len(argv):
            return argv[i + 1]
        if a.startswith(name + "="):
            return a.split("=", 1)[1]
    return None


def of_pid(pid: int) -> dict | None:
    """El contenedor al que pertenece este proceso que escucha, o None si no se puede probar."""
    m = _CG_RE.search(_cgroup(pid))
    if m:  # un proceso dentro del contenedor (red del host): su cgroup lo dice
        s = _summary(m.group(1))
        return {**s, "via": "cgroup"} if s else None
    argv = _cmdline(pid)
    if not argv or os.path.basename(argv[0]) != "docker-proxy":
        return None
    parent = _ppid(pid)  # docker-proxy lo lanza dockerd: un docker-proxy suelto no prueba nada
    if not parent or not _DOCKERD_CG_RE.search(_cgroup(parent)):
        return None
    ip = _arg(argv, "-container-ip")
    s = _by_ip(ip) if ip else None
    return {**s, "via": "docker-proxy"} if s else None


def of_pids(pids: list[int]) -> dict | None:
    """Si TODOS los que escuchan son del mismo contenedor, ese contenedor; si no, None (no se atribuye a medias)."""
    found = [of_pid(p) for p in pids]
    if not found or any(c is None for c in found):
        return None
    ids = {c["id"] for c in found}
    return found[0] if len(ids) == 1 else None


def describe(c: dict) -> str:
    return f"{c.get('name') or c.get('id')} ({c.get('image') or '?'})"


# ── 0.1.2 · cobertura-red (revisión O2, O13): la imagen por su repositorio y el pod de Kubernetes ─────────────────
# Lo aprendido de un contenedor iba por el id de su imagen, que cambia con cada `helm upgrade`, Watchtower o `compose
# pull`: la misma carga, con la imagen nueva, volvía a ser «nueva». El repositorio sin tag ni digest no cambia.
_TASKS = "io.containerd.runtime.v2.task"
CRI_TASKS = (f"/run/containerd/{_TASKS}/k8s.io", f"/run/containerd/{_TASKS}/moby", f"/run/containerd/{_TASKS}/default",
             f"/run/k3s/containerd/{_TASKS}/k8s.io", f"/run/k0s/containerd/{_TASKS}/k8s.io",       # k3s y RKE2; k0s
             f"/var/snap/microk8s/common/run/containerd/{_TASKS}/k8s.io")
# El almacén de Podman y de CRI-O nombra el directorio por su controlador (overlay-containers, btrfs-containers, …); lo que
# arrancó con --rm está en el fichero de los volátiles.
STORAGE_DRIVERS = ("overlay", "btrfs", "zfs", "vfs")
CRIO_USERDATA = tuple(f"/run/containers/storage/{d}-containers" for d in STORAGE_DRIVERS)
_STORE_FILES = tuple(f"{d}-containers/{f}" for d in STORAGE_DRIVERS for f in ("containers.json", "volatile-containers.json"))
PODMAN_CONTAINERS_JSON = tuple(f"/var/lib/containers/storage/{f}" for f in _STORE_FILES)
DOCKER_FUSE = "/var/lib/docker/fuse-overlayfs"
DOCKER_FUSE_LAYERDB = "/var/lib/docker/image/fuse-overlayfs/layerdb/mounts"
_records = Memo(ttl=3600, retry=30, size=CONTAINERS_MAX)
PODS_LOG = "/var/log/pods"
_repo_cache: dict[str, str | None] = {}


_FALLBACK = re.compile(r"^(?:sha256|lower|docker|podman|containerd|crio|nerdctl|kubepods):[0-9a-f]{6,64}$")


_BARE_ID = re.compile(r"^[0-9a-f]{12,64}$")


def repository(name: str) -> str:
    """`registry:5000/org/app:1.2@sha256:…` → `registry:5000/org/app`; `docker.io/library/nginx:1` → `nginx`. Ronda 3
    (O-N3): una clave de reserva (`lower:<hash>`, `sha256:<id>`) no es un repositorio: «» (antes daba «lower» y todos
    los pods sin anotación compartían el principal `image:lower`)."""
    n = str(name or "").strip()
    if _FALLBACK.match(n):
        return ""
    if _BARE_ID.match(n):                  # «docker run 3f2a1bc4d5e6»: un id, no un nombre
        return ""
    n = n.split("@", 1)[0]
    if n.rfind(":") > n.rfind("/"):
        n = n[:n.rfind(":")]
    for prefix in ("docker.io/library/", "index.docker.io/library/", "docker.io/", "index.docker.io/"):
        if n.startswith(prefix):
            n = n[len(prefix):]
            break
    return redact.printable(n)[:128]


def _json_file(path: str):
    try:
        if os.stat(path).st_size > CONFIG_MAX_BYTES * 8:
            return None
        return json.loads(_read(path, CONFIG_MAX_BYTES * 8) or "")
    except (OSError, ValueError):
        return None


def _user_store(box: dict) -> tuple[str, int] | None:
    """(almacén, uid) de los contenedores sin root de quien arrancó este."""
    m = re.search(r"(?:^|/)user(?:-(\d+)\.slice|@(\d+)\.service)(?=/|$)", str(box.get("cgroup") or ""))
    if not m:
        return None
    try:
        import pwd
        uid = int(m.group(1) or m.group(2))
        return os.path.join(pwd.getpwuid(uid).pw_dir, ".local/share/containers/storage"), uid
    except (KeyError, ValueError, OverflowError):
        return None


def _user_json(path: str, uid: int):
    """Un fichero del almacén de un usuario: suyo, normal, y sin esperar a un montaje suyo."""
    import stat
    fd = fusefence.safe_open(path, os.O_RDONLY | os.O_NONBLOCK, follow=False)
    if fd is None:
        return None
    with os.fdopen(fd, "rb") as fh:
        try:
            st = os.fstat(fh.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_uid != uid or st.st_size > CONFIG_MAX_BYTES * 8:
                return None
            return json.loads(fh.read(CONFIG_MAX_BYTES * 8))
        except (OSError, ValueError):
            return None


def stored(box: dict | None) -> dict | None:
    """La ficha de ese contenedor en el almacén de Podman o de CRI-O (id, imagen, capa, fecha), con su `store`."""
    cid = str((box or {}).get("id") or "")
    if not _ID_RE.match(cid) or box.get("runtime") not in ("podman", "crio"):
        return None

    def compute():
        files = [(p, None) for p in PODMAN_CONTAINERS_JSON]
        if box.get("rootless") and (mine := _user_store(box)):
            files = [(os.path.join(mine[0], f), mine[1]) for f in _STORE_FILES]
        for path, uid in files:
            rows = _json_file(path) if uid is None else _user_json(path, uid)
            for c in rows if isinstance(rows, list) else ():
                if isinstance(c, dict) and c.get("id") == cid:
                    return {**c, "store": os.path.dirname(os.path.dirname(path)), "uid": uid or 0}
        return UNKNOWN
    return _records.get((cid, bool(box.get("rootless"))), compute)


def _stored_layer(box: dict) -> str | None:
    """La capa escribible de un contenedor cuyo overlay lo monta un programa (fuse-overlayfs), por lo que dice su almacén."""
    cid = str(box.get("id") or "")
    if box.get("runtime") == "docker":
        mount_id = (_read(os.path.join(DOCKER_FUSE_LAYERDB, cid, "mount-id"), 256) or "").strip()
        path, uid = os.path.join(DOCKER_FUSE, mount_id, "diff"), 0
        if not _ID_RE.match(cid) or not _ID_RE.match(mount_id):
            return None
    else:
        rec = stored(box)
        if not rec or not _ID_RE.match(str(rec.get("layer") or "")):
            return None
        path, uid = os.path.join(rec["store"], "overlay", rec["layer"], "diff"), rec["uid"]
    st = fusefence.safe_stat(path, follow=False)
    import stat
    if st is None or not stat.S_ISDIR(st.st_mode):
        return None
    if uid and (fusefence.safe_stat(rec["store"], follow=False) or st).st_uid != uid:
        return None
    return path


def _annotations(cid: str) -> tuple[dict, str]:
    """(anotaciones, fichero) de la tarea de containerd o de CRI-O."""
    for path in [os.path.join(root, cid, "config.json") for root in CRI_TASKS] + \
                [os.path.join(root, cid, "userdata", "config.json") for root in CRIO_USERDATA]:
        c = _json_file(path)
        if isinstance(c, dict) and isinstance(c.get("annotations"), dict) and c["annotations"]:
            return c["annotations"], path
    return {}, ""


def _short(image) -> str | None:
    m = re.search(r"(?:^|sha256:)([0-9a-f]{64})$", str(image or ""))
    return f"sha256:{m.group(1)[:12]}" if m else None


def image_ref(box: dict) -> str | None:
    """La clave de la imagen de un contenedor sin capas que mirar: su id, o el nombre completo con su etiqueta."""
    cid = str(box.get("id") or "")
    if box.get("runtime") == "incus":
        return _short((instance(cid) or {}).get("base"))
    if not _ID_RE.match(cid) or box.get("runtime") == "docker":
        return None
    if (rec := stored(box)) and _short(rec.get("image")):
        return _short(rec["image"])
    ann, _path = _annotations(cid)
    full = ann.get("io.kubernetes.cri-o.ImageRef") or ann.get("io.kubernetes.cri.image-name") or ann.get("nerdctl/image")
    return _short(full) or (redact.printable(str(full)).replace("|", "_")[:128] if full else None)


def fixed_image(key: str) -> bool:
    """¿Esa clave es de un contenido que no cambia (un id), y no una etiqueta?"""
    return bool(re.match(r"^(?:sha256|lower):[0-9a-f]{12}", str(key or "")))


def created(box: dict) -> float | None:
    """Cuándo se creó ese contenedor (segundos), según su runtime."""
    from arx.modules import boxident
    cid, runtime = str(box.get("id") or ""), box.get("runtime")
    if runtime == "docker":
        return boxident.epoch(_docker_config(cid).get("Created"))
    if runtime == "incus":
        return boxident.epoch((instance(cid) or {}).get("created"))
    if not _ID_RE.match(cid):
        return None
    if rec := stored(box):
        return boxident.epoch(rec.get("created"))
    ann, path = _annotations(cid)
    if "io.kubernetes.cri.sandbox-id" in ann:  # en Kubernetes un contenedor no se vuelve a arrancar: se hace otro
        try:
            return os.stat(path).st_mtime
        except OSError:
            return None
    return boxident.epoch(ann.get("io.kubernetes.cri-o.Created"))


def image_name(box: dict | None) -> str | None:
    """El repositorio de la imagen de un contenedor, de lo que escribe su runtime (sin hablar con él): Docker
    (config.v2.json, Config.Image), containerd/CRI (anotación io.kubernetes.cri.image-name del config.json de la
    tarea), CRI-O (io.kubernetes.cri-o.ImageName), Podman (containers.json) y LXD o Incus (su ficha). None si no se sabe."""
    cid = str((box or {}).get("id") or "")
    if (box or {}).get("runtime") in ("lxc", "incus"):
        return (instance(cid) or {}).get("image")
    if not _ID_RE.match(cid):
        return None
    if cid in _repo_cache:
        return _repo_cache[cid]
    name = None
    if box.get("runtime") == "docker":
        name = (_summary(cid) or {}).get("image") or None
    if not name:
        ann, _path = _annotations(cid)
        name = ann.get("io.kubernetes.cri.image-name") or ann.get("nerdctl/image") \
            or ann.get("io.kubernetes.cri-o.ImageName") or ann.get("io.kubernetes.cri-o.Image") or None
    if not name and (rec := stored(box)):
        try:
            name = (json.loads(rec.get("metadata") or "{}") or {}).get("image-name")
        except (ValueError, AttributeError, TypeError):
            name = None
    repo = repository(name) if isinstance(name, str) and name and not name.startswith("sha256:") else None
    if len(_repo_cache) >= CONTAINERS_MAX:
        _repo_cache.pop(next(iter(_repo_cache)))
    _repo_cache[cid] = repo
    return repo


def full_repository(name: str) -> str:
    """El registro y el repositorio de una imagen, enteros y sin etiqueta: `falcosecurity/falco:1` →
    `docker.io/falcosecurity/falco`. «» si no es un nombre."""
    short = repository(name)
    if not short:
        return ""
    head, slash, _rest = short.partition("/")
    if slash and ("." in head or ":" in head or head == "localhost"):
        return short
    return f"docker.io/{short}" if slash else f"docker.io/library/{short}"


DOCKER_REPOS = "/var/lib/docker/image/*/repositories.json"


def registry_ref(box: dict | None, layers_key: str = "") -> dict | None:
    """De qué imagen es un contenedor, con el registro: {repo, digest, pulled}. `digest`: el del registro si se descargó de
    él; si no, el id de la imagen, o la huella de sus capas (`layers_key`). `pulled`: ¿se descargó de ese repositorio? Una
    construida aquí, o a la que se puso ese nombre, no."""
    import glob
    cid = str((box or {}).get("id") or "")
    if not _ID_RE.match(cid):
        return None
    if box.get("runtime") == "docker":
        name, image = str((_summary(cid) or {}).get("image") or ""), _docker_image_id(cid) or ""
        repo = full_repository(name)
        if not repo or not image:
            return None
        for path in sorted(glob.glob(DOCKER_REPOS)):
            known = (_json_file(path) or {}).get("Repositories")
            for refs in (known if isinstance(known, dict) else {}).values():
                for ref, ident in (refs if isinstance(refs, dict) else {}).items():
                    if ident == image and "@" in ref and full_repository(ref) == repo:
                        return {"repo": repo, "digest": ref.split("@", 1)[1], "pulled": True}
        return {"repo": repo, "digest": image, "pulled": False}
    short = image_name(box)
    repo = full_repository(short or "")
    return {"repo": repo, "digest": layers_key, "pulled": box.get("runtime") != "podman"} if repo and layers_key else None


_POD_RE = re.compile(r"(?:^|/)kubepods[a-z._/-]*?(?:/|-)pod([0-9a-f]{8}[-_][0-9a-f]{4}[-_][0-9a-f]{4}[-_][0-9a-f]{4}[-_][0-9a-f]{12})"
                     r"(?:\.slice)?(?=/|$)")
_QOS_RE = re.compile(r"(?:^|/)kubepods(?:\.slice)?(?:/kubepods-|/)(burstable|besteffort)(?:\.slice)?(?=/|$)")
_WORKLOAD_RE = re.compile(r"^(?P<w>.+?)(?:-[0-9a-f]{6,10}-[0-9a-z]{5}|-[0-9a-z]{5}|-\d+)$")


def pod_uid(cgroup: str) -> str | None:
    m = _POD_RE.search(str(cgroup or ""))
    return m.group(1).replace("_", "-") if m else None


def _pods_now(logs: str) -> dict[str, str] | None:
    """{uid: «espacio/carga»} de los pods que tienen su carpeta en `logs`."""
    out: dict[str, str] = {}
    try:
        for d in os.listdir(logs)[:4096]:
            ns, _, rest = d.partition("_")
            pod, _, uid = rest.rpartition("_")
            if uid and ns and pod:
                m = _WORKLOAD_RE.match(pod)
                out.setdefault(uid, f"{ns}/{m.group('w') if m else pod}")
    except OSError:
        return None
    return out


def pod_of(cgroup: str, logs: str = PODS_LOG) -> str | None:
    """«espacio/carga» del pod de una ruta de cgroup de Kubernetes, estable entre reinicios (sin el sufijo aleatorio
    del ReplicaSet, del DaemonSet o el ordinal del StatefulSet), de /var/log/pods/<espacio>_<pod>_<uid>. «qos:…» si solo
    se ve la clase (un cgroup de nivel 2 de un pod Burstable o BestEffort); None si no es de Kubernetes."""
    uid = pod_uid(cgroup)
    if uid:
        from arx.modules import sweepcache
        names = sweepcache.memo(("pods", logs), lambda: _pods_now(logs)) or {}
        return names.get(uid) or f"pod-{uid[:8]}"
    m = _QOS_RE.search(str(cgroup or ""))
    return f"qos:{m.group(1)}" if m else None
