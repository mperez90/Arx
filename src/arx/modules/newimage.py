"""Arx · newimage: la imagen de contenedor que este servidor no había usado nunca, y quién la arrancó (0.1.3).

Una versión nueva de un repositorio conocido es un despliegue: lo que ejecuta en sus primeros minutos se aprende (guard). Un
repositorio que nunca corrió aquí no se aprende solo: se avisa, medio, con quién lo arrancó y qué puede hacer en el servidor, y
espera a que alguien lo acepte (conjunto `image_repos`). Es alto si además tiene poderes sobre el servidor, o si lo arrancó una
cuenta o un servicio que no había arrancado contenedores antes. No saber quién fue no lo hace alto.

  · Lo conocido: lo que corría mientras se aprendía. En una base anterior, una semana desde este módulo, más las imágenes que
    había en el disco ese día (el trabajo de cada mes no corre todos los días).
  · El nombre no basta: una imagen de Docker hecha o etiquetada aquí no es la del registro que se llama igual. Se apunta aparte
    («nginx [local]») según lo que guarda dockerd de cada una. El mismo contenido (el id de la imagen) no es una imagen nueva
    aunque cambie de nombre: subirla a un registro o ponerle otra etiqueta no avisa, y su versión siguiente sí.
  · En Kubernetes quien elige las imágenes es el clúster, no una cuenta de este servidor: queda apuntado, sin avisar. Lo que
    hace un pod lo miran kubenode y ctrescape (con sus poderes sobre el servidor).
  · Quién: los clientes del runtime (docker, podman, compose, nerdctl, ctr) se apuntan cuando se ejecutan, por el aviso de exec
    que ya llega. Se casan con el contenedor por la imagen que nombra su orden, o por la hora. De la orden se enseña el verbo,
    la imagen y el directorio: el resto puede llevar contraseñas.
"""
from __future__ import annotations

import collections
import os
import re
import threading
import time

from arx import redact
from arx.i18n import tr
from arx.memo import UNKNOWN, Memo
from arx.modules import containers, vitals

SET = "image_repos"
SINCE = "images_since"           # meta: cuándo empezó a mirarse esto con esta base
STARTERS, PENDING = "image_starters", "image_pending"    # meta: quién arranca contenedores, y lo que espera a alguien
IDS = "image_ids"                # meta: ids completos de las imágenes conocidas que han corrido
LOCAL, KUBE = " [local]", " [kubernetes]"
NONE = "<none>"                  # como la llama docker: una imagen sin nombre
MAX, META_MAX, IDS_MAX = 64, 200, 400
KEEP_S = 1800.0                  # un `compose up` que descarga imágenes grandes tarda
NEAR_S = 120.0                   # cuánto puede tardar en nacer el contenedor desde una orden que no nombra su imagen
OLD_DAYS = 7
PER_S = 20
PROC = "/proc"
_TICK = os.sysconf("SC_CLK_TCK")

CLIENTS = frozenset({"docker", "docker-compose", "podman", "podman-compose", "podman-remote", "nerdctl", "ctr"})
_STARTS = frozenset({"run", "create", "start", "up", "restart", "deploy", "update", "play"})
_OTHER = frozenset({"exec", "build", "buildx", "logs", "ps", "ls", "list", "pull", "push", "images", "inspect", "rm", "rmi", "stop",
                    "kill", "cp", "save", "load", "import", "export", "tag", "login", "logout", "events", "stats", "top", "attach",
                    "wait", "network", "volume", "volumes", "system", "info", "version", "config", "down", "pause", "unpause",
                    "search", "history", "diff", "port", "rename", "commit", "prune", "secret", "node", "swarm", "context",
                    "manifest", "plugin", "trust", "healthcheck", "generate", "init", "content", "snapshots", "namespaces"})

_clients: collections.deque = collections.deque(maxlen=MAX)
_lock = threading.Lock()
_rate = {"t": 0.0, "n": 0}
_local = Memo(3600, size=16)     # (fichero de dockerd, firma) → {repositorio: {id: ¿vino de un registro?}}


def reset() -> None:
    with _lock:
        _clients.clear()
    _local.clear()
    _rate.update(t=0.0, n=0)


# ── quién arranca contenedores ───────────────────────────────────────────────
def verb(argv: list[str]) -> str | None:
    """La orden que arranca un contenedor en esa línea, o None si hace otra cosa."""
    for a in argv[1:]:
        if a in _STARTS:
            return a
        if a in _OTHER:
            return None
    return None


def _words(argv: list[str]) -> list[str]:
    return [a for a in argv[1:] if a and not a.startswith("-") and "=" not in a and len(a) <= 256]


def observe_exec(pid: int, comm: str, now: float | None = None) -> None:
    """Por cada exec, con su nombre ya leído: solo sigue si es un cliente de un runtime."""
    if comm not in CLIENTS:
        return
    now = time.monotonic() if now is None else now
    if now - _rate["t"] >= 1.0:
        _rate.update(t=now, n=0)
    _rate["n"] += 1
    if _rate["n"] > PER_S:
        return
    argv = [a for a in (containers._read(f"{PROC}/{pid}/cmdline", 16384) or "").split("\0") if a]
    if not (what := verb(argv)):
        return
    who = _who(pid)
    if who is None:
        return
    try:
        cwd = redact.printable(os.readlink(f"{PROC}/{pid}/cwd"))[:160]
    except OSError:
        cwd = ""
    group = next((a for a in argv[1:] if a in ("compose", "stack", "service", "kube")), "")
    with _lock:
        _clients.append({"pid": pid, "start": _start(pid), "at": time.time(), "key": who[0], "who": who[1], "cwd": cwd,
                         "cmd": " ".join(x for x in (comm, group, what) if x),
                         "images": {containers.repository(w) or w for w in _words(argv)}, "group": bool(group) or "compose" in comm})


def _start(pid) -> int | None:
    from arx.modules import sensors
    return sensors._stat_of(PROC, str(pid))[1]


def _who(pid: int) -> tuple[str, str] | None:
    """(clave estable, cómo se nombra) de quien lanzó ese proceso. Un contenedor, por el repositorio de su imagen: su id cambia
    cada vez que se actualiza."""
    from arx.modules.response import actors
    a = actors.actor_of_pid(pid)
    if not a:
        return None
    if a.get("type") == "container":
        box = containers.of_process(pid) or {}
        name = containers.image_name(box)
        if name:
            return f"image:{name}", tr("the container of {image}", image=name)
    return str(a.get("key") or f"{a.get('type')}:{a.get('name')}"), actors.actor_text(a)


def _before(started: int | None) -> list[dict]:
    if started is None:
        return []
    with _lock:
        rows = [c for c in _clients if c["start"] is not None and c["start"] <= started + 2 * _TICK]
    rows.reverse()
    return rows


def named_by(repo: str, started: int | None, image_id: str = "") -> dict | None:
    """El cliente cuya orden nombra esa imagen, por su repositorio o por su id."""
    name, digest = repo.removesuffix(LOCAL), image_id.partition(":")[2]
    for c in _before(started):
        if started - c["start"] <= KEEP_S * _TICK and (
                name and name in c["images"] or digest and any(_ID.match(w) and digest.startswith(w) for w in c["images"])):
            return c
    return None


def starter(repo: str, started: int | None, image_id: str = "") -> dict | None:
    """El cliente que arrancó un contenedor de esa imagen nacido en `started` (tics desde el arranque)."""
    if c := named_by(repo, started, image_id):
        return c
    for c in _before(started):       # un compose no dice la imagen: el que acababa de lanzarse, o el que seguía trabajando
        ago = (started - c["start"]) / _TICK
        if c["group"] and (ago <= NEAR_S or ago <= KEEP_S and _start(c["pid"]) == c["start"]):
            return c
    return None


# ── de dónde salió la imagen ─────────────────────────────────────────────────
def _table_of(path: str):
    raw = containers._json_file(path)
    if not isinstance(raw, dict):
        return UNKNOWN
    table: dict = {}
    for name, refs in (raw.get("Repositories") or {}).items():
        ids = table.setdefault(containers.repository(name), {})
        for ref, image in refs.items() if isinstance(refs, dict) else ():
            ids[str(image)[:19]] = ids.get(str(image)[:19], False) or "@sha256:" in str(ref)
    return table


def _tables() -> list[dict]:
    """Lo que dockerd guarda de cada repositorio: {repositorio: {id de imagen: ¿vino de un registro?}}, por almacén."""
    from arx.modules import statsig
    base, out = os.path.join(os.path.dirname(containers.DOCKER_ROOT), "image"), []
    try:
        drivers = sorted(os.listdir(base))[:8]
    except OSError:
        return []
    for d in drivers:
        path = os.path.join(base, d, "repositories.json")
        try:
            sig = statsig.sig(os.stat(path))
        except OSError:
            continue
        table = _local.get((path, sig), lambda path=path: _table_of(path))
        if table is not None:
            out.append(table)
    return out


_ID = re.compile(r"^[0-9a-f]{4,64}$")
_POD = re.compile(r"[/-]pod([0-9a-f]{32}|[0-9a-f]{8}(?:[-_][0-9a-f]{4}){3}[-_][0-9a-f]{12})(?:\.slice)?(?=/|$)")   # el corto, el estático
_NUMBER = re.compile(r"^(?:[0-9]+|(?=[0-9a-f]*[0-9])[0-9a-f]{7,40})$")


def _built_by_compose(repo: str, cid: str) -> str:
    """«build-1234-web» → «build-#-web» si compose le puso ese nombre por el del proyecto y el servicio (lo dice la ficha del
    contenedor): el proyecto se llama como su directorio, y el de una integración continua lleva el número del trabajo."""
    labels = (containers._docker_config(cid).get("Config") or {}).get("Labels") or {}
    project, service = (str(labels.get(f"com.docker.compose.{k}") or "") for k in ("project", "service"))
    if not project or not service or repo not in (f"{project}-{service}", f"{project}_{service}"):
        return repo
    return _unnumbered(repo)


def _unnumbered(repo: str) -> str:
    parts = re.split(r"([-_])", repo)
    out = ["#" if _NUMBER.match(p) else p for p in parts]
    return "".join(out) if any(p not in "#-_" for p in out) else repo


def item_of(d: dict) -> str | None:
    """Cómo se apunta la imagen de ese proceso; None si no se sabe su nombre."""
    box = d.get("box") or {}
    repo, cid = containers.image_name(box) or "", str(box.get("id") or "")
    if box.get("runtime") != "docker":
        return repo or None
    tables, digest = _tables(), (containers._docker_image_id(cid) or "").partition(":")[2]
    if digest and (not repo or _ID.match(repo) and digest.startswith(repo)):      # arrancada por su id
        repo = min((r for t in tables for r, ids in t.items() if r and d.get("image") in ids), default="")
        if not repo:
            return NONE + LOCAL
    if not repo:
        return None
    known = [t[repo][d["image"]] for t in tables if d.get("image") in t.get(repo, ())]
    if known and not any(known):
        return _built_by_compose(repo, cid) + LOCAL
    return repo


def _of_kubernetes(d: dict) -> bool:
    """¿Lo arrancó el kubelet de este servidor? La ruta del cgroup la puede pedir cualquiera (`docker run --cgroup-parent`):
    cuenta si es la de los pods, no es de un usuario y el kubelet tiene el directorio de ese pod."""
    from arx.modules import kubenode
    box = d["box"]
    cgroup = str(box.get("cgroup") or "")
    m = _POD.search(cgroup)
    uid = m.group(1).replace("_", "-") if m else ""
    # con cgroups de la primera versión la ruta lleva delante su jerarquía («12:pids:/kubepods/…»)
    if not uid or not re.match(r"(?:\d+:[^:]*:)?/*kubepods", cgroup) or containers.delegated(box):
        return False
    stores = [p for k in kubenode.KUBELET_DIRS if os.path.isdir(p := os.path.join(k, "pods"))]
    if not stores and box.get("runtime") != "docker":
        return True                        # un kubelet con su directorio en otro sitio
    return any(os.path.isdir(os.path.join(p, u)) for p in stores for u in {uid, uid.replace("-", "")})


def on_disk() -> set[str]:
    """Los repositorios de las imágenes que hay en el disco (Docker y Podman). Una hecha aquí, también como se llamará al
    correr si la hizo compose (item_of): en el disco aún no hay contenedor que lo diga."""
    out = {name for t in _tables() for repo, ids in t.items() if repo and ids
           for name in ((repo,) if any(ids.values()) else (repo + LOCAL, _unnumbered(repo) + LOCAL))}
    for store in containers.PODMAN_CONTAINERS_JSON:
        images = os.path.join(os.path.dirname(store).removesuffix("-containers") + "-images", "images.json")
        for i in containers._json_file(images) or []:
            for n in (i.get("names") or ()) if isinstance(i, dict) else ():
                out.add(containers.repository(n))
    return {r for r in out if r}


# ── el barrido ───────────────────────────────────────────────────────────────
def _meta(change) -> None:
    from arx import config
    from arx.modules import baseline
    with config.locked("baseline"):
        b = baseline.load()
        if b and change(b):
            baseline.save(b)


def waiting(base: dict) -> set[str]:
    """Los nombres con que corren las imágenes que esperan a alguien."""
    rows = (base.get("meta") or {}).get(PENDING) or {}
    return {n for r in pending(base) for n in (rows[r] or {}).get("repos") or (r.removesuffix(LOCAL),)}


def pending(base: dict) -> set[str]:
    """Las imágenes que aún esperan a que alguien las acepte."""
    known = (base.get("sets") or {}).get(SET) or {}
    return {r for r in (base.get("meta") or {}).get(PENDING) or {} if r not in known}


def _is_learning(base: dict, now=None) -> bool:
    from datetime import datetime, timedelta, timezone

    from arx.modules import baseline
    meta = base.get("meta") or {}
    if not meta.get("sealed") or baseline.in_maturation(base):
        return True
    since = baseline._parse(meta.get(SINCE))
    if since is None:
        return True
    return baseline._maturation_hwm(now or datetime.now(timezone.utc)) - since <= timedelta(days=baseline.COBRED_LEARN_DAYS)


def _known_starters(meta: dict, running: set[str]) -> dict[str, bool]:
    """{quién: ¿ya arrancaba contenedores?}: mientras se aprendía o desde hace una semana, salvo que espere algo suyo de su
    primera semana. Lo que alguien ya conocido arrancó después no lo convierte en desconocido."""
    from datetime import datetime, timedelta, timezone

    from arx.modules import baseline
    week = timedelta(days=OLD_DAYS)
    old = datetime.now(timezone.utc) - week
    waits: dict[str, list] = {}
    for item, v in (meta.get(PENDING) or {}).items():
        at = baseline._parse(v["at"]) if (v or {}).get("at") else None
        if item in running or at and at > old:
            waits.setdefault(str((v or {}).get("key")), []).append(at)
    out = {}
    for key, stamp in (meta.get(STARTERS) or {}).items():
        at = baseline._parse(stamp) if stamp else None
        out[key] = not stamp or bool(at and at <= old and not any(w is None or w < at + week for w in waits.get(key, ())))
    return out


def sweep(base: dict, procs: list[dict] | None = None) -> tuple[list[dict], set[str]]:
    """(hallazgos, claves de imagen de lo que espera a alguien: guard no aprende lo que ejecutan)."""
    from arx.modules import baseline, ctrescape
    if procs is None:
        from arx.modules import sensors
        procs = sensors.container_processes()
    sets, meta = base.get("sets") or {}, base.get("meta") or {}
    known, learning = sets.get(SET), _is_learning(base)
    if not meta.get(SINCE):
        baseline.mark_cobred_since(SINCE)
    boxes: dict[str, list[dict]] = {}
    for d in procs:
        boxes.setdefault(str(d["box"].get("id")), []).append(d)
    items = {cid: item for cid, rows in boxes.items() if (item := item_of(rows[0]))}
    if known is None:
        baseline.adopt_items(SET, sorted(set(items.values()) | on_disk()))
        known = dict.fromkeys(items.values(), 1)
    elif learning and (new := sorted(set(items.values()) - set(known))):
        baseline.update_items(SET, add=new)
        known = {**known, **dict.fromkeys(new, 1)}
    waits, ids = dict(meta.get(PENDING) or {}), dict.fromkeys(meta.get(IDS) or (), 1)
    done = [r for r in waits if r in known]
    with _lock:
        seen = {c["key"] for c in _clients if time.time() - c["at"] <= KEEP_S}
    old = _known_starters(meta, set(items.values()))
    # quien arrancó lo que alguien aceptó ya no es un desconocido
    trust = {str(waits[r].get("key")) for r in done if waits[r].get("key")} | (seen if learning else set())
    digests = {cid: containers._docker_image_id(cid) or "" for cid in items if boxes[cid][0]["box"].get("runtime") == "docker"}
    ids_new = {digests[cid]: 1 for cid, item in items.items() if item in known and digests.get(cid)}
    ids_new = {i: 1 for i in ids_new if i not in ids}
    out, held, fresh, learnt = [], set(), {}, set()
    for cid, rows in boxes.items():
        item, digest = items.get(cid), digests.get(cid, "")
        if item is None or item in known or item in learnt:
            continue
        if digest and (digest in ids or digest in ids_new):      # el mismo contenido, con otro nombre
            if not item.endswith(LOCAL) and item + LOCAL in known and \
                    any(t.get(item, {}).get(rows[0]["image"]) for t in _tables()):
                learnt.add(item)                                 # la hecha aquí, que ya está en su registro
            continue
        born = min((d["start"] for d in rows if d.get("start") is not None), default=None)
        repo = containers.image_name(rows[0]["box"]) or item.removesuffix(LOCAL)
        powers = ctrescape.risky(rows[0]["pid"], rows[0]["box"], PROC)
        if _of_kubernetes(rows[0]) and not named_by(repo, born, digest):
            if (own := item + KUBE) not in known and own not in learnt:
                learnt.add(own)
                out.append(_finding(own, cid, rows, {}, powers, known_starter=None, kube=True))
            continue
        held.add(rows[0]["image"])
        if item in fresh:
            if repo not in fresh[item]["repos"]:
                fresh[item]["repos"] = sorted([*fresh[item]["repos"], repo])[:16]
            continue
        had = waits.get(item) or {}
        by = had if had.get("key") else starter(repo, born, digest) or {}
        fresh[item] = {k: by[k] for k in ("key", "who", "cmd", "cwd") if by.get(k)} | {"repos": [repo]}
        if at := (had.get("at") if had else baseline._now()):
            fresh[item]["at"] = at
        out.append(_finding(item, cid, rows, fresh[item], powers, known_starter=_is_known(by.get("key"), old, trust)))
    if learnt:
        baseline.update_items(SET, add=sorted(learnt))
    add = {k: ("" if k in trust else baseline._now()) for k in seen | trust
           if k not in (meta.get(STARTERS) or {}) or k in trust and meta[STARTERS][k]}
    if done or add or ids_new or _waiting(waits, fresh, done) != waits:
        def change(b: dict) -> bool:
            m = b["meta"]
            m[PENDING] = _waiting(m.get(PENDING) or {}, fresh, done)
            m[STARTERS] = dict(list({**(m.get(STARTERS) or {}), **add}.items())[-META_MAX:])
            if ids_new:
                m[IDS] = [*(i for i in m.get(IDS) or () if i not in ids_new), *ids_new][-IDS_MAX:]
            return True
        _meta(change)
    return out, held


def _waiting(had: dict, fresh: dict, done: list[str]) -> dict:
    """Lo que espera a alguien. Si no cabe, se queda antes lo que corre y, de eso, lo que ya estaba: en un servidor con más
    imágenes en espera que sitio, la lista no cambia en cada barrido."""
    rows = {r: v for r, v in {**had, **fresh}.items() if r not in done}
    if len(rows) <= META_MAX:
        return rows
    first = [r for r in rows if r in fresh and r in had] + [r for r in rows if r in fresh and r not in had]
    keep = set((first + [r for r in reversed(rows) if r not in fresh])[:META_MAX])
    return {r: v for r, v in rows.items() if r in keep}


def _is_known(key: str | None, old: dict[str, bool], trust: set[str]) -> bool | None:
    """None si no se puede decir: no se vio quién, o aún no se ha visto a nadie arrancar uno (en un servidor cuyos contenedores
    llevan meses en marcha, el primero que lo haga no es raro por ser el primero)."""
    if not key or not any(old.values()):
        return None
    return bool(old.get(key) or key in trust)


def _finding(item: str, cid: str, rows: list[dict], by: dict, powers: list[str], known_starter: bool | None,
             kube: bool = False) -> dict:
    from arx.modules import ctrescape
    pod = containers.pod_of(str(rows[0]["box"].get("cgroup") or ""))
    exes, name = sorted({str(d.get("exe")) for d in rows}), item.removesuffix(KUBE)
    if by.get("who"):
        who = tr("started by {who} with «{cmd}»", who=by["who"], cmd=by["cmd"])
        if by.get("cwd"):
            who += tr(" in {place}", place=by["cwd"])
    elif pod:
        who = tr("started by Kubernetes for {pod}", pod=pod)
    else:
        who = tr("no order that started it was seen (a program can also ask the runtime directly)")
    can = tr("on this server it can: {powers}", powers=", ".join(powers)) if powers else tr("no special power over this server")
    strong = ctrescape.strong(powers)
    if kube:
        why = [tr("the cluster chooses the images of its pods: noted, and what each pod does is watched apart")]
    else:
        why = [tr("no container of this image had ever run here, so nothing it does is taken as normal. If it is yours: arx accept")]
    if name.endswith(LOCAL):
        why.append(tr("it was built or tagged on this server: it is not the one a registry has with that name"))
    if name.startswith(NONE):
        why.append(tr("it has no name: accepting it accepts every image without one (what they can do on this server is still told apart); "
                      "give it a name to follow it by itself"))
    if known_starter is False:
        why.append(tr("whoever started it had not started containers before"))
    if strong:
        why.append(tr("with what it was given, one command inside it is enough to act on the server"))
    return {"sev": "info" if kube else "high" if strong or known_starter is False else "med", "kind": "container_image_new", "set": SET, "item": item,
            "detail": tr("a container image never used on this server is running: {image} ({cid}); {who}; {can}; it runs {exes}",
                         image=name, cid=cid[:12], who=who, can=can, exes=", ".join(exes[:4])),
            "why": "; ".join(why),
            "target": {"container": rows[0]["box"], "image": name, "grants": powers, "exe": exes[0], "exes": exes[:12],
                       "started_by": by.get("who") or ""},
            "fp_key": f"container_image_new|{item}|{'strong' if strong else ''}"}


def quietly_observe(pid: int, comm: str) -> None:
    try:
        observe_exec(pid, comm)
    except Exception as err:  # noqa: BLE001 - quién lo arrancó suma; el hilo de los exec no se para por esto
        vitals.swallowed("newimage.observe_exec", err)
