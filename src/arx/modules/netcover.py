"""Arx · netcover — la cobertura de red de 0.1.2 (revisión 0.1.2, 06-H2, H3, H4, H6, H10, H12): un hilo, un grupo de
NFLOG y un punto de entrada en el barrido.

  · el hilo `arx-netcover` lee el grupo de NFLOG 9 (bloqueado en `recv` en reposo: coste cero) con tres familias de
    prefijos: las peticiones al servicio de metadatos (`imds`), las consultas y respuestas DNS de todas las cuentas
    (`dnstunnel`); y cada minuto lee por netlink los contadores de conexiones nuevas (`beacon`);
  · `sweep()` lo juzga en cada barrido, con lo aprendido de la base, y añade lo que no necesita hilo: el riesgo y la
    huida de contenedores (`ctrescape`), el SSH saliente (`netnew.ssh_lateral`) y la web (`webrce`);
  · lo que se aprende mientras la base madura entra en sus conjuntos de la base (`imds_access`, `beacons`, `dns_tunnel`,
    `ssh_out`, `ssh_lateral`, `container_risky`, `container_escape`, `ctr_runtime_socket`); lo demás se acepta con
    `arx accept`.

Fallo abierto: sin NFLOG, sin `socket cgroupv2` o sin nftables, cada parte degrada por su cuenta y el resto sigue.
"""
from __future__ import annotations

import os
import socket
import struct
import subprocess
import threading
import time

from arx.modules import dnswatch

GROUP = 9
COPY_RANGE = 512
NFULA_UID = 11
READ_EVERY_S = 60.0
_stop = threading.Event()
_state = {"mode": "off", "error": None, "epoch": None, "cgroup": None, "events": 0, "last_read": 0.0,
          "wake": None, "imds": False, "dns": False, "beacon": False}
_cg_cache: dict = {"at": 0.0, "map": {}}


# ── NFLOG ────────────────────────────────────────────────────────────────────
def packets(data: bytes) -> list[tuple[str, int | None, bytes]]:
    """(prefijo, uid, paquete) de cada mensaje NFLOG de un datagrama."""
    out, off = [], 0
    while off + 16 <= len(data):
        length, mtype = struct.unpack_from("=IH", data, off)
        if length < 16 or off + length > len(data):
            break
        if mtype == (dnswatch.NFNL_SUBSYS_ULOG << 8) | dnswatch.NFULNL_MSG_PACKET:
            prefix, uid, payload, a = "", None, b"", off + 20
            while a + 4 <= off + length:
                alen, atype = struct.unpack_from("=HH", data, a)
                if alen < 4:
                    break
                body, t = data[a + 4:a + alen], atype & 0x7FFF
                if t == dnswatch.NFULA_PREFIX:
                    prefix = body.split(b"\0", 1)[0].decode("ascii", "replace")
                elif t == NFULA_UID and len(body) >= 4:
                    uid = struct.unpack("!I", body[:4])[0]
                elif t == dnswatch.NFULA_PAYLOAD:
                    payload = bytes(body)
                a += (alen + 3) & ~3
            if prefix and payload:
                out.append((prefix, uid, payload))
        off += (length + 3) & ~3
    return out


def dispatch(items: list[tuple[str, int | None, bytes]], now: float | None = None) -> bool:
    """Reparte lo leído. True si algo merece despertar al barrido (credenciales de la nube pedidas)."""
    from arx.modules import dnstunnel, imds
    urgent = False
    for prefix, uid, payload in items:
        try:
            if prefix.startswith("arximd"):
                urgent = imds.urgent(imds.note(prefix, uid, payload, now)) or urgent
            elif prefix == dnstunnel.PREFIX_Q:
                dnstunnel.note_query(uid, payload, now)
            elif prefix == dnstunnel.PREFIX_M:   # un resolutor o el correo (ronda 3, S-N5)
                dnstunnel.note_query(uid, payload, now, quiet=True)
            elif prefix == dnstunnel.PREFIX_R:
                dnstunnel.note_response(payload, now)
        except Exception:  # noqa: BLE001 - un paquete hostil no para la escucha
            continue
    return urgent


def _subscribe() -> socket.socket:
    sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, dnswatch.NETLINK_NETFILTER)
    sock.bind((0, 0))
    attr = dnswatch._attr
    for fam in (socket.AF_INET, socket.AF_INET6):
        dnswatch._config(sock, fam, 0, attr(dnswatch.NFULA_CFG_CMD, struct.pack("=B", dnswatch.CMD_PF_BIND)))
    dnswatch._config(sock, socket.AF_UNSPEC, GROUP, attr(dnswatch.NFULA_CFG_CMD, struct.pack("=B", dnswatch.CMD_BIND)))
    # las cabeceras y lo justo de la carga: la línea de una petición HTTP a los metadatos, un nombre DNS
    dnswatch._config(sock, socket.AF_UNSPEC, GROUP, attr(dnswatch.NFULA_CFG_MODE, struct.pack("!IBB", COPY_RANGE,
                                                                                            dnswatch.COPY_PACKET, 0)))
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1024 * 1024)
    except OSError:
        pass
    sock.settimeout(1.0)
    return sock


def _listen(sock: socket.socket) -> None:
    from arx.modules import beacon
    while not _stop.is_set():
        if _state["beacon"] and time.monotonic() - _state["last_read"] >= READ_EVERY_S:
            _state["last_read"] = time.monotonic()
            try:
                beacon.read_kernel()
            except Exception:  # noqa: BLE001 - una lectura fallida no para la escucha
                pass
        try:
            data = sock.recv(1 << 16)
        except socket.timeout:
            continue
        except OSError as e:
            _state["error"] = type(e).__name__
            time.sleep(0.5)
            continue
        items = packets(data)
        _state["events"] += len(items)
        if dispatch(items) and _state["wake"]:
            try:
                _state["wake"]("conn")
            except Exception:  # noqa: BLE001
                pass
    _state["mode"] = "off"


# ── las reglas ───────────────────────────────────────────────────────────────
def _nft_text(text: str) -> bool:
    from arx.modules import response
    if not text:
        return True

    def run():
        return subprocess.run(["nft", "-f", "-"], input=text, capture_output=True, text=True, timeout=15)
    try:
        return response.own_change(run).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def rule_handles(present: str, pred) -> list[tuple[str, str, str]]:
    """(cadena, handle, texto) de las reglas de `present` (`nft -a -t list table`) que cumplen `pred`."""
    import re
    out, chain = [], None
    for raw in present.splitlines():
        m = re.match(r"\s*chain (\w+) \{", raw)
        if m:
            chain = m.group(1)
            continue
        h = re.search(r"# handle (\d+)\s*$", raw)
        if h and chain and pred(raw):
            out.append((chain, h.group(1), raw.strip()))
    return out


def unified_cgroups(root: str = "/sys/fs/cgroup") -> bool:
    """¿Jerarquía cgroup v2 unificada con systemd? En un sistema híbrido (cgroup v1, p. ej. Ubuntu 20.04 con un núcleo
    HWE) todos los sockets están en la raíz de v2 y `socket cgroupv2 level 2` no casa: la regla no registraría nada."""
    return os.path.exists(os.path.join(root, "cgroup.controllers")) and os.path.isdir(os.path.join(root, "system.slice"))


def _dns_quiet_sync(force: bool = False) -> None:
    """Los uid de los resolutores y del correo en `dns_quiet` (una cuenta nueva, p. ej. tras instalar postfix)."""
    from arx.modules import dnstunnel
    want = dnstunnel.quiet_uids()
    if not force and want == _state.get("dns_quiet"):
        return
    text = f"flush set inet arx {dnstunnel.QUIET_SET}\n"
    if want:
        text += f"add element inet arx {dnstunnel.QUIET_SET} {{ {', '.join(map(str, want))} }}\n"
    if _nft_text(text):
        _state["dns_quiet"] = want


def _present() -> str | None:
    try:
        r = subprocess.run(["nft", "-a", "-t", "list", "table", "inet", "arx"], capture_output=True, text=True,
                           timeout=15)   # con handles: hay reglas de antes que quitar (imds)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return r.stdout if r.returncode == 0 else None


def install() -> dict:
    """Las reglas de las tres partes, cada una por su cuenta (una que el kernel no admita no tumba a las otras). Con
    `socket cgroupv2` si se puede; si no, sin él."""
    from arx.modules import beacon, dnstunnel, imds, response
    if not response._nft_setup():
        return {"imds": False, "dns": False, "beacon": False, "cgroup": False}
    got = {}
    cg = _state["cgroup"] if _state["cgroup"] is not None else unified_cgroups()
    present = _present() or ""
    ok = _nft_text(imds.rules_text(present, GROUP, cgroup_key=cg))
    if not ok and cg:   # un kernel sin `socket cgroupv2` (antes de 5.13): sin el cgroup
        cg = False
        ok = _nft_text(imds.rules_text(_present() or "", GROUP, cgroup_key=False))
    got["imds"] = ok
    quiet = dnstunnel.quiet_uids()
    ok = _nft_text(dnstunnel.rules_text(_present() or "", GROUP, cgroup_key=cg, quiet=quiet))
    if not ok and cg:
        ok = _nft_text(dnstunnel.rules_text(_present() or "", GROUP, cgroup_key=False, quiet=quiet))
    got["dns"] = ok
    if ok:
        _quiet(lambda: _dns_quiet_sync(force=True), None)
    kube = beacon.kube_root() if cg else None
    ok = _nft_text(beacon.rules_text(_present() or "", cgroup_key=cg, kube=kube))
    if not ok and kube:   # la regla del nivel 3 de los pods, si no carga, no tumba lo demás
        kube = None
        ok = _nft_text(beacon.rules_text(_present() or "", cgroup_key=cg))
    if not ok and cg:
        ok = _nft_text(beacon.rules_text(_present() or "", cgroup_key=False))
    beacon._state["kube"] = bool(ok and kube)
    got["beacon"] = ok
    got["cgroup"] = cg
    _state["cgroup"] = cg
    beacon._state["cgroup"] = cg
    _state["epoch"] = response.tracking_epoch()
    return got


def start(wake=None) -> str:
    """Desde el guardián (root, con nftables). Devuelve un texto de estado para la consola."""
    from arx.i18n import tr
    from arx.modules import beacon, dnstunnel
    if _state["mode"] == "on":
        return tr("on")
    try:
        got = install()
        sock = _subscribe()
    except (OSError, AttributeError) as e:
        _state.update(mode="unavailable", error=type(e).__name__)
        return tr("not available here")
    _state.update(mode="on", error=None, wake=wake, imds=got["imds"], dns=got["dns"], beacon=got["beacon"])
    dnstunnel._state["listening"] = bool(got["dns"])
    beacon._state["mode"] = "on" if got["beacon"] else "unavailable"
    _stop.clear()
    threading.Thread(target=_listen, args=(sock,), name="arx-netcover", daemon=True).start()
    from arx.modules import webrce
    web = _quiet(webrce.start, False)   # los scripts que escribe el servidor web (fanotify)
    parts = [name for name, on in (("IMDS", got["imds"]), ("DNS", got["dns"]), (tr("beacons"), got["beacon"]),
                                   (tr("web writes"), web)) if on]
    return tr("on ({parts})", parts=", ".join(parts)) if parts else tr("not available here")


def _recheck_rules() -> None:
    """Una tabla recreada (un `nft flush ruleset`, un reinicio de nftables) se lleva las reglas: se vuelven a poner."""
    from arx.modules import response
    if _state["mode"] == "on" and _state["epoch"] != response.tracking_epoch():
        install()
    elif _state["mode"] == "on" and _state["dns"]:
        _dns_quiet_sync()


# ── de un cgroup y una IP a quién ────────────────────────────────────────────
CG_ROOT = "/sys/fs/cgroup"


def cgroup_path(cg_id: int | None, now: float | None = None) -> str | None:
    """La ruta (nivel 2) de un id de cgroup v2 (el inodo de su directorio). Se rehace al fallar, cada 30 s como mucho."""
    if cg_id is None:
        return None
    now = time.monotonic() if now is None else now
    hit = _cg_cache["map"].get(cg_id)
    if hit or now - _cg_cache["at"] < 30:
        return hit
    out: dict[int, str] = {}
    try:
        with os.scandir(CG_ROOT) as top:
            for a in top:
                if not a.is_dir(follow_symlinks=False):
                    continue
                try:
                    with os.scandir(a.path) as sub:
                        for b in sub:
                            if b.is_dir(follow_symlinks=False):
                                out[b.inode()] = f"{a.name}/{b.name}"
                except OSError:
                    continue
    except OSError:
        pass
    _cg_cache.update(at=now, map=out)
    return out.get(cg_id)


def _imds_cgroups(elems=None, elems3=None) -> dict:
    """(uid, puerto de origen) → cgroup de nivel 2 del socket de cada flujo que habló con los metadatos (del set de la
    regla), uid → el más reciente de esa cuenta (el que más vida le queda) para lo que no case por flujo, y
    ("l3", uid, puerto) → el de nivel 3 (el pod de Kubernetes, revisión O13)."""
    from arx.modules import imds, nftnl
    out: dict = {}
    if elems is None:
        elems = nftnl.set_elements(imds.FLOW_SET)
        elems3 = nftnl.set_elements(imds.FLOW3_SET) if elems3 is None else elems3
    best: dict = {}
    fresh: dict = {}
    for e in elems if isinstance(elems, list) else []:
        f = nftnl._fields(e.get("key") or b"", (4, 8, 2)) or nftnl._fields(e.get("key") or b"", (4, 8))
        if not f:
            continue
        uid, cg, left = struct.unpack("=I", f[0])[0], struct.unpack("=Q", f[1])[0], e.get("expires_ms") or 0
        if len(f) == 3:
            # ronda 3 (S-N7): con dos elementos del mismo (uid, puerto) gana el más reciente (el que más vida le queda),
            # no el último del volcado (el puerto de otro se ve en /proc/net/tcp y se puede reutilizar con bind)
            fk = (uid, struct.unpack("!H", f[2])[0])
            if fk not in fresh or left > fresh[fk]:
                fresh[fk] = left
                out[fk] = cgroup_path(cg)
        if uid not in best or left > best[uid][0]:
            best[uid] = (left, cg)
    for uid, (_left, cg) in best.items():
        out[uid] = cgroup_path(cg)
    for e in elems3 if isinstance(elems3, list) else []:
        f = nftnl._fields(e.get("key") or b"", (4, 8, 2))
        if f:
            out[("l3", struct.unpack("=I", f[0])[0], struct.unpack("!H", f[2])[0])] = \
                cgroup_path(struct.unpack("=Q", f[1])[0])
    return out


def image_of(what) -> str | None:
    """El repositorio de la imagen de un contenedor (sin tag ni digest: no cambia al actualizarla, revisión O2) por su
    IP (red bridge o de un pod: lo que pasa por FORWARD) o por su caja (red del host)."""
    from arx.modules import containers
    if isinstance(what, dict):
        name = containers.image_name(what)
        if name:
            return name
        pod = containers.pod_of(str(what.get("cgroup") or ""))
        if pod and not pod.startswith(("qos:", "pod-")):
            return f"pod:{pod}"
        if what.get("runtime") == "docker":
            img = containers._docker_image_id(str(what.get("id") or ""))
            s = containers._summary(str(what.get("id") or ""))
            return containers.repository((s or {}).get("image") or "") or img
        return None
    s = containers.by_ip(str(what or ""))
    if not s:
        return None
    pod = s.get("pod")
    if pod and not str(pod).startswith(("qos:", "pod-")):
        return f"pod:{pod}"   # ronda 3 (O13): el pod antes que la imagen (estable entre reinicios y por carga)
    return containers.repository(s.get("image") or "") or (str(s.get("key") or "") or None)


_fresh_seen: dict[str, str] = {}


def _image_fresh(base: dict):
    """La gracia de imagen (lo que hace en sus primeros minutos se aprende): ronda 3 (S-N3, O-N2), SOLO para un id nuevo
    de un repositorio que ya se conocía (un `helm upgrade`), nunca para un repositorio que nunca se había visto: en un
    host sellado, una imagen nueva que hablaba con docker.sock o pedía credenciales quedaba aprendida sin aviso.
    `fresh(repo, image_id=None)`; con «image:<repo>» (IMDS, latidos) vale el último id visto de ese repositorio. La
    primera vez que se ven un repositorio y un id se anotan (`meta.container_repos`; los id, con «id:»)."""
    from datetime import datetime, timedelta, timezone

    from arx.modules import baseline, ctrescape
    meta = base.get("meta") or {}
    first = {**(meta.get("container_repos") or {}), **_fresh_seen}
    ids = {**{f"id:{k}": v for k, v in (meta.get("container_images") or {}).items()}, **first}
    now = datetime.now(timezone.utc)
    stamp = now.isoformat(timespec="seconds")
    grace = (now - timedelta(seconds=baseline.IMAGE_GRACE_S)).isoformat(timespec="seconds")

    def seen(table: dict, key: str) -> str:
        if key not in table:
            table[key] = first[key] = _fresh_seen[key] = stamp
        return table[key]

    def fresh(repo: str, image_id: str | None = None) -> bool:
        repo = repo.split(":", 1)[1] if repo.startswith("image:") else repo
        if not repo:
            return False
        image_id = image_id or ctrescape.latest_id(repo)
        known_before = seen(first, repo) < grace          # el repositorio ya estaba antes de estos 15 min
        new_id = bool(image_id) and seen(ids, f"id:{image_id}") >= grace
        return known_before and new_id
    return fresh


def _image_matured(base: dict, now=None):
    """Revisión de L1 (#10): `known(repo, image_id)`, ¿se vio esa imagen mientras la base maduraba? Se vio si su
    repositorio o su id se anotaron por primera vez antes de que acabase la maduración (7 días desde el sellado), o si
    ya estaba en lo aprendido de lo que ejecutan los contenedores sin fecha (una base anterior a 0.1.0). Sin sellar,
    todo es maduración."""
    from datetime import datetime, timedelta, timezone

    from arx.modules import baseline
    meta = base.get("meta") or {}
    sealed = baseline._parse(meta.get("sealed_at")) if meta.get("sealed") else None
    if sealed is not None and sealed.tzinfo is None:
        sealed = sealed.replace(tzinfo=timezone.utc)
    end = sealed + timedelta(days=baseline.MATURATION_DAYS) if sealed else None
    since = baseline._parse(meta.get("cobred_since"))
    if end is not None and since is not None:
        if since.tzinfo is None:
            since = since.replace(tzinfo=timezone.utc)
        end = max(end, since + timedelta(days=baseline.COBRED_LEARN_DAYS))   # al actualizar un host ya sellado
    repos = meta.get("container_repos") or {}
    images = meta.get("container_images") or {}
    learned = {str(i).partition("|")[0] for i in ((base.get("sets") or {}).get("container_exec") or ())}
    now = now or datetime.now(timezone.utc)

    def before(stamp) -> bool:
        t = baseline._parse(stamp)
        if t is None:
            return False
        if t.tzinfo is None:
            t = t.replace(tzinfo=timezone.utc)
        return end is None or t <= end

    def known(repo: str, image_id=None) -> bool:
        if end is None:
            return True
        if end >= now:
            return True   # aún madura: lo que corre ahora es parte de lo normal
        for key, table in ((repo, repos), (image_id, images), (f"id:{image_id}", repos)):
            if key and key in table:
                if before(table[key]):
                    return True
        return bool(image_id) and str(image_id) in learned and str(image_id) not in images
    return known


def _save_fresh_seen() -> None:
    """Lo anotado en este barrido, a `meta.container_repos` (acotado)."""
    if not _fresh_seen:
        return
    from arx import config
    from arx.modules import baseline
    with config.locked("baseline"):
        b = baseline.load()
        if b:
            repos = b["meta"].setdefault("container_repos", {})
            for k, v in _fresh_seen.items():
                repos.setdefault(k, v)
            for old in sorted(repos, key=repos.get)[:max(0, len(repos) - baseline.IMAGES_MAX)]:
                repos.pop(old, None)
            baseline.save(b)
    _fresh_seen.clear()


# ── el barrido ───────────────────────────────────────────────────────────────
def _learn(key: str, items) -> None:
    """Lo visto mientras la base madura entra en su conjunto (se crea si una base anterior no lo tenía). En la ventana
    de 7 días tras actualizar, además se anota para listarlo una vez al cerrarla (ronda 3, como H9)."""
    from arx.modules import baseline
    items = sorted({str(i) for i in items or () if i})
    if not items:
        return
    if _state.get("window"):
        _quiet(lambda: _note_adopted(key, items), None)
    b = baseline.load() or {}
    if key in (b.get("sets") or {}):
        baseline.update_items(key, add=items)
    else:
        baseline.adopt_items(key, items)


ADOPTED_MAX = 200


def _note_adopted(key: str, items) -> None:
    from arx import config
    from arx.modules import baseline
    with config.locked("baseline"):
        b = baseline.load()
        if not b:
            return
        adopted = b["meta"].setdefault("cobred_adopted", {})
        cur = adopted.setdefault(key, [])
        for i in items:
            if i not in cur and len(cur) < ADOPTED_MAX:
                cur.append(i)
        baseline.save(b)


def _window_closed(base: dict, window: bool) -> list[dict]:
    """Al cerrar la ventana de 7 días tras actualizar, una vez: lo que se aprendió en ella, por conjunto (ronda 3)."""
    from arx import config
    from arx.i18n import tr
    from arx.modules import baseline
    meta = base.get("meta") or {}
    if window or not meta.get("cobred_since") or meta.get("cobred_listed") or not meta.get("sealed"):
        return []
    adopted = meta.get("cobred_adopted") or {}
    with config.locked("baseline"):
        b = baseline.load()
        if b:
            b["meta"]["cobred_listed"] = baseline._now()
            baseline.save(b)
    if not adopted:
        return []
    parts = [f"{k}: {len(v)} ({', '.join(map(str, v[:3]))}{'…' if len(v) > 3 else ''})"
             for k, v in sorted(adopted.items()) if v]
    return [{"sev": "info", "kind": "cobred_adopted",
             "detail": tr("the 7-day learning window of the new 0.1.2 coverage closed; it learned: {items}",
                          items="; ".join(parts)),
             "why": tr("what this host already did when it was upgraded is taken as normal; review it once with  arx "
                       "status (each one can be removed from the baseline). From now on, what is new alerts"),
             "target": {"adopted": {k: v[:50] for k, v in adopted.items()}}, "fp_key": "cobred_adopted"}]


def _admins() -> set:
    from arx.modules import response
    try:
        return set(response._admin_accounts())
    except Exception:  # noqa: BLE001 - sin saberlo, nadie es administrador (se avisa más, no menos)
        return set()


def _quiet(fn, default):
    try:
        return fn()
    except Exception:  # noqa: BLE001 - una parte rota no deja a las demás sin ver
        return default


def sweep(base: dict, sets: dict | None = None, now: float | None = None) -> list[dict]:
    """Los hallazgos de la cobertura de red de este barrido (cada parte por su cuenta)."""
    from arx.modules import baseline, beacon, ctrescape, dnstunnel, imds, netnew, webrce
    sets = sets if sets is not None else (base.get("sets") or {})
    meta = base.get("meta") or {}
    if not meta.get("cobred_since"):
        _quiet(baseline.mark_cobred_since, None)
    # revisión O1: también en los 7 días desde el primer barrido de 0.1.2 (un host ya sellado que se actualiza)
    window = bool(meta.get("sealed")) and not baseline.in_maturation(base) and baseline.cobred_learning(base)
    learning = not meta.get("sealed") or baseline.in_maturation(base) or window
    _state["window"] = window
    out: list[dict] = []
    out += _quiet(lambda: _window_closed(base, window), [])
    _quiet(_recheck_rules, None)
    admins = None

    def admins_once():
        nonlocal admins
        if admins is None:
            admins = _admins()
        return admins

    # H2 · metadatos de la nube
    events = imds.drain()
    if events:
        found, learn = _quiet(lambda: imds.judge(events, sets.get(imds.SET_KEY) or (), learning,
                                                 cgroups=_imds_cgroups(), image_of=image_of, admins=admins_once(),
                                                 image_fresh=_image_fresh(base), now=now), ([], []))
        out += found
        _quiet(lambda: _learn(imds.SET_KEY, learn), None)
        _quiet(_save_fresh_seen, None)
    containers_use = any(str(x).startswith(("image:", "container:")) for x in sets.get(imds.SET_KEY) or ())
    out += [f for f in _quiet(lambda: imds.posture(containers_use, now), [])
            if f.get("item") not in set(sets.get("imds_posture") or ())]
    # H4 · latidos
    found, learn, watch = _quiet(lambda: beacon.analyze(learning, sets.get(beacon.SET_KEY) or (),
                                                        cgroup_path=cgroup_path, image_of=image_of, now=now),
                                 ([], [], []))
    out += found
    _quiet(lambda: _learn(beacon.SET_KEY, learn), None)
    if watch and _state["beacon"]:
        _quiet(lambda: beacon.watch_keys(watch), 0)
    for f in found:
        _quiet(lambda f=f: beacon.consider(f), False)   # idea C: a la red, si participa y lo merece
    # H6 · túneles DNS y DNS sobre HTTPS
    found, learn = _quiet(lambda: dnstunnel.judge(learning, sets.get(dnstunnel.SET_KEY) or (), now), ([], []))
    out += found
    _quiet(lambda: _learn(dnstunnel.SET_KEY, learn), None)
    found, learn = _quiet(lambda: dnstunnel.doh(learning, sets.get("doh_clients") or (), now=now), ([], []))
    out += found
    _quiet(lambda: _learn("doh_clients", learn), None)
    # H12 · SSH saliente
    found, learn_out, learn_lat = _quiet(lambda: netnew.ssh_lateral(learning, sets.get("ssh_out") or (),
                                                                    sets.get("ssh_lateral") or (), now,
                                                                    admins=admins_once(), window=window), ([], [], []))
    out += found
    _quiet(lambda: _learn("ssh_out", learn_out), None)
    _quiet(lambda: _learn("ssh_lateral", learn_lat), None)
    # H3 · contenedores
    fresh = _image_fresh(base)
    found, learned = _quiet(lambda: ctrescape.sweep(learning, sets, images=fresh, known=_image_matured(base)), ([], {}))
    _quiet(_save_fresh_seen, None)
    out += found
    for key, items in (learned or {}).items():
        _quiet(lambda key=key, items=items: _learn(key, items), None)
    # H10 · la web
    out += _quiet(lambda: webrce.sweep(learning, sets, now), [])
    return out


def status() -> dict:
    from arx.modules import beacon, dnstunnel, imds
    return {**{k: v for k, v in _state.items() if k != "wake"}, "imds_stats": imds.status(),
            "dns_stats": dnstunnel.status(), "beacon_stats": beacon.status()}
