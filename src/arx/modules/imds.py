"""Arx · imds — quién le pide credenciales al servicio de metadatos de la nube (0.1.2, revisión 0.1.2, 06-H2).

En una máquina de AWS, Google, Azure, Alibaba, Oracle, DigitalOcean, Hetzner u OpenStack, la dirección 169.254.169.254
(y sus hermanas: 169.254.170.2 de ECS, 169.254.170.23 de EKS Pod Identity, 100.100.100.200 de Alibaba, fd00:ec2::254
de AWS por IPv6) contesta sin contraseña a cualquier proceso del host: el id de la instancia, su `user-data` (que suele
llevar secretos) y, sobre todo, las credenciales temporales del rol de la máquina. Pedirlas es lo primero que hace quien
entra (T1552.005): un webshell, un SSRF, un `curl` desde una sesión robada. Hasta 0.1.1 Arx la trataba como una
dirección interna más (`sensors._INTERNAL_NETS`), lo que rebajaba lo que hablara con ella.

Cómo se ve, sin coste en reposo: una regla de salida de la tabla de Arx registra por NFLOG (grupo 9, con el uid del
socket) cada paquete con datos (PSH) hacia esas direcciones y el puerto 80. El servicio de metadatos habla HTTP en
claro: de las cabeceras copiadas (512 bytes) se lee SOLO la línea de la petición (método y ruta) y si lleva la cabecera
de sesión de IMDSv2 o la de Google/Azure/Oracle; el valor del token nunca se guarda ni se muestra. Si el núcleo lo
permite (`socket cgroupv2`, Linux 5.13+), la misma regla anota en un set el cgroup de nivel 2 del socket: así se sabe si
fue un servicio, una sesión, cron o un contenedor con la red del host. Lo que sale de un contenedor con su propia red
cruza la cadena FORWARD: se registra igual (prefijo `arximdf:`) y se atribuye por su IP.

Qué se aprende y qué se avisa:
  · los agentes del proveedor (cloud-init, amazon-ssm-agent, google-guest-agent, waagent…) siempre pueden;
  · lo que lo usó mientras la base aprendía (servicios, sesiones, imágenes de contenedor), o una imagen en sus primeros
    15 minutos (como `container_exec`), es lo normal (conjunto `imds_access`, también con `arx accept`);
  · lo demás: pedir credenciales, `user-data` o un token es ALTO (credenciales, TA0006); pedir solo datos de la
    instancia (región, id) es MEDIO. Con un webshell o una reverse shell en la misma historia, la intrusión se confirma
    (intrusion.py: dos clases, una grave).

Postura: si una petición SIN token de sesión a 169.254.169.254 recibe un 200 (lo que solo pasa con IMDSv1 activo en
AWS), se propone exigir IMDSv2 y limitar el salto (hop limit 1, o 2 si algún contenedor lo usa por la red bridge).
"""
from __future__ import annotations

import collections
import re
import socket
import struct
import threading
import time

ADDRS4 = ("169.254.169.254", "169.254.170.2", "169.254.170.23", "100.100.100.200", "192.0.0.192", "169.254.0.23")
ADDRS6 = ("fd00:ec2::254", "fd00:ec2::23")
PORT = 80
PREFIX_OUT, PREFIX_FWD, PREFIX_RESP = "arximds:", "arximdf:", "arximdr:"
FLOW_SET = "imds_flow"            # uid . cgroup de nivel 2 . puerto de origen de cada flujo (5.13+)
FLOW3_SET = "imds_flow3"          # lo mismo con el nivel 3: el pod de Kubernetes de un Burstable/BestEffort (O13)
RL_SET, RL_FWD4, RL_FWD6 = "imds_rl", "imds_rlf4", "imds_rlf6"   # el límite por cuenta (por IP de origen en FORWARD)
RATE_EACH = "10/second burst 20 packets"
RATE = "20/second burst 40 packets"
EVENTS_MAX = 512
TELL_EVERY_S = 24 * 3600         # un aviso por quién y qué al día
V1_WINDOW_S = 10.0               # una respuesta casa con su petición sin token en este margen
SET_KEY = "imds_access"

# Lo que entregan credenciales o secretos, por proveedor. Las rutas son de la documentación pública de cada uno.
_CRED = re.compile(
    r"^/(?:latest/meta-data/(?:iam/security-credentials|identity-credentials|ram/security-credentials)"   # AWS, Alibaba
    r"|computeMetadata/v1/instance/service-accounts/[^/?]+/(?:token|identity)"                           # Google
    r"|metadata/identity/oauth2/token"                                                                  # Azure
    r"|opc/v[12]/identity"                                                                              # Oracle
    r"|v[12]/credentials"                                                                               # ECS, EKS
    r"|metadata/v1/auth-token)", re.I)
_SECRET = re.compile(
    r"^/(?:latest/user-data|openstack/latest/(?:user_data|vendor_data2?\.json|password)|metadata/v1/user-data"
    r"|hetzner/v1/userdata|computeMetadata/v1/instance/attributes/(?:startup-script|user-data|kube-env|ssh-keys)"
    r"|metadata/instance/compute/userData|latest/meta-data/public-keys/\d+/openssh-key)", re.I)
_TOKEN = re.compile(r"^/latest/api/token\b", re.I)
_SESSION_HEADERS = re.compile(rb"^(?:x-aws-ec2-metadata-token|metadata-flavor|metadata|authorization|"
                              rb"x-aliyun-ecs-metadata-token)\s*:", re.I | re.M)
# también en absolute-form (`GET http://169.254.169.254/latest/… HTTP/1.1`, la de un proxy o un cliente a mano: S9)
_REQ = re.compile(rb"^(GET|PUT|POST|HEAD) (?:https?://[\x21-\x2e\x30-\x7e]{1,255})?(/[\x21-\x7e]{0,512}) HTTP/1\.[01]\r?$",
                  re.M | re.I)
_RESP = re.compile(rb"^HTTP/1\.[01] (\d{3}) ")
_EC2WS = re.compile(rb"^Server:\s*EC2ws\s*$", re.I | re.M)
# los agentes del propio proveedor: hablan con los metadatos por diseño, siempre
_PROVIDER_AGENTS = re.compile(
    r"^(?:cloud-init[\w-]*|cloud-config|cloud-final|amazon-ssm-agent|snap\.amazon-ssm-agent\.amazon-ssm-agent|"
    r"amazon-cloudwatch-agent|ec2-instance-connect[\w-]*|aws-[\w-]*agent|google-guest-agent|google-osconfig-agent|"
    r"google-startup-scripts|google-shutdown-scripts|gce-workload-cert-refresh|walinuxagent|waagent|"
    r"oracle-cloud-agent[\w-]*|droplet-agent|do-agent|hcloud[\w-]*|aliyun[\w-]*|cloudmonitor|"
    r"qemu-guest-agent|systemd-networkd|NetworkManager|chronyd?|nm-cloud-setup|"
    r"arx|arx-[\w-]+)\.service$")   # Arx: cloudid pide su prueba de instancia (O7)

_events: collections.deque = collections.deque(maxlen=EVENTS_MAX)
_pending_v1: dict[int, float] = {}     # puerto del cliente → cuándo pidió sin token
_lock = threading.Lock()
_state = {"v1": None, "requests": 0, "told": {}}


# ── el paquete ───────────────────────────────────────────────────────────────
def _tcp(payload: bytes) -> tuple[str, str, int, int, bytes] | None:
    """(origen, destino, puerto origen, puerto destino, datos TCP) de un paquete IPv4/IPv6 copiado por NFLOG."""
    if not payload:
        return None
    try:
        v = payload[0] >> 4
        if v == 4 and len(payload) >= 20 and payload[9] == 6:
            ihl = (payload[0] & 0x0F) * 4
            src, dst = socket.inet_ntop(socket.AF_INET, payload[12:16]), socket.inet_ntop(socket.AF_INET, payload[16:20])
            t = ihl
        elif v == 6 and len(payload) >= 40 and payload[6] == 6:
            src, dst = socket.inet_ntop(socket.AF_INET6, payload[8:24]), socket.inet_ntop(socket.AF_INET6, payload[24:40])
            t = 40
        else:
            return None
        if len(payload) < t + 20:
            return None
        sport, dport = struct.unpack_from("!HH", payload, t)
        data = payload[t + (payload[t + 12] >> 4) * 4:]
        return src, dst, sport, dport, data
    except (OSError, ValueError, IndexError, struct.error):
        return None


_AWS_VERSION = re.compile(r"^/(?:latest|\d{4}-\d{2}-\d{2})(?=/)")
_ORACLE_USERDATA = re.compile(r"^/opc/v[12]/instance/(?:metadata/)?(?:user_data|ssh_authorized_keys)", re.I)


def classify(path: str) -> str:
    """«cred» (credenciales), «secret» (user-data, contraseñas, llaves), «token» (IMDSv2) o «meta» (lo demás).
    Revisión 0.1.2 (S9): las versiones fechadas de AWS (/2021-07-15/…) valen lo mismo que /latest/; un `recursive=true`
    de Google devuelve de golpe todo lo que cuelga (atributos con secretos incluidos); el user_data de Oracle."""
    raw = path
    p = _AWS_VERSION.sub("/latest", path.split("?", 1)[0], count=1)
    if re.search(r"[?&]recursive=(?:true|1)\b", raw, re.I) and p.lower().startswith("/computemetadata/"):
        return "cred" if "service-accounts" in p.lower() else "secret"
    if _ORACLE_USERDATA.match(p):
        return "secret"
    if _CRED.match(p):
        return "cred"
    if _SECRET.match(p):
        return "secret"
    if _TOKEN.match(p):
        return "token"
    return "meta"


def request_of(payload: bytes) -> dict | None:
    """{method, path, cat, token, sport, src, dst} de una petición HTTP al servicio de metadatos; None si no lo es. El
    valor de las cabeceras de sesión no sale de aquí: solo si estaban."""
    t = _tcp(payload)
    if not t:
        return None
    src, dst, sport, dport, data = t
    if dport != PORT:
        return None
    m = _REQ.search(data[:1024])
    if not m:
        return None
    path = m.group(2).decode("ascii", "replace")[:200]
    return {"method": m.group(1).decode(), "path": path, "cat": classify(path),
            "token": bool(_SESSION_HEADERS.search(data[:2048])), "sport": sport, "src": src, "dst": dst}


def response_of(payload: bytes) -> tuple[int, int, bool] | None:
    """(puerto del cliente, código HTTP, ¿es el IMDS de AWS?) de una respuesta del servicio de metadatos. Solo el de AWS
    se presenta como «Server: EC2ws»: en Hetzner, DigitalOcean, OpenStack o Linode un 200 sin token no es IMDSv1 (O7)."""
    t = _tcp(payload)
    if not t:
        return None
    _src, _dst, sport, dport, data = t
    m = _RESP.match(data[:64])
    if sport != PORT or not m:
        return None
    return dport, int(m.group(1)), bool(_EC2WS.search(data[:1024]))


# ── lo que llega del hilo de NFLOG ───────────────────────────────────────────
def note(prefix: str, uid: int | None, payload: bytes, now: float | None = None) -> dict | None:
    """Un paquete del grupo de NFLOG de Arx con un prefijo de IMDS. Devuelve el evento si era una petición."""
    now = time.time() if now is None else now
    if prefix == PREFIX_RESP:
        r = response_of(payload)
        if r:
            port, code, aws = r
            with _lock:
                asked = _pending_v1.pop(port, None)
            if asked is not None and now - asked <= V1_WINDOW_S and code == 200 and aws:
                _state["v1"] = now   # una petición sin token contestada por AWS: IMDSv1 sigue activo
        return None
    req = request_of(payload)
    if not req:
        return None
    ev = {**req, "uid": uid, "via": "container" if prefix == PREFIX_FWD else "host", "at": now}
    with _lock:
        _state["requests"] += 1
        _events.append(ev)
        if not req["token"] and req["method"] == "GET" and req["dst"] == "169.254.169.254":
            _pending_v1[req["sport"]] = now
            for k in [k for k, t in _pending_v1.items() if now - t > V1_WINDOW_S][:64]:
                _pending_v1.pop(k, None)
            while len(_pending_v1) > 256:
                _pending_v1.pop(next(iter(_pending_v1)))
    return ev


def urgent(ev: dict | None) -> bool:
    """¿Merece despertar al barrido? Lo que pide credenciales o secretos."""
    return bool(ev) and ev.get("cat") in ("cred", "secret")


def drain() -> list[dict]:
    with _lock:
        out = list(_events)
        _events.clear()
    return out


# ── quién fue ────────────────────────────────────────────────────────────────
_SESSION_RE = re.compile(r"^user\.slice/user-(\d+)\.slice$")


def principal(ev: dict, cgroup: str | None = None, image_of=None) -> tuple[str, str]:
    """(principal que se aprende, cómo describirlo). El principal no depende del pid (que cambia): un servicio por su
    unidad, una sesión o cron por su cuenta, un contenedor por su imagen; sin más datos, la cuenta."""
    import pwd

    from arx.i18n import tr
    uid = ev.get("uid")
    try:
        user = pwd.getpwuid(int(uid)).pw_name if uid is not None else None
    except (KeyError, ValueError, TypeError):
        user = None
    if ev.get("via") == "container":
        img = image_of(ev.get("src")) if image_of else None
        if img and img.startswith("pod:"):
            return img, tr("Kubernetes pod {name}", name=img[4:])
        return (f"image:{img}", tr("container image {name}", name=img)) if img else \
            (f"container:{ev.get('src')}", tr("container at {src}", src=ev.get("src")))
    cg = str(cgroup or "")
    if cg:
        from arx.modules import containers
        box = containers.identify(cg)
        if box:
            img = image_of(box) if image_of else None
            if img and img.startswith("pod:"):
                return img, tr("Kubernetes pod {name}", name=img[4:])
            return (f"image:{img}", tr("container image {name}", name=img)) if img else \
                (f"container:{box['runtime']}", tr("container {runtime} {cid}", runtime=box["runtime"], cid=box["id"][:12]))
        pod = containers.pod_of(cg)   # revisión O13: un pod con hostNetwork no es «uid:root»
        if pod:
            return f"pod:{pod}", tr("Kubernetes pod {name} (host network)", name=pod)
        from arx.modules import egress
        at = egress.place(cg)
        if at.kind == "user-unit":   # `systemctl --user`: la unidad y su nombre los pone la cuenta; quien habla es ella
            owner = _name(at.uid) or at.uid
            return f"user-unit:{owner}/{egress.stable(at.unit)}", tr("user service {unit} of {owner}", unit=at.unit, owner=owner)
        if at.kind == "unit" and at.unit in ("cron.service", "crond.service", "atd.service"):
            return f"cron:{user or uid}", tr("scheduled job of {user}", user=user or uid)
        if at.kind == "unit":
            return f"unit:{egress.stable(at.unit)}", tr("service {unit}", unit=at.unit)
        if _SESSION_RE.match(cg):
            return f"session:{user or uid}", tr("login session of {user}", user=user or uid)
    return f"uid:{user or uid}", tr("account {user}", user=user or uid)


def _name(uid) -> str | None:
    import pwd
    try:
        return pwd.getpwuid(int(uid)).pw_name if uid is not None else None
    except (KeyError, ValueError, TypeError):
        return None


def provider_agent(name: str) -> bool:
    return name.startswith("unit:") and bool(_PROVIDER_AGENTS.match(name[5:]))


# ── el juicio ────────────────────────────────────────────────────────────────
def judge(events: list[dict], known, learning: bool, cgroups: dict | None = None, image_of=None,
          admins=(), image_fresh=None, now: float | None = None) -> tuple[list[dict], list[str]]:
    """(hallazgos, principales que se aprenden). `known`: lo aprendido o aceptado; `cgroups`: uid → cgroup de nivel 2
    visto por la regla; `image_fresh(principal)`: ¿es una imagen en sus primeros minutos?"""
    from arx.i18n import tr
    now = time.time() if now is None else now
    known, admins = set(known or ()), set(admins or ())
    told = _state["told"]
    for k in [k for k, t in told.items() if now - t > TELL_EVERY_S]:
        told.pop(k, None)
    out, learn = [], []
    for ev in events:
        cg = None
        if ev.get("via") == "host":   # el cgroup de ESE flujo (cuenta y puerto de origen); si no, el último de la cuenta
            cg = (cgroups or {}).get((ev.get("uid"), ev.get("sport"))) or (cgroups or {}).get(ev.get("uid"))
            if cg and "kubepods" in cg:   # O13: con el nivel 2 solo se ve la clase del pod; el 3 dice cuál
                cg = (cgroups or {}).get(("l3", ev.get("uid"), ev.get("sport"))) or cg
        who, label = principal(ev, cg, image_of)
        cat = ev.get("cat")
        grp = "cred" if cat in ("cred", "secret", "token") else "meta"
        key = f"{who}|{grp}"
        # aprendido por quién Y qué (S9): leer el id de la instancia mientras se aprendía no autoriza pedir
        # credenciales. Lo aprendido antes de 0.1.2 (solo «quién») vale para los datos de la instancia
        if provider_agent(who) or key in known or (grp == "meta" and who in known) or key in learn:
            continue
        # ronda 3 (S-N3): las credenciales pedidas desde una sesión no se aprenden en silencio, ni aprendiendo
        loud = grp == "cred" and who.startswith("session:")
        if not loud and (learning or (image_fresh is not None and who.startswith("image:") and image_fresh(who))):
            learn.append(key)
            continue
        if key in told:
            continue
        told[key] = now
        boxed = who.startswith(("image:", "container:"))
        user = None if boxed else _name(ev.get("uid")) or (who.split(":", 1)[1] if ":" in who else None)
        admin = user in admins or user == "root"
        sev = "high" if cat in ("cred", "secret", "token") and not admin else "med"
        what = {"cred": tr("the machine's cloud credentials"), "secret": tr("the instance's user-data or keys"),
                "token": tr("a metadata session token (the step before the credentials)"),
                "meta": tr("instance data")}[cat]
        out.append({
            "sev": sev, "kind": "imds_access", "set": SET_KEY, "item": key,
            "detail": tr("{who} asked the cloud metadata service ({dst}) for {what}: {method} {path}", who=label,
                         dst=ev.get("dst"), what=what, method=ev.get("method"), path=ev.get("path")),
            "why": tr("the metadata service hands the machine's credentials to anyone on the host who asks: it is "
                      "the first thing an intruder or a web exploit (SSRF) reads. This one never used it while Arx "
                      "learned. If it is yours: arx accept"),
            "target": {"principal": who, "uid": ev.get("uid"), "user": user, "path": ev.get("path"),
                       "category": cat, "via": ev.get("via"), "ip": ev.get("dst"), "port": PORT,
                       **({"src": ev.get("src")} if ev.get("via") == "container" else {}),
                       **({"container": who} if boxed else {})},
            "fp_key": f"imds_access|{key}"})
    return out, learn


def posture(containers_use_it: bool, now: float | None = None) -> list[dict]:
    """La propuesta de IMDSv2 si se vio una petición sin token contestada (IMDSv1 activo), una vez al día."""
    from arx.i18n import tr
    now = time.time() if now is None else now
    seen = _state.get("v1")
    if not seen or now - seen > TELL_EVERY_S:
        return []
    hop = 2 if containers_use_it else 1
    return [{
        "sev": "med", "kind": "imds_v1", "set": "imds_posture", "item": "imdsv1",
        "detail": tr("this instance answers metadata requests without a session token (IMDSv1): any web bug that makes "
                     "the server fetch a URL (SSRF) can read its credentials"),
        "why": tr("require IMDSv2 and keep the answer on this host:  aws ec2 modify-instance-metadata-options "
                  "--instance-id <id> --http-tokens required --http-put-response-hop-limit {hop}  (hop limit 2 only if "
                  "containers on a bridge network need it). If it is already planned: arx accept", hop=hop),
        "target": {"hop_limit": hop}, "fp_key": "imds_v1|aws"}]


# ── las reglas ───────────────────────────────────────────────────────────────
def rules_text(present: str, group: int, cgroup_key: bool = True) -> str:
    """Lo que falta en la tabla de Arx (idempotente; `present` con handles: `nft -a -t list table`).

    Revisión 0.1.2 (S9): un límite POR CUENTA en el núcleo (un set dinámico con `limit` por uid; en FORWARD, por IP de
    origen), no uno común que cualquiera agota con ruido para esconder su petición; y el set de atribución lleva el
    puerto de origen del flujo: cada petición se atribuye al cgroup de SU socket, no al último que usó la cuenta. La
    anotación del cgroup va en una regla aparte: si el socket no tiene cgroup de nivel 2, la petición se registra igual.
    Si las reglas de salida y FORWARD no son estas (las de antes: límite común, set `imds_seen`), se quitan por su handle
    y se ponen enteras."""
    from arx.modules.netcover import rule_handles
    rules = rule_handles(present, lambda t: "daddr @imds_dst" in t or "@imds_seen" in t)
    texts = [t for _c, _h, t in rules]
    ok = (not any("@imds_seen" in t or ("@imds_flow" in t and " log " in t)
                  or ("limit rate" in t and "@imds_r" not in t and "@imds_flow" not in t)
                  or ("@imds_flow" in t and "limit rate" not in t) for t in texts)
          and sum(f"@{RL_SET} " in t for t in texts) == 2
          and sum("@imds_rlf" in t for t in texts) == 2
          and sum(f"@{FLOW_SET} " in t for t in texts) == (2 if cgroup_key else 0)
          and sum(f"@{FLOW3_SET} " in t for t in texts) == (2 if cgroup_key else 0))
    lines = [] if ok else [f"delete rule inet arx {c} handle {h}" for c, h, _t in rules]
    if "set imds_seen " in present:
        lines.append("delete set inet arx imds_seen")
    for name, level in ((FLOW_SET, 2), (FLOW3_SET, 3)):
        if cgroup_key and f"set {name} " not in present:
            lines.append(f"add set inet arx {name} {{ typeof meta skuid . socket cgroupv2 level {level} . tcp sport; "
                         f"flags dynamic, timeout; timeout 2m; size 8192; }}")   # ronda 3 (S-N7): con plazo y tope
    for name, typ in ((RL_SET, "uid"), (RL_FWD4, "ipv4_addr"), (RL_FWD6, "ipv6_addr")):
        if f"set {name} " not in present:
            lines.append(f"add set inet arx {name} {{ type {typ}; flags dynamic, timeout; timeout 1m; size 4096; }}")
    for fam, addrs in (("ip", ADDRS4), ("ip6", ADDRS6)):
        dset = f"imds_dst{4 if fam == 'ip' else 6}"
        fwd = RL_FWD4 if fam == "ip" else RL_FWD6
        match = f"{fam} daddr @{dset} tcp dport {PORT} tcp flags & psh == psh"
        if f"set {dset} " not in present:
            lines.append(f"add set inet arx {dset} {{ type {'ipv4_addr' if fam == 'ip' else 'ipv6_addr'}; "
                         f"elements = {{ {', '.join(addrs)} }}; }}")
        if not ok:
            if cgroup_key:   # cada anotación en su regla: sin ese nivel de cgroup, la regla no casa y nada más
                for name, level in ((FLOW_SET, 2), (FLOW3_SET, 3)):
                    lines.append(f"add rule inet arx output {match} limit rate {RATE} "
                                 f"update @{name} {{ meta skuid . socket cgroupv2 level {level} . tcp sport }}")
            lines.append(f"add rule inet arx output {match} update @{RL_SET} {{ meta skuid limit rate {RATE_EACH} }} "
                         f"log prefix \"{PREFIX_OUT}\" group {group}")
            lines.append(f"add rule inet arx forward {match} update @{fwd} {{ {fam} saddr limit rate {RATE_EACH} }} "
                         f"log prefix \"{PREFIX_FWD}\" group {group}")
        if f"saddr @{dset} " not in present:
            lines.append(f"add rule inet arx input {fam} saddr @{dset} tcp sport {PORT} tcp flags & psh == psh "
                         f"limit rate {RATE} log prefix \"{PREFIX_RESP}\" group {group}")
    return "\n".join(lines) + ("\n" if lines else "")


def status() -> dict:
    return {"requests": _state["requests"], "v1_seen": bool(_state.get("v1"))}
