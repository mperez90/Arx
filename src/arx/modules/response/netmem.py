"""Arx · response · netmem: la memoria de red: reincidencia, pares conocidos, puertos públicos y bloqueo de redes (revisión 0.1.2, 05-B R4)."""
from __future__ import annotations

import ipaddress
import subprocess
import time

from arx import config, runcmd, statefile
from arx.i18n import tr
from arx.modules import recon, selfnet, vitals
from arx.modules.response import _base, accounts_lock, actuators, blocking, intents, nft, policy, tier1


# ── reincidencia de orígenes de red y redes que atacan desde varias direcciones ──────────────────────────────────
# 05-B R2b: por su entrada del registro
STRIKES_FILE = statefile.lookup("net_strikes.json")
NETMEM_FILE = statefile.lookup("netmemory.json")


def _strikes_path():
    return STRIKES_FILE.path()


def _net_key(ip: str) -> str | None:
    """La red de una IP pública (/24 en IPv4, /64 en IPv6); None si no es pública."""
    try:
        a = ipaddress.ip_address(str(ip))
    except ValueError:
        return None
    if not a.is_global:
        return None
    return str(ipaddress.ip_network(f"{a}/{24 if a.version == 4 else 64}", strict=False))


def _fresh(entries: dict, t: float, span: float) -> dict:
    return {k: v for k, v in (entries or {}).items() if isinstance(v, dict) and t - float(v.get("last") or 0) < span}


def repeat_ttl(ip: str, now=None) -> int:
    """El plazo del próximo bloqueo de esta IP: cuantas más veces la bloqueó Arx en los últimos 30 días, más largo
    (1 h, 6 h, 24 h, 7 días)."""
    t = (now or _base._now()).timestamp()
    e = _fresh((STRIKES_FILE.read({}) or {}).get("ip"), t, _base.REPEAT_MEMORY_S).get(str(ip)) or {}
    return _base.REPEAT_TTL_MIN[min(int(e.get("n") or 0), len(_base.REPEAT_TTL_MIN) - 1)]


def slow_ttl(ip: str, now=None) -> int:
    """El plazo de un origen LENTO: empieza un peldaño más arriba que la escalera normal (6 h, 24 h, 7 días), porque a
    quien vuelve cada hora un bloqueo de 60 min no le hace nada, y cada vuelta tiene que costarle más que la anterior."""
    t = (now or _base._now()).timestamp()
    e = _fresh((STRIKES_FILE.read({}) or {}).get("ip"), t, _base.REPEAT_MEMORY_S).get(str(ip)) or {}
    return _base.REPEAT_TTL_MIN[min(int(e.get("n") or 0) + 1, len(_base.REPEAT_TTL_MIN) - 1)]


def _strike(ip: str, now) -> dict:
    """Anota un bloqueo más de esta IP; devuelve el estado podado ({"ip": …, "net": …})."""
    t = now.timestamp()
    with config.locked():   # 03-H7
        st = STRIKES_FILE.read({}) or {}
        ips = _fresh(st.get("ip"), t, _base.REPEAT_MEMORY_S)
        e = ips.pop(str(ip), None) or {"n": 0}
        ips[str(ip)] = {"n": int(e.get("n") or 0) + 1, "last": t,   # al final: lo más antiguo es lo que se poda
                        **({"lo": m} if (m := blocking._obs_for(t)) else {})}
        st = {"ip": dict(list(ips.items())[-5000:]), "net": _fresh(st.get("net"), t, _base.REPEAT_MEMORY_S),
              **({"lifted64": lifted} if (lifted := _fresh_lifted(st.get("lifted64"), t)) else {})}
        STRIKES_FILE.write(st, soft=True)
    return st


LIFTED64_MEMORY_S = 24 * 3600


def _fresh_lifted(d, t: float) -> dict:
    """Z1: los frenos de /64 que levantó una persona en las últimas 24 h ({red: {"at", "ips"}})."""
    out = {}
    for net, e in (d.items() if isinstance(d, dict) else ()):
        try:
            if t - float(e.get("at") or 0) < LIFTED64_MEMORY_S:
                out[str(net)] = {"at": float(e["at"]), "ips": [str(x) for x in (e.get("ips") or [])][:64]}
        except (AttributeError, KeyError, TypeError, ValueError):
            continue
    return out


def note_lifted64(net: str, ips, now=None) -> None:
    """Z1: una persona levantó el freno del /64 `net`: las direcciones que lo pusieron o renovaron (`ips`) ya no lo
    vuelven a poner con sus fallos de antes; solo una dirección nueva de esa red con fallos verificados."""
    t = (now or _base._now()).timestamp()
    with config.locked():
        st = STRIKES_FILE.read({}) or {}
        lifted = _fresh_lifted(st.get("lifted64"), t)
        prev = (lifted.get(str(net)) or {}).get("ips") or []
        lifted[str(net)] = {"at": t, "ips": sorted({*prev, *(str(x) for x in ips or ())})[:64]}
        STRIKES_FILE.write({**st, "lifted64": lifted}, soft=True)


def _lifted_ips(net64, now) -> set[str]:
    st = STRIKES_FILE.read({}) or {}
    return set((_fresh_lifted(st.get("lifted64"), now.timestamp()).get(str(net64)) or {}).get("ips") or [])


def _known_origins() -> set:
    """IP desde las que alguien entró con éxito y la base lo conoce (`cuenta@IP`), y las de las sesiones de
    administración vistas en los últimos 15 min (ssh-peers.json: desde 03-H9, solo las de cuentas que administran):
    su red nunca se bloquea entera. Canónicas (03-H6)."""
    out = set()
    try:
        from arx.modules import baseline
        b = baseline.load() or {}
        for item in (b.get("sets") or {}).get("login_users") or []:
            origin = str(item).rpartition("@")[2]
            out.add(selfnet.canon(origin) or origin)
    except Exception as _err:  # noqa: BLE001
        vitals.swallowed("response._known_origins", _err)
        pass
    for ip in (config.read_json(config.state_dir() / "ssh-peers.json", {}) or {}).keys():
        out.add(selfnet.canon(ip) or ip)
    return out


def _untouchable_reason(ip: str) -> str | None:
    """Por qué esta IP nunca recibe un bloqueo automático (selfnet o una sesión de administración), o None."""
    why = selfnet.untouchable(ip)
    if why:
        return tr("untouchable IP: {why}", why=why)
    if (selfnet.canon(ip) or ip) in policy._never_block_ips():
        return tr("untouchable IP (the host's own or with an active operator session)")
    return None


def _untouchable_peer(ip: str) -> str | None:
    """Lo mismo, dicho del otro extremo de un canal (una reverse shell, un C2)."""
    why = selfnet.untouchable(ip)
    if why:
        return tr("the peer is untouchable: {why}", why=why)
    if (selfnet.canon(ip) or ip) in policy._never_block_ips():
        return tr("the peer is untouchable (the host's own or an operator session)")
    return None


def _legit_source(ip: str) -> bool:
    """¿Lo tiene este host por legítimo (sus IP, sesiones de administración, pasarelas, accesos aprendidos y las redes
    de los servicios que lo usan)? Lo mismo que las vacunas consultan para no bloquear nunca a los de casa."""
    try:
        from arx.modules import vaccines
        ips, nets = vaccines._legit_sources()
    except Exception as _err:  # noqa: BLE001
        vitals.swallowed("response._legit_source", _err)
        return False
    c = selfnet.canon(ip)
    if c is None:
        return False
    if c in {selfnet.canon(x) or x for x in ips}:
        return True
    a = ipaddress.ip_address(c)
    return any(a.version == n.version and a in n for n in nets)


def syn_only(finding: dict) -> bool:
    """¿Su única evidencia son paquetes SYN (que cualquiera manda con la IP de otro)? Un escaneo, o una vacuna vista
    solo en la pista de SYN. Eso se frena (conexiones nuevas) y nunca sale de este host (revisión D2/S7)."""
    t = finding.get("target") if isinstance(finding.get("target"), dict) else {}
    return finding.get("kind") == "port_scan" or (finding.get("kind") == "intel_ip" and bool(t.get("syn_only")))


def source_confirmed(finding: dict) -> bool:
    """¿Consta que esa dirección es la de quien lo hizo? Lo exige todo bloqueo pleno, sea con nftables o con ufw. Un escaneo,
    solo si completó conexiones en bastantes puertos (`handshake`); una vacuna, si no se vio solo por sus SYN; lo demás
    (una contraseña probada, una petición) ya necesitó una conexión."""
    t = finding.get("target") if isinstance(finding.get("target"), dict) else {}
    return not syn_only(finding) or (finding.get("kind") == "port_scan" and t.get("handshake") is True)


# Quién completó conexiones ENTRANTES con este servidor (un SYN falsificado no completa ninguna), en memoria: lo anota
# cada barrido (note_inbound_peers). Revisión S6: lo que ya hablaba con el servidor antes de unos SYN sueltos (un proxy,
# un balanceador, un healthcheck) no se frena por ellos. Verificación S-N5/O-N3: no basta un GET, esperar diez minutos
# y escanear: hace falta tráfico SOSTENIDO (visto en barridos distintos a lo largo de al menos HANDSHAKE_BEFORE_S), y la
# última vista se renueva (un balanceador que sigue hablando no caduca a las 24 h de la primera).
INBOUND_MAX, INBOUND_KEEP_S, HANDSHAKE_BEFORE_S = 4096, 24 * 3600, 600
_COMPLETED = ("ESTABLISHED", "FIN_WAIT1", "FIN_WAIT2", "TIME_WAIT", "CLOSE_WAIT", "LAST_ACK", "CLOSING")
_inbound: dict[str, dict] = {}   # ip → {"first", "last", "sweeps"}


def _inbound_key(ip: str | None) -> str | None:
    """La clave de _inbound: la IPv4 tal cual; una IPv6, su /64 (verificación final D: un atacante tiene millones de
    direcciones en su /64 y con ellas vaciaba la memoria; un /64 es de un mismo sitio)."""
    c = selfnet.canon(ip)
    if c is None or ":" not in c:
        return c
    return str(ipaddress.ip_network(f"{c}/64", strict=False))


def _long_peer(e: dict) -> bool:
    """Trato largo: visto en al menos dos barridos a lo largo de al menos HANDSHAKE_BEFORE_S."""
    return int(e.get("sweeps") or 0) >= 2 and float(e.get("last") or 0) - float(e.get("first") or 0) >= HANDSHAKE_BEFORE_S


# 0.1.2 · lim-red (L2-9): los puertos PÚBLICOS del host, los que reciben conexiones completadas (un SYN falsificado no
# completa ninguna) desde redes distintas de Internet. Un escaneo, que solo tiene SYN, no corta lo nuevo hacia ellos: si
# alguien falsifica la IP de un visitante de la web, el visitante sigue entrando; el escáner no puede seguir mapeando lo
# que no es público. Por redes (/24, /48) y no por direcciones: mil IP de una misma red no lo hacen público.
PUBLIC_MIN_NETS, PUBLIC_KEEP_S, PUBLIC_PORTS_MAX, PUBLIC_NETS_MAX = 3, 7 * 24 * 3600, 128, 64
_public: dict[int, dict[str, float]] = {}   # puerto → {red: última vez}
# revisión #11: los puertos UDP públicos (un DNS, WireGuard, QUIC), aparte: un SYN falsificado con la IP de un par de
# WireGuard cortaba su UDP. Y los puertos que publica Docker llegan con DNAT: en FORWARD `tcp dport` es ya el del
# contenedor; las reglas miran `ct original proto-dst` y lo público se aprende también de conntrack (flujos asegurados
# con DNAT o hacia un puerto UDP en escucha), cada PUBLIC_CT_EVERY_S y acotado
_public_udp: dict[int, dict[str, float]] = {}
PUBLIC_CT_EVERY_S, PUBLIC_CT_MAX = 600, 50000
_public_ct = {"at": 0.0}


def _public_net(ip) -> str | None:
    c = selfnet.canon(ip)
    if c is None:
        return None
    a = ipaddress.ip_address(c)
    if not a.is_global:
        return None   # lo interno no hace público un puerto (una base de datos de la red privada)
    return str(ipaddress.ip_network(f"{c}/{24 if a.version == 4 else 48}", strict=False))


def _note_public(port: int, ip, now: float, udp: bool = False) -> None:
    net = _public_net(ip)
    if net is None or not isinstance(port, int) or not 0 < port < 65536:
        return
    memory = _public_udp if udp else _public
    nets = memory.get(port)
    if nets is None:
        if len(memory) >= PUBLIC_PORTS_MAX:
            return
        nets = memory[port] = {}
    if net in nets or len(nets) < PUBLIC_NETS_MAX:
        nets[net] = now


def note_public_conntrack(now: float | None = None, flows=None, udp_listening=None) -> int:
    """Lo público que solo conntrack ve: un puerto publicado por Docker (DNAT: la respuesta sale de otra dirección
    que el destino original) con flujos ASEGURADOS (un SYN o un UDP falsificados no aseguran nada: hace falta la
    respuesta y otro paquete de vuelta), y los puertos UDP en escucha que contestan a Internet."""
    from arx.modules import ctdump
    now = time.time() if now is None else now
    if flows is None:
        if now - _public_ct["at"] < PUBLIC_CT_EVERY_S:
            return 0
        _public_ct["at"] = now
        flows = ctdump.flows(limit=PUBLIC_CT_MAX)
    if udp_listening is None:
        try:
            udp_listening = {int(str(p.get("local") or "").rsplit(":", 1)[-1]) for p in recon.collect_ports()
                             if str(p.get("proto") or "").startswith("udp")
                             and str(p.get("local") or "").rsplit(":", 1)[-1].isdigit()}
        except Exception:  # noqa: BLE001
            udp_listening = set()
    n = 0
    for f in flows or ():
        if not f.get("assured") or f.get("proto") not in ("tcp", "udp"):
            continue
        dnat = f.get("rsrc") and f.get("rsrc") != f.get("dst")
        udp = f["proto"] == "udp"
        if dnat or (udp and f.get("dport") in udp_listening):
            _note_public(f.get("dport"), f.get("src"), now, udp=udp)
            n += 1
    return n


def _configured_ports(cfg: dict | None) -> set:
    out = set()
    for p in ((cfg or {}).get("public_ports") or [])[:256] if isinstance((cfg or {}).get("public_ports"), list) else []:
        try:
            p = int(p)
        except (TypeError, ValueError):
            continue
        if 0 < p < 65536:
            out.add(p)
    return out


def public_ports(cfg: dict | None = None, now: float | None = None, udp: bool = False) -> list[int]:
    """Los puertos públicos (TCP o, `udp`, UDP): los configurados (`public_ports`, valen para los dos) y los que
    recibieron conexiones completadas (o flujos asegurados) desde al menos PUBLIC_MIN_NETS redes de Internet en la
    última semana."""
    now = time.time() if now is None else now
    out = _configured_ports(cfg)
    for port, nets in list((_public_udp if udp else _public).items()):
        if sum(1 for t in nets.values() if now - float(t) <= PUBLIC_KEEP_S) >= PUBLIC_MIN_NETS:
            out.add(port)
    return sorted(out)


_public_synced = {"ports": None, "epoch": None}


def sync_public_ports(cfg: dict | None = None) -> bool:
    """Lleva `public_ports` a los sets del núcleo (pub_ports, pub_udp; solo si cambió o la tabla se recreó). Solo
    donde ya existe el set de escaneo: no crea nada en un host que nunca frenó un escaneo."""
    ports = (public_ports(cfg), public_ports(cfg, udp=True))
    if _public_synced["ports"] == ports and _public_synced["epoch"] == nft._tracking["epoch"]:
        return _public_synced.get("ok", True)
    listing = nft._table_listing()
    if not listing or "set pub_ports " not in listing:
        # sin el set no hay nada que llevar: no se vuelve a listar la tabla hasta que cambie algo (los puertos, la tabla
        # o el set de escaneo, que pone `ports` a None al crearse); en reposo, ningún proceso de más por barrido
        _public_synced.update(ports=ports, epoch=nft._tracking["epoch"], ok=False)
        return False
    script = ""
    for name, got in zip(("pub_ports", "pub_udp"), ports):
        if f"set {name} " not in listing:
            continue
        script += f"flush set inet arx {name}\n" + \
            (f"add element inet arx {name} {{ {', '.join(str(p) for p in got)} }}\n" if got else "")
    try:
        r = runcmd.run(["nft", "-f", "-"], input=script, capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return False
    if r.returncode == 0:
        _public_synced.update(ports=ports, epoch=nft._tracking["epoch"], ok=True)
    return r.returncode == 0


def note_inbound_peers(now: float | None = None) -> int:
    """Anota las IP con conexiones entrantes ya completadas a un puerto en escucha (la primera vez que se ven). Con el
    reloj monotónico (04-M7): es memoria de este proceso, y con la pared un salto entre dos vistas de segundos hacía
    pasar por «trato largo» a quien acababa de llegar (y un escaneo suyo dejaba de frenarse)."""
    now = time.monotonic() if now is None else now
    try:
        listening = {int(str(p.get("local") or "").rsplit(":", 1)[-1]) for p in recon.collect_ports()
                     if str(p.get("proto") or "").startswith("tcp")
                     and str(p.get("local") or "").rsplit(":", 1)[-1].isdigit()}
        conns = recon.collect_connections()
    except Exception as _err:  # noqa: BLE001
        vitals.swallowed("response.note_inbound_peers", _err)
        return 0
    n = 0
    seen = set()
    for c in conns:
        if c.get("state") in _COMPLETED and c.get("local_port") in listening:
            _note_public(c.get("local_port"), c.get("remote_ip"), now)   # L2-9
            key = _inbound_key(c.get("remote_ip"))
            if not key or key in seen:
                continue
            seen.add(key)
            e = _inbound.pop(key, None) or {"first": now, "last": now, "sweeps": 0}
            e["last"], e["sweeps"] = now, int(e.get("sweeps") or 0) + 1   # una vista por barrido
            _inbound[key] = e
            n += 1
    try:
        note_public_conntrack(now)   # revisión #11: lo publicado por Docker y lo UDP
    except Exception as _err:  # noqa: BLE001
        vitals.swallowed("response.note_inbound_peers", _err)
        pass
    for key in [k for k, e in _inbound.items() if now - float(e.get("last") or 0) > INBOUND_KEEP_S]:
        _inbound.pop(key, None)
    if len(_inbound) > INBOUND_MAX:
        # verificación final D: se desaloja antes lo que tiene menos barridos (lo que acaba de aparecer), y lo de trato
        # largo solo si no queda otra cosa; antes, por orden de llegada, una avalancha de un barrido echaba al
        # balanceador legítimo
        order = sorted(_inbound.items(), key=lambda kv: (_long_peer(kv[1]), int(kv[1].get("sweeps") or 0),
                                                         float(kv[1].get("last") or 0)))
        for key, _e in order[:len(_inbound) - INBOUND_MAX]:
            _inbound.pop(key, None)
    return n


# 0.1.2 · lim-red (L2-8): la memoria de pares entrantes y la de puertos públicos vivían solo en RAM; tras reiniciar
# Arx (una actualización, un reinicio del servidor) un balanceador que hablaba con él desde hacía semanas volvía a ser
# un desconocido diez minutos, y los puertos públicos se perdían. Se guardan en disco (escritura atómica, 0600, con las
# mismas cotas que en RAM) cada pocos minutos y al parar, y al arrancar se recargan validando cada campo: lo que viene
# con forma rara o caducado no se carga. Solo exime lo mismo que en RAM (trato largo: barridos y tiempo).
NET_MEMORY_EVERY_S = 300
_net_memory = {"saved": 0.0}


def _net_memory_path():
    return NETMEM_FILE.path()


def save_net_memory(now: float | None = None, force: bool = True) -> bool:
    now = time.time() if now is None else now
    if not force and now - _net_memory["saved"] < NET_MEMORY_EVERY_S:
        return False
    inbound = sorted(_inbound.items(), key=lambda kv: (_long_peer(kv[1]), float(kv[1].get("last") or 0)),
                     reverse=True)[:INBOUND_MAX]
    public = {str(p): dict(sorted(nets.items(), key=lambda kv: -float(kv[1]))[:PUBLIC_NETS_MAX])
              for p, nets in list(_public.items())[:PUBLIC_PORTS_MAX]}
    ok = NETMEM_FILE.write({"v": 1, "at": now, "inbound": dict(inbound), "public": public}, soft=True)
    _net_memory["saved"] = now
    return bool(ok) if ok is not None else True


def load_net_memory(now: float | None = None) -> int:
    """Recarga lo guardado (validado). Devuelve cuántas entradas se cargaron."""
    now = time.time() if now is None else now
    data = NETMEM_FILE.read({}) or {}
    if not isinstance(data, dict):
        return 0
    n = 0
    for key, e in list((data.get("inbound") or {}).items())[:INBOUND_MAX] if isinstance(data.get("inbound"), dict) \
            else []:
        if not isinstance(e, dict) or _inbound_key(str(key).split("/")[0]) != key:
            continue
        try:
            first, last, sweeps = float(e["first"]), float(e["last"]), int(e["sweeps"])
        except (KeyError, TypeError, ValueError):
            continue
        if not (0 < first <= last <= now + 60) or now - last > INBOUND_KEEP_S or not 0 < sweeps < 10 ** 7:
            continue
        cur = _inbound.get(key)
        _inbound[key] = {"first": min(first, float(cur["first"])) if cur else first,
                         "last": max(last, float(cur["last"])) if cur else last,
                         "sweeps": max(sweeps, int(cur["sweeps"])) if cur else sweeps}
        n += 1
    for port, nets in list((data.get("public") or {}).items())[:PUBLIC_PORTS_MAX] \
            if isinstance(data.get("public"), dict) else []:
        try:
            port = int(port)
        except (TypeError, ValueError):
            continue
        if not 0 < port < 65536 or not isinstance(nets, dict):
            continue
        for net, t in list(nets.items())[:PUBLIC_NETS_MAX]:
            try:
                ok_net = str(ipaddress.ip_network(str(net), strict=True)) == net and "/" in net
                t = float(t)
            except (TypeError, ValueError):
                continue
            if ok_net and 0 < t <= now + 60 and now - t <= PUBLIC_KEEP_S:
                _public.setdefault(port, {})[net] = max(t, float(_public.get(port, {}).get(net, 0)))
                n += 1
    return n


def _handshaked_before(ip: str, now: float | None = None) -> bool:
    """¿Tráfico SOSTENIDO desde esa IP antes de estos SYN? Vista en al menos dos barridos, a lo largo de al menos
    HANDSHAKE_BEFORE_S, y la primera hace más de eso."""
    e = _inbound.get(_inbound_key(ip) or ip)
    now = time.monotonic() if now is None else now
    if not e:
        return False
    return _long_peer(e) and float(e.get("first") or now) <= now - HANDSHAKE_BEFORE_S


def _load_balancer(ip: str, cfg: dict | None) -> bool:
    """¿Está en una de las redes de balanceadores o proxies que configuraste (`load_balancers`: lista de redes)?"""
    nets = (cfg or {}).get("load_balancers") or []
    c = selfnet.canon(ip)
    if c is None or not isinstance(nets, list):
        return False
    a = ipaddress.ip_address(c)
    for n in nets[:256]:
        try:
            net = ipaddress.ip_network(str(n), strict=False)
        except ValueError:
            continue
        if a.version == net.version and a in net:
            return True
    return False


def _baseline_origins() -> set[str]:
    """Solo las IP de los `cuenta@IP` de la base SELLADA: sin las sesiones vivas de ssh-peers (una sesión abierta por un
    atacante con una credencial débil no lo convierte en alguien que este servidor conoce). Para la regla del lento."""
    out = set()
    try:
        from arx.modules import baseline
        b = baseline.load() or {}
        if (b.get("meta") or {}).get("sealed"):
            for item in (b.get("sets") or {}).get("login_users") or []:
                out.add(str(item).rpartition("@")[2])
    except Exception as _err:  # noqa: BLE001
        vitals.swallowed("response._baseline_origins", _err)
        pass
    return out


def _baseline_pairs() -> dict[str, set[str]]:
    """{IP: cuentas} de los `cuenta@IP` de la base SELLADA: las cuentas que cada origen usa de verdad (A1)."""
    out: dict[str, set[str]] = {}
    try:
        from arx.modules import baseline
        b = baseline.load() or {}
        if (b.get("meta") or {}).get("sealed"):
            for item in (b.get("sets") or {}).get("login_users") or []:
                user, _, origin = str(item).rpartition("@")
                if user and origin:
                    out.setdefault(selfnet.canon(origin) or origin, set()).add(user)
    except Exception as _err:  # noqa: BLE001
        vitals.swallowed("response._baseline_pairs", _err)
    return out


ADMIN_PEER_S = 900   # una sesión de administración cuenta mientras se vio en los últimos 15 min


def _legit_origins() -> set[str]:
    """X2: lo legítimo para el freno de SSH por /64: los orígenes de la base SELLADA con alguna cuenta que aún les da
    crédito (sin las bloqueadas, contenidas o con historia de ataque: policy._compromised_accounts; sin saberlo,
    ninguna) y las sesiones de administración persistentes (ssh-peers.json: las de cuentas que administran, vistas en
    ≥2 decisiones en los últimos 15 min). Canónicas."""
    bad = policy._compromised_accounts()
    out = set() if "*" in bad else {ip for ip, users in _baseline_pairs().items() if users - bad}
    out |= set(_recent_admin_logins(bad))   # Z1
    t = _base._now().timestamp()
    peers = config.read_json(config.state_dir() / "ssh-peers.json", {}) or {}
    for ip, p in (peers.items() if isinstance(peers, dict) else ()):
        try:
            if t - float(p.get("last") or 0) < ADMIN_PEER_S and int(p.get("seen") or 0) >= 2:
                out.add(selfnet.canon(ip) or str(ip))
        except (AttributeError, TypeError, ValueError):
            continue
    return out


ADMIN_LOGIN_S = 24 * 3600


def _recent_admin_logins(bad: set | None = None) -> dict[str, set[str]]:
    """Z1: {dirección exacta: cuentas} de los accesos de administración con éxito de las últimas 24 h: los que el
    sensor de sshd guarda con llave y verificados en el journal (su memoria de 24 h, «oku»), de cuentas que administran
    y que siguen dando crédito (sin las de policy._compromised_accounts; sin saberlo, ninguna). Las direcciones
    temporales de un portátil siguen valiendo varios días: la que entró ayer entra hoy aunque su /64 esté frenado."""
    from arx.modules import sensors
    t = _base._now().timestamp()
    seen: dict[str, set[str]] = {}
    slow = sensors._win_read("auth_slow", {}) or {}
    for ip, e in (slow.items() if isinstance(slow, dict) else ()):
        try:
            if isinstance(e, dict) and e.get("oku") and t - float(e.get("ok") or 0) < ADMIN_LOGIN_S:
                seen[selfnet.canon(ip) or str(ip)] = {str(u) for u in e["oku"]}
        except (TypeError, ValueError):
            continue
    if not seen:
        return {}
    bad = policy._compromised_accounts() if bad is None else bad
    if "*" in bad:
        return {}
    try:
        admins = set(accounts_lock._admin_accounts())
    except Exception as _err:  # noqa: BLE001 - sin saber quién administra, nadie
        vitals.swallowed("response._recent_admin_logins", _err)
        return {}
    return {ip: users for ip, u in seen.items() if (users := (u & admins) - set(bad))}


def _legit_people(net64) -> list[str]:
    """Z1: las cuentas que entran desde esta red: las de la base y las de los accesos de administración recientes."""
    bad = policy._compromised_accounts()
    if "*" in bad:
        return []
    who: set[str] = set()
    for ip, users in [*_baseline_pairs().items(), *_recent_admin_logins(bad).items()]:
        if _in(ip, net64):
            who |= set(users) - set(bad)
    return sorted(who)[:4]


def _legit_in(net) -> bool:
    """X2: ¿hay algo legítimo (_legit_origins) dentro de esta red?"""
    return any(_in(ip, net) for ip in _legit_origins())


def _legit_nets64() -> set[str]:
    """Y1: los /64 con algo legítimo dentro (_legit_origins), los que nunca se bloquean enteros."""
    out = set()
    for ip in _legit_origins():
        try:
            a = ipaddress.ip_address(str(ip))
        except ValueError:
            continue
        if a.version == 6 and not a.ipv4_mapped:
            out.add(str(ipaddress.ip_network(f"{a}/64", strict=False)))
    return out


# Y1: en un /64 con algo legítimo dentro, como mucho estas direcciones a la vez con su propio bloqueo o freno; la
# siguiente frena el /64 entero (menos las direcciones exactas de lo legítimo). Un equipo no tiene a la vez más
# direcciones que estas: la estable y una temporal por día de las que siguen válidas (RFC 8981: una nueva cada día,
# válida hasta 7). Más direcciones de un mismo /64 atacando a la vez son alguien que rota para no gastar cupo.
NET64_ADDR_MAX = 8


def _addr_actions_in(net64, now) -> int:
    """Y1: los bloqueos y frenos por dirección vigentes dentro de este /64."""
    n = 0
    for b in blocking._blocks_for_reading():
        rv = b.get("revert") if isinstance(b.get("revert"), dict) else {}
        exp = _base._parse_dt(b.get("expires_at"))
        if rv.get("tool") in ("nft_ip", "ufw_ip", "nft_sshslow", "ufw_limit") and (exp is None or exp > now) \
                and _in(rv.get("ip"), net64):
            n += 1
    return n


def _ssh_finding(finding: dict) -> bool:
    """¿Es contra SSH? (lo de otro servicio, SMB o lo de authsvc, lleva su `service`)."""
    svc = str(((finding or {}).get("target") or {}).get("service") or "ssh").lower()
    return svc in ("ssh", "sshd")


def _net_protected(net: str, cfg: dict | None) -> str | None:
    n = ipaddress.ip_network(net)

    def inside(x) -> bool:
        try:
            return ipaddress.ip_address(str(x)) in n
        except ValueError:
            try:
                return ipaddress.ip_network(str(x), strict=False).overlaps(n)
            except ValueError:
                return False

    if any(inside(ip) for ip in policy._never_block_ips()):
        return tr("an address of this host, of the operator or one Arx itself needs is in it")
    if any(inside(x) for x in policy._out_of_bounds(cfg if cfg is not None else config.load_config())):
        return tr("it is marked out-of-bounds")
    if any(inside(ip) for ip in _legit_origins()):   # Y2: lo mismo que exime del freno del /64
        return tr("someone this server knows logged in from it")
    return None


def _net_offender(ip: str, now, cfg: dict | None, st: dict) -> str | None:
    """Con NET_AGG_MIN direcciones de la misma red bloqueadas en 24 h, se bloquea la red entera (nftables)."""
    net = _net_key(ip)
    if not net or not nft._nft_available():
        return None
    t = now.timestamp()
    members = sorted(k for k, v in (st.get("ip") or {}).items()
                     if t - float(v.get("last") or 0) < _base.NET_AGG_WINDOW_S and _net_key(k) == net)
    if len(members) < _base.NET_AGG_MIN:
        return None
    if any(isinstance(b.get("revert"), dict) and b["revert"].get("tool") == "nft_net" and b["revert"].get("net") == net
           and not ((exp := _base._parse_dt(b.get("expires_at"))) and exp <= now) for b in blocking._load_blocks()):
        return None
    reason = _net_protected(net, cfg)
    if reason:
        return tr("its network {net} is not blocked as a whole: {reason}", net=net, reason=reason)
    e = (st.get("net") or {}).get(net) or {}
    ttl = _base.NET_TTL_MIN[min(int(e.get("n") or 0), len(_base.NET_TTL_MIN) - 1)]
    if not nft._nft_setup_net():
        return None
    f = {"kind": "auth_bruteforce", "sev": "high", "target": {"net": net, "ips": members[:16]},
         "fp_key": f"net_offender|{net}",
         "detail": tr("network {net}: {n} addresses attacking in 24 h ({ips})", net=net, n=len(members),
                      ips=", ".join(members[:6]))}
    with intents._write_ahead(f, {"tool": "nft_net", "net": net}, ttl) as w:   # 03-H8: anotado antes de tocar el kernel
        ttl = w.ttl_min
        r = nft._nft_put_rv({"tool": "nft_net", "net": net}, ttl)
        if r.returncode != 0:
            return tr("its network {net} could not be blocked ({v})", net=net, v=r.stderr.strip()[:48])
        w.commit(now=now)
    with config.locked():   # 03-H7: lo de ahora, no lo que se leyó antes del bloqueo
        cur = STRIKES_FILE.read({}) or {}
        nets = cur.setdefault("net", {})
        nets[net] = {"n": int((nets.get(net) or e).get("n") or 0) + 1, "last": t,
                     **({"lo": m} if (m := blocking._obs_for(t)) else {})}
        STRIKES_FILE.write(cur, soft=True)
    _base.record({"kind": "net_blocked", "sev": "high", "detail": f["detail"], "net": net, "ttl_min": ttl})
    return tr("its whole network {net} blocked too: {n} addresses in 24 h ({d})", net=net, n=len(members),
              d=_span_text(ttl))


def _active_slows(now) -> list[dict]:
    """Los frenos de SSH vigentes (por dirección y por /64)."""
    out = []
    for b in blocking._blocks_for_reading():
        rv = b.get("revert") if isinstance(b.get("revert"), dict) else {}
        exp = _base._parse_dt(b.get("expires_at"))
        if rv.get("tool") in ("nft_sshslow", "nft_sshslownet", "ufw_limit") and (exp is None or exp > now):
            out.append(rv)
    return out


def _slowed(a, now) -> tuple[str, dict] | None:
    """¿Ya frenada (ella o su /64), o cubierta por el bloqueo vigente de su red? (texto, reversión con `existing`)."""
    for rv in _active_slows(now):
        if rv.get("tool") in ("nft_sshslow", "ufw_limit") and str(rv.get("ip")) == str(a):
            return tr("already slowed down in the kernel"), {**rv, "existing": True}
        if rv.get("tool") == "nft_sshslownet":
            try:
                if a in ipaddress.ip_network(str(rv.get("net"))):
                    return tr("already slowed down in the kernel"), {**rv, "existing": True}
            except ValueError:
                continue
    for b in blocking._blocks_for_reading():
        rv = b.get("revert") if isinstance(b.get("revert"), dict) else {}
        exp = _base._parse_dt(b.get("expires_at"))
        if rv.get("tool") == "nft_net" and (exp is None or exp > now):
            try:
                if a in ipaddress.ip_network(str(rv.get("net"))):
                    return tr("already covered by the block of its network {net}", net=str(rv.get("net"))), \
                        {**rv, "existing": True}
            except ValueError:
                continue
    return None


def _slow_ssh(finding: dict, a, now, net=None, ttl_min: int | None = None) -> dict | None:
    """El freno de SSH de una dirección (R1), o de su /64 entero (V1: `net`), con su plazo corto y fijo (S5: nunca el
    de la escalera de reincidencia; Z1: el de un /64 legítimo, más corto). La reversión, o None si no se pudo poner."""
    ok = nft._nft_available() and (nft._nft_setup_sshslow_net() if net is not None else nft._nft_setup_sshslow())
    if not ok:
        return None
    rv = {"tool": "nft_sshslownet", "net": str(net)} if net is not None else {"tool": "nft_sshslow", "ip": str(a)}
    with intents._write_ahead(finding, rv, ttl_min or _base.SSHSLOW_TTL_MIN) as w:
        r = nft._nft_put_rv(rv, w.ttl_min)
        if r.returncode == 0:
            w.commit(now=now)
    return rv if r.returncode == 0 else None


def _ufw_limit(finding: dict, ip: str, now) -> dict | None:
    """V2/W2/W3/X1/Y3: sin nftables, el freno de SSH con ufw (`limit` por dirección de origen hacia los puertos de SSH),
    con el mismo plazo corto y fijo. Cada regla va donde dice actuators.ufw_limit_where: delante de la primera regla
    que abriría ese puerto a esa dirección y detrás de lo que el administrador deniega; si no hay un sitio así (un
    `limit` también acepta y lo abriría) o Arx no entiende alguna regla de por medio, no se pone ni se dice que frena.
    Una regla igual del administrador no se toca ni se registra. La reversión, o None si no se pudo."""
    if not (runcmd.tool("ufw") and nft._ufw_active()):
        return None
    ports = sorted(p for p in policy.ssh_ports() if isinstance(p, int) and 0 < p < 65536)[:8] or [22]
    rv = {"tool": "ufw_limit", "ip": ip, "ports": ports, "comment": actuators.UFW_COMMENT}
    rules = actuators.ufw_rules()
    if rules is None:
        return None
    mine = [p for p in ports if not actuators.ufw_foreign_same(ip, p, rules)]
    if not mine:   # el administrador ya la limita en todos: nada que poner ni registrar
        return {**rv, "existing": True}
    incoming, apps = actuators.ufw_default_incoming() or "", {}
    if any(actuators.ufw_limit_where(ip, p, rules, incoming, apps) is None for p in mine):
        return None   # SSH no está abierto por ufw para ella (un `limit` lo abriría), o Arx no entiende sus reglas
    rv["ports"] = mine
    with intents._write_ahead(finding, rv, _base.SSHSLOW_TTL_MIN) as w:
        if not w.ok:
            return None
        done = []
        for port in mine:
            pos = actuators.ufw_limit_where(ip, port, None, incoming, apps)   # las posiciones cambian con cada regla
            if pos is None:
                break
            where = [] if pos == "end" else ["insert", str(pos)]
            r = runcmd.run(["ufw", *where, "limit", "proto", "tcp", "from", ip, "to", "any", "port", str(port),
                            "comment", actuators.UFW_COMMENT], capture_output=True, text=True, timeout=15)
            if not actuators.ufw_added(r, {**rv, "ports": [port]}):
                break
            done.append(port)
        if len(done) == len(mine):
            w.commit(now=now)
        elif done:   # a medias: lo puesto se quita (nada queda sin registro)
            actuators._apply_revert({**rv, "ports": done})
    return rv if len(done) == len(mine) else None


def _when_full(finding: dict, ip: str, cfg: dict | None, now, ttl_min: int | None = None) -> tuple[str, dict | None]:
    """N1/R1/S2/V1: el techo de bloqueos automáticos está lleno de prueba igual o más fuerte. Nunca se suelta uno que
    ya está, y esperar no es pasar:
      · la reincidencia se anota igual, así que tres direcciones de una misma red en 24 h la bloquean entera como
        siempre (response._net_offender, que nunca toca una red con algo legítimo de este host dentro);
      · si no, sus conexiones SSH nuevas pasan por un freno en el núcleo: el de su dirección, o en IPv6 el de su /64
        entero (un /64 es de un mismo sitio: quien rota direcciones dentro de él comparte un límite) cuando ya hay varias
        frenadas en él o los frenos por dirección llegaron a su techo, y nada legítimo dentro (X2). Nunca más ancho que
        un /64."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return tr("automatic blocks are at their ceiling with stronger evidence: this address is watched, not blocked "
                  "yet"), None
    if (done := _slowed(a, now)):
        return done
    st = _strike(str(a), now)   # V1: también lo que se frena cuenta para su red
    note = _net_offender(str(a), now, cfg, st)   # lo que dice de su red (bloqueada entera, o por qué no)
    if (done := _slowed(a, now)):   # su red acaba de quedar bloqueada: la cubre
        return f"{done[0]} · {note}" if note else done[0], done[1]
    status, rv = _slow_one(finding, a, now)
    return (f"{status} · {note}" if note else status), rv


def _slow_one(finding: dict, a, now) -> tuple[str, dict | None]:
    """El freno de su /64 entero o el de su dirección.
      · Un /64 sin nada legítimo dentro se frena entero con varias frenadas en él o los frenos por dirección llenos.
      · X2/Y1/Z1: en un /64 con algo legítimo dentro (un origen de la base, una sesión o un acceso de administración),
        por dirección, porque las direcciones temporales de quien administra rotan dentro de él; pero solo hasta
        NET64_ADDR_MAX direcciones con su bloqueo o freno (o los frenos llenos): pasado eso, _legit64_brake."""
    slows = _active_slows(now)
    per_ip = [rv for rv in slows if rv.get("tool") == "nft_sshslow"]
    net64 = ipaddress.ip_network(f"{a}/64", strict=False) if a.version == 6 else None
    same = sum(1 for rv in per_ip if net64 is not None and _in(rv.get("ip"), net64))
    full = len(per_ip) >= _base.SSHSLOW_ACTIVE_MAX
    if net64 is not None and _legit_in(net64):
        if (full or _addr_actions_in(net64, now) >= NET64_ADDR_MAX) and (done := _legit64_brake(finding, a, net64, now)):
            return done
    elif net64 is not None and (full or same >= _base.NET_AGG_MIN - 1) and (rv := _slow_ssh(finding, a, now, net64)):
        return tr("automatic blocks are at their ceiling with stronger evidence: new SSH connections from its network "
                  "{net} are slowed down in the kernel, with one limit for the whole network ({d})", net=str(net64),
                  d=_span_text(_base.SSHSLOW_TTL_MIN)), rv
    if not full and (rv := _slow_ssh(finding, a, now)):
        return tr("automatic blocks are at their ceiling with stronger evidence: new SSH connections from this "
                  "address are slowed down in the kernel ({d})", d=_span_text(_base.SSHSLOW_TTL_MIN)), rv
    return tr("automatic blocks are at their ceiling with stronger evidence: this address is watched, not blocked yet"), None


# Z1: el freno de un /64 con algo legítimo dentro dura poco, y solo lo renueva una dirección nueva de esa red con fallos
# de autenticación verificados (no un SYN, no las que ya tienen su bloqueo o freno, no las de un freno que levantó una
# persona): para tenerlo puesto, quien ataca desde dentro tiene que seguir quemando direcciones, y lo legítimo que
# estrena dirección vuelve a entrar en cuanto deja de hacerlo.
LEGIT64_TTL_MIN = 30


def _net64_slowed_text(net64, who: list[str]) -> str:
    people = ", ".join(who) if who else tr("someone who administers this server")
    return tr("its network {net} is the one {who} logs in from, and too many of its addresses attack at once: most "
              "likely a machine inside that network is compromised. New SSH connections from the whole network are "
              "slowed down in the kernel, with one limit, for {d}; the exact addresses of the baseline and of the "
              "administration sessions and logins get in as always · to lift it: «Undo», or  arx unblock {net}",
              net=str(net64), who=people, d=_span_text(LEGIT64_TTL_MIN))


def _net64_block(net64, now) -> dict | None:
    """El registro vigente del freno de este /64, o None."""
    for b in blocking._blocks_for_reading():
        rv = b.get("revert") if isinstance(b.get("revert"), dict) else {}
        exp = _base._parse_dt(b.get("expires_at"))
        if rv.get("tool") == "nft_sshslownet" and str(rv.get("net")) == str(net64) and (exp is None or exp > now):
            return b
    return None


def _touch_net64(net64, ip: str, now, renew: bool) -> None:
    """Z1: apunta en el registro del freno de este /64 la dirección que lo puso o lo renovó y, con `renew`, alarga su
    plazo a LEGIT64_TTL_MIN desde ahora (en el núcleo y en el registro)."""
    rv = {"tool": "nft_sshslownet", "net": str(net64)}
    if renew and nft._nft_put_rv(rv, LEGIT64_TTL_MIN).returncode != 0:
        renew = False
    fresh = blocking._block_record({}, rv, LEGIT64_TTL_MIN, now, None, None) if renew else {}
    with config.locked():
        blocks = blocking._load_blocks()
        for b in blocks:   # el vigente (uno vencido que aún no se recogió no se toca)
            exp = _base._parse_dt(b.get("expires_at"))
            if isinstance(b.get("revert"), dict) and b["revert"].get("tool") == "nft_sshslownet" \
                    and str(b["revert"].get("net")) == str(net64) and (exp is None or exp > now):
                b["ips"] = sorted({*(b.get("ips") or []), str(ip)})[:64]
                for k in ("expires_at", "exp_o", "native_until", "nat_o"):
                    if k in fresh:
                        b[k] = fresh[k]
        blocking._save_blocks(blocks)


def _legit64_brake(finding: dict, a, net64, now) -> tuple[str, dict] | None:
    """Y1/Z1: un /64 con algo legítimo dentro y ya NET64_ADDR_MAX direcciones con su bloqueo o freno.
      · Una dirección que ya tiene el suyo, o que puso o renovó un freno de este /64 que levantó una persona, no lo
        pone ni lo renueva (None: sigue con lo suyo).
      · Con el freno puesto, una dirección nueva lo renueva LEGIT64_TTL_MIN.
      · Si no, se pone, por LEGIT64_TTL_MIN, con un aviso que dice desde dónde entra quién, lo probable (una máquina
        comprometida dentro de esa red) y cómo levantarlo."""
    ip = str(a)
    if any(isinstance(b.get("revert"), dict) and b["revert"].get("tool") in ("nft_ip", "ufw_ip", "nft_sshslow")
           and str(b["revert"].get("ip")) == ip for b in blocking._blocks_for_reading()) or ip in _lifted_ips(net64, now):
        return None
    if (cur := _net64_block(net64, now)) is not None:
        if ip not in (cur.get("ips") or []):
            _touch_net64(net64, ip, now, renew=True)
            return tr("its network {net} was already slowed down: one more of its addresses attacked, so the brake "
                      "lasts {d} more", net=str(net64), d=_span_text(LEGIT64_TTL_MIN)), \
                {**cur["revert"], "existing": True}
        return tr("already slowed down in the kernel"), {**cur["revert"], "existing": True}
    if (rv := _slow_ssh(finding, a, now, net64, ttl_min=LEGIT64_TTL_MIN)):
        _touch_net64(net64, ip, now, renew=False)
        return _net64_slowed_text(net64, _legit_people(net64)), rv
    return None


def _crowded_legit64(finding: dict, ip: str, now) -> tuple[str, dict] | None:
    """Y1: un bloqueo verificado más en un /64 con algo legítimo dentro (no se bloquea entero) que ya tiene
    NET64_ADDR_MAX direcciones con su bloqueo o freno. Contra SSH, en vez de otro bloqueo por dirección (cada
    dirección nueva traería sus intentos gratis), _legit64_brake; lo de otro servicio sigue con su bloqueo (y cada
    dirección gasta su cupo). None si no toca."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return None
    if a.version != 6 or a.ipv4_mapped or not _ssh_finding(finding):
        return None
    net64 = ipaddress.ip_network(f"{a}/64", strict=False)
    if not _legit_in(net64) or _addr_actions_in(net64, now) < NET64_ADDR_MAX:
        return None
    return _legit64_brake(finding, a, net64, now)


def _in(ip, net) -> bool:
    try:
        return ipaddress.ip_address(str(ip)) in net
    except ValueError:
        return False


def _span_text(minutes: int) -> str:
    if minutes >= 1440:
        return tr("{n} day(s)", n=minutes // 1440)
    if minutes >= 60:
        return tr("{n} h", n=minutes // 60)
    return tr("{n} min", n=minutes)


def _net_block(finding: dict, cfg: dict | None, now, ttl_min: int | None) -> tuple[str, dict | None]:
    """Bloquea un origen de red con el plazo que le toca por reincidencia, y su red si ataca desde varias direcciones."""
    ip = str((finding.get("target") or {}).get("ip") or "")
    if finding.get("kind") not in _base.ESCALATE_KINDS or syn_only(finding):
        return tier1._execute_tier1(finding, cfg, ttl_min=_base.DEFAULT_TTL_MIN)
    if (finding.get("target") or {}).get("web_log") or (finding.get("target") or {}).get("log_file"):
        # verificación final (nuevo 3): lo que sale de un registro que la cuenta web puede escribir lo puede inventar un
        # webshell con la IP de un visitante conectado: plazo fijo, sin reincidencia y sin bloquear su red. M3 (revisión
        # de la pista de respuesta): igual lo de un fichero de syslog (sin journald): cualquier cuenta escribe en él con
        # `logger -t sshd[1]`
        return tier1._execute_tier1(finding, cfg, ttl_min=_base.DEFAULT_TTL_MIN)
    if policy.known_origin_rule(finding)[0] == "short":
        # A1/S1: desde un origen por el que alguien entra de verdad, con cuentas ajenas o inexistentes: otra persona tras
        # la misma IP (un NAT, una CGNAT, una VPN). Ni un /32 ni la escalera: sus conexiones SSH nuevas se frenan en el
        # núcleo, así que quien administra sigue entrando y sus demás servicios no se tocan
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            a = None
        if a is not None and (done := _slowed(a, now)):
            return done
        cur = nft._ip_blocked_until(ip, now)   # N3: ya bloqueada (el origen de una intrusión, quizá sin plazo): se queda así
        if cur is not None:
            return (tr("IP {ip} was already blocked with no time limit", ip=ip) if cur == "forever" else
                    tr("IP {ip} was already blocked until {v} UTC", ip=ip, v=cur.strftime("%Y-%m-%d %H:%M"))), \
                {"tool": "nft_ip", "ip": ip, "existing": True}
        if a is not None and (rv := _slow_ssh(finding, a, now)):
            return tr("someone this server knows logs in from this address: new SSH connections from it are slowed "
                      "down in the kernel ({d}); its open sessions and other services go on · if it is yours:  arx "
                      "unblock {ip}", d=_span_text(_base.SSHSLOW_TTL_MIN), ip=ip), rv
        if not nft._nft_available() and (rv := _ufw_limit(finding, ip, now)):   # V2: sin nftables, con ufw
            if rv.get("existing"):
                return tr("this address already has a rule of yours in ufw for SSH: left as it is"), rv
            return tr("someone this server knows logs in from this address: new SSH connections from it are slowed "
                      "down by ufw ({d}); its open sessions and other services go on · if it is yours:  arx unblock "
                      "{ip}", d=_span_text(_base.SSHSLOW_TTL_MIN), ip=ip), rv
        # ni nftables ni ufw que frene: el bloqueo corto de siempre (N3: el aviso, solo si no estaba ya bloqueada)
        status, revert = tier1._execute_tier1(finding, cfg, ttl_min=_base.DEFAULT_TTL_MIN)
        if revert and not revert.get("existing"):
            status += tr(" · someone this server knows logs in from this address: blocked for a short time; if it is "
                         "yours:  arx unblock {ip}", ip=ip)
        return status, revert
    if (finding.get("target") or {}).get("slow") and ttl_min:
        ttl_min = max(int(ttl_min), slow_ttl(ip, now))   # B105: a quien prueba cada hora, 60 min no le hacen nada
    if finding.get("kind") == "auth_bruteforce" and blocking.verified_origin(finding) \
            and not nft._already_blocked(ip, ttl_min):
        if (crowded := _crowded_legit64(finding, ip, now)):   # Y1
            return crowded
        # N1: lo automático por volumen y verificado es lo único que cuenta para el techo y se puede desalojar; lleva
        # su fuerza. Con el techo lleno de prueba igual o más fuerte, se agrega a su red o espera
        strength = blocking.proof_strength(finding)
        if not blocking.make_room(now, strength):
            return _when_full(finding, ip, cfg, now, ttl_min)
        finding = {**finding, "evictable": strength}
    status, revert = tier1._execute_tier1(finding, cfg, ttl_min=ttl_min)
    if revert and ip and not revert.get("existing"):   # 07-#7: lo que ya estaba bloqueado no es reincidencia
        st = _strike(ip, now)
        if (net := _net_offender(ip, now, cfg, st)):
            status += f" · {net}"
    return status, revert
