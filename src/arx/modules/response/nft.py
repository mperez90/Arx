"""Arx · response · nft: el cortafuegos: la tabla inet arx, sus sets y elementos, ufw, la reposición y la renovación (revisión 0.1.2, 05-B R4)."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import socket
import struct
import subprocess
import time
from datetime import timedelta

from arx import config, runcmd
from arx.i18n import tr
from arx.modules import ownmark, selfnet, vitals
from arx.modules.response import _base, actuators, blocking, confinement, decide, identity, intents, netmem, policy
from arx.textio import textlines
from arx.statelock import serialized
from arx.modules import treeops


# ── ejecución Tier 1 ─────────────────────────────────────────────────────────
def _ufw_active() -> bool:
    try:
        r = runcmd.run(["ufw", "status"], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return False
    first = (textlines(r.stdout) or [""])[0].lower()
    return r.returncode == 0 and "inactive" not in first and "inactivo" not in first


def _ufw_has_port_rule(port: int) -> bool:
    """¿El admin ya tiene una regla en ufw para este puerto? (`ufw show added`)"""
    try:
        r = runcmd.run(["ufw", "show", "added"], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return True  # sin poder comprobarlo, no se arriesga a pisar nada
    return re.search(rf"(?:^|\s){port}(?:/\w+)?(?:\s|$)", r.stdout or "", re.M) is not None


def _nft_available() -> bool:
    return runcmd.tool("nft") is not None


STRUCTURE_EVERY_S = 300  # la estructura de la tabla (sets, cadenas, reglas) se comprueba entera cada tanto
# …pero listarla (`nft -t list table`: 62–154 ms de CPU) solo hace falta si cambió: toda transacción de nf_tables sube la
# generación, así que con la misma generación lo listado vale. Una hora como cinturón y tirantes, no cinco minutos (M5.5).
STRUCTURE_GEN_MAX_S = 3600
_tracking: dict = {"ok_until": 0.0, "epoch": 0, "handle": None}


# ¿Existe `table inet arx`? Se le pregunta al kernel por netlink (nf_tables: NFT_MSG_GETTABLE) y no con `nft list tables`:
# misma respuesta, en el mismo barrido, sin lanzar un proceso (3,7 ms de CPU por barrido; B78-b, P3).
_NFNL_SUBSYS_NFTABLES, _NFT_MSG_NEWTABLE, _NFT_MSG_GETTABLE = 10, 0, 1
_NETLINK_NETFILTER, _NLMSG_ERROR, _NLM_F_REQUEST, _NFPROTO_INET, _NFTA_TABLE_NAME = 12, 2, 1, 1, 1
_AF_NETLINK = getattr(socket, "AF_NETLINK", 16)  # Linux; en otro sistema el socket falla y se usa `nft`
_NFTA_TABLE_HANDLE = 4


def _table_handle(reply: bytes) -> int | None:
    """El handle de la tabla en la respuesta del núcleo."""
    off, end = 20, min(len(reply), struct.unpack_from("=I", reply)[0])
    while off + 4 <= end:
        alen, atype = struct.unpack_from("=HH", reply, off)
        if alen < 4:
            return None
        if atype & 0x3FFF == _NFTA_TABLE_HANDLE and alen >= 12 and off + 12 <= end:
            return struct.unpack_from("!Q", reply, off + 4)[0]
        off += (alen + 3) & ~3
    return None


def _note_table(handle: int | None) -> None:
    """Una tabla con otro handle es otra tabla (un handle no se repite), aunque la vuelta de alguien entre dos miradas la
    dejara puesta: lo que se cargó en la de antes hay que volver a cargarlo."""
    if handle is None:
        return
    before, _tracking["handle"] = _tracking["handle"], handle
    if before is not None and before != handle:
        _tracking["epoch"] += 1
        _tracking["ok_until"] = 0.0


def _table_by_netlink() -> bool | None:
    """True si el kernel tiene la tabla, False si dice que no existe (ENOENT), None si no contesta como se espera (otro
    error, sin permiso, sin netlink): quien llama usa `nft`."""
    name = b"arx\0"
    body = struct.pack("=BBH", _NFPROTO_INET, 0, 0) + struct.pack("=HH", 4 + len(name), _NFTA_TABLE_NAME) + name
    request = struct.pack("=IHHII", 16 + len(body), (_NFNL_SUBSYS_NFTABLES << 8) | _NFT_MSG_GETTABLE, _NLM_F_REQUEST,
                          1, 0) + body
    try:
        with socket.socket(_AF_NETLINK, socket.SOCK_RAW, _NETLINK_NETFILTER) as sock:
            sock.settimeout(2)
            sock.bind((0, 0))
            sock.send(request)
            reply = sock.recv(65536)
    except (OSError, ValueError):
        return None
    if len(reply) < 16:
        return None
    kind = struct.unpack("=IHHII", reply[:16])[1]
    if kind == (_NFNL_SUBSYS_NFTABLES << 8) | _NFT_MSG_NEWTABLE:
        _note_table(_table_handle(reply))
        return True
    if kind == _NLMSG_ERROR and len(reply) >= 20 and struct.unpack("=i", reply[16:20])[0] == -2:  # ENOENT
        return False
    return None


def _arx_table_present() -> bool | None:
    """¿Existe la tabla de Arx? Por netlink (sin proceso); si el kernel no contesta como se espera, `nft list tables`
    (~4 ms). None si no se sabe. Dentro de un barrido se pregunta una vez."""
    from arx.modules import sweepcache

    def tables() -> str | None:
        try:
            r = runcmd.run(["nft", "list", "tables"], capture_output=True, text=True, timeout=15)
        except (OSError, subprocess.TimeoutExpired):
            return None
        return r.stdout if r.returncode == 0 else None

    def probe() -> bool | None:
        asked = _table_by_netlink()
        if asked is not None:
            return asked
        out = tables()
        return None if out is None else "table inet arx" in out

    return sweepcache.memo(("nft", "tables"), probe)


def tracking_epoch() -> int:
    """Cuántas veces se vio que la tabla de Arx había desaparecido (un flush, un reinicio de nftables): quien cargó
    cosas en ella (los servicios fijados) sabe que tiene que volver a cargarlas."""
    return _tracking["epoch"]


def ensure_nft_tracking() -> bool:
    """Instala la tabla/sets/reglas de Arx — incluida la PISTA de escaneo — aunque aún
    no haya nada que bloquear. La pista debe existir ANTES del primer escaneo, no en
    la primera respuesta. Idempotente; sin nft o sin root: False silencioso.

    Cada barrido solo comprueba que la tabla exista (4 ms); la estructura entera, al principio y cada
    STRUCTURE_EVERY_S, o en cuanto la tabla falte (B78/A#4)."""
    if not (_base._is_linux_root() and _nft_available()):
        return False
    present = _arx_table_present()
    if present and time.monotonic() < _tracking["ok_until"]:
        return True
    ok = _nft_setup()  # si la tabla había desaparecido, sube la época: lo que se cargó en ella hay que volver a cargarlo
    _tracking["ok_until"] = time.monotonic() + STRUCTURE_EVERY_S if ok else 0.0
    return ok


def _ip_of(r: dict):
    """La IP de una reversión, validada y canónica (revisión S11: lo que va a `nft -f` nunca es texto libre).

    Revisión 0.1.2, 03-H13: sin ámbito. Desde Python 3.9 `ipaddress` acepta una zona IPv6 con cualquier texto
    (`fe80::1%x; flush ruleset` es una dirección válida y `str()` la devuelve tal cual), y nft acepta `;` entre órdenes:
    un registro editado metía una orden en `nft -f` o en los argumentos de `nft delete`. Un elemento de un set de nft
    nunca lleva zona, así que se rechaza; y solo un texto (no un entero que `ipaddress` convertiría)."""
    return _strict_ip(r.get("ip"))


def _strict_ip(raw):
    """Una IP para nft: un texto, sin zona IPv6 (03-H13). ValueError si no."""
    if not isinstance(raw, str) or "%" in raw:
        raise ValueError("ip")
    return ipaddress.ip_address(raw)


def _port_of(r: dict) -> int:
    port = r.get("port")
    if not isinstance(port, int) or isinstance(port, bool) or not 0 < port < 65536:
        raise ValueError("port")
    return port


def _src_of(r: dict):
    src = ipaddress.ip_address(str(r.get("src") or ""))
    if src.version != _ip_of(r).version:
        raise ValueError("family")
    return src


def _uid_of(r: dict) -> int:
    uid = r.get("uid")
    if not isinstance(uid, int) or isinstance(uid, bool) or not 0 < uid < 2 ** 32 - 1:
        raise ValueError("uid")
    return uid


def _proto_of(r: dict) -> str:
    if r.get("proto") not in ("tcp", "udp"):
        raise ValueError("proto")
    return str(r["proto"])


_NFT_ELEMENT = {"nft": lambda r: (f"block_{_proto_of(r)}", str(_port_of(r))),
                "nft_ip": lambda r: (f"block_ipv{_ip_of(r).version}", str(_ip_of(r))),
                "nft_c2": lambda r: (f"c2_out{_ip_of(r).version}", f"{_ip_of(r)} . {_port_of(r)}"),
                "nft_c2u": lambda r: (f"c2u_out{_ip_of(r).version}", f"{_uid_of(r)} . {_ip_of(r)} . {_port_of(r)}"),
                "nft_c2s": lambda r: (f"c2s_out{_ip_of(r).version}", f"{_src_of(r)} . {_ip_of(r)} . {_port_of(r)}"),
                # el par de un corte por cuenta (no es un bloqueo propio: lo mantiene sync_c2u_peers)
                "nft_c2u_peer": lambda r: (f"c2u_peer{_ip_of(r).version}", f"{_ip_of(r)} . {_port_of(r)}"),
                "nft_tarpit": lambda r: (f"tarpit{_ip_of(r).version}", str(_ip_of(r))),
                "nft_flood": lambda r: (f"{_flood_set(r)}{_ip_of(r).version}", str(_ip_of(r))),
                "nft_ctr_iso": lambda r: (f"ctr_iso{_ip_of(r).version}", str(_ip_of(r))),
                "nft_net": lambda r: (f"block_net{_net_of(r).version}", str(_net_of(r))),
                "nft_scan": lambda r: (f"scan_block{_ip_of(r).version}", str(_ip_of(r))),
                "nft_sshslow": lambda r: (f"sshslow{_ip_of(r).version}", str(_ip_of(r))),
                "nft_sshslownet": lambda r: ("sshslow6n", str(_net64_of(r)))}

# 05-B R1b: la preparación de los sets que la necesitan antes de reponer sus elementos, por herramienta (el registro la
# da como `setup`). Con enlace tardío: lo que una prueba sustituya en nft también llega, y ruff ve los nombres
SETUPS = {"nft_net": lambda: _nft_setup_net(), "nft_scan": lambda: _nft_setup_scan(),
          "nft_sshslow": lambda: _nft_setup_sshslow(), "nft_sshslownet": lambda: _nft_setup_sshslow_net()}


def _element_of(r) -> tuple[str, str]:
    """03-H13: (set, elemento) de una reversión de nft, de la ÚNICA función que lo valida: la usan la reversión
    (`_revert_argv`), la reposición, la renovación y el levantamiento. ValueError si algo no encaja."""
    fn = _NFT_ELEMENT.get(intents._tool_of(r))
    if fn is None:
        raise ValueError("tool")
    return fn(r)


def _net_of(r: dict):
    """La red de un bloqueo de red, validada (prefijo exacto, /16 a /32 en IPv4, /32 a /128 en IPv6; sin zona: 03-H13)."""
    raw = r.get("net")
    if not isinstance(raw, str) or "%" in raw:
        raise ValueError("net")
    net = ipaddress.ip_network(raw, strict=True)
    if net.prefixlen < (16 if net.version == 4 else 32):
        raise ValueError("network too wide")
    return net


def _net64_of(r: dict):
    """V1: el /64 de un freno de SSH por red, validado (IPv6, exactamente /64: nunca más ancho)."""
    net = _net_of(r)
    if net.version != 6 or net.prefixlen != 64:
        raise ValueError("not a /64")
    return net


def _flood_set(r: dict) -> str:
    if r.get("set") not in ("flood_r", "flood_c"):
        raise ValueError("flood set")
    return str(r["set"])


def _native_timeout(ttl_min: int | None) -> str:
    """El plazo que se le da al kernel por un bloqueo que Arx levanta a los `ttl_min`: NATIVE_MARGIN_MIN más (B104). Es
    la red de seguridad por si Arx muere, nunca quien lo levanta primero. Sin plazo de Arx (una decisión que espera a
    una persona), el largo que Arx renueva (03-H5): nunca un elemento sin timeout en el kernel."""
    return f" timeout {int(ttl_min) + _base.NATIVE_MARGIN_MIN}m" if ttl_min else f" timeout {_base.LONG_NATIVE_MIN}m"


def _nft_add(revert: dict, timeout: str):
    """«Poner» un elemento por la misma función que lo valida para quitarlo (03-H13, revisión independiente): el set y
    el elemento salen de `_element_of`, nunca de un texto montado aparte."""
    try:
        name, element = _element_of(revert)
    except ValueError as e:
        return subprocess.CompletedProcess(["nft"], 1, "", f"invalid element ({e})")
    return runcmd.run(["nft", "add", "element", "inet", "arx", name, f"{{ {element}{timeout} }}"],
                          capture_output=True, text=True, timeout=15)


def _nft_put_rv(revert: dict, timeout_min: int | None):
    """`_nft_put` con el set y el elemento de `_element_of`."""
    try:
        name, element = _element_of(revert)
    except ValueError as e:
        return subprocess.CompletedProcess(["nft"], 1, "", f"invalid element ({e})")
    return _nft_put(name, element, timeout_min)


def _nft_replace(name: str, element: str, timeout: str):
    """Cambia el plazo de un elemento en UNA transacción (`nft -f`, todo o nada, y el paquete ve el antes o el después,
    nunca un hueco): añadirlo (por si ya no estaba: quitar lo que no existe es un error), quitarlo y volver a ponerlo con
    el plazo nuevo. nftables no cambia el plazo de un elemento que ya está hasta Linux 6.12."""
    script = (f"add element inet arx {name} {{ {element} }}\n"
              f"delete element inet arx {name} {{ {element} }}\n"
              f"add element inet arx {name} {{ {element}{timeout} }}\n")
    try:
        return runcmd.run(["nft", "-f", "-"], input=script, capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired) as e:
        return subprocess.CompletedProcess(["nft", "-f", "-"], 1, "", str(e))


_INTERVAL_SETS = ("block_net", "sshslow6n")   # los sets de redes (intervalos)


def _nft_put(name: str, element: str, timeout_min: int | None):
    """Añade un elemento a un set de Arx con su plazo. Si ya estaba, `nft add` no le cambia el plazo: se cambia en una
    sola transacción (un bloqueo largo sobre uno de 60 min caducaría a los 60 min con el viejo; quitarlo y ponerlo en
    dos órdenes dejaba un instante sin él). Los sets de redes (intervalos) siguen con las dos órdenes: los kernels
    antiguos no aceptan quitar y poner el mismo intervalo en una transacción."""
    timeout = _native_timeout(timeout_min)
    if _NftView().state(name, element):   # revisión I: por netlink, solo ese set (sin saberlo: se añade)
        if not name.startswith(_INTERVAL_SETS):
            r = _nft_replace(name, element, timeout)
            if r.returncode == 0:
                return r
        runcmd.run(["nft", "delete", "element", "inet", "arx", name, f"{{ {element} }}"],
                       capture_output=True, text=True, timeout=15)
    return runcmd.run(["nft", "add", "element", "inet", "arx", name, f"{{ {element}{timeout} }}"],
                          capture_output=True, text=True, timeout=15)


def _untouchable_inside(rv: dict, min_seen: int = 1) -> tuple[str | None, str | None]:
    """(la IP intocable que toca este bloqueo, por qué) o (None, None)."""
    if rv.get("tool") == "nft_net":
        try:
            net = _net_of(rv)
        except ValueError:
            return None, None
        for ip in sorted(selfnet.raw()):
            if ipaddress.ip_address(ip) in net and (why := selfnet.untouchable(ip, min_seen)):
                return ip, why
        return None, None
    ip = rv.get("ip")
    why = selfnet.untouchable(ip, min_seen) if ip else None
    return (str(ip), why) if why else (None, None)


def _never_lift(b: dict) -> bool:
    """Un corte de C2, el origen de una intrusión o un bloqueo permanente: nunca se levantan solos (verificación
    S-N4/O-N4). Un C2 comparte a menudo IP anycast con un destino de Arx (Cloudflare, donde está también el Worker de la
    red de Arx); un DNS controlado podría hacerlo coincidir a propósito. Verificación final C: el permanente se dejaba en
    suspenso solo, y quien controlara la resolución de un nombre configurado (un repositorio de terceros, un webhook)
    sacaba del kernel su propio bloqueo permanente. Se avisa y decide una persona."""
    rv = b.get("revert") if isinstance(b.get("revert"), dict) else {}
    act = actuators.of(rv)
    return (act is not None and act.never_lifts) or bool(b.get("origin_of")) or str(b.get("group") or "").startswith("intrusion:") \
        or b.get("decision") == "permanent"


def lift_untouchable(now=None) -> list[dict]:
    """Revisión S8: lo intocable solo se comprobaba al bloquear. Un bloqueo que ya estaba sobre una IP que ahora resuelve
    a un destino de Arx (el proveedor de IA cambió de dirección, un espejo nuevo) seguía cortando, renovado.

    Verificación S-N4/O-N4: solo cuenta una IP que ha salido en al menos dos resoluciones; un corte de C2, el origen de
    una intrusión o un bloqueo permanente no se levantan nunca solos (_never_lift: se avisa, una vez al día). El aviso es
    medio y nombra el destino de Arx y la IP compartida."""
    now = now or _base._now()
    blocks = blocking._load_blocks()
    hits = []
    for b in blocks:
        rv = b.get("revert") if isinstance(b.get("revert"), dict) else {}
        if not ((act := actuators.of(rv)) is not None and act.liftable):
            continue
        ip, why = _untouchable_inside(rv, min_seen=2)
        if why:
            hits.append((b, ip, why))
    if not hits:
        return []
    lifted, notices = [], []
    with config.locked():
        blocks = blocking._load_blocks()
        for b, ip, why in hits:
            cur = next((x for x in blocks if x.get("fp") == b.get("fp") and x.get("revert") == b.get("revert")), None)
            if cur is None:
                continue
            if _never_lift(cur):
                if cur.get("shared_notice") != _base._iso(now)[:10]:
                    cur["shared_notice"] = _base._iso(now)[:10]   # un aviso al día, no uno por barrido
                    notices.append(("kept", cur, ip, why))
                continue
            if _base._is_linux_root() and actuators._apply_revert(cur.get("revert")) is None:
                continue   # no se pudo quitar del kernel: sigue y se reintenta en el barrido siguiente
            blocks.remove(cur)
            lifted.append(cur)
            notices.append(("lifted", cur, ip, why))
        if notices:
            blocking._save_blocks(blocks)
    for what, b, ip, why in notices:
        ip, why = str(ip or ""), str(why or "")
        if what == "lifted":
            text = tr("block lifted: {ip} is also {why}", ip=ip, why=why)
        else:
            text = tr("kept, decide yourself: the blocked address {ip} is also {why} (a shared address: anycast, a CDN)",
                      ip=ip, why=why)
        _base.record({"kind": "block_untouchable", "sev": "med", "detail": b.get("detail"), "what": what, "result": text,
                "reverted": b.get("revert") if what == "lifted" else None})
    return lifted


def renew_native(now=None) -> int:
    """03-H5: renueva en el kernel el plazo largo de lo que sigue «sin plazo» para Arx (lo que espera, se mantiene o es
    permanente), cuando ha pasado RENEW_AFTER_MIN desde la última vez; y lo que una versión anterior dejó SIN timeout
    pasa a tenerlo. Lo que falta del kernel no se toca aquí: lo repone (y lo dice) restore_kernel_blocks. Devuelve
    cuántos se renovaron."""
    if not (_base._is_linux_root() and _nft_available()):
        return 0
    now = now or _base._now()

    def due(b: dict) -> bool:
        rv = b.get("revert") if isinstance(b.get("revert"), dict) else {}
        if b.get("expires_at") is not None or not ((act := actuators.of(rv)) is not None and act.renewable) \
                or b.get("intent"):
            return False
        until = _base._parse_dt(b.get("native_until"))
        return until is None or until - now <= timedelta(minutes=_base.LONG_NATIVE_MIN - _base.RENEW_AFTER_MIN)

    todo = [b for b in blocking._load_blocks() if due(b)]
    if not todo:
        return 0
    # 04-M1/M2: una lectura de la tabla y las renovaciones FUERA del cerrojo de estado (eran un `nft get` y un `nft -f`
    # por bloqueo con el cerrojo tomado); después, dentro y releyendo, solo se anota lo renovado que siga ahí
    failed, done = [], {}
    mono = time.monotonic()
    view = _NftView()
    for b in todo:
        try:
            name, element = _element_of(b["revert"])
        except (KeyError, ValueError):
            continue
        key = f"{name} {element}"
        st = _renew_fail.get(key)
        if st and mono < st["next"]:
            continue   # revisión O7: tras un fallo, se espera cada vez más antes de reintentar
        if not view.has(name, element):
            continue
        if _nft_replace(name, element, _native_timeout(None)).returncode == 0:
            done[(b.get("fp"), repr(b.get("revert")))] = True
            _renew_fail.pop(key, None)
            continue
        n = (st or {}).get("n", 0) + 1
        _renew_fail[key] = {"n": n, "next": mono + min(RENEW_RETRY_MAX_S, RENEW_RETRY_S * 2 ** (n - 1))}
        if n == RENEW_ALERT_AFTER:
            failed.append(b)
    renewed = 0
    if done:
        with config.locked():
            blocks = blocking._load_blocks()
            for b in blocks:
                if (b.get("fp"), repr(b.get("revert"))) in done and due(b):
                    b["native_until"] = _base._iso(now + timedelta(minutes=_base.LONG_NATIVE_MIN))
                    b["nat_o"] = blocking._obs_for(now + timedelta(minutes=_base.LONG_NATIVE_MIN))
                    renewed += 1
            if renewed:
                blocking._save_blocks(blocks)
    for b in failed:
        _base.record({"kind": "renew_failed", "sev": "high", "detail": b.get("detail"), "reverted": b.get("revert"),
                "result": tr("Arx could not renew this block in the firewall {n} times in a row: if it is not fixed "
                             "before {until} UTC, the kernel will drop it", n=RENEW_ALERT_AFTER,
                             until=str(b.get("native_until") or "?")[:16])})
    return renewed


# Revisión O7: reintentos de renovación con espera creciente, y aviso tras RENEW_ALERT_AFTER fallos seguidos
RENEW_RETRY_S, RENEW_RETRY_MAX_S, RENEW_ALERT_AFTER = 60.0, 6 * 3600.0, 3
_renew_fail: dict[str, dict] = {}


def _ip_blocked_until(ip: str, now=None, tools=("nft_ip", "ufw_ip")):
    """Hasta cuándo está ya bloqueada esta IP según el registro: None (no lo está), «forever» (sin plazo) o la fecha.
    `tools`: qué cuenta como bloqueada (a un escaneo le vale también su set de conexiones nuevas; a la fuerza bruta,
    solo el bloqueo pleno)."""
    now = now or _base._now()
    best = None
    for b in blocking._blocks_for_reading():   # M2: la lectura de esta decisión
        rv = b.get("revert") if isinstance(b.get("revert"), dict) else {}
        if rv.get("tool") not in tools or str(rv.get("ip")) != str(ip):
            continue
        exp = _base._parse_dt(b.get("expires_at"))
        if exp is None:
            return "forever"
        if exp > now and (best is None or exp > best):
            best = exp
    return best


def _already_blocked(ip: str, ttl_min: int | None, tools=("nft_ip", "ufw_ip"), now=None):
    """07-#7: el bloqueo vigente que ya cubre esta petición: «forever», la fecha en que vence, o None si hay que
    bloquear. Una petición con plazo nunca acorta ni alarga un bloqueo vigente: es el mismo ataque visto otra vez (la
    huella de la fuerza bruta cambia con el número de fallos), y si vuelve cuando el bloqueo vence, la escalera sube
    entonces. Solo una petición sin plazo (el origen de una intrusión confirmada) sustituye a uno con plazo."""
    cur = _ip_blocked_until(ip, now or decide._decision_now(), tools=tools)
    if cur is None or (cur != "forever" and not ttl_min):
        return None
    return cur


# ── una lectura de la tabla de Arx por pasada (revisión 0.1.2, 04-M1) ────────────────────────────────────────────
# restore_kernel_blocks y renew_native lanzaban un `nft get element` (un proceso) por bloqueo: con 200 bloqueos, ~1 s
# de CPU cada vez que la generación de nf_tables cambia (cada transacción, la nuestra también) y cada 5 min; bajo un
# ataque continuo, hasta un 3 %. Ahora una sola lectura (`nft -j list table inet arx`) por pasada y la comparación en
# Python. Los elementos se comparan en su forma canónica (la que da `_element_of`): IPv6 comprimida, «ip . puerto»,
# redes como prefijo y la red de un solo host como dirección (así la imprime nft en un set de intervalos). Sin JSON
# (un nft sin libjansson) o si la lectura falla, se pregunta elemento a elemento como antes.
def _nft_canon(v) -> str | None:
    """La forma canónica de un elemento de la salida JSON de nft (o de un texto de `_element_of`); None si no se sabe."""
    if isinstance(v, dict):
        if "elem" in v:
            e = v["elem"]
            return _nft_canon(e.get("val") if isinstance(e, dict) and "val" in e else e)
        if "val" in v:
            return _nft_canon(v["val"])
        if isinstance(v.get("concat"), list):
            parts = [_nft_canon(x) for x in v["concat"]]
            return None if any(p is None for p in parts) else " . ".join(parts)
        if isinstance(v.get("prefix"), dict):
            try:
                return _nft_canon(str(ipaddress.ip_network(f"{v['prefix']['addr']}/{v['prefix']['len']}",
                                                           strict=False)))
            except (KeyError, ValueError):
                return None
        return None
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        return str(v)
    if not isinstance(v, str):
        return None
    if " . " in v:
        parts = [_nft_canon(x.strip()) for x in v.split(" . ")]
        return None if any(p is None for p in parts) else " . ".join(parts)
    try:
        if "/" in v:
            net = ipaddress.ip_network(v, strict=False)
            return str(net.network_address) if net.prefixlen == net.max_prefixlen else str(net)
        return str(ipaddress.ip_address(v))
    except ValueError:
        return v.strip() or None


# Revisión independiente (I): `nft -j list table inet arx` volcaba TODOS los sets, también los medidores dinámicos del
# freno de inundaciones que el kernel llena con la IP de origen de cada SYN (falsificable): 65.000 SYN falsos eran
# 0,5-1 s de CPU, 122-244 MiB de memoria y 11,8 MiB de JSON por comprobación. Ahora se lee por netlink (nftnl, como el
# escaneo) SOLO cada set que hace falta, y nunca uno que llene un tercero. Los sets de redes (intervalos, que netlink da
# como pares de extremos) por `nft -j list set` de ese set solo (lo llena únicamente Arx). Sin netlink, elemento a
# elemento como antes de 04-M1.
_KEY_SHAPES = {
    **{f"{base}4": ("ip4",) for base in ("block_ipv", "scan_block", "tarpit", "ctr_iso")},
    **{f"{base}6": ("ip6",) for base in ("block_ipv", "scan_block", "tarpit", "ctr_iso")},
    "c2_out4": ("ip4", "port"), "c2_out6": ("ip6", "port"), "block_tcp": ("port",), "block_udp": ("port",),
}
_WIDTH = {"ip4": 4, "ip6": 16, "port": 2}


def _decode_key(name: str, key: bytes) -> str | None:
    """La forma canónica de la clave de un elemento de un set de Arx, según cómo se define ese set."""
    from arx.modules import nftnl
    shape = _KEY_SHAPES.get(name)
    if shape is None or not isinstance(key, bytes):
        return None
    widths = tuple(_WIDTH[t] for t in shape)
    if len(shape) == 1:
        w = widths[0]
        fields = [key[:w]] if len(key) in (w, (w + 3) & ~3) else None
    else:
        fields = nftnl._fields(key, widths)
    if not fields:
        return None
    out = []
    for t, f in zip(shape, fields):
        if t == "ip4":
            out.append(str(ipaddress.IPv4Address(f)))
        elif t == "ip6":
            out.append(str(ipaddress.IPv6Address(f)))
        else:
            out.append(str(struct.unpack("!H", f[:2])[0]))
    return " . ".join(out)


class _NftView:
    """Lo que hay en los sets de Arx que se preguntan, leído una vez por set y por pasada (04-M1, revisión I)."""

    def __init__(self):
        self._sets: dict[str, set[str] | None] = {}

    def _read(self, name: str) -> set[str] | None:
        from arx.modules import nftnl
        if name in _KEY_SHAPES:
            els = nftnl.set_elements(name)
            if els is nftnl.ABSENT:
                return set()
            if els is None:
                return None
            vals = set()
            for e in els:
                v = _decode_key(name, e.get("key"))
                if v is None:
                    return None   # una clave que no es lo esperado: se pregunta elemento a elemento
                vals.add(v)
            return vals
        if name.startswith("block_net"):
            return _json_set(name)
        return None

    def state(self, name: str, element: str) -> bool | None:
        """True / False, o None si no se puede saber (revisión N7: netlink falló y `nft get` tampoco contestó)."""
        if name not in self._sets:
            self._sets[name] = self._read(name)
        got = self._sets[name]
        if got is None:
            return _nft_has(name, element)
        return _nft_canon(element) in got

    def has(self, name: str, element: str) -> bool:
        """Para reponer: sin saberlo, se da por presente (no se anuncia un firewall vaciado sin pruebas)."""
        got = self.state(name, element)
        return True if got is None else got


def _nft_has(name: str, element: str) -> bool | None:
    """Si el elemento está, por `nft get`: True / False, o None si no se puede saber (revisión N7)."""
    try:
        r = runcmd.run(["nft", "get", "element", "inet", "arx", name, f"{{ {element} }}"],
                           capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if r.returncode == 0:
        return True
    err = (r.stderr or "").strip()
    # «No such file or directory» es que no está; otro error (ocupado, sin permiso, sin la tabla a medias) no dice nada
    return False if not err or re.search(r"No such file|does not exist|not found", err, re.I) else None


def _json_set(name: str) -> set[str] | None:
    """Los elementos de UN set de Arx por `nft -j list set` (solo para los de intervalos); set() si no existe."""
    try:
        r = runcmd.run(["nft", "-j", "list", "set", "inet", "arx", name], capture_output=True, text=True,
                           timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if r.returncode != 0:
        return set() if re.search(r"No such file|does not exist", r.stderr or "") else None
    try:
        data = json.loads(r.stdout)
    except ValueError:
        return None
    for item in (data.get("nftables") or []) if isinstance(data, dict) else []:
        st = item.get("set") if isinstance(item, dict) else None
        if isinstance(st, dict) and st.get("name") == name:
            return {c for e in st.get("elem") or [] if (c := _nft_canon(e)) is not None}
    return None


_kernel_verified: dict = {"gen": None, "sig": None, "at": 0.0, "epoch": None}  # M5.3: la última vez que todo estaba


def _confined_cgroups(confines: list[dict]) -> list:
    """(ruta, inodo) del cgroup de cada confinado (None si no existe ahora): cambia si el servicio se reinicia."""
    out = []
    for b in confines:
        rv = b["revert"]
        paths = [str(e.get("path", "")) for e in (rv.get("units") or []) + (rv.get("scopes") or [])]
        paths += [f"system.slice/system-{e['template']}.slice" for e in rv.get("templates") or []
                  if isinstance(e, dict) and e.get("template")]
        from arx.modules import selfprotect
        for path in paths:
            try:
                out.append((path, selfprotect._cg_stat(f"{selfprotect.CGROUP_ROOT}/{path}").st_ino))
            except OSError:
                out.append((path, None))
    return sorted(out, key=repr)


def own_change(run):
    """Corre `run` (una transacción de Arx que no toca nada de lo que repone `restore_kernel_blocks`: la cadena de DNS
    por servicio) sin que obligue a preguntar otra vez a nft por cada bloqueo. Si todo estaba en su sitio justo antes y
    la generación subió solo en una, la nuestra, sigue en su sitio; si se coló otra transacción, la próxima comprobación
    pregunta como siempre. Piloto B, u24: un servicio nuevo por minuto (un temporizador) cargaba su regla de DNS, y con
    tres confinamientos eran 3 `nft get` y un `nft -t list` por minuto, 0,35 % de un núcleo. Devuelve lo que `run`."""
    g0, v = _ruleset_generation(), _kernel_verified
    r = run()
    if g0 is not None and v["gen"] == g0 and getattr(r, "returncode", 1) == 0 and \
            _ruleset_generation() == ((g0 + 1) & 0xFFFFFFFF or 1):  # el kernel salta el 0 al dar la vuelta
        v["gen"] = (g0 + 1) & 0xFFFFFFFF or 1
    return r


def restore_kernel_blocks(now=None) -> dict | None:
    """Repone la contención que ya no está en el kernel: un reinicio o `systemctl restart nftables`
    (su configuración empieza con `flush ruleset`) la borran sin avisar, y seguir diciendo
    "contenido" sería falso. Devuelve un hallazgo para que el dueño lo sepa, o None.

    Se comprueba elemento a elemento: lo que sigue ahí no se toca, porque re-añadirlo en cada
    barrido alargaría lo que debe expirar.
    """
    if not (_base._is_linux_root() and _nft_available()):
        return None
    # revisión N5: el arranque temprano (arx service restore, antes de la red) repone sin haber pasado por la vuelta del
    # guardián: primero, los plazos reanclados al tiempo observado (tras días apagada, la pared diría «vencido»)
    if blocking._clock_noted[0] is None or time.monotonic() - blocking._clock_noted[0] > 10:
        try:
            blocking.note_clock()
        except Exception as _err:  # noqa: BLE001 - reponer no depende de esto
            vitals.swallowed("response.restore_kernel_blocks", _err)
            pass
    now = now or _base._now()
    blocking.ensure_permanent(now)
    blocking.upgrade_blocks(now)
    renew_native(now)   # 03-H5: lo que sigue sin plazo para Arx, renovado en el kernel antes de que caduque allí
    try:
        selfnet.destinations()   # 03-H2: los destinos de Arx, resueltos al arrancar y cada hora (en segundo plano)
        lift_untouchable(now)    # revisión S8: lo que se bloqueó antes de saber que Arx lo necesita
    except Exception as _err:  # noqa: BLE001
        vitals.swallowed("response.restore_kernel_blocks", _err)
        pass
    # 03-H8: lo que aún es una intención no se repone (si la acción falla, quedaría en el kernel sin registro): la
    # decide quien la anotó o, si murió, reconcile_intents
    blocks = [b for b in blocking._load_blocks() if isinstance(b, dict) and not b.get("intent")]
    confines = [b for b in blocks if isinstance(b.get("revert"), dict) and b["revert"].get("tool") == "confine"]
    # lo que caduca y aún no caducó, y lo que espera una decisión sin plazo (el C2 y el origen de una intrusión): un
    # reinicio no puede devolverle su canal al atacante
    active = []
    for b in blocks:
        act = actuators.of(b.get("revert"))
        if act is None or not act.self_expiring:
            continue
        if not act.renewable:
            # la marca de una inundación la gobierna el kernel: cae FLAG_MIN después de que PARE (su set es dinámico y
            # cada exceso la renueva), y el registro de Arx solo guarda un máximo. Que ya no esté significa que paró:
            # reponerla volvería a estrangular a quien ya no hace nada, con un aviso falso de firewall vaciado (B104)
            continue
        exp = _base._parse_dt(b.get("expires_at"))
        # B104: lo que está a punto de caducar no se repone ni cuenta como «falta»: el kernel pudo soltarlo ya (su plazo
        # iba a la par en versiones anteriores) y Arx lo expira en el próximo paso; reponerlo sería alargarlo
        if (exp and (exp - now).total_seconds() > _base.KERNEL_GRACE_S) or (exp is None and b.get("decision") in _base.BLOCK_DECISIONS):
            active.append((b, exp))
    # M5.3: un bloqueo solo sale del kernel por una transacción de nftables (un flush, un `delete element`), y cada
    # transacción sube la generación. Con la misma generación y los mismos bloqueos que la última vez que todo
    # estaba en su sitio, no hay nada que preguntar (0,12 % de un núcleo en u24: un `nft get` por bloqueo y
    # barrido). Cada STRUCTURE_EVERY_S se pregunta igual. Solo dentro del barrido: fuera, siempre se mira.
    # …y el cgroup de cada confinado: un servicio que se reinicia estrena cgroup (otro id) sin tocar nftables, y su
    # confinamiento hay que ponerlo otra vez AHORA, no dentro de 5 minutos
    from arx.modules import sweepcache
    sig = hashlib.blake2b(repr((sorted((str(b.get("fp")), str(b.get("revert")), str(b.get("expires_at")))
                                       for b in [*confines, *(b for b, _ in active)]),
                                _confined_cgroups(confines))).encode(), digest_size=8).hexdigest()
    gen, mono, v = (_ruleset_generation() if sweepcache.in_sweep() else None), time.monotonic(), _kernel_verified
    if gen is not None and v["gen"] == gen and v["sig"] == sig and mono - v["at"] < STRUCTURE_EVERY_S:
        return None
    report = {"failed": 0}
    if confines:
        try:   # revisión de T4 (M1): un error al reponer los confinamientos no deja fuera los bloqueos
            if not confinement._nft_setup_confine():
                report["failed"] += 1
            elif (n := confinement._restore_confinements(report)):
                _base.record({"kind": "confinement_restored", "detail": tr("{n} confinement(s) put back", n=n)})
        except Exception as _err:  # noqa: BLE001
            vitals.swallowed("response.restore_kernel_blocks", _err)
            report["failed"] += 1
    if not active:
        if gen is not None and not report["failed"]:
            _kernel_verified.update(gen=_ruleset_generation(), sig=sig, at=mono)
        v["epoch"] = _tracking["epoch"]   # B104: la tabla que haya ahora es la que se conoce (revisión de corrección)
        return None
    epoch = _tracking["epoch"]
    if not _nft_setup():
        return None
    # B104: la tabla de Arx no existía (la acaba de crear `_nft_setup`, aquí o en otro camino desde la última vez que se
    # miró, o es la primera mirada desde que Arx arrancó): un reinicio o un flush del firewall entero. Si seguía en pie
    # y faltan elementos con tiempo por delante, no fue un reinicio
    flushed = _tracking["epoch"] != epoch or v.get("epoch") != _tracking["epoch"]
    v["epoch"] = _tracking["epoch"]
    tools = {b["revert"].get("tool") for b, _exp in active}
    for act in actuators.REGISTRY.values():   # en el orden del registro: la red, después el escaneo
        if act.setup is not None and act.tool in tools:
            try:
                act.setup()
            except Exception as _err:  # noqa: BLE001 - sin su set, sus bloqueos no se reponen y se cuentan abajo
                vitals.swallowed("response.restore_kernel_blocks", _err)
    missing, restored, broken = 0, 0, 0
    view = _NftView()   # 04-M1: una lectura de la tabla para todos, no un `nft get` por bloqueo
    for b, exp in active:
        # bloqueo a bloqueo (revisión de T4, M1): un error con uno no deja a los demás fuera del kernel
        try:
            try:
                name, element = _element_of(b["revert"])
            except ValueError:
                continue
            if view.has(name, element):
                continue
            # Bajo el MISMO cerrojo que «deshacer» y releyendo el registro: si una persona lo levantó entre la lectura de
            # arriba y aquí (otro proceso: la CLI, Telegram, la consola), no se repone ni se anuncia un firewall vaciado
            # (lab de red, u24: el C2 que el operador acababa de soltar volvía a la lista con un aviso alto falso)
            with config.locked():
                if not any(x.get("fp") == b.get("fp") and x.get("revert") == b.get("revert") for x in blocking._load_blocks()):
                    continue
                if _nft_has(name, element) is not False:   # sin saberlo, no se anuncia que desapareció
                    continue
                # 03-H5: lo que espera una decisión lleva el plazo largo en el kernel; si se fue porque ese plazo venció
                # (Arx estuvo parado más de una semana), faltar es lo esperado: se repone sin anunciar un firewall vaciado
                until = _base._parse_dt(b.get("native_until")) if exp is None else None
                expected = until is not None and until <= now + timedelta(seconds=_base.KERNEL_GRACE_S)
                missing += not expected
                timeout = _native_timeout(max(1, int((exp - now).total_seconds() // 60) + 1)) if exp else \
                    _native_timeout(None)
                try:
                    r = actuators.of(b["revert"]).reapply(b["revert"], timeout)
                except (OSError, subprocess.TimeoutExpired):
                    continue
                restored += r.returncode == 0 and not expected
                if r.returncode == 0 and exp is None:
                    fresh = blocking._load_blocks()
                    for x in fresh:
                        if x.get("fp") == b.get("fp") and x.get("revert") == b.get("revert"):
                            x["native_until"] = _base._iso(now + timedelta(minutes=_base.LONG_NATIVE_MIN))
                            x["nat_o"] = blocking._obs_for(now + timedelta(minutes=_base.LONG_NATIVE_MIN))
                    blocking._save_blocks(fresh)
        except Exception as _err:  # noqa: BLE001 - se cuenta, se dice abajo y el barrido siguiente lo reintenta
            vitals.swallowed("response.restore_kernel_blocks", _err)
            broken += 1
    if gen is not None and restored == missing and not report["failed"] and not broken:   # todo en su sitio
        _kernel_verified.update(gen=_ruleset_generation(), sig=sig, at=mono)
    if broken:   # además de lo que faltaba (si faltaba algo): lo que no se pudo comprobar ni reponer
        found = _restore_found(flushed, restored, missing) if missing else None
        note = tr("{n} block(s) could not be checked or put back in the kernel: an error inside Arx (counted in arx "
                  "doctor)", n=broken)
        if found is None:
            return {"sev": "high", "kind": "firewall_reset", "fp_key": f"firewall_reset|sin reponer: {broken}",
                    "detail": note, "why": tr("the others were put back; the next sweep tries these again")}
        return {**found, "detail": f"{found['detail']} · {note}"}
    if not missing:
        return None
    return _restore_found(flushed, restored, missing)


def _restore_found(flushed: bool, restored: int, missing: int) -> dict:
    """El hallazgo de lo que faltaba en el kernel: un firewall vaciado (reinicio o flush) o elementos que se fueron."""
    if flushed:
        from arx.modules import tablewatch
        unit = tablewatch.cause()
        if unit:   # lo recargó el servicio del firewall del host: ni un reinicio ni alguien
            return {"sev": "info", "kind": "firewall_reset", "fp_key": f"firewall_reset|{unit}: {restored} de {missing}",
                    "detail": tr("{unit} reloaded the host firewall, which empties every table: {restored} of {missing} blocks "
                                 "put back", unit=unit, restored=restored, missing=missing),
                    "why": tr("reloading the host firewall empties every table, also Arx's: nothing to do")}
        return {"sev": "high", "kind": "firewall_reset",
                "fp_key": f"firewall_reset|el firewall se vació (reinicio o flush): {restored} de {missing} bloqueos repuestos",
                "detail": tr("the firewall was emptied (reboot or flush): {restored} of {missing} "
                             "blocks put back", restored=restored, missing=missing),
                "why": tr("a reboot explains it; if you did not reboot, someone with root deleted "
                          "Arx's rules")}
    # B104: la tabla seguía ahí y faltaban elementos con tiempo por delante: no es un reinicio
    return {"sev": "high", "kind": "firewall_reset",
            "fp_key": f"firewall_reset|faltaban bloqueos en el kernel con la tabla de Arx en pie: {restored} de {missing} repuestos",
            "detail": tr("{missing} block(s) were missing from the kernel while Arx's table was still there: {restored} "
                         "put back", restored=restored, missing=missing),
            "why": tr("not a reboot: someone with root deleted elements of Arx's sets, or nftables dropped them")}


def _nft_chain(listing: str, name: str) -> str:
    """Cuerpo de una cadena en la salida de `nft list table`."""
    m = re.search(rf"chain {name} \{{(.*?)\n\s*\}}", listing, re.S)
    return m.group(1) if m else ""


def _table_listing() -> str | None:
    """`nft -t list table inet arx`: la estructura (sets, cadenas, reglas) sin elementos, que nadie de aquí lee y que
    en los sets de cgroup cuestan CPU por elemento (piloto A: 2,3 s con ellos, 0,07 s sin ellos). «» si no existe,
    None si nft no contesta. Dentro de un barrido se lee una vez; en una acción, siempre de nuevo."""
    from arx.modules import sweepcache

    def read() -> str | None:
        try:
            r = runcmd.run(["nft", "-t", "list", "table", "inet", "arx"], capture_output=True, text=True,
                               timeout=15)
        except (OSError, subprocess.TimeoutExpired):
            return None
        return (r.stdout or "") if r.returncode == 0 else ""

    def by_generation() -> str | None:
        # En un barrido, lo listado vale mientras la generación de nf_tables sea la misma (toda transacción la sube:
        # una regla, un set o un elemento que alguien añade o quita), 5 min como mucho. La generación se lee ANTES de
        # listar: un cambio entre las dos cosas deja guardada una generación vieja y obliga a listar en el siguiente.
        if not sweepcache.in_sweep():
            return read()
        gen, now, c = _ruleset_generation(), time.monotonic(), _struct_cache
        if gen is not None and c["text"] and c["gen"] == gen and now - c["at"] < STRUCTURE_GEN_MAX_S:
            return c["text"]
        text = read()
        c.update(gen=gen if text else None, at=now, text=text if gen is not None else None)
        return text

    return sweepcache.memo(("nft", "-t", "list", "table", "inet", "arx"), by_generation)


# La generación de nf_tables (NFT_MSG_GETGEN → NFT_MSG_NEWGEN, atributo NFTA_GEN_ID): sube con cada transacción. Por
# netlink, sin proceso. Con ella, la estructura de la tabla no se lista en cada barrido (0,09 s en u24: nft resuelve
# cada cgroup de las reglas recorriendo /sys/fs/cgroup; rc10, piloto A).
_NFT_MSG_NEWGEN, _NFT_MSG_GETGEN, _NFTA_GEN_ID = 15, 16, 1
_struct_cache: dict = {"gen": None, "at": 0.0, "text": None}


def _parse_generation(reply: bytes) -> int | None:
    if len(reply) < 20 or struct.unpack("=IHHII", reply[:16])[1] != (_NFNL_SUBSYS_NFTABLES << 8) | _NFT_MSG_NEWGEN:
        return None
    end, off = min(len(reply), struct.unpack("=I", reply[:4])[0]), 20
    while off + 4 <= end:
        alen, atype = struct.unpack("=HH", reply[off:off + 4])
        if alen < 4:
            return None
        if atype & 0x3FFF == _NFTA_GEN_ID and alen >= 8 and off + 8 <= end:
            return struct.unpack("!I", reply[off + 4:off + 8])[0]
        off += (alen + 3) & ~3
    return None


def _ruleset_generation() -> int | None:
    """La generación actual de nf_tables, o None si el kernel no contesta como se espera (entonces se lista siempre)."""
    request = struct.pack("=IHHII", 20, (_NFNL_SUBSYS_NFTABLES << 8) | _NFT_MSG_GETGEN, _NLM_F_REQUEST, 1, 0) + \
        struct.pack("=BBH", 0, 0, 0)
    try:
        with socket.socket(_AF_NETLINK, socket.SOCK_RAW, _NETLINK_NETFILTER) as sock:
            sock.settimeout(2)
            sock.bind((0, 0))
            sock.send(request)
            return _parse_generation(sock.recv(65536))
    except (OSError, ValueError, struct.error):
        return None


# ── M2: los sets de bloqueo de antes, sin techo de elementos, pasan a tenerlo ────────────────────────────────
# nftables no cambia el `size` de un set que ya existe, y un set al que apuntan reglas no se puede borrar. En UNA
# transacción (`nft -f`, todo o nada: no hay un instante sin bloqueos ni sin reglas): se quitan las reglas que lo
# nombran, se borra el set, se crea con su techo y con todos sus elementos (con el tiempo que le quedaba a cada uno), y
# las reglas vuelven a su sitio exacto de cada cadena. Si nft la rechaza, no cambia nada y se vuelve a intentar en el
# siguiente montaje. Lo que un instante antes alguien metiera en el set y se quedara fuera lo repone el barrido
# (restore_kernel_blocks, desde el registro).
_BLOCK_SETS = {"block_ipv4": "ipv4_addr", "block_ipv6": "ipv6_addr"}
MIGRATE_RETRY_S = 3600.0
MIGRATE_LOCK_S = 3.0      # V3: lo que la migración espera al cerrojo del estado
MIGRATE_DEFER_S = 60.0    # …y si estaba ocupado, cuándo lo vuelve a intentar (el barrido siguiente)
_migration = {"tried": float("-inf"), "done_at": float("-inf")}
_MIGRATE_CHUNK = 500
_DUR_RE = re.compile(r"(\d+)(ms|d|h|m|s)")


def _set_body(listing: str, name: str) -> str | None:
    m = re.search(rf"\bset {re.escape(name)} \{{(.*?)\n\s*\}}", listing or "", re.S)
    return m.group(1) if m else None


def _needs_size(listing: str) -> list[str]:
    """Los sets de bloqueo que existen sin techo de elementos."""
    return [n for n in _BLOCK_SETS if (body := _set_body(listing, n)) is not None and not re.search(r"\bsize \d+", body)]


def _seconds(text: str | None) -> int | None:
    """«1h2m3s500ms» → segundos (redondeando hacia arriba lo que no llega a un segundo)."""
    if not text:
        return None
    ms = 0
    for n, unit in _DUR_RE.findall(str(text)):
        ms += int(n) * {"ms": 1, "s": 1000, "m": 60_000, "h": 3_600_000, "d": 86_400_000}[unit]
    return -(-ms // 1000) if ms else None


def _set_elements(name: str) -> list[tuple[str, int | None]] | None:
    """(dirección, segundos que le quedan o None si no caduca) de cada elemento de un set de bloqueo. None si no se pudo
    leer (entonces no se migra: nunca se recrea un set sin saber qué tenía)."""
    try:
        r = runcmd.run(["nft", "-j", "list", "set", "inet", "arx", name], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if r.returncode == 0:
        try:
            data = json.loads(r.stdout)
        except ValueError:
            data = None
        for item in (data.get("nftables") or []) if isinstance(data, dict) else []:
            st = item.get("set") if isinstance(item, dict) else None
            if isinstance(st, dict) and st.get("name") == name:
                out = []
                for e in st.get("elem") or []:
                    if isinstance(e, str):
                        out.append((e, None))
                    elif isinstance(e, dict) and isinstance(e.get("elem"), dict):
                        el = e["elem"]
                        left = el.get("expires", el.get("timeout"))
                        out.append((str(el.get("val")), int(left) if isinstance(left, (int, float)) else None))
                    else:
                        return None
                return out
    try:   # un nft sin JSON: el texto
        r = runcmd.run(["nft", "list", "set", "inet", "arx", name], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if r.returncode != 0:
        return None
    m = re.search(r"elements = \{(.*?)\}", r.stdout or "", re.S)
    out = []
    for part in (m.group(1).split(",") if m else []):
        words = part.split()
        if not words:
            continue
        opts = dict(zip(words[1::2], words[2::2]))
        left = _seconds(opts.get("expires")) or _seconds(opts.get("timeout"))
        out.append((words[0], left))
    return out


def _rules_naming(listing: str, names) -> dict[str, list[tuple[int, str, bool]]]:
    """Por cadena, todas sus reglas en orden como (handle, texto, ¿nombra alguno de estos sets?)."""
    out: dict[str, list] = {}
    for m in re.finditer(r"\bchain (\S+) \{(.*?)\n\s*\}", listing or "", re.S):
        rules = []
        for line in textlines(m.group(2)):
            h = re.search(r"\s# handle (\d+)\s*$", line)
            text = line[:h.start()].strip() if h else ""
            if not h or not text or text.startswith(("type ", "policy ")):
                continue
            rules.append((int(h.group(1)), text, any(re.search(rf"@{re.escape(n)}\b", text) for n in names)))
        out[m.group(1)] = rules
    return out


def _registry_elements(name: str, now=None) -> dict[str, int | None]:
    """R4: lo que el registro de Arx (bloqueos vigentes e intenciones aún sin registrar) tiene en este set, con lo que
    le queda: la migración lo incluye, así que nada de lo que se añadía a la vez se pierde."""
    now = now or _base._now()
    out: dict[str, int | None] = {}
    for b in list(blocking._load_blocks()) + list(intents._load_intents()):
        rv = b.get("revert") if isinstance(b, dict) and isinstance(b.get("revert"), dict) else None
        if rv is None or intents._tool_of(rv) not in ("nft_ip",):
            continue
        try:
            set_name, elem = _element_of(rv)
        except ValueError:
            continue
        if set_name != name:
            continue
        exp = _base._parse_dt(b.get("native_until") or b.get("expires_at"))
        left = None if exp is None else int((exp - now).total_seconds()) + 60 * _base.NATIVE_MARGIN_MIN
        if left is None or left > 0:
            out[elem] = left if left is None or elem not in out or out[elem] is None else max(left, out[elem])
    return out


def _sized(count: int) -> int:
    """R3: el techo del set: el de siempre, o lo que haya con margen (una potencia de dos, al menos el doble): un host
    con más elementos que el techo nunca se queda sin él."""
    return max(_base.NFT_SET_SIZE, 1 << max(0, (2 * count - 1).bit_length()))


def migrate_block_sets(listing: str | None = None) -> bool | None:
    """Recrea con techo los sets de bloqueo que no lo tienen. True si se migró, False si nft lo rechazó o no se pudo
    leer lo que había, None si no hacía falta. Bajo el cerrojo del estado (R4): quien va a añadir un bloqueo anota antes
    su intención con él, y lo anotado entra en la transacción."""
    terse = _table_listing() if listing is None else listing
    todo = _needs_size(terse or "")
    if not todo:
        if terse and _migration_state().exists():   # S3: ya tienen su techo (por la vía que sea): nada que avisar
            try:
                treeops.remove(_migration_state(), missing_ok=False)
            except OSError:
                pass
        return None
    with config.locked(timeout=MIGRATE_LOCK_S):   # V3: espera poco; si está ocupado, en el barrido siguiente
        return _migrate(todo)


def _migrate(todo: list[str]) -> bool:
    try:
        full = runcmd.run(["nft", "-a", "-t", "list", "table", "inet", "arx"], capture_output=True, text=True,
                          timeout=30).stdout or ""
    except (OSError, subprocess.TimeoutExpired):
        return False
    elements = {n: _set_elements(n) for n in todo}
    if any(v is None for v in elements.values()):
        return False
    chains = _rules_naming(full, todo)
    script: list[str] = []
    readd: list[str] = []
    for chain, rules in chains.items():
        anchor, group = None, []
        for handle, text, names in rules + [(None, "", False)]:   # el centinela cierra el último grupo
            if names:
                script.append(f"delete rule inet arx {chain} handle {handle}")
                group.append(text)
                continue
            # las de este grupo vuelven tras `anchor` (o arriba del todo), en orden inverso: así quedan como estaban
            for text_g in reversed(group):
                readd.append(f"add rule inet arx {chain} position {anchor} {text_g}" if anchor is not None
                             else f"insert rule inet arx {chain} {text_g}")
            anchor, group = handle, []
    merged_all: dict[str, dict] = {}
    for n in todo:
        merged = merged_all[n] = {addr: left for addr, left in elements[n] if left is None or left > 0}
        for addr, left in _registry_elements(n).items():   # R4: lo que se estaba añadiendo a la vez
            if addr not in merged or (merged[addr] is not None and (left is None or left > merged[addr])):
                merged[addr] = left
        script.append(f"delete set inet arx {n}")
        script.append(f"add set inet arx {n} {{ type {_BLOCK_SETS[n]}; flags timeout; size {_sized(len(merged))}; }}")
        items = [f"{addr} timeout {left}s" if left else addr for addr, left in merged.items()]
        for i in range(0, len(items), _MIGRATE_CHUNK):
            script.append(f"add element inet arx {n} {{ {', '.join(items[i:i + _MIGRATE_CHUNK])} }}")
    script += readd
    try:
        r = runcmd.run(["nft", "-f", "-"], input="\n".join(script) + "\n", capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as e:
        _migration_failed(str(e))
        return False
    from arx.modules import sweepcache
    sweepcache.forget(("nft",))
    if r.returncode != 0:
        _migration_failed((r.stderr or "").strip())
        return False
    _reconcile_after(todo, merged_all)
    _migration["done_at"] = time.monotonic()
    try:
        treeops.remove(_migration_state(), missing_ok=False)
    except OSError:
        pass
    return True


def _reconcile_after(todo: list[str], merged: dict[str, dict]) -> None:
    """R4: lo que alguien anotó (intención o registro) mientras se preparaba la transacción y llegó a añadir al set
    viejo justo antes de que se cambiara, otra vez al set nuevo, en el acto y sin anunciarlo: quien añade un bloqueo lo
    anota antes de tocar el kernel, así que aquí está. Añadir un elemento que ya está no cambia nada."""
    script = []
    for n in todo:
        extra = [(a, left) for a, left in _registry_elements(n).items() if a not in merged.get(n, {})]
        for i in range(0, len(extra), _MIGRATE_CHUNK):
            items = [f"{a} timeout {left}s" if left else a for a, left in extra[i:i + _MIGRATE_CHUNK]]
            script.append(f"add element inet arx {n} {{ {', '.join(items)} }}")
    if not script:
        return
    try:
        runcmd.run(["nft", "-f", "-"], input="\n".join(script) + "\n", capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as _err:   # lo repone el barrido siguiente desde el registro
        vitals.swallowed("response.migrate_block_sets", _err)


def _migration_state():
    return config.state_dir() / "nft-migration.json"


@serialized("nft_migration")
def _migration_failed(err: str) -> None:
    """R3: un rechazo se dice en `arx status` y en `arx doctor`, con lo que contestó nft (y se reintenta cada hora)."""
    vitals.swallowed("response.migrate_block_sets", RuntimeError(err[:200]))
    prev = config.read_json(_migration_state(), {}) or {}
    try:
        config.write_json(_migration_state(), {"error": err[:400], "at": _base._iso(_base._now()),
                                               "tries": int(prev.get("tries") or 0) + 1})
    except OSError as _err:   # sin sitio para anotarlo, queda en el contador de arx doctor
        vitals.swallowed("response.migrate_block_sets", _err)


def migration_problem() -> dict | None:
    """El último rechazo de la migración de los sets de bloqueo, si sigue sin resolverse: {error, at, tries}."""
    st = config.read_json(_migration_state(), {}) or {}
    return st if isinstance(st, dict) and st.get("error") else None


def _nft_setup() -> bool:
    """Tabla/set/cadena de Arx en nftables, idempotente (ignora 'ya existe').

    Solo mira SU tabla: mirando todo el firewall, la `chain input` de otra tabla (la que trae la
    configuración por defecto de Debian y Ubuntu) parecía la suya y Arx quedaba sin reglas (B22).
    """
    _table_by_netlink()   # ¿es la misma tabla que la última vez?
    ruleset = _table_listing()
    if ruleset is None:
        return False
    if _needs_size(ruleset) and time.monotonic() - _migration["tried"] >= MIGRATE_RETRY_S:
        _migration["tried"] = time.monotonic()   # M2: los de una versión anterior, sin techo (si nft la rechaza, en una hora)
        try:
            migrate_block_sets(ruleset)
        except config.LockTimeout as _err:   # S4/V3: el cerrojo ocupado: el montaje sigue, y se reintenta en el barrido
            _migration["tried"] = time.monotonic() - MIGRATE_RETRY_S + MIGRATE_DEFER_S   # siguiente, no en cada llamada
            vitals.swallowed("response._nft_setup", _err)
        except Exception as _err:  # noqa: BLE001 - la migración nunca deja el montaje a medias
            vitals.swallowed("response._nft_setup", _err)
    elif not _needs_size(ruleset) and "table inet arx" in ruleset and _migration_state().exists():
        migrate_block_sets(ruleset)   # S3: retira el aviso de un rechazo que ya no aplica
    if "table inet arx" not in ruleset:
        # La tabla se recrea AQUÍ, la llame quien la llame: con bloqueos activos, restore_kernel_blocks llega antes que
        # ensure_nft_tracking y la volvía a crear sin que nadie supiera que había desaparecido; los sets del perfil
        # (ok, watched2, seen…) faltaban hasta 5 min (doctor-lab tras files-lab, 0.0.9.1)
        _tracking.update(epoch=_tracking["epoch"] + 1, handle=None)   # la de ahora se conocerá al mirarla
    cmds = setup_cmds(ruleset)
    # El meter de las reglas de antes deja su set (arx_tpp4/6) al quitarlas: mirar «arx_tpp4» en toda la tabla volvía a
    # lanzar `nft -a list chain` en cada montaje en todo host que venía de 0.1.1.1. Se miran las reglas de input, y el
    # set que ya no usa ninguna se quita.
    input_rules = _nft_chain(ruleset, "input")
    stale = []
    if "arx_tpp4" in input_rules or "arx_tpp6" in input_rules:
        cmds += _old_tarpit_rules()
    else:
        stale = [["nft", "delete", "set", "inet", "arx", name] for name in ("arx_tpp4", "arx_tpp6")
                 if f"set {name} " in ruleset]
    ok = _run_nft_cmds(cmds)
    if ok and stale:
        _run_nft_cmds(stale)   # aparte y sin contar: si no se pudiera quitar, el montaje sigue valiendo
    # 0.1.2 · lim-red (L2-6, L2-7; revisión #1 y #13): lo del propio Arx (marca Y cgroup de su servicio) en cabeza, en
    # su propio lote (si este núcleo no lo admite, lo demás ya está puesto)
    ensure_own_exemption(ruleset)
    return ok


def close_open(ip: str, port, uid: int | None = None) -> str | None:
    """Sin nftables no hay cómo impedir un canal nuevo, pero el abierto se cierra en el núcleo (y se comprueba). None si no
    había ninguno o si sigue abierto."""
    from arx.modules import flowwatch
    if not isinstance(port, int):
        return None
    closed, left = flowwatch.cut_peer(ip, port, uid)
    return tr("open channel to {ip}:{port} closed in the kernel ({n} connection(s)); without nftables, nothing keeps it "
              "from being opened again", ip=ip, port=port, n=closed) if closed and not left else None


def setup_cmds(ruleset: str) -> list[list[str]]:
    """Lo que le falta a esa tabla para ser la de Arx: con un listado vacío, entera (`tablestate` la compara con la que hay)."""
    cmds = [] if "table inet arx" in ruleset else [["nft", "add", "table", "inet", "arx"]]
    if "block_tcp" not in ruleset:
        cmds += [["nft", "add", "set", "inet", "arx", "block_tcp",
                  "{", "type", "inet_service;", "flags", "timeout;", "}"],
                 ["nft", "add", "set", "inet", "arx", "block_udp",
                  "{", "type", "inet_service;", "flags", "timeout;", "}"]]
    if "block_ipv4" not in ruleset:   # M2: con techo de elementos (Arx acota además lo suyo: VERIFIED_ACTIVE_MAX)
        cmds += [["nft", "add", "set", "inet", "arx", "block_ipv4",
                  "{", "type", "ipv4_addr;", "flags", "timeout;", "size", f"{_base.NFT_SET_SIZE};", "}"],
                 ["nft", "add", "set", "inet", "arx", "block_ipv6",
                  "{", "type", "ipv6_addr;", "flags", "timeout;", "size", f"{_base.NFT_SET_SIZE};", "}"]]
    # Parejas (origen, puerto) de cada SYN entrante: la PISTA de escaneo la guarda el
    # kernel (incluso contra puertos cerrados, donde no nace socket). La lee
    # sensors.detect_port_scan.
    if "scan4" not in ruleset:
        cmds += [["nft", "add", "set", "inet", "arx", "scan4",
                  "{", "type", "ipv4_addr", ".", "inet_service;", "flags", "timeout;",
                  "timeout", "10m;", "}"],
                 ["nft", "add", "set", "inet", "arx", "scan6",
                  "{", "type", "ipv6_addr", ".", "inet_service;", "flags", "timeout;",
                  "timeout", "10m;", "}"]]
    # Canal de un reverse shell (destino . puerto). Se corta con DROP en ambos sentidos, no
    # con RST ni `ss -K`: al expirar el flujo se reanuda por retransmisión TCP (reversible
    # de verdad) y no depende de que el kernel traiga INET_DIAG_DESTROY.
    if "c2_out4" not in ruleset:
        cmds += [["nft", "add", "set", "inet", "arx", "c2_out4",
                  "{", "type", "ipv4_addr", ".", "inet_service;", "flags", "timeout;", "}"],
                 ["nft", "add", "set", "inet", "arx", "c2_out6",
                  "{", "type", "ipv6_addr", ".", "inet_service;", "flags", "timeout;", "}"]]
    # 0.1.2 · lim-red (L2-6): el corte de un C2 SOLO para la cuenta del actor (cuenta . destino . puerto), cuando ese
    # destino lo comparte otra cuenta o es un destino de Arx. Solo en salida (`meta skuid` no existe en entrada): el
    # paquete que se corta marca su conexión en conntrack con un valor exacto y la entrada tira lo de esa conexión.
    if "c2u_out4" not in ruleset:
        cmds += [["nft", "add", "set", "inet", "arx", "c2u_out4",
                  "{", "typeof", "meta", "skuid", ".", "ip", "daddr", ".", "tcp", "dport;", "flags", "timeout;", "}"],
                 ["nft", "add", "set", "inet", "arx", "c2u_out6",
                  "{", "typeof", "meta", "skuid", ".", "ip6", "daddr", ".", "tcp", "dport;", "flags", "timeout;", "}"]]
    if "c2s_out4" not in ruleset:   # revisión #2: el corte de un contenedor con su red, por su dirección, en FORWARD
        cmds += [["nft", "add", "set", "inet", "arx", "c2s_out4", "{", "type", "ipv4_addr", ".", "ipv4_addr", ".",
                  "inet_service;", "flags", "timeout;", "}"],
                 ["nft", "add", "set", "inet", "arx", "c2s_out6", "{", "type", "ipv6_addr", ".", "ipv6_addr", ".",
                  "inet_service;", "flags", "timeout;", "}"]]
    # revisión #13: la entrada se tira solo si el par sigue cortado (al levantar el corte, una conexión que ya llevaba la
    # marca de conntrack vuelve a recibir); c2u_peer = los pares (dirección . puerto) de los cortes por cuenta vigentes
    if "c2u_peer4" not in ruleset:
        cmds += [["nft", "add", "set", "inet", "arx", "c2u_peer4",
                  "{", "type", "ipv4_addr", ".", "inet_service;", "flags", "timeout;", "}"],
                 ["nft", "add", "set", "inet", "arx", "c2u_peer6",
                  "{", "type", "ipv6_addr", ".", "inet_service;", "flags", "timeout;", "}"]]
    # W2 (0.1.0): un contenedor aislado de la red (sus IP propias, en las dos direcciones, por FORWARD)
    if "ctr_iso4" not in ruleset:
        cmds += [["nft", "add", "set", "inet", "arx", "ctr_iso4",
                  "{", "type", "ipv4_addr;", "flags", "timeout;", "}"],
                 ["nft", "add", "set", "inet", "arx", "ctr_iso6",
                  "{", "type", "ipv6_addr;", "flags", "timeout;", "}"]]
    if "chain input" not in ruleset:
        cmds.append(["nft", "add", "chain", "inet", "arx", "input",
                     "{", "type", "filter", "hook", "input", "priority", "0;",
                     "policy", "accept;", "}"])
    # Un puerto publicado por Docker llega por FORWARD, no por INPUT: sin esto, una IP "bloqueada"
    # seguiría entrando en los contenedores del host.
    if "chain forward" not in ruleset:
        cmds.append(["nft", "add", "chain", "inet", "arx", "forward",
                     "{", "type", "filter", "hook", "forward", "priority", "0;",
                     "policy", "accept;", "}"])
    if "chain output" not in ruleset:
        cmds.append(["nft", "add", "chain", "inet", "arx", "output",
                     "{", "type", "filter", "hook", "output", "priority", "0;",
                     "policy", "accept;", "}"])
    if "@c2_out4" not in ruleset:
        cmds += [["nft", "add", "rule", "inet", "arx", "output", "ip", "daddr", ".", "tcp",
                  "dport", "@c2_out4", "drop"],
                 ["nft", "add", "rule", "inet", "arx", "output", "ip6", "daddr", ".", "tcp",
                  "dport", "@c2_out6", "drop"],
                 ["nft", "add", "rule", "inet", "arx", "input", "ip", "saddr", ".", "tcp",
                  "sport", "@c2_out4", "drop"],
                 ["nft", "add", "rule", "inet", "arx", "input", "ip6", "saddr", ".", "tcp",
                  "sport", "@c2_out6", "drop"]]
    if "@c2s_out4" not in _nft_chain(ruleset, "forward"):
        for fam, n in (("ip", "4"), ("ip6", "6")):
            cmds += [["nft", "add", "rule", "inet", "arx", "forward", fam, "saddr", ".", fam, "daddr", ".", "tcp",
                      "dport", f"@c2s_out{n}", "drop"],
                     ["nft", "add", "rule", "inet", "arx", "forward", fam, "daddr", ".", fam, "saddr", ".", "tcp",
                      "sport", f"@c2s_out{n}", "drop"]]
    if "@c2u_out4" not in ruleset:
        cut = f"0x{identity.C2U_CTMARK:08x}"
        cmds += [["nft", "add", "rule", "inet", "arx", "output", "meta", "skuid", ".", "ip", "daddr", ".", "tcp",
                  "dport", "@c2u_out4", "ct", "mark", "set", cut, "drop"],
                 ["nft", "add", "rule", "inet", "arx", "output", "meta", "skuid", ".", "ip6", "daddr", ".", "tcp",
                  "dport", "@c2u_out6", "ct", "mark", "set", cut, "drop"],
                 ["nft", "add", "rule", "inet", "arx", "input", "ip", "saddr", ".", "tcp", "sport", "@c2u_peer4", "ct",
                  "mark", cut, "drop"],
                 ["nft", "add", "rule", "inet", "arx", "input", "ip6", "saddr", ".", "tcp", "sport", "@c2u_peer6", "ct",
                  "mark", cut, "drop"]]
    # W2 (0.1.0): la reverse shell de un contenedor con red bridge sale por FORWARD, no por OUTPUT: sin esto, el canal
    # «cortado» seguía abierto. Comprobado aparte para que una instalación que ya tenía las de input/output las reciba.
    if "@c2_out4" not in _nft_chain(ruleset, "forward"):
        cmds += [["nft", "add", "rule", "inet", "arx", "forward", "ip", "daddr", ".", "tcp",
                  "dport", "@c2_out4", "drop"],
                 ["nft", "add", "rule", "inet", "arx", "forward", "ip6", "daddr", ".", "tcp",
                  "dport", "@c2_out6", "drop"],
                 ["nft", "add", "rule", "inet", "arx", "forward", "ip", "saddr", ".", "tcp",
                  "sport", "@c2_out4", "drop"],
                 ["nft", "add", "rule", "inet", "arx", "forward", "ip6", "saddr", ".", "tcp",
                  "sport", "@c2_out6", "drop"]]
    if "@ctr_iso4" not in _nft_chain(ruleset, "forward"):
        cmds += [["nft", "add", "rule", "inet", "arx", "forward", "ip", "saddr", "@ctr_iso4", "drop"],
                 ["nft", "add", "rule", "inet", "arx", "forward", "ip", "daddr", "@ctr_iso4", "drop"],
                 ["nft", "add", "rule", "inet", "arx", "forward", "ip6", "saddr", "@ctr_iso6", "drop"],
                 ["nft", "add", "rule", "inet", "arx", "forward", "ip6", "daddr", "@ctr_iso6", "drop"]]
    if "tcp dport @block_tcp" not in ruleset:
        cmds += [["nft", "add", "rule", "inet", "arx", "input", "tcp", "dport",
                  "@block_tcp", "drop"],
                 ["nft", "add", "rule", "inet", "arx", "input", "udp", "dport",
                  "@block_udp", "drop"]]
    if "ip saddr @block_ipv4" not in _nft_chain(ruleset, "input"):
        cmds += [["nft", "add", "rule", "inet", "arx", "input", "ip", "saddr",
                  "@block_ipv4", "drop"],
                 ["nft", "add", "rule", "inet", "arx", "input", "ip6", "saddr",
                  "@block_ipv6", "drop"]]
    if "ip saddr @block_ipv4" not in _nft_chain(ruleset, "forward"):
        cmds += [["nft", "add", "rule", "inet", "arx", "forward", "ip", "saddr",
                  "@block_ipv4", "drop"],
                 ["nft", "add", "rule", "inet", "arx", "forward", "ip6", "saddr",
                  "@block_ipv6", "drop"]]
    if "@scan4" not in ruleset:
        cmds += [["nft", "add", "rule", "inet", "arx", "input", "tcp", "flags", "&",
                  "(", "syn", "|", "ack", ")", "==", "syn", "add", "@scan4",
                  "{", "ip", "saddr", ".", "tcp", "dport", "}"],
                 ["nft", "add", "rule", "inet", "arx", "input", "tcp", "flags", "&",
                  "(", "syn", "|", "ack", ")", "==", "syn", "add", "@scan6",
                  "{", "ip6", "saddr", ".", "tcp", "dport", "}"]]
    # TARPIT / estrangulamiento (Core): la IP hostil entra en tarpit4/6 y DOS reglas la
    # limitan POR ORIGEN con meters dinámicos per-IP — pocas conexiones nuevas/s y poco
    # caudal/s. No es un tarpit clásico de RETENCIÓN de conexión (eso exige userspace y es
    # la vía Pro/Business del honeypot); es rate-limiting agresivo que ahoga a un escáner
    # (medido: 4061 → 2,1 conexiones/s), reversible y con timeout nativo.
    if "tarpit4" not in ruleset:
        cmds += [["nft", "add", "set", "inet", "arx", "tarpit4",
                  "{", "type", "ipv4_addr;", "flags", "timeout;", "}"],
                 ["nft", "add", "set", "inet", "arx", "tarpit6",
                  "{", "type", "ipv6_addr;", "flags", "timeout;", "}"]]
    if "@tarpit4" not in ruleset:
        cmds += [  # conexiones NUEVAS por IP: ~2/s (ráfaga 2) → el escaneo/fuerza bruta se arrastra
            ["nft", "add", "rule", "inet", "arx", "input", "ct", "state", "new", "ip",
             "saddr", "@tarpit4", "meter", "arx_tpn4", "{", "ip", "saddr", "limit", "rate",
             "over", "2/second", "burst", "2", "packets", "}", "drop"],
            ["nft", "add", "rule", "inet", "arx", "input", "ct", "state", "new", "ip6",
             "saddr", "@tarpit6", "meter", "arx_tpn6", "{", "ip6", "saddr", "limit", "rate",
             "over", "2/second", "burst", "2", "packets", "}", "drop"],
        ]
    # Revisión S7: el caudal por IP (~50 paquetes/s) solo sobre lo NUEVO que llega de ella. Sin `ct state new` frenaba
    # también las respuestas a lo que inicia este servidor: un SYN falsificado con la IP de un servicio que usa el
    # servidor lo dejaba a 50 paquetes por segundo. Las reglas de antes (meter arx_tpp) se cambian por estas.
    if "arx_tpq4" not in ruleset:
        cmds += [["nft", "add", "rule", "inet", "arx", "input", "ct", "state", "new", "ip", "saddr", "@tarpit4",
                  "meter", "arx_tpq4", "{", "ip", "saddr", "limit", "rate", "over", "50/second", "}", "drop"],
                 ["nft", "add", "rule", "inet", "arx", "input", "ct", "state", "new", "ip6", "saddr", "@tarpit6",
                  "meter", "arx_tpq6", "{", "ip6", "saddr", "limit", "rate", "over", "50/second", "}", "drop"]]
    return cmds


def _c2u_empty_in_kernel() -> bool:
    """¿c2u_peer4 y c2u_peer6 están vacíos? Por netlink (sin proceso); si no se puede saber, no (se sincroniza)."""
    from arx.modules import nftnl
    for name in ("c2u_peer4", "c2u_peer6"):
        els = nftnl.set_elements(name)
        if els is None or els is nftnl.ABSENT or els:
            return False
    return True


def sync_c2u_peers() -> bool:
    """Revisión #13: c2u_peer4/6 = los pares de los cortes por cuenta vigentes (al levantar uno, su par sale si ningún
    otro lo usa). En una transacción."""
    if not (_base._is_linux_root() and _nft_available()):
        return False
    listing = _table_listing()
    if not listing or "set c2u_peer4 " not in listing:
        return False
    peers = {4: set(), 6: set()}
    for b in blocking.blocks_in_force():
        rv = b.get("revert") if isinstance(b.get("revert"), dict) else {}
        if rv.get("tool") == "nft_c2u":
            try:
                a = _ip_of(rv)
                peers[a.version].add(f"{a} . {_port_of(rv)}")
            except ValueError:
                continue
    if not peers[4] and not peers[6] and _c2u_empty_in_kernel():
        return True   # sin cortes por cuenta y los sets ya vacíos, sin un `nft -f` por barrido
    script = "".join(f"flush set inet arx c2u_peer{v}\n" + (f"add element inet arx c2u_peer{v} {{ {', '.join(sorted(p))} }}\n"
                                                            if p else "") for v, p in peers.items())
    try:
        return runcmd.run(["nft", "-f", "-"], input=script, capture_output=True, text=True,
                              timeout=15).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def ensure_own_exemption(ruleset: str | None = None, fresh: bool = False) -> bool:
    """La exención de los sockets de Arx en cabeza de input y output. `fresh`: un arranque del servicio (el id de su
    cgroup cambió), se repone aunque esté."""
    if not (_base._is_linux_root() and _nft_available()):
        return False
    ruleset = _table_listing() if ruleset is None else ruleset
    if ruleset is None:
        return False
    if not ownmark.ran():
        return True   # la exención es del guardián, que abre los sockets que la llevan: una orden de `arx` no la toca
    # la regla y el programa que mira lo que exime van juntos: sin él (ownmark), la regla se quita
    cgroup = selfnet.own_cgroup() if ownmark.active() else None
    present = f"mark 0x{selfnet.OWN_MARK:08x}" in ruleset
    if not fresh and (selfnet.exempted(ruleset, cgroup) if cgroup else not present):
        # ya está (o no puede estar y no queda nada de antes): sin listar nada. Lo que se inserta en cabeza son
        # aceptaciones o cortes de otros cgroups; CrowdSec va detrás de la exención (revisión #13)
        return True
    try:   # con handles: lo de antes se quita por su handle y se pone en cabeza
        handled = runcmd.run(["nft", "-a", "list", "chain", "inet", "arx", "input"], capture_output=True,
                                 text=True, timeout=15).stdout + \
            runcmd.run(["nft", "-a", "list", "chain", "inet", "arx", "output"], capture_output=True,
                           text=True, timeout=15).stdout
    except (OSError, subprocess.TimeoutExpired):
        handled = None
    cmds = selfnet.mark_rules(ruleset, cgroup, handled, fresh)
    ok = _run_nft_cmds(cmds) if cmds else True
    ownmark.note_rule(ok if cgroup else None)
    return ok


def _old_tarpit_rules() -> list[list[str]]:
    """Las órdenes que quitan el caudal de tarpit de antes (sin `ct state new`), por su handle."""
    try:
        out = runcmd.run(["nft", "-a", "list", "chain", "inet", "arx", "input"], capture_output=True, text=True,
                             timeout=15).stdout or ""
    except (OSError, subprocess.TimeoutExpired):
        return []
    cmds = []
    for line in textlines(out):
        m = re.search(r"# handle (\d+)\s*$", line)
        if m and re.search(r"\barx_tpp[46]\b", line):
            cmds.append(["nft", "delete", "rule", "inet", "arx", "input", "handle", m.group(1)])
    return cmds


def _run_nft_cmds(cmds: list[list[str]], own: bool = False) -> bool:
    """Ejecuta las órdenes de montaje; lo leído de la tabla antes de cambiarla ya no vale.

    `own`: un ajuste de Arx que no toca nada de lo que repone restore_kernel_blocks (la lista blanca de flood). Va en
    UNA transacción (`nft -f -`, todo o nada) y por own_change: en el señuelo (rc9) cada ajuste de esa lista eran 4
    procesos y 4 generaciones, y cada generación nueva obligaba a preguntar otra vez a nft por cada bloqueo."""
    from arx.modules import sweepcache
    if own:
        if not cmds:
            return True
        script = "\n".join(" ".join(argv[1:] if argv and argv[0] == "nft" else argv) for argv in cmds) + "\n"

        def run():
            try:
                return runcmd.run(["nft", "-f", "-"], input=script, capture_output=True, text=True, timeout=15)
            except (OSError, subprocess.TimeoutExpired):
                return None
        try:
            r = own_change(run)
            return r is not None and r.returncode == 0
        finally:
            sweepcache.forget(("nft",))
    try:
        for argv in cmds:
            try:
                r = runcmd.run(argv, capture_output=True, text=True, timeout=15)
            except (OSError, subprocess.TimeoutExpired):
                return False
            if r.returncode != 0:  # sin su regla, meter algo en un set no contiene nada
                return False
        return True
    finally:
        if cmds:
            sweepcache.forget(("nft",))


SSHSLOW_RATE = "2/minute burst 2 packets"   # conexiones SSH nuevas por origen frenado


# Y4: los medidores del freno, con techo y plazo: una entrada por dirección o /64 frenado que no caducara llenaría el
# medidor (y lo nuevo ya no pasaría por el límite) o crecería sin fin en la memoria del núcleo. Pasado el plazo sin
# conexiones, el cubo de esa entrada ya estaría lleno: quitarla no cambia el límite.
SSHSLOW_METER_SIZE = 65536
SSHSLOW_METER_TTL = "10m"


def _sshslow_rule(addr: str, match: str, meter: str, key: str) -> str:
    return (f"add rule inet arx input ct state new tcp dport @sshports {addr} saddr {match} meter {meter} size "
            f"{SSHSLOW_METER_SIZE} {{ {key} timeout {SSHSLOW_METER_TTL} limit rate over {SSHSLOW_RATE} }} drop")


def _replace_rules(listing: str, rules: list[tuple[str, str, str]]) -> list[str] | None:
    """Las órdenes que dejan en la cadena input cada regla (marca, medidor, orden «add rule»): si ya está la de ese
    medidor, nada; si está la de antes (la marca, con otro medidor), se quita por su handle y se pone la nueva en la
    misma transacción. El medidor nuevo tiene otro nombre que el de antes: nft no crea en una transacción uno con el
    nombre de otro que aún está (el viejo se va con su regla). None si no se pudo leer la cadena."""
    chain = _nft_chain(listing, "input")
    todo = [(mark, meter, rule) for mark, meter, rule in rules if f"meter {meter} " not in chain]
    script: list[str] = []
    if any(re.search(mark, chain) for mark, _meter, _rule in todo):
        try:
            handles = runcmd.run(["nft", "-a", "list", "chain", "inet", "arx", "input"], capture_output=True,
                                 text=True, timeout=15).stdout or ""
        except (OSError, subprocess.TimeoutExpired):
            return None
        for line in textlines(handles):
            m = re.search(r"# handle (\d+)\s*$", line)
            if m and any(re.search(mark, line) for mark, _meter, _rule in todo):
                script.append(f"delete rule inet arx input handle {m.group(1)}")
    return script + [rule for _mark, _meter, rule in todo]


# (qué la reconoce, su medidor, la regla): por dirección, y por /64
SSHSLOW_RULES = [(rf"@sshslow{fam}\b", f"arx_ssht{fam}", _sshslow_rule(addr, f"@sshslow{fam}", f"arx_ssht{fam}", f"{addr} saddr"))
                 for fam, addr in (("4", "ip"), ("6", "ip6"))]
SSHSLOW_NET_RULES = [(r"@sshslow6n\b", "arx_sshw6", _sshslow_rule("ip6", "@sshslow6n ip6 saddr != @sshslow_ok6n", "arx_sshw6",
                                                                 "ip6 saddr & ffff:ffff:ffff:ffff::"))]


def sshslow_sets(listing: str) -> list[str]:
    out = [f"add set inet arx sshslow{fam} {{ type ipv{fam}_addr; flags timeout; size {_base.NFT_SET_SIZE}; }}"
           for fam in ("4", "6") if f"set sshslow{fam} " not in listing]
    return out if "set sshports " in listing else [*out, "add set inet arx sshports { type inet_service; }"]


def sshslow_net_sets(listing: str) -> list[str]:
    return [f"add set inet arx {name} {{ type ipv6_addr; flags {flags}; size {size}; }}"
            for name, flags, size in (("sshslow6n", "interval, timeout", _base.NFT_SET_SIZE), ("sshslow_ok6n", "interval", SSHSLOW_OK_MAX))
            if f"set {name} " not in listing]


def _nft_setup_sshslow() -> bool:
    """R1 (revisión de la pista de respuesta): el freno de SSH por origen. Lo que no cabe ya en el techo de bloqueos
    automáticos no se queda sin nada: sus conexiones SSH nuevas pasan por un límite por dirección en el núcleo (un set
    con plazo y techo propios, fuera del de los bloqueos /32). Los puertos de SSH, en un set que se pone al día. Y4:
    los medidores con techo y plazo (arx_ssht4/6); las reglas de antes (arx_sshs4/6, sin ellos) se cambian."""
    if not _nft_setup():
        return False
    listing = _table_listing()
    if listing is None:
        return False
    ports = sorted(p for p in policy.ssh_ports() if isinstance(p, int) and 0 < p < 65536) or [22]
    script = [*sshslow_sets(listing), "flush set inet arx sshports",
              f"add element inet arx sshports {{ {', '.join(map(str, ports))} }}"]
    rules = _replace_rules(listing, SSHSLOW_RULES)
    if rules is None:
        return False
    try:
        r = runcmd.run(["nft", "-f", "-"], input="\n".join(script + rules) + "\n", capture_output=True, text=True,
                       timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return False
    from arx.modules import sweepcache
    sweepcache.forget(("nft",))
    return r.returncode == 0


def _sshslow_ok6() -> list[str]:
    """W1/X2/Y1: las direcciones IPv6 que nunca pasan por el freno de SSH de su /64: las exactas de lo legítimo
    (netmem._legit_origins: los orígenes de la base sellada con cuentas que aún les dan crédito y las sesiones de
    administración) y las del propio host. Las exactas, no su /64: el freno del /64 entero solo cae sobre un /64 con
    algo legítimo dentro cuando ya rotan en él demasiadas direcciones (netmem.NET64_ADDR_MAX), y entonces una
    dirección nueva de ese /64 comparte el límite como las del atacante."""
    out = set()
    try:
        for ip in netmem._legit_origins() | set(selfnet.static()):
            try:
                a = ipaddress.ip_address(selfnet.canon(ip) or str(ip))
            except ValueError:
                continue
            if a.version == 6 and a.is_global and not a.ipv4_mapped:
                out.add(str(a))
    except Exception as _err:  # noqa: BLE001 - sin saberlo, el freno del /64 no exime a nadie
        vitals.swallowed("response._sshslow_ok6", _err)
    return sorted(out)[:SSHSLOW_OK_MAX]


SSHSLOW_OK_MAX = 4096
_OK6_APPLIED: dict = {}   # lo último puesto en sshslow_ok6n (para no reescribirlo en cada barrido si no cambia)


def _ok6_script(ok: list[str]) -> list[str]:
    return ["flush set inet arx sshslow_ok6n"] + ([f"add element inet arx sshslow_ok6n {{ {', '.join(ok)} }}"]
                                                  if ok else [])


def _nft_setup_sshslow_net() -> bool:
    """V1/W1/X2/Y1/Y4: el freno de SSH por /64. Un /64 es de un mismo sitio: quien rota direcciones dentro de él
    comparte UN límite (la clave del medidor es el /64, no la dirección). Lo legítimo (sshslow_ok6n: las direcciones
    de _sshslow_ok6, al día en cada llamada y en cada barrido con un /64 frenado, refresh_sshslow_ok) no pasa por ese
    límite. Aparte del freno por dirección: un nft o un kernel que no lo admita no deja al host sin aquel. La regla de
    antes (sin excepción, con el set por dirección sshslow_ok6 o con un medidor sin plazo) se cambia."""
    if not _nft_setup_sshslow():
        return False
    listing = _table_listing()
    if listing is None:
        return False
    ok = _sshslow_ok6()
    script = [*sshslow_net_sets(listing), *_ok6_script(ok)]
    rules = _replace_rules(listing, SSHSLOW_NET_RULES)
    if rules is None:
        return False
    if "set sshslow_ok6 " in listing:   # el set por dirección de antes (W1), ya sin regla que lo nombre
        rules.append("delete set inet arx sshslow_ok6")
    try:
        r = runcmd.run(["nft", "-f", "-"], input="\n".join(script + rules) + "\n", capture_output=True, text=True,
                       timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return False
    from arx.modules import sweepcache
    sweepcache.forget(("nft",))
    if r.returncode == 0:
        _OK6_APPLIED["ok"] = ok
    return r.returncode == 0


def refresh_sshslow_ok(now=None) -> bool | None:
    """Y1: con un /64 frenado, sus excepciones al día en cada barrido: una sesión de administración que empieza
    después del freno (su dirección temporal de hoy) entra sin compartir el límite en cuanto Arx la ve. Solo si
    cambió. None si no hay ningún /64 frenado."""
    now = now or _base._now()
    if not any(rv.get("tool") == "nft_sshslownet" for rv in netmem._active_slows(now)):
        return None
    ok = _sshslow_ok6()
    if _OK6_APPLIED.get("ok") == ok:
        return True
    try:
        r = runcmd.run(["nft", "-f", "-"], input="\n".join(_ok6_script(ok)) + "\n", capture_output=True, text=True,
                       timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return False
    if r.returncode == 0:
        _OK6_APPLIED["ok"] = ok
    return r.returncode == 0


def _nft_setup_net() -> bool:
    """Los sets de redes enteras (prefijos: `interval` con `timeout`) y sus reglas. Aparte de _nft_setup: un nft o un
    kernel que no los admita no puede dejar al host sin el resto de la contención."""
    if not _nft_setup():
        return False
    listing = _table_listing()
    return listing is not None and _run_nft_cmds(net_cmds(listing))


def net_cmds(listing: str) -> list[list[str]]:
    cmds = []
    if "set block_net4 " not in listing:
        cmds += [["nft", "add", "set", "inet", "arx", "block_net4",
                  "{", "type", "ipv4_addr;", "flags", "interval,timeout;", "}"],
                 ["nft", "add", "set", "inet", "arx", "block_net6",
                  "{", "type", "ipv6_addr;", "flags", "interval,timeout;", "}"]]
    for chain in ("input", "forward"):
        if "ip saddr @block_net4" not in _nft_chain(listing, chain):
            cmds += [["nft", "add", "rule", "inet", "arx", chain, "ip", "saddr", "@block_net4", "drop"],
                     ["nft", "add", "rule", "inet", "arx", chain, "ip6", "saddr", "@block_net6", "drop"]]
    return cmds


def _nft_setup_scan() -> bool:
    """Revisión 0.1.2, 03-H2: el set de lo que SOLO tiene evidencia de SYN (un escaneo: SYN sueltos, que cualquiera
    manda con la IP de otro) y sus reglas, que solo cortan conexiones NUEVAS que llegan desde esa IP:

      · TCP: un SYN puro (sin ACK) en una conexión que conntrack ve nacer (`ct state new`). Los dos requisitos: un
        `ct state new` solo también casa con el primer paquete de un flujo que conntrack recoge a mitad de camino
        (nf_conntrack_tcp_loose=1, por defecto: un ACK tras un `conntrack -F` o con el módulo cargado tarde), y
        tirarlo mataría una sesión abierta; un SYN solo, sin `ct state new`, casaría con el SYN de una apertura
        simultánea en sentido de respuesta. Las respuestas a lo que inicia este servidor (SYN-ACK, datos) van en
        sentido de respuesta, nunca «new»: un SYN falsificado con la IP del DNS, de Telegram o del proveedor de IA ya
        no deja a Arx sin ellos.
      · Lo que no es TCP: solo lo «new» (lo que no responde a nada de este servidor); una respuesta de DNS o un ICMP
        de error de un flujo propio son «established»/«related» y pasan.

    Aparte de _nft_setup, como el de redes: un kernel o un nft que no lo acepten dejan el escaneo sin bloquear (con
    aviso), nunca al host sin el resto de la contención ni con un bloqueo pleno por SYN."""
    if not _nft_setup():
        return False
    listing = _table_listing()
    if listing is None:
        return False
    cmds = scan_cmds(listing)
    if "set pub_ports " not in listing or "set pub_udp " not in listing:
        netmem._public_synced.update(ports=None)
    if not _run_nft_cmds(cmds):
        return False
    if cmds:   # revisión #11: los puertos públicos en el set ya, no en el barrido siguiente (el set nace vacío)
        try:
            netmem.sync_public_ports(config.load_config())
        except Exception as _err:  # noqa: BLE001 - sin los puertos, el corte sigue siendo solo de lo nuevo
            vitals.swallowed("response._nft_setup_scan", _err)
            pass
    return True


def scan_cmds(listing: str) -> list[list[str]]:
    cmds = []
    if "set scan_block4 " not in listing:
        cmds += [["nft", "add", "set", "inet", "arx", "scan_block4", "{", "type", "ipv4_addr;", "flags", "timeout;",
                  "}"],
                 ["nft", "add", "set", "inet", "arx", "scan_block6", "{", "type", "ipv6_addr;", "flags", "timeout;",
                  "}"]]
    for name in ("pub_ports", "pub_udp"):   # 0.1.2 · lim-red (L2-9, revisión #11): lo nuevo hacia lo público pasa
        if f"set {name} " not in listing:
            cmds.append(["nft", "add", "set", "inet", "arx", name, "{", "type", "inet_service;", "}"])
    for chain in ("input", "forward"):
        text = _nft_chain(listing, chain)
        if "@scan_block4" in text and "@pub_udp" not in text:
            # las reglas de antes (sin el paso a lo público, o con `tcp dport`, que tras el DNAT de Docker ya es el
            # puerto del contenedor), fuera por su handle
            try:
                handled = runcmd.run(["nft", "-a", "-t", "list", "chain", "inet", "arx", chain],
                                         capture_output=True, text=True, timeout=15).stdout or ""
            except (OSError, subprocess.TimeoutExpired):
                handled = ""
            for line in textlines((handled or listing)):
                m = re.search(r"# handle (\d+)\s*$", line)
                if m and "@scan_block" in line:
                    cmds.append(["nft", "delete", "rule", "inet", "arx", chain, "handle", m.group(1)])
            text = ""
        if "@scan_block4" not in text:
            for fam, sset in (("ip", "scan_block4"), ("ip6", "scan_block6")):
                cmds += [["nft", "add", "rule", "inet", "arx", chain, fam, "saddr", f"@{sset}", "meta", "l4proto",
                          "tcp", "ct", "original", "proto-dst", "!=", "@pub_ports", "tcp", "flags", "&", "(", "syn", "|",
                          "ack", ")", "==", "syn", "ct", "state", "new", "drop"],
                         ["nft", "add", "rule", "inet", "arx", chain, fam, "saddr", f"@{sset}", "meta", "l4proto",
                          "udp", "ct", "original", "proto-dst", "!=", "@pub_udp", "ct", "state", "new", "drop"],
                         ["nft", "add", "rule", "inet", "arx", chain, fam, "saddr", f"@{sset}", "meta", "l4proto",
                          "!=", "{", "tcp,", "udp", "}", "ct", "state", "new", "drop"]]
    return cmds


def _scan_block(finding: dict, ip: str, fam: int, ttl_min: int) -> tuple[str, dict | None]:
    """03-H2: un escaneo (solo SYN) se frena en su set: conexiones nuevas desde esa IP, nada más. Sin el set (un kernel
    sin conntrack, un nft viejo), no se bloquea: un bloqueo pleno por SYN es lo que deja a otro elegir a quién cortas."""
    cur = _already_blocked(ip, ttl_min, tools=("nft_ip", "ufw_ip", "nft_scan"))
    if cur is not None:
        return (tr("IP {ip} was already blocked with no time limit", ip=ip) if cur == "forever" else
                tr("IP {ip} was already blocked until {v} UTC", ip=ip, v=cur.strftime("%Y-%m-%d %H:%M"))), \
            {"tool": "nft_scan", "ip": ip, "existing": True}
    if not _nft_setup_scan():
        return tr("the scan set could not be prepared in nftables: {ip} is not blocked (a scan is only SYNs, and "
                  "anyone can forge them with another's address)", ip=ip), None
    revert = {"tool": "nft_scan", "ip": ip}
    with intents._write_ahead(finding, revert, ttl_min) as w:   # 03-H8
        ttl_min = w.ttl_min
        r = _nft_put_rv(revert, ttl_min)
        if r.returncode != 0:
            return tr("nft failed to block the IP ({v})", v=r.stderr.strip()[:48]), None
        w.commit()
    return tr("IP {ip}: new connections from it to ports that are not public dropped in nftables for {n} min (a scan "
              "is made of SYNs anyone can forge: its public services, replies to this server's own traffic and "
              "connections already open are never cut)", ip=ip, n=ttl_min) + w.note, revert
