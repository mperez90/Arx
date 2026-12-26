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

Sin NFLOG, sin `socket cgroupv2` o sin nftables, cada parte degrada por su cuenta y el resto sigue.
"""
from __future__ import annotations

import collections
import errno
import os
import re
import select
import socket
import struct
import subprocess
import threading
import time

from arx import runcmd
from arx.modules import dnswatch, tlswire, vitals
from arx.textio import textlines

GROUP = 9
COPY_RANGE = 512
NFULA_UID = 11
NFULA_INDEV, NFULA_HWADDR = 4, 8     # por qué interfaz entró, y la MAC de quien lo mandó
READ_EVERY_S = 60.0
_stop = threading.Event()
_state = {"mode": "off", "error": None, "epoch": None, "cgroup": None, "events": 0, "last_read": float("-inf"),
          "wake": None, "imds": False, "dns": False, "beacon": False, "tls": None}


# ── NFLOG ────────────────────────────────────────────────────────────────────
def packets(data: bytes) -> list[tuple]:
    """(prefijo, uid, paquete) de cada mensaje NFLOG de un datagrama. En las consultas de los contenedores, que no llevan cuenta,
    (índice de la interfaz, MAC) en vez del uid."""
    from arx.modules.dnsowner import PREFIX_BOX
    out, off = [], 0
    while off + 16 <= len(data):
        length, mtype = struct.unpack_from("=IH", data, off)
        if length < 16 or off + length > len(data):
            break
        if mtype == (dnswatch.NFNL_SUBSYS_ULOG << 8) | dnswatch.NFULNL_MSG_PACKET:
            prefix, uid, payload, a = "", None, b"", off + 20
            iif = mac = None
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
                elif t == NFULA_INDEV and len(body) >= 4:
                    iif = struct.unpack("!I", body[:4])[0]
                elif t == NFULA_HWADDR and len(body) >= 10 and body[:2] == b"\0\6":
                    mac = body[4:10].hex(":")
                a += (alen + 3) & ~3
            if prefix and payload:
                # el grupo copia hasta lo que ocupa un saludo de TLS; de lo demás, lo justo de siempre
                out.append((prefix, (iif, mac) if prefix == PREFIX_BOX or prefix in tlswire.BOXED else uid,
                            payload if prefix in tlswire.MINE else payload[:COPY_RANGE]))
        off += (length + 3) & ~3
    return out


# ── 0.1.2 · lim-red (L2-5): el cliente SSH por el cable ───────────────────────
# Una copia retocada de ssh que además cambia de nombre y de comm no casaba ni por nombre ni por contenido. El
# protocolo no se puede cambiar: RFC 4253 §4.2, el cliente manda primero su cadena de identificación, que empieza por
# «SSH-2.0-» (o «SSH-1.99-»); un servidor no habla con quien no la manda. Una regla de salida mira solo los 4 primeros
# bytes de los datos de lo que INICIA este host (`ct direction original`) y, si son «SSH-», lo manda por NFLOG
# con su cuenta y un límite por cuenta. El dueño del socket ES un cliente SSH, se llame como se llame. No se guarda nada
# del contenido: la 5-tupla y la cuenta.
SSH_PREFIX = "arxssh:"
SSH_RL_SET = "ssh_rl"
SSH_RATE = "30/minute burst 10 packets"
SSH_WIRE_MAX, SSH_WIRE_TTL_S = 512, 6 * 3600
_ssh_wire: "collections.OrderedDict[tuple, tuple]" = collections.OrderedDict()   # (sport, dst, dport) → (uid, cuándo)
_ssh_pids: dict = {}   # pid → (sport, dst, dport)
# 0.1.2 · lim-red (revisión #10): un cliente retocado que parte su cadena en «S» + «SH-2.0-…» (o la manda sin PSH, con
# MSG_MORE) no casaba. Tres cosas: la regla de salida ya no exige PSH; la cadena del SERVIDOR, que llega en
# `ct direction reply` (un sshd de serie no la parte); y si alguno de los dos extremos manda un trozo de 1 a 3 bytes que
# puede empezar «SSH-», el flujo entra unos segundos en un set y sus trozos van por NFLOG (solo los primeros bytes):
# Arx los junta por su número de secuencia. Partir en los dos extremos ya no sirve.
SSH_PREFIX_R = "arxsshr:"   # la cadena del servidor (entrada)
SSH_PREFIX_O = "arxssho:"   # trozos que salen
SSH_PREFIX_I = "arxsshi:"   # trozos que entran
SSH_SPLIT_SET = "sshsplit"
SSH_SPLIT_S = 10
SSH_PIECES_MAX, SSH_PIECES_FLOWS, SSH_PIECES_TTL_S = 16, 256, 30
_ssh_pieces: "collections.OrderedDict[tuple, dict]" = collections.OrderedDict()   # (clave, sentido) → trozos


def _ssh_old_rules(present: str) -> list[str]:
    """Las reglas del cable de antes (con PSH, sin la del servidor) por handle, para cambiarlas."""
    from arx.modules import response
    out = []
    for chain in ("output", "input"):
        for line in textlines(response._nft_chain(present, chain)):
            m = re.search(r"# handle (\d+)", line)
            if m and ('prefix "arxssh' in line or "jump arxssh_" in line or f"@{SSH_SPLIT_SET}" in line):
                out.append(f"delete rule inet arx {chain} handle {m.group(1)}")
    return out


def sshwire_rules_text(present: str, ih: bool = True) -> str:
    """Los sets, las dos cadenas de trozos y las reglas, si faltan (con `@ih`, o por cada desplazamiento TCP posible en
    núcleos sin él: las opciones TCP cambian dónde empiezan los datos)."""
    if f'"{SSH_PREFIX_R}"' in present and f'"{SSH_PREFIX_O}"' in present:
        return ""
    lines = _ssh_old_rules(present)
    if f"set {SSH_RL_SET} " not in present:
        lines.append(f"add set inet arx {SSH_RL_SET} {{ type uid; flags dynamic, timeout; timeout 1m; size 4096; }}")
    for fam, addr in (("4", "ipv4_addr"), ("6", "ipv6_addr")):
        if f"set {SSH_SPLIT_SET}{fam} " not in present:
            lines.append(f"add set inet arx {SSH_SPLIT_SET}{fam} {{ type {addr} . inet_service . {addr} . inet_service; "
                         f"flags dynamic, timeout; timeout {SSH_SPLIT_S}s; size 4096; }}")
    offs = [(None, 0)] if ih else [(d, d * 32) for d in range(5, 16)]

    def at(doff, base, bit, width):
        return f"@ih,{bit},{width}" if doff is None else f"tcp doff {doff} @th,{base + bit},{width}"
    rl = f"update @{SSH_RL_SET} {{ meta skuid limit rate {SSH_RATE} }}"
    log = "log prefix \"{p}\" group " + str(GROUP) + " snaplen 160"
    keys = {"o": {"4": "ip saddr . tcp sport . ip daddr . tcp dport", "6": "ip6 saddr . tcp sport . ip6 daddr . tcp dport"},
            "r": {"4": "ip daddr . tcp dport . ip saddr . tcp sport", "6": "ip6 daddr . tcp dport . ip6 saddr . tcp sport"}}
    for way in ("o", "r"):
        chain = f"arxssh_{way}"
        lines += [f"add chain inet arx {chain}", f"flush chain inet arx {chain}"]
        for doff, base in offs:   # 4 bytes o más: no es un trozo (vuelve a la cadena que llamó)
            lines += [f"add rule inet arx {chain} {at(doff, base, 24, 8)} != 0 return",
                      f"add rule inet arx {chain} {at(doff, base, 24, 8)} 0 return"]
        for doff, base in offs:   # de 1 a 3 bytes y empieza por S, H o «-»: el flujo, unos segundos al set
            for fam in ("4", "6"):
                nf = "ipv4" if fam == "4" else "ipv6"
                lines.append(f"add rule inet arx {chain} meta nfproto {nf} {at(doff, base, 0, 8)} {{ 0x53, 0x48, 0x2d }} "
                             f"add @{SSH_SPLIT_SET}{fam} {{ {keys[way][fam]} }}")
    head_o = "add rule inet arx output meta l4proto tcp ct direction original"
    head_r = "add rule inet arx input meta l4proto tcp ct direction reply"
    lines.append(f"{head_o} jump arxssh_o")
    for doff, base in offs:
        lines.append(f"{head_o} {at(doff, base, 0, 32)} 0x5353482d {rl} {log.format(p=SSH_PREFIX)}")
    for fam in ("4", "6"):
        lines.append(f"{head_o} {keys['o'][fam]} @{SSH_SPLIT_SET}{fam} limit rate 200/second burst 100 packets "
                     f"{log.format(p=SSH_PREFIX_O)}")
    lines.append(f"{head_r} jump arxssh_r")
    for doff, base in offs:
        lines.append(f"{head_r} {at(doff, base, 0, 32)} 0x5353482d limit rate 20/second burst 50 packets "
                     f"{log.format(p=SSH_PREFIX_R)}")
    for fam in ("4", "6"):
        lines.append(f"{head_r} {keys['r'][fam]} @{SSH_SPLIT_SET}{fam} limit rate 200/second burst 100 packets "
                     f"{log.format(p=SSH_PREFIX_I)}")
    return "\n".join(lines) + "\n"


def _tcp_tuple(packet: bytes) -> tuple | None:
    """(origen, puerto origen, destino, puerto destino, datos, secuencia) de un paquete IPv4/IPv6 TCP."""
    if not packet:
        return None
    v = packet[0] >> 4
    if v == 4 and len(packet) >= 20 and packet[9] == 6:
        u, src, dst = (packet[0] & 0x0F) * 4, socket.inet_ntop(socket.AF_INET, packet[12:16]), \
            socket.inet_ntop(socket.AF_INET, packet[16:20])
    elif v == 6 and len(packet) >= 40 and packet[6] == 6:
        u, src, dst = 40, socket.inet_ntop(socket.AF_INET6, packet[8:24]), socket.inet_ntop(socket.AF_INET6, packet[24:40])
    else:
        return None
    if len(packet) < u + 20:
        return None
    sport, dport, seq = struct.unpack_from("!HHI", packet, u)
    doff = (packet[u + 12] >> 4) * 4
    return src, sport, dst, dport, packet[u + doff:], seq


def _ssh_seen(key: tuple, uid, now: float) -> tuple:
    old = _ssh_wire.pop(key, None)
    _ssh_wire[key] = (uid if uid is not None else (old[0] if old else None), now)
    while len(_ssh_wire) > SSH_WIRE_MAX:
        _ssh_wire.popitem(last=False)
    return key


def note_ssh_wire(uid, packet: bytes, now: float | None = None, reply: bool = False) -> tuple | None:
    """La cadena «SSH-» al comienzo de un paquete: la del cliente (sale) o, `reply`, la del servidor (entra: el puerto
    local es entonces el de destino)."""
    t = _tcp_tuple(packet)
    if not t or not t[4].startswith(b"SSH-"):
        return None   # la regla ya lo filtra; aquí se comprueba otra vez (un paquete hostil no cuela otra cosa)
    now = time.time() if now is None else now
    return _ssh_seen((t[3], t[0], t[1]) if reply else (t[1], t[2], t[3]), None if reply else uid, now)


def _ssh_join(pieces: dict) -> bytes:
    """Los primeros bytes del flujo, juntando los trozos por su secuencia (desde el que no tiene ninguno delante)."""
    seqs = list(pieces)
    base = next((s for s in seqs if not any(0 < (s - o) & 0xFFFFFFFF < 0x80000000 for o in seqs)), None)
    out, pos = b"", base
    while base is not None and len(out) < 8:
        hit = next(((s, d) for s, d in pieces.items() if 0 <= (pos - s) & 0xFFFFFFFF < len(d)), None)
        if hit is None:
            break
        s, d = hit
        chunk = d[(pos - s) & 0xFFFFFFFF:]
        out += chunk
        pos = (pos + len(chunk)) & 0xFFFFFFFF
    return out


def note_ssh_piece(uid, packet: bytes, now: float | None = None, reply: bool = False) -> tuple | None:
    """Un trozo de un flujo que mandó de 1 a 3 bytes con el comienzo posible de «SSH-»."""
    t = _tcp_tuple(packet)
    if not t or not t[4]:
        return None
    now = time.time() if now is None else now
    key = (t[3], t[0], t[1]) if reply else (t[1], t[2], t[3])
    for k in [k for k, e in _ssh_pieces.items() if now - e["t"] > SSH_PIECES_TTL_S]:
        _ssh_pieces.pop(k, None)
    e = _ssh_pieces.get((key, reply))
    if e is None:
        while len(_ssh_pieces) >= SSH_PIECES_FLOWS:
            _ssh_pieces.popitem(last=False)
        e = _ssh_pieces[(key, reply)] = {"t": now, "p": {}, "uid": None}
    if uid is not None and not reply:
        e["uid"] = uid
    if len(e["p"]) < SSH_PIECES_MAX:
        e["p"].setdefault(t[5], bytes(t[4][:8]))
    if _ssh_join(e["p"]).startswith(b"SSH-"):
        _ssh_pieces.pop((key, reply), None)
        return _ssh_seen(key, e["uid"], now)
    return None


def ssh_wire_pids(now: float | None = None) -> set[int]:
    """Los procesos vivos que el cable dice que son clientes SSH. Busca el dueño (sock_diag y /proc) solo de lo nuevo."""
    from arx.modules import flowwatch
    now = time.time() if now is None else now
    for k in [k for k, (_u, t) in _ssh_wire.items() if now - t > SSH_WIRE_TTL_S]:
        _ssh_wire.pop(k, None)
    for pid in [p for p in _ssh_pids if not os.path.exists(f"/proc/{p}")]:
        _ssh_pids.pop(pid, None)
    pending = [k for k in _ssh_wire if k not in set(_ssh_pids.values())]
    for k in pending[:16]:   # revisión #13: el socket concreto (filtro por su puerto local), no todo el volcado
        socks = flowwatch.dump_tcp(sport=k[0]) or []
        x = next((s for s in socks if (s.get("sport"), s.get("dst"), s.get("dport")) == k), None)
        if x is None:
            _ssh_wire.pop(k, None)   # ya cerró: no se vuelve a buscar en cada barrido
            continue
        pid = flowwatch._owner_pid(x.get("inode"))
        if pid:
            _ssh_pids[pid] = k
    return set(_ssh_pids)



def dispatch(items: list[tuple], now: float | None = None) -> bool:
    """Reparte lo leído. True si algo merece despertar al barrido (credenciales de la nube pedidas)."""
    from arx.modules import dnsowner, dnstunnel, imds
    urgent = False
    for prefix, uid, payload in items:
        try:
            if prefix.startswith("arximd"):
                urgent = imds.urgent(imds.note(prefix, uid, payload, now)) or urgent
            elif prefix == dnstunnel.PREFIX_Q:
                dnsowner.note(uid, payload, now)
            elif prefix == dnstunnel.PREFIX_M:   # un resolutor o el correo (ronda 3, S-N5)
                dnsowner.note(uid, payload, now, quiet=True)
            elif prefix == dnsowner.PREFIX_RELAY:   # 0.1.3: el servicio de un gestor de contenedores
                dnsowner.note(uid, payload, now, relay=True)
            elif prefix == dnstunnel.PREFIX_R:
                dnsowner.note_response(payload, now)
            elif prefix == dnsowner.PREFIX_BOX:   # 0.1.3: las de los contenedores
                dnsowner.note_box(*uid, payload, now)
            elif prefix == dnsowner.PREFIX_BOX_R:
                dnsowner.note_answer(payload)
            elif prefix == SSH_PREFIX:   # 0.1.2 · lim-red (L2-5)
                note_ssh_wire(uid, payload, now)
            elif prefix == SSH_PREFIX_R:   # revisión #10: la cadena del servidor
                note_ssh_wire(uid, payload, now, reply=True)
            elif prefix in tlswire.MINE:   # 0.1.3: a qué nombre llama una conexión cifrada
                tlswire.note_packet(prefix, uid, payload, now)
            elif prefix in (SSH_PREFIX_O, SSH_PREFIX_I):
                note_ssh_piece(uid, payload, now, reply=prefix == SSH_PREFIX_I)
        except Exception:  # noqa: BLE001 - un paquete hostil no para la escucha
            continue
    return urgent


SO_RCVBUFFORCE = getattr(socket, "SO_RCVBUFFORCE", 33)   # x86_64 y arm64 (asm-generic)
RCVBUF = 8 * 1024 * 1024   # cada paquete ocupa su propio búfer; solo gasta memoria mientras hay cola


def _subscribe() -> socket.socket:
    sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, dnswatch.NETLINK_NETFILTER)
    sock.bind((0, 0))
    attr = dnswatch._attr
    for fam in (socket.AF_INET, socket.AF_INET6):
        dnswatch._config(sock, fam, 0, attr(dnswatch.NFULA_CFG_CMD, struct.pack("=B", dnswatch.CMD_PF_BIND)))
    dnswatch._config(sock, socket.AF_UNSPEC, GROUP, attr(dnswatch.NFULA_CFG_CMD, struct.pack("=B", dnswatch.CMD_BIND)))
    # las cabeceras y lo justo de la carga: la línea de una petición HTTP a los metadatos, un nombre DNS
    dnswatch._config(sock, socket.AF_UNSPEC, GROUP, attr(dnswatch.NFULA_CFG_MODE, struct.pack("!IBB", tlswire.SNAP,
                                                                                            dnswatch.COPY_PACKET, 0)))
    from arx.modules import dnsearly
    try:   # cada paquete, en cuanto pasa: el núcleo junta varios y puede tardar un segundo en entregarlos
        dnswatch._config_checked(sock, socket.AF_UNSPEC, GROUP, attr(dnsearly.NFULA_CFG_QTHRESH, struct.pack("!I", 1)))
    except OSError as _err:
        vitals.swallowed("netcover._subscribe", _err)
    for opt in (SO_RCVBUFFORCE, socket.SO_RCVBUF):   # con SO_RCVBUF el núcleo lo recorta a rmem_max; root puede pedirlo entero
        try:
            sock.setsockopt(socket.SOL_SOCKET, opt, RCVBUF)
            break
        except OSError:
            continue
    sock.settimeout(1.0)
    return sock


def _wait(sock: socket.socket) -> bool:
    """Espera a que haya algo que leer. False: nada, o ha nacido un contenedor."""
    from arx.modules import dnsowner
    poll, bell = select.poll(), dnsowner.bell()
    poll.register(sock, select.POLLIN)
    poll.register(bell, select.POLLIN)
    got = {fd for fd, _ev in poll.poll(int(dnsowner.pause() * 1000))}
    if bell in got:
        dnsowner.hush()
    return bool(got - {bell})


def _relay_sync() -> None:
    """Las reglas que apartan lo que reenvía un gestor de contenedores, cada una en su orden: un servicio que se para entre medias no
    tumba las demás."""
    from arx.modules import dnsowner
    if not (_state["cgroup"] and _state["dns"]):
        return
    paths = done = dnsowner.relay_paths()
    if paths != dnsowner._state["marks"]:
        common, per = dnsowner.relay_plan(_known(), paths, GROUP)
        ok = not common or _nft_text(common)
        done = {p: paths[p] for p, text in per.items() if ok and (not text or _nft_text(text))}
    dnsowner.marked(done)


def _listen(sock: socket.socket) -> None:
    from arx.modules import beacon, dnsowner, dnstunnel, volume
    while not _stop.is_set():
        # la primera vuelta, en cuanto arranca (last_read empieza en -inf: con el host recién arrancado, el reloj
        # monotónico va por debajo de READ_EVERY_S y el primer muestreo esperaba hasta un minuto)
        if time.monotonic() - _state["last_read"] >= READ_EVERY_S:
            _state["last_read"] = time.monotonic()
            if _state["beacon"]:
                try:
                    beacon.read_kernel()
                except Exception:  # noqa: BLE001 - una lectura fallida no para la escucha
                    pass
            try:
                volume.read_kernel()
            except Exception as _err:  # noqa: BLE001
                vitals.swallowed("netcover._listen.volume", _err)
            try:   # 0.1.3: y lo de los contenedores con su propia red
                volume.read_boxes(_nft_text)
            except Exception as _err:  # noqa: BLE001
                vitals.swallowed("netcover._listen.boxes", _err)
            try:   # 0.1.3: y a qué nombre, cuando una dirección es de muchos
                volume.read_names()
            except Exception as _err:  # noqa: BLE001
                vitals.swallowed("netcover._listen.names", _err)
            try:   # 0.1.3: qué cuentas y qué contenedores preguntan al DNS por otros
                dnsowner.look()
                dnsowner._state["relay_due"] = True
            except Exception as _err:  # noqa: BLE001
                vitals.swallowed("netcover._listen.dnsowner", _err)
            try:   # 0.1.3: con quién se habla por UDP
                from arx.modules import udpwatch
                udpwatch.read_kernel()
            except Exception as _err:  # noqa: BLE001
                vitals.swallowed("netcover._listen.udp", _err)
            try:   # 0.1.3: los túneles del núcleo, y lo que manda cada uno
                from arx.modules import tunnels
                tunnels.scan()
            except Exception as _err:  # noqa: BLE001
                vitals.swallowed("netcover._listen.tunnels", _err)
            try:   # 0.1.3: quién tiene un socket que escribe sus propios paquetes
                from arx.modules import rawsock
                rawsock.scan()
            except Exception as _err:  # noqa: BLE001
                vitals.swallowed("netcover._listen.rawsock", _err)
            try:   # 0.1.3: los programas que dejan entrar desde fuera sin abrir un puerto
                from arx.modules import remoteaccess
                remoteaccess.scan()
            except Exception as _err:  # noqa: BLE001
                vitals.swallowed("netcover._listen.remoteaccess", _err)
            try:   # 0.1.3: y quién recibe por UDP o por ICMP sin contestar nunca
                from arx.modules import udpwatch
                udpwatch.mute_scan(_nft_text, cgroup_key=bool(_state["cgroup"]))
            except Exception as _err:  # noqa: BLE001
                vitals.swallowed("netcover._listen.mute", _err)
            try:   # 0.1.3: y a qué puertos de aquí llega el testigo a través de un NAT
                from arx.modules import natmap
                natmap.scan(_nft_text)
            except Exception as _err:  # noqa: BLE001
                vitals.swallowed("netcover._listen.nat", _err)
            # 0.1.2 · lim-red (L2-1): el latido dentro de las conexiones largas (tcp_info y QUIC). Aunque las reglas de
            # latidos no carguen: su muestreo (por sock_diag) dice también cuándo apareció cada conexión
            try:
                from arx.modules import flowwatch
                flowwatch.sample()
            except Exception:  # noqa: BLE001
                pass
        try:
            dnstunnel.heartbeat()   # el tramo en que se mira el DNS sigue abierto (y se guarda cada 10 s)
        except Exception:  # noqa: BLE001
            pass
        try:   # 0.1.3: de quién eran las consultas que mandó un resolutor
            if dnsowner.arrived():   # un contenedor recién arrancado no espera al minuto
                volume.sync_boxes(_nft_text)
                dnsowner.look()
                dnsowner._state["relay_due"] = True
            if dnsowner._state["relay_due"]:
                dnsowner._state["relay_due"] = False
                _relay_sync()
            dnsowner.settle()
        except Exception as _err:  # noqa: BLE001
            vitals.swallowed("netcover._listen.settle", _err)
        try:   # 0.1.2 · lim-red (L2-3): los avisos del registro web, cada segundo (quien escribió aún vive)
            from arx.modules import weblog
            if weblog._state["fd"] >= 0:
                weblog.drain()
        except Exception:  # noqa: BLE001
            pass
        t_recv = time.time()
        try:
            if not _wait(sock):
                raise socket.timeout
            data = sock.recv(1 << 16)
        except socket.timeout:
            _state["drained_at"] = t_recv   # nada en la cola: todo lo de antes ya se leyó
            continue
        except OSError as e:
            _state["error"] = type(e).__name__
            if e.errno == errno.ENOBUFS:   # el núcleo tiró mensajes: el tramo vigilado acaba donde se había leído todo
                try:
                    dnstunnel.coverage_break(_state.get("drained_at"))
                except Exception:  # noqa: BLE001
                    pass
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
        return runcmd.run(["nft", "-f", "-"], input=text, capture_output=True, text=True, timeout=15)
    try:
        return response.own_change(run).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def rule_handles(present: str, pred) -> list[tuple[str, str, str]]:
    """(cadena, handle, texto) de las reglas de `present` (`nft -a -t list table`) que cumplen `pred`."""
    import re
    out, chain = [], None
    for raw in textlines(present):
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
    from arx.modules import selfprotect
    return selfprotect.cg_is_unified(root)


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
    """La estructura de la tabla con sus handles, sin elementos: con ellos, `nft` busca el nombre del cgroup de cada uno (20 s
    de CPU con 4000). None si `nft` no contesta o falla."""
    try:
        r = runcmd.run(["nft", "-a", "-t", "list", "table", "inet", "arx"], capture_output=True, text=True,
                           timeout=15)   # con handles: hay reglas de antes que quitar (imds)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return r.stdout if r.returncode == 0 else None


def _known() -> str:
    """Lo que ya hay en la tabla, para añadir solo lo que falta. Sin esa lista no se añade nada (cada regla quedaría dos veces
    y contaría doble): OSError, y quien llama lo repite más tarde."""
    for wait in (0, 0.5, 1.0):
        time.sleep(wait)
        got = _present()
        if got is not None:
            return got
    raise OSError("nft list table")


def _nested(slices: list[str]) -> None:
    """Los slices con los servicios un nivel más abajo (las instancias de una plantilla): lo suyo se cuenta por el nivel 3."""
    from arx.modules import beacon
    lines = [f'add element inet arx {beacon.NESTED} {{ "{p}" }}\n' for p in slices]
    if lines and not _nft_text("".join(lines)) and len(lines) > 1:   # uno que acaba de terminar no deja sin poner los demás
        for line in lines:
            _nft_text(line)


def install() -> dict:
    """Las reglas de las tres partes, cada una por su cuenta (una que el kernel no admita no tumba a las otras). Con
    `socket cgroupv2` si se puede; si no, sin él."""
    from arx.modules import beacon, cgnames, dnsowner, dnstunnel, imds, response
    if not response._nft_setup():
        return {"imds": False, "dns": False, "beacon": False, "cgroup": False}
    got = {}
    cg = _state["cgroup"] if _state["cgroup"] is not None else unified_cgroups()
    present = _known()
    ok = _nft_text(imds.rules_text(present, GROUP, cgroup_key=cg))
    if not ok and cg:   # un kernel sin `socket cgroupv2` (antes de 5.13): sin el cgroup
        cg = False
        ok = _nft_text(imds.rules_text(_known(), GROUP, cgroup_key=False))
    got["imds"] = ok
    quiet = dnstunnel.quiet_uids()
    dnsowner.unmarked()   # antes de que haya reglas: lo que cuenten sin las de los servicios no se da por de root
    present = _known()
    dnsowner.new_counters(present)
    ok = _nft_text(dnstunnel.rules_text(present, GROUP, cgroup_key=cg, quiet=quiet))
    if not ok and cg:
        ok = _nft_text(dnstunnel.rules_text(_known(), GROUP, cgroup_key=False, quiet=quiet))
    got["dns"] = ok
    if ok:
        _quiet(lambda: _dns_quiet_sync(force=True), None)
    kube = beacon.kube_root() if cg else None
    ok = _nft_text(beacon.rules_text(_known(), cgroup_key=cg, kube=kube))
    if not ok and kube:   # la regla del nivel 3 de los pods, si no carga, no tumba lo demás
        kube = None
        ok = _nft_text(beacon.rules_text(_known(), cgroup_key=cg))
    if not ok and cg:
        ok = _nft_text(beacon.rules_text(_known(), cgroup_key=False))
    beacon._state["kube"] = bool(ok and kube)
    if ok and cg:
        _quiet(lambda: _nested(cgnames.nested()), None)
    got["beacon"] = ok
    from arx.modules import flowwatch   # 0.1.2 · lim-red (L2-1): QUIC, aparte (si no carga, lo demás sigue)
    got["quic"] = _nft_text(flowwatch.rules_text(_known(), cgroup_key=cg)) or \
        (cg and _nft_text(flowwatch.rules_text(_known(), cgroup_key=False)))
    from arx.modules import volume   # 0.1.2 · egreso: cuánto manda cada actor a cada destino (usa los sets de beacon)
    got["volume"] = _nft_text(volume.rules_text(_known(), cgroup_key=cg)) or \
        (cg and _nft_text(volume.rules_text(_known(), cgroup_key=False)))
    got["boxes"] = _nft_text(volume.box_rules_text(_known()))   # 0.1.3: y lo que mandan los contenedores con su propia red
    got["dnsbox"] = _nft_text(dnsowner.rules_text(_known(), GROUP))   # 0.1.3: y lo que preguntan al DNS
    dnsowner._state["relay_due"] = True   # quien escucha pudo mirarlo entre medias, aún sin reglas
    from arx.modules import udpwatch   # 0.1.3: el UDP que no es DNS, hora ni HTTP/3 (detrás de `boxes`, que pone sus interfaces)
    got["udp"] = _nft_text(udpwatch.rules_text(_known(), cgroup_key=cg)) or \
        (cg and _nft_text(udpwatch.rules_text(_known(), cgroup_key=False)))
    # 0.1.2 · lim-red (L2-5): el cliente SSH por el cable; sin `@ih` (núcleos antiguos), por desplazamiento TCP
    got["sshwire"] = _nft_text(sshwire_rules_text(_known())) or \
        _nft_text(sshwire_rules_text(_known(), ih=False))
    # 0.1.3: el saludo de cada conexión cifrada (detrás de `boxes`, que pone sus interfaces)
    got["tls"] = any(_nft_text(tlswire.rules_text(_known(), cgroup_key=c, ih=ih, boxes=b)) for b in (True, False)
                     for c in ((True, False) if cg else (False,)) for ih in (True, False))
    from arx.modules import dnsearly   # 0.1.2: la regla del vigía del DNS desde el arranque (si la tabla se rehízo)
    got["dnsearly"] = _nft_text(dnsearly.rules_text(_known(), cgroup_key=cg)) or \
        (cg and _nft_text(dnsearly.rules_text(_known(), cgroup_key=False)))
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
    _state.update(mode="on", error=None, wake=wake, imds=got["imds"], dns=got["dns"], beacon=got["beacon"],
                  tls=got.get("tls"))
    dnstunnel.set_listening(bool(got["dns"]))
    beacon._state["mode"] = "on" if got["beacon"] else "unavailable"
    _stop.clear()
    from arx.modules import cgnames, dnsowner   # 0.1.2 · egreso: de qué servicio es cada cgroup, aunque ya haya terminado
    if got["cgroup"]:
        _quiet(lambda: cgnames.start(_nested, dnsowner.born), False)
    threading.Thread(target=vitals.keep, args=(_listen, sock), name="arx-netcover", daemon=True).start()
    from arx.modules import webrce
    web = _quiet(webrce.start, False)   # los scripts que escribe el servidor web (fanotify)
    from arx.modules import weblog   # 0.1.2 · lim-red (L2-3): quién escribe de verdad el registro de acceso
    _quiet(weblog.start, False)
    from arx.modules import kubenode   # 0.1.3 (B56): quién abre el token de servicio de cada pod
    _quiet(kubenode.start, False)
    parts = [name for name, on in (("IMDS", got["imds"]), ("DNS", got["dns"]), (tr("beacons"), got["beacon"]),
                                   (tr("web writes"), web)) if on]
    return tr("on ({parts})", parts=", ".join(parts)) if parts else tr("not available here")


def _recheck_rules() -> None:
    """Una tabla recreada (un `nft flush ruleset`, un reinicio de nftables) se lleva las reglas: se vuelven a poner."""
    from arx.modules import response
    if _state["mode"] == "on" and _state["epoch"] != response.tracking_epoch():
        _state["tls"] = install().get("tls")
    elif _state["mode"] == "on" and _state["dns"]:
        _dns_quiet_sync()
    if _state["mode"] == "on":   # 0.1.2: la regla del vigía del DNS, si él dice que falta (vuelve en este barrido)
        from arx.modules import dnsearly
        data = dnsearly.store()
        if data and data["same_boot"] and data["bound"] and not data["rule"]:
            cg = bool(_state["cgroup"])
            _nft_text(dnsearly.rules_text(_known(), cgroup_key=cg)) or \
                (cg and _nft_text(dnsearly.rules_text(_known(), cgroup_key=False)))


# ── de un cgroup y una IP a quién ────────────────────────────────────────────
def cgroup_path(cg_id: int | None, now: float | None = None) -> str | None:
    """La ruta (nivel 2) de un id de cgroup v2, exista aún o no (`cgnames`)."""
    from arx.modules import cgnames
    return cgnames.path(cg_id, now)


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

    from arx.modules import baseline, ctrescape, newimage
    meta = base.get("meta") or {}
    first = {**(meta.get("container_repos") or {}), **_fresh_seen}
    ids = {**{f"id:{k}": v for k, v in (meta.get("container_images") or {}).items()}, **first}
    now = datetime.now(timezone.utc)
    stamp = now.isoformat(timespec="seconds")
    grace = (now - timedelta(seconds=baseline.IMAGE_GRACE_S)).isoformat(timespec="seconds")

    waiting = newimage.waiting(base)   # espera a alguien: ninguna versión tiene gracia

    def seen(table: dict, key: str) -> str:
        if key not in table:
            table[key] = first[key] = _fresh_seen[key] = stamp
        return table[key]

    def fresh(repo: str, image_id: str | None = None) -> bool:
        repo = repo.split(":", 1)[1] if repo.startswith("image:") else repo
        if not repo or repo in waiting:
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
    elif _state.get("egress_window"):
        _quiet(lambda: _note_adopted(key, items, "egress"), None)
    b = baseline.load() or {}
    if key in (b.get("sets") or {}):
        baseline.update_items(key, add=items)
    else:
        baseline.adopt_items(key, items)


ADOPTED_MAX = 200


def _note_adopted(key: str, items, which: str = "cobred") -> None:
    from arx import config
    from arx.modules import baseline
    with config.locked("baseline"):
        b = baseline.load()
        if not b:
            return
        adopted = b["meta"].setdefault(f"{which}_adopted", {})
        cur = adopted.setdefault(key, [])
        for i in items:
            if i not in cur and len(cur) < ADOPTED_MAX:
                cur.append(i)
        baseline.save(b)


def _stamp(text, now: float | None) -> float:
    """Una fecha de la base en segundos; si aún no la hay, ahora."""
    from arx.modules import baseline
    at = baseline._parse(text)
    return at.timestamp() if at else (time.time() if now is None else now)


def _window_closed(base: dict, window: bool, which: str = "cobred") -> list[dict]:
    """Al cerrar la ventana de 7 días tras actualizar, una vez: lo que se aprendió en ella, por conjunto (ronda 3).
    `which`: la de la cobertura de 0.1.2 («cobred») o la de los servicios y unidades de usuario («egress»)."""
    from arx import config
    from arx.i18n import tr
    from arx.modules import baseline
    meta = base.get("meta") or {}
    if window or not meta.get(f"{which}_since") or meta.get(f"{which}_listed") or not meta.get("sealed"):
        return []
    adopted = meta.get(f"{which}_adopted") or {}
    with config.locked("baseline"):
        b = baseline.load()
        if b:
            b["meta"][f"{which}_listed"] = baseline._now()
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
             "target": {"adopted": {k: v[:50] for k, v in adopted.items()}}, "fp_key": f"{which}_adopted"}]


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
    # los servicios y las unidades de usuario se miran desde esta versión: su propia ventana (`egress_since`)
    if not meta.get("egress_since"):
        _quiet(lambda: baseline.mark_cobred_since("egress_since"), None)
    fresh_eyes = bool(meta.get("sealed")) and not learning and baseline.egress_learning(base)
    _state["egress_window"] = fresh_eyes
    eyes = beacon._Eyes(learning or fresh_eyes, _stamp(meta.get("egress_since"), now), time.time() if now is None else now)
    out: list[dict] = []
    out += _quiet(lambda: _window_closed(base, window), [])
    out += _quiet(lambda: _window_closed(base, fresh_eyes or learning, "egress"), [])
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
                                                        cgroup_path=cgroup_path, image_of=image_of, now=now, eyes=eyes),
                                 ([], [], []))
    out += found
    _quiet(lambda: _learn(beacon.SET_KEY, learn), None)
    if watch and _state["beacon"]:
        _quiet(lambda: beacon.watch_keys(watch), 0)
    from arx.modules import flowwatch   # 0.1.2 · lim-red (L2-1): un C2 por una sola conexión persistente
    more, learn = _quiet(lambda: flowwatch.analyze(learning, sets.get(beacon.SET_KEY) or (), cgroup_path=cgroup_path,
                                                   image_of=image_of, now=now, eyes=eyes), ([], []))
    out += more
    found = found + more
    _quiet(lambda: _learn(beacon.SET_KEY, learn), None)
    # 0.1.2 · egreso: un destino con el que se habla a todas horas, sin ritmo (lo que acaban de ofrecer los dos de antes)
    from arx.modules import lasting, udpwatch
    _quiet(lambda: udpwatch.offer(eyes, cgroup_path, image_of, now), 0)
    if lasting._state["cands"]:
        more, learn = _quiet(lambda: lasting.judge(sets.get(lasting.SET_KEY) or (), sets.get(beacon.SET_KEY) or (),
                                                   eyes.since, now), ([], []))
        out += more
        _quiet(lambda: _learn(lasting.SET_KEY, learn), None)
    # revisión, punto 8: una orden que llega y una shell al momento, aunque el ritmo sea normal
    more, learn = _quiet(lambda: flowwatch.command_findings(learning, sets.get(flowwatch.CMD_SET) or (), now),
                         ([], []))
    out += more
    _quiet(lambda: _learn(flowwatch.CMD_SET, learn), None)
    for f in found:
        _quiet(lambda f=f: beacon.consider(f), False)   # idea C: a la red, si participa y lo merece
    # H6 · túneles DNS y DNS sobre HTTPS
    found, learn = _quiet(lambda: dnstunnel.judge(learning, sets.get(dnstunnel.SET_KEY) or (), now), ([], []))
    out += found
    _quiet(lambda: _learn(dnstunnel.SET_KEY, learn), None)
    found, learn = _quiet(lambda: dnstunnel.doh(learning, sets.get("doh_clients") or (), now=now), ([], []))
    out += found
    _quiet(lambda: _learn("doh_clients", learn), None)
    # 0.1.2 · egreso: el día entero de cada actor con cada destino
    from arx.modules import volume
    out += _quiet(lambda: volume.judge(sets.get(volume.SET_KEY) or (), cgroup_path, eyes, now, admins=admins_once()), [])
    # 0.1.3: una interfaz que lleva el tráfico a otra máquina, o un extremo suyo que no estaba
    from arx.modules import tunnels
    out += _quiet(lambda: tunnels.findings(sets.get(tunnels.SET), learning), [])
    from arx.modules import rawsock   # 0.1.3: un socket de paquete o crudo donde no lo había
    out += _quiet(lambda: rawsock.findings(sets.get(rawsock.SET), learning, now, sets.get("net_hooks_programs") or ()), [])
    out += _quiet(lambda: udpwatch.mute_findings(sets.get(rawsock.SET), learning, now), [])
    from arx.modules import remoteaccess    # 0.1.3: un programa de acceso remoto o un túnel de desarrollo
    out += _quiet(lambda: remoteaccess.findings(sets.get(remoteaccess.SET), learning, now), [])
    from arx.modules import localnet, natmap    # 0.1.3: un puerto público que acaba aquí y antes no
    out += _quiet(lambda: natmap.findings(sets.get(localnet.SET), learning), [])
    from arx.modules import boxnet    # 0.1.3: y un contenedor que usa la dirección de otro, o demasiadas
    out += _quiet(lambda: boxnet.findings(sets.get(boxnet.SET), learning, now), [])
    # 0.1.2 · egreso: quién abre más destinos de los que se anotan por cuenta
    from arx.modules import sensorcap
    out += _quiet(lambda: sensorcap.findings(learning or fresh_eyes, sets.get(sensorcap.SET_KEY) or (), now), [])
    # 0.1.2 · egreso: lo aprendido, contrastado cada día con las vacunas y la reputación
    from arx.modules import secondlook
    out += _quiet(lambda: secondlook.sweep(base, sets, now), [])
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
    from arx.modules import kubenode   # 0.1.3 (B56): un nodo de Kubernetes
    found, learned = _quiet(lambda: kubenode.sweep(base, sets, fresh, now), ([], {}))
    out += found
    for key, items in learned.items():
        _quiet(lambda key=key, items=items: _learn(key, items), None)
    # H10 · la web
    out += _quiet(lambda: webrce.sweep(learning, sets, now), [])
    from arx.modules import webinproc, webpages
    out += _quiet(lambda: webpages.sweep(sets, now), [])    # páginas y código que cambian fuera de un despliegue
    images = (base.get("meta") or {}).get("container_images")
    out += _quiet(lambda: webinproc.sweep(sets, now, images=images), [])   # código en un servidor de aplicaciones, sin fichero
    from arx.modules import weblog   # 0.1.2 · lim-red (L2-3): alguien que no es el servidor escribió en su registro
    out += _quiet(lambda: weblog.findings(now), [])
    return out


def rules_problem(watch) -> str:
    """Lo que falta de estas reglas, por lo que publicó el guardián; "" si nada, o si no lo dijo."""
    from arx.i18n import tr
    cover = watch.get("net_cover") if isinstance(watch, dict) else None
    if not isinstance(cover, dict) or cover.get("mode") != "on" or cover.get("tls") is not False:
        return ""
    return tr("the nftables rules that read the name each encrypted connection calls did not load: what is sent is counted by address")


def status() -> dict:
    from arx.modules import beacon, boxident, dnstunnel, imds, kubenode
    return {**{k: v for k, v in _state.items() if k != "wake"}, "imds_stats": imds.status(),
            "dns_stats": dnstunnel.status(), "beacon_stats": beacon.status(),
            "kube_stats": kubenode.status(), "box_stats": boxident.status(),
            "flow_stats": _quiet(lambda: __import__("arx.modules.flowwatch", fromlist=["status"]).status(), {})}
