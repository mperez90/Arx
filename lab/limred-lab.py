#!/usr/bin/env python3
"""0.1.2 · lim-red · lab de núcleo real: lo que las pruebas unitarias no pueden demostrar sin un núcleo de verdad.

Cada parte (`ownmark`, `scanpass`, `sshwire`, `flows`, `weblog`, `landlock`) crea lo suyo en espacios de red propios y lo
deshace al acabar. Como root, en una VM o un servidor DESECHABLE: borra y rehace la tabla inet arx. Se niega a correr
si Arx está en marcha (arx.service, un cgroup arx*.service o un «arx guard») o si la tabla tiene elementos.

  sudo python3 lab/limred-lab.py [/ruta/al/repo] [parte ...]

Necesita: nftables, iproute2, python3 ≥ 3.10 (y para `weblog`/`landlock`, systemd).
"""
from __future__ import annotations

import glob
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time

REPO = sys.argv[1] if len(sys.argv) > 1 and os.path.isdir(sys.argv[1]) else \
    os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PARTS = [a for a in sys.argv[1:] if not os.path.isdir(a) and not a.startswith("--")]
# revisión (ronda 2): `--in-unit` corre las partes DENTRO de arx.service, con las propiedades de la unidad real
IN_UNIT_FLAG = "--in-unit" in sys.argv[1:]
IN_UNIT = os.environ.get("ARX_LAB_IN_UNIT") == "1"
sys.path.insert(0, os.path.join(REPO, "src"))
os.environ["ARX_LANG"] = "es"
os.environ["ARX_STATE_DIR"] = tempfile.mkdtemp(prefix="limred-state-")
os.environ["ARX_CONFIG_DIR"] = tempfile.mkdtemp(prefix="limred-config-")
RESULTS = {"pass": 0, "fail": 0}


def ok(what: str) -> None:
    print(f"[PASS] {what}", flush=True)
    RESULTS["pass"] += 1


def ko(what: str, why: str = "") -> None:
    print(f"[FAIL] {what}{(': ' + why) if why else ''}", flush=True)
    RESULTS["fail"] += 1


def check(what: str, cond: bool, why: str = "") -> None:
    (ok if cond else lambda w: ko(w, why))(what)


def sh(cmd: str, check_rc: bool = False) -> subprocess.CompletedProcess:
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=60)
    if check_rc and r.returncode != 0:
        raise RuntimeError(f"{cmd}: {r.stderr.strip()}")
    return r


def safety() -> None:
    if os.geteuid() != 0:
        sys.exit("hace falta root")
    if sh("systemctl is-active --quiet arx.service").returncode == 0:
        sys.exit("ABORTO: arx.service está activo y este lab borra su tabla de nftables")
    # «[a]»: con /bin/sh = dash, el sh que lanza pgrep lleva «arx guard» en su línea de órdenes y pgrep lo encontraba
    if sh("pgrep -f '[a]rx guard'").returncode == 0:
        sys.exit("ABORTO: hay un «arx guard» corriendo")
    for path in glob.glob("/proc/[0-9]*/cgroup"):
        try:
            with open(path) as f:
                if "/arx" in f.read() and ".service" in f.read():
                    sys.exit("ABORTO: procesos en un cgroup arx*.service")
        except OSError:
            continue
    if "elements = {" in sh("nft list table inet arx").stdout:
        sys.exit("ABORTO: la tabla inet arx tiene elementos (bloqueos de verdad)")


def netns_pair(ns: str, host_if: str, peer_if: str, host_ip: str, peer_ip: str) -> None:
    sh(f"ip netns del {ns}")
    sh(f"ip link del {host_if}")
    sh(f"ip netns add {ns}", True)
    sh(f"ip link add {host_if} type veth peer name {peer_if}", True)
    sh(f"ip link set {peer_if} netns {ns}", True)
    sh(f"ip addr add {host_ip}/24 dev {host_if}", True)
    sh(f"ip link set {host_if} up", True)
    sh(f"ip netns exec {ns} ip addr add {peer_ip}/24 dev {peer_if}", True)
    sh(f"ip netns exec {ns} ip link set {peer_if} up", True)
    sh(f"ip netns exec {ns} ip link set lo up", True)


def serve_in(ns: str, ip: str, port: int) -> subprocess.Popen:
    code = ("import socket,sys\n"
            f"s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(('{ip}',{port}));"
            "s.listen(64)\n"
            "while True:\n c,_=s.accept();c.sendall(b'hola\\n');c.close()\n")
    p = subprocess.Popen(["ip", "netns", "exec", ns, sys.executable, "-c", code])
    time.sleep(0.5)
    return p


ARX_CG = "system.slice/lr-arx.service"   # el servicio de «Arx» del lab (revisión #1: la exención exige su cgroup)


def try_connect(ip: str, port: int, uid: int | None = None, mark: bool = False, timeout: float = 2.0,
                cgroup: str | None = None, outside: bool = False) -> bool:
    """Conecta y lee el saludo, en un proceso aparte (como `uid` y, con `mark`, con los sockets de Arx marcados; con
    `cgroup`, desde dentro de ese cgroup; con `outside`, desde una unidad transitoria aparte)."""
    code = ("import os,socket,sys\n"
            + (f"open('/sys/fs/cgroup/{cgroup}/cgroup.procs','w').write(str(os.getpid()))\n" if cgroup else "")
            + f"sys.path.insert(0,{os.path.join(REPO, 'src')!r})\n"
            + ("from arx.modules import selfnet\nselfnet.mark_own_sockets(force=True)\n" if mark else "")
            + (f"os.setgid({uid});os.setuid({uid})\n" if uid is not None else "")
            + f"s=socket.create_connection(({ip!r},{port}),timeout={timeout})\n"
            "print('OK' if s.recv(16).startswith(b'hola') else 'NO')\n")
    if outside:   # desde otra unidad (otro cgroup); la salida por fichero (`--pipe` falla sin terminal)
        out = "/run/lr-outside.out"
        sh(f"rm -f {out}; systemctl reset-failed lr-outside.service")
        subprocess.run(["systemd-run", "--quiet", "--wait", "--collect", "--unit=lr-outside", "-p",
                        f"StandardOutput=file:{out}", sys.executable, "-c", code], capture_output=True, text=True,
                       timeout=timeout + 20)
        try:
            return open(out).read().strip() == "OK"
        except OSError:
            return False
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=timeout + 20)
    return r.stdout.strip() == "OK"


# ── L2-6 / L2-7: los sockets de Arx pasan cualquier bloqueo de Arx ───────────────────────────────────────────────
def part_ownmark() -> None:
    from arx.modules import response, selfnet
    print("── ownmark (L2-6, L2-7)")
    sh("nft delete table inet arx")
    netns_pair("lrpeer", "lrv0", "lrv1", "10.77.0.1", "10.77.0.2")
    srv = serve_in("lrpeer", "10.77.0.2", 8443)
    sh("systemctl stop lr-arx 2>/dev/null")
    arx_cg = selfnet.own_cgroup() if IN_UNIT else ARX_CG
    holder = sh("true" if IN_UNIT else "systemd-run --quiet --unit=lr-arx sleep 600")   # el cgroup del «servicio»
    try:
        check("antes de bloquear, todos conectan", try_connect("10.77.0.2", 8443))
        check("la tabla de Arx se monta", response._nft_setup())
        listing = sh("nft -a list table inet arx").stdout
        mark = f"0x{selfnet.OWN_MARK:08x}"
        if IN_UNIT:
            check("dentro de arx.service: su cgroup es el del servicio", arx_cg == "system.slice/arx.service", arx_cg)
            check("y la exención de verdad (ensure_own_exemption, como al arrancar) se pone",
                  response.ensure_own_exemption(fresh=True))
        else:
            check("fuera de una unidad propia (a mano, en una sesión) no hay exención: falla cerrado",
                  mark not in listing, _first_rule(listing, "output"))
            check("el «servicio de Arx» del lab corre", holder.returncode == 0, holder.stderr)
            handled = sh("nft -a list chain inet arx input").stdout + sh("nft -a list chain inet arx output").stdout
            check("la exención con el cgroup del servicio se pone",
                  response._run_nft_cmds(selfnet.mark_rules(listing, ARX_CG, handled, fresh=True)))
        listing = sh("nft -a list table inet arx").stdout
        check("salida: «socket cgroupv2 … meta mark … accept» es la primera regla", _first_rule(listing, "output") ==
              f'socket cgroupv2 level 2 "{arx_cg}" meta mark {mark} accept', _first_rule(listing, "output"))
        check("entrada: «socket cgroupv2 … socket mark … accept» es la primera regla", _first_rule(listing, "input") ==
              f'socket cgroupv2 level 2 "{arx_cg}" socket mark {mark} accept', _first_rule(listing, "input"))
        sh("nft add element inet arx block_ipv4 '{ 10.77.0.2 }'", True)
        sh("nft add element inet arx c2_out4 '{ 10.77.0.2 . 8443 }'", True)
        check("IP bloqueada y C2 cortado: un proceso cualquiera (root) no conecta", not try_connect("10.77.0.2", 8443))
        check("…y un socket de Arx (marcado, en su cgroup) SÍ conecta, sin saber que esa IP es suya",
              try_connect("10.77.0.2", 8443, mark=True, cgroup=None if IN_UNIT else ARX_CG))
        check("revisión #1: la marca de Arx desde fuera de su cgroup (root, CAP_NET_RAW) no pasa",
              not try_connect("10.77.0.2", 8443, mark=True, outside=IN_UNIT))
        check("un proceso sin privilegios no puede marcar su socket (sigue cortado)",
              not try_connect("10.77.0.2", 8443, uid=65534, mark=True))
        sh("nft flush set inet arx block_ipv4")
        sh("nft flush set inet arx c2_out4")
        # el corte solo para una cuenta: 65534 cortada, 65533 no
        sh("nft add element inet arx c2u_out4 '{ 65534 . 10.77.0.2 . 8443 }'", True)
        check("corte por cuenta: la cuenta del actor no conecta", not try_connect("10.77.0.2", 8443, uid=65534))
        check("corte por cuenta: otra cuenta sí", try_connect("10.77.0.2", 8443, uid=65533))
        check("corte por cuenta: Arx sí", try_connect("10.77.0.2", 8443, mark=True, cgroup=None if IN_UNIT else ARX_CG))
        # un canal YA abierto de esa cuenta (una reverse shell): tras el corte no recibe más órdenes (la entrada se
        # tira por la marca de conntrack que pone el primer paquete de salida cortado)
        sh("nft flush set inet arx c2u_out4")
        talker = subprocess.Popen(["ip", "netns", "exec", "lrpeer", sys.executable, "-c",
                                   "import socket,time\ns=socket.socket();s.setsockopt(socket.SOL_SOCKET,"
                                   "socket.SO_REUSEADDR,1);s.bind(('10.77.0.2',8444));s.listen(1)\nc,_=s.accept()\n"
                                   "for i in range(40):\n  c.sendall(b'cmd\\n');time.sleep(0.25)\n"])
        time.sleep(0.5)
        client = subprocess.Popen([sys.executable, "-c",
                                   "import os,socket,time\nos.setgid(65534);os.setuid(65534)\n"
                                   "s=socket.create_connection(('10.77.0.2',8444),timeout=3);s.settimeout(0.5)\n"
                                   "t0=time.time();n=0;late=0\n"
                                   "while time.time()-t0<8:\n  try:\n    d=s.recv(64)\n  except OSError:\n    continue\n"
                                   "  if not d: break\n  n+=1\n  late+=time.time()-t0>3\n"
                                   "print(n,late)\n"], stdout=subprocess.PIPE, text=True)
        time.sleep(2.5)
        sh("nft add element inet arx c2u_out4 '{ 65534 . 10.77.0.2 . 8444 }'", True)
        out = client.communicate(timeout=20)[0].split()
        talker.kill()
        late = int(out[1]) if len(out) == 2 else -1
        check("un canal ya abierto de esa cuenta deja de recibir tras el corte (≤ 2 trozos tarde)",
              0 <= late <= 2, f"recibidos {out}")
        # la renovación de Arx (el mismo camino que usa para c2u) en una transacción
        r = response._nft_put("c2u_out4", "65534 . 10.77.0.2 . 8443", 10080)
        check("el plazo del corte por cuenta se cambia en una transacción (_nft_put)", r.returncode == 0, r.stderr)
    finally:
        srv.kill()
        sh("systemctl stop lr-arx 2>/dev/null")
        sh("ip netns del lrpeer")
        sh("ip link del lrv0")
        sh("nft delete table inet arx")


def _first_rule(listing: str, chain: str) -> str:
    inside = False
    for line in listing.splitlines():
        s = line.strip()
        if s.startswith(f"chain {chain} "):
            inside = True
            continue
        if inside and s and not s.startswith(("type ", "}")):
            return s.split(" # handle")[0]
        if inside and s.startswith("}"):
            return ""
    return ""


# ── L2-9: un escaneo (solo SYN) no deja sin la web a quien es de verdad ─────────────────────────────────────────
def _host_server(port: int) -> subprocess.Popen:
    code = ("import socket\n"
            f"s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(('10.77.0.1',{port}));"
            "s.listen(64)\n"
            "while True:\n c,_=s.accept();c.sendall(b'hola\\n');c.close()\n")
    p = subprocess.Popen([sys.executable, "-c", code])
    time.sleep(0.4)
    return p


def _peer_connects(port: int) -> bool:
    code = (f"import socket\ns=socket.create_connection(('10.77.0.1',{port}),timeout=2)\n"
            "print('OK' if s.recv(8).startswith(b'hola') else 'NO')\n")
    r = subprocess.run(["ip", "netns", "exec", "lrpeer", sys.executable, "-c", code], capture_output=True, text=True,
                       timeout=15)
    return r.stdout.strip() == "OK"


def _udp_server(port: int) -> subprocess.Popen:
    code = ("import socket\ns=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\n"
            f"s.bind(('10.77.0.1',{port}))\n"
            "while True:\n d,a=s.recvfrom(64);s.sendto(b'hola',a)\n")
    p = subprocess.Popen([sys.executable, "-c", code])
    time.sleep(0.4)
    return p


def _peer_udp(port: int) -> bool:
    code = ("import socket\ns=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.settimeout(2)\n"
            f"s.sendto(b'x',('10.77.0.1',{port}))\nprint('OK' if s.recv(8)==b'hola' else 'NO')\n")
    r = subprocess.run(["ip", "netns", "exec", "lrpeer", sys.executable, "-c", code], capture_output=True, text=True,
                       timeout=15)
    return r.stdout.strip() == "OK"


def part_scanpass() -> None:
    from arx.modules import response
    print("── scanpass (L2-9, revisión #11)")
    sh("nft delete table inet arx")
    sh("nft delete table ip limrednat")
    netns_pair("lrpeer", "lrv0", "lrv1", "10.77.0.1", "10.77.0.2")
    netns_pair("lrctr", "lrv2", "lrv3", "10.78.0.1", "10.78.0.2")   # un «contenedor» con un puerto publicado (DNAT)
    sh("ip netns exec lrctr ip route add default via 10.78.0.1")
    sh("ip netns exec lrpeer ip route add default via 10.77.0.1")
    fwd_old = sh("sysctl -n net.ipv4.ip_forward").stdout.strip() or "0"
    sh("sysctl -qw net.ipv4.ip_forward=1")
    sh("nft add table ip limrednat")
    sh("nft 'add chain ip limrednat pre { type nat hook prerouting priority -100; }'")
    sh("nft add rule ip limrednat pre ip daddr 10.77.0.1 tcp dport 8088 dnat to 10.78.0.2:80")
    servers = [_host_server(8080), _host_server(2222), _udp_server(15353), _udp_server(15354)]
    peer_srv = serve_in("lrpeer", "10.77.0.2", 8443)
    ctr_srv = serve_in("lrctr", "10.78.0.2", 80)
    try:
        check("el set de escaneo se monta (con pub_ports y pub_udp)", response._nft_setup_scan())
        check("los puertos públicos llegan al núcleo",
              response.sync_public_ports({"public_ports": [8080, 8088, 15353]}))
        r = response._nft_put("scan_block4", "10.77.0.2", 60)
        check("la IP del «escáner» entra en el set", r.returncode == 0, r.stderr)
        check("desde esa IP, lo nuevo hacia un puerto público (8080) pasa: el visitante real sigue entrando",
              _peer_connects(8080))
        check("desde esa IP, lo nuevo hacia un puerto no público (2222) se corta", not _peer_connects(2222))
        check("las respuestas a lo que inicia el host hacia esa IP pasan", try_connect("10.77.0.2", 8443))
        check("un puerto publicado por DNAT (8088 → contenedor:80) pasa por su puerto original",
              _peer_connects(8088))
        check("un servicio UDP público (15353) contesta a esa IP", _peer_udp(15353))
        check("un UDP no público (15354) se corta", not _peer_udp(15354))
        sh("nft flush set inet arx scan_block4")
        flows = [f for f in __import__("arx.modules.ctdump", fromlist=["x"]).flows()
                 if f.get("dport") == 8088 and f.get("assured")]
        check("conntrack ve el DNAT asegurado (la respuesta sale del contenedor)",
              bool(flows) and flows[0].get("rsrc") == "10.78.0.2", str(flows[:1]))
        # migración: las reglas de antes (sin pub_ports) se cambian por las nuevas, por su handle
        sh("nft delete table inet arx")
        response._nft_setup()
        sh("nft add set inet arx scan_block4 '{ type ipv4_addr; flags timeout; }'")
        sh("nft add set inet arx scan_block6 '{ type ipv6_addr; flags timeout; }'")
        for chain in ("input", "forward"):   # las reglas de la 0.1.2 antes de lim-red
            for fam, sset in (("ip", "scan_block4"), ("ip6", "scan_block6")):
                subprocess.run(["nft", "add", "rule", "inet", "arx", chain, fam, "saddr", f"@{sset}", "tcp", "flags",
                                "&", "(", "syn", "|", "ack", ")", "==", "syn", "ct", "state", "new", "drop"])
                subprocess.run(["nft", "add", "rule", "inet", "arx", chain, fam, "saddr", f"@{sset}", "meta",
                                "l4proto", "!=", "tcp", "ct", "state", "new", "drop"])
        response._struct_cache.clear() if hasattr(response, "_struct_cache") and \
            isinstance(response._struct_cache, dict) else None
        response._public[8080] = {net: time.time() for net in ("8.8.8.0/24", "9.9.9.0/24", "1.1.1.0/24")}
        response._nft_setup_scan()
        listing = sh("nft list table inet arx").stdout
        old = [ln for ln in listing.splitlines() if "@scan_block" in ln and "tcp flags" in ln]
        check("las reglas de escaneo de antes se cambian (4, todas con pub_ports, sin duplicados)",
              len(old) == 4 and all("@pub_ports" in ln and "original proto-dst" in ln for ln in old), "\n".join(old))
        udp = [ln for ln in listing.splitlines() if "@scan_block" in ln and "@pub_udp" in ln]
        check("y las de UDP aparte (4, con pub_udp)", len(udp) == 4, "\n".join(udp))
        check("el set nuevo recibe los puertos al momento, sin esperar al barrido",
              "8080" in sh("nft list set inet arx pub_ports").stdout, sh("nft list set inet arx pub_ports").stdout)
        response._public.pop(8080, None)
    finally:
        for p in servers + [peer_srv, ctr_srv]:
            p.kill()
        sh(f"sysctl -qw net.ipv4.ip_forward={fwd_old}")
        sh("nft delete table ip limrednat")
        for ns, link in (("lrpeer", "lrv0"), ("lrctr", "lrv2")):
            sh(f"ip netns del {ns}")
            sh(f"ip link del {link}")
        sh("nft delete table inet arx")


# ── L2-8: conntrack por /proc y por ctnetlink; un «contenedor» enrutado hace compartido un destino ──────────────
def part_ctdump() -> None:
    from arx.modules import ctdump, response
    print("── ctdump (L2-8)")
    sh("nft delete table inet arx")
    netns_pair("lrpeer", "lrv0", "lrv1", "10.77.0.1", "10.77.0.2")
    netns_pair("lrctr", "lrv2", "lrv3", "10.78.0.1", "10.78.0.2")
    fwd_old = sh("sysctl -n net.ipv4.ip_forward").stdout.strip() or "0"
    sh("sysctl -qw net.ipv4.ip_forward=1")
    sh("ip netns exec lrctr ip route add default via 10.78.0.1")
    sh("ip netns exec lrpeer ip route add 10.78.0.0/24 via 10.77.0.1")
    srv = serve_in("lrpeer", "10.77.0.2", 8443)
    hold = None
    try:
        response._nft_setup()   # carga conntrack (las reglas con ct state)
        hold = subprocess.Popen(["ip", "netns", "exec", "lrctr", sys.executable, "-c",
                                 "import socket,time\ns=socket.create_connection(('10.77.0.2',8443),timeout=3)\n"
                                 "time.sleep(20)\n"])
        time.sleep(1.5)
        proc = [f for f in ctdump.flows() if f.get("dst") == "10.77.0.2" and f.get("dport") == 8443]
        nl = [f for f in (ctdump._dump_netlink() or []) if f.get("dst") == "10.77.0.2" and f.get("dport") == 8443]
        check("conntrack por /proc ve el flujo del «contenedor»", any(f["src"] == "10.78.0.2" for f in proc),
              str(proc))
        check("ctnetlink (sin /proc) ve el mismo flujo, con su estado", any(f["src"] == "10.78.0.2" and f["state"] in
                                                                            ("ESTABLISHED", "TIME_WAIT", "CLOSE_WAIT",
                                                                             "FIN_WAIT") for f in nl), str(nl))
        check("un destino que usa un «contenedor» enrutado es compartido (no se corta para todo el host)",
              response._forwarded_flow("10.77.0.2", 8443))
        check("…y uno que no usa nadie más, no", not response._forwarded_flow("10.77.0.2", 9999))
    finally:
        if hold:
            hold.kill()
        srv.kill()
        sh(f"sysctl -qw net.ipv4.ip_forward={fwd_old}")
        for ns, link in (("lrpeer", "lrv0"), ("lrctr", "lrv2")):
            sh(f"ip netns del {ns}")
            sh(f"ip link del {link}")
        sh("nft delete table inet arx")


# ── L2-1: tcp_info de verdad por sock_diag y el set de QUIC ─────────────────────────────────────────────────────
def part_flows() -> None:
    from arx.modules import flowwatch, netcover, response
    print("── flows (L2-1)")
    sh("nft delete table inet arx")
    netns_pair("lrpeer", "lrv0", "lrv1", "10.77.0.1", "10.77.0.2")
    sink = subprocess.Popen(["ip", "netns", "exec", "lrpeer", sys.executable, "-c",
                             "import socket\ns=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)\n"
                             "s.bind(('10.77.0.2',8443));s.listen(4)\nc,_=s.accept()\n"
                             "while c.recv(4096): pass\n"])
    time.sleep(0.4)
    talker = subprocess.Popen([sys.executable, "-c",
                               "import os,socket,time\nos.setgid(65534);os.setuid(65534)\n"
                               "s=socket.create_connection(('10.77.0.2',8443))\n"
                               "for i in range(6):\n  s.sendall(b'x'*300);time.sleep(1.2)\n"])
    try:
        socks = []
        for _ in range(4):
            got = flowwatch.dump_tcp() or []
            socks.append([x for x in got if x["dst"] == "10.77.0.2" and x["dport"] == 8443])
            time.sleep(1.2)
        seen = [x[0] for x in socks if x]
        check("sock_diag da el socket de salida con su cuenta y su inodo", bool(seen) and seen[0]["uid"] == 65534 and
              seen[0]["inode"] > 0, str(seen[:1]))
        segs = [x["data_segs_out"] for x in seen]
        check("tcpi_data_segs_out crece mientras el flujo manda datos", len(segs) >= 3 and segs[-1] > segs[0],
              str(segs))
        acked = [x["bytes_acked"] for x in seen]
        check("tcpi_bytes_acked cuenta lo que salió", acked and acked[-1] >= 900, str(acked))
        check("con root, el núcleo da la marca del socket (INET_DIAG_MARK)", seen and seen[0]["mark"] == 0,
              str(seen[:1]))
        low = subprocess.Popen([sys.executable, "-c",   # revisión #8: un implante con bind a un puerto bajo
                                "import socket,time\ns=socket.socket();s.bind(('10.77.0.1',20000))\n"
                                "s.connect(('10.77.0.2',8443))\ntime.sleep(20)\n"])
        time.sleep(0.6)
        out_only = flowwatch.dump_tcp(outbound_only=True) or []
        everything = flowwatch.dump_tcp() or []
        listening = flowwatch.listen_ports_here()
        check("el filtro del núcleo (por negación de lo que escucha) deja la salida y quita lo de entrada",
              any(x["dst"] == "10.77.0.2" for x in out_only) and
              not any(x["sport"] in listening for x in out_only) and
              len(out_only) <= len(everything), f"{len(out_only)} de {len(everything)}")
        check("también la salida desde un puerto bajo (bind a 20000)",
              any(x["sport"] == 20000 and x["dst"] == "10.77.0.2" for x in out_only),
              str([(x["sport"], x["dst"]) for x in out_only]))
        low.kill()
        # un C2 persistente desde DENTRO del espacio de red propio de un «contenedor» (L2-1, resto cerrado)
        netns_pair("lrctr", "lrv2", "lrv3", "10.78.0.1", "10.78.0.2")
        sh("sysctl -qw net.ipv4.ip_forward=1")
        sh("ip netns exec lrctr ip route add default via 10.78.0.1")
        sh("ip netns exec lrpeer ip route add 10.78.0.0/24 via 10.77.0.1")
        sink2 = subprocess.Popen(["ip", "netns", "exec", "lrpeer", sys.executable, "-c",
                                  "import socket\ns=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)"
                                  "\ns.bind(('10.77.0.2',8445));s.listen(4)\nc,_=s.accept()\nwhile c.recv(4096): pass\n"])
        time.sleep(0.4)
        inner = subprocess.Popen(["ip", "netns", "exec", "lrctr", sys.executable, "-c",
                                  "import socket,time\ns=socket.create_connection(('10.77.0.2',8445))\n"
                                  "for i in range(8):\n  s.sendall(b'y'*200);time.sleep(1.1)\n"])
        try:
            time.sleep(0.8)
            ns = os.readlink(f"/proc/{inner.pid}/ns/net")
            check("el «contenedor» tiene su propio espacio de red", ns != os.readlink("/proc/1/ns/net"))
            targets = flowwatch.netns_targets()
            check("ese espacio está entre los que se muestrean", ns in targets, str(targets))
            seen2 = []
            for _ in range(3):
                got = flowwatch.dump_tcp_in(targets.get(ns, inner.pid)) or []
                seen2 += [x for x in got if x["dst"] == "10.77.0.2" and x["dport"] == 8445]
                time.sleep(1.2)
            segs2 = [x["data_segs_out"] for x in seen2]
            check("sock_diag desde un hilo que entra en ese espacio ve su flujo de salida y sus datos crecer",
                  len(segs2) >= 2 and segs2[-1] > segs2[0], str(segs2))
            check("y el espacio de red del host (y del resto de Arx) no cambió",
                  os.readlink("/proc/self/ns/net") == os.readlink("/proc/1/ns/net"))
        finally:
            inner.kill()
            sink2.kill()
            sh("ip netns del lrctr")
            sh("ip link del lrv2")
        # el set de QUIC carga en este núcleo y cuenta paquetes UDP/443 de salida
        response._nft_setup()
        check("las reglas de QUIC cargan", netcover._nft_text(flowwatch.rules_text(netcover._present() or "")))
        sh("ip netns exec lrpeer ip addr add 10.77.0.3/24 dev lrv1")
        sender = subprocess.run([sys.executable, "-c",
                                 "import os,socket\nos.setgid(65534);os.setuid(65534)\n"
                                 "u=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\n"
                                 "[u.sendto(b'q'*50,('10.77.0.3',443)) for _ in range(7)]\n"], timeout=10)
        # 10.77.0.3 no es global: el set lo cuenta igual (la regla no filtra); flowwatch lo descarta luego
        q = flowwatch.read_quic()
        check("el set de QUIC cuenta los paquetes UDP/443 de esa cuenta", any(u == 65534 and ip == "10.77.0.3" and
                                                                             n >= 7 for u, ip, _p, n in q), str(q))
        del sender
    finally:
        talker.kill()
        sink.kill()
        sh("ip netns del lrpeer")
        sh("ip link del lrv0")
        sh("nft delete table inet arx")


# ── L2-5: un cliente SSH con otro nombre, otro comm y opciones cambiadas, reconocido por el cable ──────────────
def part_sshwire() -> None:
    from arx.modules import netcover, response, sensors
    print("── sshwire (L2-5)")
    sh("nft delete table inet arx")
    netns_pair("lrpeer", "lrv0", "lrv1", "10.77.0.1", "10.77.0.2")
    server = subprocess.Popen(["ip", "netns", "exec", "lrpeer", sys.executable, "-c",
                               "import socket\ns=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)\n"
                               "s.bind(('10.77.0.2',2222));s.listen(4)\n"
                               "while True:\n c,_=s.accept();c.sendall(b'SSH-2.0-OpenSSH_9.6\\r\\n');c.recv(64)\n"])
    tmp = tempfile.mkdtemp(prefix="limred-ssh-")
    fake = os.path.join(tmp, "kworker")
    shutil.copy(sys.executable, fake)   # otro programa, otro nombre: ningún hash de ssh casa
    client = None
    sock = None
    extra = []
    try:
        response._nft_setup()
        check("la regla del cable carga (@ih o desplazamientos)", netcover._nft_text(
            netcover.sshwire_rules_text(netcover._present() or "")) or netcover._nft_text(
            netcover.sshwire_rules_text(netcover._present() or "", ih=False)))
        sock = netcover._subscribe()
        time.sleep(0.3)
        client = subprocess.Popen([fake, "-c",
                                   "import os,socket,time\nos.setgid(65534);os.setuid(65534)\n"
                                   "l=socket.socket();l.bind(('127.0.0.1',0));l.listen(1)\n"   # un -L/-D: escucha
                                   "s=socket.create_connection(('10.77.0.2',2222));s.recv(64)\n"
                                   "s.sendall(b'SSH-2.0-Go\\r\\n')\ntime.sleep(30)\n", "--zz", "10.77.0.2"])
        got, t0 = [], time.time()
        while time.time() - t0 < 6 and not got:
            try:
                data = sock.recv(1 << 16)
            except OSError:
                continue
            got = [x for x in netcover.packets(data) if x[0] == netcover.SSH_PREFIX]
        check("el núcleo manda el comienzo «SSH-» del cliente por NFLOG, con su cuenta",
              bool(got) and got[0][1] == 65534, str(got[:1]))
        netcover.dispatch(got)
        pids = netcover.ssh_wire_pids()
        check("el dueño del socket se encuentra (sock_diag y /proc)", client.pid in pids, f"{pids} vs {client.pid}")
        argv = open(f"/proc/{client.pid}/cmdline", "rb").read().rstrip(b"\0").split(b"\0")
        tool = sensors._classify_tool(client.pid, fake, [a.decode() for a in argv], wire=True)
        check("sin nombre ni hash de ssh, por lo que hace (escucha y conecta): túnel",
              bool(tool) and tool["category"] == "tunnel", str(tool))
        check("sin el cable, nada (el límite de antes)",
              sensors._classify_tool(client.pid, fake, [a.decode() for a in argv]) is None)
        # revisión #10: el cliente parte su cadena («S» + «SH-2.0-…»): la del servidor, en la respuesta, lo dice; y si
        # el servidor también la parte, los trozos se juntan por secuencia
        server2 = subprocess.Popen(["ip", "netns", "exec", "lrpeer", sys.executable, "-c",
                                    "import socket,time\ns=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)\n"
                                    "s.bind(('10.77.0.2',2223));s.listen(4)\n"
                                    "while True:\n c,_=s.accept();c.setsockopt(6,1,1);c.send(b'S');time.sleep(0.3)\n"
                                    " c.send(b'SH-2.0-X\\r\\n');c.recv(64)\n"])
        extra.append(server2)
        time.sleep(0.5)
        split = ("import os,socket,time,sys\nos.setgid(65534);os.setuid(65534)\n"
                 "s=socket.create_connection(('10.77.0.2',int(sys.argv[1])));s.setsockopt(6,1,1)\n"
                 "b=b''\nwhile b'\\n' not in b: b+=s.recv(64)\n"
                 "s.send(b'S');time.sleep(0.3);s.send(b'SH-2.0-Go\\r\\n')\ntime.sleep(30)\n")
        for port, want, what in ((2222, {netcover.SSH_PREFIX_R}, "la cadena del servidor (respuesta)"),
                                 (2223, {netcover.SSH_PREFIX_O, netcover.SSH_PREFIX_I}, "los trozos de los dos extremos")):
            cli = subprocess.Popen([fake, "-c", split, str(port)])
            extra.append(cli)
            seen, t0 = [], time.time()
            while time.time() - t0 < 6 and not want <= {x[0] for x in seen}:
                try:
                    seen += netcover.packets(sock.recv(1 << 16))
                except OSError:
                    continue
            netcover._ssh_pids.clear()
            netcover.dispatch(seen)
            pids = netcover.ssh_wire_pids()
            check(f"cadena partida a :{port}: {what} lo dice", want <= {x[0] for x in seen} and cli.pid in pids,
                  f"{sorted({x[0] for x in seen})} {pids} vs {cli.pid}")
    finally:
        for p in [client, server] + extra:
            if p:
                p.kill()
        if sock:
            sock.close()
        shutil.rmtree(tmp, True)
        sh("ip netns del lrpeer")
        sh("ip link del lrv0")
        sh("nft delete table inet arx")


# ── L2-3: el núcleo dice quién escribió el registro de acceso (nginx de verdad + un «webshell» como su cuenta) ──
def part_weblog() -> None:
    from arx.modules import weblog
    print("── weblog (L2-3)")
    log = "/var/log/nginx/access.log"
    if not shutil.which("nginx"):
        ko("weblog: sin nginx en esta máquina")
        return
    user = "nginx" if sh("id -u nginx").returncode == 0 else "www-data"
    was_active = sh("systemctl is-active --quiet nginx").returncode == 0
    sh("systemctl start nginx", True)
    sh(f"touch {log}; chown {user} {log}")   # como en Debian: el registro es de la cuenta web
    try:
        check("el grupo fanotify arranca", weblog.start())
        check("el registro queda vigilado", weblog.watch([log]) == 1 and weblog.watched(log))
        weblog.drain()
        weblog.note_read(log)
        time.sleep(0.4)
        sh("curl -s -o /dev/null http://127.0.0.1/ || true")
        time.sleep(0.5)
        weblog.note_read(log)
        check("lo que escribe el propio nginx es de fiar", weblog.trusted(log) is True, str(weblog._foreign))
        r = sh(f"systemd-run --quiet --wait --collect --uid={user} --unit=lr-webshell "
               f"/bin/sh -c 'echo \"203.0.114.9 - - [15/Dec/2026:00:00:00 +0000] \\\"POST /wp-login.php HTTP/1.1\\\" "
               f"401 0\" >> {log}'")
        time.sleep(0.4)
        weblog.note_read(log)
        check("una línea añadida por otro proceso de la cuenta web deja el tramo sin confianza",
              weblog.trusted(log) is False, r.stderr)
        f = weblog.findings()
        check("un escritor efímero (echo >>) que ya salió: web_log_forged medio, sin cuenta",
              bool(f) and f[0]["kind"] == "web_log_forged" and f[0]["sev"] == "med", str(f))
        # un webshell de verdad escribe desde su proceso (el worker de php-fpm vive): se le atribuye
        weblog.note_read(log)
        p = subprocess.Popen(["systemd-run", "--quiet", "--wait", "--collect", f"--uid={user}", "--unit=lr-webshell2",
                              sys.executable, "-c",
                              f"import time\nf=open({log!r},'a');f.write('203.0.114.9 - - [x] \"GET / HTTP/1.1\" 401 0\\n')"
                              "\nf.flush();time.sleep(3)"])
        time.sleep(1.0)
        weblog.drain()
        weblog.note_read(log)
        check("el tramo de un escritor vivo tampoco es de fiar", weblog.trusted(log) is False)
        f = weblog.findings()
        check("y da web_log_forged alto con su programa y su cuenta",
              bool(f) and f[0]["sev"] == "high" and f[0]["target"]["user"] == user, str(f))
        p.wait(timeout=10)
        # revisión #3: tras rotar (el fichero nuevo, ya vigilado por su directorio) y por mmap (sin FAN_MODIFY)
        sh(f"mv {log} {log}.lr1; touch {log}; chown {user} {log}; kill -USR1 $(cat /run/nginx.pid) 2>/dev/null")
        time.sleep(0.5)
        weblog.drain()
        weblog.note_read(log)
        sh("curl -s -o /dev/null http://127.0.0.1/ || true")
        time.sleep(0.5)
        weblog.note_read(log)
        check("tras rotar, lo que escribe nginx en el fichero nuevo es de fiar", weblog.trusted(log) is True,
              str(weblog._foreign))
        sh(f"systemd-run --quiet --wait --collect --uid={user} --unit=lr-webshell3 "
           f"/bin/sh -c 'echo \"203.0.114.9 - - [x] \\\"GET / HTTP/1.1\\\" 401 0\" >> {log}'")
        time.sleep(0.4)
        weblog.note_read(log)
        check("tras rotar, lo que añade otro proceso al fichero nuevo no es de fiar", weblog.trusted(log) is False)
        weblog.findings()
        sh("curl -s -o /dev/null http://127.0.0.1/ || true")
        time.sleep(0.5)
        weblog.note_read(log)
        sh(f"systemd-run --quiet --wait --collect --uid={user} --unit=lr-webshell4 {sys.executable} -c "
           f"\"import mmap,os\nfd=os.open({log!r},os.O_RDWR)\nm=mmap.mmap(fd,0)\nm[0:3]=b'666'\nm.flush()\"")
        time.sleep(0.4)
        weblog.note_read(log)
        check("una escritura por mmap (sin FAN_MODIFY) deja el tramo sin confianza (FAN_OPEN de escritura)",
              weblog.trusted(log) is False, str(weblog._foreign))
    finally:
        sh(f"rm -f {log}.lr1")
        sh("systemctl stop lr-webshell lr-webshell2 lr-webshell3 lr-webshell4 2>/dev/null")
        if not was_active:
            sh("systemctl stop nginx")


# ── L2-4: Landlock en nginx de verdad, roto por una actualización de su configuración y curado por la prueba ────
def _seed_profile(unit: str, execs: list[str]) -> None:
    from arx import config
    from arx.modules import profile
    st = profile.load() or {}
    st.setdefault("subjects", {})[f"system.slice/{unit}"] = {
        "unit": unit, "status": "fixed", "mode": "fixed", "exec_until": "2020-01-01T00:00:00+00:00",
        "execs": execs, "dest": {"tcp|0.0.0.0/0|443": 1}}
    config.write_json(profile._state_path(), st)


def part_landlock() -> None:
    from arx.modules import landlock
    print("── landlock (L2-4)")
    if landlock.available() < 1 or not shutil.which("nginx") or not shutil.which("auditctl"):
        ko("landlock: hace falta Landlock, nginx y auditctl")
        return
    unit, conf, newdir = "nginx.service", "/etc/nginx/conf.d/lr-landlock.conf", "/var/log/nginx-lr"
    app_unit, app_dir = "lr-app.service", "/opt/lr-app"
    try:
        sh("systemctl start nginx", True)
        _seed_profile(unit, ["/usr/sbin/nginx"])
        policy, why = landlock.build_policy(unit)
        check("la política de nginx se construye (con lecturas)", bool(policy) and bool(policy.get("reads")), why)
        check("y no deja leer /home ni /root", policy and "/home" not in policy["reads"] and
              "/root" not in policy["reads"], str(policy.get("reads") if policy else None))
        res = landlock.apply(f"landlock:{unit}")
        check("se aplica con el lanzador", os.path.exists(os.path.join(landlock.dropin_dir(unit), landlock.DROPIN)),
              res)
        sh("systemctl restart nginx")
        log = sh("journalctl -u nginx -n 20 --no-pager --since -10min").stdout
        check("nginx arranca confinado", sh("systemctl is-active nginx").stdout.strip() == "active" and
              "confined by Landlock" in log, log[-300:])
        # una actualización (de root) que añade un registro en un directorio nuevo: Landlock lo niega
        os.makedirs(newdir, exist_ok=True)
        with open(conf, "w") as f:
            f.write(f"error_log {newdir}/error.log;\n")
        sh("systemctl restart nginx")
        time.sleep(1.5)
        check("con la configuración nueva no arranca (Landlock niega el registro nuevo)",
              sh("systemctl is-active nginx").stdout.strip() != "active")
        show = landlock._show(unit, ("User",))
        f = landlock.trial_and_heal(unit, show)
        check("la prueba bajo la auditoría lo ve y lo AMPLÍA (lo declara la configuración de root)",
              bool(f) and f.get("kind") == "landlock_healed", str(f))
        time.sleep(1.5)
        check("nginx arranca, sigue confinado", sh("systemctl is-active nginx").stdout.strip() == "active" and
              os.path.exists(os.path.join(landlock.dropin_dir(unit), landlock.DROPIN)))
        # un servicio cuyo código controla un intruso: pide escribir donde nadie lo declara → se queda confinado
        os.makedirs(app_dir, exist_ok=True)
        os.makedirs("/var/lib/lr-loot", exist_ok=True)
        os.chmod("/var/lib/lr-loot", 0o777)
        with open(f"{app_dir}/run.py", "w") as f2:
            f2.write("import sys,time\ntry:\n    open('/var/lib/lr-loot/x','w').write('x')\nexcept OSError:\n"
                     "    sys.exit(1)\ntime.sleep(3600)\n")
        with open(f"/etc/systemd/system/{app_unit}", "w") as f3:
            f3.write(f"[Service]\nUser=nobody\nExecStart={os.path.realpath(sys.executable)} {app_dir}/run.py\n")
        sh("systemctl daemon-reload")
        _seed_profile(app_unit, [os.path.realpath(sys.executable)])
        with mock_exposed():
            res = landlock.apply(f"landlock:{app_unit}")
        sh(f"systemctl restart {app_unit}")
        time.sleep(1.5)
        check("el servicio del «intruso» no arranca confinado", sh(f"systemctl is-active {app_unit}").stdout.strip()
              != "active", res)
        f = landlock.trial_and_heal(app_unit, landlock._show(app_unit, ("User",)))
        check("la prueba ve lo negado, nada lo legitima: el confinamiento se queda", bool(f) and
              f.get("kind") == "landlock_suspect" and "/var/lib/lr-loot" in f.get("detail", "") and
              os.path.exists(os.path.join(landlock.dropin_dir(app_unit), landlock.DROPIN)), str(f))
        check("la regla de auditoría temporal ya no está", landlock.TRIAL_KEY not in sh("auditctl -l").stdout)
    finally:
        for u in (unit, app_unit):
            try:
                landlock.revert(f"landlock:{u}")
            except Exception:  # noqa: BLE001
                pass
        sh(f"systemctl stop {app_unit}")
        for path in (conf, f"/etc/systemd/system/{app_unit}"):
            try:
                os.unlink(path)
            except OSError:
                pass
        shutil.rmtree(newdir, True)
        shutil.rmtree(app_dir, True)
        shutil.rmtree("/var/lib/lr-loot", True)
        sh("systemctl daemon-reload")
        sh("systemctl restart nginx")
        sh("systemctl stop nginx")


# ── L2-12: el linaje de nacimiento con el conector de procesos de verdad (unshare + nsenter + doble fork) ──────
def part_lineage() -> None:
    import threading as _th

    from arx.modules import born, ctrescape, execwatch
    print("── lineage (L2-12)")
    born._alive.clear()
    stop = _th.Event()
    sock = execwatch._subscribe()
    sock.settimeout(0.5)

    def pump():
        while not stop.is_set():
            try:
                born.feed(sock.recv(1 << 16))
            except OSError:
                continue
    t = _th.Thread(target=pump, daemon=True)
    t.start()
    ctr = None
    try:
        # el «contenedor privilegiado»: espacios de pids y de montaje propios, con los del host a mano (como un
        # contenedor con /proc del host o --privileged); su init espera la señal para hacer el escape
        # Entrar en un espacio de pids ANTECESOR no se puede (setns da EINVAL, comprobado): el escape «a todos los
        # espacios del host» es el de un contenedor con --pid=host (o privilegiado con él), que entra en el montaje del
        # host. El «contenedor»: su propio espacio de montaje, el pid del host.
        ctr = subprocess.Popen(["unshare", "--mount", "--fork", "sh", "-c",
                                "read go; nsenter -t 1 -m -- sh -c 'setsid sleep 301 >/dev/null 2>&1 & exit'; "
                                "sleep 30"], stdin=subprocess.PIPE, text=True)
        time.sleep(0.8)
        inner = [int(p) for p in sh(f"pgrep -P {ctr.pid}").stdout.split()]
        check("el «contenedor» tiene su propio espacio de montaje",
              bool(inner) and ctrescape._ns(inner[0], "mnt") != ctrescape._ns(1, "mnt"), str(inner))
        born.mark_box(inner[0], "lab-box")   # lo que hace execwatch al verlo hacer exec en un contenedor
        ctr.stdin.write("go\n")
        ctr.stdin.flush()
        time.sleep(1.5)
        orphan = [int(p) for p in sh("pgrep -f '^sleep 301$'").stdout.split()
                  if sh(f"awk '{{print $4}}' /proc/{p}/stat").stdout.strip() == "1"]
        ppid = sh(f"awk '{{print $4}}' /proc/{orphan[0]}/stat").stdout.strip() if orphan else "?"
        check("el doble fork deja al nieto en el espacio de pids y de montaje del host, adoptado por el init del host "
              "(no por un subreaper del «contenedor»)", bool(orphan) and ppid == "1" and
              ctrescape._ns(orphan[0], "pid") == ctrescape._ns(1, "pid") and
              ctrescape._ns(orphan[0], "mnt") == ctrescape._ns(1, "mnt"), f"{orphan} ppid {ppid}")
        for _ in range(30):   # los avisos se leen en otro hilo: se les da tiempo
            if not orphan or born.box_of(orphan[0]):
                break
            time.sleep(0.1)
        check("el conector de procesos dejó su contenedor de nacimiento (heredado en cada fork)",
              bool(orphan) and born.box_of(orphan[0]) == "lab-box", str(orphan and born._alive.get(orphan[0])))
        got = ctrescape.lineage_escapes()
        check("y el barrido lo encuentra: nacido en el contenedor, vive fuera", any(o["pid"] in orphan for o in got),
              str(got))
    finally:
        stop.set()
        sh("for p in $(pgrep -x sleep); do grep -q 301 /proc/$p/cmdline && kill -9 $p; done")
        if ctr:
            ctr.kill()
        sock.close()
        born._alive.clear()


# ── L2-4: UDP de Landlock con ABI ≥ 10, de verdad ───────────────────────────────────────────────────────────────
def part_landlock_udp() -> None:
    from arx.modules import landlock
    print("── landlock-udp (L2-4, ABI ≥ 10)")
    abi = landlock.available()
    if abi < 10:
        print(f"(este núcleo tiene Landlock ABI {abi}: la parte UDP necesita la 10; se prueba que se recorta)")
        _hfs, hn, _s, _r = landlock.ll_plan({"net": True, "udp_connect": [53], "paths": []}, abi)
        check("con ABI < 10 los derechos UDP se recortan", not hn & (landlock.NET_BIND_UDP |
                                                                      landlock.NET_CONNECT_SEND_UDP))
        return
    code = ("import os,socket,sys\n"
            f"sys.path.insert(0,{os.path.join(REPO, 'src')!r})\n"
            "from arx.modules import landlock\n"
            "pol={'net':True,'bind':[],'connect':[443],'udp_connect':[53],'udp_bind':[],'paths':[],'handled_fs':0,"
            "'nnp':True}\n"
            "ok,why=landlock.ll_restrict(pol)\nprint('restrict',ok,why)\n"
            "def tryit(f):\n  try:\n    f();return 'ok'\n  except PermissionError:\n    return 'EACCES'\n"
            "  except OSError as e:\n    return 'err%d'%e.errno\n"
            "u=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\n"
            "print('send53',tryit(lambda:u.sendto(b'x',('127.0.0.1',53))))\n"
            "print('send9999',tryit(lambda:u.sendto(b'x',('127.0.0.1',9999))))\n"
            "b=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\n"
            "print('bind5000',tryit(lambda:b.bind(('127.0.0.1',5000))))\n"
            "t=socket.socket()\n"
            "print('tcp8080',tryit(lambda:t.connect(('127.0.0.1',8080))))\n")
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=30)
    out = dict(line.split(" ", 1) for line in r.stdout.splitlines() if " " in line)
    check(f"el lanzador confina con ABI {abi}, UDP incluido", out.get("restrict", "").startswith("True"),
          r.stdout + r.stderr)
    check("UDP al 53 (aprendido) sale", out.get("send53") == "ok", str(out))
    check("UDP a un puerto no aprendido (9999) se niega: EACCES", out.get("send9999") == "EACCES", str(out))
    check("bind UDP a un puerto no aprendido se niega (el efímero sí: lo usó el envío al 53)",
          out.get("bind5000") == "EACCES", str(out))
    check("TCP sigue como antes (connect a un puerto no aprendido: EACCES)", out.get("tcp8080") == "EACCES",
          str(out))


# ── L2-4: el arranque de prueba SIN auditd (auditoría del núcleo por netlink) ─────────────────────────────────
def part_landlock_noauditd() -> None:
    from arx.modules import auditnl, landlock
    print("── landlock-noauditd (L2-4)")
    if landlock.available() < 1 or not shutil.which("nginx"):
        ko("landlock-noauditd: hace falta Landlock y nginx")
        return
    unit, conf, newdir = "nginx.service", "/etc/nginx/conf.d/lr-landlock.conf", "/var/log/nginx-lr"
    auditd_was = sh("systemctl is-active --quiet auditd").returncode == 0
    st0 = auditnl.status() or {}
    try:
        sh("service auditd stop || systemctl stop auditd")
        auditnl.set_enabled(0)                    # como en Debian o Ubuntu sin auditd: la auditoría apagada
        st = auditnl.status() or {}
        check("auditd parado y la auditoría del núcleo apagada", not st.get("pid") and not st.get("enabled"), str(st))
        sh("systemctl start nginx", True)
        _seed_profile(unit, ["/usr/sbin/nginx"])
        landlock.apply(f"landlock:{unit}")
        sh("systemctl restart nginx")
        os.makedirs(newdir, exist_ok=True)
        with open(conf, "w") as f:
            f.write(f"error_log {newdir}/error.log;\n")
        sh("systemctl restart nginx")
        time.sleep(1.5)
        check("con la configuración nueva no arranca", sh("systemctl is-active nginx").stdout.strip() != "active")
        f = landlock.trial_and_heal(unit, landlock._show(unit, ("User",)))
        check("sin auditd, la prueba (netlink) lo ve y lo AMPLÍA", bool(f) and f.get("kind") == "landlock_healed",
              str(f))
        time.sleep(1.5)
        check("nginx arranca, sigue confinado", sh("systemctl is-active nginx").stdout.strip() == "active")
        st = auditnl.status() or {}
        check("la auditoría vuelve a quedar como estaba (apagada) y sin la regla temporal",
              not st.get("enabled") and landlock.TRIAL_KEY not in sh("auditctl -l 2>/dev/null").stdout, str(st))
    finally:
        try:
            landlock.revert(f"landlock:{unit}")
        except Exception:  # noqa: BLE001
            pass
        for path in (conf,):
            try:
                os.unlink(path)
            except OSError:
                pass
        shutil.rmtree(newdir, True)
        sh("systemctl daemon-reload")
        sh("systemctl restart nginx; systemctl stop nginx")
        auditnl.set_enabled(int(st0.get("enabled") or 0))
        if auditd_was:
            sh("service auditd start || systemctl start auditd")


class mock_exposed:   # noqa: N801 - el servicio del lab no escucha: apply no lo necesita
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


# ── revisión, punto 8: una orden que llega y una shell al momento (tcpi_last_data_recv de verdad) ─────────────────
def part_cmdarrival() -> None:
    from arx.modules import beacon, dnstunnel, flowwatch
    print("── cmdarrival (revisión, punto 8)")
    netns_pair("lrpeer", "lrv0", "lrv1", "10.77.0.1", "10.77.0.2")
    server = subprocess.Popen(["ip", "netns", "exec", "lrpeer", sys.executable, "-c",
                               "import socket,time\ns=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)\n"
                               "s.bind(('10.77.0.2',4444));s.listen(4)\nc,_=s.accept()\n"
                               "for i in range(2):\n time.sleep(2);c.sendall(b'run\\n')\n"
                               "time.sleep(30)\n"])
    time.sleep(0.5)
    # como en el servicio: el vigía del DNS ya miraba (un tramo vigilado desde antes) y hubo un muestreo de conexiones
    # antes de que esta se abriera. «Nadie la resolvió» se afirma con lo visto mientras se abría (_dns_saw_opening):
    # con solo «escuchando» y sin tramo ni muestreo anterior, no se sabe y la orden sale media
    dnstunnel.set_listening(True, now=time.time() - 1)
    flowwatch._state["last_round"] = time.time()
    implant = subprocess.Popen([sys.executable, "-c",
                                "import os,socket,subprocess,time\nos.setgid(65534);os.setuid(65534)\n"
                                "s=socket.create_connection(('10.77.0.2',4444))\n"
                                "for i in range(2):\n s.recv(16);subprocess.Popen(['/bin/sh','-c','sleep 4; true'])\n"
                                "time.sleep(30)\n"])
    beacon._skipped["10.77.0.2"] = False   # el lab usa una red privada: aquí cuenta como Internet
    flowwatch._cmd.clear()
    flowwatch._state["told_cmd"] = {}
    seen, hits, t0 = set(), [], time.time()
    try:
        while time.time() - t0 < 10 and len(hits) < 2:
            r = sh(f"pgrep -P {implant.pid} -x sh")
            for pid in [int(x) for x in r.stdout.split()]:
                if pid in seen:
                    continue
                seen.add(pid)
                flowwatch._cmd_budget.update(t=0.0, n=0)
                flowwatch._cmd_socks.update(at=-1e9)
                hit = flowwatch.note_exec(pid)
                if hit:
                    hits.append(hit)
            time.sleep(0.05)
        check("el núcleo dice que acaba de llegar algo al socket del dueño (tcpi_last_data_recv) cuando arranca la shell",
              len(hits) == 2 and all(h["dst"] == "10.77.0.2" and h["shell"] in ("sh", "bash", "dash") for h in hits),
              str(hits))
        found, _ = flowwatch.command_findings(False, (), time.time())
        check("dos órdenes hacia una IP sin DNS: c2_command alto, del programa que tiene el socket",
              [(f["kind"], f["sev"]) for f in found] == [("c2_command", "high")] and
              found[0]["target"]["pid"] == implant.pid, str(found))
        quiet = flowwatch.dump_tcp(outbound_only=True) or []
        mine = [x for x in quiet if x["dst"] == "10.77.0.2" and x["dport"] == 4444]
        time.sleep(2.5)
        later = [x for x in (flowwatch.dump_tcp(outbound_only=True) or []) if x["dst"] == "10.77.0.2"]
        check("sin nada nuevo, lo recibido se aleja (last_data_recv crece)",
              mine and later and later[0]["last_data_recv"] > mine[0]["last_data_recv"] + 2000,
              f"{[x.get('last_data_recv') for x in mine]} → {[x.get('last_data_recv') for x in later]}")
    finally:
        for p in (implant, server):
            p.kill()
        sh(f"pkill -P {implant.pid}")
        beacon._skipped.pop("10.77.0.2", None)
        dnstunnel._state["listening"] = False
        sh("ip netns del lrpeer")
        sh("ip link del lrv0")


# ── revisión (ronda 2): lighttpd (root que baja a su cuenta) y Caddy (User=caddy) escriben su propio registro ────
def part_webservers() -> None:
    from arx.modules import weblog
    print("── webservers (revisión, ronda 2)")
    servers, lighttpd_user = [], "root"
    if shutil.which("lighttpd") and os.path.isdir("/etc/lighttpd"):
        conf = "/etc/lighttpd/lr-lab.conf"
        os.makedirs("/var/log/lighttpd", exist_ok=True)
        user = "lighttpd" if sh("id -u lighttpd").returncode == 0 else "www-data"
        sh(f"chown {user} /var/log/lighttpd")
        lighttpd_user = user
        with open(conf, "w") as f:
            f.write(f'server.document-root = "/var/www"\nserver.port = 8009\nserver.username = "{user}"\n'
                    f'server.groupname = "{user}"\nserver.modules += ( "mod_accesslog", "mod_cgi" )\n'
                    'server.use-ipv6 = "disable"\naccesslog.filename = "/var/log/lighttpd/lr-access.log"\n'
                    f'cgi.assign = ( ".py" => "{sys.executable}" )\n')
        sh("mkdir -p /var/www")
        servers.append(("lighttpd", "lr-lighttpd", f"{shutil.which('lighttpd')} -D -f {conf}", 8009,
                        "/var/log/lighttpd/lr-access.log", ""))
    if shutil.which("caddy") and sh("id -u caddy").returncode == 0:
        os.makedirs("/var/log/caddy", exist_ok=True)
        sh("chown caddy:caddy /var/log/caddy")
        with open("/etc/caddy/lr-Caddyfile" if os.path.isdir("/etc/caddy") else "/tmp/lr-Caddyfile", "w") as f:
            f.write(":8008 {\n\troot * /var/www\n\tfile_server\n\tlog {\n\t\toutput file /var/log/caddy/lr-access.log\n"
                    "\t}\n}\n")
            cf = f.name
        servers.append(("caddy", "lr-caddy", f"{shutil.which('caddy')} run --config {cf} --adapter caddyfile", 8008,
                        "/var/log/caddy/lr-access.log", "-p User=caddy -p Group=caddy -E HOME=/var/lib/caddy -E XDG_DATA_HOME=/var/lib/caddy -E XDG_CONFIG_HOME=/var/lib/caddy"))
    if not servers:
        print("(ni lighttpd ni caddy instalados: se salta)")
        return
    try:
        check("el grupo fanotify arranca", weblog.start())
        for name, unit, cmd, port, log, extra in servers:
            sh(f"touch {log}; chown {'caddy' if name == 'caddy' else lighttpd_user} {log}")
            sh(f"systemctl stop {unit}; systemctl reset-failed {unit}")
            r = sh(f"systemd-run --quiet --unit={unit} {extra} {cmd}")
            time.sleep(2.0)
            main = int(sh(f"systemctl show -p MainPID --value {unit}").stdout.strip() or 0)
            weblog.watch([log])
            weblog.note_read(log)
            time.sleep(0.4)
            weblog.drain()
            weblog._foreign.clear()
            weblog._pending.clear()
            sh(f"curl -s -o /dev/null http://127.0.0.1:{port}/lr; curl -s -o /dev/null http://127.0.0.1:{port}/lr2")
            time.sleep(1.0)
            weblog.note_read(log)
            time.sleep(0.4)
            v = weblog.writer(main)[0] if main else None
            check(f"{name}: su proceso principal (uid {sh(f'ps -o uid= -p {main}').stdout.strip()}) es de fiar",
                  v == "trusted", f"{v} {r.stderr}")
            check(f"{name}: su propio registro es de fiar, sin web_log_forged", weblog.trusted(log) is True and
                  not weblog._pending, str(weblog._pending))
            if name == "lighttpd":
                _cgi_impostors(main, port)
    finally:
        for name, unit, cmd, port, log, extra in servers:
            sh(f"systemctl stop {unit}")
            sh(f"rm -f {log} /etc/lighttpd/lr-lab.conf /etc/caddy/lr-Caddyfile /tmp/lr-Caddyfile")


def _cgi_impostors(main: int, port: int) -> None:
    """Revisión (ronda 3): un CGI, hijo directo del MainPID de lighttpd, que hace exec de OTRO servidor de la lista
    (caddy) o del mismo lighttpd con su configuración: no es de fiar."""
    from arx.modules import weblog
    enforcing = sh("getenforce").stdout.strip() == "Enforcing"
    if enforcing:
        sh("setenforce 0")   # el CGI de python bajo httpd_t; solo durante esta comprobación
    other = "/var/www/lr-other.conf"
    with open(other, "w") as f:
        f.write('server.document-root = "/var/www"\nserver.port = 8098\nserver.bind = "127.0.0.1"\n')
    # el de la prueba del revisor (caddy). Un lighttpd lanzado así sale al momento y lighttpd responde 500: el caso de
    # «el mismo fichero con otra orden» lo cubren las pruebas unitarias (test_0112_limred_weblog)
    variants = []
    if shutil.which("caddy"):
        variants.append(("caddy", [shutil.which("caddy"), "run", "--adapter", "caddyfile", "--config",
                                   "/var/www/lr-cf"]))
        with open("/var/www/lr-cf", "w") as f:
            f.write(":8097 {\n\trespond ok\n}\n")
    try:
        for what, argv in variants:
            with open("/var/www/lr-x.py", "w") as f:
                f.write(f"import os\nos.environ['XDG_DATA_HOME'] = os.environ['XDG_CONFIG_HOME'] = '/tmp'\n"
                        "os.dup2(os.open('/dev/null', os.O_RDWR), 0)\n"   # la salida, abierta: lighttpd espera
                        "os.dup2(os.open('/tmp/lr-impostor.err', os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o666), 2)\n"
                        f"os.execv({argv[0]!r}, {argv!r})\n")
            os.chmod("/var/www/lr-x.py", 0o755)
            req = subprocess.Popen(["curl", "-s", "-i", "-m", "8", f"http://127.0.0.1:{port}/lr-x.py"],
                                   stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
            evil = None
            for _ in range(30):
                kids = [int(x) for x in sh(f"pgrep -P {main}").stdout.split()]
                evil = next((k for k in kids if os.path.basename(os.readlink(f"/proc/{k}/exe")) in
                             ("caddy", "lighttpd")), None) if kids else None
                if evil:
                    break
                time.sleep(0.2)
            weblog._state["verdicts"].clear()
            v = weblog.writer(evil)[0] if evil else None
            seen = sh(f"pgrep -a -P {main}").stdout
            if evil:
                sh(f"kill {evil}")
            try:
                answer = (req.communicate(timeout=10)[0] or "")[:120]
            except subprocess.TimeoutExpired:
                req.kill()
                answer = "(sin respuesta)"
            check(f"un CGI de lighttpd que hace exec de {what} no es de fiar", v == "foreign",
                  f"pid {evil}: {v} · hijos: {seen!r} · {answer!r} · {sh('tail -3 /tmp/lr-impostor.err').stdout}")
    finally:
        sh("rm -f /var/www/lr-x.py /var/www/lr-other.conf /var/www/lr-cf /tmp/lr-impostor.err")
        if enforcing:
            sh("setenforce 1")


# ── revisión (ronda 2): la unidad REAL arranca (SELinux: 226/NAMESPACE con un fichero de /proc/sys) ───────────────
UNIT_PROBE = r"""
import os, sys
if sys.argv[1:2] == ["service"]:
    sys.exit(0)   # ExecStopPost: nada que hacer en la sonda
out = []
def tryw(path):
    try:
        v = open(path).read()
        with open(path, "w") as f:
            f.write(v)
        return "rw"
    except OSError as e:
        return "ro" if e.errno == 30 else "err%d" % e.errno
out.append("syncookies=" + tryw("/proc/sys/net/ipv4/tcp_syncookies"))
out.append("kernel=" + tryw("/proc/sys/kernel/sysrq"))
out.append("cgroup=" + open("/proc/self/cgroup").read().strip().split("::")[-1])
open("/run/arx-labunit.out", "w").write(" ".join(out) + "\n")
import time
time.sleep(600)
"""


def part_unit() -> None:
    from arx.modules import service
    print("── unit (revisión, ronda 2: la unidad real)")
    probe, unit = "/usr/local/libexec/arx-labunit.py", "arx-labunit.service"
    os.makedirs(os.path.dirname(probe), exist_ok=True)
    with open(probe, "w") as f:
        f.write(UNIT_PROBE)
    sh("rm -f /run/arx-labunit.out")
    text = service.unit_text(f"{sys.executable} {probe}").replace("OnFailure=arx-down.service\n", "")
    with open(f"/etc/systemd/system/{unit}", "w") as f:
        f.write(text)
    sh("restorecon -F /etc/systemd/system/arx-labunit.service /usr/local/libexec/arx-labunit.py 2>/dev/null")
    sh("systemctl daemon-reload")
    try:
        r = sh(f"systemctl start {unit}")
        for _ in range(40):
            if os.path.exists("/run/arx-labunit.out"):
                break
            time.sleep(0.25)
        st = sh(f"systemctl show -p ActiveState,Result,ExecMainStatus {unit}").stdout.split()
        got = open("/run/arx-labunit.out").read().split() if os.path.exists("/run/arx-labunit.out") else []
        selinux = sh("getenforce").stdout.strip() or "sin SELinux"
        check(f"la unidad real arranca ({selinux}; sin 226/NAMESPACE) y su programa corre", "ActiveState=active" in st
              and bool(got), f"{st} {r.stderr} {sh(f'journalctl -u {unit} -n 5 --no-pager --since -10min').stdout[-400:]}")
        check("escribe tcp_syncookies (activar SYN cookies ante una inundación)", "syncookies=rw" in got, str(got))
        check("el resto de /proc/sys sigue de solo lectura (kernel.sysrq)", "kernel=ro" in got, str(got))
    finally:
        sh(f"systemctl stop {unit}")
        sh(f"rm -f /etc/systemd/system/{unit} {probe} /run/arx-labunit.out")
        sh("systemctl daemon-reload")


# ── revisión (ronda 2): Arx muere a mitad de una prueba de Landlock; la parada (ExecStopPost) lo deja como estaba ──
def part_trialkill() -> None:
    from arx.modules import auditnl, landlock
    print("── trialkill (revisión, ronda 2)")
    st0 = auditnl.status() or {}
    rules0 = sorted(r.hex() for r in auditnl.task_never_rules() or [])
    if st0.get("failure") == 2:
        ko("trialkill: la auditoría está en «-f 2» (pánico)")
        return
    turned_off = False
    if st0.get("enabled") == 1 and not rules0:
        auditnl.set_enabled(0)   # sin «never» que quitar: que la prueba tenga que ENCENDER la auditoría
        turned_off = True
    with open("/etc/systemd/system/lr-trialsvc.service", "w") as f:
        f.write("[Service]\nUser=nobody\nExecStart=/bin/sleep 30\n")
    sh("systemctl daemon-reload")
    env = ["-E", f"ARX_STATE_DIR={os.environ['ARX_STATE_DIR']}", "-E", f"ARX_CONFIG_DIR={os.environ['ARX_CONFIG_DIR']}",
           "-E", "ARX_LANG=es"]
    src = os.path.join(REPO, "src")
    scripts = tempfile.mkdtemp(prefix="limred-trialkill-")
    with open(os.path.join(scripts, "trial.py"), "w") as f:
        f.write(f"import sys\nsys.path.insert(0, {src!r})\nfrom arx.modules import landlock\n"
                "landlock._trial('lr-trialsvc.service', {'User': 'nobody'})\n")
    with open(os.path.join(scripts, "stop.py"), "w") as f:   # lo que hace la unidad real al parar
        f.write(f"import sys\nsys.path.insert(0, {src!r})\nfrom arx.modules import service\nservice.stopped(env={{}})\n")
    held = os.path.join(os.environ["ARX_STATE_DIR"], "audit-held.json")
    try:
        sh("systemctl reset-failed lr-arxk.service")
        r = sh(f"systemd-run --quiet --unit=lr-arxk {' '.join(env)} "
               f"-p ExecStopPost='{sys.executable} {scripts}/stop.py' {sys.executable} {scripts}/trial.py")
        for _ in range(40):
            if os.path.exists(held):
                break
            time.sleep(0.25)
        time.sleep(0.5)
        mid = auditnl.status() or {}
        changed = (rules0 and not auditnl.task_never_rules()) or (turned_off and mid.get("enabled") == 1)
        check("a mitad de la prueba: «never» quitado o auditoría encendida, y apuntado en disco",
              bool(changed) and os.path.exists(held), f"{mid} {r.stderr}")
        sh("systemctl kill -s KILL lr-arxk.service")
        for _ in range(40):
            if sh("systemctl is-active --quiet lr-arxk.service").returncode != 0:
                break
            time.sleep(0.25)
        time.sleep(1.0)
        after = auditnl.status() or {}
        back = sorted(r.hex() for r in auditnl.task_never_rules() or []) == rules0 and \
            (not turned_off or after.get("enabled") == 0)
        check("tras SIGKILL, la parada (ExecStopPost: service stopped) lo deja como estaba", back and
              not os.path.exists(held) and landlock.TRIAL_KEY not in str([x.get("key") for x in auditnl.list_rules()
                                                                           or []]), f"{after}")
        # -F ppid=1: un proceso de esa cuenta que no es el principal no llena la auditoría en esa ventana
        datas = [auditnl.rule_data(65534, landlock.TRIAL_KEY, e) for e in (-13, -1)]
        h = auditnl.hold(True)
        added = [d for d in datas if auditnl.rule(True, d)]
        with auditnl.Reader(landlock.TRIAL_KEY) as rd:
            sh("setpriv --reuid=65534 --regid=65534 --clear-groups python3 -c "
               "\"import os,time\nt=time.time()\nwhile time.time()-t<1.5:\n try: os.kill(1,0)\n except OSError: pass\"")
        for d in added:
            auditnl.rule(False, d)
        auditnl.release(h)
        keyed = [x for x in rd.records if landlock.TRIAL_KEY in x[2] and "op=add_rule" not in x[2] and
                 "op=remove_rule" not in x[2]]   # los CONFIG_CHANGE de poner y quitar las reglas no cuentan
        check("-F ppid=1: miles de EPERM de otro proceso de la cuenta, ningún registro de la prueba",
              len(added) == len(datas) and not keyed, f"{len(keyed)} registros: {[k[2][:300] for k in keyed[:2]]}")
    finally:
        sh("systemctl stop lr-arxk.service lr-trialsvc.service")
        sh("rm -f /etc/systemd/system/lr-trialsvc.service")
        shutil.rmtree(scripts, True)
        sh("systemctl daemon-reload")
        auditnl.restore_held()
        if turned_off:
            auditnl.set_enabled(1)


# ── 0.1.2: `sh -c «un comando»`: dash se convierte en el comando; la orden se atribuye a la shell siempre ─────────
def part_cmddash(orders: int = 8) -> None:
    """Un cliente recibe órdenes y ejecuta cada una con `sh -c id` y `bash -c id`, por turnos (bash, y dash en algunas
    distribuciones, se convierten en `id` en el mismo proceso, que termina y se recoge al momento). Con los avisos de
    verdad (netlink y fanotify, cada uno en su hilo, como en el guardián), cada orden cuenta: ninguna se pierde porque
    /proc ya diga `id` o nada."""
    from arx.modules import beacon, born, execfanwatch, execwatch, flowwatch
    print("── cmddash (0.1.2)")
    mode = execfanwatch.start("")
    if mode not in ("full", "partial"):
        ko("fanotify de exec disponible", mode)
        return
    netns_pair("lrpeer", "lrv0", "lrv1", "10.77.0.1", "10.77.0.2")
    server = subprocess.Popen(["ip", "netns", "exec", "lrpeer", sys.executable, "-c",
                               "import socket,time\ns=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)\n"
                               "s.bind(('10.77.0.2',4444));s.listen(4)\nc,_=s.accept()\n"
                               f"for i in range({orders}):\n time.sleep(1.5);c.sendall(b'run\\n')\n"
                               "time.sleep(30)\n"])
    time.sleep(0.5)
    stop = threading.Event()

    def netlink():
        sock = execwatch._subscribe()
        sock.settimeout(0.5)
        while not stop.is_set():
            try:
                data = sock.recv(65536)
            except OSError:
                continue
            born.feed(data)
            for what, pid, _ts in execwatch.parse_all(data):
                if what == execwatch.PROC_EVENT_EXEC:
                    flowwatch.note_exec(pid)
        sock.close()
    beacon._skipped["10.77.0.2"] = False
    flowwatch._cmd.clear()
    t = threading.Thread(target=netlink, daemon=True)
    t.start()
    implant = subprocess.Popen([sys.executable, "-c",
                                "import os,socket,subprocess\nos.setgid(65534);os.setuid(65534)\n"
                                "s=socket.create_connection(('10.77.0.2',4444))\n"
                                f"for i in range({orders}):\n s.recv(16);subprocess.run([('/bin/sh','/bin/bash')[i % 2],'-c',"
                                "'id'],stdout=subprocess.DEVNULL)\n"])
    try:
        implant.wait(timeout=orders * 1.5 + 15)
        time.sleep(1.0)
        got = [(e["n"], e["shells"]) for (uid, _exe, dst, port), e in flowwatch._cmd.items()
               if dst == "10.77.0.2" and port == 4444]
        check(f"las {orders} órdenes, atribuidas a la shell aunque ya fuera «id» (o ya no estuviera)",
              got and got[0][0] == orders and set(got[0][1]) <= {"sh", "dash", "bash"}, str(got))
    finally:
        stop.set()
        t.join(2)
        for p in (implant, server):
            p.kill()
        execfanwatch.stop()
        beacon._skipped.pop("10.77.0.2", None)
        sh("ip netns del lrpeer")
        sh("ip link del lrv0")


PARTS_ALL = {"cmddash": part_cmddash, "ownmark": part_ownmark, "scanpass": part_scanpass, "ctdump": part_ctdump, "flows": part_flows,
             "sshwire": part_sshwire, "weblog": part_weblog, "landlock": part_landlock, "lineage": part_lineage,
             "landlock-udp": part_landlock_udp, "landlock-noauditd": part_landlock_noauditd,
             "cmdarrival": part_cmdarrival, "unit": part_unit, "trialkill": part_trialkill,
             "webservers": part_webservers}


UNIT_PROPS = {"ProtectClock", "ReadOnlyPaths", "ReadWritePaths", "RestrictSUIDSGID", "LockPersonality", "MemoryMin",
              "MemoryLow", "MemoryHigh", "MemoryMax", "CPUQuota", "CPUWeight", "IOWeight", "TasksMax", "OOMScoreAdjust"}


def unit_props() -> list[str]:
    """Las propiedades de aislamiento y de recursos de la unidad REAL (service.unit_text), para systemd-run."""
    from arx.modules import service
    out, inside = [], False
    for line in service.unit_text("/usr/bin/arx").splitlines():
        if line.startswith("["):
            inside = line == "[Service]"
            continue
        key = line.split("=", 1)[0]
        if inside and key in UNIT_PROPS:
            out += ["-p", line]
    return out


def run_in_unit() -> int:
    """Este mismo lab, dentro de arx.service (systemd-run con las propiedades de la unidad real). Su salida, por un
    fichero (`--pipe` falla sin terminal con systemd 259)."""
    out = "/run/limred-in-unit.log"
    sh(f"systemctl reset-failed arx.service; rm -f {out}")
    argv = ["systemd-run", "--unit=arx", "--quiet", "--wait", "--collect", "-E", "ARX_LAB_IN_UNIT=1",
            "-p", f"StandardOutput=file:{out}", "-p", f"StandardError=file:{out}",
            *unit_props(), sys.executable, "-u", os.path.abspath(__file__), REPO,
            *[a for a in sys.argv[1:] if not a.startswith("--") and a != REPO]]
    rc = subprocess.run(argv).returncode
    try:
        print(open(out, encoding="utf-8", errors="replace").read(), end="")
    except OSError:
        print(f"(sin salida en {out})")
    return rc


def main() -> int:
    if not IN_UNIT:
        safety()   # dentro de la unidad, ya lo comprobó quien la lanzó
    if IN_UNIT_FLAG and not IN_UNIT:
        return run_in_unit()
    print(f"kernel {os.uname().release} · {sh('nft --version').stdout.strip()} · python {sys.version.split()[0]}"
          f"{' · DENTRO de arx.service' if IN_UNIT else ''}")
    for name in PARTS or list(PARTS_ALL):
        fn = PARTS_ALL.get(name)
        if fn is None:
            print(f"(parte desconocida: {name})")
            continue
        try:
            fn()
        except Exception as e:  # noqa: BLE001
            ko(f"{name}: excepción", repr(e))
    for d in (os.environ["ARX_STATE_DIR"], os.environ["ARX_CONFIG_DIR"]):
        shutil.rmtree(d, True)
    print(f"── {RESULTS['pass']} pasan, {RESULTS['fail']} fallan")
    return 1 if RESULTS["fail"] else 0


if __name__ == "__main__":
    sys.exit(main())
