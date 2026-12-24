"""Ayudante de lab/contencion-nft-lab.sh (0.1.2 · contención-identidad): los pequeños programas de la prueba de kernel
real, cada uno con su orden. Corre como root, con PYTHONPATH apuntando a src/ del repo."""
import socket
import subprocess
import sys
import threading
import time

HOST, NSIP = "10.200.0.1", "10.200.0.2"
HOST6, NSIP6 = "fd00:200::1", "fd00:200::2"
NS2IP, NS3IP = "10.202.0.2", "10.201.0.2"
CUT = 3   # la red cortó la conexión (sin respuesta en el plazo, o un rechazo): lo que se comprueba, y solo eso


def _connect(addr) -> int:
    """0 si conecta; CUT si la red no la deja (se agota el plazo o la rechaza). Cualquier otro error sale como
    traceback (código 1): un «no conecta» que no viene de la red no da por cortada la conexión."""
    try:
        socket.create_connection(addr, timeout=3).close()
    except (socket.timeout, ConnectionRefusedError, ConnectionResetError):
        return CUT
    return 0


def echo_tcp(addr, fam=socket.AF_INET):
    s = socket.socket(fam)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(addr)
    s.listen(16)
    while True:
        c, _ = s.accept()
        threading.Thread(target=lambda c=c: [c.sendall(b) for b in iter(lambda: c.recv(64), b"")], daemon=True).start()


def main(what: str) -> int:
    if what == "setup":                       # la tabla de Arx, montada por el propio Arx
        from arx.modules import response as r
        return 0 if r._nft_setup() and r._nft_setup_scan() else 1
    if what == "serve-host":                  # eco TCP en el host (IPv4 e IPv6)
        threading.Thread(target=echo_tcp, args=((HOST6, 9101), socket.AF_INET6), daemon=True).start()
        echo_tcp((HOST, 9100))
    if what == "serve-ns2":                   # eco TCP detrás del host (forward)
        echo_tcp((NS2IP, 9500))
    if what == "serve-ns3":                   # un UDP que escucha detrás del «atacante» (PMTU)
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.bind((NS3IP, 9600))
        while True:
            u.recvfrom(4096)
    if what == "serve-ns":                    # eco TCP y UDP en el espacio del «atacante»
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.bind((NSIP, 9300))
        threading.Thread(target=lambda: [u.sendto(d, a) for d, a in iter(lambda: u.recvfrom(64), None)],
                         daemon=True).start()
        threading.Thread(target=echo_tcp, args=((NSIP6, 9201), socket.AF_INET6), daemon=True).start()
        threading.Thread(target=echo_tcp, args=((NSIP, 9502),), daemon=True).start()
        echo_tcp((NSIP, 9200))
    if what == "established":                 # una conexión abierta ANTES del bloqueo, que sigue hablando después
        import os
        s = socket.create_connection((HOST, 9100), timeout=3)
        open("/tmp/arxlab-ready", "w").close()
        for flag in ("/tmp/arxlab-blocked", "/tmp/arxlab-flushed"):
            for _ in range(300):
                if os.path.exists(flag):
                    break
                time.sleep(0.1)
            else:
                print("SIN_SEÑAL", flag, flush=True)
                return 1
            if flag.endswith("blocked"):
                s.sendall(b"sigo")
                print("ESTABLISHED_OK" if s.recv(16) == b"sigo" else "ESTABLISHED_KO", flush=True)
        s.sendall(b"otra")
        print("PICKUP_OK" if s.recv(16) == b"otra" else "PICKUP_KO", flush=True)
        return 0
    if what == "block":
        from arx.modules import response as r
        res = r._nft_put("scan_block4", NSIP, 60)
        return res.returncode
    if what == "new-tcp":                     # una conexión nueva: sale 0 si conecta; CUT si la red la corta
        return _connect((HOST, 9100))
    if what == "host-to-ns":                  # lo que inicia el host: su respuesta tiene que llegar
        s = socket.create_connection((NSIP, 9200), timeout=3)
        s.sendall(b"hola")
        return 0 if s.recv(8) == b"hola" else 1
    if what == "udp-ask":                     # una pregunta UDP del host y su respuesta
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.settimeout(3)
        u.sendto(b"q", (NSIP, 9300))
        return 0 if u.recvfrom(8)[0] == b"q" else 1
    if what == "udp-wait":                    # sale 0 si NO llega nada en 3 s
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.bind((HOST, 9301))
        u.settimeout(3)
        try:
            u.recvfrom(8)
            return 1
        except socket.timeout:
            return 0
    if what == "udp-send":
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b"x", (HOST, 9301))
        return 0
    if what == "icmp-unreach" or what == "icmp-unreach6":   # UDP a un puerto cerrado: ECONNREFUSED si el ICMP llega
        fam, dst = (socket.AF_INET6, NSIP6) if what.endswith("6") else (socket.AF_INET, NSIP)
        u = socket.socket(fam, socket.SOCK_DGRAM)
        u.settimeout(2)
        u.connect((dst, 9399))
        for _ in range(3):
            try:
                u.send(b"?")
                u.recv(8)
            except ConnectionRefusedError:
                return 0
            except socket.timeout:
                continue
        return 1
    if what == "pmtu":                        # DF de 1400 bytes hacia detrás del router; el ICMP baja el PMTU a 1280
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.setsockopt(socket.IPPROTO_IP, 10, 2)                  # IP_MTU_DISCOVER = IP_PMTUDISC_DO
        u.connect((NS3IP, 9600))
        for _ in range(5):
            try:
                u.send(b"x" * 1400)
            except OSError:                                    # EMSGSIZE: el kernel ya sabe que el camino es menor
                pass
            time.sleep(0.3)
            mtu = u.getsockopt(socket.IPPROTO_IP, 14)           # IP_MTU
            if mtu <= 1280:
                print("PMTU", mtu)
                return 0
        print("PMTU sin cambiar", u.getsockopt(socket.IPPROTO_IP, 14))
        return 1
    if what == "ping4":                       # eco ICMP iniciado por el host (socket de ping del kernel o crudo)
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
        except OSError:
            return 1
        s.settimeout(2)
        req = bytearray(b"\x08\x00\x00\x00\x12\x34\x00\x01arx")
        csum = sum(int.from_bytes(req[i:i + 2], "big") for i in range(0, len(req) - 1, 2)) + (req[-1] << 8)
        while csum >> 16:
            csum = (csum & 0xFFFF) + (csum >> 16)
        req[2:4] = (~csum & 0xFFFF).to_bytes(2, "big")
        s.sendto(bytes(req), (NSIP, 0))
        end = time.time() + 2
        while time.time() < end:
            try:
                data, (src, _) = s.recvfrom(256)
            except socket.timeout:
                return 1
            if src == NSIP and data[20] == 0 and data[24:26] == b"\x12\x34":
                return 0
        return 1
    if what == "fwd-new":                     # desde el «atacante», a través del host: 0 si conecta, CUT si se corta
        return _connect((NS2IP, 9500))
    if what == "fwd-reply":                   # desde detrás del host hacia el «atacante»: su respuesta cruza
        s = socket.create_connection((NSIP, 9502), timeout=3)
        s.sendall(b"hola")
        return 0 if s.recv(8) == b"hola" else 1
    if what == "block6":                      # el «atacante» en scan_block6: su dirección global y la de enlace
        from arx.modules import response as r
        rc = r._nft_put("scan_block6", NSIP6, 60).returncode
        if len(sys.argv) > 2 and sys.argv[2]:
            rc |= r._nft_put("scan_block6", sys.argv[2], 60).returncode
        return rc
    if what == "new-tcp6":
        return _connect((HOST6, 9101))
    if what == "host-to-ns6":
        s = socket.create_connection((NSIP6, 9201), timeout=3)
        s.sendall(b"hola")
        return 0 if s.recv(8) == b"hola" else 1
    if what == "ra-send":                     # un anuncio de router desde la dirección de enlace, con un prefijo
        import struct
        idx = socket.if_nametoindex(sys.argv[2])
        s = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS, 255)
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, idx)
        ra = struct.pack("!BBHBBHII", 134, 0, 0, 64, 0, 0, 0, 0)          # vida de router 0: sin ruta por defecto
        pio = struct.pack("!BBBBIII", 3, 4, 64, 0xC0, 3600, 1800, 0) + socket.inet_pton(socket.AF_INET6, "fd00:300::")
        for _ in range(3):
            s.sendto(ra + pio, ("ff02::1", 0, 0, idx))
            time.sleep(0.2)
        return 0
    if what == "replace":                     # el plazo cambiado en una transacción (dirección y concatenación)
        from arx.modules import response as r
        for name, el in (("block_ipv4", "198.51.100.7"), ("c2_out4", "198.51.100.8 . 443")):
            if r._nft_put(name, el, 60).returncode != 0:
                return 1
            res = r._nft_replace(name, el, r._native_timeout(None))
            if res.returncode != 0:
                print(name, res.stderr)
                return 1
        # sobre un elemento que no estaba: lo añade
        return r._nft_replace("block_ipv4", "198.51.100.9", r._native_timeout(None)).returncode
    if what == "renew":                       # renew_native de punta a punta, con el registro de Arx
        from datetime import timedelta

        from arx.modules import response as r
        print(r.cut_c2("45.9.148.10", 8443, "lab"))
        later = r._now() + timedelta(days=1, minutes=1)
        if r.renew_native(later) != 1:
            return 1
        (b,) = [b for b in r._load_blocks() if b["revert"].get("ip") == "45.9.148.10"]
        return 0 if r._parse_dt(b["native_until"]) > later + timedelta(days=6) else 1
    if what == "tarpit":
        from arx.modules import response as r
        if not r._nft_setup():
            return 1
        # una instalación anterior: su caudal sin `ct state new` (meter arx_tpp4) se quita por su handle
        subprocess.run(["nft", "add", "rule", "inet", "arx", "input", "ip", "saddr", "@tarpit4", "meter", "arx_tpp4",
                        "{", "ip", "saddr", "limit", "rate", "over", "50/second", "}", "drop"], check=True)
        r._kernel_verified.update(gen=None)
        from arx.modules import sweepcache
        sweepcache.forget(("nft",))
        if not r._nft_setup():
            return 1
        out = subprocess.run(["nft", "list", "chain", "inet", "arx", "input"], capture_output=True, text=True).stdout
        # nft < 1.0 lo enseña como `meter arx_tpq4 …`; los nuevos, como `add @arx_tpq4 { … }`
        line = next((ln for ln in out.splitlines() if "arx_tpq4" in ln), "")
        return 0 if "ct state new ip saddr @tarpit4" in line and "arx_tpp" not in out else 1
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
