"""Ayudante de lab/contencion-nft-lab.sh (0.1.2 · contención-identidad): los pequeños programas de la prueba de kernel
real, cada uno con su orden. Corre como root, con PYTHONPATH apuntando a src/ del repo."""
import socket
import subprocess
import sys
import threading
import time

HOST, NSIP = "10.200.0.1", "10.200.0.2"


def echo_tcp(addr):
    s = socket.socket()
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
    if what == "serve-host":                  # eco TCP en el host
        echo_tcp((HOST, 9100))
    if what == "serve-ns":                    # eco TCP y UDP en el espacio del «atacante»
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.bind((NSIP, 9300))
        threading.Thread(target=lambda: [u.sendto(d, a) for d, a in iter(lambda: u.recvfrom(64), None)],
                         daemon=True).start()
        echo_tcp((NSIP, 9200))
    if what == "established":                 # una conexión abierta ANTES del bloqueo, que sigue hablando después
        s = socket.create_connection((HOST, 9100), timeout=3)
        open("/tmp/arxlab-ready", "w").close()
        time.sleep(3)
        s.sendall(b"sigo")
        print("ESTABLISHED_OK" if s.recv(16) == b"sigo" else "ESTABLISHED_KO", flush=True)
        time.sleep(4)
        s.sendall(b"otra")
        print("PICKUP_OK" if s.recv(16) == b"otra" else "PICKUP_KO", flush=True)
        return 0
    if what == "block":
        from arx.modules import response as r
        res = r._nft_put("scan_block4", NSIP, 60)
        return res.returncode
    if what == "new-tcp":                     # una conexión nueva: sale 0 si conecta
        socket.create_connection((HOST, 9100), timeout=3)
        return 0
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
