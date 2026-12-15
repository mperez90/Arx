#!/usr/bin/env python3
"""Lab 0.1.2 · revisión L4: un resolutor DNS que no contesta, contra la red de Arx, en un núcleo real.

Necesita root (una VM desechable). En un espacio de montajes propio (nada cambia fuera de este proceso), monta encima
de /etc/resolv.conf uno que apunta a un resolutor local que recibe y no contesta nunca, con
`options timeout:30 attempts:5`, y encima de /etc/nsswitch.conf «hosts: files dns». Comprueba:

  A. el peligro es real: `getaddrinfo` de un nombre se queda esperando (un proceso aparte, que se mata);
  B. con netguard instalado (como lo instala la CLI), la llamada al modelo de IA, la descarga de vacunas y una petición
     HTTPS cualquiera vuelven en el plazo con un error de resolución: ningún hilo de Arx se queda dentro;
  C. una IP y /etc/hosts siguen funcionando.

Uso:  sudo python3 lab/lim-varios/dns_lab.py /ruta/al/repo
Debe salir:  ── N pasan, 0 fallan
"""
import ctypes
import os
import subprocess
import sys
import tempfile
import threading
import time

REPO = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(REPO, "src"))
os.environ.setdefault("ARX_LANG", "es")
WORK = tempfile.mkdtemp(prefix="arx-dns-lab-")
os.environ["ARX_STATE_DIR"] = os.path.join(WORK, "state")
os.environ["ARX_CONFIG_DIR"] = os.path.join(WORK, "conf")
os.makedirs(os.environ["ARX_STATE_DIR"], exist_ok=True)
results = []
DEADLINE = 3.0


def check(name, ok, extra=""):
    results.append(bool(ok))
    print(("  ✓ " if ok else "  ✗ ") + name + (f"  ({extra})" if extra else ""), flush=True)


SILENT = "127.0.0.2"   # un resolutor que recibe y no contesta nunca (por UDP ni por TCP)


def silent_resolver() -> None:
    import socket
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.bind((SILENT, 53))
    t = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    t.bind((SILENT, 53))
    t.listen(16)
    held = []

    def udp():
        while True:
            u.recvfrom(4096)

    def tcp():
        while True:
            held.append(t.accept()[0])
    for fn in (udp, tcp):
        threading.Thread(target=fn, daemon=True).start()


def private_mounts() -> None:
    libc = ctypes.CDLL(None, use_errno=True)
    clone_newns, ms_rec, ms_private, ms_bind = 0x20000, 0x4000, 1 << 18, 4096
    if libc.unshare(clone_newns) != 0:
        raise OSError(ctypes.get_errno(), "unshare")
    if libc.mount(None, b"/", None, ms_rec | ms_private, None) != 0:
        raise OSError(ctypes.get_errno(), "mount private")
    for name, text in (("resolv.conf", f"nameserver {SILENT}\noptions timeout:30 attempts:5\n"),
                       ("nsswitch.conf", "hosts: files dns\n")):
        path = os.path.join(WORK, name)
        with open(path, "w") as f:
            f.write(text)
        if libc.mount(path.encode(), f"/etc/{name}".encode(), None, ms_bind, None) != 0:
            raise OSError(ctypes.get_errno(), f"bind {name}")


def quick(fn, limit):
    out = {}

    def run():
        try:
            out["r"] = fn()
        except Exception as e:  # noqa: BLE001
            out["e"] = e
    t = threading.Thread(target=run, daemon=True)
    t0 = time.monotonic()
    t.start()
    t.join(limit)
    return (not t.is_alive()), out, time.monotonic() - t0


def main() -> int:
    if os.geteuid() != 0:
        print("necesita root")
        return 2
    silent_resolver()
    private_mounts()
    print("A · el peligro es real")
    p = subprocess.Popen([sys.executable, "-c", "import socket; socket.getaddrinfo('api.arx-lab.example', 443)"])
    try:
        p.wait(8)
        check("getaddrinfo con este resolutor se queda esperando", False, f"volvió ({p.returncode})")
    except subprocess.TimeoutExpired:
        check("getaddrinfo con este resolutor se queda esperando", True, "> 8 s")
        p.kill()
        p.wait()

    print("B · con netguard, ningún hilo de Arx se queda dentro")
    from arx import engine
    from arx.modules import netguard, vaccines
    netguard.install()
    netguard.DNS_DEADLINE_S = DEADLINE
    import urllib.request
    for name, fn in (
            ("el modelo de IA (engine._http_post)",
             lambda: engine._http_post("https://api.arx-lab.example/v1/messages", {}, {}, timeout=120)),
            ("la descarga de vacunas (vaccines._fetch)",
             lambda: vaccines._fetch("https://feed.arx-lab.example/feed.json", timeout=120)),
            ("una petición HTTPS cualquiera (urllib)",
             lambda: urllib.request.urlopen("https://witness.arx-lab.example/beat", timeout=120)),
    ):
        done, out, dt = quick(fn, DEADLINE * 3)
        check(f"{name}: vuelve en el plazo, con error", done and "e" in out, f"{dt:.1f} s · {type(out.get('e')).__name__}")

    print("C · lo que no necesita resolutor sigue igual")
    done, out, dt = quick(lambda: __import__("socket").getaddrinfo("127.0.0.1", 80), 2)
    check("una IP", done and out.get("r"), f"{dt * 1000:.0f} ms")
    done, out, dt = quick(lambda: __import__("socket").getaddrinfo("localhost", 80), DEADLINE * 2)
    check("un nombre de /etc/hosts (por el trabajador)", done and out.get("r"), f"{dt * 1000:.0f} ms")
    ok, bad = sum(results), len(results) - sum(results)
    print(f"── {ok} pasan, {bad} fallan", flush=True)
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    code = main()
    import shutil
    shutil.rmtree(WORK, ignore_errors=True)
    os._exit(code)
