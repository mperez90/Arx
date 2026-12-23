#!/usr/bin/env python3
"""Lab 0.1.2 · quinta revisión de detección: los rechazos de Samba contados dentro de smbd, en un núcleo real.

Necesita root (una VM desechable) y Samba (smbd y smbclient; impacket, si está, para E). Comprueba:

  A. el verificador del núcleo carga los dos programas (con probe_read_user o, en un núcleo anterior a 5.5,
     probe_read);
  B. smbprobe se engancha al smbd de este sistema y dice cómo cuenta, o no se engancha y dice por qué (en x86, si la
     sonda de vuelta pudiera parar a smbd: pila de sombra o filtro de llamadas, T8);
  C. 12 contraseñas malas desde 198.51.100.242 (un espacio de red propio, con smbclient) cuentan para esa IP, que
     completó sus conexiones, y para ninguna otra;
  A2. un proceso con un filtro de llamadas al sistema que no deja hacer la de la vuelta de una sonda (uretprobe, x86
     6.11+) sobrevive a ella en este núcleo; si muere, o si no se pudo probar, la sonda no se pone y se dice cuál de
     las dos (B2; hallazgo 3 de la séptima revisión);
  D. otro proceso que carga la biblioteca de Samba y llama a la función no suma nada para nadie: ni desde una cuenta
     sin privilegios, ni desde root con un nombre de hilo «smbd…», vivo o ya salido y con la IP de un cliente de
     verdad (T1, B1: con BTF, el núcleo mira que el ejecutable sea el de smbd);
  D2. (con un compilador de C) el binario de verdad de smbd, y un enlace duro suyo, con LD_PRELOAD de una biblioteca
     que forja rechazos para la IP del cliente: no suman (no nacen del smbd principal; hallazgo 2);
  D3. (con strace) con el smbd principal bajo ptrace, los rechazos de sus hijos no suman; y con un hijo bajo ptrace,
     tampoco los de su conexión; sin ptrace, vuelven a contar (hallazgo 2);
  D4. un smbd principal arrancado con LD_PRELOAD, y uno al que se le inyecta (con gdb) memoria ejecutable anónima, no
     entran en el mapa: sus hijos no suman y sale el aviso; reiniciado limpio, vuelven a contar. Y lo que cuesta
     admitirlo en cada barrido (la primera vez y las siguientes). Octava revisión: con una biblioteca suya actualizada
     en disco sin reiniciar smbd, sigue contando y sale el aviso bajo (2); con su código reescrito por /proc/<pid>/mem,
     el principal no entra (1a), y un hijo vivo así no suma (1b);
  E. (con impacket) 12 contraseñas malas en UNA conexión abierta cuentan sin que haga falta la conexión completa
     anotada: el socket del proceso smbd lo confirma.

Uso:  sudo python3 lab/lim-varios/smbprobe_lab.py /ruta/al/repo
Debe salir:  ── N pasan, 0 fallan
"""
from __future__ import annotations

import os
import platform
import shutil
import subprocess
import sys
import tempfile
import time

REPO = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(REPO, "src"))
os.environ.setdefault("ARX_LANG", "es")
WORK = tempfile.mkdtemp(prefix="arx-smbprobe-lab-")
os.environ["ARX_STATE_DIR"] = os.path.join(WORK, "state")
os.makedirs(os.environ["ARX_STATE_DIR"], exist_ok=True)
results = []
HOST, CLIENT, NS = "198.51.100.241", "198.51.100.242", "arxsp"
USER, GOOD = "arxlab", "Arx-lab-pass-1"
VICTIM, VICTIM2 = "203.0.113.77", "203.0.113.78"


def check(name, ok, extra=""):
    results.append(bool(ok))
    print(("  ✓ " if ok else "  ✗ ") + name + (f"  ({extra})" if extra else ""), flush=True)


def sh(cmd, **kw):
    return subprocess.run(cmd, shell=isinstance(cmd, str), capture_output=True, text=True, check=False, **kw)


def setup() -> bool:
    sh("systemctl start smbd 2>/dev/null || systemctl start smb 2>/dev/null")
    sh(f"id {USER} >/dev/null 2>&1 || useradd -M -s /usr/sbin/nologin {USER}")
    sh(f"printf '{GOOD}\\n{GOOD}\\n' | smbpasswd -s -a {USER}")
    sh(f"ip netns add {NS}; ip link add {NS}0 type veth peer name {NS}1; ip link set {NS}1 netns {NS};"
       f"ip addr add {HOST}/30 dev {NS}0; ip link set {NS}0 up; ip netns exec {NS} ip addr add {CLIENT}/30 dev {NS}1;"
       f"ip netns exec {NS} ip link set {NS}1 up; ip netns exec {NS} ip link set lo up")
    for _ in range(15):
        if sh(f"ip netns exec {NS} timeout 3 bash -c 'echo > /dev/tcp/{HOST}/445'").returncode == 0:
            return True
        time.sleep(1)
    return False


def cleanup() -> None:
    sh(f"ip link del {NS}0 2>/dev/null; ip netns del {NS} 2>/dev/null; smbpasswd -x {USER} >/dev/null 2>&1;"
       f"userdel {USER} 2>/dev/null")
    shutil.rmtree(WORK, ignore_errors=True)


FORGE = r"""
import ctypes, socket, struct, sys, time
lib, victim, name, stay = sys.argv[1], sys.argv[2], sys.argv[3], float(sys.argv[4])
if name:
    ctypes.CDLL(None).prctl(15, name.encode(), 0, 0, 0)
f = ctypes.CDLL(lib).auth_check_ntlm_password
f.restype, f.argtypes = ctypes.c_uint32, [ctypes.c_void_p] * 5
bsd = (ctypes.c_ubyte * 48)()
struct.pack_into("<HH4s", bsd, 8, socket.AF_INET, 0, socket.inet_aton(victim))
ta = (ctypes.c_void_p * 3)(0, 0, ctypes.addressof(bsd))
ui = (ctypes.c_void_p * 8)(0, ctypes.addressof(ta))
for _ in range(60):
    f(None, None, ctypes.addressof(ui), None, None)
print("forja", flush=True)
time.sleep(stay)
"""

SESSION = r"""
import sys
from impacket.smbconnection import SMBConnection, SessionError
host, user, n = sys.argv[1], sys.argv[2], int(sys.argv[3])
c = SMBConnection(host, host, sess_port=445, timeout=15)
fails = 0
for i in range(n):
    try:
        c.login(user, "mal%d" % i)
    except SessionError:
        fails += 1
print(fails, flush=True)
import time; time.sleep(float(sys.argv[4]))
"""


PRELOAD_C = r"""
#include <dlfcn.h>
#include <stdint.h>
#include <stdlib.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
typedef uint32_t (*auth_fn)(void *, void *, void *, void *, void *);
__attribute__((constructor)) static void forja(void) {
    const char *lib = getenv("ARXLAB_LIB"), *ip = getenv("ARXLAB_IP");
    if (!lib || !ip) return;
    void *h = dlopen(lib, RTLD_NOW);
    if (!h) _exit(2);
    auth_fn f = (auth_fn)dlsym(h, "auth_check_ntlm_password");
    if (!f) _exit(3);
    static unsigned char bsd[48];
    struct sockaddr_in *sin = (struct sockaddr_in *)(bsd + 8);
    sin->sin_family = AF_INET;
    inet_pton(AF_INET, ip, &sin->sin_addr);
    void *ta[3] = {0, 0, bsd};
    void *ui[8] = {0, ta};
    for (int i = 0; i < 60; i++) f(0, 0, ui, 0, 0);
    if (write(1, "forja\n", 6) < 0) _exit(4);
    _exit(0);
}
"""

HOLD = r"""
import sys
from impacket.smbconnection import SMBConnection, SessionError
c = SMBConnection(sys.argv[1], sys.argv[1], sess_port=445, timeout=15)
print("listo", flush=True)
sys.stdin.readline()
fails = 0
for i in range(int(sys.argv[3])):
    try:
        c.login(sys.argv[2], "mal%d" % i)
    except SessionError:
        fails += 1
print(fails, flush=True)
sys.stdin.readline()
"""


def preload(lib: str, ports: set) -> None:
    """D2: el binario de verdad y un enlace duro suyo, con LD_PRELOAD."""
    from arx.modules import sensors, smbprobe
    cc = shutil.which("cc") or shutil.which("gcc")
    exe = next((p for p in sensors.SMBD_EXES if os.path.basename(p) == "smbd" and os.path.exists(p)), None)
    if not cc or not exe:
        print("  · D2: sin compilador de C, no se prueba LD_PRELOAD", flush=True)
        return
    src, so = os.path.join(WORK, "forja.c"), os.path.join(WORK, "forja.so")
    with open(src, "w") as f:
        f.write(PRELOAD_C)
    if sh([cc, "-shared", "-fPIC", "-O0", "-o", so, src, "-ldl"]).returncode != 0:
        check("D2. LD_PRELOAD sobre smbd", False, "no compila")
        return
    link = os.path.join(os.path.dirname(exe), "smbdarxlab")
    outs = []
    try:
        os.link(exe, link)
    except OSError:
        link = None
    env = {**os.environ, "LD_PRELOAD": so, "ARXLAB_LIB": lib, "ARXLAB_IP": CLIENT}
    try:
        for path in [exe] + ([link] if link else []):
            outs.append(subprocess.run([path, "-V"], env=env, capture_output=True, text=True, timeout=60,
                                       check=False).stdout)
    finally:
        if link:
            os.unlink(link)
    got, shared = smbprobe.take(ports, assured=lambda: {CLIENT})
    check("D2. el smbd de verdad, y un enlace duro suyo, con LD_PRELOAD no suman",
          all("forja" in o for o in outs) and got == {} and shared == {},
          f"{len(outs)} forjas · {got} · linaje en el núcleo: {'sí' if smbprobe._live.get('lineage') else 'no'}")


def _child_of(ip: str) -> int | None:
    from arx.modules import smbprobe
    main, _o = smbprobe.main_smbd()
    for p in (int(x) for x in os.listdir("/proc") if x.isdigit()):
        try:
            if smbprobe.genuine(p) and ip in (smbprobe.clients(p, {139, 445}) or set()):
                return p
        except OSError:
            continue
    return None


def traced(ports: set) -> None:
    """D3: el principal bajo ptrace, y un hijo bajo ptrace."""
    from arx.modules import smbprobe
    st = shutil.which("strace")
    main, _o = smbprobe.main_smbd()
    if not st or not main:
        print("  · D3: sin strace, no se prueba ptrace", flush=True)
        return
    tr = subprocess.Popen([st, "-p", str(main), "-o", "/dev/null"], stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL)
    time.sleep(1.5)
    try:
        for n in range(12):
            sh(["ip", "netns", "exec", NS, "smbclient", "-L", f"//{HOST}", "-U", f"{USER}%mal{n}", "-m", "SMB3"],
               stdin=subprocess.DEVNULL, timeout=60)
        time.sleep(2)
        under, _s = smbprobe.take(ports, assured=lambda: {CLIENT})
    finally:
        tr.terminate()
        tr.wait(timeout=30)
    hooked = smbprobe._live.get("tainted") is not None
    marked = None
    if hooked:   # con el gancho de ptrace, el principal tocado queda marcado hasta que muera: se reinicia
        smbprobe.ensure()
        marked = main in (smbprobe._live.get("touched") or {})
        _restart(_unit())
        smbprobe.ensure()
    for n in range(12):
        sh(["ip", "netns", "exec", NS, "smbclient", "-L", f"//{HOST}", "-U", f"{USER}%mal{n}", "-m", "SMB3"],
           stdin=subprocess.DEVNULL, timeout=60)
    time.sleep(2)
    after, _s = smbprobe.take(ports, assured=lambda: {CLIENT})
    check("D3. con el smbd principal bajo ptrace no suman sus hijos; sin ptrace (reiniciado, si quedó marcado), sí",
          not under.get(CLIENT) and after.get(CLIENT, 0) >= 12 and marked is not False,
          f"bajo ptrace {under} · marcado {marked} · después {after}")
    try:
        import impacket  # noqa: F401
    except ImportError:
        return
    hold = subprocess.Popen(["ip", "netns", "exec", NS, sys.executable, "-c", HOLD, HOST, USER, "12"],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        if hold.stdout.readline().strip() != "listo":
            check("D3. un hijo bajo ptrace", False, hold.stderr.read()[-200:])
            return
        child = _child_of(CLIENT)
        tr = subprocess.Popen([st, "-p", str(child), "-o", "/dev/null"], stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL)
        time.sleep(1.5)
        hold.stdin.write("\n")
        hold.stdin.flush()
        fails = hold.stdout.readline().strip()
        got, _s = smbprobe.take(ports, assured=set)
        tr.terminate()
        tr.wait(timeout=30)
        check("D3. con un hijo bajo ptrace no suman los rechazos de su conexión", fails == "12" and not got.get(CLIENT),
              f"hijo {child} · rechazos {fails} · {got}")
    finally:
        try:
            hold.stdin.write("\n")
            hold.stdin.flush()
        except OSError:
            pass
        hold.wait(timeout=60)


def _unit() -> str:
    for u in ("smbd", "smb"):
        if sh(["systemctl", "cat", f"{u}.service"]).returncode == 0:
            return u
    return "smbd"


def _restart(unit: str) -> None:
    sh(["systemctl", "daemon-reload"])
    sh(["systemctl", "restart", unit])
    for _ in range(30):
        if sh(f"ip netns exec {NS} timeout 3 bash -c 'echo > /dev/tcp/{HOST}/445'").returncode == 0:
            return
        time.sleep(1)


def _fails(n: int = 12) -> None:
    for k in range(n):
        sh(["ip", "netns", "exec", NS, "smbclient", "-L", f"//{HOST}", "-U", f"{USER}%mal{k}", "-m", "SMB3"],
           stdin=subprocess.DEVNULL, timeout=60)
    time.sleep(2)


def _text_of(pid: int, name: str = "libc.so") -> tuple[str, int] | None:
    """(ruta, dirección) de una página del código de esa biblioteca en ese proceso."""
    with open(f"/proc/{pid}/maps", encoding="utf-8", newline="\n") as f:
        for line in f:
            p = line.split()
            if len(p) >= 6 and "x" in p[1] and name in os.path.basename(p[5]):
                return p[5], int(p[0].split("-")[0], 16) + 4096
    return None


def _poke(pid: int, addr: int) -> bool:
    """Reescribe un byte de código con el mismo valor por /proc/<pid>/mem: la página pasa a ser una copia anónima."""
    try:
        with open(f"/proc/{pid}/mem", "r+b", buffering=0) as f:
            f.seek(addr)
            b = f.read(1)
            f.seek(addr)
            f.write(b)
        return True
    except OSError:
        return False


def updated(ports: set, unit: str) -> None:
    """D4 (octava, 2): una biblioteca del principal actualizada en disco sin reiniciar smbd (aquí, libc sustituida por
    una copia igual, como hace dpkg: otro inodo)."""
    from arx.modules import smbprobe
    main, _o = smbprobe.main_smbd()
    where = _text_of(main)
    if not where:
        print("  · D4: sin libc en los mapas de smbd, no se prueba la biblioteca actualizada", flush=True)
        return
    lib = os.path.realpath(where[0])
    tmp = lib + ".arxlab"
    shutil.copy2(lib, tmp)
    os.replace(tmp, lib)
    try:
        smbprobe.ensure()
        why = [c for c, _a in (smbprobe._live.get("untrusted") or {}).get(main, [])]
        _fails()
        got, _s = smbprobe.take(ports, assured=lambda: {CLIENT})
        sevs = [(f["sev"], "reinicia smbd" in f["detail"]) for f in smbprobe.findings()]
        check("D4. con libc actualizada en disco sin reiniciar smbd, sigue contando y avisa en bajo",
              why == ["updated"] and got.get(CLIENT, 0) >= 12 and sevs == [("low", True)],
              f"{why} · {got} · {sevs}")
    finally:
        _restart(unit)


def rewritten(ports: set, unit: str) -> None:
    """D4 (octava, 1a y 1b): código reescrito por /proc/<pid>/mem en el principal, y en un hijo vivo."""
    from arx.modules import smbprobe
    main, _o = smbprobe.main_smbd()
    where = _text_of(main)
    if where and _poke(main, where[1]):
        try:
            t0 = time.monotonic()
            smbprobe.ensure()
            ms = (time.monotonic() - t0) * 1000
            why = [c for c, _a in (smbprobe._live.get("untrusted") or {}).get(main, [])]
            _fails()
            got, _s = smbprobe.take(ports, assured=lambda: {CLIENT})
            check("D4. con su código reescrito por /proc/<pid>/mem, el principal no entra y sus hijos no suman",
                  "rewritten" in why and not got.get(CLIENT), f"{why} · {got} · barrido {ms:.0f} ms")
        finally:
            _restart(unit)
    try:
        import impacket  # noqa: F401
    except ImportError:
        return
    smbprobe.ensure()
    hold = subprocess.Popen(["ip", "netns", "exec", NS, sys.executable, "-c", HOLD, HOST, USER, "12"],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        if hold.stdout.readline().strip() != "listo":
            return
        child = _child_of(CLIENT)
        where = _text_of(child) if child else None
        poked = bool(where and _poke(child, where[1]))
        hold.stdin.write("\n")
        hold.stdin.flush()
        fails = hold.stdout.readline().strip()
        got, _s = smbprobe.take(ports, assured=set)
        kids = dict(smbprobe._live.get("untrusted_kids") or {})
        smbprobe.ensure()
        said = {f["target"]["pid"] for f in smbprobe.findings()}
        check("D4. un hijo vivo con su código reescrito no suma, y se avisa",
              poked and fails == "12" and not got.get(CLIENT) and child in said,
              f"hijo {child} · rechazos {fails} · {got} · {kids.get(child) or (smbprobe._live.get('touched') or {}).get(child)}")
    finally:
        try:
            hold.stdin.write("\n")
            hold.stdin.flush()
        except OSError:
            pass
        hold.wait(timeout=60)


D5_C = r"""
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
typedef uint32_t (*auth_fn)(void *, void *, void *, void *, void *);
__attribute__((constructor)) static void d5(void) {
    char lib[512] = {0}, ip[64] = {0};
    FILE *c = fopen("/run/arxlab-d5", "r");
    if (!c) return;
    if (fscanf(c, "%511s %63s", lib, ip) != 2) { fclose(c); return; }
    fclose(c);
    if (fork() != 0) return;          /* el principal sigue; el hijo espera a que se suelte y forja */
    sleep(3);
    void *h = dlopen(lib, RTLD_NOW);
    if (!h) _exit(2);
    auth_fn f = (auth_fn)dlsym(h, "auth_check_ntlm_password");
    if (!f) _exit(3);
    static unsigned char bsd[48];
    struct sockaddr_in *sin = (struct sockaddr_in *)(bsd + 8);
    sin->sin_family = AF_INET;
    inet_pton(AF_INET, ip, &sin->sin_addr);
    void *ta[3] = {0, 0, bsd};
    void *ui[8] = {0, ta};
    for (int i = 0; i < 60; i++) f(0, 0, ui, 0, 0);
    _exit(0);
}
"""


def dlopened(ports: set, unit: str) -> None:
    """D5: con gdb, dlopen en el principal de una biblioteca que deja un hijo que forja cuando gdb ya soltó, y dlclose.
    Con el gancho de ptrace, el principal queda tocado en el mismo instante: no cuenta y se avisa."""
    from arx.modules import smbprobe
    cc, gdb = shutil.which("cc") or shutil.which("gcc"), shutil.which("gdb")
    if not cc or not gdb:
        print("  · D5: sin compilador de C o sin gdb, no se prueba el dlopen inyectado", flush=True)
        return
    if smbprobe._live.get("tainted") is None:
        print(f"  · D5: sin el gancho de ptrace ({smbprobe.mode_text()[-120:]}), no se prueba", flush=True)
        return
    src, lib = os.path.join(WORK, "d5.c"), "/usr/local/lib/arxlab-d5.so"
    with open(src, "w") as f:
        f.write(D5_C)
    os.makedirs("/usr/local/lib", exist_ok=True)
    if sh([cc, "-shared", "-fPIC", "-O0", "-o", lib, src, "-ldl"]).returncode != 0:
        check("D5. dlopen inyectado con gdb", False, "no compila")
        return
    with open("/run/arxlab-d5", "w") as f:
        f.write(f"{smbprobe._live['lib']} {CLIENT}\n")
    smbprobe.ensure()
    main, _o = smbprobe.main_smbd()
    try:
        r = sh([gdb, "-p", str(main), "-batch", "-ex", f'call (void*)dlopen("{lib}", 2)', "-ex", "call (int)dlclose($1)"],
               timeout=120)
        time.sleep(6)   # el hijo forja cuando gdb ya soltó al principal
        smbprobe.ensure()
        why = [c for c, _a in (smbprobe._live.get("untrusted") or {}).get(main, [])]
        got, _s = smbprobe.take(ports, assured=lambda: {CLIENT})
        alert = [f["sev"] for f in smbprobe.findings() if f["target"]["pid"] == main]
        check("D5. un dlopen inyectado con gdb en el principal, soltado, que forja y hace dlclose: no cuenta y avisa",
              "touched" in why and not got.get(CLIENT) and "high" in alert,
              f"{why} · {got} · {alert} · gdb {r.returncode} {(r.stdout or '').strip()[-80:]}")
    finally:
        for path in (lib, "/run/arxlab-d5"):
            try:
                os.unlink(path)
            except OSError:
                pass
        _restart(unit)


def injected(ports: set) -> None:
    """D4: el principal con LD_PRELOAD y el principal con memoria ejecutable anónima inyectada."""
    from arx.modules import smbprobe
    pid, _o = smbprobe.main_smbd()
    smbprobe._verdicts.clear()
    t0 = time.monotonic()
    smbprobe.main_trust(pid)
    cold = (time.monotonic() - t0) * 1000
    t0 = time.monotonic()
    for _ in range(10):
        smbprobe.main_trust(pid)
    warm = (time.monotonic() - t0) * 100
    print(f"  · admitir al principal: {cold:.0f} ms la primera vez, {warm:.1f} ms cada barrido después", flush=True)
    unit = _unit()
    so = os.path.join(WORK, "forja.so")
    if os.path.exists(so):
        lib = "/usr/local/lib/arxlab-preload.so"
        os.makedirs("/usr/local/lib", exist_ok=True)
        shutil.copyfile(so, lib)
        drop = f"/etc/systemd/system/{unit}.service.d/arxlab.conf"
        os.makedirs(os.path.dirname(drop), exist_ok=True)
        with open(drop, "w") as f:
            f.write(f"[Service]\nEnvironment=LD_PRELOAD={lib}\n")
        try:
            _restart(unit)
            smbprobe.ensure()
            main, _o = smbprobe.main_smbd()
            why = [c for c, _a in (smbprobe._live.get("untrusted") or {}).get(main, [])]
            _fails()
            got, _s = smbprobe.take(ports, assured=lambda: {CLIENT})
            alert = [f["kind"] for f in smbprobe.findings()]
            check("D4. un principal arrancado con LD_PRELOAD no entra: sus hijos no suman y sale el aviso",
                  "env" in why and not got.get(CLIENT) and "smbd_untrusted" in alert, f"{why} · {got} · {alert}")
        finally:
            os.unlink(drop)
            os.unlink(lib)
            _restart(unit)
    else:
        print("  · D4: sin compilador de C, no se prueba el principal con LD_PRELOAD", flush=True)
    gdb = shutil.which("gdb")
    if gdb:
        main, _o = smbprobe.main_smbd()
        r = sh([gdb, "-p", str(main), "-batch", "-ex", "call (void*)mmap(0, 4096, 7, 0x22, -1, 0)"], timeout=120)
        if "0xffffffffffffffff" in (r.stdout or "") or "(void *) 0x" not in (r.stdout or ""):
            print("  · D4: la memoria no se pudo inyectar aquí (mmap dio error en smbd: SELinux u otra política lo "
                  "impide), no hay nada que detectar", flush=True)
            _restart(unit)
            gdb = ""
    if gdb:
        try:
            smbprobe.ensure()
            why = [c for c, _a in (smbprobe._live.get("untrusted") or {}).get(main, [])]
            _fails()
            got, _s = smbprobe.take(ports, assured=lambda: {CLIENT})
            check("D4. un principal con memoria ejecutable anónima inyectada no entra: sus hijos no suman",
                  "anon_exec" in why and not got.get(CLIENT), f"{why} · {got} · gdb {r.returncode}")
        finally:
            _restart(unit)
    elif gdb is None:
        print("  · D4: sin gdb, no se prueba la memoria inyectada", flush=True)
    updated(ports, unit)
    rewritten(ports, unit)
    dlopened(ports, unit)
    smbprobe.ensure()
    main, _o = smbprobe.main_smbd()
    _fails()
    got, _s = smbprobe.take(ports, assured=lambda: {CLIENT})
    check("D4. reiniciado limpio, el principal entra y sus hijos vuelven a contar",
          main in (smbprobe._live.get("trusted") or set()) and got.get(CLIENT, 0) >= 12,
          f"{got} · {smbprobe._live.get('untrusted')}")


def main() -> int:
    from arx.modules import bpflsm, smbprobe
    k = platform.release()
    pid, _other = smbprobe.main_smbd()
    st = smbprobe._status(pid) if pid else {}
    print(f"núcleo {k} ({platform.machine()}) · smbd {pid} · user_shstk="
          f"{'sí' if 'user_shstk' in smbprobe._cpu_flags() else 'no'} · smbd: "
          f"{st.get('x86_Thread_features') or '-'} seccomp={st.get('Seccomp', '?')}", flush=True)
    rc = smbprobe.RC_OFF.get(platform.machine())
    arg = smbprobe.ARG2_OFF.get(platform.machine())
    fds = []
    try:
        m, p, i = (bpflsm.map_create(4, 8, 16, b"t"), bpflsm.map_create(8, 16, 16, b"t"),
                   bpflsm.map_create(24, 8, 16, b"t"))
        fds += [m, p, i]
        try:
            e, _ = bpflsm.prog_load(smbprobe.entry_program(p, arg), 0, b"t", 0, prog_type=2, attach_type=0)
            how = "probe_read_user"
        except bpflsm.BpfError:
            e, _ = bpflsm.prog_load(smbprobe.entry_program(p, arg, smbprobe.HELPER_PROBE_READ), 0, b"t", 0,
                                    prog_type=2, attach_type=0)
            how = "probe_read"
        r, _ = bpflsm.prog_load(smbprobe.program(m, rc, p, i), 0, b"t", 0, prog_type=2, attach_type=0)
        fds += [e, r]
        check("A. el verificador carga la entrada y la vuelta", True, how)
    except Exception as ex:  # noqa: BLE001
        check("A. el verificador carga la entrada y la vuelta", False, str(ex)[-300:])
    finally:
        for fd in fds:
            os.close(fd)
    pid, _o = smbprobe.main_smbd()
    where = smbprobe.locate(pid) if pid else ()
    res, _why = smbprobe.seccomp_test(where[0], where[1]) if len(where) == 4 else (None, {})
    if True:   # el sello de los paquetes (TOFU) y las llaves fijadas: lo que mira la admisión del principal
        from arx.modules import pkgseal
        t0 = time.monotonic()
        pkgseal.update(record=lambda e: None, download=False)
        print(f"  · pkgseal: sellado en {time.monotonic() - t0:.1f} s", flush=True)
    ok = smbprobe.ensure()
    sp = smbprobe.status()
    check("A2. la vuelta de la sonda no para a un proceso con filtro de llamadas, o no se pone y se dice por qué",
          res == "ok" or (res == "killed" and sp.get("why") == "seccomp")
          or (res == "untested" and sp.get("why") == "seccomp_untested"),
          f"{ {'ok': 'sobrevive', 'killed': 'muere', 'untested': 'no se pudo probar'}.get(res, res)} · "
          f"{smbprobe.why_text(sp) if not ok else 'sonda puesta'}")
    if not ok:
        why = sp.get("why")
        check("B. sin sonda, por un motivo que lo dice", why in ("shstk", "seccomp", "seccomp_untested"),
              smbprobe.why_text(sp))
        return 0
    check("B. sonda puesta en el smbd de este sistema", True, f"{os.path.basename(str(sp.get('lib')))}: "
                                                                f"{smbprobe.mode_text(sp)}")
    ports = {139, 445}
    lib = smbprobe._live["lib"]

    for n in range(12):
        sh(["ip", "netns", "exec", NS, "smbclient", "-L", f"//{HOST}", "-U", f"{USER}%mal{n}", "-m", "SMB3"],
           stdin=subprocess.DEVNULL, timeout=30)
    time.sleep(2)
    got, shared = smbprobe.take(ports, assured=lambda: {CLIENT})
    if smbprobe._live.get("known"):
        check("C. 12 contraseñas malas cuentan para la IP del cliente, y para ninguna otra",
              got.get(CLIENT, 0) >= 12 and set(got) == {CLIENT} and not shared, f"{got} {shared}")
    else:   # una Samba que no está en LAYOUT_KNOWN: lo de un smbd que ya salió espera a que lo leído case (E)
        check("C. Samba sin desplazamientos conocidos: lo de un smbd que ya salió no cuenta hasta casar con sockets",
              not got.get(CLIENT) and not shared, f"{got} {shared}")

    nobody = sh(["setpriv", "--reuid=65534", "--regid=65534", "--clear-groups", sys.executable, "-c", FORGE, lib,
                 CLIENT, "", "0"], timeout=60)
    alive = subprocess.Popen([sys.executable, "-c", FORGE, lib, VICTIM, "smbdfake", "8"], stdout=subprocess.PIPE,
                             text=True)
    alive.stdout.readline()
    root = sh([sys.executable, "-c", FORGE, lib, VICTIM2, "python3", "0"], timeout=60)
    gone = sh([sys.executable, "-c", FORGE, lib, CLIENT, "smbdfake", "0"], timeout=60) \
        if smbprobe._live.get("exes") is not None else None
    got, shared = smbprobe.take(ports, assured=lambda: {CLIENT, VICTIM})
    alive.wait(timeout=30)
    check("D. otro proceso que llama a la función de Samba no suma nada (sin privilegios, o root sin ser smbd)",
          "forja" in nobody.stdout and "forja" in root.stdout and (gone is None or "forja" in gone.stdout)
          and got == {} and shared == {},
          f"{got} {shared} · ejecutable mirado en el núcleo: {'sí' if gone is not None else 'no (sin BTF)'}"
          f" {nobody.stderr.strip()[-120:]}")

    preload(lib, ports)
    traced(ports)
    injected(ports)
    try:
        import impacket  # noqa: F401
    except ImportError:
        print("  · E: sin impacket, no se prueba la conexión abierta", flush=True)
        return 0
    sess = subprocess.Popen(["ip", "netns", "exec", NS, sys.executable, "-c", SESSION, HOST, USER, "12", "8"],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    first = sess.stdout.readline().strip()
    got, shared = smbprobe.take(ports, assured=set)
    sess.wait(timeout=60)
    check("E. en una conexión abierta, cada contraseña mala cuenta por el socket de su smbd",
          first == "12" and got.get(CLIENT, 0) >= 12 and smbprobe._layout["ok"] >= 1,
          f"rechazos {first or sess.stderr.read()[-200:]} · {got} · {smbprobe._layout}")
    return 0


if __name__ == "__main__":
    if os.geteuid() != 0:
        sys.exit("hace falta root (una VM desechable)")
    try:
        if setup():
            main()
        else:
            check(f"Samba en {HOST}:445 desde {CLIENT}", False, "no contesta")
    finally:
        try:
            from arx.modules import smbprobe as _sp
            _sp._close()
        except Exception:  # noqa: BLE001
            pass
        cleanup()
    print(f"── {sum(results)} pasan, {len(results) - sum(results)} fallan", flush=True)
    sys.exit(0 if results and all(results) else 1)
