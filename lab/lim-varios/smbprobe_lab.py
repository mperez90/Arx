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
     6.11+) sobrevive a ella en este núcleo; si no, la sonda no se pone (B2);
  D. otro proceso que carga la biblioteca de Samba y llama a la función no suma nada para nadie: ni desde una cuenta
     sin privilegios, ni desde root con un nombre de hilo «smbd…», vivo o ya salido y con la IP de un cliente de
     verdad (T1, B1: con BTF, el núcleo mira que el ejecutable sea el de smbd);
  E. (con impacket) 12 contraseñas malas en UNA conexión abierta cuentan sin que haga falta la conexión completa
     anotada: el socket del proceso smbd lo confirma.

Uso:  sudo python3 lab/lim-varios/smbprobe_lab.py /ruta/al/repo
Debe salir:  ── N pasan, 0 fallan
"""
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
    survives = smbprobe.seccomp_ok(where[0], where[1]) if len(where) == 4 else None
    ok = smbprobe.ensure()
    sp = smbprobe.status()
    check("A2. la vuelta de la sonda no para a un proceso con filtro de llamadas, o no se pone",
          survives is True or (survives is False and sp.get("why") == "seccomp"),
          f"{'sobrevive' if survives else 'muere'} · {smbprobe.why_text(sp) if not ok else 'sonda puesta'}")
    if not ok:
        why = sp.get("why")
        check("B. sin sonda, por un motivo que lo dice", why in ("shstk", "seccomp"), smbprobe.why_text(sp))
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
