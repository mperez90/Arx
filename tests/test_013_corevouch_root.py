"""0.1.3 · lo que se deja hacer a un paquete comprobado, con los programas de verdad en ESTE núcleo.

La CI lo corre como root en las mismas máquinas virtuales que test_0112_nucleo_carga_root (kernels.yml), y en la Debian 13
del trabajo root. La memoria del núcleo (/proc/kcore), desde un servicio, desde una sesión y desde otro espacio de procesos;
y una instalación de verdad, con el disco de este servidor, pasada la primera semana.
"""
import os

os.environ["ARX_LANG"] = "es"

import contextlib  # noqa: E402
import itertools  # noqa: E402
import platform  # noqa: E402
import shutil  # noqa: E402
import struct  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
import types  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path[:0] = [os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src")]

from arx.modules import bpflsm, corevouch, kshield, pkgdb, pkgseal, provenance, rawdisk, tpmusers  # noqa: E402
from arx.modules import coreguard as cg  # noqa: E402

PYTHON = os.path.realpath("/usr/bin/python3")
# abre la memoria del núcleo cuando existe `go` (o ya, si no se pide) y deja en `out` qué le contestaron
READ = """import os, sys, time
out, go = sys.argv[1:3]
while go != "-" and not os.path.exists(go):
    time.sleep(0.05)
try:
    os.close(os.open("/proc/kcore", os.O_RDONLY))
    got = 0
except OSError as e:
    got = e.errno
with open(out + ".new", "w") as f:
    f.write(str(got))
os.rename(out + ".new", out)
"""
# un gestor de mentira: cuando se lo dicen, lanza a otro que la lee
MANAGER = """import subprocess, sys
sys.stdin.read(1)
sys.exit(subprocess.run(["sh", "-c", '"$@"; true', "sh", *sys.argv[1:]]).returncode)
"""


def _ready() -> bool:
    return sys.platform.startswith("linux") and os.geteuid() == 0 and os.path.exists(bpflsm.BTF_PATH) and \
        os.path.isdir("/run/systemd/system") and os.path.exists("/proc/kcore")


def said(text: str) -> None:
    print(f"núcleo {platform.release()}: {text}", file=sys.stderr, flush=True)


def logged_in() -> None:
    """En el hijo: como en una sesión, si esta prueba no corre ya en una."""
    with contextlib.suppress(OSError), open("/proc/self/loginuid", "r+") as f:
        if f.read().strip() in ("", cg.NO_LOGIN):
            f.seek(0)
            f.write("1000")


class WithTheSet(unittest.TestCase):
    """El conjunto de códigos con los mapas de coreguard, y este proceso como gate."""
    names = itertools.count()       # sin repetir entre pruebas: systemd puede no haber soltado aún la unidad de la anterior

    def setUp(self):
        self.g = bpflsm.SecretGuard.create((os.getpid(), kshield.start_ticks(os.getpid())), name=bpflsm.new_set_name())
        self.addCleanup(self.g.unpin)
        self.assertEqual([n for n in cg.MAPS if n not in self.g.fds], [])
        self.core = cg.CoreGuard()
        self.dir = tempfile.mkdtemp(prefix="arx-vouch-", dir="/run")
        self.addCleanup(shutil.rmtree, self.dir, True)

    def rule(self, *codes, week):
        """Lo que se hace con esos códigos (con los demás, nada), en la primera semana o pasada."""
        self.core.base = cg.clean_base({"modules": [], "hibernate": "used", "week": 0 if week else rawdisk.WEEK_S})
        self.core.prepare(None)
        ours = {struct.pack("<I", c) for c in codes}
        self.core._want["core"] = {k: v for k, v in self.core._want["core"].items() if k in ours}
        self.assertEqual(set(self.core._want["core"]), ours)
        self.assertTrue(self.core.apply(self.g))

    def told(self):
        """{proceso: lo que se apuntó de él}."""
        return {a["sender"]: {**a, **cg.asker(a)} for a in bpflsm.drain_tries(self.g.fds["tries"], {})[0] if a["sig"] == cg.CORE_MARK}


@unittest.skipUnless(_ready(), "root en Linux, con systemd y el BTF del núcleo")
class WhoReadsTheMemory(WithTheSet):
    def answer(self, out):
        for _ in range(600):
            with contextlib.suppress(OSError), open(out, encoding="ascii") as f:
                return int(f.read())
            time.sleep(0.05)
        self.fail("no contestó")

    def reads(self, go="-"):
        out = os.path.join(self.dir, f"out{next(self.names)}")
        return out, [PYTHON, "-I", "-c", READ, out, go]

    def service(self, before=(), go="-"):
        """Un servicio que la lee: (su unidad, dónde lo dice)."""
        out, argv = self.reads(go)
        unit = f"arx-vouch-{os.getpid()}-{os.path.basename(out)}.service"
        subprocess.run(["systemd-run", "--quiet", "--collect", f"--unit={unit}", *before, *argv], check=True, timeout=60,
                       capture_output=True)
        self.addCleanup(subprocess.run, ["systemctl", "stop", unit], capture_output=True, timeout=60)
        return unit, out

    def in_session(self):
        out, argv = self.reads()
        subprocess.run(argv, check=True, timeout=60, preexec_fn=logged_in)
        return self.answer(out)

    def served(self, *before):
        return self.answer(self.service(before)[1])

    def main_of(self, unit):
        pid = int(subprocess.run(["systemctl", "show", "-p", "MainPID", "--value", unit], check=True, capture_output=True,
                                 text=True, timeout=60).stdout)
        self.assertGreater(pid, 1)
        return pid

    def test_a_program_of_a_package_in_the_first_week(self):
        self.assertEqual((self.served(), self.in_session()), (0, 0), "sin nada puesto")
        self.rule(cg.KCORE, week=True)
        self.assertEqual(self.served(), 1, "aún sin comprobar")
        self.core.vouched = dict.fromkeys(cg.file_ids([PYTHON]).values(), cg.VOUCHED)
        self.assertEqual(len(self.core.vouched), 1)
        self.assertTrue(self.core.apply(self.g))
        self.told()
        self.assertEqual(self.served(), 0)
        said(f"un servicio de un paquete comprobado: {(got := self.told())}")
        self.assertEqual([(cg.code_of(a["target"]), bool(a["target"] & cg.WIDE), a["session"]) for a in got.values()],
                         [(cg.KCORE, True, False)])
        self.assertEqual(self.in_session(), 1, "el mismo programa, en una sesión")
        self.assertEqual(self.served("unshare", "-p", "-f", "--mount-proc"), 1, "y en otro espacio de procesos")
        self.assertEqual({bool(a["target"] & cg.WIDE) for a in self.told().values()}, {False})
        self.rule(cg.KCORE, week=False)
        self.assertEqual(self.served(), 1, "acabada la semana")

    def test_the_script_of_a_service(self):
        self.rule(cg.KCORE, week=True)
        go = os.path.join(self.dir, "go")
        (mine, out), (_other, others) = self.service(go=go), self.service(go=go)
        pid = self.main_of(mine)
        self.core.pids = {cg.PROC.pack(pid, cg.SCRIPT, kshield.start_ticks(pid)): corevouch.ONE}
        self.assertTrue(self.core.apply(self.g))
        open(go, "w").close()
        self.assertEqual((self.answer(out), self.answer(others)), (0, 1), "otro proceso del mismo intérprete, no")

    def test_what_a_package_manager_runs(self):
        self.rule(cg.KCORE, week=False)
        for late, want in ((0, 0), (1, 1)):                  # con otro comienzo, el número es ya de otro proceso
            out, argv = self.reads()
            p = subprocess.Popen([PYTHON, "-I", "-c", MANAGER, *argv], stdin=subprocess.PIPE, preexec_fn=logged_in)
            try:
                self.core.pids = {cg.PROC.pack(p.pid, cg.MANAGER, kshield.start_ticks(p.pid) + late): corevouch.ONE}
                self.assertTrue(self.core.apply(self.g))
                self.told()
                self.assertEqual((self.in_session(), self.served()), (1, 1), "otros a la vez")
                self.told()
                p.communicate(b"x", timeout=60)
            finally:
                p.kill()
                p.wait(60)
            self.assertEqual(self.answer(out), want)
            self.assertEqual([bool(a.get("tx")) for a in self.told().values()], [not late])


@unittest.skipUnless(_ready() and (shutil.which("apt-get") or shutil.which("dnf")), "root en Linux, con apt o dnf")
class AnInstallationAfterTheWeek(WithTheSet):
    """Reinstalar lo que mira los discos (lvm2 y el arranque), con los discos cerrados a todos."""

    def order(self, *argv):
        env = {k: v for k, v in os.environ.items() if k not in corevouch.LOADS}     # sin el PYTHONPATH de estas pruebas
        r = subprocess.run(argv, capture_output=True, text=True, timeout=900, preexec_fn=logged_in, stdin=subprocess.DEVNULL,
                           env={**env, "DEBIAN_FRONTEND": "noninteractive", "LC_ALL": "C"})
        return r.returncode, (r.stdout + r.stderr)[-1500:]

    def sealed(self):
        """Lo que hay en un servidor con Arx antes de instalar nada: las llaves de los repositorios, fijadas, y el origen de lo
        que ejecuta dpkg, dicho por el guardián al gate, que no lanza procesos."""
        for p in (mock.patch.dict(os.environ, ARX_STATE_DIR=f"{self.dir}/state", ARX_CONFIG_DIR=f"{self.dir}/etc"),
                  mock.patch.dict(pkgseal._mem, sig=None, store=None), mock.patch.dict(provenance._told, pkgs={}),
                  mock.patch.object(pkgdb, "NO_PROCESSES", False)):
            p.start()
            self.addCleanup(p.stop)
        for d in ("state", "etc"):
            os.mkdir(f"{self.dir}/{d}", 0o700)
        began = time.monotonic()
        pkgseal.update(record=lambda _e: None, download=False)
        took = time.monotonic() - began
        if pkgdb.backend() == "dpkg":
            told = tpmusers.origins()
            self.assertIn("dpkg", told)
        else:
            exes = {os.path.realpath(p) for p in (*corevouch.RPMS, *corevouch.RPM_SCRIPTS, PYTHON, "/usr/libexec/platform-python")
                    if os.path.exists(p)}
            told = {p: provenance.signed_origin(p, installed_only=True)[0] for p in pkgdb.owners(exes).values() if p}
        keys = len(pkgseal.anchor_certs(pkgseal.load()))
        said(f"sellar los paquetes: {took:.1f} s; llaves: {keys}; gestores: {told}")
        self.assertTrue(keys and told and all(told.values()), "sin sello: ¿lo impide un Arx en marcha en esta máquina?")
        provenance.tell_origins(told)
        pkgdb.NO_PROCESSES = True

    def hook(self, vouch, stop):
        """Donde manda dpkg, el gancho del paquete de Arx: antes de cada operación, espera a que se mire a ese dpkg."""
        if not shutil.which("dpkg") or os.path.exists("/usr/lib/arx") or os.path.exists(corevouch.OWN_CONF):
            return
        asked = f"{self.dir}/asked"
        for d in (asked, "/usr/lib/arx"):
            os.mkdir(d, 0o755)
        self.addCleanup(shutil.rmtree, "/usr/lib/arx", True)
        self.addCleanup(lambda: os.path.exists(corevouch.OWN_CONF) and os.unlink(corevouch.OWN_CONF))
        with open("/usr/lib/arx/dpkg-guard", "w", encoding="utf-8") as f:
            f.write(f'#!/bin/sh\n: > "{asked}/$$"\nn=0\n'
                    f'while [ -e "{asked}/$$" ] && [ $n -lt 100 ]; do sleep 0.1; n=$((n+1)); done\n')
        os.chmod("/usr/lib/arx/dpkg-guard", 0o755)
        with open(corevouch.OWN_CONF, "w", encoding="utf-8") as f:
            f.write("\n".join(corevouch.OWN_LINES) + "\n")

        def answer():
            while not stop.wait(0.02):
                for pid in os.listdir(asked):
                    began = time.monotonic()
                    self.met.append((vouch.meet(int(pid)), round(time.monotonic() - began, 2)))
                    os.unlink(f"{asked}/{pid}")
        threading.Thread(target=answer, daemon=True).start()

    def test_nothing_of_it_is_refused(self):
        if shutil.which("apt-get"):
            put, again = ("apt-get", "install", "-y", "-q"), ("apt-get", "install", "-y", "-q", "--reinstall")
            has = ("dpkg-query", "-W", "-f", "${db:Status-Abbrev}")
            boot = ("grub-pc", "grub-cloud-amd64", "grub-efi-amd64")
        else:
            put, again, has = ("dnf", "install", "-y", "-q"), ("dnf", "reinstall", "-y", "-q"), ("rpm", "-q")
            boot = ("grub2-tools", "grub2-tools-minimal")
        code, text = self.order(*put, "lvm2")
        self.assertEqual(code, 0, text)
        packages = ["lvm2"]
        for p in boot:
            r = subprocess.run([*has, p], capture_output=True, text=True, timeout=60)
            if r.returncode == 0 and (has[0] == "rpm" or r.stdout.startswith("ii")):
                packages.append(p)
        before = self.order(*again, *packages)                # como va en este servidor sin nada puesto
        self.sealed()
        self.core.nodes = rawdisk.nodes(("/var/lib",), cg.swap_ids())
        disk = next(d for d, c in self.core.nodes.items() if c == cg.DISK)
        block = f"/dev/block/{disk >> 20}:{disk & 0xFFFFF}"
        self.rule(cg.DISK, week=False)
        self.told()
        seen, events, spent, later, stop = set(), [], [], set(), threading.Event()

        def write():
            seen.update(self.core.pids or ())
            self.core.apply(self.g)
        vouch = corevouch.Vouch(types.SimpleNamespace(_event=lambda what, **k: events.append((what, k)), _core_window=write), self.core)
        step = vouch.step

        def timed(now):
            began, busy = time.thread_time(), vouch.installs.busy
            try:
                return step(now)
            finally:
                spent.append((busy or vouch.installs.busy, time.thread_time() - began))
                later.update(w[1:] for w in vouch.installs.later.values())
        vouch.step = timed
        t = threading.Thread(target=vouch.run, args=(stop,), daemon=True)
        t.start()
        self.met = []
        self.hook(vouch, stop)
        try:
            time.sleep(3)
            self.assertNotEqual(self.order("dd", f"if={block}", "of=/dev/null", "count=1")[0], 0, "a los demás, cerrados")
            self.told()
            code, text = self.order(*again, *packages)
        finally:
            stop.set()
            vouch.wake.call()
            t.join(60)
            vouch.wake.close()
        got = self.told()
        refused = [a for a in got.values() if not a["target"] & cg.WIDE and a.get("session")]
        for busy in (False, True):
            if mine := [s for b, s in spent if b is busy]:
                said(f"vigilar los gestores {'mientras instalan' if busy else 'en reposo'}: {len(mine)} vueltas, "
                     f"{1000 * sum(mine) / len(mine):.2f} ms de procesador cada una ({1000 * max(mine):.0f} la que más)")
        said(f"{' '.join(packages)}: {len(seen)} procesos de gestor; contado: "
             f"{sorted({str(a.get('exe') or a['comm']) for a in got.values() if a.get('tx')})}; {events[:6]}; "
             f"sin poder comprobarse a la primera: {sorted(later)}; el gancho de dpkg, (mirado, segundos): {self.met}")
        self.assertEqual([(w, k["refused"]) for w, k in events if k.get("refused")], [])
        self.assertTrue(seen, "el gestor no se reconoció")
        self.assertEqual(refused, [], text)
        self.assertEqual(code, before[0], f"{text}\n-- sin nada puesto:\n{before[1]}")


if __name__ == "__main__":
    unittest.main()
