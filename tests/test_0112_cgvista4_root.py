"""0.1.2 · cgvista4, en un Linux de verdad (el trabajo root de la CI: systemd de pid 1, docker, bpf en lsm=).

Con los programas de SelfGuard cargados y el gate vivo:
- lo normal de systemd (recargar, arrancar y parar unidades, systemd-remount-fs con /sys/fs/cgroup en /etc/fstab) deja
  las opciones de cgroup2 como estaban;
- un montaje nuevo de cgroup2 desde fuera de Arx (mount(2), fsopen + FSCONFIG_CMD_CREATE) no se queda;
- si las opciones cambian (con la ventana abierta), el guardián las repone con su propio aviso del núcleo;
- cgnames arranca su aviso de cgroups nuevos;
- un contenedor privilegiado con el espacio de cgroups del anfitrión, y una máquina de systemd-nspawn --boot, arrancan.
Lo que se ve se escribe en stderr (el registro de la CI). Sin root, sin systemd o sin bpf en lsm=, no corre.
Corre con:  sudo python3 scripts/run_tests.py -k test_0112_cgvista4_root
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import cgroupfs  # noqa: E402
from arx.modules import bpflsm, bpfring, selfprotect  # noqa: E402

FSTAB = "/etc/fstab"
# dónde está cgroup2: en un árbol híbrido (/sys/fs/cgroup es un tmpfs con los de cgroup v1), en unified/
HYBRID = os.path.isfile("/sys/fs/cgroup/unified/cgroup.procs")
CG = "/sys/fs/cgroup/unified" if HYBRID else "/sys/fs/cgroup"


def _lsm_bpf() -> bool:
    try:
        with open("/sys/kernel/security/lsm", encoding="ascii") as f:
            return "bpf" in f.read().split(",")
    except OSError:
        return False


REAL = sys.platform.startswith("linux") and hasattr(os, "geteuid") and os.geteuid() == 0 and \
    os.path.isdir("/run/systemd/system") and _lsm_bpf() and os.environ.get("ARX_TESTS_AS_ROOT") == "1"


def say(*parts) -> None:
    print("cgvista4:", *parts, file=sys.stderr, flush=True)


def run(*argv, timeout=120, **kw) -> subprocess.CompletedProcess:
    r = subprocess.run(list(argv), capture_output=True, text=True, timeout=timeout, **kw)
    say("$", " ".join(argv), "→", r.returncode, (r.stdout + r.stderr).strip()[-400:])
    return r


def mount_flags() -> str:
    """Las del montaje del árbol (rw,nosuid,nodev,…): un remontaje que no las diga se las quitaría al sistema."""
    return run("findmnt", "-no", "VFS-OPTIONS", CG).stdout.strip() or "rw,nosuid,nodev,noexec,relatime"


def options() -> list[str]:
    return sorted(cgroupfs.cgroup2_options() or [])


class _Loaded(unittest.TestCase):
    """SelfGuard cargado como en el gate (este proceso es el gate), su latido y el aviso del guardián."""

    @classmethod
    def setUpClass(cls):
        cls.ring, _disp = bpfring.urgent()
        cls.sg = bpflsm.SelfGuard(ring=(cls.ring.fd, cls.ring.lost_fd) if cls.ring is not None else None)
        cls.sg.protect({os.getpid(): bpflsm.ROLE_GUARD})
        cls.sg.allow_systemd(True)
        cls.sg.gate_alive()
        cls.stop = threading.Event()

        def beat():
            while not cls.stop.wait(1.0):
                cls.sg.gate_alive()
        cls.beat = threading.Thread(target=beat, daemon=True)
        cls.beat.start()
        cls.start = options()
        say("núcleo", os.uname().release, "· opciones de cgroup2:", ",".join(cls.start),
            "· ganchos:", getattr(cls.sg, "cg2opts_guarded", None), "remount", getattr(cls.sg, "remount_guarded", None))
        # el guardián, como en marcha: su base (la de este arranque) y su propio aviso del núcleo
        cls.said = []
        cls.rundir = tempfile.TemporaryDirectory()        # su base (cg2-options.json) se va con la clase
        cls.patches = [mock.patch.object(selfprotect.vitals, "report", cls.said.append),
                       mock.patch.object(selfprotect.config, "run_dir",
                                         lambda d=__import__("pathlib").Path(cls.rundir.name): d)]
        for p in cls.patches:
            p.start()
        selfprotect._cgopts.update(opts=None, told=None, at=None)
        selfprotect._cgwatch.update(watch=None, why=None)
        cls.watch_why = selfprotect.guardian_cg_watch()
        say("aviso del guardián:", cls.watch_why or "puesto", selfprotect._cgwatch.get("watch") and
            selfprotect._cgwatch["watch"].hooks)

    @classmethod
    def tearDownClass(cls):
        if selfprotect._cgwatch.get("watch") is not None:
            selfprotect._cgwatch["watch"].close()
        for p in cls.patches:
            p.stop()
        cls.rundir.cleanup()
        cls.stop.set()
        cls.sg.close()
        bpfring.close()
        if options() != cls.start:
            cgroupfs.restore_options(cls.start)

    def setUp(self):
        self.sg.attempts()                             # lo de antes, fuera
        self.first_look = False
        self.addCleanup(self.back)

    def settled(self, s: float = 5.0) -> list[str]:
        """Las opciones cuando el guardián haya podido reponerlas (o a los `s` segundos)."""
        end = time.monotonic() + s
        while options() != self.start and time.monotonic() < end:
            time.sleep(0.05)
        return options()

    def forget_base(self):
        """El guardián, como si no hubiera mirado nunca: sin base ni fichero. Con `_cgopts_lock` cogido."""
        base = os.path.join(self.rundir.name, selfprotect.CG2_BASE)
        if os.path.exists(base):
            os.unlink(base)
        selfprotect._cg2_note("otro arranque")          # lo apuntado es de otro: aquí no tiene por qué haber fichero
        selfprotect._cgopts.update(opts=None, told=None, at=None, start=None, file=None)

    def back(self):
        if self.first_look:                            # la base que apuntó esa prueba no es la de las demás
            with selfprotect._cgopts_lock:
                self.forget_base()
                cgroupfs.restore_options(self.start)
            selfprotect.cg_options_findings(force=True)
        if options() != self.start:
            say("opciones distintas al acabar:", ",".join(options()), "· se reponen")
            cgroupfs.restore_options(self.start)

    def denied(self) -> list[dict]:
        got = self.sg.attempts()
        if got:
            say("negado:", got)
        return got


@unittest.skipUnless(REAL, "root en Linux con systemd y bpf en lsm=")
class OnTheRealKernel(_Loaded):
    def test_what_systemd_does_normally(self):
        run("systemctl", "daemon-reload")
        run("systemd-run", "--wait", "-q", "true")
        run("systemd-run", "--wait", "-q", "-p", "MemoryMax=64M", "--slice=arx-prueba.slice", "true")
        run("systemctl", "restart", "systemd-tmpfiles-clean.timer")
        self.assertEqual(self.denied(), [])
        self.assertEqual(options(), self.start)

    def test_remount_fs_with_the_tree_in_fstab(self):
        """Con /sys/fs/cgroup en /etc/fstab, systemd-remount-fs vuelve a montarlo: las opciones quedan como estaban,
        aunque la unidad acabe fallando (se escribe lo que se ve)."""
        with open(FSTAB, encoding="utf-8") as f:
            before = f.read()

        def put_back():
            with open(FSTAB, "w", encoding="utf-8") as f:
                f.write(before)
            run("systemctl", "daemon-reload")
        self.addCleanup(put_back)
        with open(FSTAB, "a", encoding="utf-8") as f:
            f.write(f"\ncgroup2 {CG} cgroup2 rw,nosuid,nodev,noexec,relatime,{','.join(self.start)} 0 0\n")
        run("systemctl", "daemon-reload")
        r = run("systemctl", "restart", "systemd-remount-fs")
        run("systemctl", "status", "--no-pager", "systemd-remount-fs")
        say("systemd-remount-fs:", "bien" if r.returncode == 0 else f"acabó en {r.returncode}", "· negado:",
            self.denied())
        self.assertEqual(self.settled(), self.start)

    def test_a_new_mount_from_outside_does_not_stay(self):
        d = tempfile.mkdtemp()
        self.addCleanup(os.rmdir, d)
        r = run("mount", "-t", "cgroup2", "none", d)
        if r.returncode == 0:
            run("umount", d)
        self.assertNotEqual(r.returncode, 0, "mount(2) de cgroup2 desde fuera de Arx")
        probe = (
            "import ctypes, os, sys\n"
            "libc = ctypes.CDLL(None, use_errno=True)\n"
            "fd = libc.syscall(430, b'cgroup2', 0)\n"                   # fsopen
            "if fd < 0: sys.exit(10 + ctypes.get_errno())\n"
            "r = libc.syscall(431, fd, 6, None, None, 0)\n"             # fsconfig(FSCONFIG_CMD_CREATE)
            "sys.exit(0 if r == 0 else 100 + ctypes.get_errno())\n")
        r = run("systemd-run", "--wait", "--pipe", "-q", sys.executable, "-I", "-c", probe)
        self.assertNotEqual(r.returncode, 0, "fsopen + FSCONFIG_CMD_CREATE desde fuera de Arx")
        # por fsopen, get_tree aplica las opciones antes de cualquier gancho que pueda negar: las repone el guardián
        say("tras fsopen, al momento:", ",".join(options()) or "—")
        self.assertEqual(self.settled(), self.start)
        say("negado (marca", bpflsm.CGOPTS_MARK, "):", [a for a in self.denied() if a.get("sig") == bpflsm.CGOPTS_MARK])

    def test_the_guardian_puts_them_back(self):
        """Con la ventana abierta se cambian (un remontaje que quita una); el guardián, con su aviso, las repone."""
        self.assertIsNone(self.watch_why)
        drop = next((o for o in self.start if o != "nsdelegate"), None) or "nsdelegate"
        other = [o for o in self.start if o != drop]
        flags = mount_flags()
        self.sg.unlock(time.monotonic_ns() + 10_000_000_000)
        try:
            r = run("mount", "-o", ",".join(["remount", flags, *other]), "none", CG)
        finally:
            self.sg.unlock(0)
        self.assertEqual(r.returncode, 0)
        got = self.settled()
        say("repuestas:", got == self.start, "· dicho:", [s.get("detail") for s in self.said][-2:])
        self.assertEqual(got, self.start)
        self.assertEqual(mount_flags(), flags)

    def before_arx(self, *opts) -> subprocess.CompletedProcess:
        """Un remontaje con esas opciones antes de que Arx mire por primera vez: el guardián, sin base ni fichero."""
        flags = mount_flags()
        self.said.clear()
        self.first_look = True
        with selfprotect._cgopts_lock:                 # el repaso del guardián espera a que hayan cambiado
            self.forget_base()
            self.sg.unlock(time.monotonic_ns() + 10_000_000_000)
            try:
                r = run("mount", "-o", ",".join(["remount", *opts, *flags.split(",")[1:]]), "none", CG)
            finally:
                self.sg.unlock(0)
            say("antes de la primera mirada:", ",".join(options()) or "—")
        return r

    def test_what_systemd_set_is_known(self):
        want = selfprotect._cg2_expected()
        say("lo que puso systemd:", ",".join(want) or "—", "· el núcleo admite:",
            ",".join(sorted(cgroupfs.cgroup2_supported())))
        self.assertLessEqual({"nsdelegate", "memory_recursiveprot"} & set(self.start), set(want))
        self.assertLessEqual(set(want), set(self.start))

    def test_missing_before_the_first_look(self):
        want = selfprotect._cg2_expected()
        if not want:
            self.skipTest("aquí no se sabe qué puso systemd")
        self.assertEqual(self.before_arx("rw").returncode, 0)
        for f in selfprotect.cg_options_findings(force=True):
            self.said.append(f)
        self.assertLessEqual(set(want), set(self.settled()))
        say("dicho:", [f["detail"] for f in self.said])
        self.assertEqual([f["fp_key"] for f in self.said], ["self_tamper|cgoptions_start"])

    def test_a_read_only_superblock_is_made_writable(self):
        def put_back():                                # pase lo que pase, las demás pruebas encuentran el árbol de escritura
            cgroupfs.restore_options(self.start)
            cgroupfs.make_writable(CG)
        self.addCleanup(put_back)
        selfprotect._cgmounts.clear()                  # otro arranque: nada mirado todavía
        self.addCleanup(selfprotect._cgmounts.clear)
        r = self.before_arx("ro", *self.start)
        if r.returncode != 0:
            self.skipTest("alguien tiene un fichero de cgroup2 abierto para escribir: el núcleo no lo deja (EBUSY)")
        # mount(8) pone de solo lectura el superbloque y también el montaje: el barrido repone los dos, en este orden
        self.assertEqual(mount_flags().split(",")[0], "ro")
        for f in selfprotect.cg_mount_findings() + selfprotect.cg_options_findings(force=True):
            self.said.append(f)
        self.assertEqual(self.settled(), self.start)
        say("dicho:", [f["detail"] for f in self.said])
        self.assertEqual(mount_flags().split(",")[0], "rw")
        group = os.path.join(CG, f"arx-prueba-{os.getpid()}")
        os.mkdir(group)
        os.rmdir(group)

    def test_saying_rw_makes_a_superblock_writable(self):
        """La llamada con la que se reponen, en un superbloque propio (tmpfs), que sí se deja poner en solo lectura."""
        d = tempfile.mkdtemp()
        self.addCleanup(os.rmdir, d)
        self.assertEqual(run("mount", "-t", "tmpfs", "none", d).returncode, 0)
        self.addCleanup(run, "umount", d)

        def sb() -> str:
            return run("findmnt", "-no", "FS-OPTIONS", d).stdout.split(",")[0].strip()
        self.assertEqual(run("mount", "-o", "remount,ro", "none", d).returncode, 0)
        self.assertEqual(sb(), "ro")
        cgroupfs._reconfigure([], d)
        self.assertEqual(sb(), "rw")

    def test_cgnames_starts_its_watch(self):
        from arx.modules import cgnames
        self.assertTrue(cgnames.start())
        self.addCleanup(cgnames.stop)

    def test_a_privileged_container_with_the_hosts_cgroup_namespace(self):
        if not shutil.which("docker"):
            self.skipTest("sin docker")
        r = run("docker", "run", "--rm", "--privileged", "--cgroupns=host", "debian:12",
                "sh", "-c", "mkdir -p /m && mount -t cgroup2 none /m && echo montado || echo no", timeout=300)
        self.assertEqual(r.returncode, 0)
        say("contenedor --privileged --cgroupns=host:", r.stdout.strip())
        r = run("docker", "run", "--rm", "--privileged", "debian:12",
                "sh", "-c", "mkdir -p /m && mount -t cgroup2 none /m && echo montado || echo no", timeout=300)
        self.assertEqual(r.returncode, 0)
        say("contenedor --privileged con su espacio de cgroups:", r.stdout.strip())
        self.assertIn("montado", r.stdout, "desde su propio espacio de cgroups sus opciones no cambian: pasa")
        self.assertEqual(self.settled(), self.start)

    def test_a_container_with_its_cgroup_namespace_does_not_remount_the_systems(self):
        """Comparte el superbloque: un remontaje sin bind desde dentro le pondría el solo lectura a todo el sistema.
        Falla, y en el sistema sigue en rw."""
        if not shutil.which("docker"):
            self.skipTest("sin docker")
        self.assertTrue(getattr(self.sg, "remount_guarded", False), "sin el gancho del remontaje")

        def host_rw():
            got = run("findmnt", "-no", "OPTIONS", CG).stdout.strip().split(",")
            return got[:1] == ["rw"] and "ro" not in got

        def put_back():
            if not host_rw():
                say("el sistema quedó de solo lectura · se repone")
                self.sg.unlock(time.monotonic_ns() + 10_000_000_000)
                try:
                    run("mount", "-o", ",".join(["remount", flags, *self.start]), "none", CG)
                finally:
                    self.sg.unlock(0)
        self.assertTrue(host_rw())
        flags = mount_flags()
        self.addCleanup(put_back)
        # en un árbol híbrido docker no le da cgroup2 (ni, por omisión, su espacio de cgroups): lo monta él
        at = "/mnt" if HYBRID else "/sys/fs/cgroup"
        r = run("docker", "run", "--rm", "--privileged", "--cgroupns=private", "debian:12", "sh", "-c",
                f"{'mount -t cgroup2 none /mnt; ' if HYBRID else ''}grep -c ' {at} cgroup2 rw,' /proc/self/mounts; "
                f"mount -o remount,ro {at} && echo ro || echo no", timeout=300)
        self.assertEqual(r.returncode, 0)
        denied = self.denied()
        self.assertEqual(r.stdout.split()[:1], ["1"], f"el contenedor no tiene cgroup2 en {at}: {r.stderr[-500:]}")
        say("remontaje desde un contenedor con su espacio de cgroups:", r.stdout.strip(), "· negado:", denied)
        self.assertEqual(r.stdout.strip().splitlines()[-1:], ["no"])
        # lo niega el gancho: el núcleo solo lo rechaza (EBUSY) si alguien tiene un fichero de cgroup2 abierto para
        # escribir, como el memory.pressure de un systemd reciente
        self.assertEqual([a["comm"] for a in denied], ["mount"])
        self.assertTrue(host_rw(), "/sys/fs/cgroup del sistema en solo lectura")
        group = os.path.join(CG, f"arx-prueba-{os.getpid()}")
        os.mkdir(group)                                # el sistema sigue pudiendo crear cgroups
        os.rmdir(group)
        self.assertEqual(self.settled(), self.start)


def _engine() -> str | None:
    """docker o, si no lo hay, podman (como root): con qué se hace el árbol de la máquina de nspawn."""
    return next((e for e in ("docker", "podman") if shutil.which(e)), None)


@unittest.skipUnless(REAL, "root en Linux con systemd y bpf en lsm=")
class ContainersStartWithEverythingOn(_Loaded):
    """Un contenedor de docker, uno de podman sin root y una máquina de systemd-nspawn --boot arrancan con los
    programas del gate cargados y el aviso del guardián puesto; las opciones de cgroup2 del sistema, iguales."""

    IMAGE = "docker.io/library/debian:12"
    USER = "arxlimk"

    @classmethod
    def setUpClass(cls):
        cls.alone = cls.rootless() if shutil.which("podman") else None    # antes de cargar nada: el de comparar
        super().setUpClass()

    @classmethod
    def rootless(cls) -> tuple[int, str]:
        """Un contenedor de podman de una cuenta que no es root, desde cero: cómo acabó y lo que dijo. Con el entorno
        de esa cuenta y nada más: /etc/environment vale para todas y puede llevar los directorios de otra (el
        XDG_RUNTIME_DIR y el XDG_CONFIG_HOME de runner, en las máquinas de GitHub)."""
        import pwd
        who = pwd.getpwnam(cls.USER)
        rundir = f"/run/user/{who.pw_uid}"
        podman = ["env", "-i", f"HOME={who.pw_dir}", f"USER={cls.USER}", f"LOGNAME={cls.USER}",
                  "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", f"XDG_RUNTIME_DIR={rundir}",
                  f"DBUS_SESSION_BUS_ADDRESS=unix:path={rundir}/bus", "podman", "run", "--rm", cls.IMAGE, "sh", "-c",
                  "id -u; grep cgroup /proc/self/mounts; true"]     # acaba en 0 si arrancó, tenga lo que tenga montado
        run("loginctl", "enable-linger", cls.USER)
        end = time.monotonic() + 30
        while not os.path.exists(f"{rundir}/bus") and time.monotonic() < end:
            time.sleep(0.2)
        try:
            r = run("systemd-run", f"--machine={cls.USER}@", "--user", "--wait", "--pipe", "-q", *podman, timeout=600,
                    cwd="/")
            said = f"con systemd-run: {r.returncode} {r.stderr.strip()[-1500:]}"
            if r.returncode != 0:   # sin --machine (systemd viejo): por runuser, con el gestor de cgroups de podman
                r = run("runuser", "-u", cls.USER, "--", *podman, timeout=600, cwd="/")
                said += f"\ncon runuser: {r.returncode} {r.stderr.strip()[-1500:]}"
            return r.returncode, said
        finally:      # sin su sesión ni el proceso que podman deja en ella: la próxima vez vuelve a empezar
            run("loginctl", "disable-linger", cls.USER)
            run("loginctl", "terminate-user", cls.USER)
            end = time.monotonic() + 30
            while os.path.exists(rundir) and time.monotonic() < end:
                time.sleep(0.2)

    def test_a_docker_container(self):
        if not shutil.which("docker"):
            self.skipTest("sin docker")
        r = run("docker", "run", "--rm", self.IMAGE, "sh", "-c",
                "grep cgroup /proc/self/mounts; ls /sys/fs/cgroup | head -3", timeout=300)
        self.assertEqual(r.returncode, 0)
        # runc lo deja de solo lectura con bind: no es un remontaje. En un árbol híbrido le da los de cgroup v1
        self.assertIn(" cgroup ro," if HYBRID else " cgroup2 ro,", r.stdout)
        self.assertEqual(self.denied(), [])
        self.assertEqual(self.settled(), self.start)

    def test_a_rootless_podman_container(self):
        if not shutil.which("podman"):
            self.skipTest("sin podman")
        code, said = self.alone
        if code != 0:
            self.skipTest(f"en este equipo podman sin root no arranca un contenedor ni sin los programas de Arx: {said}")
        self.sg.attempts()
        code, said = self.rootless()
        denied = self.denied()
        self.assertEqual(code, 0, f"sin los programas de Arx arrancó, con ellos no · negado: {denied}\n{said}")
        self.assertEqual(denied, [])
        self.assertEqual(self.settled(), self.start)

    def test_a_systemd_nspawn_machine_boots(self):
        engine = _engine()
        if not (shutil.which("systemd-nspawn") and engine):
            self.skipTest("sin systemd-nspawn, o sin docker ni podman para hacer su árbol")
        top = tempfile.mkdtemp(prefix="arx-nspawn-")   # el árbol, dentro: nspawn deja su .#<árbol>.lck al lado
        self.addCleanup(shutil.rmtree, top, True)
        name = f"arx-nspawn-{os.getpid()}"   # no el del directorio: mkdtemp puede poner «_», que nspawn no admite
        d = os.path.join(top, name)
        os.mkdir(d)
        os.chmod(d, 0o755)      # es la «/» de la máquina: en 0700, su dbus (con su propia cuenta) no puede entrar
        r = run(engine, "run", "--name", name, self.IMAGE, "sh", "-c",
                "apt-get update -qq && apt-get install -y -qq systemd systemd-sysv dbus >/dev/null", timeout=600)
        self.addCleanup(run, engine, "rm", "-f", name)
        self.assertEqual(r.returncode, 0)
        exp = subprocess.Popen([engine, "export", name], stdout=subprocess.PIPE)
        subprocess.run(["tar", "-x", "-C", d], stdin=exp.stdout, check=True)
        exp.stdout.close()
        self.assertEqual(exp.wait(), 0)
        up, denied, why = self.boot(name, d, os.path.join(top, "consola-1"), "1")
        self.assertTrue(up, why)
        self.assertEqual(denied, [], why)
        self.assertEqual(self.settled(), self.start)
        # Con SYSTEMD_NSPAWN_USE_CGNS=0 (no es lo de siempre) nspawn monta cgroup2 desde el espacio inicial y sin
        # opciones: se las quitaría a todo el sistema. Se niega, nspawn lo dice y el sistema queda como estaba.
        up, denied, why = self.boot(name, d, os.path.join(top, "consola-0"), "0")
        self.assertEqual(options(), self.start, why)      # sin esperar al guardián: no llegaron a cambiar
        self.assertFalse(up, why)
        self.assertIn("systemd-nspawn", [a["comm"] for a in denied], why)

    BOOT_S = 120     # tarda unos segundos; el margen, para una VM de la CI cargada

    def boot(self, name: str, tree: str, console: str, cgns: str) -> tuple[bool, list[dict], str]:
        """Si la máquina llegó a running (o degraded) antes de BOOT_S, lo que se negó mientras tanto y, para el fallo,
        lo último que contestó y lo que dijo su consola. Acaba apagada. Con el árbol de cgroups del sistema en la
        máquina: un systemd-nspawn anterior al 252 no reconoce el systemd de Debian 12 (está en /usr/lib/<arq>/systemd)
        y le monta los de cgroup v1, que no son los que se miran aquí."""
        with open(console, "wb") as out:
            machine = subprocess.Popen(["systemd-nspawn", "-q", "-D", tree, "-M", name, "--boot"],
                                       stdin=subprocess.DEVNULL, stdout=out, stderr=subprocess.STDOUT,
                                       env={**os.environ, "SYSTEMD_NSPAWN_USE_CGNS": cgns,
                                            "SYSTEMD_NSPAWN_UNIFIED_HIERARCHY": "1"})
        began, state = time.monotonic(), "sin respuesta"
        try:
            while state not in ("running", "degraded") and machine.poll() is None and \
                    time.monotonic() - began < self.BOOT_S:
                try:
                    r = run("systemctl", "-M", name, "is-system-running", timeout=20)
                    state = r.stdout.strip() or r.stderr.strip() or "sin respuesta"
                except subprocess.TimeoutExpired:
                    state = "systemctl -M no contestó en 20 s"
                if state not in ("running", "degraded"):
                    time.sleep(1)
            took = time.monotonic() - began
        finally:
            ended = machine.poll()
            if ended is None:
                try:
                    run("machinectl", "poweroff", name, timeout=60)
                    machine.wait(60)
                except subprocess.TimeoutExpired:
                    run("machinectl", "terminate", name)
                    machine.kill()
                    machine.wait()
        denied = self.denied()
        say(f"systemd-nspawn --boot (SYSTEMD_NSPAWN_USE_CGNS={cgns}): {state} a los {took:.0f} s · negado:", denied)
        with open(console, encoding="utf-8", errors="replace") as f:
            last = f.read()[-3000:]
        how = "seguía en marcha" if ended is None else f"acabó en {ended}"
        return state in ("running", "degraded"), denied, \
            f"{state} a los {took:.0f} s · nspawn {how} · negado: {denied} · su consola:\n{last}"


if __name__ == "__main__":
    unittest.main()
