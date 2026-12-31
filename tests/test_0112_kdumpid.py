"""0.1.2 · el kernel de volcado del kdump de la distribución, reconocido por su identidad (kdumpid), y lo que deja una
ventana de módulos al cerrarse.

Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import contextlib  # noqa: E402
import json  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from pathlib import Path  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx.modules import bpflsm as b, kdumpid as kd, modguard as m, selfprotect  # noqa: E402

RELEASE = "6.12.1-amd64"
KERNEL, INITRD = f"/boot/vmlinuz-{RELEASE}", f"/var/lib/kdump/initrd.img-{RELEASE}"
UNIT = "kdump-tools.service"
FRAG = f"/usr/lib/systemd/system/{UNIT}"
TOOL = "/usr/sbin/kdump-config"
INIT = "/etc/init.d/kdump-tools"
CMDLINE = "root=UUID=1 ro quiet systemd.unit=kdump-tools-dump.service nr_cpus=1"
EXE = (8, 77)


def link(pid, ppid, exe, argv, script=None, **kw):
    return {"pid": pid, "ppid": ppid, "start": pid * 10, "exe": exe, "id": EXE if exe.endswith("kexec") else (8, pid),
            "argv": argv, "script": script, "ns": 1, "ses": None, "env": None, "parts": None, "path": [], **kw}


def boot_chain(**kexec):
    argv = ["/sbin/kexec", "-p", f"--command-line={CMDLINE}", f"--initrd={INITRD}", KERNEL]
    return [link(30, 20, "/usr/sbin/kexec", kexec.pop("argv", argv), **kexec),
            link(20, 10, "/usr/bin/dash", ["/bin/sh", TOOL, "load"], TOOL),
            link(10, 1, "/usr/bin/dash", ["/bin/sh", INIT, "start"], INIT)]


class Gate:
    """El gate de mentira: lo sellado, la vez del arranque, la ventana y lo que se le da al núcleo."""

    def __init__(self, box=None, turn=True, window=None):
        self.box, self.turn, self.window = {} if box is None else box, turn, window
        self.events, self.granted, self.dropped, self.done = [], [], [], 0
        self.mark, self.restarted, self.unproven, self.restarts = None, [], [], True

    def kdump_box(self):
        return self.box

    def kdump_save(self, box):
        self.box = box

    def kdump_left(self):
        return self.turn

    def kdump_mark(self):
        return self.mark

    def kdump_restart(self, unit):
        self.restarted.append(unit)
        return self.restarts

    def kdump_unproven(self, *a):
        self.unproven.append(a)

    def kdump_window(self):
        return self.window

    def kdump_grant(self, *a):
        self.granted.append(a)

    def kdump_drop(self, *a):
        self.dropped.append(a)

    def kdump_done(self, mark):
        self.done, self.mark = self.done + 1, mark

    def kdump_event(self, action, **kw):
        self.events.append({"action": action, **kw})


class Case(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d, True)

    def patch(self, target, name, value):
        p = mock.patch.object(target, name, value)
        p.start()
        self.addCleanup(p.stop)
        return p


class Dpkg:
    """Lo instalado en un servidor dpkg y lo que Arx selló de ello (pkgseal). Cada fichero es de un paquete con su nombre,
    salvo los de `files`."""

    def __init__(self, case, files=()):
        from arx.modules import aptchain, pkgdb, pkgseal
        self.files, self.have, self.recs, self.valid, self.busy = dict(files), {}, {}, True, None
        case.patch(pkgdb, "backend", lambda: "dpkg")
        case.patch(pkgdb, "owners", lambda paths: {p: self.owner(p) for p in paths})
        case.patch(pkgseal, "dpkg_busy", lambda: self.busy)
        case.patch(pkgseal, "_judged", lambda p: (self.recs.get(p) if self.valid else None, self.valid))
        case.patch(pkgseal, "_status_for", lambda p: {"name": p, "arch": "amd64", "version": self.have[p][0]}
                   if self.have.get(p, ("",))[0] else None)
        case.patch(pkgseal, "_status_cached", lambda: self.have)
        case.patch(aptchain, "installed_md5sums", lambda name, arch: (self.have[name][1], ""))

    def owner(self, path):
        pkg = self.files.get(path, os.path.basename(path))
        if pkg and pkg not in self.have:
            self.install(pkg, "1", "signed")
        return pkg

    def install(self, pkg, version, lvl=None, data=None):
        """Lo que deja dpkg, y con `lvl` lo que Arx dice después (sin él, aún no lo ha mirado)."""
        self.have[pkg] = (version, data or f"{pkg} {version}".encode())
        if lvl:
            self.judge(pkg, lvl)

    def judge(self, pkg, lvl, **bad):
        from arx.modules import pkgseal
        version, data = self.have[pkg]
        self.recs[pkg] = {"ver": version, "md5": pkgseal._digest(data), "lvl": lvl, **({"bad": bad} if bad else {})}

    def now(self, pkg):
        return kd.ids_of([pkg])[pkg]


class Command(Case):
    def test_what_it_loads(self):
        self.assertEqual(kd.parse(["kexec", "-p", "-s", "--command-line=a b", "--initrd=/i", "/k"]),
                         {"kernel": "/k", "initrd": "/i", "dtb": None, "cmdline": "a b"})
        self.assertEqual(kd.parse(["kexec", "-ps", "--append", "x", "--ramdisk", "/i", "/k"])["cmdline"], "x")
        self.assertEqual(kd.parse(["kexec", "--load-panic", "--dtb=/d", "--initrd=/i", "/k"])["dtb"], "/d")

    def test_what_is_not_known_is_refused(self):
        for argv in (["-l", "--initrd=/i", "/k"], ["-p", "/k"], ["-p", "--initrd=/i"], ["-p", "--initrd=/i", "k"],
                     ["-p", "--initrd=/i", "/k", "/k2"], ["-p", "--initrd=/i", "--initrd=/j", "/k"],
                     ["-p", "--initrd=/i", "--module=/x", "/k"], ["-p", "--initrd=/i", "-t", "elf", "/k"],
                     ["-p", "/k", "--initrd"], ["--initrd=/i", "/k"]):
            with self.subTest(argv=argv), self.assertRaises(kd.Refused) as r:
                kd.parse(["kexec", *argv])
            self.assertEqual(r.exception.code, "option")
        with self.assertRaises(kd.Refused) as r:            # y se dice cuál
            kd.parse(["kexec", "-p", "--module=/x", "--initrd=/i", "/k"])
        self.assertEqual(r.exception.what, "--module=/x")

    def test_who_starts_in_the_crash_kernel(self):
        said = 'KDUMP_CMDLINE_APPEND="reset_devices systemd.unit=kdump-tools-dump.service nr_cpus=1"\nroot=UUID=1 ro'
        self.assertIsNone(kd.steering(CMDLINE, said))
        self.assertIsNone(kd.steering("quiet irqpoll maxcpus=1 initcall_debug", ""))
        for word in ("init=/bin/sh", "rdinit=/x", "systemd.unit=rescue.target", "rd.break", "root=/dev/sdb1",
                     "module.sig_enforce=0"):
            self.assertEqual(kd.steering(f"ro {word}", said), word)

    def test_the_command_is_the_one_of_the_unit(self):
        text = "[Service]\nType=oneshot\nExecStart=/usr/bin/kdumpctl start\nExecStop=/usr/bin/kdumpctl stop\n"
        self.assertTrue(kd.exec_matches(["/bin/bash", "/usr/bin/kdumpctl", "start"], text))
        self.assertTrue(kd.exec_matches(["/usr/bin/kdumpctl", "start"], text))
        for argv in (["/bin/bash", "/usr/bin/kdumpctl", "stop"], ["/bin/bash", "/tmp/kdumpctl", "start"],
                     ["/tmp/bash", "/usr/bin/kdumpctl", "start"], ["/usr/bin/kdumpctl"], ["start"],
                     ["/bin/bash", "-c", "x", "/usr/bin/kdumpctl", "start"]):
            self.assertFalse(kd.exec_matches(argv, text), argv)

    def test_which_kernel(self):
        self.assertEqual(kd.release_of(KERNEL), RELEASE)
        self.assertEqual(kd.release_of(f"/usr/lib/modules/{RELEASE}/vmlinuz"), RELEASE)
        for p in ("/boot/vmlinuz", "/tmp/vmlinuz-6.12", "/boot/x/vmlinuz-6.12", "/lib/modules/../x/vmlinuz"):
            self.assertIsNone(kd.release_of(p))
        with mock.patch.object(os, "uname", lambda: mock.Mock(release=RELEASE)):
            self.assertTrue(kd.kernel_named(RELEASE, {}))
            self.assertFalse(kd.kernel_named("5.10.0-1", {"/etc/sysconfig/kdump": "#KDUMP_KERNELVER=5.10.0-1\n"}))
            self.assertTrue(kd.kernel_named("5.10.0-1", {"/etc/sysconfig/kdump": 'KDUMP_KERNELVER="5.10.0-1"\n'}))
            self.assertTrue(kd.kernel_named("5.10.0-1", {"/etc/default/kdump-tools": "KDUMP_KERNEL=/boot/vmlinuz-5.10.0-1"}))

    def test_a_copy_of_the_packaged_kernel(self):
        """En la familia de Red Hat, el de /boot es una copia del de /lib/modules."""
        copy, base = self.d / "copy", self.d / "modules" / RELEASE / "vmlinuz"
        base.parent.mkdir(parents=True)
        copy.write_bytes(b"k")
        base.write_bytes(b"k")
        self.patch(kd, "MODULES", str(self.d / "modules"))
        self.patch(kd, "packaged", lambda paths: {p: p == str(base) for p in paths})
        self.assertTrue(kd.kernel_intact(str(copy), RELEASE))
        copy.write_bytes(b"other")
        self.assertFalse(kd.kernel_intact(str(copy), RELEASE))
        self.patch(kd, "packaged", lambda paths: dict.fromkeys(paths, False))
        copy.write_bytes(b"k")
        self.assertFalse(kd.kernel_intact(str(copy), RELEASE))

    def test_the_script_of_an_interpreter(self):
        for exe, argv, want in (("/usr/bin/dash", ["/bin/sh", "/etc/init.d/x", "start"], "/etc/init.d/x"),
                                ("/usr/bin/bash", ["/bin/bash", "--norc", "/usr/bin/dracut", "-c"], "/usr/bin/dracut"),
                                ("/usr/bin/bash", ["/bin/bash", "-ec", "cmd"], ""), ("/usr/bin/bash", ["bash"], ""),
                                ("/usr/bin/bash", ["bash", "x/../y"], "/w/y"), ("/usr/bin/cp", ["cp", "a", "b"], None),
                                ("/usr/bin/python3.12", ["python3", "-m", "x"], "")):
            self.assertEqual(kd.script_of(exe, argv, "/w"), want, argv)


class Link(Case):
    def test_its_environment(self):
        from arx.modules import opwrites
        self.patch(kd, "_stat", lambda pid: (1, 5))
        self.patch(kd, "_exe_id", lambda pid: EXE)
        self.patch(kd.os, "readlink", lambda p: "/usr/bin/dash" if p.endswith("exe") else "/")
        self.patch(kd.os, "stat", lambda p: mock.Mock(st_ino=1))
        self.patch(opwrites, "audit_ids", lambda pid: None)
        for env, want in (("PATH=/usr/bin:/opt/x\0HOME=/", (None, None, ["/opt/x"])),
                          ("LANG=C\0LD_AUDIT=/x", ("LD_AUDIT", None, [])), ("BASH_ENV=/x", ("BASH_ENV", None, [])),
                          ("dracutbasedir=/x", (None, "dracutbasedir", [])), ("CONFDIR=/x", (None, "CONFDIR", [])),
                          ("MY_CONFDIR=/x\0NOTE=dracutbasedir=/x", (None, None, []))):
            env += "\0PATH=/usr/sbin:/usr/bin/\0" if "PATH" not in env else "\0"
            self.patch(kd, "_raw", lambda p, n=0, env=env: env.encode() if p.endswith("environ") else b"/bin/sh\0/a\0")
            got = kd._link(9)
            self.assertEqual((got["env"], got["parts"], got["path"]), want, env)
            self.assertEqual((got["script"], got["argv"], got["ns"]), ("/a", ["/bin/sh", "/a"], 1))


class Judged(Case):
    """Todo lo que tiene que cumplir el kexec que espera."""

    def setUp(self):
        super().setUp()
        from arx import sdbus
        self.kernel, self.initrd = self.d / "k", self.d / "i"
        self.kernel.write_bytes(b"kernel")
        self.initrd.write_bytes(b"initrd")
        self.links, self.unpacked, self.traced = boot_chain(), set(), 0
        self.changed, self.lease = {}, True
        self.texts = {FRAG: f"[Service]\nExecStart={INIT} start\n", "/proc/cmdline": "root=UUID=1 ro quiet\n",
                      "/etc/default/kdump-tools": 'X="systemd.unit=kdump-tools-dump.service nr_cpus=1"\n'}
        self.units = {UNIT: {"LoadState": "loaded", "MainPID": 10, "ControlPID": 0, "FragmentPath": FRAG}}
        self.gate = Gate({"v": 1, "known": {kd.digest(str(self.initrd)): {"at": 1}}, "conf": {}})
        self.w = kd.Watch(self.gate)
        self.w.exes = {EXE: b"key"}
        real = os.open
        paths = {KERNEL: str(self.kernel), INITRD: str(self.initrd)}
        self.patch(kd.os, "open", lambda p, *a: real(paths.get(p, p), *a))
        self.patch(kd.os.path, "realpath", lambda p: p)
        self.patch(kd.os, "uname", lambda: mock.Mock(release=RELEASE))
        self.patch(kd.os, "stat", lambda p, _s=os.stat, **k: mock.Mock(st_ino=1) if str(p) == "/proc/1/ns/mnt"
                   else _s(p, **k))
        self.patch(kd, "chain", lambda pid: self.links)
        self.patch(kd, "_tracer", lambda pid: self.traced)
        self.patch(kd, "_stat", lambda pid: (20, 300))
        self.patch(kd, "_mapped", lambda pid: ["/usr/sbin/kexec", "/usr/lib/libc.so.6"])
        self.patch(kd, "packaged", lambda paths: {p: p not in self.unpacked for p in paths})
        self.patch(kd, "unproven", lambda paths: {p: d for p, d in self.changed.items() if p in paths})
        self.patch(kd, "_walk", lambda paths: ["/etc/default/kdump-tools"])
        self.patch(kd, "lease", lambda fd: self.lease)
        self.patch(kd, "HOLD_S", 0.0)
        self.patch(kd.Watch, "_text", staticmethod(lambda p: self.texts.get(p, "")))
        self.patch(sdbus, "show", lambda unit, props, **k: self.units.get(unit))
        self.patch(b, "kernel_dev_of", lambda fd, dev=None: 5)
        self.dpkg = Dpkg(self, {**dict.fromkeys(("/usr/sbin/kexec", "/usr/bin/kexec"), "kexec-tools"), INIT: "kdump-tools",
                                TOOL: "kdump-tools", FRAG: "kdump-tools", KERNEL: "linux-image"})
        self.patch(kd, "loader_files", lambda: ["/usr/sbin/kexec", FRAG])
        self.patch(kd.os.path, "exists", lambda p, _e=os.path.exists: p in ("/usr/sbin/kexec", FRAG) or _e(p))

    def judge(self):
        leases: list = []
        try:
            return self.w.judge(30, 300, leases)
        finally:
            for fd in leases:
                os.close(fd)

    def refused(self, code, what=None):
        with self.assertRaises(kd.Refused) as r:
            self.judge()
        self.assertEqual(r.exception.code, code)
        if what is not None:
            self.assertIn(what, r.exception.what)

    def test_the_distributions_kdump(self):
        got = self.judge()
        self.assertEqual((got["unit"], got["exe"], got["kernel"], got["initrd"], got["window"]),
                         (UNIT, "/usr/sbin/kexec", KERNEL, INITRD, False))
        self.assertEqual(got["ids"], [(self.kernel.stat().st_ino, 5), (self.initrd.stat().st_ino, 5)])

    def test_once_in_a_boot(self):
        self.gate.turn = False
        self.refused("turn")
        self.gate.mark = False                                               # no se puede saber ahora: se vuelve a mirar
        self.refused("late")
        self.gate.window = ("ana", 1000, 7)
        self.assertTrue(self.judge()["window"])

    def test_the_same_one_again(self):
        """Reiniciar el servicio: si es lo que ya cargó en este arranque, pasa con las mismas comprobaciones."""
        self.gate.mark, self.gate.turn = self.judge()["mark"], False
        self.assertTrue(self.judge()["window"])                              # el núcleo lo deja como con una ventana
        self.unpacked = {"/usr/bin/dash"}
        self.refused("maps", "/usr/bin/dash")
        self.unpacked = set()
        self.links = boot_chain(argv=["/sbin/kexec", "-p", f"--command-line={CMDLINE} quiet", f"--initrd={INITRD}", KERNEL])
        self.refused("turn")
        self.links = boot_chain()
        for f in (self.kernel, self.initrd):
            was = f.read_bytes()
            f.write_bytes(b"another")
            self.gate.box["known"][kd.digest(str(self.initrd))] = {"at": 2}
            self.refused("turn")
            f.write_bytes(was)
        self.assertTrue(self.judge()["window"])
        self.assertIsNone(self.w.waiting)

    def again(self, data=b"the new one"):
        """El servicio carga otro initramfs, generado por la herramienta, después de haber cargado ya."""
        if self.gate.turn:
            got = self.judge()
            self.w._remember(got["ed"])
            self.gate.mark, self.gate.turn = got["mark"], False
        self.initrd.write_bytes(data)
        self.gate.box["known"][kd.digest(str(self.initrd))] = {"at": 2}

    def test_another_one_needs_the_distributions_new_packages(self):
        """Una versión más nueva que la de la última carga, y comprobada con la firma de la distribución."""
        self.dpkg.install("kexec-tools", "2.0.20", "signed")
        self.again()
        first = self.gate.mark
        self.refused("turn")                                                 # los mismos paquetes
        self.dpkg.install("kexec-tools", "2.0.9", "signed")                  # uno anterior, también firmado
        self.refused("turn")
        self.dpkg.install("kexec-tools", "2.0.21", "signed")
        got = self.judge()
        self.assertTrue(got["window"])
        self.assertNotEqual((got["mark"][:16], got["mark"][16:]), (first[:16], first[16:]))
        self.assertIsNone(self.w.waiting)
        for lvl in ("tofu", "accepted"):                                     # vale para cargar, no para otra más
            self.dpkg.install("kexec-tools", "2.0.21", lvl)
            self.refused("unsigned", "kexec-tools")
        self.dpkg.busy = "updates"                                           # dpkg a medias: aún no se sabe
        self.refused("pending")
        self.assertEqual((self.w.waiting["unit"], self.w.waiting["pid"], self.w.waiting["pkgs"]),
                         (UNIT, 30, ["kdump-tools", "kexec-tools"]))
        for self.gate.mark in (None, first[:16] + bytes(16), first[:16] + b"x" * 16):    # no se sabe con qué se cargó
            self.w.waiting = None
            self.refused("turn")
            self.assertIsNone(self.w.waiting)

    def test_one_that_loaded_before_anyone_looked(self):
        """No se vio qué era (cargó antes de que el gate mirase): al reiniciar su servicio pasa una vez, con los paquetes
        que había entonces y comprobada como cualquiera, y lo que carga es lo que queda apuntado."""
        self.dpkg.install("kexec-tools", "2.0.20", "signed")
        self.gate.mark, self.gate.turn, self.w.began = bytes(32), False, time.monotonic()
        self.refused("turn")                                                 # sin saber con qué paquetes fue
        with mock.patch.object(kd, "edition", lambda: None):
            self.refused("turn")
        self.w._note_edition()
        unseen = self.gate.mark
        self.assertEqual((unseen[:16], unseen[16:]), (bytes(16), kd.edition_id(kd.edition())))
        with mock.patch.object(kd, "edition", lambda: None):                 # dpkg a medias: aún no se sabe
            self.refused("pending")
        self.w.waiting = None
        self.unpacked = {"/usr/bin/dash"}
        self.refused("maps", "/usr/bin/dash")
        self.unpacked = set()
        self.dpkg.install("kexec-tools", "2.0.19", "signed")                 # con otros paquetes, como siempre
        self.refused("turn")
        self.dpkg.install("kexec-tools", "2.0.20", "local")
        self.refused("unsigned", "kexec-tools")
        self.dpkg.install("kexec-tools", "2.0.20", "signed")
        got = self.judge()
        self.assertTrue(got["window"])
        self.assertNotEqual(got["mark"][:16], bytes(16))
        self.gate.mark = got["mark"]
        self.judge()
        self.again()
        self.refused("turn")                                                 # desde ahí, solo la misma

    def test_what_it_runs_is_the_distributions(self):
        """También al arrancar y también si es lo mismo de antes: cada programa, biblioteca y fichero que usa."""
        for turn in (True, False):
            self.gate.turn = turn
            for pkg in ("kexec-tools", "kdump-tools", "libc.so.6", "dash", "linux-image"):
                with self.subTest(pkg=pkg, turn=turn):
                    was = self.dpkg.have[pkg][0] if pkg in self.dpkg.have else "1"
                    self.dpkg.install(pkg, was, "signed")
                    self.gate.mark = self.judge()["mark"] if turn else self.gate.mark
                    self.dpkg.install(pkg, "9")                              # aún sin mirar, con dpkg a medias o no
                    for self.dpkg.busy in (None, "lock"):
                        self.w.waiting = None
                        self.refused("pending")
                        self.assertIn(pkg, self.w.waiting["pkgs"])
                    self.dpkg.busy = self.w.waiting = None
                    self.dpkg.install(pkg, was, data=b"another manifest")    # dice ser la misma versión
                    self.refused("pending")
                    self.dpkg.judge(pkg, "pending")
                    self.refused("pending")
                    self.dpkg.judge(pkg, "signed", kind="tamper", md5=self.dpkg.now(pkg).split()[1])
                    self.refused("unsigned", pkg)
                    self.w.waiting = None
                    for lvl in ("local", "mismatch"):
                        self.dpkg.install(pkg, "9", lvl)
                        self.refused("unsigned", pkg)
                    self.assertIsNone(self.w.waiting)
                    self.gate.window = ("ana", 1000, 7)                      # en su ventana, lo que quiera cargar
                    self.judge()
                    self.gate.window = None
                    self.dpkg.install(pkg, was, "signed")
        with mock.patch.object(kd, "packaged", lambda paths: dict.fromkeys(paths, True)), \
                mock.patch.object(kd, "kernel_intact", lambda *a: True):
            from arx.modules import pkgdb, provenance
            with mock.patch.object(pkgdb, "owners", side_effect=provenance.NoAnswer("x")):
                self.gate.turn = True
                self.refused("late")                                         # sin saber de quién es nada
        self.dpkg.valid = False                                              # un sello reescrito no dice nada
        self.refused("unsigned")

    def test_accepting_while_the_package_system_does_not_answer(self):
        with mock.patch.object(kd, "owners_of", side_effect=kd.Refused("late")), mock.patch.object(self.w, "_seal") as seal:
            with self.assertRaises(kd.Refused):
                self.w.accept("first")                       # otra vuelta: es la que queda
            seal.assert_not_called()
            self.w.refused_pkgs = {"kexec-tools"}
            self.w.accept()
        self.assertEqual(set(seal.call_args.kwargs["pkgs"]), {"kexec-tools"})

    def test_an_account_accepts_a_package_of_ones_own(self):
        self.dpkg.install("kexec-tools", "9", "local")
        self.dpkg.install("libc.so.6", "9", "local")
        self.refused("unsigned", "kexec-tools libc.so.6")
        with mock.patch.object(kd.Watch, "current_initrds", lambda w: {}):
            self.w.accept()
        self.judge()
        self.assertEqual(self.w.refused_pkgs, set())
        self.dpkg.install("libc.so.6", "10", "local")                        # ese, no el siguiente
        self.refused("unsigned", "libc.so.6")

    def test_an_initramfs_made_with_packages_not_checked_yet(self):
        sha = kd.digest(str(self.initrd))
        self.dpkg.install("dracut", "2")
        made = {"dracut": self.dpkg.now("dracut")}
        self.gate.box["known"][sha] = {"at": 1, "pkgs": made}
        self.refused("pending")
        self.assertEqual(self.w.waiting["fixed"], made)
        self.w._settle_known()
        self.assertEqual(self.gate.box["known"][sha], {"at": 1, "pkgs": made})
        self.dpkg.judge("dracut", "signed")
        self.judge()
        self.w._settle_known()
        self.assertEqual(self.gate.box["known"][sha], {"at": 1})
        self.gate.box["known"][sha] = {"at": 1, "pkgs": made}
        self.dpkg.judge("dracut", "local")
        self.refused("unsigned", "dracut")
        self.w._settle_known()
        self.assertEqual(self.gate.box["known"], {})
        self.refused("initrd")

    def test_a_date_or_a_package_of_ones_own_is_not_an_update(self):
        unit = self.d / UNIT
        unit.write_text("[Unit]\n")
        self.dpkg.files[str(unit)] = "kdump-tools"
        self.patch(kd, "loader_files", lambda: ["/usr/sbin/kexec", str(unit)])
        self.again()
        for when in (0, time.time(), time.time() + 86400):
            os.utime(unit, (when, when))
            self.refused("turn")
        unit.write_text("[Unit]\n")
        self.refused("turn")
        for lvl in ("local", "mismatch"):                    # suyo, o que dice ser el de la distribución
            self.dpkg.install("kdump-tools", "9.9", lvl)
            self.refused("unsigned", "kdump-tools")
        self.assertIsNone(self.w.waiting)
        self.dpkg.install("kdump-tools", "9.10")             # sin juzgar aún
        self.refused("pending")
        self.dpkg.judge("kdump-tools", "signed")
        self.assertTrue(self.judge()["window"])

    def following(self, ago=0.0, fixed=None, busy=None):
        self.gate.restarted, self.gate.unproven, self.dpkg.busy = [], [], busy
        self.w.waiting = {"unit": UNIT, "pid": 30, "at": time.monotonic() - ago, "pkgs": ["kdump-tools", "kexec-tools"],
                          "fixed": fixed or {}}
        self.w._follow()
        self.w._follow()                                     # una sola vez
        self.gate.restarts = True
        return self.gate.restarted, self.gate.unproven, not self.w.coming()

    def test_its_service_restarts_when_the_packages_are_known(self):
        self.dpkg.install("kdump-tools", "2", "signed")
        self.dpkg.install("kexec-tools", "2", "signed")
        self.assertEqual(self.following(), ([UNIT], [], True))
        self.assertEqual(self.following(busy="lock"), ([], [], False))
        self.assertEqual(self.following(busy="lock", ago=kd.PROVE_S + 1), ([], [(UNIT, 30, "kdump-tools kexec-tools", "unsigned")], True))
        self.dpkg.install("dracut", "2")
        made = {"dracut": self.dpkg.now("dracut")}
        self.assertEqual(self.following(fixed=made), ([], [], False))
        self.gate.restarts = False
        self.assertEqual(self.following(), ([UNIT], [(UNIT, 30, "", "restart")], True))
        self.assertEqual(self.following(fixed=made, ago=kd.PROVE_S + 1), ([], [(UNIT, 30, "dracut", "unsigned")], True))
        self.dpkg.judge("dracut", "local")
        self.assertEqual(self.following(fixed=made), ([], [(UNIT, 30, "dracut", "unsigned")], True))
        self.dpkg.install("kexec-tools", "3")
        self.assertEqual(self.following(), ([], [], False))
        told = [(UNIT, 30, "kexec-tools", "unsigned")]
        self.assertEqual(self.following(ago=kd.PROVE_S + 1), ([], told, True))
        self.w.refused_pkgs = set()
        self.dpkg.judge("kexec-tools", "local")
        self.assertEqual(self.following(), ([], told, True))
        self.gate.box["pkgs"] = {"kexec-tools": self.dpkg.now("kexec-tools")}
        self.assertEqual(self.following(), ([UNIT], [], True))
        self.dpkg.judge("kexec-tools", "pending", kind="unverified", md5=self.dpkg.now("kexec-tools").split()[1])
        self.gate.box.pop("pkgs")
        self.assertIn("kexec-tools", self.w.refused_pkgs)        # el que no era de la distribución: --kdump lo acepta
        self.w.refused_pkgs = set()
        self.assertEqual(self.following(), ([], [], False))      # Arx no consiguió su .deb: lo sigue intentando
        self.assertEqual(self.w.refused_pkgs, set())
        self.assertEqual(self.following(ago=kd.PROVE_S + 1), ([], told, True))
        self.assertIn("kexec-tools", self.w.refused_pkgs)
        self.dpkg.judge("kexec-tools", "signed")
        self.w._follow()                                         # se dijo; y al comprobarlo, se reinicia
        self.assertEqual((self.gate.restarted, self.gate.unproven, self.w.waiting), ([UNIT], told, None))
        self.dpkg.judge("kexec-tools", "local")
        self.following()
        self.assertIsNone(self.w.waiting)                        # el que ya se sabe que no, no se espera
        self.dpkg.judge("kexec-tools", "signed")
        self.gate.box = None                                 # el estado sin comprobar aún
        self.assertEqual(self.following(), ([], [], False))

    def test_an_initramfs_made_with_packages_that_are_gone(self):
        """Se actualizaron antes de comprobarlos: de esa versión ya no habrá prueba. Se dice, y no se espera."""
        sha, now = kd.digest(str(self.initrd)), self.gate.box["known"]
        self.dpkg.install("dracut", "2")
        made = {"dracut": self.dpkg.now("dracut")}
        now[sha] = {"at": 1, "pkgs": made}
        self.dpkg.install("dracut", "3")
        for self.dpkg.busy, have, code in (("lock", self.dpkg.have, "pending"), (None, {}, "pending"),
                                           (None, self.dpkg.have, "old")):
            self.w.waiting = None
            with mock.patch("arx.modules.pkgseal._status_cached", lambda have=have: have):
                self.refused(code, INITRD if code == "old" else None)
                self.assertIs(self.w.waiting is None, code == "old")
                self.w._settle_known()
                self.assertEqual(self.gate.box["known"][sha], {"at": 1, "pkgs": made, **({"old": True} if code == "old" else {})})
        self.gate.window = ("ana", 1000, 7)
        self.judge()
        self.gate.window = None
        self.dpkg.install("dracut", "2")                         # vuelve la que lo hizo
        self.refused("pending")
        self.w._settle_known()
        self.dpkg.judge("dracut", "signed")
        self.w._settle_known()
        self.assertEqual(self.gate.box["known"][sha], {"at": 1})
        self.judge()
        self.gate.box["known"][sha] = {"at": 1, "pkgs": made}    # y si pasa mientras se espera
        self.dpkg.install("dracut", "2")
        self.dpkg.recs.pop("dracut")
        self.refused("pending")
        self.dpkg.install("dracut", "3", "signed")
        self.w._follow()
        self.assertEqual((self.gate.unproven, self.w.waiting), ([(UNIT, 30, INITRD, "old")], None))

    def test_a_package_arx_could_not_check_yet(self):
        """Sin su .deb no se sabe si es el de la distribución: se espera, no se da por malo ni por bueno."""
        self.dpkg.install("kexec-tools", "9")
        self.dpkg.judge("kexec-tools", "pending", kind="unverified", md5=self.dpkg.now("kexec-tools").split()[1])
        self.refused("pending")
        self.assertEqual(self.w.refused_pkgs, set())
        for kind in ("mismatch", "tamper", "unsigned"):
            self.w.waiting = None
            self.dpkg.judge("kexec-tools", "pending", kind=kind, md5=self.dpkg.now("kexec-tools").split()[1])
            self.refused("unsigned", "kexec-tools")
            self.assertIsNone(self.w.waiting)

    def test_an_account_accepts_what_is_still_waiting(self):
        self.dpkg.install("dash", "9")
        self.gate.box["known"][kd.digest(str(self.initrd))]["pkgs"] = {"dash": "8 x"}
        self.dpkg.busy = "lock"
        self.refused("pending")
        self.dpkg.busy = None
        with mock.patch.object(kd.Watch, "current_initrds", lambda w: {kd.digest(str(self.initrd)): INITRD}):
            self.w.accept()
        self.w._follow()
        self.assertEqual((self.gate.restarted, self.gate.unproven, self.w.waiting), ([UNIT], [], None))
        self.judge()

    def test_with_which_version_it_was_loaded(self):
        ed = {"kexec-tools": "1", "kdump-tools": "1"}
        for p in ("/usr/sbin/kexec", FRAG):
            self.dpkg.owner(p)
        for mark, want in ((None, None), (bytes(32), bytes(16) + kd.edition_id(ed)), (b"c" * 16 + bytes(16),
                           b"c" * 16 + kd.edition_id(ed)), (b"c" * 32, b"c" * 32)):
            self.gate.mark = mark
            self.w._note_edition()
            self.assertEqual(self.gate.mark, want)
        self.assertEqual(self.gate.box["eds"], {kd.edition_id(ed).hex(): ed})
        for began, busy in ((self.w.began - kd.NOTE_S - 1, None), (self.w.began, "lock")):     # más tarde ya no se sabe
            self.w.began, self.dpkg.busy, self.gate.mark = began, busy, bytes(32)
            self.w._note_edition()
            self.assertEqual((self.gate.mark, self.gate.done), (bytes(32), 2))

    def test_the_same_one_while_dpkg_works_keeps_its_version(self):
        self.gate.mark, self.gate.turn, self.dpkg.busy = self.judge()["mark"], False, "lock"
        self.assertEqual(self.judge()["mark"], self.gate.mark)

    def test_the_versions_it_remembers(self):
        for n in range(kd.EDITIONS_MAX + 2):
            self.w._remember({"kexec-tools": str(n)})
            self.w._remember({"kexec-tools": str(n)})
        self.assertEqual([e["kexec-tools"] for e in self.gate.box["eds"].values()],
                         [str(n) for n in range(2, kd.EDITIONS_MAX + 2)])
        for box in (None, False, {}):
            self.gate.box = box
            self.w._remember({"kexec-tools": "1"})
            self.assertIs(self.gate.box, box)

    def test_who_runs_it(self):
        for seen in ([99, 0], [0, 99]):                                     # al empezar a mirarlo, o al terminar
            with mock.patch.object(kd, "_tracer", lambda pid, _s=seen: _s.pop(0)):
                self.refused("traced")
        for path in ("/usr/lib/libc.so.6", "/usr/bin/dash"):
            self.unpacked = {path}
            self.refused("maps", path)
        for path in (TOOL, INIT):
            self.unpacked = {path}
            self.refused("script", path)
        self.unpacked = {FRAG}
        self.refused("unitfile", FRAG)
        self.unpacked = set()
        self.links[1]["env"] = "BASH_ENV"
        self.refused("env", "BASH_ENV")
        self.links = boot_chain()
        self.links[2]["ns"] = 2
        self.refused("unit")
        self.links = boot_chain()
        self.links[1]["script"] = ""
        self.refused("script")
        self.links = boot_chain(start=301)
        self.refused("gone")
        self.links = boot_chain(id=(8, 78))                                 # en su sitio hay otro ejecutable
        self.refused("gone")
        self.links = []
        self.refused("gone")

    def test_only_under_the_kdump_unit(self):
        self.units = {UNIT: {**self.units[UNIT], "MainPID": 11}}
        self.refused("unit")
        self.units[UNIT]["ControlPID"] = 10                                 # un ExecStartPre o un ExecReload suyo
        self.judge()
        self.units = {}
        self.refused("unit")

    def test_another_unit_with_a_window_open_loads_nothing(self):
        """La ventana no abre otra cosa que el kdump de la distribución: la identidad se comprueba igual."""
        self.gate.window = ("ana", 1000, 7)
        self.units = {}
        self.refused("unit")
        self.units = {UNIT: {"LoadState": "loaded", "MainPID": 10, "ControlPID": 0, "FragmentPath": FRAG}}
        self.gate.box["known"] = {}
        self.refused("initrd")

    def test_the_unit_says_that_command(self):
        self.texts[FRAG] = "[Service]\nExecStart=/usr/bin/other start\n"
        self.refused("unitfile")

    def test_the_accepted_files(self):
        self.initrd.write_bytes(b"changed")
        self.refused("initrd", INITRD)
        self.initrd.write_bytes(b"initrd")
        self.changed = {"/etc/default/kdump-tools": "d1"}
        self.refused("conf", "/etc/default/kdump-tools")
        self.gate.box["conf"] = {"/etc/default/kdump-tools": "d1"}
        self.judge()
        self.unpacked = {"/etc/default/kdump-tools"}
        self.judge()

    def test_the_kernel(self):
        self.unpacked = {KERNEL}
        self.refused("kernel_changed", KERNEL)
        self.unpacked = set()
        self.patch(kd.os, "uname", lambda: mock.Mock(release="6.99"))
        self.refused("kernel", KERNEL)
        self.texts["/etc/default/kdump-tools"] += f"KDUMP_KERNEL={KERNEL}\n"
        self.judge()

    def test_the_command_line(self):
        argv = list(self.links[0]["argv"])
        argv[2] += " init=/bin/sh"
        self.links = boot_chain(argv=argv)
        self.refused("cmdline", "init=/bin/sh")
        self.links = boot_chain(argv=[*boot_chain()[0]["argv"][:2], "--dtb=/x", *boot_chain()[0]["argv"][2:]])
        self.refused("option", "--dtb")
        self.texts["/etc/default/kdump-tools"] += "KDUMP_DTB=/x\n"
        self.judge()

    def test_nobody_is_writing_them(self):
        self.lease = False
        self.refused("writing", KERNEL)
        self.lease = None                        # un sistema de ficheros sin leases: se comparan después de cargar
        got = self.judge()
        self.assertTrue(got["unleased"])
        self.assertEqual(got["digests"], [kd.digest(str(self.kernel)), kd.digest(str(self.initrd))])

    def test_the_sealed_state(self):
        self.gate.box = False
        self.refused("state")
        self.gate.box = None                     # el TPM aún no contesta
        self.refused("late")
        self.gate.box = {}
        self.patch(kd.Watch, "accept", lambda w, how="account": w.gate.kdump_save(
            {"v": 1, "known": {kd.digest(str(self.initrd)): {"at": 1}}, "conf": {}}))
        self.judge()

    def test_the_turn_is_not_known_yet(self):
        """Al arrancar: se espera a saberlo aquí, no en el gate, y mientras no se da ni por gastada ni por libre."""
        self.gate.turn = None
        self.refused("late")
        self.gate.window = ("ana", 1000, 7)      # con la ventana no hace falta saberlo
        self.assertTrue(self.judge()["window"])
        self.gate.window = None
        for turn in (True, False):
            self.gate.turn, self.gate.mark = None, None
            with mock.patch.object(kd, "HOLD_S", 5.0), mock.patch.object(self.w.stop_ev, "wait", side_effect=[False, False]) as w:
                w.side_effect = lambda s, turn=turn: setattr(self.gate, "turn", turn)
                if turn:
                    self.assertFalse(self.judge()["window"])
                else:
                    self.refused("turn")
                self.assertEqual(w.call_count, 1)

    def early(self, unit=UNIT, pid=30, code=None, first=0.0, w=None, **kw):
        return (w or self.w).early({"kind": "kdump", "decision": "denied", "unit": unit, "pid": pid, **kw}, code, first)

    def test_kdump_that_loads_later(self):
        """Su carga llegó antes de que se pudiera mirar: negada, nada gastado ni avalado. Cuando se puede, su servicio se
        reinicia una vez y entonces se comprueba entera."""
        box = json.dumps(self.gate.box)
        self.gate.turn = None
        self.assertTrue(self.early(pid=29))
        self.assertTrue(self.early(pid=28))                      # el otro intento de su guion
        for _ in range(3):
            self.w._follow()                                     # aún no está listo
        self.w._is_ready()
        self.w._follow()                                         # ni se sabe si queda la vez
        self.assertEqual((self.gate.restarted, self.gate.unproven, self.gate.done), ([], [], 0))
        self.assertEqual(json.dumps(self.gate.box), box)
        self.assertEqual(self.w.early_wait[UNIT]["pid"], 29)
        self.assertTrue(self.w.coming())
        self.gate.turn = True
        self.w._follow()
        self.w._follow()
        self.assertEqual((self.gate.restarted, self.gate.unproven, self.w.early_wait), ([UNIT], [], {}))
        self.assertFalse(self.w.coming())
        self.assertFalse(self.judge()["window"])                 # la que lanza su servicio
        self.dpkg.install("kexec-tools", "9", "local")           # y no más de lo que pasaría a cualquier otra hora
        self.dpkg.files["/usr/sbin/kexec"] = "kexec-tools"
        self.refused("unsigned", "kexec-tools")

    def test_what_is_early(self):
        for ready, first, code, got in ((None, 0.0, None, True), (None, 9.0, "gone", True), (5.0, 4.0, None, True),
                                        (None, None, None, True), (5.0, None, None, False),
                                        (5.0, 5.0, None, False), (5.0, 6.0, "gone", False), (5.0, 6.0, "late", True),
                                        (None, 0.0, "conf", False), (5.0, 4.0, "unsigned", False), (5.0, 4.0, "state", False)):
            w = kd.Watch(self.gate)
            w.ready_at = ready
            self.assertIs(self.early(code=code, first=first, w=w), got)
            self.assertEqual((list(w.early_wait), w.retried, w.wake.is_set()),
                             (([UNIT], {UNIT: 30}, True) if got else ([], {}, False)))
        w = kd.Watch(self.gate)
        w.ready_at = 1.0
        self.assertTrue(self.early(code="late", w=w))
        w.early_wait = {}
        self.assertTrue(self.early(code="late", w=w))            # el mismo, que lo intenta de otra manera
        self.assertFalse(self.early(pid=31, code="late", w=w))   # tampoco la segunda vez: se avisa
        self.assertEqual(w.early_wait, {})
        w = kd.Watch(self.gate)
        w.waiting = pending = {"unit": UNIT, "pid": 5, "at": 0.0, "pkgs": ["p"], "fixed": {}}
        self.assertTrue(self.early(w=w))                         # ya se va a reiniciar, cuando se sepa lo de sus paquetes
        self.assertEqual((w.waiting, w.early_wait), (pending, {}))

    def test_only_a_few_tries_of_the_service(self):
        got = [self.early(pid=pid) for pid in range(40, 40 + kd.EARLY_MAX + 2)]
        self.assertEqual(got, [True] * kd.EARLY_MAX + [False] * 2)
        self.assertEqual(self.w.early_wait[UNIT]["pid"], 40)     # y se reinicia igual, una vez

    def test_only_the_service_of_this_server(self):
        """La unidad que carga: la instalada, con el fichero de su paquete o uno avalado."""
        other, etc = "kdump.service", f"/etc/systemd/system/{UNIT}"
        loaded = {"LoadState": "loaded", "FragmentPath": FRAG}
        for shown, box, changed, short, unpacked, got, waits in (
                (loaded, {"v": 1}, {}, False, (), True, True), (loaded, {"v": 1}, {}, True, (), False, False),
                ({"LoadState": "not-found", "FragmentPath": ""}, {"v": 1}, {}, False, ("",), False, False),
                ({}, {"v": 1}, {}, False, ("",), False, False), (None, {"v": 1}, {}, False, (), False, True),
                ({**loaded, "LoadState": "masked"}, {"v": 1}, {}, False, (), False, False),
                ({**loaded, "FragmentPath": "/run/x"}, {"v": 1}, {}, False, ("/run/x",), False, False),
                ({**loaded, "FragmentPath": etc}, {"v": 1, "conf": {etc: "d"}}, {etc: "d"}, False, (etc,), True, True),
                ({**loaded, "FragmentPath": etc}, {"v": 1, "conf": {etc: "d"}}, {etc: "e"}, False, (etc,), False, False),
                ({**loaded, "FragmentPath": etc}, {"v": 1}, {etc: "d"}, False, (etc,), False, False),
                ({**loaded, "FragmentPath": etc}, None, {etc: "d"}, False, (etc,), True, True),
                ({**loaded, "FragmentPath": etc}, False, {etc: "d"}, False, (etc,), False, True)):
            with self.subTest(shown=shown, box=box, changed=changed, short=short):
                self.units, self.unpacked, self.changed = {UNIT: shown}, set(unpacked), changed
                w = kd.Watch(self.gate)
                self.gate.box = box
                self.assertIs(self.early(w=w, **({"short": True} if short else {})), got)
                self.assertEqual(bool(w.early_wait), waits)
        self.units, self.unpacked, self.changed, self.gate.box = {UNIT: loaded}, {""}, {}, {"v": 1}
        for lvl, accepted, got in (("local", False, False), ("signed", False, True), ("local", True, True), (None, False, True)):
            self.dpkg.install("kdump-tools", "7", lvl)           # el paquete que la trae: de la distribución, o aceptado
            self.gate.box = {"v": 1, "pkgs": {"kdump-tools": self.dpkg.now("kdump-tools")} if accepted else {}}
            w = kd.Watch(self.gate)
            self.assertIs(self.early(w=w), got)
            self.assertEqual(bool(w.early_wait), got)
            self.dpkg.recs.clear()
        w = kd.Watch(self.gate)                                  # otra con un nombre parecido no gasta la vez de la suya
        self.assertFalse(self.early(other, 40, w=w))
        self.assertFalse(self.early(other, 41, w=w, short=True))
        self.assertTrue(self.early(UNIT, 30, w=w))
        w._is_ready()
        w._follow()
        self.assertEqual(self.gate.restarted, [UNIT])

    def test_what_changes_the_service(self):
        """Un drop-in vale como cualquier cambio de kdump: avalado, o de un paquete; y la orden, la de su fichero."""
        drop, run = f"/etc/systemd/system/{UNIT}.d/zz.conf", f"/run/systemd/system/{UNIT}.d/zz.conf"
        order = "{ path=%s ; argv[]=%s start ; ignore_errors=no ; start_time=[n/a] ; }"
        ours = {"ExecStart": order % (INIT, INIT)}
        for more, changed, sealed, code in (
                (ours, {}, {}, None), ({"DropInPaths": drop}, {}, {}, None),                       # el de un paquete
                ({"DropInPaths": drop}, {drop: "d"}, {}, ("conf", drop)),
                ({"DropInPaths": f"/usr/lib/systemd/system/service.d/a.conf {run}"}, {run: "d"}, {}, ("conf", run)),
                ({"DropInPaths": drop}, {drop: "d"}, {drop: "e"}, ("conf", drop)),
                ({"DropInPaths": drop}, {drop: "d"}, {drop: "d"}, None),
                ({"DropInPaths": drop}, {drop: "d"}, None, None), ({"DropInPaths": drop}, {drop: "d"}, False, ("state", "")),
                ({"DropInPaths": "/etc/systemd/system/service.d/a.conf", **ours},                 # de todos los servicios
                 {"/etc/systemd/system/service.d/a.conf": "d"}, {}, None),
                ({"ExecStart": order % ("/bin/x", "/bin/x")}, {}, {}, ("unitfile", "/bin/x start"))):
            with self.subTest(more=more, sealed=sealed):
                self.changed = changed
                self.units[UNIT] = {"LoadState": "loaded", "FragmentPath": FRAG, **more}
                self.gate.box = {"v": 1, "conf": sealed} if isinstance(sealed, dict) else sealed
                why = self.w._service(UNIT)
                self.assertEqual(why and (why.code, why.what), code)
                w = kd.Watch(self.gate)
                self.assertIs(self.early(w=w), code is None)
                self.assertEqual(bool(w.early_wait), code is None or code[0] == "state")

    def test_two_services_each_its_turn(self):
        self.units["kdump.service"] = {"LoadState": "loaded", "FragmentPath": "/usr/lib/systemd/system/kdump.service"}
        for unit, pid in (("kdump.service", 40), (UNIT, 30)):
            self.assertTrue(self.early(unit, pid))
        self.w._is_ready()
        self.w._follow()
        self.assertEqual(sorted(self.gate.restarted), sorted(["kdump.service", UNIT]))

    def test_without_the_package_system_or_systemd_it_is_not_known(self):
        from arx.modules import pkgdb, provenance
        with mock.patch.object(pkgdb, "owners", side_effect=provenance.NoAnswer("x")), \
                mock.patch.object(kd, "packaged", lambda paths: dict.fromkeys(paths, False)):
            self.assertFalse(self.early())                       # se dice como cualquier otra
        self.assertEqual(self.w.early_wait.pop(UNIT)["pid"], 30)  # y espera a saberse
        self.w.retried = {}
        with mock.patch.object(kd, "packaged", side_effect=ValueError("x")), \
                mock.patch.object(kd.vitals, "swallowed") as said:
            self.assertFalse(self.early(pid=31))
            said.assert_called_once()
        self.w._is_ready()
        self.w._follow()
        self.assertEqual(self.gate.restarted, [UNIT])            # y se reinicia en cuanto se sabe

    def test_early_and_then(self):
        etc = f"/etc/systemd/system/{UNIT}"
        for box, turn, ago, takes, frag, restarted, unproven, left in (
                ({"v": 1}, True, 0, True, FRAG, [UNIT], [], False), ({"v": 1}, False, 0, True, FRAG, [UNIT], [], False),
                (False, None, 0, True, FRAG, [UNIT], [], False), (None, True, 0, True, FRAG, [], [], True),
                ({}, True, 0, True, FRAG, [], [], True), ({"v": 1}, None, 0, True, FRAG, [], [], True),
                (None, True, kd.PROVE_S + 1, True, FRAG, [], [(UNIT, 30, "", "late")], True),
                ({"v": 1}, True, 0, False, FRAG, [UNIT], [(UNIT, 30, "", "restart")], False),
                ({"v": 1}, True, 0, True, etc, [], [(UNIT, 30, etc, "conf")], False),
                (False, True, 0, True, etc, [], [(UNIT, 30, "", "state")], False),
                ({"v": 1}, True, 0, True, "/run/x", [], [(UNIT, 30, "/run/x", "unitfile")], False),
                ({"v": 1}, True, 0, True, None, [], [], True)):
            with self.subTest(box=box, turn=turn, ago=ago, takes=takes, frag=frag):
                gate = Gate(box=box, turn=turn)
                gate.box, gate.restarts, self.unpacked = box, takes, {etc, "/run/x"}
                w = kd.Watch(gate)
                self.units[UNIT]["FragmentPath"] = FRAG
                self.early(w=w)
                w.early_wait[UNIT]["at"] -= ago
                if not ago:
                    w._follow()                                  # aún no está listo: no se pide nada
                    self.assertEqual((gate.restarted, w.coming()), ([], True))
                w._is_ready()
                self.changed = {etc: "d"}
                with mock.patch.dict(self.units, {UNIT: frag and {"LoadState": "loaded", "FragmentPath": frag}}):
                    for _ in range(3):
                        w._follow()
                self.assertEqual((gate.restarted, gate.unproven, bool(w.early_wait)), (restarted, unproven, left))
                self.assertIs(w.coming(), left and not ago)
        gate.box, w = None, kd.Watch(gate)                       # se dijo que no daba tiempo; cuando se puede, se reinicia
        self.early(w=w)
        w._is_ready()
        w.early_wait[UNIT]["at"] -= kd.PROVE_S + 1
        w._follow()
        gate.box = {"v": 1}
        w._follow()
        self.assertEqual((gate.unproven[-1:], gate.restarted), ([(UNIT, 30, "", "late")], [UNIT]))

    def load(self, held=True):
        key = (30, 300)
        job = {"op": "load", "key": key, "fds": [], "at": time.monotonic()}
        if held:
            self.w.held[key] = job
        self.patch(kd, "ALLOW_S", 0.0)
        self.w._load(job)
        return self.w.explain(30)

    def test_an_event_the_kernel_did_not_give_does_not_stop_the_reader(self):
        r, w = os.pipe()
        self.addCleanup(os.close, w)
        os.write(w, b"x")
        watch = kd.Watch(self.gate)
        watch.fd, seen = r, []
        meta = kd._META.pack(kd._META.size, 3, 0, kd._META.size, kd.FAN_OPEN_PERM, 9, 4321)

        def event(mask, efd, pid):
            seen.append((efd, pid))
            watch.stop_ev.set()
        got = [(b"", False), (meta, True)]
        with mock.patch.object(kd.fanfd, "read", lambda fd: got.pop(0)), mock.patch.object(watch, "_event", event), \
                mock.patch.object(watch, "_overdue", lambda now: None):
            watch._read_loop()
        self.assertEqual((seen, bool(watch.why)), ([(9, 4321)], False))

    def test_what_the_kernel_is_told(self):
        self.patch(m, "crash_kernel", lambda: (True, True))
        got = self.load()
        self.assertEqual((got["unit"], got["kernel"], got["initrd"]), (UNIT, KERNEL, INITRD))
        (pid, ticks, until, kernel, initrd, window, exes), = self.gate.granted
        self.assertEqual((pid, ticks, kernel, initrd, window),
                         (30, 300, (self.kernel.stat().st_ino, 5), (self.initrd.stat().st_ino, 5), False))
        self.assertEqual((self.gate.dropped, self.gate.done), ([(30, 300)], 1))
        self.assertEqual(exes, set(self.w.exes.values()))
        self.assertNotIn((30, 300), self.w.held)
        plan = self.judge()                                                  # queda dicho qué cargó y con qué versiones
        self.assertEqual((self.gate.mark, self.gate.box["eds"]), (plan["mark"], {kd.edition_id(plan["ed"]).hex(): plan["ed"]}))

    def test_what_did_not_load_does_not_spend_the_turn(self):
        self.patch(m, "crash_kernel", lambda: (False, True))
        self.load()
        self.assertEqual((len(self.gate.granted), self.gate.done), (1, 0))

    def test_past_its_time_it_gets_no_identity(self):
        self.assertEqual(self.load(held=False), {})
        self.assertEqual(self.gate.granted, [])

    def test_why_it_was_not_recognized(self):
        self.traced = 1
        self.assertEqual(self.load(), {"why_not": "traced", "what": ""})
        self.assertEqual(self.gate.granted, [])

    def test_changed_while_loading_without_leases(self):
        self.lease = None
        self.patch(m, "crash_kernel", lambda: (True, True))
        self.patch(self.w, "_until_done", lambda pid, start, plan, _f=self.w._until_done: (
            self.initrd.write_bytes(b"another"), _f(pid, start, plan)))
        self.load()
        self.assertEqual([e["action"] for e in self.gate.events], ["self_kdump_swapped"])


class Generated(Case):
    """El initramfs que escribe la herramienta de la distribución, y lo que cambia con la ventana abierta."""

    def setUp(self):
        super().setUp()
        self.unpacked, self.changed = set(), {}
        self.gate = Gate({"v": 1, "known": {}, "conf": {}})
        self.w = kd.Watch(self.gate)
        self.patch(kd, "packaged", lambda paths: {p: p not in self.unpacked for p in paths})
        self.patch(kd, "unproven", lambda paths: dict(self.changed))
        self.patch(kd, "conf_files", lambda unit=None, generators=False: [])
        self.patch(kd.os, "stat", lambda p, _s=os.stat, **k: mock.Mock(st_ino=1) if str(p) == "/proc/1/ns/mnt"
                   else _s(p, **k))
        self.patch(kd.Watch, "_unit_of", staticmethod(self.unit_of))
        self.patch(kd.Watch, "_text", staticmethod(lambda p: {
            "/kdump.service": "ExecStart=/usr/bin/kdumpctl start\nExecReload=/usr/bin/kdumpctl reload\n"}[p]))
        self.dpkg = Dpkg(self)

    @staticmethod
    def unit_of(links):
        if links[-1]["exe"] != "/usr/bin/bash" or links[-1]["script"] != "/usr/bin/kdumpctl":
            raise kd.Refused("unit", links[-1]["exe"])
        return "kdump.service", "/kdump.service"

    def by_unit(self):
        return [link(5, 4, "/usr/bin/cp", ["cp", "a", "b"]),
                link(4, 3, "/usr/bin/bash", ["/bin/bash", "--norc", "/usr/bin/dracut"], "/usr/bin/dracut"),
                link(3, 2, "/usr/bin/bash", ["/bin/bash", "/usr/sbin/mkdumprd"], "/usr/sbin/mkdumprd"),
                link(2, 1, "/usr/bin/bash", ["/bin/bash", "/usr/bin/kdumpctl", "start"], "/usr/bin/kdumpctl")]

    def by_dpkg(self, top="/usr/sbin/sshd"):
        return [link(5, 4, "/usr/bin/gzip", ["gzip"]),
                link(4, 3, "/usr/bin/dash", ["/bin/sh", "/usr/sbin/mkinitramfs"], "/usr/sbin/mkinitramfs"),
                link(3, 2, "/usr/bin/dash", ["/bin/sh", "x"], "/etc/kernel/postinst.d/kdump-tools"),
                link(2, 6, "/usr/bin/dash", ["/bin/sh", "x"], "/var/lib/dpkg/info/linux-image.postinst"),
                link(6, 7, "/usr/bin/dpkg", ["dpkg"]), link(7, 1, top, ["x"])]

    def by_hand(self, ses=(1000, 7)):
        return [*self.by_unit(), link(8, 1, "/usr/sbin/sshd", ["sshd"])] if ses is None else \
            [{**ln, "ses": ses} for ln in self.by_unit()] + [link(8, 1, "/usr/sbin/sshd", ["sshd"])]

    def ok(self, links):
        try:
            self.w.generated(links, self.gate.box, self.gate.window)
            return True
        except kd.Refused as r:
            return r.code

    def test_who_may_generate_it(self):
        self.assertIs(self.ok(self.by_unit()), True)
        self.assertIs(self.ok(self.by_dpkg()), True)
        self.assertEqual(self.ok(self.by_hand()), "unit")                          # una sesión, sin ventana
        self.gate.window = ("ana", 1000, 7)
        self.assertIs(self.ok(self.by_hand()), True)
        self.assertEqual(self.ok(self.by_hand(ses=(1000, 8))), "unit")             # otra sesión
        self.gate.window = (None, None, None)
        self.assertEqual(self.ok(self.by_hand(ses=None)), "unit")
        self.assertEqual(self.ok([link(5, 1, "/usr/bin/cp", ["cp", "a", "b"])]), "script")

    def test_with_nothing_changed(self):
        for path in ("/usr/bin/cp", "/usr/bin/dracut", "/usr/sbin/mkdumprd", "/usr/bin/kdumpctl"):
            self.unpacked = {path}
            self.assertEqual(self.ok(self.by_unit()), "script")
        self.unpacked = {"/usr/bin/dpkg"}
        self.assertEqual(self.ok(self.by_dpkg()), "unit")
        self.unpacked = {"/var/lib/dpkg/info/linux-image.postinst"}                # lo de por encima no genera nada
        self.assertIs(self.ok(self.by_dpkg()), True)
        self.unpacked = set()
        for bad in ({"env": "LD_PRELOAD"}, {"path": ["/tmp"]}, {"script": ""}, {"ns": 2}):
            links = self.by_unit()
            links[1].update(bad)
            self.assertEqual(self.ok(links), "env")
        for i, bad, why in ((3, {"parts": "dracutbasedir"}, "env"), (2, {"parts": "dracutbasedir"}, "env"),
                            (0, {"parts": "dracutbasedir"}, True), (3, {"env": "LD_AUDIT"}, "env"), (3, {"ns": 2}, "env"),
                            (3, {"argv": ["/bin/bash", "/usr/bin/kdumpctl", "rebuild"]}, "unitfile"),
                            (2, {"argv": ["/bin/bash", "/usr/sbin/mkdumprd", "--include", "/a", "/b"]}, "option")):
            links = self.by_unit()
            links[i].update(bad)
            self.assertEqual(self.ok(links), why)
        links = self.by_unit()
        links[2]["argv"] = ["/bin/bash", "/usr/sbin/mkdumprd", "-f", "/boot/initramfs-6kdump.img", "6"]
        self.assertIs(self.ok(links), True)
        self.changed = {"/usr/lib/dracut/modules.d/99x/run.sh": "d"}
        self.assertEqual(self.ok(self.by_unit()), "conf")
        self.gate.box["conf"] = dict(self.changed)
        self.assertIs(self.ok(self.by_unit()), True)

    def test_with_the_distributions_packages(self):
        self.assertEqual(self.w.generated(self.by_dpkg(), self.gate.box), {})
        for links, pkgs in ((self.by_unit(), ("cp", "dracut", "kdumpctl")), (self.by_dpkg(), ("gzip", "dash", "dpkg"))):
            for pkg in pkgs:
                self.dpkg.install(pkg, "2")
                self.assertEqual(self.w.generated(links, self.gate.box), {pkg: self.dpkg.now(pkg)})
                self.dpkg.judge(pkg, "local")
                self.assertEqual(self.ok(links), "unsigned")
                self.gate.box["pkgs"] = {pkg: self.dpkg.now(pkg)}
                self.assertIs(self.ok(links), True)
                self.gate.box["pkgs"] = {}
                self.dpkg.judge(pkg, "signed")
        self.dpkg.install("dracut", "3", "local")
        self.gate.window = ("ana", 1000, 7)                                        # el de la ventana, con lo suyo
        self.assertEqual(self.w.generated(self.by_hand(), self.gate.box, self.gate.window), {})
        self.assertEqual(self.ok(self.by_unit()), "unsigned")

    def written(self, nth=1, links=None, lease=True):
        p = self.d / "initrd.img-x"
        p.write_bytes(b"new")
        fd = os.open(p, os.O_RDONLY)
        self.addCleanup(os.close, fd)
        real = os.open
        self.patch(kd.os, "open", lambda q, *a: real(str(p) if str(q).startswith("/proc/self/fd/") else q, *a))
        self.patch(kd.os, "readlink", lambda q: str(p))
        self.patch(kd, "lease", lambda _fd: lease)
        self.w.writes[(1, 2)] = 1
        self.w._written({"fd": fd, "pid": 5, "chain": links or self.by_unit(), "ino": (1, 2), "nth": nth})
        return kd.digest(str(p)) in self.gate.box["known"]

    def test_what_counts_as_an_initramfs(self):
        """Por cómo empieza su nombre: junto a él, el sistema deja otros ficheros que lo llevan dentro."""
        d = self.d / "kdump"
        d.mkdir()
        for n in ("initrd.img-6.12", "initramfs-5.14kdump.img", ".initramfs-5.14kdump.img", "size_initrd.img-6.12",
                  "mem-6.12"):
            (d / n).write_text(n)
        self.w.dirs = (str(d),)
        self.assertEqual({os.path.basename(p) for p in kd.Watch.current_initrds(self.w).values()},
                         {"initrd.img-6.12", "initramfs-5.14kdump.img", ".initramfs-5.14kdump.img"})
        for n, want in (("initrd.img-6.12", True), ("size_initrd.img-6.12", False)):
            with mock.patch.object(kd.os, "readlink", lambda _p, n=n: f"/var/lib/kdump/{n}"):
                self.assertIs(kd.Watch._is_initrd(3), want)

    def test_its_digest_is_sealed(self):
        self.assertTrue(self.written())

    def pending(self) -> dict:
        """Lo único que queda por mirar, fuera ya de su cola: su descriptor se cierra al acabar la prueba."""
        job, = self.w.later
        self.w.later = []
        self.addCleanup(os.close, job["fd"])
        return job

    def test_while_the_package_system_does_not_answer(self):
        """Quién lo generó se mira otra vez, con la ventana que había al escribirlo."""
        self.patch(kd, "HOLD_S", 0.0)
        with mock.patch.object(kd, "owners_of", side_effect=kd.Refused("late")):
            self.assertFalse(self.written())
            job = self.pending()
            self.w._written(job)                                 # y otra
            job = self.pending()
            self.w._written({**job, "tries": kd.RETRIES})
            self.assertEqual(self.w.later, [])
        self.assertEqual(job["tries"], 2)
        self.w._written(job)
        self.assertEqual([e["path"] for e in self.gate.box["known"].values()], [str(self.d / "initrd.img-x")])
        self.gate.box["known"] = {}
        self.gate.box, box = None, self.gate.box                 # el estado aún no se sabe; lo hizo a mano una sesión
        self.assertRaises(TypeError, self.written, links=self.by_hand())
        job = self.pending()
        self.gate.box, self.gate.window = box, ("ana", 1000, 7)
        self.w._written(job)
        self.assertEqual((self.gate.box["known"], self.w.later), ({}, []))      # la ventana es de después

    def test_what_is_still_being_checked_goes_with_it(self):
        self.dpkg.install("dracut", "2")
        self.assertTrue(self.written())
        entry, = self.gate.box["known"].values()
        self.assertEqual(entry["pkgs"], {"dracut": self.dpkg.now("dracut")})

    def test_not_if_someone_else_wrote_after(self):
        self.assertFalse(self.written(nth=0))
        self.assertFalse(self.written(lease=False))
        self.assertFalse(self.written(links=self.by_hand()))

    def test_what_changes_inside_the_window_is_accepted_and_named(self):
        conf = "/etc/kdump.conf"
        self.gate.box["conf"], self.changed = {conf: "old"}, {conf: "old"}
        self.gate.window = ("ana", 1000, 7)
        self.w.window_opened()
        self.changed = {conf: "new"}
        self.assertEqual(self.w._conf_ok(UNIT, self.gate.box, self.gate.window), {conf})
        self.assertEqual(self.gate.box["conf"], {})                     # el fichero no existe aquí: no se guarda
        self.assertEqual([(e["how"], e["files"]) for e in self.gate.events], [("window", [conf])])

    def test_what_had_changed_before_the_window_is_not(self):
        conf = str(self.d / "kdump.conf")
        Path(conf).write_text("x")
        self.gate.box["conf"], self.changed = {conf: "old"}, {conf: "before"}
        self.gate.window = ("ana", 1000, 7)
        self.w.window_opened()
        with self.assertRaises(kd.Refused):
            self.w._conf_ok(UNIT, self.gate.box, self.gate.window)
        self.w.window_closed()
        self.assertEqual(self.gate.box["conf"], {conf: "old"})
        self.w.accept()                                                 # con --kdump, sí
        self.assertEqual(self.gate.box["conf"], {conf: "before"})

    def test_at_the_end_of_the_window(self):
        conf = str(self.d / "kdump.conf")
        Path(conf).write_text("x")
        self.w.window_opened()
        self.changed = {conf: "new"}
        self.w.window_closed()
        self.assertEqual(self.gate.box["conf"], {conf: "new"})
        self.assertIsNone(self.w.snap)

    def test_the_first_time(self):
        self.patch(kd.Watch, "current_initrds", lambda w: {"sha": "/boot/i"})
        self.gate.box = {}
        self.w._adopt_first()
        self.assertEqual(self.gate.box["known"]["sha"]["path"], "/boot/i")
        self.assertEqual(self.gate.events[0]["how"], "first")
        self.assertIn("sh", self.gate.box["pkgs"])
        self.w._adopt_first()
        self.assertEqual(len(self.gate.events), 1)
        for box in (None, False):                                       # sin poder comprobar el estado, no se avala nada
            self.gate.box = box
            self.w._adopt_first()
            self.assertIs(self.gate.box, box)


class Reader(Case):
    """El lector: contesta al momento a todos menos al kexec que se comprueba, y a ese, pasado su plazo."""

    def setUp(self):
        super().setUp()
        self.w = kd.Watch(Gate({"v": 1}))
        self.w.exes = {EXE: b"key"}
        self.answered = []
        self.patch(self.w, "_allow", lambda efd: self.answered.append(efd))
        self.exe = {30: EXE, 40: (8, 40)}
        self.patch(kd, "_exe_id", lambda pid: self.exe.get(pid))
        self.patch(kd, "_stat", lambda pid: (1, 300))
        self.patch(kd, "chain", lambda pid: [{"pid": pid}])
        self.name = "vmlinuz"
        self.patch(kd.Watch, "_is_initrd", staticmethod(lambda efd: "initr" in self.name))

    def test_everybody_else_goes_on(self):
        self.w._event(kd.FAN_OPEN_PERM, 5, 40)
        self.w._event(kd.FAN_OPEN_PERM, 6, os.getpid())
        self.assertEqual((self.answered, len(self.w.jobs)), ([5, 6], 0))

    def test_the_packages_kexec_waits(self):
        self.w._event(kd.FAN_OPEN_PERM, 5, 30)
        self.w._event(kd.FAN_OPEN_PERM, 6, 30)
        self.assertEqual((self.answered, len(self.w.jobs)), ([], 1))
        self.w._settle((30, 300))
        self.assertEqual(self.answered, [5, 6])
        self.w._event(kd.FAN_OPEN_PERM, 7, 30)                           # ya tiene respuesta: lo demás, al momento
        self.assertEqual(self.answered, [5, 6, 7])

    def who(self):
        """Una vuelta del hilo que apunta quién abre un initramfs."""
        self.w.who_wake.set()
        real = self.w._allow
        self.patch(self.w, "_allow", lambda efd: (real(efd), self.w.stop_ev.set()))
        self.w._who_loop()
        self.w.stop_ev.clear()
        self.patch(self.w, "_allow", real)

    def test_who_opens_an_initramfs_does_not_wait_for_ever(self):
        self.name = "initrd.img-6.new"
        self.w.writers[40] = [{"pid": 40, "of": "otro de antes"}]
        self.w._event(kd.FAN_OPEN_PERM, 5, 40)
        at = self.w.asking[0]["at"]
        self.w._overdue(at + kd.WHO_S - 0.1)
        self.assertEqual(self.answered, [])
        self.w._overdue(at + kd.WHO_S + 0.1)
        self.assertEqual((self.answered, len(self.w.asking), self.w.writers.get(40)), ([5], 0, None))

    def test_what_it_did_not_get_to_goes_on_when_it_stops(self):
        self.name = "initrd.img-6.new"
        self.w._event(kd.FAN_OPEN_PERM, 5, 40)
        self.w._event(kd.FAN_OPEN_PERM, 6, 41)
        self.w.stop_ev.set()
        self.w._who_loop()
        self.assertEqual(self.answered, [5, 6])

    def test_an_order_that_cannot_be_read(self):
        self.name = "initrd.img-6.new"
        self.patch(kd, "chain", mock.Mock(side_effect=ValueError))
        self.w._event(kd.FAN_OPEN_PERM, 5, 40)
        self.who()
        self.assertEqual((self.answered, self.w.writers[40]), ([5], []))

    def test_the_one_that_was_already_running(self):
        """El kexec que abrió sus ficheros antes de las marcas se comprueba igual; el gate no está listo hasta entonces."""
        seen = []
        self.patch(kd.os, "listdir", lambda p: ["1", "30", "40", "self"])
        self.patch(self.w, "_mark_all", lambda: True)
        self.patch(self.w, "refresh_exes", lambda: None)
        self.patch(self.w, "_adopt_first", lambda: None)

        def load(job):
            seen.append((job["key"], self.w.ready.is_set()))
            self.w.stop_ev.set()
        self.patch(self.w, "_load", load)
        self.w._work_loop()
        self.assertEqual(seen, [((30, 300), False)])
        self.assertTrue(self.w.ready.is_set())
        self.assertGreater(self.w.ready_at, 0)
        self.assertEqual(self.w.held, {})

    def test_what_waits_for_another_round(self):
        """Lo que no se supo vuelve a la cola en la vuelta siguiente, sin dormir de más; al parar, su descriptor se suelta."""
        closed, seen, waits = [], [], []
        self.patch(kd.os, "listdir", lambda p: [])
        self.patch(kd.os, "close", closed.append)
        for name in ("_mark_all", "refresh_exes", "_adopt_first", "_note_edition", "_settle_known", "_follow"):
            self.patch(self.w, name, lambda: None)
        self.patch(self.w, "wake", mock.Mock(wait=waits.append))
        self.w.later = [{"op": "written", "fd": 7, "n": 0}]

        def written(job):
            seen.append(job["n"])
            self.w.later.append({**job, "fd": job["fd"] + 1, "n": job["n"] + 1})
            if job["n"] == 1:
                self.w.stop_ev.set()
        self.patch(self.w, "_written", written)
        self.w._work_loop()
        self.assertEqual((seen, waits, closed), ([0, 1], [5.0], [7, 8, 9]))

    def test_ready_before_waiting_for_it_to_end(self):
        w, seen = self.w, []
        w.gate.kdump_grant = lambda *a: seen.append("granted")
        w.gate.kdump_drop = lambda *a: seen.append("dropped")
        self.patch(w, "judge", lambda pid, start, leases: {"unit": "u", "kernel": "k", "initrd": "i", "exe": "e",
                                                            "ids": [(1, 2), (3, 4)], "window": False})
        self.patch(w, "_until_done", lambda *a: seen.append(w.ready.is_set()))
        w.held[(30, 300)] = {"op": "load", "key": (30, 300), "fds": [], "at": 0.0}
        w._load(w.held[(30, 300)])
        self.assertEqual(seen, ["granted", True, "dropped"])

    def test_not_for_ever(self):
        self.w._event(kd.FAN_OPEN_PERM, 5, 30)
        self.w._overdue(time.monotonic() + kd.HOLD_S - 1)
        self.assertEqual(self.answered, [])
        self.w._overdue(time.monotonic() + kd.HOLD_S + 1)
        self.assertEqual(self.answered, [5])
        self.assertEqual(self.w.explain(30)["why_not"], "late")

    def test_a_failure_holds_nobody(self):
        self.patch(kd, "_exe_id", mock.Mock(side_effect=ValueError))
        self.w._event(kd.FAN_OPEN_PERM, 5, 30)
        self.assertEqual(self.answered, [5])

    def test_who_wrote_an_initramfs(self):
        self.name = "initrd.img-6.new"
        self.w._event(kd.FAN_OPEN_PERM, 5, 40)
        self.assertEqual(self.answered, [])
        self.who()
        self.assertEqual(self.answered, [5])
        fds = []
        for _ in range(3):
            fds.append(os.open(self.d, os.O_RDONLY))
            self.w._event(kd.FAN_CLOSE_WRITE, fds[-1], 40)
        for fd in fds:
            self.addCleanup(os.close, fd)
        jobs = list(self.w.jobs)
        self.assertEqual([j["nth"] for j in jobs], [1, 2, 3])
        self.assertEqual(jobs[0]["chain"], [{"pid": 40}])
        self.assertEqual(self.w.writes[jobs[0]["ino"]], 3)


class Keeper(Case):
    """Lo que el gate da a quien comprueba, y lo que hace al abrirse y cerrarse la ventana de módulos."""

    def keeper(self, **kw):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.lock, k.state_lock, k.events, k.auth = threading.Lock(), threading.RLock(), [], {}
        k.mod_unlocked_until, k.sec, k.mg, k.kexec_before = 0.0, None, None, False
        for name, value in kw.items():
            setattr(k, name, value)                         # también lo que es una propiedad (mod_unlocked_until)
        return k

    def secrets(self, anchors=True, created=True, pinned=True):
        got: dict = {}
        s = mock.Mock(fds={"anchors": 5 if anchors else None}, created=created, pinned=pinned)
        s.anchors = lambda: dict(got)

        def put(kind, aux, aid, at, digest, only=False, new=False):
            if anchors and not (new and (kind, aux, aid) in got):
                got[(kind, aux, aid)] = (at, digest)
            return anchors
        s.anchor_put = put
        return s

    def test_the_turn_of_this_boot_outlives_the_gate(self):
        sec = self.secrets()
        k = self.keeper(sec=sec)
        self.assertTrue(k.kdump_turn())
        k.kdump_done()
        self.assertFalse(k.kdump_turn())
        self.assertFalse(self.keeper(sec=sec).kdump_turn())                        # el gate siguiente de este arranque
        self.assertTrue(self.keeper(sec=self.secrets()).kdump_turn())              # otro arranque: otro conjunto
        self.assertFalse(self.keeper().kdump_turn())                               # sin conjunto, con la ventana
        for loaded, turn in ((False, True), (True, False), (None, False)):
            with mock.patch.object(m, "crash_kernel", lambda loaded=loaded: (loaded, True)):
                self.assertIs(self.keeper(sec=self.secrets(anchors=False)).kdump_turn(), turn)

    def test_what_was_loaded(self):
        sec = self.secrets()
        k = self.keeper(sec=sec)
        self.assertIsNone(k.kdump_mark())
        for mark in (b"a" * 32, b"b" * 32):
            k.kdump_done(mark)
            self.assertEqual((k.kdump_mark(), self.keeper(sec=sec).kdump_mark()), (mark, mark))
        k = self.keeper()
        k.kdump_done(b"c" * 32)
        self.assertEqual(k.kdump_mark(), b"c" * 32)                         # sin conjunto, lo que recuerda
        k.kdump_done()                                                      # sin ver qué era: lo apuntado se queda
        self.assertEqual(k.kdump_mark(), b"c" * 32)
        for sec in (None, self.secrets()):
            k = self.keeper(sec=sec)
            k.kdump_done()
            self.assertEqual(k.kdump_mark(), bytes(32))

    def test_what_was_loaded_cannot_be_read_now(self):
        """No se sabe: ni «no cargó nada», ni ceros encima de lo apuntado."""
        sec = self.secrets()
        self.keeper(sec=sec).kdump_done(b"a" * 32)
        read, sec.anchors = sec.anchors, mock.Mock(side_effect=OSError(1, "x"))
        k = self.keeper(sec=sec)
        self.assertIs(k.kdump_mark(), False)
        self.assertIs(k.kdump_turn(), False)
        k.kdump_done()                                                      # el gate siguiente, que no vio qué era
        self.assertIs(k.kdump_mark(), False)
        self.assertIs(k.kdump_turn(), False)
        sec.anchors = read
        self.assertEqual((k.kdump_mark(), self.keeper(sec=sec).kdump_mark()), (b"a" * 32, b"a" * 32))
        k.kdump_done(b"b" * 32)
        self.assertEqual(k.kdump_mark(), b"b" * 32)

    def test_restarting_its_service(self):
        from arx import sdbus
        asked = []
        self.patch(sdbus, "restart_unit", asked.append)
        self.patch(sdbus, "show", lambda *a, **k: {})         # el servicio de esta prueba, no el de la máquina
        for loaded, down, n in ((False, False, 1), (True, False, 0), (None, False, 0), (False, True, 0), (False, None, 0)):
            asked.clear()
            with mock.patch.object(m, "crash_kernel", lambda: (loaded, True)), \
                    mock.patch.object(selfprotect, "shutting_down", lambda: down):
                self.keeper().kdump_restart(UNIT)
            self.assertEqual(asked, [UNIT] * n)

    def test_packages_that_could_not_be_checked(self):
        k = self.keeper(crash_down={"at": 0.0, "event": {}})
        k.kdump_unproven(UNIT, 30, "kexec-tools")
        self.assertIsNone(k.crash_down)                                     # un aviso, no dos
        f, = m.findings(k.events)
        self.assertEqual((f["sev"], f["kind"], f["target"]["unit"]), ("high", "kernel_code_denied", UNIT))
        self.assertIn("kexec-tools", f["detail"])
        k.kdump_unproven(UNIT, 30, "", "late")
        self.assertEqual(k.events[1]["why_not"], "late")

    def test_the_accepted_files_come_from_a_checked_state(self):
        self.assertEqual(self.keeper().kdump_box(), {})
        self.assertIsNone(self.keeper(_auth_recheck={}).kdump_box())
        self.assertIs(self.keeper(_state_unverified=True).kdump_box(), False)
        self.assertEqual(self.keeper(auth={"kdump": {"v": 1}}, _state_unverified=True).kdump_box(), {"v": 1})

    def window(self, ident=(1000, 7), **req):
        k = self.keeper()
        self.addCleanup(lambda: None)
        with mock.patch.object(selfprotect, "_session_of", lambda *a: ident), \
                mock.patch.object(selfprotect, "_session_anchor", lambda *a: {"anchor": [5, 6]}), \
                mock.patch.object(m, "_first_line", lambda p: "0"):
            k.mod_unlocked_until = time.time() + 60
            return k, k._window_opened(req, 9)

    def test_whose_window_it_is(self):
        k, out = self.window()
        self.assertEqual(out, {"session": True})
        self.assertEqual((k.mod_window["loginuid"], k.mod_window["ses"], k.mod_window["anchor"]), (1000, 7, [5, 6]))
        self.assertEqual(k.kdump_window(), (None, 1000, 7))
        k, out = self.window(ident=None)
        self.assertEqual((out, k.mod_window, k.kdump_window()), ({"session": False}, None, (None, None, None)))
        k.mod_unlocked_until = 0.0
        self.assertIsNone(k.kdump_window())

    def test_accepting_the_kdump_files(self):
        asked = []
        k = self.keeper(kd=mock.Mock(ask=asked.append))
        with mock.patch.object(selfprotect, "_session_of", lambda *a: None):
            self.assertTrue(k._window_opened({"kdump": True}, 9)["kdump"])
            self.assertEqual(asked, ["opened", "accept"])
            with mock.patch.object(kd, "present", lambda: False):
                self.assertFalse(self.keeper()._window_opened({"kdump": True}, 9)["kdump"])

    def closing(self, loaded="1", before=False, keep=False, down=False):
        k = self.keeper(kexec_open=True, kexec_before=before, kexec_keep=keep)
        with mock.patch.object(m, "_first_line", lambda p: loaded), \
                mock.patch.object(selfprotect, "shutting_down", lambda: down):
            k._window_kernel()
        return k

    def test_what_was_loaded_in_the_window(self):
        self.assertEqual([(e["action"], e["keep"]) for e in self.closing().events], [("self_kexec_left", False)])
        self.assertTrue(self.closing(keep=True).events[0]["keep"])
        for kw in ({"loaded": "0"}, {"before": True}):
            k = self.closing(**kw)
            self.assertEqual((k.events, k.kexec_open), ([], False))
        for down in (True, None):                                       # se reinicia con él: si se cancela, otra vez
            k = self.closing(down=down)
            self.assertEqual((k.events, k.kexec_open), ([], True))
        k = self.keeper(kexec_open=True, mod_unlocked_until=time.time() + 60)
        k._window_kernel()
        self.assertTrue(k.kexec_open)

    def test_one_that_was_there_when_the_gate_started(self):
        def look(k, loaded, down=False):
            with mock.patch.object(m, "_first_line", lambda p: loaded if p == m.KEXEC_LOADED else "0"), \
                    mock.patch.object(selfprotect, "shutting_down", lambda: down):
                k._kernel_before()
            return [(e["action"], e.get("before")) for e in k.events]
        told = [("self_kexec_left", True)]
        k = self.keeper()
        self.assertEqual((look(k, "1"), look(k, "1")), (told, told))                # una vez
        k = self.keeper()
        self.assertEqual((look(k, "0"), look(k, "1")), ([], []))                    # el de después lo cuenta el núcleo
        for down in (True, None):
            k = self.keeper()
            self.assertEqual((look(k, "1", down), look(k, "1")), ([], told))        # si el apagado se cancela, entonces
        self.assertEqual(look(self.keeper(kexec_open=True), "1"), [])               # en su ventana: _window_kernel
        f, ran = self.left(before=True, still="1")
        self.assertEqual((ran, f["sev"], f["kind"]), (False, "high", "kernel_code_load"))
        self.assertIn("ya había un núcleo para kexec cargado", f["detail"])
        self.assertIn("kexec -u", f["why"])

    def test_it_is_looked_at_with_the_rest(self):
        k = self.keeper(mg=mock.Mock(kdump_ready=False, exe_keys=set()), retry={"kdump": selfprotect.Backoff()})
        with mock.patch.object(m, "_first_line", lambda p: "1" if p == m.KEXEC_LOADED else "0"), \
                mock.patch.object(selfprotect, "shutting_down", lambda: False):
            k._sync_kdump("enforce", True)
        self.assertEqual([e["action"] for e in k.events], ["self_kexec_left"])

    def left(self, unload=True, still="0", at=None, window=0, **kw):
        ran = []
        with mock.patch.object(kd, "unload_kexec", lambda: ran.append(1) or unload), \
                mock.patch.object(m, "_first_line", lambda p: still), \
                mock.patch.object(selfprotect, "ask_gate", lambda req, timeout=3.0: {"mod_unlocked_until": window}):
            f, = selfprotect.findings([{"action": "self_kexec_left", "at": at or time.time(), **kw}])
        return f, bool(ran)

    def test_the_guard_unloads_it(self):
        f, ran = self.left()
        self.assertEqual((ran, f["sev"], f["kind"]), (True, "med", "kernel_code_load"))
        self.assertIn("--keep-kexec", f["why"])
        f, ran = self.left(unload=False, still="1")
        self.assertEqual((ran, f["sev"]), (True, "high"))
        f, ran = self.left(keep=True, still="1")
        self.assertEqual((ran, f["sev"]), (False, "med"))
        self.assertFalse(self.left(at=time.time() - 9999, still="1")[1])            # de hace rato
        self.assertFalse(self.left(window=time.time() + 60, still="1")[1])          # hay otra ventana abierta

    def gone(self, states, down=False, told=False, window=0.0, seen=None, unit="inactive", kd_=None, step=None):
        """Lo que se cuenta con el kernel de volcado así en cada vuelta. `seen`: lo que vio el núcleo, tras la primera."""
        from arx import sdbus
        k = self.keeper(mod_unlocked_until=window, kd=kd_)
        clock = [100.0]
        with mock.patch.object(selfprotect.time, "monotonic", lambda: clock[0]), \
                mock.patch.object(selfprotect, "shutting_down", lambda: down), \
                mock.patch.object(sdbus, "show_many", lambda units, props: unit and {UNIT: {"ActiveState": unit}}):
            for i, s in enumerate(states):
                with mock.patch.object(m, "crash_kernel", lambda s=s: (s, True)):
                    k._crash_kernel_gone()
                if told:
                    k.crash_told = clock[0]
                if seen is not None and not i:
                    k.crash_down = {"at": clock[0], "event": {"kind": "kdump_unload", "action": "kernel_code",
                                                              "decision": "allowed", **seen}}
                clock[0] += step or selfprotect.CRASH_GONE_S / 2
        return k.events

    def test_the_crash_kernel_is_gone(self):
        e, = self.gone([True, False, False, False, False, False])
        self.assertEqual((e["kind"], e["action"], e["pid"]), ("kdump_unload", "kernel_code", None))
        self.assertNotIn("window", e)
        self.assertEqual(self.gone([True, False, False]), [])                       # aún puede volver
        self.assertEqual(self.gone([True, False, False, False], window=time.time() + 60)[0]["window"], "open")
        self.assertEqual(self.gone([False] * 5), [])
        self.assertEqual([e["window"] for e in self.gone([True, False, True, True, True])], ["again"])
        self.assertEqual(self.gone([True, None, None, None]), [])
        self.assertEqual(self.gone([True, False, False, False], down=True), [])     # un apagado
        self.assertEqual(self.gone([True, False, False, False], told=True), [])     # ya se contó

    def test_a_shutdown_that_is_cancelled(self):
        down = mock.Mock(side_effect=[True, True, False, False])
        with mock.patch.object(selfprotect, "shutting_down", down):
            k = self.keeper()
            k.crash_was = True
            for now in (100.0, 110.0, 120.0, 130.0):
                with mock.patch.object(selfprotect.time, "monotonic", lambda now=now: now), \
                        mock.patch.object(m, "crash_kernel", lambda: (False, True)), \
                        mock.patch.object(k, "_kdump_coming", lambda *a: False):
                    k._crash_kernel_gone()
        self.assertEqual(len(k.events), 1)

    def test_who_unloaded_it_and_how_it_ended(self):
        who = {"pid": 40, "comm": "kexec", "unit": UNIT}
        self.assertEqual([(e["pid"], e.get("window")) for e in self.gone([True, True, True], seen=who)], [(40, "again")])
        self.assertEqual(self.gone([True, True], seen=who, step=0.5), [])           # la llamada puede no haber acabado
        self.assertEqual([(e["pid"], e.get("window")) for e in self.gone([True] + [False] * 4, seen=who)], [(40, None)])
        self.assertEqual([e["pid"] for e in self.gone([True] + [None] * 4, seen=who)], [40])
        # y se cuenta también la descarga siguiente
        self.assertEqual([e.get("window") for e in self.gone([True, True, True, False, False, False, False], seen=who)],
                         ["again", None])

    def test_the_kernels_word_waits_for_how_it_ends(self):
        """Lo que vio el núcleo al descargarlo, con quién lo hizo, no se cuenta hasta saber cómo queda."""
        seen = {"kind": "kdump_unload", "pid": 40, "uid": 0, "comm": "kexec", "unit": UNIT, "decision": "allowed", "n": 1}
        for window, n in ((0.0, 0), (time.time() + 60, 1)):
            k = self.keeper(sg=None, kc=None, mg=mock.Mock(attempts=lambda: [dict(seen)]), mod_unlocked_until=window,
                            crash_down={"at": 1.0, "event": {"pid": None}})
            with mock.patch.object(selfprotect, "shutting_down", lambda: False), \
                    mock.patch.object(selfprotect, "_asker_exe", lambda a: "/usr/sbin/kexec"):
                out = k.poll()
            self.assertEqual([(e["pid"], e["window"]) for e in out], [(40, "open")] * n)
            self.assertEqual(k.crash_down and (k.crash_down["event"]["pid"], k.crash_down["event"]["exe"]),
                             None if n else (40, "/usr/sbin/kexec"))

    def test_while_its_service_is_loading_it(self):
        who, busy = {"pid": 40, "unit": UNIT}, [True] + [False] * 6
        for seen in (who, {"pid": 40, "unit": ""}, None):
            self.assertEqual(self.gone(busy, seen=seen, unit="activating"), [])
            self.assertEqual(len(self.gone(busy, seen=seen, unit="activating", step=selfprotect.KDUMP_RELOAD_S)), 1)
            self.assertEqual(len(self.gone(busy, seen=seen, unit="failed")), 1)
            self.assertEqual(len(self.gone(busy, seen=seen, unit=None)), 1)
        for seen in ({"pid": 40, "unit": None, "session_uid": 1000}, {"pid": 40, "unit": "cron.service"}):
            for kd_ in (None, mock.Mock(coming=lambda: True)):
                self.assertEqual(len(self.gone(busy, seen=seen, unit="activating", kd_=kd_)), 1)
        for seen in (who, None):
            waits = mock.Mock(coming=lambda: True)
            self.assertEqual(self.gone(busy, seen=seen, kd_=waits), [])
            self.assertEqual(len(self.gone(busy, seen=seen, kd_=waits, step=selfprotect.KDUMP_RELOAD_S)), 1)
        self.assertEqual(len(self.gone(busy, seen=who, kd_=mock.Mock(coming=lambda: False))), 1)

    def test_what_the_gate_adds_to_what_the_kernel_saw(self):
        k = self.keeper(kd=mock.Mock(explain=lambda pid: {"why_not": "late", "what": ""} if pid == 5 else
                                     {"unit": UNIT, "exe": "/x", "kernel": "/k", "initrd": "/i"}), mod_window=None)
        self.assertEqual(k._kexec_context({"kind": "kdump", "pid": 5}), {"why_not": "late", "what": ""})
        self.assertEqual(k._kexec_context({"kind": "kdump", "pid": 6}),
                         {"kdump_unit": UNIT, "kdump_exe": "/x", "kernel": "/k", "initrd": "/i"})
        self.assertEqual(k._kexec_context({"kind": "module", "pid": 6, "window": "other"}), {"window": "none"})
        k.mod_window = {"ses": 7}
        self.assertEqual(k._kexec_context({"kind": "module", "pid": 6, "window": "other"}), {})
        with mock.patch.object(selfprotect, "shutting_down", lambda: True):
            self.assertEqual(k._kexec_context({"kind": "kdump_unload", "pid": 6}), {"shutdown": True})
        with mock.patch.object(selfprotect, "shutting_down", lambda: False):
            self.assertIsNone(k._kexec_context({"kind": "kdump_unload", "pid": 6}))      # lo dice _crash_kernel_gone
        k.mod_unlocked_until = time.time() + 60
        self.assertEqual(k._kexec_context({"kind": "kdump_unload", "pid": 6}), {"window": "open"})

    def test_when_it_looks(self):
        made = []

        class Fake:
            why, exes = None, {EXE: b"k"}

            def __init__(self, gate):
                made.append(self)
                self.stop_ev, self.ready, self.stopped = threading.Event(), threading.Event(), False

            def start(self):
                return True

            def stop(self):
                self.stopped = True
        mg = mock.Mock(kdump_ready=True, exe_keys=set())
        k = self.keeper(mg=mg, retry={"kdump": selfprotect.Backoff()})
        with mock.patch.object(kd, "Watch", Fake), mock.patch.object(kd, "present", lambda: here[0]), \
                mock.patch.object(m, "crash_kernel", lambda: (False, True)):
            here = [False]
            k._sync_kdump("enforce", True)
            self.assertEqual(made, [])
            here[0] = True
            k._sync_kdump("enforce", True)
            made[0].ready.set()
            k._sync_kdump("enforce", True)
            self.assertEqual(len(made), 1)
            mg.kexec_exe.assert_called_once_with({b"k"})
            k._sync_kdump("enforce", False)                             # sin la autoprotección
            self.assertTrue(made[0].stopped)
            self.assertIsNone(k.kd)

    def test_a_boot_without_kdump(self):
        """Nada espera a kdump: ni la primera vuelta del gate, ni las siguientes, ni el gate que venga después."""
        self.patch(kd, "present", lambda: False)
        self.patch(kd, "Watch", mock.Mock(side_effect=AssertionError))
        self.patch(m, "crash_kernel", lambda: (False, True))
        self.patch(time, "sleep", mock.Mock(side_effect=AssertionError))
        sec = self.secrets()
        for k in (self.keeper(mg=mock.Mock(kdump_ready=True, exe_keys=set()), retry={"kdump": selfprotect.Backoff()}),
                  self.keeper(mg=mock.Mock(kdump_ready=True, exe_keys=set()), retry={"kdump": selfprotect.Backoff()}, sec=sec)):
            for _ in range(3):
                k._sync_kdump("enforce", True)
                self.assertIs(k._kdump_free(), k.sec is not None)
        self.assertEqual(sec.anchors(), {})                              # y no apunta nada

    def test_the_turn_for_the_one_who_checks(self):
        """Ni sí ni no hasta tener el conjunto fijado y habérselo dicho al núcleo."""
        k = self.keeper(mg=mock.Mock(kdump_left=False))
        self.assertIsNone(k.kdump_left())
        k.sec = self.secrets()
        self.assertIsNone(k.kdump_left())
        k.mg.kdump_left = True
        self.assertIs(k.kdump_left(), True)
        k.kdump_done()
        self.assertIs(k.kdump_left(), False)
        self.assertIs(self.keeper(kdump_spent=1.0).kdump_left(), False)
        self.assertIsNone(self.keeper(sec=self.secrets(), mg=None).kdump_left())

    def test_a_load_that_nobody_could_check_yet(self):
        w = kd.Watch(mock.Mock())
        w.explain = lambda pid: dict(known)
        w._service = lambda unit: None
        k = self.keeper(kd=w)
        e = {"kind": "kdump", "decision": "denied", "pid": 7, "unit": UNIT}
        early = {"why_not": "early", "what": ""}
        for known, row, got in (({}, e, early), ({"why_not": "gone", "what": ""}, e, early),
                                ({}, {**e, "unit": "otra.service"}, {}), ({}, {**e, "unit": None}, {}),
                                ({}, {**e, "short": True}, {}),
                                ({}, {**e, "decision": "verified"}, {}), ({}, {**e, "kind": "kexec"}, {}),
                                ({"why_not": "conf", "what": "/c"}, e, {"why_not": "conf", "what": "/c"})):
            for at in (None, 6.0):
                w.ready_at, w.tried = at, {}
                self.assertEqual(k._kexec_context(row, 5.0), got)
        known = {}
        self.assertEqual(k._kexec_context(e, 6.5), {})                   # la negó cuando ya estaba listo

    def test_when_the_kernel_decided(self):
        """El gate lo usa y no lo deja en el registro."""
        seen, row = [], {"kind": "kdump", "pid": 1, "comm": "kexec", "uid": 0, "first": 7.5}
        k = self.keeper(mg=mock.Mock(attempts=lambda: [dict(row)]), kc=None, sg=None)
        k._kexec_context = lambda a, first: seen.append((first, "first" in a)) or {}
        out = k.poll()
        self.assertEqual((seen, ["first" in e for e in out]), ([(7.5, False)], [False]))

    def test_the_kernel_knows_the_kexec_of_the_package_before_it_loads(self):
        mg = mock.Mock(exe_keys=set())
        k = self.keeper(mg=mg)
        for exes in ({b"k"}, {b"k"}, {b"n"}):
            k.kdump_grant(30, 300, 5, (1, 2), (3, 4), False, exes)
        self.assertEqual([c[0] for c in mg.method_calls],
                         ["kexec_exe", "kdump_allow", "kdump_allow", "kexec_exe", "kdump_allow"])
        self.assertEqual([c.args[0] for c in mg.kexec_exe.call_args_list], [{b"k"}, {b"n"}])

    def test_its_service_is_restarted_only_if_it_helps(self):
        from arx import sdbus
        for loaded, down, state, asked in ((False, False, "failed", True), (False, False, "active", True), (True, False, "failed", False),
                                           (None, False, "failed", False), (False, True, "failed", False),
                                           (False, None, "failed", False), (False, False, "inactive", False)):
            for took in (True, False):
                with mock.patch.object(m, "crash_kernel", lambda: (loaded, True)), \
                        mock.patch.object(selfprotect, "shutting_down", lambda: down), \
                        mock.patch.object(sdbus, "show", lambda unit, props: {"ActiveState": state}), \
                        mock.patch.object(sdbus, "restart_unit", return_value=took) as r:
                    self.assertIs(self.keeper().kdump_restart(UNIT), took if asked else True)
                self.assertEqual(r.called, asked)

    def test_a_new_set_in_the_same_boot_keeps_it(self):
        old = [{"set": "/a", "kind": kind, "aux": 0, "id": 0, "at": 50.0, "digest": bytes(32)}
               for kind in (b.ANCHOR_KDUMP, b.ANCHOR_GATE_LEFT)]
        for entries, kinds in ((old, {b.ANCHOR_KDUMP}), ([], set()), (None, {b.ANCHOR_KDUMP}),
                               ([{**old[0], "set": "/new"}], set())):
            sec = self.secrets()
            sec.path = "/new"
            k = self.keeper(sec=sec)
            with mock.patch.object(b, "anchor_entries", lambda root=None, entries=entries: entries):
                k._keep_kdump(["/a"])
            self.assertEqual({key[0] for key in sec.anchors()}, kinds)
            self.assertEqual(k.kdump_turn(), b.ANCHOR_KDUMP not in kinds)
        with mock.patch.object(b, "anchor_entries", side_effect=AssertionError):
            self.keeper(sec=sec)._keep_kdump([])

    def test_the_gate_that_makes_the_set_carries_it(self):
        self.patch(b, "secret_sets", lambda root=None: ["/a"])
        new = self.secrets()
        new.path = "/new"
        k = self.keeper(_handover=None, _auth_recheck=None, totp_inode=(5, 42), accts={"accounts": {}})
        k._me, k.creating = lambda: (1, 2), contextlib.nullcontext
        k._load_held = lambda: None
        k._record_intent = k._record_set = lambda *a: True
        k._set_files = lambda compute: None
        entry = {"set": "/a", "kind": b.ANCHOR_KDUMP, "aux": 0, "id": 0, "at": 50.0, "digest": bytes(32)}
        with mock.patch.object(b, "anchor_entries", lambda root=None: [entry]), \
                mock.patch.object(selfprotect, "_set_occupied", lambda p: True), \
                mock.patch.object(selfprotect, "_set_orphan", lambda p: "orphan"), \
                mock.patch.object(selfprotect, "_drop_unlocked", lambda: None), \
                mock.patch.object(b.SecretGuard, "create", lambda me, pin=True, name=None: new):
            k._establish_secrets()
        self.assertIs(k.sec, new)
        self.assertFalse(k.kdump_turn())


class Kernel(Case):
    def test_giving_and_taking_the_identity(self):
        g = m.ModGuard.__new__(m.ModGuard)
        g.kdump_fd, g.kexe_fd = 8, 9
        with mock.patch.object(b, "map_update") as up, mock.patch.object(b, "map_delete") as gone, \
                mock.patch.object(b, "map_items", lambda *a: {b"old": b""}):
            g.kdump_allow(30, 300, 5, (21, 5), (22, 6), True)
            g.kdump_forget(30, 300)
            g.kexec_exe([b"new"])
        key = b.ident_key(30, 300)
        self.assertEqual(up.call_args_list[0].args[:2], (8, key))
        self.assertEqual(m.struct.unpack("<QQQQII", up.call_args_list[0].args[2]), (5, 1, 21, 22, 5, 6))
        self.assertEqual([c.args for c in gone.call_args_list], [(8, key), (9, b"old")])

    def test_here_or_not(self):
        with mock.patch.object(m, "crash_kernel", lambda: (False, False)):
            self.assertFalse(kd.present())
        with mock.patch.object(m, "crash_kernel", lambda: (False, True)), \
                mock.patch.object(kd, "UNIT_DIRS", (str(self.d),)):
            self.assertFalse(kd.present())
            (self.d / UNIT).write_text("")
            self.assertTrue(kd.present())


class Restart(unittest.TestCase):
    def test_what_systemd_is_asked(self):
        from arx import sdbus
        for got, want in (("/org/freedesktop/systemd1/job/1", True), (None, False)):
            with mock.patch.object(sdbus, "_call", mock.Mock(return_value=got)) as call:
                self.assertIs(sdbus.restart_unit(UNIT), want)
            call.assert_called_once_with(*sdbus.MANAGER, "RestartUnit", "ss", [UNIT, "replace"], "o", path=sdbus.PRIVATE)


class Packages(Case):
    """Con qué versión de sus paquetes carga kdump, y si es la que firmó la distribución."""

    def setUp(self):
        super().setUp()
        self.dpkg = Dpkg(self, {"/usr/sbin/kexec": "kexec-tools", FRAG: "kdump-tools", "/usr/bin/kdumpctl": None})
        self.patch(kd.os.path, "exists", lambda p: p in self.dpkg.files)
        self.patch(kd, "UNIT_DIRS", (os.path.dirname(FRAG),))

    def test_dpkg(self):
        from arx.modules import pkgdb, provenance
        self.assertEqual(kd.edition(), {"kdump-tools": "1", "kexec-tools": "1"})
        self.dpkg.busy = "updates"
        self.assertIsNone(kd.edition())                       # a medias, el estado puede decir aún la versión de antes
        self.dpkg.busy = None
        self.dpkg.have["kexec-tools"] = (None, b"")
        self.assertIsNone(kd.edition())
        self.patch(pkgdb, "owners", mock.Mock(side_effect=provenance.NoAnswer("x")))
        self.assertIsNone(kd.edition())

    def test_rpm(self):
        from arx.modules import pkgdb, provenance, rpmtrust
        self.dpkg.busy = "lock"
        self.patch(pkgdb, "backend", lambda: "rpm")
        self.patch(rpmtrust, "_headers", lambda p: [mock.Mock(evr=lambda v=v: v) for v in ("2-9", "2-10", "1-1")])
        self.assertEqual(kd.edition(), {"kdump-tools": "2-10", "kexec-tools": "2-10"})
        self.assertEqual(kd.ids_of(["kexec-tools"]), {})
        self.assertTrue(kd.newer({"a": "2-10"}, {"a": "2-9"}))
        asked = []
        for good in (True, False):
            self.patch(provenance, "signed_origin", lambda p, installed_only=False, good=good: asked.append(
                (p, installed_only)) or (good or p == "a", ""))
            self.assertIs(kd.signed(["a", "b"]), good)
        self.assertEqual(asked[:2], [("a", True), ("b", True)])

    def test_signed(self):
        from arx.modules import pkgseal
        for origin, want in (("signed", True), ("launchpad", True), (None, False), ("local", False), ("mismatch", False)):
            self.patch(pkgseal, "origin", lambda p, origin=origin: origin if p == "a" else "signed")
            self.assertIs(kd.signed(["a", "b"]), want)

    def test_newer(self):
        for now, was, want in (({"a": "2"}, {"a": "1"}, True), ({"a": "1"}, {"a": "1"}, False),
                               ({"a": "1:1"}, {"a": "9"}, True), ({"a": "2~rc1"}, {"a": "2"}, False),
                               ({"a": "2", "b": "1"}, {"a": "1", "b": "2"}, False),
                               ({"a": "1", "b": "1"}, {"a": "1"}, True), ({"a": "1"}, {"a": "1", "b": "1"}, False)):
            self.assertIs(kd.newer(now, was), want, (now, was))


class Files(Case):
    def test_digest(self):
        p = self.d / "x"
        p.write_bytes(b"abc")
        want = kd.hashlib.sha256(b"abc").hexdigest()
        self.assertEqual(kd.digest(str(p)), want)
        with contextlib.closing(open(p, "rb")) as f:
            self.assertEqual(kd.digest(f.fileno()), want)
            os.fstat(f.fileno())                                        # sigue abierto
        self.assertIsNone(kd.digest(str(self.d)))
        self.assertIsNone(kd.digest(str(self.d / "no")))

    def test_what_has_to_be_accepted(self):
        a, c, ln = self.d / "a", self.d / "c", self.d / "l"
        a.write_text("a")
        c.write_text("c")
        ln.symlink_to(a)
        self.patch(kd, "packaged", lambda paths: {p: p == str(a) for p in paths})
        self.assertEqual(kd.unproven([str(a), str(c), str(ln)]), {str(c): kd.digest(str(c)), str(ln): f"-> {a}"})


if __name__ == "__main__":
    unittest.main()
