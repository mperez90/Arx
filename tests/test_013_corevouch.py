"""corevouch: qué programas, guiones e instalaciones son de un paquete comprobado, y lo que se les da a los programas de coreguard."""
import contextlib
import hashlib
import os
import re
import shutil
import struct
import sys
import tempfile
import threading
import time
import types
import unittest
from pathlib import Path
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import aptchain, coreguard as cg, corevouch as cv, events, knownunits, pkgdb, pkgscripts, pkgseal, provenance  # noqa: E402
from arx.modules import rawdisk, rpmtrust, tpmusers  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
MANAGER, SCRIPT = cg.MANAGER, cg.SCRIPT


class Tree(unittest.TestCase):
    """Un /proc y unos ficheros de mentira."""

    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.d = Path(d.name).resolve()
        self.proc = self.d / "proc"
        self.proc.mkdir()

    def patch(self, where, name, new):
        p = mock.patch.object(where, name, new)
        p.start()
        self.addCleanup(p.stop)
        return new

    def file(self, name, data=b"\x7fELF uno", mode=0o755):
        p = self.d / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        p.chmod(mode)
        return str(p)

    def process(self, pid, exe=None, argv=(), ppid=1, at=100, env=(), uid=0, login=cg.NO_LOGIN):
        p = self.proc / str(pid)
        (p / "fd").mkdir(parents=True, exist_ok=True)
        (p / "task" / str(pid)).mkdir(parents=True, exist_ok=True)
        (p / "task" / str(pid) / "children").write_text("")
        (p / "stat").write_text(f"{pid} (a b) c) S {ppid} " + "0 " * 17 + f"{at} 0 0\n")
        (p / "status").write_text(f"Name:\tx\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n")
        (p / "loginuid").write_text(login)
        (p / "cmdline").write_bytes(b"".join(os.fsencode(a) + b"\0" for a in argv))
        (p / "environ").write_bytes(b"".join(os.fsencode(a) + b"\0" for a in env))
        for name, to in (("exe", exe), ("cwd", str(self.d))):
            if to and not (p / name).is_symlink():
                (p / name).symlink_to(to)
        return pid


class FromAProcess(Tree):
    def test_when_it_started_and_its_parents(self):
        for pid, ppid in ((30, 20), (20, 10), (10, 1)):
            self.process(pid, ppid=ppid, at=pid + 1)
        self.assertEqual(list(cv.climb(30, str(self.proc))), [(30, 31), (20, 21), (10, 11)])
        self.assertEqual(list(cv.climb(99, str(self.proc))), [])

    def test_it_climbs_what_the_kernel_program_climbs(self):
        for pid in range(100, 140):
            self.process(pid, ppid=pid - 1)
        self.assertEqual(len(list(cv.climb(139, str(self.proc)))), cg.CLIMB + 1)

    def test_an_environment_that_brings_more_code(self):
        for env in ({"LD_PRELOAD": "/x"}, {"BASH_ENV": "/x"}, {"DPKG_ROOT": "/x"}, {"BASH_FUNC_ls%%": "() {"}, {"PATH": ":/usr/bin"},
                    {"PATH": "bin:/usr/bin"}):
            with self.assertRaises(cv.Refused, msg=env):
                cv._clean(env)
        cv._clean({"PATH": "/usr/local/sbin:/usr/sbin:/usr/bin", "LANG": "es"})

    def test_a_directory_ahead_that_hides_a_program_of_the_system(self):
        self.file("own/ls")
        self.file("other/mine")
        self.patch(cv, "_names", lambda d: ["ls"] if d in ("/usr/bin", "/usr/sbin") else sorted(os.listdir(d)))
        with self.assertRaises(cv.Refused):
            cv._clean({"PATH": f"{self.d}/own:/usr/bin"})
        cv._clean({"PATH": f"{self.d}/other:/usr/bin"})
        cv._clean({"PATH": f"/usr/bin:{self.d}/own"})


class TheProgramsOfThisServer(Tree):
    def setUp(self):
        super().setUp()
        self.good = {}
        self.patch(tpmusers, "verdict", lambda p: self.good.get(p))
        self.patch(cg, "file_ids", lambda ps: {p: b"%d" % os.stat(p).st_ino for p in ps if os.path.exists(p)})
        self.programs = cv.Programs()

    def listed(self, *paths):
        self.patch(self.programs, "paths", lambda: list(paths))
        self.programs.listed = float("-inf")
        self.programs.relist(0)

    def test_only_what_is_checked(self):
        a, b_, c = self.file("a"), self.file("b"), self.file("c", b"#!/bin/sh\n")
        self.good = {a: True, b_: False, c: True}
        self.listed(a, b_, c)
        self.programs.look(0)
        self.assertEqual(self.programs.keys(), {b"%d" % os.stat(a).st_ino: cg.VOUCHED})
        self.assertTrue(self.programs.done)

    def test_the_one_that_changes_is_out_until_it_is_checked_again(self):
        a = self.file("a")
        self.good = {a: True}
        self.listed(a)
        self.programs.look(0)
        self.good = {a: None}
        self.file("a", b"\x7fELF otra cosa")
        self.programs.look(1)
        self.assertEqual(self.programs.keys(), {})
        self.good = {a: True}
        self.programs.look(2)
        self.assertEqual(self.programs.keys(), {}, "no antes de tiempo")
        self.programs.look(2 + cv.AGAIN_S)
        self.assertEqual(len(self.programs.keys()), 1)

    def test_another_file_in_its_place(self):
        a = self.file("a")
        self.good = {a: True}
        self.listed(a)
        self.programs.look(0)
        self.good = {a: False}
        os.replace(self.file("nuevo"), a)
        self.programs.look(1)
        self.assertEqual(self.programs.keys(), {})

    def dpkg(self, **lists):
        """Una base de dpkg con esos paquetes y sus rutas, asentada."""
        base = self.d / "dpkg"
        (base / "info").mkdir(parents=True)
        (base / "updates").mkdir()
        for name, paths in lists.items():
            (base / "info" / f"{name}.list").write_text("/.\n" + "".join(p + "\n" for p in paths))
        (base / "status").write_text("x")
        os.utime(base / "status", (1000, 1000))
        for name, to in (("STATUS", "status"), ("UPDATES", "updates"), ("INFO_DIR", "info"), ("DIVERSIONS", "diversions")):
            self.patch(pkgdb, name, str(base / to))
        self.patch(pkgdb, "NO_PROCESSES", True)
        self.patch(pkgdb, "backend", lambda: "dpkg")
        self.patch(pkgdb, "_list_scans", [])
        for where, name in ((pkgdb, "_owner_cache"), (tpmusers, "_owner_mem"), (tpmusers, "_list_mem")):
            p = mock.patch.dict(getattr(where, name), {}, clear=True)
            p.start()
            self.addCleanup(p.stop)
        self.patch(pkgdb, "_owner_gen", None)
        self.patch(pkgdb.statsig, "stamp", lambda st: str(st.st_mtime_ns))

    def test_many_programs_take_one_walk_of_the_package_lists(self):
        paths = [self.file(f"p{n}") for n in range(3 * pkgdb.LIST_SCANS_PER_MIN)]
        self.dpkg(uno=paths[::2], dos=paths[1::2])
        said = {}
        self.patch(tpmusers, "verdict", lambda p: bool(said.setdefault(p, tpmusers.owner_of(p))))
        self.patch(cv, "SPEND_S", 60)
        self.listed(*paths)
        self.programs.look(0)
        self.assertEqual(said, {p: ("uno", "dos")[n % 2] for n, p in enumerate(paths)})
        self.assertEqual(len(pkgdb._list_scans), 1)
        self.assertEqual(len(self.programs.keys()), len(paths))

    def test_an_owner_is_kept_until_the_package_base_changes(self):
        a = self.file("a")
        self.dpkg(uno=[a])
        self.assertIsNone(pkgdb.kept_owner(a))
        self.assertEqual(tpmusers.owner_of(a), "uno")
        self.assertEqual(pkgdb.kept_owner(a), ("uno",))
        os.utime(pkgdb.STATUS, (2000, 2000))
        self.assertIsNone(pkgdb.kept_owner(a))

    def test_without_an_answer_each_one_waits(self):
        a = self.file("a")
        self.dpkg(uno=[a])
        pkgdb._list_scans[:] = [time.monotonic()] * pkgdb.LIST_SCANS_PER_MIN
        self.good = {a: None}
        self.listed(a)
        self.programs.look(0)
        self.assertEqual((self.programs.keys(), self.programs.todo, self.programs.ask), ({}, [], []))

    def test_the_list_has_a_top_and_says_what_was_left_out(self):
        paths = [self.file(f"p{n}") for n in range(5)]
        with mock.patch.object(cv, "MAX_PROGRAMS", 3):
            self.listed(*paths)
        self.assertEqual((self.programs.todo, self.programs.over), (paths[:3], 2))

    def test_without_an_answer_of_the_package_base_the_list_stays(self):
        a = self.file("a")
        self.good = {a: True}
        self.listed(a)
        self.programs.look(0)
        self.patch(self.programs, "paths", mock.Mock(side_effect=pkgdb.NoAnswer("x")))
        self.programs.relist(cv.LIST_S + 1)
        self.assertEqual(len(self.programs.keys()), 1)
        self.assertEqual(self.programs.listed, 1 + cv.AGAIN_S)

    def test_the_program_of_each_line_of_a_unit(self):
        self.patch(cv, "_tool", lambda n: f"/usr/sbin/{n}")
        for line, want in (("-/usr/sbin/lvm x", "/usr/sbin/lvm"), ("@/usr/bin/a a", "/usr/bin/a"), ("mdadm --x", "/usr/sbin/mdadm"),
                           ("", None), ("$FOO x", None), ("/usr/bin/%i", None)):
            self.assertEqual(cv._exec_program(line), want, line)

    def test_the_programs_of_the_packages_of_the_units(self):
        self.patch(pkgdb, "backend", lambda: "dpkg")
        self.patch(cv.os, "access", lambda p, _m: True)
        lines = "\n".join(f"{'0' * 32}  {p}" for p in ("usr/sbin/lvm", "usr/lib/x/helper", "usr/lib/x/a.so.1", "usr/share/doc/a",
                                                       "etc/lvm/lvm.conf", "usr/lib/systemd/system/a.service"))
        self.patch(provenance, "_md5sums_files", lambda pkg: [self.file(f"{pkg}.md5sums", lines.encode())])
        placed = [knownunits._placed(p) for p in ("usr/sbin/lvm", "usr/lib/x/helper", "usr/sbin/a")]     # /usr/sbin → bin en Fedora
        self.assertEqual(cv.package_programs("lvm2"), placed[:2])
        self.patch(pkgdb, "backend", lambda: "rpm")
        entry = lambda p, mode=0o100755, state=0: types.SimpleNamespace(path=p, mode=mode, state=state)  # noqa: E731
        head = types.SimpleNamespace(files=lambda: [entry("/usr/sbin/a"), entry("/usr/sbin/b", state=1),
                                                    entry("/usr/sbin/c", 0o100644), entry("/usr/sbin/d", 0o120777)])
        self.patch(rpmtrust, "_headers", lambda pkg: [head])
        self.assertEqual(cv.package_programs("x"), placed[2:])

    def test_after_an_installation_it_looks_again(self):
        a, b_ = self.file("a"), self.file("b")
        self.good = {a: True, b_: False}
        self.listed(a, b_)
        self.programs.look(0)
        self.good[b_] = True
        self.programs.again()
        self.programs.relist(1)
        self.programs.look(1)
        self.assertEqual(len(self.programs.keys()), 2)


class TheScriptsOfTheServices(Tree):
    PY, SH = "/usr/bin/python3", "/usr/sbin/agente"

    def setUp(self):
        super().setUp()
        self.patch(cg, "_with_us", lambda pid, proc: True)
        self.patch(provenance, "unit_of", lambda pid: ("/system.slice/a.service", "a.service"))
        self.patch(rawdisk, "generic", lambda p: "python" in p)
        self.said = {self.PY: True, self.SH: True}
        self.patch(tpmusers, "verdict", lambda p: self.said.get(p))
        self.main = 50
        self.line = f"{{ path={self.PY} ; argv[]={self.PY} -u {self.SH} run ; ignore_errors=no ; start_time=[n/a] ; }}"
        from arx import sdbus
        self.patch(sdbus, "show", lambda unit, props: {"MainPID": str(self.main), "ExecStart": self.line})
        self.scripts = cv.Scripts(str(self.proc))

    def test_the_main_process_and_no_other_of_that_interpreter(self):
        self.process(50, self.PY, (self.PY, "-u", self.SH, "run"), at=7)
        self.process(51, self.PY, (self.PY, "-u", self.SH, "run"), at=8)
        self.process(52, self.PY, (self.PY, "/tmp/x.py"), ppid=50)
        self.scripts.look()
        self.assertEqual(set(self.scripts.pids()), {cg.PROC.pack(50, SCRIPT, 7)})

    def test_a_unit_whose_program_is_the_script(self):
        self.line = f"{{ path={self.SH} ; argv[]={self.SH} run ; ignore_errors=no ; }}"
        self.process(50, self.PY, (self.PY, self.SH, "run"))
        self.scripts.look()
        self.assertEqual(len(self.scripts.pids()), 1)

    def test_what_is_not_that_script(self):
        for n, (argv, env, login, line) in enumerate((
                ((self.PY, "-c", self.SH), (), cg.NO_LOGIN, self.line), ((self.PY, "-m", "x", self.SH), (), cg.NO_LOGIN, self.line),
                ((self.PY, "/tmp/x", self.SH), (), cg.NO_LOGIN, self.line),
                ((self.PY, "-u", self.SH), ("PYTHONPATH=/tmp",), cg.NO_LOGIN, self.line),
                ((self.PY, "-u", self.SH), (), "1000", self.line),
                ((self.PY, "-u", self.SH), (), cg.NO_LOGIN, self.line.replace("-u", "-c")))):
            self.main, self.line = 60 + n, line
            self.process(self.main, self.PY, argv, env=env, login=login)
            self.scripts.look()
            self.assertEqual(self.scripts.pids(), {}, argv)

    def test_a_script_that_changed_and_one_not_known_yet(self):
        self.process(50, self.PY, (self.PY, "-u", self.SH))
        self.said[self.SH] = None
        self.scripts.look()
        self.assertEqual(self.scripts.pids(), {})
        self.said[self.SH] = True
        self.scripts.look()
        self.assertEqual(len(self.scripts.pids()), 1, "se pregunta otra vez")
        self.said[self.SH] = False
        self.main = 51
        self.process(51, self.PY, (self.PY, "-u", self.SH))
        self.scripts.look()
        self.assertEqual(len(self.scripts.pids()), 1)

    def test_the_pid_of_one_that_ended(self):
        self.process(50, self.PY, (self.PY, "-u", self.SH), at=7)
        self.scripts.look()
        self.process(50, self.PY, (self.PY, "/tmp/x"), at=9)
        self.assertEqual(self.scripts.pids(), {})
        self.scripts.look()
        self.assertEqual(self.scripts.seen, {(50, 9): False}, "del que acabó no queda nada")

    def test_the_programs_of_the_services(self):
        self.process(50, "/usr/sbin/smartd", ("smartd",))
        self.assertEqual(self.scripts.look(), {"/usr/sbin/smartd"})
        self.assertEqual(self.scripts.look(), set())


class TheOrder(Tree):
    def test_dpkg(self):
        d = str(self.d)
        self.file("lote/1-b.deb")
        for argv, want in ((["--status-fd", "20", "--no-triggers", "--unpack", "--auto-deconfigure", "a.deb"], ("unpack", ["a.deb"])),
                           (["-i", "a.deb"], ("install", ["a.deb"])), (["-iR", "lote"], ("install", ["lote/1-b.deb"])),
                           (["--unpack", "--recursive", "lote"], ("unpack", ["lote/1-b.deb"])),
                           (["--status-fd", "9", "--configure", "--pending"], ("configure", [])),
                           (["--force-depends", "--remove", "x"], ("other", []))):
            self.assertEqual(cv.deb_order(["dpkg", *argv], d), (want[0], [f"{d}/{p}" for p in want[1]]), argv)
        for a in ("--pre-invoke=x", "--post-invoke=x", "--root=/x", "--instdir=/x", "--admindir=/x", "--status-logger=x",
                  "--force-script-chrootless"):
            with self.assertRaises(cv.Refused, msg=a):
                cv.deb_order(["dpkg", a, "-i", "a.deb"], d)

    def test_rpm(self):
        self.assertEqual(cv.rpm_order(["dnf", "install", "-y", "./a.rpm", "nginx"], str(self.d)), [f"{self.d}/a.rpm"])
        for a in ("--nogpgcheck", "--setopt=gpgcheck=0", "--installroot=/x", "https://x/a.rpm", "--root", "-D", "-Dx y"):
            with self.assertRaises(cv.Refused, msg=a):
                cv.rpm_order(["dnf", "install", a], str(self.d))
        dnf = self.file("dnf-3")
        self.patch(cv, "RPM_SCRIPTS", (dnf,))
        for argv in (["/usr/bin/python3", dnf], ["/usr/bin/python3", "-sP", dnf]):      # el guion del gestor no es un paquete
            self.assertEqual(cv.rpm_order([*argv, "install", "-y", "./a.rpm"], str(self.d)), [f"{self.d}/a.rpm"])


class TheConfiguration(Tree):
    def test_the_lines_of_arx_are_those_of_its_package(self):
        text = (ROOT / "packaging/build-deb.sh").read_text(encoding="utf-8")
        for ln in cv.OWN_LINES:
            self.assertIn(ln, text)
        put = {m[0] for m in re.finditer(r"(?m)^\W*(?:pre|post)-invoke=.*$", text)}
        self.assertEqual(len(put), len(cv.OWN_LINES))

    def test_what_runs_something_else(self):
        conf = self.file("dpkg.cfg.d/x", b"# nada\nlog /var/log/dpkg.log\n")
        self.patch(cv, "_of_package", lambda p: False)
        cv.deb_conf((str(self.d / "dpkg.cfg.d"),))
        for ln in ("pre-invoke=/x", "post-invoke /x", "status-logger=/x", "admindir=/x", "root = /x"):
            Path(conf).write_text(ln + "\n")
            with self.assertRaises(cv.Refused, msg=ln):
                cv.deb_conf((str(self.d / "dpkg.cfg.d"),))
        self.patch(cv, "_of_package", lambda p: True)
        cv.deb_conf((str(self.d / "dpkg.cfg.d"),))

    def test_the_file_of_arx_with_its_lines_and_no_more(self):
        self.patch(cv, "_of_package", lambda p: False)
        conf = self.file("arx", "\n".join(cv.OWN_LINES).encode())
        with mock.patch.object(cv, "OWN_CONF", conf):
            cv.deb_conf((conf,))
            Path(conf).write_text("\n".join((*cv.OWN_LINES, "pre-invoke=/x")))
            with self.assertRaises(cv.Refused):
                cv.deb_conf((conf,))

    def test_what_this_installation_brings_and_the_names_dpkg_reads(self):
        d = str(self.d / "dpkg.cfg.d")
        conf = self.file("dpkg.cfg.d/x", b"pre-invoke=/x\n")
        self.file("dpkg.cfg.d/x.dpkg-new", b"pre-invoke=/x\n")
        self.patch(cv, "_of_package", lambda p: False)
        self.assertEqual(cv.deb_hooks((d,)), [conf])
        cv.deb_conf((d,), {conf: hashlib.md5(b"pre-invoke=/x\n").hexdigest()})
        with self.assertRaises(cv.Refused):
            cv.deb_conf((d,), {conf: "0" * 32})

    def test_the_origin_of_its_package_not_known_yet(self):
        conf = self.file("dpkg.cfg.d/x", b"pre-invoke=/x\n")
        self.patch(pkgdb, "backend", lambda: "dpkg")
        self.patch(pkgdb, "owners", lambda paths: dict.fromkeys(paths, "x"))
        self.patch(provenance, "conffile_intact", lambda p, pkg: True)
        for signed, unknown, want in ((True, False, None), (False, True, cv.Unknown), (False, False, cv.Refused)):
            with self.subTest(want), mock.patch.object(provenance, "signed_origin", lambda *a, **k: (signed, "")), \
                    mock.patch.object(provenance, "origin_unknown", lambda pkg: unknown):
                with self.assertRaises(want) if want else contextlib.nullcontext():
                    cv.deb_conf((os.path.dirname(conf),))

    def test_the_guardian_tells_the_origin_of_what_dpkg_runs(self):
        self.patch(pkgdb, "backend", lambda: "dpkg")
        self.patch(provenance, "available", lambda: True)
        self.patch(provenance, "signed_origin", lambda pkg, **k: (pkg != "suelto", ""))
        self.patch(tpmusers, "EXES", ())
        conf = self.file("x", b"pre-invoke=/x\n")
        self.patch(cv, "DPKG", (dpkg := self.file("dpkg"),))
        self.patch(cv, "deb_hooks", lambda: [conf])
        self.patch(tpmusers, "owner_of", {dpkg: "dpkg", conf: "suelto"}.get)
        self.assertEqual(tpmusers.origins(), {"dpkg": True, "suelto": False})

    def test_of_rpm(self):
        self.file("rpm/macros.x", b"%x 1\n")
        self.patch(cv, "_of_package", lambda p: True)
        cv.rpm_conf((str(self.d / "rpm"),))
        self.patch(cv, "_of_package", lambda p: False)
        with self.assertRaises(cv.Refused):
            cv.rpm_conf((str(self.d / "rpm"),))


class TheInstallations(Tree):
    """Un dpkg de mentira, con su cerrojo y su .deb."""

    def setUp(self):
        super().setUp()
        self.dpkg = self.file("dpkg")
        self.lock = self.file("lock", b"")
        self.deb = self.file("a_1_amd64.deb", b"paquete")
        self.signed = True
        manifest = {"package": "a", "architecture": "amd64", "version": "1", "sha256": "f" * 64, "scripts": {"postinst": "1"},
                    "md5sums": {"usr/sbin/a": "0" * 32}, "conffiles": {}}
        self.patch(cv, "DPKG", (self.dpkg,))
        self.patch(cg, "_with_us", lambda pid, proc: True)
        self.patch(tpmusers, "verdict", lambda p: self.verdicts.get(p, True))
        self.verdicts = {f"/usr/bin/{os.path.basename(self.dpkg)}": True}
        self.patch(aptchain, "deb_manifest", lambda p, *a: dict(manifest))
        self.patch(aptchain, "signed_records", lambda certs, keys: {k: [{"sha256": "f" * 64}] for k in keys} if self.signed else {})
        self.patch(aptchain, "CACHE", str(self.d / "archives"))
        self.certs = ["llave"]
        self.patch(pkgseal, "anchor_certs", lambda seal: self.certs)
        self.patch(pkgseal, "load", dict)
        self.patch(pkgseal, "spool_dir", lambda: self.d / "spool")
        self.half, self.scripts = {}, []
        self.patch(pkgseal, "read_status", lambda *a, **k: self.half)
        self.patch(pkgseal, "scripts_before_transaction", lambda *a: self.scripts)
        self.patch(cv, "deb_conf", lambda *a, **k: None)
        self.told = []
        self.i = cv.Installs(lambda action, **k: self.told.append((action, k)), str(self.proc), (self.lock,))

    def start(self, pid=70, at=500, ppid=60, holds=True, argv=None, **kw):
        kw["env"] = ("PATH=/usr/sbin:/usr/bin", *kw.get("env", ()))
        self.process(pid, self.dpkg, argv or ("dpkg", "--unpack", self.deb), ppid=ppid, at=at, **kw)
        if holds:
            self.hold(pid)
        return pid

    def hold(self, *pids):
        ino = os.stat(self.lock).st_ino
        for pid in pids:
            fd = self.proc / str(pid) / "fd" / "3"
            if not fd.is_symlink():
                fd.symlink_to(self.lock)
        (self.proc / "locks").write_text("".join(f"{n}: POSIX  ADVISORY  WRITE {pid} 00:1f:{ino} 0 EOF\n"
                                                 for n, pid in enumerate(pids, 1)))

    def end(self, pid=70):
        import shutil
        shutil.rmtree(self.proc / str(pid))
        (self.proc / "locks").write_text("")

    def keys(self):
        return set(self.i.pids())

    def test_the_manager_of_signed_packages(self):
        self.start()
        self.i.find()
        self.assertEqual(self.told, [])
        self.assertEqual(self.keys(), {cg.PROC.pack(70, MANAGER, 500)})
        self.assertEqual((list(self.i.packages), self.i.contents), (["a"], {knownunits._placed("usr/sbin/a"): "0" * 32}))

    def test_the_one_apt_starts_before_it_has_its_own_lock(self):
        self.process(60, "/usr/bin/apt-get", ("apt-get", "install", "a"), at=400)
        self.hold(60)
        self.start(holds=False)
        (self.proc / "60/task/60/children").write_text("70 ")
        self.i.find()
        self.assertEqual(self.keys(), {cg.PROC.pack(70, MANAGER, 500)}, "apt no: lanza lo que diga su configuración")

    def test_a_lock_someone_only_names(self):
        self.start(holds=False)
        (self.proc / "locks").write_text(f"1: POSIX  ADVISORY  WRITE 70 00:1f:{os.stat(self.lock).st_ino} 0 EOF\n")
        self.i.find()
        self.assertEqual(self.keys(), set(), "con el mismo inodo en otro disco")

    def test_what_is_not_let_through(self):
        def unsigned():
            self.signed = False

        def script():
            self.scripts = [{"target": "b.postinst"}]

        def program():
            self.verdicts[self.dpkg] = False

        def half():
            self.half = {"b:amd64": {"name": "b", "arch": "amd64", "version": "2", "conffiles": {}, "state": "unpacked"}}
        for n, (do, kw) in enumerate(((unsigned, {}), (script, {}), (program, {}), (lambda: None, {"uid": 1000}),
                                      (lambda: None, {"env": ("LD_PRELOAD=/x",)}), (half, {"argv": ("dpkg", "--configure", "-a")}))):
            with self.subTest(n):
                self.signed, self.half, self.scripts = True, {}, []
                self.verdicts.pop(self.dpkg, None)
                self.i.files = cv.Files()
                do()
                self.start(80 + n, **kw)
                self.i.find()
                self.assertEqual(self.keys(), set())
                self.assertTrue(self.i.refused(80 + n))
                self.assertTrue(self.told[-1][1]["refused"])

    def test_what_cannot_be_checked_yet(self):
        """Ni se deja pasar entero ni se niega: se vuelve a mirar, y si acaba sin saberse, se dice una vez."""
        self.certs = []
        asked = []
        self.patch(tpmusers, "verdict", lambda p: asked.append(p) or True)
        self.start()
        for _ in range(3):
            self.i.find()
        self.assertEqual((self.keys(), self.i.refused(70), self.told), (set(), False, []))
        self.assertEqual((len(asked), list(self.i.later)), (2, [(70, 500)]), "no en cada vuelta")
        self.certs = ["llave"]
        self.i.later[70, 500] = (0.0, *self.i.later[70, 500][1:])
        self.i.find()
        self.assertEqual(self.keys(), {cg.PROC.pack(70, MANAGER, 500)}, "lo de antes no quedó por no firmado")
        self.end()
        self.i.look(1)
        self.assertEqual((self.told, self.i.later), ([], {}))
        self.i.files, self.certs = cv.Files(), []
        for pid in (71, 72):
            self.start(pid)
            self.i.find()
            self.end(pid)
            self.i.look(2)
        self.assertEqual([k["refused"] for _a, k in self.told], ["not checked: no repository keys yet"])
        self.i.find()
        self.i.look(3)
        self.assertEqual((self.i.later, self.i.unsure), ({}, set()))

    def test_a_child_that_already_runs_something_else_is_not_a_manager(self):
        """Entre que se le reconoce y se le mira, el hijo del gestor ya ejecuta el guion: ni se apunta ni se dice."""
        kinds = iter([("deb", "dpkg")])
        self.start()
        with mock.patch.object(self.i, "kind", lambda pid: next(kinds, None)), \
                mock.patch.object(self.i, "check", side_effect=cv.Unknown("/usr/bin/dash")):
            self.i.find()
        self.end()
        self.i.look(1)
        self.assertEqual((self.i.later, self.i.now, self.told), ({}, {}, []))

    def test_the_wait_grows_with_what_it_cost(self):
        for spent, wait in ((0.0, cv.TICK_S), (2.0, 38.0)):
            with mock.patch.object(time, "monotonic", lambda: 100.0):
                self.assertEqual(cv.again(100.0 - spent), 100.0 + wait)

    def test_the_contents_of_a_package_are_not_unpacked(self):
        asked = []
        self.patch(aptchain, "deb_manifest", lambda p, need_conffiles=True: asked.append(need_conffiles))
        cv.Files().debs([self.deb])
        self.assertEqual(asked, [False])

    def test_another_program_with_the_lock(self):
        self.process(70, self.file("otro"), ("dpkg", "-i", self.deb))
        self.hold(70)
        self.i.find()
        self.assertEqual((self.keys(), self.i.now), (set(), {}))

    def test_configuring_what_it_unpacked(self):
        self.start()
        self.i.find()
        self.end()
        os.unlink(self.deb)
        self.half = {"a:amd64": {"name": "a", "arch": "amd64", "version": "1", "conffiles": {}, "state": "unpacked"}}
        self.patch(pkgscripts, "present", lambda d: {})
        there = {"postinst": "1"}
        self.patch(pkgscripts, "installed", lambda name, arch, here: there)
        self.start(71, argv=("dpkg", "--configure", "-a"))
        self.i.look(1)
        self.i.find()
        self.assertEqual(self.keys(), {cg.PROC.pack(71, MANAGER, 500)}, "apt ya borró el .deb")
        there = {"postinst": "2"}
        self.start(72, argv=("dpkg", "--configure", "-a"))
        self.i.find()
        self.assertTrue(self.i.refused(72))

    def test_a_package_that_changes_while_it_is_installed(self):
        self.start()
        self.i.find()
        self.file("a_1_amd64.deb", b"otro paquete")
        self.i.look(1)
        self.assertEqual(self.keys(), set())

    def test_the_pid_of_one_that_ended(self):
        self.start()
        self.i.find()
        (self.proc / "70/stat").unlink()
        self.process(70, at=900)
        self.i.look(1)
        self.assertEqual(self.keys(), set())

    def test_a_gate_that_restarts_in_the_middle(self):
        self.start()
        self.start(71, at=5)
        self.i.adopt([cg.PROC.pack(70, MANAGER, 500), cg.PROC.pack(71, MANAGER, 6), cg.PROC.pack(72, MANAGER, 1),
                      cg.PROC.pack(71, SCRIPT, 5)])
        self.assertEqual(self.keys(), {cg.PROC.pack(70, MANAGER, 500)})
        self.scripts = [{"target": "a.postinst"}]           # a mitad, ya no cuadra
        self.hold(70)
        self.i.find()
        self.i.look(1)
        self.assertEqual(self.keys(), {cg.PROC.pack(70, MANAGER, 500)})
        self.end()
        self.i.look(2)
        self.assertEqual(self.keys(), set())

    def test_one_report_for_each_installation(self):
        self.start()
        self.i.find()
        self.process(75, ppid=70, at=510)
        self.patch(rawdisk, "generic", lambda p: "python" in p)
        for code, exe in ((cg.DISK, "/usr/sbin/grub-probe"), (cg.DISK, "/usr/sbin/grub-probe"), (cg.MODULE, "/usr/bin/kmod"),
                          (cg.DISK, "/usr/bin/python3")):
            self.i.count({"sender": 75, "target": code | cg.WIDE | cg.IN_TX, "exe": exe})
        steps = [k for a, k in self.told if a == "self_host_step"]
        self.assertEqual([(s["manager"], s["code"], s["exe"], s["checked"]) for s in steps],
                         [("dpkg", "disk", "/usr/sbin/grub-probe", True), ("dpkg", "module", "/usr/bin/kmod", True),
                          ("dpkg", "disk", "/usr/bin/python3", False)])
        self.i.look(1)
        self.end()
        self.i.find()
        self.i.look(1.2)
        self.i.look(1.5)
        self.start(80, at=600)              # apt llama a dpkg varias veces en la misma instalación
        self.i.find()
        self.i.look(2)
        self.assertNotIn("self_host_tx", [a for a, _k in self.told])
        self.end(80)
        for now in (2, 3, 2 + cv.REST_S, 9, 20):
            self.i.look(now) if now != 2 else (self.i.find(), self.i.look(now))
        done = [k for a, k in self.told if a == "self_host_tx"]
        self.assertEqual(len(done), 1)
        self.assertEqual((done[0]["manager"], done[0]["packages"], len(done[0]["done"])), ("dpkg", ["a"], 3))
        f = cg.installed_finding(done[0])
        self.assertEqual(f["sev"], "med")
        self.assertIn("/usr/bin/python3", f["why"])
        self.assertEqual(cg.installed_finding({**done[0], "done": done[0]["done"][:2]})["sev"], "info")

    def test_an_installation_that_asked_for_nothing_says_nothing(self):
        self.start()
        self.i.find()
        self.end()
        self.i.find()
        for now in (1, 9):
            self.i.look(now)
        self.assertEqual([a for a, _k in self.told], [])


class WhatAnInstallationChanges(Tree):
    def setUp(self):
        super().setUp()
        self.patch(cg, "file_ids", lambda ps: {p: b"%d" % os.stat(p).st_ino for p in ps if os.path.exists(p)})
        self.path = self.file("usr/sbin/lvm")
        import hashlib
        self.md5 = hashlib.md5(b"\x7fELF dos", usedforsecurity=False).hexdigest()
        self.c = cv.Carried()

    def look(self, now=0, live=True):
        self.c.look(now, {self.path: 1 << cg.DISK}, {self.path: self.md5}, live)
        return self.c.keys()

    def test_the_new_file_has_it_before_and_after_it_gets_its_name(self):
        self.assertEqual(self.look(), {})
        for name in (".dpkg-new", ";6512bd43"):
            with self.subTest(name):
                self.c = cv.Carried()
                self.file("usr/sbin/lvm")
                new = self.file("usr/sbin/lvm" + name, b"\x7fELF dos")
                key = b"%d" % os.stat(new).st_ino
                self.assertEqual(self.look(), {key: 1 << cg.DISK})
                os.replace(new, self.path)
                self.assertEqual(self.look(1), {key: 1 << cg.DISK})
                self.assertEqual(self.look(2, live=False), {key: 1 << cg.DISK})

    def test_what_is_not_what_the_package_brings(self):
        self.file("usr/sbin/lvm.dpkg-new", b"\x7fELF tres")
        self.assertEqual(self.look(), {})

    def test_it_loses_it_when_it_changes_again(self):
        self.file("usr/sbin/lvm", b"\x7fELF dos")
        self.assertEqual(len(self.look()), 1)
        self.file("usr/sbin/lvm", b"\x7fELF cuatro")
        self.assertEqual(self.look(1, live=False), {})

    def test_it_ends(self):
        self.file("usr/sbin/lvm", b"\x7fELF dos")
        self.look()
        self.assertEqual(self.look(cv.CARRY_S + 1, live=False), {})


class TheFirstTurns(Tree):
    """Tras un arranque los mapas están vacíos y los servicios empiezan enseguida: primero, la lista de los paquetes."""

    def setUp(self):
        super().setUp()
        self.core = cg.CoreGuard()
        self.core.base = {"week": 0, "services": [], "modules": []}
        self.core.sec = object()
        self.core.have = {"coreok": {b"viejo": struct.pack("<I", cg.VOUCHED | 2)}, "corepid": {}, "swaps": {}, "core": {}}
        self.patch(tpmusers, "verdict", lambda p: True)
        self.patch(cg, "file_ids", lambda ps: {p: os.path.basename(p).encode() for p in ps if os.path.exists(p)})
        self.order = []
        keeper = types.SimpleNamespace(_event=lambda *a, **k: None, _core_window=lambda: self.order.append(
            sorted(k.decode() for k in self.core.vouched)))
        self.v = cv.Vouch(keeper, self.core, str(self.proc))
        self.addCleanup(self.v.wake.close)
        self.v.installs.locks = ()
        self.files = [self.file("a"), self.file("b")]
        self.patch(self.v.programs, "paths", lambda: [*self.files, *sorted(self.v.programs.running)])
        self.running = set()
        self.patch(self.v.scripts, "look", lambda: self.order.append("procesos") or set(self.running))
        self.assertGreater(self.core.left(), 0)

    def test_the_list_goes_before_the_processes(self):
        self.running = {self.file("c")}
        self.assertEqual(self.v.step(0), cv.TICK_S)             # queda mirar los procesos: no duerme lo de reposo
        self.assertEqual(self.order, [["a", "b", "viejo"]])
        self.v.step(cv.TICK_S)
        self.assertEqual(self.order[1:], ["procesos", ["a", "b", "c"]])     # lo heredado, hasta mirar también los de ellos
        self.assertEqual(self.v.step(2 * cv.TICK_S), cv.IDLE_S)

    def test_a_long_list_has_no_pauses_and_each_turn_gives_what_it_has(self):
        self.patch(cv, "FIRST_S", 0.05)
        do = self.v.programs.check
        self.patch(self.v.programs, "check", lambda p, now: (time.sleep(0.06), do(p, now))[1])
        self.assertEqual(self.v.step(0), cv.FAST_S)
        self.assertEqual(self.order, [["a", "viejo"]])
        self.assertEqual(self.v.step(cv.FAST_S), cv.TICK_S)
        self.assertEqual(self.order[1:], [["a", "b", "viejo"]])

    def test_afterwards_each_turn_spends_little(self):
        self.v.step(0)
        self.patch(cv, "SPEND_S", -1)
        self.v.programs.todo = ["x"]
        self.v.programs.look(1)
        self.assertEqual(self.v.programs.todo, ["x"])

    def test_without_an_answer_from_the_packages_it_does_not_spin(self):
        self.patch(self.v.programs, "paths", mock.Mock(side_effect=pkgdb.NoAnswer("dpkg")))
        self.assertEqual(self.v.step(0), cv.TICK_S)
        self.assertEqual(self.v.step(cv.TICK_S), cv.TICK_S)
        self.assertIn("procesos", self.order)


class TheThread(Tree):
    def setUp(self):
        super().setUp()
        self.core = cg.CoreGuard()
        self.core.base = {"week": 0, "services": [], "modules": []}
        self.core.sec = object()
        self.core.have = {"coreok": {b"viejo": struct.pack("<I", cg.VOUCHED | 2), b"otro": struct.pack("<I", 2)}, "corepid": {},
                          "swaps": {}, "core": {}}
        self.applied = []
        self.keeper = types.SimpleNamespace(_event=lambda *a, **k: None, _core_window=lambda: self.applied.append(
            (dict(self.core.vouched), dict(self.core.pids))))
        self.v = cv.Vouch(self.keeper, self.core, str(self.proc))
        self.addCleanup(self.v.wake.close)
        self.v.installs.locks = ()
        self.v.programs.relist = self.v.programs.look = lambda *a: None
        self.v.programs.listed = 0
        self.v.scripts.look = set

    def test_a_manager_that_tells_waits_until_it_is_looked_at(self):
        dpkg = self.file("dpkg")
        self.patch(cv, "DPKG", (dpkg,))
        self.process(70, dpkg, ("dpkg", "--configure", "-a"), at=500)
        self.process(80, self.file("sh"), ("sh",), ppid=70, at=510)
        self.process(90, self.file("arx"), ("arx",), ppid=80, at=520)
        self.assertFalse(self.v.meet(90, 5))                    # sin mapas, no espera
        self.v.step(0)
        self.patch(self.v.installs, "check", lambda *a: None)
        got = []
        t = threading.Thread(target=lambda: got.append(self.v.meet(90, 20)))
        t.start()
        for _ in range(400):
            if self.v.installs.asked:
                break
            time.sleep(0.01)
        self.assertEqual((self.v.installs.asked, got), ({(70, 500)}, []))
        self.v.step(1)
        t.join(20)
        self.assertEqual((got, list(self.v.installs.now)), ([True], [(70, 500)]))
        self.assertIn(cg.PROC.pack(70, cg.MANAGER, 500), self.v.installs.pids())
        self.assertTrue(self.v.meet(80, 0))
        shutil.rmtree(self.proc / "70")
        self.v.step(2)
        self.assertEqual((self.v.installs.asked, self.v.meet(90, 0)), (set(), False))

    def test_only_a_manager_of_root_is_waited_for(self):
        dpkg = self.file("dpkg")
        self.patch(cv, "DPKG", (dpkg,))
        self.process(70, dpkg, ("dpkg", "-l"), at=500, uid=1000)
        self.process(80, self.file("sh"), ("sh",), ppid=70)
        self.process(81, self.file("sh"), ("sh",), ppid=1)
        self.v.step(0)
        self.assertEqual(([self.v.meet(80, 5), self.v.meet(81, 5)], self.v.installs.asked), ([False, False], set()))

    def test_nothing_until_the_maps_are_there(self):
        self.core.sec = None
        self.assertEqual(self.v.step(0), cv.IDLE_S)
        self.assertEqual(self.applied, [])

    def test_it_looks_often_only_with_something_in_hand(self):
        self.v.have, self.v.programs.done = None, True
        self.assertEqual(self.v.step(10), cv.IDLE_S)
        self.v.soon = 21
        self.assertEqual([self.v.step(20), self.v.step(22)], [cv.FAST_S, cv.IDLE_S])
        for what, name, value in ((self.v.installs, "manager", ("dpkg", 9)), (self.v.installs, "adopted", {(9, 9)}),
                                  (self.v, "during", {"/x": 1}), (self.v.programs, "todo", ["/x"]), (self.v.programs, "done", False)):
            with self.subTest(name), mock.patch.object(what, name, value):
                self.assertTrue(self.v.pending())
        self.assertFalse(self.v.pending())

    def test_what_it_watches_is_what_it_checked(self):
        w = self.v.wake = mock.Mock()
        self.v.programs.known = {"/a": [(1, 2, 3), True, 0, b"k"], "/b": [(1, 4, 3), False, 0, b"k"], "/c": [None, None, 0, None]}
        self.v.step(0)
        w.watch.assert_called_once_with({"/a": (1, 2)})

    def test_what_the_maps_had_stays_until_everything_was_looked_at(self):
        self.v.step(0)
        self.assertEqual(self.core.vouched, {b"viejo": cg.VOUCHED})
        self.v.programs.done = True
        self.v.step(1)
        self.assertEqual(self.core.vouched, {})
        n = len(self.applied)
        self.v.step(2)
        self.assertEqual(len(self.applied), n, "sin cambios no escribe")

    def test_the_end_of_the_week(self):
        self.v.programs.known = {"/a": [None, True, 0, b"a"]}
        self.v.programs.done = True
        self.process(50, at=7)
        self.v.scripts.seen = {(50, 7): True}
        self.v.step(0)
        self.assertEqual(self.core.vouched, {b"a": cg.VOUCHED})
        self.assertEqual(self.core.pids, {cg.PROC.pack(50, SCRIPT, 7): cv.ONE})
        self.core.ran = rawdisk.WEEK_S
        self.v.step(1)
        self.assertEqual((self.core.vouched, self.core.pids), ({}, {}))

    def test_what_an_installation_put_keeps_only_what_the_owner_accepted(self):
        self.v.programs.done = True
        self.v.carried.now = {b"a": ["/a", "/a", None, cg.VOUCHED | 2, 0, ""], b"b": ["/b", "/b", None, cg.VOUCHED, 0, ""]}
        self.v.carried.look = lambda *a: None
        self.v.step(0)
        self.assertEqual(self.core.carried, {b"a": cg.VOUCHED | 2, b"b": cg.VOUCHED})
        self.core.ran = rawdisk.WEEK_S
        self.v.step(1)
        self.assertEqual(self.core.carried, {b"a": 2})

    def test_it_looks_more_often_while_someone_installs(self):
        lock = self.file("lock", b"")
        self.process(60)
        (self.proc / "60/fd/3").symlink_to(lock)
        (self.proc / "locks").write_text(f"1: POSIX  ADVISORY  WRITE 60 00:1f:{os.stat(lock).st_ino} 0 EOF\n")
        self.v.installs.locks = (lock,)
        self.patch(self.v.installs, "warm", lambda: None)
        self.assertEqual(self.v.step(0), cv.FAST_S)

    def test_a_denied_service_of_a_checked_package_is_in_the_next_time(self):
        self.core.flags = lambda: {cg.SWAP: cg.OTHERS | cg.VOUCH}
        self.patch(rawdisk, "usual", lambda p: True)
        a = {"sender": 9, "target": cg.SWAP, "session": False, "exe": "/usr/sbin/x"}
        self.assertIsNone(self.v.told(a, False))
        self.assertTrue(a["checked"])
        self.assertEqual(self.v.programs.extra, {"/usr/sbin/x"})
        self.assertIn("swap /usr/sbin/x", self.core.new["services"])
        for odd in ({"session": True}, {"box": "c"}):
            a = {"sender": 9, "target": cg.SWAP, "session": False, "exe": "/usr/sbin/y", **odd}
            self.v.told(a, False)
            self.assertNotIn("checked", a)
        self.assertEqual(len(self.v.programs.extra), 1)

    def test_an_error_does_not_end_it(self):
        stop, waits = threading.Event(), []
        self.v.step = mock.Mock(side_effect=ValueError)
        self.v.wake.wait = lambda s: (waits.append(s), len(waits) > 2 and stop.set())
        self.v.run(stop)
        self.assertEqual(waits, [cv.TICK_S] * 3)

    def test_nor_does_one_while_it_waits(self):
        stop, rounds = threading.Event(), []
        self.v.step = lambda _now: (rounds.append(1), len(rounds) > 2 and stop.set(), 0.0)[2]
        self.v.wake.wait = mock.Mock(side_effect=OSError)
        with mock.patch.object(cv, "TICK_S", 0.01):
            self.v.run(stop)
        self.assertEqual(len(rounds), 3)


class FakeInotify:
    def __init__(self):
        self.fd, self.other = os.pipe()
        os.set_blocking(self.fd, False)
        self.on, self.off, self.last = {}, [], 0

    def inotify_init1(self, _flags):
        return self.fd

    def inotify_add_watch(self, _fd, path, mask):
        if path.endswith(b"no"):
            return -1
        self.last += 1
        self.on[os.fsdecode(path)] = mask
        return self.last

    def inotify_rm_watch(self, _fd, wd):
        self.off.append(wd)


class WhatWakesIt(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.dir = Path(d.name)
        self.lock, self.exe = self.dir / "var/lock", self.dir / "exe"
        self.lock.parent.mkdir()
        for p in (self.lock, self.exe):
            p.write_text("x")
        self.w = cv.Wake((str(self.lock),))
        self.addCleanup(self.w.close)

    def fake(self):
        libc = FakeInotify()
        self.addCleanup(os.close, libc.other)
        p = mock.patch.object(events, "_libc", lambda: libc)
        p.start()
        self.addCleanup(p.stop)
        return libc

    def files(self, *paths):
        return {str(p): cv._ident(str(p)) for p in paths}

    def test_the_locks_and_the_checked_files_each_once(self):
        libc = self.fake()
        self.w.watch(self.files(self.exe))
        self.assertEqual(set(libc.on), {str(self.lock), str(self.exe)})
        self.assertEqual(libc.on[str(self.lock)], events.IN_OPEN)
        self.assertTrue(libc.on[str(self.exe)] & events.IN_MODIFY)
        self.assertFalse(self.w.deaf)
        self.w.watch(self.files(self.exe))
        self.assertEqual((libc.last, libc.off), (2, []))
        wd = self.w.marks[str(self.exe)][1]
        (self.dir / "new").write_text("y")
        os.replace(self.dir / "new", self.exe)              # otro inodo en la misma ruta
        self.w.watch(self.files(self.exe))
        self.assertEqual((libc.last, libc.off), (3, [wd]))
        self.w.watch({})
        self.assertEqual((set(self.w.marks), libc.off), ({str(self.lock)}, [wd, 3]))

    def test_without_the_lock_its_folder(self):
        libc = self.fake()
        self.lock.unlink()
        self.w.watch({})
        self.assertEqual(set(libc.on), {str(self.lock.parent)})
        self.lock.write_text("")
        self.w.watch({})
        self.assertEqual(set(self.w.marks), {str(self.lock)})

    def test_it_sleeps_until_something_happens(self):
        libc = self.fake()
        self.w.watch({})
        self.assertFalse(self.w.wait(cv.TICK_S + 0.01))
        for wake in (lambda: os.write(libc.other, b"e" * 32), self.w.call):
            wake()
            t0 = time.monotonic()
            self.assertTrue(self.w.wait(30))
            self.assertLess(time.monotonic() - t0, 10)
            self.assertFalse(self.w.wait(cv.TICK_S + 0.01), "un aviso se atiende una vez")

    def test_a_call_ends_the_short_waits_too(self):
        self.fake()
        self.w.watch({})
        for deaf in (False, True):
            with self.subTest(deaf=deaf), mock.patch.object(cv, "TICK_S", 30):
                self.w.deaf = deaf
                self.w.call()
                t0 = time.monotonic()
                self.assertFalse(self.w.wait(30), "no es un aviso de los ficheros")
                self.assertLess(time.monotonic() - t0, 10)

    def test_without_its_pipe_it_only_sleeps(self):
        with mock.patch.object(time, "sleep") as sleep:
            self.assertFalse(self.w.wait(cv.IDLE_S))
        sleep.assert_called_once_with(cv.TICK_S)

    def test_what_cannot_be_watched_is_looked_at_often(self):
        self.fake()
        (self.dir / "no").write_text("")
        self.w.watch(self.files(self.dir / "no"))
        self.assertTrue(self.w.deaf)
        with mock.patch.object(cv.select, "select", return_value=([], [], [])) as wait:
            self.assertFalse(self.w.wait(cv.IDLE_S))
        wait.assert_called_once_with([self.w.ends[0]], [], [], cv.TICK_S)
        self.w.watch({})
        self.assertFalse(self.w.deaf)

    @unittest.skipUnless(sys.platform == "linux", "inotify")
    def test_on_a_real_system(self):
        for touch in (lambda: self.lock.read_text(), lambda: self.exe.write_text("z"), lambda: self.exe.chmod(0o700)):
            self.w.watch(self.files(self.exe))
            self.assertFalse(self.w.deaf)
            touch()
            self.assertTrue(self.w.wait(30))
            self.assertFalse(self.w.wait(cv.TICK_S + 0.01))


class ASignedRpm(unittest.TestCase):
    def test_before_there_are_keys(self):
        with tempfile.NamedTemporaryFile(suffix=".rpm") as f:
            files = cv.Files()
            with mock.patch.object(rpmtrust, "repo_certs", lambda: []), self.assertRaises(cv.Unknown):
                files.rpms([f.name])
            self.assertEqual(files.seen, {})
            with mock.patch.object(rpmtrust, "repo_certs", lambda: ["llave"]):
                files.rpms([f.name])
            with self.assertRaises(cv.Refused):
                files.get(f.name)

    def test_a_file_that_is_not_one(self):
        with tempfile.NamedTemporaryFile(suffix=".rpm") as f:
            f.write(b"nada")
            f.flush()
            self.assertIsNone(rpmtrust.file_verified(f.name, []))
        self.assertIsNone(rpmtrust.file_verified("/no/hay.rpm", []))


if __name__ == "__main__":
    unittest.main()
