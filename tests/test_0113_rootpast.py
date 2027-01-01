"""0.1.3: rootpast (lo que ya corría como root al instalar) e imaplan (la propuesta del registro de IMA)."""
import os

os.environ["ARX_LANG"] = "es"

import contextlib  # noqa: E402
import errno  # noqa: E402
import io  # noqa: E402
import shutil  # noqa: E402
import signal  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from pathlib import Path  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from arx import config  # noqa: E402
from arx.modules import baseline, bootlock, imapast, imaplan, kshield, proposals, response, rootpast  # noqa: E402
import test_0112_cupos as cupos  # noqa: E402

GONE = rootpast._gone


class Home(unittest.TestCase):
    """Configuración y estado propios."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        env = {"ARX_CONFIG_DIR": self.dir + "/etc", "ARX_STATE_DIR": self.dir + "/state", "ARX_LANG": "es"}
        for d in ("etc", "state"):
            os.makedirs(f"{self.dir}/{d}", exist_ok=True)
        p = mock.patch.dict(os.environ, env)
        p.start()
        self.addCleanup(p.stop)
        rootpast._found.clear()
        self.patch(rootpast, "_gone", lambda e: False)   # aquí los programas son nombres, no ficheros

    def patch(self, target, name, value):
        p = mock.patch.object(target, name, value)
        p.start()
        self.addCleanup(p.stop)
        return value

    @staticmethod
    def out(fn, *a, **kw) -> str:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            fn(*a, **kw)
        return buf.getvalue()


def item(name, state="unpackaged", exe=None, **kw):
    return {"name": name, "state": state, "exe": exe or name, "pids": [7], "since": 1000.0, "unit": "x.service",
            "sha256": None, "package": None, "chain": ["systemd"], **kw}


class ItsUnit(Home):
    def test_a_unit_made_from_an_init_script_is_of_the_package_of_its_script(self):
        from arx.modules import procid, provenance
        frag, script, of = "/run/systemd/generator.late/x.service", "/etc/init.d/x", {"/etc/init.d/x": "x"}
        drops: list[str] = []
        self.patch(procid, "package_state", lambda p: "unowned")
        for name, fn in (("_unit_files", lambda unit: (frag, drops)), ("init_script", lambda f: script if f == frag else None),
                         ("package_of", of.get), ("intact", lambda p, pkg: None), ("conffile_intact", lambda p, pkg: same),
                         ("_risky_dropins", lambda d: d)):
            self.patch(provenance, name, fn)
        for same, good in ((True, True), (False, False), (None, False)):
            self.assertIs(rootpast._packaged_unit("x.service"), good, same)
        same = True
        drops.append("/etc/systemd/system/x.service.d/otro.conf")
        self.assertIs(rootpast._packaged_unit("x.service"), False)
        drops.clear()
        of.clear()
        self.assertIs(rootpast._packaged_unit("x.service"), False)


class TheState(unittest.TestCase):
    """Qué se dice del ejecutable de un proceso."""

    def state(self, late=False, **f):
        return rootpast._state({"exe": "/opt/no/existe", "state": "unpackaged", "package": None, "package_copy": None,
                                "deleted": False, **f}, late)

    def test_the_copy_of_its_package_is_explained(self):
        self.assertEqual(self.state(package="dash", package_copy=True, state="unmeasured"), "")

    def test_a_program_of_nobody(self):
        self.assertEqual(self.state(), "unpackaged")
        self.assertEqual(self.state(exe="/var/tmp/x"), "writable")
        self.assertEqual(self.state(exe="/memfd:x"), "memory")
        self.assertEqual(self.state(deleted=True), "deleted")
        self.assertEqual(self.state(exe="/bin/sh", deleted=True), "changed")

    def test_not_the_copy_of_its_package(self):
        self.assertEqual(self.state(package="dash", package_copy=False, state="not_package_copy"), "modified")
        self.assertEqual(self.state(package="dash", package_copy=False, state="before_policy"), "modified")

    def test_unmeasured_says_nothing_if_the_policy_came_late(self):
        self.assertEqual(self.state(state="unmeasured"), "unmeasured")
        self.assertEqual(self.state(state="unmeasured", late=True), "unpackaged")
        self.assertIsNone(self.state(state="unmeasured", late=True, package="dash"))
        self.assertEqual(self.state(state="before_policy"), "unpackaged")
        self.assertIsNone(self.state(state="before_policy", package="dash"))

    def test_without_an_answer_nobody_is_accused(self):
        self.assertIsNone(self.state(state="unproven", package="dash"))
        self.assertIsNone(self.state(package=False))


class TheProgram(Home):
    """Un intérprete cuenta por lo que ejecuta."""

    def prog(self, exe, *argv, cwd=None):
        from arx.modules import provenance
        with mock.patch.object(provenance, "_argv", lambda pid: [exe, *argv]), \
                mock.patch.object(os, "readlink", lambda p: cwd or "/"):
            return rootpast.program_of(1, exe)

    def test_scripts(self):
        s = os.path.abspath(__file__)
        self.assertEqual(self.prog("/usr/bin/python3.12", "-u", "-W", "ignore", s, "--port", "1"), ("file", s))
        self.assertEqual(self.prog("/usr/bin/bash", os.path.basename(s), cwd=os.path.dirname(s)), ("file", s))

    def test_code_in_the_command_line(self):
        for exe, *argv in (("/usr/bin/python3", "-Ic", "import x"), ("/usr/bin/python3", "-m", "http.server"),
                           ("/usr/bin/perl", "-e", "1"), ("/usr/bin/node", "--eval=1"), ("/usr/bin/python3",)):
            self.assertEqual(self.prog(exe, *argv), ("inline", None), argv)

    def test_a_session_or_another_program_is_not_a_script(self):
        self.assertIsNone(self.prog("/usr/bin/bash"))
        self.assertIsNone(self.prog("/usr/bin/bash", "-c", "true"))
        self.assertIsNone(self.prog("/usr/sbin/php-fpm8.3", "--nodaemonize"))
        self.assertIsNone(self.prog("/usr/sbin/sshd", "-D"))

    def test_what_cannot_be_told(self):
        self.assertEqual(self.prog("/usr/bin/python3", "/no/existe.py"), ("unknown", None))
        self.assertEqual(self.prog("/usr/bin/java", "-Xmx1g"), ("unknown", None))

    def test_the_name_of_inline_code_does_not_show_it(self):
        from arx.modules import provenance
        with mock.patch.object(provenance, "_argv", lambda pid: ["python3", "-c", "token=abc"]):
            name = rootpast._inline_name(1, "/usr/bin/python3")
        self.assertRegex(name, r"^/usr/bin/python3 \[[0-9a-f]{8}\]$")


class TheSnap(unittest.TestCase):
    """Un snap se explica por lo que firma la tienda (`snapwrote`, con sus pruebas aparte)."""

    def test_signed_or_not(self):
        from arx.modules import snapwrote
        for said, want in ((mock.sentinel.seller, "lxd"), (False, None), (None, None)):
            for site in ("/snap", "/var/lib/snapd/snap"):             # la otra, en Fedora y EL
                with mock.patch.object(snapwrote, "program", lambda path, said=said: said):
                    self.assertEqual(rootpast.snap_copy(f"{site}/lxd/7/bin/lxd"), want)
        self.assertIsNone(rootpast.snap_copy("/opt/lxd/bin/lxd"))

    def test_each_program_is_asked_once_per_pass(self):
        from arx.modules import snapwrote
        memo: dict = {}
        with mock.patch.object(snapwrote, "program", return_value=False) as asked:
            for _ in range(3):
                rootpast.snap_copy("/snap/lxd/7/bin/lxd", memo)
        self.assertEqual(asked.call_count, 1)


class ThePass(Home):
    """La pasada entera sobre procesos fingidos."""

    def world(self, procs: dict, programs=None, states=None, units=None, packaged=(), risen=()):
        """procs: {pid: hechos}; programs: {pid: ("file", ruta)...}; states: {ruta: estado del paquete}."""
        from arx.modules import kshield, pkgdb, procid
        facts = {pid: {"pid": pid, "exe": "/usr/bin/x", "state": "unpackaged", "package": None, "package_copy": None,
                       "deleted": False, **f} for pid, f in procs.items()}
        self.patch(rootpast, "_roots", lambda: {pid: ([0] * 4, 1) for pid in procs})
        self.patch(rootpast, "_ancestors", lambda pid: {99})
        self.patch(rootpast, "program_of", lambda pid, exe: (programs or {}).get(pid))
        self.patch(rootpast, "_unit", lambda pid: (units or {}).get(pid))
        self.patch(rootpast, "_packaged_unit", lambda u: u in packaged)
        self.patch(imapast, "consult", lambda *a, **k: None)
        self.patch(imapast, "rules", lambda *a, **k: (None, "none"))
        self.patch(imapast, "explain", lambda pid, *a, **k: {"pid": pid, "verdict": "", "chain": [facts[pid], {"exe": "/sbin/init"}]})
        self.patch(pkgdb, "owners", lambda paths: {})
        self.patch(procid, "started_at", lambda pid: 1000.0 + pid)
        self.patch(procid, "package_state", lambda p: (states or {}).get(p))
        self.patch(kshield, "unexplained_root", lambda *a, **k: list(risen))
        real = os.readlink
        self.patch(os, "readlink", lambda p, *a, **k: facts[int(str(p).split("/")[2])]["exe"]
                   if str(p).startswith("/proc/") and str(p).endswith("/exe") else real(p, *a, **k))
        return rootpast.look()

    def test_one_line_per_program(self):
        got = self.world({5: {"exe": "/opt/agent/bin/a"}, 6: {"exe": "/opt/agent/bin/a"},
                          7: {"exe": "/usr/sbin/sshd", "package": "openssh", "package_copy": True}})
        self.assertEqual([(e["name"], e["state"], e["pids"], e["since"]) for e in got["items"]],
                         [("/opt/agent/bin/a", "unpackaged", [5, 6], 1005.0)])
        self.assertEqual((got["seen"], got["unproven"], got["ima"]), (3, 0, None))

    def test_the_script_counts_and_not_its_interpreter(self):
        py = {"exe": "/usr/bin/python3.12", "package": "python3", "package_copy": True}
        got = self.world({5: py, 6: py, 7: py, 8: py, 99: py},
                         programs={5: ("file", "/opt/a.py"), 6: ("file", "/usr/share/b.py"), 7: ("inline", None),
                                   8: ("inline", None), 99: ("file", "/root/install.py")},
                         states={"/opt/a.py": "foreign", "/usr/share/b.py": "intact", "/root/install.py": "foreign"},
                         units={7: "own.service", 8: "pkg.service"}, packaged=("pkg.service",))
        self.assertEqual([(e["name"].split(" ")[0], e["state"]) for e in got["items"]],
                         [("/opt/a.py", "unpackaged"), ("/usr/bin/python3.12", "inline")])

    def test_the_script_of_the_package_being_configured(self):
        from arx.modules import kguard
        sh = {"exe": "/usr/bin/dash", "package": "dash", "package_copy": True}
        deb, rpm = "/var/lib/dpkg/info/arx.postinst", "/var/tmp/rpm-tmp.a1B2c3"
        self.patch(kguard, "package_transaction", lambda pid, *a, **k: pid in (5, 6, 9))
        got = self.world({5: sh, 6: sh, 7: sh, 8: sh, 9: sh},
                         programs={5: ("file", deb), 6: ("file", rpm), 7: ("file", deb), 8: ("file", rpm),
                                   9: ("file", "/opt/a.sh")},
                         states={deb: "foreign", rpm: "foreign", "/opt/a.sh": "foreign"})
        self.assertEqual(sorted((e["name"], tuple(e["pids"])) for e in got["items"]),
                         [("/opt/a.sh", (9,)), (deb, (7,)), (rpm, (8,))])

    def test_a_script_in_a_directory_anyone_can_write_to(self):
        sh = {"exe": "/usr/bin/dash", "package": "dash", "package_copy": True}
        got = self.world({5: sh}, programs={5: ("file", "/var/tmp/a.sh")}, states={"/var/tmp/a.sh": "foreign"})
        self.assertEqual([(e["name"], e["state"]) for e in got["items"]], [("/var/tmp/a.sh", "writable")])

    def test_what_does_not_add_up_goes_first(self):
        got = self.world({5: {"exe": "/opt/a"}, 6: {"exe": "/usr/bin/z", "package": "z", "package_copy": False,
                                                    "state": "not_package_copy"}})
        self.assertEqual([e["state"] for e in got["items"]], ["modified", "unpackaged"])

    def test_a_long_list_is_kept_whole(self):
        n = 260
        got = self.world({5 + i: {"exe": f"/opt/{i:03}"} for i in range(n)})
        self.assertEqual(len(got["items"]), n)

    def test_a_root_that_came_from_an_account(self):
        up = {"pid": 5, "exe": "/usr/bin/bash", "parent_exe": "/usr/bin/tool", "parent_uid": 1000, "ppid": 4}
        ok = {"exe": "/usr/bin/bash", "package": "bash", "package_copy": True}
        got = self.world({5: ok, 6: ok}, risen=[up, {**up, "pid": 6, "parent_exe": "/usr/lib/systemd/systemd"}])
        self.assertEqual([(e["state"], e["pids"]) for e in got["items"]], [("risen", [5])])

    def test_the_pass_is_kept_and_what_was_accepted_does_not_come_back(self):
        self.world({5: {"exe": "/opt/a"}, 6: {"exe": "/opt/b"}})
        self.assertFalse(rootpast.done())
        rootpast.first_look()
        self.assertTrue(rootpast.done())
        self.assertTrue(rootpast.accept("/opt/a"))
        self.assertEqual([e["name"] for e in rootpast.pending(rootpast.first_look())], ["/opt/b"])
        self.assertEqual([e["name"] for e in rootpast.pending(rootpast.first_look())], ["/opt/b"])   # ni a la tercera
        self.assertEqual([e["name"] for e in rootpast.load()["items"] if e.get("accepted")], ["/opt/a"])

    def test_a_pass_of_an_earlier_version_is_done_again(self):
        self.world({5: {"exe": "/opt/a"}})
        self.assertFalse(rootpast.done({**rootpast.first_look(), "pass": 1}))


class WhatCameWithTheEngine(Home):
    """k3s 1.37 por su script: extrae su árbol entero y corre k3s y el shim; pigz solo corre al bajar una imagen."""

    def setUp(self):
        super().setUp()
        self.bin = f"{self.dir}/k3s/data/0a1b/bin"
        os.makedirs(self.bin)
        self.k3s, self.pigz = (self.program(n) for n in ("k3s", "pigz"))
        self.program(".sha256sums", 0o644)
        mine = os.getuid()   # aquí el dueño es quien pasa la prueba: hace de root
        self.patch(rootpast, "_uid", lambda st: 0 if st.st_uid == mine else st.st_uid)
        self.owned = self.patch(kshield, "engine_owned", mock.Mock(side_effect=lambda paths: frozenset(paths)))
        self.patch(rootpast, "look", lambda: {"ima": None, "seen": 1, "unproven": 0, "items": [item(self.k3s)]})

    def program(self, name, mode=0o755):
        with open(f"{self.bin}/{name}", "w", encoding="utf-8") as f:
            f.write(name)
        os.chmod(f"{self.bin}/{name}", mode)
        return f"{self.bin}/{name}"

    def new(self, *paths):
        base = {"sets": {"executables": {}}, "gauges": {}}
        return [a["item"] for a in baseline.compare(base, {"sets": {"executables": set(paths)}, "gauges": {}})]

    def test_the_rest_of_its_tree_is_not_new(self):
        st = rootpast.first_look()
        self.assertEqual(list(st["alongside"]), [self.pigz])
        self.assertIn("venían en su carpeta: 1", rootpast.finding()["detail"])
        self.assertEqual(self.new(self.k3s, self.pigz), [])
        rootpast.accept(self.k3s)
        self.assertEqual(self.new(self.pigz), [])

    def test_the_device_number_may_change_when_the_server_restarts(self):
        rootpast.first_look()
        real = os.lstat

        def other(path, *a, **k):
            st = real(path, *a, **k)
            return mock.Mock(**{n: getattr(st, n) for n in dir(st) if n.startswith("st_")} | {"st_dev": st.st_dev + 1})
        with mock.patch.object(rootpast.os, "lstat", other):
            self.assertEqual(self.new(self.pigz), [])

    def test_a_second_pass_does_not_vouch_for_what_came_after_the_first(self):
        st = {k: v for k, v in rootpast.first_look().items() if k != "alongside"} | {"pass": 1}
        config.write_json(rootpast._path(), {**st, "at": os.stat(self.pigz).st_ctime + 0.001})
        time.sleep(0.02)
        later = self.program("later")
        self.assertEqual(list(rootpast.first_look()["alongside"]), [self.pigz])
        self.assertEqual(self.new(later, self.pigz), [later])

    def test_what_comes_or_changes_later_is(self):
        rootpast.first_look()
        later = self.program("later")
        self.assertEqual(self.new(later, self.pigz), [later])
        os.unlink(self.pigz)
        self.program("pigz")
        self.assertEqual(self.new(self.pigz), [self.pigz])

    def test_only_what_is_closed_and_of_a_running_engine(self):
        os.chmod(self.pigz, 0o775)
        self.assertEqual(rootpast.first_look()["alongside"], {})
        os.chmod(self.pigz, 0o755)
        self.owned.side_effect = lambda paths: frozenset()
        self.assertEqual(rootpast.first_look()["alongside"], {})
        self.assertEqual(self.new(self.pigz), [self.pigz])


class TheNotice(Home):
    def put(self, *items, **kw):
        config.write_json(rootpast._path(), {"pass": rootpast.PASS, "at": 1.0, "ima": None, "seen": 9, "unproven": 0,
                                             "items": list(items), "told": {}, **kw})

    def test_only_one_and_medium_for_what_nobody_packaged(self):
        self.put(item("/opt/a"), item("/opt/b"), item("/usr/bin/python3 [abcd1234]", "inline", "/usr/bin/python3"))
        f = rootpast.finding()
        self.assertEqual((f["sev"], f["kind"], f["set"]), ("med", "past_root", "past_root"))
        self.assertIn("/opt/a", f["detail"])
        self.assertIn("x.service", f["detail"])
        self.assertNotIn("pid", f["target"])
        self.assertEqual(rootpast.finding()["fp_key"], f["fp_key"])

    def test_high_if_something_does_not_add_up(self):
        for state in ("modified", "deleted", "memory", "unmeasured", "risen", "writable"):
            self.put(item("/opt/a"), item("/opt/b", state))
            self.assertEqual(rootpast.finding()["sev"], "high", state)

    def test_a_long_list_is_cut(self):
        self.put(*[item(f"/opt/{i}") for i in range(rootpast.SHOWN + 4)])
        self.assertIn("4 más", rootpast.finding()["detail"])

    def test_nothing_to_say(self):
        self.put()
        self.assertIsNone(rootpast.finding())
        self.assertEqual(rootpast.pending_paths(), set())

    def test_accepting_covers_what_the_notice_said(self):
        self.put(item("/opt/a"), item("/opt/b"), item("/memfd:x", "memory"))
        said = rootpast.finding()["item"]
        st = rootpast.load()
        st["items"].append(item("/opt/later"))
        config.write_json(rootpast._path(), st)
        self.assertTrue(baseline.accept("past_root", said))
        self.assertEqual([e["name"] for e in rootpast.pending()], ["/memfd:x", "/opt/later"])
        self.assertFalse(baseline.accept("past_root", said))

    def test_accept_by_its_number_and_never_by_the_model(self):
        self.put(item("/opt/a"))
        fp = rootpast._register()
        self.assertRegex(fp, r"^[0-9a-f]{10}$")
        self.assertIsNone(response.accept(fp, by="ai"))
        self.assertEqual(len(rootpast.pending()), 1)
        self.assertTrue(response.accept(fp))
        self.assertEqual(rootpast.pending(), [])

    def test_the_guard_says_it_once(self):
        self.patch(rootpast, "can_look", lambda: True)
        self.patch(rootpast, "look", lambda: {"ima": None, "seen": 1, "unproven": 0, "items": [item("/opt/a")]})
        rootpast.start().join()
        self.assertEqual([f["kind"] for f in rootpast.findings()], ["past_root"])
        self.assertEqual(rootpast.findings(), [])
        self.assertIsNone(rootpast.start())

    def test_what_runs_only_from_memory_is_not_offered(self):
        self.put(item("/memfd:x", "memory"))
        f = rootpast.finding()
        self.assertEqual(f["sev"], "high")
        self.assertNotIn("arx accept", f["why"])
        self.assertIn("/memfd:x", self.out(rootpast.say_status))
        for text in (self.out(rootpast.say_status), self.out(rootpast.say_left, rootpast.standing())):
            self.assertNotIn("arx accept", text)
        self.patch(rootpast, "can_look", lambda: True)
        text = self.out(rootpast.at_setup)
        self.assertIn("/memfd:x", text)
        self.assertNotIn("arx accept", text)

    def test_what_is_no_longer_there_is_not_said(self):
        self.patch(rootpast, "_gone", GONE)
        here = os.path.abspath(__file__)
        self.put(item(here, pids=[]), item("/no/existe/a", pids=[]), item("/no/existe/b", "deleted", pids=[]),
                 item("/usr/bin/python3 [abcd1234]", "inline", "/usr/bin/python3", pids=[]))
        self.assertEqual([e["name"] for e in rootpast.standing()], [here])
        self.assertEqual(len(rootpast.pending()), 4)
        real = os.readlink
        self.patch(os, "readlink", lambda p, *a, **k: "/no/existe/b (deleted)" if p == "/proc/7/exe" else real(p, *a, **k))
        self.put(item("/no/existe/b", "deleted"), item("/no/existe/a"))   # el 7 corre, y es solo el primero
        self.assertEqual([e["name"] for e in rootpast.standing()], ["/no/existe/b"])

    def test_at_setup(self):
        self.patch(rootpast, "can_look", lambda: True)
        looks = []
        self.patch(rootpast, "look", lambda: looks.append(1) or {"ima": None, "seen": 4, "unproven": 2,
                                                                 "items": [item("/opt/a")]})
        self.patch(imaplan, "proposals", lambda: [{"id": imaplan.PID}])
        text = self.out(rootpast.at_setup)
        for part in ("/opt/a", "arx accept ", "2 no se han podido comprobar", "arx proposals"):
            self.assertIn(part, text)
        rootpast.accept("/opt/a")
        self.assertIn("4 programa(s) mirados", self.out(rootpast.at_setup))
        self.assertEqual(len(looks), 1)


class TheSeal(Home):
    put = TheNotice.put

    def base(self, *exes):
        return {"meta": {"sealed": False, "samples": 30, "updated": "x"}, "gauges": {},
                "sets": {"executables": {e: 30 for e in exes}, "fileless": {}}}

    def test_the_seal_leaves_out_what_nobody_accepted(self):
        self.put(item("/opt/a"), item("/opt/b"), item("/usr/bin/python3 [abcd1234]", "inline", "/usr/bin/python3"))
        rootpast.accept("/opt/b")
        b = self.base("/opt/a", "/opt/b", "/usr/bin/python3")
        left = rootpast.leave_out(b)
        self.assertEqual(sorted(b["sets"]["executables"]), ["/opt/b", "/usr/bin/python3"])
        self.assertEqual(len(left), 2)
        text = self.out(rootpast.say_left, left)
        self.assertEqual(text.count("\n"), 1)
        self.assertIn("/opt/a", text)
        self.assertIn("arx accept ", text)
        self.assertEqual(self.out(rootpast.say_left, []), "")

    def test_accepting_after_the_seal_puts_it_back(self):
        self.put(item("/opt/a"))
        b = self.base("/opt/a")
        rootpast.leave_out(b)
        baseline.save(b)
        rootpast.accept("/opt/a")
        now = baseline.load()["sets"]
        self.assertIn("/opt/a", now["executables"])
        self.assertIn("/opt/a", now["past_root"])

    def test_it_is_not_said_twice(self):
        self.put(item("/opt/a"))
        b, snap = self.base(), {"sets": {"executables": ["/opt/a", "/opt/new"]}, "gauges": {}}
        self.assertEqual([a["item"] for a in baseline.compare(b, snap)], ["/opt/new"])

    def test_the_status_lists_them(self):
        self.put(item("/opt/a"))
        self.assertIn("/opt/a", self.out(baseline.summary, {"meta": {"samples": 1, "created": "x", "updated": "x", "sealed": True},
                                                            "sets": {}, "gauges": {}}, True))


class AfterTheSeal(cupos.Base):
    """Lo que hace el guardián, ya sellada la base, con un agente que se había actualizado antes."""
    AGENT = "/opt/agent/v1/agentd"

    def setUp(self):
        super().setUp()
        from arx.modules import sensors
        d = os.path.dirname(os.environ["ARX_STATE_DIR"])
        for k in ("ARX_STATE_DIR", "ARX_CONFIG_DIR"):
            os.makedirs(os.environ[k], exist_ok=True)
        os.makedirs(d + "/proc/7")
        os.makedirs(d + "/root/opt/agent/v2")
        os.symlink(self.AGENT + " (deleted)", d + "/proc/7/exe")
        os.symlink(d + "/root", d + "/proc/7/root")
        self.host.add(7, 0, None, "system.slice/agent.service", self.AGENT)
        real = sensors.detect_fileless
        for obj, name, value in ((rootpast, "_gone", lambda e: False), (rootpast, "can_look", lambda: True),
                                 (sensors, "detect_fileless", lambda known=(): real(d + "/proc", known))):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)
        config.write_json(rootpast._path(), {"pass": rootpast.PASS, "items": [item(self.AGENT, "deleted")], "told": {}})

    def sweep(self, sets, enforce):
        """Un barrido, hasta la decisión: lo que se ve y las señales que se mandan."""
        from arx.modules import guard
        del self.signals[:]
        seen = guard._fileless(sets) + [f for f in [rootpast.finding()] if f]
        for f in seen:
            self.handle({**f}, enforce=guard.acts_on(f, enforce, protect=True))
        return [f["kind"] for f in seen], list(self.signals)

    def handle(self, f, now=cupos.NOW, enforce=True):
        return cupos.r.handle(f, enforce=enforce, cfg={}, now=now)

    def test_it_is_said_and_not_stopped(self):
        b = {"meta": {}, "gauges": {}, "sets": {"executables": {self.AGENT: 30}, "fileless": {self.AGENT: 30}}}
        self.assertEqual([e["name"] for e in rootpast.leave_out(b)], [self.AGENT])
        self.assertEqual(b["sets"], {"executables": {}, "fileless": {self.AGENT: 30}})
        for enforce in (False, True):
            self.assertEqual(self.sweep(b["sets"], enforce), (["past_root"], []), enforce)

    def appears_later(self, enforce):
        """La medida de la prueba: el mismo proceso, si no estaba así al aprender, se para."""
        kinds, signals = self.sweep({"fileless": {}}, enforce)
        self.assertEqual(kinds, ["fileless_exec", "past_root"])
        self.assertEqual({p for p, _ in signals}, {7})

    def test_one_that_appears_later_is(self):
        self.appears_later(False)

    def test_one_that_appears_later_is_with_enforce(self):
        self.appears_later(True)


class TheRecord(Home):
    """La propuesta: el servicio de Arx entrega al núcleo la política de medida, una vez por arranque."""

    def setUp(self):
        super().setUp()
        self.ima = self.dir + "/ima"
        self.policy = Path(self.ima + "/policy")
        self.cmdline = Path(self.dir + "/cmdline")
        self.etc = self.dir + "/etc-ima/ima-policy"
        os.makedirs(self.ima)
        self.policy.write_text("")
        self.cmdline.write_text("ro quiet\n")
        self.recording, self.took, self.writes = False, True, []
        real = imaplan._write
        self.patch(imaplan, "IMA_DIR", self.ima)
        self.patch(imaplan, "CMDLINE", str(self.cmdline))
        self.patch(imaplan, "_write", lambda text: (self.writes.append(text), real(text)))
        self.patch(imaplan, "_takes_effect", lambda before: self.took)
        self.patch(imaplan, "_boottime", lambda: 50.0)
        self.patch(imapast, "ETC_POLICY", self.etc)
        self.patch(imapast, "has_programs", lambda: self.recording)
        self.patch(bootlock, "_linux", lambda: True)
        self.patch(bootlock, "_in_container", lambda: False)
        self.boot("one")

    def boot(self, name):
        self.patch(bootlock, "_boot_id", lambda: name)
        self.policy.write_text("")

    def fails(self, *args):
        def write(text):
            self.writes.append(text)
            raise OSError(*args)
        self.patch(imaplan, "_write", write)

    def test_apply_restart_and_undo(self):
        self.assertEqual([p["id"] for p in imaplan.proposals()], ["boot:ima-measure"])
        self.assertTrue(proposals._carry_out("apply", "boot:ima-measure", None).startswith("hecho:"))
        rules = [ln for ln in imapast.proposed_policy().split("\n") if ln and not ln.startswith("#")]
        self.assertEqual(self.policy.read_text().split("\n")[:-1], rules)
        self.assertEqual((imaplan.applied(), bootlock.applied()), (["boot:ima-measure"], []))
        self.assertEqual((imaplan.loaded_here(), imaplan.refused()), (50.0, None))
        self.assertIn("en marcha", imaplan.status())
        self.assertEqual(imapast.rules(self.dir + "/no", str(self.cmdline), self.etc)[1], "arx")
        self.boot("two")
        self.assertIsNone(imaplan.loaded_here())
        self.assertIn("la próxima vez que", imaplan.status())
        for _ in range(3):
            imaplan.load_due()
        self.assertEqual((len(self.writes), imaplan.loaded_here()), (2, 50.0))
        self.assertTrue(imaplan.revert().startswith("deshecho:"))
        self.assertEqual((imaplan.applied(), imaplan.status(), imaplan.proposals()), ([], None, []))
        self.assertTrue(imaplan.apply().startswith("hecho:"))   # el mismo arranque: el núcleo la sigue teniendo
        self.assertEqual(len(self.writes), 2)
        imaplan.revert()
        self.boot("three")
        imaplan.load_due()
        self.assertEqual(len(self.writes), 2)

    def test_nothing_is_written_that_the_boot_reads(self):
        imaplan.apply()
        self.boot("two")
        imaplan.load_due()
        imaplan.revert()
        self.assertEqual(sorted(os.listdir(self.dir)), ["cmdline", "etc", "ima", "state"])
        self.assertEqual(os.listdir(self.dir + "/etc"), [])
        self.assertEqual(self.cmdline.read_text(), "ro quiet\n")

    def test_without_a_yes_nothing_is_done(self):
        imaplan.load_due()
        self.assertEqual((self.writes, imaplan._entry()), ([], {}))

    def test_the_service_does_not_wait_for_another_process(self):
        imaplan._update(applied=True)
        held, done = threading.Event(), threading.Event()

        def other():
            with config.locked("hardening"):
                held.set()
                done.wait(10)
        t = threading.Thread(target=other)
        t.start()
        self.assertTrue(held.wait(10))
        try:
            with mock.patch.object(imaplan, "SERVICE_WAIT_S", 0.05):
                imaplan.load_due()
        finally:
            done.set()
            t.join()
        self.assertEqual((self.writes, imaplan._this_boot()), ([], {}))
        imaplan.load_due()   # arx-revive, después
        self.assertEqual(imaplan.loaded_here(), 50.0)

    def test_a_stop_waits_for_every_rule(self):
        rules = [ln for ln in imapast.proposed_policy().split("\n") if ln and not ln.startswith("#")]
        real, seen = os.write, []
        old = signal.signal(signal.SIGTERM, lambda *_: seen.append(self.policy.read_text().split("\n")[:-1]))
        self.addCleanup(signal.signal, signal.SIGTERM, old)

        def write(fd, data):
            signal.pthread_kill(threading.get_ident(), signal.SIGTERM)
            return real(fd, data)
        with mock.patch.object(imaplan.os, "write", write):
            imaplan._write(imapast.proposed_policy())
        self.assertEqual(seen, [rules])

    def test_reviving_goes_before_the_record(self):
        from arx.modules import service
        order = []
        self.patch(service, "revive_due", lambda: order.append("revive") or 1)
        self.patch(service, "record_programs", lambda: order.append("record"))
        self.assertEqual((service.run("revive-due"), order), (1, ["revive", "record"]))

    def test_what_the_kernel_does_not_take_is_tried_once_per_boot(self):
        from arx.modules import doctor, hardening
        for args, said in (((errno.EACCES, "x"), "firmada"), ((errno.EINVAL, "x"), "EINVAL"),
                           ((errno.EROFS, "x", "/p"), "EROFS")):
            with self.subTest(said):
                shutil.rmtree(self.dir + "/state")
                os.makedirs(self.dir + "/state")
                del self.writes[:]
                self.fails(*args)
                imaplan._update(applied=True)
                for _ in range(3):
                    imaplan.load_due()
                self.assertEqual(len(self.writes), 1)
                self.assertIn(said, imaplan.refused())
                self.assertIn(said, imaplan.status())
                self.assertEqual(imaplan.proposals(), [])
                self.patch(hardening, "score", lambda: {"score": 90, "advice": [], "todo": [], "kernel": []})
                self.patch(doctor, "_check", lambda name, st, detail, fix="": detail)
                self.assertEqual(doctor.check_hardening({}).count(said), 1)
                self.assertIsNone(imaplan.loaded_here())
        self.boot("two")
        imaplan.load_due()
        self.assertEqual(len(self.writes), 2)

    def test_taken_without_effect(self):
        self.took = False
        self.assertIn("no la tomó", imaplan.apply())
        self.assertIn("no apunta nada", imaplan.refused())

    def test_an_attempt_cut_short_is_not_repeated(self):
        imaplan._update(applied=True)
        self.assertTrue(imaplan._claim())
        self.assertFalse(imaplan._claim())
        imaplan.load_due()
        self.assertEqual(self.writes, [])
        self.assertIn("se cortó", imaplan.refused())

    def test_accepted_where_it_cannot_be_opened_the_service_does_it(self):
        write = imaplan._write
        self.fails(errno.EROFS, "x", self.ima + "/policy")
        text = imaplan.apply()
        self.assertTrue(text.startswith("hecho:"))
        self.assertIsNone(imaplan.refused())
        self.assertIsNone(imaplan.loaded_here())
        self.patch(imaplan, "_write", write)
        imaplan.load_due()
        self.assertEqual(imaplan.loaded_here(), 50.0)

    def test_another_policy_is_left_alone(self):
        def none(said):
            self.assertEqual(imaplan.proposals(), [])
            self.assertIn(said, imaplan.apply())
            self.assertEqual((self.writes, imaplan.applied()), ([], []))
        self.cmdline.write_text("ro ima_policy=tcb\n")
        none("ima_policy=")
        self.cmdline.write_text("ro\n")
        os.makedirs(os.path.dirname(self.etc))
        Path(self.etc).write_text("audit func=BPRM_CHECK\n")
        none(self.etc)
        self.assertEqual(Path(self.etc).read_text(), "audit func=BPRM_CHECK\n")
        os.unlink(self.etc)
        self.policy.write_text("appraise func=BPRM_CHECK\n")
        none(self.ima + "/policy")
        self.policy.write_text("measure func=MODULE_CHECK\nmeasure func=KEXEC_KERNEL_CHECK\n")   # las del arranque seguro
        self.assertEqual(len(imaplan.proposals()), 1)
        self.recording = True
        none("ya lleva ese registro")
        self.recording = False
        self.policy.unlink()
        none("no admite otra")
        shutil.rmtree(self.ima)
        none("IMA")
        self.patch(bootlock, "_in_container", lambda: True)
        none("contenedor")

    def test_a_policy_that_came_before_ours(self):
        """Aceptada, y en el arranque siguiente ya hay otra: se queda la otra."""
        imaplan.apply()
        self.boot("two")
        self.cmdline.write_text("ro ima_policy=tcb\n")
        imaplan.load_due()
        self.assertEqual(len(self.writes), 1)
        self.assertIn("ima_policy=", imaplan.refused())

    def test_the_services_that_do_it(self):
        from arx.modules import selfprotect, service
        calls = []
        self.patch(imaplan, "load_due", lambda: calls.append(1))
        self.patch(selfprotect, "mounts_to_come", lambda paths: [])
        self.patch(service, "mend_at_boot", lambda: None)
        self.patch(service, "revive_due", lambda *a, **k: 3)
        self.patch(response, "boot_restore", lambda *a, **k: "")
        self.out(service.run, "restore")
        self.assertEqual((service.run("revive-due"), len(calls)), (3, 2))
        self.patch(selfprotect, "mounts_to_come", lambda paths: paths)   # el estado aún no está montado
        service.record_programs()
        self.assertEqual(len(calls), 2)
        self.patch(selfprotect, "mounts_to_come", lambda paths: 1 / 0)
        service.record_programs()   # nada de lo demás depende de esto


if __name__ == "__main__":
    unittest.main()
