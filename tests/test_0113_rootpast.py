"""0.1.3: rootpast (lo que ya corría como root al instalar) e imaplan (la propuesta del registro de IMA)."""
import os

os.environ["ARX_LANG"] = "es"

import base64  # noqa: E402
import contextlib  # noqa: E402
import hashlib  # noqa: E402
import io  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from pathlib import Path  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from arx import config  # noqa: E402
from arx.modules import baseline, bootlock, imapast, imaplan, proposals, response, rootpast  # noqa: E402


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
        self.assertEqual(self.state(exe=os.path.abspath(__file__), deleted=True), "changed")

    def test_not_the_copy_of_its_package(self):
        self.assertEqual(self.state(package="dash", package_copy=False, state="not_package_copy"), "modified")
        self.assertEqual(self.state(package="dash", package_copy=False, state="before_policy"), "modified")

    def test_unmeasured_says_nothing_if_the_policy_came_late(self):
        self.assertEqual(self.state(state="unmeasured"), "unmeasured")
        self.assertEqual(self.state(state="unmeasured", late=True), "unpackaged")
        self.assertIsNone(self.state(state="unmeasured", late=True, package="dash"))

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


class TheSnap(Home):
    """Un snap se explica por la aserción firmada de su imagen, montada de solo lectura."""

    def make(self, fs="squashfs", opts="ro,nodev", backing=None, asserted=True):
        root = Path(self.dir) / "snapd"
        (root / "snaps").mkdir(parents=True, exist_ok=True)
        image = root / "snaps/lxd_7.snap"
        image.write_bytes(b"squash")
        digest = base64.urlsafe_b64encode(hashlib.sha3_384(b"squash").digest()).decode().rstrip("=")
        there = root / "assertions/asserts-v0/snap-revision" / digest
        if asserted:
            there.mkdir(parents=True, exist_ok=True)
        else:
            shutil.rmtree(there, True)
        info = Path(self.dir) / "mountinfo"
        info.write_text(f"30 1 7:3 / /snap/lxd/7 {opts} shared:1 - {fs} /dev/loop3 ro\n")
        loop = Path(self.dir) / "block/7:3/loop"
        loop.mkdir(parents=True, exist_ok=True)
        (loop / "backing_file").write_text((backing or str(image)) + "\n")
        return rootpast.snap_copy("/snap/lxd/7/bin/lxd", str(info), str(root), self.dir + "/block")

    def test_signed(self):
        self.assertEqual(self.make(), "lxd")

    def test_not_proven(self):
        self.assertIsNone(self.make(fs="tmpfs"))
        self.assertIsNone(self.make(opts="rw,nodev"))
        self.assertIsNone(self.make(backing="/root/lxd.snap"))
        self.assertIsNone(self.make(asserted=False))
        self.assertIsNone(rootpast.snap_copy("/opt/lxd/bin/lxd"))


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
        self.patch(imapast, "read_log", lambda *a, **k: [])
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

    def test_a_script_in_a_directory_anyone_can_write_to(self):
        sh = {"exe": "/usr/bin/dash", "package": "dash", "package_copy": True}
        got = self.world({5: sh}, programs={5: ("file", "/var/tmp/a.sh")}, states={"/var/tmp/a.sh": "foreign"})
        self.assertEqual([(e["name"], e["state"]) for e in got["items"]], [("/var/tmp/a.sh", "writable")])

    def test_what_does_not_add_up_goes_first(self):
        got = self.world({5: {"exe": "/opt/a"}, 6: {"exe": "/usr/bin/z", "package": "z", "package_copy": False,
                                                    "state": "not_package_copy"}})
        self.assertEqual([e["state"] for e in got["items"]], ["modified", "unpackaged"])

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


class TheRecord(Home):
    """La propuesta: escribir la política que systemd entrega al núcleo."""

    def setUp(self):
        super().setUp()
        self.ima = self.dir + "/ima"
        os.makedirs(self.ima)
        self.count(1)
        self.etc = self.dir + "/etc-ima/ima-policy"
        self.patch(imaplan, "IMA_DIR", self.ima)
        self.patch(imaplan, "COUNT", self.ima + "/count")
        self.patch(imapast, "ETC_POLICY", self.etc)
        self.patch(imaplan, "_loads_policy", lambda: True)
        self.patch(bootlock, "_linux", lambda: True)
        self.patch(bootlock, "_in_container", lambda: False)
        self.patch(bootlock, "_boot_id", lambda: "one")

    def count(self, n):
        Path(self.ima + "/count").write_text(f"{n}\n")

    def test_when_it_is_offered(self):
        self.assertEqual([p["id"] for p in imaplan.proposals()], ["boot:ima-measure"])
        self.count(400)
        self.assertEqual(imaplan.proposals(), [])
        self.count(1)
        os.makedirs(os.path.dirname(self.etc))
        Path(self.etc).write_text("audit func=BPRM_CHECK\n")
        self.assertEqual(imaplan.proposals(), [])
        self.assertIn("no es de Arx", imaplan.apply())
        self.assertEqual(Path(self.etc).read_text(), "audit func=BPRM_CHECK\n")

    def test_not_where_it_would_not_load(self):
        self.patch(imaplan, "_loads_policy", lambda: False)
        self.assertEqual(imaplan.proposals(), [])
        self.patch(bootlock, "_in_container", lambda: True)
        self.assertIn("contenedor", imaplan.apply())

    def test_apply_reboot_and_undo(self):
        self.assertTrue(proposals._carry_out("apply", "boot:ima-measure", None).startswith("hecho:"))
        self.assertEqual(Path(self.etc).read_text(), imapast.proposed_policy())
        self.assertIn("próximo reinicio", imaplan.status())
        self.assertEqual((imaplan.applied(), bootlock.applied()), (["boot:ima-measure"], []))
        self.patch(bootlock, "_boot_id", lambda: "two")
        self.assertIn("no la tomó", imaplan.status())
        self.count(300)
        self.assertIn("en marcha", imaplan.status())
        self.assertTrue(imaplan.revert().startswith("deshecho:"))
        self.assertFalse(os.path.exists(self.etc))
        self.assertEqual(imaplan.applied(), [])

    def test_a_policy_somebody_edited_is_not_removed(self):
        imaplan.apply()
        Path(self.etc).write_text("measure func=BPRM_CHECK\n")
        self.assertIn("a mano", imaplan.revert())
        self.assertTrue(os.path.exists(self.etc))


if __name__ == "__main__":
    unittest.main()
