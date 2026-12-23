"""Qué programa tropieza con lo que solo lee el gate, y cuándo se dice (0.1.2): una copia de seguridad se reconoce por su
guion y su paquete, no por el intérprete que la corre; quien la aceptó no vuelve a oír de ella mientras no cambie.

Los procesos y los paquetes son de mentira; nada de esto lee ningún secreto.
"""
import contextlib
import os
import sys
import tempfile
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from arx import config  # noqa: E402
from arx.modules import baseline, execwatch, fsworker, pkgdb, provenance, secretreads, selfprotect  # noqa: E402

DAY = 86400.0
PY, PERL, SH, BASH = "/usr/bin/python3.13", "/usr/bin/perl", "/usr/bin/dash", "/usr/bin/bash"


class Processes:
    """Un árbol de procesos: pid → (padre, ejecutable, argumentos)."""

    def __init__(self, test, tree, env=None):
        self.tree, self.env = tree, env or {}
        st = contextlib.ExitStack()
        test.addCleanup(st.close)
        for p in (mock.patch.object(selfprotect, "_exe_argv", lambda pid: tree[pid][1:] if pid in tree else None),
                  mock.patch.object(selfprotect, "_stat", lambda pid: (tree[pid][0], 1) if pid in tree else None),
                  mock.patch.object(selfprotect, "_exe_ident", lambda pid, exe: [1, exe]),
                  mock.patch.object(execwatch, "_injected_env", lambda pid, start=None: list(self.env.get(pid, ())))):
            st.enter_context(p)


class WhoIsIt(unittest.TestCase):
    def who(self, tree, pid=100, env=None):
        Processes(self, tree, env)
        return secretreads.describe(pid, tree[pid][1] if pid in tree else None)

    def test_a_script_is_its_file_not_its_interpreter(self):
        for exe, argv in ((PY, ["/usr/bin/python3", "/usr/bin/borg", "create", "repo::x", "/var"]),
                          (PERL, ["/usr/bin/perl", "-w", "/usr/bin/borg", "daily"]),
                          (SH, ["/bin/sh", "/usr/bin/borg"]),
                          ("/usr/libexec/platform-python3.9", ["platform-python", "-s", "/usr/bin/borg"])):
            got = self.who({100: (1, exe, argv)})
            self.assertEqual(got.get("script"), "/usr/bin/borg", exe)
            self.assertNotIn("by", got)

    def test_a_program_is_its_executable(self):
        self.assertEqual(self.who({100: (1, "/usr/bin/restic", ["restic", "backup", "/"])}),
                         {"exe_id": [1, "/usr/bin/restic"]})

    def test_a_relative_script_is_taken_from_where_it_runs(self):
        with mock.patch.object(secretreads.os, "readlink", lambda p: "/srv/copias"):
            self.assertEqual(self.who({100: (1, BASH, ["bash", "./diaria.sh"])})["script"], "/srv/copias/diaria.sh")
        with mock.patch.object(secretreads.os, "readlink", mock.Mock(side_effect=OSError)):
            self.assertNotIn("script", self.who({100: (1, BASH, ["bash", "./diaria.sh"])}))

    def test_code_on_the_command_line_is_no_script(self):
        for argv in (["python3", "-c", "import x", "/usr/bin/borg"], ["python3"], ["python3", "-m", "borg"]):
            self.assertNotIn("script", self.who({100: (1, PY, argv)}), argv)

    def test_a_command_belongs_to_the_script_that_runs_it(self):
        tree = {90: (1, PERL, ["perl", "/usr/bin/rsnapshot", "daily"]), 95: (90, SH, ["sh", "-c", "cp -al a b"]),
                100: (95, "/usr/bin/cp", ["cp", "-al", "a", "b"])}
        self.assertEqual(self.who(tree)["by"],
                         {"exe": PERL, "exe_id": [1, PERL], "script": "/usr/bin/rsnapshot"})
        # y la propia shell de un -c, que abre ella misma el fichero
        self.assertEqual(self.who(tree, 95)["by"]["script"], "/usr/bin/rsnapshot")

    def test_what_is_typed_in_a_console_belongs_to_no_script(self):
        tree = {80: (1, BASH, ["bash", "/usr/local/bin/sesion.sh"]), 90: (80, BASH, ["-bash"]),
                100: (90, "/usr/bin/cat", ["cat", "x"])}
        self.assertNotIn("by", self.who(tree))
        self.assertNotIn("by", self.who(tree, 90))

    def test_only_a_few_parents_are_looked_at(self):
        tree = {50: (1, SH, ["sh", "/root/copia.sh"]), 100: (99, "/usr/bin/cp", ["cp"])}
        tree.update({p: (p - 1, "/usr/bin/timeout", ["timeout"]) for p in range(60, 100)})
        tree[60] = (50, "/usr/bin/timeout", ["timeout"])
        self.assertNotIn("by", self.who(tree))

    def test_code_of_others_in_its_environment(self):
        got = self.who({100: (1, "/usr/bin/restic", ["restic"])}, env={100: ["LD_PRELOAD", "PATH"]})
        self.assertEqual(got["injected"], ["LD_PRELOAD"])

    def test_a_process_that_is_gone(self):
        self.assertEqual(self.who({}), {"exe_id": [1, None]})
        self.assertEqual(set(secretreads.describe("x", "/usr/bin/cat")), {"exe_id"})


class _Server(unittest.TestCase):
    """Un servidor con su estado, sus paquetes (ruta → paquete) y sus ficheros (ruta → contenido)."""

    def setUp(self):
        import shutil
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        self.packages = {"/usr/bin/borg": "borgbackup", "/usr/bin/rsnapshot": "rsnapshot", "/usr/bin/restic": "restic",
                         "/usr/bin/rsync": "rsync", "/usr/bin/cat": "coreutils", "/usr/bin/cp": "coreutils",
                         "/usr/bin/lynis": "lynis", PY: "python3.13", PERL: "perl-base", SH: "dash", BASH: "bash"}
        self.versions, self.content = dict.fromkeys(self.packages.values(), "1.0"), {}
        self.intact, self.signed, self.same, self.answers = True, True, True, True
        self.sets = {}
        self.stat = {}

        def package_of(path):
            if not self.answers:
                raise provenance.NoAnswer("dpkg")
            return self.packages.get(path)
        st = contextlib.ExitStack()
        self.addCleanup(st.close)
        for p in (mock.patch.dict(os.environ, {"ARX_STATE_DIR": os.path.join(d, "s"),
                                               "ARX_CONFIG_DIR": os.path.join(d, "c")}),
                  mock.patch.object(provenance, "available", lambda: True),
                  mock.patch.object(provenance, "package_of", package_of),
                  mock.patch.object(provenance, "intact", lambda path, pkg: self.intact),
                  mock.patch.object(provenance, "signed_origin", lambda pkg, installed_only=False: (self.signed, "x")),
                  mock.patch.object(pkgdb, "version_of", lambda pkg: self.versions.get(pkg)),
                  mock.patch.object(selfprotect, "_same_exe", lambda path, ident: self.same),
                  mock.patch.object(fsworker, "stat", lambda path, **k: {
                      "dev": 1, "ino": self.stat.get(path, 5), "size": 1, "mtime_ns": 1, "ctime_ns": 1}),
                  mock.patch.object(fsworker, "file_hash", lambda path, *a, **k: {
                      "hex": self.content[path] * 64} if path in self.content else None),
                  mock.patch.object(baseline, "load", lambda *a, **k: {"sets": self.sets})):
            st.enter_context(p)
        os.makedirs(config.state_dir(), exist_ok=True)

    def ev(self, exe, script=None, at=1000.0, sig=253, **k):
        return {"action": "self_denied", "sender": 4242, "comm": os.path.basename(script or exe)[:15], "exe": exe,
                "exe_id": [1, 2], "uid": 0, "sig": sig, "n": 3, "target": 99, "at": at,
                **({"script": script} if script else {}), **k}

    def said(self, e):
        got = selfprotect.findings([e])
        self.assertLessEqual(len(got), 1)
        return got[0] if got else None

    def accept(self, f):
        self.sets.setdefault(f["set"], {})[f["item"]] = {}
        return True


class APackagedTool(_Server):
    def test_high_with_its_line_whatever_runs_it(self):
        for exe, script, pkg, line in (
                (PY, "/usr/bin/borg", "borgbackup", "--exclude {}"),
                (PERL, "/usr/bin/rsnapshot", "rsnapshot", "exclude\tgate-totp.json"),
                ("/usr/bin/restic", None, "restic", "--exclude {}"),
                ("/usr/bin/rsync", None, "rsync", "--exclude=gate-totp.json")):
            f = self.said(self.ev(exe, script))
            self.assertEqual((f["sev"], f["kind"], f["set"]), ("high", "self_secrets_read", "secret_readers"), exe)
            self.assertEqual(f["item"], f"{script or exe}|{pkg}=1.0")
            self.assertIn(line.format(config.state_dir() / "gate-totp.json"), f["why"])
            self.assertIn("arx accept", f["why"])
            self.assertEqual(f["target"]["package"], pkg)

    def test_a_weekly_reminder_counted_from_the_first_time(self):
        keys = [self.said(self.ev(PY, "/usr/bin/borg", at=1000.0 + d * DAY))["fp_key"] for d in (0, 1, 6, 7, 13, 14)]
        self.assertEqual(keys[0], keys[1])
        self.assertEqual(keys[0], keys[2])
        self.assertEqual(keys[3], keys[4])
        self.assertEqual(len(set(keys)), 3)

    def test_accepted_it_is_only_counted(self):
        f = self.said(self.ev(PY, "/usr/bin/borg"))
        self.accept(f)
        for d in range(1, 30):
            self.assertIsNone(self.said(self.ev(PY, "/usr/bin/borg", at=1000.0 + d * DAY)))
        self.assertEqual(secretreads.summary(), [{"path": "/usr/bin/borg", "n": 90, "last": 1000.0 + 29 * DAY}])
        self.assertIn("/usr/bin/borg (90 vez/veces, la última el 1970-01-30)", secretreads.summary_line())
        self.assertIsNotNone(self.said(self.ev(PERL, "/usr/bin/rsnapshot")))        # solo ese programa
        from arx.modules import doctor
        with mock.patch.object(selfprotect, "ask_gate", lambda req, **k: {"secrets": "kernel", "secrets_pinned": True}):
            got = doctor.check_gate_secrets({})
        self.assertEqual(got["status"], doctor.OK)
        self.assertIn(secretreads.summary_line(), got["detail"])

    def test_a_new_version_is_told_again(self):
        self.accept(self.said(self.ev(PY, "/usr/bin/borg")))
        self.versions["borgbackup"] = "1.1"
        f = self.said(self.ev(PY, "/usr/bin/borg", at=2000.0))
        self.assertEqual((f["sev"], f["item"]), ("high", "/usr/bin/borg|borgbackup=1.1"))

    def test_not_as_its_package_left_it_is_critical(self):
        self.accept(self.said(self.ev(PY, "/usr/bin/borg")))
        self.content["/usr/bin/borg"] = "a"
        for name in ("intact", "signed"):
            setattr(self, name, False)
            f = self.said(self.ev(PY, "/usr/bin/borg", at=2000.0))
            self.assertEqual((f["sev"], f["kind"]), ("crit", "self_tamper"), name)
            setattr(self, name, True)
        self.packages.pop(PY)                                     # su intérprete, sin paquete
        self.assertEqual(self.said(self.ev(PY, "/usr/bin/borg"))["sev"], "crit")

    def test_with_code_of_others_in_its_environment_it_is_not_that_tool(self):
        self.accept(self.said(self.ev(PY, "/usr/bin/borg")))
        self.content["/usr/bin/borg"] = "a"
        f = self.said(self.ev(PY, "/usr/bin/borg", injected=["PYTHONPATH"]))
        self.assertEqual(f["sev"], "crit")
        self.assertTrue(f["item"].endswith("|PYTHONPATH"), f["item"])

    def test_the_command_a_tool_runs_is_that_tool(self):
        by = {"exe": PERL, "exe_id": [1, 2], "script": "/usr/bin/rsnapshot"}
        f = self.said(self.ev("/usr/bin/cp", by=by))
        self.assertEqual((f["sev"], f["item"]), ("high", "/usr/bin/rsnapshot|rsnapshot=1.0|cp"))
        f = self.said(self.ev("/usr/bin/rsync", by=by))
        self.assertEqual((f["sev"], f["item"]), ("high", "/usr/bin/rsnapshot|rsnapshot=1.0|rsync"))
        self.assertIn("/etc/rsnapshot.conf", f["why"])
        f = self.said(self.ev("/usr/bin/rsync", by={**by, "exe": BASH, "script": "/root/copia.sh"}))
        self.assertEqual((f["sev"], f["item"]), ("high", "/usr/bin/rsync|rsync=1.0"))

    def test_any_other_packaged_program_is_high_with_the_files(self):
        f = self.said(self.ev(SH, "/usr/bin/lynis"))
        self.assertEqual((f["sev"], f["item"]), ("high", "/usr/bin/lynis|lynis=1.0"))
        self.assertIn(str(config.state_dir() / "gate-totp.json"), f["why"])
        self.assertIn("lynis", f["detail"])

    def test_while_the_package_manager_does_not_answer(self):
        self.accept(self.said(self.ev(PY, "/usr/bin/borg")))
        self.answers = False
        self.assertIsNone(self.said(self.ev(PY, "/usr/bin/borg", at=2000.0)))      # el mismo fichero, ya comprobado
        self.stat["/usr/bin/borg"] = 6                                             # otro
        self.assertEqual(self.said(self.ev(PY, "/usr/bin/borg", at=2000.0))["sev"], "crit")
        self.stat.clear()
        self.assertEqual(self.said(self.ev(PY, "/usr/bin/borg", at=2000.0, injected=["LD_PRELOAD"]))["sev"], "crit")
        self.assertEqual(self.said(self.ev(PERL, "/usr/bin/rsnapshot"))["sev"], "crit")   # nunca visto
        by = {"exe": PY, "exe_id": [1, 2], "script": "/usr/bin/borg"}
        self.assertEqual(self.said(self.ev("/usr/bin/cp", by=by))["sev"], "crit")         # ni una orden suya


class WithoutAPackage(_Server):
    def setUp(self):
        super().setUp()
        self.content["/opt/copias/borg"] = "a"

    def test_critical_once_and_again_only_if_it_changes(self):
        got = [self.said(self.ev(PY, "/opt/copias/borg", at=1000.0 + d * DAY)) for d in (0, 1, 8, 90)]
        self.assertEqual({(f["sev"], f["kind"]) for f in got}, {("crit", "self_tamper")})
        self.assertEqual(len({f["fp_key"] for f in got}), 1)
        self.assertIn("/opt/copias/borg", got[0]["why"])
        self.assertIn("--exclude", got[0]["why"])
        self.content["/opt/copias/borg"] = "b"
        self.assertNotEqual(self.said(self.ev(PY, "/opt/copias/borg"))["fp_key"], got[0]["fp_key"])

    def test_accepted_until_it_changes(self):
        self.accept(self.said(self.ev(PY, "/opt/copias/borg")))
        self.assertIsNone(self.said(self.ev(PY, "/opt/copias/borg", at=9 * DAY)))
        self.content["/opt/copias/borg"] = "b"
        self.assertEqual(self.said(self.ev(PY, "/opt/copias/borg", at=9 * DAY))["sev"], "crit")

    def test_a_home_made_script_and_the_command_it_runs(self):
        self.content["/root/copia.sh"] = "c"
        by = {"exe": BASH, "exe_id": [1, 2], "script": "/root/copia.sh"}
        f = self.said(self.ev("/usr/bin/cp", by=by))
        self.assertEqual((f["sev"], f["item"]), ("crit", f"/root/copia.sh|sha256:{'c' * 32}|cp"))
        self.accept(f)
        self.assertIsNone(self.said(self.ev("/usr/bin/cp", by=by)))
        self.assertIsNotNone(self.said(self.ev("/usr/bin/cat", by=by)))             # otra orden, otro aviso

    def test_what_cannot_be_recognised_is_critical_each_day_and_cannot_be_accepted(self):
        self.content["/opt/venv/bin/python3"] = "d"
        for e in (self.ev("/usr/bin/cat"), self.ev(PY), self.ev(BASH), self.ev("/opt/venv/bin/python3"),
                  self.ev("/root/no-esta"), self.ev("")):
            a, b, c = (self.said({**e, "at": at}) for at in (1000.0, 80_000.0, 90_000.0))
            self.assertEqual((a["sev"], a["kind"]), ("crit", "self_tamper"), e["exe"])
            self.assertNotIn("set", a)
            self.assertEqual(a["fp_key"], b["fp_key"])
            self.assertNotEqual(a["fp_key"], c["fp_key"])

    def test_the_executable_has_to_be_the_one_that_runs(self):
        self.same = False
        f = self.said(self.ev(PY, "/usr/bin/borg"))
        self.assertEqual(f["sev"], "crit")
        self.assertNotIn("set", f)

    def test_the_key_of_the_tpm_too(self):
        for name in ("gate-totp.json", "tpm-auth.key"):
            open(config.state_dir() / name, "w").close()
        self.assertIn("gate-totp.json", self.said(self.ev("/usr/bin/restic"))["detail"])
        f = self.said(self.ev("/usr/bin/restic", sig=251))
        self.assertEqual(f["sev"], "high")
        self.assertIn("tpm-auth.key", f["detail"])
        self.assertIn("TPM", self.said(self.ev("/usr/bin/cat", sig=251))["detail"])


class AcceptingIt(_Server):
    def test_accept_forgets_the_reminders_of_that_program_only(self):
        from arx.modules import response
        from arx.modules.response import tier2
        own, week = (self.said(self.ev(PY, "/usr/bin/borg", at=at)) for at in (1000.0, 1000.0 + 8 * DAY))
        other = self.said(self.ev("/usr/bin/restic"))
        store = {"f1": {**own}, "f2": {**week}, "f3": {**other}}
        forgotten = []
        with mock.patch.object(tier2.findings_store, "load_findings", lambda *a: dict(store)), \
                mock.patch.object(tier2, "forget", lambda fp, *a: forgotten.append(fp)), \
                mock.patch.object(tier2._base, "record", lambda *a, **k: None), \
                mock.patch.object(baseline, "accept", lambda key, item: self.accept({"set": key, "item": item})):
            out = response.accept("f1")
        self.assertIsNotNone(out)
        self.assertEqual(sorted(set(forgotten)), ["f1", "f2"])
        self.assertIsNone(self.said(self.ev(PY, "/usr/bin/borg", at=20 * DAY)))
        self.assertIsNotNone(self.said(self.ev("/usr/bin/restic")))

    def test_the_set_is_one_a_person_can_accept(self):
        saved = {}
        with mock.patch.object(baseline, "load", lambda *a, **k: {"sets": {}, "meta": {}}), \
                mock.patch.object(baseline, "save", lambda b, *a, **k: saved.update(b) or True):
            self.assertTrue(baseline.accept(secretreads.SET, "/usr/bin/borg|borgbackup=1.0"))
        self.assertIn("/usr/bin/borg|borgbackup=1.0", saved["sets"][secretreads.SET])


class TheExclusionLines(unittest.TestCase):
    F = ["/var/lib/arx/gate-totp.json", "/var/lib/arx/tpm-auth.key"]

    def test_each_tool_has_its_own(self):
        x = secretreads.exclusion
        self.assertEqual(x("restic", self.F),
                         "--exclude /var/lib/arx/gate-totp.json --exclude /var/lib/arx/tpm-auth.key")
        self.assertEqual(x("tar", self.F[:1]), "--exclude=gate-totp.json")
        self.assertEqual(x("rclone", self.F[:1]), "--exclude gate-totp.json")
        self.assertEqual(x("clamscan", self.F[:1]), r"--exclude='^/var/lib/arx/gate-totp\.json$'")
        self.assertEqual(x("aide", self.F[:1]), r"!/var/lib/arx/gate-totp\.json$   (aide.conf)")
        self.assertIn("exclude_patterns", x("borgmatic", self.F))
        self.assertEqual(x("kopia", self.F).count(" && "), 1)

    def test_the_files_when_it_is_not_known(self):
        self.assertEqual(secretreads.exclusion(None, self.F), ", ".join(self.F))
        self.assertEqual(secretreads.exclusion("veeamagent", self.F), ", ".join(self.F))

    def test_every_line_is_of_a_known_tool(self):
        self.assertEqual((set(secretreads._ARGS) | set(secretreads._LINES)) - secretreads.TOOLS, set())
        self.assertFalse(set(secretreads._ARGS) & set(secretreads._LINES))


class WhatIsRemembered(_Server):
    def test_only_so_many_programs(self):
        for i in range(secretreads.KEEP + 5):
            self.content[f"/opt/p{i}"] = "a"
            self.said(self.ev(f"/opt/p{i}", at=1000.0 + i))
        got = secretreads._load()
        self.assertEqual(len(got), secretreads.KEEP)
        self.assertFalse([k for k in got if k.startswith("/opt/p0|")])

    def test_a_broken_record_starts_again(self):
        for text in ("[]", '{"readers": 3}', '{"readers": {"x": 1}}', "no"):
            with open(config.state_dir() / secretreads.STORE, "w", encoding="utf-8") as f:
                f.write(text)
            self.assertEqual(secretreads._load(), {})
            self.assertEqual(self.said(self.ev("/usr/bin/restic"))["sev"], "high")


if __name__ == "__main__":
    unittest.main()
