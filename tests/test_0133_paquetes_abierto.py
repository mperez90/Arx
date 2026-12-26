"""0.1.3: el paquete de Arx que dpkg abre se compara con la copia que se comprobó (pkgopened), y en la familia RHEL dnf
pregunta antes de instalar (rpm-guard y su complemento)."""
import os

os.environ["ARX_LANG"] = "es"

import hashlib  # noqa: E402
import importlib.util  # noqa: E402
import io  # noqa: E402
import json  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tarfile  # noqa: E402
import tempfile  # noqa: E402
import types  # noqa: E402
import unittest  # noqa: E402
from types import SimpleNamespace  # noqa: E402
from unittest import mock  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "src"))

from arx.modules import pkgopened, pkgseal  # noqa: E402
from arx.modules import upgrade_permit as up  # noqa: E402

CTRL = {"control": b"Package: arx\nVersion: 9.9.9\n", "prerm": b"#!/bin/sh\nexit 0\n"}
DATA = {"usr/bin/arx": b"#!/usr/bin/env python3\n", "usr/lib/arx/keys/maintainers": b""}


def tar(files):
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w") as t:
        d = tarfile.TarInfo("./")
        d.type = tarfile.DIRTYPE
        t.addfile(d)
        for n, body in files.items():
            i = tarfile.TarInfo("./" + n)
            i.size = len(body)
            t.addfile(i, io.BytesIO(body))
    return b.getvalue()


class Opened(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d = t.name
        self.run_dir = os.path.join(self.d, "run")
        os.makedirs(self.run_dir)
        self.ci = os.path.join(self.d, "tmp.ci")
        os.makedirs(self.ci)
        self.info = os.path.join(self.d, "info")
        os.makedirs(self.info)
        self.ctrl, self.data = dict(CTRL), dict(DATA)
        self.records, self.said = [], []
        self.asked = []
        env = {"ARX_RUN_DIR": self.run_dir, "ARX_CONFIG_DIR": os.path.join(self.d, "c"),
               "ARX_STATE_DIR": os.path.join(self.d, "s")}
        for p in (mock.patch.dict(os.environ, env), mock.patch.object(up, "_key", lambda: b"k" * 32),
                  mock.patch.object(up, "asking_manager", lambda pid: ("/usr/bin/dpkg", 4242)),
                  mock.patch.object(up, "_in_transaction", lambda pid, root, born: (root, born) == (4242, 7)),
                  mock.patch("arx.modules.selfprotect._stat", lambda pid: (1, 7)),
                  mock.patch.object(up, "_record", lambda *a, **k: self.records.append(a[:2])),
                  mock.patch.object(up, "_say", lambda t, b: self.said.append(t)),
                  mock.patch.object(up, "transaction_packages", lambda strict=False: []),
                  mock.patch.object(up, "check", self.check)):
            p.start()
            self.addCleanup(p.stop)

    def check(self, what, to=None, **k):
        self.asked.append((what, to))
        return True, ""

    def run_deb(self, argv, **k):
        return SimpleNamespace(returncode=0, stdout=tar(self.ctrl if argv[1] == "--ctrl-tarfile" else self.data))

    def approve(self):
        return pkgopened.approve(SimpleNamespace(path="/x.deb", fd=None, sha256="a" * 64), "9.9.9", self.run_deb)

    def extract(self, files=None):
        for n, b in (files or self.ctrl).items():
            with open(os.path.join(self.ci, n), "wb") as f:
                f.write(b)

    def sums(self):
        with open(os.path.join(self.run_dir, pkgopened.SUMS + ".4242"), encoding="utf-8") as f:
            head, *rest = f.read().split("\n")
        self.assertEqual(head, "# 9.9.9 4242 7")          # de qué versión y de qué dpkg es
        return dict(reversed(ln.split("  ")) for ln in rest if ln)

    def test_the_package_that_was_checked_goes_on_and_leaves_its_list_of_files(self):
        self.assertIsNotNone(self.approve())
        self.extract()
        self.assertEqual(pkgopened.control(self.ci, self.run_deb), (True, ""))
        self.assertEqual(self.sums(), {n: hashlib.sha256(b).hexdigest() for n, b in DATA.items()})
        self.assertEqual((self.records, self.said, self.asked), ([], [], []))

    def test_a_different_one_is_refused_and_told(self):
        self.approve()
        self.extract({**CTRL, "control": b"Package: arx\nVersion: 9.9.8\n"})
        ok, msg = pkgopened.control(self.ci, self.run_deb)
        self.assertFalse(ok)
        self.assertIn("9.9.8", msg)
        self.assertEqual(self.records, [("upgrade_refused", "crit")])
        self.assertEqual(len(self.said), 1)

    def test_with_nothing_noted_the_version_that_dpkg_unpacked_is_judged(self):
        self.extract()
        self.assertEqual(pkgopened.control(self.ci, self.run_deb), (True, ""))
        self.assertEqual(self.asked, [("upgrade", "9.9.9")])

    def test_a_note_of_another_dpkg_or_without_its_mark_does_not_count(self):
        self.approve()
        self.extract()
        with mock.patch.object(up, "_in_transaction", lambda *a: False):
            pkgopened.control(self.ci, self.run_deb)
        self.assertEqual(len(self.asked), 1)
        p = os.path.join(self.run_dir, pkgopened.BOOK)
        with open(p, encoding="utf-8") as f:
            d = json.load(f)
        d["items"][0]["ver"] = "9.9.10"
        with open(p, "w", encoding="utf-8") as f:
            json.dump(d, f)
        self.assertEqual(pkgopened._load(), [])

    def test_without_a_dpkg_that_asks_there_is_no_list(self):
        with mock.patch.object(up, "asking_manager", lambda pid: None):
            self.approve()
        self.assertEqual([n for n in os.listdir(self.run_dir) if n.startswith(pkgopened.SUMS)], [])

    def test_a_package_that_cannot_be_read_again_says_to_repeat_the_command(self):
        self.extract()
        with mock.patch.object(up, "transaction_packages", lambda strict=False: [("/gone.deb", "9.9.9")]), \
                mock.patch.object(up, "snap_of", lambda p: None), \
                mock.patch.object(up, "check", lambda *a, **k: (False, "no")):
            ok, msg = pkgopened.control(self.ci, self.run_deb)
        self.assertFalse(ok)
        self.assertIn("9.9.9", msg)
        self.assertRegex(msg, "same command again|misma orden")

    def test_nothing_unpacked_is_nothing_to_say(self):
        self.assertEqual(pkgopened.control(os.path.join(self.d, "none"), self.run_deb), (True, ""))

    def listed(self, *more):
        with open(os.path.join(self.info, "arx.list"), "w", encoding="utf-8") as f:
            f.write("/.\n/usr\n/usr/bin\n" + "".join(f"/{n}\n" for n in (*DATA, *more)))

    def test_after_an_install_that_matches_nothing_is_said(self):
        self.data = {"usr/": b"", **DATA}
        self.approve()
        got = json.loads(json.dumps(pkgopened._load()))
        got[0]["names"] += ["usr", "usr/bin"]
        pkgopened._save(got)
        self.listed()
        self.assertEqual(pkgopened.after(self.info, "9.9.9"), [])
        self.assertEqual(pkgopened._load(), [])       # ya usado

    def test_after_an_undone_change_it_is_told_once(self):
        with open(os.path.join(self.run_dir, pkgopened.MISMATCH), "w", encoding="utf-8") as f:
            f.write("usr/bin/arx\n")
        self.assertIn("/usr/bin/arx", pkgopened.after(self.info, "9.9.9")[0])
        self.assertEqual(self.records, [("upgrade_refused", "crit")])
        self.assertEqual(pkgopened.after(self.info, "9.9.9"), [])

    def test_while_dpkg_is_half_way_its_scripts_are_not_compared(self):
        with mock.patch.object(pkgseal, "dpkg_busy", lambda locks=(): "updates"):
            self.assertEqual(pkgseal.scripts_before_transaction(), [])


class Sh(unittest.TestCase):
    """rpm-guard, con un arx, un rpm y un timeout de mentira."""

    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d = t.name
        self.calls = os.path.join(self.d, "calls")
        with open(os.path.join(ROOT, "packaging/rpm-guard"), encoding="utf-8") as f:
            text = f.read()
        self.put("arx", 'echo "$*" >> "%s"; exit "${RC:-0}"' % self.calls)
        self.put("rpm", 'case "$1" in -q) echo 0.1.3-1 ;; --eval) echo "${CMP:--1}" ;; esac')
        self.put("timeout", 'shift 3; "$@"')
        self.put("logger", ":")
        for a, b in (("/usr/bin/arx", self.d + "/arx"), ("/etc/arx", self.d), ("/var/lib/arx", self.d),
                     ("/usr/lib/arx", self.d), ("/var/cache", self.d), ("/var/lib/dnf", self.d + "/nodnf")):
            text = text.replace(a, b)
        self.guard = os.path.join(self.d, "guard")
        with open(self.guard, "w", encoding="utf-8") as f:
            f.write(text)

    def put(self, name, body):
        p = os.path.join(self.d, name)
        with open(p, "w", encoding="utf-8") as f:
            f.write("#!/bin/sh\n" + body + "\n")
        os.chmod(p, 0o755)

    def ask(self, *args, **env):
        r = subprocess.run(["sh", self.guard, *args], capture_output=True, text=True,
                           env={"PATH": self.d + ":/usr/bin:/bin", **env})
        calls = ""
        if os.path.exists(self.calls):
            with open(self.calls, encoding="utf-8") as f:
                calls = f.read()
        return r.returncode, calls, r.stderr

    def test_an_older_version_is_asked_and_the_answer_is_kept(self):
        rc, calls, _ = self.ask("0.1.2-1", "/c/arx.rpm")
        self.assertEqual((rc, calls), (0, "authorize-upgrade --check upgrade --to 0.1.2-1 --file /c/arx.rpm\n"))
        rc, _, err = self.ask("0.1.2-1", RC="3")
        self.assertEqual(rc, 1)
        self.assertIn("authorize-upgrade --to", err)

    def test_a_broken_arx_does_not_stop_dnf(self):
        for rc in ("1", "2", "127"):
            self.assertEqual(self.ask("0.1.2-1", RC=rc)[0], 0)
        os.unlink(os.path.join(self.d, "arx"))
        self.assertEqual(self.ask("0.1.2-1", RC="3")[0], 0)

    def test_no_answer_in_time_is_a_refusal_only_where_a_permit_is_needed(self):
        self.assertEqual(self.ask("0.1.2-1", RC="124")[0], 0)
        with open(os.path.join(self.d, "config.json"), "w", encoding="utf-8") as f:
            f.write('{"accounts_since": 1}')
        self.assertEqual(self.ask("0.1.2-1", RC="124")[0], 1)
        self.assertEqual(self.ask("0.1.4-1", "/c/arx.rpm", RC="124", CMP="1")[0], 0)

    def test_what_rpm_says_when_arx_is_not_installed_is_no_version(self):
        for said in ("package arx is not installed", "el paquete arx no esta instalado", "arx-0.0.1-1"):
            self.put("rpm", 'case "$1" in -q) echo "%s"; exit 1 ;; --eval) echo 1 ;; esac' % said)
            open(self.calls, "w").close()
            rc, calls, _ = self.ask("0.1.4-1", RC="3")     # nada instalado: no es una mayor, se pregunta
            self.assertEqual((rc, calls != ""), (1, True), said)

    def test_a_newer_one_without_a_file_is_not_asked_and_a_downloaded_one_is_found(self):
        self.assertEqual(self.ask("0.1.4-1", CMP="1", RC="3")[:2], (0, ""))
        os.makedirs(os.path.join(self.d, "libdnf5/r/packages"))
        f = os.path.join(self.d, "libdnf5/r/packages/arx-0.1.4-1.noarch.rpm")
        open(f, "w").close()
        rc, calls, _ = self.ask("0:0.1.4-1", CMP="1")
        self.assertEqual((rc, calls), (0, f"authorize-upgrade --check upgrade --to 0.1.4-1 --file {f}\n"))


class DnfPlugin(unittest.TestCase):
    def setUp(self):
        dnf = types.ModuleType("dnf")
        exc = types.ModuleType("dnf.exceptions")
        exc.Error = type("Error", (Exception,), {})
        dnf.exceptions, dnf.Plugin, self.Error = exc, object, exc.Error
        p = mock.patch.dict(sys.modules, {"dnf": dnf, "dnf.exceptions": exc})
        p.start()
        self.addCleanup(p.stop)
        spec = importlib.util.spec_from_file_location("arx_dnf_plugin", os.path.join(ROOT, "packaging/dnf-arx.py"))
        self.m = importlib.util.module_from_spec(spec)
        with mock.patch.object(sys, "dont_write_bytecode", True):
            spec.loader.exec_module(self.m)
        self.p = self.m.ArxGuard()

    def go(self, *names, rc=0, installroot="/"):
        pk = [SimpleNamespace(name=n, version="0.1.2", release="1", localPkg=lambda: "/c/a.rpm") for n in names]
        self.p.base = SimpleNamespace(conf=SimpleNamespace(installroot=installroot),
                                      transaction=SimpleNamespace(install_set=pk))
        with mock.patch.object(self.m.os, "access", lambda *a: True), \
                mock.patch.object(self.m.subprocess, "run", return_value=SimpleNamespace(returncode=rc)) as run:
            self.p.pre_transaction()
        return run

    def test_only_arx_is_asked_about(self):
        self.assertFalse(self.go("bash", "vim", rc=1).called)
        self.assertEqual(self.go("bash", "arx").call_args[0][0], [self.m.GUARD, "0.1.2-1", "/c/a.rpm"])
        self.assertFalse(self.go("arx", rc=1, installroot="/mnt").called)

    def test_a_refusal_stops_dnf_and_any_other_failure_does_not(self):
        with self.assertRaises(self.Error):
            self.go("arx", rc=1)
        self.go("arx", rc=127)


if __name__ == "__main__":
    unittest.main()
