"""Services whose package is no longer installed, in the check that follows a package change.

Run with:  python -m unittest discover -s tests
"""
import contextlib
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

os.environ.setdefault("ARX_LANG", "es")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import profile, response, trust, vitals  # noqa: E402
from arx.modules.maintenance import NoAnswer  # noqa: E402

NOW = datetime(2026, 12, 31, 12, 0, tzinfo=timezone.utc)
ONE, TWO = "system.slice/arxuno.service", "system.slice/arxdos.service"


def _subject(name, version="1.0", **more):
    return {"unit": f"{name}.service", "package": name, "version": version, "libs": {"libarxz": "5.0"}, **more}


class Removed(unittest.TestCase):
    def setUp(self):
        self.installed = {"arxuno": "1.0", "arxdos": "2.0", "libarxz": "5.0"}
        self.owner = {"arxuno.service": "arxuno", "arxdos.service": "arxdos"}
        self.pids = {ONE: [], TWO: [4194401]}
        self.loaded = {"libarxz": "5.0"}
        self.trusted = True
        self.asked, self.later, self.forgot = [], [], []
        self.s = {ONE: _subject("arxuno"), TWO: _subject("arxdos", "2.0")}
        for mod, name, new in (
                (profile, "_installed_versions", lambda: dict(self.installed)),
                (profile, "_warm_unit_owners", lambda units: None),
                (profile, "_package_version", self._version),
                (profile, "_library_packages", lambda unit, own, installed=None: {
                    p: v for p, v in self.installed.items() if p in self.loaded}),
                (profile, "_cgroup_pids", lambda path: self.pids[path]),
                (profile, "_investigate_later", lambda pkg, why, cfg, version=None: self.later.append((pkg, version))),
                (profile, "_critical", lambda unit: False),
                (profile, "_started_after", lambda path, at: True),
                (trust, "assess_async", self._assess),
                (response, "untrusted_confinements", lambda *a: []),
                (response, "forget", lambda fp: self.forgot.append(fp)),
                (response, "record", lambda f: None)):
            p = mock.patch.object(mod, name, new)
            p.start()
            self.addCleanup(p.stop)

    def _version(self, unit):
        pkg = self.owner.get(unit)
        if pkg == "?":
            raise NoAnswer("dpkg")
        if pkg == "!":
            raise ValueError("arx")
        return pkg, self.installed.get(pkg)

    def _assess(self, pkg, **_):
        self.assertIsInstance(pkg, str)
        self.asked.append(pkg)
        return {"state": "done", "trusted": self.trusted, "checks": [], "reason": "arx"}

    def look(self, minutes=0, check=True, enforce=False, confined=frozenset()):
        self.asked.clear()
        self.incomplete = []
        return profile._updates(self.s, {}, NOW + timedelta(minutes=minutes), check_versions=check, enforce=enforce,
                                incomplete=self.incomplete, confined=confined)

    def remove(self, name="arxuno", unit_too=True):
        self.installed.pop(name)
        if unit_too:
            self.owner.pop(f"{name}.service")

    def test_nothing_is_asked_about_a_removed_one_and_the_others_go_on(self):
        self.remove()
        self.installed["libarxz"] = "5.1"
        self.trusted = False
        found = self.look(enforce=True)
        self.assertEqual(self.incomplete, [])
        self.assertEqual({f["target"]["unit"] for f in found}, {"arxdos.service"})
        self.assertEqual(set(self.asked), {"arxdos", "libarxz"})
        self.assertIn("gone", self.s[ONE])

    def test_one_that_still_runs_has_its_libraries_checked(self):
        self.remove()
        self.pids[ONE] = [4194400]
        self.installed["libarxz"] = "5.1"
        self.trusted = False
        found = [f for f in self.look() if f["target"]["unit"] == "arxuno.service"]
        self.assertEqual([f["item"] for f in found], ["libarxz=5.1"])
        self.assertNotIn("arxuno", self.asked)

    def test_the_configuration_that_stays_does_not_make_it_installed(self):
        self.remove(unit_too=False)
        self.assertEqual(self.look(), [])
        self.assertIn("gone", self.s[ONE])

    def test_when_it_returns_with_another_version_it_is_checked(self):
        self.remove()
        self.look()
        self.installed["arxuno"], self.owner["arxuno.service"] = "1.1", "arxuno"
        self.look(5)
        self.assertNotIn("gone", self.s[ONE])
        self.assertEqual(self.s[ONE]["version"], "1.1")
        self.assertIn("arxuno", self.asked)
        self.assertEqual(self.later, [("arxuno", "1.1")])

    def test_when_the_same_version_returns_there_is_nothing_new(self):
        self.remove()
        self.look()
        self.installed["arxuno"], self.owner["arxuno.service"] = "1.0", "arxuno"
        self.assertEqual(self.look(5), [])
        self.assertEqual((self.asked, self.later), ([], []))
        self.assertNotIn("gone", self.s[ONE])

    def test_one_removed_while_it_was_being_checked(self):
        self.installed["arxuno"] = "1.1"
        self.look()
        self.assertIn("arxuno", self.asked)
        self.remove()
        self.trusted = False
        self.assertEqual(self.look(1), [])
        for minutes in (2, 3):   # the sweeps in between, which do not ask for versions
            self.assertEqual(self.look(minutes, check=False), [])
            self.assertEqual(self.asked, [])

    def test_a_library_removed_while_it_was_being_checked(self):
        self.installed["libarxz"] = "5.1"
        self.look()
        self.assertIn("libarxz", self.asked)
        self.installed.pop("libarxz")
        self.look(1)
        self.assertNotIn("libarxz", self.asked)
        self.look(2, check=False)
        self.assertNotIn("libarxz", self.asked)

    def test_what_was_pending_is_dropped_only_after_a_while(self):
        self.s[ONE].update(recheck=NOW.isoformat(), recheck_libs=["libarxz"])
        self.remove()
        self.look()
        self.assertIn("recheck", self.s[ONE])
        self.look(30)
        self.assertIn("libs", self.s[ONE])
        self.look(61)
        for k in ("libs", "recheck", "recheck_libs"):
            self.assertNotIn(k, self.s[ONE])

    def test_a_service_that_passes_to_another_package(self):
        self.remove()
        self.installed["arxuno-server"], self.owner["arxuno.service"] = "1.0", "arxuno-server"
        self.look()
        self.assertEqual((self.s[ONE]["package"], self.s[ONE]["version"]), ("arxuno-server", "1.0"))
        self.assertIn("arxuno-server", self.asked)
        self.assertEqual(self.later, [("arxuno-server", "1.0")])

    def test_the_architecture_in_the_name_is_not_another_package(self):
        self.installed["arxuno:arm64"], self.owner["arxuno.service"] = "1.0", "arxuno:arm64"
        self.assertEqual(self.look(), [])
        self.assertEqual((self.asked, self.later), ([], []))

    def test_without_an_answer_nothing_is_taken_for_removed(self):
        self.owner["arxuno.service"] = "?"
        self.assertEqual(self.look(), [])
        self.assertEqual(self.incomplete, ["arxuno.service"])
        self.assertNotIn("gone", self.s[ONE])

    def test_one_that_fails_does_not_stop_the_others(self):
        self.owner["arxuno.service"] = "!"
        self.installed["arxdos"] = "2.1"
        told = []
        with mock.patch.object(vitals, "detector_result", lambda *a: told.append(a)), \
                contextlib.redirect_stdout(None):
            self.look()
            self.assertEqual(self.incomplete, ["arxuno.service"])
            self.assertIn("arxdos", self.asked)
            self.owner["arxuno.service"] = "arxuno"
            self.look(1)
        self.assertEqual([t[:2] for t in told], [("profile:updates", "profile._updates")] * 2)
        self.assertIsInstance(told[0][2], Exception)
        self.assertIsNone(told[1][2])


if __name__ == "__main__":
    unittest.main()
