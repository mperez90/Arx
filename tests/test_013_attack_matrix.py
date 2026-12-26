"""0.1.3 — la matriz ATT&CK se genera del código y de las pruebas (scripts/attack_matrix.py): cada tipo de hallazgo tiene su
técnica o el motivo de no tenerla, y cada técnica, una prueba que la hace salir."""
import contextlib
import importlib.util
import io
import json
import os
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

os.environ["ARX_LANG"] = "es"

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from arx.modules import attack, recon, sensors, vaccines  # noqa: E402

_spec = importlib.util.spec_from_file_location("attack_matrix", ROOT / "scripts" / "attack_matrix.py")
matrix = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(matrix)


_tmp = None


def setUpModule():
    global _tmp
    _tmp = tmp = tempfile.TemporaryDirectory(prefix="arx-matrix-")
    unittest.addModuleCleanup(tmp.cleanup)
    env = mock.patch.dict(os.environ, {"ARX_CONFIG_DIR": os.path.join(tmp.name, "config"),
                                       "ARX_STATE_DIR": os.path.join(tmp.name, "state")})
    env.start()
    unittest.addModuleCleanup(env.stop)


class FromAVaccine(unittest.TestCase):
    def test_an_address_of_a_vaccine_connected_now(self):
        ip = "198.51.100.7"
        with mock.patch.object(vaccines, "_active", return_value={"ips": {ip: "v1"}, "nets": [], "sha": {}, "rules": []}), \
                mock.patch.object(recon, "collect_connections", return_value=[{"state": "ESTABLISHED", "remote_ip": ip}]), \
                mock.patch.object(sensors, "_scan_from_nft", return_value={}), \
                mock.patch.object(recon, "local_ips", return_value=set()), \
                mock.patch.object(vaccines, "_legit_sources", return_value=(set(), [])):
            got = vaccines.findings()
        self.assertEqual([(f["kind"], f["sev"], f["target"]["ip"]) for f in got], [("intel_ip", "high", ip)])


class TheRepository(unittest.TestCase):
    def test_every_kind_and_every_technique_is_accounted_for(self):
        text, sel, picked, bad = matrix.matrix(str(ROOT))
        self.assertEqual(bad, [])
        self.assertEqual(set(sel), set(picked))
        self.assertEqual(text, (ROOT / matrix.DOC).read_text(encoding="utf-8"), "python3 scripts/attack_matrix.py --write")


def fake(findings, by_kind, names=None):
    return (types.SimpleNamespace(FINDING_KINDS=frozenset(findings), EVENT_KINDS=frozenset()),
            types.SimpleNamespace(BY_KIND=by_kind, NAMES=names if names is not None else attack.NAMES, BY_PATH=attack.BY_PATH))


class WhatFails(unittest.TestCase):
    def test_a_kind_without_a_technique_or_a_reason(self):
        kinds, att = fake(["port_scan", "a_new_kind", *matrix.NO_TECHNIQUE], {"port_scan": ("T1595",)})
        bad = matrix.problems(kinds, att, {("port_scan", ""): ("T1595",)})
        self.assertEqual([b.split(":")[0] for b in bad], ["a_new_kind"])

    def test_a_reason_left_behind_and_a_technique_without_a_name(self):
        some = sorted(matrix.NO_TECHNIQUE)[0]
        kinds, att = fake(matrix.NO_TECHNIQUE, {}, {})
        bad = matrix.problems(kinds, att, {(some, ""): ("T1595",)})
        self.assertEqual([b.split(":")[0] for b in bad], [some, "T1595"])

    def test_a_technique_without_a_test_that_makes_it_come_out(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "test_x.py").write_text(
                "class A:\n"
                "    def test_seen(self):\n        self.assertEqual([f['kind'] for f in run()], ['port_scan'])\n"
                "    def test_quiet(self):\n        self.assertNotIn('flood', [f['kind'] for f in run()])\n"
                "    def test_only_the_table(self):\n        self.assertEqual(attack.technique_ids('flood'), ['T1498'])\n",
                encoding="utf-8")
            tests = matrix.read_tests(d, {})
        picked, missing = matrix.choose({("port_scan", ""): ("T1595",), ("flood", ""): ("T1498",)}, tests, set())
        self.assertEqual(picked, {("port_scan", ""): "test_x.A.test_seen"})
        self.assertEqual([m.split(":")[0] for m in missing], ["flood"])


class TheWorkingCopy(unittest.TestCase):
    def test_it_is_only_written_outside_the_repository_and_never_in_the_ci(self):
        out = os.path.join(_tmp.name, "m.md")
        self.assertIsNone(matrix.internal_refused(str(ROOT), out, {}))
        for env in ({"CI": "true"}, {"GITHUB_ACTIONS": "true"}):
            self.assertIsNotNone(matrix.internal_refused(str(ROOT), out, env))
        self.assertIsNotNone(matrix.internal_refused(str(ROOT), str(ROOT / "docs" / "m.md"), {}))
        with mock.patch.dict(os.environ, {"CI": "true"}), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(matrix.main(["--internal", out, "--catalog", "/nonexistent"]), 2)
        self.assertFalse(os.path.exists(out))

    def test_every_checkout_of_the_repository_counts_except_what_git_ignores_there(self):
        main, other = os.path.join(_tmp.name, "main"), os.path.join(_tmp.name, "other")
        ignored = os.path.realpath(os.path.join(main, "notes"))

        def git(where, *args):
            if args[0] == "worktree":
                return 0, f"worktree {main}\nHEAD 0\n\nworktree {other}\nHEAD 0\n"
            return (0 if args[-1].startswith(ignored) else 1), ""
        with mock.patch.object(matrix, "_git", side_effect=git):
            self.assertIsNotNone(matrix.internal_refused(other, os.path.join(main, "docs", "m.md"), {}))
            self.assertIsNone(matrix.internal_refused(other, os.path.join(main, "notes", "m.md"), {}))
            self.assertIsNone(matrix.internal_refused(other, os.path.join(_tmp.name, "m.md"), {}))

    def test_the_catalogue_gives_a_state_to_each_technique(self):
        def pattern(ident, platform="Linux", **more):
            return {"type": "attack-pattern", "name": ident.lower(), "x_mitre_platforms": [platform], "kill_chain_phases": [],
                    "external_references": [{"source_name": "mitre-attack", "external_id": ident}], **more}
        path = os.path.join(_tmp.name, "stix.json")
        Path(path).write_text(json.dumps({"objects": [
            {"type": "x-mitre-collection", "x_mitre_version": "19.1"}, pattern("T1595"), pattern("T1000"), pattern("T1001"),
            pattern("T1002", "Windows"), pattern("T1003", revoked=True)]}), encoding="utf-8")
        version, cat = matrix.catalog(path)
        self.assertEqual((version, sorted(cat)), ("19.1", ["T1000", "T1001", "T1595"]))
        page, none = matrix.internal(attack, {("port_scan", ""): ("T1595",)}, {("port_scan", ""): "test_x.A.test_seen"},
                                     version, cat, {"T1000": ("otro nombre", "por qué")})
        self.assertEqual(none, ["T1001"])
        self.assertIn("| T1595 | t1595 |  | detectada | port_scan → test_x.A.test_seen |", page)
