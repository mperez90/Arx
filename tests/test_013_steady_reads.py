"""Lo que se lee en cada barrido y no ha cambiado se analiza, se lista o se juzga una sola vez, y un cambio se ve siempre."""

import json
import os
import shutil
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src"))
os.environ.setdefault("ARX_LANG", "es")

from arx import config  # noqa: E402
from arx.modules import baseline, containers, proctable, selfprotect, statsig, sweepcache, unitpowers, vulns  # noqa: E402


class _Dir(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        env = mock.patch.dict(os.environ, {"ARX_CONFIG_DIR": self.d, "ARX_STATE_DIR": self.d})
        env.start()
        self.addCleanup(env.stop)

    def all_settled(self):
        """Como si nada se hubiera cambiado hace un instante."""
        p = mock.patch.object(statsig, "settled", return_value=True)
        p.start()
        self.addCleanup(p.stop)


class AFileWithTheSameBytesIsParsedOnce(_Dir):
    def setUp(self):
        super().setUp()
        for kept in (config._parsed, config._parsed_once):
            kept.clear()
            self.addCleanup(kept.clear)

    def raw(self, n=400, last=0):
        return json.dumps({"rows": [{"n": i, "t": f"texto {i}"} for i in range(n)], "last": last}).encode()

    def reads(self, name, *raws):
        with mock.patch.object(config, "_parse", side_effect=config._parse) as parse:
            got = [config._parse_for(Path(self.d) / name, bytes(bytearray(r))) for r in raws]
        return got, parse.call_count

    def test_the_third_read_of_the_same_bytes_is_not_parsed(self):
        raw = self.raw()
        got, parsed = self.reads("x.json", raw, raw, raw, raw)
        self.assertEqual(parsed, 2)
        self.assertEqual(got, [json.loads(raw)] * 4)

    def test_each_reader_gets_its_own_copy(self):
        raw = self.raw()
        (_, _, a, b), _n = self.reads("x.json", raw, raw, raw, raw)
        a["rows"][0]["n"] = "otro"
        a["last"] = "otro"
        self.assertEqual(b, json.loads(raw))
        self.assertEqual(self.reads("x.json", raw)[0], [json.loads(raw)])

    def test_one_changed_byte_is_seen(self):
        a, b = self.raw(last=1), self.raw(last=2)
        self.assertEqual(len(a), len(b))
        got, _n = self.reads("x.json", a, a, a, b)
        self.assertEqual([g["last"] for g in got], [1, 1, 1, 2])

    def test_what_is_not_json_fails_every_time(self):
        for _ in range(3):
            with self.assertRaises(ValueError):
                config._parse_for(Path(self.d) / "x.json", b"{" + b" " * 9000)
        self.assertFalse(config._parsed)

    def test_the_files_read_strictly_are_never_kept(self):
        raw = self.raw()
        for name in config.STRICT_CAPS:
            for _ in range(3):
                config._parse_for(Path(self.d) / name, raw)
        self.assertFalse(config._parsed)
        self.assertFalse(config._parsed_once)

    def test_what_is_kept_has_a_ceiling(self):
        with mock.patch.object(config, "PARSED_TOTAL", 3 * len(self.raw())):
            for i in range(10):
                self.reads("x.json", *[self.raw(last=i)] * 2)
                self.assertLessEqual(sum(len(k[1]) + len(v) for k, v in config._parsed.items()), config.PARSED_TOTAL)
        self.assertTrue(config._parsed)
        for i in range(500):
            self.reads("x.json", self.raw(last=i))
        self.assertLessEqual(len(config._parsed_once), 64)


class TheVulnerabilityReportIsReadWhenItChanges(_Dir):
    def setUp(self):
        super().setUp()
        for cell in (vulns._seen_report, vulns._seen_file):
            self.addCleanup(cell.__setitem__, 0, None)
            cell[0] = None
        self.all_settled()
        p = mock.patch.object(vulns, "_dir", return_value=Path(self.d))
        p.start()
        self.addCleanup(p.stop)

    def write(self, at, kev=None):
        item = {"id": "DSA-1", "cves": ["CVE-2026-1"], "pkg": "openssl", "binary": "libssl3", "installed": "3.0.13-1",
                "fixed": "3.0.15-1", "installable": False, "kev": kev, "epss": 0.0, "exposed": []}
        path = os.path.join(self.d, "report.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"ok": True, "at": at, "items": [item]}, f)

    def test_the_same_report_is_read_once_more_and_no_more(self):
        self.write(1.0, "CVE-2026-1")
        with mock.patch.object(vulns, "report", side_effect=vulns.report) as report:
            self.assertEqual(len(vulns.findings()), 1)
            for _ in range(5):
                self.assertEqual(vulns.findings(), [])
        self.assertEqual(report.call_count, 2)

    def test_a_new_report_is_told(self):
        self.write(1.0)
        for _ in range(3):
            self.assertEqual(vulns.findings(), [])
        self.write(2.0, "CVE-2026-1")
        self.assertEqual(len(vulns.findings()), 1)


class ADirectoryIsListedAgainWhenItChanges(_Dir):
    def test_an_entry_added_is_seen(self):
        d = os.path.join(self.d, "lib")
        os.mkdir(d)
        Path(d, "libpython3.13.so").touch()
        self.all_settled()
        with mock.patch("os.listdir", side_effect=os.listdir) as listed:
            for _ in range(4):
                self.assertEqual(len(unitpowers._like(d, "libpython")), 1)
            self.assertEqual(listed.call_count, 1)
            Path(d, "libpython3.14.so").touch()
            self.assertEqual(len(unitpowers._like(d, "libpython")), 2)

    def test_a_directory_that_is_not_there_has_nothing(self):
        self.assertEqual(unitpowers._like(os.path.join(self.d, "no"), "x"), [])


class TheMaturationMarkIsReadOncePerSweep(_Dir):
    def test_one_read_and_a_clock_that_goes_back_does_not_shrink_it(self):
        now = datetime(2026, 12, 30, 12, tzinfo=timezone.utc)
        self.assertEqual(baseline._maturation_hwm(now), now)
        sweepcache.begin_sweep()
        self.addCleanup(sweepcache.end_sweep)
        with mock.patch.object(baseline, "_stored_hwm", side_effect=baseline._stored_hwm) as stored:
            self.assertEqual(baseline._maturation_hwm(now - timedelta(days=3)), now)
            self.assertEqual(baseline._maturation_hwm(now - timedelta(days=2)), now)
            later = now + timedelta(hours=1)
            self.assertEqual(baseline._maturation_hwm(later), later)
        self.assertEqual(stored.call_count, 1)


class ProcessesOfTheSameGroupAreJudgedOnce(unittest.TestCase):
    TEXTS = {1: "0::/init.scope\n", **{p: "0::/system.slice/a.service\n" for p in range(2, 40)}}

    def running(self, texts):
        with mock.patch("os.listdir", return_value=[str(p) for p in texts] + ["self"]), \
                mock.patch.object(containers.proctable, "cgroup_text", side_effect=texts.get), \
                mock.patch.object(containers, "identify", side_effect=containers.identify) as identify:
            return containers.any_running(), identify.call_count

    def test_no_container(self):
        self.assertEqual(self.running(self.TEXTS), (False, 2))

    def test_a_container_among_them(self):
        box = {99: f"0::/system.slice/docker-{'ab' * 32}.scope\n"}
        self.assertTrue(self.running({**self.TEXTS, **box})[0])

    def test_the_parent_is_looked_at_for_each_process(self):
        judged: dict = {}
        with mock.patch.object(baseline, "_in_arx_cgroup", side_effect=lambda t: "arx" in t) as inside, \
                mock.patch.object(proctable, "cgroup_text", return_value="0::/arx.slice/arx.service\n"), \
                mock.patch.object(selfprotect, "is_arx", side_effect=lambda pid: pid != 7), \
                mock.patch.object(proctable, "stat_fields", return_value=("S", "50")):
            got = [baseline._launched_by_arx(p, judged) for p in (5, 6, 7)]
        self.assertEqual(inside.call_count, 1)
        self.assertEqual(got, [True, True, False])


class TheSameConfigurationNeedsNoSchema(unittest.TestCase):
    def test_only_a_difference_is_judged(self):
        from arx.modules import config_cli
        cfg = {"channels": {"loosen": "confirm"}, "ai": {}}
        with mock.patch.object(config_cli, "_schema", side_effect=config_cli._schema) as schema:
            self.assertEqual(list(selfprotect.config_suspicious(cfg, {"channels": {"loosen": "confirm"}})), [])
            self.assertEqual(schema.call_count, 0)
            self.assertIn("channels.loosen",
                          list(selfprotect.config_suspicious(cfg, {"channels": {"loosen": "code"}})))
            self.assertEqual(schema.call_count, 1)


if __name__ == "__main__":
    unittest.main()
