"""0.1.3 · un fichero desviado con dpkg-divert es del paquete que lo trajo con su nombre original, y una acción de
dpkg.log sin línea final deja de contar cuando dpkg ya no está en marcha.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import hashlib  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from pathlib import Path  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import aptchain, pkgdb, pkgtx, provenance, users  # noqa: E402
from arx.modules.response import policy  # noqa: E402

TOOL, REAL = "/usr/bin/tool", "/usr/bin/tool.real"


def _env(case):
    d = tempfile.mkdtemp()
    case.addCleanup(shutil.rmtree, d, True)
    for k, sub in (("ARX_CONFIG_DIR", "c"), ("ARX_STATE_DIR", "s")):
        old = os.environ.get(k)
        os.environ[k] = os.path.join(d, sub)
        case.addCleanup(lambda k=k, old=old: os.environ.__setitem__(k, old) if old is not None
                        else os.environ.pop(k, None))
    return Path(d)


class Host(unittest.TestCase):
    """Dos paquetes: «base» trae /usr/bin/tool, y «wrap» lo aparta a tool.real para poner el suyo."""

    def setUp(self):
        self.d = _env(self)
        self.info = self.d / "info"
        self.info.mkdir()
        (self.d / "status").write_text("x\n")
        for p in (mock.patch.object(pkgdb, "STATUS", str(self.d / "status")),
                  mock.patch.object(pkgdb, "UPDATES", str(self.d / "updates")),
                  mock.patch.object(pkgdb, "DIVERSIONS", str(self.d / "diversions")),
                  mock.patch.object(pkgdb, "INFO_DIR", str(self.info)),
                  mock.patch.object(aptchain, "DPKG_INFO", str(self.info)),
                  mock.patch.object(pkgdb, "NO_PROCESSES", True),
                  mock.patch.object(pkgdb, "LIST_SCANS_PER_MIN", 1000)):
            p.start()
            self.addCleanup(p.stop)
        self.pkg("base", {TOOL: b"base", "/bin/old": b"old"})
        self.pkg("wrap", {TOOL: b"wrap"})
        self.divert("wrap")
        pkgdb.clear()
        users._claims_memo.clear()

    def pkg(self, name, files):
        (self.info / f"{name}.list").write_text("/.\n" + "".join(f"{f}\n" for f in files))
        (self.info / f"{name}.md5sums").write_text(
            "".join(f"{hashlib.md5(c).hexdigest()}  {f[1:]}\n" for f, c in files.items()))

    def divert(self, by, orig=TOOL, to=REAL):
        (self.d / "diversions").write_text(f"{orig}\n{to}\n{by}\n")
        pkgdb.clear()
        users._claims_memo.clear()

    def test_each_name_has_its_owner(self):
        self.assertEqual(pkgdb.owners([TOOL, REAL]), {TOOL: "wrap", REAL: "base"})
        self.assertEqual(pkgdb.owners_in_lists([TOOL, REAL]), {TOOL: "wrap", REAL: "base"})

    def test_the_answer_of_dpkg_query_is_read_the_same_way(self):
        out = (f"diversion by wrap from: {TOOL}\ndiversion by wrap to: {REAL}\nbase, wrap: {TOOL}\n")
        with mock.patch.object(pkgdb, "NO_PROCESSES", False), \
                mock.patch.object(pkgdb, "_q", lambda argv, timeout, ok=(0,): out):
            self.assertEqual(pkgdb.owners([TOOL, REAL]), {TOOL: "wrap", REAL: "base"})

    def on_disk(self, *names):
        p = mock.patch.object(pkgdb, "_there", lambda path: path in names)
        p.start()
        self.addCleanup(p.stop)

    def test_a_diversion_that_did_not_move_the_file_leaves_its_owner(self):
        """`dpkg-divert --local --no-rename`: el fichero sigue en su sitio y es de su paquete."""
        self.divert(":")
        (self.info / "wrap.list").unlink()
        self.on_disk(TOOL)
        pkgdb.clear()
        self.assertEqual(pkgdb.owners([TOOL])[TOOL], "base")
        self.assertEqual(pkgdb.owners_in_lists([TOOL])[TOOL], "base")
        self.assertIn(TOOL, pkgdb.names(TOOL, "base"))
        self.assertEqual(pkgdb.placed(TOOL, "base"), TOOL)
        self.on_disk(TOOL, REAL)
        pkgdb.clear()
        self.assertEqual(pkgdb.placed(TOOL, "base"), REAL)

    def test_the_package_is_checked_where_its_file_is(self):
        self.divert(":")
        root = self.d / "root"
        for rel, data in (("usr/bin/tool", b"base"), ("bin/old", b"old")):
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_bytes(data)
        with mock.patch.object(provenance, "PKG_ROOT", str(root)), \
                mock.patch.object(provenance, "_md5sums_files", lambda pkg: [str(self.info / f"{pkg}.md5sums")]), \
                mock.patch.object(provenance, "_sealed_manifest", lambda *a: None):
            self.assertEqual(provenance.verify_package("base"), ([], []))
            (root / "usr/bin/tool").write_bytes(b"other")
            self.assertEqual(provenance.verify_package("base"), ([TOOL], []))

    def test_a_local_diversion_leaves_the_name_without_owner(self):
        self.divert(":")
        self.on_disk(TOOL, REAL)
        (self.info / "wrap.list").unlink()
        self.assertEqual(pkgdb.owners([TOOL, REAL]), {TOOL: None, REAL: "base"})

    def test_without_diversions_nothing_changes(self):
        (self.d / "diversions").write_text("")
        pkgdb.clear()
        self.assertEqual(pkgdb.owners([TOOL, REAL]), {TOOL: "base", REAL: None})
        self.assertEqual(pkgdb.names(TOOL, "base"), pkgdb.variants(TOOL))

    def test_merged_usr_and_diversion_together(self):
        self.divert(":", "/bin/old", "/bin/old.real")
        self.on_disk("/bin/old.real")
        self.assertEqual(pkgdb.owner("/usr/bin/old.real"), "base")
        self.assertIsNone(pkgdb.owner("/usr/bin/old"))
        self.assertEqual(pkgdb.owner(TOOL), "base")

    def test_the_digest_is_the_one_under_the_original_name(self):
        base, wrap = str(self.info / "base.md5sums"), str(self.info / "wrap.md5sums")
        self.assertEqual(users._md5_line(base, REAL), hashlib.md5(b"base").hexdigest())
        self.assertIsNone(users._md5_line(base, TOOL))
        self.assertEqual(users._md5_line(wrap, TOOL), hashlib.md5(b"wrap").hexdigest())
        got = users._claims_for([TOOL, REAL])
        self.assertEqual([[c[0] for c in got[p]] for p in (TOOL, REAL)], [["wrap"], ["base"]])
        with mock.patch.object(provenance, "_md5sums_files", lambda pkg: [str(self.info / f"{pkg}.md5sums")]), \
                mock.patch.object(provenance, "_sealed_manifest", lambda *a: None):
            self.assertEqual(provenance.expected_digests(REAL, "base"), {("md5", hashlib.md5(b"base").hexdigest())})
            self.assertIsNone(provenance.expected_digests(TOOL, "base"))

    def test_the_package_is_whole_with_its_file_moved(self):
        root = self.d / "root"
        for rel, data in (("usr/bin/tool", b"wrap"), ("usr/bin/tool.real", b"base"), ("bin/old", b"old")):
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_bytes(data)
        with mock.patch.object(provenance, "PKG_ROOT", str(root)), \
                mock.patch.object(provenance, "_md5sums_files", lambda pkg: [str(self.info / f"{pkg}.md5sums")]), \
                mock.patch.object(provenance, "_sealed_manifest", lambda *a: None):
            self.assertEqual(provenance.verify_package("base"), ([], []))
            self.assertEqual(provenance.verify_package("wrap"), ([], []))
            (root / "usr/bin/tool.real").write_bytes(b"other")
            self.assertEqual(provenance.verify_package("base"), (["/usr/bin/tool.real"], []))


class OpenWindow(unittest.TestCase):
    def setUp(self):
        _env(self)
        pkgtx.clear_cache()
        self.addCleanup(pkgtx.clear_cache)
        self.now = time.time()
        self.running = False
        p = mock.patch.object(policy, "_package_manager_running", lambda *a, **k: self.running)
        p.start()
        self.addCleanup(p.stop)

    def line(self, ago, text):
        return time.strftime("%Y-%m-%d %H:%M:%S ", time.localtime(self.now - ago)) + text

    def log(self, *lines):
        got = pkgtx._parse([self.line(*x) for x in lines])
        p = mock.patch.object(pkgtx, "windows", lambda: got)
        p.start()
        self.addCleanup(p.stop)

    def test_an_interrupted_action_stops_covering(self):
        self.log((7200, "startup archives unpack"), (7200, "upgrade a:arm64 1 2"), (7190, "status half-installed a:arm64 1"))
        self.assertFalse(pkgtx._any_window(self.now))
        self.assertTrue(pkgtx._any_window(self.now - 7180))
        self.assertIsNone(pkgtx.transaction("a", self.now))
        self.assertIsNotNone(pkgtx.transaction("a", self.now - 7180)["t1"])   # ya acabó: no hay que esperar su final

    def test_a_long_one_still_covers_while_it_runs(self):
        self.running = True
        self.log((7200, "startup packages configure"), (7200, "configure a:arm64 2 1"))
        self.assertTrue(pkgtx._any_window(self.now))
        self.assertIsNone(pkgtx.transaction("a", self.now)["t1"])

    def test_the_next_run_of_dpkg_closes_the_one_before(self):
        self.running = True
        self.log((7200, "startup archives unpack"), (7200, "upgrade a:arm64 1 2"), (100, "startup packages configure"),
                 (100, "configure b:arm64 2 1"), (99, "status installed b:arm64 2"))
        self.assertIsNone(pkgtx.transaction("a", self.now))
        self.assertFalse(pkgtx._any_window(self.now))

    def test_a_package_that_waits_for_the_triggers_of_another_has_finished_its_own(self):
        for state in ("triggers-awaited", "triggers-pending"):
            self.log((100, "startup packages configure"), (100, "configure a:arm64 2 <none>"),
                     (99, "status half-configured a:arm64 2"), (98, f"status {state} a:arm64 2"),
                     (50, "startup packages configure"), (50, "trigproc b:arm64 1 <none>"),
                     (48, "status installed b:arm64 1"), (48, "status installed a:arm64 2"))
            w = pkgtx.transaction("a", self.now - 99.5)
            self.assertEqual((w["kind"], w.get("cut"), int(self.now - w["t1"])), ("configure", None, 98), state)


if __name__ == "__main__":
    unittest.main()
