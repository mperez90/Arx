"""Lo que el paquete deja en la línea base al instalar una versión anterior (packaging/pkg-stop.sh, arx_trim_groups): sin
los grupos de ficheros que esa versión no conoce, que daría por borrados.

Corre con:  python -m unittest discover -s tests
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "src"))

from arx.modules import integrity  # noqa: E402

SINCE = {"0.1.0": integrity.GROUPS_0_1_0, "0.1.2": integrity.GROUPS_0_1_2, "0.1.3": integrity.GROUPS_0_1_3}
DROPIN = "/etc/systemd/system/x.service.d/10-arx.conf"


def _script() -> str:
    with open(os.path.join(HERE, "..", "packaging", "pkg-stop.sh"), encoding="utf-8", newline="\n") as f:
        return f.read()


class TheBaselineForAnOlderVersion(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.path = os.path.join(self.d, "baseline.json")
        self.sh = _script().replace("/var/lib/arx/baseline.json", self.path)
        self.groups = [g for gs in SINCE.values() for g in gs]
        files = {f"/etc/{g}": {"sha256": "a" * 64, "g": g} for g in ("passwd", *self.groups)}
        self.base = {"sets": {"listen_ports": ["tcp 22 all"]}, "integrity_files": {**files, DROPIN: {"g": "systemd"}},
                     "meta": {"sealed": True, "integrity_groups": ["passwd", "systemd", *self.groups]}}
        self.write(self.base)

    def write(self, d):
        with open(self.path, "w", encoding="utf-8", newline="\n") as f:
            f.write(d if isinstance(d, str) else json.dumps(d))
        os.chmod(self.path, 0o600)

    def trim(self, to):
        subprocess.run(["sh", "-c", f'{self.sh}\narx_downgrade_dropins="{DROPIN}"\narx_downgrade_units=""\narx_trim_groups "$1"',
                        "sh", to], check=True)
        with open(self.path, encoding="utf-8") as f:
            return f.read()

    def test_the_groups_of_each_version_are_those_of_the_program(self):
        got = {}
        for ver, names in re.findall(r'^    \((\d+, \d+, \d+)\): ((?:"[^"]*"\s*)+),$', self.sh, re.M):
            got[ver.replace(", ", ".")] = tuple("".join(re.findall(r'"([^"]*)"', names)).split())
        self.assertEqual({v: sorted(g) for v, g in got.items()}, {v: sorted(g) for v, g in SINCE.items()})

    def test_only_what_the_older_version_does_not_know_goes(self):
        for to, gone in (("0.0.9.2", ("0.1.0", "0.1.2", "0.1.3")), ("0.1.1.1", ("0.1.2", "0.1.3")), ("0.1.1.1-1", ("0.1.2", "0.1.3")),
                         ("0.1.2~rc3-1", ("0.1.2", "0.1.3")), ("0.1.2", ("0.1.3",)), ("0:0.1.2-1", ("0.1.3",)), ("0.1.3~rc1", ("0.1.3",)),
                         ("0.1.3", ()), ("0.1.10", ())):
            with self.subTest(to=to):
                self.write(self.base)
                d = json.loads(self.trim(to))
                out = {g for v in gone for g in SINCE[v]}
                self.assertEqual(set(d["integrity_files"]), {k for k, v in self.base["integrity_files"].items() if v["g"] not in out} - {DROPIN})
                self.assertEqual(d["meta"]["integrity_groups"], [g for g in self.base["meta"]["integrity_groups"] if g not in out])
                self.assertEqual((d["sets"], d["meta"]["sealed"]), (self.base["sets"], True))
                self.assertEqual(os.stat(self.path).st_mode & 0o777, 0o600)
                self.assertEqual(os.listdir(self.d), ["baseline.json"])
                self.assertEqual(json.loads(self.trim(to)), d)                    # otra vez, lo mismo

    def test_what_cannot_be_read_is_left_as_it_is(self):
        for raw in ("", "{", "[]", '{"integrity_files": []}', '{"integrity_files": {"/a": {"g": "boot"}}}'):
            with self.subTest(raw=raw):
                self.write(raw)
                self.assertEqual(self.trim("0.1.1.1"), raw)

    def test_without_a_version_nothing_changes(self):
        for to in ("", "unknown"):
            self.assertEqual(json.loads(self.trim(to)), self.base)


if __name__ == "__main__":
    unittest.main()
