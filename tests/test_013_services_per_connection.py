"""Las unidades que systemd crea por conexión cuentan como su plantilla en el inventario de servicios."""
from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from arx.modules import baseline, recon  # noqa: E402

PER_CONNECTION = (
    "sshd@7-3:22-2:2190847.service",                         # vsock
    "sshd@12-4711-3:22-2:2190847.service",                   # vsock, con cookie
    "sshd@0-192.0.2.10:22-198.51.100.7:51514.service",
    "sshd@3-8812-192.0.2.10:22-198.51.100.7:51514.service",
    "sshd@1-2001:db8::10:22-2001:db8::7:51514.service",
    "sshd@5-1234-1000.service",                              # socket local: pid y uid
    "sshd@5-991-1234-1000.service",
    "sshd@5-unknown.service",
)
ITS_OWN = ("getty@tty1.service", "postgresql@17-main.service", "user@1000.service", "sshd.service", "sshd@.service",
           "backup@daily-1.service", "wg-quick@wg0.service", "@7-3:22-2:9.service",
           "sshd@7-3:22-2:9.socket", "sshd@7-3:22-2:9.service.service", "sshd@7-3:22-2:9\n.service")


class PerConnection(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        for p in (mock.patch.object(baseline, "_INSTANCE_DIRS", (str(self.dir),)),
                  mock.patch.object(baseline, "_own_services", lambda: set())):
            p.start()
            self.addCleanup(p.stop)

    def new(self, known, seen):
        with mock.patch.object(recon, "collect_services", lambda: list(seen)):
            snap = {"sets": {"services": baseline._services()}, "gauges": {}}
        return [a["item"] for a in baseline.compare({"sets": {"services": known}, "gauges": {}}, snap)]

    def test_a_connection_is_its_template(self):
        for name in PER_CONNECTION:
            self.assertEqual(baseline._service_name(name), "sshd@.service", name)

    def test_any_other_unit_keeps_its_name(self):
        for name in ITS_OWN:
            self.assertEqual(baseline._service_name(name), name)

    def test_the_next_connections_are_not_new_services(self):
        self.assertEqual(self.new(["sshd@.service"], PER_CONNECTION), [])

    def test_a_baseline_sealed_with_a_connection_knows_the_template(self):
        self.assertEqual(self.new(["sshd@1-3:22-2:77.service"], PER_CONNECTION), [])

    def test_an_unknown_template_is_told_once(self):
        self.assertEqual(self.new(["ssh.service"], PER_CONNECTION), ["sshd@.service"])

    def test_an_instance_with_its_own_file_is_told_by_its_name(self):
        name = PER_CONNECTION[0]
        for own in (name, name + ".d"):
            with self.subTest(own=own):
                (self.dir / own).mkdir()
                self.assertEqual(self.new(["sshd@.service"], [name, PER_CONNECTION[2]]), [name])
                os.rmdir(self.dir / own)

    def test_the_nameless_units_of_systemd_run_are_not_services(self):
        self.assertEqual(self.new([], ["run-p4242-i987654.service", "run-p4242.service", "run-r0123456789abcdef.service"]),
                         [])
        self.assertEqual(self.new([], ["run-parts.service", "run-p1x.service"]), ["run-parts.service", "run-p1x.service"])


if __name__ == "__main__":
    unittest.main()
