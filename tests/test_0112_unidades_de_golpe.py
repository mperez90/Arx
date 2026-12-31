"""0.1.2 · C8-1: las unidades de Arx se sustituyen de golpe (un temporal en su directorio, al disco, y rename encima).

Con write_text, un disco lleno o un corte a mitad dejaban la unidad vacía o a medias, y la actualización siguiente ya no
la reconocía como de Arx (_units_to_refresh la da por tocada) ni la reparaba. Y escribir encima del inodo es lo que la
autoprotección de los ficheros de Arx no deja: lo que juzgan los sellos se reemplaza.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import errno  # noqa: E402
import json  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from pathlib import Path  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import config  # noqa: E402
from arx.modules import custodyboot, dnsearly, gate, safepath, service, tpmlock  # noqa: E402

EXEC = "/usr/bin/python3 -I -S /usr/lib/arx/arx.pyz"


class _Dir(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(__import__("shutil").rmtree, self.d, True)
        self.unit = self.d / "arx-gate.service"
        self.unit.write_text("la de antes\n")

    def left(self):
        return sorted(p.name for p in self.d.iterdir())


class TheUnitIsReplacedWhole(_Dir):
    def test_a_new_inode_with_the_whole_text_and_its_mode(self):
        before = self.unit.stat().st_ino
        service.write_unit(self.unit, "[Unit]\nDescription=x\n")
        st = self.unit.stat()
        self.assertEqual(self.unit.read_text(), "[Unit]\nDescription=x\n")
        self.assertNotEqual(st.st_ino, before)
        self.assertEqual(st.st_mode & 0o7777, 0o644)
        self.assertEqual(self.left(), ["arx-gate.service"])

    def test_a_full_disk_leaves_the_old_one_whole_and_no_temporary(self):
        def full(fd, data):
            os.write(fd, b"[Un")
            raise OSError(errno.ENOSPC, "No space left on device")
        with mock.patch.object(safepath, "_write", full):
            with self.assertRaises(OSError):
                service.write_unit(self.unit, "[Unit]\nDescription=x\n")
        self.assertEqual(self.unit.read_text(), "la de antes\n")
        self.assertEqual(self.left(), ["arx-gate.service"])

    def test_a_link_in_its_place_is_replaced_not_followed(self):
        target = self.d / "otra"
        target.write_text("de otro\n")
        self.unit.unlink()
        self.unit.symlink_to(target)
        service.write_unit(self.unit, "[Unit]\n")
        self.assertFalse(self.unit.is_symlink())
        self.assertEqual(target.read_text(), "de otro\n")


class TheWritersOfArxsUnits(_Dir):
    def test_the_gate_unit(self):
        early = self.d / "arx-tpm-lock.service"
        with mock.patch.object(gate, "UNIT_PATH", str(self.unit)), mock.patch.object(tpmlock, "UNIT_PATH", str(early)), \
                mock.patch.object(custodyboot, "UNIT_PATH", str(self.d / custodyboot.UNIT)), \
                mock.patch.object(service, "systemctl", lambda *a, **k: None), \
                mock.patch.object(service, "_systemd_available", lambda: True), \
                mock.patch.object(service, "_is_root", lambda: True), \
                mock.patch.object(service, "_seal_extra", lambda paths, add: None):
            before = self.unit.stat().st_ino
            self.assertTrue(gate.install_unit(EXEC))
        self.assertEqual(self.unit.read_text(), gate.unit_text(EXEC))
        self.assertNotEqual(self.unit.stat().st_ino, before)

    def test_the_dns_watch_unit(self):
        unit = self.d / "arx-dnsearly.service"
        with mock.patch.object(dnsearly, "UNIT_PATH", str(unit)), \
                mock.patch.object(service, "_systemd_available", lambda: True), \
                mock.patch.object(service, "_is_root", lambda: True), \
                mock.patch.object(service, "_seal_extra", lambda paths, add: None):
            self.assertTrue(dnsearly.install_unit(EXEC, start=False))
        self.assertEqual(unit.read_text(), dnsearly.unit_text(EXEC))

    def test_an_update_that_cannot_write_keeps_the_sealed_unit_and_its_seal(self):
        state = self.d / "state"
        state.mkdir()
        seal = {str(self.unit): service._sha(str(self.unit))}
        (state / "self.json").write_text(json.dumps(seal))

        def full(fd, data):
            raise OSError(errno.ENOSPC, "No space left on device")
        with mock.patch.object(config, "state_dir", lambda: state), mock.patch.object(safepath, "_write", full):
            done, failed = service.place_units({str(self.unit): "la nueva\n"})
        self.assertEqual((done, [p for p, _e in failed]), ([], [str(self.unit)]))
        self.assertEqual(self.unit.read_text(), "la de antes\n")
        self.assertEqual(json.loads((state / "self.json").read_text()), seal)   # sigue sellada: la próxima la reconoce


if __name__ == "__main__":
    unittest.main()
