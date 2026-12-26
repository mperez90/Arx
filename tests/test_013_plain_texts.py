"""Textos para una persona: el fallo de red en palabras y el texto de la IA sin marcas en la consola."""
import os
import shutil
import socket
import sys
import tempfile
import unittest
import urllib.error
from unittest import mock

os.environ["ARX_LANG"] = "es"
_dir = tempfile.mkdtemp()
os.environ["ARX_CONFIG_DIR"] = os.path.join(_dir, "cfg")
os.environ["ARX_STATE_DIR"] = os.path.join(_dir, "state")
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src"))

from arx.modules import doctor, guard  # noqa: E402


def tearDownModule():
    shutil.rmtree(_dir, ignore_errors=True)


class CollectorReason(unittest.TestCase):
    def test_the_reason_is_said_in_words(self):
        for cause, words in ((socket.gaierror(-2, "Name or service not known"), "el nombre no se resuelve"),
                             (TimeoutError(), "no contesta a tiempo"),
                             (ConnectionRefusedError(), "conexión rechazada"),
                             (OSError(101, "Network is unreachable"), "la conexión falló")):
            with mock.patch.object(doctor.urllib.request, "urlopen", side_effect=urllib.error.URLError(cause)):
                detail = doctor._healthz("https://example.invalid/v1")["detail"]
            self.assertEqual(detail, f"colector inalcanzable ({words})")


class ConsoleText(unittest.TestCase):
    def test_marks_go_and_words_stay(self):
        said = "## Resumen\n**Grave**: mira `sudo arx doctor` en /var/log/**/x y a_b * 2"
        self.assertEqual(guard._console_text(said),
                         "Resumen\nGrave: mira sudo arx doctor en /var/log/**/x y a_b * 2")


if __name__ == "__main__":
    unittest.main()
