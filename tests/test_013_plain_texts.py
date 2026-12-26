"""Textos para una persona: el fallo de red en palabras y el texto de la IA sin marcas en la consola."""
import os
import socket
import ssl
import sys
import unittest
import urllib.error
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src"))

from arx.modules import doctor, guard  # noqa: E402
from arx.modules.response import policy  # noqa: E402


class CollectorReason(unittest.TestCase):
    def test_the_reason_is_said_in_words(self):
        for cause, words in ((socket.gaierror(-2, "Name or service not known"), "el nombre no se resuelve"),
                             (TimeoutError(), "no contesta a tiempo"),
                             (ConnectionRefusedError(), "conexión rechazada"),
                             (ssl.SSLError(1, "CERTIFICATE_VERIFY_FAILED"), "la conexión segura no llegó a establecerse"),
                             (OSError(101, "Network is unreachable"), "la conexión falló")):
            with mock.patch.object(doctor.urllib.request, "urlopen", side_effect=urllib.error.URLError(cause)):
                detail = doctor._healthz("https://example.invalid/v1")["detail"]
            self.assertEqual(detail, f"colector inalcanzable ({words})")


class ConsoleText(unittest.TestCase):
    def test_marks_go_and_words_stay(self):
        said = "## Resumen\n**Grave**: mira `sudo arx doctor` en /var/log/**/x y a_b * 2"
        self.assertEqual(guard._console_text(said),
                         "Resumen\nGrave: mira sudo arx doctor en /var/log/**/x y a_b * 2")
        self.assertEqual(guard._console_text("cambió **/etc/passwd**; mira /srv/**/conf/**/x"),
                         "cambió /etc/passwd; mira /srv/**/conf/**/x")


class SuspendedText(unittest.TestCase):
    def test_only_what_resumes_by_itself_promises_it(self):
        """07-#8: lo que se retiene no dice que se reanuda al caducar, y lo que se reanuda lo dice."""
        shell = {"kind": "reverse_shell", "sev": "crit", "target": {"pid": 7}}
        stop = {"tool": "sigstop", "pids": [7]}
        self.assertTrue(policy._hold_worthy(shell, stop))
        self.assertIn("hasta que alguien decida", policy._suspended_text(shell, stop, 1))
        self.assertNotIn("SIGCONT", policy._suspended_text(shell, stop, 1))
        doubt = {"kind": "processes", "sev": "high", "harm": []}
        self.assertFalse(policy._hold_worthy(doubt, stop))
        self.assertIn("SIGCONT", policy._suspended_text(doubt, stop, 1))


if __name__ == "__main__":
    unittest.main()
