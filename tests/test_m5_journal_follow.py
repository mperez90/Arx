"""M5.4b · un solo `journalctl -f` para los accesos SSH, no uno por barrido (u24 0,023 %, d13 0,038 % de un núcleo).

El seguidor deja lo nuevo en una cola; el barrido la vacía, la filtra como siempre (`_sshd_entries`, por `_EXE`) y solo
entonces avanza el cursor: una caída no pierde nada. Si el seguidor muere o su cola se llena, ese barrido lee como antes
(por cursor) y el seguidor se rearranca. Se simula journalctl con un proceso que escribe JSON de verdad.
Corre con:  python -m unittest discover -s tests
"""
import shutil  # noqa: E402
import os

os.environ["ARX_LANG"] = "es"

import json
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import runcmd  # noqa: E402
from arx.modules import sensors  # noqa: E402

ENTRIES = [{"__CURSOR": "s=1;i=a", "MESSAGE": "Accepted publickey for ana from 203.0.113.9 port 1 ssh2"},
           {"__CURSOR": "s=1;i=b", "MESSAGE": "Failed password for root from 198.51.100.7 port 2 ssh2"}]


def _fake_journalctl(lines, then_sleep=30):
    code = ("import sys, time\n" + "".join(f"print({json.dumps(json.dumps(e))}, flush=True)\n" for e in lines)
            + f"time.sleep({then_sleep})\n")
    return [sys.executable, "-c", code]


class JournalFollower(unittest.TestCase):
    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        os.environ["ARX_STATE_DIR"], os.environ["ARX_CONFIG_DIR"] = os.path.join(d, "s"), os.path.join(d, "c")
        os.makedirs(os.environ["ARX_STATE_DIR"], exist_ok=True)
        self.cursor = os.path.join(os.environ["ARX_STATE_DIR"], "journal-sshd.cursor")
        with open(self.cursor, "w") as f:
            f.write("s=1;i=0")
        sensors._follow.update(proc=None, lines=[], lost=0, started=0.0, on=False)
        for p in (mock.patch.object(runcmd, "tool", return_value="/usr/bin/journalctl"),
                  mock.patch.object(sensors.os.path, "exists", return_value=True),
                  # 0.1.2 (04-B7): la cola guarda las entradas ya leídas y compactas, no las líneas JSON enteras
                  mock.patch.object(sensors, "_sshd_entries",
                                    side_effect=lambda out: [json.loads(x)["MESSAGE"] for x in out.splitlines() if x]),
                  mock.patch.object(sensors, "_sshd_entries_from",
                                    side_effect=lambda entries: [e["MESSAGE"] for e in entries])):
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(sensors.follow_stop)

    def _start(self, cmd):
        with mock.patch.object(sensors, "_follow_cmd", return_value=cmd) as fc:
            self.assertTrue(sensors.follow_start())
        return fc

    def _wait_queued(self, n, timeout=5):
        end = time.monotonic() + timeout
        while time.monotonic() < end and len(sensors._follow["lines"]) < n:
            time.sleep(0.05)

    def test_it_starts_after_the_saved_cursor(self):
        fc = self._start(_fake_journalctl([]))
        fc.assert_called_once_with("s=1;i=0")
        self.assertEqual(sensors._follow_cmd("s=1;i=0")[-4:-3], ["--after-cursor=s=1;i=0"])

    def test_the_sweep_drains_what_was_followed_and_the_cursor_moves_only_then(self):
        self._start(_fake_journalctl(ENTRIES))
        self._wait_queued(2)
        with open(self.cursor) as f:
            self.assertEqual(f.read(), "s=1;i=0", "el cursor no avanza hasta que el barrido consume")
        got = sensors._journal_sshd_lines()
        self.assertEqual(got, [e["MESSAGE"] for e in ENTRIES])
        with open(self.cursor) as f:
            self.assertEqual(f.read(), "s=1;i=b")
        self.assertEqual(sensors._journal_sshd_lines(), [], "lo consumido no se repite")

    def test_a_dead_follower_falls_back_to_the_cursor_read(self):
        self._start(_fake_journalctl([], then_sleep=0))
        sensors._follow["proc"].wait(timeout=5)

        class R:
            returncode, stdout, stderr = 0, "", ""
        with mock.patch.object(sensors.subprocess, "run", return_value=R()) as run:
            self.assertEqual(sensors._journal_sshd_lines(), [])
        self.assertTrue(any("--after-cursor=s=1;i=0" in " ".join(c.args[0]) for c in run.call_args_list),
                        "sin seguidor vivo, ese barrido lee por cursor como antes")

    def test_a_full_queue_falls_back_once_and_restarts(self):
        self._start(_fake_journalctl([]))
        sensors._follow["lost"] = 3

        class R:
            returncode, stdout, stderr = 0, "", ""
        with mock.patch.object(sensors.subprocess, "run", return_value=R()):
            self.assertEqual(sensors._journal_sshd_lines(), [])
        self.assertTrue(sensors._follow["on"], "se rearranca en el barrido siguiente")

    def test_a_service_installed_later_is_followed_too(self):
        with mock.patch.object(sensors, "_svc_match", return_value=[]):
            self._start(_fake_journalctl(ENTRIES))
            first = sensors._follow["proc"]
            self._wait_queued(2)
            sensors._follow["match_at"] -= sensors.FOLLOW_MATCH_S + 1
            self.assertEqual(len(sensors._follow_drain()), 2)
            self.assertIs(sensors._follow["proc"], first, "sin programas nuevos no se relanza")
        with mock.patch.object(sensors, "_svc_match", return_value=["_EXE=/usr/sbin/mariadbd", "+"]), \
                mock.patch.object(sensors, "_follow_cmd", return_value=_fake_journalctl([])) as fc:
            self.assertEqual(sensors._follow_drain(), [])
            self.assertIs(sensors._follow["proc"], first, "se mira una vez por minuto")
            sensors._follow["match_at"] -= sensors.FOLLOW_MATCH_S + 1
            sensors._follow_drain()
            self.assertIsNot(sensors._follow["proc"], first)
            fc.assert_called_once_with("s=1;i=b")   # desde lo último consumido: no se pierde ni se repite nada

    def test_without_a_follower_nothing_changes(self):
        class R:
            returncode, stdout, stderr = 0, json.dumps(ENTRIES[0]) + "\n", ""
        with mock.patch.object(sensors.subprocess, "run", return_value=R()):
            self.assertEqual(sensors._journal_sshd_lines(), [ENTRIES[0]["MESSAGE"]])


if __name__ == "__main__":
    unittest.main()
