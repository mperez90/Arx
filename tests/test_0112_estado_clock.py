"""0.1.2 · pista «estado» · 04-M7: un salto del reloj de pared (NTP, una VM restaurada, `date -s`) no vence de golpe
todos los bloqueos, ni los alarga, ni vacía o atasca el freno: el guardián compara la pared con CLOCK_BOOTTIME en cada
vuelta y mueve los plazos persistidos lo mismo que saltó. Lo que vive en memoria del proceso va por el monotónico.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from datetime import timedelta  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import recon, response  # noqa: E402

BOOT = "4f1c0e2a-0000-4000-8000-000000000001"


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        for k, sub in (("ARX_CONFIG_DIR", "cfg"), ("ARX_STATE_DIR", "state"), ("ARX_RUN_DIR", "run")):
            old = os.environ.get(k)
            os.environ[k] = os.path.join(self.tmp, sub)
            self.addCleanup(lambda k=k, old=old: os.environ.__setitem__(k, old) if old is not None
                            else os.environ.pop(k, None))
        self.reverted = []
        for obj, name, value in ((response, "_is_linux_root", lambda: True),
                                 (response, "_apply_revert", lambda rv: self.reverted.append(rv) or "ok")):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)

    def block(self, ip, minutes, now):
        response.register_block({"kind": "auth_bruteforce", "fp_key": f"b|{ip}", "detail": ip},
                                {"tool": "nft_ip", "ip": ip}, ttl_min=minutes, now=now)


class Jumps(Base):
    def test_a_forward_jump_does_not_expire_every_block_at_once(self):
        """NTP adelanta dos días: antes, todos los bloqueos vencían y se revertían en el mismo barrido."""
        t0 = response._now()
        self.block("198.51.100.1", 60, t0)
        self.block("198.51.100.2", 360, t0)
        response.note_clock(wall=t0.timestamp(), boot=1000.0, boot_id=BOOT)
        jumped = t0 + timedelta(days=2, seconds=30)            # 30 s de verdad, dos días de pared
        self.assertAlmostEqual(response.note_clock(wall=jumped.timestamp(), boot=1030.0, boot_id=BOOT), 2 * 86400, 0)
        self.assertEqual(response.expire_blocks(jumped), [])
        self.assertEqual(self.reverted, [])
        # y cuando de verdad pasa su hora, vence
        later = jumped + timedelta(minutes=61)
        self.assertEqual([b["revert"]["ip"] for b in response.expire_blocks(later)], ["198.51.100.1"])

    def test_a_backward_jump_does_not_make_a_block_last_longer(self):
        t0 = response._now()
        self.block("198.51.100.3", 60, t0)
        response.note_clock(wall=t0.timestamp(), boot=5000.0, boot_id=BOOT)
        back = t0 - timedelta(days=1)
        response.note_clock(wall=back.timestamp() + 10, boot=5010.0, boot_id=BOOT)
        expired = response.expire_blocks(back + timedelta(minutes=61))   # una hora de verdad después de bloquear
        self.assertEqual([b["revert"]["ip"] for b in expired], ["198.51.100.3"])

    def test_the_brake_is_neither_emptied_nor_stuck_by_a_jump(self):
        t0 = response._now()
        for _ in range(response.CLASS_LIMIT["net"]):
            response._note_action(t0, finding={"kind": "auth_bruteforce", "target": {"ip": "198.51.100.9"}})
        f = {"kind": "port_scan", "target": {"ip": "198.51.100.10"}}
        self.assertTrue(response.breaker_tripped(t0, "high", f))
        response.note_clock(wall=t0.timestamp(), boot=10.0, boot_id=BOOT)
        jumped = t0 + timedelta(hours=3)
        response.note_clock(wall=jumped.timestamp() + 5, boot=15.0, boot_id=BOOT)
        self.assertTrue(response.breaker_tripped(jumped, "high", f))     # sigue siendo la misma hora de verdad
        response.note_clock(wall=t0.timestamp() + 20, boot=35.0, boot_id=BOOT)   # y vuelve atrás
        self.assertFalse(response.breaker_tripped(t0 + timedelta(hours=1, minutes=1), "high", f))

    def test_the_recidivism_memory_moves_with_the_clock(self):
        t0 = response._now()
        response._strike("198.51.100.11", t0)
        response.note_clock(wall=t0.timestamp(), boot=10.0, boot_id=BOOT)
        jumped = t0 + timedelta(days=40)
        response.note_clock(wall=jumped.timestamp(), boot=11.0, boot_id=BOOT)
        self.assertEqual(response.repeat_ttl("198.51.100.11", jumped), 360)   # no la olvidó por un salto de 40 días

    def test_drift_and_a_new_boot_move_nothing(self):
        t0 = response._now()
        self.block("198.51.100.4", 60, t0)
        before = response._load_blocks()[0]["expires_at"]
        response.note_clock(wall=t0.timestamp(), boot=100.0, boot_id=BOOT)
        self.assertIsNone(response.note_clock(wall=t0.timestamp() + 3600 + 2, boot=3700.0, boot_id=BOOT))   # 2 s
        # una semana parado (mismo arranque) con 500 ppm de deriva de NTP: no es un salto
        self.assertIsNone(response.note_clock(wall=t0.timestamp() + 3602 + 604800 + 300, boot=3700.0 + 604800,
                                              boot_id=BOOT))
        self.assertIsNone(response.note_clock(wall=t0.timestamp() + 10 * 86400, boot=5.0, boot_id="otro-arranque"))
        self.assertEqual(response._load_blocks()[0]["expires_at"], before)

    def test_the_jump_is_said(self):
        seen = []
        with mock.patch.object(response, "record", lambda e: seen.append(e)):
            response.note_clock(wall=1_000_000.0, boot=10.0, boot_id=BOOT)
            response.note_clock(wall=1_000_000.0 + 7200, boot=20.0, boot_id=BOOT)
        self.assertEqual([e["kind"] for e in seen], ["clock_jump"])
        self.assertIn("7190 s", seen[0]["detail"])


class ProcessMemoryIsMonotonic(Base):
    def test_two_sightings_seconds_apart_across_a_wall_jump_are_not_a_long_peer(self):
        """Lo que vive en memoria del proceso (quién ya hablaba con el servidor) va por el monotónico: con la pared,
        dos vistas a segundos de distancia con un salto en medio eran «trato largo» y un escaneo suyo no se frenaba."""
        response._inbound.clear()
        self.addCleanup(response._inbound.clear)
        conns = [{"remote_ip": "198.51.100.80", "local_port": 443, "state": "ESTABLISHED"}]
        wall = [time.time()]
        with mock.patch.object(recon, "collect_ports", lambda: [{"proto": "tcp", "local": "0.0.0.0:443"}]), \
                mock.patch.object(recon, "collect_connections", lambda: list(conns)), \
                mock.patch.object(response.time, "time", lambda: wall[0]):
            response.note_inbound_peers()
            wall[0] += 3 * 3600                                   # NTP adelanta tres horas entre dos barridos
            response.note_inbound_peers()
            self.assertFalse(response._handshaked_before("198.51.100.80"))


if __name__ == "__main__":
    unittest.main()
