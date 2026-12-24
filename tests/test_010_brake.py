"""v0.1.0 · W0 · el freno de seguridad es por clase y por origen, con un techo total.

Antes había un solo freno de 5 acciones por hora y el README lo admitía: «An attacker can exhaust the safety brake
for non-critical findings». Cinco IP escaneando bastaban para que un ejecutable malicioso después ya no se
contuviera. Ahora:
  · cada clase (red, procesos, servicios, otros) tiene su cupo: el ruido de red no deja ciego a lo de procesos;
  · un mismo origen (IP, unidad, ejecutable) no gasta más de PER_ORIGIN_LIMIT por hora;
  · los críticos tienen CRIT_RESERVE extra en cada nivel;
  · MAX_TIER1_PER_HOUR es el techo total: Arx nunca se desboca;
  · el registro antiguo (solo horas) sigue contando, en «other».
Corre con:  python -m unittest discover -s tests
"""
import os
import shutil

os.environ["ARX_LANG"] = "es"

import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from datetime import datetime, timedelta, timezone  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import config  # noqa: E402
from arx.modules import response as r  # noqa: E402
from unittest import mock  # noqa: E402

NOW = datetime(2026, 12, 7, 18, 0, tzinfo=timezone.utc)


def scan(ip, sev="high"):
    return {"kind": "port_scan", "sev": sev, "target": {"ip": ip}, "detail": f"escaneo desde {ip}",
            "fp_key": f"port_scan|{ip}"}


def exe(path, sev="high"):
    return {"kind": "unexpected_exec", "sev": sev, "target": {"exe": path, "unit": "app.service"},
            "detail": f"ejecución inesperada {path}", "fp_key": f"unexpected_exec|{path}"}


class Brake(unittest.TestCase):
    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        os.environ["ARX_STATE_DIR"] = os.path.join(d, "s")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(d, "c")

    def spend(self, finding, n=1, now=NOW):
        for _ in range(n):
            r._note_action(now, finding=finding)

    def test_one_local_origin_cannot_take_more_than_its_share(self):
        f = exe("/tmp/.x")
        self.spend(f, r.PER_ORIGIN_LIMIT)
        self.assertTrue(r.breaker_tripped(NOW, "high", f))
        self.assertFalse(r.breaker_tripped(NOW, "high", {"kind": "unexpected_exec", "target": {"unit": "otra.service"}}))

    def test_a_chained_attack_from_one_ip_is_contained_at_every_step(self):
        """Lab 6b: escaneo, fuerza bruta, shell bash y shell python desde la MISMA IP: la cuarta también se contiene."""
        ip = "203.0.113.9"
        for kind in ("port_scan", "auth_bruteforce", "reverse_shell"):
            self.spend({"kind": kind, "target": {"ip": ip}})
        self.assertFalse(r.breaker_tripped(NOW, "high", {"kind": "reverse_shell", "target": {"ip": ip,
                                                                                           "exe": "/usr/bin/python3"}}))

    def test_network_noise_does_not_blind_process_containment(self):
        for i in range(r.CLASS_LIMIT["scan"]):   # H3: los escaneos tienen su propio cupo
            self.spend(scan(f"198.51.100.{i}"))
        self.assertTrue(r.breaker_tripped(NOW, "high", scan("198.51.100.250")))
        self.assertFalse(r.breaker_tripped(NOW, "high", exe("/tmp/.x")))

    def test_criticals_keep_a_reserve_at_every_level(self):
        f = {"kind": "unexpected_exec", "target": {"exe": "/tmp/.x"}}
        self.spend(f, r.PER_ORIGIN_LIMIT)
        self.assertTrue(r.breaker_tripped(NOW, "high", f))
        self.assertFalse(r.breaker_tripped(NOW, "crit", f))
        self.spend(f, r.CRIT_RESERVE)
        self.assertTrue(r.breaker_tripped(NOW, "crit", f))

    def test_the_total_ceiling_holds_whatever_the_mix(self):
        for i in range(r.MAX_TIER1_PER_HOUR):
            self.spend({"kind": f"k{i % 7}", "target": {"user": f"u{i}"}})
        self.assertTrue(r.breaker_tripped(NOW, "high", exe("/tmp/nuevo")))
        self.assertTrue(r.breaker_tripped(NOW))  # lo que ven status y Telegram

    def test_actions_older_than_an_hour_do_not_count(self):
        f = scan("203.0.113.9")
        self.spend(f, r.PER_ORIGIN_LIMIT, now=NOW - timedelta(minutes=61))
        self.assertFalse(r.breaker_tripped(NOW, "high", f))

    def test_the_old_log_format_still_counts(self):
        """Sin decir de quién era cada una, cuentan en el techo del servidor y en el cupo de nadie."""
        old = [NOW.isoformat(timespec="seconds")]
        config.write_json(r._actions_path(), old * r.CLASS_LIMIT["other"])
        self.assertEqual(len(r.recent_actions(NOW)), r.CLASS_LIMIT["other"])
        self.assertFalse(r.breaker_tripped(NOW, "high", {"kind": "canary", "target": {"path": "/root/.aws"}}))
        config.write_json(r._actions_path(), old * r.MAX_TIER1_PER_HOUR)
        self.assertTrue(r.breaker_tripped(NOW, "high", {"kind": "canary", "target": {"path": "/root/.aws"}}))
        self.assertFalse(r.breaker_tripped(NOW, "high", scan("203.0.113.9")))

    def test_origin_is_what_the_attacker_cannot_multiply_inside_one_attack(self):
        self.assertEqual(r.brake_origin(scan("203.0.113.9")), "ip:203.0.113.9")
        self.assertEqual(r.brake_origin(exe("/tmp/.x")), "unit:app.service")
        self.assertTrue(r.brake_origin({"kind": "x", "detail": "y"}).startswith("fp:"))
        self.assertEqual(r.brake_class(scan("1.2.3.4")), "scan")   # H3: lo que solo tiene SYN, en su cupo
        self.assertEqual(r.brake_class(exe("/tmp/.x")), "proc")
        self.assertEqual(r.brake_class({"kind": "algo_nuevo"}), "other")


if __name__ == "__main__":
    unittest.main()
