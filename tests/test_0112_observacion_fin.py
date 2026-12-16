"""0.1.2 · el fin de la observación: al terminarla, lo aprendido se lee antes de decidir el perfil del servicio, y lo
que el kernel anotó cuenta desde que lo anotó (no desde esa lectura).
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import sys  # noqa: E402
import unittest  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx.modules import profile  # noqa: E402
from test_nft_budget import STEP, _Sweeps  # noqa: E402


class TheEndOfTheObservation(_Sweeps):
    """Con una observación más corta que la cadencia de lo aprendido, lo aprendido se lee al terminarla."""

    CFG = {"profile_observe_days": 0.003, "profile_jitter_days": 0}   # ~4 min (lo del lab)

    def test_what_it_learned_is_read_before_it_starts_being_watched(self):
        self.sweep(0)   # el primer barrido: servicios nuevos, se lee lo aprendido (aún vacío)
        self.fake.sets["seen4"].append(self.elem("app", "203.0.113.10", 9002))
        t = STEP
        while self.subject("app")["status"] == "observing" and t < 600:
            self.sweep(t)
            t += STEP
        s = self.subject("app")
        self.assertEqual(s["status"], "watching")
        self.assertLess(t, self.p.SEEN_EVERY_S)                 # antes de la lectura periódica
        self.assertTrue(any(k.startswith("tcp|") and k.endswith("|9002") for k in s["dest"]), s["dest"])
        self.assertEqual(s["mode"], "fixed")
        # lo que hizo desde el principio no cuenta como nuevo al final (no alarga la observación)
        self.assertEqual(s["extensions"], [])

    def test_the_age_of_what_the_kernel_noted_is_read(self):
        self.assertEqual(profile._nft_seconds("59m17s361ms"), 3557.361)
        self.assertEqual(profile._nft_seconds("1d"), 86400)
        self.assertIsNone(profile._nft_seconds("1x"))
        self.fake.sets["seen4"].append(self.elem("app", "203.0.113.10", 9002))
        got = profile._elements("seen4")
        self.assertEqual(got[0].age, 3600.0)   # timeout 1d, expires 23h

    def test_the_age_of_every_element_is_read_when_there_are_several(self):
        self.fake.sets["seen4"].append(self.elem("app", "203.0.113.10", 9002))
        self.fake.sets["seen4"].append(
            '"system.slice/app.service" . tcp . 203.0.113.11 . 9003 timeout 1h expires 59m48s')
        got = profile._elements("seen4")
        self.assertEqual([g.age for g in got], [3600.0, 12.0])   # nft los separa con comas

    def test_when_the_final_read_fails_it_waits_for_the_next_sweep(self):
        self.sweep(0)
        self.fake.sets["seen4"].append(self.elem("app", "203.0.113.10", 9002))
        self.fake.fail_lists = True     # ni netlink ni nft contestan
        t = STEP
        while t < 600:
            self.sweep(t)
            t += STEP
        self.assertEqual(self.subject("app")["status"], "observing")   # sin lo último aprendido no se decide
        self.fake.fail_lists = False
        self.sweep(t)
        s = self.subject("app")
        self.assertEqual(s["status"], "watching")
        self.assertTrue(any(k.endswith("|9002") for k in s["dest"]), s["dest"])

    def test_a_failed_read_is_told_apart_from_an_empty_set(self):
        self.assertEqual(profile._elements("seen4", strict=True), [])
        self.fake.fail_lists = True
        self.assertIsNone(profile._elements("seen4", strict=True))
        self.assertIsNone(profile._elements_ports("seenp4", strict=True))
        self.assertEqual(profile._elements("seen4"), [])

    def test_it_is_read_once_at_the_end_not_every_sweep(self):
        self.sweep(0)
        reads = self.fake.reads("seen4")
        for i in range(1, 6):   # en plena observación: nada que leer fuera de su cadencia
            self.sweep(i * STEP)
        self.assertEqual(self.fake.reads("seen4"), reads)


if __name__ == "__main__":
    unittest.main()
