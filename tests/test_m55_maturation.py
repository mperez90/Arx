"""M5.5 · un hallazgo nuevo que la maduración rechaza («no») no se vuelve a investigar en cada barrido.

En Lima (rc1, reposo, 14 min) los hijos del servicio eran 0,145 % y 0,02 % eran `systemctl show -p MainPID` y `-p ExecStart…`,
~1,3 por barrido: `maturation_decision` investigaba, barrido tras barrido, a qué unidad pertenece un ejecutable que sigue
sin aceptarse (`_starting_unit` recorre /proc y pregunta a systemd). Un «no» (se avisa, no se adopta) es lo estable y lo
repetido: se recuerda 5 min. Solo el «no»: retrasa, como mucho, una adopción, y nunca esconde un aviso; un «pending» o un «ok»
se vuelven a decidir siempre.

Corre con: python -m unittest discover -s tests
"""
import atexit
import os
import shutil

os.environ["ARX_LANG"] = "es"

import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))


def _isolate(test):
    _arx_env = mock.patch.dict(os.environ)  # lo que se cambie aquí del entorno se devuelve al acabar la prueba
    _arx_env.start()
    if isinstance(test, type):
        test.addClassCleanup(_arx_env.stop)
    else:
        test.addCleanup(_arx_env.stop)
    d = tempfile.mkdtemp()
    atexit.register(shutil.rmtree, d, True)
    os.environ["ARX_CONFIG_DIR"] = os.path.join(d, "cfg")
    os.environ["ARX_STATE_DIR"] = os.path.join(d, "state")
    os.environ["ARX_POLAR_ENV"] = "sandbox"
    return d


class Fixture(unittest.TestCase):

    def setUp(self):
        _isolate(self)
        from arx.modules import baseline, guard
        self.g, self.b = guard, baseline
        self.calls = {"unit": 0, "ok": 0, "strict": 0}
        self.unit = "app.service"
        self.verdict = "no"
        guard._mature_no.clear()
        self.addCleanup(guard._mature_no.clear)

        def starting(exe):
            self.calls["unit"] += 1
            return self.unit

        def unit_ok(unit):
            self.calls["ok"] += 1
            return self.verdict

        def strict(path):
            self.calls["strict"] += 1
            return "ok"
        for obj, name, value in ((guard, "_starting_unit", starting), (guard, "_unit_ok", unit_ok),
                                 (guard, "_pkg_file_strict", strict), (baseline, "in_maturation", lambda base, now=None: True)):
            patch = mock.patch.object(obj, name, value)
            patch.start()
            self.addCleanup(patch.stop)
        self.base = {"meta": {}, "sets": {}}

    def exe(self, item="/usr/lib/polkit-1/polkitd"):
        return {"kind": "executables", "item": item, "target": {"exe": item}, "sev": "low"}

    def decide(self, f=None):
        return self.g.maturation_decision(f or self.exe(), self.base)


class TheNoIsRemembered(Fixture):

    def test_the_second_sweep_does_not_investigate_again(self):
        self.assertEqual(self.decide(), "no")
        for _ in range(20):
            self.assertEqual(self.decide(), "no")
        self.assertEqual(self.calls["unit"], 1)
        self.assertEqual(self.calls["ok"], 1)

    def test_a_service_finding_too(self):
        f = {"kind": "services", "item": "app.service", "sev": "low"}
        for _ in range(5):
            self.assertEqual(self.decide(f), "no")
        self.assertEqual(self.calls["ok"], 1)

    def test_a_pending_is_decided_again_every_time(self):
        self.verdict = "pending"
        for _ in range(4):
            self.assertEqual(self.decide(), "pending")
        self.assertEqual(self.calls["ok"], 4)

    def test_an_ok_is_decided_again_every_time(self):
        self.verdict = "ok"
        for _ in range(3):
            self.assertEqual(self.decide(), "ok")
        self.assertEqual(self.calls["strict"], 3)

    def test_after_the_time_limit_it_is_decided_again(self):
        self.decide()
        for key, at in list(self.g._mature_no.items()):
            self.g._mature_no[key] = at - self.g.MATURE_NO_TTL_S - 1
        self.verdict = "ok"
        self.assertEqual(self.decide(), "ok")

    def test_a_different_finding_is_decided_on_its_own(self):
        self.decide(self.exe("/usr/bin/a"))
        self.decide(self.exe("/usr/bin/b"))
        self.assertEqual(self.calls["unit"], 2)

    def test_a_finding_that_started_as_no_and_now_has_a_unit_that_is_ok_is_adopted_within_the_limit(self):
        self.assertEqual(self.decide(), "no")
        self.g._mature_no.clear()                      # lo más tarde: al pasar el tope
        self.verdict = "ok"
        self.assertEqual(self.decide(), "ok")

    def test_the_end_of_the_maturation_is_always_respected(self):
        self.decide()
        with mock.patch.object(self.b, "in_maturation", lambda base, now=None: False):
            self.assertEqual(self.decide(), "no")
        self.assertEqual(self.calls["unit"], 1)

    def test_outside_the_maturation_nothing_is_adopted_even_if_it_was_never_asked_before(self):
        self.verdict = "ok"
        with mock.patch.object(self.b, "in_maturation", lambda base, now=None: False):
            self.assertEqual(self.decide(), "no")
        self.assertEqual(self.calls["unit"], 0)

    def test_other_kinds_never_reach_the_memory(self):
        self.assertEqual(self.decide({"kind": "integrity", "item": "x"}), "no")
        self.assertEqual(self.g._mature_no, {})

    def test_the_memory_is_bounded(self):
        for i in range(self.g.MATURE_NO_MAX + 30):
            self.decide(self.exe(f"/usr/bin/x{i}"))
        self.assertLessEqual(len(self.g._mature_no), self.g.MATURE_NO_MAX)

    def test_another_decider_never_sees_what_a_different_one_remembered(self):
        """Quien inyecta sus propias comprobaciones (las pruebas, otro llamador) no hereda el «no» de las de siempre."""
        self.decide()
        other = mock.Mock(return_value="ok")
        got = self.g.maturation_decision(self.exe(), self.base, unit_ok=other, starting_unit=lambda e: "app.service")
        self.assertEqual(got, "ok")
        other.assert_called()

    def test_a_decision_that_fails_is_not_remembered(self):
        with mock.patch.object(self.g, "_starting_unit", side_effect=RuntimeError("systemd no contesta")):
            with self.assertRaises(RuntimeError):
                self.decide()
        self.assertEqual(self.g._mature_no, {})


class InTheSweep(Fixture):

    def test_a_persistent_finding_costs_systemd_once_per_five_minutes(self):
        base = {"meta": {}, "sets": {}}
        f = self.exe()
        for _ in range(40):                              # 20 min de barridos
            kept = self.g._maturation_step([dict(f)], base)
            self.assertEqual(len(kept), 1)               # sigue saliendo como hallazgo: se avisa igual
        self.assertEqual(self.calls["unit"], 1)


if __name__ == "__main__":
    unittest.main()
