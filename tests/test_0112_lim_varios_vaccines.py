"""0.1.2 · límites · L4-3: una regla de vacuna lenta ya no deja un fichero «sin veredicto».

Antes: una regla que hacía retroceder a `re` agotaba el presupuesto y TODO el análisis de vacunas quedaba sin veredicto
(también las reglas que sí casaban). Ahora cada regla tiene su presupuesto, la que agota `re` se resuelve con un
autómata lineal (`linre`) y la que ni así se resuelve es «evasión» si está medida como rápida sobre lo normal del host, o
va a cuarentena si también es lenta ahí. Lo que no llegó a comprobarse sigue en el barrido siguiente.

Todo con subprocesos, textos y binarios del host de verdad; solo se acortan los topes para que las pruebas sean rápidas.

Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import random  # noqa: E402
import re  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import config  # noqa: E402
from arx.modules import linre, sandbox, vaccines  # noqa: E402

SLOW = r"\w{0,31}\w{0,31}Q"                  # retroceso polinómico (coste 1024): segundos en `re` sobre MiB de «a»
EXPLODES = r"[ab]{0,20}a[ab]{0,20}c"          # lenta en `re` Y con un DFA que crece sin fin sobre a/b al azar


def _random_ab(n: int, seed: int = 7) -> bytes:
    r = random.Random(seed)
    return bytes(r.choice(b"ab") for _ in range(n))


class LinearMatcher(unittest.TestCase):
    """El autómata dice lo mismo que `re` (sobre los bytes en latin-1) y en tiempo lineal."""

    ATOMS = ["a", "b", "\\.", "[ab]", "[^a]", ".", "\\w", "\\W", "\\d", "\\s", "[a-c\\d]", "\\n", "\xe9", "_"]

    def _rx(self, r, depth=0):
        parts = []
        for _ in range(r.randint(1, 4)):
            x = r.random()
            if x < 0.45 or depth > 2:
                a = r.choice(self.ATOMS)
            elif x < 0.6:
                a = "(?:" + self._rx(r, depth + 1) + "|" + self._rx(r, depth + 1) + ")"
            elif x < 0.7:
                a = "(?:" + self._rx(r, depth + 1) + ")"
            else:
                parts.append(r.choice(["\\b", "\\B", "^", "$", "\\A", "\\Z"]))
                continue
            q = r.random()
            if q < 0.15:
                lo = r.randint(0, 2)
                a += "{%d,%d}" % (lo, lo + r.randint(0, 3))
            elif q < 0.22 and not a.startswith("(?") and sys.version_info >= (3, 11):
                lo = r.randint(0, 2)
                a += "{%d,%d}+" % (lo, lo + r.randint(0, 3))
            elif q < 0.3:
                a += r.choice(["*", "+", "?", "*?", "+?"])
            parts.append(a)
        return "".join(parts)

    def test_same_answer_as_re_on_random_expressions(self):
        r = random.Random(20261215)
        alphabet, checked = "abcx._ \n1\xe9-", 0
        while checked < 600:
            p = self._rx(r)
            try:
                want_rx = re.compile(p)
            except re.error:
                continue
            m = linre.Matcher(p)
            for _ in range(6):
                t = "".join(r.choice(alphabet) for _ in range(r.randint(0, 14)))
                self.assertEqual(m.search(t.encode("latin-1")), want_rx.search(t) is not None, (p, t))
            checked += 1

    def test_what_makes_re_backtrack_is_one_pass(self):
        for pattern, data, want in ((SLOW, b"a" * (2 << 20), False), (SLOW, b"a" * (2 << 20) + b"Q", True),
                                    (r"(a+)+$", b"a" * 60000 + b"!", False), (r".{0,1024}Z", b"y" * (1 << 20), False)):
            t = time.process_time()
            self.assertEqual(linre.search(pattern, data, budget_s=20), want, pattern)
            self.assertLess(time.process_time() - t, 5, pattern)

    def test_a_dfa_that_grows_without_end_says_it_does_not_know(self):
        self.assertIsNone(linre.search(EXPLODES, _random_ab(400_000), budget_s=20), "«no se sabe», nunca «no casa»")
        self.assertTrue(linre.search(EXPLODES, b"xx" + b"a" * 30 + b"c"))

    def test_what_is_not_regular_is_refused(self):
        for p in (r"(a)\1", r"(?=a)b", r"(?i)abc", r"(?m)^a"):
            with self.assertRaises(linre.Unsupported, msg=p):
                linre.Matcher(p)


class _Vaccines(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        os.environ["ARX_STATE_DIR"] = os.path.join(self.d, "s")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(self.d, "c")
        os.makedirs(os.environ["ARX_STATE_DIR"], exist_ok=True)
        vaccines._reset_index()
        vaccines._progress.clear()
        self.addCleanup(vaccines._reset_index)
        self.addCleanup(vaccines._progress.clear)

    def apply(self, rules: dict):
        """{vacuna: [(id, regla, veredicto)]} aplicadas (las reglas pasan la validación de forma de 02-H10)."""
        for rs in rules.values():
            for _id, rx, _v in rs:
                self.assertIsNone(vaccines._unsafe_regex(rx), rx)
        config.write_json(vaccines._path(), {"applied": {vid: {"version": 1, "iocs": {}, "rules": [
            {"id": rid, "verdict": verdict, "regex": rx} for rid, rx, verdict in rs]} for vid, rs in rules.items()}})
        vaccines._reset_index()

    def file(self, data: bytes) -> str:
        path = os.path.join(self.d, f"f{len(os.listdir(self.d))}.bin")
        with open(path, "wb") as f:
            f.write(data)
        return path

    def off_main(self, fn):
        out = {}
        t = threading.Thread(target=lambda: out.update(r=fn()))
        t.start()
        t.join(120)
        self.assertFalse(t.is_alive())
        return out["r"]


class SlowRules(_Vaccines):
    def test_a_slow_rule_no_longer_hides_the_rule_that_matches(self):
        """Antes: la regla lenta agotaba el presupuesto y la que casaba no contaba («sin veredicto»)."""
        self.apply({"v.slow": [("slow", SLOW, "malicious")], "v.ok": [("ok", "evil-marker", "suspicious")]})
        path = self.file(b"a" * (1 << 20) + b" evil-marker")
        for rep in (sandbox.analyze(path, budget=2.0), self.off_main(lambda: sandbox.analyze(path, budget=2.0))):
            self.assertEqual(rep["verdict"], "suspicious", rep["reasons"])
            self.assertEqual([h["rule"] for h in rep["hits"]], ["vaccine-v.ok-ok"])

    def test_the_slow_rule_itself_still_catches_what_it_is_for(self):
        self.apply({"v.slow": [("slow", SLOW, "malicious")]})
        rep = self.off_main(lambda: sandbox.analyze(self.file(b"a" * (1 << 20) + b"Q"), budget=2.0))
        self.assertEqual(rep["verdict"], "malicious", rep["reasons"])

    def test_a_file_crafted_against_a_rule_measured_fast_is_suspicious_by_evasion(self):
        """Ni `re` ni el autómata la resuelven sobre ese fichero; sobre los binarios del host la regla va rápida: el
        fichero está hecho para evadirla. «sospechoso», no «sin veredicto»."""
        self.apply({"v.x": [("x", EXPLODES, "malicious")]})
        bench = vaccines._measure(EXPLODES)   # sobre los binarios de verdad de este host
        self.assertIsNotNone(bench)
        self.assertFalse(bench["unresolved"], bench)
        with mock.patch.object(linre, "MAX_STATES", 256):
            rep = self.off_main(lambda: sandbox.analyze(self.file(_random_ab(2 << 20)), budget=2.0))
        self.assertEqual(rep["verdict"], "suspicious", rep["reasons"])
        self.assertEqual([h["rule"] for h in rep["hits"]], ["vaccine-v.x-x-evasion"])
        self.assertIn("evadir", rep["reasons"][0])

    def test_a_rule_slow_on_ordinary_files_too_is_quarantined(self):
        """Si también es lenta sobre lo normal del host, la culpa es de la regla: deja de aplicarse y se avisa."""
        self.apply({"v.x": [("x", EXPLODES, "malicious")], "v.ok": [("ok", "evil-marker", "suspicious")]})
        ordinary = [("/usr/bin/odd", _random_ab(1 << 20, seed=9), "ab" * 32)]   # un host cuyos binarios la disparan
        with mock.patch.object(vaccines, "_host_samples", lambda: ordinary), mock.patch.object(linre, "MAX_STATES", 256):
            rep = self.off_main(lambda: sandbox.analyze(self.file(_random_ab(2 << 20)), budget=2.0))
        self.assertNotEqual(rep["verdict"], "suspicious", rep)
        self.assertIn("v.x:x:", "".join(vaccines._quarantined()))
        self.assertEqual([r["id"] for _p, r, _v in vaccines._active()["rules"]], ["ok"], "fuera del índice")
        with open(os.path.join(os.environ["ARX_STATE_DIR"], "incidents.jsonl"), encoding="utf-8") as f:
            self.assertIn("vaccine_rule_quarantined", f.read())

    def test_rules_left_unchecked_by_the_total_budget_are_continued_next_sweep(self):
        # 25 reglas lentas: con un tope total de 1 s de CPU no caben en un barrido en ninguna máquina
        self.apply({f"v.{c}": [(c, SLOW.replace("Q", c.upper()), "malicious")] for c in "bcdefghijklmnoprstuvwxyz0"})
        path = self.file(b"a" * (3 << 20))
        with mock.patch.object(vaccines, "RULES_HIT_CPU_S", 1):
            first = self.off_main(lambda: sandbox._analyze_cached(path))
            self.assertEqual(first["verdict"], "unknown", first)
            self.assertTrue(first.get("rules_pending"))
            for _ in range(12):
                rep = self.off_main(lambda: sandbox._analyze_cached(path))
                if not rep.get("rules_pending"):
                    break
        self.assertFalse(rep.get("rules_pending"), "unos barridos después, todas comprobadas")
        self.assertEqual(rep["verdict"], "clean")

    def test_validation_measures_each_rule_on_the_host(self):
        v = {"id": "r.1", "version": 1, "description": "regla", "iocs": {}, "rules": [
            {"id": "m", "verdict": "malicious", "regex": "arx-test-marker-[0-9]{4}",
             "must_match": ["xx arx-test-marker-1234 yy"], "must_not_match": ["arx-test-marker-12"]}]}
        host = [("/usr/bin/tool", b"\x7fELF" + b"x" * 200_000, "ab" * 32)]
        self.assertEqual(vaccines.validate(v, host)[0], "valid")
        b = vaccines._bench("arx-test-marker-[0-9]{4}")
        self.assertIsNotNone(b)
        self.assertGreater(b["bytes"], 200_000)
        self.assertFalse(b["unresolved"])


if __name__ == "__main__":
    unittest.main()
