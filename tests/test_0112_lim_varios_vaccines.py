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
from arx.modules import linre, sandbox, statsig, vaccines  # noqa: E402

SLOW = r"\w{0,31}\w{0,31}Q"                  # retroceso polinómico (coste 1024): segundos en `re` sobre MiB de «a»
# lenta en `re` Y con un DFA que crece sin fin sobre a/b al azar. Revisión L4 (M1): el motor de bits (autómata con
# contadores) ya la resuelve exacta y al momento; las pruebas del DFA lo apagan (`dfa_only`) para seguir probando el
# camino de las reglas que ese motor no hace
EXPLODES = r"[ab]{0,20}a[ab]{0,20}c"
COUNTED = EXPLODES


def dfa_only(test):
    """Sin el motor de bits (en este proceso y en el subproceso de las reglas): el DFA y su «no se sabe»."""
    for obj, name, value in ((linre, "COUNT_DISABLED", True), (vaccines, "_CHILD_PLAN", {"nocount": True})):
        p = mock.patch.object(obj, name, value)
        p.start()
        test.addCleanup(p.stop)
    linre._cache.clear()
    test.addCleanup(linre._cache.clear)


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
        dfa_only(self)
        m = linre.compile(EXPLODES)
        self.assertIsNone(m.search(_random_ab(400_000), budget_s=20), "«no se sabe», nunca «no casa»")
        # revisión L4 (M1): lo decide el TRABAJO (igual en cualquier máquina), no el reloj
        self.assertEqual(m.why, "states")
        self.assertTrue(linre.search(EXPLODES, b"xx" + b"a" * 30 + b"c"))

    def test_bounded_repetitions_go_through_the_counting_automaton(self):
        """Revisión L4 (M1, punto 9 de L4-3): lo que hace explotar al DFA (`a.{1000}b.{1000}c` sobre 6 MiB escritos
        para ello) se resuelve exacto, sin estados, en una fracción de segundo; y da lo mismo que `re`."""
        import re
        import time
        rnd = random.Random(5)
        for rule, dens in ((r"a.{1000}b.{1000}c", 0.5), (r"a.{0,200}b", 0.01), (COUNTED, 0.5)):
            data = bytes(rnd.choice(b"ab") if rnd.random() < dens else 120 for _ in range(6 << 20))
            m = linre.compile(rule)
            self.assertIsNotNone(m.counting, rule)
            t0 = time.process_time()
            got = m.search(data + b"zzz", budget_s=5)
            self.assertLess(time.process_time() - t0, 3.0, rule)
            self.assertEqual(got, re.search(rule, (data + b"zzz").decode("latin-1")) is not None, rule)
        # exacto contra `re` en miles de casos con anclas, clases, \s, cotas, perezosas y grupos sin ramas
        units = ["a", "b", ".", "[ab]", "[^a]", "\\s", "\\w", "x", "\n"]
        for _ in range(1500):
            parts = (["^"] if rnd.random() < .15 else []) + [
                rnd.choice(units) + rnd.choice(["", "*", "+", "?", "{2,13}", "{0,14}?", "{12}"]) for _ in range(3)]
            rule = "".join(parts) + (rnd.choice(["$", "\\Z"]) if rnd.random() < .15 else "")
            text = bytes(rnd.choice(b"aabbx \n") for _ in range(rnd.randint(0, 90)))
            want = re.search(rule, text.decode("latin-1")) is not None
            self.assertEqual(linre.search(rule, text), want, (rule, text))

    def test_what_is_not_regular_is_refused(self):
        for p in (r"(a)\1", r"(?=a)b", r"(?i)abc", r"(?m)^a"):
            with self.assertRaises(linre.Unsupported, msg=p):
                linre.Matcher(p)


class _Vaccines(unittest.TestCase):
    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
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
        dfa_only(self)
        self.apply({"v.x": [("x", EXPLODES, "malicious")]})
        bench = vaccines._measure(EXPLODES)   # sobre los binarios de verdad de este host
        self.assertIsNotNone(bench)
        self.assertFalse(bench["unresolved"], bench)
        rep = self.off_main(lambda: sandbox.analyze(self.file(_random_ab(2 << 20)), budget=2.0))
        self.assertEqual(rep["verdict"], "suspicious", rep["reasons"])
        self.assertEqual([h["rule"] for h in rep["hits"]], ["vaccine-v.x-x-evasion"])
        self.assertIn("evadir", rep["reasons"][0])

    def test_a_rule_slow_on_ordinary_files_too_is_quarantined(self):
        """Si también es lenta sobre lo normal del host, la culpa es de la regla: deja de aplicarse y se avisa."""
        dfa_only(self)
        self.apply({"v.x": [("x", EXPLODES, "malicious")], "v.ok": [("ok", "evil-marker", "suspicious")]})
        ordinary = [("/usr/bin/odd", _random_ab(1 << 20, seed=9), "ab" * 32)]   # un host cuyos binarios la disparan
        with mock.patch.object(vaccines, "_host_samples", lambda: ordinary):
            rep = self.off_main(lambda: sandbox.analyze(self.file(_random_ab(2 << 20)), budget=2.0))
        self.assertNotEqual(rep["verdict"], "suspicious", rep)
        self.assertIn("v.x:x:", "".join(vaccines._quarantined()))
        self.assertEqual([r["id"] for _p, r, _v in vaccines._active()["rules"]], ["ok"], "fuera del índice")
        with open(os.path.join(os.environ["ARX_STATE_DIR"], "incidents.jsonl"), encoding="utf-8") as f:
            self.assertIn("vaccine_rule_quarantined", f.read())

    def test_rules_left_unchecked_by_the_total_budget_are_continued_next_sweep(self):
        """25 reglas y un tope total que solo deja terminar 3 por barrido (determinista: el subproceso, sustituido; la
        revisión ronda 2, N10, vio que con la máquina cargada el tiempo real hacía la prueba intermitente). Cada barrido
        sigue por donde se quedó; unos barridos después, todas comprobadas."""
        self.apply({f"v.{c}": [(c, SLOW.replace("Q", c.upper()), "malicious")] for c in "bcdefghijklmnoprstuvwxyz0"})
        path = self.file(b"a" * 4096)
        os.utime(path, (time.time() - 60, time.time() - 60))
        calls = []

        def fake(patterns, texts, cpu_s=5, re_s=None, dfa_s=None):
            calls.append(len(patterns))
            run = vaccines.RuleRun(len(patterns))
            for j in range(min(3, len(patterns))):
                run.done[j], run.cpu[j] = True, 0.3
            run.budget_hit = len(patterns) > 3
            return run
        with mock.patch.object(vaccines, "match_rules", side_effect=fake), mock.patch.object(statsig, "RACY_NS", 0):
            first = sandbox._analyze_cached(path)
            self.assertEqual(first["verdict"], "unknown", first)
            self.assertTrue(first.get("rules_pending"))
            for _ in range(30):
                rep = sandbox._analyze_cached(path)
                if not rep.get("rules_pending"):
                    break
        self.assertFalse(rep.get("rules_pending"), "unos barridos después, todas comprobadas")
        self.assertEqual(rep["verdict"], "clean")
        self.assertLessEqual(len(calls), 25, "cada barrido avanza")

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


class ReviewL4(_Vaccines):
    """Revisión independiente de L4 (A2, A3, M2, M3, B7), con las pruebas del revisor convertidas en regresiones."""

    def setUp(self):
        super().setUp()
        self.rules = [(re.compile("AAA"), {"id": "r-susp", "regex": "AAA", "verdict": "suspicious"}, "v1"),
                      (re.compile("MALWARE"), {"id": "r-mal", "regex": "MALWARE", "verdict": "malicious"}, "v1")]
        p = mock.patch.object(vaccines, "_active", lambda: {"ips": {}, "nets": [], "sha": {}, "rules": self.rules})
        p.start()
        self.addCleanup(p.stop)
        self.calls = []
        sandbox._CACHE.clear()
        self.addCleanup(sandbox._CACHE.clear)

    def test_a2_a_hit_with_rules_left_unchecked_is_not_complete(self):
        """El tope total llega tras la regla «sospechosa» que casa: la «maliciosa» no se miró. Antes se guardaba como
        completo y quedaba en «sospechoso» para siempre; ahora sigue pendiente y el barrido siguiente la mira."""
        def fake(patterns, texts, cpu_s=5, re_s=None, dfa_s=None):
            self.calls.append(list(patterns))
            run = vaccines.RuleRun(len(patterns))
            run.done[0], run.cpu[0] = True, 0.01
            run.hits[0] = [0] if re.search(patterns[0], texts[0].decode("latin-1")) else []
            run.budget_hit = len(patterns) > 1
            return run
        path = self.file(b"#!/bin/sh\necho AAA MALWARE\n")
        os.utime(path, (time.time() - 60, time.time() - 60))
        with mock.patch.object(vaccines, "match_rules", side_effect=fake), mock.patch.object(statsig, "RACY_NS", 0):
            first = sandbox._analyze_cached(path)
            self.assertEqual(first["verdict"], "suspicious")
            self.assertTrue(first.get("rules_pending"))
            second = sandbox._analyze_cached(path)
        self.assertEqual(second["verdict"], "malicious", second)
        self.assertFalse(second.get("rules_pending"))
        self.assertEqual(self.calls, [["AAA", "MALWARE"], ["MALWARE"]])

    def test_a3_any_failure_checking_the_rules_is_unknown_never_clean(self):
        path = self.file(b"#!/bin/sh\necho hola\n")
        with mock.patch.object(vaccines, "static_hits", side_effect=OSError(28, "No space left on device")):
            rep = sandbox.analyze(path)
            self.assertEqual(rep["verdict"], "unknown", rep)
            self.assertTrue(rep.get("rules_pending"))
            self.assertEqual(sandbox.analyze_bytes(b"echo hola")["verdict"], "unknown")

    def test_a3_quarantine_with_a_full_disk_does_not_hide_the_rule_that_matched(self):
        import errno
        self.rules = [(re.compile("MALWARE"), {"id": "r-mal", "regex": "MALWARE", "verdict": "malicious"}, "v1"),
                      (re.compile("x{0,9}y"), {"id": "r-slow", "regex": "x{0,9}y", "verdict": "suspicious"}, "v1")]

        def fake(patterns, texts, cpu_s=5, re_s=None, dfa_s=None):
            run = vaccines.RuleRun(len(patterns))
            for j, pat in enumerate(patterns):
                run.done[j], run.cpu[j] = True, 0.01
                if pat == "MALWARE":
                    run.hits[j] = [0]
                else:
                    run.slow[j] = run.unresolved[j] = [0]
            return run
        real = config.write_json

        def full(path, *a, **k):
            if str(path).endswith("vaccine-rules.json") and not k.get("soft"):
                raise OSError(errno.ENOSPC, "No space left on device")
            return real(path, *a, **k)
        with mock.patch.object(vaccines, "match_rules", side_effect=fake), \
                mock.patch.object(vaccines, "_health", return_value="slow"), \
                mock.patch.object(config, "write_json", side_effect=full):
            rep = sandbox.analyze(self.file(b"#!/bin/sh\necho MALWARE\n"))
        self.assertEqual(rep["verdict"], "malicious", rep)

    def test_m3_each_rule_has_a_capped_number_of_tries_then_a_definitive_answer(self):
        def fake(patterns, texts, cpu_s=5, re_s=None, dfa_s=None):
            self.calls.append((list(patterns), re_s))
            run = vaccines.RuleRun(len(patterns))
            for j, pat in enumerate(patterns):
                run.done[j], run.cpu[j] = True, 0.01
                if pat == "MALWARE":
                    run.timeout[j] = [0]   # al autómata le falta tiempo, siempre
            return run
        path = self.file(b"#!/bin/sh\necho nada\n")
        os.utime(path, (time.time() - 60, time.time() - 60))
        with mock.patch.object(vaccines, "match_rules", side_effect=fake), mock.patch.object(statsig, "RACY_NS", 0):
            reps = [sandbox._analyze_cached(path) for _ in range(vaccines.RETRY_MAX + 2)]
        self.assertTrue(all(r.get("rules_pending") for r in reps[:vaccines.RETRY_MAX - 1]))
        last = reps[-1]
        self.assertFalse(last.get("rules_pending"), "definitivo: deja de gastar presupuesto")
        self.assertTrue(last.get("rules_incomplete"))
        self.assertEqual(last["verdict"], "unknown")
        self.assertEqual(len(self.calls), vaccines.RETRY_MAX, "ni un intento más")
        self.assertEqual(self.calls[0][0], ["AAA", "MALWARE"])
        self.assertEqual([c[0] for c in self.calls[1:]], [["MALWARE"]] * (vaccines.RETRY_MAX - 1))
        self.assertIsNone(self.calls[0][1], "cada regla con su presupuesto propio (no una parte del total)")

    def test_m3_new_rules_go_before_continuations(self):
        """El tope total corta en la regla 1 (gasta un intento) y la 2 ni empezó: el barrido siguiente mira primero la 2
        (nueva) y después, aparte y con más presupuesto para el autómata, la 1 (continuación)."""
        self.rules.append((re.compile("NEW"), {"id": "r-new", "regex": "NEW", "verdict": "malicious"}, "v2"))
        order = []

        def fake(patterns, texts, cpu_s=5, re_s=None, dfa_s=None):
            order.append((list(patterns), dfa_s))
            run = vaccines.RuleRun(len(patterns))
            if len(order) == 1:
                run.done[0], run.cpu[0], run.budget_hit = True, 0.01, True
                return run
            for j in range(len(patterns)):
                run.done[j], run.cpu[j] = True, 0.01
            return run
        import contextlib
        with mock.patch.object(vaccines, "match_rules", side_effect=fake):
            for _ in range(2):
                with contextlib.suppress(vaccines.RulesUnchecked):
                    vaccines.static_hits("nada", "ab" * 32)
        self.assertEqual(order[0], (["AAA", "MALWARE", "NEW"], None))
        self.assertEqual(order[1], (["NEW"], None), "la nueva, primero")
        self.assertEqual(order[2][0], ["MALWARE"], "la continuación, después")
        self.assertGreater(order[2][1], 1.0, "con casi todo el presupuesto del autómata")

    def test_m2_the_parent_watches_each_rule_where_re_cannot_be_interrupted(self):
        """El camino de Python 3.10 (se prueba en cualquier versión): `re` sin plazo en el hijo, el padre lo mata si
        una regla no acaba a tiempo y la relanza por el autómata; las demás reglas, con `re`."""
        dfa_only(self)
        data = b"a" * (1 << 20) + b" evil-marker"
        run = vaccines._match_watched([SLOW, "evil-marker"], [data], 10, 0.05, 2.0, vaccines.RuleRun(2))
        self.assertIsNotNone(run)
        self.assertEqual(run.done, [True, True])
        self.assertEqual(run.slow[0], [0], "la lenta se relanzó por el autómata")
        self.assertEqual(run.hits, [[], [0]])
        self.assertEqual(run.slow[1], [])

    def test_b7_a_last_line_cut_by_the_cpu_limit_is_a_rule_that_did_not_finish(self):
        run = vaccines.RuleRun(2)
        out = b'{"i": 0, "hits": [0], "slow": [], "unresolved": [], "timeout": [], "cpu": 0.1}\n{"i": 1, "hi'
        self.assertTrue(vaccines._parse_lines(out, run, [0, 1], 1))
        self.assertEqual(run.done, [True, False])
        self.assertFalse(vaccines._parse_lines(b'{"i": 0, "hi\n{"i": 1}\n', vaccines.RuleRun(2), [0, 1], 1))


if __name__ == "__main__":
    unittest.main()
