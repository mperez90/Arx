"""0.1.2 · refactors (05-B, R7): lo que un `except Exception` del guardián o del gate aparta sin decir nada se cuenta por
sitio y lo dicen `arx status` y `arx doctor`.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import ast  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import i18n  # noqa: E402
from arx.modules import doctor, gate, guard, vitals  # noqa: E402

MODULES = os.path.join(os.path.dirname(__file__), "..", "src", "arx", "modules")
WATCHED = ("guard", "response", "sensors", "execwatch", "selfprotect", "gate")


class Isolated(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        for k, sub in (("ARX_CONFIG_DIR", "cfg"), ("ARX_STATE_DIR", "state")):
            old = os.environ.get(k)
            os.environ[k] = os.path.join(self.tmp, sub)
            self.addCleanup(lambda k=k, old=old: os.environ.__setitem__(k, old) if old is not None
                            else os.environ.pop(k, None))
        vitals.reset()
        self.addCleanup(vitals.reset)
        self.addCleanup(i18n.set_lang, "es")


class Counting(Isolated):
    def test_errors_of_the_code_are_counted_by_site_and_system_ones_are_not(self):
        vitals.swallowed("response.x", TypeError("bad operand"))
        vitals.swallowed("response.x", KeyError("k"))
        vitals.swallowed("guard.y", AttributeError("a"))
        vitals.swallowed("sensors.z", FileNotFoundError(2, "gone"))
        vitals.swallowed("sensors.z", ProcessLookupError(3, "no such process"))
        st = vitals.silenced_status()
        self.assertEqual(st["total"], 3)
        self.assertEqual(list(st["where"]), ["response.x", "guard.y"])   # de más a menos veces
        self.assertEqual(st["where"]["response.x"]["n"], 2)
        self.assertIn("KeyError", st["where"]["response.x"]["error"])
        self.assertNotIn("sensors.z", st["where"])

    def test_it_says_where_in_the_code_of_arx(self):
        try:
            vitals.silenced_status("x")
        except TypeError as err:
            vitals.swallowed("guard.y", err)
        self.assertRegex(vitals.silenced_status()["where"]["guard.y"]["error"], r"^TypeError: .* \(vitals:\d+\)$")

    def test_a_checkout_in_a_folder_with_the_same_name_does_not_count(self):
        scope = {}
        exec(compile("def fail():\n    raise TypeError('x')\n", os.sep.join(("", "home", "t", "arx", "tests", "a.py")),
                     "exec"), scope)
        try:
            scope["fail"]()
        except TypeError as err:
            self.assertEqual(vitals._place(err), "")

    def test_a_record_that_cannot_be_described_does_not_lose_the_others(self):
        from arx.modules import kguard
        c = object.__new__(kguard.KernelCover)
        c.log_fd, c.userns_fd, c.modes, c.off, c.lock_put, c.shield = 1, 2, {}, {}, None, mock.Mock()
        c.shield.unit_name.side_effect = [RuntimeError("changed size"), "a.service"]
        c.shield.exe_of.return_value = "/x"
        hook = next(iter(kguard.unitpowers.POWERS))
        rec = {"hook": hook, "cg2": 1, "a": 0, "b": 0, "pid": 1, "denied": False}
        with mock.patch.object(kguard.b, "map_items", lambda fd, *_a, **_k: {b"1": b"", b"2": b""} if fd == 1 else {}), \
                mock.patch.object(kguard.b, "map_delete"), mock.patch.object(kguard, "decode", lambda *_a: dict(rec)):
            got = c.drain()
        self.assertEqual([e.get("unit") for e in got], [None, "a.service"])
        self.assertIn("kguard.KernelCover.drain", vitals.silenced_status()["where"])

    def test_the_table_of_programs_is_replaced_whole(self):
        """La lee también el hilo de los registros: nunca a medio llenar."""
        with open(os.path.join(MODULES, "kshield.py"), encoding="utf-8") as f:
            tree = ast.parse(f.read())
        filled = [n.lineno for n in ast.walk(tree) if isinstance(n, ast.Subscript) and isinstance(n.ctx, (ast.Store, ast.Del))
                  and isinstance(n.value, ast.Attribute) and n.value.attr == "paths_keys"]
        self.assertEqual(filled, [])

    def test_the_sites_remembered_are_bounded(self):
        for i in range(vitals.SILENCED_MAX + 50):
            vitals.swallowed(f"m.f{i}", ValueError(i))
        self.assertEqual(len(vitals._silenced), vitals.SILENCED_MAX)
        self.assertEqual(vitals.silenced_status(3)["total"], vitals.SILENCED_MAX)
        self.assertEqual(len(vitals.silenced_status(3)["where"]), 3)

    def test_it_reaches_watch_json_status_and_the_status_line(self):
        vitals.swallowed("response.x", TypeError("t"))
        v = vitals.status()
        self.assertEqual(v["silenced"]["total"], 1)
        i18n.set_lang("en")
        self.assertIn("1 unexpected error(s) set aside since start, most in response.x", vitals.summary(v))
        i18n.set_lang("es")
        self.assertIn("1 error(es) inesperado(s) apartado(s) desde el arranque, la mayoría en response.x",
                      vitals.summary(v))

    def test_nothing_is_said_when_there_were_none(self):
        v = vitals.status()
        self.assertIsNone(vitals.silenced_note(v))
        self.assertNotIn("inesperado", vitals.summary(v))

    def test_doctor_says_it_for_the_guard_and_the_gate_without_changing_the_verdict(self):
        vitals.swallowed("execwatch.f", TypeError("t"))
        v = vitals.status()
        with mock.patch.object(guard, "watch_status", lambda: {"vitals": v}), \
                mock.patch.object(gate, "status", lambda: {"silenced": {"total": 4, "where": {
                    "gate._protected": {"n": 4, "error": "TypeError: t", "at": None}}}}):
            c = doctor.check_vitals({})
        self.assertEqual(c["status"], doctor.OK, c)
        self.assertIn("la mayoría en execwatch.f", c["detail"])
        self.assertIn("el gate: 4 error(es) inesperado(s) apartado(s), la mayoría en gate._protected", c["detail"])

    def test_the_status_line_says_it_for_the_gate_too(self):
        gate_st = {"total": 2, "where": {"gate._protected": {"n": 2, "error": "TypeError: t", "at": None}}}
        line = vitals.summary(vitals.status(), gate_st)
        self.assertIn("el gate: 2 error(es) inesperado(s) apartado(s), la mayoría en gate._protected", line)

    def test_doctor_says_it_also_when_only_the_network_watch_fails(self):
        vitals.swallowed("sensors.f", KeyError("k"))
        v = vitals.status()
        with mock.patch.object(guard, "watch_status", lambda: {"vitals": v}), \
                mock.patch.object(gate, "status", lambda: {}), \
                mock.patch.object(doctor, "_net_watch_problems", lambda w: ["NFLOG caído"]):
            c = doctor.check_vitals({})
        self.assertEqual(c["status"], doctor.FAIL)
        self.assertIn("la mayoría en sensors.f", c["detail"])

    def test_the_dns_watch_publishes_it_and_doctor_shows_it(self):
        import time
        from datetime import datetime, timezone

        from arx.modules import dnsearly
        vitals.swallowed("selfprotect.StopPolicy.on_term", TypeError("t"))
        raw = {"v": dnsearly.FORMAT, "boot": "b1", "at": time.time(), "listening": True, "bound": True, "rule": True,
               "answers": 3, "silenced": vitals.silenced_status(5)}
        data = dnsearly.parse(raw, boot="b1")
        self.assertEqual(data["silenced"]["total"], 1)
        self.assertIsNone(dnsearly.parse({**raw, "silenced": "x"}, boot="b1")["silenced"])
        with mock.patch.object(doctor, "_systemd", lambda: True), \
                mock.patch.object(doctor, "_dns_watch_units", lambda: (True, True)), \
                mock.patch.object(doctor, "_show", lambda unit, *p: {"ActiveState": "active"}), \
                mock.patch.object(dnsearly, "store", lambda force=False: data):
            c = doctor.check_dns_boot({"now": datetime.now(timezone.utc)})
        self.assertEqual(c["status"], doctor.OK, c)
        self.assertIn("el vigía del DNS: 1 error(es) inesperado(s) apartado(s), la mayoría en "
                      "selfprotect.StopPolicy.on_term", c["detail"])

    def test_the_dns_watch_state_carries_the_count(self):
        from arx.modules import dnsearly
        vitals.swallowed("selfprotect.StopPolicy._words", ValueError("v"))
        w = dnsearly.Watch(path=os.path.join(self.tmp, "dns_early.json"))
        self.assertTrue(w.persist(force=True))
        data = dnsearly.parse(__import__("json").load(open(w.path, encoding="utf-8")), boot=w.boot)
        self.assertEqual(data["silenced"]["where"]["selfprotect.StopPolicy._words"]["n"], 1)

    def test_a_real_site_counts_what_it_sets_aside(self):
        with mock.patch.object(gate.procid, "protected", side_effect=TypeError("x")):
            self.assertFalse(gate._protected("/usr/sbin/sshd", 4242))
        self.assertEqual(vitals.silenced_status()["where"]["gate._protected"]["n"], 1)


class EverySilentHandlerCounts(unittest.TestCase):
    """En los módulos del guardián y del gate, un `except Exception` que no dice nada empieza contando lo que aparta,
    con el sitio (módulo.función) donde está."""

    @staticmethod
    def _qual(parents, node) -> str:
        names, cur = [], node
        while cur in parents:
            cur = parents[cur]
            if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                names.append(cur.name)
        return ".".join(reversed(names))

    def test_each_one_names_its_site(self):
        bad, seen = [], 0
        for root, _dirs, files in os.walk(MODULES):
            for fn in sorted(files):
                stem = fn[:-3]
                pkg = os.path.basename(root)
                mod = pkg if pkg in WATCHED else stem   # un módulo partido en paquete se nombra por el paquete
                if not fn.endswith(".py") or mod not in WATCHED:
                    continue
                path = os.path.join(root, fn)
                with open(path, encoding="utf-8") as f:
                    tree = ast.parse(f.read())
                parents = {c: p for p in ast.walk(tree) for c in ast.iter_child_nodes(p)}
                for h in ast.walk(tree):
                    if not (isinstance(h, ast.ExceptHandler) and isinstance(h.type, ast.Name)
                            and h.type.id == "Exception"):
                        continue
                    rest = [b for b in h.body if not (isinstance(b, ast.Expr) and isinstance(b.value, ast.Call))]
                    if not all(isinstance(b, (ast.Pass, ast.Continue)) or (isinstance(b, ast.Return) and (
                            b.value is None or isinstance(b.value, ast.Constant))) for b in rest):
                        continue   # hace algo con la excepción: no es silencioso
                    first = h.body[0]
                    call = first.value if isinstance(first, ast.Expr) and isinstance(first.value, ast.Call) else None
                    if not (call and ast.unparse(call.func) == "vitals.swallowed"):
                        if rest == h.body:
                            bad.append(f"{fn}:{h.lineno} no cuenta lo que aparta")
                        continue
                    seen += 1
                    label = call.args[0].value if isinstance(call.args[0], ast.Constant) else None
                    want = f"{mod}.{self._qual(parents, h)}"
                    if label != want or not (isinstance(call.args[1], ast.Name) and call.args[1].id == h.name):
                        bad.append(f"{fn}:{h.lineno} dice {label!r}, está en {want!r}")
        self.assertGreater(seen, 100)   # la prueba mira de verdad los módulos
        self.assertEqual(bad, [])


if __name__ == "__main__":
    unittest.main()
