"""v0.1.0 · fase 5 · W4: exfiltración por volumen (contadores por servicio en el kernel, lo aprendido por hora).
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import attack, exfil, response  # noqa: E402

WEB, BACKUP = "system.slice/nginx.service", "system.slice/restic.service"
MB = 1024 * 1024


class Steps(unittest.TestCase):
    def setUp(self):
        self.st, self.t, self.total = {}, 1000.0, {exfil.counter_name(WEB): 0, exfil.counter_name(BACKUP): 0}
        # la primera lectura fija la referencia de cada contador y abre la primera ventana
        exfil.step({WEB: {"status": "observing"}, BACKUP: {"status": "observing"}}, dict(self.total), self.st,
                   self.t, 14, set())

    def window(self, status, web_mb=0, backup_mb=0, hour=14):
        """Una ventana de 5 min en lecturas de 1 min; devuelve los hallazgos."""
        out = []
        for _ in range(5):
            self.t += 60
            self.total[exfil.counter_name(WEB)] += int(web_mb * MB / 5)
            self.total[exfil.counter_name(BACKUP)] += int(backup_mb * MB / 5)
            out += exfil.step({WEB: {"status": status}, BACKUP: {"status": status}}, dict(self.total), self.st,
                              self.t, hour, {"nginx.service"})
        return out

    def test_learns_then_flags_only_what_is_sustained(self):
        self.window("observing", web_mb=30)                     # aprende ~30 MB/5 min a las 14 h
        self.window("observing", web_mb=40)
        learned = self.st["svc"][WEB]["hours"]["14"]
        self.assertGreater(learned, 35 * MB)
        self.assertEqual(self.window("watching", web_mb=500), [])      # una ventana sola: aún no
        out = self.window("watching", web_mb=600)                      # la segunda seguida: sí
        self.assertEqual([(f["kind"], f["target"]["unit"], f["target"]["exposed"]) for f in out],
                         [("exfiltration", "nginx.service", True)])
        self.assertIn("1100 MB", out[0]["detail"])
        self.assertEqual(attack.technique_ids("exfiltration"), ["T1041"])

    def test_below_the_absolute_minimum_never(self):
        self.window("observing", web_mb=1)
        for _ in range(4):
            self.assertEqual(self.window("watching", web_mb=150), [])   # 150 MB < 200 MB, aunque sea 150×

    def test_a_single_spike_is_not_learned(self):
        self.window("observing", web_mb=10)
        self.window("watching", web_mb=900)                             # una subida brusca: no se aprende
        self.assertLess(self.st["svc"][WEB]["hours"]["14"], 20 * MB)

    def test_neighbouring_hours_count(self):
        self.window("observing", web_mb=100, hour=13)
        for _ in range(3):
            self.assertEqual(self.window("watching", web_mb=300, hour=14), [])   # 300 < 5 × 100 de la hora de al lado

    def test_counters_reset_with_the_table(self):
        self.window("observing", web_mb=10)
        self.total[exfil.counter_name(WEB)] = 0                         # la tabla se recreó
        self.window("watching", web_mb=5)
        self.assertGreaterEqual(self.st["svc"][WEB]["hours"]["14"], 0)


class Response(unittest.TestCase):
    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        os.environ["ARX_STATE_DIR"] = os.path.join(self.tmp, "s")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(self.tmp, "c")

    def finding(self, exposed):
        return {"kind": "exfiltration", "sev": "high", "detail": "x", "fp_key": f"exfiltration|{exposed}",
                "target": {"unit": "nginx.service", "cgroup": WEB, "exposed": exposed}}

    def test_only_network_facing_services_are_limited(self):
        self.assertEqual(response.classify(self.finding(False))["tier"], 0)
        self.assertEqual(response.classify(self.finding(True))["tier"], 1)
        with mock.patch.object(response, "record", lambda e: None), \
                mock.patch.object(response, "_is_linux_root", lambda: False):
            o = response.handle(self.finding(True), enforce=False, cfg={})
        self.assertTrue(o.get("would_act"))

    def test_limit_and_its_undo(self):
        class R:
            returncode = 0
        sent = []
        with mock.patch.object(exfil, "_nft", lambda text: sent.append(text) or R()), \
                mock.patch.object(exfil.subprocess, "run", lambda *a, **k: mock.Mock(
                    stdout=f'socket cgroupv2 level 2 "{WEB}" limit rate over 1 mbytes/second drop comment '
                           f'"arx-exfil-{exfil.counter_name(WEB)[3:]}" # handle 42\n')):
            status, revert = exfil.limit(WEB)
        self.assertEqual(revert["handle"], 42)
        self.assertTrue(sent[0].startswith("insert rule inet arx exfil"))   # antes del contador: lo descartado no cuenta
        self.assertIn("1 mbytes/second", status)
        self.assertEqual(response._revert_argv(revert),
                         ["nft", "delete", "rule", "inet", "arx", "exfil", "handle", "42"])
        self.assertIsNone(response._revert_argv({"tool": "nft_exfil", "handle": "42; rm"}))
        self.assertEqual(exfil.limit("evil\"; flush ruleset")[1], None)


class Rules(unittest.TestCase):
    INO = {WEB: 1001, BACKUP: 2002}

    def ino(self, p):
        return self.INO.get(p)

    def test_idempotent(self):
        text = exfil.rules_text([WEB], "table inet arx {\n chain output {\n }\n}\n", self.ino)
        name = exfil.counter_name(WEB)
        self.assertIn("add chain inet arx exfil", text)
        self.assertIn("add rule inet arx output jump exfil", text)
        self.assertIn(f"add counter inet arx {name}", text)
        self.assertIn(f'socket cgroupv2 level 2 "{WEB}" counter name "{name}" comment "arx-tx 1001"', text)
        present = (f'chain exfil {{ # handle 9\njump exfil # handle 3\ncounter {name} {{ # handle 5\n'
                   f'socket cgroupv2 level 2 "{WEB}" counter name "{name}" comment "arx-tx 1001" # handle 12\n')
        self.assertEqual(exfil.rules_text([WEB], present, self.ino), "")

    def test_a_stopped_service_is_skipped_and_never_breaks_the_others(self):
        """Lab de red, u24: una sola transacción con un servicio parado (apt-daily) fallaba entera: ningún contador."""
        common, per = exfil.rules_plan([WEB, "system.slice/apt-daily.service"], "", self.ino)
        self.assertEqual(len(per), 1)
        self.assertIn(WEB, per[0])
        calls = []

        def nft(text):
            calls.append(text)
            return mock.Mock(returncode=1 if len(calls) == 1 or BACKUP in text else 0)
        with mock.patch.object(exfil, "_nft", nft):
            left = exfil.apply_rules([WEB, BACKUP], "", self.ino)
        self.assertEqual(left, 1)                       # el que falla, solo; el resto queda puesto
        self.assertEqual(len(calls), 4)                 # todo junto, lo común, y uno por servicio

    def test_a_restarted_service_gets_a_new_rule_and_keeps_its_counter(self):
        name = exfil.counter_name(WEB)
        present = (f'chain exfil {{\njump exfil\ncounter {name} {{\n'
                   f'socket cgroupv2 level 2 "{WEB}" counter name "{name}" comment "arx-tx 777" # handle 12\n'
                   f'socket cgroupv2 level 2 4242 counter name "{name}" # handle 15\n')   # de antes, sin inodo
        common, per = exfil.rules_plan([WEB], present, self.ino)
        self.assertEqual(common, [])
        self.assertIn("delete rule inet arx exfil handle 12", per[0])
        self.assertIn("delete rule inet arx exfil handle 15", per[0])
        self.assertNotIn("add counter", per[0])           # el contador sigue: lo contado no se pierde
        self.assertIn('comment "arx-tx 1001"', per[0])


if __name__ == "__main__":
    unittest.main()


class IdleCost(unittest.TestCase):
    """rc3 en Rocky 9: 0,70 % de CPU en reposo. El barrido de exfiltración lanzaba dos `nft` por minuto (listar la
    tabla para repasar reglas y leer contadores); las reglas solo cambian si cambia un cgroup o falta un contador."""

    def setUp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        p = mock.patch.dict(os.environ, {"ARX_STATE_DIR": d, "ARX_CONFIG_DIR": d})
        p.start()
        self.addCleanup(p.stop)

    def run_sweeps(self, inos_seq):
        from arx.modules import noexec, profile
        calls, ino = [], {"v": inos_seq[0]}
        counters = {exfil.counter_name(WEB): 10}

        def run(argv, **kw):
            calls.append(argv[:3])
            return mock.Mock(returncode=0, stdout="table inet arx {}", stderr="")
        with mock.patch.object(response, "_is_linux_root", lambda: True), \
                mock.patch.object(response, "_nft_available", lambda: True), \
                mock.patch.object(response, "_nft_setup", lambda: True), \
                mock.patch.object(profile, "load", lambda: {"subjects": {WEB: {"status": "watching"}}}), \
                mock.patch.object(exfil, "cgroup_ino", lambda p: ino["v"]), \
                mock.patch.object(exfil, "read_counters", lambda: calls.append(["read"]) or dict(counters)), \
                mock.patch.object(exfil, "apply_rules", lambda paths, present, ino_of=None: 0), \
                mock.patch.object(exfil.subprocess, "run", run), \
                mock.patch.object(noexec, "exposed_units", lambda: []):
            t = 1000.0
            for i in inos_seq:
                ino["v"] = i
                exfil.sweep(now=t)
                t += exfil.READ_EVERY_S
        return calls

    def test_at_rest_one_nft_per_minute(self):
        calls = self.run_sweeps([7, 7, 7, 7])
        self.assertEqual(sum(1 for c in calls if c[:2] == ["nft", "-a"]), 1)     # solo la primera vez
        self.assertEqual(sum(1 for c in calls if c == ["read"]), 4)

    def test_the_structure_is_listed_without_its_elements(self):
        self.assertEqual([c for c in self.run_sweeps([7]) if c[:2] == ["nft", "-a"]], [["nft", "-a", "-t"]])

    def test_when_nft_cannot_list_nothing_is_added(self):
        from arx.modules import profile
        done = []
        with mock.patch.object(response, "_is_linux_root", lambda: True), \
                mock.patch.object(response, "_nft_available", lambda: True), \
                mock.patch.object(response, "_nft_setup", lambda: True), \
                mock.patch.object(profile, "load", lambda: {"subjects": {WEB: {"status": "watching"}}}), \
                mock.patch.object(exfil, "cgroup_ino", lambda p: 7), \
                mock.patch.object(exfil, "read_counters", lambda: {}), \
                mock.patch.object(exfil, "apply_rules", lambda *a, **k: done.append(a) or 0), \
                mock.patch.object(exfil.subprocess, "run", lambda *a, **k: mock.Mock(returncode=1, stdout="", stderr="x")):
            self.assertEqual(exfil.sweep(now=5000.0), [])
        self.assertEqual(done, [])

    def test_a_repeated_rule_or_jump_is_removed_and_the_first_stays(self):
        name = exfil.counter_name(WEB)
        rule = f'socket cgroupv2 level 2 "{WEB}" counter name "{name}" comment "arx-tx 7" # handle '
        present = (f"table inet arx {{ # handle 1\n\tcounter {name} {{ # handle 4\n\t}}\n\tchain output {{ # handle 2\n"
                   f"\t\tjump exfil # handle 10\n\t\tjump exfil # handle 11\n\t}}\n\tchain exfil {{ # handle 3\n"
                   f"\t\t{rule}20\n\t\t{rule}21\n\t}}\n}}\n")
        self.assertEqual(exfil.rules_text([WEB], present, {WEB: 7}.get).split("\n")[:-1],
                         ["delete rule inet arx output handle 11", "delete rule inet arx exfil handle 21"])

    def test_a_restarted_service_gets_its_rules_checked_at_once(self):
        calls = self.run_sweeps([7, 7, 9])
        self.assertEqual(sum(1 for c in calls if c[:2] == ["nft", "-a"]), 2)
