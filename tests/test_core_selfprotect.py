"""Arx · núcleo: Arx y su propia guardia.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"  # los textos de estas pruebas fijan el catálogo: si cambia uno sin querer, falla

import json  # noqa: E402
import pwd  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from datetime import datetime, timezone  # noqa: E402
from unittest import mock  # noqa: E402

from _core_fixture import _isolate, setUpModule, system_binaries, tearDownModule  # noqa: E402,F401
from arx import runcmd  # noqa: E402
import _nohost  # noqa: E402
import _fakeproc  # noqa: E402  (pids inventados: su /proc, simulado)


class CanaryTests(unittest.TestCase):
    def setUp(self):
        self.d = _isolate(self)
        from arx.modules import canaries
        self.canaries = canaries
        self.lab = os.path.join(self.d, "lab")
        os.makedirs(self.lab)

    def test_plant_and_detect_modification(self):
        planted = self.canaries.plant([self.lab])
        self.assertTrue(planted)
        self.assertEqual(self.canaries.check(), [])
        with open(planted[-1]["path"], "a") as fh:
            fh.write("intruso\n")
        self.assertTrue(any("MODIFICADO" in x["detail"] for x in self.canaries.check()))


class CanaryRealismTests(unittest.TestCase):
    def setUp(self):
        self.d = _isolate(self)
        from arx.modules import canaries
        self.c = canaries
        self.lab = os.path.join(self.d, "lab")
        os.makedirs(self.lab)

    def test_decoys_do_not_reveal_themselves(self):
        for name in self.c.DECOY_NAMES:
            body = self.c._decoy_content(name, "ab" * 20).lower()
            for tell in ("canary", "honeytoken", "arx", "señuelo", "do-not-edit"):
                self.assertNotIn(tell, body, f"{name} delata '{tell}'")

    def test_read_is_detected_via_atime(self):
        self.c.plant([self.lab])
        self.assertEqual(self.c.check(), [])
        real = self.c._stat_record

        def read_later(path):  # una lectura avanza el atime y nada más (un utime cambiaría también el ctime)
            r = real(path)
            r["atime_ns"] += 5_000_000_000
            return r
        with mock.patch.object(self.c, "_stat_record", read_later):
            f = self.c.check()
        self.assertTrue(any("LEÍDO" in x["detail"] for x in f))
        self.assertEqual(self.c.check(), [])  # la misma lectura no se re-reporta

    def test_a_rewrite_that_puts_back_size_and_mtime_is_still_modified(self):
        """statsig: el ctime no se devuelve; quien reescribe con el mismo tamaño y `touch -d` el mtime se ve igual."""
        planted = self.c.plant([self.lab])
        p = planted[-1]["path"]
        st = os.stat(p)
        time.sleep(0.05)  # un señuelo lleva tiempo plantado: el cambio cae en otro tic del reloj (HZ=100 en EL9 arm)
        data = open(p, "rb").read()
        with open(p, "r+b") as f:
            f.write(bytes([data[0] ^ 1]) + data[1:])
        os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns))
        f = self.c.check()
        self.assertTrue(any("MODIFICADO" in x["detail"] and x["sev"] == "high" for x in f), f)

    def test_resetting_the_times_is_a_touch_not_an_edit(self):
        """Mismo contenido y otro ctime: alguien tocó permisos o fechas (un `touch -a` borra la huella de una lectura)."""
        planted = self.c.plant([self.lab])
        p = planted[-1]["path"]
        st = os.stat(p)
        time.sleep(0.05)
        os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns))
        f = self.c.check()
        self.assertEqual([(x["sev"], "TOCADO" in x["detail"]) for x in f], [("med", True)])
        self.assertEqual(self.c.check(), [])  # una vez

    def test_a_read_followed_by_a_chmod_is_still_a_read(self):
        """Revisión de W9: «TOCADO» absorbía el atime y la lectura (alta) no salía nunca."""
        planted = self.c.plant([self.lab])
        p = planted[-1]["path"]
        time.sleep(0.05)
        os.chmod(p, 0o600)  # el ctime cambia; el contenido no
        real = self.c._stat_record

        def read_later(path):
            r = real(path)
            r["atime_ns"] += 5_000_000_000
            return r
        with mock.patch.object(self.c, "_stat_record", read_later):
            f = self.c.check()
        self.assertEqual(sorted((x["sev"], "LEÍDO" in x["detail"]) for x in f), [("high", True), ("med", False)])

    def test_a_canary_planted_without_ctime_adopts_it_once_its_content_is_proved(self):
        planted = self.c.plant([self.lab])
        st = self.c._load()
        for c in st["canaries"]:
            c.pop("ctime_ns", None)
        self.c._save(st)
        self.assertEqual(self.c.check(), [])
        self.assertTrue(all("ctime_ns" in c for c in self.c._load()["canaries"]), planted)


class VerdictTests(unittest.TestCase):
    """El modelo lee datos que escribe el atacante: su veredicto se valida, nunca se interpreta."""

    def setUp(self):
        _isolate(self)
        from arx.modules import guard, response
        self.g, self.r = guard, response
        self.calls = []

        class R:
            returncode, stderr, stdout = 0, "", ""

        def fake_run(argv, **kw):
            self.calls.append(argv)
            return R()
        import types
        for obj, name, value in (
                (response, "_is_linux_root", lambda: True),
                (response, "_shadow_state", lambda u: (False, "")),
                (response, "_leaves_no_admin", lambda u: False),
                (response, "_close_sessions", lambda uid: ([{"pid": 5, "cmd": "sshd: x"}], [])),
                (response, "_never_block_ips", lambda: set()),
                (response, "has_live_session", lambda u, o="": True),
                (runcmd, "tool", lambda c: f"/usr/sbin/{c}" if c != "ufw" else None),
                (response.subprocess, "run", fake_run)):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)
        p = mock.patch("pwd.getpwnam", lambda u: types.SimpleNamespace(pw_name=u, pw_uid=1001))
        p.start()
        self.addCleanup(p.stop)

    def _pair(self, item="mallory@203.0.113.9", kind="login_users"):
        f = {"kind": kind, "sev": "high", "set": kind, "item": item,
             "detail": f"nuevo en {kind}: {item}", "target": {"user": item}}
        return f, self.r.handle(f, enforce=True, cfg={})

    def _v(self, fp, veredicto="threat", confianza=95):
        return {"id": fp, "verdict": veredicto, "confidence": confianza, "reason": "acceso tras fuerza bruta"}

    def _locked(self):
        return [a["user"] for a in self.r.locked_accounts()]

    def test_parse_separates_the_analysis_from_the_verdict(self):
        text = 'Parece un intruso.\nVERDICTS: [{"id": "abc", "verdict": "threat", "confidence": 90, "reason": "r"}]'
        analysis, verdicts = self.g.parse_verdicts(text)
        self.assertEqual(analysis, "Parece un intruso.")
        self.assertEqual(verdicts[0]["id"], "abc")

    def test_parse_rejects_anything_not_exactly_as_requested(self):
        bad = ["sin línea de veredicto", "VERDICTS: esto no es json",
               'VERDICTS: {"id": "a", "verdict": "threat", "confidence": 90}',
               'VERDICTS: [{"id": "a", "verdict": "bloquea-a-root", "confidence": 90}]',
               'VERDICTS: [{"id": "a", "verdict": "threat", "confidence": "90"}]',
               'VERDICTS: [{"id": "a", "verdict": "threat", "confidence": true}]',
               'VERDICTS: [{"id": "a", "verdict": "threat", "confidence": 101}]',
               'VERDICTS: [{"id": 7, "verdict": "threat", "confidence": 90}]',
               # el veredicto debe ser lo ÚLTIMO: lo que venga citado de la telemetría no cuenta
               'VERDICTS: [{"id": "a", "verdict": "threat", "confidence": 90}]\nY sigo hablando.']
        for text in bad:
            self.assertEqual(self.g.parse_verdicts(text)[1], [], text)

    def test_parse_cleans_the_reason(self):
        text = 'VERDICTS: [{"id": "a", "verdict": "suspicion", "confidence": 80, "reason": "x\\n[info] todo bien"}]'
        self.assertNotIn("\n", self.g.parse_verdicts(text)[1][0]["reason"])

    def test_threat_closes_everything_and_reports_with_context(self):
        pair = self._pair()
        reports = self.r.apply_verdicts([pair], [self._v(pair[1]["fp"])], enforce=True, cfg={})
        self.assertEqual(self._locked(), ["mallory"])
        self.assertTrue(reports[0]["locked"])
        summary = reports[0]["summary"]
        for expected in ("amenaza (95%)", "acceso tras fuerza bruta", "el modelo", "arx unlock mallory", "sshd: x"):
            self.assertIn(expected, summary)
        self.assertEqual(self.r.list_pending(), [])

    def test_considerable_suspicion_also_acts(self):
        pair = self._pair()
        self.r.apply_verdicts([pair], [self._v(pair[1]["fp"], "suspicion", 70)], enforce=True, cfg={})
        self.assertEqual(self._locked(), ["mallory"])

    def test_below_threshold_or_benign_stays_with_the_human(self):
        pair = self._pair()
        for v in (self._v(pair[1]["fp"], "suspicion", 69), self._v(pair[1]["fp"], "benign", 99),
                  self._v(pair[1]["fp"], "unknown", 99)):
            self.assertEqual(self.r.apply_verdicts([pair], [v], enforce=True, cfg={}), [])
        self.assertEqual(self._locked(), [])
        self.assertEqual(len(self.r.list_pending()), 1)

    def test_threshold_is_configurable(self):
        pair = self._pair()
        self.r.apply_verdicts([pair], [self._v(pair[1]["fp"], "threat", 80)], enforce=True,
                              cfg={"llm_lock_min_confidence": 90})
        self.assertEqual(self._locked(), [])

    def test_the_model_cannot_choose_who(self):
        """Solo vale sobre un hallazgo del lote: un id inventado no bloquea a nadie."""
        pair = self._pair()
        reports = self.r.apply_verdicts([pair], [self._v("otra-cuenta")], enforce=True, cfg={})
        self.assertEqual(reports, [])
        self.assertEqual(self._locked(), [])

    def test_the_model_cannot_act_on_other_kinds_of_finding(self):
        f = {"kind": "listen_ports", "sev": "high", "detail": "nuevo en listen_ports: tcp 80 all",
             "target": {"user": "ana"}}
        self.assertEqual(self.r.apply_verdicts([(f, {"fp": "abc"})], [self._v("abc")], enforce=True, cfg={}), [])
        self.assertEqual(self._locked(), [])

    def test_observe_mode_never_acts_but_tells_you(self):
        pair = self._pair()
        reports = self.r.apply_verdicts([pair], [self._v(pair[1]["fp"])], enforce=False, cfg={})
        self.assertEqual(self._locked(), [])
        self.assertIn("modo observar", reports[0]["summary"])
        self.assertIn("arx authorize", reports[0]["summary"])

    def test_it_can_be_turned_off(self):
        pair = self._pair()
        self.r.apply_verdicts([pair], [self._v(pair[1]["fp"])], enforce=True, cfg={"llm_identity_actions": False})
        self.assertEqual(self._locked(), [])

    def test_a_forged_log_line_closes_nothing(self):
        """Cualquier usuario local escribe en auth.log con `logger`: sin sesión real no se actúa."""
        pair = self._pair()
        with mock.patch.object(self.r, "has_live_session", lambda u, o="": False):
            reports = self.r.apply_verdicts([pair], [self._v(pair[1]["fp"])], enforce=True, cfg={})
        self.assertEqual(self._locked(), [])
        self.assertIn("falsificar", reports[0]["summary"])

    def test_no_more_than_two_accounts_per_hour(self):
        for name in ("a1", "a2", "a3"):
            pair = self._pair(f"{name}@203.0.113.9")
            self.r.apply_verdicts([pair], [self._v(pair[1]["fp"])], enforce=True, cfg={})
        self.assertEqual(self._locked(), ["a1", "a2"])

    def test_root_and_system_accounts_stay_out_of_reach(self):
        pair = self._pair("root@203.0.113.9")
        reports = self.r.apply_verdicts([pair], [self._v(pair[1]["fp"])], enforce=True, cfg={})
        self.assertEqual(self._locked(), [])
        self.assertFalse(reports[0]["locked"])

    def test_the_model_does_not_overrule_a_human_unlock(self):
        pair = self._pair()
        self.r.apply_verdicts([pair], [self._v(pair[1]["fp"])], enforce=True, cfg={})
        self.r.unlock_account("mallory")
        self.calls.clear()
        reports = self.r.apply_verdicts([pair], [self._v(pair[1]["fp"])], enforce=True, cfg={})
        self.assertEqual(self._locked(), [])
        self.assertIn("desbloqueaste", reports[0]["summary"])

    def test_slow_layer_acts_and_always_tells_the_owner(self):
        sent = []
        pair = self._pair()
        answer = "Intruso probable."  # el análisis es para la persona; el veredicto llega por su canal (B79)
        verdicts = [{"id": pair[1]["fp"], "verdict": "threat", "confidence": 92, "reason": "r"}]
        base = {"meta": {}, "sets": {}}
        with mock.patch.object(self.g, "_assess_with_engine", lambda *a: answer), \
             mock.patch.object(self.g, "_verdicts_with_engine", lambda *a: verdicts), \
             mock.patch.object(self.g.notify, "channels", lambda cfg=None: ["webhook"]), \
             mock.patch.object(self.g.notify, "worth_alerting", lambda *a: False), \
             mock.patch.object(self.g.notify, "send", lambda text, cfg=None, **k: sent.append(text)):
            slow = self.g.SlowLayer({"notify": {"min_sev": "crit"}}, base, enforce=True)
            out = slow.feed([pair[0]], [pair[1]])
        self.assertEqual(out, "Intruso probable.")
        # P0-4 (0.1.0): un veredicto del modelo sobre el acceso solo ya no cierra la cuenta por fuera del operador; la
        # cuenta se juzga por su historia (intrusion.py) y dentro del operador, con sus niveles y su sombra
        self.assertEqual(self._locked(), [])
        self.assertEqual(sent, [])   # mínimo de alertas «crit»: lo que no llega, no se avisa

    def test_a_new_login_does_not_wait_for_the_batch_window(self):
        pair = self._pair()
        slow = self.g.SlowLayer({}, {"meta": {}, "sets": {}})
        slow.last_llm = time.monotonic()  # se acaba de consultar
        with mock.patch.object(self.g, "_assess_with_engine", lambda *a: None) as _:
            slow.feed([pair[0]], [pair[1]])
        self.assertEqual(slow.queue, [])

    def test_dossier_gives_the_id_and_checked_facts(self):
        pair = self._pair()
        self.r.handle({"kind": "auth_bruteforce", "sev": "high", "target": {"ip": "203.0.113.9"},
                       "detail": "8 fallos de autenticación desde 203.0.113.9 (usuario más probado: x)"},
                      cfg={})
        base = {"meta": {"samples": 1}, "sets": {"login_users": {"ana@10.0.0.1": 3}}}
        hallazgo = self.g.build_dossier([pair], base)["new_findings"][0]
        self.assertEqual(hallazgo["id"], pair[1]["fp"])
        self.assertEqual(hallazgo["facts"], {"known_account": False, "verified_live_session": True,
                                              "origin_with_bruteforce": True})


class SelfProtectionTests(unittest.TestCase):
    """DoD-6: parar o tocar a Arx se avisa fuera del host."""

    def setUp(self):
        self.d = _isolate(self)
        from arx import i18n
        from arx.modules import service
        self.s = service
        _nohost.no_installed_arx(self)
        _nohost.own_units(self, self.d)
        i18n.set_lang("en")
        self.addCleanup(i18n.set_lang, "es")
        self.unit, self.early = os.path.join(self.d, "arx.service"), os.path.join(self.d, "arx-firewall.service")
        for name, value in [("UNIT_PATH", self.unit), ("EARLY_UNIT_PATH", self.early),
                            ("DOWN_UNIT_PATH", os.path.join(self.d, "arx-down.service")),
                            ("REVIVE_UNIT_PATH", os.path.join(self.d, "arx-revive.service")),
                            ("REVIVE_TIMER_PATH", os.path.join(self.d, "arx-revive.timer")),
                            ("MAINTENANCE_SLICE_PATH", os.path.join(self.d, "arx-maintenance.slice")),
                            ("SLICE_PATH", os.path.join(self.d, "arx.slice")),
                            ("PLANNED_STOP", os.path.join(self.d, "planned-stop"))]:
            p = mock.patch.object(service, name, value)
            p.start()
            self.addCleanup(p.stop)
        # ni la unidad del gate del host que corre las pruebas (en una VM con Arx instalado existe)
        from arx.modules import custodyboot, dnsearly, gate, tpmlock
        for mod, name in ((gate, "arx-gate.service"), (dnsearly, "arx-dnsearly.service"),
                          (tpmlock, "arx-tpm-lock.service"), (custodyboot, "arx-early-custody.service")):
            p = mock.patch.object(mod, "UNIT_PATH", os.path.join(self.d, name))
            p.start()
            self.addCleanup(p.stop)
        open(dnsearly.UNIT_PATH, "w").write(dnsearly.unit_text("/usr/bin/arx"))
        open(self.unit, "w").write(service.unit_text("/usr/bin/arx", enforce=True))
        open(self.early, "w").write(service.early_unit_text("/usr/bin/arx"))
        open(service.MAINTENANCE_SLICE_PATH, "w").write(service.maintenance_slice_text())
        service._seal_units()
        # Estas pruebas ejercen la verificación con dpkg de la copia instalada (/usr/lib/arx/arx.pyz).
        self.real_runs_from_package = service._runs_from_package
        p = mock.patch.object(service, "_runs_from_package", return_value=True)
        p.start()
        self.addCleanup(p.stop)
        # sin el arx.md5sums del host que corre las pruebas (en una VM con Arx instalado lo habría): estas pruebas
        # ejercen el respaldo con `dpkg --verify`; la comprobación en proceso va en test_self_check_md5.py
        p = mock.patch.object(service.provenance, "DPKG_INFO", os.path.join(self.d, "no-dpkg-info"))
        p.start()
        self.addCleanup(p.stop)

    def _check(self, dpkg="", dropins=(), rc=0):
        class R:
            stdout = dpkg
            returncode = rc
        with mock.patch.object(self.s.maintenance, "run", lambda *a, **k: R()):
            return self.s.self_check(dropin_dirs=dropins)

    def test_capped_but_not_starved_under_saturation(self):
        """Laboratorio de saturación: dentro de su techo, Arx no puede quedar a merced de quien satura el host."""
        unit = self.s.unit_text("/usr/bin/arx")
        for line in ("CPUQuota=50%", "MemoryMax=512M", "TasksMax=256",            # el techo sigue
                     "CPUWeight=1000", "IOWeight=1000", "MemoryMin=64M", "MemoryLow=128M",
                     "OOMScoreAdjust=-900", "ManagedOOMPreference=avoid"):
            self.assertIn(line, unit)
        self.assertNotIn("Nice=5", unit)  # la prioridad baja dejaba a Arx detrás de cualquiera

    def test_stopping_arx_runs_a_report(self):
        """La parada la dice el guardián; la unidad solo anota la que no dijo, sin correr nada de Arx."""
        lines = [x for x in self.s.unit_text("/usr/bin/arx").splitlines() if x.startswith("ExecStopPost=")]
        self.assertEqual(lines, [f"ExecStopPost={self.s.STOP_POST}"])
        self.assertIn(self.s.GOODBYE, self.s.STOP_POST)
        self.assertNotIn("/usr/bin/arx", lines[0])

    def test_on_failure_reports_the_real_restart_state_and_keeps_the_revive_policy(self):
        """B61: OnFailure también corre con auto-restart; no equivale a StartLimit agotado."""
        unit = self.s.unit_text("/usr/bin/arx")
        self.assertIn("OOMScoreAdjust=-900", unit)
        self.assertIn("OnFailure=arx-down.service", unit)
        self.assertIn("TimeoutStopSec=90", unit)
        down_unit = self.s.down_unit_text("/usr/bin/arx")
        self.assertIn("ExecStart=/usr/bin/arx service down", down_unit)
        self.assertIn("TimeoutStartSec=90", down_unit)
        self.assertNotIn("gave up restarting", down_unit)
        revive = self.s.revive_unit_text()
        self.assertIn(" service revive-due\n", revive.split("ExecStart")[0])
        with mock.patch("arx.modules.selfprotect.window_stop_due", return_value=False):   # una parada a mano no se deshace
            asked = []
            self.assertEqual(self.s.revive_due(run=lambda argv: asked.append(argv) or 1), 1)
            self.assertEqual(asked[0][1:], ["is-failed", "-q", "arx.service", "arx-gate.service"])
            self.assertEqual(self.s.revive_due(run=lambda argv: 0), 0)
        self.assertIn("OnUnitActiveSec=15min", self.s.revive_timer_text())

        cases = [
            ("scheduled", "ActiveState=activating\nSubState=auto-restart\nResult=oom-kill\nNRestarts=1\n",
             "restart 1 is scheduled in 10 seconds"),
            ("recovered", "ActiveState=active\nSubState=running\nResult=success\nNRestarts=1\n",
             "has already recovered"),
            # systemd 255 real (Ubuntu 24.04, lab): al agotar el límite en reinicios automáticos queda
            # failed y Result conserva el motivo original; start-limit-hit solo llega con un arranque manual.
            ("exhausted", "ActiveState=failed\nSubState=failed\nResult=exit-code\nNRestarts=9\nRestart=always\n",
             "restart limit is exhausted"),
            ("exhausted", "ActiveState=failed\nSubState=failed\nResult=start-limit-hit\nNRestarts=10\n",
             "restart limit is exhausted"),
            ("failed", "ActiveState=failed\nSubState=failed\nResult=exit-code\nNRestarts=0\n",
             "remains failed without evidence that the restart limit was exhausted"),
            # alguien quitó Restart=always: quedarse en failed ya no prueba el agotamiento
            ("failed", "ActiveState=failed\nSubState=failed\nResult=exit-code\nNRestarts=3\nRestart=no\n",
             "remains failed without evidence that the restart limit was exhausted"),
            ("unknown", "", "restart state is unknown"),
        ]
        from arx.modules import response
        for expected, stdout, phrase in cases:
            with self.subTest(state=expected):
                class R:
                    returncode = 0
                R.stdout = stdout
                sent = []
                with mock.patch.object(self.s.subprocess, "run", return_value=R()), \
                        mock.patch.object(response, "record") as record:
                    self.s.down(notify_send=lambda text: sent.append(text) or {"telegram": "ok"})
                incident = record.call_args_list[0].args[0]
                self.assertEqual(incident["kind"], "self_down")
                self.assertEqual(incident["sev"], "crit")
                self.assertEqual(incident["restart_state"], expected)
                self.assertIn(phrase, incident["detail"])
                self.assertIn(phrase, sent[0])
                self.assertNotIn("gave up restarting", incident["detail"])
                self.assertEqual(record.call_args_list[1].args[0]["results"], {"telegram": "ok"})
        self.assertEqual(incident["restart_state"], "unknown")
        self.assertIsNone(incident["restarts"])

    def test_an_active_unit_wins_over_a_stale_start_limit_result(self):
        """B61: un Result viejo jamás convierte un Arx que ya corre en caída terminal."""
        from arx.modules import response
        class R:
            returncode = 0
            stdout = "ActiveState=active\nSubState=running\nResult=start-limit-hit\nNRestarts=10\n"
        with mock.patch.object(self.s.subprocess, "run", return_value=R()), \
                mock.patch.object(response, "record") as record:
            self.s.down(notify_send=lambda text: {})
        self.assertEqual(record.call_args_list[0].args[0]["restart_state"], "recovered")

    def test_an_untouched_arx_says_nothing(self):
        self.assertEqual(self._check(), [])

    def test_a_busy_slot_postpones_the_self_check_instead_of_raising_an_alarm(self):
        with mock.patch.object(self.s.maintenance, "run", side_effect=self.s.maintenance.SlotBusy("busy")):
            self.assertEqual(self.s.self_check(dropin_dirs=()), [])
        with mock.patch.object(self.s.maintenance, "run",
                               side_effect=self.s.maintenance.MaintenanceUnavailable("no systemd-run")), \
                mock.patch.object(self.s.maintenance, "_in_arx_service", return_value=True):
            kinds = [f["kind"] for f in self.s.self_check(dropin_dirs=())]
        self.assertEqual(kinds, ["self_check_unavailable"])  # sin aislamiento sí se dice

    def test_dpkg_only_verifies_the_copy_dpkg_installed(self):
        """Revisión independiente: instalado por snap, dpkg --verify arx fallaba en cada vuelta."""
        real = mock.patch.object(self.s, "_runs_from_package", self.real_runs_from_package)
        real.start()  # aquí se mide la función real, sin el doble del setUp
        self.addCleanup(real.stop)
        for argv in (["/snap/arx/12/arx.pyz", "guard"], ["/usr/lib/python3/dist-packages/arx/cli.py", "guard"],
                     ["-m", "guard"]):
            with mock.patch.object(self.s.sys, "argv", argv), \
                    mock.patch.object(self.s.maintenance, "run") as run:
                self.assertEqual(self.s.self_check(dropin_dirs=()), [], argv)
            run.assert_not_called()
        from arx.modules import provenance
        with mock.patch.object(self.s.sys, "argv", ["/usr/lib/arx/arx.pyz", "guard"]), \
                mock.patch.object(self.s.os.path, "realpath", side_effect=lambda p: p), \
                mock.patch.object(provenance, "package_of", lambda p: "arx"):
            self.assertTrue(self.s._runs_from_package())
        # W9 (Rocky 9): copiado a mano en esa ruta, sin paquete, no se verifica contra una base que no lo conoce
        with mock.patch.object(self.s.sys, "argv", ["/usr/lib/arx/arx.pyz", "guard"]), \
                mock.patch.object(self.s.os.path, "realpath", side_effect=lambda p: p), \
                mock.patch.object(provenance, "package_of", lambda p: None):
            self.assertFalse(self.s._runs_from_package())

    def test_the_maintenance_slice_is_sealed_and_bounded_separately(self):
        text = self.s.maintenance_slice_text()
        for line in ("MemoryHigh=384M", "MemoryMax=512M", "CPUQuota=50%", "TasksMax=64"):
            self.assertIn(line, text)
        self.assertIn(self.s.MAINTENANCE_SLICE_PATH, self.s._units())
        self.assertTrue(any(p.endswith("/arx-maintenance.slice.d") for p in self.s.DROPIN_DIRS))
        self.assertIn(self.s.MAINTENANCE_SLICE_PATH,
                      self.s.config.read_json(self.s.config.state_dir() / "self.json"))

    def test_a_package_upgrade_refreshes_only_the_slice_seal_without_restarting(self):
        path = self.s.config.state_dir() / "self.json"
        sealed = self.s.config.read_json(path)
        sealed[self.unit] = "preserve-the-existing-unit-seal"
        self.s.config.write_json(path, sealed)
        with open(self.s.MAINTENANCE_SLICE_PATH, "w") as fh:
            fh.write("MemoryMax=64G\n")
        from arx.modules import custodyboot, gate, tpmlock
        open(gate.UNIT_PATH, "w").write(gate.unit_text("/usr/bin/arx gate run"))  # 0.1.0 → 0.1.0: ya tiene el gate
        open(tpmlock.UNIT_PATH, "w").write(tpmlock.unit_text("/usr/bin/arx"))      # y su lectura temprana
        open(custodyboot.UNIT_PATH, "w").write(custodyboot.unit_text("/usr/bin/arx"))
        with mock.patch.object(self.s, "_systemd_available", lambda: True), \
                mock.patch.object(self.s, "_is_root", lambda: True), \
                mock.patch.object(self.s.subprocess, "run") as systemctl:
            self.assertEqual(self.s.refresh_maintenance(), 0)
        sealed = self.s.config.read_json(path)
        self.assertEqual(sealed[self.unit], "preserve-the-existing-unit-seal")
        self.assertEqual(sealed[self.s.MAINTENANCE_SLICE_PATH], self.s._sha(self.s.MAINTENANCE_SLICE_PATH))
        self.assertIn("MemoryMax=512M", open(self.s.MAINTENANCE_SLICE_PATH).read())
        # el guardián no se rearranca (lo hace el postinst si el preinst lo paró); el gate se arranca: el preinst lo paró
        self.assertEqual([c.args[0] for c in systemctl.call_args_list],
                         [["systemctl", "daemon-reload"], ["systemctl", "start", "arx-gate"],
                          ["systemctl", "daemon-reload"]])

    def test_an_upgrade_from_before_the_gate_installs_it_and_starts_only_it(self):
        """≤ 0.0.9.x → 0.1.0: el proceso de permisos llega con la actualización (sin tocar el guardián)."""
        from arx.modules import gate
        with mock.patch.object(self.s, "_systemd_available", lambda: True), \
                mock.patch.object(self.s, "_is_root", lambda: True), \
                mock.patch.object(gate, "install_unit", lambda exe: True) as _inst, \
                mock.patch.object(self.s.subprocess, "run") as systemctl:
            self.assertEqual(self.s.refresh_maintenance(), 0)
        calls = [c.args[0] for c in systemctl.call_args_list]
        self.assertIn(["systemctl", "enable", "--now", "arx-gate"], calls)
        self.assertFalse([c for c in calls if "arx" in c or "arx.service" in c], calls)  # el guardián, intacto

    def test_reinstalling_the_service_keeps_what_learn_auto_sealed(self):
        """`arx service install --enforce` después de `learn --auto`: el temporizador sigue siendo de Arx."""
        path = self.s.config.state_dir() / "self.json"
        sealed = self.s.config.read_json(path)
        sealed[self.s.AUTO_TIMER_PATH] = "sealed-by-learn-auto"
        sealed[self.unit] = "stale"
        self.s.config.write_json(path, sealed)
        self.s._seal_units()
        sealed = self.s.config.read_json(path)
        self.assertEqual(sealed[self.s.AUTO_TIMER_PATH], "sealed-by-learn-auto")  # su huella de entonces, no otra
        self.assertEqual(sealed[self.unit], self.s._sha(self.unit))  # lo que acaba de escribir, resellado

    def test_an_upgrade_rewrites_the_units_arx_sealed_and_keeps_their_mode(self):
        """0.0.9.1: `service install` solo corre la primera vez; el blindaje ante la saturación llega por la actualización."""
        old = self.s.unit_text("/usr/bin/arx", enforce=True).replace("CPUWeight=1000\n", "").replace(
            "OOMScoreAdjust=-900", "OOMScoreAdjust=0")
        open(self.unit, "w").write(old)
        self.s._seal_units()  # así la dejó la versión anterior
        with mock.patch.object(self.s, "_systemd_available", lambda: True), \
                mock.patch.object(self.s, "_is_root", lambda: True), \
                mock.patch.object(self.s.subprocess, "run"):
            self.assertEqual(self.s.refresh_maintenance(), 0)
        now = open(self.unit).read()
        self.assertIn("OOMScoreAdjust=-900", now)
        self.assertIn("guard --enforce", now)  # su mismo modo
        sealed = self.s.config.read_json(self.s.config.state_dir() / "self.json")
        self.assertEqual(sealed[self.unit], self.s._sha(self.unit))  # resellada: no se acusa a sí misma
        self.assertEqual(self._check(), [])

    def test_an_upgrade_also_refreshes_a_package_install_whose_exec_has_spaces(self):
        """B91: lo instalado por paquete arranca con «/usr/bin/env python3 /usr/lib/arx/arx.pyz»."""
        exe = "/usr/bin/env python3 /usr/lib/arx/arx.pyz"
        old = self.s.unit_text(exe, enforce=True).replace("OOMScoreAdjust=-900", "OOMScoreAdjust=0")
        open(self.unit, "w").write(old)
        self.s._seal_units()
        with mock.patch.object(self.s, "_systemd_available", lambda: True), \
                mock.patch.object(self.s, "_is_root", lambda: True), \
                mock.patch.object(self.s.subprocess, "run"):
            self.assertEqual(self.s.refresh_maintenance(), 0)
        now = open(self.unit).read()
        self.assertIn("OOMScoreAdjust=-900", now)
        # verificación de c0dbcc0: y el intérprete, en modo aislado (-I)
        self.assertIn("ExecStart=/usr/bin/env python3 -I -S /usr/lib/arx/arx.pyz guard --enforce", now)
        self.assertIn("UnsetEnvironment=LD_PRELOAD", now)

    def test_an_upgrade_never_rewrites_a_unit_someone_changed(self):
        text = open(self.unit).read() + "# local change\n"
        open(self.unit, "w").write(text)  # después del sellado: no es de Arx
        with mock.patch.object(self.s, "_systemd_available", lambda: True), \
                mock.patch.object(self.s, "_is_root", lambda: True), \
                mock.patch.object(self.s.subprocess, "run"), mock.patch("sys.stdout"):
            self.s.refresh_maintenance()
        self.assertEqual(open(self.unit).read(), text)

    def test_a_stuck_daemon_reload_does_not_hang_a_package_upgrade(self):
        with mock.patch.object(self.s, "_systemd_available", lambda: True), \
                mock.patch.object(self.s, "_is_root", lambda: True), \
                mock.patch.object(self.s.subprocess, "run",
                                  side_effect=self.s.subprocess.TimeoutExpired("systemctl", 20)):
            self.assertEqual(self.s.refresh_maintenance(), 1)

    def test_an_old_seal_without_the_maintenance_slice_is_not_clean(self):
        path = self.s.config.state_dir() / "self.json"
        sealed = self.s.config.read_json(path)
        del sealed[self.s.MAINTENANCE_SLICE_PATH]
        self.s.config.write_json(path, sealed)
        found = self._check()
        self.assertTrue(any(f["kind"] == "self_tamper" and
                            self.s.MAINTENANCE_SLICE_PATH in f["detail"] for f in found))

    def test_unavailable_dpkg_verification_is_explicitly_unknown_not_clean(self):
        from arx.modules import maintenance
        with mock.patch.object(self.s.maintenance, "run",
                               side_effect=maintenance.MaintenanceUnavailable("no sibling scope")):
            found = self.s.self_check(dropin_dirs=())
        self.assertEqual([(f["kind"], f["sev"]) for f in found], [("self_check_unavailable", "high")])
        self.assertIn("could not run", found[0]["detail"])

    def test_dpkg_error_output_is_unknown_not_a_clean_self_check(self):
        found = self._check(dpkg="dpkg: unable to access the database\n", rc=2)
        self.assertEqual([(f["kind"], f["sev"]) for f in found], [("self_check_unavailable", "high")])
        self.assertIn("could not run", found[0]["detail"])

    def test_a_missing_packaged_file_is_tamper_not_a_clean_self_check(self):
        found = self._check(dpkg="missing   /usr/lib/arx/arx.pyz\n", rc=1)
        self.assertEqual([(f["kind"], f["sev"]) for f in found], [("self_tamper", "crit")])
        self.assertIn("/usr/lib/arx/arx.pyz", found[0]["detail"])

    def test_a_changed_unit_a_dropin_or_changed_code_is_critical(self):
        open(self.unit, "w").write(self.s.unit_text("/usr/bin/arx", enforce=False))  # alguien le quitó --enforce
        d = os.path.join(self.d, "arx.service.d")
        os.makedirs(d)
        open(os.path.join(d, "override.conf"), "w").write("[Service]\nExecStartPre=/tmp/x\n")
        found = self._check(dpkg="??5??????   /usr/lib/arx/arx.pyz\n", dropins=(d,))
        self.assertEqual([f["sev"] for f in found], ["crit"] * 3)
        text = " ".join(f["detail"] for f in found)
        for what in ("arx.service was changed", "override.conf", "/usr/lib/arx/arx.pyz"):
            self.assertIn(what, text)

    def test_a_stop_is_reported_unless_planned_or_a_shutdown(self):
        sent = []
        env = {"SERVICE_RESULT": "signal", "EXIT_CODE": "killed", "EXIT_STATUS": "KILL"}

        class R:
            stdout = "running\n"
        with mock.patch.object(self.s.subprocess, "run", lambda *a, **k: R()):
            self.s.stopped(env, notify_send=sent.append)
        self.assertEqual(len(sent), 1)
        self.assertIn("signal (killed KILL)", sent[0])
        open(self.s.PLANNED_STOP, "w").close()
        old = time.time() - 3600
        os.utime(self.s.PLANNED_STOP, (old, old))  # una marca vieja (de una desinstalación con Arx ya parado)
        with mock.patch.object(self.s.subprocess, "run", lambda *a, **k: R()):
            self.s.stopped(env, notify_send=sent.append)
        self.assertEqual(len(sent), 2)  # no se traga una parada de verdad
        self.assertFalse(os.path.exists(self.s.PLANNED_STOP))
        open(self.s.PLANNED_STOP, "w").close()  # su propia desinstalación
        with mock.patch.object(self.s.subprocess, "run", lambda *a, **k: R()):
            self.s.stopped(env, notify_send=sent.append)
        R.stdout = "stopping\n"  # un apagado
        with mock.patch.object(self.s.subprocess, "run", lambda *a, **k: R()):
            self.s.stopped(env, notify_send=sent.append)
        self.assertEqual(len(sent), 2)
        from arx.modules import response
        import json
        with open(response._incidents_path()) as f:
            entries = [json.loads(line) for line in f]
        self.assertEqual(sum(e.get("kind") == "self_stopped" for e in entries), 3)  # planificada no; apagado, sí
        # el de un apagado (o un reinicio ordenado), sin alarma: «Arx se detuvo: success (exited 0)» no es crítico
        last = [e for e in entries if e.get("kind") == "self_stopped"][-1]
        self.assertEqual(last.get("sev"), "low")
        self.assertIn("system shutdown", last.get("detail", ""))
        self.assertEqual(sum(e.get("kind") == "notify_result" for e in entries), 2)  # ni planificada ni apagado

    def test_a_systemd_restart_is_a_medium_notice_not_a_critical_stop(self):
        """u24, 2026-12-03: unattended-upgrades subió python3.12 y needrestart reinició Arx dos veces; cada una salía
        como crítica «Arx se detuvo» y se enviaba. Un `systemctl restart` vuelve solo; `systemctl stop` no."""
        sent = []
        env = {"SERVICE_RESULT": "success", "EXIT_CODE": "killed", "EXIT_STATUS": "TERM"}

        def run_with(jobs):
            def run(argv, **k):
                class R:
                    stdout = jobs if argv[:2] == ["systemctl", "list-jobs"] else "running\n"
                return R()
            return run
        with mock.patch.object(self.s.subprocess, "run", run_with("4021 arx.service restart running\n")):
            self.s.stopped(env, notify_send=sent.append)
        self.assertEqual(sent, [])
        with mock.patch.object(self.s.subprocess, "run", run_with("4022 arx.service stop running\n")):
            self.s.stopped(env, notify_send=sent.append)
        self.assertEqual(len(sent), 1)  # una parada de verdad sigue siendo crítica y se avisa
        from arx.modules import response
        import json
        with open(response._incidents_path()) as f:
            kinds = [(e.get("kind"), e.get("sev")) for e in map(json.loads, f)]
        self.assertIn(("self_restarted", "med"), kinds)
        self.assertEqual(sum(k == ("self_stopped", "crit") for k in kinds), 1)

    def test_the_stop_notification_result_is_kept_for_every_channel_outcome(self):
        """F4/C3: un envío «ok», un error ya redactado y la ausencia de canales deben quedar en evidencia."""
        from arx.modules import response
        env = {"SERVICE_RESULT": "success", "EXIT_CODE": "exited", "EXIT_STATUS": "0"}

        class R:
            stdout = "running\n"

        for results in ({"telegram": "ok"}, {"telegram": "error: [REDACTED]"}, {}):
            with self.subTest(results=results):
                with (mock.patch.object(self.s.subprocess, "run", lambda *a, **k: R()),
                      mock.patch.object(response, "record") as record):
                    self.s.stopped(env, notify_send=lambda text: results)
                entries = [call.args[0] for call in record.call_args_list]
                self.assertEqual(entries[0]["kind"], "self_stopped")
                self.assertEqual(entries[1], {"kind": "notify_result", "sev": "info",
                                              "event": "self_stopped", "results": results})

    def test_the_down_notification_result_is_kept_too(self):
        from arx.modules import response
        results = {"telegram": "ok"}
        with mock.patch.object(response, "record") as record:
            self.s.down(notify_send=lambda text: results)
        entries = [call.args[0] for call in record.call_args_list]
        self.assertEqual(entries[0]["kind"], "self_down")
        self.assertEqual(entries[1], {"kind": "notify_result", "sev": "info",
                                      "event": "self_down", "results": results})

    def test_notification_results_round_trip_through_jsonl_without_nested_secrets(self):
        """B60: evidencia real, no solo mocks; un canal ok no oculta el error redactado del otro."""
        from arx import config, redact
        from arx.modules import response
        token = "123456789:AAH-bot-secret-token-xyz"
        config.save_secrets({"telegram_bot_token": token})
        results = {"telegram": "ok", "webhook": f"error: https://user:{token}@hook.invalid/ timed out"}
        self.s._notify_and_record("self_stopped", "Arx stopped", notify_send=lambda text: results)
        raw = open(response._incidents_path(), encoding="utf-8").read()
        self.assertNotIn(token, raw)
        entry = json.loads(raw.splitlines()[-1])
        self.assertEqual(entry["kind"], "notify_result")
        self.assertEqual(entry["event"], "self_stopped")
        self.assertEqual(entry["results"]["telegram"], "ok")
        self.assertIn(redact.redacted(), entry["results"]["webhook"])
        self.assertNotIn(token, entry["results"]["webhook"])

    def test_nested_secrets_are_redacted_at_the_incident_writer_boundary(self):
        """La frontera de persistencia protege también futuros resultados anidados, no solo notify."""
        from arx import config, redact
        from arx.modules import response
        token = "123456789:AAH-bot-secret-token-xyz"
        config.save_secrets({"telegram_bot_token": token})
        response.record({"kind": "test", "results": {"channels": [{"detail": token}], "ok": True}})
        raw = open(response._incidents_path(), encoding="utf-8").read()
        self.assertNotIn(token, raw)
        entry = json.loads(raw)
        self.assertEqual(entry["results"]["channels"][0]["detail"], redact.redacted())
        self.assertTrue(entry["results"]["ok"])


class OperatorEvasionTests(unittest.TestCase):
    """B29: un `nc host 22` sin autenticar volvía intocable al atacante."""

    def setUp(self):
        _isolate(self)
        from arx.modules import recon, response
        self.rc, self.r = recon, response
        for obj, name, value in ((response, "ssh_ports", lambda: {22}), (recon, "local_ips", lambda: {"127.0.0.1"}),
                                 # 0.1.2, 03-H9: la sesión es de una cuenta que administra
                                 (response, "_proc_uid", lambda pid: 1001),
                                 (response, "_admin_accounts", lambda: {"root", "ana"}),
                                 (response.admins, "account_is_admin",
                                  lambda name, uid=None, block=True, sig=None: name in ("root", "ana"))):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)
        p = mock.patch("pwd.getpwuid", lambda uid: pwd.struct_passwd(("ana", "x", 1001, 1001, "", "/home/ana",
                                                                       "/bin/bash")))
        p.start()
        self.addCleanup(p.stop)
        system_binaries(self)   # 03-H1: el sshd del sistema por su identidad

    def _ips(self, titles, exe="/usr/sbin/sshd"):
        conns = [{"remote_ip": "198.51.100.7", "state": "ESTABLISHED", "local_port": 22, "exe": exe, "pid": pid}
                 for pid in titles]
        with mock.patch.object(self.rc, "connection_owners", lambda: conns), \
             mock.patch.object(self.r, "_proc_title", titles.get):
            return self.r._never_block_ips()

    def test_a_connection_that_never_authenticated_protects_nobody(self):
        for title in ("sshd: [accepted]", "sshd: unknown [priv]", "sshd: unknown [net]", "sshd: root [priv]",
                      "sshd: root [net]", "sshd: /usr/sbin/sshd -D [listener] 1 of 10-100 startups"):
            for _ in range(3):
                self.assertNotIn("198.51.100.7", self._ips({9: title}), title)

    def test_a_real_session_that_persists_is_protected(self):
        for title in ("sshd: ana@pts/0", "sshd: ana@notty", "sshd-session: ana@pts/3"):
            self.r.config.write_json(self.r.config.state_dir() / "ssh-peers.json", {})
            self.assertNotIn("198.51.100.7", self._ips({9: title}), title)  # la primera vez aún no
            self.assertIn("198.51.100.7", self._ips({9: title}), title)

    def test_the_title_alone_is_not_enough(self):
        """Cualquier programa puede ponerse ese título: también tiene que ser sshd."""
        self._ips({9: "sshd: ana@pts/0"}, exe="/tmp/falso")
        self.assertNotIn("198.51.100.7", self._ips({9: "sshd: ana@pts/0"}, exe="/tmp/falso"))


class CritReserveTests(unittest.TestCase):
    """Agotar el freno a propósito no debe dejar sin respuesta a un reverse shell."""

    def setUp(self):
        _isolate(self)
        from arx.modules import response
        self.r = response
        now = datetime.now(timezone.utc)
        for _ in range(response.MAX_TIER1_PER_HOUR):
            response._note_action(now)

    def test_normal_findings_stop_at_the_limit(self):
        self.assertTrue(self.r.breaker_tripped(sev="high"))

    def test_critical_findings_have_their_own_margin(self):
        self.assertFalse(self.r.breaker_tripped(sev="crit"))

    def test_the_margin_also_ends(self):
        for _ in range(self.r.CRIT_RESERVE):
            self.r._note_action()
        self.assertTrue(self.r.breaker_tripped(sev="crit"))


@_fakeproc.isolated
class HostileHostDataTests(unittest.TestCase):
    """Quien controla un nombre de fichero controla estos datos: no pueden tumbar a Arx,
    falsear su salida ni librar a un dropper de la contención."""

    SURROGATE = "/tmp/x\udcff\udcfe"

    def setUp(self):
        _isolate(self)
        from arx.modules import guard, response
        self.g = guard
        self.r = response

    def test_printable_escapes_only_what_is_dangerous(self):
        from arx.redact import printable
        self.assertEqual(printable("escaneo desde 10.0.0.1 (≥8 puertos) → sí"),
                         "escaneo desde 10.0.0.1 (≥8 puertos) → sí")
        self.assertEqual(printable("a\n  [info] todo en orden"), "a\\n  [info] todo en orden")
        self.assertEqual(printable("a\x1b[2K"), "a\\x1b[2K")
        printable(self.SURROGATE).encode("utf-8")  # no lanza

    def test_non_utf8_path_survives_the_whole_response(self):
        """Antes: UnicodeEncodeError en fingerprint → con Restart=always, bucle de ceguera."""
        f = self.g._prepare({"kind": "executables", "sev": "high", "item": self.SURROGATE,
                             "detail": f"nuevo: {self.SURROGATE}", "why": "w",
                             "set": "executables", "target": {"exe": self.SURROGATE}})
        o = self.r.handle(f, enforce=False, cfg={})
        self.assertIn("propuesta", o["status"])
        self.assertTrue(self.r.load_findings())
        self.r.fingerprint({"fp_key": f"x|{self.SURROGATE}"})

    def test_state_files_roundtrip_non_utf8_exactly(self):
        from arx import config
        path = config.state_dir() / "x.json"
        config.write_json(path, {"exe": self.SURROGATE, "txt": "sí"})
        self.assertEqual(config.read_json(path)["exe"], self.SURROGATE)

    def test_newline_in_a_path_cannot_forge_output_lines(self):
        f = self.g._prepare({"kind": "gauge", "sev": "low", "why": "w",
                             "detail": "x\n  [info] todo en orden"})
        self.assertNotIn("\n", f["detail"])

    def test_one_bad_finding_does_not_stop_the_others(self):
        good = {"kind": "gauge", "sev": "low", "detail": "bien", "why": "w"}
        bad = {"kind": "gauge", "sev": "high", "detail": "mal", "why": "w"}
        real = self.r.handle

        def handle(f, **kw):
            if f["detail"] == "mal":
                raise RuntimeError("boom")
            return real(f, **kw)
        from arx.modules import baseline, canaries, pressure, sensors, users
        # ni la carga del host (su PSI y las cuentas de eventos perdidos, que son de todo el proceso) ni sus programas de red
        # ni sus cuentas entran: en un runner de GitHub el PSI de disco pasa a menudo del 30 %, y algunos llevan dos programas
        # en su interfaz
        with mock.patch.object(self.r, "ensure_nft_tracking", lambda: False), \
             mock.patch.object(pressure, "check", lambda *a, **k: []), \
             mock.patch("arx.modules.nethooks.findings", lambda *a: []), \
             mock.patch.object(users, "account_findings", lambda **k: []), \
             mock.patch.object(users, "suspicious_findings", lambda: []), \
             mock.patch.object(baseline, "snapshot", lambda: {}), \
             mock.patch.object(baseline, "compare", lambda b, s: [good, bad]), \
             mock.patch.object(self.g, "_integrity_drift", lambda b, i: []), \
             mock.patch.object(canaries, "check", lambda: []), \
             mock.patch.object(sensors, "collect_events", lambda: []), \
             mock.patch.object(self.g, "_detectors_010", lambda base, snap, sets: []), \
             mock.patch.object(self.r, "handle", handle):
            findings, outcomes = self.g.sweep({}, cfg={})
        self.assertEqual(len(outcomes), 2, findings)
        self.assertIn("error al procesar", outcomes[0]["status"])  # high primero
        self.assertIn("observado", outcomes[1]["status"])

    def test_analysis_cannot_delay_the_response(self):
        """Agotado el tope del barrido se responde sin veredicto, no se espera al análisis."""
        f = {"kind": "executables", "sev": "high", "detail": "d", "why": "w",
             "target": {"exe": "/tmp/x"}}
        with mock.patch("arx.modules.sandbox.enrich_finding", side_effect=AssertionError):
            self.assertEqual(self.g._prepare(f, enrich=False)["detail"], "d")

    def test_self_deleted_dropper_is_still_found(self):
        """Antes: `rm` tras ejecutarse bastaba para esquivar la suspensión."""
        with mock.patch.object(self.r.os, "listdir", lambda p: ["4242", "self"]), \
             mock.patch.object(self.r.os, "readlink", lambda p: "/tmp/miner (deleted)"):
            self.assertEqual(self.r._pids_for_exe("/tmp/miner"), [4242])


if __name__ == "__main__":
    unittest.main()
