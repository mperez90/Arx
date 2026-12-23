"""Pista Q · M2 parte B — el barrido envía una alerta por grupo y registra incident_group."""
import os
import shutil

os.environ["ARX_LANG"] = "es"

import sys
import tempfile
import unittest
import unittest.mock as mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))


def _pair(item, sev, by):
    f = {"kind": "integrity", "sev": sev, "item": item, "set": "integrity", "detail": f"{item} changed",
         "target": {"path": item}, "by": by}
    o = {"fp": item, "sev": sev, "new": True, "tier": 2, "detail": f["detail"]}
    return f, o


class SweepGroupsTheBatch(unittest.TestCase):

    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        os.environ["ARX_STATE_DIR"] = os.path.join(d, "s")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(d, "c")
        os.makedirs(os.environ["ARX_STATE_DIR"], exist_ok=True)
        os.makedirs(os.environ["ARX_CONFIG_DIR"], exist_ok=True)
        import importlib
        from arx import config
        importlib.reload(config)
        from arx.modules import guard
        importlib.reload(guard)
        self.guard = guard

    def _run(self, pairs):
        sl = self.guard.SlowLayer({}, {"meta": {}, "sets": {}}, enforce=False)
        sent = []
        findings = [f for f, _ in pairs]
        outcomes = [o for _, o in pairs]
        with mock.patch("arx.notify.channels", return_value=["telegram"]), \
             mock.patch("arx.notify.worth_alerting", return_value=True), \
             mock.patch("arx.notify.send", side_effect=lambda text, cfg=None, **k: sent.append(text)), \
             mock.patch.object(self.guard.engine, "Engine") as Eng:
            Eng.return_value.providers_in_order.return_value = []  # sin modelo → due, sin esperar
            sl.feed(findings, outcomes, flush=True)
        return sent

    def test_three_changes_in_one_session_are_one_alert(self):
        sess = [{"exe": "/usr/bin/sed", "auid": "1000", "ses": "7", "pid": 1, "uid": 0}]
        sent = self._run([_pair("/etc/cron.d/x", "high", sess),
                          _pair("/etc/sudoers.d/x", "crit", sess),
                          _pair("/root/.ssh/authorized_keys", "high", sess)])
        self.assertEqual(len(sent), 1, sent)          # UNA alerta
        self.assertIn("crit", sent[0])                 # con la severidad máxima
        # y se registró el grupo con los 3 fp
        import json
        from arx import config
        lines = (config.state_dir() / "incidents.jsonl").read_text().splitlines()
        groups = [json.loads(l) for l in lines if json.loads(l).get("kind") == "incident_group"]
        self.assertEqual(len(groups), 1)
        self.assertEqual(len(groups[0]["members"]), 3)

    def test_two_different_causes_are_one_message_with_two_groups(self):
        # HZ#M2-1: M2 reduce avisos → UN mensaje por lote, con los dos grupos dentro
        sess = [{"exe": "/usr/bin/sed", "auid": "1000", "ses": "7", "pid": 1, "uid": 0}]
        dpkg = [{"exe": "/usr/bin/dpkg", "auid": "0", "ses": "3", "pid": 2, "uid": 0}]
        sent = self._run([_pair("/etc/a", "high", sess), _pair("/etc/b", "high", sess),
                          _pair("/etc/apt/c", "high", dpkg), _pair("/usr/bin/d", "high", dpkg)])
        self.assertEqual(len(sent), 1, sent)           # UN mensaje
        self.assertIn("sesión", sent[0])               # con ambos grupos
        self.assertIn("transacción de paquetes", sent[0])


    def _sl_and_sink(self):
        sl = self.guard.SlowLayer({}, {"meta": {}, "sets": {}}, enforce=False)
        sent = []
        import contextlib
        cm = contextlib.ExitStack()
        cm.enter_context(mock.patch("arx.notify.channels", return_value=["telegram"]))
        cm.enter_context(mock.patch("arx.notify.passes_min_sev", return_value=True))
        cm.enter_context(mock.patch("arx.notify.send", side_effect=lambda text, cfg=None, **k: sent.append(text)))
        Eng = cm.enter_context(mock.patch.object(self.guard.engine, "Engine"))
        Eng.return_value.providers_in_order.return_value = []
        return sl, sent, cm

    def test_a_late_member_of_an_open_group_is_a_line_not_a_full_alert(self):
        # HZ#M2-4: el mismo grupo en un lote posterior, sin subir severidad, va en una línea
        sess = [{"exe": "/usr/bin/sed", "auid": "1000", "ses": "7", "pid": 1, "uid": 0}]
        sl, sent, cm = self._sl_and_sink()
        with cm, mock.patch("arx.notify.in_quiet_hours", return_value=False):
            p1 = [_pair("/etc/a", "high", sess), _pair("/etc/b", "high", sess)]
            sl.feed([f for f, _ in p1], [o for _, o in p1], flush=True)
            p2 = [_pair("/etc/c", "high", sess)]  # misma sesión, no sube severidad
            sl.feed([f for f, _ in p2], [o for _, o in p2], flush=True)
        self.assertIn("sesión", sent[0])                 # 1ª: alerta completa
        self.assertIn("ya avisado", sent[1])             # 2ª: una línea, no alerta completa
        self.assertNotIn("Detalle de cualquiera", sent[1])

    def test_quiet_hours_defer_then_flush(self):
        # HZ#M7-1: un high en silencio no sale; al salir de la ventana, se vuelca
        sess = [{"exe": "/usr/bin/sed", "auid": "1000", "ses": "7", "pid": 1, "uid": 0}]
        sl, sent, cm = self._sl_and_sink()
        with cm:
            with mock.patch("arx.notify.in_quiet_hours", return_value=True):
                p = [_pair("/etc/a", "high", sess)]
                sl.feed([f for f, _ in p], [o for _, o in p], flush=True)
            self.assertEqual(sent, [])                   # nada sale en silencio
            with mock.patch("arx.notify.in_quiet_hours", return_value=False):
                p = [_pair("/etc/b", "crit", sess)]
                sl.feed([f for f, _ in p], [o for _, o in p], flush=True)
        self.assertTrue(any("silencio" in s for s in sent))   # se volcó lo diferido

    def test_muted_suppresses_noncrit_highs(self):
        # HZ#M7-4 (regresión de /callar): con mute manual, los high no salen (ni se difieren)
        sess = [{"exe": "/usr/bin/sed", "auid": "1000", "ses": "7", "pid": 1, "uid": 0}]
        sl, sent, cm = self._sl_and_sink()
        with cm, mock.patch("arx.notify.in_quiet_hours", return_value=False), \
             mock.patch("arx.notify.muted", return_value=True), \
             mock.patch("arx.notify.defer_findings") as defer:
            p = [_pair("/etc/a", "high", sess)]
            sl.feed([f for f, _ in p], [o for _, o in p], flush=True)
        self.assertEqual(sent, [])          # no sale
        defer.assert_not_called()           # ni se difiere (es silencio manual)

    def test_deferred_flushes_when_window_ends_even_with_no_new_findings(self):
        # HZ#M7-5: 07:00 sin hallazgos nuevos → el compendio sale igual
        sess = [{"exe": "/usr/bin/sed", "auid": "1000", "ses": "7", "pid": 1, "uid": 0}]
        sl, sent, cm = self._sl_and_sink()
        with cm:
            with mock.patch("arx.notify.in_quiet_hours", return_value=True), \
                 mock.patch("arx.notify.muted", return_value=False):
                p = [_pair("/etc/a", "high", sess)]
                sl.feed([f for f, _ in p], [o for _, o in p], flush=True)
            self.assertEqual(sent, [])
            with mock.patch("arx.notify.in_quiet_hours", return_value=False), \
                 mock.patch("arx.notify.muted", return_value=False):
                sl.feed([], [], flush=True)          # NINGÚN hallazgo nuevo
        self.assertTrue(any("silencio" in s for s in sent))   # aun así se volcó

    def test_a_crit_in_quiet_hours_goes_out_immediately(self):
        sess = [{"exe": "/usr/bin/sed", "auid": "1000", "ses": "7", "pid": 1, "uid": 0}]
        sl, sent, cm = self._sl_and_sink()
        with cm, mock.patch("arx.notify.in_quiet_hours", return_value=True), \
             mock.patch("arx.notify.muted", return_value=False):
            p = [_pair("/etc/a", "crit", sess)]
            sl.feed([f for f, _ in p], [o for _, o in p], flush=True)
        self.assertTrue(sent and "crit" in sent[0])      # el crit sale al momento

    def test_the_late_line_sanitizes_the_title(self):
        # HZ#M2-6: el título (causa «ruta») lo controla el atacante; la línea «+N» debe desinfectarlo
        evil = "/etc/x\x1b[31m\x07"

        def pf(fp):  # hallazgo de causa «ruta» (sin autoría): el título es la ruta
            f = {"kind": "integrity", "sev": "high", "item": evil, "set": "integrity",
                 "detail": "x changed", "target": {"path": evil}}
            return f, {"fp": fp, "sev": "high", "new": True, "tier": 2, "detail": "x changed"}
        sl, sent, cm = self._sl_and_sink()
        with cm, mock.patch("arx.notify.in_quiet_hours", return_value=False), \
             mock.patch("arx.notify.muted", return_value=False):
            p1 = [pf("a"), pf("b")]
            sl.feed([f for f, _ in p1], [o for _, o in p1], flush=True)
            p2 = [pf("c")]                      # misma ruta, tardío → línea
            sl.feed([f for f, _ in p2], [o for _, o in p2], flush=True)
        self.assertIn("ya avisado", sent[1])
        self.assertNotIn("\x1b", sent[1])
        self.assertNotIn("\x07", sent[1])


if __name__ == "__main__":
    unittest.main()
