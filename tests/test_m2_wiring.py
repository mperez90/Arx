"""Pista Q · M2 parte B — el barrido envía una alerta por grupo y registra incident_group."""
import os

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
        d = tempfile.mkdtemp()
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
        sess = [{"exe": "/usr/bin/sed", "auid": "1000", "ses": "7", "pid": 1, "uid": 0}]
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

    def test_two_different_causes_are_two_alerts(self):
        sess = [{"exe": "/usr/bin/sed", "auid": "1000", "ses": "7", "pid": 1, "uid": 0}]
        dpkg = [{"exe": "/usr/bin/dpkg", "auid": "0", "ses": "3", "pid": 2, "uid": 0}]
        sent = self._run([_pair("/etc/a", "high", sess), _pair("/etc/b", "high", sess),
                          _pair("/etc/apt/c", "high", dpkg), _pair("/usr/bin/d", "high", dpkg)])
        self.assertEqual(len(sent), 2, sent)           # dos causas → dos alertas


if __name__ == "__main__":
    unittest.main()
