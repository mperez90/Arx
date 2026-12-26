"""Un ataque de internet que Arx ya bloqueó solo: los primeros del día avisan, los demás van al resumen diario."""
import datetime
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src"))

from arx import config  # noqa: E402
from arx.modules import guard, telegram  # noqa: E402

MORE = "van en el resumen diario"


def attack(ip, sev="high", kind="auth_bruteforce", blocked=True, **target):
    f = {"kind": kind, "sev": sev, "detail": f"muchos fallos desde {ip}", "target": {"ip": ip, **target}}
    o = {"fp": f"fp-{ip}", "sev": sev, "new": True, "tier": 1, "detail": f["detail"], "finding_kind": kind,
         "target": f["target"], **({"revert": {"tool": "nft", "ip": ip}} if blocked else {})}
    return f, o


class Base(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.sent = []
        for target, value in ((mock.patch.object(config, "state_dir", lambda: Path(self.d)), None),
                              (mock.patch("arx.notify.channels", return_value=["telegram"]), None),
                              (mock.patch("arx.notify.in_quiet_hours", return_value=False), None),
                              (mock.patch("arx.notify.muted", return_value=False), None),
                              (mock.patch("arx.notify.send", side_effect=lambda t, cfg=None, **k: self.sent.append(t)), None)):
            target.start()
            self.addCleanup(target.stop)

    def layer(self, **notify_cfg):
        return guard.SlowLayer({"notify": notify_cfg}, {"meta": {}, "sets": {}}, enforce=True)

    def alerts(self, layer, pairs):
        self.sent.clear()
        for f, o in pairs:
            layer._deliver([(f, o)], None, [], [])
        return list(self.sent)


class SettledAlerts(Base):
    def test_the_first_three_of_the_day_alert_and_the_rest_are_summed_up(self):
        sl = self.layer()
        got = self.alerts(sl, [attack(f"8.8.{n}.8") for n in range(6)])
        self.assertEqual(len(got), 3)
        self.assertEqual([MORE in t for t in got], [False, False, True])   # el tercero dice dónde van los demás

    def test_a_new_day_starts_again(self):
        sl, day = self.layer(), 86400
        g = {"sev": "high", "members": [attack("8.8.8.8")]}
        self.assertEqual([sl._only_in_summary(g, now=day) for _ in range(4)], [False, False, False, True])
        self.assertFalse(sl._only_in_summary(g, now=2 * day))

    def test_what_may_need_someone_always_alerts(self):
        for name, pair in (("crítico", attack("8.8.8.8", sev="crit")), ("red propia", attack("192.168.1.9")),
                           ("sin bloquear", attack("8.8.8.8", blocked=False)),
                           ("origen conocido", attack("8.8.8.8", known=["ana"])), ("inundación", attack("8.8.8.8", kind="flood")),
                           ("otra clase", attack("8.8.8.8", kind="credential_guessed"))):
            sl = self.layer()
            self.alerts(sl, [attack(f"9.9.{n}.9") for n in range(4)])
            self.assertEqual(len(self.alerts(sl, [pair])), 1, name)

    def test_without_a_summary_or_when_more_was_asked_for_each_one_alerts(self):
        for cfg in ({"daily_report": False}, {"min_sev": "med"}):
            self.assertEqual(len(self.alerts(self.layer(**cfg), [attack(f"8.8.{n}.8") for n in range(6)])), 6, cfg)

    def test_the_daily_summary_counts_them(self):
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        rows = [attack("8.8.8.8")[1], attack("8.8.8.8")[1], attack("9.9.9.9")[1], attack("192.168.1.9")[1],
                attack("1.1.1.1", blocked=False)[1]]
        with open(Path(self.d) / "incidents.jsonl", "w") as f:
            f.writelines(json.dumps({"at": now, "kind": "incident", **r}) + "\n" for r in rows)
        self.assertIn("Ataques desde internet que Arx bloqueó solo: 3, desde 2 dirección(es).", telegram._m7_day())


if __name__ == "__main__":
    unittest.main()
