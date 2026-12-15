"""0.1.2 · pista «estado» · 04-M3: findings.json tiene cota. Lo de estado que se fue hace más de 30 días se olvida
(también lo del host, no solo lo de una IP) y hay un tope duro; nunca lo bloqueado, pendiente o revisado por alguien.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import json  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from datetime import datetime, timezone  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import config  # noqa: E402
from arx.modules import response  # noqa: E402

NOW = datetime(2026, 12, 14, tzinfo=timezone.utc)
OLD, RECENT = "2026-11-01T00:00:00+00:00", "2026-12-10T00:00:00+00:00"


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        for k, sub in (("ARX_CONFIG_DIR", "cfg"), ("ARX_STATE_DIR", "state")):
            old = os.environ.get(k)
            os.environ[k] = os.path.join(self.tmp, sub)
            self.addCleanup(lambda k=k, old=old: os.environ.__setitem__(k, old) if old is not None
                            else os.environ.pop(k, None))
        response._pending_seen.clear()
        self.addCleanup(response._pending_seen.clear)
        response._findings_cache.update(sig=None, data=None)
        response._pruned_at[0] = -response.PRUNE_EVERY_S

    def settle(self):
        response.settle_state(set(), set(), now=NOW)
        with open(response._findings_path()) as f:
            return json.load(f)


class Bounded(Base):
    def test_host_state_that_went_away_a_month_ago_is_forgotten(self):
        rows = {
            "integ-old": {"kind": "integrity", "item": "/etc/x", "last_seen": OLD, "gone_at": OLD},
            "integ-recent": {"kind": "integrity", "item": "/etc/y", "last_seen": OLD, "gone_at": RECENT},
            "integ-blocked": {"kind": "integrity", "item": "/etc/z", "last_seen": OLD, "gone_at": OLD},
            "suid-cleared": {"kind": "suid_new", "item": "/tmp/s", "last_seen": OLD, "gone_at": OLD,
                             "human_cleared": True},
            "exe-still": {"kind": "executables", "item": "/opt/a", "last_seen": OLD},   # no se ha ido: se queda
        }
        config.write_json(response._findings_path(), rows)
        config.write_json(response._blocks_path(), [{"fp": "integ-blocked", "revert": {"tool": "nft_ip",
                                                                                         "ip": "198.51.100.1"}}])
        kept = self.settle()
        self.assertEqual(sorted(kept), ["exe-still", "integ-blocked", "integ-recent", "suid-cleared"])

    def test_a_hard_cap_forgets_what_has_gone_unseen_longest(self):
        n = 30
        rows = {f"e{i:03d}": {"kind": "executables", "item": f"/opt/{i}",
                              "last_seen": f"2026-12-{1 + i % 13:02d}T{i % 24:02d}:00:00+00:00"} for i in range(n)}
        rows["pending-one"] = {"kind": "executables", "item": "/opt/p", "last_seen": "2020-01-01T00:00:00+00:00"}
        config.write_json(response._findings_path(), rows)
        config.write_json(response._pending_path(), [{"id": "pend01", "fp": "pending-one"}])
        with mock.patch.object(response, "FINDINGS_MAX", 10):
            kept = self.settle()
        self.assertEqual(len(kept), 10)
        self.assertIn("pending-one", kept)                     # lo que espera tu decisión, nunca
        newest = sorted((v["last_seen"], k) for k, v in rows.items() if k != "pending-one")[-9:]
        self.assertEqual(sorted(k for _t, k in newest), sorted(k for k in kept if k != "pending-one"))


def scan(ip):
    return {"sev": "med", "kind": "port_scan", "target": {"ip": ip}, "detail": f"escaneo desde {ip}",
            "fp_key": f"port_scan|{ip}"}


class OneWritePerSweep(Base):
    def writes(self):
        n = []
        real = config.write_json

        def spy(path, data, soft=False):
            if os.path.basename(str(path)) == "findings.json":
                n.append(len(data))
            return real(path, data, soft=soft)
        p = mock.patch.object(config, "write_json", spy)
        p.start()
        self.addCleanup(p.stop)
        return n

    def test_twenty_new_findings_in_a_sweep_are_one_write(self):
        n = self.writes()
        with response.findings_batch():
            outs = [response.handle(scan(f"198.51.100.{i}"), cfg={}) for i in range(1, 21)]
            again = response.handle(scan("198.51.100.1"), cfg={})   # el mismo, otra vez en el barrido: ya no es nuevo
        self.assertTrue(all(o["new"] for o in outs))
        self.assertFalse(again["new"])
        self.assertEqual(n, [20])
        self.assertEqual(len(response.load_findings()), 20)

    def test_what_another_process_removed_or_marked_meanwhile_is_respected(self):
        response.handle(scan("198.51.100.30"), cfg={})
        response.handle(scan("198.51.100.31"), cfg={})
        fp30, fp31 = response.fingerprint(scan("198.51.100.30")), response.fingerprint(scan("198.51.100.31"))
        with response.findings_batch():
            response.handle(scan("198.51.100.30"), cfg={})
            response.handle(scan("198.51.100.31"), cfg={})
            response.handle(scan("198.51.100.32"), cfg={})
            with config.locked():   # la CLI, a mitad del barrido: acepta una y levanta el bloqueo de la otra
                st = response.load_findings()
                st.pop(fp30)
                st[fp31]["blocked_before"] = True
                config.write_json(response._findings_path(), st)
        st = response.load_findings()
        self.assertNotIn(fp30, st)
        self.assertTrue(st[fp31].get("blocked_before"))
        self.assertIn(response.fingerprint(scan("198.51.100.32")), st)

    def test_a_busy_lock_at_the_end_of_the_sweep_does_not_lose_it(self):
        real = response._flush_batch
        calls = []

        def busy_once(entries):
            calls.append(len(entries))
            if len(calls) == 1:
                raise config.LockTimeout(110, "ocupado")
            return real(entries)
        with mock.patch.object(response, "_flush_batch", busy_once):
            with response.findings_batch():
                response.handle(scan("198.51.100.50"), cfg={})
            with response.findings_batch():
                response.handle(scan("198.51.100.51"), cfg={})
        self.assertEqual(calls, [1, 2])
        st = response.load_findings()
        self.assertIn(response.fingerprint(scan("198.51.100.50")), st)
        self.assertIn(response.fingerprint(scan("198.51.100.51")), st)


class CapOnEveryWrite(Base):
    """Revisión K: el tope solo se aplicaba en la poda horaria (un barrido con 6.000 escaneos lo pasaba) y olvidaba
    primero lo del host más antiguo, también lo que volvió tras caducar su bloqueo (`blocked_before`)."""

    def test_one_sweep_cannot_pass_the_cap_and_internet_noise_goes_first(self):
        bot = response.fingerprint({"fp_key": "bot|/tmp/.x"})
        exe = response.fingerprint({"fp_key": "exe|/opt/app"})
        config.write_json(response._findings_path(), {
            bot: {"kind": "processes", "last_seen": "2026-12-01T00:00:00+00:00", "blocked_before": True},
            exe: {"kind": "executables", "last_seen": "2026-11-01T00:00:00+00:00"}})
        with mock.patch.object(response, "FINDINGS_MAX", 50):
            with response.findings_batch():
                for i in range(80):
                    response.handle({"kind": "port_scan", "sev": "low", "target": {"ip": f"2001:db8:{i:x}::1"},
                                     "fp_key": f"scan|{i}", "detail": "escaneo"}, cfg={})
            st = response.load_findings()
        self.assertLessEqual(len(st), 50)
        self.assertIn(bot, st)                 # volvió tras caducar su bloqueo: nunca se olvida
        self.assertIn(exe, st)                 # lo del host, después que el ruido de internet


if __name__ == "__main__":
    unittest.main()
