"""rc10 · aislar desde el proveedor, ordenado por el testigo, ante un rootkit de kernel (plan 4b).
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import sys  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx.modules import isolate, response, witness  # noqa: E402
from test_030_witness import Base  # noqa: E402


def _isolated():
    """Espera a que acabe el hilo que aísla (sigue escribiendo en el directorio de la prueba)."""
    for t in threading.enumerate():
        if t.name == "arx-witness-isolate":
            t.join(5)


class FakeAPI:
    def __init__(self, fws=(11, 12)):
        self.calls, self.fws = [], list(fws)

    def firewalls_of(self, sid):
        self.calls.append(("list", sid))
        return list(self.fws)

    def create_firewall(self, name, rules):
        self.calls.append(("create", name.split("-")[0], len(rules)))
        self.rules = rules
        return 99

    def apply(self, fid, sid):
        self.calls.append(("apply", fid))

    def remove(self, fid, sid):
        self.calls.append(("remove", fid))

    def delete_firewall(self, fid):
        self.calls.append(("delete", fid))

    def snapshot(self, sid, desc):
        self.calls.append(("snapshot", sid))
        return 555


class Isolation(Base):
    def setUp(self):
        super().setUp()
        self.aid = self.pair()

    def conf(self, auto=False):
        return isolate.configure(self.d / "w", self.aid, 4242, ["190.0.2.0/24"], ["198.51.100.7"], 8445, auto)

    def test_management_is_required(self):
        with self.assertRaises(isolate.IsolateError):
            isolate.configure(self.d / "w", self.aid, 4242, [], [], 8445, False)

    def test_new_firewall_first_then_the_others_out_then_snapshot(self):
        self.conf()
        api = FakeAPI()
        rec = isolate.isolate(self.d / "w", self.aid, "casa", "rootkit", api=api)
        self.assertEqual([c[0] for c in api.calls], ["list", "create", "apply", "remove", "remove", "snapshot"])
        self.assertEqual(api.calls[2], ("apply", 99))
        self.assertEqual(rec["removed"], [11, 12])
        self.assertEqual(rec["snapshot"], 555)
        ins = [r for r in api.rules if r["direction"] == "in"]
        self.assertEqual(ins, [{"direction": "in", "protocol": "tcp", "port": "22", "source_ips": ["190.0.2.0/24"],
                                "description": "arx isolate: management"}])
        self.assertTrue(any(r["direction"] == "out" and r["port"] == "8445" and r["destination_ips"] == ["198.51.100.7/32"]
                            for r in api.rules))
        again = isolate.isolate(self.d / "w", self.aid, "casa", "rootkit", api=FakeAPI())   # ya aislado: nada nuevo
        self.assertEqual(again["firewall"], 99)

    def test_a_failure_halfway_is_not_isolated_and_is_resumed(self):
        self.conf()

        class Flaky(FakeAPI):
            fail_remove = True

            def remove(self, fid, sid):
                if self.fail_remove and fid == 12:
                    raise isolate.IsolateError("HTTP 503")
                super().remove(fid, sid)
        api = Flaky()
        with self.assertRaises(isolate.IsolateError):
            isolate.isolate(self.d / "w", self.aid, "casa", "rootkit", api=api)
        e = isolate.load(self.d / "w")[self.aid]
        self.assertNotIn("isolated", e)
        self.assertEqual(e["in_progress"]["removed"], [11])
        api.fail_remove, api.calls = False, []
        rec = isolate.isolate(self.d / "w", self.aid, "casa", "rootkit", api=api)
        self.assertEqual([c[0] for c in api.calls], ["remove", "snapshot"])     # sigue donde se quedó
        self.assertEqual(rec["removed"], [11, 12])

    def test_a_failed_apply_deletes_the_new_firewall(self):
        self.conf()

        class NoApply(FakeAPI):
            def apply(self, fid, sid):
                raise isolate.IsolateError("HTTP 500")
        api = NoApply()
        with self.assertRaises(isolate.IsolateError):
            isolate.isolate(self.d / "w", self.aid, "casa", "rootkit", api=api)
        self.assertIn(("delete", 99), api.calls)
        self.assertNotIn("in_progress", isolate.load(self.d / "w")[self.aid])

    def test_undo_puts_the_old_ones_back_first(self):
        self.conf()
        isolate.isolate(self.d / "w", self.aid, "casa", "rootkit", api=FakeAPI())
        api = FakeAPI()
        isolate.undo(self.d / "w", self.aid, api=api)
        self.assertEqual(api.calls, [("apply", 11), ("apply", 12), ("remove", 99), ("delete", 99)])
        self.assertNotIn("isolated", isolate.load(self.d / "w")[self.aid])

    def rootkit_beat(self):
        response.record({"kind": "incident", "finding_kind": "rootkit_process", "sev": "crit",
                         "detail": "1 proceso escondido"})
        self.clock.t += 60
        witness.set_source("service")
        witness.beat_once()

    def test_ask_mode_alerts_with_the_command(self):
        self.conf(auto=False)
        self.rootkit_beat()
        self.assertIn("arx witness isolate", self.texts())
        self.assertIn("--now", self.texts())

    def test_auto_mode_isolates_on_its_own(self):
        self.conf(auto=True)
        done = []
        with mock.patch.object(isolate, "isolate", side_effect=lambda base, aid, host, why: done.append(aid) or
                               {"firewall": 99, "removed": [11], "snapshot": 555}):
            self.rootkit_beat()
            for _ in range(50):
                if any("AISLADO" in t or "ISOLATED" in t for t in self.alerts):
                    break
                time.sleep(0.05)
            _isolated()
        self.assertEqual(done, [self.aid])
        self.assertTrue(any("AISLADO" in t or "ISOLATED" in t for t in self.alerts), self.alerts)

    def test_two_notices_at_once_check_and_mark_under_the_witness_lock(self):
        self.conf(auto=True)
        seen = []
        w = self.w

        class Probe(dict):
            def get(self, k, d=None):
                if k == "isolating":
                    seen.append(w.lock._is_owned())
                return super().get(k, d)
        text = '{"kind": "incident", "sev": "crit", "finding_kind": "rootkit_process", "detail": "x"}'
        with mock.patch.object(isolate, "isolate", lambda *a, **k: {"firewall": 1}):
            w._maybe_rootkit(Probe({"id": self.aid, "host": "h"}), text)
            _isolated()
        self.assertEqual(seen, [True])

    def test_it_does_not_isolate_over_an_undo_left_halfway(self):
        self.conf()
        data = isolate.load(self.d / "w")
        data[self.aid]["undoing"] = {"firewall": 99, "removed": [11], "put_back": []}
        isolate.save(self.d / "w", data)
        api = FakeAPI()
        with self.assertRaises(isolate.IsolateError):
            isolate.isolate(self.d / "w", self.aid, "h", "r", api=api)
        self.assertEqual(api.calls, [])

    def test_a_firewall_created_but_not_written_down_is_found_not_made_again(self):
        self.conf()
        data = isolate.load(self.d / "w")
        data[self.aid]["in_progress"] = {"at": 1, "firewall": None, "name": "arx-isolate-h-1", "previous": [11, 12],
                                         "reason": "r", "snapshot": None, "removed": [], "applied": False}
        isolate.save(self.d / "w", data)

        class Found(FakeAPI):
            def firewall_named(self, name):
                self.calls.append(("named", name))
                return 77
        api = Found()
        rec = isolate.isolate(self.d / "w", self.aid, "h", "r", api=api)
        self.assertEqual(rec["firewall"], 77)
        self.assertNotIn("create", [c[0] for c in api.calls])
        self.assertIn(("apply", 77), api.calls)

    def test_without_configuration_nothing_happens(self):
        self.rootkit_beat()
        self.assertNotIn("isolate", self.texts())

    def test_the_token_file_is_private(self):
        isolate.set_token(self.d / "w", "x" * 40)
        self.assertEqual(os.stat(self.d / "w" / isolate.TOKENS).st_mode & 0o777, 0o600)
        self.assertEqual(isolate.token(self.d / "w"), "x" * 40)


class HetznerActions(unittest.TestCase):
    def test_each_action_is_waited_for(self):
        seq = []
        statuses = iter(["running", "running", "success"])

        def req(method, path, body):
            seq.append((method, path))
            if path.endswith("apply_to_resources"):
                return {"actions": [{"id": 7, "status": "running"}]}
            if path == "/actions/7":
                return {"action": {"id": 7, "status": next(statuses)}}
            return {}
        api = isolate.Hetzner("t" * 40, request=req)
        with mock.patch.object(isolate, "ACTION_POLL_S", 0):
            api.apply(1, 2)
        self.assertEqual([p for _m, p in seq], ["/firewalls/1/actions/apply_to_resources"] + ["/actions/7"] * 3)

    def test_a_failed_action_stops_the_sequence(self):
        def req(method, path, body):
            if path.endswith("remove_from_resources"):
                return {"actions": [{"id": 8}]}
            return {"action": {"id": 8, "status": "error", "error": {"message": "locked"}}}
        with self.assertRaises(isolate.IsolateError):
            isolate.Hetzner("t" * 40, request=req).remove(1, 2)


if __name__ == "__main__":
    unittest.main()
