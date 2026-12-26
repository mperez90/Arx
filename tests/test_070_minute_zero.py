"""rc7 · minuto cero (punto 4 de Mauricio): ningún tiempo sin defensa mientras Arx aprende. El guardián vigila desde que
se instala; lo inequívoco se contiene ya (también sin --enforce); lo que depende de lo normal de este servidor espera a
que la base se selle sola; y lo que hace un atacante mientras tanto nunca se aprende como normal."""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import baseline, guard, response, service  # noqa: E402


class Isolated(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        old = {k: os.environ.get(k) for k in ("ARX_STATE_DIR", "ARX_CONFIG_DIR")}
        os.environ["ARX_STATE_DIR"] = os.path.join(self.d, "state")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(self.d, "cfg")
        self.addCleanup(lambda: [os.environ.__setitem__(k, v) if v is not None else os.environ.pop(k, None)
                                 for k, v in old.items()])


class WhatActsWithoutEnforce(unittest.TestCase):
    def test_the_unequivocal_is_contained_without_enforce(self):
        for f in ({"kind": "auth_bruteforce", "sev": "high"}, {"kind": "ransomware", "sev": "crit"},
                  {"kind": "reverse_shell", "sev": "crit"}, {"kind": "webshell_file", "sev": "crit"},
                  {"kind": "cryptominer", "sev": "crit", "target": {}}, {"kind": "c2_contact", "sev": "crit"},
                  {"kind": "executables", "sev": "high", "harm": ["static analysis flagged it"]}):
            self.assertTrue(guard.acts_on(f, enforce=False, protect=True), f)

    def test_what_is_only_new_waits_for_enforce(self):
        for f in ({"kind": "listen_ports", "sev": "high"}, {"kind": "executables", "sev": "med"},
                  {"kind": "cryptominer", "sev": "med", "target": {"heuristic": True}},   # solo CPU: sospecha
                  {"kind": "unexpected_exec", "sev": "high", "harm": []}):
            self.assertFalse(guard.acts_on(f, enforce=False, protect=True), f)
            self.assertTrue(guard.acts_on(f, enforce=True, protect=True), f)

    def test_observe_only_does_nothing_at_all(self):
        self.assertFalse(guard.acts_on({"kind": "ransomware", "sev": "crit"}, enforce=True, protect=False))

    def test_an_unknown_session_is_not_harm_while_learning(self):
        """«Viene de una sesión que la base no conoce» depende de la base: mientras se aprende lo diría de cualquier
        programa del administrador. No vale para contener sin --enforce."""
        f = {"kind": "executables", "sev": "high", "harm": ["comes from a session the baseline does not know"]}
        self.assertFalse(response.unequivocal(f))


class WhatIsSaidWhileLearning(Isolated):   # un barrido lee el estado: el suyo, no el que dejó otra prueba
    def test_attacks_are_said_and_novelties_are_learned(self):
        keep = [{"kind": "auth_bruteforce", "sev": "high"}, {"kind": "log_tamper", "sev": "high"},
                {"kind": "kernel_module_hidden", "sev": "crit"}, {"kind": "kernel_module_new", "sev": "crit"},
                {"kind": "local_auth_failure", "sev": "high", "target": {"denied": True}},
                {"kind": "intrusion", "sev": "crit"}, {"kind": "canary", "sev": "crit"}]
        learn = [{"kind": "executables", "sev": "med"}, {"kind": "services", "sev": "med"},
                 {"kind": "listen_ports", "sev": "high"}, {"kind": "login_users", "sev": "high"},
                 {"kind": "kernel_module_new", "sev": "low"}, {"kind": "local_auth_failure", "sev": "med"}]
        for f in keep:
            self.assertTrue(guard.learning_keeps(f), f)
        for f in learn:
            self.assertFalse(guard.learning_keeps(f), f)

    def test_a_sweep_while_learning_skips_the_baseline_and_keeps_every_signal_for_the_story(self):
        compared = []
        login = {"kind": "login_users", "sev": "high", "item": "test@77.239.124.217", "detail": "acceso"}
        brute = {"kind": "auth_bruteforce", "sev": "high", "target": {"ip": "77.239.124.217"}, "detail": "fuerza"}
        novel = [{"kind": "executables", "sev": "med", "item": "/opt/app/bin/app", "detail": "nuevo"},
                 {"kind": "executables", "sev": "high", "item": "/var/tmp/.update-logs/Update", "detail": "bot"},
                 {"kind": "services", "sev": "med", "item": "web.service", "detail": "nuevo"}]
        planted = {"kind": "integrity", "sev": "crit", "detail": "crontab", "target": {"file": "cron_spool"}}
        handled = []
        with mock.patch.object(guard.baseline, "compare", lambda b, s: compared.append(1) or [dict(f) for f in novel]), \
                mock.patch.object(guard, "_integrity_drift", lambda b, s: compared.append(2) or [dict(planted)]), \
                mock.patch.object(guard.baseline, "snapshot", lambda: {"sets": {}, "gauges": {}}), \
                mock.patch.object(guard.response, "restore_kernel_blocks", lambda: None), \
                mock.patch.object(guard.response, "remind_decisions", lambda: None), \
                mock.patch.object(guard.response, "ensure_nft_tracking", lambda: None), \
                mock.patch.object(guard.sensors, "collect_events", lambda: [dict(login), dict(brute)]), \
                mock.patch.object(guard, "_detectors_010", lambda b, s, sets: []), \
                mock.patch.object(guard.canaries, "check", lambda: []), \
                mock.patch.object(guard, "_prepare", lambda f, enrich=True: f), \
                mock.patch.object(guard, "_new_logins_only", lambda fs, b: fs), \
                mock.patch.object(guard.response, "handle",
                                  lambda f, enforce=False, cfg=None: handled.append((f["kind"], enforce)) or {}):
            findings, outcomes = guard.sweep({"meta": {"sealed": False}, "sets": {}}, enforce=False, full=True,
                                             learning=True, protect=True)
        self.assertEqual(compared, [1, 2])
        self.assertEqual([f["kind"] for f in findings], ["auth_bruteforce"],   # se avisa solo lo inequívoco
                         [(f["kind"], f.get("item"), str(f.get("detail"))[:160]) for f in findings])
        self.assertEqual(handled, [("auth_bruteforce", True)])                  # y se contiene sin --enforce
        # la historia lo ve todo menos lo que solo es nuevo: el acceso, el programa desde /var/tmp y el crontab plantado
        self.assertEqual(sorted(f.get("item") or f["kind"] for f in guard._last_signals[0]),
                         sorted(["test@77.239.124.217", "auth_bruteforce", "/var/tmp/.update-logs/Update", "integrity"]))


class CleanLearning(Isolated):
    def test_what_an_attacker_does_while_arx_learns_is_never_normal(self):
        snap = {"sets": {"executables": ["/usr/bin/curl", "/var/tmp/.update-logs/Update", "/dev/shm/gogu",
                                         "/opt/app/bin/app", "/tmp/x (deleted)"],
                         "login_users": ["admin@38.252.236.10", "test@77.239.124.217", "deploy@203.0.113.9"],
                         "fileless": ["/usr/sbin/qemu-ga", "/var/tmp/.x"]}}
        with mock.patch.object(baseline, "_attacker_marks", lambda: ({"deploy"}, {"77.239.124.217"}, set())):
            out, left = baseline.clean_sample(snap)
        self.assertEqual(out["sets"]["executables"], ["/usr/bin/curl", "/opt/app/bin/app"])
        self.assertEqual(out["sets"]["login_users"], ["admin@38.252.236.10"])   # la cuenta y la IP del ataque, fuera
        self.assertEqual(out["sets"]["fileless"], ["/usr/sbin/qemu-ga"])         # un agente que se actualiza, sí
        self.assertEqual(len(left), 6)

    def test_an_intrusion_story_and_arx_blocks_mark_the_attacker(self):
        from arx.modules import intrusion
        with mock.patch.object(intrusion, "load", lambda: {"actors": {"test": {"contained_at": "2026-12-10"},
                                                                       "admin": {"signals": []}}}), \
                mock.patch.object(response, "_load_blocks", lambda: [{"revert": {"tool": "nft_ip",
                                                                                 "ip": "77.239.124.217"}}]), \
                mock.patch.object(response, "list_quarantine", lambda: [{"origin": "/home/test/.c"}]):
            users, ips, paths = baseline._attacker_marks()
        self.assertEqual((users, ips, paths), ({"test"}, {"77.239.124.217"}, {"/home/test/.c"}))


class TheGuardLearnsAndSealsItself(Isolated):
    def test_a_sample_an_hour_and_it_seals_itself_when_mature(self):
        samples = []
        base = {"meta": {"sealed": False, "samples": 3}, "sets": {}}
        with mock.patch.object(baseline, "sample", lambda: samples.append(1) or base), \
                mock.patch.object(baseline, "load", lambda: base), \
                mock.patch.object(baseline, "auto_state", lambda: {"started_at": "x", "days": 3}), \
                mock.patch.object(baseline, "auto_due_to_seal", lambda b, s: False):
            guard._learn_state["sampled_at"] = None
            learning, _ = guard._learning_step(base, {}, once=False)
            self.assertTrue(learning)
            learning, _ = guard._learning_step(base, {}, once=False)   # dentro de la hora: no otra muestra
        self.assertEqual(samples, [1])
        sealed = []
        with mock.patch.object(baseline, "auto_state", lambda: {"started_at": "x", "days": 3}), \
                mock.patch.object(baseline, "auto_due_to_seal", lambda b, s: True), \
                mock.patch.object(baseline, "run", lambda seal=False: sealed.append(seal) or 0), \
                mock.patch.object(baseline, "load", lambda: {"meta": {"sealed": True}, "sets": {}}), \
                mock.patch.object(guard.notify, "channels", lambda cfg: []):
            learning, b = guard._learning_step(base, {}, once=False)
        self.assertEqual((learning, sealed, b["meta"]["sealed"]), (False, [True], True))

    def test_a_baseline_sealed_by_someone_else_ends_learning(self):
        learning, _ = guard._learning_step({"meta": {"sealed": True}}, {}, once=False)
        self.assertFalse(learning)

    def test_the_service_starts_with_only_the_configuration(self):
        with mock.patch.object(service.config, "load_config", lambda: {"lang": "es"}):
            self.assertTrue(service._prereqs_ok())
        with mock.patch.object(service.config, "load_config", lambda: {}):
            self.assertFalse(service._prereqs_ok())


if __name__ == "__main__":
    unittest.main()
