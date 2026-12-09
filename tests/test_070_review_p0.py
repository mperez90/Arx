"""/code-review high del trabajo P0 (2026-12-09): diez hallazgos, cada uno con su prueba."""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from datetime import datetime, timedelta, timezone  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.ai import autonomy, corpus  # noqa: E402
from arx.modules import actions, guard, intrusion, response, setup  # noqa: E402

NOW = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)


class _State(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        p = mock.patch.dict(os.environ, {"ARX_STATE_DIR": self.d, "ARX_CONFIG_DIR": self.d})
        p.start()
        self.addCleanup(p.stop)


class ShadowExitCountsCases(_State):
    def test_one_recurring_behavior_and_one_tap_is_one_case(self):
        for i in range(30):   # el mismo comportamiento juzgado 30 veces (casi todas, reutilizando el veredicto)
            corpus.record({"id": f"i{i}", "bfp": "b1", "verdict": "threat", "decided": "contain",
                           "reused": i > 0}, now=NOW - timedelta(days=1))
        corpus.label_by_behavior("b1", "tp", by="user")                 # un «hizo bien»
        self.assertIsNone(autonomy.shadow_exit_due(NOW, {}))

    def test_agreeing_with_a_benign_verdict_is_agreement(self):
        autonomy.shadow_exit_due(NOW - timedelta(days=15), {})
        for i in range(5):
            corpus.record({"id": f"t{i}", "bfp": f"t{i}", "verdict": "threat", "decided": "contain"},
                          now=NOW - timedelta(days=2))
        for i in range(10):
            corpus.record({"id": f"b{i}", "bfp": f"b{i}", "verdict": "benign", "decided": "none"},
                          now=NOW - timedelta(days=2))
            corpus.label(f"b{i}", "fp", by="user")     # tú también lo das por falso positivo: de acuerdo
        self.assertIsNotNone(autonomy.shadow_exit_due(NOW, {}))


S = {"access": {"cls": "access", "sev": 3, "kind": "login_users"},
     "weak_access": {"cls": "access", "sev": 2, "kind": "service_login_new"},
     "exec": {"cls": "exec", "sev": 3, "kind": "executables"},
     "scanner": {"cls": "exec", "sev": 3, "kind": "attack_tool", "category": "scanner"},
     "tunnel": {"cls": "exec", "sev": 3, "kind": "attack_tool", "category": "tunnel"},
     "sudo": {"cls": "privesc", "sev": 3, "kind": "local_auth_failure"},
     "shadow_read": {"cls": "privesc", "sev": 3, "kind": "sensitive_denied"},
     "revshell": {"cls": "exec", "sev": 4, "kind": "reverse_shell"}}


class OneClassIsNotAStory(unittest.TestCase):
    def test_two_tools_or_two_privilege_probes_alone_do_not_confirm(self):
        self.assertFalse(intrusion.confirmed([S["scanner"], S["tunnel"]], "user"))
        self.assertFalse(intrusion.confirmed([S["sudo"], S["shadow_read"]], "service"))

    def test_what_the_class_rule_contained_is_still_contained(self):
        self.assertTrue(intrusion.confirmed([S["weak_access"], S["exec"]], "service"))
        self.assertTrue(intrusion.confirmed([S["revshell"], {**S["access"], "sev": 2}], "admin"))
        self.assertTrue(intrusion.confirmed([S["access"], S["tunnel"]], "user"))


class SetupRespectsANewModel(unittest.TestCase):
    def test_changing_the_kimi_model_rebuilds_what_setup_chose(self):
        first = setup._role_models(None, {"kimi": "kimi-k3.1-pro"})
        again = setup._role_models(first, {"kimi": "kimi-k3"}, {"kimi": "kimi-k3.1-pro"})
        self.assertEqual(again, {})                                     # kimi-k3 manda en todos los papeles
        mine = {**first, "triage": {"kimi": "mi-modelo"}}
        again = setup._role_models(mine, {"kimi": "kimi-k3"}, {"kimi": "kimi-k3.1-pro"})
        self.assertEqual(again, {"triage": {"kimi": "mi-modelo"}})       # lo tuyo se queda


class WakesAreRateLimited(unittest.TestCase):
    def test_a_loop_of_logins_or_execs_wakes_once_per_gap(self):
        guard._wake_last.clear()
        guard._woken.clear()
        self.addCleanup(guard._woken.clear)
        with mock.patch.object(guard.time, "monotonic", lambda: 1000.0):
            for _ in range(20):
                guard._wakeup("login")
                guard._wakeup("gate")
        self.assertEqual(sorted(guard._woken), ["gate", "login"])
        with mock.patch.object(guard.time, "monotonic", lambda: 1011.0):
            guard._wakeup("login")
        self.assertEqual(guard._woken.count("login"), 2)


class Buttons(_State):
    def test_a_failed_unlock_is_not_reported_as_done(self):
        token = actions.issue(actions.intrusion_offers("test", "x")[0])
        with mock.patch.object(response, "unlock_account", lambda user: "could not unlock test (usermod: lock)"), \
                mock.patch.object(response, "revert_failed", lambda done: True):
            self.assertFalse(actions.execute(token, "telegram", code_ok=True)[0])

    def test_well_done_labels_what_the_ai_judged_in_the_story(self):
        corpus.record({"id": "fp1", "verdict": "threat", "decided": "contain"}, now=NOW)
        token = actions.issue(actions.intrusion_offers("test", "x", ["fp1", "fp2"])[1])
        self.assertTrue(actions.execute(token, "telegram")[0])
        self.assertEqual(corpus.labels()["fp1"]["label"], "tp")


class ExplainShowsTheStory(unittest.TestCase):
    def test_the_story_incident(self):
        from arx.modules import explain
        inc = {"fp": "story:test", "finding_kind": "story", "sev": "high", "detail": "historia", "at": "x",
               "tier": 0, "story": ["Historia del ataque · cuenta test", "  01:02:03 · acceso inicial (25): x"]}
        self.assertIn("acceso inicial (25)", explain.render(inc, []))


class ContainersAreNotHostAccounts(_State):
    """Lab de contenedores (CI): cada drift o minero de un contenedor salía como «historia de ataque» de root."""

    def test_container_findings_do_not_start_a_story(self):
        drift = {"kind": "container_drift", "sev": "crit", "detail": "x", "target": {"exe": "/tmp/xmrig", "pids": [7]}}
        miner = {"kind": "cryptominer", "sev": "crit", "detail": "y", "fp_key": "cryptominer|/tmp/xmrig",
                 "target": {"exe": "/tmp/xmrig", "pids": [8]}}
        from arx.modules import sensors
        with mock.patch.object(sensors, "_proc_cgroup", lambda pid: "system.slice/docker-abc.scope"), \
                mock.patch.object(sensors, "_in_a_container", lambda cg, pid=None: True):
            d = intrusion.note([drift, miner])
        self.assertEqual(d["actors"], {})

    def test_root_never_gets_a_story_incident(self):
        recs = []
        actor = {"signals": [{"cls": "impact", "sev": 4, "kind": "cryptominer", "at": "x", "fp": "f"}], "ips": []}
        with mock.patch.object(response, "record", recs.append):
            d = intrusion.load()
            d["actors"]["root"] = actor
            intrusion.config.write_json(intrusion._path(), d)
            with mock.patch.object(intrusion, "privilege", lambda u: "root"), \
                    mock.patch.object(intrusion, "note", lambda f, now=None, d=None: d):
                intrusion.step([], {}, True)
        self.assertFalse([r for r in recs if r.get("finding_kind") == "story"])


class SecurityReview(unittest.TestCase):
    """/security-review del trabajo P0: lo automático nunca actúa sobre una ruta o un programa que elige el atacante."""

    def setUp(self):
        self.d = tempfile.mkdtemp(dir="/tmp")
        self.addCleanup(shutil.rmtree, self.d, True)

    def me(self):
        import pwd
        real = pwd.getpwuid(os.getuid())
        return pwd.struct_passwd((real.pw_name, "x", real.pw_uid, real.pw_gid, "", "/home/nadie", "/bin/sh"))

    def test_only_the_actors_own_dropper_in_a_writable_place_is_removed(self):
        drop = os.path.join(self.d, "Update")
        open(drop, "w").close()
        with mock.patch.object(intrusion.pwd, "getpwnam", lambda u: self.me()):
            self.assertTrue(intrusion._actor_owns_dropper(drop, "yo"))
            self.assertFalse(intrusion._actor_owns_dropper("/usr/lib64/ld-linux-x86-64.so.2", "yo"))
            self.assertFalse(intrusion._actor_owns_dropper("/opt/app/bin/server", "yo"))
            os.link(drop, drop + ".2")                                  # con otro enlace duro: no
            self.assertFalse(intrusion._actor_owns_dropper(drop, "yo"))
            link_dir = os.path.join(self.d, "d")
            os.symlink("/usr/bin", link_dir)                            # un directorio cambiado por un enlace: no
            self.assertFalse(intrusion._actor_owns_dropper(os.path.join(link_dir, "true"), "yo"))

    def test_dropping_a_privilege_never_follows_a_users_link_or_a_hard_link(self):
        target = os.path.join(self.d, "real")
        open(target, "w").close()
        os.chmod(target, 0o4755)
        os.symlink(self.d, os.path.join(self.d, "via"))                # ~/d → otro sitio
        out = response._drop_suid(os.path.join(self.d, "via", "real"))
        self.assertIn("no es de fiar", out)
        self.assertEqual(os.stat(target).st_mode & 0o4000, 0o4000)     # intacto
        os.link(target, os.path.join(self.d, "hard"))
        out = response._drop_suid(target)
        self.assertIn("enlaces duros", out)
        self.assertEqual(os.stat(target).st_mode & 0o4000, 0o4000)
        os.unlink(os.path.join(self.d, "hard"))
        response._drop_suid(target)
        self.assertEqual(os.stat(target).st_mode & 0o4000, 0)          # el camino de verdad, sí


if __name__ == "__main__":
    unittest.main()
