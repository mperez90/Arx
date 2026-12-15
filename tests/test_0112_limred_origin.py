"""0.1.2 · lim-red, L2-11: un Tier 2 de `login_users` que autoriza una persona (o el modelo con --enforce) solo bloquea
el origen del acceso si está PROBADO al ejecutarlo: lo escribió el sshd de root en su unidad (`vouched`) o el núcleo o
logind ven una sesión viva de esa cuenta desde esa IP. El origen que muestra el aviso puede venir de utmp, donde
cualquiera con un pty (utempter) escribe la IP que quiera: la del administrador."""
import os
import shutil
import sys
import tempfile
import unittest

os.environ["ARX_LANG"] = "es"
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))

from arx.modules import response  # noqa: E402

ADMIN = "8.8.4.9"


class OriginMustBeProven(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self._env = {k: os.environ.get(k) for k in ("ARX_STATE_DIR", "ARX_CONFIG_DIR")}
        os.environ["ARX_STATE_DIR"] = os.path.join(self.tmp, "state")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(self.tmp, "config")
        self.blocked = []
        saved = {n: getattr(response, n) for n in ("_execute_tier1", "_lock_account", "_close_sessions",
                                                    "_close_ssh_session", "has_live_session", "record")}
        response._execute_tier1 = lambda f, cfg=None, ttl_min=None: (self.blocked.append(f["target"]["ip"]) or
                                                                     ("blocked", {"tool": "nft_ip"}))
        response._lock_account = lambda user, finding: (True, "locked")
        response._close_sessions = lambda uid: ([], [])
        response._close_ssh_session = lambda user, origin: ([], [])
        response.has_live_session = lambda user, ip: False
        response.record = lambda *a, **k: None

        def restore():
            for n, v in saved.items():
                setattr(response, n, v)
            for k, v in self._env.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
        self.addCleanup(restore)

    def _finding(self, vouched=False):
        f = {"kind": "login_users", "sev": "high", "detail": "nueva cuenta conectada",
             "target": {"user": f"bob@{ADMIN}"}, "fp_key": "login_users|bob"}
        if vouched:
            f["target"]["access"] = {"method": "password", "origin": ADMIN, "vouched": True}
        return f

    def test_utmp_origin_is_not_blocked_by_an_authorized_session_close(self):
        rep = response.contain_session(self._finding(), "tú", "root", {})
        self.assertEqual(self.blocked, [])
        self.assertIn(ADMIN, rep["origin_block"] or "")

    def test_utmp_origin_is_not_blocked_by_an_authorized_identity_lock(self):
        import pwd
        saved = pwd.getpwnam
        pwd.getpwnam = lambda name: type("P", (), {"pw_uid": 4242})()
        try:
            rep = response.contain_identity(self._finding(), "tú")
        finally:
            pwd.getpwnam = saved
        self.assertTrue(rep["locked"])
        self.assertEqual(self.blocked, [])
        self.assertIn(ADMIN, rep["origin_block"] or "")

    def test_a_vouched_origin_is_blocked(self):
        response.contain_session(self._finding(vouched=True), "tú", "root", {})
        self.assertEqual(self.blocked, [ADMIN])

    def test_a_live_session_proven_by_the_kernel_is_blocked(self):
        response.has_live_session = lambda user, ip: ip == ADMIN
        response.contain_session(self._finding(), "tú", "root", {})
        self.assertEqual(self.blocked, [ADMIN])

    def test_the_intrusion_path_passes_its_proof(self):
        # las IP de una intrusión confirmada ya salen de _verified_origins: no se vuelven a pedir
        import pwd
        saved = pwd.getpwnam
        pwd.getpwnam = lambda name: type("P", (), {"pw_uid": 4242})()
        try:
            response.contain_identity(self._finding(), "Arx", indefinite_origin=True, origin_proven=True)
        finally:
            pwd.getpwnam = saved
        self.assertEqual(self.blocked, [ADMIN])

    def test_the_plan_says_when_the_origin_is_not_proven(self):
        p = response.classify(self._finding())
        self.assertIn("utmp", p["why"])
        p2 = response.classify(self._finding(vouched=True))
        self.assertNotIn("utmp", p2["why"])


if __name__ == "__main__":
    unittest.main()
