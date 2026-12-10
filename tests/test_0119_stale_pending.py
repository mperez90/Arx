"""rc10 · lo pendiente sin objeto se retira solo: un programa que ya no está ni en disco ni corriendo, o un acceso de una
cuenta que Arx ya contuvo (señuelo: 10 pendientes, 6 sin nada detrás).  Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import response  # noqa: E402


class Stale(unittest.TestCase):
    def setUp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        for k, sub in (("ARX_CONFIG_DIR", "c"), ("ARX_STATE_DIR", "s")):
            old = os.environ.get(k)
            os.environ[k] = os.path.join(d, sub)
            self.addCleanup(lambda k=k, old=old: os.environ.__setitem__(k, old) if old is not None
                            else os.environ.pop(k, None))
        response._stale_at[0] = -1e9
        response._save_pending([
            {"id": "a1", "kind": "executables", "target": {"exe": "/var/tmp/.y/sol", "pids": [999999]}},
            {"id": "a2", "kind": "executables", "target": {"exe": "/usr/bin/still-here"}},
            {"id": "a3", "kind": "login_users", "target": {"user": "backup@77.239.124.220"}},
            {"id": "a4", "kind": "login_users", "target": {"user": "ana@203.0.113.9"}},
            {"id": "a5", "kind": "integrity", "target": {"path": "/etc/sudoers.d/80-x"}}])
        response._save_blocks([{"fp": "l1", "kind": "intrusion", "revert": {"tool": "usermod", "user": "backup",
                                                                          "uid": 34}}])

    def test_retires_only_what_has_no_object(self):
        gone = response.retire_stale_pending(exists=lambda p: p == "/usr/bin/still-here")
        self.assertEqual(sorted(gone), ["a1", "a3"])
        self.assertEqual([p["id"] for p in response.list_pending()], ["a2", "a4", "a5"])

    def test_deleted_but_running_is_kept(self):
        response._save_pending([{"id": "c1", "kind": "executables", "target": {"exe": "/var/tmp/implant"}},
                                {"id": "c2", "kind": "executables", "target": {"exe": "/tmp/x (deleted)"}}])
        response._stale_at[0] = -1e9
        self.assertEqual(response.retire_stale_pending(exists=lambda p: False,
                                                       running={"/var/tmp/implant (deleted)"}), [])

    def test_not_every_sweep(self):
        response.retire_stale_pending(now=1000.0, exists=lambda p: True)
        response._save_pending([{"id": "b1", "kind": "executables", "target": {"exe": "/gone"}}])
        self.assertEqual(response.retire_stale_pending(now=1100.0, exists=lambda p: False), [])
        self.assertEqual(response.retire_stale_pending(now=1700.0, exists=lambda p: False), ["b1"])


if __name__ == "__main__":
    unittest.main()
