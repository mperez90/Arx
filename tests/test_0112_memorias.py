"""0.1.2 · lo que Arx recuerda es lo que supo: un gestor de paquetes o un sudo que no contestan no quedan como respuesta
(«ningún fichero verificado», «no administra»), se vuelve a preguntar al poco, y un binario sustituido no hereda lo de
otro.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import memo  # noqa: E402
from arx.modules import admins, kshield, pkgdb, provenance, sensors  # noqa: E402
from arx.modules.response import accounts_lock  # noqa: E402


class Clock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t


class TheMemo(unittest.TestCase):
    def test_what_could_not_be_known_is_not_kept_and_is_asked_again_soon(self):
        c, calls = Clock(), []
        m = memo.Memo(ttl=100, retry=1, retry_max=4, clock=c)

        def bad():
            calls.append("x")
            raise OSError("no contesta")
        self.assertEqual(m.get("k", bad, "?"), "?")
        self.assertEqual(m.get("k", lambda: 5, "?"), "?")          # en su espera: no se insiste
        c.t = 1.1
        self.assertEqual(m.get("k", lambda: 5, "?"), 5)            # ya contesta: lo sabido
        c.t = 50
        self.assertEqual(m.get("k", bad, "?"), 5)                  # dentro de su vida
        self.assertEqual(calls, ["x"])

    def test_the_wait_grows_and_is_capped(self):
        c = Clock()
        m = memo.Memo(ttl=10, retry=1, retry_max=4, clock=c)
        waits = []
        for _ in range(5):
            m.get("k", lambda: memo.UNKNOWN, None)
            waits.append(m._failing["k"][1])
            c.t = m._failing["k"][0]
        self.assertEqual(waits, [1, 2, 4, 4, 4])


class C1_1TheShieldsVerifiedFiles(unittest.TestCase):
    def test_a_package_manager_that_does_not_answer_is_asked_again(self):
        asked = []
        owners = iter([OSError("dpkg: database locked"), {"/usr/sbin/runc": "runc"}])

        def dpkg(paths):
            asked.append(1)
            got = next(owners)
            if isinstance(got, Exception):
                raise got
            return got
        with mock.patch.object(kshield, "_verified_memo", memo.Memo(ttl=3600, retry=0.0)), \
                mock.patch.object(pkgdb, "backend", return_value="dpkg"), \
                mock.patch.object(pkgdb, "generation", return_value="g1"), \
                mock.patch.object(kshield, "_dpkg_owners", side_effect=dpkg), \
                mock.patch.object(kshield, "_sig", return_value=(1,)), \
                mock.patch.object(provenance, "_intact_uncached", return_value=True):
            self.assertEqual(kshield.verified_files(["/usr/sbin/runc"]), frozenset())
            self.assertEqual(kshield.verified_files(["/usr/sbin/runc"]), frozenset({"/usr/sbin/runc"}))
        self.assertEqual(len(asked), 2)


class C1_2TheAccountsThatAdminister(unittest.TestCase):
    def setUp(self):
        accounts_lock._admin_cache.forget()
        self.addCleanup(accounts_lock._admin_cache.forget)

    def census(self, sure, unsure):
        got = admins.Census(sure)
        got.unsure = frozenset(unsure)
        return got

    def test_an_unanswered_sudo_is_not_kept_as_not_administering(self):
        answers = iter([self.census({"luis"}, {"ana"}), self.census({"luis", "ana"}, ())])
        with mock.patch.object(accounts_lock, "_admin_signature", return_value=("s",)), \
                mock.patch.object(accounts_lock, "_admin_accounts_now", side_effect=lambda: next(answers)), \
                mock.patch.object(accounts_lock._admin_cache, "retry", 0.0):
            self.assertEqual(accounts_lock._admin_accounts(), {"luis", "ana"})   # la dudosa cuenta como si administrara
            self.assertEqual(accounts_lock._admin_census(), (frozenset({"luis", "ana"}), frozenset()))

    def test_the_last_sure_administrator_is_never_locked(self):
        with mock.patch.object(accounts_lock, "_admin_signature", return_value=("s",)), \
                mock.patch.object(accounts_lock, "_admin_accounts_now", return_value=self.census({"luis"}, {"ana"})), \
                mock.patch.object(accounts_lock, "_can_log_in", return_value=True):
            self.assertTrue(accounts_lock._leaves_no_admin("luis"))   # ana no se sabe: no cuenta como la que queda

    def test_without_knowing_anything_it_assumes_none_is_left(self):
        with mock.patch.object(accounts_lock, "_admin_census", return_value=None):
            self.assertTrue(accounts_lock._leaves_no_admin("luis"))


class C1_3TheBinariesOfTheMinerCheck(unittest.TestCase):
    def setUp(self):
        sensors._verified_cache.forget()
        self.addCleanup(sensors._verified_cache.forget)
        self.f = tempfile.NamedTemporaryFile(delete=False)
        self.f.write(b"uno")
        self.f.close()
        self.addCleanup(os.unlink, self.f.name)

    def test_without_a_package_database_it_is_not_known_and_not_kept(self):
        with mock.patch.object(provenance, "available", return_value=False):
            self.assertIsNone(sensors._verified_exe(self.f.name))
        with mock.patch.object(provenance, "available", return_value=True), \
                mock.patch.object(provenance, "verify_file", return_value={"verified": True}), \
                mock.patch.object(sensors._verified_cache, "retry", 0.0):
            sensors._verified_cache.forget()
            self.assertIs(sensors._verified_exe(self.f.name), True)

    def test_another_binary_in_the_same_path_is_checked_again(self):
        with mock.patch.object(provenance, "available", return_value=True), \
                mock.patch.object(provenance, "verify_file", return_value={"verified": True}):
            self.assertIs(sensors._verified_exe(self.f.name), True)
        with open(self.f.name, "wb") as f:
            f.write(b"otro binario")
        with mock.patch.object(provenance, "available", return_value=True), \
                mock.patch.object(provenance, "verify_file", return_value={"verified": False}):
            self.assertIs(sensors._verified_exe(self.f.name), False)


if __name__ == "__main__":
    unittest.main()
