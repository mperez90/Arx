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
from arx.modules import admins, doors, kshield, pkgdb, provenance, sensors  # noqa: E402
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
                mock.patch.object(doors, "context", return_value={}), mock.patch.dict(accounts_lock._LOCKOUT), \
                mock.patch.object(doors, "admins_with_door", side_effect=lambda exclude, names, **k: [
                    {"user": u, "state": doors.YES} for u in sorted(set(names) - set(exclude))]):
            self.assertTrue(accounts_lock._leaves_no_admin("luis"))   # ana no se sabe: no cuenta como la que queda
            self.assertFalse(accounts_lock._leaves_no_admin("ana"))   # con luis, que se sabe, sí queda alguien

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


class C1_1HalfAnswered(unittest.TestCase):
    def test_a_file_whose_digest_could_not_be_read_is_asked_again(self):
        """El gestor contesta, pero el resumen de uno no se pudo leer: lo probado vale ahora y se vuelve a preguntar."""
        intact = iter([True, OSError("md5sums"), True, True])

        def check(path, pkg):
            got = next(intact)
            if isinstance(got, Exception):
                raise got
            return got
        with mock.patch.object(kshield, "_verified_memo", memo.Memo(ttl=3600, retry=0.0)), \
                mock.patch.object(pkgdb, "backend", return_value="dpkg"), \
                mock.patch.object(pkgdb, "generation", return_value="g1"), \
                mock.patch.object(kshield, "_dpkg_owners", return_value={"/usr/bin/a": "a", "/usr/bin/b": "b"}), \
                mock.patch.object(kshield, "_sig", return_value=(1,)), \
                mock.patch.object(provenance, "_intact_uncached", side_effect=check):
            self.assertEqual(kshield.verified_files(["/usr/bin/a", "/usr/bin/b"]), frozenset({"/usr/bin/a"}))
            self.assertEqual(kshield.verified_files(["/usr/bin/a", "/usr/bin/b"]),
                             frozenset({"/usr/bin/a", "/usr/bin/b"}))


class C1_2ThePrivilegeOfAnAccount(unittest.TestCase):
    def setUp(self):
        from arx.modules import intrusion
        self.i = intrusion
        intrusion._priv_cache.forget()
        self.addCleanup(intrusion._priv_cache.forget)

    def test_an_unanswered_sudo_counts_as_admin_and_is_asked_again(self):
        from types import SimpleNamespace

        from arx.modules import response
        unsure = admins.Census({"ana"})
        unsure.unsure = frozenset({"ana"})
        answers = iter([unsure, admins.Census(set())])
        with mock.patch.object(self.i.pwd, "getpwnam", lambda u: SimpleNamespace(pw_uid=1001, pw_shell="/bin/bash")), \
                mock.patch.object(response, "_admin_accounts", side_effect=lambda: next(answers)), \
                mock.patch.object(self.i._priv_cache, "retry", 0.0):
            self.assertEqual(self.i.privilege("ana"), "admin")          # sin saberlo, se exige más
            self.assertEqual(self.i.privilege("ana"), "user")           # y no se recordó: ya contestó

    def test_what_was_known_is_kept(self):
        from types import SimpleNamespace

        from arx.modules import response
        asked = []
        with mock.patch.object(self.i.pwd, "getpwnam", lambda u: SimpleNamespace(pw_uid=1001, pw_shell="/bin/bash")), \
                mock.patch.object(response, "_admin_accounts", side_effect=lambda: asked.append(1) or admins.Census()):
            self.assertEqual(self.i.privilege("ana"), "user")
            self.assertEqual(self.i.privilege("ana"), "user")
        self.assertEqual(len(asked), 1)


class C1_3AnUnknownBinaryIsNotAMiner(unittest.TestCase):
    """Sin poder saber si un binario es de un paquete (None), ni la línea de órdenes ni la CPU lo dan por minero."""

    def setUp(self):
        import shutil

        from arx.modules import execwatch, response
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root, True)
        for d in (sensors._cpu_seen, sensors._pid_key, sensors._cg_cpu):
            d.clear()
        for target, name, value in ((sensors, "_verified_exe", lambda exe, *_who: None),
                                    (sensors, "_proc_cgroup", lambda pid: ""),
                                    (response, "_is_own_process", lambda pid: False),
                                    (response, "shared_exe", lambda exe: False),
                                    (execwatch, "_stat", lambda pid: None),
                                    (sensors.os, "sysconf", lambda name: 100)):
            p = mock.patch.object(target, name, value)
            p.start()
            self.addCleanup(p.stop)

    def proc(self, pid, exe, cmd, ticks):
        d = os.path.join(self.root, str(pid))
        os.makedirs(d, exist_ok=True)
        fields = ["S", "1"] + ["0"] * 48
        fields[11], fields[12], fields[19] = str(ticks), "0", "500"
        with open(os.path.join(d, "stat"), "w") as f:
            f.write(f"{pid} (x) " + " ".join(fields))
        with open(os.path.join(d, "cmdline"), "wb") as f:
            f.write(cmd.replace(" ", "\0").encode())
        if not os.path.lexists(os.path.join(d, "exe")):
            os.symlink(exe, os.path.join(d, "exe"))

    def test_neither_by_its_words_nor_by_its_cpu(self):
        ev = []
        for i in range(5):
            self.proc(300, "/opt/app/worker", "/opt/app/worker --stats nicehash", int(i * 30 * 100 * 0.9))
            ev = sensors.detect_miners(now=i * 30.0, proc_root=self.root)
        self.assertEqual(ev, [])


class ADeepPathNotFoundIsSearchedAgain(unittest.TestCase):
    def setUp(self):
        from arx.modules import gate
        self.g = gate
        saved = {"at": gate._deep_seen["at"], "paths": dict(gate._deep_seen["paths"])}
        self.addCleanup(lambda: gate._deep_seen.update(at=saved["at"], paths=saved["paths"]))
        gate._deep_seen.update(at=-1e9, paths={})

    def test_not_found_in_time_is_not_kept(self):
        found = iter([None, "/srv/a/b/c/x"])
        with mock.patch.object(self.g, "_deep_path", lambda ino, tops, deadline=None, dev=None: next(found)), \
                mock.patch.object(self.g.time, "monotonic", side_effect=[1000.0, 1000.0 + self.g.DEEP_SEARCH_EVERY_S + 1]):
            self.assertIsNone(self.g._deep_path_once(7, ["/srv"]))
            self.assertEqual(self.g._deep_path_once(7, ["/srv"]), "/srv/a/b/c/x")
        self.assertEqual(self.g._deep_seen["paths"], {7: "/srv/a/b/c/x"})


class TheUnitFilesAreReadAgainIfOneCouldNotBe(unittest.TestCase):
    def setUp(self):
        from arx.modules import selfprotect
        self.sp = selfprotect
        self.addCleanup(selfprotect._unit_code_seen.clear)
        selfprotect._unit_code_seen.clear()
        import shutil
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.unit = os.path.join(self.d, "arx.service")
        with open(self.unit, "w") as f:
            f.write("[Service]\nExecStart=/bin/true\n")

    def _read(self, text):
        from arx.modules import unitcheck
        reads = []

        def read(path):
            reads.append(path)
            return text
        with mock.patch.object(unitcheck, "read", read), \
                mock.patch.object(self.sp, "_own_unit_texts", lambda unit, paths: ["[Service]\nExecStart=/bin/true\n"]):
            got = self.sp._read_unit_code("arx.service", {"FragmentPath": self.unit})
        return got, reads

    def test_unreadable_is_said_and_not_kept(self):
        got, reads = self._read(None)
        self.assertTrue(got and got[0].startswith("it cannot be read"))
        got, reads = self._read("[Service]\nExecStart=/bin/true\n")
        self.assertEqual((got, len(reads)), ([], 1))                     # se volvió a leer

    def test_what_was_read_is_kept_while_the_files_do_not_change(self):
        self._read("[Service]\nExecStart=/bin/true\n")
        _got, reads = self._read("[Service]\nExecStart=/bin/true\n")
        self.assertEqual(reads, [])


class TheUprobeListWithASourceUnread(unittest.TestCase):
    def setUp(self):
        from arx.modules import uprobes
        self.u = uprobes
        saved = dict(uprobes._cache)
        self.addCleanup(lambda: (uprobes._cache.clear(), uprobes._cache.update(saved)))
        uprobes._cache.update(at=None, sites=frozenset())

    def _sites(self, now, broken):
        built = []

        def tracefs():
            built.append(1)
            if broken:
                raise ValueError("tracefs")
            return {(1, 2, 3)}
        with mock.patch.object(self.u, "from_tracefs", tracefs), mock.patch.object(self.u, "from_links", set), \
                mock.patch.object(self.u, "from_perf_fds", set), mock.patch.object(self.u.sys, "platform", "linux"), \
                mock.patch("arx.modules.vitals.swallowed", lambda *a: None):
            return self.u.sites(now), built

    def test_it_is_rebuilt_soon_not_in_ttl(self):
        got, _ = self._sites(100.0, broken=True)
        self.assertEqual(got, frozenset())
        got, built = self._sites(100.0 + self.u.MISS_S + 0.1, broken=False)
        self.assertEqual((got, len(built)), (frozenset({(1, 2, 3)}), 1))

    def test_a_whole_list_lasts_its_ttl(self):
        self._sites(100.0, broken=False)
        _got, built = self._sites(100.0 + self.u.MISS_S + 0.1, broken=False)
        self.assertEqual(built, [])


if __name__ == "__main__":
    unittest.main()
