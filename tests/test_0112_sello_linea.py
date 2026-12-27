"""0.1.2 · el sello de los paquetes va al disco cuando su línea del registro quedó sellada: si el gate no sella en ese
momento, vale el de antes y la pasada vuelve. Al arrancar, el fichero es siempre el de su línea.
Corre con:  python3 scripts/run_tests.py
"""
import os
import sys
import time

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

import unittest  # noqa: E402
from unittest import mock  # noqa: E402

from arx import accounts, config  # noqa: E402
from arx.modules import gatesign, logchain, pkgseal, pkgtx, response, service  # noqa: E402
from test_0112_lim_confianza_manifiestos import SSHD, make_deb  # noqa: E402
from test_0112_pkgseal_tofu import V, _Base  # noqa: E402


class _Line(_Base):
    def setUp(self):
        super().setUp()
        pkgseal._unsaid[:] = [0.0, 0]
        self.addCleanup(pkgseal._aside.update, store=None)
        self.addCleanup(pkgseal._unsaid.__setitem__, slice(None), [0.0, 0])

    def restart(self):
        pkgseal._seal_mem.clear()
        pkgseal._bind.update(key=None)
        return pkgseal.bound()

    def another(self, version):
        deb = make_deb("tool", version, "amd64", SSHD)
        self.r.publish(deb, "tool", version, "amd64")
        self.r.install(deb, "tool", version, "amd64")

    def without_seal(self, answer):
        """Una pasada en la que la línea no sale sellada (`answer`: en la cola, o escrita sin sellar)."""
        with mock.patch.object(logchain, "record", lambda path, entry, **k: dict(answer)):
            self.passes()


class TheSealWaitsForItsLine(_Line):
    def test_the_file_is_the_one_of_its_line_after_a_restart(self):
        self.sshd()
        self.passes()
        root = pkgseal.load()["root"]
        for answer in ({"queued": True}, {}):
            with self.subTest(answer=answer):
                self.another("1.0" if answer else "2.0")
                self.without_seal(answer)
                self.assertEqual(pkgseal.load()["root"], root)
                self.assertEqual((pkgseal.bound(), self.restart()), ("ok", "ok"))

    def test_the_pass_comes_back_later_each_time_and_then_seals(self):
        self.sshd()
        self.passes()
        root = pkgseal.load()["root"]
        self.another("1.0")
        waits = []
        for _ in range(3):
            with mock.patch.object(pkgseal.time, "monotonic", lambda: 1000.0):
                self.without_seal({"queued": True})
            waits.append(pkgseal._unsaid[0] - 1000.0)
        self.assertEqual(waits, [pkgseal.RETRY_UNSAID_S * n for n in (1, 2, 4)])
        self.passes()
        self.assertNotEqual(pkgseal.load()["root"], root)
        self.assertEqual((pkgseal._unsaid[1], self.restart()), (0, "ok"))

    def no_gate(self):
        return mock.patch.object(logchain, "append", side_effect=gatesign.Unavailable("sin gate"))

    def test_a_line_that_was_not_sealed_does_not_wait_in_the_queue(self):
        self.sshd()
        self.addCleanup(logchain._queue.clear)
        with mock.patch.object(config, "in_service", lambda: True), self.no_gate():
            self.passes()
        self.assertNotIn("pkg_manifest_sealed", [i["entry"]["kind"] for i in logchain._queue])
        self.assertEqual((pkgseal.load(), self.restart()), ({}, "fresh"))
        self.passes()
        self.assertEqual((self.restart(), self.findings()), ("ok", []))

    def test_what_the_pass_found_is_said_before_its_line_is_sealed(self):
        self.sshd()
        self.passes(2)
        self.assertEqual(self.findings(), [])
        self.r.publish(make_deb("tool", "1.0", "amd64", SSHD), "tool", "1.0", "amd64")
        self.r.install(make_deb("tool", "1.0", "amd64", {k: b"otro" for k in SSHD}), "tool", "1.0", "amd64")
        for answer in ({"queued": True}, {}):
            self.without_seal(answer)
            self.assertIn("manifest_mismatch", str(self.findings()), answer)
        self.passes()
        self.assertIn("manifest_mismatch", str(self.findings()))
        self.assertIsNone(pkgseal._aside["store"])

    def test_a_gate_that_does_not_seal_it_for_long_is_said(self):
        self.addCleanup(accounts._UNTAKEN.clear)
        self.sshd()
        now = [1000.0]
        with mock.patch.object(accounts, "_untaken_clock", lambda: now[0]):
            for at in (1000.0, 1000.0 + accounts.UNTAKEN_ALARM_S):
                now[0] = at
                with self.no_gate():
                    self.passes()
            self.assertIn("pkgseal", accounts.untaken_findings()[0]["detail"])
            self.passes()
            self.assertEqual(accounts.untaken_findings(), [])

    def test_a_first_seal_without_its_line_is_still_the_first(self):
        self.sshd()
        self.without_seal({"queued": True})
        self.assertEqual(self.restart(), "fresh")


    def at_the_line(self, look):
        """Lo que se ve entre la línea del sello y su fichero."""
        seen, record = [], response.record

        def spy(entry, *a, **k):
            info = record(entry, *a, **k)
            if entry.get("kind") == "pkg_manifest_sealed":
                seen.append(look())
            return info
        with mock.patch.object(response, "record", spy):
            self.passes()
        return seen

    def test_the_first_seal_misses_no_file_until_it_is_written(self):
        """Entre la línea del primer sello y su fichero no falta nada: nadie lo borró."""
        self.sshd()
        self.assertEqual(self.at_the_line(lambda: (pkgseal.bound(), pkgseal.manifest_ok("openssh-server"))),
                         [("fresh", None)])
        self.assertEqual(pkgseal.bound(), "ok")
        self.assertEqual(self.restart(), "ok")
        pkgseal._path().unlink()                    # y un fichero borrado después sí falta
        self.assertEqual(self.restart(), "tampered")
        self.assertEqual(self.at_the_line(pkgseal.bound), ["tampered"])   # también mientras se rehace

    def test_a_first_seal_cut_before_its_file_is_told_from_the_log(self):
        self.sshd()
        self.at_the_line(lambda: None)
        pkgseal._path().unlink()
        self.assertNotIn("first", pkgseal._scan_seal(response._incidents_path()))
        self.assertEqual(self.restart(), "tampered")

    def test_a_seal_that_ends_between_two_questions_is_asked_again(self):
        from arx.modules import provenance
        with mock.patch.object(provenance, "_md5sums_files", return_value=[__file__]), \
                mock.patch.object(provenance, "_seal_unconfirmed", return_value=False), \
                mock.patch.object(provenance, "_sealed_manifest", side_effect=[False, True]) as ask:
            self.assertNotEqual(provenance.verify_package_why("arx")[1], "unverified")
        self.assertEqual(ask.call_count, 2)


class AFileWhoseLineIsNotSealed(_Line):
    """El guardián de antes escribió el fichero y su línea quedó sin sellar (el gate estaba parado)."""

    def old_guard(self, versions, bind=True):
        """Pasadas de un guardián que escribe el fichero aunque la línea salga sin sellar."""
        def record(path, entry, **k):
            logchain.append_unsealed(path, entry, "gate")
            return {"seq": 0}
        for v in versions:
            self.another(v)
            with mock.patch.object(logchain, "record", record):
                self.passes()
        if bind:
            logchain.append(response._incidents_path(), {"kind": "note", "sev": "info", "detail": "x"})

    def kinds(self):
        return [(k, sev) for k, sev, _i in self.findings()]

    def test_the_check_of_arx_itself_waits_for_the_seal(self):
        """Con el sello por confirmar, el autoexamen no dice que los ficheros de Arx no estén intactos."""
        from arx.modules import provenance
        self.sshd()
        self.passes()
        self.old_guard(("1.0",))
        with mock.patch.object(provenance, "_md5sums_files", return_value=[__file__]):
            self.assertEqual(self.restart(), "tampered")
            self.assertEqual(provenance.verify_package_why("arx"), (None, "unconfirmed"))
            for d in ("sealed_units", "_units"):
                p = mock.patch.object(service, d, return_value={})
                p.start()
                self.addCleanup(p.stop)
            with mock.patch.object(service, "_runs_from_package", return_value=True), \
                    mock.patch.object(service, "host_pkg_kind", return_value="dpkg"), \
                    mock.patch.object(provenance, "verify_package_why", return_value=(None, "unconfirmed")):
                self.assertEqual(service.self_check(dropin_dirs=()), [])
            with mock.patch.object(pkgseal, "_unconfirmed", return_value=False):
                self.assertEqual(provenance.verify_package_why("arx"), (None, "unverified"))

    def test_it_is_to_be_confirmed_and_everything_is_verified_again(self):
        for versions, bind in ((("1.0",), True), (("2.0", "3.0"), True), (("4.0",), False)):
            with self.subTest(versions=versions, bind=bind):
                if not pkgseal.load():
                    self.sshd()
                self.passes()
                sealed = pkgseal.last_seal()["root"]
                self.old_guard(versions, bind)
                self.assertEqual(self.restart(), "tampered")
                self.assertEqual(pkgseal.last_seal()["root"], sealed)
                self.assertEqual(self.kinds(), [("pkg_seal_unconfirmed", "med")])
                self.assertFalse(pkgseal.manifest_ok("tool"))
                self.passes()
                self.assertEqual(self.kinds(), [("pkg_seal_unconfirmed", "med")])
                self.assertEqual(pkgseal.level("tool"), "signed")
                with mock.patch.object(pkgseal.time, "time", lambda now=time.time() + 60: now):
                    self.passes()
                self.assertEqual((self.restart(), self.kinds()), ("ok", []))

    def test_only_with_the_line_of_that_file(self):
        self.sshd()
        self.passes()
        self.old_guard(["1.0"])
        store = dict(pkgseal.load())
        for change in ({"pkgs": {}}, {"anchors": {}}, {"root": "0" * 64}):
            with self.subTest(change=change):
                other = {**store, **change}
                if "root" not in change:
                    other["root"] = pkgseal.root_of(other)
                config.write_json(pkgseal._path(), other)
                self.assertEqual(self.restart(), "tampered")
                self.assertEqual(self.kinds(), [("pkg_seal_tampered", "crit")])

    def test_only_if_the_line_follows_the_last_sealed_one(self):
        self.sshd()
        self.passes()
        self.old_guard(["1.0"])
        old = pkgseal.load()
        self.restart()
        self.passes(2)                     # vuelto a sellar: la línea sin sellar queda atrás
        self.another("2.0")
        self.passes()
        config.write_json(pkgseal._path(), old)
        self.restart()
        self.assertEqual(self.kinds(), [("pkg_seal_tampered", "crit")])


class AnotherProcessSeals(_Line):
    def seal_elsewhere(self, version):
        """Otro proceso sella: este se queda con el sello que leyó antes."""
        log = str(response._incidents_path())
        mine = dict(pkgseal._seal_mem.get(log) or {})
        self.another(version)
        self.passes()
        pkgseal._seal_mem[log] = mine
        pkgseal._bind.update(key=None)

    def test_a_reader_looks_at_the_log_again_before_saying_it(self):
        self.sshd()
        self.passes()
        self.assertEqual(self.restart(), "ok")
        for version in ("1.0", "2.0"):
            self.seal_elsewhere(version)
            self.assertEqual((self.findings(), pkgseal.manifest_ok("tool")), ([], True))
            self.assertEqual(pkgseal.bound(), "ok")

    def test_it_does_not_read_the_log_every_time(self):
        self.sshd()
        self.passes()
        store = dict(pkgseal.load(), pkgs={})
        store["root"] = pkgseal.root_of(store)
        config.write_json(pkgseal._path(), store)
        self.restart()
        with mock.patch.object(pkgseal, "_scan_seal", side_effect=pkgseal._scan_seal) as scan:
            for _ in range(5):
                self.assertEqual(pkgseal.bound(), "tampered")
        self.assertLessEqual(scan.call_count, 1)

    def test_what_this_process_sealed_is_not_read_from_the_log(self):
        self.sshd()
        self.passes()
        store = dict(pkgseal.load(), pkgs={})
        store["root"] = pkgseal.root_of(store)
        config.write_json(pkgseal._path(), store)
        with mock.patch.object(pkgseal, "_scan_seal") as scan:
            self.assertEqual(pkgseal.bound(), "tampered")
        scan.assert_not_called()

    def test_a_copy_read_before_sealing_is_read_again(self):
        self.sshd()
        self.passes()
        real, old = pkgseal.load, pkgseal.load()
        self.another("1.0")
        self.passes()
        reads = iter([old])
        with mock.patch.object(pkgseal, "load", lambda: next(reads, None) or real()):
            self.assertEqual(self.findings(), [])


class TheSameVersionInstalledAgain(_Base):
    """Un paquete propio, compilado otra vez con la misma versión."""

    def window(self, kind="upgrade", closed=True, shift=0.0):
        at = os.stat(os.path.join(self.r.d, "info", "tool.md5sums")).st_ctime + shift
        return mock.patch.object(pkgtx, "windows", lambda: {"tool": [
            {"t0": at - 1, "t1": at if closed else None, "kind": kind, "ver": "1.0"}]})

    def build(self, content):
        self.r.install(make_deb("tool", "1.0", "amd64", {k: content for k in SSHD}), "tool", "1.0", "amd64")

    def setUp(self):
        super().setUp()
        self.sshd()
        self.r.publish(make_deb("tool", "0.9", "amd64", SSHD), "tool", "0.9", "amd64")   # otra versión, la del índice
        self.build(b"uno")
        self.passes(2)
        self.assertEqual((pkgseal.level("tool"), self.findings()), ("local", []))
        self.build(b"dos")

    def test_by_the_package_manager_is_not_a_warning(self):
        with self.window():
            self.passes()
        self.assertEqual((self.findings(), pkgseal.level("tool"), pkgseal.manifest_ok("tool")), ([], "local", True))

    def test_without_its_transaction_it_is_said(self):
        for w in (self.window(shift=-3600.0), self.window(closed=False), self.window(kind="configure")):
            with w:
                self.passes()
            self.assertEqual([k for k, _s, _i in self.findings()], ["manifest_tamper"])

    def test_what_was_verified_is_compared_with_what_was_signed(self):
        deb = make_deb("openssh-server", V, "amd64", {k: b"otro" for k in SSHD})
        self.r.install(deb, "openssh-server", V, "amd64")
        at = os.stat(os.path.join(self.r.d, "info", "openssh-server.md5sums")).st_ctime
        with mock.patch.object(pkgtx, "windows", lambda: {"openssh-server": [
                {"t0": at - 1, "t1": at, "kind": "upgrade", "ver": V}]}):
            self.passes()
        self.assertIn("manifest_tamper", [k for k, _s, i in self.findings() if "openssh" in i])


if __name__ == "__main__":
    unittest.main()
