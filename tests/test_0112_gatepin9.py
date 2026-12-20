"""0.1.2 · gatepin (rev-gatepin9 y lo que sigue): el estado del conjunto a la vista y el gate que no lanza apt-cache.

  · `arx doctor` y `arx protect status` dicen cuándo el conjunto que guarda los secretos sigue con programas de un gate
    anterior (status.secrets: «kernel (old programs: …)» o «kernel (not mended: …)»), cuándo espera o falla;
  · en el gate (pkgdb.NO_PROCESSES) provenance.signed_origin no lanza `apt-cache policy`: lo que diría lo pregunta el
    guardián de los dueños de los ejecutables que pasan por el TPM (tpmusers.origins) y se lo manda en kcover_state.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import contextlib  # noqa: E402
import io  # noqa: E402
import sys  # noqa: E402
import types  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx.modules import doctor, kcover, pkgdb, provenance, selfprotect, tpmusers  # noqa: E402


class TheDoctorSaysHowTheSetIs(unittest.TestCase):
    def check(self, st):
        with mock.patch.object(selfprotect, "ask_gate", lambda req, **kw: st):
            return doctor.check_gate_secrets({})

    def test_the_states(self):
        self.assertEqual(self.check(None)["status"], doctor.OK)
        self.assertEqual(self.check({"secrets": "off"})["status"], doctor.OK)
        self.assertEqual(self.check({"secrets": "kernel", "secrets_pinned": True})["status"], doctor.OK)
        old = self.check({"secrets": "kernel (old programs: BpfError: [Errno 1] Operation not permitted)"})
        self.assertEqual(old["status"], doctor.WARN)
        self.assertIn("Operation not permitted", old["detail"])
        self.assertIn("gate anterior", old["detail"])
        self.assertEqual(self.check({"secrets": "kernel (not mended: OSError: x)"})["status"], doctor.WARN)
        self.assertEqual(self.check({"secrets": "waiting"})["status"], doctor.WARN)
        self.assertEqual(self.check({"secrets": "unpinned (FileNotFoundError: x)"})["status"], doctor.WARN)
        self.assertEqual(self.check({"secrets": "error: OSError: y"})["status"], doctor.WARN)

    def test_it_is_in_the_list(self):
        self.assertIn("gate_secrets", [i for i, _f in doctor.CHECKS])


class ProtectStatusSaysIt(unittest.TestCase):
    def out(self, secrets):
        gst = {"secrets": secrets}
        st = {"enabled": True, "dropin": True, "kernel": True, "kernel_why": None, "unlocked_until": 0}

        def ask(req, **kw):
            return {"names": []} if req.get("op") == "names" else gst
        from arx import accounts
        with mock.patch.object(selfprotect, "status", lambda cfg: st), \
                mock.patch.object(selfprotect, "ask_gate", ask), \
                mock.patch.object(accounts, "exist", lambda: False), \
                mock.patch.object(accounts, "key_warning", lambda: None), \
                mock.patch.object(selfprotect.config, "load_config", lambda: {}), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            selfprotect.run(types.SimpleNamespace(protect_cmd="status"))
        return out.getvalue()

    def test_old_programs_show(self):
        text = self.out("kernel (old programs: BpfError: [Errno 1] Operation not permitted)")
        self.assertIn("guarda núcleo", text)
        self.assertIn("Operation not permitted", text)

    def test_a_good_set_says_nothing_more(self):
        self.assertNotIn("guarda núcleo", self.out("kernel"))


class TheGateNeverRunsAptCache(unittest.TestCase):
    def setUp(self):
        for p in (mock.patch.object(pkgdb, "NO_PROCESSES", True), mock.patch.object(pkgdb, "backend", lambda: "dpkg"),
                  mock.patch.object(provenance.runcmd, "run",
                                    lambda *a, **k: self.fail("the gate never runs processes")),
                  mock.patch.dict(provenance._told, {"at": None, "pkgs": {}})):
            p.start()
            self.addCleanup(p.stop)
        from arx.modules import pkgseal
        p = mock.patch.object(pkgseal, "origin", lambda pkg: None)
        p.start()
        self.addCleanup(p.stop)
        provenance._cache.clear()
        self.addCleanup(provenance._cache.clear)

    def test_without_word_from_the_guardian_it_is_not_known(self):
        ok, why = provenance.signed_origin("systemd", installed_only=True)
        self.assertFalse(ok)
        self.assertIn("guardián", why)

    def test_what_the_guardian_said_counts_while_fresh(self):
        provenance.tell_origins({"systemd": True, "tpm2-abrmd": False})
        self.assertTrue(provenance.signed_origin("systemd", installed_only=True)[0])
        self.assertTrue(provenance.signed_origin("systemd:arm64", installed_only=True)[0])
        self.assertFalse(provenance.signed_origin("tpm2-abrmd", installed_only=True)[0])
        provenance._told["at"] -= provenance.TOLD_TTL_S + 1
        self.assertFalse(provenance.signed_origin("systemd", installed_only=True)[0], "caduca")

    def test_not_known_is_not_cached(self):
        self.assertFalse(provenance.signed_origin("systemd", installed_only=True)[0])
        provenance.tell_origins({"systemd": True})
        self.assertTrue(provenance.signed_origin("systemd", installed_only=True)[0])

    def test_the_tpm_list_gets_systemd_without_a_process(self):
        provenance.tell_origins({"systemd": True})
        with mock.patch.object(provenance, "available", lambda: True), \
                mock.patch.object(provenance, "package_of", lambda p: "systemd"), \
                mock.patch.object(provenance, "intact", lambda real, pkg: True):
            self.assertTrue(tpmusers.signed_intact("/usr/lib/systemd/systemd"))


class TheGuardianTellsTheGate(unittest.TestCase):
    def test_origins_from_the_guardian(self):
        with mock.patch.object(provenance, "available", lambda: True), \
                mock.patch.object(tpmusers.os.path, "exists", lambda p: p == "/usr/lib/systemd/systemd"), \
                mock.patch.object(provenance, "package_of", lambda p: "systemd"), \
                mock.patch.object(provenance, "signed_origin", lambda pkg, installed_only=False: (True, "x")):
            self.assertEqual(tpmusers.origins(), {"systemd": True})

    def test_it_goes_in_kcover_state(self):
        sent = []
        from arx.modules import privwatch
        with mock.patch.object(privwatch, "kernel_state", lambda: {"sessions": [], "marked": []}), \
                mock.patch.object(tpmusers, "origins", lambda: {"systemd": True}), \
                mock.patch.object(selfprotect, "ask_gate", lambda req, **kw: sent.append(req) or {"ok": True}), \
                mock.patch.dict(kcover._state, {"sent": None, "sent_at": None}, clear=False):
            kcover._send_state(1000.0)
        self.assertEqual(sent[0]["tpm_origins"], {"systemd": True})

    def test_the_gate_takes_it_and_looks_again(self):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k._tpm_exes_at = 12345.0
        k._session_maps = lambda: None
        with mock.patch.dict(provenance._told, {"at": None, "pkgs": {}}):
            k.set_kernel_state([], [], tpm_origins={"systemd": True, 7: "no"})
            self.assertEqual(provenance._told["pkgs"], {"systemd": True})
            self.assertEqual(k._tpm_exes_at, 0.0, "la lista del TPM, otra vez en la vuelta siguiente")
            k._tpm_exes_at = 5.0
            k.set_kernel_state([], [], tpm_origins={"systemd": True})
            self.assertEqual(k._tpm_exes_at, 5.0, "lo mismo: no hace falta")

    def test_the_dispatch_passes_it(self):
        import inspect
        self.assertIn('tpm_origins=req.get("tpm_origins")', inspect.getsource(selfprotect.Keeper._dispatch))


if __name__ == "__main__":
    unittest.main()
