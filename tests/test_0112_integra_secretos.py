"""0.1.2 · integración (rev-integra): de dónde toma el gate las semillas de los códigos y cuándo sella su estado.

- Una sola regla para todas las semillas que no trae una cuenta con autoridad: las del fichero del gate ya comprobado
  valen; las de secrets.json, solo con el estado sellado comprobado y creíble y, si la cuenta tiene huella sellada,
  casando con ella (S1).
- Con el estado sin comprobar aún, gate-auth.json no se escribe: primero el veredicto (L1).
- Esperando al TPM, las cuentas siguen siendo las del gate (D1); un contador recién creado por encima de 1 no es una
  primera vez, tampoco al comprobarlo después (D2, D3).
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import sys  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx.modules import selfprotect  # noqa: E402

A, B = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP", "KRSXG5CTMVRXEZLUKRSXG5CTMVRXEZLU"


def _keeper(secrets=None, prints=None, saved=None, unverified=False, unchecked=False, accounts=("ana", "luis")):
    k = selfprotect.Keeper.__new__(selfprotect.Keeper)
    k.lock, k.events = threading.Lock(), []
    k.accts = {"accounts": {n: {"role": "admin"} for n in accounts}, "secrets": dict(secrets or {}), "doc": {}}
    k.auth = {"totp_prints": prints or []}
    k.totp_saved = dict(saved or {})
    k.totp_wait, k.totp_wait_why = False, None
    k._state_unverified = unverified
    k._auth_recheck = {} if unchecked else None
    k.auth_seal = "ok"
    return k


class OneRuleForEverySeed(unittest.TestCase):
    def test_the_gates_own_file_and_what_matches_its_print(self):
        p = selfprotect._totp_prints({"ana": A, "luis": B})
        k = _keeper({"ana": A, "luis": B}, prints=[p], saved={"ana": A})
        k._vouch_seeds()
        self.assertEqual(k.accts["secrets"], {"ana": A, "luis": B})
        self.assertEqual(k.events, [])

    def test_another_seed_for_an_account_with_its_print_is_not_taken(self):
        p = selfprotect._totp_prints({"ana": A, "luis": B})
        k = _keeper({"ana": B, "luis": B}, prints=[p])
        k._vouch_seeds()
        self.assertEqual(k.accts["secrets"], {"luis": B})
        self.assertEqual([(e["action"], e["file"], e["accounts"]) for e in k.events],
                         [("self_secrets_replaced", "secrets.json", ["ana"])])
        k._vouch_seeds()
        self.assertEqual(len(k.events), 1, "una vez por semilla")
        self.assertEqual(k._seeds_aside, {"ana": B})
        got = selfprotect.findings([dict(k.events[0], at=1.0)])
        self.assertEqual(got[0]["sev"], "crit")
        self.assertIn("ana", got[0]["detail"])

    def test_an_account_without_a_print_is_a_new_one(self):
        k = _keeper({"luis": B}, prints=[selfprotect._totp_prints({"ana": A})])
        k._vouch_seeds()
        self.assertEqual(k.accts["secrets"], {"luis": B})

    def test_without_a_reference_none_is_taken_for_an_account_already_there(self):
        k = _keeper({"ana": A, "luis": B}, unverified=True)
        k._unverified_why = None
        k._vouch_seeds()
        self.assertEqual(k.accts["secrets"], {})
        self.assertEqual(k.events[0]["action"], "self_secrets_unverified")
        self.assertEqual(k.events[0]["file"], "secrets.json")
        self.assertEqual(selfprotect.findings([dict(k.events[0], at=1.0)])[0]["sev"], "crit")

    def test_unchecked_they_wait_without_a_word(self):
        k = _keeper({"ana": A}, unchecked=True)
        k._vouch_seeds()
        self.assertEqual((k.accts["secrets"], k.events), ({}, []))
        self.assertEqual(k._seeds_aside, {"ana": A}, "se miran al comprobar")

    def test_a_refused_file_gives_no_seed_of_its_own(self):
        p = selfprotect._totp_prints({"ana": A})
        k = _keeper({"ana": A}, prints=[p], saved={"ana": A})
        k.totp_wait, k.totp_wait_why = True, "replaced"
        k._vouch_seeds()
        self.assertEqual(k.accts["secrets"], {"ana": A}, "la que casa con su huella, sí")
        k = _keeper({"ana": B}, prints=[p], saved={"ana": B})
        k.totp_wait, k.totp_wait_why = True, "replaced"
        k._vouch_seeds()
        self.assertEqual(k.accts["secrets"], {})


class WhatTheFileKeepsForTheAccountsLeftOut(unittest.TestCase):
    def test_their_print_or_one_no_seed_gives(self):
        k = _keeper({"ana": A}, prints=[selfprotect._totp_prints({"ana": A, "luis": B})], accounts=("ana", "luis", "eva"))
        k._seeds_aside = {"eva": B}
        got = k._prints_kept({"ana": A})
        self.assertEqual(got, {"luis": selfprotect._totp_prints({"luis": B})["luis"],
                               "eva": selfprotect.TOTP_PRINT_LOCKED})
        self.assertNotIn(selfprotect.TOTP_PRINT_LOCKED, selfprotect._totp_prints({"x": A, "y": B}).values())

    def test_a_seed_never_matches_the_locked_print(self):
        k = _keeper({"eva": B}, prints=[{"eva": selfprotect.TOTP_PRINT_LOCKED}], accounts=("eva",))
        k._vouch_seeds()
        self.assertEqual(k.accts["secrets"], {})


class AFileThatIsGone(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, self.tmp, True)
        p = mock.patch.object(selfprotect, "_totp_path", lambda: __import__("pathlib").Path(self.tmp) / "gate-totp.json")
        p.start()
        self.addCleanup(p.stop)

    def test_with_prints_sealed_it_is_said(self):
        k = _keeper(prints=[selfprotect._totp_prints({"ana": A})])
        k._totp_missing()
        self.assertEqual([(e["action"], e["accounts"]) for e in k.events], [("self_secrets_missing", ["ana"])])
        self.assertEqual(selfprotect.findings([dict(k.events[0], at=1.0)])[0]["sev"], "crit")

    def test_there_or_without_prints_or_without_a_verdict_nothing(self):
        open(os.path.join(self.tmp, "gate-totp.json"), "w").close()
        k = _keeper(prints=[selfprotect._totp_prints({"ana": A})])
        k._totp_missing()
        os.unlink(os.path.join(self.tmp, "gate-totp.json"))
        for kw in ({"prints": []}, {"prints": [selfprotect._totp_prints({"ana": A})], "unchecked": True},
                   {"prints": [selfprotect._totp_prints({"ana": A})], "unverified": True}):
            k2 = _keeper(**kw)
            k2._totp_missing()
            self.assertEqual(k2.events, [], kw)
        self.assertEqual(k.events, [])


class VerdictBeforeSeal(unittest.TestCase):
    def _k(self, after_check=None, handover=False):
        k = _keeper(unchecked=True)
        k._auth_recheck = {"counters": {}}
        k._auth_handover = handover
        k._auth_loaded = "same"
        k._auth_digest = lambda: "same"
        k.unsaved = []
        k._auth_unsaved = lambda e: k.unsaved.append(type(e).__name__)
        calls = []

        def recheck(now=None):
            calls.append("check")
            if after_check:
                k._auth_recheck = None
                k._auth_dirty = False
        k._recheck_auth = recheck
        k.calls = calls
        return k

    def test_with_the_tpm_answering_the_check_comes_first(self):
        k = self._k(after_check=True)
        with mock.patch.object(selfprotect.config, "disk_resting", lambda: False):
            self.assertTrue(k._persist_auth())
        self.assertEqual(k.calls, ["check"])

    def test_still_unchecked_nothing_is_written(self):
        k = self._k()
        with mock.patch.object(selfprotect.config, "disk_resting", lambda: False):
            self.assertFalse(k._persist_auth())
        self.assertEqual((k.calls, k.unsaved, k._auth_dirty), (["check"], [], True))

    def test_what_changed_since_it_was_read_leaves_the_mark(self):
        k = self._k()
        k._auth_digest = lambda: "other"
        with mock.patch.object(selfprotect.config, "disk_resting", lambda: False):
            self.assertFalse(k._persist_auth())
        self.assertEqual(k.unsaved, ["SealUnavailable"])
        k = self._k()
        k._auth_digest = lambda: None                      # rev-gatepin16 (N2): sin huella, no es «lo mismo»
        with mock.patch.object(selfprotect.config, "disk_resting", lambda: False):
            k._persist_auth()
        self.assertEqual(k.unsaved, ["SealUnavailable"])

    def test_waiting_for_its_set_it_does_not_ask_the_tpm(self):
        k = self._k(handover=True)
        with mock.patch.object(selfprotect.config, "disk_resting", lambda: False):
            self.assertFalse(k._persist_auth())
        self.assertEqual(k.calls, [], "sin el conjunto no hay con qué comprobarlo")

    def test_while_starting_it_checks_in_the_first_round(self):
        k = self._k(after_check=True)
        del k.events                                         # aún arrancando
        with mock.patch.object(selfprotect.config, "disk_resting", lambda: False):
            self.assertFalse(k._persist_auth())
        self.assertEqual(k.calls, [])


class WaitingForTheTPMTheAccountsStay(unittest.TestCase):
    def test_deferring_the_file_keeps_the_gates_accounts(self):
        k = _keeper({"ana": A}, saved={"ana": A})
        disk = {"accounts": {"ana": {}, "luis": {}, "intruso": {}}, "secrets": {"intruso": B, "ana": A}, "doc": {}}
        with mock.patch("arx.accounts.snapshot", lambda **kw: disk):
            k._auth_recheck = {}
            k._totp_defer({"ana": A})
        self.assertEqual(sorted(k.accts["accounts"]), ["ana", "luis"])
        self.assertNotIn("intruso", k.accts["secrets"])
        self.assertEqual((k.totp_wait, k.totp_wait_why), (True, "unchecked"))

    def test_what_is_vouched_meanwhile_is_marked_where_it_is_vouched(self):
        import inspect
        src = inspect.getsource(selfprotect.Keeper._after_waiting)
        self.assertIn('not getattr(self, "_accts_vouched", False)', src)
        self.assertNotIn("self.accts == strict_accts", src)
        whole = inspect.getsource(selfprotect.Keeper)
        self.assertGreaterEqual(whole.count("self._accts_vouched = True"), 5, "en cada sitio donde se avala")


class ACounterBornAboveOne(unittest.TestCase):
    def test_it_is_not_a_first_time(self):
        k = _keeper()
        k._auth_nv = 1
        k._persist_auth = lambda now=False: True
        k._relearn_keys = lambda: None
        k.sealed = {"verdict": "empty"}
        early = []
        with mock.patch("arx.tpmseal._nv_seen", lambda: 6):
            k._first_counter(early)
        self.assertEqual((k.auth_seal, k._state_unverified, k.sealed["verdict"]), ("previous", True, "previous"))
        self.assertEqual(early[0]["action"], "self_state_previous")

    def test_the_check_without_a_state_goes_the_same_way(self):
        import inspect
        src = inspect.getsource(selfprotect.Keeper._recheck_auth)
        tail = src[src.index("D3"):]
        self.assertLess(tail.index("self._sealed_before()"), tail.index("self._totp_settle()"))
        self.assertLess(tail.index("self._first_counter(early)"), tail.index("self._totp_settle()"))


class TheTPMNotTheSet(unittest.TestCase):
    def test_why_it_waits(self):
        e = selfprotect.TotpSealed("x")
        with mock.patch.dict(selfprotect._totp_key_unanswered, {"now": True}), \
                mock.patch.object(selfprotect, "_auth_denied", lambda: False):
            self.assertEqual(selfprotect._sealed_why(e, True), "tpm")
            self.assertEqual(selfprotect._sealed_why(e, False), "sealed")
        with mock.patch.dict(selfprotect._totp_key_unanswered, {"now": False}), \
                mock.patch.object(selfprotect, "_auth_denied", lambda: True):
            self.assertEqual(selfprotect._sealed_why(e, True), "kernel")
        self.assertEqual(selfprotect._sealed_why(selfprotect.TotpUnreadable("x"), True), "kernel")

    def test_the_guardian_does_not_hand_a_set_for_it(self):
        self.assertEqual(selfprotect._try_handover_locked({"totp_wait_why": "tpm"}), "tpm")
        with mock.patch.object(selfprotect, "_try_handover", lambda st: "tpm"), \
                mock.patch.object(selfprotect, "HANDOVER_GRACE_S", 0.0):
            selfprotect._gate_seen.pop("wait_told", None)
            got = selfprotect.secrets_handover({"started": 77.5, "totp_wait": True})
        self.assertEqual(got[0]["sev"], "high")
        self.assertIn("TPM", got[0]["detail"])


if __name__ == "__main__":
    unittest.main()
