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
    k._persist_auth = lambda now=False: True        # nada al disco desde estas pruebas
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

    def test_those_handed_back_for_the_older_version_are_not_missing(self):
        for held, handed, said in (({"ana": A}, ["ana"], []), ({}, ["ana"], ["ana"]), ({"ana": A}, [], ["ana"])):
            with self.subTest(held=list(held), handed=handed):
                k = _keeper(prints=[selfprotect._totp_prints({"ana": A})])
                k.accts["secrets"] = held
                k._return_left = lambda handed=handed: {"what": "downgrade", "to": "0.1.1.1", "totp": handed}
                k._totp_missing()
                self.assertEqual([n for e in k.events for n in e["accounts"]], said)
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
        del k._persist_auth                              # el de verdad (aquí no llega a escribir: se prueba eso)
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


class NoAccountComesInThroughTheSecrets(unittest.TestCase):
    """i12, i13 (rev-integra): rechazar el fichero, tomarlo al comprobar o aplazarlo no trae las cuentas del disco."""

    def _disk(self):
        return {"accounts": {"ana": {}, "luis": {}, "intruso": {}}, "secrets": {"ana": A, "intruso": B}, "doc": {}}

    def test_refuse(self):
        k = _keeper({"ana": A}, saved={"ana": A})
        k._revoke_with = lambda names: {}
        with mock.patch("arx.accounts.snapshot", lambda **kw: self._disk()):
            k._totp_refuse({"ana"})
        self.assertEqual(sorted(k.accts["accounts"]), ["ana", "luis"])
        self.assertNotIn("intruso", k.accts["secrets"])

    def test_settle(self):
        k = _keeper({"ana": A})
        k._held_pending = {"ana": A}
        k.totp_wait, k.totp_wait_why = True, "unchecked"
        k._totp_check = lambda held: True
        with mock.patch("arx.accounts.snapshot", lambda **kw: self._disk()), \
                mock.patch.object(selfprotect, "_totp_ident", lambda: None):
            k._totp_settle()
        self.assertEqual(sorted(k.accts["accounts"]), ["ana", "luis"])
        self.assertNotIn("intruso", k.accts["secrets"])


class WhetherThisMachineSealedBefore(unittest.TestCase):
    """i3, i5: _sealed_before por la llave sellada, el fichero cifrado de los códigos o el contador del TPM ya usado."""

    def _sealed(self, nv=0, key=False, v=None):
        k = _keeper()
        k._file_v = v
        with mock.patch("arx.tpmseal.available", lambda: True), \
                mock.patch("arx.tpmseal._nv_seen", lambda: nv), \
                mock.patch("arx.tpmseal._key_path", lambda name: mock.Mock(exists=lambda: key)):
            return k._sealed_before()

    def test_its_sealed_key_says_yes(self):
        self.assertTrue(self._sealed(key=True))

    def test_the_counter_already_used_says_yes(self):
        self.assertFalse(self._sealed())
        self.assertTrue(self._sealed(nv=3))
        self.assertFalse(self._sealed(nv=None))
        self.assertTrue(self._sealed(v=2))


class TheCheckWithoutAStateLooksAtWhatWasThere(unittest.TestCase):
    def test_it_uses_what_bpffs_had_at_the_start(self):
        """i17 (A1-c): sin estado al arrancar, lo que decide es lo que había en bpffs al arrancar, no lo de ahora."""
        k = _keeper(unchecked=True)
        k._auth_recheck = {}
        k._auth_recheck_at = 0.0
        k.auth_seal, k.sec, k.started = "unavailable", None, 0.0
        k._state_was_here = False
        k.state_lock = threading.RLock()
        k._after_waiting = lambda verdict, d, now: None
        for before, want in ((True, "gone"), (False, "empty")):
            with mock.patch.dict(selfprotect._at_start, {"sets": before}), \
                    mock.patch("arx.modules.bpflsm.secret_sets", lambda root=None: ["/sys/fs/bpf/arx-sec-9"]), \
                    mock.patch("arx.tpmseal._nv_seen", lambda: 0), \
                    mock.patch("arx.tpmseal.available", lambda: False), \
                    mock.patch("arx.tpmseal.nv_read", lambda: None), \
                    mock.patch("arx.tpmseal.state_commit", lambda d: None):
                k._auth_recheck, k._auth_recheck_at, k.auth_seal = {}, 0.0, "unavailable"
                k._persist_auth = lambda now=False: True
                k._totp_settle = lambda: None
                k._relearn_keys = lambda: None
                k._tpm_exes_at = 0.0
                k._recheck_auth(now=10 ** 10)
            self.assertEqual(k.auth_seal, want)


class WhatAnUnverifiableStateDoesNotGive(unittest.TestCase):
    def test_reinstalled_has_no_reference(self):
        """i41: «reinstalled» es de los que no dejan referencia (como «previous» o «gone»)."""
        self.assertIn("reinstalled", selfprotect.NO_REFERENCE)
        for v in ("forged", "gone", "previous"):
            self.assertIn(v, selfprotect.NO_REFERENCE)

    def test_whether_it_ciphered_only_from_a_state_that_checks_out(self):
        """i38: «totp_v» solo de un estado que se comprueba (de uno falsificado, no decide nada)."""
        import inspect
        src = inspect.getsource(selfprotect.Keeper._load_auth)
        self.assertIn('self._state_totp_v = d.get("totp_v") if not unverifiable and isinstance(d, dict) else None', src)


class TheDataKeyAskedAgain(unittest.TestCase):
    """i26: la llave de datos se vuelve a pedir solo si el TPM no contestó; si no abre por otra causa, no."""

    def _ask(self, err):
        tmp = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, tmp, True)
        key = __import__("pathlib").Path(tmp) / "gate-totp.key"
        key.write_bytes(b"blob")

        class Tpm:
            SealUnavailable = type("SealUnavailable", (Exception,), {})

            @staticmethod
            def sealed_kind(blob):
                return "tpm2"

            @staticmethod
            def unseal(name, blob):
                raise err(Tpm) if callable(err) else err
        with mock.patch.object(selfprotect, "_tpm", lambda: Tpm), \
                mock.patch.object(selfprotect, "_totp_key_path", lambda: key):
            got = selfprotect.totp_data_key()
        return got, selfprotect._totp_key_unanswered["now"]

    def test_only_when_the_tpm_did_not_answer(self):
        self.assertEqual(self._ask(lambda t: t.SealUnavailable("busy")), (None, True))
        self.assertEqual(self._ask(ValueError("another machine")), (None, False))
        self.assertEqual(self._ask(RuntimeError("broken")), (None, False))


class WhatWasSealedWithTheOldValue(unittest.TestCase):
    def test_unseal_opens_with_the_value_it_is_given(self):
        """i45 (V5): lo sellado con el tpm-auth.key de antes se abre con él, no con el de ahora."""
        from arx import tpmseal
        got = []

        def raw(name, body, auth=None):
            got.append(auth)
            return b"secret"
        blob = tpmseal.HEADER2 + b" tpm2\n" + b"body"
        with mock.patch.object(tpmseal, "_unseal_tpm", raw), mock.patch.object(tpmseal, "_busy_now", lambda: False):
            self.assertEqual(tpmseal.unseal("arx-gate-totp", blob, auth=b"o" * 32), b"secret")
            tpmseal.unseal("arx-gate-totp", blob)
        self.assertEqual(got, [b"o" * 32, None])


class TheGateLoopAndTheTPM(unittest.TestCase):
    def test_the_budget_is_for_every_thread_and_before_the_first_ready(self):
        """i49 y N1 (rev-integra): el tope del TPM del bucle vale también en los hilos que atienden peticiones, y va
        antes del primer ready_tick (su keeper.sync puede esperar al TPM)."""
        import inspect
        from arx.modules import gate
        src = inspect.getsource(gate._run_service)
        body = src[src.index("def ready_tick"):]
        budget = body.index("tpmseal.set_budget(LOOP_TPM_BUDGET_S, everywhere=True)")
        first = body.index("\n        ready_tick()\n")
        self.assertLess(budget, first)

    def test_an_unchecked_state_is_checked_again_soon(self):
        """i23: el estado que no se pudo comprobar se vuelve a mirar en segundos, no en minutos."""
        self.assertLessEqual(selfprotect.AUTH_RECHECK_S, 10.0)
        k = _keeper(unchecked=True)
        k._auth_recheck = {"x": 1}
        k._auth_recheck_at = 1000.0
        calls = []
        with mock.patch("arx.tpmseal.state_open", lambda name, d: calls.append(1) or ("unavailable", d)):
            k._still_unchecked = lambda now: None
            k._recheck_auth(now=1000.0 + selfprotect.AUTH_RECHECK_S - 1)
            self.assertEqual(calls, [], "dentro del plazo, no")
            k._recheck_auth(now=1000.0 + selfprotect.AUTH_RECHECK_S + 0.1)
        self.assertEqual(calls, [1])


class TheRefusalIsSealedWhenItIsDecided(unittest.TestCase):
    """P1 (rev-integra2): lo que no se toma por no tener referencia se sella al decidirlo, no solo en la memoria del gate:
    el arranque siguiente, con el estado ya «ok», tampoco lo toma (hasta las 12 palabras)."""

    def _k(self, persist_ok=True, **kw):
        k = _keeper(**kw)
        k.saved = []

        def persist(now=False):
            k.saved.append(json_copy(k.auth.get("totp_prints")))
            return persist_ok
        k._persist_auth = persist
        return k

    def test_every_enrolled_account_gets_the_locked_print_and_it_is_saved(self):
        k = self._k(prints=[{"ana": "aa"}])
        k._seal_locked()
        locked = selfprotect.TOTP_PRINT_LOCKED
        self.assertEqual(k.auth["totp_prints"][-1], {"ana": locked, "luis": locked})
        self.assertEqual(k.saved, [k.auth["totp_prints"]])
        k._seal_locked()
        self.assertEqual(len(k.saved), 1, "ya sellado: nada más que guardar")

    def test_without_accounts_there_is_nothing_to_seal(self):
        k = self._k(accounts=())
        k._seal_locked()
        self.assertEqual((k.auth["totp_prints"], k.saved), ([], []))

    def test_refusing_without_reference_seals_it(self):
        k = self._k(saved={"ana": A})
        k._revoke_with = lambda names: {}
        with mock.patch("arx.accounts.snapshot", lambda **kw: {"accounts": {}, "secrets": {}, "doc": {}}):
            k._totp_refuse({"ana"}, why="unverified")
        self.assertTrue(k.saved)
        self.assertEqual(set(k.auth["totp_prints"][-1].values()), {selfprotect.TOTP_PRINT_LOCKED})

    def test_replaced_keeps_the_prints_it_has(self):
        p = selfprotect._totp_prints({"ana": A})
        k = self._k(prints=[p], saved={"ana": B})
        k._revoke_with = lambda names: {}
        with mock.patch("arx.accounts.snapshot", lambda **kw: {"accounts": {}, "secrets": {}, "doc": {}}):
            k._totp_refuse({"ana"})
        self.assertEqual(k.auth["totp_prints"], [p], "con referencia, las huellas que hay ya lo dicen")

    def test_without_any_seed_in_sight_it_is_sealed_too(self):
        k = self._k(unverified=True)
        k._unverified_why = None
        k._vouch_seeds()
        self.assertEqual(set(k.auth["totp_prints"][-1]), {"ana", "luis"})

    def test_not_before_the_verdict(self):
        k = self._k(unverified=True, unchecked=True)
        k._vouch_seeds()
        self.assertEqual(k.saved, [])

    def test_a_counter_born_above_one_seals_it_in_the_same_decision(self):
        k = self._k()
        k._auth_nv = 1
        k._relearn_keys = lambda: None
        k.sealed = {"verdict": "empty"}
        with mock.patch("arx.tpmseal._nv_seen", lambda: 6):
            k._first_counter([])
        self.assertEqual(set(k.auth["totp_prints"][-1].values()), {selfprotect.TOTP_PRINT_LOCKED})

    def test_if_it_cannot_be_saved_now_the_next_save_carries_it(self):
        k = self._k(persist_ok=False)
        k._seal_locked()
        self.assertEqual(set(k.auth["totp_prints"][-1].values()), {selfprotect.TOTP_PRINT_LOCKED},
                         "en memoria, para el guardado siguiente (en el disco sigue el estado que no se podía creer)")


class EachPlaceAppliesTheRule(unittest.TestCase):
    """j11-j13 (rev-integra2): la regla de las semillas en cada sitio donde el gate vuelve a mirar secrets.json: al
    rechazar el fichero, al aplazarlo y al tomarlo tras comprobar el estado."""

    def _disk(self, **sec):
        return lambda **kw: {"accounts": {"ana": {}, "luis": {}}, "secrets": dict(sec), "doc": {}}

    def test_refusing_the_file(self):
        p = selfprotect._totp_prints({"ana": A, "luis": A})
        k = _keeper({}, prints=[p])
        k._revoke_with = lambda names: {}
        with mock.patch("arx.accounts.snapshot", self._disk(ana=B, luis=A)):
            k._totp_refuse({"ana"})
        self.assertEqual(k.accts["secrets"], {"luis": A}, "la que casa, sí; la otra, no")

    def test_deferring_the_file(self):
        k = _keeper({}, unchecked=True)
        with mock.patch("arx.accounts.snapshot", self._disk(ana=B)):
            k._totp_defer({"luis": A})
        self.assertEqual(k.accts["secrets"], {}, "sin veredicto, ninguna de secrets.json")

    def test_taking_it_once_checked(self):
        p = selfprotect._totp_prints({"ana": A, "luis": A})
        k = _keeper({}, prints=[p])
        k._held_pending = {"ana": A}
        k.totp_wait, k.totp_wait_why = True, "unchecked"
        k._totp_check = lambda held: True
        with mock.patch("arx.accounts.snapshot", self._disk(ana=A, luis=B)), \
                mock.patch.object(selfprotect, "_totp_ident", lambda: None):
            k._totp_settle()
        self.assertEqual(k.accts["secrets"], {"ana": A}, "la del fichero; la de luis no casa con su huella")


from test_0112_cuentas_tpm_espera import _Waiting  # noqa: E402


class AtStartAndWhenTheFileIsWritten(_Waiting):
    """j10, j19, j15 (rev-integra2): al arrancar, una semilla de secrets.json para una cuenta con huella sellada solo
    vale si casa con ella, y un fichero que falta habiendo huellas se dice; al escribir el fichero, la huella de una
    cuenta que no va en él se conserva."""

    def _written(self):
        import json as _json
        from arx import config, tpmseal
        self.start()
        self.k._sync_totp()
        self.k.close()
        tpmseal._keys.clear()
        self.file = config.state_dir() / selfprotect.TOTP_FILE
        self.assertTrue(_json.loads((config.state_dir() / "gate-auth.json").read_text()).get("totp_prints"))

    def _secrets_json(self, name, seed):
        from arx import config
        s = config.load_secrets() or {}
        s["accounts_totp"] = {**(s.get("accounts_totp") or {}), name: seed}
        config.save_secrets(s)

    def test_a_seed_that_does_not_match_its_print_is_not_taken_at_start(self):
        self._written()
        os.unlink(self.file)                     # sin el fichero, lo de secrets.json es lo único que hay para ella
        self._secrets_json("mperez", A)
        self.start()
        self.assertEqual(self.k.auth_seal, "ok")
        self.assertNotEqual(self.k.accts["secrets"].get("mperez"), A)

    def test_a_file_that_is_gone_with_prints_sealed_is_said_at_start(self):
        self._written()
        os.unlink(self.file)
        self.start()
        self.assertIn("self_secrets_missing", [e["action"] for e in self.k.events])

    def test_writing_the_file_keeps_the_print_of_an_account_that_is_not_in_it(self):
        import json as _json
        from arx import config
        self.start()
        self.k._sync_totp()
        before = selfprotect._totp_prints({"luis": self.k.accts["secrets"]["luis"]})["luis"]
        self.k.accts["secrets"].pop("luis")
        self.k._sync_totp()
        prints = _json.loads((config.state_dir() / "gate-auth.json").read_text())["totp_prints"]
        self.assertEqual(prints[-1].get("luis"), before)


def json_copy(x):
    import json
    return json.loads(json.dumps(x))


if __name__ == "__main__":
    unittest.main()
