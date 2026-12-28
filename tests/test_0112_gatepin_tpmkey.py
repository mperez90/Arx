"""0.1.2 · gatepin (rev-gatepin14, U2) · tpm-auth.key, solo para el gate: el conjunto fijado la lista con el fichero de los secretos, el llavero de
los cebos lo sella y lo abre el gate para el guardián, y un gate que aún no puede leerla (espera su conjunto) lo
comprueba en cuanto lo recibe.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import base64  # noqa: E402
import sys  # noqa: E402
import time  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx import accounts, config, tpmseal  # noqa: E402
from arx.modules import bpflsm, provenance, selfprotect  # noqa: E402
from _cuentas_fake import CLI, GUARD, _Gate  # noqa: E402


class FakeSet:
    """Lo que el gate le pide al conjunto fijado: qué ficheros guarda."""

    def __init__(self):
        self.files, self.path, self.schema, self.calls = set(), "/sys/fs/bpf/arx-sec-1", bpflsm.SET_SCHEMA, []

    def generation(self):
        return 0

    def set_files(self, files, gen=None):
        self.calls.append(set(files))
        self.files = {(int(f[0]), int(f[1]), int(f[2]) if len(f) > 2 else 0) for f in files}
        return True

    def add_file(self, kdev, ino, gen=0):
        self.set_files(self.files | {(kdev, ino, gen)})

    def lists(self, kdev, ino):
        return any((d, i) == (kdev, ino) for d, i, _g in self.files)

    def close(self):
        pass


class TheKeyringOfTheBaitsGoesThroughTheGate(_Gate):
    def setUp(self):
        super().setUp()
        p = mock.patch.object(tpmseal, "available", lambda: False)
        p.start()
        self.addCleanup(p.stop)

    def _ring(self, op, data):
        return self.ask({"op": op, "data": base64.b64encode(data).decode()})

    def test_the_guardian_gets_it_sealed_and_opened(self):
        self.start()
        self.pid = GUARD
        sealed = self._ring("ring_seal", b'{"keys": {}}')
        self.assertTrue(sealed["ok"])
        opened = self._ring("ring_open", base64.b64decode(sealed["data"]))
        self.assertEqual(base64.b64decode(opened["data"]), b'{"keys": {}}')

    def test_anyone_else_gets_nothing(self):
        self.start()
        self.pid = CLI
        self.assertEqual(self._ring("ring_seal", b"x"), {"ok": False, "why": "guardian"})
        self.assertEqual(self._ring("ring_open", tpmseal.seal("arx-canary-keys", b"x")),
                         {"ok": False, "why": "guardian"})

    def test_what_is_not_data_or_too_big_is_refused(self):
        self.assertEqual(selfprotect.ring_answer({"op": "ring_seal", "data": "no es base64!"}),
                         {"ok": False, "why": "data"})
        big = base64.b64encode(b"x" * (selfprotect.RING_MAX + 1)).decode()
        self.assertEqual(selfprotect.ring_answer({"op": "ring_seal", "data": big}), {"ok": False, "why": "big"})


class ThePinnedSetGuardsTheTpmKey(_Gate):
    def test_the_set_lists_it_with_the_secrets_file(self):
        self.start()
        auth = tpmseal.auth_path()
        auth.write_bytes(b"k" * 32)
        os.chmod(auth, 0o600)
        self.k.sec = FakeSet()
        with mock.patch.object(self.k, "_secrets_expected", lambda: True), \
                mock.patch.object(bpflsm, "kernel_dev_of", lambda fd, st_dev=None: 77), \
                mock.patch.object(bpflsm, "file_generation", lambda fd: 5):
            self.k._sync_totp()
        st = os.stat(auth)
        self.assertIn((77, st.st_ino, 5), self.k.sec.files)
        self.assertTrue(self.k.sec.lists(*self.k.totp_inode))

    def test_a_key_not_written_yet_is_not_listed(self):
        self.start()
        self.assertEqual(self.k._auth_guard(), set())


class AGateThatCannotReadItYet(_Gate):
    """Un gate que arranca mientras el conjunto que lista tpm-auth.key lo sujeta otro (un reinicio del gate o una
    actualización): espera a recibirlo sin avisar, lo comprueba en cuanto lo recibe y, si no llega, lo dice."""

    def _start_waiting(self):
        self.start()
        self.k.close()
        with mock.patch.object(tpmseal, "state_open", lambda name, d: ("unavailable", dict(d))), \
                mock.patch.object(selfprotect, "_auth_denied", lambda: True):
            self.start()
        self.assertEqual(self.k.auth_seal, "unavailable")
        return self.k

    def _said(self, action):
        return [e for e in self.k.events if e["action"] == action]

    def test_it_waits_without_telling(self):
        self._start_waiting()
        self.assertTrue(self.k._auth_handover)
        self.assertEqual(self._said("self_state_unchecked"), [])

    def test_once_it_has_the_set_it_checks_its_state_at_once(self):
        self._start_waiting()
        self.k._auth_recheck_at = time.time()
        self.k._recheck_auth()
        self.assertEqual(self.k.auth_seal, "unavailable")                    # aún en su plazo: no vuelve a mirar
        ho = {"path": "/sys/fs/bpf/arx-sec-9", "ids": {}}
        with mock.patch.object(bpflsm, "secret_sets", lambda root=None: []), \
                mock.patch.object(bpflsm.SecretGuard, "adopt", classmethod(lambda cls, path, ids: FakeSet())), \
                mock.patch.object(self.k, "_load_held", lambda: None), \
                mock.patch.object(self.k, "_record_set", lambda: None):
            self.k._handover = ho
            self.k._establish_secrets()
        self.k._recheck_auth()
        self.assertIn(self.k.auth_seal, ("ok", "plain"))

    def test_the_half_that_waited_for_the_same_set_goes_first(self):
        """La mitad del TPM que esperaba al mismo conjunto se termina antes de comprobar el estado: con ella abre."""
        self._start_waiting()
        done = []
        with mock.patch.object(bpflsm, "secret_sets", lambda root=None: []), \
                mock.patch.object(bpflsm.SecretGuard, "adopt", classmethod(lambda cls, path, ids: FakeSet())), \
                mock.patch.object(self.k, "_load_held", lambda: None), \
                mock.patch.object(self.k, "_record_set", lambda: None), \
                mock.patch.object(self.k, "_half_migrate_now", lambda: done.append("half")), \
                mock.patch.object(self.k, "_recheck_auth", lambda: done.append("state")), \
                mock.patch.dict(selfprotect._PREPARED, half_held=[]):
            self.k._half_migrate_at = time.monotonic() + 60
            self.k._handover = {"path": "/sys/fs/bpf/arx-sec-9", "ids": {}}
            self.k._establish_secrets()
        self.assertEqual(done[:2], ["half", "state"])
        self.assertEqual(self.k._half_migrate_at, 0.0)

    def test_while_it_waits_the_terminal_does_not_wait(self):
        """Lab de relevo: el gate que arranca esperando su conjunto (estado sin comprobar) no deja 15 min sin entrar por
        la terminal a quien tuvo algún fallo; lo remoto espera hasta comprobarlo, y entonces deja de esperar."""
        from arx import throttle
        self.start()
        self.k.auth.setdefault("fails", {})["mperez"] = {"local": {"streak": 0, "until": 0,
                                                                   "days": {time.strftime("%Y%m%d"): 2}}}
        self.assertTrue(self.k._persist_auth())
        self.k.close()
        with mock.patch.object(tpmseal, "state_open", lambda name, d: ("unavailable", dict(d))), \
                mock.patch.object(selfprotect, "_auth_denied", lambda: True):
            self.start()
        e = self.k.auth["fails"]["mperez"]["local"]
        seen = self.k._seen_now()
        self.assertIsNone(throttle.blocked(e, seen, hard=False), "la terminal, sin esperar")
        self.assertGreater(throttle.paused(self.k.auth["prudent"], seen), 60, "lo remoto espera")
        self.k._auth_recheck_at = 0.0
        self.k._recheck_auth(now=time.time() + 3600)
        self.assertNotIn("prudent", self.k.auth, "comprobado: ya no")

    def test_the_counter_of_a_key_never_goes_back(self):
        """Lo que una llave firmó mientras se esperaba y lo que decía el estado: de cada una, el mayor."""
        self.start()
        self.k.auth["sk_counters"] = {"a": 10, "b": 5}
        self.assertTrue(self.k._persist_auth())
        self.k.close()
        with mock.patch.object(tpmseal, "state_open", lambda name, d: ("unavailable", dict(d))), \
                mock.patch.object(selfprotect, "_auth_denied", lambda: True):
            self.start()
        self.assertFalse(self.k.auth.get("sk_counters"), "sin comprobar, no se toman")
        self.k.auth["sk_counters"] = {"a": 12, "b": 4, "c": 1}
        self.k._auth_recheck_at = 0.0
        self.k._recheck_auth(now=time.time() + 3600)
        self.assertEqual(self.k.auth["sk_counters"], {"a": 12, "b": 5, "c": 1})

    def test_a_state_that_is_not_good_still_makes_everyone_wait(self):
        from arx import throttle
        self.start()
        self.k.auth.setdefault("fails", {})["mperez"] = {"local": {"streak": 0, "until": 0}}
        self.assertTrue(self.k._persist_auth())
        self.k.close()
        with mock.patch.object(tpmseal, "state_open", lambda name, d: ("forged", dict(d))):
            self.start()
        self.assertIsNotNone(throttle.blocked(self.k.auth["fails"]["mperez"]["local"], self.k._seen_now(), hard=False))

    def test_while_it_waits_with_nothing_changed_it_leaves_no_unsaved_mark(self):
        """Lab de relevo: sin poder sellar aún su estado (espera el conjunto), el gate que no ha cambiado nada desde que lo
        leyó no deja la marca de «sin guardar»: el siguiente no rechazaría los códigos de la ventana ni haría esperar a
        lo remoto. Con algo cambiado (un código usado), sí."""
        self.start()
        self.k.close()
        unsealable = mock.Mock(side_effect=tpmseal.SealUnavailable("u2"))
        with mock.patch.object(tpmseal, "state_open", lambda name, d: ("unavailable", dict(d))), \
                mock.patch.object(selfprotect, "_auth_denied", lambda: True), \
                mock.patch.object(tpmseal, "state_seal", unsealable), mock.patch("sys.stdout"):
            self.start()
            # rev-integra (L1): con el estado sin comprobar, ni lo intenta (veredicto antes que sello)
            self.assertFalse(unsealable.called, "sin comprobar, no se sella")
            run = selfprotect._unsaved_paths()[0]
            self.assertIsNone(getattr(self.k, "auth_unsaved", None))
            self.assertFalse(run and os.path.exists(run))
            self.assertFalse(self.k._persist_auth())
            self.assertIsNone(getattr(self.k, "auth_unsaved", None))
            self.k.auth.setdefault("counters", {})["mperez"] = int(self.k.auth["counters"].get("mperez", 0)) + 3
            self.assertFalse(self.k._persist_auth())
        self.assertIsNotNone(self.k.auth_unsaved, "con un cambio, la marca")
        self.assertTrue(run and os.path.exists(run))

    def test_a_tpm_that_does_not_answer_still_leaves_the_mark(self):
        """Mutante m22: sin conjunto que esperar (el TPM no contesta, A1), lo que no se pudo guardar se marca. rev-integra
        (L1): sin comprobar el estado no se sella nada; lo cambiado desde que lo leyó (un código usado), sí se marca."""
        self.start()
        self.k.close()
        with mock.patch.object(tpmseal, "state_open", lambda name, d: ("unavailable", dict(d))), \
                mock.patch.object(selfprotect, "_auth_denied", lambda: False), \
                mock.patch.object(tpmseal, "state_seal", mock.Mock(side_effect=tpmseal.SealUnavailable("tpm"))), \
                mock.patch("sys.stdout"):
            self.start()
            self.assertIsNone(getattr(self.k, "auth_unsaved", None), "lo que leyó, igual: nada que marcar")
            self.k.auth.setdefault("counters", {})["mperez"] = int(self.k.auth["counters"].get("mperez", 0)) + 3
            self.assertFalse(self.k._persist_auth())
        self.assertIsNotNone(getattr(self.k, "auth_unsaved", None))

    def test_without_a_print_of_what_it_read_it_is_not_unchanged(self):
        """rev-gatepin16 (N2): sin huella de lo leído, «igual» no vale: se marca."""
        self.start()
        self.k.close()
        with mock.patch.object(tpmseal, "state_open", lambda name, d: ("unavailable", dict(d))), \
                mock.patch.object(selfprotect, "_auth_denied", lambda: True), \
                mock.patch.object(selfprotect.Keeper, "_auth_digest", lambda k: None), \
                mock.patch.object(tpmseal, "state_seal", mock.Mock(side_effect=tpmseal.SealUnavailable("u2"))), \
                mock.patch("sys.stdout"):
            self.start()
        self.assertIsNotNone(getattr(self.k, "auth_unsaved", None))

    def test_if_the_set_never_comes_it_is_told(self):
        self._start_waiting()
        self.k._auth_handover_at = time.monotonic() - selfprotect.AUTH_HANDOVER_S - 1
        with mock.patch.object(tpmseal, "state_open", lambda name, d: ("unavailable", dict(d))):
            self.k._recheck_auth(now=time.time() + 3600)
        self.assertEqual(len(self._said("self_state_unchecked")), 1)
        self.assertEqual(len(selfprotect.findings(self._said("self_state_unchecked"))), 1)


class TheDataKeyOpensOnceTheSetComes(_Gate):
    """Lab de swtpm: un gate que arranca sin el conjunto no abre la llave de datos de los secretos (gate-totp.key la
    sella el TPM con tpm-auth.key, que el conjunto le niega aún). No es «sellado» (eso no lo arregla un relevo, y el
    guardián no se lo pasaría): espera el conjunto como «kernel» y la abre en cuanto lo tiene."""

    def test_it_waits_for_the_set_and_opens_it_then(self):
        keys, denied = [None], [True]

        def data_key(create=False):
            return keys[0]

        def load(path=None, strict=False, key=None, open_key=True, plain_ok=True, meta=None):
            if key is None:
                raise selfprotect.TotpSealed("no key")
            return {"mperez": self.secrets["mperez"]}
        with mock.patch.object(selfprotect, "totp_data_key", data_key), \
                mock.patch.object(selfprotect, "_auth_denied", lambda: denied[0]), \
                mock.patch.object(selfprotect, "load_totp", load):
            self.start()
            self.assertEqual((self.k.totp_wait, self.k.totp_wait_why), (True, "kernel"), "no «sealed»: espera el conjunto")
            self.k._load_held()
            self.assertEqual(self.k.totp_wait_why, "kernel", "aún sin el conjunto")
            keys[0], denied[0] = b"k" * 32, False                        # el relevo: ya registrado
            self.k._load_held()
        self.assertFalse(self.k.totp_wait)
        self.assertEqual(self.k.accts["secrets"]["mperez"], self.secrets["mperez"])

    def test_a_real_sealed_file_is_still_sealed(self):
        def load(path=None, strict=False, key=None, open_key=True, plain_ok=True, meta=None):
            raise selfprotect.TotpSealed("no key")
        with mock.patch.object(selfprotect, "totp_data_key", lambda create=False: None), \
                mock.patch.object(selfprotect, "_auth_denied", lambda: False), \
                mock.patch.object(selfprotect, "load_totp", load):
            self.start()
        self.assertEqual(self.k.totp_wait_why, "sealed")


class TheOriginsComeFromWhoKnowsThem(_Gate):
    """rev-gatepin15 (Q1): lo que el guardián dijo del origen de los paquetes del TPM llega en el relevo (el guardián,
    comprobado) o del estado del gate cuando ya se comprobó; de un estado sin comprobar, nada."""
    REC = {"pkgs": {"systemd": True}, "marks": {"systemd": ["systemd", 1, 2, 3]}}
    SET = "/sys/fs/bpf/arx-sec-9"

    def setUp(self):
        super().setUp()
        saved = {k: (dict(v) if isinstance(v, dict) else v) for k, v in provenance._told.items()}
        self.addCleanup(lambda: provenance._told.update(saved))
        self._forget()
        marks = {k: list(v) for k, v in self.REC["marks"].items()}
        for p in (mock.patch.object(provenance, "_pkg_mark", lambda pkg: marks.get(pkg)),
                  mock.patch.object(bpflsm, "PIN_ROOT", os.path.dirname(self.SET))):     # su conjunto es de mentira
            p.start()
            self.addCleanup(p.stop)

    @staticmethod
    def _forget():
        provenance._told.update({"at": None, "pkgs": {}, "marks": {}})

    def _restart_unchecked(self, denied=True):
        self.start()
        self.k.auth["tpm_origins"] = self.REC
        self.assertTrue(self.k._persist_auth())
        self.k.close()
        self._forget()
        with mock.patch.object(tpmseal, "state_open", lambda name, d: ("unavailable", dict(d))), \
                mock.patch.object(selfprotect, "_auth_denied", lambda: denied):
            self.start()
        self.k._restore_origins()

    def _judge(self, verdict):
        self.k._auth_recheck_at = 0.0
        with mock.patch.object(tpmseal, "state_open", lambda name, d: (verdict, dict(d))):
            self.k._recheck_auth(now=time.time() + 3600)

    def test_an_unchecked_state_lends_nothing(self):
        for denied in (True, False):
            with self.subTest(denied=denied):
                self._restart_unchecked(denied)
                self.assertIsNone(provenance._told["at"])
                self.assertNotIn("tpm_origins", self.k.auth)
                self.k.close()

    def test_once_checked_they_count_and_the_list_is_redone_at_once(self):
        self._restart_unchecked()
        self.k._tpm_exes_at = time.time()
        self._judge("ok")
        self.assertEqual(self.k.auth["tpm_origins"], self.REC)
        self.assertEqual(self.k._tpm_exes_at, 0.0)
        self.k._restore_origins()
        self.assertEqual(provenance._told["pkgs"], self.REC["pkgs"])

    def test_a_bad_state_gives_none(self):
        for verdict in ("forged", "rolled_back", "key_lost"):
            with self.subTest(verdict=verdict):
                self._restart_unchecked()
                self._judge(verdict)
                self.k._restore_origins()
                self.assertIsNone(provenance._told["at"])
                self.k.close()

    def test_what_the_guardian_sends_the_gate_is_what_the_handover_brings(self):
        """Mutante m27: de punta a punta, lo que kcover manda al gate (kcover_state) es lo que lleva el relevo."""
        from arx.modules import kcover, privwatch, tpmusers
        sent = []
        with mock.patch.object(privwatch, "kernel_state", lambda: {"sessions": [], "marked": []}), \
                mock.patch.object(tpmusers, "origins", lambda: {"systemd": True}), \
                mock.patch.object(selfprotect, "ask_gate", lambda req, **kw: sent.append(req) or {"ok": True}), \
                mock.patch.dict(kcover._state, {}, clear=False):
            kcover._state.pop("tpm_origins", None)
            kcover._state.pop("sent", None)
            kcover._send_state(time.monotonic())
            self.assertEqual(sent[0].get("tpm_origins"), {"systemd": True})
            self.assertEqual(selfprotect._handover_origins(), {"tpm_origins": {"systemd": True}})

    def test_the_guardian_brings_what_it_last_worked_out(self):
        from arx.modules import kcover
        with mock.patch.object(kcover, "tpm_origins_known", lambda: {"systemd": True}):
            self.assertEqual(selfprotect._handover_origins(), {"tpm_origins": {"systemd": True}})
        with mock.patch.object(kcover, "tpm_origins_known", lambda: None):
            self.assertEqual(selfprotect._handover_origins(), {})

    def _handover(self, guardian, origins):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.lock, k.state_lock = __import__("threading").Lock(), __import__("threading").RLock()
        k.events, k.auth, k.accts = [], {}, {"accounts": {}}
        k.sec, k.totp_wait, k.sec_state = None, False, "waiting"
        told = []
        k._tell_origins = lambda o: told.append(o) or True
        k._relay_gap = k._merge_auth = lambda *a, **kw: None

        def establish(force=False):
            k.sec = mock.Mock(path=self.SET)
        k._establish_secrets = establish
        with mock.patch.object(selfprotect, "is_service", lambda pid: guardian), \
                mock.patch.object(selfprotect, "relay_sender", lambda pid, path: not guardian), \
                mock.patch.object(selfprotect, "recorded_set_ok", lambda path, rec: None), \
                mock.patch.object(selfprotect.Keeper, "_trusted_record", lambda self: {}), \
                mock.patch.object(selfprotect.Keeper, "_handover_proof", lambda self, req: None):
            k._dispatch("secrets_handover", {"path": self.SET, "tpm_origins": origins}, 9)
        return told

    def test_the_gate_takes_them_from_the_guardians_handover(self):
        self.assertEqual(self._handover(True, {"systemd": True}), [{"systemd": True}])

    def test_not_from_the_relay_nor_anything_but_a_dict(self):
        self.assertEqual(self._handover(False, {"systemd": True}), [])
        self.assertEqual(self._handover(True, ["systemd"]), [])


class ReadyOnceItHasItsSet(_Gate):
    """rev-gatepin15 (Q1): el gate no se da por listo (READY) mientras otro de Arx vivo le tiene que pasar su conjunto,
    ni con su estado sin comprobar tras recibirlo (con tope en gate.run_service)."""

    def _k(self, sec=None, state="waiting", recheck=None, handover=False):
        k = selfprotect.Keeper.__new__(selfprotect.Keeper)
        k.sec, k.sec_state, k._auth_recheck, k._auth_handover = sec, state, recheck, handover
        return k

    def test_waiting_for_a_set_someone_alive_holds(self):
        """pinroot (N3): alguien de Arx vivo y comprobado que se lo pasaría (el guardián o el relevo); otro vivo
        cualquiera en «who» no hace esperar."""
        with mock.patch.object(selfprotect, "_secret_sets_quiet", lambda: ["/s/arx-sec-1"]), \
                mock.patch.object(selfprotect, "_set_holder", lambda p: "arx"):
            self.assertTrue(self._k().ready_pending())
        with mock.patch.object(selfprotect, "_secret_sets_quiet", lambda: ["/s/arx-sec-1"]), \
                mock.patch.object(selfprotect, "_set_holder", lambda p: "other"):
            self.assertFalse(self._k().ready_pending(), "sin nadie de Arx vivo que se lo pase: no espera")
        self.assertFalse(self._k(state="off").ready_pending())

    def test_with_its_set_until_the_state_is_checked(self):
        s = mock.Mock()
        self.assertTrue(self._k(sec=s, state="kernel", recheck={"x": 1}, handover=True).ready_pending())
        self.assertFalse(self._k(sec=s, state="kernel", recheck={"x": 1}).ready_pending(), "el TPM, no el conjunto")
        self.assertFalse(self._k(sec=s, state="kernel").ready_pending())

    def test_alive_is_read_from_who(self):
        key = bpflsm.who_key(4100, bpflsm.ROLE_GUARD, 700)
        with mock.patch.object(bpflsm, "obj_get", lambda path, flags=0: 31), \
                mock.patch.object(bpflsm, "map_items", lambda fd, ks, vs, n: {key: b"\1\0\0\0"}), \
                mock.patch.object(selfprotect.os, "close", lambda fd: None):
            with mock.patch.object(selfprotect, "_stat", lambda pid: (1, 700) if pid == 4100 else None):
                self.assertTrue(selfprotect._set_held_alive("/s/arx-sec-1"))
            with mock.patch.object(selfprotect, "_stat", lambda pid: (1, 701) if pid == 4100 else None):
                self.assertFalse(selfprotect._set_held_alive("/s/arx-sec-1"), "otro con el mismo pid")

    def _run(self, pending_for, deadline=None, clock=None):
        """gate.run_service con dobles (los de tmpleak): un Keeper cuyo ready_pending dura `pending_for` preguntas; el
        bucle para a las 12 vueltas. Lo que pasó, en orden."""
        from arx.modules import gate
        from test_0112_tmpleak import _serve
        order, asked = [], [0]

        class K:
            def __init__(self, *a, **k):
                self.extra_fds = None

            def serve(self, *a, **k):
                return None

            start_follow = close = loose = serve

            def sync(self, *a, **k):
                order.append("sync")

            def poll(self, *a, **k):
                return []

            def accept_ok(self):
                return False

            def check_runs(self):
                return None

            def ready_pending(self):
                asked[0] += 1
                return asked[0] <= pending_for

        def loop_once(g):
            order.append("loop")
            if order.count("loop") >= 12:
                g.stop.set()
        patches = [mock.patch.object(selfprotect, "Keeper", K), mock.patch.object(gate, "READY_POLL_S", 0.0),
                   mock.patch.object(gate, "_sd_notify", lambda m: order.append(m))]
        if deadline is not None:
            patches.append(mock.patch.object(gate, "READY_HANDOVER_S", deadline))
        r = _serve(loop_once, writes=lambda *a, **k: None, status=lambda g: None, patches=patches)
        self.assertIsNone(r["err"])
        return [c for c in order if c == "READY=1"], order, r

    def test_while_it_waits_the_loop_answers(self):
        """rev-gatepin16 (R1): esperando su conjunto, el bucle da vueltas (contesta lo retenido) y el READY sale de
        dentro en cuanto lo tiene."""
        ready, order, _r = self._run(pending_for=4)
        self.assertEqual(ready, ["READY=1"])
        before = order[:order.index("READY=1")]
        self.assertGreaterEqual(before.count("loop"), 1, "el bucle contesta antes de estar listo")
        self.assertGreaterEqual(before.count("sync"), 2, "y mira lo del conjunto mientras")

    def test_with_nothing_to_wait_for_ready_goes_at_once(self):
        ready, order, _r = self._run(pending_for=0)
        self.assertEqual(ready, ["READY=1"])

    def test_it_does_not_wait_past_its_limit(self):
        ready, order, _r = self._run(pending_for=10 ** 6, deadline=0.0)
        self.assertEqual(ready, ["READY=1"], "vencido el plazo, listo igual")

    def test_the_wait_has_a_sane_limit(self):
        from arx.modules import gate
        self.assertGreater(gate.READY_HANDOVER_S, 0)
        self.assertLess(gate.READY_HANDOVER_S, 20, "con el arranque, por debajo de TimeoutStartSec")


class ItsOwnStateWhileItCannotWriteIt(_Gate):
    """Lab de swtpm: el gate que no puede sellar su estado aún (espera el conjunto) no da por cambiado por otro el
    fichero que leyó al arrancar; un cambio ajeno sí se dice, una vez."""

    def _tampered(self):
        return [e for e in self.k.events if e["action"] == "self_state_tampered" and e.get("file") == "gate-auth.json"]

    def test_what_it_read_is_not_a_foreign_write(self):
        self.start()
        self.k.close()
        with mock.patch.object(tpmseal, "state_seal", mock.Mock(side_effect=tpmseal.SealUnavailable("u2"))), \
                mock.patch("sys.stdout"):
            self.start()
            self.assertFalse(self.k._persist_auth())
            self.k.watch_auth_file()
            self.assertEqual(self._tampered(), [])
            path = config.state_dir() / accounts.GATE_STATE
            d = config.read_json(path, {})
            d["counters"] = {}
            config.write_json(path, d)
            self.k.watch_auth_file()
            self.k.watch_auth_file()
        self.assertEqual(len(self._tampered()), 1, "dicho una vez")


if __name__ == "__main__":
    import unittest
    unittest.main()
