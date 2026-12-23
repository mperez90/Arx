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

    def set_files(self, files):
        self.calls.append(set(files))
        self.files = {(int(f[0]), int(f[1]), int(f[2]) if len(f) > 2 else 0) for f in files}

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

        def load(path=None, strict=False, key=None, open_key=True):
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
        def load(path=None, strict=False, key=None, open_key=True):
            raise selfprotect.TotpSealed("no key")
        with mock.patch.object(selfprotect, "totp_data_key", lambda create=False: None), \
                mock.patch.object(selfprotect, "_auth_denied", lambda: False), \
                mock.patch.object(selfprotect, "load_totp", load):
            self.start()
        self.assertEqual(self.k.totp_wait_why, "sealed")


class TheOriginsWhileTheSetComes(_Gate):
    """Lab de swtpm: needrestart reinicia el gate a mitad de una actualización de systemd y el gate nuevo aún no puede
    comprobar su estado (espera el conjunto). Lo que el guardián dijo del origen de los paquetes del TPM, de ese estado,
    a prueba: un servicio que arranca entonces abre el TPM. Si el estado no resulta bueno (o el conjunto no llega), fuera
    lo que el guardián no haya vuelto a decir."""
    REC = {"pkgs": {"systemd": True, "tpm2-abrmd": True},
           "marks": {"systemd": ["systemd", 1, 2, 3], "tpm2-abrmd": ["tpm2-abrmd", 4, 5, 6]}}

    def setUp(self):
        super().setUp()
        saved = {k: (dict(v) if isinstance(v, dict) else v) for k, v in provenance._told.items()}
        self.addCleanup(lambda: provenance._told.update(saved))
        self._forget()
        marks = {k: list(v) for k, v in self.REC["marks"].items()}
        p = mock.patch.object(provenance, "_pkg_mark", lambda pkg: marks.get(pkg))
        p.start()
        self.addCleanup(p.stop)

    @staticmethod
    def _forget():
        provenance._told.update({"at": None, "pkgs": {}, "marks": {}})

    def _restart(self, denied=True):
        self.start()
        self.k.auth["tpm_origins"] = self.REC
        self.assertTrue(self.k._persist_auth())
        self.k.close()
        self._forget()                                          # otro proceso: aún no le ha dicho nada el guardián
        with mock.patch.object(tpmseal, "state_open", lambda name, d: ("unavailable", dict(d))), \
                mock.patch.object(selfprotect, "_auth_denied", lambda: denied):
            self.start()
        self.k._restore_origins()

    def _judge(self, verdict, late=False):
        self.k._auth_recheck_at = 0.0
        if late:
            self.k._auth_handover_at = time.monotonic() - selfprotect.AUTH_HANDOVER_S - 1
        with mock.patch.object(tpmseal, "state_open", lambda name, d: (verdict, dict(d))):
            self.k._recheck_auth(now=time.time() + 3600)

    def test_meanwhile_it_uses_them(self):
        self._restart()
        self.assertEqual(provenance._told["pkgs"], self.REC["pkgs"])
        self.assertEqual(self.k._origins_unchecked, set(self.REC["pkgs"]))

    def test_a_good_state_keeps_them_and_lists_again_at_once(self):
        self._restart()
        self.k._tpm_exes_at = time.time()
        self._judge("ok")
        self.assertEqual(provenance._told["pkgs"], self.REC["pkgs"])
        self.assertEqual(self.k._origins_unchecked, set())
        self.assertEqual(self.k._tpm_exes_at, 0.0)

    def test_a_bad_state_takes_back_what_the_guardian_did_not_say_again(self):
        for verdict in ("forged", "rolled_back", "key_lost"):
            with self.subTest(verdict=verdict):
                self._restart()
                self.k._tell_origins({"systemd": True})              # el guardián, otra vez: ya no es a prueba
                self.k._tpm_exes_at = time.time()
                self._judge(verdict)
                self.assertEqual(provenance._told["pkgs"], {"systemd": True})
                self.assertEqual(self.k.auth["tpm_origins"]["pkgs"], {"systemd": True})
                self.assertEqual(self.k._tpm_exes_at, 0.0)
                self.k.close()

    def test_a_bad_state_with_nothing_said_again_leaves_nothing(self):
        self._restart()
        self._judge("forged")
        self.assertIsNone(provenance._told["at"])
        self.assertEqual(provenance._told["pkgs"], {})
        self.assertNotIn("tpm_origins", self.k.auth)

    def test_if_the_set_never_comes_they_go(self):
        self._restart()
        self._judge("unavailable", late=True)
        self.assertEqual(provenance._told["pkgs"], {})
        self.assertNotIn("tpm_origins", self.k.auth)

    def test_a_tpm_that_does_not_answer_takes_nothing(self):
        """A1 (el TPM no contesta, no es el conjunto): como antes, nada de un estado sin comprobar."""
        self._restart(denied=False)
        self.assertIsNone(provenance._told["at"])
        self.assertNotIn("tpm_origins", self.k.auth)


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
