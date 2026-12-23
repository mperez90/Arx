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

from arx import tpmseal  # noqa: E402
from arx.modules import bpflsm, selfprotect  # noqa: E402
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


if __name__ == "__main__":
    import unittest
    unittest.main()
