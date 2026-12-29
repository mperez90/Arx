"""0.1.2 · pista «cuentas» · revisión, bloques 4 y 5: revocar lo confirma el gate (S6) y el gate atiende de uno en uno y la
CLI vuelve en silencio al disco (O5).
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import contextlib  # noqa: E402
import io  # noqa: E402
import shutil  # noqa: E402
import socket  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx import accounts  # noqa: E402
from arx.modules import selfprotect  # noqa: E402
from _cuentas_fake import KEY, LKEY, _Gate  # noqa: E402
import _fakeproc  # noqa: E402  (pids inventados: su /proc, simulado)


# ── bloque 4 ─────────────────────────────────────────────────────────────────
@_fakeproc.isolated
class S6_RevokingIsConfirmedByTheGate(_Gate):
    """La CLI decía «cuenta borrada» o «clave cambiada» aunque el gate no lo tomara: seguía aceptando lo de antes."""

    def setUp(self):
        super().setUp()
        self.start()
        p = mock.patch.object(accounts.time, "sleep", lambda s: None)     # los reintentos, sin esperar
        p.start()
        self.addCleanup(p.stop)

    def silence_announce(self):
        real = self.ask

        def ask(req, timeout=None, path=None):
            return None if req.get("op") == "wrote" else real(req, timeout, path)
        return mock.patch.object(selfprotect, "ask_gate", ask)

    def test_a_key_change_the_gate_did_not_take_is_an_error(self):
        self.assertEqual(self.login("mperez", KEY, "accounts", "account passwd"), "mperez")
        with self.silence_announce():
            ok, msg = accounts.passwd("mperez", "una clave nueva y bien larga")
        self.assertFalse(ok)
        self.assertIn("arx protect adopt", msg)

    def test_a_removal_the_gate_refused_is_an_error(self):
        self.assertEqual(self.login("mperez", KEY, "accounts", "account remove"), "mperez")
        real = self.ask

        def ask(req, timeout=None, path=None):
            if req.get("op") == "wrote":
                return {"ok": True, "adopted": False, "refused": list(req.get("targets") or [])}
            return real(req, timeout, path)
        with mock.patch.object(selfprotect, "ask_gate", ask):
            ok, msg = accounts.remove("mperez", "luis")
        self.assertFalse(ok)

    def test_and_when_it_takes_it_all_is_well(self):
        self.assertEqual(self.login("mperez", KEY, "accounts", "account remove"), "mperez")
        self.assertTrue(accounts.remove("mperez", "luis")[0])
        self.assertIsNone(self.login("luis", LKEY))

    def test_key_remove_and_recover_too(self):
        from _cuentas_fake import TestKey
        self.assertEqual(self.login("mperez", KEY, "accounts", "account key"), "mperez")
        k = TestKey("portatil")
        self.assertTrue(accounts.key_add("mperez", k.line)[0])
        kid = accounts.keys_of(accounts.load()["accounts"]["mperez"])[0]["id"]
        with self.silence_announce():
            self.assertFalse(accounts.key_remove("mperez", kid)[0])
            try:   # C1: sobre lo que el gate no tomó, la orden ni siquiera escribe
                ok = accounts.recover("mperez", " ".join(self.seed), "otra clave bien larga")[0]
            except accounts.BaseRefused:
                ok = False
        self.assertFalse(ok)


# ── bloque 5 ─────────────────────────────────────────────────────────────────
@_fakeproc.isolated
class O5_TheGateServesSeveralAtOnce(_Gate):
    def test_a_slow_check_does_not_hold_the_others(self):
        self.start()
        real = accounts.verify_pw
        entered, release = threading.Event(), threading.Event()

        def slow(pw, stored):
            entered.set()
            release.wait(30)
            return real(pw, stored)
        done = {}

        def login():
            done["r"] = self.ask({"op": "authorize", "account": "mperez", "key": KEY, "code": "000000",
                                  "perm": "decide"})
        with mock.patch.object(accounts, "verify_pw", slow):
            t = threading.Thread(target=login, daemon=True)
            t.start()
            try:
                self.assertTrue(entered.wait(30), "la entrada no llegó a la comprobación")
                st = self.ask({"op": "status"})
                # el orden y no el reloj: el estado ya contestó y la comprobación sigue a medias
                self.assertNotIn("r", done, "el estado no espera a scrypt")
                self.assertFalse(release.is_set())
            finally:
                release.set()
                t.join(30)
        self.assertTrue(st["ok"])
        self.assertIn("r", done)

    def test_the_real_socket_answers_many_clients(self):
        tmp = tempfile.mkdtemp(prefix="arx-g-", dir="/tmp")
        self.addCleanup(shutil.rmtree, tmp, True)
        sock = os.path.join(tmp, "gate.sock")
        k = selfprotect.Keeper({})
        with mock.patch.object(selfprotect, "SOCK_DIR", tmp), mock.patch.object(selfprotect, "SOCK", sock):
            self.assertTrue(k.serve())
        self.addCleanup(k.close)
        results = []

        def client():
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.settimeout(10)
                s.connect(sock)
                s.sendall(b'{"op": "status"}\n')
                results.append(s.recv(65536).startswith(b"{"))
        threads = [threading.Thread(target=client) for _ in range(30)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(15)
        self.assertEqual(results.count(True), 30)


class O5_TheTerminalDoesNotFallBackToTheDisk(_Gate):
    def test_a_silent_gate_that_ruled_refuses_with_a_clear_message(self):
        self.start()
        self.assertEqual(self.login("mperez", KEY), "mperez")
        accounts._forget_gate()                       # otra orden, otro proceso
        self.k = None                                 # el gate no contesta
        out = io.StringIO()
        with contextlib.redirect_stdout(out), mock.patch.object(accounts.time, "sleep", lambda s: None), \
                mock.patch.object(accounts, "_gate_unit_state", lambda: ("loaded", "inactive")):
            who = accounts.authorize("decide", "unblock", ask=lambda p: "mperez" if "cuenta" in p.lower() else "1",
                                     ask_secret=lambda p: KEY)
        self.assertIsNone(who, "no se comprueba contra accounts.json en silencio")
        self.assertIn("systemctl start arx-gate", out.getvalue())

    def test_with_no_gate_ever_it_is_the_disk_as_before(self):
        self.assertEqual(self.login("mperez", KEY), "mperez")


class O5_TheVerifierKeepsRunningWithAccounts(unittest.TestCase):
    def test_with_accounts_the_gate_never_just_exits(self):
        from arx.modules import gate
        with mock.patch.object(accounts, "exist", lambda: True):
            self.assertTrue(gate.keeps_verifier())
        with mock.patch.object(accounts, "exist", lambda: False), mock.patch.object(accounts, "governs_mark",
                                                                                     lambda: False):
            self.assertFalse(gate.keeps_verifier())


if __name__ == "__main__":
    unittest.main()
