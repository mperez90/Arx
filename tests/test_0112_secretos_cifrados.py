"""0.1.2 · con TPM en la máquina, los secretos de los códigos nunca se escriben en claro.

Si la llave de datos no se puede sellar ahora (el TPM no contesta, o el núcleo niega tpm-auth.key porque lo guarda un
conjunto que se quedó), el fichero no se escribe y se dice; la llave se vuelve a pedir con espera creciente y, en cuanto
queda, el fichero se escribe cifrado encima del de antes. El TPM ocupado y el valor de autorización negado se dicen
distinto, y una situación conocida del TPM no cuenta como error inesperado.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import json  # noqa: E402
import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import threading  # noqa: E402
import unittest  # noqa: E402
from pathlib import Path  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import tpmseal  # noqa: E402
from arx.modules import selfprotect, vitals  # noqa: E402


class _Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def keeper():
    k = selfprotect.Keeper.__new__(selfprotect.Keeper)
    k.lock = threading.Lock()
    k.events, k.sec, k._totp_key = [], None, None
    k.auth, k._auth_recheck = {}, None
    return k


class NeverInTheClearWithATPM(unittest.TestCase):
    def test_without_the_key_the_file_is_not_written_and_it_is_said_once(self):
        k = keeper()
        with mock.patch.object(selfprotect, "_tpm_present", lambda: True), \
                mock.patch.dict(selfprotect._totp_key_unanswered, {"why": "denied"}):
            with self.assertRaises(selfprotect.TotpKeyPending):
                k._totp_doc({"ana": "JBSWY3DPEHPK3PXP"})
            with self.assertRaises(selfprotect.TotpKeyPending):
                k._totp_doc({"ana": "JBSWY3DPEHPK3PXP"})
        self.assertEqual([(e["action"], e["why"]) for e in k.events], [("self_totp_key_pending", "denied")])
        got = selfprotect.findings([dict(k.events[0], at=1.0)])
        self.assertEqual(got[0]["sev"], "high")
        self.assertIn("conjunto que se quedó", got[0]["detail"])
        self.assertIn("nunca se escriben sin cifrar", got[0]["detail"])

    def test_without_a_tpm_it_is_as_before(self):
        k = keeper()
        with mock.patch.object(selfprotect, "_tpm_present", lambda: False):
            self.assertEqual(k._totp_doc({"ana": "X"}), {"v": 1, "secrets": {"ana": "X"}})

    def test_with_the_key_it_is_encrypted(self):
        k = keeper()
        k._totp_key = bytes(32)
        with mock.patch.object(selfprotect, "_tpm_present", lambda: True):
            doc = k._totp_doc({"ana": "JBSWY3DPEHPK3PXP"})
        self.assertEqual(doc["v"], 2)
        self.assertNotIn("JBSWY3DPEHPK3PXP", json.dumps(doc))

    def test_write_leaves_nothing_on_disk(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        k = keeper()
        k._persist_auth = lambda now=False: True
        k._prints_kept = lambda held: {}
        with mock.patch.object(selfprotect, "_tpm_present", lambda: True), \
                mock.patch.object(selfprotect, "_totp_path", lambda: Path(tmp) / selfprotect.TOTP_FILE):
            self.assertFalse(k._write_totp({"ana": "JBSWY3DPEHPK3PXP"}))
        self.assertEqual(os.listdir(tmp), [], "ni el fichero ni su temporal")


class TheKeyIsAskedForAgain(unittest.TestCase):
    def setUp(self):
        self.clock = _Clock()
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def again(self, k, answers, present=True):
        asked = []

        def data_key(create=False):
            asked.append(create)
            return answers.pop(0) if answers else None
        with mock.patch.object(selfprotect, "_tpm_present", lambda: present), \
                mock.patch.object(selfprotect, "totp_data_key", data_key), \
                mock.patch.object(selfprotect, "_totp_key_path", lambda: Path(self.tmp) / "gate-totp.key"), \
                mock.patch.object(selfprotect.time, "monotonic", self.clock), \
                mock.patch("builtins.print"):
            k._totp_key_again()
        return asked

    def test_each_time_later_and_up_to_a_cap(self):
        k = keeper()
        self.assertEqual(self.again(k, []), [True], "sin fichero de la llave: se crea")
        self.clock.t += selfprotect.TOTP_KEY_RETRY_S - 0.5
        self.assertEqual(self.again(k, []), [])
        self.clock.t += 1
        self.assertEqual(self.again(k, []), [True])
        self.clock.t += selfprotect.TOTP_KEY_RETRY_S + 0.5
        self.assertEqual(self.again(k, []), [], "la segunda espera es el doble")
        for _ in range(12):
            self.clock.t += selfprotect.TOTP_KEY_RETRY_MAX_S + 1
            self.again(k, [])
        self.assertEqual(k._totp_key_wait, selfprotect.TOTP_KEY_RETRY_MAX_S)

    def test_once_sealed_the_file_is_written_again_encrypted(self):
        k = keeper()
        k._totp_sig, k._key_pending_told = "antes", True
        self.again(k, [bytes(32)])
        self.assertEqual(k._totp_key, bytes(32))
        self.assertIsNone(k._totp_sig, "se vuelve a escribir, cifrado, encima del de antes")
        self.assertEqual([e["action"] for e in k.events], ["self_totp_key_sealed"])
        self.assertEqual(self.again(k, [bytes(32)]), [], "con llave, nada más que pedir")

    def test_with_a_key_file_it_is_opened_not_made(self):
        (Path(self.tmp) / "gate-totp.key").write_bytes(b"x")
        self.assertEqual(self.again(keeper(), []), [False])

    def test_without_a_tpm_nothing_is_asked(self):
        self.assertEqual(self.again(keeper(), [], present=False), [])

    def test_the_same_path_without_a_set_left_behind(self):
        """El TPM ocupado justo en el alta: sin llave al arrancar, nada en claro; en cuanto sella, cifrado."""
        tmp = self.tmp
        k = keeper()
        k._persist_auth = lambda now=False: True
        k._prints_kept = lambda held: {}
        held = {"ana": "JBSWY3DPEHPK3PXP"}
        path = Path(tmp) / selfprotect.TOTP_FILE
        with mock.patch.object(selfprotect, "_tpm_present", lambda: True), \
                mock.patch.object(selfprotect, "_totp_path", lambda: path):
            self.assertFalse(k._write_totp(held))
            self.assertFalse(path.exists())
            self.again(k, [bytes(32)])
            self.assertTrue(k._write_totp(held))
        doc = json.loads(path.read_text())
        self.assertEqual(doc["v"], 2)
        self.assertNotIn("JBSWY3DPEHPK3PXP", path.read_text())


class WhyThereIsNoKey(unittest.TestCase):
    def test_denied_by_the_kernel_is_not_the_tpm_being_busy(self):
        self.assertEqual(selfprotect._key_why(tpmseal, tpmseal.SealDenied("x")), "denied")
        self.assertEqual(selfprotect._key_why(tpmseal, tpmseal.SealUnavailable("x")), "busy")
        self.assertEqual(selfprotect._key_why(tpmseal, tpmseal.SealGone("x")), "gone")

    def test_the_authorization_value_denied_is_said_as_such(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        p = Path(tmp) / tpmseal.AUTH_FILE
        p.write_bytes(bytes(32))
        real_open = open

        def denied(path, *a, **kw):
            if str(path) == str(p):
                raise PermissionError(1, "Operation not permitted")
            return real_open(path, *a, **kw)
        with mock.patch.object(tpmseal, "auth_path", lambda: p), mock.patch("builtins.open", denied):
            with self.assertRaises(tpmseal.SealDenied):
                tpmseal._auth_value(create=False)
        with mock.patch.object(tpmseal, "auth_path", lambda: p), \
                mock.patch("builtins.open", mock.Mock(side_effect=OSError(5, "EIO"))):
            with self.assertRaises(tpmseal.SealUnavailable) as got:
                tpmseal._auth_value(create=False)
            self.assertNotIsInstance(got.exception, tpmseal.SealDenied)

    def test_a_denied_value_does_not_mark_the_tpm_busy(self):
        busy = dict(tpmseal._busy)
        self.addCleanup(tpmseal._busy.update, busy)
        tpmseal._busy["until"] = 0.0
        with mock.patch.object(tpmseal, "available", lambda: True), \
                mock.patch.object(tpmseal, "_seal_tpm", mock.Mock(side_effect=tpmseal.SealDenied("kept"))):
            with self.assertRaises(tpmseal.SealDenied):
                tpmseal.seal("arx-gate-totp", b"k")
        self.assertFalse(tpmseal._busy_now())
        with mock.patch.object(tpmseal, "available", lambda: True), \
                mock.patch.object(tpmseal, "_seal_tpm", mock.Mock(side_effect=OSError(16, "EBUSY"))):
            with self.assertRaises(tpmseal.SealUnavailable):
                tpmseal.seal("arx-gate-totp", b"k")
        self.assertTrue(tpmseal._busy_now(), "control: el TPM que no contesta, sí")

    def test_a_known_tpm_situation_is_not_an_unexpected_error(self):
        before = dict(vitals._silenced)
        self.addCleanup(lambda: (vitals._silenced.clear(), vitals._silenced.update(before)))
        vitals._silenced.clear()
        vitals.swallowed("x.seal", tpmseal.SealUnavailable("busy"))
        vitals.swallowed("x.seal", tpmseal.SealDenied("kept"))
        self.assertEqual(vitals.silenced_status()["total"], 0)
        vitals.swallowed("x.code", KeyError("k"))
        self.assertEqual(vitals.silenced_status()["total"], 1, "control: un error del código, sí")


class TheStrictestIsSaidWithTheWayOut(unittest.TestCase):
    def test_the_note_has_the_commands(self):
        note = selfprotect.strict_note()
        self.assertIn("sudo arx account key add", note)
        self.assertIn("sudo arx protect adopt", note)

    def test_the_exit_with_the_12_words_says_it(self):
        e = {"at": 1.0, "action": "self_totp_abandoned", "account": "ana", "lost": [], "strict": True}
        got = selfprotect.findings([e])[0]
        self.assertIn("sudo arx protect adopt", got["why"])
        e.pop("strict")
        self.assertNotIn("sudo arx protect adopt", selfprotect.findings([e])[0]["why"])

    def test_the_command_line_says_it_after_recovering(self):
        from arx import accounts_cli
        with mock.patch.object(selfprotect, "ask_gate", lambda req, **kw: {"config_unvouched": True}), \
                mock.patch("builtins.print") as out:
            accounts_cli._say_strict()
        self.assertIn("sudo arx protect adopt", out.call_args[0][0])
        with mock.patch.object(selfprotect, "ask_gate", lambda req, **kw: {"config_unvouched": False}), \
                mock.patch("builtins.print") as out:
            accounts_cli._say_strict()
        out.assert_not_called()


if __name__ == "__main__":
    unittest.main()
