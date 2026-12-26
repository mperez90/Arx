"""0.1.2 · pista «cuentas» · revisión, bloques 9 y 10: arx remote (O1) y varios (O2, O3, O4, O6, O7, O14, O16, C6,
S13, accounts.require_key).
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import base64  # noqa: E402
import contextlib  # noqa: E402
import errno  # noqa: E402
import io  # noqa: E402
import ipaddress  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx import accounts, config, sshsig, totp  # noqa: E402
from arx.modules import pause, remote, selfprotect  # noqa: E402
from _cuentas_fake import _Accounts as _Local  # noqa: E402
from _cuentas_fake import code_for  # noqa: E402
from _cuentas_fake import KEY, _Gate  # noqa: E402
from _cuentas_fake import TestKey  # noqa: E402

T0 = 1_800_000_000.0


class O1_RemoteDevicesAreNotDisabledByFailuresOfAnAccount(_Local):
    def test_three_failed_authentications_leave_the_device_on(self):
        self.superadmin()
        dev = {"name": "portatil", "account": "mperez", "trusted": True}
        recorded = []
        with mock.patch.object(remote, "_record", lambda *a, **k: recorded.append(a)), \
                mock.patch.object(remote, "_notify", lambda *a, **k: None), \
                mock.patch.object(remote, "_wrong_word", side_effect=AssertionError("no debe desactivar el equipo")), \
                mock.patch.object(remote, "_run_cli", lambda argv, word: 0):
            for _ in range(4):
                stdin = io.StringIO("000000\nno es la clave\n")
                self.assertEqual(remote.handle(["unblock", "203.0.113.9"], dev, "0a1b2c3d", "10.0.0.5", {},
                                               nets=[ipaddress.ip_network("10.0.0.0/8")], stdin=stdin), 2)


class O2_AdoptingAccountsWrittenByHand(_Gate):
    def test_protect_adopt_takes_an_account_with_the_accounts_pass(self):
        self.start()
        self.by_hand(lambda d: d["accounts"].__setitem__("manual", {**d["accounts"]["luis"], "name": "manual"}))
        sec = config.load_secrets()
        sec["accounts_totp"]["manual"] = totp.new_secret()
        config.save_secrets(sec)
        out = io.StringIO()

        def ask(prompt):
            low = prompt.lower()
            return "mperez" if "cuenta" in low else self.code("mperez") if "código" in low else "s"
        with contextlib.redirect_stdout(out), mock.patch.object(config, "read_word", lambda p: KEY), \
                mock.patch.object(accounts, "_input", ask), mock.patch("arx.modules.response.record", lambda e: None):
            rc = selfprotect.adopt_cmd(ask=ask)
        self.assertEqual(rc, 0, out.getvalue())
        self.assertIn("manual", self.k.accts["accounts"])


class O3_TheRehashIsOptional(_Gate):
    def test_a_full_disk_does_not_stop_the_login(self):
        self.start()
        accounts.SCRYPT_N = 2 ** 11
        real = config.write_json

        def full(path, data):
            if str(path).endswith("accounts.json"):
                raise OSError(errno.ENOSPC, "No space left on device")
            return real(path, data)
        with mock.patch.object(config, "write_json", full):
            self.assertEqual(self.login("mperez", KEY), "mperez")


class O4_AGateThatGoesSilentKeepsWhatItAlreadySaw(_Gate):
    def setUp(self):
        super().setUp()
        self.start()
        self.records = []
        for p in (mock.patch.object(pause, "_record", lambda kind, sev, detail, **e: self.records.append(detail)),
                  mock.patch.object(pause, "_notify", lambda text: None)):
            p.start()
            self.addCleanup(p.stop)

    def test_a_pause_started_with_an_account_lasts_while_the_gate_is_down(self):
        self.assertEqual(self.login("mperez", KEY, "maintain", "pause"), "mperez")
        t = time.time()
        self.assertTrue(pause.start(1800, "mantenimiento", "mperez", t)[0])
        self.assertIsNotNone(pause.active(t + 5))
        self.k = None
        self.assertIsNotNone(pause.active(t + 10), "lo que el gate ya dio por bueno sigue valiendo")

    def test_one_it_has_not_seen_is_ignored_and_the_message_says_why(self):
        self.assertTrue(accounts.gate_rules())
        self.k = None
        t = time.time()
        config.write_json(pause._path(), {"at": t, "until": t + 3600, "by": "mperez", "reason": "x"})
        self.assertIsNone(pause.active(t))
        self.assertIsNone(pause.active(t + accounts.UNATTESTED_ALARM_S + 1))
        self.assertTrue(any("arx-gate" in r for r in self.records), self.records)


class O6_O7_TheMessagesSayWhatHappened(_Local):
    def test_a_full_disk_is_said(self):
        secret, _ = self.superadmin()

        def no_space(*_a, **_k):
            raise OSError(errno.ENOSPC, "No space left on device")
        self.addCleanup(config.forget_failures)   # lo apuntado aquí no pasa a la prueba siguiente
        with mock.patch.object(config.os, "replace", no_space):
            config._last_written.clear()
            why = accounts.authenticate("mperez", KEY, code_for(secret, T0), now=T0)
        config._last_written.clear()
        self.assertIn("disco", why)

    def test_a_used_code_is_said_and_starts_no_wait(self):
        secret, _ = self.superadmin()
        code = code_for(secret, T0)
        self.assertIsNone(accounts.authenticate("mperez", KEY, code, now=T0))
        for i in range(6):
            self.assertIn("ya se usó", accounts.authenticate("mperez", KEY, code, now=T0 + i))
        self.assertIsNone(accounts.authenticate("mperez", KEY, code_for(secret, T0 + 30), now=T0 + 30))

    def test_the_wait_says_the_way_out(self):
        secret, _ = self.superadmin()
        for i in range(5):
            accounts.check_code("mperez", "000000", T0 + i, channel="telegram")
        self.assertIn("arx remote", accounts.check_code("mperez", code_for(secret, T0 + 6), T0 + 6, channel="telegram"))


class C6_ReservedMustBeEmpty(unittest.TestCase):
    def test_a_signature_over_a_non_empty_reserved_is_refused(self):
        key = TestKey("portatil")
        msg = b"arx test"
        data = sshsig.MAGIC + sshsig._string(b"arx") + sshsig._string(b"tag=1") + sshsig._string(b"sha512") + \
            sshsig._string(__import__("hashlib").sha512(msg).digest())
        from arx import ed25519
        sig_blob = sshsig._string(b"ssh-ed25519") + sshsig._string(ed25519.sign(key.secret, data))
        full = (sshsig.MAGIC + struct.pack(">I", 1) + sshsig._string(key.blob) + sshsig._string(b"arx")
                + sshsig._string(b"tag=1") + sshsig._string(b"sha512") + sshsig._string(sig_blob))
        armored = "\n".join([sshsig.BEGIN, base64.b64encode(full).decode(), sshsig.END])
        self.assertEqual(sshsig.verify(armored, msg, key.line.split()[1])[:2], (False, "reserved"))


class S13_AClonedHardwareKeyAtTheTerminal(_Local):
    def test_a_counter_that_does_not_advance_is_refused(self):
        self.superadmin()
        hw = TestKey("fido", hardware=True)
        self.assertTrue(accounts.key_add("mperez", hw.line)[0])
        c1 = accounts.challenge("mperez", "maintain", "protect unlock", T0)
        self.assertIsNone(accounts.authenticate("mperez", KEY, None, now=T0, sig=hw.sign(c1["text"]), challenge=c1,
                                                perm="maintain"))
        hw.counter -= 1                                            # la copia va por detrás
        c2 = accounts.challenge("mperez", "maintain", "protect unlock", T0 + 1)
        self.assertIsNotNone(accounts.authenticate("mperez", KEY, None, now=T0 + 1, sig=hw.sign(c2["text"]),
                                                   challenge=c2, perm="maintain"))


class D_RequireKey(_Local):
    def test_set_by_hand_it_hardens_and_says_what_is_missing(self):
        secret, _ = self.superadmin()
        config.save_config({**config.load_config_disk(), "accounts": {"require_key": True}})
        problem, _ = accounts.second_factor("mperez", accounts.load()["accounts"]["mperez"], KEY, "maintain", "pause",
                                            ask=lambda p: code_for(secret, T0))
        self.assertIn("require_key", problem)
        self.assertIn("require_key", accounts.key_warning())
        self.assertTrue(accounts.key_add("mperez", TestKey("una").line)[0])
        self.assertIn("una sola llave", accounts.key_warning())

    def test_it_is_a_value_that_only_hardens(self):
        from arx.modules import config_cli
        spec = config_cli._schema()["accounts.require_key"]
        self.assertEqual(spec["harden"], [True])


class O16_NobodyNotNone(_Local):
    def test_the_account_list_says_nobody(self):
        self.superadmin()
        out = io.StringIO()
        from arx import accounts_cli
        with contextlib.redirect_stdout(out):
            accounts_cli.run(mock.Mock(account_cmd="list"))
        self.assertNotIn("None", out.getvalue())


class DecisionA_TheChangeIsExplainedOnUpgrade(_Local):
    """Decisión a): aflojar desde un canal = pedir + confirmar, explicado en setup Y al actualizar (una vez, por los
    canales, si hay cuentas y un canal que manda órdenes)."""

    def notice(self, cfg):
        from arx.modules import confirm
        sent = []
        with mock.patch("arx.notify.send", lambda text, cfg=None, **k: sent.append(text) or {"telegram": "ok"}), \
                mock.patch("arx.notify.channels", lambda cfg=None: ["telegram"]):
            out = confirm.upgrade_notice(cfg)
        return out, sent

    def test_once_with_accounts_and_an_interactive_channel(self):
        self.superadmin()
        cfg = {"notify": {"telegram_interactive": True}}
        out, sent = self.notice(cfg)
        self.assertIsNotNone(out)
        self.assertEqual(len(sent), 1)
        self.assertIn("arx confirm", sent[0])
        self.assertIn("channels.loosen code", sent[0])
        self.assertEqual(self.notice(cfg), (None, []))          # una vez

    def test_not_without_accounts_nor_without_a_channel_that_gives_orders(self):
        self.assertEqual(self.notice({"notify": {"telegram_interactive": True}}), (None, []))
        self.superadmin()
        self.assertEqual(self.notice({"notify": {}}), (None, []))

    def test_not_if_the_owner_chose_code(self):
        self.superadmin()
        from arx.modules import confirm
        with mock.patch.object(accounts, "attested", lambda what: True):
            self.assertEqual(self.notice({"notify": {"telegram_interactive": True}, "channels": {"loosen": "code"}}),
                             (None, []))
        self.assertTrue(confirm.TTL_S)

    def test_setup_explaining_it_counts_as_told(self):
        self.superadmin()
        from arx.modules import confirm
        confirm.mark_told()
        self.assertEqual(self.notice({"notify": {"telegram_interactive": True}}), (None, []))

    def test_it_is_tried_again_if_no_channel_took_it(self):
        """Verificación: se daba por enviado aunque el envío fallara."""
        self.superadmin()
        from arx.modules import confirm
        cfg = {"notify": {"telegram_interactive": True}}
        with mock.patch("arx.notify.send", lambda text, cfg=None, **k: {"telegram": "error: 502"}), \
                mock.patch("arx.notify.channels", lambda cfg=None: ["telegram"]):
            self.assertIsNone(confirm.upgrade_notice(cfg))
        out, sent = self.notice(cfg)
        self.assertIsNotNone(out)
        self.assertEqual(len(sent), 1)

    def test_the_guard_asks_for_it_on_every_sweep(self):
        import inspect

        from arx.modules import guard
        self.assertIn("confirm.upgrade_notice", inspect.getsource(guard.run))


if __name__ == "__main__":
    unittest.main()
