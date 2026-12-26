"""With accounts: a setting is only given as changed when the gate took it (or will take it when it is back), and Arx can be
removed with an account also after its service was removed by hand."""
import contextlib
import io
import os
import sys
import tempfile
import unittest
from unittest import mock

os.environ["ARX_LANG"] = "es"
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

from arx import accounts, config  # noqa: E402
from arx.modules import config_cli, confirm, gate, selfprotect, service, telegram  # noqa: E402
from _cuentas_fake import KEY, _Accounts, _Gate  # noqa: E402


def setUpModule():
    tmp = tempfile.TemporaryDirectory()
    unittest.addModuleCleanup(tmp.cleanup)
    env = mock.patch.dict(os.environ, ARX_CONFIG_DIR=tmp.name, ARX_STATE_DIR=tmp.name)
    env.start()
    unittest.addModuleCleanup(env.stop)


class ASettingAndItsGate(_Gate):
    def change(self, key, value):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            ok, msg = config_cli.change(key, value, word_ok=lambda: True)
        return ok, msg, err.getvalue()

    @contextlib.contextmanager
    def silent(self):
        """The gate answered until the change was written, and then it stopped."""
        with mock.patch.object(accounts, "_ask_gate", lambda *a, **k: None), \
                mock.patch.object(accounts, "announce", lambda *a, **k: None), \
                mock.patch.object(accounts, "last_announced", lambda *a, **k: None), \
                mock.patch.object(accounts, "gate_fix", lambda: "sudo systemctl restart arx-gate"):
            yield

    def test_without_an_answer_what_loosens_is_not_left_written(self):
        self.start()
        accounts._see_gate()
        before = config.load_config_disk()
        with self.silent():
            ok, msg, _err = self.change("flood.enabled", "false")
        self.assertFalse(ok)
        self.assertIn("dejó de contestar", msg)
        self.assertIn("systemctl restart arx-gate", msg)
        self.assertEqual(config.load_config_disk(), before)

    def test_without_an_answer_what_hardens_stays_and_the_gate_takes_it_when_it_is_back(self):
        self.start()
        self.assertEqual(self.login("mperez", KEY, "configure", "config set flood.enabled"), "mperez")
        self.assertTrue(self.change("flood.enabled", "false")[0])
        cur = config.load_config_disk()
        with self.silent():
            ok, _msg, err = self.change("flood.enabled", "true")
        self.assertTrue(ok)
        self.assertIn("no contesta", err)
        self.assertEqual(selfprotect.config_suspicious(cur, config.load_config_disk()), [])

    def test_a_refusal_is_said_and_undone(self):
        self.start()
        accounts._see_gate()
        before = config.load_config_disk()
        with mock.patch.object(accounts, "announce", lambda *a, **k: {"ok": False, "why": "no-signer"}), \
                mock.patch.object(accounts, "last_announced", lambda *a, **k: {"ok": False, "why": "no-signer"}):
            ok, msg, _err = self.change("flood.enabled", "false")
        self.assertEqual((ok, "no-signer" in msg), (False, True))
        self.assertEqual(config.load_config_disk(), before)

    def test_several_changes_that_harden_in_the_same_process(self):
        """Arx's shell runs every command in one process: what hardens needs nobody's pass, the first time or the next."""
        self.start()
        cur = config.load_config_disk()
        with accounts.unannounced():
            config.save_config({**cur, "flood": {"enabled": False}, "autonomy": {"mode": "ask"}, "observe_only": True})
        for key, value in (("flood.enabled", "true"), ("observe_only", "false"), ("network.share_samples", "off")):
            ok, msg, _err = self.change(key, value)
            self.assertTrue(ok, (key, msg))

    def test_when_it_cannot_be_put_back_it_is_said(self):
        self.start()
        accounts._see_gate()
        real, saves = config.save_config, []

        def save(cfg):
            saves.append(cfg)
            if len(saves) > 1:
                raise config.LockTimeout("ocupado")
            real(cfg)
        with mock.patch.object(accounts, "announce", lambda *a, **k: {"ok": False, "why": "no-signer"}), \
                mock.patch.object(accounts, "last_announced", lambda *a, **k: {"ok": False, "why": "no-signer"}), \
                mock.patch.object(config, "save_config", save):
            ok, msg, _err = self.change("flood.enabled", "false")
        self.assertEqual((ok, "ocupado" in msg, len(saves)), (False, True, 2))

    def test_what_another_wrote_right_after_is_not_overwritten(self):
        self.start()
        accounts._see_gate()
        cur = config.load_config_disk()
        new = {**cur, "flood": {"enabled": False}}
        config.save_config({**cur, "lang": "es"})                      # lo de otro
        there = config.load_config_disk()
        with mock.patch.object(accounts, "last_announced", lambda *a, **k: {"ok": False, "why": "stale"}):
            self.assertFalse(config_cli._taken(cur, new)[0])
        self.assertEqual(config.load_config_disk(), there)


class TheModeAndItsGate(_Gate):
    silent = ASettingAndItsGate.silent
    """`mode observe` desde el chat o `arx confirm`, con las mismas reglas que un ajuste."""
    def mode(self):
        return config.read_json(telegram._mode_path(), {})

    def test_without_an_answer_observe_is_not_left_written(self):
        self.start()
        accounts._see_gate()
        for before in ({}, {"mode": "protect", "at": 1.0}):
            if before:
                config.write_json(telegram._mode_path(), before)
            with self.silent():
                done = telegram.set_mode("observe")
                said = telegram.mode_text("observe", done)
                ok, msg = confirm._execute(["mode", "observe"], "lab", 0.0)
            self.assertEqual((done, ok, msg), ("silent", False, said))
            self.assertIn("no se cambió nada", said)
            self.assertIn("systemctl restart arx-gate", said)
            self.assertEqual(self.mode(), before)

    def test_a_refusal_of_observe_puts_back_what_there_was(self):
        self.start()
        accounts._see_gate()
        config.write_json(telegram._mode_path(), {"mode": "protect", "at": 1.0})
        with mock.patch.object(accounts, "announce", lambda *a, **k: {"ok": False, "why": "grant"}), \
                mock.patch.object(accounts, "last_announced", lambda *a, **k: {"ok": False, "why": "grant"}):
            self.assertEqual(telegram.set_mode("observe"), "refused")
        self.assertEqual(self.mode()["mode"], "protect")

    def test_without_an_answer_protect_stays_written(self):
        self.start()
        accounts._see_gate()
        with self.silent():
            self.assertEqual(telegram.set_mode("protect"), "ok")
        self.assertEqual(self.mode()["mode"], "protect")

    def test_one_left_for_the_next_round_is_said_when_it_is_not_taken(self):
        self.start()
        accounts._see_gate()
        said = []
        with self.silent(), mock.patch.object(accounts, "_notify", said.append), \
                mock.patch.dict(telegram._PENDING, {"mode": "observe"}, clear=True):
            telegram.retry_pending_mode()
            telegram.retry_pending_mode()
        self.assertEqual(len(said), 1)
        self.assertIn("no se cambió nada", said[0])


class WithoutAccounts(_Accounts):
    def test_a_setting_changes_as_always(self):
        self.assertEqual(config_cli.change("flood.enabled", "false", word_ok=lambda: True)[0], True)
        self.assertIs(config.load_config_disk()["flood"]["enabled"], False)


class TheGateComesBackToRemoveArx(unittest.TestCase):
    def bring(self, unit, answers=(True,), wrote=True):
        calls, answers = [], iter(answers)
        with mock.patch.object(accounts, "_gate_unit_state", lambda: unit), \
                mock.patch.object(accounts, "gate_rules", lambda: next(answers)), \
                mock.patch.object(gate, "install_unit", lambda: calls.append("unit") or wrote), \
                mock.patch.object(gate, "systemctl", lambda *a: calls.append(a[0]) or True), \
                mock.patch.object(gate.time, "sleep", lambda s: None), contextlib.redirect_stderr(io.StringIO()):
            return gate.bring_back(), calls

    def test_without_its_unit_it_is_written_and_started(self):
        self.assertEqual(self.bring(("not-found", "inactive"), (False, False, True)),
                         (True, ["unit", "daemon-reload", "start"]))

    def test_stopped_it_is_started_and_never_enabled(self):
        self.assertEqual(self.bring(("loaded", "inactive")), (True, ["daemon-reload", "start"]))

    def test_running_without_an_answer_or_unknown_it_is_left_alone(self):
        for unit in (("loaded", "active"), ("loaded", "deactivating"), ("", "")):
            self.assertEqual(self.bring(unit), (False, []))

    def test_the_permit_asks_for_it_before_the_account(self):
        import argparse
        from arx import cli
        order = []
        ns = argparse.Namespace(check=None, remove=True, to=None)
        for n in ("mark_refused", "refused", "file", "status", "digest"):
            setattr(ns, n, None)
        with mock.patch.object(os, "geteuid", lambda: 0), mock.patch.object(accounts, "governed", lambda: True), \
                mock.patch.object(accounts, "gate_state", lambda: "silent"), \
                mock.patch.object(gate, "bring_back", lambda: order.append("gate")), \
                mock.patch.object(accounts, "authorize_creds", lambda *a, **k: order.append("cuenta")):
            self.assertEqual(cli.cmd_authorize_upgrade(ns), 1)
        self.assertEqual(order, ["gate", "cuenta"])


class NothingLeftToHold(unittest.TestCase):
    def nothing(self, governed=False, there=False, gone=True):
        with mock.patch.object(accounts, "governed", lambda: governed), \
                mock.patch.object(service.os.path, "lexists", lambda p: there), \
                mock.patch.object(selfprotect, "unit_gone", lambda u: gone):
            return service._nothing_to_hold()

    def test_only_without_accounts_and_with_nothing_of_arx_running(self):
        self.assertTrue(self.nothing())
        self.assertFalse(self.nothing(governed=True))
        self.assertFalse(self.nothing(there=True))
        self.assertFalse(self.nothing(gone=False))


if __name__ == "__main__":
    unittest.main()
