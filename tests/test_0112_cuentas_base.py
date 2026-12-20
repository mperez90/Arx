"""0.1.2 · la base de lo que una orden escribe (revisión C1, C2): antes de escribir accounts.json o remote.json con un
pase, el gate avala que los bytes que la orden leyó son los que él reconoce; si no, no se escribe y se avisa. La primera
clase es la prueba de concepto de la revisión, al revés. Y la firma del vigilante sale del mismo descriptor que los bytes.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import json  # noqa: E402
import sys  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx import accounts, config  # noqa: E402
from arx.modules import remote, selfprotect  # noqa: E402
from _cuentas_fake import KEY, _Gate  # noqa: E402
import _fakeproc  # noqa: E402  (pids inventados: su /proc, simulado)

THEIR_KEY = "la clave larga de quien no tiene cuenta"


@_fakeproc.isolated
class TheBaseTheCommandReads(_Gate):
    def test_a_seed_put_by_hand_does_not_travel_with_a_change_of_key(self):
        self.start()
        self.watch()
        theirs = accounts.new_seed()
        their_hash = accounts._seed_hash(accounts.seed_entropy(" ".join(theirs)))
        mine = self.k.accts["accounts"]["mperez"].get("seed")
        self.assertEqual(self.login("mperez", KEY, "accounts", "account passwd"), "mperez")
        self.by_hand(lambda d: d["accounts"]["mperez"].update(seed=their_hash))   # root, con la orden en marcha
        with self.assertRaises(accounts.BaseRefused):
            accounts.passwd("mperez", "una clave nueva y bien larga")
        self.assertEqual(self.k.accts["accounts"]["mperez"].get("seed"), mine)
        self.assertEqual([e.get("file") for e in self.tampered()], ["accounts"])     # avisado ya, sin esperar
        ok, why, _secret, _seed = accounts.recover("mperez", " ".join(theirs), THEIR_KEY)
        self.assertNotEqual(self.k.accts["accounts"]["mperez"].get("pw"), None)
        self.assertFalse(accounts.verify_pw(THEIR_KEY, self.k.accts["accounts"]["mperez"]["pw"]))

    def test_without_changes_by_hand_the_command_writes_as_always(self):
        self.start()
        self.assertEqual(self.login("mperez", KEY, "accounts", "account passwd"), "mperez")
        ok, why = accounts.passwd("mperez", "una clave nueva y bien larga")
        self.assertTrue(ok, why)
        self.assertTrue(accounts.verify_pw("una clave nueva y bien larga", self.k.accts["accounts"]["mperez"]["pw"]))
        self.watch(after=selfprotect.WATCH_GRACE_S + 1)
        self.assertEqual(self.tampered(), [])

    def test_the_command_line_says_what_to_do(self):
        from arx import cli
        with mock.patch("arx.accounts_cli.run", side_effect=accounts.BaseRefused("x")), \
                mock.patch("sys.stdout", new_callable=__import__("io").StringIO) as out:
            self.assertEqual(cli.cmd_account(mock.Mock()), 1)
        self.assertIn("x", out.getvalue())


class TheRemoteDevices(_Gate):
    KEY_LINE = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGv5U8l1zR0kC0m6nKpX7c1Wq0dY2uH5S3bT8fJ4eQ9a laptop"

    def test_a_trusted_device_added_by_hand_does_not_travel_with_another_one(self):
        self.start()
        self.assertEqual(self.login("mperez", KEY, "configure", "remote add"), "mperez")
        path = config.config_dir() / "remote.json"
        path.write_text(json.dumps({"devices": {"abcd1234": {"name": "suyo", "type": "ssh-ed25519", "blob": "x",
                                                            "fp": "f", "trusted": True}}}))
        with mock.patch.object(remote, "_write_keys", lambda d: None), \
                self.assertRaises(accounts.BaseRefused):
            remote.add_device("portátil", self.KEY_LINE)
        self.assertIsNone((self.k.files.get("remote") or {}).get("devices", {}).get("abcd1234"))


class TheWatchSignature(_Gate):
    def test_a_file_renamed_over_while_it_is_adopted_is_still_watched(self):
        self.start()
        p = config.state_dir() / "mode.json"
        with self.as_guardian():
            config.write_json(p, {"mode": "protect"})
        real = selfprotect._project_raw

        def swapped(key, raw):
            if key == "mode":
                tmp = p.with_name("mode.json.theirs")
                tmp.write_text('{"mode": "observe"}')
                os.replace(tmp, p)                  # entre la lectura del gate y su firma
            return real(key, raw)
        with self.as_guardian(), mock.patch.object(selfprotect, "_project_raw", swapped):
            self.assertTrue(accounts.announce("mode", sha256=config.written_sha256(p) or
                                              __import__("hashlib").sha256(b'{"mode": "protect"}').hexdigest())["ok"])
        self.watch()
        self.watch(after=selfprotect.WATCH_GRACE_S + 1)
        self.assertEqual([e.get("file") for e in self.tampered()], ["mode"])


if __name__ == "__main__":
    unittest.main()
