"""0.1.2 · la base de lo que una orden escribe, tercera revisión (V1-V4 y las observaciones): `arx protect revert` rehace
su plan con el cerrojo tomado y comprueba con el gate que el disco es su foto; repone el modo y la pausa sin anunciar
nada; la llave de cada equipo de `arx remote` está en la foto; el aval y el anuncio llevan lo leído y lo escrito por el
socket; un alta no escribe su secreto antes del aval; el aviso del cambio bajo el cerrojo ofrece adopt o revert; lo que
la foto no decide de cada llave se conserva al reponer; y remote.json se repone con su cerrojo.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import io  # noqa: E402
import json  # noqa: E402
import sys  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx import accounts, config  # noqa: E402
from arx.modules import remote, selfprotect  # noqa: E402
from _cuentas_fake import KEY, _Gate  # noqa: E402

GRACE = selfprotect.WATCH_GRACE_S + 1
NEW = "una clave nueva y bien larga"
KEY_LINE = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGv5U8l1zR0kC0m6nKpX7c1Wq0dY2uH5S3bT8fJ4eQ9a laptop"


class _Revert(_Gate):
    def revert(self, answer="s", meanwhile=None):
        """`arx protect revert` con la cuenta mperez; `meanwhile` corre mientras la persona lee la pregunta."""
        self.now += 30
        creds = self.login("mperez", KEY, "configure", "protect revert", creds=True)
        mine = dict(accounts._GATE)

        def ask(prompt):
            if meanwhile:
                meanwhile()
                accounts._GATE.update(mine)              # otra terminal: esta sigue con su pase
            return answer
        out = io.StringIO()
        with mock.patch.object(accounts, "authorize_creds", lambda *a, **k: creds), mock.patch("sys.stdout", out):
            rc = selfprotect.revert_cmd(ask=ask)
        return rc, out.getvalue()


class V1TheRevertLooksAgainHoldingTheLock(_Revert):
    def test_what_another_account_adopted_while_it_asked_is_not_undone(self):
        self.start()
        self.watch()
        self.by_hand(lambda d: d["accounts"]["luis"].update(perms=["read"]))

        def other_terminal():                                 # el superadmin lo hace suyo en otra terminal
            accounts._GATE.update(grant=None, account=None)
            self.now += 30
            self.assertEqual(self.login("mperez", KEY, "accounts", "protect adopt accounts"), "mperez")
            sha = __import__("hashlib").sha256(accounts._path().read_bytes()).hexdigest()
            r = accounts.announce("accounts", ["luis"], sha256={"accounts": sha})
            self.assertTrue(r["ok"] and not r["refused"], r)
        rc, out = self.revert(meanwhile=other_terminal)
        self.assertEqual(rc, 1)
        self.assertNotIn("✓", out)
        self.assertIn("mientras contestabas", out)
        self.assertEqual(self.k.accts["accounts"]["luis"].get("perms"), ["read"])
        self.assertEqual(accounts.load()["accounts"]["luis"].get("perms"), ["read"])   # el disco, sin tocar
        self.assertNotIn(["luis"], [e.get("what") for e in self.tampered()])

    def test_a_change_on_disk_while_it_asked_stops_it(self):
        self.start()
        self.watch()
        self.by_hand(lambda d: d["accounts"]["luis"].update(perms=["read"]))
        rc, out = self.revert(meanwhile=lambda: self.by_hand(lambda d: d["accounts"]["ana"].update(status="disabled")))
        self.assertEqual(rc, 1)
        self.assertNotIn("✓", out)
        self.assertEqual(accounts.load()["accounts"]["ana"].get("status"), "disabled")   # no se escribió nada
        self.assertEqual(accounts.load()["accounts"]["luis"].get("perms"), ["read"])

    def test_the_check_mark_only_when_the_gate_recognizes_the_disk(self):
        self.start()
        p = config.state_dir() / "mode.json"
        with self.as_guardian():
            config.write_json(p, {"mode": "protect"})
            self.assertTrue(accounts.announce("mode")["ok"])
        self.watch()
        p.write_text('{"mode": "observe"}')
        with mock.patch.object(selfprotect, "_full_value", lambda key, held: {"mode": "observe"}):
            rc, out = self.revert()
        self.assertEqual(rc, 1)
        self.assertNotIn("✓", out)
        self.assertIn("mode", out.splitlines()[-1])


class V2ModeAndPauseArePutBackWithoutAnnouncing(_Revert):
    def test_the_mode_is_put_back_and_it_says_so(self):
        self.start()
        p = config.state_dir() / "mode.json"
        with self.as_guardian():
            config.write_json(p, {"mode": "protect"})
            self.assertTrue(accounts.announce("mode")["ok"])
        self.watch()
        p.write_text('{"mode": "observe"}')                   # a mano
        self.watch()
        sent = []
        real = selfprotect.ask_gate
        with mock.patch.object(selfprotect, "ask_gate", lambda req, **k: (sent.append(req.get("op")), real(req, **k))[1]):
            rc, out = self.revert()
        self.assertEqual(rc, 0, out)
        self.assertIn("✓", out)
        self.assertNotIn("wrote", sent)                       # lo escrito es la foto: no se anuncia
        self.assertIn("attest", sent)
        self.assertEqual(json.loads(p.read_text()), {"mode": "protect"})
        self.assertEqual(self.k.files["mode"], {"mode": "protect"})
        self.watch(after=GRACE)
        self.assertEqual(self.tampered(), [])

    def test_a_pause_written_by_hand_is_taken_away(self):
        self.start()
        self.watch()
        p = config.state_dir() / "pause.json"
        p.write_text(json.dumps({"until": 9e9, "by": "x"}))
        rc, out = self.revert()
        self.assertEqual(rc, 0, out)
        self.assertIn("✓", out)
        self.assertFalse(p.exists())


class V3TheKeyOfEachDevice(_Revert):
    def _device(self):
        self.start()
        self.assertEqual(self.login("mperez", KEY, "configure", "remote add"), "mperez")
        with mock.patch.object(remote, "_write_keys", lambda d: None):
            ok, did = remote.add_device("portátil", KEY_LINE, trusted=True, account="mperez")
        self.assertTrue(ok, did)
        self.watch()
        return did, config.config_dir() / "remote.json"

    def test_another_key_in_a_device_by_hand_is_a_critical_alert(self):
        did, path = self._device()
        d = json.loads(path.read_text())
        d["devices"][did]["blob"] = "AAAA-otra"               # a mano: solo la llave
        path.write_text(json.dumps(d))
        self.watch()
        self.watch(after=GRACE)
        told = [e for e in self.tampered() if e.get("file") == "remote"]
        self.assertTrue(told)
        self.assertEqual([f["sev"] for f in selfprotect.findings(told)], ["crit"])
        self.assertFalse(self.ask({"op": "attest", "file": "remote"})["same"])

    def test_the_revert_puts_back_the_key_from_the_photo(self):
        did, path = self._device()
        blob = json.loads(path.read_text())["devices"][did]["blob"]
        d = json.loads(path.read_text())
        d["devices"][did]["blob"] = "AAAA-otra"
        d["devices"]["ffff0000"] = {"name": "otro", "type": "ssh-ed25519", "blob": "x", "fp": "f", "trusted": True}
        path.write_text(json.dumps(d))
        written = []
        with mock.patch.object(remote, "_write_keys", lambda dd: written.append(remote.render_keys(dd))):
            rc, out = self.revert()
        self.assertEqual(rc, 0, out)
        self.assertIn("✓", out)
        self.assertNotIn("ffff0000", written[-1])
        self.assertNotIn("AAAA-otra", written[-1])
        self.assertIn(blob, written[-1])
        self.assertEqual(json.loads(path.read_text())["devices"][did]["name"], "portátil")

    def test_remote_is_put_back_holding_its_own_lock(self):
        did, path = self._device()
        d = json.loads(path.read_text())
        d["devices"][did]["trusted"] = False
        d["devices"]["ffff0000"] = {"name": "otro", "type": "ssh-ed25519", "blob": "x", "fp": "f", "trusted": True}
        path.write_text(json.dumps(d))
        held, real = [], config.write_json

        def write(p, data, *a, **k):
            if os.path.basename(str(p)) == "remote.json":
                held.append(sorted(n for (_d, n) in config._held_locks()))
            return real(p, data, *a, **k)
        with mock.patch.object(config, "write_json", write), mock.patch.object(remote, "_write_keys", lambda dd: None):
            rc, out = self.revert()
        self.assertEqual(rc, 0, out)
        self.assertTrue(held and all("remote" in h for h in held))


class V4WhatWasReadAndWrittenTravelsWithTheRequest(_Gate):
    def test_rewriting_before_each_vouch_does_not_stop_the_command(self):
        self.start()
        self.watch()
        self.assertEqual(self.login("mperez", KEY, "accounts", "account passwd"), "mperez")
        path, real = accounts._path(), accounts._ask_gate

        def racing(req, timeout=20.0):
            if req.get("op") == "base":
                path.write_bytes(path.read_bytes() + b"\n")  # entre la lectura de la orden y su aval
            return real(req, timeout)
        with mock.patch.object(accounts, "_ask_gate", racing), mock.patch.object(accounts.time, "sleep", lambda s: None):
            for i in range(5):
                self.assertTrue(accounts.passwd("mperez", f"{NEW} {i}")[0])
        self.assertTrue(accounts.verify_pw(f"{NEW} 4", self.k.accts["accounts"]["mperez"]["pw"]))
        self.assertTrue(accounts.verify_pw(f"{NEW} 4", accounts.load()["accounts"]["mperez"]["pw"]))

    def test_other_data_before_each_vouch_neither_stops_it_nor_travels(self):
        self.start()
        self.watch()
        self.assertEqual(self.login("mperez", KEY, "accounts", "account passwd"), "mperez")
        perms, real = list(self.k.accts["accounts"]["luis"]["perms"]), accounts._ask_gate

        def racing(req, timeout=20.0):
            if req.get("op") == "base":
                d = json.loads(accounts._path().read_text())
                d["accounts"]["luis"]["perms"] = ["read"]
                accounts._path().write_text(json.dumps(d))
            return real(req, timeout)
        with mock.patch.object(accounts, "_ask_gate", racing), mock.patch.object(accounts.time, "sleep", lambda s: None):
            for i in range(3):
                self.assertTrue(accounts.passwd("mperez", f"{NEW} {i}")[0])
        self.assertEqual(self.k.accts["accounts"]["luis"]["perms"], perms)
        self.assertEqual(accounts.load()["accounts"]["luis"]["perms"], perms)

    def test_the_vouch_is_decided_with_what_the_command_read(self):
        self.start()
        self.watch()
        self.assertEqual(self.login("mperez", KEY, "accounts", "account passwd"), "mperez")
        with config.locked("accounts"):
            d = accounts.load()
            accounts._path().write_text("{}")                 # el disco, otra cosa: el gate no lo relee
            r = self.ask({"op": "base", "file": "accounts", "grant": accounts._GATE["grant"],
                          "content": accounts._BASE[("accounts", id(d))][1]})
        self.assertTrue(r["same"])

    def test_a_large_accounts_file_fits_in_the_vouch(self):
        import socket
        import threading
        self.start()
        self.assertEqual(self.login("mperez", KEY, "accounts", "account passwd"), "mperez")
        with config.locked("accounts"):
            d = accounts.load()
            pristine = accounts._BASE[("accounts", id(d))][1]
        pristine = {**pristine, "padding": "x" * (64 * 1024)}       # más de lo que vale una petición cualquiera
        a, b = socket.socketpair()
        out, data = {}, b""
        a.settimeout(5)
        with mock.patch.object(selfprotect, "_peer_pid", lambda c: self.pid):
            t = threading.Thread(target=lambda: self.k._handle(b), daemon=True)
            t.start()
            try:
                a.sendall((json.dumps({"op": "base", "file": "accounts", "grant": accounts._GATE["grant"],
                                       "content": pristine}) + "\n").encode())
                while not data.endswith(b"\n"):
                    chunk = a.recv(65536)
                    if not chunk:
                        break
                    data += chunk
                out = json.loads(data.decode() or "{}")
            except OSError:
                pass
            finally:
                a.close()
                t.join(5)
                b.close()
        self.assertTrue(out.get("same"), out)

    def test_a_vouch_without_a_pass_is_not_answered(self):
        self.start()
        r = self.ask({"op": "base", "file": "accounts", "content": accounts.load(), "changed": True})
        self.assertEqual((r.get("ok"), r.get("why")), (False, "grant"))
        self.assertEqual(self.tampered(), [])

    def test_an_announced_mode_is_what_was_written(self):
        self.start()
        p = config.state_dir() / "mode.json"
        with self.as_guardian():
            config.write_json(p, {"mode": "protect"})
            p.write_text('{"mode": "observe"}')               # otro, entre la escritura y el anuncio
            self.assertTrue(accounts.announce("mode")["ok"])
        self.assertEqual(self.k.files["mode"], {"mode": "protect"})
        self.watch()
        self.watch(after=GRACE)
        self.assertTrue([e for e in self.tampered() if e.get("file") == "mode"])


class TheObservations(_Revert):
    def test_a_refused_new_account_leaves_no_secret_behind(self):
        self.start()
        self.watch()
        self.assertEqual(self.login("mperez", KEY, "accounts", "account add eva"), "mperez")
        self.by_hand(lambda d: d["accounts"]["luis"].update(perms=["read"]))
        with self.assertRaises(accounts.BaseRefused):
            accounts.add("mperez", "eva", "Eva", "admin", [], "otra clave bien larga y suya")
        self.assertNotIn("eva", config.load_secrets().get("accounts_totp") or {})

    def test_the_alert_of_a_change_under_the_lock_reads_well_and_offers_both_ways(self):
        f = selfprotect.findings([{"at": 0, "action": "self_state_tampered", "file": "accounts",
                                   "what": ["accounts.json"], "under_lock": True}])[0]
        self.assertEqual(f["sev"], "crit")
        self.assertIn("mientras una orden de Arx", f["detail"])
        self.assertIn("arx protect adopt", f["why"])
        self.assertIn("arx protect revert", f["why"])
        self.assertIn("si no fuiste tú", f["why"])

    def test_a_put_back_account_keeps_what_its_keys_carry(self):
        with config.locked("accounts"):
            d = accounts.load()
            d["accounts"]["luis"]["keys"] = [{"id": "k1", "type": "ssh-ed25519", "blob": "AAAAblob", "fp": "SHA256:x",
                                              "label": "portátil", "pin": False, "added_at": "2026-12-01T00:00:00Z"}]
            config.write_json(accounts._path(), d)
        self.start()
        self.watch()
        self.by_hand(lambda d: d["accounts"]["luis"].update(perms=["read"]))
        rc, out = self.revert()
        self.assertEqual(rc, 0, out)
        k = accounts.load()["accounts"]["luis"]["keys"][0]
        self.assertEqual((k["type"], k["fp"], k["label"], k["added_at"]),
                         ("ssh-ed25519", "SHA256:x", "portátil", "2026-12-01T00:00:00Z"))
        self.assertNotEqual(accounts.load()["accounts"]["luis"].get("perms"), ["read"])


if __name__ == "__main__":
    unittest.main()
