"""0.1.2 · lo que solo escribe el guardián (pkgseal.json, pkgseal-keys.gpg, trusttime.json, maintainers.pinned): antes de
escribirlo le dice al gate la huella de lo que va a escribir, y el gate lo reconoce aunque el anuncio de después le
llegue tarde. Una pasada legítima no da un crítico; lo que reescriba otro proceso, aunque sea root, sí.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import hashlib  # noqa: E402
import sys  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx import accounts, config  # noqa: E402
from arx.modules import pkgseal, selfprotect  # noqa: E402
from _cuentas_fake import _Gate  # noqa: E402

STORE = {"v": 1, "sealed": True, "anchors": {}, "pkgs": {"sl:arm64": {"ver": "5.02-1", "md5": "x"}}}


class _Sealing(_Gate):
    def setUp(self):
        super().setUp()
        self.start()
        accounts._forget_gate()

    def guardian(self):
        return mock.patch.object(config, "in_service", lambda: True)

    def alarms(self):
        self.watch()
        self.watch(after=selfprotect.WATCH_GRACE_S + 1)
        return [e.get("file") for e in self.tampered()]


class ALateAnnouncementIsNotAnAlarm(_Sealing):
    def test_a_pass_whose_announcement_arrives_late(self):
        """El guardián escribe el sello y su anuncio de después llega pasado el plazo (ocupado, o el gate tarda en
        contestarle): con la huella anunciada antes, el gate lo reconoce y no da el crítico."""
        with self.as_guardian(), self.guardian(), mock.patch.object(pkgseal, "_announce", lambda *a, **k: None):
            pkgseal._save(dict(STORE))
        self.assertEqual(self.alarms(), [])

    def test_the_same_without_the_announcement_before_was_the_false_alarm(self):
        with self.as_guardian(), self.guardian(), mock.patch.object(pkgseal, "_announce", lambda *a, **k: None), \
                mock.patch.object(pkgseal, "_announce_intent", lambda *a, **k: None):
            pkgseal._save(dict(STORE))
        self.assertEqual(self.alarms(), ["pkgseal"])

    def test_the_pinned_keys_are_not_rewritten_if_they_are_the_same(self):
        src = os.path.join(self.tmp, "trusted.gpg")
        with open(src, "wb") as f:
            f.write(b"llavero binario")
        with self.as_guardian(), self.guardian():
            pkgseal._keep_keys([src])
            p = config.state_dir() / "pkgseal-keys.gpg"
            before = os.stat(p)
            pkgseal._keep_keys([src])
            after = os.stat(p)
        self.assertEqual((before.st_ino, before.st_mtime_ns), (after.st_ino, after.st_mtime_ns))
        self.assertEqual(self.alarms(), [])


class SomeoneElseIsStillCritical(_Sealing):
    def test_root_rewriting_the_seal_after_a_pass(self):
        with self.as_guardian(), self.guardian():
            pkgseal._save(dict(STORE))
        self.assertEqual(self.alarms(), [])
        (config.state_dir() / "pkgseal.json").write_text('{"v": 1, "sealed": true, "pkgs": {}}')
        self.assertEqual(self.alarms(), ["pkgseal"])
        text = selfprotect.findings(list(self.k.events))[-1]["detail"]
        self.assertIn("no fue el guardián de Arx, el único que lo escribe", text)

    def test_another_content_while_the_guardian_announced_one(self):
        """Root escribe otra cosa justo cuando el guardián anunció la suya: la huella no casa."""
        digest = hashlib.sha256(config.serialized(STORE)).hexdigest()
        with self.as_guardian(), self.guardian():
            self.assertEqual(accounts.announce_intent("pkgseal", digest), {"ok": True})
        (config.state_dir() / "pkgseal.json").write_text('{"v": 1, "root": "otra"}')
        self.assertEqual(self.alarms(), ["pkgseal"])

    def test_only_the_guardian_announces_what_it_will_write(self):
        rogue = b'{"v": 1, "root": "de otro"}'
        digest = hashlib.sha256(rogue).hexdigest()
        with self.guardian():   # otra orden (no el guardián), aunque diga que es el servicio
            self.assertEqual(self.ask({"op": "wrote", "file": "pkgseal", "intent": True, "sha256": digest}),
                             {"ok": False, "why": "grant"})
        (config.state_dir() / "pkgseal.json").write_bytes(rogue)
        self.assertEqual(self.alarms(), ["pkgseal"])

    def test_an_announcement_is_used_once_and_expires(self):
        digest = hashlib.sha256(config.serialized(STORE)).hexdigest()
        with self.as_guardian(), self.guardian():
            accounts.announce_intent("pkgseal", digest)
        with mock.patch.object(selfprotect.time, "monotonic", return_value=selfprotect.time.monotonic()
                               + selfprotect.EXPECT_S + 1):
            config.write_json(config.state_dir() / "pkgseal.json", STORE)   # mucho después, con la misma huella
            self.assertEqual(self.alarms(), ["pkgseal"])

    def test_not_for_files_that_need_an_account(self):
        with self.as_guardian(), self.guardian():
            r = self.ask({"op": "wrote", "file": "mode", "intent": True, "sha256": "0" * 64})
        self.assertEqual(r, {"ok": False, "why": "file"})


if __name__ == "__main__":
    unittest.main()
