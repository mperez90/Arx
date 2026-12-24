"""0.1.2 · actualizar sin alarmas: lo que Arx escribe en sus ficheros vigilados tras actualizar (la primera vez que crea
pkgseal-keys.gpg, trusttime.json, pkgseal.json o maintainers.pinned, y después) llega al gate como del guardián; lo que
cambie otro sigue siendo un aviso crítico.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import hashlib  # noqa: E402
import sys  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx import accounts, config, relsig  # noqa: E402
from arx.modules import pkgseal, selfprotect, trusttime  # noqa: E402
from _cuentas_fake import _Gate  # noqa: E402

KEYS = "sk-ssh-ed25519@openssh.com AAAA m\n"


class _Updated(_Gate):
    """Un servidor con cuentas de antes (sin los ficheros que trae 0.1.2), el gate nuevo en marcha y el guardián nuevo
    recién arrancado: aún no ha hablado con el gate."""

    def setUp(self):
        super().setUp()
        for name in ("pkgseal-keys.gpg", "trusttime.json", "pkgseal.json", "maintainers.pinned"):
            try:
                os.unlink(config.state_dir() / name)
            except FileNotFoundError:
                pass
        self.start()
        accounts._forget_gate()
        trusttime._mem.update(t=None, path=None, logged=None)
        self.addCleanup(trusttime._mem.update, t=None, path=None, logged=None)
        relsig._pin_mem.clear()
        self.addCleanup(relsig._pin_mem.clear)
        self.maint = os.path.join(self.tmp, "maintainers")
        with open(self.maint, "w") as f:
            f.write(KEYS)
        p = mock.patch.object(relsig, "MAINTAINERS", self.maint)
        p.start()
        self.addCleanup(p.stop)

    def guardian_writes(self):
        """Lo que hace el guardián en sus primeros barridos tras actualizar."""
        with self.as_guardian(), mock.patch.object(config, "in_service", lambda: True):
            self.assertTrue(trusttime.observe(time.time() - 60, "InRelease test"))
            pkgseal._save({"v": 1, "sealed": True, "anchors": {}, "pkgs": {}})
            p = config.state_dir() / "pkgseal-keys.gpg"
            p.write_bytes(b"keys")
            pkgseal._announce("pkgseal-keys", hashlib.sha256(b"keys").hexdigest())
            self.assertEqual(relsig.pinned()["state"], "fresh")

    def alarms(self):
        self.watch()
        self.watch(after=selfprotect.WATCH_GRACE_S + 1)
        return sorted({e.get("file") for e in self.tampered()})


class UpdatingGivesNoAlarm(_Updated):
    def test_what_the_guardian_writes_after_updating_is_its_own(self):
        self.guardian_writes()
        for key in selfprotect.SERVICE_ONLY:
            self.assertIsNotNone(selfprotect.read_watched(key), key)
        self.assertEqual(self.alarms(), [])

    def test_and_what_it_writes_later_too(self):
        self.guardian_writes()
        self.alarms()
        with self.as_guardian(), mock.patch.object(config, "in_service", lambda: True):
            self.assertTrue(trusttime.observe(time.time() - 1, "InRelease test"))
        self.assertEqual(self.alarms(), [])

    def test_a_guardian_the_gate_does_not_know_yet_tells_it_again(self):
        """Recién arrancado, el gate puede tardar un instante en reconocer al guardián nuevo."""
        known = {"n": 0}
        real = selfprotect.is_service

        def late(pid):
            known["n"] += 1
            return known["n"] > 1 and real(pid)
        with mock.patch.object(selfprotect, "is_service", late), mock.patch.object(accounts.time, "sleep"):
            self.guardian_writes()
        self.assertEqual(self.alarms(), [])

    def test_other_arx_commands_do_not_write_them(self):
        """Una orden de `arx` (no el guardián) que verifica un InRelease o las llaves del mantenedor: la marca y la
        fijación quedan en su memoria y en el registro, el fichero lo escribe el guardián."""
        self.assertTrue(trusttime.observe(time.time() - 60, "InRelease test"))
        self.assertEqual(relsig.pinned()["state"], "fresh")
        self.assertIsNone(selfprotect.read_watched("trusttime"))
        self.assertIsNone(selfprotect.read_watched("maintainers"))
        self.assertEqual(self.alarms(), [])
        self.assertGreater(trusttime.mark(), time.time() - 120)


class SomeoneElseIsStillCritical(_Updated):
    def test_creating_them_by_hand_is_critical(self):
        (config.state_dir() / "pkgseal-keys.gpg").write_bytes(b"rogue")
        (config.state_dir() / "trusttime.json").write_text('{"t": 1}')
        (config.state_dir() / "pkgseal.json").write_text('{"v": 1, "root": "x"}')
        (config.state_dir() / "maintainers.pinned").write_text("sk-ssh-ed25519@openssh.com BBBB x\n")
        self.assertEqual(self.alarms(), sorted(selfprotect.SERVICE_ONLY))

    def test_another_process_announcing_them_is_critical(self):
        (config.state_dir() / "pkgseal-keys.gpg").write_bytes(b"rogue")
        with mock.patch.object(accounts.time, "sleep"):
            r = accounts.announce("pkgseal-keys") or {}   # una orden cualquiera (no el guardián)
        self.assertFalse(r.get("ok"))
        self.assertEqual(self.alarms(), ["pkgseal-keys"])

    def test_after_the_guardian_wrote_them_a_hand_edit_is_critical(self):
        self.guardian_writes()
        self.assertEqual(self.alarms(), [])
        (config.state_dir() / "trusttime.json").write_text('{"t": 1}')
        self.assertEqual(self.alarms(), ["trusttime"])


class TheGateTakesWhatWasWritten(_Updated):
    """Revisión global (M2): el gate adopta lo que el guardián escribió (su huella va en el anuncio), no lo que haya en el
    disco cuando lo atiende."""

    def swap_then_announce(self, key, path, theirs: bytes):
        tmp = path.with_name(path.name + ".theirs")
        tmp.write_bytes(theirs)
        os.replace(tmp, path)          # renombrado encima entre la escritura del guardián y su anuncio
        with self.as_guardian(), mock.patch.object(config, "in_service", lambda: True):
            return accounts.announce(key) or {}

    def test_a_file_renamed_over_what_the_guardian_wrote_is_not_taken(self):
        self.guardian_writes()
        self.assertEqual(self.alarms(), [])
        with self.as_guardian(), mock.patch.object(config, "in_service", lambda: True):
            config.write_json(config.state_dir() / "trusttime.json", {"t": time.time(), "src": "x", "seen_at": 1})
        r = self.swap_then_announce("trusttime", config.state_dir() / "trusttime.json", b'{"t": 1}')
        self.assertEqual((r.get("ok"), r.get("why")), (False, "changed"))
        self.assertEqual(self.alarms(), ["trusttime"])

    def test_nor_a_mode_it_did_not_write(self):
        with self.as_guardian(), mock.patch.object(config, "in_service", lambda: True):
            config.write_json(config.state_dir() / "mode.json", {"mode": "protect"})
        r = self.swap_then_announce("mode", config.state_dir() / "mode.json", b'{"mode": "observe"}')
        self.assertTrue(r.get("ok"))
        self.assertEqual(self.k.files["mode"], {"mode": "protect"})    # lo que escribió (V4), no lo del disco
        self.assertEqual(self.alarms(), ["mode"])
        self.assertFalse(self.k._attest("mode")["same"])

    def test_without_the_print_of_what_it_wrote_nothing_is_taken(self):
        (config.state_dir() / "pkgseal.json").write_bytes(b'{"v": 9}')
        with self.as_guardian():
            r = self.ask({"op": "wrote", "file": "pkgseal"})
        self.assertEqual((r.get("ok"), r.get("why")), (False, "changed"))


class AFreshInstall(_Gate):
    """Instalación nueva: el gate arranca sin cuentas, el guardián escribe lo suyo y después aparecen las primeras."""

    def setUp(self):
        super().setUp()
        self.saved = (config.config_dir() / "accounts.json").read_bytes()
        os.rename(config.config_dir() / "accounts.json", config.config_dir() / "accounts.json.later")
        # una instalación nueva tampoco tiene la marca de que se gobierna con cuentas (con ella, faltarían: U1)
        cfg = config.load_config_disk()
        cfg.pop("accounts_since", None)
        config.save_config(cfg)
        self.start()
        self.assertFalse(self.k.accts.get("accounts"))
        accounts._forget_gate()

    def test_the_first_accounts_take_what_arx_already_wrote(self):
        with self.as_guardian(), mock.patch.object(config, "in_service", lambda: True):
            trusttime.observe(time.time() - 60, "InRelease test")
            (config.state_dir() / "pkgseal-keys.gpg").write_bytes(b"keys")
            pkgseal._announce("pkgseal-keys", hashlib.sha256(b"keys").hexdigest())
        os.rename(config.config_dir() / "accounts.json.later", config.config_dir() / "accounts.json")
        self.assertTrue(self.ask({"op": "adopt_accounts", "word": ""})["ok"])   # setup: el gate toma las primeras
        self.watch()
        self.watch(after=selfprotect.WATCH_GRACE_S + 1)
        self.assertEqual(self.tampered(), [])
        (config.state_dir() / "pkgseal-keys.gpg").write_bytes(b"rogue")   # desde ahí, lo de fuera es crítico
        self.watch()
        self.watch(after=selfprotect.WATCH_GRACE_S + 1)
        self.assertEqual([e.get("file") for e in self.tampered()], ["pkgseal-keys"])


if __name__ == "__main__":
    unittest.main()
