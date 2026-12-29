"""0.1.2 · pista «cuentas» · verificación S5/C7: lo que un pase atestigua.

  · `wrote` aceptaba cualquier contenido de config.json con un pase completo de «configure» durante 120 s: la firma de
    «config set lang» atestiguaba `channels.loosen = code`. Ahora la acción nombra la clave y el valor, y el gate solo
    da por buena una configuración cuyos cambios que piden cuenta son los de esa clave (setup y protect adopt, todos;
    cualquier otra orden, ninguno de los que el gate hace cumplir).
  · `arx authorize-upgrade` firmaba «authorize-upgrade» para --remove y para --to X: quien firmaba no veía si
    autorizaba quitar Arx. Ahora la acción lo dice y el gate lo compara.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import argparse  # noqa: E402
import sys  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(__file__))

from arx import runcmd  # noqa: E402
from arx import accounts, config  # noqa: E402
from arx.modules import selfprotect  # noqa: E402
from test_0112_cuentas_gate import KEY, _Gate  # noqa: E402
import _fakeproc  # noqa: E402  (pids inventados: su /proc, simulado)
import _nohost  # noqa: E402


class S5_ConfigPassesNameTheirKey(_Gate):
    def setUp(self):
        super().setUp()
        self.start()

    def write_config(self, action, change):
        self.assertEqual(self.login("mperez", KEY, "configure", action), "mperez")
        cfg = config.load_config_disk()
        change(cfg)
        config.save_config(cfg)
        return accounts.announce("config")

    def test_a_pass_for_lang_does_not_attest_loosen_code(self):
        r = self.write_config("config set lang en",
                              lambda c: (c.__setitem__("lang", "en"), c.setdefault("channels", {}).update(loosen="code")))
        self.assertFalse(r["ok"])
        self.assertFalse(accounts.attested("config"))

    def test_a_pass_for_loosen_does(self):
        r = self.write_config("config set channels.loosen code",
                              lambda c: c.setdefault("channels", {}).update(loosen="code"))
        self.assertTrue(r["ok"], r)

    def test_a_key_with_underscores_is_matched(self):
        r = self.write_config("config set autonomy.decide_after_s 120",
                              lambda c: c.setdefault("autonomy", {}).update(decide_after_s=120))
        self.assertTrue(r["ok"], r)

    def test_another_order_with_configure_cannot_loosen_what_the_gate_enforces(self):
        r = self.write_config("witness add https://w:8445",
                              lambda c: c.setdefault("channels", {}).update(loosen="code"))
        self.assertFalse(r["ok"])

    def test_protect_off_and_modules_write_their_own_keys(self):
        self.assertEqual(selfprotect.config_outside_op("protect-off", {"protect": {"enabled": True}},
                                                       {"protect": {"enabled": False}}), [])
        # la acción de verdad: «protect modules guard» (accounts._slug), exacta
        self.assertEqual(selfprotect.config_outside_op("protect-modules-guard", {"modules": {"guard": "enforce"}},
                                                       {"modules": {"guard": "observe"}}), [])
        self.assertEqual(selfprotect.config_outside_op("protect-modules-guard", {"modules": {"signed_only": "auto"}},
                                                       {"modules": {"signed_only": "off"}}), ["modules.signed_only"])
        self.assertEqual(selfprotect.config_outside_op("protect-off", {}, {"channels": {"loosen": "code"}}),
                         ["channels.loosen"])

    def test_setup_may_write_it_all(self):
        r = self.write_config("setup", lambda c: c.setdefault("channels", {}).update(loosen="code"))
        self.assertTrue(r["ok"], r)

    def test_config_set_signs_the_key_and_the_value(self):
        from arx.modules import config_cli
        seen = []
        with mock.patch.object(accounts, "authorize", lambda perm, action, **k: seen.append(action) or "mperez"), \
                mock.patch.object(accounts, "announce", lambda *a, **k: {"ok": True}), \
                mock.patch("arx.modules.response.record", lambda e: None):
            ok, _msg = config_cli.change("channels.loosen", "code")
        self.assertTrue(ok)
        self.assertEqual(seen, ["config set channels.loosen code"])


@_fakeproc.isolated
class ON2_RequireKeyDoesNotLockOut(_Gate):
    """Verificación O-N2: con accounts.require_key activo, una cuenta sin llave no podía dar de alta su primera llave
    (`key add` pasa por el permiso «accounts», que es crítico) ni apagarlo; el mensaje era «cuenta desconocida…»."""

    def setUp(self):
        super().setUp()
        cfg = config.load_config_disk()
        cfg.setdefault("accounts", {})["require_key"] = True
        config.save_config(cfg)
        self.start()

    def test_the_first_key_is_enrolled_with_the_code(self):
        self.assertEqual(self.login("mperez", KEY, "accounts", "account key add"), "mperez")

    def test_anything_else_critical_says_how_to_get_a_key(self):
        self.assertIsNone(self.login("mperez", KEY, "accounts", "account invite x"))
        self.assertIn("account key add", self.out.getvalue())

    def test_that_pass_only_adds_its_own_keys(self):
        from test_0112_cuentas_llaves import TestKey
        self.assertEqual(self.login("mperez", KEY, "accounts", "account key add"), "mperez")
        tk = TestKey("primera")
        ok, _kid = accounts.key_add("mperez", tk.line)
        self.assertTrue(ok)
        self.assertTrue(accounts.keys_of(self.k.accts["accounts"]["mperez"]), "el gate adoptó la llave")
        self.assertEqual(self.login("mperez", KEY, "accounts", "account invite x", signer=tk), "mperez",
                         "con su llave ya, lo crítico entra con su firma")

    def test_the_pass_cannot_adopt_other_account_changes(self):
        self.assertEqual(self.login("mperez", KEY, "accounts", "account key add"), "mperez")
        accounts.invite("mperez", "otro", "otro", "admin", [])
        self.assertNotIn("otro", self.k.accts["accounts"])


class ON2_RequireKeyIsNotTurnedOnWithKeylessAccounts(_Gate):
    def test_config_set_refuses_and_names_them(self):
        from arx.modules import config_cli
        with mock.patch("arx.modules.response.record", lambda e: None):
            ok, msg = config_cli.change("accounts.require_key", "true")
        self.assertFalse(ok)
        self.assertIn("mperez", msg)
        self.assertIn("account key add", msg)


class LabSystemd_UninstallingKeepsThePermit(unittest.TestCase):
    """Lab de systemd (CI de feat/): `arx authorize-upgrade --remove`, después `arx service uninstall` (paraba también
    arx-gate, y con él el permiso, que vive en su memoria) y `apt remove arx` se negaba (fallo cerrado, revisión S4).
    Ahora, si lo lanza una persona con un permiso de retirada en el gate, arx-gate sigue hasta el paquete, cuyo prerm
    comprueba el permiso y lo para."""

    def uninstall(self, env, permit):
        import shutil
        import tempfile

        from _stopped import units_stopped

        from arx.modules import maintenance, profile, response, service, upgrade_permit
        calls = []
        _nohost.own_root(self)
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        with mock.patch.dict(os.environ, {"ARX_STATE_DIR": d, "ARX_CONFIG_DIR": os.path.join(d, "c"), **env}), \
                mock.patch.object(service, "_systemd_available", lambda: True), \
                mock.patch.object(service, "_is_root", lambda: True), \
                mock.patch.object(service, "PLANNED_STOP", os.path.join(d, "planned")), \
                mock.patch.object(service.subprocess, "run", lambda argv, **k: calls.append(argv)), \
                mock.patch.object(maintenance, "stop_all", lambda: None), \
                mock.patch.object(profile, "release_all", lambda: None), \
                mock.patch.object(response, "release_all_confinements", lambda: 0), \
                mock.patch.object(upgrade_permit, "_gate_permit", lambda what, to=None: (True, permit)), \
                units_stopped(), \
                mock.patch.object(runcmd, "tool", lambda c: None), mock.patch("sys.stdout"):
            service.uninstall()
        return calls

    def test_by_hand_with_a_permit_the_gate_stays(self):
        env = {k: "" for k in ("DPKG_MAINTSCRIPT_NAME", "ARX_PKG_SCRIPT")}
        calls = self.uninstall(env, {"what": "remove"})
        self.assertNotIn(["systemctl", "disable", "--now", "arx-gate"], calls)

    def test_from_the_package_it_goes(self):
        calls = self.uninstall({"DPKG_MAINTSCRIPT_NAME": "prerm"}, {"what": "remove"})
        self.assertIn(["systemctl", "disable", "--now", "arx-gate"], calls)

    def test_without_a_permit_it_goes(self):
        env = {k: "" for k in ("DPKG_MAINTSCRIPT_NAME", "ARX_PKG_SCRIPT")}
        calls = self.uninstall(env, None)
        self.assertIn(["systemctl", "disable", "--now", "arx-gate"], calls)

    def test_the_rpm_scriptlet_says_it_is_the_package(self):
        from pathlib import Path
        root = Path(__file__).resolve().parent.parent
        self.assertIn("ARX_PKG_SCRIPT=1 /usr/bin/arx service uninstall", (root / "packaging/build-rpm.sh").read_text())


@_fakeproc.isolated
class C7_TheUpgradePermitSaysWhatItAllows(_Gate):
    def setUp(self):
        super().setUp()
        self.start()

    def grant(self, action):
        creds = self.login("mperez", KEY, "configure", action, creds=True)
        self.assertIsNotNone(creds)
        return creds.gate["grant"]

    def test_a_pass_to_go_back_does_not_allow_removing(self):
        r = self.ask({"op": "permit", "grant": self.grant("authorize-upgrade --to 0.1.0"), "what": "remove"})
        self.assertFalse(r["ok"])

    def test_nor_to_another_version(self):
        r = self.ask({"op": "permit", "grant": self.grant("authorize-upgrade --to 0.1.0"), "what": "downgrade",
                      "to": "0.0.9"})
        self.assertFalse(r["ok"])

    def test_each_one_for_what_it_says(self):
        self.assertTrue(self.ask({"op": "permit", "grant": self.grant("authorize-upgrade --to 0.1.0"),
                                  "what": "downgrade", "to": "0.1.0"})["ok"])
        self.assertTrue(self.ask({"op": "permit", "grant": self.grant("authorize-upgrade --remove"),
                                  "what": "remove"})["ok"])

    def test_the_cli_signs_what_it_allows(self):
        from arx import cli
        seen = []

        class Creds(tuple):
            gate = {"grant": "x"}
        args = argparse.Namespace(remove=True, to=None, check=None)
        with mock.patch.object(cli, "_is_root", lambda: True), \
                mock.patch.object(accounts, "governed", lambda: True), \
                mock.patch.object(accounts, "authorize_creds",
                                  lambda perm, action, **k: seen.append(action) or None):
            cli.cmd_authorize_upgrade(args)
        self.assertEqual(seen, ["authorize-upgrade --remove"])


if __name__ == "__main__":
    unittest.main()
