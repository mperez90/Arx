"""0.1.2 · lim-confianza, L3-5: una actualización falsa ya no aparta al guardián, y ralentizar Arx no abre la ventana del
gancho de dpkg.

Antes: una versión MAYOR pasaba por serlo (dpkg-guard la dejaba sin preguntar y el guardián se apartaba); un root que
fabricara un paquete «arx 9.9» con lo que quisiera dejaba a Arx sin guardián. Y el gancho daba por buena la
instalación si Arx tardaba más de 20 s, también según ficheros de /etc/arx que root reescribe.

Ahora, cuando este Arx trae una llave de mantenedor (relsig), una versión mayor tiene que ser un paquete que él firmó:
se comprueba en local (sin el gate ni el servicio, así que ralentizarlos no cambia la respuesta), y si no lo es cuenta
como bajar de versión (una cuenta lo permite para esa versión exacta; sin cuentas pasa con un aviso crítico). En el
gancho, un tope agotado ante una versión mayor sin firma comprobada es «negado».
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "src"))

from arx import accounts, relsig  # noqa: E402
from arx.modules import selfprotect  # noqa: E402
from arx.modules import upgrade_permit as up  # noqa: E402

SK = "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIA== maint\n"


class _Base(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        for k, sub in (("ARX_STATE_DIR", "s"), ("ARX_CONFIG_DIR", "c")):
            os.makedirs(os.path.join(self.d, sub))
            p = mock.patch.dict(os.environ, {k: os.path.join(self.d, sub)})
            p.start()
            self.addCleanup(p.stop)
        self.maint = os.path.join(self.d, "maintainers")
        p = mock.patch.object(relsig, "MAINTAINERS", self.maint)
        p.start()
        self.addCleanup(p.stop)
        self.records = []
        for obj, name, value in ((up, "_record", lambda kind, sev, detail, **e: self.records.append((kind, sev))),
                                 (up, "_say", lambda text, background: None),
                                 (relsig, "statement_for", lambda version, fetch=True: None)):
            p = mock.patch.object(obj, name, value)
            p.start()
            self.addCleanup(p.stop)
        self.fake = os.path.join(self.d, "arx_9.9_all.deb")
        with open(self.fake, "wb") as f:
            f.write(b"!<arch>\n")

    def enforce(self):
        with open(self.maint, "w") as f:
            f.write(SK)

    def governed(self, on: bool):
        p = mock.patch.object(accounts, "governed", lambda: on)
        p.start()
        self.addCleanup(p.stop)


class Permit(_Base):
    def test_without_a_maintainer_key_nothing_changes(self):
        self.governed(True)
        self.assertEqual(up.check("upgrade", "9.9", path=self.fake), (True, ""))
        self.assertEqual(self.records, [])

    def test_an_unsigned_higher_version_on_a_governed_server_needs_a_permit(self):
        self.enforce()
        self.governed(True)
        with mock.patch.object(up, "permitted", lambda what, to=None, now=None, ask=None: None):
            ok, why = up.check("upgrade", "9.9", path=self.fake)
        self.assertFalse(ok)
        self.assertIn(("upgrade_unsigned", "crit"), self.records)

    def test_with_a_permit_for_that_exact_version_it_goes(self):
        self.enforce()
        self.governed(True)
        with mock.patch.object(up, "permitted", lambda what, to=None, now=None, ask=None: {"what": "downgrade", "to": to,
                                                                                    "by": "ana", "gate": True}):
            self.assertTrue(up.check("upgrade", "9.9", path=self.fake)[0])

    def test_without_accounts_it_needs_roots_explicit_permit(self):
        """Revisión M5: sin cuentas root es el administrador (doctrina), pero una versión no firmada ya no entra sola (la
        instalaría unattended-upgrades desde un GitHub comprometido): se niega y se dice en crítico; root la permite a
        mano, esa versión y 15 min."""
        self.enforce()
        self.governed(False)
        ok, why = up.check("upgrade", "9.9", path=self.fake)
        self.assertFalse(ok)
        self.assertIn("authorize-upgrade --to 9.9", why)
        self.assertIn(("upgrade_unsigned", "crit"), self.records)
        self.assertTrue(up.issue_root_unsigned("9.9")[0])
        self.assertEqual(up.check("upgrade", "9.9", path=self.fake), (True, ""))
        self.assertFalse(up.check("upgrade", "9.10", path=self.fake)[0])   # otra versión, no

    def test_a_package_the_maintainer_signed_goes_without_anything(self):
        self.enforce()
        self.governed(True)
        with mock.patch.object(up, "genuine", lambda path, version: (True, "")):
            self.assertEqual(up.check("upgrade", "9.9", path=self.fake), (True, ""))
        self.assertEqual(self.records, [])

    def test_genuine_is_decided_locally_without_the_gate(self):
        """Ralentizar el gate o el servicio no cambia nada: genuine no les pregunta."""
        self.enforce()
        with mock.patch.object(selfprotect, "ask_gate", side_effect=AssertionError("no debe preguntar al gate")):
            ok, why = up.genuine(self.fake, "9.9")
        self.assertFalse(ok)
        self.assertIn("statement", why)

    def test_the_permit_for_an_unsigned_higher_version_can_be_issued(self):
        self.enforce()
        ok, msg = up.issue("downgrade", "9.9", ("ana", "k", "123456"))
        self.assertNotIn("upgrading needs no permit", msg)


class Guardian(_Base):
    def policy(self, packages):
        pol = selfprotect.StopPolicy({"protect": {"enabled": True}})
        for p in (mock.patch.object(selfprotect, "shutting_down", lambda: False),
                  mock.patch.object(selfprotect, "package_transaction", lambda: True),
                  mock.patch.object(selfprotect.os.path, "exists", lambda p: p == selfprotect.PLANNED_STOP),
                  mock.patch.object(selfprotect, "ask_gate", lambda req, **kw: None),
                  mock.patch.object(up, "transaction_packages", lambda *a, **k: packages)):
            p.start()
            self.addCleanup(p.stop)
        return pol

    def test_an_unannounced_upgrade_does_not_make_the_guard_step_aside(self):
        self.enforce()
        self.governed(True)
        with mock.patch.object(up, "permitted", lambda what, to=None, now=None, ask=None: None):
            pol = self.policy([(self.fake, "9.9")])
            self.assertIsNone(pol.decide())
        self.assertTrue(pol.why_refused)

    def test_a_genuine_upgrade_still_does(self):
        self.enforce()
        self.governed(True)
        with mock.patch.object(up, "genuine", lambda path, version: (True, "")):
            self.assertEqual(self.policy([(self.fake, "9.9")]).decide(), "package")


class Hook(unittest.TestCase):
    """El gancho de dpkg (packaging/dpkg-guard): las dos reglas nuevas, en su texto."""

    def test_a_timed_out_check_of_an_unsigned_higher_version_is_refused(self):
        text = open(os.path.join(os.path.dirname(HERE), "packaging", "dpkg-guard")).read()
        self.assertIn('--file "$1"', text)
        self.assertIn('if governed || [ "$higher" = 1 ]; then', text)
        self.assertIn("/var/lib/arx/gate-auth.json", text)   # «gobernado» también por la marca del gate
        self.assertIn("/usr/lib/arx/keys/maintainers", text)


if __name__ == "__main__":
    unittest.main()
