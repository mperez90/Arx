"""rc14 · bajar de versión o quitar Arx solo con el permiso de una cuenta (arx authorize-upgrade).

Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import json  # noqa: E402
import shutil  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from arx import accounts, config  # noqa: E402
from arx.modules import selfprotect  # noqa: E402
from arx.modules import upgrade_permit as up  # noqa: E402

ROOT = os.path.join(os.path.dirname(__file__), "..")


class Versions(unittest.TestCase):
    def test_order_in_every_spelling(self):
        chain = ["0.0.9", "0.0.9.1", "0.0.9.2", "0.1.0rc1", "0.1.0~rc2", "0.1.0-0.rc13", "0.1.0rc14", "0.1.0-1", "0.1.1"]
        for a, b in zip(chain, chain[1:]):
            self.assertLess(up.version_key(a), up.version_key(b), (a, b))
        self.assertTrue(up.same_version("0.1.0rc13", "0.1.0~rc13"))
        self.assertTrue(up.same_version("0.1.0rc13", "0.1.0-0.rc13"))
        self.assertTrue(up.is_downgrade("0.0.9.2", "0.1.0rc14"))
        self.assertFalse(up.is_downgrade("0.1.0", "0.1.0rc14"))
        for bad in ("", "; rm -rf /", "v1", "1" * 50):
            self.assertFalse(up.valid_version(bad), bad)


class Permits(unittest.TestCase):
    def setUp(self):
        _arx_env = mock.patch.dict(os.environ)  # lo que esta prueba cambie del entorno se devuelve al acabar
        _arx_env.start()
        self.addCleanup(_arx_env.stop)
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        os.environ["ARX_STATE_DIR"] = os.path.join(self.tmp, "s")
        os.environ["ARX_CONFIG_DIR"] = os.path.join(self.tmp, "c")
        self.records, self.sent = [], []
        for p in (mock.patch.object(up, "_record", lambda kind, sev, detail, **e: self.records.append((kind, sev))),
                  mock.patch.object(up, "_notify", lambda text: self.sent.append(text)),
                  mock.patch.object(up, "__version__", "0.1.0rc14"),
                  mock.patch.object(accounts, "exist", lambda: True)):
            p.start()
            self.addCleanup(p.stop)
        self.creds = ("mperez", "una frase larga de verdad", "123456")

    def test_upgrading_needs_nothing(self):
        self.assertEqual(up.check("upgrade", "0.1.0"), (True, ""))
        self.assertEqual(self.records, [])

    def test_going_back_needs_a_permit_for_that_exact_version(self):
        ok, msg = up.check("upgrade", "0.1.0rc13")
        self.assertFalse(ok)
        self.assertIn("authorize-upgrade --to 0.1.0rc13", msg)
        self.assertEqual(self.records, [("upgrade_refused", "high")])
        self.assertTrue(up.issue("downgrade", "0.1.0rc13", self.creds, cfg={})[0])
        self.assertFalse(up.check("upgrade", "0.0.9.2")[0], "otra versión, no")
        self.assertFalse(up.check("remove")[0], "permitir volver no es permitir quitar")
        self.assertTrue(up.check("upgrade", "0.1.0~rc13")[0])
        self.assertIn(("upgrade_permit_used", "high"), self.records)
        self.assertTrue(any("mperez" in t for t in self.sent), "el uso se avisa, con la cuenta")
        n = len(self.sent)
        self.assertTrue(up.check("upgrade", "0.1.0rc13")[0], "sigue valiendo en sus 15 min")
        self.assertEqual(len(self.sent), n, "campo: un aviso por permiso, no uno por cada script que lo mira")

    def test_a_permit_expires_and_a_tampered_one_is_worthless(self):
        now = time.time()
        up.issue("remove", None, self.creds, cfg={}, now=now)
        self.assertTrue(up.check("remove", now=now + 60)[0])
        from arx import obstime
        w, b, bid = obstime._readings()
        with mock.patch.object(obstime, "_readings", lambda: (w + up.TTL_S + 1, b + up.TTL_S + 1, bid)):
            self.assertFalse(up.check("remove", now=now + up.TTL_S + 1)[0])      # por el reloj que no mueve la pared
        self.assertFalse(up._path().exists())                                   # y acabado, fuera del estado
        up.issue("remove", None, self.creds, cfg={}, now=now)
        p = json.load(open(up._path()))
        p["plazo"]["b"] = b + 2 * up.TTL_S                   # alargar a mano solo su plazo (dentro de lo que cabe):
        #                                                       la firma ya no casa
        config.write_json(up._path(), p)
        with mock.patch.object(obstime, "_readings", lambda: (w + up.TTL_S + 1, b + up.TTL_S + 1, bid)):
            self.assertFalse(up.check("remove", now=now + 60)[0])
        p["until"] = now + 10 * 86400
        config.write_json(up._path(), p)
        self.assertFalse(up.check("remove", now=now + 60)[0])

    def test_no_permit_to_go_forward(self):
        self.assertFalse(up.issue("downgrade", "0.1.0", self.creds, cfg={})[0])
        self.assertFalse(up.issue("downgrade", "x; reboot", self.creds, cfg={})[0])

    def test_the_same_version_again_has_its_permit_like_going_back(self):
        """Instalar otra vez la versión que ya está pide lo mismo que volver a una anterior."""
        ok, msg = up.issue("downgrade", "0.1.0rc14", self.creds, cfg={})
        self.assertTrue(ok, msg)
        self.assertIn("otra vez", msg)
        self.assertTrue(up.check("upgrade", "0.1.0rc14")[0])

    def test_without_accounts_nothing_changes(self):
        with mock.patch.object(accounts, "exist", lambda: False):
            self.assertEqual(up.check("remove"), (True, ""))
            self.assertEqual(up.check("upgrade", "0.0.9.2"), (True, ""))
        self.assertEqual(self.sent, [])


class Guardian(Permits):
    """La autoprotección: el guardián no se para para una bajada de versión sin permiso, aunque el paquete viejo no
    sepa nada de permisos (la versión se lee del paquete)."""

    def policy(self, targets):
        pol = selfprotect.StopPolicy({"protect": {"enabled": True}})
        for p in (mock.patch.object(selfprotect, "shutting_down", lambda: False),   # sin enterContext: Python 3.10
                  mock.patch.object(selfprotect, "package_transaction", lambda: True),
                  mock.patch.object(selfprotect.os.path, "exists", lambda p: p == selfprotect.PLANNED_STOP),
                  mock.patch.object(selfprotect, "ask_gate", lambda req, **kw: None),
                  mock.patch.object(up, "transaction_targets", self._targets(targets))):
            p.start()
            self.addCleanup(p.stop)
        return pol

    @staticmethod
    def _targets(targets):
        def f(*a, strict=False, **k):   # 0.1.2 · lim-confianza (L3-5): el guardián también pide las rutas
            if isinstance(targets, Exception):
                raise targets
            return targets
        return f

    def test_what_cannot_be_read_fails_closed(self):
        """Revisión rc14 (pista D, B4): un error al leer el paquete dejaba parar al guardián."""
        pol = self.policy(ValueError("unreadable package"))
        self.assertIsNone(pol.decide())
        self.assertIn("protect unlock", pol.why_refused)

    def test_an_unreadable_version_or_a_damaged_permit_is_refused_not_waved_through(self):
        self.assertFalse(up.check("upgrade", "")[0])
        self.assertFalse(up.check("upgrade", "; reboot")[0])
        config.write_json(up._path(), {"what": "remove", "until": "pronto", "mac": "x", "by": "y"})
        self.assertFalse(up.check("remove")[0], "un permiso dañado no hace fallar la comprobación: niega")

    def test_more_than_eight_packages_are_all_read(self):
        proc = os.path.join(self.tmp, "proc")
        os.makedirs(os.path.join(proc, "42", "fd"))
        from test_0112_lim_confianza_manifiestos import make_deb
        debs = [os.path.join(self.tmp, f"arx_{i}.0_all.deb") for i in range(10)]
        for i, d in enumerate(debs):     # paquetes de Arx por lo que dicen dentro (selfprotect.arx_package_file)
            with open(d, "wb") as f:
                f.write(make_deb("arx", f"{i}.0", "all", {"usr/share/doc/arx/n": b"paquete %d" % i}))
        with open(os.path.join(proc, "42", "cmdline"), "wb") as f:
            f.write(b"\0".join([b"/usr/bin/dpkg", b"--unpack", *[d.encode() for d in debs]]) + b"\0")
        seen = []

        def run(cmd, **kw):
            seen.append(cmd[2])
            return subprocess.CompletedProcess(cmd, 0, stdout="0.0.9.2\n", stderr="")
        # revisión gatepin N4: solo de un gestor de verdad (por el inodo de su ejecutable; aquí, el doble lo da por bueno)
        self.addCleanup(up.forget_snapshots)   # R7
        with mock.patch.object(up, "_real_manager", lambda *a, **k: True):
            self.assertEqual(len(up.transaction_targets(proc, run=run, strict=True)), 10)
        self.assertEqual(len(seen), 10)

    def test_an_upgrade_goes_through(self):
        self.assertEqual(self.policy(["0.1.0"]).decide(), "package")

    def test_a_downgrade_without_a_permit_does_not(self):
        pol = self.policy(["0.0.9.2"])
        self.assertIsNone(pol.decide())
        self.assertIn("0.0.9.2", pol.why_refused)
        up.issue("downgrade", "0.0.9.2", self.creds, cfg={})
        self.assertEqual(pol.decide(), "package")
        self.assertIsNone(pol.why_refused)

    def test_the_version_is_read_from_the_package_not_its_name(self):
        proc = os.path.join(self.tmp, "proc")
        os.makedirs(os.path.join(proc, "42", "fd"))
        from test_0112_lim_confianza_manifiestos import make_deb
        deb = os.path.join(self.tmp, "arx_9.9.9_all.deb")
        with open(deb, "wb") as f:       # de Arx por su control; la versión, la que diga dpkg-deb
            f.write(make_deb("arx", "0.0.9.2", "all", {}))
        with open(os.path.join(proc, "42", "cmdline"), "wb") as f:
            f.write(b"\0".join([b"/usr/bin/dpkg", b"--unpack", deb.encode()]) + b"\0")
        seen = []

        def run(cmd, **kw):
            seen.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, stdout="0.0.9.2\n", stderr="")
        self.addCleanup(up.forget_snapshots)   # R7
        with mock.patch.object(up, "_real_manager", lambda *a, **k: True):
            self.assertEqual(up.transaction_targets(proc, run=run), ["0.0.9.2"])
        self.assertEqual(seen[0][:2], ["dpkg-deb", "-f"])
        # dnf con las opciones de su intérprete delante, y el paquete solo entre lo que tiene abierto
        with open(os.path.join(proc, "42", "cmdline"), "wb") as f:
            f.write(b"\0".join([b"/usr/bin/python3", b"-s", b"/usr/bin/dnf", b"downgrade", b"arx"]) + b"\0")
        os.symlink(deb, os.path.join(proc, "42", "fd", "21"))
        with mock.patch.object(up, "_real_manager", lambda *a, **k: True):
            self.assertEqual(up.transaction_targets(proc, run=run), ["0.0.9.2"])


class PackageScripts(unittest.TestCase):
    def test_deb_and_rpm_scripts_ask_for_the_permit(self):
        deb = open(os.path.join(ROOT, "packaging", "build-deb.sh")).read()
        self.assertIn('authorize-upgrade --check upgrade --to "@ARX_DEB_VERSION@"', deb)
        self.assertIn('s/@ARX_DEB_VERSION@/$VERSION/', deb)
        self.assertIn("authorize-upgrade --check remove", deb)
        self.assertIn('authorize-upgrade --check upgrade --to "$2"', deb)
        self.assertIn('pre-invoke=test ! -x /usr/lib/arx/dpkg-guard || /usr/lib/arx/dpkg-guard', deb,
                      "el gancho de dpkg, que no estorba si el script falta")
        guard = open(os.path.join(ROOT, "packaging", "dpkg-guard")).read()
        self.assertIn('authorize-upgrade --check upgrade --to "$v"', guard)
        self.assertIn('dpkg-deb -f "$1" Package', guard, "por el paquete, no por el nombre del fichero")
        self.assertNotIn("grep '\\.deb$'", guard, "pista D (HZ#1): «arx.pkg» o el n.º 21 de una lista se saltaban")
        self.assertIn("find -L \"$r\" -name '*.deb'", guard, "dpkg -R sigue enlaces (pista D, HZ#6), sin -type f (HZ#13)")
        self.assertIn("has a line break", guard, "pista D (HZ#8)")
        self.assertIn("/proc/*|/dev/*)", guard, "pista D (HZ#5, HZ#9): /dev/fd/63 o /proc/thread-self/fd/63")
        self.assertIn('readlink -f -- "$1"', guard, "pista D (HZ#11): la ruta real, no su texto")
        self.assertNotIn("-*|\"\") continue", guard, "pista D (HZ#10): dpkg -i -- -viejo.deb se saltaba")
        rpm = open(os.path.join(ROOT, "packaging", "build-rpm.sh")).read()
        self.assertIn('authorize-upgrade --check upgrade --to "$VERSION"', rpm)
        self.assertIn("authorize-upgrade --check remove", rpm)
        for text in (deb, rpm):   # solo «negado» (3) aborta: un Arx roto se puede quitar
            self.assertGreaterEqual(text.count('= 3 ] && exit 1'), 2)


if __name__ == "__main__":
    unittest.main()
