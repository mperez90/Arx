"""0.1.2 · el primer sello de pkgseal solo fija las llaves oficiales de la distribución: una llave plantada en los
llaveros de apt antes de instalar Arx no queda fijada «al primer uso» ni sirve para verificar los demás paquetes; queda
por mirar y la fija quien tenga cuenta. Las de un paquete de llaves de la distribución se fijan cuando ese paquete se
verifica contra las oficiales.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import sys  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "src"))
sys.path.insert(0, HERE)

import _pgptest  # noqa: E402
from test_0112_lim_confianza_manifiestos import Repo, SSHD, make_deb  # noqa: E402

from arx import archivekeys  # noqa: E402
from arx.modules import pkgseal  # noqa: E402

V = "1:9.2p1-2"


class _First(unittest.TestCase):
    def setUp(self):
        self.official = _pgptest.Key(b"\x07" * 32)
        self.r = Repo(self, self.official)            # la llave del repositorio de prueba hace de oficial
        self.planted = _pgptest.Key(b"\x0b" * 32)
        pkgseal._seal_mem.clear()
        pkgseal._bind.update(key=None)
        self.addCleanup(pkgseal._seal_mem.clear)

    def install_signed_by(self, key):
        deb = make_deb("openssh-server", V, "amd64", SSHD)
        self.r.publish(deb, "openssh-server", V, "amd64", key=key)
        self.r.install(deb, "openssh-server", V, "amd64")

    def findings(self):
        return [(f["kind"], f["sev"], f["item"]) for f in pkgseal.findings(known=())]


class APlantedKeyIsNotPinnedAtFirstUse(_First):
    def test_a_key_planted_before_arx_verifies_nothing(self):
        """Root deja una llave suya en trusted.gpg.d antes de instalar Arx y firma con ella el índice: el primer sello
        ya no la fija ni da por firmado lo que ella firma (antes: «tofu», y con ella se verificaba todo lo demás)."""
        self.r.add_key(self.planted, "planted.gpg")
        self.install_signed_by(self.planted)
        self.r.update()
        store = pkgseal.load()
        self.assertEqual(set(store["anchors"]), {self.official.fpr})
        self.assertEqual(store["anchors"][self.official.fpr]["how"], "official")
        self.assertTrue(store["untrusted_keys"][self.planted.fpr]["first"])
        self.assertNotEqual(pkgseal.origin("openssh-server"), "signed")
        self.assertIn(("repo_key_untrusted", "med", f"key|{self.planted.fpr}"), self.findings())

    def test_someone_with_an_account_pins_it(self):
        self.r.add_key(self.planted, "planted.gpg")
        self.install_signed_by(self.planted)
        self.r.update()
        with mock.patch.object(pkgseal, "_accepted", lambda: {f"key|{self.planted.fpr}"}):
            self.r.update()
        store = pkgseal.load()
        self.assertEqual(store["anchors"][self.planted.fpr]["how"], "accepted")
        self.assertNotIn(self.planted.fpr, store.get("untrusted_keys") or {})

    def test_the_official_key_verifies_as_before(self):
        self.install_signed_by(self.official)
        self.r.update()
        self.assertEqual(pkgseal.origin("openssh-server"), "signed")
        self.assertEqual(self.findings(), [])


class TheDistributionKeyringPackage(_First):
    """Una llave que trae el paquete de llaves de la distribución (la rotación entre dos versiones de Arx) y que aún no
    está en la lista: espera a que ese paquete se verifique contra las oficiales y entonces se fija, sin aviso."""

    def setUp(self):
        super().setUp()
        archivekeys.KEYRING_PACKAGES["testdistro"] = ("testdistro-keyring",)
        self.addCleanup(archivekeys.KEYRING_PACKAGES.pop, "testdistro", None)
        self.r.add_key(self.planted, "rotated.gpg")
        self.rotated = os.path.join(self.r.d, "trusted.gpg.d", "rotated.gpg")

    def owner(self, path):
        return "testdistro-keyring" if path == self.rotated else None

    def test_it_waits_and_then_is_pinned(self):
        self.install_signed_by(self.official)
        with mock.patch("arx.modules.provenance.package_of", self.owner):
            self.r.update()
            store = pkgseal.load()
            self.assertIn(self.planted.fpr, store["keyring_wait"])
            self.assertNotIn(self.planted.fpr, store["anchors"])
            self.assertEqual(self.findings(), [])                      # esperando: nada que decir
            with mock.patch.object(pkgseal, "_owned_and_verified",
                                   lambda path, store: "testdistro-keyring:all" if path == self.rotated else None):
                self.r.update()
        store = pkgseal.load()
        self.assertEqual(store["anchors"][self.planted.fpr]["how"], "package:testdistro-keyring:all")
        self.assertNotIn(self.planted.fpr, store.get("keyring_wait") or {})

    def test_a_package_of_another_origin_does_not_count(self):
        """Solo los paquetes de llaves de la distribución: una llave de un paquete cualquiera queda por mirar."""
        self.install_signed_by(self.official)
        with mock.patch("arx.modules.provenance.package_of",
                        lambda path: "otro-paquete" if path == self.rotated else None):
            self.r.update()
        store = pkgseal.load()
        self.assertNotIn(self.planted.fpr, store["anchors"])
        self.assertTrue(store["untrusted_keys"][self.planted.fpr]["first"])


class AnUnknownDistribution(_First):
    def test_without_a_list_the_disk_keys_as_before(self):
        """Una distribución para la que Arx no trae llaves: no hay con qué comparar, se fijan las del disco."""
        self.r.add_key(self.planted, "planted.gpg")
        self.install_signed_by(self.official)
        with mock.patch.object(archivekeys, "host_distro", lambda root="": None):
            self.r.update()
        self.assertEqual(set(pkgseal.load()["anchors"]), {self.official.fpr, self.planted.fpr})


class TheListIsTheOneOfArx(unittest.TestCase):
    def test_the_lists_of_the_supported_distributions(self):
        for distro in ("debian", "ubuntu", "rhel", "rocky", "almalinux", "fedora", "amzn"):
            self.assertTrue(archivekeys.OFFICIAL.get(distro), distro)
            self.assertTrue(archivekeys.KEYRING_PACKAGES.get(distro), distro)
        self.assertTrue(archivekeys.official("04B54C3CDCA79751B16BC6B5225629DF75B188BD", "debian"))   # 13/trixie
        self.assertFalse(archivekeys.official("04B54C3CDCA79751B16BC6B5225629DF75B188BD", "ubuntu"))
        self.assertTrue(archivekeys.keyring_package("debian-archive-keyring", "debian"))


if __name__ == "__main__":
    unittest.main()
