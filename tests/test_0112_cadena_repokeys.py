"""0.1.2 · cadena (revisión S-H4, S-H5, S-H8, O-H3): el servicio pone la base de rpm de acuerdo con las llaves que trae
el paquete, y arx doctor avisa si el llavero de un repositorio no es el de esta versión.

rpm 4.16/4.19 no aprenden subclaves nuevas ni revocaciones de una llave importada, y el %post no puede tocar la base de
rpm. Aquí se prueba la decisión con llaves de verdad (gpg) y las respuestas de rpm; rpm de verdad, en el lab de la
cadena (Rocky 9, Alma 10, AL2023, Fedora). Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _chainkit as ck  # noqa: E402

sys.path.insert(0, os.path.join(ck.ROOT, "src"))
from arx.modules import repokeys  # noqa: E402

pgp = ck.pgp


class FakeRpm:
    """Lo que contestan rpm y rpmkeys (el estado de la base de rpm), y lo que se les pidió."""

    def __init__(self, keys, rpm6=False, delete=True, help_delete=None):
        self.keys = list(keys)         # [(nvr, armada)]
        self.rpm6 = rpm6
        self.delete = delete           # si `rpmkeys --delete <huella>` funciona (rpm 6 sí; rpm 4.19 no)
        self.help_delete = rpm6 if help_delete is None else help_delete
        self.calls = []

    def __call__(self, argv, **kw):
        self.calls.append(list(argv))
        out, rc = "", 0
        if argv[:3] == ["rpm", "-q", "gpg-pubkey"]:
            out = "".join(f"{n}\n{a}\n{repokeys._END}\n" for n, a in self.keys)
            rc = 0 if self.keys else 1
        elif argv[:2] == ["rpmkeys", "--help"]:
            out = "  -d, --delete   Erase keys from RPM keyring\n" if self.help_delete else "  --import\n"
        elif argv[:2] == ["rpmkeys", "--delete"]:
            rc = 0 if self.delete else 1
        return subprocess.CompletedProcess(argv, rc, stdout=out, stderr="")


@unittest.skipUnless(ck.have("gpg", "gpgconf"), "hace falta gpg")
class Upkeep(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.arx = ck.GPG("Arx TEST")
        cls.before = cls.arx.armored()                         # lo que importó el cliente: primaria + subclave A
        cls.arx.run("--quick-add-key", cls.arx.primary, "rsa3072", "sign", "2y")
        cls.after = cls.arx.armored()                          # lo que trae el paquete nuevo: + subclave B
        cls.legacy = ck.GPG("Arx OLD", modern=False)
        cls.other = ck.GPG("Some vendor", modern=False)

    @classmethod
    def tearDownClass(cls):
        for g in (cls.arx, cls.legacy, cls.other):
            g.close()

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.key = os.path.join(self.d, "RPM-GPG-KEY-arx")
        self.retired = os.path.join(self.d, "retired-fingerprints")
        self.cache = os.path.join(self.d, "cache")
        os.makedirs(os.path.join(self.cache, "arx-6a1b2c"))
        os.makedirs(os.path.join(self.cache, "baseos-1234"))
        self.records = []

    def package(self, armored, retired=()):
        with open(self.key, "w") as f:
            f.write(armored)
        with open(self.retired, "w") as f:
            f.write("# retiradas\n" + "".join(r + "\n" for r in retired))

    def run_upkeep(self, fake):
        return repokeys.upkeep(run=fake, record=self.records.append, rpm_key=self.key, retired_path=self.retired,
                               caches=(self.cache,), which=lambda name: "/usr/bin/" + name)

    def test_a_new_subkey_in_the_package_reimports_the_key_and_empties_dnf_s_cache(self):
        """S-H4: el cliente importó la llave con la subclave A; el paquete trae A+B: sin esto, rpm 4.x nunca sabría de
        B y lo que firme B (el relevo) no se instalaría."""
        self.package(self.after)
        fake = FakeRpm([("gpg-pubkey-0cd05c14-6b1f616d", self.before), ("gpg-pubkey-other-1", self.other.armored())])
        done = self.run_upkeep(fake)
        self.assertIn(["rpm", "-e", "gpg-pubkey-0cd05c14-6b1f616d"], fake.calls)
        self.assertIn(["rpmkeys", "--import", self.key], fake.calls)
        self.assertFalse([c for c in fake.calls if c[:2] == ["rpm", "-e"] and c[2] == "gpg-pubkey-other-1"])
        self.assertFalse(os.path.exists(os.path.join(self.cache, "arx-6a1b2c")))   # el llavero de repo_gpgcheck
        self.assertTrue(os.path.exists(os.path.join(self.cache, "baseos-1234")))   # lo de otros, intacto
        self.assertTrue(done)
        self.assertEqual(self.records[0]["kind"], "repo_keys")

    def test_nothing_to_do_when_the_database_already_has_the_package_s_key(self):
        self.package(self.after)
        fake = FakeRpm([("gpg-pubkey-a-1", self.after)])
        self.assertEqual(self.run_upkeep(fake), [])
        self.assertEqual([c for c in fake.calls if c[0] == "rpm" and c[1] == "-e"], [])
        self.assertTrue(os.path.exists(os.path.join(self.cache, "arx-6a1b2c")))
        self.assertEqual(self.records, [])

    def test_a_subkey_revoked_and_dropped_from_the_package_leaves_the_database(self):
        """S-H5: el paquete trae la llave sin la subclave revocada; la base de rpm aún confía en ella: fuera."""
        stripped = pgp.armor(pgp.strip_revoked_subkeys(pgp.dearmor(self.before)))    # «sin A»: solo la primaria
        g = ck.GPG("Arx REV")
        self.addCleanup(g.close)
        g.run("--quick-add-key", g.primary, "rsa3072", "sign", "2y")
        imported = g.armored()
        g.revoke_subkey(g.fprs()[1])
        self.package(pgp.armor(pgp.strip_revoked_subkeys(pgp.dearmor(g.armored()))))
        fake = FakeRpm([("gpg-pubkey-rev-1", imported)])
        self.run_upkeep(fake)
        self.assertIn(["rpm", "-e", "gpg-pubkey-rev-1"], fake.calls)
        self.assertIn(["rpmkeys", "--import", self.key], fake.calls)
        self.assertTrue(stripped)

    def test_a_retired_arx_key_is_removed_and_nothing_is_imported_for_it(self):
        """S-H8: al acabar la transición, la llave heredada sale de la base de rpm (rpm 4.x no aprende revocaciones)."""
        self.package(self.after, retired=[self.legacy.primary])
        fake = FakeRpm([("gpg-pubkey-a-1", self.after), ("gpg-pubkey-old-1", self.legacy.armored())])
        self.run_upkeep(fake)
        self.assertIn(["rpm", "-e", "gpg-pubkey-old-1"], fake.calls)
        self.assertNotIn(["rpmkeys", "--import", self.key], fake.calls)

    def test_rpm_6_deletes_by_fingerprint(self):
        self.package(self.after)
        nvr = f"gpg-pubkey-{self.arx.primary.lower()}-6b1f616d"        # en rpm 6, la «versión» es la huella entera
        fake = FakeRpm([(nvr, self.before)], rpm6=True)
        self.run_upkeep(fake)
        self.assertIn(["rpmkeys", "--delete", self.arx.primary.lower()], fake.calls)
        self.assertFalse([c for c in fake.calls if c[:2] == ["rpm", "-e"]])

    def test_rpm_4_19_never_deletes_by_short_id(self):
        """S-N4: en rpm 4.19 `rpmkeys --delete` toma el id corto, y otra llave con el mismo id corto se iría también.
        Solo por huella entera; si no vale (4.19), `rpm -e` del paquete gpg-pubkey exacto."""
        self.package(self.after)
        nvr = f"gpg-pubkey-{self.arx.primary.lower()[-8:]}-6b1f616d"
        fake = FakeRpm([(nvr, self.before)], delete=False, help_delete=True)
        self.run_upkeep(fake)
        deletes = [c for c in fake.calls if c[:2] == ["rpmkeys", "--delete"]]
        self.assertEqual(deletes, [["rpmkeys", "--delete", self.arx.primary.lower()]])
        self.assertIn(["rpm", "-e", nvr], fake.calls)

    def test_an_ambiguous_gpg_pubkey_is_never_erased(self):
        """S-N4: dos gpg-pubkey con el mismo nombre (mismo id corto y fecha): `rpm -e` se llevaría las dos."""
        self.package(self.after)
        fake = FakeRpm([("gpg-pubkey-0cd05c14-6b1f616d", self.before),
                        ("gpg-pubkey-0cd05c14-6b1f616d", self.other.armored())])
        self.run_upkeep(fake)
        self.assertFalse([c for c in fake.calls if c[:2] == ["rpm", "-e"]])

    def test_a_retired_fingerprint_of_another_vendor_is_never_removed(self):
        """S-N3: retired-keys.txt lo escribe quien hace commit; una huella de otro proveedor (la de Red Hat, por
        ejemplo) no sale de la base de rpm: solo se quita una gpg-pubkey cuyo UID es de Arx."""
        self.package(self.after, retired=[self.other.primary, self.legacy.primary])
        fake = FakeRpm([("gpg-pubkey-a-1", self.after), ("gpg-pubkey-vendor-1", self.other.armored()),
                        ("gpg-pubkey-old-1", self.legacy.armored())])
        self.run_upkeep(fake)
        self.assertNotIn(["rpm", "-e", "gpg-pubkey-vendor-1"], fake.calls)
        self.assertIn(["rpm", "-e", "gpg-pubkey-old-1"], fake.calls)

    def test_without_rpm_or_the_package_key_it_does_nothing(self):
        fake = FakeRpm([("gpg-pubkey-x-1", self.before)])
        self.assertEqual(repokeys.upkeep(run=fake, rpm_key=self.key, which=lambda n: "/usr/bin/" + n), [])
        self.package(self.after)
        self.assertEqual(repokeys.upkeep(run=fake, rpm_key=self.key, which=lambda n: None), [])
        self.assertEqual(fake.calls, [])


class DoctorStatus(unittest.TestCase):
    """O-H3: arx doctor avisa si el llavero del repositorio no es el de esta versión."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.apt, self.pkg = os.path.join(self.d, "apt.gpg"), os.path.join(self.d, "pkg.gpg")

    def status(self):
        return repokeys.status(apt_keyring=self.apt, apt_pkg=self.pkg, dnf_keyfile=os.path.join(self.d, "none"),
                               rpm_key=os.path.join(self.d, "none"), dnf_repofile=os.path.join(self.d, "arx.repo"))

    def test_an_arx_repo_that_takes_the_key_from_the_network_warns(self):
        """S-H6: el arx.repo de Pages de antes de 0.1.2 (gpgkey=https) se avisa; no se migra solo."""
        with open(os.path.join(self.d, "arx.repo"), "w") as f:
            f.write("[arx]\nbaseurl=https://mperez90.github.io/Arx/rpm\ngpgkey=https://mperez90.github.io/Arx/"
                    "arx-archive-keyring.asc\n")
        state, detail, fix = self.status()
        self.assertEqual(state, "warn")
        self.assertIn("de la red", detail)
        self.assertIn("ARX_FROM=repo sh install.sh", fix)

    def test_no_repository_is_fine(self):
        self.assertEqual(self.status()[0], "ok")

    def test_a_keyring_that_is_not_the_package_s_warns(self):
        with open(self.pkg, "wb") as f:
            f.write(b"\x99new")
        with open(self.apt, "wb") as f:
            f.write(b"\x99old")
        state, detail, fix = self.status()
        self.assertEqual(state, "warn")
        self.assertIn("apt", detail)
        self.assertIn(self.pkg, fix)
        with open(self.apt, "wb") as f:
            f.write(b"\x99new")
        self.assertEqual(self.status()[0], "ok")

    def test_doctor_and_the_service_use_it(self):
        with open(os.path.join(ck.ROOT, "src", "arx", "modules", "doctor.py")) as f:
            self.assertIn('("repo_keys", check_repo_keys)', f.read())
        with open(os.path.join(ck.ROOT, "src", "arx", "modules", "guard.py")) as f:
            self.assertIn("repokeys.upkeep_due(record=response.record)", f.read())


if __name__ == "__main__":
    unittest.main()
