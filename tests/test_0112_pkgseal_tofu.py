"""0.1.2 · pkgseal fija solo las llaves de la distribución (las oficiales que Arx trae en su paquete firmado, las de un
paquete de llaves de la distribución verificado contra ellas, las de Arx) y deja por mirar todas las demás, con un aviso
que nunca falta: una llave plantada antes de instalar Arx, una metida en un llavero de la distribución, la de un
repositorio de terceros. La distribución no se decide por os-release, que root edita.
Corre con:  python3 scripts/run_tests.py
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from types import SimpleNamespace  # noqa: E402
from unittest import mock  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "src"))
sys.path.insert(0, HERE)

import _pgptest  # noqa: E402
from test_0112_lim_confianza_manifiestos import Repo, SSHD, make_deb  # noqa: E402

from arx import archivekeys, openpgp  # noqa: E402
from arx.modules import pkgseal  # noqa: E402

V = "1:9.2p1-2"


class _Base(unittest.TestCase):
    def setUp(self):
        self.official = _pgptest.Key(b"\x07" * 32)
        self.r = Repo(self, self.official)            # la llave del repositorio de prueba hace de oficial
        self.planted = _pgptest.Key(b"\x0b" * 32)
        pkgseal._seal_mem.clear()
        pkgseal._bind.update(key=None)
        self.addCleanup(pkgseal._seal_mem.clear)
        archivekeys.KEYRING_PACKAGES["testdistro"] = ("testdistro-keyring",)
        self.addCleanup(archivekeys.KEYRING_PACKAGES.pop, "testdistro", None)

    def sshd(self, key=None):
        deb = make_deb("openssh-server", V, "amd64", SSHD)
        self.r.publish(deb, "openssh-server", V, "amd64", key=key)
        self.r.install(deb, "openssh-server", V, "amd64")

    def keyring_pkg(self, name, files, version="2025.1", publish=True, key=None):
        deb = make_deb(name, version, "all", files)
        if publish:
            self.r.publish(deb, name, version, "all", key=key)
        self.r.install(deb, name, version, "all")

    def passes(self, n=1):
        for _ in range(n):
            self.r.update()

    def findings(self):
        return [(f["kind"], f["sev"], f["item"]) for f in pkgseal.findings(known=())]

    def sev(self, fpr):
        return [s for _k, s, i in self.findings() if i == f"key|{fpr}"]

    def owned_by(self, mapping):
        return mock.patch("arx.modules.provenance.package_of", lambda p: mapping.get(p))


class APlantedKeyIsNotPinnedAtFirstUse(_Base):
    def test_a_key_planted_before_arx_verifies_nothing(self):
        """Root deja su llave en los llaveros antes de instalar Arx y firma con ella el índice: no se fija ni da por
        firmado lo que ella firma; queda por mirar, en medio."""
        self.r.add_key(self.planted, "planted.gpg")
        self.sshd(self.planted)
        self.passes()
        store = pkgseal.load()
        self.assertEqual(set(store["anchors"]), {self.official.fpr})
        self.assertEqual(store["anchors"][self.official.fpr]["how"], "official")
        self.assertNotEqual(pkgseal.origin("openssh-server"), "signed")
        self.assertEqual(self.sev(self.planted.fpr), ["med"])

    def test_it_stays_medium_on_the_next_passes(self):
        """H1: la pasada siguiente no reescribe la entrada: conserva «first» (y su fecha) y el aviso sigue en medio."""
        self.r.add_key(self.planted, "planted.gpg")
        self.sshd()
        self.passes()
        since = pkgseal.load()["untrusted_keys"][self.planted.fpr]["since"]
        with mock.patch.object(pkgseal.time, "time", lambda: 9_999_999_999.0):
            self.passes(2)
        entry = pkgseal.load()["untrusted_keys"][self.planted.fpr]
        self.assertEqual((entry.get("first"), entry["since"]), (True, since))
        self.assertEqual(self.sev(self.planted.fpr), ["med"])

    def test_someone_with_an_account_pins_it(self):
        self.r.add_key(self.planted, "planted.gpg")
        self.sshd(self.planted)
        self.passes()
        with mock.patch.object(pkgseal, "_accepted", lambda: {f"key|{self.planted.fpr}"}):
            self.passes()
        store = pkgseal.load()
        self.assertEqual(store["anchors"][self.planted.fpr]["how"], "accepted")
        self.assertNotIn(self.planted.fpr, store.get("untrusted_keys") or {})


class TheDistributionKeyringPackage(_Base):
    """Las llaves de un llavero de un paquete de llaves de la distribución esperan a que ese paquete quede verificado
    contra una llave oficial y el fichero sea el que trajo; si no puede ser, quedan por mirar (H2). Nunca en silencio."""

    def test_a_genuine_rotation_is_pinned_without_noise(self):
        rotated = _pgptest.Key(b"\x0c" * 32)
        kr = os.path.join(self.r.d, "trusted.gpg.d", "testdistro-rotated.gpg")
        self.keyring_pkg("testdistro-keyring", {kr.lstrip("/"): rotated.keyring()})
        with open(kr, "wb") as f:
            f.write(rotated.keyring())
        self.sshd()
        with self.owned_by({kr: "testdistro-keyring"}):
            self.passes()
            self.assertIn(rotated.fpr, pkgseal.load()["keyring_wait"])
            self.assertEqual(self.findings(), [])               # esperando: nada que decir
            self.passes()
        store = pkgseal.load()
        self.assertEqual(store["anchors"][rotated.fpr]["how"], "package:testdistro-keyring")
        self.assertEqual(self.findings(), [])

    def test_a_key_added_to_the_package_file_is_said(self):
        """H2.1: root añade su llave al llavero del paquete (sin tocar el .md5sums): el paquete sigue «signed», pero el
        fichero no es el que trajo."""
        rotated = _pgptest.Key(b"\x0c" * 32)
        kr = os.path.join(self.r.d, "trusted.gpg.d", "testdistro-rotated.gpg")
        self.keyring_pkg("testdistro-keyring", {kr.lstrip("/"): rotated.keyring()})
        with open(kr, "wb") as f:
            f.write(rotated.keyring() + self.planted.keyring())
        self.sshd()
        with self.owned_by({kr: "testdistro-keyring"}):
            self.passes(2)
            self.assertEqual(pkgseal.origin("testdistro-keyring"), "signed")
        store = pkgseal.load()
        self.assertNotIn(self.planted.fpr, store["anchors"])
        self.assertIn(self.planted.fpr, store["untrusted_keys"])           # por mirar ya, no esperando
        self.assertNotIn(self.planted.fpr, store.get("keyring_wait") or {})
        self.assertEqual(self.sev(self.planted.fpr), ["med"])

    def test_a_file_the_package_does_not_describe_is_said(self):
        """H2.2: un fichero que su paquete no describe (ni en su .md5sums ni en sus Conffiles sellados): una ruta
        puesta a mano en su lista."""
        planted_file = os.path.join(self.r.d, "trusted.gpg.d", "testdistro-archive-extra.gpg")
        self.r.add_key(self.planted, "testdistro-archive-extra.gpg")
        self.keyring_pkg("testdistro-keyring", {"usr/share/doc/testdistro-keyring/README": b"x\n"})
        self.sshd()
        with self.owned_by({planted_file: "testdistro-keyring"}):
            self.passes(3)
        self.assertNotIn(self.planted.fpr, pkgseal.load()["anchors"])
        self.assertEqual(self.sev(self.planted.fpr), ["med"])

    def test_a_conffile_of_the_package_counts_when_sealed(self):
        """Los /etc/apt/trusted.gpg.d/debian-archive-*.asc son conffiles: valen por los Conffiles sellados; uno
        cambiado, no."""
        rotated = _pgptest.Key(b"\x0c" * 32)
        kr = os.path.join(self.r.d, "trusted.gpg.d", "testdistro-archive.asc")
        with open(kr, "wb") as f:
            f.write(rotated.keyring())
        import hashlib
        conf = {kr.lstrip("/"): hashlib.md5(rotated.keyring()).hexdigest()}
        deb = make_deb("testdistro-keyring", "2025.1", "all", {"usr/share/doc/testdistro-keyring/README": b"x\n"})
        self.r.publish(deb, "testdistro-keyring", "2025.1", "all")
        self.r.install(deb, "testdistro-keyring", "2025.1", "all", conffiles=conf)
        self.sshd()
        with self.owned_by({kr: "testdistro-keyring"}), \
                mock.patch.object(pkgseal, "conffiles_ok", lambda pkg: True):
            self.passes(2)
        self.assertEqual(pkgseal.load()["anchors"][rotated.fpr]["how"], "package:testdistro-keyring")

    def test_a_fake_keyring_package_is_said(self):
        """H2.3: un paquete «de llaves» hecho por root (dpkg -i, una versión que ningún índice sirve): «local»."""
        planted_file = os.path.join(self.r.d, "trusted.gpg.d", "testdistro-archive-2099.gpg")
        self.r.add_key(self.planted, "testdistro-archive-2099.gpg")
        with open(planted_file, "rb") as f:
            data = f.read()
        genuine = make_deb("testdistro-keyring", "2025.1", "all", {"usr/share/doc/testdistro-keyring/README": b"x\n"})
        self.r.publish(genuine, "testdistro-keyring", "2025.1", "all")
        self.keyring_pkg("testdistro-keyring", {planted_file.lstrip("/"): data}, version="2099.1", publish=False)
        self.sshd()
        with self.owned_by({planted_file: "testdistro-keyring"}):
            self.passes(2)
            self.assertEqual(pkgseal.origin("testdistro-keyring"), "local")
        store = pkgseal.load()
        self.assertNotIn(self.planted.fpr, store["anchors"])
        self.assertIn(self.planted.fpr, store["untrusted_keys"])           # por mirar ya, no esperando
        self.assertNotIn(self.planted.fpr, store.get("keyring_wait") or {})
        self.assertEqual(self.sev(self.planted.fpr), ["med"])

    def test_waiting_is_seen_at_once_and_said_after_the_next_full_pass(self):
        """Observación de rev-pkgtofu2: nada espera en silencio. La llave que espera a su paquete sale al momento en
        `arx status`; si sigue esperando tras la pasada completa siguiente, aviso medio."""
        kr = os.path.join(self.r.d, "trusted.gpg.d", "testdistro-rotated.gpg")
        self.r.add_key(self.planted, "testdistro-rotated.gpg")
        self.sshd()
        with self.owned_by({kr: "testdistro-keyring"}):
            self.passes()
            self.assertIn(self.planted.fpr, pkgseal.load()["keyring_wait"])
            self.assertEqual(self.findings(), [])
            self.assertTrue(any(self.planted.fpr[-16:] in line for line in pkgseal.waiting_lines()))
            self.passes()
        self.assertEqual(self.sev(self.planted.fpr), ["med"])

    def test_a_pass_that_left_a_transaction_for_later_does_not_count(self):
        """Una pasada que no llegó a verificar algo de una transacción (sin su .deb a mano, por el tope) no es completa."""
        from arx.modules import aptchain
        self.sshd()
        self.passes()
        n = pkgseal.load()["full_passes"]
        deb = make_deb("openssh-server", "1:9.3p1-1", "amd64", SSHD)
        self.r.install(deb, "openssh-server", "1:9.3p1-1", "amd64")         # una transacción nueva, por verificar
        with mock.patch.object(pkgseal, "VERIFY_PER_RUN", 0), \
                mock.patch.object(aptchain, "local_debs", lambda *a, **k: []):
            self.passes()
        self.assertEqual(pkgseal.load()["full_passes"], n)
        self.passes()
        self.assertEqual(pkgseal.load()["full_passes"], n + 1)


class TheDistributionIsNotWhatOsReleaseSays(unittest.TestCase):
    """H3: root edita o borra os-release antes de instalar Arx: la distribución sale de las huellas oficiales presentes y
    del gestor de paquetes, y nunca se vuelve a fijar todo al primer uso en silencio."""

    def root_with(self, text):
        d = tempfile.mkdtemp(prefix="osr-")
        self.addCleanup(shutil.rmtree, d, True)
        os.makedirs(os.path.join(d, "etc"))
        if text is not None:
            with open(os.path.join(d, "etc", "os-release"), "w") as f:
                f.write(text)
        return d

    def test_the_official_keys_present_decide(self):
        debian = ["04B54C3CDCA79751B16BC6B5225629DF75B188BD"]   # Debian 13, en los llaveros
        for text in ('ID=debian-custom\nID_LIKE=debian\n', 'NAME="Debian"\n', None, 'ID=fedora\n', 'ID=ubuntu\n'):
            self.assertEqual(archivekeys.resolve(debian, "dpkg", self.root_with(text))[0], ("debian",), text)

    def test_without_official_keys_the_package_manager_family(self):
        use, how, rid = archivekeys.resolve([], "dpkg", self.root_with("ID=linuxmint\n"))
        self.assertEqual((use, how, rid), (("debian", "ubuntu"), "family", "linuxmint"))
        self.assertEqual(archivekeys.resolve([], "rpm", self.root_with("ID=rocky\n"))[:2], (("rocky",), "os-release"))
        self.assertEqual(archivekeys.resolve([], "rpm", self.root_with(None))[0], archivekeys.FAMILY["rpm"])

    def test_usr_lib_os_release_when_etc_has_no_id(self):
        d = self.root_with('NAME="x"\n')
        os.makedirs(os.path.join(d, "usr", "lib"))
        with open(os.path.join(d, "usr", "lib", "os-release"), "w") as f:
            f.write("ID=ubuntu\n")
        self.assertEqual(archivekeys.host_distro(d), "ubuntu")


class AnUnknownIdIsSaid(_Base):
    def test_never_tofu_and_said(self):
        self.r.add_key(self.planted, "planted.gpg")
        self.sshd()
        with mock.patch.object(archivekeys, "os_release_id", lambda root="": "debian-custom"):
            self.passes()
            found = self.findings()
        store = pkgseal.load()
        self.assertNotIn(self.planted.fpr, store["anchors"])                 # nunca al primer uso
        self.assertNotIn("tofu", {a["how"] for a in store["anchors"].values()})
        self.assertIn(("pkg_distro_unknown", "med", "distro|debian-custom"), found)


class TheKeysOfArx(_Base):
    def test_the_arx_repository_key_is_official(self):
        """H4: la llave de los repositorios de Arx (la que pone install.sh, de ningún paquete) va en el paquete firmado de
        Arx: oficial en toda distribución, no «por mirar»."""
        with open(os.path.join(ROOT, "packaging", "arx-archive-keyring.asc")) as fh:
            blob = openpgp.dearmor(fh.read())
        fpr = openpgp.keyring_fprs(blob)[0]
        with open(os.path.join(self.r.d, "trusted.gpg.d", "arx-archive-keyring.gpg"), "wb") as f:
            f.write(blob)
        self.sshd()
        self.passes()
        self.assertEqual(self.sev(fpr), [])
        self.assertEqual(pkgseal.load()["anchors"][fpr]["how"], "official")

    def test_the_list_follows_the_published_keyring(self):
        sys.path.insert(0, os.path.join(ROOT, "packaging"))
        import pgp
        keys = pgp.parse(pgp.read_keyring(pgp.KEYRING))
        self.assertEqual(set(archivekeys.ARX), {k.fpr for k in keys if not k.revoked})
        stale = pgp.ARXKEYS_MARK.sub(lambda m: m.group(1) + m.group(3), open(
            os.path.join(ROOT, "src", "arx", "archivekeys.py"), encoding="utf-8").read())
        self.assertNotEqual(pgp._archivekeys(stale, keys), stale)            # sync la vuelve a escribir


class TheListCountsOnEveryPass(_Base):
    def test_an_official_key_that_arrives_later_is_pinned(self):
        """H5: pro attach después de instalar Arx, una llave nueva de la distribución: oficial también después."""
        self.sshd()
        self.passes()
        esm = _pgptest.Key(b"\x0d" * 32)
        archivekeys.OFFICIAL["testdistro"][esm.fpr] = "Pro ESM Apps de prueba"
        self.r.add_key(esm, "ubuntu-pro-esm-apps.gpg")
        self.passes()
        self.assertEqual(pkgseal.load()["anchors"][esm.fpr]["how"], "official")
        self.assertEqual(self.sev(esm.fpr), [])


class OnlyTheDistributionKeysAreAdoptedSilently(_Base):
    """Observación de la revisión: la llave que trae un paquete verificado se fija sin aviso solo si a ese paquete lo
    firmó la distribución; la de un paquete de un repositorio de terceros (aceptado) queda por mirar."""

    def setUp(self):
        super().setUp()
        self.third = _pgptest.Key(b"\x0e" * 32)
        self.newkey = _pgptest.Key(b"\x0f" * 32)
        self.kr = os.path.join(self.r.d, "trusted.gpg.d", "vendor-keyring.gpg")

    def install_vendor_keyring(self, signer):
        self.keyring_pkg("vendor-keyring", {self.kr.lstrip("/"): self.newkey.keyring()}, key=signer)
        with open(self.kr, "wb") as f:
            f.write(self.newkey.keyring())

    def test_from_a_package_the_distribution_signed(self):
        """rev-pkgtofu2 (N1): la distribución firma también paquetes que llevan llaves de otros como datos
        (debian-keyring, distribution-gpg-keys). Lo que no es un paquete de llaves de la distribución queda por mirar,
        con «via», en medio, aunque lo firme ella."""
        self.sshd()
        self.passes()
        self.install_vendor_keyring(self.official)
        with self.owned_by({self.kr: "vendor-keyring"}):
            self.passes(2)
            self.assertEqual(pkgseal.origin("vendor-keyring"), "signed")
        store = pkgseal.load()
        self.assertNotIn(self.newkey.fpr, store["anchors"])
        self.assertEqual(store["untrusted_keys"][self.newkey.fpr]["via"], "vendor-keyring")
        self.assertEqual(self.sev(self.newkey.fpr), ["med"])

    def test_from_the_keyring_package_of_the_distribution(self):
        """Lo que trae un paquete de llaves de la distribución, firmado por ella: sin aviso."""
        archivekeys.KEYRING_PACKAGES["testdistro"] = ("testdistro-keyring", "vendor-keyring")
        self.sshd()
        self.passes()
        self.install_vendor_keyring(self.official)
        with self.owned_by({self.kr: "vendor-keyring"}):
            self.passes(2)
        self.assertEqual(pkgseal.load()["anchors"][self.newkey.fpr]["how"], "package:vendor-keyring")
        self.assertEqual(self.sev(self.newkey.fpr), [])

    def test_the_epel_chain_stops_at_epel_release(self):
        """En Rocky y Alma la llave de EPEL se fija por epel-release; un paquete de EPEL que no es de llaves
        (distribution-gpg-keys) no adopta nada sin aviso por estar firmado con ella."""
        epel = _pgptest.Key(b"\x10" * 32)
        anchors = {epel.fpr: {"files": ["/etc/pki/rpm-gpg/RPM-GPG-KEY-EPEL-9"], "how": "package:epel-release"}}
        archivekeys.KEYRING_PACKAGES["testdistro"] = ("testdistro-keyring", "epel-release")
        with self.owned_by({"/k": "distribution-gpg-keys"}), \
                mock.patch.object(pkgseal, "_package_signers", lambda owner, pkgs: (True, [epel.fpr])), \
                mock.patch.object(pkgseal, "_file_from_package", lambda path, owner: True):
            self.assertEqual(pkgseal._key_package(["/k"], {}, anchors, ("testdistro",)),
                             ("distribution-gpg-keys", False))
        with self.owned_by({"/k": "epel-release"}), \
                mock.patch.object(pkgseal, "_package_signers", lambda owner, pkgs: (True, [epel.fpr])), \
                mock.patch.object(pkgseal, "_file_from_package", lambda path, owner: True):
            self.assertEqual(pkgseal._key_package(["/k"], {}, anchors, ("testdistro",)), ("epel-release", True))
        for owner, want in (("epel-release", True), ("distribution-gpg-keys", False)):   # un sello de antes, sin «by»
            with self.owned_by({"/k": owner}), \
                    mock.patch.object(pkgseal, "_package_signers", lambda o, pkgs: (True, [])), \
                    mock.patch.object(pkgseal, "_file_from_package", lambda path, o: True):
                self.assertEqual(pkgseal._key_package(["/k"], {}, anchors, ("testdistro",)), (owner, want))

    def test_from_a_third_party_repository(self):
        self.r.add_key(self.third, "third.gpg")
        self.sshd()
        with mock.patch.object(pkgseal, "_accepted", lambda: {f"key|{self.third.fpr}"}):
            self.passes()
            self.install_vendor_keyring(self.third)
            with self.owned_by({self.kr: "vendor-keyring"}):
                self.passes(2)
                self.assertEqual(pkgseal.origin("vendor-keyring"), "signed")
        store = pkgseal.load()
        self.assertNotIn(self.newkey.fpr, store["anchors"])
        self.assertEqual(store["untrusted_keys"][self.newkey.fpr]["via"], "vendor-keyring")
        self.assertEqual(self.sev(self.newkey.fpr), ["med"])


class TheDistributionOfTheSeal(_Base):
    """rev-pkgtofu2 (N3): la distribución resuelta en el primer sello queda en el sello (y en el registro). Si después
    las llaves y os-release dicen otra, no se fija nada por la lista de la otra y se dice en alto."""

    def setUp(self):
        super().setUp()
        self.other = _pgptest.Key(b"\x23" * 32)
        fam = {"dpkg": ("testdistro", "otherdistro"), "rpm": ("testdistro", "otherdistro")}
        for p in (mock.patch.object(archivekeys, "FAMILY", fam),
                  mock.patch.dict(archivekeys.OFFICIAL, {"otherdistro": {self.other.fpr: "otra distribución"}})):
            p.start()
            self.addCleanup(p.stop)

    def switch(self):
        self.sshd()
        self.passes()
        self.r.add_key(self.other, "otherdistro-archive.gpg")
        with mock.patch.object(archivekeys, "os_release_id", lambda root="": "otherdistro"):
            self.passes()
            return pkgseal.load(), self.findings()

    def test_a_switch_after_the_seal_is_said_and_pins_nothing(self):
        store, found = self.switch()
        self.assertEqual(store["distro"]["use"], ["testdistro"])
        self.assertEqual(store["distro"]["sealed"], ["testdistro"])
        self.assertNotIn(self.other.fpr, store["anchors"])
        self.assertIn(("pkg_distro_changed", "high", "distro_change|otherdistro"), found)
        self.assertEqual(self.sev(self.other.fpr), ["high"])                 # su llave, por mirar
        self.assertEqual(pkgseal.last_seal()["distro"], ["testdistro"])

    def test_accepted_with_an_account(self):
        self.switch()
        with mock.patch.object(pkgseal, "_accepted", lambda: {"distro_change|otherdistro"}), \
                mock.patch.object(archivekeys, "os_release_id", lambda root="": "otherdistro"):
            self.passes()
            store = pkgseal.load()
            found = self.findings()
        self.assertEqual(store["distro"]["sealed"], ["otherdistro"])
        self.assertEqual(store["anchors"][self.other.fpr]["how"], "official")
        self.assertNotIn("pkg_distro_changed", {k for k, _s, _i in found})

    def test_official_keys_of_two_distributions_at_the_first_seal(self):
        self.r.add_key(self.other, "otherdistro-archive.gpg")
        self.sshd()
        with mock.patch.object(archivekeys, "os_release_id", lambda root="": "testdistro"):
            self.passes()
            found = self.findings()
        self.assertIn(("pkg_distro_mixed", "med", "distro_mixed|testdistro+otherdistro"), found)
        self.assertEqual(pkgseal.load()["distro"]["use"], ["testdistro"])
        self.assertEqual(self.sev(self.other.fpr), ["med"])

    def test_a_seal_from_before_gets_its_distribution(self):
        """Un sello de una versión anterior (sin la distribución en el registro): la pasada siguiente lo vuelve a sellar
        con ella."""
        self.sshd()
        self.passes()
        st = pkgseal.load()
        st["distro"].pop("sealed")
        pkgseal._save(st, said=True)
        for k in list(pkgseal._seal_mem):
            pkgseal._seal_mem[k] = {**pkgseal._seal_mem[k], "distro": None}
        root = st["root"]
        pkgseal._rv_started[0] = True
        with mock.patch.object(pkgseal, "REVERIFY_PER_RUN", 0):   # una pasada en la que nada más cambia la raíz
            self.passes()
        self.assertEqual(pkgseal.load()["root"], root)
        self.assertEqual(pkgseal.last_seal()["distro"], ["testdistro"])

    def test_the_distribution_of_the_record_rules_over_the_file(self):
        """La del registro encadenado manda: cambiar la del fichero no hace pasar el cambio."""
        self.sshd()
        self.passes()
        st = pkgseal.load()
        st["distro"]["sealed"] = ["otherdistro"]
        pkgseal._save(st, said=True)
        self.r.add_key(self.other, "otherdistro-archive.gpg")
        with mock.patch.object(archivekeys, "os_release_id", lambda root="": "otherdistro"):
            self.passes()
            found = self.findings()
        self.assertNotIn(self.other.fpr, pkgseal.load()["anchors"])
        self.assertIn(("pkg_distro_changed", "high", "distro_change|otherdistro"), found)

    def test_fewer_distributions_is_not_a_change(self):
        """Sin llaves oficiales al sellar se usa la familia entera; cuando aparecen las de una, no es un cambio."""
        os.unlink(os.path.join(self.r.d, "trusted.gpg.d", "test.gpg"))
        self.sshd()
        with mock.patch.object(archivekeys, "os_release_id", lambda root="": None):
            self.passes()
            self.assertEqual(pkgseal.load()["distro"]["sealed"], ["otherdistro", "testdistro"])
            self.r.add_key(self.official, "test.gpg")
            self.passes()
            found = self.findings()
        self.assertEqual(pkgseal.load()["distro"]["sealed"], ["testdistro"])
        self.assertNotIn("pkg_distro_changed", {k for k, _s, _i in found})


class OnRpm(_Base):
    """En rpm pkgseal no guarda registros de paquetes: los paquetes de llaves y kubelet se verifican por su cabecera
    (rpmtrust), y las llaves que dnf importa en el primer sello quedan por mirar en medio."""

    def rpm(self, files, imported=()):
        from arx.modules import pkgscripts, repokeys, rpmtrust
        return [mock.patch.object(pkgseal, "_backend", lambda: "rpm"),
                mock.patch.object(pkgseal, "STATUS", os.path.join(self.r.d, "no-dpkg-status")),
                mock.patch.object(rpmtrust, "repo_key_files", files),
                mock.patch.object(pkgscripts, "rpm_sweep", lambda *a, **k: None),   # la base de rpm del equipo no cuenta
                mock.patch.object(rpmtrust, "unsigned_repos", lambda: []),
                mock.patch.object(repokeys, "imported", lambda run=None: list(imported))]

    def run_with(self, patches, n=1):
        for p in patches:
            p.start()
        try:
            self.passes(n)
            return self.findings(), pkgseal.load()
        finally:
            for p in reversed(patches):
                p.stop()

    def test_imported_keys_at_the_first_seal_are_medium(self):
        """H1 (rpm): docker-ce o pkgs.k8s.io (gpgkey=https://, dnf las importa solo): medio, como en apt."""
        imported = [("gpg-pubkey-503dbec8-65000000", SimpleNamespace(fpr=self.planted.fpr))]
        found, _store = self.run_with(self.rpm(lambda: [os.path.join(self.r.d, "trusted.gpg.d", "test.gpg")],
                                               imported))
        self.assertEqual([s for _k, s, i in found if i == f"key|{self.planted.fpr}"], ["med"])

    def keyring_header(self, good: bool):
        from arx.modules import rpmtrust
        tg = os.path.join(self.r.d, "trusted.gpg.d")
        kr = os.path.join(tg, "RPM-GPG-KEY-testdistro-aux")
        with open(kr, "wb") as f:
            f.write(self.planted.keyring())
        files = lambda: sorted(os.path.join(tg, n) for n in os.listdir(tg))  # noqa: E731
        header = SimpleNamespace()
        verified = SimpleNamespace(primary=self.official.fpr)
        extra = [self.owned_by({kr: "testdistro-keyring"}),
                 mock.patch.object(rpmtrust, "_headers", lambda pkg: [header] if pkg == "testdistro-keyring" else []),
                 mock.patch.object(rpmtrust, "header_verified", lambda h, certs=None: verified if good else None),
                 mock.patch.object(rpmtrust, "intact", lambda path, pkg, variants=None: True if good else None)]
        _found, store = self.run_with(self.rpm(files) + extra, n=2)
        self.assertEqual(store.get("pkgs"), {})
        return store

    def test_a_keyring_package_is_verified_by_its_header(self):
        """H5 (rpm): la llave que trae rocky-gpg-keys se fija cuando su cabecera está firmada por una llave oficial y el
        fichero es el que describe."""
        store = self.keyring_header(good=True)
        self.assertEqual(store["anchors"][self.planted.fpr]["how"], "package:testdistro-keyring")

    def test_an_unverified_keyring_header_is_to_be_reviewed(self):
        """Con la cabecera sin verificar (rpm -i --nosignature de un paquete hecho a mano), por mirar."""
        store = self.keyring_header(good=False)
        self.assertNotIn(self.planted.fpr, store["anchors"])
        self.assertIn(self.planted.fpr, store["untrusted_keys"])

    def test_an_accepted_imported_key_is_pinned_with_its_material(self):
        """rev-pkgtofu2 (N2): la llave que dnf importó de un gpgkey=https:// (pkgs.k8s.io, docker-ce) no está en ningún
        fichero. Aceptada con cuenta, se fija («rpmdb:…») y su material va a la copia de Arx: rpmtrust la usa para
        verificar las cabeceras que firma, también si root la quita después de la base de rpm."""
        from arx.modules import rpmtrust
        k8s = _pgptest.Key(b"\x22" * 32)
        nvr = "gpg-pubkey-9a296436-65000000"
        imported = [(nvr, SimpleNamespace(fpr=k8s.fpr, material=k8s.keyring()))]
        files = lambda: [os.path.join(self.r.d, "trusted.gpg.d", "test.gpg")]  # noqa: E731
        self.run_with(self.rpm(files, imported))
        self.assertIn(k8s.fpr, pkgseal.load()["untrusted_keys"])
        with mock.patch.object(pkgseal, "_accepted", lambda: {f"key|{k8s.fpr}"}):
            found, store = self.run_with(self.rpm(files, imported))
        self.assertEqual(store["anchors"][k8s.fpr], {"files": [f"rpmdb:{nvr}"], "how": "accepted",
                                                     "since": store["anchors"][k8s.fpr]["since"]})
        self.assertNotIn(k8s.fpr, store["untrusted_keys"])
        self.assertIn(k8s.fpr, {c.fpr for c in pkgseal.anchor_certs(store)})
        with mock.patch.object(pkgseal, "_accepted", lambda: {f"key|{k8s.fpr}"}):
            _found, store = self.run_with(self.rpm(files, ()))                 # quitada de la base de rpm
        self.assertIn(k8s.fpr, store["anchors"])
        pkgseal._mem.update(sig=None, store=None)
        self.assertIn(k8s.fpr, {c.fpr for c in rpmtrust.repo_certs()})

    def epel_first_seal(self, honors_certs: bool):
        """Rocky con epel-release al instalar Arx: su cabecera, firmada por la llave oficial."""
        from arx.modules import rpmtrust
        archivekeys.KEYRING_PACKAGES["testdistro"] = ("testdistro-keyring", "epel-release")
        epel = _pgptest.Key(b"\x24" * 32)
        tg = os.path.join(self.r.d, "trusted.gpg.d")
        kr = os.path.join(tg, "RPM-GPG-KEY-EPEL-9")
        with open(kr, "wb") as f:
            f.write(epel.keyring())
        files = lambda: sorted(os.path.join(tg, n) for n in os.listdir(tg))  # noqa: E731
        header = SimpleNamespace()

        def verified(h, certs=None):
            if honors_certs:    # como rpmtrust: sin llaves dadas, las de repo_certs (en una pasada, las de la pasada)
                have = {c.fpr for c in (certs if certs is not None else rpmtrust.repo_certs())}
            else:               # solo las del sello guardado
                have = pkgseal.pinned_fprs()
            return SimpleNamespace(primary=self.official.fpr) if self.official.fpr in have else None
        extra = [self.owned_by({kr: "epel-release"}),
                 mock.patch.object(rpmtrust, "_headers", lambda pkg: [header] if pkg == "epel-release" else []),
                 mock.patch.object(rpmtrust, "header_verified", verified),
                 mock.patch.object(rpmtrust, "intact",
                                   lambda path, pkg, variants=None: True if verified(header) else None)]
        found, store = self.run_with(self.rpm(files) + extra)
        first = ([s for _k, s, i in found if i == f"key|{epel.fpr}"], (store["anchors"].get(epel.fpr) or {}).get("how"))
        found, store = self.run_with(self.rpm(files) + extra)
        second = ([s for _k, s, i in found if i == f"key|{epel.fpr}"], (store["anchors"].get(epel.fpr) or {}).get("how"))
        return first, second

    def test_the_keyring_header_is_verified_with_the_keys_of_the_first_pass(self):
        """rev-pkgtofu2 (N4): en el primer sello aún no hay sello guardado; la cabecera del paquete de llaves se verifica
        con las llaves de esa pasada (las oficiales del disco): fijada a la primera, sin aviso."""
        first, second = self.epel_first_seal(honors_certs=True)
        self.assertEqual(first, ([], "package:epel-release"))
        self.assertEqual(second, ([], "package:epel-release"))

    def test_a_header_not_verified_at_the_first_seal_waits_one_pass(self):
        """Y si aun así no se pudo comprobar en el primer sello, espera una pasada (a la vista), sin aviso fugaz."""
        first, second = self.epel_first_seal(honors_certs=False)
        self.assertEqual(first, ([], None))
        self.assertEqual(second, ([], "package:epel-release"))

    def test_kubelet_of_its_package_counts_by_its_verified_header(self):
        """H6: en rpm, el kubelet de su paquete cuenta si su cabecera está verificada y el resumen casa
        (rpmtrust.intact), no por pkgseal.origin (que en rpm no tiene registros)."""
        from arx.modules import rpmtrust, vitals
        exe = os.path.join(self.r.d, "kubelet")
        with open(exe, "wb") as f:
            f.write(b"kubelet")
        nodpkg = os.path.join(self.r.d, "no-dpkg-status")
        for result, want in ((True, True), (None, False), (False, False)):
            vitals._kubelet_pkg.update(sig=None, ok=False)
            with mock.patch.object(rpmtrust, "intact", lambda path, pkg, variants=None, r=result: r):
                self.assertEqual(vitals.kubelet_package_file(exe, status_path=nodpkg), want, result)


class TheListsOfArx(unittest.TestCase):
    def test_the_lists_of_the_supported_distributions(self):
        for distro in ("debian", "ubuntu", "rhel", "rocky", "almalinux", "fedora", "amzn"):
            self.assertTrue(archivekeys.OFFICIAL.get(distro), distro)
            self.assertTrue(archivekeys.KEYRING_PACKAGES.get(distro), distro)
        self.assertTrue(archivekeys.official("04B54C3CDCA79751B16BC6B5225629DF75B188BD", "debian"))   # 13/trixie
        self.assertFalse(archivekeys.official("04B54C3CDCA79751B16BC6B5225629DF75B188BD", "ubuntu"))
        self.assertTrue(archivekeys.keyring_package("debian-archive-keyring", "debian"))

    def test_the_ubuntu_pro_keys(self):
        """H7: las de ubuntu-pro-client que faltaban (en 22.04, pro enable las copia a trusted.gpg.d, sin paquete)."""
        for fpr in ("8783C0C396EAD8CAFD2D3CEF4FBD3CB7AE80FF02", "9F912DADD99EE1CC6BFFFF243A186E733F491C46",
                    "9332399C20CC94E700E604DC81CF06E53F2C513A", "08FE5643EC69FE8117B13990F6D1E58F4DCD9F91",
                    "CDA6B23806726AEFB24BBFA5853874C8B0F10896"):
            self.assertTrue(archivekeys.official(fpr, "ubuntu"), fpr)

    def test_epel_only_where_the_distribution_serves_it(self):
        """EPEL cuenta si su llave llega en epel-release verificado contra las oficiales: en Rocky y Alma lo sirve su
        repositorio extras; en RHEL viene de fuera, por mirar."""
        self.assertTrue(archivekeys.keyring_package("epel-release", "rocky"))
        self.assertTrue(archivekeys.keyring_package("epel-release", "almalinux"))
        self.assertFalse(archivekeys.keyring_package("epel-release", "rhel"))
        self.assertFalse(archivekeys.official("FF8AD1344597106ECE813B918A3872BF3228467C", "rocky"))   # EPEL 9


if __name__ == "__main__":
    unittest.main()
