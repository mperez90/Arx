"""0.1.2 · cadena (05-A2): tools/repo-key/repo-key.sh, la ceremonia de la llave de los repositorios, de punta a punta con
gpg de verdad y llaves de usar y tirar (las de producción las crea el integrador con el visto bueno de Mauricio).

Lo que se comprueba es la forma que exige 05-A2: primaria solo para certificar y fuera de la CI, subclave de firma para
la CI con la siguiente ya publicada (rpm 4.16/4.19 no aprenden subclaves nuevas de una llave ya importada), transición
desde la llave heredada, relevo y revocación. Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import shutil  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _chainkit as ck  # noqa: E402

pgp = ck.pgp
TOOL = os.path.join(ck.ROOT, "tools", "repo-key", "repo-key.sh")
DAY = 86400


@unittest.skipUnless(ck.have("gpg", "gpgconf", "bash"), "hace falta gpg")
class Ceremony(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.w = tempfile.mkdtemp(prefix="rk")
        cls.passfile = os.path.join(cls.w, "pass")
        with open(cls.passfile, "w") as f:
            f.write("una frase de prueba\n")
        cls.env = {**os.environ, "ARX_KEY_PASSPHRASE_FILE": cls.passfile, "ARX_REPO_KEY_ALGO": "rsa3072",
                   "ARX_REPO_YEARS": "3"}
        cls.legacy = ck.GPG("Arx release signing key (legacy test)", modern=False)
        cls.primary = os.path.join(cls.w, "p")
        cls.init_out = cls.tool("init", cls.primary, cls.legacy.home).stdout

    @classmethod
    def tearDownClass(cls):
        for h in (cls.primary,):
            subprocess.run(["gpgconf", "--homedir", h, "--kill", "gpg-agent"], capture_output=True)
        cls.legacy.close()
        shutil.rmtree(cls.w, ignore_errors=True)

    @classmethod
    def tool(cls, *args, check=True):
        r = subprocess.run(["bash", TOOL, *args], capture_output=True, text=True, env=cls.env, timeout=600)
        if check and r.returncode != 0:
            raise AssertionError(f"repo-key.sh {args[0]} failed:\n{r.stdout}\n{r.stderr}")
        return r

    def published(self, name="pub.asc", legacy=True):
        out = os.path.join(self.w, name)
        legacy_pub = os.path.join(self.w, "legacy.asc")
        with open(legacy_pub, "w") as f:
            f.write(self.legacy.armored())
        self.tool("publish", self.primary, out, *([legacy_pub] if legacy else []))
        return out, pgp.parse(pgp.read_keyring(out))

    def ci_home(self, secret):
        home = tempfile.mkdtemp(prefix="g")
        os.chmod(home, 0o700)
        self.addCleanup(shutil.rmtree, home, True)
        self.addCleanup(subprocess.run, ["gpgconf", "--homedir", home, "--kill", "gpg-agent"], capture_output=True)
        subprocess.run(["gpg", "--homedir", home, "--batch", "--import", secret], capture_output=True, check=True)
        return subprocess.run(["gpg", "--homedir", home, "--batch", "--with-colons", "--list-secret-keys"],
                              capture_output=True, text=True, check=True).stdout

    def current(self):
        with open(os.path.join(self.primary, "arx-ci-subkey")) as f:
            return f.read().strip()

    def test_1_init_publishes_every_subkey_of_the_primary_s_life_from_day_one(self):
        """S-H4: una por año (aquí 3), escalonadas a 12·i+3 meses, todas publicadas: rpm 4.16/4.19 no aprenden
        subclaves de una llave ya importada, así que tienen que estar en el primer llavero que vea un cliente."""
        _, keys = self.published(legacy=False)
        (k,) = keys
        self.assertTrue(k.modern())
        self.assertFalse(k.can_sign())
        self.assertEqual(k.bits, 3072)
        signing = [s for s in k.subkeys if s.can_sign()]
        self.assertEqual(len(signing), 3)
        now = time.time()
        for s, months in zip(signing, (15, 27, 39)):
            self.assertAlmostEqual((s.expires - now) / DAY, months * 30.44, delta=20)
        self.assertAlmostEqual((k.expires - now) / DAY, 42 * 30.44, delta=20)      # la primaria: 3 años + 6 meses
        self.assertEqual(self.current(), signing[0].fpr)
        self.assertTrue(os.path.exists(os.path.join(self.primary, f"revocation-{k.fpr}.rev")))
        self.assertEqual(pgp.check(keys), ([], []))

    def test_2_the_legacy_key_certifies_the_new_one(self):
        r = subprocess.run(["gpg", "--homedir", self.primary, "--batch", "--with-colons", "--list-sigs"],
                           capture_output=True, text=True, check=True).stdout
        self.assertIn(self.legacy.primary[-16:], r)

    def test_3_export_ci_holds_only_the_subkey_plus_the_legacy_key_in_transition(self):
        out = os.path.join(self.w, "ci.asc")
        self.tool("export-ci", self.primary, out, self.legacy.home)
        self.assertEqual(os.stat(out).st_mode & 0o777, 0o600)
        pub, keys = self.published()
        signers, errors, _ = pgp.ci_signers(keys, self.ci_home(out))
        self.assertEqual(errors, [])
        self.assertEqual(signers, [self.current() + "!", self.legacy.primary + "!"])
        with open(pub) as f:
            self.assertEqual(f.read().count("BEGIN PGP PUBLIC KEY BLOCK"), 1)     # un bloque con las dos llaves
        self.assertTrue(any("legacy" in w for w in pgp.check(keys)[1]))

    def test_4_rotate_moves_the_ci_to_the_published_next_and_retires_the_old_one(self):
        _, (before,) = self.published("before.asc", legacy=False)
        old, nxt = self.current(), [s.fpr for s in before.subkeys if s.can_sign()][1]
        self.tool("rotate", self.primary)
        self.assertEqual(self.current(), nxt)
        _, (after,) = self.published("after.asc", legacy=False)
        subs = {s.fpr: s for s in after.subkeys}
        self.assertLess((subs[old].expires - time.time()) / DAY, 61)          # se retira en 60 días
        self.assertEqual({s.fpr for s in after.subkeys}, {s.fpr for s in before.subkeys})   # ninguna nueva
        out = os.path.join(self.w, "ci2.asc")
        self.tool("export-ci", self.primary, out)
        signers, errors, _ = pgp.ci_signers(pgp.parse(pgp.read_keyring(os.path.join(self.w, "after.asc"))),
                                            self.ci_home(out))
        self.assertEqual((signers, errors), ([nxt + "!"], []))

    def test_5_revoking_the_ci_subkey_moves_to_the_next_never_to_the_retiring_one(self):
        cur = self.current()
        self.tool("revoke-subkey", self.primary, cur)
        _, (k,) = self.published("revoked.asc", legacy=False)
        subs = {s.fpr: s for s in k.subkeys}
        self.assertTrue(subs[cur].revoked)
        # S-H2: «comprometida» (código OpenPGP 2): con «sustituida», sqv y rpm 6 aceptan una firma antedatada a antes de
        # la revocación, que es lo que haría quien tiene la subclave filtrada
        self.assertEqual(subs[cur].revoked_reason, pgp.REASON_COMPROMISED)
        new = self.current()
        self.assertNotEqual(new, cur)
        self.assertGreater(subs[new].created, subs[cur].created - 1)
        self.assertGreater((subs[new].expires - time.time()) / DAY, 300)

    def test_6a_at_the_end_of_the_primary_s_life_rotate_and_revoke_refuse(self):
        """Sin subclave publicada detrás, ni el relevo ni la revocación inventan una nueva (rpm 4.x no la vería)."""
        r = self.tool("rotate", self.primary, check=False)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("end of its life", r.stderr)

    def test_6_status_reports_the_policy(self):
        r = self.tool("status", self.primary)
        self.assertIn("CI subkey:", r.stdout)

    def test_7_init_never_overwrites_a_key(self):
        r = self.tool("init", self.primary, check=False)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("already holds a key", r.stderr)


class VaultSecrets(unittest.TestCase):
    """S-H15: la contraseña de la bóveda nunca va en la línea de órdenes (se vería en `ps`)."""

    def test_no_password_on_a_command_line(self):
        with open(TOOL, encoding="utf-8") as f:
            text = f.read()
        vault = text.split("  vault-create)", 1)[1].split("  status)", 1)[0] if "  status)" in text.split(
            "  vault-create)", 1)[1] else text.split("  vault-create)", 1)[1]
        self.assertNotIn('-w "$pw"', vault)
        self.assertIn("| security -i", vault)                 # macOS: por la entrada de `security`
        self.assertIn("--key-file=-", vault)                   # Linux (el NAS): por la entrada de cryptsetup
        self.assertIn("-stdinpass", vault)


@unittest.skipUnless(ck.have("gpg", "gpgconf", "bash"), "hace falta gpg")
class LegacyEscrow(unittest.TestCase):
    """S-H8: la llave heredada sale del secreto de GitHub cifrada al mantenedor, con su revocación (también cifrada)."""

    def test_the_legacy_key_and_its_revocation_leave_encrypted_to_the_maintainer(self):
        legacy = ck.GPG("Arx release signing key (legacy test)", modern=False)
        self.addCleanup(legacy.close)
        maint = tempfile.mkdtemp(prefix="g")
        os.chmod(maint, 0o700)
        self.addCleanup(shutil.rmtree, maint, True)
        self.addCleanup(subprocess.run, ["gpgconf", "--homedir", maint, "--kill", "gpg-agent"], capture_output=True)
        mg = ["gpg", "--homedir", maint, "--batch", "--pinentry-mode", "loopback", "--passphrase", ""]
        subprocess.run(mg + ["--quick-gen-key", "Maintainer <m@arx.invalid>", "default", "default", "1y"],
                       capture_output=True, check=True)
        mfpr = [ln.split(":")[9] for ln in subprocess.run(mg + ["--with-colons", "--list-keys"], capture_output=True,
                text=True, check=True).stdout.splitlines() if ln.startswith("fpr:")][0]
        mpub = subprocess.run(mg + ["--armor", "--export", mfpr], capture_output=True, text=True, check=True).stdout
        out = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, out, True)
        kr = os.path.join(out, "published.asc")
        with open(kr, "w") as f:
            f.write(legacy.armored())
        env = {**os.environ, "LEGACY_SECRET": legacy.run("--armor", "--export-secret-keys", legacy.primary).stdout
               .decode(), "RECIPIENT_KEY": mpub, "RECIPIENT_FPR": mfpr, "ARX_REPO_KEYRING": kr}
        tool = os.path.join(ck.ROOT, "tools", "repo-key", "escrow-legacy.sh")
        r = subprocess.run(["bash", tool, os.path.join(out, "escrow")], capture_output=True, text=True, env=env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        enc = os.path.join(out, "escrow")
        for name in ("legacy-secret-key.asc.gpg", "legacy-revocation.asc.gpg"):
            with open(os.path.join(enc, name)) as f:
                self.assertIn("BEGIN PGP MESSAGE", f.read())                  # nada en claro
        secret = subprocess.run(mg + ["--decrypt", os.path.join(enc, "legacy-secret-key.asc.gpg")],
                                capture_output=True, text=True, check=True).stdout
        self.assertIn("BEGIN PGP PRIVATE KEY BLOCK", secret)
        rev = subprocess.run(mg + ["--decrypt", os.path.join(enc, "legacy-revocation.asc.gpg")],
                             capture_output=True, text=True, check=True).stdout
        (revoked,) = pgp.parse(pgp.dearmor(rev))          # la pública revocada: importada, revoca la llave
        self.assertEqual(revoked.fpr, legacy.primary)
        self.assertTrue(revoked.revoked)
        # una llave del mantenedor que no es la dicha, o un secreto que no es la heredada publicada: nada
        bad = subprocess.run(["bash", tool, os.path.join(out, "x")], capture_output=True, text=True,
                             env={**env, "RECIPIENT_FPR": "0" * 40})
        self.assertNotEqual(bad.returncode, 0)
        with open(kr, "w") as f:
            f.write(ck.GPG("Someone else", modern=False).armored())
        bad = subprocess.run(["bash", tool, os.path.join(out, "y")], capture_output=True, text=True, env=env)
        self.assertNotEqual(bad.returncode, 0)
        self.assertIn("not in the published keyring", bad.stdout)


@unittest.skipUnless(ck.have("gpg", "gpgconf", "bash"), "hace falta gpg")
class Throwaway(unittest.TestCase):
    """La llave desechable de la CI (comprobación sin publicar y lab de la cadena): misma forma que la de verdad."""

    def test_the_ci_gets_only_a_subkey_of_a_deleted_primary(self):
        w = tempfile.mkdtemp(prefix="rk")
        self.addCleanup(shutil.rmtree, w, True)
        ci, pub = os.path.join(w, "ci"), os.path.join(w, "pub.asc")
        env = {**os.environ, "ARX_REPO_KEY_ALGO": "rsa3072"}
        r = subprocess.run(["bash", TOOL, "throwaway", ci, pub], capture_output=True, text=True, env=env, timeout=600)
        self.addCleanup(subprocess.run, ["gpgconf", "--homedir", ci, "--kill", "gpg-agent"], capture_output=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        keys = pgp.parse(pgp.read_keyring(pub))
        colons = subprocess.run(["gpg", "--homedir", ci, "--batch", "--with-colons", "--list-secret-keys"],
                                capture_output=True, text=True, check=True).stdout
        signers, errors, warnings = pgp.ci_signers(keys, colons)
        self.assertEqual(errors, [])
        self.assertEqual(len(signers), 1)
        self.assertEqual(warnings, [])
        self.assertIn("CHECK ONLY", keys[0].uids[0])


if __name__ == "__main__":
    unittest.main()
