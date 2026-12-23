"""0.1.2 · cadena (05-A1/A2): packaging/pgp.py lee la estructura de un llavero OpenPGP igual que gpg, decide quién firma
en la CI y mantiene la llave publicada en un solo origen (install.sh, README y manuales).

Las llaves son de usar y tirar, hechas con gpg de verdad; lo que se compara es lo que dice pgp.py con lo que dice gpg.
Corre con:  python -m unittest discover -s tests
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
ROOT = ck.ROOT


def gpg_colons(home, *args):
    return subprocess.run(["gpg", "--homedir", home, "--batch", "--with-colons", *args], capture_output=True,
                          text=True, check=True).stdout


class CommittedKey(unittest.TestCase):
    """La llave de packaging/arx-archive-keyring.asc es la de install.sh, el README y los manuales."""

    def test_the_published_key_is_in_sync_everywhere(self):
        self.assertEqual(pgp.sync(check_only=True), [],
                         "run: python3 packaging/pgp.py sync (after changing packaging/arx-archive-keyring.asc)")

    def test_the_published_key_passes_the_policy(self):
        keys = pgp.parse(pgp.read_keyring(pgp.KEYRING))
        errors, _warnings = pgp.check(keys)
        self.assertEqual(errors, [])

    def test_install_sh_embeds_the_key_byte_for_byte(self):
        with open(os.path.join(ROOT, "packaging", "install.sh"), encoding="utf-8") as f:
            script = f.read()
        block = script.split(pgp.BEGIN_KEY, 1)[1].split(pgp.END_KEY, 1)[0]
        self.assertEqual(block, pgp.armored_keyring_text())
        for k in pgp.parse(pgp.dearmor(block)):
            self.assertIn(pgp.group(k.fpr), script)

    def test_sync_rewrites_a_stale_copy(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        for rel in ("packaging/install.sh", "packaging/arx-archive-keyring.asc", "README.md", "docs/manual.md",
                    "docs/manual.es.md", "src/arx/__init__.py", "src/arx/archivekeys.py", "packaging/retired-keys.txt"):
            os.makedirs(os.path.dirname(os.path.join(d, rel)), exist_ok=True)
            shutil.copy(os.path.join(ROOT, rel), os.path.join(d, rel))
        with open(os.path.join(d, "README.md"), "a") as f:
            f.write("")
        text = open(os.path.join(d, "README.md"), encoding="utf-8").read()
        with open(os.path.join(d, "README.md"), "w", encoding="utf-8") as f:
            f.write(pgp.DOC_MARK.sub(r"\1`0000`\3", text))
        self.assertEqual(pgp.sync(check_only=True, root=d), ["README.md"])
        self.assertEqual(pgp.sync(root=d), ["README.md"])
        self.assertEqual(pgp.sync(check_only=True, root=d), [])

    def test_install_sh_carries_its_own_version_as_the_minimum(self):
        """S-H7: install.sh nunca instala una versión más vieja que la suya; la suya es la de arx.__version__ (sync)."""
        sys.path.insert(0, os.path.join(ROOT, "src"))
        import arx
        with open(os.path.join(ROOT, "packaging", "install.sh"), encoding="utf-8") as f:
            self.assertIn(f'\nARX_MIN_VERSION="{arx.__version__}"\n', f.read())
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        for rel in ("packaging/install.sh", "packaging/arx-archive-keyring.asc", "README.md", "docs/manual.md",
                    "docs/manual.es.md", "src/arx/__init__.py", "src/arx/archivekeys.py", "packaging/retired-keys.txt"):
            os.makedirs(os.path.dirname(os.path.join(d, rel)), exist_ok=True)
            shutil.copy(os.path.join(ROOT, rel), os.path.join(d, rel))
        init = os.path.join(d, "src", "arx", "__init__.py")
        text = open(init, encoding="utf-8").read()
        with open(init, "w", encoding="utf-8") as f:
            f.write(text.replace(f'__version__ = "{arx.__version__}"', '__version__ = "9.8.7"'))
        self.assertEqual(pgp.sync(root=d), ["packaging/install.sh"])
        with open(os.path.join(d, "packaging", "install.sh"), encoding="utf-8") as f:
            self.assertIn('\nARX_MIN_VERSION="9.8.7"\n', f.read())


@unittest.skipUnless(ck.have("gpg", "gpgconf"), "hace falta gpg")
class AgainstGnuPG(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.modern = ck.GPG("Arx NEW")
        cls.modern.run("--quick-add-key", cls.modern.primary, "rsa3072", "sign", "2y")   # la siguiente, publicada ya
        cls.legacy = ck.GPG("Arx OLD", modern=False)

    @classmethod
    def tearDownClass(cls):
        cls.modern.close()
        cls.legacy.close()

    def test_fingerprints_and_capabilities_match_gpg(self):
        for g in (self.modern, self.legacy):
            keys = pgp.parse(pgp.dearmor(g.armored()))
            self.assertEqual(len(keys), 1)
            colons = gpg_colons(g.home, "--list-keys")
            fprs = [ln.split(":")[9] for ln in colons.splitlines() if ln.startswith("fpr:")]
            self.assertEqual([keys[0].fpr] + [s.fpr for s in keys[0].subkeys], fprs)
            subs = [ln.split(":") for ln in colons.splitlines() if ln.startswith("sub:")]
            for s, row in zip(keys[0].subkeys, subs):
                self.assertEqual(s.created, int(row[5]))
                self.assertEqual(s.expires, int(row[6]) if row[6] else None)
                self.assertEqual(s.can_sign(), "s" in row[11])
        self.assertTrue(pgp.parse(pgp.dearmor(self.modern.armored()))[0].modern())
        self.assertTrue(pgp.parse(pgp.dearmor(self.legacy.armored()))[0].legacy())

    def test_dearmor_is_what_gpg_exports_in_binary(self):
        binary = subprocess.run(["gpg", "--homedir", self.modern.home, "--batch", "--export", self.modern.primary],
                                capture_output=True, check=True).stdout
        self.assertEqual(pgp.dearmor(self.modern.armored()), binary)
        both = self.modern.armored() + "\n" + self.legacy.armored()
        self.assertEqual(len(pgp.parse(pgp.dearmor(both))), 2)

    def test_a_damaged_armor_is_refused(self):
        text = self.modern.armored()
        lines = text.splitlines()
        i = next(n for n, ln in enumerate(lines) if len(ln) == 64)          # una línea del cuerpo
        lines[i] = ("B" if lines[i][0] != "B" else "C") + lines[i][1:]
        with self.assertRaises(pgp.PGPError):
            pgp.dearmor("\n".join(lines))

    def test_policy(self):
        modern = pgp.parse(pgp.dearmor(self.modern.armored()))
        legacy = pgp.parse(pgp.dearmor(self.legacy.armored()))
        self.assertEqual(pgp.check(modern), ([], []))
        errors, warnings = pgp.check(legacy)
        self.assertEqual(errors, [])
        self.assertTrue(any("legacy" in w for w in warnings))
        # dentro de 400 días la subclave de 1 año ha caducado y la de 2 años sigue: vale; dentro de 800, ninguna
        self.assertEqual(pgp.check(modern, now=time.time() + 400 * 86400)[0], [])
        self.assertTrue(any("no live signing subkey" in e for e in pgp.check(modern, now=time.time() + 800 * 86400)[0]))
        # una subclave que caduca en menos de 30 días avisa (hay que rotar)
        soon = pgp.check(modern, now=time.time() + (730 - 10) * 86400)[1]
        self.assertTrue(any("rotate" in w for w in soon), soon)

    def test_a_stable_release_needs_a_modern_key(self):
        """S-N2/O-N4: «ceremonia antes del tag», forzado. Un llavero con solo la llave heredada pasa la política normal
        (transición) pero no la de una versión estable (--require-modern), ni por la línea de órdenes."""
        legacy = pgp.parse(pgp.dearmor(self.legacy.armored()))
        modern = pgp.parse(pgp.dearmor(self.modern.armored()))
        self.assertEqual(pgp.check(legacy)[0], [])
        errors = pgp.check(legacy, require_modern=True)[0]
        self.assertTrue(any("ceremony" in e for e in errors), errors)
        self.assertEqual(pgp.check(modern + legacy, require_modern=True)[0], [])
        d = ck.short_tmp("k")
        self.addCleanup(shutil.rmtree, d, True)
        path = os.path.join(d, "legacy.asc")
        with open(path, "w") as f:
            f.write(self.legacy.armored())
        r = subprocess.run([sys.executable, os.path.join(ck.ROOT, "packaging", "pgp.py"), "check", "--require-modern",
                            path], capture_output=True, text=True)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("ceremony", r.stdout)

    def ci_view(self, *exports):
        home = ck.short_tmp()
        self.addCleanup(ck.kill_agents, home)
        self.addCleanup(shutil.rmtree, home, True)
        for data in exports:
            subprocess.run(["gpg", "--homedir", home, "--batch", "--import"], input=data, capture_output=True,
                           check=True)
        return gpg_colons(home, "--list-secret-keys")

    def export_secret(self, g, *args):
        return g.run(*args).stdout

    def test_ci_signers_with_only_the_subkey_and_the_legacy_key_in_transition(self):
        published = pgp.parse(pgp.dearmor(self.modern.armored() + "\n" + self.legacy.armored()))
        newest = self.modern.fprs()[-1]
        sub = self.export_secret(self.modern, "--armor", "--export-secret-subkeys", newest + "!")
        old = self.export_secret(self.legacy, "--armor", "--export-secret-keys", self.legacy.primary)
        signers, errors, warnings = pgp.ci_signers(published, self.ci_view(sub, old))
        self.assertEqual(errors, [])
        self.assertEqual(signers, [newest + "!", self.legacy.primary + "!"])     # la subclave primero
        self.assertTrue(any("legacy" in w for w in warnings))

    def test_the_ci_must_never_hold_a_modern_primary(self):
        published = pgp.parse(pgp.dearmor(self.modern.armored()))
        full = self.export_secret(self.modern, "--armor", "--export-secret-keys", self.modern.primary)
        signers, errors, _ = pgp.ci_signers(published, self.ci_view(full))
        self.assertTrue(any("secret PRIMARY" in e for e in errors), errors)

    def test_a_ci_key_that_is_not_the_published_one_is_refused(self):
        published = pgp.parse(pgp.dearmor(self.legacy.armored()))
        sub = self.export_secret(self.modern, "--armor", "--export-secret-subkeys")
        _signers, errors, _ = pgp.ci_signers(published, self.ci_view(sub))
        self.assertTrue(any("not the published one" in e for e in errors), errors)

    def test_the_rpm_keyring_drops_revoked_subkeys_and_install_sh_carries_both(self):
        """S-H5: rpm 4.16 no importa una llave con una subclave revocada; el llavero de rpm va sin ella (y sus firmas),
        el de apt/gpgv/sqv la conserva con su revocación. install.sh lleva los dos y la lista de primarias."""
        g = ck.GPG("Arx REV")
        self.addCleanup(g.close)
        g.run("--quick-add-key", g.primary, "rsa3072", "sign", "2y")
        first = g.fprs()[1]
        g.revoke_subkey(first, compromised=True)
        full = pgp.dearmor(g.armored())
        (k,) = pgp.parse(full)
        self.assertEqual([(s.fpr == first, s.revoked, s.revoked_reason) for s in k.subkeys],
                         [(True, True, pgp.REASON_COMPROMISED), (False, False, None)])
        stripped = pgp.strip_revoked_subkeys(full)
        (r,) = pgp.parse(stripped)
        self.assertEqual([s.fpr for s in r.subkeys], [g.fprs()[2]])
        self.assertEqual(pgp.dearmor(pgp.armor(stripped)), stripped)
        with open(os.path.join(ROOT, "packaging", "install.sh"), encoding="utf-8") as f:
            script = pgp.embed(f.read(), g.armored(), [k])
        rpm_block = script.split(pgp.BEGIN_RPM_KEY, 1)[1].split(pgp.END_RPM_KEY, 1)[0]
        self.assertEqual(pgp.dearmor(rpm_block), stripped)
        self.assertIn(f'ARX_KEY_FPRS="{g.primary}"', script)
        if ck.have("gpg"):    # gpg acepta lo que arma pgp.py
            r = subprocess.run(["gpg", "--batch", "--with-colons", "--import-options", "show-only", "--import"],
                               input=pgp.armor(stripped).encode(), capture_output=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertNotIn(first, r.stdout.decode())
        self.assertIn("signing subkey", pgp.doc_fingerprints(pgp.parse(stripped)))

    def test_the_rpm_keyring_drops_a_revoked_primary_too(self):
        """Verificación 0.1.2 (S-H5): al acabar la transición, la revocación de P1 viaja en el llavero publicado. rpm
        4.16 no importaría ese fichero: el llavero de rpm va sin la primaria revocada (y sin nada suyo); el de apt la
        conserva. Si no quedara ninguna llave, es un error (un llavero de rpm vacío no verifica nada)."""
        old = ck.GPG("Arx legacy REV", modern=False)
        self.addCleanup(old.close)
        old.revoke()
        both = pgp.dearmor(self.modern.armored() + "\n" + old.armored())
        self.assertEqual([k.revoked for k in pgp.parse(both)], [False, True])
        stripped = pgp.strip_revoked(both)
        self.assertEqual([k.fpr for k in pgp.parse(stripped)], [self.modern.primary])
        with self.assertRaises(pgp.PGPError):
            pgp.strip_revoked(pgp.dearmor(old.armored()))

    @unittest.skipUnless(ck.have("git"), "hace falta git (las imágenes EL de test-el no lo traen)")
    def test_retired_keys_must_be_fingerprints_that_were_once_published(self):
        """S-N3: retired-keys.txt lo lee el servicio como root para quitar llaves de la base de rpm. La CI exige que cada
        línea sea una huella de 40 hex que estuvo alguna vez en packaging/arx-archive-keyring.asc (historia de git)."""
        repo = ck.short_tmp("r")
        self.addCleanup(shutil.rmtree, repo, True)
        git = ["git", "-C", repo, "-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false"]
        subprocess.run(["git", "init", "-q", repo], check=True)
        os.makedirs(os.path.join(repo, "packaging"))
        ring = os.path.join(repo, "packaging", "arx-archive-keyring.asc")
        for g in (self.legacy, self.modern):                 # la heredada primero; después, solo la nueva
            with open(ring, "w") as f:
                f.write(g.armored())
            subprocess.run(git + ["add", "-A"], check=True)
            subprocess.run(git + ["commit", "-q", "-m", "k"], check=True)
        history = pgp.keyring_history(repo)
        self.assertEqual(history, {self.legacy.primary, self.modern.primary})
        retired = os.path.join(repo, "retired.txt")
        with open(retired, "w") as f:
            f.write(f"# comentario\n{self.legacy.primary.lower()}  # la heredada\n")
        self.assertEqual(pgp.check_retired(retired, history), [])
        with open(retired, "w") as f:
            f.write("0123456789ABCDEF0123456789ABCDEF01234567\nBE32 13E2\n")
        errors = pgp.check_retired(retired, history)
        self.assertEqual(len(errors), 2, errors)
        self.assertIn("never", errors[0])
        self.assertIn("40", errors[1])

    def test_cli_dearmor_writes_a_keyring_gpgv_accepts(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        asc = os.path.join(d, "k.asc")
        with open(asc, "w") as f:
            f.write(self.modern.armored())
        out = os.path.join(d, "k.gpg")
        self.assertEqual(subprocess.run([sys.executable, os.path.join(ROOT, "packaging", "pgp.py"), "dearmor", asc,
                                         out]).returncode, 0)
        data = os.path.join(d, "data")
        with open(data, "w") as f:
            f.write("x\n")
        self.modern.sign(data)
        if ck.have("gpgv"):
            r = subprocess.run(["gpgv", "--homedir", d, "--keyring", out, data + ".asc", data], capture_output=True)
            self.assertEqual(r.returncode, 0, r.stderr)


if __name__ == "__main__":
    unittest.main()
