"""0.1.2 · lim-confianza, L3-4: GitHub deja de ser el punto único, rpm deja de fiarse de subclaves caducadas y la hora
con que se juzga una caducidad no la lleva atrás nadie.

  · la declaración de publicación del mantenedor (relsig): resúmenes estables de lo publicado, firmados fuera de GitHub
    con una llave FIDO2; la CI la exige con las llaves de la versión anterior y la mete en el .deb;
  · trusttime: la hora de confianza = máximo del reloj y de lo firmado ya visto;
  · repokeys: en la base de rpm solo quedan las subclaves vivas a esa hora.
"""
import os

os.environ["ARX_LANG"] = "es"

import gzip  # noqa: E402
import hashlib  # noqa: E402
import io  # noqa: E402
import json  # noqa: E402
import shutil  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tarfile  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "src"))

from arx import pgpkeys, relsig  # noqa: E402
from arx.modules import trusttime  # noqa: E402

TOOL = os.path.join(ROOT, "packaging", "release-statement.py")


def _tar(files):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        for name, data in files.items():
            ti = tarfile.TarInfo("./" + name)
            ti.size = len(data)
            t.addfile(ti, io.BytesIO(data))
    return gzip.compress(buf.getvalue(), mtime=0)


def make_deb(path, payload=b"arx"):
    members = [("debian-binary", b"2.0\n"),
               ("control.tar.gz", _tar({"control": b"Package: arx\nVersion: 0.1.3\nArchitecture: all\n"})),
               ("data.tar.gz", _tar({"usr/lib/arx/arx.pyz": payload}))]
    out = b"!<arch>\n"
    for name, data in members:
        out += (name.ljust(16) + "0".ljust(12) + "0".ljust(6) + "0".ljust(6) + "100644".ljust(8)
                + str(len(data)).ljust(10) + "`\n").encode() + data + (b"\n" if len(data) % 2 else b"")
    with open(path, "wb") as f:
        f.write(out)


@unittest.skipUnless(shutil.which("ssh-keygen"), "hace falta ssh-keygen")
class ReleaseStatement(unittest.TestCase):
    """Con una llave de FICHERO de prueba (las FIDO2 exigen hardware): la verificación de producción solo acepta llaves
    FIDO2 con toque; aquí se prueba con hardware=False y, aparte, que una llave de fichero no vale en producción."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.key = os.path.join(self.d, "maint")
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "test-only", "-f", self.key],
                       check=True, capture_output=True)
        self.pub = open(self.key + ".pub").read()
        self.maint = os.path.join(self.d, "maintainers.allowed")
        with open(self.maint, "w") as f:
            f.write("# prueba\n" + self.pub)
        self.deb = os.path.join(self.d, "arx_all.deb")
        make_deb(self.deb)
        self.pyz = os.path.join(self.d, "arx.pyz")
        with open(self.pyz, "wb") as f:
            f.write(b"PK pyz")

    def sign(self, path, key=None, namespace="arx-release"):
        if os.path.exists(path + ".sig"):
            os.unlink(path + ".sig")   # ssh-keygen no sobrescribe una firma que ya está
        subprocess.run(["ssh-keygen", "-q", "-Y", "sign", "-f", key or self.key, "-n", namespace, path],
                       check=True, capture_output=True)
        return open(path + ".sig").read()

    def statement(self):
        out = os.path.join(self.d, "release.json")
        r = subprocess.run([sys.executable, TOOL, "build", "--version", "0.1.3", "--commit", "abc",
                            "--maintainers", self.maint, self.deb, self.pyz], capture_output=True, check=True)
        with open(out, "wb") as f:
            f.write(r.stdout)
        return out

    def test_a_package_signed_by_the_maintainer_verifies_and_survives_embedding(self):
        st = self.statement()
        sig = self.sign(st)
        keys = relsig.read_maintainers(open(self.maint).read())
        raw = open(st, "rb").read()
        self.assertEqual(relsig.verify_package(self.deb, raw, sig, keys, "0.1.3", hardware=False), (True, ""))
        r = subprocess.run([sys.executable, TOOL, "embed", "--statement", st, "--sig", st + ".sig", self.deb],
                           capture_output=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(relsig.verify_package(self.deb, raw, sig, keys, "0.1.3", hardware=False), (True, ""))
        emb = relsig.embedded(self.deb)
        self.assertIsNotNone(emb)
        self.assertEqual(relsig.verify_package(self.deb, emb[0], emb[1], keys, "0.1.3", hardware=False), (True, ""))

    def test_production_accepts_only_hardware_keys(self):
        st = self.statement()
        sig = self.sign(st)
        keys = relsig.read_maintainers(open(self.maint).read())
        ok, why = relsig.verify_package(self.deb, open(st, "rb").read(), sig, keys, "0.1.3")
        self.assertFalse(ok)
        self.assertIn("maintainer", why)

    def test_only_the_declared_package_version_and_signer_pass(self):
        st = self.statement()
        sig = self.sign(st)
        keys = relsig.read_maintainers(open(self.maint).read())
        raw = open(st, "rb").read()
        altered = os.path.join(self.d, "altered.deb")
        make_deb(altered, b"altered")
        self.assertFalse(relsig.verify_package(altered, raw, sig, keys, "0.1.3", hardware=False)[0])
        self.assertFalse(relsig.verify_package(self.deb, raw, sig, keys, "0.1.4", hardware=False)[0])
        other = os.path.join(self.d, "other")
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", other], check=True, capture_output=True)
        self.assertFalse(relsig.verify_package(self.deb, raw, self.sign(st, other), keys, "0.1.3", hardware=False)[0])
        # una firma de git o de otro espacio de nombres no vale aquí
        self.assertFalse(relsig.verify_package(self.deb, raw, self.sign(st, namespace="git"), keys, "0.1.3",
                                               hardware=False)[0])

    @unittest.skipUnless(shutil.which("git"), "hace falta git")
    def test_every_tagged_statement_is_published_and_listed(self):
        """N4 (segunda revisión de detección): la CI publica las declaraciones de TODAS las etiquetas (Pages se sustituye
        entero) y la lista de sus versiones va firmada en el índice del repositorio (Arx-Releases)."""
        st = self.statement()
        self.sign(st)
        msg = subprocess.run([sys.executable, TOOL, "tag-message", "--statement", st, "--sig", st + ".sig"],
                             capture_output=True, text=True, check=True).stdout
        repo = os.path.join(self.d, "repo")
        env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@test.invalid", "GIT_COMMITTER_NAME": "t",
               "GIT_COMMITTER_EMAIL": "t@test.invalid", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
        git = lambda *a: subprocess.run(["git", *a], cwd=repo, env=env, check=True, capture_output=True)  # noqa: E731
        os.makedirs(repo)
        git("init", "-q")
        git("commit", "-q", "--allow-empty", "-m", "x")
        with open(os.path.join(self.d, "msg"), "w") as f:
            f.write(msg)
        git("tag", "-a", "v0.1.3", "-F", os.path.join(self.d, "msg"))
        git("tag", "-a", "v0.1.4rc1", "-m", "Arx 0.1.4rc1")
        git("tag", "-a", "v0.1.9", "-F", os.path.join(self.d, "msg"))   # la declaración dice 0.1.3: no es de esta
        out = os.path.join(self.d, "all")
        r = subprocess.run([sys.executable, TOOL, "all-from-tags", out], cwd=repo, env=env, capture_output=True,
                           text=True)
        self.assertEqual((r.returncode, r.stdout.strip()), (0, "0.1.3"), r.stderr)
        self.assertEqual(sorted(os.listdir(out)), ["0.1.3.json", "0.1.3.json.sig"])
        with open(os.path.join(out, "0.1.3.json"), "rb") as f, open(st, "rb") as g:
            self.assertEqual(f.read(), g.read())

    def test_the_tag_carries_the_statement_and_the_ci_checks_it_with_the_previous_keys(self):
        st = self.statement()
        self.sign(st)
        msg = subprocess.run([sys.executable, TOOL, "tag-message", "--statement", st, "--sig", st + ".sig"],
                             capture_output=True, text=True, check=True).stdout
        tagfile = os.path.join(self.d, "tag.txt")
        with open(tagfile, "w") as f:
            f.write(msg)
        out = os.path.join(self.d, "stmt")
        self.assertEqual(subprocess.run([sys.executable, TOOL, "from-tag", tagfile, out]).returncode, 0)
        verify = [sys.executable, TOOL, "verify", "--statement", os.path.join(out, "release.json"),
                  "--sig", os.path.join(out, "release.json.sig"), "--maintainers", self.maint,
                  "--current-maintainers", self.maint, "--version", "0.1.3", "--allow-software-keys", self.deb, self.pyz]
        r = subprocess.run(verify, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        # las llaves del tag cambiadas sin una rotación firmada por una vigente: la CI no publica
        new = os.path.join(self.d, "new.allowed")
        other = os.path.join(self.d, "other-signer")
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", other], check=True, capture_output=True)
        with open(new, "w") as f:
            f.write(open(other + ".pub").read())
        r = subprocess.run(verify[:verify.index("--current-maintainers") + 1] + [new]
                           + verify[verify.index("--current-maintainers") + 2:], capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0)
        # con la rotación firmada por la llave de antes, sí
        rot_msg = os.path.join(self.d, "rotation.bin")
        with open(rot_msg, "wb") as f:
            f.write(subprocess.run([sys.executable, TOOL, "sign-rotation", new], capture_output=True,
                                   check=True).stdout)
        rot_sig = self.sign(rot_msg)
        self.assertTrue(relsig.rotate_ok(open(new).read(), rot_sig, relsig.read_maintainers(self.pub),
                                         hardware=False))

    def test_previous_stable_tag(self):
        spec = __import__("importlib.util").util.spec_from_file_location("rs_tool", TOOL)
        tool = __import__("importlib.util").util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        tags = ["v0.1.0", "v0.1.1", "v0.1.1.1", "v0.1.2rc3", "v0.1.2", "v0.1.3"]
        self.assertEqual(tool.previous_stable("v0.1.3", tags), "v0.1.2")
        self.assertEqual(tool.previous_stable("v0.1.2", tags), "v0.1.1.1")
        self.assertIsNone(tool.previous_stable("v0.1.0", tags))


class TrustedTime(unittest.TestCase):
    def setUp(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        self.env = mock.patch.dict(os.environ, {"ARX_STATE_DIR": d})
        self.env.start()
        self.addCleanup(self.env.stop)

    def test_it_only_goes_up_and_never_to_the_future(self):
        now = time.time()
        self.assertTrue(trusttime.observe(now - 100, "a"))
        self.assertFalse(trusttime.observe(now - 200, "b"))           # no baja
        self.assertFalse(trusttime.observe(now + 3 * 86400, "c"))     # una firma «del futuro» no cuenta
        self.assertGreaterEqual(trusttime.now(), now)

    def test_a_clock_turned_back_is_said_and_does_not_count(self):
        signed = time.time() + 3600
        trusttime.observe(signed, "InRelease")
        with mock.patch.object(trusttime.time, "time", lambda: signed - 3 * 86400):
            self.assertGreaterEqual(trusttime.now(), signed)
            kinds = [f["kind"] for f in trusttime.findings()]
        self.assertEqual(kinds, ["clock_behind"])

    def test_an_expired_subkey_leaves_the_rpm_keyring_at_the_trusted_time(self):
        """rpm 4.x no mira caducidades: lo caducado a la hora de confianza no se deja en su base."""
        data = open(os.path.join(HERE, "vectors", "openpgp", "ed.pub"), "rb").read()
        sub = pgpkeys.parse(data)[0].subkeys[0]
        before = pgpkeys.strip_dead(data, sub.expires - 86400)
        after = pgpkeys.strip_dead(data, sub.expires + 86400)
        self.assertEqual(len(pgpkeys.parse(before)[0].subkeys), 1)
        self.assertEqual(len(pgpkeys.parse(after)[0].subkeys), 0)   # la primaria firma: sigue habiendo con qué


class Doctrine(unittest.TestCase):
    def test_statements_are_enforced_only_once_a_maintainer_key_ships(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        p = os.path.join(d, "maintainers")
        with open(p, "w") as f:
            f.write("# vacío\n")
        self.assertFalse(relsig.enforced(p))
        with open(p, "a") as f:
            f.write("sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIA== x\n")
        self.assertTrue(relsig.enforced(p))
        self.assertTrue(json.loads(relsig.canonical({"b": 1, "a": 2})) == {"a": 2, "b": 1})
        self.assertEqual(hashlib.sha256(b"").hexdigest()[:4], "e3b0")


if __name__ == "__main__":
    unittest.main()
