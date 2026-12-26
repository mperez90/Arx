"""0.1.2 · alta12: un purge solo sigue si `arx uninstall` acabó, y nada borra la huella de uno a medias.

· dpkg-guard, con DPKG_HOOK_ACTION=purge: si `arx uninstall --package` no sale con 0 (negado, un paso que falló, el
  tope), el purge no sigue y dice cómo repetirlo; el tope deja tiempo a un TPM lento.
· El postrm del .deb no borra /etc/arx ni /var/lib/arx si está la marca de un borrado a medias: lo dice y da la orden.
· El %postun del .rpm, lo mismo (un fallo ahí no aborta: no borra).
Corre con:  python3 scripts/run_tests.py -k alta12_purga
"""
import os

os.environ["ARX_LANG"] = "es"

import re  # noqa: E402
import shutil  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from arx.modules import uninstall  # noqa: E402
from _pkg_scripts import inline  # noqa: E402

ROOT = os.path.join(os.path.dirname(__file__), "..")
MARK = "/var/lib/arx/" + uninstall.UNFINISHED_MARK


def read(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8", newline="\n") as f:
        return f.read()


def scriptlet(text, start, end="\nEOF\n"):
    i = text.index(start) + len(start)
    return text[i:text.index(end, i)]


class _Root(unittest.TestCase):
    """Un árbol propio con /etc/arx, /var/lib/arx y /run/arx; los guiones, con sus rutas cambiadas a él."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        for sub in ("etc/arx", "var/lib/arx", "run/arx"):
            os.makedirs(os.path.join(self.d, sub))
            with open(os.path.join(self.d, sub, "algo"), "w") as f:
                f.write("x")

    def local(self, script):
        for path in ("/etc/arx", "/var/lib/arx", "/run/arx", "/etc/apt", "/usr/share/keyrings", "/etc/yum.repos.d",
                     "/etc/pki"):
            script = script.replace(path, self.d + path)
        return script

    def run_sh(self, script, *args):
        path = os.path.join(self.d, "scriptlet")
        with open(path, "w") as f:
            f.write(script)
        return subprocess.run(["sh", path, *args], capture_output=True, text=True, timeout=30)

    def there(self, sub):
        return os.path.exists(os.path.join(self.d, sub))

    def mark(self):
        with open(self.d + MARK, "w") as f:
            f.write("mperez 1\n")


class TheDebPostrm(_Root):
    def script(self):
        # como build-deb.sh: con los ayudantes de parada (pkg-stop.sh) en el sitio de su marca
        return self.local(inline(scriptlet(read("packaging/build-deb.sh"), 'cat > "$PKG/DEBIAN/postrm" <<\'EOF\'\n')))

    def test_the_mark_names_the_file_the_command_writes(self):
        self.assertIn(MARK, read("packaging/build-deb.sh"))
        self.assertIn(MARK, read("packaging/build-rpm.sh"))

    def test_a_purge_deletes_everything(self):
        r = self.run_sh(self.script(), "purge")
        self.assertEqual(r.returncode, 0, r.stderr)
        for sub in ("etc/arx", "var/lib/arx", "run/arx"):
            self.assertFalse(self.there(sub), sub)

    def test_with_an_uninstall_left_half_done_nothing_is_deleted_and_it_says_how_to_finish(self):
        self.mark()
        r = self.run_sh(self.script(), "purge")
        self.assertEqual(r.returncode, 0, r.stderr)
        for sub in ("etc/arx/algo", "var/lib/arx/algo", "var/lib/arx/" + uninstall.UNFINISHED_MARK):
            self.assertTrue(self.there(sub), sub)
        self.assertIn("sudo arx uninstall", r.stderr)

    def test_a_remove_deletes_nothing(self):
        r = self.run_sh(self.script(), "remove")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(self.there("var/lib/arx/algo") and self.there("etc/arx/algo"))


class TheRpmPostun(_Root):
    def script(self):
        spec = read("packaging/build-rpm.sh")
        body = scriptlet(spec, "\n%postun\n").replace("\\$", "$")
        return self.local(body)

    def test_erased_it_keeps_the_state_and_with_the_mark_also_run(self):
        r = self.run_sh(self.script(), "0")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(self.there("var/lib/arx/algo") and self.there("etc/arx/algo"))
        self.assertFalse(self.there("run/arx"))
        os.makedirs(os.path.join(self.d, "run/arx"))
        self.mark()
        r = self.run_sh(self.script(), "0")
        self.assertTrue(self.there("run/arx"))
        self.assertIn("sudo arx uninstall", r.stderr)

    def test_an_upgrade_touches_nothing(self):
        self.mark()
        r = self.run_sh(self.script(), "1")
        self.assertEqual((r.returncode, r.stderr), (0, ""))
        self.assertTrue(self.there("run/arx/algo"))


GUARD_STUB = """#!/bin/sh
echo "$@" >> "$ARX_CALLS"
exit "${FAKE_RC:-0}"
"""


class TheDpkgHookText(unittest.TestCase):
    def test_it_waits_long_enough_for_a_slow_tpm(self):
        m = re.search(r"^UNINSTALL_TIMEOUT=(\d+)$", read("packaging/dpkg-guard"), re.M)
        self.assertIsNotNone(m)
        self.assertGreaterEqual(int(m.group(1)), 300)


@unittest.skipUnless(sys.platform.startswith("linux") and os.path.exists("/bin/bash") and shutil.which("timeout"),
                     "dpkg-guard lee /proc (Linux)")
class TheDpkgHookOnAPurge(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        arx = os.path.join(self.d, "arx")
        with open(arx, "w") as f:
            f.write(GUARD_STUB)
        os.chmod(arx, 0o755)
        self.calls = os.path.join(self.d, "calls")
        self.guard = os.path.join(self.d, "dpkg-guard")
        with open(self.guard, "w") as f:
            f.write(read("packaging/dpkg-guard").replace("/usr/bin/arx", arx))

    def dpkg(self, rc, *args, action="purge", want="install"):
        stub = os.path.join(self.d, "dpkg-query")
        with open(stub, "w") as f:
            f.write(f"#!/bin/sh\necho '{want} ok installed'\n")
        os.chmod(stub, 0o755)
        env = {**os.environ, "FAKE_RC": str(rc), "DPKG_HOOK_ACTION": action, "ARX_CALLS": self.calls,
               "PATH": self.d + os.pathsep + os.environ.get("PATH", "/usr/bin:/bin")}
        return subprocess.run(["/usr/bin/dpkg", "-c", f"sh {self.guard}; echo GUARD=$?", *(args or ("--purge", "arx"))],
                              executable="/bin/bash", env=env, capture_output=True, text=True, timeout=60)

    def test_only_a_finished_uninstall_lets_the_purge_go_on(self):
        for rc, want in ((0, "GUARD=0"), (1, "GUARD=1"), (3, "GUARD=1"), (124, "GUARD=1")):
            with self.subTest(rc=rc):
                r = self.dpkg(rc)
                self.assertIn(want, r.stdout, r.stderr)
                if rc:
                    self.assertIn("nothing was purged", r.stderr)
                    self.assertIn("sudo apt purge arx", r.stderr)

    APT = ("--status-fd", "26", "--no-triggers", "--force-depends", "--abort-after=1", "--remove")

    def test_every_order_that_ends_in_a_purge_uninstalls_first(self):
        """Las líneas que apt 2.4 y 3.0 y dpkg dan de verdad: apt quita con --remove lo que ya marcó para purgar."""
        for action, want, args in (("remove", "purge", (*self.APT, "arx:amd64")), ("purge", "install", ("-P", "arx")),
                                   ("purge", "purge", ("--purge", "--pending")), ("remove", "purge", ("-r", "-a")),
                                   ("remove", "purge", ("--remove", "--pending"))):
            with self.subTest(args=args):
                if os.path.exists(self.calls):
                    os.unlink(self.calls)
                r = self.dpkg(0, *args, action=action, want=want)
                self.assertIn("GUARD=0", r.stdout, r.stderr)
                with open(self.calls) as f:
                    self.assertEqual(f.read(), "uninstall --package\n")
                self.assertIn("GUARD=1", self.dpkg(3, *args, action=action, want=want).stdout)

    def test_a_plain_removal_or_another_package_uninstalls_nothing(self):
        for action, want, args in (("remove", "deinstall", (*self.APT, "arx:amd64")), ("remove", "purge", ("-r", "arx")),
                                   ("remove", "purge", (*self.APT, "otro:all")), ("purge", "install", ("-P", "otro")),
                                   ("purge", "install", ("--purge", "--pending"))):
            with self.subTest(args=args):
                r = self.dpkg(1, *args, action=action, want=want)
                self.assertIn("GUARD=0", r.stdout, r.stderr)
                self.assertFalse(os.path.exists(self.calls))


if __name__ == "__main__":
    unittest.main()
