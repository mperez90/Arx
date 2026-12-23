"""W9: el paquete .rpm (packaging/build-rpm.sh): dependencias, envoltorio de Python y orden de los scriptlets."""
import os
import shutil
import subprocess
import tempfile
import unittest

os.environ["ARX_LANG"] = "es"

ROOT = os.path.join(os.path.dirname(__file__), "..")


def read(name):
    with open(os.path.join(ROOT, name), encoding="utf-8") as f:
        return f.read()


def section(text, start, end="\nEOF\n"):
    return text.split(start, 1)[1].split(end, 1)[0]


class RpmSpecTests(unittest.TestCase):

    def setUp(self):
        self.build = read("packaging/build-rpm.sh")
        self.spec = section(self.build, 'cat > "$TOP/SPECS/arx.spec" <<EOF\n')

    def test_the_script_parses(self):
        self.assertEqual(subprocess.run(["bash", "-n", os.path.join(ROOT, "packaging/build-rpm.sh")]).returncode, 0)

    def test_it_depends_on_audit_and_a_python_of_at_least_3_10(self):
        self.assertIn("Requires:       audit\n", self.spec)
        self.assertIn("Requires:       (python3.11 or python3.12 or python3.13 or python3 >= 3.10)\n", self.spec)
        self.assertIn("BuildArch:      noarch\n", self.spec)
        self.assertIn("License:        BUSL-1.1\n", self.spec)

    def test_same_payload_as_the_deb(self):
        for path in ("/usr/lib/arx/arx.pyz", "/usr/bin/arx", "/usr/share/man/man1/arx.1.gz"):
            self.assertIn(path + "\n", self.spec.split("%files", 1)[1])
        # el mismo arx.pyz en los dos paquetes, del constructor único y reproducible, sin __pycache__ de quien construye
        # (revisión 0.1.2, 05-A7)
        for name in ("packaging/build-rpm.sh", "packaging/build-deb.sh"):
            self.assertIn('packaging/build-pyz.py', read(name), name)
            self.assertNotIn("zipapp.create_archive", read(name), name)
        self.assertIn('p == "__pycache__"', read("packaging/build-pyz.py"))

    def test_upgrade_stops_the_gate_and_the_guard_before_replacing_the_archive(self):
        pre = section(self.spec, "\n%pre\n", "\n%post\n")
        self.assertIn('{ [ "\\$1" -ge 2 ] || [ -f /etc/systemd/system/arx.service ]; }', pre)  # también tras uno a mano
        self.assertIn('cannot read the state of arx.service', pre)
        # el gate después del guardián: el guardián que se va por esta transacción se lo dice al gate
        self.assertLess(pre.index("systemctl stop arx.service"), pre.index("systemctl stop arx-gate.service"))
        self.assertIn(': > /run/arx/planned-stop', pre)  # el testigo lo lee como parada planificada
        self.assertIn("exit 1", pre)                       # nunca se reemplaza bajo un guardián que no paró

    def test_post_refreshes_units_and_restarts_only_what_it_stopped(self):
        post = section(self.spec, "\n%post\n", "\n%preun\n")
        self.assertIn("/usr/bin/arx service refresh-maintenance", post)
        self.assertIn('if [ -f "\\$MARK" ]', post)

    def test_preun_removes_everything_only_on_erase_not_on_upgrade(self):
        preun = self.spec.split("\n%preun\n", 1)[1]
        self.assertIn('if [ "\\$1" -eq 0 ]', preun)
        self.assertIn("/usr/bin/arx service uninstall", preun)
        self.assertIn("arx-gate", preun)  # sin el binario, el respaldo también quita el gate

    def _release(self, version):
        lines = [ln for ln in self.build.splitlines() if ln.startswith(("RPMVER=", "PRE=", "RELEASE="))]
        out = subprocess.run(["bash", "-c", f"VERSION={version}\n" + "\n".join(lines) + '\necho "$RPMVER $RELEASE"'],
                             capture_output=True, text=True, check=True).stdout.split()
        return tuple(out)

    def test_a_candidate_sorts_before_its_final(self):
        self.assertEqual(self._release("0.1.0rc2"), ("0.1.0", "0.rc2"))
        self.assertEqual(self._release("0.1.0"), ("0.1.0", "1"))
        self.assertEqual(self._release("0.1.0b1"), ("0.1.0", "0.b1"))


class WrapperTests(unittest.TestCase):
    """/usr/bin/arx elige el primer Python ≥ 3.10: en EL9 el de sistema es 3.9."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.bin = os.path.join(self.tmp, "bin")
        os.mkdir(self.bin)
        text = section(read("packaging/build-rpm.sh"), "cat > \"$TOP/stage/arx\" <<'EOF'\n")
        self.wrapper = os.path.join(self.tmp, "arx")
        with open(self.wrapper, "w") as f:
            f.write(text + "\n")
        os.chmod(self.wrapper, 0o755)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def fake(self, name, version):
        p = os.path.join(self.bin, name)
        with open(p, "w") as f:
            f.write("#!/bin/sh\n"
                    f'case "$1" in -c) exit {0 if version >= (3, 10) else 1};; esac\n'
                    f'echo "{name} $*"\n')
        os.chmod(p, 0o755)

    def run_wrapper(self, *args):
        env = {"PATH": self.bin}  # solo los Python falsos: command, exec y echo son del propio sh
        return subprocess.run([self.wrapper, *args], capture_output=True, text=True, env=env)

    def test_prefers_a_versioned_python(self):
        self.fake("python3", (3, 9))
        self.fake("python3.11", (3, 11))
        r = self.run_wrapper("status")
        self.assertEqual(r.returncode, 0)
        self.assertEqual(r.stdout.strip(), "python3.11 /usr/lib/arx/arx.pyz status")

    def test_falls_back_to_python3_when_it_is_new_enough(self):
        self.fake("python3", (3, 12))
        r = self.run_wrapper("--version")
        self.assertEqual(r.stdout.strip(), "python3 /usr/lib/arx/arx.pyz --version")

    def test_refuses_an_old_python(self):
        self.fake("python3", (3, 9))
        r = self.run_wrapper("status")
        self.assertEqual(r.returncode, 1)
        self.assertIn("Python 3.10", r.stderr)


if __name__ == "__main__":
    unittest.main()
