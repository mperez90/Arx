"""0.1.2 · cadena: el arx.pyz reproducible y único (05-A7), el tope de dpkg-guard (05-A10) y la llave que viaja con el
paquete para las rotaciones (05-A2). Se ejecutan los scripts de verdad; donde tocan rutas de sistema, sobre una copia
con esas rutas en un directorio temporal. Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import hashlib  # noqa: E402
import re  # noqa: E402
import shutil  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
import zipfile  # noqa: E402

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
BUILD_PYZ = os.path.join(ROOT, "packaging", "build-pyz.py")


def read(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as f:
        return f.read()


def sha(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


class ReproduciblePyz(unittest.TestCase):

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)

    def build(self, out, src=None, epoch="1797000000", **env):
        e = {**os.environ, **env}
        if epoch is None:
            e.pop("SOURCE_DATE_EPOCH", None)
        else:
            e["SOURCE_DATE_EPOCH"] = epoch
        args = [sys.executable, BUILD_PYZ, out] + (["--src", src] if src else [])
        subprocess.run(args, check=True, env=e, capture_output=True)
        return out

    def test_same_code_same_bytes_whatever_the_mtimes_and_the_zone(self):
        src = os.path.join(self.d, "src")
        shutil.copytree(os.path.join(ROOT, "src"), src, ignore=shutil.ignore_patterns("__pycache__"))
        a = self.build(os.path.join(self.d, "a.pyz"), src, TZ="UTC")
        for dirpath, _, files in os.walk(src):                    # otras fechas en el disco de quien construye
            for f in files:
                os.utime(os.path.join(dirpath, f), (time.time() - 99999, time.time() - 99999))
        os.makedirs(os.path.join(src, "arx", "__pycache__"), exist_ok=True)
        with open(os.path.join(src, "arx", "__pycache__", "x.cpython-312.pyc"), "wb") as f:
            f.write(b"junk")
        with open(os.path.join(src, "arx", ".DS_Store"), "wb") as f:
            f.write(b"junk")
        b = self.build(os.path.join(self.d, "b.pyz"), src, TZ="Asia/Tokyo")
        self.assertEqual(sha(a), sha(b))
        c = self.build(os.path.join(self.d, "c.pyz"), src, epoch="1797000100")
        self.assertNotEqual(sha(a), sha(c))                     # la fecha sí cuenta: sale del commit

    def test_the_archive_is_a_working_zipapp_with_fixed_metadata(self):
        out = self.build(os.path.join(self.d, "arx.pyz"))
        with open(out, "rb") as f:
            self.assertEqual(f.readline(), b"#!/usr/bin/env python3\n")
        with zipfile.ZipFile(out) as z:
            infos = z.infolist()
            names = [i.filename for i in infos]
            self.assertEqual(names[-1], "__main__.py")
            self.assertEqual(names[:-1], sorted(names[:-1]))
            self.assertIn("import arx.launch\narx.launch.entry()", z.read("__main__.py").decode())
            self.assertFalse([n for n in names if "__pycache__" in n or n.endswith(".pyc")])
            self.assertEqual({i.date_time for i in infos}, {time.gmtime(1797000000)[:6]})
            self.assertEqual({i.create_system for i in infos}, {3})
        r = subprocess.run([sys.executable, out, "--version"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("Arx ", r.stdout)

    def test_without_source_date_epoch_it_takes_the_date_of_the_last_commit(self):
        if not shutil.which("git") or subprocess.run(["git", "-C", ROOT, "log", "-1", "--format=%ct"],
                                                      capture_output=True).returncode != 0:
            self.skipTest("sin git")
        commit = int(subprocess.run(["git", "-C", ROOT, "log", "-1", "--format=%ct"], capture_output=True, text=True,
                                    check=True).stdout)
        out = self.build(os.path.join(self.d, "arx.pyz"), epoch=None)
        with zipfile.ZipFile(out) as z:
            when = z.infolist()[0].date_time
        expect = time.gmtime(commit)[:6]
        self.assertEqual(when[:5], expect[:5])                  # el zip guarda segundos pares

    def test_every_package_takes_its_pyz_from_the_single_builder(self):
        for rel in ("packaging/build-deb.sh", "packaging/build-rpm.sh", "snap/snapcraft.yaml"):
            text = read(rel)
            self.assertIn("packaging/build-pyz.py", text, rel)
            self.assertNotIn("zipapp.create_archive", text, rel)
            self.assertNotIn("-m zipapp", text, rel)
        ci = read(".github/workflows/ci.yml")
        self.assertNotIn("python -m zipapp", ci)
        self.assertIn("ARX_PYZ=dist/arx.pyz bash packaging/build-deb.sh", ci)
        self.assertIn("ARX_PYZ=dist/arx.pyz bash packaging/build-rpm.sh", ci)


@unittest.skipUnless(shutil.which("dpkg-deb") and sys.platform.startswith("linux"), "hace falta dpkg-deb (Linux)")
class ReproducibleDeb(unittest.TestCase):
    def test_two_builds_in_different_places_give_the_same_deb(self):
        outs = []
        for umask, tz in (("022", "UTC"), ("077", "Pacific/Kiritimati")):
            d = tempfile.mkdtemp()
            self.addCleanup(shutil.rmtree, d, True)
            src = os.path.join(d, "x", "arx")
            shutil.copytree(ROOT, src, ignore=shutil.ignore_patterns(".git", "dist", "__pycache__", ".claude"))
            env = {**os.environ, "SOURCE_DATE_EPOCH": "1797000000", "TZ": tz}
            subprocess.run(["bash", "-c", f"umask {umask} && bash packaging/build-deb.sh >/dev/null"], cwd=src,
                           env=env, check=True)
            outs.append(sha(os.path.join(src, "dist", "arx_all.deb")))
        self.assertEqual(outs[0], outs[1])


GUARD_STUB = """#!/bin/sh
case "$FAKE_ARX" in
  slow) sleep 30 ;;
  deny) exit 3 ;;
esac
exit 0
"""


@unittest.skipUnless(sys.platform.startswith("linux") and shutil.which("dpkg-deb") and shutil.which("timeout")
                     and os.path.exists("/bin/bash"), "dpkg-guard lee /proc y dpkg-deb (Linux)")
class DpkgGuardTimeout(unittest.TestCase):
    """05-A10: dpkg-guard corre antes de cada dpkg. Un Arx que no contesta no puede colgar dpkg: pasado el tope, no
    estorba (y lo dice). Un «negado» (3) sigue parando. La copia del guardián cambia solo las rutas de Arx y el
    tope (20 s → 1 s); el padre «dpkg» es un bash con ese argv[0] y los argumentos de verdad."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        arx = os.path.join(self.d, "arx")
        with open(arx, "w") as f:
            f.write(GUARD_STUB)
        os.chmod(arx, 0o755)
        self.guard = os.path.join(self.d, "dpkg-guard")
        self.etc = os.path.join(self.d, "etc-arx")
        os.makedirs(self.etc)
        guard = read("packaging/dpkg-guard")
        self.assertIn("dpkg-query -W -f='${Version}' arx", guard)
        with open(self.guard, "w") as f:
            f.write(guard.replace("/usr/bin/arx", arx).replace("/etc/arx", self.etc)
                    .replace("/var/lib/arx", os.path.join(self.d, "var-arx")).replace("/usr/lib/arx", os.path.join(self.d, "lib-arx"))
                    .replace("GUARD_TIMEOUT=20", "GUARD_TIMEOUT=1")
                    .replace("dpkg-query -W -f='${Version}' arx", "echo 0.0.5"))     # el Arx instalado: 0.0.5
        self.deb = self.build("old", "0.0.1")

    def build(self, name, version):
        pkg = os.path.join(self.d, "pkg-" + name)
        os.makedirs(os.path.join(pkg, "DEBIAN"))
        with open(os.path.join(pkg, "DEBIAN", "control"), "w") as f:
            f.write(f"Package: arx\nVersion: {version}\nArchitecture: all\nMaintainer: t <t@t>\nDescription: t\n")
        deb = os.path.join(self.d, name + ".deb")
        subprocess.run(["dpkg-deb", "--root-owner-group", "--build", pkg, deb], check=True, capture_output=True)
        return deb

    def run_dpkg(self, mode, deb=None):
        env = {**os.environ, "FAKE_ARX": mode, "DPKG_HOOK_ACTION": "install"}
        start = time.monotonic()
        r = subprocess.run(["/usr/bin/dpkg", "-c", f"sh {self.guard}; echo GUARD=$?", "-i", deb or self.deb],
                           executable="/bin/bash", capture_output=True, text=True, env=env, timeout=60)
        return r, time.monotonic() - start

    def test_a_newer_arx_goes_through_even_if_arx_hangs(self):
        """O-N1: el permiso solo cuenta para bajar de versión. Con cuentas y un Arx colgado, una versión MAYOR (la que
        lo arregla) se instala igual."""
        with open(os.path.join(self.etc, "config.json"), "w") as f:
            f.write('{"accounts_since": 1797000000}')
        r, took = self.run_dpkg("slow", self.build("new", "0.1.0"))
        self.assertIn("GUARD=0", r.stdout, r.stderr)
        self.assertIn("not blocking", r.stderr)
        self.assertLess(took, 15)

    def test_arx_is_asked_about_a_newer_one_too(self):
        """Si se exige la firma del mantenedor lo dice Arx, no el gancho."""
        new = self.build("new", "0.1.0")
        r, _ = self.run_dpkg("deny", new)
        self.assertIn("GUARD=1", r.stdout, r.stderr)
        r, _ = self.run_dpkg("ok", new)
        self.assertIn("GUARD=0", r.stdout, r.stderr)

    def test_with_maintainer_keys_a_newer_one_waits_for_the_answer(self):
        with open(self.guard, newline="\n") as f:
            text = f.read()
        self.assertEqual(text.count("\nMAINTAINER_KEYS=0\n"), 1)
        with open(self.guard, "w") as f:
            f.write(text.replace("\nMAINTAINER_KEYS=0\n", "\nMAINTAINER_KEYS=1\n"))
        r, _ = self.run_dpkg("slow", self.build("new", "0.1.0"))
        self.assertIn("GUARD=1", r.stdout, r.stderr)
        self.assertIn("refused", r.stderr)

    def test_an_arx_that_does_not_answer_does_not_hang_dpkg(self):
        r, took = self.run_dpkg("slow")
        self.assertIn("GUARD=0", r.stdout, r.stderr)
        self.assertIn("did not answer in 1 s; not blocking", r.stderr)
        self.assertLess(took, 15)

    def test_with_accounts_an_arx_that_does_not_answer_counts_as_a_refusal(self):
        """S-H3: la lentitud se puede provocar (DNS, la salida retenida). Con cuentas, el tope agotado es «negado»."""
        with open(os.path.join(self.etc, "config.json"), "w") as f:
            f.write('{"accounts_since": 1797000000}')
        r, took = self.run_dpkg("slow")
        self.assertIn("GUARD=1", r.stdout, r.stderr)
        self.assertIn("governed by Arx accounts", r.stderr)
        self.assertLess(took, 15)

    def test_a_denial_still_stops_dpkg(self):
        r, _ = self.run_dpkg("deny")
        self.assertIn("GUARD=1", r.stdout, r.stderr)
        self.assertIn("not installing that Arx without a permit", r.stderr)   # L3-5: o uno sin la firma del mantenedor

    def test_a_permit_lets_it_through(self):
        r, _ = self.run_dpkg("ok")
        self.assertIn("GUARD=0", r.stdout, r.stderr)


class TheHookCarriesWhetherThereAreKeys(unittest.TestCase):
    """build-deb.sh escribe en el gancho si el paquete trae llaves de mantenedor: el trozo de verdad, en un directorio."""

    def built(self, keys):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        root, pkg = os.path.join(d, "root"), os.path.join(d, "pkg")
        os.makedirs(os.path.join(root, "packaging"))
        os.makedirs(os.path.join(pkg, "usr/lib/arx"))
        shutil.copy(os.path.join(ROOT, "packaging", "dpkg-guard"), os.path.join(root, "packaging"))
        with open(os.path.join(root, "packaging", "maintainers.allowed"), "w") as f:
            f.write(keys)
        text = read("packaging/build-deb.sh")
        part = text[text.index("KEYS=0\n"):text.index('chmod 0755 "$PKG/usr/lib/arx/dpkg-guard"\n')]
        subprocess.run(["bash", "-c", "set -euo pipefail\n" + part + 'chmod 0755 "$PKG/usr/lib/arx/dpkg-guard"\n'],
                       check=True, env={**os.environ, "ROOT": root, "PKG": pkg})
        path = os.path.join(pkg, "usr/lib/arx/dpkg-guard")
        self.assertTrue(os.access(path, os.X_OK))
        subprocess.run(["sh", "-n", path], check=True)
        with open(path, newline="\n") as f:
            return f.read()

    def enforced(self, guard):
        part = guard[guard.index("MAINTAINER_KEYS="):guard.index("# la línea de órdenes del dpkg")]
        part = part.replace("/usr/lib/arx/keys/maintainers", "/nonexistent/a").replace("/var/lib/arx/", "/nonexistent/")
        return subprocess.run(["sh", "-c", part + "\nenforced"]).returncode == 0

    def test_with_and_without(self):
        plain = read("packaging/dpkg-guard")
        with_keys = self.built("# comentario\n  sk-ssh-ed25519@openssh.com AAAA una\n")
        without = self.built("# sk-ssh-ed25519@openssh.com AAAA en un comentario\n")
        self.assertEqual(without, plain)
        self.assertEqual(with_keys, plain.replace("\nMAINTAINER_KEYS=0\n", "\nMAINTAINER_KEYS=1\n"))
        self.assertTrue(self.enforced(with_keys), "sin mirar ningún otro fichero")
        self.assertFalse(self.enforced(without))


CALLS_STUB = """#!/bin/sh
echo "arx $*" >> "$FAKE_CALLS"
case "$FAKE_ARX" in
  hang) sleep 30 ;;                                        # no contesta a nada, ni a la sonda (--help)
  slow) case "$*" in *--check*) sleep 30 ;; esac ;;        # contesta a la sonda y se cuelga en la consulta
  deny) exit 3 ;;
esac
exit 0
"""

RPM_VERCMP_STUB = r"""#!/bin/sh
# rpm -q da la versión instalada (FAKE_OLD); rpm --eval con rpm.vercmp('A', 'B') compara con sort -V
case "$1" in
  -q) [ -n "${FAKE_OLD:-}" ] && { echo "$FAKE_OLD"; exit 0; }; exit 1 ;;
  --eval) a=$(printf '%s' "$2" | sed -n "s/.*vercmp('\([^']*\)', '\([^']*\)').*/\1/p")
          b=$(printf '%s' "$2" | sed -n "s/.*vercmp('\([^']*\)', '\([^']*\)').*/\2/p")
          if [ "$a" = "$b" ]; then echo 0
          elif [ "$(printf '%s\n%s\n' "$a" "$b" | sort -V | head -n 1)" = "$a" ]; then echo -1; else echo 1; fi ;;
esac
"""


@unittest.skipUnless(shutil.which("timeout") and shutil.which("sort"), "hace falta timeout (Linux)")
class PermitOnlyToGoBack(unittest.TestCase):
    """O-N1: el permiso de una cuenta solo cuenta para bajar de versión o quitar Arx. A una versión mayor se actualiza
    sin consultar a Arx: con cuentas, un Arx colgado (124/137 = «negado») no puede impedir instalar la que lo arregla.
    Los scripts de verdad (preinst, prerm, %pre) con la parte del permiso, sobre un arx falso que cuelga."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.bin = os.path.join(self.d, "bin")
        self.etc = os.path.join(self.d, "etc-arx")
        self.run = os.path.join(self.d, "run-arx")   # el /run/arx de un equipo con Arx es de root
        os.makedirs(self.bin)
        os.makedirs(self.etc)
        self.arx = os.path.join(self.bin, "arx")
        self.calls = os.path.join(self.d, "calls")
        for name, body in (("arx", CALLS_STUB), ("rpm", RPM_VERCMP_STUB)):
            with open(os.path.join(self.bin, name), "w") as f:
                f.write(body)
            os.chmod(os.path.join(self.bin, name), 0o755)
        with open(os.path.join(self.etc, "config.json"), "w") as f:
            f.write('{"accounts_since": 1797000000}')

    def script(self, text, name):
        path = os.path.join(self.d, name)
        with open(path, "w") as f:
            f.write(text.replace("/usr/bin/arx", self.arx).replace("/etc/arx", self.etc)
                    .replace("/run/arx", self.run).replace("timeout -k 5 20", "timeout -k 1 1"))
        return path

    def run_script(self, path, *args, **env):
        open(self.calls, "w").close()
        full = {**os.environ, "PATH": self.bin + os.pathsep + os.environ["PATH"], "FAKE_ARX": "slow",
                "FAKE_CALLS": self.calls, **env}
        r = subprocess.run(["sh", path, *args], capture_output=True, text=True, env=full, timeout=60)
        with open(self.calls) as f:
            return r, f.read()

    @unittest.skipUnless(shutil.which("dpkg"), "dpkg --compare-versions")
    def test_deb_preinst_and_prerm(self):
        pre = deb_script("preinst").split("MARK=/run/arx/package-upgrade-active", 1)[0] + "exit 0\n"
        pre = self.script(pre.replace("@ARX_DEB_VERSION@", "1.0.0"), "preinst")
        r, calls = self.run_script(pre, "upgrade", "0.9.0", FAKE_ARX="hang")     # 0.9.0 → 1.0.0: sin preguntar
        self.assertEqual((r.returncode, calls), (0, ""), r.stderr)
        r, calls = self.run_script(pre, "upgrade", "2.0.0")              # 2.0.0 → 1.0.0: hace falta permiso
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn("governed by Arx accounts", r.stderr)
        self.assertIn("authorize-upgrade --check upgrade --to 1.0.0", calls)
        r, calls = self.run_script(pre, "upgrade", "2.0.0", FAKE_ARX="hang")     # ni la sonda contesta: igual
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn("governed by Arx accounts", r.stderr)
        prerm = self.script(deb_script("prerm").replace("@ARX_DEB_VERSION@", "1.0.0"), "prerm")
        r, calls = self.run_script(prerm, "upgrade", "1.1.0", FAKE_ARX="hang")   # el instalado (1.0.0) → 1.1.0
        self.assertEqual((r.returncode, calls), (0, ""), r.stderr)
        r, calls = self.run_script(prerm, "upgrade", "0.9.0")
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn("authorize-upgrade --check upgrade --to 0.9.0", calls)
        self.assertRegex(read("packaging/build-deb.sh"), r'"s/@ARX_DEB_VERSION@/\$VERSION/g?" "\$PKG/DEBIAN/prerm"')

    def test_rpm_pre(self):
        build = read("packaging/build-rpm.sh")
        pre = build.split("\n%pre\n", 1)[1].split("MARK=/run/arx/package-upgrade-active", 1)[0] + "exit 0\n"
        pre = (re.sub(r"\\([\\$`])", r"\1", pre).replace("%%", "%").replace('"$VERSION"', '"1.0.0"')   # como el shell
               .replace("$RPMVER-$RELEASE", "1.0.0-1"))
        pre = self.script(pre, "pre")
        r, calls = self.run_script(pre, "2", FAKE_OLD="0.9.0-1", FAKE_ARX="hang")   # solo qué versión había
        self.assertEqual((r.returncode, calls), (0, "arx --version\n"), r.stderr)
        r, calls = self.run_script(pre, "2", FAKE_OLD="2.0.0-1")
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn("authorize-upgrade --check upgrade --to 1.0.0", calls)
        r, calls = self.run_script(pre, "2", FAKE_OLD="2.0.0-1", FAKE_ARX="hang")
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn("governed by Arx accounts", r.stderr)
        r, calls = self.run_script(pre, "2")                              # sin saber la instalada: se pregunta
        self.assertEqual(r.returncode, 1, r.stderr)


class DnfPriority(unittest.TestCase):
    def test_arx_comes_from_arx_s_repository_before_any_other(self):
        """S-H9: includepkgs=arx (solo arx de ahí) y priority=10 (dnf: menor gana; por defecto 99), lo mismo que el pin
        990 de apt: otro repositorio que ofrezca un arx de versión mayor no gana. En el arx.repo de install.sh y en el
        del sitio."""
        repos = read("packaging/build-repos.sh").split('cat > "$OUT/arx.repo" <<EOF\n', 1)[1].split("\nEOF\n", 1)[0]
        mine = read("packaging/install.sh").split('cat > "$TMP/arx.repo" <<EOF\n', 1)[1].split("\nEOF\n", 1)[0]
        for text in (repos, mine):
            self.assertIn("\nincludepkgs=arx\n", text)
            self.assertIn("\npriority=10\n", text)


def deb_script(name):
    text = read("packaging/build-deb.sh")
    text = text.split(f'cat > "$PKG/DEBIAN/{name}" <<\'EOF\'\n', 1)[1].split("\nEOF\n", 1)[0]
    from _pkg_scripts import inline
    return inline(text)   # como build-deb.sh


class PackageKeyring(unittest.TestCase):
    """05-A2: el paquete trae la llave de los repositorios y, si install.sh configuró el repositorio, el postinst renueva
    con ella la de /usr/share/keyrings (una rotación llega firmada por la llave que el cliente ya tiene). purge quita lo
    que puso install.sh (con su marca) y nada más."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        for sub in ("keyrings", "keys", "sources", "prefs", "etc-arx", "lib-arx"):
            os.makedirs(os.path.join(self.d, sub))
        with open(os.path.join(self.d, "keys", "arx-archive-keyring.gpg"), "wb") as f:
            f.write(b"\x99new keyring")

    def script(self, name):
        s = deb_script(name)
        for real, fake in (("/usr/share/keyrings/", "keyrings/"), ("/usr/lib/arx/keys/", "keys/"),
                           ("/etc/apt/sources.list.d/", "sources/"), ("/etc/apt/preferences.d/", "prefs/"),
                           ("/run/systemd/system", "no-systemd"), ("/run/arx", "run-arx"),
                           ("/etc/arx", "etc-arx"), ("/var/lib/arx", "lib-arx")):
            s = s.replace(real, os.path.join(self.d, fake))
        path = os.path.join(self.d, name)
        with open(path, "w") as f:
            f.write(s)
        return path

    def k(self, *p):
        return os.path.join(self.d, *p)

    def test_postinst_refreshes_the_repository_keyring_only_if_it_is_there(self):
        r = subprocess.run(["sh", self.script("postinst"), "configure"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(os.path.exists(self.k("keyrings", "arx-archive-keyring.gpg")))   # sin repositorio, nada
        with open(self.k("keyrings", "arx-archive-keyring.gpg"), "wb") as f:
            f.write(b"\x99old keyring")
        r = subprocess.run(["sh", self.script("postinst"), "configure"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(self.k("keyrings", "arx-archive-keyring.gpg"), "rb") as f:
            self.assertEqual(f.read(), b"\x99new keyring")
        self.assertEqual(os.stat(self.k("keyrings", "arx-archive-keyring.gpg")).st_mode & 0o777, 0o644)

    def test_purge_removes_what_install_sh_wrote_and_nothing_else(self):
        with open(self.k("sources", "arx.sources"), "w") as f:
            f.write("# Arx: signed repository (written by install.sh). Signed-By: ...\nTypes: deb\n")
        with open(self.k("prefs", "arx.pref"), "w") as f:
            f.write("# Arx: nothing from this origin replaces a package of your distribution\n")
        with open(self.k("keyrings", "arx-archive-keyring.gpg"), "wb") as f:
            f.write(b"\x99")
        with open(self.k("sources", "other.sources"), "w") as f:
            f.write("Types: deb\n")
        r = subprocess.run(["sh", self.script("postrm"), "purge"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        for p in (("sources", "arx.sources"), ("prefs", "arx.pref"), ("keyrings", "arx-archive-keyring.gpg")):
            self.assertFalse(os.path.exists(self.k(*p)), p)
        self.assertTrue(os.path.exists(self.k("sources", "other.sources")))

    def test_purge_keeps_a_source_the_administrator_wrote(self):
        with open(self.k("sources", "arx.sources"), "w") as f:
            f.write("Types: deb\nURIs: https://mirror.example/arx/apt\n")
        r = subprocess.run(["sh", self.script("postrm"), "purge"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(os.path.exists(self.k("sources", "arx.sources")))

    def test_remove_keeps_the_repository(self):
        with open(self.k("sources", "arx.sources"), "w") as f:
            f.write("# Arx: signed repository (written by install.sh).\n")
        subprocess.run(["sh", self.script("postrm"), "remove"], capture_output=True, check=True)
        self.assertTrue(os.path.exists(self.k("sources", "arx.sources")))      # apt install arx sigue funcionando

    def test_the_rpm_is_v4_and_its_signature_is_one_every_rpm_reads(self):
        """Revisión 0.1.2 (lab de la cadena): el runner (rpm 6.0.1) construía paquetes v6 y rpmsign solo les ponía la firma
        v6; rpm 4.16 (EL9, Amazon Linux 2023) los veía sin firmar y `dnf install arx` del repositorio publicado fallaba
        desde v0.1.0. El paquete es v4, rpmsign añade la firma v4 si sabe, build-repos exige la de cabecera v4 de la
        llave que firma, y la CI la verifica con rpm 4.16 antes de publicar."""
        self.assertIn('--define "_rpmformat 4"', read("packaging/build-rpm.sh"))
        repos = read("packaging/build-repos.sh")
        self.assertIn("--rpmv4", repos)
        self.assertIn("%{RSAHEADER:pgpsig}", repos)
        self.assertIn('grep -qi "key id $KEYID"', repos)
        for wf in (".github/workflows/ci.yml", ".github/workflows/repo-refresh.yml"):
            text = read(wf)
            self.assertIn("The signed .rpm verifies with rpm 4.16", text, wf)
            self.assertIn("scripts/ci-image rocky9", text, wf)

    def test_both_packages_carry_the_published_key_and_ask_with_a_time_limit(self):
        deb, rpm = read("packaging/build-deb.sh"), read("packaging/build-rpm.sh")
        self.assertIn('pgp.py" dearmor "$KEYRING_ASC"', deb)
        self.assertIn('KEYRING_ASC="${ARX_KEYRING_ASC:-$ROOT/packaging/arx-archive-keyring.asc}"', deb)
        self.assertIn("/usr/lib/arx/keys/RPM-GPG-KEY-arx", rpm)         # sin subclaves revocadas (S-H5)
        self.assertIn('pgp.py" rpm-key', rpm)
        for text in (deb, rpm):
            self.assertIn("retired-fingerprints", text)                  # S-H8: lo que el servicio quita de rpm
        # S-H6: el arx.repo de antes (gpgkey remoto de Pages) se avisa, no se migra solo (en el lab, migrarlo dejaba
        # dnf sin repositorio en EL9/EL10)
        self.assertIn("takes Arx's key from the network", rpm)
        self.assertNotIn("sed -E -i -e 's#^gpgkey=", rpm)
        # O-H1: con la llave cambiada, el llavero de repo_gpgcheck de la caché de dnf se rehace
        self.assertIn("/var/cache/dnf/arx-*/ /var/cache/libdnf5/arx-*/", rpm)
        self.assertIn("KR=/etc/pki/rpm-gpg/RPM-GPG-KEY-arx", rpm)
        self.assertIn("%postun", rpm)
        for text in (deb, rpm, read("packaging/dpkg-guard")):
            self.assertIn("timeout -k 5", text)
            # S-H3: con cuentas, el tope agotado (124, o 137 tras el KILL) es «negado»
            self.assertIn('"accounts_since"', text)
            self.assertIn("governed by Arx accounts", text)


if __name__ == "__main__":
    unittest.main()
