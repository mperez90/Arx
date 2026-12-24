"""B75 · packaging/install.sh: apt instala el .deb y sus dependencias en un solo paso, la salida es limpia y hay un
único mensaje final. Se corre el script de verdad (`sh install.sh`) con `apt-get`, `dpkg-query`, `curl`, `systemctl`
y `arx` simulados en el PATH: sin red, sin root, sin tocar el host. Los contenedores reales (Ubuntu 24.04/22.04,
Debian 13) lo comprueban en el lab de instalación. Corre con:  python -m unittest discover -s tests
"""
import hashlib
import os
import re
import shutil
import stat
import subprocess
import tempfile
import unittest

ROOT = os.path.join(os.path.dirname(__file__), "..")
SCRIPT = os.environ.get("ARX_INSTALL_SH") or os.path.join(ROOT, "packaging", "install.sh")
DEB_BYTES = b"!<arch>\nfake deb\n"

STUBS = {
    "id": '#!/bin/sh\n[ "$1" = "-u" ] && echo 0 || echo root\n',
    # dpkg --compare-versions A lt B: «es anterior» solo con FAKE_OLDER (lo que se prueba es qué hace install.sh)
    "dpkg": '#!/bin/sh\n[ "$1" = --compare-versions ] && { [ -n "${FAKE_OLDER:-}" ]; exit $?; }\nexit 0\n',
    "dpkg-deb": '#!/bin/sh\n[ -n "${FAKE_PKG_VERSION:-}" ] && { echo "$FAKE_PKG_VERSION"; exit 0; }\nexit 1\n',
    # dpkg-query -W -f='${Status}' NAME → «install ok installed» solo para lo de FAKE_INSTALLED; ${Version} → la
    # instalada: la que dejó el último «apt-get install» (fichero junto al registro) o FAKE_VERSION
    "dpkg-query": '#!/bin/sh\nfor a; do last="$a"; done\n'
                  'case "$*" in *Version*)\n'
                  '  [ -f "$FAKE_LOG.version" ] && { cat "$FAKE_LOG.version"; exit 0; }\n'
                  '  case " $FAKE_INSTALLED " in *" $last "*) printf "%s" "${FAKE_VERSION:-0.1.1.1}"; exit 0;; esac; exit 1;;\n'
                  'esac\n'
                  'case " $FAKE_INSTALLED $([ -f "$FAKE_LOG.version" ] && echo arx) " in *" $last "*) '
                  'printf "install ok installed";; *) exit 1;; esac\n',
    # el real si lo hay (Linux; en Rocky no viene shasum), shasum en macOS
    "sha256sum": '#!/bin/sh\nfor t in /usr/bin/sha256sum /bin/sha256sum; do [ -x "$t" ] && exec "$t" "$@"; done\n'
                 'exec shasum -a 256 "$@"\n',
    "arx": '#!/bin/sh\necho "arx $*" >> "$FAKE_LOG"\nexit 0\n',
    "systemctl": "#!/bin/sh\nexit 0\n",
    "apt-get": r"""#!/bin/sh
echo "apt-get $*" >> "$FAKE_LOG"
case "$1" in
  update) echo "Hit:1 http://archive.ubuntu.com noble InRelease"; echo "Reading package lists... Done"; exit 0;;
esac
# install: el último argumento es el .deb; apt (usuario _apt) tiene que poder leerlo
for a; do deb="$a"; done
case "$deb" in /*) ;; *) echo "apt-get: not an absolute path: $deb" >> "$FAKE_LOG"; exit 100;; esac
[ -r "$deb" ] || { echo "apt-get: cannot read $deb" >> "$FAKE_LOG"; exit 100; }
[ "$(ls -ld "$(dirname "$deb")" | cut -c8-10)" = "r-x" ] || echo "apt-get: directory not readable by _apt" >> "$FAKE_LOG"
echo "env DEBIAN_FRONTEND=$DEBIAN_FRONTEND NEEDRESTART_MODE=$NEEDRESTART_MODE" >> "$FAKE_LOG"
echo "Reading package lists... Done"
echo "The following NEW packages will be installed: auditd arx"
if [ -n "$FAKE_APT_FAIL" ]; then
  echo "E: Unable to locate package auditd" >&2
  exit 100
fi
echo "Setting up arx (0.0.9) ..."
printf '\nArx installed. To put it on guard:\n  sudo arx setup            # language, LLM model, authorization word, license\n\n'
printf '%s' "${FAKE_NEW_VERSION:-0.1.2}" > "$FAKE_LOG.version"
exit 0
""",
    "curl": r"""#!/bin/sh
echo "curl $*" >> "$FAKE_LOG"
url="$2"; out="$4"
case "$url" in
  */SHA256SUMS) printf '%s  %s\n' "$FAKE_SUM" "${FAKE_ASSET:-arx_all.deb}" > "$out";;
  *) cp "$FAKE_DEB" "$out";;
esac
""",
}


class InstallShTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.bin = os.path.join(self.dir, "bin")
        os.mkdir(self.bin)
        for name, body in STUBS.items():
            path = os.path.join(self.bin, name)
            with open(path, "w") as f:
                f.write(body)
            os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR)
        self.deb = os.path.join(self.dir, "arx_all.deb")
        with open(self.deb, "wb") as f:
            f.write(DEB_BYTES)
        self.log = os.path.join(self.dir, "calls.log")
        open(self.log, "w").close()

    def run_install(self, installed="python3 auditd", cwd=None, **env):
        full = {"PATH": self.bin + os.pathsep + os.environ["PATH"], "FAKE_LOG": self.log,
                "FAKE_INSTALLED": installed, "FAKE_DEB": self.deb, "HOME": self.dir, "TMPDIR": self.dir, **env}
        return subprocess.run(["sh", SCRIPT], capture_output=True, text=True, env=full, cwd=cwd or self.dir)

    def calls(self):
        return _lines(self.log)

    def apt_calls(self):
        return [c for c in self.calls() if c.startswith("apt-get ")]

    def test_one_apt_call_installs_the_package_with_its_dependencies(self):
        r = self.run_install(ARX_DEB_PATH="arx_all.deb")  # ruta relativa: apt la tomaría por un nombre de paquete
        self.assertEqual(r.returncode, 0, r.stderr)
        installs = [c for c in self.apt_calls() if " install " in c]
        self.assertEqual(len(installs), 1, self.calls())
        self.assertIn("-y", installs[0])
        self.assertNotIn("dpkg", " ".join(self.calls()))  # ya no hay dpkg -i y «apt-get install -f» detrás
        self.assertNotIn("-f ", installs[0])
        self.assertIn("DPkg::Lock::Timeout=", installs[0])  # cloud-init o unattended-upgrades pueden tener el cerrojo
        self.assertFalse([c for c in self.calls() if c.startswith("apt-get:")], self.calls())

    def test_the_output_is_clean_and_there_is_a_single_final_message(self):
        r = self.run_install(ARX_DEB_PATH=self.deb)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.count("Arx installed"), 1, r.stdout)
        for noise in ("Reading package lists", "Setting up arx", "NEW packages", "Hit:1"):
            self.assertNotIn(noise, r.stdout + r.stderr)
        self.assertTrue(r.stdout.rstrip().endswith("man arx                   # the full manual"), r.stdout)

    def test_apt_gets_a_readable_absolute_copy_and_no_questions(self):
        r = self.run_install(ARX_DEB_PATH="arx_all.deb")
        self.assertEqual(r.returncode, 0, r.stderr)
        calls = self.calls()
        self.assertNotIn("apt-get: directory not readable by _apt", calls)
        self.assertIn("env DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l", calls)

    def test_the_package_lists_are_refreshed_only_when_a_dependency_is_missing(self):
        self.run_install(installed="python3 auditd", ARX_DEB_PATH=self.deb)
        self.assertEqual([c for c in self.apt_calls() if " update" in c], [])
        open(self.log, "w").close()
        self.run_install(installed="python3", ARX_DEB_PATH=self.deb)  # falta auditd
        kinds = [c.split()[1] for c in self.apt_calls()]
        self.assertEqual(kinds, ["update", "install"])

    def test_an_old_python_is_told_before_anything_is_touched(self):
        for version, ok in (("3.9.2-3", False), ("3.8.2-0ubuntu2", False), ("3.10.6-1~22.04", True), ("3.13.5-1", True)):
            with self.subTest(python=version):
                open(self.log, "w").close()
                r = self.run_install(ARX_DEB_PATH=self.deb, FAKE_VERSION=version)
                self.assertEqual(r.returncode == 0, ok, r.stdout + r.stderr)
                if not ok:
                    self.assertIn(version, r.stdout + r.stderr)
                    self.assertIn("Debian 12", r.stdout + r.stderr)
                    self.assertEqual(self.apt_calls(), [])

    def test_a_failed_install_shows_apt_s_output_and_does_not_claim_success(self):
        r = self.run_install(installed="python3", ARX_DEB_PATH=self.deb, FAKE_APT_FAIL="1")
        self.assertEqual(r.returncode, 1)
        self.assertIn("E: Unable to locate package auditd", r.stderr)
        self.assertNotIn("Arx installed", r.stdout)
        self.assertEqual(self.calls().count("arx telemetry ask"), 0)

    def test_arx_deb_path_must_be_a_file(self):
        r = self.run_install(ARX_DEB_PATH=os.path.join(self.dir, "nope.deb"))
        self.assertEqual(r.returncode, 1)
        self.assertIn("ARX_DEB_PATH", r.stdout)
        self.assertEqual(self.apt_calls(), [])

    def test_the_telemetry_question_comes_before_the_final_message(self):
        r = self.run_install(ARX_DEB_PATH=self.deb)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.calls().count("arx telemetry ask"), 1)

    @unittest.skipUnless(os.path.isdir("/run/systemd/system"), "el aviso de auditd solo existe en un host con systemd")
    def test_a_stopped_auditd_gets_one_warning_and_still_one_final_message(self):
        # systemctl simulado: is-active falla (parado) y enable --now también
        with open(os.path.join(self.bin, "systemctl"), "w") as f:
            f.write("#!/bin/sh\nexit 3\n")
        r = self.run_install(ARX_DEB_PATH=self.deb)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.count("auditd is installed but not running"), 1, r.stdout)
        self.assertEqual(r.stdout.count("Arx installed"), 1, r.stdout)


RPM_BYTES = b"\xed\xab\xee\xdb fake rpm\n"
DNF = r"""#!/bin/sh
echo "dnf $*" >> "$FAKE_LOG"
if [ -n "$FAKE_DNF_FAIL" ]; then
  echo "Error: Unable to find a match: audit" >&2
  exit 1
fi
echo "Installed: arx-0.1.0-1.noarch audit python3.11"
exit 0
"""


class RpmInstallTests(unittest.TestCase):
    """W9: en la familia RHEL el instalador baja el .rpm, lo verifica igual y lo instala con un solo dnf. El PATH es
    cerrado (los falsos y las utilidades básicas): en el runner de la CI hay dpkg y apt-get de verdad."""

    TOOLS = ("mktemp", "rm", "awk", "cut", "cat", "tr", "chmod", "cp", "mv", "mkdir", "dirname", "grep", "base64", "od")

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.bin = os.path.join(self.dir, "bin")
        os.mkdir(self.bin)
        stubs = {k: v for k, v in STUBS.items() if k not in ("dpkg", "dpkg-query", "apt-get")}
        stubs["dnf"] = DNF
        for name, body in stubs.items():
            path = os.path.join(self.bin, name)
            with open(path, "w") as f:
                f.write(body)
            os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR)
        for tool in self.TOOLS + ("sha256sum", "shasum"):
            real = shutil.which(tool)
            if real and not os.path.exists(os.path.join(self.bin, tool)):
                os.symlink(real, os.path.join(self.bin, tool))
        self.rpm = os.path.join(self.dir, "arx.noarch.rpm")
        with open(self.rpm, "wb") as f:
            f.write(RPM_BYTES)
        self.log = os.path.join(self.dir, "calls.log")
        open(self.log, "w").close()

    def run_install(self, **env):
        full = {"PATH": self.bin, "FAKE_LOG": self.log, "FAKE_DEB": self.rpm, "FAKE_ASSET": "arx.noarch.rpm",
                "HOME": self.dir, "TMPDIR": self.dir, **env}
        return subprocess.run([shutil.which("sh"), SCRIPT], capture_output=True, text=True, env=full, cwd=self.dir)

    def calls(self):
        return _lines(self.log)

    def dnf_installs(self):
        return [c for c in self.calls() if c.startswith("dnf ") and " install " in c]

    def test_one_dnf_call_installs_the_local_package(self):
        r = self.run_install(ARX_RPM_PATH=self.rpm)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.dnf_installs(), [f"dnf -y -q install {self.rpm}"])
        self.assertFalse([c for c in self.calls() if c.startswith("apt-get")])
        self.assertEqual(r.stdout.count("Arx installed"), 1, r.stdout)
        self.assertNotIn("Installed: arx", r.stdout + r.stderr)  # la salida de dnf, solo si falla
        self.assertEqual(self.calls().count("arx telemetry ask"), 1)

    def test_a_failed_install_shows_dnf_s_output_and_does_not_claim_success(self):
        r = self.run_install(ARX_RPM_PATH=self.rpm, FAKE_DNF_FAIL="1")
        self.assertEqual(r.returncode, 1)
        self.assertIn("Unable to find a match: audit", r.stderr)
        self.assertNotIn("Arx installed", r.stdout)

    def test_without_apt_or_dnf_it_says_what_to_do(self):
        os.unlink(os.path.join(self.bin, "dnf"))
        r = self.run_install(ARX_RPM_PATH=self.rpm)
        self.assertEqual(r.returncode, 1)
        self.assertIn("arx.pyz", r.stdout)
        self.assertIn("RHEL", r.stdout)


# ── 0.1.2 · cadena (05-A1): el instalador autentica con la llave que lleva dentro ─────────────────────────────────────
import sys  # noqa: E402

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _chainkit as ck  # noqa: E402


def _lines(path):
    with open(path) as f:
        return f.read().splitlines()

# curl simulado que sirve ficheros de un directorio: el nombre de la URL es el del fichero; si no está, falla (404)
SERVE_CURL = r"""#!/bin/sh
echo "curl $*" >> "$FAKE_LOG"
url="$2"; out="$4"
name="${url##*/}"
[ -f "$FAKE_SERVE/$name" ] || exit 22
cp "$FAKE_SERVE/$name" "$out"
"""

# apt-get del repositorio: «update» con la fuente de Arx responde como apt de verdad (comprobado en Ubuntu 22.04,
# Debian 12 y 13): firma mala con listas de antes → avisa (W:) y sale con 0; Release caducado → E: y 100
REPO_APT = r"""#!/bin/sh
echo "apt-get $*" >> "$FAKE_LOG"
case "$*" in
  *update*Dir::Etc::SourceList*)
    case "${FAKE_REPO:-ok}" in
      ok) echo "Get:1 https://mperez90.github.io/Arx/apt stable InRelease [3 kB]"; exit 0 ;;
      badsig) echo "Err:1 https://mperez90.github.io/Arx/apt stable InRelease"
              echo "W: An error occurred during the signature verification. The repository is not updated and the previous index files will be used."
              echo "W: Failed to fetch https://mperez90.github.io/Arx/apt/dists/stable/InRelease  NO_PUBKEY 0123456789ABCDEF"; exit 0 ;;
      expired) echo "E: Release file for https://mperez90.github.io/Arx/apt/dists/stable/InRelease is expired (invalid since 2d 3h). Updates for this repository will not be applied."; exit 100 ;;
    esac ;;
  *update*) [ -n "${FAKE_SYSTEM_W:-}" ] && echo "W: http://archive.ubuntu.com/ubuntu/dists/jammy/InRelease: Key is stored in legacy trusted.gpg keyring"; exit 0 ;;
esac
[ -n "${FAKE_APT_FAIL:-}" ] && { echo "E: Unable to locate package arx" >&2; exit 100; }
echo "Setting up arx (0.1.2) ..."
printf '%s' "${FAKE_NEW_VERSION:-0.1.2}" > "$FAKE_LOG.version"
exit 0
"""
# apt-cache traduce su salida al idioma del sistema: sin LC_ALL=C, en un servidor en español dice «Candidato:»
APT_CACHE = '#!/bin/sh\necho "apt-cache $*" >> "$FAKE_LOG"\n' \
            'w=Candidate; [ "${LC_ALL:-}" = C ] || w=Candidato\n' \
            'if [ -n "${FAKE_NO_CANDIDATE:-}" ]; then printf "arx:\\n  $w: (none)\\n"; ' \
            'else printf "arx:\\n  $w: 0.1.2\\n"; fi\n'


@unittest.skipUnless(ck.have("gpg", "gpgv", "gpgconf"), "hacen falta gpg y gpgv para firmar y verificar de verdad")
class SignedReleaseTests(unittest.TestCase):
    """ARX_FROM=release (y ARX_DEB_URL): SHA256SUMS.asc tiene que verificar con la llave de dentro de install.sh."""

    @classmethod
    def setUpClass(cls):
        cls.arx = ck.GPG("Arx TEST")
        cls.other = ck.GPG("Mallory", modern=False)

    @classmethod
    def tearDownClass(cls):
        cls.arx.close()
        cls.other.close()

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.bin = os.path.join(self.dir, "bin")
        self.serve = os.path.join(self.dir, "serve")
        self.root = os.path.join(self.dir, "root")
        for d in (self.bin, self.serve, self.root):
            os.mkdir(d)
        stubs = {**STUBS, "curl": SERVE_CURL}
        for name, body in stubs.items():
            ck.write_exe(os.path.join(self.bin, name), body)
        self.script = ck.install_sh_with_key(self.arx.armored(), os.path.join(self.dir, "install.sh"))
        self.log = os.path.join(self.dir, "calls.log")
        open(self.log, "w").close()
        self.publish(DEB_BYTES)

    def publish(self, payload: bytes, signer=None, asset="arx_all.deb", sums_name="arx_all.deb"):
        with open(os.path.join(self.serve, asset), "wb") as f:
            f.write(payload)
        sums = os.path.join(self.serve, "SHA256SUMS")
        with open(sums, "w") as f:
            f.write(f"{hashlib.sha256(payload).hexdigest()}  {sums_name}\n")
        (signer or self.arx).sign(sums)

    def run_install(self, path=None, installed="python3 auditd", **env):
        full = {"PATH": path or (self.bin + os.pathsep + os.environ["PATH"]), "FAKE_LOG": self.log,
                "FAKE_INSTALLED": installed, "FAKE_SERVE": self.serve, "HOME": self.dir, "TMPDIR": self.dir,
                "ARX_SYSROOT": self.root, "ARX_FROM": "release", **env}
        return subprocess.run(["sh", self.script], capture_output=True, text=True, env=full, cwd=self.dir)

    def installs(self):
        return [c for c in _lines(self.log) if c.startswith("apt-get install")]

    def test_a_signed_release_is_verified_and_installed_once(self):
        r = self.run_install()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("Signed by Arx's key and intact", r.stdout)
        self.assertEqual(len(self.installs()), 1)
        self.assertEqual(r.stdout.count("Arx installed"), 1)

    def test_a_signature_by_a_revoked_subkey_installs_nothing(self):
        """Revisión 0.1.2 (S-H1): gpgv sale con 0 ante una firma de una subclave revocada (avisa con REVKEYSIG en el
        canal de estado). Si se filtra la subclave de la CI, la revocación viaja en el install.sh nuevo y tiene que
        bastar: solo vale un VALIDSIG de una primaria permitida sin REVKEYSIG, EXPKEYSIG, BADSIG ni ERRSIG."""
        g = ck.GPG("Arx TEST revoked")
        self.addCleanup(g.close)
        with open(os.path.join(self.serve, "arx_all.deb"), "wb") as f:
            f.write(DEB_BYTES)
        sums = os.path.join(self.serve, "SHA256SUMS")
        with open(sums, "w") as f:
            f.write(f"{hashlib.sha256(DEB_BYTES).hexdigest()}  arx_all.deb\n")
        g.sign(sums)                                   # firmada ANTES de la revocación (o antedatada)
        g.revoke_subkey(g.signer.rstrip("!"), compromised=True)
        self.script = ck.install_sh_with_key(g.armored(), os.path.join(self.dir, "install.sh"))
        r = self.run_install()
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("NOT installing", r.stdout)
        self.assertEqual(self.installs(), [])

    def test_an_expired_or_revoked_sibling_subkey_does_not_void_a_good_signature(self):
        """Verificación 0.1.2 (S-N1): gpgv avisa con KEYEXPIRED por una subclave HERMANA caducada (la del año 1, unos 15
        meses después de la ceremonia) aunque la firma sea buena y de la subclave viva. Solo cuenta la subclave que
        firma (EXPKEYSIG, REVKEYSIG, EXPSIG); una hermana caducada o revocada no anula nada."""
        g = ck.GPG("Arx TEST siblings", past=ck.years_ago(2))       # su primera subclave caducó hace un año
        self.addCleanup(g.close)
        revoked = g.add_subkey("5y", past=ck.years_ago(2))
        g.add_subkey("1y")                                          # la viva, la que firma
        g.revoke_subkey(revoked, compromised=True)
        self.script = ck.install_sh_with_key(g.armored(), os.path.join(self.dir, "install.sh"))
        self.publish(DEB_BYTES, signer=g)
        r = self.run_install()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("Signed by Arx's key and intact", r.stdout)
        self.assertEqual(len(self.installs()), 1)

    def test_only_the_primaries_of_the_embedded_key_count(self):
        """Un VALIDSIG de una llave que no es la de Arx no vale aunque esté en el llavero (lista de huellas)."""
        with open(self.script) as f:
            text = f.read()
        self.assertRegex(text, r'(?m)^ARX_KEY_FPRS="[0-9A-F]{40}( [0-9A-F]{40})*"$')
        with open(self.script, "w") as f:
            f.write(re.sub(r'(?m)^ARX_KEY_FPRS=".*"$', 'ARX_KEY_FPRS="' + "0" * 40 + '"', text))
        r = self.run_install()
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertEqual(self.installs(), [])

    def test_a_bad_signature_installs_nothing(self):
        with open(os.path.join(self.serve, "SHA256SUMS"), "a") as f:   # cambiado después de firmar
            f.write(f"{'0' * 64}  extra\n")
        r = self.run_install()
        self.assertEqual(r.returncode, 1)
        self.assertIn("is not signed by Arx's key", r.stdout)
        self.assertEqual(self.installs(), [])

    def test_a_release_signed_by_another_key_installs_nothing(self):
        """Quien controle la release puede subir paquete, suma y firma: con su llave, no con la de Arx."""
        self.publish(DEB_BYTES, signer=self.other)
        r = self.run_install()
        self.assertEqual(r.returncode, 1)
        self.assertIn("NOT installing", r.stdout)
        self.assertEqual(self.installs(), [])

    def test_the_signed_sum_must_match_the_package(self):
        self.publish(DEB_BYTES)
        with open(os.path.join(self.serve, "arx_all.deb"), "wb") as f:
            f.write(DEB_BYTES + b"trojan")
        r = self.run_install()
        self.assertEqual(r.returncode, 1)
        self.assertIn("SHA-256 does not match", r.stdout)
        self.assertEqual(self.installs(), [])

    def test_the_sum_of_another_file_name_never_counts(self):
        self.publish(DEB_BYTES, sums_name="evil-arx_all.deb")
        r = self.run_install()
        self.assertEqual(r.returncode, 1)
        self.assertEqual(self.installs(), [])

    def test_without_a_signature_file_nothing_is_installed(self):
        """Una release de antes de 0.1.2 (o una a la que le quitaron la firma) no se instala por este camino."""
        os.unlink(os.path.join(self.serve, "SHA256SUMS.asc"))
        r = self.run_install()
        self.assertEqual(r.returncode, 1)
        self.assertIn("SHA256SUMS.asc", r.stdout)
        self.assertEqual(self.installs(), [])

    def test_without_gpgv_or_sqv_a_deb_is_never_installed_unverified(self):
        closed = os.path.join(self.dir, "closed")
        os.mkdir(closed)
        for name in os.listdir(self.bin):
            os.symlink(os.path.join(self.bin, name), os.path.join(closed, name))
        ck.closed_bin(closed, ck.BASIC_TOOLS)
        r = self.run_install(path=closed)
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("sqv or gpgv is needed", r.stdout)
        self.assertEqual(self.installs(), [])

    def test_sqv_is_used_where_there_is_no_gpgv(self):
        """Debian 13 trae sqv y no gpgv (comprobado en debian:13). Aquí sqv es un envoltorio de gpgv que exige los
        argumentos en el orden de sqv (--keyring K FIRMA DATOS): lo que se prueba es cómo lo llama install.sh."""
        closed = os.path.join(self.dir, "closed")
        os.mkdir(closed)
        for name in os.listdir(self.bin):
            os.symlink(os.path.join(self.bin, name), os.path.join(closed, name))
        ck.closed_bin(closed, ck.BASIC_TOOLS)
        gpgv = shutil.which("gpgv")
        # como sqv de Debian 13 (comprobado): sale con 0 y escribe la huella del certificado que firmó
        ck.write_exe(os.path.join(closed, "sqv"),
                     f'#!/bin/sh\necho "sqv $*" >> "$FAKE_LOG"\n[ "$1" = --keyring ] || exit 9\n'
                     f'h=$(mktemp -d); out=$({gpgv} --homedir "$h" --status-fd 1 --keyring "$2" "$3" "$4" 2>/dev/null); '
                     f'rc=$?; rm -rf "$h"; [ $rc = 0 ] || exit $rc\n'
                     f'echo "$out" | awk \'$2 == "VALIDSIG" {{print $NF}}\'\n')
        r = self.run_install(path=closed)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertTrue([c for c in _lines(self.log) if c.startswith("sqv --keyring ")])
        self.publish(DEB_BYTES, signer=self.other)
        r = self.run_install(path=closed)
        self.assertEqual(r.returncode, 1)

    def test_the_release_never_installs_an_older_version(self):
        """S-H7: quien pueda marcar como «latest» una versión vieja (y firmada) no la instala con install.sh."""
        r = self.run_install(installed="python3 auditd arx", FAKE_VERSION="0.1.3", FAKE_PKG_VERSION="0.1.1",
                             FAKE_OLDER="1")
        self.assertEqual(r.returncode, 1)
        self.assertIn("older than the installed 0.1.3", r.stdout)
        self.assertEqual(self.installs(), [])

    def test_a_fresh_install_never_gets_a_release_older_than_the_installer(self):
        """S-H7: sin Arx instalado no hay «la instalada» con la que comparar: install.sh lleva su propia versión como
        mínimo (ARX_MIN_VERSION). Quien marque como «latest» una estable vieja no la cuela en una instalación nueva."""
        r = self.run_install(installed="python3 auditd", FAKE_PKG_VERSION="0.1.0", FAKE_OLDER="1")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("older than this installer", r.stdout)
        self.assertEqual(self.installs(), [])

    def test_a_damaged_embedded_key_stops_everything(self):
        with open(self.script) as f:
            text = f.read()
        body = text.split("-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n", 1)
        with open(self.script, "w") as f:
            f.write(body[0] + "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n!!!!" + body[1][4:])
        r = self.run_install()
        self.assertEqual(r.returncode, 1)
        self.assertIn("key inside this installer is damaged", r.stdout)
        self.assertEqual(_lines(self.log), [])      # ni una descarga

    def test_an_installed_arx_without_the_repository_updates_from_the_verified_release(self):
        """Sin ARX_FROM, un Arx ya instalado sin el repositorio se actualiza desde la release (verificada) y no añade
        una fuente de paquetes que el propio Arx avisaría como crítica; se dice cómo pasarse al repositorio."""
        r = self.run_install(installed="python3 auditd arx", ARX_FROM="")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("Signed by Arx's key", r.stdout)
        self.assertIn("ARX_FROM=repo", r.stdout)
        self.assertFalse(os.path.exists(os.path.join(self.root, "etc", "apt", "sources.list.d", "arx.sources")))
        self.assertTrue([c for c in _lines(self.log)
                         if "releases/latest/download/arx_all.deb" in c])


@unittest.skipUnless(ck.have("gpg", "gpgconf"), "hace falta gpg para la llave de prueba")
class RepoModeTests(unittest.TestCase):
    """Por defecto, install.sh pone el repositorio firmado (llavero en /usr/share/keyrings, Signed-By, prioridad 100) y
    deja que apt verifique. apt es simulado: lo que se prueba es lo que escribe, cómo llama a apt, que no se fía de su
    código de salida y que deshace lo suyo si apt no verifica. apt de verdad: lab/chain-lab.sh en contenedores."""

    @classmethod
    def setUpClass(cls):
        cls.arx = ck.GPG("Arx TEST")
        cls.armored = cls.arx.armored()

    @classmethod
    def tearDownClass(cls):
        cls.arx.close()

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.bin = os.path.join(self.dir, "bin")
        self.root = os.path.join(self.dir, "root")
        os.mkdir(self.bin)
        os.makedirs(os.path.join(self.root, "etc", "ssl", "certs"))
        with open(os.path.join(self.root, "etc", "ssl", "certs", "ca-certificates.crt"), "w") as f:
            f.write("certs\n")
        for name, body in {**STUBS, "apt-get": REPO_APT, "apt-cache": APT_CACHE}.items():
            ck.write_exe(os.path.join(self.bin, name), body)
        self.script = ck.install_sh_with_key(self.armored, os.path.join(self.dir, "install.sh"))
        self.log = os.path.join(self.dir, "calls.log")
        open(self.log, "w").close()

    def p(self, path):
        return os.path.join(self.root, path.lstrip("/"))

    def run_install(self, installed="python3 auditd", **env):
        full = {"PATH": self.bin + os.pathsep + os.environ["PATH"], "FAKE_LOG": self.log, "FAKE_INSTALLED": installed,
                "HOME": self.dir, "TMPDIR": self.dir, "ARX_SYSROOT": self.root, "LANG": "es_ES.UTF-8", **env}
        return subprocess.run(["sh", self.script], capture_output=True, text=True, env=full, cwd=self.dir)

    def calls(self):
        return _lines(self.log)

    def test_by_default_it_sets_up_the_signed_repository_and_installs_from_it(self):
        r = self.run_install()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        with open(self.p("/usr/share/keyrings/arx-archive-keyring.gpg"), "rb") as f:
            self.assertEqual(f.read(), ck.pgp.dearmor(self.armored))        # la llave de dentro, en binario
        self.assertEqual(os.stat(self.p("/usr/share/keyrings/arx-archive-keyring.gpg")).st_mode & 0o777, 0o644)
        with open(self.p("/etc/apt/sources.list.d/arx.sources")) as f:
            src = f.read()
        self.assertIn("URIs: https://mperez90.github.io/Arx/apt\n", src)
        self.assertIn("Signed-By: /usr/share/keyrings/arx-archive-keyring.gpg\n", src)   # la ruta real, no la de prueba
        self.assertTrue(src.startswith("# Arx: signed repository"))                     # la marca que mira el purge
        with open(self.p("/etc/apt/preferences.d/arx.pref")) as f:
            pref = f.read()
        self.assertIn("Pin: origin mperez90.github.io\nPin-Priority: 100\n", pref)
        # S-H9: arx sale del repositorio de Arx aunque otra fuente ofrezca un «arx», y nunca hacia atrás (< 1000)
        self.assertIn("Package: arx\nPin: origin mperez90.github.io\nPin-Priority: 990\n", pref)
        self.assertLess(pref.index("Package: arx"), pref.index("Package: *"))
        update = [c for c in self.calls() if c.startswith("apt-get update") and "SourceList" in c]
        self.assertEqual(len(update), 1, self.calls())
        self.assertIn("Dir::Etc::SourceList=/etc/apt/sources.list.d/arx.sources", update[0])
        self.assertIn("Dir::Etc::SourceParts=/nonexistent", update[0])
        installs = [c for c in self.calls() if c.startswith("apt-get install")]
        self.assertEqual(len(installs), 1)
        self.assertTrue(installs[0].endswith(" arx"), installs)
        self.assertIn("Repository set up", r.stdout)
        self.assertEqual(r.stdout.count("Arx installed"), 1)

    def test_a_signature_apt_could_not_verify_installs_nothing_even_when_apt_exits_0(self):
        r = self.run_install(FAKE_REPO="badsig")
        self.assertEqual(r.returncode, 1)
        self.assertIn("could not verify Arx's repository", r.stdout)
        self.assertIn("NO_PUBKEY", r.stderr)
        self.assertFalse([c for c in self.calls() if c.startswith("apt-get install")])
        for path in ("/usr/share/keyrings/arx-archive-keyring.gpg", "/etc/apt/sources.list.d/arx.sources",
                     "/etc/apt/preferences.d/arx.pref"):
            self.assertFalse(os.path.exists(self.p(path)), path)     # sin una fuente rota detrás
        self.assertNotIn("Arx installed", r.stdout)

    def test_an_expired_repository_installs_nothing(self):
        r = self.run_install(FAKE_REPO="expired")
        self.assertEqual(r.returncode, 1)
        self.assertIn("is expired", r.stderr)
        self.assertFalse(os.path.exists(self.p("/etc/apt/sources.list.d/arx.sources")))

    def test_what_was_there_before_comes_back_after_a_failure(self):
        os.makedirs(self.p("/etc/apt/sources.list.d"))
        with open(self.p("/etc/apt/sources.list.d/arx.sources"), "w") as f:
            f.write("Types: deb\nURIs: https://mirror.example/arx/apt\n")
        r = self.run_install(FAKE_REPO="badsig", ARX_FROM="repo")
        self.assertEqual(r.returncode, 1)
        with open(self.p("/etc/apt/sources.list.d/arx.sources")) as f:
            self.assertEqual(f.read(), "Types: deb\nURIs: https://mirror.example/arx/apt\n")

    def test_running_it_again_rewrites_nothing(self):
        self.assertEqual(self.run_install().returncode, 0)
        before = {p: os.stat(self.p(p)).st_ino for p in ("/usr/share/keyrings/arx-archive-keyring.gpg",
                                                          "/etc/apt/sources.list.d/arx.sources")}
        r = self.run_install(installed="python3 auditd arx")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertNotIn("ARX_FROM=repo", r.stdout)     # configurado: sigue por el repositorio
        for path, ino in before.items():
            self.assertEqual(os.stat(self.p(path)).st_ino, ino, path)   # Arx no ve un cambio en sus fuentes de apt

    def test_a_repository_without_arx_installs_nothing(self):
        r = self.run_install(FAKE_NO_CANDIDATE="1")
        self.assertEqual(r.returncode, 1)
        self.assertIn("has no arx package", r.stdout)
        self.assertFalse(os.path.exists(self.p("/etc/apt/sources.list.d/arx.sources")))

    def test_a_failed_install_from_the_repository_takes_the_files_back(self):
        r = self.run_install(FAKE_APT_FAIL="1")
        self.assertEqual(r.returncode, 1)
        self.assertFalse(os.path.exists(self.p("/etc/apt/sources.list.d/arx.sources")))
        self.assertNotIn("Arx installed", r.stdout)

    def test_the_repository_url_must_be_https_and_a_plain_url(self):
        for url, ok in (("http://mirror.example/arx", False), ("https://m.example/a b", False),
                        ('https://m.example/a"; rm -rf /', False), ("ftp://m.example", False),
                        ("https://mirror.example/arx/", True)):
            open(self.log, "w").close()
            r = self.run_install(ARX_REPO_URL=url)
            self.assertEqual(r.returncode == 0, ok, (url, r.stdout))
        with open(self.p("/etc/apt/sources.list.d/arx.sources")) as f:
            self.assertIn("URIs: https://mirror.example/arx/apt\n", f.read())
        with open(self.p("/etc/apt/preferences.d/arx.pref")) as f:
            self.assertIn("Pin: origin mirror.example\n", f.read())

    def test_an_arx_source_written_by_hand_is_respected_never_duplicated(self):
        """O-H5/O-H6: con otra fuente de Arx (otro Signed-By), escribir arx.sources hacía fallar apt («Conflicting
        values set for option Signed-By»); con el mismo llavero, duplicaba cada fuente. Ahora para y dice cuál."""
        os.makedirs(self.p("/etc/apt/sources.list.d"))
        with open(self.p("/etc/apt/sources.list.d/arx.list"), "w") as f:
            f.write("deb [signed-by=/etc/apt/keyrings/arx.gpg] https://mperez90.github.io/Arx/apt stable main\n")
        r = self.run_install()
        self.assertEqual(r.returncode, 1)
        self.assertIn("already configured in: /etc/apt/sources.list.d/arx.list", r.stdout)
        self.assertIn("apt-get install arx", r.stdout)
        self.assertFalse(os.path.exists(self.p("/etc/apt/sources.list.d/arx.sources")))
        self.assertEqual([c for c in self.calls() if c.startswith("apt-get")], [])

    def test_an_arx_sources_without_the_installer_mark_is_not_overwritten(self):
        os.makedirs(self.p("/etc/apt/sources.list.d"))
        mine = "Types: deb\nURIs: https://mperez90.github.io/Arx/apt\nSuites: stable\nComponents: main\n"
        with open(self.p("/etc/apt/sources.list.d/arx.sources"), "w") as f:
            f.write(mine)
        r = self.run_install(ARX_FROM="repo")
        self.assertEqual(r.returncode, 1)
        with open(self.p("/etc/apt/sources.list.d/arx.sources")) as f:
            self.assertEqual(f.read(), mine)

    def test_a_warning_from_another_repository_does_not_abort(self):
        """O-H13: el update de Arx tiene su propio registro; una W: de otra fuente (el update del sistema para traer
        ca-certificates) no se toma por una firma de Arx que no verifica."""
        os.unlink(self.p("/etc/ssl/certs/ca-certificates.crt"))
        r = self.run_install(FAKE_SYSTEM_W="1")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(r.stdout.count("Arx installed"), 1)

    def test_nothing_changed_is_not_called_installed(self):
        """O-H2: sin cambio de versión, el instalador no dice «instalado»."""
        self.assertEqual(self.run_install().returncode, 0)          # instala 0.1.2 desde el repositorio
        r = self.run_install(installed="python3 auditd arx", FAKE_NEW_VERSION="0.1.2")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertNotIn("Arx installed", r.stdout)
        self.assertIn("Arx 0.1.2 is already the latest version: nothing changed", r.stdout)

    def test_a_script_cut_halfway_runs_nothing(self):
        """S-H14: con curl | sh, un corte de red deja medio script; todo va dentro de main y main va en la última
        línea: medio script define funciones y no hace nada."""
        with open(self.script) as f:
            text = f.read()
        self.assertTrue(text.rstrip().endswith('main "$@"'))
        for cut in (0.3, 0.6, 0.95):
            open(self.log, "w").close()
            half = os.path.join(self.dir, "half.sh")
            with open(half, "w") as f:
                f.write(text[:int(len(text) * cut)].rsplit("\n", 1)[0] + "\n")
            subprocess.run(["sh", half], capture_output=True, text=True, cwd=self.dir,
                           env={"PATH": self.bin + os.pathsep + os.environ["PATH"], "FAKE_LOG": self.log,
                                "ARX_SYSROOT": self.root, "TMPDIR": self.dir, "HOME": self.dir})
            self.assertEqual(self.calls(), [], cut)
            self.assertFalse(os.path.exists(self.p("/etc/apt/sources.list.d/arx.sources")), cut)

    def test_https_needs_the_system_authorities_first(self):
        os.unlink(self.p("/etc/ssl/certs/ca-certificates.crt"))
        r = self.run_install()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        apt = [c for c in self.calls() if c.startswith("apt-get")]
        self.assertIn("ca-certificates", apt[1])
        self.assertTrue(apt.index(apt[1]) < [i for i, c in enumerate(apt) if "SourceList" in c][0])


DNF_REPO = r"""#!/bin/sh
echo "dnf $*" >> "$FAKE_LOG"
for d in "$ARX_SYSROOT"/var/cache/dnf/* "$ARX_SYSROOT"/var/cache/libdnf5/*; do
  [ -e "$d" ] && echo "cache ${d#"$ARX_SYSROOT"}" >> "$FAKE_LOG"
done
[ -n "${FAKE_DNF_FAIL:-}" ] && { echo "Error: Failed to download metadata for repo 'arx': repomd.xml GPG signature verification error" >&2; exit 1; }
printf '%s' "${FAKE_NEW_VERSION:-0.1.2-1}" > "$FAKE_LOG.version"
exit 0
"""
RPM_STUB = r"""#!/bin/sh
case "$1" in
  -q) if [ "$2" = --qf ]; then
        [ -f "$FAKE_LOG.version" ] && { cat "$FAKE_LOG.version"; exit 0; }
        case " $FAKE_INSTALLED " in *" arx "*) printf "%s" "${FAKE_VERSION:-0.1.1.1-1}"; exit 0;; esac; exit 1
      fi
      [ -f "$FAKE_LOG.version" ] && exit 0
      case " $FAKE_INSTALLED " in *" $2 "*) exit 0;; esac; exit 1 ;;
  -qp) [ -n "${FAKE_PKG_VERSION:-}" ] && { echo "$FAKE_PKG_VERSION"; exit 0; }; exit 1 ;;
  --eval) [ -n "${FAKE_OLDER:-}" ] && echo -1 || echo 1; exit 0 ;;
esac
exit 1
"""


@unittest.skipUnless(ck.have("gpg", "gpgconf"), "hace falta gpg para la llave de prueba")
class RpmRepoModeTests(unittest.TestCase):
    """dnf: la llave como fichero local (nunca descargada de donde vienen los paquetes), gpgcheck y repo_gpgcheck."""

    @classmethod
    def setUpClass(cls):
        cls.arx = ck.GPG("Arx TEST")
        cls.armored = cls.arx.armored()

    @classmethod
    def tearDownClass(cls):
        cls.arx.close()

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.bin = os.path.join(self.dir, "bin")
        self.root = os.path.join(self.dir, "root")
        os.mkdir(self.bin)
        os.mkdir(self.root)
        stubs = {k: v for k, v in STUBS.items() if k not in ("dpkg", "dpkg-query", "apt-get")}
        stubs["dnf"] = DNF_REPO
        stubs["rpm"] = RPM_STUB
        for name, body in stubs.items():
            ck.write_exe(os.path.join(self.bin, name), body)
        ck.closed_bin(self.bin, ck.BASIC_TOOLS)
        self.script = ck.install_sh_with_key(self.armored, os.path.join(self.dir, "install.sh"))
        self.log = os.path.join(self.dir, "calls.log")
        open(self.log, "w").close()

    def p(self, path):
        return os.path.join(self.root, path.lstrip("/"))

    def run_install(self, installed="", **env):
        full = {"PATH": self.bin, "FAKE_LOG": self.log, "FAKE_INSTALLED": installed, "HOME": self.dir,
                "TMPDIR": self.dir, "ARX_SYSROOT": self.root, **env}
        return subprocess.run([shutil.which("sh"), self.script], capture_output=True, text=True, env=full,
                              cwd=self.dir)

    def dnf(self):
        return [c for c in _lines(self.log) if c.startswith("dnf ")]

    def test_by_default_it_sets_up_the_signed_repository_with_a_local_key(self):
        r = self.run_install()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        with open(self.p("/etc/pki/rpm-gpg/RPM-GPG-KEY-arx")) as f:
            self.assertEqual(ck.pgp.dearmor(f.read()), ck.pgp.dearmor(self.armored))   # sin revocadas: la misma
        with open(self.p("/etc/yum.repos.d/arx.repo")) as f:
            repo = f.read()
        for line in ("baseurl=https://mperez90.github.io/Arx/rpm", "gpgcheck=1", "repo_gpgcheck=1",
                     "gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-arx", "metadata_expire=6h", "includepkgs=arx",
                     "priority=10"):                       # S-H9: como el 990 de apt, sobre otro repo que ofrezca arx
            self.assertIn(line + "\n", repo)
        self.assertNotIn("gpgkey=http", repo)
        self.assertEqual(self.dnf(), ["dnf -y -q --refresh --setopt=arx.skip_if_unavailable=0 install arx"])

    def test_an_installed_arx_is_upgraded_from_the_repository(self):
        os.makedirs(self.p("/etc/yum.repos.d"))
        open(self.p("/etc/yum.repos.d/arx.repo"), "w").close()
        r = self.run_install(installed="arx")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.dnf(), ["dnf -y -q --refresh --setopt=arx.skip_if_unavailable=0 upgrade arx"])

    def test_an_unchanged_version_is_not_called_installed(self):
        os.makedirs(self.p("/etc/yum.repos.d"))
        open(self.p("/etc/yum.repos.d/arx.repo"), "w").close()
        r = self.run_install(installed="arx", FAKE_VERSION="0.1.2-1", FAKE_NEW_VERSION="0.1.2-1")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("already the latest version", r.stdout)
        self.assertNotIn("Arx installed", r.stdout)

    def test_another_arx_repo_file_is_respected(self):
        os.makedirs(self.p("/etc/yum.repos.d"))
        with open(self.p("/etc/yum.repos.d/asl.repo"), "w") as f:
            f.write("[asl-arx]\nbaseurl=https://mperez90.github.io/Arx/rpm\ngpgcheck=1\n")
        r = self.run_install()
        self.assertEqual(r.returncode, 1)
        self.assertIn("already configured in: /etc/yum.repos.d/asl.repo", r.stdout)
        self.assertEqual(self.dnf(), [])

    PAGES = ("[arx]\nname=Arx\nbaseurl=https://mperez90.github.io/Arx/rpm\nenabled=1\ngpgcheck=1\nrepo_gpgcheck=1\n"
             "gpgkey=https://mperez90.github.io/Arx/arx-archive-keyring.asc\n")

    def caches(self, *names):
        for n in names:
            os.makedirs(self.p("/var/cache/" + n + "/pubring"), exist_ok=True)

    def cached(self):
        return [c[6:] for c in _lines(self.log) if c.startswith("cache ")]

    def test_a_new_key_or_arx_repo_empties_dnf_s_cache_for_arx_only(self):
        """O-N2: el llavero de repo_gpgcheck de la caché de dnf es de la llave anterior; con otra llave o otro arx.repo
        y la caché vieja, dnf --refresh da «Bad GPG signature» y el deshacer dejaba el servidor sin repositorio. Se
        vacía antes de llamar a dnf, solo la de Arx, y solo si algo cambió."""
        self.caches("dnf/arx-1a2b3c", "libdnf5/arx-4d5e6f", "dnf/fedora-777")
        r = self.run_install()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.cached(), ["/var/cache/dnf/fedora-777"])
        open(self.log, "w").close()
        self.caches("dnf/arx-9f9f9f")
        r = self.run_install(installed="arx")                      # nada cambió: la caché se queda
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("/var/cache/dnf/arx-9f9f9f", self.cached())

    def test_the_arx_repo_from_the_site_is_switched_to_the_local_key(self):
        """O-N2: el arx.repo que se descargaba del sitio (0.1.0-0.1.1.1: gpgkey=https://…) se cambia por el de
        install.sh: copia para deshacer, la caché de dnf de Arx vacía y dnf --refresh."""
        os.makedirs(self.p("/etc/yum.repos.d"))
        with open(self.p("/etc/yum.repos.d/arx.repo"), "w") as f:
            f.write(self.PAGES)
        self.caches("dnf/arx-1a2b3c")
        r = self.run_install(installed="arx")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("from the site", r.stdout)
        with open(self.p("/etc/yum.repos.d/arx.repo")) as f:
            repo = f.read()
        self.assertIn("gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-arx\n", repo)
        self.assertNotIn("gpgkey=http", repo)
        self.assertEqual(self.cached(), [])
        self.assertEqual(self.dnf(), ["dnf -y -q --refresh --setopt=arx.skip_if_unavailable=0 upgrade arx"])

    def test_if_dnf_cannot_use_the_switched_repo_the_old_one_comes_back(self):
        os.makedirs(self.p("/etc/yum.repos.d"))
        with open(self.p("/etc/yum.repos.d/arx.repo"), "w") as f:
            f.write(self.PAGES)
        r = self.run_install(installed="arx", FAKE_DNF_FAIL="1")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        with open(self.p("/etc/yum.repos.d/arx.repo")) as f:
            self.assertEqual(f.read(), self.PAGES)
        self.assertFalse(os.path.exists(self.p("/etc/pki/rpm-gpg/RPM-GPG-KEY-arx")))

    def test_an_arx_repo_from_the_site_edited_by_hand_is_respected(self):
        os.makedirs(self.p("/etc/yum.repos.d"))
        with open(self.p("/etc/yum.repos.d/arx.repo"), "w") as f:
            f.write(self.PAGES + "exclude=arx-0.1.0*\n")
        r = self.run_install(installed="arx")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("already configured in: /etc/yum.repos.d/arx.repo", r.stdout)
        self.assertEqual(self.dnf(), [])

    def test_a_repository_dnf_cannot_verify_installs_nothing_and_leaves_nothing(self):
        r = self.run_install(FAKE_DNF_FAIL="1")
        self.assertEqual(r.returncode, 1)
        self.assertIn("GPG signature verification error", r.stderr)
        self.assertFalse(os.path.exists(self.p("/etc/yum.repos.d/arx.repo")))
        self.assertFalse(os.path.exists(self.p("/etc/pki/rpm-gpg/RPM-GPG-KEY-arx")))
        self.assertNotIn("Arx installed", r.stdout)


@unittest.skipUnless(ck.have("gpg", "gpgconf", "rpmbuild", "rpmsign", "rpmkeys"),
                     "hacen falta rpmbuild, rpmsign y rpmkeys (la familia RHEL de la CI)")
class RpmSignedReleaseTests(unittest.TestCase):
    """El .rpm de la release va firmado y rpmkeys lo comprueba con la llave de dentro, en una base de rpm aparte. Sin
    `_pkgverify_level signature`, rpm 4.x da por bueno un paquete SIN firma (comprobado en 4.16 y 4.19)."""

    @classmethod
    def setUpClass(cls):
        cls.arx = ck.GPG("Arx TEST")
        cls.other = ck.GPG("Mallory", modern=False)
        cls.work = tempfile.mkdtemp()
        cls.unsigned = ck.build_rpm(cls.work)

    @classmethod
    def tearDownClass(cls):
        cls.arx.close()
        cls.other.close()
        shutil.rmtree(cls.work, ignore_errors=True)

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.bin = os.path.join(self.dir, "bin")
        self.serve = os.path.join(self.dir, "serve")
        os.mkdir(self.bin)
        os.mkdir(self.serve)
        stubs = {k: v for k, v in STUBS.items() if k not in ("dpkg", "dpkg-query", "apt-get")}
        stubs.update(dnf=DNF, curl=SERVE_CURL)
        for name, body in stubs.items():
            ck.write_exe(os.path.join(self.bin, name), body)
        ck.closed_bin(self.bin, ck.BASIC_TOOLS + ("rpmkeys", "rpm", "gpgv"))
        self.script = ck.install_sh_with_key(self.arx.armored(), os.path.join(self.dir, "install.sh"))
        self.log = os.path.join(self.dir, "calls.log")
        open(self.log, "w").close()

    def publish(self, rpm_signer=None, sums_signer=None):
        dest = os.path.join(self.serve, "arx.noarch.rpm")
        shutil.copy(self.unsigned, dest)
        if rpm_signer is not None:
            ck.rpmsign(rpm_signer, dest)
        with open(dest, "rb") as f:
            digest = hashlib.sha256(f.read()).hexdigest()
        with open(os.path.join(self.serve, "SHA256SUMS"), "w") as f:
            f.write(f"{digest}  arx.noarch.rpm\n")
        (sums_signer or self.arx).sign(os.path.join(self.serve, "SHA256SUMS"))

    def run_install(self, **env):
        full = {"PATH": self.bin, "FAKE_LOG": self.log, "FAKE_SERVE": self.serve, "HOME": self.dir, "TMPDIR": self.dir,
                "ARX_SYSROOT": self.dir, "ARX_FROM": "release", **env}
        return subprocess.run([shutil.which("sh"), self.script], capture_output=True, text=True, env=full,
                              cwd=self.dir)

    def dnf_installs(self):
        return [c for c in _lines(self.log) if c.startswith("dnf ")]

    def test_a_signed_rpm_is_installed(self):
        self.publish(rpm_signer=self.arx)
        r = self.run_install()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(len(self.dnf_installs()), 1)

    def test_an_unsigned_rpm_is_refused_even_with_a_signed_sum(self):
        self.publish(rpm_signer=None)
        r = self.run_install()
        self.assertEqual(r.returncode, 1)
        self.assertIn("not signed by Arx's key", r.stdout)
        self.assertEqual(self.dnf_installs(), [])

    def test_an_rpm_signed_by_another_key_is_refused(self):
        self.publish(rpm_signer=self.other)
        r = self.run_install()
        self.assertEqual(r.returncode, 1)
        self.assertEqual(self.dnf_installs(), [])

    def test_without_gpgv_the_rpm_signature_is_what_counts(self):
        """Alma 10 y Amazon Linux 2023 no traen gpgv (comprobado): rpmkeys sí está siempre."""
        self.publish(rpm_signer=self.arx)
        os.unlink(os.path.join(self.bin, "gpgv"))
        r = self.run_install()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.publish(rpm_signer=self.other)
        self.assertEqual(self.run_install().returncode, 1)


if __name__ == "__main__":
    unittest.main()
