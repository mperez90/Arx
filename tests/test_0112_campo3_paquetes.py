"""0.1.2 · campo rc3: el sello de los paquetes en el campo.

  · H6: una pasada a mitad de una transacción de dpkg (unattended-upgrades) no da un `manifest_tamper` falso: se espera
    a que dpkg termine (su cerrojo, su diario updates/, una acción abierta en dpkg.log) y lo que cambió mientras se
    verificaba se vuelve a mirar; y «passwd:amd64» es un paquete, no una clave;
  · H12: el paquete de Arx se verifica con la declaración firmada por su mantenedor (relsig), en .deb y en .rpm; una
    versión sin ella (una candidata) se dice en bajo, no como «sin verificar» en alto;
  · H18: el gate no lanza `apt-cache policy` para saber si un programa viene de un repositorio firmado.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import hashlib  # noqa: E402
import shutil  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "src"))
sys.path.insert(0, HERE)

import _pgptest  # noqa: E402
from test_0112_lim_confianza_manifiestos import SSHD, Repo, make_deb  # noqa: E402

from arx import redact, relsig  # noqa: E402
from arx.i18n import tr  # noqa: E402
from arx.modules import aptchain, pkgdb, pkgseal, pkgtx, provenance, rpmtrust  # noqa: E402
from arx.modules.response import policy  # noqa: E402


class DpkgBusy(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        for target, value in ((policy, "_package_manager_running"), (pkgtx, "open_now")):
            p = mock.patch.object(target, value, lambda *a, **k: False)
            p.start()
            self.addCleanup(p.stop)

    def test_the_three_signs_of_a_transaction(self):
        self.assertIsNone(pkgseal.dpkg_busy(updates=self.d))
        open(os.path.join(self.d, "tmp.i"), "w").close()       # lo que no es una entrada del diario no cuenta
        self.assertIsNone(pkgseal.dpkg_busy(updates=self.d))
        open(os.path.join(self.d, "0003"), "w").close()
        self.assertEqual(pkgseal.dpkg_busy(updates=self.d), "updates")
        os.unlink(os.path.join(self.d, "0003"))
        with mock.patch.object(policy, "_package_manager_running", lambda locks: tuple(locks) == pkgseal.DPKG_LOCKS):
            self.assertEqual(pkgseal.dpkg_busy(updates=self.d), "lock")
        with mock.patch.object(pkgtx, "open_now", lambda now=None: True):
            self.assertEqual(pkgseal.dpkg_busy(updates=self.d), "dpkg.log")

    def test_no_pass_while_dpkg_works_and_never_forever(self):
        with mock.patch.object(pkgseal, "_backend", lambda: "dpkg"), \
                mock.patch.object(pkgdb, "generation", lambda: "g2"), \
                mock.patch.object(pkgseal, "_last", [100.0, "g1"]), \
                mock.patch.object(pkgseal, "_busy_since", [0.0]):
            with mock.patch.object(pkgseal, "dpkg_busy", lambda: "lock"):
                self.assertFalse(pkgseal.due(now=200.0))
                self.assertFalse(pkgseal.due(now=200.0 + pkgseal.BUSY_MAX_S - 1))
                self.assertTrue(pkgseal.due(now=200.0 + pkgseal.BUSY_MAX_S))   # un cerrojo retenido sin fin no tapa
            with mock.patch.object(pkgseal, "dpkg_busy", lambda: None):
                self.assertTrue(pkgseal.due(now=300.0))


def _open_now_with(windows, now):
    with mock.patch.object(pkgtx, "windows", lambda: windows):
        return pkgtx.open_now(now)


class OpenInDpkgLog(unittest.TestCase):
    def test_an_open_action_in_dpkg_log(self):
        now = time.time()
        self.assertTrue(_open_now_with({"passwd": [{"t0": now - 4, "t1": None}]}, now))
        self.assertFalse(_open_now_with({"passwd": [{"t0": now - 4, "t1": now - 1}]}, now))
        self.assertFalse(_open_now_with({"passwd": [{"t0": now - 4000, "t1": None}]}, now))   # una que nunca cerró


class MidTransaction(unittest.TestCase):
    """Lo de u24 (19-dic): el `.md5sums` de passwd ya era el nuevo y status aún decía la versión vieja."""

    def setUp(self):
        self.key = _pgptest.Key(b"\x0b" * 32)
        self.r = Repo(self, self.key)
        deb = make_deb("openssh-server", "1:9.2p1-2", "amd64", SSHD)
        self.r.publish(deb, "openssh-server", "1:9.2p1-2", "amd64")
        self.r.install(deb, "openssh-server", "1:9.2p1-2", "amd64")
        self.r.update()
        self.new = make_deb("openssh-server", "1:9.2p1-3", "amd64", {**SSHD, "usr/sbin/sshd": b"sshd 3\n"})
        self.r.publish(self.new, "openssh-server", "1:9.2p1-3", "amd64")

    def unpack_without_status(self):
        m = aptchain.deb_manifest(self.r._tmpdeb(self.new))
        with open(os.path.join(self.r.d, "info", "openssh-server.md5sums"), "w") as f:
            f.write("".join(f"{v}  {k}\n" for k, v in m["md5sums"].items()))

    def test_what_changed_while_dpkg_was_working_is_looked_at_again(self):
        self.unpack_without_status()
        with mock.patch.object(pkgseal, "_unsettled", lambda gen0, status_path: True):
            res = self.r.update()
        self.assertNotIn("manifest_tamper", self.r.kinds())
        self.assertGreaterEqual(res["left"], 1)                    # la pasada se repite en un minuto
        self.r.install(self.new, "openssh-server", "1:9.2p1-3", "amd64")   # dpkg termina
        self.r.update()
        self.assertEqual(self.r.kinds(), set())
        self.assertEqual(pkgseal.origin("openssh-server"), "signed")

    def test_with_dpkg_idle_the_same_rewrite_is_still_tamper(self):
        self.unpack_without_status()
        with mock.patch.object(pkgseal, "_unsettled", lambda gen0, status_path: False):
            self.r.update()
        self.assertIn("manifest_tamper", self.r.kinds())

    def test_a_list_that_does_not_match_yet_is_looked_at_again_too(self):
        """La versión ya apuntada y la lista de sumas aún la de antes: otra pasada, y si sigue igual, se dice."""
        m = aptchain.deb_manifest(self.r._tmpdeb(self.new))
        path = os.path.join(self.r.d, "info", "openssh-server.md5sums")
        self.r.install(self.new, "openssh-server", "1:9.2p1-3", "amd64")
        with open(path, "w") as f:
            f.write("".join(f"{'0' * 32}  {k}\n" for k in m["md5sums"]))
        with mock.patch.object(pkgseal, "_unsettled", lambda gen0, status_path: True):
            res = self.r.update()
        self.assertEqual((self.r.kinds(), res["left"] >= 1), (set(), True))
        with mock.patch.object(pkgseal, "_unsettled", lambda gen0, status_path: False):
            self.r.update()
        self.assertIn("manifest_mismatch", self.r.kinds())


class PackageArchIsNotASecret(unittest.TestCase):
    def test_the_warning_names_the_package(self):
        text = tr("package {pkg}: its checksum list or its configuration file hashes changed without the package "
                  "changing version", pkg="passwd:amd64")
        self.assertIn("passwd:amd64", redact.scrub(text))
        self.assertEqual(redact.scrub("login:amd64 y passwd:arm64"), "login:amd64 y passwd:arm64")
        self.assertEqual(redact.scrub("passwd:all"), "passwd:all")

    def test_real_secrets_are_still_covered(self):
        self.assertNotIn("s3cr3tP4ss", redact.scrub("pass:s3cr3tP4ss"))
        self.assertNotIn("amd64x", redact.scrub("password:amd64x"))


@unittest.skipUnless(shutil.which("ssh-keygen"), "hace falta ssh-keygen")
class _Maintainer(unittest.TestCase):
    """Una llave de mantenedor de FICHERO (en producción solo valen FIDO2: _SELF_HW) y sus declaraciones."""

    def setUp(self):
        self.k = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.k, True)
        self.keyfile = os.path.join(self.k, "maint")
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "test-only", "-f", self.keyfile],
                       check=True, capture_output=True)
        with open(self.keyfile + ".pub") as f:
            self.pub = f.read()
        self.keys = relsig.read_maintainers(self.pub)
        # Pages, sin red: lo de la caché, y si no está, lo que diga la prueba (404 = «absent», sin red = «unknown»)
        self.pages = "absent"
        offline = relsig.statement_status

        def status(v, fetch=True):
            got = offline(v, fetch=False)
            return got if got[0] == "found" or not fetch else (self.pages, None)
        self.sums = {}   # R2: el SHA256SUMS firmado de cada publicación (sin red: lo que diga la prueba)
        from arx import repoindex
        for target, name, value in ((relsig, "load_maintainers", lambda path=None: self.keys),
                                    (repoindex, "release_sums", lambda v, fetch=True, get=None: self.sums.get(v)),
                                    (relsig, "statement_status", status), (relsig, "_STATEMENT_HW", [False]),
                                    (pkgseal, "_SELF_HW", [False]), (rpmtrust, "_SELF_HW", [False]),
                                    (rpmtrust, "_self_mem", {})):
            p = mock.patch.object(target, name, value)
            p.start()
            self.addCleanup(p.stop)

    def publish_statement(self, version, files: dict):
        st = relsig.build(version, "abc", files, self.pub)
        raw = relsig.canonical(st)
        path = os.path.join(self.k, f"{version}.json")
        with open(path, "wb") as f:
            f.write(raw)
        subprocess.run(["ssh-keygen", "-q", "-Y", "sign", "-f", self.keyfile, "-n", "arx-release", path],
                       check=True, capture_output=True)
        d = relsig._cache_dir()
        os.makedirs(d, exist_ok=True)
        shutil.copy(path, d / f"{version}.json")
        shutil.copy(path + ".sig", d / f"{version}.json.sig")
        return st


ARX = {"usr/lib/arx/arx.pyz": b"arx code\n", "usr/bin/arx": b"#!/bin/sh\n"}


class OwnPackageDeb(_Maintainer):
    def setUp(self):
        super().setUp()
        self.r = Repo(self, _pgptest.Key(b"\x0c" * 32))
        self.r.update()   # el primer sello (vacío): lo que se instala después es una transacción

    def update(self):
        """Una pasada que puede preguntar a Pages (la de Repo no baja nada): lo que conteste lo pone self.pages."""
        self.r.records = []
        pkgseal._mem.update(sig=None, store=None)
        with mock.patch.object(pkgseal, "snapshot_enabled", lambda: False):
            pkgseal.update(record=self.r.records.append, download=True)
        pkgseal._mem.update(sig=None, store=None)

    def put(self, version, files=ARX, statement=True, installed=None):
        deb = make_deb("arx", version, "all", files)
        path = os.path.join(self.r.d, "cache", aptchain.deb_filename("arx", version, "all"))
        with open(path, "wb") as f:
            f.write(deb)
        if statement:
            self.publish_statement(version, {f"arx_{version}_all.deb": path})
        self.r.install(installed or deb, "arx", version, "all")
        return deb

    def test_a_stable_version_verifies_against_its_maintainer(self):
        self.put("0.1.3")
        self.r.update()
        self.assertEqual(pkgseal.load()["pkgs"]["arx:all"]["lvl"], "signed")
        self.assertEqual(self.r.kinds(), set())

    def test_a_candidate_without_statement_is_low_and_never_waits_as_unverified(self):
        self.put("0.1.3~rc3", statement=False)
        self.update()
        st = pkgseal.load()
        self.assertEqual(st["pkgs"]["arx:all"]["lvl"], "self_unsigned")
        out = pkgseal.findings(known=())
        self.assertEqual([(f["kind"], f["sev"]) for f in out], [("self_unsigned_build", "low")])
        self.assertIn("0.1.3~rc3", out[0]["detail"])
        st["pkgs"]["arx:all"]["at"] = int(time.time()) - 2 * pkgseal.PENDING_MAX_S   # dos días después
        with mock.patch.object(pkgseal, "load", lambda: st):
            self.assertNotIn("pkg_unverified", {f["kind"] for f in pkgseal.findings(known=())})
        self.assertEqual(pkgseal.origin("arx"), "local")
        self.assertIs(pkgseal.manifest_ok("arx", os.path.join(self.r.d, "info", "arx.md5sums")), True)

    def test_a_signed_version_whose_installed_manifest_differs_is_mismatch(self):
        other = make_deb("arx", "0.1.3", "all", {**ARX, "usr/bin/arx": b"#!/bin/sh\nevil\n"})
        self.put("0.1.3", installed=other)
        self.r.update()
        self.assertIn("manifest_mismatch", self.r.kinds())

    def test_a_rewritten_checksum_list_of_a_candidate_is_still_tamper(self):
        self.put("0.1.3~rc3", statement=False)
        self.update()
        with open(os.path.join(self.r.d, "info", "arx.md5sums"), "a") as f:
            f.write(hashlib.md5(b"x").hexdigest() + "  usr/lib/arx/extra.py\n")
        self.update()
        self.assertIn("manifest_tamper", self.r.kinds())

    def test_a_file_key_is_not_a_maintainer_in_production(self):
        self.put("0.1.3")
        with mock.patch.object(pkgseal, "_SELF_HW", [True]):
            self.r.update()
        self.assertNotEqual(pkgseal.load()["pkgs"]["arx:all"]["lvl"], "signed")


class _Header:
    def __init__(self, region: bytes, version: str):
        self.region, self.version = region, version

    def signed_region(self):
        return self.region

    def str(self, name):
        return self.version if name == "VERSION" else None


class OwnPackageRpm(_Maintainer):
    def setUp(self):
        super().setUp()
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        p = mock.patch.dict(os.environ, {"ARX_STATE_DIR": os.path.join(self.d, "s")})
        p.start()
        self.addCleanup(p.stop)

    def verify(self, header, changed=()):
        db = mock.Mock()
        db.headers_of = lambda name: [header]
        rpmtrust._seal_mem.clear()
        with mock.patch.object(rpmtrust.rpmdb, "db", lambda: db), \
                mock.patch.object(rpmtrust, "header_verified", lambda h, certs=None: None), \
                mock.patch.object(rpmtrust.rpmdb, "verify", lambda h, root="", alt=None: (list(changed), [])):
            return rpmtrust.verify_package_why("arx")

    def test_the_header_the_maintainer_signed(self):
        region = b"immutable header region"
        rpm = os.path.join(self.d, "arx-0.1.3-1.noarch.rpm")
        open(rpm, "wb").close()
        with mock.patch.object(relsig, "rpm_digests",
                               lambda p: {"header_sha256": hashlib.sha256(region).hexdigest(), "payload_sha256": "x"}):
            self.publish_statement("0.1.3", {"arx-0.1.3-1.noarch.rpm": rpm})
        self.assertEqual(self.verify(_Header(region, "0.1.3")), (([], []), None))
        self.assertEqual(self.verify(_Header(b"another header", "0.1.3")), (None, "unverified"))

    def test_a_candidate_rpm_is_compared_with_the_header_sealed_the_first_time(self):
        """A3 y N8 (revisión): sin firma con que comprobarla, la cabecera de una candidata se sella la primera vez (como
        el .md5sums de un .deb) y sus ficheros se comparan con ella; otra cabecera para la misma versión es una
        cabecera reescrita. Ningún camino da por buenos unos ficheros sin referencia."""
        self.assertEqual(self.verify(_Header(b"rc header", "0.1.3~rc3")), (([], []), "self_unsigned"))
        self.assertEqual(self.verify(_Header(b"rc header", "0.1.3~rc3"), changed=["/usr/lib/arx/arx.pyz"]),
                         ((["/usr/lib/arx/arx.pyz"], []), "self_unsigned"))
        self.assertEqual(self.verify(_Header(b"rewritten by root", "0.1.3~rc3")), (None, "self_header_changed"))
        self.assertEqual(self.verify(_Header(b"rc4 header", "0.1.3~rc4")), (([], []), "self_unsigned"))   # otra versión

    def test_without_reaching_pages_an_rpm_is_unverified_not_a_candidate(self):
        self.pages = "unknown"
        self.assertEqual(self.verify(_Header(b"rewritten by root", "0.1.3")), (None, "unverified"))

    def test_other_packages_are_not_judged_by_arx_statements(self):
        db = mock.Mock()
        db.headers_of = lambda name: [_Header(b"r", "1.0")]
        with mock.patch.object(rpmtrust.rpmdb, "db", lambda: db), \
                mock.patch.object(rpmtrust, "header_verified", lambda h, certs=None: None):
            self.assertEqual(rpmtrust.verify_package_why("openssh-server"), (None, "unverified"))


class GateRunsNoAptCache(unittest.TestCase):
    def test_signed_origin_in_the_gate(self):
        def boom(*a, **k):
            raise AssertionError("the gate ran a process")
        with mock.patch.object(pkgdb, "NO_PROCESSES", True), mock.patch.object(pkgdb, "backend", lambda: "dpkg"), \
                mock.patch.object(provenance, "_q", boom), mock.patch.object(pkgseal, "origin", lambda p: None):
            ok, why = provenance.signed_origin("systemd", installed_only=True)
        self.assertFalse(ok)
        self.assertIn("guardián", why)
        with mock.patch.object(pkgdb, "NO_PROCESSES", True), mock.patch.object(pkgdb, "backend", lambda: "dpkg"), \
                mock.patch.object(provenance, "_q", boom), mock.patch.object(pkgseal, "origin", lambda p: "signed"):
            self.assertTrue(provenance.signed_origin("systemd", installed_only=True)[0])


if __name__ == "__main__":
    unittest.main()
