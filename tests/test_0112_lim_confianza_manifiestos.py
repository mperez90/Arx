"""0.1.2 · lim-confianza, L3-1: los manifiestos de paquete se juzgan contra lo que firmó la distribución (T1554):
  · arx.openpgp comprueba firmas de verdad (vectores de gpg: RSA con subclave, Ed25519, revocaciones, SHA-1);
  · aptchain recorre InRelease → Packages → .deb → md5sums con llaves FIJADAS;
  · pkgseal sella el manifiesto y avisa (crit) de lo fabricado o reescrito; provenance deja de juzgar con ello;
  · rpm: la firma de la cabecera instalada se comprueba sobre su región inmutable.
"""
import os

os.environ["ARX_LANG"] = "es"

import gzip  # noqa: E402
import hashlib  # noqa: E402
import io  # noqa: E402
import json  # noqa: E402
import shutil  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tarfile  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "src"))
sys.path.insert(0, HERE)

import _pgptest  # noqa: E402

from arx import openpgp  # noqa: E402
from arx.modules import aptchain, pkgdb, pkgseal, provenance, rpmdb, rpmtrust  # noqa: E402

V = os.path.join(HERE, "vectors", "openpgp")


def _read(name):
    with open(os.path.join(V, name), "rb") as f:
        return f.read()


class OpenPGPVectors(unittest.TestCase):
    """Firmas hechas por gpg: lo que tiene que valer y lo que no."""

    def setUp(self):
        self.rsa = openpgp.read_keyring(_read("rsa.pub"))
        self.ed = openpgp.read_keyring(_read("ed.pub"))
        self.fprs = _read("fingerprints").decode().split()
        self.data = _read("data.bin")

    def test_cleartext_rsa_subkey(self):
        got = openpgp.verify_cleartext(_read("inrelease.rsa"), self.rsa)
        self.assertIsNotNone(got)
        text, who = got
        self.assertEqual(who.primary, self.fprs[0])
        self.assertEqual(who.signer, self.fprs[1])   # firmó la subclave, cuenta por la primaria
        self.assertIn("-dash line", text)            # sin el guion de escape

    def test_cleartext_ed25519_sha512(self):
        got = openpgp.verify_cleartext(_read("inrelease.ed"), self.ed)
        self.assertIsNotNone(got)
        self.assertEqual(got[1].primary, self.fprs[2])

    def test_wrong_keyring_does_not_verify(self):
        self.assertIsNone(openpgp.verify_cleartext(_read("inrelease.ed"), self.rsa))

    def test_tampered_text(self):
        raw = _read("inrelease.rsa").replace(b"Suite: stable", b"Suite: stablx")
        self.assertIsNone(openpgp.verify_cleartext(raw, self.rsa))

    def test_strict_framing_like_apt(self):
        raw = _read("inrelease.rsa")
        self.assertIsNone(openpgp.verify_cleartext(b"Added: yes\n" + raw, self.rsa))
        self.assertIsNone(openpgp.verify_cleartext(raw + b"\nAdded: yes\n", self.rsa))

    def test_detached_and_tampered(self):
        self.assertIsNotNone(openpgp.verify_detached(_read("data.rsa.sig"), self.data, self.rsa))
        self.assertIsNone(openpgp.verify_detached(_read("data.rsa.sig"), self.data + b"x", self.rsa))

    def test_sha1_rejected(self):
        self.assertIsNone(openpgp.verify_detached(_read("data.sha1.sig"), self.data, self.rsa))

    def test_expired_subkey_signature_made_while_valid(self):
        # firmada cuando la subclave vivía: vale aunque hoy esté caducada (lo que cuenta es la fecha de la firma)
        self.assertIsNotNone(openpgp.verify_detached(_read("data.subexp-before.sig"), self.data, self.ed))

    def test_revoked_compromised_voids_old_signatures(self):
        rc = openpgp.read_keyring(_read("rsa.revoked-compromised.pub"))
        self.assertIsNone(openpgp.verify_detached(_read("data.rsa.sig"), self.data, rc))

    def test_revoked_superseded_keeps_older_signatures(self):
        rs = openpgp.read_keyring(_read("rsa.revoked-superseded.pub"))
        self.assertIsNotNone(openpgp.verify_detached(_read("data.rsa.sig"), self.data, rs))

    def test_subkey_without_cross_signature_cannot_sign(self):
        bind = openpgp.Signature(b"", 4, 0x18, 22, "sha256", 0)
        self.assertFalse(openpgp._backsig_ok(bind, self.ed[0].key, self.ed[0].key, b""))

    def test_python_test_key_roundtrip(self):
        k = _pgptest.Key(b"\x01" * 32)
        certs = openpgp.read_keyring(k.keyring())
        self.assertEqual(certs[0].fpr, k.fpr)
        self.assertIsNotNone(openpgp.verify_cleartext(k.clearsign("A: b\n-x"), certs))


# ── un repositorio apt de prueba en un directorio ────────────────────────────
def _tar(files: dict, compress=True) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        for name, data in files.items():
            ti = tarfile.TarInfo("./" + name)
            ti.size = len(data)
            ti.mtime = 1_700_000_000
            t.addfile(ti, io.BytesIO(data))
    raw = buf.getvalue()
    return gzip.compress(raw, mtime=0) if compress else raw


def _ar(members) -> bytes:
    out = b"!<arch>\n"
    for name, data in members:
        out += (name.ljust(16) + "0".ljust(12) + "0".ljust(6) + "0".ljust(6) + "100644".ljust(8)
                + str(len(data)).ljust(10) + "`\n").encode() + data + (b"\n" if len(data) % 2 else b"")
    return out


def make_deb(pkg, version, arch, files: dict, conffiles=(), with_md5sums=True) -> bytes:
    md5 = "".join(f"{hashlib.md5(d).hexdigest()}  {p}\n" for p, d in files.items() if p not in conffiles)
    ctl = {"control": f"Package: {pkg}\nVersion: {version}\nArchitecture: {arch}\nDescription: t\n".encode()}
    if with_md5sums:
        ctl["md5sums"] = md5.encode()
    if conffiles:
        ctl["conffiles"] = "".join("/" + c + "\n" for c in conffiles).encode()
    return _ar([("debian-binary", b"2.0\n"), ("control.tar.gz", _tar(ctl)), ("data.tar.gz", _tar(files))])


class Repo:
    """lists/, cache/, info/, status y llaveros en un temporal, con los módulos apuntando ahí."""

    def __init__(self, tc: unittest.TestCase, key: _pgptest.Key):
        self.tc = tc
        self.key = key
        self.d = tempfile.mkdtemp(prefix="arx-l31-")
        tc.addCleanup(shutil.rmtree, self.d, True)
        for sub in ("lists", "cache", "info", "trusted.gpg.d", "sources.list.d", "state", "config", "keyrings"):
            os.makedirs(os.path.join(self.d, sub))
        self.status = os.path.join(self.d, "status")
        open(self.status, "w").close()
        self.patches = {
            (aptchain, "LISTS"): os.path.join(self.d, "lists"), (aptchain, "CACHE"): os.path.join(self.d, "cache"),
            (aptchain, "DPKG_INFO"): os.path.join(self.d, "info"),
            (aptchain, "TRUSTED_DIR"): os.path.join(self.d, "trusted.gpg.d"),
            (aptchain, "TRUSTED"): (), (aptchain, "SOURCES"): (),
            (aptchain, "SOURCES_DIR"): os.path.join(self.d, "sources.list.d"),
            (pkgseal, "STATUS"): self.status, (provenance, "DPKG_INFO"): os.path.join(self.d, "info"),
            # en un host rpm (los contenedores EL de la CI) la base sería rpm: estas pruebas son de dpkg
            (pkgdb, "STATUS"): self.status,
        }
        for (mod, name), val in self.patches.items():
            old = getattr(mod, name)
            setattr(mod, name, val)
            tc.addCleanup(setattr, mod, name, old)
        for k, sub in (("ARX_STATE_DIR", "state"), ("ARX_CONFIG_DIR", "config")):
            old = os.environ.get(k)
            os.environ[k] = os.path.join(self.d, sub)
            tc.addCleanup(lambda k=k, old=old: os.environ.__setitem__(k, old) if old is not None
                          else os.environ.pop(k, None))
        pkgseal._mem.update(sig=None, store=None)
        pkgseal._status_mem.update(sig=None, data={})
        aptchain._release_cache.clear()
        aptchain._index_cache.clear()
        provenance._intact_cache.clear()
        self.add_key(key, "test.gpg")
        # la llave del repositorio de prueba hace de llave oficial de la distribución (archivekeys): el primer sello
        # solo fija las oficiales
        from arx import archivekeys
        archivekeys.OFFICIAL["testdistro"] = {key.fpr: "llave de prueba"}
        tc.addCleanup(archivekeys.OFFICIAL.pop, "testdistro", None)
        for name, value in (("FAMILY", {"dpkg": ("testdistro",), "rpm": ("testdistro",)}),
                            ("os_release_id", lambda root="": "testdistro")):
            old = getattr(archivekeys, name)
            setattr(archivekeys, name, value)
            tc.addCleanup(setattr, archivekeys, name, old)
        with open(os.path.join(self.d, "sources.list.d", "t.sources"), "w") as f:
            f.write("Types: deb\nURIs: http://repo.test.invalid/debian\nSuites: stable\nComponents: main\n")
        self.packages = []
        self.installed = {}

    def add_key(self, key, name):
        with open(os.path.join(self.d, "trusted.gpg.d", name), "wb") as f:
            f.write(key.keyring())

    def publish(self, deb: bytes, pkg, version, arch, key=None, cache=True):
        fn = f"pool/main/{pkg}_{version}_{arch}.deb"
        self.packages.append(f"Package: {pkg}\nVersion: {version}\nArchitecture: {arch}\nFilename: {fn}\n"
                             f"Size: {len(deb)}\nSHA256: {hashlib.sha256(deb).hexdigest()}\n")
        if cache:
            with open(os.path.join(self.d, "cache", aptchain.deb_filename(pkg, version, arch)), "wb") as f:
                f.write(deb)
        self._release(key or self.key)

    def _release(self, key):
        prefix = aptchain.uri_to_filename("http://repo.test.invalid/debian/dists/stable/")
        body = "\n".join(self.packages) + "\n"
        with open(os.path.join(self.d, "lists", prefix + "main_binary-amd64_Packages"), "w") as f:
            f.write(body)
        sha = hashlib.sha256(body.encode()).hexdigest()
        text = (f"Origin: Test\nSuite: stable\nDate: Thu, 01 Jan 2026 00:00:00 UTC\nSHA256:\n"
                f" {sha} {len(body.encode())} main/binary-amd64/Packages\n")
        with open(os.path.join(self.d, "lists", prefix + "InRelease"), "wb") as f:
            f.write(key.clearsign(text))
        aptchain._release_cache.clear()
        aptchain._index_cache.clear()

    def install(self, deb: bytes, pkg, version, arch, conffiles=None):
        """Lo que haría dpkg: los ficheros en root/, el .md5sums tal cual del control y la estrofa de status."""
        m = aptchain.deb_manifest(self._tmpdeb(deb))
        md5 = "".join(f"{v}  {k}\n" for k, v in m["md5sums"].items())
        with open(os.path.join(self.d, "info", f"{pkg}.md5sums"), "w") as f:
            f.write(md5)
        conf = conffiles if conffiles is not None else m.get("conffiles") or {}
        self.installed[pkg] = (version, arch, conf)
        self._status()

    def _tmpdeb(self, deb):
        p = os.path.join(self.d, "tmp.deb")
        with open(p, "wb") as f:
            f.write(deb)
        return p

    def _status(self):
        out = []
        for pkg, (ver, arch, conf) in self.installed.items():
            s = f"Package: {pkg}\nStatus: install ok installed\nArchitecture: {arch}\nVersion: {ver}\n"
            if conf:
                s += "Conffiles:\n" + "".join(f" /{p} {h}\n" for p, h in conf.items())
            out.append(s)
        with open(self.status, "w") as f:
            f.write("\n".join(out))
        pkgseal._status_mem.update(sig=None, data={})

    def update(self):
        self.records = []
        pkgseal._mem.update(sig=None, store=None)
        res = pkgseal.update(record=self.records.append, download=False)
        pkgseal._mem.update(sig=None, store=None)
        provenance._intact_cache.clear()
        return res

    def kinds(self):
        return {f["kind"] for f in pkgseal.findings(known=())}


SSHD = {"usr/sbin/sshd": b"genuine sshd\n", "usr/share/doc/openssh-server/README": b"doc\n"}


class AptChain(unittest.TestCase):
    def setUp(self):
        self.key = _pgptest.Key(b"\x07" * 32)
        self.r = Repo(self, self.key)
        self.deb = make_deb("openssh-server", "1:9.2p1-2", "amd64", SSHD)
        self.r.publish(self.deb, "openssh-server", "1:9.2p1-2", "amd64")
        self.r.install(self.deb, "openssh-server", "1:9.2p1-2", "amd64")

    def test_signed_package_is_verified(self):
        res = self.r.update()
        self.assertEqual(res["verified"], 1)
        self.assertEqual(pkgseal.origin("openssh-server"), "signed")
        # 0.1.3 (U2): con qué llave (la primaria que firmó su índice); el juicio de los set-uid lo mira
        self.assertEqual(pkgseal._record_for(pkgseal.load(), "openssh-server")["signer"], self.key.fpr)
        self.assertEqual(self.r.kinds(), set())
        self.assertEqual((pkgseal.last_seal() or {}).get("root"), pkgseal.load()["root"])   # C2: atado al registro

    def test_rewritten_md5sums_same_version_is_tamper(self):
        """T1554: sshd cambiado y su línea del .md5sums reescrita; la versión no cambia."""
        self.r.update()
        sums = os.path.join(self.r.d, "info", "openssh-server.md5sums")
        altered = hashlib.md5(b"altered sshd\n").hexdigest()
        with open(sums) as f:
            text = f.read()
        with open(sums, "w") as f:
            f.write(text.replace(hashlib.md5(SSHD["usr/sbin/sshd"]).hexdigest(), altered))
        # antes de la pasada, ya no se juzga con él (misma versión, otro manifiesto)
        self.assertIs(pkgseal.manifest_ok("openssh-server", sums), False)
        self.r.update()
        self.assertIn("manifest_tamper", self.r.kinds())
        self.assertIs(pkgseal.manifest_ok("openssh-server", sums), False)

    def test_rewritten_md5sums_without_any_deb_is_still_tamper(self):
        """Sin .deb en ninguna caché (y sin red): no se puede probar contra la firma, pero el sello dice que cambió."""
        self.r.update()
        os.unlink(os.path.join(self.r.d, "cache", aptchain.deb_filename("openssh-server", "1:9.2p1-2", "amd64")))
        sums = os.path.join(self.r.d, "info", "openssh-server.md5sums")
        with open(sums, "a") as f:
            f.write(hashlib.md5(b"x").hexdigest() + "  usr/lib/extra.so\n")
        self.r.update()
        self.assertIn("manifest_tamper", self.r.kinds())
        self.assertIs(pkgseal.manifest_ok("openssh-server", sums), False)

    def test_provenance_no_longer_trusts_rewritten_manifest(self):
        self.r.update()
        root = os.path.join(self.r.d, "root")
        os.makedirs(os.path.join(root, "usr/sbin"))
        with open(os.path.join(root, "usr/sbin/sshd"), "wb") as f:
            f.write(b"altered sshd\n")
        sums = os.path.join(self.r.d, "info", "openssh-server.md5sums")
        with open(sums) as f:
            text = f.read()
        with open(sums, "w") as f:
            f.write(text.replace(hashlib.md5(SSHD["usr/sbin/sshd"]).hexdigest(),
                                 hashlib.md5(b"altered sshd\n").hexdigest()))
        provenance._intact_cache.clear()
        self.assertIsNone(provenance.verify_package("openssh-server"))
        self.assertIsNone(provenance._intact_uncached("/usr/sbin/sshd", "openssh-server"))

    def test_unsigned_deb_with_distribution_version_is_mismatch(self):
        """Un .deb fabricado con el nombre y la versión del de la distribución, instalado con dpkg -i."""
        altered = make_deb("openssh-server", "1:9.2p1-2", "amd64", {**SSHD, "usr/sbin/sshd": b"altered\n"})
        self.r.install(altered, "openssh-server", "1:9.2p1-2", "amd64")
        self.r.update()
        self.assertIn("manifest_mismatch", self.r.kinds())
        self.assertEqual(pkgseal.origin("openssh-server"), "mismatch")
        ok, _why = provenance.signed_origin("openssh-server", installed_only=True)
        self.assertFalse(ok)

    def test_upgrade_to_signed_version(self):
        self.r.update()
        new = make_deb("openssh-server", "1:9.2p1-3", "amd64", {**SSHD, "usr/sbin/sshd": b"sshd 3\n"})
        self.r.publish(new, "openssh-server", "1:9.2p1-3", "amd64")
        self.r.install(new, "openssh-server", "1:9.2p1-3", "amd64")
        sums = os.path.join(self.r.d, "info", "openssh-server.md5sums")
        self.assertIsNone(pkgseal.manifest_ok("openssh-server", sums))   # recién cambiado: lo juzga la pasada
        self.r.update()
        self.assertEqual(pkgseal.origin("openssh-server"), "signed")
        self.assertIs(pkgseal.manifest_ok("openssh-server", sums), True)
        self.assertEqual(self.r.kinds(), set())

    def test_signed_replaced_by_unsigned_version(self):
        self.r.update()
        local = make_deb("openssh-server", "1:9.9-local", "amd64", {**SSHD, "usr/sbin/sshd": b"mine\n"})
        self.r.install(local, "openssh-server", "1:9.9-local", "amd64")
        self.r.update()
        self.assertEqual(pkgseal.origin("openssh-server"), "local")
        self.assertIn("pkg_replaced_unsigned", self.r.kinds())
        item = next(f["item"] for f in pkgseal.findings(known=()) if f["kind"] == "pkg_replaced_unsigned")
        self.assertEqual(pkgseal.findings(known={item}), [])   # arx accept lo calla

    def test_two_changes_in_a_row_are_judged_as_one(self):
        """Lo anterior es lo último que se comprobó, no lo que había a medias."""
        def put(ver, text):
            deb = make_deb("openssh-server", ver, "amd64", {**SSHD, "usr/sbin/sshd": text})
            self.r.install(deb, "openssh-server", ver, "amd64")
        said = lambda known=(): [f["item"] for f in pkgseal.findings(known=known) if f["kind"] == "pkg_replaced_unsigned"]  # noqa: E731
        self.r.update()
        signed = pkgseal.load()["pkgs"]
        key = next(k for k in signed if k.startswith("openssh-server"))
        put("1:9.8-local", b"uno\n")
        self.r.update()
        one = said()
        self.assertEqual(len(one), 1)
        rec = pkgseal.load()["pkgs"][key]
        now = {"version": "1:9.9-local"}
        for state, accepted, want in (({**rec, "lvl": "pending", "bad": None}, False, "signed"), (rec, False, "signed"), (rec, True, rec["lvl"])):
            got = pkgseal._another_build(now, state, "m", "c", 5.0, accepted)
            self.assertEqual((got["prev_lvl"], got["prev"]), (want, signed[key]["ver"] if want == "signed" else rec["ver"]))
            self.assertEqual((got["lvl"], got["ver"], got["txn"]), ("pending", "1:9.9-local", True))
        put("1:9.9-local", b"dos\n")
        self.r.update()
        two = said()
        self.assertEqual(len(two), 1)                         # sigue abierto, con lo que hay ahora
        self.assertNotEqual(one, two)
        with mock.patch.object(pkgseal, "_accepted", return_value=set(two)):
            put("1:9.10-local", b"tres\n")                    # quien lo aceptó hace su propia versión siguiente
            self.r.update()
        self.assertEqual(said(two), [])

    def _with_pending_upgrade(self):
        """dpkg estaba al sellar en una versión que el índice de hoy ya no lista (sirve la siguiente)."""
        new = make_deb("dpkg", "1.22-2", "amd64", {"usr/bin/dpkg": b"dpkg 2\n"})
        self.r.publish(new, "dpkg", "1.22-2", "amd64")
        self.r.install(make_deb("dpkg", "1.22-1", "amd64", {"usr/bin/dpkg": b"dpkg 1\n"}), "dpkg", "1.22-1", "amd64")
        self.r.update()
        self.assertEqual(pkgseal.origin("dpkg"), "local")
        return new

    def test_pending_upgrade_from_before_the_seal_counts_as_served(self):
        new = self._with_pending_upgrade()
        self.assertTrue(pkgseal.from_the_start("dpkg"))
        self.assertTrue(provenance.signed_origin("dpkg", installed_only=True)[0])
        self.r.update()   # otra pasada no lo olvida
        self.assertTrue(provenance.signed_origin("dpkg", installed_only=True)[0])
        self.r.install(new, "dpkg", "1.22-2", "amd64")
        self.r.update()
        self.assertEqual(pkgseal.origin("dpkg"), "signed")

    def test_version_not_served_installed_after_the_seal_does_not_count(self):
        self._with_pending_upgrade()
        self.r.install(make_deb("dpkg", "1.22-9", "amd64", {"usr/bin/dpkg": b"mine\n"}), "dpkg", "1.22-9", "amd64")
        self.assertFalse(pkgseal.from_the_start("dpkg"))   # antes de la pasada
        self.r.update()
        self.assertFalse(provenance.signed_origin("dpkg", installed_only=True)[0])
        # volver a la versión de antes tampoco: ese registro ya no es el del primer sello
        self.r.install(make_deb("dpkg", "1.22-1", "amd64", {"usr/bin/dpkg": b"dpkg 1\n"}), "dpkg", "1.22-1", "amd64")
        self.r.update()
        self.assertFalse(provenance.signed_origin("dpkg", installed_only=True)[0])

    def test_package_new_since_the_seal_does_not_count(self):
        self.r.update()
        self.r.publish(make_deb("passwd", "4.13-2", "amd64", {"usr/sbin/useradd": b"2\n"}), "passwd", "4.13-2", "amd64")
        self.r.install(make_deb("passwd", "4.13-1", "amd64", {"usr/sbin/useradd": b"1\n"}), "passwd", "4.13-1", "amd64")
        self.r.update()
        self.assertFalse(pkgseal.from_the_start("passwd"))
        self.assertFalse(provenance.signed_origin("passwd", installed_only=True)[0])

    def test_same_version_with_another_manifest_does_not_count(self):
        self._with_pending_upgrade()
        self.r.install(make_deb("dpkg", "1.22-1", "amd64", {"usr/bin/dpkg": b"other\n"}), "dpkg", "1.22-1", "amd64")
        self.assertFalse(pkgseal.from_the_start("dpkg"))   # antes de la pasada
        self.r.update()
        self.assertFalse(provenance.signed_origin("dpkg", installed_only=True)[0])

    def test_a_seal_without_the_mark_gets_it_only_for_the_first_ones(self):
        pkgs = {f"p{i}:amd64": {"ver": "1", "lvl": "tofu", "at": 100} for i in range(pkgseal.FIRST_SEAL_MIN)}
        self.assertEqual(pkgseal._first_sealed(pkgs), 100)
        pkgs.pop("p0:amd64")
        self.assertIsNone(pkgseal._first_sealed(pkgs))       # pocos con esa hora: no se sabe cuál fue el primero
        self.assertIsNone(pkgseal._first_sealed({}))
        self._with_pending_upgrade()

        def without_mark(**extra):
            store = pkgseal.load()
            for r in store["pkgs"].values():
                r.pop("first", None)
            store["pkgs"]["dpkg:amd64"].update(extra)
            return store
        for extra, want in (({}, True), ({"at": 1}, False), ({"txn": True}, False), ({"prev": "1.22-0"}, False)):
            store = without_mark(**extra)
            at = store["pkgs"]["openssh-server:amd64"]["at"] if "at" in extra else store["pkgs"]["dpkg:amd64"]["at"]
            with mock.patch.object(pkgseal, "load", lambda s=store: s), \
                    mock.patch.object(pkgseal, "bound", lambda s: "ok"), \
                    mock.patch.object(pkgseal, "_first_sealed", lambda p, at=at: at):
                pkgseal.update(record=[].append, download=False)
            with open(os.path.join(self.r.d, "state", "pkgseal.json")) as f:
                self.assertEqual(bool(json.load(f)["pkgs"]["dpkg:amd64"].get("first")), want, extra)

    def test_index_signed_by_unpinned_key_is_not_trusted(self):
        self.r.update()
        rogue = _pgptest.Key(b"\x09" * 32)
        self.r.add_key(rogue, "rogue.gpg")
        altered = make_deb("openssh-server", "1:9.2p1-4", "amd64", {**SSHD, "usr/sbin/sshd": b"altered\n"})
        self.r.publish(altered, "openssh-server", "1:9.2p1-4", "amd64", key=rogue)
        self.r.install(altered, "openssh-server", "1:9.2p1-4", "amd64")
        self.r.update()
        self.assertIn("repo_key_untrusted", self.r.kinds())
        self.assertNotEqual(pkgseal.origin("openssh-server"), "signed")

    def test_trusted_yes_is_flagged(self):
        with open(os.path.join(self.r.d, "sources.list.d", "x.list"), "w") as f:
            f.write("deb [trusted=yes] http://other.test.invalid/ ./\n")
        self.r.update()
        self.assertIn("repo_unauthenticated", self.r.kinds())

    def test_conffile_hash_rewritten_in_status(self):
        files = {"etc/ssh/sshd_config": b"PermitRootLogin no\n", **SSHD}
        deb = make_deb("openssh-server", "1:9.2p1-5", "amd64", files, conffiles=("etc/ssh/sshd_config",))
        self.r.publish(deb, "openssh-server", "1:9.2p1-5", "amd64")
        self.r.install(deb, "openssh-server", "1:9.2p1-5", "amd64")
        self.r.update()
        self.assertEqual(pkgseal.origin("openssh-server"), "signed")
        self.assertIs(pkgseal.conffiles_ok("openssh-server"), True)
        self.r.installed["openssh-server"] = ("1:9.2p1-5", "amd64",
                                              {"etc/ssh/sshd_config": hashlib.md5(b"PermitRootLogin yes\n").hexdigest()})
        self.r._status()
        self.assertIs(pkgseal.conffiles_ok("openssh-server"), False)
        self.r.update()
        self.assertIn("manifest_tamper", self.r.kinds())

    def test_deb_without_md5sums_is_hashed_from_data(self):
        deb = make_deb("tool", "1.0", "amd64", {"usr/bin/tool": b"t\n"}, with_md5sums=False)
        m = aptchain.deb_manifest(self.r._tmpdeb(deb))
        self.assertEqual(m["md5sums"], {"usr/bin/tool": hashlib.md5(b"t\n").hexdigest()})

    def test_what_a_deb_brings_is_told_from_its_control_alone(self):
        deb = make_deb("tool", "1.0", "amd64", {"usr/bin/tool": b"t\n", "etc/tool.conf": b"x\n"}, conffiles=("etc/tool.conf",))
        with mock.patch.object(aptchain, "_hash_data", side_effect=AssertionError("no se leen sus datos")):
            self.assertEqual(aptchain.deb_files(self.r._tmpdeb(deb)), {"usr/bin/tool", "etc/tool.conf"})
            for bad in (make_deb("tool", "1.0", "amd64", {"usr/bin/tool": b"t\n"}, with_md5sums=False), b"", b"!<arch>\n",
                        b"no es un deb", deb[:100]):
                self.assertIsNone(aptchain.deb_files(self.r._tmpdeb(bad)))
        self.assertIsNone(aptchain.deb_files("/no/hay.deb"))

    def test_uri_to_filename_like_apt(self):
        self.assertEqual(aptchain.uri_to_filename("mirror+file:///etc/apt/mirrors/debian.list"),
                         "_etc_apt_mirrors_debian.list")
        self.assertEqual(aptchain.uri_to_filename("http://deb.debian.org/debian/dists/bookworm/"),
                         "deb.debian.org_debian_dists_bookworm_")
        self.assertEqual(aptchain.uri_to_filename("https://a.test/x_y~z/"), "a.test_x%5fy%7ez_")


class RpmHeaderSignature(unittest.TestCase):
    """La región inmutable de una cabecera instalada y su firma (EdDSA de prueba; RSA de verdad en el lab)."""

    @staticmethod
    def _header(name=b"sshd", digest=b"aa" * 32, sign_with=None, tamper=False):
        # entradas: región (63), NAME (1000, STRING), FILEDIGESTS (1035, STRING_ARRAY); fuera de la región, la firma
        data = bytearray()
        entries = []
        entries.append((1000, rpmdb.STRING, len(data), 1))
        data += name + b"\0"
        entries.append((1035, rpmdb.STRING_ARRAY, len(data), 1))
        data += digest + b"\0"
        region_off = len(data)
        ril = len(entries) + 1
        data += struct.pack(">iiii", 63, rpmdb.BIN, -ril * 16, 16)
        region = [(63, rpmdb.BIN, region_off, 16)] + entries
        idx = b"".join(struct.pack(">iiii", *e) for e in region)
        rdl = region_off + 16
        signed = rpmdb.HEADER_MAGIC + struct.pack(">ii", ril, rdl) + idx + bytes(data[:rdl])
        extra = []
        if sign_with is not None:
            sig = sign_with.detached(signed)
            # el paquete de firma, sin la cabecera de formato nuevo (rpm guarda el paquete entero)
            extra.append((268, rpmdb.BIN, len(data), len(sig)))
            data += sig
        if tamper:   # root cambia un digest dentro de la región (y deja la firma)
            data[data.index(digest)] = ord("b")
        all_e = region + extra
        blob = struct.pack(">ii", len(all_e), len(data)) + b"".join(struct.pack(">iiii", *e) for e in all_e) + data
        return rpmdb.Header(bytes(blob)), signed

    def test_region_is_what_rpm_hashes(self):
        h, signed = self._header()
        self.assertEqual(h.signed_region(), signed)

    def test_signed_header_verifies_and_altered_does_not(self):
        k = _pgptest.Key(b"\x05" * 32)
        certs = openpgp.read_keyring(k.keyring())
        h, _ = self._header(sign_with=k)
        self.assertIsNotNone(rpmtrust.header_verified(h, certs))
        bad, _ = self._header(sign_with=k, tamper=True)
        self.assertIsNone(rpmtrust.header_verified(bad, certs))
        other = openpgp.read_keyring(_pgptest.Key(b"\x06" * 32).keyring())
        self.assertIsNone(rpmtrust.header_verified(h, other))


if __name__ == "__main__":
    unittest.main()
