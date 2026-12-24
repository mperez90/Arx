"""0.1.2 · firmas (apt): el .deb que el espejo no da lo baja apt (que es el dueño de sus fuentes y sus credenciales), y un
índice firmado en un formato que Arx no admite se dice por su repositorio, al momento.

Sin red: un repositorio apt de prueba en un temporal (el de test_0112_lim_confianza_manifiestos) y apt-get simulado.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import base64  # noqa: E402
import hashlib  # noqa: E402
import struct  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "src"))
sys.path.insert(0, HERE)

import _pgptest  # noqa: E402
from test_0112_firmas import LegacyKey, v3, v4  # noqa: E402
from test_0112_lim_confianza_manifiestos import SSHD, Repo, make_deb  # noqa: E402
from test_0112_pkgseal_rpm_v3 import KeyRSA, _pkt  # noqa: E402

from arx.modules import aptchain, pkgseal  # noqa: E402


def _armor(sig: bytes) -> bytes:
    b64 = base64.b64encode(sig).decode()
    return ("-----BEGIN PGP SIGNATURE-----\n\n" + "\n".join(b64[i:i + 64] for i in range(0, len(b64), 64))
            + "\n-----END PGP SIGNATURE-----\n").encode()


class TheFormatOfAnIndexSignature(unittest.TestCase):
    def setUp(self):
        self.key = KeyRSA()
        self.data = b"Origin: x\n"

    def test_which_formats(self):
        self.assertEqual(aptchain.signature_format(v3(self.key, self.data)), "v3")
        self.assertEqual(aptchain.signature_format(v4(LegacyKey(), self.data, "sha1")[0]), "hash:SHA-1")
        dsa = bytes([4, 0x01, 17, 8]) + struct.pack(">H", 0) + struct.pack(">H", 0) + b"\x00\x00"
        self.assertEqual(aptchain.signature_format(_pkt(2, dsa)), "algo:DSA")
        self.assertIsNone(aptchain.signature_format(v4(self.key, self.data)[0]))           # el formato de hoy
        self.assertIsNone(aptchain.signature_format(v3(self.key, self.data) + v4(self.key, self.data)[0]))
        self.assertIsNone(aptchain.signature_format(b""))

    def test_the_repository_of_a_flat_source(self):
        with mock.patch.object(aptchain, "sources", lambda: [{"uris": ["https://pkgs.k8s.io/core:/stable:/v1.31/deb/"],
                                                               "suites": ["/"]}]):
            self.assertEqual(aptchain.repo_of("pkgs.k8s.io_core:_stable:_v1.31_deb_"),
                             "https://pkgs.k8s.io/core:/stable:/v1.31/deb /")
            self.assertEqual(aptchain.repo_of("otro_"), "otro_")


class AnIndexInAFormatArxDoesNotAccept(unittest.TestCase):
    """Un repositorio (como pkgs.k8s.io v1.31) que firma su InRelease en v3: lo dice al momento, por el repositorio y
    qué hacer; lo que instala queda sin comprobar, sin el «pendiente» de las 24 h."""

    def setUp(self):
        self.key = _pgptest.Key(b"\x07" * 32)
        self.r = Repo(self, self.key)
        self.deb = make_deb("openssh-server", "1:9.2p1-2", "amd64", SSHD)
        self.r.publish(self.deb, "openssh-server", "1:9.2p1-2", "amd64")
        self.r.install(self.deb, "openssh-server", "1:9.2p1-2", "amd64")
        self.r.update()                                   # el primer sello
        with open(os.path.join(self.r.d, "sources.list.d", "k8s.sources"), "w") as f:
            f.write("Types: deb\nURIs: http://k8s.test.invalid/deb\nSuites: stable\nComponents: main\n")
        self.kubelet = make_deb("kubelet", "1.31.0-1.1", "amd64", {"usr/bin/kubelet": b"kubelet\n"})
        self.prefix = aptchain.uri_to_filename("http://k8s.test.invalid/deb/dists/stable/")

    def k8s_index(self, sig: bytes):
        body = (f"Package: kubelet\nVersion: 1.31.0-1.1\nArchitecture: amd64\nFilename: pool/kubelet.deb\n"
                f"Size: {len(self.kubelet)}\nSHA256: {hashlib.sha256(self.kubelet).hexdigest()}\n\n")
        lists = os.path.join(self.r.d, "lists")
        with open(os.path.join(lists, self.prefix + "main_binary-amd64_Packages"), "w") as f:
            f.write(body)
        text = (f"Origin: k8s\nSuite: stable\nSHA256:\n {hashlib.sha256(body.encode()).hexdigest()} "
                f"{len(body.encode())} main/binary-amd64/Packages\n")
        with open(os.path.join(lists, self.prefix + "InRelease"), "wb") as f:
            f.write(b"-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n" + text.encode() + _armor(sig))
        aptchain._release_cache.clear()
        aptchain._index_cache.clear()
        self.r.install(self.kubelet, "kubelet", "1.31.0-1.1", "amd64")

    def test_said_at_once_by_its_repository(self):
        self.k8s_index(v3(KeyRSA(), b"Origin: k8s\n"))
        self.r.update()
        found = [f for f in pkgseal.findings(known=()) if f["kind"] == "pkg_index_unsupported"]
        self.assertEqual(len(found), 1)
        f = found[0]
        self.assertEqual(f["sev"], "med")
        self.assertIn("http://k8s.test.invalid/deb stable", f["detail"])
        self.assertIn("firmas OpenPGP v3", f["detail"])
        self.assertIn("kubelet", f["detail"])
        self.assertIn("arx accept", f["why"])
        self.assertTrue(any("http://k8s.test.invalid/deb stable" in ln for ln in pkgseal.waiting_lines()))
        self.assertNotIn(f["item"], {g["item"] for g in pkgseal.findings(known={f["item"]})})   # aceptado: calla

    def test_what_was_accepted_covers_the_packages_shown(self):
        """rev-firmas2: lo aceptado vale para los paquetes que se enseñaron; uno nuevo de ese índice vuelve a avisar."""
        self.k8s_index(v3(KeyRSA(), b"Origin: k8s\n"))
        self.r.update()
        item = next(f["item"] for f in pkgseal.findings(known=()) if f["kind"] == "pkg_index_unsupported")
        self.assertTrue(item.endswith("|kubelet"))
        store = pkgseal.load()
        u = store["indexes_unsupported"][self.prefix]
        u["pkgs"] = list(u["pkgs"]) + [["kubeadm", "amd64", "1.31.0-1.1"]]
        with mock.patch.object(pkgseal, "load", lambda: store):
            again = [f for f in pkgseal.findings(known={item}) if f["kind"] == "pkg_index_unsupported"]
            self.assertEqual(len(again), 1)
            self.assertIn("kubeadm", again[0]["detail"])
            self.assertEqual(again[0]["item"], item.rpartition("|")[0] + "|kubeadm,kubelet")
            self.assertEqual([f for f in pkgseal.findings(known={item, again[0]["item"]})
                              if f["kind"] == "pkg_index_unsupported"], [])
            u["pkgs"] = [["kubelet", "amd64", "1.31.0-1.1"]]
            self.assertEqual([f for f in pkgseal.findings(known={again[0]["item"]})
                              if f["kind"] == "pkg_index_unsupported"], [], "uno menos: sigue aceptado")

    def test_not_the_misleading_pending_after_a_day(self):
        self.k8s_index(v3(KeyRSA(), b"Origin: k8s\n"))
        self.r.update()
        store = pkgseal.load()
        rec = pkgseal._record_for(store, "kubelet")
        self.assertEqual(rec.get("idx"), self.prefix)
        rec["at"] = int(time.time()) - pkgseal.PENDING_MAX_S - 60
        with mock.patch.object(pkgseal, "load", lambda: store):
            kinds = {f["kind"] for f in pkgseal.findings(known=())}
        self.assertNotIn("pkg_unverified", kinds)
        self.assertIn("pkg_index_unsupported", kinds)
        rec.pop("idx")
        with mock.patch.object(pkgseal, "load", lambda: store):
            self.assertIn("pkg_unverified", {f["kind"] for f in pkgseal.findings(known=())})

    def test_another_failure_is_not_this(self):
        """Una firma del formato de hoy que no casa (otra llave) no es un formato que no se admita."""
        self.k8s_index(v4(KeyRSA(), b"Origin: k8s\n")[0])
        self.r.update()
        self.assertNotIn("pkg_index_unsupported", {f["kind"] for f in pkgseal.findings(known=())})
        self.assertEqual(pkgseal.load().get("indexes_unsupported"), {})


class DownloadedByApt(unittest.TestCase):
    """aptchain.apt_download: apt-get download a un temporal de _apt, sin instalar nada; el .deb solo vale si es el
    firmado. Arx no lee credenciales: la salida de apt pasa por redact."""

    def setUp(self):
        import tempfile
        self.d = tempfile.mkdtemp(prefix="arx-aptdl-")
        self.addCleanup(__import__("shutil").rmtree, self.d, True)
        self.deb = make_deb("libfoo", "1.0+esm1", "amd64", {"usr/lib/libfoo.so": b"foo\n"})
        self.sha = hashlib.sha256(self.deb).hexdigest()
        os.makedirs(os.path.join(self.d, "estado"))
        self.dest = os.path.join(self.d, "estado", "out.deb")   # el estado de Arx: _apt no llega; el temporal, aparte
        self.calls = []
        for name, val in (("APT_GET", "/bin/sh"), ("APT_TMP", self.d)):   # apt-get existe; la llamada se simula
            p = mock.patch.object(aptchain, name, val)
            p.start()
            self.addCleanup(p.stop)

    def apt(self, content=None, rc=0, stderr=b""):
        from arx import runcmd

        def run(cmd, cwd=None, **kw):
            self.calls.append((cmd, cwd, kw))
            if content is not None:
                with open(os.path.join(cwd, "libfoo_1.0+esm1_amd64.deb"), "wb") as f:
                    f.write(content)
            return subprocess.CompletedProcess(cmd, rc, b"", stderr)
        return mock.patch.object(runcmd, "run", run)

    def test_the_signed_deb(self):
        with self.apt(self.deb):
            got = aptchain.apt_download("libfoo", "1.0+esm1", "amd64", self.sha, len(self.deb), self.dest)
        self.assertEqual(got, self.dest)
        with open(self.dest, "rb") as f:
            self.assertEqual(f.read(), self.deb)
        cmd, cwd, kw = self.calls[0]
        self.assertEqual(cmd[-2:], ["download", "libfoo:amd64=1.0+esm1"])
        self.assertIn(f"Acquire::https::Dl-Limit={aptchain.APT_DL_LIMIT_KBPS}", cmd)
        self.assertIn("APT::Sandbox::User=_apt", cmd)
        self.assertFalse(os.path.exists(cwd), "el temporal no se queda")
        self.assertTrue(os.path.basename(cwd).startswith("arx-apt-"))
        self.assertEqual(os.path.dirname(cwd), self.d)
        self.assertEqual(kw["env"].get("LC_ALL"), "C")
        self.assertNotIn("install", cmd)
        self.assertEqual(kw["via"], "maintenance", "en el slice de mantenimiento, no con la memoria del guardián")
        self.assertEqual(kw["timeout"], aptchain.APT_DL_TIMEOUT_S)

    def test_what_is_left_of_the_pass(self):
        with self.apt(self.deb):
            aptchain.apt_download("libfoo", "1.0+esm1", "amd64", self.sha, len(self.deb), self.dest, timeout=42.0)
            aptchain.apt_download("libfoo", "1.0+esm1", "amd64", self.sha, len(self.deb), self.dest, timeout=-3)
            aptchain.apt_download("libfoo", "1.0+esm1", "amd64", self.sha, len(self.deb), self.dest, timeout=10 ** 6)
        self.assertEqual([c[2]["timeout"] for c in self.calls], [42.0, 1.0, aptchain.APT_DL_TIMEOUT_S])

    def test_a_part_left_by_a_cut_and_a_full_disk(self):
        with open(self.dest + ".part", "wb") as f:
            f.write(b"de antes")
        with self.apt(self.deb):
            self.assertEqual(aptchain.apt_download("libfoo", "1.0+esm1", "amd64", self.sha, len(self.deb), self.dest),
                             self.dest)
        why = []
        real = os.open

        def full(path, flags, *a, **k):
            if str(path).endswith(".part"):
                raise OSError(28, "No space left on device")
            return real(path, flags, *a, **k)
        with self.apt(self.deb), mock.patch.object(aptchain.os, "open", full):
            self.assertIsNone(aptchain.apt_download("libfoo", "1.0+esm1", "amd64", self.sha, len(self.deb),
                                                    self.dest + "2", why=why))
        self.assertEqual(why, ["the copy: No space left on device"])

    def test_an_arch_all_package(self):
        with self.apt(self.deb):
            aptchain.apt_download("libfoo", "1.0+esm1", "all", self.sha, len(self.deb), self.dest)
        self.assertEqual(self.calls[0][0][-1], "libfoo=1.0+esm1")

    def test_only_what_was_signed(self):
        why = []
        with self.apt(self.deb + b"x"):
            self.assertIsNone(aptchain.apt_download("libfoo", "1.0+esm1", "amd64", self.sha, len(self.deb),
                                                    self.dest, why=why))
        self.assertEqual(why, ["not the signed size"])
        with self.apt(b"y" * len(self.deb)):
            self.assertIsNone(aptchain.apt_download("libfoo", "1.0+esm1", "amd64", self.sha, len(self.deb),
                                                    self.dest, why=why))
        self.assertEqual(why, ["not the signed sha256"])
        self.assertFalse(os.path.exists(self.dest))
        self.assertFalse(os.path.exists(self.dest + ".part"))

    def test_a_link_in_its_place_is_not_followed(self):
        target = os.path.join(self.d, "elsewhere.deb")
        with open(target, "wb") as f:
            f.write(self.deb)

        def run(cmd, cwd=None, **kw):
            os.symlink(target, os.path.join(cwd, "libfoo_1.0+esm1_amd64.deb"))
            return subprocess.CompletedProcess(cmd, 0, b"", b"")
        why = []
        from arx import runcmd
        with mock.patch.object(runcmd, "run", run):
            self.assertIsNone(aptchain.apt_download("libfoo", "1.0+esm1", "amd64", self.sha, len(self.deb),
                                                    self.dest, why=why))
        self.assertTrue(why[0].startswith("the .deb"))

    def test_within_its_budget(self):
        why = []
        with self.apt(self.deb):
            self.assertIsNone(aptchain.apt_download("libfoo", "1.0+esm1", "amd64", self.sha, len(self.deb),
                                                    self.dest, budget=[len(self.deb) - 1], why=why))
        self.assertEqual(self.calls, [], "ni se le pide a apt")
        budget = [10 * len(self.deb)]
        with self.apt(self.deb):
            aptchain.apt_download("libfoo", "1.0+esm1", "amd64", self.sha, len(self.deb), self.dest, budget=budget)
        self.assertEqual(budget, [9 * len(self.deb)])

    def test_what_apt_says_goes_through_redact(self):
        why = []
        err = b"E: Failed to fetch https://bearer:s3cr3tT0k3nV4lue@esm.ubuntu.com/apps/pool/x.deb  401  Unauthorized\n"
        with self.apt(None, rc=100, stderr=err):
            self.assertIsNone(aptchain.apt_download("libfoo", "1.0+esm1", "amd64", self.sha, len(self.deb),
                                                    self.dest, why=why))
        self.assertIn("401", why[0])
        self.assertNotIn("s3cr3tT0k3nV4lue", why[0])

    def test_without_apt_get(self):
        why = []
        with mock.patch.object(aptchain, "APT_GET", os.path.join(self.d, "no-apt-get")), self.apt(self.deb):
            self.assertIsNone(aptchain.apt_download("libfoo", "1.0+esm1", "amd64", self.sha, len(self.deb),
                                                    self.dest, why=why))
        self.assertEqual((why, self.calls), (["no apt-get"], []))


class APackageFromBeforeArx(unittest.TestCase):
    """Un paquete de antes de Arx cuyo .deb no está en la caché ni lo da el espejo (ESM pide credenciales): lo baja apt
    y se verifica como cualquier otro; si tampoco, queda sin comprobar, en el estado y sin aviso."""

    def setUp(self):
        self.key = _pgptest.Key(b"\x07" * 32)
        self.r = Repo(self, self.key)
        self.deb = make_deb("openssh-server", "1:9.2p1-2", "amd64", SSHD)
        self.r.publish(self.deb, "openssh-server", "1:9.2p1-2", "amd64", cache=False)
        self.r.install(self.deb, "openssh-server", "1:9.2p1-2", "amd64")
        self.asked, self.timeouts = [], []

    def update(self, give):
        def apt(pkg, version, arch, sha, size, dest, budget=None, why=None, timeout=None):
            self.asked.append(pkg)
            self.timeouts.append(timeout)
            if give:
                with open(dest, "wb") as f:
                    f.write(self.deb)
                return dest
            why[:] = ["apt-get 100: E: Failed to fetch … 401 Unauthorized"]
            return None
        pkgseal._mem.update(sig=None, store=None)
        with mock.patch.object(aptchain, "download", lambda *a, **k: None), \
                mock.patch.object(aptchain, "apt_download", apt), \
                mock.patch.object(pkgseal, "_may_spawn", lambda: True), \
                mock.patch.object(pkgseal, "snapshot_enabled", lambda: False):
            pkgseal.update(record=lambda e: None, download=True)
        pkgseal._mem.update(sig=None, store=None)

    def test_apt_gives_it_and_it_is_verified(self):
        self.update(give=True)
        self.update(give=True)
        self.assertIn("openssh-server", self.asked)
        self.assertEqual(pkgseal.origin("openssh-server"), "signed")
        self.assertFalse(any("sin comprobar" in ln for ln in pkgseal.waiting_lines()))

    def test_if_not_unchecked_in_status_without_a_finding(self):
        self.update(give=False)
        self.update(give=False)
        rec = pkgseal._record_for(pkgseal.load(), "openssh-server")
        self.assertIn(rec.get("lvl"), ("tofu", "pending"))
        self.assertIn("401", rec.get("nodeb") or "")
        lines = pkgseal.waiting_lines()
        self.assertTrue(any("sin comprobar" in ln and "openssh-server" in ln for ln in lines), lines)
        self.assertEqual({f["kind"] for f in pkgseal.findings(known=())}, set())

    def test_at_most_so_many_a_pass(self):
        with mock.patch.object(pkgseal, "APT_PER_RUN", 0):
            self.update(give=True)
        self.assertEqual(self.asked, [])

    def test_and_for_so_long_a_pass(self):
        """rev-firmas2: un espejo lento no alarga la pasada: como mucho APT_PASS_MAX_S en total, y a cada llamada, lo
        que le queda."""
        with mock.patch.object(pkgseal, "APT_PASS_MAX_S", -1.0):
            self.update(give=True)
        self.assertEqual(self.asked, [])
        self.update(give=True)
        self.assertTrue(self.timeouts and 0 < self.timeouts[0] <= pkgseal.APT_PASS_MAX_S)

    def test_only_where_it_may(self):
        """El gate no lanza procesos; ni con el dpkg de otro árbol, ni sin bajar."""
        from arx.modules import pkgdb
        pkgseal._apt_ok[0] = True
        self.r.update()                                     # sin bajar
        self.assertFalse(pkgseal._apt_ok[0])
        pkgseal._apt_ok[0] = True
        with mock.patch.object(aptchain, "download", lambda *a, **k: None), \
                mock.patch.object(pkgseal, "snapshot_enabled", lambda: False):
            pkgseal.update(record=lambda e: None, download=True)   # el dpkg de un árbol de prueba
        self.assertFalse(pkgseal._apt_ok[0])
        pkgseal._apt_ok[0] = True
        self.addCleanup(pkgseal._apt_ok.__setitem__, 0, False)
        with mock.patch.object(pkgdb, "NO_PROCESSES", True), mock.patch.object(pkgseal.os, "geteuid", lambda: 0):
            self.assertFalse(pkgseal._may_spawn())
        with mock.patch.object(pkgdb, "NO_PROCESSES", False), mock.patch.object(pkgseal.os, "geteuid", lambda: 1000):
            self.assertFalse(pkgseal._may_spawn())
        with mock.patch.object(pkgdb, "NO_PROCESSES", False), mock.patch.object(pkgseal.os, "geteuid", lambda: 0):
            self.assertTrue(pkgseal._may_spawn())
            pkgseal._apt_ok[0] = False
            self.assertFalse(pkgseal._may_spawn())


if __name__ == "__main__":
    unittest.main()
