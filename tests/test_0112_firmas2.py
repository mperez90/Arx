"""0.1.2 · firmas2: lo que Arx guarda de las llaves fijadas no retrocede, y kubelet tras una actualización.

- La copia de las llaves conserva sus revocaciones y la autofirma más nueva aunque el llavero del disco ya no las
  traiga; una llave fijada revocada da aviso alto y no verifica nada nuevo; el sello del registro la lleva.
- Una revocación, aunque lleve SHA-1, cuenta en cualquier llave (test_0112_firmas).
- Un kubelet que sigue en marcha con el binario de su versión anterior se compara con lo sellado de esa versión, y se
  dice que hay que reiniciarlo.
Corre con:  python -m unittest discover -s tests
"""
import os

os.environ["ARX_LANG"] = "es"

import hashlib  # noqa: E402
import pathlib  # noqa: E402
import shutil  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "src"))
sys.path.insert(0, HERE)

import _pgptest  # noqa: E402
from test_0112_firmas import LegacyKey, _sub  # noqa: E402
from test_0112_lim_confianza_manifiestos import SSHD, Repo, make_deb  # noqa: E402
from test_0112_pkgseal_rpm_v3 import N, _mpi, _pkt  # noqa: E402

from arx import config, openpgp  # noqa: E402
from arx.modules import pkgseal, vitals  # noqa: E402


def revoked(key: _pgptest.Key, created: int = 1_760_000_000, reason: int = 0) -> bytes:
    blob = b"\x99" + struct.pack(">H", len(key.body)) + key.body
    return key.keyring() + key._sig(0x20, blob, created, _pgptest._sub(29, bytes([reason])))


class TheCopyDoesNotGoBack(unittest.TestCase):
    def setUp(self):
        self.key = _pgptest.Key(b"\x07" * 32)
        self.r = Repo(self, self.key)
        self.deb = make_deb("openssh-server", "1:9.2p1-2", "amd64", SSHD)
        self.r.publish(self.deb, "openssh-server", "1:9.2p1-2", "amd64")
        self.r.install(self.deb, "openssh-server", "1:9.2p1-2", "amd64")
        self.r.update()                                     # el primer sello: la llave fijada y su copia
        self.assertEqual(pkgseal.origin("openssh-server"), "signed")

    def put(self, data: bytes):
        with open(os.path.join(self.r.d, "trusted.gpg.d", "test.gpg"), "wb") as f:
            f.write(data)

    def copy(self) -> bytes:
        with open(config.state_dir() / "pkgseal-keys.gpg", "rb") as f:
            return f.read()

    def found(self):
        return [f for f in pkgseal.findings(known=()) if f["kind"] == "pkg_key_revoked"]

    def test_a_revocation_on_disk_is_said_and_kept(self):
        self.put(revoked(self.key))
        self.r.update()
        f = self.found()
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0]["sev"], "high")
        self.assertIn(self.key.fpr[-16:], f[0]["detail"])
        self.assertIn("1 paquetes verificados antes", f[0]["detail"])
        self.assertIn(self.key.fpr, pkgseal.load()["revoked_keys"])
        self.put(self.key.keyring())                        # root quita la revocación del llavero
        self.r.update()
        every = pkgseal.anchor_certs(pkgseal.load(), {self.key.fpr}, revoked=True)
        self.assertTrue(every and every[0].revoked_at is not None, "la copia la conserva")
        self.assertIn("ya no trae la revocación", self.found()[0]["detail"])
        self.assertEqual(pkgseal.anchor_certs(pkgseal.load(), {self.key.fpr}), [], "no verifica nada nuevo")
        self.assertEqual(pkgseal.origin("openssh-server"), "signed", "lo verificado antes, como estaba")
        self.assertEqual([], [g for g in pkgseal.findings(known={f"key_revoked|{self.key.fpr}"})
                              if g["kind"] == "pkg_key_revoked"])   # aceptado con cuenta: calla

    def test_nothing_new_with_it(self):
        """Ni con una revocación «blanda» (sustituida) y una firma con fecha de antes: desde que Arx la vio, nada."""
        self.put(revoked(self.key, reason=1))
        self.r.update()
        deb2 = make_deb("openssh-server", "1:9.2p1-3", "amd64", SSHD)
        self.r.publish(deb2, "openssh-server", "1:9.2p1-3", "amd64")   # firmado DESPUÉS con la llave revocada
        self.r.install(deb2, "openssh-server", "1:9.2p1-3", "amd64")
        self.r.update()
        self.assertNotEqual(pkgseal.origin("openssh-server"), "signed")

    def test_the_log_keeps_it(self):
        """Si root quita la revocación del disco y borra la copia, la del último sello del registro manda."""
        self.put(revoked(self.key))
        self.r.update()
        self.assertIn(self.key.fpr, (pkgseal.last_seal() or {}).get("revoked") or [])
        store = dict(pkgseal.load())
        store.pop("revoked_keys", None)
        self.assertIn(self.key.fpr, pkgseal.revoked_fprs(store))
        self.put(self.key.keyring())
        os.unlink(config.state_dir() / "pkgseal-keys.gpg")
        pkgseal._anchor_mem.clear()
        self.assertEqual(pkgseal.anchor_certs(store, {self.key.fpr}), [])

    def test_the_copy_is_stable(self):
        self.put(revoked(self.key))
        self.r.update()
        once = self.copy()
        self.put(self.key.keyring())
        self.r.update()
        twice = self.copy()
        self.r.update()
        self.assertEqual(twice, self.copy(), "con lo mismo en el disco, la copia no crece")
        self.assertLess(len(twice), 3 * len(once))
        self.assertIn(revoked(self.key)[len(self.key.keyring()):], twice)

    def test_the_newest_self_signature_is_kept(self):
        blob = b"\x99" + struct.pack(">H", len(self.key.body)) + self.key.body
        uidb = b"\xb4" + struct.pack(">I", len(self.key.uid)) + self.key.uid
        later = self.key._sig(0x13, blob + uidb, 1_765_000_000,
                              _pgptest._sub(27, b"\x03") + _pgptest._sub(9, struct.pack(">I", 10 * 365 * 86400)))
        self.put(_pkt(6, self.key.body) + _pkt(13, self.key.uid) + later)
        self.r.update()
        self.put(self.key.keyring())                         # el disco vuelve a la autofirma de antes
        self.r.update()
        self.assertIn(later, self.copy())
        c = pkgseal.anchor_certs(pkgseal.load(), {self.key.fpr}, revoked=True)[0]
        self.assertEqual(c.expires, self.key.created + 10 * 365 * 86400, "manda la autofirma más nueva")


class WhatTheCopyKeeps(unittest.TestCase):
    """Con tope: las revocaciones más nuevas de cada llave, y de cada identidad su autofirma más nueva."""

    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="arx-keep-")
        self.addCleanup(shutil.rmtree, self.d, True)
        self.key = _pgptest.Key(b"\x07" * 32)
        self.blob = b"\x99" + struct.pack(">H", len(self.key.body)) + self.key.body

    def kept(self, data: bytes) -> bytes:
        with open(os.path.join(self.d, "pkgseal-keys.gpg"), "wb") as f:
            f.write(data)
        with mock.patch.object(config, "state_dir", lambda: pathlib.Path(self.d)):
            return pkgseal._preserved()

    def test_only_what_verifies_and_decides(self):
        """De las revocaciones que verifican, la que decide (una dura); lo que no verifica contra la primaria, nada."""
        revs = [self.key._sig(0x20, self.blob, 1_760_000_000 + i, _pgptest._sub(29, b"\x00")) for i in range(20)]
        junk = [self.key._sig(0x20, b"otra cosa", 1_700_000_000 + i, _pgptest._sub(29, b"\x00")) for i in range(20)]
        out = self.kept(self.key.keyring() + b"".join(junk) + b"".join(reversed(revs)))
        body = [b for t, b in openpgp.packets(out) if t == 2]
        kept_revs = [b for b in body if openpgp.parse_signature(b).type == 0x20]
        self.assertEqual(len(kept_revs), 1)
        self.assertEqual(openpgp.parse_signature(kept_revs[0]).created, 1_760_000_000)
        self.assertIsNotNone(openpgp.read_keyring(out)[0].revoked_at)

    def test_the_newest_self_signature_whatever_the_order(self):
        uidb = b"\xb4" + struct.pack(">I", len(self.key.uid)) + self.key.uid
        new = self.key._sig(0x13, self.blob + uidb, 1_765_000_000, _pgptest._sub(27, b"\x03"))
        old = self.key._sig(0x13, self.blob + uidb, 1_700_000_000, _pgptest._sub(27, b"\x03"))
        fake = self.key._sig(0x13, b"no es la identidad", 1_800_000_000, _pgptest._sub(27, b"\x03"))
        for data in (_pkt(6, self.key.body) + _pkt(13, self.key.uid) + old + new + fake,
                     _pkt(6, self.key.body) + _pkt(13, self.key.uid) + fake + new + old):
            out = self.kept(data)
            self.assertIn(new, out)
            self.assertNotIn(old, out)
            self.assertNotIn(fake, out, "lo que no verifica no entra")

    def test_of_soft_revocations_the_oldest(self):
        """Una revocación blanda (sustituida) invalida desde su fecha: de varias, la más antigua."""
        late = self.key._sig(0x20, self.blob, 1_765_000_000, _pgptest._sub(29, b"\x01"))
        early = self.key._sig(0x20, self.blob, 1_762_000_000, _pgptest._sub(29, b"\x01"))
        out = self.kept(self.key.keyring() + late + early)
        self.assertIn(early, out)
        self.assertNotIn(late, out)


class TheCopyIsBuiltInOrder(unittest.TestCase):
    """rev-firmas2: lo que decide va delante; cada llavero del disco entra normalizado (solo las llaves fijadas, solo
    paquetes de llave y enteros) y la copia no pasa de MAX_KEYRING; una firma cuenta una vez en cada sitio."""

    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="arx-order-")
        self.addCleanup(shutil.rmtree, self.d, True)
        p = mock.patch.object(config, "state_dir", lambda: pathlib.Path(self.d))
        p.start()
        self.addCleanup(p.stop)
        for n, v in (("_may_write", lambda *a, **k: True), ("_announce", lambda *a, **k: None)):
            q = mock.patch.object(pkgseal, n, v)
            q.start()
            self.addCleanup(q.stop)
        self.k = LegacyKey(self_hash="sha256", sub=(1_600_000_100, 0x02, "sha256", None))
        self.f = os.path.join(self.d, "disco.gpg")

    def keep(self, disk: bytes, want=None):
        with open(self.f, "wb") as fh:
            fh.write(disk)
        pkgseal._keep_keys([self.f], want=want)
        with open(os.path.join(self.d, "pkgseal-keys.gpg"), "rb") as fh:
            return fh.read()

    def test_only_key_packets_of_the_pinned_keys(self):
        other = LegacyKey(created=1_600_000_500, self_hash="sha256")
        junk = _pkt(61, b"x" * 10) + _pkt(12, b"trust")
        out = openpgp.normalized(self.k.keyring() + junk + other.keyring(), want={self.k.fpr})
        self.assertEqual({t for t, _b in openpgp.packets(out)}, {2, 6, 13, 14})
        self.assertEqual([c.fpr for c in openpgp.read_keyring(out)], [self.k.fpr])
        self.assertEqual(len(openpgp.read_keyring(openpgp.normalized(self.k.keyring() + other.keyring()))), 2)

    def test_the_copy_only_of_the_pinned_keys(self):
        other = LegacyKey(created=1_600_000_500, self_hash="sha256")
        copy = self.keep(self.k.keyring() + other.keyring(), want={self.k.fpr})
        self.assertEqual([c.fpr for c in openpgp.read_keyring(copy)], [self.k.fpr])

    def test_a_cut_packet_and_what_follows_stay_out(self):
        cut = bytes([0xC0 | 2, 255]) + struct.pack(">I", 1 << 20) + b"x"
        out = openpgp.normalized(self.k.keyring() + cut)
        self.assertEqual(out, openpgp.normalized(self.k.keyring()))
        self.assertEqual(len(openpgp.normalized(self.k.keyring(), limit=60)) <= 60, True)

    def test_what_decides_goes_first_and_the_copy_has_a_cap(self):
        both = self.k.blob + self.k.sub_blob
        rev = _pkt(2, self.k._sig("sha256", both, 0x28, _sub(29, b"\x02"), created=1_600_000_300))
        self.keep(self.k.keyring() + rev)
        with mock.patch.object(openpgp, "MAX_KEYRING", 4096):
            copy = self.keep(self.k.keyring() + b"".join(
                _pkt(2, self.k._sig("sha256", b"relleno %d" % i, 0x13, created=1_600_000_000 + i)) for i in range(40)))
        self.assertLessEqual(len(copy), 4096)
        self.assertTrue(copy.startswith(openpgp.decisive(copy, {self.k.fpr})[:20]))
        sub = {s.key.fpr: s for s in openpgp.merge_certs([copy])[0].subkeys}[self.k.sub_fpr]
        self.assertIsNotNone(sub.revoked_at, "lo que decide, dentro aunque el disco no quepa")

    def test_the_signing_subkey_stays_without_the_disk(self):
        """La subllave sin revocar, con su unión que verifica, también va en lo conservado."""
        self.keep(self.k.keyring())
        kept = pkgseal._preserved({self.k.fpr})
        subs = openpgp.merge_certs([kept])[0].subkeys
        self.assertEqual([s.key.fpr for s in subs], [self.k.sub_fpr])

    def test_a_disk_group_over_the_caps_does_not_enter(self):
        """Con lo conservado, un grupo del disco que pase de los topes de _cert no entra en la copia (la llave fijada
        sigue valiendo)."""
        self.keep(self.k.keyring())
        many = b"".join(_pkt(2, self.k._sig("sha256", b"x %d" % i, 0x13, _sub(27, b"\x03"), created=1_650_000_000 + i))
                        for i in range(openpgp.MAX_SIGS_PER_CERT + 5))
        copy = self.keep(self.k.keyring() + many)
        self.assertIsNotNone(openpgp.merge_certs([copy], want={self.k.fpr})[0:1] or None)
        self.assertLess(sum(1 for t, _b in openpgp.packets(copy) if t == 2), openpgp.MAX_SIGS_PER_CERT)

    def test_the_same_copy_is_not_looked_at_twice(self):
        self.keep(self.k.keyring())
        n = []
        real = openpgp.decisive
        with mock.patch.object(openpgp, "decisive", lambda data, want=None: n.append(1) or real(data, want)):
            pkgseal._preserved({self.k.fpr})
            pkgseal._preserved({self.k.fpr})
        self.assertLessEqual(len(n), 1)

    def test_at_the_same_date_the_binding_with_its_cross_signature(self):
        """La firma cruzada va en la zona sin resumir: la misma unión sin ella verifica igual y tiene la misma fecha. A
        igual fecha manda la que trae la cruzada (la subllave sigue pudiendo firmar)."""
        k = LegacyKey(self_hash="sha256", sub=(1_600_000_100, 0x02, "sha256", "sha256"))
        full = k.keyring()
        both = k.blob + k.sub_blob
        bare = _pkt(2, k._sig("sha256", both, 0x18, _sub(27, bytes([0x02])), b"", created=1_600_000_101))
        head = full.index(_pkt(14, k.sub_body))
        stripped = full[:head] + _pkt(14, k.sub_body) + bare
        for disk in (full + stripped, stripped + full):
            sub = openpgp.merge_certs([openpgp.decisive(disk)])[0].subkeys[0]
            self.assertTrue(sub.flags & openpgp.FLAG_SIGN, "la cruzada se perdió")
            sub = openpgp.merge_certs([disk])[0].subkeys[0]
            self.assertTrue(sub.flags & openpgp.FLAG_SIGN, "_cert, igual")

    def test_the_cross_signatures_tried_per_binding_have_a_cap(self):
        """La zona sin resumir la escribe quien toque el llavero: cruzadas de más delante de la buena no compran
        comprobaciones (EMBEDDED_MAX por unión) y esa variante cuenta como sin cruzada; la unión que trae la buena manda
        sobre ella."""
        k = LegacyKey(self_hash="sha256", sub=(1_600_000_100, 0x02, "sha256", "sha256"))
        full = k.keyring()
        both = k.blob + k.sub_blob

        def emb(raw):
            return bytes([255]) + struct.pack(">I", len(raw) + 1) + bytes([32]) + raw

        def fake(i):   # resumen correcto, cuenta que no sale
            back = k._sig("sha256", both, 0x19, fpr=k.sub_fpr, created=1_600_000_200 + i)
            return back[:-1] + bytes([back[-1] ^ 1])
        good = k._sig("sha256", both, 0x19, fpr=k.sub_fpr, created=1_600_000_101)
        binds, per = 3, 10
        stuffed = b"".join(_pkt(2, k._sig("sha256", both, 0x18, _sub(27, bytes([0x02])),
                                          b"".join(emb(fake(j * per + i)) for i in range(per)) + emb(good),
                                          created=1_600_000_101)) for j in range(binds))
        head = full.index(_pkt(14, k.sub_body))
        only = full[:head] + _pkt(14, k.sub_body) + stuffed
        crossed = []
        real = openpgp._check_math

        def counted(sig, key, data):
            if sig.type == 0x19:
                crossed.append(1)
            return real(sig, key, data)
        with mock.patch.object(openpgp, "_check_math", counted):
            for disk, signs, most in ((only, False, binds * openpgp.EMBEDDED_MAX),
                                      (only + full, True, (binds + 1) * openpgp.EMBEDDED_MAX)):
                crossed.clear()
                sub = openpgp.merge_certs([disk])[0].subkeys[0]
                self.assertEqual(bool(sub.flags & openpgp.FLAG_SIGN), signs)
                self.assertLessEqual(len(crossed), most)
                crossed.clear()
                sub = openpgp.merge_certs([openpgp.decisive(disk)])[0].subkeys[0]
                self.assertEqual(bool(sub.flags & openpgp.FLAG_SIGN), signs)
                self.assertLessEqual(len(crossed), 3 * most)

    def test_the_same_key_many_times_in_one_file_is_one_group(self):
        ring = self.k.keyring()
        groups = openpgp.key_groups(ring * 50)
        self.assertEqual([f for f, _g in groups], [self.k.fpr])

    def test_the_same_signature_counts_in_each_place(self):
        g = [(6, b"P"), (14, b"A"), (2, b"\x04\x18S"), (14, b"B"), (2, b"\x04\x18S"), (14, b"A"), (2, b"\x04\x18S"),
             (2, b"\x04\x20R"), (13, b"u"), (2, b"\x04\x20R")]
        self.assertEqual(openpgp._dedupe(g), [(6, b"P"), (14, b"A"), (2, b"\x04\x18S"), (14, b"B"), (2, b"\x04\x18S"),
                                              (14, b"A"), (2, b"\x04\x20R"), (13, b"u")])


class RevokedSubkeysAreKept(unittest.TestCase):
    """rev-firmas2: una subllave fijada revocada queda en el estado y en el sello, y no firma nada aunque el disco y la
    copia ya no lo digan."""

    def test_in_the_state_and_in_the_seal(self):
        k = LegacyKey(self_hash="sha256", sub=(1_600_000_100, 0x02, "sha256", None))
        cert = openpgp.read_keyring(k.keyring(revoke_sub="sha256"))[0]
        self.assertIsNotNone(cert.subkeys[0].revoked_at)
        store = {}
        with mock.patch.object(pkgseal, "anchor_certs", lambda st, pinned, revoked=False: [cert]), \
                mock.patch.object(pkgseal, "last_seal", lambda: {}):
            pkgseal._revocations(store, {k.fpr: {"files": []}}, 1000.0)
        self.assertEqual(store["revoked_subkeys"][k.sub_fpr]["key"], k.fpr)
        clean = openpgp.read_keyring(k.keyring())[0]
        self.assertIsNone(clean.subkeys[0].revoked_at)
        with mock.patch.object(pkgseal, "_anchor_certs", lambda st, pinned=None: [clean]), \
                mock.patch.object(pkgseal, "last_seal", lambda: {}):
            got = pkgseal.anchor_certs(store, {k.fpr})
            self.assertEqual(got[0].subkeys[0].revoked_at, 0)
            self.assertIsNone(clean.subkeys[0].revoked_at, "sin tocar lo de la caché")
        with mock.patch.object(pkgseal, "_anchor_certs", lambda st, pinned=None: [clean]), \
                mock.patch.object(pkgseal, "last_seal", lambda: {"revoked_subs": [k.sub_fpr]}):
            self.assertEqual(pkgseal.anchor_certs({}, {k.fpr})[0].subkeys[0].revoked_at, 0, "la del sello")
        self.assertEqual(pkgseal._seal_from({"revoked_subs": [k.sub_fpr, 3]})["revoked_subs"], [k.sub_fpr])

    def test_a_key_revoked_on_disk_verifies_nothing(self):
        k = LegacyKey(self_hash="sha256")
        cert = openpgp.read_keyring(k.keyring(revoke=True, revoke_hash="sha256"))[0]
        with mock.patch.object(pkgseal, "_anchor_certs", lambda st, pinned=None: [cert]), \
                mock.patch.object(pkgseal, "last_seal", lambda: {}):
            self.assertEqual(pkgseal.anchor_certs({}, {k.fpr}), [])


class ARepeatedSubkeyIsTheSame(unittest.TestCase):
    """La revocación de una subllave que llega de otra fuente (la copia) le corresponde a ella, aunque la subllave
    se repita: _cert no la pega a otra."""

    def test_its_revocation_goes_to_it(self):
        k = LegacyKey(self_hash="sha256", sub=(1_600_000_100, 0x0C, "sha256", None))
        other_body = b"\x04" + struct.pack(">I", 1_600_000_200) + b"\x01" + _mpi(N) + _mpi(65537)
        other_blob = b"\x99" + struct.pack(">H", len(other_body)) + other_body
        a = k.keyring() + _pkt(14, other_body) + _pkt(2, k._sig("sha256", k.blob + other_blob, 0x18, _sub(27, b"\x0c"),
                                                               created=1_600_000_201))
        both = k.blob + k.sub_blob
        b = _pkt(6, k.body) + _pkt(14, k.sub_body) + _pkt(2, k._sig("sha256", both, 0x28, _sub(29, b"\x00"),
                                                                    created=1_600_000_300))
        c = openpgp.merge_certs([a, b])[0]
        subs = {s.key.fpr: s for s in c.subkeys}
        self.assertEqual(len(subs), 2)
        self.assertIsNotNone(subs[k.sub_fpr].revoked_at)
        self.assertIsNone(subs[hashlib.sha1(other_blob).hexdigest().upper()].revoked_at)


class AKubeletThatRunsTheReplacedBinary(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="arx-kstale-")
        self.addCleanup(shutil.rmtree, self.d, True)
        vitals.reset()
        self.addCleanup(vitals.reset)
        self.old = b"kubelet 1.34.0\n"
        os.makedirs(os.path.join(self.d, "usr", "bin"))
        self.path = os.path.join(self.d, "usr", "bin", "kubelet")
        with open(self.path + " (deleted)", "wb") as f:   # lo que /proc/<pid>/exe abre: el fichero de antes
            f.write(self.old)
        p = os.path.join(self.d, "proc", "4242")
        os.makedirs(p)
        for name, text in (("comm", "kubelet\n"), ("status", "Name:\tkubelet\nUid:\t0\t0\t0\t0\n"),
                           ("cgroup", "0::/system.slice/kubelet.service\n")):
            with open(os.path.join(p, name), "w") as f:
                f.write(text)
        os.symlink(self.path + " (deleted)", os.path.join(p, "exe"))
        self.proc = os.path.join(self.d, "proc")
        patch = mock.patch.object(vitals, "_root_only", lambda path: True)
        patch.start()
        self.addCleanup(patch.stop)

    def prev(self, md5):
        return mock.patch.object(pkgseal, "previous_file", lambda pkg, path: (md5, "1.34.0") if md5 else None)

    def test_it_counts_if_it_is_the_sealed_one_of_its_previous_version(self):
        with self.prev(hashlib.md5(self.old).hexdigest()):
            self.assertTrue(vitals._real_kubelet("4242", self.proc))
        with self.prev(hashlib.md5(b"otro").hexdigest()):
            self.assertFalse(vitals._real_kubelet("4242", self.proc))
        with self.prev(None):
            self.assertFalse(vitals._real_kubelet("4242", self.proc))

    def test_it_is_said_to_restart_it_once(self):
        vitals.take_findings()
        with self.prev(hashlib.md5(self.old).hexdigest()):
            vitals.check_kubelet(self.proc)
            vitals.check_kubelet(self.proc)
        f = [x for x in vitals.take_findings() if x["kind"] == "kubelet_stale"]
        self.assertEqual(len(f), 1)
        self.assertIn("1.34.0", f[0]["detail"])
        self.assertIn("systemctl restart kubelet", f[0]["why"])
        self.assertEqual(f[0]["sev"], "med")

    def test_also_if_it_cannot_be_checked(self):
        vitals.take_findings()
        with self.prev(None):
            vitals.check_kubelet(self.proc)
        self.assertEqual([x["kind"] for x in vitals.take_findings()], ["kubelet_stale"])

    def test_only_root_s(self):
        with open(os.path.join(self.proc, "4242", "status"), "w") as f:
            f.write("Name:\tkubelet\nUid:\t1000\t1000\t1000\t1000\n")
        vitals.take_findings()
        with self.prev(hashlib.md5(self.old).hexdigest()):
            vitals.check_kubelet(self.proc)
            self.assertFalse(vitals._real_kubelet("4242", self.proc))
        self.assertEqual(vitals.take_findings(), [])

    def test_not_one_that_runs_the_installed_program(self):
        os.unlink(os.path.join(self.proc, "4242", "exe"))
        os.rename(self.path + " (deleted)", self.path)
        os.symlink(self.path, os.path.join(self.proc, "4242", "exe"))
        vitals.take_findings()
        with self.prev(hashlib.md5(self.old).hexdigest()):
            vitals.check_kubelet(self.proc)
        self.assertEqual(vitals.take_findings(), [])

    def test_only_a_process_called_kubelet(self):
        with open(os.path.join(self.proc, "4242", "comm"), "w") as f:
            f.write("otro\n")
        vitals.take_findings()
        with self.prev(hashlib.md5(self.old).hexdigest()):
            vitals.check_kubelet(self.proc)
        self.assertEqual(vitals.take_findings(), [])

    def test_a_directory_that_is_not_only_root_s(self):
        with self.prev(hashlib.md5(self.old).hexdigest()), \
                mock.patch.object(vitals, "_root_only", lambda path: path != os.path.dirname(self.path)):
            self.assertFalse(vitals._real_kubelet("4242", self.proc))

    def test_in_each_sweep_of_the_guardian(self):
        from arx.modules import guard
        with open(guard.__file__, encoding="utf-8") as f:
            self.assertIn("_quietly(vitals.check_kubelet, None)", f.read())

    def test_the_digest_once_per_process(self):
        """rev-firmas2: el md5 del binario (decenas de MB), una vez por proceso y binario; ya dicho, ni se mira."""
        n = []
        real = vitals._file_digest
        vitals.take_findings()
        with self.prev(hashlib.md5(self.old).hexdigest()), \
                mock.patch.object(vitals, "_file_digest", lambda p, a: n.append(p) or real(p, a)):
            for _ in range(3):
                vitals.check_kubelet(self.proc)
                self.assertTrue(vitals._real_kubelet("4242", self.proc))
        self.assertEqual(len(n), 1)
        self.assertEqual(len([x for x in vitals.take_findings() if x["kind"] == "kubelet_stale"]), 1)

    def test_a_digest_that_could_not_be_read_is_tried_again(self):
        with self.prev(hashlib.md5(self.old).hexdigest()), mock.patch.object(vitals, "_file_digest", lambda p, a: None):
            self.assertFalse(vitals._real_kubelet("4242", self.proc))
        with self.prev(hashlib.md5(self.old).hexdigest()):
            self.assertTrue(vitals._real_kubelet("4242", self.proc))

    def test_a_program_that_another_serves_is_not_asked(self):
        """El que corre está en un sistema de ficheros que no es de fiar: ni se lee ni cuenta como el del paquete."""
        from arx.modules import fusefence
        exe, asked = os.path.join(self.proc, "4242", "exe"), []

        def no(path, *a, **k):
            asked.append(path)
            return fusefence._no("risky")
        with self.prev(hashlib.md5(self.old).hexdigest()), mock.patch.object(fusefence, "safe_open", no), \
                mock.patch.object(fusefence, "safe_stat", no):
            self.assertEqual(vitals._kubelet_ident("4242", self.proc)[2], None)
            self.assertFalse(vitals._real_kubelet("4242", self.proc))
        self.assertEqual(asked, [exe] * 3)
        with self.prev(hashlib.md5(self.old).hexdigest()):
            self.assertTrue(vitals._real_kubelet("4242", self.proc))

    def test_a_reused_pid_is_another_process(self):
        with open(os.path.join(self.proc, "4242", "stat"), "w") as f:
            f.write("4242 (kubelet) S " + " ".join(["0"] * 18) + " 1000 0\n")
        vitals.take_findings()
        with self.prev(hashlib.md5(self.old).hexdigest()):
            vitals.check_kubelet(self.proc)
            with open(os.path.join(self.proc, "4242", "stat"), "w") as f:
                f.write("4242 (kubelet) S " + " ".join(["0"] * 18) + " 2000 0\n")
            vitals.check_kubelet(self.proc)
        self.assertEqual(len([x for x in vitals.take_findings() if x["kind"] == "kubelet_stale"]), 2)

    def test_not_a_kubelet_outside_its_unit(self):
        with open(os.path.join(self.proc, "4242", "cgroup"), "w") as f:
            f.write("0::/user.slice/session-3.scope\n")
        vitals.take_findings()
        with self.prev(hashlib.md5(self.old).hexdigest()):
            vitals.check_kubelet(self.proc)
            self.assertFalse(vitals._real_kubelet("4242", self.proc))
        self.assertEqual(vitals.take_findings(), [])


class ThePreviousVersionIsKept(unittest.TestCase):
    """pkgseal guarda el md5 de usr/bin/kubelet de la versión verificada y, al actualizarse, el de la anterior."""

    def test_through_an_update(self):
        key = _pgptest.Key(b"\x07" * 32)
        r = Repo(self, key)
        deb1 = make_deb("kubelet", "1.34.0-1.1", "amd64", {"usr/bin/kubelet": b"kubelet 1.34.0\n"})
        r.publish(deb1, "kubelet", "1.34.0-1.1", "amd64")
        r.install(deb1, "kubelet", "1.34.0-1.1", "amd64")
        r.update()
        r.update()
        self.assertEqual(pkgseal.origin("kubelet"), "signed")
        deb2 = make_deb("kubelet", "1.34.1-1.1", "amd64", {"usr/bin/kubelet": b"kubelet 1.34.1\n"})
        r.publish(deb2, "kubelet", "1.34.1-1.1", "amd64", cache=False)
        r.install(deb2, "kubelet", "1.34.1-1.1", "amd64")
        r.update()
        self.assertEqual(pkgseal.previous_file("kubelet", "/usr/bin/kubelet"),
                         (hashlib.md5(b"kubelet 1.34.0\n").hexdigest(), "1.34.0-1.1"))
        self.assertIsNone(pkgseal.previous_file("kubelet", "/usr/bin/kubectl"))

    def test_only_if_the_previous_one_was_verified(self):
        rec = {"prev": "1.34.0-1.1", "prev_lvl": "signed", "prev_files": {"usr/bin/kubelet": "ab"}}
        for got, want in (((rec, True), ("ab", "1.34.0-1.1")), (({**rec, "prev_lvl": "unsigned"}, True), None),
                          ((rec, False), None), ((None, True), None)):
            with mock.patch.object(pkgseal, "_judged", lambda pkg, g=got: g):
                self.assertEqual(pkgseal.previous_file("kubelet", "/usr/bin/kubelet"), want, got)


if __name__ == "__main__":
    unittest.main()
