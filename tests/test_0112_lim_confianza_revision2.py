"""0.1.2 · lim-confianza · segunda revisión de L3: regresión de los casos de la segunda ronda (R1–R8)."""
import os

os.environ["ARX_LANG"] = "es"

import hashlib  # noqa: E402
import json  # noqa: E402
import struct  # noqa: E402
import sys  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "src"))
sys.path.insert(0, HERE)

import _pgptest  # noqa: E402
from test_0112_lim_confianza_manifiestos import Repo, make_deb, SSHD  # noqa: E402

from arx import config, openpgp  # noqa: E402
from arx.modules import aptchain, logchain, pkgseal, response  # noqa: E402

V = "1:9.2p1-2"
ALTERED = b"altered sshd\n"


def restart():
    pkgseal._mem.update(sig=None, store=None)
    pkgseal._seal_mem.clear()
    pkgseal._bind.update(key=None)
    pkgseal._rv_started[0] = False


class Base(unittest.TestCase):
    def setUp(self):
        self.r = Repo(self, _pgptest.Key(b"\x07" * 32))
        deb = make_deb("openssh-server", V, "amd64", SSHD)
        self.r.publish(deb, "openssh-server", V, "amd64")
        self.r.install(deb, "openssh-server", V, "amd64")
        self.r.update()
        self.assertEqual(pkgseal.origin("openssh-server"), "signed")


class R1_SignedIsCheckedAgainAfterRestart(Base):
    """R1 (a): tras un reinicio, la pasada vuelve a probar lo sensible contra su .deb (aunque el sello y el registro
    digan «signed»)."""

    def test_signed_is_checked_again_after_restart(self):
        sums = os.path.join(self.r.d, "info", "openssh-server.md5sums")
        with open(sums) as f:
            text = f.read().replace(hashlib.md5(SSHD["usr/sbin/sshd"]).hexdigest(), hashlib.md5(ALTERED).hexdigest())
        with open(sums, "w") as f:
            f.write(text)
        p = config.state_dir() / "pkgseal.json"
        st = json.loads(p.read_text())
        old = st["root"]
        with open(sums, "rb") as f:
            st["pkgs"]["openssh-server:amd64"]["md5"] = hashlib.sha256(f.read()).hexdigest()
        st["root"] = pkgseal.root_of(st)
        p.write_text(json.dumps(st))
        response.record({"kind": "pkg_manifest_sealed", "sev": "info", "root": st["root"], "prev": old,
                         "anchors": sorted(st["anchors"]), "fp_key": "pkg_manifest_sealed"})
        restart()
        self.r.update()
        self.assertTrue({"manifest_mismatch", "manifest_tamper"} & self.r.kinds())
        self.assertIsNot(pkgseal.manifest_ok("openssh-server", sums), True)


class R1_MaintainersAndTrusttime(unittest.TestCase):
    def setUp(self):
        import shutil
        import tempfile
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        for k, sub in (("ARX_STATE_DIR", "s"), ("ARX_CONFIG_DIR", "c")):
            old = os.environ.get(k)
            os.environ[k] = os.path.join(d, sub)
            os.makedirs(os.environ[k])
            self.addCleanup(lambda k=k, old=old: os.environ.__setitem__(k, old) if old is not None
                            else os.environ.pop(k, None))
        config._unwritable.update(errno=None, path=None, since=None, last=None, fails=0, recovered=None)
        self.d = d

    def test_a_later_pin_with_other_keys_is_incoherent(self):
        """R1 (b): manda la primera fijación; una «fijación» posterior con otro texto (root, con la llave de ahora) es un
        registro incoherente: crítico, y siguen valiendo las primeras."""
        from arx import relsig
        k1 = "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIJ4" + "A" * 20 + " m\n"
        k2 = "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIJ5" + "B" * 20 + " other\n"
        m = os.path.join(self.d, "maintainers")
        with open(m, "w") as f:
            f.write(k1)
        with mock.patch.object(relsig, "MAINTAINERS", m), mock.patch.object(relsig, "ROTATION_SIG", m + ".sig"):
            relsig._pin_mem.clear()
            with mock.patch.object(config, "in_service", lambda: True):   # el guardián deja la copia
                self.assertTrue(relsig.enforced())
            response.record({"kind": "maintainers_pinned", "sev": "info", "text": k2})   # root
            with open(m, "w") as f:
                f.write(k2)
            os.unlink(os.path.join(os.environ["ARX_STATE_DIR"], relsig.PINNED))
            relsig._pin_mem.clear()                                                   # reinicio
            st = relsig.pinned()
            self.assertEqual(st["state"], "tampered")
            self.assertEqual(st["keys"], relsig.read_maintainers(k1))

    def test_trusted_time_is_the_max_of_all_marks(self):
        """R1 (c): una marca añadida después con una hora menor no baja la hora de confianza."""
        from arx.modules import trusttime
        now = time.time()
        response.record({"kind": "trusttime_mark", "sev": "info", "t": now - 100})
        response.record({"kind": "trusttime_mark", "sev": "info", "t": now - 10 * 86400})   # root, la «última»
        trusttime._mem.update(t=None, path=None, logged=0.0)
        self.assertGreaterEqual(trusttime.mark(), now - 100)


class R2_BigUpgradeIsNotACritical(Base):
    """R2: una subida grande con `apt` (solo los .deb del depósito): nada pendiente se recorta y nada sale crítico."""

    def test_big_upgrade(self):
        names = [f"pkg{i}" for i in range(6)]
        spool = pkgseal.spool_dir()
        os.makedirs(spool, exist_ok=True)
        for n in names:
            d1 = make_deb(n, "1", "amd64", {f"usr/bin/{n}": b"v1"})
            self.r.publish(d1, n, "1", "amd64")
            self.r.install(d1, n, "1", "amd64")
        self.r.update()
        for n in names:
            d2 = make_deb(n, "2", "amd64", {f"usr/bin/{n}": b"v2" * 1000})
            self.r.publish(d2, n, "2", "amd64", cache=False)
            with open(os.path.join(spool, f"{int(time.time())}_" + aptchain.deb_filename(n, "2", "amd64")), "wb") as f:
                f.write(d2)
            self.r.install(d2, n, "2", "amd64")
        with mock.patch.object(pkgseal, "VERIFY_PER_RUN", 2), mock.patch.object(pkgseal, "SPOOL_MAX_BYTES", 600):
            for _ in range(3):
                self.r.update()
        self.assertEqual([f for f in pkgseal.findings(known=()) if f["kind"] == "unverified_change"], [])
        self.assertTrue(all(pkgseal.load()["pkgs"][f"{n}:amd64"]["lvl"] == "signed" for n in names))


class R3_OldAnchorAfterManyEpochs(unittest.TestCase):
    """R3: con la llave avanzando cada 10 s y la compactación quitando líneas, un ancla vieja sigue verificando: la
    derivación v2 no necesita pasos (antes, pasado el tope de pasos, todo salía «falsificado»)."""

    def test_anchor_survives(self):
        from test_0112_lim_confianza_retencion import Compaction, T0
        c = type("C", (Compaction,), {"runTest": lambda s: None})()
        c.setUp()
        self.addCleanup(c.doCleanups)
        c.add(0, "high", now=T0)
        a = logchain.anchor()
        with mock.patch.object(logchain, "KEY_STEPS_MAX", 40), mock.patch.object(logchain, "RESYNC_STEPS_MAX", 40):
            for i in range(1, 400):
                c.add(i, "high" if i % 37 == 0 else "low", now=T0 + 11 * i)
            rep = logchain.verify(c.log, anchor_key=(a["id"], a["ep"], bytes.fromhex(a["key"])), history=True)
        self.assertTrue(rep["ok"], rep["problems"][:2])
        self.assertTrue(rep["anchored"])
        self.assertEqual(rep["mac_unverifiable"], 0)


class R4_ZstdWindowCap(unittest.TestCase):
    def test_a_huge_window_is_refused_before_allocating(self):
        from arx import zstd
        frame = (0xFD2FB528).to_bytes(4, "little") + bytes([0x00, 0x88])   # ventana 2^27 (128 MiB)
        with self.assertRaises(zstd.Error):
            zstd.decompress(frame + b"\x01\x00\x00")
        self.assertEqual(aptchain.ZSTD_WINDOW_LOG, 25)


class R5_RevocationsFirst(unittest.TestCase):
    def test_revocations_are_checked_first(self):
        k = _pgptest.Key(b"\x21" * 32)
        blob = b"\x99" + struct.pack(">H", len(k.body)) + k.body
        rev = k._sig(0x20, blob, 1_760_000_000, _pgptest._sub(29, b"\x02"))
        good = k.keyring()
        extra = b""
        for i in range(33):
            s = bytearray(k._sig(0x13, b"extra%d" % i, 1_700_000_000 + i))
            s[-5] ^= 0xFF
            extra += bytes(s)
        merged = openpgp.merge_certs([good + extra, good + rev])
        self.assertTrue(not merged or merged[0].revoked_at is not None)
        flood = b"".join(bytes(bytearray(k._sig(0x13, b"j%d" % i, 1_700_000_000 + i))) for i in range(70))
        self.assertEqual(openpgp.read_keyring(good + flood), [])   # pasado el tope, la llave no vale


class R7_RelayPointWithoutCertificate(unittest.TestCase):
    def test_a_cut_at_the_end_is_seen(self):
        import shutil
        import tempfile
        from pathlib import Path
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        old = os.environ.get("ARX_STATE_DIR")
        os.environ["ARX_STATE_DIR"] = d
        self.addCleanup(lambda: os.environ.__setitem__("ARX_STATE_DIR", old) if old else os.environ.pop("ARX_STATE_DIR"))
        p = Path(d) / "incidents.jsonl"
        t = 1_800_000_000
        for i in range(8):
            logchain.append(p, {"kind": "x", "sev": "crit", "detail": f"crit {i}"}, t + 70 * i)
        logchain.append(p, {"kind": "x", "sev": "info", "detail": "tick"}, t + 1000)
        pub = logchain.public_anchor()
        certs = logchain.cert_skeleton(p)
        points = [{"seq": c["seq"], "head": c["head"]} for c in certs if not c.get("start")]
        self.assertGreater(len(certs), 3)
        self.assertTrue(logchain.verify_skeleton(certs, pub["pk0"], pub["id"], points=points, head_seq=10 ** 6)["ok"])
        cut = certs[:3]
        self.assertFalse(logchain.verify_skeleton(cut, pub["pk0"], pub["id"], points=points, head_seq=10 ** 6)["ok"])
        gap = certs[:2] + certs[3:]
        self.assertFalse(logchain.verify_skeleton(gap, pub["pk0"], pub["id"], points=points)["ok"])


class R8_HotCertificatesAreSpaced(unittest.TestCase):
    def test_a_flood_of_serious_lines_does_not_flood_certificates(self):
        import shutil
        import tempfile
        from pathlib import Path
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        old = os.environ.get("ARX_STATE_DIR")
        os.environ["ARX_STATE_DIR"] = d
        self.addCleanup(lambda: os.environ.__setitem__("ARX_STATE_DIR", old) if old else os.environ.pop("ARX_STATE_DIR"))
        p = Path(d) / "incidents.jsonl"
        t = 1_800_000_000
        for i in range(300):                       # 50 minutos de algo grave cada 10 s
            logchain.append(p, {"kind": "x", "sev": "crit", "detail": f"c{i}"}, t + 10 * i)
        n = sum(1 for x in p.read_text().splitlines() if '"log_epoch"' in x)
        self.assertLessEqual(n, 300 * 10 // logchain.HOT_FLOOD_S + 2)


class R6_TpmOnlyForArx(unittest.TestCase):
    """R6: el programa del LSM que deja el TPM solo a Arx (y a lo que lanza). Probado de verdad en la VM Debian 13 propia
    (6.12, LSM bpf, swtpm por vtpm proxy): el gate y sus hijos (systemd-creds incluido) lo abren; un root ajeno
    (systemd-run) recibe EPERM y queda anotado (DEV_MARK); al cerrar, abre otra vez."""

    def test_the_program_assembles_and_the_device_number_is_the_kernels(self):
        from arx.modules import bpflsm
        off = {"f_inode": 32, "i_rdev": 76, "real_parent": 1400, "tgid": 2000}
        prog = bpflsm.devfile_program(off, 3, 4, 5, 6)
        self.assertEqual(len(prog) % 8, 0)
        self.assertGreater(len(prog) // 8, 30)
        self.assertEqual(bpflsm.DEV_MARK, 252)              # 253 es SECRET_MARK (cuentas)
        sg = bpflsm.SelfGuard.__new__(bpflsm.SelfGuard)
        sg.tpm_guarded, sg.devs_fd = True, 9
        seen = []
        with mock.patch.object(bpflsm, "map_update", lambda fd, k, v: seen.append((fd, k, v))), \
                mock.patch("os.stat", lambda p: os.stat_result((0o20660, 0, 0, 1, 0, 0, 0, 0, 0, 0))
                           if p.startswith("/dev/tpm") else (_ for _ in ()).throw(OSError())), \
                mock.patch("os.major", lambda d: 253), mock.patch("os.minor", lambda d: 65536):
            got = sg.protect_devices()
        self.assertEqual(got, ["/dev/tpmrm0", "/dev/tpm0"])
        self.assertEqual(struct.unpack("<I", seen[0][1])[0], (253 << 20) | 65536)


if __name__ == "__main__":
    unittest.main()
