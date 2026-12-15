"""0.1.2 · lim-confianza · revisión independiente de L3: las pruebas de concepto del revisor, convertidas en regresión.

Cada prueba PASA si el ataque FALLA (la PoC original pasaba si funcionaba). Letras como en poc_l31.py (A–J), y las de
L3-2 (C1, A6) y L3-7 (C4)."""
import os

os.environ["ARX_LANG"] = "es"

import hashlib  # noqa: E402
import io  # noqa: E402
import json  # noqa: E402
import sys  # noqa: E402
import unittest  # noqa: E402
from unittest import mock  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "src"))
sys.path.insert(0, HERE)

import _pgptest  # noqa: E402
from test_0112_lim_confianza_manifiestos import Repo, make_deb, SSHD  # noqa: E402

from arx import config  # noqa: E402
from arx.modules import aptchain, pkgseal, provenance  # noqa: E402

V = "1:9.2p1-2"
EVIL = b"backdoored sshd\n"


def _tamper_md5sums(r):
    sums = os.path.join(r.d, "info", "openssh-server.md5sums")
    with open(sums) as f:
        text = f.read().replace(hashlib.md5(SSHD["usr/sbin/sshd"]).hexdigest(), hashlib.md5(EVIL).hexdigest())
    with open(sums, "w") as f:
        f.write(text)
    return sums


class Base(unittest.TestCase):
    def setUp(self):
        self.key = _pgptest.Key(b"\x07" * 32)
        self.r = Repo(self, self.key)
        self.deb = make_deb("openssh-server", V, "amd64", SSHD)
        self.r.publish(self.deb, "openssh-server", V, "amd64")
        self.r.install(self.deb, "openssh-server", V, "amd64")
        self.r.update()
        self.assertEqual(pkgseal.origin("openssh-server"), "signed")
        self.assertEqual(pkgseal.bound(), "ok")


class A_SealFileRewrite(Base):
    """C2: pkgseal.json reescrito (md5 y raíz recalculada) no deja el sshd troyano como «signed»."""

    def test_rewritten_seal_is_critical_and_judges_nothing(self):
        sums = _tamper_md5sums(self.r)
        p = config.state_dir() / "pkgseal.json"
        st = json.loads(p.read_text())
        with open(sums, "rb") as f:
            st["pkgs"]["openssh-server:amd64"]["md5"] = hashlib.sha256(f.read()).hexdigest()
        st["root"] = pkgseal.root_of(st)
        p.write_text(json.dumps(st))
        pkgseal._mem.update(sig=None, store=None)
        # antes de la pasada: ya no se juzga con él
        self.assertEqual(pkgseal.bound(), "tampered")
        self.assertIs(pkgseal.manifest_ok("openssh-server", sums), False)
        self.assertIsNone(pkgseal.origin("openssh-server"))
        self.assertIn("pkg_seal_tampered", self.r.kinds())
        self.r.update()
        kinds = self.r.kinds()
        self.assertIn("pkg_seal_tampered", kinds)
        self.assertIn("manifest_mismatch", kinds)      # rehecho contra la firma: el .md5sums no es el del .deb
        self.assertIsNot(pkgseal.manifest_ok("openssh-server", sums), True)
        self.assertNotEqual(pkgseal.origin("openssh-server"), "signed")
        self.assertEqual(pkgseal.bound(), "ok")         # rehecho y sellado otra vez

    def test_line_appended_by_root_does_not_change_what_the_guardian_sealed(self):
        """Root lee la llave de la cadena y añade un pkg_manifest_sealed con su raíz: el guardián recuerda la suya."""
        from arx.modules import response
        sums = _tamper_md5sums(self.r)
        p = config.state_dir() / "pkgseal.json"
        st = json.loads(p.read_text())
        with open(sums, "rb") as f:
            st["pkgs"]["openssh-server:amd64"]["md5"] = hashlib.sha256(f.read()).hexdigest()
        st["root"] = pkgseal.root_of(st)
        p.write_text(json.dumps(st))
        response.record({"kind": "pkg_manifest_sealed", "sev": "info", "root": st["root"], "prev": None,
                         "anchors": sorted(st["anchors"])})
        pkgseal._mem.update(sig=None, store=None)
        self.assertEqual(pkgseal.bound(), "tampered")
        self.assertIs(pkgseal.manifest_ok("openssh-server", sums), False)

    def test_one_step_rollback_after_a_saved_seal_is_tampering(self):
        before = (config.state_dir() / "pkgseal.json").read_text()
        new = make_deb("openssh-server", "1:9.2p1-2+deb12u3", "amd64", {**SSHD, "usr/sbin/sshd": b"u3\n"})
        self.r.publish(new, "openssh-server", "1:9.2p1-2+deb12u3", "amd64")
        self.r.install(new, "openssh-server", "1:9.2p1-2+deb12u3", "amd64")
        self.r.update()
        self.assertEqual(pkgseal.bound(), "ok")
        (config.state_dir() / "pkgseal.json").write_text(before)
        pkgseal._mem.update(sig=None, store=None)
        self.assertEqual(pkgseal.bound(), "tampered")


class B_DeleteSealOfflineRetofu(Base):
    """C2: borrar pkgseal.json no devuelve a provenance al .md5sums ni rehace nada al primer uso."""

    def test_deleted_seal_is_critical_and_nothing_is_retofued(self):
        sums = _tamper_md5sums(self.r)
        os.unlink(config.state_dir() / "pkgseal.json")
        pkgseal._mem.update(sig=None, store=None)
        self.assertIs(pkgseal.manifest_ok("openssh-server", sums), False)
        os.unlink(os.path.join(self.r.d, "cache", aptchain.deb_filename("openssh-server", V, "amd64")))
        self.r.update()
        self.assertIn("pkg_seal_tampered", self.r.kinds())
        self.assertIsNot(pkgseal.manifest_ok("openssh-server", sums), True)
        rec = pkgseal.load()["pkgs"]["openssh-server:amd64"]
        self.assertNotEqual(rec["lvl"], "tofu")
        self.assertTrue(all(a["how"] == "sealed" for a in pkgseal.load()["anchors"].values()))

    def test_fresh_guardian_finds_the_seal_in_the_log(self):
        """Tras reiniciar el guardián (memoria vacía), el sello se busca en el registro."""
        os.unlink(config.state_dir() / "pkgseal.json")
        pkgseal._mem.update(sig=None, store=None)
        pkgseal._seal_mem.clear()
        pkgseal._bind.update(key=None)
        self.assertIsNotNone(pkgseal.last_seal())
        self.assertEqual(pkgseal.bound(), "tampered")


class C_VersionBumpOffline(Base):
    """A1: versión cambiada en status a otra firmada + .md5sums troyano + sin .deb ni red."""

    def test_unverifiable_version_change_is_critical(self):
        new = make_deb("openssh-server", "1:9.2p1-2+deb12u3", "amd64", {**SSHD, "usr/sbin/sshd": b"real u3\n"})
        self.r.publish(new, "openssh-server", "1:9.2p1-2+deb12u3", "amd64", cache=False)
        sums = _tamper_md5sums(self.r)
        self.r.installed["openssh-server"] = ("1:9.2p1-2+deb12u3", "amd64", {})
        self.r._status()
        self.assertIsNot(pkgseal.manifest_ok("openssh-server", sums), True)   # pendiente: nunca True
        for _ in range(2):
            self.r.update()
        self.assertIn("unverified_change", self.r.kinds())
        self.assertIs(pkgseal.manifest_ok("openssh-server", sums), False)
        self.assertIsNone(provenance._intact_uncached("/usr/sbin/sshd", "openssh-server"))

    def test_pending_for_long_is_a_finding(self):
        st = json.loads((config.state_dir() / "pkgseal.json").read_text())
        st["pkgs"]["openssh-server:amd64"].update(lvl="pending", at=1)
        st["root"] = pkgseal.root_of(st)
        pkgseal._save(st)
        pkgseal._remember_seal({"root": st["root"], "prev": None, "anchors": sorted(st["anchors"])}, saved=True)
        self.assertIn("pkg_unverified", self.r.kinds())


class D_Toctou(Base):
    """C3: el .deb se lee UNA vez; reescribirlo en el sitio entre el hash y la lectura de control.tar no cuela."""

    def test_rewritten_in_place_while_reading(self):
        cache = os.path.join(self.r.d, "cache", aptchain.deb_filename("openssh-server", V, "amd64"))
        with open(cache, "rb") as f:
            good = f.read()
        forged = make_deb("openssh-server", V, "amd64", {**SSHD, "usr/sbin/sshd": EVIL})
        with open(cache, "wb") as f:
            f.write(forged)        # en el disco ya está el fabricado (una relectura por ruta lo vería)
        real_fdopen = os.fdopen

        class Swapped(io.RawIOBase):
            """El primer recorrido ve el auténtico; cualquier vuelta atrás, el fabricado."""
            def __init__(self, fd):
                self.fd, self.pos, self.back = fd, 0, False

            def readable(self):
                return True

            def fileno(self):
                return self.fd

            def readinto(self, b):
                src = forged if self.back else good
                chunk = src[self.pos:self.pos + len(b)]
                b[:len(chunk)] = chunk
                self.pos += len(chunk)
                return len(chunk)

            def seekable(self):
                return True

            def seek(self, off, whence=0):
                new = off if whence == 0 else self.pos + off if whence == 1 else len(good) + off
                if new < self.pos:
                    self.back = True
                self.pos = new
                return new

            def close(self):
                if not self.closed:
                    os.close(self.fd)
                super().close()

        def fake(fd, mode="r", *a, **k):
            if "b" in mode:
                return io.BufferedReader(Swapped(fd))
            return real_fdopen(fd, mode, *a, **k)
        with mock.patch.object(aptchain.os, "fdopen", side_effect=fake):
            m = aptchain.deb_manifest(cache)
        self.assertEqual(m["sha256"], hashlib.sha256(good).hexdigest())
        self.assertEqual(m["md5sums"]["usr/sbin/sshd"], hashlib.md5(SSHD["usr/sbin/sshd"]).hexdigest())

    def test_zstd_control_is_read_without_dpkg_deb(self):
        from arx import zstd
        try:
            from compression import zstd as czstd
        except ImportError:
            self.skipTest("sin compression.zstd para fabricar el .deb")
        raw = make_deb("openssh-server", V, "amd64", SSHD)
        # el mismo .deb con control.tar.zst
        from test_0112_lim_confianza_manifiestos import _tar, _ar
        md5 = "".join(f"{hashlib.md5(d).hexdigest()}  {p}\n" for p, d in SSHD.items()).encode()
        ctl = _tar({"control": f"Package: openssh-server\nVersion: {V}\nArchitecture: amd64\n".encode(),
                    "md5sums": md5})
        import gzip
        ctl_raw = gzip.decompress(ctl)
        deb = _ar([("debian-binary", b"2.0\n"), ("control.tar.zst", czstd.compress(ctl_raw)),
                   ("data.tar.zst", czstd.compress(gzip.decompress(_tar(SSHD))))])
        self.assertTrue(raw)
        p = os.path.join(self.r.d, "z.deb")
        with open(p, "wb") as f:
            f.write(deb)
        with mock.patch("subprocess.run", side_effect=AssertionError("dpkg-deb")), \
                mock.patch.object(aptchain, "_stdlib_zstd", lambda: None):
            m = aptchain.deb_manifest(p)
        self.assertEqual(m["md5sums_raw"], md5)
        self.assertEqual(zstd.decompress(czstd.compress(ctl_raw), len(ctl_raw) + 1), ctl_raw)


class H_TransientLocalForever(Base):
    """M2: una versión que aún no estaba en los índices se vuelve a mirar cuando cambian las lists."""

    def test_relooked_after_apt_update(self):
        new = make_deb("openssh-server", "1:9.2p1-2+deb12u4", "amd64", {**SSHD, "usr/sbin/sshd": b"u4\n"})
        self.r.install(new, "openssh-server", "1:9.2p1-2+deb12u4", "amd64")
        with open(os.path.join(self.r.d, "cache", aptchain.deb_filename("openssh-server", "1:9.2p1-2+deb12u4",
                                                                        "amd64")), "wb") as f:
            f.write(new)
        self.r.update()
        self.assertIn("pkg_replaced_unsigned", self.r.kinds())
        self.r.publish(new, "openssh-server", "1:9.2p1-2+deb12u4", "amd64")
        os.utime(aptchain.release_files()[0], ns=(1, 10 ** 18))
        self.r.update()
        self.assertEqual(pkgseal.origin("openssh-server"), "signed")
        self.assertNotIn("pkg_replaced_unsigned", self.r.kinds())


class I_DuplicateLine(Base):
    """A2: un .md5sums con una línea troyana delante de la auténtica no pasa por firmado ni deja el sshd intacto."""

    def test_duplicate_line(self):
        sums = os.path.join(self.r.d, "info", "openssh-server.md5sums")
        with open(sums) as f:
            orig = f.read()
        with open(sums, "w") as f:
            f.write(hashlib.md5(EVIL).hexdigest() + "  usr/sbin/sshd\n" + orig)
        self.r.update()
        self.assertTrue({"manifest_tamper", "manifest_mismatch"} & self.r.kinds())
        self.assertIsNot(pkgseal.manifest_ok("openssh-server", sums), True)
        real = provenance._md5_file
        provenance._md5_file = lambda p: hashlib.md5(EVIL).hexdigest() if p.endswith("usr/sbin/sshd") else real(p)
        self.addCleanup(setattr, provenance, "_md5_file", real)
        provenance._intact_cache.clear()
        self.assertIsNot(provenance._intact_uncached("/usr/sbin/sshd", "openssh-server"), True)

    def test_single_strict_parser(self):
        h = hashlib.md5(b"x").hexdigest()
        self.assertIsNone(aptchain.parse_md5sums(f"{h}  a\n{h}  a\n"))
        self.assertIsNone(aptchain.parse_md5sums(f"{h}  ./a\n"))
        self.assertIsNone(aptchain.parse_md5sums(f"{h}  /a\n"))
        self.assertIsNone(aptchain.parse_md5sums(f"{h}  a/../b\n"))
        self.assertEqual(aptchain.parse_md5sums(f"{h}  a b\n"), {"a b": h})


class J_DeleteSealPinRogueKey(Base):
    """C2: borrar el sello y la copia de llaves + llave propia en trusted.gpg.d: la llave del atacante NO queda fijada."""

    def test_rogue_key_is_not_pinned(self):
        os.unlink(config.state_dir() / "pkgseal.json")
        os.unlink(config.state_dir() / "pkgseal-keys.gpg")
        rogue = _pgptest.Key(b"\x09" * 32)
        self.r.add_key(rogue, "rogue.gpg")
        forged = make_deb("openssh-server", "1:9.2p1-9", "amd64", {**SSHD, "usr/sbin/sshd": EVIL})
        self.r.publish(forged, "openssh-server", "1:9.2p1-9", "amd64", key=rogue)
        self.r.install(forged, "openssh-server", "1:9.2p1-9", "amd64")
        pkgseal._mem.update(sig=None, store=None)
        self.r.update()
        self.assertNotEqual(pkgseal.origin("openssh-server"), "signed")
        kinds = self.r.kinds()
        self.assertIn("pkg_seal_tampered", kinds)
        self.assertIn("repo_key_untrusted", kinds)
        self.assertNotIn(rogue.fpr if hasattr(rogue, "fpr") else "", pkgseal.load()["anchors"])
        self.assertEqual(set(pkgseal.load()["anchors"]), set(pkgseal.last_seal()["anchors"]))


class GateWatchesTheSeal(unittest.TestCase):
    """C2: pkgseal.json, pkgseal-keys.gpg y trusttime.json en WATCHED: solo el guardián los cambia (y lo anuncia)."""

    def setUp(self):
        from test_0112_cuentas_gate import _Gate
        self.g = type("G", (_Gate,), {"runTest": lambda s: None})()
        self.g.setUp()
        self.addCleanup(self.g.doCleanups)
        for name in ("pkgseal.json", "trusttime.json"):
            (config.state_dir() / name).write_text('{"v": 1}')
        (config.state_dir() / "pkgseal-keys.gpg").write_bytes(b"keys")
        self.k = self.g.start()

    def test_root_editing_or_deleting_them_is_critical(self):
        from arx.modules import selfprotect
        for key in selfprotect.SERVICE_ONLY:
            self.assertIn(key, selfprotect.WATCHED)
        (config.state_dir() / "pkgseal.json").write_text('{"v": 1, "root": "evil"}')
        os.unlink(config.state_dir() / "trusttime.json")
        (config.state_dir() / "pkgseal-keys.gpg").write_bytes(b"rogue")
        self.g.watch()
        self.g.watch(after=selfprotect.WATCH_GRACE_S + 1)
        files = {e.get("file") for e in self.g.tampered()}
        self.assertEqual(files & set(selfprotect.SERVICE_ONLY), set(selfprotect.SERVICE_ONLY))

    def test_an_account_cannot_adopt_them_but_the_guardian_can(self):
        from arx import accounts
        from arx.modules import selfprotect
        (config.state_dir() / "pkgseal.json").write_text('{"v": 2}')
        with self.g.as_guardian(), mock.patch.dict(accounts._GATE, {"seen": True, "grant": None}):
            self.assertTrue(accounts.announce("pkgseal")["ok"])
        self.g.watch()
        self.g.watch(after=selfprotect.WATCH_GRACE_S + 1)
        self.assertNotIn("pkgseal", {e.get("file") for e in self.g.tampered()})
        (config.state_dir() / "pkgseal.json").write_text('{"v": 3}')
        with mock.patch.dict(accounts._GATE, {"seen": True, "grant": None}):
            self.assertFalse(accounts.announce("pkgseal")["ok"])


if __name__ == "__main__":
    unittest.main()
