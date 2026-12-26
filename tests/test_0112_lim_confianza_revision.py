"""0.1.2 · lim-confianza · revisión independiente de L3: regresión de los casos de la revisión (letras A–J, y las de
L3-2 (C1, A6) y L3-7 (C4)): cada prueba comprueba el comportamiento esperado de Arx."""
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
ALTERED = b"altered sshd\n"


def _tamper_md5sums(r):
    sums = os.path.join(r.d, "info", "openssh-server.md5sums")
    with open(sums) as f:
        text = f.read().replace(hashlib.md5(SSHD["usr/sbin/sshd"]).hexdigest(), hashlib.md5(ALTERED).hexdigest())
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
    """C2: un pkgseal.json que no casa con el registro no se usa para juzgar (nada sale «signed» por él)."""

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
    """A1: versión cambiada en status, sin .deb ni red: queda sin verificar, nunca «signed»."""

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
    """C3: el .deb se lee UNA vez: el hash y control.tar salen de la misma lectura."""

    def test_rewritten_in_place_while_reading(self):
        cache = os.path.join(self.r.d, "cache", aptchain.deb_filename("openssh-server", V, "amd64"))
        with open(cache, "rb") as f:
            good = f.read()
        altered = make_deb("openssh-server", V, "amd64", {**SSHD, "usr/sbin/sshd": ALTERED})
        with open(cache, "wb") as f:
            f.write(altered)        # en el disco ya está el fabricado (una relectura por ruta lo vería)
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
                src = altered if self.back else good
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

        def stored(data):
            """Un fichero zstd con los datos tal cual (bloques «raw»): vale con cualquier Python."""
            parts = [data[i:i + 65536] for i in range(0, len(data), 65536)]
            return b"\x28\xb5\x2f\xfd\xa0" + len(data).to_bytes(4, "little") + b"".join(
                (len(x) << 3 | (i == len(parts) - 1)).to_bytes(3, "little") + x for i, x in enumerate(parts))
        raw = make_deb("openssh-server", V, "amd64", SSHD)
        # el mismo .deb con control.tar.zst
        from test_0112_lim_confianza_manifiestos import _tar, _ar
        md5 = "".join(f"{hashlib.md5(d).hexdigest()}  {p}\n" for p, d in SSHD.items()).encode()
        ctl = _tar({"control": f"Package: openssh-server\nVersion: {V}\nArchitecture: amd64\n".encode(),
                    "md5sums": md5})
        import gzip
        ctl_raw = gzip.decompress(ctl)
        deb = _ar([("debian-binary", b"2.0\n"), ("control.tar.zst", stored(ctl_raw)),
                   ("data.tar.zst", stored(gzip.decompress(_tar(SSHD))))])
        self.assertTrue(raw)
        p = os.path.join(self.r.d, "z.deb")
        with open(p, "wb") as f:
            f.write(deb)
        with mock.patch("subprocess.run", side_effect=AssertionError("dpkg-deb")), \
                mock.patch.object(aptchain, "_stdlib_zstd", lambda: None):
            m = aptchain.deb_manifest(p)
        self.assertEqual(m["md5sums_raw"], md5)
        self.assertEqual(zstd.decompress(stored(ctl_raw), len(ctl_raw) + 1), ctl_raw)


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
            f.write(hashlib.md5(ALTERED).hexdigest() + "  usr/sbin/sshd\n" + orig)
        self.r.update()
        self.assertTrue({"manifest_tamper", "manifest_mismatch"} & self.r.kinds())
        self.assertIsNot(pkgseal.manifest_ok("openssh-server", sums), True)
        real = provenance._md5_file
        provenance._md5_file = lambda p: hashlib.md5(ALTERED).hexdigest() if p.endswith("usr/sbin/sshd") else real(p)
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


class J_NoSealNewKeyNotPinned(Base):
    """C2: sin sello ni copia de llaves, una llave nueva en trusted.gpg.d no queda fijada."""

    def test_a_new_key_is_not_pinned(self):
        os.unlink(config.state_dir() / "pkgseal.json")
        os.unlink(config.state_dir() / "pkgseal-keys.gpg")
        rogue = _pgptest.Key(b"\x09" * 32)
        self.r.add_key(rogue, "rogue.gpg")
        altered = make_deb("openssh-server", "1:9.2p1-9", "amd64", {**SSHD, "usr/sbin/sshd": ALTERED})
        self.r.publish(altered, "openssh-server", "1:9.2p1-9", "amd64", key=rogue)
        self.r.install(altered, "openssh-server", "1:9.2p1-9", "amd64")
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
        (config.state_dir() / "maintainers.pinned").write_text("sk-ssh-ed25519@openssh.com AAAA m\n")   # A5
        self.k = self.g.start()

    def test_root_editing_or_deleting_them_is_critical(self):
        from arx.modules import selfprotect
        for key in selfprotect.SERVICE_ONLY:
            self.assertIn(key, selfprotect.WATCHED)
        (config.state_dir() / "pkgseal.json").write_text('{"v": 1, "root": "other"}')
        os.unlink(config.state_dir() / "trusttime.json")
        (config.state_dir() / "pkgseal-keys.gpg").write_bytes(b"rogue")
        (config.state_dir() / "maintainers.pinned").write_text("sk-ssh-ed25519@openssh.com BBBB other\n")
        self.g.watch()
        self.g.watch(after=selfprotect.WATCH_GRACE_S + 1)
        files = {e.get("file") for e in self.g.tampered()}
        self.assertEqual(files & set(selfprotect.SERVICE_ONLY), set(selfprotect.SERVICE_ONLY))

    def test_an_account_cannot_adopt_them_but_the_guardian_can(self):
        from arx import accounts
        from arx.modules import selfprotect
        config.write_json(config.state_dir() / "pkgseal.json", {"v": 2})   # como el guardián: recuerda lo escrito
        with self.g.as_guardian(), mock.patch.dict(accounts._GATE, {"seen": True, "grant": None}):
            self.assertTrue(accounts.announce("pkgseal")["ok"])
        self.g.watch()
        self.g.watch(after=selfprotect.WATCH_GRACE_S + 1)
        self.assertNotIn("pkgseal", {e.get("file") for e in self.g.tampered()})
        (config.state_dir() / "pkgseal.json").write_text('{"v": 3}')
        with mock.patch.dict(accounts._GATE, {"seen": True, "grant": None}):
            self.assertFalse(accounts.announce("pkgseal")["ok"])


# ── L3-2 / L3-7: el registro ─────────────────────────────────────────────────
class _Log(unittest.TestCase):
    def setUp(self):
        import shutil
        import tempfile
        from pathlib import Path
        from arx.modules import logchain
        self.lc = logchain
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        for k, sub in (("ARX_STATE_DIR", "s"), ("ARX_CONFIG_DIR", "c"), ("ARX_WITNESS_DIR", "w")):
            old = os.environ.get(k)
            os.environ[k] = os.path.join(d, sub)
            os.makedirs(os.environ[k])
            self.addCleanup(lambda k=k, old=old: os.environ.__setitem__(k, old) if old is not None
                            else os.environ.pop(k, None))
        self.d = Path(d)
        config._unwritable.update(errno=None, path=None, since=None, last=None, fails=0, recovered=None)
        config._unwritable_paths.clear()
        config._overlay.clear()
        logchain._queue.clear()
        logchain._rot_backoff.update(fails=0, until=0.0)
        self.p = self.d / "s" / "incidents.jsonl"

    def lines(self):
        return [json.loads(x) for x in self.p.read_text().splitlines() if x.strip()]

    def write(self, ls):
        self.p.write_text("".join(json.dumps(x, sort_keys=True, separators=(",", ":")) + "\n" for x in ls))

    def history(self):
        t = 1_800_000_000
        for i in range(4):
            self.lc.append(self.p, {"kind": "x", "sev": "crit" if i == 1 else "info", "detail": f"line {i}"}, t + i)
        self.lc.append(self.p, {"kind": "x", "sev": "info", "detail": "next epoch"}, t + 3700)
        self.lc.append(self.p, {"kind": "x", "sev": "info", "detail": "more"}, t + 7400)
        self.pk0 = self.lc.public_anchor()
        rep = self.lc.verify_public(self.p, pk0=self.pk0["pk0"], chain_id=self.pk0["id"])
        self.assertTrue(rep["ok"], rep)
        return rep


class L32_EditInsideClosedEpoch(_Log):
    """A6: verify_public comprueba la cadena entera (prev y seq), no solo los certificados."""

    def test_editing_or_deleting_a_certified_line_is_seen(self):
        self.history()
        ls = self.lines()
        idx = next(i for i, x in enumerate(ls) if x.get("sev") == "crit")
        ls[idx]["sev"], ls[idx]["detail"] = "info", "nothing to see"
        self.write(ls)
        self.assertFalse(self.lc.verify_public(self.p, pk0=self.pk0["pk0"], chain_id=self.pk0["id"])["ok"])
        ls = self.lines()
        del ls[idx]
        self.write(ls)
        self.assertFalse(self.lc.verify_public(self.p, pk0=self.pk0["pk0"], chain_id=self.pk0["id"])["ok"])


class L32_RestartRecord(_Log):
    """C1: un «start» a media cadena (o uno inicial que no es pk0) no deja pasar una historia reescrita."""

    def test_a_restart_record_must_verify(self):
        from arx import ed25519
        self.history()
        ls = self.lines()
        g = ls[0]
        seed = b"\x42" * 32
        pk = ed25519.public_key(seed).hex()
        altered = [g, {"kind": "log_epoch", "sev": "info", "cert": {"start": True, "ep": 1, "seq": 0, "head": "x",
                                                                    "next": pk, "keep": "00" * 32},
                      self.lc.FIELD: {"seq": 1, "ep": 0, "prev": self.lc.head_of(g)}}]
        self.write(altered)
        rep = self.lc.verify_public(self.p, pk0=self.pk0["pk0"], chain_id=self.pk0["id"])
        self.assertFalse(rep["ok"])
        # el testigo tardío: un start después del primero, o uno inicial que no es pk0, es un fallo
        cert = {"seq": 3, "head": "ab" * 32, "ep": 2, "next": pk, "keep": "00" * 32}
        cert["sig"] = ed25519.sign(seed, self.lc.epoch_statement(self.pk0["id"], 3, cert["head"], 2, pk,
                                                                 cert["keep"])).hex()
        v = self.lc.verify_skeleton([{"start": True, "next": pk, "ep": 1, "seq": 0, "head": "x"}, cert],
                                    self.pk0["pk0"], self.pk0["id"])
        self.assertFalse(v["ok"])
        good = self.lc.cert_skeleton(self.p)
        v = self.lc.verify_skeleton([*good, {"start": True, "next": pk, "ep": 9, "seq": 99, "head": "x"}],
                                    self.pk0["pk0"], self.pk0["id"])
        self.assertFalse(v["ok"])
        self.assertEqual(v["restarts"], 1)
        # recortado: el primero tiene que verificar con pk0 (ya no hay «truncated» que lo excuse)
        self.assertFalse(self.lc.verify_skeleton([cert], self.pk0["pk0"], self.pk0["id"])["ok"])
        import inspect
        self.assertNotIn("truncated", inspect.signature(self.lc.verify_skeleton).parameters)

    def test_relay_checkpoints_are_cross_checked(self):
        self.history()
        certs = self.lc.cert_skeleton(self.p)
        c = certs[-1]
        ok = self.lc.verify_skeleton(certs, self.pk0["pk0"], self.pk0["id"],
                                     points=[{"seq": c["seq"], "head": c["head"]}], head_seq=c["seq"] + 1)
        self.assertTrue(ok["ok"], ok)
        self.assertEqual(ok["matched"], 1)
        bad = self.lc.verify_skeleton(certs, self.pk0["pk0"], self.pk0["id"],
                                      points=[{"seq": c["seq"], "head": "00" * 32}])
        self.assertFalse(bad["ok"])
        behind = self.lc.verify_skeleton(certs, self.pk0["pk0"], self.pk0["id"],
                                         points=[{"seq": 10 ** 6, "head": "00" * 32}], head_seq=c["seq"] + 1)
        self.assertFalse(behind["ok"])

    def test_the_skeleton_survives_the_retention(self):
        """Sin tope y sin perder el principio: los certificados de ficheros borrados se guardan aparte."""
        with mock.patch.multiple(self.lc, ROTATE_BYTES=1500, ROTATE_MIN_BYTES=600, ROTATE_KEEP=2,
                                 COMPACT_KEEP_BYTES=0):
            t = 1_800_000_000
            for i in range(80):
                self.lc.append(self.p, {"kind": "x", "sev": "high" if i % 3 == 0 else "low",
                                        "detail": f"cosa {i:03d}"}, t + 20 * i)
        pk0 = self.lc.public_anchor()
        self.assertTrue(self.lc.rotated_files(self.p))
        skel = self.lc.cert_skeleton(self.p)
        v = self.lc.verify_skeleton(skel, pk0["pk0"], pk0["id"])
        self.assertTrue(v["ok"], v)
        rep = self.lc.verify_public(self.p, pk0=pk0["pk0"], chain_id=pk0["id"])
        self.assertTrue(rep["ok"], rep)
        self.assertTrue(rep.get("bridged", {}).get("ok"))


class L37_CompactionRecord(unittest.TestCase):
    """C4: una «compactación» fabricada después con la llave de ahora que quita un grave no pasa."""

    def test_a_compaction_that_drops_a_serious_incident_is_seen(self):
        import hashlib as _h
        from arx.modules import logchain
        from test_0112_lim_confianza_retencion import Compaction, T0
        c = type("C", (Compaction,), {"runTest": lambda s: None})()
        c.setUp()
        self.addCleanup(c.doCleanups)
        c.flood()
        target = victim = None
        for f in logchain.rotated_files(c.log):
            with open(f, "rb") as fh:
                rows = fh.read().splitlines(keepends=True)
            for i, x in enumerate(rows):
                o = json.loads(x)
                if i > 0 and o.get("sev") == "high" and o.get("kind") == "incident":
                    target, victim, lines = f, i, rows
                    break
            if target:
                break
        self.assertIsNotNone(target)
        with open(target, "rb") as fh:
            raw = fh.read()
        kept = b"".join(x for i, x in enumerate(lines) if i != victim)
        meta = {"orig_bytes": len(raw), "orig_sha256": _h.sha256(raw).hexdigest(), "kept_bytes": len(kept),
                "kept_sha256": _h.sha256(kept).hexdigest(), "kept_lines": len(lines) - 1, "dropped": 1}
        prev = (logchain._load_state().get("compacted") or {}).get(target.name)
        if prev and prev.get("dropped"):
            meta.update(orig_bytes=prev["orig_bytes"], orig_sha256=prev["orig_sha256"])
        _steps, steps_sha = logchain._load_keysteps()
        logchain.append(c.log, {"at": "x", "kind": "log_compacted", "sev": "info", "file": target.name, **meta,
                                "key_steps_sha256": steps_sha, "detail": "retention"}, now=T0 + 5000)
        with open(target, "wb") as fh:
            fh.write(kept)
        st = logchain._load_state()
        ident = logchain._file_ident(target)
        st["rotated"] = [ident if isinstance(e, dict) and e.get("name") == target.name else e
                         for e in st.get("rotated") or []]
        st.setdefault("compacted", {})[target.name] = meta
        logchain._save_quietly(st)
        self.assertFalse(logchain.verify(c.log, history=True)["ok"])
        self.assertFalse(logchain.verify_public(c.log, logchain.public_anchor().get("pk0"))["ok"])

    def test_the_witness_recomputes_what_a_compaction_kept(self):
        from pathlib import Path
        import shutil
        import tempfile
        from arx.modules import logchain, witness_server as ws
        d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d, True)
        alerts = []
        w = ws.Witness(d, notify_fn=alerts.append, quiet=True)
        a = {"id": "ab" * 16, "host": "h", "alerted": {}}
        w.agents[a["id"]] = a
        rows = []
        for seq, sev in enumerate(["info", "high", "low", "low", "crit", "low"]):
            rows.append(json.dumps({"kind": "incident", "sev": sev, "detail": f"l{seq}",
                                    logchain.FIELD: {"seq": 10 + seq, "ep": 0, "prev": "x", "mac": "y"}},
                                   sort_keys=True).encode())
        w._copy_path(a["id"]).write_bytes(b"".join(r + b"\n" for r in rows))
        good = b"".join(r + b"\n" for i, r in enumerate(rows) if logchain._keep_line(r, i == 0))
        line = json.dumps({"kind": "log_compacted", "seq_from": 10, "seq_to": 15,
                           "kept_sha256": hashlib.sha256(good).hexdigest()})
        w._check_compacted(a, line)
        self.assertEqual(alerts, [])
        bad = b"".join(r + b"\n" for i, r in enumerate(rows) if logchain._keep_line(r, i == 0) and i != 4)
        line = json.dumps({"kind": "log_compacted", "seq_from": 10, "seq_to": 15,
                           "kept_sha256": hashlib.sha256(bad).hexdigest()})
        w._check_compacted(a, line)
        self.assertTrue(alerts)


class HotCertification(_Log):
    """Punto 7 (c): lo grave queda certificado en público (y con la llave del HMAC ya avanzada) en segundos."""

    def test_a_serious_line_is_certified_within_seconds(self):
        t = 1_800_000_000
        self.lc.append(self.p, {"kind": "x", "sev": "info", "detail": "boot"}, t)
        self.lc.append(self.p, {"kind": "x", "sev": "crit", "detail": "intrusion"}, t + 1)
        crit_seq = self.lc.head()["seq"]
        due = self.lc.next_due(t + 2)
        self.assertIsNotNone(due)
        self.assertLessEqual(due, self.lc.HOT_EPOCH_S)
        ep0 = self.lc._read_key()[0]
        self.lc.tick(t + 1 + self.lc.HOT_EPOCH_S, self.p)
        cert = self.lc.last_cert()
        self.assertGreaterEqual(cert["seq"], crit_seq)
        self.assertTrue(cert["hot"])
        self.assertGreater(self.lc._read_key()[0], ep0)
        self.assertIsNone(self.lc.next_due(t + 30))

    def test_routine_lines_do_not_flood_certificates(self):
        t = 1_800_000_000
        for i in range(30):
            self.lc.append(self.p, {"kind": "x", "sev": "low", "detail": f"l{i}"}, t + 15 * i)
        certs = [x for x in self.lines() if x.get("kind") == "log_epoch"]
        self.assertLessEqual(len(certs), 1)


class LateWitnessPagesAndNode(unittest.TestCase):
    """C1/A6: el esqueleto por páginas (sin tope), la llave de red del nodo y lo que dice el relevo."""

    def setUp(self):
        from test_0112_lim_confianza_testigo import ExternalAnchorAndLatePairing
        self.h = type("H", (ExternalAnchorAndLatePairing,), {"runTest": lambda s: None})()
        self.h.setUp()
        self.addCleanup(self.h.doCleanups)
        from arx.modules import logchain
        self.lc = logchain
        t = 1_780_000_000.0
        for i in range(12):
            logchain.append(self.h.log, {"kind": "incident", "sev": "high", "detail": f"i{i}"}, now=t + 20 * i)

    def body(self, page=None):
        from arx import consensus, ed25519
        from arx.modules import witness
        b = self.h._pair_body()
        if page is not None:
            b["certs"] = b["certs"][:page]
        nsec = consensus.node_secret()
        b["node"] = ed25519.public_key(nsec).hex()
        b["node_sig"] = ed25519.sign(nsec, witness.pair_node_message(b["code"], b["pub"], b["public"]["id"],
                                                                     b["public"]["pk0"])).hex()
        return b

    def test_pages_complete_the_history(self):
        b = self.body(page=2)
        total = b["certs_total"]
        self.assertGreater(total, 3)
        status, out = self.h.w.pair(json.loads(json.dumps(b)), "192.0.2.1")
        self.assertEqual(status, 200, out)
        a = self.h.w.agents[out["agent"]]
        self.assertFalse(a["public"]["complete"])
        skel = self.lc.cert_skeleton(self.h.log)
        nxt = 2
        while nxt < total:
            got = self.h.w._skeleton_page(a, {"from": nxt, "certs": skel[nxt:nxt + 2]})
            nxt = got["skel_next"]
        self.assertTrue(a["public"]["complete"])
        self.assertTrue(a["public"]["ok"], a["public"])

    def test_a_rewritten_page_is_critical(self):
        from arx import ed25519
        b = self.body(page=2)
        status, out = self.h.w.pair(json.loads(json.dumps(b)), "192.0.2.1")
        a = self.h.w.agents[out["agent"]]
        skel = self.lc.cert_skeleton(self.h.log)
        page = [dict(c) for c in skel[2:4]]
        page[0]["head"] = "00" * 32
        sign = self.lc._read_sign()
        page[0]["sig"] = ed25519.sign(sign[1], self.lc.epoch_statement(
            b["public"]["id"], page[0]["seq"], page[0]["head"], page[0]["ep"], page[0]["next"], page[0]["keep"])).hex()
        self.h.w._skeleton_page(a, {"from": 2, "certs": page})
        self.assertFalse(a["public"]["ok"])
        self.assertTrue(any("reescribi" in x or "rewritten" in x for x in self.h.alerts), self.h.alerts)

    def test_a_node_that_registered_another_chain_before_is_critical(self):
        b = self.body()
        self.h.w.node_fetch = lambda node: {"node": node, "chains": [
            {"chain": "cd" * 16, "rx_at": 1}, {"chain": b["public"]["id"], "rx_at": 5}]}
        status, out = self.h.w.pair(json.loads(json.dumps(b)), "192.0.2.1")
        self.assertEqual(status, 200, out)
        self.assertEqual(self.h.w.agents[out["agent"]]["public"]["replaced"], ["cd" * 16])
        self.assertTrue(any("registro(s) de incidentes más" in x for x in self.h.alerts), self.h.alerts)

    def test_another_nodes_signature_is_refused(self):
        b = self.body()
        b["node_sig"] = "00" * 64
        status, _out = self.h.w.pair(json.loads(json.dumps(b)), "192.0.2.1")
        self.assertEqual(status, 403)

    def test_relay_checkpoint_ahead_of_the_log_is_critical(self):
        b = self.body()
        self.h.w.anchor_fetch = lambda chain: {"pk0": b["public"]["pk0"], "rx_at": 1,
                                               "points": [{"seq": 10 ** 6, "head": "00" * 32}]}
        status, out = self.h.w.pair(json.loads(json.dumps(b)), "192.0.2.1")
        self.assertFalse(self.h.w.agents[out["agent"]]["public"]["ok"])

    def test_paired_again_with_another_chain_is_critical(self):
        b = self.body()
        status, out = self.h.w.pair(json.loads(json.dumps(b)), "192.0.2.1")
        for name in ("logchain.json", "logchain.key", "logchain.sign"):
            os.unlink(os.path.join(os.environ["ARX_STATE_DIR"], name))
        os.unlink(self.h.log)
        self.lc.append(self.h.log, {"kind": "incident", "sev": "low", "detail": "clean"}, now=1_790_000_000.0)
        b2 = self.body()
        b2["pub"], b2["proof"] = b["pub"], None
        from arx import ed25519
        from arx.modules import witness
        b2["proof"] = ed25519.sign(witness.secret(), witness.pair_message(b2["code"], b2["pub"])).hex()
        status, out = self.h.w.pair(json.loads(json.dumps(b2)), "192.0.2.1")
        self.assertEqual(status, 200, out)
        self.assertTrue(any("ANOTHER" in x or "OTRA" in x for x in self.h.alerts), self.h.alerts)


class F_RpmFilestates(unittest.TestCase):
    """A3: FILESTATES (fuera de la región firmada) solo excusa que un fichero falte; uno que está se compara."""

    def _header(self, d, state, digest_of=b"genuine sshd\n", key=None):
        import struct
        from arx import openpgp
        from arx.modules import rpmdb, rpmtrust
        k = key or _pgptest.Key(b"\x05" * 32)
        good = hashlib.sha256(digest_of).hexdigest()
        data = bytearray()
        ents = []

        def add(tag, typ, payload, count):
            while typ in (rpmdb.INT32,) and len(data) % 4:
                data.append(0)
            ents.append((tag, typ, len(data), count))
            data.extend(payload)
        add(1000, rpmdb.STRING, b"openssh-server\0", 1)
        add(1117, rpmdb.STRING_ARRAY, b"sshd\0", 1)
        add(1118, rpmdb.STRING_ARRAY, b"/usr/sbin/\0", 1)
        add(1035, rpmdb.STRING_ARRAY, good.encode() + b"\0", 1)
        add(1036, rpmdb.STRING_ARRAY, b"\0", 1)
        add(5011, rpmdb.INT32, struct.pack(">I", 8), 1)
        add(1116, rpmdb.INT32, struct.pack(">I", 0), 1)
        add(1030, rpmdb.INT16, struct.pack(">H", 0o100755), 1)
        add(1028, rpmdb.INT32, struct.pack(">I", len(digest_of)), 1)
        add(1037, rpmdb.INT32, struct.pack(">I", 0), 1)
        while len(data) % 4:
            data.append(0)
        region_off = len(data)
        ril = len(ents) + 1
        data += struct.pack(">iiii", 63, rpmdb.BIN, -ril * 16, 16)
        region = [(63, rpmdb.BIN, region_off, 16)] + ents
        rdl = region_off + 16
        signed = rpmdb.HEADER_MAGIC + struct.pack(">ii", ril, rdl) + \
            b"".join(struct.pack(">iiii", *e) for e in region) + bytes(data[:rdl])
        sig = k.detached(signed)
        extra = [(268, rpmdb.BIN, len(data), len(sig))]
        data += sig
        while len(data) % 4:
            data.append(0)
        extra.append((1029, rpmdb.CHAR, len(data), 1))
        data += bytes([state])
        all_e = region + extra
        blob = struct.pack(">ii", len(all_e), len(data)) + b"".join(struct.pack(">iiii", *e) for e in all_e) + data
        h = rpmdb.Header(bytes(blob))
        certs = openpgp.read_keyring(k.keyring())
        self.assertIsNotNone(rpmtrust.header_verified(h, certs))
        return h, certs

    def test_filestates_does_not_hide_a_changed_file(self):
        import shutil
        import tempfile
        from arx.modules import rpmdb
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        os.makedirs(os.path.join(d, "usr/sbin"))
        with open(os.path.join(d, "usr/sbin/sshd"), "wb") as f:
            f.write(ALTERED)
        h, _certs = self._header(d, 2)
        self.assertEqual(rpmdb.verify(h, root=d)[0], ["/usr/sbin/sshd"])
        os.unlink(os.path.join(d, "usr/sbin/sshd"))
        self.assertEqual(rpmdb.verify(h, root=d), ([], []))     # no instalado (--nodocs): puede faltar

    def test_another_signed_header_can_excuse_it(self):
        import shutil
        import tempfile
        from arx.modules import rpmdb
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        os.makedirs(os.path.join(d, "usr/sbin"))
        with open(os.path.join(d, "usr/sbin/sshd"), "wb") as f:
            f.write(b"the x86_64 build\n")
        h, _ = self._header(d, 4)
        other, _ = self._header(d, 0, digest_of=b"the x86_64 build\n")
        self.assertEqual(rpmdb.verify(h, root=d, alt=lambda p: [other])[0], [])
        self.assertEqual(rpmdb.verify(h, root=d, alt=lambda p: [])[0], ["/usr/sbin/sshd"])


class A4_RpmWithoutPinnedKeys(unittest.TestCase):
    """A4: sin llaves fijadas, la cabecera sale «sin comprobar», nunca «falsificada»."""

    def test_unpinned_is_unchecked_not_forged(self):
        from arx.modules import rpmtrust
        h = mock.Mock()
        h.signer.return_value = "199e2f91fd431d51"
        with mock.patch.object(rpmtrust, "repo_certs", lambda: []):
            ok, why = rpmtrust._signed_header(h, {"199e2f91fd431d51": ["baseos"]}, {"fd431d51"})
        self.assertTrue(ok)
        self.assertIn("sin comprobar", why)
        self.assertNotIn("falsific", why)


class G_MaintainersFileDeleted(unittest.TestCase):
    """A5: borrar o cambiar /usr/lib/arx/keys/maintainers no apaga la comprobación: mandan las fijadas."""
    K1 = "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIJ4" + "A" * 20 + " m\n"
    K2 = "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIJ5" + "B" * 20 + " other\n"

    def setUp(self):
        import shutil
        import tempfile
        from arx import relsig
        self.relsig = relsig
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        for k, sub in (("ARX_STATE_DIR", "s"), ("ARX_CONFIG_DIR", "c")):
            old = os.environ.get(k)
            os.environ[k] = os.path.join(d, sub)
            os.makedirs(os.environ[k])
            self.addCleanup(lambda k=k, old=old: os.environ.__setitem__(k, old) if old is not None
                            else os.environ.pop(k, None))
        config._unwritable.update(errno=None, path=None, since=None, last=None, fails=0, recovered=None)
        self.m = os.path.join(d, "maintainers")
        with open(self.m, "w") as f:
            f.write(self.K1)
        for name, val in (("MAINTAINERS", self.m), ("ROTATION_SIG", self.m + ".sig")):
            p = mock.patch.object(relsig, name, val)
            p.start()
            self.addCleanup(p.stop)
        p = mock.patch.object(relsig, "statement_for", lambda *a, **k: None)
        p.start()
        self.addCleanup(p.stop)
        relsig._pin_mem.clear()
        self.fake = os.path.join(d, "arx_9.9_all.deb")
        with open(self.fake, "wb") as f:
            f.write(make_deb("arx", "9.9", "all", {"usr/bin/arx": b"other"}))

    def test_deleting_the_file_keeps_the_check_and_is_critical(self):
        from arx.modules import upgrade_permit
        with mock.patch.object(config, "in_service", lambda: True):   # el guardián deja la copia
            self.assertTrue(self.relsig.enforced())      # primer uso: se fijan
        self.assertEqual(self.relsig.pinned()["state"], "ok")
        self.assertFalse(upgrade_permit.genuine(self.fake, "9.9")[0])
        os.unlink(self.m)   # root
        self.assertFalse(upgrade_permit.genuine(self.fake, "9.9")[0])
        self.assertIn("maintainers_tampered", {f["kind"] for f in self.relsig.findings()})
        self.relsig._pin_mem.clear()                     # otro proceso (dpkg-guard): lo anotado en el registro manda
        os.unlink(os.path.join(os.environ["ARX_STATE_DIR"], self.relsig.PINNED))
        self.assertTrue(self.relsig.enforced())
        self.assertFalse(upgrade_permit.genuine(self.fake, "9.9")[0])

    def test_changing_the_file_without_a_signed_rotation(self):
        self.assertTrue(self.relsig.enforced())
        with open(self.m, "w") as f:
            f.write(self.K2)
        st = self.relsig.pinned()
        self.assertEqual(st["state"], "tampered")
        self.assertEqual(st["keys"], self.relsig.read_maintainers(self.K1))


class E_ExpiredKeyAndMergedRevocation(unittest.TestCase):
    """M1: una llave caducada HOY no verifica un InRelease antedatado (como gpgv); y la copia que guardó Arx con la
    revocación no se pierde aunque el disco traiga una copia vieja sin ella."""

    def _expiring(self, k):
        import struct
        blob = b"\x99" + struct.pack(">H", len(k.body)) + k.body
        uidb = b"\xb4" + struct.pack(">I", len(k.uid)) + k.uid
        selfsig = k._sig(0x13, blob + uidb, k.created, _pgptest._sub(27, b"\x03") +
                         _pgptest._sub(9, struct.pack(">I", 365 * 86400)))
        return _pgptest._pkt(6, k.body) + _pgptest._pkt(13, k.uid) + selfsig, blob

    def test_expired_key_does_not_verify_a_backdated_index(self):
        import time
        from arx import openpgp
        k = _pgptest.Key(b"\x11" * 32, created=1_600_000_000)
        ring, _blob = self._expiring(k)
        certs = openpgp.read_keyring(ring)
        signed = k.clearsign("Origin: Debian\nSuite: stable\n", created=1_610_000_000)
        self.assertIsNotNone(openpgp.verify_cleartext(signed, certs))              # a la fecha de la firma, sí
        self.assertIsNone(openpgp.verify_cleartext(signed, certs, alive_at=time.time()))   # viva hoy: no

    def test_revocation_in_the_sealed_copy_survives_an_old_disk_copy(self):
        from arx import openpgp
        k = _pgptest.Key(b"\x12" * 32)
        old = k.keyring()
        import struct
        blob = b"\x99" + struct.pack(">H", len(k.body)) + k.body
        rev = k._sig(0x20, blob, k.created + 100, _pgptest._sub(29, b"\x02compromised"))
        sealed = old + rev
        self.assertIsNone(openpgp.read_keyring(old)[0].revoked_at)
        merged = openpgp.merge_certs([old, sealed], want={k.fpr if hasattr(k, "fpr") else
                                                          openpgp.read_keyring(old)[0].fpr})
        self.assertEqual(len(merged), 1)
        self.assertIsNotNone(merged[0].revoked_at)

    def test_hash_header_must_match_the_signature(self):
        from arx import openpgp
        k = _pgptest.Key(b"\x13" * 32)
        certs = openpgp.read_keyring(k.keyring())
        signed = k.clearsign("Origin: Debian\n")
        self.assertIsNotNone(openpgp.verify_cleartext(signed, certs))
        bad = signed.replace(b"Hash: SHA256\n", b"Hash: SHA512\n", 1)
        self.assertIsNone(openpgp.verify_cleartext(bad, certs))     # la cabecera dice otro algoritmo
        extra = signed.replace(b"-----BEGIN PGP SIGNED MESSAGE-----\n",
                              b"-----BEGIN PGP SIGNED MESSAGE-----\nHash: MD5\n", 1)
        self.assertIsNone(openpgp.verify_cleartext(extra, certs))

    def test_an_inflated_keyring_costs_bounded_work(self):
        import time
        from arx import openpgp
        k = _pgptest.Key(b"\x14" * 32)
        ring = k.keyring()
        sig = [b for t, b in openpgp.packets(ring) if t == 2][0]
        extra = ring + _pgptest._pkt(2, sig[:-8] + b"\x00" * 8) * 2000
        t0 = time.process_time()
        openpgp.read_keyring(extra)
        self.assertLess(time.process_time() - t0, 5.0)
        self.assertEqual(openpgp.keyring_fprs(extra), [openpgp.read_keyring(ring)[0].fpr])


class B_OpenPGPv6AndRpmTag(unittest.TestCase):
    """Punto 7 (b): firmas v6 (RFC 9580) y RPMTAG_OPENPGP de rpm 6 (varias firmas por paquete, v4 o v6)."""
    VEC = os.path.join(HERE, "vectors", "openpgp")

    def test_rfc9580_vectors(self):
        from arx import openpgp
        with open(os.path.join(self.VEC, "rfc9580-a3-v6-cert.asc")) as f:
            certs = openpgp.read_keyring(f.read())
        self.assertEqual(certs[0].fpr, "CB186C4F0609A697E4D52DFA6C722B0C1F1E27C18A56708F6525EC27BAD9ACC9")
        self.assertEqual(certs[0].key.keyid, "CB186C4F0609A697")          # v6: los 64 bits ALTOS de la huella
        self.assertEqual(certs[0].subkeys[0].key.fpr,
                         "12C83F1E706F6308FE151A417743A1F033790E93E9978488D1DB378DA9930885")
        with open(os.path.join(self.VEC, "rfc9580-a6-v6-cleartext.asc"), "rb") as f:
            raw = f.read()
        got = openpgp.verify_cleartext(raw, certs, now=1_700_000_000)
        self.assertIsNotNone(got)
        self.assertIn("- tofu", got[0])
        self.assertIsNone(openpgp.verify_cleartext(raw.replace(b"tofu", b"tufo"), certs, now=1_700_000_000))

    def test_header_signed_only_in_rpmtag_openpgp(self):
        import base64
        from arx import openpgp
        from arx.modules import rpmtrust
        k6 = _pgptest.KeyV6(b"\x21" * 32)
        certs = openpgp.read_keyring(k6.keyring())
        self.assertEqual(certs[0].fpr, k6.fpr)
        region = b"the immutable region"
        sig6 = k6.detached(region)
        other = _pgptest.Key(b"\x22" * 32).detached(region)      # una firma de otra llave, delante
        h = mock.Mock()
        h.signed_region.return_value = region
        h.str.return_value = None
        h.header_signatures.return_value = [other, sig6]
        rpmtrust._verified_cache.clear()
        self.assertIsNotNone(rpmtrust.header_verified(h, certs))
        h.header_signatures.return_value = [other]
        rpmtrust._verified_cache.clear()
        self.assertIsNone(rpmtrust.header_verified(h, certs))
        # y el empaquetado real de la etiqueta 278 (array de cadenas en base64)
        from arx.modules import rpmdb
        tags = {278: [base64.b64encode(other).decode(), base64.b64encode(sig6).decode()]}
        hdr = type("H", (rpmdb.Header,), {"__init__": lambda self: None,
                                          "_raw": lambda self, tag: tags.get(tag)})()
        self.assertEqual(hdr.header_signatures(), [other, sig6])
        self.assertEqual(hdr.signer(), _pgptest.Key(b"\x22" * 32).fpr[-16:].lower())


class A_Snapshot(Base):
    def setUp(self):
        super().setUp()
        p = mock.patch.object(pkgseal, "snapshot_enabled", lambda: True)   # R9: opción explícita
        p.start()
        self.addCleanup(p.stop)
        q = mock.patch("arx.modules.snapshot.MIN_GAP_S", 0)
        q.start()
        self.addCleanup(q.stop)

    """Punto 7 (a): una versión que ya no está en el índice de hoy se prueba contra el índice firmado de su momento
    (snapshot.debian.org), sin creer a la API (solo dice dónde mirar)."""

    def _archive(self, key, deb, version):
        import gzip
        pkgs = (f"Package: openssh-server\nVersion: {version}\nArchitecture: amd64\n"
                f"Filename: pool/main/o/openssh/openssh-server_{version}_amd64.deb\nSize: {len(deb)}\n"
                f"SHA256: {hashlib.sha256(deb).hexdigest()}\n\n").encode()
        gz = gzip.compress(pkgs)
        rel = (f"Origin: Debian\nSuite: stable\nCodename: bookworm\nSHA256:\n"
               f" {hashlib.sha256(gz).hexdigest()} {len(gz)} main/binary-amd64/Packages.gz\n")
        base = "https://snapshot.debian.org/archive/debian/20240101T000000Z"
        files = {
            f"https://snapshot.debian.org/mr/binary/openssh-server/{version.replace(':', '%3A')}/binfiles?fileinfo=1":
                json.dumps({"result": [{"architecture": "amd64", "hash": "ab" * 20}],
                            "fileinfo": {"ab" * 20: [{"archive_name": "debian", "first_seen": "20240101T000000Z",
                                                      "path": "/pool/main/o/openssh", "name": "x.deb"}]}}).encode(),
            f"{base}/dists/bookworm-updates/InRelease": None,
            f"{base}/dists/bookworm/InRelease": key.clearsign(rel),
            f"{base}/dists/bookworm/main/binary-amd64/Packages.gz": gz,
        }
        return files, f"{base}/pool/main/o/openssh/openssh-server_{version}_amd64.deb"

    def test_an_older_version_is_verified_against_the_index_of_its_time(self):
        from arx.modules import snapshot
        old = "1:9.2p1-1"
        deb = make_deb("openssh-server", old, "amd64", SSHD)
        files, deb_url = self._archive(self.key, deb, old)
        files[deb_url] = deb
        self.r.install(deb, "openssh-server", old, "amd64")
        os.unlink(os.path.join(self.r.d, "cache", aptchain.deb_filename("openssh-server", V, "amd64")))

        def fake_get(url, limit, budget=None):
            return files.get(url)

        def fake_download(urls, filename, sha, size, dest, left=None):
            data = files.get(urls[0].rstrip("/") + "/" + filename)
            if data is None or hashlib.sha256(data).hexdigest() != sha:
                return None
            with open(dest, "wb") as f:
                f.write(data)
            return dest
        with mock.patch.object(snapshot, "_get", fake_get), \
                mock.patch.object(snapshot, "os_release", lambda: {"ID": "debian", "VERSION_CODENAME": "bookworm"}), \
                mock.patch.object(aptchain, "download", fake_download):
            pkgseal._mem.update(sig=None, store=None)
            pkgseal.update(record=lambda e: None, download=True)
        pkgseal._mem.update(sig=None, store=None)
        self.assertEqual(pkgseal.origin("openssh-server"), "signed")
        # y un .deb fabricado con esa versión, que la API «dice» que existe, no pasa: no está en el índice firmado
        altered = make_deb("openssh-server", "1:9.2p1-0", "amd64", {**SSHD, "usr/sbin/sshd": ALTERED})
        files2, url2 = self._archive(_pgptest.Key(b"\x31" * 32), altered, "1:9.2p1-0")   # índice de otra llave
        files2[url2] = altered
        got = None
        with mock.patch.object(snapshot, "_get", lambda url, limit, budget=None: files2.get(url)), \
                mock.patch.object(aptchain, "download", fake_download):
            snapshot.clear()
            got = snapshot.verify("openssh-server", "1:9.2p1-0", "amd64", pkgseal.anchor_certs(pkgseal.load()),
                                  [10 ** 9], self.r.d, {"ID": "debian", "VERSION_CODENAME": "bookworm"})
        self.assertIsNone(got)


    def test_what_arx_saw_signed_is_fetched_from_where_it_still_is(self):
        """Lo que Arx VIO en un índice firmado (sha256 anotado), cuando el espejo ya lo borró: el .deb de la biblioteca
        de Launchpad o de snapshot.debian.org vale solo si su sha256 es el visto."""
        from arx.modules import snapshot
        store = json.loads((config.state_dir() / "pkgseal.json").read_text())
        rec = store["pkgs"]["openssh-server:amd64"]
        self.assertEqual(rec["seen"]["sha256"], hashlib.sha256(self.deb).hexdigest())   # anotado al verlo
        # el índice de hoy ya no lo trae (salió otra) y el .deb no está en ninguna caché
        self.r.packages = []
        newer = make_deb("openssh-server", "1:9.2p1-9", "amd64", SSHD)
        self.r.publish(newer, "openssh-server", "1:9.2p1-9", "amd64", cache=False)
        os.unlink(os.path.join(self.r.d, "cache", aptchain.deb_filename("openssh-server", V, "amd64")))
        store["pkgs"]["openssh-server:amd64"]["lvl"] = "tofu"
        store["root"] = pkgseal.root_of(store)
        pkgseal._save(store)
        pkgseal._remember_seal({"root": store["root"], "prev": None, "anchors": sorted(store["anchors"])}, saved=True)
        served = {"https://lp.test/+files/x.deb": self.deb}

        def fake_download(urls, filename, sha, size, dest, left=None):
            data = served.get(urls[0] + "/" + filename)
            if data is None or hashlib.sha256(data).hexdigest() != sha:
                return None
            with open(dest, "wb") as f:
                f.write(data)
            return dest
        with mock.patch.object(snapshot, "file_urls", lambda *a, **k: ["https://lp.test/+files/x.deb"]), \
                mock.patch.object(aptchain, "download", fake_download):
            pkgseal._mem.update(sig=None, store=None)
            pkgseal.update(record=lambda e: None, download=True)
        pkgseal._mem.update(sig=None, store=None)
        self.assertEqual(pkgseal.origin("openssh-server"), "signed")
        # un .deb distinto en ese sitio no vale: no es el sha256 visto
        served["https://lp.test/+files/x.deb"] = make_deb("openssh-server", V, "amd64", {**SSHD, "usr/sbin/sshd": ALTERED})
        with mock.patch.object(snapshot, "file_urls", lambda *a, **k: ["https://lp.test/+files/x.deb"]), \
                mock.patch.object(aptchain, "download", fake_download):
            self.assertIsNone(snapshot.fetch_seen("openssh-server", V, "amd64", rec["seen"], [10 ** 9], self.r.d))

class A_Launchpad(Base):
    def setUp(self):
        super().setUp()
        p = mock.patch.object(pkgseal, "snapshot_enabled", lambda: True)   # R9: opción explícita
        p.start()
        self.addCleanup(p.stop)

    """Ubuntu (sobre todo ports) de antes de Arx, sin índice firmado que lo conserve: Launchpad por TLS es el ancla de
    Canonical, en OTRO nivel («launchpad», no «signed»), y doctor lo dice aparte."""

    def test_a_superseded_ubuntu_version_is_verified_by_launchpad_not_signed(self):
        from arx.modules import doctor, snapshot
        old = "1:9.2p1-1ubuntu0.1"
        deb = make_deb("openssh-server", old, "amd64", SSHD)
        self.r.install(deb, "openssh-server", old, "amd64")
        lp = {"sha256": hashlib.sha256(deb).hexdigest(), "size": len(deb),
              "url": "https://launchpad.net/ubuntu/+archive/primary/+files/openssh-server_9.2p1-1ubuntu0.1_amd64.deb"}
        seen_args = []

        def fake_record(pkg, version, arch, series, budget):
            seen_args.append((pkg, version, arch, series))
            return lp

        def fake_download(urls, filename, sha, size, dest, left=None):
            if urls[0] + "/" + filename != lp["url"] or sha != lp["sha256"]:
                return None
            with open(dest, "wb") as f:
                f.write(deb)
            return dest
        osr = {"ID": "ubuntu", "VERSION_CODENAME": "jammy"}
        with mock.patch.object(snapshot, "os_release", lambda: osr), \
                mock.patch.object(snapshot, "_get", lambda *a, **k: None), \
                mock.patch.object(snapshot, "launchpad_record", fake_record), \
                mock.patch.object(aptchain, "download", fake_download):
            pkgseal._mem.update(sig=None, store=None)
            pkgseal.update(record=lambda e: None, download=True)
        pkgseal._mem.update(sig=None, store=None)
        self.assertEqual(seen_args[0], ("openssh-server", old, "amd64", "jammy"))
        self.assertEqual(pkgseal.origin("openssh-server"), "launchpad")
        self.assertNotEqual(pkgseal.origin("openssh-server"), "signed")
        ok, why = provenance.signed_origin("openssh-server")
        self.assertTrue(ok)
        self.assertIn("Launchpad", why)
        self.assertIn("Launchpad", doctor.check_packages({})["detail"])
        # y si lo instalado no es lo que publica Launchpad, es un desajuste, nunca «launchpad»
        other = make_deb("openssh-server", old, "amd64", {**SSHD, "usr/sbin/sshd": ALTERED})
        lp.update(sha256=hashlib.sha256(other).hexdigest(), size=len(other))
        deb = other
        st = pkgseal.read_status()["openssh-server:amd64"]
        pkgseal._snap_left[0] = 1
        with mock.patch.object(snapshot, "os_release", lambda: osr), \
                mock.patch.object(snapshot, "_get", lambda *a, **k: None), \
                mock.patch.object(snapshot, "launchpad_record", fake_record), \
                mock.patch.object(aptchain, "download", fake_download):
            got = pkgseal._from_snapshot(st, True, [0, 10 ** 9])
        self.assertEqual(got[0], "mismatch")


if __name__ == "__main__":
    unittest.main()
